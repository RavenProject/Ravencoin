#!/usr/bin/env python3
# Copyright (c) 2026 The Raven Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.

"""RIP-25 state must survive restart, reindex, reorgs and crashes.

Builds a chain holding every new form, records everything observable, and
requires equality after each recovery path. Equality alone can't tell a right
answer from a consistently wrong one, so the address and spent indexes are also
checked against an oracle computed from the blocks themselves, at the tip and
at earlier heights reached by reorg. That is what shows connect and disconnect
are symmetric for native witness v2, v3 and v4 outputs and for held assets.

Product failures are gathered and raised at the end, so one bug doesn't hide the
others. Each distinct failure is reported once with the phases that saw it.

KNOWN_ISSUES (reported as warnings, not failures; they predate the PQ pin rules):
- address and spent index entries wrong after a SIGKILL in the middle of a reorg
  (kill_during_reorg phase);
- -salvagewallet refuses to start on a wallet with duplicate rows.

Hand-built transactions that pay an asset to a PQ address carry its pin, an RVN
output to the same address (src/consensus/pqanchorbind.h).
"""

import configparser
from decimal import Decimal
import os
import shutil
import struct
import threading
import time

from test_framework.address import keyhash_to_p2pkh
from test_framework.authproxy import JSONRPCException
from test_framework.blocktools import add_witness_commitment, create_block, create_coinbase
from test_framework.mininode import COIN, CTransaction, CTxOut, from_hex, ser_string
from test_framework.test_framework import RavenTestFramework
from test_framework import util as test_util
from test_framework.util import (assert_equal, assert_raises_rpc_error, connect_nodes, connect_nodes_bi,
                                 disconnect_nodes, sync_blocks, wait_until)

BASE_ARGS = ['-fallbackfee=0.0001', '-vbparams=pq_assets:0:999999999999', '-whitelist=127.0.0.1',
             '-checkblocks=6', '-rpcservertimeout=600']
INDEX_ARGS = ['-addressindex', '-spentindex', '-assetindex', '-txindex']
FULL_ARGS = BASE_ARGS + INDEX_ARGS
MNEMONIC = 'abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about'
# Manual pruning. A txindex can't be combined with it.
PRUNE_ARGS = BASE_ARGS + ['-prune=1', '-assetindex', '-addressindex', '-spentindex', '-bip44=1',
                          '-mnemonic=' + MNEMONIC, '-blockmaxweight=16000000']

BURN = 'n1issueAssetXXXXXXXXXXXXXXXXWdnemQ'
# The RVN output that pins a hand-built asset payment to a PQ address (src/consensus/pqanchorbind.h)
PIN = Decimal('0.00000001')
NATIVE = {'5220': 'native_v2', '5320': 'native_v3', '5420': 'native_v4'}
HELD = {'5151': 'held_key', '5153': 'held_script', '5154': 'held_p2ah'}
# Native witness-v2 and v3 RVN is not in the address index (doc/RIP-0025-P2AH.md), so the
# index RPCs refuse those addresses. feature_rip25_rpc_matrix.py pins the same refusal.
UNINDEXED_FORMS = {'native_v2', 'native_v3'}
UNINDEXED_REFUSAL = 'Invalid address'
MIN_BLOCKS_TO_KEEP = 288


def push(data):
    size = len(data)
    if size < 0x4c:
        return bytes([size]) + data
    if size <= 0xff:
        return bytes([0x4c, size]) + data
    return bytes([0x4d]) + size.to_bytes(2, 'little') + data


def asset_script(prefix, payload):
    """A 25-byte holder prefix, then OP_RVN_ASSET <payload> OP_DROP."""
    return prefix[:25] + b'\xc0' + push(payload) + b'\x75'


def form_of(spk_hex):
    head = spk_hex[:4]
    if head in NATIVE and len(spk_hex) == 68:
        return NATIVE[head]
    if head in HELD:
        return HELD[head]
    return None


def diff(left, right, path=''):
    """The paths at which two snapshot values differ."""
    if isinstance(left, dict) and isinstance(right, dict):
        out = []
        for key in sorted(set(left) | set(right), key=str):
            if key not in left:
                out.append('%s/%s: only after: %.200r' % (path, key, right[key]))
            elif key not in right:
                out.append('%s/%s: only before: %.200r' % (path, key, left[key]))
            else:
                out.extend(diff(left[key], right[key], '%s/%s' % (path, key)))
        return out
    if isinstance(left, list) and isinstance(right, list) and len(left) == len(right):
        out = []
        for i, (a, b) in enumerate(zip(left, right)):
            out.extend(diff(a, b, '%s[%d]' % (path, i)))
        return out
    if left != right:
        return ['%s: before %.300r after %.300r' % (path, left, right)]
    return []


def strip_confirmations(listing):
    if isinstance(listing, list):
        return [{k: v for k, v in entry.items() if k != 'confirmations'} for entry in listing]
    return listing


def rpc_value(call, *args):
    """A call's result, or its error, so a stable refusal compares equal too."""
    try:
        return call(*args)
    except JSONRPCException as e:
        return {'rpc_error': e.error['message']}


class RIP25PersistenceTest(RavenTestFramework):
    def set_test_params(self):
        self.setup_clean_chain = True
        self.num_nodes = 4
        # 0: full indexes and the wallet under test; 1: starts with no indexes;
        # 2: pruned, with its own wallet; 3: crash victim, kept down until needed
        self.extra_args = [FULL_ARGS, BASE_ARGS, PRUNE_ARGS, FULL_ARGS]
        self.rpc_timewait = 600

    def setup_network(self):
        self.setup_nodes()
        connect_nodes_bi(self.nodes, 0, 1)
        connect_nodes_bi(self.nodes, 0, 2)

    # ------------------------------------------------------------------ gathering
    def check(self, key, ok, detail=''):
        """Record a failure under a stable key, without stopping the run."""
        if ok:
            return True
        entry = self.failures.setdefault(key, {'detail': str(detail)[:1500], 'phases': [], 'count': 0})
        entry['count'] += 1
        if self.phase not in entry['phases']:
            entry['phases'].append(self.phase)
            self.log.error('FAIL [%s] in %s: %s', key, self.phase, str(detail)[:600])
        return False

    def note(self, text):
        self.log.info('NOTE: %s', text)
        if text not in self.notes:
            self.notes.append(text)

    def attempt(self, key, func, *args):
        """Run a step that exercises the product. An exception is a finding, not a crash of the test."""
        try:
            return func(*args)
        except Exception as e:  # pylint: disable=broad-except
            self.check(key, False, '%s: %s' % (type(e).__name__, getattr(e, 'error', e)))
            return None

    def alive(self, index):
        """Whether a node is up. One that exited during startup is marked down, so it can be started again."""
        node = self.nodes[index]
        if node.running and node.process is not None and node.process.poll() is None:
            return True
        node.running = False
        node.process = None
        return False

    # ------------------------------------------------------------------ chain helpers
    @property
    def node(self):
        return self.nodes[0]

    def mine(self, count=1):
        self.node.generate(count)
        sync_blocks(self.synced, timeout=300)

    def anchors(self, *addresses, amount=2):
        """Fund PQ anchors in one transaction, right before use: ordinary sends can spend them."""
        self.node.sendmany('', {address.split('|')[-1]: amount for address in addresses})
        self.mine()

    def anchors_all(self):
        self.anchors(self.key, self.key2, self.script['address'])

    def prefix_of(self, dest, asset):
        """The 25-byte holder prefix the node builds for a destination."""
        coin = self.node.listunspent()[0]
        raw = self.node.createrawtransaction([{'txid': coin['txid'], 'vout': coin['vout']}],
                                             {dest: {'transfer': {asset: 1}}})
        return from_hex(CTransaction(), raw).vout[0].scriptPubKey[:25]

    def coin_of(self, address):
        coins = self.node.listunspent(1, 9999999, [address])
        assert coins, 'no coin at ' + address
        return coins[0]

    def owner_coin(self, asset):
        found = self.node.listmyassets(asset, True)
        assert asset in found, 'wallet has no %s: %s' % (asset, found)
        outpoint = found[asset]['outpoints'][0]
        return {'txid': outpoint['txid'], 'vout': outpoint['vout']}

    # ------------------------------------------------------------------ mineable schedules (no RPC exists)
    def mineable_tx(self, root, owner_dest, anchor, fund_prefix, payload, burn):
        """A schedule operation: moves the root owner token, carries its data in an rvnM/rvnE output."""
        node = self.node
        funding_address = node.getnewaddress()
        sent = node.sendmany('', {anchor: 2, funding_address: burn + 10})
        self.mine()
        owner = self.owner_coin(root + '!')
        # The RVN just paid to the program is ordinary and satisfies the funded-input rule.
        # The program's pins are left alone. Paying the owner token back to the program needs
        # a new pin there (createrawtransaction doesn't add one): a 1 sat RVN output.
        anchor_coin = next(coin for coin in node.listunspent(1, 9999999, [anchor]) if coin['txid'] == sent)
        funding = self.coin_of(funding_address)
        fee = Decimal('1')
        outs = {node.getnewaddress(): anchor_coin['amount'] + funding['amount'] - burn - fee}
        if burn:
            outs[BURN] = burn
        outs[anchor] = PIN
        outs[owner_dest] = {'transfer': {root + '!': 1}}
        raw = node.createrawtransaction(
            [owner, {'txid': anchor_coin['txid'], 'vout': anchor_coin['vout']},
             {'txid': funding['txid'], 'vout': funding['vout']}], outs)
        tx = from_hex(CTransaction(), raw)
        tx.vout.append(CTxOut(0, asset_script(fund_prefix, payload)))
        signed = node.signrawtransaction(tx.serialize_with_witness().hex())
        assert_equal(signed['complete'], True)
        txid = node.sendrawtransaction(signed['hex'])
        self.mine()
        return txid

    def open_schedule(self, root, owner_dest, anchor, fund_dest, total, per, nth, fund, allow=False, maximum=0):
        name = '&' + root
        fund_prefix = self.prefix_of(fund_dest, root)
        payload = b'rvnM' + ser_string(root.encode()) + ser_string(name.encode())
        payload += struct.pack('<qqiqbb', total * COIN, per * COIN, nth, fund * COIN, 0, 0)
        payload += struct.pack('<?q', allow, maximum * COIN)
        burn = max(500, total // per)
        txid = self.mineable_tx(root, owner_dest, anchor, fund_prefix, payload, burn)
        self.schedules[name] = {'total': total, 'per': per, 'nth': nth, 'fund': fund, 'claimed': 0,
                                'start': self.node.getblockcount(), 'fund_dest': fund_dest, 'txid': txid}

    def transfer_script(self, dest, asset, amount):
        """The script the node builds to pay an asset to a destination, with its holder program."""
        coin = self.node.listunspent()[0]
        raw = self.node.createrawtransaction([{'txid': coin['txid'], 'vout': coin['vout']}],
                                             {dest: {'transfer': {asset: amount}}})
        return from_hex(CTransaction(), raw).vout[0].scriptPubKey

    def claim(self, names, miner_dest):
        """Mine a block whose coinbase claims the full accrual of each named schedule."""
        node = self.node
        tip = node.getbestblockhash()
        header = node.getblockheader(tip)
        height = header['height'] + 1
        coinbase = create_coinbase(height)
        pinned = set()
        for name in names:
            info = self.schedules[name]
            periods = info['total'] // info['per']
            matured = min(periods, (height - info['start']) // info['nth'])
            delta = matured - info['claimed']
            assert delta > 0, name
            fund = delta * info['fund']
            miner = delta * info['per'] - fund
            for dest, amount in ((miner_dest, miner), (info['fund_dest'], fund)):
                if amount:
                    coinbase.vout.append(CTxOut(0, self.transfer_script(dest, name, amount)))
                    if '|' in dest:
                        pinned.add(dest.split('|')[1])
            info['claimed'] = matured
        # Coinbase outputs are pinned too: one RVN output to each PQ program the claims pay, out of the subsidy
        for address in sorted(pinned):
            spk = bytes.fromhex(node.validateaddress(address)['scriptPubKey'])
            coinbase.vout.append(CTxOut(int(PIN * COIN), spk))
            coinbase.vout[0].nValue -= int(PIN * COIN)
        coinbase.calc_x16r()
        block = create_block(int(tip, 16), coinbase, header['time'] + 1)
        block.nVersion = header['version']
        add_witness_commitment(block)
        block.solve()
        result = node.submitblock(block.serialize(with_witness=True).hex())
        assert_equal(result, None)
        assert_equal(node.getbestblockhash(), block.hash)
        sync_blocks(self.synced, timeout=300)
        return block.hash

    # ------------------------------------------------------------------ the chain
    def build_chain(self):
        node = self.node
        self.log.info('Activating every deployment')
        legacy_owner = node.getnewaddress()
        self.mine(861)
        node.issue('RIPLEGACY', 1000, legacy_owner)  # classical, before the PQ rules
        self.mine(1)
        while node.getblockchaininfo()['bip9_softforks']['mineable_assets']['status'] != 'active':
            self.mine(100)
        forks = node.getblockchaininfo()['bip9_softforks']
        for fork in ('assets', 'messaging_restricted', 'pq_assets', 'assetauth', 'mineable_assets'):
            assert_equal(forks[fork]['status'], 'active')
        self.activation_height = forks['pq_assets'].get('since', 863)
        self.first_form_height = node.getblockcount() + 1
        self.log.info('Tip %d, first new form at %d', node.getblockcount(), self.first_form_height)

        self.key = node.getnewpqassetaddress()
        self.key2 = node.getnewpqassetaddress()
        self.key_recipient = node.getnewpqassetaddress()
        self.script = node.addpqmultisigaddress(1, [node.getnewpqaddress()])
        self.script_dest = self.script['asset_destination']
        self.assets = ['RIPLEGACY', 'RIPLEGACY!']
        self.schedules = {}
        self.marks = {}

        self.log.info('Assets at key, script and P2AH')
        node.issue('RIPKEY', 1000, self.key)
        node.issue('RIPSCR', 1000, self.script_dest)
        self.mine()
        self.assets += ['RIPKEY', 'RIPKEY!', 'RIPSCR', 'RIPSCR!']
        # A P2AH's signatories must trace back to an owner token placed at a PQ program with its pin
        self.anchors_all()
        self.p2ah = node.addassetauthaddress(1, ['RIPKEY!'])['address']
        self.p2ah_script = node.addassetauthaddress(1, ['RIPSCR!'])['address']

        self.anchors_all()
        node.transfer('RIPKEY', 100, self.script_dest)
        self.mine()
        self.anchors_all()
        node.transfer('RIPKEY', 200, self.p2ah)
        self.mine()
        self.anchors_all()
        node.transfer('RIPSCR', 100, self.key2)
        self.mine()
        self.anchors_all()
        node.transfer('RIPSCR', 200, self.p2ah_script)
        self.mine()

        self.log.info('Sub, unique and qualifier assets at each holder')
        self.anchors_all()
        node.issue('RIPKEY/SUB', 50, self.script_dest)
        self.mine()
        self.anchors_all()
        node.issueunique('RIPKEY', ['ONE'], ['QmTqu3Lk3gmTsQVtjU7rYYM37EAW4xNmbuEAp2Mjr4AV7E'], self.p2ah)
        self.mine()
        self.assets += ['RIPKEY/SUB', 'RIPKEY/SUB!', 'RIPKEY#ONE']
        self.anchors_all()
        node.issuequalifierasset('#RIPQUAL', 10, self.key)
        self.mine()
        self.anchors_all()
        node.issuequalifierasset('#RIPQUALB', 10, self.key)
        self.mine()
        self.assets += ['#RIPQUAL', '#RIPQUALB']

        self.log.info('Tags, freezes, global freezes and verifiers on P2AH and script holders')
        self.tagged = []
        self.anchors_all()
        node.addtagtoaddress('#RIPQUAL', self.key2.split('|')[0])
        self.mine()
        self.anchors_all()
        node.issuerestrictedasset('$RIPKEY', 500, '#RIPQUAL', self.key2)
        self.mine()
        self.assets += ['$RIPKEY']
        for holder in (self.p2ah, self.script_dest.split('|')[0], self.key.split('|')[0]):
            self.anchors_all()
            node.addtagtoaddress('#RIPQUAL', holder)
            self.mine()
            self.tagged.append(holder)
        self.anchors_all()
        node.addtagtoaddress('#RIPQUALB', self.p2ah)
        self.mine()
        self.anchors_all()
        node.removetagfromaddress('#RIPQUALB', self.p2ah)
        self.mine()
        self.anchors_all()
        node.addtagtoaddress('#RIPQUALB', self.script_dest.split('|')[0])
        self.mine()
        self.anchors_all()
        node.transfer('$RIPKEY', 100, self.p2ah)
        self.mine()
        self.anchors_all()
        node.transfer('$RIPKEY', 100, self.script_dest)
        self.mine()
        # Freeze at a P2AH (a typed 33-byte push) and at a script's holder ID
        self.anchors_all()
        node.freezeaddress('$RIPKEY', self.p2ah)
        self.mine()
        self.anchors_all()
        node.freezeaddress('$RIPKEY', self.script_dest.split('|')[0])
        self.mine()
        self.anchors_all()
        node.unfreezeaddress('$RIPKEY', self.script_dest.split('|')[0])
        self.mine()
        # A second restricted asset, frozen globally, whose verifier changes
        node.issue('RIPGLOB', 100, self.key)
        self.mine()
        self.assets += ['RIPGLOB', 'RIPGLOB!']
        self.anchors_all()
        node.addtagtoaddress('#RIPQUALB', self.key2.split('|')[0])
        self.mine()
        self.anchors_all()
        node.issuerestrictedasset('$RIPGLOB', 500, '#RIPQUAL', self.key2)
        self.mine()
        self.assets += ['$RIPGLOB']
        self.anchors_all()
        node.reissuerestrictedasset('$RIPGLOB', 100, self.key2, True, '#RIPQUAL & #RIPQUALB')
        self.mine()
        self.anchors_all()
        node.freezerestrictedasset('$RIPGLOB')
        self.mine()
        self.test_script_held_authority_return()
        self.check_observed_restrictions()

        self.log.info('Mineable schedules with fund at each holder form, and claims')
        node.issue('RIPMINEA', 10, self.key)
        node.issue('RIPMINEB', 10, self.script_dest)
        node.issue('RIPMINEC', 10, self.key)
        self.mine()
        self.assets += ['RIPMINEA', 'RIPMINEA!', 'RIPMINEB', 'RIPMINEB!', 'RIPMINEC', 'RIPMINEC!']
        self.miner_dest = node.getnewpqassetaddress()
        # A fund share goes to the P2AH of the root's owner token, pinned so the P2AH traces back
        self.anchors_all()
        self.fund_p2ah = node.addassetauthaddress(1, ['RIPMINEC!'])['address']
        fund_a = node.addassetauthaddress(1, ['RIPMINEA!'])['address']
        fund_b = node.addassetauthaddress(1, ['RIPMINEB!'])['address']
        self.open_schedule('RIPMINEA', self.key, self.key.split('|')[1], fund_a, 1000, 10, 3, 2,
                           allow=True, maximum=2000)
        self.open_schedule('RIPMINEB', self.script_dest, self.script['address'], fund_b, 1000, 10, 4, 3)
        self.open_schedule('RIPMINEC', self.key, self.key.split('|')[1], self.fund_p2ah, 1000, 10, 2, 1)
        self.assets += list(self.schedules)
        self.mine(12)
        self.claim(['&RIPMINEA', '&RIPMINEB', '&RIPMINEC'], self.miner_dest)
        self.mine(5)
        self.claim(['&RIPMINEA'], self.miner_dest)
        self.marks['first_mineable_claims'] = node.getblockcount()
        # An extension changes the schedule, and undoing it has to restore it
        payload = b'rvnE' + ser_string(b'&RIPMINEA') + struct.pack('<q', 100 * COIN)
        self.mineable_tx('RIPMINEA', self.key, self.key.split('|')[1], self.prefix_of(fund_a, 'RIPMINEA'), payload, 10)
        self.schedules['&RIPMINEA']['total'] += 100
        self.mine(4)
        self.claim(['&RIPMINEB'], self.miner_dest)
        self.mine(110)  # coinbase claims mature
        # Either claim of &RIPMINEA can be selected: the miner's share or the fund's
        self.anchors(self.miner_dest, self.key2)
        self.claimed_spend = node.transfer('&RIPMINEA', 1, self.key_recipient)[0]
        self.mine()
        self.marks['claim_spent'] = node.getblockcount()

        self.log.info('A P2AH chain')
        chain_holder = node.getnewpqassetaddress()
        node.issue('RIPCHA', 10, chain_holder)
        node.issue('RIPCHB', 10, chain_holder)
        node.issue('RIPCHC', 10, chain_holder)
        self.mine()
        self.assets += ['RIPCHA', 'RIPCHA!', 'RIPCHB', 'RIPCHB!', 'RIPCHC', 'RIPCHC!']
        self.anchors(chain_holder)
        self.chain_a = node.addassetauthaddress(1, ['RIPCHA!'])['address']
        self.chain_b = node.addassetauthaddress(1, ['RIPCHB!'])['address']
        self.chain_c = node.addassetauthaddress(1, ['RIPCHC!'])['address']
        self.anchors(chain_holder)
        node.transfer('RIPCHB!', 1, self.chain_a)
        self.mine()
        self.anchors(chain_holder)
        node.transfer('RIPCHC!', 1, self.chain_b)
        self.mine()
        node.sendmany('', {self.chain_c: 10, chain_holder.split('|')[1]: 2})
        self.mine()
        spend = node.spendassetauth(self.chain_c, {node.getnewpqaddress(): 2})
        assert_equal(sorted(spend['owner_assets_moved']), ['RIPCHA!', 'RIPCHB!', 'RIPCHC!'])
        self.mine()
        self.chain_holder = chain_holder

        self.log.info('Rewards to holders at every form')
        self.reward_height = node.getblockcount() + 2
        node.requestsnapshot('RIPKEY', self.reward_height)
        self.mine(2)
        self.mine(70)
        self.anchors_all()
        self.reward = rpc_value(node.distributereward, 'RIPKEY', self.reward_height, 'RVN', 300)
        self.log.info('distributereward: %s', self.reward)
        self.mine(3)

        self.log.info('Native witness outputs and spends of each form, in blocks of their own')
        self.native_v2 = node.getnewpqaddress()
        # The asset script's program holds assets and their pins, which only move with their batches.
        # A plain v3 script with no assets carries the native v3 form.
        self.native_v3 = node.addpqmultisigaddress(1, [node.getnewpqaddress()])['address']
        node.sendmany('', {self.native_v2: 7, self.native_v3: 8, self.p2ah: 9, self.key.split('|')[1]: 2})
        self.mine()
        self.native_funded_height = node.getblockcount()
        self.check_pin_spend_refused(self.script['address'])
        self.spend_native(self.native_v2, 'spend_native_v2')
        self.spend_native(self.native_v3, 'spend_native_v3')
        spend = node.spendassetauth(self.p2ah, {node.getnewpqaddress(): 1})
        self.mine()
        self.marks['spend_native_v4'] = node.getblockcount()
        self.spend_v4_txid = spend['txid']

        self.anchors_all()
        node.transfer('RIPKEY', 5, self.key_recipient)
        self.mine()
        self.marks['spend_held_key'] = node.getblockcount()
        self.anchors_all()
        node.transfer('RIPKEY/SUB', 5, self.key_recipient)
        self.mine()
        self.marks['spend_held_script'] = node.getblockcount()
        node.sendmany('', {self.p2ah: 9, self.key.split('|')[1]: 2})
        self.mine()
        node.spendassetauth(self.p2ah, {self.key_recipient: {'transfer': {'RIPKEY': 7}}})
        self.mine()
        self.marks['spend_held_p2ah'] = node.getblockcount()

        # Leave a coin of each native form unspent, for the wallet and index checks
        node.sendmany('', {self.native_v2: 4, self.native_v3: 5, self.p2ah: 6, self.p2ah_script: 6,
                           self.key.split('|')[1]: 2, self.key2.split('|')[1]: 2})
        self.mine()
        self.fund_pruned_wallet()
        self.mine(3)
        assert_equal(node.getmempoolinfo()['size'], 0)
        self.tip_height = node.getblockcount()
        self.tip_hash = node.getbestblockhash()
        self.log.info('Chain built at height %d', self.tip_height)

    def test_script_held_authority_return(self):
        """A token authorizing an issue must come back to the PQ script holding it. Each case has its own root,
        because a token that doesn't come back can't authorize anything afterwards."""
        node = self.node
        holder = self.script_dest

        def issue_sub(root):
            return node.issue(root + '/SUB', 5, self.key)[0]

        def issue_unique(root):
            return node.issueunique(root, ['TAG'], ['QmTqu3Lk3gmTsQVtjU7rYYM37EAW4xNmbuEAp2Mjr4AV7E'], self.key)[0]

        def issue_restricted(root):
            return node.issuerestrictedasset('$' + root, 5, '#RIPQUAL', self.key2)[0]

        def issue_reissue(root):
            return node.reissue(root, 5, holder)[0]

        for root, step in (('RIPSCRSUB', issue_sub), ('RIPSCRUNQ', issue_unique), ('RIPSCRRES', issue_restricted),
                           ('RIPSCRRE', issue_reissue)):
            node.issue(root, 100, holder)
            self.mine()
            self.assets += [root, root + '!']
            self.anchors_all()
            txid = self.attempt('authority_%s_refused' % root, step, root)
            self.mine()
            if txid is None:
                continue
            outs = [out['scriptPubKey']['hex'][:4] for out in node.getrawtransaction(txid, True)['vout']
                    if out['scriptPubKey'].get('asset', {}).get('name') == root + '!']
            kept = root + '!' in node.listmyassets(root + '!')
            self.log.info('  %s: owner token returned as %s, wallet still has it: %s', root, outs, kept)
            self.check('script_owner_token_lost_%s' % root, outs == ['5153'] and kept,
                       '%s: an owner token held at a PQ script came back as %s (wanted 5153), wallet has it: %s, tx %s' %
                       (step.__name__, outs, kept, txid))
        # A qualifier at a script, authorizing a sub-qualifier
        node.issuequalifierasset('#RIPSCRQ', 10, holder)
        self.mine()
        self.assets += ['#RIPSCRQ']
        self.anchors_all()
        txid = self.attempt('authority_subqualifier_refused', node.issuequalifierasset, '#RIPSCRQ/#SUB', 1, self.key)
        self.mine()
        if txid:
            outs = {out['scriptPubKey']['asset']['name']: out['scriptPubKey']['hex'][:4]
                    for out in node.getrawtransaction(txid[0], True)['vout'] if 'asset' in out['scriptPubKey']}
            self.log.info('  sub-qualifier outputs: %s', outs)
            self.check('script_qualifier_lost_by_subqualifier', outs.get('#RIPSCRQ') == '5153',
                       'a qualifier held at a PQ script came back as %s, tx %s' % (outs.get('#RIPSCRQ'), txid[0]))

    def spend_native(self, address, mark):
        node = self.node
        coin = self.coin_of(address)
        raw = node.createrawtransaction([{'txid': coin['txid'], 'vout': coin['vout']}],
                                        {node.getnewpqaddress(): coin['amount'] - Decimal('0.5')})
        signed = node.signrawtransaction(raw)
        assert_equal(signed['complete'], True)
        node.sendrawtransaction(signed['hex'])
        self.mine()
        self.marks[mark] = node.getblockcount()

    def check_pin_spend_refused(self, address):
        """A program holding assets has pins: RVN outputs tied to the assets paid there in the same transaction.
        A pin whose batch is still unspent is refused when spent by itself; ordinary RVN at the program is not."""
        node = self.node
        coins = node.listunspent(1, 9999999, [address])
        assert coins, 'no coin at ' + address
        refused = []
        for coin in coins:
            raw = node.createrawtransaction([{'txid': coin['txid'], 'vout': coin['vout']}],
                                            {node.getnewpqaddress(): coin['amount'] - Decimal('0.5')}) \
                if coin['amount'] > 1 else None
            if raw is None:
                # A pin carries no fee: pay it with a classical coin
                fee = next(u for u in node.listunspent() if u['amount'] > 2 and u['address'].startswith(('m', 'n'))
                           and 'asset' not in u)
                raw = node.createrawtransaction(
                    [{'txid': coin['txid'], 'vout': coin['vout']}, {'txid': fee['txid'], 'vout': fee['vout']}],
                    {node.getnewaddress(): fee['amount'] + coin['amount'] - Decimal('0.5')})
            signed = node.signrawtransaction(raw)
            assert_equal(signed['complete'], True)
            outcome = node.testmempoolaccept([signed['hex']])[0]
            if not outcome['allowed']:
                assert 'bad-pq-pin-spend' in outcome['reject-reason'], outcome
                assert coin['amount'] < Decimal('0.001'), ('ordinary RVN refused', coin, outcome)
                refused.append(signed['hex'])
        assert refused, 'no pin with a live batch at ' + address
        assert_raises_rpc_error(-26, 'bad-pq-pin-spend', node.sendrawtransaction, refused[0])

    def fund_pruned_wallet(self):
        """Give the pruned node's wallet coins of every form, in blocks it will later prune."""
        node, pruned = self.node, self.nodes[2]
        self.pruned_key = pruned.getnewpqassetaddress()
        self.pruned_script = pruned.addpqmultisigaddress(1, [pruned.getnewpqaddress()])
        node.issue('RIPPRUNE', 100, self.pruned_key)
        self.mine()
        self.assets += ['RIPPRUNE', 'RIPPRUNE!']
        self.anchors(self.pruned_key)
        sync_blocks([node, pruned], timeout=300)
        self.pruned_p2ah = pruned.addassetauthaddress(1, ['RIPPRUNE!'])['address']
        self.pruned_v2 = pruned.getnewpqaddress()
        self.pruned_classic = pruned.getnewaddress()
        node.sendmany('', {self.pruned_v2: 40, self.pruned_script['address']: 30, self.pruned_p2ah: 20,
                           self.pruned_key.split('|')[1]: 2, self.pruned_classic: 2000})
        self.mine()

    def check_observed_restrictions(self):
        """The recorded values must be right, not only stable."""
        node = self.node
        self.check('p2ah_freeze_recorded', node.checkaddressrestriction(self.p2ah, '$RIPKEY') is True,
                   'freeze on P2AH not visible')
        self.check('script_unfreeze_recorded',
                   node.checkaddressrestriction(self.script_dest.split('|')[0], '$RIPKEY') is False,
                   'script holder still frozen after unfreeze')
        self.check('p2ah_tag_recorded', node.checkaddresstag(self.p2ah, '#RIPQUAL') is True, 'P2AH tag missing')
        self.check('p2ah_untag_recorded', node.checkaddresstag(self.p2ah, '#RIPQUALB') is False, 'P2AH untag ignored')
        self.check('global_freeze_recorded', node.checkglobalrestriction('$RIPGLOB') is True, 'global freeze missing')
        self.check('verifier_change_recorded',
                   node.getverifierstring('$RIPGLOB').replace(' ', '') == 'RIPQUAL&RIPQUALB',
                   node.getverifierstring('$RIPGLOB'))

    # ------------------------------------------------------------------ block cache and index oracle
    def cache_blocks(self):
        """Blocks from the first new form on. The chain is fixed, so one read serves every oracle."""
        node = self.node
        self.blocks = {}
        for height in range(self.first_form_height, self.tip_height + 1):
            self.blocks[height] = node.getblock(node.getblockhash(height), 2)
        self.addresses = set()
        self.address_assets = {}
        self.outpoints = []
        self.form_counts = {}
        for block in self.blocks.values():
            for tx in block['tx']:
                for out in tx['vout']:
                    self.outpoints.append((tx['txid'], out['n']))
                    spk = out['scriptPubKey']
                    form = form_of(spk['hex'])
                    if form:
                        self.form_counts[form] = self.form_counts.get(form, 0) + 1
                        if form.startswith('held'):
                            twin = keyhash_to_p2pkh(bytes.fromhex(spk['hex'][6:46]))
                            self.addresses.add(twin)
                            if spk.get('asset'):
                                self.address_assets.setdefault(twin, set()).add(spk['asset']['name'])
                    if spk.get('type') != 'nulldata':
                        for address in spk.get('addresses', []):
                            self.addresses.add(address)
        self.addresses |= {self.p2ah, self.p2ah_script, self.chain_a, self.chain_b, self.chain_c, self.fund_p2ah,
                           self.key, self.key2, self.script_dest, self.key_recipient, self.miner_dest}
        self.addresses = sorted(self.addresses)
        for dest in (self.key, self.key2, self.script_dest, self.key_recipient, self.miner_dest):
            self.address_assets[dest] = self.address_assets.get(dest.split('|')[0], set())
        self.log.info('Forms on chain: %s; %d addresses, %d outpoints', self.form_counts,
                      len(self.addresses), len(self.outpoints))
        for form in list(NATIVE.values()) + list(HELD.values()):
            assert self.form_counts.get(form, 0) > 0, 'the chain has no ' + form

    def oracle(self, height):
        """Outputs of the new forms and what became of them, up to height, from the blocks alone."""
        created = {}
        for h in range(self.first_form_height, height + 1):
            for tx_index, tx in enumerate(self.blocks[h]['tx']):
                for out in tx['vout']:
                    spk = out['scriptPubKey']
                    form = form_of(spk['hex'])
                    # A schedule's rvnM or rvnE output carries a holder prefix but no asset or value to index
                    if not form or (form.startswith('held') and not spk.get('asset')):
                        continue
                    created[(tx['txid'], out['n'])] = {
                        'form': form, 'spk': spk, 'height': h, 'tx_index': tx_index, 'spent': None,
                        'asset': spk.get('asset'),
                        'satoshis': int(round(out['value'] * COIN))}
                if 'coinbase' in tx['vin'][0]:
                    continue
                for vin_index, vin in enumerate(tx['vin']):
                    spent = created.get((vin['txid'], vin['vout']))
                    if spent:
                        spent['spent'] = (tx['txid'], vin_index, h)
        return created

    @staticmethod
    def all_of(call, address, names):
        """An index RPC's answers for RVN and each named asset: without a name it returns RVN only."""
        found = rpc_value(call, {'addresses': [address]})
        if isinstance(found, dict):
            return found
        for name in sorted(names):
            more = rpc_value(call, {'addresses': [address], 'assetName': name})
            if isinstance(more, dict):
                return more
            found = found + more
        return found

    def index_key(self, entry):
        if entry['form'].startswith('held'):
            return keyhash_to_p2pkh(bytes.fromhex(entry['spk']['hex'][6:46]))
        return entry['spk']['addresses'][0]

    def check_index_against_chain(self, node, height, direction, spent_index=True):
        """The address and spent indexes hold exactly what the blocks up to height say."""
        created = self.oracle(height)
        by_address = {}
        for outpoint, entry in created.items():
            by_address.setdefault(self.index_key(entry), []).append((outpoint, entry))
        for address, entries in by_address.items():
            names = {entry['asset']['name'] for _, entry in entries if entry['asset']}
            utxos = self.all_of(node.getaddressutxos, address, names)
            deltas = self.all_of(node.getaddressdeltas, address, names)
            forms = {entry['form'] for _, entry in entries}
            refused = isinstance(utxos, dict)
            if refused or isinstance(deltas, dict):
                # Only the documented refusal of an unindexed form is expected
                documented = forms <= UNINDEXED_FORMS and all(
                    isinstance(r, dict) and r.get('rpc_error') == UNINDEXED_REFUSAL for r in (utxos, deltas))
                for form in forms:
                    self.check('index_rpc_refuses_%s' % form, documented, '%s: %s %s' % (address, utxos, deltas))
                continue
            have = {(u['txid'], u['outputIndex']): u for u in utxos}
            for outpoint, entry in entries:
                form = entry['form']
                name = entry['asset']['name'] if entry['asset'] else None
                unspent = entry['spent'] is None
                got = have.get(outpoint)
                self.check('%s_utxo_%s' % (form, direction), (got is not None) == unspent,
                           '%s %s:%d at height %d: unspent=%s, index says %s' %
                           (address, outpoint[0], outpoint[1], height, unspent, got))
                if got is not None and unspent:
                    amount = int(round(entry['asset']['amount'] * COIN)) if name else entry['satoshis']
                    self.check('%s_utxo_values_%s' % (form, direction),
                               got['satoshis'] == amount and got['height'] == entry['height'] and
                               got['script'] == entry['spk']['hex'] and got['assetName'] == (name or 'RVN'),
                               '%s against %s %s' % (got, amount, entry['height']))
                received = [d for d in deltas if d['txid'] == outpoint[0] and d['index'] == outpoint[1] and d['satoshis'] > 0]
                self.check('%s_delta_received_%s' % (form, direction), len(received) == 1,
                           '%s %s:%d: %s' % (address, outpoint[0], outpoint[1], received))
                if entry['spent']:
                    spend_tx, vin_index, spend_height = entry['spent']
                    gone = [d for d in deltas if d['txid'] == spend_tx and d['index'] == vin_index and d['satoshis'] < 0]
                    self.check('%s_delta_spent_%s' % (form, direction), len(gone) == 1,
                               '%s spend %s:%d: %s' % (address, spend_tx, vin_index, gone))
            for delta in deltas:
                # Nothing from a block above height may remain, whatever its form
                self.check('delta_above_height_%s' % direction, delta['height'] <= height,
                           '%s has delta %s at height %d' % (address, delta, height))

        if spent_index:
            # getspentinfo reports a mempool spend as height -1. A disconnected
            # block puts its transactions back in the mempool, so a coin the
            # oracle calls unspent can still have an unconfirmed spender.
            # A height of 0 or more is a chain-index row that disconnect failed
            # to erase. A mempool hit is returned before the chain row, so this
            # check cannot see a leftover row underneath it; feature_spentindex_reorg.py
            # clears the mempool and requires the chain row to be gone.
            mempool = set(node.getrawmempool())
            for outpoint, entry in created.items():
                info = rpc_value(node.getspentinfo, {'txid': outpoint[0], 'index': outpoint[1]})
                if entry['spent']:
                    self.check('%s_spentinfo_%s' % (entry['form'], direction),
                               not isinstance(info, dict) or info.get('txid') == entry['spent'][0],
                               '%s:%d expected %s, got %s' % (outpoint[0], outpoint[1], entry['spent'], info))
                    self.check('%s_spentinfo_%s' % (entry['form'], direction),
                               info.get('txid') == entry['spent'][0] and info.get('index') == entry['spent'][1] and
                               info.get('height') == entry['spent'][2],
                               '%s:%d expected %s, got %s' % (outpoint[0], outpoint[1], entry['spent'], info))
                else:
                    unconfirmed = (isinstance(info, dict) and info.get('height', 0) < 0
                                   and info.get('txid') in mempool)
                    self.check('spentinfo_unspent_coin_%s' % direction, 'rpc_error' in info or unconfirmed,
                               '%s %s:%d is unspent at height %d but getspentinfo says %s' %
                               (entry['form'], outpoint[0], outpoint[1], height, info))

    # ------------------------------------------------------------------ snapshots
    def snapshot(self, node, indexes=True, wallet=False):
        info = node.gettxoutsetinfo()
        snap = {'txoutset': {key: info[key] for key in ('height', 'bestblock', 'transactions', 'txouts',
                                                        'hash_serialized_2', 'total_amount')}}
        snap['listassets'] = node.listassets('*', True)
        snap['assetdata'] = {name: rpc_value(node.getassetdata, name) for name in self.assets}
        snap['tags'] = {}
        snap['restrictions'] = {}
        for holder in sorted(set(self.tagged + [self.p2ah, self.script_dest.split('|')[0], self.key.split('|')[0],
                                                self.key2.split('|')[0]])):
            snap['tags'][holder] = {q: rpc_value(node.checkaddresstag, holder, q) for q in ('#RIPQUAL', '#RIPQUALB')}
            snap['restrictions'][holder] = {r: rpc_value(node.checkaddressrestriction, holder, r)
                                            for r in ('$RIPKEY', '$RIPGLOB')}
            snap['tags'][holder]['list'] = rpc_value(node.listtagsforaddress, holder)
            snap['restrictions'][holder]['list'] = rpc_value(node.listaddressrestrictions, holder)
        snap['global'] = {r: rpc_value(node.checkglobalrestriction, r) for r in ('$RIPKEY', '$RIPGLOB')}
        snap['global']['list'] = rpc_value(node.listglobalrestrictions)
        snap['verifier'] = {r: rpc_value(node.getverifierstring, r) for r in ('$RIPKEY', '$RIPGLOB')}
        snap['tagged'] = {q: rpc_value(node.listaddressesfortag, q) for q in ('#RIPQUAL', '#RIPQUALB')}
        snap['accrual'] = {name: rpc_value(node.getmineableaccrual, name) for name in self.schedules}
        if indexes:
            snap['snapshot'] = rpc_value(node.getsnapshot, 'RIPKEY', self.reward_height)
            snap['byasset'] = {name: rpc_value(node.listaddressesbyasset, name) for name in self.assets}
            snap['byaddress'] = {}
            snap['utxos'] = {}
            snap['utxos_rvn'] = {}
            snap['balance'] = {}
            snap['deltas'] = {}
            for address in self.addresses:
                query = {'addresses': [address]}
                snap['byaddress'][address] = rpc_value(node.listassetbalancesbyaddress, address)
                names = self.address_assets.get(address, ())
                snap['utxos'][address] = rpc_value(node.getaddressutxos, {'addresses': [address], 'assetName': '*'})
                snap['utxos_rvn'][address] = rpc_value(node.getaddressutxos, query)
                snap['balance'][address] = rpc_value(node.getaddressbalance, query, True)
                snap['deltas'][address] = self.all_of(node.getaddressdeltas, address, names)
            snap['spent'] = {'%s:%d' % o: rpc_value(node.getspentinfo, {'txid': o[0], 'index': o[1]})
                             for o in self.outpoints}
        if wallet:
            snap['wallet'] = self.wallet_snapshot(node, [self.p2ah, self.p2ah_script, self.chain_a, self.chain_b,
                                                         self.chain_c, self.fund_p2ah],
                                                  [self.native_v2, self.native_v3, self.key.split('|')[1]])
        return snap

    @staticmethod
    def wallet_snapshot(node, p2ahs, addresses):
        snap = {'balance': node.getbalance(),
                'unspent': sorted((c['txid'], c['vout'], c['amount'], c['spendable'], c['solvable'])
                                  for c in node.listunspent(0)),
                'assets': node.listmyassets('*', True),
                'pqassets': sorted(str(a) for a in node.listpqassetaddresses()),
                # confirmations grow with every block mined in between, which isn't a change of state
                'p2ah': {a: strip_confirmations(rpc_value(node.listassetauthutxos, a)) for a in p2ahs},
                'p2ah_info': {a: rpc_value(node.getassetauthinfo, a) for a in p2ahs},
                'mine': {a: {k: v for k, v in node.validateaddress(a).items() if k in ('ismine', 'iswatchonly', 'iswitness')}
                         for a in addresses + p2ahs}}
        return snap

    def check_wallet_load(self, node, key):
        """Records the wallet couldn't read show up as a warning to the user, and force a rescan."""
        path = os.path.join(node.datadir, 'regtest', 'debug.log')
        with open(path, encoding='utf-8', errors='replace') as log:
            lines = [line.strip() for line in log if 'DB failed to Read Key Value' in line or 'Error reading wallet' in line]
        seen = self.wallet_errors_seen.get(node.index, 0)
        self.wallet_errors_seen[node.index] = len(lines)
        self.check('wallet_records_unreadable_after_%s' % key, len(lines) == seen,
                   '%d new errors, first: %s' % (len(lines) - seen, lines[seen] if len(lines) > seen else ''))

    def compare(self, baseline, node, key, indexes=True, wallet=False):
        if wallet:
            self.check_wallet_load(node, key)
        after = self.snapshot(node, indexes=indexes, wallet=wallet)
        # A baseline built without a section (chain_shared has no local reward snapshot, chain_only no
        # index-backed answers) doesn't compare it
        after = {k: v for k, v in after.items() if k in baseline}
        differences = diff(baseline, after)
        # Named apart, so that once seen it doesn't hide a different difference in later phases
        metadata = [d for d in differences if d.startswith('/listassets/') and
                    ('/block_height:' in d or '/blockhash:' in d)]
        differences = [d for d in differences if d not in metadata]
        self.check('listassets_block_metadata_changed_by_' + key, not metadata,
                   '%d differences, first: %s' % (len(metadata), '; '.join(metadata[:4])))
        # By section: an index that drifted and a UTXO set that drifted are very different findings
        sections = {}
        for difference in differences:
            sections.setdefault(difference.split('/')[1].split(':')[0], []).append(difference)
        for section, found in sorted(sections.items()):
            self.check('state_changed_by_%s/%s' % (key, section), False,
                       '%d differences, first: %s' % (len(found), '; '.join(found[:3])))
        if not differences:
            self.log.info('  equal after %s', key)
        return not differences

    def wait_for_tip(self, node, tip_hash=None, timeout=600):
        tip_hash = tip_hash or self.tip_hash

        def done():
            try:
                return node.getbestblockhash() == tip_hash
            except JSONRPCException:
                return False
        wait_until(done, timeout=timeout, err_msg='node never reached the tip')

    def node_restart(self, index, args):
        self.stop_node(index)
        self.start_node(index, args)

    def wipe(self, index):
        path = os.path.join(self.nodes[index].datadir, 'regtest')
        for item in os.listdir(path):
            if item not in ('wallet.dat',):
                target = os.path.join(path, item)
                if os.path.isdir(target):
                    shutil.rmtree(target)
                else:
                    os.remove(target)

    def kill(self, index):
        """SIGKILL. Nothing gets to flush."""
        node = self.nodes[index]
        node.process.kill()
        node.process.wait(60)
        node.running = False
        node.process = None
        node.rpc_connected = False
        node.rpc = None
        node.url = None

    def wait_for_exit(self, index, timeout=60):
        node = self.nodes[index]
        node.process.wait(timeout)
        node.running = False
        node.process = None
        node.rpc_connected = False
        node.rpc = None
        node.url = None

    # ------------------------------------------------------------------ the test
    def run_test(self):
        self.failures = {}
        self.notes = []
        self.synced = self.nodes[:3]
        self.wallet_errors_seen = {}
        self.phase = 'build'
        config = configparser.ConfigParser()
        config.read_file(open(os.path.join(os.path.dirname(os.path.realpath(__file__)), '..', 'config.ini')))
        test_util.x16r_hash_cmd = os.path.normpath(os.path.join(
            config['environment']['BUILDDIR'], 'src', 'test', 'test_raven_hash' + config['environment']['EXEEXT']))
        self.stop_node(3)

        self.build_chain()
        self.cache_blocks()

        self.phase = 'baseline'
        self.log.info('Index against the blocks, on connect')
        self.check_index_against_chain(self.node, self.tip_height, 'connect')
        self.test_index_rpc_shapes()
        # A refused address answers the same every time, so a few are enough. If the RPCs learn these forms,
        # every address comes back into the snapshot by itself.
        refused = [a for a in self.addresses if 'rpc_error' in rpc_value(self.node.getaddressutxos, {'addresses': [a]})]
        self.addresses = [a for a in self.addresses if a not in refused[3:]]
        self.log.info('%d addresses in the snapshot, %d refused by the index RPCs', len(self.addresses), len(refused))
        self.baseline = self.snapshot(self.node, wallet=True)
        self.check('baseline_assets_present', self.baseline['byasset']['RIPKEY'] != {}, 'no holders')
        self.chain_baseline = {k: v for k, v in self.baseline.items() if k != 'wallet'}
        # requestsnapshot writes a local database. A node that only synced the
        # chain never captured it, so getsnapshot is null there by design.
        self.chain_shared = {k: v for k, v in self.chain_baseline.items() if k != 'snapshot'}
        for name in self.schedules:
            self.check('baseline_accrual_' + name, 'rpc_error' not in self.baseline['accrual'][name],
                       self.baseline['accrual'][name])

        for name, step in (('restart', self.test_restart),
                           ('reindex', self.test_reindex),
                           ('reindex_chainstate', self.test_reindex_chainstate),
                           ('verifychain', self.test_verifychain),
                           ('deep_reorg', self.test_deep_reorg),
                           ('form_reorgs', self.test_form_reorgs),
                           ('kill_during_reorg', self.test_kill_during_reorg),
                           ('kill_sync', self.test_kill_during_sync),
                           ('kill_reindex', self.test_kill_during_reindex),
                           ('dbcrash', self.test_dbcrash),
                           ('coins_flush_gap', self.test_coins_flush_gap),
                           ('index_enable', self.test_enable_indexes),
                           ('wallet', self.test_wallet_recovery),
                           ('prune', self.test_pruned)):
            self.phase = name
            self.log.info('=== %s', name)
            started = time.time()
            self.attempt('phase_%s_raised' % name, step)
            # A phase that left a node down mustn't take the later phases with it
            for index in (0, 2):
                if not self.alive(index):
                    self.log.info('  restarting node %d after %s', index, name)
                    self.attempt('restart_node%d_after_%s' % (index, name), self.start_node, index, self.extra_args[index])
                    if self.alive(index) and self.alive(0):
                        connect_nodes_bi(self.nodes, 0, index)
            self.log.info('=== %s took %ds', name, time.time() - started)

        self.phase = 'end'
        for note in self.notes:
            self.log.info('NOTE: %s', note)
        known = {key: entry for key, entry in self.failures.items() if self.is_known(key, entry)}
        for key, entry in sorted(known.items()):
            self.log.warning('KNOWN ISSUE [%s] x%d (%s): %s', key, entry['count'], ','.join(entry['phases']),
                             entry['detail'][:300])
        if known:
            self.log.warning('%d known findings (see KNOWN_ISSUES), not failing on them', len(known))
        failures = {key: entry for key, entry in self.failures.items() if key not in known}
        if failures:
            lines = ['[%s] x%d (%s): %s' % (key, entry['count'], ','.join(entry['phases']), entry['detail'])
                     for key, entry in sorted(failures.items())]
            raise AssertionError('%d findings:\n%s' % (len(lines), '\n'.join(lines)))

    @staticmethod
    def is_known(key, entry):
        """Findings that predate the PQ pin work and are tracked separately (KNOWN_ISSUES)."""
        if key == 'wallet_start_with_salvagewallet':
            return True
        # Address/spent index damage after SIGKILL during a reorg, and what it changes in the snapshot.
        # A phase that raised, or a kill that missed the reorg, is still a real failure.
        return (entry['phases'] == ['kill_during_reorg'] and
                key not in ('phase_kill_during_reorg_raised', 'kill_landed_inside_disconnect',
                            'kill_landed_inside_connect'))

    def test_index_rpc_shapes(self):
        """What the index RPCs can represent, form by form, and their positive controls."""
        node = self.node
        self.log.info('Spelling a query for each holder form')
        classic = node.getnewaddress()
        self.check('control_classic_query', isinstance(rpc_value(node.getaddressutxos, {'addresses': [classic]}), list),
                   'a classical query failed')
        for label, address in (('native_v2', self.native_v2), ('native_v3', self.native_v3)):
            # Documented limitation: no index entry, so a clear refusal rather than an empty answer
            for rpc in ('getaddressutxos', 'getaddressbalance', 'getaddressdeltas', 'getaddresstxids',
                        'getaddressmempool'):
                self.attempt('%s_refuses_%s' % (rpc, label), assert_raises_rpc_error, -5, UNINDEXED_REFUSAL,
                             getattr(node, rpc), {'addresses': [address]})
        for label, address in (('native_v4', self.p2ah),):
            got = rpc_value(node.getaddressutxos, {'addresses': [address]})
            self.log.info('  %s %s: %.200s', label, address, got)
            self.check('getaddressutxos_accepts_%s' % label, isinstance(got, list), '%s: %s' % (address, got))
            self.check('getaddressutxos_has_%s' % label, isinstance(got, list) and len(got) > 0,
                       '%s has unspent RVN but the index shows %s' % (address, got))
            balance = rpc_value(node.getaddressbalance, {'addresses': [address]})
            self.check('getaddressbalance_has_%s' % label, isinstance(balance, dict) and balance.get('balance', 0) > 0,
                       '%s: %s' % (address, balance))
            if isinstance(got, list) and got:
                self.check('getaddressutxos_labels_%s' % label, got[0]['address'] == address,
                           'queried %s, entry is labelled %s' % (address, got[0]['address']))
            mempool = rpc_value(node.getaddressmempool, {'addresses': [address]})
            self.check('getaddressmempool_accepts_%s' % label, isinstance(mempool, list), '%s: %s' % (address, mempool))
        for label, dest in (('held_key', self.key), ('held_script', self.script_dest), ('held_p2ah', self.p2ah)):
            got = rpc_value(node.getaddressutxos, {'addresses': [dest], 'assetName': 'RIPKEY'})
            self.log.info('  %s %s: %.200s', label, dest, got)
            self.check('getaddressutxos_accepts_%s' % label, isinstance(got, list), '%s: %s' % (dest, got))
            self.check('getaddressutxos_has_%s' % label, isinstance(got, list) and len(got) > 0,
                       '%s holds RIPKEY but the index shows %s' % (dest, got))
            if isinstance(got, list):
                prefixes = {u['script'][:4] for u in got}
                expected = {'held_key': {'5151'}, 'held_script': {'5153'}, 'held_p2ah': {'5154'}}[label]
                self.check('getaddressutxos_only_own_form_%s' % label, prefixes <= expected,
                           '%s returned scripts %s' % (dest, prefixes))
        self.log.info('listaddressesbyasset RIPKEY: %s', self.node.listaddressesbyasset('RIPKEY'))
        for name in ('RIPKEY', '$RIPKEY', '&RIPMINEA', '&RIPMINEB', '&RIPMINEC'):
            self.log.info('  %s: %s', name, self.node.listaddressesbyasset(name))

    def test_restart(self):
        self.node_restart(0, FULL_ARGS)
        self.compare(self.baseline, self.node, 'clean_restart', wallet=True)
        self.check_index_against_chain(self.node, self.tip_height, 'restart')

    def test_reindex(self):
        self.node_restart(0, FULL_ARGS + ['-reindex'])
        self.wait_for_tip(self.node)
        self.compare(self.baseline, self.node, 'reindex', wallet=True)
        self.check_index_against_chain(self.node, self.tip_height, 'reindex')

    def test_reindex_chainstate(self):
        self.node_restart(0, FULL_ARGS + ['-reindex-chainstate'])
        self.wait_for_tip(self.node)
        self.compare(self.baseline, self.node, 'reindex_chainstate', wallet=True)
        self.node_restart(0, FULL_ARGS)
        self.compare(self.baseline, self.node, 'restart_after_reindex_chainstate', wallet=True)

    def test_verifychain(self):
        for level in (0, 1, 2, 3, 4):
            ok = self.attempt('verifychain_%d_raised' % level, self.node.verifychain, level, 0)
            self.check('verifychain_%d' % level, ok is True, 'verifychain %d 0 returned %s' % (level, ok))
        self.compare(self.baseline, self.node, 'verifychain', wallet=True)
        # verifychain must not have left anything behind that only a restart shows
        self.node_restart(0, FULL_ARGS)
        self.compare(self.baseline, self.node, 'restart_after_verifychain', wallet=True)

    def test_deep_reorg(self):
        node = self.node
        target = self.activation_height - 2
        self.log.info('Invalidating height %d, before pq_assets went active', target)
        block = node.getblockhash(target)
        node.invalidateblock(block)
        assert_equal(node.getblockcount(), target - 1)
        forks = node.getblockchaininfo()['bip9_softforks']
        self.check('deep_reorg_deactivates_pq', forks['pq_assets']['status'] != 'active', forks['pq_assets'])
        self.check_nothing_left('deep_reorg')
        node.reconsiderblock(block)
        self.wait_for_tip(node)
        wait_until(lambda: node.getmempoolinfo()['size'] == 0, timeout=120, err_msg='mempool did not drain')
        self.compare(self.baseline, node, 'deep_reorg', wallet=True)
        self.check_index_against_chain(node, self.tip_height, 'deep_reorg_back')
        self.node_restart(0, FULL_ARGS)
        self.compare(self.baseline, node, 'restart_after_deep_reorg', wallet=True)

    def check_nothing_left(self, key):
        """With every new form disconnected, nothing about them may remain."""
        node = self.node
        for name in self.assets[2:]:
            data = rpc_value(node.getassetdata, name)
            self.check('%s_asset_remains' % key, data is None or 'rpc_error' in data, '%s: %s' % (name, data))
            holders = rpc_value(node.listaddressesbyasset, name)
            self.check('%s_holders_remain' % key, holders == {} or 'rpc_error' in holders, '%s: %s' % (name, holders))
        for name in self.schedules:
            accrual = rpc_value(node.getmineableaccrual, name)
            self.check('%s_schedule_remains' % key, 'rpc_error' in accrual, '%s: %s' % (name, accrual))
        holder_id = self.script_dest.split('|')[0]
        for holder in (self.p2ah, holder_id):
            self.check('%s_tag_remains' % key, rpc_value(node.checkaddresstag, holder, '#RIPQUAL') is not True, holder)
        self.check('%s_freeze_remains' % key, rpc_value(node.checkaddressrestriction, self.p2ah, '$RIPKEY') is not True,
                   self.p2ah)
        self.check('%s_global_freeze_remains' % key, rpc_value(node.checkglobalrestriction, '$RIPGLOB') is not True, '')
        for address in self.addresses:
            utxos = rpc_value(node.getaddressutxos, {'addresses': [address], 'assetName': '*'})
            if isinstance(utxos, list):
                self.check('%s_utxos_remain' % key, utxos == [], '%s: %.300s' % (address, utxos))
            deltas = self.all_of(node.getaddressdeltas, address, self.address_assets.get(address, ()))
            if isinstance(deltas, list):
                self.check('%s_deltas_remain' % key, deltas == [], '%s: %.300s' % (address, deltas))
        stale = [o for o in self.outpoints if 'rpc_error' not in rpc_value(node.getspentinfo, {'txid': o[0], 'index': o[1]})]
        self.check('%s_spentinfo_remains' % key, not stale, '%d of %d outpoints still report a spender, for example %s' %
                   (len(stale), len(self.outpoints), stale[:2]))

    def test_form_reorgs(self):
        """Undo the block spending each form: its coin must come back in every index."""
        node = self.node
        for mark in ('spend_native_v2', 'spend_native_v3', 'spend_native_v4', 'spend_held_key', 'spend_held_script',
                     'spend_held_p2ah', 'claim_spent', 'first_mineable_claims'):
            height = self.marks[mark]
            self.log.info('Undoing %s at height %d', mark, height)
            block = node.getblockhash(height)
            node.invalidateblock(block)
            assert_equal(node.getblockcount(), height - 1)
            self.check_index_against_chain(node, height - 1, 'disconnect')
            node.reconsiderblock(block)
            self.wait_for_tip(node)
            wait_until(lambda: node.getmempoolinfo()['size'] == 0, timeout=120, err_msg='mempool did not drain')
            self.check_index_against_chain(node, self.tip_height, 'reconnect')
        self.compare(self.baseline, node, 'form_reorgs', wallet=True)

    def test_kill_during_reorg(self):
        """SIGKILL while a long reorg connects and disconnects blocks, on the node with the wallet."""
        node = self.node
        block = node.getblockhash(self.first_form_height)

        def background(call, *args):
            def run():
                try:
                    call(*args)
                except Exception:  # pylint: disable=broad-except
                    pass  # the connection dies with the node
            thread = threading.Thread(target=run)
            thread.start()
            return thread

        total = self.tip_height - self.first_form_height + 1

        def back_to_tip():
            """After a kill that missed: a clean index at the full tip, nothing in the mempool."""
            self.start_node(0, FULL_ARGS + ['-reindex'])
            self.wait_for_tip(self.node)
            wait_until(lambda: self.node.getmempoolinfo()['size'] == 0, timeout=120, err_msg='mempool did not drain')

        def kill_inside(call, delay, restore):
            """Kill node 0 while call(block) moves the tip. Speed differs per machine, so when the kill
            lands before the reorg starts or after it ends, restore the start state and retry with a
            longer or shorter delay. Returns the blocks moved before the last kill."""
            moved = 0
            for _ in range(6):
                node = self.node
                # invalidateblock and reconsiderblock hold cs_main, so RPC can't watch them. Time the kill,
                # and read how far the reorg got from the log.
                offset = self.log_size(node)
                thread = background(getattr(node, call), block)
                time.sleep(delay)
                self.kill(0)
                thread.join()
                moved = self.tips_logged(node, offset)
                self.log.info('  %s: moved %d of %d blocks before the kill (delay %.3fs)', call, moved, total, delay)
                if 0 < moved < total:
                    break
                restore()
                delay = delay / 2.5 if moved >= total else delay * 1.6
            return moved

        self.log.info('Killing during the disconnect side')
        self.node_restart(0, FULL_ARGS)
        # disconnecting is fast: all 315 blocks go in well under 0.4s
        moved = kill_inside('invalidateblock', 0.1, back_to_tip)
        self.check('kill_landed_inside_disconnect', 0 < moved < total,
                   'moved %d blocks, so the kill missed the reorg' % moved)
        self.start_node(0, FULL_ARGS)
        node = self.node
        restarted = node.getblockcount()
        self.log.info('  restarted at height %d', restarted)
        # The invalid mark may or may not have been flushed
        node.reconsiderblock(block)
        self.wait_for_tip(node)
        wait_until(lambda: node.getmempoolinfo()['size'] == 0, timeout=120, err_msg='mempool did not drain')
        self.compare(self.baseline, node, 'kill_during_disconnect', wallet=True)
        self.check_index_against_chain(node, self.tip_height, 'after_kill_during_disconnect')
        # Later phases need a sound index. Rebuild it if this exposed damage.
        self.node_restart(0, FULL_ARGS + ['-reindex'])
        self.wait_for_tip(self.node)
        self.compare(self.baseline, self.node, 'reindex_repairs_after_kill', wallet=True)
        node = self.node

        self.log.info('Killing during the connect side')
        node.invalidateblock(block)
        assert_equal(node.getblockcount(), self.first_form_height - 1)

        def back_to_invalidated():
            back_to_tip()
            self.node.invalidateblock(block)
            assert_equal(self.node.getblockcount(), self.first_form_height - 1)

        moved = kill_inside('reconsiderblock', 0.4, back_to_invalidated)
        self.check('kill_landed_inside_connect', 0 < moved < total,
                   'moved %d blocks, so the kill missed the reorg' % moved)
        self.start_node(0, FULL_ARGS)
        node = self.node
        self.log.info('  restarted at height %d', node.getblockcount())
        node.reconsiderblock(block)
        self.wait_for_tip(node)
        wait_until(lambda: node.getmempoolinfo()['size'] == 0, timeout=120, err_msg='mempool did not drain')
        self.compare(self.baseline, node, 'kill_during_connect', wallet=True)
        self.check_index_against_chain(node, self.tip_height, 'after_kill_during_connect')

    @staticmethod
    def log_size(node):
        return os.path.getsize(os.path.join(node.datadir, 'regtest', 'debug.log'))

    @staticmethod
    def tips_logged(node, offset):
        """UpdateTip lines since a log offset, to show a kill landed inside the reorg."""
        with open(os.path.join(node.datadir, 'regtest', 'debug.log'), 'rb') as log:
            log.seek(offset)
            return log.read().count(b'UpdateTip')

    def fresh_victim(self, args=None):
        """Node 3 from an empty datadir."""
        victim = self.nodes[3]
        if victim.running:
            self.stop_node(3)
        self.wipe(3)
        self.start_node(3, args or FULL_ARGS)
        return victim

    def test_kill_during_sync(self):
        """SIGKILL during block connect on a syncing node, repeatedly, through the new forms."""
        victim = self.fresh_victim()
        step = max(1, (self.tip_height - self.first_form_height) // 6)
        for target in range(self.first_form_height + step, self.tip_height, step):
            connect_nodes(victim, 0)
            wait_until(lambda: victim.getblockcount() >= target, timeout=300,
                       err_msg='victim stuck below %d' % target)
            at = victim.getblockcount()
            self.kill(3)
            self.start_node(3, FULL_ARGS)
            restarted = victim.getblockcount()
            self.log.info('  killed at about %d, restarted at %d', at, restarted)
            if restarted >= self.first_form_height:
                self.check_index_after_crash(victim, restarted)
        connect_nodes(victim, 0)
        self.wait_for_tip(victim)
        self.compare(self.chain_shared, victim, 'kill_during_sync')
        self.check_index_against_chain(victim, self.tip_height, 'after_kill_during_sync')

    def check_index_after_crash(self, victim, height):
        """A recovered node lower than its crash height may hold index entries from above its tip."""
        created = self.oracle(height)
        for address in {self.index_key(entry) for entry in created.values()}:
            utxos = rpc_value(victim.getaddressutxos, {'addresses': [address], 'assetName': '*'})
            if not isinstance(utxos, list):
                continue
            for utxo in utxos:
                if utxo['height'] > height:
                    self.note('After SIGKILL the address index serves entries above the chain tip until the node '
                              'catches up: tip %d, entry at %d for %s' % (height, utxo['height'], address))
                    return

    def test_kill_during_reindex(self):
        victim = self.nodes[3]
        for delay in (0.5, 1.5, 3):
            self.stop_node(3)
            self.start_node(3, FULL_ARGS + ['-reindex'])
            time.sleep(delay)
            at = victim.getblockcount()
            self.kill(3)
            self.log.info('  killed reindex at height %d', at)
            # Without -reindex: an interrupted reindex has to resume by itself
            self.start_node(3, FULL_ARGS)
            self.wait_for_tip(victim)
            self.compare(self.chain_shared, victim, 'kill_during_reindex')
        self.check_index_against_chain(victim, self.tip_height, 'after_kill_during_reindex')

    def test_dbcrash(self):
        """-dbcrashratio tears the chainstate flush apart, so startup has to replay (see feature_dbcrash.py)."""
        crash_args = FULL_ARGS + ['-dbcrashratio=12', '-dbbatchsize=400', '-dbcache=4']
        victim = self.fresh_victim()
        node = self.node
        connect_nodes(victim, 0)
        wait_until(lambda: victim.getblockcount() >= self.first_form_height - 1, timeout=300,
                   err_msg='victim never synced to the first form')
        self.stop_node(3)
        victim_tip = None

        def start_until_up():
            for _ in range(200):
                try:
                    self.start_node(3, crash_args)
                    return victim.getblockcount()
                except AssertionError as e:
                    # -dbcrashratio exits during startup too
                    if 'exited' not in str(e):
                        raise
                    victim.running = False
                    victim.process = None
                    self.crashes += 1
            raise AssertionError('never came back up under -dbcrashratio')

        self.crashes = 0
        victim_tip = start_until_up()
        height = victim_tip + 1
        while height <= self.tip_height:
            raw = node.getblock(node.getblockhash(height), 0)
            alive = True
            try:
                victim.submitblock(raw)
                if height % 3 == 0:
                    victim.gettxoutsetinfo()  # forces a flush, which is where it can crash
            except (OSError, IOError, JSONRPCException, ConnectionError, AssertionError) as e:
                alive = isinstance(e, JSONRPCException) and e.error.get('code') not in (-28,)
            except Exception:  # pylint: disable=broad-except
                alive = False
            if not alive or victim.process.poll() is not None:
                self.crashes += 1
                try:
                    self.wait_for_exit(3, 30)
                except Exception:  # pylint: disable=broad-except
                    self.kill(3)
                height = start_until_up() + 1
                continue
            height = victim.getblockcount() + 1
        self.log.info('  %d crashes under -dbcrashratio', self.crashes)
        self.check('dbcrash_actually_crashed', self.crashes > 0, 'no crash happened, so nothing was tested')
        self.stop_node(3)
        self.start_node(3, FULL_ARGS)
        self.wait_for_tip(victim)
        self.compare(self.chain_shared, victim, 'dbcrash')
        self.check_index_against_chain(victim, self.tip_height, 'after_dbcrash')

    def test_coins_flush_gap(self):
        """Exit between the coins flush and the asset and mineable flush, at a block changing all of them."""
        node = self.node
        for mark in ('first_mineable_claims', 'spend_held_p2ah'):
            height = self.marks[mark]
            args = FULL_ARGS + ['-dbcrashaftercoinsflushheight=%d' % height]
            victim = self.fresh_victim(args)
            # Feed blocks by hand: synced over P2P it would run past the height before the flush is forced
            submitted = victim.getblockcount()
            while submitted < height - 1:
                submitted += 1
                victim.submitblock(node.getblock(node.getblockhash(submitted), 0))
            assert_equal(victim.getblockcount(), height - 1)
            self.stop_node(3)
            self.start_node(3, args)
            submitted = victim.getblockcount()
            died = False
            try:
                while submitted < height:
                    submitted += 1
                    victim.submitblock(node.getblock(node.getblockhash(submitted), 0))
                victim.gettxoutsetinfo()
            except Exception:  # pylint: disable=broad-except
                died = True
            if not died:
                time.sleep(1)
                died = victim.process.poll() is not None
            self.check('coins_flush_gap_fired_%s' % mark, died, 'the node did not exit at height %d' % height)
            if died:
                self.wait_for_exit(3, 30)
            else:
                self.stop_node(3)
            self.start_node(3, FULL_ARGS)
            connect_nodes(victim, 0)
            self.wait_for_tip(victim)
            self.compare(self.chain_shared, victim, 'coins_flush_gap_' + mark)
            self.check_index_against_chain(victim, self.tip_height, 'after_coins_flush_gap')

    def test_enable_indexes(self):
        """A node run without indexes turns them on with -reindex, and gets the same answers."""
        other = self.nodes[1]
        connect_nodes(other, 0)
        self.wait_for_tip(other)
        # listaddressesfortag reads the qualifier->address index, which is only written with -assetindex
        chain_only = {k: v for k, v in self.chain_shared.items()
                      if k not in ('byasset', 'byaddress', 'utxos', 'utxos_rvn', 'balance', 'deltas', 'spent', 'tagged')}
        self.compare(chain_only, other, 'no_index_node', indexes=False)
        assert_raises_rpc_error(-5, 'No information available', other.getaddressutxos, {'addresses': [self.p2ah]})
        self.stop_node(1)
        # Refused without a reindex: the flag has to be earned by rebuilding
        self.assert_start_raises_init_error(1, BASE_ARGS + INDEX_ARGS, 'You need to rebuild the database')
        self.start_node(1, BASE_ARGS + INDEX_ARGS + ['-reindex'])
        self.wait_for_tip(other)
        self.compare(self.chain_shared, other, 'indexes_enabled_by_reindex')
        self.check_index_against_chain(other, self.tip_height, 'after_enable')
        self.node_restart(1, BASE_ARGS + INDEX_ARGS)
        self.compare(self.chain_shared, other, 'restart_after_enabling_indexes')

    # ------------------------------------------------------------------ wallets
    def spend_each_form(self, key):
        """Spendability, not only presence. Each spend is confirmed on chain."""
        node = self.node
        recipient = node.getnewpqassetaddress()

        def held(asset, source):
            def run():
                self.anchors_all()
                # From the holder named, so coin selection can't pick a coin at a holder with no anchor
                # (an earlier recipient of this same asset)
                txid = node.transferfromaddress(asset, source, 1, recipient)[0]
                self.mine()
                return node.gettransaction(txid)['confirmations'] > 0
            return run

        def p2ah():
            node.sendmany('', {self.p2ah: 3, self.key.split('|')[1]: 2})
            self.mine()
            spend = node.spendassetauth(self.p2ah, {recipient: {'transfer': {'RIPKEY': 1}}})
            self.mine()
            return node.gettransaction(spend['txid'])['confirmations'] > 0

        def p2ah_native():
            node.sendmany('', {self.p2ah_script: 3, self.script['address']: 2})
            self.mine()
            spend = node.spendassetauth(self.p2ah_script, {node.getnewpqaddress(): 1})
            self.mine()
            return node.gettransaction(spend['txid'])['confirmations'] > 0

        def native(address):
            def run():
                node.sendtoaddress(address, 3)
                self.mine()
                coin = self.coin_of(address)
                raw = node.createrawtransaction([{'txid': coin['txid'], 'vout': coin['vout']}],
                                                {node.getnewaddress(): coin['amount'] - Decimal('0.5')})
                signed = node.signrawtransaction(raw)
                assert_equal(signed['complete'], True)
                node.sendrawtransaction(signed['hex'])
                self.mine()
                return True
            return run

        for label, step in (('key_held', held('RIPSCR', self.key2)), ('script_held', held('RIPKEY/SUB', self.script_dest)),
                            ('p2ah_held', p2ah),
                            ('p2ah_native', p2ah_native), ('native_v2', native(self.native_v2)),
                            ('native_v3', native(self.native_v3))):
            result = self.attempt('spend_%s_after_%s' % (label, key), step)
            self.check('spend_%s_after_%s' % (label, key), result is True, 'no confirmed spend: %s' % result)
            if result:
                self.log.info('  spent %s after %s', label, key)

    def wallet_state(self):
        return self.wallet_snapshot(self.node, [self.p2ah, self.p2ah_script, self.chain_a, self.chain_b, self.chain_c,
                                                self.fund_p2ah],
                                    [self.native_v2, self.native_v3, self.key.split('|')[1]])

    def wallet_path(self):
        return os.path.join(self.node.datadir, 'regtest', 'wallet.dat')

    def test_wallet_recovery(self):
        """PQ keys, witness scripts and P2AH preimages through restart, -salvagewallet and -zapwallettxes."""
        node = self.node
        connect_nodes_bi(self.nodes, 0, 1)
        connect_nodes_bi(self.nodes, 0, 2)
        self.spend_each_form('nothing')  # positive control: all of it works before any recovery

        for key, args in (('restart', []), ('salvagewallet', ['-salvagewallet']),
                          ('zapwallettxes_1', ['-zapwallettxes=1']), ('zapwallettxes_2', ['-zapwallettxes=2'])):
            self.log.info('Wallet through %s', key)
            sync_blocks(self.nodes[:3], timeout=300)
            before = self.wallet_state()
            self.stop_node(0)
            saved = self.wallet_path() + '.before-' + key
            shutil.copyfile(self.wallet_path(), saved)
            started = self.attempt('wallet_start_with_%s' % key, self.start_node, 0, FULL_ARGS + args)
            if not self.alive(0):
                # The recovery option itself failed: carry on from the saved wallet
                self.check('wallet_start_with_%s' % key, False, 'ravend did not start with %s: %s' % (args, started))
                shutil.copyfile(saved, self.wallet_path())
                self.start_node(0, FULL_ARGS)
                connect_nodes_bi(self.nodes, 0, 1)
                connect_nodes_bi(self.nodes, 0, 2)
                continue
            connect_nodes_bi(self.nodes, 0, 1)
            connect_nodes_bi(self.nodes, 0, 2)
            after = self.wallet_state()
            differences = diff(before, after)
            self.check('wallet_state_changed_by_%s' % key, not differences,
                       '%d differences, first: %s' % (len(differences), '; '.join(differences[:5])))
            # Records the salvage filter might drop, named so a loss is attributed
            script_info = self.node.validateaddress(self.script['address'])
            self.check('witness_script_lost_by_%s' % key, script_info.get('ismine') is True, script_info)
            for address in (self.p2ah, self.p2ah_script, self.chain_c):
                info = rpc_value(self.node.getassetauthinfo, address)
                self.check('p2ah_preimage_lost_by_%s' % key, info.get('known') is True, '%s: %s' % (address, info))
            self.spend_each_form(key)
            if differences:
                # Carry on from the wallet as it was, so one loss doesn't mask later findings
                self.stop_node(0)
                shutil.copyfile(saved, self.wallet_path())
                self.start_node(0, FULL_ARGS + ['-rescan'])
                connect_nodes_bi(self.nodes, 0, 1)
                connect_nodes_bi(self.nodes, 0, 2)
        del node

    # ------------------------------------------------------------------ pruning
    def large_blocks(self, megabytes):
        """Fill block files with large OP_RETURN transactions, so old ones can be pruned."""
        node = self.node
        big = b'\x6a\x4d\x00\x02' + b'\x01' * 512
        written = 0
        # Each transaction is about 945 kB: the relay floor (0.01 RVN/kB) needs about 9.5 RVN of fee
        fee = Decimal('12')
        coins = sorted((c for c in node.listunspent() if c['amount'] > fee + 1 and c['address'].startswith(('m', 'n'))),
                       key=lambda c: c['amount'])
        self.log.info('  %d coins to carry %d MB', len(coins), megabytes)
        while written < megabytes * 1024 * 1024:
            for _ in range(7):
                coin = coins.pop()
                raw = node.createrawtransaction([{'txid': coin['txid'], 'vout': coin['vout']}],
                                                {node.getnewaddress(): coin['amount'] - fee})
                tx = from_hex(CTransaction(), raw)
                tx.vout = tx.vout + [CTxOut(0, big)] * 1800
                signed = node.signrawtransaction(tx.serialize_with_witness().hex())
                node.sendrawtransaction(signed['hex'], True)
                written += 1800 * 525
            while node.getmempoolinfo()['size']:
                node.generate(1)
            sync_blocks(self.synced, timeout=600)

    def test_pruned(self):
        node, pruned = self.node, self.nodes[2]
        self.stop_node(1)  # neither is needed again, and this saves copies of the large blocks
        if self.nodes[3].running:
            self.stop_node(3)
        self.synced = [node, pruned]
        self.node_restart(0, FULL_ARGS + ['-blockmaxweight=32000000', '-blockmaxsize=8000000'])
        node = self.node
        connect_nodes_bi(self.nodes, 0, 2)
        sync_blocks([node, pruned], timeout=300)
        self.pruned_pre_wallet = pruned.datadir + '/wallet-before-prune.dat'

        p2ahs = [self.pruned_p2ah]
        addresses = [self.pruned_v2, self.pruned_script['address'], self.pruned_key.split('|')[1], self.pruned_classic]

        self.log.info('Saving the old wallet of the pruned node, then pruning the new forms away')
        self.stop_node(2)
        shutil.copyfile(os.path.join(pruned.datadir, 'regtest', 'wallet.dat'), self.pruned_pre_wallet)
        self.start_node(2, PRUNE_ARGS)
        connect_nodes_bi(self.nodes, 0, 2)
        self.nodes[2].sendtoaddress(self.nodes[2].getnewaddress(), 1)  # moves the wallet past the saved copy
        sync_blocks([node, pruned], timeout=300)
        self.mine_for_pruned(1)
        before = self.wallet_snapshot(pruned, p2ahs, addresses)
        self.large_blocks(130)
        self.mine_for_pruned(MIN_BLOCKS_TO_KEEP + 20)
        sync_blocks([node, pruned], timeout=600)
        tip = pruned.getblockcount()
        last_form = self.tip_height
        pruned_to = pruned.pruneblockchain(tip - MIN_BLOCKS_TO_KEEP - 5)
        info = pruned.getblockchaininfo()
        self.log.info('  tip %d, pruned to %s, pruneheight %s', tip, pruned_to, info.get('pruneheight'))
        self.check('prune_reached_new_forms', info.get('pruned') is True and info.get('pruneheight', 0) > self.marks['spend_held_key'],
                   'nothing to test: pruneheight %s, forms end at %d' % (info.get('pruneheight'), last_form))
        prune_height = info.get('pruneheight', 0)
        self.refused('getblock_pruned', -1, 'pruned', pruned.getblock, pruned.getblockhash(self.first_form_height))

        self.log.info('The chain state of the new forms is intact without the blocks')
        full = self.snapshot(node, wallet=False)
        keep = ('txoutset', 'listassets', 'assetdata', 'tags', 'restrictions', 'global', 'verifier', 'tagged', 'accrual',
                'byasset')
        full_subset = {k: full[k] for k in keep}
        got = {k: v for k, v in self.snapshot(pruned, wallet=False).items() if k in keep}
        differences = diff(full_subset, got)
        self.check('pruned_state_differs_from_full', not differences, '; '.join(differences[:5]))
        self.check_pruned_wallet(pruned, before, p2ahs, addresses, 'after_prune')

        self.log.info('Restart of a pruned node')
        self.node_restart(2, PRUNE_ARGS)
        pruned = self.nodes[2]
        connect_nodes_bi(self.nodes, 0, 2)  # the later steps mine on node 0 and wait for the pruned node
        self.check_pruned_wallet(pruned, before, p2ahs, addresses, 'pruned_restart')
        differences = diff(full_subset, {k: v for k, v in self.snapshot(pruned, wallet=False).items() if k in keep})
        self.check('pruned_state_changed_by_restart', not differences, '; '.join(differences[:5]))

        self.log.info('Rescans refuse what is gone, and name the reason')
        tip = pruned.getblockcount()
        self.refused('rescan_past_prune', -1, "Can't rescan beyond pruned data", pruned.rescanblockchain, 0)
        result = pruned.rescanblockchain(prune_height + 5)  # the control: only the pruned range is refused
        assert_equal(result['stop_height'], tip)
        self.refused('recoverpqkeys_past_prune', -1, 'pruned data', pruned.recoverpqkeys, 0, 2, 0, tip)
        recovered = pruned.recoverpqkeys(0, 2, prune_height + 5, tip)
        self.log.info('  recoverpqkeys in range: %s', recovered)
        new_key = pruned.dumpprivkey(pruned.getnewaddress())
        self.refused('importprivkey_past_prune', -4, 'pruned', pruned.importprivkey, new_key, '', True)
        pruned.importprivkey(new_key, '', False)  # the control: only the rescan is refused
        self.refused('importaddress_past_prune', -4, 'pruned', pruned.importaddress, node.getnewaddress(), '', True)

        self.log.info('Importing a P2AH or witness script funded in pruned blocks')
        self.test_pruned_silent_imports(pruned, prune_height)

        self.log.info('-rescan and a stale wallet refuse to start, and say why')
        self.stop_node(2)
        path = os.path.join(pruned.datadir, 'regtest', 'wallet.dat')
        current = path + '.current'
        shutil.copyfile(path, current)
        for key, extra, message in (('rescan', ['-rescan'], 'Rescans are not possible in pruned mode'),
                                    ('zap', ['-zapwallettxes=1'], 'pruned'),
                                    ('salvage', ['-salvagewallet'], 'pruned')):
            self.attempt('pruned_%s_init_error' % key, self.assert_start_raises_init_error, 2, PRUNE_ARGS + extra, message)
            # Refusing must not have cost the wallet anything
            self.start_node(2, PRUNE_ARGS)
            pruned = self.nodes[2]
            info = rpc_value(pruned.getassetauthinfo, self.pruned_p2ah)
            self.check('pruned_%s_refusal_damaged_wallet' % key,
                       info.get('known') is True and pruned.validateaddress(self.pruned_script['address']).get('ismine') is True,
                       'after a refused start with %s: P2AH %s, script %s' %
                       (extra, info, pruned.validateaddress(self.pruned_script['address'])))
            self.stop_node(2)
            shutil.copyfile(current, path)
        shutil.copyfile(self.pruned_pre_wallet, path)
        self.attempt('pruned_stale_wallet_init_error', self.assert_start_raises_init_error, 2, PRUNE_ARGS,
                     'last wallet synchronisation goes beyond pruned data')
        shutil.copyfile(current, path)
        self.start_node(2, PRUNE_ARGS)
        pruned = self.nodes[2]
        connect_nodes_bi(self.nodes, 0, 2)
        sync_blocks([node, pruned], timeout=300)

        self.log.info('Coins from pruned blocks stay spendable, and a shallow reorg works')
        self.check_pruned_spends(pruned)
        block = pruned.getbestblockhash()
        pruned.invalidateblock(block)
        pruned.reconsiderblock(block)
        assert_equal(pruned.getbestblockhash(), block)
        assert_equal(pruned.verifychain(4, 10), True)
        # Index answers don't need the blocks either
        self.check('pruned_index_keeps_p2ah', len(rpc_value(pruned.getaddressutxos, {'addresses': [self.pruned_p2ah]})) > 0,
                   'pruned node lost the P2AH index')

    def refused(self, key, code, message, call, *args):
        self.attempt('refusal_' + key, assert_raises_rpc_error, code, message, call, *args)

    def mine_for_pruned(self, count):
        for done in range(0, count, 50):
            self.node.generate(min(50, count - done))
            sync_blocks(self.synced, timeout=300)

    def check_pruned_wallet(self, pruned, before, p2ahs, addresses, key):
        after = self.wallet_snapshot(pruned, p2ahs, addresses)
        differences = diff(before, after)
        self.check('pruned_wallet_changed_%s' % key, not differences, '; '.join(differences[:5]))

    def test_pruned_silent_imports(self, pruned, prune_height):
        """Keys and scripts added after pruning can't find old coins. The node has to say so, not report nothing."""
        node = self.node
        # A P2AH and a witness script, funded in full-node history the pruned wallet never saw
        ghost_script = node.addpqmultisigaddress(1, [node.getnewpqaddress()])
        node.sendmany('', {self.pruned_key.split('|')[1]: 2})
        self.mine_for_pruned(1)
        sync_blocks([node, pruned], timeout=300)
        info = pruned.createassetauthaddress(1, ['RIPPRUNE!'])
        # Same preimage on both wallets, funded on the chain before the import
        funded_txid = node.sendmany('', {info['address']: 5, ghost_script['address']: 6})
        self.mine_for_pruned(1)
        self.mine_for_pruned(MIN_BLOCKS_TO_KEEP + 10)
        sync_blocks([node, pruned], timeout=300)
        self.log.info('  funded by %s; preimage import comes after the blocks age', funded_txid)
        added = rpc_value(pruned.addassetauthaddress, 1, ['RIPPRUNE!'])
        utxos = rpc_value(pruned.listassetauthutxos, info['address'])
        self.log.info('  addassetauthaddress: %s; listassetauthutxos: %s', added, utxos)
        witness = rpc_value(node.validateaddress, ghost_script['address'])
        self.log.info('  ghost script: %s', witness.get('hex') or witness.get('witness_script'))
        self.check('p2ah_import_misses_funded_coin_without_saying', isinstance(utxos, list) and len(utxos) > 0 or
                   isinstance(added, dict) and ('warning' in added or 'rescan' in str(added).lower()),
                   'addassetauthaddress on a P2AH with a confirmed 5 RVN coin: %s, then listassetauthutxos %s. '
                   'The coin is on chain and nothing says it was missed.' % (added, utxos))

    def check_pruned_spends(self, pruned):
        node = self.node

        def mined():
            sync_blocks([node, pruned], timeout=300)
            self.mine_for_pruned(1)

        raw_coin = pruned.listunspent(1, 9999999, [self.pruned_v2])
        self.check('pruned_native_v2_kept', len(raw_coin) == 1, raw_coin)
        recipient = pruned.getnewpqassetaddress()
        node.sendmany('', {self.pruned_key.split('|')[1]: 2, self.pruned_p2ah: 3})
        mined()
        spend = self.attempt('pruned_p2ah_spend', pruned.spendassetauth, self.pruned_p2ah, {pruned.getnewpqaddress(): 1})
        self.check('pruned_p2ah_spend', spend is not None, 'no spend')
        mined()
        node.sendmany('', {self.pruned_key.split('|')[1]: 2})
        mined()
        moved = self.attempt('pruned_key_held_spend', pruned.transfer, 'RIPPRUNE', 1, recipient)
        self.check('pruned_key_held_spend', moved is not None, 'no spend')
        mined()


if __name__ == '__main__':
    RIP25PersistenceTest().main()
