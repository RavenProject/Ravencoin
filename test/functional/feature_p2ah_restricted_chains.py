#!/usr/bin/env python3
# Copyright (c) 2026 The Raven Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.

"""Restricted assets with P2AH vaults and PQ holders, across many blocks.

The administration tokens live in a P2AH vault VA = P2AH(1, [CTRL!]), with
CTRL! at a PQ key with its pin:
  - the qualifiers #RCHKYC and #RCHACC,
  - RCHR! and RCHB!, owner tokens of the restricted assets $RCHR and $RCHB.
Every tag, untag, address freeze, global freeze and verifier change after the
setup is a hand-built transaction that spends the token from VA, returns it to
VA and moves CTRL! (signed by RVN at its key, returned with a new pin) to
authorize the vault.

$RCHR is held by PQ keys on both nodes and by the vaults VR = P2AH(1, [RCHR!])
and VB = P2AH(1, [RCHB!]), whose signatories sit in VA, so a spend from VR or
VB walks a two-level chain back to CTRL!.

Covered:
  - restricted assets issued straight into a vault, moved in and out of vaults
    and PQ holders, a chain of transfers over more than ten blocks;
  - transfers to untagged or from frozen holders, and while globally frozen,
    refused by the mempool and in a block;
  - a block that freezes, untags, globally freezes or changes the verifier
    evicts the mempool transactions it invalidates, including the spend of an
    unconfirmed restricted output (FINDING-212), and getblocktemplate works;
  - a reorg undoing a tag block and a freeze block;
  - invalidateblock/reconsiderblock of a block in the middle of the chain and
    restarts of both nodes;
  - PQ pins (src/consensus/pqanchorbind.h) for holders of restricted assets
    and qualifiers: every transaction paying an asset to a PQ holder pays it
    RVN, the first such output being the pin of that batch (wallet: 1 sat);
    a pin is spent only with its whole remaining batch (bad-pq-pin-spend);
    deposits without RVN are refused (bad-pq-pin-missing); third-party
    deposits never tie up RVN already at the holder; batch assets move without
    the pin, which is then ordinary RVN; restricted dust is not abandoned at
    the burn address.
"""

from decimal import Decimal
import struct

from test_framework.address import keyhash_to_p2pkh
from test_framework.authproxy import JSONRPCException
from test_framework.messages import COIN, CTransaction, from_hex, ser_string
from test_framework.rip25 import (HOLD_KEY, HOLD_P2AH, OP_RVN_ASSET, RIP25TestBase, make_tx,
                                  protected_asset_spk, push, sha256, tx_coin)
from test_framework.script import hash160
from test_framework.util import assert_equal, connect_nodes_bi, sync_blocks, sync_mempools

BASE = ['-assetindex', '-txindex', '-fallbackfee=0.0001', '-vbparams=pq_assets:0:999999999999']

CTRL = 'RCHCTRL'
KYC = '#RCHKYC'
ACC = '#RCHACC'
ROOT = 'RCHR'
R = '$RCHR'
ROOTB = 'RCHB'
RB = '$RCHB'

VERIFY_FAIL = 'bad-txns-null-verifier-address-failed-verification'
FROZEN = 'bad-txns-restricted-asset-transfer-from-frozen-address'
GLOBAL = 'bad-txns-transfer-restricted-asset-that-is-globally-restricted'
PIN_SPEND = 'bad-pq-pin-spend'
PIN_MISSING = 'bad-pq-pin-missing'
PIN = 1  # the wallet's default pin, 1 sat
CHAIN = 'bad-txns-assetauth-chain'

FEE = COIN // 5
TAG_BURN = COIN // 10
REISSUE_BURN = 100 * COIN
TAG_BURN_ADDRESS = 'n1addTagBurnXXXXXXXXXXXXXXXXX5oLMH'
REISSUE_BURN_ADDRESS = 'n1ReissueAssetXXXXXXXXXXXXXXWG9NLd'
GLOBAL_BURN_ADDRESS = 'n1BurnXXXXXXXXXXXXXXXXXXXXXXU1qejP'


def sats(value):
    return int(Decimal(value) * COIN)


def null_data(name, flag):
    return ser_string(name.encode()) + struct.pack('<b', flag)


def tag_spk(holder, name, flag):
    """OP_RVN_ASSET push20(holder ID) for a PQ holder, push33(3 || program) for a P2AH."""
    data = push(null_data(name, flag))
    if holder.op == HOLD_P2AH:
        return bytes([OP_RVN_ASSET, 0x21, 0x03]) + holder.program + data
    return bytes([OP_RVN_ASSET, 0x14]) + hash160(holder.program) + data


def global_spk(name, flag):
    return bytes([OP_RVN_ASSET, 0x50, 0x50]) + push(null_data(name, flag))


def holder_id(holder):
    return keyhash_to_p2pkh(hash160(holder.program))


def tag_address(holder):
    """What tags and freezes are recorded against: the P2AH itself, or a PQ holder's ID."""
    return holder.address if holder.op == HOLD_P2AH else holder_id(holder)


class P2AHRestrictedChainsTest(RIP25TestBase):
    def set_test_params(self):
        self.setup_clean_chain = True
        self.num_nodes = 2
        self.extra_args = [BASE + ['-par=1'], BASE]

    def setup_network(self):
        self.setup_nodes()
        connect_nodes_bi(self.nodes, 0, 1)

    # Helpers ---------------------------------------------------------------

    def sync(self):
        sync_blocks(self.nodes, timeout=120)

    def gen(self, count=1, node=None):
        """generate on a node, which must succeed with whatever is in the mempool."""
        node = node or self.main_node
        if node.getrawmempool():
            node.getblocktemplate({'rules': ['segwit']})
            self.checks += 1
        hashes = node.generate(count)
        self.sync()
        return hashes

    def template_ok(self, label):
        node = self.main_node
        try:
            template = node.getblocktemplate({'rules': ['segwit']})
        except JSONRPCException as error:
            raise AssertionError('%s: getblocktemplate failed: %s' % (label, error.error['message']))
        self.checks += 1
        return template

    def check(self, condition, message):
        self.checks += 1
        assert condition, message

    def fee_coin(self, needed, node=None):
        """A classical wallet coin, locked so neither the wallet nor a later build takes it."""
        node = node or self.main_node
        coins = [c for c in node.listunspent(1)
                 if c['spendable'] and not c['address'].startswith('rcrt') and sats(c['amount']) >= needed
                 and (c['txid'], c['vout']) not in self.reserved]
        assert coins, 'no classical coin of %d' % needed
        coin = max(coins, key=lambda entry: entry['amount'])
        self.reserved.add((coin['txid'], coin['vout']))
        node.lockunspent(False, [{'txid': coin['txid'], 'vout': coin['vout']}])
        return {'txid': coin['txid'], 'vout': coin['vout'], 'value': sats(coin['amount'])}

    def change_spk(self, node=None):
        node = node or self.main_node
        return bytes.fromhex(node.validateaddress(node.getnewaddress())['scriptPubKey'])

    def address_spk(self, address, node=None):
        node = node or self.main_node
        return bytes.fromhex(node.validateaddress(address)['scriptPubKey'])

    def build(self, inputs, outputs, node=None, tail=None):
        """Inputs (coins), outputs (script, value), plus a fee coin and change. Signed by node."""
        node = node or self.main_node
        rvn_in = sum(coin.get('value', 0) for coin in inputs)
        rvn_out = sum(value for _, value in outputs)
        fee = self.fee_coin(max(rvn_out - rvn_in, 0) + FEE + COIN, node)
        change = fee['value'] + rvn_in - rvn_out - FEE
        tx = make_tx(list(inputs) + [fee], list(outputs) + [(self.change_spk(node), change)])
        if tail is not None:
            # Outputs built by the node (createrawtransaction) go last: a reissue must be the last output
            tx.vout = tx.vout + list(tail.vout)
        return self.sign_all(tx, node)

    def sign_all(self, tx, node=None):
        """Sign every input with the wallet. An asset held at a PQ key has an empty
        scriptSig (the RVN input from the holder carries the signature), so completeness is the check."""
        node = node or self.main_node
        response = node.signrawtransaction(tx.serialize_with_witness().hex())
        assert response['complete'], 'not fully signed: %s' % response.get('errors')
        signed = from_hex(CTransaction(), response['hex'])
        signed.rehash()
        return signed

    def send(self, tx, node=None):
        node = node or self.main_node
        return node.sendrawtransaction(tx.serialize_with_witness().hex(), True)

    def held_coins(self, holder, name, node=None, include_mempool=False):
        """Coins of `name` at `holder`, with 'amount' in base units."""
        node = node or self.main_node
        coins = []
        # The wallet leaves frozen coins out of listmyassets, so read the chain and mempool.
        # Works for every holder form: OP_1 <holder op> <holder ID>
        prefix = bytes([0x51, holder.op, 0x14]) + hash160(holder.program)
        for txid, index, script, asset_name, amount in self.asset_outputs(node, include_mempool):
            if asset_name == name and script.startswith(prefix) and \
                    node.gettxout(txid, index, include_mempool) is not None:
                coins.append({'txid': txid, 'vout': index, 'value': 0, 'amount': amount})
        return coins

    def asset_outputs(self, node, include_mempool):
        """Every asset output created since the assets were set up, on node's chain."""
        found = []
        block_hash = node.getbestblockhash()
        while True:
            if block_hash not in self.block_cache:
                block = node.getblock(block_hash, 2)
                self.block_cache[block_hash] = (block['height'], block['previousblockhash'],
                                                self.decode_outputs(block['tx']))
            height, parent, outputs = self.block_cache[block_hash]
            found += outputs
            if height <= self.first_asset_height:
                break
            block_hash = parent
        if include_mempool:
            txs = [node.getrawtransaction(txid, True) for txid in node.getrawmempool()]
            found += self.decode_outputs(txs)
        return found

    @staticmethod
    def decode_outputs(txs):
        outputs = []
        for tx in txs:
            for out in tx['vout']:
                asset = out['scriptPubKey'].get('asset')
                if asset:
                    outputs.append((tx['txid'], out['n'], bytes.fromhex(out['scriptPubKey']['hex']),
                                    asset['name'], sats(asset['amount'])))
        return outputs

    def rvn_at(self, holder, node=None, minconf=1):
        node = node or self.main_node
        return [{'txid': c['txid'], 'vout': c['vout'], 'value': sats(c['amount'])}
                for c in node.listunspent(minconf, 9999999, [holder.address]) if c['amount'] > 0]

    def live_pins(self, holder, node=None, minconf=1):
        """{(txid, vout): [unspent batch outpoints]} for the live pins at a PQ holder.
        A pin is the first RVN output to the program in its transaction; its batch
        is the asset outputs that transaction paid to the program."""
        node = node or self.main_node
        prefix = bytes([0x51, holder.op, 0x14]) + hash160(holder.program)
        pins = {}
        for coin in self.rvn_at(holder, node, minconf):
            tx = node.getrawtransaction(coin['txid'], True)
            first = [o['n'] for o in tx['vout'] if o['scriptPubKey']['hex'] == holder.native.hex()]
            if not first or first[0] != coin['vout']:
                continue
            batch = [(tx['txid'], o['n']) for o in tx['vout']
                     if o['scriptPubKey'].get('asset') and bytes.fromhex(o['scriptPubKey']['hex']).startswith(prefix)
                     and node.gettxout(tx['txid'], o['n'], True) is not None]
            if batch:
                pins[(coin['txid'], coin['vout'])] = batch
        return pins

    def pin_coins(self, holder, node=None, minconf=1):
        pins = self.live_pins(holder, node, minconf)
        return [c for c in self.rvn_at(holder, node, minconf) if (c['txid'], c['vout']) in pins]

    def ordinary_coins(self, holder, node=None, minconf=1):
        pins = self.live_pins(holder, node, minconf)
        return [c for c in self.rvn_at(holder, node, minconf) if (c['txid'], c['vout']) not in pins]

    def signer_for(self, holder, spent, node=None):
        """The RVN input from a PQ holder that signs for spending its asset coins
        `spent` (5.0.0 rule), picked like the wallet: ordinary RVN (returned in full
        after the holder's new pin), else a pin whose remaining batch is all spent,
        else the smallest pin with its whole batch (the rest returned, re-pinned).
        Returns (extra inputs, outputs back to the holder, pin first)."""
        node = node or self.main_node
        mempool = set(node.getrawmempool())
        minconf = 0 if any(c['txid'] in mempool for c in spent) else 1
        spent_keys = {(c['txid'], c['vout']) for c in spent}
        pins = self.live_pins(holder, node, minconf)
        coins = {(c['txid'], c['vout']): c for c in self.rvn_at(holder, node, minconf)}
        ordinary = [c for key, c in coins.items() if key not in pins]
        if ordinary:
            coin = max(ordinary, key=lambda c: c['value'])
            return [coin], [(holder.native, PIN), (holder.native, coin['value'])]
        for key, batch in pins.items():
            if set(batch) <= spent_keys:
                return [coins[key]], [(holder.native, max(PIN, coins[key]['value']))]
        assert pins, '%s has no RVN' % holder.address
        key = min(pins, key=lambda k: coins[k]['value'])
        inputs, outputs = [coins[key]], []
        for txid, index in pins[key]:
            if (txid, index) in spent_keys:
                continue
            asset = node.gettxout(txid, index, True)['scriptPubKey']['asset']
            inputs.append({'txid': txid, 'vout': index, 'value': 0})
            outputs.append((holder.asset(asset['name'], sats(asset['amount'])), 0))
        return inputs, outputs + [(holder.native, max(PIN, coins[key]['value']))]

    def pq_move(self, holder, name, node=None):
        """Spend `name` at a PQ holder, signed by RVN there, and return it with a new pin."""
        node = node or self.main_node
        coin = self.held_coins(holder, name, node)[0]
        signer_in, signer_out = self.signer_for(holder, [coin], node)
        return [coin] + signer_in, [(holder.asset(name, coin['amount']), 0)] + signer_out

    def vault_admin(self, token, extra, burn=0):
        """Spend `token` from VA and return it there, authorized by CTRL! at hc."""
        coin = self.held_coins(self.VA, token)[0]
        auth_in, auth_out = self.pq_move(self.hc, CTRL + '!')
        outputs = [(self.VA.asset(token, coin['amount']), 0)] + auth_out + list(extra)
        if burn:
            outputs.append((self.address_spk(TAG_BURN_ADDRESS), burn))
        return self.build([coin] + auth_in, outputs)

    def tag_tx(self, holders, flag=1, qualifier=KYC):
        outs = [(tag_spk(h, qualifier, flag), 0) for h in holders]
        return self.vault_admin(qualifier, outs, burn=TAG_BURN * len(holders) if flag else 0)

    def freeze_tx(self, holders, flag=1, root=ROOT):
        return self.vault_admin(root + '!', [(tag_spk(h, '$' + root, flag), 0) for h in holders])

    def global_tx(self, flag, root=ROOT):
        return self.vault_admin(root + '!', [(global_spk('$' + root, flag), 0)])

    def pq_transfer(self, source, name, amounts, node=None, coins=None, signer=None, pin_change=True):
        """Hand-built transfer of `name` from a PQ holder. amounts: [(holder, whole units)].
        Every PQ receiver gets a 1 sat pin, change returns to the source after its new
        pin (left out with pin_change=False). signer: an explicit RVN coin at the source."""
        node = node or self.main_node
        coins = coins if coins is not None else self.held_coins(source, name, node)
        if signer is not None:
            signer_in, signer_out = [signer], [(source.native, max(PIN, signer['value']))]
        else:
            signer_in, signer_out = self.signer_for(source, coins, node)
        total = sum(c['amount'] for c in coins)
        sent = sum(amount for _, amount in amounts) * COIN
        outputs = []
        pinned = set()
        for dest, amount in amounts:
            outputs.append((dest.asset(name, amount * COIN), 0))
            if dest.op != HOLD_P2AH and dest.program not in pinned and dest.program != source.program:
                outputs.append((dest.native, PIN))
                pinned.add(dest.program)
        if total > sent:
            outputs.append((source.asset(name, total - sent), 0))
        if not pin_change:
            signer_out = [out for out in signer_out if out[0] != source.native]
        return self.build(list(coins) + signer_in, outputs + signer_out, node=node)

    def vault_transfer(self, vault, signer_token, name, amounts):
        """Hand-built transfer from VR or VB: their signatory sits in VA, which CTRL! authorizes."""
        coins = self.held_coins(vault, name)
        signer = self.held_coins(self.VA, signer_token)[0]
        auth_in, auth_out = self.pq_move(self.hc, CTRL + '!')
        total = sum(c['amount'] for c in coins)
        sent = sum(amount for _, amount in amounts) * COIN
        outputs = [(dest.asset(name, amount * COIN), 0) for dest, amount in amounts]
        outputs += [(dest.native, PIN) for dest, _ in amounts if dest.op != HOLD_P2AH]
        if total > sent:
            outputs.append((vault.asset(name, total - sent), 0))
        outputs += [(self.VA.asset(signer_token, COIN), 0)] + auth_out
        return self.build(coins + [signer] + auth_in, outputs)

    def move(self, source, dest, amount):
        self.model[holder_id(source)] = self.model.get(holder_id(source), 0) - amount * COIN
        self.model[holder_id(dest)] = self.model.get(holder_id(dest), 0) + amount * COIN

    def check_state(self, label):
        """Both nodes agree with the model of who holds $RCHR, and of tags and freezes."""
        expected = {k: v for k, v in self.model.items() if v}
        for node in self.nodes:
            got = {k: sats(v) for k, v in node.listaddressesbyasset(R).items() if v}
            assert_equal(got, expected)
            self.checks += 1
            for (address, qualifier), value in self.tags.items():
                assert_equal(node.checkaddresstag(address, qualifier), value)
                self.checks += 1
            for address, value in self.frozen.items():
                assert_equal(node.checkaddressrestriction(address, R), value)
                self.checks += 1
            assert_equal(node.checkglobalrestriction(R), self.global_frozen)
            assert_equal(node.getverifierstring(R), self.verifier)
            self.checks += 2
        self.log.info('    state ok (%s): %d holders', label, len(expected))

    def wallet_tx_pays(self, txid, holder, node=None):
        node = node or self.main_node
        tx = node.getrawtransaction(txid, True)
        return [out for out in tx['vout'] if out['scriptPubKey']['hex'] == holder.native.hex()]

    def accept(self, tx):
        self.accept_everywhere(tx)
        self.checks += 2
        return tx

    def reject(self, tx, reason, block_reason=None):
        self.reject_everywhere(tx, reason, block_reason)
        self.checks += 2

    def restart(self):
        for index in range(self.num_nodes):
            self.restart_node(index)
        connect_nodes_bi(self.nodes, 0, 1)
        self.sync()

    # Test ------------------------------------------------------------------

    def run_test(self):
        self.init_rip25()
        self.checks = 0
        self.reserved = set()
        self.model = {}
        self.tags = {}
        self.frozen = {}
        self.global_frozen = False
        self.verifier = None
        self.notes = []
        self.block_cache = {}
        n0 = self.main_node
        n0.generate(870)
        self.sync()
        self.first_asset_height = n0.getblockcount()
        forks = n0.getblockchaininfo()['bip9_softforks']
        for fork in ('assets', 'messaging_restricted', 'assetauth', 'pq_assets'):
            assert_equal(forks[fork]['status'], 'active')
        n0.sendtoaddress(self.nodes[1].getnewaddress(), 5000)
        self.gen()

        steps = (self.setup_assets, self.setup_vaults, self.vault_tags, self.restricted_chain,
                 self.reorg_middle_of_chain, self.vault_freeze_and_eviction, self.vault_untag_and_eviction,
                 self.global_freeze_and_eviction, self.verifier_change_and_eviction, self.reorg_tag_block,
                 self.reorg_freeze_block, self.restart_persistence, self.pin_interplay)
        for step in steps:
            self.case(step.__name__, step)
            if self.results[-1][1] == 'FAIL':
                break
        for note in sorted(set(self.notes)):
            self.log.warning('NOTE: %s', note)
        self.log.info('checks run: %d, blocks: %d', self.checks, n0.getblockcount())
        self.failures = list(dict.fromkeys(self.failures))
        self.finish()

    def setup_assets(self):
        n0, n1 = self.nodes
        self.hc = self.key_holder()
        self.hq = self.key_holder()
        self.ho = self.key_holder()
        self.hob = self.key_holder()
        self.hr = self.key_holder()
        self.hx, self.hy, self.hz, self.hw = [self.key_holder() for _ in range(4)]
        self.hv, self.hv2 = self.key_holder(), self.key_holder()
        self.n1a = self.key_holder(n1)
        self.n1b = self.key_holder(n1)
        for holder in (self.hc, self.hr):
            assert_equal(holder.destination.split('|')[0], holder_id(holder))

        self.log.info('Issuing to PQ holders adds a 1 sat pin, one per issue transaction')
        txid = n0.issue(CTRL, 1, self.hc.destination)[0]
        self.gen()
        self.check([sats(o['value']) for o in self.wallet_tx_pays(txid, self.hc)] == [PIN],
                   'issue did not pin the CTRL holder')
        quals = [n0.issuequalifierasset(KYC, 10, self.hq.destination)[0]]
        self.gen()
        quals.append(n0.issuequalifierasset(ACC, 10, self.hq.destination)[0])
        roots = [n0.issue(ROOT, 1, self.ho.destination)[0], n0.issue(ROOTB, 1, self.hob.destination)[0]]
        self.gen()
        self.check(len(self.wallet_tx_pays(quals[0], self.hq)) == 1, 'qualifier issue did not pin')
        # Each transaction paying an asset to the holder pins its own batch
        self.check(len(self.wallet_tx_pays(quals[1], self.hq)) == 1, 'second qualifier issue has no pin')
        for txid, holder in zip(roots, (self.ho, self.hob)):
            self.check(len(self.wallet_tx_pays(txid, holder)) == 1, 'root issue did not pin')
        # A qualifier at a PQ holder pins like any protected asset: two pins, one per issue
        pins = self.pin_coins(self.hq)
        self.check(len(pins) == 2, 'qualifier holder pins: %s' % pins)
        for pin in pins:
            self.reject(self.build([pin], []), PIN_SPEND)

        self.log.info('Wallet tags (qualifier at a PQ holder) match the hand-built tag scripts')
        self.VR = self.p2ah_holder(1, [ROOT + '!'])
        tag_one = n0.addtagtoaddress(KYC, holder_id(self.hr))[0]
        self.gen()
        tag_two = n0.addtagtoaddress(KYC, self.VR.address)[0]
        self.gen()
        scripts = [bytes.fromhex(out['scriptPubKey']['hex'])
                   for txid in (tag_one, tag_two) for out in n0.getrawtransaction(txid, True)['vout']]
        self.check(tag_spk(self.hr, KYC, 1) in scripts, 'PQ holder tag script differs from the wallet')
        self.check(tag_spk(self.VR, KYC, 1) in scripts, 'P2AH tag script differs from the wallet')
        self.tags[(holder_id(self.hr), KYC)] = True
        self.tags[(self.VR.address, KYC)] = True

        self.log.info('Restricted assets: $RCHR to a PQ holder, $RCHB straight into a P2AH vault')
        issue_r = n0.issuerestrictedasset(R, 10000, KYC, self.hr.destination)[0]
        self.gen()
        self.check(len(self.wallet_tx_pays(issue_r, self.hr)) == 1, 'restricted issue did not pin its PQ holder')
        issue_b = n0.issuerestrictedasset(RB, 5000, KYC, self.VR.address)[0]
        self.gen()
        self.model[holder_id(self.hr)] = 10000 * COIN
        self.verifier = n0.getverifierstring(R)
        vr_b = self.held_coins(self.VR, RB)
        self.check(len(vr_b) == 1 and vr_b[0]['amount'] == 5000 * COIN, '$RCHB not held by VR: %s' % vr_b)
        self.check(not self.wallet_tx_pays(issue_b, self.hr), 'unexpected native output')
        self.log.info('A restricted asset at a PQ holder ties up its pin')
        pins = self.pin_coins(self.hr)
        self.check(len(pins) == 1, 'restricted holder pins: %s' % pins)
        self.reject(self.build(pins, []), PIN_SPEND)
        self.check_state('issued')

    def setup_vaults(self):
        n0 = self.main_node
        self.log.info('Owner tokens and qualifiers move into VA; the auth chain is checked')
        self.VA = self.p2ah_holder(1, [CTRL + '!'])
        self.VB = self.p2ah_holder(1, [ROOTB + '!'])

        # RCHR! into VR, which names RCHR!, is a loop
        loop = self.build(*self.pq_move_to(self.ho, ROOT + '!', self.VR))
        self.reject(loop, CHAIN)

        moved = n0.transfer(ROOT + '!', 1, self.VA.address)[0]
        self.gen()
        held = [out['scriptPubKey']['hex'] for out in n0.getrawtransaction(moved, True)['vout']
                if out['scriptPubKey'].get('asset', {}).get('name') == ROOT + '!']
        self.check(held == [self.VA.asset(ROOT + '!', COIN).hex()], 'P2AH-held script differs: %s' % held)
        n0.transfer(ROOTB + '!', 1, self.VA.address)
        self.gen()
        n0.transferqualifier(KYC, 10, self.VA.address)
        self.gen()
        n0.transferqualifier(ACC, 10, self.VA.address)
        self.gen()
        for name, amount in ((ROOT + '!', 1), (ROOTB + '!', 1), (KYC, 10), (ACC, 10)):
            coins = self.held_coins(self.VA, name)
            self.check(len(coins) == 1 and coins[0]['amount'] == amount * COIN, '%s not in VA: %s' % (name, coins))
        self.check_state('vaults')

    def pq_move_to(self, holder, name, dest):
        coin = self.held_coins(holder, name)[0]
        signer_in, signer_out = self.signer_for(holder, [coin])
        return [coin] + signer_in, [(dest.asset(name, coin['amount']), 0)] + signer_out

    def vault_tags(self):
        self.log.info('Untagged destinations are refused, in the mempool and in a block')
        bad = self.pq_transfer(self.hr, R, [(self.hx, 100)])
        self.reject(bad, VERIFY_FAIL)
        bad = self.pq_transfer(self.hr, R, [(self.VB, 100)])
        self.reject(bad, VERIFY_FAIL)

        self.log.info('VA tags ten holders, P2AH and PQ, with the qualifier it holds')
        targets = [self.hx, self.hy, self.hz, self.VB, self.n1a, self.n1b, self.hv, self.hv2, self.hw]
        # Tagging a P2AH needs the P2AH active: typed form. Tagging twice in one tx is refused
        dup = self.tag_tx([self.hx, self.hx])
        self.reject(dup, 'bad-txns-null-data-only-one-change-per-asset-address')
        # PQ holders in one transaction, the P2AH in another: see mixed_tag_burn
        self.accept(self.tag_tx([h for h in targets[:-1] if h.op != HOLD_P2AH]))
        self.accept(self.tag_tx([self.VB]))
        for holder in targets[:-1]:
            self.tags[(tag_address(holder), KYC)] = True
        # The qualifier and CTRL! returned where they were
        self.check(len(self.held_coins(self.VA, KYC)) == 1, 'qualifier did not return to VA')
        self.check(len(self.pin_coins(self.hc)) == 1, 'CTRL holder does not have exactly one live pin')
        # A tag without the burn is refused
        nobur = self.vault_admin(KYC, [(tag_spk(self.hw, KYC, 1), 0)])
        self.reject(nobur, 'bad-txns-tx-doesn\'t-contain-required-burn-fee-for-adding-tags')
        self.check_state('tagged')
        self.mixed_tag_burn()

    def mixed_tag_burn(self):
        """One transaction tagging a PQ holder and a P2AH, with the 0.2 RVN burn."""
        n0 = self.main_node
        self.log.info('A tag transaction mixing a PQ holder and a P2AH must be mineable once the mempool takes it')
        vx = self.p2ah_holder(1, [CTRL + '!', ROOT + '!'])
        mixed = self.tag_tx([self.hw, vx])
        self.accept_mempool(mixed)
        self.send(mixed)
        try:
            n0.getblocktemplate({'rules': ['segwit']})
            template = 'ok'
        except JSONRPCException as error:
            template = error.error['message']
        block = self.build_block([mixed])
        result = n0.submitblock(block.serialize(True).hex())
        self.log.info('    mixed tag tx: getblocktemplate %s, block %s', template, result)
        if result is None:
            for node in self.nodes:
                node.invalidateblock(block.hash)
        if template != 'ok' or result is not None:
            self.failures.append('BUG mixed legacy+P2AH tag tx: the mempool accepts it, getblocktemplate: %s, '
                                 'block: %s' % (template, result))
            self.notes.append('BUG: CheckBlock (validation.cpp:5179, context-free) does not count typed P2AH tags '
                              '(tx_verify.cpp:194), so the exact-burn check (tx_verify.cpp:366) wants 0.1 RVN less')
        for node in self.nodes:
            node.clearmempool()
        n0.abandontransaction(mixed.hash)
        self.sync()

    def restricted_chain(self):
        """Twelve blocks of restricted transfers through PQ keys on both nodes and two vaults."""
        n0, n1 = self.nodes
        self.chain_blocks = []
        self.snapshots = []

        def block(label):
            self.template_ok(label)
            self.chain_blocks.append(self.gen()[0])
            self.check_state(label)
            self.snapshots.append(dict(self.model))

        def from_pq(node, source, dest, amount):
            txid = node.transferfromaddress(R, source.destination, amount, dest.destination if dest.op != HOLD_P2AH
                                            else dest.address, '', 0, '', source.destination)[0]
            self.move(source, dest, amount)
            sync_mempools(self.nodes)
            return txid

        def from_vault(vault, dest, amount, dest_node=n0):
            spend = n0.spendassetauth(vault.address, {dest.destination if dest.op != HOLD_P2AH else dest.address:
                                                      {'transfer': {R: amount}}})
            self.move(vault, dest, amount)
            if dest.op != HOLD_P2AH:
                # spendassetauth pins every PQ holder it pays an asset to
                paid = self.wallet_tx_pays(spend['txid'], dest)
                self.check(paid and sats(paid[0]['value']) == PIN, 'spendassetauth did not pin %s: %s' % (
                    dest.address, paid))
            return spend

        self.log.info('hop 1: PQ holder to vault VR')
        from_pq(n0, self.hr, self.VR, 5000)
        block('hop 1')
        self.log.info('hop 2: VR to a PQ holder; the chain VR <- RCHR!@VA <- CTRL!@hc moves')
        spend = from_vault(self.VR, self.hx, 1000)
        self.check(sorted(spend['owner_assets_moved']) == sorted([ROOT + '!', CTRL + '!']),
                   'unexpected authorizers %s' % spend['owner_assets_moved'])
        block('hop 2')
        self.log.info('hop 3: to the other node; the wallet pins the new holder')
        txid = from_pq(n0, self.hx, self.n1a, 400)
        self.check(len(self.wallet_tx_pays(txid, self.n1a)) == 1, 'transfer did not pin n1a')
        block('hop 3')
        self.log.info('hop 4: node1 to node1, and onward to vault VB from the unconfirmed change')
        self.sync()
        from_pq(n1, self.n1a, self.n1b, 100)
        block('hop 4')
        from_pq(n1, self.n1b, self.VB, 50)
        sync_mempools(self.nodes)
        block('hop 5')
        self.log.info('hop 6: VB (signatory RCHB! in VA) to a PQ holder')
        spend = from_vault(self.VB, self.hy, 30)
        self.check(sorted(spend['owner_assets_moved']) == sorted([ROOTB + '!', CTRL + '!']),
                   'unexpected authorizers %s' % spend['owner_assets_moved'])
        block('hop 6')
        self.log.info('hop 7: two hops in one block, the second spending the first unconfirmed')
        first = from_pq(n0, self.hy, self.hz, 10)
        parent = from_hex(CTransaction(), n0.getrawtransaction(first))
        parent.rehash()
        coin = None
        for index, out in enumerate(parent.vout):
            if bytes(out.scriptPubKey) == self.hz.asset(R, 10 * COIN):
                coin = dict(tx_coin(parent, index), amount=10 * COIN, value=0)
        pins = [tx_coin(parent, i) for i, out in enumerate(parent.vout)
                if bytes(out.scriptPubKey) == self.hz.native]
        self.check(coin is not None and len(pins) == 1, 'hop 7 parent lacks the hz asset or pin')
        # The unconfirmed pin signs, its whole batch (the one coin) spent with it
        child = self.pq_transfer(self.hz, R, [(self.hy, 4)], coins=[coin], signer=pins[0])
        self.send(child)
        self.move(self.hz, self.hy, 4)
        self.check(child.hash in n0.getrawmempool(), 'child of an unconfirmed restricted output refused')
        block('hop 7')
        self.log.info('hops 8-12')
        from_pq(n0, self.hz, self.VR, 2)
        block('hop 8')
        self.sync()
        from_pq(n1, self.n1a, self.hx, 100)
        sync_mempools(self.nodes)
        block('hop 9')
        from_vault(self.VR, self.n1b, 500, n1)
        block('hop 10')
        from_pq(n0, self.hx, self.hr, 600)
        block('hop 11')
        self.sync()
        from_pq(n1, self.n1b, self.n1a, 450)
        sync_mempools(self.nodes)
        block('hop 12')
        self.check(len(self.chain_blocks) >= 12, 'chain shorter than 12 blocks')

    def reorg_middle_of_chain(self):
        self.log.info('invalidateblock of a block in the middle of the chain, then reconsiderblock')
        n0 = self.main_node
        tip = n0.getbestblockhash()
        middle = self.chain_blocks[5]
        undone = [txid for h in self.chain_blocks[5:] for txid in n0.getblock(h)['tx'][1:]]
        raws = {txid: n0.getrawtransaction(txid) for txid in undone}
        for node in self.nodes:
            node.invalidateblock(middle)
        model = self.model
        self.model = self.snapshots[4]
        expected = {k: v for k, v in self.model.items() if v}
        for node in self.nodes:
            got = {k: sats(v) for k, v in node.listaddressesbyasset(R).items() if v}
            assert_equal(got, expected)
            self.checks += 1
            mempool = node.getrawmempool()
            back = [txid for txid in undone if txid in mempool]
            for txid in undone:
                if txid in mempool:
                    continue
                # Wallet transactions carry nLockTime = their height, so after a deep
                # rollback they are non-final, and their children lack inputs
                reason = node.testmempoolaccept([raws[txid]], True)[0]['reject-reason']
                self.check('non-final' in reason or 'missing-inputs' in reason,
                           'undone tx %s refused for %s' % (txid[:16], reason))
            self.check(back, 'no undone transaction returned to the mempool')
        self.log.info('    %d of %d undone transactions back in the mempool', len(back), len(undone))
        template = self.template_ok('middle invalidated')
        self.check(sorted(t['txid'] for t in template['transactions']) == sorted(back),
                   'template does not hold the returned transactions')
        # Mine them on the short side, then reconsider: the original chain is longer
        self.gen()
        for node in self.nodes:
            node.reconsiderblock(middle)
        self.sync()
        self.model = model
        for node in self.nodes:
            assert_equal(node.getbestblockhash(), tip)
            self.check(node.getrawmempool() == [], 'mempool not empty after reconsiderblock')
        self.check_state('reconsidered')

    def vault_freeze_and_eviction(self):
        n0, n1 = self.nodes
        self.log.info('FINDING-212: a block freezing hy evicts the spend of an unconfirmed output at hy')
        parent_id = n0.transferfromaddress(R, self.hx.destination, 10, self.hy.destination, '', 0, '',
                                           self.hx.destination)[0]
        parent = from_hex(CTransaction(), n0.getrawtransaction(parent_id))
        parent.rehash()
        index = [i for i, out in enumerate(parent.vout) if bytes(out.scriptPubKey) == self.hy.asset(R, 10 * COIN)][0]
        coin = dict(tx_coin(parent, index), amount=10 * COIN, value=0)
        child = self.pq_transfer(self.hy, R, [(self.hz, 10)], coins=[coin])
        self.send(child)
        sync_mempools(self.nodes)
        self.template_ok('parent and child pending')
        freeze = self.freeze_tx([self.hy, self.VR])
        self.accept_block([freeze])
        self.frozen[holder_id(self.hy)] = True
        self.frozen[self.VR.address] = True
        for node in self.nodes:
            mempool = node.getrawmempool()
            self.check(child.hash not in mempool, 'spend from the frozen holder stayed in the mempool')
            self.check(parent_id in mempool, 'transfer into the frozen holder was evicted')
        self.forget([child.hash])
        self.template_ok('after freeze block')
        self.gen()
        self.move(self.hx, self.hy, 10)
        self.check_state('frozen')

        self.log.info('Spends from frozen holders are refused, PQ and P2AH, mempool and block')
        self.reject(self.pq_transfer(self.hy, R, [(self.hz, 1)]), FROZEN)
        self.reject(self.vault_transfer(self.VR, ROOT + '!', R, [(self.hz, 1)]), FROZEN)
        try:
            n0.spendassetauth(self.VR.address, {self.hz.destination: {'transfer': {R: 1}}})
            self.check(False, 'spendassetauth from a frozen vault succeeded')
        except JSONRPCException as error:
            self.check(FROZEN in error.error['message'], 'unexpected error %s' % error.error['message'])
        self.log.info('A frozen holder cannot release a pin of its frozen batch either')
        pins = self.pin_coins(self.hy)
        self.check(pins, 'frozen holder has no live pin')
        self.reject(self.build([pins[0]], []), PIN_SPEND)
        self.log.info('A transfer into a frozen holder is still allowed')
        self.accept(self.pq_transfer(self.hx, R, [(self.hy, 1)]))
        self.move(self.hx, self.hy, 1)

        self.log.info('VA unfreezes both; the spends then work')
        self.accept(self.freeze_tx([self.hy, self.VR], flag=0))
        self.frozen[holder_id(self.hy)] = False
        self.frozen[self.VR.address] = False
        self.accept(self.pq_transfer(self.hy, R, [(self.hz, 5)]))
        self.move(self.hy, self.hz, 5)
        self.accept(self.vault_transfer(self.VR, ROOT + '!', R, [(self.hz, 5)]))
        self.move(self.VR, self.hz, 5)
        self.check_state('unfrozen')

    def vault_untag_and_eviction(self):
        n0 = self.main_node
        self.log.info('FINDING-212: a block untagging hz evicts a pending transfer to hz and its child')
        parent_id = n0.transferfromaddress(R, self.hr.destination, 7, self.hz.destination, '', 0, '',
                                           self.hr.destination)[0]
        parent = from_hex(CTransaction(), n0.getrawtransaction(parent_id))
        parent.rehash()
        index = [i for i, out in enumerate(parent.vout) if bytes(out.scriptPubKey) == self.hz.asset(R, 7 * COIN)][0]
        coin = dict(tx_coin(parent, index), amount=7 * COIN, value=0)
        child = self.pq_transfer(self.hz, R, [(self.hr, 7)], coins=[coin])
        self.send(child)
        sync_mempools(self.nodes)
        untag = self.tag_tx([self.hz], flag=0)
        self.accept_block([untag])
        self.tags[(holder_id(self.hz), KYC)] = False
        for node in self.nodes:
            mempool = node.getrawmempool()
            self.check(parent_id not in mempool, 'transfer to the untagged holder stayed in the mempool')
            self.check(child.hash not in mempool, 'child of an evicted transfer stayed in the mempool')
        self.forget([parent_id, child.hash])
        self.template_ok('after untag block')
        self.gen()
        self.check_state('untagged')
        self.reject(self.pq_transfer(self.hr, R, [(self.hz, 1)]), VERIFY_FAIL)
        # The verifier applies to every receiver, change too: hz can send all it holds, not part
        self.reject(self.pq_transfer(self.hz, R, [(self.hr, 1)]), VERIFY_FAIL)
        held = sum(c['amount'] for c in self.held_coins(self.hz, R)) // COIN
        self.accept(self.pq_transfer(self.hz, R, [(self.hr, held)]))
        self.move(self.hz, self.hr, held)
        self.log.info('VA tags hz again')
        self.accept(self.tag_tx([self.hz]))
        self.tags[(holder_id(self.hz), KYC)] = True
        self.check_state('retagged')

    def global_freeze_and_eviction(self):
        n0 = self.main_node
        self.log.info('FINDING-212: a block globally freezing $RCHR evicts pending transfers')
        pending = n0.transferfromaddress(R, self.hr.destination, 3, self.hx.destination, '', 0, '',
                                         self.hr.destination)[0]
        sync_mempools(self.nodes)
        self.accept_block([self.global_tx(1)])
        self.global_frozen = True
        for node in self.nodes:
            self.check(pending not in node.getrawmempool(), 'transfer stayed in the mempool across a global freeze')
        self.forget([pending])
        self.template_ok('after global freeze')
        self.gen()
        self.check_state('global freeze')
        self.reject(self.pq_transfer(self.hr, R, [(self.hx, 1)]), GLOBAL)
        self.reject(self.vault_transfer(self.VR, ROOT + '!', R, [(self.hx, 1)]), GLOBAL)
        self.log.info('VA lifts the global freeze')
        self.accept(self.global_tx(0))
        self.global_frozen = False
        self.accept(self.vault_transfer(self.VR, ROOT + '!', R, [(self.hx, 3)]))
        self.move(self.VR, self.hx, 3)
        self.check_state('global unfreeze')

    def verifier_change_and_eviction(self):
        n0 = self.main_node
        self.log.info('VA tags hr and hx with #RCHACC')
        self.accept(self.tag_tx([self.hr, self.hx], qualifier=ACC))
        self.accept(self.tag_tx([self.VR], qualifier=ACC))
        for holder in (self.hr, self.hx, self.VR):
            self.tags[(tag_address(holder), ACC)] = True
        self.check_state('acc tags')

        self.log.info('FINDING-212: a block changing the verifier through RCHR!@VA evicts transfers that fail it')
        pending = n0.transferfromaddress(R, self.hr.destination, 4, self.hz.destination, '', 0, '',
                                         self.hr.destination)[0]
        sync_mempools(self.nodes)
        new_verifier = '%s&%s' % (KYC, ACC)
        reissue = self.reissue_verifier(new_verifier, 1)
        self.accept_mempool(reissue)
        self.accept_block([reissue])
        self.verifier = new_verifier.replace('#', '')
        self.model[holder_id(self.hr)] += COIN
        self.verifier = n0.getverifierstring(R)
        self.check(ACC[1:] in self.verifier and KYC[1:] in self.verifier, 'verifier not changed: %s' % self.verifier)
        for node in self.nodes:
            self.check(pending not in node.getrawmempool(), 'transfer failing the new verifier stayed in the mempool')
        self.forget([pending])
        self.template_ok('after verifier change')
        self.gen()
        self.check_state('verifier changed')
        self.reject(self.pq_transfer(self.hr, R, [(self.hz, 1)]), VERIFY_FAIL)
        self.accept(self.pq_transfer(self.hr, R, [(self.hx, 2)]))
        self.move(self.hr, self.hx, 2)
        self.log.info('VA restores the verifier')
        restore = self.reissue_verifier(KYC, 0)
        self.accept_mempool(restore)
        self.accept_block([restore])
        self.verifier = n0.getverifierstring(R)
        self.check(self.verifier == KYC[1:] or self.verifier == KYC, 'verifier not restored: %s' % self.verifier)
        self.check_state('verifier restored')

    def reissue_verifier(self, verifier, quantity):
        """A reissue of $RCHR with a new verifier, RCHR! spent from VA and returned there."""
        n0 = self.main_node
        owner = self.held_coins(self.VA, ROOT + '!')[0]
        # An input keeps the raw transaction from parsing as a witness marker
        raw = n0.createrawtransaction([{'txid': owner['txid'], 'vout': owner['vout']}],
                                      {self.hr.destination: {'reissue_restricted': {
                                          'asset_name': R, 'asset_quantity': quantity, 'verifier_string': verifier,
                                          'owner_change_address': self.VA.address}}})
        prefix = from_hex(CTransaction(), raw)
        assert_equal(len(prefix.vout), 3)
        auth_in, auth_out = self.pq_move(self.hc, CTRL + '!')
        # createrawtransaction adds no pin: the new supply at hr needs one
        return self.build([owner] + auth_in, auth_out + [(self.address_spk(REISSUE_BURN_ADDRESS), REISSUE_BURN),
                                                         (self.hr.native, PIN)], tail=prefix)

    def reorg_tag_block(self):
        n0 = self.main_node
        self.log.info('Reorg undoing a tag block: the transfer it allowed leaves the mempool')
        tag = self.tag_tx([self.hw])
        tag_block = self.accept_block([tag]).hash
        transfer = n0.transferfromaddress(R, self.hr.destination, 9, self.hw.destination, '', 0, '',
                                          self.hr.destination)[0]
        self.gen()
        self.gen()
        for node in self.nodes:
            node.invalidateblock(tag_block)
        for node in self.nodes:
            self.check(node.checkaddresstag(holder_id(self.hw), KYC) is False, 'tag survived the reorg')
            mempool = node.getrawmempool()
            self.check(transfer not in mempool, 'transfer to an untagged holder kept in the mempool after reorg')
            self.check(tag.hash in mempool, 'tag tx not returned to the mempool')
            self.check(holder_id(self.hw) not in node.listaddressesbyasset(R), 'balance survived the reorg')
        self.template_ok('tag block undone')
        self.gen()
        for node in self.nodes:
            node.reconsiderblock(tag_block)
        self.sync()
        self.tags[(holder_id(self.hw), KYC)] = True
        self.model[holder_id(self.hr)] -= 9 * COIN
        self.model[holder_id(self.hw)] = 9 * COIN
        for node in self.nodes:
            self.check(node.getrawtransaction(transfer, True).get('confirmations', 0) >= 1,
                       'transfer not confirmed after reconsiderblock')
        self.template_ok('tag block reconsidered')
        self.gen()
        self.check_state('tag reorg')

    def reorg_freeze_block(self):
        n0 = self.main_node
        self.log.info('Reorg undoing a freeze block, then reconnecting it, evicts the spend')
        freeze_block = self.accept_block([self.freeze_tx([self.hw])]).hash
        self.gen()
        self.frozen[holder_id(self.hw)] = True
        self.check_state('hw frozen')
        for node in self.nodes:
            node.invalidateblock(freeze_block)
        for node in self.nodes:
            self.check(node.checkaddressrestriction(holder_id(self.hw), R) is False, 'freeze survived the reorg')
        spend = self.pq_transfer(self.hw, R, [(self.hx, 2)])
        outcome = n0.testmempoolaccept([spend.serialize_with_witness().hex()], True)[0]
        self.log.info('    spend from hw with its freeze pending in the mempool: %s', outcome)
        if outcome['allowed']:
            self.send(spend)
        self.template_ok('freeze block undone')
        for node in self.nodes:
            node.reconsiderblock(freeze_block)
        self.sync()
        for node in self.nodes:
            self.check(spend.hash not in node.getrawmempool(), 'spend from a refrozen holder kept in the mempool')
        self.forget([spend.hash])
        self.template_ok('freeze block reconsidered')
        self.gen()
        self.check_state('freeze reorg')
        self.accept(self.freeze_tx([self.hw], flag=0))
        self.frozen[holder_id(self.hw)] = False
        self.check_state('hw unfrozen')

    def restart_persistence(self):
        self.log.info('Restart both nodes: holdings, tags, freezes, verifier and pins persist')
        self.accept(self.freeze_tx([self.hx]))
        self.frozen[holder_id(self.hx)] = True
        pins = {h.address: self.live_pins(h) for h in (self.hc, self.hr, self.hy)}
        self.restart()
        self.check_state('restarted')
        for holder in (self.hc, self.hr, self.hy):
            self.check(self.live_pins(holder) == pins[holder.address], 'pins changed across restart')
            for pin in self.pin_coins(holder):
                self.reject(self.build([pin], []), PIN_SPEND)
        self.reject(self.pq_transfer(self.hx, R, [(self.hr, 1)]), FROZEN)
        self.accept(self.freeze_tx([self.hx], flag=0))
        self.frozen[holder_id(self.hx)] = False
        self.accept(self.vault_transfer(self.VR, ROOT + '!', R, [(self.hz, 1)]))
        self.move(self.VR, self.hz, 1)
        self.check_state('after restart')

    def pin_interplay(self):
        n0, n1 = self.nodes
        self.log.info('A third party sending $RCHR to a PQ holder holding RVN does not tie up that RVN')
        fund = self.funding_tx([(self.hv.native, 3 * COIN), (self.hv.native, 3 * COIN),
                                (self.hv2.native, 3 * COIN)])
        self.accept_block([fund])
        ordinary = [tx_coin(fund, 0), tx_coin(fund, 1)]
        self.sync()
        deposit = n1.transferfromaddress(R, self.n1a.destination, 20, self.hv.destination, '', 0, '',
                                         self.n1a.destination)[0]
        self.move(self.n1a, self.hv, 20)
        sync_mempools(self.nodes)
        self.gen()
        paid = self.wallet_tx_pays(deposit, self.hv)
        self.check([sats(o['value']) for o in paid] == [PIN], 'wallet did not add a 1 sat pin: %s' % paid)
        pins = self.live_pins(self.hv)
        self.check(list(pins) == [(deposit, paid[0]['n'])], 'the pin is not the deposit output: %s' % pins)
        self.accept(self.build([ordinary[0]], []))

        self.log.info('A hand-built deposit without RVN is refused; the holder RVN stays free')
        self.reject(self.deposit_without_pin(self.hx, self.hv2, 5), PIN_MISSING)
        self.accept(self.build([tx_coin(fund, 2)], []))

        self.log.info('A pin-only spend and a pure top-up are refused while its batch is unspent')
        pin = self.pin_coins(self.hv)[0]
        self.reject(self.build([pin], []), PIN_SPEND)
        self.reject(self.build([pin], [(self.hv.native, pin['value'] + COIN)]), PIN_SPEND)

        self.log.info('Spending the pin and its whole batch but returning asset change without a new pin is refused')
        coins = self.held_coins(self.hv, R)
        keep = self.pq_transfer(self.hv, R, [(self.hx, 5)], coins=coins, signer=pin, pin_change=False)
        self.reject(keep, PIN_MISSING)

        self.log.info('The first RVN output to the holder is the new pin, a second one is ordinary')
        tx = self.build(coins + [pin], [(self.hx.asset(R, 5 * COIN), 0), (self.hx.native, PIN),
                                        (self.hv.asset(R, 15 * COIN), 0), (self.hv.native, PIN),
                                        (self.hv.native, COIN)])
        self.accept(tx)
        self.move(self.hv, self.hx, 5)
        new_pin = self.pin_coins(self.hv)
        self.check([(c['txid'], c['vout']) for c in new_pin] == [(tx.hash, 3)],
                   'the pin is not the first RVN output: %s' % new_pin)
        self.accept(self.build([tx_coin(tx, 4)], []))
        self.reject(self.build(new_pin, []), PIN_SPEND)

        self.log.info('Restricted dust is not abandoned at the burn address (refused); pins make that unneeded')
        coins = self.held_coins(self.hv, R)
        dust = self.build(coins + new_pin, [(self.burn_transfer(R, 15 * COIN), 0)])
        self.reject(dust, 'bad-pq-asset-output')

        self.log.info('Batch assets move without the pin, signed by ordinary RVN; the pin is then ordinary')
        top = self.funding_tx([(self.hv.native, 2 * COIN)])
        self.accept_block([top])
        signer = tx_coin(top, 0)
        self.accept(self.pq_transfer(self.hv, R, [(self.hx, 15)], coins=coins, signer=signer))
        self.move(self.hv, self.hx, 15)
        self.check(self.pin_coins(self.hv) == [], 'a pin stayed live after its batch left')
        self.accept(self.build(new_pin, []))

        self.log.info('A later deposit brings its own pin and does not tie up RVN already there')
        leftover = self.ordinary_coins(self.hv)
        self.check(leftover, 'no ordinary RVN left at hv')
        tx = self.build_deposit_with_rvn(self.hx, self.hv, 2)
        self.accept(tx)
        self.move(self.hx, self.hv, 2)
        pins = self.pin_coins(self.hv)
        self.check([(c['txid'], c['vout']) for c in pins] == [(tx.hash, 1)], 'deposit pin: %s' % pins)
        self.reject(self.build(pins, []), PIN_SPEND)
        self.accept(self.build([leftover[0]], []))
        self.check_state('pin interplay')
        # One more block over everything, then a final cross-node check
        self.gen(3)
        self.check_state('final')

    def deposit_without_pin(self, source, dest, amount):
        """A transfer to dest that pays it no RVN (createrawtransaction-style)."""
        coins = self.held_coins(source, R)
        signer_in, signer_out = self.signer_for(source, coins)
        total = sum(c['amount'] for c in coins)
        outputs = [(dest.asset(R, amount * COIN), 0)]
        if total > amount * COIN:
            outputs.append((source.asset(R, total - amount * COIN), 0))
        return self.build(coins + signer_in, outputs + signer_out)

    def forget(self, txids):
        """Abandon evicted transactions, so the wallets stop treating their inputs as spent."""
        for node in self.nodes:
            for txid in txids:
                try:
                    node.abandontransaction(txid)
                except JSONRPCException:
                    pass

    def burn_transfer(self, name, amount):
        """A classical transfer script to the global burn address."""
        script = self.address_spk(GLOBAL_BURN_ADDRESS)
        payload = b'rvnt' + ser_string(name.encode()) + struct.pack('<q', amount)
        return script + bytes([OP_RVN_ASSET]) + push(payload) + bytes([0x75])

    def build_deposit_with_rvn(self, source, dest, amount):
        """A hand-built transfer to dest paying its 1 sat pin (output 1)."""
        coins = self.held_coins(source, R)
        signer_in, signer_out = self.signer_for(source, coins)
        total = sum(c['amount'] for c in coins)
        outputs = [(dest.asset(R, amount * COIN), 0), (dest.native, PIN)]
        if total > amount * COIN:
            outputs.append((source.asset(R, total - amount * COIN), 0))
        return self.build(coins + signer_in, outputs + signer_out)


if __name__ == '__main__':
    P2AHRestrictedChainsTest().main()
