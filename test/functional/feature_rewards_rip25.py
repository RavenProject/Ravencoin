#!/usr/bin/env python3
# Copyright (c) 2026 The Raven Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.

"""Rewards (requestsnapshot, distributereward, getdistributestatus) once assets are PQ-protected.

A snapshot lists holders by their 20-byte holder ID. For a classical holder that
is a real address. For a PQ key, a PQ script or a P2AH nobody has the key to that
address, so paying it loses the money. Each case checks where every satoshi went,
and that the payouts never add up to more than the gross amount.

A case that finds what looks like a bug records it, the others still run, and all
recorded failures are raised at the end.
"""

from decimal import Decimal, ROUND_DOWN
import os
import traceback

from test_framework.authproxy import JSONRPCException
from test_framework.mininode import CTransaction, CTxOut, from_hex
from test_framework.script import hash160
from test_framework.test_framework import RavenTestFramework
from test_framework.test_node import TestNode
from test_framework.util import assert_equal, connect_nodes_bi, sync_blocks, sync_mempools, wait_until

ARGS = ['-assetindex', '-fallbackfee=0.0001', '-vbparams=pq_assets:0:999999999999']
PAYER_ARGS = ARGS + ['-minrewardheight=15', '-debug=rewards']
COIN = 100000000
WAIT = 15
ST_PROCESSING, ST_COMPLETE, ST_LOW_FUNDS, ST_LOW_REWARDS, ST_STUCK, ST_FAILED_CREATE, ST_INVALIDATED = 1, 2, 3, 5, 6, 8, 10
ST_NO_RECIPIENTS = 11


def sat(value):
    return int(Decimal(value) * COIN)


def coin(sats):
    return Decimal(sats) / COIN


def floor_share(owned, total, gross, units=8):
    """The exact share in satoshis, rounded down to the payout asset's units."""
    step = 10 ** (8 - units)
    return owned * gross // total // step * step


def holder_of(out):
    """The holder ID an output is held under, the key a snapshot uses. Decoders show a
    protected holder's real destination in addresses and its 20-byte ID as holder_id."""
    return out['scriptPubKey'].get('holder_id') or out['scriptPubKey']['addresses'][0]


# ---------------- PQ pins (src/consensus/pqanchorbind.h) ----------------
# Once protected assets and P2AH are active, a transaction paying an asset to a
# PQ address (witness v2/v3) must also pay RVN to that address; the first such
# output is the pin, tied to the assets the transaction put there. The wallet
# adds pins itself; createrawtransaction does not, so this test adds a 1 sat pin
# to every transaction it builds by hand, and never uses a pin as a signer.

PIN_SAT = 1
PIN_MAX = 1000  # an RVN output this small at a PQ address is treated as a pin, never as a signer


def _push_size(script, i):
    """(payload length, header length) of the push at script[i], or (None, 0)."""
    op = script[i]
    if op < 0x4c:
        return op, 1
    if op == 0x4c:
        return script[i + 1], 2
    if op == 0x4d:
        return int.from_bytes(script[i + 1:i + 3], 'little'), 3
    if op == 0x4e:
        return int.from_bytes(script[i + 1:i + 5], 'little'), 5
    return None, 0


def pq_pin_script(script):
    """The RVN script a pin for this output pays, if the output pays an asset to a PQ key or script."""
    s = bytes(script)
    # Bare witness v2/v3 program followed by an asset payload
    if len(s) > 34 and s[0] in (0x52, 0x53) and s[1] == 0x20 and s[34] == 0xc0:
        return s[:34]
    # Protected holder form: OP_1 <form> <holder id> DROP DROP OP_RVN_ASSET <payload> <program>
    # (form 0x51 is a PQ key, 0x53 a PQ script; 0x54, a P2AH, needs no pin)
    if len(s) > 26 and s[0] == 0x51 and s[1] in (0x51, 0x53) and s[2] == 20 \
            and s[23:25] == b'\x75\x75' and s[25] == 0xc0:
        size, header = _push_size(s, 26)
        if size is not None and len(s) == 26 + header + size + 32:
            return bytes([0x52 if s[1] == 0x51 else 0x53, 0x20]) + s[-32:]
    return None


def add_pq_pins(tx, fund_out=None):
    """Give every PQ address tx pays an asset to a 1 sat pin, unless it has one already.

    The pin goes just before an RVN output already paying that address, so that
    output stays ordinary RVN, else just before the first asset output paying it
    (an issue's asset outputs have to stay last). With fund_out (an output of tx)
    the pins are paid out of it, otherwise out of the fee. Returns the count added."""
    needed = []
    for out in tx.vout:
        pin = pq_pin_script(out.scriptPubKey)
        if pin is not None and pin not in needed:
            needed.append(pin)
    added = 0
    for pin in needed:
        at = next((i for i, out in enumerate(tx.vout) if bytes(out.scriptPubKey) == pin), None)
        if at is not None and tx.vout[at].nValue <= PIN_MAX:
            continue
        if at is None:
            at = next(i for i, out in enumerate(tx.vout) if pq_pin_script(out.scriptPubKey) == pin)
        tx.vout.insert(at, CTxOut(PIN_SAT, pin))
        added += 1
    if fund_out is not None:
        fund_out.nValue -= added * PIN_SAT
    return added


def pin_hand_built_transactions(node):
    """Make node.signrawtransaction add pins to an unsigned transaction before signing it."""
    def signrawtransaction(hexstring, *args, **kwargs):
        try:
            tx = from_hex(CTransaction(), hexstring)
            unsigned = tx.vin and all(len(txin.scriptSig) == 0 for txin in tx.vin) and tx.wit.is_null()
        except Exception:
            unsigned = False
        if unsigned and add_pq_pins(tx):
            hexstring = tx.serialize_without_witness().hex()
        return TestNode.__getattr__(node, 'signrawtransaction')(hexstring, *args, **kwargs)
    node.signrawtransaction = signrawtransaction


def ordinary_coins(node, address, minconf=1):
    """RVN coins at a PQ address that are not pins, so a hand-built spend can sign with them."""
    return [c for c in node.listunspent(minconf, 9999999, [address])
            if c['amount'] * 100000000 > PIN_MAX and 'asset' not in c]


class Holder:
    def __init__(self, kind, dest, pay_to, holder_id):
        self.kind = kind
        self.dest = dest            # where it receives an asset
        self.pay_to = pay_to        # where RVN paid to it can be spent
        self.id = holder_id         # the address a snapshot lists it under


class RewardsRIP25Test(RavenTestFramework):
    def set_test_params(self):
        self.setup_clean_chain = True
        self.num_nodes = 3
        self.extra_args = [ARGS, PAYER_ARGS, ARGS]

    # ---------------- bookkeeping ----------------

    def bug(self, severity, message):
        self.failures.append('[%s] %s' % (severity, message))
        self.log.error('BUG [%s] %s', severity, message)

    def check(self, condition, severity, message):
        if not condition:
            self.bug(severity, message)
        return condition

    def run_case(self, case):
        self.log.info('=== %s', case.__name__)
        try:
            if self.payer.getbalance() < 300:
                self.fund_payer(1000)
            case()
            self.ran.append(case.__name__)
        except (AssertionError, JSONRPCException, KeyError, IndexError, TypeError, ValueError) as e:
            self.bug('CASE ABORTED', '%s: %r\n%s' % (case.__name__, e, traceback.format_exc()))
        self.miner.generate(1)
        sync_blocks(self.nodes, timeout=60)

    def mine(self, count=1):
        hashes = self.miner.generate(count)
        sync_blocks(self.nodes, timeout=60)
        return hashes

    def relay(self):
        sync_mempools(self.nodes, timeout=30)

    def reach_miner(self, txids):
        """Wait for particular transactions to reach the miner, whatever else the mempools hold."""
        wait_until(lambda: all(txid in self.miner.getrawmempool() for txid in txids),
                   err_msg='payout did not reach the miner', timeout=120)

    @property
    def miner(self):
        return self.nodes[0]

    @property
    def payer(self):
        return self.nodes[1]

    @property
    def wallet(self):
        return self.nodes[2]

    # ---------------- holders ----------------

    def key_holder(self):
        dest = self.wallet.getnewpqassetaddress()
        holder_id, pq_address = dest.split('|')
        return Holder('key', dest, pq_address, holder_id)

    def script_holder(self):
        info = self.wallet.addpqmultisigaddress(1, [self.wallet.getnewpqaddress()])
        return Holder('script', info['asset_destination'], info['address'], info['asset_destination'].split('|')[0])

    def p2ah_holder(self, auth_owner):
        """A P2AH held by the miner's wallet, committing to the owner token of one of its assets."""
        info = self.miner.addassetauthaddress(1, [auth_owner])
        funding = self.miner.listunspent()[0]
        raw = self.miner.createrawtransaction([{'txid': funding['txid'], 'vout': funding['vout']}],
                                              {info['address']: {'transfer': {auth_owner: 1}}})
        out = self.miner.decoderawtransaction(raw)['vout'][0]
        assert_equal(out['scriptPubKey']['addresses'], [info['address']])
        return Holder('p2ah', info['address'], info['address'], holder_of(out))

    def issue_to(self, name, shares, units=0):
        """Issue an asset from the miner and hand it to the holders in one transaction."""
        node = self.miner
        total = sum(shares.values())
        issuer = node.getnewpqassetaddress()
        node.issue(name, total, issuer, '', units)
        self.mine()
        return self.give(name, issuer, shares)

    def give(self, name, issuer, shares):
        node = self.miner
        anchor_txid = node.sendtoaddress(issuer.split('|')[1], 3)
        self.mine()
        anchor = [c for c in node.listunspent(1, 9999999, [issuer.split('|')[1]]) if c['txid'] == anchor_txid][0]
        coins = node.listmyassets(name, True)[name]['outpoints']
        inputs = [{'txid': c['txid'], 'vout': c['vout']} for c in coins]
        available = sum(Decimal(c['amount']) for c in coins)
        fee = self.fee_coin(node, skip=anchor)
        inputs += [{'txid': anchor['txid'], 'vout': anchor['vout']}, {'txid': fee['txid'], 'vout': fee['vout']}]
        outputs = {anchor['address']: anchor['amount'], node.getnewaddress(): fee['amount'] - Decimal('0.1')}
        sent = Decimal(0)
        for holder, amount in shares.items():
            outputs[holder.dest] = {'transfer': {name: amount}}
            sent += Decimal(amount)
        if available > sent:
            outputs[issuer] = {'transfer': {name: float(available - sent)}}
        signed = node.signrawtransaction(node.createrawtransaction(inputs, outputs))
        assert signed['complete'], signed
        node.sendrawtransaction(signed['hex'])
        self.mine()
        return issuer

    @staticmethod
    def fee_coin(node, need=Decimal(1), skip=None):
        for candidate in sorted(node.listunspent(1), key=lambda c: c['amount']):
            if skip and (candidate['txid'], candidate['vout']) == (skip['txid'], skip['vout']):
                continue
            # A PQ program's RVN may be a pin, spendable only with its batch of
            # assets, so never use one as a plain fee coin
            if candidate.get('scriptPubKey', '')[:4] in ('5220', '5320'):
                continue
            if candidate['spendable'] and candidate['amount'] >= need:
                return candidate
        raise AssertionError('no fee coin')

    def received(self, address, minconf=1):
        """RVN the wallet received at an address, leaving out the 1 sat pins that came with its assets."""
        # Payouts here are at least 0.0001 RVN; pins are 1 sat each
        return self.wallet.getreceivedbyaddress(address, minconf).quantize(Decimal('0.0001'), rounding=ROUND_DOWN)

    def fund_payer(self, amount):
        self.miner.sendtoaddress(self.payer.getnewaddress(), amount)
        self.mine()

    def empty_payer(self):
        """Send the payer's whole RVN balance back, so a case controls exactly what it can pay."""
        # Pins count in getbalance, but only a spend of their batch can move
        # them, so the wallet won't select them for a plain send
        balance = sum(c['amount'] for c in self.payer.listunspent(0)
                      if c['spendable'] and not (c.get('scriptPubKey', '')[:4] in ('5220', '5320')
                                                 and c['amount'] * COIN <= PIN_MAX))
        if balance > 0:
            self.payer.sendtoaddress(self.miner.getnewaddress(), balance, '', '', True)
            self.relay()
        self.mine()

    # ---------------- snapshots and payouts ----------------

    def snapshot_at_next_height(self, name):
        """Request a snapshot of the next block, so the block's own transfers are in it."""
        height = self.miner.getblockcount() + 1
        self.payer.requestsnapshot(name, height)
        return height

    def ripe(self, height):
        """Mine until the payer's minimum confirmation count is reached."""
        missing = height + WAIT - self.miner.getblockcount()
        if missing > 0:
            self.mine(missing)

    def distribute(self, name, height, asset, gross, excluded=None):
        """Run distributereward and return the transactions it created."""
        before = set(self.payer.getrawmempool())
        args = [name, height, asset, gross] + ([excluded] if excluded is not None else [])
        self.payer.distributereward(*args)
        return [txid for txid in self.payer.getrawmempool() if txid not in before]

    def status(self, name, height, asset, gross, excluded=None):
        args = [name, height, asset, gross] + ([excluded] if excluded is not None else [])
        result = self.payer.getdistributestatus(*args)
        return result['Status'] if isinstance(result, dict) else result

    def rvn_paid(self, txids):
        """RVN each address received from these transactions, leaving out the payer's change."""
        paid = {}
        for txid in txids:
            for out in self.payer.getrawtransaction(txid, True)['vout']:
                for address in out['scriptPubKey'].get('addresses', []):
                    if address not in self.is_mine_cache:
                        self.is_mine_cache[address] = bool(self.payer.validateaddress(address).get('ismine'))
                    if not self.is_mine_cache[address]:
                        paid[address] = paid.get(address, 0) + sat(out['value'])
        return paid

    def asset_paid(self, txids, name, holders):
        """An asset each listed holder ID received from these transactions. Anything else is the payer's change."""
        paid = {}
        for txid in txids:
            for out in self.payer.getrawtransaction(txid, True)['vout']:
                asset = out['scriptPubKey'].get('asset')
                if asset and asset['name'] == name:
                    address = holder_of(out)
                    if address in holders:
                        paid[address] = paid.get(address, 0) + sat(asset['amount'])
        return paid

    def check_gross(self, paid, gross, label):
        total = sum(paid.values())
        self.check(total <= sat(gross), 'CRITICAL', '%s: paid %s, gross is %s' % (label, coin(total), gross))
        return total

    def check_snapshot(self, name, height, expected):
        """getsnapshot must show the same balances as the chain had at that height."""
        snapshot = self.payer.getsnapshot(name, height)
        assert snapshot, 'no snapshot of %s at %d' % (name, height)
        owners = {o['address']: Decimal(o['amount_owned']) for o in snapshot['owners']}
        self.check(owners == expected, 'HIGH', 'snapshot of %s at %d: %s, expected %s' % (name, height, owners, expected))
        return owners

    # ---------------- run ----------------

    def run_test(self):
        self.failures, self.ran, self.is_mine_cache = [], [], {}
        for node in self.nodes:
            pin_hand_built_transactions(node)
        self.miner.generate(450)
        sync_blocks(self.nodes, timeout=120)
        assert_equal(self.miner.getblockchaininfo()['bip9_softforks']['assets']['status'], 'active')

        # A classical holder can only exist from before the PQ rules
        self.legacy_holder = self.wallet.getnewaddress()
        self.miner.issue('LEGACYHELD', 40, self.legacy_holder)
        self.mine()
        self.mine(870 - self.miner.getblockcount())
        forks = self.miner.getblockchaininfo()['bip9_softforks']
        assert_equal(forks['pq_assets']['status'], 'active')
        assert_equal(forks['assetauth']['status'], 'active')
        self.log.info('PQ rules active at height %d', self.miner.getblockcount())
        self.fund_payer(100)

        # The P2AH holders' authority, in the miner's wallet
        self.auth_holder = self.miner.getnewpqassetaddress()
        self.miner.issue('AUTHROOT', 1, self.auth_holder)
        self.mine()
        # The issue pinned AUTHROOT! at a PQ key, so it can sign a P2AH. Ordinary RVN
        # there signs its moves.
        self.miner.sendtoaddress(self.auth_holder.split('|')[1], 3)
        self.mine()

        for case in (self.test_rpc_refusals,
                     self.test_rvn_to_key_holders,
                     self.test_rvn_to_script_holder,
                     self.test_rvn_to_p2ah_holder,
                     self.test_rvn_to_classical_holder,
                     self.test_rvn_to_holder_who_left,
                     self.test_asset_to_holder_who_left,
                     self.test_other_coins_at_a_program_after_snapshot,
                     self.test_two_forms_are_withheld,
                     self.test_asset_to_key_holders,
                     self.test_asset_to_script_holder,
                     self.test_asset_to_p2ah_holder,
                     self.test_rounding_rvn,
                     self.test_rounding_asset_units,
                     self.test_rounding_large_asset,
                     self.test_dust_share,
                     self.test_all_shares_dust,
                     self.test_status_after_completion,
                     self.test_stuck_recovers,
                     self.test_exclude_lists,
                     self.test_exclude_forms,
                     self.test_frozen_and_restricted_holders,
                     self.test_snapshot_contents_and_timing,
                     self.test_snapshot_across_reorg,
                     self.test_paid_then_reorg,
                     self.test_restart_between_batches,
                     self.test_kill_after_payment):
            self.run_case(case)

        self.log.info('Ran %d cases: %s', len(self.ran), ', '.join(self.ran))
        if self.failures:
            raise AssertionError('%d failure(s):\n%s' % (len(self.failures), '\n'.join(self.failures)))

    # ---------------- cases ----------------

    def rpc_refuses(self, text, method, *args):
        try:
            result = getattr(self.payer, method)(*args)
            self.bug('MEDIUM', '%s%s was accepted: %s' % (method, args, result))
        except JSONRPCException as e:
            self.check(text in e.error['message'], 'LOW', '%s%s said %s' % (method, args, e.error['message']))

    def test_rpc_refusals(self):
        holder = self.key_holder()
        self.issue_to('REFUSALS', {holder: 10})
        tip = self.miner.getblockcount()
        self.rpc_refuses('greater than current', 'requestsnapshot', 'REFUSALS', tip)
        self.rpc_refuses('does not exist', 'requestsnapshot', 'NOSUCHASSET', tip + 5)
        self.rpc_refuses('not allowed', 'requestsnapshot', 'REFUSALS!', tip + 5)
        self.rpc_refuses('valid asset name', 'requestsnapshot', 'no such asset', tip + 5)
        # The boundary: the next block can be snapshotted
        height = self.snapshot_at_next_height('REFUSALS')
        self.mine()
        self.rpc_refuses('recommended to wait', 'distributereward', 'REFUSALS', height, 'RVN', 1)
        self.mine(WAIT - 1)
        # One block short of the minimum
        self.rpc_refuses('recommended to wait', 'distributereward', 'REFUSALS', height, 'RVN', 1)
        # Exactly there: the other checks are reached, and the control below goes through
        self.mine()
        self.rpc_refuses('less than or equal', 'distributereward', 'REFUSALS', self.miner.getblockcount() + 1, 'RVN', 1)
        self.rpc_refuses('request not found', 'distributereward', 'REFUSALS', height - 1, 'RVN', 1)
        self.rpc_refuses('valid asset name', 'distributereward', 'bad name', height, 'RVN', 1)
        self.rpc_refuses('not allowed', 'distributereward', 'REFUSALS!', height, 'RVN', 1)
        self.rpc_refuses('ownership token', 'distributereward', 'REFUSALS', height, 'REFUSALS', 1)
        self.rpc_refuses('not allowed', 'distributereward', 'REFUSALS', height, 'REFUSALS!', 1)
        self.rpc_refuses('range', 'distributereward', 'REFUSALS', height, 'RVN', -1)
        self.rpc_refuses('Invalid change', 'distributereward', 'REFUSALS', height, 'RVN', 1, '', 'not an address')
        self.check(self.status('REFUSALS', height, 'RVN', 1) == 'Distribution not found', 'LOW',
                   'a refused distribution left a record')
        # Positive control, and the same one a second time
        self.distribute('REFUSALS', height, 'RVN', 1)
        self.rpc_refuses('already be created', 'distributereward', 'REFUSALS', height, 'RVN', 1)
        self.mine()
        # A cancelled request: no more distributions from it
        cancelled = self.snapshot_at_next_height('REFUSALS')
        self.payer.cancelsnapshotrequest('REFUSALS', cancelled)
        self.mine(WAIT + 1)
        self.rpc_refuses('request not found', 'distributereward', 'REFUSALS', cancelled, 'RVN', 1)
        self.check(not self.payer.getsnapshot('REFUSALS', cancelled), 'LOW', 'a cancelled request was still snapshotted')

    def test_rvn_to_key_holders(self):
        self.log.info('PQ key holders: the payout goes to the PQ address, not to the ID')
        first, second, third = self.key_holder(), self.key_holder(), self.key_holder()
        self.issue_to('KEYRVN', {first: 50, second: 30, third: 20})
        height = self.snapshot_at_next_height('KEYRVN')
        self.ripe(height)
        self.check_snapshot('KEYRVN', height, {first.id: 50, second.id: 30, third.id: 20})
        gross = Decimal(10)
        txids = self.distribute('KEYRVN', height, 'RVN', gross)
        assert txids, 'no payout transaction: status %s' % self.status('KEYRVN', height, 'RVN', gross)
        paid = self.rvn_paid(txids)
        self.check_gross(paid, gross, 'key holders')
        expected = {first.pay_to: 5 * COIN, second.pay_to: 3 * COIN, third.pay_to: 2 * COIN}
        self.check(paid == expected, 'CRITICAL', 'key holders paid %s, expected %s' % (paid, expected))
        self.relay()
        self.mine()
        self.check(self.received(first.pay_to, 1) == 5, 'HIGH', 'the wallet did not get the payout')
        status = self.status('KEYRVN', height, 'RVN', gross)
        self.check(status != ST_STUCK, 'HIGH', 'a payout that confirmed normally is marked STUCK_TX (%d): the block check runs '
                   'after the mempool dropped the transaction and before the wallet saw the block, and no later batch will run' % status)
        # Mining further never pays again
        self.mine(3)
        self.check(self.received(first.pay_to, 1) == 5, 'CRITICAL', 'the payout repeated')

    def form_case(self, label, name, form_holder, other):
        """A form holder and a key holder with equal stakes. The money must reach what the form holder can spend."""
        self.issue_to(name, {form_holder: 50, other: 50})
        height = self.snapshot_at_next_height(name)
        self.ripe(height)
        self.check_snapshot(name, height, {form_holder.id: 50, other.id: 50})
        gross = Decimal(8)
        txids = self.distribute(name, height, 'RVN', gross)
        status = self.status(name, height, 'RVN', gross)
        self.relay()
        self.mine()
        if not txids:
            self.bug('HIGH', '%s holder: no payout at all, status %s, and the other holder gets nothing either' % (label, status))
            return
        paid = self.rvn_paid(txids)
        self.check_gross(paid, gross, label)
        self.check(paid.get(other.pay_to, 0) == 4 * COIN, 'HIGH', '%s: the key holder got %s' % (label, paid))
        if paid.get(form_holder.pay_to, 0) == 4 * COIN:
            return
        for address, amount in paid.items():
            if address != other.pay_to:
                info = self.wallet.validateaddress(address)
                mine = info.get('ismine') or self.miner.validateaddress(address).get('ismine')
                self.bug('CRITICAL', 'MONEY LOST: %s holder: %s RVN went to %s (script %s), which no wallet owns, instead of '
                         'its real address %s' % (label, coin(amount), address, info.get('scriptPubKey'), form_holder.pay_to)
                         if not mine else '%s holder: %s RVN went to %s, not to %s' % (label, coin(amount), address, form_holder.pay_to))

    def test_rvn_to_script_holder(self):
        self.form_case('script', 'SCRIPTRVN', self.script_holder(), self.key_holder())

    def test_rvn_to_p2ah_holder(self):
        self.form_case('P2AH', 'P2AHRVN', self.p2ah_holder('AUTHROOT!'), self.key_holder())

    def test_rvn_to_classical_holder(self):
        self.log.info('A holder from before the PQ rules can still get paid at its real address')
        height = self.snapshot_at_next_height('LEGACYHELD')
        self.ripe(height)
        self.check_snapshot('LEGACYHELD', height, {self.legacy_holder: 40})
        txids = self.distribute('LEGACYHELD', height, 'RVN', 3)
        assert txids, 'no payout'
        paid = self.rvn_paid(txids)
        self.check(paid == {self.legacy_holder: 3 * COIN}, 'HIGH', 'classical payout %s' % paid)
        self.relay()
        self.mine()
        self.check(self.received(self.legacy_holder, 1) == 3, 'HIGH', 'classical holder not paid')

    def test_rvn_to_holder_who_left(self):
        self.log.info('A PQ key holder that moved everything after the snapshot: no coin shows its program any more')
        holder, stays = self.key_holder(), self.key_holder()
        self.issue_to('LEFTRVN', {holder: 50, stays: 50})
        height = self.snapshot_at_next_height('LEFTRVN')
        self.mine()
        # Spend the holder's asset, signed by one-shot RVN, leaving nothing at this program
        wallet = self.wallet
        self.sweep_program('LEFTRVN', holder, 50, self.miner.getnewpqassetaddress())
        self.relay()
        self.ripe(height)
        self.check(not wallet.listunspent(0, 9999999, [holder.pay_to]), 'HIGH', 'the setup left a coin at the program')
        txids = self.distribute('LEFTRVN', height, 'RVN', 6)
        assert txids, 'no payout'
        paid = self.rvn_paid(txids)
        self.check_gross(paid, Decimal(6), 'left')
        self.check(paid.get(stays.pay_to, 0) == 3 * COIN, 'HIGH', 'the holder who stayed got %s' % paid)
        if paid.get(holder.id):
            self.bug('CRITICAL', 'MONEY LOST: a PQ key holder that had moved its coins after the snapshot was paid at '
                     '%s, its holder ID, which no key can spend, instead of %s: %s RVN' %
                     (holder.id, holder.pay_to, coin(paid[holder.id])))
        self.check(paid.get(holder.pay_to, 0) == 3 * COIN, 'HIGH', 'the departed holder did not get its share: %s' % paid)
        self.relay()
        self.mine()

    def sweep_program(self, name, holder, amount, destination):
        """Move the holder's one asset coin away with every RVN coin at its program: a one-shot
        signer and the pin that came with the asset. The pin may go because its whole batch,
        that asset coin, is spent in the same transaction."""
        wallet = self.wallet
        self.miner.sendtoaddress(holder.pay_to, 1)
        self.mine()
        coins = [c for c in wallet.listmyassets(name, True)[name]['outpoints'] if self.is_held_by(c, holder)]
        assert_equal(len(coins), 1)
        rvn = wallet.listunspent(1, 9999999, [holder.pay_to])
        assert ordinary_coins(wallet, holder.pay_to), rvn
        inputs = [{'txid': c['txid'], 'vout': c['vout']} for c in coins + rvn]
        raw = wallet.createrawtransaction(
            inputs, {destination: {'transfer': {name: amount}},
                     wallet.getnewaddress(): sum(c['amount'] for c in rvn) - Decimal('0.1')})
        signed = wallet.signrawtransaction(raw)
        assert signed['complete'], signed
        return wallet.sendrawtransaction(signed['hex'])

    def move_everything(self, name, holder, amount):
        """Spend the holder's asset with one-shot RVN, leaving nothing at its program."""
        wallet = self.wallet
        self.sweep_program(name, holder, amount, self.miner.getnewpqassetaddress())
        self.relay()
        self.mine()
        assert not wallet.listunspent(0, 9999999, [holder.pay_to]), 'the setup left a coin at the program'

    def test_asset_to_holder_who_left(self):
        self.log.info('An asset payout to a PQ key holder that moved everything lands at its protected form')
        holder, stays = self.key_holder(), self.key_holder()
        self.issue_to('LEFTASSET', {holder: 50, stays: 50})
        self.payer_with_asset('PAYLEFT', 1000)
        height = self.snapshot_at_next_height('LEFTASSET')
        self.mine()
        self.move_everything('LEFTASSET', holder, 50)
        self.ripe(height)
        self.fund_anchor(self.payer_anchor('PAYLEFT'))
        txids = self.distribute('LEFTASSET', height, 'PAYLEFT', Decimal(100))
        assert txids, 'no payout, status %s' % self.status('LEFTASSET', height, 'PAYLEFT', Decimal(100))
        paid = self.asset_paid(txids, 'PAYLEFT', (holder.id, stays.id))
        self.check(paid == {holder.id: 50 * COIN, stays.id: 50 * COIN}, 'HIGH', 'paid %s' % paid)
        for txid in txids:
            for out in self.payer.getrawtransaction(txid, True)['vout']:
                asset = out['scriptPubKey'].get('asset')
                if asset and asset['name'] == 'PAYLEFT' and holder_of(out) == holder.id:
                    self.check(out['scriptPubKey']['hex'].startswith('5151'), 'CRITICAL',
                               'MONEY LOST: a departed holder was paid an asset at %s' % out['scriptPubKey']['hex'][:8])
        self.relay()
        self.mine()
        self.check(self.wallet.listmyassets('PAYLEFT').get('PAYLEFT') == 100, 'HIGH',
                   'the holders\' wallet has %s' % self.wallet.listmyassets('PAYLEFT'))

    def test_other_coins_at_a_program_after_snapshot(self):
        self.log.info('RVN sent to a script holder\'s program as a PQ key changes nothing: the snapshot has its form')
        holder, other = self.script_holder(), self.key_holder()
        self.issue_to('SPOOFFORM', {holder: 50, other: 50})
        height = self.snapshot_at_next_height('SPOOFFORM')
        self.mine()
        script = self.wallet.validateaddress(holder.pay_to)['scriptPubKey']
        self.check(script.startswith('5320'), 'HIGH', 'unexpected script form %s' % script)
        node = self.miner
        funding = self.fee_coin(node)
        tx = from_hex(CTransaction(), node.createrawtransaction(
            [{'txid': funding['txid'], 'vout': funding['vout']}], {node.getnewaddress(): funding['amount'] - Decimal('0.5')}))
        for _ in range(8):
            tx.vout.append(CTxOut(COIN // 100, bytes.fromhex('5220' + script[4:])))
        signed = node.signrawtransaction(tx.serialize_without_witness().hex())
        assert signed['complete'], signed
        node.sendrawtransaction(signed['hex'], True)
        self.ripe(height)
        self.mine()
        txids = self.distribute('SPOOFFORM', height, 'RVN', Decimal(8))
        assert txids, 'no payout'
        paid = self.rvn_paid(txids)
        self.check(paid == {holder.pay_to: 4 * COIN, other.pay_to: 4 * COIN}, 'CRITICAL',
                   'MONEY LOST: coins made after the snapshot changed where a script holder was paid: %s' % paid)
        self.relay()
        self.mine()

    def forged_form_output(self, name, amount, holder, prefix):
        """An output of an asset at a holder's program under a form it doesn't use. Anyone can make one."""
        program = bytes.fromhex(self.wallet.validateaddress(holder.pay_to)['scriptPubKey'][4:])
        payload = bytes([4 + 1 + len(name) + 8]) + b'rvnt' + bytes([len(name)]) + name.encode() + (amount * COIN).to_bytes(8, 'little')
        return CTxOut(0, bytes([0x51, prefix, 20]) + hash160(program) + b'\x75\x75\xc0' + payload + program)

    def test_two_forms_are_withheld(self):
        self.log.info('An ID shown under two forms has no provable destination: never paid, and reported')
        holder, stays = self.key_holder(), self.key_holder()
        name = 'TWOFORMS'
        node = self.miner
        issuer = node.getnewpqassetaddress()
        node.issue(name, 100, issuer)
        self.mine()
        self.give(name, issuer, {holder: 50, stays: 30})
        self.fund_anchor(issuer.split('|')[1])
        coins = node.listmyassets(name, True)[name]['outpoints']
        anchor = ordinary_coins(node, issuer.split('|')[1])[0]
        fee = self.fee_coin(node, skip=anchor)
        outputs = {anchor['address']: anchor['amount'], node.getnewaddress(): fee['amount'] - Decimal('0.5'),
                   issuer: {'transfer': {name: 19}}}
        inputs = [{'txid': c['txid'], 'vout': c['vout']} for c in coins] + \
            [{'txid': anchor['txid'], 'vout': anchor['vout']}, {'txid': fee['txid'], 'vout': fee['vout']}]
        tx = from_hex(CTransaction(), node.createrawtransaction(inputs, outputs))
        tx.vout.append(self.forged_form_output(name, 1, holder, 0x53))
        signed = node.signrawtransaction(tx.serialize_without_witness().hex())
        assert signed['complete'], signed
        node.sendrawtransaction(signed['hex'], True)
        self.mine()
        height = self.snapshot_at_next_height(name)
        self.ripe(height)
        self.check_snapshot(name, height, {holder.id: 51, stays.id: 30, issuer.split('|')[0]: 19})
        gross = Decimal(100)
        txids = self.distribute(name, height, 'RVN', gross)
        assert txids, 'no payout: %s' % self.status(name, height, 'RVN', gross)
        paid = self.rvn_paid(txids)
        self.check(not paid.get(holder.id), 'CRITICAL', 'MONEY LOST: paid the bare holder ID %s' % paid)
        self.check(not paid.get(holder.pay_to), 'CRITICAL', 'paid an unproven form %s' % paid)
        self.check(paid.get(stays.pay_to) == 30 * COIN, 'HIGH', 'the other holder got %s' % paid)
        report = self.payer.getdistributestatus(name, height, 'RVN', gross)
        self.check([w['address'] for w in report['Withheld']] == [holder.id], 'HIGH', 'withheld holder not reported: %s' % report)
        self.check(sat(report['Withheld'][0]['amount']) == 51 * COIN, 'MEDIUM', 'withheld amount: %s' % report)
        self.relay()
        self.mine()
        self.check(self.status(name, height, 'RVN', gross) == ST_COMPLETE, 'MEDIUM', 'status once the rest confirmed')

    def is_held_by(self, outpoint, holder):
        out = self.miner.getrawtransaction(outpoint['txid'], True)['vout'][outpoint['vout']]
        return 'addresses' in out['scriptPubKey'] and holder_of(out) == holder.id

    def payer_with_asset(self, name, amount, units=0):
        """An asset whose owner token and supply are in the payer's wallet at a funded PQ key."""
        payer = self.payer
        holder = payer.getnewpqassetaddress()
        pq_address = holder.split('|')[1]
        self.miner.sendtoaddress(payer.getnewaddress(), 1000)
        self.mine()
        payer.issue(name, amount, holder, '', units)
        self.relay()
        self.mine()
        self.fund_anchor(pq_address)
        return holder

    def fund_anchor(self, pq_address):
        self.miner.sendtoaddress(pq_address, 5)
        self.mine()

    def test_asset_to_key_holders(self):
        self.log.info('An asset payout to key holders lands at their protected form')
        first, second = self.key_holder(), self.key_holder()
        self.issue_to('ASSETKEY', {first: 75, second: 25})
        self.payer_with_asset('PAYKEY', 1000)
        height = self.snapshot_at_next_height('ASSETKEY')
        self.ripe(height)
        self.fund_anchor(self.payer_anchor('PAYKEY'))
        gross = Decimal(100)
        txids = self.distribute('ASSETKEY', height, 'PAYKEY', gross)
        status = self.status('ASSETKEY', height, 'PAYKEY', gross)
        assert txids, 'no payout, status %s' % status
        paid = self.asset_paid(txids, 'PAYKEY', (first.id, second.id))
        self.check_gross(paid, gross, 'asset to keys')
        self.check(paid == {first.id: 75 * COIN, second.id: 25 * COIN}, 'HIGH', 'paid %s' % paid)
        for txid in txids:
            for out in self.payer.getrawtransaction(txid, True)['vout']:
                asset = out['scriptPubKey'].get('asset')
                if asset and asset['name'] == 'PAYKEY' and holder_of(out) in (first.id, second.id):
                    self.check(out['scriptPubKey']['hex'].startswith('5151'), 'CRITICAL', 'not protected: %s' % out)
        self.relay()
        self.mine()
        self.check(self.wallet.listmyassets('PAYKEY').get('PAYKEY') == 100, 'HIGH',
                   'the holders\' wallet has %s' % self.wallet.listmyassets('PAYKEY'))

    def payer_anchor(self, name):
        coin_ = self.payer.listmyassets(name, True)[name]['outpoints'][0]
        out = self.payer.getrawtransaction(coin_['txid'], True)['vout'][coin_['vout']]
        address = holder_of(out)
        for described in self.payer.listpqassetaddresses().get('addresses', []):
            if described.split('|')[0] == address:
                return described.split('|')[1]
        raise AssertionError('no PQ address for ' + address)

    def asset_form_case(self, label, name, pay_name, form_holder):
        """One holder that can't receive at its ID, next to a key holder."""
        other = self.key_holder()
        self.issue_to(name, {form_holder: 50, other: 50})
        self.payer_with_asset(pay_name, 1000)
        height = self.snapshot_at_next_height(name)
        self.ripe(height)
        self.fund_anchor(self.payer_anchor(pay_name))
        gross = Decimal(100)
        before = self.payer.listmyassets(pay_name).get(pay_name)
        txids = self.distribute(name, height, pay_name, gross)
        status = self.status(name, height, pay_name, gross)
        self.relay()
        self.mine()
        if not txids:
            self.bug('HIGH', 'STUCK: an asset payout with a %s holder in it produced no transaction, status %s, so no '
                     'holder is paid, including the key holder. Payer balance unchanged at %s' % (label, status, before))
            self.mine(2)
            status = self.status(name, height, pay_name, gross)
            self.log.info('%s: status after two more blocks: %s', label, status)
            return
        paid = self.asset_paid(txids, pay_name, (other.id, form_holder.id))
        self.check_gross(paid, gross, label)
        self.check(paid.get(other.id, 0) == 50 * COIN, 'HIGH', '%s: key holder got %s' % (label, paid))
        self.check(paid.get(form_holder.id, 0) == 50 * COIN, 'HIGH', '%s: holder got %s' % (label, paid))
        for txid in txids:
            for out in self.payer.getrawtransaction(txid, True)['vout']:
                asset = out['scriptPubKey'].get('asset')
                if asset and asset['name'] == pay_name and holder_of(out) == form_holder.id:
                    want = {'script': '5153', 'P2AH': '5154'}[label]
                    self.check(out['scriptPubKey']['hex'].startswith(want), 'CRITICAL',
                               'MONEY LOST: %s holder paid in a form it cannot spend: %s' % (label, out['scriptPubKey']['hex'][:8]))

    def test_asset_to_script_holder(self):
        self.asset_form_case('script', 'SCRIPTASSET', 'PAYSCRIPT', self.script_holder())

    def test_asset_to_p2ah_holder(self):
        self.asset_form_case('P2AH', 'P2AHASSET', 'PAYP2AH', self.p2ah_holder('AUTHROOT!'))

    def rvn_shares(self, name, stakes, gross, units=8):
        """Pay RVN or an asset and compare each output with the exact share, rounded down."""
        total = sum(stakes.values())
        holders = {self.key_holder(): stake for stake in stakes.values()}
        self.issue_to(name, holders)
        height = self.snapshot_at_next_height(name)
        self.ripe(height)
        txids = self.distribute(name, height, 'RVN', gross)
        paid = self.rvn_paid(txids)
        self.relay()
        self.mine()
        spent = self.check_gross(paid, gross, name)
        for holder, stake in holders.items():
            want = floor_share(stake, total, sat(gross))
            got = paid.get(holder.pay_to, 0)
            self.check(got == want, 'MEDIUM', '%s: stake %s of %s, gross %s: paid %d, the exact share is %d' %
                       (name, stake, total, gross, got, want))
        return spent

    def test_rounding_rvn(self):
        self.log.info('Shares round down and never add up to more than the gross')
        self.rvn_shares('ROUNDTHREE', {i: 1 for i in range(3)}, Decimal(100))
        self.rvn_shares('ROUNDSEVEN', {i: 1 + i for i in range(7)}, Decimal('10.00000001'))
        # The small holder's share is below a satoshi: no output, not an error
        self.rvn_shares('ROUNDSUBSAT', {0: 1, 1: 9000000000}, Decimal(1))

    def test_rounding_asset_units(self):
        self.log.info('Asset payouts round down to the units of the payout asset')
        for name, units, gross in (('PAYU0', 0, Decimal(100)), ('PAYU2', 2, Decimal('100.00')), ('PAYU8', 8, Decimal('1.00000001'))):
            first, second, third = self.key_holder(), self.key_holder(), self.key_holder()
            owned = name + 'OWN'
            self.issue_to(owned, {first: 1, second: 1, third: 1})
            self.payer_with_asset(name, 1000, units)
            height = self.snapshot_at_next_height(owned)
            self.ripe(height)
            self.fund_anchor(self.payer_anchor(name))
            txids = self.distribute(owned, height, name, gross)
            assert txids, 'no payout at units %d: status %s' % (units, self.status(owned, height, name, gross))
            paid = self.asset_paid(txids, name, (first.id, second.id, third.id))
            self.check_gross(paid, gross, name)
            step = 10 ** (8 - units)
            want = sat(gross) // step * step // 3 // step * step
            for holder in (first, second, third):
                self.check(paid.get(holder.id, 0) == want, 'MEDIUM', '%s: paid %s, expected %d each' % (name, paid, want))
            self.relay()
            self.mine()

        self.log.info('A gross finer than the units is rounded, not over paid')
        first = self.key_holder()
        self.issue_to('FINEROWN', {first: 3})
        self.payer_with_asset('PAYFINE', 1000, 0)
        height = self.snapshot_at_next_height('FINEROWN')
        self.ripe(height)
        self.fund_anchor(self.payer_anchor('PAYFINE'))
        try:
            txids = self.distribute('FINEROWN', height, 'PAYFINE', Decimal('1.5'))
            paid = self.asset_paid(txids, 'PAYFINE', (first.id,))
            self.check(sum(paid.values()) <= COIN, 'HIGH', 'units 0 payout of 1.5 paid %s' % paid)
            self.relay()
            self.mine()
        except JSONRPCException as e:
            self.log.info('a gross finer than the units is refused: %s', e.error['message'])

    def test_rounding_large_asset(self):
        self.log.info('Amounts near the 64-bit mantissa of the share calculation stay within the gross')
        holders = {self.key_holder(): stake for stake in (1, 2, 4, 7, 11)}
        self.issue_to('HUGEOWN', holders)
        gross = Decimal(21000000000)
        self.payer_with_asset('HUGEPAY', gross, 8)
        height = self.snapshot_at_next_height('HUGEOWN')
        self.ripe(height)
        self.fund_anchor(self.payer_anchor('HUGEPAY'))
        txids = self.distribute('HUGEOWN', height, 'HUGEPAY', gross)
        assert txids, 'no payout: status %s' % self.status('HUGEOWN', height, 'HUGEPAY', gross)
        paid = self.asset_paid(txids, 'HUGEPAY', [holder.id for holder in holders])
        total = self.check_gross(paid, gross, 'MAX_MONEY payout')
        # Rounding may leave a little behind, not a meaningful part
        self.check(sat(gross) - total < 100, 'LOW', 'a MAX_MONEY payout left %d satoshis behind' % (sat(gross) - total))
        for holder, stake in holders.items():
            want = floor_share(stake, 25, sat(gross))
            got = paid.get(holder.id, 0)
            self.check(abs(got - want) <= 1 and got <= want + 1, 'MEDIUM', 'stake %d: paid %d, exact %d' % (stake, got, want))
        self.relay()
        self.mine()

    def test_dust_share(self):
        self.log.info('One holder whose share is under the dust limit must not stop everyone else')
        large, tiny = self.key_holder(), self.key_holder()
        self.issue_to('DUSTSHARE', {large: 1000000, tiny: 1})
        height = self.snapshot_at_next_height('DUSTSHARE')
        self.ripe(height)
        gross = Decimal(1)   # the tiny holder's share is 99 satoshis
        txids = self.distribute('DUSTSHARE', height, 'RVN', gross)
        status = self.status('DUSTSHARE', height, 'RVN', gross)
        if not txids:
            self.bug('HIGH', 'STUCK: a holder of a single unit, with a share under the dust limit, stops the whole payout: '
                     'status %s. Anyone can do this to a distribution by sending themselves one unit before the snapshot' % status)
            self.mine(3)
            self.log.info('Status after three more blocks: %s', self.status('DUSTSHARE', height, 'RVN', gross))
            return
        paid = self.rvn_paid(txids)
        self.check_gross(paid, gross, 'dust')
        self.check(paid.get(large.pay_to, 0) >= floor_share(1000000, 1000001, sat(gross)), 'HIGH', 'large holder got %s' % paid)
        self.check(not paid.get(tiny.pay_to), 'MEDIUM', 'the dust share was sent: %s' % paid)
        report = self.payer.getdistributestatus('DUSTSHARE', height, 'RVN', gross)
        self.check([d['address'] for d in report['Skipped Dust']] == [tiny.id], 'MEDIUM', 'dust share not reported: %s' % report)
        self.relay()
        self.mine()
        self.check(self.status('DUSTSHARE', height, 'RVN', gross) == ST_COMPLETE, 'MEDIUM', 'status once the rest confirmed')

    def test_all_shares_dust(self):
        self.log.info('Nothing above the dust limit: nothing sent, and the status says so')
        first, second = self.key_holder(), self.key_holder()
        self.issue_to('ALLDUST', {first: 1, second: 1})
        height = self.snapshot_at_next_height('ALLDUST')
        self.ripe(height)
        gross = Decimal('0.00000200')
        self.check(not self.distribute('ALLDUST', height, 'RVN', gross), 'HIGH', 'sent dust')
        status = self.status('ALLDUST', height, 'RVN', gross)
        self.check(status == ST_NO_RECIPIENTS, 'LOW', 'status with only dust shares: %s' % status)

    def test_status_after_completion(self):
        self.log.info('The status reports what happened')
        holder = self.key_holder()
        self.issue_to('STATUSES', {holder: 10})
        height = self.snapshot_at_next_height('STATUSES')
        self.ripe(height)
        self.empty_payer()
        gross = Decimal(50)
        self.check(not self.distribute('STATUSES', height, 'RVN', gross), 'HIGH', 'a payer with no money created a payout')
        self.check(self.status('STATUSES', height, 'RVN', gross) == ST_LOW_FUNDS, 'MEDIUM',
                   'status with no funds: %s' % self.status('STATUSES', height, 'RVN', gross))
        self.fund_payer(100)
        # The retry can run before the wallet sees the funding block, so give it a block more
        self.mine()
        wait_until(lambda: self.payer.getrawmempool(), err_msg='no retry', timeout=30)
        self.reach_miner(self.payer.getrawmempool())
        self.mine()
        self.check(self.received(holder.pay_to, 1) == gross, 'HIGH', 'the retry did not pay')
        final = self.status('STATUSES', height, 'RVN', gross)
        self.check(final == ST_COMPLETE, 'LOW', 'status after a fully confirmed payout is %s, expected COMPLETE (%d)' %
                   (final, ST_COMPLETE))
        self.mine(3)
        self.check(self.received(holder.pay_to, 1) == gross, 'CRITICAL', 'paid more than once')
        self.fund_payer(100)

    def test_exclude_lists(self):
        self.log.info('Excluded holders get nothing, and the others split the whole gross')
        first, second, third = self.key_holder(), self.key_holder(), self.key_holder()
        self.issue_to('EXCLUDE', {first: 50, second: 30, third: 20})
        height = self.snapshot_at_next_height('EXCLUDE')
        self.ripe(height)
        gross = Decimal(10)

        def run(excluded, label, want):
            txids = self.distribute('EXCLUDE', height, 'RVN', gross, excluded)
            paid = self.rvn_paid(txids) if txids else {}
            self.check_gross(paid, gross, label)
            self.check(paid == want, 'MEDIUM', 'exclude %s: paid %s, expected %s' % (label, paid, want))
            self.relay()
            self.mine()
            return txids

        run(first.id, 'one ID', {second.pay_to: 6 * COIN, third.pay_to: 4 * COIN})
        run(first.id + ',' + second.id, 'two IDs', {third.pay_to: 10 * COIN})
        # The same holder written as what its owner would actually see
        run(first.pay_to, 'the PQ address of a holder', {second.pay_to: 6 * COIN, third.pay_to: 4 * COIN})
        run(second.dest, 'the descriptor of a holder', {first.pay_to: floor_share(50, 70, 10 * COIN),
                                                         third.pay_to: floor_share(20, 70, 10 * COIN)})
        run(first.id + ', ' + second.id, 'two IDs with a space', {third.pay_to: 10 * COIN})

        # Excluding everyone pays nobody and has to say so
        excluded = ','.join((first.id, second.id, third.id))
        txids = self.distribute('EXCLUDE', height, 'RVN', Decimal(11), excluded)
        self.check(not txids, 'HIGH', 'paid with everyone excluded')
        status = self.status('EXCLUDE', height, 'RVN', Decimal(11), excluded)
        self.check(status not in (ST_PROCESSING, ST_COMPLETE), 'LOW',
                   'a distribution with nobody to pay has status %s, which looks like work in progress' % status)
        self.check(status == ST_NO_RECIPIENTS, 'LOW', 'nobody to pay: status %s' % status)
        self.relay()
        self.mine()

    def test_exclude_forms(self):
        self.log.info('Script and P2AH holders can be excluded by what their owners know them as')
        script, auth, key = self.script_holder(), self.p2ah_holder('AUTHROOT!'), self.key_holder()
        self.issue_to('EXCLFORMS', {script: 50, auth: 30, key: 20})
        height = self.snapshot_at_next_height('EXCLFORMS')
        self.ripe(height)

        def run(gross, excluded, label, want):
            txids = self.distribute('EXCLFORMS', height, 'RVN', gross, excluded)
            paid = self.rvn_paid(txids) if txids else {}
            # The share calculation can land a satoshi under an exact share, never over
            close = set(paid) == set(want) and all(0 <= want[a] - paid[a] <= 1 for a in want)
            self.check(close, 'MEDIUM', 'exclude %s: paid %s, expected %s' % (label, paid, want))
            self.relay()
            self.mine()

        run(Decimal(5), script.pay_to, 'a PQ script address', {auth.pay_to: 3 * COIN, key.pay_to: 2 * COIN})
        run(Decimal(5), script.dest, 'a PQ script descriptor', {auth.pay_to: 3 * COIN, key.pay_to: 2 * COIN})
        run(Decimal(7), auth.dest, 'a P2AH address', {script.pay_to: 5 * COIN, key.pay_to: 2 * COIN})
        run(Decimal(1), ' %s , %s ,' % (script.pay_to, auth.dest), 'spaces and a trailing comma', {key.pay_to: COIN})

        self.log.info('An exclusion that means nothing refuses the call, so nobody is paid by mistake')
        for bad in ('not an address', key.id + ',not an address', key.id + '|' + key.id, key.id[:-1]):
            self.rpc_refuses('Invalid exception address', 'distributereward', 'EXCLFORMS', height, 'RVN', 2, bad)
            self.check(self.status('EXCLFORMS', height, 'RVN', 2, bad) == 'Distribution not found', 'LOW',
                       'a refused exclusion left a record')

    def test_stuck_recovers(self):
        self.log.info('A payout out of the mempool is STUCK_TX, and stops being so when it confirms')
        holder = self.key_holder()
        self.issue_to('STUCKBACK', {holder: 10})
        height = self.snapshot_at_next_height('STUCKBACK')
        self.ripe(height)
        # Without broadcasting the wallet records the transaction and the mempool never has it
        self.restart_node(1, PAYER_ARGS + ['-walletbroadcast=0'])
        connect_nodes_bi(self.nodes, 0, 1)
        connect_nodes_bi(self.nodes, 1, 2)
        before = {t['txid'] for t in self.payer.listtransactions('*', 1000)}
        gross = Decimal(5)
        self.distribute('STUCKBACK', height, 'RVN', gross)
        made = {t['txid'] for t in self.payer.listtransactions('*', 1000)} - before
        assert_equal(len(made), 1)
        txid = made.pop()
        raw = self.payer.gettransaction(txid)['hex']
        self.check(self.status('STUCKBACK', height, 'RVN', gross) == ST_PROCESSING, 'LOW', 'status right after sending')
        self.mine()
        status = self.status('STUCKBACK', height, 'RVN', gross)
        self.check(status == ST_STUCK, 'MEDIUM', 'status of a payout nobody has: %s' % status)
        self.mine()
        self.check(self.status('STUCKBACK', height, 'RVN', gross) == ST_STUCK, 'MEDIUM', 'the stuck status did not last')
        self.miner.sendrawtransaction(raw)
        self.mine()
        status = self.status('STUCKBACK', height, 'RVN', gross)
        self.check(status == ST_COMPLETE, 'HIGH', 'a stuck payout that confirmed has status %s' % status)
        self.check(self.received(holder.pay_to, 1) == gross, 'HIGH', 'the payout did not arrive')
        self.mine(2)
        self.check(self.received(holder.pay_to, 1) == gross, 'CRITICAL', 'paid more than once')
        self.restart_payer()

    def test_frozen_and_restricted_holders(self):
        self.log.info('Restricted ownership asset with a frozen holder')
        node = self.miner
        issuer = node.getnewpqassetaddress()
        node.issue('RESTRICT', 10, issuer)
        self.mine()
        self.fund_anchor(issuer.split('|')[1])
        node.issuerestrictedasset('$RESTRICT', 100, 'true', issuer)
        self.mine()
        free, frozen = self.key_holder(), self.key_holder()
        self.fund_anchor(issuer.split('|')[1])
        node.transfer('$RESTRICT', 60, free.dest)
        self.mine()
        self.fund_anchor(issuer.split('|')[1])
        node.transfer('$RESTRICT', 40, frozen.dest)
        self.mine()
        self.fund_anchor(issuer.split('|')[1])
        node.freezeaddress('$RESTRICT', frozen.id)
        self.mine()
        assert_equal(node.checkaddressrestriction(frozen.id, '$RESTRICT'), True)

        height = self.snapshot_at_next_height('$RESTRICT')
        self.ripe(height)
        self.check_snapshot('$RESTRICT', height, {free.id: 60, frozen.id: 40})
        gross = Decimal(10)
        txids = self.distribute('$RESTRICT', height, 'RVN', gross)
        assert txids, 'no payout: status %s' % self.status('$RESTRICT', height, 'RVN', gross)
        paid = self.rvn_paid(txids)
        self.check_gross(paid, gross, 'restricted')
        # A freeze stops the asset, not RVN sent to the holder
        self.check(paid == {free.pay_to: 6 * COIN, frozen.pay_to: 4 * COIN}, 'HIGH', 'restricted holders paid %s' % paid)
        self.relay()
        self.mine()

        self.log.info('A payout in a restricted asset: the holder would need to pass its verifier')
        qualified = self.key_holder()
        self.issue_to('OWNSRESTR', {qualified: 10})
        payer = self.payer
        holder = payer.getnewpqassetaddress()
        self.miner.sendtoaddress(payer.getnewaddress(), 2000)
        self.mine()
        payer.issue('PAYRESTR', 10, holder)
        self.relay()
        self.mine()
        self.fund_anchor(holder.split('|')[1])
        payer.issuerestrictedasset('$PAYRESTR', 100, 'true', holder)
        self.relay()
        self.mine()
        height = self.snapshot_at_next_height('OWNSRESTR')
        self.ripe(height)
        self.rpc_refuses('ownership token', 'distributereward', 'OWNSRESTR', height, '$PAYRESTR', 10)

    def test_snapshot_contents_and_timing(self):
        self.log.info('A snapshot holds exactly the balances at its height')
        first, second = self.key_holder(), self.key_holder()
        self.issue_to('TIMING', {first: 60, second: 40})
        moved_to = self.key_holder()
        # This transfer confirms in exactly the snapshot block
        height = self.snapshot_at_next_height('TIMING')
        self.miner.sendtoaddress(first.pay_to, 2)
        self.mine()
        self.check_snapshot('TIMING', height, {first.id: 60, second.id: 40})
        coin_ = [c for c in self.wallet.listmyassets('TIMING', True)['TIMING']['outpoints'] if self.is_held_by(c, first)][0]
        anchor = ordinary_coins(self.wallet, first.pay_to)[0]
        raw = self.wallet.createrawtransaction(
            [{'txid': coin_['txid'], 'vout': coin_['vout']}, {'txid': anchor['txid'], 'vout': anchor['vout']}],
            {moved_to.dest: {'transfer': {'TIMING': 60}}, first.pay_to: anchor['amount'] - Decimal('0.1')})
        signed = self.wallet.signrawtransaction(raw)
        assert signed['complete'], signed
        self.wallet.sendrawtransaction(signed['hex'])
        self.relay()
        next_height = self.snapshot_at_next_height('TIMING')
        self.mine()
        self.check_snapshot('TIMING', next_height, {moved_to.id: 60, second.id: 40})
        self.check_snapshot('TIMING', height, {first.id: 60, second.id: 40})
        # After a restart the snapshots are unchanged
        self.restart_payer()
        self.check_snapshot('TIMING', height, {first.id: 60, second.id: 40})
        self.check_snapshot('TIMING', next_height, {moved_to.id: 60, second.id: 40})

        # Paying from the earlier snapshot pays who held it then
        self.ripe(next_height)
        txids = self.distribute('TIMING', height, 'RVN', Decimal(10))
        paid = self.rvn_paid(txids)
        self.check(paid == {first.pay_to: 6 * COIN, second.pay_to: 4 * COIN}, 'HIGH', 'earlier snapshot paid %s' % paid)
        self.relay()
        self.mine()

    def restart_payer(self):
        self.restart_node(1, PAYER_ARGS)
        connect_nodes_bi(self.nodes, 0, 1)
        connect_nodes_bi(self.nodes, 1, 2)

    def transfer_in_wallet(self, name, source, recipient, amount, node=None):
        node = node or self.wallet
        self.miner.sendtoaddress(source.pay_to, 2)
        self.mine()
        coin_ = [c for c in node.listmyassets(name, True)[name]['outpoints'] if self.is_held_by(c, source)][0]
        anchor = ordinary_coins(node, source.pay_to)[0]
        raw = node.createrawtransaction(
            [{'txid': coin_['txid'], 'vout': coin_['vout']}, {'txid': anchor['txid'], 'vout': anchor['vout']}],
            {recipient.dest: {'transfer': {name: amount}}, source.pay_to: anchor['amount'] - Decimal('0.1')})
        signed = node.signrawtransaction(raw)
        assert signed['complete'], signed
        return signed['hex']

    def test_snapshot_across_reorg(self):
        self.log.info('A snapshot height reorganized before the payout shows the new chain')
        first, second, moved_to = self.key_holder(), self.key_holder(), self.key_holder()
        self.issue_to('REORGSNAP', {first: 60, second: 40})
        move = self.transfer_in_wallet('REORGSNAP', first, moved_to, 60)
        height = self.snapshot_at_next_height('REORGSNAP')
        block = self.mine()[0]
        self.check_snapshot('REORGSNAP', height, {first.id: 60, second.id: 40})
        self.mine(3)

        # On the replacement chain the holder moved in the snapshot block
        for node in self.nodes:
            node.invalidateblock(block)
        self.wallet.sendrawtransaction(move)
        self.relay()
        replaced = self.mine()[0]
        assert_equal(self.miner.getblockcount(), height)
        self.check(replaced != block, 'HIGH', 'the block was not replaced')
        self.check_snapshot('REORGSNAP', height, {moved_to.id: 60, second.id: 40})
        self.ripe(height)
        gross = Decimal(10)
        txids = self.distribute('REORGSNAP', height, 'RVN', gross)
        assert txids, 'no payout: status %s' % self.status('REORGSNAP', height, 'RVN', gross)
        paid = self.rvn_paid(txids)
        self.check(paid == {moved_to.pay_to: 6 * COIN, second.pay_to: 4 * COIN}, 'CRITICAL',
                   'after the reorg the payout went by a stale snapshot: %s' % paid)
        self.relay()
        self.mine()

        self.log.info('A chain that is shorter than the snapshot height after the reorg refuses the payout')
        other = self.key_holder()
        self.issue_to('REORGSHORT', {other: 10})
        height = self.miner.getblockcount() + 2
        self.payer.requestsnapshot('REORGSHORT', height)
        blocks = self.mine(2)
        self.mine(WAIT)
        for node in self.nodes:
            node.invalidateblock(blocks[0])
        self.rpc_refuses('less than or equal', 'distributereward', 'REORGSHORT', height, 'RVN', 1)
        self.mine(WAIT + 2)
        self.check_snapshot('REORGSHORT', height, {other.id: 10})

    def test_paid_then_reorg(self):
        self.log.info('A reorg of the snapshot after the payout stops further payouts and is visible')
        first = self.key_holder()
        self.issue_to('PAIDREORG', {first: 10})
        height = self.snapshot_at_next_height('PAIDREORG')
        block = self.mine()[0]
        self.ripe(height)
        gross = Decimal(5)
        txids = self.distribute('PAIDREORG', height, 'RVN', gross)
        assert txids, 'no payout'
        self.relay()
        self.mine()
        self.check(self.received(first.pay_to, 1) == gross, 'HIGH', 'not paid')
        self.check(self.status('PAIDREORG', height, 'RVN', gross) == ST_COMPLETE, 'LOW', 'status before the reorg')
        for node in self.nodes:
            node.invalidateblock(block)
        self.mine(WAIT + 6)
        self.check(self.status('PAIDREORG', height, 'RVN', gross) == ST_INVALIDATED, 'MEDIUM',
                   'status after the snapshot block changed: %s' % self.status('PAIDREORG', height, 'RVN', gross))
        # The confirmed or re-mined payout is one payout
        self.check(self.received(first.pay_to, 1) <= gross, 'CRITICAL',
                   'a reorg made the payout repeat: %s' % self.received(first.pay_to, 1))

    def crafted_holders(self, name, count):
        """Many PQ key holders nobody needs a key for: each is a random program, enough for a snapshot."""
        node = self.miner
        issuer = node.getnewpqassetaddress()
        node.issue(name, count, issuer)
        self.mine()
        programs = []
        remaining = count
        while remaining:
            batch = min(remaining, 400)
            self.fund_anchor(issuer.split('|')[1])
            coins = node.listmyassets(name, True)[name]['outpoints']
            anchor = ordinary_coins(node, issuer.split('|')[1])[0]
            # Each holder's output comes with its pin, so the transaction is large
            fee = self.fee_coin(node, need=Decimal(3), skip=anchor)
            left = sum(Decimal(c['amount']) for c in coins) - batch
            outputs = {anchor['address']: anchor['amount'], node.getnewaddress(): fee['amount'] - Decimal(2)}
            if left > 0:
                outputs[issuer] = {'transfer': {name: float(left)}}
            inputs = [{'txid': c['txid'], 'vout': c['vout']} for c in coins] + \
                [{'txid': anchor['txid'], 'vout': anchor['vout']}, {'txid': fee['txid'], 'vout': fee['vout']}]
            tx = from_hex(CTransaction(), node.createrawtransaction(inputs, outputs))
            payload = bytes([4 + 1 + len(name) + 8]) + b'rvnt' + bytes([len(name)]) + name.encode() + COIN.to_bytes(8, 'little')
            for _ in range(batch):
                program = os.urandom(32)
                programs.append(program)
                tx.vout.append(CTxOut(0, bytes([0x51, 0x51, 20]) + hash160(program) + b'\x75\x75\xc0' + payload + program))
            signed = node.signrawtransaction(tx.serialize_without_witness().hex())
            assert signed['complete'], signed
            node.sendrawtransaction(signed['hex'], True)
            self.mine()
            remaining -= batch
        return programs

    def test_restart_between_batches(self):
        self.log.info('1100 holders make two batches. The first pays, the payer runs out, it restarts, then pays the rest')
        count = 1100
        self.crafted_holders('BATCHED', count)
        height = self.snapshot_at_next_height('BATCHED')
        self.ripe(height)
        gross = Decimal(count)
        snapshot = self.payer.getsnapshot('BATCHED', height)
        self.check(len(snapshot['owners']) == count, 'HIGH', 'snapshot has %d holders of %d' % (len(snapshot['owners']), count))

        self.log.info('Control: with funds for everything both batches go out at once')
        double = Decimal(2 * count)
        self.fund_payer(int(double) + 100)
        both = self.distribute('BATCHED', height, 'RVN', double)
        self.check(len(both) == 2, 'HIGH', 'two batches expected, got %d' % len(both))
        self.reach_miner(both)
        self.mine()
        paid = self.all_paid_since(height, 2 * COIN)
        self.check(len(paid) == count and set(paid.values()) == {2 * COIN}, 'HIGH',
                   'funded distribution paid %d holders, amounts %s' % (len(paid), set(paid.values())))

        self.empty_payer()

        # Enough for batch 0 and its fee, not for batch 1
        self.fund_payer(1050)
        first = self.distribute('BATCHED', height, 'RVN', gross)
        self.check(len(first) == 1, 'HIGH', 'expected one batch to go out, got %d' % len(first))
        paid = self.rvn_paid(first)
        self.check_gross(paid, gross, 'first batch')
        self.check(len(paid) == 1000 and set(paid.values()) == {COIN}, 'HIGH', 'first batch paid %d holders' % len(paid))
        self.check(self.status('BATCHED', height, 'RVN', gross) == ST_LOW_FUNDS, 'MEDIUM',
                   'status %s while batch 1 cannot be paid' % self.status('BATCHED', height, 'RVN', gross))
        self.reach_miner(first)
        self.restart_payer()
        self.check(first[0] in self.payer.getrawmempool(), 'MEDIUM', 'batch 0 left the mempool at restart')
        self.check(self.status('BATCHED', height, 'RVN', gross) == ST_LOW_FUNDS, 'MEDIUM', 'status lost in the restart')
        self.mine()
        self.check(first[0] not in self.miner.getrawmempool(), 'HIGH', 'batch 0 did not confirm')
        # Batch 0 confirmed. The payer can now afford batch 1.
        self.fund_payer(150)
        status = self.status('BATCHED', height, 'RVN', gross)
        self.mine(2)
        # After a restart nothing rebroadcasts on its own during this test
        self.payer.resendwallettransactions()
        batches = [txid for txid in self.payer.getrawmempool()
                   if len(self.payer.getrawtransaction(txid, True)['vout']) >= 50]
        if batches:
            self.reach_miner(batches)
        self.mine()

        all_paid = self.all_paid_since(height, COIN)
        total = self.check_gross(all_paid, gross, 'all batches')
        over = [a for a, v in all_paid.items() if v > COIN]
        self.check(not over, 'CRITICAL', '%d holders were paid twice: %s' % (len(over), over[:5]))
        if total != sat(gross):
            self.bug('HIGH', 'STUCK: batch 1 was never paid after batch 0 confirmed: %s of %s paid to %d of %d holders, '
                     'status %s then %s, with the funds now in the wallet' %
                     (coin(total), gross, len(all_paid), count, status, self.status('BATCHED', height, 'RVN', gross)))

        self.restart_payer()
        self.mine(3)
        after = self.all_paid_since(height, COIN)
        self.check(sum(after.values()) == total, 'CRITICAL', 'after a second restart the total paid moved to %s' %
                   coin(sum(after.values())))

    def all_paid_since(self, height, amount):
        """What the reward transactions since a height paid, counting only outputs of this one amount."""
        paid = {}
        for txid in self.payer_txids_since(height, amount):
            for out in self.payer.getrawtransaction(txid, True)['vout']:
                if sat(out['value']) == amount:
                    address = out['scriptPubKey']['addresses'][0]
                    paid[address] = paid.get(address, 0) + amount
        return paid

    def payer_txids_since(self, height, amount):
        """Confirmed reward batches: transactions paying this one amount to many outputs."""
        txids = []
        for block_height in range(height, self.miner.getblockcount() + 1):
            for tx in self.miner.getblock(self.miner.getblockhash(block_height), 2)['tx']:
                if len([o for o in tx['vout'] if sat(o['value']) == amount]) >= 50:
                    txids.append(tx['txid'])
        return txids

    def test_kill_after_payment(self):
        self.log.info('The payer dies right after sending. On restart nothing pays twice.')
        first, second = self.key_holder(), self.key_holder()
        self.issue_to('KILLED', {first: 50, second: 50})
        height = self.snapshot_at_next_height('KILLED')
        self.ripe(height)
        self.fund_payer(500)
        gross = Decimal(40)
        txids = self.distribute('KILLED', height, 'RVN', gross)
        assert txids, 'no payout'
        self.payer.process.kill()
        self.payer.process.wait()
        self.start_node(1, PAYER_ARGS)
        connect_nodes_bi(self.nodes, 0, 1)
        connect_nodes_bi(self.nodes, 1, 2)
        self.mine(3)
        status = self.status('KILLED', height, 'RVN', gross)
        self.log.info('Status after the kill: %s', status)
        # If the transaction made it to a peer or back from the wallet it is paid once, else it is flagged
        received = self.received(first.pay_to, 1)
        self.check(received in (0, Decimal(20)), 'CRITICAL', 'paid %s to a holder due 20' % received)
        if received == 0:
            in_mempool = txids[0] in self.payer.getrawmempool()
            self.check(in_mempool or status == ST_STUCK, 'MEDIUM',
                       'nothing paid, not pending, and status %s: no retry and no flag' % status)
            if in_mempool:
                self.payer.resendwallettransactions()
                self.relay()
        self.mine(3)
        received = self.received(first.pay_to, 1)
        self.check(received == 20 or status == ST_STUCK, 'HIGH', 'the payout never arrived: received %s, status %s' % (received, status))
        self.check(self.received(first.pay_to, 1) in (0, Decimal(20)), 'CRITICAL', 'paid twice later on')


if __name__ == '__main__':
    RewardsRIP25Test().main()
