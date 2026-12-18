#!/usr/bin/env python3
# Copyright (c) 2026 The Raven Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.

"""Every reachable RIP-25 and mineable consensus rejection, with its exact reason.

Each refusal is asserted on both paths: sendrawtransaction for the mempool, and
submitblock for block validation. Mutated transactions come from a template that
a positive control shows is accepted, so a refusal comes from the changed field.

The node runs with -par=1 so a block's script failure reports the script error
itself rather than the check queue's generic reason.

Malformed protected outputs, P2AH preimages, anchors, sighashes, inflation at
each holder, coinbase assets and sigops are covered by feature_rip25_malformed.py.

A failure is gathered, not raised, so that one product bug doesn't hide the
others. They're raised together at the end of the run.
"""

import configparser
from decimal import Decimal
import hashlib
import os
import re
import struct

from test_framework.blocktools import add_witness_commitment, create_block, create_coinbase, serialize_script_num
from test_framework.authproxy import JSONRPCException
from test_framework.mininode import (COIN, COutPoint, CTransaction, CTxIn, CTxInWitness, CTxOut,
                                     from_hex, ser_string)
from test_framework.script import hash160
from test_framework.test_framework import RavenTestFramework
from test_framework import util as test_util

ACTIVATION_ARGS = ['-assetindex', '-fallbackfee=0.0001', '-par=1',
                   '-vbparams=pq_assets:0:999999999999']

OP_0 = 0x00
OP_PUSHDATA1 = 0x4c
OP_1 = 0x51
OP_2 = 0x52
OP_3 = 0x53
OP_4 = 0x54
OP_5 = 0x55
OP_NOP = 0x61
OP_IF = 0x63
OP_ELSE = 0x67
OP_ENDIF = 0x68
OP_DROP = 0x75
OP_NOT = 0x91
OP_CAT = 0x7e
OP_CHECKSIG = 0xac
OP_CHECKMULTISIG = 0xae
OP_DUP = 0x76
OP_HASH160 = 0xa9
OP_EQUALVERIFY = 0x88
OP_RVN_ASSET = 0xc0
OP_RESERVED = 0x50

BURN_ISSUE_ADDRESS = 'n1issueAssetXXXXXXXXXXXXXXXXWdnemQ'
ADD_TAG_BURN_ADDRESS = 'n1addTagBurnXXXXXXXXXXXXXXXXX5oLMH'
BURN_UNIQUE_ADDRESS = 'n1issueUniqueAssetXXXXXXXXXXS4695i'
BURN_CHANNEL_ADDRESS = 'n1issueMsgChanneLAssetXXXXXXT2PBdD'
BURN_SUB_QUALIFIER_ADDRESS = 'n1issueSubQuaLifierXXXXXXXXXYffPLh'
BURN_REISSUE_ADDRESS = 'n1ReissueAssetXXXXXXXXXXXXXXWG9NLd'
BURN_QUALIFIER_ADDRESS = 'n1issueQuaLifierXXXXXXXXXXXXUysLTj'
BURN_RESTRICTED_ADDRESS = 'n1issueRestrictedXXXXXXXXXXXXZVT9V'
MAX_MONEY = 21000000000 * COIN
ML_DSA_SIG = 2420
ML_DSA_KEY = 1312
MAX_PQ_ELEMENT = 4096
MAX_PQ_SCRIPT = 25600
# Dropping the standard flags also drops WITNESS, so a witness program that fails is
# labelled non-mandatory in a block. The mempool re-checks a witness spend against the
# tip's consensus flags once RIP-25 is active and labels a failure there mandatory, which
# punishes the peer that relayed it. Policy-only rules keep the non-mandatory label:
# see test_policy_only_script_rules.
SCRIPT_FAILED = 'non-mandatory-script-verify-flag (%s)'
CONSENSUS_FAILED = 'mandatory-script-verify-flag-failed (%s)'
FEE = Decimal('0.1')


def push(data):
    size = len(data)
    if size < OP_PUSHDATA1:
        return bytes([size]) + data
    if size <= 0xff:
        return bytes([OP_PUSHDATA1, size]) + data
    return bytes([0x4d]) + size.to_bytes(2, 'little') + data


def sha256(data):
    return hashlib.sha256(data).digest()


def holder_prefix(version, holder_id):
    """The 25-byte protected asset prefix, or the classical one for version 0."""
    if version == 0:
        return bytes([OP_DUP, OP_HASH160, 20]) + holder_id + bytes([OP_EQUALVERIFY, OP_CHECKSIG])
    op = {2: OP_1, 3: OP_3, 4: OP_4}[version]
    return bytes([OP_1, op, 20]) + holder_id + bytes([OP_DROP, OP_DROP])


def transfer_payload(name, amount):
    return b'rvnt' + ser_string(name.encode()) + struct.pack('<q', amount)


def protected_script(version, program, payload):
    """A protected asset output: <prefix> OP_RVN_ASSET <payload> <program>."""
    return holder_prefix(version, hash160(program)) + bytes([OP_RVN_ASSET]) + push(payload) + program


def classical_script(holder_id, payload):
    return holder_prefix(0, holder_id) + bytes([OP_RVN_ASSET]) + push(payload) + bytes([OP_DROP])


def issue_payload(root, total, per, nth=2, fund=0, units=8, has_ipfs=0, extendable=False, max_total=0, name=None):
    """A serialized CIssueMineable."""
    mineable = ('&' + root) if name is None else name
    return (b'rvnM' + ser_string(root.encode()) + ser_string(mineable.encode()) +
            struct.pack('<qqiqbb', total, per, nth, fund, units, has_ipfs) +
            bytes([1 if extendable else 0]) + struct.pack('<q', max_total))


def reissue_payload(name, add):
    """A serialized CReissueMineableSchedule."""
    return b'rvnE' + ser_string(name.encode()) + struct.pack('<q', add)


def fund_program(root):
    """The program of a root's fund P2AH: SHA256 of the canonical 1-of-1 preimage over its owner token."""
    owner = (root + '!').encode()
    return sha256(bytes([1, 1, len(owner)]) + owner)


def schedule_script(holder_id, payload, version=2):
    return holder_prefix(version, holder_id) + bytes([OP_RVN_ASSET]) + push(payload) + bytes([OP_DROP])


def null_tag_payload(name, flag):
    return ser_string(name.encode()) + bytes([flag & 0xff])


def null_tag_script(holder_id, payload):
    return bytes([OP_RVN_ASSET, 20]) + holder_id + push(payload)


def null_global_script(payload):
    return bytes([OP_RVN_ASSET, OP_RESERVED, OP_RESERVED]) + push(payload)


def null_verifier_script(verifier):
    return bytes([OP_RVN_ASSET, OP_RESERVED]) + push(ser_string(verifier.encode()))


def wit(stack):
    witness = CTxInWitness()
    witness.scriptWitness.stack = list(stack)
    return witness


def out(value, script):
    return CTxOut(int(value), script)


PIN = 1  # the wallet's default pin, exempt from the dust rule


def pq_asset_program(script):
    """(version, program) of an asset output held at a PQ key (v2) or script (v3), the
    form consensus pins (GetPQAssetProgramVersion), else None."""
    script = bytes(script)
    if not (len(script) >= 26 + 1 + 4 + 32 and script[0] == OP_1 and script[1] in (OP_1, OP_3) and
            script[2] == 20 and script[23] == OP_DROP and script[24] == OP_DROP and script[25] == OP_RVN_ASSET):
        return None
    start, size = 27, script[26]
    if size == 0x4c:
        start, size = 28, script[27]
    if size < 4 or size > 0xff or start + size + 32 != len(script) or script[start:start + 3] != b'rvn':
        return None
    return (2 if script[1] == OP_1 else 3), script[-32:]


def pq_pin_scripts(vouts):
    """Native scripts of the PQ programs these outputs pay an asset to and no RVN yet."""
    native = {bytes(v.scriptPubKey) for v in vouts}
    pins = []
    for v in vouts:
        held = pq_asset_program(v.scriptPubKey)
        if held:
            pin = bytes([OP_2 if held[0] == 2 else OP_3, 32]) + held[1]
            if pin not in native and pin not in pins:
                pins.append(pin)
    return pins


def asset_kind(script):
    """The payload type byte of an asset output (b'q' issue, b'r' reissue, b'o' owner, b't' transfer...)."""
    script = bytes(script)
    at = script.find(bytes([OP_RVN_ASSET]))
    mark = script.find(b'rvn', at) if at >= 0 else -1
    return script[mark + 3:mark + 4] if mark >= 0 else b''


def add_pins(vouts, take_from=None):
    """Add the pin every PQ asset destination needs (bad-pq-pin-missing otherwise).
    Pins go after the given outputs, so their indexes stay, except in an issue or
    reissue, whose asset outputs must come last: there they go before the first asset.
    take_from: an output that pays for the pins, else the fee does."""
    pins = [CTxOut(PIN, pin) for pin in pq_pin_scripts(vouts)]
    if take_from is not None:
        take_from.nValue -= PIN * len(pins)
    vouts = list(vouts)
    if pins and any(asset_kind(v.scriptPubKey) in (b'q', b'r', b'o') for v in vouts):
        first = next(n for n, v in enumerate(vouts) if asset_kind(v.scriptPubKey))
        return vouts[:first] + pins + vouts[first:]
    return vouts + pins


def tx_of(vin, vout, witnesses=None, pins=True):
    tx = CTransaction()
    tx.vin = [CTxIn(COutPoint(int(p['txid'], 16), p['vout']), p.get('scriptSig', b''), 0xffffffff) for p in vin]
    tx.vout = add_pins(vout) if pins and vin else list(vout)
    if witnesses:
        tx.wit.vtxinwit = list(witnesses)
    tx.rehash()
    return tx


def unsigned_tx(coin, vouts, pins=True):
    """A transaction over a real coin, unsigned: every check it's used for runs before scripts."""
    return tx_of([coin], vouts, pins=pins)


class RejectsTest(RavenTestFramework):
    def set_test_params(self):
        self.setup_clean_chain = True
        self.num_nodes = 2
        # The second node never activates P2AH, for the rules that depend on that state.
        # The chains stay apart.
        self.extra_args = [ACTIVATION_ARGS,
                           ACTIVATION_ARGS + ['-vbparams=assetauth:999999999998:999999999999']]

    def setup_network(self):
        self.setup_nodes()

    # ---- plumbing ----

    def setup_hash_cmd(self):
        config = configparser.ConfigParser()
        with open(os.path.join(os.path.dirname(os.path.realpath(__file__)), '..', 'config.ini')) as handle:
            config.read_file(handle)
        test_util.x16r_hash_cmd = os.path.normpath(os.path.join(
            config['environment']['BUILDDIR'], 'src', 'test', 'test_raven_hash' + config['environment']['EXEEXT']))

    def status(self, name):
        info = self.node.getblockchaininfo()['bip9_softforks']
        return info[name]['status'] if name in info else 'absent'

    def fail(self, name, detail):
        self.log.error('FAILURE %s: %s', name, detail)
        self.failures.append('%s: %s' % (name, detail))

    def guarded(self, function, *args):
        """Keep going when a case dies, recording it. A dead case is a failure."""
        try:
            function(*args)
        except Exception as error:  # pylint: disable=broad-except
            self.fail(function.__name__, '%s: %s' % (type(error).__name__, error))

    def mempool_reason(self, tx):
        """None when accepted, otherwise the reject reason without its code."""
        try:
            self.node.sendrawtransaction(tx.serialize_with_witness().hex(), True)
            return None
        except JSONRPCException as error:
            message = error.error['message']
            match = re.match(r'^\d+: (.*)$', message, re.S)
            return match.group(1) if match else message

    def new_block(self, txs=(), cb_outs=(), mutate_cb=None, commitment=True, prev=None, pins=True):
        node = self.node
        parent = prev or node.getbestblockhash()
        header = node.getblockheader(parent)
        self.block_nonce += 1
        coinbase = create_coinbase(header['height'] + 1)
        coinbase.vout.extend(cb_outs)
        if pins:
            # Coinbase asset outputs at a PQ address need their pin too, paid from the subsidy
            coinbase.vout = add_pins(coinbase.vout, take_from=coinbase.vout[0])
        if mutate_cb:
            mutate_cb(coinbase)
        coinbase.rehash()
        block = create_block(int(parent, 16), coinbase, header['time'] + 1 + self.block_nonce % 30)
        block.nVersion = header['version']
        for tx in txs:
            tx.rehash()
            block.vtx.append(tx)
        if commitment:
            add_witness_commitment(block)
        else:
            block.hashMerkleRoot = block.calc_merkle_root()
        return block

    def submit(self, block):
        block.solve()
        return self.node.submitblock(block.serialize(with_witness=True).hex())

    def block_reason(self, txs=(), **kwargs):
        return self.submit(self.new_block(txs, **kwargs))

    def compare(self, name, path, actual, expected, prefix):
        matched = actual is not None and (actual.startswith(expected) if prefix else actual == expected)
        if not matched:
            self.fail(name, '%s: expected %r, got %r' % (path, expected, actual))
        return matched

    def refused(self, name, tx, reason, block_reason=None, prefix=False, in_block=True):
        """Refused with the exact reason in the mempool, and in a block."""
        self.refusals += 1
        tip = self.node.getbestblockhash()
        self.compare(name, 'mempool', self.mempool_reason(tx), reason, prefix)
        if in_block:
            self.compare(name, 'block', self.block_reason([tx]), block_reason or reason, prefix)
            if self.node.getbestblockhash() != tip:
                self.fail(name, 'the block was connected')
        self.log.info('  refused %-45s %s', name, reason[:80])

    def script_refused(self, name, tx, message):
        """A witness spend that fails consensus: mandatory in the mempool, the script error in a block."""
        self.refused(name, tx, CONSENSUS_FAILED % message, block_reason=SCRIPT_FAILED % message)

    def block_refused(self, name, reason, txs=(), **kwargs):
        self.refusals += 1
        tip = self.node.getbestblockhash()
        self.compare(name, 'block', self.block_reason(txs, **kwargs), reason, False)
        if self.node.getbestblockhash() != tip:
            self.fail(name, 'the block was connected')
        self.log.info('  refused %-45s %s', name, reason[:80])

    def accepted(self, name, tx):
        """Positive control: the mempool takes it."""
        self.controls += 1
        reason = self.mempool_reason(tx)
        if reason is not None:
            self.fail(name, 'control refused by the mempool: %r' % reason)
        self.log.info('  control %s', name)

    def block_accepted(self, name, txs=(), **kwargs):
        self.controls += 1
        block = self.new_block(txs, **kwargs)
        reason = self.submit(block)
        if reason is not None:
            self.fail(name, 'control block refused: %r' % reason)
        elif self.node.getbestblockhash() != block.hash:
            self.fail(name, 'control block was not connected')
        self.log.info('  control %s (block)', name)
        return block

    def mine(self, count=1):
        self.node.generate(count)

    def wallet_script(self):
        return bytes.fromhex(self.node.validateaddress(self.node.getnewaddress())['scriptPubKey'])

    def script_of(self, address):
        return bytes.fromhex(self.node.validateaddress(address)['scriptPubKey'])

    def next_coin(self, need):
        """A confirmed key-held coin of at least `need` RVN, unused so far in this run."""
        for coin in sorted(self.node.listunspent(1), key=lambda c: -c['amount']):
            key = (coin['txid'], coin['vout'])
            if key in self.used or coin['amount'] < need or coin['scriptPubKey'][:2] in ('51', '52', '53', '54'):
                continue
            self.used.add(key)
            return coin
        raise AssertionError('no coin of %s RVN' % need)

    def sign(self, tx):
        tx.vout = add_pins(tx.vout)
        signed = self.node.signrawtransaction(tx.serialize_with_witness().hex())
        assert signed['complete'], str(signed.get('errors'))
        result = from_hex(CTransaction(), signed['hex'])
        result.rehash()
        return result

    def pay(self, vouts, confirm=True):
        """Create the outputs with wallet money. Returns outpoints in the order given."""
        total = sum(v.nValue for v in vouts)
        coin = self.next_coin(Decimal(total) / COIN + 1)
        change = int(coin['amount'] * COIN) - total - int(FEE * COIN)
        outs = list(vouts) + [out(change, self.wallet_script())]
        tx = self.sign(tx_of([coin], outs))
        txid = self.node.sendrawtransaction(tx.serialize_with_witness().hex(), True)
        if confirm:
            self.mine()
        return [{'txid': txid, 'vout': n, 'value': v.nValue} for n, v in enumerate(vouts)]

    def spend(self, coin, stack=None, script_sig=b'', fee=FEE):
        p = dict(coin)
        p['scriptSig'] = script_sig
        tx = tx_of([p], [out(coin['value'] - int(fee * COIN), self.wallet_script())],
                   [wit(stack)] if stack is not None else None)
        return tx

    # ---- the run ----

    def run_test(self):
        self.node = self.nodes[0]
        self.setup_hash_cmd()
        self.failures = []
        self.used = set()
        self.block_nonce = 0
        self.refusals = 0
        self.controls = 0

        self.node = self.nodes[1]
        self.guarded(self.test_without_p2ah)
        self.used = set()
        self.node = self.nodes[0]

        self.mine(110)
        self.guarded(self.test_before_assets)

        self.log.info('Mining to the RIP-25 rules')
        self.mine(870 - self.node.getblockcount())
        self.log.info('height %d pq_assets=%s p2ah=%s mineable=%s', self.node.getblockcount(),
                      self.status('pq_assets'), self.status('assetauth'), self.status('mineable_assets'))

        for case in (self.test_block_structure, self.test_transaction_structure,
                     self.test_asset_output_values, self.test_asset_issue_structure,
                     self.test_null_asset_structure,
                     self.test_witness_v2_errors, self.test_witness_v3_errors,
                     self.test_witness_v3_limits, self.test_policy_only_script_rules,
                     self.test_witness_v4_program, self.test_short_p2ah_shaped_coin, self.test_pq_pins,
                     self.test_mineable_before_activation, self.test_mempool_rejected_tag_stays):
            self.guarded(case)

        self.log.info('Mining to mineable activation')
        for _ in range(8):
            if self.status('mineable_assets') == 'active':
                break
            self.mine(200)
        assert self.status('mineable_assets') == 'active', self.status('mineable_assets')
        self.log.info('height %d mineable active', self.node.getblockcount())

        for case in (self.test_mineable_issue_static, self.test_mineable_issue_contextual,
                     self.test_mineable_reissue, self.test_mineable_claims,
                     self.test_mineable_chaining, self.test_stale_extension_after_claim):
            self.guarded(case)

        self.node = self.nodes[1]
        self.used = set()
        self.guarded(self.test_mineable_without_p2ah)
        self.node = self.nodes[0]

        self.log.info('Executed %d refusals and %d positive controls', self.refusals, self.controls)
        assert self.refusals >= 40 and self.controls >= 5, 'the run executed too few cases'
        if self.failures:
            raise AssertionError('%d failures:\n%s' % (len(self.failures), '\n'.join(self.failures)))

    # ---- before assets and before RIP-25 ----

    def test_without_p2ah(self):
        self.log.info('PQ asset rules active, P2AH not')
        self.mine(870)
        assert self.status('assetauth') == 'defined', self.status('assetauth')
        assert self.status('pq_assets') == 'active', self.status('pq_assets')
        coin = self.next_coin(10)
        value = int(coin['amount'] * COIN)
        program = sha256(b'p2ah holder')
        change = out(value - COIN, self.wallet_script())

        held = out(0, protected_script(4, program, transfer_payload('ABC', COIN)))
        self.refused('p2ah-held-output-inactive', unsigned_tx(coin, [change, held]), 'premature-assetauth',
                     block_reason='bad-pq-asset-output')

        typed = bytes([OP_RVN_ASSET, 0x15, 1]) + hash160(program) + push(null_tag_payload('#QUAL', 1))
        self.refused('typed-tag-inactive', self.sign(tx_of([coin], [change, out(0, typed)])),
                     'bad-txns-null-asset-data-p2ah-before-assetauth-active', in_block=False)

        # A native P2AH output is only policy before activation, and a block may carry one
        native = self.sign(tx_of([coin], [change, out(COIN // 2, bytes([OP_4, 32]) + program)]))
        self.refused('native-p2ah-inactive', native, 'premature-assetauth', in_block=False)
        self.block_accepted('native-p2ah-output-in-block', [native])

    def test_before_assets(self):
        self.log.info('Before assets are active (height %d)', self.node.getblockcount())
        node = self.node
        assert self.status('assets') != 'active', self.status('assets')
        program = bytes(range(32))
        owner = transfer_payload('EARLY!', COIN)
        coin = self.next_coin(10)
        change = out(int(coin['amount'] * COIN) - COIN, self.wallet_script())

        # Transfer before activation: the mempool and the block use different reasons
        tx = tx_of([coin], [change, out(0, classical_script(hash160(program), owner))])
        self.refused('asset-before-assets', tx, 'bad-txns-contained-asset-when-not-active',
                     block_reason='bad-txns-assets-not-active')

        # A null data output sits before the transfer, so its check is the first to fire
        null = out(0, null_global_script(null_tag_payload('$EARLY', 1)))
        tx = tx_of([coin], [null, change, out(0, classical_script(hash160(program), owner))])
        self.block_refused('null-before-assets', 'bad-txns-null-data-assets-not-active', [tx])

        # Control: the same coin pays an ordinary output
        tx = self.sign(tx_of([coin], [change]))
        self.accepted('payment-before-assets', tx)
        node.generate(1)

    # ---- blocks and transactions in general ----

    def test_block_structure(self):
        self.log.info('Block structure')
        height = self.node.getblockcount() + 1

        def short_script(coinbase):
            coinbase.vin[0].scriptSig = b'\x01'
        self.block_refused('coinbase-script-too-short', 'bad-cb-length', mutate_cb=short_script)

        def wrong_height(coinbase):
            coinbase.vin[0].scriptSig = ser_string(serialize_script_num(height + 1))
        self.block_refused('coinbase-wrong-height', 'bad-cb-height', mutate_cb=wrong_height)

        def overpay(coinbase):
            coinbase.vout[0].nValue += 1
        self.block_refused('coinbase-pays-too-much', 'bad-cb-amount', mutate_cb=overpay)

        second = create_coinbase(height)
        self.block_refused('two-coinbases', 'bad-cb-multiple', [second])

        block = self.new_block(commitment=True)
        block.vtx[0].wit.vtxinwit[0].scriptWitness.stack = [b'\x00' * 31]
        block.vtx[0].rehash()
        block.hashMerkleRoot = block.calc_merkle_root()
        self.refusals += 1
        self.compare('witness-nonce-size', 'block', self.submit(block), 'bad-witness-nonce-size', False)

        block = self.new_block(commitment=True)
        block.vtx[0].wit.vtxinwit[0].scriptWitness.stack = [b'\x01' * 32]
        block.vtx[0].rehash()
        block.hashMerkleRoot = block.calc_merkle_root()
        self.refusals += 1
        self.compare('witness-commitment', 'block', self.submit(block), 'bad-witness-merkle-match', False)

        # A child of a refused block
        bad = self.new_block(mutate_cb=overpay)
        self.compare('bad-parent', 'parent block', self.submit(bad), 'bad-cb-amount', False)
        child = create_block(int(bad.hash, 16), create_coinbase(height + 1), bad.nTime + 1)
        child.nVersion = bad.nVersion
        add_witness_commitment(child)
        self.refusals += 1
        self.compare('child-of-invalid', 'block', self.submit(child), 'bad-prevblk', False)

        self.block_accepted('plain-block')

    def test_transaction_structure(self):
        self.log.info('Transaction structure')
        coin = self.next_coin(10)
        value = int(coin['amount'] * COIN)
        script = self.wallet_script()

        tx = tx_of([coin], [])
        self.refused('no-outputs', tx, 'bad-txns-vout-empty')
        tx = tx_of([], [])
        self.block_refused('no-inputs', 'bad-txns-vin-empty', [tx])

        self.refused('negative-output', tx_of([coin], [out(-1, script)]), 'bad-txns-vout-negative')
        self.refused('output-above-max', tx_of([coin], [out(MAX_MONEY + 1, script)]), 'bad-txns-vout-toolarge')
        self.refused('outputs-above-max', tx_of([coin], [out(MAX_MONEY, script), out(MAX_MONEY, script)]),
                     'bad-txns-txouttotal-toolarge')
        self.refused('duplicate-input', tx_of([coin, coin], [out(value, script)]), 'bad-txns-inputs-duplicate')
        null_in = tx_of([coin], [out(value, script)])
        null_in.vin.append(CTxIn(COutPoint(0, 0xffffffff), b'', 0xffffffff))
        null_in.rehash()
        self.refused('null-prevout', null_in, 'bad-txns-prevout-null')
        self.refused('spends-more-than-inputs', tx_of([coin], [out(value + 1, script)]), 'bad-txns-in-belowout')

        missing = dict(coin)
        missing['txid'] = '11' * 32
        self.refusals += 1
        reason = self.mempool_reason(tx_of([missing], [out(1, script)]))
        self.compare('missing-input', 'mempool', reason, 'Missing inputs', False)
        self.compare('missing-input', 'block', self.block_reason([tx_of([missing], [out(1, script)])]),
                     'bad-txns-inputs-missingorspent', False)

        self.accepted('payment-control', self.sign(tx_of([coin], [out(value - COIN, script)])))
        self.mine()

    def test_asset_output_values(self):
        self.log.info('Asset outputs: names, amounts, and value')
        coin = self.next_coin(10)
        program = sha256(b'holder')
        change = out(int(coin['amount'] * COIN) - COIN, self.wallet_script())
        cases = (
            ('invalid-name', 'bad-txns-transfer-asset-name-invalid', 0, transfer_payload('lower', COIN)),
            ('unique-amount', 'bad-txns-transfer-unique-amount-was-not-1', 0, transfer_payload('ABC#TAG', 2 * COIN)),
            ('qualifier-amount', 'bad-txns-transfer-qualifier-amount-must be between 1 - 100', 0,
             transfer_payload('#QUAL', 101 * COIN)),
            ('transfer-with-value', "bad-txns-asset-transfer-amount-isn't-zero", 1,
             transfer_payload('ABC', COIN)),
        )
        for name, reason, value, payload in cases:
            tx = unsigned_tx(coin, [change, out(value, protected_script(2, program, payload))])
            self.refused(name, tx, reason)

        issue = b'rvnq' + ser_string(b'VALUED') + struct.pack('<qbbb', COIN, 0, 0, 0)
        tx = unsigned_tx(coin, [change, out(1, protected_script(2, program, issue))])
        self.refused('issue-with-value', tx, "bad-txns-asset-issued-amount-isn't-zero")

        reissue = b'rvnr' + ser_string(b'VALUED') + struct.pack('<qbb', COIN, 0, 0)
        tx = unsigned_tx(coin, [change, out(1, protected_script(2, program, reissue))])
        self.refused('reissue-with-value', tx, "bad-mempool-txns-asset-reissued-amount-isn't-zero",
                     block_reason="bad-txns-asset-reissued-amount-isn't-zero")

    def test_asset_issue_structure(self):
        self.log.info('Issue and reissue structure for each asset type')
        coin = self.next_coin(600)
        program = sha256(b'issuer')
        change = out(int(coin['amount'] * COIN) - 501 * COIN, self.wallet_script())

        def new_asset(name, quantity=COIN, units=0, reissuable=0, has_ipfs=0):
            payload = b'rvnq' + ser_string(name.encode()) + struct.pack('<qbbb', quantity, units, reissuable, has_ipfs)
            return out(0, protected_script(2, program, payload))

        def owner_token(name):
            return out(0, protected_script(2, program, b'rvno' + ser_string(name.encode())))

        def moved(name):
            return out(0, protected_script(2, program, transfer_payload(name, COIN)))

        def reissue(name='ROOT', quantity=COIN, units=0, reissuable=0):
            payload = b'rvnr' + ser_string(name.encode()) + struct.pack('<qbb', quantity, units, reissuable)
            return out(0, protected_script(2, program, payload))

        # A protected script would feed its trailing program to the parser, so cut a classical one
        cut_reissue = out(0, classical_script(hash160(program), b'rvnr' + ser_string(b'ROOT')))

        def burn(address, amount):
            return out(amount * COIN, self.script_of(address))

        channel = 'ROOT~CHAN'
        qualifier = '#QUAL'
        cases = (
            ('unique-one-output', 'bad-txns-unique-vout-size-to-small', [new_asset('ROOT#A')]),
            ('unique-two-roots', 'bad-txns-issue-unique-asset-compare-failed',
             [change, new_asset('ROOT#A'), new_asset('OTHER#A')]),
            ('unique-same-name-twice', 'bad-txns-issue-unique-duplicate-name-in-same-tx',
             [change, new_asset('ROOT#A'), new_asset('ROOT#A')]),
            ('unique-no-owner-move', 'bad-txns-issue-unique-asset-missing-owner-asset',
             [change, burn(BURN_UNIQUE_ADDRESS, 5), new_asset('ROOT#A')]),
            ('unique-with-owner-token', 'bad-txns-failed-unique-asset-formatting-check',
             [change, burn(BURN_UNIQUE_ADDRESS, 5), moved('ROOT!'), owner_token('ROOT2!'), new_asset('ROOT#A')]),
            ('channel-one-output', 'bad-txns-issue-msgchannel-vout-size-to-small', [new_asset(channel)]),
            ('channel-no-burn', 'bad-txns-issue-msgchannel-burn-not-found',
             [change, moved('ROOT!'), new_asset(channel)]),
            ('channel-no-owner-move', 'bad-txns-issue-msg-channel-asset-bad-owner-asset',
             [change, burn(BURN_CHANNEL_ADDRESS, 100), new_asset(channel)]),
            ('channel-with-owner-token', 'bad-txns-failed-issue-msgchannel-asset-formatting-check',
             [change, burn(BURN_CHANNEL_ADDRESS, 100), owner_token('ROOT2!'), moved('ROOT!'), new_asset(channel)]),
            ('qualifier-one-output', 'bad-txns-issue-qualifier-vout-size-to-small', [new_asset(qualifier)]),
            ('qualifier-no-burn', 'bad-txns-issue-qualifier-burn-not-found',
             [change, new_asset(qualifier)]),
            ('sub-qualifier-no-parent', 'bad-txns-issue-sub-qualifier-parent-outpoint-not-found',
             [change, burn(BURN_SUB_QUALIFIER_ADDRESS, 100), new_asset('#QUAL/#SUB')]),
            ('restricted-few-outputs', 'bad-txns-issue-restricted-vout-size-to-small',
             [change, new_asset('$ROOT')]),
            ('reissue-few-outputs', 'bad-txns-vout-size-to-small', [change, reissue()]),
            ('reissue-truncated', 'bad-txns-reissue-serialization-failed', [change, moved('ROOT!'), cut_reissue]),
            ('reissue-no-burn', 'bad-txns-reissue-burn-outpoint-not-found', [change, moved('ROOT!'), reissue()]),
            ('reissue-with-owner-token', 'bad-txns-failed-reissue-asset-formatting-check',
             [change, burn(BURN_REISSUE_ADDRESS, 100), moved('ROOT!'), owner_token('ROOT2!'), reissue()]),
        )
        # Output-count rules run before the pin rule, and a pin would change the count
        counted = ('qualifier-one-output', 'reissue-few-outputs')
        for name, reason, vouts in cases:
            self.refused(name, unsigned_tx(coin, vouts, pins=name not in counted), reason)

        def issue_of(asset):
            return [change, burn(BURN_ISSUE_ADDRESS, 500), owner_token('NEWA!'), asset]

        def reissue_of(asset, owner='ROOT!'):
            return [change, burn(BURN_REISSUE_ADDRESS, 100), moved(owner), asset]

        contextual = 'bad-txns-reissue-contextual-'
        prefixed = (
            ('issue-above-max', 'Invalid parameter: asset amount greater than max money',
             issue_of(new_asset('NEWA', MAX_MONEY + 1))),
            ('issue-units', 'Invalid parameter: units must be between 0-8', issue_of(new_asset('NEWA', units=9))),
            ('issue-not-divisible', 'Invalid parameter: amount must be divisible',
             issue_of(new_asset('NEWA', COIN // 2))),
            ('issue-reissuable-flag', 'Invalid parameter: reissuable must be 0 or 1',
             issue_of(new_asset('NEWA', reissuable=2))),
            ('reissue-negative', 'Unable to reissue asset: amount must be 0 or larger', reissue_of(reissue(quantity=-1))),
            ('reissue-units', 'Unable to reissue asset: unit must be between 8 and -1', reissue_of(reissue(units=9))),
            ('reissue-flag', 'Unable to reissue asset: reissuable must be 0 or 1', reissue_of(reissue(reissuable=2))),
            ('reissue-unknown-asset', contextual + "Unable to reissue asset: asset_name 'NOSUCH'",
             reissue_of(reissue('NOSUCH'), 'NOSUCH!')),
            ('qualifier-above-ten', 'bad-txns-issue-qualfierInvalid parameter: amount must be between',
             [change, burn(BURN_QUALIFIER_ADDRESS, 1000), new_asset('#NEWQ', 11 * COIN)]),
            ('restricted-no-verifier', 'Verifier string not found',
             [change, burn(BURN_RESTRICTED_ADDRESS, 1500), moved('ROOT!'), new_asset('$ROOT')]),
        )
        for name, reason, vouts in prefixed:
            self.refused(name, unsigned_tx(coin, vouts), reason, prefix=True)

        # The control: a wallet issue is this same shape, and reaches the mempool
        first = self.sign(tx_of([coin], [change, burn(BURN_ISSUE_ADDRESS, 500), owner_token('INPOOL!'), new_asset('INPOOL')]))
        self.accepted('issue-in-mempool', first)
        other = self.next_coin(600)
        change2 = out(int(other['amount'] * COIN) - 501 * COIN, self.wallet_script())
        second = unsigned_tx(other, [change2, burn(BURN_ISSUE_ADDRESS, 500), owner_token('INPOOL!'), new_asset('INPOOL')])
        self.refused('issue-name-in-mempool', second, 'Asset with this name is already in the mempool', in_block=False)
        self.mine()
        third = unsigned_tx(other, [change2, burn(BURN_ISSUE_ADDRESS, 500), owner_token('INPOOL!'), new_asset('INPOOL')])
        self.refused('issue-name-used', third, "Invalid parameter: asset_name 'INPOOL' has already been used")
        self.refused('reissue-not-reissuable',
                     unsigned_tx(other, [change2, burn(BURN_REISSUE_ADDRESS, 100), moved('INPOOL!'), reissue('INPOOL')]),
                     contextual + 'Unable to reissue asset: reissuable is set to false')

    def test_null_asset_structure(self):
        self.log.info('Null asset data')
        coin = self.next_coin(10)
        change = out(int(coin['amount'] * COIN) - COIN, self.wallet_script())
        holder = hash160(b'tagged holder')
        program = sha256(b'owner')
        owner = out(0, protected_script(2, program, transfer_payload('ROOT!', COIN)))
        qualifier = out(0, protected_script(2, program, transfer_payload('#QUAL', COIN)))
        burn = out(COIN // 10, self.script_of(ADD_TAG_BURN_ADDRESS))

        def tag(name='#QUAL', flag=1):
            return out(0, null_tag_script(holder, null_tag_payload(name, flag)))

        def glob(name='$ROOT', flag=1):
            return out(0, null_global_script(null_tag_payload(name, flag)))

        cases = (
            ('tag-empty-name', 'bad-txns-null-data-asset-name-empty', [change, tag(name='')]),
            ('tag-flag-range', 'bad-txns-null-data-flag-must-be-0-or-1', [change, tag(flag=2)]),
            ('tag-twice-in-tx', 'bad-txns-null-data-only-one-change-per-asset-address',
             [change, qualifier, burn, tag(), tag()]),
            ('tag-without-burn', "bad-txns-tx-doesn't-contain-required-burn-fee-for-adding-tags",
             [change, qualifier, tag()]),
            ('tag-without-qualifier', 'bad-txns-tx-contains-qualifier-asset-null-tx-without-asset-transfer',
             [change, burn, tag()]),
            ('freeze-without-owner', 'bad-txns-tx-contains-restricted-asset-null-tx-without-asset-transfer',
             [change, tag(name='$ROOT')]),
            ('global-flag-range', 'bad-txns-null-data-flag-must-be-0-or-1', [change, owner, glob(flag=2)]),
            ('global-twice-in-tx', 'bad-txns-null-data-only-one-global-change-per-asset-name',
             [change, owner, glob(), glob()]),
            ('global-without-owner', 'bad-txns-tx-contains-global-asset-null-tx-without-asset-transfer',
             [change, glob()]),
            ('verifier-whitespace', 'bad-txns-null-verifier-data-contained-whitespaces',
             [change, out(0, null_verifier_script('true false'))]),
            ('verifier-hash-character', 'bad-txns-null-verifier-data-contained-qualifier-character-#',
             [change, out(0, null_verifier_script('#QUAL'))]),
            ('verifier-twice-in-tx', 'bad-txns-null-data-only-one-verifier-per-tx',
             [change, out(0, null_verifier_script('true')), out(0, null_verifier_script('true'))]),
            ('verifier-alone', 'bad-txns-tx-cointains-verifier-string-without-restricted-asset-issuance-or-reissuance',
             [change, out(0, null_verifier_script('true'))]),
        )
        for name, reason, vouts in cases:
            self.refused(name, unsigned_tx(coin, vouts), reason)

        verifier_cases = (
            ('verifier-empty', 'Verifier string can not be empty', ''),
            ('verifier-too-long', 'Verifier string has length greater than 80', 'A' * 81),
            ('verifier-bad-name', 'bad-txns-null-verifier-invalid-asset-name-', 'A__B'),
            ('verifier-bad-syntax', 'bad-txns-null-verifier-failed-syntax-check', 'lower'),
        )
        for name, reason, verifier in verifier_cases:
            self.refused(name, unsigned_tx(coin, [change, out(0, null_verifier_script(verifier))]), reason, prefix=True)

        # A global change that names nothing: the extra byte keeps the script long enough to parse
        nameless = out(0, null_global_script(b'\x00\x01\x00'))
        self.refused('global-empty-name', unsigned_tx(coin, [change, nameless]),
                     'bad-txns-tx-contains-global-asset-null-tx-with-null-asset-name')

        # Tags are only for qualifiers and restricted assets
        moved_root = out(0, protected_script(2, program, transfer_payload('ROOT', COIN)))
        self.refused('tag-on-plain-asset', unsigned_tx(coin, [out(0, null_tag_script(holder, null_tag_payload('ROOT', 0))), moved_root, change]),
                     'bad-txns-null-asset-data-on-non-restricted-or-qualifier-asset')
        self.refused('unfreeze-not-frozen', unsigned_tx(coin, [glob(flag=0), owner, change]),
                     'bad-txns-null-data-global-unfreeze-when-not-frozen')

        # RIP-25 typed tags: a P2AH identity is 32 bytes (push33), so the 21-byte
        # typed form must not name one, and the 33-byte form must not name anything else.
        p2ah_type = 3
        payload = null_tag_payload('#QUAL', 1)
        for name, destination in (('typed-p2ah-20-bytes', bytes([0x15, p2ah_type]) + holder),
                                  ('typed-32-wrong-type', bytes([0x21, 1]) + program),
                                  ('typed-21-unknown-type', bytes([0x15, 0x7f]) + holder)):
            script = bytes([OP_RVN_ASSET]) + destination + push(payload)
            tx = unsigned_tx(coin, [change, qualifier, burn, out(0, script)])
            self.refused(name, tx, 'bad-txns-null-asset-data-serialization')

    # ---- witness programs ----

    def test_witness_v2_errors(self):
        self.log.info('Witness v2 program errors')
        key = bytes([7]) * ML_DSA_KEY
        program = sha256(key)
        real = bytes([OP_2, 32]) + program
        short = bytes([OP_2, 20]) + bytes([1]) * 20
        real_coin, short_coin = self.pay([out(COIN, real), out(COIN, short)])
        sig = bytes([9]) * ML_DSA_SIG
        cases = (
            ('v2-wrong-length', short_coin, [sig, key], 'Witness program has incorrect length'),
            ('v2-one-item', real_coin, [key], 'Witness program hash mismatch'),
            ('v2-three-items', real_coin, [sig, key, b''], 'Witness program hash mismatch'),
            ('v2-short-key', real_coin, [sig, key[:-1]], 'PQ public key has incorrect size (expected 1312 bytes)'),
            ('v2-short-signature', real_coin, [sig[:-1], key], 'PQ signature has incorrect size (expected 2420 bytes)'),
            ('v2-signature-with-hashtype', real_coin, [sig + b'\x01', key],
             'PQ signature has incorrect size (expected 2420 bytes)'),
            ('v2-other-key', real_coin, [sig, bytes([8]) * ML_DSA_KEY],
             'PQ witness program does not match SHA256(mldsa_pubkey)'),
            ('v2-bad-signature', real_coin, [sig, key], 'PQ ML-DSA-44 signature verification failed'),
        )
        for name, coin, stack, message in cases:
            self.script_refused(name, self.spend(coin, stack), message)

        # Control: a wallet key spends through the same program form
        address = self.node.getnewpqaddress()
        coin = self.pay([out(COIN, self.script_of(address))])[0]
        self.accepted('v2-control', self.sign(self.spend(coin)))
        self.mine()

    def v3_coin(self, script):
        return self.pay([out(COIN, bytes([OP_3, 32]) + sha256(script))])[0]

    def test_witness_v3_errors(self):
        self.log.info('Witness v3 program and script errors')
        script = bytes([OP_1])
        good = self.v3_coin(script)
        short = self.pay([out(COIN, bytes([OP_3, 20]) + bytes([1]) * 20)])[0]

        self.script_refused('v3-wrong-length', self.spend(short, [script]),
                            'Witness program has incorrect length')
        # No witness at all: it may have been stripped in transit, so the sender is not punished
        self.refused('v3-empty-witness', self.spend(good), SCRIPT_FAILED % 'Witness program was passed an empty witness')
        self.script_refused('v3-script-mismatch', self.spend(good, [bytes([OP_2])]),
                            'Witness program hash mismatch')
        self.script_refused('v3-script-sig', self.spend(good, [script], script_sig=bytes([OP_1])),
                            'Witness requires empty scriptSig')

        key = bytes([1]) * ML_DSA_KEY
        sig = bytes([2]) * ML_DSA_SIG
        cases = (
            ('v3-false', bytes([OP_0]), [], 'Script evaluated without error but finished with a false/empty top stack element'),
            ('v3-extra-stack', bytes([OP_1, OP_1]), [], 'Script evaluated without error but finished with a false/empty top stack element'),
            ('v3-disabled-op', bytes([OP_CAT]), [b'a', b'b'], 'Attempted to use a disabled opcode'),
            ('v3-bad-push', bytes([OP_PUSHDATA1]), [], 'Opcode missing or not understood'),
            ('v3-stack-underflow', bytes([OP_DROP, OP_1]), [], 'Operation not valid with the current stack size'),
            ('v3-unbalanced-if', bytes([OP_IF]), [b'\x01'], 'Invalid OP_IF construction'),
            ('v3-ecdsa-key', push(b'\x02' * 33) + bytes([OP_CHECKSIG]), [sig + b'\x01'],
             'PQ public key has incorrect size (expected 1312 bytes)'),
            ('v3-short-signature', push(key) + bytes([OP_CHECKSIG]), [sig],
             'PQ signature has incorrect size (expected 2420 bytes)'),
            ('v3-long-signature', push(key) + bytes([OP_CHECKSIG]), [sig + b'\x01\x01'],
             'PQ signature has incorrect size (expected 2420 bytes)'),
            ('v3-bad-hash-type', push(key) + bytes([OP_CHECKSIG]), [sig + b'\x7f'],
             'Signature hash type missing or not understood'),
            ('v3-zero-hash-type', push(key) + bytes([OP_CHECKSIG]), [sig + b'\x00'],
             'Signature hash type missing or not understood'),
            ('v3-too-many-keys', bytes([OP_0, OP_0, 1, 21, OP_CHECKMULTISIG]), [],
             'Pubkey count negative or limit exceeded'),
            ('v3-more-sigs-than-keys', bytes([OP_1, OP_0, OP_CHECKMULTISIG]), [],
             'Signature count negative or greater than pubkey count'),
            # A checksig that fails leaves false: the signature is well formed but wrong
            ('v3-wrong-signature', push(key) + bytes([OP_CHECKSIG]), [sig + b'\x01'],
             'Script evaluated without error but finished with a false/empty top stack element'),
        )
        coins = self.pay([out(COIN, bytes([OP_3, 32]) + sha256(case[1])) for case in cases])
        for case, coin in zip(cases, coins):
            name, witness_script, args, message = case
            # For v3-wrong-signature the mempool's first failure is the policy flag NULLFAIL;
            # the reason reported is the consensus failure found by the re-check.
            self.script_refused(name, self.spend(coin, list(args) + [witness_script]), message)

        self.accepted('v3-control', self.spend(good, [script]))
        self.mine()

    def test_witness_v3_limits(self):
        self.log.info('Witness v3 limits, each with its boundary as the control')
        drop_big = push(bytes(MAX_PQ_ELEMENT)) + bytes([OP_DROP])
        at_limit = drop_big * 6
        at_limit += push(bytes(MAX_PQ_SCRIPT - len(at_limit) - 5)) + bytes([OP_DROP, OP_1])
        assert len(at_limit) == MAX_PQ_SCRIPT, len(at_limit)
        over_limit = bytes([OP_NOP]) + at_limit
        nops_ok = bytes([OP_NOP]) * 201 + bytes([OP_1])
        nops_over = bytes([OP_NOP]) * 202 + bytes([OP_1])
        drop_arg = bytes([OP_DROP, OP_1])
        push_over = push(bytes(MAX_PQ_ELEMENT + 1)) + bytes([OP_DROP, OP_1])
        one = bytes([OP_1])
        scripts = [at_limit, over_limit, nops_ok, nops_over, drop_arg, push_over, one]
        coins = dict(zip(['at', 'over', 'nops_ok', 'nops_over', 'drop', 'push_over', 'one'],
                         self.pay([out(COIN, bytes([OP_3, 32]) + sha256(s)) for s in scripts])))

        self.script_refused('v3-script-too-big', self.spend(coins['over'], [over_limit]), 'Script is too big')
        self.script_refused('v3-too-many-ops', self.spend(coins['nops_over'], [nops_over]), 'Operation limit exceeded')
        self.script_refused('v3-witness-item-too-big', self.spend(coins['drop'], [bytes(MAX_PQ_ELEMENT + 1), drop_arg]),
                            'Push value size limit exceeded')
        self.script_refused('v3-script-push-too-big', self.spend(coins['push_over'], [push_over]),
                            'Push value size limit exceeded')
        # MAX_STACK_SIZE + 2 * 20 + 3 arguments are the most a witness may start with
        self.script_refused('v3-too-many-witness-items', self.spend(coins['one'], [b''] * 1044 + [one]),
                            'Stack size limit exceeded')

        self.accepted('v3-script-at-limit', self.spend(coins['at'], [at_limit], fee=Decimal('1')))
        self.accepted('v3-ops-at-limit', self.spend(coins['nops_ok'], [nops_ok]))
        self.accepted('v3-witness-item-at-limit', self.spend(coins['drop'], [bytes(MAX_PQ_ELEMENT), drop_arg], fee=Decimal('0.5')))
        self.mine()

    def test_policy_only_script_rules(self):
        self.log.info('Rules the mempool applies and blocks do not (documented asymmetries)')
        key = bytes([1]) * ML_DSA_KEY
        sig = bytes([2]) * ML_DSA_SIG + b'\x01'
        if_script = bytes([OP_IF, OP_1, OP_ELSE, OP_1, OP_ENDIF])
        nullfail_script = push(key) + bytes([OP_CHECKSIG, OP_NOT])
        non_minimal = bytes([OP_PUSHDATA1, 1, 5, OP_DROP, OP_1])
        coins = self.pay([out(COIN, bytes([OP_3, 32]) + sha256(s)) for s in (if_script, nullfail_script, non_minimal)])
        future = self.pay([out(COIN, bytes([OP_5, 32]) + bytes([1]) * 32)])[0]

        for name, tx, message in (
                ('v3-minimalif', self.spend(coins[0], [b'\x02', if_script]), 'OP_IF/NOTIF argument must be minimal'),
                ('v3-nullfail', self.spend(coins[1], [sig, nullfail_script]),
                 'Signature must be zero for failed CHECK(MULTI)SIG operation'),
                ('v3-minimaldata', self.spend(coins[2], [non_minimal]), 'Data push larger than necessary'),
                ('v5-upgradable', self.spend(future, []), 'Witness version reserved for soft-fork upgrades')):
            self.refusals += 1
            self.compare(name, 'mempool', self.mempool_reason(tx), SCRIPT_FAILED % message, False)
            self.block_accepted(name + '-valid-in-block', [tx])

    def test_witness_v4_program(self):
        self.log.info('Witness v4: only the program length reaches the interpreter')
        short = self.pay([out(COIN, bytes([OP_4, 20]) + bytes([1]) * 20)])[0]
        self.script_refused('v4-wrong-length', self.spend(short, [b'\x01']), 'Witness program has incorrect length')

    def test_pq_pins(self):
        self.log.info('PQ pins: an asset paid to a PQ address needs RVN there, and a pin leaves with its batch')
        node = self.node
        miner = self.script_of(node.getnewpqaddress())[2:]
        claim = out(0, protected_script(2, miner, transfer_payload('ROOT', COIN)))
        self.block_refused('pin-missing-coinbase', 'bad-pq-pin-missing', cb_outs=[claim], pins=False)

        # A wallet issue to a PQ holder carries a 1 sat pin, linked to the asset and owner token
        holder = node.getnewpqassetaddress()
        pq = holder.split('|')[1]
        txid = node.issue('PINNED', 10, holder)[0]
        self.mine()
        decoded = node.getrawtransaction(txid, True)
        pin = next(o for o in decoded['vout']
                   if pq in o['scriptPubKey'].get('addresses', []) and 'asset' not in o['scriptPubKey'])
        assert int(Decimal(str(pin['value'])) * COIN) == PIN, pin
        batch = {o['scriptPubKey']['asset']['name']: {'txid': txid, 'vout': o['n']} for o in decoded['vout']
                 if 'asset' in o['scriptPubKey']}
        assert sorted(batch) == ['PINNED', 'PINNED!'], batch
        pin_coin = {'txid': txid, 'vout': pin['n']}
        fee_coin = self.next_coin(1)
        rest = out(int(fee_coin['amount'] * COIN) - int(FEE * COIN), self.wallet_script())

        # Signed by the wallet, so a block reaches the pin rule (it runs after the scripts there)
        self.refused('pin-spent-without-batch', self.sign(tx_of([pin_coin, fee_coin], [rest])), 'bad-pq-pin-spend')
        elsewhere = sha256(b'pin elsewhere')
        moved = out(0, protected_script(2, elsewhere, transfer_payload('PINNED', 10 * COIN)))
        self.refused('pin-spent-with-part-of-batch',
                     self.sign(tx_of([pin_coin, fee_coin, batch['PINNED']], [rest, moved])), 'bad-pq-pin-spend')

        everything = [pin_coin, fee_coin, batch['PINNED'], batch['PINNED!']]
        for version in (2, 3):
            assets = [out(0, protected_script(version, elsewhere, transfer_payload('PINNED', 10 * COIN))),
                      out(0, protected_script(version, elsewhere, transfer_payload('PINNED!', COIN)))]
            unpinned = tx_of(everything, [rest] + assets, pins=False)
            unpinned.vout[0].nValue -= PIN  # the same fee as the pinned control below
            self.refused('pin-missing-v%d' % version, self.sign_unchanged(unpinned), 'bad-pq-pin-missing')
            # RVN to the same program under the other witness version is not its pin
            other = bytes([OP_3 if version == 2 else OP_2, 32]) + elsewhere
            self.refused('pin-other-version-v%d' % version,
                         self.sign_unchanged(tx_of(everything, [rest] + assets + [out(PIN, other)], pins=False)),
                         'bad-pq-pin-missing')
        # Control: the whole batch with its pin may go, re-pinned at the destination
        self.accepted('pin-with-whole-batch', self.sign(tx_of(everything, [rest] + assets)))
        self.mine()

    def sign_unchanged(self, tx):
        """sign() without adding pins."""
        signed = self.node.signrawtransaction(tx.serialize_with_witness().hex())
        assert signed['complete'], str(signed.get('errors'))
        result = from_hex(CTransaction(), signed['hex'])
        result.rehash()
        return result

    def test_short_p2ah_shaped_coin(self):
        self.log.info('A short script shaped like a P2AH-held asset')
        node = self.node
        holder = node.getnewpqassetaddress()
        # An issue transaction doesn't look at its other outputs, so it can carry one
        shaped = bytes([OP_1, OP_4, 20]) + bytes(20) + bytes([OP_DROP, OP_DROP, OP_RVN_ASSET])
        coin = self.next_coin(600)
        raw = node.createrawtransaction(
            [{'txid': coin['txid'], 'vout': coin['vout']}],
            {BURN_ISSUE_ADDRESS: 500, node.getnewaddress(): coin['amount'] - Decimal('501'),
             holder: {'issue': {'asset_name': 'SHAPED', 'asset_quantity': 10, 'units': 0, 'reissuable': 0, 'has_ipfs': 0}}})
        tx = from_hex(CTransaction(), raw)
        tx.vout.insert(0, out(COIN // 2, shaped))
        tx = self.sign(tx)
        self.accepted('issue-carrying-shaped-output', tx)
        self.mine()
        # Anyone can run the script; the P2AH rule asks for what such a script can't commit to
        shaped_coin = {'txid': tx.hash, 'vout': 0, 'value': COIN // 2}
        spend = self.spend(shaped_coin, script_sig=push(b'\x01\x01\x05SOME!'), fee=Decimal('0.01'))
        self.refused('short-p2ah-shape', spend, 'bad-txns-assetauth-bad-script')

    def test_mineable_before_activation(self):
        self.log.info('Mineable data before mineable activation (%s)', self.status('mineable_assets'))
        if self.status('mineable_assets') == 'active':
            self.fail('mineable-not-active', 'mineable is already active; the case did not run')
            return
        coin = self.next_coin(10)
        holder_id = hash160(b'early fund')
        payload = issue_payload('EARLYM', 100 * COIN, COIN)
        tx = unsigned_tx(coin, [out(0, schedule_script(holder_id, payload))])
        # A block sees no mineable output yet, only OP_RVN_ASSET out of place
        self.refused('mineable-not-active', tx, 'bad-txns-mineable-not-active',
                     block_reason='bad-txns-op-rvn-asset-not-in-right-script-location')

    def test_mempool_rejected_tag_stays(self):
        self.log.info('A transaction the mempool reports as rejected must not stay in it')
        node = self.node
        holder = node.getnewpqassetaddress()
        pq_address = holder.split('|')[1]
        node.issuequalifierasset('#ONCE', 10, holder)
        self.mine()
        node.sendmany('', {pq_address: 5})
        node.sendmany('', {pq_address: 5})
        self.mine()
        target = node.getnewaddress()
        node.addtagtoaddress('#ONCE', target)
        before = set(node.getrawmempool())
        self.refusals += 1
        try:
            node.addtagtoaddress('#ONCE', target)
            self.fail('tag-twice-in-mempool', 'the second tag was accepted')
        except JSONRPCException as error:
            if 'bad-txns-adding-tag-already-in-mempool' not in error.error['message']:
                self.fail('tag-twice-in-mempool', 'unexpected refusal: %s' % error.error['message'])
        extra = set(node.getrawmempool()) - before
        if extra:
            self.fail('tag-twice-in-mempool', 'refused with an error, yet %d transaction stayed in the mempool' % len(extra))
        try:
            self.mine()
        except JSONRPCException as error:
            self.fail('tag-twice-in-mempool', 'the next block template failed: %s' % error.error['message'])
            self.mine()

        self.log.info('A second global freeze in the mempool')
        root = self.new_root('FREEZEROOT')
        self.pay([out(5 * COIN, bytes([OP_2, 32]) + root['program'])])
        node.issuerestrictedasset('$FREEZEROOT', 100, 'true', root['holder'])
        self.mine()
        block = node.getblock(node.getbestblockhash(), 2)
        for tx in block['tx']:
            for vout in tx['vout']:
                asset = vout['scriptPubKey'].get('asset')
                if asset and asset['name'] == 'FREEZEROOT!':
                    root['owner'] = {'txid': tx['txid'], 'vout': vout['n'], 'value': 0}
        root['anchors'] = self.pay([out(COIN, bytes([OP_2, 32]) + root['program'])] * 3)
        node.lockunspent(False, [{'txid': a['txid'], 'vout': a['vout']} for a in root['anchors']])

        freeze = out(0, null_global_script(null_tag_payload('$FREEZEROOT', 1)))
        first = self.sign(self.schedule_data_tx(root, freeze))
        self.accepted('freeze-first', first)
        self.advance_template(root, first)
        second = self.sign(self.schedule_data_tx(root, freeze))
        self.refusals += 1
        self.compare('freeze-twice-in-mempool', 'mempool', self.mempool_reason(second),
                     'bad-txns-global-freeze-already-in-mempool', False)
        if second.hash in node.getrawmempool():
            self.fail('freeze-twice-in-mempool', 'refused with an error, yet it stayed in the mempool')
        try:
            self.mine()
        except JSONRPCException as error:
            self.fail('freeze-twice-in-mempool', 'the next block template failed: %s' % error.error['message'])
            self.mine()
        self.log.info('  mempool after the next block: %d', len(node.getrawmempool()))

        self.log.info('Rules that depend on a frozen asset')
        # The refused second freeze never existed, so the owner token is still at the
        # output of the first freeze, which advance_template already recorded.
        assert node.gettxout(root['owner']['txid'], root['owner']['vout']) is not None, root['owner']
        coin = self.next_coin(10)
        change = out(int(coin['amount'] * COIN) - COIN, self.wallet_script())
        owner = self.owner_output(root)
        self.refused('freeze-already-frozen', unsigned_tx(coin, [freeze, owner, change]),
                     'bad-txns-null-data-global-freeze-when-already-frozen')
        moved = out(0, protected_script(2, root['program'], transfer_payload('$FREEZEROOT', COIN)))
        self.refused('transfer-globally-frozen', unsigned_tx(coin, [moved, change]),
                     'bad-txns-transfer-restricted-asset-that-is-globally-restricted')

        unfreeze = out(0, null_global_script(null_tag_payload('$FREEZEROOT', 0)))
        root['anchors'] = self.pay([out(COIN, bytes([OP_2, 32]) + root['program'])] * 2)
        node.lockunspent(False, [{'txid': a['txid'], 'vout': a['vout']} for a in root['anchors']])
        first = self.sign(self.schedule_data_tx(root, unfreeze))
        self.accepted('unfreeze-first', first)
        self.advance_template(root, first)
        second = self.sign(self.schedule_data_tx(root, unfreeze))
        self.refused('unfreeze-twice-in-mempool', second, 'bad-txns-global-unfreeze-already-in-mempool', in_block=False)
        self.mine()

        self.log.info('A second tag removal in the mempool')
        node.sendmany('', {pq_address: 5})
        node.sendmany('', {pq_address: 5})
        self.mine()
        node.removetagfromaddress('#ONCE', target)
        self.refusals += 1
        try:
            node.removetagfromaddress('#ONCE', target)
            self.fail('untag-twice-in-mempool', 'the second removal was accepted')
        except JSONRPCException as error:
            if 'bad-txns-remove-tag-already-in-mempool' not in error.error['message']:
                self.fail('untag-twice-in-mempool', 'unexpected refusal: %s' % error.error['message'])
        self.mine()

    # ---- mineable ----

    def test_mineable_without_p2ah(self):
        self.log.info('Mineable fund address at a P2AH while P2AH is inactive')
        self.mine(max(0, 1505 - self.node.getblockcount()))
        assert self.status('mineable_assets') == 'active', self.status('mineable_assets')
        assert self.status('assetauth') == 'defined', self.status('assetauth')
        coin = self.next_coin(1000)
        program = sha256(b'fund')
        change = out(int(coin['amount'] * COIN) - 500 * COIN - int(FEE * COIN), self.wallet_script())
        vouts = [change, out(500 * COIN, self.script_of(BURN_ISSUE_ADDRESS)),
                 out(0, protected_script(2, program, transfer_payload('NOP2AH!', COIN)))]
        payload = issue_payload('NOP2AH', 100 * COIN, COIN)
        self.refused('fund-at-p2ah-inactive',
                     unsigned_tx(coin, vouts + [out(0, schedule_script(hash160(program), payload, 4))]),
                     'premature-assetauth', block_reason='bad-pq-mineable-fund-destination')

    def new_root(self, name, fund_anchor=4):
        """Issue a root with its owner token at a funded PQ key. Returns its handles."""
        node = self.node
        holder = node.getnewpqassetaddress()
        pq_address = holder.split('|')[1]
        txid = node.issue(name, 1000, holder)[0]
        self.mine()
        owner = None
        raw = node.getrawtransaction(txid, True)
        for vout in raw['vout']:
            asset = vout['scriptPubKey'].get('asset')
            if asset and asset['name'] == name + '!':
                owner = {'txid': txid, 'vout': vout['n'], 'value': 0}
        assert owner, 'no owner output'
        program = self.script_of(pq_address)[2:]
        anchors = self.pay([out(COIN, bytes([OP_2, 32]) + program)] * fund_anchor)
        # Ordinary wallet sends would otherwise spend them
        node.lockunspent(False, [{'txid': a['txid'], 'vout': a['vout']} for a in anchors])
        return {'name': name, 'holder': holder, 'program': program, 'id': hash160(program),
                'owner': owner, 'anchors': anchors}

    def owner_output(self, root, name=None):
        return out(0, protected_script(2, root['program'], transfer_payload((name or root['name']) + '!', COIN)))

    def schedule_tx(self, root, payload, burn=500 * COIN, version=2, extra=(), value=0, owner_out=True,
                    data_only=False, holder_id=None):
        """The issue or extension transaction, unsigned, for the template the cases change."""
        funding = root.get('funding')
        if funding is None:
            funding = root['funding'] = self.next_coin(1000)
        change = int(funding['amount'] * COIN) - burn - int(FEE * COIN)
        if root.get('fund_prefix') and holder_id is None:
            holder_id, version = hash160(fund_program(root['name'])), 4
        data = out(value, schedule_script(holder_id or root['id'], payload, version))
        if data_only:
            return tx_of([funding], [data])
        vouts = [out(change, self.wallet_script())]
        if owner_out:
            vouts.append(self.owner_output(root))
        if burn:
            vouts.append(out(burn, self.script_of(BURN_ISSUE_ADDRESS)))
        vouts.extend(extra)
        vouts.append(data)
        return tx_of([root['owner'], root['anchors'][0], funding], vouts)

    def schedule_data_tx(self, root, data):
        """An owner-token operation with one data output, unsigned."""
        funding = self.next_coin(10)
        change = int(funding['amount'] * COIN) - int(FEE * COIN)
        return tx_of([root['owner'], root['anchors'][0], funding],
                     [out(change, self.wallet_script()), self.owner_output(root), data])

    def advance_template(self, root, tx):
        """After a signed operation is confirmed, the template moves to its new owner coin."""
        for n, vout in enumerate(tx.vout):
            if vout.scriptPubKey == self.owner_output(root).scriptPubKey:
                root['owner'] = {'txid': tx.hash, 'vout': n, 'value': 0}
        root['anchors'] = root['anchors'][1:]
        root.pop('funding', None)

    def test_mineable_issue_static(self):
        self.log.info('Mineable issuance: rules that need no chain state')
        root = self.new_root('MINEST')
        name = 'MINEST'

        def issue(**kwargs):
            args = {'total': 100 * COIN, 'per': COIN}
            args.update(kwargs)
            return issue_payload(name, **args)

        cases = (
            ('empty-root', 'bad-txns-mineable-empty-root', issue_payload('', 100 * COIN, COIN, name='&ROOT')),
            ('name-mismatch', 'bad-txns-mineable-name-mismatch', issue(name='&OTHER')),
            ('zero-quantity', 'bad-txns-mineable-qty', issue(total=0)),
            ('negative-quantity', 'bad-txns-mineable-qty', issue(total=-1)),
            ('quantity-above-max', 'bad-txns-mineable-qty', issue(total=MAX_MONEY + 1)),
            ('zero-per-block', 'bad-txns-mineable-per-block', issue(per=0)),
            ('negative-per-block', 'bad-txns-mineable-per-block', issue(per=-1)),
            ('per-block-not-a-divisor', 'bad-txns-mineable-per-block', issue(per=3 * COIN)),
            ('too-many-periods', 'bad-txns-mineable-periods', issue(total=MAX_MONEY, per=1)),
            ('cap-too-many-periods', 'bad-txns-mineable-periods',
             issue(total=2147483647, per=1, extendable=True, max_total=4294967296)),
            ('zero-nth', 'bad-txns-mineable-nth-block', issue(nth=0)),
            ('nth-above-week', 'bad-txns-mineable-nth-block', issue(nth=10081)),
            ('negative-fund', 'bad-txns-mineable-fund-amt', issue(fund=-1)),
            ('fund-above-per-block', 'bad-txns-mineable-fund-amt', issue(fund=COIN + 1)),
            ('units-above-eight', 'bad-txns-mineable-units', issue(units=9)),
            ('units-below-zero', 'bad-txns-mineable-units', issue(units=-1)),
            ('cap-above-max', 'bad-txns-mineable-max-qty', issue(max_total=MAX_MONEY + 1)),
            ('negative-cap', 'bad-txns-mineable-max-qty', issue(max_total=-1)),
            ('cap-below-total', 'bad-txns-mineable-max-below-total', issue(extendable=True, max_total=50 * COIN)),
            ('cap-without-extension', 'bad-txns-mineable-max-without-extension', issue(max_total=200 * COIN)),
            ('sub-asset-root', 'bad-txns-mineable-root-invalid',
             issue_payload('MINEST/SUB', 100 * COIN, COIN)),
            ('lowercase-root', 'bad-txns-mineable-root-invalid', issue_payload('lower', 100 * COIN, COIN)),
        )
        for label, reason, payload in cases:
            self.refused('issue-' + label, self.schedule_tx(root, payload), reason)

        good = issue()
        self.refused('issue-with-value', self.schedule_tx(root, good, value=1), "bad-txns-mineable-amount-isn't-zero")
        self.refused('issue-one-output', self.schedule_tx(root, good, data_only=True), 'bad-txns-mineable-vout-size')
        self.refused('issue-truncated', self.schedule_tx(root, good[:-3]), 'bad-txns-mineable-serialization-failed')
        self.refused('issue-trailing-burn-wrong', self.schedule_tx(root, good, burn=499 * COIN), 'bad-txns-mineable-burn')
        self.refused('issue-no-owner-transfer', self.schedule_tx(root, good, owner_out=False),
                     'bad-txns-mineable-issue-owner-outpoint-not-found')
        second = out(0, schedule_script(root['id'], good))
        self.refused('issue-two-data-outputs', self.schedule_tx(root, good, extra=[second]),
                     'bad-txns-mineable-multiple-data-outputs')
        owner_token = out(0, protected_script(2, root['program'], b'rvno' + ser_string(b'OTHER!')))
        self.refused('issue-with-other-operation', self.schedule_tx(root, good, extra=[owner_token]),
                     'bad-txns-mineable-mixed-asset-operation')
        self.refused('issue-classical-fund', self.schedule_tx(root, good, version=0),
                     'bad-pq-mineable-fund-destination')
        funded = issue(fund=COIN // 4)
        self.refused('issue-fund-at-owner-key', self.schedule_tx(root, funded), 'bad-txns-mineable-fund-destination')
        self.refused('issue-fund-at-other-p2ah', self.schedule_tx(root, funded, version=4, holder_id=hash160(fund_program('OTHERROOT'))),
                     'bad-txns-mineable-fund-destination')

        # Control: the template behind every case above, signed
        tx = self.sign(self.schedule_tx(root, good))
        self.accepted('issue-static-control', tx)
        self.mine()

    def test_mineable_issue_contextual(self):
        self.log.info('Mineable issuance: rules that read chain state')
        node = self.node
        root = self.new_root('MINECTX')
        good = issue_payload('MINECTX', 100 * COIN, COIN, nth=2)

        # Forged owner token, root doesn't exist
        missing = dict(root)
        missing['name'] = 'NOROOT'
        self.refused('issue-root-missing',
                     self.schedule_tx(missing, issue_payload('NOROOT', 100 * COIN, COIN)),
                     'bad-txns-mineable-root-missing')

        # Another root's owner input can't open this schedule
        other = self.new_root('MINEOTHER')
        forged = dict(root)
        forged['owner'] = other['owner']
        forged['anchors'] = other['anchors']
        forged['funding'] = self.next_coin(1000)
        self.refused('issue-without-owner-input', self.schedule_tx(forged, good),
                     'bad-tx-inputs-outputs-mismatch', prefix=True)

        tx = self.sign(self.schedule_tx(root, good))
        self.accepted('issue-control', tx)
        self.mine()
        self.advance_template(root, tx)
        accrual = node.getmineableaccrual('&MINECTX')
        self.log.info('  accrual after issue: %s', accrual)

        self.refused('issue-schedule-exists', self.schedule_tx(root, good), 'bad-txns-mineable-schedule-exists')

    def extendable_root(self, name, nth=4, fund=0, cap=1000, total=100):
        root = self.new_root(name, 6)
        root['fund_prefix'] = fund > 0
        payload = issue_payload(name, total * COIN, COIN, nth=nth, fund=fund, extendable=True, max_total=cap * COIN)
        tx = self.sign(self.schedule_tx(root, payload))
        self.accepted('issue-extendable-' + name, tx)
        self.mine()
        self.advance_template(root, tx)
        root['schedule_height'] = self.node.getblockcount()
        return root

    def test_mineable_reissue(self):
        self.log.info('Mineable extension')
        root = self.extendable_root('MINEEXT')
        name = '&MINEEXT'

        def ext(**kwargs):
            return self.schedule_tx(root, **kwargs)

        cases = (
            ('reissue-bad-name', 'bad-txns-mineable-reissue-name', reissue_payload('MINEEXT', COIN), 0),
            ('reissue-negative-qty', 'bad-txns-mineable-reissue-qty', reissue_payload(name, -1), 0),
            ('reissue-qty-above-max', 'bad-txns-mineable-reissue-qty', reissue_payload(name, MAX_MONEY + 1), 0),
            ('reissue-empty', 'bad-txns-mineable-reissue-empty', reissue_payload(name, 0), 0),
            ('reissue-unknown', 'bad-txns-mineable-reissue-unknown', reissue_payload('&MINEEXT2', COIN), None),
            ('reissue-not-multiple', 'bad-txns-mineable-reissue-per-block', reissue_payload(name, COIN + 1), COIN),
            ('reissue-over-cap', 'bad-txns-mineable-reissue-cap', reissue_payload(name, 901 * COIN), 901 * COIN),
            ('reissue-no-burn', 'bad-txns-mineable-reissue-burn', reissue_payload(name, COIN), 0),
            ('reissue-short-burn', 'bad-txns-mineable-reissue-burn', reissue_payload(name, 2 * COIN), COIN),
        )
        for label, reason, payload, burn in cases:
            if burn is None:
                # The token named in the extension's own owner transfer
                forged = dict(root)
                forged['name'] = 'MINEEXT2'
                tx = self.schedule_tx(forged, payload, burn=COIN)
            else:
                tx = ext(payload=payload, burn=burn)
            self.refused(label, tx, reason)

        good = reissue_payload(name, COIN)
        self.refused('reissue-one-output', ext(payload=good, data_only=True), 'bad-txns-mineable-reissue-vout-size')
        self.refused('reissue-truncated', ext(payload=good[:-2], burn=COIN), 'bad-txns-mineable-reissue-serialization-failed')
        self.refused('reissue-with-value', ext(payload=good, burn=COIN, value=1), "bad-txns-mineable-amount-isn't-zero")
        self.refused('reissue-no-owner-transfer', ext(payload=good, burn=COIN, owner_out=False),
                     'bad-txns-mineable-reissue-owner-outpoint-not-found')
        self.refused('reissue-classical-fund', ext(payload=good, burn=COIN, version=0),
                     'bad-pq-mineable-fund-destination')

        fixed = self.new_root('MINEFIX')
        tx = self.sign(self.schedule_tx(fixed, issue_payload('MINEFIX', 100 * COIN, COIN)))
        self.accepted('issue-fixed', tx)
        self.mine()
        self.advance_template(fixed, tx)
        self.refused('reissue-not-extendable', self.schedule_tx(fixed, reissue_payload('&MINEFIX', COIN), burn=COIN),
                     'bad-txns-mineable-reissue-not-extendable')

        tx = self.sign(ext(payload=good, burn=COIN))
        self.accepted('reissue-control', tx)
        self.mine()
        self.advance_template(root, tx)

    def test_mineable_claims(self):
        self.log.info('Mineable coinbase claims')
        node = self.node
        per, fund = COIN, COIN // 4
        root = self.extendable_root('MINECLAIM', nth=2, fund=fund)
        name = '&MINECLAIM'
        miner_program = self.script_of(node.getnewpqaddress())[2:]
        start = root['schedule_height']
        # The claim lands at start + 6, so the block after it has no new period
        self.mine(5)
        height = node.getblockcount() + 1
        periods = (height - start) // 2
        assert periods >= 2, periods
        accrued = per * periods
        fund_total = fund * periods

        def miner_out(amount):
            return out(0, protected_script(2, miner_program, transfer_payload(name, amount)))

        def fund_out(amount, version=4):
            return out(0, protected_script(version, fund_program('MINECLAIM'), transfer_payload(name, amount)))

        miner_share = accrued - fund_total
        refused = 'bad-mineable-coinbase'
        for label, outs in (
                ('claim-miner-short', [miner_out(miner_share - 1), fund_out(fund_total)]),
                ('claim-miner-over', [miner_out(miner_share + 1), fund_out(fund_total)]),
                ('claim-fund-missing', [miner_out(miner_share)]),
                ('claim-fund-short', [miner_out(miner_share), fund_out(fund_total - 1)]),
                ('claim-fund-over', [miner_out(miner_share), fund_out(fund_total + 1)]),
                ('claim-two-miners', [miner_out(miner_share), miner_out(1), fund_out(fund_total)]),
                ('claim-fund-only', [fund_out(fund_total)]),
                ('claim-unknown-schedule', [out(0, protected_script(2, miner_program, transfer_payload('&NOSUCH', COIN)))])):
            self.block_refused(label, refused, cb_outs=outs)

        classical = out(0, classical_script(hash160(miner_program), transfer_payload(name, miner_share)))
        self.block_refused('claim-classical-miner', 'bad-pq-asset-output', cb_outs=[classical, fund_out(fund_total)])

        # The fund share may be split across outputs at the fund's holder
        self.block_accepted('claim-valid', cb_outs=[miner_out(miner_share), fund_out(fund_total - 1), fund_out(1)])
        self.log.info('  accrual after the claim: %s', node.getmineableaccrual(name))

        # No period has matured since the claim
        if (node.getblockcount() + 1 - start) // 2 == periods:
            self.block_refused('claim-nothing-accrued', refused, cb_outs=[miner_out(miner_share)])
        else:
            self.mine()
            self.fail('claim-nothing-accrued', 'a period matured, the case did not run')

        # An extension can't name another fund destination
        self.refused('reissue-fund-elsewhere',
                     self.schedule_tx(root, reissue_payload(name, COIN), burn=COIN, version=2, holder_id=root['id']),
                     'bad-txns-mineable-fund-destination')

        # The fund is the P2AH of the owner token, and its claim uses the P2AH form
        p2ah_root = self.new_root('MINEP2AH')
        p2ah_program = sha256(b'\x01\x01\x09MINEP2AH!')
        payload = issue_payload('MINEP2AH', 100 * COIN, per, nth=2, fund=fund)
        tx = self.sign(self.schedule_tx(p2ah_root, payload, version=4, holder_id=hash160(p2ah_program)))
        self.accepted('issue-fund-at-p2ah', tx)
        self.mine()
        p2ah_start = node.getblockcount()
        self.mine(2)
        self.block_accepted('claim-fund-at-p2ah', cb_outs=[
            out(0, protected_script(2, miner_program, transfer_payload('&MINEP2AH', per - fund))),
            out(0, protected_script(4, p2ah_program, transfer_payload('&MINEP2AH', fund)))])
        assert (node.getblockcount() - p2ah_start) // 2 == 1

        # The same ID and program in another holder form is out of everyone's reach: nothing
        # can open a key or a script with the hash of a preimage. So it doesn't count as the fund.
        self.mine(2)
        for version, label in ((2, 'claim-fund-at-key-form'), (3, 'claim-fund-at-script-form')):
            height = node.getblockcount() + 1
            claimed = node.getmineableaccrual(name)
            periods = (height - start) // 2 - int(claimed.get('claimed_periods', 0))
            self.log.info('  %s accrual %s, periods %d', label, claimed, periods)
            outs = [miner_out((per - fund) * periods), fund_out(fund * periods, version)]
            self.refusals += 1
            block = self.new_block(cb_outs=outs)
            reason = self.submit(block)
            if reason is None and node.getbestblockhash() == block.hash:
                self.fail(label, 'a miner paid the fund share to holder form %d, where the fund can never spend it' % version)
                self.mine(2)
            elif reason != refused:
                self.fail(label, 'expected %r, got %r' % (refused, reason))

    def test_mineable_chaining(self):
        self.log.info('Pending mineable operations: one per schedule in the mempool, not in a block')
        root = self.extendable_root('MINECHAIN')
        name = '&MINECHAIN'
        first = self.sign(self.schedule_tx(root, reissue_payload(name, COIN), burn=COIN))
        self.accepted('chain-first', first)
        self.advance_template(root, first)
        second = self.sign(self.schedule_tx(root, reissue_payload(name, COIN), burn=COIN))
        self.refused('chain-second-in-mempool', second, 'bad-tx-mineable-chaining-not-allowed', in_block=False)
        self.block_accepted('chain-both-in-a-block', [first, second])
        self.advance_template(root, second)

    def test_stale_extension_after_claim(self):
        self.log.info('An extension in the mempool is priced by the periods it adds, so a claim leaves it valid')
        node = self.node
        per = COIN
        root = self.extendable_root('MINESTALE', nth=4)
        name = '&MINESTALE'
        miner_program = self.script_of(node.getnewpqaddress())[2:]
        start = root['schedule_height']
        self.mine(8)
        height = node.getblockcount() + 1
        periods = (height - start) // 4
        assert periods >= 2, periods

        tx = self.sign(self.schedule_tx(root, reissue_payload(name, COIN), burn=COIN))
        self.accepted('extension-in-mempool', tx)
        claim = [out(0, protected_script(2, miner_program, transfer_payload(name, per * periods)))]
        self.block_accepted('claim-alone', cb_outs=claim)
        self.refusals += 1
        if tx.hash not in node.getrawmempool():
            self.fail('extension-after-claim', 'a claim took the extension out of the mempool')
        node.generate(1)
        if tx.hash in node.getrawmempool():
            self.fail('extension-after-claim', 'the extension did not confirm after a claim')


if __name__ == '__main__':
    RejectsTest().main()
