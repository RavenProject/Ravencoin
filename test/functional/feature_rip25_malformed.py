#!/usr/bin/env python3
# Copyright (c) 2026 The Raven Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.

"""Consensus attacks on RIP-25, using hand-built transactions in real blocks.

Every malformed transaction is tried in the mempool and in a directly submitted
block, and each section has a positive control that differs only in the part
under attack, so a refusal is known to be for the stated reason.

Node 0 runs with -par=1 so submitblock names script errors. Node 1 keeps the
check queue and must refuse the same blocks. It also applies standard policy.
"""

from test_framework.blocktools import add_witness_commitment, create_block, create_coinbase
from test_framework.messages import COIN, CTxOut, ser_string
from test_framework.rip25 import (
    HOLD_KEY, HOLD_P2AH, HOLD_SCRIPT, Holder, OP_0, OP_1, OP_2, OP_2DROP, OP_3, OP_4, OP_5, OP_CHECKMULTISIG, OP_CHECKSIG,
    OP_DROP, OP_ENDIF, OP_IF, OP_NOP, OP_RETURN, OP_RVN_ASSET, RIP25TestBase, clone_tx, get_witness,
    make_tx as _make_tx, native_spk, p2ah_holder_for, p2sh_spk, preimage_bytes, protected_asset_spk, push,
    script_holder_for, set_witness, sha256, transfer_payload, tx_coin)
from test_framework.script import hash160
from test_framework.util import assert_equal, assert_raises_rpc_error

ARGS = ['-assetindex', '-fallbackfee=0.0001', '-vbparams=pq_assets:0:999999999999']
FEE = COIN // 10
ANYONE = bytes([OP_1])  # a witness script anyone can satisfy
TEN = 10 * COIN
ANCHOR_VALUE = 5 * COIN
ACTIVATION_HEIGHT = 864
SIGHASH_MODES = ['NONE', 'SINGLE', 'NONE|ANYONECANPAY', 'SINGLE|ANYONECANPAY', 'ALL|ANYONECANPAY']

BAD_PREIMAGE = 'bad-txns-assetauth-bad-preimage'
HASH_MISMATCH = 'bad-txns-assetauth-hash-mismatch'
NO_OWNER = 'bad-txns-assetauth-insufficient-owner-movement'
CHAIN = 'bad-txns-assetauth-chain'


def carrier(*holders):
    """An OP_RETURN revealing P2AH preimages, which the auth chain needs to trace an
    owner token placed at a P2AH no input reveals."""
    script = bytes([OP_RETURN])
    for holder in holders:
        script += bytes([OP_4]) + push(holder.preimage)
    return (script, 0)
BAD_OUTPUT = 'bad-pq-asset-output'
NO_ANCHOR = 'bad-pq-asset-anchor'
IO_MISMATCH = 'bad-tx-inputs-outputs-mismatch'
OWNER_AMOUNT = 'bad-txns-transfer-owner-amount-was-not-1'
HASH_TYPE = 'hash type'
BAD_DESERIALIZE = 'bad-txns-transfer-asset-bad-deserialize'
COLLIDING = 'unknown witness program that parses as an asset'
NOT_ASSET = 'protected prefix, payload not an asset'
MINEABLE_ISSUE = 'protected prefix, junk mineable issue marker'
MINEABLE_REISSUE = 'protected prefix, junk mineable schedule marker'
# A program one byte too long leaves 33 bytes after the transfer amount, and
# CheckTransaction then reads them as an optional IPFS message: one type byte,
# a compact-size length taken from program byte 1, and that many bytes. When
# program[1] > 31 the read runs off the end and CheckTransaction refuses the
# output as undeserializable. When program[1] <= 31 the read succeeds, the
# output passes CheckTransaction, and CheckTxPQAssets refuses it because the
# trailing program is not 32 bytes. Both are consensus refusals, decided by the
# script bytes alone. The cases use fixed programs so the reason is fixed; a
# wallet key's program would pick either reason at random (1 run in 8).
LONG_PROGRAM_FAILS = 'program one byte long'
LONG_PROGRAM_PARSES = 'program one byte long, tail parses as a message'
OUTPUT_REASONS = {
    LONG_PROGRAM_FAILS: BAD_DESERIALIZE,
    LONG_PROGRAM_PARSES: BAD_OUTPUT,
    COLLIDING: BAD_DESERIALIZE,
    NOT_ASSET: 'bad-txns-op-rvn-asset-not-in-right-script-location',
    MINEABLE_ISSUE: 'bad-txns-mineable-name-mismatch',
    MINEABLE_REISSUE: 'bad-txns-mineable-reissue-name',
}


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


def pq_pins(outputs):
    """(script, amount) pins for the PQ programs (witness v2/v3, not P2AH) that these
    outputs pay an asset to without paying them RVN (bad-pq-pin-missing otherwise)."""
    scripts = {bytes(script) for script, _ in outputs}
    pins = []
    for script, _ in outputs:
        held = pq_asset_program(script)
        if held:
            pin = native_spk(*held)
            if pin not in scripts and pin not in pins:
                pins.append(pin)
    return [(pin, PIN) for pin in pins]


def make_tx(inputs, outputs, locktime=0, pins=True):
    """test_framework.rip25.make_tx, with the pin each PQ asset destination needs
    appended after the given outputs (so their indexes stay), paid from the fee."""
    outputs = list(outputs)
    if pins:
        outputs += pq_pins(outputs)
    return _make_tx(inputs, outputs, locktime)


class RIP25MalformedTest(RIP25TestBase):
    def set_test_params(self):
        self.setup_clean_chain = True
        self.num_nodes = 2
        self.extra_args = [ARGS + ['-par=1'], ARGS + ['-acceptnonstdtxn=0']]

    def build_block(self, txs=(), coinbase_outputs=(), node=None, parent=None, time_offset=1, pins=True):
        """RIP25TestBase.build_block, plus the pins coinbase asset outputs at a PQ address
        need, paid from the subsidy."""
        node = node or self.main_node
        parent = parent or node.getbestblockhash()
        header = node.getblockheader(parent)
        self.block_counter += 1
        coinbase = create_coinbase(header['height'] + 1)
        coinbase.vin[0].scriptSig = bytes(coinbase.vin[0].scriptSig) + push(self.block_counter.to_bytes(4, 'little'))
        outputs = list(coinbase_outputs)
        if pins:
            extra = pq_pins(outputs)
            coinbase.vout[0].nValue -= sum(amount for _, amount in extra)
            outputs += extra
        for script, amount in outputs:
            coinbase.vout.append(CTxOut(amount, script))
        coinbase.rehash()
        block = create_block(int(parent, 16), coinbase, header['time'] + time_offset)
        block.nVersion = header['version']
        for tx in txs:
            tx.rehash()
            block.vtx.append(tx)
        if any(not tx.wit.is_null() for tx in block.vtx[1:]):
            add_witness_commitment(block)
        else:
            block.hashMerkleRoot = block.calc_merkle_root()
        block.solve()
        return block

    def run_test(self):
        self.init_rip25()
        node = self.nodes[0]
        self.mine(861)
        self.prepare_pre_activation()
        info = node.getblockchaininfo()['bip9_softforks']
        assert_equal(info['pq_assets']['status'], 'active')
        assert_equal(info['assetauth']['status'], 'active')
        assert_equal(node.getblockcount() + 1, ACTIVATION_HEIGHT)
        self.mine(2)
        # Every deployment, including the coinbase asset check and the transfer
        # overflow check that sit on regtest's 500-block window, is active from here.
        self.mine(1500 - node.getblockcount())
        info = node.getblockchaininfo()['bip9_softforks']
        for deployment in ('assets', 'coinbase', 'transfer_overflow', 'mineable_assets', 'assetauth'):
            assert_equal(info[deployment]['status'], 'active')

        self.setup_common()
        self.case('outputs: prefix and program disagree', self.test_output_forms)
        self.case('outputs: same 32 bytes as v2 and v3', self.test_program_confusion)
        self.case('anchors: scriptSig, witness and P2SH on an asset spend', self.test_anchor_shape)
        self.case('P2AH-held input: scriptSig and witness shape', self.test_held_input_shape)
        self.case('native P2AH input: shape', self.test_native_input_shape)
        self.case('native P2AH input: non-canonical preimages', self.test_noncanonical_preimages)
        self.case('P2AH-held input: non-canonical preimage', self.test_noncanonical_held_preimage)
        self.case('owner movement: one token for several P2AH inputs', self.test_shared_owner_token)
        self.case('owner movement: cycle has no root', self.test_cycle)
        self.case('owner movement: token paid to another holder', self.test_owner_token_redirect)
        self.case('owner movement: root predating activation', self.test_pre_activation_root)
        for mode in SIGHASH_MODES:
            self.case('anchor sighash %s at the same script' % mode, self.test_narrow_same_script, mode)
            self.case('anchor sighash %s at a different script' % mode, self.test_narrow_other_script, mode)
        self.case('anchor sighash: single-key CHECKSIG script', self.test_narrow_checksig_script)
        self.case('anchor sighash: wallet refuses a visible narrow anchor', self.test_wallet_refuses_narrow)
        self.case('anchor sighash: unrelated v3 input in a P2AH spend', self.test_narrow_in_p2ah_spend)
        self.case('inflation: 10 in, 11 out', self.test_inflation)
        self.case('inflation: a different asset', self.test_other_asset)
        self.case('inflation: owner token quantities', self.test_owner_quantities)
        self.case('inflation: forged issue and reissue markers', self.test_forged_markers)
        self.case('coinbase: protected asset output', self.test_coinbase_asset)
        self.case('sigops: limit through v3 scripts', self.test_sigops)
        self.case('weight: limit with 2421-byte items', self.test_weight)
        self.case('coinbase: mineable rules', self.test_coinbase_mineable)
        self.finish()

    # Setup ------------------------------------------------------------------

    def prepare_pre_activation(self):
        """Build what must exist before height 864, the first active block."""
        node = self.nodes[0]
        self.legacy_address = node.getnewaddress()
        for name in ('LEGACYA', 'LEGACYB', 'LEGACYC'):
            node.issue(name, 10, self.legacy_address)
        self.mine(1)  # height 862
        self.legacy_owner = {}
        block = node.getblock(node.getbestblockhash(), 2)
        for tx in block['tx']:
            for out in tx['vout']:
                asset = out['scriptPubKey'].get('asset')
                if asset and asset['name'].endswith('!'):
                    self.legacy_owner[asset['name']] = {
                        'txid': tx['txid'], 'vout': out['n'], 'value': int(out['value'] * COIN),
                        'spk': bytes.fromhex(out['scriptPubKey']['hex'])}
        assert_equal(sorted(self.legacy_owner), ['LEGACYA!', 'LEGACYB!', 'LEGACYC!'])

        # Height 863 is the last block before the asset rules. Consensus lets a
        # miner put an owner token in protected form here, ahead of the rules.
        self.early_key = self.key_holder_before_activation()
        coin = self.legacy_owner['LEGACYB!']
        # Before activation: no pin rule yet, and no RVN in to pay one
        tx = make_tx([coin], [(self.early_key.asset('LEGACYB!', COIN), 0)], pins=False)
        self.sign(tx, [0])
        self.accept_block([tx])
        self.early_owner = tx_coin(tx, 0)
        assert_equal(node.getblockcount(), 863)

    def key_holder_before_activation(self):
        node = self.nodes[0]
        address = node.getnewpqaddress()
        script = bytes.fromhex(node.validateaddress(address)['scriptPubKey'])
        return Holder(HOLD_KEY, script[2:], address=address)

    def setup_common(self):
        self.outsider = self.key_holder()  # the attacker's own destination

    def new_asset(self, name, holder=None, anchor=True):
        """An asset of 10 and its owner token at a holder with a funded anchor."""
        holder = holder or self.key_holder()
        asset, owner = self.issue(name, holder)
        coins = {'holder': holder, 'asset': asset, 'owner': owner}
        if anchor:
            coins['anchor'] = self.fund([(holder.native, ANCHOR_VALUE)])[0]
        return coins

    def spend_key_asset(self, source, outputs, extra_inputs=()):
        """A signed spend of a key-held or script-held asset with its anchor."""
        inputs = [source['asset'], source['anchor']] + list(extra_inputs)
        tx = make_tx(inputs, outputs)
        self.sign(tx, [1])
        return tx

    def rvn_back(self, source, amount=None):
        return (source['holder'].native, amount if amount is not None else ANCHOR_VALUE - FEE)

    # Output forms -----------------------------------------------------------

    def test_output_forms(self):
        source = self.new_asset('MFOUT')
        key = source['holder']
        program_x = sha256(b'x')
        program_y = sha256(b'y')
        script_holder = script_holder_for(ANYONE)
        p2ah_holder = p2ah_holder_for(preimage_bytes(1, ['MFOUT!']))

        def attempt(script):
            return self.spend_key_asset(source, [(script, 0), self.rvn_back(source)])

        self.log.info('Positive control: each canonical holder form is accepted')
        for holder in (key, script_holder, p2ah_holder):
            self.accept_mempool(attempt(holder.asset('MFOUT')))

        good = key.asset('MFOUT')
        classical = (bytes([0x76, 0xa9, 0x14]) + hash160(b'c') + bytes([0x88, 0xac, 0xc0]) +
                     push(transfer_payload('MFOUT', TEN)) + bytes([0x75]))
        # program_y[1] is 0xfc (a 252-byte message length); long_program[1] is 0x12.
        long_program = sha256(b'long0')
        assert program_y[1] > 31 and long_program[1] <= 31
        long_fails = protected_asset_spk(HOLD_KEY, program_y, 'MFOUT', TEN) + b'\x00'
        long_parses = protected_asset_spk(HOLD_KEY, long_program, 'MFOUT', TEN) + b'\x00'
        colliding = bytes([OP_5, 0x20]) + bytes(23) + bytes([0xc0, 0x01]) + b'rvnt' + bytes(3)
        assert_equal(len(colliding), 34)
        cases = [('mismatched program, holder %x' % op,
                  protected_asset_spk(op, program_y, 'MFOUT', TEN, id_program=program_x))
                 for op in (HOLD_KEY, HOLD_SCRIPT, HOLD_P2AH)]
        cases += [
            ('unknown holder byte OP_1 OP_5', protected_asset_spk(OP_5, program_y, 'MFOUT', TEN)),
            ('first byte other than OP_1', bytes([OP_2]) + good[1:]),
            ('legacy OP_DROP ending, no program', good[:-32] + bytes([0x75])),
            ('program one byte short', good[:-1]),
            (LONG_PROGRAM_FAILS, long_fails),
            (LONG_PROGRAM_PARSES, long_parses),
            ('classical P2PKH asset output', classical),
            (COLLIDING, colliding),
            (NOT_ASSET, good[:27] + b'xxxxxxxx' + good[35:]),
            (MINEABLE_ISSUE, good[:30] + b'M' + good[31:]),
            (MINEABLE_REISSUE, good[:30] + b'E' + good[31:]),
        ]
        for label, script in cases:
            # CheckTransaction runs ahead of CheckTxPQAssets, so a payload it
            # can't deserialize (or a check it makes first) names the reason.
            reason = OUTPUT_REASONS.get(label, BAD_OUTPUT)
            self.case('  output: ' + label, self.reject_everywhere, attempt(script), reason, None, label)

        self.log.info('Positive control in a block: the same coin moves canonically')
        tx = attempt(key.asset('MFOUT'))
        self.accept_block([tx])

    def test_program_confusion(self):
        self.log.info('Assets at a form whose program belongs to another witness version')
        key = self.key_holder()
        any_script = script_holder_for(ANYONE)
        p2ah = p2ah_holder_for(preimage_bytes(1, ['MFCONF!']))
        source = self.new_asset('MFCONF')
        as_v3_of_key = protected_asset_spk(HOLD_SCRIPT, key.program, 'MFCONF', 2 * COIN)
        as_v2_of_script = protected_asset_spk(HOLD_KEY, any_script.program, 'MFCONF', 2 * COIN)
        as_v2_of_p2ah = protected_asset_spk(HOLD_KEY, p2ah.program, 'MFCONF', 2 * COIN)
        as_v3_of_p2ah = protected_asset_spk(HOLD_SCRIPT, p2ah.program, 'MFCONF', 2 * COIN)
        canonical = source['holder'].asset('MFCONF', 2 * COIN)
        # Consensus lets a holder send assets to such a form. It binds the 20-byte ID only.
        tx = self.spend_key_asset(source, [
            (as_v3_of_key, 0), (as_v2_of_script, 0), (as_v2_of_p2ah, 0),
            (as_v3_of_p2ah, 0), (canonical, 0), self.rvn_back(source)])
        self.accept_block([tx])
        v3_of_key, v2_of_script, v2_of_p2ah, v3_of_p2ah, canonical_coin = [tx_coin(tx, n) for n in range(5)]

        key_anchor, script_anchor, p2ah_anchor, canonical_anchor = self.fund([
            (key.native, ANCHOR_VALUE), (any_script.native, ANCHOR_VALUE),
            (p2ah.native, ANCHOR_VALUE), (source['holder'].native, ANCHOR_VALUE)])
        sink = self.outsider.asset('MFCONF', 2 * COIN)
        rvn = (self.outsider.native, ANCHOR_VALUE - FEE)

        self.log.info('Positive control: the canonical pair is accepted')
        control = make_tx([canonical_coin, canonical_anchor], [(sink, 0), rvn])
        self.sign(control, [1])
        self.accept_mempool(control)

        self.log.info('Asset at OP_1 OP_3 ... P, with a validly signed anchor OP_2 P')
        tx = make_tx([v3_of_key, key_anchor], [(sink, 0), rvn])
        self.sign(tx, [1])
        self.reject_everywhere(tx, NO_ANCHOR, description='v3-form asset, v2 anchor')

        self.log.info('Asset at OP_1 OP_1 ... P, with a valid anchor OP_3 P')
        tx = make_tx([v2_of_script, script_anchor], [(sink, 0), rvn])
        set_witness(tx, 1, [ANYONE])
        self.reject_everywhere(tx, NO_ANCHOR, description='v2-form asset, v3 anchor')

        self.log.info('A v4 program used as a v2 or v3 anchor, with a valid preimage and root')
        tx = make_tx([v2_of_p2ah, p2ah_anchor], [(sink, 0), rvn])
        set_witness(tx, 1, [p2ah.preimage])
        self.reject_everywhere(tx, NO_ANCHOR, description='v2-form asset, v4 anchor')
        tx = make_tx([v3_of_p2ah, p2ah_anchor], [(sink, 0), rvn])
        set_witness(tx, 1, [p2ah.preimage])
        self.reject_everywhere(tx, NO_ANCHOR, description='v3-form asset, v4 anchor')

        self.log.info('Asset at OP_1 OP_4 over a key hash has no preimage to give')
        held_key = protected_asset_spk(HOLD_P2AH, key.program, 'MFCONF', 2 * COIN)
        move = make_tx([canonical_coin, canonical_anchor], [(held_key, 0), rvn])
        self.sign(move, [1])
        self.accept_block([move])
        anchor2 = self.fund([(key.native, ANCHOR_VALUE)])[0]
        tx = make_tx([tx_coin(move, 0), anchor2], [(sink, 0), rvn])
        self.sign(tx, [1])
        self.reject_everywhere(tx, BAD_PREIMAGE, description='v4-form asset, v2 anchor')

    def test_anchor_shape(self):
        script_holder = script_holder_for(ANYONE)
        source = self.new_asset('MFSHAPE')
        move = self.spend_key_asset(source, [(script_holder.asset('MFSHAPE'), 0), self.rvn_back(source)])
        self.accept_block([move])
        held = tx_coin(move, 0)
        native, wrapped = self.fund([(script_holder.native, ANCHOR_VALUE),
                                     (p2sh_spk(script_holder.native), ANCHOR_VALUE)])
        sink = (self.outsider.asset('MFSHAPE'), 0)
        rvn = (self.outsider.native, ANCHOR_VALUE - FEE)

        def base():
            tx = make_tx([held, native], [sink, rvn])
            set_witness(tx, 1, [ANYONE])
            return tx

        self.log.info('Positive control: asset at a script with its native anchor')
        self.accept_mempool(base())

        self.log.info('A scriptSig on the asset input')
        tx = base()
        tx.vin[0].scriptSig = bytes([OP_1])
        self.reject_everywhere(tx, 'bad-pq-asset-scriptsig', description='scriptSig on script-held input')

        self.log.info('A witness on the asset input')
        tx = base()
        set_witness(tx, 0, [ANYONE])
        self.reject_everywhere(tx, 'Witness provided for non-witness script', description='witness on held input')

        self.log.info('A P2SH-wrapped v3 input is not an anchor')
        tx = make_tx([held, wrapped], [sink, rvn])
        tx.vin[1].scriptSig = push(script_holder.native)
        set_witness(tx, 1, [ANYONE])
        self.reject_everywhere(tx, NO_ANCHOR, description='P2SH-wrapped anchor')

        self.log.info('No anchor at all')
        # The outsider's pin is 0 RVN: nothing pays for more
        pin = (self.outsider.native, 0)
        self.reject_everywhere(make_tx([held], [sink, pin]), NO_ANCHOR, description='no anchor')

        self.log.info('An anchor for a different script')
        other = script_holder_for(bytes([OP_1, OP_NOP]))
        wrong = self.fund([(other.native, ANCHOR_VALUE)])[0]
        tx = make_tx([held, wrong], [sink, rvn])
        set_witness(tx, 1, [other.script])
        self.reject_everywhere(tx, NO_ANCHOR, description='wrong script anchor')

    # P2AH inputs ------------------------------------------------------------

    def p2ah_fixture(self, name):
        """An asset held by P2AH(ROOT!), plus the root and its anchor at a key."""
        root = self.new_asset(name + 'R')
        vault = self.p2ah_holder(1, [name + 'R!'])
        other = self.new_asset(name)
        move = self.spend_key_asset(other, [(vault.asset(name), 0), self.rvn_back(other)])
        self.accept_block([move])
        return {'root': root, 'vault': vault, 'held': tx_coin(move, 0), 'name': name}

    def p2ah_spend(self, fixture, recipient=None):
        """A valid spend of the held asset: scriptSig on input 0 is the preimage."""
        root = fixture['root']
        vault = fixture['vault']
        outputs = [(recipient or vault.asset(fixture['name']), 0),
                   (root['holder'].asset(fixture['name'] + 'R!', COIN), 0),
                   (root['holder'].native, ANCHOR_VALUE - FEE)]
        tx = make_tx([fixture['held'], root['owner'], root['anchor']], outputs)
        self.sign(tx, [2])
        tx.vin[0].scriptSig = push(vault.preimage)
        return tx

    def test_held_input_shape(self):
        fixture = self.p2ah_fixture('MFHELD')
        preimage = fixture['vault'].preimage
        size = len(preimage)

        self.log.info('Positive control: one minimal push of the preimage')
        self.accept_mempool(self.p2ah_spend(fixture))

        def variant(script_sig):
            tx = self.p2ah_spend(fixture)
            tx.vin[0].scriptSig = script_sig
            return tx

        cases = [
            ('no scriptSig', b''),
            ('extra push after', push(preimage) + push(b'\x01')),
            ('extra push before', push(b'\x01') + push(preimage)),
            ('OP_1 before', bytes([OP_1]) + push(preimage)),
            ('non-push before', bytes([OP_NOP]) + push(preimage)),
            ('non-push after', push(preimage) + bytes([OP_NOP])),
            ('only a non-push', bytes([OP_NOP])),
            ('non-minimal PUSHDATA1', bytes([0x4c, size]) + preimage),
            ('non-minimal PUSHDATA2', bytes([0x4d]) + size.to_bytes(2, 'little') + preimage),
            ('non-minimal PUSHDATA4', bytes([0x4e]) + size.to_bytes(4, 'little') + preimage),
            ('truncated preimage', push(preimage[:-1])),
            ('empty push', bytes([OP_0])),
        ]
        for label, script_sig in cases:
            self.log.info('  %s', label)
            self.reject_everywhere(variant(script_sig), BAD_PREIMAGE, description='held: ' + label)

        self.log.info('  a witness instead of the scriptSig')
        tx = variant(b'')
        set_witness(tx, 0, [preimage])
        self.reject_everywhere(tx, BAD_PREIMAGE, description='held: witness instead')

        self.log.info('  a witness as well as the scriptSig')
        tx = variant(push(preimage))
        set_witness(tx, 0, [preimage])
        self.reject_everywhere(tx, BAD_PREIMAGE, description='held: witness as well')

        self.log.info('  a canonical preimage of another P2AH')
        wrong = preimage_bytes(1, [fixture['name'] + 'Z!'])
        self.reject_everywhere(variant(push(wrong)), HASH_MISMATCH, description='held: wrong preimage')

        self.log.info('Positive control in a block')
        self.accept_block([self.p2ah_spend(fixture)])

    def native_fixture(self, name):
        """A root and its anchor, ready for spending native coins naming it."""
        return self.new_asset(name)

    def native_spend(self, root, coin, preimage, outputs=None):
        """Spend a native P2AH coin, moving the root back to its holder."""
        name = root['owner_name']
        rest = [(root['holder'].asset(name, COIN), 0), (root['holder'].native, ANCHOR_VALUE - FEE)]
        tx = make_tx([coin, root['owner'], root['anchor']], (outputs or []) + rest)
        self.sign(tx, [2])
        set_witness(tx, 0, [preimage])
        return tx

    def test_native_input_shape(self):
        root = self.native_fixture('MFNAT')
        root['owner_name'] = 'MFNAT!'
        vault = self.p2ah_holder(1, ['MFNAT!'])
        coin = self.fund([(vault.native, ANCHOR_VALUE)])[0]
        payout = [(self.outsider.native, ANCHOR_VALUE - FEE)]

        self.log.info('Positive control: witness is exactly [preimage], scriptSig empty')
        self.accept_mempool(self.native_spend(root, coin, vault.preimage, payout))

        self.log.info('A scriptSig as well')
        tx = self.native_spend(root, coin, vault.preimage, payout)
        tx.vin[0].scriptSig = bytes([OP_1])
        self.reject_everywhere(tx, BAD_PREIMAGE, description='native: scriptSig')

        self.log.info('Two witness items')
        tx = self.native_spend(root, coin, vault.preimage, payout)
        set_witness(tx, 0, [vault.preimage, vault.preimage])
        self.reject_everywhere(tx, BAD_PREIMAGE, description='native: two items')

        self.log.info('The preimage in a scriptSig, no witness')
        tx = self.native_spend(root, coin, vault.preimage, payout)
        set_witness(tx, 0, [])
        tx.vin[0].scriptSig = push(vault.preimage)
        self.reject_everywhere(tx, BAD_PREIMAGE, description='native: scriptSig preimage')

        self.log.info('No witness and no scriptSig')
        tx = self.native_spend(root, coin, vault.preimage, payout)
        set_witness(tx, 0, [])
        self.reject_everywhere(tx, BAD_PREIMAGE, description='native: nothing')

        self.log.info('A canonical preimage of another P2AH')
        tx = self.native_spend(root, coin, preimage_bytes(1, ['MFZ!']), payout)
        self.reject_everywhere(tx, HASH_MISMATCH, description='native: wrong preimage')

        self.log.info('The right preimage with no owner token moving')
        tx = make_tx([coin], payout)
        set_witness(tx, 0, [vault.preimage])
        self.reject_everywhere(tx, NO_OWNER, description='native: no owner token')

        self.log.info('The right preimage and an owner token that appears only as an output')
        tx = make_tx([coin], payout + [(root['holder'].asset('MFNAT!', COIN), 0)])
        set_witness(tx, 0, [vault.preimage])
        self.reject_everywhere(tx, NO_OWNER, description='native: owner token only in an output')

        self.log.info('The right preimage and the anchor, with the owner token left behind')
        # The holder's anchor is bound to its assets, so the plain asset moves with it
        # (else bad-pq-anchor-bind-spend comes first). Only the owner token stays put.
        tx = make_tx([coin, root['asset'], root['anchor']],
                     payout + [(root['holder'].asset('MFNAT'), 0), (root['holder'].native, ANCHOR_VALUE - FEE)])
        self.sign(tx, [2])
        set_witness(tx, 0, [vault.preimage])
        self.reject_everywhere(tx, NO_OWNER, description='native: anchor without its owner token')

        self.log.info('Positive control in a block')
        self.accept_block([self.native_spend(root, coin, vault.preimage, payout)])

    def noncanonical_preimages(self, first, second):
        names = sorted([first, second])
        many = [names[0]] + ['MFN%02d!' % n for n in range(15)]
        many = sorted(many)
        assert_equal(len(many), 16)
        return [
            ('unsorted names', preimage_bytes(1, [names[1], names[0]])),
            ('duplicate names', preimage_bytes(1, [names[0], names[0]])),
            ('nRequired 0', preimage_bytes(0, [names[0]])),
            ('nRequired above n', preimage_bytes(3, names)),
            ('16 names', preimage_bytes(1, many)),
            ('trailing bytes', preimage_bytes(1, names, trailing=b'\x00')),
            ('a non-owner name', preimage_bytes(1, [names[0][:-1]])),
            ('no names', preimage_bytes(1, [])),
            ('non-canonical name count', bytes([1, 0xfd, 2, 0]) + ser_string(names[0].encode()) +
             ser_string(names[1].encode())),
        ]

    def test_noncanonical_preimages(self):
        root_a = self.new_asset('MFRTA')
        root_a['owner_name'] = 'MFRTA!'
        cases = self.noncanonical_preimages('MFRTA!', 'MFRTB!')
        holders = [p2ah_holder_for(data) for _, data in cases]
        good = p2ah_holder_for(preimage_bytes(1, ['MFRTA!', 'MFRTB!']))
        coins = self.fund([(holder.native, ANCHOR_VALUE) for holder in holders] + [(good.native, ANCHOR_VALUE)])
        payout = [(self.outsider.native, ANCHOR_VALUE - FEE)]

        self.log.info('Positive control: the canonical preimage with the same root')
        control = self.native_spend(root_a, coins[-1], good.preimage, payout)
        self.accept_mempool(control)

        for (label, data), coin in zip(cases, coins):
            self.log.info('  %s, hashing correctly to its own program', label)
            tx = self.native_spend(root_a, coin, data, payout)
            self.reject_everywhere(tx, BAD_PREIMAGE, description='native non-canonical: ' + label)

        self.accept_block([control])

    def test_noncanonical_held_preimage(self):
        source = self.new_asset('MFHNC')
        root = self.new_asset('MFHNR')
        cases = self.noncanonical_preimages('MFHNR!', 'MFHNS!')
        holders = [p2ah_holder_for(data) for _, data in cases]
        amount = COIN
        outputs = [(holder.asset('MFHNC', amount), 0) for holder in holders]
        rest = TEN - amount * len(holders)
        if rest:
            outputs.append((source['holder'].asset('MFHNC', rest), 0))
        move = self.spend_key_asset(source, outputs + [self.rvn_back(source)])
        self.accept_block([move])
        for index, ((label, data), holder) in enumerate(zip(cases, holders)):
            self.log.info('  %s', label)
            tx = make_tx([tx_coin(move, index), root['owner'], root['anchor']],
                         [(holder.asset('MFHNC', amount), 0),
                          (root['holder'].asset('MFHNR!', COIN), 0), self.rvn_back(root)])
            self.sign(tx, [2])
            tx.vin[0].scriptSig = push(data)
            self.reject_everywhere(tx, BAD_PREIMAGE, description='held non-canonical: ' + label)

    def test_shared_owner_token(self):
        self.log.info('One owner token moving authorizes every P2AH input naming it')
        # setValidAuthorizers in CheckTxAssetAuthInputs is a set of names and nothing
        # consumes it, and the design says each input needs nRequired of its named
        # tokens among the authorizers. So this is intended, not double counting.
        root = self.new_asset('MFSHARE')
        # Every name in a P2AH must trace back to an anchored PQ owner, so B is anchored too
        self.new_asset('MFSHAREB')
        first = self.p2ah_holder(1, ['MFSHARE!'])
        second = self.p2ah_holder(1, ['MFSHARE!', 'MFSHAREB!'])
        coin_a, coin_b, coin_c = self.fund([(first.native, ANCHOR_VALUE), (first.native, ANCHOR_VALUE),
                                            (second.native, ANCHOR_VALUE)])
        tx = make_tx([coin_a, coin_b, coin_c, root['owner'], root['anchor']],
                     [(root['holder'].asset('MFSHARE!', COIN), 0),
                      (root['holder'].native, ANCHOR_VALUE - FEE),
                      (self.outsider.native, 3 * ANCHOR_VALUE - FEE)])
        self.sign(tx, [4])
        set_witness(tx, 0, [first.preimage])
        set_witness(tx, 1, [first.preimage])
        set_witness(tx, 2, [second.preimage])
        self.accept_everywhere(tx)

        self.log.info('The threshold still counts distinct names: 2-of-2 needs both tokens')
        root2 = self.new_asset('MFSHAREC')
        self.new_asset('MFSHARED')
        both = self.p2ah_holder(2, ['MFSHAREC!', 'MFSHARED!'])
        coin = self.fund([(both.native, ANCHOR_VALUE)])[0]
        tx = make_tx([coin, root2['owner'], root2['anchor']],
                     [(root2['holder'].asset('MFSHAREC!', COIN), 0),
                      (root2['holder'].native, ANCHOR_VALUE - FEE),
                      (self.outsider.native, ANCHOR_VALUE - FEE)])
        self.sign(tx, [2])
        set_witness(tx, 0, [both.preimage])
        self.reject_everywhere(tx, NO_OWNER, description='2-of-2 with one token')

    def test_cycle(self):
        root_a = self.new_asset('MFCYA')
        root_b = self.new_asset('MFCYB', anchor=False)
        p2ah_a = self.p2ah_holder(1, ['MFCYA!'])

        self.log.info('Hold B! at P2AH(A!). A! is still at its anchored key, so the chain has a root')
        # B! sits at another key, whose anchor is needed
        anchor_b = self.fund([(root_b['holder'].native, ANCHOR_VALUE)])[0]
        move = make_tx([root_b['owner'], anchor_b],
                       [(p2ah_a.asset('MFCYB!', COIN), 0), (root_b['holder'].native, ANCHOR_VALUE - FEE),
                        carrier(p2ah_a)])
        self.sign(move, [1])
        self.accept_block([move])
        b_at_a = tx_coin(move, 0)
        # B! now traces back through P2AH(A!), so the wallet builds P2AH(B!)
        p2ah_b = self.p2ah_holder(1, ['MFCYB!'])
        target = self.fund([(p2ah_b.native, ANCHOR_VALUE)])[0]

        self.log.info('Positive control: the chain key -> P2AH(A!) -> B! -> P2AH(B!) is valid')
        control = make_tx([target, b_at_a, root_a['owner'], root_a['anchor']],
                          [(p2ah_a.asset('MFCYB!', COIN), 0),
                           (root_a['holder'].asset('MFCYA!', COIN), 0),
                           (root_a['holder'].native, ANCHOR_VALUE - FEE),
                           (self.outsider.native, ANCHOR_VALUE - FEE)])
        self.sign(control, [3])
        set_witness(control, 0, [p2ah_b.preimage])
        control.vin[1].scriptSig = push(p2ah_a.preimage)
        self.accept_mempool(control)

        # Closing the cycle would leave both tokens with no root, so the auth
        # chain rule refuses the move that closes it, and a cycle never forms.
        self.log.info('Closing the cycle is refused: A! cannot move to P2AH(B!)')
        close = make_tx([root_a['owner'], root_a['anchor']],
                        [(p2ah_b.asset('MFCYA!', COIN), 0), (root_a['holder'].native, ANCHOR_VALUE - FEE),
                         carrier(p2ah_b)])
        self.sign(close, [1])
        self.reject_everywhere(close, CHAIN, description='cycle closed')

        self.log.info('Nor in the same transaction that spends B! out of P2AH(A!)')
        both = make_tx([b_at_a, root_a['owner'], root_a['anchor']],
                       [(p2ah_a.asset('MFCYB!', COIN), 0), (p2ah_b.asset('MFCYA!', COIN), 0),
                        (root_a['holder'].native, ANCHOR_VALUE - FEE), carrier(p2ah_b)])
        self.sign(both, [2])
        both.vin[0].scriptSig = push(p2ah_a.preimage)
        self.reject_everywhere(both, CHAIN, description='cycle closed while B! moves')

        self.log.info('A vault naming the token it holds is a loop too: B! into P2AH(B!)')
        loop = make_tx([b_at_a, root_a['owner'], root_a['anchor']],
                       [(p2ah_b.asset('MFCYB!', COIN), 0), (root_a['holder'].asset('MFCYA!', COIN), 0),
                        (root_a['holder'].native, ANCHOR_VALUE - FEE), carrier(p2ah_b)])
        self.sign(loop, [2])
        loop.vin[0].scriptSig = push(p2ah_a.preimage)
        self.reject_everywhere(loop, CHAIN, description='vault holds its own signatory')

        self.log.info('The chain is intact: the control still confirms')
        self.accept_block([control])

    def test_owner_token_redirect(self):
        root = self.new_asset('MFREDIR')
        vault = self.p2ah_holder(1, ['MFREDIR!'])
        coin_a, coin_b = self.fund([(vault.native, ANCHOR_VALUE), (vault.native, ANCHOR_VALUE)])
        attacker = self.outsider
        outputs = [(attacker.asset('MFREDIR!', COIN), 0), (attacker.native, 2 * ANCHOR_VALUE - FEE)]

        self.log.info('Someone who did not sign cannot change where the token goes')
        honest = make_tx([coin_a, root['owner'], root['anchor']],
                         [(root['holder'].asset('MFREDIR!', COIN), 0), self.rvn_back(root),
                          (attacker.native, ANCHOR_VALUE - FEE)])
        self.sign(honest, [2])
        set_witness(honest, 0, [vault.preimage])
        self.accept_mempool(honest)
        tampered = clone_tx(honest)
        tampered.vout[0].scriptPubKey = attacker.asset('MFREDIR!', COIN)
        self.reject_everywhere(tampered, 'PQ ML-DSA-44 signature verification failed',
                               description='owner output changed after signing')

        self.log.info('The token holder can sign it away: consensus has no destination rule')
        # P2AH doc: "This rule doesn't say where a moved token goes". The key holder
        # signed these outputs, so nothing here is theft, but control of the P2AH
        # passes with the token. The wallet's spendassetauth returns it to the holder.
        tx = make_tx([coin_a, root['owner'], root['anchor']], outputs)
        self.sign(tx, [2])
        set_witness(tx, 0, [vault.preimage])
        self.accept_everywhere(tx)
        moved = tx_coin(tx, 0)

        self.log.info('The old holder no longer controls the P2AH')
        old_anchor = self.fund([(root['holder'].native, ANCHOR_VALUE)])[0]
        # The old holder's new anchor binds to the asset it still holds, so that asset
        # moves too (else bad-pq-anchor-bind-spend comes first)
        tx = make_tx([coin_b, root['asset'], old_anchor],
                     [(root['holder'].asset('MFREDIR'), 0), (root['holder'].native, 2 * ANCHOR_VALUE - FEE)])
        self.sign(tx, [2])
        set_witness(tx, 0, [vault.preimage])
        self.reject_everywhere(tx, NO_OWNER, description='old holder spends after losing the token')

        self.log.info('The new holder does')
        new_anchor = self.fund([(attacker.native, ANCHOR_VALUE)])[0]
        tx = make_tx([coin_b, moved, new_anchor],
                     [(attacker.asset('MFREDIR!', COIN), 0), (attacker.native, 2 * ANCHOR_VALUE - FEE)])
        self.sign(tx, [2])
        set_witness(tx, 0, [vault.preimage])
        self.accept_everywhere(tx)

    def test_pre_activation_root(self):
        key = self.key_holder()
        anchor = self.fund([(key.native, ANCHOR_VALUE)])[0]
        # Its own anyone-can-spend script: the shared ANYONE program holds assets from
        # other cases, and spending from it would bind its anchors to them
        fee_script = push(b'MFPREFEE') + bytes([0x75]) + ANYONE  # <data> OP_DROP OP_1
        fee_holder = script_holder_for(fee_script)
        fee_a, fee_b = self.fund([(fee_holder.native, COIN), (fee_holder.native, COIN)])

        self.log.info('A classical owner token issued before activation is not a root')
        # The wallet refuses to build a P2AH from an untraceable signatory, but anyone
        # can pay RVN to its program, so build it by hand
        vault = p2ah_holder_for(preimage_bytes(1, ['LEGACYA!']))
        assert_raises_rpc_error(-8, 'does not trace back to a PQ-anchored owner',
                                self.main_node.createassetauthaddress, 1, ['LEGACYA!'])
        coin_a, coin_b = self.fund([(vault.native, ANCHOR_VALUE), (vault.native, ANCHOR_VALUE)])
        legacy = self.legacy_owner['LEGACYA!']
        tx = make_tx([coin_a, legacy], [(key.asset('LEGACYA!', COIN), 0), (key.native, ANCHOR_VALUE - FEE)])
        self.sign(tx, [1])
        set_witness(tx, 0, [vault.preimage])
        self.reject_everywhere(tx, NO_OWNER, description='classical root')

        self.log.info('Moved to protected form it becomes a root: the documented limitation')
        migrate = make_tx([legacy, fee_a], [(key.asset('LEGACYA!', COIN), 0)])
        self.sign(migrate, [0])
        set_witness(migrate, 1, [fee_script])
        self.accept_everywhere(migrate)
        tx = make_tx([coin_b, tx_coin(migrate, 0), anchor],
                     [(key.asset('LEGACYA!', COIN), 0), (key.native, 2 * ANCHOR_VALUE - FEE)])
        self.sign(tx, [2])
        set_witness(tx, 0, [vault.preimage])
        self.accept_everywhere(tx)
        # Now at an anchored PQ key, it traces back, so the wallet builds a P2AH from it
        self.main_node.createassetauthaddress(1, ['LEGACYA!'])

        self.log.info('An owner token already in protected form before activation is not a root')
        assert self.early_owner_height() < ACTIVATION_HEIGHT
        early = self.early_key
        vault = p2ah_holder_for(preimage_bytes(1, ['LEGACYB!']))
        coin_a, coin_b, early_anchor = self.fund([
            (vault.native, ANCHOR_VALUE), (vault.native, ANCHOR_VALUE), (early.native, ANCHOR_VALUE)])
        tx = make_tx([coin_a, self.early_owner, early_anchor],
                     [(early.asset('LEGACYB!', COIN), 0), (early.native, 2 * ANCHOR_VALUE - FEE)])
        self.sign(tx, [2])
        set_witness(tx, 0, [vault.preimage])
        self.reject_everywhere(tx, NO_OWNER, description='protected form before activation')

        self.log.info('Positive control: the same token, moved once after activation, is a root')
        migrate = make_tx([self.early_owner, fee_b], [(early.asset('LEGACYB!', COIN), 0)])
        set_witness(migrate, 1, [fee_script])
        self.accept_everywhere(migrate)
        tx = make_tx([coin_b, tx_coin(migrate, 0), early_anchor],
                     [(early.asset('LEGACYB!', COIN), 0), (early.native, 2 * ANCHOR_VALUE - FEE)])
        self.sign(tx, [2])
        set_witness(tx, 0, [vault.preimage])
        self.accept_everywhere(tx)

    def early_owner_height(self):
        node = self.nodes[0]
        return node.getblockcount() - node.getrawtransaction(self.early_owner['txid'], True)['confirmations'] + 1

    # Anchor signature rules -------------------------------------------------

    def script_asset_unmined(self, name, script_holder):
        """Issue at a key, and build but do not send the move to the script, so the
        signer can't see the script-held coin yet."""
        source = self.new_asset(name)
        move = self.spend_key_asset(source, [(script_holder.asset(name), 0), self.rvn_back(source)])
        return move

    def test_narrow_same_script(self, mode):
        holder = self.script_holder()
        name = 'MFSAME' + ''.join(ch for ch in mode if ch.isalpha())[:10]
        move = self.script_asset_unmined(name, holder)
        anchor = self.fund([(holder.native, ANCHOR_VALUE)])[0]
        sink = (self.outsider.asset(name), 0)
        rvn = (self.outsider.native, ANCHOR_VALUE - FEE)

        tx = make_tx([anchor, tx_coin(move, 0)], [rvn, sink])
        self.sign(tx, [0], hashtype=mode)
        self.accept_block([move])
        self.reject_everywhere(tx, HASH_TYPE, description='narrow anchor %s, assets at same script' % mode)

        self.log.info('Positive control: the same transaction signed ALL')
        tx = make_tx([anchor, tx_coin(move, 0)], [rvn, sink])
        self.sign(tx, [0])
        self.accept_everywhere(tx)

    def test_narrow_other_script(self, mode):
        holder = self.script_holder()
        other = self.script_holder()
        name = 'MFDIFF' + ''.join(ch for ch in mode if ch.isalpha())[:10]
        move = self.script_asset_unmined(name, holder)
        anchor, other_coin = self.fund([(holder.native, ANCHOR_VALUE), (other.native, ANCHOR_VALUE)])
        outputs = [(holder.asset(name), 0), (holder.native, ANCHOR_VALUE - FEE),
                   (self.outsider.native, ANCHOR_VALUE - FEE)]
        tx = make_tx([anchor, tx_coin(move, 0), other_coin], outputs)
        self.sign(tx, [2], hashtype=mode)
        self.accept_block([move])
        self.sign(tx, [0])
        self.accept_everywhere(tx)

    def test_narrow_checksig_script(self):
        node = self.nodes[0]
        name = 'MFCHKSIG'
        pubkey = bytes.fromhex(node.getpqpubkey(node.getnewpqaddress()))
        script = push(pubkey) + bytes([OP_CHECKSIG])
        result = node.importpqscript(script.hex())
        assert_equal(result['template'], 'single-key')
        holder = Holder(HOLD_SCRIPT, sha256(script), result['asset_destination'], script=script)
        move = self.script_asset_unmined(name, holder)
        anchor = self.fund([(holder.native, ANCHOR_VALUE)])[0]
        tx = make_tx([anchor, tx_coin(move, 0)],
                     [(self.outsider.native, ANCHOR_VALUE - FEE), (self.outsider.asset(name), 0)])
        self.sign(tx, [0], hashtype='SINGLE|ANYONECANPAY')
        self.accept_block([move])
        self.reject_everywhere(tx, HASH_TYPE, description='narrow CHECKSIG anchor')
        tx = make_tx([anchor, tx_coin(move, 0)],
                     [(self.outsider.native, ANCHOR_VALUE - FEE), (self.outsider.asset(name), 0)])
        self.sign(tx, [0])
        self.accept_everywhere(tx)

    def test_wallet_refuses_narrow(self):
        holder = self.script_holder()
        name = 'MFWALLET'
        move = self.script_asset_unmined(name, holder)
        anchor = self.fund([(holder.native, ANCHOR_VALUE)])[0]
        self.accept_block([move])
        tx = make_tx([anchor, tx_coin(move, 0)],
                     [(self.outsider.native, ANCHOR_VALUE - FEE), (self.outsider.asset(name), 0)])
        for mode in SIGHASH_MODES:
            assert_raises_rpc_error(-8, 'require SIGHASH_ALL', self.nodes[0].signrawtransaction,
                                    tx.serialize_with_witness().hex(), None, None, mode)

    def test_narrow_in_p2ah_spend(self):
        root = self.new_asset('MFP2N')
        vault = self.p2ah_holder(1, ['MFP2N!'])
        other = self.script_holder()
        other_coin = self.fund([(other.native, ANCHOR_VALUE)])[0]
        outputs = [(root['holder'].asset('MFP2N!', COIN), 0), self.rvn_back(root),
                   (self.outsider.native, ANCHOR_VALUE - FEE), (self.outsider.native, ANCHOR_VALUE - FEE)]
        for mode in SIGHASH_MODES:
            self.log.info('  %s', mode)
            # The RPC refuses a narrow signature once it sees the P2AH coin, so sign
            # first and mine the funding afterwards, as a dishonest signer could.
            funding = self.funding_tx([(vault.native, ANCHOR_VALUE)])
            coin = tx_coin(funding, 0)
            tx = make_tx([coin, root['owner'], root['anchor'], other_coin], outputs)
            self.sign(tx, [3], hashtype=mode)
            self.accept_block([funding])
            self.lock_outputs(funding)
            self.sign(tx, [2])
            set_witness(tx, 0, [vault.preimage])
            self.reject_everywhere(tx, HASH_TYPE, description='narrow v3 input in P2AH spend: ' + mode)
            self.log.info('  control: the same inputs with every signature ALL')
            control = make_tx([coin, root['owner'], root['anchor'], other_coin], outputs)
            self.sign(control, [2, 3])
            set_witness(control, 0, [vault.preimage])
            self.accept_mempool(control)

    # Inflation --------------------------------------------------------------

    def test_inflation(self):
        name = 'MFINF'
        source = self.new_asset(name)
        forms = [source['holder'], script_holder_for(ANYONE), p2ah_holder_for(preimage_bytes(1, [name + '!']))]

        def attempt(holder, amount):
            return self.spend_key_asset(source, [(holder.asset(name, amount), amount * 0), self.rvn_back(source)])

        self.log.info('Positive control: 10 in and 10 out at each form')
        for holder in forms:
            self.accept_mempool(attempt(holder, TEN))

        for holder in forms:
            self.log.info('  10 in, 11 out at form %x', holder.op)
            self.reject_everywhere(attempt(holder, 11 * COIN), IO_MISMATCH, description='inflation at %x' % holder.op)

        self.log.info('  10 in, 9 out, burning')
        self.reject_everywhere(attempt(source['holder'], 9 * COIN), IO_MISMATCH, description='burn')

        self.log.info('  10 in, 6 + 5 out across two forms')
        tx = self.spend_key_asset(source, [(forms[0].asset(name, 6 * COIN), 0), (forms[1].asset(name, 5 * COIN), 0),
                                           self.rvn_back(source)])
        self.reject_everywhere(tx, IO_MISMATCH, description='inflation split')

        self.log.info('  an amount above MAX_MONEY')
        tx = self.spend_key_asset(source, [(forms[0].asset(name, 2 ** 63 - 1), 0), self.rvn_back(source)])
        self.reject_everywhere(tx, 'bad-txns-transfer-asset-amount-toolarge', description='overflowing amount')

        self.log.info('  outputs of 11 and -1, summing to 10')
        tx = self.spend_key_asset(source, [(forms[0].asset(name, 11 * COIN), 0), (forms[0].asset(name, -COIN), 0),
                                           self.rvn_back(source)])
        self.reject_everywhere(tx, "asset amount can't be equal to or less than zero", description='negative amount')

        self.log.info('Inflating from a script-held input')
        script_form = forms[1]
        move = self.spend_key_asset(source, [(script_form.asset(name), 0), self.rvn_back(source)])
        self.accept_block([move])
        held = tx_coin(move, 0)
        anchor = self.fund([(script_form.native, ANCHOR_VALUE)])[0]
        control = make_tx([held, anchor], [(script_form.asset(name), 0), (script_form.native, ANCHOR_VALUE - FEE)])
        set_witness(control, 1, [ANYONE])
        self.accept_mempool(control)
        tx = make_tx([held, anchor], [(script_form.asset(name, 11 * COIN), 0),
                                      (script_form.native, ANCHOR_VALUE - FEE)])
        set_witness(tx, 1, [ANYONE])
        self.reject_everywhere(tx, IO_MISMATCH, description='inflation from a script-held input')

        self.log.info('Inflating from a P2AH-held input')
        fixture = self.p2ah_fixture('MFINP')
        self.accept_mempool(self.p2ah_spend(fixture))
        tx = self.p2ah_spend(fixture, fixture['vault'].asset('MFINP', 11 * COIN))
        self.reject_everywhere(tx, IO_MISMATCH, description='inflation from a P2AH-held input')

    def test_other_asset(self):
        source = self.new_asset('MFOTHA')
        self.new_asset('MFOTHB', anchor=False)
        key = source['holder']
        rvn = self.rvn_back(source)
        self.log.info('Positive control: the asset that is spent')
        self.accept_mempool(self.spend_key_asset(source, [(key.asset('MFOTHA'), 0), rvn]))
        self.log.info('An output naming an asset that is not an input')
        self.reject_everywhere(self.spend_key_asset(source, [(key.asset('MFOTHB'), 0), rvn]), IO_MISMATCH,
                               description='other asset')
        self.log.info('Half of each')
        self.reject_everywhere(self.spend_key_asset(source, [(key.asset('MFOTHA', 5 * COIN), 0),
                                                             (key.asset('MFOTHB', 5 * COIN), 0), rvn]),
                               IO_MISMATCH, description='half other asset')
        self.log.info('An asset that does not exist')
        self.reject_everywhere(self.spend_key_asset(source, [(key.asset('MFNOSUCH'), 0), rvn]),
                               'bad-txns-transfer-asset-not-exist', description='nonexistent asset')
        self.log.info('Dropping the asset input without an output')
        self.reject_everywhere(self.spend_key_asset(source, [rvn]), 'bad-tx-asset-inputs-size-does-not-match-outputs-size',
                               description='drop the asset')

    def test_owner_quantities(self):
        source = self.new_asset('MFOWN')
        key = source['holder']
        rvn = self.rvn_back(source)

        def attempt(*amounts):
            outputs = [(key.asset('MFOWN!', amount), 0) for amount in amounts] + [rvn]
            tx = make_tx([source['owner'], source['anchor']], outputs)
            self.sign(tx, [1])
            return tx

        self.log.info('Positive control: quantity 1')
        self.accept_mempool(attempt(COIN))
        for amount in (2 * COIN, COIN // 2, 0, COIN + 1):
            self.log.info('  quantity %d', amount)
            self.reject_everywhere(attempt(amount), OWNER_AMOUNT, description='owner quantity %d' % amount)
        self.log.info('  a split into two tokens')
        self.reject_everywhere(attempt(COIN, COIN), IO_MISMATCH, description='two owner tokens from one')
        self.log.info('  at each other holder form')
        for holder in (script_holder_for(ANYONE), p2ah_holder_for(preimage_bytes(1, ['MFOWN!']))):
            tx = make_tx([source['owner'], source['anchor']], [(holder.asset('MFOWN!', 2 * COIN), 0), rvn])
            self.sign(tx, [1])
            self.reject_everywhere(tx, OWNER_AMOUNT, description='owner quantity 2 at form %x' % holder.op)

    def test_forged_markers(self):
        source = self.new_asset('MFFORGE')
        key = source['holder']
        rvn = self.rvn_back(source)
        name_bytes = ser_string(b'MFFRESH!')
        owner_marker = protected_asset_spk(HOLD_KEY, key.program, None, 0, payload=b'rvno' + name_bytes)
        self.log.info('A new owner token with no issue')
        tx = self.spend_key_asset(source, [(key.asset('MFFORGE'), 0), (owner_marker, 0), rvn])
        self.reject_everywhere(tx, 'bad-txns-bad-asset-transaction', description='forged owner marker')

        self.log.info('A reissue marker with no owner token and no burn')
        reissue = (b'rvnr' + ser_string(b'MFFORGE') + (TEN).to_bytes(8, 'little') + bytes([0, 1]))
        marker = protected_asset_spk(HOLD_KEY, key.program, None, 0, payload=reissue)
        tx = self.spend_key_asset(source, [(key.asset('MFFORGE'), 0), (marker, 0), rvn])
        self.reject_everywhere(tx, 'bad-txns', description='forged reissue marker')

    # Coinbase ---------------------------------------------------------------

    def test_coinbase_asset(self):
        self.new_asset('MFCOIN', anchor=False)
        key = self.key_holder()
        script_form = script_holder_for(ANYONE)
        p2ah = p2ah_holder_for(preimage_bytes(1, ['MFCOIN!']))
        self.log.info('Positive control: a hand-built block with a plain extra coinbase output')
        self.accept_block(coinbase_outputs=[(bytes([OP_RETURN]), 0)])
        for holder in (key, script_form, p2ah):
            self.reject_block(coinbase_outputs=[(holder.asset('MFCOIN'), 0)],
                              reason='bad-txns-coinbase-contains-asset-txes',
                              description='coinbase asset at form %x' % holder.op)
        self.log.info('A loose coinbase is refused by the mempool')
        block = self.build_block(coinbase_outputs=[(key.asset('MFCOIN'), 0)])
        self.reject_mempool(block.vtx[0], 'bad-txns-coinbase-contains-asset-txes')

    def test_coinbase_mineable(self):
        key = self.key_holder()
        script_form = script_holder_for(ANYONE)
        self.new_asset('MFMINE', anchor=False)

        self.log.info('Positive control: a coinbase with only plain outputs')
        self.accept_block(coinbase_outputs=[(bytes([OP_RETURN]), 0)])
        self.log.info('An ordinary asset is still refused under mineable rules')
        self.reject_block(coinbase_outputs=[(key.asset('MFMINE'), 0)],
                          reason='bad-txns-coinbase-contains-asset-txes',
                          description='coinbase ordinary asset, mineable active')
        self.log.info('A mineable name with no schedule, at each form')
        for holder in (key, script_form):
            self.reject_block(coinbase_outputs=[(holder.asset('&NOSCHEDULE'), 0)],
                              reason='bad-mineable', description='coinbase claim with no schedule')

    # Sigops -----------------------------------------------------------------

    @staticmethod
    def checksig_script(count):
        """Unexecuted CHECKSIGs, which count as sigops, and a true result."""
        return bytes([OP_0, OP_IF]) + bytes([OP_CHECKSIG] * count) + bytes([OP_ENDIF, OP_1])

    def test_sigops(self):
        # MAX_OPS_PER_SCRIPT is 201 and OP_IF and OP_ENDIF count, leaving 199 CHECKSIGs.
        # Each costs 2 (PQ_WITNESS_V2_SIGOPS_COST), so 398 per input.
        big = script_holder_for(self.checksig_script(199))
        one = script_holder_for(self.checksig_script(1))
        three = script_holder_for(self.checksig_script(2))
        assert_equal(201 * 398 + 2, 80000)
        outputs = [(big.native, COIN // 10)] * 201 + [(one.native, COIN // 10), (three.native, COIN // 10)]
        coins = self.fund(outputs)
        big_coins, one_coin, two_coin = coins[:201], coins[201], coins[202]

        def spend(inputs):
            tx = make_tx([coin for coin, _ in inputs], [(self.outsider.native, COIN // 20)])
            for index, (_, holder) in enumerate(inputs):
                set_witness(tx, index, [holder.script])
            return tx

        base = [(coin, big) for coin in big_coins]
        self.log.info('One sigop-heavy input is valid: 398 of the 80,000')
        single = spend(base[:1])
        self.accept_mempool(single)
        self.log.info('It is not standard policy for a relay node, at 199 checks')
        self.reject_mempool(single, 'bad-witness-nonstandard', node=self.nodes[1])

        self.log.info('80,002 cost is refused, in the mempool and a block')
        over = spend(base + [(two_coin, three)])
        over_cost = 201 * 398 + 4
        assert_equal(over_cost, 80002)
        self.reject_everywhere(over, 'bad-txns-too-many-sigops', 'bad-blk-sigops', description='80,002 v3 sigops')

        self.log.info('Exactly 80,000 cost is a valid block, above the mempool limit')
        at_limit = spend(base + [(one_coin, one)])
        self.reject_mempool(at_limit, 'bad-txns-too-many-sigops')
        self.accept_block([at_limit])

    # Weight -----------------------------------------------------------------

    @staticmethod
    def multisig_template(required, keys):
        """OP_m <1312-byte key>... OP_n OP_CHECKMULTISIG: a known discount template (B16).
        The keys are filler: the blocks using it are refused before scripts run."""
        return (bytes([OP_1 + required - 1]) + push(bytes([0x5b]) * 1312) * keys +
                bytes([OP_1 + keys - 1, OP_CHECKMULTISIG]))

    @staticmethod
    def signature_stack(script, count=16):
        """A CHECKMULTISIG dummy, count 2421-byte signature-sized items and the script."""
        return [b''] + [bytes([0x5a]) * 2421] * count + [script]

    @staticmethod
    def block_weights(block, discount):
        """Raw weight, weight after the given discount, and serialized size of a block."""
        base = len(block.serialize(False))
        total = len(block.serialize(True))
        return 3 * base + total, 3 * base + total - discount, total

    def test_weight(self):
        node = self.nodes[0]
        limit = 12000000
        drop_all = bytes([OP_2DROP] * 100 + [OP_1])
        template = self.multisig_template(16, 16)
        one_of_16 = self.multisig_template(1, 16)
        pad = bytes([OP_RETURN]) + bytes(9999)
        # Discount per input: half the PQ bytes (8x instead of 4x) of the template
        full = (16 * 2421 + 16 * 1312) // 2
        capped = (1 * 2421 + 16 * 1312) // 2
        wide_count = 202
        coins_drop = self.fund([(script_holder_for(drop_all).native, COIN // 10)] * 17)
        coins_v3 = self.fund([(script_holder_for(template).native, COIN // 10)] * (wide_count + 34))
        coins_one = self.fund([(script_holder_for(one_of_16).native, COIN // 10)])
        coins_v5 = self.fund([(native_spk(5, sha256(b'future')), COIN // 10)] * 17)

        def spend(coins, stack, pads, last_pad=pad):
            outputs = [(self.outsider.native, COIN // 20)] + [(pad, 0)] * pads
            if last_pad is not None and pads:
                outputs[-1] = (last_pad, 0)
            tx = make_tx(coins, outputs)
            for index in range(len(coins)):
                set_witness(tx, index, stack)
            return tx

        def tuned(coins, stack, excess):
            """A spend whose block's raw weight is the limit plus about excess (base bytes count 4x)."""
            target = limit + excess
            raw = self.block_weights(self.build_block([spend(coins, stack, 1)]), 0)[0]
            pads = max(1, (target - raw) // (4 * (len(pad) + 11)) + 1)
            tail = len(pad)
            for _ in range(3):
                tx = spend(coins, stack, pads, bytes([OP_RETURN]) + bytes(tail - 1))
                raw = self.block_weights(self.build_block([tx]), 0)[0]
                if abs(raw - target) < 16:
                    return tx
                tail += (target - raw) // 4
                assert 253 <= tail <= 0xffff, tail
            raise AssertionError('could not tune the block weight: %d for %d' % (raw, target))

        self.log.info('B16: signature-sized items under an unknown script earn no discount')
        tx = spend(coins_drop, [bytes([0x5a]) * 2421] * 200 + [drop_all], 180)
        raw, as_if_discounted, size = self.block_weights(self.build_block([tx]), 17 * 200 * 2421 // 2)
        self.log.info('  size %d, weight %d, discounted if it were a template %d', size, raw, as_if_discounted)
        assert raw > limit and as_if_discounted < limit and size < limit, (raw, as_if_discounted, size)
        self.reject_block([tx], 'bad-blk-weight', description='discount claimed by a non-template script')

        self.log.info('B16: a template earns its discount for at most m signatures')
        tx = tuned(coins_one, self.signature_stack(one_of_16), (capped + full) // 2)
        raw, discounted, size = self.block_weights(self.build_block([tx]), capped)
        self.log.info('  weight %d, discounted %d (with 16 signatures counted: %d)', raw, discounted, raw - full)
        assert discounted > limit > raw - full, (raw, discounted)
        self.reject_block([tx], 'bad-blk-weight', description='discount on more signatures than the template needs')

        self.log.info('Over the limit even after the template discount')
        over = tuned(coins_v3[:17], self.signature_stack(template), 17 * full + 4000)
        raw, discounted, size = self.block_weights(self.build_block([over]), 17 * full)
        self.log.info('  size %d, weight %d, discounted %d', size, raw, discounted)
        assert discounted > limit and size < limit, (discounted, size)
        self.reject_mempool(over, 'tx-size', node=self.nodes[1])
        self.reject_block([over], 'bad-blk-weight', description='over weight after discount')

        self.log.info('The same template stack spending a witness-v5 coin gets no discount in ConnectBlock')
        future = tuned(coins_v5, self.signature_stack(template), 17 * full - 4000)
        raw, discounted, size = self.block_weights(self.build_block([future]), 17 * full)
        self.log.info('  size %d, weight %d, shape discounted %d', size, raw, discounted)
        assert raw > limit > discounted, (raw, discounted)
        self.reject_block([future], 'bad-blk-weight', description='discount claimed on a v5 coin')

        self.log.info('The discount does not lift the serialized size limit')
        wide = spend(coins_v3[17:17 + wide_count], self.signature_stack(template), 0)
        raw, discounted, size = self.block_weights(self.build_block([wide]), wide_count * full)
        self.log.info('  size %d, weight %d, discounted %d', size, raw, discounted)
        assert size > limit > discounted, (size, discounted)
        self.reject_block([wide], 'bad-blk-size', description='over serialized size')

        self.log.info('Positive control: a wallet-signed template spend just under the discounted limit connects')
        holder = self.script_holder()
        coin = self.fund([(holder.native, COIN // 10)])[0]
        probe = make_tx([coin], [(self.outsider.native, COIN // 20)])
        self.sign(probe, [0])
        stack = get_witness(probe, 0)
        script = bytes(stack[-1])
        if script[-1] == OP_CHECKSIG:
            required, keys = 1, 1
        else:
            required, keys = script[0] - OP_1 + 1, script[-2] - OP_1 + 1
            assert script[-1] == OP_CHECKMULTISIG, script[:4].hex()
        discount = (required * 2421 + keys * 1312) // 2
        fits = tuned([coin], stack, discount // 2)
        self.sign(fits, [0])
        raw, discounted, size = self.block_weights(self.build_block([fits]), discount)
        self.log.info('  weight %d, discounted %d, discount %d', raw, discounted, discount)
        assert raw > limit > discounted, (raw, discounted)
        self.reject_mempool(fits, 'tx-size', node=self.nodes[1])
        self.accept_block([fits])
        tip = node.getblock(node.getbestblockhash())
        self.log.info('  block weight reported %d, size %d', tip['weight'], tip['size'])
        assert tip['size'] < limit


if __name__ == '__main__':
    RIP25MalformedTest().main()
