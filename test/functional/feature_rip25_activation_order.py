#!/usr/bin/env python3
# Copyright (c) 2026 The Raven Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.

"""RIP-25 deployment orders: bits 12 (pq_hybrid), 13 (pq_assets) and 14 (assetauth).

-vbparams sets when each deployment may start. A deployment leaves DEFINED at the
first period boundary whose median time past has reached its start time, so moving
mocktime past one start time at a chosen height orders the deployments exactly.
Mining signals what has started, and the state machine then runs for real:
STARTED, LOCKED_IN, ACTIVE. Nothing here is forced; each state is read back from
getblockchaininfo before it is tested.

All scenarios share one base chain, which stops at height 863, before any of the
three has started, and each continues on its own copy of it with its own start
times. The PQ keys come from a first run in regtest's default mode, because the
wallet refuses to make them while bit 12 is inactive.

The effective PQ asset rule needs bits 12 and 13 and transfer_script, whichever
is last.
"""

import os
import shutil
import time

from test_framework.address import byte_to_base58
from test_framework.blocktools import add_witness_commitment, create_block, create_coinbase
from test_framework.messages import COIN, CTxOut
from test_framework.rip25 import (
    HOLD_KEY, HOLD_SCRIPT, Holder, OP_1, OP_3, OP_DROP, OP_RVN_ASSET, RIP25TestBase, make_tx as _make_tx, native_spk,
    p2ah_holder_for, preimage_bytes, push, set_witness, sha256, transfer_payload, tx_coin)
from test_framework.script import hash160
from test_framework.util import assert_equal, assert_raises_rpc_error

COMMON = ['-assetindex', '-fallbackfee=0.0001', '-persistmempool=0', '-par=1']
PERIOD = 144
FAR_TIMEOUT = 999999999999
FEE = COIN // 100
BASE_HEIGHT = 863
PILE_COINS = 60
ROOTS = ['ORDROOT%d' % n for n in range(8)]
NO_OWNER = 'bad-txns-assetauth-insufficient-owner-movement'
BAD_PREIMAGE = 'bad-txns-assetauth-bad-preimage'
BAD_OUTPUT = 'bad-pq-asset-output'
NO_ANCHOR = 'bad-pq-asset-anchor'
RESERVED = 'Witness version reserved for soft-fork upgrades'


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


# Whether native PQ outputs (pins) may be built: bit 12 active. Set by the test.
PINS_ALLOWED = [lambda: True]


def make_tx(inputs, outputs, locktime=0, pins=True):
    """test_framework.rip25.make_tx, with the pin each PQ asset destination needs
    appended after the given outputs (so their indexes stay), paid from the fee.
    No pins before bit 12, where a native PQ output is itself premature."""
    outputs = list(outputs)
    if pins and PINS_ALLOWED[0]():
        outputs += pq_pins(outputs)
    return _make_tx(inputs, outputs, locktime)


class RIP25ActivationOrderTest(RIP25TestBase):
    def set_test_params(self):
        self.setup_clean_chain = True
        self.num_nodes = 4
        self.extra_args = [COMMON] * 4

    def setup_network(self):
        # Each node is its own chain, so they are never connected
        self.setup_nodes()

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
        if pins and PINS_ALLOWED[0]():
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
        self.queue_nodes = []
        PINS_ALLOWED[0] = lambda: self.main_node.getblockchaininfo()['bip9_softforks'].get(
            'pq_hybrid', {}).get('status') == 'active'
        self.t0 = int(time.time()) + 1000000
        self.make_keys()
        self.make_base_chain()
        self.stop_nodes()
        for index in range(1, self.num_nodes):
            source = os.path.join(self.nodes[0].datadir, 'regtest')
            target = os.path.join(self.nodes[index].datadir, 'regtest')
            shutil.rmtree(target, ignore_errors=True)
            shutil.copytree(source, target)
            lock = os.path.join(target, '.lock')
            if os.path.exists(lock):
                os.remove(lock)

        self.run_scenario('13 before 12', 0, {'pq_assets': 1, 'pq_hybrid': 2, 'assetauth': 3},
                          self.scenario_13_before_12)
        self.run_scenario('14 before 13', 1, {'pq_hybrid': 1, 'assetauth': 2, 'pq_assets': 3},
                          self.scenario_14_before_13)
        self.run_scenario('13 and 14 together', 2, {'pq_hybrid': 1, 'pq_assets': 2, 'assetauth': 2},
                          self.scenario_13_14_together)
        self.run_scenario('12 alone for a long stretch', 3, {'pq_hybrid': 1, 'pq_assets': 2, 'assetauth': 2},
                          self.scenario_12_alone)
        self.finish()

    # Base chain -------------------------------------------------------------

    def far_args(self):
        far = self.t0 + 100000000
        return COMMON + ['-vbparams=%s:%d:%d' % (name, far, FAR_TIMEOUT)
                         for name in ('pq_hybrid', 'pq_assets', 'assetauth')]

    def make_keys(self):
        """In default regtest mode bit 12 is on, so the wallet will make PQ keys."""
        node = self.nodes[0]
        address = node.getnewpqaddress()
        program = bytes.fromhex(node.validateaddress(address)['scriptPubKey'])[2:]
        self.key = Holder(HOLD_KEY, program, address=address)
        # A key that only ever holds RVN. self.key holds assets and anchors, so its
        # RVN is bound and an unsigned spend of it hits the bind rule first (and
        # likewise self.script, below)
        address = node.getnewpqaddress()
        program = bytes.fromhex(node.validateaddress(address)['scriptPubKey'])[2:]
        self.rvn_key = Holder(HOLD_KEY, program, address=address)
        self.protected_destination = byte_to_base58(hash160(program), 111) + '|' + address
        result = node.addpqmultisigaddress(1, [node.getnewpqaddress()])
        script = bytes.fromhex(result['witness_script'])
        self.script = Holder(HOLD_SCRIPT, sha256(script), result['asset_destination'], script=script,
                             address=result['address'])
        # Likewise a script that only ever holds RVN
        result = node.addpqmultisigaddress(1, [node.getnewpqaddress()])
        script = bytes.fromhex(result['witness_script'])
        self.rvn_script = Holder(HOLD_SCRIPT, sha256(script), result['asset_destination'], script=script,
                                 address=result['address'])
        self.main_node = node

    def make_base_chain(self):
        self.restart_node(0, self.far_args())
        node = self.main_node = self.nodes[0]
        node.generate(840)
        self.classical = node.getnewaddress()
        self.classical_spk = bytes.fromhex(node.validateaddress(self.classical)['scriptPubKey'])
        node.issue('ORDPILE', PILE_COINS, self.classical)
        for name in ROOTS:
            node.issue(name, 10, self.classical)
        node.generate(1)
        # Split the pile into coins of one, each a separate classical asset coin
        block = node.getblock(node.getbestblockhash(), 2)
        self.owners = {}
        pile = None
        for tx in block['tx']:
            for out in tx['vout']:
                asset = out['scriptPubKey'].get('asset')
                if asset and asset['name'] == 'ORDPILE':
                    pile = {'txid': tx['txid'], 'vout': out['n'], 'value': 0}
                elif asset and asset['name'].endswith('!') and asset['name'][:-1] in ROOTS:
                    self.owners[asset['name'][:-1]] = {
                        'txid': tx['txid'], 'vout': out['n'], 'value': int(out['value'] * COIN)}
        assert_equal(len(self.owners), len(ROOTS))
        coin = self.classical_coin(101 * COIN)
        split = make_tx([pile, coin], [(self.classical_asset('ORDPILE'), 0)] * PILE_COINS +
                        [(self.classical_spk, coin['value'] - FEE)])
        self.sign(split, [0, 1])
        self.accept_block([split])
        self.pile = [tx_coin(split, index) for index in range(PILE_COINS)]
        node.generate(BASE_HEIGHT - node.getblockcount())
        info = node.getblockchaininfo()['bip9_softforks']
        assert_equal(node.getblockcount(), BASE_HEIGHT)
        assert_equal(info['transfer_script']['status'], 'active')
        for name in ('pq_hybrid', 'pq_assets', 'assetauth'):
            assert_equal(info[name]['status'], 'defined')

    def classical_asset(self, name, amount=COIN):
        return (bytes([0x76, 0xa9, 0x14]) + self.classical_spk[3:23] +
                bytes([0x88, 0xac, OP_RVN_ASSET]) + push(transfer_payload(name, amount)) + bytes([OP_DROP]))

    # Scenario machinery -----------------------------------------------------

    def run_scenario(self, label, index, starts, function):
        self.log.info('=== Scenario: %s, start order %s', label, starts)
        self.label = label
        args = list(COMMON)
        for name, order in starts.items():
            args.append('-vbparams=%s:%d:%d' % (name, self.t0 + order * 1000000, FAR_TIMEOUT))
        self.start_node(index, args)
        self.main_node = self.nodes[index]
        self.pile_index = 0
        self.root_index = 0
        node = self.main_node
        assert_equal(node.getblockcount(), BASE_HEIGHT)
        try:
            self.case(label + ': whole scenario', function)
        finally:
            self.stop_node(index)

    def goto(self, height):
        """Mine so the tip is this height."""
        node = self.main_node
        missing = height - node.getblockcount()
        assert missing >= 0, 'already past %d' % height
        if missing:
            node.generate(missing)
        assert_equal(node.getblockcount(), height)

    def start_group(self, order, boundary, stop=None):
        """Make the deployments with this start order start at the boundary."""
        self.goto(boundary - 8)
        self.main_node.setmocktime(self.t0 + order * 1000000)
        self.goto(stop if stop is not None else boundary - 1)

    def assert_status(self, **expected):
        info = self.main_node.getblockchaininfo()['bip9_softforks']
        for name, status in expected.items():
            assert_equal((name, info[name]['status']), (name, status))

    def sub(self, name, function, *args):
        self.case('%s: %s' % (self.label, name), function, *args)

    # Coins ------------------------------------------------------------------

    def pile_coin(self):
        coin = self.pile[self.pile_index]
        self.pile_index += 1
        return coin

    def next_root(self):
        name = ROOTS[self.root_index]
        self.root_index += 1
        return name

    def move_asset(self, script, name='ORDPILE', coin=None, amount=COIN, pins=True):
        """A classical asset coin moved to script, with a classical RVN input paying the fee
        (and the pin, when script is at a PQ address)."""
        coin = coin or self.pile_coin()
        rvn = self.classical_coin(COIN)
        tx = make_tx([coin, rvn], [(script, 0), (self.classical_spk, rvn['value'] - FEE)], pins=pins)
        self.sign(tx, [0, 1])
        return tx

    def forms(self, name='ORDPILE', amount=COIN):
        p2ah = p2ah_holder_for(preimage_bytes(1, ['ORDX!']))
        return {'v2': self.key.asset(name, amount), 'v3': self.script.asset(name, amount),
                'v4': p2ah.asset(name, amount), 'classical': self.classical_asset(name, amount)}

    # Probes: what each state allows ------------------------------------------

    def probe_native_outputs_and_spends(self, pq12, effective, p14):
        p2ah = p2ah_holder_for(preimage_bytes(1, ['ORDX!']))
        cases = [('v2', self.rvn_key.native, pq12, 'premature-pq-witness'),
                 ('v3', self.rvn_script.native, pq12, 'premature-pq-witness'),
                 ('v4', p2ah.native, effective and p14, 'premature-assetauth')]
        coins = {}
        for label, script, allowed, reason in cases:
            tx = self.funding_tx([(script, COIN)])
            if allowed:
                self.accept_mempool(tx)
            else:
                self.reject_mempool(tx, reason)
            # Consensus takes the output in every state: it's an opaque program until active
            self.accept_block([tx])
            coins[label] = tx_coin(tx, 0)

        def unsigned(label):
            return make_tx([coins[label]], [(self.classical_spk, COIN - FEE)])

        self.log.info('  v2 coin, no signature')
        if pq12:
            self.reject_mempool(unsigned('v2'), 'Witness program hash mismatch')
            self.reject_block([unsigned('v2')], 'Witness program hash mismatch', description='unsigned v2, bit 12 active')
        else:
            self.reject_mempool(unsigned('v2'), RESERVED)
            self.accept_block([unsigned('v2')])
        self.log.info('  v3 coin, no script')
        if pq12:
            self.reject_mempool(unsigned('v3'), 'Witness program was passed an empty witness')
            self.reject_block([unsigned('v3')], 'Witness program was passed an empty witness',
                              description='unsigned v3, bit 12 active')
        else:
            self.reject_mempool(unsigned('v3'), RESERVED)
            self.accept_block([unsigned('v3')])
        self.log.info('  v4 coin, no preimage')
        if p14:
            self.reject_mempool(unsigned('v4'), BAD_PREIMAGE)
            self.reject_block([unsigned('v4')], BAD_PREIMAGE, description='v4 no preimage, bit 14 active')
            tx = unsigned('v4')
            set_witness(tx, 0, [p2ah.preimage])
            self.log.info('  v4 coin, preimage and no owner token')
            self.reject_mempool(tx, NO_OWNER)
            self.reject_block([tx], NO_OWNER, description='v4 preimage alone, bit 14 active')
        else:
            self.reject_mempool(unsigned('v4'), RESERVED)
            self.accept_block([unsigned('v4')])

        if pq12:
            self.log.info('  signed v2 and v3 spends, mempool and block')
            for label in ('v2', 'v3'):
                tx = unsigned(label)
                self.sign(tx, [0])
                self.accept_mempool(tx)
                self.accept_block([tx])

    def probe_asset_outputs_and_spends(self, pq12, effective, p14):
        coins = {}
        for label, script in self.forms().items():
            tx = self.move_asset(script)
            self.log.info('  asset moved to %s form', label)
            if not effective:
                if label == 'classical':
                    self.accept_mempool(tx)
                else:
                    self.reject_mempool(tx, 'premature-pq-asset')
                self.accept_block([tx])
                coins[label] = tx_coin(tx, 0)
            elif label == 'v4' and not p14:
                self.reject_mempool(tx, 'premature-assetauth')
                self.reject_block([tx], BAD_OUTPUT, description='P2AH-held output before bit 14')
            elif label == 'classical':
                self.reject_mempool(tx, BAD_OUTPUT)
                self.reject_block([tx], BAD_OUTPUT, description='classical output under active rules')
            else:
                self.accept_mempool(tx)
                self.accept_block([tx])
                coins[label] = tx_coin(tx, 0)

        def spend(label):
            rvn = self.classical_coin(COIN)
            target = self.key.asset('ORDPILE', COIN) if effective else self.classical_asset('ORDPILE')
            tx = make_tx([coins[label], rvn], [(target, 0), (self.classical_spk, rvn['value'] - FEE)])
            self.sign(tx, [1])
            return tx

        if not effective:
            self.log.info('  rules off: a protected coin moves with no anchor, which is the old rule')
            for label in ('v2', 'v3'):
                self.accept_block([spend(label)])
            if p14:
                self.reject_block([spend('v4')], BAD_PREIMAGE, description='held by P2AH, bit 14 alone')
            else:
                self.accept_block([spend('v4')])
        else:
            self.log.info('  rules on: no anchor, no move')
            for label in ('v2', 'v3'):
                self.reject_mempool(spend(label), NO_ANCHOR)
                self.reject_block([spend(label)], NO_ANCHOR, description='%s asset without anchor' % label)
            if p14:
                self.reject_mempool(spend('v4'), BAD_PREIMAGE)
                self.reject_block([spend('v4')], BAD_PREIMAGE, description='v4 asset without preimage')

    def probe_rpcs(self, pq12, effective, p14):
        node = self.main_node
        pubkey = self.key_hex()
        single_key = (push(bytes.fromhex(pubkey)) + bytes([0xac])).hex()
        if pq12:
            address = node.getnewpqaddress()
            assert address.startswith('rcrt')
            assert_equal(node.importpqscript(single_key)['template'], 'single-key')
            assert_equal(node.addpqmultisigaddress(1, [pubkey])['template'], 'multisig')
        else:
            assert_raises_rpc_error(-4, 'RIP-25 is not active', node.getnewpqaddress)
            assert_raises_rpc_error(-4, 'RIP-25 is not active', node.importpqscript, single_key)
            assert_raises_rpc_error(-4, 'RIP-25 is not active', node.addpqmultisigaddress, 1, [pubkey])
        if effective:
            assert '|' in node.getnewpqassetaddress()
            assert_raises_rpc_error(-5, 'canonical PQ-only asset destination', node.issue, 'ORDPROBE', 1, self.classical)
        else:
            assert_raises_rpc_error(-4, 'PQ asset rules are not active', node.getnewpqassetaddress)
        if effective and p14:
            # ORDX! doesn't exist, so it can't trace back to an anchored PQ owner
            assert_raises_rpc_error(-8, 'does not trace back to a PQ-anchored owner',
                                    node.createassetauthaddress, 1, ['ORDX!'])
            assert_raises_rpc_error(-8, 'does not trace back to a PQ-anchored owner',
                                    node.addassetauthaddress, 1, ['ORDX!'])
            vault = p2ah_holder_for(preimage_bytes(1, ['ORDX!']))
            info = {'address': node.decodescript((bytes([0x54, 0x20]) + vault.program).hex())['addresses'][0]}
        else:
            info = node.createassetauthaddress(1, ['ORDX!'])
        if not (effective and p14):
            self.log.info('  the wallet must not pay a P2AH before its rules protect it')
            assert_raises_rpc_error(-4, 'premature-assetauth', node.sendtoaddress, info['address'], 1)
        if not pq12:
            self.log.info('  nor a PQ key or script before bit 12')
            assert_raises_rpc_error(-4, 'premature-pq-witness', node.sendtoaddress, self.key.address, 1)
            assert_raises_rpc_error(-4, 'premature-pq-witness', node.sendtoaddress, self.script.address, 1)
        if not effective:
            self.log.info('  nor issue or transfer to a protected destination before the asset rule')
            assert_raises_rpc_error(-5, 'Invalid Raven address', node.issue, 'ORDPROBE', 1, self.protected_destination)
            assert_raises_rpc_error(-5, 'Invalid', node.transfer, 'ORDPILE', 1, self.protected_destination)
        if p14:
            assert_raises_rpc_error(-4, 'Preimage not found', node.spendassetauth, info['address'],
                                    {self.classical: 1})
        else:
            assert_raises_rpc_error(-32600, 'is not active', node.spendassetauth, info['address'],
                                    {self.classical: 1})

    def key_hex(self):
        return self.main_node.getpqpubkey(self.key.address)

    def probe_valid_p2ah(self):
        """With every rule active a root moves, then spends a P2AH, through the wallet."""
        node = self.main_node
        name = self.next_root()
        holder = node.getnewpqassetaddress()
        address = holder.split('|')[1]
        program = bytes.fromhex(node.validateaddress(address)['scriptPubKey'])[2:]
        key = Holder(HOLD_KEY, program, holder, address=address)
        self.log.info('  a classical owner moved to a PQ key without a pin is refused (bad-pq-pin-missing)')
        unpinned = self.move_asset(key.asset(name + '!', COIN), coin=self.owners[name], pins=False)
        self.reject_mempool(unpinned, 'bad-pq-pin-missing')
        self.reject_block([unpinned], 'bad-pq-pin-missing', description='owner moved to a PQ key without a pin')
        self.log.info('  with its pin it is accepted, and it is a signatory')
        tx = self.move_asset(key.asset(name + '!', COIN), coin=self.owners[name])
        self.accept_block([tx])
        info = node.createassetauthaddress(1, [name + '!'])
        assert info['address']
        self.log.info('  a wallet move within the holder pins it again')
        node.sendtoaddress(address, 3)
        node.generate(1)
        moved = node.transferfromaddress(name + '!', holder, 1, holder)[0]
        # The pin the wallet adds, and the RVN change it returns to the funding program
        assert len([out for out in node.getrawtransaction(moved, True)['vout']
                    if address in out['scriptPubKey'].get('addresses', [])
                    and 'asset' not in out['scriptPubKey']]) >= 1
        node.generate(1)
        vault = node.addassetauthaddress(1, [name + '!'])['address']
        node.sendmany('', {vault: 3, address: 3})
        node.generate(1)
        spent = node.spendassetauth(vault, {node.getnewpqaddress(): 1})
        assert_equal(spent['owner_assets_moved'], [name + '!'])
        node.generate(1)
        assert_equal(node.getrawtransaction(spent['txid'], True)['confirmations'], 1)

    def probe_all(self, pq12, effective, p14):
        self.sub('state 12=%s effective=%s 14=%s: native outputs and spends' % (pq12, effective, p14),
                 self.probe_native_outputs_and_spends, pq12, effective, p14)
        self.sub('state 12=%s effective=%s 14=%s: asset outputs and spends' % (pq12, effective, p14),
                 self.probe_asset_outputs_and_spends, pq12, effective, p14)
        self.sub('state 12=%s effective=%s 14=%s: wallet RPCs' % (pq12, effective, p14),
                 self.probe_rpcs, pq12, effective, p14)
        if effective and p14:
            self.sub('valid P2AH spend through the wallet', self.probe_valid_p2ah)

    # Boundaries -------------------------------------------------------------

    def boundary(self, height, p14):
        """Coins made at the last height before the asset rule and at the first with it.

        p14 says whether P2AH is active at height.
        """
        node = self.main_node
        self.goto(height - 2)
        pre_name = self.next_root()
        post_name = self.next_root()

        def batch(owner_name, with_held):
            txs = {'owner': self.move_asset(self.key.asset(owner_name + '!', COIN), coin=self.owners[owner_name])}
            forms = self.forms()
            for form in ('v2', 'v3'):
                txs[form] = self.move_asset(forms[form])
            if with_held:
                txs['v4'] = self.move_asset(self.p2ah_vault(owner_name).asset('ORDPILE', COIN))
            return self.chain_rvn(txs)

        self.log.info('Last height before the asset rule: %d', height - 1)
        pre = batch(pre_name, True)
        classical = self.chain_rvn({'classical': self.move_asset(self.classical_asset('ORDPILE'))}, start_from=pre)
        pre_txs = list(pre.values()) + list(classical.values())
        fund = self.funding_tx_after(pre_txs, [(self.p2ah_vault(pre_name).native, COIN),
                                               (self.p2ah_vault(post_name).native, COIN),
                                               (self.key.native, 4 * COIN), (self.key.native, COIN),
                                               (self.script.native, COIN)])
        self.accept_block(pre_txs + [fund])
        assert_equal(node.getblockcount(), height - 1)
        pre_coins = {label: tx_coin(tx, 0) for label, tx in pre.items()}
        vault_pre, vault_post, key_anchor, unsigned_v2, unsigned_v3 = [tx_coin(fund, index) for index in range(5)]

        self.log.info('First height with the asset rule: %d', height)
        post = batch(post_name, p14)
        refused = self.move_asset(self.classical_asset('ORDPILE'))
        self.reject_block([refused], BAD_OUTPUT, description='classical asset output at the first active height')
        if not p14:
            held = self.move_asset(self.p2ah_vault(post_name).asset('ORDPILE', COIN))
            self.reject_block([held], BAD_OUTPUT, description='P2AH-held output before bit 14')
        self.accept_block(list(post.values()))
        assert_equal(node.getblockcount(), height)
        post_coins = {label: tx_coin(tx, 0) for label, tx in post.items()}
        sink = (self.key.asset('ORDPILE', COIN), 0)

        def spend_pile(coin):
            rvn = self.classical_coin(COIN)
            tx = make_tx([coin, rvn], [sink, (self.classical_spk, rvn['value'] - FEE)])
            self.sign(tx, [1])
            return tx

        self.log.info('Native coins from the last old height need their real spend conditions')
        for coin, reason in ((unsigned_v2, 'Witness program hash mismatch'),
                             (unsigned_v3, 'Witness program was passed an empty witness')):
            tx = make_tx([coin], [(self.classical_spk, COIN - FEE)])
            self.reject_mempool(tx, reason)
            self.reject_block([tx], reason, description='unsigned native coin from the last old height')

        self.log.info('Coins from the first active height need their anchors')
        for form in ('v2', 'v3'):
            self.reject_mempool(spend_pile(post_coins[form]), NO_ANCHOR)
            self.reject_block([spend_pile(post_coins[form])], NO_ANCHOR, description='first-height %s, no anchor' % form)

        self.log.info('Asset coins from the last old height do not: anyone may move them')
        for form in ('v2', 'v3'):
            tx = spend_pile(pre_coins[form])
            self.accept_mempool(tx)
            self.accept_block([tx])

        if not p14:
            return

        self.log.info('A P2AH-held coin from either side needs its preimage')
        for coins in (pre_coins, post_coins):
            self.reject_mempool(spend_pile(coins['v4']), BAD_PREIMAGE)
            self.reject_block([spend_pile(coins['v4'])], BAD_PREIMAGE, description='held by P2AH, no preimage')

        self.log.info('The owner token from the last old height is not a root')
        vault = self.p2ah_vault(pre_name)
        tx = make_tx([vault_pre, pre_coins['owner'], key_anchor],
                     [(self.key.asset(pre_name + '!', COIN), 0), (self.key.native, 5 * COIN - FEE)])
        self.sign(tx, [2])
        set_witness(tx, 0, [vault.preimage])
        self.reject_mempool(tx, NO_OWNER)
        self.reject_block([tx], NO_OWNER, description='root from before activation')

        self.log.info('The owner token from the first active height is')
        vault = self.p2ah_vault(post_name)
        tx = make_tx([vault_post, post_coins['owner'], key_anchor],
                     [(self.key.asset(post_name + '!', COIN), 0), (self.key.native, 5 * COIN - FEE)])
        self.sign(tx, [2])
        set_witness(tx, 0, [vault.preimage])
        self.accept_mempool(tx)
        self.accept_block([tx])

    def p2ah_vault(self, name):
        return p2ah_holder_for(preimage_bytes(1, [name + '!']))

    def chain_rvn(self, txs, start_from=None):
        """Use distinct RVN inputs for transactions that go in one block."""
        node = self.main_node
        used = set()
        if start_from:
            for tx in start_from.values():
                used.add((tx.vin[1].prevout.hash, tx.vin[1].prevout.n))
        result = {}
        spare = [coin for coin in node.listunspent() if coin['spendable'] and coin['amount'] > 2 and
                 not coin['address'].startswith('rcrt')]
        spare = sorted(spare, key=lambda entry: (-entry['amount'], entry['txid'], entry['vout']))
        for label, tx in txs.items():
            while True:
                coin = spare.pop(0)
                key = (int(coin['txid'], 16), coin['vout'])
                if key not in used:
                    used.add(key)
                    break
            rebuilt = make_tx([{'txid': '%064x' % tx.vin[0].prevout.hash, 'vout': tx.vin[0].prevout.n},
                               {'txid': coin['txid'], 'vout': coin['vout']}],
                              [(bytes(tx.vout[0].scriptPubKey), 0),
                               (self.classical_spk, int(coin['amount'] * COIN) - FEE)])
            self.sign(rebuilt, [0, 1])
            result[label] = rebuilt
        return result

    def funding_tx_after(self, txs, outputs):
        """A funding transaction whose input none of these transactions spends."""
        node = self.main_node
        used = set()
        for tx in txs:
            for txin in tx.vin:
                used.add((txin.prevout.hash, txin.prevout.n))
        coins = [coin for coin in node.listunspent() if coin['spendable'] and coin['amount'] > 20 and
                 not coin['address'].startswith('rcrt') and (int(coin['txid'], 16), coin['vout']) not in used]
        coin = coins[0]
        total = sum(amount for _, amount in outputs)
        tx = make_tx([{'txid': coin['txid'], 'vout': coin['vout']}],
                     list(outputs) + [(self.classical_spk, int(coin['amount'] * COIN) - total - FEE)])
        self.sign(tx, [0])
        return tx

    # Reorg ------------------------------------------------------------------

    def reorg_across(self, height, flips, p14=True):
        """Roll back over height, the first block with the asset rule, and forward again.

        flips are the deployments that stop being active. Each mempool entry that the
        rolled-back state would refuse must leave the mempool.
        """
        node = self.main_node
        tip_before = node.getbestblockhash()
        protected = self.move_asset(self.key.asset('ORDPILE', COIN))
        protected_id = node.sendrawtransaction(protected.serialize_with_witness().hex())
        native_v2 = self.funding_tx([(self.key.native, COIN)])
        native_v2_id = node.sendrawtransaction(native_v2.serialize_with_witness().hex())
        native_v4_id = None
        if p14:
            native_v4 = self.funding_tx([(p2ah_holder_for(preimage_bytes(1, ['ORDX!'])).native, COIN)])
            native_v4_id = node.sendrawtransaction(native_v4.serialize_with_witness().hex())
        self.assert_status(**{name: 'active' for name in flips})

        self.log.info('Rolling back to the tip whose next block is the last old height')
        previous = node.getblockhash(height - 1)
        node.invalidateblock(previous)
        assert_equal(node.getblockcount(), height - 2)
        self.assert_status(**{name: 'locked_in' for name in flips})
        assert_raises_rpc_error(-4, 'PQ asset rules are not active', node.getnewpqassetaddress)
        mempool = node.getrawmempool()
        self.expect(protected_id not in mempool, 'protected asset output stayed in the mempool across the rollback')
        if 'pq_hybrid' in flips:
            self.expect(native_v2_id not in mempool, 'native v2 output stayed in the mempool across the rollback')
        else:
            self.expect(native_v2_id in mempool, 'native v2 output left the mempool though bit 12 is still active')
        if native_v4_id:
            refused = node.testmempoolaccept([native_v4.serialize_with_witness().hex()], True)[0]
            self.log.info('  a fresh native P2AH payment at this tip: %s', refused)
            self.expect(native_v4_id not in mempool,
                        'native P2AH payment stayed in the mempool across the rollback, though its own '
                        'policy now says premature-assetauth (HasAssetAuthOutput is not in removeForReorg)')

        self.log.info('A classical move is valid again here, and refused once forward again')
        classical = self.move_asset(self.classical_asset('ORDPILE'))
        classical_id = node.sendrawtransaction(classical.serialize_with_witness().hex())
        node.reconsiderblock(previous)
        assert_equal(node.getbestblockhash(), tip_before)
        self.assert_status(**{name: 'active' for name in flips})
        assert classical_id not in node.getrawmempool()
        assert '|' in node.getnewpqassetaddress()
        node.clearmempool()

    def reorg_pulls_coin_before_activation(self, height):
        """A protected move mined after activation, pulled before it by a reorg.

        The same transaction is valid on both sides of the height, and the coin's
        rules follow the height it lands at. The holder never gets a say.
        """
        node = self.main_node
        move = self.move_asset(self.key.asset('ORDPILE', COIN))
        self.accept_block([move])
        coin = tx_coin(move, 0)
        rvn = self.classical_coin(COIN)
        steal = make_tx([coin, rvn], [(self.script.asset('ORDPILE', COIN), 0), (self.classical_spk, rvn['value'] - FEE)])
        self.sign(steal, [1])
        self.reject_mempool(steal, NO_ANCHOR)
        self.reject_block([steal], NO_ANCHOR, description='no anchor on the original chain')

        self.log.info('A miner reorgs to height %d and includes the same move in the last old block', height - 2)
        node.invalidateblock(node.getblockhash(height - 1))
        assert_equal(node.getblockcount(), height - 2)
        node.clearmempool()
        self.accept_block([move])
        assert_equal(node.getblockcount(), height - 1)
        node.generate(1)
        assert_equal(node.getblockcount(), height)
        self.log.info('Now the coin predates the rule, so nothing from the holder is needed to take it')
        self.accept_mempool(steal)
        self.accept_block([steal])

    # Scenarios --------------------------------------------------------------

    def scenario_13_before_12(self):
        """13 reaches ACTIVE while 12 is still inactive: no asset rule may apply."""
        self.start_group(1, 1008)
        self.assert_status(pq_assets='started', pq_hybrid='defined', assetauth='defined')
        self.start_group(2, 1152)
        self.assert_status(pq_assets='locked_in', pq_hybrid='started', assetauth='defined')
        self.goto(1295)
        self.assert_status(pq_assets='active', pq_hybrid='locked_in', assetauth='defined')
        self.log.info('Bit 13 is active and bit 12 is not, so the asset rule is off')
        self.probe_all(False, False, False)
        self.start_group(3, 1440, stop=1438)
        self.sub('boundary at 12, the last of the asset rule', self.boundary, 1440, False)
        self.assert_status(pq_assets='active', pq_hybrid='active', assetauth='started')
        self.log.info('Bit 12 arrives at 1440 and the asset rule starts there')
        self.probe_all(True, True, False)
        self.sub('reorg across bit 12', self.reorg_across, 1440, ["pq_hybrid"], False)
        self.goto(1727)
        self.assert_status(assetauth='active')
        self.log.info('Bit 14 arrives at 1728')
        self.probe_all(True, True, True)

    def scenario_14_before_13(self):
        """14 is active before 13: P2AH coins exist but no root can."""
        self.start_group(1, 1008)
        self.start_group(2, 1152)
        self.goto(1295)
        self.assert_status(pq_hybrid='active', assetauth='locked_in', pq_assets='defined')
        self.log.info('Bit 12 alone at 1296')
        self.probe_all(True, False, False)
        self.start_group(3, 1440)
        self.assert_status(pq_hybrid='active', assetauth='active', pq_assets='started')
        self.log.info('Bits 12 and 14 at 1440, with no asset rule')
        self.probe_all(True, False, True)
        self.sub('boundary at 13, with 14 already active', self.boundary, 1728, True)
        self.assert_status(pq_assets='active')
        self.log.info('Bit 13 arrives at 1728, and P2AH works from there')
        self.probe_all(True, True, True)
        self.sub('reorg across bit 13', self.reorg_across, 1728, ['pq_assets'])

    def scenario_13_14_together(self):
        """13 and 14 reach ACTIVE at one height, with 12 earlier."""
        self.start_group(1, 1008)
        self.start_group(2, 1152)
        self.goto(1295)
        self.assert_status(pq_hybrid='active', pq_assets='locked_in', assetauth='locked_in')
        self.probe_all(True, False, False)
        activation = 1440
        self.sub('boundary at 13 and 14 together', self.boundary, activation, True)
        self.assert_status(pq_assets='active', assetauth='active')
        self.probe_all(True, True, True)
        self.sub('reorg across 13 and 14', self.reorg_across, activation, ['pq_assets', 'assetauth'])
        self.sub('reorg pulls a coin before activation', self.reorg_pulls_coin_before_activation, activation)

    def scenario_12_alone(self):
        """12 active for a long stretch with neither 13 nor 14 even started."""
        self.start_group(1, 1008)
        self.goto(1295)
        self.assert_status(pq_hybrid='active', pq_assets='defined', assetauth='defined')
        self.probe_all(True, False, False)
        self.sub('native PQ works through the wallet', self.wallet_native_pq)
        self.start_group(2, 1296 + 3 * PERIOD)
        self.assert_status(pq_hybrid='active', pq_assets='started', assetauth='started')
        self.log.info('Still only bit 12 after three periods')
        self.probe_all(True, False, False)
        self.sub('native PQ still works through the wallet', self.wallet_native_pq)
        self.goto(1296 + 5 * PERIOD - 1)
        self.assert_status(pq_assets='active', assetauth='active')
        self.probe_all(True, True, True)

    def wallet_native_pq(self):
        node = self.main_node
        destination = node.getnewpqaddress()
        node.sendtoaddress(destination, 2)
        multi = node.addpqmultisigaddress(1, [node.getnewpqaddress()])
        node.sendtoaddress(multi['address'], 2)
        node.generate(1)
        assert_equal(len(node.listunspent(1, 9999999, [destination])), 1)
        assert_equal(len(node.listunspent(1, 9999999, [multi['address']])), 1)


if __name__ == '__main__':
    RIP25ActivationOrderTest().main()
