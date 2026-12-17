#!/usr/bin/env python3
# Copyright (c) 2026 The Raven Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.

"""RIP-25 old and new builds on one regtest network.

The old build is commit 641c163f7: it has a 20-byte script-template P2AH and no
witness v3. Its path comes from RAVEND_OLD. Without it the test is skipped.

Stages:
  dormant    Bits 12, 13 and 14 can't start. Old and new must agree on ordinary
             traffic and on crafted blocks using the new script shapes.
  signaling  Bits 12 and 13 signal up to the last block before activation.
             Same requirement. A failure in these two stages is a release blocker.
  active 12+13, active 12+13+14
             Old and new rules are incompatible by design. Each probe block goes
             to both nodes while they are off the network, and the outcome has to
             match the split documented in SPLITS below.
  p2p split  Ordinary new-rule use of the new forms, over real P2P.

Every probe is logged, and the table is printed at the end.
"""

import configparser
from decimal import Decimal
import hashlib
from test_framework.ripemd160 import ripemd160 as _ripemd160
import os
import re

from test_framework import util as test_util
from test_framework.authproxy import JSONRPCException
from test_framework.blocktools import add_witness_commitment, create_block, create_coinbase
from test_framework.messages import COutPoint, CTransaction, CTxIn, CTxInWitness, CTxOut, from_hex
from test_framework.test_framework import RavenTestFramework, SkipTest
from test_framework.util import assert_equal, connect_nodes_bi, sync_blocks, sync_mempools, wait_until

FAR = '999999999999'
BASE_ARGS = ['-assetindex', '-fallbackfee=0.0001', '-persistmempool=0', '-debug=net']
ALL_DORMANT = ['-vbparams=pq_hybrid:%s:%s' % (FAR, FAR), '-vbparams=pq_assets:%s:%s' % (FAR, FAR),
               '-vbparams=assetauth:%s:%s' % (FAR, FAR)]
ACTIVE_12_13 = ['-vbparams=pq_hybrid:0:%s' % FAR, '-vbparams=pq_assets:0:%s' % FAR,
                '-vbparams=assetauth:%s:%s' % (FAR, FAR)]
ACTIVE_ALL = ['-vbparams=pq_hybrid:0:%s' % FAR, '-vbparams=pq_assets:0:%s' % FAR,
              '-vbparams=assetauth:0:%s' % FAR]
ACCEPT = 'accept'
OP_DROP = 0x75
OP_1 = 0x51
OP_RVN_ASSET = 0xc0
ALL_SIGNAL_VERSION = 0x30007000


def push(data):
    size = len(data)
    if size < 0x4c:
        return bytes([size]) + data
    if size <= 0xff:
        return bytes([0x4c, size]) + data
    return bytes([0x4d]) + size.to_bytes(2, 'little') + data


def hash160(data):
    return _ripemd160(hashlib.sha256(data).digest())


def base58check(payload):
    alphabet = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz'
    data = payload + hashlib.sha256(hashlib.sha256(payload).digest()).digest()[:4]
    num = int.from_bytes(data, 'big')
    text = ''
    while num:
        num, rem = divmod(num, 58)
        text = alphabet[rem] + text
    return '1' * (len(data) - len(data.lstrip(b'\0'))) + text


class Coin:
    """An outpoint a test can spend without a wallet."""
    def __init__(self, txid, vout, value, script_sig=b'', witness=None):
        self.txid, self.vout, self.value, self.script_sig, self.witness = txid, vout, value, script_sig, witness


class MixedVersionsTest(RavenTestFramework):
    def set_test_params(self):
        self.setup_clean_chain = True
        self.num_nodes = 4
        self.extra_args = [BASE_ARGS + ALL_DORMANT] * 4
        self.failures = []
        self.table = []
        self.counter = 0
        self.probed = set()

    def setup_nodes(self):
        self.old_binary = os.environ.get('RAVEND_OLD')
        if not self.old_binary or not os.path.exists(self.old_binary):
            raise SkipTest('set RAVEND_OLD to a ravend built at 641c163f7')
        self.add_nodes(self.num_nodes, self.extra_args,
                       binary=[None, self.old_binary, None, self.old_binary])
        self.start_nodes()

    # Node 0 and 2 are new, 1 and 3 old, joined as a line by setup_network, so a
    # transaction from a new node has to pass through an old one and the reverse.
    @property
    def new(self):
        return self.nodes[0]

    @property
    def old(self):
        return self.nodes[1]

    def check(self, condition, message):
        if condition:
            return
        self.log.error('FAILED: %s', message)
        self.failures.append(message)

    def name(self, prefix):
        self.counter += 1
        return '%s%d' % (prefix, self.counter)

    # Agreement over P2P

    def reconnect(self):
        for node in self.nodes:
            node.clearbanned()
            node.setnetworkactive(True)
        for index in range(3):
            connect_nodes_bi(self.nodes, index, index + 1)

    def offline(self):
        for node in self.nodes:
            node.setnetworkactive(False)
        wait_until(lambda: all(node.getconnectioncount() == 0 for node in self.nodes), timeout=30,
                   err_msg='nodes went offline')

    def agree(self, where):
        """Old and new see the same chain, UTXO set, assets and deployment states."""
        sync_blocks(self.nodes, timeout=120)
        tips = {node.getbestblockhash() for node in self.nodes}
        self.check(len(tips) == 1, '%s: tips differ: %s' % (where, tips))
        sets = {node.gettxoutsetinfo()['hash_serialized_2'] for node in (self.new, self.old)}
        self.check(len(sets) == 1, '%s: UTXO sets differ: %s' % (where, sets))
        forks = [node.getblockchaininfo()['bip9_softforks'] for node in (self.new, self.old)]
        self.check(forks[0] == forks[1], '%s: deployment states differ: %s' % (where, forks))
        assets = [node.listassets('*', True) for node in (self.new, self.old)]
        self.check(assets[0] == assets[1], '%s: asset databases differ' % where)
        templates = [node.getblocktemplate({'rules': ['segwit']})['version'] for node in (self.new, self.old)]
        self.check(templates[0] == templates[1], '%s: template versions differ: %s' % (where, templates))
        for node in self.nodes:
            self.check(node.listbanned() == [], '%s: a peer was banned: %s' % (where, node.listbanned()))
            # Blocks a probe offered are expected. Anything else marked invalid isn't.
            unexpected = [tip for tip in node.getchaintips() if tip['status'] == 'invalid'
                          and tip['hash'] not in self.probed]
            self.check(not unexpected, '%s: a node marked a block invalid: %s' % (where, unexpected))

    def relay_and_mine(self, miner, where):
        sync_mempools(self.nodes, timeout=120)
        miner.generate(1)
        self.agree(where)

    def walk_to(self, height):
        """Both builds mine in turns."""
        turn = 0
        while self.new.getblockcount() < height:
            miner = self.nodes[turn % 4]
            miner.generate(min(25, height - miner.getblockcount()))
            sync_blocks(self.nodes, timeout=120)
            turn += 1

    # Traffic that works on any build with the new rules dormant

    def classic_round(self, wallet, other, miner, where):
        name = self.name('AB' if wallet is self.new else 'CD')
        to_other = other.getnewaddress()
        holder = wallet.getnewaddress()
        self.log.info('%s: classic traffic %s from a %s wallet', where, name,
                      'new' if wallet is self.new else 'old')
        wallet.sendtoaddress(to_other, 7)
        other.sendtoaddress(wallet.getnewaddress(), 3)
        self.relay_and_mine(miner, where + ' RVN sends')

        multisig = wallet.addmultisigaddress(1, [wallet.getnewaddress(), wallet.getnewaddress()])
        funding = wallet.sendtoaddress(multisig, 4)
        self.relay_and_mine(miner, where + ' P2SH funding')
        vout = [out['n'] for out in wallet.getrawtransaction(funding, True)['vout']
                if multisig in out['scriptPubKey'].get('addresses', [])][0]
        raw = wallet.createrawtransaction([{'txid': funding, 'vout': vout}], {to_other: Decimal('3.9')})
        wallet.sendrawtransaction(wallet.signrawtransaction(raw)['hex'])
        self.relay_and_mine(miner, where + ' P2SH spend')

        wallet.issue(name, 1000, holder, '', 2, True, False)
        self.relay_and_mine(miner, where + ' issue')
        wallet.transfer(name, 10, other.getnewaddress())
        self.relay_and_mine(miner, where + ' transfer')
        wallet.reissue(name, 5, holder)
        self.relay_and_mine(miner, where + ' reissue')
        wallet.issue(name + '/SUB', 100, wallet.getnewaddress())
        wallet.issueunique(name, ['TAG%d' % self.counter])
        self.relay_and_mine(miner, where + ' sub asset and unique')

        qualifier = '#' + name
        wallet.issuequalifierasset(qualifier, 5)
        self.relay_and_mine(miner, where + ' qualifier')
        tagged = wallet.getnewaddress()
        wallet.addtagtoaddress(qualifier, tagged)
        self.relay_and_mine(miner, where + ' tag')
        restricted = '$' + name
        wallet.issuerestrictedasset(restricted, 100, qualifier, tagged)
        self.relay_and_mine(miner, where + ' restricted issue')
        target = other.getnewaddress()
        wallet.addtagtoaddress(qualifier, target)
        self.relay_and_mine(miner, where + ' second tag')
        wallet.transfer(restricted, 10, target)
        self.relay_and_mine(miner, where + ' restricted transfer')
        wallet.freezeaddress(restricted, target)
        self.relay_and_mine(miner, where + ' freeze')
        wallet.unfreezeaddress(restricted, target)
        self.relay_and_mine(miner, where + ' unfreeze')
        wallet.removetagfromaddress(qualifier, target)
        self.relay_and_mine(miner, where + ' remove tag')
        wallet.freezerestrictedasset(restricted)
        self.relay_and_mine(miner, where + ' global freeze')
        wallet.unfreezerestrictedasset(restricted)
        self.relay_and_mine(miner, where + ' global unfreeze')
        self.check(other.listassetbalancesbyaddress(target).get(restricted) == Decimal(10),
                   '%s: restricted balance missing on the other build' % where)

    # Block probes: off the network, same block to old and new

    def setup_hash_command(self):
        config = configparser.ConfigParser()
        config.read_file(open(os.path.join(os.path.dirname(os.path.realpath(__file__)), '..', 'config.ini')))
        test_util.x16r_hash_cmd = os.path.normpath(os.path.join(
            config['environment']['BUILDDIR'], 'src', 'test', 'test_raven_hash' + config['environment']['EXEEXT']))

    def build_block(self, txs, version=None):
        tip = self.new.getbestblockhash()
        header = self.new.getblockheader(tip)
        block = create_block(int(tip, 16), create_coinbase(header['height'] + 1), header['time'] + 1)
        block.nVersion = version if version is not None else header['version']
        block.vtx.extend(txs)
        add_witness_commitment(block)
        block.solve()
        return block

    @staticmethod
    def rejection_cause(node, result):
        path = os.path.join(node.datadir, 'regtest', 'debug.log')
        with open(path, encoding='utf-8', errors='replace') as log:
            tail = log.read()[-30000:]
        causes = re.findall(r'ERROR: (.*)', tail)
        script = re.findall(r'CheckQueue failed|script.?flag[^\n]*', tail)
        detail = causes[-1] if causes else (script[-1] if script else '')
        return '%s | %s' % (result, detail)

    def submit(self, node, block_hex, block_hash):
        result = node.submitblock(block_hex)
        if result is None and node.getbestblockhash() == block_hash:
            return ACCEPT
        return self.rejection_cause(node, result)

    def probe(self, label, txs, expect_new, expect_old, keep=False, version=None):
        """Offer one block to both builds. expect_* is ACCEPT or a piece of the rejection cause."""
        assert_equal(self.new.getbestblockhash(), self.old.getbestblockhash())
        block = self.build_block(txs, version)
        self.probed.add(block.hash)
        block_hex = block.serialize(with_witness=True).hex()
        got_new = self.submit(self.new, block_hex, block.hash)
        got_old = self.submit(self.old, block_hex, block.hash)
        self.log.info('PROBE %-58s new=%s old=%s', label, got_new, got_old)
        self.table.append((self.stage, label, got_new, got_old))

        def matches(got, expected):
            return got == ACCEPT if expected == ACCEPT else (got != ACCEPT and expected in got)

        self.check(matches(got_new, expect_new), '%s/%s: new build gave "%s", expected "%s"' % (
            self.stage, label, got_new, expect_new))
        self.check(matches(got_old, expect_old), '%s/%s: old build gave "%s", expected "%s"' % (
            self.stage, label, got_old, expect_old))
        if got_new == ACCEPT and got_old == ACCEPT and keep:
            return
        for node, got in ((self.new, got_new), (self.old, got_old)):
            if got == ACCEPT:
                node.invalidateblock(block.hash)
            node.clearmempool()
        # A rejected block stays marked invalid only on the node that saw it,
        # and it has a distinct hash from every later block.
        assert_equal(self.new.getbestblockhash(), self.old.getbestblockhash())

    def keep(self, label, txs, version=None):
        self.probe(label, txs, ACCEPT, ACCEPT, keep=True, version=version)

    def mine_wallet_tx(self, label):
        """Mine the new wallet's mempool on the new node and hand the block to the old node."""
        block_hash = self.new.generate(1)[0]
        result = self.old.submitblock(self.new.getblock(block_hash, 0))
        if result is not None or self.old.getbestblockhash() != block_hash:
            self.check(False, '%s: old build refused a setup block: %s' % (
                label, self.rejection_cause(self.old, result)))

    @staticmethod
    def spend(coins, outputs):
        tx = CTransaction()
        for coin in coins:
            tx.vin.append(CTxIn(COutPoint(int(coin.txid, 16), coin.vout), coin.script_sig, 0xffffffff))
        tx.vout = list(outputs)
        if any(coin.witness for coin in coins):
            tx.wit.vtxinwit = []
            for coin in coins:
                wit = CTxInWitness()
                wit.scriptWitness.stack = list(coin.witness or [])
                tx.wit.vtxinwit.append(wit)
        tx.rehash()
        return tx

    def make_pool(self, count, value=Decimal('20')):
        """count P2SH(OP_TRUE) coins, mined into both builds."""
        info = self.new.decodescript('51')
        script = bytes.fromhex(self.new.validateaddress(info['p2sh'])['scriptPubKey'])
        total = value * count + 1
        txid = self.new.sendtoaddress(info['p2sh'], total)
        self.mine_wallet_tx('pool funding')
        vout = [out['n'] for out in self.new.getrawtransaction(txid, True)['vout']
                if info['p2sh'] in out['scriptPubKey'].get('addresses', [])][0]
        amount = int(value * 100000000)
        tx = self.spend([Coin(txid, vout, 0, push(b'\x51'))], [CTxOut(amount, script) for _ in range(count)])
        self.keep('split into a coin pool', [tx])
        return [Coin(tx.hash, n, amount, push(b'\x51')) for n in range(count)]

    def take(self, count=1):
        taken, self.pool = self.pool[:count], self.pool[count:]
        return taken

    def fee_change(self, coin, script=None):
        """An output keeping most of a pool coin."""
        return CTxOut(coin.value - 100000, script if script is not None else bytes([OP_1]))

    @staticmethod
    def p2sh_output_of(node, address):
        return bytes.fromhex(node.validateaddress(address)['scriptPubKey'])

    def asset_payload(self, name, amount):
        """The rvnt payload of a transfer, taken from the node so old and new parse the same thing."""
        unspent = self.new.listunspent()[0]
        raw = self.new.createrawtransaction([{'txid': unspent['txid'], 'vout': unspent['vout']}],
                                            {self.new.getnewaddress(): {'transfer': {name: amount}}})
        script = from_hex(CTransaction(), raw).vout[0].scriptPubKey
        assert_equal(script[25], OP_RVN_ASSET)
        size = script[26]
        return script[27:27 + size]

    @staticmethod
    def form(prefix, program, payload, trailing_drop=False):
        """An asset output: 25-byte prefix, marker, payload, and a tail."""
        tail = bytes([OP_DROP]) if trailing_drop else program
        return prefix + bytes([OP_RVN_ASSET]) + push(payload) + tail

    @staticmethod
    def protected_prefix(version_op, program):
        return bytes([OP_1, version_op, 20]) + hash160(program) + bytes([OP_DROP, OP_DROP])

    def legacy_of(self, program):
        """The base58 address of the 20-byte holder inside a protected form."""
        version = bytes.fromhex(self.new.validateaddress(self.new.getnewaddress())['scriptPubKey'])
        assert version[:2] == bytes([0x76, 0xa9])
        return base58check(bytes([111]) + hash160(program))

    def signed_by_wallet(self, wallet, coin, outputs):
        """A wallet-signed spend of a coin it owns to arbitrary outputs."""
        tx = CTransaction()
        tx.vin.append(CTxIn(COutPoint(int(coin[0], 16), coin[1]), b'', 0xffffffff))
        tx.vout = list(outputs)
        signed = wallet.signrawtransaction(tx.serialize().hex())
        assert_equal(signed['complete'], True)
        return from_hex(CTransaction(), signed['hex'])

    def coin_of_asset(self, txid, name):
        for out in self.new.getrawtransaction(txid, True)['vout']:
            asset = out['scriptPubKey'].get('asset')
            if asset and asset['name'] == name:
                return txid, out['n']
        raise AssertionError('no %s output in %s' % (name, txid))

    # Stages

    def run_test(self):
        self.setup_hash_command()
        for node in self.nodes:
            self.log.info('node %d: %s', node.index, node.getnetworkinfo()['subversion'])

        self.stage = 'dormant'
        self.stage_dormant()
        self.stage = 'signaling'
        self.stage_signaling()
        self.stage = 'active 12+13'
        self.stage_active_12_13()
        self.stage = 'active 12+13+14'
        self.stage_active_all()
        self.stage = 'p2p split'
        self.stage_p2p_split()

        self.log.info('================ RESULT TABLE ================')
        for stage, label, got_new, got_old in self.table:
            self.log.info('%-16s %-58s new: %-60s old: %s', stage, label, got_new[:60], got_old[:90])
        if self.failures:
            raise AssertionError('%d failures:\n  %s' % (len(self.failures), '\n  '.join(self.failures)))

    def stage_dormant(self):
        self.log.info('=== dormant: bits 12, 13 and 14 cannot start ===')
        self.walk_to(440)
        forks = self.new.getblockchaininfo()['bip9_softforks']
        for bit in ('pq_hybrid', 'pq_assets', 'assetauth'):
            assert_equal(forks[bit]['status'], 'defined')
        assert_equal(forks['messaging_restricted']['status'], 'active')
        self.agree('dormant at 440')
        self.classic_round(self.new, self.old, self.nodes[1], 'dormant')
        self.classic_round(self.old, self.new, self.nodes[2], 'dormant')
        self.walk_to(1510)
        forks = self.old.getblockchaininfo()['bip9_softforks']
        for bit in ('transfer_script', 'coinbase', 'transfer_overflow', 'mineable_assets'):
            assert_equal(forks[bit]['status'], 'active')
        self.agree('dormant at 1510')
        self.classic_round(self.old, self.new, self.nodes[0], 'dormant, all old deployments on')
        self.classic_round(self.new, self.old, self.nodes[3], 'dormant, all old deployments on')

        self.log.info('Wallet setup for the crafted forms')
        new = self.new
        plain = self.name('PF')
        new.issue(plain, 1000, new.getnewaddress())
        self.relay_and_mine(self.nodes[0], 'crafted setup')
        qualifier = '#' + self.name('QF')
        restricted_root = self.name('RF')
        new.issuequalifierasset(qualifier, 5)
        new.issue(restricted_root, 100, new.getnewaddress())
        self.relay_and_mine(self.nodes[1], 'crafted setup')
        tagged = new.getnewaddress()
        new.addtagtoaddress(qualifier, tagged)
        self.relay_and_mine(self.nodes[2], 'crafted setup')
        restricted = '$' + restricted_root
        new.issuerestrictedasset(restricted, 1000, qualifier, tagged)
        self.relay_and_mine(self.nodes[3], 'crafted setup')

        self.offline()
        self.pool = self.make_pool(40)

        self.log.info('Probe: blocks signaling every new bit')
        self.keep('version signals bits 12, 13 and 14', [], version=ALL_SIGNAL_VERSION)

        self.log.info('Probe: the new output shapes are unencumbered while dormant')
        shapes = {}
        for label, version_op in (('v2', 0x52), ('v3', 0x53), ('v4', 0x54)):
            program = hashlib.sha256(label.encode()).digest()
            coin = self.take()[0]
            script = bytes([version_op, 32]) + program
            tx = self.spend([coin], [self.fee_change(coin, script)])
            self.keep('create witness %s output' % label, [tx])
            shapes[label] = Coin(tx.hash, 0, tx.vout[0].nValue)
        coin = self.take()[0]
        preimage = b'old p2ah preimage'
        old_p2ah = bytes([0x76, 0xa9, 20]) + hash160(preimage) + bytes([0x87, 0x77])
        tx = self.spend([coin], [self.fee_change(coin, old_p2ah)])
        self.keep('create 25-byte hashlock output (old P2AH shape)', [tx])
        shapes['old'] = Coin(tx.hash, 0, tx.vout[0].nValue, push(preimage))
        for label in ('v2', 'v3', 'v4'):
            coin = shapes[label]
            coin.witness = [b'\x01' * 40, b'\x02' * 3000]
            self.keep('spend witness %s, junk witness' % label, [self.spend([coin], [self.fee_change(coin)])])
        self.keep('spend hashlock shape with its preimage, no owner movement',
                  [self.spend([shapes['old']], [self.fee_change(shapes['old'])])])

        self.log.info('Probe: protected asset shapes while dormant')
        for prefix_label, prefix_of in (('5151', lambda p: self.protected_prefix(0x51, p)),
                                        ('5153', lambda p: self.protected_prefix(0x53, p)),
                                        ('5154', lambda p: self.protected_prefix(0x54, p)),
                                        ('old P2AH prefix', lambda p: bytes([0x76, 0xa9, 20]) + hash160(p) + bytes([0x87, 0x77]))):
            txid = new.transfer(plain, 100, new.getnewaddress())[0]
            self.mine_wallet_tx('asset coin')
            program = hashlib.sha256(prefix_label.encode()).digest()
            payload = self.asset_payload(plain, 100)
            is_old = prefix_label.startswith('old')
            script = self.form(prefix_of(program), program, payload, trailing_drop=is_old)
            tx = self.signed_by_wallet(new, self.coin_of_asset(txid, plain), [CTxOut(0, script)])
            self.keep('transfer plain asset to %s form' % prefix_label, [tx])
            # The dormant script is anyone-can-spend, or a hashlock for the old prefix.
            back = bytes.fromhex(new.validateaddress(new.getnewaddress())['scriptPubKey'])
            out = self.form(back[:25], b'', payload, trailing_drop=True)
            coin = Coin(tx.hash, 0, 0, push(program) if is_old else b'')
            self.keep('spend plain asset out of %s form' % prefix_label, [self.spend([coin], [CTxOut(0, out)])])

        self.dormant_restriction_probes(restricted, restricted_root, qualifier, tagged)
        self.reconnect()
        self.agree('dormant after crafted blocks')

    def dormant_restriction_probes(self, restricted, root, qualifier, tagged):
        """Restrictions on a coin in the OP_1 OP_4 shape.

        Before bit 14 the holder of that shape is its 20-byte id, as for any other
        asset. A rule that looks up the 32-byte tail instead changes which blocks are
        valid before activation.
        """
        new = self.new
        self.log.info('Probe: verifier check on a transfer to the 5154 shape, holder id tagged')
        program = hashlib.sha256(b'tagged 5154 holder').digest()
        holder = self.legacy_of(program)
        new.addtagtoaddress(qualifier, holder)
        self.mine_wallet_tx('tag the 20-byte holder')
        payload = self.asset_payload(restricted, 100)
        funded = new.transfer(restricted, 100, tagged)[0]
        self.mine_wallet_tx('restricted coin')
        for version_op, label in ((0x51, '5151'), (0x54, '5154')):
            prog = hashlib.sha256(b'tagged 5154 holder' + label.encode()).digest() if label != '5154' else program
            if label != '5154':
                new.addtagtoaddress(qualifier, self.legacy_of(prog))
                self.mine_wallet_tx('tag the control holder')
            script = self.form(self.protected_prefix(version_op, prog), prog, payload)
            tx = self.signed_by_wallet(new, self.coin_of_asset(funded, restricted), [CTxOut(0, script)])
            # Control: the 5151 shape passes on both builds, so a refusal of the 5154
            # shape comes from its holder lookup and from nothing else.
            self.probe('restricted transfer to tagged holder, %s shape' % label, [tx], ACCEPT, ACCEPT)

        self.log.info('Probe: blacklist verifier on a transfer to the 5154 shape, holder id tagged')
        black_root = self.name('BL')
        black = '$' + black_root
        clean = new.getnewaddress()
        new.issue(black_root, 100, new.getnewaddress())
        self.mine_wallet_tx('blacklist root')
        new.issuerestrictedasset(black, 1000, '!' + qualifier[1:], clean)
        self.mine_wallet_tx('blacklist asset')
        for version_op, label in ((0x51, '5151'), (0x54, '5154')):
            prog = hashlib.sha256(b'blacklisted holder' + label.encode()).digest()
            new.addtagtoaddress(qualifier, self.legacy_of(prog))
            self.mine_wallet_tx('tag the blacklisted holder')
            funded = new.transfer(black, 10, clean)[0]
            self.mine_wallet_tx('blacklist coin')
            payload = self.asset_payload(black, 10)
            script = self.form(self.protected_prefix(version_op, prog), prog, payload)
            tx = self.signed_by_wallet(new, self.coin_of_asset(funded, black), [CTxOut(0, script)])
            # The holder id carries the blacklisted tag, so both builds must refuse it
            # The old build reports this failure as just 'rejected' (FINDING-205)
            self.probe('blacklisted holder receives, %s shape' % label, [tx],
                       'verifier', 'rejected')

        self.log.info('Probe: freeze on the holder of a coin in the 5154 shape')
        free_root = self.name('FZ')
        free = '$' + free_root
        new.issue(free_root, 100, new.getnewaddress())
        self.mine_wallet_tx('freeze root')
        free_home = new.getnewaddress()
        new.issuerestrictedasset(free, 1000, 'true', free_home)
        self.mine_wallet_tx('freeze asset')
        for version_op, label in ((0x51, '5151'), (0x54, '5154')):
            prog = hashlib.sha256(b'frozen holder' + label.encode()).digest()
            holder = self.legacy_of(prog)
            funded = new.transfer(free, 50, free_home)[0]
            self.mine_wallet_tx('restricted coin')
            payload = self.asset_payload(free, 50)
            script = self.form(self.protected_prefix(version_op, prog), prog, payload)
            tx = self.signed_by_wallet(new, self.coin_of_asset(funded, free), [CTxOut(0, script)])
            self.keep('deposit to freeze candidate, %s shape' % label, [tx])
            new.freezeaddress(free, holder)
            self.mine_wallet_tx('freeze the holder id')
            back = bytes.fromhex(new.validateaddress(free_home)['scriptPubKey'])
            out = self.form(back[:25], b'', payload, trailing_drop=True)
            spend = self.spend([Coin(tx.hash, 0, 0)], [CTxOut(0, out)])
            self.probe('spend of frozen holder, %s shape' % label, [spend], 'frozen', 'frozen')

    def restart_all(self, args):
        self.stop_nodes()
        self.start_nodes([BASE_ARGS + args] * 4)
        self.reconnect()

    def stage_signaling(self):
        self.log.info('=== signaling: bits 12 and 13 up to the block before activation ===')
        self.restart_all(ACTIVE_12_13)
        self.agree('after restart')
        forks = self.old.getblockchaininfo()['bip9_softforks']
        assert_equal(forks['pq_hybrid']['status'], 'started')
        assert_equal(forks['pq_assets']['status'], 'started')
        self.classic_round(self.new, self.old, self.nodes[1], 'signaling, started')
        self.classic_round(self.old, self.new, self.nodes[0], 'signaling, started')

        turn = 0
        while self.new.getblockchaininfo()['bip9_softforks']['pq_hybrid']['status'] != 'locked_in':
            self.nodes[turn % 4].generate(1)
            sync_blocks(self.nodes, timeout=120)
            turn += 1
        self.agree('locked in')
        forks = self.old.getblockchaininfo()['bip9_softforks']
        assert_equal(forks['pq_hybrid']['status'], 'locked_in')
        assert_equal(forks['pq_assets']['status'], 'locked_in')
        since = forks['pq_hybrid']['since']
        self.log.info('Locked in at %d on both builds, by blocks both builds mined', since)
        version = self.new.getblocktemplate({'rules': ['segwit']})['version']
        self.check(version & 0x3000 == 0x3000, 'template does not signal bits 12 and 13 while locked in: %x' % version)
        self.classic_round(self.new, self.old, self.nodes[3], 'signaling, locked in')
        self.classic_round(self.old, self.new, self.nodes[2], 'signaling, locked in')

        last_before = since + 142
        self.walk_to(last_before)
        assert_equal(self.new.getblockchaininfo()['bip9_softforks']['pq_hybrid']['status'], 'locked_in')
        self.agree('last block before activation')
        self.log.info('Agreement held through signaling up to height %d', last_before)

    def pq_round(self, wallet, other, miner, where):
        """Traffic both builds' wallets can make once the rules are active."""
        name = self.name('PQ')
        address = wallet.getnewpqaddress()
        self.log.info('%s: PQ traffic %s from a %s wallet', where, name, 'new' if wallet is self.new else 'old')
        wallet.sendtoaddress(address, 30)
        self.relay_and_mine(miner, where + ' pay PQ key')
        wallet.sendtoaddress(other.getnewpqaddress(), 10)
        other.sendtoaddress(wallet.getnewpqaddress(), 2)
        self.relay_and_mine(miner, where + ' PQ sends')
        holder = wallet.getnewpqassetaddress()
        wallet.issue(name, 1000, holder)
        self.relay_and_mine(miner, where + ' issue at PQ key')
        wallet.sendtoaddress(holder.split('|')[1], 3)
        self.relay_and_mine(miner, where + ' fund anchor')
        wallet.transfer(name, 10, other.getnewpqassetaddress())
        self.relay_and_mine(miner, where + ' transfer at PQ key')
        self.check(other.listmyassets(name).get(name) == Decimal(10),
                   '%s: the other build did not credit the transfer' % where)

    def stage_active_12_13(self):
        self.log.info('=== bits 12 and 13 active, 14 not ===')
        self.walk_to(self.new.getblockcount() + 1)
        self.agree('activation boundary')
        forks = self.new.getblockchaininfo()['bip9_softforks']
        assert_equal(forks['pq_hybrid']['status'], 'active')
        assert_equal(forks['pq_assets']['status'], 'active')
        assert_equal(forks['assetauth']['status'], 'defined')
        self.pq_round(self.new, self.old, self.nodes[1], 'active 12+13')
        self.pq_round(self.old, self.new, self.nodes[0], 'active 12+13')

        self.log.info('Relay: does an old node pass on a v3 output and a v3 spend?')
        script = self.new.addpqmultisigaddress(1, [self.new.getnewpqaddress()])
        funding = self.new.sendtoaddress(script['address'], 8)
        self.relay_policy_report('v3 output (RVN)', funding)
        self.new.generate(1)
        sync_blocks(self.nodes[:2], timeout=120)
        vout = [out['n'] for out in self.new.getrawtransaction(funding, True)['vout']
                if script['address'] in out['scriptPubKey'].get('addresses', [])][0]
        value = [out['value'] for out in self.new.getrawtransaction(funding, True)['vout'] if out['n'] == vout][0]
        raw = self.new.createrawtransaction([{'txid': funding, 'vout': vout}],
                                            {self.new.getnewpqaddress(): value - Decimal('0.5')})
        signed = self.new.signrawtransaction(raw)
        assert_equal(signed['complete'], True)
        good_spend = from_hex(CTransaction(), signed['hex'])
        try:
            self.old.sendrawtransaction(signed['hex'])
            self.log.info('  old build accepted the v3 spend into its mempool')
            self.old.clearmempool()
        except JSONRPCException as e:
            self.log.info('  old build refuses a valid v3 spend as policy: %s', e.error['message'])
            self.table.append((self.stage, 'old mempool on a valid v3 spend', '-', e.error['message']))
        sync_blocks(self.nodes, timeout=120)
        self.new.clearmempool()

        self.offline()
        self.pool = self.make_pool(12)

        self.log.info('Probe: witness v3 rules')
        witness_script = push(b'\xab' * 1312) + bytes([OP_DROP, OP_DROP, OP_1])
        v3_script = bytes([0x53, 32]) + hashlib.sha256(witness_script).digest()
        coins = self.take(3)
        tx = self.spend(coins, [self.fee_change(coin, v3_script) for coin in coins])
        self.keep('create v3 outputs', [tx])
        v3 = [Coin(tx.hash, n, tx.vout[n].nValue) for n in range(3)]
        v3[0].witness = [b'\xcd' * 2421, witness_script]
        self.keep('v3 spend, script and arguments valid', [self.spend([v3[0]], [self.fee_change(v3[0])])])
        # What new rejects and old accepts: a v3 output is still anyone-can-spend on the old build
        v3[1].witness = [b'\xcd' * 2421, witness_script + bytes([OP_1])]
        self.probe('v3 spend, wrong witness script', [self.spend([v3[1]], [self.fee_change(v3[1])])],
                   'block-validation-failed', ACCEPT)
        v3[2].witness = []
        self.probe('v3 spend, no witness (theft under old rules)', [self.spend([v3[2]], [self.fee_change(v3[2])])],
                   'block-validation-failed', ACCEPT)
        self.keep('v3 spend, wallet ML-DSA signature', [good_spend])

        self.log.info('Probe: a corrupted ML-DSA signature')
        funding = self.new.sendtoaddress(script['address'], 8)
        self.mine_wallet_tx('fund script')
        vout = [out['n'] for out in self.new.getrawtransaction(funding, True)['vout']
                if script['address'] in out['scriptPubKey'].get('addresses', [])][0]
        raw = self.new.createrawtransaction([{'txid': funding, 'vout': vout}],
                                            {self.new.getnewpqaddress(): Decimal('7')})
        bad = from_hex(CTransaction(), self.new.signrawtransaction(raw)['hex'])
        stack = bad.wit.vtxinwit[0].scriptWitness.stack
        position = [len(item) for item in stack].index(2421)
        sig = bytearray(stack[position])
        sig[10] ^= 1
        stack[position] = bytes(sig)
        self.probe('v3 spend, corrupted signature', [bad], 'block-validation-failed', ACCEPT)

        self.log.info('Probe: protected forms from the new wallet')
        name = self.name('SP')
        script2 = self.new.addpqmultisigaddress(1, [self.new.getnewpqaddress()])
        self.new.sendtoaddress(script2['address'], 15)
        self.mine_wallet_tx('fund script holder')
        txid = self.new.issue(name, 100, script2['asset_destination'])[0]
        issue_tx = from_hex(CTransaction(), self.new.getrawtransaction(txid))
        self.new.clearmempool()
        self.probe('issue an asset at a PQ script (5153)', [issue_tx], ACCEPT, 'bad-pq-asset-output')
        # Otherwise the wallet rebroadcasts it at the next restart
        self.new.abandontransaction(txid)

        self.log.info('Probe: the v3 weight discount')
        self.weight_probe()

        self.log.info('Probe: P2AH forms before bit 14')
        coin = self.take()[0]
        v4_script = bytes([0x54, 32]) + hashlib.sha256(b'v4 before bit 14').digest()
        tx = self.spend([coin], [self.fee_change(coin, v4_script)])
        self.keep('create v4 output before bit 14', [tx])
        v4 = Coin(tx.hash, 0, tx.vout[0].nValue, b'', [b'junk'])
        self.keep('spend v4 before bit 14, junk witness', [self.spend([v4], [self.fee_change(v4)])])
        self.reconnect()
        self.agree('after 12+13 probes')

    def weight_probe(self):
        """A block over 12 MWU unless v3 pushes get the discount. New discounts them, old doesn't."""
        count = 3150
        witness_script = push(b'\xee' * 1312) + bytes([OP_DROP, OP_DROP, OP_1])
        v3_script = bytes([0x53, 32]) + hashlib.sha256(witness_script).digest()
        funding_coin = self.take()[0]
        amount = funding_coin.value // (count + 1)
        funding = self.spend([funding_coin], [CTxOut(amount, v3_script) for _ in range(count)])
        self.keep('fund %d v3 coins' % count, [funding])
        coins = [Coin(funding.hash, n, amount, b'', [b'\xcd' * 2421, witness_script]) for n in range(count)]
        tx = self.spend(coins, [CTxOut(amount, bytes([OP_1]))])
        base = len(tx.serialize_without_witness())
        total = len(tx.serialize_with_witness())
        raw_weight = base * 3 + total
        discounted = raw_weight - count * ((2421 + 1312) * 4 // 8)
        self.log.info('  block carries %d bytes, %d WU raw, %d WU discounted', total, raw_weight, discounted)
        assert raw_weight > 12000000 > total
        self.probe('v3 block, over 12 MWU unless v3 is discounted', [tx], ACCEPT, 'bad-blk-weight')

    def relay_policy_report(self, label, txid):
        try:
            self.old.sendrawtransaction(self.new.getrawtransaction(txid))
            result = 'accepted'
        except JSONRPCException as e:
            result = e.error['message']
        self.log.info('  old mempool on %s: %s', label, result)
        self.table.append((self.stage, 'old mempool on ' + label, '-', result))

    def stage_active_all(self):
        self.log.info('=== bits 12, 13 and 14 active ===')
        self.restart_all(ACTIVE_ALL)
        turn = 0
        while self.new.getblockchaininfo()['bip9_softforks']['assetauth']['status'] != 'active':
            self.nodes[turn % 4].generate(1)
            sync_blocks(self.nodes, timeout=120)
            turn += 1
        self.agree('bit 14 active')
        # An old node won't relay a v3 spend, and the new wallet may choose a v3 coin it fully
        # owns for an ordinary send. Keep this traffic to what both builds relay. The refusal
        # itself is in the table as 'old mempool on a valid v3 spend'.
        locked = [{'txid': coin['txid'], 'vout': coin['vout']} for coin in self.new.listunspent()
                  if self.new.validateaddress(coin['address']).get('scriptPubKey', '').startswith('5320')]
        self.log.info('Locking %d v3 coins in the new wallet', len(locked))
        if locked:
            self.new.lockunspent(False, locked)
        assert_equal(self.old.getblockchaininfo()['bip9_softforks']['assetauth']['status'], 'active')
        self.pq_round(self.old, self.new, self.nodes[1], 'active all')
        self.pq_round(self.new, self.old, self.nodes[0], 'active all')

        self.log.info('Setup: a root owner token at a PQ key, known to each build')
        new_root = self.name('NR')
        new_holder = self.new.getnewpqassetaddress()
        self.new.issue(new_root, 10, new_holder)
        old_root = self.name('OR')
        old_holder = self.old.getnewpqassetaddress()
        self.old.issue(old_root, 10, old_holder)
        self.relay_and_mine(self.nodes[1], 'roots')

        self.log.info('Old-build P2AH: created and spent by the old wallet')
        old_auth = self.old.addassetauthaddress(1, [old_root + '!'])
        self.log.info('  old P2AH address %s', old_auth['address'])
        self.old.sendtoaddress(old_holder.split('|')[1], 4)
        self.old.sendtoaddress(old_auth['address'], 9)
        self.relay_and_mine(self.nodes[1], 'old P2AH funding')

        self.offline()
        self.pool = self.make_pool(8)

        spend = self.old.spendassetauth(old_auth['address'], {self.old.getnewpqaddress(): 1})
        old_spend = from_hex(CTransaction(), self.old.getrawtransaction(spend['txid']))
        self.old.clearmempool()
        self.probe('old P2AH, spent by the old wallet with owner movement', [old_spend], ACCEPT, ACCEPT)
        self.old.abandontransaction(spend['txid'])

        self.log.info('Old-shape P2AH hashlock with no owner movement')
        preimage = bytes.fromhex(self.old.createassetauthaddress(1, [old_root + '!'])['preimage'])
        # The old wallet also lists outputs of abandoned transactions (FINDING-205)
        unspent = [u for u in self.old.listassetauthutxos(old_auth['address'])
                   if self.old.gettxout(u['txid'], u['vout'], False) is not None][0]
        steal = self.spend([Coin(unspent['txid'], unspent['vout'], 0, push(preimage))],
                           [CTxOut(100000, bytes([OP_1]))])
        self.probe('old P2AH, preimage only, no owner movement', [steal], ACCEPT, 'assetauth')

        self.log.info('New-build P2AH')
        new_auth = self.new.addassetauthaddress(1, [new_root + '!'])
        new_preimage = bytes.fromhex(new_auth.get('preimage') or
                                     self.new.createassetauthaddress(1, [new_root + '!'])['preimage'])
        v4_script = self.p2sh_output_of(self.new, new_auth['address'])
        coin = self.take()[0]
        tx = self.spend([coin], [self.fee_change(coin, v4_script)])
        self.keep('fund a new-build P2AH (witness v4)', [tx])
        v4 = Coin(tx.hash, 0, tx.vout[0].nValue, b'', [new_preimage])
        self.probe('v4 spend, right preimage, no owner movement', [self.spend([v4], [self.fee_change(v4)])],
                   'assetauth', ACCEPT)
        v4.witness = [b'wrong preimage']
        self.probe('v4 spend, wrong preimage', [self.spend([v4], [self.fee_change(v4)])],
                   'bad-preimage', ACCEPT)

        self.log.info('Asset held by a P2AH (5154), from the new wallet')
        self.new.sendtoaddress(new_holder.split('|')[1], 4)
        self.mine_wallet_tx('fund anchor')
        txid = self.new.transfer(new_root + '!', 1, new_auth['address'])[0]
        tx = from_hex(CTransaction(), self.new.getrawtransaction(txid))
        self.new.clearmempool()
        self.probe('move an owner token to a P2AH (5154)', [tx], ACCEPT, 'bad-pq-asset-output')
        self.new.abandontransaction(txid)
        self.reconnect()
        self.agree('after 12+13+14 probes')

    def stage_p2p_split(self):
        self.log.info('=== the split over P2P: a new wallet uses a PQ script ===')
        for a, b in ((0, 2), (1, 3)):
            connect_nodes_bi(self.nodes, a, b)
        self.agree('before the split')
        fork_height = self.new.getblockcount()
        script = self.new.addpqmultisigaddress(1, [self.new.getnewpqaddress()])
        self.new.sendtoaddress(script['address'], 15)
        self.new.generate(1)
        sync_blocks(self.nodes, timeout=120)
        name = self.name('SPLIT')
        self.new.issue(name, 100, script['asset_destination'])
        new_tip = self.new.generate(1)[0]
        sync_blocks([self.new, self.nodes[2]], timeout=120)
        old_nodes = [self.nodes[1], self.nodes[3]]
        wait_until(lambda: any(tip['status'] == 'invalid' or tip['hash'] == new_tip
                               for tip in self.old.getchaintips()), timeout=60,
                   err_msg='old node looked at the new block')
        for node in old_nodes:
            self.check(node.getbestblockhash() != new_tip, 'an old node followed the new-rule block')
        statuses = {tip['hash']: tip['status'] for tip in self.old.getchaintips()}
        self.log.info('Old node on the new-rule tip: %s', statuses.get(new_tip))
        self.check(statuses.get(new_tip) in ('invalid', None), 'old node status %s' % statuses.get(new_tip))
        # Blocks taken by compact relay carry no punishment for the sender (BIP152), so
        # the two sides can stay connected while on different chains.
        banned = self.old.listbanned()
        peers = self.old.getconnectioncount()
        self.log.info('Old node after the new-rule block: banned %s, %d peers still connected', banned, peers)
        self.log.info('Old mines on its own side of the fork')
        old_tip = self.old.generate(2)[-1]
        self.check(self.new.getbestblockhash() == new_tip, 'new node left its chain for an old-rule chain')
        self.log.info('Split: fork at about height %d, new tip %s, old tip %s',
                      fork_height + 1, new_tip[:16], old_tip[:16])
        self.table.append((self.stage, 'P2P: new wallet issues at a PQ script', 'tip advances',
                           'block refused, %s, old mines on alone' % ('peer banned' if banned else 'no ban')))


if __name__ == '__main__':
    MixedVersionsTest().main()
