#!/usr/bin/env python3
# Copyright (c) 2026 The Raven Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.

"""RIP-25 forms on the network, in the mempool and in mined blocks.

Relay and compact blocks with a mininode peer, orphans, competing forks, mempool
replacement, eviction, ancestor limits, mempool.dat, ban behaviour, block templates,
the 8 and 12 MWU limits with the discount, and restrictions in the mempool affecting
other mempool transactions.

The 16 MWU phase needs 525,600 blocks past bit 12 and regtest can't shorten that, so
only its unit test covers it (rip25_versionbits_tests).

Every section runs even after another fails. Failures are raised together at the end.
"""

import configparser
import copy
from decimal import Decimal
import hashlib
import os
import re
import traceback

from test_framework import messages as test_messages, mininode as test_mininode, util as test_util
from test_framework.authproxy import JSONRPCException
from test_framework.blocktools import add_witness_commitment, create_block, create_coinbase
from test_framework.mininode import (BlockTransactions, CBlock, CInv, COutPoint, CTransaction, CTxIn, CTxInWitness,
                                     CTxOut, HeaderAndShortIDs, MSG_WITNESS_FLAG, MsgCmpctBlock, MsgGetBlockTxn,
                                     MsgGetdata, MsgSendCmpct, MsgTx, MsgWitnessBlock, MsgWitnessBlocktxn, MsgWitnessTx,
                                     PrefilledTransaction, CBlockHeader, calculate_shortid,
                                     NODE_NETWORK, NODE_WITNESS, NetworkThread, NodeConn, NodeConnCB,
                                     BlockTransactionsRequest, from_hex, mininode_lock)
from test_framework.script import CScript
from test_framework.test_framework import RavenTestFramework
from test_framework.util import (assert_equal, assert_greater_than, assert_raises_rpc_error, connect_nodes_bi,
                                 disconnect_nodes, p2p_port, sync_blocks, sync_mempools, wait_until)

FAR = '999999999999'
ACTIVATION_ARGS = ['-assetindex', '-fallbackfee=0.0001', '-vbparams=pq_assets:0:' + FAR,
                   '-acceptnonstdtxn=0']
# Bit 12 on real signaling, used to reach the pre-activation 8 MWU limit
BIT12_NODE_ARGS = ['-fallbackfee=0.0001', '-vbparams=pq_hybrid:0:' + FAR]
OP_DROP = 0x75
OP_1 = 0x51
OP_0 = 0x00
OP_IF = 0x63
OP_ENDIF = 0x68
OP_CHECKSIG = 0xac
COIN = 100000000
# The framework's default version is below what the node asks of a peer once the
# later asset deployments are active.
PEER_VERSION = 70028
SIG_ITEM = b'\xcd' * 2421
KEY_ITEM = b'\xab' * 1312
# A v3 script without signatures, so a test can build many spends itself. It only looks
# like a single-key spend: since B16 the discount needs a known template, so it earns
# none. Tests of the discount use template_coins(), which node 0's wallet signs.
PQ_SHAPED_SCRIPT = bytes([0x4d]) + len(KEY_ITEM).to_bytes(2, 'little') + KEY_ITEM + bytes([OP_DROP, OP_DROP, OP_1])


def push(data):
    size = len(data)
    if size < 0x4c:
        return bytes([size]) + data
    if size <= 0xff:
        return bytes([0x4c, size]) + data
    return bytes([0x4d]) + size.to_bytes(2, 'little') + data


PIN = Decimal('0.00000001')  # the wallet's default pin


def with_pins(outputs):
    """createrawtransaction outputs plus a pin for each PQ asset destination ("holder|address")
    paid an asset: createrawtransaction adds none, and consensus needs one (bad-pq-pin-missing)."""
    result = dict(outputs)
    for destination, amount in outputs.items():
        if isinstance(amount, dict) and '|' in destination:
            result.setdefault(destination.split('|')[1], PIN)
    return result


def v3_output(script):
    return bytes([0x53, 32]) + hashlib.sha256(script).digest()


def block_weight(block):
    return len(block.serialize(with_witness=False)) * 3 + len(block.serialize(with_witness=True))


def compact_of(block, nonce=0):
    """BIP152 version 2 form of a block with only the coinbase prefilled. The framework's
    initialize_from_block doesn't run on this tree's CTransaction."""
    compact = HeaderAndShortIDs()
    compact.header = CBlockHeader(block)
    compact.nonce = nonce
    compact.use_witness = True
    compact.prefilled_txn = [PrefilledTransaction(0, block.vtx[0])]
    k0, k1 = compact.get_siphash_keys()
    compact.shortids = [calculate_shortid(k0, k1, tx.calc_x16r(with_witness=True)) for tx in block.vtx[1:]]
    return compact


class Coin:
    def __init__(self, txid, vout, value, script_sig=b'', witness=None):
        self.txid, self.vout, self.value, self.script_sig, self.witness = txid, vout, value, script_sig, witness


class Peer(NodeConnCB):
    """A mininode peer that keeps the witness form of everything it receives."""
    def __init__(self):
        super().__init__()
        self.txs = {}
        self.block_to_serve = None
        self.getblocktxn_seen = []

    def on_inv(self, conn, message):
        want = MsgGetdata()
        for inv in message.inv:
            if inv.type == 1:
                want.inv.append(CInv(1 | MSG_WITNESS_FLAG, inv.hash))
        if want.inv:
            conn.send_message(want)

    def on_tx(self, conn, message):
        tx = copy.deepcopy(message.tx)
        tx.rehash()
        self.txs[tx.hash] = tx

    def on_getblocktxn(self, conn, message):
        indexes = message.block_txn_request.to_absolute()
        self.getblocktxn_seen.append(indexes)
        if self.block_to_serve is not None:
            answer = MsgWitnessBlocktxn()
            answer.block_transactions = BlockTransactions(
                message.block_txn_request.blockhash, [self.block_to_serve.vtx[i] for i in indexes])
            conn.send_message(answer)


class NetworkTest(RavenTestFramework):
    def set_test_params(self):
        self.setup_clean_chain = True
        self.num_nodes = 4
        self.extra_args = [ACTIVATION_ARGS, ACTIVATION_ARGS, ACTIVATION_ARGS, BIT12_NODE_ARGS]
        self.failures = []
        self.counter = 0
        self.net_thread = None
        self.conns = []

    def setup_network(self):
        self.setup_nodes()
        connect_nodes_bi(self.nodes, 0, 1)
        connect_nodes_bi(self.nodes, 1, 2)
        # Node 3 stays on its own chain for the 8 MWU cases
        self.main_nodes = self.nodes[:3]

    # Basics

    def setup_hash_command(self):
        test_messages.MY_VERSION = PEER_VERSION
        test_mininode.MY_VERSION = PEER_VERSION
        config = configparser.ConfigParser()
        config.read_file(open(os.path.join(os.path.dirname(os.path.realpath(__file__)), '..', 'config.ini')))
        test_util.x16r_hash_cmd = os.path.normpath(os.path.join(
            config['environment']['BUILDDIR'], 'src', 'test', 'test_raven_hash' + config['environment']['EXEEXT']))

    def sync(self):
        sync_blocks(self.main_nodes, timeout=120)
        sync_mempools(self.main_nodes, timeout=120)

    def mine(self, count=1, node=None):
        (node or self.nodes[0]).generate(count)
        self.sync()

    def name(self, prefix):
        self.counter += 1
        return '%s%d' % (prefix, self.counter)

    def check(self, condition, message):
        if not condition:
            self.log.error('FAILED: %s', message)
            self.failures.append(message)
        return condition

    def section(self, function, *args):
        self.log.info('--- %s %s', function.__name__, args if args else '')
        try:
            function(*args)
        except Exception as e:  # pylint: disable=broad-except
            self.log.error('Section %s failed:\n%s', function.__name__, traceback.format_exc())
            self.failures.append('%s: %r' % (function.__name__, e))
            self.recover()

    def recover(self):
        """Leave the nodes usable for the next section after a failure."""
        self.drop_peers()
        for node in self.main_nodes:
            node.clearbanned()
            node.clearmempool()
        for a, b in ((0, 1), (1, 2)):
            try:
                connect_nodes_bi(self.nodes, a, b)
            except (JSONRPCException, AssertionError):
                pass
        self.nodes[0].generate(1)
        self.sync()

    def split_0_1(self):
        """Part node 0 from node 1, leaving any mininode peers alone."""
        disconnect_nodes(self.nodes[0], 1)
        disconnect_nodes(self.nodes[1], 0)
        wait_until(lambda: not [peer for peer in self.nodes[0].getpeerinfo() if 'testnode' in peer['subver']],
                   timeout=30, err_msg='node 0 and 1 did not part')

    def connect_peer(self, node, peer=None):
        peer = peer or Peer()
        conn = NodeConn('127.0.0.1', p2p_port(node.index), node, peer, services=NODE_NETWORK | NODE_WITNESS)
        # The framework reuses one MsgTx, whose witness outlives a witness-less transaction
        conn.messagemap = dict(conn.messagemap)
        conn.messagemap[b'tx'] = lambda: MsgTx(CTransaction())
        peer.add_connection(conn)
        self.conns.append(conn)
        if self.net_thread is None or not self.net_thread.is_alive():
            self.net_thread = NetworkThread()
            self.net_thread.start()
        peer.wait_for_verack()
        return peer

    def drop_peers(self):
        for conn in self.conns:
            conn.disconnect_node()
        self.conns = []

    # Transactions and blocks by hand

    @staticmethod
    def spend(coins, outputs):
        tx = CTransaction()
        for coin in coins:
            tx.vin.append(CTxIn(COutPoint(int(coin.txid, 16), coin.vout), coin.script_sig, 0xffffffff))
        tx.vout = list(outputs)
        if any(coin.witness for coin in coins):
            for coin in coins:
                wit = CTxInWitness()
                wit.scriptWitness.stack = list(coin.witness or [])
                tx.wit.vtxinwit.append(wit)
        tx.rehash()
        return tx

    def make_block(self, txs, node=None):
        node = node or self.nodes[0]
        tip = node.getbestblockhash()
        header = node.getblockheader(tip)
        block = create_block(int(tip, 16), create_coinbase(header['height'] + 1), header['time'] + 1)
        block.nVersion = header['version']
        block.vtx.extend(txs)
        add_witness_commitment(block)
        block.solve()
        return block

    def submit(self, txs, node=None):
        """Mine txs directly. Returns (block, None) or (block, reject reason with the logged cause)."""
        node = node or self.nodes[0]
        block = self.make_block(txs, node)
        return block, self.submit_block(block, node)

    def submit_block(self, block, node=None):
        node = node or self.nodes[0]
        result = node.submitblock(block.serialize(with_witness=True).hex())
        # 'duplicate' with the block as tip means it had already been accepted by P2P
        if node.getbestblockhash() == block.hash and result in (None, 'duplicate'):
            return None
        return '%s | %s' % (result, self.last_error(node))

    @staticmethod
    def last_error(node):
        with open(os.path.join(node.datadir, 'regtest', 'debug.log'), encoding='utf-8', errors='replace') as log:
            tail = log.read()[-20000:]
        causes = re.findall(r'ERROR: (.*)', tail)
        return causes[-1] if causes else ''

    def pool_coins(self, count, value=Decimal('5'), node=None, output=None):
        """count coins from a transaction with one output each, mined. output is the script,
        P2SH(OP_TRUE) by default, which pays and spends without a wallet."""
        node = node or self.nodes[0]
        p2sh = node.decodescript('51')['p2sh']
        p2sh_script = bytes.fromhex(node.validateaddress(p2sh)['scriptPubKey'])
        script = output if output is not None else p2sh_script
        amount = int(value * COIN)
        total = value * count + 1
        txid = node.sendtoaddress(p2sh, total)
        node.generate(1)
        vout = [out['n'] for out in node.getrawtransaction(txid, True)['vout']
                if p2sh in out['scriptPubKey'].get('addresses', [])][0]
        tx = self.spend([Coin(txid, vout, 0, push(b'\x51'))], [CTxOut(amount, script) for _ in range(count)])
        _, reason = self.submit([tx], node)
        assert_equal(reason, None)
        if node is not self.nodes[3]:
            self.sync()
        sig = push(b'\x51') if output is None else b''
        return [Coin(tx.hash, n, amount, sig) for n in range(count)]

    def template_script(self):
        """A 1-of-1 v3 script held by node 0's wallet: a known discount template (B16)."""
        if getattr(self, '_template_script', None) is None:
            node = self.nodes[0]
            info = node.addpqmultisigaddress(1, [node.getnewpqaddress()])
            self._template_script = bytes.fromhex(info['witness_script'])
        return self._template_script

    def template_coins(self, count, value):
        """count coins at the template script, locked so wallet sends leave them alone."""
        coins = self.pool_coins(count, value, output=v3_output(self.template_script()))
        self.nodes[0].lockunspent(False, [{'txid': coin.txid, 'vout': coin.vout} for coin in coins])
        return coins

    def template_spend(self, coins, outputs):
        """A spend of template coins, signed by node 0's wallet: one ML-DSA signature each."""
        spk = v3_output(self.template_script()).hex()
        tx = self.spend(coins, outputs)
        prevtxs = [{'txid': coin.txid, 'vout': coin.vout, 'scriptPubKey': spk,
                    'amount': Decimal(coin.value) / COIN} for coin in coins]
        signed = self.nodes[0].signrawtransaction(tx.serialize_with_witness().hex(), prevtxs)
        assert signed['complete'], signed.get('errors')
        result = from_hex(CTransaction(), signed['hex'])
        result.rehash()
        return result

    def outpoint_paying(self, txid, address):
        for out in self.nodes[0].getrawtransaction(txid, True)['vout']:
            if address in out['scriptPubKey'].get('addresses', []):
                return {'txid': txid, 'vout': out['n']}, out['value']
        raise AssertionError('no output to %s in %s' % (address, txid))

    def output_for(self, node, address, amount):
        funding = self.nodes[0].listunspent()[0]
        raw = node.createrawtransaction([{'txid': funding['txid'], 'vout': funding['vout']}], {address: amount})
        return from_hex(CTransaction(), raw).vout[0]

    def asset_coins(self, name, script_prefix=None, node=None, depth=4):
        node = node or self.nodes[0]
        best = node.getblockcount()
        coins = []
        for height in range(best, max(0, best - depth), -1):
            for tx in node.getblock(node.getblockhash(height), 2)['tx']:
                for out in tx['vout']:
                    asset = out['scriptPubKey'].get('asset')
                    if asset and asset['name'] == name and (
                            script_prefix is None or out['scriptPubKey']['hex'].startswith(script_prefix)):
                        coins.append((tx['txid'], out['n']))
        return coins

    # Ordering the wallet away from anchors: give it loose small coins, so a fee
    # picks one of those and anchors, which are larger, stay put.

    def loosen(self, node):
        node.sendmany('', {node.getnewaddress(): Decimal('3') for _ in range(40)})
        self.mine(node=node)

    def fund(self, *addresses, amount=20, node=None):
        node = node or self.nodes[0]
        node.sendmany('', {address: amount for address in addresses})
        self.mine(node=node)

    # Setup shared by sections

    def forms(self, node=None):
        """Mined holdings of every form, ready to move. Returns a dict the moves use."""
        node = node or self.nodes[0]
        forms = {}
        forms['pq_address'] = node.getnewpqaddress()
        forms['v3'] = node.addpqmultisigaddress(1, [node.getnewpqaddress()])
        keys = [node.getnewpqaddress() for _ in range(15)]
        forms['v3big'] = node.addpqmultisigaddress(15, keys)
        forms['root'] = self.name('ROOT')
        forms['key_holder'] = node.getnewpqassetaddress()
        forms['script_asset'] = self.name('ATSCRIPT')
        forms['script_holder'] = node.addpqmultisigaddress(1, [node.getnewpqaddress()])
        node.issue(forms['root'], 1000, forms['key_holder'])
        node.issue(forms['script_asset'], 1000, forms['script_holder']['asset_destination'])
        self.mine(node=node)
        # Anchor the root first: only an owner at an anchored PQ key can sign a P2AH
        self.refund_forms(forms, node, first=True)
        forms['vault'] = node.addassetauthaddress(1, [forms['root'] + '!'])['address']
        node.transfer(forms['root'], 100, forms['vault'])
        self.mine(node=node)
        self.refund_forms(forms, node)
        return forms

    def refund_forms(self, forms, node, first=False):
        outputs = {forms['pq_address']: 30, forms['v3']['address']: 30, forms['v3big']['address']: 30,
                   forms['key_holder'].split('|')[1]: 30, forms['script_holder']['address']: 30}
        if not first:
            outputs[forms['vault']] = 30
        node.sendmany('', outputs)
        # Two moves of the root token can be in flight at once, each needing an anchor
        node.sendtoaddress(forms['key_holder'].split('|')[1], 30)
        self.mine(node=node)

    def move_all_forms(self, forms, peer_node):
        """One transaction per form, all left in the mempool. Returns {label: txid}."""
        node = self.nodes[0]
        moved = {}
        moved['v2 send'] = node.sendtoaddress(peer_node.getnewpqaddress(), 1)
        for label, script in (('v3 spend', forms['v3']), ('v3 15-of-15', forms['v3big'])):
            coin = [u for u in node.listunspent(1, 9999999, [script['address']])][0]
            raw = node.createrawtransaction([{'txid': coin['txid'], 'vout': coin['vout']}],
                                            {peer_node.getnewpqaddress(): coin['amount'] - Decimal('1')})
            signed = node.signrawtransaction(raw)
            assert_equal(signed['complete'], True)
            moved[label] = node.sendrawtransaction(signed['hex'])
        moved['v4 and held by P2AH'] = node.spendassetauth(
            forms['vault'], {peer_node.getnewpqassetaddress(): {'transfer': {forms['root']: 5}}})['txid']
        moved['held at key'] = node.transfer(forms['root'], 5, peer_node.getnewpqassetaddress())[0]
        moved['held at script'] = node.transfer(forms['script_asset'], 5, peer_node.getnewpqassetaddress())[0]
        return moved

    # Sections

    def run_test(self):
        self.setup_hash_command()
        self.mine(870)
        self.nodes[2].generate(0)
        info = self.nodes[0].getblockchaininfo()['bip9_softforks']
        assert_equal(info['pq_assets']['status'], 'active')
        assert_equal(info['assetauth']['status'], 'active')
        # Spendable coins for wallets that don't mine
        self.nodes[0].sendmany('', {self.nodes[1].getnewaddress(): 8000, self.nodes[2].getnewaddress(): 8000})
        self.mine(2)
        self.loosen(self.nodes[0])
        self.loosen(self.nodes[1])
        self.loosen(self.nodes[2])

        self.section(self.test_relay_and_compact)
        self.section(self.test_compact_from_peer)
        self.section(self.test_orphan_chain)
        self.section(self.test_orphan_bad_child_punishes_sender)
        self.section(self.test_competing_forks)
        self.section(self.test_resurrected_spends)
        self.section(self.test_replacement)
        self.section(self.test_ancestor_limit)
        self.section(self.test_mempool_persist)
        self.section(self.test_eviction)
        self.section(self.test_ban_on_invalid_blocks)
        self.section(self.test_policy_failures_do_not_ban)
        self.section(self.test_templates_with_all_forms)
        self.section(self.test_template_weight_limit)
        self.section(self.test_12mwu_boundary)
        self.section(self.test_discount_needs_real_v3_prevouts)
        self.section(self.test_8mwu_boundary_and_activation)
        for label, case in (('address freeze', self.case_address_freeze),
                            ('global freeze', self.case_global_freeze),
                            ('tag removal', self.case_tag_removal),
                            ('verifier change', self.case_verifier_change),
                            ('tag addition', self.case_tag_addition)):
            self.section(case, label)
        # A stale spend trips the regtest mempool consistency check and aborts the node. These
        # run with the check off, to see what a node does without it, as on mainnet.
        self.restart_main_nodes(['-checkmempool=0'])
        self.section(self.test_frozen_in_a_block_clears_mempool, 'PQ key')
        self.section(self.test_frozen_in_a_block_clears_mempool, 'P2AH')
        self.section(self.test_tag_removed_in_a_block_clears_mempool, 'PQ key')
        self.section(self.test_tag_removed_in_a_block_clears_mempool, 'P2AH')
        self.section(self.test_verifier_change_in_a_block_clears_mempool)
        self.section(self.test_global_freeze_in_a_block_clears_mempool)
        self.restart_main_nodes([])
        self.section(self.test_stale_spend_does_not_abort, 'freeze of a P2AH holder')
        self.restart_main_nodes([])
        self.section(self.test_stale_spend_does_not_abort, 'tag removal')

        self.drop_peers()
        if self.failures:
            raise AssertionError('%d failures:\n  %s' % (len(self.failures), '\n  '.join(self.failures)))

    def test_relay_and_compact(self):
        self.log.info('Relay of every form through two hops, witness intact, to a mininode peer')
        node0, node1, node2 = self.main_nodes
        peer = self.connect_peer(node2)
        cmpct = self.connect_peer(node0)
        send = MsgSendCmpct()
        send.announce, send.version = True, 2
        cmpct.send_and_ping(send)
        forms = self.forms()
        moved = self.move_all_forms(forms, node1)
        self.sync()
        self.log.info('Forms in flight: %s', {k: v[:12] for k, v in moved.items()})
        for label, txid in moved.items():
            local = node0.getrawtransaction(txid)
            assert_equal(node2.getrawtransaction(txid), local)
        wait_until(lambda: all(txid in peer.txs for txid in moved.values()), timeout=120, lock=mininode_lock,
                   err_msg='peer did not get every form')
        for label, txid in moved.items():
            self.check(peer.txs[txid].serialize_with_witness().hex() == node0.getrawtransaction(txid),
                       'relay to the mininode peer changed the witness of %s' % label)
        big = from_hex(CTransaction(), node0.getrawtransaction(moved['v3 15-of-15']))
        assert_greater_than(len(big.serialize_with_witness()), 50000)

        self.log.info('Block with all forms: compact relay between nodes uses the mempool')
        before = (self.log_size(node1), self.log_size(node2))
        block_hash = node0.generate(1)[0]
        self.sync()
        for node, offset in ((node1, before[0]), (node2, before[1])):
            text = self.log_since(node, offset)
            found = re.search(r'Successfully reconstructed block %s with (\d+) txn prefilled, (\d+) txn from mempool '
                              r'\(incl at least \d+ from extra pool\) and (\d+) txn requested' % block_hash, text)
            if self.check(found is not None, 'node %d did not take block %s by compact relay' % (node.index, block_hash)):
                self.log.info('Node %d: %s', node.index, found.group(0)[-80:])
                self.check(found.group(3) == '0', 'node %d had to request transactions it had: %s' % (
                    node.index, found.group(0)))

        self.log.info('A mininode peer fetches the same block through cmpctblock and getblocktxn')
        cmpct.send_message(MsgGetdata([CInv(4, int(block_hash, 16))]))
        wait_until(lambda: 'cmpctblock' in cmpct.last_message, timeout=60, lock=mininode_lock,
                   err_msg='no cmpctblock reply')
        with mininode_lock:
            compact = HeaderAndShortIDs(cmpct.last_message['cmpctblock'].header_and_shortids)
        compact.header.calc_x16r()
        assert_equal(compact.header.hash, block_hash)
        block = from_hex(CBlock(), node0.getblock(block_hash, 0))
        for tx in block.vtx:
            tx.rehash()
        assert_equal(compact.shortids, compact_of(block, compact.nonce).shortids)
        indexes = [i for i in range(1, len(block.vtx))]
        request = MsgGetBlockTxn()
        request.block_txn_request = BlockTransactionsRequest(int(block_hash, 16))
        request.block_txn_request.from_absolute(indexes)
        with mininode_lock:
            cmpct.last_message.pop('blocktxn', None)
        cmpct.send_message(request)
        wait_until(lambda: 'blocktxn' in cmpct.last_message, timeout=60, lock=mininode_lock,
                   err_msg='no blocktxn reply')
        with mininode_lock:
            got = cmpct.last_message['blocktxn'].block_transactions.transactions
            for index, tx in zip(indexes, got):
                self.check(tx.serialize_with_witness() == block.vtx[index].serialize_with_witness(),
                           'blocktxn changed transaction %d of %d' % (index, len(indexes)))
            self.check(len(got) == len(indexes), 'blocktxn returned %d of %d' % (len(got), len(indexes)))
        self.drop_peers()

    @staticmethod
    def log_size(node):
        return os.path.getsize(os.path.join(node.datadir, 'regtest', 'debug.log'))

    @staticmethod
    def log_since(node, offset):
        with open(os.path.join(node.datadir, 'regtest', 'debug.log'), encoding='utf-8', errors='replace') as log:
            log.seek(offset)
            return log.read()

    def test_compact_from_peer(self):
        self.log.info('A peer announces a compact block: a node fetches only what it lacks')
        node0, node1, _ = self.main_nodes
        forms = self.forms()
        coin_known = [u for u in node0.listunspent(1, 9999999, [forms['v3']['address']])][0]
        coin_unknown = [u for u in node0.listunspent(1, 9999999, [forms['v3big']['address']])][0]
        dest = node1.getnewpqaddress()

        def signed(coin):
            raw = node0.createrawtransaction([{'txid': coin['txid'], 'vout': coin['vout']}],
                                             {dest: coin['amount'] - Decimal('1')})
            result = node0.signrawtransaction(raw)
            assert_equal(result['complete'], True)
            return from_hex(CTransaction(), result['hex'])

        known = signed(coin_known)
        unknown = signed(coin_unknown)
        node0.sendrawtransaction(known.serialize_with_witness().hex())
        for tx in (known, unknown):
            tx.rehash()
        peer = self.connect_peer(node0)
        send = MsgSendCmpct()
        send.announce, send.version = True, 2
        peer.send_and_ping(send)

        block = self.make_block([known, unknown])
        peer.block_to_serve = block
        peer.send_message(MsgCmpctBlock(compact_of(block).to_p2p()))
        wait_until(lambda: peer.getblocktxn_seen, timeout=60, lock=mininode_lock, err_msg='no getblocktxn from node')
        assert_equal(peer.getblocktxn_seen[0], [2])
        wait_until(lambda: node0.getbestblockhash() == block.hash, timeout=60, err_msg='compact block not accepted')
        self.sync()

        self.log.info('Blocktxn with the witness stripped must not poison the block')
        # A v3 coin that holds only RVN: script_holder's RVN is bound to its asset and
        # can't be spent alone
        coin = node0.listunspent(1, 9999999, [forms['v3']['address'], forms['v3big']['address']])[0]
        unknown = signed(coin)
        block = self.make_block([unknown])
        stripped = copy.deepcopy(unknown)
        stripped.wit.vtxinwit = []
        stripped.rehash()
        peer2 = self.connect_peer(node0)
        send = MsgSendCmpct()
        send.announce, send.version = True, 2
        peer2.send_and_ping(send)
        served = copy.deepcopy(block)
        served.vtx[1] = stripped
        peer2.block_to_serve = served
        peer2.send_message(MsgCmpctBlock(compact_of(block).to_p2p()))
        wait_until(lambda: peer2.getblocktxn_seen, timeout=60, lock=mininode_lock, err_msg='no getblocktxn from node')
        peer2.sync_with_ping()
        assert_equal(node0.getbestblockhash() == block.hash, False)
        # The real block has to stay acceptable after the corrupted delivery
        assert_equal(self.submit_block(block), None)
        self.sync()
        node0.clearbanned()
        self.drop_peers()

    @staticmethod
    def outpoint_paying_on(node, txid, address):
        for out in node.getrawtransaction(txid, True)['vout']:
            if address in out['scriptPubKey'].get('addresses', []):
                return {'txid': txid, 'vout': out['n']}, out['value']
        raise AssertionError('no output to %s in %s' % (address, txid))

    def test_orphan_chain(self):
        self.log.info('A chain of protected spends delivered backwards resolves through the orphan pool')
        node0, node1, node2 = self.main_nodes
        hexes, _, name = self.protected_chain_offline(node0, 4)
        txs = [from_hex(CTransaction(), h) for h in hexes]
        for tx in txs:
            tx.rehash()
        peer = self.connect_peer(node1)
        for tx in reversed(txs[1:]):
            peer.send_and_ping(MsgWitnessTx(tx))
        assert_equal(node1.getmempoolinfo()['size'], 0)
        self.check(peer.connected, 'orphaned protected spends got the peer disconnected')
        peer.send_and_ping(MsgWitnessTx(txs[0]))
        wait_until(lambda: node1.getmempoolinfo()['size'] == 4, timeout=30, err_msg='orphans not resolved')
        assert_equal(sorted(node1.getrawmempool()), sorted(tx.hash for tx in txs))
        assert_equal(self.banscore(node1), 0)
        self.drop_peers()
        node1.generate(1)
        connect_nodes_bi(self.nodes, 0, 1)
        self.sync()
        assert_equal(node0.getmempoolinfo()['size'], 0)
        assert_equal(node0.listmyassets(name)[name], 500)
        self.check(self.asset_coins(name, '5153', node0, depth=1) != [], 'the last spend was not confirmed')

    def protected_chain_offline(self, node, length):
        """Parts node 0 from node 1 once the holding is on both, then makes length raw spends in
        a row on node 0, each moving an asset at a PQ script with its anchor."""
        script = node.addpqmultisigaddress(1, [node.getnewpqaddress()])
        name = self.name('CHAIN')
        node.issue(name, 500, script['asset_destination'])
        self.mine(node=node)
        funding = node.sendtoaddress(script['address'], 60)
        self.mine(node=node)
        self.split_0_1()
        anchor, value = self.outpoint_paying_on(node, funding, script['address'])
        coin = self.asset_coins(name, '5153', node, depth=3)[0]
        hexes = []
        fee = Decimal('0.5')
        for _ in range(length):
            value -= fee
            raw = node.createrawtransaction(
                [anchor, {'txid': coin[0], 'vout': coin[1]}],
                {script['asset_destination']: {'transfer': {name: 500}}, script['address']: value})
            signed = node.signrawtransaction(raw)
            assert_equal(signed['complete'], True)
            hexes.append(signed['hex'])
            txid = node.sendrawtransaction(signed['hex'])
            for out in node.getrawtransaction(txid, True)['vout']:
                if 'asset' in out['scriptPubKey']:
                    coin = (txid, out['n'])
                elif script['address'] in out['scriptPubKey'].get('addresses', []):
                    anchor = {'txid': txid, 'vout': out['n']}
        return hexes, script, name

    @staticmethod
    def banscore(node):
        scores = [p.get('banscore', 0) for p in node.getpeerinfo() if p['subver'] == '/python-mininode-tester:0.0.3/']
        return max(scores) if scores else 0

    def wait_for_punishment(self, peer, node, timeout=30):
        """Waits until the node drops or scores the peer. Returns whether it did: a scored
        local peer is dropped right after, and then neither shows any more."""
        try:
            wait_until(lambda: not peer.connected or self.banscore(node) >= 100, timeout=timeout,
                       err_msg="peer was neither disconnected nor scored")
            return True
        except AssertionError:
            return False

    def test_orphan_bad_child_punishes_sender(self):
        self.log.info('An orphan with a corrupt signature punishes its sender once its parent arrives')
        node0, node1, _ = self.main_nodes
        hexes, _, _ = self.protected_chain_offline(node0, 2)
        txs = [from_hex(CTransaction(), h) for h in hexes]
        anchor_index = [i for i, wit in enumerate(txs[1].wit.vtxinwit) if wit.scriptWitness.stack][0]
        self.corrupt_first_signature(txs[1], anchor_index)
        for tx in txs:
            tx.rehash()
        bad_sender = self.connect_peer(node1)
        bad_sender.send_and_ping(MsgWitnessTx(txs[1]))
        assert_equal(node1.getmempoolinfo()['size'], 0)
        good_sender = self.connect_peer(node1)
        good_sender.send_and_ping(MsgWitnessTx(txs[0]))
        wait_until(lambda: txs[0].hash in node1.getrawmempool(), timeout=30, err_msg='parent not accepted')
        assert txs[1].hash not in node1.getrawmempool()
        # Same result as a direct relay of an invalid v3 spend: see test_policy_failures_do_not_ban.
        # A local peer is disconnected rather than banned, so a ping cannot be used to sync here.
        punished = self.wait_for_punishment(bad_sender, node1)
        self.check(punished,
                   'the sender of an orphan with a corrupt v3 signature was not punished')
        self.check(good_sender.connected, 'the sender of the valid parent lost its connection')
        node1.clearbanned()
        self.drop_peers()
        node0.clearmempool()
        node1.clearmempool()
        connect_nodes_bi(self.nodes, 0, 1)
        self.mine()

    def test_competing_forks(self):
        self.log.info('Each side of a fork moves an asset at a shared script differently')
        node0, node1, node2 = self.main_nodes
        key0 = node0.getpqpubkey(node0.getnewpqaddress())
        key1 = node1.getpqpubkey(node1.getnewpqaddress())
        shared = node0.addpqmultisigaddress(1, [key0, key1])
        node1.addpqmultisigaddress(1, [key0, key1])
        name = self.name('FORK')
        node0.issue(name, 100, shared['asset_destination'])
        self.mine()
        coin = self.asset_coins(name, '5153', depth=2)[0]
        funding = node0.sendtoaddress(shared['address'], 40)
        self.mine()
        anchor, value = self.outpoint_paying(funding, shared['address'])
        fee = Decimal('0.5')
        to_a = node0.getnewpqassetaddress()
        to_b = node1.getnewpqassetaddress()
        to_b2 = node2.getnewpqassetaddress()

        self.split_0_1()
        inputs = [anchor, {'txid': coin[0], 'vout': coin[1]}]

        spend_a = node0.signrawtransaction(node0.createrawtransaction(
            inputs, with_pins({to_a: {'transfer': {name: 100}}, node0.getnewpqaddress(): value - fee})))
        assert_equal(spend_a['complete'], True)
        txid_a = node0.sendrawtransaction(spend_a['hex'])
        tip_a = node0.generate(1)[0]

        spend_b = node1.signrawtransaction(node1.createrawtransaction(
            inputs, with_pins({to_b: {'transfer': {name: 60}}, to_b2: {'transfer': {name: 40}},
                               node1.getnewpqaddress(): value - fee})))
        assert_equal(spend_b['complete'], True)
        txid_b = node1.sendrawtransaction(spend_b['hex'])
        node1.generate(2)
        sync_blocks([node1, node2], timeout=60)

        assert_equal(node0.listmyassets(name), {name: 100})
        assert_equal(node1.listmyassets(name), {name: 60})

        self.log.info('Reconnect: the longer side wins')
        connect_nodes_bi(self.nodes, 0, 1)
        self.sync()
        self.check_fork_side(name, txid_b, txid_a, {node0: 0, node1: 60, node2: 40})
        assert_equal(node0.getrawmempool(), [])
        assert_equal(node0.gettransaction(txid_a)['confirmations'] < 0, True)

        self.log.info('Back to the first side by invalidating the winner')
        winner = node0.getblockhash(node0.getblockcount() - 1)
        for node in self.main_nodes:
            node.invalidateblock(winner)
        assert_equal(node0.getbestblockhash(), tip_a)
        # Other nodes never saw side A. They relearn it from node 0.
        for node in self.main_nodes[1:]:
            node.clearmempool()
        node0.clearmempool()
        node0.generate(1)
        sync_blocks(self.main_nodes, timeout=60)
        for node in self.main_nodes:
            assert_equal(node.getrawmempool(), [])
        self.check_fork_side(name, txid_a, txid_b, {node0: 100, node1: 0, node2: 0})
        self.check(node1.gettransaction(txid_b)['confirmations'] <= 0, 'node 1 still has its losing spend confirmed')
        assert_equal(node1.listaddressesbyasset(name), node0.listaddressesbyasset(name))
        self.mine()

    def check_fork_side(self, name, winner, loser, balances):
        for node, balance in balances.items():
            self.check(node.listmyassets(name).get(name, 0) == balance,
                       'node %d holds %s of %s, expected %s' % (node.index, node.listmyassets(name).get(name, 0),
                                                                 name, balance))
            self.check(node.getrawtransaction(winner, True)['confirmations'] > 0, 'the winning spend is unconfirmed')
            self.check(loser not in node.getrawmempool(), 'node %d kept the losing spend in its mempool' % node.index)
        views = [node.listaddressesbyasset(name) for node in self.main_nodes]
        self.check(views[0] == views[1] == views[2], 'nodes disagree on who holds %s: %s' % (name, views))

    def test_resurrected_spends(self):
        self.log.info('A protected spend only on the losing side returns to the mempool and confirms again')
        node0, node1, _ = self.main_nodes
        forms = self.forms()
        self.split_0_1()
        moved = self.move_all_forms(forms, node1)
        node0.generate(1)
        assert_equal(node0.getrawmempool(), [])
        node1.generate(2)
        connect_nodes_bi(self.nodes, 0, 1)
        sync_blocks(self.main_nodes, timeout=120)
        wait_until(lambda: set(moved.values()) <= set(node0.getrawmempool()), timeout=60,
                   err_msg='not every protected spend returned to the mempool')
        for label, txid in moved.items():
            self.log.info('  back in the mempool: %s', label)
        self.nodes[0].generate(1)
        self.sync()
        for txid in moved.values():
            self.check(node1.getrawtransaction(txid, True)['confirmations'] > 0, 'spend %s did not reconfirm' % txid)

    def test_replacement(self):
        self.log.info('A conflicting spend of an anchor: refused by default, replaces with -mempoolreplacement')
        node = self.nodes[0]
        script = node.addpqmultisigaddress(1, [node.getnewpqaddress()])
        name = self.name('RBF')
        node.issue(name, 100, script['asset_destination'])
        self.mine()
        coin = self.asset_coins(name, '5153', depth=2)[0]
        funding = node.sendtoaddress(script['address'], 40)
        self.mine()
        anchor, value = self.outpoint_paying(funding, script['address'])
        to_a = self.nodes[1].getnewpqassetaddress()
        to_b = self.nodes[1].getnewpqassetaddress()
        change = node.getnewpqaddress()

        def spend(sequence, fee, destination):
            inputs = [dict(anchor, sequence=sequence), {'txid': coin[0], 'vout': coin[1], 'sequence': sequence}]
            raw = node.createrawtransaction(inputs, with_pins({destination: {'transfer': {name: 100}},
                                                               change: value - fee}))
            signed = node.signrawtransaction(raw)
            assert_equal(signed['complete'], True)
            return signed['hex']

        low_final, high_final = spend(0xffffffff, Decimal('0.1'), to_a), spend(0xffffffff, Decimal('5'), to_b)
        low_signal, same_signal = spend(0xfffffffd, Decimal('0.1'), to_a), spend(0xfffffffd, Decimal('0.1'), to_b)
        high_signal = spend(0xfffffffd, Decimal('2'), to_b)

        self.log.info('Default node: no replacement even when signaled')
        first = node.sendrawtransaction(low_signal)
        assert_raises_rpc_error(-26, 'txn-mempool-conflict', node.sendrawtransaction, high_signal)
        assert_equal(node.getrawmempool(), [first])
        sync_mempools(self.main_nodes, timeout=60)
        for each in self.main_nodes:
            each.clearmempool()

        self.log.info('Node with replacement on, off the network')
        disconnect_nodes(self.nodes[0], 1)
        disconnect_nodes(self.nodes[1], 0)
        self.restart_node(1, ACTIVATION_ARGS + ['-mempoolreplacement=1'])
        rbf = self.nodes[1]
        wait_until(lambda: rbf.getblockcount() == node.getblockcount(), timeout=30, err_msg='restart')
        rbf.clearmempool()

        txid = rbf.sendrawtransaction(low_final)
        assert_raises_rpc_error(-26, 'txn-mempool-conflict', rbf.sendrawtransaction, high_final)
        rbf.clearmempool()
        first = rbf.sendrawtransaction(low_signal)
        assert_raises_rpc_error(-26, 'insufficient fee', rbf.sendrawtransaction, same_signal)
        assert_equal(rbf.getrawmempool(), [first])
        second = rbf.sendrawtransaction(high_signal)
        assert_equal(rbf.getrawmempool(), [second])
        self.check(txid != second and first != second, 'the replacement has the same txid')
        rbf.generate(1)
        assert_equal(rbf.listmyassets(name).get(name), 100)
        self.check(to_b.split('|')[0] in [entry for entry in rbf.listaddressesbyasset(name)] or
                   rbf.getrawtransaction(second, True)['confirmations'] > 0, 'the replacement did not confirm')
        self.check(rbf.getrawmempool() == [], 'mempool not empty after mining the replacement')

        self.restart_node(1, ACTIVATION_ARGS)
        connect_nodes_bi(self.nodes, 0, 1)
        connect_nodes_bi(self.nodes, 1, 2)
        sync_blocks(self.main_nodes, timeout=60)
        for each in self.main_nodes:
            each.clearmempool()

    def test_ancestor_limit(self):
        self.log.info('Ancestor limit on a chain of protected spends')
        node = self.nodes[2]
        self.restart_node(2, ACTIVATION_ARGS + ['-limitancestorcount=5', '-limitdescendantcount=20'])
        connect_nodes_bi(self.nodes, 1, 2)
        sync_blocks(self.main_nodes, timeout=60)
        node = self.nodes[2]
        script = node.addpqmultisigaddress(1, [node.getnewpqaddress()])
        name = self.name('ANC')
        node.issue(name, 500, script['asset_destination'])
        node.generate(1)
        funding = node.sendtoaddress(script['address'], 60)
        node.generate(1)
        sync_blocks(self.main_nodes, timeout=60)
        anchor, value = self.outpoint_paying_on(node, funding, script['address'])
        coin = self.asset_coins(name, '5153', node, depth=3)[0]
        fee = Decimal('0.5')
        hexes = []

        def next_spend():
            nonlocal value, anchor, coin
            value -= fee
            raw = node.createrawtransaction(
                [anchor, {'txid': coin[0], 'vout': coin[1]}],
                {script['asset_destination']: {'transfer': {name: 500}}, script['address']: value})
            signed = node.signrawtransaction(raw)
            assert_equal(signed['complete'], True)
            return signed['hex']

        def advance(hex_tx):
            nonlocal anchor, coin
            txid = node.sendrawtransaction(hex_tx)
            hexes.append(hex_tx)
            for out in node.getrawtransaction(txid, True)['vout']:
                if 'asset' in out['scriptPubKey']:
                    coin = (txid, out['n'])
                elif script['address'] in out['scriptPubKey'].get('addresses', []):
                    anchor = {'txid': txid, 'vout': out['n']}

        for _ in range(5):
            advance(next_spend())
        assert_equal(node.getmempoolinfo()['size'], 5)
        tooLong = next_spend()
        assert_raises_rpc_error(-26, 'too-long-mempool-chain', node.sendrawtransaction, tooLong)
        node.generate(1)
        # Positive control: the same transaction is fine once its parents have confirmed
        assert_equal(node.getmempoolinfo()['size'], 0)
        node.sendrawtransaction(tooLong)
        assert_equal(node.getmempoolinfo()['size'], 1)
        node.generate(1)
        sync_blocks(self.main_nodes, timeout=60)
        self.restart_node(2, ACTIVATION_ARGS)
        connect_nodes_bi(self.nodes, 1, 2)
        sync_blocks(self.main_nodes, timeout=60)

    def test_mempool_persist(self):
        self.log.info('mempool.dat with every form survives a restart on a node without the wallet transactions')
        node0, node1, _ = self.main_nodes
        forms = self.forms()
        moved = self.move_all_forms(forms, node1)
        sync_mempools(self.main_nodes, timeout=120)
        before = {txid: node1.getrawtransaction(txid) for txid in node1.getrawmempool()}
        assert_equal(set(moved.values()) <= set(before), True)
        node1.savemempool()
        self.restart_node(1, ACTIVATION_ARGS)
        node1 = self.nodes[1]
        wait_until(lambda: set(before) <= set(node1.getrawmempool()), timeout=60,
                   err_msg='mempool.dat did not restore everything')
        after = {txid: node1.getrawtransaction(txid) for txid in node1.getrawmempool()}
        for txid, hex_tx in before.items():
            assert_equal(after[txid], hex_tx)
        # The node's own wallet can add its unconfirmed transactions at startup
        self.log.info('Restored %d of %d, %d more from the wallet', len(before), len(before), len(after) - len(before))
        connect_nodes_bi(self.nodes, 0, 1)
        connect_nodes_bi(self.nodes, 1, 2)
        node1.generate(1)
        self.sync()
        assert_equal(node0.getrawmempool(), [])
        for txid in moved.values():
            assert node0.getrawtransaction(txid, True)['confirmations'] > 0

    def test_eviction(self):
        self.log.info('Eviction with large v3 spends under a low -maxmempool')
        script = PQ_SHAPED_SCRIPT
        big_items = [b'\xee' * 4000] * 14
        big_script = bytes([OP_DROP]) * 14 + bytes([OP_1])
        coins = self.pool_coins(90, Decimal('3'), output=v3_output(big_script))
        node0 = self.nodes[0]
        # Asset cases: an anchor spend and an issue that have to fit back in after eviction
        victim_holder = self.nodes[2].getnewpqassetaddress()
        victim_name = self.name('EVIC')
        issue_holder = self.nodes[2].getnewpqassetaddress()
        node2 = self.nodes[2]
        node2.issue(victim_name, 100, victim_holder)
        node2.generate(1)
        sync_blocks(self.main_nodes, timeout=60)
        node2.sendtoaddress(victim_holder.split('|')[1], 20)
        node2.generate(1)
        sync_blocks(self.main_nodes, timeout=60)

        self.restart_node(2, ACTIVATION_ARGS + ['-maxmempool=2', '-limitdescendantsize=50', '-maxconnections=0'])
        node2 = self.nodes[2]
        assert_equal(node2.getconnectioncount(), 0)
        node2.settxfee(Decimal('0.012'))
        low_issue_name = self.name('LOWISSUE')
        low_issue = node2.issue(low_issue_name, 100, issue_holder)[0]
        low_transfer = node2.transfer(victim_name, 5, self.nodes[1].getnewpqassetaddress())[0]
        low_rate = node2.getmempoolinfo()['mempoolminfee']
        rates = []
        for index, coin in enumerate(coins):
            coin.witness = big_items + [big_script]
            fee = 30000000 + index * 1000000
            tx = self.spend([coin], [CTxOut(coin.value - fee, bytes.fromhex(node0.validateaddress(
                node0.decodescript('51')['p2sh'])['scriptPubKey']))])
            rates.append((fee, tx.hash))
            try:
                node2.sendrawtransaction(tx.serialize_with_witness().hex())
            except JSONRPCException as e:
                assert 'mempool' in e.error['message'], e.error['message']
        info = node2.getmempoolinfo()
        self.log.info('Mempool %d txs, %d usage of %d, min fee %s', info['size'], info['usage'], info['maxmempool'],
                      info['mempoolminfee'])
        self.check(info['usage'] <= info['maxmempool'], 'mempool usage over -maxmempool: %s' % info)
        assert_greater_than(info['mempoolminfee'], low_rate)
        mempool = set(node2.getrawmempool())
        assert_greater_than(len(rates), len(mempool))
        self.check(low_transfer not in mempool, 'a low-fee protected spend outranked the large v3 spends')
        self.check(low_issue not in mempool, 'a low-fee issue outranked the large v3 spends')
        kept = [fee for fee, txid in rates if txid in mempool]
        gone = [fee for fee, txid in rates if txid not in mempool]
        if kept and gone:
            self.check(min(kept) >= max(gone) or sum(kept) / len(kept) > sum(gone) / len(gone),
                       'eviction removed better-paying transactions: kept %s gone %s' % (kept[:5], gone[-5:]))

        self.log.info('Evicted transactions leave no state behind: the name is free to issue again')
        node2.settxfee(Decimal('0.5'))
        node2.abandontransaction(low_issue)
        node2.abandontransaction(low_transfer)
        again = node2.issue(low_issue_name, 100, issue_holder)[0]
        self.check(again in node2.getrawmempool(), 'issue did not return after eviction')
        self.restart_node(2, ACTIVATION_ARGS)
        connect_nodes_bi(self.nodes, 1, 2)
        self.nodes[2].clearmempool()
        node0.clearmempool()
        self.nodes[1].clearmempool()
        self.mine()

    def corrupt_first_signature(self, tx, input_index=0):
        stack = tx.wit.vtxinwit[input_index].scriptWitness.stack
        position = [len(item) for item in stack].index(len(SIG_ITEM))
        sig = bytearray(stack[position])
        sig[30] ^= 1
        stack[position] = bytes(sig)
        tx.rehash()
        return tx

    def test_ban_on_invalid_blocks(self):
        self.log.info('A peer sending a block with an invalid v3 or v4 spend is banned')
        node = self.nodes[2]
        wallet = self.nodes[0]
        forms = self.forms()
        sync_blocks(self.main_nodes, timeout=120)
        v3 = [u for u in wallet.listunspent(1, 9999999, [forms['v3']['address']])][0]
        script_info = forms['v3']
        dest = wallet.getnewpqaddress()

        def v3_raw(coin):
            raw = wallet.createrawtransaction([{'txid': coin['txid'], 'vout': coin['vout']}],
                                              {dest: coin['amount'] - Decimal('1')})
            signed = wallet.signrawtransaction(raw)
            assert_equal(signed['complete'], True)
            return from_hex(CTransaction(), signed['hex'])

        def send_block(txs, label):
            self.drop_peers()
            assert_equal(node.listbanned(), [])
            peer = self.connect_peer(node)
            tip = node.getbestblockhash()
            block = self.make_block(txs, node)
            peer.send_message(MsgWitnessBlock(block))
            return peer, tip, block

        self.log.info('Control: the same path with a valid v3 spend')
        peer, _, block = send_block([v3_raw(v3)], 'valid')
        wait_until(lambda: node.getbestblockhash() == block.hash, timeout=30, err_msg='valid block not accepted')
        self.check(peer.connected, 'peer lost its connection for a valid block')
        assert_equal(node.listbanned(), [])
        sync_blocks(self.main_nodes, timeout=60)

        cases = []
        fund = wallet.sendmany('', {forms['v3']['address']: 5})
        self.mine()
        coin = [u for u in wallet.listunspent(1, 9999999, [forms['v3']['address']]) if u['txid'] == fund][0]
        cases.append(('v3 corrupted signature', 'CheckQueue failed', self.corrupt_first_signature(v3_raw(coin))))
        wrong = v3_raw(coin)
        wrong.wit.vtxinwit[0].scriptWitness.stack[-1] = b'\x51'
        wrong.rehash()
        cases.append(('v3 wrong witness script', 'CheckQueue failed', wrong))
        bare = v3_raw(coin)
        bare.wit.vtxinwit = []
        bare.rehash()
        cases.append(('v3 no witness', 'CheckQueue failed', bare))

        unsigned = CTransaction()
        vault_coin = [u for u in wallet.listassetauthutxos(forms['vault']) if 'asset' not in u][0]
        preimage = bytes.fromhex(wallet.createassetauthaddress(1, [forms['root'] + '!'])['preimage'])
        keep = bytes.fromhex(wallet.validateaddress(wallet.getnewaddress())['scriptPubKey'])
        no_owner = self.spend([Coin(vault_coin['txid'], vault_coin['vout'], 0, b'', [preimage])],
                              [CTxOut(int(Decimal(vault_coin['amount']) * COIN) - 1000000, keep)])
        cases.append(('v4 right preimage, no owner movement', 'bad-txns-assetauth-insufficient-owner-movement', no_owner))
        wrong_preimage = self.spend([Coin(vault_coin['txid'], vault_coin['vout'], 0, b'', [b'not the preimage'])],
                                    [CTxOut(int(Decimal(vault_coin['amount']) * COIN) - 1000000, keep)])
        cases.append(('v4 wrong preimage', 'bad-txns-assetauth-bad-preimage', wrong_preimage))
        del unsigned

        def steal_held(prefix, name):
            coin_ref = [ref for ref in self.asset_coins(name, prefix, wallet, depth=30)
                        if wallet.gettxout(ref[0], ref[1], False) is not None][0]
            tx = CTransaction()
            tx.vin.append(CTxIn(COutPoint(int(coin_ref[0], 16), coin_ref[1]), b'', 0xffffffff))
            amount = 5
            destination = wallet.getnewpqassetaddress()
            tx.vout.append(self.output_for(wallet, destination, {'transfer': {name: amount}}))
            # With its pin (0 RVN: no input pays for more), so the block is refused for the
            # missing anchor or preimage and not for the missing pin
            pin = bytes.fromhex(wallet.validateaddress(destination.split('|')[1])['scriptPubKey'])
            tx.vout.append(CTxOut(0, pin))
            tx.rehash()
            return tx

        cases.append(('asset at a PQ key, no anchor', 'bad-pq-asset-anchor', steal_held('5151', forms['root'])))
        cases.append(('asset at a PQ script, no anchor', 'bad-pq-asset-anchor', steal_held('5153', forms['script_asset'])))
        cases.append(('asset held by a P2AH, no preimage', 'bad-txns-assetauth-bad-preimage', steal_held('5154', forms['root'])))

        for label, reason, tx in cases:
            self.log.info('Block with %s', label)
            offset = self.log_size(node)
            peer, tip, block = send_block([tx], label)
            try:
                peer.wait_for_disconnect(timeout=30)
            except AssertionError:
                self.check(False, '%s: peer was not disconnected. Tip moved: %s' % (label, node.getbestblockhash() != tip))
            text = self.log_since(node, offset)
            # A local peer is disconnected and not added to the ban list. The log shows the
            # score reached the threshold. Other addresses would be banned at this point.
            self.check('not banning local peer' in text or node.listbanned() != [],
                       '%s: peer disconnected without a ban decision' % label)
            with mininode_lock:
                reject = peer.last_message.get('reject')
            told = reject.reason.decode() if reject else ''
            self.check(reason in text or reason in told, '%s: expected %s, node said "%s" and logged: %s' % (
                label, reason, told, self.last_error(node)))
            self.check(node.getbestblockhash() == tip, '%s: the invalid block became the tip' % label)
            self.log.info('  punished, reason %s', reason)
            node.clearbanned()
            self.drop_peers()

    def test_policy_failures_do_not_ban(self):
        self.log.info('A peer relaying a transaction failing only policy stays connected')
        node = self.nodes[1]
        p2sh = bytes.fromhex(node.validateaddress(node.decodescript('51')['p2sh'])['scriptPubKey'])
        too_many_checks = bytes([OP_0, OP_IF]) + bytes([OP_CHECKSIG]) * 21 + bytes([OP_ENDIF, OP_1])
        # MINIMALIF is policy only: argument 2 is true, but not minimal
        non_minimal_if = bytes([OP_IF, OP_1, 0x67, OP_0, OP_ENDIF])
        many_items = bytes([OP_DROP]) * 101 + bytes([OP_1])
        cases = (
            ('21 signature checks', too_many_checks, []),
            ('non-minimal OP_IF argument', non_minimal_if, [b'\x02']),
            ('101 stack items', many_items, [b'\x01'] * 101),
        )
        for label, script, args in cases:
            coin = self.pool_coins(1, Decimal('2'), output=v3_output(script))[0]
            coin.witness = args + [script]
            tx = self.spend([coin], [CTxOut(coin.value - 5000000, p2sh)])
            peer = self.connect_peer(node)
            peer.send_and_ping(MsgWitnessTx(tx))
            self.check(tx.hash not in node.getrawmempool(), '%s: node took a nonstandard transaction' % label)
            self.check(peer.connected, '%s: peer disconnected for a policy failure' % label)
            with mininode_lock:
                reject = peer.last_message.get('reject')
            reason = reject.reason if reject else b'(no reject message)'
            self.log.info('  %s: node says %s', label, reason)
            self.check(self.banscore(node) == 0, '%s: banscore %s' % (label, self.banscore(node)))
            assert_equal(node.listbanned(), [])
            # The refusal is policy and nothing else if a miner can include it
            block, result = self.submit([tx])
            self.check(result is None, '%s: not valid in a block either: %s' % (label, result))
            sync_blocks(self.main_nodes, timeout=60)
            self.drop_peers()

        self.log.info('Control: the same path with a consensus-invalid transaction bans')
        script = PQ_SHAPED_SCRIPT
        coin = self.pool_coins(1, Decimal('2'), output=v3_output(script))[0]
        coin.witness = [SIG_ITEM, script + bytes([OP_1])]
        tx = self.spend([coin], [CTxOut(coin.value - 5000000, p2sh)])
        peer = self.connect_peer(node)
        peer.send_message(MsgWitnessTx(tx))
        self.wait_for_punishment(peer, node)
        with mininode_lock:
            reject = peer.last_message.get('reject')
        self.log.info('  invalid v3 spend: node says %s', reject.reason if reject else None)
        self.check(not peer.connected or node.listbanned() != [] or self.banscore(node) >= 100,
                   'a peer relaying a consensus-invalid v3 spend was not punished: %s' % (
                       reject.reason if reject else None))
        node.clearbanned()
        self.drop_peers()
        connect_nodes_bi(self.nodes, 0, 1)
        connect_nodes_bi(self.nodes, 1, 2)
        self.sync()

    # Mining

    def test_templates_with_all_forms(self):
        self.log.info('A template full of mixed forms: its reported costs, and a block built from it')
        node = self.nodes[0]
        # Coins first: an ordinary send can spend the anchors forms() funds
        coins = self.template_coins(60, Decimal('1'))
        forms = self.forms()
        p2sh = bytes.fromhex(node.validateaddress(node.decodescript('51')['p2sh'])['scriptPubKey'])
        moved = self.move_all_forms(forms, self.nodes[1])
        shaped = {}
        for coin in coins:
            tx = self.template_spend([coin], [CTxOut(coin.value - 2000000, p2sh)])
            shaped[node.sendrawtransaction(tx.serialize_with_witness().hex())] = tx
        for _ in range(25):
            node.sendtoaddress(node.getnewpqaddress(), Decimal('0.5'))
        template = node.getblocktemplate({'rules': ['segwit']})
        assert_equal(template['weightlimit'], 12000000)
        by_id = {tx['txid']: tx for tx in template['transactions']}
        self.check(set(moved.values()) <= set(by_id), 'template lacks some of the forms')
        self.check(set(shaped) <= set(by_id), 'template lacks some single-key v3 spends')
        one = shaped[next(iter(shaped))]
        raw = len(one.serialize_without_witness()) * 3 + len(one.serialize_with_witness())
        discount = (len(SIG_ITEM) + len(KEY_ITEM)) * 4 // 8
        self.check(by_id[one.hash]['weight'] == raw - discount, 'v3 weight in the template is %s, not %s - %s' % (
            by_id[one.hash]['weight'], raw, discount))
        big = by_id[moved['v3 15-of-15']]
        self.check(big['sigops'] == 15 * 2, '15-of-15 sigops in the template are %s' % big['sigops'])
        total = sum(tx['weight'] for tx in template['transactions'])
        self.check(total < template['weightlimit'], 'template over the limit: %d' % total)

        block = CBlock()
        block.nVersion = template['version']
        block.hashPrevBlock = int(template['previousblockhash'], 16)
        block.nTime = template['curtime']
        block.nBits = int(template['bits'], 16)
        block.nNonce = 0
        coinbase = create_coinbase(template['height'])
        coinbase.vout[0].nValue = template['coinbasevalue']
        coinbase.vout.append(CTxOut(0, bytes.fromhex(template['default_witness_commitment'])))
        wit = CTxInWitness()
        wit.scriptWitness.stack = [b'\0' * 32]
        coinbase.wit.vtxinwit.append(wit)
        coinbase.rehash()
        block.vtx = [coinbase]
        for entry in template['transactions']:
            tx = from_hex(CTransaction(), entry['data'])
            tx.rehash()
            block.vtx.append(tx)
        block.hashMerkleRoot = block.calc_merkle_root()
        block.solve()
        result = self.submit_block(block)
        self.check(result is None, 'block built from the template was refused: %s' % result)
        self.sync()
        for txid in moved.values():
            self.check(node.getrawtransaction(txid, True)['confirmations'] > 0, 'form %s unconfirmed' % txid)
        self.mine()

    def test_template_weight_limit(self):
        self.log.info('With a low -blockmaxweight the template counts the discounted weight and stays under it')
        limit = 200000
        self.restart_node(1, ACTIVATION_ARGS + ['-blockmaxweight=%d' % limit])
        connect_nodes_bi(self.nodes, 0, 1)
        connect_nodes_bi(self.nodes, 1, 2)
        sync_blocks(self.main_nodes, timeout=60)
        node = self.nodes[1]
        wallet = self.nodes[0]
        coins = self.template_coins(130, Decimal('1'))
        p2sh = bytes.fromhex(wallet.validateaddress(wallet.decodescript('51')['p2sh'])['scriptPubKey'])
        txs = []
        for coin in coins:
            tx = self.template_spend([coin], [CTxOut(coin.value - 2000000, p2sh)])
            node.sendrawtransaction(tx.serialize_with_witness().hex())
            txs.append(tx)
        template = node.getblocktemplate({'rules': ['segwit']})
        total = sum(tx['weight'] for tx in template['transactions'])
        raw = len(txs[0].serialize_without_witness()) * 3 + len(txs[0].serialize_with_witness())
        count = len(template['transactions'])
        self.log.info('Template: %d of %d transactions, %d WU discounted, one is %d WU raw', count, len(txs), total, raw)
        assert_greater_than(limit, total)
        assert_greater_than(len(txs), count)
        assert_greater_than(count * raw, limit)
        block_hash = node.generate(1)[0]
        weight = node.getblock(block_hash)['weight']
        self.log.info('Mined block raw weight %d', weight)
        self.check(node.getmempoolinfo()['size'] == len(txs) - count, 'mempool after mining: %s' % node.getmempoolinfo())
        self.restart_node(1, ACTIVATION_ARGS)
        connect_nodes_bi(self.nodes, 0, 1)
        connect_nodes_bi(self.nodes, 1, 2)
        self.nodes[1].generate(2)
        self.sync()

    def filler_block(self, coin, target_weight, node=None):
        """A block whose raw weight is exactly target_weight, filled by a witness item on a
        witness v5 coin, which gets no discount."""
        size = target_weight - 4000
        for _ in range(4):
            coin.witness = [b'\x07' * size]
            tx = self.spend([coin], [CTxOut(coin.value - 100000, bytes([OP_1]))])
            block = self.make_block([tx], node)
            miss = target_weight - block_weight(block)
            if miss == 0:
                return block
            size += miss
        raise AssertionError('could not reach weight %d: %d' % (target_weight, block_weight(block)))

    def test_12mwu_boundary(self):
        self.log.info('12 MWU: exactly at the limit passes, one unit over fails, and it relays by P2P')
        v5 = bytes([0x55, 32]) + hashlib.sha256(b'filler').digest()
        coins = self.pool_coins(3, Decimal('1'), output=v5)
        tip = self.nodes[0].getbestblockhash()
        over = self.filler_block(coins[0], 12000001)
        assert_equal(block_weight(over), 12000001)
        result = self.submit_block(over)
        self.check(result is not None and 'bad-blk-weight' in result, '12000001 WU block got: %s' % result)
        assert_equal(self.nodes[0].getbestblockhash(), tip)
        exact = self.filler_block(coins[0], 12000000)
        assert_equal(block_weight(exact), 12000000)
        result = self.submit_block(exact)
        self.check(result is None, '12000000 WU block refused: %s' % result)
        if result is None:
            assert_equal(self.nodes[0].getblock(exact.hash)['weight'], 12000000)
            sync_blocks(self.main_nodes, timeout=180)
            assert_equal(self.nodes[2].getbestblockhash(), exact.hash)
            self.log.info('12 MB block relayed over two P2P hops')

    def test_discount_needs_real_v3_prevouts(self):
        self.log.info('The discount on a block: granted on v3 template coins, refused on identical witnesses at v5 coins')
        count, chunk = 3150, 150
        v3_coins = self.template_coins(count, Decimal('0.01'))
        v5 = bytes([0x55, 32]) + hashlib.sha256(self.template_script()).digest()
        v5_coins = self.pool_coins(count, Decimal('0.01'), output=v5)
        p2sh = bytes.fromhex(self.nodes[0].validateaddress(self.nodes[0].decodescript('51')['p2sh'])['scriptPubKey'])
        real = [self.template_spend(v3_coins[start:start + chunk], [CTxOut(1000000, p2sh)])
                for start in range(0, count, chunk)]
        fake = []
        for index, tx in enumerate(real):
            coins = v5_coins[index * chunk:(index + 1) * chunk]
            for coin, wit in zip(coins, tx.wit.vtxinwit):
                coin.witness = list(wit.scriptWitness.stack)
            fake.append(self.spend(coins, [CTxOut(1000000, p2sh)]))

        fake_block = self.make_block(fake)
        total = len(fake_block.serialize(with_witness=True))
        raw = block_weight(fake_block)
        discount = count * ((len(SIG_ITEM) + len(KEY_ITEM)) * 4 // 8)
        self.log.info('Each block carries %d bytes and %d WU raw, %d WU with the discount', total, raw, raw - discount)
        assert raw > 12000000 > total and raw - discount < 12000000, (raw, total, discount)
        tip = self.nodes[0].getbestblockhash()
        result = self.submit_block(fake_block)
        self.check(result is not None and 'bad-blk-weight' in result,
                   'identical witnesses on v5 coins got the discount: %s' % result)
        assert_equal(self.nodes[0].getbestblockhash(), tip)
        block = self.make_block(real)
        assert block_weight(block) > 12000000, block_weight(block)
        result = self.submit_block(block)
        self.check(result is None, 'v3 block under the discounted limit refused: %s' % result)
        if result is None:
            self.log.info('Discounted 12 MB block accepted, getblock weight %d', self.nodes[0].getblock(block.hash)['weight'])
            sync_blocks(self.main_nodes, timeout=180)

    def test_8mwu_boundary_and_activation(self):
        self.log.info('8 MWU before bit 12 and 12 MWU from its activation, on a chain signaling for real')
        node = self.nodes[3]
        node.generate(120)
        v5 = bytes([0x55, 32]) + hashlib.sha256(b'filler8').digest()
        p2sh = node.decodescript('51')['p2sh']
        txid = node.sendtoaddress(p2sh, 20)
        node.generate(1)
        vout = [out['n'] for out in node.getrawtransaction(txid, True)['vout']
                if p2sh in out['scriptPubKey'].get('addresses', [])][0]
        split = self.spend([Coin(txid, vout, 0, push(b'\x51'))], [CTxOut(1 * COIN, v5) for _ in range(5)])
        _, reason = self.submit([split], node)
        assert_equal(reason, None)
        coins = [Coin(split.hash, n, 1 * COIN) for n in range(5)]
        while node.getblockchaininfo()['bip9_softforks']['pq_hybrid']['status'] != 'locked_in':
            node.generate(1)
        since = node.getblockchaininfo()['bip9_softforks']['pq_hybrid']['since']
        node.generate(since + 142 - node.getblockcount())

        # getblocktemplate refuses a node with no peers
        self.connect_peer(node)

        def limit():
            return node.getblocktemplate({'rules': ['segwit']})['weightlimit']

        def expect(block, wanted, label):
            result = self.submit_block(block, node)
            if wanted is None:
                self.check(result is None, '%s refused: %s' % (label, result))
            else:
                self.check(result is not None and wanted in result, '%s got: %s' % (label, result))

        self.log.info('Next block at %d, the last under the old limit', node.getblockcount() + 1)
        assert_equal(limit(), 8000000)
        expect(self.filler_block(coins[0], 8000001, node), 'bad-blk-weight', '8000001 WU before activation')
        last_old = self.filler_block(coins[0], 8000000, node)
        expect(last_old, None, '8000000 WU before activation')
        assert_equal(node.getblockchaininfo()['bip9_softforks']['pq_hybrid']['status'], 'active')
        assert_equal(node.getblockcount(), since + 143)

        self.log.info('Next block at %d, the first under the new limit', node.getblockcount() + 1)
        assert_equal(limit(), 12000000)
        expect(self.filler_block(coins[1], 12000001, node), 'bad-blk-weight', '12000001 WU after activation')
        expect(self.filler_block(coins[1], 12000000, node), None, '12000000 WU after activation')

        self.log.info('A reorg below activation brings the old limit back')
        node.invalidateblock(last_old.hash)
        assert_equal(node.getblockcount(), since + 142)
        assert_equal(limit(), 8000000)
        expect(self.filler_block(coins[2], 8000001, node), 'bad-blk-weight', '8000001 WU after a reorg below activation')
        self.drop_peers()

    def restart_main_nodes(self, extra):
        for index in range(3):
            self.restart_node(index, ACTIVATION_ARGS + extra)
        connect_nodes_bi(self.nodes, 0, 1)
        connect_nodes_bi(self.nodes, 1, 2)
        sync_blocks(self.main_nodes, timeout=60)
        for node in self.main_nodes:
            node.clearmempool()

    def test_stale_spend_does_not_abort(self, label):
        self.log.info('With the mempool check on, a %s confirming must not abort the node', label)
        node = self.nodes[0]
        if label == 'tag removal':
            info = self.restricted_setup('qualifier')
            dest = self.nodes[1].getnewpqassetaddress()
            self.fund(info['qualifier_holder'].split('|')[1])
            node.addtagtoaddress(info['qualifier'], dest.split('|')[0])
            self.mine()
            self.anchors(info, 'qualifier_holder', 'holder')
            node.transfer(info['restricted'], 5, dest)
            restriction = node.removetagfromaddress(info['qualifier'], dest.split('|')[0])[0]
        else:
            info = self.vault_with_restricted()
            dest = self.nodes[1].getnewpqassetaddress()
            node.spendassetauth(info['vault'], {dest: {'transfer': {info['restricted']: 5}}})
            restriction = node.freezeaddress(info['restricted'], info['vault'])[0]
        tx = from_hex(CTransaction(), node.getrawtransaction(restriction))
        tx.rehash()
        block = self.make_block([tx])
        try:
            node.submitblock(block.serialize(with_witness=True).hex())
            alive = node.getblockcount() > 0
        except Exception:  # pylint: disable=broad-except
            alive = False
        self.check(alive, 'ravend aborted in the mempool check when a %s confirmed '
                          '(txmempool.cpp CheckInputsAndUpdateCoins)' % label)
        # Bring back whichever nodes the assert took down
        for index in range(3):
            each = self.nodes[index]
            try:
                each.getblockcount()
            except Exception:  # pylint: disable=broad-except
                each.process.wait(timeout=30)
                self.log.info('Node %d aborted, exit code %s', index, each.process.returncode)
                each.running = False
                each.process = None
                each.rpc_connected = False
                each.rpc = None
                self.start_node(index, ACTIVATION_ARGS + ['-checkmempool=0'])
        connect_nodes_bi(self.nodes, 0, 1)
        connect_nodes_bi(self.nodes, 1, 2)
        sync_blocks(self.main_nodes, timeout=60)
        for each in self.main_nodes:
            each.clearmempool()

    # Restrictions inside the mempool

    def restricted_setup(self, verifier='true'):
        """A root, its restricted asset with verifier, and qualifier if asked. Holders stay funded."""
        node = self.nodes[0]
        root = self.name('RST')
        restricted = '$' + root
        owner = node.getnewpqassetaddress()
        node.issue(root, 10, owner)
        self.mine()
        holder = node.getnewpqassetaddress()
        info = {'root': root, 'restricted': restricted, 'owner': owner, 'holder': holder, 'qualifier': None}
        if verifier != 'true':
            qualifier = '#' + self.name('QUAL')
            info['qualifier_holder'] = node.getnewpqassetaddress()
            node.issuequalifierasset(qualifier, 10, info['qualifier_holder'])
            self.mine()
            info['qualifier'] = qualifier
            self.fund(info['qualifier_holder'].split('|')[1])
            node.addtagtoaddress(qualifier, holder.split('|')[0])
            self.mine()
            verifier = qualifier
        self.fund(owner.split('|')[1])
        node.issuerestrictedasset(restricted, 1000, verifier, holder)
        self.mine()
        return info

    def anchors(self, info, *keys):
        self.fund(*[info[key].split('|')[1] for key in keys])

    def expect_clean_template(self, label):
        """getblocktemplate and generate must work with whatever is in the mempool now."""
        node = self.nodes[0]
        before = node.getmempoolinfo()['size']
        try:
            template = node.getblocktemplate({'rules': ['segwit']})
        except JSONRPCException as e:
            self.check(False, '%s: getblocktemplate failed with %d in the mempool: %s' % (
                label, before, e.error['message']))
            # The failed call removes the offending transaction, so a miner loses one attempt
            retry = node.getblocktemplate({'rules': ['segwit']})
            self.log.info('  retry after the failure: template with %d transactions, %d left in the mempool',
                          len(retry['transactions']), node.getmempoolinfo()['size'])
            return None
        try:
            block_hash = node.generate(1)[0]
        except JSONRPCException as e:
            self.check(False, '%s: generate failed: %s' % (label, e.error['message']))
            return None
        self.log.info('  %s: template had %d of %d, block %s', label, len(template['transactions']), before, block_hash[:16])
        return block_hash

    def prefer(self, txid, fee=2 * COIN):
        self.nodes[0].prioritisetransaction(txid, 0, fee)

    def in_mempool_case(self, label, setup, make_spend, make_restriction):
        """Restriction and affected spend, both in the mempool, each order of arrival and fee.
        A block check applies restrictions from the next block, not within the block, so
        both may be mined in either order. The template has to pass the block check."""
        for spend_first in (True, False):
            for prefer_restriction in (True, False):
                node = self.nodes[0]
                case = '%s, %s arrives first, %s pays more' % (
                    label, 'spend' if spend_first else 'restriction', 'restriction' if prefer_restriction else 'spend')
                self.log.info(case)
                info = setup()
                makers = (make_spend, make_restriction) if spend_first else (make_restriction, make_spend)
                ids = {}
                rejected = None
                for maker in makers:
                    try:
                        ids[maker] = maker(info)
                    except JSONRPCException as e:
                        rejected = e.error['message']
                        self.log.info('  refused at arrival: %s', rejected)
                if rejected is not None:
                    self.check(len(ids) == 1, '%s: both refused' % case)
                    self.check(self.expect_clean_template(case) is not None, '%s: no template after refusal' % case)
                    self.sync()
                    continue
                spend, restriction = ids[make_spend], ids[make_restriction]
                self.prefer(restriction if prefer_restriction else spend)
                sync_mempools(self.main_nodes, timeout=60)
                block_hash = self.expect_clean_template(case)
                sync_blocks(self.main_nodes, timeout=60)
                if block_hash is None:
                    node.clearmempool()
                    self.mine()
                    continue
                txs = node.getblock(block_hash)['tx']
                if spend in txs and restriction in txs and txs.index(restriction) < txs.index(spend):
                    self.log.info('  mined the restriction before the spend it affects, in one block')
                # A second template over what's left must also be fine
                self.check(self.expect_clean_template(case + ', second') is not None, '%s: second template failed' % case)
                self.sync()

    def case_address_freeze(self, label):
        node = self.nodes[0]
        dest = self.nodes[1]

        def setup():
            info = self.restricted_setup()
            self.anchors(info, 'owner', 'holder')
            return info

        def spend(info):
            return node.transfer(info['restricted'], 10, dest.getnewpqassetaddress())[0]

        def restrict(info):
            return node.freezeaddress(info['restricted'], info['holder'].split('|')[0])[0]

        self.in_mempool_case(label, setup, spend, restrict)

    def case_global_freeze(self, label):
        node = self.nodes[0]
        dest = self.nodes[1]

        def setup():
            info = self.restricted_setup()
            self.anchors(info, 'owner', 'holder')
            return info

        def spend(info):
            return node.transfer(info['restricted'], 10, dest.getnewpqassetaddress())[0]

        def restrict(info):
            return node.freezerestrictedasset(info['restricted'])[0]

        self.in_mempool_case(label, setup, spend, restrict)

    def case_tag_removal(self, label):
        node = self.nodes[0]

        def setup():
            info = self.restricted_setup('qualifier')
            dest = self.nodes[1].getnewpqassetaddress()
            info['dest'] = dest
            self.fund(info['qualifier_holder'].split('|')[1])
            node.addtagtoaddress(info['qualifier'], dest.split('|')[0])
            self.mine()
            self.anchors(info, 'qualifier_holder', 'holder')
            return info

        def spend(info):
            return node.transfer(info['restricted'], 10, info['dest'])[0]

        def restrict(info):
            return node.removetagfromaddress(info['qualifier'], info['dest'].split('|')[0])[0]

        self.in_mempool_case(label, setup, spend, restrict)

    def case_verifier_change(self, label):
        node = self.nodes[0]

        def setup():
            info = self.restricted_setup('qualifier')
            other = '#' + self.name('OTH')
            info['other_holder'] = node.getnewpqassetaddress()
            node.issuequalifierasset(other, 5, info['other_holder'])
            self.mine()
            info['other'] = other
            dest = self.nodes[1].getnewpqassetaddress()
            info['dest'] = dest
            self.fund(info['qualifier_holder'].split('|')[1])
            node.addtagtoaddress(info['qualifier'], dest.split('|')[0])
            self.mine()
            # The reissue's own output has to pass the new verifier
            self.fund(info['other_holder'].split('|')[1])
            node.addtagtoaddress(info['other'], info['holder'].split('|')[0])
            self.mine()
            self.anchors(info, 'owner', 'holder')
            return info

        def spend(info):
            return node.transfer(info['restricted'], 10, info['dest'])[0]

        def restrict(info):
            return node.reissuerestrictedasset(info['restricted'], 1, info['holder'], True, info['other'])[0]

        self.in_mempool_case(label, setup, spend, restrict)

    def case_tag_addition(self, label):
        node = self.nodes[0]

        def setup():
            info = self.restricted_setup('qualifier')
            info['dest'] = self.nodes[1].getnewpqassetaddress()
            self.anchors(info, 'qualifier_holder', 'holder')
            return info

        def spend(info):
            return node.transfer(info['restricted'], 10, info['dest'])[0]

        def restrict(info):
            return node.addtagtoaddress(info['qualifier'], info['dest'].split('|')[0])[0]

        self.in_mempool_case(label, setup, spend, restrict)

    def vault_with_restricted(self):
        """A restricted asset partly held by a P2AH, with owner and holder anchors funded."""
        node = self.nodes[0]
        info = self.restricted_setup()
        # The vault answers to another root, so a spend from it in the mempool leaves
        # the restricted asset's own owner token free to authorize a freeze.
        auth_root = self.name('AUTH')
        auth_holder = node.getnewpqassetaddress()
        node.issue(auth_root, 10, auth_holder)
        self.mine()
        # Anchor the root, so it traces back and can sign the vault
        node.sendtoaddress(auth_holder.split('|')[1], 20)
        self.mine()
        vault = node.addassetauthaddress(1, [auth_root + '!'])['address']
        info['vault'] = vault
        self.anchors(info, 'holder')
        node.transfer(info['restricted'], 100, vault)
        self.mine()
        node.sendmany('', {info['owner'].split('|')[1]: 20, vault: 20, info['holder'].split('|')[1]: 20,
                           auth_holder.split('|')[1]: 20})
        self.mine()
        return info

    def block_of(self, txids):
        """A block with exactly these mempool transactions, mined past the assembler."""
        node = self.nodes[0]
        txs = []
        for txid in txids:
            tx = from_hex(CTransaction(), node.getrawtransaction(txid))
            tx.rehash()
            txs.append(tx)
        block = self.make_block(txs)
        assert_equal(self.submit_block(block), None)
        return block

    def after_block_template(self, label, stale):
        node = self.nodes[0]
        self.check(stale not in node.getrawmempool(),
                   '%s: the mempool kept %s, which the new block made invalid' % (label, stale[:16]))
        self.check(self.expect_clean_template(label) is not None, '%s: template failed' % label)
        node.clearmempool()
        self.nodes[1].clearmempool()
        self.nodes[2].clearmempool()
        self.mine()

    def test_frozen_in_a_block_clears_mempool(self, holder_form):
        self.log.info('A freeze confirmed by a block drops mempool spends from that holder: %s', holder_form)
        node = self.nodes[0]
        dest = self.nodes[1].getnewpqassetaddress()
        info = self.vault_with_restricted()
        if holder_form == 'P2AH':
            spend = node.spendassetauth(info['vault'], {dest: {'transfer': {info['restricted']: 5}}})['txid']
            target = info['vault']
        else:
            spend = node.transfer(info['restricted'], 5, dest)[0]
            target = info['holder'].split('|')[0]
        freeze = node.freezeaddress(info['restricted'], target)[0]
        assert spend in node.getrawmempool() and freeze in node.getrawmempool()
        block = self.block_of([freeze])
        assert_equal(node.checkaddressrestriction(target, info['restricted']), True)
        del block
        self.after_block_template('freeze of a %s holder' % holder_form, spend)

    def test_tag_removed_in_a_block_clears_mempool(self, holder_form):
        self.log.info('A tag removal confirmed by a block drops mempool transfers to that holder: %s', holder_form)
        node = self.nodes[0]
        info = self.restricted_setup('qualifier')
        if holder_form == 'P2AH':
            dest = node.addassetauthaddress(1, [info['root'] + '!'])['address']
            tag_target = dest
        else:
            dest = self.nodes[1].getnewpqassetaddress()
            tag_target = dest.split('|')[0]
        self.fund(info['qualifier_holder'].split('|')[1])
        node.addtagtoaddress(info['qualifier'], tag_target)
        self.mine()
        self.anchors(info, 'qualifier_holder', 'holder')
        spend = node.transfer(info['restricted'], 5, dest)[0]
        removal = node.removetagfromaddress(info['qualifier'], tag_target)[0]
        assert spend in node.getrawmempool() and removal in node.getrawmempool()
        self.block_of([removal])
        assert_equal(node.checkaddresstag(tag_target, info['qualifier']), False)
        self.after_block_template('tag removal of a %s holder' % holder_form, spend)

    def test_verifier_change_in_a_block_clears_mempool(self):
        self.log.info('A verifier change confirmed by a block drops mempool transfers that no longer pass')
        node = self.nodes[0]
        info = self.restricted_setup('qualifier')
        other = '#' + self.name('OTH')
        other_holder = node.getnewpqassetaddress()
        node.issuequalifierasset(other, 5, other_holder)
        self.mine()
        dest = self.nodes[1].getnewpqassetaddress()
        self.fund(info['qualifier_holder'].split('|')[1], other_holder.split('|')[1])
        node.addtagtoaddress(info['qualifier'], dest.split('|')[0])
        node.addtagtoaddress(other, info['holder'].split('|')[0])
        self.mine()
        self.anchors(info, 'owner', 'holder')
        spend = node.transfer(info['restricted'], 5, dest)[0]
        change = node.reissuerestrictedasset(info['restricted'], 1, info['holder'], True, other)[0]
        self.block_of([change])
        self.after_block_template('verifier change', spend)

    def test_global_freeze_in_a_block_clears_mempool(self):
        node = self.nodes[0]
        info = self.vault_with_restricted()
        dest = self.nodes[1].getnewpqassetaddress()
        spend = node.transfer(info['restricted'], 5, dest)[0]
        freeze = node.freezerestrictedasset(info['restricted'])[0]
        self.block_of([freeze])
        self.after_block_template('global freeze', spend)


if __name__ == '__main__':
    NetworkTest().main()
