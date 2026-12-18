#!/usr/bin/env python3
# Copyright (c) 2026 The Raven Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.

"""Keep typed null asset data opaque until P2AH activates.

Core 4.8.x classifies OP_RVN_ASSET push21(...) as a standard
TX_RESTRICTED_ASSET_DATA output and mines it without interpreting it. Before
the P2AH deployment is active, an upgraded node must accept a block holding
such an output, or one 4.8.x miner can split every upgraded node off the
chain. After activation the typed form is interpreted and a malformed one is
rejected.
"""

import configparser
import os

from test_framework.blocktools import create_block, create_coinbase
from test_framework.messages import CTxOut
from test_framework.mininode import CTransaction, from_hex, to_hex
from test_framework.test_framework import RavenTestFramework
from test_framework import util as test_util
from test_framework.util import assert_equal

# OP_RVN_ASSET push21(type || hash) followed by an undecodable payload push.
TYPED_GARBAGE_SCRIPT = bytes([0xc0, 0x15]) + bytes([0x07] * 21) + bytes([0x01, 0xff])


class AssetAuthTypedNullDataGateTest(RavenTestFramework):
    def set_test_params(self):
        self.setup_clean_chain = True
        self.num_nodes = 1

    def set_hash_cmd(self):
        hash_cmd = ''
        if self.options.configfile:
            config = configparser.ConfigParser()
            config.read(self.options.configfile)
            hash_cmd = os.path.join(config['environment']['BUILDDIR'], 'src', 'test',
                                    'test_raven_hash' + config['environment']['EXEEXT'])
        if not os.path.exists(hash_cmd):
            hash_cmd = os.path.normpath(os.path.join(
                os.path.dirname(os.path.realpath(__file__)), '..', '..', 'src', 'test', 'test_raven_hash'))
        test_util.x16r_hash_cmd = hash_cmd

    def typed_output_tx(self, node):
        utxo = [u for u in node.listunspent() if u['amount'] > 1][0]
        raw = node.createrawtransaction(
            [{'txid': utxo['txid'], 'vout': utxo['vout']}],
            {node.getnewaddress(): utxo['amount'] - 1})
        tx = from_hex(CTransaction(), raw)
        tx.vout.append(CTxOut(0, TYPED_GARBAGE_SCRIPT))
        signed = node.signrawtransaction(to_hex(tx))
        assert signed['complete']
        return signed['hex']

    def mine_with(self, node, tx_hex):
        parent_hash = node.getbestblockhash()
        height = node.getblockcount() + 1
        block = create_block(int(parent_hash, 16), create_coinbase(height),
                             node.getblockheader(parent_hash)['time'] + 1)
        block.nVersion = node.getblockheader(parent_hash)['version']
        block.vtx.append(from_hex(CTransaction(), tx_hex))
        block.hashMerkleRoot = block.calc_merkle_root()
        block.solve()
        return block, node.submitblock(block.serialize().hex())

    def assetauth_status(self, node):
        return node.getblockchaininfo()['bip9_softforks']['assetauth']['status']

    def run_test(self):
        self.set_hash_cmd()
        node = self.nodes[0]
        node.generate(110)
        assert self.assetauth_status(node) != 'active'

        self.log.info("Before activation: a block holding it is accepted, as by Core 4.8.x")
        tx_hex = self.typed_output_tx(node)
        block, result = self.mine_with(node, tx_hex)
        assert_equal(result, None)
        assert_equal(node.getbestblockhash(), block.hash)

        self.log.info("Disconnect and reconnect the block without touching asset state")
        node.invalidateblock(block.hash)
        assert node.getbestblockhash() != block.hash
        node.reconsiderblock(block.hash)
        assert_equal(node.getbestblockhash(), block.hash)

        self.log.info("After activation: a malformed typed output is rejected")
        while self.assetauth_status(node) != 'active':
            node.generate(72)
        tx_hex = self.typed_output_tx(node)
        tip = node.getbestblockhash()
        _, result = self.mine_with(node, tx_hex)
        assert_equal(result, 'bad-txns-null-asset-data-serialization')
        assert_equal(node.getbestblockhash(), tip)


if __name__ == '__main__':
    AssetAuthTypedNullDataGateTest().main()
