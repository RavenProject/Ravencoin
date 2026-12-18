#!/usr/bin/env python3
# Copyright (c) 2026 The Raven Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.

"""Regtest proof that mineable assets activate and the public RPCs match the cost rule.

Mint, mine, and claim are covered by mineable_e2e_tests. This test is the
node-level check: the soft fork reaches active, issuemineabletestrun applies
max(500, periods) RVN, and getmineableaccrual refuses a schedule that was
never issued. The PQ asset rules are left off here, so it also shows that a
schedule is refused until they are active, whatever else already is.
"""

import configparser
from decimal import Decimal
import os
import struct

from test_framework.authproxy import JSONRPCException
from test_framework.blocktools import add_witness_commitment, create_block, create_coinbase
from test_framework.mininode import CTransaction, CTxOut, from_hex
from test_framework.test_framework import RavenTestFramework
from test_framework import util as test_util
from test_framework.util import assert_equal, assert_raises_rpc_error


class MineableAssetsTest(RavenTestFramework):
    def set_test_params(self):
        self.setup_clean_chain = True
        self.num_nodes = 1
        self.extra_args = [["-assetindex", "-fallbackfee=0.0001"]]

    def run_test(self):
        node = self.nodes[0]
        assert_raises_rpc_error(
            -8, "mineable_assets soft fork is not active",
            node.getmineableaccrual, "&GOLD")

        self.log.info("Mining until assets and mineable_assets are active")
        node.generate(1)
        info = None
        for _ in range(8):
            node.generate(200)
            info = node.getblockchaininfo()["bip9_softforks"]
            if (info["assets"]["status"] == "active" and
                    info["mineable_assets"]["status"] == "active"):
                break
        assert_equal(info["assets"]["status"], "active")
        assert_equal(info["mineable_assets"]["status"], "active")

        # 100000 / 100 = 1000 periods. Cost is 1000 RVN, above the 500 floor.
        # 1000 periods * nth 10 = 10000 blocks = 6 days at 1 minute blocks.
        estimate = node.issuemineabletestrun("GOLD", 100000, 100, 10)
        assert_equal(estimate["mineable_asset"], "&GOLD")
        assert_equal(int(estimate["days"]), 6)
        assert_equal(int(estimate["months"]), 0)
        assert_equal(round(float(estimate["cost"]), 8), 1000.0)

        # Ten periods would cost 10 RVN, so the 500 RVN floor applies.
        floor = node.issuemineabletestrun("GOLD", 1000, 100, 10)
        assert_equal(round(float(floor["cost"]), 8), 500.0)

        assert_raises_rpc_error(
            -8, "no active mineable schedule",
            node.getmineableaccrual, "&GOLD")

        node.issue("GOLD", 1000)
        node.generate(1)
        listed = node.listassets("GOLD", True)
        assert_equal(listed["GOLD"]["amount"], Decimal("1000"))

        self.test_refused_before_pq_asset_rules()

    def test_refused_before_pq_asset_rules(self):
        self.log.info("A schedule is refused while the PQ asset rules are off, even with mineable_assets active")
        node = self.nodes[0]
        config = configparser.ConfigParser()
        config.read_file(open(os.path.join(os.path.dirname(os.path.realpath(__file__)), "..", "config.ini")))
        test_util.x16r_hash_cmd = os.path.normpath(os.path.join(
            config["environment"]["BUILDDIR"], "src", "test", "test_raven_hash" + config["environment"]["EXEEXT"]))
        assert node.getblockchaininfo()["bip9_softforks"]["pq_assets"]["status"] != "active"

        owner_dest = node.getnewaddress()
        node.transfer("GOLD!", 1, owner_dest)
        node.generate(1)
        funding = next(utxo for utxo in node.listunspent() if utxo["amount"] > Decimal("501"))
        coin = self.owner_coin()
        burn = Decimal(500)
        raw = node.createrawtransaction(
            [{"txid": coin[0], "vout": coin[1]}, {"txid": funding["txid"], "vout": funding["vout"]}],
            {owner_dest: {"transfer": {"GOLD!": 1}}, "n1issueAssetXXXXXXXXXXXXXXXXWdnemQ": burn,
             node.getnewaddress(): funding["amount"] - burn - Decimal("0.1")})
        tx = from_hex(CTransaction(), raw)
        prefix = next(out.scriptPubKey[:25] for out in tx.vout if out.scriptPubKey[25:26] == b"\xc0")
        payload = (b"rvnM" + self.ser_string("GOLD") + self.ser_string("&GOLD") +
                   struct.pack("<qqiqbb?q", 1000 * 10 ** 8, 100 * 10 ** 8, 10, 0, 0, 0, False, 0))
        tx.vout.append(CTxOut(0, prefix + b"\xc0" + bytes([len(payload)]) + payload + b"\x75"))
        signed = node.signrawtransaction(tx.serialize_without_witness().hex())
        assert_equal(signed["complete"], True)

        try:
            node.sendrawtransaction(signed["hex"])
            raise AssertionError("the mempool took a schedule without the PQ asset rules")
        except JSONRPCException as e:
            assert "bad-txns-mineable-pq-rules-inactive" in e.error["message"], e.error["message"]

        tip = node.getbestblockhash()
        header = node.getblockheader(tip)
        block = create_block(int(tip, 16), create_coinbase(header["height"] + 1), header["time"] + 1)
        block.nVersion = header["version"]
        block.vtx.append(from_hex(CTransaction(), signed["hex"]))
        add_witness_commitment(block)
        block.solve()
        assert_equal(node.submitblock(block.serialize(with_witness=True).hex()), "bad-txns-mineable-pq-rules-inactive")
        assert_equal(node.getbestblockhash(), tip)
        assert_raises_rpc_error(-8, "no active mineable schedule", node.getmineableaccrual, "&GOLD")

        # Control: without the schedule output the same transaction is an ordinary transfer
        tx.vout.pop()
        signed = node.signrawtransaction(tx.serialize_without_witness().hex())
        assert_equal(signed["complete"], True)
        node.sendrawtransaction(signed["hex"])
        node.generate(1)
        assert_equal(node.getrawmempool(), [])

    def owner_coin(self):
        found = self.nodes[0].listmyassets("GOLD!", True)
        outpoint = found["GOLD!"]["outpoints"][0]
        return outpoint["txid"], outpoint["vout"]

    @staticmethod
    def ser_string(text):
        return bytes([len(text)]) + text.encode()


if __name__ == "__main__":
    MineableAssetsTest().main()
