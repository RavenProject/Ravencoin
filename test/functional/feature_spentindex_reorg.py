#!/usr/bin/env python3
# Copyright (c) 2026 The Raven Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.

"""Disconnecting a P2AH-held spend erases the chain spent index.

The spending transaction comes back to the mempool, so getspentinfo reports
it at height -1. Clearing the mempool leaves no chain row behind.
"""

from test_framework.test_framework import RavenTestFramework
from test_framework.util import assert_equal, assert_raises_rpc_error


class SpentIndexReorgTest(RavenTestFramework):
    def set_test_params(self):
        self.setup_clean_chain = True
        self.num_nodes = 1
        self.extra_args = [[
            "-fallbackfee=0.0001",
            "-vbparams=pq_assets:0:999999999999",
            "-addressindex", "-spentindex", "-assetindex", "-txindex",
        ]]

    def run_test(self):
        node = self.nodes[0]
        node.generate(861)
        while node.getblockchaininfo()["bip9_softforks"]["mineable_assets"]["status"] != "active":
            node.generate(100)

        holder = node.getnewpqassetaddress()
        node.issue("RIPKEY", 1000, holder)
        node.generate(1)
        # Anchor the holder first: a P2AH can only be built from an owner
        # token that traces back to an anchored post-quantum address.
        node.sendmany("", {holder.split("|")[1]: 2})
        node.generate(1)
        p2ah = node.addassetauthaddress(1, ["RIPKEY!"])["address"]
        node.transfer("RIPKEY", 20, p2ah)
        node.generate(1)
        node.sendmany("", {holder.split("|")[1]: 2, p2ah: 2})
        node.generate(1)
        spend = node.spendassetauth(p2ah, {node.getnewpqassetaddress(): {"transfer": {"RIPKEY": 7}}})
        node.generate(1)
        raw = node.getrawtransaction(spend["txid"], True)
        inputs = [(vin["txid"], vin["vout"]) for vin in raw["vin"]]
        node.invalidateblock(node.getblockhash(node.getblockcount()))

        assert spend["txid"] in node.getrawmempool()
        for txid, vout in inputs:
            info = node.getspentinfo({"txid": txid, "index": vout})
            assert_equal(info["txid"], spend["txid"])
            assert_equal(info["height"], -1)

        node.clearmempool()
        for txid, vout in inputs:
            assert_raises_rpc_error(-5, "Unable to get spent info",
                                    node.getspentinfo, {"txid": txid, "index": vout})


if __name__ == "__main__":
    SpentIndexReorgTest().main()
