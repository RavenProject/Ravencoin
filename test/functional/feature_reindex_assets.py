#!/usr/bin/env python3
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.

"""Rebuild chainstate containing ordinary and restricted asset transactions."""

from pathlib import Path

from test_framework.test_framework import RavenTestFramework
from test_framework.util import assert_equal, wait_until

ASSET = "REINDEX_ASSET"
TAG = "#REINDEX_TAG"
RESTRICTED = "$" + ASSET


class ReindexAssetsTest(RavenTestFramework):
    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True
        self.extra_args = [["-assetindex=1", "-connect=0", "-shrinkdebugfile=0"]]

    def snapshot(self, node, issuer, transient):
        utxo = node.gettxoutsetinfo()
        return {
            "height": utxo["height"],
            "tip": utxo["bestblock"],
            "utxo_hash": utxo["hash_serialized_2"],
            "asset": node.getassetdata(ASSET),
            "asset_balances": node.listaddressesbyasset(ASSET),
            "owner_balances": node.listaddressesbyasset(ASSET + "!"),
            "restricted": node.getassetdata(RESTRICTED),
            "restricted_balances": node.listaddressesbyasset(RESTRICTED),
            "verifier": node.getverifierstring(RESTRICTED),
            "issuer_tag": node.checkaddresstag(issuer, TAG),
            "transient_tag": node.checkaddresstag(transient, TAG),
            "tags": sorted(node.listaddressesfortag(TAG)),
            "wallet_assets": node.listmyassets(ASSET + "*"),
            "wallet_restricted": node.listmyassets(RESTRICTED),
        }

    def run_test(self):
        node = self.nodes[0]
        node.generate(432)
        assert_equal(node.getblockchaininfo()["bip9_softforks"]["assets"]["status"], "active")
        issuer = node.getnewaddress()
        recipient = node.getnewaddress()
        transient = node.getnewaddress()

        node.issue(asset_name=ASSET, qty=1000, to_address=issuer)
        node.generate(1)
        node.transfer(asset_name=ASSET, qty=100, to_address=recipient)
        node.generate(1)
        node.reissue(asset_name=ASSET, qty=250, to_address=issuer)
        node.generate(1)
        node.issuequalifierasset(TAG)
        node.generate(1)
        node.addtagtoaddress(TAG, issuer)
        node.generate(1)
        node.addtagtoaddress(TAG, transient)
        node.generate(1)
        node.issuerestrictedasset(RESTRICTED, 50, TAG, issuer)
        node.generate(1)
        node.removetagfromaddress(TAG, transient)
        node.generate(1)

        expected = self.snapshot(node, issuer, transient)
        assert_equal(expected["asset"]["amount"], 1250)
        assert_equal(sum(expected["asset_balances"].values()), 1250)
        assert_equal(expected["asset_balances"][recipient], 100)
        assert_equal(sum(expected["owner_balances"].values()), 1)
        assert_equal(expected["restricted"]["amount"], 50)
        assert_equal(sum(expected["restricted_balances"].values()), 50)
        assert_equal(expected["verifier"], TAG[1:])
        assert_equal(expected["issuer_tag"], True)
        assert_equal(expected["transient_tag"], False)
        assert_equal(expected["tags"], [issuer])
        assert_equal(expected["wallet_assets"][ASSET], 1250)
        assert_equal(expected["wallet_restricted"][RESTRICTED], 50)

        for flag in ("-reindex", "-reindex-chainstate"):
            self.log.info("Test asset recovery with %s", flag)
            self.stop_node(0)
            log_path = Path(node.datadir) / "regtest" / "debug.log"
            offset = log_path.stat().st_size
            self.start_node(0, extra_args=self.extra_args[0] + [flag, "-checkblockindex=1"])
            wait_until(lambda: node.getblockcount() == expected["height"] and
                       node.getbestblockhash() == expected["tip"],
                       timeout=120, err_msg="Replay to original best block")
            if flag == "-reindex-chainstate":
                # RPC can be available before the final synchronized flush.
                def rebuild_complete():
                    with log_path.open("rb") as log:
                        log.seek(offset)
                        return b"Chainstate asset rebuild completed and synchronized" in log.read()

                wait_until(rebuild_complete, timeout=120, err_msg="Chainstate rebuild completion")
            assert_equal(self.snapshot(node, issuer, transient), expected)
            self.restart_node(0)
            assert_equal(self.snapshot(node, issuer, transient), expected)


if __name__ == "__main__":
    ReindexAssetsTest().main()
