#!/usr/bin/env python3
# Copyright (c) 2026 The Raven Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.

"""Regtest proof that mineable assets activate and the public RPCs match the cost rule.

Mint, mine, and claim are covered by mineable_e2e_tests. This test is the
node-level check: the soft fork reaches active, issuemineabletestrun applies
max(500, periods) RVN, and getmineableaccrual refuses a schedule that was
never issued.
"""

from decimal import Decimal

from test_framework.test_framework import RavenTestFramework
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


if __name__ == "__main__":
    MineableAssetsTest().main()
