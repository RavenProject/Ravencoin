#!/usr/bin/env python3
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test forward and negative-offset pagination of both asset-index RPCs."""

from feature_assets import AssetTest
from test_framework.util import assert_equal


class AssetIndexPaginationTest(AssetTest):
    def run_test(self):
        self.activate_assets()
        n0, n1 = self.nodes[:2]
        addresses = [n0.getnewaddress()] + [n1.getnewaddress() for _ in range(4)]
        missing_address = n0.getnewaddress()
        assets = ['PAGINATION_A', 'PAGINATION_B', 'PAGINATION_LONG']

        for asset in assets:
            n0.issue(asset, 100, addresses[0])
        n0.generate(5)
        self.sync_all()
        for asset in assets:
            for address in addresses[1:]:
                n0.transfer(asset, 10, address, "", 0, "", addresses[0])
                n0.generate(5)
                self.sync_all()

        expected_assets = {
            asset: {address: 60 if i == 0 else 10 for i, address in enumerate(addresses)}
            for asset in assets
        }
        expected_balances = {
            address: {asset: 60 if i == 0 else 10 for asset in assets}
            for i, address in enumerate(addresses)
        }
        for asset in assets:
            expected_balances[addresses[0]][asset + '!'] = 1
            expected_assets[asset + '!'] = {addresses[0]: 1}
        expected_assets['PAGINATION_MISSING'] = {}
        expected_balances[missing_address] = {}

        negative_failures = []
        positive_checks = 0
        for method, expected in (
            ('listaddressesbyasset', expected_assets),
            ('listassetbalancesbyaddress', expected_balances),
        ):
            for key, balances in expected.items():
                for node in (n0, n1):
                    rpc = getattr(node, method)
                    full = rpc(key)
                    assert_equal(full, balances)
                    assert_equal(rpc(key, True), len(balances))
                    assert_equal(rpc(key, True, 1, 999), len(balances))
                    positive_checks += 3

                    # Use the full forward result's order as the pagination oracle.
                    ordered = list(full.items())
                    for count in (1, 2, 100):
                        for start in (0, 1, len(full), len(full) + 1):
                            assert_equal(rpc(key, False, count, start),
                                         dict(ordered[start:start + count]))
                            positive_checks += 1

                    if full:
                        for start in (-1, -len(full)):
                            offset = len(full) + start
                            expected_page = dict(ordered[offset:offset + 1])
                            actual_page = rpc(key, False, 1, start)
                            if actual_page != expected_page:
                                negative_failures.append(
                                    (method, key, start, expected_page, actual_page))

                    # Offsets before the first entry must return an empty object.
                    assert_equal(rpc(key, False, 1, -len(full) - 1), {})
                    positive_checks += 1

        self.log.info("Positive/total/empty checks passed: %d", positive_checks)
        self.log.info("Negative-offset failures: %d", len(negative_failures))
        for failure in negative_failures:
            self.log.error("Negative-offset mismatch: %r", failure)
        assert_equal(negative_failures, [])


if __name__ == '__main__':
    AssetIndexPaginationTest().main()
