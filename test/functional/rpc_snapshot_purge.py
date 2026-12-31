#!/usr/bin/env python3
# Copyright (c) 2026 The Raven Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test snapshot purge argument handling and persistence."""
import json
from test_framework.test_framework import RavenTestFramework
from test_framework.util import assert_equal, assert_raises_rpc_error

class SnapshotPurgeTest(RavenTestFramework):
    def set_test_params(self):
        self.setup_clean_chain = True
        self.num_nodes = 1
        self.extra_args = [['-assetindex', '-debug=rewards']]

    def run_test(self):
        n = self.nodes[0]
        n.generate(432)
        assert_equal(n.getblockchaininfo()['bip9_softforks']['assets']['status'], 'active')
        asset, other = "PURGEPROBE", "PURGECONTROL"
        address = n.getnewaddress()
        other_address = n.getnewaddress()
        n.issue(asset, 100, address)
        n.issue(other, 200, other_address)
        n.generate(1)
        tip = n.getblockcount()
        heights = [tip + i for i in (2, 3, 4, 5)]
        keys = [(asset, h) for h in heights] + [(other, heights[0])]
        for a, h in keys:
            n.requestsnapshot(a, h)
        n.generate(6)
        snapshots = {}
        for a, h in keys:
            snapshot = n.getsnapshot(a, h)
            assert_equal(snapshot['name'], a)
            assert_equal(snapshot['height'], h)
            expected_address = address if a == asset else other_address
            expected_amount = 100 if a == asset else 200
            assert_equal({owner['address']: owner['amount_owned'] for owner in snapshot['owners']},
                         {expected_address: expected_amount})
            snapshots[(a, h)] = snapshot

        failures = []
        results = []
        expected_state = dict(snapshots)

        def check_state():
            for key, expected in expected_state.items():
                assert_equal(n.getsnapshot(*key), expected)

        def case(name, fn):
            try:
                fn()
            except Exception as exc:
                failures.append(name)
                row = {"case": name, "pass": False, "detail": getattr(exc, 'output', None) or str(exc)}
            else:
                row = {"case": name, "pass": True}
            results.append(row)
            print("CASE " + json.dumps(row), flush=True)

        def invalid():
            # Extra argument is a string so even the old incorrect dispatch cannot
            # remove a snapshot in this fixture.
            assert_raises_rpc_error(-1, "purgesnapshot", n.purgesnapshot, asset)
            assert_raises_rpc_error(-1, "purgesnapshot", n.purgesnapshot, asset, heights[0], "unexpected")
            check_state()

        def purge(height, mode):
            if mode == "raw_pos":
                response = n.purgesnapshot(asset, height)
            elif mode == "raw_named":
                response = n.purgesnapshot(asset_name=asset, block_height=height)
            elif mode == "cli_pos":
                response = n.cli.purgesnapshot(asset, str(height))
            else:
                response = n.cli.purgesnapshot(asset_name=asset, block_height=str(height))
            assert_equal(response, {"name": asset, "height": height})
            expected_state[(asset, height)] = None
            check_state()

        case("arity_rejection_without_snapshot_change", invalid)
        for h, mode in zip(heights, ("raw_pos", "raw_named", "cli_pos", "cli_named")):
            case("purge_" + mode, lambda h=h, mode=mode: purge(h, mode))

        def persistence():
            self.restart_node(0)
            check_state()
            assert_equal(n.getsnapshot(other, heights[0]), snapshots[(other, heights[0])])

        case("snapshot_state_after_restart", persistence)
        print("SUMMARY " + json.dumps({"total": len(results), "passed": len(results)-len(failures),
                                       "failed": failures}), flush=True)
        assert_equal(failures, [])

if __name__ == '__main__':
    SnapshotPurgeTest().main()
