#!/usr/bin/env python3
# Copyright (c) 2026 The Raven Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.

"""Regression test for asset RPC named argument conversion and dispatch."""
import json
from test_framework.test_framework import RavenTestFramework
from test_framework.util import assert_equal

class AssetNamedArgumentsTest(RavenTestFramework):
    def set_test_params(self):
        self.setup_clean_chain = True
        self.num_nodes = 1
        self.extra_args = [['-assetindex']]

    def run_test(self):
        n = self.nodes[0]
        n.generate(432)
        assert_equal(n.getblockchaininfo()['bip9_softforks']['assets']['status'], 'active')
        assert_equal(n.getblockchaininfo()['bip9_softforks']['messaging_restricted']['status'], 'active')
        address = n.getnewaddress()
        change = n.getnewaddress()
        n.issue("NAMEDPROBE", 100, address)
        n.generate(1)
        assert_equal(n.getassetdata("NAMEDPROBE")["amount"], 100)
        failures = []
        results = []

        def case(name, fn):
            try:
                fn()
            except Exception as exc:
                detail = getattr(exc, 'output', None) or str(exc)
                failures.append(name)
                row = {"case": name, "pass": False, "detail": detail}
            else:
                row = {"case": name, "pass": True}
            results.append(row)
            print("CASE " + json.dumps(row), flush=True)

        def check_count(method, key, value, expected):
            rpc = getattr(n, method)
            cli = getattr(n.cli, method)
            assert_equal(rpc(value, True), expected)
            assert_equal(rpc(**{key: value, "onlytotal": True}), expected)
            assert_equal(cli(value, "true"), expected)
            assert_equal(cli(**{key: value, "onlytotal": "true"}), expected)

        def check_map(method, key, value):
            rpc = getattr(n, method)
            cli = getattr(n.cli, method)
            expected = rpc(value, False)
            assert isinstance(expected, dict) and expected
            assert_equal(cli(**{key: value, "onlytotal": "false"}), expected)

        case("listaddressesbyasset_onlytotal_true", lambda: check_count("listaddressesbyasset", "asset_name", "NAMEDPROBE", 1))
        case("listaddressesbyasset_onlytotal_false", lambda: check_map("listaddressesbyasset", "asset_name", "NAMEDPROBE"))
        expected_count = len(n.listassetbalancesbyaddress(address))
        assert expected_count > 0
        case("listassetbalancesbyaddress_onlytotal_true", lambda: check_count("listassetbalancesbyaddress", "address", address, expected_count))
        case("listassetbalancesbyaddress_onlytotal_false", lambda: check_map("listassetbalancesbyaddress", "address", address))

        def reissue_case(base, restricted, mode, full=True):
            n.issue(base, 100, address)
            n.generate(1)
            asset = base
            if restricted:
                asset = "$" + base
                n.issuerestrictedasset(asset, 100, "true", address)
                n.generate(1)
            method = "reissuerestrictedasset" if restricted else "reissue"
            args = {"asset_name": asset, "qty": 5, "to_address": address}
            if full:
                if restricted:
                    args.update(change_verifier=False, new_verifier="")
                args.update(change_address=change, new_units=2, reissuable=True)
                # The root reissue positional order differs from restricted reissue.
                if not restricted:
                    args = {"asset_name": asset, "qty": 5, "to_address": address,
                            "change_address": change, "reissuable": True, "new_units": 2}
            before = set(n.getrawmempool())
            try:
                if mode == "raw_named":
                    txids = getattr(n, method)(**args)
                elif mode == "raw_positional":
                    txids = getattr(n, method)(*args.values())
                else:
                    cli_args = {k: str(v).lower() if isinstance(v, bool) else str(v) for k, v in args.items()}
                    if mode == "cli_positional":
                        txids = getattr(n.cli, method)(*cli_args.values())
                    else:
                        txids = getattr(n.cli, method)(**cli_args)
            except Exception:
                assert_equal(set(n.getrawmempool()), before)
                assert_equal(n.getassetdata(asset)["amount"], 100)
                raise
            assert_equal(len(txids[0]), 64)
            n.generate(1)
            data = n.getassetdata(asset)
            assert_equal(data["amount"], 105)
            assert_equal(data["units"], 2 if full else 0)
            if restricted:
                assert_equal(n.getverifierstring(asset), "true")

        case("root_reissue_raw_named_control", lambda: reissue_case("ROOTRAWNAMED", False, "raw_named"))
        case("root_reissue_cli_positional_control", lambda: reissue_case("ROOTCLIPOSITIONAL", False, "cli_positional"))
        case("root_reissue_cli_named_units", lambda: reissue_case("ROOTCLINAMED", False, "cli_named"))
        case("restricted_reissue_raw_positional_control", lambda: reissue_case("RESTRAWPOS", True, "raw_positional"))
        case("restricted_reissue_cli_positional_control", lambda: reissue_case("RESTCLIPOS", True, "cli_positional"))
        case("restricted_reissue_raw_named_required", lambda: reissue_case("RESTRAWMIN", True, "raw_named", False))
        case("restricted_reissue_raw_named_full", lambda: reissue_case("RESTRAWFULL", True, "raw_named"))
        case("restricted_reissue_cli_named_required", lambda: reissue_case("RESTCLIMIN", True, "cli_named", False))
        case("restricted_reissue_cli_named_full", lambda: reissue_case("RESTCLIFULL", True, "cli_named"))
        print("SUMMARY " + json.dumps({"total": len(results), "passed": len(results)-len(failures), "failed": failures}), flush=True)
        assert_equal(failures, [])

if __name__ == '__main__':
    AssetNamedArgumentsTest().main()
