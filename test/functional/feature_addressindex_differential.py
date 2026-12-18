#!/usr/bin/env python3
# Copyright (c) 2026 The Ravencoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Address and spent index answers stay the same across a flush and a restart.

Every address-index and spent-index query is answered once before and once after a
forced full flush (gettxoutsetinfo), and once more after a restart, across RVN and
asset transfers, spends within one block, and reorgs that cross a flush. Reported
UTXOs are cross-checked with gettxout. Guards against index writes being held in
memory, as in v5.0.1-rc1.
"""
import json

from test_framework.test_framework import RavenTestFramework
from test_framework.util import assert_equal

ARGS = ["-addressindex", "-spentindex", "-txindex", "-assetindex", "-timestampindex"]


class AddressIndexDifferentialTest(RavenTestFramework):
    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True
        self.extra_args = [ARGS]

    def snapshot(self, node):
        snap = {}
        for a in self.addrs:
            q = {"addresses": [a]}
            snap["bal " + a] = node.getaddressbalance(q)
            snap["txids " + a] = sorted(node.getaddresstxids(q))
            d = node.getaddressdeltas(q)
            snap["deltas " + a] = sorted(json.dumps(x, sort_keys=True) for x in d)
            h = node.getblockcount()
            d2 = node.getaddressdeltas({"addresses": [a], "start": 1, "end": h})
            snap["deltas_range " + a] = sorted(json.dumps(x, sort_keys=True) for x in d2)
            for an in ["*", self.asset]:
                u = node.getaddressutxos({"addresses": [a], "assetName": an})
                snap["utxos %s %s" % (an, a)] = sorted(json.dumps(x, sort_keys=True) for x in u)
            u = node.getaddressutxos(q)
            snap["utxos RVN " + a] = sorted(json.dumps(x, sort_keys=True) for x in u)
            dd = node.getaddressdeltas({"addresses": [a], "assetName": self.asset})
            snap["deltas_asset " + a] = sorted(json.dumps(x, sort_keys=True) for x in dd)
        for (txid, n) in self.outpoints:
            try:
                snap["spent %s:%d" % (txid, n)] = node.getspentinfo({"txid": txid, "index": n})
            except Exception as e:
                snap["spent %s:%d" % (txid, n)] = "ERR"
        return snap

    def ground_truth(self, node, snap):
        bad = []
        for k, v in snap.items():
            if not k.startswith("utxos"):
                continue
            for row in v:
                r = json.loads(row)
                if node.gettxout(r["txid"], r["outputIndex"], False) is None:
                    bad.append((k, r["txid"], r["outputIndex"]))
        return bad

    def compare(self, label, a, b):
        diffs = [k for k in set(a) | set(b) if a.get(k) != b.get(k)]
        for k in diffs[:10]:
            self.log.error("%s DIFF %s\n pending=%s\n flushed=%s", label, k, a.get(k), b.get(k))
        assert_equal(diffs, [])

    def check(self, label):
        node = self.nodes[0]
        pending = self.snapshot(node)
        bad = self.ground_truth(node, pending)
        if bad:
            self.log.error("%s: index reports spent outputs as unspent: %s", label, bad[:5])
        assert_equal(bad, [])
        node.gettxoutsetinfo()  # FLUSH_STATE_ALWAYS
        flushed = self.snapshot(node)
        self.compare(label + " (pending vs flushed)", pending, flushed)
        self.log.info("%s: %d query results identical pending vs flushed", label, len(pending))
        return flushed

    def record(self, txid):
        tx = self.nodes[0].getrawtransaction(txid, True)
        for vout in tx["vout"]:
            self.outpoints.add((txid, vout["n"]))

    def activity(self, tag, n=6):
        node = self.nodes[0]
        for i in range(n):
            t = node.sendtoaddress(self.addrs[1 + i % 3], 1 + i)
            self.record(t)
        t = node.sendmany("", {self.addrs[1]: 2, self.addrs[2]: 3, self.addrs[3]: 4})
        self.record(t)
        # Chain of unconfirmed spends so outputs are created and spent in the same block.
        t = node.sendtoaddress(self.addrs[4], 100)
        self.record(t)
        t2 = node.sendtoaddress(self.addrs[1], 150)
        self.record(t2)
        try:
            t3 = node.transfer(self.asset, 5 + len(tag), self.addrs[2])[0]
            self.record(t3)
            t4 = node.transfer(self.asset, 1, self.addrs[4])[0]
            self.record(t4)
        except Exception as e:
            self.log.info("asset transfer skipped: %s", e)

    def run_test(self):
        node = self.nodes[0]
        self.addrs = [node.getnewaddress() for _ in range(5)]
        self.outpoints = set()
        self.asset = "AUDITASSET"
        node.generatetoaddress(1, self.addrs[0])
        node.generatetoaddress(431, self.addrs[0])
        itx = node.issue(self.asset, 1000)[0]
        self.record(itx)
        self.log.info("issued %s", itx)
        node.generatetoaddress(1, self.addrs[0])
        self.log.info("myassets: %s", node.listmyassets())
        self.addrs.append(node.getrawtransaction(itx, True)["vout"][-1]["scriptPubKey"]["addresses"][0])
        for b in range(1, 434):
            self.record(node.getblock(node.getblockhash(b))["tx"][0])

        self.activity("a")
        node.generatetoaddress(1, self.addrs[0])
        self.activity("bb")
        node.generatetoaddress(1, self.addrs[0])
        base = self.check("linear")

        # Flush is on disk now. Add more pending blocks on top.
        self.activity("ccc")
        h1 = node.generatetoaddress(1, self.addrs[0])[0]
        self.activity("dddd")
        node.generatetoaddress(2, self.addrs[0])
        self.check("pending-on-top")

        # Reorg out blocks some of which are on disk (flushed) and some pending.
        tip_before = node.getbestblockhash()
        fork_point = node.getblockhash(node.getblockcount() - 5)
        node.invalidateblock(node.getblockhash(node.getblockcount() - 4))
        self.check("after-invalidate")
        self.activity("eeeee")
        node.generatetoaddress(6, self.addrs[3])
        self.check("alt-branch")

        # Flip back to the original branch: re-adds rows, including ones erased earlier.
        alt_first = node.getblockhash(node.getblockcount() - 5)
        node.reconsiderblock(tip_before)
        node.invalidateblock(alt_first)
        assert_equal(node.getbestblockhash(), tip_before)
        self.check("flip-back")
        # Flip to alt and back again with NO flush in between (pending erase+add of the same rows).
        node.reconsiderblock(alt_first)
        assert node.getbestblockhash() != tip_before
        node.invalidateblock(alt_first)
        assert_equal(node.getbestblockhash(), tip_before)
        snap_pending = self.snapshot(node)
        bad = self.ground_truth(node, snap_pending)
        assert_equal(bad, [])
        self.stop_node(0)
        self.start_node(0, extra_args=ARGS)
        node = self.nodes[0]
        snap_restart = self.snapshot(node)
        self.compare("pending vs restart", snap_pending, snap_restart)
        info = node.getblockchaininfo()
        assert_equal(info["warnings"], "")
        self.log.info("restart: identical, no warnings")

        # Empty assetName: disk returns all assets; does the overlay agree?
        self.activity("ffffff")
        node.generatetoaddress(1, self.addrs[0])
        res_pending = {a: sorted(json.dumps(x, sort_keys=True) for x in node.getaddressdeltas({"addresses": [a], "assetName": ""})) for a in self.addrs}
        node.gettxoutsetinfo()
        res_flushed = {a: sorted(json.dumps(x, sort_keys=True) for x in node.getaddressdeltas({"addresses": [a], "assetName": ""})) for a in self.addrs}
        self.empty_asset_mismatch = [a for a in self.addrs if res_pending[a] != res_flushed[a]]
        for a in self.empty_asset_mismatch:
            self.log.error("assetName \"\" %s: %d rows before the flush, %d after", a, len(res_pending[a]), len(res_flushed[a]))
        assert_equal(self.empty_asset_mismatch, [])


if __name__ == '__main__':
    AddressIndexDifferentialTest().main()
