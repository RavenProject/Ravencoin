#!/usr/bin/env python3
# Copyright (c) 2026 The Ravencoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Address and spent index after a reorg and a crash (v5.0.1-rc1 regression).

1. Mine block X (height h+1) paying a fresh address A; flush so X's index rows are on disk.
2. invalidateblock X: the tip returns to h.
3. Force a flush at height h with -dbcrashaftercoinsflushheight=h: crash right after the
   coin flush.
4. Restart. X is not in the active chain, so A must hold nothing, and no UTXO the
   index reports may be missing from the coin set. v5.0.1-rc1 reported 5,000 RVN here.
"""
import os

from test_framework.test_framework import RavenTestFramework
from test_framework.util import assert_equal

ARGS = ["-addressindex", "-spentindex", "-txindex"]


class AddressIndexOrphanRowsTest(RavenTestFramework):
    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True
        self.extra_args = [ARGS + ["-dbcrashaftercoinsflushheight=125"]]

    def run_test(self):
        node = self.nodes[0]
        node.generate(125)
        h = node.getblockcount()
        assert_equal(h, 125)
        victim = node.getnewaddress()
        x = node.generatetoaddress(1, victim)[0]
        node.gettxoutsetinfo()  # flush at h+1: X's index rows are now on disk
        self.log.info("before: balance(A)=%s utxos=%d", node.getaddressbalance({"addresses": [victim]})["balance"],
                      len(node.getaddressutxos({"addresses": [victim]})))

        node.invalidateblock(x)
        assert_equal(node.getblockcount(), h)
        pending_view = node.getaddressbalance({"addresses": [victim]})["balance"]
        self.log.info("after invalidate (pending erase): balance(A)=%s", pending_view)
        assert_equal(pending_view, 0)
        try:
            node.gettxoutsetinfo()  # flush at h -> injected crash after the coin flush
        except Exception as e:
            self.log.info("flush ended: %s", type(e).__name__)
        try:
            self.nodes[0].wait_until_stopped()
        except Exception:
            pass
        log = open(os.path.join(self.nodes[0].datadir, "regtest", "debug.log"), encoding="utf-8").read()
        assert "Simulating a crash after the coins flush" in log, "crash hook did not fire"

        self.start_node(0, extra_args=ARGS)
        node = self.nodes[0]
        tip_ok = node.getbestblockhash() != x
        bal = node.getaddressbalance({"addresses": [victim]})
        utxos = node.getaddressutxos({"addresses": [victim]})
        deltas = node.getaddressdeltas({"addresses": [victim]})
        phantom = [u for u in utxos if node.gettxout(u["txid"], u["outputIndex"], False) is None]
        warn = node.getblockchaininfo()["warnings"]
        self.log.info("RESULT tip=%d (X active: %s) balance(A)=%s received=%s utxos=%d phantom_utxos=%d deltas=%d warnings=%r",
                      node.getblockcount(), not tip_ok, bal["balance"], bal["received"], len(utxos), len(phantom), len(deltas), warn)
        assert node.getbestblockhash() != x, "the invalidated block came back as the tip"
        assert_equal(bal["balance"], 0)
        assert_equal(bal["received"], 0)
        assert_equal(utxos, [])
        assert_equal(phantom, [])
        assert_equal(deltas, [])


if __name__ == '__main__':
    AddressIndexOrphanRowsTest().main()
