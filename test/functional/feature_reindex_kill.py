#!/usr/bin/env python3
# Copyright (c) 2026 The Raven Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.

"""A kill after "Reindexing finished" must come back at the same tip.

The block index is wiped at the start of -reindex and rebuilt in memory.
The reindex flag has to stay set until that index is flushed, or a kill
once the log line is printed restarts at height 0.
"""

import os

from test_framework.test_framework import RavenTestFramework
from test_framework.util import assert_equal, wait_until


class ReindexKillTest(RavenTestFramework):
    def set_test_params(self):
        self.setup_clean_chain = True
        self.num_nodes = 1

    def kill_node(self):
        node = self.nodes[0]
        node.process.kill()
        node.process.wait(60)
        node.running = False
        node.process = None
        node.rpc_connected = False
        node.rpc = None
        node.url = None

    def run_test(self):
        node = self.nodes[0]
        node.generatetoaddress(30, node.getnewaddress())
        height = node.getblockcount()
        tip = node.getbestblockhash()
        self.stop_node(0)

        self.start_node(0, extra_args=["-reindex"])
        debug_log = os.path.join(node.datadir, "regtest", "debug.log")

        def reindex_finished():
            with open(debug_log, encoding="utf-8") as log:
                return "Reindexing finished\n" in log.read()

        wait_until(reindex_finished, timeout=180, err_msg="reindex did not finish")
        self.kill_node()

        self.start_node(0)
        assert_equal(node.getblockcount(), height)
        assert_equal(node.getbestblockhash(), tip)


if __name__ == "__main__":
    ReindexKillTest().main()
