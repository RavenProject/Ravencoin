#!/usr/bin/env python3
# Copyright (c) 2026 The Ravencoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.

"""FINDING-209: a crash after the coin flush must not leave a silent address index.

The coin flush is certified only after the asset database. Crashing in between
makes the next start rebuild the chainstate from the blocks. That replay
rewrites the address index, so a query returns the same balance the coins pay.
"""

import os

from test_framework.test_framework import RavenTestFramework
from test_framework.util import assert_equal


class AddressIndexFlushTest(RavenTestFramework):
    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True
        self.extra_args = [["-addressindex"]]

    def crash_stop(self, node):
        try:
            node.stop()
        except Exception as err:
            self.log.debug("stop raised during the injected crash: %s", err)
        node.wait_until_stopped()

    def run_test(self):
        node = self.nodes[0]
        address = node.getnewaddress()
        node.generatetoaddress(1, address)
        one_block = node.getaddressbalance({"addresses": [address]})["balance"]
        assert one_block > 0
        self.stop_node(0)

        self.start_node(0, extra_args=["-addressindex", "-dbcrashaftercoinsflushheight=2"])
        node = self.nodes[0]
        assert_equal(node.getaddressbalance({"addresses": [address]})["balance"], one_block)
        try:
            node.generatetoaddress(1, address)
        except Exception as err:
            self.log.info("generate ended with %s", err)
        if node.process is not None and node.process.poll() is None:
            assert_equal(node.getblockcount(), 2)
            self.crash_stop(node)
        else:
            node.wait_until_stopped()

        log_path = os.path.join(node.datadir, "regtest", "debug.log")
        with open(log_path, encoding="utf-8") as log_file:
            log_text = log_file.read()
        assert "Simulating a crash after the coins flush" in log_text

        self.start_node(0, extra_args=["-addressindex"])
        node = self.nodes[0]
        assert_equal(node.getblockcount(), 2)
        # Both coinbases pay the same address. A stale or doubled index fails this.
        assert_equal(node.getaddressbalance({"addresses": [address]})["balance"], one_block * 2)


if __name__ == '__main__':
    AddressIndexFlushTest().main()
