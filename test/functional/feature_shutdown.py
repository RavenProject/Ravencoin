#!/usr/bin/env python3
# Copyright (c) 2018 The Bitcoin Core developers
# Copyright (c) 2017-2020 The Raven Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.

"""Test that shutdown delivers the stop reply and an active longpoll reply."""

from concurrent.futures import ThreadPoolExecutor
from test_framework.test_framework import RavenTestFramework
from test_framework.util import assert_equal, get_rpc_proxy, wait_until


class ShutdownTest(RavenTestFramework):

    def set_test_params(self):
        self.setup_clean_chain = True
        self.num_nodes = 1

    def add_options(self, parser):
        parser.add_option("--shutdown-delay", type="int", default=None,
                          help="Run just one stop variant (milliseconds; 0 for no argument)")

    def check_shutdown(self, delay):
        node = self.nodes[0]
        tip = node.getbestblockhash()
        height = node.getblockcount()
        longpoll = get_rpc_proxy(node.url, 0, timeout=15, coverage_dir=node.coverage_dir)
        longpoll.getblockcount()
        with ThreadPoolExecutor(max_workers=1) as executor:
            future = executor.submit(longpoll.waitfornewblock, 5000)
            wait_until(lambda: any(command['method'] == 'waitfornewblock'
                                   for command in node.getrpcinfo()['active_commands']),
                       timeout=10, err_msg="wait for active waitfornewblock")
            self.log.info("Testing stop with delay %d ms", delay)
            result = node.stop(delay) if delay else node.stop()
            assert_equal(result, "Raven server stopping")
            # Propagate background RPC exceptions instead of letting a thread
            # traceback pass unnoticed; check the full returned chain tip.
            assert_equal(future.result(timeout=10), {'hash': tip, 'height': height})
            node.wait_until_stopped()

    def run_test(self):
        delays = [0, 1000] if self.options.shutdown_delay is None else [self.options.shutdown_delay]
        for i, delay in enumerate(delays):
            if i:
                self.start_node(0)
            self.check_shutdown(delay)


if __name__ == '__main__':
    ShutdownTest().main()
