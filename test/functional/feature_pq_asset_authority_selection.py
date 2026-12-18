#!/usr/bin/env python3
# Copyright (c) 2026 The Raven Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.

"""Select an authority outpoint whose PQ address can sign when other copies exist.

A qualifier is split between two PQ holders A and B. Under the pin rule both
holders receive a pin with their part (src/consensus/pqanchorbind.h), so the
case where B cannot sign is made by locking B's pin: the wallet must then pick
A's authority (signed by ordinary RVN at A), never B's, and must refuse rather
than fall back to B when A's RVN is unavailable too. An explicit return to B
still spends A's authority and pays B a new pin.
"""

from decimal import Decimal

from test_framework.mininode import CTransaction, from_hex
from test_framework.test_framework import RavenTestFramework
from test_framework.util import assert_equal, assert_raises_rpc_error


ASSET_OPCODE = 0xc0


class PQAssetAuthoritySelectionTest(RavenTestFramework):
    def set_test_params(self):
        self.setup_clean_chain = True
        self.num_nodes = 1
        self.extra_args = [['-assetindex', '-vbparams=pq_assets:0:999999999999']]

    @staticmethod
    def spent(transaction):
        return {(format(txin.prevout.hash, '064x'), txin.prevout.n) for txin in transaction.vin}

    @staticmethod
    def rvn_outpoints(transaction, txid, script):
        return [(txid, n) for n, out in enumerate(transaction.vout) if out.scriptPubKey == script]

    @staticmethod
    def program(node, address):
        script = bytes.fromhex(node.validateaddress(address)['scriptPubKey'])
        assert_equal(script[:2], b'\x52\x20')
        return script[2:]

    @staticmethod
    def asset_outpoint(transaction, txid, program):
        matches = [index for index, output in enumerate(transaction.vout)
                   if len(output.scriptPubKey) > 57 and
                   output.scriptPubKey[25] == ASSET_OPCODE and
                   output.scriptPubKey[-32:] == program]
        assert_equal(len(matches), 1)
        return (txid, matches[0])

    def run_test(self):
        node = self.nodes[0]
        node.generate(863)
        forks = node.getblockchaininfo()['bip9_softforks']
        assert_equal(forks['pq_assets']['status'], 'active')
        assert_equal(forks['transfer_script']['status'], 'active')

        descriptor_a = node.getnewpqassetaddress()
        descriptor_b = node.getnewpqassetaddress()
        _, native_a = descriptor_a.split('|')
        _, native_b = descriptor_b.split('|')
        program_a = self.program(node, native_a)
        program_b = self.program(node, native_b)
        script_a = bytes.fromhex(node.validateaddress(native_a)['scriptPubKey'])
        script_b = bytes.fromhex(node.validateaddress(native_b)['scriptPubKey'])
        qualifier = '#PQAUTHSELECT'

        # The issue pays A its pin (the only RVN output to A).
        issue_txid = node.issuequalifierasset(qualifier, 2, descriptor_a)[0]
        node.generate(1)
        issue = from_hex(CTransaction(), node.getrawtransaction(issue_txid))
        pin_a = self.rvn_outpoints(issue, issue_txid, script_a)
        assert_equal(len(pin_a), 1)
        assert_equal(issue.vout[pin_a[0][1]].nValue, 1)
        # Ordinary RVN at A; the wallet prefers it over the pin as A's signer.
        node.sendtoaddress(native_a, Decimal('1'))
        node.generate(1)

        # The split writes B before the change back to A. Both get a pin.
        split_txid = node.transferfromaddress(
            qualifier, descriptor_a, 1, descriptor_b, '', 0, '', descriptor_a)[0]
        split = from_hex(CTransaction(), node.getrawtransaction(split_txid))
        assert pin_a[0] not in self.spent(split)
        outpoint_a = self.asset_outpoint(split, split_txid, program_a)
        outpoint_b = self.asset_outpoint(split, split_txid, program_b)
        assert outpoint_b[1] < outpoint_a[1]
        pins_b = self.rvn_outpoints(split, split_txid, script_b)
        assert_equal(len(pins_b), 1)
        assert_equal(split.vout[pins_b[0][1]].nValue, 1)
        rvn_a = self.rvn_outpoints(split, split_txid, script_a)
        # A's new pin first, then the 1 RVN signer returned in full
        assert_equal([split.vout[n].nValue for _, n in rvn_a], [1, 100000000])
        node.generate(1)
        assert_equal(node.listmyassets(qualifier, True)[qualifier]['balance'], 2)

        # B's pin is the only RVN that could sign for B's authority. Lock it:
        # B's authority then has no signer and must not be chosen.
        lock_b = [{'txid': t, 'vout': n} for t, n in pins_b]
        assert_equal(node.lockunspent(False, lock_b), True)

        coins_a = {(coin['txid'], coin['vout']) for coin in node.listunspent()
                   if coin['scriptPubKey'] == script_a.hex()}
        # The issue pin (its batch is gone: ordinary RVN now) plus the split's two outputs
        assert_equal(coins_a, set(pin_a) | set(rvn_a))
        first_target = node.getnewaddress()
        tag_txid = node.addtagtoaddress(qualifier, first_target)[0]
        tag = from_hex(CTransaction(), node.getrawtransaction(tag_txid))
        spent = self.spent(tag)
        assert outpoint_a in spent
        assert outpoint_b not in spent
        assert spent & coins_a
        assert not spent & set(pins_b)
        returned = self.asset_outpoint(tag, tag_txid, program_a)
        assert returned[0] == tag_txid
        node.generate(1)
        assert_equal(node.listtagsforaddress(first_target), [qualifier])

        # With every RVN coin at A unavailable too, B's authority must not be
        # chosen as a fallback.
        refreshed_a = [{'txid': coin['txid'], 'vout': coin['vout']}
                       for coin in node.listunspent()
                       if coin['scriptPubKey'] == script_a.hex()]
        assert refreshed_a
        assert_equal(node.lockunspent(False, refreshed_a), True)
        second_target = node.getnewaddress()
        assert_raises_rpc_error(-4, 'funded matching PQ anchor',
                                node.addtagtoaddress, qualifier, second_target)
        assert_equal(node.lockunspent(True, refreshed_a), True)

        # An explicit return to B is allowed, while the authority input and
        # its signature still come from A. B gets a new pin with it.
        explicit_txid = node.addtagtoaddress(
            qualifier, second_target, descriptor_b)[0]
        explicit = from_hex(CTransaction(), node.getrawtransaction(explicit_txid))
        explicit_spent = self.spent(explicit)
        assert returned in explicit_spent
        assert outpoint_b not in explicit_spent
        self.asset_outpoint(explicit, explicit_txid, program_b)
        assert_equal([explicit.vout[n].nValue for _, n in
                      self.rvn_outpoints(explicit, explicit_txid, script_b)], [1])
        node.generate(1)
        assert_equal(node.listmyassets(qualifier, True)[qualifier]['balance'], 2)
        assert_equal(node.lockunspent(True, lock_b), True)


if __name__ == '__main__':
    PQAssetAuthoritySelectionTest().main()
