#!/usr/bin/env python3
# Copyright (c) 2026 The Raven Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.

"""RIP-25 native P2AH (witness v4): roots, chains and assets held by a P2AH.

A P2AH spends by moving its committed owner tokens. Chains must end at a
protected owner token at a PQ key or PQ script, so classical keys can't
authorize anything once the PQ rules are active.
"""

from decimal import Decimal

from test_framework.test_framework import RavenTestFramework
from test_framework.util import assert_equal, assert_raises_rpc_error

ACTIVATION_ARGS = ['-assetindex', '-fallbackfee=0.0001',
                   '-vbparams=pq_assets:0:999999999999']
# OP_1 OP_4 <20-byte holder id> ...: an asset held by a P2AH
HELD_BY_P2AH = '5154'


class P2AHChainsTest(RavenTestFramework):
    def set_test_params(self):
        self.setup_clean_chain = True
        self.num_nodes = 2
        self.extra_args = [ACTIVATION_ARGS] * 2

    def mine(self, count=1):
        self.nodes[0].generate(count)
        self.sync_all()

    def fund(self, address, amount=10):
        self.nodes[0].sendtoaddress(address, amount)
        self.mine()

    def issue_root(self, name):
        """Issue an asset whose owner token sits at a funded PQ key."""
        node = self.nodes[0]
        holder = node.getnewpqassetaddress()
        node.issue(name, 1000, holder)
        self.mine()
        self.fund(holder.split('|')[1])
        return holder

    def asset_outputs(self, txid):
        tx = self.nodes[0].getrawtransaction(txid, True)
        return {out['scriptPubKey']['asset']['name']: out['scriptPubKey']['hex']
                for out in tx['vout'] if 'asset' in out['scriptPubKey']}

    def run_test(self):
        node = self.nodes[0]
        self.legacy_owner = node.getnewaddress()
        # Before the PQ rules apply the wallet still builds a P2AH from any owner
        # name; afterwards it refuses a classical one, so build it now
        self.legacy_p2ah = node.addassetauthaddress(1, ['LEGACYROOT!'])['address']
        self.mine(861)
        # A classical owner token, created before the PQ rules
        node.issue('LEGACYROOT', 1000, self.legacy_owner)
        self.mine(10)
        info = node.getblockchaininfo()['bip9_softforks']
        assert_equal(info['pq_assets']['status'], 'active')
        assert_equal(info['assetauth']['status'], 'active')

        self.test_address_form()
        self.test_single_level()
        self.test_legacy_root_refused()
        self.test_n_of_m()
        self.test_three_level_chain()
        self.test_script_root()
        self.test_assets_held_by_p2ah()
        self.test_restart_and_wrong_wallet()

    def test_address_form(self):
        self.log.info('P2AH addresses are bech32m v4 over a 256-bit hash')
        node = self.nodes[0]
        self.issue_root('FORMROOT')
        result = node.createassetauthaddress(1, ['FORMROOT!'])
        assert_equal(len(result['hash']), 64)
        info = node.validateaddress(result['address'])
        assert_equal(info['isvalid'], True)
        assert_equal(info['isassetauth'], True)
        assert info['scriptPubKey'].startswith('5420'), info['scriptPubKey']
        assert_equal(node.createassetauthaddress(1, ['FORMROOT!'])['address'], result['address'])

    def test_single_level(self):
        self.log.info('1-of-1 under a PQ key root')
        node, peer = self.nodes
        self.issue_root('ONEROOT')
        address = node.addassetauthaddress(1, ['ONEROOT!'])['address']
        self.fund(address, 30)
        assert_equal(len(node.listassetauthutxos(address)), 1)

        dest = peer.getnewpqaddress()
        spend = node.spendassetauth(address, {dest: 12})
        assert_equal(spend['owner_assets_moved'], ['ONEROOT!'])
        verify = node.verifyassetauth(node.getrawtransaction(spend['txid']))
        assert_equal(verify['valid'], True)
        self.sync_all()
        self.mine()
        assert_equal(peer.getreceivedbyaddress(dest), Decimal(12))
        # The owner token comes back in protected form and can authorize again
        assert_equal(node.listmyassets('ONEROOT!')['ONEROOT!'], 1)
        assert self.asset_outputs(spend['txid'])['ONEROOT!'].startswith('5151')
        node.spendassetauth(address, {peer.getnewpqaddress(): 1})
        self.sync_all()
        self.mine()

    def test_legacy_root_refused(self):
        self.log.info('A classical owner token cannot authorize a P2AH')
        node = self.nodes[0]
        assert_raises_rpc_error(-8, 'does not trace back to a PQ-anchored owner',
                                node.addassetauthaddress, 1, ['LEGACYROOT!'])
        address = self.legacy_p2ah
        self.fund(address)
        assert_raises_rpc_error(-4, '', node.spendassetauth, address,
                                {self.nodes[1].getnewpqaddress(): 1})
        assert_equal(len(node.listassetauthutxos(address)), 1)

    def test_n_of_m(self):
        self.log.info('2-of-3: one owner token is not enough, two are')
        node, peer = self.nodes
        holder_a = self.issue_root('NOMA')
        holder_b = self.issue_root('NOMB')
        holder_c = self.issue_root('NOMC')
        address = node.addassetauthaddress(2, ['NOMA!', 'NOMB!', 'NOMC!'])['address']
        self.fund(address)

        # Move B! and C! to the other wallet, leaving this one with only A!
        away = peer.getnewpqassetaddress()
        self.fund(holder_b.split('|')[1])
        node.transfer('NOMB!', 1, away)
        self.mine()
        self.fund(holder_c.split('|')[1])
        node.transfer('NOMC!', 1, away)
        self.sync_all()
        self.mine()
        self.fund(holder_a.split('|')[1])
        assert_raises_rpc_error(-4, '', node.spendassetauth, address,
                                {peer.getnewpqaddress(): 1})

        # Return B! and the spend goes through
        self.fund(away.split('|')[1])
        back = node.getnewpqassetaddress()
        self.sync_all()
        peer.transfer('NOMB!', 1, back)
        self.sync_all()
        self.mine()
        # Refresh both roots' anchors in one transaction, so neither spends the other
        node.sendmany('', {back.split('|')[1]: 2, holder_a.split('|')[1]: 2})
        self.mine()
        spend = node.spendassetauth(address, {peer.getnewpqaddress(): 1})
        assert_equal(sorted(spend['owner_assets_moved']), ['NOMA!', 'NOMB!'])
        self.sync_all()
        self.mine()

    def test_three_level_chain(self):
        self.log.info('Three-level chain: P2AH(C!) <- P2AH(B!) holds C! <- P2AH(A!) holds B! <- key holds A!')
        node, peer = self.nodes
        root_holder = self.issue_root('CHAINA')
        holder = node.getnewpqassetaddress()
        node.issue('CHAINB', 10, holder)
        node.issue('CHAINC', 10, holder)
        self.mine()
        self.fund(holder.split('|')[1])

        p2ah_a = node.addassetauthaddress(1, ['CHAINA!'])['address']
        p2ah_b = node.addassetauthaddress(1, ['CHAINB!'])['address']
        p2ah_c = node.addassetauthaddress(1, ['CHAINC!'])['address']

        # Hold B! at P2AH(A!) and C! at P2AH(B!)
        node.transfer('CHAINB!', 1, p2ah_a)
        self.mine()
        self.fund(holder.split('|')[1])
        node.transfer('CHAINC!', 1, p2ah_b)
        self.mine()
        # Fund the spend and the root anchor together, so the send can't take the anchor
        node.sendmany('', {p2ah_c: 10, root_holder.split('|')[1]: 2})
        self.mine()

        spend = node.spendassetauth(p2ah_c, {peer.getnewpqaddress(): 2})
        assert_equal(sorted(spend['owner_assets_moved']), ['CHAINA!', 'CHAINB!', 'CHAINC!'])
        outputs = self.asset_outputs(spend['txid'])
        # Chained tokens return to the P2AH that held them, the root to its key
        assert outputs['CHAINB!'].startswith(HELD_BY_P2AH), outputs
        assert outputs['CHAINC!'].startswith(HELD_BY_P2AH), outputs
        assert outputs['CHAINA!'].startswith('5151'), outputs
        self.sync_all()
        self.mine()
        # The chain still works after it has been used
        node.sendmany('', {p2ah_c: 10, root_holder.split('|')[1]: 2})
        self.mine()
        node.spendassetauth(p2ah_c, {peer.getnewpqaddress(): 1})
        self.sync_all()
        self.mine()

    def test_script_root(self):
        self.log.info('A script-held owner token is a valid root')
        node, peer = self.nodes
        script = node.addpqmultisigaddress(1, [node.getnewpqaddress()])
        assert_equal(script['ismine'], True)
        node.issue('SCRIPTROOT', 10, script['asset_destination'])
        self.mine()
        # Anchor the PQ script, so the owner token there can be named by a P2AH
        self.fund(script['address'], 2)
        address = node.addassetauthaddress(1, ['SCRIPTROOT!'])['address']
        node.sendmany('', {address: 10, script['address']: 2})
        self.mine()
        spend = node.spendassetauth(address, {peer.getnewpqaddress(): 1})
        assert_equal(spend['owner_assets_moved'], ['SCRIPTROOT!'])
        assert self.asset_outputs(spend['txid'])['SCRIPTROOT!'].startswith('5153')
        self.sync_all()
        self.mine()

    def test_assets_held_by_p2ah(self):
        self.log.info('Assets held by a P2AH move with its owner tokens, change stays')
        node, peer = self.nodes
        holder = self.issue_root('VAULTKEY')
        address = node.addassetauthaddress(1, ['VAULTKEY!'])['address']
        vaulted_holder = node.getnewpqassetaddress()
        node.issue('VAULTED', 500, vaulted_holder)
        self.mine()
        self.fund(vaulted_holder.split('|')[1])
        node.transfer('VAULTED', 200, address)
        self.mine()
        utxos = node.listassetauthutxos(address)
        assert_equal(len(utxos), 1)
        assert_equal(utxos[0]['asset']['name'], 'VAULTED')
        # Not spendable through normal coin selection
        assert_equal(node.listmyassets('VAULTED')['VAULTED'], 300)
        node.sendmany('', {address: 10, holder.split('|')[1]: 2})
        self.mine()

        recipient = peer.getnewpqassetaddress()
        spend = node.spendassetauth(address, {recipient: {'transfer': {'VAULTED': 80}}})
        tx = node.getrawtransaction(spend['txid'], True)
        amounts = sorted((out['scriptPubKey']['asset']['amount'], out['scriptPubKey']['hex'][:4])
                         for out in tx['vout']
                         if out['scriptPubKey'].get('asset', {}).get('name') == 'VAULTED')
        assert_equal(amounts, [(Decimal(80), '5151'), (Decimal(120), HELD_BY_P2AH)])
        self.sync_all()
        self.mine()
        assert_equal(peer.listmyassets('VAULTED')['VAULTED'], 80)

        self.log.info('A classical address cannot receive assets from a P2AH')
        node.sendmany('', {address: 10, holder.split('|')[1]: 2})
        self.mine()
        assert_raises_rpc_error(-5, 'protected asset destination', node.spendassetauth, address,
                                {peer.getnewaddress(): {'transfer': {'VAULTED': 1}}})

    def test_restart_and_wrong_wallet(self):
        self.log.info('Preimages survive a restart; a wallet without them cannot spend')
        node, peer = self.nodes
        self.issue_root('KEEPROOT')
        address = node.addassetauthaddress(1, ['KEEPROOT!'])['address']
        self.fund(address)
        assert_raises_rpc_error(-4, 'Preimage not found', peer.spendassetauth, address, {peer.getnewpqaddress(): 1})
        self.stop_node(0)
        self.start_node(0, ACTIVATION_ARGS)
        node = self.nodes[0]
        assert_equal(len(node.listassetauthutxos(address)), 1)
        assert_equal(node.getassetauthinfo(address)['known'], True)


if __name__ == '__main__':
    P2AHChainsTest().main()
