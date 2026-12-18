#!/usr/bin/env python3
# Regression tests for the P2AH review fixes:
#   T1 owner-token cycles can't be built (wallet and consensus refuse), and the
#      resolver still works on the acyclic chain next to them (no node crash)
#   T2 third-party inbound transfers reach the watching wallet and are spendable
#   T3 typed null-data tags/freeze on P2AH addresses (restricted integration)
#   T4 address-index type 3 (direct + asset-carrying P2AH), incl. reorg symmetry
#
# RIP-25 model: P2AH is native witness v4, assets go to protected destinations
# and authorization must root at a protected owner token at a PQ key or script.
from decimal import Decimal

from test_framework.messages import CTransaction, CTxOut, from_hex
from test_framework.rip25 import push
from test_framework.test_framework import RavenTestFramework
from test_framework.util import assert_equal, assert_raises_rpc_error

ACTIVATION_ARGS = ['-assetindex', '-addressindex', '-fallbackfee=0.0001',
                   '-vbparams=pq_assets:0:999999999999']


class AssetAuthFixesTest(RavenTestFramework):
    def set_test_params(self):
        self.setup_clean_chain = True
        self.num_nodes = 3
        self.extra_args = [ACTIVATION_ARGS] * 3
        self.holders = {}

    def mine(self, count=1):
        self.nodes[0].generate(count)
        self.sync_all()

    def issue_root(self, name, quantity=100):
        """Issue an asset whose owner token sits at a PQ key of node 0. The wallet's issue
        pays the anchor to that key with the asset: a P2AH can only be built from owners
        at an anchored PQ program. The 2 RVN sent afterwards is ordinary."""
        holder = self.nodes[0].getnewpqassetaddress()
        self.nodes[0].issue(name, quantity, holder)
        self.mine()
        self.nodes[0].sendtoaddress(holder.split('|')[1], 2)
        self.mine()
        self.holders[name] = holder
        self.holders[name + '!'] = holder
        return holder

    def fund_anchors(self, *assets):
        """Fund PQ holder anchors in one transaction, right before use: ordinary
        sends can spend anchors."""
        self.nodes[0].sendmany('', {self.holders[asset].split('|')[1]: 2 for asset in assets})
        self.mine()

    def activate(self):
        n0 = self.nodes[0]
        n0.generate(870)
        self.sync_all()
        info = n0.getblockchaininfo()
        assert_equal("active", info['bip9_softforks']['assets']['status'])
        assert_equal("active", info['bip9_softforks']['assetauth']['status'])
        assert_equal("active", info['bip9_softforks']['pq_assets']['status'])
        for i in (1, 2):
            n0.sendtoaddress(self.nodes[i].getnewaddress(), 6000)
        n0.generate(10)
        self.sync_all()

    def hand_move_owner_to_p2ah(self, owner, p2ah):
        """Move an owner token from its PQ holder into a P2AH by hand, revealing
        the P2AH's preimage in an auth-chain carrier, so consensus judges it."""
        n0 = self.nodes[0]
        outpoint = n0.listmyassets(owner, True)[owner]['outpoints'][0]
        pq = self.holders[owner].split('|')[1]
        # A fresh ordinary RVN coin at the holder pays the funded-input rule. The holder's
        # anchor (set by the issue) stays put: spending it while the asset stays there
        # would need it written back.
        txid = n0.sendtoaddress(pq, 2)
        self.mine()
        anchor = [u for u in n0.listunspent(1, 9999999, [pq]) if u['txid'] == txid][0]
        raw = n0.createrawtransaction(
            [{'txid': outpoint['txid'], 'vout': outpoint['vout']},
             {'txid': anchor['txid'], 'vout': anchor['vout']}],
            {p2ah['address']: {'transfer': {owner: 1}},
             n0.getnewaddress(): anchor['amount'] - Decimal('0.1')})
        tx = from_hex(CTransaction(), raw)
        # OP_RETURN OP_4 <preimage>: the carrier the wallet appends itself
        tx.vout.append(CTxOut(0, bytes([0x6a, 0x54]) + push(bytes.fromhex(p2ah['preimage']))))
        signed = n0.signrawtransaction(tx.serialize().hex())
        assert_equal(signed['complete'], True)
        return signed['hex']

    def t_cycle_safety(self):
        n0 = self.nodes[0]
        self.issue_root("CYCA")
        self.issue_root("CYCX")
        self.issue_root("CYCY")

        # self-cycle: a P2AH whose preimage names CYCA!, holding CYCA!. It has no
        # PQ root, so neither the wallet nor consensus lets the cycle form.
        x = n0.addassetauthaddress(1, ["CYCA!"])
        assert_raises_rpc_error(-25, "lock it permanently", n0.transfer, "CYCA!", 1, x['address'])
        assert_raises_rpc_error(-26, "bad-txns-assetauth-chain", n0.sendrawtransaction,
                                self.hand_move_owner_to_p2ah("CYCA!", x))
        n0.ping()  # raises if the node died

        # cross-cycle: X(pre CYCX!) holds CYCY!, Y(pre CYCY!) would hold CYCX!
        xx = n0.addassetauthaddress(1, ["CYCX!"])
        yy = n0.addassetauthaddress(1, ["CYCY!"])
        # The first leg traces (CYCX! is at an anchored PQ key) and is accepted
        n0.transfer("CYCY!", 1, xx['address'])
        n0.sendtoaddress(xx['address'], 1)
        self.mine()
        # Closing the loop is refused by the wallet and by consensus
        assert_raises_rpc_error(-25, "lock it permanently", n0.transfer, "CYCX!", 1, yy['address'])
        assert_raises_rpc_error(-26, "bad-txns-assetauth-chain", n0.sendrawtransaction,
                                self.hand_move_owner_to_p2ah("CYCX!", yy))
        n0.ping()

        # The resolver terminates on what is left: CYCA! never left its key, so x
        # spends with it, and xx spends through CYCX!
        n0.sendtoaddress(x['address'], 1)
        self.mine()
        assert_equal(n0.spendassetauth(x['address'], {n0.getnewaddress(): 0.5})['owner_assets_moved'], ["CYCA!"])
        self.mine()
        assert_equal(n0.spendassetauth(xx['address'], {n0.getnewaddress(): 0.5})['owner_assets_moved'], ["CYCX!"])
        self.mine()
        n0.ping()
        print("T1 cycle safety: OK")

    def t_inbound_tracking_and_spend(self):
        n0, n1 = self.nodes[0], self.nodes[1]
        # n0 issues and keeps the owner token INBOUND!, so n0 can authorize spends
        self.issue_root("INBOUND")
        self.fund_anchors("INBOUND")
        # move some fungible supply to n1 so n1 can act as an unrelated third party
        n1_holder = n1.getnewpqassetaddress()
        n0.transfer("INBOUND", 60, n1_holder)
        n0.sendtoaddress(n1_holder.split('|')[1], 2)
        self.mine()

        p2ah = n0.addassetauthaddress(1, ["INBOUND!"])['address']
        _t = n1.transfer("INBOUND", 40, p2ah)
        txid_asset = _t[0] if isinstance(_t, list) else _t
        txid_rvn = n1.sendtoaddress(p2ah, 3)
        self.sync_all()
        self.mine()

        utxos = n0.listassetauthutxos(p2ah)
        have_asset = any('asset' in u and u['asset']['name'] == "INBOUND" and float(u['asset']['amount']) == 40.0
                         for u in utxos)
        have_rvn = any(abs(float(u['amount']) - 3.0) < 1e-6 for u in utxos)
        assert have_asset, "inbound asset UTXO not visible to watching wallet: %s" % utxos
        assert have_rvn, "inbound RVN UTXO not visible to watching wallet: %s" % utxos

        # The inbound funds must be spendable through spendassetauth
        self.fund_anchors("INBOUND!")
        result = n0.spendassetauth(p2ah, {n1.getnewpqassetaddress(): {'transfer': {'INBOUND': 5}}})
        assert 'txid' in result
        self.sync_all()
        self.mine()
        tx = n0.gettransaction(result['txid'])
        assert tx['confirmations'] >= 1
        print("T2 inbound tracking + spend: OK")

    def t_tag_p2ah_typed(self):
        n0 = self.nodes[0]
        qual_holder = n0.getnewpqassetaddress()
        n0.issuequalifierasset("#QTFX", 5, qual_holder)
        self.mine()
        self.holders["#QTFX"] = qual_holder
        self.issue_root("QTFW")
        self.fund_anchors("QTFW!", "#QTFX")

        # Put the P2AH on chain with a deposit. (Depositing QTFW! itself would be a
        # loop: the vault names the token it would hold.)
        p2ah = n0.addassetauthaddress(1, ["QTFW!"])['address']
        n0.transfer("QTFW", 1, p2ah)
        self.mine()

        # P2AH addresses use typed null-data; tagging must succeed after assetauth is active
        self.fund_anchors("#QTFX")
        assert_equal(n0.checkaddresstag(p2ah, "#QTFX"), False)
        txid = n0.addtagtoaddress("#QTFX", p2ah)[0]
        self.mine()
        assert_equal(n0.checkaddresstag(p2ah, "#QTFX"), True)
        # The record is the push33 typed form: OP_RVN_ASSET push33(type || SHA256 program)
        tagged = [out['scriptPubKey']['hex'] for out in n0.getrawtransaction(txid, True)['vout']
                  if out['scriptPubKey']['hex'].startswith('c021')]
        assert_equal(len(tagged), 1)

        # sanity: tagging a normal address still works
        self.fund_anchors("#QTFX")
        normal = n0.getnewaddress()
        n0.addtagtoaddress("#QTFX", normal)
        self.mine()
        assert_equal(n0.checkaddresstag(normal, "#QTFX"), True)
        print("T3 P2AH typed tag: OK")

    def t_address_index_type3(self):
        n0, n2 = self.nodes[0], self.nodes[2]

        # Direct P2AH RVN output. Its mover has to exist at an anchored PQ key.
        self.issue_root("AIXW")
        p2ah = n0.addassetauthaddress(1, ["AIXW!"])['address']
        fund_txid = n0.sendtoaddress(p2ah, 1.23)
        n0.generate(1)
        self.sync_all()
        fund_block = n0.gettransaction(fund_txid)['blockhash']

        utxos = n2.getaddressutxos({'addresses': [p2ah]})
        rvn_utxos = [u for u in utxos if abs(float(u['satoshis']) / 1e8 - 1.23) < 1e-6]
        assert rvn_utxos, "direct P2AH RVN output missing from getaddressutxos: %s" % utxos
        index_label = rvn_utxos[0]['address']

        deltas = n2.getaddressdeltas({'addresses': [p2ah]})
        assert len(deltas) >= 1, "direct P2AH RVN deltas missing"

        # Asset-carrying P2AH output keeps the same identity
        self.issue_root("AIDXASSET")
        self.fund_anchors("AIDXASSET")
        _t = n0.transfer("AIDXASSET", 7, p2ah)
        n0.generate(1)
        self.sync_all()
        # The index key of a P2AH is the Hash160 of its 32-byte program, the same id
        # the held form carries: OP_1 OP_4 <20-byte id>. A query that names the P2AH
        # gets that address back; a spend that has no requested spelling uses the label.
        held = [out['scriptPubKey']['hex'] for out in n0.getrawtransaction(_t[0], True)['vout']
                if out['scriptPubKey']['hex'].startswith('5154')]
        assert_equal(len(held), 1)
        assert_equal(index_label, p2ah)
        asset_utxos = n2.getaddressutxos({'addresses': [p2ah], 'assetName': 'AIDXASSET'})
        assert asset_utxos and asset_utxos[0]['script'] == held[0], \
            "P2AH asset output misattributed in address index: %s" % asset_utxos
        assert_equal(float(asset_utxos[0]['satoshis']) / 1e8, 7.0)

        # Reorg symmetry: undo exactly the block containing the funding tx, then restore
        n2.invalidateblock(fund_block)
        utxos_after_undo = n2.getaddressutxos({'addresses': [p2ah]})
        still_there = [u for u in utxos_after_undo if abs(float(u['satoshis']) / 1e8 - 1.23) < 1e-6]
        assert not still_there, "address index entry survived block invalidation"

        n2.reconsiderblock(fund_block)
        self.sync_all()
        utxos_restored = n2.getaddressutxos({'addresses': [p2ah]})
        restored = [u for u in utxos_restored if abs(float(u['satoshis']) / 1e8 - 1.23) < 1e-6]
        assert restored, "address index not restored after reconsiderblock"

        # disconnect/connect symmetry: net delta count must return to pre-reorg value
        deltas_restored = n2.getaddressdeltas({'addresses': [p2ah]})
        assert len(deltas_restored) >= len(deltas), \
            "delta history lost across reorg (%d -> %d)" % (len(deltas), len(deltas_restored))
        print("T4 address index type 3: OK")

    def run_test(self):
        self.activate()
        self.t_cycle_safety()
        self.t_tag_p2ah_typed()
        self.t_inbound_tracking_and_spend()
        self.t_address_index_type3()


if __name__ == '__main__':
    AssetAuthFixesTest().main()
