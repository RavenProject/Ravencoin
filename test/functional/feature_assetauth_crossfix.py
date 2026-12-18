#!/usr/bin/env python3
# Cross-validation fix regressions (F-02, F-03, F-05, F-08)
#
# RIP-25 model: P2AH is native witness v4, assets go to protected destinations
# and authorization must root at a protected owner token placed at a PQ key or
# script together with its pin (RVN to the same program in the same tx; see
# src/consensus/pqanchorbind.h). The wallet adds pins; raw txs must add them.
import json
from test_framework.test_framework import RavenTestFramework
from test_framework.util import assert_equal, assert_raises_rpc_error, connect_nodes, sync_blocks, sync_mempools

PIN = 0.00000001
ACTIVATION_ARGS = ['-assetindex', '-addressindex', '-spentindex', '-fallbackfee=0.0001',
                   '-vbparams=pq_assets:0:999999999999']


class CrossFixTest(RavenTestFramework):
    def set_test_params(self):
        self.setup_clean_chain = True
        self.num_nodes = 2
        self.extra_args = [ACTIVATION_ARGS] * 2
        self.holders = {}

    def mine(self, count=1):
        self.nodes[0].generate(count)
        self.sync_all()

    def issue_root(self, name, quantity=10):
        """Issue an asset whose owner token sits at a PQ key of node 0 (the issue
        pays its pin; a P2AH can only be built from owners placed at a PQ
        program with their pin), and give that key ordinary RVN."""
        holder = self.nodes[0].getnewpqassetaddress()
        self.nodes[0].issue(name, quantity, holder)
        self.mine()
        self.nodes[0].sendtoaddress(holder.split('|')[1], 2)
        self.mine()
        self.holders[name] = holder
        self.holders[name + '!'] = holder
        return holder

    def fund_anchors(self, *assets):
        """Give PQ holders ordinary RVN (the signer for their moves) in one
        transaction, right before use: ordinary sends may spend it."""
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
        n0.sendtoaddress(self.nodes[1].getnewaddress(), 6000)
        n0.generate(10)
        self.sync_all()

    def p2ah_payment(self, node, p2ah, amount):
        """A signed raw payment to a P2AH, from one mature coin."""
        coin = [u for u in node.listunspent() if u['amount'] > amount + 1][0]
        raw = node.createrawtransaction(
            [{'txid': coin['txid'], 'vout': coin['vout']}],
            {p2ah: amount, node.getnewaddress(): float(coin['amount']) - amount - 0.1})
        signed = node.signrawtransaction(raw)
        assert_equal(signed['complete'], True)
        return signed['hex']

    # ------------------------------------------------------------------
    # F-01/F-02 combined: deep invalidation below the deployment windows must
    # give the pre-activation verdict, that verdict must be identical across
    # process restart (no sticky history), and reconsidering must restore
    # enforcement. Pre-activation a P2AH output is refused by policy
    # (premature-assetauth): native witness v4 needs the PQ asset rules.
    def t_activation_determinism(self):
        # Single-node scope: propagation noise is irrelevant to the
        # history-dependence assertion being made here.
        n0 = self.nodes[0]
        self.issue_root("DETW")
        p2ah = n0.addassetauthaddress(1, ["DETW!"])['address']

        n0.sendtoaddress(p2ah, 0.5)
        blk_active_era = n0.generate(1)[0]
        sync_blocks(self.nodes)
        # Accepted while the rules are active
        assert_equal(len(n0.listassetauthutxos(p2ah)), 1)

        # detach the peer so propagation cannot interfere with the
        # history-dependence experiment
        n0.setnetworkactive(False)
        n0.invalidateblock(n0.getblockhash(201))
        n0.clearmempool()
        info = n0.getblockchaininfo()['bip9_softforks']
        st_inv = info['assetauth']['status']
        assert st_inv != "active", "still active at height %d" % n0.getblockcount()
        assert info['pq_assets']['status'] != "active"
        assert_raises_rpc_error(-26, "premature-assetauth", n0.sendrawtransaction, self.p2ah_payment(n0, p2ah, 0.25))

        self.stop_node(0)
        self.start_node(0, ACTIVATION_ARGS)
        info = self.nodes[0].getassetauthinfo(p2ah)
        assert info.get('known'), "canonical stored preimage lost after restart (F-07 compat)"
        # Same height, same verdict after the restart
        assert_equal(self.nodes[0].getblockcount(), 200)
        assert_equal(self.nodes[0].getblockchaininfo()['bip9_softforks']['assetauth']['status'], st_inv)
        assert_raises_rpc_error(-26, "premature-assetauth", self.nodes[0].sendrawtransaction,
                                self.p2ah_payment(self.nodes[0], p2ah, 0.125))

        # Restore active era, then reconnect and let the peer resync.
        n0 = self.nodes[0]
        n0.reconsiderblock(blk_active_era)
        st_back = n0.getblockchaininfo()['bip9_softforks']['assetauth']['status']
        assert_equal("active", st_back)
        # Enforcement is back: the same kind of payment is accepted again
        n0.clearmempool()
        n0.sendrawtransaction(self.p2ah_payment(n0, p2ah, 0.25))
        n0.generate(2)
        n0.clearmempool()
        self.nodes[1].clearmempool()
        n0.setnetworkactive(True)
        connect_nodes(self.nodes[0], 1)
        sync_blocks(self.nodes)
        sync_mempools(self.nodes)
        print("T-X1 parity+determinism OK (status=%s, refused before and after restart)" % st_inv)

    # ------------------------------------------------------------------
    # F-03a: any-m-of-n with satisfied names NOT being a prefix
    def t_any_m_of_n_suffix(self):
        n0, n1 = self.nodes[0], self.nodes[1]
        for name in ("XAA", "XBB", "XCC"):
            self.issue_root(name)

        # move XAA! away so only XBB!/XCC! remain key-held. The transfer pins it
        # at the other wallet's key, so XAA! still traces back and the P2AH can
        # name it.
        self.fund_anchors("XAA!")
        away = n1.getnewpqassetaddress()
        n0.transfer("XAA!", 1, away)
        self.mine()

        p2ah = n0.addassetauthaddress(2, ["XAA!", "XBB!", "XCC!"])['address']  # sorted, 2-of-3
        self.issue_root("XFFF", 100)
        self.fund_anchors("XFFF")
        _t = n0.transfer("XFFF", 12, p2ah)
        self.mine()

        self.fund_anchors("XBB!", "XCC!")
        r = n0.spendassetauth(p2ah, {n1.getnewpqassetaddress(): {'transfer': {'XFFF': 3}}})
        self.sync_all()
        self.mine()
        assert n0.gettransaction(r['txid'])['confirmations'] >= 1
        moved = set(r['owner_assets_moved'])
        assert moved == {"XBB!", "XCC!"}, "expected suffix owners moved, got %s" % moved
        print("T-X3 any-m-of-n completeness: OK")

    # ------------------------------------------------------------------
    # F-03b/c: alternative candidate inside parent requirement + shared key root
    def t_backtracking_shapes(self):
        n0, n1 = self.nodes[0], self.nodes[1]
        for name in ("PQA", "PQB", "CQA", "CQB", "KRA", "KRB", "LKA", "LKB"):
            self.issue_root(name)
        self.issue_root("OVFA", 500)
        self.issue_root("OVFB", 500)

        # shape 1: parent pre=[CQA!, CQB!] 1-of-2 with CQA! unavailable, CQB! key-held;
        #          child p2ah Y holds PQB!, target needs [PQA!, PQB!] 2-of-2, PQA! key-held.
        y_pre = n0.addassetauthaddress(1, ["CQA!", "CQB!"])
        t_pre = n0.addassetauthaddress(2, ["PQB!", "PQA!"])
        self.fund_anchors("CQA!", "PQB!", "OVFA")
        away = n1.getnewpqassetaddress()
        n0.transfer("CQA!", 1, away)
        self.mine()
        # Every name in y_pre has to trace back for PQB! to be placed there:
        # CQA! arrived at `away` with its pin
        self.fund_anchors("PQB!", "OVFA")
        n0.transfer("PQB!", 1, y_pre['address'])
        self.mine()
        self.fund_anchors("OVFA")
        n0.transfer("OVFA", 20, t_pre['address'])
        self.mine()

        self.fund_anchors("PQA!", "CQB!")
        r = n0.spendassetauth(t_pre['address'], {n1.getnewpqassetaddress(): {'transfer': {'OVFA': 4}}})
        assert_equal(set(r['owner_assets_moved']), {"PQA!", "PQB!", "CQB!"})
        self.sync_all()
        self.mine()
        assert n0.gettransaction(r['txid'])['confirmations'] >= 1
        print("T-X4 alternative candidate inside parent chain: OK")

        # shape 2: two sibling p2ah links share ONE key-held root.
        # KRA! sits at x1, which only KRC! can authorize, and KRC! is pinned in
        # the other wallet: a dead end the resolver has to back out of, so both
        # links rest on key-held KRB!. (A vault holding the token it names would be
        # a loop, which consensus refuses outright.)
        krc_holder = n1.getnewpqassetaddress()
        n1.issue("KRC", 10, krc_holder)
        self.sync_all()
        self.mine()
        n1.sendtoaddress(krc_holder.split('|')[1], 2)
        self.sync_all()
        self.mine()
        x1 = n0.addassetauthaddress(1, ["KRC!"])['address']
        x2 = n0.addassetauthaddress(1, ["KRB!", "KRA!"])['address']
        tgt = n0.addassetauthaddress(2, ["LKA!", "LKB!"])['address']
        for asset, dest, quantity in (("KRA!", x1, 1),    # single KRA! token deposited at x1
                                      ("LKA!", x2, 1),    # both link tokens at one parent
                                      ("LKB!", x2, 1),
                                      ("OVFB", tgt, 20)):
            self.fund_anchors(asset)
            n0.transfer(asset, quantity, dest)
            self.mine()

        self.fund_anchors("KRB!")
        r2 = n0.spendassetauth(tgt, {n1.getnewpqassetaddress(): {'transfer': {'OVFB': 6}}})
        assert_equal(set(r2['owner_assets_moved']), {"LKA!", "LKB!", "KRB!"})
        self.sync_all()
        self.mine()
        assert n0.gettransaction(r2['txid'])['confirmations'] >= 1
        print("T-X5 shared-root sibling links: OK")

    # ------------------------------------------------------------------
    # F-05: spent-index consumers render type-3 identities.
    # The index key of a P2AH is the Hash160 of its 32-byte program, which has
    # no address spelling, so inputs show it as a "p2ah-index:" label.
    def t_spent_index_consumers(self):
        n0 = self.nodes[0]
        self.issue_root("SIDA", 50)
        p2ah = n0.addassetauthaddress(1, ["SIDA!"])['address']
        fund_rvn = n0.sendtoaddress(p2ah, 1.5)
        blk_fund_rvn = n0.generate(1)[0]
        self.sync_all()
        self.fund_anchors("SIDA")
        _t = n0.transfer("SIDA", 7, p2ah)
        blk_fund = n0.generate(1)[0]
        self.sync_all()
        # The held form carries the same id: OP_1 OP_4 <Hash160 of the program>
        held = [out['scriptPubKey']['hex'] for out in n0.getrawtransaction(_t[0], True)['vout']
                if out['scriptPubKey']['hex'].startswith('5154')]
        assert_equal(len(held), 1)
        index_label = 'p2ah-index:' + bytes.fromhex(held[0][6:46])[::-1].hex()

        self.fund_anchors("SIDA!")
        spend = n0.spendassetauth(p2ah, {self.nodes[1].getnewpqassetaddress(): {'transfer': {'SIDA': 2}}})
        blk_spend = n0.generate(1)[0]
        self.sync_all()

        deltas_fund = n0.getblockdeltas(blk_fund_rvn)
        out_addrs = [d.get('address') for tx in deltas_fund['deltas'] for d in tx['outputs']]
        assert p2ah in out_addrs, "P2AH receive missing from block outputs: %s" % out_addrs

        deltas_spend = n0.getblockdeltas(blk_spend)
        in_addrs = [d.get('address') for tx in deltas_spend['deltas'] for d in tx['inputs']]
        assert index_label in in_addrs, "P2AH spend input missing from getblockdeltas inputs: %s" % in_addrs

        raw = n0.getrawtransaction(spend['txid'], 1)
        vin_addr = [v.get('address') for v in raw['vin']]
        assert index_label in vin_addr, "expanded raw vin lacks P2AH identity: %s" % vin_addr
        print("T-X6 spent-index consumers (vin address / blockdeltas): OK")

    # ------------------------------------------------------------------
    # F-08: signer refuses non-ALL sighash for an authorizer of a P2AH spend.
    # v2 PQ keys always sign SIGHASH_ALL, so the authorizer whose sighash is a
    # choice is a v3 PQ script root.
    def t_signer_sighash_gate(self):
        n0, n1 = self.nodes[0], self.nodes[1]
        script = n0.addpqmultisigaddress(1, [n0.getnewpqaddress()])
        n0.issue("SGW", 30, script['asset_destination'])
        self.mine()
        n0.sendtoaddress(script['address'], 5)
        self.mine()
        # SGW! sits at a PQ script with its pin, so a P2AH can name it
        p2ah = n0.addassetauthaddress(1, ["SGW!"])['address']
        n0.transfer("SGW", 8, p2ah)
        self.mine()
        funding = n0.sendtoaddress(script['address'], 5)
        self.mine()

        # locate the three inputs: the P2AH-held asset, the owner token and
        # ordinary RVN at the v3 script (its PQ signer; not one of its pins)
        p2ah_utxo = [u for u in n0.listassetauthutxos(p2ah) if 'asset' in u][0]
        owner_out = n0.listmyassets("SGW!", True)["SGW!"]["outpoints"][0]
        anchor = [u for u in n0.listunspent(1, 9999999, [script['address']])
                  if u['txid'] == funding][0]

        dest = n1.getnewpqassetaddress()
        change_amt = round(float(anchor['amount']) - 0.5, 8)
        assert change_amt > 0
        inputs = [
            {"txid": p2ah_utxo['txid'], "vout": p2ah_utxo['vout']},
            {"txid": owner_out['txid'], "vout": owner_out['vout']},
            {"txid": anchor['txid'], "vout": int(anchor['vout'])},
        ]
        # createrawtransaction adds no pins: the recipient gets a 1 sat pin,
        # and the RVN change to the script is the pin for SGW!'s new batch
        outputs = {
            dest: {"transfer": {"SGW": 8}},
            dest.split('|')[1]: PIN,
            script['asset_destination']: {"transfer": {"SGW!": 1}},
            script['address']: round(change_amt - PIN, 8),
        }
        raw_unsigned = n0.createrawtransaction(inputs, outputs)

        preimage_info = n0.getassetauthinfo(p2ah)
        assert preimage_info.get('known')
        preimage_hex = preimage_info['preimage']

        raw_fund = n0.getrawtransaction(p2ah_utxo['txid'], 1)
        prevtxs = [
            {"txid": p2ah_utxo['txid'], "vout": p2ah_utxo['vout'],
             "scriptPubKey": raw_fund['vout'][p2ah_utxo['vout']]['scriptPubKey']['hex'],
             "amount": float(raw_fund['vout'][p2ah_utxo['vout']]['value']),
             "assetAuthPreimage": preimage_hex},
        ]

        # non-ALL sighash must be refused outright (F-08 gate)
        for sighash in ("NONE", "SINGLE", "ALL|ANYONECANPAY"):
            assert_raises_rpc_error(-8, "SIGHASH_ALL", n0.signrawtransaction, raw_unsigned, prevtxs, None, sighash)

        # ALL completes and is accepted by consensus end-to-end
        res_all = n0.signrawtransaction(raw_unsigned, prevtxs, None, "ALL")
        assert res_all['complete'], res_all.get('errors')
        sent = n0.sendrawtransaction(res_all['hex'])
        self.sync_all()
        self.mine()
        assert n0.getrawtransaction(sent, True)['confirmations'] >= 1
        assert_equal(n1.listmyassets("SGW")["SGW"], 8)
        print("T-X7 signer sighash gate + ALL e2e: OK")

    # ------------------------------------------------------------------
    # R-01/F-05: asset-bearing deep reorg must survive contextual undo, and
    # historical type-3 representation must not depend on the current tip.
    def t_deep_asset_reorg(self):
        n0 = self.nodes[0]
        self.issue_root("DPA", 40)
        p2ah = n0.addassetauthaddress(1, ["DPA!"])['address']
        program = n0.validateaddress(p2ah)['scriptPubKey'][4:]
        n0.sendtoaddress(p2ah, 1.5)
        self.mine()
        self.fund_anchors("DPA")
        _t = n0.transfer("DPA", 9, p2ah)
        blk_fund_ast = n0.generate(1)[0]
        n0.generate(1)
        sync_blocks(self.nodes)
        self.fund_anchors("DPA!")
        spend = n0.spendassetauth(p2ah, {self.nodes[1].getnewpqassetaddress(): {'transfer': {'DPA': 2}}})
        blk_spend = n0.generate(1)[0]
        sync_blocks(self.nodes)

        baseline = sorted(map(json.dumps,
                          n0.getblockdeltas(blk_fund_ast)['deltas']))
        # The funding tx in the block pays the P2AH-held form, with the program at its end
        fund_tx = n0.getrawtransaction(_t[0], True)
        assert any(out['scriptPubKey']['hex'].endswith(program) and
                   out['scriptPubKey']['hex'].startswith('5154') for out in fund_tx['vout']), \
            "P2AH-held output missing in the funding tx"

        # Deep invalidation BELOW the funding block: several asset-bearing
        # disconnects run with block-contextual deployment state.
        below = n0.getblock(blk_fund_ast)['previousblockhash']
        n0.invalidateblock(below)
        assert n0.ping() is None

        restored_utxos = [u for u in n0.listassetauthutxos(p2ah)
                          if 'asset' in u and float(u['asset']['amount']) >= 7.0]
        assert len(restored_utxos) >= 1, \
            "contextual asset undo failed to restore P2AH holdings"

        n0.reconsiderblock(below)
        sync_blocks(self.nodes)
        after = sorted(map(json.dumps,
                       n0.getblockdeltas(blk_fund_ast)['deltas']))
        assert after == baseline, "delta set changed across reorg cycle"
        conf = n0.gettransaction(spend['txid'])['confirmations']
        assert conf >= 1
        print("T-X8 asset-bearing deep reorg + contextual undo/restore: OK")

    def run_test(self):
        self.activate()
        self.t_activation_determinism()
        self.t_any_m_of_n_suffix()
        self.t_backtracking_shapes()
        self.t_spent_index_consumers()
        self.t_signer_sighash_gate()
        self.t_deep_asset_reorg()


if __name__ == '__main__':
    CrossFixTest().main()
