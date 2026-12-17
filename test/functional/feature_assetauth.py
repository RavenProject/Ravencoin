#!/usr/bin/env python3
# Copyright (c) 2021 The Raven Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.

"""
Test pay-to-asset-hash (P2AH) use cases.

P2AH outputs are spendable not by signature, but by moving committed asset
owner tokens (admin assets) through the spending transaction.

RIP-25 model: a P2AH is native witness v4 (OP_4 <SHA256(preimage)>) with a
bech32m address. It needs the PQ asset rules, and its authorization chain must
end at a protected owner token placed at a PQ key or PQ script together with
its pin (RVN paid to the same program in the same transaction; see
src/consensus/pqanchorbind.h). Hand-built transactions that pay an asset to a
PQ address add that pin themselves: createrawtransaction does not.
"""

import math
from test_framework.authproxy import JSONRPCException
from test_framework.messages import CTransaction, CTxInWitness, from_hex
from test_framework.test_framework import RavenTestFramework
from test_framework.util import assert_equal, assert_raises_rpc_error, connect_nodes_bi

PIN = 0.00000001
ACTIVATION_ARGS = ['-assetindex', '-fallbackfee=0.0001',
                   '-vbparams=pq_assets:0:999999999999']


def truncate(number, digits=8):
    stepper = pow(10.0, digits)
    return math.trunc(stepper * number) / stepper


def get_first_unspent(node, needed=500.1):
    # Find the first unspent with enough required for transaction
    for unspent in node.listunspent():
        if float(unspent['amount']) > needed:
            return unspent
    raise AssertionError("No unspent output larger than %s" % needed)


class AssetAuthTest(RavenTestFramework):
    def set_test_params(self):
        self.setup_clean_chain = True
        self.num_nodes = 2
        self.extra_args = [ACTIVATION_ARGS] * 2
        self.holders = {}

    def mine(self, count=1):
        self.nodes[0].generate(count)
        self.sync_all()

    def issue_root(self, name, quantity=1000):
        """Issue an asset whose owner token sits at a PQ key (the issue pays its
        pin), and give that key ordinary RVN. Once P2AH and protected assets are
        active, a P2AH can only be built from owner tokens placed at a PQ
        program with their pin."""
        holder = self.nodes[0].getnewpqassetaddress()
        self.nodes[0].issue(name, quantity, holder)
        self.mine()
        self.nodes[0].sendtoaddress(holder.split('|')[1], 2)
        self.mine()
        self.holders[name] = holder
        self.holders[name + '!'] = holder
        return holder

    def fund_anchors(self, *assets):
        """Give each asset's PQ holder ordinary RVN in one transaction, right
        before use: the PQ signer for its moves (ordinary sends may spend it)."""
        self.nodes[0].sendmany('', {self.holders[asset].split('|')[1]: 2 for asset in assets})
        self.mine()

    def p2ah_prevtx(self, utxo, preimage):
        """signrawtransaction prevtx for an output held by a P2AH."""
        prev_tx = self.nodes[0].getrawtransaction(utxo['txid'], 1)
        return {'txid': utxo['txid'], 'vout': utxo['vout'],
                'scriptPubKey': prev_tx['vout'][utxo['vout']]['scriptPubKey']['hex'],
                'assetAuthPreimage': preimage, 'amount': utxo['amount']}

    def sign_with_preimage(self, rawtx, utxo, preimage):
        """Sign a raw tx with the wallet, and set the native P2AH input's witness from
        the given preimage, which the wallet may not hold. The refusals tested here
        have to reach consensus."""
        signed = self.nodes[0].signrawtransaction(rawtx)
        # Only the native P2AH input may be left unsigned
        assert set((e['txid'], e['vout']) for e in signed.get('errors', [])) <= {(utxo['txid'], utxo['vout'])}, signed
        tx = from_hex(CTransaction(), signed['hex'])
        tx.wit.vtxinwit += [CTxInWitness() for _ in range(len(tx.vin) - len(tx.wit.vtxinwit))]
        for i, txin in enumerate(tx.vin):
            if txin.prevout.hash == int(utxo['txid'], 16) and txin.prevout.n == utxo['vout']:
                tx.wit.vtxinwit[i].scriptWitness.stack = [bytes.fromhex(preimage)]
        return tx.serialize_with_witness().hex()

    def anchor_input(self, asset):
        """An ordinary RVN output (not a pin) at the PQ holder of an asset.
        A pin is the RVN output of a transaction that placed assets there;
        spending it while an asset of its batch stays unspent is
        bad-pq-pin-spend, so skip any output whose transaction also carries an
        asset."""
        address = self.holders[asset].split('|')[1]
        unspent = self.nodes[0].listunspent(1, 9999999, [address])
        for utxo in unspent:
            tx = self.nodes[0].getrawtransaction(utxo['txid'], 1)
            if not any('asset' in vout['scriptPubKey'] for vout in tx['vout']):
                return utxo
        raise AssertionError("no ordinary RVN output at %s" % address)

    def activate_assets_and_assetauth(self):
        self.log.info("Generating RVN and activating assets + assetauth + PQ asset rules...")
        n0 = self.nodes[0]
        # Before the PQ rules apply the wallet still builds a P2AH from any owner
        # name. Once they apply it refuses one whose movers don't trace back to a
        # PQ-anchored owner, so the classical-owner P2AH is built now.
        self.classic_p2ah = n0.addassetauthaddress(1, ["CLASSICROOT!"])
        # A classical owner token has to be created before the PQ rules are active
        self.mine(861 - n0.getblockcount())
        n0.issue("CLASSICROOT", 1000, n0.getnewaddress())
        self.mine(10)
        info = n0.getblockchaininfo()['bip9_softforks']
        assert_equal("active", info['assets']['status'])
        assert_equal("active", info['assetauth']['status'])
        assert_equal("active", info['pq_assets']['status'])

    def test_create_address(self):
        self.log.info("Testing createassetauthaddress...")
        n0 = self.nodes[0]

        self.issue_root("ALPHA")

        # Basic 1-of-1
        result = n0.createassetauthaddress(1, ["ALPHA!"])
        assert_equal(result['nrequired'], 1)
        assert_equal(result['total'], 1)
        assert_equal(result['owner_assets'], ["ALPHA!"])
        assert(len(result['preimage']) > 0)
        assert_equal(len(result['hash']), 64)  # 256-bit commitment

        # Determinism: same inputs -> same address
        result2 = n0.createassetauthaddress(1, ["ALPHA!"])
        assert_equal(result['address'], result2['address'])
        assert_equal(result['preimage'], result2['preimage'])

        # validateaddress recognizes it
        validation = n0.validateaddress(result['address'])
        assert_equal(validation['isvalid'], True)
        assert_equal(validation['isassetauth'], True)
        # Native witness v4: OP_4 <32-byte SHA256(preimage)>
        assert_equal(validation['scriptPubKey'], '5420' + bytes.fromhex(result['hash'])[::-1].hex())

        # getassetauthinfo round-trips through the preimage hex
        info = n0.getassetauthinfo(result['preimage'])
        assert_equal(info['address'], result['address'])
        assert_equal(info['known'], True)

        # Unknown address (no preimage stored, queried by address) -> known: False
        info2 = self.nodes[1].getassetauthinfo(result['address'])
        assert_equal(info2['known'], False)

        # Error cases
        assert_raises_rpc_error(-8, "not a valid owner asset name",
                                n0.createassetauthaddress, 1, ["ALPHA"])  # not an owner token
        assert_raises_rpc_error(-8, "at least one owner asset",
                                n0.createassetauthaddress, 0, ["ALPHA!"])
        assert_raises_rpc_error(-8, "not enough owner assets",
                                n0.createassetauthaddress, 2, ["ALPHA!"])
        assert_raises_rpc_error(-8, "duplicate owner asset name",
                                n0.createassetauthaddress, 1, ["ALPHA!", "ALPHA!"])

    def test_sorted_canonical_address(self):
        self.log.info("Testing canonical sorted addresses...")
        n0 = self.nodes[0]

        self.issue_root("SORT_A", 100)
        self.issue_root("SORT_B", 100)

        # Different input order -> same canonical address
        r1 = n0.createassetauthaddress(1, ["SORT_A!", "SORT_B!"])
        r2 = n0.createassetauthaddress(1, ["SORT_B!", "SORT_A!"])
        assert_equal(r1['address'], r2['address'])
        assert_equal(r1['owner_assets'], ["SORT_A!", "SORT_B!"])

    def test_spend_1of1(self):
        self.log.info("Testing 1-of-1 P2AH spend with owner token movement...")
        n0, n1 = self.nodes[0], self.nodes[1]

        # Register the address with the wallet so UTXOs are tracked
        result = n0.addassetauthaddress(1, ["ALPHA!"])
        p2ah_addr = result['address']

        # Fund the P2AH address
        n0.sendtoaddress(p2ah_addr, 50)
        n0.generate(1)
        self.sync_all()
        self.fund_anchors("ALPHA")

        utxos = n0.listassetauthutxos(p2ah_addr)
        assert_equal(len(utxos), 1)
        assert_equal(float(utxos[0]['amount']), 50.0)

        # Spend from it
        dest = n1.getnewaddress()
        spend = n0.spendassetauth(p2ah_addr, {dest: 25})
        assert_equal(spend['owner_assets_moved'], ["ALPHA!"])
        # The root returns to its own PQ holder in protected form
        assert_equal(spend['owner_asset_destinations'], [self.holders["ALPHA!"]])

        # The verify RPC reports it as authorized. Verify while the tx is still in the
        # mempool: after mining, its inputs are spent and can't be looked up without prevtxs
        verify = n0.verifyassetauth(n0.getrawtransaction(spend['txid']))
        assert_equal(verify['valid'], True)
        assert_equal(verify['inputs'][0]['authorized'], True)
        assert_equal(verify['inputs'][0]['moved'], ["ALPHA!"])

        n0.generate(1)
        self.sync_all()

        # Destination received the funds
        assert_equal(float(n1.getreceivedbyaddress(dest)), 25.0)

        # The P2AH input must reveal the preimage, as its only witness item
        rawtx = n0.getrawtransaction(spend['txid'], 1)
        preimage_inputs = [vin for vin in rawtx['vin'] if vin.get('txinwitness') == [result['preimage']]]
        assert_equal(len(preimage_inputs), 1)
        self.native_spend_txid = spend['txid']

    def test_spend_without_movement_rejected(self):
        self.log.info("Testing that spending without owner token movement is rejected...")
        n0 = self.nodes[0]

        result = n0.getassetauthinfo(n0.createassetauthaddress(1, ["ALPHA!"])['preimage'])
        p2ah_addr = result['address']
        preimage = result['preimage']

        # The change of the previous spend (or fund a fresh UTXO)
        n0.sendtoaddress(p2ah_addr, 10)
        n0.generate(1)
        self.sync_all()

        utxos = n0.listassetauthutxos(p2ah_addr)
        utxo = utxos[0]

        # Build a raw tx that spends ONLY the P2AH UTXO (no ALPHA! input/output)
        dest = n0.getnewaddress()
        send_amount = truncate(float(utxo['amount']) - 0.05)
        inputs = [{'txid': utxo['txid'], 'vout': utxo['vout']}]
        outputs = {dest: send_amount}
        rawtx = n0.createrawtransaction(inputs, outputs)

        # Sign with the preimage: script-level signing succeeds (this is what old nodes see)
        signed = self.sign_with_preimage(rawtx, utxo, preimage)

        # The verify RPC reports it as NOT authorized
        verify = n0.verifyassetauth(signed)
        assert_equal(verify['valid'], False)
        assert_equal(verify['inputs'][0]['authorized'], False)
        assert_equal(verify['inputs'][0]['moved'], [])

        # Consensus rejects it
        assert_raises_rpc_error(-26, "bad-txns-assetauth-insufficient-owner-movement",
                                n0.sendrawtransaction, signed)

    def test_spend_with_wrong_token_rejected(self):
        self.log.info("Testing that the wrong owner token can't authorize a spend...")
        n0 = self.nodes[0]

        self.issue_root("WRONG", 100)
        self.fund_anchors("WRONG")

        # P2AH committed to ALPHA!; try to authorize with WRONG!
        utxos = n0.listassetauthutxos(n0.createassetauthaddress(1, ["ALPHA!"])['address'])
        assert(len(utxos) > 0)
        utxo = utxos[0]
        preimage = n0.createassetauthaddress(1, ["ALPHA!"])['preimage']

        # WRONG! owner token UTXO
        wrong_outpoint = n0.listmyassets("WRONG!", True)["WRONG!"]['outpoints'][0]

        dest = n0.getnewaddress()
        # WRONG! moves in valid protected form, with its anchor paying the fee
        wrong_dest = n0.getnewpqassetaddress()
        anchor = self.anchor_input("WRONG")

        send_amount = truncate(float(utxo['amount']) - 0.01)
        change_amount = truncate(float(anchor['amount']) - 0.1)

        inputs = [
            {'txid': utxo['txid'], 'vout': utxo['vout']},
            {'txid': wrong_outpoint['txid'], 'vout': wrong_outpoint['vout']},
            {'txid': anchor['txid'], 'vout': anchor['vout']},
        ]
        outputs = {
            dest: send_amount,
            wrong_dest: {'transfer': {'WRONG!': 1}},
            wrong_dest.split('|')[1]: PIN,
            n0.getnewaddress(): truncate(change_amount - PIN),
        }
        rawtx = n0.createrawtransaction(inputs, outputs)

        signed = self.sign_with_preimage(rawtx, utxo, preimage)

        # WRONG! moves, but it's not the committed owner asset -> rejected
        assert_raises_rpc_error(-26, "bad-txns-assetauth-insufficient-owner-movement",
                                n0.sendrawtransaction, signed)

    def test_m_of_n(self):
        self.log.info("Testing 2-of-3 multisig P2AH...")
        n0, n1 = self.nodes[0], self.nodes[1]

        self.issue_root("BOARD_A", 100)
        self.issue_root("BOARD_B", 100)
        self.issue_root("BOARD_C", 100)

        result = n0.addassetauthaddress(2, ["BOARD_A!", "BOARD_B!", "BOARD_C!"])
        p2ah_addr = result['address']
        assert_equal(result['nrequired'], 2)
        assert_equal(result['total'], 3)

        n0.sendtoaddress(p2ah_addr, 10)
        n0.generate(1)
        self.sync_all()
        self.fund_anchors("BOARD_A", "BOARD_B", "BOARD_C")

        # The wallet holds all three owner tokens; it should use exactly 2
        dest = n1.getnewaddress()
        spend = n0.spendassetauth(p2ah_addr, {dest: 9})
        assert_equal(len(spend['owner_assets_moved']), 2)

        n0.generate(1)
        self.sync_all()
        assert_equal(float(n1.getreceivedbyaddress(dest)), 9.0)

    def test_p2ah_holding_assets(self):
        self.log.info("Testing P2AH outputs holding assets...")
        n0, n1 = self.nodes[0], self.nodes[1]

        self.issue_root("TREASURY", 1000)
        self.issue_root("FUNDS", 5000)
        self.fund_anchors("FUNDS")

        # Hold FUNDS at a P2AH address controlled by TREASURY!
        result = n0.addassetauthaddress(1, ["TREASURY!"])
        p2ah_addr = result['address']

        n0.transfer("FUNDS", 500, p2ah_addr)
        n0.generate(1)
        self.sync_all()

        # The asset shows up at the P2AH address
        utxos = n0.listassetauthutxos(p2ah_addr)
        asset_utxos = [u for u in utxos if 'asset' in u]
        assert_equal(len(asset_utxos), 1)
        assert_equal(asset_utxos[0]['asset']['name'], "FUNDS")
        assert_equal(float(asset_utxos[0]['asset']['amount']), 500.0)

        self.p2ah_holding_funds = p2ah_addr

        # A classical address can't receive the asset, even with the authorization in hand
        self.fund_anchors("TREASURY")
        assert_raises_rpc_error(-5, "protected asset destination", n0.spendassetauth, p2ah_addr,
                                {n1.getnewaddress(): {'transfer': {'FUNDS': 200}}})

        # Spend the asset out of the P2AH address (requires TREASURY! movement)
        dest = n1.getnewpqassetaddress()
        spend = n0.spendassetauth(p2ah_addr, {dest: {'transfer': {'FUNDS': 200}}})
        assert_equal(spend['owner_assets_moved'], ["TREASURY!"])

        n0.generate(1)
        self.sync_all()

        # n1 received the asset
        assert_equal(float(n1.listmyassets("FUNDS")["FUNDS"]), 200.0)

    def test_chaining(self):
        self.log.info("Testing chained P2AH authorization via spendassetauth...")
        n0, n1 = self.nodes[0], self.nodes[1]

        # Setup:
        #   ROOT! at a key address (wallet)
        #   LEAF! held AT P2AH(ROOT!)
        #   5 RVN held at P2AH(LEAF!)
        self.issue_root("ROOT", 100)
        self.issue_root("LEAF", 100)
        self.fund_anchors("LEAF")

        p2ah_root = n0.addassetauthaddress(1, ["ROOT!"])
        p2ah_leaf = n0.addassetauthaddress(1, ["LEAF!"])

        n0.transfer("LEAF!", 1, p2ah_root['address'])
        n0.sendtoaddress(p2ah_leaf['address'], 5)
        n0.generate(1)
        self.sync_all()
        self.fund_anchors("ROOT")

        dest = n1.getnewaddress()
        spend = n0.spendassetauth(p2ah_leaf['address'], {dest: 4.9})
        assert_equal(spend['owner_assets_moved'], ["ROOT!", "LEAF!"])

        moved = dict(zip(spend['owner_assets_moved'], spend['owner_asset_destinations']))
        # The root stays at its PQ holder, the chained token returns to its P2AH
        assert_equal(moved['ROOT!'], self.holders['ROOT!'])
        assert_equal(moved['LEAF!'], p2ah_root['address'])

        verify = n0.verifyassetauth(n0.getrawtransaction(spend['txid']))
        assert_equal(verify['valid'], True)
        for inp in verify['inputs']:
            assert_equal(inp['authorized'], True)

        n0.generate(1)
        self.sync_all()
        assert_equal(float(n1.getreceivedbyaddress(dest)), 4.9)

        # LEAF! is back on P2AH(ROOT!) for another chained spend
        leaf_utxos = [u for u in n0.listassetauthutxos(p2ah_root['address'])
                      if 'asset' in u and u['asset']['name'] == 'LEAF!']
        assert_equal(len(leaf_utxos), 1)

    def test_chain_without_root_rejected(self):
        self.log.info("Testing that a chain without its authorization root is rejected...")
        n0 = self.nodes[0]

        # LEAF! is on P2AH(ROOT!) after the chain test. Try to move it WITHOUT moving ROOT!
        p2ah_root = n0.getassetauthinfo(n0.createassetauthaddress(1, ["ROOT!"])['preimage'])

        leaf_utxo = [u for u in n0.listassetauthutxos(p2ah_root['address'])
                     if 'asset' in u and u['asset']['name'] == 'LEAF!'][0]
        fee_unspent = get_first_unspent(n0, 10)

        leaf_dest = n0.getnewpqassetaddress()
        change = n0.getnewaddress()
        change_amount = truncate(float(fee_unspent['amount']) - 0.1)

        inputs = [
            {'txid': leaf_utxo['txid'], 'vout': leaf_utxo['vout']},
            {'txid': fee_unspent['txid'], 'vout': fee_unspent['vout']},
        ]
        outputs = {
            leaf_dest: {'transfer': {'LEAF!': 1}},
            leaf_dest.split('|')[1]: PIN,
            change: truncate(change_amount - PIN),
        }
        rawtx = n0.createrawtransaction(inputs, outputs)

        signed = n0.signrawtransaction(rawtx, [self.p2ah_prevtx(leaf_utxo, p2ah_root['preimage'])])
        assert_equal(signed['complete'], True)

        # LEAF! moves but ROOT! does not -> the P2AH(ROOT!) input is unauthorized
        assert_raises_rpc_error(-26, "bad-txns-assetauth-insufficient-owner-movement",
                                n0.sendrawtransaction, signed['hex'])

    def test_multiple_p2ah_inputs_one_authorization(self):
        self.log.info("Testing multiple P2AH inputs authorized by one owner token movement...")
        n0 = self.nodes[0]

        self.issue_root("MULTI", 100)

        result = n0.addassetauthaddress(1, ["MULTI!"])
        p2ah_addr = result['address']

        # Create two separate UTXOs at the same P2AH address
        n0.sendtoaddress(p2ah_addr, 5)
        n0.sendtoaddress(p2ah_addr, 7)
        n0.generate(1)
        self.sync_all()
        self.fund_anchors("MULTI")

        utxos = n0.listassetauthutxos(p2ah_addr)
        assert_equal(len(utxos), 2)

        # One spendassetauth call spends both UTXOs with a single MULTI! movement
        dest = n0.getnewaddress()
        spend = n0.spendassetauth(p2ah_addr, {dest: 11.5})
        assert_equal(spend['owner_assets_moved'], ["MULTI!"])

        n0.generate(1)
        self.sync_all()

        # Both UTXOs were consumed
        rawtx = n0.getrawtransaction(spend['txid'], 1)
        p2ah_inputs = [vin for vin in rawtx['vin'] if vin.get('txinwitness') == [result['preimage']]]
        assert_equal(len(p2ah_inputs), 2)

    def test_wallet_persistence(self):
        self.log.info("Testing wallet preimage persistence across restart...")
        n0 = self.nodes[0]

        self.issue_root("PERSIST", 100)

        result = n0.addassetauthaddress(1, ["PERSIST!"])
        p2ah_addr = result['address']

        # Restart the node
        self.restart_node(0, extra_args=self.extra_args[0])

        # The preimage is still known after restart
        info = n0.getassetauthinfo(p2ah_addr)
        assert_equal(info['known'], True)
        assert_equal(info['owner_assets'], ["PERSIST!"])
        connect_nodes_bi(self.nodes, 0, 1)

    def payment_to_p2ah(self, p2ah_addr):
        """A signed raw payment to a P2AH, so a refusal shows the mempool's reason."""
        n0 = self.nodes[0]
        unspent = get_first_unspent(n0, 10)
        raw = n0.createrawtransaction([{'txid': unspent['txid'], 'vout': unspent['vout']}],
                                      {p2ah_addr: 1, n0.getnewaddress(): truncate(float(unspent['amount']) - 1.1)})
        signed = n0.signrawtransaction(raw)
        assert_equal(signed['complete'], True)
        return signed['hex']

    def test_pre_activation_rejection(self):
        # Note: this runs FIRST, before activation
        self.log.info("Testing that P2AH outputs are rejected before activation...")
        n0 = self.nodes[0]

        # Past coinbase maturity, so the refusal can't be a lack of funds
        self.mine(150)

        # createassetauthaddress is a pure function and works before activation
        # (using a syntactically valid owner name; the asset doesn't need to exist)
        result = n0.createassetauthaddress(1, ["PREACTIVATION!"])
        p2ah_addr = result['address']

        # Sending to a P2AH address is rejected by policy before activation...
        assert n0.getblockchaininfo()['bip9_softforks']['assetauth']['status'] != "active"
        assert_raises_rpc_error(-26, "premature-assetauth", n0.sendrawtransaction, self.payment_to_p2ah(p2ah_addr))

        # ...and still with the P2AH deployment active, until the PQ asset rules apply
        # (around height 863, a full period after their deployment reports active)
        for height in (440, 855):
            self.mine(height - n0.getblockcount())
            assert_equal("active", n0.getblockchaininfo()['bip9_softforks']['assetauth']['status'])
            assert_raises_rpc_error(-26, "premature-assetauth", n0.sendrawtransaction,
                                    self.payment_to_p2ah(p2ah_addr))

    def test_classical_owner_refused(self):
        self.log.info("Testing that a classical owner token can't authorize a P2AH...")
        n0, n1 = self.nodes[0], self.nodes[1]

        # After activation the wallet won't build a P2AH from a classical owner...
        assert_raises_rpc_error(-8, "does not trace back to a PQ-anchored owner",
                                n0.addassetauthaddress, 1, ["CLASSICROOT!"])
        assert_raises_rpc_error(-8, "does not trace back to a PQ-anchored owner",
                                n0.createassetauthaddress, 1, ["CLASSICROOT!"])
        # ...so use the one built before activation
        result = self.classic_p2ah
        p2ah_addr = result['address']
        n0.sendtoaddress(p2ah_addr, 10)
        self.mine()

        # The wallet holds the token but won't use it...
        assert_equal(n0.listmyassets("CLASSICROOT!")["CLASSICROOT!"], 1)
        assert_raises_rpc_error(-4, "Wallet cannot authorize this spend", n0.spendassetauth, p2ah_addr,
                                {n1.getnewaddress(): 1})

        # ...and consensus refuses it when it is moved by hand, into protected form
        utxo = n0.listassetauthutxos(p2ah_addr)[0]
        owner = n0.listmyassets("CLASSICROOT!", True)["CLASSICROOT!"]['outpoints'][0]
        owner_dest = n0.getnewpqassetaddress()
        rawtx = n0.createrawtransaction(
            [{'txid': utxo['txid'], 'vout': utxo['vout']},
             {'txid': owner['txid'], 'vout': owner['vout']}],
            {n0.getnewaddress(): truncate(float(utxo['amount']) - 0.1 - PIN),
             owner_dest: {'transfer': {'CLASSICROOT!': 1}},
             owner_dest.split('|')[1]: PIN})
        signed = self.sign_with_preimage(rawtx, utxo, result['preimage'])
        verify = n0.verifyassetauth(signed)
        assert_equal(verify['valid'], False)
        assert_equal(verify['inputs'][0]['moved'], [])
        assert_raises_rpc_error(-26, "bad-txns-assetauth-insufficient-owner-movement",
                                n0.sendrawtransaction, signed)

    def test_signrawtransaction_native(self):
        self.log.info("Testing that signrawtransaction completes a native P2AH input...")
        n0 = self.nodes[0]
        result = n0.getassetauthinfo(n0.createassetauthaddress(1, ["ALPHA!"])['preimage'])
        n0.sendtoaddress(result['address'], 5)
        self.mine()
        utxo = [u for u in n0.listassetauthutxos(result['address']) if u['amount'] == 5][0]
        rawtx = n0.createrawtransaction([{'txid': utxo['txid'], 'vout': utxo['vout']}],
                                        {n0.getnewaddress(): 4.9})
        signed = n0.signrawtransaction(rawtx, [self.p2ah_prevtx(utxo, result['preimage'])])
        assert_equal(signed['complete'], True)
        assert_equal(n0.decoderawtransaction(signed['hex'])['vin'][0]['txinwitness'], [result['preimage']])

    def test_native_preimage_decoded(self):
        self.log.info("Testing that a decoded native P2AH input shows its preimage's contents...")
        rawtx = self.nodes[0].getrawtransaction(self.native_spend_txid, 1)
        preimage_inputs = [vin for vin in rawtx['vin'] if 'assetAuthPreimage' in vin]
        assert_equal(len(preimage_inputs), 1)
        assert_equal(preimage_inputs[0]['assetAuthPreimage']['owner_assets'], ["ALPHA!"])

    def test_asset_balance_by_p2ah_address(self):
        self.log.info("Testing that a P2AH's asset balance is listed under its address...")
        # After the spend in test_p2ah_holding_assets: 500 received, 200 sent, 300 left
        assert_equal(float(self.nodes[0].listassetbalancesbyaddress(self.p2ah_holding_funds)["FUNDS"]), 300.0)

    def run_test(self):
        self.test_pre_activation_rejection()
        self.activate_assets_and_assetauth()
        self.test_create_address()
        self.test_sorted_canonical_address()
        self.test_spend_1of1()
        self.test_spend_without_movement_rejected()
        self.test_spend_with_wrong_token_rejected()
        self.test_m_of_n()
        self.test_p2ah_holding_assets()
        self.test_chaining()
        self.test_chain_without_root_rejected()
        self.test_classical_owner_refused()
        self.test_multiple_p2ah_inputs_one_authorization()
        self.test_wallet_persistence()

        # These currently fail on product behaviour that is reported, not worked
        # around. All of them run, so one failure doesn't hide the others.
        failures = []
        for check in (self.test_signrawtransaction_native,
                      self.test_native_preimage_decoded,
                      self.test_asset_balance_by_p2ah_address):
            try:
                check()
            except (AssertionError, JSONRPCException, KeyError) as e:
                failures.append("%s: %r" % (check.__name__, e))
        assert not failures, "\n".join(failures)


if __name__ == '__main__':
    AssetAuthTest().main()
