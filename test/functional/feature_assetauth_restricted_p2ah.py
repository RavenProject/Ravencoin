#!/usr/bin/env python3
# P2AH + restricted asset integration (typed null-data tags/freeze).
# Exercises qualifier tags, restricted transfers, freeze, and spendassetauth custody.
#
# RIP-25 model: assets go to protected destinations. A protected holder
# ("assetID|PQ address") is tagged at its 20-byte assetID. A P2AH is tagged at
# its own bech32m address: it is a 32-byte identity with no 20-byte twin.
from test_framework.address import keyhash_to_p2pkh
from test_framework.authproxy import JSONRPCException
from test_framework.test_framework import RavenTestFramework
from test_framework.util import assert_equal, assert_raises_rpc_error

ACTIVATION_ARGS = ['-assetindex', '-addressindex', '-fallbackfee=0.0001',
                   '-vbparams=pq_assets:0:999999999999']


class AssetAuthRestrictedP2AHTest(RavenTestFramework):
    def set_test_params(self):
        self.setup_clean_chain = True
        self.num_nodes = 2
        self.extra_args = [ACTIVATION_ARGS] * 2
        self.holders = {}

    def mine(self, count=1):
        self.nodes[0].generate(count)
        self.sync_all()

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
        assert_equal("active", info['bip9_softforks']['messaging_restricted']['status'])
        assert_equal("active", info['bip9_softforks']['assetauth']['status'])
        assert_equal("active", info['bip9_softforks']['pq_assets']['status'])
        n0.sendtoaddress(self.nodes[1].getnewaddress(), 6000)
        n0.generate(10)
        self.sync_all()

    def tag(self, qual, address):
        """Tag a P2AH address or the assetID of a protected holder."""
        self.fund_anchors(qual)
        self.nodes[0].addtagtoaddress(qual, address.split('|')[0])
        self.mine()
        assert_equal(self.nodes[0].checkaddresstag(address.split('|')[0], qual), True)

    def setup_restricted(self, qual, base, quantity):
        """Issue a qualifier and a restricted asset verified by it. Returns the
        restricted name; holders[] has the PQ holder of each piece."""
        n0 = self.nodes[0]
        restricted = "$" + base
        self.holders[qual] = n0.getnewpqassetaddress()
        n0.issuequalifierasset(qual, 10, self.holders[qual])
        self.mine()
        self.holders[base + "!"] = n0.getnewpqassetaddress()
        n0.issue(base, 100, self.holders[base + "!"])
        self.mine()

        self.holders[restricted] = n0.getnewpqassetaddress()
        self.tag(qual, self.holders[restricted])
        self.fund_anchors(base + "!")
        n0.issuerestrictedasset(restricted, quantity, qual, self.holders[restricted])
        self.mine()
        return restricted

    def transfer_restricted(self, restricted, quantity, dest):
        self.fund_anchors(restricted)
        self.nodes[0].transfer(restricted, quantity, dest)
        self.mine()

    def legacy_twin(self, txid):
        """The base58 spelling of the 20-byte id in a P2AH-held output (OP_1 OP_4 <id>)."""
        held = [out['scriptPubKey']['hex'] for out in self.nodes[0].getrawtransaction(txid, True)['vout']
                if out['scriptPubKey']['hex'].startswith('5154')]
        assert_equal(len(held), 1)
        return keyhash_to_p2pkh(bytes.fromhex(held[0][6:46]))

    def t_p2ah_qualifier_tag_and_receive(self):
        n0 = self.nodes[0]
        qual = "#P2AHCUST"
        base = "P2AHCUST"
        restricted = self.setup_restricted(qual, base, 5000)

        # Put the P2AH on chain with a deposit of the base asset. (Depositing the
        # owner token it names would be a loop, refused by wallet and consensus.)
        p2ah = n0.addassetauthaddress(1, [base + "!"])['address']
        self.fund_anchors(base + "!")
        txid = n0.transfer(base, 1, p2ah)[0]
        self.mine()

        # A P2AH has no 20-byte legacy twin. The old model let a qualifier on a
        # legacy address apply to the matching P2AH; that aliasing has to be gone.
        # The nearest twin is the Hash160 of the program, carried by the held form.
        legacy = self.legacy_twin(txid)
        assert_equal(n0.validateaddress(legacy)['isvalid'], True)
        self.tag(qual, legacy)
        assert_equal(n0.checkaddresstag(p2ah, qual), False)
        self.fund_anchors(restricted)
        assert_raises_rpc_error(-8, "verifier", n0.transfer, restricted, 250, p2ah)

        # Tagged at its own address, the P2AH can receive
        self.tag(qual, p2ah)
        self.transfer_restricted(restricted, 250, p2ah)
        n0.sendtoaddress(p2ah, 2.5)
        self.mine()

        utxos = n0.listassetauthutxos(p2ah)
        have = [u for u in utxos if 'asset' in u and u['asset']['name'] == restricted
                and float(u['asset']['amount']) == 250.0]
        assert have, "restricted asset not visible at P2AH: %s" % utxos
        print("R1 P2AH tag + receive $ASSET: OK")

    def t_untagged_p2ah_rejected(self):
        n0 = self.nodes[0]
        qual = "#P2AHGATE"
        base = "P2AHGATE"
        restricted = self.setup_restricted(qual, base, 1000)

        # The P2AH is on chain, holding a deposit of the base asset
        p2ah = n0.addassetauthaddress(1, [base + "!"])['address']
        self.fund_anchors(base + "!")
        n0.transfer(base, 1, p2ah)
        self.mine()

        self.fund_anchors(restricted)
        assert_raises_rpc_error(-8, "verifier", n0.transfer, restricted, 10, p2ah)
        print("R2 untagged P2AH rejected by verifier: OK")

    def t_spendassetauth_restricted_out(self):
        n0, n1 = self.nodes[0], self.nodes[1]
        qual = "#P2AHSPND"
        base = "P2AHSPND"
        restricted = self.setup_restricted(qual, base, 2000)

        p2ah = n0.addassetauthaddress(1, [base + "!"])['address']
        # Keep owner token in wallet so spendassetauth can authorize from key-held root
        self.tag(qual, p2ah)
        self.transfer_restricted(restricted, 400, p2ah)
        n0.sendtoaddress(p2ah, 3)
        self.mine()

        recv = n1.getnewpqassetaddress()
        self.fund_anchors(base + "!")
        # An untagged recipient is refused; tagging it below is the only change that
        # makes the same spend succeed.
        utxos_before = n0.listassetauthutxos(p2ah)
        assert_raises_rpc_error(-4, "bad-txns-null-verifier-address-failed-verification", n0.spendassetauth, p2ah,
                                {recv: {'transfer': {restricted: 75}}})
        # The rejected spend stays in the wallet as abandoned. Its change must not
        # appear as a coin, or the next spend can select an output that doesn't exist.
        assert_equal(n0.listassetauthutxos(p2ah), utxos_before)

        self.tag(qual, recv)
        self.fund_anchors(base + "!")
        result = n0.spendassetauth(p2ah, {recv: {'transfer': {restricted: 75}}})
        assert 'txid' in result
        self.sync_all()
        self.mine()
        bal = n1.listmyassets(restricted, True)
        assert restricted in bal and float(bal[restricted]['balance']) >= 75.0
        print("R3 spendassetauth restricted out: OK")

    def t_freeze_p2ah_blocks_spend(self):
        n0 = self.nodes[0]
        qual = "#P2AHFRZ"
        base = "P2AHFRZ"
        restricted = self.setup_restricted(qual, base, 1000)

        p2ah = n0.addassetauthaddress(1, [base + "!"])['address']
        # Keep owner token in wallet so spendassetauth can authorize from key-held root
        self.tag(qual, p2ah)
        self.transfer_restricted(restricted, 100, p2ah)
        n0.sendtoaddress(p2ah, 2)
        self.mine()

        self.fund_anchors(base + "!")
        n0.freezeaddress(restricted, p2ah)
        self.mine()
        assert_equal(n0.checkaddressrestriction(p2ah, restricted), True)

        recv = n0.getnewpqassetaddress()
        self.tag(qual, recv)
        self.fund_anchors(base + "!")
        assert_raises_rpc_error(-4, "bad-txns-restricted-asset-transfer-from-frozen-address",
                                n0.spendassetauth, p2ah, {recv: {'transfer': {restricted: 5}}})

        # The freeze was the only obstacle: the same spend works once it is lifted
        n0.unfreezeaddress(restricted, p2ah)
        self.mine()
        assert_equal(n0.checkaddressrestriction(p2ah, restricted), False)
        self.fund_anchors(base + "!")
        n0.spendassetauth(p2ah, {recv: {'transfer': {restricted: 5}}})
        self.mine()
        assert_equal(n0.listmyassets(restricted).get(restricted), 905)
        print("R4 freeze P2AH blocks spendassetauth: OK")

    def t_freeze_at_p2ah_address_binds(self):
        """A freeze recorded at the P2AH's address must stop the assets it holds. The
        tags cover both the P2AH and its 20-byte twin, so this reaches the freeze
        whichever identity the verifier uses."""
        n0 = self.nodes[0]
        qual = "#P2AHFZB"
        base = "P2AHFZB"
        restricted = self.setup_restricted(qual, base, 1000)

        p2ah = n0.addassetauthaddress(1, [base + "!"])['address']
        marker = "P2AHFZBMARK"
        self.holders[marker] = n0.getnewpqassetaddress()
        n0.issue(marker, 10, self.holders[marker])
        self.mine()
        self.fund_anchors(marker)
        txid = n0.transfer(marker, 1, p2ah)[0]
        self.mine()
        self.tag(qual, p2ah)
        self.tag(qual, self.legacy_twin(txid))
        self.transfer_restricted(restricted, 100, p2ah)
        n0.sendtoaddress(p2ah, 2)
        self.mine()

        self.fund_anchors(base + "!")
        n0.freezeaddress(restricted, p2ah)
        self.mine()
        assert_equal(n0.checkaddressrestriction(p2ah, restricted), True)

        recv = n0.getnewpqassetaddress()
        self.tag(qual, recv)
        self.fund_anchors(base + "!")
        assert_raises_rpc_error(-4, "bad-txns-restricted-asset-transfer-from-frozen-address",
                                n0.spendassetauth, p2ah, {recv: {'transfer': {restricted: 5}}})
        print("R6 freeze at the P2AH address binds its holdings: OK")

    def t_third_party_inbound_restricted(self):
        n0, n1 = self.nodes[0], self.nodes[1]
        qual = "#P2AHIN"
        base = "P2AHIN"
        restricted = self.setup_restricted(qual, base, 5000)

        p2ah = n0.addassetauthaddress(1, [base + "!"])['address']
        # Keep owner token in wallet so spendassetauth can authorize from key-held root
        self.tag(qual, p2ah)
        n1_holder = n1.getnewpqassetaddress()
        self.tag(qual, n1_holder)
        self.transfer_restricted(restricted, 500, n1_holder)

        n0.sendtoaddress(n1_holder.split('|')[1], 2)
        self.mine()
        n1.transfer(restricted, 80, p2ah)
        n1.sendtoaddress(p2ah, 1.5)
        self.sync_all()
        self.mine()

        utxos = n0.listassetauthutxos(p2ah)
        have = [u for u in utxos if 'asset' in u and u['asset']['name'] == restricted
                and float(u['asset']['amount']) == 80.0]
        assert have, "third-party inbound restricted missing: %s" % utxos
        print("R5 third-party inbound restricted: OK")

    def run_test(self):
        self.activate()
        self.t_untagged_p2ah_rejected()

        # These currently fail on product behaviour that is reported, not worked
        # around. All of them run, so one failure doesn't hide the others.
        failures = []
        for scenario in (self.t_p2ah_qualifier_tag_and_receive,
                         self.t_spendassetauth_restricted_out,
                         self.t_freeze_p2ah_blocks_spend,
                         self.t_freeze_at_p2ah_address_binds,
                         self.t_third_party_inbound_restricted):
            try:
                scenario()
            except (AssertionError, JSONRPCException) as e:
                failures.append("%s: %r" % (scenario.__name__, e))
                self.mine()
        assert not failures, "\n".join(failures)


if __name__ == '__main__':
    AssetAuthRestrictedP2AHTest().main()
