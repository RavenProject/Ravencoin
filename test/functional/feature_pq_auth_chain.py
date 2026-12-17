#!/usr/bin/env python3
# Copyright (c) 2026 The Raven Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.

"""Every owner token placed at a P2AH must trace back to a PQ-anchored owner.

The P2AH's signatories (the owners its preimage names) have to reach an owner
token placed at a v2/v3 PQ program together with its pin (RVN paid to the same
program in the same transaction, src/consensus/pqanchorbind.h), directly or
through other P2AH vaults.

- A token cannot be deposited into a vault that names that token, or into a
  vault whose mover sits in a vault this token authorizes: the walk is a loop.
- Only the vault a transaction places a token into is checked. Vaults that
  merely name a token that moves are not rechecked.
- Classic assets and classic owner tokens can be deposited into a P2AH. A
  classic owner token cannot be a signatory (addassetauthaddress refuses it),
  until it is moved to a PQ address with its pin, or into a P2AH that traces
  back. A hand-built move to a PQ address without a pin is refused
  (bad-pq-pin-missing), so once the pin rule applies every owner token outside
  a vault is a pinned root and a move can no longer break a vault naming it.
"""

from decimal import Decimal

from test_framework.messages import CTransaction, CTxOut, from_hex
from test_framework.rip25 import push
from test_framework.test_framework import RavenTestFramework
from test_framework.util import assert_equal, assert_raises_rpc_error

NOT_TRACED = "does not trace back to a PQ-anchored owner"
SAT = Decimal("0.00000001")


class PQAuthChainTest(RavenTestFramework):
    def set_test_params(self):
        self.setup_clean_chain = True
        self.num_nodes = 1
        self.extra_args = [[
            "-fallbackfee=0.0001",
            "-vbparams=pq_assets:0:999999999999",
            "-assetindex", "-txindex",
        ]]

    def anchored_root(self, name):
        """Issue `name` to a PQ holder; the issue pays its pin. Returns the holder."""
        node = self.nodes[0]
        holder = node.getnewpqassetaddress()
        txid = node.issue(name, 1, holder)[0]
        node.generate(1)
        assert_equal(self.rvn_to(txid, holder.split("|")[1]), [SAT])
        return holder

    def rvn_to(self, txid, pq):
        """Values of the RVN outputs paying a PQ program, in output order."""
        return [out["value"] for out in self.nodes[0].getrawtransaction(txid, True)["vout"]
                if pq in out["scriptPubKey"].get("addresses", []) and "asset" not in out["scriptPubKey"]]

    def deposit(self, pq):
        """Pay ordinary RVN to a PQ program and return that coin, once mined."""
        node = self.nodes[0]
        txid = node.sendtoaddress(pq, 1)
        node.generate(1)
        out = next(o for o in node.getrawtransaction(txid, True)["vout"]
                   if pq in o["scriptPubKey"].get("addresses", []))
        return {"txid": txid, "vout": out["n"], "amount": out["value"]}

    def run_test(self):
        node = self.nodes[0]
        node.generate(861)
        # Classical owner tokens, created before the PQ rules apply
        node.issue("CLASSICA", 1, node.getnewaddress())
        node.issue("CLASSICB", 1, node.getnewaddress())
        node.issue("CLASSICC", 1, node.getnewaddress())
        node.generate(1)
        while node.getblockchaininfo()["bip9_softforks"]["mineable_assets"]["status"] != "active":
            node.generate(100)
        forks = node.getblockchaininfo()["bip9_softforks"]
        assert_equal(forks["assetauth"]["status"], "active")
        assert_equal(forks["pq_assets"]["status"], "active")

        self.test_loops()
        self.test_classic_owners()
        self.test_dependents_not_rechecked()
        self.test_unrevealed_preimage()

    def test_loops(self):
        self.log.info("A vault naming the token it would hold, directly or through a chain, is refused")
        node = self.nodes[0]
        self.anchored_root("ALPHA")
        self.anchored_root("ECHO")

        loop = node.addassetauthaddress(1, ["ECHO!", "ALPHA!"])["address"]
        assert_raises_rpc_error(-25, "lock it permanently", node.transfer, "ECHO!", 1, loop)

        # ECHO! into a vault ALPHA! authorizes: traces, and reveals the preimage once
        self.vault_a = node.addassetauthaddress(1, ["ALPHA!"])["address"]
        moved = node.transfer("ECHO!", 1, self.vault_a)[0]
        node.generate(1)
        raw = node.getrawtransaction(moved, True)
        carriers = [out for out in raw["vout"] if out["scriptPubKey"]["type"] == "nulldata"]
        assert_equal(len(carriers), 1)

        # ALPHA! into a vault ECHO! authorizes: ECHO! sits in ALPHA!'s vault, a loop
        vault_e = node.addassetauthaddress(1, ["ECHO!"])["address"]
        assert_raises_rpc_error(-25, "anchored", node.transfer, "ALPHA!", 1, vault_e)

        # The preimage is known after a restart, so no second carrier is needed
        self.restart_node(0)
        node = self.nodes[0]
        self.anchored_root("DELTA")
        again = node.transfer("DELTA!", 1, self.vault_a)[0]
        node.generate(1)
        second = node.getrawtransaction(again, True)
        assert_equal([out for out in second["vout"] if out["scriptPubKey"]["type"] == "nulldata"], [])

    def test_classic_owners(self):
        node = self.nodes[0]
        self.log.info("A classic owner token cannot be a signatory")
        for name in ("CLASSICA!", "CLASSICB!"):
            assert_raises_rpc_error(-8, NOT_TRACED, node.addassetauthaddress, 1, [name])
            assert_raises_rpc_error(-8, NOT_TRACED, node.createassetauthaddress, 1, [name])

        self.log.info("A classic owner token can be deposited into a PQ-backed P2AH")
        deposit = node.transfer("CLASSICB!", 1, self.vault_a)[0]
        node.generate(1)
        assert_equal(node.getrawtransaction(deposit, True)["confirmations"], 1)
        held = [u for u in node.listassetauthutxos(self.vault_a)
                if u.get("asset", {}).get("name") == "CLASSICB!"]
        assert_equal(len(held), 1)

        self.log.info("...and once in a P2AH that traces back, it is a valid signatory")
        vault_b = node.addassetauthaddress(1, ["CLASSICB!"])["address"]
        self.anchored_root("BRAVO")
        node.transfer("BRAVO!", 1, vault_b)
        node.sendtoaddress(vault_b, 2)
        node.generate(1)
        spend = node.spendassetauth(vault_b, {node.getnewaddress(): 1})
        assert_equal(sorted(spend["owner_assets_moved"]), ["ALPHA!", "CLASSICB!"])
        node.generate(1)

        self.log.info("A hand-built move of a classic owner token to a PQ address needs its pin")
        bare = node.getnewpqassetaddress()
        bare_pq = bare.split("|")[1]
        assert_raises_rpc_error(-8, NOT_TRACED, node.addassetauthaddress, 1, ["CLASSICC!"])
        token = node.listmyassets("CLASSICC!", True)["CLASSICC!"]["outpoints"][0]
        fund = next(c for c in node.listunspent() if c["amount"] > 2 and "assetName" not in c)
        inputs = [{"txid": token["txid"], "vout": token["vout"]}, {"txid": fund["txid"], "vout": fund["vout"]}]
        change = node.getnewaddress()
        # createrawtransaction adds no pin: without RVN to the program it is refused
        raw = node.createrawtransaction(
            inputs, {bare: {"transfer": {"CLASSICC!": 1}}, change: fund["amount"] - Decimal("0.01")})
        signed = node.signrawtransaction(raw)
        assert_equal(signed["complete"], True)
        assert_raises_rpc_error(-26, "bad-pq-pin-missing", node.sendrawtransaction, signed["hex"])
        # With a 1 sat pin to the program the token is a pinned root, so a valid signatory
        raw = node.createrawtransaction(
            inputs, {bare: {"transfer": {"CLASSICC!": 1}}, bare_pq: SAT,
                     change: fund["amount"] - Decimal("0.01") - SAT})
        signed = node.signrawtransaction(raw)
        assert_equal(signed["complete"], True)
        node.sendrawtransaction(signed["hex"])
        node.generate(1)
        node.addassetauthaddress(1, ["CLASSICC!"])
        node.createassetauthaddress(1, ["CLASSICC!"])

        self.log.info("A classic owner token moved to a PQ address by the wallet is pinned, so a valid signatory")
        assert_raises_rpc_error(-8, NOT_TRACED, node.addassetauthaddress, 1, ["CLASSICA!"])
        holder = node.getnewpqassetaddress()
        moved = node.transfer("CLASSICA!", 1, holder)[0]
        # The transfer pays the 1 sat pin to the program in the same transaction
        assert_equal(self.rvn_to(moved, holder.split("|")[1]), [SAT])
        node.generate(1)
        vault_c = node.addassetauthaddress(1, ["CLASSICA!"])["address"]
        self.anchored_root("CHARLIE")
        node.transfer("CHARLIE!", 1, vault_c)
        node.sendtoaddress(vault_c, 2)
        node.generate(1)
        spend = node.spendassetauth(vault_c, {node.getnewaddress(): 1})
        assert_equal(spend["owner_assets_moved"], ["CLASSICA!"])
        node.generate(1)

    def test_dependents_not_rechecked(self):
        self.log.info("Only the vault a token is placed into is checked, not vaults naming a moved token")
        node = self.nodes[0]
        holder_k = self.anchored_root("KILO")
        self.anchored_root("LIMA")
        self.anchored_root("MIKE")
        vault_k = node.addassetauthaddress(1, ["KILO!"])["address"]
        node.transfer("LIMA!", 1, vault_k)
        node.generate(1)

        # KILO! leaves for another PQ address (hand-built, so the transaction
        # pays the new pin itself). vault_k names it but is not rechecked; it
        # keeps tracing because KILO! lands at a pinned root again
        owner = node.listmyassets("KILO!", True)["KILO!"]["outpoints"][0]
        # KILO's program keeps KILO and its pin: use an ordinary deposit as the funded input
        deposit = self.deposit(holder_k.split("|")[1])
        new_holder = node.getnewpqassetaddress()
        raw = node.createrawtransaction(
            [{"txid": owner["txid"], "vout": owner["vout"]}, {"txid": deposit["txid"], "vout": deposit["vout"]}],
            {new_holder: {"transfer": {"KILO!": 1}}, new_holder.split("|")[1]: SAT,
             node.getnewaddress(): deposit["amount"] - Decimal("0.01") - SAT})
        signed = node.signrawtransaction(raw)
        assert_equal(signed["complete"], True)
        node.sendrawtransaction(signed["hex"])
        node.generate(1)
        assert_equal(node.getrawmempool(), [])
        assert_equal(len([u for u in node.listassetauthutxos(vault_k)
                          if u.get("asset", {}).get("name") == "LIMA!"]), 1)

        # vault_k still traces back: it can be built and can receive another owner
        assert_equal(node.addassetauthaddress(1, ["KILO!"])["address"], vault_k)
        node.transfer("MIKE!", 1, vault_k)
        node.generate(1)
        assert_equal(node.getrawmempool(), [])
        assert_equal(len([u for u in node.listassetauthutxos(vault_k)
                          if u.get("asset", {}).get("name") == "MIKE!"]), 1)

    def test_unrevealed_preimage(self):
        self.log.info("A hand-built deposit must reveal an unknown vault's preimage")
        node = self.nodes[0]
        holder_f = self.anchored_root("FOXT")
        fee_address = node.getnewaddress()
        node.sendtoaddress(fee_address, Decimal("1"))
        node.generate(1)
        fresh = node.addassetauthaddress(1, ["DELTA!"])
        owner = node.listmyassets("FOXT!", True)["FOXT!"]["outpoints"][0]
        pq_f = holder_f.split("|")[1]
        # The ordinary deposit, not the pin the issue paid: spending the pin while
        # FOXT (its batch) stays at the program is bad-pq-pin-spend
        fund = node.listunspent(1, 9999999, [fee_address])[0]
        # Keep the deposit's wallet send off the fee coin
        node.lockunspent(False, [{"txid": fund["txid"], "vout": fund["vout"]}])
        anchor = self.deposit(pq_f)
        node.lockunspent(True)
        change = fund["amount"] + anchor["amount"] - Decimal("0.1")
        raw_hex = node.createrawtransaction(
            [{"txid": owner["txid"], "vout": owner["vout"]},
             {"txid": anchor["txid"], "vout": anchor["vout"]},
             {"txid": fund["txid"], "vout": fund["vout"]}],
            {fresh["address"]: {"transfer": {"FOXT!": 1}}, node.getnewaddress(): change})
        signed = node.signrawtransaction(raw_hex)
        assert_equal(signed["complete"], True)
        # fresh's preimage has never been on chain, so its movers can't be walked
        assert_raises_rpc_error(-26, "bad-txns-assetauth-chain", node.sendrawtransaction, signed["hex"])

        # The same deposit with an OP_RETURN OP_4 <preimage> carrier is accepted:
        # DELTA! sits in vault_a, which ALPHA! at an anchored PQ key authorizes
        tx = from_hex(CTransaction(), raw_hex)
        tx.vout.append(CTxOut(0, bytes([0x6a, 0x54]) + push(bytes.fromhex(fresh["preimage"]))))
        signed = node.signrawtransaction(tx.serialize().hex())
        assert_equal(signed["complete"], True)
        txid = node.sendrawtransaction(signed["hex"])
        node.generate(1)
        assert_equal(node.getrawtransaction(txid, True)["confirmations"], 1)


if __name__ == "__main__":
    PQAuthChainTest().main()
