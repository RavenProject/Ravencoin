#!/usr/bin/env python3
# Copyright (c) 2026 The Raven Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.

"""Wallet side of post-quantum asset pins (src/consensus/pqanchorbind.h).

Once protected assets (bit 13) and P2AH (bit 14) are active, every transaction
that pays an asset to a PQ address must also pay that address RVN; the first
such output is the pin, linked to that transaction's assets at the address
(its batch). A pin can only be spent together with every remaining asset of
its batch.

Checked through wallet RPCs only, every transaction accepted by both mempools,
mined, and asset supplies conserved:

- issue to a PQ holder adds a 1 sat pin (exempt from the dust rule);
- a partial transfer signed by ordinary RVN at the source returns that RVN to
  the source after the source's new pin, and pins the destination;
- a partial transfer from a holder with only a pin moves the pin's whole batch
  (including the owner token) and returns what was not requested, re-pinned;
- moving the last asset of a batch frees its pin;
- plain sends never spend a pin; the wallet cannot spend its pins' RVN;
- -pqpinamount sets the pin (5 sats on node1); 0 is refused at startup;
- spendassetauth whose signatory owner token sits in a pinned batch at a PQ
  holder with no ordinary RVN;
- restricted asset transfer to a tagged PQ holder gets a pin.
"""

from decimal import Decimal

from test_framework.test_framework import RavenTestFramework
from test_framework.util import assert_equal, assert_raises_rpc_error, connect_nodes_bi, sync_blocks, sync_mempools

BASE_ARGS = ['-fallbackfee=0.0001', '-vbparams=pq_assets:0:999999999999', '-assetindex', '-txindex',
             '-whitelist=127.0.0.1']
SAT = Decimal('0.00000001')
PIN0 = SAT
PIN1 = 5 * SAT


class PQPinWalletTest(RavenTestFramework):
    def set_test_params(self):
        self.setup_clean_chain = True
        self.num_nodes = 2
        self.extra_args = [BASE_ARGS, BASE_ARGS + ['-pqpinamount=0.00000005']]

    # ------------------------------------------------------------------ helpers

    def holder(self, node):
        descriptor = node.getnewpqassetaddress()
        holder_id, pq = descriptor.split('|')
        self.pq_of[holder_id] = pq
        return descriptor, holder_id, pq

    def decoded(self, txid):
        return self.nodes[0].getrawtransaction(txid, True)

    @staticmethod
    def rvn_to(decoded, pq):
        return [out for out in decoded['vout']
                if pq in out['scriptPubKey'].get('addresses', []) and 'asset' not in out['scriptPubKey']]

    @staticmethod
    def assets_at(decoded, holder_id):
        return [out for out in decoded['vout']
                if 'asset' in out['scriptPubKey']
                and any(holder_id in a for a in out['scriptPubKey'].get('addresses', []))]

    def supply(self, name):
        return sum(Decimal(str(v)) for v in self.nodes[0].listaddressesbyasset(name).values())

    def check_supply(self):
        for name, amount in self.supplies.items():
            assert_equal(self.supply(name), Decimal(amount))

    def settle(self, txid):
        """In both mempools, mined, pins present, nothing burned."""
        sync_mempools(self.nodes)
        for node in self.nodes:
            assert txid in node.getrawmempool(), (txid, node.index)
        decoded = self.decoded(txid)
        # Every known PQ holder paid an asset also gets RVN, and the first RVN output is the pin
        for holder_id, pq in self.pq_of.items():
            if self.assets_at(decoded, holder_id):
                rvn = self.rvn_to(decoded, pq)
                assert rvn, ('no pin for', holder_id, decoded['vout'])
        self.nodes[0].generate(1)
        sync_blocks(self.nodes)
        assert self.decoded(txid)['confirmations'] >= 1
        self.check_supply()
        return decoded

    def ordinary_at(self, node, pq):
        """Unspent RVN coins at pq above the pin size."""
        return [(u['txid'], u['vout']) for u in node.listunspent(0)
                if u['address'] == pq and u['amount'] > Decimal('0.001')]

    def inputs(self, decoded):
        return {(vin['txid'], vin['vout']) for vin in decoded['vin']}

    def outpoint(self, txid, out):
        return (txid, out['n'])

    def solo_spend_allowed(self, node, outpoint, value):
        """Whether a tx spending this RVN coin, plus a classic coin for the fee, is accepted."""
        fee_coin = next(u for u in node.listunspent() if u['amount'] > 1 and u['address'].startswith(('m', 'n', 'R'))
                        and 'asset' not in u)
        raw = node.createrawtransaction(
            [{'txid': outpoint[0], 'vout': outpoint[1]}, {'txid': fee_coin['txid'], 'vout': fee_coin['vout']}],
            {node.getnewaddress(): fee_coin['amount'] + value - Decimal('0.1')})
        signed = node.signrawtransaction(raw)
        assert signed['complete'], signed
        return node.testmempoolaccept([signed['hex']])[0]

    # ------------------------------------------------------------------ test

    def run_test(self):
        n0, n1 = self.nodes
        self.pq_of = {}
        self.supplies = {}
        n0.generate(861)
        while n0.getblockchaininfo()['bip9_softforks']['mineable_assets']['status'] != 'active':
            n0.generate(100)
        forks = n0.getblockchaininfo()['bip9_softforks']
        assert_equal(forks['assetauth']['status'], 'active')
        assert_equal(forks['pq_assets']['status'], 'active')
        for _ in range(4):
            n0.sendtoaddress(n1.getnewaddress(), 2000)
        n0.generate(1)
        sync_blocks(self.nodes)

        self.test_issue_pin()
        self.test_ordinary_signer()
        self.test_whole_batch()
        self.test_unconfirmed_pin()
        self.test_last_asset_frees_pin()
        self.test_plain_send_skips_pins()
        self.test_node1_pin_amount()
        self.test_spendassetauth_batch()
        self.test_restricted()
        self.test_restart_and_balance()

    def test_issue_pin(self):
        self.log.info('issue to a PQ holder pays a 1 sat pin, accepted and mined')
        n0 = self.nodes[0]
        self.ha, self.ida, self.pqa = self.holder(n0)
        txid = n0.issue('PINA', 1000, self.ha)[0]
        self.supplies.update({'PINA': 1000, 'PINA!': 1})
        decoded = self.settle(txid)
        rvn = self.rvn_to(decoded, self.pqa)
        assert_equal(len(rvn), 1)
        assert_equal(rvn[0]['value'], PIN0)
        assert_equal(len(self.assets_at(decoded, self.ida)), 2)  # asset and owner token: one batch
        self.pin_a = self.outpoint(txid, rvn[0])
        # The pin can't be spent while its batch is unspent
        outcome = self.solo_spend_allowed(n0, self.pin_a, PIN0)
        assert not outcome['allowed'] and 'bad-pq-pin-spend' in outcome['reject-reason'], outcome

    def test_ordinary_signer(self):
        self.log.info('partial transfer signed by ordinary RVN returns it to the source after a new pin')
        n0, n1 = self.nodes
        deposit = n0.sendtoaddress(self.pqa, 2)
        n0.generate(1)
        self.signer_a = self.outpoint(deposit, self.rvn_to(self.decoded(deposit), self.pqa)[0])
        self.hd, self.idd, self.pqd = self.holder(n1)
        txid = n0.transfer('PINA', 100, self.hd)[0]
        decoded = self.settle(txid)
        spent = self.inputs(decoded)
        assert self.signer_a in spent
        assert self.pin_a not in spent
        # destination: asset and its 1 sat pin
        assert_equal([o['scriptPubKey']['asset']['amount'] for o in self.assets_at(decoded, self.idd)], [100])
        assert_equal([o['value'] for o in self.rvn_to(decoded, self.pqd)], [PIN0])
        # source: asset change, a new pin first, then the 2 RVN signer back
        assert_equal([o['scriptPubKey']['asset']['amount'] for o in self.assets_at(decoded, self.ida)], [900])
        assert_equal([o['value'] for o in self.rvn_to(decoded, self.pqa)], [PIN0, Decimal(2)])
        returned = self.rvn_to(decoded, self.pqa)
        self.pin_a900 = self.outpoint(txid, returned[0])
        self.signer_a = self.outpoint(txid, returned[1])
        assert self.pin_a900 in [(u['txid'], u['vout']) for u in n0.listunspent()]
        # The returned signer counts as change, not as a payment to self
        details = n0.gettransaction(txid)['details']
        assert not any(d.get('address') == self.pqa and d['category'] == 'send' for d in details), details

    def test_whole_batch(self):
        self.log.info('partial transfer with only a pin moves the whole batch and re-pins')
        n0, n1 = self.nodes
        self.hb, self.idb, self.pqb = self.holder(n0)
        txid = n0.issue('PINB', 1000, self.hb)[0]
        self.supplies.update({'PINB': 1000, 'PINB!': 1})
        decoded = self.settle(txid)
        pin = self.outpoint(txid, self.rvn_to(decoded, self.pqb)[0])
        txid = n0.transfer('PINB', 100, self.hd)[0]
        decoded = self.settle(txid)
        spent = self.inputs(decoded)
        assert pin in spent, 'the pin signs'
        names = sorted((o['scriptPubKey']['asset']['name'], o['scriptPubKey']['asset']['amount'])
                       for o in self.assets_at(decoded, self.idb))
        assert_equal(names, [('PINB', 900), ('PINB!', 1)])
        assert_equal([o['value'] for o in self.rvn_to(decoded, self.pqb)], [PIN0])
        self.pin_b = self.outpoint(txid, self.rvn_to(decoded, self.pqb)[0])

    def test_unconfirmed_pin(self):
        self.log.info('an unconfirmed pin signs with its batch (mempool chain)')
        n0 = self.nodes[0]
        hu, idu, pqu = self.holder(n0)
        deposit = n0.transfer('PINA', 5, hu)[0]
        pin = self.outpoint(deposit, self.rvn_to(self.decoded(deposit), pqu)[0])
        txid = n0.transferfromaddress('PINA', hu, 2, self.hd)[0]
        decoded = self.decoded(txid)
        assert pin in self.inputs(decoded), 'the unconfirmed pin is freed with its whole batch'
        assert_equal([o['scriptPubKey']['asset']['amount'] for o in self.assets_at(decoded, idu)], [3])
        assert_equal([o['value'] for o in self.rvn_to(decoded, pqu)], [PIN0])
        self.pin_u = self.outpoint(txid, self.rvn_to(decoded, pqu)[0])
        sync_mempools(self.nodes)
        assert deposit in self.nodes[1].getrawmempool()
        self.settle(txid)

    def test_last_asset_frees_pin(self):
        self.log.info('moving the last asset of a batch frees its pin')
        n0 = self.nodes[0]
        # pin_a's batch holds only PINA! now (PINA 1000 moved). Ordinary RVN signs.
        # (Plain coin selection may have used the earlier signer to fund a fee.)
        deposit = n0.sendtoaddress(self.pqa, 2)
        self.settle(deposit)
        self.signer_a = self.outpoint(deposit, self.rvn_to(self.decoded(deposit), self.pqa)[0])
        n0.lockunspent(False, [{'txid': t, 'vout': v} for t, v in self.ordinary_at(n0, self.pqa)
                               if (t, v) != self.signer_a])
        hx, idx, pqx = self.holder(n0)
        txid = n0.transfer('PINA!', 1, hx)[0]
        decoded = self.settle(txid)
        spent = self.inputs(decoded)
        assert self.pin_a not in spent
        assert self.signer_a in spent
        n0.lockunspent(True)
        outcome = self.solo_spend_allowed(n0, self.pin_a, PIN0)
        assert outcome['allowed'], outcome
        # A pin that still holds its batch stays bound
        outcome = self.solo_spend_allowed(n0, self.pin_u, PIN0)
        assert not outcome['allowed'] and 'bad-pq-pin-spend' in outcome['reject-reason'], outcome
        self.signer_a = self.outpoint(txid, self.rvn_to(decoded, self.pqa)[-1])

    def test_plain_send_skips_pins(self):
        self.log.info('plain sends never spend a pin')
        n0 = self.nodes[0]
        live = [self.pin_u, self.pin_b]
        for _ in range(3):
            txid = n0.sendtoaddress(n0.getnewaddress(), 5000)
            decoded = self.settle(txid)
            for pin in live:
                assert pin not in self.inputs(decoded)
        for pin in live:
            assert n0.gettxout(pin[0], pin[1]) is not None

    def test_node1_pin_amount(self):
        self.log.info('-pqpinamount=0.00000005 on node1')
        n0, n1 = self.nodes
        hn, idn, pqn = self.holder(n1)
        txid = n1.issue('PINN', 50, hn)[0]
        self.supplies.update({'PINN': 50, 'PINN!': 1})
        decoded = self.settle(txid)
        assert_equal([o['value'] for o in self.rvn_to(decoded, pqn)], [PIN1])
        # Partial transfer from a pins-only holder to node0: both ends get 5 sat pins
        he, ide, pqe = self.holder(n0)
        txid = n1.transfer('PINN', 20, he)[0]
        decoded = self.settle(txid)
        assert_equal([o['value'] for o in self.rvn_to(decoded, pqe)], [PIN1])
        assert_equal([o['value'] for o in self.rvn_to(decoded, pqn)], [PIN1])
        names = sorted((o['scriptPubKey']['asset']['name'], o['scriptPubKey']['asset']['amount'])
                       for o in self.assets_at(decoded, idn))
        assert_equal(names, [('PINN', 30), ('PINN!', 1)])

    def test_spendassetauth_batch(self):
        self.log.info('spendassetauth: signatory owner in a pinned batch at a holder with no ordinary RVN')
        n0 = self.nodes[0]
        hv, idv, pqv = self.holder(n0)
        txid = n0.issue('VAULT', 3, hv)[0]
        self.supplies.update({'VAULT': 3, 'VAULT!': 1})
        decoded = self.settle(txid)
        pin = self.outpoint(txid, self.rvn_to(decoded, pqv)[0])
        p2ah = n0.addassetauthaddress(1, ['VAULT!'])['address']
        fund = n0.sendtoaddress(p2ah, 10)
        self.settle(fund)
        sink = n0.getnewaddress()
        result = n0.spendassetauth(p2ah, {sink: 1})
        decoded = self.settle(result['txid'])
        assert pin in self.inputs(decoded), 'the pin signs, with its whole batch'
        names = sorted((o['scriptPubKey']['asset']['name'], o['scriptPubKey']['asset']['amount'])
                       for o in self.assets_at(decoded, idv))
        assert_equal(names, [('VAULT', 3), ('VAULT!', 1)])
        assert_equal([o['value'] for o in self.rvn_to(decoded, pqv)], [PIN0])
        assert any(o['value'] == 1 and sink in o['scriptPubKey'].get('addresses', []) for o in decoded['vout'])
        # Again, now with ordinary RVN at the holder: it signs and is returned
        deposit = n0.sendtoaddress(pqv, 3)
        self.settle(deposit)
        result = n0.spendassetauth(p2ah, {sink: 1})
        decoded = self.settle(result['txid'])
        assert_equal(sorted(o['value'] for o in self.rvn_to(decoded, pqv)), [PIN0, Decimal(3)])
        assert_equal(self.rvn_to(decoded, pqv)[0]['value'], PIN0)
        assert_equal([o['scriptPubKey']['asset']['name'] for o in self.assets_at(decoded, idv)], ['VAULT!'])

    def test_restricted(self):
        self.log.info('restricted asset transfer to a tagged PQ holder gets a pin')
        n0, n1 = self.nodes
        hr, idr, pqr = self.holder(n0)
        self.settle(n0.issue('RBASE', 1, hr)[0])
        self.supplies.update({'RBASE': 1, 'RBASE!': 1})
        hq, idq, pqq = self.holder(n0)
        self.settle(n0.issuequalifierasset('#RTAG', 1, hq)[0])
        self.supplies['#RTAG'] = 1
        hs, ids, pqs = self.holder(n0)
        ht, idt, pqt = self.holder(n1)
        for target in (ids, idt):
            self.settle(n0.addtagtoaddress('#RTAG', target)[0])
        txid = n0.issuerestrictedasset('$RBASE', 100, '#RTAG', hs)[0]
        self.supplies.update({'$RBASE': 100})
        decoded = self.settle(txid)
        assert_equal([o['value'] for o in self.rvn_to(decoded, pqs)], [PIN0])
        txid = n0.transfer('$RBASE', 10, ht)[0]
        decoded = self.settle(txid)
        assert_equal([o['value'] for o in self.rvn_to(decoded, pqt)], [PIN0])
        assert_equal([o['value'] for o in self.rvn_to(decoded, pqs)], [PIN0])
        assert_equal(sorted(o['scriptPubKey']['asset']['amount'] for o in self.assets_at(decoded, ids)), [90])
        assert_equal(n1.listmyassets('$RBASE')['$RBASE'], 10)

    def test_restart_and_balance(self):
        self.log.info('restart node1; -pqpinamount=0 is refused; the wallet cannot spend its pins')
        n0 = self.nodes[0]
        self.stop_node(1)
        self.assert_start_raises_init_error(1, BASE_ARGS + ['-pqpinamount=0'], 'Invalid amount for -pqpinamount')
        self.start_node(1, self.extra_args[1])
        connect_nodes_bi(self.nodes, 0, 1)
        sync_blocks(self.nodes)
        n1 = self.nodes[1]
        assert_equal(n1.listmyassets('PINN')['PINN'], 30)
        live_pins = [u for u in n1.listunspent()
                     if u['amount'] < Decimal('0.0001') and u['address'] in self.pq_of.values()]
        assert live_pins, n1.listunspent()
        pinned = sum(u['amount'] for u in live_pins)
        balance = n1.getbalance()
        assert_raises_rpc_error(-4, 'Insufficient funds', n1.sendtoaddress, n0.getnewaddress(), balance, '', '', True)
        txid = n1.sendtoaddress(n0.getnewaddress(), balance - pinned, '', '', True)
        decoded = self.settle(txid)
        for pin in live_pins:
            assert (pin['txid'], pin['vout']) not in self.inputs(decoded)
        assert_equal(n1.getbalance(), pinned)
        self.check_supply()


if __name__ == '__main__':
    PQPinWalletTest().main()
