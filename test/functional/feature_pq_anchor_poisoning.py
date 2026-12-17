#!/usr/bin/env python3
# Copyright (c) 2026 The Raven Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.

"""PQ address poisoning under the pin rule, raw and wallet, mempool and block.

Rules (src/consensus/pqanchorbind.{h,cpp}, enforced once protected assets and
P2AH are both active):
  - Every transaction that pays an asset to a PQ address also pays RVN to that
    address (else bad-pq-pin-missing); the first such output is the pin, linked
    to the assets that transaction paid there (its batch).
  - A pin is spent only with every still-unspent asset of its batch (else
    bad-pq-pin-spend); batch assets can be spent without it, and once the batch
    is gone the pin is ordinary RVN.

What that means for an attacker sending unwanted dust assets to a victim:
  - The attacker pays a pin for every dust transaction (1 sat is standard),
    and every dust transaction is its own batch with its own pin.
  - Dust never ties up anything the victim had: not its ordinary RVN, not its
    own pins, not its own assets. The victim moves its own batch with its own
    pin, or with ordinary RVN, without touching the dust; RVN paid to an
    address without an asset is ordinary.
  - The only coins bound to the dust are the attacker's own pins; the victim may
    sweep a dust batch with its pin whenever it likes, or leave it forever.
  - Wallet plain sends never spend those pins, and wallet asset moves keep
    working with dust present.
  - Nothing is abandoned to a burn address (refused anyway: bad-pq-asset-output).
  - All of it survives a reorg, a restart and -reindex.

node0 is the victim (inline script checks), node1 the attacker (check queue).
Standardness is on, so the attacker's 1 sat pins are shown to relay.
"""

from decimal import Decimal

from test_framework.messages import CTransaction, CTxOut
from test_framework.mininode import from_hex
from test_framework.rip25 import RIP25TestBase
from test_framework.util import assert_equal, connect_nodes_bi, sync_blocks, sync_mempools

BASE_ARGS = ['-assetindex', '-txindex', '-fallbackfee=0.0001', '-vbparams=pq_assets:0:999999999999',
             '-whitelist=127.0.0.1', '-acceptnonstdtxn=0']
MISSING = 'bad-pq-pin-missing'
SPEND = 'bad-pq-pin-spend'
FEE = Decimal('0.2')
SAT = Decimal('0.00000001')
DUST_COUNT = 24


class PQAnchorPoisoningTest(RIP25TestBase):
    def set_test_params(self):
        self.setup_clean_chain = True
        self.num_nodes = 2
        self.extra_args = [['-par=1'] + BASE_ARGS, list(BASE_ARGS)]

    # Counted checks ----------------------------------------------------------

    def accept_mempool(self, tx, node=None):
        super().accept_mempool(tx, node)
        self.checks += 1

    def reject_mempool(self, tx, reason, node=None):
        super().reject_mempool(tx, reason, node)
        self.checks += 1

    def accept_block(self, txs=(), coinbase_outputs=(), node=None):
        block = super().accept_block(txs, coinbase_outputs, node)
        self.checks += 1
        return block

    def reject_block(self, txs=(), reason=None, coinbase_outputs=(), description=''):
        result = super().reject_block(txs, reason, coinbase_outputs, description)
        self.checks += 1
        return result

    # Construction ------------------------------------------------------------

    def holder(self, node):
        h = node.getnewpqassetaddress()
        return h, h.split('|')[1]

    def raw(self, signer, inputs, outputs, extra=(), prevtxs=None):
        """createrawtransaction, plus extra (script, amount) outputs appended, signed by signer."""
        hex_tx = signer.createrawtransaction([{'txid': t, 'vout': n} for t, n in inputs], outputs)
        tx = from_hex(CTransaction(), hex_tx)
        for script, amount in extra:
            tx.vout.append(CTxOut(int(amount * 100000000), script))
        signed = signer.signrawtransaction(tx.serialize().hex(), prevtxs)
        assert signed['complete'], signed
        tx = from_hex(CTransaction(), signed['hex'])
        tx.rehash()
        return tx

    def value(self, outpoint):
        out = self.main_node.gettxout(outpoint[0], outpoint[1], True)
        assert out is not None, 'coin %s:%d is spent' % outpoint
        return out['value']

    def fund(self, signer, amount=1):
        coin = self.classical_coin(int((amount + 1) * 100000000), signer)
        signer.lockunspent(False, [{'txid': coin['txid'], 'vout': coin['vout']}])
        return (coin['txid'], coin['vout']), Decimal(coin['value']) / 100000000

    def solo(self, signer, outpoint):
        """Spend one RVN coin with no asset, plus a classic coin for the fee."""
        coin = self.classical_coin(2 * 100000000, signer)
        fee, fee_value = (coin['txid'], coin['vout']), Decimal(coin['value']) / 100000000
        return self.raw(signer, [outpoint, fee], {self.sink: self.value(outpoint) + fee_value - FEE})

    def decode(self, tx):
        return self.main_node.decoderawtransaction(tx.serialize_with_witness().hex())

    @staticmethod
    def rvn_to(decoded, pq):
        return [out['n'] for out in decoded['vout']
                if pq in out['scriptPubKey'].get('addresses', []) and 'asset' not in out['scriptPubKey']]

    @staticmethod
    def assets_at(decoded, name, holder):
        classic = holder.split('|')[0]
        return [out['n'] for out in decoded['vout']
                if out['scriptPubKey'].get('asset', {}).get('name') == name
                and any(classic in a for a in out['scriptPubKey'].get('addresses', []))]

    def asset_at(self, decoded, name, holder):
        found = self.assets_at(decoded, name, holder)
        assert len(found) == 1, (name, holder, decoded['vout'])
        return found[0]

    def accept(self, tx):
        for node in self.nodes:
            self.accept_mempool(tx, node)
        self.accept_block([tx])
        return tx.hash, self.decode(tx)

    def reject(self, tx, reason):
        for node in self.nodes:
            self.reject_mempool(tx, reason, node)
        self.reject_block([tx], reason, description=reason)

    def assert_bound(self, signer, pin, nodes=None):
        """The pin can't be spent without its batch, on every node."""
        tx = self.solo(signer, pin)
        for node in nodes or self.nodes:
            self.reject_mempool(tx, SPEND, node)

    def assert_free(self, signer, coin, nodes=None):
        tx = self.solo(signer, coin)
        for node in nodes or self.nodes:
            self.accept_mempool(tx, node)

    def deposit(self, pq, amount, sender):
        txid = sender.sendtoaddress(pq, amount)
        self.mine(1, sender)
        coin = (txid, self.rvn_to(sender.getrawtransaction(txid, True), pq)[0])
        for node in self.nodes:
            try:
                node.lockunspent(False, [{'txid': coin[0], 'vout': coin[1]}])
            except Exception:
                pass  # not this wallet's coin
        return coin

    # Test --------------------------------------------------------------------

    def run_test(self):
        self.init_rip25()
        self.checks = 0
        n0, n1 = self.nodes
        n0.generate(861)
        while n0.getblockchaininfo()['bip9_softforks']['mineable_assets']['status'] != 'active':
            n0.generate(100)
        forks = n0.getblockchaininfo()['bip9_softforks']
        assert_equal(forks['assetauth']['status'], 'active')
        assert_equal(forks['pq_assets']['status'], 'active')
        for _ in range(5):
            n0.sendtoaddress(n1.getnewaddress(), 1000)
        self.mine(1)
        self.sink = n0.getnewaddress()
        self.setup_holders()

        self.case('a dust deposit without a pin is refused', self.test_dust_without_pin)
        self.case('dust to an RVN-only victim carries its own pin; the victim\'s RVN stays free',
                  self.test_dust_to_rvn_victim)
        self.case('each dust transaction is its own batch with its own pin', self.test_batch_per_transaction)
        self.case('the owner moves its own batch with its own pin, ignoring the dust', self.test_owner_own_batch)
        self.case('the owner moves its assets with ordinary RVN; its own pin is freed', self.test_owner_ordinary)
        self.case('RVN paid to an address without an asset is ordinary', self.test_rvn_only_deposit)
        self.case('the victim sweeps a dust batch with its pin, or leaves it', self.test_sweep)
        self.case('wallet sends and asset moves with dust present', self.test_wallet)
        self.case('reorg, restart and -reindex keep the dust pins bound', self.test_reorg_restart_reindex)
        self.log.info('checks: %d', self.checks)
        self.finish()

    def setup_holders(self):
        n0, n1 = self.nodes
        # The victim's asset holder V: OWNA and its owner token under one 1 sat pin, no other RVN
        self.hv, self.pqv = self.holder(n0)
        txid = n0.issue('OWNA', 100, self.hv)[0]
        self.mine(1)
        decoded = n0.getrawtransaction(txid, True)
        self.v_pin = (txid, self.rvn_to(decoded, self.pqv)[0])
        assert_equal(decoded['vout'][self.v_pin[1]]['value'], SAT)
        self.owna = (txid, self.asset_at(decoded, 'OWNA', self.hv))
        self.owna_owner = (txid, self.asset_at(decoded, 'OWNA!', self.hv))
        # The victim's RVN-only address R
        self.hr, self.pqr = self.holder(n0)
        self.r_rvn = self.deposit(self.pqr, 5, n0)
        # The attacker's dust, at its own PQ holder with ordinary RVN to sign
        self.ha, self.pqa = self.holder(n1)
        txid = n1.issue('DUST', 1000000, self.ha)[0]
        self.mine(1, n1)
        decoded = n1.getrawtransaction(txid, True)
        self.dust = (txid, self.asset_at(decoded, 'DUST', self.ha))
        self.dust_left = 1000000
        self.a_rvn = self.deposit(self.pqa, 10, n1)
        n0.lockunspent(False, [{'txid': t, 'vout': n} for t, n in (self.v_pin, self.r_rvn)])
        self.mine(1)

    def attacker_tx(self, outputs, extra=()):
        """Spend the attacker's DUST coin with its ordinary RVN (returned), paying outputs."""
        n1 = self.nodes[1]
        fund, fund_value = self.fund(n1)
        out = dict(outputs)
        out[self.pqa] = self.value(self.a_rvn)
        out[n1.getnewaddress()] = fund_value - FEE - sum(v for v in outputs.values() if not isinstance(v, dict)) \
            - sum(amount for _, amount in extra if amount)
        return self.raw(n1, [self.dust, self.a_rvn, fund], out, extra)

    def attacker_commit(self, txid, decoded):
        self.dust = (txid, self.asset_at(decoded, 'DUST', self.ha))
        self.a_rvn = (txid, self.rvn_to(decoded, self.pqa)[0])
        self.nodes[1].lockunspent(False, [{'txid': txid, 'vout': self.a_rvn[1]}])

    def test_dust_without_pin(self):
        for victim in (self.hr, self.hv):
            tx = self.attacker_tx({victim: {'transfer': {'DUST': 1}},
                                   self.ha: {'transfer': {'DUST': self.dust_left - 1}}})
            self.reject(tx, MISSING)

    def test_dust_to_rvn_victim(self):
        n0, n1 = self.nodes
        # DUST_COUNT dust outputs to R in one transaction, with one 1 sat pin for R
        probe = n1.createrawtransaction([{'txid': '00' * 32, 'vout': 0}], {self.hr: {'transfer': {'DUST': 1}}})
        dust_script = from_hex(CTransaction(), probe).vout[0].scriptPubKey
        tx = self.attacker_tx({self.hr: {'transfer': {'DUST': 1}}, self.pqr: SAT,
                               self.ha: {'transfer': {'DUST': self.dust_left - DUST_COUNT}}},
                              extra=[(dust_script, 0)] * (DUST_COUNT - 1))
        txid, decoded = self.accept(tx)
        self.dust_left -= DUST_COUNT
        self.attacker_commit(txid, decoded)
        self.r_dust = [(txid, n) for n in self.assets_at(decoded, 'DUST', self.hr)]
        assert_equal(len(self.r_dust), DUST_COUNT)
        pins = self.rvn_to(decoded, self.pqr)
        assert_equal(len(pins), 1)
        self.r_dust_pin = (txid, pins[0])
        n0.lockunspent(False, [{'txid': txid, 'vout': pins[0]}])
        self.log.info('  attacker: %d dust outputs under one 1 sat pin, %d bytes', DUST_COUNT,
                      len(tx.serialize_with_witness()))
        # The victim's own RVN at R is free, on every node; the attacker's pin is bound to its dust
        self.assert_free(n0, self.r_rvn)
        self.assert_bound(n0, self.r_dust_pin)
        # The pin with all but one dust coin is still refused
        fund, fund_value = self.fund(n0)
        inputs = [self.r_dust_pin] + self.r_dust[:-1] + [fund]
        other, other_pq = self.holder(n0)
        sweep = self.raw(n0, inputs, {other: {'transfer': {'DUST': DUST_COUNT - 1}}, other_pq: SAT,
                                      self.sink: fund_value - FEE})
        self.reject(sweep, SPEND)
        # The victim spends its RVN in a block; the dust is not involved
        txid, _ = self.accept(self.solo(n0, self.r_rvn))
        self.assert_bound(n0, self.r_dust_pin)

    def test_batch_per_transaction(self):
        """The attacker's wallet pays V a pin with every dust transfer; V's own pin keeps its batch."""
        n0, n1 = self.nodes
        n1.lockunspent(True)
        self.v_dust = []
        for _ in range(2):
            txid = n1.transfer('DUST', 1, self.hv)[0]
            decoded = n1.getrawtransaction(txid, True)
            pins = self.rvn_to(decoded, self.pqv)
            assert_equal([decoded['vout'][n]['value'] for n in pins], [SAT])
            self.v_dust.append({'pin': (txid, pins[0]), 'dust': [(txid, self.asset_at(decoded, 'DUST', self.hv))]})
            sync_mempools(self.nodes)
            self.mine(1, n1)
        self.dust_left -= 2
        # The wallet may have moved the attacker's DUST coin and RVN: re-read them
        coins = n1.listmyassets('DUST', True)['DUST']['outpoints']
        held = [c for c in coins if (c['txid'], c['vout']) not in
                {d for batch in self.v_dust for d in batch['dust']} | set(self.r_dust)]
        assert_equal(len(held), 1)
        self.dust = (held[0]['txid'], held[0]['vout'])
        self.dust_left = int(held[0]['amount'])
        self.a_rvn = self.deposit(self.pqa, 10, n1)
        n0.lockunspent(False, [{'txid': b['pin'][0], 'vout': b['pin'][1]} for b in self.v_dust])
        assert self.v_dust[0]['pin'] != self.v_dust[1]['pin']
        for batch in self.v_dust:
            self.assert_bound(n0, batch['pin'])
        self.assert_bound(n0, self.v_pin)
        # One dust batch freed by sweeping its pin with it; the other pin is not affected
        first = self.v_dust[0]
        fund, fund_value = self.fund(n0)
        inputs = [first['pin']] + first['dust'] + [fund]
        sweep = self.raw(n0, inputs, {self.hv: {'transfer': {'DUST': 1}}, self.pqv: SAT,
                                      self.sink: fund_value - FEE})
        txid, decoded = self.accept(sweep)
        first['pin'] = (txid, self.rvn_to(decoded, self.pqv)[0])
        first['dust'] = [(txid, self.asset_at(decoded, 'DUST', self.hv))]
        n0.lockunspent(False, [{'txid': txid, 'vout': first['pin'][1]}])
        self.assert_bound(n0, self.v_dust[1]['pin'])

    def test_owner_own_batch(self):
        """V has no ordinary RVN: its own pin with its own batch moves OWNA, the dust stays."""
        n0 = self.main_node
        other, other_pq = self.holder(n0)
        fund, fund_value = self.fund(n0)
        # Its own pin with part of its batch: refused, the dust is irrelevant to that
        self.reject(self.raw(n0, [self.owna, self.v_pin, fund],
                             {other: {'transfer': {'OWNA': 10}}, other_pq: SAT,
                              self.hv: {'transfer': {'OWNA': 90}}, self.pqv: SAT,
                              self.sink: fund_value - FEE}), SPEND)
        inputs = [self.owna, self.owna_owner, self.v_pin, fund]
        tx = self.raw(n0, inputs, {other: {'transfer': {'OWNA': 10}}, other_pq: SAT,
                                   self.hv: {'transfer': {'OWNA': 90, 'OWNA!': 1}}, self.pqv: SAT,
                                   self.sink: fund_value - FEE})
        txid, decoded = self.accept(tx)
        self.owna = (txid, self.asset_at(decoded, 'OWNA', self.hv))
        self.owna_owner = (txid, self.asset_at(decoded, 'OWNA!', self.hv))
        self.v_pin = (txid, self.rvn_to(decoded, self.pqv)[0])
        n0.lockunspent(False, [{'txid': txid, 'vout': self.v_pin[1]}])
        for batch in self.v_dust:
            self.assert_bound(n0, batch['pin'])
            for coin in batch['dust']:
                assert n0.gettxout(coin[0], coin[1], True) is not None
        self.assert_bound(n0, self.v_pin)

    def test_owner_ordinary(self):
        """OWNA moves signed by ordinary RVN at V, leaving OWNA! with V's pin; then OWNA! too: the pin is free."""
        n0 = self.main_node
        signer = self.deposit(self.pqv, 3, n0)
        other, other_pq = self.holder(n0)
        fund, fund_value = self.fund(n0)
        inputs = [self.owna, signer, fund]
        tx = self.raw(n0, inputs, {other: {'transfer': {'OWNA': 90}}, other_pq: SAT,
                                   self.sink: fund_value + 3 - SAT - FEE})
        self.accept(tx)
        self.assert_bound(n0, self.v_pin)
        signer = self.deposit(self.pqv, 3, n0)
        fund, fund_value = self.fund(n0)
        tx = self.raw(n0, [self.owna_owner, signer, fund],
                      {other: {'transfer': {'OWNA!': 1}}, other_pq: SAT, self.sink: fund_value + 3 - SAT - FEE})
        self.accept(tx)
        # V's own pin is ordinary now; the dust pins are still bound to the dust
        self.assert_free(n0, self.v_pin)
        for batch in self.v_dust:
            self.assert_bound(n0, batch['pin'])
        self.accept(self.solo(n0, self.v_pin))

    def test_rvn_only_deposit(self):
        """The attacker pays V RVN in two outputs, no asset: both ordinary, the victim spends them."""
        n0, n1 = self.nodes
        fund, fund_value = self.fund(n1, 3)
        spk = bytes.fromhex(n0.validateaddress(self.pqv)['scriptPubKey'])
        tx = self.raw(n1, [fund], {self.pqv: Decimal('1'), n1.getnewaddress(): fund_value - 2 - FEE},
                      extra=[(spk, Decimal('1'))])
        txid, decoded = self.accept(tx)
        coins = [(txid, n) for n in self.rvn_to(decoded, self.pqv)]
        assert_equal(len(coins), 2)
        n0.lockunspent(False, [{'txid': t, 'vout': n} for t, n in coins])
        for coin in coins:
            self.assert_free(n0, coin)
        self.accept(self.solo(n0, coins[0]))
        self.v_ordinary = coins[1]

    def test_sweep(self):
        """The victim sweeps R's dust batch with its pin to a fresh holder of its own; V's other batch stays."""
        n0 = self.main_node
        target, target_pq = self.holder(n0)
        fund, fund_value = self.fund(n0)
        inputs = [self.r_dust_pin] + self.r_dust + [fund]
        tx = self.raw(n0, inputs, {target: {'transfer': {'DUST': DUST_COUNT}}, target_pq: SAT,
                                   self.sink: fund_value - FEE})
        txid, decoded = self.accept(tx)
        assert_equal(n0.gettxout(self.r_dust_pin[0], self.r_dust_pin[1], True), None)
        self.target_pin = (txid, self.rvn_to(decoded, target_pq)[0])
        n0.lockunspent(False, [{'txid': txid, 'vout': self.target_pin[1]}])
        self.assert_bound(n0, self.target_pin)
        for batch in self.v_dust:
            self.assert_bound(n0, batch['pin'])

    def test_wallet(self):
        n0 = self.main_node
        n0.lockunspent(True)
        live = [batch['pin'] for batch in self.v_dust] + [self.target_pin]
        for _ in range(3):
            txid = n0.sendtoaddress(n0.getnewaddress(), 2000)
            spent = {(vin['txid'], vin['vout']) for vin in n0.getrawtransaction(txid, True)['vin']}
            assert not spent & set(live), (spent, live)
            self.checks += 1
        self.mine(1)
        # A wallet issue to V and a partial transfer from V with the dust batches present
        txid = n0.issue('OWNB', 50, self.hv)[0]
        self.mine(1)
        decoded = n0.getrawtransaction(txid, True)
        assert_equal([decoded['vout'][n]['value'] for n in self.rvn_to(decoded, self.pqv)], [SAT])
        before = n0.listaddressesbyasset('DUST')
        other, _ = self.holder(n0)
        txid = n0.transferfromaddress('OWNB', self.hv, 20, other)[0]
        sync_mempools(self.nodes)
        assert txid in self.nodes[1].getrawmempool()
        self.mine(1)
        self.checks += 1
        assert_equal(sum(Decimal(str(v)) for v in n0.listaddressesbyasset('OWNB').values()), 50)
        assert_equal(n0.listmyassets('OWNB')['OWNB'], 50)
        # The dust stays where it was (the wallet may sweep a batch with its pin, but back to V)
        assert_equal(n0.listaddressesbyasset('DUST'), before)
        self.checks += 1
        # The victim's wallet can't spend the dust pins as RVN
        for pin in live:
            if n0.gettxout(pin[0], pin[1], True) is not None:
                self.assert_bound(n0, pin)

    def test_reorg_restart_reindex(self):
        n0, n1 = self.nodes
        pin = self.v_dust[1]['pin']
        dust_coin = self.v_dust[1]['dust'][0]
        assert n0.gettxout(pin[0], pin[1], True) is not None, 'pin spent by the wallet'
        block = n0.getblock(n0.getrawtransaction(pin[0], True)['blockhash'])
        tip = n0.getbestblockhash()
        self.log.info('  invalidate the block of the second dust batch to V')
        for node in self.nodes:
            node.invalidateblock(block['hash'])
        # The batch is back in the mempools only
        for node in self.nodes:
            assert pin[0] in node.getrawmempool(), node.index
        assert_equal(n0.gettxout(pin[0], pin[1], True)['value'], SAT)
        assert_equal(n0.gettxout(pin[0], pin[1], False), None)
        for node in self.nodes:
            node.reconsiderblock(block['hash'])
        sync_blocks(self.nodes)
        assert_equal(n0.getbestblockhash(), tip)
        self.assert_bound(n0, pin)
        self.log.info('  restart node0, -reindex node1, then node0')
        self.restart_node(0, self.extra_args[0])
        self.restart_node(1, self.extra_args[1] + ['-reindex'])
        connect_nodes_bi(self.nodes, 0, 1)
        sync_blocks(self.nodes)
        self.restart_node(0, self.extra_args[0] + ['-reindex'])
        connect_nodes_bi(self.nodes, 0, 1)
        sync_blocks(self.nodes)
        assert_equal(n0.getbestblockhash(), tip)
        self.main_node = self.nodes[0]
        self.queue_nodes = [self.nodes[1]]
        self.assert_bound(self.nodes[0], pin)
        self.reject_block([self.solo(self.nodes[0], pin)], SPEND, description='dust pin after reindex')
        # With its batch it goes
        fund, fund_value = self.fund(self.nodes[0])
        target, target_pq = self.holder(self.nodes[0])
        self.accept(self.raw(self.nodes[0], [pin, dust_coin, fund],
                             {target: {'transfer': {'DUST': 1}}, target_pq: SAT, self.sink: fund_value - FEE}))


if __name__ == '__main__':
    PQAnchorPoisoningTest().main()
