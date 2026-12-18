#!/usr/bin/env python3
# Copyright (c) 2026 The Raven Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.

"""The pin rule for post-quantum asset holders (src/consensus/pqanchorbind.{h,cpp}).

Enforced once protected assets (bit 13) and P2AH (bit 14) are active; the
state is tracked from PQ-asset activation.

- Every transaction that pays an asset to a PQ address (witness v2/v3, not
  P2AH) must also pay RVN to that same address in that transaction, else
  bad-pq-pin-missing. The first RVN output to the address is the pin; any
  amount is valid in consensus (0 included), the dust policy exempts pins of
  1 sat or more (a 0 sat pin is non-standard), any further RVN output to the
  address is ordinary.
- The pin is linked to exactly the asset outputs that transaction paid to that
  address: its batch. Each paying transaction makes its own pin and batch; a
  deposit never touches an existing pin.
- A pin can be spent only if every still-unspent asset of its batch is spent in
  the same transaction, else bad-pq-pin-spend. Batch assets can be spent
  without the pin; once the whole batch is gone the pin is ordinary RVN.
- RVN deposited without an asset is ordinary and never restricted.
- The 5.0.0 rule still holds: spending a protected asset needs an RVN input
  from the same PQ address (bad-pq-asset-anchor); ordinary RVN or a pin spent
  with its batch both satisfy it.
- Protected assets cannot be paid to the classic burn address
  (bad-pq-asset-output); with pins there is nothing to abandon.
- Wallet: wallet asset transactions add the pins themselves (-pqpinamount,
  default 1 sat; node1 runs with 0.5 RVN), and plain RVN sends never spend a
  pin that still holds a batch.
- Spending unconfirmed outputs in the mempool is allowed, but a transaction the
  next block could not hold must not get into the mempool: that would break
  getblocktemplate.

Every refusal is checked in both mempools and in a submitted block; every
accepted step is mined, the resulting state is checked on both nodes, and it
must survive invalidateblock/reconsiderblock of a block in the middle and a
restart of both nodes.
"""

from decimal import Decimal

from test_framework.authproxy import JSONRPCException
from test_framework.messages import CTransaction, CTxOut
from test_framework.mininode import from_hex
from test_framework.rip25 import RIP25TestBase, push, transfer_payload
from test_framework.util import assert_equal, assert_raises_rpc_error, connect_nodes_bi, sync_blocks, sync_mempools

# Standardness on (the framework's config turns it off), so the dust policy for pins is checked
BASE_ARGS = ['-fallbackfee=0.0001', '-vbparams=pq_assets:0:999999999999', '-assetindex', '-txindex',
             '-whitelist=127.0.0.1', '-acceptnonstdtxn=0']
BURN = 'n1BurnXXXXXXXXXXXXXXXXXXXXXXU1qejP'
MISSING = 'bad-pq-pin-missing'
SPEND = 'bad-pq-pin-spend'
FUNDED = 'bad-pq-asset-anchor'
FEE = Decimal('0.2')
SAT = Decimal('0.00000001')
NODE1_PIN = Decimal('0.5')


class PQAnchorBindTest(RIP25TestBase):
    def set_test_params(self):
        self.setup_clean_chain = True
        self.num_nodes = 2
        # node0 validates scripts inline, node1 on the check queue and with its own pin amount
        self.extra_args = [BASE_ARGS + ['-par=1'], BASE_ARGS + ['-pqpinamount=%s' % NODE1_PIN]]

    # ------------------------------------------------------------------ helpers

    def sync(self):
        sync_blocks(self.nodes)

    def raw(self, signer, inputs, outputs, extra=(), prevtxs=None):
        """createrawtransaction, plus extra (script, amount) outputs appended, signed by signer."""
        hex_tx = signer.createrawtransaction([{'txid': t, 'vout': n} for t, n in inputs], outputs)
        tx = from_hex(CTransaction(), hex_tx)
        for script, amount in extra:
            tx.vout.append(CTxOut(int(amount * 100000000), script))
        signed = signer.signrawtransaction(tx.serialize().hex(), prevtxs)
        assert signed['complete'], signed
        return from_hex(CTransaction(), signed['hex'])

    def value(self, outpoint):
        out = self.main_node.gettxout(outpoint[0], outpoint[1], True)
        if out is None:
            # Spent only by a mempool transaction (during a reorg)
            out = self.main_node.gettxout(outpoint[0], outpoint[1], False)
        assert out is not None, 'coin %s:%d is spent' % outpoint
        return out['value']

    def fee_coin(self, signer):
        coin = self.classical_coin(2 * 100000000, signer)
        return (coin['txid'], coin['vout']), Decimal(coin['value']) / 100000000

    def solo(self, signer, outpoint, fee_coin=None):
        """Spend one RVN coin with no asset, plus a classic coin that pays the fee."""
        fee, fee_value = fee_coin or self.fee_coin(signer)
        return self.raw(signer, [outpoint, fee], {self.sink: self.value(outpoint) + fee_value - FEE})

    def fund(self, signer, amount):
        coin = self.classical_coin(int((amount + 1) * 100000000), signer)
        return (coin['txid'], coin['vout']), Decimal(coin['value']) / 100000000

    def decode(self, tx):
        return self.main_node.decoderawtransaction(tx.serialize_with_witness().hex())

    @staticmethod
    def rvn_to(decoded, pq):
        return [out['n'] for out in decoded['vout']
                if pq in out['scriptPubKey'].get('addresses', []) and 'asset' not in out['scriptPubKey']]

    @staticmethod
    def asset_at(decoded, name, holder):
        classic = holder.split('|')[0]
        found = [out['n'] for out in decoded['vout']
                 if out['scriptPubKey'].get('asset', {}).get('name') == name
                 and any(classic in a for a in out['scriptPubKey'].get('addresses', []))]
        assert len(found) == 1, (name, holder, decoded['vout'])
        return found[0]

    def spk(self, pq):
        return bytes.fromhex(self.main_node.validateaddress(pq)['scriptPubKey'])

    def wallet_tx(self, txid):
        return self.main_node.getrawtransaction(txid, True)

    def accept(self, tx):
        """Accepted by the mempool of both nodes and then in a submitted block."""
        for node in self.nodes:
            self.accept_mempool(tx, node)
            self.checks += 1
        self.accept_block([tx])
        self.checks += 1
        tx.rehash()
        return tx.hash

    def reject(self, tx, reason):
        """Refused by both mempools and in a submitted block, on both nodes."""
        for node in self.nodes:
            self.reject_mempool(tx, reason, node)
            self.checks += 1
        self.reject_block([tx], reason, description=reason)
        self.checks += 1

    def deposit(self, pq, amount, sender=None):
        """Send ordinary RVN to an address, mine it, and keep the wallets off the coin."""
        sender = sender or self.main_node
        txid = sender.sendtoaddress(pq, amount)
        self.mine(1, sender)
        self.sync()
        coin = (txid, self.rvn_to(sender.getrawtransaction(txid, True), pq)[0])
        for node in self.nodes:
            try:
                node.lockunspent(False, [{'txid': coin[0], 'vout': coin[1]}])
            except JSONRPCException:
                pass  # not this wallet's coin
        return coin

    # State: per PQ address, its live and freed pins (pin -> unspent batch assets)
    # and its ordinary coins.

    def track(self, pq, signer):
        self.addrs.setdefault(pq, {'signer': signer, 'pins': {}, 'ordinary': []})
        return self.addrs[pq]

    def add_pin(self, pq, pin, batch):
        self.addrs[pq]['pins'][pin] = set(batch)

    def spent(self, outpoints):
        """Remove spent coins from the state: batch assets, pins and ordinary coins."""
        outpoints = set(outpoints)
        for entry in self.addrs.values():
            for pin in list(entry['pins']):
                entry['pins'][pin] -= outpoints
                if pin in outpoints:
                    assert not entry['pins'][pin], ('pin spent with batch left', pin, entry['pins'][pin])
                    del entry['pins'][pin]
            entry['ordinary'] = [coin for coin in entry['ordinary'] if coin not in outpoints]

    def accept_and_track(self, tx, inputs):
        txid = self.accept(tx)
        self.spent(inputs)
        return txid, self.decode(tx)

    def lock(self, pq):
        """Keep the wallet's own sends off the coins this test tracks."""
        entry = self.addrs[pq]
        coins = list(entry['ordinary']) + list(entry['pins'])
        coins = [c for c in coins if self.main_node.gettxout(c[0], c[1], True) is not None]
        if coins:
            entry['signer'].lockunspent(False, [{'txid': t, 'vout': n} for t, n in coins])

    def relock(self):
        for pq in self.addrs:
            self.lock(pq)

    def check_address(self, pq, nodes=None):
        """A pin with batch left can't be spent without it; freed pins and ordinary coins can. On each node."""
        entry = self.addrs[pq]
        coins = list(entry['pins']) + entry['ordinary']
        for coin in coins:
            assert self.main_node.gettxout(coin[0], coin[1], True) is not None, \
                'tracked coin %s:%d at %s was spent: %s' % (coin[0], coin[1], pq, entry)
        fee = self.fee_coin(entry['signer'])
        for node in nodes or self.nodes:
            for coin in coins:
                bound = bool(entry['pins'].get(coin))
                outcome = node.testmempoolaccept([self.solo(entry['signer'], coin, fee).serialize_with_witness().hex()])[0]
                if bound:
                    assert not outcome['allowed'] and SPEND in outcome['reject-reason'], (pq, coin, outcome)
                else:
                    assert outcome['allowed'], (pq, coin, outcome)
                self.checks += 1

    def check_all(self, label):
        self.log.info('  state check: %s (%d addresses, 2 nodes)', label, len(self.addrs))
        for pq in self.addrs:
            self.check_address(pq)

    def holder(self, node):
        h = node.getnewpqassetaddress()
        return h, h.split('|')[1]

    # ------------------------------------------------------------------ test

    def run_test(self):
        self.init_rip25()
        self.checks = 0
        self.addrs = {}
        n0, n1 = self.nodes
        n0.generate(861)
        while n0.getblockchaininfo()['bip9_softforks']['mineable_assets']['status'] != 'active':
            n0.generate(100)
        forks = n0.getblockchaininfo()['bip9_softforks']
        assert_equal(forks['assetauth']['status'], 'active')
        assert_equal(forks['pq_assets']['status'], 'active')
        for _ in range(4):
            n0.sendtoaddress(n1.getnewaddress(), 1000)
        self.mine(1)
        self.sink = n0.getnewaddress()

        self.case('a wallet issue pays the pin in the same transaction', self.test_wallet_issue_pin)
        self.case('RVN deposits without an asset are ordinary', self.test_deposits_are_ordinary)
        self.case('an asset paid to a PQ address without RVN there is refused', self.test_pin_missing)
        self.case('a deposit of asset and RVN makes its own pin; existing pins are untouched',
                  self.test_deposit_makes_own_pin)
        self.case('two RVN outputs to the address: the first is the pin', self.test_two_rvn_outputs)
        self.case('coin selection leaves live pins alone', self.test_wallet_skips_pins)
        self.mid_block = n0.getbestblockhash()
        self.case('a pin is spent only with its whole remaining batch', self.test_pin_needs_whole_batch)
        self.case('batch assets spent without the pin; the emptied pin is ordinary', self.test_batch_without_pin)
        self.case('an unconfirmed pin-and-batch chain in the mempool', self.test_mempool_chain)
        self.case('the 5.0.0 funded-input rule still holds', self.test_funded_input)
        self.case('a 0 sat pin is valid in a block but not standard', self.test_zero_pin)
        self.case('a protected asset cannot go to the classic burn address', self.test_burn_refused)
        self.case('state survives invalidateblock/reconsiderblock and a restart', self.test_reorg_restart)
        self.case('wallet transfer with an RVN change address from a pin-only holder', self.test_wallet_change_address)
        # Last: if it fails, the mempool holds a transaction no block can include
        self.case('an unconfirmed pin spent alone stays out of the mempool', self.test_unconfirmed_pin_alone)
        self.log.info('%d checks over %d addresses, chain height %d', self.checks, len(self.addrs),
                      n0.getblockcount())
        self.finish()

    def test_wallet_issue_pin(self):
        n0, n1 = self.nodes
        self.h1, self.pq1 = self.holder(n0)
        txid = n0.issue('BIND', 1000, self.h1)[0]
        raw = self.wallet_tx(txid)
        pins = self.rvn_to(raw, self.pq1)
        assert_equal(len(pins), 1)
        assert_equal(raw['vout'][pins[0]]['value'], SAT)
        self.mine(1)
        self.bind_coin = (txid, self.asset_at(raw, 'BIND', self.h1))
        self.owner_coin = (txid, self.asset_at(raw, 'BIND!', self.h1))
        self.pin1 = (txid, pins[0])
        self.track(self.pq1, n0)
        self.add_pin(self.pq1, self.pin1, [self.bind_coin, self.owner_coin])
        self.lock(self.pq1)

        # node1 runs with -pqpinamount=0.5
        self.hb, self.pqb = self.holder(n1)
        txid = n1.issue('BINDB', 10, self.hb)[0]
        raw = n1.getrawtransaction(txid, True)
        pins = self.rvn_to(raw, self.pqb)
        assert_equal(len(pins), 1)
        assert_equal(raw['vout'][pins[0]]['value'], NODE1_PIN)
        self.mine(1, n1)
        self.sync()
        self.bindb_coin = (txid, self.asset_at(raw, 'BINDB', self.hb))
        self.bindb_owner = (txid, self.asset_at(raw, 'BINDB!', self.hb))
        self.pinb = (txid, pins[0])
        self.track(self.pqb, n1)
        self.add_pin(self.pqb, self.pinb, [self.bindb_coin, self.bindb_owner])
        self.lock(self.pqb)
        self.check_all('after the issues')

    def test_deposits_are_ordinary(self):
        n0 = self.main_node
        entry = self.addrs[self.pq1]
        deposits = [self.deposit(self.pq1, amount) for amount in (2, 3, 4)]
        entry['ordinary'] += deposits
        self.lock(self.pq1)
        self.reject(self.solo(n0, self.pin1), SPEND)
        # The first deposit is spent alone, in its own block
        tx = self.solo(n0, deposits[0])
        self.accept_and_track(tx, [deposits[0]])
        self.check_all('after RVN deposits')

    def test_pin_missing(self):
        n0 = self.main_node
        entry = self.addrs[self.pq1]
        signer = entry['ordinary'][0]
        fund, fund_value = self.fund(n0, 1)
        total = self.value(signer) + fund_value
        _, other_pq = other = self.holder(n0)
        # The owner token back to its address, RVN only to classic change
        self.reject(self.raw(n0, [self.owner_coin, signer, fund],
                             {self.h1: {'transfer': {'BIND!': 1}}, self.sink: total - FEE}), MISSING)
        # RVN to a different PQ address does not pin this one
        self.reject(self.raw(n0, [self.owner_coin, signer, fund],
                             {self.h1: {'transfer': {'BIND!': 1}}, other_pq: Decimal('1'),
                              self.sink: total - 1 - FEE}), MISSING)
        # Two PQ recipients, RVN to only one of them
        self.reject(self.raw(n0, [self.bind_coin, signer, fund],
                             {other[0]: {'transfer': {'BIND': 10}}, self.h1: {'transfer': {'BIND': 990}},
                              self.pq1: SAT, self.sink: total - SAT - FEE}), MISSING)
        # The same with RVN to both is valid (checked in the mempools only, the coins stay)
        both = self.raw(n0, [self.bind_coin, signer, fund],
                        {other[0]: {'transfer': {'BIND': 10}}, self.h1: {'transfer': {'BIND': 990}},
                         self.pq1: SAT, other_pq: SAT, self.sink: total - 2 * SAT - FEE})
        for node in self.nodes:
            self.accept_mempool(both, node)
            self.checks += 1

    def test_deposit_makes_own_pin(self):
        """node1 moves BINDB into pq1 (which already has a pin) with RVN: a second pin at pq1."""
        n1 = self.nodes[1]
        fund, fund_value = self.fund(n1, 2)
        pin_value = self.value(self.pinb)
        change = n1.getnewaddress()
        outputs = {self.h1: {'transfer': {'BINDB': 1}}, self.pq1: Decimal('0.3'),
                   self.hb: {'transfer': {'BINDB': 9}}, self.pqb: pin_value,
                   change: fund_value - Decimal('0.3') - FEE}
        # The pin of BINDB can't leave without BINDB!, the rest of its batch
        self.reject(self.raw(n1, [self.bindb_coin, self.pinb, fund], outputs), SPEND)
        outputs[self.hb] = {'transfer': {'BINDB': 9, 'BINDB!': 1}}
        inputs = [self.bindb_coin, self.bindb_owner, self.pinb, fund]
        txid, decoded = self.accept_and_track(self.raw(n1, inputs, outputs), inputs)
        # node1's new pin and batch
        self.pinb = (txid, self.rvn_to(decoded, self.pqb)[0])
        self.bindb_coin = (txid, self.asset_at(decoded, 'BINDB', self.hb))
        self.bindb_owner = (txid, self.asset_at(decoded, 'BINDB!', self.hb))
        self.add_pin(self.pqb, self.pinb, [self.bindb_coin, self.bindb_owner])
        self.lock(self.pqb)
        # pq1: the deposit's own pin, linked to the deposited BINDB only. pin1 keeps its batch.
        self.deposit_pin = (txid, self.rvn_to(decoded, self.pq1)[0])
        self.deposited = (txid, self.asset_at(decoded, 'BINDB', self.h1))
        self.add_pin(self.pq1, self.deposit_pin, [self.deposited])
        assert_equal(self.addrs[self.pq1]['pins'][self.pin1], {self.bind_coin, self.owner_coin})
        self.lock(self.pq1)
        self.check_all('after a deposit of asset and RVN into an address with a pin')

    def test_wallet_skips_pins(self):
        # The 3 RVN pin of BIND! at pq1 and node1's 0.5 RVN pin
        for node, pin in ((self.nodes[0], self.two_pin), (self.nodes[1], self.pinb)):
            node.lockunspent(True)
            others = [{'txid': c['txid'], 'vout': c['vout']} for c in node.listunspent(0)
                      if (c['txid'], c['vout']) != pin]
            node.lockunspent(False, others)
            assert_raises_rpc_error(-4, 'Insufficient funds', node.sendtoaddress, node.getnewaddress(),
                                    Decimal('0.1'))
            node.lockunspent(True)
            self.checks += 1
        self.relock()

    def test_two_rvn_outputs(self):
        """BIND! moves back to pq1 signed by an ordinary coin, with two RVN outputs to pq1."""
        n0 = self.main_node
        entry = self.addrs[self.pq1]
        signer = entry['ordinary'][0]
        fund, fund_value = self.fund(n0, 1)
        total = self.value(signer) + fund_value
        inputs = [self.owner_coin, signer, fund]
        outputs = {self.h1: {'transfer': {'BIND!': 1}}, self.pq1: Decimal('3'),
                   self.sink: total - Decimal('3.3') - FEE}
        # Only the pin is exempt from the dust rule: a second 1 sat output is dust
        dusty = self.raw(n0, inputs, dict(outputs, **{self.sink: total - 3 - 2 * SAT - FEE}),
                         extra=[(self.spk(self.pq1), SAT)])
        outcome = n0.testmempoolaccept([dusty.serialize_with_witness().hex()])[0]
        assert not outcome['allowed'] and 'dust' in outcome['reject-reason'], outcome
        self.checks += 1
        tx = self.raw(n0, inputs, outputs, extra=[(self.spk(self.pq1), Decimal('0.3'))])
        txid, decoded = self.accept_and_track(tx, inputs)
        natives = self.rvn_to(decoded, self.pq1)
        assert_equal(len(natives), 2)
        assert_equal(decoded['vout'][natives[0]]['value'], Decimal('3'))
        self.owner_coin = (txid, self.asset_at(decoded, 'BIND!', self.h1))
        self.two_pin = (txid, natives[0])
        self.add_pin(self.pq1, self.two_pin, [self.owner_coin])
        entry['ordinary'].append((txid, natives[1]))
        # pin1's batch is down to BIND
        assert_equal(entry['pins'][self.pin1], {self.bind_coin})
        self.lock(self.pq1)
        self.check_all('after a transfer with two RVN outputs')

    def test_pin_needs_whole_batch(self):
        n0 = self.main_node
        other, other_pq = self.holder(n0)
        fund, fund_value = self.fund(n0, 1)
        # pin1 with an asset that is not in its batch (BIND! belongs to two_pin)
        outputs = {self.h1: {'transfer': {'BIND!': 1}}, self.pq1: SAT, self.sink: fund_value - FEE}
        self.reject(self.raw(n0, [self.owner_coin, self.pin1, fund], outputs), SPEND)
        # The deposit pin with BIND (pin1's batch) instead of its own BINDB
        outputs = {self.h1: {'transfer': {'BIND': 1000}}, self.pq1: SAT,
                   self.sink: fund_value + self.value(self.deposit_pin) - SAT - FEE}
        self.reject(self.raw(n0, [self.bind_coin, self.deposit_pin, fund], outputs), SPEND)
        # pin1 with its whole remaining batch (BIND): a partial transfer, both ends pinned
        inputs = [self.bind_coin, self.pin1, fund]
        outputs = {other: {'transfer': {'BIND': 10}}, other_pq: SAT,
                   self.h1: {'transfer': {'BIND': 990}}, self.pq1: SAT,
                   self.sink: fund_value - FEE}
        txid, decoded = self.accept_and_track(self.raw(n0, inputs, outputs), inputs)
        self.bind_coin = (txid, self.asset_at(decoded, 'BIND', self.h1))
        self.pin990 = (txid, self.rvn_to(decoded, self.pq1)[0])
        self.add_pin(self.pq1, self.pin990, [self.bind_coin])
        self.track(other_pq, n0)
        self.add_pin(other_pq, (txid, self.rvn_to(decoded, other_pq)[0]),
                     [(txid, self.asset_at(decoded, 'BIND', other))])
        self.lock(self.pq1)
        self.lock(other_pq)
        self.check_all('after pin1 left with its batch')

    def test_batch_without_pin(self):
        """BIND! (two_pin's batch) moves signed by the ordinary 0.3 coin: two_pin becomes ordinary."""
        n0 = self.main_node
        entry = self.addrs[self.pq1]
        signer = entry['ordinary'][-1]
        fund, fund_value = self.fund(n0, 3)
        inputs = [self.owner_coin, signer, fund]
        outputs = {self.h1: {'transfer': {'BIND!': 1}}, self.pq1: Decimal('2'),
                   self.sink: fund_value + self.value(signer) - 2 - FEE}
        txid, decoded = self.accept_and_track(self.raw(n0, inputs, outputs), inputs)
        assert_equal(entry['pins'][self.two_pin], set())
        self.owner_coin = (txid, self.asset_at(decoded, 'BIND!', self.h1))
        self.owner_pin = (txid, self.rvn_to(decoded, self.pq1)[0])
        self.add_pin(self.pq1, self.owner_pin, [self.owner_coin])
        self.lock(self.pq1)
        self.check_all('after a batch left without its pin')
        # The freed pin is spent alone, in a block
        tx = self.solo(n0, self.two_pin)
        self.accept_and_track(tx, [self.two_pin])

    def test_mempool_chain(self, length=8):
        """Each transaction spends the previous one's unconfirmed owner token and pin and pins it again."""
        n0, n1 = self.nodes
        owner, pin = self.owner_coin, self.owner_pin
        txids = []
        for _ in range(length):
            value = self.value(pin)
            tx = self.raw(n0, [owner, pin], {self.h1: {'transfer': {'BIND!': 1}}, self.pq1: value - FEE})
            txid = n0.sendrawtransaction(tx.serialize_with_witness().hex())
            decoded = self.decode(tx)
            self.spent([owner, pin])
            owner = (txid, self.asset_at(decoded, 'BIND!', self.h1))
            pin = (txid, self.rvn_to(decoded, self.pq1)[0])
            txids.append(txid)
        sync_mempools(self.nodes)
        assert_equal(sorted(n1.getrawmempool()), sorted(txids))
        self.checks += 1
        # getblocktemplate must stay valid with the chain in the mempool
        n1.getblocktemplate()
        block = n0.generate(1)[0]
        self.sync()
        assert_equal(sorted(n0.getblock(block)['tx'][1:]), sorted(txids))
        assert_equal(n0.getrawmempool(), [])
        self.checks += 2
        self.owner_coin, self.owner_pin = owner, pin
        self.add_pin(self.pq1, pin, [owner])
        self.lock(self.pq1)
        self.check_all('after an %d-transaction mempool chain mined in one block' % length)

    def test_funded_input(self):
        n0 = self.main_node
        entry = self.addrs[self.pq1]
        other, other_pq = self.holder(n0)
        fund, fund_value = self.fund(n0, 1)
        outputs = {other: {'transfer': {'BIND': 1}}, other_pq: SAT,
                   self.h1: {'transfer': {'BIND': 989}}, self.pq1: SAT,
                   self.sink: fund_value - 2 * SAT - FEE}
        # Pins paid, but no RVN input from pq1
        self.reject(self.raw(n0, [self.bind_coin, fund], outputs), FUNDED)
        # Any RVN at the address satisfies it: an ordinary coin, leaving pin990 behind (freed)
        ordinary = self.deposit(self.pq1, 2)
        entry['ordinary'].append(ordinary)
        outputs[self.sink] = fund_value + self.value(ordinary) - 2 * SAT - FEE
        inputs = [self.bind_coin, ordinary, fund]
        txid, decoded = self.accept_and_track(self.raw(n0, inputs, outputs), inputs)
        assert_equal(entry['pins'][self.pin990], set())
        self.bind_coin = (txid, self.asset_at(decoded, 'BIND', self.h1))
        self.add_pin(self.pq1, (txid, self.rvn_to(decoded, self.pq1)[0]), [self.bind_coin])
        self.track(other_pq, n0)
        self.add_pin(other_pq, (txid, self.rvn_to(decoded, other_pq)[0]),
                     [(txid, self.asset_at(decoded, 'BIND', other))])
        self.lock(self.pq1)
        self.lock(other_pq)
        self.check_all('an asset spent with an ordinary coin')

    def test_zero_pin(self):
        """The deposited BINDB at pq1 moves on with its pin to a new address and a 0 sat pin there."""
        n0 = self.main_node
        target, target_pq = self.holder(n0)
        fund, fund_value = self.fund(n0, 1)
        inputs = [self.deposited, self.deposit_pin, fund]
        tx = self.raw(n0, inputs, {target: {'transfer': {'BINDB': 1}}, target_pq: Decimal(0),
                                   self.sink: fund_value + self.value(self.deposit_pin) - FEE})
        for node in self.nodes:
            self.reject_mempool(tx, 'dust', node)
            self.checks += 1
        self.accept_block([tx])
        self.checks += 1
        self.spent(inputs)
        decoded = self.decode(tx)
        tx.rehash()
        pin = (tx.hash, self.rvn_to(decoded, target_pq)[0])
        assert_equal(decoded['vout'][pin[1]]['value'], 0)
        self.track(target_pq, n0)
        self.add_pin(target_pq, pin, [(tx.hash, self.asset_at(decoded, 'BINDB', target))])
        self.lock(target_pq)
        # A 0 sat pin can't be spent alone either (checked in a block: no fee coin needed for that)
        self.reject_block([self.solo(n0, pin)], SPEND, description='0 sat pin spent alone')
        self.checks += 1

    def test_burn_refused(self):
        n0 = self.main_node
        holder, pq = self.holder(n0)
        target, target_pq = self.holder(n0)
        txid = n0.issue('DUSTY', 100, holder)[0]
        self.mine(1)
        issue = self.wallet_tx(txid)
        pin = (txid, self.rvn_to(issue, pq)[0])
        asset = (txid, self.asset_at(issue, 'DUSTY', holder))
        owner = (txid, self.asset_at(issue, 'DUSTY!', holder))
        self.track(pq, n0)
        self.add_pin(pq, pin, [asset, owner])
        self.lock(pq)
        fund, fund_value = self.fund(n0, 1)
        inputs = [owner, asset, pin, fund]
        outputs = {target: {'transfer': {'DUSTY!': 1}}, target_pq: SAT, self.sink: fund_value - FEE}
        burn_classic = (bytes.fromhex(n0.validateaddress(BURN)['scriptPubKey']) + bytes([0xc0]) +
                        push(transfer_payload('DUSTY', 100 * 100000000)) + bytes([0x75]))
        self.reject(self.raw(n0, inputs, outputs, extra=[(burn_classic, Decimal(0))]), 'bad-pq-asset-output')
        # Nothing to abandon: the dust just moves with the owner token under one pin
        outputs[target] = {'transfer': {'DUSTY!': 1, 'DUSTY': 100}}
        txid, decoded = self.accept_and_track(self.raw(n0, inputs, outputs), inputs)
        self.track(target_pq, n0)
        self.add_pin(target_pq, (txid, self.rvn_to(decoded, target_pq)[0]),
                     [(txid, self.asset_at(decoded, name, target)) for name in ('DUSTY', 'DUSTY!')])
        self.lock(target_pq)
        self.check_address(pq)
        self.check_address(target_pq)

    def test_reorg_restart(self):
        n0, n1 = self.nodes
        tip = n0.getbestblockhash()
        height = n0.getblockcount()
        mid_height = n0.getblock(self.mid_block)['height']
        undo = n0.getblockhash(mid_height + 1)
        # A fee coin that exists at the middle block
        fee_coin = next(((c['txid'], c['vout']), c['amount']) for c in n0.listunspent(height - mid_height + 1)
                        if c['amount'] > 2 and not c['address'].startswith('rcrt'))
        two_pin_value = Decimal('3')
        for node in self.nodes:
            node.invalidateblock(undo)
        assert_equal(n0.getblockcount(), mid_height)
        assert_equal(n1.getblockcount(), mid_height)
        self.log.info('  undone %d blocks', height - mid_height)
        # At the middle block two_pin still holds BIND! (freed and spent in the undone blocks), and
        # pin1 holds BIND. The mempool now holds the undone transactions, so check with blocks.
        for pin, value in ((self.two_pin, two_pin_value), (self.pin1, SAT)):
            fee, fee_value = fee_coin
            tx = self.raw(n0, [pin, fee], {self.sink: value + fee_value - FEE},
                          prevtxs=[{'txid': pin[0], 'vout': pin[1], 'scriptPubKey': self.spk(self.pq1).hex(),
                                    'amount': value}])
            self.reject_block([tx], SPEND, description='pin at the middle block')
            self.checks += 1
        for node in self.nodes:
            node.reconsiderblock(undo)
        self.sync()
        assert_equal(n0.getbestblockhash(), tip)
        assert_equal(n1.getbestblockhash(), tip)
        self.check_all('after invalidateblock/reconsiderblock')
        for index in range(self.num_nodes):
            self.restart_node(index, self.extra_args[index])
        connect_nodes_bi(self.nodes, 0, 1)
        self.relock()
        self.check_all('after a restart of both nodes')

    def test_wallet_change_address(self):
        """transfer with an explicit RVN change address, from a holder whose only RVN is its pin."""
        n0 = self.main_node
        holder, pq = self.holder(n0)
        txid = n0.issue('CHANGEADDR', 100, holder)[0]
        self.mine(1)
        pin = (txid, self.rvn_to(self.wallet_tx(txid), pq)[0])
        change = n0.getnewaddress()
        moved = n0.transfer('CHANGEADDR', 1, n0.getnewpqassetaddress(), '', 0, change)[0]
        raw = self.wallet_tx(moved)
        self.mine(1)
        assert pin in {(vin['txid'], vin['vout']) for vin in raw['vin']}
        assert any(change in out['scriptPubKey'].get('addresses', []) for out in raw['vout'])
        # The whole batch moved; what was not sent comes back under a new pin
        new_pins = self.rvn_to(raw, pq)
        assert_equal([raw['vout'][n]['value'] for n in new_pins], [SAT])
        self.track(pq, n0)
        self.add_pin(pq, (moved, new_pins[0]),
                     [(moved, self.asset_at(raw, name, holder)) for name in ('CHANGEADDR', 'CHANGEADDR!')])
        self.lock(pq)
        self.check_address(pq)

    def test_unconfirmed_pin_alone(self):
        n0 = self.main_node
        value = self.value(self.owner_pin)
        parent = self.raw(n0, [self.owner_coin, self.owner_pin],
                          {self.h1: {'transfer': {'BIND!': 1}}, self.pq1: value - FEE})
        decoded = self.decode(parent)
        parent.rehash()
        new_pin = (parent.hash, self.rvn_to(decoded, self.pq1)[0])
        prev = [{'txid': new_pin[0], 'vout': new_pin[1], 'scriptPubKey': self.spk(self.pq1).hex(),
                 'amount': value - FEE}]
        child = self.raw(n0, [new_pin], {self.sink: value - 2 * FEE}, prevtxs=prev)
        # A block holding both is invalid
        self.reject_block([parent, child], SPEND, description='unconfirmed pin spent alone, same block')
        self.checks += 1
        n0.sendrawtransaction(parent.serialize_with_witness().hex())
        outcome = n0.testmempoolaccept([child.serialize_with_witness().hex()])[0]
        self.checks += 1
        # The wallet must not pick the unconfirmed pin for a plain send either
        n0.lockunspent(True)
        others = [{'txid': c['txid'], 'vout': c['vout']} for c in n0.listunspent(0)
                  if (c['txid'], c['vout']) != new_pin]
        n0.lockunspent(False, others)
        wallet = None
        try:
            wallet = n0.sendtoaddress(self.sink, Decimal('0.1'))
        except JSONRPCException as error:
            assert 'Insufficient funds' in error.error['message'], error.error
        n0.lockunspent(True)
        problems = []
        if outcome['allowed']:
            problems.append('mempool accepts a lone spend of the unconfirmed pin %s:%d' % new_pin)
        if wallet:
            problems.append('the wallet spent the unconfirmed pin alone in %s' % wallet)
        stuck = wallet
        if outcome['allowed'] and not wallet:
            child.rehash()
            stuck = n0.sendrawtransaction(child.serialize_with_witness().hex())
        # getblocktemplate must stay valid: the miner has to leave an unmineable spend out
        block = n0.generate(1)[0]
        self.sync()
        mined = n0.getblock(block)['tx']
        assert parent.hash in mined
        self.checks += 1
        if stuck:
            assert stuck not in mined, 'a block holding a lone spend of the pin was mined'
            if stuck in n0.getrawmempool():
                problems.append('it can never be mined, and stays in the mempool after the next block')
            else:
                problems.append('it was left out of the next block and evicted when the parent confirmed')
        assert not problems, '; '.join(problems)
        assert_equal(n0.getrawmempool(), [])


if __name__ == '__main__':
    PQAnchorBindTest().main()
