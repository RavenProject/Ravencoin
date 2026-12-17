#!/usr/bin/env python3
# Copyright (c) 2026 The Raven Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.

"""Long dependent chains of RIP-25 transactions, unconfirmed and across blocks.

PQ pins (src/consensus/pqanchorbind.h): every transaction paying an asset to
a PQ program pays it RVN; the first such output is the pin of that batch. A
pin is spent only with every still-unspent asset of its batch
(bad-pq-pin-spend); batch assets may move without it.

1. Hop chains: one protected asset hops across >= 26 distinct PQ holders
   while unconfirmed, through the wallet (each hop pins the receiver with
   1 sat, the sender's pin signs with its batch) and by raw transactions (the
   travelling pin carries the fee RVN). Each chain is mined part per block, or
   all in one block. At every hop the receiving program's new pin is checked
   by behaviour: in a block after the chain prefix a pin-only spend and a pure
   top-up are rejected, a move in place with a new pin is accepted, a second
   RVN output is ordinary; once confirmed the same holds in the mempool.
2. Pin chain: one program re-pinned by 22 successive spends of its asset or
   owner token, each with its own pin (the owner split off the issue batch by
   a spend signed with ordinary RVN), unconfirmed and then mined across
   blocks. Every intermediate pin-only spend is rejected; extra RVN outputs are
   ordinary. The mempool replays only a tx's unconfirmed ancestors into the
   pin state (as the miner does), so each step descends from the one before:
   a pin-only spend of an unconfirmed pin is refused. A third-party deposit into the
   program brings its own pin and does not tie up the program's pins.
3. Mixed chain: PQ native RVN, protected asset transfer, P2AH deposit, owner
   token deposit with a preimage reveal and P2AH spend, 41 dependent
   transactions, against -limitancestorcount (too-long-mempool-chain at the
   limit, a smaller limit at restart trims the persisted chain).
4. Reorg and restart: a block in the middle of every mined chain above is
   invalidated, its transactions return to the mempool parent first, the block
   template stays valid, reconsiderblock restores the same state; a node
   restarts with chain transactions in its persisted mempool. Case 4 also
   un-empties a program by a reorg while its old pin, freed when its batch
   left, is spent in the mempool: the template must not put that spend before
   the emptying tx.

Nodes: 0 mines with -par=1 (inline script checks name the error), 1 is a
check-queue node that relays, 2 is -blocksonly so its mempool only ever sees
the confirmed state: mempool checks of confirmed pins run there while the
chain's own spends sit in node 0's mempool.
"""

from decimal import Decimal
import time

from test_framework.messages import COIN, CTransaction, CTxOut
from test_framework.mininode import from_hex
from test_framework.rip25 import (
    OP_RETURN, OP_4, RIP25TestBase, make_tx, push, set_witness, tx_coin)
from test_framework.util import assert_equal, connect_nodes_bi, sync_blocks, sync_mempools, wait_until

LIMIT = 32
BASE = ['-assetindex', '-txindex', '-fallbackfee=0.0001', '-vbparams=pq_assets:0:999999999999',
        '-limitancestorcount=%d' % LIMIT, '-limitdescendantcount=%d' % LIMIT]
FEE = COIN // 10
BIND = 'bad-pq-pin-spend'
PIN = 1  # the wallet's default pin, 1 sat
CHAIN = 'bad-txns-assetauth-chain'
TOO_LONG = 'too-long-mempool-chain'


def amt(coin, amount):
    """The coin, noting the asset amount it carries."""
    result = dict(coin)
    result['amount'] = amount
    return result


class LongChainsTest(RIP25TestBase):
    def set_test_params(self):
        self.setup_clean_chain = True
        self.num_nodes = 3
        self.extra_args = [BASE + ['-par=1'], BASE, BASE + ['-blocksonly=1']]

    def add_options(self, parser):
        parser.add_option('--only', dest='only', default='',
                            help='run only the cases whose name starts with one of these comma-separated prefixes')

    def case(self, name, function, *args):
        prefixes = [prefix for prefix in self.options.only.split(',') if prefix]
        if prefixes and not any(name.startswith(prefix) for prefix in prefixes):
            return
        super().case(name, function, *args)

    def setup_network(self):
        self.setup_nodes()
        connect_nodes_bi(self.nodes, 0, 1)
        connect_nodes_bi(self.nodes, 0, 2)

    def run_test(self):
        self.init_rip25()
        self.queue_nodes = [self.nodes[1], self.nodes[2]]
        self.checks = 0
        self.max_chain = 0
        n0 = self.nodes[0]
        n0.generate(870)
        sync_blocks(self.nodes)
        forks = n0.getblockchaininfo()['bip9_softforks']
        assert_equal(forks['pq_assets']['status'], 'active')
        assert_equal(forks['assetauth']['status'], 'active')
        self.sink = bytes.fromhex(n0.validateaddress(n0.getnewaddress())['scriptPubKey'])
        # spare funds the fee of probes that are never mined; fuels pay the fees of
        # spends that are sent (a 1 sat pin can't pay a fee)
        coins = self.fund([(self.sink, 5 * COIN)] * 41)
        self.spare, self.fuels = coins[0], coins[1:]

        self.case('1a wallet hop chain x26, mined part per block', self.test_wallet_hops, 'LCWALA', 26, False)
        self.case('1b wallet hop chain x26, mined in one block', self.test_wallet_hops, 'LCWALB', 26, True)
        self.case('1c raw hop chain x30, mined part per block', self.test_raw_hops, 'LCRAWC', 30, False)
        self.case('1d raw hop chain x30, mined in one block', self.test_raw_hops, 'LCRAWD', 30, True)
        self.case('2 pin chain x22', self.test_writeback_chain)
        self.case('3 mixed chain x41 against the ancestor limit', self.test_mixed_chain)
        self.case('4 order-dependent freed-pin spend across a reorg', self.test_reorg_order)
        self.log.info('checks run: %d, longest unconfirmed chain: %d', self.checks, self.max_chain)
        self.finish()

    # Helpers ----------------------------------------------------------------

    def lock_outputs(self, tx, node=None):
        """Keep wallet sends off funded coins, remembering them: locks don't survive a restart."""
        tx.rehash()
        if not hasattr(self, 'locked'):
            self.locked = []
        self.locked += [{'txid': tx.hash, 'vout': index} for index in range(len(tx.vout))]
        self.relock()

    def relock(self):
        node = self.nodes[0]
        unspent = set((coin['txid'], coin['vout']) for coin in node.listunspent(0))
        keep = [coin for coin in getattr(self, 'locked', []) if (coin['txid'], coin['vout']) in unspent]
        if keep:
            node.lockunspent(False, keep)

    def check(self):
        self.checks += 1

    def send(self, tx, node=None):
        node = node or self.nodes[0]
        txid = node.sendrawtransaction(tx.serialize_with_witness().hex())
        tx.rehash()
        assert_equal(txid, tx.hash)
        return txid

    def fetch(self, txid):
        return from_hex(CTransaction(), self.nodes[0].getrawtransaction(txid))

    def outs(self, tx):
        return self.nodes[0].decoderawtransaction(tx.serialize_with_witness().hex())['vout']

    def native_coin(self, tx, holder, skip=0):
        """The first (or skip-th) native output paying the holder's program."""
        found = [n for n, out in enumerate(tx.vout) if bytes(out.scriptPubKey) == holder.native]
        assert len(found) > skip, 'no native output %d to %s' % (skip, holder.address)
        return tx_coin(tx, found[skip])

    def asset_coin(self, tx, holder, name):
        for out in self.outs(tx):
            asset = out['scriptPubKey'].get('asset')
            if asset and asset['name'] == name and holder.destination in out['scriptPubKey'].get('addresses', []):
                coin = tx_coin(tx, out['n'])
                coin['amount'] = int(asset['amount'] * COIN)
                return coin
        raise AssertionError('no %s output to %s' % (name, holder.destination))

    def spends(self, tx, coin):
        return any(('%064x' % vin.prevout.hash, vin.prevout.n) == (coin['txid'], coin['vout']) for vin in tx.vin)

    def take_fuel(self):
        return self.fuels.pop()

    def anchor_only(self, coin, fuel=None):
        """Spend this RVN coin (a fee coin aside) and no asset."""
        fuel = fuel or self.spare
        tx = make_tx([coin, fuel], [(self.sink, coin['value'] + fuel['value'] - FEE)])
        return self.sign(tx, [0, 1])

    def topup(self, anchor):
        """Spend the pin and pay RVN back to the program, but spend no asset."""
        tx = make_tx([anchor, self.spare], [(anchor['spk'], anchor['value'] + self.spare['value'] - FEE)])
        return self.sign(tx, [0, 1])

    def writeback(self, asset, anchor, holder, name, fuel=None, extra=()):
        """Move the pin's batch (asset, plus extra (coin, name) pairs) in place: the
        assets back to the holder, the first RVN output (the pin's value) the new pin.
        Outputs: the asset 0, extra assets, the new pin, the fee change."""
        fuel = fuel or self.spare
        coins = [asset] + [coin for coin, _ in extra]
        outputs = [(holder.asset(name, asset['amount']), 0)]
        outputs += [(holder.asset(other, coin['amount']), 0) for coin, other in extra]
        outputs += [(holder.native, anchor['value']), (self.sink, fuel['value'] - FEE)]
        tx = make_tx(coins + [anchor, fuel], outputs)
        return self.sign(tx, [len(coins), len(coins) + 1])

    def proposal(self, txs):
        """The block holding txs on the current tip is valid, without connecting it."""
        block = self.build_block(list(txs))
        result = self.nodes[0].getblocktemplate({'mode': 'proposal', 'data': block.serialize(True).hex()})
        assert result is None, 'proposal refused: %s' % result
        self.check()

    def reject_in_block(self, txs, reason):
        self.reject_block(list(txs), reason)
        self.check()

    def reject_pool(self, tx, reason, node):
        self.reject_mempool(tx, reason, node=node)
        self.check()

    def accept_pool(self, tx, node):
        self.accept_mempool(tx, node=node)
        self.check()

    def issue_anchored(self, name, holder, amount=1000):
        """Issue through the wallet, which adds the pin output itself. The asset
        and its owner token are one batch of that pin."""
        txid = self.nodes[0].issue(name, amount, holder.destination)[0]
        tx = self.fetch(txid)
        self.mine(1)
        anchor = self.native_coin(tx, holder)
        assert_equal(anchor['value'], PIN)  # the default -pqpinamount
        return self.asset_coin(tx, holder, name), self.asset_coin(tx, holder, name + '!'), anchor

    def template(self, expect=()):
        """Node 0's block template: parents before children, a valid block, and
        holding every txid in expect. getblocktemplate reuses its last template for
        five seconds while the tip is the same block, which it is again after an
        invalidate, so a stale template is retried once after that."""
        node = self.nodes[0]
        expect = set(expect)
        for attempt in range(2):
            tmpl = node.getblocktemplate({'rules': ['segwit']})
            ids = [entry['txid'] for entry in tmpl['transactions']]
            if expect <= set(ids):
                break
            if attempt == 0:
                self.log.info('    template misses %d expected txs, retrying past the template cache',
                              len(expect - set(ids)))
                time.sleep(6)
        missing = expect - set(ids)
        assert not missing, 'template left out %d expected txs' % len(missing)
        for index, entry in enumerate(tmpl['transactions'], 1):
            assert all(dep < index for dep in entry['depends']), 'template out of order at %d' % index
        assert_equal(tmpl['previousblockhash'], node.getbestblockhash())
        self.proposal([from_hex(CTransaction(), entry['data']) for entry in tmpl['transactions']])
        return ids

    def mempool_order_valid(self, node):
        pool = node.getrawmempool(True)
        for txid, entry in pool.items():
            for parent in entry['depends']:
                assert parent in pool, 'mempool entry %s misses parent %s' % (txid, parent)
            # ancestorcount counts the entry, so a chain of k parents has k+1
            assert entry['ancestorcount'] >= len(entry['depends']) + 1
        self.check()
        return pool

    def note_chain(self, length):
        self.max_chain = max(self.max_chain, length)

    def balances(self, node, holder):
        return node.listassetbalancesbyaddress(holder.destination.split('|')[0])

    def assert_balances_agree(self, holders, nodes=None):
        nodes = nodes or self.nodes
        for holder in holders:
            seen = [self.balances(node, holder) for node in nodes]
            for other in seen[1:]:
                assert_equal(other, seen[0])
        self.check()

    def assert_bound_confirmed(self, asset, anchor, holder, name, nodes, extra=()):
        """A confirmed live pin: pin-only and top-up refused, moving its batch in place accepted."""
        for node in nodes:
            self.reject_pool(self.anchor_only(anchor), BIND, node)
            self.reject_pool(self.topup(anchor), BIND, node)
            self.accept_pool(self.writeback(asset, anchor, holder, name, extra=extra), node)

    def mine_parts(self, txs, sizes, last_by_generate=True, after_block=None):
        """Mine txs (all in node 0's mempool) in consecutive blocks of the given sizes.
        Hand-built blocks for each part, the last part by generate (the template)."""
        blocks = []
        start = 0
        for index, size in enumerate(sizes):
            part = txs[start:start + size]
            if last_by_generate and index == len(sizes) - 1:
                self.template(tx.hash for tx in txs[start:])
                block_hash = self.nodes[0].generate(1)[0]
                self._sync_chain_nodes()
                mined = self.nodes[0].getblock(block_hash)['tx']
                for tx in part:
                    assert tx.hash in mined
            else:
                block_hash = self.accept_block(part).hash
            for node in self.nodes:
                assert_equal(node.getbestblockhash(), block_hash)
            pool = set(self.nodes[0].getrawmempool())
            assert set(tx.hash for tx in txs[start + size:]) <= pool, 'rest of the chain left the mempool'
            blocks.append(block_hash)
            start += size
            if after_block:
                after_block(start)
        assert_equal(start, len(txs))
        return blocks

    # Reorg and restart --------------------------------------------------------

    def utxo_hash(self, node):
        return node.gettxoutsetinfo()['hash_serialized_2']

    def reorg_check(self, block_hashes, label):
        """Invalidate a block in the middle of the chain, check the mempool and template,
        mine the template on a fork, reconsider and compare the state."""
        n0, n1 = self.nodes[0], self.nodes[1]
        self._sync_chain_nodes()
        tip = n0.getbestblockhash()
        utxo = self.utxo_hash(n0)
        assert_equal(self.utxo_hash(n1), utxo)
        pool = set(n0.getrawmempool())
        mid = block_hashes[len(block_hashes) // 2]
        height_mid = n0.getblockheader(mid)['height']
        height_tip = n0.getblockcount()
        if height_tip - height_mid < 1:
            mid = block_hashes[-2]
            height_mid = n0.getblockheader(mid)['height']
        disconnected = []
        for height in range(height_mid, height_tip + 1):
            disconnected += n0.getblock(n0.getblockhash(height))['tx'][1:]
        self.log.info('  %s: invalidate height %d of %d, %d txs disconnected, %d in mempool',
                      label, height_mid, height_tip, len(disconnected), len(pool))
        n0.invalidateblock(mid)
        assert_equal(n0.getblockcount(), height_mid - 1)
        mem = self.mempool_order_valid(n0)
        missing = set(disconnected) - set(mem)
        assert not missing, 'disconnected txs not back in the mempool: %s' % sorted(missing)
        assert pool <= set(mem)
        self.template(set(disconnected) | pool)
        fork = n0.generate(1)[0]
        mined = set(n0.getblock(fork)['tx'])
        assert set(disconnected) | pool <= mined
        assert_equal(n0.getrawmempool(), [])
        n0.reconsiderblock(mid)
        wait_until(lambda: n0.getbestblockhash() == tip, err_msg='wait', timeout=30)
        self._sync_chain_nodes()
        assert_equal(self.utxo_hash(n0), utxo)
        wait_until(lambda: set(n0.getrawmempool()) == pool, err_msg='wait', timeout=30)
        assert_equal(n1.getbestblockhash(), tip)
        self.check()

    def restart_check(self, label, index=0, extra_args=None, expect_pool=None):
        """Restart a node with its mempool persisted; the tip, UTXO set and mempool come back."""
        node = self.nodes[index]
        tip = node.getbestblockhash()
        sync_mempools(self.nodes[:2])
        utxo = self.utxo_hash(node)
        pool = set(node.getrawmempool())
        self.log.info('  %s: restart node %d with %d txs in the mempool', label, index, len(pool))
        self.restart_node(index, extra_args or self.extra_args[index])
        node = self.nodes[index]
        for other in range(self.num_nodes):
            if other != index and (index == 0 or other == 0):
                connect_nodes_bi(self.nodes, index, other)
        expected = pool if expect_pool is None else expect_pool
        wait_until(lambda: set(self.nodes[index].getrawmempool()) == expected, err_msg='wait', timeout=60)
        assert_equal(node.getbestblockhash(), tip)
        assert_equal(self.utxo_hash(node), utxo)
        self.main_node = self.nodes[0]
        self.queue_nodes = [self.nodes[1], self.nodes[2]]
        if index == 0:
            self.relock()
        self.mempool_order_valid(node)
        self.check()

    # 1. Hop chains -------------------------------------------------------------

    def check_hop(self, prefix, asset, anchor, holder, name, ordinary=None, probe_topup=False):
        """In a block after the prefix the holder's new pin holds its batch."""
        self.reject_in_block(prefix + [self.anchor_only(anchor)], BIND)
        if probe_topup:
            self.reject_in_block(prefix + [self.topup(anchor)], BIND)
        self.proposal(prefix + [self.writeback(asset, anchor, holder, name)])
        if ordinary:
            self.proposal(prefix + [self.anchor_only(ordinary)])

    def test_wallet_hops(self, name, hops, one_block):
        n0 = self.nodes[0]
        holders = [self.key_holder() for _ in range(hops + 1)]
        asset, owner, anchor = self.issue_anchored(name, holders[0])
        assets, anchors, txs = [asset], [anchor], []
        for i in range(hops):
            txid = n0.transferfromaddress(name, holders[i].destination, 1000, holders[i + 1].destination)[0]
            tx = self.fetch(txid)
            tx.rehash()
            # The sender holds no ordinary RVN, so its pin signs, with its whole batch
            assert self.spends(tx, assets[i]) and self.spends(tx, anchors[i]), 'hop %d did not spend asset and pin' % i
            new_asset = self.asset_coin(tx, holders[i + 1], name)
            assert_equal(new_asset['amount'], 1000 * COIN)
            # The wallet added the 1 sat pin of the receiving program
            new_anchor = self.native_coin(tx, holders[i + 1])
            assert_equal(new_anchor['value'], PIN)
            ordinary = None
            if i == 0:
                # The issue pin's batch held the owner token too: it moved with the pin
                # and returned to the first program with a new pin
                assert self.spends(tx, owner), 'hop 0 left the rest of the pin batch'
                self.asset_coin(tx, holders[0], name + '!')
                written = self.native_coin(tx, holders[0])
                assert_equal(written['value'], PIN)
                self.reject_in_block(txs + [tx, self.anchor_only(written)], BIND)
            else:
                # Later programs are emptied: any RVN returned there is ordinary
                found = [n for n, out in enumerate(tx.vout) if bytes(out.scriptPubKey) == holders[i].native]
                ordinary = tx_coin(tx, found[0]) if found else None
            txs.append(tx)
            self.note_chain(len(txs))
            self.check_hop(txs, new_asset, new_anchor, holders[i + 1], name, ordinary, probe_topup=(i % 5 == 0))
            assets.append(new_asset)
            anchors.append(new_anchor)
        assert_equal(set(n0.getrawmempool()), set(tx.hash for tx in txs))
        sync_mempools(self.nodes[:2])
        self.mempool_order_valid(n0)
        self.mempool_order_valid(self.nodes[1])

        def after_block(mined):
            # Holder `mined` now has a confirmed pin its next hop spends in node 0's
            # mempool; node 2 only sees the confirmed state
            self.assert_bound_confirmed(assets[mined], anchors[mined], holders[mined], name, [self.nodes[2]])
            self.assert_balances_agree(holders[max(0, mined - 3):mined + 1])
            for holder in holders[1:mined]:
                assert name not in self.balances(self.nodes[1], holder)

        sizes = [hops] if one_block else [6, 7, 7, hops - 20]
        blocks = self.mine_parts(txs, sizes, last_by_generate=True, after_block=after_block)
        last = holders[-1]
        self.assert_balances_agree(holders)
        assert_equal(self.balances(self.nodes[1], last)[name], 1000)
        self.assert_bound_confirmed(assets[-1], anchors[-1], last, name, self.nodes)
        self.reject_in_block([self.anchor_only(anchors[-1])], BIND)
        # A move in place with a new pin keeps the chain going, and stays in the mempool for the reorg
        back = self.writeback(assets[-1], anchors[-1], last, name, fuel=self.take_fuel())
        self.send(back)
        if len(blocks) < 2:
            blocks.append(self.accept_block([back]).hash)
            back = self.writeback(self.asset_coin(back, last, name), self.native_coin(back, last), last, name,
                                  fuel=self.take_fuel())
            self.send(back)
        self.reorg_check(blocks, name)
        self.restart_check(name)
        self.mine(1)
        assert_equal(self.nodes[1].getrawtransaction(back.hash, True)['confirmations'], 1)

    def test_raw_hops(self, name, hops, one_block):
        holders = [self.key_holder() for _ in range(hops + 1)]
        asset, owner, anchor = self.issue_anchored(name, holders[0])
        fuel = self.fund([(self.sink, 50 * COIN)])[0]
        # Hop 0 spends the issue pin with its whole batch: the owner token returns to
        # holder 0 with a new pin. The travelling pin is funded from a classical coin
        # and pays every later hop's fee
        tx = make_tx([asset, owner, anchor, fuel],
                     [(holders[1].asset(name, asset['amount']), 0), (holders[1].native, 40 * COIN),
                      (holders[0].asset(name + '!', COIN), 0), (holders[0].native, PIN),
                      (self.sink, fuel['value'] + anchor['value'] - 40 * COIN - PIN - FEE)])
        self.sign(tx, [2, 3])
        self.send(tx)
        txs = [tx]
        assets = [asset, self.asset_coin(tx, holders[1], name)]
        anchors = [anchor, tx_coin(tx, 1)]
        self.reject_in_block([tx, self.anchor_only(tx_coin(tx, 3))], BIND)
        self.check_hop(txs, assets[1], anchors[1], holders[1], name, probe_topup=True)
        for i in range(1, hops):
            dst = holders[i + 1]
            outputs = [(dst.asset(name, asset['amount']), 0), (dst.native, anchors[i]['value'] - FEE)]
            extra = i % 7 == 0
            if extra:
                # A second RVN output to the receiving program is ordinary
                outputs[1] = (dst.native, anchors[i]['value'] - FEE - COIN)
                outputs.append((dst.native, COIN))
            tx = make_tx([assets[i], anchors[i]], outputs)
            self.sign(tx, [1])
            self.send(tx)
            txs.append(tx)
            self.note_chain(len(txs))
            assets.append(tx_coin(tx, 0))
            assets[-1]['amount'] = asset['amount']
            anchors.append(tx_coin(tx, 1))
            self.check_hop(txs, assets[-1], anchors[-1], dst, name,
                           ordinary=tx_coin(tx, 2) if extra else None, probe_topup=(i % 5 == 0))
        sync_mempools(self.nodes[:2])
        self.mempool_order_valid(self.nodes[1])

        def after_block(mined):
            self.assert_bound_confirmed(assets[mined], anchors[mined], holders[mined], name, [self.nodes[2]])
            self.assert_balances_agree(holders[max(0, mined - 3):mined + 1])

        sizes = [hops] if one_block else [5, 8, 9, hops - 22]
        # The one-block variant is a hand-built block; the parts end with the template
        blocks = self.mine_parts(txs, sizes, last_by_generate=not one_block, after_block=after_block)
        self.assert_balances_agree(holders)
        self.assert_bound_confirmed(assets[-1], anchors[-1], holders[-1], name, self.nodes)
        back = self.writeback(assets[-1], anchors[-1], holders[-1], name, fuel=self.take_fuel())
        blocks.append(self.accept_block([back]).hash)
        nxt = self.writeback(amt(tx_coin(back, 0), asset['amount']), tx_coin(back, 1), holders[-1], name,
                             fuel=self.take_fuel())
        self.send(nxt)
        self.reorg_check(blocks, name)
        self.restart_check(name, index=1)
        self.mine(1)
        assert_equal(self.nodes[1].getrawtransaction(nxt.hash, True)['confirmations'], 1)
        # Moving the whole batch out with its pin: the RVN left at the program is ordinary,
        # the receiver's pin is live
        sweep_to = self.key_holder()
        sweep = make_tx([amt(tx_coin(nxt, 0), asset['amount']), tx_coin(nxt, 1)],
                        [(sweep_to.asset(name, asset['amount']), 0), (sweep_to.native, COIN),
                         (holders[-1].native, nxt.vout[1].nValue - COIN - FEE)])
        self.sign(sweep, [1])
        self.accept_everywhere(sweep)
        self.check()
        self.accept_pool(self.anchor_only(tx_coin(sweep, 2)), self.nodes[0])
        self.reject_pool(self.anchor_only(tx_coin(sweep, 1)), BIND, self.nodes[0])

    # 2. Write-back chain --------------------------------------------------------

    def test_writeback_chain(self):
        n0, n1, n2 = self.nodes
        name, owner_name = 'LCWB', 'LCWB!'
        prog = self.key_holder()
        asset, owner, anchor = self.issue_anchored(name, prog)
        fuel = self.fund([(self.sink, 80 * COIN)])[0]
        steps, anchors, extras, recipients = [], [], {}, {}
        # Step 0 spends the issue pin with its batch (asset and owner), returns both
        # with a new pin carrying 40 RVN, an ordinary extra and a 20 RVN signer coin
        q = self.key_holder()
        tx = make_tx([asset, owner, anchor, fuel],
                     [(prog.asset(name, asset['amount'] - 10 * COIN), 0), (prog.asset(owner_name, COIN), 0),
                      (q.asset(name, 10 * COIN), 0), (q.native, COIN // 2),
                      (prog.native, 40 * COIN), (prog.native, COIN), (prog.native, 20 * COIN),
                      (self.sink, fuel['value'] + anchor['value'] - 61 * COIN - COIN // 2 - FEE)])
        self.sign(tx, [2, 3])
        self.send(tx)
        steps.append(tx)
        asset = amt(tx_coin(tx, 0), asset['amount'] - 10 * COIN)
        owner = amt(tx_coin(tx, 1), COIN)
        anchors.append(tx_coin(tx, 4))
        extras[0] = tx_coin(tx, 5)
        recipients[0] = (q, amt(tx_coin(tx, 2), 10 * COIN), tx_coin(tx, 3))
        asset_pin = anchors[0]
        # Step 1 moves only the owner token, signed by the ordinary signer coin: the
        # owner leaves step 0's batch (whose pin keeps the asset) for its own pin
        # It also pays prog a second, ordinary RVN output that step 2 spends: the
        # mempool replays only a tx's unconfirmed ancestors into the pin state, so
        # step 2 (the asset pin, whose batch lost the owner in step 1) must descend
        # from step 1 to be accepted before step 1 confirms
        signer = tx_coin(tx, 6)
        tx = make_tx([owner, signer], [(prog.asset(owner_name, COIN), 0), (prog.native, signer['value'] - COIN - FEE),
                                       (prog.native, COIN)])
        self.sign(tx, [1])
        self.send(tx)
        steps.append(tx)
        owner = amt(tx_coin(tx, 0), COIN)
        anchors.append(tx_coin(tx, 1))
        owner_pin = anchors[1]
        link = tx_coin(tx, 2)
        for j in range(2, 22):
            # Each step spends one token with its own pin (the whole batch)
            if j % 2 == 0:
                q = self.key_holder()
                outputs = [(prog.asset(name, asset['amount'] - 10 * COIN), 0), (q.asset(name, 10 * COIN), 0),
                           (q.native, COIN // 2)]
                spent, prev = asset, asset_pin
                rvn = prev['value'] - COIN // 2 - FEE
            else:
                outputs = [(prog.asset(owner_name, COIN), 0)]
                spent, prev = owner, owner_pin
                rvn = prev['value'] - FEE
            has_extra = j % 3 == 0
            if has_extra:
                rvn -= COIN // 4
            anchor_index = len(outputs)
            outputs.append((prog.native, rvn))
            if has_extra:
                outputs.append((prog.native, COIN // 4))
            if j == 2:
                # Spends step 1's ordinary output too (see above)
                outputs[anchor_index] = (prog.native, rvn + link['value'])
                tx = make_tx([spent, prev, link], outputs)
                self.sign(tx, [1, 2])
            else:
                tx = make_tx([spent, prev], outputs)
                self.sign(tx, [1])
            self.send(tx)
            steps.append(tx)
            if j % 2 == 0:
                asset = amt(tx_coin(tx, 0), asset['amount'] - 10 * COIN)
                recipients[j] = (q, amt(tx_coin(tx, 1), 10 * COIN), tx_coin(tx, 2))
                asset_pin = tx_coin(tx, anchor_index)
            else:
                owner = amt(tx_coin(tx, 0), COIN)
                owner_pin = tx_coin(tx, anchor_index)
            anchors.append(tx_coin(tx, anchor_index))
            if has_extra:
                extras[j] = tx_coin(tx, anchor_index + 1)
        for j, tx in enumerate(steps):
            self.note_chain(j + 1)
            prefix = steps[:j + 1]
            # Every intermediate pin holds its batch: alone it can't be spent
            self.reject_in_block(prefix + [self.anchor_only(anchors[j])], BIND)
            if j % 4 == 0:
                self.reject_in_block(prefix + [self.topup(anchors[j])], BIND)
            if j in extras:
                self.proposal(prefix + [self.anchor_only(extras[j])])
            if j in recipients and j % 4 == 0:
                holder, coin, q_anchor = recipients[j]
                self.reject_in_block(prefix + [self.anchor_only(q_anchor)], BIND)
                self.proposal(prefix + [self.writeback(coin, q_anchor, holder, name)])
        sync_mempools(self.nodes[:2])
        self.mempool_order_valid(n1)

        def after_block(mined):
            last = mined - 1
            node = n2
            self.reject_pool(self.anchor_only(anchors[last]), BIND, node)
            self.reject_pool(self.topup(anchors[last]), BIND, node)
            # The chain's next step is valid against the confirmed state alone
            if mined < len(steps):
                self.accept_pool(steps[mined], node)
            for j in extras:
                if j <= last:
                    self.accept_pool(self.anchor_only(extras[j]), node)
            self.assert_balances_agree([prog] + [r[0] for k, r in recipients.items() if k <= last])

        blocks = self.mine_parts(steps, [5, 7, 10], last_by_generate=True, after_block=after_block)
        assert_equal(self.balances(n1, prog), {name: Decimal(1000 - 10 * len(recipients)), owner_name: 1})
        final = anchors[-1]
        assert_equal((final['txid'], final['vout']), (owner_pin['txid'], owner_pin['vout']))
        for node in self.nodes:
            self.reject_pool(self.anchor_only(final), BIND, node)
            self.reject_pool(self.anchor_only(asset_pin), BIND, node)
        self.reject_in_block([self.anchor_only(final)], BIND)
        # Spending only the extra outputs is ordinary, in a block too
        spend_extras = make_tx(list(extras.values()), [(self.sink, sum(c['value'] for c in extras.values()) - FEE)])
        self.sign(spend_extras, list(range(len(extras))))
        self.accept_everywhere(spend_extras)
        self.check()

        self.log.info('  a pin-only spend of an unconfirmed pin: the mempool counts its parent\'s batch')
        q, q_asset, q_anchor = recipients[20]
        # recipients[20] is confirmed; make a fresh unconfirmed recipient
        deposit_to = self.key_holder()
        hand = make_tx([q_asset, q_anchor], [(deposit_to.asset(name, 10 * COIN), 0), (deposit_to.native, COIN // 4)])
        self.sign(hand, [1])
        self.send(hand)
        pending_anchor = tx_coin(hand, 1)
        orphan_spend = self.anchor_only(pending_anchor)
        self.reject_pool(orphan_spend, BIND, n0)
        self.reject_in_block([hand, orphan_spend], BIND)
        self.mine(1)
        assert hand.hash in n0.getblock(n0.getbestblockhash())['tx']
        # deposit_to's pin is confirmed and still holds its batch
        self.reject_pool(self.anchor_only(pending_anchor), BIND, n0)

        self.log.info('  a third-party deposit into prog brings its own pin and ties up none of prog\'s')
        q, q_asset, q_anchor = recipients[18]
        deposit = make_tx([q_asset, q_anchor], [(prog.asset(name, COIN), 0), (prog.native, PIN),
                                                (q.asset(name, 9 * COIN), 0),
                                                (q.native, q_anchor['value'] - PIN - FEE)])
        self.sign(deposit, [1])
        self.send(deposit)
        pending = amt(tx_coin(deposit, 0), COIN)
        deposit_pin = tx_coin(deposit, 1)
        # prog's owner pin can't sign for the deposit: its own batch (the owner) would stay
        bad = make_tx([pending, final], [(prog.asset(name, COIN), 0), (prog.native, PIN),
                                         (self.sink, final['value'] - PIN - FEE)])
        self.sign(bad, [1])
        self.reject_pool(bad, BIND, n0)
        self.reject_in_block([deposit, bad], BIND)
        # The unconfirmed deposit pin is bound to the deposit
        self.reject_pool(self.anchor_only(deposit_pin), BIND, n0)
        self.reject_in_block([deposit, self.anchor_only(deposit_pin)], BIND)
        # Each pin moves with its own batch, independently
        good = self.writeback(pending, deposit_pin, prog, name, fuel=self.take_fuel())
        self.send(good)
        self.check()
        self.proposal([deposit, good, self.writeback(owner, final, prog, owner_name)])
        self.reject_in_block([deposit, good, self.anchor_only(tx_coin(good, 1))], BIND)
        blocks.append(self.accept_block([deposit]).hash)
        assert good.hash in n0.getrawmempool()
        self.reorg_check(blocks, 'pin chain')
        self.restart_check('pin chain', index=0)
        self.mine(1)
        self.reject_pool(self.anchor_only(tx_coin(good, 1)), BIND, n1)
        self.accept_pool(self.writeback(amt(tx_coin(good, 0), COIN), tx_coin(good, 1), prog, name), n1)

    # 3. Mixed chain ------------------------------------------------------------

    def pq_native(self):
        address = self.nodes[0].getnewpqaddress()
        return bytes.fromhex(self.nodes[0].validateaddress(address)['scriptPubKey'])

    def test_mixed_chain(self):
        n0, n1, n2 = self.nodes
        root = self.key_holder()
        r_asset, r_owner, r_anchor = self.issue_anchored('LCMIXR', root)
        vault = self.p2ah_holder(1, ['LCMIXR!'])
        holder = self.key_holder()
        m_asset, m_owner, m_anchor = self.issue_anchored('LCMIX', holder)
        fuel = self.fund([(self.pq_native(), 100 * COIN)])[0]
        amount = m_asset['amount']
        st = {'fuel': fuel, 'm': m_asset, 'm_anchor': m_anchor, 'm_holder': holder,
              'r_owner': r_owner, 'r_asset': r_asset, 'r_anchor': r_anchor, 'h0_owner': m_owner, 'h0': holder,
              'h0_anchor': None, 'vnative': None}
        txs, kinds = [], []
        probes = []

        def add(tx, kind):
            txs.append(tx)
            kinds.append(kind)
            if len(txs) <= LIMIT or len(txs) > LIMIT + 1:
                self.send(tx)

        def t_native():
            f = st['fuel']
            tx = make_tx([f], [(self.pq_native(), f['value'] - FEE - COIN), (vault.native, COIN)])
            self.sign(tx, [0])
            st['fuel'] = tx_coin(tx, 0)
            st['vnative'] = tx_coin(tx, 1)
            add(tx, 'native')

        def t_transfer(first):
            f, src = st['fuel'], st['m_holder']
            dst = self.key_holder()
            outputs = [(dst.asset('LCMIX', amount), 0), (dst.native, COIN)]
            fuel_value = f['value'] + st['m_anchor']['value'] - COIN - FEE
            coins = [st['m']]
            if first:
                # The issue pin's batch holds the owner token too: it moves with the
                # pin and returns to the first holder with a new pin
                coins.append(st['h0_owner'])
                outputs += [(src.asset('LCMIX!', COIN), 0), (src.native, PIN)]
                fuel_value -= PIN
            outputs.append((self.pq_native(), fuel_value))
            tx = make_tx(coins + [st['m_anchor'], f], outputs)
            self.sign(tx, [len(coins), len(coins) + 1])
            if first:
                st['h0_owner'] = tx_coin(tx, 2)
                st['h0_anchor'] = tx_coin(tx, 3)
            st['m'], st['m_anchor'], st['m_holder'] = tx_coin(tx, 0), tx_coin(tx, 1), dst
            st['fuel'] = tx_coin(tx, len(outputs) - 1)
            probes.append((len(txs), st['m_anchor']))
            add(tx, 'transfer')

        def t_deposit():
            f = st['fuel']
            tx = make_tx([st['m'], st['m_anchor'], f],
                         [(vault.asset('LCMIX', amount), 0), (self.pq_native(), f['value'] + st['m_anchor']['value'] - FEE)])
            self.sign(tx, [1, 2])
            st['m'], st['m_anchor'], st['m_holder'] = tx_coin(tx, 0), None, vault
            st['fuel'] = tx_coin(tx, 1)
            add(tx, 'p2ah-deposit')

        def t_owner_deposit():
            # The owner token joins the vault, revealing its preimage; the vault traces to
            # LCMIXR! placed with its pin. Holder 0's pin leaves with its whole batch
            f = st['fuel']
            tx = make_tx([st['h0_owner'], st['h0_anchor'], f],
                         [(vault.asset('LCMIX!', COIN), 0),
                          (self.pq_native(), f['value'] + st['h0_anchor']['value'] - FEE)])
            tx.vout.append(CTxOut(0, bytes([OP_RETURN, OP_4]) + push(vault.preimage)))
            self.sign(tx, [1, 2])
            st['fuel'] = tx_coin(tx, 1)
            add(tx, 'owner-deposit')

        def t_spend():
            # LCMIXR! signs for the vault; its pin's batch (LCMIXR and LCMIXR!) moves
            # with the pin and returns to root with a new pin
            f, v = st['fuel'], st['vnative']
            dst = self.key_holder()
            r_amount = st['r_asset']['amount']
            tx = make_tx([st['m'], st['r_owner'], st['r_asset'], st['r_anchor'], f, v],
                         [(dst.asset('LCMIX', amount), 0), (dst.native, COIN),
                          (root.asset('LCMIXR!', COIN), 0), (root.asset('LCMIXR', r_amount), 0),
                          (root.native, st['r_anchor']['value']),
                          (self.pq_native(), f['value'] + v['value'] - COIN - FEE)])
            self.sign(tx, [3, 4])
            tx.vin[0].scriptSig = push(vault.preimage)
            set_witness(tx, 5, [vault.preimage])
            st['m'], st['m_anchor'], st['m_holder'] = tx_coin(tx, 0), tx_coin(tx, 1), dst
            st['r_owner'], st['r_asset'], st['r_anchor'] = tx_coin(tx, 2), amt(tx_coin(tx, 3), r_amount), tx_coin(tx, 4)
            st['fuel'] = tx_coin(tx, 5)
            probes.append((len(txs), st['m_anchor']))
            add(tx, 'spendassetauth')

        def cycle(k):
            t_native()
            t_transfer(k == 0)
            t_deposit()
            t_spend()
            if k == 1:
                t_owner_deposit()

        for k in range(8):
            cycle(k)
        assert_equal(len(txs), 33)
        self.log.info('  %d mixed txs: %s', len(txs), ', '.join(sorted(set(kinds))))
        self.note_chain(LIMIT)
        sync_mempools(self.nodes[:2])
        pool = self.mempool_order_valid(n0)
        last = pool[txs[LIMIT - 1].hash]
        assert_equal(last['ancestorcount'], LIMIT)
        assert_equal(pool[txs[0].hash]['descendantcount'], LIMIT)
        self.log.info('  transaction %d is one past -limitancestorcount=%d', LIMIT + 1, LIMIT)
        self.reject_pool(txs[LIMIT], TOO_LONG, n0)
        self.reject_pool(txs[LIMIT], TOO_LONG, n1)
        # Policy only: the whole chain is a valid block
        self.proposal(txs)
        # Pins of the new holders hold their batch in a block after their prefix
        for index, coin in [probe for probe in probes if probe[0] < LIMIT][::3]:
            self.reject_in_block(txs[:index + 1] + [self.anchor_only(coin)], BIND)
        self.log.info('  an owner token deposited into the vault it authorizes is a loop')
        loop = make_tx([r_owner, r_asset, r_anchor, self.spare],
                       [(vault.asset('LCMIXR!', COIN), 0), (root.asset('LCMIXR', r_asset['amount']), 0),
                        (root.native, PIN), (self.sink, self.spare['value'] - FEE)])
        self.sign(loop, [2, 3])
        self.reject_pool(loop, CHAIN, n2)
        self.reject_in_block([loop], CHAIN)

        blocks = [self.accept_block(txs[:9]).hash]
        self.send(txs[LIMIT])
        self.note_chain(LIMIT - 9 + 1)
        for k in range(8, 10):
            cycle(k)
        assert_equal(len(txs), 41)
        sync_mempools(self.nodes[:2])
        unconfirmed = txs[9:]
        assert_equal(set(n0.getrawmempool()), set(tx.hash for tx in unconfirmed))
        self.mempool_order_valid(n1)

        self.log.info('  restart node 0 with -limitancestorcount=10: the persisted chain is trimmed')
        small = BASE + ['-par=1', '-limitancestorcount=10', '-limitdescendantcount=10']
        self.restart_check('limit', index=0, extra_args=small,
                           expect_pool=set(tx.hash for tx in unconfirmed[:10]))
        self.reject_pool(unconfirmed[10], TOO_LONG, self.nodes[0])
        ids = self.template(tx.hash for tx in unconfirmed[:10])
        assert_equal(set(ids), set(tx.hash for tx in unconfirmed[:10]))
        blocks.append(self.nodes[0].generate(1)[0])
        self._sync_chain_nodes()
        self.restart_node(0, self.extra_args[0])
        connect_nodes_bi(self.nodes, 0, 1)
        connect_nodes_bi(self.nodes, 0, 2)
        self.main_node = self.nodes[0]
        self.relock()
        rest = unconfirmed[10:]
        for tx in rest:
            if tx.hash not in self.nodes[0].getrawmempool():
                self.send(tx)
        sync_mempools(self.nodes[:2])
        assert_equal(set(self.nodes[1].getrawmempool()), set(tx.hash for tx in rest))
        blocks += self.mine_parts(rest, [11, len(rest) - 11], last_by_generate=True)
        for node in self.nodes:
            assert_equal(node.getbestblockhash(), blocks[-1])
        # Final state: the asset at the last spend's PQ holder, pinned; both owner tokens placed
        final_holder = st['m_holder']
        self.assert_balances_agree([final_holder, root, st['h0']])
        assert_equal(self.balances(self.nodes[1], final_holder), {'LCMIX': 1000})
        assert 'LCMIX!' not in self.balances(self.nodes[1], st['h0'])
        self.assert_bound_confirmed(amt(st['m'], amount), st['m_anchor'], final_holder, 'LCMIX', self.nodes)
        self.assert_bound_confirmed(amt(st['r_owner'], COIN), st['r_anchor'], root, 'LCMIXR!', self.nodes,
                                    extra=[(st['r_asset'], 'LCMIXR')])
        held = [u for u in self.nodes[0].listassetauthutxos(vault.address) if u.get('asset')]
        assert_equal(sorted(u['asset']['name'] for u in held), ['LCMIX!'])
        # Keep a re-pin of the root in the mempool across the reorg and restart
        back = self.writeback(amt(st['r_owner'], COIN), st['r_anchor'], root, 'LCMIXR!',
                              fuel=self.take_fuel(), extra=[(st['r_asset'], 'LCMIXR')])
        self.send(back)
        self.reorg_check(blocks, 'mixed')
        self.restart_check('mixed', index=0)
        self.mine(1)

    # 4. Reorg ordering --------------------------------------------------------

    def test_reorg_order(self):
        """A program emptied in a block (its batch moved, signed by ordinary RVN, not
        the pin) whose pin, now ordinary, is then spent alone in the mempool.
        Invalidating that block puts the emptying tx back in the mempool, and the
        pin spend is only valid after it: the template must still be a valid
        block, and reconsider restores the state."""
        n0, n1, n2 = self.nodes
        name = 'LCORD'
        prog = self.key_holder()
        asset, owner, anchor = self.issue_anchored(name, prog, amount=100)
        ordinary = self.fund([(prog.native, 3 * COIN)])[0]
        blocks = []
        # Three blocks of unrelated hops so the emptying tx sits mid-chain
        side = self.key_holder()
        s_asset, s_owner, s_anchor = self.issue_anchored('LCORDS', side)
        chain = []
        cur_asset, cur_anchor = s_asset, s_anchor
        fuel = self.fund([(self.sink, 30 * COIN)])[0]
        for i in range(9):
            dst = self.key_holder()
            if i == 0:
                # The issue pin moves with its whole batch: the owner returns re-pinned
                tx = make_tx([cur_asset, s_owner, cur_anchor, fuel],
                             [(dst.asset('LCORDS', cur_asset['amount']), 0), (dst.native, 20 * COIN),
                              (side.asset('LCORDS!', COIN), 0), (side.native, PIN),
                              (self.sink, fuel['value'] + cur_anchor['value'] - 20 * COIN - PIN - FEE)])
                self.sign(tx, [2, 3])
            else:
                tx = make_tx([cur_asset, cur_anchor],
                             [(dst.asset('LCORDS', cur_asset['amount']), 0), (dst.native, cur_anchor['value'] - FEE)])
                self.sign(tx, [1])
            self.send(tx)
            chain.append(tx)
            cur_asset = amt(tx_coin(tx, 0), s_asset['amount'])
            cur_anchor = tx_coin(tx, 1)
        # Empty prog with its ordinary RVN, not the pin (batch assets move without it)
        away = self.key_holder()
        empty = make_tx([asset, owner, ordinary],
                        [(away.asset(name, asset['amount']), 0), (away.asset(name + '!', COIN), 0),
                         (away.native, COIN), (prog.native, ordinary['value'] - COIN - FEE)])
        self.sign(empty, [2])
        blocks.append(self.accept_block(chain[:3]).hash)
        blocks.append(self.accept_block(chain[3:6] + [empty]).hash)
        blocks.append(self.accept_block(chain[6:]).hash)
        # prog's batch is gone: its old pin is ordinary and spendable alone
        late = self.anchor_only(anchor, fuel=self.take_fuel())
        self.send(late)
        self.check()
        sync_mempools(self.nodes[:2])
        tip = n0.getbestblockhash()
        utxo = self.utxo_hash(n0)
        n0.invalidateblock(blocks[1])
        mem = self.mempool_order_valid(n0)
        assert empty.hash in mem and late.hash in mem
        for tx in chain[3:]:
            assert tx.hash in mem
        # Against the restored tip the pin's batch is back, so `late` alone is unminable
        result = n0.submitblock(self.build_block([late]).serialize(True).hex())
        assert result is not None and BIND in result, 'block with late alone: %s' % result
        self.check()
        self.proposal([empty, late])
        ids = self.template([empty.hash])
        self.log.info('  template after the reorg: empty %s, late %s', empty.hash in ids, late.hash in ids)
        if late.hash in ids:
            assert empty.hash in ids and ids.index(empty.hash) < ids.index(late.hash), 'late before empty'
        fork = n0.generate(1)[0]
        assert empty.hash in n0.getblock(fork)['tx']
        n0.reconsiderblock(blocks[1])
        wait_until(lambda: n0.getbestblockhash() == tip, err_msg='wait', timeout=30)
        assert_equal(self.utxo_hash(n0), utxo)
        wait_until(lambda: set(n0.getrawmempool()) == {late.hash}, err_msg='wait', timeout=30)
        self._sync_chain_nodes()
        self.restart_check('order', index=0)
        self.mine(1)
        assert_equal(n1.getrawtransaction(late.hash, True)['confirmations'], 1)
        self.check()


if __name__ == '__main__':
    LongChainsTest().main()
