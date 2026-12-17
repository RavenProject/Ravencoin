#!/usr/bin/env python3
# Copyright (c) 2026 The Raven Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.

"""Multi-feature chains around P2AH: vault-held owners issue new assets, whose
owners become the signatories of new vaults, for several generations.

Layout (W = P2AH vault, ! = owner token):

  KEYROOT! at a PQ key H0, placed with its pin
  W0 = P2AH(1, [KEYROOT!])          holds ROOT, ROOT! (a root issued straight into W0,
                                    with the burn paid from W0's own RVN)
  W1 = P2AH(1, [ROOT!])             holds ROOT/G1, ROOT/G1!
  W2 = P2AH(1, [ROOT/G1!])          holds ROOT/G1/G2, ROOT/G1/G2!
  ...
  Wk = P2AH(1, [O(k-1)!])           holds O(k) = O(k-1)/Gk and its owner

Generation k spends O(k-1)! out of W(k-1) to issue O(k) into Wk, so the
authorization walks every vault back to KEYROOT!, signed at H0 by RVN there
(ordinary RVN returned after a new pin, or the pin with its whole batch). Each
generation also deposits assets into the new vault (P2AH to P2AH, and classic
assets), and generations add unique assets, a reissue, a root funded only by a
vault's RVN, and a 2-of-3 vault mixing generations with a classic owner that
became a signatory once moved to a PQ address with its pin.

PQ pins (src/consensus/pqanchorbind.h): every hand-built transaction here that
pays an asset to a PQ program also pays it RVN, the first such output being
the pin; createrawtransaction does not add pins. Refused: a pin spent without
the rest of its batch (bad-pq-pin-spend), assets returned or issued to a PQ
key without RVN (bad-pq-pin-missing).

Every invalid transaction is refused by the mempool and in a hand-built block
on both nodes. Valid steps are mined with generate (so getblocktemplate stays
valid), spread over many blocks, and the asset state is compared on two nodes,
across a reorg of a middle generation, restarts, and a reindex.
"""

from decimal import Decimal

from test_framework.address import keyhash_to_p2pkh
from test_framework.authproxy import JSONRPCException
from test_framework.messages import COIN, COutPoint, CTransaction, CTxIn, CTxOut, from_hex
from test_framework.rip25 import RIP25TestBase, preimage_bytes, push, sha256
from test_framework.script import hash160
from test_framework.util import (assert_equal, assert_raises_rpc_error, connect_nodes_bi,
                                 sync_blocks, wait_until)

BASE_ARGS = ['-fallbackfee=0.0001', '-vbparams=pq_assets:0:999999999999',
             '-assetindex', '-txindex', '-whitelist=127.0.0.1']
NOT_TRACED = 'does not trace back to a PQ-anchored owner'
CHAIN = 'bad-txns-assetauth-chain'
NOT_AUTHORIZED = 'bad-txns-assetauth-insufficient-owner-movement'

BURN_ROOT = ('n1issueAssetXXXXXXXXXXXXXXXXWdnemQ', 500)
BURN_SUB = ('n1issueSubAssetXXXXXXXXXXXXXbNiH6v', 100)
BURN_UNIQUE = ('n1issueUniqueAssetXXXXXXXXXXS4695i', 5)
BURN_REISSUE = ('n1ReissueAssetXXXXXXXXXXXXXXWG9NLd', 100)

GENERATIONS = 6
PIN = Decimal('0.00000001')


def carrier_script(*preimages):
    """OP_RETURN (OP_4 <preimage>)+ reveals vault preimages."""
    script = bytes([0x6a])
    for preimage in preimages:
        script += bytes([0x54]) + push(preimage)
    return script


class P2AHIssueChainTest(RIP25TestBase):
    def set_test_params(self):
        self.setup_clean_chain = True
        self.num_nodes = 2
        # node0 checks scripts inline (named errors), node1 uses the check queue
        self.extra_args = [BASE_ARGS + ['-par=1'], list(BASE_ARGS)]

    # ------------------------------------------------------------------ helpers

    def mine(self, count=1, node=None):
        """Mine through getblocktemplate on node0 and sync."""
        node = node or self.nodes[0]
        node.getblocktemplate()
        node.generate(count)
        sync_blocks(self.nodes)

    def vault(self, required, names, register=True):
        node = self.nodes[0]
        names = sorted(names)
        info = node.addassetauthaddress(required, names) if register else None
        preimage = preimage_bytes(required, names)
        address = info['address'] if info else self.raw_vault_address(preimage)
        vault = {'address': address, 'preimage': preimage, 'required': required, 'names': list(names),
                 'program': sha256(preimage)}
        self.vaults[address] = vault
        return vault

    def raw_vault_address(self, preimage):
        """The address of a vault the wallet refuses to build."""
        info = self.nodes[0].getassetauthinfo(preimage.hex())
        return info['address']

    def pq_holder(self):
        destination = self.nodes[0].getnewpqassetaddress()
        return {'desc': destination, 'pq': destination.split('|')[1]}

    def owner_coin(self, name):
        node = self.nodes[0]
        kind, where = self.loc[name]
        if kind == 'vault':
            coins = [u for u in node.listassetauthutxos(where['address'])
                     if u.get('asset', {}).get('name') == name]
        else:
            data = node.listmyassets(name, True, 100, 0, 0).get(name, {'outpoints': []})
            coins = data['outpoints'] or self.mempool_coins(name)
        assert len(coins) == 1, 'owner %s at %s: %s' % (name, kind, coins)
        return {'txid': coins[0]['txid'], 'vout': coins[0]['vout']}

    def mempool_coins(self, name):
        """Unspent outputs of unconfirmed transactions holding `name`."""
        node = self.nodes[0]
        coins = []
        for txid in node.getrawmempool():
            for out in node.getrawtransaction(txid, True)['vout']:
                if out['scriptPubKey'].get('asset', {}).get('name') == name and \
                        node.gettxout(txid, out['n'], True) is not None:
                    coins.append({'txid': txid, 'vout': out['n']})
        return coins

    def pq_rvn(self, pq):
        return [{'txid': c['txid'], 'vout': c['vout'], 'amount': c['amount']}
                for c in self.nodes[0].listunspent(0, 9999999, [pq])
                if c['amount'] > 0 and c['scriptPubKey'][:4] in ('5220', '5320')]

    def live_pins(self, pq):
        """{pin outpoint: [unspent batch asset outpoints]} for the live pins at pq.
        A pin is the first RVN output to pq in its transaction; its batch is the
        asset outputs that transaction paid to pq."""
        node = self.nodes[0]
        native = node.validateaddress(pq)['scriptPubKey']
        version = int(native[:2], 16) - 0x50
        prefix = bytes([0x51, {2: 0x51, 3: 0x53}[version], 0x14]) + hash160(bytes.fromhex(native[4:]))
        pins = {}
        for coin in self.pq_rvn(pq):
            raw = node.getrawtransaction(coin['txid'], True)
            first = [o['n'] for o in raw['vout'] if o['scriptPubKey']['hex'] == native]
            if not first or first[0] != coin['vout']:
                continue
            batch = [(raw['txid'], o['n']) for o in raw['vout']
                     if o['scriptPubKey'].get('asset') and bytes.fromhex(o['scriptPubKey']['hex']).startswith(prefix)
                     and node.gettxout(raw['txid'], o['n'], True) is not None]
            if batch:
                pins[(coin['txid'], coin['vout'])] = batch
        return pins

    def vault_rvn(self, vault):
        return [{'txid': u['txid'], 'vout': u['vout'], 'amount': u['amount']}
                for u in self.nodes[0].listassetauthutxos(vault['address']) if 'asset' not in u]

    def plan(self, names, plan=None, full_batch=True):
        """Inputs and return outputs that move the owner tokens `names`, and
        whatever authorizes them, back to where they are."""
        plan = plan or {'inputs': [], 'moved': [], 'returns': {}, 'rvn': {}, 'programs': set()}
        for name in names:
            if name in plan['moved']:
                continue
            plan['moved'].append(name)
            kind, where = self.loc[name]
            coin = self.owner_coin(name)
            if coin not in plan['inputs']:
                plan['inputs'].append(coin)
            if kind == 'vault':
                plan['returns'].setdefault(where['address'], {})[name] = 1
                signers = self.signers.get(where['address'], where['names'][:where['required']])
                self.plan(signers, plan, full_batch)
            else:
                plan['returns'].setdefault(where['desc'], {})[name] = 1
                if where['pq'] not in plan['programs']:
                    plan['programs'].add(where['pq'])
                    self.plan_pq_signer(plan, where, full_batch)
        return plan

    def plan_pq_signer(self, plan, where, full_batch):
        """The RVN input from the PQ program (5.0.0 rule), chosen like the wallet:
        ordinary RVN there (returned in full after a new pin), else the smallest
        live pin with its whole remaining batch (returned there with the new pin)."""
        node = self.nodes[0]
        pq = where['pq']
        pins = self.live_pins(pq)
        ordinary = [c for c in self.pq_rvn(pq) if (c['txid'], c['vout']) not in pins]
        if ordinary:
            plan['inputs'] += [{'txid': c['txid'], 'vout': c['vout']} for c in ordinary]
            plan['rvn'][pq] = sum(c['amount'] for c in ordinary)
            return
        assert pins, 'no RVN at %s' % pq
        coins = {(c['txid'], c['vout']): c['amount'] for c in self.pq_rvn(pq)}
        pin = min(pins, key=lambda outpoint: coins[outpoint])
        plan['inputs'].append({'txid': pin[0], 'vout': pin[1]})
        plan['rvn'][pq] = coins[pin]
        if not full_batch:
            return
        for txid, n in pins[pin]:
            coin = {'txid': txid, 'vout': n}
            if coin in plan['inputs']:
                continue
            plan['inputs'].append(coin)
            asset = node.gettxout(txid, n, True)['scriptPubKey']['asset']
            returns = plan['returns'].setdefault(where['desc'], {})
            total = Decimal(str(returns.get(asset['name'], 0))) + Decimal(str(asset['amount']))
            # A quantity is a JSON number (the proxy sends a Decimal as a string)
            returns[asset['name']] = int(total) if total == int(total) else float(total)

    def outputs_for(self, key, value):
        # One dummy input: a transaction with no inputs reads as a witness marker
        raw = self.nodes[0].createrawtransaction([{'txid': '11' * 32, 'vout': 0}], {key: value})
        return list(from_hex(CTransaction(), raw).vout)

    def build(self, moves=(), rvn_outs=(), asset_outs=(), final_outs=(), carriers=(), extra_inputs=(),
              fund=True, change_to=None, consume=(), drop_returns=(), drop_writeback=False, sign=True,
              full_batch=True):
        """A transaction moving owner tokens `moves` (with their authorization),
        paying rvn_outs, then carriers, returns and asset_outs, issue outputs last."""
        node = self.nodes[0]
        plan = self.plan(moves, full_batch=full_batch)
        inputs = plan['inputs'] + list(extra_inputs)
        total_in = Decimal(0)
        for coin in inputs:
            out = node.gettxout(coin['txid'], coin['vout'], True)
            assert out is not None, 'input spent: %s' % coin
            total_in += out['value']
        outs = []
        for key, value in rvn_outs:
            outs += self.outputs_for(key, value)
        if not drop_writeback:
            # A new 1 sat pin first (the first RVN output to the program), then
            # the signer's RVN back in full
            for pq, amount in plan['rvn'].items():
                outs += self.outputs_for(pq, PIN)
                if amount > PIN:
                    outs += self.outputs_for(pq, amount)
        for preimage_list in carriers:
            outs.append(CTxOut(0, carrier_script(*preimage_list)))
        for key, transfers in plan['returns'].items():
            transfers = {n: q for n, q in transfers.items() if n not in consume and n not in drop_returns}
            if transfers:
                outs += self.outputs_for(key, {'transfer': transfers})
        for key, value in asset_outs:
            outs += self.outputs_for(key, value)
        for key, value in final_outs:
            outs += self.outputs_for(key, value)
        fee = Decimal('0.05') + Decimal('0.02') * len(inputs)
        spent = sum(Decimal(o.nValue) for o in outs) / COIN
        if fund:
            need = spent + fee - total_in + 1
            coin = self.classical_coin(int(need * COIN))
            inputs.append({'txid': coin['txid'], 'vout': coin['vout']})
            total_in += Decimal(coin['value']) / COIN
        change = total_in - spent - fee
        assert change > 0, 'inputs %s do not cover %s' % (total_in, spent + fee)
        change_key = change_to or node.getnewaddress()
        change_out = self.outputs_for(change_key, change.quantize(Decimal('0.00000001')))
        tx = CTransaction()
        for coin in inputs:
            tx.vin.append(CTxIn(COutPoint(int(coin['txid'], 16), coin['vout']), b'', 0xffffffff))
        tx.vout = change_out + outs
        if sign:
            signed = node.signrawtransaction(tx.serialize().hex())
            assert signed['complete'], signed.get('errors')
            tx = from_hex(CTransaction(), signed['hex'])
        tx.rehash()
        return tx

    def send(self, tx):
        """Mempool accepts it; it is relayed and left for the next generate."""
        node = self.nodes[0]
        outcome = node.testmempoolaccept([tx.serialize_with_witness().hex()], True)[0]
        assert outcome['allowed'], 'mempool refused: %s' % outcome.get('reject-reason')
        txid = node.sendrawtransaction(tx.serialize_with_witness().hex(), True)
        self.checks += 1
        return txid

    def refuse(self, tx, reason, description):
        """Refused by the mempool of both nodes and in a block on both nodes."""
        self.reject_mempool(tx, reason)
        self.reject_mempool(tx, reason, node=self.nodes[1])
        self.reject_block([tx], reason, description=description)
        self.checks += 4

    def issue_spec(self, name, qty, reissuable=1):
        return {'issue': {'asset_name': name, 'asset_quantity': qty, 'units': 0,
                          'reissuable': reissuable, 'has_ipfs': 0}}

    def held(self, node, name, address):
        # The asset index files a held asset under the 20-byte holder ID of its program
        if address in self.vaults:
            address = keyhash_to_p2pkh(hash160(self.vaults[address]['program']))
        holders = node.listaddressesbyasset(name)
        if address not in holders:
            self.log.info('DEBUG %s holders %s (want %s)', name, holders, address)
        return Decimal(holders.get(address, 0))

    def snapshot(self, node):
        state = {}
        for name in sorted(self.tracked):
            try:
                data = node.getassetdata(name)
            except JSONRPCException:
                data = None
            if not data:
                state[name] = None
                continue
            state[name] = (data['amount'], data['units'], data['reissuable'],
                           sorted(node.listaddressesbyasset(name).items()))
        return state

    def compare_nodes(self, label):
        sync_blocks(self.nodes)
        first = self.snapshot(self.nodes[0])
        second = self.snapshot(self.nodes[1])
        assert_equal(first, second)
        self.checks += 1
        self.log.info('    state equal on both nodes (%s): %d assets', label, len(first))
        return first

    # ------------------------------------------------------------------ test

    def run_test(self):
        self.init_rip25()
        self.checks = 0
        self.loc = {}
        self.vaults = {}
        self.signers = {}
        self.tracked = set()
        self.issue_txid = {}
        self.names = []
        self.max_depth = 0
        node = self.nodes[0]

        node.generate(861)
        sync_blocks(self.nodes)
        # Classic assets and owner tokens, issued before the PQ rules apply
        for name in ('CLONE', 'CLTWO', 'CLTHREE'):
            node.issue(name, 1000, node.getnewaddress())
            self.tracked.update([name, name + '!'])
        node.generate(1)
        while node.getblockchaininfo()['bip9_softforks']['mineable_assets']['status'] != 'active':
            node.generate(100)
        forks = node.getblockchaininfo()['bip9_softforks']
        assert_equal(forks['assetauth']['status'], 'active')
        assert_equal(forks['pq_assets']['status'], 'active')
        sync_blocks(self.nodes)

        self.case('setup_key_root_and_root_from_vault', self.setup_roots)
        for k in range(1, GENERATIONS + 1):
            self.case('generation_%d' % k, self.generation, k)
            if k == 3:
                self.case('restart_node1_mid_chain', self.restart_mid)
        self.case('classic_owner_deposits', self.classic_deposits)
        self.case('classic_owner_becomes_signatory_at_bound_pq', self.classic_signatory)
        self.case('two_of_three_mixed_generations', self.two_of_three)
        self.case('unbound_new_owner_then_bound', self.unbound_then_bound)
        self.case('negative_untraced_new_owner_vault', self.negative_untraced)
        self.case('negative_vault_names_its_own_token', self.negative_self_vault)
        self.case('negative_vault_auth_missing', self.negative_missing_auth)
        self.case('negative_wallet_refusals', self.negative_wallet)
        self.case('mempool_chain_in_one_block', self.mempool_chain)
        self.case('reorg_middle_generation', self.reorg_middle)
        self.case('restart_and_reindex', self.restart_reindex)
        self.log.info('checks: %d, deepest authorization chain: %d owner tokens, height %d',
                      self.checks, self.max_depth, node.getblockcount())
        self.finish()

    def setup_roots(self):
        node = self.nodes[0]
        self.log.info('KEYROOT issued to a PQ key: the wallet pays its 1 sat pin in the same tx')
        self.h0 = self.pq_holder()
        txid = node.issue('KEYROOT', 10, self.h0['desc'])[0]
        self.mine()
        raw = node.getrawtransaction(txid, True)
        natives = [o for o in raw['vout'] if o['scriptPubKey']['hex'].startswith('5220')
                   and self.h0['pq'] in o['scriptPubKey'].get('addresses', [])]
        assert_equal(len(natives), 1)
        assert_equal(natives[0]['value'], PIN)
        self.loc['KEYROOT!'] = ('pq', self.h0)
        self.tracked.update(['KEYROOT', 'KEYROOT!'])
        pins = self.live_pins(self.h0['pq'])
        assert_equal(list(pins), [(txid, natives[0]['n'])])
        assert_equal(len(pins[(txid, natives[0]['n'])]), 2)  # KEYROOT and KEYROOT!: one batch

        self.log.info('Moving KEYROOT! signed by its pin without the rest of the batch (KEYROOT) is refused')
        partial = self.build(moves=['KEYROOT!'], full_batch=False)
        self.refuse(partial, 'bad-pq-pin-spend', 'pin spent while KEYROOT of its batch stays')
        self.log.info('...returning KEYROOT! without a new pin is refused')
        nopin = self.build(moves=['KEYROOT!'], drop_writeback=True)
        self.refuse(nopin, 'bad-pq-pin-missing', 'KEYROOT! back at its PQ key without a pin')

        self.log.info('W0 = P2AH(KEYROOT!) is funded; ROOT is issued into W0, the burn paid from W0 RVN')
        self.w = [self.vault(1, ['KEYROOT!'])]
        w0 = self.w[0]
        node.sendtoaddress(w0['address'], 700)
        self.mine()
        rvn = self.vault_rvn(w0)
        expected_inputs = len(self.plan(w0['names'])['inputs']) + len(rvn)
        tx = self.build(moves=self.w[0]['names'], extra_inputs=rvn, fund=False, change_to=w0['address'],
                        rvn_outs=[BURN_ROOT], carriers=[[w0['preimage']]],
                        final_outs=[(w0['address'], self.issue_spec('ROOT', 1000))])
        # Only W0's RVN pays: no classical input
        assert_equal(len(tx.vin), expected_inputs)
        self.send(tx)
        self.mine()
        self.loc['ROOT!'] = ('vault', w0)
        self.tracked.update(['ROOT', 'ROOT!'])
        assert_equal(self.held(node, 'ROOT', w0['address']), 1000)
        assert_equal(self.held(node, 'ROOT!', w0['address']), 1)
        assert_equal(self.held(self.nodes[1], 'ROOT!', w0['address']), 1)
        self.names = ['ROOT']
        self.compare_nodes('root issued from vault funds')

    def generation(self, k):
        node, peer = self.nodes
        parent = self.names[k - 1]
        new = parent + '/G%d' % k
        self.log.info('Generation %d: %s! in W%d issues %s into a new vault W%d', k, parent, k - 1, new, k)
        # The new vault's signatory is the parent owner, which sits in W(k-1) and traces back
        wk = self.vault(1, [parent + '!'])
        self.w.append(wk)
        plan_depth = len(self.plan([parent + '!'])['moved'])
        self.max_depth = max(self.max_depth, plan_depth)
        tx = self.build(moves=[parent + '!'], rvn_outs=[BURN_SUB], carriers=[[wk['preimage']]],
                        final_outs=[(wk['address'], self.issue_spec(new, 1000))])
        self.issue_txid[new] = self.send(tx)
        self.mine()
        self.loc[new + '!'] = ('vault', wk)
        self.names.append(new)
        self.tracked.update([new, new + '!'])
        for n in self.nodes:
            assert_equal(self.held(n, new, wk['address']), 1000)
            assert_equal(self.held(n, new + '!', wk['address']), 1)
            assert_equal(self.held(n, parent + '!', self.w[k - 1]['address']), 1)
        self.log.info('    authorization walked %d owner tokens', plan_depth)

        self.log.info('    the wallet now builds P2AH(%s!): it traces back', new)
        node.createassetauthaddress(1, [new + '!'])

        self.log.info('    deposit: spendassetauth moves part of %s from W%d into W%d', parent, k - 1, k)
        node.sendtoaddress(self.w[k - 1]['address'], 3)
        self.mine()
        spend = node.spendassetauth(self.w[k - 1]['address'], {wk['address']: {'transfer': {parent: 100}}})
        assert_equal(len(spend['owner_assets_moved']), plan_depth - 1 if k > 1 else 1)
        self.mine()
        for n in self.nodes:
            assert_equal(self.held(n, parent, wk['address']), 100)

        self.log.info('    spendassetauth from W%d pays RVN out, moving %d owners', k, plan_depth)
        node.sendtoaddress(wk['address'], 4)
        self.mine()
        dest = peer.getnewpqaddress()
        spend = node.spendassetauth(wk['address'], {dest: 1})
        assert_equal(len(spend['owner_assets_moved']), plan_depth)
        self.mine()
        assert_equal(peer.getreceivedbyaddress(dest), Decimal(1))

        if k == 2:
            self.log.info('    unique asset %s#U2 issued by %s! held in W1', self.names[1], self.names[1])
            uniq = self.names[1]
            w1 = self.w[1]
            tx = self.build(moves=[uniq + '!'], rvn_outs=[(BURN_UNIQUE[0], 2 * BURN_UNIQUE[1])], consume=[uniq + '!'],
                            final_outs=[(w1['address'], {'issue_unique': {'root_name': uniq,
                                                                          'asset_tags': ['U2', 'U2B']}})])
            self.send(tx)
            self.mine()
            for tag in ('U2', 'U2B'):
                self.tracked.add(uniq + '#' + tag)
                assert_equal(self.held(peer, uniq + '#' + tag, w1['address']), 1)
            assert_equal(self.held(peer, uniq + '!', w1['address']), 1)
        if k == 3:
            self.log.info('    reissue %s by its owner held in W2, new supply into W3', self.names[2])
            name = self.names[2]
            tx = self.build(moves=[name + '!'], rvn_outs=[BURN_REISSUE], consume=[name + '!'],
                            final_outs=[(wk['address'], {'reissue': {'asset_name': name, 'asset_quantity': 500,
                                                                     'owner_change_address': self.w[2]['address']}})])
            self.send(tx)
            self.mine()
            for n in self.nodes:
                assert_equal(n.getassetdata(name)['amount'], 1500)
                # 100 deposited from W2 above, 500 reissued
                assert_equal(self.held(n, name, wk['address']), 600)
                assert_equal(self.held(n, name + '!', self.w[2]['address']), 1)
        if k == 4:
            self.log.info('    a new root NEWROOT issued into W4 with the burn paid only by W3 RVN')
            w3 = self.w[3]
            node.sendtoaddress(w3['address'], 600)
            self.mine()
            rvn = self.vault_rvn(w3)
            tx = self.build(moves=w3['names'], extra_inputs=rvn, fund=False, change_to=w3['address'],
                            rvn_outs=[BURN_ROOT], final_outs=[(wk['address'], self.issue_spec('NEWROOT', 50))])
            self.send(tx)
            self.mine()
            self.loc['NEWROOT!'] = ('vault', wk)
            self.tracked.update(['NEWROOT', 'NEWROOT!'])
            for n in self.nodes:
                assert_equal(self.held(n, 'NEWROOT!', wk['address']), 1)
        self.compare_nodes('generation %d' % k)

    def restart_mid(self):
        self.log.info('node1 restarts in the middle of the chain and catches up')
        before = self.snapshot(self.nodes[1])
        self.restart_node(1, self.extra_args[1])
        connect_nodes_bi(self.nodes, 0, 1)
        assert_equal(self.snapshot(self.nodes[1]), before)
        self.mine()
        self.compare_nodes('after node1 restart')

    def check_change_pin(self, txid, holder, name):
        """Protected asset change paid to a PQ holder comes with its pin in the same tx."""
        raw = self.nodes[0].getrawtransaction(txid, True)
        assets = [o for o in raw['vout'] if o['scriptPubKey'].get('asset', {}).get('name') == name
                  and o['scriptPubKey']['hex'][:4] == '5151'
                  and any(holder['pq'] in a for a in o['scriptPubKey'].get('addresses', []))]
        natives = [o for o in raw['vout'] if o['scriptPubKey']['hex'][:4] == '5220'
                   and holder['pq'] in o['scriptPubKey'].get('addresses', [])]
        self.checks += 1
        assert assets, 'no %s change at %s in %s' % (name, holder['pq'], txid)
        assert natives, 'transfer %s left %s change at PQ holder %s without a pin' % (txid, name, holder['pq'])
        assert_equal(natives[0]['value'], PIN)

    def classic_deposits(self):
        node = self.nodes[0]
        self.log.info('Classic owner CLONE! and classic CLONE units are deposited into PQ-backed vaults')
        w2, w3 = self.w[2], self.w[3]
        node.transfer('CLONE!', 1, w2['address'])
        self.mine()
        # Classic units leave change: it goes to a fresh protected PQ holder, which
        # the wallet must pin in the same transaction
        change = self.pq_holder()
        txid = node.transfer('CLONE', 250, w3['address'], '', 0, '', change['desc'])[0]
        self.mine()
        self.check_change_pin(txid, change, 'CLONE')
        self.loc['CLONE!'] = ('vault', w2)
        for n in self.nodes:
            assert_equal(self.held(n, 'CLONE!', w2['address']), 1)
            assert_equal(self.held(n, 'CLONE', w3['address']), 250)
        self.log.info('...so CLONE! is now a signatory: P2AH(CLONE!) builds and authorizes spends')
        vc = self.vault(1, ['CLONE!'])
        change = self.pq_holder()
        txid = node.transfer('CLONE', 100, vc['address'], '', 0, '', change['desc'])[0]
        node.sendtoaddress(vc['address'], 3)
        self.mine()
        self.check_change_pin(txid, change, 'CLONE')
        spend = node.spendassetauth(vc['address'], {self.nodes[1].getnewpqassetaddress(): {'transfer': {'CLONE': 40}}})
        assert 'CLONE!' in spend['owner_assets_moved'], spend
        self.max_depth = max(self.max_depth, len(spend['owner_assets_moved']))
        self.mine()
        self.compare_nodes('classic deposits')

    def classic_signatory(self):
        node = self.nodes[0]
        self.log.info('CLTWO! (classic) is refused as a signatory until it sits at a PQ program with its pin')
        assert_raises_rpc_error(-8, NOT_TRACED, node.addassetauthaddress, 1, ['CLTWO!'])
        hc = self.pq_holder()
        self.hc = hc
        coin = node.listmyassets('CLTWO!', True)['CLTWO!']['outpoints'][0]
        fund = self.classical_coin(COIN)

        def raw_move(pin):
            # createrawtransaction adds no pin: a hand-built move must pay it
            outputs = {hc['desc']: {'transfer': {'CLTWO!': 1}},
                       node.getnewaddress(): (Decimal(fund['value']) / COIN - Decimal('0.1')).quantize(PIN)}
            if pin:
                outputs[hc['pq']] = PIN
            raw = node.createrawtransaction(
                [{'txid': coin['txid'], 'vout': coin['vout']}, {'txid': fund['txid'], 'vout': fund['vout']}], outputs)
            signed = node.signrawtransaction(raw)
            assert signed['complete']
            return from_hex(CTransaction(), signed['hex'])

        self.log.info('...a raw move to the PQ program without RVN to it is refused')
        self.refuse(raw_move(False), 'bad-pq-pin-missing', 'classic owner to PQ without a pin')
        assert_raises_rpc_error(-8, NOT_TRACED, node.addassetauthaddress, 1, ['CLTWO!'])
        self.log.info('...with a 1 sat pin it is accepted, and CLTWO! traces')
        self.send(raw_move(True))
        self.mine()
        self.loc['CLTWO!'] = ('pq', hc)
        assert_equal(len(self.live_pins(hc['pq'])), 1)
        node.addassetauthaddress(1, ['CLTWO!'])
        self.log.info('...ordinary RVN sent later signs a move in place and is returned after a new pin')
        node.sendtoaddress(hc['pq'], 2)
        self.mine()
        tx = self.build(moves=['CLTWO!'])
        values = [o.nValue for o in tx.vout if bytes(o.scriptPubKey).hex() ==
                  node.validateaddress(hc['pq'])['scriptPubKey']]
        assert_equal(values, [1, 2 * COIN])
        self.send(tx)
        self.mine()
        node.addassetauthaddress(1, ['CLTWO!'])
        self.compare_nodes('classic signatory')

    def two_of_three(self):
        node, peer = self.nodes
        o1, o4 = self.names[1] + '!', self.names[4] + '!'
        self.log.info('M = P2AH(2, [%s, %s, CLTWO!]) mixes generations 1 and 4 with a migrated classic owner', o1, o4)
        m = self.vault(2, [o1, o4, 'CLTWO!'])
        self.m = m
        self.log.info('    NEWROOT! moves from W4 into M (vault to vault, M revealed by the wallet)')
        node.sendtoaddress(self.w[5]['address'], 3)
        self.mine()
        node.spendassetauth(self.w[5]['address'], {m['address']: {'transfer': {self.names[5]: 10}}})
        self.mine()
        node.sendtoaddress(self.w[4]['address'], 3)
        self.mine()
        node.spendassetauth(self.w[4]['address'], {m['address']: {'transfer': {'NEWROOT!': 1}}})
        self.mine()
        self.loc['NEWROOT!'] = ('vault', m)
        for n in self.nodes:
            assert_equal(self.held(n, 'NEWROOT!', m['address']), 1)

        self.log.info('    one signatory is not enough to issue NEWROOT/MS from M')
        self.signers[m['address']] = ['CLTWO!']
        w5 = self.w[5]
        bad = self.build(moves=['NEWROOT!'], rvn_outs=[BURN_SUB],
                         final_outs=[(w5['address'], self.issue_spec('NEWROOT/MS', 20))])
        self.refuse(bad, NOT_AUTHORIZED, '2-of-3 issue with one signatory')

        self.log.info('    two signatories (gen-1 chain + migrated classic) issue NEWROOT/MS into W5')
        self.signers[m['address']] = [o1, 'CLTWO!']
        depth = len(self.plan(['NEWROOT!'])['moved'])
        self.max_depth = max(self.max_depth, depth)
        tx = self.build(moves=['NEWROOT!'], rvn_outs=[BURN_SUB],
                        final_outs=[(w5['address'], self.issue_spec('NEWROOT/MS', 20))])
        self.send(tx)
        self.mine()
        self.tracked.update(['NEWROOT/MS', 'NEWROOT/MS!'])
        for n in self.nodes:
            assert_equal(self.held(n, 'NEWROOT/MS!', w5['address']), 1)
        self.log.info('    the other pair (gen 4 + gen 1) issues a unique asset')
        self.signers[m['address']] = [o4, o1]
        tx = self.build(moves=['NEWROOT!'], rvn_outs=[BURN_UNIQUE], consume=['NEWROOT!'],
                        final_outs=[(m['address'], {'issue_unique': {'root_name': 'NEWROOT', 'asset_tags': ['M1']}})])
        self.send(tx)
        self.mine()
        self.tracked.add('NEWROOT#M1')
        assert_equal(self.held(peer, 'NEWROOT#M1', m['address']), 1)
        self.log.info('    spendassetauth from M moves two owners')
        node.sendtoaddress(m['address'], 3)
        self.mine()
        spend = node.spendassetauth(m['address'], {peer.getnewpqassetaddress(): {'transfer': {self.names[5]: 4}}})
        assert_equal(len([n for n in spend['owner_assets_moved'] if n in m['names']]), 2)
        self.mine()
        self.compare_nodes('2-of-3')

    def unbound_then_bound(self):
        node = self.nodes[0]
        parent = self.names[GENERATIONS]
        new = 'NEWROOT/UB'
        self.log.info('A new owner issued to a PQ key must come with its pin there')
        hn = self.pq_holder()
        vn = self.vault(1, [new + '!'], register=False)
        self.log.info('    before %s! exists, placing an owner token into P2AH(%s!) is refused', new, new)
        bad = self.build(moves=[parent + '!'], consume=[parent + '!'], carriers=[[vn['preimage']]],
                         asset_outs=[(vn['address'], {'transfer': {parent + '!': 1}})])
        self.refuse(bad, CHAIN, 'owner into vault of a signatory that does not exist')
        # The holder already holds ordinary RVN, but an issue paying it none has no pin
        node.sendtoaddress(hn['pq'], 2)
        self.mine()
        bad = self.build(moves=['NEWROOT!'], rvn_outs=[BURN_SUB], final_outs=[(hn['desc'], self.issue_spec(new, 5))])
        self.refuse(bad, 'bad-pq-pin-missing', 'issue to a PQ key without a pin')
        self.log.info('    the issue paying a 1 sat pin to the holder is accepted and the new owner traces')
        tx = self.build(moves=['NEWROOT!'], rvn_outs=[BURN_SUB, (hn['pq'], PIN)],
                        final_outs=[(hn['desc'], self.issue_spec(new, 5))])
        self.send(tx)
        self.mine()
        self.loc[new + '!'] = ('pq', hn)
        self.tracked.update([new, new + '!'])
        assert_equal(len(self.live_pins(hn['pq'])), 1)
        node.createassetauthaddress(1, [new + '!'])
        self.log.info('    the holder moves its owner in place, signed by its ordinary RVN')
        self.send(self.build(moves=[new + '!']))
        self.mine()
        vn = self.vault(1, [new + '!'])
        node.transfer(new, 2, vn['address'])
        self.mine()
        node.sendtoaddress(vn['address'], 2)
        self.mine()
        spend = node.spendassetauth(vn['address'], {self.nodes[1].getnewpqassetaddress(): {'transfer': {new: 1}}})
        assert_equal(spend['owner_assets_moved'], [new + '!'])
        self.mine()
        self.compare_nodes('unbound then bound')

    def negative_untraced(self):
        parent = self.names[GENERATIONS]
        self.log.info('A new owner issued into P2AH(CLTHREE!), whose classic signatory does not trace, is refused')
        u = self.vault(1, ['CLTHREE!'], register=False)
        bad = self.build(moves=[parent + '!'], rvn_outs=[BURN_SUB], carriers=[[u['preimage']]],
                         final_outs=[(u['address'], self.issue_spec(parent + '/BAD', 5))])
        self.refuse(bad, CHAIN, 'new owner into untraced vault')
        self.log.info('...and a 2-of-3 with two traced signatories but one untraced is refused too')
        mixed = self.vault(2, [self.names[1] + '!', self.names[2] + '!', 'CLTHREE!'], register=False)
        bad = self.build(moves=[parent + '!'], rvn_outs=[BURN_SUB], carriers=[[mixed['preimage']]],
                         final_outs=[(mixed['address'], self.issue_spec(parent + '/BAD', 5))])
        self.refuse(bad, CHAIN, 'new owner into 2-of-3 with untraced signatory')
        self.compare_nodes('negative untraced')

    def negative_self_vault(self):
        node = self.nodes[0]
        parent = self.names[GENERATIONS]
        new = parent + '/SELF'
        self.log.info('A new owner %s! issued into P2AH(%s!) is a loop and refused', new, new)
        loop = self.vault(1, [new + '!'], register=False)
        bad = self.build(moves=[parent + '!'], rvn_outs=[BURN_SUB], carriers=[[loop['preimage']]],
                         final_outs=[(loop['address'], self.issue_spec(new, 5))])
        self.refuse(bad, CHAIN, 'new owner into vault naming itself')
        self.log.info('A vault-held owner moved into a vault naming it is refused, and the wallet refuses it')
        o1 = self.names[1] + '!'
        own = self.vault(1, [o1])
        try:
            node.spendassetauth(self.w[1]['address'], {own['address']: {'transfer': {o1: 1}}})
            raise AssertionError('wallet sent an owner token into a vault naming it')
        except JSONRPCException as error:
            self.log.info('    wallet refused: %s', error.error['message'])
        bad = self.build(moves=[o1], drop_returns=[o1], carriers=[[own['preimage']]],
                         asset_outs=[(own['address'], {'transfer': {o1: 1}})])
        self.refuse(bad, CHAIN, 'owner into vault naming it')
        self.log.info('A loop through two vaults: %s! into a vault that %s! (held in W2) authorizes', self.names[1], self.names[2])
        back = self.vault(1, [self.names[2] + '!'])
        bad = self.build(moves=[o1], drop_returns=[o1], carriers=[[back['preimage']]],
                         asset_outs=[(back['address'], {'transfer': {o1: 1}})])
        self.refuse(bad, CHAIN, 'two-vault loop')

    def negative_missing_auth(self):
        parent = self.names[GENERATIONS]
        self.log.info('Issuing from %s! in W%d without moving the vault signatory is refused', parent, GENERATIONS)
        wk = self.w[GENERATIONS]
        self.signers[wk['address']] = []
        bad = self.build(moves=[parent + '!'], rvn_outs=[BURN_SUB],
                         final_outs=[(wk['address'], self.issue_spec(parent + '/NOAUTH', 5))])
        del self.signers[wk['address']]
        self.refuse(bad, NOT_AUTHORIZED, 'vault spend without authorization')
        self.log.info('...and moving the root signatory back to its PQ key without a new pin is refused')
        # The new asset goes to a pinned PQ key, so no owner is placed at a vault and only
        # the pin rule applies to the root's return
        dest = self.pq_holder()
        bad = self.build(moves=[parent + '!'], rvn_outs=[BURN_SUB, (dest['pq'], PIN)], drop_writeback=True,
                         final_outs=[(dest['desc'], self.issue_spec(parent + '/NOAUTH', 5))])
        self.refuse(bad, 'bad-pq-pin-missing', 'root owner returned to its PQ key without a pin')

    def negative_wallet(self):
        node = self.nodes[0]
        self.log.info('The wallet refuses to build vaults from untraceable signatories')
        for names in (['CLTHREE!'], [self.names[1] + '!', 'CLTHREE!'], ['NOSUCHASSET!']):
            assert_raises_rpc_error(-8, NOT_TRACED, node.createassetauthaddress, 1, names)
            assert_raises_rpc_error(-8, NOT_TRACED, node.addassetauthaddress, 1, names)
            self.checks += 2

    def mempool_chain(self):
        node, peer = self.nodes
        k = GENERATIONS + 1
        parent = self.names[GENERATIONS]
        new = parent + '/G%d' % k if len(parent) < 26 else None
        assert new, parent
        self.log.info('Generation %d issued, and its new owner used, while both are unconfirmed', k)
        wk = self.vault(1, [parent + '!'])
        tx = self.build(moves=[parent + '!'], rvn_outs=[BURN_SUB], carriers=[[wk['preimage']]],
                        final_outs=[(wk['address'], self.issue_spec(new, 100))])
        first = self.send(tx)
        self.loc[new + '!'] = ('vault', wk)
        self.tracked.update([new, new + '!'])
        # Unconfirmed: spend the new owner (and the whole chain's unconfirmed returns) to issue a unique
        tx = self.build(moves=[new + '!'], rvn_outs=[BURN_UNIQUE], consume=[new + '!'],
                        final_outs=[(wk['address'], {'issue_unique': {'root_name': new, 'asset_tags': ['MP']}})])
        second = self.send(tx)
        self.tracked.add(new + '#MP')
        mempool = node.getrawmempool()
        assert first in mempool and second in mempool, mempool
        node.getblocktemplate()
        self.w.append(wk)
        self.names.append(new)
        self.mine()
        assert_equal(node.getrawmempool(), [])
        assert_equal(node.getrawtransaction(first, True)['blockhash'], node.getrawtransaction(second, True)['blockhash'])
        assert_equal(self.held(peer, new + '#MP', wk['address']), 1)
        self.max_depth = max(self.max_depth, len(self.plan([new + '!'])['moved']))
        self.compare_nodes('mempool chain')

    def reorg_middle(self):
        node, peer = self.nodes
        self.log.info('Invalidate the block that issued generation 3 on both nodes, then reconsider')
        before = self.compare_nodes('before reorg')
        name = self.names[3]
        target = node.getblock(node.getrawtransaction(self.issue_txid[name], True)['blockhash'])
        tip = node.getbestblockhash()
        for n in self.nodes:
            n.invalidateblock(target['hash'])
        for n in self.nodes:
            assert_equal(n.getblockcount(), target['height'] - 1)
            assert not n.getassetdata(name), name
            assert not n.getassetdata(self.names[GENERATIONS]), name
            assert n.getassetdata(self.names[2]), self.names[2]
        self.log.info('    %d chain transactions back in the mempool; getblocktemplate stays valid',
                      len(node.getrawmempool()))
        node.getblocktemplate()
        peer.getblocktemplate()
        for n in self.nodes:
            n.reconsiderblock(target['hash'])
        for n in self.nodes:
            assert_equal(n.getbestblockhash(), tip)
        after = self.compare_nodes('after reconsider')
        assert_equal(before, after)
        self.log.info('    the chain still authorizes after the reorg')
        last = self.w[-1]
        node.sendtoaddress(last['address'], 2)
        self.mine()
        spend = node.spendassetauth(last['address'], {peer.getnewpqaddress(): 1})
        self.max_depth = max(self.max_depth, len(spend['owner_assets_moved']))
        self.mine()

    def restart_reindex(self):
        node = self.nodes[0]
        before = self.compare_nodes('before restart')
        tip = node.getbestblockhash()
        self.log.info('Restart node1, reindex node0, and compare')
        self.restart_node(1, self.extra_args[1])
        self.restart_node(0, self.extra_args[0] + ['-reindex'])
        wait_until(lambda: self.nodes[0].getbestblockhash() == tip, timeout=600, err_msg='reindex')
        connect_nodes_bi(self.nodes, 0, 1)
        self.main_node = self.nodes[0]
        self.queue_nodes = [self.nodes[1]]
        assert_equal(self.snapshot(self.nodes[0]), before)
        assert_equal(self.snapshot(self.nodes[1]), before)
        self.checks += 2
        self.log.info('    the rebuilt auth-chain state still accepts a deep deposit and refuses a loop')
        node = self.nodes[0]
        last = self.w[-1]
        node.sendtoaddress(last['address'], 2)
        self.mine()
        spend = node.spendassetauth(last['address'], {self.nodes[1].getnewpqaddress(): 1})
        assert_equal(len(spend['owner_assets_moved']), len(self.plan(last['names'])['moved']))
        self.mine()
        o1 = self.names[1] + '!'
        own = self.vault(1, [o1])
        bad = self.build(moves=[o1], drop_returns=[o1], carriers=[[own['preimage']]],
                         asset_outs=[(own['address'], {'transfer': {o1: 1}})])
        self.refuse(bad, CHAIN, 'loop after reindex')
        self.compare_nodes('after reindex')


if __name__ == '__main__':
    P2AHIssueChainTest().main()
