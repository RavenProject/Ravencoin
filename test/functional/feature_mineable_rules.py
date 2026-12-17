#!/usr/bin/env python3
# Copyright (c) 2026 The Raven Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.

"""Consensus rules of mineable assets, tested through hand-built transactions and blocks.

There is no wallet RPC for a schedule or a claim, so everything here is built
the way a pool would: raw schedule outputs (RVNM, RVNE) and coinbase claims in a
block given to submitblock. Each refusal has a positive control: the same builder
with the one defect removed is accepted. A case that finds what looks like a bug
records it and the others still run. All recorded failures are raised at the end.

Block validation replaces the specific claim reason with bad-mineable-coinbase,
so a refused claim is tied to its cause by changing only one thing from a block
that is accepted.
"""

import configparser
from decimal import Decimal
import hashlib
import os
import struct
import time
import traceback

from test_framework.address import byte_to_base58
from test_framework.authproxy import JSONRPCException
from test_framework.blocktools import add_witness_commitment, create_block, create_coinbase
from test_framework.mininode import CTransaction, CTxOut, from_hex
from test_framework.test_framework import RavenTestFramework
from test_framework.test_node import TestNode
from test_framework import util as test_util
from test_framework.util import assert_equal, assert_raises_rpc_error, connect_nodes_bi, disconnect_nodes, sync_blocks, wait_until

ARGS = ['-assetindex', '-fallbackfee=0.0001', '-vbparams=pq_assets:0:999999999999']
COIN = 100000000
MAX_MONEY = 21000000000 * COIN
INT_MAX = 2 ** 31 - 1
INT64_MAX = 2 ** 63 - 1
BURN = 'n1issueAssetXXXXXXXXXXXXXXXXWdnemQ'
CLAIM_REFUSED = 'bad-mineable-coinbase'
FORM_KEY, FORM_SCRIPT, FORM_P2AH = 0x51, 0x53, 0x54


def push(data):
    if len(data) < 0x4c:
        return bytes([len(data)]) + data
    if len(data) <= 0xff:
        return bytes([0x4c, len(data)]) + data
    return bytes([0x4d]) + struct.pack('<H', len(data)) + data


def ser_string(text):
    raw = text.encode()
    assert len(raw) < 0xfd
    return bytes([len(raw)]) + raw


def to_sat(value):
    return int(Decimal(value) * COIN)


def to_coin(sat):
    return Decimal(sat) / COIN


def rvnm_payload(root, total, per, nth, fund=0, units=0, allow_ext=False, max_total=0, ipfs=None,
                 has_ipfs=None, mineable=None):
    if has_ipfs is None:
        has_ipfs = 1 if ipfs else 0
    return (ser_string(root) + ser_string('&' + root if mineable is None else mineable) +
            struct.pack('<q', total) + struct.pack('<q', per) + struct.pack('<i', nth) +
            struct.pack('<q', fund) + struct.pack('<b', units) + struct.pack('<b', has_ipfs) +
            (ipfs or b'') + struct.pack('<?', allow_ext) + struct.pack('<q', max_total))


def rvne_payload(name, add):
    return ser_string(name) + struct.pack('<q', add)


def fund_program(root_name):
    """SHA256 of the canonical 1-of-1 preimage over the owner token, worked out without the node."""
    owner = (root_name + '!').encode()
    return hashlib.sha256(bytes([1, 1, len(owner)]) + owner).digest()


# ---------------- PQ pins (src/consensus/pqanchorbind.h) ----------------
# Once protected assets and P2AH are active, a transaction paying an asset to a
# PQ address (witness v2/v3) must also pay RVN to that address; the first such
# output is the pin, tied to the assets the transaction put there. The wallet
# adds pins itself; createrawtransaction does not, so this test adds a 1 sat pin
# to every transaction and coinbase claim it builds by hand, and never uses a pin as a signer.

PIN_SAT = 1
PIN_MAX = 1000  # an RVN output this small at a PQ address is treated as a pin, never as a signer


def _push_size(script, i):
    """(payload length, header length) of the push at script[i], or (None, 0)."""
    op = script[i]
    if op < 0x4c:
        return op, 1
    if op == 0x4c:
        return script[i + 1], 2
    if op == 0x4d:
        return int.from_bytes(script[i + 1:i + 3], 'little'), 3
    if op == 0x4e:
        return int.from_bytes(script[i + 1:i + 5], 'little'), 5
    return None, 0


def pq_pin_script(script):
    """The RVN script a pin for this output pays, if the output pays an asset to a PQ key or script."""
    s = bytes(script)
    # Bare witness v2/v3 program followed by an asset payload
    if len(s) > 34 and s[0] in (0x52, 0x53) and s[1] == 0x20 and s[34] == 0xc0:
        return s[:34]
    # Protected holder form: OP_1 <form> <holder id> DROP DROP OP_RVN_ASSET <payload> <program>
    # (form 0x51 is a PQ key, 0x53 a PQ script; 0x54, a P2AH, needs no pin)
    if len(s) > 26 and s[0] == 0x51 and s[1] in (0x51, 0x53) and s[2] == 20 \
            and s[23:25] == b'\x75\x75' and s[25] == 0xc0:
        size, header = _push_size(s, 26)
        if size is not None and len(s) == 26 + header + size + 32:
            return bytes([0x52 if s[1] == 0x51 else 0x53, 0x20]) + s[-32:]
    return None


def add_pq_pins(tx, fund_out=None):
    """Give every PQ address tx pays an asset to a 1 sat pin, unless it has one already.

    The pin goes just before an RVN output already paying that address, so that
    output stays ordinary RVN, else just before the first asset output paying it
    (an issue's asset outputs have to stay last). With fund_out (an output of tx)
    the pins are paid out of it, otherwise out of the fee. Returns the count added."""
    needed = []
    for out in tx.vout:
        pin = pq_pin_script(out.scriptPubKey)
        if pin is not None and pin not in needed:
            needed.append(pin)
    added = 0
    for pin in needed:
        at = next((i for i, out in enumerate(tx.vout) if bytes(out.scriptPubKey) == pin), None)
        if at is not None and tx.vout[at].nValue <= PIN_MAX:
            continue
        if at is None:
            at = next(i for i, out in enumerate(tx.vout) if pq_pin_script(out.scriptPubKey) == pin)
        tx.vout.insert(at, CTxOut(PIN_SAT, pin))
        added += 1
    if fund_out is not None:
        fund_out.nValue -= added * PIN_SAT
    return added


def pin_hand_built_transactions(node):
    """Make node.signrawtransaction add pins to an unsigned transaction before signing it."""
    def signrawtransaction(hexstring, *args, **kwargs):
        try:
            tx = from_hex(CTransaction(), hexstring)
            unsigned = tx.vin and all(len(txin.scriptSig) == 0 for txin in tx.vin) and tx.wit.is_null()
        except Exception:
            unsigned = False
        if unsigned and add_pq_pins(tx):
            hexstring = tx.serialize_without_witness().hex()
        return TestNode.__getattr__(node, 'signrawtransaction')(hexstring, *args, **kwargs)
    node.signrawtransaction = signrawtransaction


def ordinary_coins(node, address, minconf=1):
    """RVN coins at a PQ address that are not pins, so a hand-built spend can sign with them."""
    return [c for c in node.listunspent(minconf, 9999999, [address])
            if c['amount'] * 100000000 > PIN_MAX and 'asset' not in c]


class Holder:
    """A place an asset can sit: a PQ key, a PQ script or a P2AH."""

    def __init__(self, kind, dest, anchor, preimage=None, script_bytes=None):
        self.kind = kind
        self.dest = dest
        self.anchor = anchor
        self.preimage = preimage
        self.form = script_bytes[1]
        self.id = script_bytes[3:23]
        self.program = script_bytes[-32:]
        self.last_anchor = None

    def prefix(self, form=None):
        return bytes([0x51, self.form if form is None else form, 20]) + self.id + b'\x75\x75'

    def transfer(self, name, amount, form=None):
        """The script of this holder receiving an amount, any amount, of an asset."""
        payload = b'rvnt' + ser_string(name) + struct.pack('<q', amount)
        return self.prefix(form) + b'\xc0' + push(payload) + self.program


class Root:
    def __init__(self, name, holder, coin):
        self.name = name
        self.owner = name + '!'
        self.holder = holder
        self.coin = coin
        self.fund_holder = None


class ClassicalHolder:
    """An owner token from before the PQ asset rules, at an ordinary address."""

    kind = 'classical'
    anchor = None

    def __init__(self, dest):
        self.dest = dest


class Schedule:
    """The schedule rules from doc/rip-mineable-assets.md, kept independently of the node."""

    def __init__(self, root, total, per, nth, fund, units, start, fund_holder, allow_ext=False, max_total=0):
        self.root = root
        self.name = '&' + root.name
        self.total = total
        self.per = per
        self.nth = nth
        self.fund = fund
        self.units = units
        self.start = start
        self.fund_holder = fund_holder
        self.allow_ext = allow_ext
        self.max_total = max_total or total
        self.claimed = 0
        # Maturity counts from here: a resume height and the periods matured by it
        self.anchor = (start, 0)

    def periods(self):
        return self.total // self.per

    def matured(self, height):
        anchor_height, anchor_matured = self.anchor
        if height <= anchor_height:
            return min(self.periods(), anchor_matured)
        return min(self.periods(), anchor_matured + (height - anchor_height) // self.nth)

    def extend(self, add, height):
        """Funded periods grow in the block at this height. With none left, accrual resumes from it."""
        if self.matured(height) >= self.periods():
            self.anchor = (height, self.periods())
        self.total += add

    def on_hold(self, height):
        return self.matured(height) >= self.periods() and self.allow_ext and self.total + self.per <= self.max_total

    def delta(self, height):
        return max(0, self.matured(height) - self.claimed)

    def accrued(self, height):
        return self.delta(height) * self.per

    def fund_share(self, height):
        return self.delta(height) * self.fund

    def miner_share(self, height):
        return self.accrued(height) - self.fund_share(height)

    def minted(self):
        return self.claimed * self.per


class MineableRulesTest(RavenTestFramework):
    def set_test_params(self):
        self.setup_clean_chain = True
        self.num_nodes = 2
        self.extra_args = [ARGS, ARGS]

    # ---------------- bookkeeping ----------------

    def bug(self, severity, message):
        self.failures.append('[%s] %s' % (severity, message))
        self.log.error('BUG [%s] %s', severity, message)

    def check(self, condition, severity, message):
        if not condition:
            self.bug(severity, message)
        return condition

    def run_case(self, case):
        self.log.info('=== %s', case.__name__)
        before = len(self.failures)
        try:
            case()
            self.ran.append(case.__name__)
        except (AssertionError, JSONRPCException, KeyError, IndexError, TypeError, ValueError) as e:
            self.bug('CASE ABORTED', '%s: %r\n%s' % (case.__name__, e, traceback.format_exc()))
        if len(self.failures) > before:
            self.log.error('%s recorded %d failure(s)', case.__name__, len(self.failures) - before)
        self.resync()
        self.reserved = set()

    def sync_blocks(self, timeout=60):
        sync_blocks(self.nodes, timeout=timeout)

    def resync(self):
        """Put both nodes back on one chain after a case, whatever it left behind."""
        node, peer = self.nodes
        for _ in range(3):
            node.generate(1)
            try:
                self.sync_blocks(timeout=20)
                return
            except AssertionError:
                node.generate(2)

    # ---------------- chain helpers ----------------

    def mine(self, count=1):
        hashes = self.nodes[0].generate(count)
        self.sync_blocks()
        return hashes

    def height(self):
        return self.nodes[0].getblockcount()

    def mine_to(self, height):
        missing = height - self.height()
        assert missing >= 0, 'already past height %d' % height
        if missing:
            self.mine(missing)

    def block_with(self, outs=(), txs=(), node=None):
        """A block on the tip with extra coinbase outputs and transactions."""
        node = node or self.nodes[0]
        parent = node.getbestblockhash()
        header = node.getblockheader(parent)
        coinbase = create_coinbase(header['height'] + 1)
        self.block_nonce += 1
        coinbase.vin[0].scriptSig += push(struct.pack('<I', self.block_nonce))
        for out in outs:
            coinbase.vout.append(CTxOut(0, out) if isinstance(out, bytes) else CTxOut(out[1], out[0]))
        # A claim paying a PQ holder pins it too, out of the block reward
        add_pq_pins(coinbase, coinbase.vout[0])
        coinbase.rehash()
        block = create_block(int(parent, 16), coinbase, header['time'] + 1)
        block.nVersion = header['version']
        block.vtx.extend(txs)
        add_witness_commitment(block)
        block.solve()
        return block

    def submit(self, outs=(), txs=(), node=None):
        """Submit a block. None if it became the tip, else the reject reason."""
        node = node or self.nodes[0]
        parent = node.getbestblockhash()
        block = self.block_with(outs, txs, node)
        result = node.submitblock(block.serialize(with_witness=True).hex())
        if result is None:
            assert_equal(node.getbestblockhash(), block.hash)
            self.last_block = block.hash
        else:
            assert_equal(node.getbestblockhash(), parent)
        return result

    def accept(self, outs=(), txs=()):
        result = self.submit(outs, txs)
        assert result is None, 'a valid block was refused: %s' % result
        self.sync_blocks()

    def undo_block(self, block_hash):
        for node in self.nodes:
            node.invalidateblock(block_hash)
        self.sync_blocks()

    def undo_block_if_possible(self, block_hash):
        for node in self.nodes:
            node.invalidateblock(block_hash)

    def refuse(self, label, reason, outs=(), txs=(), severity='HIGH'):
        """The block must be refused for this reason. An accepted block is reported and rolled back."""
        result = self.submit(outs, txs)
        if result is None:
            tip = self.last_block
            self.bug(severity, '%s: the block was ACCEPTED' % label)
            self.sync_blocks()
            self.undo_block(tip)
            return False
        return self.check(reason in result, 'LOW', '%s: refused as %s, expected %s' % (label, result, reason))

    def refuse_tx(self, label, reason, tx_hex, block_reason=None, severity='HIGH'):
        """Refused by the mempool and, with the same transaction mined directly, by block validation."""
        try:
            txid = self.nodes[0].sendrawtransaction(tx_hex)
            self.bug(severity, '%s: the mempool ACCEPTED %s' % (label, txid))
            self.mine()
            return
        except JSONRPCException as e:
            self.check(reason in e.error['message'], 'LOW',
                       '%s: mempool said %s, expected %s' % (label, e.error['message'], reason))
        self.refuse(label + ' (block)', block_reason or reason, txs=[from_hex(CTransaction(), tx_hex)], severity=severity)

    # ---------------- holders and coins ----------------

    def holder_from(self, kind, dest, anchor, preimage=None):
        funding = self.nodes[0].listunspent()[0]
        raw = self.nodes[0].createrawtransaction([{'txid': funding['txid'], 'vout': funding['vout']}],
                                                 {dest: {'transfer': {self.template_name: 1}}})
        holder = Holder(kind, dest, anchor, preimage, from_hex(CTransaction(), raw).vout[0].scriptPubKey)
        if anchor:
            self.anchors.add(anchor)
        return holder

    def key_holder(self, node=None):
        dest = (node or self.nodes[0]).getnewpqassetaddress()
        return self.holder_from('key', dest, dest.split('|')[1])

    def script_holder(self):
        node = self.nodes[0]
        info = node.addpqmultisigaddress(1, [node.getnewpqaddress()])
        return self.holder_from('script', info['asset_destination'], info['address'])

    def p2ah_holder(self, auth_root):
        """A P2AH authorized by the owner token of auth_root.

        Once P2AH and PQ assets are active the wallet builds a P2AH only over an
        owner that traces back to a PQ-held owner placed with its pin. The
        wallet's issue pins the token, and so does every hand-built move here.
        """
        node = self.nodes[0]
        info = node.addassetauthaddress(1, [auth_root.owner])
        return self.holder_from('p2ah', info['address'], None, info['preimage'])

    @staticmethod
    def with_carrier(raw_hex, vault):
        """Append OP_RETURN OP_4 <preimage>: a hand-built transaction placing an owner
        token in a P2AH whose preimage isn't on chain yet must reveal it, so the
        auth chain can be walked (the wallet appends this carrier itself)."""
        tx = from_hex(CTransaction(), raw_hex)
        tx.vout.append(CTxOut(0, bytes([0x6a, 0x54]) + push(bytes.fromhex(vault.preimage))))
        return tx.serialize().hex()

    def coins_of(self, txid, name):
        tx = self.nodes[0].getrawtransaction(txid, True)
        return [(txid, out['n']) for out in tx['vout']
                if out['scriptPubKey'].get('asset', {}).get('name') == name]

    def new_root(self, name, holder=None):
        holder = holder or self.key_holder()
        txid = self.nodes[0].issue(name, 1000, holder.dest)[0]
        self.mine()
        return Root(name, holder, self.coins_of(txid, name + '!')[0])

    def anchor_coin(self, holder):
        node = self.nodes[0]
        coins = ordinary_coins(node, holder.anchor, 0)
        if coins:
            return coins[0]
        node.sendtoaddress(holder.anchor, 2)
        self.mine()
        return ordinary_coins(node, holder.anchor)[0]

    def fund_anchors(self, holder, count=3):
        """Several anchor coins, so a transaction and its unconfirmed child can each have one."""
        for _ in range(count):
            self.nodes[0].sendtoaddress(holder.anchor, 2)
        self.mine()

    def other_anchor(self, holder):
        for coin in ordinary_coins(self.nodes[0], holder.anchor):
            if (coin['txid'], coin['vout']) != holder.last_anchor:
                return coin
        raise AssertionError('no second anchor coin')

    def fee_coin(self, need):
        node = self.nodes[0]
        for coin in sorted(node.listunspent(1), key=lambda c: c['amount']):
            outpoint = (coin['txid'], coin['vout'])
            # Never a coin at a PQ program: the wallet's issue and transfer pay a pin to each
            # PQ holder, and a pin can't be spent without its batch
            if coin['spendable'] and coin['amount'] >= need and coin['address'] not in self.anchors \
                    and not coin['scriptPubKey'].startswith(('5220', '5320')) \
                    and outpoint not in self.reserved:
                self.reserved.add(outpoint)
                return coin
        raise AssertionError('no coin of %s RVN' % need)

    def owner_tx(self, root, marker, payload, burn, prefix=None, burn_to=BURN, keep_owner=True, new_owner=None,
                 extra_outputs=(), schedule_value=0, other_owner=None, signer_inputs=None, no_data=False,
                 extra_data=None, auth=None):
        """A signed transaction moving root's owner token with one schedule data output.

        Returns the signed hex. Every optional argument puts in one defect, or one variation.
        """
        node = self.nodes[0]
        holder = root.holder
        inputs, outputs, prevtxs = [], {}, []
        if keep_owner:
            inputs.append({'txid': root.coin[0], 'vout': root.coin[1]})
            outputs[(new_owner or holder).dest] = {'transfer': {root.owner: 1}}
        if other_owner is not None:
            # The owner token of a different root moves instead
            inputs.append({'txid': other_owner.coin[0], 'vout': other_owner.coin[1]})
            outputs[other_owner.holder.dest] = {'transfer': {other_owner.owner: 1}}
            anchor = self.anchor_coin(other_owner.holder)
            inputs.append({'txid': anchor['txid'], 'vout': anchor['vout']})
            outputs[anchor['address']] = anchor['amount']
        if holder.anchor and keep_owner:
            anchor = self.anchor_coin(holder)
            holder.last_anchor = (anchor['txid'], anchor['vout'])
            inputs.append({'txid': anchor['txid'], 'vout': anchor['vout']})
            outputs[anchor['address']] = anchor['amount']
        if holder.kind == 'p2ah' and keep_owner:
            prev = node.getrawtransaction(root.coin[0], True)['vout'][root.coin[1]]
            prevtxs.append({'txid': root.coin[0], 'vout': root.coin[1], 'scriptPubKey': prev['scriptPubKey']['hex'],
                            'amount': prev['value'], 'assetAuthPreimage': holder.preimage})
            # A P2AH moves only with the owner token it commits to
            auth_coin = auth.coin
            inputs.append({'txid': auth_coin[0], 'vout': auth_coin[1]})
            outputs[auth.holder.dest] = {'transfer': {auth.owner: 1}}
            anchor = self.anchor_coin(auth.holder)
            inputs.append({'txid': anchor['txid'], 'vout': anchor['vout']})
            outputs[anchor['address']] = anchor['amount']
        fee = self.fee_coin(Decimal(burn) / COIN + 1)
        inputs.append({'txid': fee['txid'], 'vout': fee['vout']})
        burn_coin = to_coin(burn)
        if burn:
            outputs[burn_to] = burn_coin
        outputs[node.getnewaddress()] = fee['amount'] - burn_coin - Decimal('0.1')
        tx = from_hex(CTransaction(), node.createrawtransaction(inputs, outputs))
        for out in extra_outputs:
            tx.vout.append(CTxOut(out[1], out[0]))
        if not no_data:
            default = root.fund_holder or new_owner or holder
            tx.vout.append(CTxOut(schedule_value, self.schedule_script(prefix or default.prefix(), marker, payload)))
        if extra_data:
            tx.vout.append(CTxOut(0, extra_data))
        signed = node.signrawtransaction(tx.serialize_without_witness().hex(), prevtxs or None)
        assert signed['complete'], signed
        return signed['hex']

    @staticmethod
    def schedule_script(prefix, marker, payload):
        return prefix + b'\xc0' + push(b'rvn' + marker + payload) + b'\x75'

    @staticmethod
    def issue_cost(total, per):
        return max(500 * COIN, total // per * COIN)

    def commit(self, root, tx_hex, mine=True):
        """Send a transaction moving the root's owner token and follow the token."""
        txid = self.nodes[0].sendrawtransaction(tx_hex)
        root.coin = self.coins_of(txid, root.owner)[0]
        if mine:
            self.mine()
        return txid

    def follow(self, root, tx_hex):
        """Follow the owner token through a transaction mined directly in a block."""
        tx = self.nodes[0].decoderawtransaction(tx_hex)
        for out in tx['vout']:
            if out['scriptPubKey'].get('asset', {}).get('name') == root.owner:
                root.coin = (tx['txid'], out['n'])

    def fund_holder_of(self, root):
        """The P2AH receiving a root's fund share, as the wallet makes it. It has to be what consensus derives."""
        holder = self.p2ah_holder(root)
        assert_equal(holder.program, fund_program(root.name))
        return holder

    def issue_schedule(self, name, total, per, nth, fund=0, units=0, allow_ext=False, max_total=0, root=None):
        root = root or self.new_root(name)
        payload = rvnm_payload(root.name, total, per, nth, fund, units, allow_ext, max_total)
        fund_holder = None
        if fund > 0:
            fund_holder = root.fund_holder = self.fund_holder_of(root)
        self.commit(root, self.owner_tx(root, b'M', payload, self.issue_cost(total, per)))
        return Schedule(root, total, per, nth, fund, units, self.height(), fund_holder, allow_ext, max_total)

    # ---------------- claims ----------------

    def claim_outs(self, schedule, height=None, miner=None, fund_to=None):
        height = height or self.height() + 1
        miner = miner or self.miner
        outs = []
        if schedule.miner_share(height):
            outs.append(miner.transfer(schedule.name, schedule.miner_share(height)))
        if schedule.fund_share(height):
            outs.append((fund_to or schedule.fund_holder).transfer(schedule.name, schedule.fund_share(height)))
        return outs

    def claim(self, schedule, miner=None, extra=()):
        """Claim everything accrued at the next height, which must be accepted."""
        height = self.height() + 1
        self.accept(self.claim_outs(schedule, height, miner) + list(extra))
        schedule.claimed = schedule.matured(height)

    def check_accrual(self, schedule, label, node=None):
        """getmineableaccrual reports the tip height and must match the model exactly."""
        node = node or self.nodes[0]
        height = node.getblockcount()
        accrual = node.getmineableaccrual(schedule.name)
        expected = (schedule.periods(), schedule.max_total // schedule.per, schedule.on_hold(height),
                    schedule.matured(height), schedule.claimed, to_coin(schedule.accrued(height)),
                    to_coin(schedule.miner_share(height)), to_coin(schedule.fund_share(height)),
                    schedule.fund_holder.dest if schedule.fund else None)
        got = (accrual['funded_periods'], accrual['max_periods'], accrual['on_hold'],
               accrual['matured_periods'], accrual['claimed_periods'], accrual['accrued_amount'],
               accrual['accrued_miner'], accrual['accrued_fund'], accrual.get('fund_address'))
        self.check(got == expected, 'HIGH', '%s %s: accrual %s, expected %s' % (label, schedule.name, got, expected))

    def supply(self, name, node=None):
        """Total held according to the address index."""
        holders = (node or self.nodes[0]).listaddressesbyasset(name)
        return sum(to_sat(amount) for amount in holders.values())

    def check_supply(self, schedule, label):
        self.check(self.supply(schedule.name) == schedule.minted(), 'CRITICAL',
                   '%s %s: index shows supply %d, %d were minted' %
                   (label, schedule.name, self.supply(schedule.name), schedule.minted()))

    def move_coin(self, coin, holder, name, amount, recipient, auth=None):
        """Spend exactly one asset coin of a holder. Returns the txid. Raises if refused."""
        node = self.nodes[0]
        inputs, outputs, prevtxs = [{'txid': coin[0], 'vout': coin[1]}], {}, []
        outputs[recipient.dest] = {'transfer': {name: float(to_coin(amount))}}
        if holder.anchor:
            anchor = self.anchor_coin(holder)
            inputs.append({'txid': anchor['txid'], 'vout': anchor['vout']})
            outputs[anchor['address']] = anchor['amount']
        if holder.kind == 'p2ah':
            prev = node.getrawtransaction(coin[0], True)['vout'][coin[1]]
            prevtxs.append({'txid': coin[0], 'vout': coin[1], 'scriptPubKey': prev['scriptPubKey']['hex'],
                            'amount': prev['value'], 'assetAuthPreimage': holder.preimage})
            inputs.append({'txid': auth.coin[0], 'vout': auth.coin[1]})
            outputs[auth.holder.dest] = {'transfer': {auth.owner: 1}}
            anchor = self.anchor_coin(auth.holder)
            inputs.append({'txid': anchor['txid'], 'vout': anchor['vout']})
            outputs[anchor['address']] = anchor['amount']
        fee = self.fee_coin(Decimal(1))
        inputs.append({'txid': fee['txid'], 'vout': fee['vout']})
        outputs[node.getnewaddress()] = fee['amount'] - Decimal('0.1')
        raw = node.createrawtransaction(inputs, outputs)
        signed = node.signrawtransaction(raw, prevtxs or None)
        assert signed['complete'], signed
        txid = node.sendrawtransaction(signed['hex'])
        if holder.kind == 'p2ah':
            auth.coin = self.coins_of(txid, auth.owner)[0]
        return txid

    def move_exact(self, coin, holder, name, amount, recipient):
        """As move_coin, with the output script built by hand: the RPC would round the amount to the units."""
        node = self.nodes[0]
        anchor = self.anchor_coin(holder)
        fee = self.fee_coin(Decimal(1))
        tx = from_hex(CTransaction(), node.createrawtransaction(
            [{'txid': coin[0], 'vout': coin[1]}, {'txid': anchor['txid'], 'vout': anchor['vout']},
             {'txid': fee['txid'], 'vout': fee['vout']}],
            {anchor['address']: anchor['amount'], node.getnewaddress(): fee['amount'] - Decimal('0.1')}))
        tx.vout.append(CTxOut(0, recipient.transfer(name, amount)))
        signed = node.signrawtransaction(tx.serialize_without_witness().hex())
        assert signed['complete'], signed
        return node.sendrawtransaction(signed['hex'])

    def coinbase_coin(self, block_hash, script):
        """The outpoint of an output with this exact script in a block's coinbase."""
        block = self.nodes[0].getblock(block_hash, 2)
        for out in block['tx'][0]['vout']:
            if out['scriptPubKey']['hex'] == script.hex():
                return (block['tx'][0]['txid'], out['n'])
        raise AssertionError('output not in coinbase of ' + block_hash)

    # ---------------- run ----------------

    def run_test(self):
        config = configparser.ConfigParser()
        config.read_file(open(os.path.join(os.path.dirname(os.path.realpath(__file__)), '..', 'config.ini')))
        test_util.x16r_hash_cmd = os.path.normpath(os.path.join(
            config['environment']['BUILDDIR'], 'src', 'test', 'test_raven_hash' + config['environment']['EXEEXT']))
        self.failures, self.ran, self.anchors, self.after_maturity, self.reserved = [], [], set(), [], set()
        self.block_nonce = 0
        self.last_block = None
        for peer in self.nodes:
            pin_hand_built_transactions(peer)

        node = self.nodes[0]
        node.generate(1)
        self.mine(600)
        # The asset rules are on, the PQ asset rules not yet: only now can a token be classical
        self.classical_dest = node.getnewaddress()
        classical_txid = node.issue('CLASSICROOT', 1000, self.classical_dest)[0]
        self.mine()
        self.classical_root = Root('CLASSICROOT', ClassicalHolder(self.classical_dest),
                                   self.coins_of(classical_txid, 'CLASSICROOT!')[0])
        # A classical owner token can't sign for a P2AH once P2AH and PQ assets are
        # active, so the wallet builds the classical root's fund address while it still may
        classical_fund = node.addassetauthaddress(1, ['CLASSICROOT!'])
        self.mine(299)
        # A real asset, only so that createrawtransaction will show each holder's script form
        self.template_name = 'TEMPLATE'
        holder = node.getnewpqassetaddress()
        node.issue(self.template_name, 1000, holder)
        self.mine()
        self.miner = self.key_holder()
        self.classical_fund_holder = self.holder_from('p2ah', classical_fund['address'], None, classical_fund['preimage'])
        assert_equal(self.classical_fund_holder.program, fund_program('CLASSICROOT'))
        self.test_before_activation()

        for _ in range(12):
            self.mine(100)
            forks = node.getblockchaininfo()['bip9_softforks']
            if all(forks[fork]['status'] == 'active' for fork in
                   ('mineable_assets', 'pq_assets', 'assetauth', 'coinbase', 'transfer_overflow')):
                break
        for fork in ('mineable_assets', 'pq_assets', 'assetauth', 'coinbase', 'transfer_overflow'):
            assert_equal(forks[fork]['status'], 'active')
        self.log.info('All deployments active at height %d', self.height())

        for case in (self.test_rpc_estimate_boundaries,
                     self.test_issue_refusals,
                     self.test_issue_at_each_boundary,
                     self.test_issue_near_int64_limits,
                     self.test_cap_exact_at_max_money,
                     self.test_maturity_off_by_one,
                     self.test_claim_refusals,
                     self.test_non_coinbase_claim,
                     self.test_several_schedules_in_one_coinbase,
                     self.test_claim_holder_forms,
                     self.test_fund_rules,
                     self.test_fund_negative_output_inflation,
                     self.test_negative_block_rollback,
                     self.test_fund_wraparound_inflation,
                     self.test_fund_wrong_form,
                     self.test_fund_only_schedule,
                     self.test_fund_holder_forms,
                     self.test_units,
                     self.test_new_asset_named_like_mineable,
                     self.test_reorg_rewinds_claim,
                     self.test_reorg_across_issue_and_extension,
                     self.test_reorg_of_completed_schedule,
                     self.test_extension_refusals,
                     self.test_extension_during_accrual,
                     self.test_schedule_is_fixed,
                     self.test_extension_fund_destination_fixed,
                     self.test_claims_during_gap,
                     self.test_extension_before_run_out,
                     self.test_reorg_across_gap_and_resume,
                     self.test_classical_owner_refused,
                     self.test_owner_forms,
                     self.test_fund_spent_with_owner_token,
                     self.test_extension_owner_at_script,
                     self.test_extension_owner_at_p2ah,
                     self.test_extension_of_completed_schedule,
                     self.test_mempool_pending_issue,
                     self.test_mempool_pending_extension,
                     self.test_mempool_conflict_clears_pending,
                     self.test_mempool_pending_with_root_reissue,
                     self.test_mempool_pending_across_reorg,
                     self.test_mempool_pending_across_restart,
                     self.test_block_only_paths,
                     self.test_claimed_coins_mature,
                     self.test_restart_and_reindex):
            self.run_case(case)

        self.test_wrapped_block_stops_reorg()
        self.log.info('Ran %d cases: %s', len(self.ran), ', '.join(self.ran))
        if self.failures:
            raise AssertionError('%d failure(s):\n%s' % (len(self.failures), '\n'.join(self.failures)))

    def test_before_activation(self):
        self.log.info('Before activation the mempool refuses schedules and the accrual RPC says why')
        node = self.nodes[0]
        forks = node.getblockchaininfo()['bip9_softforks']
        assert forks['mineable_assets']['status'] != 'active', 'activated too early for this check'
        assert_equal(forks['pq_assets']['status'], 'active')
        root = self.new_root('EARLYROOT')
        try:
            node.getmineableaccrual('&EARLYROOT')
            self.bug('LOW', 'getmineableaccrual answered before activation')
        except JSONRPCException as e:
            assert 'soft fork is not active' in e.error['message'], e.error['message']
        payload = rvnm_payload(root.name, 10 * COIN, COIN, 1)
        tx_hex = self.owner_tx(root, b'M', payload, 500 * COIN)
        try:
            txid = node.sendrawtransaction(tx_hex)
            self.bug('HIGH', 'the mempool took a schedule before activation: %s' % txid)
        except JSONRPCException as e:
            self.check('mineable-not-active' in e.error['message'], 'LOW', 'said %s' % e.error['message'])
        self.reserved = set()

    # ---------------- parameters ----------------

    def test_rpc_estimate_boundaries(self):
        node = self.nodes[0]
        good = [
            ('ABC', 1, 1, 1),                       # shortest root, one period, fastest
            ('A' * 30, 1, 1, 10080),                # longest root, slowest
            ('BND', 100, 10, 10, 10, 0),            # fund equals per-block
            ('BND', 100, 10, 10, 0, 8),             # highest units
            ('BND', 21000000000, 21000000000, 1),   # MAX_MONEY in one period
            ('BND', Decimal('21.47483647'), Decimal('0.00000001'), 1, 0, 8),   # exactly INT_MAX periods
        ]
        for params in good:
            result = node.issuemineabletestrun(*params)
            assert_equal(result['mineable_asset'], '&' + params[0])
        # The floor, a period under it, a period over it
        assert_equal(node.issuemineabletestrun('BND', 500, 1)['cost'], Decimal(500))
        assert 'fund_address' not in node.issuemineabletestrun('BND', 500, 1)
        # Nobody holds BND!, so the wallet won't build a P2AH over it after activation;
        # the fund address must still be the one consensus derives.
        fund_address = node.issuemineabletestrun('BND', 500, 10, 10, 1)['fund_address']
        assert_equal(node.validateaddress(fund_address)['scriptPubKey'], '5420' + fund_program('BND').hex())
        assert_raises_rpc_error(-8, 'does not trace back to a PQ-anchored owner', node.createassetauthaddress, 1, ['BND!'])
        assert_equal(node.issuemineabletestrun('BND', 499, 1)['cost'], Decimal(500))
        assert_equal(node.issuemineabletestrun('BND', 501, 1)['cost'], Decimal(501))
        assert_equal(node.issuemineabletestrun('BND', Decimal('21.47483647'), Decimal('0.00000001'), 1, 0, 8)['cost'],
                     Decimal(INT_MAX))
        bad = [
            (('BND', 0, 1, 1), 'mineable-qty'),
            (('BND', 100, 0, 1), 'per-block'),
            (('BND', 100, 3, 1), 'per-block'),
            (('BND', 100, 200, 1), 'per-block'),
            (('BND', 100, 10, 0), 'nth-block'),
            (('BND', 100, 10, -1), 'nth-block'),
            (('BND', 100, 10, 10081), 'nth-block'),
            (('BND', 100, 10, 10, Decimal('10.00000001')), 'fund-amt'),
            (('BND', 100, 10, 10, 0, -1), 'units'),
            (('BND', 100, 10, 10, 0, 9), 'units'),
            (('BND', Decimal('21.47483648'), Decimal('0.00000001'), 1), 'periods'),   # INT_MAX + 1
            (('AB', 100, 10, 1), 'root-invalid'),
            (('A' * 31, 100, 10, 1), 'root-invalid'),
            (('ABC/SUB', 100, 10, 1), 'root-invalid'),
            (('ABC!', 100, 10, 1), 'root-invalid'),
            (('$ABC', 100, 10, 1), 'root-invalid'),
            (('&ABC', 100, 10, 1), 'root-invalid'),
        ]
        for params, reason in bad:
            try:
                node.issuemineabletestrun(*params)
                self.bug('MEDIUM', 'issuemineabletestrun accepted %s' % (params,))
            except JSONRPCException as e:
                self.check(reason in e.error['message'], 'LOW', '%s said %s' % (params, e.error['message']))

    def test_issue_refusals(self):
        self.log.info('Every field past its limit, against the mempool and in a block')
        root = self.new_root('REFUSE')
        name = root.name
        other = self.new_root('REFUSEOTHER')
        total, per = 1000 * COIN, 100 * COIN
        cost = 500 * COIN
        ipfs = bytes.fromhex('1220') + bytes(32)
        bad_payloads = [
            ('total zero', rvnm_payload(name, 0, per, 10), 'mineable-qty', cost),
            ('total negative', rvnm_payload(name, -COIN, per, 10), 'mineable-qty', cost),
            ('total past MAX_MONEY', rvnm_payload(name, MAX_MONEY + per, per, 10), 'mineable-qty', cost),
            ('per-block zero', rvnm_payload(name, total, 0, 10), 'mineable-per-block', cost),
            ('per-block negative', rvnm_payload(name, total, -per, 10), 'mineable-per-block', cost),
            ('per-block not dividing total', rvnm_payload(name, total, per + 1, 10), 'mineable-per-block', cost),
            ('per-block above total', rvnm_payload(name, total, total * 2, 10), 'mineable-per-block', cost),
            ('periods INT_MAX + 1', rvnm_payload(name, INT_MAX + 1, 1, 10), 'mineable-periods', (INT_MAX + 1) * COIN),
            ('nth zero', rvnm_payload(name, total, per, 0), 'nth-block', cost),
            ('nth negative', rvnm_payload(name, total, per, -1), 'nth-block', cost),
            ('nth 10081', rvnm_payload(name, total, per, 10081), 'nth-block', cost),
            ('fund negative', rvnm_payload(name, total, per, 10, fund=-1), 'fund-amt', cost),
            ('fund above per-block', rvnm_payload(name, total, per, 10, fund=per + 1), 'fund-amt', cost),
            ('units -1', rvnm_payload(name, total, per, 10, units=-1), 'mineable-units', cost),
            ('units 9', rvnm_payload(name, total, per, 10, units=9), 'mineable-units', cost),
            ('max negative', rvnm_payload(name, total, per, 10, max_total=-1), 'max-qty', cost),
            ('max past MAX_MONEY', rvnm_payload(name, total, per, 10, allow_ext=True, max_total=MAX_MONEY + 1), 'max-qty', cost),
            ('max below total', rvnm_payload(name, total, per, 10, allow_ext=True, max_total=total - per), 'max-below-total', cost),
            ('max without extension', rvnm_payload(name, total, per, 10, max_total=total + per), 'max-without-extension', cost),
            ('extension without a max', rvnm_payload(name, total, per, 10, allow_ext=True), 'max-required', cost),
            ('extension cap periods INT_MAX + 1',
             rvnm_payload(name, 1000, 1, 10, allow_ext=True, max_total=INT_MAX + 1), 'mineable-periods', cost),
            ('name not &root', rvnm_payload(name, total, per, 10, mineable='&OTHERX'), 'name-mismatch', cost),
            ('root is a sub asset', rvnm_payload(name + '/SUB', total, per, 10), 'root-invalid', cost),
            ('root is too short', rvnm_payload('AB', total, per, 10), 'root-invalid', cost),
            ('root is an owner token', rvnm_payload(name + '!', total, per, 10), 'root-invalid', cost),
        ]
        for label, payload, reason, burn in bad_payloads:
            self.refuse_tx(label, reason, self.owner_tx(root, b'M', payload, min(burn, 500 * COIN)))

        good = rvnm_payload(name, total, per, 10)
        self.refuse_tx('burn a satoshi short', 'mineable-burn', self.owner_tx(root, b'M', good, cost - 1))
        self.refuse_tx('burn a satoshi over', 'mineable-burn', self.owner_tx(root, b'M', good, cost + 1))
        self.refuse_tx('no burn', 'mineable-burn', self.owner_tx(root, b'M', good, 0))
        self.refuse_tx('burn to another address', 'mineable-burn',
                       self.owner_tx(root, b'M', good, cost, burn_to=self.nodes[0].getnewaddress()))
        big = rvnm_payload(name, 1000 * COIN, COIN, 10)
        self.refuse_tx('burn at the floor when periods cost more', 'mineable-burn', self.owner_tx(root, b'M', big, cost))
        self.refuse_tx('no owner token moved', 'owner-outpoint-not-found',
                       self.owner_tx(root, b'M', good, cost, keep_owner=False))
        self.refuse_tx('another root\'s owner token moved', 'owner-outpoint-not-found',
                       self.owner_tx(root, b'M', good, cost, keep_owner=False, other_owner=other))
        self.refuse_tx('value on the data output', 'mineable-amount-isn',
                       self.owner_tx(root, b'M', good, cost, schedule_value=1))
        self.refuse_tx('a second schedule output', 'multiple-data-outputs',
                       self.owner_tx(root, b'M', good, cost,
                                     extra_data=self.schedule_script(root.holder.prefix(), b'M', good)))
        classical = bytes([0x76, 0xa9, 20]) + root.holder.id + bytes([0x88, 0xac])
        self.refuse_tx('classical fund destination', 'bad-pq-mineable-fund-destination',
                       self.owner_tx(root, b'M', good, cost, prefix=classical))
        unknown = bytes([0x51, 0x52, 20]) + root.holder.id + b'\x75\x75'
        self.refuse_tx('unknown fund form', 'bad-pq-mineable-fund-destination',
                       self.owner_tx(root, b'M', good, cost, prefix=unknown))
        self.log.info('A fund share goes only to the P2AH of the owner token')
        funded = rvnm_payload(name, total, per, 10, fund=COIN)
        right = self.fund_holder_of(root)
        for label, wrong in (('the owner key', root.holder.prefix()),
                             ('a script', self.script_holder().prefix()),
                             ('another root\'s P2AH', self.fund_holder_of(other).prefix()),
                             ('its ID in key form', right.prefix(FORM_KEY)),
                             ('its ID in script form', right.prefix(FORM_SCRIPT))):
            self.refuse_tx('fund share at ' + label, 'mineable-fund-destination',
                           self.owner_tx(root, b'M', funded, cost, prefix=wrong), severity='CRITICAL')
        missing = rvnm_payload('NOSUCHROOT', total, per, 10)
        self.refuse_tx('root does not exist', 'owner-outpoint-not-found', self.owner_tx(root, b'M', missing, cost))
        self.refuse_tx('another root named, this owner token moved', 'owner-outpoint-not-found',
                       self.owner_tx(root, b'M', rvnm_payload(other.name, total, per, 10), cost))
        ipfs_root = self.new_root('REFUSEIPFS')
        self.refuse_tx('has_ipfs 2', 'ipfs',
                       self.owner_tx(ipfs_root, b'M', rvnm_payload(ipfs_root.name, total, per, 10, has_ipfs=2), cost),
                       severity='LOW')
        # A second asset operation in the one transaction
        issued = self.reissue_script(root, 5)
        self.refuse_tx('mixed with a reissue', 'mixed-asset-operation',
                       self.owner_tx(root, b'M', good, cost, extra_data=issued))

        self.log.info('The same builder without a defect is accepted')
        self.commit(root, self.owner_tx(root, b'M', rvnm_payload(name, total, per, 10, ipfs=ipfs), cost))
        schedule = Schedule(root, total, per, 10, 0, 0, self.height(), root.holder)
        self.check_accrual(schedule, 'after refusals')
        self.check(self.nodes[0].getassetdata('&' + name)['has_ipfs'] == 1, 'LOW', 'ipfs flag not recorded')

        self.refuse_tx('a second schedule for one root', 'schedule-exists', self.owner_tx(root, b'M', good, cost),
                       block_reason='schedule-exists')

    def reissue_script(self, root, amount):
        """An ordinary reissue data output (rvnr) of the root."""
        payload = b'rvnr' + ser_string(root.name) + struct.pack('<q', amount * COIN) + b'\x00\x01'
        return root.holder.prefix() + b'\xc0' + push(payload) + root.holder.program

    def test_issue_at_each_boundary(self):
        self.log.info('Values exactly at a limit are accepted, and behave')
        node = self.nodes[0]
        cases = [
            ('BNDONE', dict(total=7 * COIN, per=7 * COIN, nth=1)),                 # one period
            ('BNDNTH', dict(total=100, per=1, nth=10080, units=8)),                # slowest
            ('BNDFUND', dict(total=20 * COIN, per=4 * COIN, nth=1, fund=4 * COIN)),  # all to the fund
            ('BNDUNIT', dict(total=1000, per=1, nth=1, units=8)),                   # one satoshi per period
            ('BNDMAX', dict(total=10 * COIN, per=COIN, nth=2, allow_ext=True, max_total=10 * COIN)),  # no room
            ('A' * 30, dict(total=10 * COIN, per=COIN, nth=1)),                    # longest root
            ('ABC', dict(total=10 * COIN, per=COIN, nth=1)),                       # shortest root
        ]
        scheduled = []
        for name, params in cases:
            scheduled.append(self.issue_schedule(name, **params))
        for schedule in scheduled:
            self.check_accrual(schedule, 'at issue')
            data = node.getassetdata(schedule.name)
            self.check(data is not None and data['units'] == schedule.units, 'MEDIUM',
                       '%s metadata %s' % (schedule.name, data))
        slow = scheduled[1]
        self.mine(2)
        self.check_accrual(slow, 'slowest accrual')
        self.check(node.getmineableaccrual(slow.name)['accrued_amount'] == 0, 'HIGH', 'slowest schedule accrued')
        # The longest and shortest names can actually be claimed
        for schedule in scheduled[5:]:
            self.claim(schedule)
            self.check_accrual(schedule, 'claimed')
            self.check_supply(schedule, 'name length')
        # One satoshi per period and units 8
        self.claim(scheduled[3])
        self.check_supply(scheduled[3], 'satoshi periods')
        self.check_accrual(scheduled[3], 'satoshi periods')

    def test_issue_near_int64_limits(self):
        self.log.info('Values near the int64 limits never wrap into something valid')
        root = self.new_root('INT64')
        name = root.name
        cost = 500 * COIN
        for label, payload, reason in (
                ('total int64 max', rvnm_payload(name, INT64_MAX, 1, 1), 'mineable-qty'),
                ('total int64 min', rvnm_payload(name, -2 ** 63, 1, 1), 'mineable-qty'),
                ('per-block int64 max', rvnm_payload(name, COIN, INT64_MAX, 1), 'mineable-per-block'),
                ('per-block int64 min', rvnm_payload(name, COIN, -2 ** 63, 1), 'mineable-per-block'),
                ('fund int64 max', rvnm_payload(name, COIN, COIN, 1, fund=INT64_MAX), 'fund-amt'),
                ('fund int64 min', rvnm_payload(name, COIN, COIN, 1, fund=-2 ** 63), 'fund-amt'),
                ('max int64 max', rvnm_payload(name, COIN, COIN, 1, allow_ext=True, max_total=INT64_MAX), 'max-qty'),
                ('nth int32 max', rvnm_payload(name, COIN, COIN, INT_MAX), 'nth-block'),
                ('nth int32 min', rvnm_payload(name, COIN, COIN, -2 ** 31), 'nth-block'),
                ('units int8 max', rvnm_payload(name, COIN, COIN, 1, units=127), 'mineable-units'),
                ('units int8 min', rvnm_payload(name, COIN, COIN, 1, units=-128), 'mineable-units')):
            self.refuse_tx(label, reason, self.owner_tx(root, b'M', payload, cost))
        self.commit(root, self.owner_tx(root, b'M', rvnm_payload(name, 5 * COIN, COIN, 1, allow_ext=True,
                                                                 max_total=10 * COIN), cost))
        record = '&' + name
        for label, payload, reason in (
                ('add int64 max', rvne_payload(record, INT64_MAX), 'reissue-qty'),
                ('add int64 min', rvne_payload(record, -2 ** 63), 'reissue-qty'),
                ('add past MAX_MONEY', rvne_payload(record, MAX_MONEY + COIN), 'reissue-qty')):
            self.refuse_tx(label, reason, self.owner_tx(root, b'E', payload, COIN))

    def test_cap_exact_at_max_money(self):
        self.log.info('A schedule of exactly MAX_MONEY mints exactly MAX_MONEY, then stops')
        schedule = self.issue_schedule('MAXSUPPLY', MAX_MONEY, MAX_MONEY // 4, 1, fund=MAX_MONEY // 8)
        # Nothing for a while, then all four periods at once
        self.mine(5)
        self.check_accrual(schedule, 'full')
        self.check(self.nodes[0].getmineableaccrual(schedule.name)['accrued_amount'] == to_coin(MAX_MONEY),
                   'CRITICAL', 'accrual at the cap is not MAX_MONEY')
        self.claim(schedule)
        self.check_supply(schedule, 'at MAX_MONEY')
        self.check(schedule.minted() == MAX_MONEY, 'HIGH', 'model minted %d' % schedule.minted())
        self.refuse('claim past the cap', CLAIM_REFUSED, outs=[self.miner.transfer(schedule.name, 1)], severity='CRITICAL')
        self.mine(3)
        self.refuse('claim a period past the cap', CLAIM_REFUSED, outs=[self.miner.transfer(schedule.name, MAX_MONEY // 4)],
                    severity='CRITICAL')

    # ---------------- maturity ----------------

    def test_maturity_off_by_one(self):
        self.log.info('Each period matures at exactly start + k * nth')
        nth, per = 3, 10 * COIN
        schedule = self.issue_schedule('MATURITY', 5 * per, per, nth)
        start = schedule.start
        self.check_accrual(schedule, 'issue height')

        # The block right before the first maturity: there is nothing to claim
        self.mine_to(start + nth - 2)
        self.check_accrual(schedule, 'before first')
        self.refuse('claim one block early', CLAIM_REFUSED, outs=[self.miner.transfer(schedule.name, per)], severity='CRITICAL')
        self.mine()   # tip is start + nth - 1, the next block is the first maturity
        self.check_accrual(schedule, 'tip before first')
        self.refuse('one satoshi short', CLAIM_REFUSED, outs=[self.miner.transfer(schedule.name, per - 1)])
        self.refuse('one satoshi more', CLAIM_REFUSED, outs=[self.miner.transfer(schedule.name, per + 1)], severity='CRITICAL')
        self.claim(schedule)
        self.assert_height(start + nth)
        self.check_accrual(schedule, 'after first claim')
        self.check_supply(schedule, 'first period')

        # Immediately after a claim nothing is left
        self.refuse('claim again in the next block', CLAIM_REFUSED, outs=[self.miner.transfer(schedule.name, per)], severity='CRITICAL')
        self.mine_to(start + 2 * nth - 2)
        self.refuse('second period one block early', CLAIM_REFUSED, outs=[self.miner.transfer(schedule.name, per)], severity='CRITICAL')
        self.mine()
        self.claim(schedule)
        self.assert_height(start + 2 * nth)

        # A delayed claim takes the accumulated balance, in full only
        self.mine_to(start + 4 * nth + 1)
        self.check_accrual(schedule, 'two periods waiting')
        self.refuse('one of the two waiting periods', CLAIM_REFUSED, outs=[self.miner.transfer(schedule.name, per)])
        self.refuse('both periods and a satoshi', CLAIM_REFUSED, outs=[self.miner.transfer(schedule.name, 2 * per + 1)],
                    severity='CRITICAL')
        self.claim(schedule)
        self.check_supply(schedule, 'delayed')

        # Long after the last period, only the last period exists
        self.mine_to(start + 40 * nth)
        self.check_accrual(schedule, 'long after')
        self.refuse('a claim beyond the schedule', CLAIM_REFUSED, outs=[self.miner.transfer(schedule.name, 2 * per)],
                    severity='CRITICAL')
        self.claim(schedule)
        self.check_supply(schedule, 'complete')
        self.check(schedule.minted() == schedule.total, 'HIGH', 'model did not complete')

        # Complete means inactive: no accrual, no more claims
        try:
            result = self.nodes[0].getmineableaccrual(schedule.name)
            self.bug('MEDIUM', 'accrual of a completed schedule: %s' % result)
        except JSONRPCException as e:
            assert 'no active mineable schedule' in e.error['message'], e.error['message']
        self.mine(4)
        self.refuse('a claim after completion', CLAIM_REFUSED, outs=[self.miner.transfer(schedule.name, per)], severity='CRITICAL')
        self.refuse('a zero claim after completion', CLAIM_REFUSED, outs=[self.miner.transfer(schedule.name, 0)], severity='MEDIUM')

        # getassetdata is what wallets and explorers report as supply
        data = self.nodes[0].getassetdata(schedule.name)
        self.check(to_sat(data['amount']) == schedule.total, 'MEDIUM',
                   'getassetdata shows amount %s for %s after %s were minted' %
                   (data['amount'], schedule.name, to_coin(schedule.total)))

    def assert_height(self, height):
        assert_equal(self.height(), height)

    # ---------------- claims ----------------

    def test_claim_refusals(self):
        self.log.info('Everything wrong with a claim, with the exact claim as the control')
        per = 10 * COIN
        schedule = self.issue_schedule('CLAIMS', 1000 * COIN, per, 1)
        other = self.issue_schedule('CLAIMSOTHER', 10 * per, per, 500)
        name = schedule.name
        miner = self.miner
        amount = schedule.accrued(self.height() + 1)
        assert amount > 0

        self.refuse('zero', CLAIM_REFUSED, outs=[miner.transfer(name, 0)])
        self.refuse('a satoshi over', CLAIM_REFUSED, outs=[miner.transfer(name, amount + 1)], severity='CRITICAL')
        self.refuse('a satoshi under', CLAIM_REFUSED, outs=[miner.transfer(name, amount - 1)])
        self.refuse('negative', CLAIM_REFUSED, outs=[miner.transfer(name, -amount)], severity='CRITICAL')
        self.refuse('int64 max', CLAIM_REFUSED, outs=[miner.transfer(name, INT64_MAX)], severity='CRITICAL')
        half = amount // 2
        self.refuse('split across two outputs', CLAIM_REFUSED,
                    outs=[miner.transfer(name, half), miner.transfer(name, amount - half)])
        self.refuse('the exact amount twice', CLAIM_REFUSED,
                    outs=[miner.transfer(name, amount), miner.transfer(name, amount)], severity='CRITICAL')
        self.refuse('the exact amount and a zero', CLAIM_REFUSED,
                    outs=[miner.transfer(name, amount), miner.transfer(name, 0)])
        self.refuse('the exact amount twice to two holders', CLAIM_REFUSED,
                    outs=[miner.transfer(name, amount), self.key_holder().transfer(name, amount)], severity='CRITICAL')
        self.refuse('no such schedule', CLAIM_REFUSED, outs=[miner.transfer('&NOSUCHSCHED', amount)], severity='CRITICAL')
        self.refuse('a schedule with nothing accrued', CLAIM_REFUSED, outs=[miner.transfer(other.name, per)], severity='CRITICAL')
        self.refuse('a good claim with a schedule with nothing accrued', CLAIM_REFUSED,
                    outs=[miner.transfer(name, amount), miner.transfer(other.name, per)], severity='CRITICAL')
        self.refuse('the root asset', 'coinbase-contains-asset', outs=[miner.transfer(schedule.root.name, amount)], severity='CRITICAL')
        self.refuse('the owner token', 'coinbase-contains-asset', outs=[miner.transfer(schedule.root.owner, COIN)], severity='CRITICAL')
        self.refuse('a name that is no asset', 'transfer-asset-name-invalid', outs=[miner.transfer('&a', amount)], severity='MEDIUM')
        self.refuse('& and an owner mark', 'transfer-asset-name-invalid', outs=[miner.transfer(name + '!', COIN)], severity='CRITICAL')

        classical = bytes([0x76, 0xa9, 20]) + miner.id + bytes([0x88, 0xac, 0xc0]) + \
            push(b'rvnt' + ser_string(name) + struct.pack('<q', amount)) + b'\x75'
        self.refuse('a classical holder', 'bad-pq-asset-output', outs=[classical], severity='CRITICAL')
        wrong_program = miner.prefix() + b'\xc0' + push(b'rvnt' + ser_string(name) + struct.pack('<q', amount)) + bytes(32)
        self.refuse('a holder id not matching its program', 'bad-pq-asset-output', outs=[wrong_program], severity='CRITICAL')
        self.refuse('RVN value on the claim', 'amount-isn', outs=[(miner.transfer(name, amount), 1)], severity='MEDIUM')

        # Other asset operations in the coinbase
        new_asset = miner.prefix() + b'\xc0' + push(b'rvnq' + ser_string(name) + struct.pack('<q', amount) +
                                                    b'\x00\x00\x00') + miner.program
        self.refuse('a claim as an issue', 'coinbase-contains-asset', outs=[new_asset], severity='CRITICAL')
        self.refuse('a good claim and an issue', 'coinbase-contains-asset',
                    outs=[miner.transfer(name, amount), new_asset], severity='CRITICAL')
        owner_op = miner.prefix() + b'\xc0' + push(b'rvno' + ser_string(name + '!')) + miner.program
        self.refuse('a good claim and an owner issue', 'coinbase-contains-asset',
                    outs=[miner.transfer(name, amount), owner_op], severity='CRITICAL')
        reissue = self.reissue_script(schedule.root, 5)
        self.refuse('a good claim and a reissue', 'coinbase-contains-asset',
                    outs=[miner.transfer(name, amount), reissue], severity='CRITICAL')
        rvne = self.schedule_script(miner.prefix(), b'E', rvne_payload(name, per))
        self.refuse('a good claim and an extension', 'coinbase-contains-asset',
                    outs=[miner.transfer(name, amount), rvne], severity='CRITICAL')
        rvnm = self.schedule_script(miner.prefix(), b'M', rvnm_payload('COINBASEROOT', per, per, 1))
        self.refuse('a good claim and a schedule', 'coinbase-contains-asset',
                    outs=[miner.transfer(name, amount), rvnm], severity='CRITICAL')
        tag = bytes([0xc0, 0x14]) + miner.id + push(ser_string('#TAG') + b'\x01')
        tag_burn = bytes.fromhex(self.nodes[0].validateaddress('n1addTagBurnXXXXXXXXXXXXXXXXX5oLMH')['scriptPubKey'])
        self.refuse('a good claim and a tag without its burn', 'required-burn-fee', outs=[miner.transfer(name, amount), tag], severity='HIGH')
        self.refuse('a good claim and a tag with its burn', 'qualifier-asset-null-tx-without-asset-transfer',
                    outs=[miner.transfer(name, amount), tag, (tag_burn, COIN // 10)], severity='HIGH')

        self.log.info('The exact claim, with nothing else, is accepted')
        self.check_accrual(schedule, 'before control')
        self.claim(schedule)
        self.check_accrual(schedule, 'after control')
        self.check_supply(schedule, 'after refusals')
        self.check(self.supply(other.name) == 0, 'CRITICAL', 'a refused claim of the other schedule left a balance')

    def test_non_coinbase_claim(self):
        self.log.info('A claim outside the coinbase is minting from nothing')
        node = self.nodes[0]
        per = 10 * COIN
        schedule = self.issue_schedule('NONCB', 1000 * COIN, per, 1)
        self.mine(3)
        fee = self.fee_coin(Decimal(1))
        tx = from_hex(CTransaction(), node.createrawtransaction(
            [{'txid': fee['txid'], 'vout': fee['vout']}], {node.getnewaddress(): fee['amount'] - Decimal('0.1')}))
        amount = schedule.accrued(self.height() + 1)
        tx.vout.append(CTxOut(0, self.miner.transfer(schedule.name, amount)))
        signed = node.signrawtransaction(tx.serialize_without_witness().hex())
        assert signed['complete'], signed
        self.refuse_tx('accrued amount in an ordinary transaction', 'bad-tx-inputs-outputs-mismatch', signed['hex'],
                       severity='CRITICAL')
        self.check_accrual(schedule, 'after refusal')
        self.check(self.supply(schedule.name) == 0, 'CRITICAL', 'supply appeared')
        # Control: a coinbase with the same amount and output is fine
        self.claim(schedule)
        self.check_supply(schedule, 'after control')

    def test_several_schedules_in_one_coinbase(self):
        self.log.info('Claims of several schedules in one coinbase each stand alone')
        first = self.issue_schedule('MANYA', 1000 * COIN, 10 * COIN, 1)
        second = self.issue_schedule('MANYB', 100 * COIN, COIN, 2, fund=COIN // 4, units=2)
        third = self.issue_schedule('MANYC', 1000 * COIN, 5 * COIN, 1, units=2)
        self.mine(2)
        height = self.height() + 1
        outs = self.claim_outs(first, height) + self.claim_outs(second, height) + self.claim_outs(third, height)
        bad = [self.miner.transfer(first.name, first.accrued(height) + 1)] + outs[1:]
        self.refuse('one schedule over, others right', CLAIM_REFUSED, outs=bad, severity='CRITICAL')
        missing_fund = outs[:1] + outs[1:2] + outs[3:]
        self.refuse('a fund share missing, others right', CLAIM_REFUSED, outs=missing_fund)
        self.accept(outs)
        for schedule in (first, second, third):
            schedule.claimed = schedule.matured(height)
            self.check_accrual(schedule, 'several')
            self.check_supply(schedule, 'several')
        # The same in another order, with one schedule left out on purpose
        self.mine()
        height = self.height() + 1
        outs = self.claim_outs(third, height) + self.claim_outs(first, height)
        self.accept(outs)
        third.claimed = third.matured(height)
        first.claimed = first.matured(height)
        for schedule in (first, second, third):
            self.check_accrual(schedule, 'partial')
            self.check_supply(schedule, 'partial')

    def test_claim_holder_forms(self):
        self.log.info('A miner share can go to any protected holder, and that holder can spend it')
        auth = self.new_root('CLAIMAUTH')
        key, script, p2ah = self.key_holder(), self.script_holder(), self.p2ah_holder(auth)
        schedule = self.issue_schedule('CLAIMFORMS', 2000 * COIN, 100 * COIN, 1)
        for holder in (key, script, p2ah):
            self.mine()
            height = self.height() + 1
            amount = schedule.miner_share(height)
            out = holder.transfer(schedule.name, amount)
            self.accept([out])
            schedule.claimed = schedule.matured(height)
            self.check_accrual(schedule, holder.kind)
            coin = self.coinbase_coin(self.nodes[0].getbestblockhash(), out)
            self.after_maturity.append(('%s holder spends a claim' % holder.kind, coin, holder, schedule.name, amount,
                                        auth if holder.kind == 'p2ah' else None))
        self.check_supply(schedule, 'forms')

    # ---------------- the fund share ----------------

    def test_fund_rules(self):
        self.log.info('The fund share goes to the fund holder, exact in total, and only together with a miner share')
        stranger = self.key_holder()
        per, fund = 10 * COIN, 3 * COIN
        schedule = self.issue_schedule('FUNDS', 1000 * COIN, per, 2, fund=fund)
        fund_holder = schedule.fund_holder
        self.mine(5)
        height = self.height() + 1
        name, miner = schedule.name, self.miner
        fund_due, miner_due = schedule.fund_share(height), schedule.miner_share(height)
        assert fund_due > 0
        self.refuse('no fund output', CLAIM_REFUSED, outs=[miner.transfer(name, miner_due)])
        self.refuse('all to the miner', CLAIM_REFUSED, outs=[miner.transfer(name, miner_due + fund_due)])
        self.refuse('fund to a stranger', CLAIM_REFUSED,
                    outs=[miner.transfer(name, miner_due), stranger.transfer(name, fund_due)], severity='CRITICAL')
        self.refuse('fund to the miner too', CLAIM_REFUSED,
                    outs=[miner.transfer(name, miner_due), miner.transfer(name, fund_due)], severity='CRITICAL')
        self.refuse('fund a satoshi short', CLAIM_REFUSED,
                    outs=[miner.transfer(name, miner_due), fund_holder.transfer(name, fund_due - 1)])
        self.refuse('fund a satoshi over', CLAIM_REFUSED,
                    outs=[miner.transfer(name, miner_due), fund_holder.transfer(name, fund_due + 1)], severity='CRITICAL')
        self.refuse('miner a satoshi over, fund right', CLAIM_REFUSED,
                    outs=[miner.transfer(name, miner_due + 1), fund_holder.transfer(name, fund_due)], severity='CRITICAL')
        self.refuse('miner a satoshi short, fund a satoshi over', CLAIM_REFUSED,
                    outs=[miner.transfer(name, miner_due - 1), fund_holder.transfer(name, fund_due + 1)])
        self.refuse('fund only', CLAIM_REFUSED, outs=[fund_holder.transfer(name, fund_due)])
        self.refuse('everything to the fund holder', CLAIM_REFUSED, outs=[fund_holder.transfer(name, miner_due + fund_due)])
        self.refuse('two miner outputs', CLAIM_REFUSED,
                    outs=[miner.transfer(name, miner_due - 1), stranger.transfer(name, 1), fund_holder.transfer(name, fund_due)])

        self.log.info('The fund share may be split, and its parts still add up exactly')
        part = fund_due // 3
        split = [fund_holder.transfer(name, part), fund_holder.transfer(name, part),
                 fund_holder.transfer(name, fund_due - 2 * part)]
        self.refuse('split parts a satoshi over', CLAIM_REFUSED,
                    outs=[miner.transfer(name, miner_due)] + split + [fund_holder.transfer(name, 1)], severity='CRITICAL')
        self.accept([miner.transfer(name, miner_due)] + split)
        schedule.claimed = schedule.matured(height)
        self.check_accrual(schedule, 'after split')
        self.check_supply(schedule, 'after split')
        # The index lists a holder by its 20-byte ID
        held = to_sat(self.nodes[0].listaddressesbyasset(name).get(byte_to_base58(fund_holder.id, 111), 0))
        self.check(held == fund_due, 'HIGH', 'fund holder has %d of %d' % (held, fund_due))

        self.log.info('Fund share rounding: the amount is fixed per period, so several periods are exact multiples')
        small = self.issue_schedule('FUNDROUND', 3 * 1000, 3, 1, fund=1, units=8)
        self.mine(6)
        height = self.height() + 1
        delta = small.delta(height)
        self.check(small.fund_share(height) == delta and small.miner_share(height) == 2 * delta, 'HIGH', 'model')
        self.claim(small)
        self.check_accrual(small, 'three-satoshi periods')
        self.check_supply(small, 'three-satoshi periods')

    def test_fund_negative_output_inflation(self):
        self.log.info('A negative fund output must not pay for an inflated one')
        per, fund = 10 * COIN, 4 * COIN
        cap = 100 * COIN
        schedule = self.issue_schedule('NEGFUND', cap, per, 1, fund=fund)
        owner = schedule.fund_holder
        self.mine(1)
        height = self.height() + 1
        due = schedule.fund_share(height)
        inflated = 1000000 * COIN
        big = owner.transfer(schedule.name, inflated)
        outs = [self.miner.transfer(schedule.name, schedule.miner_share(height)), big,
                owner.transfer(schedule.name, due - inflated)]
        result = self.submit(outs=outs)
        if result is not None:
            self.check(CLAIM_REFUSED in result or 'negative' in result, 'LOW', 'refused as %s' % result)
            # Control: the same outputs without the negative one balance
            self.accept(self.claim_outs(schedule, self.height() + 1))
            return
        coin = self.coinbase_coin(self.nodes[0].getbestblockhash(), big)
        self.sync_blocks()
        self.bug('CRITICAL', 'a coinbase minted %s %s with a negative fund output, schedule cap %s: coin %s' %
                 (to_coin(inflated), schedule.name, to_coin(cap), coin))
        schedule.claimed = schedule.matured(height)
        self.log.error('index supply after the claim: %s', to_coin(self.supply(schedule.name)))
        self.after_maturity.append(('INFLATED fund coin spends, so the supply exceeds the cap', coin, owner,
                                    schedule.name, inflated, None))
        self.inflated_schedule = schedule

    def test_negative_block_rollback(self):
        self.log.info('If a block with a negative fund output gets in, a reorg must still be able to remove it')
        schedule = self.issue_schedule('NEGUNDO', 100 * COIN, 10 * COIN, 1, fund=4 * COIN)
        owner = schedule.fund_holder
        self.mine(1)
        height = self.height() + 1
        due = schedule.fund_share(height)
        inflated = 500 * COIN
        result = self.submit(outs=[self.miner.transfer(schedule.name, schedule.miner_share(height)),
                                   owner.transfer(schedule.name, inflated), owner.transfer(schedule.name, due - inflated)])
        if result is not None:
            self.check(CLAIM_REFUSED in result, 'LOW', 'refused as %s' % result)
            return
        self.sync_blocks()
        block = self.last_block
        self.undo_block_if_possible(block)
        self.check(self.nodes[0].getbestblockhash() != block, 'CRITICAL', 'a block with a negative fund output cannot be disconnected')
        if self.nodes[0].getbestblockhash() == block:
            return
        self.check_accrual(schedule, 'negative rolled back')
        self.check(self.supply(schedule.name) == 0, 'CRITICAL', 'after the rollback the index shows %d' % self.supply(schedule.name))
        self.accept(self.claim_outs(schedule, self.height() + 1))
        schedule.claimed = schedule.matured(self.height())
        self.check_supply(schedule, 'after the rollback and a fair claim')

    def test_fund_wraparound_inflation(self):
        self.log.info('Fund outputs whose sum wraps around int64 must not pass as exact')
        per, fund = 10 * COIN, 4 * COIN
        schedule = self.issue_schedule('WRAPFUND', 100 * COIN, per, 1, fund=fund)
        owner = schedule.fund_holder
        self.mine(1)
        height = self.height() + 1
        due = schedule.fund_share(height)
        huge = owner.transfer(schedule.name, INT64_MAX)
        outs = [self.miner.transfer(schedule.name, schedule.miner_share(height)), huge, huge,
                owner.transfer(schedule.name, due + 2)]
        result = self.submit(outs=outs)
        if result is None:
            self.bug('CRITICAL', 'a coinbase created %s coins of int64 max with a sum wrapping to the fund share' %
                     schedule.name)
            self.sync_blocks()
            wrapped = self.last_block
            self.undo_block_if_possible(wrapped)
            if self.nodes[0].getbestblockhash() == wrapped:
                self.bug('CRITICAL', 'the block with the wrapped fund outputs cannot be disconnected on an -assetindex node: '
                         'invalidateblock leaves it as the tip (see test_wrapped_block_stops_reorg for a real reorg)')
                schedule.claimed = schedule.matured(height)
                self.check_accrual(schedule, 'wrap stuck')
                return
            self.check_accrual(schedule, 'wrap rolled back')
        else:
            self.check(CLAIM_REFUSED in result, 'LOW', 'refused as %s' % result)
        # Past MAX_MONEY without wrapping needs no negative part at all, and has the same answer
        self.accept(self.claim_outs(schedule, self.height() + 1))

    def test_fund_wrong_form(self):
        self.log.info('A fund share at the P2AH\'s ID in key or script form is out of everyone\'s reach')
        per, fund = 10 * COIN, 4 * COIN
        schedule = self.issue_schedule('FUNDFORM', 100 * COIN, per, 1, fund=fund)
        fund_holder = schedule.fund_holder
        self.mine(1)
        height = self.height() + 1
        name = schedule.name
        miner_share = self.miner.transfer(name, schedule.miner_share(height))
        for label, form in (('key', FORM_KEY), ('script', FORM_SCRIPT)):
            self.refuse('fund share at %s form of the P2AH\'s ID' % label, CLAIM_REFUSED,
                        outs=[miner_share, fund_holder.transfer(name, schedule.fund_share(height), form=form)],
                        severity='CRITICAL')
        self.claim(schedule)
        self.check_supply(schedule, 'after wrong form refused')

    def test_fund_only_schedule(self):
        self.log.info('Fund equal to per-block: the fund output alone is the claim, a zero miner output is refused')
        per = 5 * COIN
        schedule = self.issue_schedule('FUNDALL', 50 * COIN, per, 1, fund=per)
        self.mine(2)
        height = self.height() + 1
        self.check(schedule.miner_share(height) == 0, 'HIGH', 'model')
        self.check_accrual(schedule, 'fund only')
        fund_only = [schedule.fund_holder.transfer(schedule.name, schedule.fund_share(height))]
        self.refuse('a zero miner output', CLAIM_REFUSED, outs=[self.miner.transfer(schedule.name, 0)] + fund_only,
                    severity='MEDIUM')
        self.refuse('the share at the miner', CLAIM_REFUSED,
                    outs=[self.miner.transfer(schedule.name, schedule.fund_share(height))], severity='CRITICAL')
        self.accept(fund_only)
        schedule.claimed = schedule.matured(height)
        self.check_accrual(schedule, 'after fund-only claim')
        self.check_supply(schedule, 'after fund-only claim')

    def test_fund_holder_forms(self):
        self.log.info('The fund holder is the P2AH of the owner token, with no other choice')
        schedule = self.issue_schedule('FORMP2AH', 100 * COIN, 10 * COIN, 1, fund=2 * COIN)
        self.mine(2)
        height = self.height() + 1
        due = schedule.fund_share(height)
        stranger = self.key_holder()
        self.refuse('fund paid to a stranger', CLAIM_REFUSED,
                    outs=[self.miner.transfer(schedule.name, schedule.miner_share(height)),
                          stranger.transfer(schedule.name, due)], severity='CRITICAL')
        other = self.fund_holder_of(self.new_root('FORMOTHER'))
        height = self.height() + 1
        due = schedule.fund_share(height)
        self.refuse('fund paid to the P2AH of another root', CLAIM_REFUSED,
                    outs=[self.miner.transfer(schedule.name, schedule.miner_share(height)),
                          other.transfer(schedule.name, due)], severity='CRITICAL')
        out = schedule.fund_holder.transfer(schedule.name, due)
        self.accept([self.miner.transfer(schedule.name, schedule.miner_share(height)), out])
        schedule.claimed = schedule.matured(height)
        self.check_accrual(schedule, 'p2ah fund')
        self.check_supply(schedule, 'p2ah fund')
        coin = self.coinbase_coin(self.nodes[0].getbestblockhash(), out)
        self.after_maturity.append(('fund share at its P2AH spends', coin, schedule.fund_holder, schedule.name, due, schedule.root))

    # ---------------- units ----------------

    def test_units(self):
        self.log.info('Units limit the claim amounts')
        node = self.nodes[0]
        # A schedule whose amounts respect the units works
        fine = self.issue_schedule('UNITOK', COIN, COIN // 100, 1, units=2)
        self.check_accrual(fine, 'units 2')
        self.assert_units_recorded(fine)
        self.claim(fine)
        self.check_supply(fine, 'units 2')

        self.log.info('Amounts finer than the units are refused at issuance, or nobody could ever move them')
        for label, name, params in (
                ('per-block finer than units', 'UNITPER', dict(total=10 * COIN, per=COIN // 2, nth=1, units=0)),
                ('fund finer than units', 'UNITFUND', dict(total=10 * COIN, per=COIN, nth=1, fund=COIN // 2, units=0)),
                ('total finer than units', 'UNITTOTAL', dict(total=COIN + COIN // 2, per=COIN // 2, nth=1, units=0)),
                ('per-block finer than units 2', 'UNITTWO', dict(total=COIN, per=COIN // 1000, nth=1, units=2))):
            root = self.new_root(name)
            hexed = self.owner_tx(root, b'M', rvnm_payload(root.name, params['total'], params['per'], params['nth'],
                                                           params.get('fund', 0), params['units']),
                                  self.issue_cost(params['total'], params['per']))
            try:
                self.commit(root, hexed)
            except JSONRPCException as e:
                self.check('units' in e.error['message'], 'LOW', '%s: refused as %s' % (label, e.error['message']))
                continue
            self.bug('HIGH', '%s: the schedule was accepted, so its claims mint amounts that the transfer rules refuse' % label)
            schedule = Schedule(root, params['total'], params['per'], params['nth'], params.get('fund', 0),
                                params['units'], self.height(), root.holder)
            height = self.height() + 1      # one period, so the claim is the fine amount itself
            out = self.miner.transfer(schedule.name, schedule.miner_share(height))
            fund_out = self.fund_holder_of(root).transfer(schedule.name, schedule.fund_share(height)) if schedule.fund else None
            outs = [out] + ([fund_out] if fund_out else [])
            result = self.submit(outs=outs)
            if result is not None:
                self.bug('HIGH', '%s: its claim is refused too (%s), so the schedule is stuck' % (label, result))
                continue
            self.sync_blocks()
            amount = schedule.miner_share(height)
            schedule.claimed = schedule.matured(height)
            coin = self.coinbase_coin(node.getbestblockhash(), out)
            self.after_maturity.append(('FRACTIONAL ' + label, coin, self.miner, schedule.name, amount, None))

    def assert_units_recorded(self, schedule):
        data = self.nodes[0].getassetdata(schedule.name)
        assert_equal(data['units'], schedule.units)

    # ---------------- names ----------------

    def test_new_asset_named_like_mineable(self):
        self.log.info('An ordinary issue cannot create &NAME: that would take the schedule name and mint at will')
        node = self.nodes[0]
        root = self.new_root('SQUATROOT')
        holder = self.key_holder()
        fee = self.fee_coin(Decimal(600))
        shape_name = 'SQUATROOTX'   # the same length as the target with its & in front
        for label, with_burn in (('with the root burn', True), ('with an empty burn output', False)):
            outputs = {BURN: Decimal(500), node.getnewaddress(): fee['amount'] - Decimal(500) - Decimal('0.1'),
                       holder.dest: {'issue': {'asset_name': shape_name, 'asset_quantity': 1000,
                                               'units': 0, 'reissuable': 0, 'has_ipfs': 0}}}
            tx = from_hex(CTransaction(), node.createrawtransaction([{'txid': fee['txid'], 'vout': fee['vout']}], outputs))
            target = b'&' + root.name.encode()[:len(shape_name) - 1]
            for out in tx.vout:
                out.scriptPubKey = out.scriptPubKey.replace(shape_name.encode(), target)
            if not with_burn:
                for out in tx.vout:
                    if out.nValue == 500 * COIN:
                        out.nValue = 0
                        out.scriptPubKey = b''
            signed = node.signrawtransaction(tx.serialize_without_witness().hex())
            assert signed['complete'], signed
            name = target.decode()
            try:
                txid = node.sendrawtransaction(signed['hex'])
                self.bug('CRITICAL', 'the mempool accepted an ordinary issue of %s, %s: %s' % (name, label, txid))
                self.mine()
                return
            except JSONRPCException as e:
                self.check('issue-burn-not-found' in e.error['message'], 'LOW', '%s: mempool said %s' % (label, e.error['message']))
            result = self.submit(txs=[from_hex(CTransaction(), signed['hex'])])
            if result is None:
                self.bug('CRITICAL', 'a block accepted an ordinary issue of %s, %s' % (name, label))
                self.sync_blocks()
                self.undo_block(self.last_block)
            else:
                self.check('issue-burn-not-found' in result, 'LOW', '%s: block said %s' % (label, result))
        # Control: the same shape with its plain name is a valid issue
        outputs = {BURN: Decimal(500), node.getnewaddress(): fee['amount'] - Decimal(500) - Decimal('0.1'),
                   holder.dest: {'issue': {'asset_name': shape_name, 'asset_quantity': 1000,
                                           'units': 0, 'reissuable': 0, 'has_ipfs': 0}}}
        signed = node.signrawtransaction(node.createrawtransaction([{'txid': fee['txid'], 'vout': fee['vout']}], outputs))
        node.sendrawtransaction(signed['hex'])
        self.mine()
        assert node.getassetdata(shape_name), 'control issue missing'

    # ---------------- reorgs ----------------

    def test_reorg_rewinds_claim(self):
        self.log.info('A reorg rewinds accrual exactly and the amount can be claimed again on the other fork')
        node, peer = self.nodes
        per = 10 * COIN
        schedule = self.issue_schedule('REORGCLAIM', 1000 * COIN, per, 2, fund=COIN)
        fund_holder = schedule.fund_holder
        other_miner = self.key_holder()
        self.mine(4)
        before = node.getmineableaccrual(schedule.name)
        before_height = self.height()
        self.check_accrual(schedule, 'before claim')

        height = self.height() + 1
        self.accept(self.claim_outs(schedule, height, self.miner))
        claim_block = node.getbestblockhash()
        amount = schedule.accrued(height)
        schedule.claimed = schedule.matured(height)
        self.check_accrual(schedule, 'claimed')
        self.check_accrual(schedule, 'claimed, peer', peer)
        self.check_supply(schedule, 'claimed')
        claimed_at = height
        self.mine(3)

        # Fork off node 0 below the claim. The peer stays on the old chain until the new one is longer.
        node.invalidateblock(claim_block)
        schedule.claimed = 0
        assert_equal(self.height(), before_height)
        self.check(node.getmineableaccrual(schedule.name) == before, 'CRITICAL',
                   'accrual after rewind %s, before the claim it was %s' % (node.getmineableaccrual(schedule.name), before))
        self.check(self.supply(schedule.name) == 0, 'CRITICAL',
                   'index supply after the rewound claim: %d' % self.supply(schedule.name))

        # On this fork the same period goes to another miner, in the same height
        self.refuse('over claim on the fork', CLAIM_REFUSED,
                    outs=[other_miner.transfer(schedule.name, schedule.miner_share(height) + 1),
                          fund_holder.transfer(schedule.name, schedule.fund_share(height))], severity='CRITICAL')
        height = self.height() + 1
        self.assert_height(claimed_at - 1)
        fork_block_out = self.claim_outs(schedule, height, other_miner)
        result = self.submit(fork_block_out)
        assert result is None, 'fork claim refused: %s' % result
        schedule.claimed = schedule.matured(height)
        self.assert_height(claimed_at)
        self.check_accrual(schedule, 'fork claim')
        node.generate(5)    # longer than the old chain, so the peer reorganizes
        self.sync_blocks()
        self.check_accrual(schedule, 'fork, node')
        self.check_accrual(schedule, 'fork, peer', peer)
        for reader in (node, peer):
            holders = reader.listaddressesbyasset(schedule.name)
            self.check(self.miner.dest.split('|')[0] not in holders, 'CRITICAL',
                       'the abandoned claim\'s holder still has a balance: %s' % holders)
            miner_id = other_miner.dest.split('|')[0]
            self.check(to_sat(holders.get(miner_id, 0)) == amount - schedule.fund * schedule.claimed, 'HIGH',
                       'the fork\'s miner balance: %s, expected %d' % (holders, amount - schedule.fund * schedule.claimed))
            self.check(self.supply(schedule.name, reader) == schedule.minted(), 'CRITICAL',
                       'supply %d, minted %d' % (self.supply(schedule.name, reader), schedule.minted()))

        # Going back to the first chain is the mirror image
        node.reconsiderblock(claim_block)
        self.check_accrual(schedule, 'unchanged on the heavier fork')

    def test_reorg_across_issue_and_extension(self):
        self.log.info('Reorgs across an issue and an extension remove them completely')
        node, peer = self.nodes
        root = self.new_root('REORGISSUE')
        payload = rvnm_payload(root.name, 20 * COIN, COIN, 2, allow_ext=True, max_total=40 * COIN)
        self.commit(root, self.owner_tx(root, b'M', payload, 500 * COIN))
        issue_block = node.getbestblockhash()
        schedule = Schedule(root, 20 * COIN, COIN, 2, 0, 0, self.height(), root.holder, True, 40 * COIN)
        self.check_accrual(schedule, 'issued')
        name = schedule.name
        self.mine(3)
        self.claim(schedule)
        self.check_supply(schedule, 'issued')

        # Extension, then a rollback past it
        ext = self.owner_tx(root, b'E', rvne_payload(name, 10 * COIN), 10 * COIN)
        coin_before_ext = root.coin
        self.commit(root, ext)
        schedule.extend(10 * COIN, self.height())
        ext_block = node.getbestblockhash()
        self.check_accrual(schedule, 'extended')
        before_total = node.getmineableaccrual(name)
        node.invalidateblock(ext_block)
        schedule.total -= 10 * COIN
        self.check_accrual(schedule, 'extension rewound')
        # The extension went back to the mempool, so the next block mines it again
        node.generate(1)
        schedule.extend(10 * COIN, self.height())
        self.check_accrual(schedule, 'extension mined again')
        self.check(node.getmineableaccrual(name)['claimed_periods'] == before_total['claimed_periods'], 'HIGH',
                   'claimed periods moved through an extension reorg')
        node.generate(10)
        self.sync_blocks()
        self.check_accrual(schedule, 'extension after sync, peer', peer)
        self.assert_coin(coin_before_ext)

        # Roll back past the issue. Schedule and metadata go, the claim coins go.
        node.invalidateblock(issue_block)
        try:
            result = node.getmineableaccrual(name)
            self.bug('CRITICAL', 'a schedule survived the reorg of its issue: %s' % result)
        except JSONRPCException as e:
            assert 'no active mineable schedule' in e.error['message'], e.error['message']
        self.check(node.getassetdata(name) in (None, {}) or not node.getassetdata(name), 'HIGH',
                   'asset metadata survived the reorg of its issue: %s' % node.getassetdata(name))
        self.check(self.supply(name) == 0, 'CRITICAL', 'claims survived the reorg of the issue')
        self.refuse('a claim of the rolled back schedule', CLAIM_REFUSED, outs=[self.miner.transfer(name, COIN)], severity='CRITICAL')

        # Mining the fork makes the peer see the same
        mempool = node.getrawmempool()
        node.generate(20)
        self.sync_blocks()
        self.log.info('issue returned to the mempool: %s, re-mined at %s', bool(mempool),
                      node.getmineableaccrual(name) if self.has_schedule(name) else 'none')
        for reader in (node, peer):
            self.check(self.supply(name, reader) == 0, 'CRITICAL', 'claims survived on a node')
        if self.has_schedule(name):
            # The issue was mined again on the fork: same schedule, a later start, nothing claimed
            for reader in (node, peer):
                accrual = reader.getmineableaccrual(name)
                self.check(accrual['claimed_periods'] == 0, 'CRITICAL', 'a re-mined schedule has claims: %s' % accrual)

    def has_schedule(self, name):
        try:
            self.nodes[0].getmineableaccrual(name)
            return True
        except JSONRPCException:
            return False

    def assert_coin(self, coin):
        """The owner token input was spent on the active chain."""
        assert self.nodes[0].gettxout(coin[0], coin[1], True) is None, 'coin %s unspent' % (coin,)

    def test_reorg_of_completed_schedule(self):
        self.log.info('A reorg of the claim that completed a schedule reactivates it, exactly')
        node, peer = self.nodes
        schedule = self.issue_schedule('REORGDONE', 3 * COIN, COIN, 1)
        self.mine(5)
        self.claim(schedule)
        last = node.getbestblockhash()
        self.check(not self.has_schedule(schedule.name), 'HIGH', 'not complete after the full claim')
        self.check_supply(schedule, 'complete')
        self.undo_block(last)
        schedule.claimed = 0
        self.check(self.has_schedule(schedule.name), 'CRITICAL', 'the completed schedule did not come back after the reorg')
        self.check_accrual(schedule, 'reactivated')
        self.check(self.supply(schedule.name) == 0, 'CRITICAL', 'reorged claim left a balance')
        self.claim(schedule, self.key_holder())
        node.generate(3)
        self.sync_blocks()
        self.check_supply(schedule, 'claimed again')
        self.check(self.supply(schedule.name, peer) == 3 * COIN, 'CRITICAL', 'peer supply %d' % self.supply(schedule.name, peer))
        self.check(schedule.minted() == 3 * COIN, 'HIGH', 'model')

    # ---------------- extensions ----------------

    def test_extension_refusals(self):
        self.log.info('Extension rules, in a schedule with room to grow')
        per = COIN
        root = self.new_root('EXTREF')
        schedule = self.issue_schedule('EXTREF', 10 * per, per, 4, allow_ext=True, max_total=30 * per, root=root)
        name = schedule.name
        other = self.new_root('EXTOTHER')
        fixed = self.issue_schedule('EXTFIXED', 10 * per, per, 4)
        cost = 5 * COIN

        def refused(label, reason, payload, burn=cost, **kwargs):
            self.refuse_tx(label, reason, self.owner_tx(root, b'E', payload, burn, **kwargs))

        refused('empty', 'reissue-empty', rvne_payload(name, 0))
        refused('negative add', 'reissue-qty', rvne_payload(name, -per))
        refused('not a whole period', 'reissue-per-block', rvne_payload(name, per + 1))
        refused('half a period', 'reissue-per-block', rvne_payload(name, per // 2))
        refused('past the cap by a period', 'reissue-cap', rvne_payload(name, 21 * per), burn=21 * COIN)
        refused('past the cap by much', 'reissue-cap', rvne_payload(name, 1000 * per), burn=1000 * COIN)
        refused('burn a satoshi short', 'reissue-burn', rvne_payload(name, 5 * per), burn=cost - 1)
        refused('burn a satoshi over', 'reissue-burn', rvne_payload(name, 5 * per), burn=cost + 1)
        refused('no burn', 'reissue-burn', rvne_payload(name, 5 * per), burn=0)
        refused('burn to another address', 'reissue-burn', rvne_payload(name, 5 * per),
                burn_to=self.nodes[0].getnewaddress())
        refused('a name without &', 'reissue-name', rvne_payload(root.name, 5 * per))
        refused('no such schedule', 'owner-outpoint-not-found', rvne_payload('&NOSCHEDULE', 5 * per))
        refused('another schedule, this owner token', 'owner-outpoint-not-found', rvne_payload(fixed.name, 5 * per))
        refused('value on the data output', 'mineable-amount-isn', rvne_payload(name, 5 * per), schedule_value=1)
        refused('classical fund destination', 'bad-pq-mineable-fund-destination', rvne_payload(name, 5 * per),
                prefix=bytes([0x76, 0xa9, 20]) + root.holder.id + bytes([0x88, 0xac]))
        refused('two data outputs', 'multiple-data-outputs', rvne_payload(name, 5 * per),
                extra_data=self.schedule_script(root.holder.prefix(), b'E', rvne_payload(name, 5 * per)))
        refused('mixed with a reissue', 'mixed-asset-operation', rvne_payload(name, 5 * per),
                extra_data=self.reissue_script(root, 1))

        self.log.info('Extensions by a non-owner')
        refused('no owner token', 'owner-outpoint-not-found', rvne_payload(name, 5 * per), keep_owner=False)
        refused('the owner token of another root', 'owner-outpoint-not-found', rvne_payload(name, 5 * per),
                keep_owner=False, other_owner=other)
        node = self.nodes[0]
        stranger = self.key_holder()
        fee = self.fee_coin(Decimal(10))
        forged = from_hex(CTransaction(), node.createrawtransaction(
            [{'txid': fee['txid'], 'vout': fee['vout']}],
            {stranger.dest: {'transfer': {root.owner: 1}}, BURN: to_coin(cost),
             node.getnewaddress(): fee['amount'] - to_coin(cost) - Decimal('0.1')}))
        forged.vout.append(CTxOut(0, self.schedule_script(stranger.prefix(), b'E', rvne_payload(name, 5 * per))))
        signed = node.signrawtransaction(forged.serialize_without_witness().hex())
        assert signed['complete'], signed
        self.refuse_tx('an owner token output with no owner token input', 'bad-tx-inputs-outputs-mismatch', signed['hex'],
                       severity='CRITICAL')

        self.log.info('Not extendable')
        self.refuse_tx('a fixed schedule', 'not-extendable',
                       self.owner_tx(fixed.root, b'E', rvne_payload(fixed.name, 5 * per), cost))

        self.check_accrual(schedule, 'after refusals')
        self.check_accrual(fixed, 'after refusals')

        self.log.info('Controls: exactly to the cap, then not a period further')
        self.commit(root, self.owner_tx(root, b'E', rvne_payload(name, 20 * per), 20 * COIN))
        schedule.extend(20 * per, self.height())
        self.check_accrual(schedule, 'at cap')
        refused('a period past the exact cap', 'reissue-cap', rvne_payload(name, per), burn=COIN)

    def test_extension_during_accrual(self):
        self.log.info('Extensions while periods are maturing and unclaimed')
        per = 2 * COIN
        schedule = self.issue_schedule('EXTACCRUE', 40 * per, per, 2, fund=COIN // 2, units=1, allow_ext=True, max_total=48 * per)
        root = schedule.root
        name = schedule.name
        self.mine(3)
        self.check_accrual(schedule, 'before extension')
        self.commit(root, self.owner_tx(root, b'E', rvne_payload(name, 2 * per), 2 * COIN))
        schedule.extend(2 * per, self.height())
        self.check_accrual(schedule, 'one extension')
        self.claim(schedule)
        self.check_accrual(schedule, 'claim after extension')
        self.commit(root, self.owner_tx(root, b'E', rvne_payload(name, 3 * per), 3 * COIN))
        schedule.extend(3 * per, self.height())
        self.commit(root, self.owner_tx(root, b'E', rvne_payload(name, 3 * per), 3 * COIN))
        schedule.extend(3 * per, self.height())
        self.check_accrual(schedule, 'three extensions')

        self.log.info('Past the end of the schedule, claims stop at the extended total, not before and not after')
        self.mine(10)
        self.check_accrual(schedule, 'later')
        self.claim(schedule)
        self.mine(100)
        self.check_accrual(schedule, 'to the end')
        self.claim(schedule)
        self.check(schedule.minted() == 48 * per, 'HIGH', 'model minted %d' % schedule.minted())
        self.check_supply(schedule, 'full')
        self.refuse('over the cap after extensions', CLAIM_REFUSED, outs=[self.miner.transfer(name, per)], severity='CRITICAL')

    def test_schedule_is_fixed(self):
        self.log.info('An extension has no way to change the rate: only funded periods grow')
        per = COIN
        schedule = self.issue_schedule('EXTNTH', 100 * per, per, 12, allow_ext=True, max_total=200 * per)
        root = schedule.root
        name = schedule.name
        self.mine(20)
        self.check_accrual(schedule, 'nth 12')
        # Bytes where the old format had a new nth are not read. They change nothing.
        old_format = rvne_payload(name, 5 * per) + struct.pack('<i', 1)
        self.commit(root, self.owner_tx(root, b'E', old_format, 5 * COIN))
        schedule.extend(5 * per, self.height())
        self.check_accrual(schedule, 'still nth 12')
        self.mine_to(schedule.start + 3 * 12 - 1)
        self.check_accrual(schedule, 'before the third period')
        self.check(schedule.matured(self.height()) == 2, 'HIGH', 'model')
        self.mine()
        self.check(schedule.matured(self.height()) == 3, 'HIGH', 'model')
        self.check_accrual(schedule, 'third period at nth 12')

    def test_extension_fund_destination_fixed(self):
        self.log.info('An extension can\'t name another fund destination, and pays only for periods')
        schedule = self.issue_schedule('EXTKEEP', 10 * COIN, COIN, 3, fund=COIN // 4, units=2, allow_ext=True, max_total=20 * COIN)
        root, name = schedule.root, schedule.name
        payload = rvne_payload(name, COIN)
        for label, wrong in (('the owner key', root.holder.prefix()),
                             ('a stranger', self.key_holder().prefix()),
                             ('its ID in key form', schedule.fund_holder.prefix(FORM_KEY)),
                             ('its ID in script form', schedule.fund_holder.prefix(FORM_SCRIPT))):
            self.refuse_tx('extension to ' + label, 'mineable-fund-destination',
                           self.owner_tx(root, b'E', payload, COIN, prefix=wrong), severity='CRITICAL')
        self.check_accrual(schedule, 'after refusals')
        self.commit(root, self.owner_tx(root, b'E', payload, COIN))
        schedule.extend(COIN, self.height())
        self.mine(4)
        self.claim(schedule)
        self.check_accrual(schedule, 'fund still at its P2AH')
        self.check_supply(schedule, 'fund still at its P2AH')

    def test_claims_during_gap(self):
        self.log.info('On hold: matured periods stay claimable, nothing accrues, and the time is not paid later')
        per, nth = 10 * COIN, 3
        schedule = self.issue_schedule('GAPCLAIM', 2 * per, per, nth, fund=2 * COIN, allow_ext=True, max_total=6 * per)
        root, name = schedule.root, schedule.name
        start = schedule.start
        # Past the last funded period, unclaimed
        self.mine_to(start + 2 * nth + 4)
        self.assert_height(start + 2 * nth + 4)
        self.check_accrual(schedule, 'unclaimed on hold')
        self.check(self.nodes[0].getmineableaccrual(name)['on_hold'] is True, 'HIGH', 'not on hold')
        self.check(schedule.matured(self.height()) == 2, 'HIGH', 'model')
        self.refuse('more than matured on hold', CLAIM_REFUSED,
                    outs=[self.miner.transfer(name, 3 * (per - 2 * COIN)),
                          schedule.fund_holder.transfer(name, 3 * 2 * COIN)], severity='CRITICAL')
        self.claim(schedule)
        self.check_accrual(schedule, 'claimed on hold')
        self.check_supply(schedule, 'claimed on hold')

        self.log.info('A long time on hold accrues nothing')
        self.mine(4 * nth)
        self.check_accrual(schedule, 'still on hold')
        self.refuse('a claim for the time on hold', CLAIM_REFUSED,
                    outs=[self.miner.transfer(name, per - 2 * COIN), schedule.fund_holder.transfer(name, 2 * COIN)],
                    severity='CRITICAL')

        self.log.info('An extension resumes from the block it confirms in')
        self.commit(root, self.owner_tx(root, b'E', rvne_payload(name, 2 * per), 2 * COIN))
        resume = self.height()
        schedule.extend(2 * per, resume)
        self.check_accrual(schedule, 'resumed')
        self.check(self.nodes[0].getmineableaccrual(name)['on_hold'] is False, 'HIGH', 'still on hold after funding')
        self.check(schedule.accrued(resume) == 0, 'HIGH', 'model')
        self.mine_to(resume + nth - 2)
        self.refuse('a period one block early', CLAIM_REFUSED,
                    outs=[self.miner.transfer(name, per - 2 * COIN), schedule.fund_holder.transfer(name, 2 * COIN)],
                    severity='CRITICAL')
        self.mine()
        self.assert_height(resume + nth - 1)
        self.claim(schedule)
        self.assert_height(resume + nth)
        self.check(schedule.claimed == 3, 'HIGH', 'model claimed %d' % schedule.claimed)
        self.check_accrual(schedule, 'first period after the gap')

        self.log.info('A second gap, and a final extension to the maximum')
        self.mine(3 * nth)
        self.check_accrual(schedule, 'second gap')
        self.claim(schedule)
        self.check(schedule.claimed == 4, 'HIGH', 'model claimed %d' % schedule.claimed)
        self.commit(root, self.owner_tx(root, b'E', rvne_payload(name, 2 * per), 2 * COIN))
        schedule.extend(2 * per, self.height())
        self.mine(3 * nth)
        self.check_accrual(schedule, 'at the maximum')
        self.check(self.nodes[0].getmineableaccrual(name)['on_hold'] is False, 'HIGH', 'on hold at the maximum')
        self.claim(schedule)
        self.check_supply(schedule, 'all minted')
        self.check(schedule.minted() == 6 * per, 'HIGH', 'model minted %d' % schedule.minted())
        self.check(not self.has_schedule(name), 'HIGH', 'open at its maximum')

    def test_extension_before_run_out(self):
        self.log.info('An extension before the funded periods run out continues with no gap, and adds no accrual')
        per, nth = COIN, 4
        schedule = self.issue_schedule('NOGAP', 2 * per, per, nth, allow_ext=True, max_total=4 * per)
        root, name = schedule.root, schedule.name
        start = schedule.start
        self.mine_to(start + 2 * nth - 2)
        self.check_accrual(schedule, 'one period left')
        before = self.nodes[0].getmineableaccrual(name)
        self.commit(root, self.owner_tx(root, b'E', rvne_payload(name, per), COIN))
        self.assert_height(start + 2 * nth - 1)
        schedule.extend(per, self.height())
        self.check(self.nodes[0].getmineableaccrual(name)['matured_periods'] == before['matured_periods'], 'CRITICAL',
                   'the extension added to what was accruing')
        self.check_accrual(schedule, 'extended early')
        self.mine()
        self.check(schedule.matured(self.height()) == 2, 'HIGH', 'model')
        self.check_accrual(schedule, 'second period on the original clock')
        self.mine_to(start + 3 * nth - 1)
        self.check_accrual(schedule, 'before the third')
        self.mine()
        self.check(schedule.matured(self.height()) == 3, 'HIGH', 'model')
        self.check_accrual(schedule, 'third period on the original clock')

        self.log.info('Confirming in the block the last period matures is not a gap either')
        edge = self.issue_schedule('NOGAPEDGE', per, per, nth, allow_ext=True, max_total=2 * per)
        self.mine_to(edge.start + nth - 1)
        self.commit(edge.root, self.owner_tx(edge.root, b'E', rvne_payload(edge.name, per), COIN))
        self.assert_height(edge.start + nth)
        edge.extend(per, self.height())
        self.check_accrual(edge, 'extended at the boundary')
        self.mine_to(edge.start + 2 * nth - 1)
        self.check(edge.matured(self.height()) == 1, 'HIGH', 'model')
        self.check_accrual(edge, 'one block before')
        self.mine()
        self.check(edge.matured(self.height()) == 2, 'HIGH', 'model')
        self.check_accrual(edge, 'on the boundary')

    def test_reorg_across_gap_and_resume(self):
        self.log.info('A reorg across a gap and a resume restores maturity exactly, and a different fork gets its own')
        node, peer = self.nodes
        per, nth = 10 * COIN, 2
        schedule = self.issue_schedule('GAPREORG', 2 * per, per, nth, fund=COIN, allow_ext=True, max_total=8 * per)
        root, name = schedule.root, schedule.name
        self.mine_to(schedule.start + 2 * nth + 3)
        self.claim(schedule)
        in_gap = node.getmineableaccrual(name)
        anchor, total = schedule.anchor, schedule.total
        coin_in_gap = root.coin
        fork_point = self.height()

        ext = self.owner_tx(root, b'E', rvne_payload(name, 2 * per), 2 * COIN)
        self.commit(root, ext)
        resume_block = node.getbestblockhash()
        schedule.extend(2 * per, self.height())
        self.mine(nth + 1)
        self.claim(schedule)
        self.check_accrual(schedule, 'after resume')
        tip_state = node.getmineableaccrual(name)
        tip = node.getbestblockhash()
        self.check(schedule.claimed == 4, 'HIGH', 'model claimed %d' % schedule.claimed)
        self.check_supply(schedule, 'after resume')

        self.log.info('Back to the gap')
        node.invalidateblock(resume_block)
        self.assert_height(fork_point)
        self.check(node.getmineableaccrual(name) == in_gap, 'CRITICAL',
                   'rewound state %s, in the gap it was %s' % (node.getmineableaccrual(name), in_gap))

        self.log.info('And forward again to the same state')
        node.reconsiderblock(resume_block)
        assert_equal(node.getbestblockhash(), tip)
        self.check(node.getmineableaccrual(name) == tip_state, 'CRITICAL',
                   'replayed state %s, it was %s' % (node.getmineableaccrual(name), tip_state))

        self.log.info('A heavier fork that extends later pays from its own resume')
        node.invalidateblock(resume_block)
        schedule.anchor, schedule.total, schedule.claimed = anchor, total, 2
        self.check_accrual(schedule, 'rewound')
        # An empty block first: the extension, back in the mempool, confirms one block later than it did
        assert self.submit() is None
        node.generate(1)
        schedule.extend(2 * per, fork_point + 2)
        self.check_accrual(schedule, 'resumed a block later')
        node.generate(10)
        self.sync_blocks()
        for reader in self.nodes:
            self.check_accrual(schedule, 'on the fork', reader)
            self.check(self.supply(name, reader) == schedule.minted(), 'CRITICAL', 'supply on the fork')
        self.assert_coin(coin_in_gap)

    def test_classical_owner_refused(self):
        self.log.info('A classical owner token opens nothing, the same transaction passes after migration')
        node = self.nodes[0]
        root = self.classical_root
        new_owner = self.key_holder()
        self.fund_anchors(new_owner)
        name = '&' + root.name
        zero = rvnm_payload(root.name, 10 * COIN, COIN, 4, allow_ext=True, max_total=20 * COIN)
        funded = rvnm_payload(root.name, 10 * COIN, COIN, 4, fund=COIN // 4, units=2, allow_ext=True, max_total=20 * COIN)
        fund_holder = self.classical_fund_holder
        self.refuse_tx('classical token, no fund share', 'owner-not-protected',
                       self.owner_tx(root, b'M', zero, 500 * COIN, new_owner=new_owner), severity='CRITICAL')
        self.refuse_tx('classical token, with a fund share', 'owner-not-protected',
                       self.owner_tx(root, b'M', funded, 500 * COIN, new_owner=new_owner, prefix=fund_holder.prefix()),
                       severity='CRITICAL')
        self.check(not self.has_schedule(name), 'CRITICAL', 'a classical token opened a schedule')
        self.log.info('An extension: no schedule can exist under a classical token, so this reaches no further')
        self.refuse_tx('classical token, extending', 'reissue-unknown',
                       self.owner_tx(root, b'E', rvne_payload(name, COIN), COIN, new_owner=new_owner), severity='CRITICAL')

        self.log.info('Migrate in a separate transaction, and the same schedule goes through')
        fee = self.fee_coin(Decimal(1))
        raw = node.createrawtransaction(
            [{'txid': root.coin[0], 'vout': root.coin[1]}, {'txid': fee['txid'], 'vout': fee['vout']}],
            {new_owner.dest: {'transfer': {root.owner: 1}}, node.getnewaddress(): fee['amount'] - Decimal('0.1')})
        signed = node.signrawtransaction(raw)
        assert signed['complete'], signed
        self.commit(root, signed['hex'])
        root.holder = new_owner
        root.fund_holder = fund_holder
        self.commit(root, self.owner_tx(root, b'M', funded, 500 * COIN))
        schedule = Schedule(root, 10 * COIN, COIN, 4, COIN // 4, 2, self.height(), fund_holder, True, 20 * COIN)
        self.check_accrual(schedule, 'after migration')
        self.commit(root, self.owner_tx(root, b'E', rvne_payload(name, COIN), COIN))
        schedule.extend(COIN, self.height())
        self.check_accrual(schedule, 'extended after migration')

    def test_owner_forms(self):
        self.log.info('An owner token at each protected form opens and extends a schedule with a fund share')
        node = self.nodes[0]
        auth = self.new_root('OWNFORMAUTH')
        cases = [('KEY', self.key_holder(), None), ('SCRIPT', self.script_holder(), None)]
        for label, holder, _ in cases:
            root = self.new_root('OWNFORM' + label, holder)
            if holder.anchor:
                self.fund_anchors(holder)
            schedule = self.issue_schedule(root.name, 10 * COIN, COIN, 1, fund=COIN // 4, units=2, allow_ext=True,
                                           max_total=20 * COIN, root=root)
            self.check_accrual(schedule, label + ' issued')
            self.commit(root, self.owner_tx(root, b'E', rvne_payload(schedule.name, COIN), COIN))
            schedule.extend(COIN, self.height())
            self.check_accrual(schedule, label + ' extended')

        self.log.info('At a P2AH: authorized by its own owner token, under the normal rules')
        root = self.new_root('OWNFORMP2AH')
        vault = self.p2ah_holder(auth)
        anchor = self.anchor_coin(root.holder)
        fee = self.fee_coin(Decimal(1))
        signed = node.signrawtransaction(self.with_carrier(node.createrawtransaction(
            [{'txid': root.coin[0], 'vout': root.coin[1]}, {'txid': anchor['txid'], 'vout': anchor['vout']},
             {'txid': fee['txid'], 'vout': fee['vout']}],
            {vault.dest: {'transfer': {root.owner: 1}}, anchor['address']: anchor['amount'],
             node.getnewaddress(): fee['amount'] - Decimal('0.1')}), vault))
        assert signed['complete'], signed
        self.commit(root, signed['hex'])
        root.holder = vault

        payload = rvnm_payload(root.name, 10 * COIN, COIN, 1, fund=COIN // 4, units=2, allow_ext=True, max_total=20 * COIN)
        fund_holder = self.fund_holder_of(root)
        root.fund_holder = fund_holder
        self.log.info('Without its authorizing token the issue does not reach the schedule')
        prev = node.getrawtransaction(root.coin[0], True)['vout'][root.coin[1]]
        fee = self.fee_coin(Decimal(501))
        bare = from_hex(CTransaction(), node.createrawtransaction(
            [{'txid': root.coin[0], 'vout': root.coin[1]}, {'txid': fee['txid'], 'vout': fee['vout']}],
            {vault.dest: {'transfer': {root.owner: 1}}, BURN: Decimal(500),
             node.getnewaddress(): fee['amount'] - Decimal('500.1')}))
        bare.vout.append(CTxOut(0, self.schedule_script(fund_holder.prefix(), b'M', payload)))
        signed = node.signrawtransaction(bare.serialize_without_witness().hex(),
                                         [{'txid': root.coin[0], 'vout': root.coin[1], 'scriptPubKey': prev['scriptPubKey']['hex'],
                                           'amount': prev['value'], 'assetAuthPreimage': vault.preimage}])
        self.refuse_tx('P2AH owner token without its authority', 'assetauth', signed['hex'], severity='CRITICAL')

        tx_hex = self.owner_tx(root, b'M', payload, 500 * COIN, auth=auth)
        self.follow_auth(root, auth, tx_hex)
        self.mine()
        schedule = Schedule(root, 10 * COIN, COIN, 1, COIN // 4, 2, self.height(), fund_holder, True, 20 * COIN)
        self.check_accrual(schedule, 'P2AH issued')
        tx_hex = self.owner_tx(root, b'E', rvne_payload(schedule.name, COIN), COIN, auth=auth)
        self.follow_auth(root, auth, tx_hex)
        self.mine()
        schedule.extend(COIN, self.height())
        self.check_accrual(schedule, 'P2AH extended')
        self.claim(schedule)
        self.check_supply(schedule, 'P2AH owner')

    def follow_auth(self, root, auth, tx_hex):
        """Send a transaction moving a P2AH-held owner token with its authority, and follow both tokens."""
        node = self.nodes[0]
        node.sendrawtransaction(tx_hex)
        tx = node.decoderawtransaction(tx_hex)
        for out in tx['vout']:
            asset = out['scriptPubKey'].get('asset', {}).get('name')
            if asset == root.owner:
                root.coin = (tx['txid'], out['n'])
            if asset == auth.owner:
                auth.coin = (tx['txid'], out['n'])

    def test_fund_spent_with_owner_token(self):
        self.log.info('The fund is spent through spendassetauth with the owner token, and not without it')
        schedule = self.issue_schedule('FUNDSPEND', 100 * COIN, 10 * COIN, 1, fund=4 * COIN)
        self.mine(2)
        height = self.height() + 1
        due = schedule.fund_share(height)
        outs = self.claim_outs(schedule, height)
        self.accept(outs)
        schedule.claimed = schedule.matured(height)
        coin = self.coinbase_coin(self.nodes[0].getbestblockhash(), outs[-1])
        self.spend_fund_later = (schedule, due, coin)

    def test_extension_owner_at_script(self):
        self.log.info('The owner token at a PQ script: issue and extend')
        holder = self.script_holder()
        root = self.new_root('OWNSCRIPT', holder)
        schedule = self.issue_schedule('OWNSCRIPT', 10 * COIN, COIN, 1, allow_ext=True, max_total=20 * COIN, root=root)
        self.check_accrual(schedule, 'owner at script')
        self.commit(root, self.owner_tx(root, b'E', rvne_payload(schedule.name, 5 * COIN), 5 * COIN))
        schedule.extend(5 * COIN, self.height())
        self.check_accrual(schedule, 'extended by a script owner')
        self.claim(schedule)
        self.check_supply(schedule, 'script owner')
        # Without an anchor input the owner token alone can't move
        node = self.nodes[0]
        fee = self.fee_coin(Decimal(10))
        recipient_change = node.getnewaddress()
        tx = from_hex(CTransaction(), node.createrawtransaction(
            [{'txid': root.coin[0], 'vout': root.coin[1]}, {'txid': fee['txid'], 'vout': fee['vout']}],
            {holder.dest: {'transfer': {root.owner: 1}}, BURN: Decimal(5),
             recipient_change: fee['amount'] - Decimal('5.1')}))
        tx.vout.append(CTxOut(0, self.schedule_script(holder.prefix(), b'E', rvne_payload(schedule.name, 5 * COIN))))
        signed = node.signrawtransaction(tx.serialize_without_witness().hex())
        self.refuse_tx('script owner without its anchor', 'bad-pq-asset-anchor', signed['hex'], severity='CRITICAL')

    def test_extension_owner_at_p2ah(self):
        self.log.info('The owner token at a P2AH: extend through its authorizing owner token')
        node = self.nodes[0]
        auth = self.new_root('OWNAUTH')
        vault = self.p2ah_holder(auth)
        root = self.new_root('OWNVAULT')
        schedule = self.issue_schedule('OWNVAULT', 10 * COIN, COIN, 1, allow_ext=True, max_total=20 * COIN, root=root)
        # Move the owner token into the P2AH
        anchor = self.anchor_coin(root.holder)
        fee = self.fee_coin(Decimal(1))
        raw = node.createrawtransaction(
            [{'txid': root.coin[0], 'vout': root.coin[1]}, {'txid': anchor['txid'], 'vout': anchor['vout']},
             {'txid': fee['txid'], 'vout': fee['vout']}],
            {vault.dest: {'transfer': {root.owner: 1}}, anchor['address']: anchor['amount'],
             node.getnewaddress(): fee['amount'] - Decimal('0.1')})
        signed = node.signrawtransaction(self.with_carrier(raw, vault))
        assert signed['complete'], signed
        txid = node.sendrawtransaction(signed['hex'])
        root.coin = self.coins_of(txid, root.owner)[0]
        root.holder = vault
        self.mine()

        name = schedule.name
        self.log.info('Without the authorizing token the P2AH does not move')
        prev = node.getrawtransaction(root.coin[0], True)['vout'][root.coin[1]]
        fee = self.fee_coin(Decimal(10))
        bare = from_hex(CTransaction(), node.createrawtransaction(
            [{'txid': root.coin[0], 'vout': root.coin[1]}, {'txid': fee['txid'], 'vout': fee['vout']}],
            {vault.dest: {'transfer': {root.owner: 1}}, BURN: Decimal(5),
             node.getnewaddress(): fee['amount'] - Decimal('5.1')}))
        bare.vout.append(CTxOut(0, self.schedule_script(vault.prefix(), b'E', rvne_payload(name, 5 * COIN))))
        prevtxs = [{'txid': root.coin[0], 'vout': root.coin[1], 'scriptPubKey': prev['scriptPubKey']['hex'],
                    'amount': prev['value'], 'assetAuthPreimage': vault.preimage}]
        signed = node.signrawtransaction(bare.serialize_without_witness().hex(), prevtxs)
        self.log.info('Signing without the authority: complete=%s %s', signed['complete'], signed.get('errors'))
        self.refuse_tx('P2AH owner token moving without its authority', 'assetauth', signed['hex'], severity='CRITICAL')

        self.log.info('With it, the extension goes through')
        ext = self.owner_tx(root, b'E', rvne_payload(name, 5 * COIN), 5 * COIN, auth=auth)
        node.sendrawtransaction(ext)
        tx = node.decoderawtransaction(ext)
        for out in tx['vout']:
            asset = out['scriptPubKey'].get('asset', {}).get('name')
            if asset == root.owner:
                root.coin = (tx['txid'], out['n'])
            if asset == auth.owner:
                auth.coin = (tx['txid'], out['n'])
        self.mine()
        schedule.extend(5 * COIN, self.height())
        self.check_accrual(schedule, 'extended by a P2AH owner')
        self.claim(schedule)
        self.check_supply(schedule, 'P2AH owner')

    def test_extension_of_completed_schedule(self):
        self.log.info('A completed schedule stays extendable up to its maximum, and pays only from then on')
        schedule = self.issue_schedule('EXTDONE', 2 * COIN, COIN, 1, allow_ext=True, max_total=10 * COIN)
        root = schedule.root
        self.mine(3)
        self.claim(schedule)
        self.check(self.has_schedule(schedule.name), 'HIGH', 'an extendable schedule closed on completing')
        self.check_accrual(schedule, 'completed')
        self.mine(5)
        self.check_accrual(schedule, 'completed, later')
        self.refuse('a claim with nothing funded', CLAIM_REFUSED, outs=[self.miner.transfer(schedule.name, COIN)], severity='CRITICAL')
        self.refuse_tx('issuing it again', 'schedule-exists',
                       self.owner_tx(root, b'M', rvnm_payload(root.name, COIN, COIN, 1), 500 * COIN), severity='CRITICAL')
        self.commit(root, self.owner_tx(root, b'E', rvne_payload(schedule.name, COIN), COIN))
        schedule.extend(COIN, self.height())
        self.check_accrual(schedule, 'reopened')
        self.claim(schedule)
        self.check(schedule.claimed == 3, 'HIGH', 'model claimed %d' % schedule.claimed)
        self.check_supply(schedule, 'reopened')

        self.log.info('Completed at the maximum, and completed without extensions, both close')
        fixed = self.issue_schedule('EXTDONEFIX', COIN, COIN, 1)
        full = self.issue_schedule('EXTDONEFUL', COIN, COIN, 1, allow_ext=True, max_total=COIN)
        self.mine()
        self.accept(self.claim_outs(fixed) + self.claim_outs(full))
        for closed in (fixed, full):
            self.check(not self.has_schedule(closed.name), 'HIGH', '%s stayed open' % closed.name)
            self.refuse_tx('extending ' + closed.name, 'reissue-unknown',
                           self.owner_tx(closed.root, b'E', rvne_payload(closed.name, COIN), COIN), severity='MEDIUM')

    # ---------------- mempool ----------------

    def test_mempool_pending_issue(self):
        self.log.info('Two pending operations on a schedule would invalidate a block: only the first is taken')
        node = self.nodes[0]
        root = self.new_root('PENDISSUE')
        first = self.owner_tx(root, b'M', rvnm_payload(root.name, 10 * COIN, COIN, 1, allow_ext=True, max_total=20 * COIN), 500 * COIN)
        self.commit(root, first, mine=False)
        chained = self.owner_tx(root, b'M', rvnm_payload(root.name, 10 * COIN, COIN, 1), 500 * COIN)
        try:
            node.sendrawtransaction(chained)
            self.bug('HIGH', 'a second pending issue on one root entered the mempool')
        except JSONRPCException as e:
            self.check('mineable-chaining-not-allowed' in e.error['message'], 'LOW', 'said %s' % e.error['message'])
        ext = self.owner_tx(root, b'E', rvne_payload('&' + root.name, COIN), COIN)
        try:
            node.sendrawtransaction(ext)
            self.bug('HIGH', 'an extension of a pending issue entered the mempool')
        except JSONRPCException as e:
            self.check('chaining-not-allowed' in e.error['message'] or 'reissue-unknown' in e.error['message'],
                       'LOW', 'said %s' % e.error['message'])
        before = self.height()
        self.mine()
        self.assert_height(before + 1)
        schedule = Schedule(root, 10 * COIN, COIN, 1, 0, 0, self.height(), root.holder, True, 20 * COIN)
        self.check_accrual(schedule, 'mined')
        self.check(not node.getrawmempool(), 'MEDIUM', 'mempool not empty: %s' % node.getrawmempool())
        # Control: once confirmed, the extension is valid
        self.commit(root, self.owner_tx(root, b'E', rvne_payload('&' + root.name, COIN), COIN))
        schedule.extend(COIN, self.height())
        self.check_accrual(schedule, 'extended after confirmation')

    def test_mempool_pending_extension(self):
        self.log.info('Extensions that exceed the cap together: the second is held back, the block stays valid')
        node = self.nodes[0]
        schedule = self.issue_schedule('PENDEXT', 10 * COIN, COIN, 1, allow_ext=True, max_total=15 * COIN)
        root, name = schedule.root, schedule.name
        self.commit(root, self.owner_tx(root, b'E', rvne_payload(name, 3 * COIN), 3 * COIN), mine=False)
        second = self.owner_tx(root, b'E', rvne_payload(name, 3 * COIN), 3 * COIN)
        try:
            node.sendrawtransaction(second)
            self.bug('HIGH', 'a second pending extension entered the mempool')
        except JSONRPCException as e:
            self.check('chaining-not-allowed' in e.error['message'], 'LOW', 'said %s' % e.error['message'])
        self.mine()
        schedule.extend(3 * COIN, self.height())
        self.check_accrual(schedule, 'first extension')
        self.check(not node.getrawmempool(), 'MEDIUM', 'mempool not empty')
        # A claim in the same block as an extension goes first and uses the old state
        third = self.owner_tx(root, b'E', rvne_payload(name, COIN), COIN)
        height = self.height() + 1
        self.accept(self.claim_outs(schedule, height), [from_hex(CTransaction(), third)])
        schedule.claimed = schedule.matured(height)
        schedule.extend(COIN, self.height())
        self.follow(root, third)
        self.check_accrual(schedule, 'claim and extension in one block')

    def test_mempool_conflict_clears_pending(self):
        self.log.info('A pending extension dropped by a conflicting block must not block the next one')
        node = self.nodes[0]
        schedule = self.issue_schedule('PENDCONFLICT', 10 * COIN, COIN, 1, allow_ext=True, max_total=30 * COIN)
        root, name = schedule.root, schedule.name
        pending = self.owner_tx(root, b'E', rvne_payload(name, COIN), COIN)
        conflict = self.owner_tx(root, b'E', rvne_payload(name, 2 * COIN), 2 * COIN)
        pending_id = node.sendrawtransaction(pending)
        self.accept(txs=[from_hex(CTransaction(), conflict)])
        self.follow(root, conflict)
        schedule.extend(2 * COIN, self.height())
        self.check(pending_id not in node.getrawmempool(), 'HIGH', 'the conflicted extension stayed in the mempool')
        self.check_accrual(schedule, 'conflict mined')
        follow_up = self.owner_tx(root, b'E', rvne_payload(name, COIN), COIN)
        try:
            self.commit(root, follow_up)
            schedule.extend(COIN, self.height())
            self.check_accrual(schedule, 'after conflict')
        except JSONRPCException as e:
            self.bug('MEDIUM', 'after a conflicted pending extension the schedule stays locked in the mempool: %s' % e.error['message'])

    def test_mempool_pending_with_root_reissue(self):
        self.log.info('A pending ordinary reissue of the root and a pending extension chain through one owner token')
        node = self.nodes[0]
        schedule = self.issue_schedule('PENDROOT', 10 * COIN, COIN, 1, allow_ext=True, max_total=30 * COIN)
        root, name = schedule.root, schedule.name
        # The wallet's reissue spends the owner token and chooses its own destinations
        self.anchor_coin(root.holder)
        txid = node.reissue(root.name, 5, root.holder.dest)[0]
        root.coin = self.coins_of(txid, root.owner)[0]
        ext = self.owner_tx(root, b'E', rvne_payload(name, COIN), COIN)
        ext_id = node.sendrawtransaction(ext)
        root.coin = self.coins_of(ext_id, root.owner)[0]
        before = self.height()
        self.mine()
        self.assert_height(before + 1)
        self.check(ext_id not in node.getrawmempool() and txid not in node.getrawmempool(), 'HIGH', 'the pending pair did not confirm')
        schedule.extend(COIN, self.height())
        self.check_accrual(schedule, 'after pending pair')

    def test_mempool_pending_across_reorg(self):
        self.log.info('An extension put back in the mempool by a reorg keeps the one-pending rule')
        node = self.nodes[0]
        schedule = self.issue_schedule('PENDREORG', 10 * COIN, COIN, 1, allow_ext=True, max_total=14 * COIN)
        root, name = schedule.root, schedule.name
        first_hex = self.owner_tx(root, b'E', rvne_payload(name, 3 * COIN), 3 * COIN)
        first_id = self.commit(root, first_hex)
        block = node.getbestblockhash()
        node.invalidateblock(block)
        in_mempool = first_id in node.getrawmempool()
        self.check(in_mempool, 'MEDIUM', 'the extension did not return to the mempool after the reorg')
        self.check_accrual(schedule, 'extension rewound')
        # A second one, which together would pass the cap, chains through the first
        second = self.owner_tx(root, b'E', rvne_payload(name, 3 * COIN), 3 * COIN)
        try:
            node.sendrawtransaction(second)
            if in_mempool:
                self.bug('HIGH', 'a second extension entered the mempool next to one that a reorg returned')
        except JSONRPCException as e:
            self.check('chaining-not-allowed' in e.error['message'], 'LOW', 'said %s' % e.error['message'])
        before = self.height()
        node.generate(1)
        self.assert_height(before + 1)
        node.generate(3)
        self.sync_blocks()
        if in_mempool:
            schedule.extend(3 * COIN, self.height())
        self.check_accrual(schedule, 'mined after reorg')

    def test_mempool_pending_across_restart(self):
        self.log.info('A restart keeps the pending operation and its rule')
        node = self.nodes[0]
        schedule = self.issue_schedule('PENDBOOT', 10 * COIN, COIN, 1, allow_ext=True, max_total=14 * COIN)
        root, name = schedule.root, schedule.name
        txid = self.commit(root, self.owner_tx(root, b'E', rvne_payload(name, 3 * COIN), 3 * COIN), mine=False)
        second = self.owner_tx(root, b'E', rvne_payload(name, 3 * COIN), 3 * COIN)
        self.restart_node(0, ARGS)
        connect_nodes_bi(self.nodes, 0, 1)
        node = self.nodes[0]
        if txid in node.getrawmempool():
            try:
                node.sendrawtransaction(second)
                self.bug('HIGH', 'after a restart a second pending extension entered the mempool')
            except JSONRPCException as e:
                self.check('chaining-not-allowed' in e.error['message'], 'LOW', 'said %s' % e.error['message'])
        else:
            self.log.info('The pending extension did not survive the restart')
        before = self.height()
        node.generate(1)
        self.assert_height(before + 1)
        self.sync_blocks()
        schedule.extend(3 * COIN, self.height())
        self.check_accrual(schedule, 'after restart')

    def test_block_only_paths(self):
        self.log.info('Rules only a block can reach')
        node = self.nodes[0]

        self.log.info('Issue and extend in one block, in order')
        root = self.new_root('BLOCKPAIR')
        self.fund_anchors(root.holder)
        issue = self.owner_tx(root, b'M', rvnm_payload(root.name, 10 * COIN, COIN, 1, allow_ext=True, max_total=15 * COIN), 500 * COIN)
        self.follow(root, issue)
        issue_tx = from_hex(CTransaction(), issue)
        issue_txid = node.decoderawtransaction(issue)['txid']
        ext = self.block_ext(root, issue_txid, 3 * COIN)
        ext_tx = from_hex(CTransaction(), ext)
        self.refuse('the extension before its issue', 'bad-txns-inputs-missingorspent', txs=[ext_tx, issue_tx], severity='CRITICAL')
        self.follow(root, ext)
        self.accept(txs=[issue_tx, ext_tx])
        schedule = Schedule(root, 13 * COIN, COIN, 1, 0, 0, self.height(), root.holder, True, 15 * COIN)
        self.check_accrual(schedule, 'issue and extension in one block')

        self.log.info('Two extensions in one block count against the cap together')
        first = self.owner_tx(root, b'E', rvne_payload(schedule.name, COIN), COIN)
        first_id = node.decoderawtransaction(first)['txid']
        self.follow(root, first)
        over = self.block_ext(root, first_id, 2 * COIN)
        self.refuse('two extensions over the cap together', 'reissue-cap',
                    txs=[from_hex(CTransaction(), first), from_hex(CTransaction(), over)], severity='CRITICAL')
        self.check_accrual(schedule, 'over the cap refused')
        within = self.block_ext(root, first_id, COIN)
        self.follow(root, within)
        self.accept(txs=[from_hex(CTransaction(), first), from_hex(CTransaction(), within)])
        schedule.extend(2 * COIN, self.height())
        self.check_accrual(schedule, 'two extensions at the cap')

        self.log.info('Issue and claim of the same schedule in one block')
        root = self.new_root('BLOCKCLAIM')
        issue = self.owner_tx(root, b'M', rvnm_payload(root.name, 10 * COIN, COIN, 1), 500 * COIN)
        self.refuse('a claim in the issue block', CLAIM_REFUSED, outs=[self.miner.transfer('&' + root.name, COIN)],
                    txs=[from_hex(CTransaction(), issue)], severity='CRITICAL')
        self.follow(root, issue)
        self.accept(txs=[from_hex(CTransaction(), issue)])
        schedule = Schedule(root, 10 * COIN, COIN, 1, 0, 0, self.height(), root.holder)
        self.check_accrual(schedule, 'issue alone')

        self.log.info('Two issues of a root in one block')
        root = self.new_root('BLOCKTWO')
        self.fund_anchors(root.holder)
        first = self.owner_tx(root, b'M', rvnm_payload(root.name, 10 * COIN, COIN, 1), 500 * COIN)
        first_id = node.decoderawtransaction(first)['txid']
        self.follow(root, first)
        second = self.block_issue(root, first_id)
        self.refuse('two issues of one root in a block', 'schedule-exists',
                    txs=[from_hex(CTransaction(), first), from_hex(CTransaction(), second)], severity='CRITICAL')
        self.accept(txs=[from_hex(CTransaction(), first)])

    def block_ext(self, root, parent_txid, add):
        return self.chained_tx(root, parent_txid, b'E', rvne_payload('&' + root.name, add), add)

    def block_issue(self, root, parent_txid):
        return self.chained_tx(root, parent_txid, b'M', rvnm_payload(root.name, 10 * COIN, COIN, 1), 500 * COIN)

    def chained_tx(self, root, parent_txid, marker, payload, burn):
        """Build on the owner token of an unconfirmed parent: the parent is passed to the signer by hand."""
        node = self.nodes[0]
        holder = root.holder
        anchor = self.other_anchor(holder)
        fee = self.fee_coin(to_coin(burn) + 1)
        outputs = {holder.dest: {'transfer': {root.owner: 1}}, anchor['address']: anchor['amount'],
                   BURN: to_coin(burn), node.getnewaddress(): fee['amount'] - to_coin(burn) - Decimal('0.1')}
        tx = from_hex(CTransaction(), node.createrawtransaction(
            [{'txid': root.coin[0], 'vout': root.coin[1]}, {'txid': anchor['txid'], 'vout': anchor['vout']},
             {'txid': fee['txid'], 'vout': fee['vout']}], outputs))
        tx.vout.append(CTxOut(0, self.schedule_script(holder.prefix(), marker, payload)))
        parent_script = holder.transfer(root.owner, COIN)
        signed = node.signrawtransaction(
            tx.serialize_without_witness().hex(),
            [{'txid': root.coin[0], 'vout': root.coin[1], 'scriptPubKey': parent_script.hex(), 'amount': 0}])
        assert signed['complete'], signed
        assert parent_txid == root.coin[0], 'the owner token does not follow the parent'
        return signed['hex']

    # ---------------- what happens to the coins afterwards ----------------

    def test_claimed_coins_mature(self):
        self.log.info('Claimed coins are coinbase outputs: spendable at exactly 100 confirmations')
        node = self.nodes[0]
        holder = self.key_holder()
        schedule = self.issue_schedule('MATURECOIN', 100 * COIN, 10 * COIN, 1)
        self.mine()
        height = self.height() + 1
        amount = schedule.miner_share(height)
        out = holder.transfer(schedule.name, amount)
        self.accept([out])
        schedule.claimed = schedule.matured(height)
        coin = self.coinbase_coin(node.getbestblockhash(), out)
        recipient = self.key_holder()
        self.anchor_coin(holder)
        try:
            self.move_coin(coin, holder, schedule.name, amount, recipient)
            self.bug('CRITICAL', 'a claimed coin moved with one confirmation')
        except JSONRPCException as e:
            self.check('premature-spend' in e.error['message'], 'LOW', 'said %s' % e.error['message'])
        self.mine_to(height + 98)
        try:
            self.move_coin(coin, holder, schedule.name, amount, recipient)
            self.bug('CRITICAL', 'a claimed coin moved one block before it matured')
        except JSONRPCException as e:
            self.check('premature-spend' in e.error['message'], 'LOW', 'said %s' % e.error['message'])
        self.mine()
        txid = self.move_coin(coin, holder, schedule.name, amount, recipient)
        self.mine()
        self.check(txid not in node.getrawmempool(), 'HIGH', 'the matured claim did not confirm')
        held = to_sat(node.listaddressesbyasset(schedule.name).get(recipient.dest.split('|')[0], 0))
        self.check(held == amount, 'HIGH', 'recipient holds %d of %d' % (held, amount))
        self.check_supply(schedule, 'after moving')
        balance = node.listmyassets(schedule.name)
        self.check(to_sat(balance.get(schedule.name, 0)) >= amount, 'MEDIUM', 'the wallet does not list the claim: %s' % balance)
        self.check_accrual(schedule, 'moving coins changes no accrual')

        self.log.info('Coins from the earlier cases, all now mature')
        self.mine(2)
        self.spend_fund_through_rpc()
        for label, coin, source, name, amount, auth in self.after_maturity:
            recipient = self.key_holder()
            try:
                if label.startswith('FRACTIONAL'):
                    txid = self.move_exact(coin, source, name, amount, recipient)
                else:
                    txid = self.move_coin(coin, source, name, amount, recipient, auth)
                self.mine()
                confirmed = self.nodes[0].getrawtransaction(txid, True).get('confirmations', 0) > 0
                self.check(confirmed, 'HIGH', '%s: did not confirm' % label)
                if label.startswith('INFLATED'):
                    self.bug('CRITICAL', 'an inflated coin of %s moved: %s to a new holder, more than the schedule\'s whole cap' %
                             (name, to_coin(amount)))
                elif label.startswith('FRACTIONAL') or label.startswith('STRANDED'):
                    self.log.info('%s: the coin moved after all', label)
                else:
                    self.log.info('%s: moved', label)
            except (JSONRPCException, AssertionError) as e:
                reason = e.error['message'] if isinstance(e, JSONRPCException) else str(e)
                if label.startswith('INFLATED'):
                    self.log.info('%s: refused: %s', label, reason)
                elif label.startswith('FRACTIONAL'):
                    self.bug('HIGH', '%s: a coin of %s %s cannot move alone: %s' % (label, to_coin(amount), name, reason))
                elif label.startswith('STRANDED'):
                    self.bug('HIGH', '%s: the fund owner cannot spend %s %s: %s' % (label, to_coin(amount), name, reason))
                else:
                    self.bug('HIGH', '%s: refused: %s' % (label, reason))

    def spend_fund_through_rpc(self):
        """The fund of test_fund_spent_with_owner_token, which has matured by now."""
        node = self.nodes[0]
        schedule, due, coin = self.spend_fund_later
        root, holder = schedule.root, schedule.fund_holder
        recipient = self.key_holder()
        amount = to_coin(due)
        self.log.info('A raw spend of the fund coin without the owner token is refused')
        prev = node.getrawtransaction(coin[0], True)['vout'][coin[1]]
        fee = self.fee_coin(Decimal(1))
        raw = node.createrawtransaction(
            [{'txid': coin[0], 'vout': coin[1]}, {'txid': fee['txid'], 'vout': fee['vout']}],
            {recipient.dest: {'transfer': {schedule.name: float(amount)}},
             node.getnewaddress(): fee['amount'] - Decimal('0.1')})
        signed = node.signrawtransaction(raw, [{'txid': coin[0], 'vout': coin[1], 'scriptPubKey': prev['scriptPubKey']['hex'],
                                                'amount': prev['value'], 'assetAuthPreimage': holder.preimage}])
        self.refuse_tx('fund coin without the owner token', 'assetauth', signed['hex'], severity='CRITICAL')
        self.log.info('Without an anchor for the owner token the wallet can\'t authorize it')
        for coin in node.listunspent(0, 9999999, [root.holder.anchor]):
            node.lockunspent(False, [{'txid': coin['txid'], 'vout': coin['vout']}])
        try:
            node.spendassetauth(holder.dest, {recipient.dest: {'transfer': {schedule.name: amount}}})
            self.bug('CRITICAL', 'spendassetauth moved the fund without an authorized owner token')
        except JSONRPCException as e:
            self.check('cannot authorize' in e.error['message'], 'LOW', 'said %s' % e.error['message'])
        node.lockunspent(True)
        self.fund_anchors(root.holder)
        result = node.spendassetauth(holder.dest, {recipient.dest: {'transfer': {schedule.name: amount}}})
        self.mine()
        held = to_sat(node.listaddressesbyasset(schedule.name).get(recipient.dest.split('|')[0], 0))
        self.check(held == due, 'CRITICAL', 'the fund\'s recipient holds %d of %d, result %s' % (held, due, result))
        self.check_supply(schedule, 'fund moved')

    def test_wrapped_block_stops_reorg(self):
        """Last, as it can take node 0 down. A competing chain arrives after node 0 connected a wrapped block."""
        self.log.info('=== test_wrapped_block_stops_reorg')
        node, peer = self.nodes
        schedule = self.issue_schedule('WRAPFORK', 100 * COIN, 10 * COIN, 1, fund=4 * COIN)
        owner = schedule.fund_holder
        self.mine()
        disconnect_nodes(node, 1)
        disconnect_nodes(peer, 0)
        height = self.height() + 1
        huge = owner.transfer(schedule.name, INT64_MAX)
        result = self.submit(outs=[self.miner.transfer(schedule.name, schedule.miner_share(height)), huge, huge,
                                   owner.transfer(schedule.name, schedule.fund_share(height) + 2)])
        if result is not None:
            self.log.info('The wrapped block was refused (%s), nothing more to see', result)
            connect_nodes_bi(self.nodes, 0, 1)
            self.ran.append('test_wrapped_block_stops_reorg')
            return
        stuck_at = node.getbestblockhash()
        fork_tip = peer.generate(3)[-1]
        connect_nodes_bi(self.nodes, 0, 1)
        deadline = time.time() + 40
        followed, alive = False, True
        while time.time() < deadline and not followed:
            try:
                followed = node.getbestblockhash() == fork_tip
            except (OSError, JSONRPCException, AssertionError):
                alive = False
                break
            time.sleep(1)
        if followed:
            self.log.info('Node 0 followed the heavier chain')
        elif alive:
            self.bug('CRITICAL', 'one miner can split the network: node 0 with -assetindex keeps the wrapped block %s and '
                     'refuses a heavier chain ending in %s' % (stuck_at, fork_tip))
        else:
            self.bug('CRITICAL', 'one miner can stop nodes: node 0 with -assetindex shut down when a heavier chain arrived, '
                     'because the block with the wrapped fund outputs cannot be disconnected')
            node.process.wait()
            node.process, node.running, node.rpc_connected = None, False, False
            try:
                self.start_node(0, ARGS)
                self.log.info('After the restart node 0 is at %s, the fork is at %s',
                              self.nodes[0].getbestblockhash(), fork_tip)
            except AssertionError as e:
                self.bug('CRITICAL', 'node 0 does not start again after that: %s' % e)
                self.nodes[0].process, self.nodes[0].running = None, False
        self.ran.append('test_wrapped_block_stops_reorg')

    def test_restart_and_reindex(self):
        self.log.info('Schedules are the same after a restart, a reindex and a chainstate reindex')
        node = self.nodes[0]
        extended = self.issue_schedule('BOOTEXT', 20 * COIN, COIN, 2, fund=COIN // 4, units=2, allow_ext=True, max_total=40 * COIN)
        self.commit(extended.root, self.owner_tx(extended.root, b'E', rvne_payload(extended.name, 5 * COIN), 5 * COIN))
        extended.extend(5 * COIN, self.height())
        self.mine(3)
        self.claim(extended)
        finished = self.issue_schedule('BOOTDONE', 2 * COIN, COIN, 1)
        self.mine(3)
        self.claim(finished)
        waiting = self.issue_schedule('BOOTWAIT', 20 * COIN, 2 * COIN, 3)
        on_hold = self.issue_schedule('BOOTHOLD', 2 * COIN, COIN, 1, allow_ext=True, max_total=8 * COIN)
        resumed = self.issue_schedule('BOOTRESUME', 2 * COIN, COIN, 3, fund=COIN // 4, units=2, allow_ext=True, max_total=8 * COIN)
        self.mine(10)
        self.commit(resumed.root, self.owner_tx(resumed.root, b'E', rvne_payload(resumed.name, COIN), COIN))
        resumed.extend(COIN, self.height())
        self.mine(4)
        reorged = self.nodes[0].getbestblockhash()
        self.undo_block(reorged)
        self.mine(2)
        tip = self.height()
        best = node.getbestblockhash()

        def check_all(index, label):
            reader = self.nodes[index]
            assert_equal(reader.getbestblockhash(), best)
            self.check_accrual(extended, label + ' extended', reader)
            self.check_accrual(waiting, label + ' waiting', reader)
            self.check_accrual(on_hold, label + ' on hold', reader)
            self.check_accrual(resumed, label + ' resumed', reader)
            try:
                result = reader.getmineableaccrual(finished.name)
                self.bug('CRITICAL', '%s: the finished schedule is active again: %s' % (label, result))
            except JSONRPCException as e:
                assert 'no active mineable schedule' in e.error['message'], e.error['message']
            for schedule in (extended, finished, waiting, on_hold, resumed):
                self.check(self.supply(schedule.name, reader) == schedule.minted(), 'CRITICAL', '%s %s: supply %d, minted %d' %
                           (label, schedule.name, self.supply(schedule.name, reader), schedule.minted()))

        check_all(0, 'before')
        self.restart_node(1, ARGS)
        connect_nodes_bi(self.nodes, 0, 1)
        self.sync_blocks()
        check_all(1, 'restart')

        for flag in ('-reindex', '-reindex-chainstate'):
            self.restart_node(1, ARGS + [flag])
            wait_until(lambda: self.nodes[1].getblockcount() == tip, err_msg='reindex of node 1', timeout=300)
            connect_nodes_bi(self.nodes, 0, 1)
            self.sync_blocks()
            check_all(1, flag)
            self.check(self.nodes[1].verifychain(4, 40), 'HIGH', 'verifychain fails after ' + flag)

        self.log.info('A claim on top still agrees between the nodes')
        self.claim(extended)
        self.check_accrual(extended, 'claim after reindex', self.nodes[1])
        self.check(self.nodes[0].verifychain(4, 40), 'HIGH', 'verifychain fails on the original node')


if __name__ == '__main__':
    MineableRulesTest().main()
