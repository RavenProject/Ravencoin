#!/usr/bin/env python3
# Copyright (c) 2026 The Raven Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.

"""Randomized stateful test of RIP-25 assets against a Python model.

A seeded generator runs random wallet operations across three nodes: holders of
every kind (PQ key, owned and shared script, CLTV script, P2AH), issuance of every
asset type, transfers, reissues, tags, freezes, funding of PQ addresses, pins
(hand-built transactions pay their own; a pin moves only with its batch), ordinary sends,
spendassetauth chains, refused operations, reorgs and restarts.

Three independent views are compared after every block:
- the model: what each operation should have done, from the docs;
- a block scanner: UTXOs and asset coins rebuilt from `getblock <hash> 2` and the
  raw script bytes, with no use of the node's asset state;
- the node's own RPC answers, on every node.

Every failure records the seed and the operation log. Failures are gathered and
raised together at the end, so one finding doesn't hide the next. Replay with
`--seed=N --operations=M`. Decisions come from the seed and the model, so a replay
takes the same path as long as the wallet picks the same coins. Keys and txids
differ on every run.
"""

from collections import OrderedDict, defaultdict
from decimal import Decimal
import hashlib
from test_framework.ripemd160 import ripemd160 as _ripemd160
import os
import random
import re
import time

from test_framework.authproxy import JSONRPCException
from test_framework.test_framework import RavenTestFramework
from test_framework.util import connect_nodes_bi

BASE_ARGS = ['-assetindex', '-fallbackfee=0.0001', '-whitelist=127.0.0.1', '-debug=0',
             '-vbparams=pq_assets:0:999999999999']

ASSET_OPCODE = 0xc0
OP_DROP = 0x75
OP_CHECKSIG = 0xac
OP_CLTV = 0xb1
RAW_FEE = Decimal('0.5')
ANCHOR = Decimal('2')
PIN = Decimal('0.00000001')
BIG_PIN = Decimal('1.2')
ONE = Decimal(1)

FROZEN_REASON = 'bad-txns-restricted-asset-transfer-from-frozen-address'
VERIFIER_REASON = 'bad-txns-null-verifier-address-failed-verification'
# Native witness version of each protected form
NATIVE_PREFIX = {2: '5220', 3: '5320', 4: '5420'}
HELD_PREFIX = {2: '5151', 3: '5153', 4: '5154'}


def hash160(data):
    return _ripemd160(hashlib.sha256(data).digest())


def base58_decode(text):
    alphabet = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz'
    value = 0
    for ch in text:
        value = value * 58 + alphabet.index(ch)
    return value.to_bytes(25, 'big')


def push(data):
    size = len(data)
    if size < 0x4c:
        return bytes([size]) + data
    if size <= 0xff:
        return bytes([0x4c, size]) + data
    return bytes([0x4d]) + size.to_bytes(2, 'little') + data


def script_number(value):
    if 1 <= value <= 16:
        return bytes([0x50 + value])
    data = bytearray()
    while value:
        data.append(value & 0xff)
        value >>= 8
    if data[-1] & 0x80:
        data.append(0)
    return push(bytes(data))


def cltv_script(lock, pubkey_hex):
    return (script_number(lock) + bytes([OP_CLTV, OP_DROP]) + push(bytes.fromhex(pubkey_hex)) +
            bytes([OP_CHECKSIG])).hex()


def num(value):
    """Raw transaction asset amounts have to be JSON numbers."""
    return int(value) if value == value.to_integral_value() else float(value)


def amount_of(sat):
    return Decimal(sat) / Decimal(100000000)


def describe_difference(old, new, prefix=''):
    """Only the parts of two nested values that differ."""
    if isinstance(old, dict) and isinstance(new, dict):
        parts = []
        for key in sorted(set(old) | set(new), key=str):
            if old.get(key) != new.get(key):
                parts.append(describe_difference(old.get(key), new.get(key), '%s%s/' % (prefix, key)))
        return '; '.join(parts)
    return '%s %s -> %s' % (prefix, str(old)[:300], str(new)[:300])


class Coin:
    __slots__ = ('txid', 'n', 'value', 'hex', 'height', 'coinbase', 'addr',
                 'name', 'amount', 'kind', 'version', 'program', 'holder_id', 'pinned')

    def __init__(self, txid, n, value, spk_hex, height, coinbase, addr):
        self.txid, self.n, self.value, self.hex = txid, n, value, spk_hex
        self.height, self.coinbase, self.addr = height, coinbase, addr
        self.name = self.amount = self.kind = self.program = self.holder_id = None
        self.version = 0
        self.pinned = False  # an asset at a v2/v3 program, paid there with its pin after activation

    @property
    def outpoint(self):
        return (self.txid, self.n)


def parse_asset_script(spk):
    """Decode an asset script from its bytes, with no help from the node.

    Returns (version, holder_id, kind, name, amount, program), version 0 for the
    classical form, or None if this isn't an asset script. Raises ValueError on a
    malformed one.
    """
    if len(spk) <= 31 or spk[25] != ASSET_OPCODE or b'rvn' not in (spk[27:30], spk[28:31]):
        return None
    if spk[:2] == b'\x76\xa9' and spk[2] == 20 and spk[23:25] == b'\x88\xac':
        version = 0
    elif spk[0] == 0x51 and spk[1] in (0x51, 0x53, 0x54) and spk[2] == 20 and spk[23:25] == b'\x75\x75':
        version = {0x51: 2, 0x53: 3, 0x54: 4}[spk[1]]
    else:
        raise ValueError('unknown prefix ' + spk[:25].hex())
    holder_id = spk[3:23]
    if spk[26] == 0x4c:
        start, size = 28, spk[27]
    else:
        start, size = 27, spk[26]
    payload = spk[start:start + size]
    tail = spk[start + size:]
    if len(payload) != size or payload[:3] != b'rvn':
        raise ValueError('bad payload')
    kind = chr(payload[3])
    name_size = payload[4]
    if name_size >= 253:
        raise ValueError('oversized name')
    name = payload[5:5 + name_size].decode()
    if kind == 'o':
        amount = ONE
    elif kind in 'qtr':
        amount = amount_of(int.from_bytes(payload[5 + name_size:13 + name_size], 'little'))
    else:
        raise ValueError('unknown type ' + kind)
    program = None
    if version:
        if len(tail) != 32:
            raise ValueError('protected output needs a trailing 32-byte program, tail %s' % tail.hex())
        program = tail.hex()
    elif tail not in (b'\x75', b''):
        # A classical form can also carry the tag, which this test doesn't create
        raise ValueError('classical tail ' + tail.hex())
    return version, holder_id, kind, name, amount, program


class Scanner:
    """The chain state as rebuilt from full blocks, undoable for reorgs."""

    def __init__(self, test):
        self.test = test
        self.hashes = []
        self.undo = []
        self.utxo = {}
        self.assets = {}
        self.txids = {}
        # (txid, version, program) -> (pin output index, frozenset of unspent batch output indexes), as
        # src/consensus/pqanchorbind.cpp keeps it: each transaction paying assets to a PQ program pins them
        # with its first RVN output there; the pin is free once its whole batch is spent
        self.batches = {}

    def sync(self, node):
        count = node.getblockcount()
        # Roll back to the fork point
        while self.hashes:
            height = len(self.hashes)
            if height <= count and node.getblockhash(height) == self.hashes[-1]:
                break
            self.disconnect()
        for height in range(len(self.hashes) + 1, count + 1):
            self.connect(node.getblock(node.getblockhash(height), 2), height)

    def add(self, coin):
        self.utxo[coin.outpoint] = coin
        if coin.name is not None:
            self.assets[coin.outpoint] = coin

    def remove(self, outpoint):
        coin = self.utxo.pop(outpoint)
        self.assets.pop(outpoint, None)
        return coin

    def disconnect(self):
        spent, created, txids, pin_undo = self.undo.pop()
        self.hashes.pop()
        for key, state in reversed(pin_undo):
            if state is None:
                self.batches.pop(key, None)
            else:
                self.batches[key] = state
        for outpoint in created:
            self.remove(outpoint)
        for coin in spent:
            self.add(coin)
        for txid in txids:
            del self.txids[txid]

    @staticmethod
    def native_program(coin):
        """(version, program) of a native witness v2 or v3 output, or None."""
        if len(coin.hex) == 68 and coin.hex[:4] in ('5220', '5320'):
            return int(coin.hex[1]), coin.hex[4:]
        return None

    @staticmethod
    def held_program(coin):
        """(version, program) of an asset held by a v2 or v3 program (not P2AH), or None."""
        if coin.name is not None and coin.version in (2, 3):
            return coin.version, coin.program
        return None

    def apply_pins(self, txid, inputs, outs, height, pin_undo):
        """ApplyPQAnchorBind: spent batch assets leave their batch, a spent pin ends it, new batches are pinned."""
        activation = self.test.pq_height
        if not activation or height < activation:
            return

        def put(key, state):
            pin_undo.append((key, self.batches.get(key)))
            self.batches[key] = state

        for coin in inputs:
            if coin.height < activation:
                continue
            held = self.held_program(coin)
            place = held or self.native_program(coin)
            if place is None:
                continue
            key = (coin.txid,) + place
            if key not in self.batches:
                continue
            pin, linked = self.batches[key]
            if held:
                put(key, (pin, linked - {coin.n}))
            elif coin.n == pin:
                put(key, (pin, frozenset()))
        pins, batches = {}, defaultdict(set)
        for coin in outs:
            native = self.native_program(coin)
            if native and native not in pins:
                pins[native] = coin.n
            held = self.held_program(coin)
            if held:
                batches[held].add(coin.n)
        for coin in outs:
            held = self.held_program(coin)
            if held and held in pins:
                coin.pinned = True
        for place, linked in batches.items():
            if place in pins:
                put((txid,) + place, (pins[place], frozenset(linked)))

    def pin_batch(self, outpoint):
        """The unspent batch outpoints of a live pin, or None if this coin isn't one."""
        coin = self.utxo.get(outpoint)
        if coin is None:
            return None
        native = self.native_program(coin)
        if native is None:
            return None
        pin, linked = self.batches.get((coin.txid,) + native, (None, frozenset()))
        if pin != coin.n or not linked:
            return None
        return {(coin.txid, n) for n in linked}

    def is_live_pin(self, outpoint):
        return self.pin_batch(outpoint) is not None

    def connect(self, block, height):
        spent, created, txids, pin_undo = [], [], [], []
        for index, tx in enumerate(block['tx']):
            txids.append(tx['txid'])
            self.txids[tx['txid']] = height
            inputs = []
            for vin in tx['vin']:
                if 'coinbase' in vin:
                    continue
                outpoint = (vin['txid'], vin['vout'])
                if outpoint not in self.utxo:
                    self.test.finding('scanner-missing-input', 'block %s spends %s' % (block['hash'], outpoint))
                    continue
                coin = self.remove(outpoint)
                spent.append(coin)
                if outpoint in created:
                    created.remove(outpoint)
                    spent.pop()
                inputs.append(coin)
            outs = []
            for vout in tx['vout']:
                spk = vout['scriptPubKey']
                spk_hex = spk['hex']
                # OP_RETURN and null asset data never enter the UTXO set
                if spk_hex.startswith('6a') or spk_hex.startswith('c0'):
                    continue
                addr = spk.get('addresses', [None])[0]
                coin = Coin(tx['txid'], vout['n'], vout['value'], spk_hex, height, index == 0, addr)
                self.decode_asset(coin, spk, height)
                self.add(coin)
                created.append(coin.outpoint)
                outs.append(coin)
            self.check_conservation(tx['txid'], inputs, outs)
            self.apply_pins(tx['txid'], inputs, outs, height, pin_undo)
        self.hashes.append(block['hash'])
        self.undo.append((spent, created, txids, pin_undo))

    def decode_asset(self, coin, spk, height):
        raw = bytes.fromhex(coin.hex)
        try:
            parsed = parse_asset_script(raw)
        except ValueError as e:
            self.test.finding('invalid-asset-output', '%s:%d %s: %s' % (coin.txid, coin.n, e, coin.hex))
            return
        decoded = spk.get('asset')
        if parsed is None:
            if decoded:
                self.test.finding('decoder-disagrees', 'node sees an asset, script parser none: %s' % coin.hex)
            return
        version, holder_id, kind, name, amount, program = parsed
        coin.version, coin.holder_id, coin.kind, coin.name, coin.amount = version, holder_id, kind, name, amount
        coin.program = program
        if not decoded or decoded['name'] != name or Decimal(str(decoded['amount'])) != amount:
            self.test.finding('decoder-disagrees', 'script says %s %s, node says %s' % (name, amount, decoded))
        if height >= self.test.protected_height and not version:
            self.test.finding('classical-asset-after-activation', '%s:%d at height %d: %s' % (
                coin.txid, coin.n, height, coin.hex))
        if version and hash160(bytes.fromhex(program)) != holder_id:
            self.test.finding('holder-id-mismatch', '%s:%d id %s program %s' % (
                coin.txid, coin.n, holder_id.hex(), program))

    def check_conservation(self, txid, inputs, outs):
        """An asset only appears through an issue or reissue carrying its authority."""
        spent = defaultdict(Decimal)
        moved = defaultdict(Decimal)
        for coin in inputs:
            if coin.name is not None:
                spent[coin.name] += coin.amount
        for coin in outs:
            if coin.kind is None:
                continue
            if coin.kind == 't':
                moved[coin.name] += coin.amount
            elif coin.kind in 'qor':
                authority = self.test.authority_of(coin.name, coin.kind)
                if authority and spent[authority] <= 0:
                    self.test.finding('asset-from-nowhere', '%s %s created in %s without %s' % (
                        coin.kind, coin.name, txid, authority))
                if coin.kind == 'r':
                    continue
                if spent[coin.name] > 0:
                    self.test.finding('asset-from-nowhere', 'issue of %s spends coins of itself in %s' % (coin.name, txid))
        for name in set(spent) | set(moved):
            if spent[name] != moved[name]:
                self.test.finding('asset-not-conserved', '%s in %s: %s in, %s out' % (name, txid, spent[name], moved[name]))

    def coins(self, name=None, program=None):
        return [coin for coin in self.assets.values()
                if (name is None or coin.name == name) and (program is None or coin.program == program)]

    def native(self, script_hex):
        return [coin for coin in self.utxo.values() if coin.hex == script_hex]


class Holder:
    """Somewhere assets can live."""

    def __init__(self, kind, account, dest, anchor, program, version, tag_id):
        self.kind, self.account, self.dest, self.anchor = kind, account, dest, anchor
        self.program, self.version, self.tag_id = program, version, tag_id
        self.signers = []    # wallets to run signrawtransaction on, in order
        self.lock = None     # CLTV height
        self.roots = []      # P2AH owner tokens
        self.nreq = 0
        self.knowers = set()  # wallets holding a P2AH's preimage, tracking it from the start
        self.late = set()     # wallets that learned it after coins arrived
        self.learned_at = {}  # height at which each late wallet learned it: later coins it does see
        self.preimage = None

    @property
    def native_hex(self):
        return NATIVE_PREFIX[self.version] + self.program

    def __repr__(self):
        return '%s@%s' % (self.kind, self.anchor[-8:])


class AssetState:
    def __init__(self, name, kind, supply, units, reissuable, verifier=None, owner=None):
        self.name, self.kind, self.supply, self.units = name, kind, supply, units
        self.reissuable, self.verifier, self.owner = reissuable, verifier, owner


class RIP25ModelTest(RavenTestFramework):
    def set_test_params(self):
        self.setup_clean_chain = True
        self.num_nodes = 3
        self.extra_args = [list(BASE_ARGS) for _ in range(3)]

    def add_options(self, parser):
        parser.add_option('--seed', dest='model_seed', type='int', default=None,
                          help='Seed of the random operation generator (default: time based)')
        parser.add_option('--operations', dest='operations', type='int', default=40,
                          help='Number of random operations (default: %default)')

    # ---------------------------------------------------------------- reporting

    def log_op(self, text):
        entry = '#%d h%d %s' % (self.op_number, self.scanner_height(), text)
        self.oplog.append(entry)
        self.log.debug(entry)

    def scanner_height(self):
        return len(self.scanner.hashes) if self.scanner else 0

    def finding(self, category, detail):
        """Record a failure. It carries the seed and the operation that exposed it."""
        entry = self.findings.setdefault(category, {
            'count': 0, 'detail': detail, 'op': self.op_number, 'log_at': len(self.oplog),
            'tail': list(self.oplog[-12:])})
        entry['count'] += 1
        if entry['count'] == 1:
            self.log.error('FINDING seed=%d op=%d %s: %s', self.seed, self.op_number, category, detail)

    def report_and_raise(self):
        self.log.info('seed=%d operations=%d blocks=%d op counts: %s', self.seed, self.op_number, len(self.scanner.hashes),
                      ', '.join('%s=%d' % item for item in sorted(self.op_counts.items())))
        self.log.info('time: %s', ', '.join('%s=%.1fs' % item for item in sorted(self.timers.items())))
        path = os.path.join(self.options.tmpdir, 'model_oplog.txt')
        with open(path, 'w', encoding='utf-8') as log:
            log.write('seed %d\n' % self.seed)
            log.write('\n'.join(self.oplog))
        if not self.findings:
            return
        lines = ['%d finding(s) with --seed=%d --operations=%d' % (len(self.findings), self.seed, self.options.operations)]
        for category, entry in sorted(self.findings.items()):
            lines.append('[%s] seen %d time(s), first at op %d: %s' % (
                category, entry['count'], entry['op'], entry['detail']))
            lines.extend('    ' + item for item in entry['tail'])
        lines.append('full operation log: ' + path)
        raise AssertionError('\n'.join(lines))

    def invariant(self, condition, category, detail):
        if not condition:
            self.finding(category, detail() if callable(detail) else detail)
        return bool(condition)

    # ---------------------------------------------------------------- plumbing

    def wait_for(self, predicate, what, timeout=60):
        deadline = time.time() + timeout
        while not predicate():
            if time.time() > deadline:
                raise AssertionError('seed=%d timeout waiting for %s' % (self.seed, what))
            time.sleep(0.02)

    def sync_blocks(self):
        self.wait_for(lambda: len({node.getbestblockhash() for node in self.nodes}) == 1, 'block sync')

    def sync_pools(self):
        self.wait_for(lambda: len({tuple(sorted(node.getrawmempool())) for node in self.nodes}) == 1, 'mempool sync')

    def connect_all(self):
        connect_nodes_bi(self.nodes, 0, 1)
        connect_nodes_bi(self.nodes, 1, 2)

    def mine(self, count=1):
        """Mine one block at a time, checking everything after each."""
        for _ in range(count):
            self.timed('sync-pool', self.sync_pools)
            self.timed('generate', self.nodes[self.rng.randrange(3)].generate, 1)
            self.timed('sync-blocks', self.sync_blocks)
            attempts = 0
            while self.nodes[0].getrawmempool() and attempts < 3:
                attempts += 1
                self.sync_pools()
                self.nodes[self.rng.randrange(3)].generate(1)
                self.sync_blocks()
            self.invariant(not self.nodes[0].getrawmempool(), 'mempool-not-mined',
                           lambda: 'still in the mempool after 3 extra blocks: %s' % self.nodes[0].getrawmempool())
            self.check_invariants()
        self.pending = False

    def flush(self):
        if self.pending or self.nodes[0].getrawmempool():
            self.mine()

    def settle(self):
        self.pending = True
        if self.rng.random() < 0.75:
            self.mine()

    def fund(self, wallet, addresses):
        """Pay each address in one transaction and confirm it."""
        unique = list(OrderedDict.fromkeys(addresses))
        if not unique:
            return
        self.nodes[wallet].sendmany('', {address: ANCHOR for address in unique})
        self.mine()

    def attempt(self, expect, label, method, *args, fragments=()):
        """Run an RPC under the model's prediction.

        expect is 'ok', 'refuse' or 'either'. Returns (accepted, result). A refusal
        must carry one of the given fragments, each a specific reason.
        """
        node_name = getattr(method, '__name__', label)
        self.log_op('%s %s %s' % (label, expect, str(args)[:220]))
        try:
            result = method(*args)
        except JSONRPCException as e:
            message = e.error['message']
            self.oplog[-1] += '  -> refused: ' + message[:160]
            self.log.debug('   refused: %s', message[:200])
            if expect == 'ok':
                self.finding('refused-%s: %s' % (label, re.sub(r'[0-9a-f]{16,}|\s+', ' ', message)[:90]),
                             '%s%s refused: code %s %s' % (node_name, str(args)[:400], e.error.get('code'), message[:400]))
            elif not any(fragment in message for fragment in fragments):
                self.finding('wrong-refusal-%s' % label, '%s%s wanted %s, got: %s' % (
                    node_name, str(args)[:300], fragments, message[:400]))
            return False, None
        self.oplog[-1] += '  -> ok'
        if expect == 'refuse':
            self.finding('accepted-should-refuse-%s' % label, '%s%s accepted, wanted %s' % (node_name, str(args)[:400], fragments))
            self.resync = True
        return True, result

    def checked_refusal(self, wallet, label, method, *args, fragments=()):
        """A refusal must leave the wallet's coins alone."""
        node = self.nodes[wallet]
        before = (node.getbalance(), sorted(node.getrawmempool()))
        accepted, _ = self.attempt('refuse', label, method, *args, fragments=fragments)
        if not accepted:
            after = (node.getbalance(), sorted(node.getrawmempool()))
            self.invariant(before == after, 'refusal-changed-wallet-%s' % label,
                           lambda: 'balance/mempool %s -> %s after a refused %s' % (before, after, label))
        return accepted

    # ---------------------------------------------------------------- model helpers

    def authority_of(self, name, kind):
        """The token a new coin of this name has to move, from the name alone."""
        if kind == 'o':
            # The owner token appears along with its asset's issue, under the parent's authority
            name = name[:-1]
            kind = 'q'
        if kind == 'r':
            base = name[1:] if name.startswith('$') else name
            return base + '!'
        if name.startswith('$'):
            return name[1:] + '!'
        if name.startswith('#'):
            return name.rsplit('/', 1)[0] if '/' in name else None
        for sep in ('#', '~'):
            if sep in name:
                return name.rsplit(sep, 1)[0] + '!'
        if '/' in name:
            return name.rsplit('/', 1)[0] + '!'
        return None

    def account_of(self, coin):
        if coin.version:
            holder = self.by_program.get(coin.program)
            if holder is None:
                return 'unknown:' + coin.program
            self.invariant(holder.version == coin.version, 'holder-form-mismatch',
                           lambda: '%s is %s, coin form v%d: %s' % (coin.program, holder, coin.version, coin.hex))
            return holder.account
        owner = self.owner_of_address(coin.addr)
        return 'W%d' % owner if owner is not None else 'unknown:' + str(coin.addr)

    def owner_of_address(self, address):
        """Which wallet has the keys, as validateaddress reports it. Cached."""
        if address is None:
            return None
        if address in self.anchor_owner:
            return self.anchor_owner[address]
        owners = [index for index, node in enumerate(self.nodes) if node.validateaddress(address).get('ismine')]
        self.invariant(len(owners) <= 1, 'address-mine-in-two-wallets', lambda: '%s: %s' % (address, owners))
        self.anchor_owner[address] = owners[0] if owners else None
        return self.anchor_owner[address]

    def holdings(self):
        out = defaultdict(lambda: defaultdict(Decimal))
        for coin in self.scanner.assets.values():
            out[self.account_of(coin)][coin.name] += coin.amount
        return out

    def coins_in(self, account, name):
        return [coin for coin in self.scanner.coins(name) if self.account_of(coin) == account]

    def is_frozen_coin(self, coin):
        if not coin.name.startswith('$'):
            return False
        holder = self.by_program.get(coin.program)
        return holder is not None and (coin.name, holder.tag_id) in self.frozen

    def has_tag(self, qualifier, tag_id):
        """A root qualifier also counts as assigned through any of its sub-qualifiers."""
        if (qualifier, tag_id) in self.tags:
            return True
        return any(tag == tag_id and name.startswith(qualifier + '/') for name, tag in self.tags)

    def verifier_passes(self, verifier, holder):
        if verifier is None or verifier == 'true':
            return True
        tag_id = holder.tag_id
        names = re.findall(r'#[A-Z0-9_./#]*[A-Z0-9_.]', verifier)
        expression = verifier
        for name in sorted(set(names), key=len, reverse=True):
            expression = expression.replace(name, str(self.has_tag(name, tag_id)))
        expression = expression.replace('&', ' and ').replace('|', ' or ').replace('!', ' not ')
        return bool(eval(expression, {'__builtins__': {}}, {'True': True, 'False': False}))  # pylint: disable=eval-used

    def round_qty(self, name, limit):
        state = self.assets[name]
        if state.kind in ('owner', 'unique'):
            return ONE
        if state.kind in ('qualifier', 'subqualifier'):
            return Decimal(self.rng.randint(1, max(1, int(limit))))
        step = Decimal(10) ** -state.units
        steps = int(limit / step)
        if steps <= 0:
            return limit
        qty = self.rng.randint(1, steps) * step
        return qty.quantize(step) if state.units else qty.to_integral_value()

    def new_name(self, prefix='MOD'):
        self.name_counter += 1
        return '%s%d' % (prefix, self.name_counter)

    def register(self, holder):
        self.holders.append(holder)
        self.by_program[holder.program] = holder
        if holder.kind in ('key', 'script'):
            self.anchor_owner[holder.anchor] = int(holder.account[1:])
        else:
            self.anchor_owner[holder.anchor] = None
        return holder

    def program_of(self, node, address):
        return node.validateaddress(address)['scriptPubKey'][4:]

    def check_new_holder(self, holder):
        """The asset ID in a descriptor is Hash160 of its program."""
        if '|' in holder.dest:
            identifier = base58_decode(holder.dest.split('|')[0])[1:21]
            self.invariant(identifier == hash160(bytes.fromhex(holder.program)), 'descriptor-id-mismatch',
                           lambda: '%s has id %s for program %s' % (holder.dest, identifier.hex(), holder.program))

    def make_key(self, wallet):
        node = self.nodes[wallet]
        dest = node.getnewpqassetaddress()
        anchor = dest.split('|')[1]
        holder = Holder('key', 'W%d' % wallet, dest, anchor, self.program_of(node, anchor), 2, dest.split('|')[0])
        self.check_new_holder(holder)
        return self.register(holder)

    def make_owned_script(self, wallet):
        node = self.nodes[wallet]
        count = self.rng.randint(1, 3)
        result = node.addpqmultisigaddress(self.rng.randint(1, count), [node.getnewpqaddress() for _ in range(count)])
        self.invariant(result['ismine'] is True, 'owned-script-not-mine', lambda: str(result)[:200])
        holder = Holder('script', 'W%d' % wallet, result['asset_destination'], result['address'],
                        result['witness_program'], 3, result['asset_destination'].split('|')[0])
        holder.program = self.program_of(node, result['address'])
        self.check_new_holder(holder)
        return self.register(holder)

    def make_shared(self):
        """An m-of-n script whose keys span wallets, so no wallet owns it alone."""
        count = self.rng.randint(2, 3)
        owners = [self.rng.randrange(3) for _ in range(count)]
        while len(set(owners)) < 2:
            owners[self.rng.randrange(count)] = self.rng.randrange(3)
        keys = [self.nodes[w].getpqpubkey(self.nodes[w].getnewpqaddress()) for w in owners]
        required = self.rng.randint(1, count)
        results = {w: self.nodes[w].addpqmultisigaddress(required, keys) for w in sorted(set(owners))}
        first = next(iter(results.values()))
        for wallet, result in results.items():
            self.invariant(result['address'] == first['address'], 'shared-script-address-differs',
                           lambda: '%s vs %s' % (result['address'], first['address']))
            self.invariant(result['ismine'] is False, 'partly-owned-script-is-mine',
                           lambda: 'wallet %d of %s, %d-of-%d: %s' % (wallet, owners, required, count, str(result)[:200]))
        address = first['address']
        holder = Holder('shared', 'S:' + address, first['asset_destination'], address,
                        self.program_of(self.nodes[owners[0]], address), 3, first['asset_destination'].split('|')[0])
        # Walk the wallets until enough keys have signed
        covered = 0
        for wallet in OrderedDict.fromkeys(owners):
            if covered >= required:
                break
            holder.signers.append(wallet)
            covered += owners.count(wallet)
        self.check_new_holder(holder)
        self.log_op('new shared %d-of-%d keys %s: %s' % (required, count, owners, address))
        return self.register(holder)

    def make_cltv(self, wallet):
        node = self.nodes[wallet]
        lock = node.getblockcount() + self.rng.randint(2, 12)
        result = node.importpqscript(cltv_script(lock, node.getpqpubkey(node.getnewpqaddress())))
        self.invariant(result['ismine'] is False, 'timelocked-script-is-mine', lambda: str(result)[:200])
        holder = Holder('cltv', 'C:' + result['address'], result['asset_destination'], result['address'],
                        self.program_of(node, result['address']), 3, result['asset_destination'].split('|')[0])
        holder.signers = [wallet]
        holder.lock = lock
        self.check_new_holder(holder)
        self.log_op('new cltv lock %d: %s' % (lock, result['address']))
        return self.register(holder)

    def make_p2ah(self, wallet, roots=None, nreq=None):
        owners = [name for name, state in self.assets.items() if state.kind == 'owner']
        if not owners:
            return None
        if roots is None:
            # Usually tokens this wallet can move, so spends can succeed. Signatories must trace back
            # to a PQ owner placed with its pin, so mostly pick those; sometimes any, to check the refusal.
            traceable = [n for n in owners if self.traces([n])]
            own = [n for n in traceable if self.acct['W%d' % wallet][n] > 0 and all(c.version for c in self.scanner.coins(n))]
            roll = self.rng.random()
            pool = own if own and roll < 0.65 else traceable if traceable and roll < 0.9 else owners
            roots = self.rng.sample(pool, self.rng.randint(1, min(3, len(pool))))
        if nreq is None:
            nreq = self.rng.randint(1, len(roots))
        node = self.nodes[wallet]
        if not self.p2ah_buildable(roots):
            # A classic owner, or one not placed at a PQ program with a pin, can't be a signatory
            fragments = ('does not trace back to a PQ-anchored owner',)
            self.checked_refusal(wallet, 'p2ah-untraceable-create', node.createassetauthaddress, nreq, roots, fragments=fragments)
            self.checked_refusal(wallet, 'p2ah-untraceable-add', node.addassetauthaddress, nreq, roots, fragments=fragments)
            self.op_counts['p2ah-untraceable-refused'] += 1
            return None
        info = node.createassetauthaddress(nreq, roots)
        existing = self.by_program.get(self.program_of(node, info['address']))
        if existing is not None:
            # The address only depends on the terms. Learning it adds a watcher
            self.learn_p2ah(existing, wallet)
            return existing
        result = node.addassetauthaddress(nreq, roots)
        self.invariant(result['address'] == info['address'], 'p2ah-address-differs',
                       lambda: 'create gave %s, add gave %s' % (info['address'], result['address']))
        holder = Holder('p2ah', 'P:' + result['address'], result['address'], result['address'],
                        self.program_of(node, result['address']), 4, result['address'])
        holder.roots = list(result['owner_assets'])
        holder.nreq = nreq
        holder.preimage = result['preimage']
        holder.knowers = {wallet}
        self.invariant(hashlib.sha256(bytes.fromhex(result['preimage'])).hexdigest() == holder.program,
                       'p2ah-preimage-hash', lambda: str(result)[:200])
        # Others can learn it, before any coin arrives
        for other in range(3):
            if other != wallet and self.rng.random() < 0.3:
                self.nodes[other].addassetauthaddress(nreq, roots)
                holder.knowers.add(other)
        self.log_op('new p2ah %d-of-%s known to %s: %s' % (nreq, holder.roots, sorted(holder.knowers), result['address']))
        return self.register(holder)

    def learn_p2ah(self, holder, wallet):
        """A wallet adding a P2AH that may already hold coins. Adding it twice must also work."""
        if not self.p2ah_buildable(holder.roots):
            # Its signatories stopped tracing back since it was built: adding it is refused now
            self.checked_refusal(wallet, 'p2ah-learn-untraceable', self.nodes[wallet].addassetauthaddress, holder.nreq,
                                 holder.roots, fragments=('does not trace back to a PQ-anchored owner',))
            return False
        if wallet in holder.knowers or wallet in holder.late:
            accepted, _ = self.attempt('ok', 'p2ah-add-again', self.nodes[wallet].addassetauthaddress, holder.nreq, holder.roots)
            return accepted
        accepted, _ = self.attempt('ok', 'p2ah-learn', self.nodes[wallet].addassetauthaddress, holder.nreq, holder.roots)
        if accepted:
            # addassetauthaddress doesn't rescan: a coin already there stays invisible to this wallet
            has_coins = self.scanner.coins(program=holder.program) or self.scanner.native(holder.native_hex)
            (holder.late if has_coins else holder.knowers).add(wallet)
            if has_coins:
                holder.learned_at[wallet] = self.nodes[wallet].getblockcount()
        return accepted

    def random_holder(self, wallet=None, kinds=None):
        pool = [h for h in self.holders if (wallet is None or h.account == 'W%d' % wallet) and (kinds is None or h.kind in kinds)]
        return self.rng.choice(pool) if pool else None

    def destination(self, wallet=None):
        """A recipient: usually an existing holder, sometimes a fresh key."""
        roll = self.rng.random()
        target = self.rng.randrange(3) if wallet is None else wallet
        if roll < 0.2 or not self.holders:
            return self.make_key(target)
        return self.rng.choice(self.holders)

    def apply_move(self, source_account, name, qty, dest):
        self.acct[source_account][name] -= qty
        self.acct[dest.account][name] += qty

    def wallet_coins(self, wallet, name):
        return self.coins_in('W%d' % wallet, name)

    def anchors_for(self, coins):
        return [self.by_program[c.program].anchor for c in coins if c.version]

    def owner_location(self, owner_name):
        """(wallet, holder or None for a classical coin) of an owner token a wallet can use."""
        coins = self.scanner.coins(owner_name)
        if len(coins) != 1:
            return None, None
        account = self.account_of(coins[0])
        if not account.startswith('W'):
            return None, None
        return int(account[1:]), self.by_program.get(coins[0].program)

    # ---------------------------------------------------------------- authorization chains

    def owner_place(self, name, overrides=None):
        """Where consensus records an owner token: (version, program, pinned), or None if it has no record.
        A token last moved before PQ activation has none; a classical coin after it is version 1. pinned:
        placed at a v2/v3 program by a transaction that paid that program its pin."""
        if overrides and name in overrides:
            return overrides[name]
        coins = self.scanner.coins(name)
        if len(coins) != 1 or coins[0].height < self.pq_height:
            return None
        coin = coins[0]
        return (coin.version, coin.program, coin.pinned) if coin.version else (1, None, False)

    def traces(self, names, seed=(), overrides=None):
        """Every name reaches an owner token placed at a PQ program with its pin, directly or through
        P2AH vaults (src/consensus/authchain.cpp TraceMovers)."""
        if not names:
            return False
        stack = set(seed)

        def walk(owner, depth):
            if owner in stack or depth > 64:
                return False
            place = self.owner_place(owner, overrides)
            if place is None:
                return False
            version, program, pinned = place
            if version in (2, 3):
                return pinned
            if version != 4:
                return False
            vault = self.by_program.get(program)
            if vault is None or vault.kind != 'p2ah' or not vault.roots:
                return False
            stack.add(owner)
            ok = all(walk(child, depth + 1) for child in vault.roots)
            stack.discard(owner)
            return ok

        return all(walk(name, 0) for name in names)

    def p2ah_buildable(self, roots):
        """createassetauthaddress/addassetauthaddress refuse signatories that don't trace back."""
        return all(self.traces([name]) for name in roots)

    def deposit_expectation(self, name, dest, wallet=None):
        """(expect, fragments) for placing owner token `name` at `dest`, or None if no rule applies.
        wallet None means a raw transaction: it carries no preimage, so the chain must already know it."""
        if dest is None or dest.kind != 'p2ah' or not name.endswith('!'):
            return None
        if name in dest.roots:
            return 'refuse', ('requires moving this same token', 'bad-txns-assetauth-chain')
        traced = self.traces(dest.roots, seed={name}, overrides={name: (4, dest.program, False)})
        if wallet is None:
            if not traced or dest.program not in self.revealed:
                return 'refuse', ('bad-txns-assetauth-chain',)
            return None
        known = wallet in dest.knowers | dest.late or dest.program in self.revealed
        if not traced:
            return 'refuse', ('does not trace back', 'chain is not known', 'bad-txns-assetauth-chain')
        if not known:
            return 'either', ('chain is not known',)
        return None

    # ---------------------------------------------------------------- invariants

    def consensus_snapshot(self, node, deep=False, info=None):
        """Everything consensus decides, as one node reports it."""
        info = info or node.gettxoutsetinfo()
        assets = node.listassets('*', True)
        snapshot = {
            'best': node.getbestblockhash(),
            'utxo': info['hash_serialized_2'],
            'txouts': info['txouts'],
            'total': info['total_amount'],
            'assets': {name: assets[name] for name in sorted(assets)},
            'tags': {q: sorted(node.listaddressesfortag(q)) for q in sorted(assets) if q.startswith('#')} if deep else
                    sorted({pair for pair in self.touched_tags if pair[0] in assets and node.checkaddresstag(pair[1], pair[0])}),
            'global': sorted(node.listglobalrestrictions()),
        }
        # Every asset against every holder is costly, so routine snapshots take only
        # the pairs that have ever been frozen
        restricted = [name for name in sorted(assets) if name.startswith('$')]
        pairs = [(r, h.tag_id) for r in restricted for h in self.holders] if deep else self.touched_freezes
        snapshot['freezes'] = sorted({pair for pair in pairs if pair[0] in assets and
                                      node.checkaddressrestriction(pair[1], pair[0])})
        return snapshot

    def wallet_snapshot(self, wallet):
        node = self.nodes[wallet]
        mine = node.listmyassets('*', True)
        # A wallet that learned a P2AH late picks up its old coins at the next rescan, as it should
        late = {h.anchor for h in self.holders if wallet in h.late}
        utxos = {h.anchor: sorted((u['txid'], u['vout'], str(u['amount']))
                                  for u in node.listassetauthutxos(h.anchor))
                 for h in self.holders if h.kind == 'p2ah' and wallet in h.knowers}
        return {
            'balance': node.getbalance(),
            'assets': {name: (entry['balance'], sorted((o['txid'], o['vout']) for o in entry['outpoints']))
                       for name, entry in mine.items()},
            'unspent': sorted((u['txid'], u['vout'], str(u['amount'])) for u in node.listunspent(1)
                              if u.get('address') not in late),
            'p2ah': utxos,
        }

    def full_snapshot(self, deep=False):
        return {
            'consensus': [self.consensus_snapshot(node, deep) for node in self.nodes],
            'wallets': [self.wallet_snapshot(w) for w in range(3)],
        }

    def compare_snapshots(self, category, before, after):
        for section in before:
            for index, (old, new) in enumerate(zip(before[section], after[section])):
                for key in old:
                    if old[key] != new[key]:
                        self.finding('%s: %s/%s' % (category, section, key), 'node %d %s' % (
                            index, describe_difference(old[key], new[key], key + '/')[:900]))

    def timed(self, label, function, *args):
        started = time.time()
        function(*args)
        self.timers[label] += time.time() - started

    def check_invariants(self, full=False, deep=False):
        """full: every node, every coin. deep: also every asset against every holder."""
        self.check_number += 1
        started = time.time()
        full = full or self.check_number % 10 == 0
        self.full_check = full
        self.recent_height = len(self.scanner.hashes)
        self.timed('scan', self.scanner.sync, self.nodes[0])
        self.timed('agree', self.check_node_agreement, full)
        self.check_utxo_set()
        self.timed('assets', self.check_assets, full)
        self.timed('accounts', self.check_accounts)
        for wallet in range(3):
            self.timed('wallet', self.check_wallet, wallet)
            self.timed('p2ah', self.check_p2ah_listing, wallet)
        self.timed('tags', self.check_tags_and_freezes, full, deep)
        best = self.nodes[0].getbestblockhash()
        self.history[best] = self.consensus_snapshot(self.nodes[0], info=self.last_info)
        if len(self.history) > 8:
            self.history.popitem(last=False)
        self.timers['check-total'] += time.time() - started

    def check_node_agreement(self, full):
        bests = [node.getbestblockhash() for node in self.nodes]
        self.invariant(len(set(bests)) == 1, 'nodes-disagree-best-block', lambda: str(bests))
        # The UTXO hash is the costly one: node 0 and one peer on each block, all at full checks
        peers = [1, 2] if full else [self.rng.randint(1, 2)]
        infos = [self.nodes[0].gettxoutsetinfo()] + [self.nodes[i].gettxoutsetinfo() for i in peers]
        self.invariant(len({info['hash_serialized_2'] for info in infos}) == 1, 'nodes-disagree-utxo-hash',
                       lambda: str([info['hash_serialized_2'] for info in infos]))
        self.last_info = infos[0]
        if full:
            shots = [self.consensus_snapshot(node) for node in self.nodes]
            for index in (1, 2):
                for key in shots[0]:
                    self.invariant(shots[0][key] == shots[index][key], 'nodes-disagree-%s' % key,
                                   lambda: 'node 0 vs node %d: %s' % (index, describe_difference(shots[0][key], shots[index][key])[:900]))

    def check_utxo_set(self):
        info = self.last_info
        total = sum((coin.value for coin in self.scanner.utxo.values()), Decimal(0))
        self.invariant(info['txouts'] == len(self.scanner.utxo), 'utxo-count-mismatch',
                       lambda: 'node %d, scanner %d' % (info['txouts'], len(self.scanner.utxo)))
        self.invariant(Decimal(str(info['total_amount'])) == total, 'utxo-total-mismatch',
                       lambda: 'node %s, scanner %s' % (info['total_amount'], total))

    def check_assets(self, full):
        node = self.nodes[0]
        # The index lookups walk the database, so one asset per block and all at full checks
        sampled = self.rng.choice(list(self.assets)) if self.assets else None
        names = set(node.listassets('*'))
        expected = set(self.assets)
        # Owner tokens have no metadata of their own: listassets and getassetdata leave
        # them out, so their supply of one comes from the scan and the model.
        listed = {name for name, state in self.assets.items() if state.kind != 'owner'}
        self.invariant(names == listed, 'asset-names-differ',
                       lambda: 'unexpected %s, missing %s' % (sorted(names - listed), sorted(listed - names)))
        supply = defaultdict(Decimal)
        for coin in self.scanner.assets.values():
            supply[coin.name] += coin.amount
        self.invariant(set(supply) == expected, 'scanned-names-differ',
                       lambda: 'scanned-only %s, model-only %s' % (sorted(set(supply) - expected), sorted(expected - set(supply))))
        for name, state in self.assets.items():
            self.invariant(supply[name] == state.supply, 'scan-supply-vs-model',
                           lambda: '%s: scanned %s, model %s' % (name, supply[name], state.supply))
            if full or name == sampled:
                index = node.listaddressesbyasset(name)
                held = sum((Decimal(str(value)) for value in index.values()), Decimal(0))
                self.invariant(held == supply[name], 'asset-index-vs-scan',
                               lambda: '%s: index %s, scanned %s: %s' % (name, held, supply[name], index))
            if state.kind == 'owner':
                continue
            data = node.getassetdata(name)
            if data is None:
                self.finding('getassetdata-null', name)
                continue
            self.invariant(Decimal(str(data['amount'])) == supply[name], 'getassetdata-supply-vs-scan',
                           lambda: '%s: getassetdata %s, unspent outputs sum to %s' % (name, data['amount'], supply[name]))
            self.invariant(data['units'] == state.units and bool(data['reissuable']) == state.reissuable,
                           'asset-metadata-vs-model', lambda: '%s: %s; model units %d reissuable %s' % (
                               name, data, state.units, state.reissuable))
            if state.kind == 'restricted':
                # The node stores the verifier stripped of spaces and '#'
                self.invariant(data.get('verifier_string', 'true') == re.sub('[ #]', '', state.verifier or 'true'),
                               'verifier-vs-model', lambda: '%s: %s vs %s' % (name, data.get('verifier_string'), state.verifier))

    def check_accounts(self):
        actual = self.holdings()
        accounts = set(actual) | set(self.acct)
        mismatch = False
        for account in sorted(accounts):
            for name in sorted(set(actual[account]) | set(self.acct[account])):
                if actual[account][name] != self.acct[account][name]:
                    mismatch = True
                    self.finding('holdings-vs-model', '%s holds %s %s on-chain, model %s' % (
                        account, actual[account][name], name, self.acct[account][name]))
        unknown = [account for account in actual if account.startswith('unknown') and any(actual[account].values())]
        self.invariant(not unknown, 'asset-at-unknown-holder', lambda: str(unknown))
        if mismatch or self.resync:
            # Adopt the chain's view, so one divergence isn't reported on every block
            self.resync = False
            self.acct = defaultdict(lambda: defaultdict(Decimal))
            for account, names in actual.items():
                for name, amount in names.items():
                    self.acct[account][name] = amount

    def check_wallet(self, wallet):
        node = self.nodes[wallet]
        account = 'W%d' % wallet
        # listmyassets excludes frozen coins, since they can't be spent
        mine = node.listmyassets('*', True)
        expected = defaultdict(Decimal)
        for coin in self.scanner.assets.values():
            if self.account_of(coin) == account and not self.is_frozen_coin(coin):
                expected[coin.name] += coin.amount
        listed = {name: Decimal(str(entry['balance'])) for name, entry in mine.items()}
        for name in sorted(set(expected) | set(listed)):
            self.invariant(expected[name] == listed.get(name, Decimal(0)), 'listmyassets-vs-model',
                           lambda: 'wallet %d %s: listmyassets %s, expected %s' % (wallet, name, listed.get(name), expected[name]))
        for name, entry in mine.items():
            for outpoint in entry['outpoints']:
                key = (outpoint['txid'], outpoint['vout'])
                coin = self.scanner.assets.get(key)
                if not self.invariant(coin is not None and coin.name == name, 'listmyassets-coin-not-real',
                                      lambda: 'wallet %d %s lists %s, scanner has %s' % (wallet, name, key, coin)):
                    continue
                self.invariant(self.account_of(coin) == account, 'listmyassets-other-wallets-coin',
                               lambda: 'wallet %d lists %s %s held by %s' % (wallet, name, key, self.account_of(coin)))
                if self.full_check or coin.height >= self.recent_height:
                    self.invariant(node.gettxout(key[0], key[1]) is not None, 'listmyassets-coin-fails-gettxout',
                                   lambda: 'wallet %d %s %s' % (wallet, name, key))

        # RVN: the wallet's balance is the scanner's sum of its mature, fully owned coins
        height = len(self.scanner.hashes)
        scanned = Decimal(0)
        for coin in self.scanner.utxo.values():
            if coin.name is None and coin.value > 0 and self.owner_of_address(coin.addr) == wallet:
                if not coin.coinbase or height - coin.height + 1 >= 101:
                    scanned += coin.value
        balance = node.getbalance()
        self.invariant(Decimal(str(balance)) == scanned, 'balance-vs-scan',
                       lambda: 'wallet %d getbalance %s, its coins on-chain sum to %s' % (wallet, balance, scanned))

        spendable = []
        listed_total = Decimal(0)
        for entry in node.listunspent(1):
            key = (entry['txid'], entry['vout'])
            coin = self.scanner.utxo.get(key)
            if not self.invariant(coin is not None, 'listunspent-coin-not-real', lambda: 'wallet %d: %s' % (wallet, key)):
                continue
            if entry['spendable']:
                listed_total += Decimal(str(entry['amount']))
                spendable.append(entry)
                self.invariant(self.owner_of_address(coin.addr) == wallet, 'spendable-coin-of-another-wallet',
                               lambda: 'wallet %d calls %s spendable, owner %s' % (wallet, key, self.owner_of_address(coin.addr)))
                if not coin.coinbase and (self.full_check or coin.height >= self.recent_height):
                    self.invariant(node.gettxout(key[0], key[1]) is not None, 'spendable-coin-fails-gettxout',
                                   lambda: 'wallet %d %s' % (wallet, key))
        self.invariant(listed_total == Decimal(str(balance)), 'listunspent-vs-balance',
                       lambda: 'wallet %d listunspent %s, getbalance %s' % (wallet, listed_total, balance))
        # Coins called spendable can really be signed
        if spendable:
            entry = spendable[self.rng.randrange(len(spendable))]
            raw = node.createrawtransaction([{'txid': entry['txid'], 'vout': entry['vout']}],
                                            {self.spare_address[wallet]: Decimal('0.0001')})
            signed = node.signrawtransaction(raw)
            self.invariant(signed['complete'], 'spendable-coin-cannot-sign',
                           lambda: 'wallet %d %s: %s' % (wallet, entry, signed.get('errors')))

    def check_p2ah_listing(self, wallet):
        node = self.nodes[wallet]
        for holder in self.holders:
            if holder.kind != 'p2ah':
                continue
            listed = node.listassetauthutxos(holder.anchor)
            keys = set()
            for entry in listed:
                key = (entry['txid'], entry['vout'])
                keys.add(key)
                self.invariant(node.gettxout(key[0], key[1]) is not None, 'listassetauthutxos-spent-coin',
                               lambda: 'wallet %d (%s) lists spent coin %s at %s' % (
                                   wallet, 'knows it' if wallet in holder.knowers else 'not watching', key, holder.anchor))
                coin = self.scanner.utxo.get(key)
                if coin is not None and 'asset' in entry:
                    self.invariant(entry['asset']['name'] == coin.name and Decimal(str(entry['asset']['amount'])) == coin.amount,
                                   'listassetauthutxos-wrong-asset', lambda: '%s vs %s %s' % (entry, coin.name, coin.amount))
            if wallet in holder.knowers:
                expected = {coin.outpoint for coin in self.scanner.coins(program=holder.program)}
                expected |= {coin.outpoint for coin in self.scanner.native(holder.native_hex)}
                self.invariant(keys == expected, 'listassetauthutxos-vs-scan', lambda: 'wallet %d %s: extra %s missing %s' % (
                    wallet, holder.anchor, sorted(keys - expected), sorted(expected - keys)))

    def check_tags_and_freezes(self, full, deep):
        qualifiers = [name for name, state in self.assets.items() if state.kind in ('qualifier', 'subqualifier')]
        restricted = [name for name, state in self.assets.items() if state.kind == 'restricted']
        ids = [holder.tag_id for holder in self.holders]
        nodes = self.nodes if full else [self.nodes[0], self.nodes[self.rng.randint(1, 2)]]
        for node in nodes:
            for qualifier in qualifiers if full else []:
                listed = set(node.listaddressesfortag(qualifier))
                expected = {tag_id for name, tag_id in self.tags if name == qualifier}
                self.invariant(listed == expected, 'tags-vs-model',
                               lambda: '%s: listed %s, model %s' % (qualifier, sorted(listed), sorted(expected)))
            # The direct checks: everything touched, and all pairs now and then
            for qualifier, tag_id in set(self.touched_tags) if not deep else [(q, i) for q in qualifiers for i in ids]:
                actual = node.checkaddresstag(tag_id, qualifier)
                self.invariant(actual == self.has_tag(qualifier, tag_id), 'checkaddresstag-vs-model',
                               lambda: '%s %s: %s' % (qualifier, tag_id, actual))
            for name, tag_id in set(self.touched_freezes) if not deep else [(r, i) for r in restricted for i in ids]:
                actual = node.checkaddressrestriction(tag_id, name)
                self.invariant(actual == ((name, tag_id) in self.frozen), 'checkaddressrestriction-vs-model',
                               lambda: '%s %s: %s' % (name, tag_id, actual))
            for name in restricted:
                actual = node.checkglobalrestriction(name)
                self.invariant(actual == (name in self.global_frozen), 'checkglobalrestriction-vs-model',
                               lambda: '%s: %s' % (name, actual))

    # ---------------------------------------------------------------- moves through the wallet

    def owned_names(self, wallet, predicate=lambda state: True):
        account = 'W%d' % wallet
        return [name for name, state in self.assets.items()
                if predicate(state) and self.acct[account][name] > 0]

    def wallet_transfer(self, wallet, name, qty, dest, source=None, change=None, label='transfer'):
        """Move an asset out of a wallet's coins, predicting the result.

        Returns True if the transfer was accepted.
        """
        account = 'W%d' % wallet
        node = self.nodes[wallet]
        state = self.assets[name]
        if state.kind in ('qualifier', 'subqualifier'):
            # transferqualifier's change_address is for RVN. Asset change returns to the source.
            change = None
        coins = self.wallet_coins(wallet, name)
        if source is not None:
            coins = [coin for coin in coins if coin.program == source.program]
        spendable = [coin for coin in coins if not self.is_frozen_coin(coin)]
        available = sum((coin.amount for coin in spendable), Decimal(0))
        if not spendable or qty > available:
            return False
        if any(not coin.version for coin in spendable) and qty < available and change is None:
            # A classical coin needs somewhere protected for its change
            change = self.make_key(wallet)

        expect, fragments = 'ok', ()
        if state.kind == 'restricted':
            sources = [self.by_program[coin.program] for coin in spendable if coin.version]
            has_change = qty < available
            sources_pass = all(self.verifier_passes(state.verifier, holder) for holder in sources)
            if name in self.global_frozen:
                expect, fragments = 'refuse', ('globally frozen',)
            elif not self.verifier_passes(state.verifier, dest):
                expect, fragments = 'refuse', ('verifier', VERIFIER_REASON)
            elif change is not None and not self.verifier_passes(state.verifier, change):
                expect, fragments = 'either' if not has_change else 'refuse', ('qualifier tags', 'verifier', VERIFIER_REASON)
            elif change is None and not sources_pass and has_change:
                expect, fragments = 'either', ('verifier', 'qualifier', VERIFIER_REASON)

        self.fund(wallet, self.anchors_for(spendable))
        deposit = self.deposit_expectation(name, dest, wallet) if state.kind == 'owner' else None
        if deposit and expect != 'refuse':
            expect, fragments = deposit
        if state.kind in ('qualifier', 'subqualifier'):
            args = [name, qty, dest.dest]
            accepted, result = self.attempt(expect, 'transferqualifier', node.transferqualifier, *args, fragments=fragments)
        elif source is not None:
            args = [name, source.dest, qty, dest.dest]
            if change is not None:
                args += ['', 0, '', change.dest]
            accepted, result = self.attempt(expect, 'transferfromaddress', node.transferfromaddress, *args, fragments=fragments)
        else:
            args = [name, qty, dest.dest]
            if change is not None:
                args += ['', 0, '', change.dest]
            accepted, result = self.attempt(expect, label, node.transfer, *args, fragments=fragments)
        if not accepted:
            return False
        self.apply_move(account, name, qty, dest)
        if state.kind == 'owner' and dest.kind == 'p2ah':
            self.revealed.add(dest.program)
        if change is not None and change.account != account:
            # What came back as change is what the chosen inputs held beyond qty
            tx = node.getrawtransaction(result[0], True)
            inputs = [self.scanner.assets.get((vin['txid'], vin['vout'])) for vin in tx['vin']]
            spent = sum((coin.amount for coin in inputs if coin is not None and coin.name == name), Decimal(0))
            self.apply_move(account, name, spent - qty, change)
        self.settle()
        return True

    def op_transfer(self):
        wallet = self.rng.randrange(3)
        names = self.owned_names(wallet)
        if not names:
            return False
        self.flush()
        name = self.rng.choice(names)
        coins = [c for c in self.wallet_coins(wallet, name) if not self.is_frozen_coin(c)]
        if not coins:
            return False
        available = sum((coin.amount for coin in coins), Decimal(0))
        qty = available if self.rng.random() < 0.15 else self.round_qty(name, available)
        change = None
        if self.rng.random() < 0.15:
            # Doc section 21: a P2AH is a holder like the others, so it can take asset change too
            change = self.random_holder(kinds=('key', 'script', 'p2ah'))
        self.wallet_transfer(wallet, name, qty, self.destination(), change=change)
        return True

    def op_transfer_from_address(self):
        wallet = self.rng.randrange(3)
        names = [n for n in self.owned_names(wallet) if self.assets[n].kind not in ('qualifier', 'subqualifier')]
        if not names:
            return False
        self.flush()
        name = self.rng.choice(names)
        coins = [c for c in self.wallet_coins(wallet, name) if not self.is_frozen_coin(c) and c.version]
        if not coins:
            return False
        source = self.by_program[coins[0].program]
        limit = sum((c.amount for c in coins if c.program == source.program), Decimal(0))
        self.wallet_transfer(wallet, name, self.round_qty(name, limit), self.destination(), source=source)
        return True

    def op_nest_owner(self):
        """Hold an owner token at a P2AH, so spends have to go through a chain."""
        wallet = self.rng.randrange(3)
        names = self.owned_names(wallet, lambda s: s.kind == 'owner')
        if not names:
            return False
        self.flush()
        name = self.rng.choice(names)
        parent = self.random_holder(kinds=('p2ah',))
        if parent is None or self.rng.random() < 0.4:
            roots = [n for n in self.assets if self.assets[n].kind == 'owner' and n != name]
            if not roots:
                return False
            parent = self.make_p2ah(wallet, [self.rng.choice(roots)], 1)
            if parent is None:
                return True
        self.wallet_transfer(wallet, name, ONE, parent, label='nest')
        return True

    # ---------------------------------------------------------------- issuing

    def issue_expectation(self, dest, verifier=None):
        if verifier and not self.verifier_passes(verifier, dest):
            return 'refuse', ('verifier', VERIFIER_REASON)
        return 'ok', ()

    def random_quantity(self, units):
        return (Decimal(self.rng.randint(1, 100000)) / (Decimal(10) ** units)).quantize(Decimal(10) ** -units)

    def op_issue_root(self):
        wallet = self.rng.randrange(3)
        name = self.new_name()
        units = self.rng.choice([0, 0, 2, 4, 8])
        reissuable = self.rng.random() < 0.8
        qty = self.random_quantity(units)
        dest = self.destination()
        expect, fragments = self.deposit_expectation(name + '!', dest, wallet) or ('ok', ())
        accepted, _ = self.attempt(expect, 'issue-root', self.nodes[wallet].issue, name, qty, dest.dest, '', units, reissuable,
                                   fragments=fragments)
        if accepted:
            if dest.kind == 'p2ah':
                self.revealed.add(dest.program)
            self.add_asset(AssetState(name, 'root', qty, units, reissuable, owner=name + '!'), dest)
            self.add_asset(AssetState(name + '!', 'owner', ONE, 0, False), dest)
            self.settle()
        return True

    def add_asset(self, state, dest):
        self.assets[state.name] = state
        self.acct[dest.account][state.name] += state.supply

    def owners_in_wallet(self, wallet, kinds=('root', 'sub'), predicate=lambda state: True):
        """Assets whose owner token the wallet holds in protected form."""
        out = []
        for name, state in self.assets.items():
            if state.kind in kinds and predicate(state) and self.acct['W%d' % wallet][state.owner or name + '!'] > 0:
                out.append(name)
        return out

    def op_issue_sub(self):
        wallet = self.rng.randrange(3)
        parents = self.owners_in_wallet(wallet)
        if not parents:
            return False
        self.flush()
        parent = self.rng.choice(parents)
        owner_coins = self.wallet_coins(wallet, parent + '!')
        if not owner_coins or not owner_coins[0].version:
            return False
        self.fund(wallet, self.anchors_for(owner_coins))
        name = '%s/%s' % (parent, self.new_name('SUB'))
        units = self.rng.choice([0, 1, 8])
        reissuable = self.rng.random() < 0.8
        qty = self.random_quantity(units)
        dest = self.destination()
        expect, fragments = self.deposit_expectation(name + '!', dest, wallet) or ('ok', ())
        accepted, _ = self.attempt(expect, 'issue-sub', self.nodes[wallet].issue, name, qty, dest.dest, '', units, reissuable,
                                   fragments=fragments)
        if accepted:
            if dest.kind == 'p2ah':
                self.revealed.add(dest.program)
            self.add_asset(AssetState(name, 'sub', qty, units, reissuable, owner=name + '!'), dest)
            self.add_asset(AssetState(name + '!', 'owner', ONE, 0, False), dest)
            self.settle()
        return True

    def op_issue_unique(self):
        wallet = self.rng.randrange(3)
        parents = self.owners_in_wallet(wallet)
        if not parents:
            return False
        self.flush()
        parent = self.rng.choice(parents)
        owner_coins = self.wallet_coins(wallet, parent + '!')
        if not owner_coins or not owner_coins[0].version:
            return False
        self.fund(wallet, self.anchors_for(owner_coins))
        tags = [self.new_name('UNQ') for _ in range(self.rng.randint(1, 2))]
        dest = self.destination()
        accepted, _ = self.attempt('ok', 'issue-unique', self.nodes[wallet].issueunique, parent, tags, None, dest.dest)
        if accepted:
            for tag in tags:
                self.add_asset(AssetState('%s#%s' % (parent, tag), 'unique', ONE, 0, False), dest)
            self.settle()
        return True

    def op_issue_qualifier(self):
        wallet = self.rng.randrange(3)
        qty = Decimal(self.rng.randint(1, 10))
        dest = self.destination()
        parents = self.owned_names(wallet, lambda s: s.kind == 'qualifier')
        if parents and self.rng.random() < 0.4:
            self.flush()
            parent = self.rng.choice(parents)
            coins = [c for c in self.wallet_coins(wallet, parent)]
            if not coins:
                return False
            self.fund(wallet, self.anchors_for(coins))
            name = '%s/#%s' % (parent, self.new_name('QAL'))
            kind = 'subqualifier'
        else:
            name = '#' + self.new_name('QAL')
            kind = 'qualifier'
        accepted, _ = self.attempt('ok', 'issue-' + kind, self.nodes[wallet].issuequalifierasset, name, qty, dest.dest)
        if accepted:
            self.add_asset(AssetState(name, kind, qty, 0, False), dest)
            self.settle()
        return True

    def random_verifier(self):
        qualifiers = [n for n, s in self.assets.items() if s.kind == 'qualifier' and self.scanner.coins(n)]
        roll = self.rng.random()
        if not qualifiers or roll < 0.3:
            return 'true'
        first = self.rng.choice(qualifiers)
        second = self.rng.choice(qualifiers)
        if roll < 0.7 or first == second:
            return first
        if roll < 0.82:
            return '%s & %s' % (first, second)
        if roll < 0.92:
            return '%s | %s' % (first, second)
        return '!' + first

    def op_issue_restricted(self):
        wallet = self.rng.randrange(3)
        roots = [name for name in self.owners_in_wallet(wallet, kinds=('root',))
                 if '$' + name not in self.assets]
        if not roots:
            return False
        self.flush()
        root = self.rng.choice(roots)
        owner_coins = self.wallet_coins(wallet, root + '!')
        if not owner_coins or not owner_coins[0].version:
            return False
        verifier = self.random_verifier()
        units = self.rng.choice([0, 0, 2])
        reissuable = self.rng.random() < 0.8
        qty = self.random_quantity(units)
        passing = [h for h in self.holders if self.verifier_passes(verifier, h)]
        dest = self.rng.choice(passing) if passing and self.rng.random() < 0.85 else self.destination()
        expect, fragments = self.issue_expectation(dest, verifier)
        self.fund(wallet, self.anchors_for(owner_coins))
        name = '$' + root
        accepted, _ = self.attempt(expect, 'issue-restricted', self.nodes[wallet].issuerestrictedasset, name, qty, verifier, dest.dest,
                                   '', units, reissuable, fragments=fragments)
        if accepted:
            self.add_asset(AssetState(name, 'restricted', qty, units, reissuable, verifier=verifier, owner=root + '!'), dest)
            self.settle()
        return True

    def op_reissue(self):
        wallet = self.rng.randrange(3)
        names = self.owners_in_wallet(wallet, kinds=('root', 'sub', 'restricted'))
        if not names:
            return False
        self.flush()
        name = self.rng.choice(names)
        state = self.assets[name]
        owner_coins = self.wallet_coins(wallet, state.owner)
        if not owner_coins:
            return False
        node = self.nodes[wallet]
        qty = self.random_quantity(state.units)
        dest = self.destination()

        expect, fragments = 'ok', ()
        if not owner_coins[0].version:
            # A classical owner token has to be migrated first
            expect, fragments = 'refuse', ('migrate the legacy authority first',)
        elif not state.reissuable:
            expect, fragments = 'refuse', ('reissuable', 'not reissuable', 'Asset is not reissuable')
        new_units = -1
        if state.units < 8 and self.rng.random() < 0.3:
            new_units = state.units + 1
        make_final = self.rng.random() < 0.1

        self.fund(wallet, self.anchors_for(owner_coins))
        new_verifier = None
        if state.kind == 'restricted':
            verifier = state.verifier
            if self.rng.random() < 0.2 and expect == 'ok':
                new_verifier = self.random_verifier()
                verifier = new_verifier
            if expect == 'ok' and not self.verifier_passes(verifier, dest):
                expect, fragments = 'refuse', ('verifier', VERIFIER_REASON)
            if expect == 'ok' and name in self.global_frozen:
                expect, fragments = 'either', ('frozen',)
            # Help: change_address "if it is empty, change address will be generated for you".
            # An empty one is refused (see reissue-restricted-empty-change), so mostly name one.
            rvn_change = '' if self.rng.random() < 0.1 else node.getnewaddress()
            args = [name, qty, dest.dest, new_verifier is not None, new_verifier or '', rvn_change, new_units, not make_final]
            accepted, _ = self.attempt(expect, 'reissue-restricted', node.reissuerestrictedasset, *args, fragments=fragments)
        else:
            args = [name, qty, dest.dest, '', not make_final, new_units]
            accepted, _ = self.attempt(expect, 'reissue', node.reissue, *args, fragments=fragments)
        if accepted:
            state.supply += qty
            self.acct[dest.account][name] += qty
            if new_units >= 0:
                state.units = new_units
            state.reissuable = not make_final
            if new_verifier is not None:
                state.verifier = new_verifier
            self.settle()
        return True

    # ---------------------------------------------------------------- tags and freezes

    def op_tag(self):
        wallet = self.rng.randrange(3)
        names = self.owned_names(wallet, lambda s: s.kind in ('qualifier', 'subqualifier'))
        if not names or not self.holders:
            return False
        self.flush()
        name = self.rng.choice(names)
        coins = self.wallet_coins(wallet, name)
        if not coins:
            return False
        holder = self.rng.choice(self.holders)
        add = self.rng.random() < 0.75
        tagged = self.has_tag(name, holder.tag_id)
        expect, fragments = 'ok', ()
        if add and tagged:
            expect, fragments = 'refuse', ('bad-txns-null-data-add-qualifier-when-already-assigned',)
        elif not add and not tagged:
            expect, fragments = 'refuse', ('bad-txns-null-data-removing-qualifier-when-not-assigned',)
        self.fund(wallet, self.anchors_for(coins))
        node = self.nodes[wallet]
        method, label = (node.addtagtoaddress, 'tag') if add else (node.removetagfromaddress, 'untag')
        if expect == 'refuse':
            self.checked_refusal(wallet, label, method, name, holder.tag_id, fragments=fragments)
            return True
        accepted, _ = self.attempt(expect, label, method, name, holder.tag_id)
        if accepted:
            (self.tags.add if add else self.tags.discard)((name, holder.tag_id))
            self.touched_tags.append((name, holder.tag_id))
            self.settle()
        return True

    def op_freeze(self):
        wallet = self.rng.randrange(3)
        names = self.owners_in_wallet(wallet, kinds=('restricted',))
        if not names or not self.holders:
            return False
        self.flush()
        name = self.rng.choice(names)
        state = self.assets[name]
        owner_coins = self.wallet_coins(wallet, state.owner)
        if not owner_coins or not owner_coins[0].version:
            return False
        # Mostly aim at holders that have the asset
        held = [self.by_program[c.program] for c in self.scanner.coins(name) if c.version]
        holder = self.rng.choice(held) if held and self.rng.random() < 0.7 else self.rng.choice(self.holders)
        freeze = self.rng.random() < 0.7
        frozen = (name, holder.tag_id) in self.frozen
        self.fund(wallet, self.anchors_for(owner_coins))
        node = self.nodes[wallet]
        method, label = (node.freezeaddress, 'freeze') if freeze else (node.unfreezeaddress, 'unfreeze')
        if freeze and frozen:
            self.checked_refusal(wallet, label, method, name, holder.tag_id,
                                 fragments=('bad-txns-null-data-freeze-address-when-already-frozen',))
            return True
        if not freeze and not frozen:
            self.checked_refusal(wallet, label, method, name, holder.tag_id,
                                 fragments=('bad-txns-null-data-unfreeze-address-when-not-frozen',))
            return True
        accepted, _ = self.attempt('ok', label, method, name, holder.tag_id)
        if accepted:
            (self.frozen.add if freeze else self.frozen.discard)((name, holder.tag_id))
            self.touched_freezes.append((name, holder.tag_id))
            self.settle()
        return True

    def op_global_freeze(self):
        wallet = self.rng.randrange(3)
        names = self.owners_in_wallet(wallet, kinds=('restricted',))
        if not names:
            return False
        self.flush()
        name = self.rng.choice(names)
        owner_coins = self.wallet_coins(wallet, self.assets[name].owner)
        if not owner_coins or not owner_coins[0].version:
            return False
        self.fund(wallet, self.anchors_for(owner_coins))
        node = self.nodes[wallet]
        if name in self.global_frozen:
            accepted, _ = self.attempt('ok', 'unfreeze-global', node.unfreezerestrictedasset, name)
            if accepted:
                self.global_frozen.discard(name)
        else:
            accepted, _ = self.attempt('ok', 'freeze-global', node.freezerestrictedasset, name)
            if accepted:
                self.global_frozen.add(name)
        if accepted:
            self.settle()
        return True

    # ---------------------------------------------------------------- RVN

    def op_fund_anchor(self):
        holders = [h for h in self.holders]
        if not holders:
            return False
        wallet = self.rng.randrange(3)
        chosen = self.rng.sample(holders, min(len(holders), self.rng.randint(1, 3)))
        accepted, _ = self.attempt('ok', 'fund-anchors', self.nodes[wallet].sendmany, '', {h.anchor: ANCHOR for h in chosen})
        if accepted:
            self.settle()
        return True

    def op_send(self):
        wallet = self.rng.randrange(3)
        roll = self.rng.random()
        if roll < 0.5 or not self.holders:
            target = self.nodes[self.rng.randrange(3)].getnewaddress()
        elif roll < 0.7:
            target = self.nodes[self.rng.randrange(3)].getnewpqaddress()
        else:
            target = self.rng.choice(self.holders).anchor
        amount = Decimal(self.rng.randint(1, 300)) / 10
        accepted, _ = self.attempt('ok', 'send', self.nodes[wallet].sendtoaddress, target, amount)
        if accepted:
            self.settle()
        return True

    def op_spend_coin(self):
        """Spend one coin the wallet calls spendable, preferring anchors."""
        wallet = self.rng.randrange(3)
        self.flush()
        node = self.nodes[wallet]
        coins = [u for u in node.listunspent(1) if u['spendable'] and u['amount'] > 1 and u.get('assetName') is None]
        if not coins:
            return False
        recent = [u for u in coins if u['confirmations'] < 30]
        entry = self.rng.choice(recent or coins)
        raw = node.createrawtransaction([{'txid': entry['txid'], 'vout': entry['vout']}],
                                        {self.spare_address[wallet]: entry['amount'] - RAW_FEE})
        signed = node.signrawtransaction(raw)
        if not self.invariant(signed['complete'], 'spendable-coin-cannot-sign', lambda: '%s: %s' % (entry, signed.get('errors'))):
            return True
        expect, fragments = self.anchor_spend_expectation(entry['txid'], entry['vout'])
        accepted, _ = self.attempt(expect, 'spend-coin', node.sendrawtransaction, signed['hex'], fragments=fragments)
        if accepted:
            self.settle()
        return True

    def anchor_spend_expectation(self, txid, n, inputs=()):
        """Spending a pin without every unspent asset of its batch is refused."""
        batch = self.scanner.pin_batch((txid, n))
        if batch is not None and not batch <= set(inputs):
            self.op_counts['live-pin-spend-refused'] += 1
            return 'refuse', ('bad-pq-pin-spend',)
        return 'ok', ()

    def pin_outputs(self, outputs, change, *dests):
        """Hand-built transactions add a pin for each PQ program they pay an asset to: createrawtransaction
        doesn't. Usually the wallet's 1 sat, sometimes a larger amount (consensus takes any) taken from
        the change output, so later spends can pick a pin that pays a fee."""
        for dest in dests:
            if dest is None or dest.version not in (2, 3) or dest.anchor in outputs:
                continue
            amount = PIN
            if self.rng.random() < 0.3 and outputs[change] - BIG_PIN >= Decimal('0.1'):
                amount = BIG_PIN
                outputs[change] -= BIG_PIN
            outputs[dest.anchor] = amount
        return outputs

    def op_spend_shared_rvn(self):
        """Spend plain RVN from a shared or timelocked script through raw signing."""
        holders = [h for h in self.holders if h.kind == 'shared']
        if not holders:
            return False
        self.flush()
        holder = self.rng.choice(holders)

        def payers():
            # A 1 sat pin can't pay the fee; a larger live pin can, and is refused alone
            return [coin for coin in self.scanner.native(holder.native_hex) if coin.value > RAW_FEE]
        if not payers():
            self.fund(self.rng.randrange(3), [holder.anchor])
        coin = self.rng.choice(payers())
        node = self.nodes[holder.signers[0]]
        raw = node.createrawtransaction([{'txid': coin.txid, 'vout': coin.n}],
                                        {self.spare_address[0]: coin.value - RAW_FEE})
        signed = self.sign_all(holder, raw)
        if not self.invariant(signed['complete'], 'shared-signing-incomplete', lambda: '%s %s' % (holder, signed.get('errors'))):
            return True
        expect, fragments = self.anchor_spend_expectation(coin.txid, coin.n)
        accepted, _ = self.attempt(expect, 'spend-shared-rvn', node.sendrawtransaction, signed['hex'], fragments=fragments)
        if accepted:
            self.settle()
        return True

    # ---------------------------------------------------------------- script custody

    def sign_all(self, holder, raw):
        signed = {'hex': raw, 'complete': False}
        for wallet in holder.signers:
            signed = self.nodes[wallet].signrawtransaction(signed['hex'])
        return signed

    def op_move_from_script(self):
        """Move assets held at a shared or timelocked script with a raw transaction."""
        held = []
        for holder in self.holders:
            if holder.kind in ('shared', 'cltv'):
                for name, amount in self.acct[holder.account].items():
                    if amount > 0:
                        held.append((holder, name))
        if not held:
            return False
        self.flush()
        holder, name = self.rng.choice(held)
        coins = self.scanner.coins(name, holder.program)
        if not coins:
            return False
        state = self.assets[name]
        total = sum((coin.amount for coin in coins), Decimal(0))
        qty = total if self.rng.random() < 0.3 else self.round_qty(name, total)
        dest = self.destination()
        if dest is holder:
            dest = self.make_key(self.rng.randrange(3))
        self.fund(self.rng.randrange(3), [holder.anchor])
        # Pay the funded-input rule with ordinary RVN, or sometimes with a pin that can pay the fee:
        # a pin is only spendable along with every unspent asset of its batch
        natives = [coin for coin in self.scanner.native(holder.native_hex) if coin.value > RAW_FEE]
        pins = [coin for coin in natives if self.scanner.is_live_pin(coin.outpoint)]
        ordinary = [coin for coin in natives if coin not in pins]
        anchor = self.rng.choice(pins) if pins and self.rng.random() < 0.3 else (ordinary or natives)[0]

        node = self.nodes[holder.signers[0]]
        locktime = 0
        sequence = {}
        if holder.lock is not None:
            locktime = holder.lock
            sequence = {'sequence': 0xfffffffe}
        inputs = [dict(txid=anchor.txid, vout=anchor.n, **sequence)]
        inputs += [dict(txid=coin.txid, vout=coin.n, **sequence) for coin in coins]
        outputs = {dest.dest: {'transfer': {name: num(qty)}}, self.spare_address[holder.signers[0]]: anchor.value - RAW_FEE}
        self.pin_outputs(outputs, self.spare_address[holder.signers[0]], dest)
        if qty < total:
            outputs[holder.dest] = {'transfer': {name: num(total - qty)}}
            self.pin_outputs(outputs, self.spare_address[holder.signers[0]], holder)
        raw = node.createrawtransaction(inputs, outputs, locktime)

        if holder.lock is not None and len(self.scanner.hashes) + 1 <= holder.lock:
            signed = self.sign_all(holder, raw)
            self.invariant(signed['complete'], 'cltv-signing-incomplete', lambda: '%s: %s' % (holder, signed.get('errors')))
            self.attempt('refuse', 'cltv-premature', node.sendrawtransaction, signed['hex'], fragments=('non-final',))
            # Control: the same transaction once the lock has passed
            self.mine(holder.lock - len(self.scanner.hashes))
            # A timelocked anchor is watch-only, so no wallet can have spent it in the meantime
            if not self.scanner.native(holder.native_hex):
                return True

        if len(holder.signers) > 1 and self.rng.random() < 0.6:
            partial = self.nodes[holder.signers[0]].signrawtransaction(raw)
            if not partial['complete']:
                # Asset rules (freezes, verifiers, auth chains) are checked before scripts
                self.attempt('refuse', 'partial-signature', node.sendrawtransaction, partial['hex'],
                             fragments=('mandatory-script-verify-flag-failed', FROZEN_REASON, VERIFIER_REASON,
                                        'bad-txns-transfer-restricted-asset-that-is-gl', 'bad-txns-assetauth-chain'))

        signed = self.sign_all(holder, raw)
        if not self.invariant(signed['complete'], 'script-signing-incomplete',
                              lambda: '%s %s: %s' % (holder, name, signed.get('errors'))):
            return True

        expect, fragments = 'ok', ()
        if state.kind == 'restricted':
            if (name, holder.tag_id) in self.frozen:
                expect, fragments = 'refuse', (FROZEN_REASON,)
            elif name in self.global_frozen:
                expect, fragments = 'refuse', ('bad-txns-transfer-restricted-asset-that-is-gl',)
            elif not self.verifier_passes(state.verifier, dest) or (qty < total and not self.verifier_passes(state.verifier, holder)):
                expect, fragments = 'refuse', (VERIFIER_REASON,)
        pin_expect, pin_fragments = self.anchor_spend_expectation(anchor.txid, anchor.n, [c.outpoint for c in coins])
        if pin_expect == 'refuse':
            # The pin goes to the spare address while an asset of its batch stays
            expect, fragments = 'refuse', fragments + pin_fragments
        elif self.scanner.is_live_pin(anchor.outpoint):
            self.op_counts['pin-freed-with-batch'] += 1
        if expect == 'ok' and state.kind == 'owner':
            deposit = self.deposit_expectation(name, dest, None)
            if deposit:
                expect, fragments = deposit
        accepted, _ = self.attempt(expect, 'move-from-' + holder.kind, node.sendrawtransaction, signed['hex'], fragments=fragments)
        if accepted:
            self.apply_move(holder.account, name, qty, dest)
            if self.rng.random() < 0.3:
                # A second spend of the same coins, fully signed, conflicts
                outputs[self.spare_address[holder.signers[0]]] -= Decimal('0.1')
                other = self.sign_all(holder, node.createrawtransaction(inputs, outputs, locktime))
                self.attempt('refuse', 'conflict', node.sendrawtransaction, other['hex'], fragments=('txn-mempool-conflict',))
            self.settle()
        return True

    # ---------------------------------------------------------------- P2AH

    def reach(self, wallet, names, nreq, seen):
        """Can this wallet move nreq of these owner tokens? Returns (ok, anchors)."""
        found = 0
        anchors = []
        for name in names:
            ok, needed = self.reach_name(wallet, name, seen)
            if ok:
                found += 1
                anchors += needed
        return found >= nreq, anchors

    def reach_name(self, wallet, name, seen):
        coins = self.scanner.coins(name)
        if len(coins) != 1:
            return False, []
        coin = coins[0]
        if not coin.version:
            return False, []
        account = self.account_of(coin)
        holder = self.by_program.get(coin.program)
        if account == 'W%d' % wallet:
            return True, [holder.anchor]
        # A wallet that learned the P2AH late sees only coins confirmed after it learned it
        sees = holder is not None and (wallet in holder.knowers or coin.height > holder.learned_at.get(wallet, float('inf')))
        if holder is not None and holder.kind == 'p2ah' and holder.anchor not in seen and sees:
            return self.reach(wallet, holder.roots, holder.nreq, seen | {holder.anchor})
        return False, []

    def choose_p2ah(self):
        holders = [h for h in self.holders if h.kind == 'p2ah']
        reachable = [h for h in holders if any(self.reach(w, h.roots, h.nreq, {h.anchor})[0] for w in sorted(h.knowers))]
        pool = reachable if reachable and self.rng.random() < 0.8 else holders
        return self.rng.choice(pool) if pool else None

    def op_spend_p2ah(self):
        holder = self.choose_p2ah()
        if holder is None:
            return False
        self.flush()
        able = [w for w in sorted(holder.knowers) if self.reach(w, holder.roots, holder.nreq, {holder.anchor})[0]]
        return self.spend_from(holder, self.rng.choice(able if able and self.rng.random() < 0.9 else sorted(holder.knowers)))

    def spend_from(self, holder, wallet):
        node = self.nodes[wallet]
        reachable, anchors = self.reach(wallet, holder.roots, holder.nreq, {holder.anchor})

        # A wallet that learned the P2AH late (addassetauthaddress doesn't rescan) only sees the
        # coins that arrived after it learned it, and spendassetauth can only pick those
        visible = self.acct[holder.account]
        learned = None if wallet in holder.knowers else holder.learned_at.get(wallet, float('inf'))
        if learned is not None:
            visible = defaultdict(Decimal)
            for coin in self.scanner.coins(program=holder.program):
                if coin.height > learned:
                    visible[coin.name] += coin.amount
        held = [name for name, amount in visible.items() if amount > 0]
        outputs = {}
        move = None
        expect, fragments = 'ok', ()
        if held and self.rng.random() < 0.7:
            name = self.rng.choice(held)
            total = visible[name]
            qty = total if self.rng.random() < 0.3 else self.round_qty(name, total)
            dest = self.destination()
            if dest is holder:
                dest = self.make_key(self.rng.randrange(3))
            outputs[dest.dest] = {'transfer': {name: num(qty)}}
            move = (name, qty, dest)
            state = self.assets[name]
            if state.kind == 'restricted':
                if (name, holder.tag_id) in self.frozen:
                    expect, fragments = 'refuse', (FROZEN_REASON,)
                elif name in self.global_frozen:
                    expect, fragments = 'refuse', ('bad-txns-transfer-restricted-asset-that-is-gl',)
                elif not self.verifier_passes(state.verifier, dest):
                    expect, fragments = 'refuse', (VERIFIER_REASON, 'verifier')
                elif qty < total and not self.verifier_passes(state.verifier, holder):
                    expect, fragments = 'either', (VERIFIER_REASON,)
        rvn_out = Decimal(self.rng.randint(1, 20)) / 10
        pay_to = None
        if not outputs or self.rng.random() < 0.4:
            pay_to = self.nodes[self.rng.randrange(3)].getnewpqaddress()
            outputs[pay_to] = rvn_out

        if not reachable:
            expect, fragments = 'refuse', ('Wallet cannot authorize this spend',)
        self.fund(wallet, [holder.anchor] + anchors)
        if move and expect != 'refuse' and self.assets[move[0]].kind == 'owner':
            deposit = self.deposit_expectation(move[0], move[2], wallet)
            if deposit:
                expect, fragments = deposit
        funds = sum((c.value for c in self.scanner.native(holder.native_hex)), Decimal(0))
        if pay_to and funds <= rvn_out + RAW_FEE:
            del outputs[pay_to]
            if not outputs:
                return True
        if expect == 'refuse':
            self.checked_refusal(wallet, 'spendassetauth', node.spendassetauth, holder.anchor, outputs, fragments=fragments)
            return True
        accepted, result = self.attempt(expect, 'spendassetauth', node.spendassetauth, holder.anchor, outputs, fragments=fragments)
        if not accepted:
            return True
        tx = node.getrawtransaction(result['txid'])
        check = node.verifyassetauth(tx)
        self.invariant(check.get('valid') is True, 'verifyassetauth-rejects-accepted-tx', lambda: str(check)[:400])
        self.invariant(len(result['owner_assets_moved']) >= holder.nreq, 'spendassetauth-too-few-owner-assets',
                       lambda: '%s moved %s' % (holder, result))
        self.revealed.add(holder.program)
        if move:
            self.apply_move(holder.account, move[0], move[1], move[2])
            if self.assets[move[0]].kind == 'owner' and move[2].kind == 'p2ah':
                self.revealed.add(move[2].program)
        self.settle()
        return True

    def op_build_chain(self):
        """Set up a spend that has to walk a chain: P2AH(B!) with B! held at P2AH(A!)."""
        wallet = self.rng.randrange(3)
        own = [n for n in self.owned_names(wallet, lambda s: s.kind == 'owner')
               if all(c.version for c in self.scanner.coins(n))]
        if len(own) < 2:
            return False
        self.flush()
        first, second = self.rng.sample(own, 2)
        # The first link's signatory has to trace back (placed with its pin); fund its holder to sign
        self.fund(wallet, self.anchors_for(self.scanner.coins(first)))
        parent = self.make_p2ah(wallet, [first], 1)
        if parent is None or not self.wallet_transfer(wallet, second, ONE, parent, label='chain-link'):
            return True
        self.flush()
        child = self.make_p2ah(wallet, [second], 1)
        if child is None:
            return True
        # An asset for the chain to guard
        names = [n for n in self.owned_names(wallet, lambda s: s.kind in ('root', 'sub', 'unique'))]
        if names and self.rng.random() < 0.6:
            name = self.rng.choice(names)
            coins = self.wallet_coins(wallet, name)
            if coins and all(c.version for c in coins):
                self.wallet_transfer(wallet, name, self.round_qty(name, self.acct['W%d' % wallet][name]), child, label='chain-deposit')
                self.flush()
        self.spend_from(child, wallet)
        return True

    # ---------------------------------------------------------------- several in one block

    def sole_program_coins(self, wallet, name):
        """The wallet's coins of an asset, if they all sit at protected holders."""
        coins = [c for c in self.wallet_coins(wallet, name) if not self.is_frozen_coin(c)]
        return coins if coins and all(c.version for c in coins) else []

    def op_unconfirmed_chain(self):
        """Two transfers of one asset before a block. The second spends unconfirmed change."""
        wallet = self.rng.randrange(3)
        names = [n for n in self.owned_names(wallet, lambda s: s.kind in ('root', 'sub')) if self.acct['W%d' % wallet][n] >= 2]
        if not names:
            return False
        self.flush()
        name = self.rng.choice(names)
        coins = self.sole_program_coins(wallet, name)
        if not coins:
            return False
        total = sum((c.amount for c in coins), Decimal(0))
        first = self.round_qty(name, total / 2)
        self.fund(wallet, self.anchors_for(coins))
        node = self.nodes[wallet]
        dest = self.destination()
        accepted, _ = self.attempt('ok', 'chain-first', node.transfer, name, first, dest.dest)
        if not accepted:
            return True
        self.apply_move('W%d' % wallet, name, first, dest)
        self.sync_pools()
        second = self.round_qty(name, total - first)
        dest = self.destination()
        accepted, _ = self.attempt('either', 'chain-second', node.transfer, name, second, dest.dest,
                                   fragments=('funded matching PQ anchor', 'Insufficient asset funds'))
        if accepted:
            self.apply_move('W%d' % wallet, name, second, dest)
        self.op_counts['unconfirmed-second-%s' % ('accepted' if accepted else 'refused')] += 1
        self.pending = True
        self.mine()
        return True

    def op_freeze_race(self):
        """A freeze and a transfer from the frozen holder, both before the next block.

        Restricted transfers are checked against the last connected tip, so both are
        valid together. Whatever the node accepts has to confirm.
        """
        options = []
        for name, state in self.assets.items():
            if state.kind != 'restricted' or name in self.global_frozen:
                continue
            admin, admin_holder = self.owner_location(state.owner)
            if admin is None or admin_holder is None:
                continue
            for coin in self.scanner.coins(name):
                holder = self.by_program.get(coin.program)
                if holder is not None and holder.kind in ('key', 'script') and (name, holder.tag_id) not in self.frozen:
                    options.append((name, admin, admin_holder, holder))
        if not options:
            return False
        self.flush()
        name, admin, admin_holder, holder = self.rng.choice(options)
        state = self.assets[name]
        wallet = int(holder.account[1:])
        recipients = [h for h in self.holders if self.verifier_passes(state.verifier, h) and h is not holder]
        coins = self.scanner.coins(name, holder.program)
        if not recipients or not coins or not self.verifier_passes(state.verifier, holder):
            return False
        dest = self.rng.choice(recipients)
        qty = sum((c.amount for c in coins), Decimal(0))
        self.nodes[admin].sendmany('', {address: ANCHOR for address in {admin_holder.anchor, holder.anchor}})
        self.mine()
        accepted, _ = self.attempt('ok', 'race-freeze', self.nodes[admin].freezeaddress, name, holder.tag_id)
        if not accepted:
            return True
        self.frozen.add((name, holder.tag_id))
        self.touched_freezes.append((name, holder.tag_id))
        self.sync_pools()
        accepted, _ = self.attempt('either', 'race-transfer', self.nodes[wallet].transferfromaddress, name, holder.dest, qty, dest.dest,
                                   fragments=('frozen', 'funded matching PQ anchor'))
        if accepted:
            self.apply_move(holder.account, name, qty, dest)
        self.op_counts['race-transfer-%s' % ('accepted' if accepted else 'refused')] += 1
        self.pending = True
        self.mine()
        return True

    def op_tag_race(self):
        """A restricted transfer to a holder whose tag is only in the mempool has to wait."""
        options = []
        for name, state in self.assets.items():
            if state.kind != 'restricted' or name in self.global_frozen or not state.verifier or state.verifier.startswith('!'):
                continue
            match = re.fullmatch(r'#[A-Z0-9_.]+', state.verifier)
            if not match:
                continue
            for wallet in range(3):
                if self.acct['W%d' % wallet][state.verifier] > 0 and self.sole_program_coins(wallet, state.verifier):
                    for other in range(3):
                        if self.sole_program_coins(other, name):
                            options.append((name, state.verifier, wallet, other))
        if not options:
            return False
        self.flush()
        name, qualifier, tagger, sender = self.rng.choice(options)
        coins = self.sole_program_coins(sender, name)
        sources = [self.by_program[c.program] for c in coins]
        if not all(self.verifier_passes(self.assets[name].verifier, h) for h in sources):
            return False
        dest = self.make_key(self.rng.randrange(3))
        qualifier_coins = self.sole_program_coins(tagger, qualifier)
        self.nodes[sender].sendmany('', {a: ANCHOR for a in set(self.anchors_for(coins + qualifier_coins))})
        self.mine()
        accepted, _ = self.attempt('ok', 'race-tag', self.nodes[tagger].addtagtoaddress, qualifier, dest.tag_id)
        if not accepted:
            return True
        self.tags.add((qualifier, dest.tag_id))
        self.touched_tags.append((qualifier, dest.tag_id))
        self.sync_pools()
        qty = sum((c.amount for c in coins), Decimal(0))
        # The wallet checks against the tip, where the tag doesn't exist yet
        self.checked_refusal(sender, 'race-tag-transfer', self.nodes[sender].transfer, name, qty, dest.dest,
                             fragments=('verifier', VERIFIER_REASON))
        self.mine()
        # Control: the tag has confirmed, so the same transfer now goes through
        self.wallet_transfer(sender, name, qty, dest, label='control-tagged')
        return True

    # ---------------------------------------------------------------- refused operations

    def op_rejected(self):
        """One operation that must fail, each followed by a control that must not."""
        choices = [self.reject_classical_dest, self.reject_overspend, self.reject_no_anchor, self.reject_duplicate_issue,
                   self.reject_inflation, self.reject_theft_without_anchor, self.reject_reissue_without_owner,
                   self.reject_p2ah_without_preimage, self.reject_p2ah_without_owner_move, self.reject_transfer_nonexistent]
        self.rng.shuffle(choices)
        for choice in choices:
            if choice():
                self.op_counts['rejected:' + choice.__name__[7:]] += 1
                return True
        return False

    def wallet_with_plain_asset(self):
        """A (wallet, name) with protected, unfrozen coins of a non-restricted asset."""
        options = []
        for wallet in range(3):
            for name in self.owned_names(wallet):
                state = self.assets[name]
                if state.kind in ('root', 'sub', 'unique', 'owner'):
                    if all(c.version for c in self.wallet_coins(wallet, name)):
                        options.append((wallet, name))
        return self.rng.choice(options) if options else (None, None)

    def reject_classical_dest(self):
        wallet, name = self.wallet_with_plain_asset()
        if name is None:
            return False
        self.flush()
        coins = self.wallet_coins(wallet, name)
        qty = self.round_qty(name, sum((c.amount for c in coins), Decimal(0)))
        self.fund(wallet, self.anchors_for(coins))
        node = self.nodes[wallet]
        self.checked_refusal(wallet, 'classical-dest', node.transfer, name, qty, node.getnewaddress(),
                             fragments=('canonical PQ-only',))
        self.wallet_transfer(wallet, name, qty, self.make_key(wallet), label='control-pq-dest')
        return True

    def reject_overspend(self):
        wallet, name = self.wallet_with_plain_asset()
        if name is None or self.assets[name].kind in ('owner', 'unique'):
            return False
        self.flush()
        coins = self.wallet_coins(wallet, name)
        available = sum((c.amount for c in coins), Decimal(0))
        self.fund(wallet, self.anchors_for(coins))
        self.checked_refusal(wallet, 'overspend', self.nodes[wallet].transfer, name, available + 1, self.make_key(wallet).dest,
                             fragments=('Insufficient asset funds',))
        self.wallet_transfer(wallet, name, available, self.make_key(wallet), label='control-exact-spend')
        return True

    def reject_no_anchor(self):
        for wallet in range(3):
            for name in self.owned_names(wallet):
                if self.assets[name].kind not in ('root', 'sub', 'owner', 'unique'):
                    continue
                for coin in self.wallet_coins(wallet, name):
                    if not coin.version:
                        continue
                    holder = self.by_program[coin.program]
                    if self.scanner.native(holder.native_hex):
                        continue
                    self.flush()
                    if self.scanner.native(holder.native_hex):
                        continue
                    node = self.nodes[wallet]
                    self.checked_refusal(wallet, 'no-anchor', node.transferfromaddress, name, holder.dest, coin.amount,
                                         self.make_key(wallet).dest, fragments=('funded matching PQ anchor',))
                    self.wallet_transfer(wallet, name, coin.amount, self.make_key(wallet), source=holder, label='control-anchored')
                    return True
        return False

    def reject_duplicate_issue(self):
        roots = [name for name, state in self.assets.items() if state.kind == 'root']
        if not roots:
            return False
        self.flush()
        wallet = self.rng.randrange(3)
        name = self.rng.choice(roots)
        dest = self.make_key(wallet)
        self.checked_refusal(wallet, 'duplicate-issue', self.nodes[wallet].issue, name, ONE, dest.dest,
                             fragments=('has already been used',))
        self.op_issue_root()
        return True

    def free_native(self, holder):
        """Ordinary RVN at the holder's program, able to pay the fee: not a pin that still holds a batch."""
        natives = [coin for coin in self.scanner.native(holder.native_hex)
                   if coin.value > RAW_FEE and not self.scanner.is_live_pin(coin.outpoint)]
        return natives[0]

    def raw_asset_spend(self, wallet, name, anchor_holder, coins, output_qty, dest):
        node = self.nodes[wallet]
        anchor = self.free_native(anchor_holder)
        inputs = [{'txid': anchor.txid, 'vout': anchor.n}] + [{'txid': c.txid, 'vout': c.n} for c in coins]
        outputs = {dest.dest: {'transfer': {name: num(output_qty)}}, self.spare_address[wallet]: anchor.value - RAW_FEE}
        self.pin_outputs(outputs, self.spare_address[wallet], dest)
        return node.signrawtransaction(node.createrawtransaction(inputs, outputs))

    def reject_inflation(self):
        wallet, name = self.wallet_with_plain_asset()
        if name is None or self.assets[name].kind in ('owner', 'unique'):
            return False
        self.flush()
        coins = [c for c in self.wallet_coins(wallet, name)]
        holder = self.by_program[coins[0].program]
        coins = [c for c in coins if c.program == holder.program]
        if holder.kind != 'key':
            return False
        total = sum((c.amount for c in coins), Decimal(0))
        self.fund(wallet, [holder.anchor])
        node = self.nodes[wallet]
        dest = self.make_key(wallet)
        inflated = self.raw_asset_spend(wallet, name, holder, coins, total + 1, dest)
        self.checked_refusal(wallet, 'inflation', node.sendrawtransaction, inflated['hex'],
                             fragments=('bad-tx-inputs-outputs-mismatch',))
        # Control: the same spend, conserving the asset
        exact = self.raw_asset_spend(wallet, name, holder, coins, total, dest)
        accepted, _ = self.attempt('ok', 'control-exact-raw', node.sendrawtransaction, exact['hex'])
        if accepted:
            self.apply_move('W%d' % wallet, name, total, dest)
            self.settle()
        return True

    def reject_theft_without_anchor(self):
        victim, name = self.wallet_with_plain_asset()
        if name is None:
            return False
        self.flush()
        coin = self.wallet_coins(victim, name)[0]
        holder = self.by_program[coin.program]
        if holder.kind != 'key':
            return False
        thief = (victim + 1) % 3
        thief_key = self.make_key(thief)
        self.fund(thief, [thief_key.anchor])
        node = self.nodes[thief]
        anchor = self.free_native(thief_key)
        raw = node.createrawtransaction(
            [{'txid': anchor.txid, 'vout': anchor.n}, {'txid': coin.txid, 'vout': coin.n}],
            self.pin_outputs({thief_key.dest: {'transfer': {name: num(coin.amount)}},
                              self.spare_address[thief]: anchor.value - RAW_FEE}, self.spare_address[thief], thief_key))
        signed = node.signrawtransaction(raw)
        self.checked_refusal(thief, 'theft', node.sendrawtransaction, signed['hex'], fragments=('bad-pq-asset-anchor',))
        # Control: the owner, with its own anchor, moves the same coin
        self.fund(victim, [holder.anchor])
        exact = self.raw_asset_spend(victim, name, holder, [coin], coin.amount, self.make_key(victim))
        dest = self.holders[-1]
        accepted, _ = self.attempt('ok', 'control-owner-raw', self.nodes[victim].sendrawtransaction, exact['hex'])
        if accepted:
            self.apply_move('W%d' % victim, name, coin.amount, dest)
            self.settle()
        return True

    def reject_reissue_without_owner(self):
        # The owner's location comes from the chain: confirm what is pending first
        self.flush()
        options = []
        for name, state in self.assets.items():
            if state.kind in ('root', 'sub') and state.reissuable:
                location, holder = self.owner_location(state.owner)
                if location is not None and holder is not None:
                    options.append((name, location))
        if not options:
            return False
        self.flush()
        name, owner_wallet = self.rng.choice(options)
        outsider = (owner_wallet + 1) % 3
        dest = self.make_key(outsider)
        self.checked_refusal(outsider, 'reissue-without-owner', self.nodes[outsider].reissue, name, ONE, dest.dest,
                             fragments=("doesn't have asset", 'Wallet doesn', 'Insufficient'))
        # Control: the owner's wallet does it
        owner_coins = self.wallet_coins(owner_wallet, self.assets[name].owner)
        self.fund(owner_wallet, self.anchors_for(owner_coins))
        qty = Decimal(1)
        accepted, _ = self.attempt('ok', 'control-owner-reissue', self.nodes[owner_wallet].reissue, name, qty, dest.dest)
        if accepted:
            self.assets[name].supply += qty
            self.acct[dest.account][name] += qty
            self.settle()
        return True

    def reject_p2ah_without_preimage(self):
        holder = self.choose_p2ah()
        if holder is None or len(holder.knowers | holder.late) == 3:
            return False
        self.flush()
        outsider = next(w for w in range(3) if w not in holder.knowers | holder.late)
        self.checked_refusal(outsider, 'p2ah-no-preimage', self.nodes[outsider].spendassetauth, holder.anchor,
                             {self.spare_address[outsider]: Decimal('0.1')}, fragments=('Preimage not found',))
        return True

    def reject_p2ah_without_owner_move(self):
        """A P2AH spend signed with the preimage, moving no owner token."""
        holders = [h for h in self.holders if h.kind == 'p2ah']
        if not holders:
            return False
        self.flush()
        holder = self.rng.choice(holders)
        wallet = sorted(holder.knowers)[0]
        self.fund(wallet, [holder.anchor])
        coin = self.scanner.native(holder.native_hex)[0]
        node = self.nodes[wallet]
        raw = node.createrawtransaction([{'txid': coin.txid, 'vout': coin.n}],
                                        {self.spare_address[wallet]: coin.value - RAW_FEE})
        signed = node.signrawtransaction(raw)
        self.checked_refusal(wallet, 'p2ah-no-owner', node.sendrawtransaction, signed['hex'],
                             fragments=('bad-txns-assetauth-insufficient-owner-movement',))
        return True

    def reject_transfer_nonexistent(self):
        wallet = self.rng.randrange(3)
        dest = self.make_key(wallet)
        self.checked_refusal(wallet, 'transfer-nonexistent', self.nodes[wallet].transfer, 'NOSUCHASSET', ONE, dest.dest,
                             fragments=("Wallet doesn't have asset",))
        return True

    # ---------------------------------------------------------------- holders and chain events

    def op_new_holder(self):
        roll = self.rng.random()
        wallet = self.rng.randrange(3)
        if roll < 0.2:
            self.log_op('new key %s' % self.make_key(wallet))
        elif roll < 0.35:
            self.log_op('new owned script %s' % self.make_owned_script(wallet))
        elif roll < 0.5:
            self.make_shared()
        elif roll < 0.6:
            self.make_cltv(wallet)
        elif self.make_p2ah(wallet) is None:
            return False
        return True

    def op_mine(self):
        self.log_op('mine')
        self.mine(self.rng.randint(1, 2))
        return True

    def op_reorg_roundtrip(self):
        """invalidateblock then reconsiderblock returns exactly the same state."""
        self.flush()
        index = self.rng.randrange(3)
        node = self.nodes[index]
        height = node.getblockcount()
        depth = self.rng.randint(1, 5)
        if height - depth < self.protected_height:
            return False
        before = self.full_snapshot()
        target = node.getblockhash(height - depth + 1)
        parent = node.getblockhash(height - depth)
        self.log_op('invalidate %d back on node %d' % (depth, index))
        node.invalidateblock(target)
        # The rolled-back node must report the state from when that block was the tip
        if parent in self.history:
            shot = self.consensus_snapshot(node)
            remembered = self.history[parent]
            for key in shot:
                # A pair first frozen later isn't in the older list, and must read as not frozen
                self.invariant(shot[key] == remembered[key], 'rollback-differs-%s' % key,
                               lambda: 'node %d rolled back to %s: then -> now: %s' % (
                                   index, parent, describe_difference(remembered[key], shot[key])[:900]))
        node.reconsiderblock(target)
        self.wait_for(lambda: node.getbestblockhash() == before['consensus'][0]['best'], 'reconsiderblock')
        self.wait_for(lambda: not node.getrawmempool(), 'mempool to empty after reconsiderblock')
        self.compare_snapshots('reorg-roundtrip', before, self.full_snapshot())
        self.check_invariants(full=True)
        return True

    def op_reorg_replace(self):
        """A real reorg: a longer branch must re-mine every disconnected transaction."""
        self.flush()
        node = self.nodes[0]
        height = node.getblockcount()
        depth = self.rng.randint(1, 3)
        if height - depth < self.protected_height:
            return False
        target_height = height - depth + 1
        old = {}
        for h in range(target_height, height + 1):
            # From the block itself: without -txindex, getrawtransaction can't find a confirmed
            # transaction whose outputs are all spent
            for tx in node.getblock(node.getblockhash(h), 2)['tx'][1:]:
                old[tx['txid']] = tx['hex']
        self.log_op('reorg replacing %d blocks holding %d transactions' % (depth, len(old)))
        node.invalidateblock(node.getblockhash(target_height))
        node.generate(depth + 1)
        self.sync_blocks()
        self.scanner.sync(node)
        # Wallet transactions carry nLockTime at their creation height (anti-fee-sniping),
        # so a rollback of two or more blocks makes the later ones non-final and they leave
        # node 0's mempool. Now the tip is past them again: the rebroadcast any wallet would
        # do has to succeed, and every one of them has to confirm.
        for txid, raw in old.items():
            if txid in self.scanner.txids or txid in node.getrawmempool():
                continue
            self.attempt('ok', 'reorg-rebroadcast', node.sendrawtransaction, raw)
        if node.getrawmempool():
            self.mine()
        lost = sorted(txid for txid in old if txid not in self.scanner.txids)
        self.invariant(not lost, 'reorg-dropped-transaction', lambda: 'not confirmed after the reorg: %s' % lost)
        self.check_invariants(full=True)
        return True

    def op_restart(self):
        self.flush()
        index = self.rng.randrange(3)
        crash = self.rng.random() < 0.3
        before = self.full_snapshot()
        self.log_op('%s node %d' % ('crash' if crash else 'restart', index))
        if crash:
            process = self.nodes[index].process
            process.kill()
            process.wait()
            self.nodes[index].running = False
            self.nodes[index].process = None
            self.nodes[index].rpc_connected = False
            self.nodes[index].rpc = None
            self.start_node(index, self.extra_args[index])
        else:
            self.restart_node(index, self.extra_args[index])
        self.connect_all()
        self.sync_blocks()
        self.compare_snapshots('crash' if crash else 'restart', before, self.full_snapshot())
        self.check_invariants(full=True)
        return True

    # ---------------------------------------------------------------- driver

    def activate(self):
        """Mine past activation with coins spread across the wallets."""
        for height in range(0, 861, 20):
            self.nodes[(height // 20) % 3].generate(min(20, 861 - height))
            self.sync_blocks()
        node = self.nodes[0]
        # Two assets issued in classical form before the rules, to migrate later
        for name, units in (('LEGACYA', 0), ('LEGACYB', 2)):
            address = node.getnewaddress()
            node.issue(name, 1000, address, '', units)
            self.assets[name] = AssetState(name, 'root', Decimal(1000), units, True, owner=name + '!')
            self.assets[name + '!'] = AssetState(name + '!', 'owner', ONE, 0, False)
            self.acct['W0'][name] += Decimal(1000)
            self.acct['W0'][name + '!'] += ONE
        self.sync_pools()
        node.generate(1)
        self.sync_blocks()
        for _ in range(8):
            self.nodes[self.rng.randrange(3)].generate(1)
            self.sync_blocks()
        forks = node.getblockchaininfo()['bip9_softforks']
        for fork in ('pq_assets', 'transfer_script', 'assetauth', 'messaging_restricted'):
            assert forks[fork]['status'] == 'active', '%s not active: %s' % (fork, forks[fork])
        self.protected_height = forks['transfer_script']['since']
        self.pq_height = forks['pq_assets']['since']

    def run_test(self):
        self.seed = self.options.model_seed
        if self.seed is None:
            self.seed = int(time.time() * 1000) % (2 ** 31)
        self.rng = random.Random(self.seed)
        self.log.info('seed=%d operations=%d (replay with --seed=%d --operations=%d)', self.seed,
                      self.options.operations, self.seed, self.options.operations)
        self.oplog = []
        self.findings = OrderedDict()
        self.op_number = 0
        self.op_counts = defaultdict(int)
        self.timers = defaultdict(float)
        self.scanner = None
        self.holders = []
        self.by_program = {}
        self.anchor_owner = {}
        self.revealed = set()  # P2AH programs whose preimage the chain has seen
        self.pq_height = 0
        self.assets = OrderedDict()
        self.acct = defaultdict(lambda: defaultdict(Decimal))
        self.tags = set()
        self.frozen = set()
        self.global_frozen = set()
        self.touched_tags = []
        self.touched_freezes = []
        self.history = OrderedDict()
        self.name_counter = 0
        self.check_number = 0
        self.pending = False
        self.resync = False
        self.last_info = None
        self.protected_height = 0
        self.full_check = True
        self.recent_height = 0

        self.activate()
        self.scanner = Scanner(self)
        self.spare_address = [node.getnewaddress() for node in self.nodes]
        self.check_invariants(full=True)

        self.bootstrap()
        operations = [
            (self.op_new_holder, 10), (self.op_issue_root, 5), (self.op_issue_sub, 4), (self.op_issue_unique, 3),
            (self.op_issue_qualifier, 3), (self.op_issue_restricted, 8), (self.op_transfer, 18),
            (self.op_transfer_from_address, 6), (self.op_nest_owner, 4), (self.op_reissue, 5), (self.op_tag, 9),
            (self.op_freeze, 8), (self.op_global_freeze, 2), (self.op_fund_anchor, 3), (self.op_send, 5),
            (self.op_spend_coin, 3), (self.op_spend_shared_rvn, 2), (self.op_move_from_script, 8),
            (self.op_spend_p2ah, 14), (self.op_build_chain, 4), (self.op_unconfirmed_chain, 3),
            (self.op_freeze_race, 2), (self.op_tag_race, 2), (self.op_mine, 3), (self.op_rejected, 8), (self.op_reorg_roundtrip, 3),
            (self.op_reorg_replace, 2), (self.op_restart, 1),
        ]
        population, weights = zip(*operations)
        started = time.time()
        while self.op_number < self.options.operations:
            op = self.rng.choices(population, weights)[0]
            self.op_number += 1
            if op():
                self.op_counts[op.__name__[3:]] += 1
            else:
                self.op_number -= 1
            if self.op_number % 25 == 0:
                self.log.info('op %d, height %d, %d assets, %d holders, %d findings, %.0fs',
                              self.op_number, len(self.scanner.hashes), len(self.assets), len(self.holders),
                              len(self.findings), time.time() - started)
        self.flush()
        self.check_invariants(full=True, deep=True)
        self.final_reindex()
        self.report_and_raise()

    def bootstrap(self):
        """Enough material that the random phase has something to work on."""
        for wallet in range(3):
            self.make_key(wallet)
            self.make_owned_script(wallet)
        self.make_shared()
        self.make_cltv(0)
        for op in (self.op_issue_root, self.op_issue_root, self.op_issue_root, self.op_issue_qualifier,
                   self.op_issue_qualifier):
            self.op_number += 1
            op()
            self.op_counts['bootstrap'] += 1
        self.flush()
        # Give each wallet a root of its own at a fresh holder (issued with its pin, so the owner token
        # can sign for a P2AH), fund it, then a P2AH it can actually spend
        fresh = []
        for wallet in range(3):
            name = self.new_name()
            key = self.make_key(wallet) if wallet != 1 else self.make_owned_script(wallet)
            self.attempt('ok', 'issue-root', self.nodes[wallet].issue, name, Decimal(1000), key.dest)
            self.add_asset(AssetState(name, 'root', Decimal(1000), 0, True, owner=name + '!'), key)
            self.add_asset(AssetState(name + '!', 'owner', ONE, 0, False), key)
            fresh.append((wallet, name, key))
        self.mine()
        for wallet, name, key in fresh:
            self.fund(wallet, [key.anchor])
            self.invariant(self.traces([name + '!']), 'fresh-anchored-owner-untraceable',
                           lambda: '%s at %s, place %s' % (name, key, self.owner_place(name + '!')))
        for wallet, name, key in fresh:
            self.make_p2ah(wallet, [name + '!'], 1)
        # A classic owner token can't be a signatory until it moves to a PQ holder with a pin
        refused = self.make_p2ah(0, [fresh[0][1] + '!', 'LEGACYA!'], 1)
        self.invariant(refused is None, 'p2ah-built-from-classic-owner', lambda: str(refused))

    def final_reindex(self):
        self.log.info('Restarting with -reindex: the UTXO set and asset data must rebuild to the same state')
        before = self.full_snapshot(deep=True)
        height = self.nodes[0].getblockcount()
        for index in (0, 1):
            self.stop_node(index)
        for index in (0, 1):
            self.start_node(index, self.extra_args[index] + ['-reindex'])
        self.connect_all()
        for index in (0, 1):
            self.wait_for(lambda i=index: self.nodes[i].getblockcount() == height and
                          self.nodes[i].getbestblockhash() == before['consensus'][0]['best'], 'reindex', timeout=240)
        self.compare_snapshots('reindex', before, self.full_snapshot(deep=True))
        self.op_number += 1
        self.log_op('restart node 2 with -rescan')
        self.stop_node(2)
        self.start_node(2, self.extra_args[2] + ['-rescan'])
        self.connect_all()
        self.sync_blocks()
        self.compare_snapshots('rescan', before, self.full_snapshot(deep=True))
        self.check_invariants(full=True, deep=True)


if __name__ == '__main__':
    RIP25ModelTest().main()
