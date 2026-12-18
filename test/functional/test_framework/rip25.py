#!/usr/bin/env python3
# Copyright (c) 2026 The Raven Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.

"""Helpers for hand-building RIP-25 transactions and putting them in real blocks.

Run nodes that check blocks with -par=1. That validates scripts inline, so
submitblock names the script error instead of the bare block-validation-failed
that the check queue reports. The tests keep a second node on the check queue.
"""

import configparser
import hashlib
import os
import struct
import traceback

from .authproxy import JSONRPCException
from .blocktools import add_witness_commitment, create_block, create_coinbase
from .messages import COIN, COutPoint, CTransaction, CTxIn, CTxInWitness, CTxOut, ser_string
from .mininode import from_hex
from .script import hash160
from .test_framework import RavenTestFramework
from . import util as test_util
from .util import assert_equal, sync_blocks

OP_0 = 0x00
OP_PUSHDATA1 = 0x4c
OP_PUSHDATA2 = 0x4d
OP_PUSHDATA4 = 0x4e
OP_1 = 0x51
OP_2 = 0x52
OP_3 = 0x53
OP_4 = 0x54
OP_5 = 0x55
OP_NOP = 0x61
OP_IF = 0x63
OP_ENDIF = 0x68
OP_2DROP = 0x6d
OP_DROP = 0x75
OP_EQUAL = 0x87
OP_HASH160 = 0xa9
OP_CHECKSIG = 0xac
OP_CHECKMULTISIG = 0xae
OP_RETURN = 0x6a
OP_RVN_ASSET = 0xc0

HOLD_KEY = OP_1
HOLD_SCRIPT = OP_3
HOLD_P2AH = OP_4

NATIVE_VERSION = {HOLD_KEY: 2, HOLD_SCRIPT: 3, HOLD_P2AH: 4}


def sha256(data):
    return hashlib.sha256(data).digest()


def push(data):
    """Minimal data push."""
    size = len(data)
    if size < OP_PUSHDATA1:
        return bytes([size]) + data
    if size <= 0xff:
        return bytes([OP_PUSHDATA1, size]) + data
    if size <= 0xffff:
        return bytes([OP_PUSHDATA2]) + size.to_bytes(2, 'little') + data
    return bytes([OP_PUSHDATA4]) + size.to_bytes(4, 'little') + data


def native_spk(version, program):
    return bytes([0x50 + version, 0x20]) + program


def p2sh_spk(redeem):
    return bytes([OP_HASH160, 0x14]) + hash160(redeem) + bytes([OP_EQUAL])


def transfer_payload(name, amount):
    return b'rvnt' + ser_string(name.encode()) + struct.pack('<q', amount)


def protected_asset_spk(holder_op, program, name, amount, id_program=None, payload=None):
    """OP_1 <holder> <h160> DROP DROP OP_RVN_ASSET <payload> <program>.

    id_program lets the 20-byte holder ID disagree with the trailing program.
    """
    holder_id = hash160(id_program if id_program is not None else program)
    body = payload if payload is not None else transfer_payload(name, amount)
    return (bytes([OP_1, holder_op, 0x14]) + holder_id +
            bytes([OP_DROP, OP_DROP, OP_RVN_ASSET]) + push(body) + program)


def preimage_bytes(required, names, trailing=b''):
    """Serialize a CAssetAuthPreimage: uint8, compact size, then each string."""
    assert len(names) < 0xfd
    data = bytes([required, len(names)])
    for name in names:
        data += ser_string(name.encode())
    return data + trailing


class Holder:
    """A native program able to hold RVN and assets."""

    def __init__(self, holder_op, program, destination=None, **details):
        self.op = holder_op
        self.program = program
        self.destination = destination
        self.script = details.get('script')
        self.preimage = details.get('preimage')
        self.address = details.get('address')

    @property
    def native(self):
        return native_spk(NATIVE_VERSION[self.op], self.program)

    def asset(self, name, amount=10 * COIN):
        return protected_asset_spk(self.op, self.program, name, amount)


def script_holder_for(script):
    """A v3 holder for a witness script nobody needs a key for."""
    return Holder(HOLD_SCRIPT, sha256(script), script=script)


def p2ah_holder_for(preimage):
    """A P2AH over raw preimage bytes, which need not be canonical."""
    return Holder(HOLD_P2AH, sha256(preimage), preimage=preimage)


def set_witness(tx, index, stack):
    while len(tx.wit.vtxinwit) < len(tx.vin):
        tx.wit.vtxinwit.append(CTxInWitness())
    tx.wit.vtxinwit[index].scriptWitness.stack = list(stack)


def get_witness(tx, index):
    if index >= len(tx.wit.vtxinwit):
        return []
    return tx.wit.vtxinwit[index].scriptWitness.stack


def clone_tx(tx):
    return from_hex(CTransaction(), tx.serialize_with_witness().hex())


def make_tx(inputs, outputs, locktime=0):
    """inputs are coins (dicts with txid and vout), outputs (script, amount) pairs."""
    tx = CTransaction()
    for coin in inputs:
        tx.vin.append(CTxIn(COutPoint(int(coin['txid'], 16), coin['vout']),
                            coin.get('scriptSig', b''), coin.get('sequence', 0xffffffff)))
    for script, amount in outputs:
        tx.vout.append(CTxOut(amount, script))
    tx.nLockTime = locktime
    return tx


def tx_coin(tx, index):
    """The coin output index of tx will create."""
    tx.rehash()
    return {'txid': tx.hash, 'vout': index, 'spk': bytes(tx.vout[index].scriptPubKey),
            'value': tx.vout[index].nValue}


class RIP25TestBase(RavenTestFramework):
    """Block submission, gathered failures and wallet-backed funding."""

    def init_rip25(self):
        config = configparser.ConfigParser()
        if self.options.configfile:
            config.read(self.options.configfile)
        else:
            config.read(os.path.join(os.path.dirname(os.path.realpath(__file__)), '..', '..', 'config.ini'))
        test_util.x16r_hash_cmd = os.path.normpath(os.path.join(
            config['environment']['BUILDDIR'], 'src', 'test', 'test_raven_hash' + config['environment']['EXEEXT']))
        self.failures = []
        self.accepted_attacks = []
        self.results = []
        self.block_counter = 0
        self.main_node = self.nodes[0]
        self.queue_nodes = list(self.nodes[1:])

    # Gathered failures ------------------------------------------------------

    def case(self, name, function, *args):
        """Run one case, recording a failure so the other cases still run."""
        self.log.info('CASE %s', name)
        try:
            function(*args)
            self.results.append((name, 'pass'))
        except (AssertionError, JSONRPCException, KeyError, IndexError, ValueError, TypeError) as error:
            self.log.error('CASE FAILED %s: %s\n%s', name, error, traceback.format_exc())
            self.results.append((name, 'FAIL'))
            self.failures.append('%s: %s' % (name, error))

    def expect(self, condition, message):
        """Record a wrong behaviour and keep going, for checks later steps don't rely on."""
        if not condition:
            self.log.error('EXPECTATION FAILED: %s', message)
            self.failures.append(message)

    def finish(self):
        for name, result in self.results:
            self.log.info('RESULT %-4s %s', result, name)
        for attack in self.accepted_attacks:
            self.log.error('CONSENSUS ACCEPTED ATTACK: %s', attack)
        if self.failures:
            raise AssertionError('%d of %d cases failed:\n  %s' % (
                len(self.failures), len(self.results), '\n  '.join(self.failures)))

    # Blocks -----------------------------------------------------------------

    def build_block(self, txs=(), coinbase_outputs=(), node=None, parent=None, time_offset=1):
        node = node or self.main_node
        parent = parent or node.getbestblockhash()
        header = node.getblockheader(parent)
        self.block_counter += 1
        coinbase = create_coinbase(header['height'] + 1)
        # The counter keeps two candidates on one parent from sharing a hash
        coinbase.vin[0].scriptSig = bytes(coinbase.vin[0].scriptSig) + push(self.block_counter.to_bytes(4, 'little'))
        for script, amount in coinbase_outputs:
            coinbase.vout.append(CTxOut(amount, script))
        coinbase.rehash()
        block = create_block(int(parent, 16), coinbase, header['time'] + time_offset)
        block.nVersion = header['version']
        for tx in txs:
            tx.rehash()
            block.vtx.append(tx)
        if any(not tx.wit.is_null() for tx in block.vtx[1:]):
            add_witness_commitment(block)
        else:
            block.hashMerkleRoot = block.calc_merkle_root()
        block.solve()
        return block

    def _sync_chain_nodes(self):
        if self.queue_nodes:
            sync_blocks([self.main_node] + self.queue_nodes)

    def accept_block(self, txs=(), coinbase_outputs=(), node=None):
        """The block must connect."""
        node = node or self.main_node
        self._sync_chain_nodes()
        block = self.build_block(txs, coinbase_outputs, node=node)
        result = node.submitblock(block.serialize(True).hex())
        assert result is None, 'block refused: %s' % (result,)
        assert_equal(node.getbestblockhash(), block.hash)
        self._sync_chain_nodes()
        return block

    def _record_accepted(self, block, description):
        self.accepted_attacks.append('%s: block %s' % (description, block.hash))
        for node in [self.main_node] + self.queue_nodes:
            if block.hash == node.getbestblockhash():
                node.invalidateblock(block.hash)

    def reject_block(self, txs=(), reason=None, coinbase_outputs=(), description=''):
        """The block must not connect, on the inline node for the stated reason
        and on the check-queue node too."""
        self._sync_chain_nodes()
        node = self.main_node
        parent = node.getbestblockhash()
        block = self.build_block(txs, coinbase_outputs, node=node)
        serialized = block.serialize(True).hex()
        result = node.submitblock(serialized)
        if result is None:
            self._record_accepted(block, description or reason or 'unnamed')
            raise AssertionError('block accepted, expected %s: %s' % (reason, description))
        assert_equal(node.getbestblockhash(), parent)
        self.log.info('    block refused: %s', result)
        assert reason in result, 'block refused with %r, expected %r' % (result, reason)
        for other in self.queue_nodes:
            queue_result = other.submitblock(serialized)
            if queue_result is None:
                self._record_accepted(block, 'check-queue node only: ' + (description or reason))
                raise AssertionError('check-queue node accepted a block the inline node refused: %s' % description)
            assert_equal(other.getbestblockhash(), parent)
        return result

    def reject_mempool(self, tx, reason, node=None):
        node = node or self.main_node
        outcome = node.testmempoolaccept([tx.serialize_with_witness().hex()], True)[0]
        assert_equal(outcome['allowed'], False)
        self.log.info('    mempool refused: %s', outcome['reject-reason'])
        assert reason in outcome['reject-reason'], 'mempool refused with %r, expected %r' % (
            outcome['reject-reason'], reason)

    def accept_mempool(self, tx, node=None):
        node = node or self.main_node
        outcome = node.testmempoolaccept([tx.serialize_with_witness().hex()], True)[0]
        assert outcome['allowed'], 'mempool refused: %s' % outcome.get('reject-reason')

    def reject_everywhere(self, tx, reason, block_reason=None, description=''):
        """Refused for the stated reason by the mempool and in a submitted block."""
        self.reject_mempool(tx, reason)
        self.reject_block([tx], block_reason or reason, description=description or reason)

    def accept_everywhere(self, tx):
        """Accepted by the mempool and then in a submitted block."""
        self.accept_mempool(tx)
        return self.accept_block([tx])

    def mine(self, count=1, node=None):
        node = node or self.main_node
        node.generate(count)
        self._sync_chain_nodes()

    # Wallet-backed construction --------------------------------------------

    def key_holder(self, node=None):
        node = node or self.main_node
        destination = node.getnewpqassetaddress()
        address = destination.split('|')[1]
        script = bytes.fromhex(node.validateaddress(address)['scriptPubKey'])
        assert_equal(script[:2], bytes([OP_2, 0x20]))
        return Holder(HOLD_KEY, script[2:], destination, address=address)

    def script_holder(self, node=None):
        node = node or self.main_node
        result = node.addpqmultisigaddress(1, [node.getnewpqaddress()])
        script = bytes.fromhex(result['witness_script'])
        return Holder(HOLD_SCRIPT, sha256(script), result['asset_destination'], script=script,
                      address=result['address'])

    def p2ah_holder(self, required, names, node=None):
        node = node or self.main_node
        info = node.createassetauthaddress(required, names)
        node.addassetauthaddress(required, names)
        preimage = bytes.fromhex(info['preimage'])
        assert_equal(preimage, preimage_bytes(required, names))
        return Holder(HOLD_P2AH, sha256(preimage), info['address'], preimage=preimage,
                      address=info['address'])

    def lock_outputs(self, tx, node=None):
        """Keep ordinary wallet sends off these coins."""
        node = node or self.main_node
        tx.rehash()
        node.lockunspent(False, [{'txid': tx.hash, 'vout': index} for index in range(len(tx.vout))])

    def classical_coin(self, needed, node=None):
        node = node or self.main_node
        coins = [coin for coin in node.listunspent()
                 if coin['spendable'] and not coin['address'].startswith('rcrt') and coin['amount'] * COIN >= needed]
        assert coins, 'no classical coin of %d' % needed
        coin = max(coins, key=lambda entry: entry['amount'])
        return {'txid': coin['txid'], 'vout': coin['vout'], 'value': int(coin['amount'] * COIN)}

    def funding_tx(self, outputs, node=None, fee=COIN // 100):
        """A signed transaction paying (script, amount) outputs, change at the end."""
        node = node or self.main_node
        total = sum(amount for _, amount in outputs)
        coin = self.classical_coin(total + fee, node)
        change = bytes.fromhex(node.validateaddress(node.getnewaddress())['scriptPubKey'])
        tx = make_tx([coin], list(outputs) + [(change, coin['value'] - total - fee)])
        self.sign(tx, [0], node=node)
        return tx

    def fund(self, outputs, node=None):
        """Mine a funding transaction and return its coins."""
        tx = self.funding_tx(outputs, node)
        self.accept_block([tx])
        self.lock_outputs(tx, node)
        return [tx_coin(tx, index) for index in range(len(outputs))]

    def sign(self, tx, indices, hashtype='ALL', node=None, prevtxs=None):
        """Sign only the listed inputs with the wallet, leaving the others as built."""
        node = node or self.main_node
        bare = clone_tx(tx)
        for index in range(len(bare.vin)):
            bare.vin[index].scriptSig = b''
        bare.wit.vtxinwit = []
        response = node.signrawtransaction(bare.serialize_with_witness().hex(), prevtxs, None, hashtype)
        signed = from_hex(CTransaction(), response['hex'])
        for index in indices:
            tx.vin[index].scriptSig = signed.vin[index].scriptSig
            stack = get_witness(signed, index)
            set_witness(tx, index, stack)
            assert bytes(tx.vin[index].scriptSig) or stack, 'input %d not signed: %s' % (index, response.get('errors'))
        return tx

    def issue(self, name, holder, amount=10, node=None):
        """Issue through the wallet and return the asset and owner-token coins."""
        node = node or self.main_node
        txid = node.issue(name, amount, holder.destination)[0]
        self.mine(1)
        decoded = self.main_node.getrawtransaction(txid, True)
        coins = {}
        for out in decoded['vout']:
            asset = out['scriptPubKey'].get('asset')
            if asset:
                coins[asset['name']] = {'txid': txid, 'vout': out['n'],
                                        'spk': bytes.fromhex(out['scriptPubKey']['hex']),
                                        'value': int(out['value'] * COIN)}
        assert_equal(sorted(coins), sorted([name, name + '!']))
        # Sanity check the Python builder against what the wallet builds, but the
        # issue marker differs for a new asset, so compare the owner prefix only
        assert_equal(coins[name]['spk'][:25], holder.asset(name)[:25])
        return coins[name], coins[name + '!']
