#!/usr/bin/env python3
# Copyright (c) 2026 The Raven Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.

"""Attacks on RIP-25 protected assets that must fail.

Each case builds the attacker's transaction by hand, because the wallet would
never produce it.
"""

import configparser
from decimal import Decimal
import hashlib
from test_framework.ripemd160 import ripemd160 as _ripemd160
import os

from test_framework.blocktools import add_witness_commitment, create_block, create_coinbase
from test_framework.authproxy import JSONRPCException
from test_framework.mininode import COutPoint, CTransaction, CTxIn, CTxInWitness, CTxOut, from_hex
from test_framework.test_framework import RavenTestFramework
from test_framework import util as test_util
from test_framework.util import assert_equal, assert_raises_rpc_error

ACTIVATION_ARGS = ['-assetindex', '-fallbackfee=0.0001',
                   '-vbparams=pq_assets:0:999999999999']


def push(data):
    size = len(data)
    if size < 0x4c:
        return bytes([size]) + data
    if size <= 0xff:
        return bytes([0x4c, size]) + data
    return bytes([0x4d]) + size.to_bytes(2, 'little') + data


class RIP25AttacksTest(RavenTestFramework):
    def set_test_params(self):
        self.setup_clean_chain = True
        self.num_nodes = 2
        self.extra_args = [ACTIVATION_ARGS] * 2

    def mine(self, count=1):
        self.nodes[0].generate(count)
        self.sync_all()

    def utxos_of(self, txid, predicate):
        tx = self.nodes[0].getrawtransaction(txid, True)
        return [{'txid': txid, 'vout': out['n'], 'value': out['value'], 'spk': out['scriptPubKey']}
                for out in tx['vout'] if predicate(out['scriptPubKey'])]

    def output_for(self, node, address, amount):
        """The CTxOut the node would build to pay an address or asset destination."""
        funding = self.nodes[0].listunspent()[0]
        raw = node.createrawtransaction([{'txid': funding['txid'], 'vout': funding['vout']}], {address: amount})
        return from_hex(CTransaction(), raw).vout[0]

    def submit_in_block(self, tx):
        """Mine a block holding tx directly, as a miner could. Returns the reject reason."""
        node = self.nodes[0]
        parent = node.getbestblockhash()
        header = node.getblockheader(parent)
        block = create_block(int(parent, 16), create_coinbase(header['height'] + 1), header['time'] + 1)
        block.nVersion = header['version']
        block.vtx.append(tx)
        add_witness_commitment(block)
        block.solve()
        result = node.submitblock(block.serialize(with_witness=True).hex())
        if result is None:
            assert_equal(node.getbestblockhash(), block.hash)
            return None
        # Script failures on the check queue report no reason of their own, so take
        # the cause from the log. It must be the script check, nothing earlier.
        assert_equal(node.getbestblockhash(), parent)
        log_path = os.path.join(node.datadir, 'regtest', 'debug.log')
        with open(log_path, encoding='utf-8', errors='replace') as log:
            tail = log.read()[-6000:]
        return result if 'ConnectBlock: CheckQueue failed' in tail else 'not a script failure: ' + result

    def run_test(self):
        config = configparser.ConfigParser()
        config.read_file(open(os.path.join(os.path.dirname(os.path.realpath(__file__)), '..', 'config.ini')))
        test_util.x16r_hash_cmd = os.path.normpath(os.path.join(
            config['environment']['BUILDDIR'], 'src', 'test', 'test_raven_hash' + config['environment']['EXEEXT']))
        self.mine(870)
        for sighash in ('SINGLE|ANYONECANPAY', 'NONE|ANYONECANPAY', 'NONE', 'SINGLE'):
            self.test_anchor_sighash_sweep(sighash)
        self.test_anchor_sighash_all_is_fine()
        self.test_wallet_refuses_narrow_anchor_signature()
        self.test_freeze_on_p2ah_holder()
        self.test_p2sh_wrapped_p2ah()

    def test_anchor_sighash_sweep(self, sighash):
        self.log.info('Anchor signed %s: anyone adding the asset inputs must be refused', sighash)
        victim, attacker = self.nodes
        tag = ''.join(ch for ch in sighash if ch.isalpha())[:12]
        name = 'SWEEP' + tag
        script = victim.addpqmultisigaddress(1, [victim.getnewpqaddress()])
        victim.issue(name, 100, script['asset_destination'])
        self.mine()
        funding = victim.sendtoaddress(script['address'], 5)
        self.mine()
        anchor = self.utxos_of(funding, lambda spk: script['address'] in spk.get('addresses', []))[0]

        # The victim signs only an RVN payment, say the RVN side of a swap offer
        offer = victim.createrawtransaction(
            [{'txid': anchor['txid'], 'vout': anchor['vout']}],
            {victim.getnewpqaddress(): anchor['value'] - Decimal('0.5')})
        signed = victim.signrawtransaction(offer, None, None, sighash)
        assert_equal(signed['complete'], True)

        # The attacker adds the victim's asset coins and takes them
        tx = from_hex(CTransaction(), signed['hex'])
        coins = self.asset_coins(name)
        for coin in coins:
            tx.vin.append(CTxIn(COutPoint(int(coin['txid'], 16), coin['vout']), b'', 0xffffffff))
        recipient = attacker.getnewpqassetaddress()
        tx.vout.append(self.output_for(attacker, recipient, {'transfer': {name: 100}}))
        # The attacker pins the destination, as every asset payment to a PQ address must,
        # so the refusal comes from the narrow signature and not from the pin rule
        tx.vout.append(self.output_for(attacker, recipient.split('|')[1], Decimal('0.00000001')))
        try:
            txid = attacker.sendrawtransaction(tx.serialize_with_witness().hex())
        except JSONRPCException as e:
            self.log.info('  refused: %s', e.error['message'])
            if sighash.endswith('ANYONECANPAY'):
                assert 'hash type' in e.error['message'], e.error['message']
                # Consensus must refuse it too, not only relay policy
                reason = self.submit_in_block(tx)
                assert_equal(reason, 'block-validation-failed')
            return
        raise AssertionError('attacker swept the assets with %s: %s' % (sighash, txid))

    def asset_coins(self, name):
        return self.asset_coins_since(name, 4)

    def asset_coins_since(self, name, depth):
        node = self.nodes[0]
        best = node.getblockcount()
        coins = []
        for height in range(best, max(0, best - depth), -1):
            block = node.getblock(node.getblockhash(height), 2)
            for tx in block['tx']:
                for out in tx['vout']:
                    asset = out['scriptPubKey'].get('asset')
                    if asset and asset['name'] == name:
                        coins.append({'txid': tx['txid'], 'vout': out['n']})
        assert coins, 'no coin for ' + name
        return coins

    def test_anchor_sighash_all_is_fine(self):
        self.log.info('The same flow with SIGHASH_ALL moves only what was signed')
        node, peer = self.nodes
        script = node.addpqmultisigaddress(1, [node.getnewpqaddress()])
        node.issue('ALLOK', 100, script['asset_destination'])
        self.mine()
        node.sendtoaddress(script['address'], 5)
        self.mine()
        txid = node.transfer('ALLOK', 10, peer.getnewpqassetaddress())[0]
        tx = from_hex(CTransaction(), node.getrawtransaction(txid))
        # Positive control: the block helper does mine a valid transaction
        assert_equal(self.submit_in_block(tx), None)
        self.sync_all()
        self.mine()
        assert_equal(peer.listmyassets('ALLOK')['ALLOK'], 10)

    def test_wallet_refuses_narrow_anchor_signature(self):
        self.log.info('signrawtransaction refuses a narrow signature on an anchor it can see is one')
        node, peer = self.nodes
        script = node.addpqmultisigaddress(1, [node.getnewpqaddress()])
        node.issue('NARROW', 100, script['asset_destination'])
        self.mine()
        funding = node.sendtoaddress(script['address'], 5)
        self.mine()
        anchor = self.utxos_of(funding, lambda spk: script['address'] in spk.get('addresses', []))[0]
        coin = self.asset_coins_since('NARROW', 2)[0]
        raw = node.createrawtransaction(
            [{'txid': anchor['txid'], 'vout': anchor['vout']}, coin],
            {peer.getnewpqassetaddress(): {'transfer': {'NARROW': 100}},
             node.getnewpqaddress(): anchor['value'] - Decimal('0.5')})
        assert_raises_rpc_error(-8, 'require SIGHASH_ALL', node.signrawtransaction, raw, None, None,
                                'SINGLE|ANYONECANPAY')

    def test_freeze_on_p2ah_holder(self):
        self.log.info('A freeze on a P2AH holder stops its restricted asset moving')
        node, peer = self.nodes
        key = node.getnewpqassetaddress()
        node.issue('FRZROOT', 10, key)
        self.mine()
        node.sendtoaddress(key.split('|')[1], 3)
        self.mine()
        node.issuerestrictedasset('$FRZROOT', 100, 'true', key)
        self.mine()
        vault = node.addassetauthaddress(1, ['FRZROOT!'])['address']
        node.sendtoaddress(key.split('|')[1], 3)
        self.mine()
        node.transfer('$FRZROOT', 40, vault)
        self.mine()
        node.sendmany('', {key.split('|')[1]: 3, vault: 3})
        self.mine()
        node.freezeaddress('$FRZROOT', vault)
        self.mine()
        assert_equal(node.checkaddressrestriction(vault, '$FRZROOT'), True)
        node.sendmany('', {key.split('|')[1]: 3, vault: 3})
        self.mine()
        recipient = peer.getnewpqassetaddress()
        assert_raises_rpc_error(None, 'frozen', node.spendassetauth, vault,
                                {recipient: {'transfer': {'$FRZROOT': 1}}})

    def test_p2sh_wrapped_p2ah(self):
        self.log.info('P2SH-wrapped P2AH has no owner rule, so it must not validate')
        node, peer = self.nodes
        holder = node.getnewpqassetaddress()
        node.issue('WRAPROOT', 10, holder)
        self.mine()
        # Anchor the owner, so WRAPROOT! traces back and the wallet builds the P2AH
        node.sendtoaddress(holder.split('|')[1], 3)
        self.mine()
        info = node.createassetauthaddress(1, ['WRAPROOT!'])
        preimage = bytes.fromhex(info['preimage'])
        program = hashlib.sha256(preimage).digest()
        redeem = bytes([0x54, 0x20]) + program
        # decodescript doesn't offer this address, so spell it out
        redeem_hash = _ripemd160(hashlib.sha256(redeem).digest())
        p2sh = node.decodescript((bytes([0xa9, 20]) + redeem_hash + bytes([0x87])).hex())['addresses'][0]
        txid = node.sendtoaddress(p2sh, 5)
        self.mine()
        coin = self.utxos_of(txid, lambda spk: p2sh in spk.get('addresses', []))[0]

        # No owner token moves: the attacker knows only the public preimage
        tx = CTransaction()
        tx.vin.append(CTxIn(COutPoint(int(txid, 16), coin['vout']), push(redeem), 0xffffffff))
        out = self.output_for(peer, peer.getnewpqaddress(), Decimal('4.5'))
        tx.vout.append(CTxOut(out.nValue, out.scriptPubKey))
        tx.wit.vtxinwit = [self.witness_with(preimage)]
        assert_raises_rpc_error(-26, 'mismatch', peer.sendrawtransaction, tx.serialize_with_witness().hex())
        reason = self.submit_in_block(tx)
        assert_equal(reason, 'block-validation-failed')

    @staticmethod
    def witness_with(item):
        wit = CTxInWitness()
        wit.scriptWitness.stack = [item]
        return wit


if __name__ == '__main__':
    RIP25AttacksTest().main()
