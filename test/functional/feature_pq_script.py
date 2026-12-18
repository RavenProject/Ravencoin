#!/usr/bin/env python3
# Copyright (c) 2026 The Raven Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.

"""RIP-25 witness v3 post-quantum scripts through the wallet and RPC.

Covers shared and fully owned m-of-n scripts, timelocks, and assets held at a
script: issue, transfer, change, reissue with a script-held owner token, and
multi-party spends through raw transactions. Every asset paid to a script
carries a pin (RVN to the same script, src/consensus/pqanchorbind.h): the
wallet adds it, hand-built transactions must add it themselves.
"""

from decimal import Decimal

from test_framework.test_framework import RavenTestFramework
from test_framework.util import assert_equal, assert_raises_rpc_error, connect_nodes_bi

OP_DROP = 0x75
OP_CHECKSIG = 0xac
OP_CLTV = 0xb1
OP_CSV = 0xb2

ACTIVATION_ARGS = ['-assetindex', '-fallbackfee=0.0001',
                   '-vbparams=pq_assets:0:999999999999']
# OP_1 OP_3 <20-byte holder id> ...: an asset held at a PQ script
HELD_AT_SCRIPT = '5153'
FEE = Decimal('0.5')
SAT = Decimal('0.00000001')


def push(data):
    size = len(data)
    if size < 0x4c:
        return bytes([size]) + data
    if size <= 0xff:
        return bytes([0x4c, size]) + data
    return bytes([0x4d]) + size.to_bytes(2, 'little') + data


def script_number(value):
    """Minimal CScriptNum push for a positive value."""
    if 1 <= value <= 16:
        return bytes([0x50 + value])
    data = bytearray()
    while value:
        data.append(value & 0xff)
        value >>= 8
    if data[-1] & 0x80:
        data.append(0)
    return push(bytes(data))


def timelocked_script(lock, opcode, pubkey_hex):
    pubkey = bytes.fromhex(pubkey_hex)
    return (script_number(lock) + bytes([opcode, OP_DROP]) + push(pubkey) +
            bytes([OP_CHECKSIG])).hex()


class PQScriptTest(RavenTestFramework):
    def set_test_params(self):
        self.setup_clean_chain = True
        self.num_nodes = 3
        self.extra_args = [ACTIVATION_ARGS] * 3

    def mine(self, count=1):
        self.nodes[0].generate(count)
        self.sync_all()

    def new_key(self, node):
        return node.getpqpubkey(node.getnewpqaddress())

    def find_output(self, txid, address):
        """The outpoint and amount paying an address."""
        tx = self.nodes[0].getrawtransaction(txid, True)
        for out in tx['vout']:
            if address in out['scriptPubKey'].get('addresses', []):
                return out['n'], out['value']
        raise AssertionError('no output to %s in %s' % (address, txid))

    def rvn_to(self, txid, address):
        """Values of the RVN outputs paying an address, in output order."""
        tx = self.nodes[0].getrawtransaction(txid, True)
        return [out['value'] for out in tx['vout']
                if 'asset' not in out['scriptPubKey']
                and out['scriptPubKey'].get('addresses') == [address]]

    def fund(self, address, amount):
        txid = self.nodes[0].sendtoaddress(address, amount)
        self.mine()
        vout, value = self.find_output(txid, address)
        return {'txid': txid, 'vout': vout}, value

    def asset_outputs(self, txid):
        """(asset name, scriptPubKey hex) of each asset output."""
        tx = self.nodes[0].getrawtransaction(txid, True)
        return [(out['scriptPubKey']['asset']['name'], out['scriptPubKey']['hex'])
                for out in tx['vout'] if 'asset' in out['scriptPubKey']]

    def balance(self, node, asset):
        return node.listmyassets(asset).get(asset, Decimal(0))

    def run_test(self):
        self.mine(870)
        info = self.nodes[0].getblockchaininfo()['bip9_softforks']
        assert_equal(info['pq_assets']['status'], 'active')
        assert_equal(info['transfer_script']['status'], 'active')

        self.test_rpc_errors()
        self.test_shared_multisig()
        self.test_fully_owned_multisig()
        self.test_cltv()
        self.test_csv()
        self.test_assets_at_owned_script()
        self.test_assets_at_shared_script()

    def test_rpc_errors(self):
        self.log.info('RPC input checks')
        node = self.nodes[0]
        key = self.new_key(node)
        assert_equal(len(key), 2 * 1312)
        assert_raises_rpc_error(-5, 'Not a post-quantum', node.getpqpubkey, node.getnewaddress())
        assert_raises_rpc_error(-8, 'nrequired', node.addpqmultisigaddress, 0, [key])
        assert_raises_rpc_error(-8, 'nrequired', node.addpqmultisigaddress, 2, [key])
        assert_raises_rpc_error(-8, 'nrequired', node.addpqmultisigaddress, 1, [key] * 17)
        # An ECDSA key can't enter a v3 script through the wallet
        ecdsa = node.validateaddress(node.getnewaddress())['pubkey']
        assert_raises_rpc_error(-5, '1312-byte', node.addpqmultisigaddress, 1, [ecdsa])
        # A key the wallet doesn't hold has to be given as a public key
        other = self.nodes[1].getnewpqaddress()
        assert_raises_rpc_error(-5, 'not in the wallet', node.addpqmultisigaddress, 1, [other])
        assert_raises_rpc_error(-8, 'witness_script', node.createpqscriptaddress, 'zz')
        assert_raises_rpc_error(-8, 'witness_script', node.importpqscript, 'ab' * 25601)

    def test_shared_multisig(self):
        self.log.info('2-of-3 shared across three wallets')
        keys = [self.new_key(node) for node in self.nodes]
        results = [node.addpqmultisigaddress(2, keys) for node in self.nodes]
        address = results[0]['address']
        for result in results:
            assert_equal(result['address'], address)
            assert_equal(result['ismine'], False)
            assert_equal(result['template'], 'multisig')
            assert_equal(result['sigsrequired'], 2)
            assert_equal(result['keys'], 3)
        assert_equal(self.nodes[0].createpqscriptaddress(results[0]['witness_script'])['address'], address)

        outpoint, value = self.fund(address, 10)
        # Tracked as watch-only by every signer, never counted as spendable
        for node in self.nodes:
            unspent = node.listunspent(1, 9999999, [address])
            assert_equal(len(unspent), 1)
            assert_equal(unspent[0]['spendable'], False)

        dest = self.nodes[1].getnewpqaddress()
        raw = self.nodes[0].createrawtransaction([outpoint], {dest: value - FEE})
        first = self.nodes[0].signrawtransaction(raw)
        assert_equal(first['complete'], False)
        assert_raises_rpc_error(-26, '', self.nodes[0].sendrawtransaction, first['hex'])

        second = self.nodes[1].signrawtransaction(raw)
        assert_equal(second['complete'], False)

        # combinerawtransaction merges partial signatures, in either order
        combined = self.nodes[2].combinerawtransaction([first['hex'], second['hex']])
        assert_equal(combined, self.nodes[2].combinerawtransaction([second['hex'], first['hex']]))
        # Signing on top of a partial transaction completes it as well
        chained = self.nodes[1].signrawtransaction(first['hex'])
        assert_equal(chained['complete'], True)

        txid = self.nodes[2].sendrawtransaction(combined)
        self.sync_all()
        self.mine()
        assert self.nodes[0].getrawtransaction(txid, True)['confirmations'] > 0

    def test_fully_owned_multisig(self):
        self.log.info('2-of-2 with both keys in one wallet')
        node = self.nodes[0]
        result = node.addpqmultisigaddress(2, [node.getnewpqaddress(), node.getnewpqaddress()])
        assert_equal(result['ismine'], True)
        address = result['address']
        outpoint, value = self.fund(address, 5)
        unspent = node.listunspent(1, 9999999, [address])
        assert_equal(len(unspent), 1)
        assert_equal(unspent[0]['spendable'], True)

        raw = node.createrawtransaction([outpoint], {self.nodes[1].getnewpqaddress(): value - FEE})
        signed = node.signrawtransaction(raw)
        assert_equal(signed['complete'], True)
        node.sendrawtransaction(signed['hex'])
        self.sync_all()
        self.mine()

        # The script and its coins survive a restart
        result = node.addpqmultisigaddress(2, [node.getnewpqaddress(), node.getnewpqaddress()])
        self.fund(result['address'], 3)
        self.restart_node(0, ACTIVATION_ARGS)
        for other in (1, 2):
            connect_nodes_bi(self.nodes, 0, other)
        node = self.nodes[0]
        unspent = node.listunspent(1, 9999999, [result['address']])
        assert_equal(len(unspent), 1)
        assert_equal(unspent[0]['spendable'], True)
        assert_equal(node.validateaddress(result['address'])['isvalid'], True)

    def test_cltv(self):
        self.log.info('CLTV: watched, not selected, spendable once the lock passes')
        node = self.nodes[0]
        lock = node.getblockcount() + 5
        script = timelocked_script(lock, OP_CLTV, self.new_key(node))
        result = node.importpqscript(script, 'cltv')
        assert_equal(result['template'], 'single-key')
        # Coin selection can't satisfy a lock, so it must not treat this as spendable
        assert_equal(result['ismine'], False)
        outpoint, value = self.fund(result['address'], 7)
        unspent = node.listunspent(1, 9999999, [result['address']])
        assert_equal(unspent[0]['spendable'], False)

        # Ordinary sends keep working while the locked coin is in the wallet
        node.sendtoaddress(self.nodes[1].getnewaddress(), 1)
        self.mine()

        dest = self.nodes[1].getnewpqaddress()
        too_early = node.createrawtransaction([outpoint], {dest: value - FEE}, lock - 1)
        assert_equal(node.signrawtransaction(too_early)['complete'], False)

        raw = node.createrawtransaction(
            [dict(outpoint, sequence=0xfffffffe)], {dest: value - FEE}, lock)
        signed = node.signrawtransaction(raw)
        assert_equal(signed['complete'], True)
        assert_raises_rpc_error(-26, 'non-final', node.sendrawtransaction, signed['hex'])
        self.mine(max(0, lock - node.getblockcount()))
        node.sendrawtransaction(signed['hex'])
        self.sync_all()
        self.mine()

    def test_csv(self):
        self.log.info('CSV: relative lock')
        node = self.nodes[0]
        script = timelocked_script(3, OP_CSV, self.new_key(node))
        result = node.importpqscript(script)
        assert_equal(result['ismine'], False)
        outpoint, value = self.fund(result['address'], 4)

        dest = self.nodes[1].getnewpqaddress()
        short = node.createrawtransaction([dict(outpoint, sequence=2)], {dest: value - FEE})
        assert_equal(node.signrawtransaction(short)['complete'], False)

        raw = node.createrawtransaction([dict(outpoint, sequence=3)], {dest: value - FEE})
        signed = node.signrawtransaction(raw)
        assert_equal(signed['complete'], True)
        assert_raises_rpc_error(-26, 'non-BIP68-final', node.sendrawtransaction, signed['hex'])
        self.mine(3)
        node.sendrawtransaction(signed['hex'])
        self.sync_all()
        self.mine()

    def test_assets_at_owned_script(self):
        self.log.info('Assets at a script the wallet can sign for alone')
        node = self.nodes[0]
        peer = self.nodes[1]
        result = node.addpqmultisigaddress(2, [node.getnewpqaddress(), node.getnewpqaddress()])
        address, holder = result['address'], result['asset_destination']
        assert holder.endswith(address)
        self.fund(address, 20)

        txid = node.issue('V3ASSET', 1000, holder)[0]
        self.mine()
        outputs = self.asset_outputs(txid)
        assert_equal(sorted(name for name, _ in outputs), ['V3ASSET', 'V3ASSET!'])
        for _, script in outputs:
            assert script.startswith(HELD_AT_SCRIPT), script
        assert_equal(self.balance(node, 'V3ASSET'), 1000)

        # The issue pays the script a 1 sat pin linked to both outputs
        assert_equal(self.rvn_to(txid, address), [SAT])

        self.log.info('transfer: change returns to the script under a new pin')
        recipient = peer.getnewpqassetaddress()
        txid = node.transfer('V3ASSET', 100, recipient)[0]
        self.sync_all()
        self.mine()
        assert_equal(self.balance(node, 'V3ASSET'), 900)
        assert_equal(self.balance(peer, 'V3ASSET'), 100)
        scripts = dict()
        for name, script in self.asset_outputs(txid):
            scripts.setdefault(script[:4], []).append(name)
        assert_equal(scripts[HELD_AT_SCRIPT], ['V3ASSET'])
        assert_equal(scripts['5151'], ['V3ASSET'])
        # The ordinary 20 RVN signed and returns in full after the new pin;
        # the recipient is pinned too. A v3 program paid as v2 could never be
        # spent, so the wallet must pay it as v3: the issue pin, the new pin
        # and the returned signer all sit at the v3 address.
        assert_equal(self.rvn_to(txid, address), [SAT, Decimal('20')])
        assert_equal(self.rvn_to(txid, recipient.split('|')[1]), [SAT])
        assert_equal(sorted(u['amount'] for u in node.listunspent(1, 9999999, [address])),
                     [SAT, SAT, Decimal('20')])

        self.log.info('transfer: explicit change to another script')
        other = node.addpqmultisigaddress(1, [node.getnewpqaddress()])
        self.fund(address, 2)
        txid = node.transfer('V3ASSET', 50, recipient, '', 0, '', other['asset_destination'])[0]
        self.sync_all()
        self.mine()
        assert_equal(self.balance(node, 'V3ASSET'), 850)
        assert_equal(self.balance(peer, 'V3ASSET'), 150)
        # The explicit change script got its own pin
        assert_equal(self.rvn_to(txid, other['address']), [SAT])
        node.transfer('V3ASSET', 1, recipient)
        self.sync_all()
        self.mine()
        assert_equal(self.balance(node, 'V3ASSET'), 849)

        self.log.info('reissue: a script-held owner token authorizes and stays at the script')
        txid = node.reissue('V3ASSET', 25, holder)[0]
        self.mine()
        assert_equal(self.balance(node, 'V3ASSET'), 874)
        assert_equal(self.balance(node, 'V3ASSET!'), 1)
        for name, script in self.asset_outputs(txid):
            if name == 'V3ASSET!':
                assert script.startswith(HELD_AT_SCRIPT), script

        self.log.info('Issuing to a PQ script with no RVN adds a 1 sat pin')
        anchored = node.addpqmultisigaddress(1, [node.getnewpqaddress()])
        node.issue('AUTOANCHOR', 10, anchored['asset_destination'])
        self.mine()
        unspent = node.listunspent(1, 9999999, [anchored['address']])
        assert_equal([u['amount'] for u in unspent], [SAT])
        pin = unspent[0]
        txid = node.transfer('AUTOANCHOR', 1, recipient)[0]
        self.sync_all()
        self.mine()
        assert_equal(self.balance(node, 'AUTOANCHOR'), 9)
        # Only the pin could sign, so its whole batch moved with it and the
        # unsent assets came back to the script under a new pin
        spent = {(vin['txid'], vin['vout']) for vin in node.getrawtransaction(txid, True)['vin']}
        assert (pin['txid'], pin['vout']) in spent
        assert_equal(sorted(name for name, script in self.asset_outputs(txid)
                            if script.startswith(HELD_AT_SCRIPT)), ['AUTOANCHOR', 'AUTOANCHOR!'])
        unspent = node.listunspent(1, 9999999, [anchored['address']])
        assert_equal([u['amount'] for u in unspent], [SAT])

        self.log.info('-pqpinamount sets the pin the wallet pays a script')
        self.restart_node(0, ACTIVATION_ARGS + ['-pqpinamount=0.00000007'])
        for other in (1, 2):
            connect_nodes_bi(self.nodes, 0, other)
        node = self.nodes[0]
        pinned = node.addpqmultisigaddress(1, [node.getnewpqaddress()])
        txid = node.issue('PINAMOUNT', 10, pinned['asset_destination'])[0]
        self.mine()
        assert_equal(self.rvn_to(txid, pinned['address']), [7 * SAT])
        node.transfer('PINAMOUNT', 1, recipient)
        self.sync_all()
        self.mine()
        assert_equal(self.balance(node, 'PINAMOUNT'), 9)
        self.restart_node(0, ACTIVATION_ARGS)
        for other in (1, 2):
            connect_nodes_bi(self.nodes, 0, other)

    def test_assets_at_shared_script(self):
        self.log.info('Assets in 2-of-3 custody: visible to all signers, moved by raw transaction')
        keys = [self.new_key(node) for node in self.nodes]
        results = [node.addpqmultisigaddress(2, keys) for node in self.nodes]
        address, holder = results[0]['address'], results[0]['asset_destination']
        node = self.nodes[0]

        issuer = node.getnewpqassetaddress()
        node.issue('SHAREDASSET', 100, issuer)
        self.mine()
        # One transaction funds the issuer's anchor and the shared script's anchor
        funding = node.sendmany('', {issuer.split('|')[1]: 2, address: 9})
        self.mine()
        anchor_vout, anchor_value = self.find_output(funding, address)
        anchor = {'txid': funding, 'vout': anchor_vout}
        txid = node.transfer('SHAREDASSET', 40, holder)[0]
        self.sync_all()
        self.mine()

        # No signer alone may treat the holding as spendable
        assert_equal(self.balance(node, 'SHAREDASSET'), 60)
        assert_equal(self.balance(self.nodes[1], 'SHAREDASSET'), 0)
        # Every signer has the transaction, as watch-only
        for peer in self.nodes[1:]:
            assert_equal(peer.gettransaction(txid, True)['txid'], txid)

        asset_vout = None
        tx = node.getrawtransaction(txid, True)
        for out in tx['vout']:
            if out['scriptPubKey']['hex'].startswith(HELD_AT_SCRIPT):
                asset_vout = out['n']
        assert asset_vout is not None

        recipient = self.nodes[2].getnewpqassetaddress()
        change = self.nodes[0].getnewpqaddress()
        recipient_pq = recipient.split('|')[1]
        # createrawtransaction adds no pin: a hand-built move must pay the
        # recipient RVN itself, or consensus refuses it
        no_pin = node.createrawtransaction(
            [anchor, {'txid': txid, 'vout': asset_vout}],
            {recipient: {'transfer': {'SHAREDASSET': 40}}, change: anchor_value - FEE})
        no_pin = self.nodes[2].signrawtransaction(self.nodes[0].signrawtransaction(no_pin)['hex'])
        assert_equal(no_pin['complete'], True)
        assert_raises_rpc_error(-26, 'bad-pq-pin-missing', node.sendrawtransaction, no_pin['hex'])

        raw = node.createrawtransaction(
            [anchor, {'txid': txid, 'vout': asset_vout}],
            {recipient: {'transfer': {'SHAREDASSET': 40}}, recipient_pq: SAT,
             change: anchor_value - FEE - SAT})

        # Without the anchor input consensus refuses the move, even when
        # classical RVN pays the pin and the fee
        classic = node.getnewaddress()
        fee_input, fee_value = self.fund(classic, 2)
        no_anchor = node.createrawtransaction(
            [fee_input, {'txid': txid, 'vout': asset_vout}],
            {recipient: {'transfer': {'SHAREDASSET': 40}}, recipient_pq: SAT,
             classic: fee_value - FEE - SAT})
        assert_raises_rpc_error(-26, 'bad-pq-asset-anchor', node.sendrawtransaction, no_anchor)

        first = self.nodes[0].signrawtransaction(raw)
        assert_equal(first['complete'], False)
        second = self.nodes[2].signrawtransaction(first['hex'])
        assert_equal(second['complete'], True)
        self.nodes[2].sendrawtransaction(second['hex'])
        self.sync_all()
        self.mine()
        assert_equal(self.balance(self.nodes[2], 'SHAREDASSET'), 40)


if __name__ == '__main__':
    PQScriptTest().main()
