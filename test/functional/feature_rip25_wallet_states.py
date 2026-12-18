#!/usr/bin/env python3
# Copyright (c) 2026 The Raven Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.

"""RIP-25 through the wallet in states other tests skip.

Encrypted and locked wallets, rescans, backups and restores on a fresh node,
dumpwallet and importwallet, large multisig with fee estimation, P2SH wrapping,
state after a refused or abandoned spend, and two wallets watching one script
across a reorg.

Each node has one job:
  0 miner and funder
  1 encrypted wallet
  2 imports a script after its coins exist, and is the backup source
  3 fresh node for the restored backup
  4 fresh node for importwallet
  5 multisig under standard policy, holding nothing else
  6 -walletbroadcast=0, for abandoned transactions
  7 shares a script with node 0, for the reorg
"""

from decimal import Decimal
import os
import shutil

from test_framework.address import script_to_p2sh
from test_framework.messages import COIN, CTransaction
from test_framework.mininode import from_hex
from test_framework.rip25 import (
    HOLD_SCRIPT, Holder, RIP25TestBase, clone_tx, make_tx, p2sh_spk, sha256)
from test_framework.util import assert_equal, assert_raises_rpc_error, connect_nodes_bi, sync_blocks, sync_mempools

ARGS = ['-assetindex', '-fallbackfee=0.0001', '-vbparams=pq_assets:0:999999999999']
PASSPHRASE = 'correct horse battery staple'
UNLOCK_NEEDED = 'walletpassphrase'
RVN_FEE = Decimal('0.1')
# The wallet's default pin: the RVN output paid with an asset to a PQ address (src/consensus/pqanchorbind.h)
PIN = Decimal('0.00000001')


class RIP25WalletStatesTest(RIP25TestBase):
    def set_test_params(self):
        self.setup_clean_chain = True
        self.num_nodes = 8
        self.extra_args = [ARGS] * 8
        self.extra_args[5] = ARGS + ['-acceptnonstdtxn=0']
        self.extra_args[6] = ARGS + ['-walletbroadcast=0']

    def setup_network(self):
        self.setup_nodes()
        for index in range(1, self.num_nodes):
            connect_nodes_bi(self.nodes, 0, index)

    def sync(self):
        sync_blocks(self.nodes)

    def run_test(self):
        self.init_rip25()
        self.queue_nodes = []
        self.main_node = self.nodes[0]
        node = self.nodes[0]
        node.generate(870)
        self.sync()
        assert_equal(node.getblockchaininfo()['bip9_softforks']['assetauth']['status'], 'active')

        self.case('locked wallet refuses, unlocked wallet signs', self.test_encrypted)
        self.case('importpqscript and rescanblockchain find coins and assets', self.test_import_then_rescan)
        self.case('importpqscript and a -rescan restart find coins and assets', self.test_import_then_restart_rescan)
        self.case('backupwallet restores on a fresh node', self.test_backup_restore)
        self.case('dumpwallet and importwallet', self.test_dump_import)
        self.case('15-of-15 through the wallet', self.test_large_multisig, 15)
        self.case('16-of-16 through the wallet', self.test_large_multisig, 16)
        self.case('P2SH-wrapped v2 through the wallet', self.test_p2sh_wrapped, 2)
        self.case('P2SH-wrapped v3 through the wallet', self.test_p2sh_wrapped, 3)
        self.case('wallet consistent after a refused spend', self.test_after_rejected_spend)
        self.case('wallet consistent after abandontransaction', self.test_after_abandon)
        self.case('second wallet stays in sync across a reorg', self.test_shared_script_reorg)
        self.finish()

    # Helpers ----------------------------------------------------------------

    def pay(self, address, amount):
        txid = self.nodes[0].sendtoaddress(address, amount)
        self.nodes[0].generate(1)
        self.sync()
        return txid

    def out_index(self, txid, address):
        tx = self.nodes[0].getrawtransaction(txid, True)
        for out in tx['vout']:
            if address in out['scriptPubKey'].get('addresses', []):
                return out['n'], out['value']
        raise AssertionError('no output to %s' % address)

    def asset_out(self, txid, name):
        tx = self.nodes[0].getrawtransaction(txid, True)
        for out in tx['vout']:
            if out['scriptPubKey'].get('asset', {}).get('name') == name:
                return out['n']
        raise AssertionError('no output of %s' % name)

    def issue_to(self, name, destination, amount=10):
        txid = self.nodes[0].issue(name, amount, destination)[0]
        self.nodes[0].generate(1)
        self.sync()
        return txid

    def snapshot(self, node, assets=None):
        """Everything the wallet says it holds, for comparing before and after."""
        unspent = sorted((coin['txid'], coin['vout'], str(coin['amount']), coin['spendable'])
                         for coin in node.listunspent(0))
        return {'balance': str(node.getbalance()), 'unspent': unspent, 'assets': node.listmyassets(),
                'unconfirmed': str(node.getunconfirmedbalance())}

    # Encryption -------------------------------------------------------------

    def test_encrypted(self):
        node = self.nodes[1]
        funder = self.nodes[0]
        # Encrypt before making keys, so the PQ keys are encrypted too
        node.node_encrypt_wallet(PASSPHRASE)
        self.start_node(1, ARGS)
        connect_nodes_bi(self.nodes, 0, 1)
        self.sync()
        node = self.nodes[1]

        self.log.info('A locked wallet refuses to make PQ keys')
        assert_raises_rpc_error(-13, UNLOCK_NEEDED, node.getnewpqaddress)
        node.walletpassphrase(PASSPHRASE, 600)
        key = node.getnewpqaddress()
        holder = node.getnewpqassetaddress()
        script = node.addpqmultisigaddress(1, [node.getnewpqaddress()])
        # The asset sits at its own script, so the plain RVN spends below don't touch
        # its pin (only spendable along with the asset)
        asset_script = node.addpqmultisigaddress(1, [node.getnewpqaddress()])
        vault_name = 'WSLOCK'
        pubkey = node.getpqpubkey(key)
        assert_equal(len(pubkey), 2 * 1312)
        node.walletlock()

        # Assets at a key and at a script. The issue pins the owner token at the key,
        # so a P2AH naming that token traces back to a PQ-anchored owner. The 5 RVN
        # at the key holder is ordinary RVN that signs for its assets.
        self.issue_to(vault_name, holder)
        self.issue_to(vault_name + 'S', asset_script['asset_destination'])
        self.pay(holder.split('|')[1], 5)
        node.walletpassphrase(PASSPHRASE, 600)
        vault = node.addassetauthaddress(1, [vault_name + '!'])['address']
        node.walletlock()
        # Coins for every spend
        funding = funder.sendmany('', {key: 5, script['address']: 5, vault: 5})
        funder.generate(1)
        self.sync()

        destination = funder.getnewpqaddress()
        v2_vout, v2_value = self.out_index(funding, key)
        v3_vout, v3_value = self.out_index(funding, script['address'])
        raw_v2 = node.createrawtransaction([{'txid': funding, 'vout': v2_vout}], {destination: v2_value - RVN_FEE})
        raw_v3 = node.createrawtransaction([{'txid': funding, 'vout': v3_vout}], {destination: v3_value - RVN_FEE})
        before = self.snapshot(node)

        self.log.info('Locked: every signing path fails with the unlock error and changes nothing')
        assert_raises_rpc_error(-13, UNLOCK_NEEDED, node.signrawtransaction, raw_v2)
        assert_raises_rpc_error(-13, UNLOCK_NEEDED, node.signrawtransaction, raw_v3)
        assert_raises_rpc_error(-13, UNLOCK_NEEDED, node.sendtoaddress, destination, 1)
        assert_raises_rpc_error(-13, UNLOCK_NEEDED, node.transfer, vault_name, 1, holder)
        assert_raises_rpc_error(-13, UNLOCK_NEEDED, node.spendassetauth, vault, {destination: 1})
        assert_raises_rpc_error(-13, UNLOCK_NEEDED, node.dumpwallet, os.path.join(node.datadir, 'locked.txt'))
        assert_equal(self.snapshot(node), before)

        self.log.info('A locked wallet can still report its coins, and it cannot sign what it has not got')
        assert_equal(len(node.listunspent(1, 9999999, [key])), 1)
        assert_equal(node.listmyassets(vault_name)[vault_name], 10)
        assert_equal(node.listmyassets(vault_name + 'S')[vault_name + 'S'], 10)

        self.log.info('Unlocked: the same transactions sign and are accepted')
        node.walletpassphrase(PASSPHRASE, 600)
        signed_v2 = node.signrawtransaction(raw_v2)
        signed_v3 = node.signrawtransaction(raw_v3)
        assert_equal(signed_v2['complete'], True)
        assert_equal(signed_v3['complete'], True)
        node.sendrawtransaction(signed_v2['hex'])
        node.sendrawtransaction(signed_v3['hex'])

        self.log.info('A wrong passphrase stays wrong, and locking takes effect again')
        node.walletlock()
        assert_raises_rpc_error(-14, 'passphrase entered was incorrect', node.walletpassphrase, 'wrong', 60)
        assert_raises_rpc_error(-13, UNLOCK_NEEDED, node.transfer, vault_name, 1, holder)
        self.mine_all()
        self.log.info('Assets move once unlocked')
        node.walletpassphrase(PASSPHRASE, 600)
        funder.sendtoaddress(holder.split('|')[1], 2)
        self.mine_all()
        node.transfer(vault_name, 1, holder)
        self.mine_all()
        assert_equal(node.listmyassets(vault_name)[vault_name], 10)
        node.walletlock()

    def mine_all(self):
        """Mine the pool of every connected node on node 0."""
        sync_mempools([self.nodes[index] for index in range(self.num_nodes) if index != 6])
        self.nodes[0].generate(1)
        self.sync()

    # Import and rescan ------------------------------------------------------

    def import_then_find(self, node, name, find):
        """Coins and an asset arrive at a script before the wallet knows the script."""
        funder = self.nodes[0]
        # A script the wallet can sign for, never imported
        key = bytes.fromhex(node.getpqpubkey(node.getnewpqaddress()))
        script = bytes([0x51, 0x4d]) + len(key).to_bytes(2, 'little') + key + bytes([0x51, 0xae])
        info = funder.createpqscriptaddress(script.hex())
        self.pay(info['address'], 7)
        self.issue_to(name, info['asset_destination'])
        assert_equal(node.listunspent(0, 9999999, [info['address']]), [])
        assert_equal(node.listmyassets(name), {})

        result = node.importpqscript(script.hex())
        assert_equal(result['ismine'], True)
        self.log.info('Import alone does not rescan, as documented')
        assert_equal(node.listunspent(0, 9999999, [info['address']]), [])
        assert_equal(node.listmyassets(name), {})

        node = find()
        # The 7 paid, and the 1 sat pin the funder's issue paid to the program with the asset
        unspent = node.listunspent(1, 9999999, [info['address']])
        assert_equal(sorted(coin['amount'] for coin in unspent), [PIN, 7])
        assert_equal([coin['spendable'] for coin in unspent], [True, True])
        assert_equal(node.listmyassets(name)[name], 10)
        assert_equal(node.listmyassets(name + '!')[name + '!'], 1)

        self.log.info('And what it found can be spent')
        # The 7 at the program signs for the asset and goes back to the program in full
        # (after its new pin), so the fee comes from another coin of the wallet
        self.pay(node.getnewpqaddress(), 1)
        recipient = self.nodes[0].getnewpqassetaddress()
        node.transfer(name, 3, recipient)
        self.mine_all()
        assert_equal(node.listmyassets(name)[name], 7)
        assert_equal(self.nodes[0].listmyassets(name)[name], 3)

    def test_import_then_rescan(self):
        node = self.nodes[2]

        def rescan():
            node.rescanblockchain(860)
            return node

        self.import_then_find(node, 'WSRESCAN', rescan)

    def test_import_then_restart_rescan(self):
        node = self.nodes[2]

        def restart():
            self.restart_node(2, ARGS + ['-rescan'])
            connect_nodes_bi(self.nodes, 0, 2)
            self.sync()
            return self.nodes[2]

        self.import_then_find(node, 'WSRESTART', restart)

    # Backup -----------------------------------------------------------------

    def wallet_with_everything(self, node, tag):
        """A wallet holding keys, a script, a P2AH preimage and assets at each."""
        funder = self.nodes[0]
        key_dest = node.getnewpqassetaddress()
        script = node.addpqmultisigaddress(1, [node.getnewpqaddress()])
        self.issue_to(tag + 'K', key_dest)
        self.issue_to(tag + 'S', script['asset_destination'])
        # The issues pinned the owner tokens, so the P2AH naming the key's token traces
        # back to a PQ-anchored owner. Ordinary RVN at each holder signs later spends.
        funder.sendmany('', {key_dest.split('|')[1]: 5, script['address']: 5})
        funder.generate(1)
        self.sync()
        vault = node.addassetauthaddress(1, [tag + 'K!'])
        funder.sendmany('', {key_dest.split('|')[1]: 2, script['address']: 2, vault['address']: 5})
        funder.generate(1)
        self.sync()
        return {'key_dest': key_dest, 'script': script, 'vault': vault['address'], 'tag': tag}

    def test_backup_restore(self):
        source = self.nodes[2]
        items = self.wallet_with_everything(source, 'WSBACK')
        tag = items['tag']
        backup = os.path.join(source.datadir, 'wallet.backup')
        source.backupwallet(backup)
        before = self.snapshot(source)
        script_address = items['script']['address']

        self.log.info('Restore on a node that has never had this wallet')
        fresh = self.nodes[3]
        tip = self.nodes[0].getbestblockhash()
        self.stop_node(3)
        wallet = os.path.join(fresh.datadir, 'regtest', 'wallet.dat')
        os.remove(wallet)
        shutil.copyfile(backup, wallet)
        self.start_node(3, ARGS + ['-rescan'])
        connect_nodes_bi(self.nodes, 0, 3)
        self.sync()
        fresh = self.nodes[3]
        assert_equal(fresh.getbestblockhash(), tip)

        self.log.info('Coins and assets are all there')
        after = self.snapshot(fresh)
        assert_equal(after['balance'], before['balance'])
        assert_equal(after['unspent'], before['unspent'])
        assert_equal(after['assets'], before['assets'])

        self.log.info('The witness script survived: it can sign')
        unspent = fresh.listunspent(1, 9999999, [script_address])
        assert_equal(unspent[0]['spendable'], True)
        assert_equal(fresh.validateaddress(script_address)['ismine'], True)

        self.log.info('The preimage survived: the P2AH is known and spends')
        assert_equal(fresh.getassetauthinfo(items['vault'])['known'], True)
        assert_equal(len(fresh.listassetauthutxos(items['vault'])), 1)
        spent = fresh.spendassetauth(items['vault'], {self.nodes[0].getnewpqaddress(): 1})
        assert_equal(spent['owner_assets_moved'], [tag + 'K!'])
        self.mine_all()

        self.log.info('The script-held asset moves from the restored wallet')
        self.nodes[0].sendtoaddress(script_address, 2)
        self.mine_all()
        fresh.transfer(tag + 'S', 1, self.nodes[0].getnewpqassetaddress())
        self.mine_all()
        assert_equal(fresh.listmyassets(tag + 'S')[tag + 'S'], 9)
        # The source wallet learns the same from the chain
        assert_equal(source.listmyassets(tag + 'S')[tag + 'S'], 9)

    def test_dump_import(self):
        source = self.nodes[2]
        items = self.wallet_with_everything(source, 'WSDUMP')
        tag = items['tag']
        classical = source.getnewaddress()
        self.pay(classical, 3)
        path = os.path.join(source.datadir, 'wallet.dump')
        source.dumpwallet(path)
        assert os.path.getsize(path) > 0
        with open(path, encoding='utf-8') as dump:
            contents = dump.read()
        self.log.info('Preimages and witness scripts are not in the dump, as documented')
        assert items['script']['witness_script'] not in contents
        assert source.getassetauthinfo(items['vault'])['preimage'] not in contents
        self.log.info('The dump is %d bytes, %d lines', len(contents), contents.count('\n'))

        target = self.nodes[4]
        target.importwallet(path)
        self.sync()
        self.log.info('Classical keys come back')
        assert_equal(target.validateaddress(classical)['ismine'], True)
        assert_equal(len(target.listunspent(1, 9999999, [classical])), 1)

        self.log.info('Document what does not')
        script_address = items['script']['address']
        key_address = items['key_dest'].split('|')[1]
        key_mine = target.validateaddress(key_address)['ismine']
        script_mine = target.validateaddress(script_address)['ismine']
        known = target.getassetauthinfo(items['vault'])['known']
        assets = target.listmyassets()
        self.log.info('  after importwallet: PQ key ismine=%s, script ismine=%s, preimage known=%s, assets=%s',
                      key_mine, script_mine, known, assets)
        assert_equal(script_mine, False)
        assert_equal(known, False)
        assert_equal(target.listunspent(0, 9999999, [script_address]), [])
        assert_equal(key_mine, False)
        assert_equal(tag + 'K' in assets, False)
        assert_equal(tag + 'S' in assets, False)
        assert_raises_rpc_error(-4, 'Preimage not found', target.spendassetauth, items['vault'],
                                {target.getnewpqaddress(): 1})

    # Large multisig ---------------------------------------------------------

    def test_large_multisig(self, keys):
        node = self.nodes[5]
        funder = self.nodes[0]
        assert_equal(node.listunspent(), [])
        addresses = [node.getnewpqaddress() for _ in range(keys)]
        result = node.addpqmultisigaddress(keys, addresses)
        assert_equal(result['ismine'], True)
        assert_equal(result['keys'], keys)
        address = result['address']
        txid = funder.sendtoaddress(address, 20)
        funder.generate(1)
        self.sync()
        coin = node.listunspent(1, 9999999, [address])
        assert_equal(len(coin), 1)
        assert_equal(coin[0]['spendable'], True)

        self.log.info('A normal send selects the coin, estimates the fee and passes standard policy')
        destination = funder.getnewaddress()
        spend = node.sendtoaddress(destination, 5)
        decoded = node.getrawtransaction(spend, True)
        assert_equal(decoded['vin'][0]['txid'], txid)
        assert_equal(len(decoded['vin'][0]['txinwitness']), keys + 2)
        entry = node.getmempoolentry(spend)
        fee = entry['fee']
        self.log.info('  %d-of-%d: size %d, vsize %d, weight %s, fee %s', keys, keys, decoded['size'], decoded['vsize'],
                      decoded.get('weight'), fee)
        fee_rate = fee * 1000 / decoded['vsize']
        self.log.info('  fee rate per kB %s', fee_rate)
        assert fee_rate >= node.getnetworkinfo()['relayfee'], 'fee rate %s below relay' % fee_rate
        # The estimate shouldn't be wildly above what was needed either
        assert fee <= Decimal('0.1'), fee
        sync_mempools([node, funder])
        funder.generate(1)
        self.sync()
        assert_equal(node.getrawtransaction(spend, True)['confirmations'], 1)

        self.log.info('Change came back and stays spendable')
        change = node.listunspent(1)
        assert_equal(len(change), 1)
        assert_equal(change[0]['spendable'], True)
        node.lockunspent(False, [{'txid': change[0]['txid'], 'vout': change[0]['vout']}])

    # P2SH -------------------------------------------------------------------

    def test_p2sh_wrapped(self, version):
        node = self.nodes[0]
        # The asset destination of the same program, for the anchor check at the end
        if version == 2:
            destination_asset = node.getnewpqassetaddress()
            program_spk = bytes.fromhex(node.validateaddress(destination_asset.split('|')[1])['scriptPubKey'])
        else:
            multisig = node.addpqmultisigaddress(1, [node.getnewpqaddress()])
            destination_asset = multisig['asset_destination']
            program_spk = bytes.fromhex(node.validateaddress(multisig['address'])['scriptPubKey'])
        assert_equal(program_spk[0], 0x50 + version)
        # decodescript doesn't offer a P2SH for a v2 or v3 program (see its help and
        # feature_rip25_rpc_matrix.py), since the wallet only spends the wrapped form after
        # importaddress. Derive the address here instead.
        assert 'p2sh' not in node.decodescript(program_spk.hex())
        p2sh = script_to_p2sh(program_spk)
        spk = p2sh_spk(program_spk)
        assert_equal(node.validateaddress(p2sh)['scriptPubKey'], spk.hex())

        self.log.info('The wallet learns the redeem script through importaddress')
        # There's no RPC made for this. importaddress stores the redeem script and then
        # complains that the wallet owns the P2SH it just made spendable, so the error is
        # expected and the script stays stored.
        assert_equal(node.validateaddress(p2sh)['ismine'], False)
        assert_raises_rpc_error(-4, 'already contains the private key', node.importaddress,
                                program_spk.hex(), '', False, True)
        info = node.validateaddress(p2sh)
        assert_equal(info['ismine'], True)
        txid = node.sendtoaddress(p2sh, 4)
        node.generate(1)
        self.sync()
        vout, value = self.out_index(txid, p2sh)

        self.log.info('signrawtransaction produces a complete spend')
        destination = node.getnewaddress()
        raw = node.createrawtransaction([{'txid': txid, 'vout': vout}], {destination: value - RVN_FEE})
        signed = node.signrawtransaction(raw)
        assert_equal(signed['complete'], True)
        decoded = from_hex(CTransaction(), signed['hex'])
        assert_equal(bytes(decoded.vin[0].scriptSig), bytes([len(program_spk)]) + program_spk)
        node.sendrawtransaction(signed['hex'])
        node.generate(1)
        self.sync()
        assert_equal(node.getrawtransaction(node.decoderawtransaction(signed['hex'])['txid'], True)['confirmations'], 1)

        self.log.info('A wrapped input of the same program is not a funded anchor, so it cannot move an asset')
        name = 'WSWRAP%d' % version
        issue = node.issue(name, 10, destination_asset)[0]
        node.generate(1)
        assert_equal(node.listmyassets(name)[name], 10)
        wrapped = node.sendtoaddress(p2sh, 4)
        node.generate(1)
        self.sync()
        vout, value = self.out_index(wrapped, p2sh)
        raw = node.createrawtransaction(
            [{'txid': issue, 'vout': self.asset_out(issue, name)}, {'txid': wrapped, 'vout': vout}],
            {node.getnewpqassetaddress(): {'transfer': {name: 10}}, node.getnewaddress(): value - RVN_FEE})
        signed = node.signrawtransaction(raw)
        assert_equal(signed['complete'], True)
        assert_raises_rpc_error(-26, 'bad-pq-asset-anchor', node.sendrawtransaction, signed['hex'])
        # Spend the wrapped coin by hand: left in the wallet, coin selection would pick it, and
        # the wallet's fee estimate doesn't cover a P2SH-wrapped PQ input
        raw = node.createrawtransaction([{'txid': wrapped, 'vout': vout}], {node.getnewaddress(): value - RVN_FEE})
        node.sendrawtransaction(node.signrawtransaction(raw)['hex'])
        # The wallet's issue paid the native pin with the asset, so the wallet's transfer works
        node.transfer(name, 1, node.getnewpqassetaddress())
        node.generate(1)
        self.sync()

    # Refused and abandoned --------------------------------------------------

    def test_after_rejected_spend(self):
        node = self.nodes[0]
        name = 'WSREJECT'
        holder = node.getnewpqassetaddress()
        self.issue_to(name, holder)
        before = self.snapshot(node)

        # The wallet's issue paid the pin with the asset, so a transfer is refused here
        # only for more of the asset than the wallet holds
        self.log.info('A refused transfer leaves no trace')
        destination = node.getnewpqassetaddress()
        assert_raises_rpc_error(None, 'Insufficient asset funds', node.transfer, name, 11, destination)
        assert_equal(self.snapshot(node), before)

        self.log.info('A raw transaction the mempool refuses leaves no trace')
        address = holder.split('|')[1]
        funding = node.sendtoaddress(address, 5)
        node.generate(1)
        self.sync()
        before = self.snapshot(node)
        asset_tx = node.getrawtransaction(self.find_issue(name), True)
        asset_vout = self.asset_out(asset_tx['txid'], name)
        anchor_vout, anchor_value = self.out_index(funding, address)
        raw = node.createrawtransaction(
            [{'txid': asset_tx['txid'], 'vout': asset_vout}, {'txid': funding, 'vout': anchor_vout}],
            {destination: {'transfer': {name: 11}}, destination.split('|')[1]: PIN,
             node.getnewpqaddress(): anchor_value - RVN_FEE})
        signed = node.signrawtransaction(raw)
        assert_equal(signed['complete'], True)
        # Pinned like any asset payment to a PQ address, so the refusal is for the amount alone
        assert_raises_rpc_error(-26, 'bad-tx-inputs-outputs-mismatch', node.sendrawtransaction, signed['hex'])
        assert_equal(self.snapshot(node), before)
        self.log.info('A second refused broadcast, of a coin the wallet then spends properly')
        assert_raises_rpc_error(-26, 'bad-tx-inputs-outputs-mismatch', node.sendrawtransaction, signed['hex'])
        node.transfer(name, 1, destination)
        node.generate(1)
        self.sync()
        assert_equal(node.listmyassets(name)[name], 10)

    def find_issue(self, name):
        node = self.nodes[0]
        for height in range(node.getblockcount(), 0, -1):
            block = node.getblock(node.getblockhash(height), 2)
            for tx in block['tx']:
                for out in tx['vout']:
                    if out['scriptPubKey'].get('asset', {}).get('name') == name:
                        return tx['txid']
        raise AssertionError('no issue of %s' % name)

    def test_after_abandon(self):
        node = self.nodes[6]
        funder = self.nodes[0]
        holder = node.getnewpqassetaddress()
        address = holder.split('|')[1]
        name = 'WSABANDON'
        self.issue_to(name, holder)
        # The funder's issue paid a 1 sat pin to the holder with the asset: only a
        # spend of its batch can use it. The 8 sent afterwards is ordinary RVN, and so is the
        # free coin. getbalance counts all of it.
        funder.sendmany('', {address: 8, node.getnewpqaddress(): 3})
        funder.generate(1)
        self.sync()
        before = self.snapshot(node)
        assert_equal(node.listmyassets(name)[name], 10)
        assert_equal(Decimal(before['balance']), 11 + PIN)

        self.log.info('An RVN send that was never broadcast, then abandoned')
        recipient = funder.getnewpqaddress()
        txid = node.sendtoaddress(recipient, 1)
        assert txid not in node.getrawmempool()
        spent_state = self.snapshot(node)
        assert Decimal(spent_state['balance']) < 11
        node.abandontransaction(txid)
        assert_equal(self.snapshot(node), before)

        self.log.info('An asset transfer that was never broadcast, then abandoned')
        destination = funder.getnewpqassetaddress()
        transfer = node.transfer(name, 4, destination)[0]
        assert transfer not in node.getrawmempool()
        spent_state = self.snapshot(node)
        self.log.info('  while pending: %s', spent_state['assets'])
        node.abandontransaction(transfer)
        assert_equal(self.snapshot(node), before)
        assert_equal(node.listmyassets(name)[name], 10)

        self.log.info('After abandoning, the same coins pay a real transfer')
        again = node.transfer(name, 4, destination)[0]
        raw = node.gettransaction(again)['hex']
        funder.sendrawtransaction(raw)
        funder.generate(1)
        self.sync()
        assert_equal(node.listmyassets(name)[name], 6)
        assert_equal(funder.listmyassets(name)[name], 4)
        assert_raises_rpc_error(-5, 'Transaction not eligible for abandonment', node.abandontransaction, again)

    # Two wallets, one script ------------------------------------------------

    def test_shared_script_reorg(self):
        first, second = self.nodes[0], self.nodes[7]
        keys = [first.getpqpubkey(first.getnewpqaddress()), second.getpqpubkey(second.getnewpqaddress())]
        results = [node.addpqmultisigaddress(1, keys) for node in (first, second)]
        assert_equal(results[0]['address'], results[1]['address'])
        address = results[0]['address']
        destination = results[0]['asset_destination']
        holder = Holder(HOLD_SCRIPT, sha256(bytes.fromhex(results[0]['witness_script'])), destination, address=address)
        name = 'WSSHARE'
        origin = first.getnewpqassetaddress()
        self.issue_to(name, origin)
        first.sendmany('', {origin.split('|')[1]: 4, address: 1})
        first.generate(1)
        self.sync()

        def seen(node):
            return sorted((coin['txid'], coin['vout'], coin['amount'], coin['spendable'])
                          for coin in node.listunspent(0, 9999999, [address]))

        self.log.info('Both wallets track the same coins, neither as its own')
        assert_equal(seen(first), seen(second))
        assert_equal(len(seen(first)), 1)
        assert_equal(seen(first)[0][3], False)

        self.log.info('Build a payment and a double spend of its input')
        coin = self.classical_coin(10 * COIN, first)
        script = holder.native
        change = bytes.fromhex(first.validateaddress(first.getnewaddress())['scriptPubKey'])
        payment = make_tx([coin], [(script, 3 * COIN), (change, coin['value'] - 3 * COIN - COIN // 10)])
        conflict = make_tx([coin], [(change, coin['value'] - COIN // 10)])
        self.sign(payment, [0])
        self.sign(conflict, [0])
        asset_txid = first.transfer(name, 2, destination)[0]
        # The transfer pins the asset it pays to the shared script
        anchors = [out for out in first.getrawtransaction(asset_txid, True)['vout']
                   if address in out['scriptPubKey'].get('addresses', []) and 'asset' not in out['scriptPubKey']]
        assert_equal(len(anchors), 1)
        first.sendrawtransaction(payment.serialize_with_witness().hex())
        sync_mempools([first, second])
        self.log.info('Both see the unconfirmed payment and pin')
        assert_equal(seen(first), seen(second))
        assert_equal(len(seen(first)), 3)
        self.nodes[0].generate(1)
        sync_blocks([first, second])
        confirmed = seen(first)
        assert_equal(confirmed, seen(second))
        assert_equal(len(confirmed), 3)
        assert_equal(second.gettransaction(asset_txid, True)['confirmations'], 1)
        block = first.getbestblockhash()

        self.log.info('A reorg replaces the payment with its double spend, on both')
        for node in (first, second):
            node.invalidateblock(block)
        first.clearmempool()
        second.clearmempool()
        self.accept_block([clone_tx(conflict)])
        conflict_block = first.getbestblockhash()
        first.generate(1)
        sync_blocks([first, second])
        assert_equal(first.getblock(block)['confirmations'], -1)
        assert_equal(seen(first), seen(second))
        assert_equal(len(seen(first)), 1)
        payment.rehash()
        assert payment.hash not in [entry[0] for entry in seen(second)]
        self.log.info('The asset transfer is unconfirmed or gone, alike on both')
        assert first.gettransaction(asset_txid, True)['confirmations'] <= 0
        assert second.gettransaction(asset_txid, True)['confirmations'] <= 0

        self.log.info('The original branch comes back and grows longer')
        for node in (first, second):
            node.invalidateblock(conflict_block)
            node.reconsiderblock(block)
        assert_equal(first.getbestblockhash(), block)
        assert_equal(second.getbestblockhash(), block)
        first.generate(3)
        sync_blocks([first, second])
        for node in (first, second):
            node.reconsiderblock(conflict_block)
        assert_equal(first.getbestblockhash(), second.getbestblockhash())
        assert_equal(first.getblock(block)['confirmations'], 4)
        assert_equal(seen(first), seen(second))
        assert_equal(seen(first), confirmed)
        assert second.gettransaction(asset_txid, True)['confirmations'] > 0
        self.sync()


if __name__ == '__main__':
    RIP25WalletStatesTest().main()
