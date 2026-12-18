#!/usr/bin/env python3
# Copyright (c) 2026 The Raven Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.

"""Every RPC that takes or returns an address, against every RIP-25 address form.

Each call has to give the right result or a clean, specific error. An internal
error, a C++ exception leaking through, a dead node or misleading output fails.

The matrix tries legacy, bare PQ key, bare PQ script, P2AH, assetID|pqkey and
assetID|pqscript, the assetID half on its own, and malformed variants (wrong
network, wrong checksum, mixed case, mismatched assetID, extra separators, empty,
wrong witness version or length). Scenario tests then follow an RPC's output to
see whether it can really be spent.

Failures are gathered under a bug ID and raised together at the end, so a product
bug doesn't hide the cases after it. Assertions state the correct behaviour.
"""

from collections import OrderedDict
from decimal import Decimal
import hashlib
from test_framework.ripemd160 import ripemd160 as _ripemd160

from test_framework.authproxy import JSONRPCException
from test_framework.test_framework import RavenTestFramework
from test_framework.util import sync_blocks, sync_mempools

ARGS = ['-assetindex', '-addressindex', '-txindex', '-spentindex', '-timestampindex',
        '-fallbackfee=0.0001', '-vbparams=pq_assets:0:999999999999']
IPFS = 'QmcvyefkqQX3PpjpY5L8B2yMd47XrVwAipr6cxUt2zvYU8'
# The RVN a hand-built transaction pays with each asset it pays to a PQ address (src/consensus/pqanchorbind.h)
PIN = Decimal('0.00000001')

# Text that only appears when a C++ exception or an assertion reaches the client
LEAKS = ('basic_string', 'vector::', 'std::', 'bad_alloc', 'bad_cast', 'Assertion',
         'out_of_range', 'map::at', 'stoi', 'boost::')
RPC_INTERNAL_ERROR = -32603

# Open questions for the owner to decide. These are logged, and don't fail the test.
OWNER_DECISIONS = ('CLASSICAL-CHANGE', 'VALIDATE-DESCRIPTOR')

B58 = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz'
BECH = 'qpzry9x8gf2tvdw0s3jn54khce6mua7l'


def sha256d(data):
    return hashlib.sha256(hashlib.sha256(data).digest()).digest()


def hash160(data):
    return _ripemd160(hashlib.sha256(data).digest())


def b58check(version, payload):
    raw = bytes([version]) + payload
    raw += sha256d(raw)[:4]
    number = int.from_bytes(raw, 'big')
    text = ''
    while number:
        number, rem = divmod(number, 58)
        text = B58[rem] + text
    return '1' * (len(raw) - len(raw.lstrip(b'\0'))) + text


def offline_p2ah(sample, required, names):
    """(address, preimage hex) of a P2AH over the owner names, on sample's network."""
    data = bytes([required, len(names)])
    for name in names:
        data += bytes([len(name)]) + name.encode()
    return bech_encode(sample.rsplit('1', 1)[0], 4, hashlib.sha256(data).digest()), data.hex()


def b58payload(address):
    number = 0
    for char in address:
        number = number * 58 + B58.index(char)
    return number.to_bytes(25, 'big')[1:21]


def bech_polymod(values):
    gen = (0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3)
    chk = 1
    for value in values:
        top = chk >> 25
        chk = (chk & 0x1ffffff) << 5 ^ value
        for i in range(5):
            chk ^= gen[i] if (top >> i) & 1 else 0
    return chk


def convert_bits(data, frombits, tobits, pad=True):
    acc = bits = 0
    out = []
    maxv = (1 << tobits) - 1
    for value in data:
        acc = (acc << frombits) | value
        bits += frombits
        while bits >= tobits:
            bits -= tobits
            out.append((acc >> bits) & maxv)
    if pad and bits:
        out.append((acc << (tobits - bits)) & maxv)
    return out


def bech_encode(hrp, version, program, bech32m=True):
    data = [version] + convert_bits(program, 8, 5)
    expanded = [ord(c) >> 5 for c in hrp] + [0] + [ord(c) & 31 for c in hrp]
    mod = bech_polymod(expanded + data + [0] * 6) ^ (0x2bc830a3 if bech32m else 1)
    checksum = [(mod >> 5 * (5 - i)) & 31 for i in range(6)]
    return hrp + '1' + ''.join(BECH[d] for d in data + checksum)


def bech_program(address):
    data = [BECH.index(c) for c in address.rsplit('1', 1)[1][:-6]]
    return bytes(convert_bits(data[1:], 5, 8, False))


def break_bech(address):
    """Corrupt the final checksum character."""
    return address[:-1] + next(c for c in BECH if c != address[-1])


def break_b58(address):
    return address[:-1] + ('2' if address[-1] != '2' else '3')


def mixed_case(address):
    """Uppercase one letter of the data part. A digit wouldn't change the string."""
    index = next(i for i in range(len(address) - 1, 0, -1) if address[i].isalpha())
    return address[:index] + address[index].upper() + address[index + 1:]


class Ok:
    """The call must succeed, and pred(result) must hold."""
    def __init__(self, pred=None, why='', bug=None):
        self.pred, self.why, self.bug = pred, why, bug


class Err:
    """The call must fail with this code and this text in the message."""
    def __init__(self, code, text='', bug=None):
        self.code, self.text, self.bug = code, text, bug


class Refused:
    """The call must fail cleanly. The wording isn't pinned: a fix chooses it."""
    def __init__(self, bug=None, why=''):
        self.bug, self.why = bug, why


class AnyClean:
    """Either outcome is correct as long as it's clean, for inputs an RPC reads another way."""
    bug = None


def form_class(form):
    return {
        'legacy': 'legacy',
        'pqkey': 'pq', 'up_pq': 'pq',
        'pqscript': 'script', 'up_script': 'script',
        'p2ah': 'p2ah', 'up_p2ah': 'p2ah', 'p2ah_foreign': 'p2ah',
        'desc_key': 'desc', 'desc_script': 'desc',
        'assetid_key': 'id', 'assetid_script': 'id',
    }.get(form, 'bad')


class RIP25RPCMatrixTest(RavenTestFramework):
    def set_test_params(self):
        self.setup_clean_chain = True
        self.num_nodes = 2
        self.extra_args = [ARGS] * 2

    # ---------- plumbing ----------

    def sync(self):
        """sync_all polls once a second. This test syncs thousands of times."""
        sync_blocks(self.nodes, wait=0.05)
        sync_mempools(self.nodes, wait=0.05)

    def mine(self, count=1):
        self.nodes[0].generate(count)
        self.sync()

    def note(self, bug, message):
        self.failures.setdefault(bug or 'UNEXPECTED', []).append(message)

    def expect(self, bug, condition, message):
        self.checks += 1
        if not condition:
            self.note(bug, message)
        return condition

    def invoke(self, fn, *args, **kwargs):
        """Run one RPC. Returns (True, result) or (False, code, message), and checks
        the error is clean and both nodes are alive."""
        self.calls += 1
        try:
            outcome = (True, fn(*args, **kwargs))
        except JSONRPCException as e:
            outcome = (False, e.error['code'], e.error['message'])
        if not outcome[0]:
            label = '%s%r' % (getattr(fn, '_service_name', fn), tuple(str(a)[:60] for a in args))
            self.expect('INTERNAL-ERROR', outcome[1] != RPC_INTERNAL_ERROR,
                        '%s: internal error: %s' % (label, outcome[2]))
            for leak in LEAKS:
                self.expect('INTERNAL-ERROR', leak not in outcome[2],
                            '%s: leaked %s: %s' % (label, leak, outcome[2][:200]))
        for node in self.nodes:
            node.getblockcount()  # raises, and so fails the test, if the node died
        return outcome

    def judge(self, label, expectation, outcome):
        """Compare an outcome to an expectation. Returns True if the call succeeded."""
        self.checks += 1
        if isinstance(expectation, AnyClean):
            pass
        elif isinstance(expectation, Ok):
            if not outcome[0]:
                self.note(expectation.bug, '%s: expected success, got %s %s%s' % (label, outcome[1], outcome[2][:160],
                                                                                 self.anchor_state() if 'anchor' in outcome[2] else ''))
            elif expectation.pred is not None and not expectation.pred(outcome[1]):
                self.note(expectation.bug, '%s: %s; got %s' % (label, expectation.why or 'wrong result', str(outcome[1])[:300]))
        elif isinstance(expectation, Err):
            if outcome[0]:
                self.note(expectation.bug, '%s: expected error %s "%s", it succeeded: %s'
                          % (label, expectation.code, expectation.text, str(outcome[1])[:160]))
            elif outcome[1] != expectation.code or expectation.text not in outcome[2]:
                self.note(expectation.bug, '%s: expected error %s "%s", got %s %s'
                          % (label, expectation.code, expectation.text, outcome[1], outcome[2][:160]))
        elif isinstance(expectation, Refused):
            if outcome[0]:
                self.note(expectation.bug, '%s: must be refused (%s), it succeeded: %s'
                          % (label, expectation.why, str(outcome[1])[:160]))
        return outcome[0]

    def check(self, label, expectation, fn, *args, **kwargs):
        outcome = self.invoke(fn, *args, **kwargs)
        self.judge(label, expectation, outcome)
        return outcome[1] if outcome[0] else None

    def matrix(self, name, call, settle=False, control=None, forms=None, **by_class):
        """Run call(address) for every form. by_class has an expectation per form
        class; forms overrides individual forms. At least one call or the control
        must succeed, which shows the refusals are about the address."""
        forms = forms or {}
        succeeded = False
        for form, address in self.forms.items():
            expectation = forms.get(form, by_class.get(form_class(form)))
            assert expectation is not None, '%s has no expectation for %s' % (name, form)
            self.last_probe = '%s[%s]' % (name, form)
            if self.judge(self.last_probe, expectation, self.invoke(call, address)):
                succeeded = True
                if settle:
                    self.settle()
        if control is not None:
            control()
            succeeded = True
        self.expect('NO-CONTROL', succeeded, '%s: no form succeeded, so its refusals prove nothing' % name)

    def settle(self):
        """Confirm what's pending, refund anchors, and restock what the probes used."""
        n0 = self.nodes[0]
        self.sync()  # a probe may have mined on the other node
        self.mine()
        if n0.listmyassets('MTX').get('MTX', 0) < 1000:
            n0.sendmany('', {self.K: 5})
            self.mine()
            n0.reissue('MTX', 100000, self.DK)
            self.mine()
        self.check_owner_token()
        utxos = n0.listassetauthutxos(self.P)
        rvn = sum(u['amount'] for u in utxos)
        held = sum(u['asset']['amount'] for u in utxos if 'asset' in u and u['asset']['name'] == 'MTX')
        # Two coins each: one transfer can use an anchor at each holder, and its RVN
        # change may go elsewhere when a probe names a change address.
        outputs = {address: 5 for address in (self.K, self.S)
                   if sum(c['amount'] >= 1 for c in n0.listunspent(1, 9999999, [address])) < 2}
        if rvn < 5:
            outputs[self.P] = 20
        if outputs:
            n0.sendmany('', outputs)
            self.mine()
        if held < 10:
            n0.transfer('MTX', 100, self.P)
            self.mine()

    def anchor_state(self):
        """Coins at both holders, to tell a harness shortfall from a wallet that ignores an anchor."""
        n0 = self.nodes[0]
        return ' (coins: key %s, script %s; MTX at %s)' % (
            [str(c['amount']) for c in n0.listunspent(0, 9999999, [self.K])],
            [str(c['amount']) for c in n0.listunspent(0, 9999999, [self.S])],
            sorted({n0.getrawtransaction(c['txid'], True)['vout'][c['vout']]['scriptPubKey']['addresses'][0]
                    for c in n0.listmyassets('MTX', True).get('MTX', {}).get('outpoints', [])}))

    def check_owner_token(self):
        """The MTX owner token stays with its holder whatever a probe's arguments are."""
        n0 = self.nodes[0]
        coins = n0.listmyassets('MTX!', True).get('MTX!', {}).get('outpoints', [])
        holders = []
        for coin in coins:
            out = n0.getrawtransaction(coin['txid'], True)['vout'][coin['vout']]['scriptPubKey']
            holders.append(out.get('holder_id', '?'))
        if holders != [self.AK]:
            self.expect('OWNER-TOKEN-MOVED', False, 'after %s the MTX owner token is held by %s, not %s'
                        % (getattr(self, 'last_probe', 'setup'), holders, self.AK))

    def live_pins(self, node, address):
        """The coins at a PQ address a lone spend of which is refused as a pin whose batch is unspent."""
        found = []
        for coin in node.listunspent(1, 9999999, [address]):
            raw = node.createrawtransaction([{'txid': coin['txid'], 'vout': coin['vout']}],
                                            {node.getnewaddress(): max(coin['amount'] - Decimal('0.2'),
                                                                       (coin['amount'] / 2).quantize(Decimal('0.00000001')))})
            signed = node.signrawtransaction(raw)
            outcome = node.testmempoolaccept([signed['hex']])[0]
            if not outcome['allowed'] and 'bad-pq-pin-spend' in outcome['reject-reason']:
                found.append((coin['txid'], coin['vout']))
        return found

    def fresh_name(self, prefix):
        self.name_counter += 1
        return '%s%d' % (prefix, self.name_counter)

    def fund_key(self, *addresses):
        self.nodes[0].sendmany('', {address: 5 for address in addresses})
        self.mine()

    def coin(self, txid, address):
        for out in self.nodes[0].getrawtransaction(txid, True)['vout']:
            if address in out['scriptPubKey'].get('addresses', []):
                return {'txid': txid, 'vout': out['n'], 'amount': out['value'], 'spk': out['scriptPubKey']['hex']}
        raise AssertionError('no output to %s in %s' % (address, txid))

    def asset_coin(self, txid, name):
        for out in self.nodes[0].getrawtransaction(txid, True)['vout']:
            if out['scriptPubKey'].get('asset', {}).get('name') == name:
                return {'txid': txid, 'vout': out['n']}
        raise AssertionError('no %s output in %s' % (name, txid))

    def accepted(self, hexstring):
        return self.nodes[0].testmempoolaccept([hexstring])[0]

    # ---------- setup ----------

    def run_test(self):
        self.failures = OrderedDict()
        self.calls = self.checks = self.name_counter = 0
        n0, n1 = self.nodes
        self.mine(870)
        info = n0.getblockchaininfo()['bip9_softforks']
        assert info['pq_assets']['status'] == 'active'
        assert info['assetauth']['status'] == 'active'
        n0.sendtoaddress(n1.getnewaddress(), 5000)
        self.mine(5)
        self.build_forms()

        for stage in (self.test_matrix_read,
                      self.test_matrix_imports_and_keys,
                      self.test_matrix_send_rvn,
                      self.test_matrix_assets,
                      self.test_matrix_p2ah,
                      self.test_hex_arguments,
                      self.test_decoding_shows_the_holder,
                      self.test_history_rpcs,
                      self.test_fundrawtransaction,
                      self.test_signing_and_combining,
                      self.test_lockunspent,
                      self.test_funds_following_rpc_output,
                      self.test_restricted_family,
                      self.test_other_asset_rpcs,
                      self.test_pq_wallet_rpcs,
                      self.test_help_text,
                      self.test_no_crash_sweep,
                      self.test_mineable_rpcs):  # last: it mines to a later deployment
            stage()
            self.log.info('  %d calls so far, %d bug groups', self.calls, len(self.failures))

        self.log.info('%d RPC calls, %d checks', self.calls, self.checks)
        for bug in OWNER_DECISIONS:
            for message in self.failures.pop(bug, []):
                self.log.warning('OWNER_DECISIONS [%s] %s', bug, message)
        if self.failures:
            lines = ['%d bug group(s) found:' % len(self.failures)]
            for bug, messages in self.failures.items():
                lines.append('[%s] %d case(s)' % (bug, len(messages)))
                lines.extend('    ' + message for message in messages)
            for line in lines:
                self.log.error(line)
            raise AssertionError('\n'.join(lines))

    def build_forms(self):
        n0, n1 = self.nodes
        self.L = n0.getnewaddress('lab')
        self.DK = n0.getnewpqassetaddress('lab')
        self.AK, self.K = self.DK.split('|')
        script = n0.addpqmultisigaddress(1, [n0.getnewpqaddress()], 'lab')
        self.script_info = script
        self.S, self.DS = script['address'], script['asset_destination']
        self.AS = self.DS.split('|')[0]
        # The wallet's issue pins MTX and MTX! at the key, so MTX! is a PQ-anchored
        # owner that can sign for a P2AH. The RVN sent afterwards is ordinary: it
        # signs the holders' moves.
        n0.issue('MTX', 100000, self.DK)
        self.mine()
        n0.sendmany('', {self.K: 50, self.S: 50, self.L: 50})
        self.mine()
        self.P = n0.addassetauthaddress(1, ['MTX!'], 'lab')['address']
        # A P2AH nobody here knows. The wallets refuse to build one over an owner
        # that doesn't trace back, so it is computed from its preimage.
        self.PF = offline_p2ah(self.P, 1, ['NOBODYHOLDS!'])[0]
        self.PEER_KEY = n1.getnewpqaddress()
        n0.sendtoaddress(self.P, 40)
        self.mine()
        self.settle()
        n0.transfer('MTX', 1000, self.P)
        self.mine()
        self.settle()
        self.sig = n0.signmessage(self.L, 'msg')
        self.spare = {'txid': '11' * 32, 'vout': 0}

        hrp = self.K.rsplit('1', 1)[0]
        pk, ps, pp = bech_program(self.K), bech_program(self.S), bech_program(self.P)
        other_id = b58check(111, hash160(b'\x11' * 32))
        main_id = b58check(60, hash160(pk))
        self.forms = OrderedDict([
            ('legacy', self.L), ('pqkey', self.K), ('pqscript', self.S), ('p2ah', self.P),
            ('p2ah_foreign', self.PF), ('desc_key', self.DK), ('desc_script', self.DS),
            ('assetid_key', self.AK), ('assetid_script', self.AS),
            # An all-uppercase bech32m string is the same address; mixed case isn't
            ('up_pq', self.K.upper()), ('up_script', self.S.upper()), ('up_p2ah', self.P.upper()),
            # Wrong network
            ('net_legacy_main', b58check(60, b58payload(self.L))),
            ('net_pq_main', bech_encode('rvn', 2, pk)), ('net_pq_test', bech_encode('trvn', 2, pk)),
            ('net_script_main', bech_encode('rvn', 3, ps)), ('net_p2ah_main', bech_encode('rvn', 4, pp)),
            ('net_desc_main', main_id + '|' + bech_encode('rvn', 2, pk)),
            ('net_desc_holder', self.AK + '|' + bech_encode('rvn', 2, pk)),
            ('net_desc_id', main_id + '|' + self.K),
            # Wrong checksum
            ('sum_legacy', break_b58(self.L)), ('sum_pq', break_bech(self.K)),
            ('sum_script', break_bech(self.S)), ('sum_p2ah', break_bech(self.P)),
            ('sum_desc_holder', self.AK + '|' + break_bech(self.K)),
            ('sum_desc_id', break_b58(self.AK) + '|' + self.K),
            # Mixed case, and a non-canonical holder inside a descriptor
            ('case_pq', mixed_case(self.K)), ('case_p2ah', mixed_case(self.P)),
            ('case_desc', self.AK + '|' + mixed_case(self.K)), ('upper_desc', self.AK + '|' + self.K.upper()),
            # Mismatched assetID
            ('mix_other_id', other_id + '|' + self.K), ('mix_key_id_script', self.AK + '|' + self.S),
            ('mix_script_id_key', self.AS + '|' + self.K), ('mix_swapped', self.K + '|' + self.AK),
            ('mix_id_p2ah', b58check(111, hash160(pp)) + '|' + self.P),
            ('mix_legacy_id', self.L + '|' + self.K), ('mix_two_legacy', self.L + '|' + self.L),
            ('mix_two_pq', self.K + '|' + self.K),
            # Separators
            ('sep_trailing_extra', self.AK + '|' + self.K + '|'), ('sep_double', self.AK + '||' + self.K),
            ('sep_leading', '|' + self.K), ('sep_trailing', self.AK + '|'), ('sep_only', '|'),
            ('sep_three_parts', self.AK + '|' + self.K + '|' + self.K),
            # Empty and whitespace
            ('empty', ''), ('space_lead', ' ' + self.K), ('space_trail', self.K + ' '),
            ('space_desc', self.AK + ' | ' + self.K),
            # Wrong encoding, version or length
            ('bech32_not_m_v2', bech_encode(hrp, 2, pk, False)), ('bech32_not_m_v4', bech_encode(hrp, 4, pp, False)),
            ('v2_20_bytes', bech_encode(hrp, 2, pk[:20])), ('v4_20_bytes', bech_encode(hrp, 4, pp[:20])),
            ('v3_33_bytes', bech_encode(hrp, 3, ps + b'\x00')), ('v5', bech_encode(hrp, 5, pk)),
            ('v1', bech_encode(hrp, 1, pk)), ('v0', bech_encode(hrp, 0, pk)),
            # Other junk. The hex ones parse as scripts in some RPCs.
            ('hex64', pk.hex()), ('long', 'a' * 5000), ('nul', self.K + '\u0000'),
        ])
        self.log.info('%d address forms', len(self.forms))

    # ---------- matrix: read only ----------

    def test_matrix_read(self):
        self.log.info('Matrix: read-only address RPCs')
        n0 = self.nodes[0]

        def valid(prefix, *flags):
            return Ok(lambda r: r['isvalid'] and r['scriptPubKey'].startswith(prefix) and all(r.get(f) for f in flags),
                      'wrong description of the address')

        def own_or_flagged(r):
            # The wallet knows its own assetIDs: it can say this isn't a payable key
            return not r['isvalid'] or any('asset' in key for key in r)
        self.matrix(
            'validateaddress', n0.validateaddress,
            legacy=valid('76a914', 'ismine'), pq=valid('5220', 'ismine', 'ispqaddress'),
            script=valid('5320', 'ismine', 'ispqscript'), p2ah=valid('5420', 'isassetauth'),
            desc=Ok(lambda r: r['isvalid'], 'a destination this wallet issued is reported invalid', bug='VALIDATE-DESCRIPTOR'),
            id=Ok(own_or_flagged, 'an assetID has no private key, but reads as an ordinary payable address', bug='ASSETID-BURN'),
            bad=Ok(lambda r: r == {'isvalid': False}, 'malformed address must be invalid and nothing more'))

        invalid = Err(-5, 'Invalid Raven address')
        for name, call in (('getreceivedbyaddress', lambda a: n0.getreceivedbyaddress(a, 0)),
                           ('getaccount', n0.getaccount)):
            self.matrix(name, call, legacy=Ok(), pq=Ok(), script=Ok(), p2ah=Ok(), id=Ok(), desc=invalid, bad=invalid)
        self.matrix('listunspent', lambda a: n0.listunspent(0, 9999999, [a]),
                    legacy=Ok(), pq=Ok(), script=Ok(), p2ah=Ok(), id=Ok(), desc=invalid, bad=invalid)

        self.matrix('dumpprivkey', n0.dumpprivkey, legacy=Ok(lambda r: len(r) > 40),
                    pq=Err(-3, 'does not refer to a key'), script=Err(-3, 'does not refer to a key'),
                    p2ah=Err(-3, 'does not refer to a key'), id=Err(-4, 'is not known'),
                    desc=Err(-5, 'Invalid Raven address'), bad=Err(-5, 'Invalid Raven address'))
        self.matrix('signmessage', lambda a: n0.signmessage(a, 'msg'), legacy=Ok(),
                    pq=Err(-3, 'does not refer to key'), script=Err(-3, 'does not refer to key'),
                    p2ah=Err(-3, 'does not refer to key'), id=Err(-4, 'Private key not available'),
                    desc=Err(-3, 'Invalid address'), bad=Err(-3, 'Invalid address'))
        self.matrix('verifymessage', lambda a: n0.verifymessage(a, self.sig, 'msg'), legacy=Ok(lambda r: r is True),
                    pq=Err(-3, 'does not refer to key'), script=Err(-3, 'does not refer to key'),
                    p2ah=Err(-3, 'does not refer to key'), id=Ok(lambda r: r is False),
                    desc=Err(-3, 'Invalid address'), bad=Err(-3, 'Invalid address'))
        self.matrix('getpqpubkey', n0.getpqpubkey, pq=Ok(lambda r: len(r) == 2624),
                    legacy=Err(-5, 'Not a post-quantum'), script=Err(-5, 'Not a post-quantum'),
                    p2ah=Err(-5, 'Not a post-quantum'), id=Err(-5, 'Not a post-quantum'),
                    desc=Err(-5, 'Not a post-quantum'), bad=Err(-5, 'Not a post-quantum'))

        balances = Ok(lambda r: isinstance(r, dict))
        self.matrix('listassetbalancesbyaddress', n0.listassetbalancesbyaddress,
                    legacy=balances, pq=balances, script=balances, p2ah=balances, id=balances,
                    desc=Err(-5, 'Invalid Raven address'), bad=Err(-5, 'Invalid Raven address'))
        for name, call in (('listtagsforaddress', n0.listtagsforaddress),
                           ('listaddressrestrictions', n0.listaddressrestrictions)):
            refuse = Err(-8, 'Not valid RVN address')
            self.matrix(name, call, legacy=Ok(), pq=Ok(), script=Ok(), p2ah=Ok(), id=Ok(), desc=refuse, bad=refuse)
        # Tags and freezes are recorded against the holder ID. "False" for a bare PQ
        # address would be misleading, so these two refuse it and name the ID.
        bare = Err(-5, 'bare PQ address', bug='CHECK-BARE-PQ')
        for name, call in (('checkaddresstag', lambda a: n0.checkaddresstag(a, '#NOPE')),
                           ('checkaddressrestriction', lambda a: n0.checkaddressrestriction(a, '$NOPE'))):
            refuse = Err(-8, 'Not valid RVN address')
            self.matrix(name, call, legacy=Ok(), pq=bare, script=bare, p2ah=Ok(), id=Ok(), desc=refuse, bad=refuse)

        # The address index has no entry for native v2 and v3 RVN (documented), so a
        # bare PQ address is refused rather than reported with a zero balance.
        index = {'pq': Err(-5, 'Invalid address'), 'script': Err(-5, 'Invalid address'), 'bad': Err(-5, 'Invalid address')}
        for name, call in (('getaddressbalance', n0.getaddressbalance), ('getaddressutxos', n0.getaddressutxos),
                           ('getaddressdeltas', n0.getaddressdeltas), ('getaddresstxids', n0.getaddresstxids),
                           ('getaddressmempool', n0.getaddressmempool)):
            self.matrix(name, lambda a, c=call: c({'addresses': [a]}),
                        legacy=Ok(), p2ah=Ok(), desc=Ok(), id=Ok(), forms={'up_p2ah': Err(-5, 'Invalid address')}, **index)

        self.matrix('getassetauthinfo', n0.getassetauthinfo,
                    p2ah=Ok(lambda r: 'known' in r), legacy=Err(-5, 'Not a P2AH address'),
                    pq=Err(-5, 'Not a P2AH address'), script=Err(-5, 'Not a P2AH address'),
                    id=Err(-5, 'Not a P2AH address'), desc=Err(-5, 'Invalid address or hex preimage'),
                    bad=Err(-5, 'Invalid address or hex preimage'),
                    forms={'hex64': Err(-8, 'preimage'), 'long': Err(-8, 'preimage')})
        self.matrix('listassetauthutxos', n0.listassetauthutxos, p2ah=Ok(lambda r: isinstance(r, list)),
                    legacy=Err(-5, 'Not a P2AH address'), pq=Err(-5, 'Not a P2AH address'),
                    script=Err(-5, 'Not a P2AH address'), id=Err(-5, 'Not a P2AH address'),
                    desc=Err(-5, 'Not a P2AH address'), bad=Err(-5, 'Not a P2AH address'))

    # ---------- matrix: imports and keys ----------

    def test_matrix_imports_and_keys(self):
        self.log.info('Matrix: multisig, imports and key RPCs')
        n0, n1 = self.nodes

        def refuses_all(text, code=-1):
            return dict(legacy=AnyClean(), pq=Err(code, text), script=Err(code, text), p2ah=Err(code, text),
                        id=AnyClean(), desc=Err(code, 'Invalid public key'), bad=AnyClean())
        pubkey = n0.validateaddress(self.L)['pubkey']
        multisig = refuses_all('does not refer to a key')
        multisig['legacy'] = Ok()
        self.matrix('createmultisig', lambda a: n0.createmultisig(1, [a]), **multisig)
        multisig['legacy'] = AnyClean()
        self.matrix('addmultisigaddress', lambda a: n1.addmultisigaddress(1, [a]),
                    control=lambda: n1.addmultisigaddress(1, [pubkey]), **multisig)
        pq_pubkey = n0.getpqpubkey(self.K)
        self.check('createmultisig[PQ public key]', Err(-1, 'Invalid public key'), n0.createmultisig, 1, [pq_pubkey])
        self.check('addmultisigaddress[PQ public key]', Err(-1, 'Invalid public key'), n1.addmultisigaddress, 1, [pq_pubkey])

        # On a wallet that doesn't own the key, only a public key can be used
        not_pq = Err(-5, 'Not a PQ address or 1312-byte')
        self.matrix('addpqmultisigaddress', lambda a: n1.addpqmultisigaddress(1, [a]),
                    control=lambda: n1.addpqmultisigaddress(1, [pq_pubkey]),
                    legacy=not_pq, script=not_pq, p2ah=not_pq, id=not_pq, desc=not_pq, bad=not_pq,
                    pq=Err(-5, 'is not in the wallet'))

        no_key = Err(-4, 'Public key or redeemscript not known')
        invalid = Err(-5, 'Invalid Raven address')
        self.matrix('addwitnessaddress', n1.addwitnessaddress, control=lambda: n1.addwitnessaddress(n1.getnewaddress()),
                    legacy=no_key, pq=no_key, script=no_key, p2ah=no_key, id=no_key, desc=invalid, bad=invalid)

        no_address = Err(-5, 'Invalid Raven address or script')
        hex_forms = {'hex64': AnyClean(), 'long': AnyClean()}
        self.matrix('importaddress', lambda a: n1.importaddress(a, 'wo', False), forms=hex_forms,
                    legacy=Ok(), pq=Ok(), script=Ok(), p2ah=Ok(), id=Ok(), desc=no_address, bad=no_address)
        no_p2sh = Err(-5, 'Cannot use the p2sh flag with an address')
        redeem = n0.createmultisig(1, [pubkey])['redeemScript']
        self.matrix('importaddress p2sh', lambda a: n1.importaddress(a, 'wo', False, True), forms=hex_forms,
                    control=lambda: n1.importaddress(redeem, 'wo', False, True),
                    legacy=no_p2sh, pq=no_p2sh, script=no_p2sh, p2ah=no_p2sh, id=no_p2sh, desc=no_address, bad=no_address)
        self.matrix('importmulti', lambda a: n1.importmulti([{'scriptPubKey': {'address': a}, 'timestamp': 'now', 'watchonly': True}], {'rescan': False}),
                    legacy=Ok(lambda r: r[0]['success']), pq=Ok(lambda r: r[0]['success']),
                    script=Ok(lambda r: r[0]['success']), p2ah=Ok(lambda r: r[0]['success']),
                    id=Ok(lambda r: r[0]['success']),
                    desc=Ok(lambda r: not r[0]['success'] and r[0]['error']['code'] == -5),
                    bad=Ok(lambda r: not r[0]['success'] and r[0]['error']['code'] == -5))

        # Throwaway keys: a second wallet holding self.L would double-spend its coins
        wif = n0.dumpprivkey(n0.getnewaddress())
        spare_pubkey = n0.validateaddress(n0.getnewaddress())['pubkey']
        encoding = Err(-5, 'Invalid private key encoding')
        self.matrix('importprivkey', lambda a: n1.importprivkey(a, 'wo', False),
                    control=lambda: n1.importprivkey(wif, 'wo', False),
                    legacy=encoding, pq=encoding, script=encoding, p2ah=encoding, id=encoding, desc=encoding, bad=encoding)
        hexonly = Err(-5, 'Pubkey must be a hex string')
        self.matrix('importpubkey', lambda a: n1.importpubkey(a, 'wo', False),
                    control=lambda: n1.importpubkey(spare_pubkey, 'wo', False),
                    forms={'hex64': Err(-5, 'not a valid public key'), 'long': Err(-5, 'not a valid public key')},
                    legacy=hexonly, pq=hexonly, script=hexonly, p2ah=hexonly, id=hexonly, desc=hexonly, bad=hexonly)
        self.check('importpubkey[PQ public key]', Err(-5, 'not a valid public key'), n1.importpubkey, pq_pubkey, 'wo', False)
        self.matrix('signmessagewithprivkey', lambda a: n0.signmessagewithprivkey(a, 'msg'),
                    control=lambda: n0.signmessagewithprivkey(wif, 'msg'),
                    legacy=Err(-5, 'Invalid private key'), pq=Err(-5, 'Invalid private key'),
                    script=Err(-5, 'Invalid private key'), p2ah=Err(-5, 'Invalid private key'),
                    id=Err(-5, 'Invalid private key'), desc=Err(-5, 'Invalid private key'), bad=Err(-5, 'Invalid private key'))

        self.matrix('setaccount', lambda a: n1.setaccount(a, 'wo'), legacy=Ok(), pq=Ok(), script=Ok(), p2ah=Ok(),
                    id=Ok(), desc=invalid, bad=invalid)
        # The uppercase spelling is the same script, which the lowercase one just removed
        gone = Err(-4, 'Address is not watch-only')
        self.matrix('removewatchonly', n1.removewatchonly, legacy=Ok(), pq=Ok(), script=Ok(), p2ah=Ok(),
                    id=Ok(), desc=invalid, bad=invalid, forms={'up_pq': gone, 'up_script': gone, 'up_p2ah': gone})

    # ---------- matrix: RVN movement ----------

    def test_matrix_send_rvn(self):
        self.log.info('Matrix: RVN payments and change addresses')
        n0, n1 = self.nodes
        burn = Refused('ASSETID-BURN', 'an assetID has no private key: the RVN would be gone')
        invalid = Err(-5, 'Invalid Raven address')
        send = dict(legacy=Ok(), pq=Ok(), script=Ok(), p2ah=Ok(), id=burn, desc=invalid, bad=invalid)
        self.matrix('sendmany', lambda a: n0.sendmany('', {a: Decimal('0.01')}), **send)
        self.matrix('sendmany subtractfee', lambda a: n0.sendmany('', {a: Decimal('0.01')}, 1, '', [a]), **send)
        self.matrix('sendfrom', lambda a: n0.sendfrom('', a, Decimal('0.01')), **send)
        address = Err(-5, 'Invalid address')
        self.matrix('sendtoaddress', lambda a: n0.sendtoaddress(a, Decimal('0.01')),
                    legacy=Ok(), pq=Ok(), script=Ok(), p2ah=Ok(), id=burn, desc=address, bad=address)
        self.settle()
        self.matrix('sendfromaddress to', lambda a: n0.sendfromaddress(self.L, a, Decimal('0.01')),
                    control=lambda: None,
                    legacy=AnyClean(), pq=AnyClean(), script=AnyClean(), p2ah=AnyClean(),
                    id=AnyClean(), desc=address, bad=address)
        self.settle()

        # A from address the wallet can't spend must say so
        from_bad = Err(-5, 'Invalid from address')
        self.matrix('sendfromaddress from', lambda a: n0.sendfromaddress(a, self.L, Decimal('0.01')), control=lambda: None,
                    legacy=AnyClean(), pq=AnyClean(), script=AnyClean(), p2ah=AnyClean(), id=AnyClean(), desc=from_bad, bad=from_bad)
        self.settle()

        # The guard needs a wallet that knows the assetID, so those two forms use its owner
        generate_bad = Err(-5, 'Error: Invalid address')
        self.matrix('generatetoaddress', lambda a: (n0 if a in (self.AK, self.AS) else n1).generatetoaddress(1, a), settle=True,
                    legacy=Ok(), pq=Ok(), script=Ok(), p2ah=Ok(),
                    id=Refused('ASSETID-BURN', 'an assetID has no private key: the coinbase would be gone'),
                    desc=generate_bad, bad=generate_bad)
        for label, call in (('sendtoaddress', lambda: n0.sendtoaddress(self.AK, Decimal('0.01'))),
                            ('sendfromaddress', lambda: n0.sendfromaddress(self.K, self.AK, Decimal('0.01'))),
                            ('sendmany', lambda: n0.sendmany('', {self.L: Decimal('0.01'), self.AS: Decimal('0.01')})),
                            ('generatetoaddress', lambda: n0.generatetoaddress(1, self.AS))):
            self.check('%s[own assetID: the reason]' % label, Refused('ASSETID-BURN'), call)
            outcome = self.invoke(call)
            self.expect('ASSETID-BURN', not outcome[0] and 'is an asset ID of this wallet' in outcome[2],
                        '%s to an own assetID: %s' % (label, outcome[1:]))
        self.settle()
        # Another wallet can't tell an assetID from a P2PKH. This is the path no wallet can guard.
        self.check('sendtoaddress[another wallet\'s assetID]', Ok(), n1.sendtoaddress, self.AK, Decimal('0.01'))
        self.settle()

        spare = [self.spare]
        self.matrix('createrawtransaction rvn', lambda a: n0.createrawtransaction(spare, {a: 1}),
                    legacy=Ok(), pq=Ok(), script=Ok(), p2ah=Ok(), id=AnyClean(), desc=invalid, bad=invalid)
        self.matrix('createrawtransaction transfer', lambda a: n0.createrawtransaction(spare, {a: {'transfer': {'MTX': 1}}}),
                    legacy=Err(-5, 'canonical PQ-only'), pq=Err(-5, 'canonical PQ-only'), script=Err(-5, 'canonical PQ-only'),
                    id=Err(-5, 'canonical PQ-only'), bad=Err(-5, 'canonical PQ-only'),
                    p2ah=Ok(lambda r: '5154' in r), desc=Ok(lambda r: '5151' in r or '5153' in r),
                    forms={'up_p2ah': Err(-5, 'canonical PQ-only')})

        change = Err(-5, 'changeAddress must be a valid raven address')
        raw = n0.createrawtransaction([], {self.L: 1})
        self.matrix('fundrawtransaction changeAddress', lambda a: n0.fundrawtransaction(raw, {'changeAddress': a}),
                    legacy=Ok(), pq=Ok(), script=Ok(), p2ah=Ok(),
                    id=Refused('ASSETID-BURN', 'change to an assetID has no private key'), desc=change, bad=change)

    # ---------- matrix: assets ----------

    def test_matrix_assets(self):
        self.log.info('Matrix: asset RPCs')
        n0 = self.nodes[0]
        invalid = Err(-5, 'Invalid Raven address')

        def destination(text):
            refuse = Err(-5, text)
            return dict(legacy=refuse, pq=refuse, script=refuse, id=refuse, bad=invalid,
                        p2ah=Ok(), desc=Ok(), forms={'up_p2ah': refuse})
        self.matrix('transfer', lambda a: n0.transfer('MTX', 1, a), settle=True,
                    **destination('Active PQ asset transfer requires'))
        self.matrix('transferfromaddress to', lambda a: n0.transferfromaddress('MTX', self.DK, 1, a), settle=True,
                    legacy=Err(-5, 'Active PQ asset transfer requires'), pq=Err(-5, 'Active PQ asset transfer requires'),
                    script=Err(-5, 'Active PQ asset transfer requires'), id=Err(-5, 'Active PQ asset transfer requires'),
                    bad=Err(-5, 'Active PQ asset transfer requires'), p2ah=Ok(), desc=Ok(),
                    forms={'up_p2ah': Err(-5, 'Active PQ asset transfer requires')})

        def from_address(expected_singular):
            none = Err(-8, 'No asset outpoints are selected from the given address' + expected_singular)
            bad = Err(-8, 'must be valid addresses')
            # These pairs parse as historical paired destinations, then match no coin
            pairs = {form: none for form in ('mix_other_id', 'mix_script_id_key', 'mix_legacy_id')}
            return dict(legacy=none, pq=none, script=none, p2ah=none, id=none, bad=bad, desc=Ok(), forms=pairs)
        n0.transfer('MTX', 100, self.DS)
        self.settle()
        self.matrix('transferfromaddress from', lambda a: n0.transferfromaddress('MTX', a, 1, self.DK), settle=True,
                    **from_address(''))
        self.matrix('transferfromaddresses from', lambda a: n0.transferfromaddresses('MTX', [a], 1, self.DK), settle=True,
                    **from_address('es'))

        native_change = Err(-8, 'RVN change address must be a valid address')
        # The signer the wallet takes from the holder (ordinary RVN, else a pin with its batch)
        # goes back to the holder, after the holder's new pin, whatever RVN change address is
        # given; only the fee change goes to that address.
        anchored = Ok(bug='EXPLICIT-CHANGE-ANCHOR')
        self.matrix('transfer rvn change', lambda a: n0.transfer('MTX', 1, self.DK, '', 0, a), settle=True,
                    legacy=anchored, pq=anchored, script=anchored, p2ah=anchored,
                    id=Refused('ASSETID-BURN', 'change to an assetID has no private key'),
                    desc=native_change, bad=native_change, forms={'empty': Ok()})
        change = Err(-5, 'Active PQ asset change requires')
        self.matrix('transfer asset change', lambda a: n0.transfer('MTX', 1, self.DK, '', 0, '', a), settle=True,
                    legacy=change, pq=change, script=change, id=change, bad=change, p2ah=Ok(), desc=Ok(),
                    forms={'empty': Ok(), 'up_p2ah': change})

        issue = Err(-5, 'Active PQ asset issuance requires')
        self.matrix('issue to', lambda a: n0.issue(self.fresh_name('ITO'), 1, a), settle=True,
                    # The wallet must keep the issue outputs last when it adds the preimage carrier
                    legacy=issue, pq=issue, script=issue, id=issue, bad=invalid, p2ah=Ok(bug='ISSUE-P2AH-CARRIER-ORDER'), desc=Ok(),
                    # Its owner token would land in a P2AH whose chain can't be traced
                    forms={'empty': Ok(), 'up_p2ah': issue, 'p2ah_foreign': Err(-4, 'would lock it permanently')})
        issue_change = Err(-5, 'Invalid Change Address')
        self.matrix('issue change', lambda a: n0.issue(self.fresh_name('ICH'), 1, self.DK, a), settle=True,
                    legacy=Ok(), pq=Ok(), script=Ok(), p2ah=Ok(),
                    id=Refused('ASSETID-BURN', 'change to an assetID has no private key'),
                    desc=issue_change, bad=issue_change, forms={'empty': Ok()})
        reissue = Err(-5, 'Active PQ reissue requires')
        self.matrix('reissue to', lambda a: n0.reissue('MTX', 1, a), settle=True,
                    legacy=reissue, pq=reissue, script=reissue, id=reissue, bad=reissue, p2ah=Ok(), desc=Ok(),
                    forms={'up_p2ah': reissue})
        # A change address that doesn't decode must not be ignored in silence
        bad_change = Refused('REISSUE-CHANGE-UNCHECKED', 'a malformed change address was silently dropped')
        self.matrix('reissue change', lambda a: n0.reissue('MTX', 1, self.DK, a), settle=True,
                    legacy=anchored, pq=anchored, script=anchored, p2ah=anchored,
                    id=Refused('ASSETID-BURN', 'change to an assetID has no private key'),
                    desc=bad_change, bad=bad_change, forms={'empty': Ok()})

    # ---------- matrix: P2AH ----------

    def test_matrix_p2ah(self):
        self.log.info('Matrix: P2AH RPCs')
        n0, n1 = self.nodes
        not_p2ah = Err(-5, 'Not a P2AH address')
        self.matrix('spendassetauth from', lambda a: n0.spendassetauth(a, {self.PEER_KEY: Decimal('0.01')}), settle=True,
                    legacy=not_p2ah, pq=not_p2ah, script=not_p2ah, id=not_p2ah, desc=not_p2ah, bad=not_p2ah, p2ah=Ok(),
                    forms={'p2ah_foreign': Err(-4, 'Preimage not found in wallet')})
        invalid = Err(-5, 'Invalid Raven address')
        # Paying RVN to the PQ holder whose owner token signs: the payment comes on top of
        # the signer returned to it, and no pin is spent with part of its batch left.
        fold = Ok(bug='SPENDASSETAUTH-ANCHOR-FOLD')
        self.matrix('spendassetauth rvn output', lambda a: n0.spendassetauth(self.P, {a: Decimal('0.01')}), settle=True,
                    legacy=Ok(), pq=fold, script=Ok(), p2ah=Ok(), desc=fold,
                    id=Refused('ASSETID-BURN', 'an assetID has no private key: the RVN would be gone'), bad=invalid)
        change = Err(-8, 'Invalid change address (need a P2AH or protected asset destination)')
        self.matrix('spendassetauth change', lambda a: n0.spendassetauth(self.P, {self.PEER_KEY: Decimal('0.01')}, None, a), settle=True,
                    legacy=change, pq=change, script=change, id=change, bad=change, p2ah=Ok(), desc=Ok(),
                    forms={'empty': Ok(), 'up_p2ah': change})
        needs = Err(-5, 'Asset outputs need a P2AH address or a protected asset destination')
        self.matrix('spendassetauth asset output', lambda a: n0.spendassetauth(self.P, {a: {'transfer': {'MTX': 1}}}), settle=True,
                    legacy=needs, pq=needs, script=needs, id=needs, bad=invalid, p2ah=Ok(), desc=Ok(),
                    forms={'up_p2ah': needs})
        not_owner = Err(-8, 'is not a valid owner asset name')
        for name, call in (('createassetauthaddress', lambda a: n0.createassetauthaddress(1, [a])),
                           ('addassetauthaddress', lambda a: n1.addassetauthaddress(1, [a]))):
            self.matrix(name, call, control=lambda c=call: c('MTX!'), legacy=not_owner, pq=not_owner, script=not_owner,
                        p2ah=not_owner, id=not_owner, desc=not_owner, bad=not_owner)

        for label, args, expectation in (
                ('nrequired 0', (0, ['MTX!']), Err(-8, 'at least one owner asset')),
                ('nrequired too high', (2, ['MTX!']), Err(-8, 'not enough owner assets')),
                ('no owners', (1, []), Err(-8, 'not enough owner assets')),
                ('duplicate', (1, ['MTX!', 'MTX!']), Err(-8, 'duplicate owner asset name')),
                ('not an owner name', (1, ['MTX']), not_owner),
                ('restricted name', (1, ['$MTX']), not_owner),
                ('qualifier name', (1, ['#MTX']), not_owner),
                ('lower case', (1, ['mtx!']), not_owner)):
            self.check('createassetauthaddress[%s]' % label, expectation, n0.createassetauthaddress, *args)

        info = n0.getassetauthinfo(self.P)
        self.check('getassetauthinfo[own preimage]', Ok(lambda r: r['known'] and r['owner_assets'] == ['MTX!']),
                   n1.getassetauthinfo, info['preimage'])
        self.check('getassetauthinfo[foreign address]', Ok(lambda r: r['known'] is False), n0.getassetauthinfo, self.PF)
        self.check('getassetauthinfo[odd hex]', Err(-5, 'Invalid address or hex preimage'), n0.getassetauthinfo, 'abc')
        for label, args, expectation in (
                ('preimage is another P2AH', (self.P, {self.L: 1}, offline_p2ah(self.P, 2, ['MTX!', 'ROOTB!'])[1]),
                 Err(-8, 'does not hash to the P2AH address')),
                ('preimage is not hex', (self.P, {self.L: 1}, 'zz'), Err(-8, 'preimage must be hexadecimal')),
                ('preimage is odd hex', (self.P, {self.L: 1}, 'abc'), Err(-8, 'preimage must be hexadecimal')),
                ('negative amount', (self.P, {self.L: -1}), Err(-3, 'Amount out of range')),
                ('no outputs', (self.P, {}), Err(-8, 'No outputs specified')),
                ('object without transfer', (self.P, {self.L: {'x': 1}}), Err(-8, 'must contain a "transfer" key')),
                ('zero asset amount', (self.P, {self.DK: {'transfer': {'MTX': 0}}}), Err(-8, 'Asset amount must be positive')),
                ('more of an asset than held', (self.P, {self.DK: {'transfer': {'MTX': 100000000}}}), Err(-4, 'Not enough of asset'))):
            self.settle()
            self.check('spendassetauth[%s]' % label, expectation, n0.spendassetauth, *args)
        self.check('verifyassetauth[garbage]', Err(-22, 'TX decode failed'), n0.verifyassetauth, 'zz')
        self.check('verifyassetauth[empty]', Err(-22, 'TX decode failed'), n0.verifyassetauth, '')
        self.check('verifyassetauth[no P2AH inputs]', Ok(lambda r: r['valid'] and r['inputs'] == []),
                   n0.verifyassetauth, n0.createrawtransaction(
                       [{'txid': c['txid'], 'vout': c['vout']} for c in n0.listunspent(1, 9999999, [self.K])[:1]], {self.L: 1}))
        self.check('verifyassetauth[input not found: reported, not guessed]',
                   Ok(lambda r: not r['valid'] and 'not found' in r['inputs'][0]['error']),
                   n0.verifyassetauth, n0.createrawtransaction([self.spare], {self.L: 1}))

        # A vault's signatory has to trace back to an owner token placed at a PQ
        # address with its pin. The wallet's issue pins the token itself. A
        # hand-built move of the token without RVN to its new holder is refused as
        # a missing pin, so the token can't be stranded unpinned; with the pin it
        # goes through and still traces. A deposit never pins anything, and doesn't
        # need to.
        self.settle()
        name = self.fresh_name('NOANCH')
        holder = n0.getnewpqassetaddress()
        n0.issue(name, 1, holder)
        self.mine()
        for label, rpc in (('createassetauthaddress', n0.createassetauthaddress), ('addassetauthaddress', n0.addassetauthaddress)):
            self.check('%s[owner token issued by the wallet: pinned]' % label, Ok(), rpc, 1, [name + '!'])
        bare = n0.getnewpqassetaddress()
        deposit = n0.sendtoaddress(holder.split('|')[1], 1)
        self.mine()
        coin = next(c for c in n0.listunspent(1, 9999999, [holder.split('|')[1]]) if c['txid'] == deposit)
        token = n0.listmyassets(name + '!', True)[name + '!']['outpoints'][0]
        inputs = [{'txid': token['txid'], 'vout': token['vout']}, {'txid': coin['txid'], 'vout': coin['vout']}]
        outputs = {bare: {'transfer': {name + '!': 1}}, n0.getnewaddress(): coin['amount'] - Decimal('0.2')}
        unpinned = n0.signrawtransaction(n0.createrawtransaction(inputs, outputs))['hex']
        result = self.accepted(unpinned)
        self.expect('PIN-MISSING', not result['allowed'] and 'bad-pq-pin-missing' in result['reject-reason'],
                    'an owner token moved to a PQ holder without its pin: %s' % result)
        outputs[bare.split('|')[1]] = PIN
        n0.sendrawtransaction(n0.signrawtransaction(n0.createrawtransaction(inputs, outputs))['hex'])
        self.mine()
        for label, rpc in (('createassetauthaddress', n0.createassetauthaddress), ('addassetauthaddress', n0.addassetauthaddress)):
            self.check('%s[owner token moved by hand with its pin]' % label, Ok(), rpc, 1, [name + '!'])
        # An owner token that never existed has no chain to trace: the refusal is clean
        for label, rpc in (('createassetauthaddress', n0.createassetauthaddress), ('addassetauthaddress', n0.addassetauthaddress)):
            self.check('%s[owner nobody holds]' % label, Err(-8, 'does not trace back to a PQ-anchored owner'),
                       rpc, 1, [self.fresh_name('NOBODY') + '!'])
        name = self.fresh_name('ANCH')
        n0.issue(name, 1, n0.getnewpqassetaddress())
        self.mine()
        address = n0.addassetauthaddress(1, [name + '!'])['address']
        n0.sendtoaddress(address, 5)
        self.mine()
        self.check('spendassetauth[same, anchor funded: control]', Ok(lambda r: r['owner_assets_moved'] == [name + '!']),
                   n0.spendassetauth, address, {self.L: 1})
        self.settle()

    # ---------- hex arguments ----------

    def test_hex_arguments(self):
        self.log.info('Matrix: RPCs taking hex get address strings')
        n0, n1 = self.nodes
        any_hex = {'hex64': AnyClean(), 'long': AnyClean()}
        for name, call in (('decodescript', n0.decodescript),):
            refuse = Err(-8, 'argument must be hexadecimal string')
            self.matrix(name, call, forms=dict(any_hex, empty=Ok()),
                        legacy=refuse, pq=refuse, script=refuse, p2ah=refuse, id=refuse, desc=refuse, bad=refuse)
        refuse = Err(-22, 'TX decode failed')
        raw = n0.createrawtransaction([self.spare], {self.L: 1})
        unfunded = n0.createrawtransaction([], {self.L: 1})
        ready = n0.signrawtransaction(n0.fundrawtransaction(unfunded)['hex'])['hex']
        for name, call, control in (('decoderawtransaction', n0.decoderawtransaction, lambda: n0.decoderawtransaction(raw)),
                                    ('signrawtransaction', n0.signrawtransaction, lambda: n0.signrawtransaction(raw)),
                                    ('fundrawtransaction', n0.fundrawtransaction, lambda: n0.fundrawtransaction(unfunded)),
                                    ('sendrawtransaction', n0.sendrawtransaction, lambda: n0.sendrawtransaction(ready))):
            self.matrix(name, call, control=control, legacy=refuse, pq=refuse, script=refuse, p2ah=refuse,
                        id=refuse, desc=refuse, bad=refuse)
        for name, call in (('createpqscriptaddress', n0.createpqscriptaddress), ('importpqscript', n1.importpqscript)):
            refuse = Err(-8, 'witness_script must be hexadecimal string')
            self.matrix(name, call, forms=any_hex, legacy=refuse, pq=refuse, script=refuse, p2ah=refuse,
                        id=refuse, desc=refuse, bad=refuse)
        for name, call in (('getrawtransaction', n0.getrawtransaction),
                           ('gettxout', lambda a: n0.gettxout(a, 0)),
                           ('gettransaction', n0.gettransaction)):
            self.matrix(name, call, control=lambda: None, legacy=AnyClean(), pq=AnyClean(), script=AnyClean(),
                        p2ah=AnyClean(), id=AnyClean(), desc=AnyClean(), bad=AnyClean())
        for name, call in (('getassetdata', n0.getassetdata), ('listaddressesbyasset', n0.listaddressesbyasset),
                           ('getsnapshot', lambda a: n0.getsnapshot(a, 1)), ('listmyassets', n0.listmyassets),
                           ('listassets', n0.listassets), ('getverifierstring', n0.getverifierstring),
                           ('isvalidverifierstring', n0.isvalidverifierstring),
                           ('checkglobalrestriction', n0.checkglobalrestriction),
                           ('listaddressesfortag', n0.listaddressesfortag)):
            self.matrix(name, call, control=lambda: None, legacy=AnyClean(), pq=AnyClean(), script=AnyClean(),
                        p2ah=AnyClean(), id=AnyClean(), desc=AnyClean(), bad=AnyClean())
        self.check('getmineableaccrual[before activation]', Err(-8, 'not active'), n0.getmineableaccrual, self.DK)
        self.check('issuemineabletestrun[descriptor as root]', Err(-8, 'bad-txns-mineable-root-invalid'), n0.issuemineabletestrun, self.DK, 1000, 10)
        self.check('issuemineabletestrun[bare address as root]', Err(-8, 'bad-txns-mineable-root-invalid'), n0.issuemineabletestrun, self.K, 1000, 10)
        self.check('issuemineabletestrun[empty root]', Err(-8, 'bad-txns-mineable-empty-root'), n0.issuemineabletestrun, '', 1000, 10)
        self.check('issuemineabletestrun[control]', Ok(lambda r: r['mineable_asset'] == '&MTX'), n0.issuemineabletestrun, 'MTX', 1000, 10)
        self.check('importaddress[v3 program as script]', AnyClean(), n1.importaddress, n0.validateaddress(self.S)['scriptPubKey'], 'wo', False)

    # ---------- what decoding shows ----------

    def test_decoding_shows_the_holder(self):
        self.log.info('Decoding: every view of a held asset names the real holder')
        n0 = self.nodes[0]
        tx_key = n0.transfer('MTX', 3, self.DK)[0]
        self.settle()
        tx_script = n0.transfer('MTX', 3, self.DS)[0]
        self.settle()
        tx_p2ah = n0.transfer('MTX', 3, self.P)[0]
        self.settle()

        p2ah_id = b58check(111, hash160(bech_program(self.P)))
        for label, txid, prefix, want, holder_id in (('5151', tx_key, '5151', self.DK, self.AK), ('5153', tx_script, '5153', self.DS, self.AS),
                                                     ('5154', tx_p2ah, '5154', self.P, p2ah_id)):
            raw = n0.getrawtransaction(txid)
            verbose = n0.getrawtransaction(txid, True)
            decoded = n0.decoderawtransaction(raw)
            for view, tx in (('getrawtransaction', verbose), ('decoderawtransaction', decoded)):
                out = next(o for o in tx['vout'] if o['scriptPubKey']['hex'].startswith(prefix))
                spk = out['scriptPubKey']
                self.expect('DECODE', spk['type'] == 'transfer_asset' and spk['asset']['name'] == 'MTX',
                            '%s %s: wrong type or asset: %s' % (view, label, spk))
                # The 20-byte holder id printed as P2PKH is a real, payable, keyless address
                self.expect('HOLDER-SHOWN-AS-LEGACY', spk.get('addresses') == [want],
                            '%s %s: addresses is %s; the holder is %s' % (view, label, spk.get('addresses'), want))
                self.expect('HOLDER-SHOWN-AS-LEGACY', spk.get('holder_id') == holder_id,
                            '%s %s: holder_id is %s, not %s' % (view, label, spk.get('holder_id'), holder_id))
            found = n0.decodescript(out['scriptPubKey']['hex'])
            self.expect('DECODE', found['type'] == 'transfer_asset' and found['asset_name'] == 'MTX',
                        'decodescript %s: %s' % (label, found))
            self.expect('HOLDER-SHOWN-AS-LEGACY', found.get('addresses') == [want],
                        'decodescript %s: addresses is %s; the holder is %s' % (label, found.get('addresses'), want))
            self.expect('HOLDER-SHOWN-AS-LEGACY', found.get('holder_id') == holder_id,
                        'decodescript %s: holder_id is %s, not %s' % (label, found.get('holder_id'), holder_id))
            self.expect('DECODE', 'p2sh' not in found, 'decodescript %s offers to wrap an asset script: %s' % (label, found))
            live = n0.gettxout(txid, out['n'])
            if live is not None:
                self.expect('HOLDER-SHOWN-AS-LEGACY', live['scriptPubKey'].get('addresses') == [want],
                            'gettxout %s: addresses is %s; the holder is %s' % (label, live['scriptPubKey'].get('addresses'), want))
                self.expect('HOLDER-SHOWN-AS-LEGACY', live['scriptPubKey'].get('holder_id') == holder_id,
                            'gettxout %s: holder_id is %s, not %s' % (label, live['scriptPubKey'].get('holder_id'), holder_id))
        held_out = next(o for o in n0.getrawtransaction(tx_p2ah, True)['vout'] if o['scriptPubKey']['hex'].startswith('5154'))
        held = n0.decodescript(held_out['scriptPubKey']['hex'])
        self.expect('DECODE', held.get('assetauth', {}).get('address') == self.P, 'decodescript 5154 lost the P2AH address: %s' % held)
        # A plain output keeps its address and has no holder_id
        plain = n0.decodescript(n0.validateaddress(self.L)['scriptPubKey'])
        self.expect('HOLDER-SHOWN-AS-LEGACY', plain.get('addresses') == [self.L] and 'holder_id' not in plain,
                    'decodescript of a P2PKH: %s' % plain)
        self.expect('P2SH-WRAP-OFFERED', 'p2sh' in plain, 'decodescript stopped offering p2sh for a P2PKH: %s' % plain)
        # Its keys stay holder IDs, the form tags and freezes use. The help says what they are.
        holders = n0.listaddressesbyasset('MTX')
        self.expect('HOLDER-SHOWN-AS-LEGACY', p2ah_id in holders and self.AK in holders and self.AS in holders,
                    'listaddressesbyasset is not keyed by holder ID: %s' % list(holders)[:6])
        self.expect('HOLDER-SHOWN-AS-LEGACY', 'holder ID' in n0.help('listaddressesbyasset'),
                    'help listaddressesbyasset does not say its keys can be holder IDs')

        for label, address, version, kind in (('v2', self.K, '52', 'witness_v2_pq_keyhash'),
                                              ('v3', self.S, '53', 'witness_v3_pq_scripthash'),
                                              ('v4', self.P, '54', 'assetauth')):
            spk = n0.validateaddress(address)['scriptPubKey']
            decoded = n0.decodescript(spk)
            self.expect('DECODE', decoded['type'] == kind and decoded.get('addresses') == [address],
                        'decodescript %s: %s' % (label, decoded))
            self.expect('DECODE', decoded['asm'].split()[0] == str(int(version) - 50),
                        'decodescript %s asm: %s' % (label, decoded['asm']))
            self.expect('P2SH-WRAP-OFFERED', 'p2sh' not in decoded,
                        'decodescript %s offers p2sh %s for a native-only program' % (label, decoded.get('p2sh')))
        self.check('decodescript[witness script]', Ok(lambda r: r['type'] == 'nonstandard'),
                   n0.decodescript, self.script_info['witness_script'])

        # Wrapped v4 is refused by consensus (FINDING-202), so that address is a trap
        spk = n0.validateaddress(self.P)['scriptPubKey']
        wrapped = n0.decodescript(spk).get('p2sh')
        if wrapped:
            txid = n0.sendtoaddress(wrapped, 2)
            self.mine()
            coin = self.coin(txid, wrapped)
            raw = n0.createrawtransaction([{'txid': txid, 'vout': coin['vout']}], {self.L: Decimal('1.9')})
            signed = n0.signrawtransaction(raw, [{'txid': txid, 'vout': coin['vout'], 'scriptPubKey': coin['spk'],
                                                  'redeemScript': spk, 'amount': 2}])
            self.expect('P2SH-WRAP-OFFERED', signed['complete'] and self.accepted(signed['hex'])['allowed'],
                        'RVN sent to the p2sh decodescript offers for a P2AH cannot be spent: %s'
                        % self.accepted(signed['hex']).get('reject-reason'))

        # The index RPCs must answer with an address a user can use. The index stores only
        # Hash160 of a P2AH program, so a P2AH's address is known when the query names it.
        # Views with no address to work from, such as getrawtransaction's input "address"
        # with -spentindex, keep the "p2ah-index:" label.
        pending = n0.sendtoaddress(self.P, Decimal('0.5'))
        waiting = [d for d in n0.getaddressmempool({'addresses': [self.P]}) if d['txid'] == pending]
        self.expect('P2AH-INDEX-ADDRESS', waiting and all(d['address'] == self.P for d in waiting),
                    'getaddressmempool names a P2AH as %s' % (waiting[0]['address'] if waiting else None))
        self.mine()
        utxos = n0.getaddressutxos({'addresses': [self.P]})
        self.expect('P2AH-INDEX-ADDRESS', utxos and all(u['address'] == self.P for u in utxos),
                    'getaddressutxos names a P2AH as %s' % (utxos[0]['address'] if utxos else None))
        deltas = n0.getaddressdeltas({'addresses': [self.P]})
        self.expect('P2AH-INDEX-ADDRESS', deltas and all(d['address'] == self.P for d in deltas),
                    'getaddressdeltas names a P2AH as %s' % (deltas[0]['address'] if deltas else None))

    # ---------- history ----------

    def test_history_rpcs(self):
        self.log.info('History: wallet views of PQ, script and P2AH payments')
        n0, n1 = self.nodes
        addresses = n0.getaddressesbyaccount('lab')
        for label, address in (('legacy', self.L), ('PQ key', self.K), ('PQ script', self.S), ('P2AH', self.P)):
            self.expect('HISTORY', address in addresses, 'getaddressesbyaccount misses the %s address' % label)
        self.expect('HISTORY', self.AK not in addresses, 'getaddressesbyaccount offers the keyless assetID as an address')
        self.check('getaddressesbyaccount[unknown]', Ok(lambda r: r == []), n0.getaddressesbyaccount, 'nobody')

        received = {r['address']: r for r in n0.listreceivedbyaddress(0, True, True)}
        for label, address in (('PQ key', self.K), ('PQ script', self.S), ('P2AH', self.P)):
            self.expect('HISTORY', address in received, 'listreceivedbyaddress misses the %s address' % label)
        self.expect('ASSETID-BURN', self.AK not in received, 'listreceivedbyaddress offers the keyless assetID as a receive address')
        self.expect('HISTORY', received[self.P].get('involvesWatchonly') is True,
                    'listreceivedbyaddress does not mark a P2AH as watch-only: %s' % str(received[self.P])[:200])
        self.expect('HISTORY', n0.getreceivedbyaddress(self.K, 0) == received[self.K]['amount'],
                    'getreceivedbyaddress and listreceivedbyaddress disagree')

        for label, address, spendable in (('PQ key', self.K, True), ('PQ script', self.S, True), ('P2AH', self.P, False)):
            coins = n0.listunspent(0, 9999999, [address])
            self.expect('HISTORY', coins and all(c['address'] == address and c['spendable'] is spendable for c in coins),
                        'listunspent %s: %s' % (label, str(coins)[:300]))

        dest = n1.getnewpqassetaddress()
        peer_script = n1.addpqmultisigaddress(1, [n1.getnewpqaddress()])
        peer_p2ah = n1.addassetauthaddress(1, ['MTX!'])['address']
        for label, destination in (('key', dest), ('script', peer_script['asset_destination']), ('P2AH', peer_p2ah)):
            self.settle()
            txid = n0.transfer('MTX', 3, destination)[0]
            self.mine()
            sent = [d for d in n0.gettransaction(txid)['asset_details'] if d['category'] == 'send' and d['amount'] == 3]
            self.expect('ASSET-HISTORY', [d['destination'] for d in sent] == [destination],
                        'sender gettransaction of 3 MTX to a %s shows %s' % (label, [d['destination'] for d in sent]))
            if label != 'P2AH':
                self.expect('ASSET-HISTORY', n1.gettransaction(txid)['asset_details'][0]['destination'] == destination,
                            'recipient gettransaction of a %s: wrong destination' % label)
        self.settle()
        txid = n0.sendtoaddress(self.K, 1)
        self.mine()
        details = n0.gettransaction(txid)['details']
        self.expect('HISTORY', any(d['address'] == self.K and d['category'] == 'receive' for d in details),
                    'gettransaction of a payment to a PQ key: %s' % str(details)[:300])
        listed = [t for t in n0.listtransactions('*', 50, 0, True) if t['txid'] == txid]
        self.expect('HISTORY', any(t.get('address') == self.K for t in listed),
                    'listtransactions of a payment to a PQ key: %s' % str(listed)[:300])
        self.check('gettransaction[not hex]', Err(-5, 'Invalid or non-wallet transaction id'), n0.gettransaction, self.K)
        self.settle()

        peer_view = n1.importaddress(self.K, 'watch', True)
        self.expect('HISTORY', peer_view is None, 'importaddress with rescan returned %s' % peer_view)
        watched = n1.listunspent(0, 9999999, [self.K])
        self.expect('HISTORY', watched and all(not c['spendable'] and not c['solvable'] for c in watched),
                    'a watched PQ address must be listed and not spendable: %s' % str(watched)[:300])
        n1.removewatchonly(self.K)

    # ---------- fundrawtransaction ----------

    def test_fundrawtransaction(self):
        self.log.info('fundrawtransaction with PQ inputs and protected assets')
        n0, n1 = self.nodes
        minimum = Decimal('0.01')  # the node's relay fee on regtest, per kB of virtual size

        def feerate(hexstring, fee):
            return Decimal(fee) * 1000 / n0.decoderawtransaction(hexstring)['vsize']

        # A wallet whose only spendable coins are PQ
        pq_key = n1.getnewpqaddress()
        script = n1.addpqmultisigaddress(1, [n1.getnewpqaddress()])
        locked = [{'txid': u['txid'], 'vout': u['vout']} for u in n1.listunspent()]
        n1.lockunspent(False, locked)
        n0.sendtoaddress(pq_key, 5)
        txid_v3 = n0.sendtoaddress(script['address'], 5)
        self.mine()

        funded = n1.fundrawtransaction(n1.createrawtransaction([], {n1.getnewaddress(): 1}))
        signed = n1.signrawtransaction(funded['hex'])
        self.expect('FUND', signed['complete'] and self.accepted(signed['hex'])['allowed'],
                    'funded from PQ coins, not accepted: %s' % self.accepted(signed['hex']))
        self.expect('FUND', feerate(signed['hex'], funded['fee']) >= minimum, 'fee too low for the PQ witness')
        change = n1.decoderawtransaction(funded['hex'])['vout'][funded['changepos']]['scriptPubKey']
        self.expect('CLASSICAL-CHANGE', change['type'] != 'pubkeyhash',
                    'PQ-only inputs: fundrawtransaction change went to classical key %s' % change.get('addresses'))
        # Keep the v3 coin out of this send: the next step spends it
        v3_coin = {'txid': txid_v3, 'vout': self.coin(txid_v3, script['address'])['vout']}
        n1.lockunspent(False, [v3_coin])
        txid = n1.sendtoaddress(self.L, 1)
        n1.lockunspent(True, [v3_coin])
        kinds = [o['scriptPubKey']['type'] for o in n1.getrawtransaction(txid, True)['vout']]
        self.expect('CLASSICAL-CHANGE', kinds.count('pubkeyhash') == 1,
                    'PQ-only inputs: sendtoaddress change went to a classical key: %s' % kinds)
        self.sync()
        self.mine()

        coin = self.coin(txid_v3, script['address'])
        raw = n1.createrawtransaction([{'txid': txid_v3, 'vout': coin['vout']}], {n1.getnewaddress(): Decimal('4.999')})
        funded = self.check('fundrawtransaction[preselected v3 input]', Ok(), n1.fundrawtransaction, raw)
        if funded:
            signed = n1.signrawtransaction(funded['hex'])
            self.expect('FUND', self.accepted(signed['hex'])['allowed'], 'funded v3 input rejected: %s' % self.accepted(signed['hex']))
            self.expect('FUND', feerate(signed['hex'], funded['fee']) >= minimum, 'fee too low for a v3 witness')
        n1.lockunspent(True)

        # A partly owned script: never chosen by coin selection, and fee covers both signatures
        mine, theirs = n0.getnewpqaddress(), n1.getnewpqaddress()
        shared = n0.addpqmultisigaddress(2, [mine, n1.getpqpubkey(theirs)])
        n1.importpqscript(shared['witness_script'])
        txid = n0.sendtoaddress(shared['address'], 5)
        self.mine()
        coin = self.coin(txid, shared['address'])
        self.expect('HISTORY', all(not c['spendable'] for c in n0.listunspent(0, 9999999, [shared['address']])),
                    'a partly owned script must not be spendable')
        raw = n0.createrawtransaction([{'txid': txid, 'vout': coin['vout']}], {self.L: Decimal('4.9')})
        funded = n0.fundrawtransaction(raw)
        first = n0.signrawtransaction(funded['hex'])
        self.expect('SIGN', not first['complete'], 'one of two signatures must not be complete')
        both = n1.signrawtransaction(first['hex'])
        self.expect('SIGN', both['complete'] and self.accepted(both['hex'])['allowed'], '2-of-2 not accepted: %s' % self.accepted(both['hex']))
        self.expect('FUND', feerate(both['hex'], funded['fee']) >= minimum, 'fee too low for two ML-DSA signatures')
        alone = n1.signrawtransaction(funded['hex'])
        merged = n0.combinerawtransaction([first['hex'], alone['hex']])
        self.expect('SIGN', self.accepted(merged)['allowed'], 'combined 2-of-2 not accepted: %s' % self.accepted(merged))
        self.check('combinerawtransaction[empty]', Err(-22, 'Missing transactions'), n0.combinerawtransaction, [])
        self.check('combinerawtransaction[garbage]', Err(-22, 'TX decode failed for tx 0'), n0.combinerawtransaction, ['zz'])
        self.check('combinerawtransaction[address]', Err(-22, 'TX decode failed for tx 0'), n0.combinerawtransaction, [self.K])

        # Coin selection without includeWatching must not choose a P2AH coin. With only
        # P2AH coins left there's nothing to fund from, and the wallet must say so.
        self.settle()
        p2ah_coins = {(c['txid'], c['vout']) for c in n0.listunspent(0, 9999999, [self.P])}
        self.expect('FUND', p2ah_coins, 'test bug: the P2AH has no RVN coins')
        ordinary = [{'txid': c['txid'], 'vout': c['vout']} for c in n0.listunspent(0) if c['address'] != self.P]
        small = n0.createrawtransaction([], {self.L: 1})
        self.check('fundrawtransaction[spendable coins available: control]', Ok(), n0.fundrawtransaction, small)
        n0.lockunspent(False, ordinary)
        self.check('fundrawtransaction[only P2AH coins]', Err(-4, 'Insufficient funds'), n0.fundrawtransaction, small)
        # With includeWatching it may pick them, but a P2AH can't pay without owner
        # tokens, so what it returns can never be mined
        funded = self.invoke(n0.fundrawtransaction, small, {'includeWatching': True})
        if funded[0]:
            spent = {(v['txid'], v['vout']) for v in n0.decoderawtransaction(funded[1]['hex'])['vin']}
            self.expect('FUND-P2AH-WATCHING', not spent & p2ah_coins,
                        'fundrawtransaction includeWatching chose P2AH coins; the result cannot be spent')
        n0.lockunspent(True)

        # A P2AH input needs owner tokens: signing it isn't enough, and the node must say why
        self.settle()
        txid = n0.sendtoaddress(self.P, 7)
        self.mine()
        coin = self.coin(txid, self.P)
        raw = n0.createrawtransaction([{'txid': txid, 'vout': coin['vout']}], {self.L: Decimal('6.9')})
        funded = n0.fundrawtransaction(raw)
        signed = n0.signrawtransaction(funded['hex'])
        result = self.accepted(signed['hex'])
        self.expect('FUND', not result['allowed'] and 'bad-txns-assetauth-insufficient-owner-movement' in result['reject-reason'],
                    'P2AH input with no owner token: %s' % result)

        # A protected asset input: an anchor is the caller's to add (documented in
        # createrawtransaction). Without one the node must refuse with the reason.
        # The pin of the asset paid to DK is not: createrawtransaction adds none,
        # fundrawtransaction adds it.
        self.settle()
        txid = n0.transfer('MTX', 100, self.DS)[0]
        self.mine()
        asset = self.asset_coin(txid, 'MTX')
        raw = n0.createrawtransaction([asset], {self.DK: {'transfer': {'MTX': 100}}})
        # Coin selection could pick a coin at the holder by luck, so take that away
        anchors = [{'txid': c['txid'], 'vout': c['vout']} for c in n0.listunspent(0, 9999999, [self.S])]
        n0.lockunspent(False, anchors)
        funded = n0.fundrawtransaction(raw)
        signed = n0.signrawtransaction(funded['hex'])
        result = self.accepted(signed['hex'])
        n0.lockunspent(True, anchors)
        self.expect('FUND', not result['allowed'] and 'bad-pq-asset-anchor' in result['reject-reason'],
                    'asset input without an anchor: %s' % result)

        txid = n0.sendtoaddress(self.S, 5)
        self.mine()
        anchor = self.coin(txid, self.S)
        anchor_input = {'txid': txid, 'vout': anchor['vout']}
        # Signed as created, with no pin for DK, it is refused for that
        unpinned = n0.createrawtransaction([asset, anchor_input], {self.DK: {'transfer': {'MTX': 100}}, self.S: Decimal('4.9')})
        result = self.accepted(n0.signrawtransaction(unpinned)['hex'])
        self.expect('FUND', not result['allowed'] and 'bad-pq-pin-missing' in result['reject-reason'],
                    'asset paid to a PQ holder without its pin: %s' % result)
        raw = n0.createrawtransaction([asset, anchor_input], {self.DK: {'transfer': {'MTX': 100}}, self.S: Decimal('5')})
        funded = n0.fundrawtransaction(raw)
        self.expect('FUND', any(self.K in o['scriptPubKey'].get('addresses', []) and 'asset' not in o['scriptPubKey']
                                for o in n0.decoderawtransaction(funded['hex'])['vout']),
                    'fundrawtransaction added no pin for the asset paid to DK')
        signed = n0.signrawtransaction(funded['hex'])
        self.expect('FUND', signed['complete'] and self.accepted(signed['hex'])['allowed'],
                    'asset input with an anchor: %s' % self.accepted(signed['hex']))
        self.expect('FUND', feerate(signed['hex'], funded['fee']) >= minimum, 'fee too low for an anchored transfer')
        # Part of an asset with no change output is a burn. The node must stop it.
        raw = n0.createrawtransaction([asset, anchor_input], {self.DK: {'transfer': {'MTX': 40}}, self.S: Decimal('4.9')})
        signed = n0.signrawtransaction(n0.fundrawtransaction(raw)['hex'])
        result = self.accepted(signed['hex'])
        self.expect('FUND', not result['allowed'] and 'Assets would be burnt' in result['reject-reason'],
                    'partial asset spend would burn: %s' % result)
        self.settle()

    # ---------- signing ----------

    def test_signing_and_combining(self):
        self.log.info('signrawtransaction with and without prevtxs and privkeys')
        n0, n1 = self.nodes
        wif = n0.dumpprivkey(self.L)
        for label, make in (('v2', n0.getnewpqaddress),
                            ('v3', lambda: n0.addpqmultisigaddress(1, [n0.getnewpqaddress()])['address'])):
            address = make()
            txid = n0.sendtoaddress(address, 3)
            self.mine()
            coin = self.coin(txid, address)
            outpoint = {'txid': txid, 'vout': coin['vout']}
            raw = n0.createrawtransaction([outpoint], {self.L: Decimal('2.9')})
            prev = dict(outpoint, scriptPubKey=coin['spk'], amount=coin['amount'])

            signed = n0.signrawtransaction(raw)
            self.expect('SIGN', signed['complete'] and self.accepted(signed['hex'])['allowed'],
                        '%s: wallet signing: %s' % (label, signed.get('errors')))
            signed = n0.signrawtransaction(raw, [prev])
            self.expect('SIGN', signed['complete'] and self.accepted(signed['hex'])['allowed'],
                        '%s: with prevtxs: %s' % (label, signed.get('errors')))
            # A classical key can't sign a PQ input, and no complete claim may follow
            signed = n0.signrawtransaction(raw, None, [wif])
            self.expect('SIGN', signed['complete'] is False and signed['errors'][0]['error'] != '',
                        '%s: classical privkey: %s' % (label, str(signed)[:200]))
            foreign = n1.signrawtransaction(raw)
            self.expect('SIGN', foreign['complete'] is False, '%s: wallet without the key claims complete' % label)
            self.check('signrawtransaction[%s, wrong spk]' % label, Err(-22, 'Previous output scriptPubKey mismatch'),
                       n0.signrawtransaction, raw, [dict(prev, scriptPubKey='00')])
            self.check('signrawtransaction[%s, bad privkey]' % label, Err(-5, 'Invalid private key'),
                       n0.signrawtransaction, raw, None, [self.K])
            self.check('signrawtransaction[%s, bad sighash]' % label, Err(-8, 'Invalid sighash param'),
                       n0.signrawtransaction, raw, None, None, 'NOPE')

        # An input not yet in the UTXO set: a signature over a guessed amount can't spend
        for label, make in (('v2', n0.getnewpqaddress),
                            ('v3', lambda: n0.addpqmultisigaddress(1, [n0.getnewpqaddress()])['address'])):
            address = make()
            parent = n0.signrawtransaction(n0.fundrawtransaction(n0.createrawtransaction([], {address: 5}))['hex'])
            decoded = n0.decoderawtransaction(parent['hex'])
            out = next(o for o in decoded['vout'] if address in o['scriptPubKey'].get('addresses', []))
            child = n0.createrawtransaction([{'txid': decoded['txid'], 'vout': out['n']}], {self.L: Decimal('4.9')})
            prev = {'txid': decoded['txid'], 'vout': out['n'], 'scriptPubKey': out['scriptPubKey']['hex']}
            with_amount = n0.signrawtransaction(child, [dict(prev, amount=5)])
            self.check('signrawtransaction[%s, chained, no amount]' % label, Err(-8, 'Missing amount', bug='SIGN-NO-AMOUNT'),
                       n0.signrawtransaction, child, [prev])
            without = self.invoke(n0.signrawtransaction, child, [prev])
            n0.sendrawtransaction(parent['hex'])
            self.expect('SIGN', with_amount['complete'] and self.accepted(with_amount['hex'])['allowed'],
                        '%s control, chained input with an amount: %s' % (label, self.accepted(with_amount['hex'])))
            if without[0] and without[1]['complete']:
                self.expect('SIGN-NO-AMOUNT', self.accepted(without[1]['hex'])['allowed'],
                            '%s: prevtxs without amount signed complete=true, and the signature is invalid: %s'
                            % (label, self.accepted(without[1]['hex']).get('reject-reason')))
            self.mine()
            # Once the input is in the UTXO set, the amount comes from there
            signed = n0.signrawtransaction(child, [prev])
            self.expect('SIGN-NO-AMOUNT', signed['complete'] and self.accepted(signed['hex'])['allowed'],
                        '%s: coin in the UTXO set, prevtxs without amount: %s' % (label, str(signed)[:200]))

        # A narrow sighash on an anchor is refused (FINDING-200)
        self.settle()
        n0.transfer('MTX', 5, self.DS)
        self.mine()
        txid = n0.sendtoaddress(self.S, 4)
        self.mine()
        coin = self.coin(txid, self.S)
        raw = n0.createrawtransaction([{'txid': txid, 'vout': coin['vout']}], {self.L: Decimal('3.9')})
        self.check('signrawtransaction[anchor, SIGHASH_ALL: control]', Ok(lambda r: r['complete']), n0.signrawtransaction, raw)
        self.settle()

    # ---------- lockunspent ----------

    def test_lockunspent(self):
        self.log.info('lockunspent on PQ, script, P2AH and asset coins')
        n0 = self.nodes[0]

        def lockable(coin):
            return [{'txid': coin['txid'], 'vout': coin['vout']}]
        self.settle()
        for label, address in (('PQ key', self.K), ('PQ script', self.S), ('P2AH', self.P)):
            txid = n0.sendtoaddress(address, 2)
            self.mine()
            coin = self.coin(txid, address)
            self.check('lockunspent[%s]' % label, Ok(lambda r: r is True), n0.lockunspent, False, lockable(coin))
            self.expect('LOCK', lockable(coin)[0] in [{'txid': c['txid'], 'vout': c['vout']} for c in n0.listlockunspent()],
                        '%s coin is not listed as locked' % label)
            self.expect('LOCK', all(c['txid'] != txid for c in n0.listunspent(0, 9999999, [address])),
                        'a locked %s coin is still in listunspent' % label)
            self.check('lockunspent[%s unlock]' % label, Ok(lambda r: r is True), n0.lockunspent, True, lockable(coin))
        self.check('lockunspent[bad txid]', Err(-8, 'txid'), n0.lockunspent, False, [{'txid': 'zz', 'vout': 0}])
        self.check('lockunspent[negative vout]', Err(-8, 'vout must be positive'), n0.lockunspent, False, [{'txid': '11' * 32, 'vout': -1}])
        self.check('lockunspent[address for txid]', Err(-8, 'txid'), n0.lockunspent, False, [{'txid': self.K, 'vout': 0}])

        # A locked anchor can't be used, and the error names the anchor
        name = self.fresh_name('LOCKA')
        holder = n0.getnewpqassetaddress()
        address = holder.split('|')[1]
        self.settle()
        n0.issue(name, 10, holder)
        self.mine()
        txid = n0.sendtoaddress(address, 2)
        self.mine()
        locks = [{'txid': c['txid'], 'vout': c['vout']} for c in n0.listunspent(0, 9999999, [address])]
        n0.lockunspent(False, locks)
        self.check('transfer[anchor locked]', Err(-25, 'requires a funded matching PQ anchor'), n0.transfer, name, 1, self.DK)
        n0.lockunspent(True, locks)
        self.check('transfer[anchor unlocked: control]', Ok(), n0.transfer, name, 1, self.DK)
        self.settle()

        # A locked asset coin isn't available
        coins = n0.listmyassets(name, True).get(name, {}).get('outpoints', [])
        locks = [{'txid': c['txid'], 'vout': c['vout']} for c in coins]
        n0.lockunspent(False, locks)
        self.check('transfer[asset coin locked]', Refused(None, 'locked coin'), n0.transfer, name, 1, self.DK)
        n0.lockunspent(True, locks)

        # spendassetauth must honour a lock on the only coin at a P2AH
        self.settle()
        name = self.fresh_name('LOCKP')
        holder = n0.getnewpqassetaddress()
        n0.issue(name, 1, holder)
        self.mine()
        # Anchor the owner first: a P2AH is only built over a PQ-anchored owner
        n0.sendtoaddress(holder.split('|')[1], 5)
        self.mine()
        p2ah = n0.addassetauthaddress(1, [name + '!'])['address']
        txid = n0.sendtoaddress(p2ah, 3)
        self.mine()
        coin = self.coin(txid, p2ah)
        n0.lockunspent(False, lockable(coin))
        outcome = self.invoke(n0.spendassetauth, p2ah, {self.L: 1})
        used = outcome[0] and any(v['txid'] == txid for v in n0.getrawtransaction(outcome[1]['txid'], True)['vin'])
        self.expect('LOCK-P2AH-IGNORED', not used, 'spendassetauth spent the locked coin at a P2AH')
        n0.lockunspent(True)
        self.mine()
        if not outcome[0]:
            n0.sendtoaddress(holder.split('|')[1], 5)
            self.mine()
            spent = self.check('spendassetauth[unlocked: control]', Ok(), n0.spendassetauth, p2ah, {self.L: 1})
            self.expect('LOCK-P2AH-IGNORED', spent and any(v['txid'] == txid for v in n0.getrawtransaction(spent['txid'], True)['vin']),
                        'spendassetauth does not use the coin once unlocked')
            self.mine()
        self.settle()

    # ---------- following an RPC's own output ----------

    def test_funds_following_rpc_output(self):
        self.log.info('Could a user lose funds by following an RPC?')
        n0, n1 = self.nodes
        self.settle()

        # 1. The first half of a descriptor, and the address decoding prints, burn RVN
        txid = n0.transfer('MTX', 1, self.DS)[0]
        self.mine()
        out = next(o for o in n0.getrawtransaction(txid, True)['vout'] if o['scriptPubKey'].get('asset', {}).get('name') == 'MTX')
        self.check('sendtoaddress[printed holder]', Err(-5, 'Invalid address', bug='HOLDER-SHOWN-AS-LEGACY'), n0.sendtoaddress, out['scriptPubKey']['addresses'][0], 1)
        printed = out['scriptPubKey'].get('holder_id', out['scriptPubKey']['addresses'][0])
        outcome = self.invoke(n0.sendtoaddress, printed, 1)
        if outcome[0]:
            self.mine()
            self.expect('ASSETID-BURN', False,
                        'getrawtransaction printed %s as the holder. Paying it was accepted, the wallet has no coin '
                        'for it (listunspent %s) and no key: %s'
                        % (printed, n0.listunspent(0, 9999999, [printed]), self.invoke(n0.dumpprivkey, printed)[2]))
        self.settle()

        # 2. An owner token sent to the P2AH it authorizes is locked for good
        name = self.fresh_name('CYCLE')
        holder = n0.getnewpqassetaddress()
        n0.issue(name, 1, holder)
        self.mine()
        n0.sendtoaddress(holder.split('|')[1], 5)
        self.mine()
        owner = name + '!'
        p2ah = n0.addassetauthaddress(1, [owner])['address']
        moved = self.invoke(n0.transfer, owner, 1, p2ah)
        self.expect('OWNER-LOCKED-IN-OWN-P2AH', not moved[0],
                    'transfer of %s to the P2AH it alone authorizes was accepted; owner token and all that P2AH '
                    'holds are then unspendable' % owner)
        self.expect('OWNER-LOCKED-IN-OWN-P2AH', not moved[0] and 'lock it permanently' in moved[2],
                    'transfer of %s to its own P2AH, the reason: %s' % (owner, moved[1:]))
        self.check('transferfromaddress[owner token into its own P2AH]', Err(-25, 'lock it permanently', bug='OWNER-LOCKED-IN-OWN-P2AH'),
                   n0.transferfromaddress, owner, holder, 1, p2ah)
        self.check('spendassetauth[owner token into its own P2AH]', Err(-4, 'lock it permanently', bug='OWNER-LOCKED-IN-OWN-P2AH'),
                   n0.spendassetauth, self.P, {p2ah: {'transfer': {owner: 1}}})
        # A two-of-two naming the token is refused the same way
        both = n0.addassetauthaddress(2, [owner, 'MTX!'])['address']
        self.check('transfer[owner token into a P2AH that names it with another]', Err(-25, 'lock it permanently', bug='OWNER-LOCKED-IN-OWN-P2AH'),
                   n0.transfer, owner, 1, both)
        # A one-of-two that names the token is the same lock: every mover is traced
        either = n0.addassetauthaddress(1, [owner, 'MTX!'])['address']
        self.check('transfer[owner token into a one-of-two P2AH that names it]', Err(-25, 'lock it permanently', bug='OWNER-LOCKED-IN-OWN-P2AH'),
                   n0.transfer, owner, 1, either)
        if moved[0]:
            self.mine()
            funded = n0.sendtoaddress(p2ah, 3)
            self.mine()
            raw = n0.createrawtransaction([self.asset_coin(moved[1][0], owner),
                                           {'txid': funded, 'vout': self.coin(funded, p2ah)['vout']}],
                                          {p2ah: {'transfer': {owner: 1}}, self.L: Decimal('2.9')})
            signed = n0.signrawtransaction(raw)
            result = self.accepted(signed['hex'])
            self.expect('OWNER-LOCKED-IN-OWN-P2AH', not result['allowed'] and 'insufficient-owner-movement' in result['reject-reason'],
                        'self-referencing P2AH spend: expected the consensus refusal, got %s' % result)
            self.check('spendassetauth[token locked in its own P2AH]', Err(-4, 'cannot authorize'),
                       n0.spendassetauth, p2ah, {self.L: 1})
        # Issuing straight into it is the same trap. The wallets won't build a P2AH
        # over an owner that isn't issued yet (it can't trace back), so the address
        # is computed from its preimage; issuing into it is still refused.
        name = self.fresh_name('CYCLI')
        self.check('addassetauthaddress[over its own not yet issued owner]',
                   Err(-8, 'does not trace back to a PQ-anchored owner', bug='OWNER-LOCKED-IN-OWN-P2AH'),
                   n0.addassetauthaddress, 1, [name + '!'])
        p2ah = offline_p2ah(self.P, 1, [name + '!'])[0]
        self.settle()
        self.check('issue[into the P2AH its own new owner token authorizes]',
                   Refused('OWNER-LOCKED-IN-OWN-P2AH', 'issue sends the owner token there too, which locks both'),
                   n0.issue, name, 1, p2ah)
        self.check('issue[into its own P2AH: the reason]', Err(-4, 'authorization chain', bug='OWNER-LOCKED-IN-OWN-P2AH'), n0.issue, name, 1, p2ah)
        self.settle()
        # Controls: the same token into a P2AH naming a different owner asset is a chain, and is fine
        name = self.fresh_name('CYCLC')
        holder = n0.getnewpqassetaddress()
        n0.issue(name, 1, holder)
        self.mine()
        n0.sendtoaddress(holder.split('|')[1], 5)
        self.mine()
        self.check('transfer[owner token into a P2AH naming another token: control]', Ok(), n0.transfer, name + '!', 1, self.P)
        self.settle()
        # A preimage the wallet doesn't know can't be checked. This is the path no wallet can guard.
        name = self.fresh_name('CYCLU')
        holder = n0.getnewpqassetaddress()
        n0.issue(name, 1, holder)
        self.mine()
        n0.sendtoaddress(holder.split('|')[1], 5)
        self.mine()
        self.check('transfer[owner token into a P2AH whose preimage is not known]', Err(-25, 'authorization chain', bug='OWNER-LOCKED-IN-OWN-P2AH'),
                   n0.transfer, name + '!', 1, n1.createassetauthaddress(1, [name + '!'])['address'])
        self.settle()

        # 3. A P2AH over an asset nobody has issued can be spent by whoever issues it first.
        # After activation an unissued owner can't trace back to a PQ anchor, so the
        # wallets refuse to build such an address. Coins can still be sent to it
        # (its address is computed here from the preimage), and they go to whoever
        # issues and anchors the owner first.
        name = self.fresh_name('UNISSUED')
        unissued = Err(-8, 'does not trace back to a PQ-anchored owner', bug='UNISSUED-ROOT')
        self.check('createassetauthaddress[unissued owner]', unissued, n0.createassetauthaddress, 1, [name + '!'])
        self.check('addassetauthaddress[unissued owner with an anchored one]', unissued,
                   n1.addassetauthaddress, 2, [name + '!', 'MTX!'])
        victim = {'address': offline_p2ah(self.P, 1, [name + '!'])[0]}
        data = n0.getassetdata(name)
        self.expect('DECODE', data is None, 'test bug: %s exists' % name)
        for label, result in (('createassetauthaddress', n0.createassetauthaddress(1, ['MTX!'])), ('addassetauthaddress', n0.addassetauthaddress(1, ['MTX!']))):
            self.expect('UNISSUED-ROOT', 'warnings' not in result, '%s over an issued asset warns: %s' % (label, result.get('warnings')))
        n0.sendtoaddress(victim['address'], 7)
        self.mine()
        attacker_holder = n1.getnewpqassetaddress()
        n1.issue(name, 1, attacker_holder)
        self.sync()
        self.mine()
        n1.sendtoaddress(attacker_holder.split('|')[1], 3)
        self.sync()
        self.mine()
        n1.addassetauthaddress(1, [name + '!'])
        n1.importaddress(victim['address'], 'x', True)
        stolen = self.invoke(n1.spendassetauth, victim['address'], {n1.getnewaddress(): 5})
        self.expect('UNISSUED-ROOT', stolen[0], 'the warning says anyone who issues %s can spend the address; spending failed: %s' % (name, stolen[1:]))
        self.expect('UNISSUED-ROOT', 'warnings' not in n0.createassetauthaddress(1, [name + '!']),
                    'createassetauthaddress still warns once %s is issued' % name)
        self.sync()
        self.mine()

        # 4. A P2AH address is not flagged when nobody here knows its preimage. A sender
        # can't know in general; the one thing the RPCs can do is say so when asked.
        self.check('getassetauthinfo[nobody here knows it]', Ok(lambda r: r['known'] is False), n0.getassetauthinfo, self.PF)
        self.check('sendtoaddress[unknown preimage]', Ok(), n0.sendtoaddress, self.PF, Decimal('0.01'))
        self.settle()

        # 5. A descriptor is refused where only RVN goes, and refused cleanly
        self.check('sendmany[descriptor]', Err(-5, 'Invalid Raven address'), n0.sendmany, '', {self.DK: 1})
        self.check('sendmany[descriptor and a good address: nothing sent]', Err(-5, 'Invalid Raven address'),
                   n0.sendmany, '', {self.L: 1, self.DK: 1})
        self.check('sendmany[duplicate after case folding]', Err(-8, 'duplicated address'),
                   n0.sendmany, '', {self.K: 1, self.K.upper(): 1})

        # 6. A key a wallet can spend through sendfromaddress keeps its change. A P2AH can't.
        # K and S hold protected assets, each batch of which came with a pin.
        # sendfromaddress may spend their ordinary RVN, never a live pin, and a refusal
        # must not leave a transaction in the wallet. PQ addresses without assets behave as before.
        for label, address in (('pinned PQ key', self.K), ('pinned PQ script', self.S)):
            before = sorted((c['txid'], c['vout']) for c in n0.listunspent(1, 9999999, [address]))
            pins = self.live_pins(n0, address)
            self.expect('SENDFROM-PIN', len(pins) >= 1,
                        'a %s holding assets should have a live pin: %s' % (label, pins))
            outcome = self.invoke(n0.sendfromaddress, address, self.L, Decimal('1'))
            after = sorted((c['txid'], c['vout']) for c in n0.listunspent(0, 9999999, [address]))
            if outcome[0]:
                self.expect('SENDFROM-PIN', all(n0.gettxout(t, v, True) is not None for t, v in pins),
                            'sendfromaddress from a %s spent a pin: %s' % (label, outcome[1]))
            else:
                self.expect('SENDFROM-PIN', set(before) <= set(after),
                            'refused sendfromaddress from a %s still marked coins spent: %s -> %s (%s)' %
                            (label, before, after, outcome[1:]))
            self.mine()
        free_script = n0.addpqmultisigaddress(1, [n0.getnewpqaddress()])['address']
        for label, address in (('PQ key', n0.getnewpqaddress()), ('PQ script', free_script)):
            n0.sendtoaddress(address, 9)
            self.mine()
            txid = self.check('sendfromaddress[from %s]' % label, Ok(), n0.sendfromaddress, address, self.L, Decimal('1'))
            if txid:
                outs = n0.getrawtransaction(txid, True)['vout']
                self.expect('HISTORY', any(address in o['scriptPubKey'].get('addresses', []) for o in outs),
                            'sendfromaddress from a %s did not keep change there: %s' % (label, outs))
            self.mine()
        self.check('sendfromaddress[from a P2AH]', Refused(None, 'needs owner tokens'),
                   n0.sendfromaddress, self.P, self.L, Decimal('1'))
        outcome = self.invoke(n0.sendfromaddress, self.P, self.L, Decimal('1'))
        self.expect('SENDFROM-P2AH-MESSAGE', not outcome[0] and ('spendassetauth' in outcome[2] or 'P2AH' in outcome[2]),
                    'sendfromaddress from a funded P2AH says only: %s' % (outcome[2] if not outcome[0] else outcome[1]))
        self.settle()

        # 7. Multisig forms that come back from the RPC are spendable
        keys = [n0.getnewpqaddress() for _ in range(16)]
        for label, required, chosen in (('1 of 16', 1, keys), ('16 of 16', 16, keys), ('2 of 2, one key twice', 2, [keys[0], keys[0]]), ('2 of 3', 2, keys[:3])):
            info = n0.addpqmultisigaddress(required, chosen)
            txid = n0.sendtoaddress(info['address'], 5)
            self.mine()
            coin = self.coin(txid, info['address'])
            signed = n0.signrawtransaction(n0.fundrawtransaction(n0.createrawtransaction(
                [{'txid': txid, 'vout': coin['vout']}], {self.L: Decimal('4.99')}))['hex'])
            self.expect('SIGN', signed['complete'] and self.accepted(signed['hex'])['allowed'],
                        'addpqmultisigaddress %s, not spendable: %s' % (label, self.accepted(signed['hex'])))
        self.settle()

    # ---------- restricted assets ----------

    def test_restricted_family(self):
        self.log.info('Restricted asset RPCs with every holder form')
        n0 = self.nodes[0]
        self.settle()
        qual_holder = n0.getnewpqassetaddress()
        qual_id, qual_key = qual_holder.split('|')

        def refund(*addresses):
            n0.sendmany('', {address: 3 for address in addresses + (self.K, self.S)})
            self.mine()
        canonical = Err(-5, 'Active PQ asset issuance requires')
        for label, target in (('bare PQ', self.K), ('bare script', self.S), ('legacy', self.L), ('assetID', self.AK)):
            self.check('issuequalifierasset[%s]' % label, canonical, n0.issuequalifierasset, '#QUALX', 1, target)
        self.check('issuequalifierasset[malformed]', Err(-5, 'Invalid Raven address'), n0.issuequalifierasset, '#QUALX', 1, 'zz')
        self.check('issuequalifierasset[descriptor]', Ok(), n0.issuequalifierasset, '#QUALX', 10, qual_holder)
        self.mine()
        refund(qual_key)

        victim = n0.getnewpqassetaddress()
        victim_id, victim_key = victim.split('|')
        # addtagtoaddress takes the holder ID, or the P2AH
        unsupported = Err(-5, 'do not support RIP-25')
        for label, target, expectation in (
                ('descriptor', victim, Err(-5, 'Invalid Raven address')),
                ('script descriptor', self.DS, Err(-5, 'Invalid Raven address')),
                ('bare PQ', victim_key, unsupported), ('bare script', self.S, unsupported),
                ('assetID', victim_id, Ok()), ('P2AH', self.P, Ok()), ('legacy', self.L, Ok()),
                ('malformed', 'xyz', Err(-5, 'Invalid Raven address')), ('empty', '', Err(-5, 'Invalid Raven address'))):
            self.check('addtagtoaddress[%s]' % label, expectation, n0.addtagtoaddress, '#QUALX', target)
            self.mine()
            refund(qual_key)
        self.expect('RESTRICTED', n0.checkaddresstag(victim_id, '#QUALX') is True, 'assetID not tagged')
        self.expect('RESTRICTED', n0.checkaddresstag(self.P, '#QUALX') is True, 'P2AH not tagged')
        self.expect('RESTRICTED', victim_id in n0.listaddressesfortag('#QUALX'), 'assetID not in listaddressesfortag')
        # A holder tagged at its ID. The bare form can't be tagged, so it must not answer "no".
        answer = self.invoke(n0.checkaddresstag, victim_key, '#QUALX')
        self.expect('CHECK-BARE-PQ', not answer[0] and 'bare PQ address' in answer[2] and victim_id in answer[2],
                    'checkaddresstag on the bare PQ address of a tagged holder says %s' % str(answer[1:]))
        self.check('removetagfromaddress[bare PQ]', unsupported, n0.removetagfromaddress, '#QUALX', victim_key)
        self.check('removetagfromaddress[descriptor]', Err(-5, 'Invalid Raven address'), n0.removetagfromaddress, '#QUALX', victim)
        self.check('addtagtoaddress[bad change]', Err(-5, 'canonical PQ-only'), n0.addtagtoaddress, '#QUALX', self.L, 'zz')

        refund(qual_key)
        n0.issue('RESTBASE', 100, self.DK)
        self.mine()
        holder = n0.getnewpqassetaddress()
        holder_id, holder_key = holder.split('|')
        refund(qual_key)
        n0.addtagtoaddress('#QUALX', holder_id)
        self.mine()
        addresses = [d.split('|')[1] for d in n0.listpqassetaddresses()['addresses']]
        refund(*addresses)
        self.check('issuerestrictedasset[bare PQ]', Refused(None, 'bare PQ holder'), n0.issuerestrictedasset, '$RESTBASE', 10, '#QUALX', self.K)
        self.check('issuerestrictedasset[malformed]', Refused(None, 'malformed'), n0.issuerestrictedasset, '$RESTBASE', 10, '#QUALX', 'zz')
        self.check('issuerestrictedasset[descriptor]', Ok(), n0.issuerestrictedasset, '$RESTBASE', 100, '#QUALX', holder)
        self.mine()
        refund(*addresses)
        self.check('reissuerestrictedasset[bare PQ]', Refused(None, 'bare PQ holder'), n0.reissuerestrictedasset, '$RESTBASE', 1, self.K)
        self.check('reissuerestrictedasset[malformed]', Refused(None, 'malformed'), n0.reissuerestrictedasset, '$RESTBASE', 1, 'zz')
        self.check('reissuerestrictedasset[descriptor]', Ok(), n0.reissuerestrictedasset, '$RESTBASE', 1, holder)
        self.mine()
        refund(*addresses)
        # The argument names in the command table must match the implementation
        self.check('reissuerestrictedasset[named arguments]', Ok(bug='NAMED-ARGS'), n0.reissuerestrictedasset,
                   asset_name='$RESTBASE', qty=1, to_address=holder)
        self.mine()
        refund(*addresses)

        for label, target, expectation in (('descriptor', holder, Err(-5, 'Invalid Raven address')),
                                           ('bare PQ', holder_key, unsupported),
                                           ('malformed', 'nonsense', Err(-5, 'Invalid Raven address'))):
            self.check('freezeaddress[%s]' % label, expectation, n0.freezeaddress, '$RESTBASE', target)
            self.check('unfreezeaddress[%s]' % label, expectation, n0.unfreezeaddress, '$RESTBASE', target)
        self.check('freezeaddress[bad change]', Err(-5, 'canonical PQ-only'), n0.freezeaddress, '$RESTBASE', holder_id, 'zz')
        self.check('freezeaddress[holder ID]', Ok(), n0.freezeaddress, '$RESTBASE', holder_id)
        self.mine()
        refund(*addresses)
        self.expect('RESTRICTED', n0.checkaddressrestriction(holder_id, '$RESTBASE') is True, 'holder ID not frozen')
        answer = self.invoke(n0.checkaddressrestriction, holder_key, '$RESTBASE')
        self.expect('CHECK-BARE-PQ', not answer[0] and 'bare PQ address' in answer[2] and holder_id in answer[2],
                    'checkaddressrestriction on the bare PQ address of a frozen holder says %s' % str(answer[1:]))
        self.check('transferfromaddress[frozen holder]', Refused(None, 'frozen'), n0.transferfromaddress, '$RESTBASE', holder, 1, holder)
        self.check('unfreezeaddress[holder ID]', Ok(), n0.unfreezeaddress, '$RESTBASE', holder_id)
        self.mine()
        refund(*addresses)
        self.check('transferfromaddress[unfrozen: control]', Ok(), n0.transferfromaddress, '$RESTBASE', holder, 1, holder)
        self.mine()
        refund(*addresses)
        self.check('freezeaddress[P2AH]', Ok(), n0.freezeaddress, '$RESTBASE', self.P)
        self.mine()
        refund(*addresses)
        self.expect('RESTRICTED', n0.checkaddressrestriction(self.P, '$RESTBASE') is True, 'P2AH not frozen')
        self.check('unfreezeaddress[P2AH]', Ok(), n0.unfreezeaddress, '$RESTBASE', self.P)
        self.mine()
        refund(*addresses)
        self.check('freezerestrictedasset', Ok(), n0.freezerestrictedasset, '$RESTBASE')
        self.mine()
        refund(*addresses)
        self.expect('RESTRICTED', n0.checkglobalrestriction('$RESTBASE') is True, 'global freeze not reported')
        self.check('unfreezerestrictedasset', Ok(), n0.unfreezerestrictedasset, '$RESTBASE')
        self.mine()
        refund(*addresses)
        self.check('viewmytaggedaddresses', Ok(lambda r: isinstance(r, list)), n0.viewmytaggedaddresses)
        self.check('viewmyrestrictedaddresses', Ok(lambda r: isinstance(r, list)), n0.viewmyrestrictedaddresses)
        self.check('listglobalrestrictions', Ok(lambda r: isinstance(r, list)), n0.listglobalrestrictions)
        self.check('getverifierstring', Ok(lambda r: r == 'QUALX'), n0.getverifierstring, '$RESTBASE')

        # A restricted asset only goes where the verifier agrees
        untagged = n0.getnewpqassetaddress()
        self.check('transfer[restricted, untagged holder]', Err(-8, 'verifier'), n0.transfer, '$RESTBASE', 1, untagged)
        self.check('transfer[restricted, tagged holder: control]', Ok(), n0.transfer, '$RESTBASE', 1, holder)
        self.mine()
        refund(*addresses)

        for label, target, expectation in (('descriptor', victim, Ok()), ('script descriptor', self.DS, Ok()), ('P2AH', self.P, Ok()),
                                           ('bare PQ', self.K, Err(-5, 'Active PQ asset transfer requires')),
                                           ('legacy', self.L, Err(-5, 'Active PQ asset transfer requires')),
                                           ('malformed', 'zz', Err(-5, 'Invalid Raven address'))):
            self.check('transferqualifier[%s]' % label, expectation, n0.transferqualifier, '#QUALX', 1, target)
            self.mine()
            refund(*addresses)
        self.check('transferqualifier[bad change]', Err(-5, 'Invalid Raven address'), n0.transferqualifier, '#QUALX', 1, qual_holder, 'zz')
        self.settle()

    # ---------- other asset RPCs ----------

    def test_other_asset_rpcs(self):
        self.log.info('Unique assets, snapshots, rewards and the rest of assets.cpp')
        n0 = self.nodes[0]
        self.settle()
        canonical = Err(-5, 'Active PQ asset issuance requires')
        for index, (label, target, expectation) in enumerate((('descriptor', self.DK, Ok()), ('script descriptor', self.DS, Ok()),
                                                              ('P2AH', self.P, Ok()), ('bare PQ', self.K, canonical),
                                                              ('legacy', self.L, canonical), ('assetID', self.AK, canonical),
                                                              ('malformed', 'zz', Err(-5, 'Invalid Raven address')))):
            self.check('issueunique[%s]' % label, expectation, n0.issueunique, 'MTX', ['TAG%d' % index], [IPFS], target)
            self.mine()
            self.settle()
        self.check('issueunique[asset_tags and hashes differ]', Err(-8, 'same size'), n0.issueunique, 'MTX', ['X'], [], self.DK)

        self.check('listmyassets', Ok(lambda r: 'MTX' in r), n0.listmyassets, 'MTX')
        self.check('listmyassets[verbose]', Ok(lambda r: r['MTX']['outpoints']), n0.listmyassets, 'MTX', True)
        self.check('listassets', Ok(lambda r: 'MTX' in r), n0.listassets, 'MTX')
        self.check('getassetdata', Ok(lambda r: r['name'] == 'MTX'), n0.getassetdata, 'MTX')
        self.check('getcacheinfo', Ok(), n0.getcacheinfo)
        self.check('listaddressesbyasset[not a name]', Ok(lambda r: 'valid' in str(r)), n0.listaddressesbyasset, self.DK)
        height = n0.getblockcount()
        self.check('requestsnapshot', Ok(lambda r: r['request_status'] == 'Added'), n0.requestsnapshot, 'MTX', height + 1)
        self.check('requestsnapshot[descriptor as name]', Err(-8, 'Invalid asset_name'), n0.requestsnapshot, self.DK, height + 1)
        self.check('getsnapshotrequest', Ok(lambda r: r['asset_name'] == 'MTX'), n0.getsnapshotrequest, 'MTX', height + 1)
        self.check('listsnapshotrequests', Ok(lambda r: r), n0.listsnapshotrequests)
        self.mine(2)
        snapshot = n0.getsnapshot('MTX', height + 1)
        self.expect('SNAPSHOT', snapshot and snapshot['owners'], 'getsnapshot found no owners: %s' % snapshot)
        if snapshot:
            # Owners stay holder IDs, and the output says so
            names = [o['address'] for o in snapshot['owners']]
            self.expect('HOLDER-SHOWN-AS-LEGACY', b58check(111, hash160(bech_program(self.P))) in names,
                        'getsnapshot is not keyed by holder ID: %s' % names[:4])
            self.expect('HOLDER-SHOWN-AS-LEGACY', snapshot.get('address_form') == 'holder_id',
                        'getsnapshot does not say its owners are holder IDs: %s' % snapshot.get('address_form'))
        self.check('getsnapshot[before any request]', Ok(lambda r: r is None), n0.getsnapshot, 'MTX', 1)
        self.check('purgesnapshot', Ok(bug='PURGESNAPSHOT-ARGS'), n0.purgesnapshot, 'MTX', height + 1)
        self.check('cancelsnapshotrequest', Ok(), n0.cancelsnapshotrequest, 'MTX', height + 1)

        n0.requestsnapshot('MTX', n0.getblockcount() + 1)
        target = n0.getblockcount() + 1
        self.mine(3)
        change = Err(-8, 'Invalid change address')
        for label, address in (('malformed', 'zz'), ('descriptor', self.DK), ('wrong network', self.forms['net_pq_main'])):
            self.check('distributereward[change %s]' % label, change, n0.distributereward, 'MTX', target, 'RVN', 1, '', address)
        self.check('distributereward[name is an address]', Err(-8, 'Invalid asset_name'), n0.distributereward, self.K, target, 'RVN', 1)
        self.check('getdistributestatus[nothing started]', AnyClean(), n0.getdistributestatus, 'MTX', target, 'RVN', 1)
        self.settle()

    # ---------- PQ wallet RPCs ----------

    def test_pq_wallet_rpcs(self):
        self.log.info('PQ wallet RPCs')
        n0, n1 = self.nodes
        height = n0.getblockcount()
        for label, args, expectation in (
                ('negative index', (-1, 0, 0, 1), Err(-8, 'Invalid PQ index range')),
                ('end before start', (5, 1, 0, 1), Err(-8, 'Invalid PQ index range')),
                ('too many indices', (0, 100, 0, 1), Err(-8, 'Invalid PQ index range')),
                ('index over the limit', (0, 2 ** 31, 0, 1), Err(-8, 'Invalid PQ index range')),
                ('stop before start', (0, 0, 5, 1), Err(-8, 'Invalid block height range')),
                ('negative height', (0, 0, -1, 1), Err(-8, 'Invalid block height range')),
                ('beyond the tip', (0, 0, 0, height + 1), Err(-8, 'Invalid block height range')),
                ('address for an index', (self.K, 0, 0, 1), Err(-1, 'JSON value is not an integer')),
                ('valid', (0, 0, 0, height), Ok(lambda r: r['start_index'] == 0 and r['stop_height'] == height))):
            self.check('recoverpqkeys[%s]' % label, expectation, n0.recoverpqkeys, *args)

        need = Err(-8, 'Need 1 <= nrequired')
        mine = n0.getnewpqaddress()
        for label, args, expectation in (('zero required', (0, [mine]), need), ('required above keys', (2, [mine]), need),
                                         ('no keys', (1, []), need), ('17 keys', (1, [mine] * 17), need),
                                         ('short hex', (1, ['00']), Err(-5, 'Not a PQ address or 1312-byte')),
                                         ('keys not an array', (1, mine), Err(-1, 'JSON value is not an array')),
                                         ('valid', (1, [mine]), Ok(lambda r: r['ismine'] and r['template'] == 'multisig'))):
            self.check('addpqmultisigaddress[%s]' % label, expectation, n0.addpqmultisigaddress, *args)

        info = n0.addpqmultisigaddress(1, [mine])
        described = n0.createpqscriptaddress(info['witness_script'])
        self.expect('PQ-RPC', described['address'] == info['address'] and described['asset_destination'] == info['asset_destination'],
                    'createpqscriptaddress disagrees with addpqmultisigaddress')
        self.expect('PQ-RPC', n0.validateaddress(info['address'])['ispqscript'], 'validateaddress of the new script')
        self.check('importpqscript[again: idempotent]', Ok(lambda r: r['address'] == info['address'] and r['ismine']),
                   n0.importpqscript, info['witness_script'])
        self.check('importpqscript[a stranger: watched]', Ok(lambda r: r['address'] == info['address'] and not r['ismine']),
                   n1.importpqscript, info['witness_script'])
        self.check('importpqscript[bad label]', Err(-11, 'Invalid account name'), n0.importpqscript, info['witness_script'], '*')
        for label, witness in (('empty', ''), ('odd', 'abc'), ('not hex', 'zz')):
            self.check('createpqscriptaddress[%s]' % label, Err(-8, 'witness_script must be hexadecimal'), n0.createpqscriptaddress, witness)
            self.check('importpqscript[%s]' % label, Err(-8, 'witness_script must be hexadecimal'), n0.importpqscript, witness)
        self.check('getpqpubkey[another wallet]', Err(-4, 'not in the wallet'), n0.getpqpubkey, self.PEER_KEY)

        self.check('getnewpqaddress', Ok(lambda r: n0.validateaddress(r)['ispqaddress']), n0.getnewpqaddress)
        self.check('getnewpqaddress[bad label]', Err(-11, 'Invalid account name'), n0.getnewpqaddress, '*')
        self.check('getnewpqassetaddress', Ok(lambda r: r.count('|') == 1), n0.getnewpqassetaddress)
        listed = n0.listpqassetaddresses()
        self.expect('PQ-RPC', self.DK in listed['addresses'], 'listpqassetaddresses misses a destination')
        self.expect('LISTPQ-ACTIVE-TYPE', listed['active'] is True, 'listpqassetaddresses active is %r, not a boolean' % listed['active'])
        self.check('listpqassetaddresses[extra argument]', AnyClean(), n0.listpqassetaddresses, 'x')

    # ---------- help text ----------

    def test_help_text(self):
        self.log.info('Help text of new and changed RPCs')
        n0 = self.nodes[0]

        def wants(rpc, *texts):
            help_text = n0.help(rpc)
            for text in texts:
                self.expect('HELP-STALE', text in help_text, 'help %s lacks "%s"' % (rpc, text))

        def forbids(rpc, *texts):
            help_text = n0.help(rpc)
            for text in texts:
                self.expect('HELP-STALE', text not in help_text, 'help %s still says "%s"' % (rpc, text))

        # Roots now return to the same holder, and change needs a P2AH or a descriptor
        forbids('spendassetauth', 'moved to fresh addresses', 'fresh key')
        wants('spendassetauth', 'P2AH or protected asset destination', 'Arguments', 'Result', 'Examples')
        # The commitment is a 32-byte SHA-256
        for rpc in ('createassetauthaddress', 'addassetauthaddress', 'getassetauthinfo'):
            forbids(rpc, 'hash160')
        # validateaddress answers these for the new forms
        wants('validateaddress', 'ispqaddress', 'ispqscript', 'isassetauth', 'witness_version', 'witness_program')
        for rpc in ('getpqpubkey', 'createpqscriptaddress', 'importpqscript', 'addpqmultisigaddress',
                    'getnewpqaddress', 'getnewpqassetaddress', 'listpqassetaddresses', 'recoverpqkeys'):
            wants(rpc, 'Arguments' if rpc != 'listpqassetaddresses' else 'Result', 'Result', 'Examples')
        # Destinations of the asset RPCs have to be a descriptor or P2AH after activation
        for rpc in ('issue', 'transfer', 'reissue', 'issueunique', 'issuequalifierasset', 'issuerestrictedasset',
                    'transferqualifier', 'reissuerestrictedasset'):
            help_text = n0.help(rpc)
            self.expect('HELP-STALE', 'descriptor' in help_text or 'protected' in help_text or 'PQ' in help_text,
                        'help %s does not say a destination must be protected after activation' % rpc)
        fund_help = n0.help('fundrawtransaction')
        self.expect('HELP-STALE', 'adds no signer' in fund_help and 'pin' in fund_help,
                    'help fundrawtransaction does not say it adds no signer for a protected asset input, '
                    'and a pin for each PQ address paid an asset')
        forbids('getaddressbalance', 'base58check encoded')
        for rpc in ('getrawtransaction', 'decoderawtransaction', 'decodescript', 'gettxout'):
            wants(rpc, 'holder_id')
        wants('getsnapshot', 'address_form', 'holder ID')
        wants('listaddressesbyasset', 'holder ID')
        wants('validateaddress', 'isassetid')
        for rpc in ('createassetauthaddress', 'addassetauthaddress'):
            wants(rpc, 'warnings')
        wants('signrawtransaction', 'required for witness inputs not in the UTXO set')
        wants('checkaddresstag', 'bare PQ address')
        wants('checkaddressrestriction', 'bare PQ address')

    # ---------- everything else that walks holders or transactions ----------

    def test_no_crash_sweep(self):
        self.log.info('RPCs that walk wallet and chain data holding all the new forms')
        n0 = self.nodes[0]
        self.settle()
        tip = n0.getbestblockhash()
        groups = n0.listaddressgroupings()
        grouped = {entry[0] for group in groups for entry in group}
        self.expect('HISTORY', self.K in grouped, 'listaddressgroupings misses a PQ key that has spent')
        self.check('getblock[verbosity 2]', Ok(lambda r: r['tx']), n0.getblock, tip, 2)
        self.check('decodeblock', Ok(lambda r: r['tx']), n0.decodeblock, n0.getblock(tip, 0))
        self.check('listsinceblock', Ok(lambda r: 'transactions' in r), n0.listsinceblock)
        self.check('listaccounts', Ok(lambda r: 'lab' in r), n0.listaccounts, 0, True)
        self.check('getbalance', Ok(), n0.getbalance, '*', 0, True)
        self.check('getwalletinfo', Ok(), n0.getwalletinfo)
        self.check('getaddressbalance[include assets]', Ok(lambda r: any(a['assetName'] == 'MTX' for a in r)),
                   n0.getaddressbalance, {'addresses': [self.DK]}, True)
        self.check('getaddressbalance[P2AH]', Ok(lambda r: any(a['assetName'] == 'MTX' for a in r)),
                   n0.getaddressbalance, {'addresses': [self.P]}, True)
        self.check('gettxoutsetinfo', Ok(), n0.gettxoutsetinfo)
        self.check('getrawmempool', Ok(), n0.getrawmempool, True)
        self.check('getblockdeltas', Ok(), n0.getblockdeltas, tip)
        for form, address in (('descriptor', self.DK), ('bare PQ', self.K), ('P2AH', self.P)):
            self.check('subscribetochannel[%s]' % form, Err(-8, 'Channel Name is not valid'), n0.subscribetochannel, address)
            self.check('sendmessage[channel %s]' % form, Err(-8, ''), n0.sendmessage, address, IPFS)
        self.check('sendmessage[owner channel: control]', Ok(), n0.sendmessage, 'MTX!', IPFS)
        self.mine()
        self.check('viewallmessages', Ok(), n0.viewallmessages)
        self.check('viewallmessagechannels', Ok(), n0.viewallmessagechannels)
        self.check('getmasterkeyinfo', AnyClean(), n0.getmasterkeyinfo)

    # ---------- mineable ----------

    def test_mineable_rpcs(self):
        self.log.info('getmineableaccrual after activation')
        n0 = self.nodes[0]
        for _ in range(8):
            if n0.getblockchaininfo()['bip9_softforks']['mineable_assets']['status'] == 'active':
                break
            self.mine(200)
        self.check('deployment', Ok(lambda r: r['bip9_softforks']['mineable_assets']['status'] == 'active'), n0.getblockchaininfo)
        no_schedule = Err(-8, 'no active mineable schedule')
        not_mineable = Err(-8, 'asset must use & prefix')
        self.check('getmineableaccrual[no schedule]', no_schedule, n0.getmineableaccrual, '&NOPE')
        for form in ('legacy', 'pqkey', 'pqscript', 'p2ah', 'desc_key', 'desc_script', 'empty', 'net_pq_main', 'sep_only'):
            self.check('getmineableaccrual[%s]' % form, not_mineable, n0.getmineableaccrual, self.forms[form])
        self.check('getmineableaccrual[plain asset]', not_mineable, n0.getmineableaccrual, 'MTX')


if __name__ == '__main__':
    RIP25RPCMatrixTest().main()
