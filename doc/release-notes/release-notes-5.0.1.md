# Raven Core 5.0.1 release notes

5.0.1 keeps the version bits and activation dates of 5.0.0. It adds two
consensus rules for protected assets and P2AH, described below, and fixes node,
mempool, P2P and wallet bugs found in the review of v5.0.1-rc1.

## New consensus rules: miners must upgrade before signaling

Both rules are enforced once protected assets (bit 13) and P2AH (bit 14) are
active. They only reject transactions that 5.0.0 accepts, so they are a
tightening inside the existing deployments, not a new deployment. A 5.0.0 node
follows a 5.0.1 majority but would also accept a block that breaks these rules.
v5.0.0 was a release candidate and is not expected on mainnet; **miners must
run 5.0.1 before signaling bits 13 and 14**. The mainnet signaling date
(currently 1 January 2027) may still change. Test chains that activated these bits under
5.0.0 may contain transactions 5.0.1 rejects and should be restarted.

### Post-quantum asset pins

Every transaction that pays an asset to a post-quantum address (witness v2 or
v3) must also pay RVN to that address (`bad-pq-pin-missing`). The first such RVN
output is the *pin*; there is no minimum amount, and the wallet uses 1 sat. The
pin is linked to the asset outputs that transaction paid to that address, its
*batch*. Coinbase outputs, such as mineable claims, follow the same rule.
P2AH outputs are not pinned.

A pin can be spent only by a transaction that also spends every asset output of
its batch that is still unspent (`bad-pq-pin-spend`). Batch assets can be spent
without the pin, signed with other RVN at the address; once the whole batch is
gone the pin is ordinary RVN. Assets sent by anyone else arrive with their own
pin and batch, so a deposit never ties up an existing pin, and there is nothing
to abandon. Spending a protected asset still needs an RVN input from its
address, as in 5.0.0. If that address holds only pins, the wallet moves the
whole batch and pins whatever it sends back.

1 sat pins are exempt from the dust rule. Moving many dust assets costs a pin
for every batch, which makes asset dust spam expensive. Assets held in P2AH
vaults are not pinned individually; they are protected by the pinned owner
tokens that sign for the vault.

### P2AH authorization chain

Every owner token a transaction places at a P2AH must trace back to an owner
token that was placed at a post-quantum address together with its pin, either
directly or through other P2AH vaults (`bad-txns-assetauth-chain`). A vault that names the token it
holds, a loop, an unknown preimage or an unpinned root fails. An `OP_RETURN
OP_4 <preimage>` output can publish a vault's preimage in the same transaction.

Only the vault a transaction places a token into is checked. Moving a token
that some other vault names as a signatory is never restricted by that vault,
so nobody can pin another holder's owner token by naming it.

In practice a classic owner token can be sent to a P2AH, but it can be a P2AH
signatory only after it has been moved to a PQ address with a pin, or into a P2AH
that itself traces back to one. `createassetauthaddress` and
`addassetauthaddress` refuse to build a P2AH from signatories that don't trace
back, once both deployments are active.

### Post-quantum witness discount limited to known scripts

The 8x weight discount for witness v3 spends now applies only to scripts that
match a known template: one ML-DSA-44 key with `OP_CHECKSIG`, or m-of-n
`OP_CHECKMULTISIG`, optionally behind a CLTV or CSV lock. Within such a
script, at most m 2421-byte signatures and its n keys are discounted. Before,
any 2421-byte witness item was discounted, so arbitrary data could pay an
eighth of the normal fee and block weight. This is a soft fork within the
existing post-quantum deployment; new templates can be added by a later one.

### Index rebuild

Both rules keep an index under `assets/anchorbind` (pins) and `assets/authchain`.
The node builds them at startup from block and undo files, so a pruned node
that has dropped those files cannot build them. A database written by a 5.0.1
development build uses an older layout and is rebuilt automatically.

## Action for index nodes that ran v5.0.1-rc1

v5.0.1-rc1 changed how the address and spent indexes are written (FINDING-209).
That change is withdrawn. On a node that ran rc1 with `-addressindex` or
`-spentindex`, a reorg combined with an unclean shutdown could leave rows for a
block outside the active chain, so `getaddressbalance`, `getaddressutxos` and
`getaddressdeltas` could report funds that don't exist. Restart such nodes once
with `-reindex`.

Nodes that never ran rc1, or ran it without these indexes, need no action.

## Address index after an unclean shutdown

The address and spent indexes are written when a block connects or
disconnects, before the coin cache is flushed. This is the 5.0.0 behaviour.
If the node is killed and the chain also reorganizes before it restarts, the
index can keep rows for blocks that are no longer in the active chain, without
a warning. Operators of explorers, exchanges and other index nodes should
restart with `-reindex` after an unclean shutdown that may have coincided with
a reorg.

## Fixes

- FINDING-210: an asset-index node can disconnect a block holding an
  out-of-range mineable claim without shutting down. New claims outside
  `1..MAX_MONEY` were already rejected.

- FINDING-212: when a block changes a qualifier tag, a restricted asset's
  verifier, or a global freeze, the mempool now evicts the transactions that
  became invalid, with their descendants. Before, none were evicted, and
  `getblocktemplate` could fail until the mempool cleared. Miners should
  upgrade.
- FINDING-213: a reorg back across asset-authorization (bit 14) activation
  removes native P2AH payments that are no longer allowed from the mempool.
- FINDING-214: once post-quantum rules are active, a peer that relays a
  witness spend failing consensus script checks is disconnected and banned
  (DoS 100), on direct relay and through the orphan pool. Policy-only failures
  are unchanged. The reject reason for such transactions is now
  `mandatory-script-verify-flag-failed (...)`, not
  `non-mandatory-script-verify-flag (...)`.
- FINDING-215: `spendassetauth` can release an owner token held at a
  one-of-two P2AH by using the other token.
- FINDING-216: on a build with an unpatched Berkeley DB, `encryptwallet` now
  refuses before changing anything (error -16), and the wallet stays
  unencrypted and usable. Before, it encrypted the keys and then left a node
  that would not start.

- A spend of an unconfirmed restricted-asset output is now evicted from the
  mempool when a block freezes its address. Before, it stayed, made
  `getblocktemplate` fail once, and aborted nodes running `-checkmempool`.
- Spending an unconfirmed post-quantum output no longer fails mempool
  admission with a false pin-state error, which also scored the relaying
  peer for a ban.
- `verifychain` level 4 and `-checklevel=4` no longer write reconnected blocks
  into the live anchor-bind and authorization-chain indexes. Before, they
  could make the node reject valid blocks later.
- After an unclean shutdown, block replay no longer updates the anchor-bind and
  authorization-chain indexes from coins that may already be spent. Startup
  catch-up rebuilds them from the block and undo files instead.
- An unclean shutdown during a coins flush now rolls the chainstate back to the
  last certified asset tip instead of rebuilding from genesis.
- A kill right after `-reindex` finished no longer leaves an empty block index.
- `getspentinfo` no longer reports a spender for a P2AH spend after its block
  is disconnected.
- `getassetdata` no longer reports an asset whose issue block was disconnected
  after a later block reissued it.

## Builds with a system Berkeley DB

Wallet encryption needs the patched Berkeley DB 4.8 from `depends`, which
clears new database pages in full (FINDING-168). Builds configured with
`--with-incompatible-bdb`, or with an unpatched 4.8, run but refuse
`encryptwallet`.

## -maxuploadtarget

Raven Core 5.0 raised the maximum serialized block size to 16 MB. The upload
target keeps a day's worth of maximum-size blocks, about 22 GB, for relaying new
blocks, so with `-maxuploadtarget` below about 22,000 MiB a node never serves
historical blocks. In 4.x the threshold was about 11 GB.

## Test gate

- Thirteen functional tests were committed without the executable bit, and
  `feature_addressindex_flush.py` had CRLF line endings, so a clean
  `test_runner.py --extended` run crashed before finishing.
- Nine tests, including the RIP-25 reject, network, persistence, RPC-matrix
  and model suites, were not registered in `test_runner.py`, so they never
  ran. They are registered now, and an unregistered test script now stops the
  runner instead of only printing a warning.
- The functional test framework falls back to a pure-Python RIPEMD-160 where
  OpenSSL 3 no longer provides it to `hashlib`.
