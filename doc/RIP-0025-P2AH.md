# RIP-25: Native Pay-to-Asset-Hash (P2AH)

**Status:** candidate on the `release_5.0.0` branch. Not independently reviewed
and not qualified for release. Deployment: bit 14 (`assetauth`). The rules below
apply only once P2AH and the PQ asset rules (bit 13) are both active.

## Summary

A P2AH output is spent by moving owner tokens instead of by a signature. Its
address commits to a list of owner-token names and how many of them must move
through the spending transaction. P2AH can also hold assets, including owner
tokens, so authorization can be chained across assets. Every chain ends at an
owner token held at a post-quantum key or script.

This specification replaces the earlier 25-byte HASH160 form. That form was
never active on mainnet and is no longer accepted. P2SH-wrapped P2AH is removed.
For n-of-m use the preimage, and for general conditions use a PQ script.

## Preimage

The preimage is the serialization of:

| Field | Type | Meaning |
|---|---|---|
| `nRequired` | `uint8` | m: how many of the named owner tokens must move |
| `vOwnerAssetNames` | vector of strings | n: owner token names, sorted ascending and unique |

Rules, enforced by `CAssetAuthPreimage::IsValid` and strict parsing:

- `1 <= nRequired <= n` and `n <= 15` (`MAX_ASSET_AUTH_NAMES`).
- Each name must be a valid owner token name (`NAME!`).
- The encoding must be canonical, with no trailing bytes.

The commitment is `SHA256(preimage)`.

## Output forms

| Use | scriptPubKey | Spend |
|---|---|---|
| RVN at a P2AH | `OP_4 <32-byte commitment>` | Witness is exactly `[preimage]`, scriptSig empty |
| Asset held by a P2AH | `OP_1 OP_4 PUSH20 HASH160(c) OP_DROP OP_DROP OP_RVN_ASSET <payload> <c>` | scriptSig is exactly one push of the preimage, no witness |

Addresses are bech32m with witness version 4 and the PQ HRP. A bare P2AH address
is also the asset destination for holding assets at that P2AH.

## Authorization

`CheckTxAssetAuthInputs` evaluates each transaction:

1. Each P2AH input must reveal a canonical preimage that hashes to its
   commitment. Other placements of the preimage are invalid, and in a scriptSig it
   must be a minimal push.
2. **Roots** are owner tokens in protected form at a PQ key (`OP_1 OP_1`) or PQ
   script (`OP_1 OP_3`), created at or after the PQ asset activation height.
   `CheckTxPQAssets` requires each to move with its matching witness-v2 or v3
   anchor, so the root's authority is post-quantum. Classical owner tokens are
   not roots.
3. An owner token held by a P2AH becomes an authorizer only once that P2AH input
   is itself authorized. The check iterates until nothing changes, so cycles
   with no root stay unauthorized.
4. Every P2AH input must end up with at least `nRequired` of its named owner
   tokens among the authorizers. Otherwise the transaction is invalid
   (`bad-txns-assetauth-insufficient-owner-movement`). This rule doesn't say
   where a moved token goes; the usual asset conservation rules apply, and
   `spendassetauth` returns it to its holder.

Where a root's authorization depends on a v3 anchor, the transaction's v3 script
inputs must sign `SIGHASH_ALL`, so the authorization can't be replayed into a
different transaction.

## Policy notes

- P2AH outputs are non-standard (`premature-assetauth`) until bit 14 and the PQ
  asset rules are both active.
- An asset held by a P2AH leaves the preimage on the stack under the script's
  true value. `CLEANSTACK` is a policy flag, and it permits exactly this form.
  Consensus checks of the preimage are unaffected.
- P2AH tags and freezes use a typed `push33` record carrying the full 32 bytes,
  and spend and qualifier checks for assets held by a P2AH use that identity.
  Address-index keys are `Hash160` of the program and serve as lookup handles
  only.

## Wallet and RPC

| RPC | Purpose |
|---|---|
| `createassetauthaddress nrequired ["NAME!",...]` | Build the address and preimage without touching the wallet |
| `addassetauthaddress nrequired ["NAME!",...]` | Same, and store the preimage and watch the address |
| `getassetauthinfo address_or_hex` | Decode a preimage or look up a known address |
| `listassetauthutxos address` | List RVN and assets at a watched P2AH |
| `spendassetauth address outputs (...)` | Build, sign and broadcast a spend, finding the roots and chain |
| `verifyassetauth hex (prevtxs)` | Check the authorization graph of a raw transaction only |

**Keep the preimage.** Without it the coins can't be spent. `dumpwallet` does not
export preimages, so back up the wallet file itself.

P2AH outputs are never selected by normal coin selection. `spendassetauth` is the
wallet path. Its asset recipients must be a P2AH address or a protected
destination (`assetID|PQ address`). Chained tokens return to the P2AH that held
them, root tokens to their key or script, and asset change stays at the P2AH by
default.

Address-index RPCs (`getaddressutxos`, `getaddressbalance`, `getaddressdeltas`)
accept a P2AH address or an `assetID|PQ address` destination, and
`listassetbalancesbyaddress` accepts a P2AH address. A P2AH's native RVN is indexed as type 3 and its held assets as type
1, both under `Hash160(program)`. `getaddressutxos`, `getaddressdeltas` and
`getaddressmempool` name a P2AH by the address the query gave. The index can't turn
the hash back into an address, so a view with no such address, like an input's
`address` with `-spentindex`, shows the label `p2ah-index:<hash>`. Native witness-v2
and v3 RVN is not in the address index.

Decoders (`getrawtransaction`, `decoderawtransaction`, `decodescript`, `gettxout`)
show the real holder of a protected asset output in `addresses`: `assetID|PQ address`,
or the P2AH address. The 20-byte ID is in `holder_id`, the form tag and freeze RPCs
take. `listaddressesbyasset` and `getsnapshot` stay keyed by holder ID.

A wallet refuses to send an owner token to a P2AH whose preimage it knows when the
other tokens the P2AH names can't reach `nRequired` without it, because the token and
everything at that P2AH would be locked permanently. A 1-of-2 naming the token is
allowed, since the other token can still spend it. This covers `transfer`,
`issue`, `spendassetauth` and any other wallet path that builds its outputs, including
`fundrawtransaction`. Consensus doesn't refuse it, so a hand-built transaction, or a
P2AH whose preimage isn't in the wallet, is not covered.

## Known limitations

- A P2AH over an owner asset nobody has issued can be spent by whoever issues that
  name first. Anyone can issue an unissued name, so RVN sent to such an address can
  be taken. `createassetauthaddress` and `addassetauthaddress` still build the
  address, which is useful for testing address rules, and return a `warnings` array
  naming each unissued owner asset. Issue the asset before funding the address.

- A P2AH is only as strong as its root. An owner token moved out of a classical
  pre-activation output with ECDSA becomes a valid root once it's in protected
  form. See the asset design note, section 21.

- A root at a PQ key or script needs a funded anchor when it moves, and ordinary
  wallet sends can spend that anchor. See the PQ asset design note, section 17.
- The 20-byte holder ID inside protected assets is a binding check and an index
  handle. Spending authority comes from the 32-byte program.
