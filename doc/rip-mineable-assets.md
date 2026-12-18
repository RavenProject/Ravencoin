# RIP: Mineable Assets (G-PoW accrual)

Status: Draft (feature branch `feature/mineable-assets` on 2miners/Ravencoin v4.8.0)

Activation: BIP9 deployment `mineable_assets` (bit 15). The combined mainnet
candidate requires 1,714 signals in a window of 2,016 blocks.

This is a hard fork. Older nodes can reject blocks containing coinbase asset
claims. Before signaling, coordinate compatible upgrades with miners, pools,
exchanges and other validating operators. The signaling threshold does not
provide replay protection for transactions valid on both sides of a split.
Record operator readiness and review the response to a split before publishing
activation guidance.

## Summary

Mineable assets (`&NAME`) are minted through optional coinbase claims. Each asset keeps
one accrual bucket: unclaimed schedule periods increase the claimable amount until a
miner includes a full-balance claim in a block.

A mineable asset is either not reissuable, or has a fixed distribution with a stated
maximum. The rate, `nth_block`, fund share and units are fixed at issue and the fund
destination follows from the root's name, so the schedule can't change once set. It can
be partly paid for: `total_qty` is the part funded so far, and extensions add funded
periods at the same rate, up to `max_total_qty`.

## Owner token

Every issue and every extension moves the root owner token `ROOT!`. The input being spent
must already be protected, at a PQ key (`OP_1 OP_1`), a PQ script (`OP_1 OP_3`) or a P2AH
(`OP_1 OP_4`), and be created at or after the PQ asset activation height. A classical owner
token is refused, so its holder has to migrate it in a separate, earlier transaction.
A token at a P2AH moves when that P2AH input is authorized under the normal P2AH rules.

A schedule of any kind is refused until the PQ asset rules are active, whatever order the
deployments activate in. A schedule with a fund share also needs P2AH active.

## Accrual

Per active schedule, with `funded_periods = total_qty / per_block`:

- Two values are tracked: `matured_periods` and `resume_height`, which start at 0 and the issue height.
- For each block at `height`, while `matured_periods < funded_periods`, `new = min(funded_periods - matured_periods, (height - resume_height) / nth_block)` periods mature: `matured_periods += new` and `resume_height += new * nth_block`.
- `accrued_amount = (matured_periods - claimed_periods) * per_block`, capped by remaining supply
- `accrued_fund = (matured_periods - claimed_periods) * fund_amt`

When every funded period has matured the schedule is on hold, if more can be funded.
Periods matured before that stay claimable. Nothing accrues during the gap, and that time is never
paid out later.

## Claim rules

- Any block may claim any asset with `accrued_amount > 0` (delayed claim allowed).
- Claim must mint the **full** accrued balance (miner + fund outputs).
- At most one miner output per mineable asset per block. The fund share may be split across outputs.
- A share of zero has no output. A schedule whose fund share equals `per_block` is claimed by its fund output alone, and a zero amount output is refused.
- Block weight is the only limit on claims per block.

## Issuance

`RVNM` registers a schedule. Cost: `max(500 RVN, total_periods * 1 RVN)`, burned. A root has
one schedule, for good: a second issue is refused, also after the first has completed. Maximum:
`fAllowExtension` requires `max_total_qty` to be set, and without it `max_total_qty` is 0 or `total_qty`.

## Extensions

`RVNE` carries the asset name and the quantity to add, a whole number of periods, and burns 1 RVN per
period added. It changes nothing else.

- New periods only lengthen the schedule and never add to what's already accruing.
- Before the funded periods run out, the schedule simply continues, with no gap.
- During a gap, accrual resumes from the block the extension confirms in. Its first period matures `nth_block` blocks later.
- A completed extendable schedule stays open and can be extended up to its maximum. It closes when it has completed at the maximum. A non-extendable schedule closes when it has completed.

## The fund

The fund share of a schedule goes to one place, derived from the root's name in consensus:
the 1-of-1 P2AH over `ROOT!`, so the funds stay with the asset.

- The program is the SHA256 of the canonical serialized `CAssetAuthPreimage(1, {ROOT!})`.
- The 25-byte prefix of the schedule output, on both issue and extension, must be `OP_1 OP_4 <Hash160(program)> OP_DROP OP_DROP`. An extension can't change it. The value isn't stored.
- Fund claims must be held by exactly that program, in form `OP_1 OP_4`. The same ID in key or script form is another, unreachable, holder and counts as a miner output.
- A schedule without a fund share has no destination: its prefix is not stored and has no effect. It only has to be a form the asset rules accept.

**Losing `ROOT!` strands the fund share permanently.** Only that token can authorize the P2AH, past and
future fund shares included, and no rule can redirect them. Neither can a token that has been moved
into the fund P2AH itself: a P2AH that holds its only authorizer can never be authorized.

### Controlling the fund

`createassetauthaddress 1 '["ROOT!"]'` shows the fund's address. `issuemineabletestrun` and
`getmineableaccrual` show it too, as `fund_address`. To spend it, add it to the wallet with
`addassetauthaddress 1 '["ROOT!"]'` and use `spendassetauth`, in a wallet holding `ROOT!`. A claim is a
coinbase output, so it needs 100 confirmations first.

A project decides who controls the fund by where `ROOT!` is held. Its holder may be a PQ script, for
multisig: `addpqmultisigaddress` gives that destination, and moving the token there means spending the
fund needs that script's signatures. It may also be another P2AH, which chains the authorization.

## RPC

`getmineableaccrual` reports `funded_periods`, `max_periods`, `matured_periods`, `claimed_periods`,
`delta_periods`, `on_hold` and the accrued amounts. `getassetdata` reports the minted supply as `amount`.

## Coinbase

When `mineable_assets` is active, coinbase may include `&` asset transfer outputs that
match validated accrual. The prior coinbase asset ban still applies to non-mineable assets.
