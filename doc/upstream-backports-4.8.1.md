# Upstream backports on the 4.8.1 combined release line

Snapshot: 5 December 2026. This record covers the open pull requests on
[RavenProject/Ravencoin](https://github.com/RavenProject/Ravencoin/pulls) and
their disposition on the `release_4.8.0` branch of the Tylerlhess/Ravencoin fork.
Before this update the branch already contained everything on upstream `master`
and `develop`.

Only non-consensus changes were backported. Each backport is a single squashed
commit that credits the original author and links the upstream PR. Upstream
review has not happened yet. If upstream merges a different revision, compare
it against this record before the next merge from upstream.

## Already on the release line

| PR | Subject | How it is included |
|----|---------|--------------------|
| [#1330](https://github.com/RavenProject/Ravencoin/pull/1330) | RIP-25 post-quantum rules for native RVN and assets (4.8.1) | Merged; the base of this release line |
| [#1292](https://github.com/RavenProject/Ravencoin/pull/1292) | Mineable assets (bit 15) | Merged |
| [#1283](https://github.com/RavenProject/Ravencoin/pull/1283) | P2AH asset authorization (bit 14) | Every commit present as an equivalent patch |
| [#1329](https://github.com/RavenProject/Ravencoin/pull/1329) | Harden KAWPOW header validation | Superseded by FINDING-195 through FINDING-197; the reporter is credited in `ceffabab2` |
| [#1281](https://github.com/RavenProject/Ravencoin/pull/1281) | RIP-25 ML-DSA-44 (historical) | Superseded by #1330 |

## Backported non-consensus changes

| PR | Commit | Area | Change |
|----|--------|------|--------|
| [#1326](https://github.com/RavenProject/Ravencoin/pull/1326) | `acb3faf6b` | GUI | Release finished Qt network replies |
| [#1320](https://github.com/RavenProject/Ravencoin/pull/1320) | `ad9cde0a1` | GUI | Swap the asset overview list in one step, so a failed refresh cannot leave it partly updated |
| [#1317](https://github.com/RavenProject/Ravencoin/pull/1317) | `1c3d1a1ed` | GUI | Fix wallet repair text clipping |
| [#1316](https://github.com/RavenProject/Ravencoin/pull/1316) | `0435349ca` | GUI | Wrap asset validation warnings |
| [#1315](https://github.com/RavenProject/Ravencoin/pull/1315) | `5b9c16bac` | GUI | Fix restricted asset clear slots |
| [#1313](https://github.com/RavenProject/Ravencoin/pull/1313) | `f5fda3883` | GUI | Add send amount tooltip |
| [#1306](https://github.com/RavenProject/Ravencoin/pull/1306) | `494bf2d5f` | GUI | Recommended confirmations raised from 6 to 60 |
| [#1305](https://github.com/RavenProject/Ravencoin/pull/1305) | `c2f4e6a62` | GUI | "Use available balance" button on the send page |
| [#1304](https://github.com/RavenProject/Ravencoin/pull/1304) | `da444b76d` | GUI | Sort overview assets by receipt time |
| [#1303](https://github.com/RavenProject/Ravencoin/pull/1303) | `2e82d067d` | GUI | Distinguish asset name characters |
| [#1302](https://github.com/RavenProject/Ravencoin/pull/1302) | `34c365448` | GUI | Clearer qualifier name validation message |
| [#1300](https://github.com/RavenProject/Ravencoin/pull/1300) | `ba1b77334` | GUI/RPC | Show the debug message when a rejected asset transfer has no reject reason |
| [#1299](https://github.com/RavenProject/Ravencoin/pull/1299) | `4d431270b` | GUI | Show source addresses in transaction details |
| [#1297](https://github.com/RavenProject/Ravencoin/pull/1297) | `39327a1f5` | GUI | Accept the maximum asset amount as input |
| [#1311](https://github.com/RavenProject/Ravencoin/pull/1311) | `4acaee46e` | GUI | Show restricted asset administrator status |
| [#1323](https://github.com/RavenProject/Ravencoin/pull/1323) | `af2aa6a0a` | Wallet | Shuffle selected inputs after fee sizing |
| [#1319](https://github.com/RavenProject/Ravencoin/pull/1319) | `6cc51a272` | Wallet | Rescan from genesis after restoring a wallet from a mnemonic |
| [#1318](https://github.com/RavenProject/Ravencoin/pull/1318) | `3863dfb51` | Wallet | Reuse an existing labeled receive address |
| [#1298](https://github.com/RavenProject/Ravencoin/pull/1298) | `d7cc13c9f` | Wallet | New `removewatchonly` RPC |
| [#1223](https://github.com/RavenProject/Ravencoin/pull/1223) | `f6bd1ee4d` | Wallet | Fix `sendfromaddress` parameter indexes for comments, confirmation target and fee mode |
| [#1322](https://github.com/RavenProject/Ravencoin/pull/1322) | `91bc2b9b7` | RPC | Prevent address balance overflow |
| [#1296](https://github.com/RavenProject/Ravencoin/pull/1296) | `09f3c4590` | RPC | `decodescript` omits the P2SH address for asset scripts |
| [#1295](https://github.com/RavenProject/Ravencoin/pull/1295) | `92e160186` | RPC | Stop asset index scans at the end of the key prefix |
| [#1294](https://github.com/RavenProject/Ravencoin/pull/1294) | `b600e9fbd` | RPC | Clarify the reissuance owner in help text |
| [#1186](https://github.com/RavenProject/Ravencoin/pull/1186) | `334874522` | RPC | Note in help text which calls need `-assetindex` |
| [#1232](https://github.com/RavenProject/Ravencoin/pull/1232) | `4fae8829c` | RPC | Typo in `rewards.cpp` |
| [#1325](https://github.com/RavenProject/Ravencoin/pull/1325) | `26e1c0da1` | P2P | Interruptible orphan processing (backport of bitcoin#15644) |
| [#1307](https://github.com/RavenProject/Ravencoin/pull/1307) | `75f856f51` | Tools | Update the IPFS pinning client |
| [#1243](https://github.com/RavenProject/Ravencoin/pull/1243) | `208a43324` | Build | macOS `macdeployqtplus` compatibility |
| [#1312](https://github.com/RavenProject/Ravencoin/pull/1312) | `c7af584a0` | Docs | Document the asset database |
| [#1213](https://github.com/RavenProject/Ravencoin/pull/1213) | `f32c33f7e` | Docs | macOS build notes |
| [#1098](https://github.com/RavenProject/Ravencoin/pull/1098) | `856a73671` | Docs | macOS migration instructions |

### Conflict resolutions

- **#1304** keeps the single-step list swap from #1320 and adds the
  receipt-time records to it.
- **#1323** builds on the release line's signing loop, which uses the RIP-25 PQ
  signature context. One loop over the shuffled inputs now signs both RVN and
  asset inputs. Input order does not affect consensus: the protected-asset
  anchor check in `src/consensus/tx_verify.cpp` uses a set of input programs.
- **#1322** keeps both the release-line RPC tests and the new overflow test.
- **#1319** was ported, not merged. The release line replaced the
  `my_words`/`my_passphrase` globals with locked pending-input buffers. The
  restore dialog now marks its pending input as an import (`-mnemonic` counts
  as one too), and creating the wallet then rescans from genesis instead of
  from the creation time of the new keys. `wallet_mnemonic_rescan.py` is
  registered in `test_runner.py`.
- **#1300** keeps the release line's `VerifyWalletHasAsset(CWallet*, ...)`
  signature. `GetAssetTransactionErrorMessage` is declared and defined outside
  `ENABLE_WALLET`, because its unit test is not wallet-guarded and
  wallet-disabled builds would otherwise fail to link.
- **#1325** keeps the release line's `CNode` constructor. On this branch
  `cs_main` guards the orphan maps, so the backport needs no `g_cs_orphans`
  lock.

## Reviewed and not backported

| PR | Subject | Reason |
|----|---------|--------|
| [#1301](https://github.com/RavenProject/Ravencoin/pull/1301) | Reject invalid BIP39 unlock | Already fixed on the release line, which validates the BIP39 data and has stronger tests (`corrupt_bip39_unlock_is_atomic`, `bip39_cbc_mutation_in_every_block_rejects`) |
| [#1308](https://github.com/RavenProject/Ravencoin/pull/1308) | Link raven-tx with server library | Superseded by FINDING-172 (`libraven_tx_core.a`) |
| [#1324](https://github.com/RavenProject/Ravencoin/pull/1324) | Remove hash from release names | `build-raven.yml` and `verify_build_raven_artifacts.py` expect `-<shorthash>` on non-release refs, so artifact verification would fail. Release refs already produce hashless names |
| [#1314](https://github.com/RavenProject/Ravencoin/pull/1314) | Reject trailing reissue data | Consensus change: alters reissue script parsing |
| [#1321](https://github.com/RavenProject/Ravencoin/pull/1321) | Enable KAWPOW in regtest | Changes regtest proof of work for the whole functional suite; needs its own qualification |
| [#1259](https://github.com/RavenProject/Ravencoin/pull/1259) | SHA256 mining on testnet | Consensus change |
| [#1328](https://github.com/RavenProject/Ravencoin/pull/1328) | 1% privacy-fee burn module | Nothing in the node uses the module, and there is no proposal for it |
| [#1253](https://github.com/RavenProject/Ravencoin/pull/1253) | Pull request template | Adds proprietary Microsoft font files that cannot be redistributed |
| [#1254](https://github.com/RavenProject/Ravencoin/pull/1254) | Mineable assets patch 1.1 | Overlaps the mineable assets work from #1292 |
| [#1309](https://github.com/RavenProject/Ravencoin/pull/1309), [#1310](https://github.com/RavenProject/Ravencoin/pull/1310) | CI and Qt 5.15.19 depends update | Conflict with the release CI and qualification gates; take them up in a separate depends update |
| [#1268](https://github.com/RavenProject/Ravencoin/pull/1268), [#1267](https://github.com/RavenProject/Ravencoin/pull/1267), [#1225](https://github.com/RavenProject/Ravencoin/pull/1225) | Depends package updates | Same as above |
| [#1327](https://github.com/RavenProject/Ravencoin/pull/1327), [#1278](https://github.com/RavenProject/Ravencoin/pull/1278), [#1257](https://github.com/RavenProject/Ravencoin/pull/1257) | Modern toolchain and Boost fixes | The release line already builds against the pinned depends Boost (`dd8c87705`, `e6e41c600`); the remaining hunks conflict |
| [#1265](https://github.com/RavenProject/Ravencoin/pull/1265) | Wallet optimization config docs | Adds a top-level README variant; not reviewed for accuracy against 4.8.1 |
| [#1099](https://github.com/RavenProject/Ravencoin/pull/1099) | README grammar | Conflicts with the rewritten README |
