# AGENT.md

Notes for coding agents working in this repository (Raven Core, branch `release_5.0.0`).

## What this branch is

Raven Core 5.0.0, work in progress. Not a release candidate and must not be run on mainnet.
It carries:

- RIP-25 post-quantum spending (version bits 12 and 13)
- Post-quantum scripts (witness v3)
- Native 256-bit P2AH (witness v4, bit 14)
- Mineable assets (bit 15)

Read these before changing consensus code:

- `doc/RIP-0025-5.0.0-status.md`: current status, known bugs, work in progress
- `doc/RIP-0025-v4.8-security-remediation-register.md`: the authority on finding status (FINDING-xxx)
- `doc/RIP-0025-PQ-Signatures.md`, `doc/RIP-0025-P2AH.md`, `doc/rip-mineable-assets.md`: specs
- `doc/release-notes/release-notes-5.0.0.md`

## Layout

| Path | Contents |
|---|---|
| `src/assets/` | Asset logic, including `mineable.cpp` |
| `src/consensus/tx_verify.cpp`, `src/validation.cpp` | Consensus checks |
| `src/rpc/` | RPCs (`assets.cpp`, `assetauth.cpp`, `rawtransaction.cpp`, `mining.cpp`, ...) |
| `src/wallet/` | Wallet, PQ signing, `rpcwallet.cpp` |
| `src/test/` | Boost unit tests (`assets/mineable_tests.cpp`, `pqscript_tests.cpp`, ...) |
| `test/functional/` | Python functional tests; RIP-25 tests are `feature_rip25_*.py`, `feature_mineable_*.py`, `feature_assetauth_*.py` |
| `test/functional/test_framework/rip25.py` | Shared RIP-25 test helpers |

## Build

```sh
./autogen.sh
./configure            # see doc/build-*.md for platform flags
make -j"$(nproc)"
```

## Test

```sh
src/test/test_raven                                   # unit suite
src/test/test_raven --run_test=mineable_tests         # one unit suite
test/functional/test_runner.py feature_rip25_model.py # one functional test
test/functional/test_runner.py --extended             # full functional run
```

New functional tests must be registered in `test/functional/test_runner.py`.

If `feature_fee_estimation.py` fails on `ripemd160`, the host OpenSSL lacks the legacy
provider; point `OPENSSL_CONF` at a config that enables it. That is an environment
issue, not a node bug.

## Rules

- Consensus changes need tests that cover both mempool and in-block rejection.
- Record security findings and their state in the remediation register, not only in commits.
- Keep docs and release notes in step with behaviour changes.
- Don't change activation dates or signaling bits without an owner decision.
- Don't push, deploy, or reset the live test chain without explicit approval.
