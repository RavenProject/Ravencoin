#!/usr/bin/env bash
# Append blocks to the named RIP-25 regtest datadir and require the height to rise.
# pq_assets is given a regtest start time here. Mainnet windows are untouched.
set -euo pipefail

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DATADIR="${RIP25_DATADIR:?RIP25_DATADIR is required}"
RAVEND="${REPO}/src/ravend"
CLI="${REPO}/src/raven-cli"
LOCK_FILE="${RIP25_LOCK_FILE:-/tmp/rip25_persistent.lock}"
RPC_PORT=18840
P2P_PORT=18841
HEIGHT_FILE="${DATADIR}/admit-height"

mkdir -p "${DATADIR}"
exec 9>"${LOCK_FILE}"
if ! flock -n 9; then
    echo "rip25 persistent lock held: ${LOCK_FILE}"
    exit 1
fi

if [[ ! -x "${RAVEND}" || ! -x "${CLI}" ]]; then
    echo "missing ravend or raven-cli under ${REPO}/src"
    exit 1
fi

cli() {
    "${CLI}" -regtest -datadir="${DATADIR}" -rpcport="${RPC_PORT}" "$@"
}

cleanup() {
    if cli getblockcount >/dev/null 2>&1; then
        cli stop >/dev/null 2>&1 || true
        for _ in $(seq 30); do
            if ! cli getblockcount >/dev/null 2>&1; then
                break
            fi
            sleep 1
        done
    fi
}
trap cleanup EXIT

"${RAVEND}" -regtest -daemon -listen=0 -assetindex -fallbackfee=0.0001 \
    -vbparams=pq_assets:0:999999999999 \
    -datadir="${DATADIR}" -port="${P2P_PORT}" -rpcport="${RPC_PORT}"
for _ in $(seq 60); do
    if cli getblockcount >/dev/null 2>&1; then
        break
    fi
    sleep 1
done
cli getblockcount >/dev/null

start_height="$(cli getblockcount)"
active=0
for _ in $(seq 6); do
    if cli getblockchaininfo | python3 -c 'import json,sys; i=json.load(sys.stdin)["bip9_softforks"]; raise SystemExit(0 if i["pq_hybrid"]["status"]=="active" and i["pq_assets"]["status"]=="active" else 1)'; then
        active=1
        break
    fi
    cli generate 150 >/dev/null
done
if [[ "${active}" != "1" ]] && cli getblockchaininfo | python3 -c 'import json,sys; i=json.load(sys.stdin)["bip9_softforks"]; raise SystemExit(0 if i["pq_hybrid"]["status"]=="active" and i["pq_assets"]["status"]=="active" else 1)'; then
    active=1
fi
if [[ "${active}" != "1" ]]; then
    echo "pq_hybrid and pq_assets did not both reach active"
    exit 1
fi

end_height="$(cli getblockcount)"
if [[ "${end_height}" -le "${start_height}" ]]; then
    cli generate 1 >/dev/null
    end_height="$(cli getblockcount)"
fi
if [[ -f "${HEIGHT_FILE}" ]]; then
    previous="$(cat "${HEIGHT_FILE}")"
    if [[ "${end_height}" -le "${previous}" ]]; then
        echo "height did not increase: ${previous} -> ${end_height}"
        exit 1
    fi
fi
if [[ "${end_height}" -le "${start_height}" ]]; then
    echo "height did not increase: ${start_height} -> ${end_height}"
    exit 1
fi
printf '%s\n' "${end_height}" > "${HEIGHT_FILE}"
echo "rip25 persistent height ${start_height} -> ${end_height}"
