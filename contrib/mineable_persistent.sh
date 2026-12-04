#!/usr/bin/env bash
# Append blocks to the named mineable regtest datadir and require the height to rise.
# The first run mines until assets and mineable_assets are active.
set -euo pipefail

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DATADIR="${MINEABLE_DATADIR:?MINEABLE_DATADIR is required}"
RAVEND="${REPO}/src/ravend"
CLI="${REPO}/src/raven-cli"
LOCK_FILE="${MINEABLE_LOCK_FILE:-/tmp/mineable_persistent.lock}"
RPC_PORT=18830
P2P_PORT=18831
HEIGHT_FILE="${DATADIR}/admit-height"

mkdir -p "${DATADIR}"
exec 9>"${LOCK_FILE}"
if ! flock -n 9; then
    echo "mineable persistent lock held: ${LOCK_FILE}"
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
    -datadir="${DATADIR}" -port="${P2P_PORT}" -rpcport="${RPC_PORT}"
for _ in $(seq 60); do
    if cli getblockcount >/dev/null 2>&1; then
        break
    fi
    sleep 1
done
cli getblockcount >/dev/null

start_height="$(cli getblockcount)"
forks_active() {
    local body
    body="$(cli getblockchaininfo 2>/tmp/mineable-cli.err || true)"
    python3 -c 'import json,sys; i=json.loads(sys.argv[1])["bip9_softforks"]; raise SystemExit(0 if i["assets"]["status"]=="active" and i["mineable_assets"]["status"]=="active" else 1)' "${body}"
}
active=0
for _ in $(seq 8); do
    if forks_active; then
        active=1
        break
    fi
    cli generate 200 >/dev/null
done
if [[ "${active}" != "1" ]] && forks_active; then
    active=1
fi
if [[ "${active}" != "1" ]]; then
    echo "mineable_assets did not reach active"
    cli getblockchaininfo || true
    exit 1
fi

cli issuemineabletestrun "GOLD" 100000 100 10 | python3 -c 'import json,sys; e=json.load(sys.stdin); assert e["mineable_asset"]=="&GOLD"; assert int(e["days"])==6; assert round(float(e["cost"]),8)==1000.0'

end_height="$(cli getblockcount)"
if [[ -f "${HEIGHT_FILE}" ]]; then
    previous="$(cat "${HEIGHT_FILE}")"
    if [[ "${end_height}" -le "${previous}" ]]; then
        echo "height did not increase: ${previous} -> ${end_height}"
        exit 1
    fi
fi
if [[ "${end_height}" -le "${start_height}" && "${start_height}" -gt 0 ]]; then
    cli generate 1 >/dev/null
    end_height="$(cli getblockcount)"
fi
if [[ "${end_height}" -le "${start_height}" ]]; then
    echo "height did not increase: ${start_height} -> ${end_height}"
    exit 1
fi
printf '%s\n' "${end_height}" > "${HEIGHT_FILE}"
echo "mineable persistent height ${start_height} -> ${end_height}"
