#!/usr/bin/env bash
# Smoke test of the release binaries on a private devnet:
# keygen -> mining node -> wallet restore/sync -> shielded payment -> receipt
# -> consolidation -> automatic treasury payout.
#
# Usage: scripts/devnet-smoke.sh            (builds target/release first)
#        BIN=/path/to/bins scripts/devnet-smoke.sh
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/.." && pwd)
if [[ -z "${BIN:-}" ]]; then
  cargo build --release --locked -p mozagad -p mozaga-wallet-cli -p mozaga-keygen --manifest-path "$ROOT/Cargo.toml"
  BIN="${CARGO_TARGET_DIR:-$ROOT/target}/release"
fi
RPC_PORT=${RPC_PORT:-18545}
WORK=$(mktemp -d)
NODE_PID=""
cleanup() {
  [[ -n "$NODE_PID" ]] && kill "$NODE_PID" 2>/dev/null && wait "$NODE_PID" 2>/dev/null
  rm -rf "$WORK"
}
trap cleanup EXIT

export MOZAGA_WALLET_PASSWORD="devnet-smoke-password"
"$BIN/mozaga-keygen" wallet --out-dir "$WORK/miner" >/dev/null
"$BIN/mozaga-keygen" wallet --out-dir "$WORK/bob" >/dev/null
"$BIN/mozaga-keygen" api-key --out "$WORK/rpc.key" >/dev/null
KEY=$(cat "$WORK/rpc.key")

"$BIN/mozagad" --network devnet --data-dir "$WORK/node" --listen 127.0.0.1:0 \
  --rpc-bind "127.0.0.1:$RPC_PORT" --rpc-api-key-file "$WORK/rpc.key" \
  --mine --mine-card-file "$WORK/miner/key-card.bin" --mine-threads 2 --mine-min-peers 0 \
  --log warn,mozaga_node=info >"$WORK/node.log" 2>&1 &
NODE_PID=$!

wallet() {
  local dir=$1; shift
  "$BIN/mozaga-wallet" --dir "$WORK/$dir" --node "127.0.0.1:$RPC_PORT" --node-api-key "$KEY" --min-confirmations 1 "$@"
}

wait_until() { # description, timeout seconds, command...
  local what=$1 limit=$2; shift 2
  for ((i = 0; i < limit; i++)); do
    if "$@" >/dev/null 2>&1; then return 0; fi
    sleep 1
  done
  echo "timed out: $what" >&2
  tail -n 40 "$WORK/node.log" >&2
  exit 1
}

spendable_above_zero() { wallet "$1" sync >/dev/null && wallet "$1" balance | awk '/^spendable/ { exit !($2 > 0) }'; }
bob_received() { wallet bob sync >/dev/null && wallet bob balance | awk '/^total/ { exit !($2 >= 1.5) }'; }

wallet miner restore --network devnet --backup-file "$WORK/miner/seed-backup.txt" >/dev/null
wallet bob restore --network devnet --backup-file "$WORK/bob/seed-backup.txt" >/dev/null
wait_until "mature coinbase" 300 spendable_above_zero miner
if wallet miner send --to-file "$WORK/bob/address.txt" --amount 1.5 2>/dev/null; then
  echo "paid an address without its key card" >&2; exit 1
fi
wallet miner send --card "$WORK/bob/key-card.bin" --amount 1.5
wait_until "payment received" 300 bob_received
wallet miner contacts | grep -q . || { echo "key card was not imported" >&2; exit 1; }
# A restored wallet scans all 20 cards; name one and get paid on it.
family_received() { wallet bob sync >/dev/null && wallet bob cards | awk '$2 == "family" { ok = ($4 >= 0.5) } END { exit !ok }'; }
wallet bob rename-card card-1 family >/dev/null
wallet bob card --label family --out "$WORK/bob/family.card" >/dev/null
wallet miner send --card "$WORK/bob/family.card" --amount 0.5
wait_until "payment to a named card" 300 family_received
wait_until "notes consolidated" 300 wallet miner consolidate

# The devnet treasury key is public (DEVNET_TREASURY_SEED); its inner is in the chain params.
(umask 077; echo "54545454-54545454-54545454-54545454-54545454-54545454-54545454-54545454-f51ef08d" >"$WORK/treasury-backup.txt")
[[ $("$BIN/mozaga-keygen" treasury-inner --backup-file "$WORK/treasury-backup.txt") == 0404d8d4* ]] \
  || { echo "treasury inner does not match the devnet params" >&2; exit 1; }
wallet treasury restore --network devnet --backup-file "$WORK/treasury-backup.txt" >/dev/null
# Paid out automatically every claim interval (8 blocks on devnet).
wait_until "treasury payout spendable" 300 spendable_above_zero treasury
echo "devnet smoke test passed"
