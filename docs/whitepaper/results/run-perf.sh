#!/usr/bin/env bash
# Phase A performance re-run for the whitepaper; one benchmark at a time.
set -uo pipefail
DIR=$(cd "$(dirname "$0")" && pwd)
. "$DIR/env.sh"
cd "$ROOT"
EX="$CARGO_TARGET_DIR/release/examples"
IDX="$DIR/perf-index.txt"
: >"$IDX"

step() { # name, command...
  local name=$1; shift
  echo "== $name start $(date -u +%FT%TZ) load: $(sysctl -n vm.loadavg)" >>"$IDX"
  /usr/bin/time -lp "$@" >"$DIR/$name.txt" 2>&1
  echo "== $name exit=$? end $(date -u +%FT%TZ)" >>"$IDX"
}

cargo build --release --locked -q -p mozaga-zk --example zk_bench --example block_verify_bench \
  -p mozaga-crypto --example note_kem_scan
cargo test --release --locked -q -p mozaga-consensus --test pow_overlap_bench --no-run
cargo test --release --locked -q -p mozaga-storage --lib --no-run

for i in 1 2 3; do step "zk-bench-$i" "$EX/zk_bench"; done
step note-kem-scan "$EX/note_kem_scan"
step block-verify "$EX/block_verify_bench"
step pow-overlap cargo test --release --locked -p mozaga-consensus --test pow_overlap_bench -- --ignored --nocapture
export MOZAGA_GROWTH_NULLIFIERS=2000000
step chain-growth-2m cargo test --release --locked -p mozaga-storage --lib -- --ignored --nocapture chain_growth
echo "== all done $(date -u +%FT%TZ)" >>"$IDX"
