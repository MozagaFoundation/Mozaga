#!/usr/bin/env bash
# Checkpoint lines and min_chain_work for a release, from three or more
# independently operated nodes. Prints them only if every node gives the same
# output; edits no files. Append the checkpoint lines to
# crates/mozaga-consensus/checkpoints/<network>.txt and put the min_chain_work
# line in params.rs (docs/PRE_PRODUCTION_REVERTS.md, "Every release").
#
#   scripts/release-checkpoints.sh --node ADDR --key-file PATH (three or more pairs)
#       [--every 2000] [--below-tip 20000] [--wallet mozaga-wallet]
#
# ADDR is a node RPC address (127.0.0.1:8545; http://...:8545/ is accepted). The
# wallet only talks to loopback nodes, so reach remote ones through an SSH
# tunnel. Every node is read at the lowest tip among them, so their outputs
# match unless their main chains differ.
set -euo pipefail

usage() { sed -n '2,14p' "$0" | sed 's/^# \{0,1\}//' >&2; }
die() { echo "release-checkpoints: $*" >&2; exit 1; }

every=2000
below_tip=20000
wallet=${MOZAGA_WALLET_BIN:-mozaga-wallet}
nodes=()
keys=()
while (($#)); do
  case $1 in
    --node | --key-file | --every | --below-tip | --wallet)
      (($# >= 2)) || die "$1 needs a value"
      case $1 in
        --node) nodes+=("$2") ;;
        --key-file) keys+=("$2") ;;
        --every) every=$2 ;;
        --below-tip) below_tip=$2 ;;
        --wallet) wallet=$2 ;;
      esac
      shift 2
      ;;
    -h | --help) usage; exit 0 ;;
    *) usage; die "unknown argument: $1" ;;
  esac
done
((${#nodes[@]} >= 3)) || die "need at least three --node, each run by a different operator"
((${#nodes[@]} == ${#keys[@]})) || die "each --node needs its own --key-file"
command -v "$wallet" >/dev/null || die "$wallet not found; pass --wallet PATH"

out=$(mktemp -d)
trap 'rm -rf "$out"' EXIT

addr() { local a=${1#http://}; echo "${a%/}"; }
checkpoints() { # node index, extra checkpoints args...
  local i=$1
  shift
  "$wallet" --node "$(addr "${nodes[$i]}")" --node-api-key-file "${keys[$i]}" \
    checkpoints --every "$every" "$@"
}

tip=
for i in "${!nodes[@]}"; do
  header=$(checkpoints "$i" --below-tip 18446744073709551615 | head -n 1) ||
    die "cannot read ${nodes[$i]}"
  # "# <network> at tip <height> (<hash>): ..."
  height=$(awk '{ print $5 }' <<<"$header")
  [[ $height =~ ^[0-9]+$ ]] || die "unexpected output from ${nodes[$i]}: $header"
  if [[ -z $tip ]] || ((height < tip)); then
    tip=$height
  fi
done

for i in "${!nodes[@]}"; do
  checkpoints "$i" --below-tip "$below_tip" --tip "$tip" --min-chain-work >"$out/$i" ||
    die "${nodes[$i]} failed at tip $tip"
done
for i in "${!nodes[@]}"; do
  if ! cmp -s "$out/0" "$out/$i"; then
    diff "$out/0" "$out/$i" >&2 || true
    die "${nodes[0]} and ${nodes[$i]} disagree; do not release these values"
  fi
done

echo "# ${#nodes[@]} nodes agree at tip $tip"
cat "$out/0"
