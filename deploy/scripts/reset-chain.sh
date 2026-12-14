#!/usr/bin/env bash
# reset-chain.sh [--restart]
# Wipes chain data on inventory nodes (all, or MOZAGA_ONLY). Keeps node.key,
# address books and config. All targets stop before any wipe, so no node
# re-feeds the old chain. Snapshot first if you may need the data.
#
#   MOZAGA_CONFIRM_CHAIN_RESET=I-UNDERSTAND-DATA-LOSS   required
#   MOZAGA_CONFIRM_NETWORK=<inventory network>           required
#   MOZAGA_RESET_DELETE=1   delete chain.redb instead of moving it to chain.redb.reset-<time>
#   MOZAGA_ONLY             space-separated node names (e.g. resync one node from the rest)
# Without --restart the nodes stay stopped; start them with deploy.sh or systemctl.
source "$(dirname "$0")/lib.sh"

[[ "${MOZAGA_CONFIRM_CHAIN_RESET:-}" == I-UNDERSTAND-DATA-LOSS ]] ||
  die "set MOZAGA_CONFIRM_CHAIN_RESET=I-UNDERSTAND-DATA-LOSS"
[[ "${MOZAGA_CONFIRM_NETWORK:-}" == "$NETWORK" ]] || die "set MOZAGA_CONFIRM_NETWORK=$NETWORK"

targets=$(node_names)
if [[ -n "${MOZAGA_ONLY:-}" ]]; then
  for o in $MOZAGA_ONLY; do grep -qx "$o" <<<"$targets" || die "MOZAGA_ONLY: unknown node $o"; done
  targets=$(grep -xF -f <(tr ' ' '\n' <<<"$MOZAGA_ONLY") <<<"$targets")
fi

data=/var/lib/mozaga/data
stamp=$(date -u +%Y%m%dT%H%M%SZ)
if [[ "${MOZAGA_RESET_DELETE:-0}" == 1 ]]; then
  wipe="sudo rm -f $data/chain.redb"
else
  wipe="if sudo test -e $data/chain.redb; then sudo mv $data/chain.redb $data/chain.redb.reset-$stamp; fi"
fi

for n in $targets; do
  log "stopping $n"
  ssh_node "$n" "sudo systemctl stop mozagad && ! sudo systemctl is-active --quiet mozagad"
done
for n in $targets; do
  log "wiping $n"
  ssh_node "$n" "$wipe && sudo rm -f /var/lib/mozaga/monitor.state && sudo test ! -e $data/chain.redb"
done
if [[ "${1:-}" == --restart ]]; then
  for n in $targets; do
    log "starting $n"
    ssh_node "$n" "sudo systemctl start mozagad"
    wait_for 180 "RPC on $n" rpc "$n" chain_info
  done
fi
log "reset $(echo $targets) on $NETWORK"
