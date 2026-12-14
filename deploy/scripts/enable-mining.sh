#!/usr/bin/env bash
# enable-mining.sh [--disable]
# Turns mining on (or off) for nodes with "mine": true, one at a time, after
# checking all nodes share the same network and genesis.
#
#   MOZAGA_MINING_PROGRESS_SECONDS  wait for a new block after enabling (default 900)
# Plus the variables in lib.sh.
source "$(dirname "$0")/lib.sh"

mode=true
if [[ "${1:-}" == --disable ]]; then mode=false; fi

miners=$(node_names '.mine == true')
[[ -n "$miners" ]] || die 'no inventory node has "mine": true'

genesis=""
for n in $(node_names); do
  g=$(check_identity "$n")
  [[ -z "$genesis" || "$g" == "$genesis" ]] || die "$n has genesis $g, others $genesis; refusing to mine on a split network"
  genesis=$g
done

mining_is() { [[ "$(rpc "$1" mining_status | jq -r .enabled)" == "$2" ]]; }
height_of() { rpc "$1" chain_info | jq -r .height; }

observer=$(node_names '.mine != true' | head -n1)
observer=${observer:-$(head -n1 <<<"$miners")}
start=$(height_of "$observer")

for n in $miners; do
  log "$n: MOZAGA_MINE=$mode"
  check=""
  if [[ "$mode" == true ]]; then check="sudo test -s /etc/mozaga/payout.card &&"; fi
  ssh_node "$n" "$check sudo sed -i 's/^MOZAGA_MINE=.*/MOZAGA_MINE=$mode/' /etc/mozaga/mozagad.env &&
    sudo grep -qx 'MOZAGA_MINE=$mode' /etc/mozaga/mozagad.env && sudo systemctl restart mozagad" ||
    die "$n: could not switch mining (is payout.card installed?)"
  wait_for 180 "RPC on $n" rpc "$n" chain_info
  wait_for 120 "mining=$mode on $n" mining_is "$n" "$mode"
  rpc "$n" mining_status | jq -c '{node: "'"$n"'", enabled, threads, paused_reason}' >&2
done

if [[ "$mode" == true ]]; then
  log "waiting for the network to extend past height $start (observed on $observer)"
  above_start() { (( $(height_of "$observer") > start )); }
  if ! (wait_for "${MOZAGA_MINING_PROGRESS_SECONDS:-900}" "a new block" above_start); then
    for n in $miners; do rpc "$n" mining_status | jq -c '{node: "'"$n"'", paused_reason}' >&2; done
    die "no new block; check the paused reasons above (peers, sync, clock)"
  fi
  log "height $(height_of "$observer"); mining is live"
fi
