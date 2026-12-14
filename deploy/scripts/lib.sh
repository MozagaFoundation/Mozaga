#!/usr/bin/env bash
# Shared helpers for the deploy scripts. Hosts come from an inventory file
# (deploy/inventory.example.json): any systemd Linux with SSH and sudo.
#
#   MOZAGA_INVENTORY        inventory JSON (required)
#   MOZAGA_SECRETS_DIR      rpc-keys/<node>.api.key and payout.card (default ~/.mozaga/<network>-deploy)
#   MOZAGA_STATE_DIR        deploy manifests (default deploy/state, git-ignored)
#   MOZAGA_SSH_PRIVATE_KEY  optional SSH identity; MOZAGA_SSH_OPTS extra ssh options
# shellcheck disable=SC2034 # REPO_ROOT, SECRETS_DIR, STATE_DIR are used by the sourcing scripts
set -euo pipefail

DEPLOY_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
REPO_ROOT=$(cd "$DEPLOY_DIR/.." && pwd)

die() { echo "error: $*" >&2; exit 1; }
log() { echo "==> $*" >&2; }

for tool in jq ssh rsync; do command -v "$tool" >/dev/null || die "$tool is required"; done

INVENTORY=${MOZAGA_INVENTORY:?set MOZAGA_INVENTORY to an inventory JSON (see deploy/inventory.example.json)}
[[ -r "$INVENTORY" ]] || die "cannot read $INVENTORY"
# Fields end up in mozagad.env, ssh/rsync args or remote shell commands, so
# each must fully match its pattern (\A..\z: no newlines).
jq -e '
  def re(r): type == "string" and test("\\A(" + r + ")\\z");
  def opt(f; c): (has(f) | not) or (.[f] | c);
  def int(lo; hi): type == "number" and . == floor and . >= lo and . <= hi;
  def dns: "[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?";
  def ipv4: "[0-9]{1,3}(\\.[0-9]{1,3}){3}";
  def ipv6: "[0-9A-Fa-f:.]*:[0-9A-Fa-f:.]*";
  def port: "[0-9]{1,5}";
  def peer: re("(" + dns + "|\\[" + ipv6 + "\\]):" + port);
  def sock: re("(" + ipv4 + "|\\[" + ipv6 + "\\]):" + port);
  # Trusted for X-Forwarded-For, so no wider than /8 (IPv4) or /32 (IPv6).
  def cidr: re("(" + ipv4 + "|" + ipv6 + ")/[0-9]{1,3}") and
    (split("/") as [$a, $p] | ($p | tonumber) as $n |
      if ($a | contains(":")) then $n >= 32 and $n <= 128 else $n >= 8 and $n <= 32 end);
  def cidrs: type == "array" and all(.[]; cidr);
  (.network | IN("mainnet", "testnet", "devnet")) and
  opt("ssh_user"; re("[a-z_][a-z0-9_-]{0,31}")) and
  opt("rpc_load_balancers"; cidrs) and
  (.nodes | type == "array" and length > 0) and
  all(.nodes[];
    (.name | re("[a-z0-9][a-z0-9-]{0,62}")) and
    (.host | re(dns)) and
    (.role | IN("seed", "full")) and
    opt("ssh_host"; re(dns + "|" + ipv6)) and
    opt("ssh_host_key"; re("(ssh-ed25519|ecdsa-sha2-nistp(256|384|521)|ssh-rsa) [A-Za-z0-9+/]+={0,2}")) and
    opt("advertise"; peer) and
    opt("p2p_port"; int(1; 65535)) and
    opt("peers"; type == "array" and all(.[]; peer)) and
    opt("proxy"; sock) and opt("overlay_proxy"; sock) and
    opt("rpc_listen"; sock) and opt("rpc_load_balancers"; cidrs) and
    opt("mine"; type == "boolean") and opt("public_rpc"; type == "boolean") and
    opt("overlay_only"; type == "boolean") and
    opt("mine_threads"; int(1; 1024)) and opt("mine_min_peers"; int(0; 1024)) and
    opt("max_inbound"; int(0; 100000)) and opt("max_outbound"; int(0; 1024)) and
    opt("platform"; IN("linux/amd64", "linux/arm64")) and
    opt("log"; re("[A-Za-z0-9_][A-Za-z0-9_:=,.]{0,255}"))) and
  (.nodes | map(.name) | length == (unique | length))
' "$INVENTORY" >/dev/null || die "$INVENTORY: invalid inventory (see the field table in deploy/README.md)"

NETWORK=$(jq -r .network "$INVENTORY")
SSH_USER=$(jq -r '.ssh_user // "mozaga-admin"' "$INVENTORY")
SECRETS_DIR=${MOZAGA_SECRETS_DIR:-"$HOME/.mozaga/$NETWORK-deploy"}
STATE_DIR=${MOZAGA_STATE_DIR:-"$DEPLOY_DIR/state"}

SSH_ARGS=(-o BatchMode=yes -o ConnectTimeout=15)
if [[ -n "${MOZAGA_SSH_PRIVATE_KEY:-}" ]]; then SSH_ARGS+=(-i "$MOZAGA_SSH_PRIVATE_KEY"); fi
# shellcheck disable=SC2206 # deliberate word splitting of extra options
SSH_ARGS+=(${MOZAGA_SSH_OPTS:-})

# Removed on exit; sourcing scripts add their own temp paths.
CLEANUP=()
trap 'rm -rf "${CLEANUP[@]}"' EXIT

# Only the pinned "ssh_host_key" is accepted: the first connection ships the
# RPC token. Trust on first use only off mainnet, with MOZAGA_SSH_TOFU=1.
KNOWN_HOSTS=$(mktemp)
CLEANUP+=("$KNOWN_HOSTS")
jq -r '.nodes[] | select(.ssh_host_key) | "mozaga-\(.name) \(.ssh_host_key)"' "$INVENTORY" > "$KNOWN_HOSTS"

# node_ssh_args <name>: sets NODE_SSH_ARGS for one node.
node_ssh_args() {
  if [[ -n "$(node_get "$1" ssh_host_key)" ]]; then
    NODE_SSH_ARGS=(-o "HostKeyAlias=mozaga-$1" -o "UserKnownHostsFile=$KNOWN_HOSTS" -o StrictHostKeyChecking=yes)
  elif [[ "${MOZAGA_SSH_TOFU:-}" == 1 && "$NETWORK" != mainnet ]]; then
    NODE_SSH_ARGS=(-o StrictHostKeyChecking=accept-new)
  else
    die "node $1 has no ssh_host_key (ssh-keyscan it over a trusted path and pin it; MOZAGA_SSH_TOFU=1 trusts on first use off mainnet)"
  fi
  NODE_SSH_ARGS+=("${SSH_ARGS[@]}")
}

# node_names [jq-filter]: matching node names, seeds first.
node_names() {
  jq -r "[.nodes[] | select(${1:-true})] | sort_by(.role != \"seed\") | .[].name" "$INVENTORY"
}

# node_get <name> <field> [default]
node_get() {
  jq -r --arg n "$1" --arg f "$2" --arg d "${3:-}" \
    '.nodes[] | select(.name == $n) | .[$f] // $d | if type == "boolean" then tostring else . end' "$INVENTORY"
}

ssh_target() { echo "$SSH_USER@$(node_get "$1" ssh_host "$(node_get "$1" host)")"; }
advertise_of() { node_get "$1" advertise "$(node_get "$1" host):$(node_get "$1" p2p_port 30303)"; }

# ssh_node <name> <command...>
ssh_node() {
  local name=$1
  shift
  node_ssh_args "$name"
  ssh "${NODE_SSH_ARGS[@]}" -- "$(ssh_target "$name")" "$@"
}

# rpc <name> <method> [params-json]: JSON-RPC via the node's mozaga-rpc helper.
rpc() {
  ssh_node "$1" "sudo -u mozaga /usr/local/bin/mozaga-rpc $(printf '%q %q' "$2" "${3:-null}")"
}

# wait_for <seconds> <description> <command...>
wait_for() {
  local deadline=$((SECONDS + $1)) what=$2
  shift 2
  until "$@" >/dev/null 2>&1; do
    (( SECONDS < deadline )) || die "timed out waiting for $what"
    sleep 5
  done
}

genesis_hash() { rpc "$1" chain_header '{"height":0}' | jq -r .hash; }

# check_identity <name>: checks network and genesis; prints the genesis hash.
check_identity() {
  local info genesis
  info=$(rpc "$1" chain_info)
  [[ "$(jq -r .network <<<"$info")" == "$NETWORK" ]] || die "$1 runs $(jq -r .network <<<"$info"), expected $NETWORK"
  genesis=$(genesis_hash "$1")
  if [[ -n "${MOZAGA_EXPECTED_GENESIS_HASH:-}" && "$genesis" != "$MOZAGA_EXPECTED_GENESIS_HASH" ]]; then
    die "$1 genesis $genesis != MOZAGA_EXPECTED_GENESIS_HASH"
  fi
  echo "$genesis"
}
