#!/usr/bin/env bash
# Rolling deploy of mozagad to every inventory host. Seeds first, then full
# nodes, one at a time; each is verified before the next.
#
#   MOZAGA_ARTIFACT_DIR       <os>-<arch>/ release builds (default dist/;
#                             missing ones are built by scripts/reproducible-build.sh)
#   MOZAGA_RELEASE_PUBKEY     verify <os>-<arch>/SHA384SUMS.sig before shipping
#   MOZAGA_DEPLOY_MINING      preserve (default) | true | false for nodes with "mine": true
#   MOZAGA_ONLY               only these nodes (space-separated names)
#   MOZAGA_EXPECTED_GENESIS_HASH  genesis hash every node must report
#   MOZAGA_STAGE_ONLY=<dir>   write each node's bundle to <dir> for review; no SSH
# Plus the variables in lib.sh.
source "$(dirname "$0")/lib.sh"

DEPLOY_MINING=${MOZAGA_DEPLOY_MINING:-preserve}
[[ "$DEPLOY_MINING" =~ ^(preserve|true|false)$ ]] || die "MOZAGA_DEPLOY_MINING must be preserve, true or false"

KEYS_DIR="$SECRETS_DIR/rpc-keys"
PAYOUT_FILE="$SECRETS_DIR/payout.card"
if [[ -n "$(node_names '.mine == true')" && ! -s "$PAYOUT_FILE" ]]; then
  die "missing $PAYOUT_FILE (mozaga-keygen wallet --out-dir <offline dir>, then copy key-card.bin)"
fi

# rpc_key <name>: per-node RPC token (64 hex chars, like `mozaga-keygen api-key`);
# created on first use.
rpc_key() {
  local f="$KEYS_DIR/$1.api.key"
  if [[ ! -e "$f" ]]; then
    (umask 077 && mkdir -p "$KEYS_DIR" && set -o noclobber &&
      od -An -tx1 -N32 /dev/urandom | tr -d ' \n' > "$f") || die "cannot create $f"
  fi
  [[ "$(tr -d '\r\n' < "$f")" =~ ^[0-9a-f]{64}$ ]] || die "$f is not a 64-character hex token"
  echo "$f"
}
# No reuse, so a leaked token opens one host only (old shared rpc.api.key included).
for n in $(node_names); do rpc_key "$n" >/dev/null; done
tokens=$(for n in $(node_names); do tr -d '\r\n' < "$KEYS_DIR/$n.api.key"; echo; done)
if [[ -s "$SECRETS_DIR/rpc.api.key" ]]; then tokens+=$'\n'$(tr -d '\r\n' < "$SECRETS_DIR/rpc.api.key"); fi
[[ -z "$(sort <<<"$tokens" | uniq -d)" ]] || die "RPC tokens in $KEYS_DIR are reused; every node needs its own"

# load_balancers <name>: CIDRs of TLS load balancers in front of the node's nginx.
load_balancers() {
  jq -r --arg n "$1" '. as $r | ($r.nodes[] | select(.name == $n) | .rpc_load_balancers)
    // $r.rpc_load_balancers // [] | join(" ")' "$INVENTORY"
}

sha384_check() { if command -v sha384sum >/dev/null; then sha384sum -c --quiet "$@"; else shasum -a 384 -c --quiet "$@"; fi; }

ARTIFACT_ROOT=${MOZAGA_ARTIFACT_DIR:-"$REPO_ROOT/dist"}
platforms=$(jq -r '[.nodes[] | .platform // "linux/amd64"] | unique | join(" ")' "$INVENTORY")
missing=()
for p in $platforms; do [[ -x "$ARTIFACT_ROOT/${p//\//-}/mozagad" ]] || missing+=("$p"); done
if (( ${#missing[@]} )); then
  [[ -z "${MOZAGA_ARTIFACT_DIR:-}" ]] || die "no build for ${missing[*]} in $ARTIFACT_ROOT"
  log "building ${missing[*]}"
  MOZAGA_PLATFORMS="${missing[*]}" "$REPO_ROOT/scripts/reproducible-build.sh"
fi
commit=""
for p in $platforms; do
  dir="$ARTIFACT_ROOT/${p//\//-}"
  (cd "$dir" && sha384_check SHA384SUMS) || die "$dir does not match its SHA384SUMS"
  if [[ -n "${MOZAGA_RELEASE_PUBKEY:-}" ]]; then
    (cd "$REPO_ROOT" && cargo run --quiet --release --locked -p mozaga-keygen -- verify \
      --pubkey "$MOZAGA_RELEASE_PUBKEY" --file "$dir/SHA384SUMS" --sig "$dir/SHA384SUMS.sig") ||
      die "release signature check failed for $dir"
  fi
  c=$(cat "$dir/COMMIT" 2>/dev/null || echo unknown)
  [[ -z "$commit" || "$commit" == "$c" ]] || die "builds come from different commits ($commit, $c)"
  commit=$c
done

seed_names=$(node_names '.role == "seed"')
public_bootnodes() { grep -Ev '^[[:space:]]*(#|$)' "$REPO_ROOT/bootnodes/$NETWORK.txt" 2>/dev/null || true; }

# render_env <name>
render_env() {
  local n=$1 mine=false others min_peers proxies=""
  if [[ "$(node_get "$n" mine)" == true ]]; then mine=$DEPLOY_MINING; fi
  others=$(( $(jq '.nodes | length' "$INVENTORY") - 1 ))
  min_peers=$(node_get "$n" mine_min_peers "$(( others < 3 ? others : 3 ))")
  if [[ "$(node_get "$n" public_rpc)" == true ]]; then
    proxies="127.0.0.1/32 $(load_balancers "$n")"
    proxies=${proxies% }
  fi
  cat <<EOF
MOZAGA_NETWORK=$NETWORK
MOZAGA_LOG=$(node_get "$n" log info)
MOZAGA_DATA_DIR=/var/lib/mozaga/data
MOZAGA_LISTEN=0.0.0.0:$(node_get "$n" p2p_port 30303)
MOZAGA_ADVERTISE=$(advertise_of "$n")
MOZAGA_RPC_BIND=127.0.0.1:8545
MOZAGA_RPC_API_KEY_FILE=/etc/mozaga/rpc.api.key
MOZAGA_RPC_TRUSTED_PROXIES=$proxies
MOZAGA_SEEDS_FILE=/etc/mozaga/bootnodes.txt
MOZAGA_PEERS_FILE=/etc/mozaga/peers.txt
MOZAGA_MAX_OUTBOUND=$(node_get "$n" max_outbound 8)
MOZAGA_MAX_INBOUND=$(node_get "$n" max_inbound 64)
MOZAGA_PROXY=$(node_get "$n" proxy)
MOZAGA_OVERLAY_PROXY=$(node_get "$n" overlay_proxy)
MOZAGA_OVERLAY_ONLY=$(node_get "$n" overlay_only false)
MOZAGA_MINE=$mine
MOZAGA_MINE_CARD_FILE=/etc/mozaga/payout.card
MOZAGA_MINE_THREADS=$(node_get "$n" mine_threads)
MOZAGA_MINE_MIN_PEERS=$min_peers
EOF
}

# render_nginx <name>: nginx overwrites X-Forwarded-For unless load balancers
# sit in front; mozagad then trusts their addresses too.
render_nginx() {
  local n=$1 listen xff='$remote_addr'
  listen=$(node_get "$n" rpc_listen 127.0.0.1:18545)
  if [[ -n "$(load_balancers "$n")" ]]; then xff='$proxy_add_x_forwarded_for'; fi
  sed -e "s/^    listen 127\.0\.0\.1:18545;\$/    listen $listen;/" \
    -e "s/^\(        proxy_set_header X-Forwarded-For \)\$remote_addr;\$/\1$xff;/" \
    "$DEPLOY_DIR/nginx/mozaga-rpc.conf"
}

# stage <name> <dir>: the bundle host/install.sh expects.
stage() {
  local n=$1 dir=$2 platform s
  platform=$(node_get "$n" platform linux/amd64)
  mkdir -p "$dir/bin" "$dir/etc"
  cp "$ARTIFACT_ROOT/${platform//\//-}"/{mozagad,mozaga-wallet,mozaga-keygen,SHA384SUMS} "$dir/bin/"
  cp -R "$DEPLOY_DIR/systemd" "$DEPLOY_DIR/host" "$dir/"
  if [[ "$(node_get "$n" public_rpc)" == true ]]; then
    mkdir -p "$dir/nginx"
    render_nginx "$n" > "$dir/nginx/mozaga-rpc.conf"
    grep -qF "listen $(node_get "$n" rpc_listen 127.0.0.1:18545);" "$dir/nginx/mozaga-rpc.conf" ||
      die "nginx/mozaga-rpc.conf no longer has the listen line render_nginx rewrites"
  fi
  render_env "$n" > "$dir/etc/mozagad.env"
  {
    echo "# generated by deploy/scripts/deploy.sh"
    for s in $seed_names; do [[ "$s" == "$n" ]] || advertise_of "$s"; done
    public_bootnodes
  } | awk '!seen[$0]++' > "$dir/etc/bootnodes.txt"
  {
    echo "# always-connected peers, generated by deploy/scripts/deploy.sh"
    for s in $seed_names; do [[ "$s" == "$n" ]] || advertise_of "$s"; done
    jq -r --arg n "$n" '.nodes[] | select(.name == $n) | .peers // [] | .[]' "$INVENTORY"
  } > "$dir/etc/peers.txt"
  cp "$(rpc_key "$n")" "$dir/etc/rpc.api.key"
  if [[ "$(node_get "$n" mine)" == true ]]; then cp "$PAYOUT_FILE" "$dir/etc/payout.card"; fi
}

work=$(mktemp -d)
CLEANUP+=("$work")
chmod 700 "$work"

targets=$(node_names)
if [[ -n "${MOZAGA_ONLY:-}" ]]; then
  for o in $MOZAGA_ONLY; do grep -qx "$o" <<<"$targets" || die "MOZAGA_ONLY: unknown node $o"; done
  targets=$(grep -xF -f <(tr ' ' '\n' <<<"$MOZAGA_ONLY") <<<"$targets")
fi

if [[ -n "${MOZAGA_STAGE_ONLY:-}" ]]; then
  for n in $targets; do stage "$n" "$MOZAGA_STAGE_ONLY/$n"; done
  log "staged $(echo $targets) in $MOZAGA_STAGE_ONLY (bundles include each node's RPC key; delete after review)"
  exit 0
fi

for n in $targets; do node_ssh_args "$n"; done
log "deploying commit $commit to $NETWORK: $(echo $targets)"
for n in $targets; do
  log "$n ($(node_get "$n" role)) -> $(ssh_target "$n")"
  stage "$n" "$work/$n"
  node_ssh_args "$n"
  rsync -a --delete --chmod=Du=rwx,Dgo=,Fu=rw,Fgo= -e "ssh ${NODE_SSH_ARGS[*]}" \
    -- "$work/$n/" "$(ssh_target "$n"):mozaga-deploy/"
  rm -rf "${work:?}/$n"
  ssh_node "$n" 'sudo bash mozaga-deploy/host/install.sh; rc=$?; rm -rf mozaga-deploy; exit $rc'
  wait_for 180 "RPC on $n" rpc "$n" chain_info
  version=$(rpc "$n" chain_info | jq -r .version)
  [[ "$version" == *"commit $commit;"* ]] || die "$n reports '$version', expected commit $commit"
  check_identity "$n" >/dev/null
done

log "verifying the network"
mkdir -p "$STATE_DIR"
genesis=""
nodes_json="[]"
for n in $(node_names); do
  g=$(check_identity "$n")
  [[ -z "$genesis" || "$g" == "$genesis" ]] || die "$n has genesis $g, others $genesis"
  genesis=$g
  info=$(rpc "$n" chain_info)
  nodes_json=$(jq -c --arg n "$n" --arg r "$(node_get "$n" role)" --argjson i "$info" \
    '. + [{name: $n, role: $r, height: $i.height, tip: $i.tip, peers: $i.peers, version: $i.version}]' <<<"$nodes_json")
done
manifest="$STATE_DIR/$NETWORK-manifest.json"
jq -n --arg net "$NETWORK" --arg commit "$commit" --arg genesis "$genesis" --argjson nodes "$nodes_json" \
  --arg at "$(date -u +%FT%TZ)" '{network: $net, commit: $commit, genesis: $genesis, deployed_at: $at, nodes: $nodes}' > "$manifest"
log "done; genesis $genesis; manifest $manifest"
