#!/usr/bin/env bash
# Offline test of deploy.sh bundle rendering (MOZAGA_STAGE_ONLY) with the
# example inventory and fake binaries. Needs only jq, rsync and ssh.
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/../.." && pwd)
T=$(mktemp -d)
trap 'rm -rf "$T"' EXIT
fail() { echo "stage-test: $*" >&2; exit 1; }
file_mode() { stat -c '%a' "$1" 2>/dev/null || stat -f '%Lp' "$1"; }

# Render both launchers offline. Only the listen argument is inspected.
check_listen() {
  local host container
  local -a settings=(env -i "PATH=$PATH" MOZAGA_NETWORK=devnet "MOZAGA_ETC_DIR=$T"
    "MOZAGA_LISTEN=$1" "MOZAGA_P2P_LISTEN=$2")
  host=$("${settings[@]}" MOZAGA_BIN=/bin/echo bash "$ROOT/deploy/systemd/mozagad-start")
  container=$("${settings[@]}" MOZAGA_ENTRYPOINT_VALIDATE_ONLY=true \
    MOZAGA_RPC_DEV_UNAUTHENTICATED=true sh "$ROOT/docker/entrypoint.sh")
  [[ $host == *"--listen $3 "* && $container == *"--listen $3)"* ]] ||
    fail "inconsistent listen address: expected $3"
}
check_listen '' '' 0.0.0.0:30303
check_listen '' 127.0.0.1:30404 127.0.0.1:30404
check_listen 127.0.0.1:30505 '' 127.0.0.1:30505
check_listen 127.0.0.1:30505 127.0.0.1:30404 127.0.0.1:30505

dist="$T/dist/linux-amd64"
mkdir -p "$dist" "$T/secrets"
for b in mozagad mozaga-wallet mozaga-keygen; do printf '#!/bin/sh\n' > "$dist/$b"; chmod +x "$dist/$b"; done
(cd "$dist" && { command -v sha384sum >/dev/null && sha384sum mozagad mozaga-wallet mozaga-keygen ||
  shasum -a 384 mozagad mozaga-wallet mozaga-keygen; } > SHA384SUMS && echo 0123456789ab > COMMIT)
echo test-key > "$T/secrets/rpc.api.key"
echo test-key-card > "$T/secrets/payout.card"

run() {
  MOZAGA_INVENTORY="${INV:-$ROOT/deploy/inventory.example.json}" MOZAGA_SECRETS_DIR="$T/secrets" \
    MOZAGA_ARTIFACT_DIR="$T/dist" MOZAGA_STAGE_ONLY="$T/stage" "$ROOT/deploy/scripts/deploy.sh"
}
run 2>/dev/null

s="$T/stage"
for n in seed-1 seed-2 full-1 full-2 home-1; do [[ -f "$s/$n/etc/mozagad.env" ]] || fail "$n not staged"; done
grep -qx 'MOZAGA_MINE=preserve' "$s/full-1/etc/mozagad.env" || fail "mining node must preserve mining state"
grep -qx 'MOZAGA_MINE=false' "$s/seed-1/etc/mozagad.env" || fail "seed must not mine"
grep -qx 'MOZAGA_RPC_TRUSTED_PROXIES=127.0.0.1/32' "$s/full-1/etc/mozagad.env" || fail "public RPC must trust nginx"
grep -qx 'MOZAGA_RPC_TRUSTED_PROXIES=127.0.0.1/32 10.20.0.0/28' "$s/full-2/etc/mozagad.env" ||
  fail "load balancers must be trusted behind nginx"
grep -qx 'MOZAGA_RPC_TRUSTED_PROXIES=' "$s/seed-1/etc/mozagad.env" || fail "seed must trust no proxy"
[[ -f "$s/full-1/nginx/mozaga-rpc.conf" && ! -e "$s/seed-1/nginx" ]] || fail "nginx only on public_rpc nodes"
n1="$s/full-1/nginx/mozaga-rpc.conf" n2="$s/full-2/nginx/mozaga-rpc.conf"
grep -qx '    listen 127.0.0.1:18545;' "$n1" || fail "nginx must default to loopback"
grep -qx '    listen 10.20.0.31:18545;' "$n2" || fail "rpc_listen ignored"
[[ $(grep -c 'proxy_set_header X-Forwarded-For $remote_addr;' "$n1") == 2 ]] || fail "edge nginx must overwrite X-Forwarded-For"
[[ $(grep -c 'proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;' "$n2") == 2 ]] || fail "nginx behind a load balancer must append"
[[ $(grep -c 'proxy_set_header Forwarded "";' "$n1") == 2 ]] || fail "client Forwarded header must be dropped"
k1=$(cat "$s/full-1/etc/rpc.api.key") k2=$(cat "$s/full-2/etc/rpc.api.key")
[[ "$k1" =~ ^[0-9a-f]{64}$ && "$k1" != "$k2" ]] || fail "every node needs its own RPC token"
[[ "$k1" == "$(cat "$T/secrets/rpc-keys/full-1.api.key")" ]] || fail "RPC token not kept in the secrets dir"
[[ "$(file_mode "$T/secrets/rpc-keys/full-1.api.key")" == 600 ]] || fail "RPC token must be 0600"
[[ -s "$s/full-1/etc/payout.card" && ! -e "$s/seed-1/etc/payout.card" ]] || fail "payout only on miners"
grep -qx '203.0.113.10:30303' "$s/full-1/etc/peers.txt" || fail "full nodes pin seeds"
grep -qx '198.51.100.20:30303' "$s/seed-1/etc/peers.txt" || fail "seeds pin each other"
! grep -qx '203.0.113.10:30303' "$s/seed-1/etc/bootnodes.txt" || fail "seed lists itself"
grep -q '\.onion:30303$' "$s/home-1/etc/mozagad.env" || fail "advertise override ignored"
(cd "$s/full-1/bin" && { command -v sha384sum >/dev/null && sha384sum -c --quiet SHA384SUMS ||
  shasum -a 384 -c --quiet SHA384SUMS; }) || fail "bundle checksums"
bash -n "$s/full-1/host/install.sh" "$s/full-1/systemd/mozagad-start"

rm -rf "$s"
MOZAGA_ONLY=full-2 run 2>/dev/null
[[ -d "$s/full-2" && ! -e "$s/full-1" ]] || fail "MOZAGA_ONLY not honoured"
[[ "$(cat "$s/full-2/etc/rpc.api.key")" == "$k2" ]] || fail "redeploy must keep the node's RPC token"
if MOZAGA_ONLY=nope run 2>/dev/null; then fail "unknown MOZAGA_ONLY accepted"; fi

cp "$T/secrets/rpc-keys/full-1.api.key" "$T/secrets/rpc-keys/home-1.api.key"
if run 2>/dev/null; then fail "a reused RPC token was accepted"; fi
rm "$T/secrets/rpc-keys/home-1.api.key"

# ssh_args <inventory> <node>: the node's ssh options; fails if not allowed.
ssh_args() {
  MOZAGA_INVENTORY="$1" bash -c '
    source "$1/deploy/scripts/lib.sh"
    node_ssh_args "$2" && echo "${NODE_SSH_ARGS[*]}" && { grep -c "^mozaga-$2 ssh-ed25519 " "$KNOWN_HOSTS" || true; }' _ "$ROOT" "$2"
}
pins=$(ssh_args "$ROOT/deploy/inventory.example.json" seed-1)
grep -q 'HostKeyAlias=mozaga-seed-1 .*StrictHostKeyChecking=yes' <<<"$pins" || fail "ssh_host_key not pinned"
grep -qx 1 <<<"$pins" || fail "ssh_host_key missing from known hosts"
# Unpinned mainnet node would leak its RPC token to whoever answers first.
if ssh_args "$ROOT/deploy/inventory.example.json" seed-2 >/dev/null 2>&1; then
  fail "unpinned mainnet host accepted"
fi
if MOZAGA_SSH_TOFU=1 ssh_args "$ROOT/deploy/inventory.example.json" seed-2 >/dev/null 2>&1; then
  fail "MOZAGA_SSH_TOFU accepted on mainnet"
fi
jq '.network = "testnet"' "$ROOT/deploy/inventory.example.json" > "$T/testnet.json"
if ssh_args "$T/testnet.json" seed-2 >/dev/null 2>&1; then fail "unpinned host accepted without MOZAGA_SSH_TOFU"; fi
MOZAGA_SSH_TOFU=1 ssh_args "$T/testnet.json" seed-2 | grep -q 'StrictHostKeyChecking=accept-new' ||
  fail "MOZAGA_SSH_TOFU must trust on first use off mainnet"
if out=$(MOZAGA_INVENTORY="$ROOT/deploy/inventory.example.json" MOZAGA_SECRETS_DIR="$T/secrets" \
  MOZAGA_ARTIFACT_DIR="$T/dist" "$ROOT/deploy/scripts/deploy.sh" 2>&1); then
  fail "a real deploy ran with unpinned hosts"
fi
grep -q 'node seed-2 has no ssh_host_key' <<<"$out" || fail "a real deploy must refuse unpinned hosts before connecting"

echo '{"network":"mainnet","nodes":[{"name":"a","host":"h","role":"seed"},{"name":"a","host":"i","role":"full"}]}' > "$T/dup.json"
if INV="$T/dup.json" run 2>/dev/null; then fail "duplicate node names accepted"; fi

# Fields reach mozagad.env, ssh args and remote commands as-is.
for bad in \
  '"name":"a\nMOZAGA_BIN=/tmp/x"' \
  '"name":"-a"' \
  '"ssh_host":"-oProxyCommand=touch /tmp/pwned"' \
  '"host":"-oProxyCommand=touch /tmp/pwned"' \
  '"log":"info\nMOZAGA_EXTRA_ARGS=--rpc-bind 0.0.0.0:1"' \
  '"advertise":"1.2.3.4:1\nMOZAGA_BIN=/bin/sh"' \
  '"proxy":"127.0.0.1:9050 --rpc-admin"' \
  '"peers":["1.2.3.4:1","-oProxyCommand=x"]' \
  '"mine_threads":"1\nMOZAGA_MINE=true"' \
  '"rpc_listen":"0.0.0.0:18545; include /etc/passwd"' \
  '"rpc_load_balancers":["0.0.0.0/0\nX=1"]' \
  '"rpc_load_balancers":["0.0.0.0/0"]' \
  '"rpc_load_balancers":["10.0.0.0/7"]' \
  '"rpc_load_balancers":["::/0"]' \
  '"rpc_load_balancers":["2000::/3"]' \
  '"ssh_host_key":"ssh-ed25519 AAAA\nevil ssh-ed25519 AAAA"'; do
  printf '{"network":"mainnet","nodes":[{"name":"a","host":"h","role":"seed",%s}]}' "$bad" > "$T/bad.json"
  if INV="$T/bad.json" run 2>/dev/null; then fail "unsafe inventory accepted: $bad"; fi
done
printf '{"network":"mainnet","ssh_user":"-oProxyCommand=x","nodes":[{"name":"a","host":"h","role":"seed"}]}' > "$T/bad.json"
if INV="$T/bad.json" run 2>/dev/null; then fail "unsafe ssh_user accepted"; fi
printf '{"network":"mainnet","rpc_load_balancers":["0.0.0.0/0"],"nodes":[{"name":"a","host":"h","role":"seed"}]}' > "$T/bad.json"
if INV="$T/bad.json" run 2>/dev/null; then fail "a proxy trusting every address was accepted"; fi
printf '{"network":"mainnet","rpc_load_balancers":["10.0.0.0/8","2001:db8::/32"],"nodes":[{"name":"a","host":"h","role":"seed"}]}' > "$T/ok.json"
INV="$T/ok.json" run 2>/dev/null || fail "the widest allowed proxy ranges were refused"

echo "deploy stage test passed"
