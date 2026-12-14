#!/usr/bin/env bash
# Installs on THIS machine: stages a one-node devnet bundle with real binaries,
# runs host/install.sh with sudo, and checks the hardened mozagad.service mines
# and answers RPC. Disposable systemd hosts only (CI).
#
#   MOZAGA_DISPOSABLE_HOST=1   required acknowledgement
#   MOZAGA_BIN_DIR             dir with release mozagad, mozaga-wallet, mozaga-keygen
set -euo pipefail

[[ "${MOZAGA_DISPOSABLE_HOST:-}" == 1 ]] || { echo "set MOZAGA_DISPOSABLE_HOST=1 (installs system-wide)" >&2; exit 1; }
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
BIN=${MOZAGA_BIN_DIR:?MOZAGA_BIN_DIR is required}
T=$(mktemp -d)
trap 'rm -rf "$T"' EXIT

dist="$T/dist/linux-amd64"
mkdir -p "$dist" "$T/secrets"
cp "$BIN"/{mozagad,mozaga-wallet,mozaga-keygen} "$dist/"
(cd "$dist" && sha384sum mozagad mozaga-wallet mozaga-keygen > SHA384SUMS && echo "${MOZAGA_BUILD_COMMIT:-unknown}" > COMMIT)
"$BIN/mozaga-keygen" api-key --out "$T/secrets/rpc.api.key" >/dev/null
"$BIN/mozaga-keygen" wallet --out-dir "$T/wallet" >/dev/null
cp "$T/wallet/key-card.bin" "$T/secrets/payout.card"
cat > "$T/inventory.json" <<'EOF'
{"network": "devnet", "nodes": [{"name": "ci", "host": "127.0.0.1", "role": "seed",
  "mine": true, "mine_threads": 2, "mine_min_peers": 0, "public_rpc": true}]}
EOF

MOZAGA_INVENTORY="$T/inventory.json" MOZAGA_SECRETS_DIR="$T/secrets" MOZAGA_ARTIFACT_DIR="$T/dist" \
  MOZAGA_DEPLOY_MINING=true MOZAGA_STAGE_ONLY="$T/stage" "$ROOT/deploy/scripts/deploy.sh"
sudo bash "$T/stage/ci/host/install.sh"

rpc() { sudo -u mozaga /usr/local/bin/mozaga-rpc "$@"; }
for _ in $(seq 1 60); do rpc chain_info >/dev/null 2>&1 && break; sleep 2; done
rpc chain_info | jq -e '.network == "devnet"' >/dev/null
for _ in $(seq 1 90); do
  (( $(rpc chain_info | jq .height) >= 2 )) && break
  sleep 2
done
info=$(rpc chain_info)
echo "$info" | jq -c '{network, height, version}'
(( $(jq .height <<<"$info") >= 2 )) || { sudo journalctl -u mozagad --no-pager | tail -50; exit 1; }
rpc mining_status | jq -e '.enabled' >/dev/null

curl -fsS http://127.0.0.1:18545/healthz >/dev/null || { echo "nginx RPC proxy is not serving /healthz" >&2; exit 1; }
# Lone node has no peers: monitor warns (exit 1) but must still report height.
monitor=$(sudo -u mozaga /usr/local/bin/mozaga-monitor || true)
echo "$monitor"
grep -q 'WARN: no peers' <<<"$monitor" && grep -q 'height=' <<<"$monitor"
systemctl show mozagad -p NoNewPrivileges -p MemoryDenyWriteExecute -p ProtectSystem | tee /dev/stderr | grep -q 'MemoryDenyWriteExecute=yes'

# Redeploy with mining preserved: mining stays on, chain is kept.
MOZAGA_INVENTORY="$T/inventory.json" MOZAGA_SECRETS_DIR="$T/secrets" MOZAGA_ARTIFACT_DIR="$T/dist" \
  MOZAGA_STAGE_ONLY="$T/stage2" "$ROOT/deploy/scripts/deploy.sh"
sudo bash "$T/stage2/ci/host/install.sh"
for _ in $(seq 1 60); do rpc chain_info >/dev/null 2>&1 && break; sleep 2; done
sudo grep -qx 'MOZAGA_MINE=true' /etc/mozaga/mozagad.env
(( $(rpc chain_info | jq .height) >= 2 )) || { echo "chain lost on redeploy" >&2; exit 1; }
echo "systemd install test passed"
