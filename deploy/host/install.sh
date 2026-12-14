#!/usr/bin/env bash
# Runs as root on the target host from a bundle staged by deploy/scripts/deploy.sh.
# Idempotent: verifies and installs binaries, units and config, then (re)starts mozagad.
#
# Bundle layout: bin/{mozagad,mozaga-wallet,mozaga-keygen,SHA384SUMS}, systemd/*,
# host/*, etc/{mozagad.env,bootnodes.txt,peers.txt,rpc.api.key[,payout.card]},
# optional nginx/mozaga-rpc.conf.
set -euo pipefail

bundle=$(cd "$(dirname "$0")/.." && pwd)
etc=/etc/mozaga

[[ $EUID -eq 0 ]] || { echo "install.sh must run as root" >&2; exit 1; }
command -v systemctl >/dev/null || { echo "systemd is required" >&2; exit 1; }

install_packages() {
  local missing=()
  for p in "$@"; do command -v "$p" >/dev/null || missing+=("$p"); done
  (( ${#missing[@]} )) || return 0
  if command -v apt-get >/dev/null; then
    DEBIAN_FRONTEND=noninteractive apt-get update -q && DEBIAN_FRONTEND=noninteractive apt-get install -yq "${missing[@]}"
  elif command -v dnf >/dev/null; then
    dnf install -y "${missing[@]}"
  else
    echo "install manually: ${missing[*]}" >&2
    exit 1
  fi
}

install_packages curl jq
if [[ -f "$bundle/nginx/mozaga-rpc.conf" ]]; then install_packages nginx; fi

getent group mozaga >/dev/null || groupadd --system mozaga
id mozaga >/dev/null 2>&1 ||
  useradd --system --gid mozaga --home-dir /var/lib/mozaga --shell /usr/sbin/nologin mozaga
install -d -o root -g mozaga -m 0750 "$etc"
install -d -o mozaga -g mozaga -m 0700 /var/lib/mozaga /var/lib/mozaga/data

(cd "$bundle/bin" && sha384sum -c --quiet SHA384SUMS)
install -o root -g root -m 0755 "$bundle/bin/mozagad" "$bundle/bin/mozaga-wallet" "$bundle/bin/mozaga-keygen" /usr/local/bin/
install -o root -g root -m 0755 "$bundle/systemd/mozagad-start" "$bundle/host/mozaga-rpc" /usr/local/bin/
install -o root -g root -m 0755 "$bundle/host/mozaga-monitor" /usr/local/bin/mozaga-monitor
install -o root -g root -m 0644 "$bundle/systemd/mozagad.service" "$bundle/systemd/mozaga-monitor.service" \
  "$bundle/systemd/mozaga-monitor.timer" /etc/systemd/system/
install -d -m 0755 /usr/local/share/mozaga
install -o root -g root -m 0644 "$bundle/bin/SHA384SUMS" /usr/local/share/mozaga/SHA384SUMS

# MOZAGA_MINE=preserve keeps the host's current value; redeploys never toggle mining.
env_file="$bundle/etc/mozagad.env"
if grep -qx 'MOZAGA_MINE=preserve' "$env_file"; then
  current=$(sed -n 's/^MOZAGA_MINE=//p' "$etc/mozagad.env" 2>/dev/null | tail -n1)
  [[ "$current" == true ]] || current=false
  sed -i "s/^MOZAGA_MINE=preserve$/MOZAGA_MINE=$current/" "$env_file"
fi
if grep -qx 'MOZAGA_MINE=true' "$env_file" && [[ ! -s "$bundle/etc/payout.card" && ! -s "$etc/payout.card" ]]; then
  echo "mining is enabled but no payout key card was provided" >&2
  exit 1
fi

install -o root -g mozaga -m 0640 "$env_file" "$etc/mozagad.env"
install -o root -g mozaga -m 0640 "$bundle/etc/bootnodes.txt" "$etc/bootnodes.txt"
install -o root -g mozaga -m 0640 "$bundle/etc/peers.txt" "$etc/peers.txt"
install -o root -g mozaga -m 0640 "$bundle/etc/rpc.api.key" "$etc/rpc.api.key"
if [[ -s "$bundle/etc/payout.card" ]]; then
  install -o root -g mozaga -m 0640 "$bundle/etc/payout.card" "$etc/payout.card"
fi

if [[ -f "$bundle/nginx/mozaga-rpc.conf" ]]; then
  conf_dir=/etc/nginx/conf.d
  [[ -d /etc/nginx/sites-enabled ]] && conf_dir=/etc/nginx/sites-enabled
  install -o root -g root -m 0644 "$bundle/nginx/mozaga-rpc.conf" "$conf_dir/mozaga-rpc.conf"
  rm -f /etc/nginx/sites-enabled/default
  nginx -t
  systemctl enable --now nginx
  systemctl reload nginx

  # Plaintext RPC off loopback must be reachable only by the load balancers. If
  # ufw is active, allow them and deny the rest; otherwise touch no firewall.
  listen=$(sed -n 's/^[[:space:]]*listen[[:space:]]\{1,\}\([^;[:space:]]*\).*/\1/p' "$bundle/nginx/mozaga-rpc.conf" | head -n1)
  case "$listen" in
    127.*|'[::1]':*) ;;
    *)
      port=${listen##*:}
      lbs=$(sed -n 's/^MOZAGA_RPC_TRUSTED_PROXIES=//p' "$etc/mozagad.env" | tr ' ' '\n' | grep -vx -e '127.0.0.1/32' -e '' || true)
      echo "WARNING: nginx serves plaintext RPC on $listen; only your TLS load balancer may reach TCP $port." >&2
      if [[ -n "$lbs" ]] && command -v ufw >/dev/null && ufw status | grep -q '^Status: active'; then
        ufw deny proto tcp to any port "$port" >/dev/null
        for cidr in $lbs; do
          ufw insert 1 allow proto tcp from "$cidr" to any port "$port" >/dev/null ||
            echo "WARNING: could not allow $cidr in ufw; check TCP $port rules" >&2
        done
        echo "ufw: TCP $port allowed from $(echo $lbs) only" >&2
      else
        echo "WARNING: firewall not configured by install.sh; restrict TCP $port yourself." >&2
      fi
      ;;
  esac
fi

systemctl daemon-reload
systemctl enable mozagad.service mozaga-monitor.timer
systemctl restart mozagad.service
systemctl start mozaga-monitor.timer
echo "installed $(/usr/local/bin/mozagad --version) on $(hostname)"
