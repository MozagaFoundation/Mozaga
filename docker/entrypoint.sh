#!/bin/sh
# Container entrypoint for mozagad. Options come from MOZAGA_* variables;
# unsafe combinations are refused before start.
set -eu

NETWORK="${MOZAGA_NETWORK:-mainnet}"
DATADIR="${MOZAGA_DATA_DIR:-/var/lib/mozaga}"
RPC_PORT="${MOZAGA_RPC_PORT:-8545}"
RPC_BRIDGE="${MOZAGA_RPC_BRIDGE:-false}"
RPC_API_KEY_FILE="${MOZAGA_RPC_API_KEY_FILE:-/run/secrets/mozaga/rpc.api.key}"
RPC_DEV_UNAUTHENTICATED="${MOZAGA_RPC_DEV_UNAUTHENTICATED:-false}"
# MOZAGA_LISTEN is shared with systemd; accept the older container spelling.
P2P_LISTEN="${MOZAGA_LISTEN:-${MOZAGA_P2P_LISTEN:-0.0.0.0:30303}}"
BOOTNODES_FILE="${MOZAGA_BOOTNODES_FILE:-/etc/mozaga/bootnodes/$NETWORK.txt}"
MINE="${MOZAGA_MINE:-false}"
VALIDATE_ONLY="${MOZAGA_ENTRYPOINT_VALIDATE_ONLY:-false}"

fail() {
  echo "$*" >&2
  exit 1
}

bool() {
  case "$2" in
    true|false) ;;
    *) fail "$1 must be true or false" ;;
  esac
}

file_mode() {
  stat -c '%a' "$1" 2>/dev/null || stat -f '%Lp' "$1"
}

bool MOZAGA_RPC_BRIDGE "$RPC_BRIDGE"
bool MOZAGA_RPC_DEV_UNAUTHENTICATED "$RPC_DEV_UNAUTHENTICATED"
bool MOZAGA_MINE "$MINE"
bool MOZAGA_ENTRYPOINT_VALIDATE_ONLY "$VALIDATE_ONLY"
case "$NETWORK" in
  mainnet|testnet|devnet) ;;
  *) fail "MOZAGA_NETWORK must be mainnet, testnet or devnet" ;;
esac

case "$RPC_PORT" in
  ''|*[!0-9]*) fail "MOZAGA_RPC_PORT must be a port number" ;;
esac

# MOZAGA_RPC_BRIDGE=true serves plaintext RPC on the container interface, so each
# client keeps its own address. Publish it only on host loopback or behind TLS.
if [ "$RPC_BRIDGE" = "true" ]; then
  set -- /usr/local/bin/mozagad --network "$NETWORK" --data-dir "$DATADIR" \
    --listen "$P2P_LISTEN" --rpc-bind "0.0.0.0:$RPC_PORT" --rpc-tls-terminated-upstream
else
  set -- /usr/local/bin/mozagad --network "$NETWORK" --data-dir "$DATADIR" \
    --listen "$P2P_LISTEN" --rpc-bind "127.0.0.1:$RPC_PORT"
fi

if [ "$RPC_DEV_UNAUTHENTICATED" = "true" ]; then
  [ "$RPC_BRIDGE" = "false" ] || fail "Unauthenticated RPC cannot be bridged out of the container"
  set -- "$@" --rpc-allow-unauthenticated-loopback
else
  [ -r "$RPC_API_KEY_FILE" ] && [ -s "$RPC_API_KEY_FILE" ] || fail "Mount a non-empty RPC API key file at $RPC_API_KEY_FILE"
  case "$(file_mode "$RPC_API_KEY_FILE")" in
    400|600) ;;
    *) fail "RPC API key file must have mode 0400 or 0600" ;;
  esac
  set -- "$@" --rpc-api-key-file "$RPC_API_KEY_FILE"
fi

if [ -f "$BOOTNODES_FILE" ]; then
  set -- "$@" --seeds-file "$BOOTNODES_FILE"
fi
if [ -n "${MOZAGA_ADVERTISE:-}" ]; then
  set -- "$@" --advertise "$MOZAGA_ADVERTISE"
fi
for p in ${MOZAGA_PEERS:-}; do
  set -- "$@" --peer "$p"
done
for o in ${MOZAGA_RPC_CORS:-}; do
  [ "$o" != "*" ] || fail "Wildcard CORS is forbidden"
  set -- "$@" --rpc-cors-origin "$o"
done
for c in ${MOZAGA_RPC_TRUSTED_PROXIES:-}; do
  set -- "$@" --rpc-trusted-proxy "$c"
done
if [ -n "${MOZAGA_PROXY:-}" ]; then
  set -- "$@" --proxy "$MOZAGA_PROXY"
fi
if [ "$MINE" = "true" ]; then
  [ -r "${MOZAGA_MINE_CARD_FILE:-}" ] || fail "Mining needs MOZAGA_MINE_CARD_FILE (the payout key card)"
  set -- "$@" --mine --mine-card-file "$MOZAGA_MINE_CARD_FILE"
  if [ -n "${MOZAGA_MINE_THREADS:-}" ]; then
    set -- "$@" --mine-threads "$MOZAGA_MINE_THREADS"
  fi
  if [ -n "${MOZAGA_MINE_MIN_PEERS:-}" ]; then
    set -- "$@" --mine-min-peers "$MOZAGA_MINE_MIN_PEERS"
  fi
fi

if [ "$VALIDATE_ONLY" = "true" ]; then
  printf 'Mozaga container configuration is valid (--listen %s)\n' "$P2P_LISTEN"
  exit 0
fi

mkdir -p "$DATADIR"
chmod 700 "$DATADIR"

exec "$@"
