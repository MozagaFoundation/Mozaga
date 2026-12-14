#!/bin/sh
# Healthy when /healthz says ready (not behind peers) and, unless
# MOZAGA_P2P_READINESS=false, the node has a peer. Peers come from chain_info;
# the API key goes to curl on stdin, never on the command line.
set -eu

RPC_PORT="${MOZAGA_RPC_PORT:-8545}"
P2P_READINESS="${MOZAGA_P2P_READINESS:-true}"
RPC_API_KEY_FILE="${MOZAGA_RPC_API_KEY_FILE:-/run/secrets/mozaga/rpc.api.key}"
URL="http://127.0.0.1:$RPC_PORT"

curl -fsS --max-time 5 -o /dev/null "$URL/healthz" || {
  echo "node not ready" >&2
  exit 1
}
if [ "$P2P_READINESS" = "true" ]; then
  auth=""
  if [ -r "$RPC_API_KEY_FILE" ]; then
    auth="Authorization: Bearer $(tr -d '\r\n' < "$RPC_API_KEY_FILE")"
  fi
  BODY="$(printf '%s\n' "$auth" | curl -fsS --max-time 5 -H @- -H 'Content-Type: application/json' \
    --data '{"jsonrpc":"2.0","id":1,"method":"chain_info","params":null}' "$URL/rpc")" || {
    echo "chain_info unavailable" >&2
    exit 1
  }
  case "$BODY" in
    *'"peers":0,'*|*'"peers":0}'*)
      echo "no connected peers" >&2
      exit 1
      ;;
    *'"result"'*) ;;
    *)
      echo "chain_info failed" >&2
      exit 1
      ;;
  esac
fi
exit 0
