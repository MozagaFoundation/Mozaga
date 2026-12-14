# Deploying Mozaga v2 nodes

Deployment is provider-neutral. The scripts here work with any systemd Linux
host reachable over SSH by a user with sudo: any cloud, bare metal, or a home
server behind Tor. Infrastructure is the only provider-specific part.
A provider adapter creates the machines and writes an **inventory**; everything
after that is shared.

```text
infrastructure (yours)               provider-neutral (this directory)
──────────────────────               ──────────────────────────────────────────
OpenTofu/Terraform ──┐               scripts/deploy.sh         rolling install + verification
cloud console      ──┼─► inventory.json ─►  scripts/enable-mining.sh  controlled mining switch
bare metal / home  ──┤               scripts/reset-chain.sh    chain wipe, identities kept
hand-written file  ──┘               host/install.sh           runs on each host (idempotent)
                                     systemd/, nginx/          units, start script, RPC proxy
```

## Inventory

A JSON file listing nodes (see [`inventory.example.json`](inventory.example.json)).
Real inventories contain addresses, so `deploy/**/inventory*.json` and
`deploy/state/` are git-ignored.

| Field | Meaning |
| --- | --- |
| `network` | `mainnet`, `testnet` or `devnet` (parameters are compiled into `mozagad`) |
| `ssh_user` | admin user with passwordless sudo (default `mozaga-admin`) |
| `nodes[].name` | unique, lowercase |
| `nodes[].host` | address other nodes dial; `ssh_host` overrides the SSH target |
| `nodes[].ssh_host_key` | `ssh-ed25519 AAAA…` host key, obtained over a trusted path (provider console, `ssh-keyscan` from inside the network); SSH accepts only that key. Required: the first connection ships the node's RPC token. Off mainnet, `MOZAGA_SSH_TOFU=1` allows trust on first use for nodes without one |
| `nodes[].role` | `seed` (public, stable, bootstraps others) or `full` |
| `mine`, `mine_threads`, `mine_min_peers` | mining nodes; mining starts only through `enable-mining.sh` |
| `public_rpc` | install the nginx RPC proxy (`nginx/mozaga-rpc.conf`) and trust it for rate limiting |
| `rpc_listen` | nginx `ip:port`, default `127.0.0.1:18545`; set a private address for a load balancer |
| `rpc_load_balancers` | CIDRs of the TLS load balancers in front of nginx (top level or per node), no wider than `/8` (IPv4) or `/32` (IPv6); trusted for `X-Forwarded-For` and allowed through `ufw` |
| `advertise`, `p2p_port` | advertised address (e.g. a `.onion`), default `host:30303` |
| `proxy`, `overlay_proxy`, `overlay_only` | Tor/I2P SOCKS5 settings |
| `peers`, `max_inbound`, `max_outbound`, `platform`, `log` | extra fixed peers, limits, `linux/amd64` or `linux/arm64`, log filter |

Every field is validated strictly (names, DNS names, IP addresses, ports,
CIDRs, booleans, integers) before anything is rendered or run; an inventory
that fails is rejected as a whole.

Every node gets the other seeds as `bootnodes.txt`, plus the public list in
`bootnodes/<network>.txt`. Full nodes also pin every seed in `peers.txt`
(always-connected peers), and seeds pin each other.

## Host requirements

- systemd Linux (Debian/Ubuntu or Fedora/RHEL; `install.sh` installs `curl`,
  `jq` and, for `public_rpc`, `nginx`).
- Data at `/var/lib/mozaga` (mount a dedicated volume there before deploying).
- Inbound TCP `30303` from anywhere; RPC backend `18545` only from your TLS
  terminator (load balancer or edge proxy). No UDP is needed.
- nginx speaks plaintext HTTP, so it listens on loopback unless `rpc_listen`
  says otherwise. With `rpc_load_balancers` set and `ufw` active, `install.sh`
  denies the port and allows only those CIDRs; without `ufw` it prints a
  warning and the provider firewall must do it.

## Operator sequence

```bash
# 1. Secrets, generated offline and never committed. deploy.sh creates a
#    distinct RPC token per node in $S/rpc-keys/<node>.api.key (0600).
S=~/.mozaga/mainnet-deploy
mozaga-keygen wallet --out-dir /offline/mining-wallet   # keep seed-backup.txt offline
cp /offline/mining-wallet/key-card.bin $S/payout.card

# 2. Reproducible, optionally signed, Linux binaries (dist/linux-amd64/).
MOZAGA_VERIFY=1 MOZAGA_RELEASE_KEY=/offline/release.key scripts/reproducible-build.sh

# 3. Inventory from your provider adapter, or written by hand.
export MOZAGA_INVENTORY=deploy/state/mainnet-inventory.json

# 4. Review, deploy (mining stays off), then switch mining on.
MOZAGA_STAGE_ONLY=/tmp/review deploy/scripts/deploy.sh
deploy/scripts/deploy.sh
MOZAGA_EXPECTED_GENESIS_HASH=<reviewed hash> deploy/scripts/enable-mining.sh
```

`deploy.sh` deploys seeds first, then full nodes, one host at a time. For each
host it:

1. verifies `SHA384SUMS` (and `SHA384SUMS.sig` when `MOZAGA_RELEASE_PUBKEY` is
   set);
2. installs the binaries and units through `host/install.sh`;
3. waits for RPC, checks that `chain_info.version` carries the built commit
   and that the network and genesis match;
4. stops at the first failure.

The deployed manifest goes to `deploy/state/<network>-manifest.json`.
Redeploys preserve each node's mining state (`MOZAGA_DEPLOY_MINING=preserve`)
and accept `MOZAGA_ONLY="full-2"` to roll a single host.

`deploy/scripts/reset-chain.sh` wipes `chain.redb` only. It keeps node
identities (`node.key`), address books and configuration, and requires
`MOZAGA_CONFIRM_CHAIN_RESET=I-UNDERSTAND-DATA-LOSS` and
`MOZAGA_CONFIRM_NETWORK=<network>`. Take provider snapshots first.

## On each host

| Path | Contents |
| --- | --- |
| `/usr/local/bin/mozagad`, `mozagad-start` | node and the env-to-flags launcher |
| `/usr/local/bin/mozaga-rpc` | `mozaga-rpc chain_info`; uses the local API key without exposing it |
| `/etc/mozaga/mozagad.env` | per-node settings (`systemd/mozagad.env.example`) |
| `/etc/mozaga/{bootnodes,peers}.txt` | one `host:port` per line |
| `/etc/mozaga/rpc.api.key`, `payout.card` | `root:mozaga 0640`; the token is unique to the node |
| `/var/lib/mozaga/data` | `chain.redb`, `node.key`, `peers.json` (`mozaga`, `0700`) |
| `mozagad.service`, `mozaga-monitor.timer` | hardened unit; 5-minute health and stall check |

Logs go to the journal: `journalctl -u mozagad -f`.

## Writing a provider adapter

An adapter (for example an OpenTofu module in `deploy/<provider>/`) only has
to create hosts that meet the requirements above and emit the inventory, for
instance from its outputs with `jq`. Typical responsibilities: the admin user
and SSH hardening, a data volume mounted at `/var/lib/mozaga`, the firewall
(TCP 30303 public, 18545 only from the TLS terminator) and, for public RPC, a
TLS load balancer health-checking `/healthz` on 18545 (`{"status":"ready"|"unavailable","height":n}`,
HTTP 503 until ready). The load balancer must append to `X-Forwarded-For`
and its addresses go in `rpc_load_balancers`. Keep its state, `*.tfvars` and
API tokens local; they are git-ignored.

## Containers

For single hosts, [`../docker-compose.yml`](../docker-compose.yml) runs the same
binaries from `docker/Dockerfile`, with RPC published on host loopback only.
`mozagad` binds RPC to the container's loopback unless `MOZAGA_RPC_BRIDGE=true`
(set by the compose file), which binds `0.0.0.0:8545` inside the container and
requires `MOZAGA_RPC_API_KEY_FILE`. Never publish that port beyond loopback
without a TLS proxy in front; list the proxy in `MOZAGA_RPC_TRUSTED_PROXIES`
by its single address (`/32` or `/128`): with a non-loopback bind `mozagad`
refuses wider ranges, since every address in them could pick the client
address that is rate limited.
