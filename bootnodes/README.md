# Mozaga bootnodes

`<network>.txt` lists stable public nodes a new node contacts first to learn
peers. Each non-comment line is a TCP P2P address, `host:port` or
`<onion>.onion:port`. There is no UDP discovery; peers exchange addresses over
the encrypted P2P connection, so only TCP must be reachable.

`mozagad` reads seeds from, in order:

- `--seed host:port` (repeatable);
- `--seeds-file <path>`;
- otherwise `<data-dir>/bootnodes.txt`, then `/etc/mozaga/bootnodes.txt`.

The container image ships these files under `/etc/mozaga/bootnodes/`.
`deploy/scripts/deploy.sh` writes each host's `/etc/mozaga/bootnodes.txt` from
the inventory's seed nodes plus this list.

A good bootnode is long-lived, keeps its identity (`<data-dir>/node.key`)
across upgrades, accepts inbound TCP on its advertised port, and runs with
`--advertise <public host:port>`:

```bash
mozagad --network mainnet --listen 0.0.0.0:30303 --advertise seed-1.example.org:30303 \
  --rpc-api-key-file /etc/mozaga/rpc.api.key
```

v2 has not launched: these lists are placeholders until the genesis seed
operators are known.
