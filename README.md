# Mozaga v2

Mozaga v2 is a proof-of-work cryptocurrency with Monero-style privacy and
post-quantum cryptography throughout. Every transaction is shielded. Spends
are proven with transparent STARKs over Hardened Armored Poseidon, outputs are
encrypted to hybrid ML-KEM-1024 + Classic McEliece 460896 recipients, and nodes
talk over a post-quantum handshake. The protocol is specified in
[`docs/PROTOCOL_V2.md`](docs/PROTOCOL_V2.md), and the primitive's cryptanalytic
specification and Lean 4 proofs are documented in
[`docs/whitepaper/armored-poseidon.pdf`](docs/whitepaper/armored-poseidon.pdf).

**There is no live network yet**, and the mainnet genesis timestamp is
provisional.

## Properties

| Area | Description |
| --- | --- |
| Privacy | One shielded pool. A spend proves membership in the commitment tree and reveals only a nullifier; amounts, senders and recipients are hidden. |
| Recipients | Hybrid KEM (ML-KEM-1024 + Classic McEliece 460896), one encapsulation per transaction. A code-based KEM still protects notes if lattices fall. |
| Proofs | Transparent Plonky3 STARK over Hardened Armored Poseidon (Goldilocks, zero PoW grinding, >= 128 proven bits); SHA-384 for out-of-circuit block, tx, and SMT digests. |
| Consensus | Linear chain, Zaga memory-hard proof of work, 60 s blocks of at most 60 transactions (1 TPS), heaviest total work wins. |
| Economics | 40 EXO per block at launch, declining smoothly into a perpetual 2% a year tail; 90% of reward and fees to the miner, 10% to a treasury paid out automatically every 7,200 blocks (about 5 days). One fee per transaction, nothing burned. |
| Networking | ML-KEM-1024 + FrodoKEM-976 + X25519 handshake, AES-256-GCM, ML-DSA-87 + SLH-DSA node identities, Dandelion++, Tor/I2P. |
| Releases | Reproducible builds signed with LMS + SLH-DSA. |

## Components

| Binary | Purpose |
| --- | --- |
| `mozagad` | full node: P2P, validation, storage, mempool, JSON-RPC (`127.0.0.1:8545`), optional mining |
| `mozaga-wallet` | wallet CLI and wallet RPC daemon (`127.0.0.1:8546`) |
| `mozaga-keygen` | offline keys: node identity, RPC token, cold wallet/payout key card, treasury `inner`, release signing |

The Rust workspace splits into `armored-poseidon/` plus crates under
`crates/mozaga-{primitives,crypto,zaga,consensus,ledger,storage,zk,zk-recursion,mempool,p2p,rpc,wallet,node}`.

## Run a node

```bash
cargo build --release --locked -p mozagad -p mozaga-wallet-cli -p mozaga-keygen
B=target/release

$B/mozaga-keygen api-key --out ~/.mozaga/rpc.api.key
$B/mozagad --network testnet --rpc-api-key-file ~/.mozaga/rpc.api.key
```

Open TCP `30303` for inbound peers; no UDP is used. RPC stays on loopback and
requires the bearer token. Behind Tor, use `--proxy 127.0.0.1:9050` (or
`--overlay-proxy` for `.onion`/`.i2p` peers only) and `--advertise <onion>:30303`.
`mozagad --help` lists every option.

To mine, create a cold payout wallet offline and point the node at it:

```bash
$B/mozaga-keygen wallet --out-dir /offline/miner   # keep seed-backup.txt offline
$B/mozagad --network testnet --rpc-api-key-file ~/.mozaga/rpc.api.key \
  --mine --mine-card-file /offline/miner/key-card.bin
```

Mining pauses while the node has fewer than `--mine-min-peers` peers (default
3), while it is syncing, or while its clock is behind the tip. On Apple
silicon, build with `--features metal` and pass `--mine-metal` to mine on the GPU.

## Wallet

```bash
export MOZAGA_NODE_API_KEY=$(cat ~/.mozaga/rpc.api.key)   # kept off the command line
W="$B/mozaga-wallet --dir ~/.mozaga/wallet --node 127.0.0.1:8545"
$W create --network testnet        # prints the seed backup once; store it offline
$W address                         # 139 characters
$W card --out my.card              # 512 KiB key card: give it once to each payer
$W new-card family --out family.card   # a separate card for one group of payers
$W cards                           # your cards, with balances
$W sync && $W balance
$W send --card bob.card --amount 1.5   # imports Bob's card; later: --to <Bob's address>
$W fees                            # suggested fee rates (economy, normal, priority)
$W consolidate                     # merges up to 4 small notes into one
```

Notes are encrypted with ML-KEM-1024 and Classic McEliece 460896 together.
Both public keys travel once, off-chain, on the key card (the McEliece key is
half a megabyte); an address carries only their hash.

A wallet can issue up to 20 key cards, each with its own keys and a name only
you see (`family`, `friends`, `business`, `untrustworthy`...). Give each group
of payers its own card: people holding different cards can't tell they belong
to the same wallet, and if one encryption scheme were ever broken, someone
holding one card could detect only the payments made to that card. Every card
adds one ML-KEM decapsulation per scanned transaction (20 cards cost about 20
times the scanning of one). Card names are not in the seed: a wallet restored
from its seed scans all 20 cards, named `card-1` to `card-19`; rename them with
`rename-card`.

Fees are suggested from the last 20 blocks the wallet scanned, not by the
node: `send` pays the `normal` level unless `--fee-per-kib` says otherwise, and
`consolidate` the `economy` level (the 1,000 per KiB relay minimum).

A transaction spends at most 4 notes. A payment that needs more first merges
them in rounds, four at a time, waiting for each round to confirm. Once the wallet holds more than
`--sweep-threshold` notes (default 8, 0 disables), payments also spend its
smallest notes in their free input slots when each is worth more than the fee it
adds. Spent and zero-value notes are dropped from the wallet state.

`$W serve --api-key-file wallet.api.key` runs the wallet JSON-RPC daemon with
background sync. `--auto-consolidate` also merges small notes at random intervals
(up to `--auto-consolidate-max-delay-secs`, default 6 h) when the wallet holds more
than `max(sweep threshold, 4)` of them.

## Operate a fleet

- [`deploy/README.md`](deploy/README.md): provider-neutral rolling deploys over SSH +
  systemd, driven by an inventory file; mining activation, chain reset and
  monitoring. Any infrastructure (cloud, bare metal, home servers) only has to
  produce that inventory.
- [`docker-compose.yml`](docker-compose.yml): a hardened single-host container.
- [`scripts/reproducible-build.sh`](scripts/reproducible-build.sh): pinned-container
  Linux builds, verified by rebuilding, with optional release signing
  (`mozaga-keygen sign`/`verify`).

## Develop

```bash
make lint test              # fmt, clippy -D warnings, tests
make test-production        # Zaga against production-size known-answer vectors
make zk-soundness           # SpendAir symbolic & adversarial soundness harness
scripts/devnet-smoke.sh     # real binaries: mine, sync, pay, receive
make deny audit vet         # supply chain
make publish-audit          # verify no local paths or secrets in tracked files
make fuzz-smoke             # every fuzz target for 30 s (FUZZ_SECONDS=...)
```

Requires the toolchain pinned in `rust-toolchain.toml`; fuzzing also needs
`rustup toolchain install nightly-2026-12-01` and `cargo install cargo-fuzz`
(note: `fuzz/` uses `libfuzzer-sys` under `(MIT OR Apache-2.0) AND NCSA` solely
for local/CI fuzz testing and is not distributed in release binaries). Secrets
(`.env`, keys, seeds, RPC tokens, inventories, OpenTofu state) are git-ignored
and must stay local; see [`docs/PUBLISHING.md`](docs/PUBLISHING.md).

## Documentation

- [`docs/PROTOCOL_V2.md`](docs/PROTOCOL_V2.md): normative protocol specification.
- [`docs/whitepaper/armored-poseidon.pdf`](docs/whitepaper/armored-poseidon.pdf): Hardened Armored Poseidon design, cryptanalysis, Lean 4 proofs, and benchmarks.
- [`docs/BENCHMARKS_V2.md`](docs/BENCHMARKS_V2.md): spend proof, block verification, KEM scanning, chain growth, and WAN benchmarks.
- [`docs/AUDIT_SCOPE.md`](docs/AUDIT_SCOPE.md): external security audit scope and circuit freeze rules.
- [`docs/PRE_PRODUCTION_REVERTS.md`](docs/PRE_PRODUCTION_REVERTS.md): pre-mainnet release checklist.
- [`CONTRIBUTING.md`](CONTRIBUTING.md): contribution workflow, CI checks, and circuit review policy.
- [`LLM.md`](LLM.md): AI / LLM usage disclosure and contributor policy.
- [`SECURITY.md`](SECURITY.md): vulnerability disclosure policy.

## Security status

Mozaga v2 has not been audited and has no public testnet yet. Armored Poseidon,
Zaga, the STARK circuits, and the hybrid constructions need independent review
before any value depends on them. Known limitations and open work are tracked in
[`docs/AUDIT_SCOPE.md`](docs/AUDIT_SCOPE.md) and [`docs/PROTOCOL_V2.md`](docs/PROTOCOL_V2.md).
See [`SECURITY.md`](SECURITY.md) to report security issues privately.

## License

Apache License 2.0. See [`LICENSE`](LICENSE), [`NOTICE`](NOTICE), and [`TRADEMARKS.md`](TRADEMARKS.md).
