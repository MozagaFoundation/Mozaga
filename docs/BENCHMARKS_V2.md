# Mozaga v2 benchmarks

## Spend proofs (`mozaga-zk`)

Command: `cargo run --release -p mozaga-zk --example zk_bench`.
Machine: Apple M5 (10 cores: 4 performance, 6 efficiency), 24 GiB RAM, macOS 26.2, Rust
1.95.0, release profile (thin LTO, one codegen unit), Plonky3's `parallel` feature on.
Raw captures are in [`docs/whitepaper/results/armored-poseidon-v2/`](whitepaper/results/armored-poseidon-v2/).

Parameters (PROTOCOL_V2 §5.3): **Hardened Armored Poseidon** (`armored-poseidon/`, `t = 12,
r = 6, c = 6, d = 6`, `R_F = 12, R_P = 56`, 1 row per permutation, **521 columns** total,
constraint degree **3**), Goldilocks with a degree-5 challenge extension, hiding FRI,
`log_blowup = 5`, **52 queries**, **0-bit query/commit/batch/OOD grinding** (eliminating
Grover's attack on PoW grinding in the QROM), folding arity up to 8, final polynomial
length 32, Armored Poseidon Merkle commitments with 48-byte canonical digests, 24-byte
nullifiers. Medians over 3 runs (`armored-poseidon-v2/zk-bench-summary.csv`); peak RSS
measured via `/usr/bin/time -l` is **314.4 MiB** (`memory-rss.txt`).

| Shape | Trace rows | Proven bits | Proof bytes (med) | Prove ms (med) | Verify ms (med) |
|---|---|---|---|---|---|
| 1-in/1-out | 128 | 129 | 405,101 | 671 | 59.6 |
| 1-in/2-out | 128 | 129 | 404,717 | 665 | 60.6 |
| 2-in/1-out | 256 | 129 | 429,285 | 1,316 | 64.5 |
| 2-in/2-out | 256 | 129 | 431,493 | 1,302 | 65.3 |
| 3-in/1-out | 256 | 129 | 430,053 | 1,308 | 63.5 |
| 3-in/2-out | 256 | 129 | 430,053 | 1,310 | 65.3 |
| 4-in/1-out | 512 | 129 | 443,669 | 2,659 | 65.3 |
| 4-in/2-out | 512 | 129 | 443,477 | 2,584 | 65.6 |

With `QUERY_POW_BITS = 0`, prove times are deterministic with no random grinding tail.
52 queries is the fewest that reach >= 128 proven Johnson-bound + DEEP-ALI bits at zero
grinding (`security::tests::consensus_settings_are_unchanged`).

Proof sizes vary by a few KB between runs depending on how many FRI query paths share
Merkle nodes. Wallets pay fees before proving on `Shape::max_proof_bytes`: **425,000**
bytes for 128 rows, **447,000** for 256 rows, and **469,000** for 512 rows (about 3–5%
above the largest proof measured). `zk_bench` asserts every proof fits, and the wallet
refuses to send a transaction whose proof would exceed what its fee covers.

For historical comparison, the superseded Keccak-k3 circuit (1,144 Keccak columns, degree
16, 1024–4096 rows, 42 queries + 24-bit grinding) produced 860–899 KB proofs at ~5.8 GB
peak RSS (archived in `docs/whitepaper/results/`), and the earlier `p3-keccak-air` circuit
(2,844 columns) produced 1.79–1.84 MB proofs at 3.6 GB peak RSS.

Coinbases carry no proof (PROTOCOL_V2 §7.6).

### Parameter choice

With Hardened Armored Poseidon, `SpendAir` has constraint degree 3 and width 521 (412
permutation columns + 109 registers). Setting `log_blowup = 5` (rate 1/32) with 52 queries
and `QUERY_POW_BITS = 0` achieves 129 proven Johnson-bound bits across all 8 shapes without
any QROM-weakened PoW grinding, cutting proof sizes roughly in half (~431 KB vs ~884 KB)
and cutting peak prover memory ~18× (~314 MiB vs ~5.8 GB) relative to Keccak-k3.

### Why proofs are ~405–444 KB

- `SpendAir` commits 521 columns (412 for the 1-row-per-permutation 68-round Armored
  Poseidon AIR, 109 for witness registers including 60-bit value range decomposition).
- Proven (Johnson-bound) soundness with **zero PoW grinding** requires 52 FRI queries
  (more than conjectured-soundness estimates that rely on grinding or unproven proximity gaps).
- Hiding FRI adds 5 random codewords and doubles the committed polynomial length for
  statistical zero-knowledge.

See [`docs/whitepaper/armored-poseidon.pdf`](whitepaper/armored-poseidon.pdf) for the full
cryptanalytic justification (`R_F = 12, R_P = 56`, full distinct row-scaled `M_E`,
zero-opposite-pair `M_I`, 91 Lean 4.16.0 proofs).

### Throughput

A 2-in/2-out transfer weighs the proof plus 2,047 bytes: one ML-KEM-1024 + Classic
McEliece 460896 encapsulation shared by both outputs (1,725 bytes), two 105-byte outputs,
two 24-byte nullifiers, the anchor, fee and proof length — about **434 KB** in total.
Blocks are capped at 60 transactions and 48 MiB including the 1.9 KB coinbase
(PROTOCOL_V2 §7.5), so with 60-second blocks the chain carries at most 1 transaction per
second; a full 59-transfer block weighs about **25.6 MiB** (well below the 48 MiB cap).
The limits are fixed: there is no median growth and no reward penalty.

Block validation verifies proofs in parallel (rayon). On the reference 10-core Apple M5,
`block_verify_bench` verifies a 56-transfer block (24.0 MB of proofs) in **650–673 ms**
parallel (~**11.6–12.0 ms** wall-clock per proof; **3.23–3.31 s** sequential, **161 MiB**
peak RSS; `armored-poseidon-v2/block-verify.txt`).

### Relay and storage (estimates from the sizes above)

- **Block propagation (compact relay):** a peer that already has a block's transactions
  in its mempool downloads only the header, the 1,904-byte coinbase and 48 bytes per
  txid, instead of ~434 KB per transfer again. An empty block is about 2.2 KB.
- **Proof verification:** a transfer verified on mempool admission is not verified again
  when its block arrives (verified-proof cache), so block validation costs only the
  proofs that never passed through the mempool. A coinbase costs one Armored Poseidon hash.
- **Storage:** every node keeps the last 20,000 blocks (about 14 days) with proofs and
  older blocks in compact form: a 2-in/2-out transfer keeps its body plus its proof hash
  and length, 2,099 bytes instead of ~434 KB (about **207×** smaller). Empty blocks cost
  about 3.2 MB per day (1,440 × 2.2 KB). Per node (2-in/2-out transfers):

  | Load | Compact history per year | Window (20,000 blocks, fixed size) |
  |---|---|---|
  | empty blocks | 1.2 GB | 44 MB |
  | 0.05 TPS | 4.5 GB | ~26 GB |
  | 0.3 TPS | 21 GB | ~156 GB |
  | 0.6 TPS | 42 GB | ~312 GB |
  | 1 TPS (59 transfers/block) | 67 GB | ~512 GB |

  Headers add about 0.13 GB per year. There is no archive mode: no node keeps proofs
  older than the window. A new node downloads all headers, the compact history (no
  proofs) and then the window in full.

### Chain growth (`mozaga-storage` `growth.rs`, measured)

What every node keeps forever: compact bodies, headers and the nullifier set (one
24-byte nullifier per spent note, in the redb sparse Merkle tree). Measured with
`cargo test -p mozaga-storage --release --lib -- --ignored --nocapture chain_growth`
(`MOZAGA_GROWTH_NULLIFIERS=10000000`), which fills the node's own SMT table with
uniform nullifiers and then times 50 committed inserts of one full block (37 transfers
× 2 inputs = 74 nullifiers). File sizes are after `compact()`.

| Nullifiers | SMT entries | Disk bytes per nullifier | Insert one full block, mean / max |
|---|---|---|---|
| 0.1 M | 0.25 M | 330 | 16 ms / 24 ms |
| 1 M | 2.45 M | 522 | 29 ms / 48 ms |
| 10 M | 24.4 M | 429 | 54 ms / 196 ms |
| 100 M (extrapolated) | about 245 M | about 450 | about 100 ms |

Insert time grows about 1.85× per tenfold set size (tree depth plus pages no longer in
redb's cache), so even 100 M nullifiers cost well under 1 % of a 60 s block. Filling
10 M nullifiers in 250,000-nullifier transactions took 69 minutes (about 2,400 per
second), which bounds how fast a syncing node can rebuild the set.

A 2-in/2-out compact transfer is 2,095 bytes; header plus coinbase add 2,144 bytes per
block. With 429 bytes per nullifier, a 2-input transfer costs 2,954 bytes forever:

| Load (share of 37 transfers per block) | Transfers per year | Nullifiers per year | Permanent growth per year |
|---|---|---|---|
| 10 % | 1.9 M | 3.9 M | 6.9 GB |
| 50 % | 9.7 M | 19.4 M | 29.8 GB |
| 100 % | 19.4 M | 38.9 M | 58.6 GB |

At full load the nullifier set is 17 GB of the 58.6 GB, on top of the compact history
in the table above. Neither can be pruned: the nullifier set is what stops double spends, and
compact bodies are what wallets scan for old notes. Wallet consolidation does not shrink
chain growth (a merge is a transfer); it bounds the number of notes each wallet holds
and spends at once.

### Testnet load test (3 local nodes, protocol 5)

Three nodes on one machine, one mining with 8 threads. Ten 1-in/2-out transfers were sent
back to back from one wallet:

- Each `send` took 5–16 s end to end (sync, prove, submit), 7 s typical; the 16 s outlier
  is the grinding search. Every transaction was admitted by all three mempools.
- Fee at the default 100 base units per KiB: 0.00088089 EXO per transfer (902,023
  bytes of fee weight).
- The next block (height 31) carried all ten, about 9 MB. Both receiving nodes rebuilt
  it from their mempools: 10 of 10 transactions found, 0 bytes fetched. Each accepted it
  as the new tip about 260 ms after reconstruction, with no proof re-verified (cache).

The relay limits need no change for these proofs: a `Txs`/`BlockTxs` reply carries up
to 12 MiB (13 transfers) plus one transaction past the limit, inside the 16 MiB frame
cap; `MAX_PROOF_BYTES` (1 MiB) is 10% above the largest proof; the 512 MiB mempool holds
about 595 transfers, 16 full blocks.

### Initial sync (protocol 6, 3 local testnet nodes)

A fresh node synced the 119-block testnet chain (window 20, so 99 compact blocks and 20
full ones) from two peers on one machine (Apple Silicon, 4 performance and 6 efficiency
cores), with mining off on every node. One Zaga light hash takes 67 ms on one thread and
11 ms per hash with 8 threads; building a seed's 256 MiB cache takes 20 s (one thread).

Before, every header's proof of work was verified alone when the header was stored and
again when its block connected, about 140 ms per block in total. Now header replies are
verified in parallel and stored in one commit, and a block connecting over a stored
header is not verified again:

| Phase | Before | After |
|---|---|---|
| 119 headers (after the 20 s cache build) | 8.3 s, 70 ms each | 1.2 s, 10 ms each |
| 99 compact blocks | 7.2 s, 72 ms each | 0.45 s, 4.6 ms each |
| 20 full blocks (no transfers) | 1.5 s, 75 ms each | 0.16 s, 8 ms each |
| Node start to tip | 37.1 s | 22.0 s (20 s of it the cache) |

Projected for one year of mainnet history (about 526,000 blocks and 257 seed epochs):
before, about 21 h of proof-of-work checks plus 2.9 h of cache builds (with two caches
kept, each epoch's was built once for its headers and again for its blocks); after,
about 2.1 h of checks plus 1.4 h of cache builds, which now overlap header
verification. Parallel hashing scales with the cores available. The next section
measures the overlap and the window under load.

### Sync with transfers, cache overlap and assume-valid (protocol 6)

Same machine, on a throwaway testnet build changed for the test only and reverted after:
seed epochs of 40 blocks (seed delay 8), history window 40, 5 s blocks. Three mining
nodes built 240 blocks (six seed epochs; at every boundary the miners rebuilt their
1 GiB dataset in 62–90 s and all nodes agreed), and three wallets sent 130 1-in/2-out
transfers from height 161 on. The window (blocks 201–240) holds 73 of them: 16 empty
blocks, 23 with one to three, and block 201 with 33 (the backlog of the dataset
rebuild). Tips and wallet balances matched on every node, and the balances add up to
240 × 40 EXO. A fresh fourth node then synced from the three, mining off, 10 times, each
time to the same tip.

| Phase | Baseline | After |
|---|---|---|
| 240 headers | 122.1 s (six 20 s cache builds) | 20.6 s (only the 40 above the last checkpoint) |
| 200 compact blocks | 852 ms, 4.1 ms each (96% of it the commit) | 36 ms, 0.22 ms each |
| 40 window blocks, 73 transfers | 1.71 s | 1.40 s |
| Node start to tip | 125.0 s | 22.5 s |

- Compact blocks: one database commit per reply (up to 64 blocks) instead of one per
  block.
- Window: verifying a block's proofs took 23 ms for one transfer, 39 ms for two, 41 ms
  for three and 370 ms for 33, so about 11 ms per proof once every core is busy; a
  single proof already keeps about five cores busy. Fetching up to 16 blocks (64 MiB)
  ahead and verifying all their proofs together before connecting them made the window
  13% faster (three runs each way: 1.44 s against 1.66 s). Connecting a block then takes
  3.4 ms instead of 27.6 ms; the rest is the download and the shared verification.
- Assume-valid, with test checkpoints every 50 blocks: each 50-header reply was stored
  in 5 ms (context checks only, no cache build). The 40 headers above checkpoint 200
  still needed their epoch's 20 s cache build.

Cache build overlap (`pow_overlap_bench`, production sizes, nothing else running):
hashing one epoch of 2,048 headers in parallel takes 23.6 s and building the next
seed's cache 20.1 s, 43.7 s back to back. Run together, the cache build slows to 35.5 s
because it competes for the cores, so an epoch costs 35.5 s (19% less).

Projected for one year of mainnet history (about 526,000 blocks, 257 seed epochs) on
this machine: header checks take about 2.5 h without checkpoints (257 × 35.5 s). With
checkpoints down to 20,000 blocks below the tip at release, they take about 1 min of
context checks plus about 6 min for the 10 epochs above the last checkpoint (more for
blocks mined since the release). Compact history takes about 2 min instead of 36 min.
The window costs about 11 ms of wall time per transfer proof.

### Not achieved

Plan phase B, permissionless recursive aggregation to about 18 KB per transaction, needs a
recursive STARK verifier for this configuration. Plonky3 0.9 does not provide one, so it is
not part of v2 consensus.

## Note KEM scanning (`mozaga-crypto`)

Command: `cargo run --release -p mozaga-crypto --example note_kem_scan`. Same machine, but
measured while three local testnet miners kept the load average near 60, so these are upper
bounds; two runs differed by up to 2×.

| Step | Time |
|---|---|
| Card key generation (ML-KEM + McEliece), once per card | 0.5–0.9 s |
| Encapsulation (sender, per transaction) | 0.24–0.49 ms |
| ML-KEM decapsulation + view tag | 0.11–0.21 ms |
| Full hybrid decapsulation (only after a view-tag match) | 73–74 ms |

Each issued key card (PROTOCOL_V2 §3.1) costs one ML-KEM step per scanned transaction, plus a
full decapsulation for the 1 in 256 foreign transactions whose view tag matches it by chance.
Expected cost per foreign transaction, and for a year of full blocks (61 encapsulations per
block, 32.1 million a year):

| Cards | Per transaction, 1 thread | Year of full blocks, 1 thread | Same, 10 threads |
|---|---|---|---|
| 1 | 0.4 ms | 3.5 h | 1.5 h |
| 20 | 8.0 ms | 71 h | 31 h |

The wallet scans on one thread. At 1 TPS, 20 cards take under 1% of a core to keep up;
rescanning a year of history at 10% load takes about 7 hours with 20 cards. The false-match
McEliece step costs more than the ML-KEM step itself.

The view tag cannot be dropped: without it every card needs a full decapsulation per
transaction, 61 × 74 ms ≈ 4.5 s per full block and card, so a wallet with 14 or more cards
could not keep up with 60-second blocks. It also leaks nothing beyond the ML-KEM ciphertext
(PROTOCOL_V2 §6.3).

Replacing Classic McEliece with HQC-256 (estimates, not implemented): the note KEM grows from
1,725 to 15,990 bytes, so a 2-in/2-out transfer grows 1.6% (886.5 to 900.8 KB), blocks hold
55 instead of 56 transfers, the compact coinbase grows from 1.9 to 16.2 KB and permanent
compact history grows 6–8× (empty chain 1.1 to 8.6 GB a year; full blocks 88 to 516 GB a
year). Cards would shrink from 525,837 to 8,914 bytes, key generation would take about 1 ms
and the full decapsulation would no longer dominate scanning. Proof verification is
unchanged, so validation time moves by under 0.1%.

## Proof-size experiments (historical Keccak-only study; superseded by Armored Poseidon)

> **Historical note:** The measurements below were collected while evaluating Keccak-only
> circuits (`k3` at blowup 32, 42 queries, 24 grinding bits; the `keccak.rs` layout has
> since been replaced by Hardened Armored Poseidon in `armored-poseidon/` and
> `crates/mozaga-zk`). They are retained as the archived Keccak baseline referenced by
> [`docs/whitepaper/armored-poseidon.pdf`](whitepaper/armored-poseidon.pdf). "Today's"
> circuit below refers to the original `p3-keccak-air` baseline.

These experiments predate the removal of the coinbase proof. Their coinbase rows are
historical, and transfers now use `37·n_in + 2·n_out` permutations instead of
`36·n_in + 2·n_out`, at the same trace heights, so the relative results still hold.

Reproduce with `scripts/zk-measure.sh <name> crates/mozaga-zk/measurements/<name>.txt`; it
runs `examples/zk_sweep.rs` once per configuration under `/usr/bin/time -l` and writes CSV
with a per-component size breakdown and peak memory. The configuration lists and the raw
CSV results are in `crates/mozaga-zk/measurements/`.

Method:
- Every configuration's query count is the minimum that reaches 128 *proven* bits
  (`security::min_queries`, Johnson-bound list decoding plus DEEP-ALI); no conjectured
  soundness is used anywhere.
- One proof per process, single-threaded (see above). Peak memory is the peak resident set
  of that one proof, so today's 4096-row proof shows 3.2 GB rather than the 3.6 GB of the
  whole `zk_bench` run.
- Prove times with 24 grinding bits include a random grinding delay (mean about 3.5 s,
  exponentially distributed), so small-shape times are noisy.
- Circuit prototypes are measured on standalone Keccak chains with each shape's permutation
  count (coinbase 2; transfers `36·n_in + 2·n_out`) plus 202 filler columns standing in for
  the spend AIR's registers. The `k0` chain (today's Keccak layout) matches the real
  2-in/2-out proof at the same settings to within 0.2% (1,730,941 vs 1,728,253 bytes).

### Where the bytes go today (2-in/2-out, 1,812,541 bytes)

| Component | Bytes | Share |
|---|---|---|
| Opened trace and quotient rows (58 queries × 2,840 columns × 8 B, plus quotient chunks) | 1,365,576 | 75% |
| Out-of-domain openings (2 × 2,835 trace columns + quotient chunks, 40 B each) | 231,100 | 13% |
| Merkle paths, salts, FRI layers, final polynomial, grinding witnesses | 215,833 | 12% |

Both large components scale with trace width; the rows also scale with the query count.

### Experiment A: FRI parameters (real `SpendAir`)

Grid on coinbase and 2-in/2-out (108 proofs): `log_blowup` 4/5/6, query grinding 20/24/28
bits, `max_log_arity` 2/3, `log_final_poly_len` 0/3/5. Findings:
- Blowup is the only large lever: 55 → 42 → 35 queries at 16×/32×/64×.
- 24 grinding bits save 2 queries (about 3%) for about 3.5 s of mean grinding.
- 28 bits save 1 to 2 more queries (about 2%) for a mean of about a minute, up to 4.5 min
  observed, single-threaded. Excluded from the candidates.
- Arity 8 and a final polynomial of length 32 save about 1% each.

The best setting at each blowup was the same (24 grinding bits, arity 8, final length 32).
Those three, against today's settings, on all shapes:

| Shape | Today (16×, 58 q) | 16×, 53 q | 32×, 42 q | 64×, 35 q |
|---|---|---|---|---|
| coinbase | 1,744,661 | 1,588,277 | 1,320,933 | 1,151,189 |
| 1-in/1-out | 1,786,829 | 1,621,541 | 1,349,925 | 1,174,709 |
| 1-in/2-out | 1,787,165 | 1,624,997 | 1,347,765 | 1,170,293 |
| 2-in/1-out | 1,807,213 | 1,644,237 | 1,369,789 | 1,194,813 |
| 2-in/2-out | 1,812,541 | 1,645,581 | 1,369,165 | 1,189,293 |
| 3-in/1-out | 1,834,661 | 1,665,805 | 1,383,517 | 1,204,285 |
| 3-in/2-out | 1,836,005 | 1,661,725 | 1,380,733 | 1,195,885 |
| 4-in/1-out | 1,837,109 | 1,668,541 | 1,383,229 | 1,203,421 |
| 4-in/2-out | 1,836,629 | 1,670,077 | 1,382,461 | 1,204,861 |
| Change | — | −9% | −24% | −34% |
| Proven bits | 135 | 129 | 128 | 128 |
| Peak memory, 4096 rows | 3.2 GB | 3.2 GB | 6.3 GB | 12.1 GB |
| Prove, 4-in/2-out | 12.1 s | 14.8 s | 34.9 s | 48.1 s |
| Verify | 19–21 ms | 17–19 ms | 16–18 ms | 14–18 ms |

### Experiment B: narrower Keccak circuits (`experimental/keccak_narrow.rs`)

Plonky3 0.9's uni-STARK has no lookups and a two-row constraint window, so a round's whole
1,600-bit input state must sit in one row. Narrowing therefore trades columns for constraint
degree; under zero knowledge the minimum blowup is `log2(degree)`.

| Variant | Keccak columns | Layout | Degree | Min blowup |
|---|---|---|---|---|
| `k0` | 2,633 | `p3-keccak-air` as used today | 3 | 4× |
| `k1` | 1,944 | state bits + theta parities + digest; round flags and constants periodic | 10 | 16× |
| `k2` | 1,624 | state bits + digest; parities recomputed inline | 34 | 64× |
| `k3` | 1,144 | two state bits per column (value 0–3, cubic decoding) + parities + digest | 16 | 16× |
| `k4` | 984 | as `k3`, with two parity bits per column | 28 | 32× |

`k3` and `k4` fold iota's round constant into the transition selector (a periodic weight
`NOT_FINAL · (1 − 2·rc)`), which keeps `k3` at degree 16 and so at today's blowup. All
variants are tested: outputs match `p3_keccak::KeccakF`; valid chains prove and verify; a
flipped state bit, a flipped digest limb and a wrong round constant are rejected; and the
minimum blowups equal Plonky3's own quotient-degree computation.

Each variant at its minimum blowup, otherwise today's FRI settings (proven bits 129–130):

| Variant | Blowup | Queries | 2 perms | 76 perms | 148 perms | Prove (148) | Verify | Peak memory (148) |
|---|---|---|---|---|---|---|---|---|
| `k0` | 16× | 55 | 1,667,045 | 1,733,437 | 1,757,285 | 11.9 s | 11 ms | 3.2 GB |
| `k1` | 16× | 55 | 1,488,189 | 1,554,341 | 1,579,629 | 13.8 s | 17 ms | 2.8 GB |
| `k3` | 16× | 55 | 1,068,589 | 1,133,685 | 1,160,557 | 10.7 s | 19 ms | 2.0 GB |
| `k4` | 32× | 44 | 1,021,653 | 1,076,925 | 1,103,365 | 24.1 s | 25 ms | 4.4 GB |
| `k2` | 64× | 37 | 1,465,021 | 1,516,293 | 1,535,581 | 81.4 s | 35 ms | 11.0 GB |

`k3` is 34% smaller than today's layout at the same blowup, and proves faster in less memory.
`k2` loses everywhere: its 64 quotient chunks (320 opened values per query) and 64× blowup
outweigh the narrower rows.

**Multi-row layouts (fewer than 1,600 columns): no-go.** Every Keccak round needs the whole
state: theta mixes each bit with two full columns, rho rotates lanes by 0 to 63 positions,
pi moves lanes between planes and chi mixes three neighbouring lanes. Spreading the state
over several rows would need data from non-adjacent rows, which requires lookups or a wider
window; Plonky3 0.9 uni-STARK has neither. Bit packing (`k3`, `k4`) is the lookup-free way
below 1,600 columns. Packing three bits per column was not built: degree 7× per bit would
need 128 quotient chunks (640 opened values per query), more than the columns it saves.

### Experiment C: tuned FRI on the packed circuit

The Experiment A settings (24 grinding bits, arity 8, final length 32) on `k3` at every
shape's permutation count, at each blowup:

| Shape (permutations) | Today | `k3` 16×, 53 q | `k3` 32×, 42 q | `k3` 64×, 35 q |
|---|---|---|---|---|
| coinbase (2) | 1,744,661 | 1,012,109 | 841,573 | 729,053 |
| 1-in/1-out (38) | 1,786,829 | 1,043,645 | 869,317 | 755,645 |
| 1-in/2-out (40) | 1,787,165 | 1,043,597 | 868,453 | 752,765 |
| 2-in/1-out (74) | 1,807,213 | 1,072,485 | 891,245 | 775,605 |
| 2-in/2-out (76) | 1,812,541 | 1,073,541 | 893,021 | 772,149 |
| 3-in/1-out (110) | 1,834,661 | 1,083,733 | 900,365 | 788,821 |
| 3-in/2-out (112) | 1,836,005 | 1,091,077 | 904,733 | 786,229 |
| 4-in/1-out (146) | 1,837,109 | 1,085,893 | 905,021 | 780,565 |
| 4-in/2-out (148) | 1,836,629 | 1,087,045 | 903,869 | 789,973 |
| Change | — | −41% | −51% | −57% |
| Proven bits | 135 | 129 | 128 | 128 |
| Peak memory, 2048 / 4096 rows | 1.6 / 3.2 GB | 1.0 / 2.0 GB | 1.9 / 3.8 GB | 3.8 / 7.6 GB |
| Prove, 2-in/2-out / 4-in/2-out | 5.7 / 12.1 s | 5.9 / 11.8 s | 12.8 / 21.6 s | 16.9 / 30.7 s |
| Verify | 19–21 ms | 18–19 ms | 16–18 ms | 16–18 ms |

`k4` with the same settings is about 12% larger than `k3` at equal blowup (962,629 /
1,008,653 / 1,022,333 bytes at 32× for 2 / 76 / 148 permutations), because its extra
quotient chunks cost more than its narrower rows save.

### Recommendation

Acceptance criteria: at least 128 proven bits for every shape, peak memory near today's
3.2 GB per 4096-row proof, verification of 50 ms or less.

- **Adopt the `k3` circuit with 32× blowup, 42 queries, 24 grinding bits, arity 8 and final
  length 32.** Every shape lands at 0.84–0.91 MB (−51%) with 128 proven bits, peak memory of
  3.8 GB on the largest shapes, and 16–18 ms verification in the standalone chain. A
  2-in/2-out transfer would weigh about 0.93 MB, so a 32 MiB block holds about 36 of them
  instead of 17. Proving is about 2× slower single-threaded, which enabling Plonky3's
  `parallel` feature should more than recover; that is a build change, independent of
  consensus.
- **If prover memory must not grow:** the same circuit at 16× blowup (53 queries) gives −41%
  with *less* memory and no slower proving than today.
- **Not recommended:** 64× blowup (−57%, but 7.6 GB per large proof); 28 grinding bits; the
  `k2` and `k4` layouts.
- **Security margin:** the tuned settings sit at 128–129 proven bits, against 135 today.
  In the grid, 4 grinding bits were worth 2 queries, so each extra query adds about 2 bits
  at 32× blowup, for about 18 KB with `k3`. Matching today's margin costs about 4 queries
  (about 8%).

The spend AIR already reads preimages on the first row of each permutation and outputs on
its last row. With `k3`, a 16-bit preimage limb is a linear combination of eight packed
state columns, so the opcode constraints keep their degree, and the digest columns provide
the outputs. Expect the spend AIR's verification to rise by the same 7–8 ms the chains show
(today's chain verifies in 11 ms against the spend AIR's 19 ms), to about 27 ms.

Adopting any of this is a separate, consensus-changing step: the new AIR in `air.rs` and
`trace.rs`, new FRI constants, a new periodic statement, updates to PROTOCOL_V2 §5.3 and
§12, and a testnet reset, because existing proofs would no longer verify.

### Experiment D: lookup layouts (`experimental/lookup_shape.rs`)

Plonky3 0.9 already ships LogUp lookups in `p3-batch-stark` (`p3-lookup`), so no upgrade was
needed. With lookups, a Keccak round can be spread over `G` rows: chi and the rotations
read their neighbours through lookup buses instead of the two-row window. Rather than
build each layout first, a shape model sizes it: a batch-STARK proof's size and cost depend
on the committed widths, height, constraint degree and lookup columns, not on what the
constraints compute. The model reproduces the real `k0` and `k3` proofs to within 0.1%
(1,374,200 vs 1,373,869 bytes; 889,944 vs 896,477 bytes, the gap being `k3`'s quotient
chunks).

All rows: 2-in/2-out (76 permutations), 24 grinding bits, arity 8, final length 32,
parallel prover, 128 proven bits. A stray process held two of the ten cores during these
runs, so prove times are upper bounds.

| Layout | Blowup, queries | Width | Rows | Proof bytes | Prove | Peak memory |
|---|---|---|---|---|---|---|
| Real spend AIR, today's settings | 16×, 55 | 2,844 | 2,048 | 1,735,909 | 3.6 s | 1.7 GB |
| `k3` (real chain) | 32×, 42 | 1,355 | 2,048 | 896,477 | 6.3 s | 2.0 GB |
| Keccak only, `G = 4` | 32×, 42 | 570 | 8,192 | 557,656 | 10.2 s | 4.0 GB |
| Keccak only, `G = 4` | 16×, 53 | 570 | 8,192 | 667,808 | 5.5 s | 2.0 GB |
| Keccak only, `G = 8` | 32×, 42 | 290 | 16,384 | 487,760 | 17.5 s | 5.9 GB |
| Keccak only, `G = 16` | 32×, 42 | 150 | 32,768 | 478,880 | 44.9 s | 7.6 GB |
| Full spend, `G = 4`, registers in-row | 32×, 42 | 785 | 8,192 | 654,952 | 13.7 s | 4.9 GB |
| Full spend, `G = 4`, registers as second AIR | 32×, 42 | 570 + 215 | 8,192 + 128 | 726,333 | 12.3 s | 4.0 GB |
| Full spend, `G = 8`, registers in-row | 32×, 42 | 505 | 16,384 | 579,440 | 21.2 s | 7.8 GB |
| Full spend, `G = 8`, registers in-row | 16×, 53 | 505 | 16,384 | 685,008 | 14.5 s | 3.9 GB |

Below about 300 columns the fixed costs (Merkle paths, FRI layers, lookup and quotient
columns) dominate, so `G = 16` saves almost nothing over `G = 8` while doubling time.
The spend registers (about 215 columns) cannot shrink with `G`, which is why the full
layouts stay above the Keccak-only ones.

### PCS: WHIR

`p3-whir` 0.9.0-rc.2 has a hiding variant (HVZK-WHIR, eprint 2026/391), but it implements
`p3_commit::MultilinearPcs`, not the univariate `Pcs` that `uni-stark` and `batch-stark`
take, and no published Plonky3 AIR prover uses it. Adopting WHIR would mean writing and
auditing a sumcheck-based AIR prover on top of a zero-knowledge construction published
this year. It also leaves the main cost in place: every query still opens a full row of
the trace. No-go for now; FRI stays.

### Recursion (estimate, not built)

Verifying one `k3` 32× proof inside a circuit hashes every opened row (about 80 Keccak
permutations for a 1,355-column row), three Merkle paths and about five FRI layers per
query: about 230 permutations per query, about 9,700 for 42 queries, plus about 1,000 to
absorb the out-of-domain openings. With 24 rows per permutation, that is about 300,000
rows, a 2^19-row trace 256 times taller than a spend proof. Scaling the measured `k3`
prover linearly gives 10–30 minutes and 250–500 GB per lifted proof on this machine.
Keeping up with 1 TPS would take several hundred to over a thousand such servers. An
algebraic hash would cut this by two orders of magnitude, but Mozaga keeps Keccak (see
"Why proofs are about 0.9 MB"). Phase 5's after-the-fact compaction has to work within
this cost, so it can only compact history at a fraction of the peak rate.

**Superseding decision (December 2026): Hardened Armored Poseidon adopted.** Standard
Poseidon2 remained unacceptable after "Skipping Class"
([ePrint 2026/306](https://eprint.iacr.org/2026/306.pdf)), Slipway (`ePrint 2026/1579`),
Nonlinear Subspace Trails (`ePrint 2026/1792`), and sponge padding collisions
(`CVE-2026-32129`). Rather than keeping the 884 KB / 5.8 GB Keccak-k3 circuit or using
off-the-shelf Poseidon2, Mozaga designed and adopted **Hardened Armored Poseidon**
(`armored-poseidon/`): full 12×12 distinct row-scaled circulant MDS `M_E` (branch number
13, closing Skipping Class), NUMS-minimal zero-opposite-pair `M_I` with full GRS
irreducibility through `4t = 48` and Appendix B.6 nonsingularity, `R_F = 12, R_P = 56`,
SAFE capacity-6 IV with 23 disjoint 8-byte domain tags, zero-grinding FRI, and 91
machine-checked Lean 4.16.0 proofs. Full details, cryptanalysis, and recursive aggregation
benchmarks (`crates/mozaga-zk-recursion`, `block-state.txt`) are published in
[`docs/whitepaper/armored-poseidon.pdf`](whitepaper/armored-poseidon.pdf).

### Phase 0 go/no-go

Target for a 2-in/2-out spend: at most 0.5 MB, at least 128 proven bits, proving in at most
30 s and 8 GB on this laptop, verification in at most 50 ms.

**Not met.** The only layout under 0.5 MB is Keccak alone at `G = 8`, without the spend
registers, at 17.5 s and 5.9 GB. The full spend at `G = 8` is 579 KB at 21 s but needs
7.8 GB, at the limit. Within the budget, the best options are:

| Option | 2-in/2-out proof | Prove, peak memory | TPS in a 32 MiB zone | Work |
|---|---|---|---|---|
| `k3` at 32× | 0.90 MB | 6.3 s, 2.0 GB | about 0.6 | ready; no lookups |
| Lookup Keccak, `G = 4`, in-row | 0.66 MB | 13.7 s, 4.9 GB | about 0.85 | new AIR with LogUp; weeks, plus audit |
| Lookup Keccak, `G = 8`, in-row, 32× | 0.58 MB | 21 s, 7.8 GB | about 0.95 | as above; memory at the limit |

Reaching 1 TPS with `k3` would need a zone of about 55 MB (about 7 Mbps for a node that
follows the chain).

## December 2026 re-run

Re-measured for the whitepaper
([`docs/whitepaper/armored-poseidon.pdf`](whitepaper/armored-poseidon.pdf)), with the
archived Keccak-k3 baseline recorded on 2026-12-10 (pre-migration baseline)
([`docs/whitepaper/results/`](whitepaper/results/)) and fresh **Hardened Armored Poseidon**
(`R_P = 56`, zero PoW grinding) measurements recorded on 2026-12-13
([`docs/whitepaper/results/armored-poseidon-v2/`](whitepaper/results/armored-poseidon-v2/)).
Same Apple M5 (10 cores: 4 performance, 6 efficiency; 24 GiB), macOS 26.2, Rust 1.95.0.

### Spend proofs (Hardened Armored Poseidon vs archived Keccak-k3)

Three `zk_bench` runs; medians (`armored-poseidon-v2/zk-bench-summary.csv` vs archived
`zk-bench-summary.csv`). Peak RSS dropped from **5.8 GB** (Keccak-k3) to **314.4 MiB**
(Armored Poseidon, `armored-poseidon-v2/memory-rss.txt`).

| Shape | Armored Poseidon bytes (med) | Armored Poseidon prove (ms) | Armored Poseidon verify (ms) | Archived Keccak-k3 bytes (med) |
|---|---|---|---|---|
| 1-in/1-out | 405,101 | 671 | 59.6 | 860,821 |
| 1-in/2-out | 404,717 | 665 | 60.6 | 859,573 |
| 2-in/1-out | 429,285 | 1,316 | 64.5 | 881,933 |
| 2-in/2-out | 431,493 | 1,302 | 65.3 | 883,709 |
| 3-in/1-out | 430,053 | 1,308 | 63.5 | 896,621 |
| 3-in/2-out | 430,053 | 1,310 | 65.3 | 896,141 |
| 4-in/1-out | 443,669 | 2,659 | 65.3 | 895,325 |
| 4-in/2-out | 443,477 | 2,584 | 65.6 | 898,781 |

### Full-block verification (`block_verify_bench`)

`cargo run --release -p mozaga-zk --example block_verify_bench` proves 8 distinct
2-in/2-out transfers, builds a 56-transfer block from them (24,026,184 proof bytes under
Hardened Armored Poseidon vs 49,458,808 bytes under Keccak-k3) and verifies every proof,
first in parallel as block validation does, then one at a time. Five runs
(`armored-poseidon-v2/block-verify.txt`; peak RSS 161.0 MiB):

| Mode | Per block (Armored Poseidon) | Per proof (Armored Poseidon) | Archived Keccak-k3 per block |
|---|---|---|---|
| Parallel, 10 threads | 650–673 ms | 11.6–12.0 ms | 156–207 ms |
| One at a time | 3,226–3,313 ms | 57.6–59.2 ms | 771–877 ms |

Even with zero PoW grinding (52 FRI queries) and full 68-round Armored Poseidon
Merkle verification, validating a full 56-transfer block takes under 0.7 s (~1.1% of the
60-second block interval).

### Note KEM scanning

`note-kem-scan.txt`, on an otherwise idle machine (repeated after the WAN run, see
`perf-index.txt`):

| Step | Time |
|---|---|
| Card key generation | 0.32 s (0.38 and 0.71 s in two checks) |
| Encapsulation | 187 µs |
| ML-KEM decapsulation + view tag | 45.8 µs (10.1 µs per card across 10 threads) |
| Full hybrid decapsulation | 24.7 ms |

| Cards | Per foreign transaction, 1 thread | Year of full blocks, 1 thread | Same, 10 threads |
|---|---|---|---|
| 1 | 0.14 ms | 1.3 h | 0.3 h |
| 20 | 2.84 ms | 25.3 h | 5.6 h |

These are 2–3 times below the loaded figures above.

### Proof of work

`pow_overlap_bench` (`pow-overlap.txt`) now also times the light hash a node computes to
check one production Zaga header: 47.1 ms on one thread. Building the 256 MiB cache takes
10.6 s, or 17.0 s while the previous epoch keeps hashing on the other cores; overlapping
the two cuts an epoch switch from 24.1 s to 17.0 s.

### Chain growth

`MOZAGA_GROWTH_NULLIFIERS=2000000`; the test now inserts 110 nullifiers per full block
(55 transfers × 2 inputs). A 10 M run on 2026-12-09 was stopped at about 1 M to free the
machine (`chain-growth-10m-partial.txt`).

| Nullifiers | SMT entries | Disk bytes per nullifier | Insert one full block, mean / max |
|---|---|---|---|
| 0.1 M | 0.26 M | 461 | 17.3 ms / 26.6 ms |
| 1 M | 2.46 M | 516 | 34.7 ms / 44.4 ms |
| 2 M | 4.90 M | 511 | 44.9 ms / 65.1 ms |

With 3,117 permanent bytes per 2-input transfer, permanent growth is 10.1 GB a year at
10% load, 46.2 GB at 50% and 91.2 GB at 100% (55 transfers per block).

## WAN propagation (emulated, protocol 9)

`scripts/wan-testbed/testbed.py` runs 12 release `mozagad` devnet nodes on this machine:
a ring plus 4 random chords (16 links, every node dials only its listed peers), with
nodes 0 and 6 mining on one thread each. Every link goes through `linkemu.py`, a
user-space forwarder with a per-link one-way delay, jitter, a shared uplink per node and
loss modelled as one extra round trip; Docker and `netem` did not start on this
machine. Each profile reconnects every link, runs 15 minutes of empty blocks, sends 8
transfers through different nodes, runs 10 more minutes and then syncs a fresh node.
`analyze.py` reads the node logs (one clock). Results and methodology are in
[`docs/whitepaper/results/wan/`](whitepaper/results/wan/) (`summary.md`).

Delay until every other node has a block (t100), empty blocks, medians:

2026-12-10 pre-migration baseline run; the 2026-12-09 run's t100 medians were 84, 260,
1,133 and 1,655 ms. The emulator draws new random link delays each run, which moves the
regional and global figures by about one hop's delay.

| Profile | Links | Blocks | t50 | t90 | t100 | t100 p90 | Per hop | + 47.1 ms PoW per hop |
|---|---|---|---|---|---|---|---|---|
| lan | 0 ms | 36 | 53 ms | 79 ms | 82 ms | 92 ms | 21 ms | 247 ms |
| regional | 10–40 ms, 100 Mbit/s | 21 | 252 ms | 339 ms | 358 ms | 372 ms | 81 ms | 528 ms |
| global | 40–150 ms, 50 Mbit/s, 0.5% loss | 29 | 537 ms | 829 ms | 846 ms | 1,278 ms | 280 ms | 1,004 ms |
| constrained | 150 ms, 10 Mbit/s, 1% loss | 24 | 942 ms | 1,393 ms | 1,450 ms | 2,184 ms | 472 ms | 1,609 ms |

- All 116 blocks reached all 11 other nodes; no competing heights and no stale blocks.
- A hop costs about three one-way delays (`NewBlock`, `GetBlockHead`, `BlockHead`)
  plus about 20 ms of processing.
- Blocks with 1 to 8 transfers (6 blocks) took 22–532 ms longer than empty ones: their
  proofs had crossed each link during transaction relay.
- Handshakes: median 90, 133, 264 and 464 ms.
- A transfer reached half of the mempools in 2.3–4.3 s on global and mostly 3.3–16.5 s
  on regional, but in 21–44 s on lan and 55–68 s on constrained. Delays above 39 s fit
  Dandelion++ epochs whose stem routes met no fluffing node, so transfers waited for an
  embargo (39 s plus an exponential delay); the 21–27 s on lan are shorter than any
  embargo and unexplained, since stem routing is not logged. From the first pool to the
  last took a median of 3.0–7.3 s.
- Fresh-node sync to heights 207–285, including the header survey of the second
  miner: 1.0, 4.0, 11.1 and 22.1 s.
- Upload per node: 5.3–6.6 KiB/s, about 4 KiB/s of it the 8 transfers.

A first run started both miners together with the other nodes at devnet's initial
difficulty of 4. The miners forked more than devnet's 32-block window apart before the
network was connected, which split it permanently, and six nodes waited the one-hour
`UNCONFIRMED_GRACE` before syncing on one peer's word
(`docs/whitepaper/results/wan/first-run-split.txt`). The testbed now starts the miners one
at a time.
