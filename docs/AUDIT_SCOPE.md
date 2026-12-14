# Audit scope

What an external audit must cover before mainnet, highest risk first. Section numbers
refer to `docs/PROTOCOL_V2.md`.

## 1. Armored Poseidon Primitive (`armored-poseidon/`)

All consensus hashing, note commitments, nullifiers, Merkle trees, Fiat–Shamir
challenges, and STARK arithmetic run over **Armored Poseidon** (`t = 12`, `r = 6`,
`c = 6`, digest `d = 6` Goldilocks elements over `p = 2^64 − 2^32 + 1`, S-box degree
`alpha = 7`, `R_F = 12`, `R_P = 56`, total 68 rounds, SAFE capacity-6 IV with 23
disjoint 8-byte domain tags).

- `armored-poseidon/src/{constants,matrices,permutation,sponge,air}.rs`:
  - External MDS `M_E = diag(3,4,...,14) · Circ(1,1,2,1,8,9,10,7,5,9,4,10)`
    (`EXTERNAL_ROW_SCALES` × `EXTERNAL_MDS_CIRC_ROW`, branch number 13);
    internal diffusion `M_I = diag(1,2,3,4,5,6,7,8,9,10,11,21) + 1·1^T` (NUMS-minimal
    5-bit positive integer diagonal with zero opposite pairs `v_i + v_j = 0 mod p` and
    exact rank-4 Skipping Class kernel triviality across all 3 placements).
  - Transcript-bound `RC-V2` round constants (`SHAKE256` rejection-sampled from
    `MZ-ARMORED-POSEIDON-RC-V2`, transcript hash
    `5eca1cb05006042572981cc6c859fc61375fe8b584668f1c7e9c70e8c41591d3`).
  - Branchless source-level `reduce_goldilocks_u128` and `sbox` (`x^7`).
- `armored-poseidon/src/air/perm_air.rs`: 1-row-per-permutation degree-3 AIR (412 columns:
  12 inputs + 68 rounds × intermediate/post-state witnesses, 200 cubic S-box
  constraints + 200 linear round post-state constraints).
- **Machine-checked Lean 4.16.0 proofs (`armored-poseidon/formal/`, 91 public theorems, 0
  `sorry`, 0 custom axioms, `-DwarningAsError=true`)**:
  - `ArmoredPoseidon.lean` (49): exact `M_E` / `M_I` inverses, `det(M_E)`, `det(M_I)`,
    zero-opposite-pair theorem (`M_I_zero_opposite_diag_pairs`), rank-4 Skipping Class
    kernel triviality across all 3 placements, exact `u64` `reduce_goldilocks_u128`
    soundness, full 8-byte 23-tag disjointness, `x^7` bijectivity (`gcd(7, p−1) = 1`).
  - `PermAirEquiv.lean` (16), `SpongeSoundness.lean` (1), `SecurityMargins.lean` (13),
    `TranscriptV2.lean` (12); verified transcript archived in
    `docs/whitepaper/results/armored-poseidon-v2/lean-verify.txt`.
- **Empirical cryptanalysis & whitepaper**: `armored-poseidon/tests/vulnerabilities_2026.rs`,
  `armored-poseidon/examples/cryptanalysis_bench.rs` (including Bariant FreeLunch weighted-DRL
  diagnostic & coupled Appendix B.6 negative control), and
  `docs/whitepaper/armored-poseidon.pdf`.

## 2. Spend circuit (`crates/mozaga-zk`)

A soundness bug lets anyone mint coins or double-spend, and once buried deeper than the
history window it can no longer be detected at all: no node keeps proofs that old (§7.7).

- `air.rs`, `trace.rs`: the Armored Poseidon `SpendAir` — 1-row-per-permutation
  `perm_air` (412 columns) plus 109 native Goldilocks witness registers (**521 columns
  total, maximum constraint degree 3**), including 60-bit boolean value range
  decomposition `VBITS[0..60]` preventing modular wrap-around modulo `p`. Check that
  every constraint of §5.1 is enforced: SAFE capacity-6 IV and domain tags, 2-block
  sponge chaining, commitment and nullifier derivation, the depth-32 Merkle path with
  its boolean direction bits, value range checks (`0 ≤ v < 2^60`), the balance
  equation (`Σ v_in − Σ v_out = fee`), output `seed = nf_0` and constant output index
  `j`, and that `binding` and every public input enter the statement.
- `schedule.rs`: 8 transfer shapes `(n_in ∈ 1..=4, n_out ∈ 1..=2)`, trace heights
  (`128..=512` rows, always `≥ perm_rows + 1` and `≥ hiding_budget`), and per-shape
  proof-size bound (`Shape::max_proof_bytes`, wallet fee policy only).
- `config.rs`, `security.rs`: zero-grinding PQ `HidingFriPcs` parameters (32× blowup,
  `log_blowup = 5`, 52 FRI queries, 0-bit query/commit PoW, folding arity 8, final
  polynomial length 32, quintic extension field `GF(p^5)`). Check the Johnson-bound
  proven soundness calculation (`≥ 128` bits across all 8 shapes), hiding ZK budget,
  and that verifiers reject proofs whose parameters differ.
- Fiat–Shamir: the full statement (chain id, anchor, nullifiers, output commitments,
  balance, binding) must be absorbed before any challenge. The shape is not absorbed
  via `periodic_statement()` (Plonky3 0.9.0-rc.2 ignores it); verify that shape binding
  holds through verifier AIR selection from `(n_in, n_out)`, `degree_bits` check
  against `shape.log_height() + 1`, and per-shape public-value count.

### 2.1 Internal Soundness Harness (`crates/mozaga-zk/src/soundness`)

`cargo test --release -p mozaga-zk --lib --features soundness` (26 tests total — 11
soundness-harness tests plus 15 core `mozaga-zk` unit tests, ~5 seconds, all 8 shapes)
runs directly on the symbolic constraint graph compiled from
`SpendAir::eval` via Plonky3's `get_symbolic_constraints` (`program.rs`), cross-checked
against Plonky3's `DebugConstraintBuilder` on honest and mutated rows:

- **Families & Degree (`families.rs`, `mod.rs`)**: 100% of emitted constraints across
  all 8 shapes belong to an explicit family (`PoseidonSbox` 200, `PoseidonRound` 200,
  `CapacityIv` 6, `SpongeChain` 6, `DirBool` 1, `ValueBits` 60, `ValueRange` 1,
  `Opcode`, `RegisterHold`, `RegisterWrite`, `PublicEq`, `Balance` 3) with 0
  unclassified constraints and every constraint degree `≤ 3`.
- **F1 — Permutation Equivalence (`poseidon_eq.rs`)**: Verifies `perm_air` uniquely
  forces reference `armored_poseidon::permute` and rejects every single-cell tamper across
  all 412 `perm_air` columns (backed by 16 kernel-verified Lean 4 theorems in
  `PermAirEquiv.lean`).
- **Per-Row Coverage (`coverage.rs`)**:
  - Static check: all 521 columns appear in `SpendAir::eval` in every shape.
  - Exact per-row sensitivity: reverse-mode automatic differentiation per constraint
    family across **every cell `(r, c)` of every row `0..height` in all 8 shapes**,
    cross-verified by concrete `+1` and `−1` perturbations through Plonky3's
    `DebugConstraintBuilder` on all `256 × 109 = 27,904` register cells of shape `(2, 2)`.
  - **Coverage allowlist** (exact, minimal, zero unused entries): **row 0 `AK[0..6]`**
    only — `AK` is written on `row 0 → 1` (`W_AK = 1` on `Op::Ak(0)`) and never read on
    row 0; its first read is on row 1 (`Op::Pk(0)`), where row 0's `RegisterWrite`
    pins `row1.AK = row0.out`. Every other cell in the entire `height × 521` matrix
    has a nonzero binding derivative.
- **F2 — Symbolic Wiring & Dataflow (`wiring.rs`)**: Directly interprets `Program` over
  an exact affine symbolic algebra over Goldilocks `Val` (fixing `DIR ∈ {0, 1}` across
  all-0, all-1, and alternating patterns for all 8 shapes). Extracts equivalence classes
  (`Union-Find`), block-1 sponge message absorptions, 60-bit `ValueRange` rows, and
  telescoped balance equations purely from `SpendAir::eval`'s emitted constraints,
  proving every §5.1 dataflow invariant (`Ak → Pk → NiIn → CmIn → Nf → Node(0..31) →
  pv_anchor`, `Nf(0) → NF0 → CmOut(j)`, `NK`/`SEED`/`J` cross-input isolation, exact
  SAFE IVs, and `0 + Σ V_in − Σ V_out == pv_balance`). Includes **negative controls**:
  dropping single constraints from every non-Poseidon family (`CapacityIv`,
  `SpongeChain`, `Opcode`, `RegisterHold`, `RegisterWrite`, `PublicEq`, `Balance`,
  `ValueRange`) causes the checker to fail.
- **Adversarial Provers (`adversary.rs`)**: 34 targeted semantic forgery cases covering
  every §5.1 clause (all 6 SAFE capacity IV lanes, broken chaining on all 7 two-block
  opcodes, missing `1` sentinel & nonzero `Nf` padding, foreign `ak`, spend without
  `ask`, `nk` mismatch & cross-input borrow, replaced `inner`, `DIR = 2`, `DIR`/`SIB`
  tampering, skipped Merkle level, intermediate anchor, differing anchors across
  inputs, `SEED`/`J` mismatch, `NF0` tamper & swap with `NF(1)`, `JVAL` reuse,
  `V = 2^60` / `V = p − 1` / `VBITS = 2`, row-0/mid/padding/last-row `BAL` forgery,
  every public output slot) plus an explicit check of the single **accepted freedom**
  (valid Armored Poseidon permutations on padding-tail rows `r ≥ perm_rows` carry no coupling
  to registers, balance, or public values) and **end-to-end real `StarkVerifier`
  rejection** of every forged `TransferStatement` field (including Fiat–Shamir-only
  `binding`).
- **F3 — Deterministic Formal Export (`export.rs`)**: Exports `SpendAir` constraint
  graph and `armored_poseidon.json` to `crates/mozaga-zk/formal/` (`export_is_fresh` fails if
  stale).

**Traceability (`SpendAir`):**

| §5.1 / §2 requirement | Constraint families | F1 / F2 | Adversary tests (`adversary.rs`) |
|---|---|---|---|
| (1) `ak = H48(AK‖ask)`, `pk = H48(PK‖ak‖nk)` | RegisterWrite, RegisterHold, Opcode | F2: AK→PK→NI chain per input, cross-input isolation | Foreign `ak`; spend without `ask`; `nk` mismatch PK/NF; input 1 borrows input 0's `nk`; `ask` hold violation |
| (2) `inner`, `cm`, 32-level path to `anchor` | RegisterWrite, RegisterHold, DirBool, Opcode, PublicEq | F2: NI→CM→32 NDs (dir=0/1 mux), root = `pv_anchor` | `inner` replaced; `cm_in` tampered across `Nf`; `dir = 2`; `dir` flipped; `sib` mid-node; level skipped; intermediate anchor; different anchors |
| (3) `nf = H48(NF‖nk‖seed‖j)[0..24]` | RegisterHold, Opcode, PublicEq | F2: NF shares `nk`, `seed`, `j` with PK/CM; `out[0..3] = pv_nf` | `seed` or `j` differs CM/NF; nonzero `Nf` padding lanes 4–5; public `nf` tamper |
| (4) `cm_out = H48(CM‖H48(NI‖pk‖r)‖v‖nf_0‖j)` | RegisterHold, RegisterWrite, Opcode, PublicEq | F2: output NI→CM, `NF0 = Nf(0).out`, constant `JVAL = j` | `NF0` tampered; `NF0` swapped with `NF(1)`; `JVAL` shifted/reused; public `cm` tamper |
| (5) `0 ≤ v < 2^60`, `Σ v_in − Σ v_out = fee` | ValueBits, ValueRange, Balance | F2: 60-bit range every row; telescoped `Σ V_in − Σ V_out = pv_balance` | `V = 2^60`, `V = p − 1`, `VBITS[59] = 2`; `BAL ≠ 0` row 0; mid/padding/last-row `BAL` tamper; `pv_balance` tamper |
| §2 Armored Poseidon SAFE IV, chaining, padding | PoseidonSbox, PoseidonRound, CapacityIv, SpongeChain, Opcode | F1: `perm_air` ≡ `armored_poseidon::permute` (412 cols + Lean 4); F2: SAFE IV + chaining pinned | All 6 capacity IV lanes; chaining on all 7 two-block ops; missing `1` sentinel on all ops; invalid padding perm |
| Shape binding & `binding` | All + Fiat–Shamir | F1/F2 run per shape; `degree_bits` & PV count per shape | `proofs_do_not_verify_under_another_shape`; `real_stark_verifier_rejects_every_forged_statement_field` |

## 3. Succinct State & Recursive Aggregation (`crates/mozaga-zk-recursion`)

Stateless nodes rely on `BlockStateAir`, `TxAggProof`, and `ChainProof` to validate
block state transitions without storing the full Nullifier SMT.

- `smt_air.rs` (**`BlockStateAir`**, **809 columns** = 412 `perm_air` + 397 FSM
  registers, **degree 3**, 12-state one-hot deterministic FSM, **54 public values**,
  `RecursiveFriSettings::CONSENSUS`: 32× blowup, 80 queries, 0-bit PoW, `≥ 144`
  proven Johnson-bound soundness bits):
  - **In-circuit `TxAggStatement::digest()` reconstruction** on reserved header rows
    `0..6` (`DomainTag::TX_AGG`, len 32 = 6 permutations): pins
    `canonical_tx_agg_vk_hash()`, captures `TX_NF_TARGET` (`nullifiers_root`),
    `TX_CM_TARGET` (`commitments_root`), and `pubs[39]` (`total_fees`), and equates
    row 5 output directly to `pubs[24..30]` (`tx_agg_statement_hash`).
  - Canonical Goldilocks `< p` check on 24-byte nullifier limbs (`S_SMT_BYTECHK`).
  - **Lockstep running nullifier accumulator (`S_NF_ACC`)**: every `NF_KEY` inserted
    into the Nullifier SMT is folded into `NF_ACC` (`DomainTag::BLOCK_STATE`, len 9),
    equated on the last row to `TX_NF_TARGET` (`TxAggStatement.nullifiers_root`).
  - Strict lexicographic 24-byte sorting (`SORT_DELTA ∈ 1..=255`) preventing duplicate
    nullifier insertion.
  - Compressed Nullifier SMT non-membership & leaf-split insertion (`S_SMT_LEAF`,
    `S_SMT_OTHER_LEAF`, `S_SMT_SPLIT`, interleaved `S_SMT_STEP_OLD`/`NEW`).
  - Monotonic phase separation (`CM_STARTED`: all SMT ops precede all CM appends;
    `IS_MATURED_CM`: all tx-output CM appends precede all matured coinbase/treasury CM
    appends).
  - **Lockstep running commitment accumulator (`S_CM_ACC`)**: every `CUR_NEW` appended
    to `CommitmentTree` is folded (`DomainTag::BLOCK_STATE`, len 12) into `TX_CM_ACC`
    (equated on the last row to `TX_CM_TARGET` = `TxAggStatement.commitments_root`) or
    `MATURED_CM_ACC` (equated on the last row to `pubs[48..54]` =
    `matured_commitments_hash`).
  - Depth-32 `CommitmentTree` sequential appends with `EMPTY_CUR` subtree chain and
    non-wrapping `POS_SHIFT` (`NEXT_POS_SHIFT == 0` at level 31).
  - 60-bit monetary range checks, supply/treasury/coinbase conservation, and exact 10%
    floor treasury split (`row 9 + row 10 == 9`, bits `4..60 == 0`).
- **Internal Soundness Harness (`crates/mozaga-zk-recursion/src/soundness.rs`)**:
  - Symbolic compilation via `get_symbolic_constraints`: asserts degree `≤ 3`, all **809
    columns** constrained (0 dead columns), and all **54 public values** referenced (0
    unbound public values).
  - Confirms all **12 FSM states** are visited (including both tx-output and matured CM
    appends) and active-row perturbations are rejected.
  - **26 targeted semantic adversarial forgeries** (18 FSM/SMT/CM/monetary attacks +
    8 attacks targeting `S_NF_ACC` skip/substitution, `S_CM_ACC` leaf substitution,
    `TX_NF_TARGET`/`TX_CM_TARGET` forgery, `total_fees` divergence, foreign `vk_hash`,
    `IS_MATURED_CM` reversal/smuggling, duplicate nullifiers in `TxAggProof`, plus
    real STARK verification rejection).
- `merge_air.rs` (`TxAggProof`) & `chain_air.rs` (`ChainProof`): proof-carrying
  transaction aggregation (using the exact same `accumulate_nullifiers` and
  `accumulate_commitments` accumulators and rejecting cross-tx duplicate nullifiers)
  and header-anchored state chain proofs with carry-checked 128-bit cumulative PoW
  work.

### 3.1 Remediated In-Circuit Boundary (`BlockStateAir` ↔ `TxAggStatement`)

> **REMEDIATED IN-CIRCUIT (`MZ4-BLOCK-STATE-FSM-V3`):** The previously documented
> `BlockStateAir ↔ TxAggStatement` batch-binding gap has been closed directly inside
> `BlockStateAir::eval` (`crates/mozaga-zk-recursion/src/smt_air.rs`):
>
> 1. Reserved header rows `0..6` reconstruct `TxAggStatement::digest()` in-circuit
>    with pinned `canonical_tx_agg_vk_hash()`, equating row 5 output to
>    `pubs[24..30]` (`tx_agg_statement_hash`) and binding `pubs[39]` (`total_fees`),
>    `TX_NF_TARGET`, and `TX_CM_TARGET`.
> 2. Every nullifier inserted into the SMT passes through lockstep `S_NF_ACC`, forcing
>    `NF_ACC == TX_NF_TARGET == TxAggStatement.nullifiers_root` on the final row.
> 3. Every commitment appended to `CommitmentTree` passes through lockstep `S_CM_ACC`
>    with monotonic `IS_MATURED_CM`, forcing
>    `TX_CM_ACC == TX_CM_TARGET == TxAggStatement.commitments_root` and
>    `MATURED_CM_ACC == pubs[48..54] == matured_commitments_hash`.
>
> **Remaining stateless-validation prerequisite (external verifier check):** Before
> activating purely stateless block validation without full transaction bodies, the
> stateless verifier must verify `TxAggProof` (whose digest equals
> `statement.tx_agg_statement_hash`) alongside `BlockStateProof` and validate
> `matured_commitments_hash` against the deterministic `COINBASE_MATURITY` queue.

## 4. Requested External Audit Deliverables

1. Review of `armored-poseidon/` implementation, `RC-V2` transcript generation, zero-opposite-pair
   `M_I` cryptanalytic properties, and the 91 Lean 4.16.0 proofs in `armored-poseidon/formal/`.
2. Review of `SpendAir` (`crates/mozaga-zk`) and its trusted soundness checkers
   (`program.rs`, `families.rs`, `coverage.rs`, `wiring.rs`, `adversary.rs`, `export.rs`).
3. Review of `BlockStateAir` (including the §3.1 in-circuit `TxAggStatement` digest
   and `S_NF_ACC`/`S_CM_ACC` batch accumulators), `TxAggProof`, and `ChainProof`
   (`crates/mozaga-zk-recursion`).
4. Review of Plonky3 (`p3-*` 0.9.0-rc.2) at the exact locked revision — especially
   `p3-uni-stark`, `p3-fri`, `p3-merkle-tree`, `p3-challenger`, `p3-goldilocks`, and
   total non-panicking proof decoding up to `MAX_PROOF_BYTES` — or migration to an
   audited Plonky3 release.

### 4.1 Freeze rule

After the external audit tag, any change to `armored-poseidon/src/`, `crates/mozaga-zk/src/{air,schedule,trace,config}.rs`, or `crates/mozaga-zk-recursion/src/{smt_air,merge_air,chain_air,config}.rs` requires:
1. Green `cargo test --release -p mozaga-zk --lib --features soundness`,
2. Green `cargo test --release -p mozaga-zk-recursion --lib`,
3. Green Lean 4.16.0 verification (`-DwarningAsError=true`) on all 5 files in `armored-poseidon/formal/`,
4. Regenerated & committed `crates/mozaga-zk/formal/`, and
5. An entry in `docs/PRE_PRODUCTION_REVERTS.md` documenting whether external auditors re-reviewed it.

## 5. Note encryption (`crates/mozaga-crypto`)

- `note_kem.rs`, `kem.rs`: ML-KEM-1024 (`ml-kem` 0.3.4) plus Classic McEliece 460896
  (`classic-mceliece-rust` 3.1.0, unaudited) and the §6.3 combiner: IND-CCA if either
  KEM holds, binding of both ciphertexts and the output commitments, and the view tag
  leaking nothing beyond the ML-KEM ciphertext.
- Deterministic McEliece key generation from the wallet seed (ChaCha20 RNG): KAT match
  and non-reuse of RNG state.
- Key cards (`crates/mozaga-wallet/src/keys.rs`, PROTOCOL_V2 §3.1): per-card key
  derivation, `h_card` binding, `MZGCARD1` conversion, and multi-card scanning.
- Constant-time decapsulation and zeroization of secret keys and shared secrets.
- `aead.rs`: fixed-nonce AES-256-GCM one-time key uniqueness across all code paths.

## 6. History window and fraud proofs (protocol 6)

- `crates/mozaga-storage/src/chain.rs`: `accept_compact_block`, deep-reorg refusal,
  `reject_by_evidence`, bounded evidence store, compact-block disconnect on reorg.
- `crates/mozaga-primitives/src/tx.rs`: `merkle_path` / `merkle_verify` against the
  count-committing `tx_root`.
- `crates/mozaga-p2p/src/network/sync.rs`: header-first sync, compact window boundary,
  multi-peer agreement (`vouch`), eclipse resistance below `MIN_CHAIN_WORK`.
- `crates/mozaga-node/src/lib.rs`, `on_evidence`: evidence DoS / eviction resistance.

## 7. Lower risk, still in scope

- Zaga proof of work against frozen vectors (`testdata/vectors/zaga.json`).
- P2P handshake (`crates/mozaga-p2p/src/handshake.rs`): hybrid X25519 + ML-KEM-1024 +
  FrodoKEM-976, composite ML-DSA-87 + SLH-DSA identity.
- Wallet keystore (Argon2id, AES-256-GCM) and encrypted wallet state.
