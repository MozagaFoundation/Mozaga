# Mozaga v2 Protocol Specification

Status: draft for testnet. Normative unless marked *informative*.
Implementation: the Rust workspace in this repository.

Mozaga v2 is a linear proof-of-work chain with a single shielded pool. Every output is a
hidden note commitment; every spend reveals only a nullifier and a zero-knowledge proof
that it spends *some* note in the whole commitment tree (full-chain anonymity set, unlike
Monero's 16-member rings). All cryptography is hash-based or lattice-based and aligned with
NSA CNSA 2.0. There are no accounts, no transparent balances, no identity layer, no
governance and no settlement blocks.

## 1. Threat model

The adversary:

- controls a minority of hash power and any number of network peers (Sybil);
- records all traffic and the full chain forever, and later obtains a cryptographically
  relevant quantum computer (harvest-now-decrypt-later);
- may break *one* of the two problems used for note encryption (module lattices in
  ML-KEM, or binary Goppa codes in Classic McEliece) but not both;
- cannot break SHA-2/SHA-3/Keccak or Hardened Armored Poseidon at the stated security levels.

Goals:

| Property | Mechanism | Quantum status |
|---|---|---|
| No inflation, no double spend | Transparent STARK over Hardened Armored Poseidon (Goldilocks) with proven Johnson-bound soundness (zero PoW grinding); nullifier set | Secure (algebraic sponge + FRI assumptions) |
| Sender anonymity | Full-chain membership proof; nullifier is a PRF of a secret key | Secure (statistical ZK + PRF) |
| Recipient anonymity | Notes encrypted to the payee's key card with ML-KEM-1024 + Classic McEliece 460896; addresses hold only a digest of the card's keys | Secure against anyone without the paid card; against holders of that card, needs *both* KEMs |
| Amount and note privacy | Same combined KEM | Secure if *either* KEM holds |
| Unlinkable change | All outputs use the same format; change is sealed under a key from the sender's seed | Secure (hash and AES-256) |
| Spend authority | Knowledge of `ask` proven in-circuit; no signatures on transactions | Secure (hash preimage) |
| Node identity | Composite ML-DSA-87 + SLH-DSA-SHAKE-192f | Secure if either holds |
| Release integrity | LMS (SP 800-208) + SLH-DSA-SHAKE-256s | Secure (hash-based) |

Recipient detection and note confidentiality fail differently. Each KEM's ciphertext is a
deterministic function of the encapsulation randomness and the recipient's public key, so
an attacker who breaks *either* KEM and holds a key card can test exactly which
transactions pay that card; the view tag (§6.3) leaks nothing the ciphertext does not.
Only holders of that card can run the test: an address carries a digest of the card's keys,
not the keys (§3). A wallet can issue up to 20 key cards with independent keys (§3.1), so
the holder of one card learns nothing about payments to the others. Amounts, `r`, which
output is the payee's, later spends and the sender stay confidential unless *both* KEMs
fall; then a card holder can also decrypt the notes sent to that card. Spends remain
unlinkable and supply remains sound in every case, because those depend only on hashes.
Change notes need no KEM, so their confidentiality rests on SHA3 and AES-256 alone.

Nodes verify every proof in the last `HISTORY_WINDOW` blocks. Older history is accepted
without its proofs, on the assumption that no invalid block stays buried under the heaviest
proof-of-work chain for that long (§7.7).

Out of scope: wallet malware, network-level timing analysis beyond Dandelion++ and Tor/I2P,
and side channels on the miner's own machine.

## 2. Notation and encodings

- `||` concatenation; `LE64(x)` 8-byte little-endian; `BE64(x)` big-endian.
- Integers on the wire are little-endian unless stated.
- `H48(tag, elems)` is the **Hardened Armored Poseidon** SAFE capacity-6 sponge
  (`armored-poseidon/`, `t = 12, r = 6, c = 6, d = 6` over Goldilocks
  `p = 2^64 − 2^32 + 1`, S-box `x^7`, `R_F = 12`, `R_P = 56`, 68 rounds total; see
  `docs/whitepaper/armored-poseidon.pdf`). This is the *only* hash used inside the spend
  and state-transition circuits. Every output is 6 canonical Goldilocks field elements
  encoded as 48 little-endian bytes (`each limb < p`). Arbitrary 32-byte secrets
  (`ask`, `nk`, `r`) pack injectively into 5 field elements as 56-bit little-endian chunks
  (`bytes32_to_fields`).
- `SHA384(m)` is used for out-of-circuit digests (block hash, transaction id, Merkle roots
  of block contents, Nullifier SMT). `SHAKE256` is used for wallet KDFs, Zaga, and `RC-V2`
  round-constant generation.
- Values are `u64` atomic units: `1 EXO = 10^8` units. A note value MUST be `< 2^60`.

### 2.1 Domain tags (8 bytes, ASCII, right-padded with zero bytes)

Each 8-byte `DomainTag` is bound injectively into capacity lanes 6–7 (`lo`, `hi` u32 LE)
alongside `mode` (lane 8) and `len_hint` (lane 9):

| Tag | Use |
|---|---|
| `MZ4-AK` | `ak = H48(tag, ask)` (5 field elements, 1 perm) |
| `MZ4-PK` | `pk = H48(tag, ak, nk)` (11 field elements, 2 perms) |
| `MZ4-NI` | note `inner = H48(tag, pk, r)` (11 field elements, 2 perms) |
| `MZ4-CM` | note commitment (11 field elements, 2 perms) |
| `MZ4-NF` | nullifier (9 field elements, 2 perms; truncated to 3 limbs / 24 B) |
| `MZ4-ND` | commitment-tree internal node (12 field elements, 2 perms) |
| `MZ4-CB` | coinbase nullifier seed (2 field elements, 1 perm; truncated to 24 B) |
| `MZ4-TR` | treasury claim nullifier seed (2 field elements, 1 perm; truncated to 24 B) |
| `MZ4-BIND` | transaction proof binding digest (56-bit byte sponge mode) |

## 3. Keys and addresses

A wallet holds a 32-byte master seed `s` (protected at rest by Argon2id + AES-256-GCM,
§10). All keys derive deterministically from `s` with
`KDF(label) = SHAKE256("MOZAGA-V2-KEY" || LE64(|label|) || label || s)`.

Wallet-wide keys:

| Key | Size | Derivation | Role |
|---|---|---|---|
| `k_change` | 32 B | `KDF("change-note")[0..32]` | seals the wallet's own change notes |
| `r_treasury` | 32 B | `KDF("treasury-r")[0..32]` | `r` of treasury claim notes (§7.6), used only by the treasury wallet |

Per key card `i` (`0 <= i < 20`, §3.1), with `L_i(x) = x` for `i = 0` and
`L_i(x) = "card-" || decimal(i) || "/" || x` otherwise:

| Key | Size | Derivation | Role |
|---|---|---|---|
| `ask` | 32 B | `KDF(L_i("ask"))[0..32]` | spend authority (never leaves the wallet) |
| `nk` | 32 B | `KDF(L_i("nk"))[0..32]` | nullifier key (viewing) |
| `ak` | 48 B | `H48("MZ4-AK", ask)` | public spend validating key |
| `pk` | 48 B | `H48("MZ4-PK", ak, nk)` | payment key inside notes |
| ML-KEM-1024 `(ek, dk)` | 1568 / 3168 B | `KeyGen_internal(d, z)` with `d || z = KDF(L_i("ml-kem-1024"))[0..64]` | note encryption |
| Classic McEliece 460896 `(pk, sk)` | 524160 / 13608 B | `KeyGen` driven by a ChaCha20 RNG seeded with `KDF(L_i("classic-mceliece-460896"))[0..32]` | note encryption |

Card 0 therefore has the keys a single-card wallet always had.

- **Full viewing key** of a card = `(ak, nk, dk_mlkem, sk_mce)` plus the wallet's
  `k_change`: detects incoming notes, change and spends, cannot spend.
- **Address** of a card = `(pk, h_card)` with
  `h_card = SHA3-384("MZ2-KEYCARD-V2" || ek_mlkem || pk_mce)`, 101 bytes. The text form
  (139 characters) is `mzg4` + base64url(no padding) of
  `version(1) = 3 || pk || h_card || SHA384(...)[0..4]`.
  The **address fingerprint** `SHA384(address bytes)[0..20]` (shown as 40 hex digits)
  identifies an address for humans; it cannot be used to pay.
- **Key card** = `"MZGCARD2" || address bytes || ek_mlkem || pk_mce` (525,837 bytes).
  Paying an address needs both KEM keys, so the payee hands its card to each payer once,
  off-chain. Wallets accept a card only if its keys hash to the address's `h_card`, store
  imported cards in the encrypted wallet state, and refuse to pay an address whose card
  they lack. A card holds only public keys.
- Earlier formats: `mzg3` addresses (version 2, `pk || ek || h_mce`) are refused with a
  request for a new card. `MZGCARD1` cards (`"MZGCARD1" || version 2 address || pk_mce`,
  `h_mce = SHA3-384("MZ2-MCE-KEYCARD" || pk_mce)`) hold the same keys and are converted.

### 3.1 Key cards

A wallet issues key cards in order, up to 20, and gives each a local label (for example
`family`, `friends`, `business`, `untrustworthy`); the payee hands each group of payers its
own card. Cards share nothing public: two holders comparing different cards cannot tell they
belong to one wallet, and on-chain a payment to any card looks the same. Labels live only in
the encrypted wallet state, never in a card.

- Scanning tries every issued card's ML-KEM key on each transaction (§6.3), so its cost
  grows linearly with the number of cards.
- A transaction may spend notes of several cards: each input proves its own card's `ask`
  and `nk` (§5). Change, merges and treasury claims go to card 0.
- Which cards were handed out is not recoverable from the seed. A wallet restored from its
  seed issues and scans all 20 cards, unnamed.

## 4. Notes, commitments, nullifiers

A note is `(pk, v, r)` at a position `(seed, j)`, where `v < 2^60`, `r` is 32 random
bytes, `seed` is 24 bytes and `j < 2^16`.

```
inner = H48("MZ4-NI", [pk_0..5, r_0..4])                          (11 field elems -> 2 perms)
cm    = H48("MZ4-CM", [inner_0..5, v, seed_0..2, j])              (11 field elems -> 2 perms)
nf    = H48("MZ4-NF", [nk_0..4, seed_0..2, j])[0..24]             (9 field elems  -> 2 perms)
```

Nullifiers are 24 bytes (3 canonical Goldilocks limbs). A collision between two notes'
nullifiers needs about 2^96 work and only harms the colliding owner (the second note looks
spent); finding a victim's nullifier needs a 192-bit preimage, and a nullifier is public
only once spent. Consensus boundaries strictly reject non-canonical (`>= p`) 64-bit limbs
in commitments, anchors, and nullifiers.

`(seed, j)` uniqueness is enforced by construction, which prevents duplicate nullifiers
("faerie gold"):

- transfer output `j` of a transaction whose first nullifier is `nf_0`: `seed = nf_0`
  (enforced inside the circuit);
- coinbase output of height `h`: `seed = H48("MZ4-CB", [chain_id, h])[0..24]`,
  `j = 0` (enforced by consensus, §7.6);
- treasury claim note of height `h`: `seed = H48("MZ4-TR", [chain_id, h])[0..24]`,
  `j = 0` (enforced by consensus, §7.6).

Every commitment in the tree therefore has a distinct `(seed, j)` and every note exactly
one valid nullifier. `inner` hides `pk` behind the 256-bit random `r`, so it can be
published (coinbase) without revealing the recipient.

### 4.1 Commitment tree

Binary Merkle tree of depth 32 (2^32 leaves). Leaves are commitments `cm`. The empty
leaf is 48 zero bytes. Internal node: `H48("MZ4-ND", [left_0..5, right_0..5])`. Empty-subtree
roots are `E_0 = 0^48`, `E_{i+1} = node(E_i, E_i)`.

Insertion order per block is: transaction outputs in block order, then the coinbase
commitment of block `h - COINBASE_MATURITY`, then that block's treasury claim commitment
if it has one (delayed insertion implements coinbase maturity without revealing which
note is spent).

A transaction's `anchor` MUST equal the tree root after one of the last
`ANCHOR_WINDOW = 100` blocks (the parent block included).

### 4.2 Nullifier set

Consensus keeps the set of all revealed nullifiers. Each header commits to it with a sparse
Merkle tree (SMT) root keyed by the 192-bit nullifiers themselves (they are hash outputs),
using compressed single-leaf subtrees:

```
leaf(nf)      = SHA384("MZ2-SMT-LEAF" || nf)
node(l, r)    = SHA384("MZ2-SMT-NODE" || l || r)        (empty subtree = 0^48)
```

A subtree holding exactly one key is represented by that key's leaf hash at the subtree's
position. The root is a deterministic function of the set.

## 5. Spend circuit (STARK)

### 5.1 Statement

For a transaction with `n_in ∈ {1,2,3,4}` inputs and `n_out ∈ {1,2}` outputs, public
inputs are `anchor`, `nf_1..nf_n_in`, `cm_out_1..cm_out_n_out`, `balance` (a field element)
and a 48-byte `binding` digest. The prover knows, for each input `i`,
`(ask_i, nk_i, v_i, seed_i, j_i, r_i, path_i)`, and for each output `j`, `(pk_j, v_j, r_j)`,
such that:

1. `ak_i = H48(MZ4-AK, ask_i)`, `pk_i = H48(MZ4-PK, ak_i, nk_i)`;
2. `inner_i = H48(MZ4-NI, pk_i, r_i)`,
   `cm_i = H48(MZ4-CM, inner_i, v_i, seed_i, j_i)` and `path_i` authenticates
   `cm_i` to `anchor` (32 levels);
3. `nf_i = H48(MZ4-NF, nk_i, seed_i, j_i)[0..24]`;
4. `cm_out_j = H48(MZ4-CM, H48(MZ4-NI, pk_j, r_j), v_j, nf_1, j)`;
5. every `v < 2^60`, and `Σ v_in − Σ v_out = balance` over the Goldilocks field. The
   integer sum cannot wrap: `|Σ| < 2^62 < p`.

`balance = fee` (the verifier checks `fee < 2^60` outside the circuit).

There is no coinbase circuit. A coinbase publishes `inner`, and consensus recomputes its
commitment from the public amount and height (§7.6), which proves the same thing a proof
would (the note carries exactly the consensus amount at a unique position) for 48 bytes
instead of about 431 KB. The miner's address stays hidden behind `r`.

`binding = ArmoredPoseidonBytes("MZ4-BIND", LE64(chain_id) || tx_bytes_without_proof)`. It
is an unconstrained public input. Plonky3 absorbs public inputs into the Fiat-Shamir
transcript, so the proof is valid only for these exact ciphertexts, fee and chain.

### 5.2 Arithmetization (informative summary of `mozaga-zk`)

- Field: Goldilocks `p = 2^64 − 2^32 + 1`. Challenge field: degree-5 binomial extension
  (319 bits).
- One trace row per Armored Poseidon permutation in 412 columns
  (`armored-poseidon/src/air/perm_air.rs`): 12 input state lanes plus 68 rounds
  (`R_F = 12, R_P = 56`) of intermediate cubic S-box witnesses (`x^7` decomposed via
  degree-3 constraints) and linear post-state outputs, giving 200 cubic S-box constraints
  and 200 linear round constraints. The maximum algebraic constraint degree is **3**.
- Extra *register* columns (**109**; **521 columns total**) hold native Goldilocks
  elements for `ask` (5), `nk` (5), `ak` (6), `pk` (6), `v` (1), 60 boolean range bits
  `VBITS[0..60]` enforcing `0 <= v < 2^60`, `seed` (3), `j` (1), `r` (5), `cur` (6),
  `sib` (6), `dir` (1), `nf_0` (3), and running `bal` (1).
- A **fixed schedule** of **30** periodic columns (period = trace height) assigns every
  opcode (`AK, PK, NI, CM_IN, NF, NODE, CM_OUT`) its SAFE capacity-6 IV (`tag_lo, tag_hi,
  len`), sponge-chaining flag for 2-block opcodes, register load/write flags, balance
  add/subtract flags, and public-value equality rows. Periodic rather than preprocessed
  columns are used because hiding FRI salts every commitment, so a preprocessed commitment
  would not be deterministic. The schedule is a pure function of the shape. Plonky3
  0.9.0-rc.2 does not absorb `periodic_statement()` (`"MZ4-SPEND-SCHED-V5" || n_in ||
  n_out`) into the transcript; the shape is bound instead because the verifier picks the
  AIR, and so the schedule it evaluates, from the statement's `(n_in, n_out)`, requires
  `degree_bits` to match that shape's trace height, and requires exactly that shape's
  public-value count. A proof for one shape verifies under no other
  (`proofs_do_not_verify_under_another_shape`).
- Registers persist across rows unless the schedule raises a load flag (free witness
  value on the next row) or a write flag (next row equals this row's permutation output).
- An input's `v, seed, j, r` load once, on the transition into its `NI`, and hold through
  its `CM_IN` and `NF`, so the nullifier uses the committed `(seed, j)`. `NI` writes
  `inner` into the current-digest register, which `CM_IN` reads and overwrites with `cm`
  (the Merkle leaf). Outputs load `pk, v, r` before their `NI`; `CM_OUT` takes `nf_1`
  from its register and `j` from the schedule.
- Permutation rows per input: 73 (1 for `AK`, 2 each for `PK, NI, CM_IN, NF` and 32
  `NODE`). Per output: 4 (2 each for `NI, CM_OUT`). The 2-in/2-out shape uses 154
  permutation rows (padded to 256); shapes span trace heights **128 / 256 / 512**.

### 5.3 Proof system parameters

Plonky3 0.9 `p3-uni-stark` with hiding FRI (`HidingFriPcs`, zero-knowledge):

| Parameter | Value |
|---|---|
| Merkle commitments | `MerkleTreeHidingMmcs`, Hardened Armored Poseidon (`DomainTag::MMCS_LEAF` / `MMCS_NODE`), **48-byte canonical digests** (192-bit classical / 128-bit quantum collision resistance), 4 Goldilocks salt elements per leaf |
| Fiat–Shamir | `ArmoredPoseidonChallenger` (`TranscriptDomain::SPEND`, duplex rate 6, capacity 6) |
| Challenge field | Goldilocks^5 (319 bits) |
| `log_blowup` | 5 (rate 1/32; AIR degree 3) |
| Queries | **52**, **0-bit query/commit/batch/OOD grinding** (eliminates QROM Grover attack on PoW grinding) |
| FRI folding | arity up to 8, final polynomial length 32 |
| Random codewords | 5 |
| Trace height | `next_pow2(max(perm_rows + 1, 2·(queries + 5·2) + 1))` (128 / 256 / 512 rows) |

Parameters are chosen so that the **proven** soundness reported by
`p3_uni_stark::ProvenSecurity` (Johnson-bound list decoding of FRI plus DEEP-ALI, with
grinding credited only up to the stated bits) is at least 128 bits for every shape.
Conjectured-soundness parameter sets are forbidden. The test
`mozaga-zk::security::tests::every_shape_meets_target` enforces this; §12 records the
values.

Proofs are the serde encoding of Plonky3's `Proof` in `mozaga_zk::codec`: integers are
fixed-width little-endian (`usize` as `u64`), `bool` and the `Option` tag are one byte (0
or 1), an enum variant is its `u32` index, sequences, maps, strings and byte strings
have a `u64` length prefix, and tuples, arrays and structs are their fields in order.
Field elements are their canonical value as 8 little-endian bytes. These are the bytes
bincode 2 produced with `standard()`, little-endian and fixed-width integers, which
encoded proofs until 2026-12; the test `proof_encoding_is_pinned` fixes the hash of a
deterministic proof. The decoder refuses other types, a length prefix longer than the
remaining input, other bool or tag bytes, and trailing bytes. The verifier rejects
proofs whose re-encoding differs from the received bytes, whose `degree_bits` differs
from the shape's, or that exceed `MAX_PROOF_BYTES`.

## 6. Transactions

### 6.1 Wire format (canonical, every length bounded)

```
Transaction {
  version:     u16 = 4
  anchor:      [48]
  nullifiers:  u8 count (1..=4), [24] each
  kem:         NoteKem
  outputs:     u8 count (1..=2), Output each
  fee:         u64                        (< 2^60)
  proof:       u32 length, bytes          (<= MAX_PROOF_BYTES)
}

NoteKem {                                 (1,725 bytes, one per transaction)
  view_tag:    u8
  mlkem_ct:    [1568]
  mce_ct:      [156]
}

Output {                                  (105 bytes)
  cm:          [48]
  aead:        [NOTE_PLAINTEXT_BYTES + 16] (AES-256-GCM)
}

Coinbase {
  version:     u16 = 4
  height:      u64
  amount:      u64
  kem:         NoteKem
  output:      Output
  inner:       [48]
  treasury_claim: u64                     (< 2^60; 1,904 bytes in total)
}
```

A wallet transfer always has two outputs in random order (payee and change, the change
possibly zero), so its bytes without the proof total `1,995 + 24·n_in`.

A transfer's id commits to its body and its proof separately, so a node that no longer
holds the proof can still check the body against `tx_root`:

```
body_hash  = SHA384("MZ2-TX-BODY" || canonical bytes without the proof)
proof_hash = SHA384("MZ2-TX-PROOF" || proof)
txid       = SHA384("MZ2-TXID" || body_hash || proof_hash || LE64(proof_len))
```

`proof_len` is the proof's byte length. Committing it in the txid fixes the weight of a
compact transaction (§7.7), so a peer cannot alter `proof_len` in a compact block without
changing `tx_root`. (This is a consensus change from earlier testnet builds, whose txids
did not commit the length; the testnet is reset with it.)

A coinbase has no proof: `txid = SHA384("MZ2-TXID" || canonical bytes)`. Decoding rejects trailing bytes,
non-canonical counts and oversize fields before any allocation proportional to untrusted
lengths.

### 6.2 Note plaintext

`NOTE_PLAINTEXT_BYTES = 1 + 8 + 32`: `version(1) = 2 || LE64(v) || r`. There is no memo.
`(seed, j)` is not transmitted, because the recipient knows it from the transaction
(`nf_1` and the output's position) or from the coinbase height.

### 6.3 Note encryption

One encapsulation per transaction, to the payee, with every output commitment as context:

```
(ct1, ss1) = ML-KEM-1024.Encaps(ek)
(ct2, ss2) = Classic-McEliece-460896.Encaps(pk_mce)
ctx        = cm_0 || ... || cm_{n-1}
k          = SHA3-384("MZ2-NOTE-KEM-COMBINE" || ss1 || ss2 || SHA3-384(ct1) || SHA3-384(ct2)
                      || LE64(|ctx|) || ctx)[0..32]
view_tag   = SHA3-384("MZ2-NOTE-VIEWTAG" || ss1)[0]
```

The payee's output is `aead = AES-256-GCM(k, nonce = 0^12, ad = cm, plaintext)`. The change
output uses `k' = SHA3-384("MZ2-CHANGE-NOTE" || k_change || nf_1 || cm)[0..32]` instead,
which only the sender can derive. A coinbase encapsulates to the miner with `ctx = cm`.

Every key seals exactly one note (fresh encapsulation, or unique `(nf_1, cm)`), so a fixed
nonce is safe. The combiner binds both ciphertexts (X-Wing/"KEM combiner" style), so it is
IND-CCA secure if either KEM is.

Scanning cost per transaction: one ML-KEM decapsulation plus a hash per issued key card
(§3.1). Only on a view-tag match (probability 1/256 per card for foreign transactions) does
the wallet run that card's McEliece decapsulation and the AEAD; a match is confirmed only
when a note opens, so every matching card is tried. Change is found by trying `k'` on
transactions that spend the wallet's own notes.

The view tag only saves work. It leaks nothing beyond `ct1`: ML-KEM encapsulation is
deterministic given its randomness and `ek`, so an attacker who can break ML-KEM and holds
the card can test `ct1` against `ek` exactly, tag or not (§1).

### 6.4 Validity (in this order, cheapest first)

1. canonical decoding, size limits, `version == 4`;
2. `fee < 2^60`; no duplicate nullifiers within the transaction;
3. `anchor` within the last `ANCHOR_WINDOW` roots;
4. no nullifier already in the chain's nullifier set (or the mempool, for relay);
5. STARK verification against the verifier key for shape `(n_in, n_out)` with public inputs
   from §5.1.

## 7. Blocks and consensus

### 7.1 Header

```
Header {
  version:          u16 = 2
  height:           u64
  parent:           [48]
  timestamp:        u64        (unix seconds)
  difficulty:       u16 len + big-endian bytes (<= 64 bytes, minimal)
  total_work:       u16 len + big-endian bytes (<= 512 bytes, minimal)
  tx_root:          [48]       binary SHA-384 Merkle root of txids (coinbase first)
  commitment_root:  [48]       commitment-tree root after this block
  nullifier_root:   [48]       nullifier SMT root after this block
  block_weight:     u64
  nonce:            u64
}
block_hash = SHA384("MZ2-HEADER" || canonical header bytes)
```

`tx_root` hashes leaves as `SHA384("MZ2-TXROOT-LEAF" || txid)` and nodes as
`SHA384("MZ2-TXROOT-NODE" || l || r)`; an odd node is paired with itself. The final value
is `SHA384("MZ2-TXROOT" || LE64(count) || top)`. Committing the count rules out
CVE-2012-2459-style malleation, where duplicating the last transaction keeps the root.
(All `SHA384("TAG" || …)` here are `tagged_sha384`: LE64 length-prefixed parts.)

The genesis state is the empty commitment tree, the empty nullifier set, and
`tx_root = SHA384("MZ2-TXROOT-EMPTY" || LE64(0))`. The genesis block has no coinbase.

### 7.2 Proof of work: Zaga

Zaga is a memory-hard function, verified bit for bit against the frozen known-answer
vectors in `testdata/vectors/zaga.json`. Production parameters: 256 MiB
cache, 1 GiB dataset, 2 MiB scratchpad, 3 cache rounds, 64 dataset parents, 4096 VM rounds.

- Mining input = canonical header bytes *without* the nonce, prefixed by
  `"ZAGA-BLOCK-V2"`. The nonce is Zaga's separate 64-bit input.
- Seed for height `n >= 1`: `epoch = (n−1)/2048`, `epochStart = epoch·2048 + 1`,
  `source = max(epochStart − 64, 0)`;
  `seed = SHA3-512("ZAGA-SEED-V1" || BE64(epoch) || BE64(len(chainIdBE)) || chainIdBE || hash(source))`,
  where `chainIdBE` is the minimal big-endian encoding of the chain id.
- Valid iff `digest` (512-bit little-endian integer) `<= floor((2^512 − 1)/difficulty)`.

### 7.3 Difficulty and fork choice

Symmetric exponential adjustment from block timestamps, with `TARGET_BLOCK_TIME = 60 s`,
`DECAY_HALF_LIFE = 600 s`, `MAX_UPWARD_FACTOR = 16`, 64-bit fixed point and the minimum
difficulty set at genesis. `total_work = parent.total_work + floor(2^512 / (target + 1))`
with `target = floor((2^512 − 1)/difficulty)` (genesis has
`total_work = 0`). The canonical chain is the valid chain with the greatest `total_work`;
ties keep the first one seen. A node does not reorganize more than 29 blocks deep
without its operator (§7.7).

Timestamp rules: `timestamp > parent.timestamp`;
`timestamp > median(last 11 timestamps)`; `timestamp <= now + FUTURE_DRIFT (60 s)`.

### 7.4 Emission (smooth decline into a 2% tail)

`S` is the supply: the sum of every block reward so far (fees move existing coins and
are not counted twice). The reward of block `h`, in atomic units with 128-bit
intermediates and integer division:

```
full(S)      = max((CAP − S) / DECAY_BLOCKS, S · TAIL_RATE_BPS / (10,000 · BLOCKS_PER_YEAR))
reward(S, h) = full(S) · h / RAMP_BLOCKS     if h < RAMP_BLOCKS
             = full(S)                       otherwise

CAP = 250,000,000 EXO, DECAY_BLOCKS = 6,250,000, TAIL_RATE_BPS = 198,
BLOCKS_PER_YEAR = 525,960, RAMP_BLOCKS = 20,160 (devnet: 0)
```

The first term pays 40 EXO per block at launch and declines smoothly (no halvings);
the second takes over at `S ≈ 202.4M EXO`, about 20 years in, and pays 1.98% of the
supply per year, which compounds per block to 2.00%. Both terms are continuous in `S`,
so the reward never jumps. The ramp grows rewards linearly over the first two weeks so
that early miners on little hash power do not take a large share of the supply. Nothing
is burned.

### 7.5 Block limits

- `weight(tx) = canonical byte length`. `block_weight = Σ weight(tx) + weight(coinbase)`.
- A block is invalid with more than `MAX_BLOCK_TXS = 60` transactions or
  `block_weight > MAX_BLOCK_WEIGHT = 48 MiB`. That is at most 1 transaction per second:
  even the smallest transfer (about 0.86 MB) fits only 58 times.

The limits are fixed: there is no median, no growth and no reward penalty. Which
transactions enter a full block is decided by fees alone (§8, relay policy).

### 7.6 Coinbase and treasury

The reward plus the block's fees is split: `treasury = (reward + fees) · TREASURY_BPS /
10,000` (rounded down, `TREASURY_BPS = 1000`, i.e. 10%) and the coinbase pays the miner
the rest. The treasury share is not a note: it accrues in the consensus counter
`treasury_unclaimed`.

The coinbase of block `h` is valid iff `coinbase.height == h`,
`coinbase.amount == reward + fees − treasury`, and

```
output.cm == H48("MZ2-CM" || inner || LE64(amount) || seed_h || LE64(0)),
seed_h = H48("MZ2-CB" || LE64(chain_id) || LE64(h))[0..24].
```

No proof is attached. A miner can only choose `inner`: a value that is not
`H48(MZ2-NI || pk || r)` for a key it holds makes its own reward unspendable, and the
amount and position are fixed by consensus. Miners MUST draw `r` from the operating
system's CSPRNG, because `inner` is public and `r` alone hides the paid address. Its
commitment enters the tree `COINBASE_MATURITY` blocks later (§4.1).

**Treasury claims.** If `h >= last_claim_height + CLAIM_INTERVAL`, `coinbase.treasury_claim`
MUST be exactly the claimable amount `min(treasury_unclaimed, 2^60 − 1)`; otherwise it
MUST be 0 (`last_claim_height` starts at 0; `CLAIM_INTERVAL = 7200` blocks, about 5
days; devnet 8). A block that leaves out a due claim is invalid. A claim creates one note

```
claim_cm = H48("MZ2-CM" || TREASURY_INNER || LE64(treasury_claim) || seed_tr || LE64(0)),
seed_tr  = H48("MZ2-TR" || LE64(chain_id) || LE64(h))[0..24],
```

which matures with the block's coinbase and is inserted right after it (§4.1).
`TREASURY_INNER = H48("MZ2-NI" || pk || r_treasury)` of the treasury wallet is a chain
parameter; the wallet holding that seed recognizes and spends the note like any other.
The claim is subtracted from `treasury_unclaimed`, added to `treasury_claimed`, and
`last_claim_height` becomes `h`. The unspent notes, the immature coinbase and claim
values and `treasury_unclaimed` therefore always add up to `S`.

Claims are automatic: nobody requests them and no miner can withhold one. Every
`CLAIM_INTERVAL` blocks the next block pays the whole balance to `TREASURY_INNER`, so the
treasury waits at most `CLAIM_INTERVAL + COINBASE_MATURITY` blocks for its funds.

### 7.7 History window, checkpoints and fraud proofs

`HISTORY_WINDOW = 20,000` blocks (about 14 days). Every node keeps the last
`HISTORY_WINDOW` main-chain blocks in full and older ones in compact form. There is no
archive mode: proofs older than the window are kept by no node.

```
CompactBlock {
  header:      Header
  coinbase:    Coinbase
  txs:         u32 count (<= MAX_BLOCK_TXS), CompactTx each
}
CompactTx {
  body:        Transaction with an empty proof (proof length 0)
  proof_hash:  [48]
  proof_len:   u32                        (<= MAX_PROOF_BYTES)
}
```

From a compact block a node recomputes every txid (§6.1) and so `tx_root`, the block
weight (`|body| + proof_len`), the fees, the coinbase amount, the commitment tree and the
nullifier set, and checks them against the header. Everything except proof verification
is checked.

Rules (node policy, not block validity):

- **Reorganizations deeper than `MAX_REORG_DEPTH = 29` blocks wait for the operator.**
  A heavier branch that would disconnect more than 29 main-chain blocks (about 29
  minutes) is stored, headers and bodies, but not connected. The node stays on its
  chain and keeps mining, does not count itself as syncing, does not sync from or ask
  as witnesses the peers on that branch, and raises an alert (`chain_alerts`, §9). If
  the rest of the network follows that branch, the operator switches with
  `chain_select` (§9). The node then follows only chains through the selected block,
  persisted across restarts, and connects them at any depth up to the window.
- **Reorganizations deeper than the window are impossible.** A branch that forks more
  than `HISTORY_WINDOW` blocks below the tip is stored but never connected, even when
  selected, because the blocks it would disconnect have no proofs left. The same applies
  to a branch that forks below `pruned_below` (the first height that still has its
  proofs): the blocks it would disconnect could never be reconnected, so right after
  compact sync a cheap sibling of the last compact block cannot trap the node on a fork.
  Switching to such a chain means resyncing into an empty data directory with
  `--select-chain` (below).
- **New nodes choose between deep forks.** A syncing node downloads the headers of its
  sync peer and of up to 8 other peers before any body, and again every 60 s while it
  downloads bodies. A node with only genesis first waits up to 30 s for
  `max(fixed peers, min(outbound slots, 3))` connected peers. Two chains conflict if
  each runs more than `MAX_REORG_DEPTH` blocks past their fork, the lighter has at least
  a quarter of the heavier's work since the fork, and the node's own chain has not
  passed the fork by more than `MAX_REORG_DEPTH` blocks. Then the node syncs neither,
  pauses its miner, lists the chains (`chain_forks`, §9) and alerts until the operator
  selects one: `chain_select`, or at start `--select-chain HASH` (follow only chains
  through that block) or `--auto-select-heaviest` (take the heaviest, pinned at the
  first block after its fork). If the lighter chain has less than a quarter of that
  work, the node syncs only the heavier one, whichever peer it was syncing from.
- **Low-work headers are ignored.** Difficulty is retargeted from the parent, so a
  branch forking deep below the tip with recent timestamps is nearly free to mine. A
  header not yet stored whose `total_work` is below the tip's minus
  `HEADER_WORK_MARGIN = 144` times the tip block's work is ignored, without penalty and
  before its proof of work (or an old epoch's Zaga cache) is computed. Only real work
  lifts a branch above that floor, so a heavier deep fork still reaches the deep-reorg
  alert above: the check that a branch leads back to the main chain walks below the
  window. The floor is off while the main chain is not on the operator's selection, so
  a selected chain that is lighter can still be downloaded.
- **Future headers are ignored.** A header more than `future_drift` ahead of the local
  clock is neither stored nor penalized (clock skew is not misbehaviour); a header
  reply is cut before its first such header.
- **Side-block bodies.** A body is checked against its header's `tx_root` before
  anything is stored; a mismatching copy is dropped and condemns nothing. A side block
  lighter than the tip keeps its body only if it is within `SIDE_BODY_MARGIN = 6` tip
  blocks' work of the tip and carries at least a quarter of the work of the main-chain
  block at its height, or if it leads to a heavier stored header or to an explicitly
  selected branch the node is still switching to. This includes bodies before the pin
  on a lighter selected branch. Otherwise only its header is stored, so cheap side
  blocks cannot fill the disk.
- **A peer's altered copy is not the block.** A compact block that does not match its
  stored header, and any failure of the node's own storage, never marks the block
  invalid; only a block that fails validation itself is condemned.
- **Compact sync.** A node that is behind downloads all headers first (§8). Blocks at
  least `HISTORY_WINDOW` below the last downloaded header are connected in compact form,
  without proofs, if that header's `total_work >= MIN_CHAIN_WORK`; the remaining blocks
  are fetched in full and every proof is verified.
- **Multi-peer agreement.** Before compact sync the node asks up to four other outbound
  peers, in network groups distinct from each other and from the sync peer, for the
  header after the window base. Only a witness whose status puts its tip above the base
  is asked, never one on a chain the node refuses, and it agrees only by returning
  exactly the sync peer's header at base + 1,
  which it cannot make up; an empty reply never counts. When a witness serves a different
  header, the node downloads that witness's headers: if they carry more verified work it
  switches to that chain; otherwise it raises an alert, keeps the lighter claim from
  blocking sync, and does not count the witness. Witnesses that never answer cannot stall
  sync: the node fetches full blocks when its peer still has them, otherwise it waits
  1 hour from the first unconfirmed attempt, then proceeds and raises an alert.
  Checking a disagreeing witness's headers has no overall time limit, because its cost
  grows with the chain (about 36 s per 2,048 headers on 10 cores). The witness is asked
  from 64 hashes spread evenly over the synced chain up to the base, so an honest one
  starts within 1/47 of that chain from where it forks. The check is abandoned after
  10 minutes in which the witness sent nothing besides the node's own blocks and the
  disputed chain, which cost nothing to resend. An abandoned check is not penalized, but
  the witness is not asked again for 1 hour and nothing counts as confirmed in that
  round; a slow honest witness keeps sending headers the node lacks, so it is never cut
  off.
- **Release checkpoints.** `ChainParams.checkpoints` lists reviewed `(height, block hash)`
  pairs, loaded from `crates/mozaga-consensus/checkpoints/{mainnet,testnet}.txt` (one
  `height hash` per line, heights increasing, about every 2,000 blocks). A header at a
  checkpoint height with any other hash fails the context check. Once a checkpoint's
  header is stored, any new header at or below its height is refused too, so a fork
  that branches off before the checkpoint cannot be fed in. History behind the latest
  checkpoint therefore cannot be rewritten whatever the hash power. `MIN_CHAIN_WORK` and the
  checkpoints are set for each release and are empty/zero until launch.
- **Assume-valid.** Below the last checkpoint, header requests end at the next checkpoint
  height. Headers that lead, by parent hash, to a checkpoint in the same reply are fixed
  by that hash, so their proof of work is not checked and no Zaga cache is built for them;
  timestamps, difficulty and total work are still checked. A reply that does not reach a
  checkpoint is checked in full, and a wrong chain fails at the checkpoint hash with
  nothing stored.

Fraud proofs. A node that rejects a block because a transfer's proof fails stores

```
InvalidBlockEvidence {
  header:  Header
  tx:      Transaction                    (with its proof)
  index:   u32                            (leaf position in tx_root; >= 1, the coinbase is leaf 0)
  leaves:  u32                            (<= MAX_BLOCK_TXS + 1)
  path:    u8 count (<= 32), [48] each    (siblings, bottom-up)
}
```

The evidence is valid iff the path proves `tx.txid()` at `index` among `leaves` against
`header.tx_root` (with the count-committing root of §7.1; an odd last node is paired with
itself, so its sibling equals the node) and the proof fails STARK verification for
`tx`'s statement. A receiver checks, cheapest first:

1. Evidence for a block it already stores evidence for is dropped unverified.
2. A block whose parent is unknown or invalid is ignored.
3. A block with a timestamp more than `future_drift` ahead of the local clock is ignored
   without penalty (clock skew is not misbehaviour).
4. The header's context; a failure costs the sender a ban.
5. Relevance: a block not on the main chain must carry at least a quarter of the work of
   the main-chain block at its height (of the tip, above it), and a header not yet stored
   must clear the work floor above. Lighter blocks, which an attacker can produce at an
   old height with a decayed difficulty, are ignored without a proof-of-work check, since
   building an old epoch's Zaga cache takes seconds.
6. Inclusion (`binds`), then the Zaga proof of work (outside the chain lock) when the
   header is not stored, then the STARK proof. Failures cost the sender a ban.

Valid evidence marks the block invalid (descendants and any branch through it are
refused). It is stored even when the block is already refused, if no evidence for it is
held, so that peers which have not refused it yet can be told. The store holds at most 8
and, when full, evicts the proof against the lightest side block (the oldest among
equals); proofs against main-chain blocks are never evicted for side blocks, and a
proof lighter than all stored ones is not stored. Only stored evidence is relayed to
current peers, and the store is sent to every peer on connect, paced so it does not
delay the connection. If the block is on the receiver's main chain, which only happens
after compact sync, the node raises an alert and does not switch chains by itself.

Trust model:

- A new node verifies every proof in the last `HISTORY_WINDOW` blocks.
- Below that, it trusts that no invalid block was buried under the heaviest
  proof-of-work chain; a single honest peer holding the fraud proof reveals one.
- Existing nodes are not moved more than `MAX_REORG_DEPTH` blocks without their
  operator, and never deeper than the window.
- A new node that reaches both an honest and an attacking peer sees both chains and
  waits for its operator, unless the attacking chain carries more than four times the
  honest chain's work since the fork.
- Fooling a new node below the window needs a hash-power majority for 14 days, cutting
  the node off from every honest peer, and a chain that reaches the release's
  `MIN_CHAIN_WORK`. History behind the latest release checkpoint cannot be rewritten at
  all.
- A soundness bug exploited and buried deeper than the window cannot be detected later by
  nodes that never saw the proof, since no node keeps proofs that old.

## 8. Peer-to-peer

- Transport: TCP (optionally through SOCKS5 to Tor/I2P, with random per-connection
  credentials so Tor isolates circuits), `u32` big-endian length-prefixed frames
  (max 16 MiB plaintext), AES-256-GCM with per-direction keys, `counter_nonce` per
  direction and the length prefix as associated data. Replayed, reordered or truncated
  frames fail authentication.
- Handshake (`mozaga-p2p/src/handshake.rs`):
  1. I→R `HelloInit = "MZ2P" ‖ version ‖ chain_id ‖ genesis ‖ x25519_I ‖ ek_I ‖ nonce_I`,
     with `ek_I` an ephemeral ML-KEM-1024 + FrodoKEM-976 key (17,200 bytes).
     The responder drops it if the chain id or genesis differ.
  2. R→I `HelloResp = "MZ2P" ‖ version ‖ x25519_R ‖ Encaps(ek_I, ctx = H("MZ2-P2P-KEM", msg1)) ‖ nonce_R`.
  3. `th = H("MZ2-P2P-HS1", msg1, msg2)`;
     `(k_i2r, k_r2i, session_id) = HKDF-SHA384(salt = th, ikm = X25519 ‖ kem_key, "MZ2-P2P-KEYS")`,
     where `kem_key` is the §3 combiner output over both KEM shares and ciphertexts.
     Non-contributory X25519 shares are rejected.
  4. Encrypted, responder first: `identity_R ‖ Sign_R(th, "MZ2-P2P-AUTH-R")`; then
     `identity_I ‖ Sign_I(th, "MZ2-P2P-AUTH-I")`. Composite identity = ML-DSA-87 *and*
     SLH-DSA-SHAKE-192f, both must verify. The peer id is the identity fingerprint;
     self-connections are detected by id against both long-term identities (clearnet
     and overlay), on outbound and inbound connections alike. An initiator reveals its
     identity only to an authenticated responder.
  Confidentiality holds while any of the three key exchanges holds.
- Identities across networks: outbound connections made through Tor or I2P (or to an
  overlay address) use a fresh ephemeral identity per connection, so they cannot be
  linked to each other or to the node's clearnet identity. A node that advertises an
  overlay address answers overlay connections with a separate long-term key
  (`node-overlay.key`), and only advertises to a peer the address of the network that
  peer reached it through.
- Messages (protocol version 9; `wire.rs`, every list bounded, no trailing bytes):
  `Status{…, pruned_below}, Ping/Pong, GetHeaders{locator ≤ 64, max ≤ 2000}/Headers,
  GetBlockHead/BlockHead{header, coinbase, txids ≤ MAX_BLOCK_TXS},
  GetBlockTxs{hash, indexes: 1..=64 strictly increasing}/BlockTxs{hash, txs} (≤ 12 MiB),
  NotFound, NewBlock{header}, TxStem{tx}, InvTx{txids ≤ 256}, GetTxs{≤ 16}/Txs,
  GetPeers/Peers{≤ 1000}, GetCompactBlocks{from, count 1..=64}/CompactBlocks{≤ 64}
  (≤ 12 MiB, at least one block), InvalidBlockEvidence{evidence}, FeeFilter{fee_per_kib: u64}`.
  Type 22 (protocol 8's treasury claim request) is retired and refused. Each connection
  processes at most 8 fraud proofs; further ones are dropped. Only the first `Status` of
  a connection is accepted; a repeat is penalized. Blocks travel as a head plus requested transactions, so no
  message depends on block size. Fluff-phase relay is announce-then-fetch, because a
  0.9 MB proof pushed to 8 peers would multiply bandwidth by 8. A peer may have at most
  2,048 transactions requested from it and the node at most 50,000 in flight; up to four
  other announcers of each transaction are remembered (outbound first), and a request that
  is not delivered in time, or whose peer disconnects, moves to the next announcer while
  the remaining ones stay remembered, so a chain of withholding announcers cannot make
  the node forget a transaction an honest peer offered.
- Compact-block relay: a `BlockHead` lists every txid. The receiver checks
  `merkle_root([coinbase.txid()] ‖ txids) == header.tx_root` (a mismatch is a ban),
  takes the transactions it already has from its mempool and requests only the missing
  indexes. A served `BlockTxs` is a non-empty prefix of the requested indexes, and every
  transaction must hash to the txid at its slot (a mismatch is a ban). The block is then
  validated in full as usual. Transactions already relayed through the mempool therefore
  cross the network once, not twice.
- Verified-proof cache (node-local, *informative*): a proof that verified on mempool
  admission is remembered under `tagged_sha384` of its full public statement and proof
  bytes (8,192 entries; failures are never cached), so block validation does not verify
  it a second time. Any change to the statement or proof misses the cache. Mempool and
  stem admission verify the STARK proof outside the chain and pool locks (the chain
  checks are repeated under the locks), so a slow proof does not stall other
  admissions, block validation or mining.
- Header-first sync: the node downloads every header of the peer's chain beyond the last
  block they share, checking linkage, context and Zaga proof of work against the stored
  parent, and stores them; a chain lighter than its own costs header budget. Each reply
  (up to 2,000 headers) is context-checked in order, its proofs of work are verified in
  parallel outside the chain lock (the Zaga cache of a new seed epoch is built while the
  previous epoch's headers are checked), and it is stored in one commit, or not at all
  if any header fails. A block whose header is already stored is not checked for proof
  of work again when it connects. Bodies are
  then fetched strictly in order: compact blocks below the window (§7.7), in batches of
  up to 64, each checked against its stored header and each batch stored in one commit
  (if any block fails, the batch is connected block by block so the failing one is
  identified); full blocks above it, with cumulative body weight checked against
  `block_weight` while downloading, in runs of up to 16 blocks (64 MiB) whose proofs are
  verified together into the verified-proof cache before the blocks connect in order. Each block
  pulled from a peer costs one token of a per-peer budget (`header_checks_per_min`,
  default 256); blocks that extend the best chain refund it. Honest sync is therefore
  unthrottled, while cheap side-chain blocks (valid PoW at an old low difficulty) are
  rate-limited per connection.
- History window storage (§7.7): main-chain blocks buried deeper than `HISTORY_WINDOW`
  are replaced by their compact form. The nullifier set and commitment tree are never
  pruned, so the node validates every new block in full and serves
  `chain_compact_blocks` to wallets and `CompactBlocks` to peers for any height.
  `chain_blocks` for an older height returns an error pointing to `chain_compact_blocks`.
  A reorg can disconnect compact blocks (their nullifiers are reverted from the compact
  form), but a branch that needs one reconnected is refused. `Status.pruned_below` is the
  first height that still has its proofs (0 while the chain is shorter than the window).
  A peer's claimed `total_work` only selects whom to ask; pausing mining for a
  heavier chain uses the work of headers actually verified from that peer. At genesis,
  while waiting for peers or checking initial headers, a peer advertising a nonzero
  height makes `chain_info` report `syncing` and `/healthz` unavailable. This reporting
  rule does not pause mining or count the claim as work. Claims cost nothing, so
  the sync peer is chosen in tiers: peers whose verified headers carry more work than
  the node's chain first, then outbound peers (which the node chose), then inbound ones;
  within a tier, one that still serves the next block in full, then the most (verified,
  else claimed) work. An inbound peer claiming a huge chain therefore cannot displace an
  outbound peer before it has shown the headers. Peers on a chain the node refuses
  (§7.7) are never synced from; while the node is off its selected chain, peers on that
  chain are synced from first, even if lighter. A peer whose claimed work does not arrive (no headers, a timeout, or a chain that
  ends below the claim) has its claim lowered to what it delivered, and a peer that
  claims a chain it cannot show at all is penalized. Each peer has at most 4 block
  announcements queued for sync.
  Full blocks are requested only from peers that serve them; a peer whose status was
  stale answers `NotFound`, which is not penalized, and the syncing node moves to another
  peer.
- Reputation: misbehaviour scores (an invalid header, block or undecodable message is an
  immediate ban for 24 h, by peer id and by non-loopback IP). A peer's score is kept for
  10 minutes after it disconnects, so misbehaviour reported after it left (for example a
  late fraud proof check) still bans it, and reconnecting does not reset the score.
  Per-IP (2) and per-/16 (8) inbound limits count connections still in their handshake as
  well as established ones; loopback, where all Tor and I2P inbound traffic arrives, is
  exempt. 64 inbound / 8 outbound slots, and outbound peers in distinct /16 groups
  against eclipse attacks. Inbound handshakes are token-bucket limited (10/s, at most 32
  pending) because the responder signs with SLH-DSA; the per-IP and per-/16 limits are
  checked and a pending-handshake slot is taken before a token is spent, so connections
  turned away for lack of a slot do not drain the bucket. Per-peer message, stem and
  serve-bandwidth budgets apply.
- Discovery: address book persisted as JSON, bounded per network group, filled only
  from outbound peers' `Peers` replies and the listen address an inbound peer gives in
  its first `Status` (one per connection). A full group evicts only an address that never
  connected or failed 10 times; if none, the new address is dropped, so a gossip flood
  cannot push out addresses the node has connected to. Each address records when it
  was last heard of over clearnet and over an anonymous (Tor/I2P) connection, and a
  `Peers` reply lists only addresses heard of over the requester's kind of connection,
  so a peer cannot link a node's clearnet and onion identities by planting an address
  on one side and asking for it on the other. Seeds and operator-added addresses count
  for both. Once a reply fills (250 addresses), it is cached per kind of connection for
  21 to 27 hours, so repeated requests do not reveal when new addresses arrived; a node
  never lists its own advertised address, and never dials it or an address that
  answered with its own identity.
- Dandelion++: per-epoch (10 min) diffuser/relay choice with 10% fluff probability. Two
  outbound stem successors, with every inbound source mapped to one successor for the
  epoch. Local transactions are always stemmed and never fluffed directly: with no stem
  successor available they are held, under the usual embargo, and sent once a successor
  connects, so a node does not announce its own transactions first. A relayed stem
  transaction whose successor's queue is full goes to the other successor, and
  otherwise is held the same way; it is never sent back to the peer it came from, and
  a full queue never makes it fluff early. A stemmed
  transaction is embargoed for 39 s plus an exponential delay, and fluffed locally if not
  seen fluffed by then. Fluff
  announcements trickle per peer with random delays. A stem transaction (received or
  local) is fully checked, proof included, before it is relayed, and is refused if it
  spends a note already spent by a pool transaction or by a stem transaction relayed in
  the last 5 minutes, unless it outbids that spend as a pool replacement would have to
  (higher fee, and a fee rate raised by `replace_bump_percent`). The conflict check and
  the record of the relayed spends happen in one step, so two conflicting transactions
  verified at once are never both stem-relayed. Relayed spends are kept for the full
  5 minutes, independent of the cache of relayed transaction ids; their own cap is
  above what the stem budgets of all peers can produce in that time.
- Fees and relay policy (node-local, not consensus): a transfer pays one fee, which goes
  to the miner and the treasury (§7.6); there is no base fee and nothing is burned.
  The fee rate is `floor(fee · 1024 / weight)` per KiB. The mempool admits transactions
  paying at least `min_fee_per_kib` (default 1,000, `--min-fee-per-kib`); once the pool is
  90% full its effective minimum becomes one above the cheapest pool transaction's rate.
  Miners fill blocks highest rate first.
- Fee filter: a node tells each peer, as `FeeFilter`, the lowest rate it will accept,
  rounded down to a level `1000 · 2^k` (below 1,000 means no filter). It sends its
  filter right after the handshake and again when it changes: within 0–30 s of a rise,
  60–600 s after a fall, at a random delay per peer, so the filter does not reveal the
  exact moment the pool filled. A node does not announce or stem a transaction to a peer
  whose filter it misses; a stem transaction that no successor would take is fluffed
  instead. A peer that stems a transaction below a filter sent to it at least 60 s
  earlier gets a small misbehaviour score (2), not a ban, and so does one that announces
  a transaction (`InvTx`) after such a filter and then delivers it below that filter. A
  transaction fetched from a peer as a fallback for another announcer is never scored.
- Persistent peers and a mining quorum: a miner pauses if it has fewer than
  `MIN_MINING_PEERS` connected peers (default 3), which avoids private forks after
  partitions. It also pauses while it syncs, waits for a chain selection or switches to
  the selected chain, but not while it refuses a deep reorganization (§7.7).

## 9. RPC

JSON over HTTP. Bearer token authentication for every method except `/healthz`.
Request body limits, strict CORS allow-list and trusted-proxy handling. The default
bind is `127.0.0.1`.

Rate limits are token buckets. Every request spends from its client's bucket
(higher rate for trusted proxies). Requests that are not authenticated JSON-RPC
calls then spend from one shared unauthenticated bucket; only authenticated calls
reach the global bucket, so anonymous traffic cannot starve token holders. The
CORS origin is checked after the rate limits: a request from a forbidden origin
spends from the client's and the unauthenticated buckets like any other refused
request, then gets `403`.

The client address is the TCP peer unless that peer is a trusted proxy (CIDR list).
Then exactly one header is read, `X-Forwarded-For` by default or RFC 7239
`Forwarded` (`--rpc-forwarded-header`), and the client is the rightmost untrusted
hop. A malformed header maps to a single shared bucket for unidentified clients.
Clients are bucketed by address, IPv4-mapped IPv6 as IPv4 and other IPv6 addresses by
their /64, since one host can usually use a whole /64. Trusted-proxy ranges are
bounded: a range wider than /8 (IPv4) or /32 (IPv6) is refused, and a listener bound
to a non-loopback address accepts only single-address proxies (/32 or /128), so that
no forged forwarding header from a shared network is believed.

Connections are capped (default 512), request heads must arrive within 10 s
(also the keep-alive idle limit), bodies within 60 s (HTTP 408), and each
connection has a bounded lifetime. At most 64 method calls run at once; a call
that cannot start before its deadline gets HTTP 503 `server busy`.

Responses must not leak relay or topology state. `/healthz` returns only
`{"status": "ready"|"unavailable", "height"}` (HTTP 503 until ready; a node is
ready only when its `sync_state` is `synced`). `tx_submit`
returns `{txid, new: true}` both for new transactions and for ones the node already
holds, including in its Dandelion stem phase. `peers_info` blanks peer `id` and
`address` unless the listener was started with `--rpc-admin`.

`chain_info` reports, besides the tip, `supply` (§7.4), `treasury_unclaimed`,
`treasury_claimed`, `next_claim_height` (the height whose block must pay out the
treasury, §7.6), `max_block_weight` and `sync_state` (`synced`, `syncing`,
`awaiting_selection` or `switching`, §7.7). `mempool_info`
returns `min_fee_per_kib` (the effective minimum, §8) and `next_block_fee_per_kib`, the
rate a transaction needs to enter the next block given the pool now.

`chain_alerts` returns the node's warnings, oldest first, as `{time, message}` (at most
64; a repeated message moves to the end with a new time): peers disagreeing about the
history below the window, a fraud proof against a main-chain block, a refused
reorganization deeper than `MAX_REORG_DEPTH` or the window, deep forks waiting for a
selection, or compact sync on a single peer's word.

`chain_forks` lists the chains the node knows of: its own first (`status: "main"`),
then its peers' by work, each as `{tip, height, total_work, fork_height, peers,
status}`, where `fork_height` is the last block it shares with the main chain and
`status` is `follow`, `refused`, `selected` or `candidate` (waiting for a selection).
`chain_select {hash}` (admin listeners only) makes the node follow only chains through
the selected branch and switches to the heaviest such chain whose bodies are stored.
The pin is the first block after the **latest** split with any listed rival. A shorter
prefix of the chosen chain is not a rival. If there is no split or the bounded walk
cannot establish one, the exact requested block is pinned. It returns
`{pin_height, pin, switched}`; when `switched` is false the node syncs the rest. The
selection persists. `--select-chain HASH` overrides it with the exact block, even
on a lighter branch. Until that header is verified, the node keeps the prior pin on
disk, reports `awaiting_selection`, and waits for headers without mining or syncing
bodies. A new administrative choice supersedes the pending startup request.

## 10. Wallet

- Keystore: Argon2id (m = 256 MiB, t = 3, p = 1, 16-byte salt) derives a 32-byte key that
  encrypts the seed with AES-256-GCM. The file is versioned and records the algorithm IDs.
  The recorded Argon2id cost is checked before deriving: memory 8 MiB to 4 GiB,
  iterations 3 to 64 and parallelism 1 to 16, so a tampered file can neither weaken the
  password search nor exhaust memory or hang the wallet when opened.
- Scanning: for every transaction and every issued key card, ML-KEM decapsulation and
  view-tag check, then McEliece, AEAD and commitment recomputation with that card's `pk`
  (a note is accepted only if `cm` matches, and is recorded with its card); for
  transactions spending its own notes, the change key (§6.3). The wallet keeps
  incremental Merkle witnesses for its notes and detects spends by recomputing `nf`.
- Note selection: the fewest notes, largest first, that cover the amount and the fee
  (at most 4 inputs). Change worth no more than the fee to spend it goes to the fee. Every transfer has exactly two outputs (recipient and change, the
  change possibly zero) in random order, so the output count reveals nothing.
- Dust sweep: if the wallet holds more than `sweep_threshold` spendable notes (default
  8, `--sweep-threshold`, 0 disables), free input slots are filled with its smallest
  notes, smallest first, each only if its value exceeds the fee its extra input costs
  (`estimate_fee(n + 1) − estimate_fee(n)`) and the change stays below `MAX_NOTE_VALUE`.
  The swept value goes to the change. Since a 1-input proof is lighter than a 2-input
  one, a single-note payment pays about 20,000 units more at 1,000 per KiB when it sweeps,
  and gains the note's value minus that fee in change. Any transfer may have 1 to 4
  inputs, so a sweep is not distinguishable from a payment that needed the notes.
- Consolidation: `consolidate` (CLI) or `wallet_consolidate` (RPC) spends up to 4
  spendable notes into one note of the wallet's own (amount = total − `estimate_fee(n)`,
  change 0). It takes the smallest notes, each worth more than the input fee it adds,
  and moves toward larger notes until the amount exceeds `input_fee(1)`, the fee to spend
  the merged note later. If no two notes get there it fails with "nothing to
  consolidate", so a merge never turns dust into dust. On chain it is an ordinary
  2-output transfer to an address. `serve --auto-consolidate` checks at random intervals
  (uniform up to `--auto-consolidate-max-delay-secs`, default 6 h) and consolidates when
  the wallet has more spendable notes than `max(sweep_threshold, 4)`, no unconfirmed
  spend of its own, and notes the consolidation above would merge at the economy fee (or
  `--fee-per-kib`). Check, proof and submit happen under one wallet lock, so no payment
  can start in between. Random intervals keep merges from following payments or blocks
  at fixed delays.
- Payments needing more than 4 notes: `send` merges first. From the fewest notes
  (largest first) that cover the amount and every fee, if one round can bring them down
  to 4 notes it merges only the smallest needed, otherwise all of them, four by four;
  each merge is a transfer to the wallet itself. It waits until the merged notes are
  spendable (`min_confirmations`), then repeats or pays. Only the wallet's own
  transactions hold it back (unconfirmed spends, and outputs of sent transactions under
  `min_confirmations`); fresh notes from others do not, so incoming dust cannot stall
  a payment. 100 notes of 1 EXO paying 50 EXO
  take 13 merges, then 3, then the payment. The wallet RPC submits one round and returns
  an error saying how many merges were sent; the caller sends again later.
- Fee suggestion: for each of the last 20 scanned blocks the wallet records the lowest
  fee rate it included if the block was full (60 transactions, or no room for another
  2-input transfer), else 0. `economy` is the relay minimum (1,000), `normal` the lower
  median of `max(record, 1000)` rounded up to a level `1000 · 2^k`, `priority` one level
  above. A miner stuffing its own blocks with expensive transactions moves the median
  only if it mines most of them, and pays 10% of those fees to the treasury. Rounding to
  levels keeps a fee from identifying its wallet. `send` and `wallet_transfer` default
  to `normal`, `consolidate` to `economy`; `--fee-per-kib` (or `fee_per_kib`) overrides,
  and `fees` / `wallet_fee_suggestion` show the levels next to the node's estimate. The
  node is not trusted for fees. Fee bumping stays manual.
- Treasury notes: every wallet derives `r_treasury`; the one whose
  `H48("MZ2-NI" || pk || r_treasury)` equals the chain's `TREASURY_INNER` detects claim
  notes in coinbases (§7.6) and spends them like coinbase notes. `mozaga-keygen
  treasury-inner --backup-file <seed>` prints that value for the chain parameters.
- Note pruning: zero-value outputs (empty change, zero coinbase) are not kept as notes;
  the wallet still appends their commitments to its tree. A spent note is kept until
  its spend is 120 blocks deep (deeper than any reorganization the wallet undoes from
  its snapshots), then dropped with its witness; the spend stays in the history.
  Pending spends of dropped notes are cleared. Both rules also run when the state is
  loaded, so an existing wallet shrinks on first open.
- Contacts: imported key cards (§3), stored in the encrypted wallet state. `send --card`
  imports and pays in one step; `send --to <address>` needs the card imported before.
- Own key cards (§3.1): `new-card <label>` (RPC `wallet_new_card`) issues the next card,
  up to 20; `cards` (`wallet_cards`) lists index, label, fingerprint and unspent balance;
  `card --label`, `address --label` (`wallet_card`, `wallet_address` with `label`) export
  one, card 0 when no label is given; `rename-card` (`wallet_rename_card`) renames one.
  Labels are 1 to 32 printable characters, unique, and stored only in the encrypted wallet
  state. `restore` issues all 20 cards as `card-1` to `card-19`. History entries of
  received notes carry the card index.
- Seed backup: the 32-byte seed plus a 4-byte `SHA-384` checksum, written as 72 hex
  digits in groups of 8.
- Wallet state (notes, tree, history, pending spends, contacts, card labels) is stored in a
  separate file encrypted with AES-256-GCM under a seed-derived key, with associated data
  `"MZ2-WALLET-STATE-V1" ‖ chain_id`. The scan state is versioned (currently 7, which
  records each note's key card; 6 added treasury claims and the fee record); state
  from an older version is discarded and rebuilt by rescanning from genesis, while the
  keystore, contacts and card labels are kept. A keystore whose recorded address fingerprint predates the current
  address format is re-sealed with the new fingerprint on open. Since version 5 the scan
  state ends its tip with a header window: the last `median_time_blocks` headers of the
  scanned chain (consecutive, linked by hash) and the `(height, hash)` of up to 3 recent
  seed-source blocks (§7.2).
- Compact blocks: `chain_compact_blocks{from, count}` (at most 200 blocks) returns the
  §7.7 compact form of each block. Wallets check the recomputed txids against
  `header.tx_root` and the recomputed commitment root against `header.commitment_root`
  at every block, so a node that alters or drops a transaction is caught. Both roots
  are checked before the block touches the wallet state: a block that fails leaves the
  state exactly as it was.
- Header verification: the node is not trusted for the chain itself. The block at
  height 0 must hash to the network's genesis header; every later header must pass the
  node's contextual rules against the header window (height, parent hash, timestamp
  above the parent and the median of the last `median_time_blocks`, at most 60 s ahead
  of the wallet's clock, expected difficulty and total work, release checkpoints) and
  carry valid Zaga proof of work. As on a node, proof of work is skipped for headers
  that precede a release checkpoint in the same batch and link to it by hash; the
  syncer holds back up to 2048 blocks so a batch reaches the next checkpoint at or
  below the tip. Verifying costs one Zaga light hash per header (about 11 ms on 8
  threads) and a 256 MiB cache per seed epoch, built once per 2048 blocks. A node can
  therefore not fabricate confirmations or payments, but one that controls all of the
  wallet's view can still withhold blocks or serve a minority branch whose work it
  actually mined.
- Sync: blocks are requested in fixed ranges of 200 from the wallet's next height (only
  the last range, ending at the tip `chain_info` reported, may be shorter), up to two
  ranges ahead of the one being scanned, so request sizes and pacing do not reveal at
  which block the wallet found a note. A reply with fewer blocks than requested is
  refused, as is one whose heights or hashes are inconsistent. Text from the node
  (errors, `chain_alerts`, hashes) is shown only after control and bidirectional
  formatting characters are removed.
- Node connection (CLI): `--node` must be a loopback address because the RPC is plain
  HTTP carrying the bearer token; a remote node is reached through an SSH or TLS tunnel,
  or with `--insecure-remote-node`. The token is read from `--node-api-key-file` (mode
  0600 on Unix, or 0640 as the node's deployed key file), `MOZAGA_NODE_API_KEY` or
  `--node-api-key` (visible in the process list, with a warning). Other secret files
  (passwords, seed backups) readable by group or others are refused, and so is a
  node identity key file (`node.key`, `node-overlay.key`) accessible by other users. The
  token is zeroized when the RPC client is dropped. A new wallet's
  password must have at least 12 characters whatever its source (prompt,
  `--password-file`, `MOZAGA_WALLET_PASSWORD`).
- Alerts: `sync`, `rescan` and `send` print the node's `chain_alerts`; received payments
  should not be relied on while one stands.
- Wallet RPC (`mozaga-wallet serve`, default `127.0.0.1:8546`, bearer auth):
  `wallet_address{label?}`, `wallet_card{label?}`, `wallet_cards`, `wallet_new_card{label}`,
  `wallet_rename_card{from, to}`, `wallet_import_card{card}` (base64url), `wallet_contacts`,
  `wallet_balance`, `wallet_history`, `wallet_sync`,
  `wallet_transfer{to, amount, fee_per_kib?, request_id?}` → `{txid, fee, change, warning?}`,
  `wallet_consolidate{fee_per_kib?, request_id?}` (same result, params may be omitted),
  `wallet_forget_pending`, `wallet_fee_suggestion` → `{economy, normal, priority}`. Background syncs start on a fixed schedule. A `request_id`
  (at most 128 bytes) makes a transfer or consolidation idempotent (one id space; an id
  used for one cannot be reused for the other): repeating it with the same parameters
  returns the first call's result, or an "in progress" error while that call runs,
  instead of paying twice; reusing it with other parameters is an invalid-params error.
  Transfers are write-ahead: the pending spends (notes locked) and a transfer record
  (`request_id`, parameters, txid, fee, change, whether the node accepted it) are saved
  in the encrypted wallet state before the transaction is submitted. They are undone
  only if the node refuses the transaction; if the node does not answer, the notes stay
  locked until the transaction confirms or `wallet_forget_pending`. A retry of the same
  `request_id`, also after a restart, returns the saved record (with a `warning` while
  the submission is unconfirmed) and does not send again. The last 256 records are
  kept; a transfer that fails before submission forgets its id. If the wallet state
  cannot be saved after the node accepted the transaction, the result carries a
  `warning` instead of failing.

## 11. Algorithm registry and CNSA 2.0 mapping

| ID | Algorithm | Standard | Use |
|---|---|---|---|
| 0x01 | SHA-384 | FIPS 180-4 | block/tx digests, SMT, HKDF |
| 0x02 | SHAKE256 / Keccak-f[1600] | FIPS 202 | wallet KDF, Zaga, `RC-V2` round-constant transcript |
| 0x03 | SHA3-384 / SHA3-512 | FIPS 202 | KEM combiner, Zaga |
| 0x10 | ML-KEM-1024 | FIPS 203 | notes, P2P |
| 0x11 | FrodoKEM-976-SHAKE | ISO/IEC 18033-2 amd. (draft), BSI/ANSSI recommended | P2P |
| 0x12 | X25519 | RFC 7748 | P2P hybrid only (classical belt-and-braces) |
| 0x13 | Classic McEliece 460896 | ISO/IEC 18033-2 amd. (draft); BSI advises against new use since 2026, accepts hybrids | notes (hybrid with ML-KEM only) |
| 0x20 | ML-DSA-87 | FIPS 204 | node identity (composite) |
| 0x21 | SLH-DSA-SHAKE-192f | FIPS 205 | node identity (composite) |
| 0x22 | SLH-DSA-SHAKE-256s | FIPS 205 | release signing |
| 0x23 | LMS_SHA256_M32_H10 + LMOTS_SHA256_N32_W8 | SP 800-208 / RFC 8554 | release signing (stateful, 1024 signatures per key) |
| 0x30 | AES-256-GCM | FIPS 197, SP 800-38D | AEAD |
| 0x31 | Argon2id | RFC 9106 | keystore |
| 0x40 | Plonky3 STARK, Goldilocks / Hardened Armored Poseidon | — | spend proofs & in-circuit `H48` |

CNSA 2.0 requires ML-KEM-1024, ML-DSA-87, LMS/XMSS for firmware and software signing,
SHA-384/512 and AES-256. Mozaga uses all of them at those levels. It adds Classic McEliece
(notes), FrodoKEM (P2P) and SLH-DSA as conservative hedges against a structured-lattice
break, and X25519 only inside a hybrid. Notes use McEliece rather than FrodoKEM because it
rests on a different problem than ML-KEM and its 156-byte ciphertext keeps transactions
small; its 512 KiB public key travels off-chain on the key card. P2P keeps FrodoKEM
because handshake keys are ephemeral and must be sent in full. Pairings, ECDSA and EdDSA are excluded from consensus.

McEliece status (*informative*). In September 2026 BSI advised that Classic McEliece
should no longer be used in new developments, after new attack cost estimates, and
recommends FrodoKEM, ML-KEM or (once standardised) HQC; hybrid use remains accepted, and a
revision is expected in early 2027. The scheme is not practically broken and its authors
dispute the estimates. Mozaga uses it only combined with ML-KEM, where note contents stay
confidential while either KEM holds (§1). Replacing it (for example with HQC-256: about
14 KB more per transaction and permanent history, a 9 KB card) is reconsidered when BSI's
revision, a final FIPS 207 and an audited HQC implementation are available.

## 12. Measured parameters

Measured with `cargo run --release -p mozaga-zk --example zk_bench` (details and
hardware in `docs/BENCHMARKS_V2.md`):

| Quantity | Value |
|---|---|
| Proven soundness, every shape | 129 bits (52 queries, 0-bit PoW grinding; 128-bit target) |
| Proof size | 405 KB (1-in) to 444 KB (4-in) |
| Verification | ~60–66 ms per proof single-threaded; ~12 ms/proof wall-clock parallel across a 56-proof block (10 threads) |
| Proving | 0.67 s (1-in/2-out) to 2.66 s (4-in/1-out), zero grinding delay, ~314 MiB peak RSS |
| Transfer weight (2-in/2-out) | the proof plus 2,047 bytes, about 434 KB |
| Coinbase weight | 1,904 bytes (no proof); an empty block is about 2.2 KB |
| `MAX_PROOF_BYTES` | 1 MiB |
| Wallet fee bound per proof | 425,000 / 447,000 / 469,000 bytes for 128 / 256 / 512 rows (`Shape::max_proof_bytes`, policy only) |
| `MAX_BLOCK_TXS`, `MAX_BLOCK_WEIGHT` | 60 transactions and 48 MiB per block, coinbase included: at most 1 TPS, fixed |
| Emission | 40 EXO per block at launch, smooth decline, 2% a year tail from about year 20; 14-day ramp |
| Treasury | 10% of reward plus fees, paid out automatically every 7,200 blocks (about 5 days) |
| Relay minimum | 1,000 units per KiB (policy), about 0.0044 EXO for a 2-in/2-out transfer |
| `HISTORY_WINDOW` | 20,000 blocks (about 14 days) kept with proofs by every node |
| `COINBASE_MATURITY` | 60 blocks (about 1 hour) before a coinbase output enters the commitment tree |
| Compact transfer (2-in/2-out) | 2,099 bytes (2,047-byte body, proof hash and length), about 207× smaller than the full transfer |
| P2P protocol version | 9 |

Recursive proof aggregation (`crates/mozaga-zk-recursion`: `BlockStateAir`, `TxAggProof`,
`ChainProof`) is implemented as a standalone succinct-state layer over Hardened Armored
Poseidon (see `docs/AUDIT_SCOPE.md` §3 and `docs/whitepaper/armored-poseidon.pdf`), but
is not yet required for base v2 consensus: every transaction on the wire carries its own
spend proof.

## 13. Non-goals

No identity registry, governance, application modules or settlement blocks; no on-chain
control of the treasury (its key holder spends it like any note); no account balances, nonces or general-purpose
state; no transparent transactions or transaction signatures (spend authority is the
STARK proof); no validators, committees or other permissioned roles.
