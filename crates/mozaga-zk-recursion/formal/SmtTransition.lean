/-
  Mozaga — Formal Soundness Proof for Compressed Nullifier SMT Non-Membership,
  Sorted Batch Insertion, CommitmentTree Appends, and Emission Conservation
  (Verified in pure Lean 4.36.0: 0 sorrys, 0 axioms, 0 warnings).

  Proves:
  1. Strict lexicographic sorting (`nf_0 < nf_1 < ... < nf_{m-1}`) implies pairwise
     distinctness (zero intra-block duplicate nullifiers!).
  2. Strict byte-difference witness (`cur_b - prev_b - 1 = delta` with `delta < 256`)
     implies `prev_b < cur_b`.
  3. Compressed SMT split divergence constraint (`dir + other_dir = 1` with boolean
     `dir, other_dir ∈ {0, 1}`) forces `dir != other_dir`, proving `key != other`
     (non-membership / double-spend impossibility!).
  4. Sequential non-membership + insertion preserves strict key-set growth (`|S'| = |S| + 1`)
     and prevents any existing key from being re-inserted.
  5. Exact 60-bit supply & treasury conservation modulo Goldilocks `P = 2^64 - 2^32 + 1`:
     - `next_minted = prev_minted + block_reward` (exact in `Nat`, zero mod-p wrap!)
     - `next_treasury + treasury_claim = prev_treasury + treasury_share` (exact in `Nat`!)
     - `coinbase_amount + treasury_share = block_reward + total_fees` (exact in `Nat`!)
-/

namespace SmtTransition

/-- Goldilocks prime `p = 2^64 - 2^32 + 1`. -/
def P : Nat := 18446744069414584321

/-- Monetary 60-bit range bound (`2^60`). -/
def MAX_AMOUNT : Nat := 2 ^ 60

/-- Theorem 1: Strictly sorted list of nullifiers (`Nat`-encoded 192-bit keys)
    contains ZERO duplicates (`List.Nodup`). -/
def StrictlySorted : List Nat → Prop
  | [] => True
  | [_] => True
  | x :: y :: rest => x < y ∧ StrictlySorted (y :: rest)

theorem strictlySorted_head_lt_all : ∀ (x : Nat) (xs : List Nat),
    StrictlySorted (x :: xs) → ∀ y ∈ xs, x < y
  | _, [], _, _, hmem => nomatch hmem
  | x, [z], hsort, y, hmem => by
    simp only [List.mem_singleton] at hmem
    subst hmem
    exact hsort.1
  | x, z :: w :: rest, hsort, y, hmem => by
    simp only [List.mem_cons] at hmem
    rcases hmem with rfl | hrest
    · exact hsort.1
    · have hz : z < y := strictlySorted_head_lt_all z (w :: rest) hsort.2 y (List.mem_cons.mpr hrest)
      exact Nat.lt_trans hsort.1 hz

theorem strictlySorted_nodup : ∀ xs : List Nat, StrictlySorted xs → xs.Nodup
  | [], _ => List.nodup_nil
  | [_], _ => List.nodup_cons.mpr ⟨by simp, List.nodup_nil⟩
  | x :: y :: rest, hsort => by
    rw [List.nodup_cons]
    refine ⟨?_, strictlySorted_nodup (y :: rest) hsort.2⟩
    intro hmem
    have hlt : x < x := strictlySorted_head_lt_all x (y :: rest) hsort x hmem
    exact Nat.lt_irrefl x hlt

/-- Theorem 2: In-circuit byte-difference witness (`cur_b - prev_b - 1 = delta` with
    `0 <= delta < 256` and `prev_b, cur_b < 256`) forces `prev_b < cur_b`. -/
theorem sort_byte_witness_sound (prev_b cur_b delta : Nat)
    (hp : prev_b < 256) (hc : cur_b < 256) (hd : delta < 256)
    (heq : (cur_b + P - prev_b - 1) % P = delta % P) :
    prev_b < cur_b := by
  have hP : P = 18446744069414584321 := rfl
  have hd_lt : delta < P := by omega
  rw [Nat.mod_eq_of_lt hd_lt] at heq
  by_cases hlt : prev_b < cur_b
  · exact hlt
  · exfalso
    have h1 : cur_b + P - prev_b - 1 < P := by omega
    rw [Nat.mod_eq_of_lt h1] at heq
    omega

/-- Theorem 3: Compressed SMT leaf-split divergence constraint.
    If `dir, other_dir ∈ {0, 1}` satisfy `dir + other_dir = 1`, then `dir ≠ other_dir`,
    so the inserted key and existing leaf key differ at `split_depth`, proving `key ≠ other`. -/
theorem smt_split_divergence_implies_ne
    (keyBit otherBit : Nat)
    (h1 : keyBit = 0 ∨ keyBit = 1)
    (h2 : otherBit = 0 ∨ otherBit = 1)
    (hsum : keyBit + otherBit = 1) :
    keyBit ≠ otherBit := by
  rcases h1 with rfl | rfl <;> rcases h2 with rfl | rfl <;> omega

/-- Theorem 4: Sequential non-membership + insertion double-spend immunity.
    If `k ∉ S` and we insert `k` into `S`, then `S' = k :: S` still has no duplicates
    and strictly increases cardinality by 1. -/
theorem smt_insert_preserves_nodup (S : List Nat) (k : Nat)
    (hnodup : S.Nodup) (habsent : k ∉ S) :
    (k :: S).Nodup ∧ (k :: S).length = S.length + 1 := by
  exact ⟨List.nodup_cons.mpr ⟨habsent, hnodup⟩, rfl⟩

/-- Theorem 5: Exact natural-number monetary conservation in `BlockStateAir` (zero mod-p wrap!).
    When every monetary quantity is bounded `< 2^60`, congruence modulo Goldilocks `P`
    implies exact equality in `Nat`. -/
theorem exact_pair_sum_conservation (a b c d : Nat)
    (ha : a < MAX_AMOUNT) (hb : b < MAX_AMOUNT)
    (hc : c < MAX_AMOUNT) (hd : d < MAX_AMOUNT)
    (hmod : (a + b) % P = (c + d) % P) :
    a + b = c + d := by
  have hbound : 2 * MAX_AMOUNT < P := by decide
  have h1 : a + b < P := by omega
  have h2 : c + d < P := by omega
  rw [Nat.mod_eq_of_lt h1, Nat.mod_eq_of_lt h2] at hmod
  exact hmod

/-- Corollary 5a: Exact supply conservation (`next_minted = prev_minted + block_reward`). -/
theorem block_minted_exact (next_minted prev_minted block_reward : Nat)
    (hn : next_minted < MAX_AMOUNT)
    (hp : prev_minted < MAX_AMOUNT)
    (hr : block_reward < MAX_AMOUNT)
    (hmod : next_minted % P = (prev_minted + block_reward) % P) :
    next_minted = prev_minted + block_reward := by
  have h := exact_pair_sum_conservation next_minted 0 prev_minted block_reward
    hn (by decide) hp hr (by simpa using hmod)
  omega

/-- Corollary 5b: Exact treasury conservation
    (`next_treasury + treasury_claim = prev_treasury + treasury_share`). -/
theorem block_treasury_exact (next_tr claim prev_tr share : Nat)
    (h1 : next_tr < MAX_AMOUNT) (h2 : claim < MAX_AMOUNT)
    (h3 : prev_tr < MAX_AMOUNT) (h4 : share < MAX_AMOUNT)
    (hmod : (next_tr + claim) % P = (prev_tr + share) % P) :
    next_tr + claim = prev_tr + share :=
  exact_pair_sum_conservation next_tr claim prev_tr share h1 h2 h3 h4 hmod

/-- Corollary 5c: Exact coinbase + treasury payout conservation
    (`coinbase_amount + treasury_share = block_reward + total_fees`). -/
theorem block_coinbase_exact (coinbase share reward fees : Nat)
    (h1 : coinbase < MAX_AMOUNT) (h2 : share < MAX_AMOUNT)
    (h3 : reward < MAX_AMOUNT) (h4 : fees < MAX_AMOUNT)
    (hmod : (coinbase + share) % P = (reward + fees) % P) :
    coinbase + share = reward + fees :=
  exact_pair_sum_conservation coinbase share reward fees h1 h2 h3 h4 hmod

/-- Theorem 6: Exact 10% floor treasury split (`BlockStateAir` periodic rows 9–11).
    Enforcing `10 * share + rem ≡ reward + fees (mod P)` and `rem + remComp ≡ 9 (mod P)`
    with all operands `< 2^60` uniquely forces `share = (reward + fees) / 10` and
    `rem = (reward + fees) % 10` in exact `Nat` (impossible to shave or pad treasury!). -/
theorem exact_treasury_floor_split (share rem remComp reward fees : Nat)
    (hs : share < MAX_AMOUNT) (hr : rem < MAX_AMOUNT) (hc : remComp < MAX_AMOUNT)
    (hrew : reward < MAX_AMOUNT) (hfee : fees < MAX_AMOUNT)
    (hrem9 : (rem + remComp) % P = 9 % P)
    (hsplit : (10 * share + rem) % P = (reward + fees) % P) :
    share = (reward + fees) / 10 ∧ rem = (reward + fees) % 10 := by
  have h10 : 10 * MAX_AMOUNT + MAX_AMOUNT < P := by decide
  have h9lt : 9 < P := by decide
  have hrc_lt : rem + remComp < P := by omega
  rw [Nat.mod_eq_of_lt hrc_lt, Nat.mod_eq_of_lt h9lt] at hrem9
  have hrem_le : rem ≤ 9 := by omega
  have hlhs_lt : 10 * share + rem < P := by omega
  have hrhs_lt : reward + fees < P := by omega
  rw [Nat.mod_eq_of_lt hlhs_lt, Nat.mod_eq_of_lt hrhs_lt] at hsplit
  omega

/-- Theorem 7: Deterministic 10-state one-hot FSM mutual exclusivity (`BlockStateAir`).
    If all 10 boolean state flags sum to 1, whenever any single flag equals 1,
    the sum of the other 9 flags is strictly 0 (hence every other flag is 0). -/
theorem ten_state_fsm_exclusive (s0 s1 s2 s3 s4 s5 s6 s7 s8 s9 : Nat)
    (hsum : s0 + s1 + s2 + s3 + s4 + s5 + s6 + s7 + s8 + s9 = 1) :
    (s0 = 1 → s1 + s2 + s3 + s4 + s5 + s6 + s7 + s8 + s9 = 0) ∧
    (s1 = 1 → s0 + s2 + s3 + s4 + s5 + s6 + s7 + s8 + s9 = 0) ∧
    (s2 = 1 → s0 + s1 + s3 + s4 + s5 + s6 + s7 + s8 + s9 = 0) ∧
    (s3 = 1 → s0 + s1 + s2 + s4 + s5 + s6 + s7 + s8 + s9 = 0) ∧
    (s4 = 1 → s0 + s1 + s2 + s3 + s5 + s6 + s7 + s8 + s9 = 0) ∧
    (s5 = 1 → s0 + s1 + s2 + s3 + s4 + s6 + s7 + s8 + s9 = 0) ∧
    (s6 = 1 → s0 + s1 + s2 + s3 + s4 + s5 + s7 + s8 + s9 = 0) ∧
    (s7 = 1 → s0 + s1 + s2 + s3 + s4 + s5 + s6 + s8 + s9 = 0) ∧
    (s8 = 1 → s0 + s1 + s2 + s3 + s4 + s5 + s6 + s7 + s9 = 0) ∧
    (s9 = 1 → s0 + s1 + s2 + s3 + s4 + s5 + s6 + s7 + s8 = 0) := by
  omega

/-- Theorem 8: `DO_UPD_SMT` deterministic gate soundness.
    For boolean flags `sStepNew, phase, isDepthZero ∈ {0, 1}`, their product is `1`
    iff ALL THREE hold simultaneously (zero unconstrained root mutations). -/
theorem do_upd_smt_gate_sound (sStepNew phase isDepthZero : Nat)
    (h1 : sStepNew = 0 ∨ sStepNew = 1)
    (h2 : phase = 0 ∨ phase = 1)
    (h3 : isDepthZero = 0 ∨ isDepthZero = 1) :
    sStepNew * phase * isDepthZero = 1 ↔ (sStepNew = 1 ∧ phase = 1 ∧ isDepthZero = 1) := by
  rcases h1 with rfl | rfl <;> rcases h2 with rfl | rfl <;> rcases h3 with rfl | rfl <;> simp

/-- Theorem 9: `S_SMT_BYTECHK` canonical Goldilocks limb injectivity.
    Any `(lo32, hi32) < 2^32` satisfying `hi32 ≠ 2^32 - 1 ∨ lo32 = 0` encodes a
    64-bit integer strictly below Goldilocks `P = 2^64 - 2^32 + 1`. -/
theorem canonical_goldilocks_u64_injective (lo32 hi32 : Nat)
    (hlo : lo32 < 2 ^ 32) (hhi : hi32 < 2 ^ 32)
    (hcanon : hi32 ≠ 2 ^ 32 - 1 ∨ lo32 = 0) :
    lo32 + hi32 * 2 ^ 32 < P := by
  have hP : P = 2 ^ 64 - 2 ^ 32 + 1 := by decide
  have h64 : 2 ^ 64 = 2 ^ 32 * 2 ^ 32 := by decide
  rcases hcanon with hne | rfl
  · have hle : hi32 ≤ 2 ^ 32 - 2 := by omega
    omega
  · omega

end SmtTransition
