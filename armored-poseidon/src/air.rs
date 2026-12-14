//! Degree-3 STARK AIR modules for Armored Poseidon (`t = 12, alpha = 7, R_F = 12, R_P = 56`).
//!
//! Provides three layouts:
//! 1. [`perm_air`]: **1 row per permutation** (412 columns, degree 3). Matches Plonky3's
//!    `Poseidon2Air` style where each partial round requires only 2 columns (`s0^3` and
//!    post-round `s0`), keeping trace height minimal (`256` rows for a 2-in/2-out transfer).
//! 2. [`perm2_air`]: **2 rows per permutation** (212 columns, degree 4) for recursive verifiers.
//! 3. [`round_air`]: **1 row per round** (30 columns, 68 rows/perm, degree 4). Matches
//!    periodic-schedule architectures with minimal trace width.

use p3_air::AirBuilder;
use p3_field::{Dup, PrimeCharacteristicRing, PrimeField64};
use p3_goldilocks::Goldilocks;

use crate::constants::round_constants;
use crate::matrices::{
    apply_external_mds_generic, apply_external_mds_goldilocks, apply_internal_generic,
    apply_internal_goldilocks,
};
use crate::{HALF_FULL_ROUNDS, PARTIAL_ROUNDS, TOTAL_ROUNDS, WIDTH};

/// Maximum algebraic degree of all Armored Poseidon AIR constraints (`y = x^3` and `z = y^2 * x`).
pub const MAX_DEGREE: usize = 3;

/// Helper: enforce degree-3 decomposition of `x^7` using auxiliary witness `y = x^3`.
///
/// Constraints:
/// 1. `y - x^3 = 0` (degree 3)
/// 2. returns `z = y^2 * x` (degree 3 expression)
#[inline]
pub fn eval_sbox_deg3<AB: AirBuilder<F = Goldilocks>>(
    builder: &mut AB,
    x: AB::Expr,
    y_aux: AB::Expr,
) -> AB::Expr {
    let x3 = x.dup() * x.dup() * x.dup();
    builder.assert_zero(y_aux.dup() - x3);
    y_aux.dup() * y_aux * x
}

/// Scalar witness helper returning `(x^3, x^7)`.
#[inline]
pub fn witness_sbox_7(x: Goldilocks) -> (Goldilocks, Goldilocks) {
    let x2 = x * x;
    let x3 = x2 * x;
    let x7 = x3 * x3 * x;
    (x3, x7)
}

/// 1-row-per-permutation degree-3 Armored Poseidon AIR gadget (`412` columns, `MAX_DEGREE = 3`).
pub mod perm_air {
    use super::*;

    /// Column offset of the 12-element permutation input state (before initial `M_E`).
    pub const COL_INPUT: usize = 0;

    /// Initial 6 full rounds: each round stores 12 cubic aux cols (`y = x^3`) and
    /// 12 post-round state cols (after `M_E`).
    pub const COL_INIT_FULL: usize = COL_INPUT + WIDTH;
    pub const FULL_ROUND_COLS: usize = 2 * WIDTH;

    /// Middle 56 partial rounds: each round stores only 2 cols (`y0 = (s0 + rc)^3` and
    /// `s0_post = y0^2 * (s0 + rc)` before `M_I`). Lanes `1..12` stay exact degree-1
    /// expressions of the previous state and `s0_post`, requiring zero extra columns.
    pub const COL_PARTIAL: usize = COL_INIT_FULL + HALF_FULL_ROUNDS * FULL_ROUND_COLS;
    pub const PARTIAL_ROUND_COLS: usize = 2;

    /// Terminal 6 full rounds: 12 cubic aux cols + 12 post-round state cols per round.
    /// The final round's post-round state IS the 12-element permutation output.
    pub const COL_TERM_FULL: usize = COL_PARTIAL + PARTIAL_ROUNDS * PARTIAL_ROUND_COLS;

    /// Column offset of the 12-element permutation output state (first 6 lanes = digest).
    pub const COL_OUTPUT: usize = COL_TERM_FULL + (HALF_FULL_ROUNDS - 1) * FULL_ROUND_COLS + WIDTH;

    /// Total columns for one Armored Poseidon permutation in a single row (`412`).
    pub const PERM_WIDTH: usize = COL_TERM_FULL + HALF_FULL_ROUNDS * FULL_ROUND_COLS;

    /// Fill one row slice of length `>= PERM_WIDTH` with the complete witness for `input`,
    /// returning the 12-element output state.
    pub fn fill_row(row: &mut [Goldilocks], input: [Goldilocks; WIDTH]) -> [Goldilocks; WIDTH] {
        let rc = round_constants();
        row[COL_INPUT..COL_INPUT + WIDTH].copy_from_slice(&input);

        let mut state = input;
        apply_external_mds_goldilocks(&mut state);

        // 6 initial full rounds.
        for r in 0..HALF_FULL_ROUNDS {
            let base = COL_INIT_FULL + r * FULL_ROUND_COLS;
            for i in 0..WIDTH {
                let x = state[i] + rc.external_initial[r][i];
                let (x3, x7) = witness_sbox_7(x);
                row[base + i] = x3;
                state[i] = x7;
            }
            apply_external_mds_goldilocks(&mut state);
            row[base + WIDTH..base + 2 * WIDTH].copy_from_slice(&state);
        }

        // 48 partial rounds.
        for r in 0..PARTIAL_ROUNDS {
            let base = COL_PARTIAL + r * PARTIAL_ROUND_COLS;
            let x0 = state[0] + rc.internal[r];
            let (x3, x7) = witness_sbox_7(x0);
            row[base] = x3;
            row[base + 1] = x7;
            state[0] = x7;
            apply_internal_goldilocks(&mut state);
        }

        // 6 terminal full rounds.
        for r in 0..HALF_FULL_ROUNDS {
            let base = COL_TERM_FULL + r * FULL_ROUND_COLS;
            for i in 0..WIDTH {
                let x = state[i] + rc.external_terminal[r][i];
                let (x3, x7) = witness_sbox_7(x);
                row[base + i] = x3;
                state[i] = x7;
            }
            apply_external_mds_goldilocks(&mut state);
            row[base + WIDTH..base + 2 * WIDTH].copy_from_slice(&state);
        }

        state
    }

    /// Evaluate all degree-3 Armored Poseidon permutation constraints on a single row slice.
    pub fn eval_row<AB: AirBuilder<F = Goldilocks>>(builder: &mut AB, row: &[AB::Var]) {
        let rc = round_constants();

        let mut state: [AB::Expr; WIDTH] = core::array::from_fn(|i| row[COL_INPUT + i].into());
        apply_external_mds_generic(&mut state);

        // 6 initial full rounds.
        for r in 0..HALF_FULL_ROUNDS {
            let base = COL_INIT_FULL + r * FULL_ROUND_COLS;
            for i in 0..WIDTH {
                let x = state[i].dup()
                    + AB::Expr::from_u64(rc.external_initial[r][i].as_canonical_u64());
                let y: AB::Expr = row[base + i].into();
                state[i] = eval_sbox_deg3(builder, x, y);
            }
            apply_external_mds_generic(&mut state);
            for i in 0..WIDTH {
                let expected: AB::Expr = row[base + WIDTH + i].into();
                builder.assert_zero(expected.dup() - state[i].dup());
                // Reset state to degree-1 witness variable for the next round!
                state[i] = expected;
            }
        }

        // 48 partial rounds.
        for r in 0..PARTIAL_ROUNDS {
            let base = COL_PARTIAL + r * PARTIAL_ROUND_COLS;
            let x0 = state[0].dup() + AB::Expr::from_u64(rc.internal[r].as_canonical_u64());
            let y0: AB::Expr = row[base].into();
            let s0_post_expr = eval_sbox_deg3(builder, x0, y0);
            let s0_post_var: AB::Expr = row[base + 1].into();
            builder.assert_zero(s0_post_var.dup() - s0_post_expr);
            // Reset lane 0 to degree-1 witness variable so all state lanes stay degree 1!
            state[0] = s0_post_var;
            apply_internal_generic(&mut state);
        }

        // 6 terminal full rounds.
        for r in 0..HALF_FULL_ROUNDS {
            let base = COL_TERM_FULL + r * FULL_ROUND_COLS;
            for i in 0..WIDTH {
                let x = state[i].dup()
                    + AB::Expr::from_u64(rc.external_terminal[r][i].as_canonical_u64());
                let y: AB::Expr = row[base + i].into();
                state[i] = eval_sbox_deg3(builder, x, y);
            }
            apply_external_mds_generic(&mut state);
            for i in 0..WIDTH {
                let expected: AB::Expr = row[base + WIDTH + i].into();
                builder.assert_zero(expected.dup() - state[i].dup());
                state[i] = expected;
            }
        }
    }
}

/// 1-row-per-round degree-3 Armored Poseidon AIR gadget (`24` core cols, `60` rows/perm, `MAX_DEGREE = 3`).
///
/// Mirrors a periodic-schedule architecture:
/// - Row `0` holds the post-initial-`M_E` state (or `eval_input_binding` enforces
///   `row_0.state == M_E · preimage`).
/// - Rows `0..6` execute the 6 initial full rounds (`IS_FULL = 1`).
/// - Rows `6..54` execute the 48 partial rounds (`IS_PARTIAL = 1`).
/// - Rows `54..60` execute the 6 terminal full rounds (`IS_FULL = 1`); row `60`'s state
///   (or the next row at `r = 59`) holds the 12-element output digest.
pub mod round_air {
    use super::*;

    pub const NUM_ROUNDS: usize = TOTAL_ROUNDS;
    /// 12 state columns entering the round.
    pub const COL_STATE: usize = 0;
    /// 12 cubic auxiliary columns `y_i = (state_i + rc_i)^3` (in partial rounds only `y_0` is constrained).
    pub const COL_AUX: usize = WIDTH;
    /// 6 output digest columns bound on the final round row (`r = 47`).
    pub const COL_DIGEST: usize = 2 * WIDTH;
    /// Total columns (`12 + 12 + 6 = 30`, vs `1,144` for Keccak).
    pub const ROUND_WIDTH: usize = 2 * WIDTH + 6;

    /// Periodic columns for one round row:
    /// `[IS_FULL, IS_PARTIAL, NOT_FINAL, FINAL, RC_0..RC_11]` (16 periodic cols).
    pub mod pc {
        pub const IS_FULL: usize = 0;
        pub const IS_PARTIAL: usize = 1;
        pub const NOT_FINAL: usize = 2;
        pub const FINAL: usize = 3;
        pub const RC_BASE: usize = 4;
        pub const COUNT: usize = RC_BASE + super::WIDTH;
    }

    /// Generate periodic column values for one 60-row permutation block.
    pub fn block_periodic_rows() -> [[Goldilocks; pc::COUNT]; NUM_ROUNDS] {
        let rc = round_constants();
        let mut out = [[Goldilocks::ZERO; pc::COUNT]; NUM_ROUNDS];
        for (r, row) in out.iter_mut().enumerate() {
            let is_final = r == NUM_ROUNDS - 1;
            row[pc::NOT_FINAL] = if is_final {
                Goldilocks::ZERO
            } else {
                Goldilocks::ONE
            };
            row[pc::FINAL] = if is_final {
                Goldilocks::ONE
            } else {
                Goldilocks::ZERO
            };

            if r < HALF_FULL_ROUNDS {
                row[pc::IS_FULL] = Goldilocks::ONE;
                row[pc::RC_BASE..(pc::RC_BASE + WIDTH)].copy_from_slice(&rc.external_initial[r]);
            } else if r < HALF_FULL_ROUNDS + PARTIAL_ROUNDS {
                row[pc::IS_PARTIAL] = Goldilocks::ONE;
                row[pc::RC_BASE] = rc.internal[r - HALF_FULL_ROUNDS];
            } else {
                row[pc::IS_FULL] = Goldilocks::ONE;
                let tr = r - HALF_FULL_ROUNDS - PARTIAL_ROUNDS;
                row[pc::RC_BASE..(pc::RC_BASE + WIDTH)].copy_from_slice(&rc.external_terminal[tr]);
            }
        }
        out
    }

    /// Fill `48` consecutive rows for a single Armored Poseidon permutation, returning the 12-element output.
    ///
    /// Note: Row 0 stores `M_E · input` (the initial external linear layer before round 0).
    pub fn fill_permutation_rows(
        rows: &mut [Vec<Goldilocks>],
        start_row: usize,
        input: [Goldilocks; WIDTH],
    ) -> [Goldilocks; WIDTH] {
        let rc = round_constants();
        let mut state = input;
        apply_external_mds_goldilocks(&mut state);

        for r in 0..NUM_ROUNDS {
            let row = &mut rows[start_row + r];
            row[COL_STATE..COL_STATE + WIDTH].copy_from_slice(&state);

            if r < HALF_FULL_ROUNDS {
                for i in 0..WIDTH {
                    let (x3, x7) = witness_sbox_7(state[i] + rc.external_initial[r][i]);
                    row[COL_AUX + i] = x3;
                    state[i] = x7;
                }
                apply_external_mds_goldilocks(&mut state);
            } else if r < HALF_FULL_ROUNDS + PARTIAL_ROUNDS {
                let pr = r - HALF_FULL_ROUNDS;
                let (x3, x7) = witness_sbox_7(state[0] + rc.internal[pr]);
                row[COL_AUX] = x3;
                state[0] = x7;
                apply_internal_goldilocks(&mut state);
            } else {
                let tr = r - HALF_FULL_ROUNDS - PARTIAL_ROUNDS;
                for i in 0..WIDTH {
                    let (x3, x7) = witness_sbox_7(state[i] + rc.external_terminal[tr][i]);
                    row[COL_AUX + i] = x3;
                    state[i] = x7;
                }
                apply_external_mds_goldilocks(&mut state);
            }

            if r == NUM_ROUNDS - 1 {
                row[COL_DIGEST..COL_DIGEST + 6].copy_from_slice(&state[..6]);
            }
        }
        state
    }

    /// Evaluate round-transition constraints between `local` and `next` rows (max degree 4 with
    /// periodic selector, or degree 3 on cubic aux + degree 4 on selector * output).
    pub fn eval_round<AB: AirBuilder<F = Goldilocks>>(
        builder: &mut AB,
        local: &[AB::Var],
        next: &[AB::Var],
        per: &[AB::Expr],
    ) {
        let is_full = per[pc::IS_FULL].dup();
        let is_partial = per[pc::IS_PARTIAL].dup();
        let not_final = per[pc::NOT_FINAL].dup();
        let is_final = per[pc::FINAL].dup();

        // Lane 0 always applies S-box on active rounds (IS_FULL + IS_PARTIAL).
        let is_active = is_full.dup() + is_partial.dup();
        let x0: AB::Expr = local[COL_STATE].into() + per[pc::RC_BASE].dup();
        let y0: AB::Expr = local[COL_AUX].into();
        let x0_3 = x0.dup() * x0.dup() * x0.dup();
        builder.assert_zero(is_active * (y0.dup() - x0_3));
        let z0 = y0.dup() * y0 * x0;

        // Lanes 1..12 apply S-box on full rounds only.
        let mut full_sbox_out: [AB::Expr; WIDTH] = core::array::from_fn(|_| AB::Expr::ZERO);
        full_sbox_out[0] = z0.dup();
        for i in 1..WIDTH {
            let xi: AB::Expr = local[COL_STATE + i].into() + per[pc::RC_BASE + i].dup();
            let yi: AB::Expr = local[COL_AUX + i].into();
            let xi_3 = xi.dup() * xi.dup() * xi.dup();
            builder.assert_zero(is_full.dup() * (yi.dup() - xi_3));
            full_sbox_out[i] = yi.dup() * yi * xi;
        }

        // Full-round linear layer M_E.
        apply_external_mds_generic(&mut full_sbox_out);

        // Partial-round linear layer M_I.
        let mut partial_out: [AB::Expr; WIDTH] = core::array::from_fn(|i| {
            if i == 0 {
                z0.dup()
            } else {
                local[COL_STATE + i].into()
            }
        });
        apply_internal_generic(&mut partial_out);

        // Transition to next row on non-final rounds.
        let mut when_trans = builder.when_transition();
        for i in 0..WIDTH {
            let next_i: AB::Expr = next[COL_STATE + i].into();
            let expected =
                is_full.dup() * full_sbox_out[i].dup() + is_partial.dup() * partial_out[i].dup();
            when_trans.assert_zero(not_final.dup() * (next_i - expected));
        }

        // Bind first 6 output lanes to COL_DIGEST on final row (always a full round).
        for i in 0..6 {
            let dig_i: AB::Expr = local[COL_DIGEST + i].into();
            builder.assert_zero(is_final.dup() * (dig_i - full_sbox_out[i].dup()));
        }
    }
}

/// Recursion-tuned 2-row-per-permutation Armored Poseidon AIR gadget (`212` columns, max degree `4`).
///
/// Cuts committed trace width nearly in half compared to [`perm_air`] (`212` vs `412` cols),
/// halving leaf-opening hash work inside recursive verifier AIRs while keeping trace height
/// compact (`2` rows per permutation):
/// - Row `2k` (`IS_HALF0 = 1`): initial `M_E` -> 6 initial full rounds -> partial rounds `0..28` ->
///   constrains `next[0..12]` equal to the post-round-27 state.
/// - Row `2k + 1` (`IS_HALF1 = 1`): partial rounds `28..56` -> 6 terminal full rounds -> output in
///   `COL_OUTPUT = 200..212`.
pub mod perm2_air {
    use super::*;

    pub const HALF_PARTIAL_ROUNDS: usize = PARTIAL_ROUNDS / 2;
    pub const FULL_ROUND_COLS: usize = 2 * WIDTH;
    pub const PARTIAL_ROUND_COLS: usize = 2;

    /// Both halves place the 12-lane entry state at columns `0..12`.
    pub const COL_STATE_IN: usize = 0;

    // Half 0 layout (IS_HALF0 = 1): [input(12) | init_full(144) | partial_0_27(56)] = 212 cols.
    pub const H0_FULL_BASE: usize = WIDTH;
    pub const H0_PARTIAL_BASE: usize = H0_FULL_BASE + HALF_FULL_ROUNDS * FULL_ROUND_COLS;

    // Half 1 layout (IS_HALF1 = 1): [mid_state(12) | partial_28_55(56) | term_full(144)] = 212 cols.
    pub const H1_PARTIAL_BASE: usize = WIDTH;
    pub const H1_FULL_BASE: usize = H1_PARTIAL_BASE + HALF_PARTIAL_ROUNDS * PARTIAL_ROUND_COLS;

    /// Output state column slice on Half 1 rows (`200..212`).
    pub const COL_OUTPUT: usize = H1_FULL_BASE + (HALF_FULL_ROUNDS - 1) * FULL_ROUND_COLS + WIDTH;

    /// Total width (`212` columns).
    pub const PERM2_WIDTH: usize = H1_FULL_BASE + HALF_FULL_ROUNDS * FULL_ROUND_COLS;

    /// Periodic column indices: `[IS_HALF0, IS_HALF1]`.
    pub mod pc {
        pub const IS_HALF0: usize = 0;
        pub const IS_HALF1: usize = 1;
        pub const COUNT: usize = 2;
    }

    /// Fill two consecutive rows (`row0`, `row1`) with the witness for `input`, returning
    /// the 12-element permutation output.
    pub fn fill_pair(
        row0: &mut [Goldilocks],
        row1: &mut [Goldilocks],
        input: [Goldilocks; WIDTH],
    ) -> [Goldilocks; WIDTH] {
        let rc = round_constants();
        row0[COL_STATE_IN..COL_STATE_IN + WIDTH].copy_from_slice(&input);

        let mut state = input;
        apply_external_mds_goldilocks(&mut state);

        // Half 0: 6 initial full rounds.
        for r in 0..HALF_FULL_ROUNDS {
            let base = H0_FULL_BASE + r * FULL_ROUND_COLS;
            for i in 0..WIDTH {
                let (x3, x7) = witness_sbox_7(state[i] + rc.external_initial[r][i]);
                row0[base + i] = x3;
                state[i] = x7;
            }
            apply_external_mds_goldilocks(&mut state);
            row0[base + WIDTH..base + 2 * WIDTH].copy_from_slice(&state);
        }

        // Half 0: partial rounds 0..24.
        for r in 0..HALF_PARTIAL_ROUNDS {
            let base = H0_PARTIAL_BASE + r * PARTIAL_ROUND_COLS;
            let (x3, x7) = witness_sbox_7(state[0] + rc.internal[r]);
            row0[base] = x3;
            row0[base + 1] = x7;
            state[0] = x7;
            apply_internal_goldilocks(&mut state);
        }

        // Half 1 entry state.
        row1[COL_STATE_IN..COL_STATE_IN + WIDTH].copy_from_slice(&state);

        // Half 1: partial rounds 24..48.
        for r in 0..HALF_PARTIAL_ROUNDS {
            let base = H1_PARTIAL_BASE + r * PARTIAL_ROUND_COLS;
            let (x3, x7) = witness_sbox_7(state[0] + rc.internal[HALF_PARTIAL_ROUNDS + r]);
            row1[base] = x3;
            row1[base + 1] = x7;
            state[0] = x7;
            apply_internal_goldilocks(&mut state);
        }

        // Half 1: 6 terminal full rounds.
        for r in 0..HALF_FULL_ROUNDS {
            let base = H1_FULL_BASE + r * FULL_ROUND_COLS;
            for i in 0..WIDTH {
                let (x3, x7) = witness_sbox_7(state[i] + rc.external_terminal[r][i]);
                row1[base + i] = x3;
                state[i] = x7;
            }
            apply_external_mds_goldilocks(&mut state);
            row1[base + WIDTH..base + 2 * WIDTH].copy_from_slice(&state);
        }

        state
    }

    /// Evaluate all 2-row Armored Poseidon permutation constraints (max degree `4`).
    pub fn eval_pair<AB: AirBuilder<F = Goldilocks>>(
        builder: &mut AB,
        local: &[AB::Var],
        next: &[AB::Var],
        is_half0: AB::Expr,
        is_half1: AB::Expr,
    ) {
        let rc = round_constants();

        // --- Half 0 constraints (gated by is_half0) ---
        let mut s0: [AB::Expr; WIDTH] = core::array::from_fn(|i| local[COL_STATE_IN + i].into());
        apply_external_mds_generic(&mut s0);

        for r in 0..HALF_FULL_ROUNDS {
            let base = H0_FULL_BASE + r * FULL_ROUND_COLS;
            for i in 0..WIDTH {
                let x =
                    s0[i].dup() + AB::Expr::from_u64(rc.external_initial[r][i].as_canonical_u64());
                let y: AB::Expr = local[base + i].into();
                let x3 = x.dup() * x.dup() * x.dup();
                builder.assert_zero(is_half0.dup() * (y.dup() - x3));
                s0[i] = y.dup() * y * x;
            }
            apply_external_mds_generic(&mut s0);
            for i in 0..WIDTH {
                let expected: AB::Expr = local[base + WIDTH + i].into();
                builder.assert_zero(is_half0.dup() * (expected.dup() - s0[i].dup()));
                s0[i] = expected;
            }
        }

        for r in 0..HALF_PARTIAL_ROUNDS {
            let base = H0_PARTIAL_BASE + r * PARTIAL_ROUND_COLS;
            let x = s0[0].dup() + AB::Expr::from_u64(rc.internal[r].as_canonical_u64());
            let y: AB::Expr = local[base].into();
            let x3 = x.dup() * x.dup() * x.dup();
            builder.assert_zero(is_half0.dup() * (y.dup() - x3));
            let z = y.dup() * y * x;
            let s_post: AB::Expr = local[base + 1].into();
            builder.assert_zero(is_half0.dup() * (s_post.dup() - z));
            s0[0] = s_post;
            apply_internal_generic(&mut s0);
        }

        // Link Half 0 post-round-23 state to Half 1's entry state in `next`.
        {
            let mut wt = builder.when_transition();
            for (i, lane) in s0.iter().enumerate() {
                let next_in: AB::Expr = next[COL_STATE_IN + i].into();
                wt.assert_zero(is_half0.dup() * (next_in - lane.dup()));
            }
        }

        // --- Half 1 constraints (gated by is_half1) ---
        let mut s1: [AB::Expr; WIDTH] = core::array::from_fn(|i| local[COL_STATE_IN + i].into());

        for r in 0..HALF_PARTIAL_ROUNDS {
            let base = H1_PARTIAL_BASE + r * PARTIAL_ROUND_COLS;
            let x = s1[0].dup()
                + AB::Expr::from_u64(rc.internal[HALF_PARTIAL_ROUNDS + r].as_canonical_u64());
            let y: AB::Expr = local[base].into();
            let x3 = x.dup() * x.dup() * x.dup();
            builder.assert_zero(is_half1.dup() * (y.dup() - x3));
            let z = y.dup() * y * x;
            let s_post: AB::Expr = local[base + 1].into();
            builder.assert_zero(is_half1.dup() * (s_post.dup() - z));
            s1[0] = s_post;
            apply_internal_generic(&mut s1);
        }

        for r in 0..HALF_FULL_ROUNDS {
            let base = H1_FULL_BASE + r * FULL_ROUND_COLS;
            for i in 0..WIDTH {
                let x =
                    s1[i].dup() + AB::Expr::from_u64(rc.external_terminal[r][i].as_canonical_u64());
                let y: AB::Expr = local[base + i].into();
                let x3 = x.dup() * x.dup() * x.dup();
                builder.assert_zero(is_half1.dup() * (y.dup() - x3));
                s1[i] = y.dup() * y * x;
            }
            apply_external_mds_generic(&mut s1);
            for i in 0..WIDTH {
                let expected: AB::Expr = local[base + WIDTH + i].into();
                builder.assert_zero(is_half1.dup() * (expected.dup() - s1[i].dup()));
                s1[i] = expected;
            }
        }
    }
}
