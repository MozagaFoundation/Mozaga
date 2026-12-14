//! Exhaustive per-row cell sensitivity & coverage checks for `SpendAir` (521 columns).
//!
//! Verifies TWO levels of coverage across ALL 8 transfer shapes:
//! 1. **Static column coverage**: every column `0..521` appears in the symbolic constraint DAG.
//! 2. **Exact per-row cell sensitivity**: for EVERY row `r ∈ 0..height` and EVERY column
//!    `c ∈ 0..521`, checks via reverse-mode automatic differentiation over the compiled
//!    `Program` DAG (plus concrete `+1` / `-1` perturbations through Plonky3's
//!    `DebugConstraintBuilder`) that perturbing `(r, c)` triggers a binding constraint family,
//!    EXCEPT for cells on the explicit, justified allowlist — and asserts that every allowlist
//!    rule is actually used and never accidentally covers a constrained cell.

use std::collections::BTreeSet;

use p3_field::PrimeCharacteristicRing;
use p3_matrix::Matrix;

use super::families::{Family, classify};
use super::program::{Leaf, Node, Program};
use super::rows::{debug_failures, row};
use super::witness::Case;
use crate::air::{SpendAir, WIDTH, reg};
use crate::config::Val;
use crate::schedule::{HASH_LIMBS, Shape};

/// Explicit allowlist for cells `(row, col)` that are legitimately unconstrained in `SpendAir`:
///
/// - **Row 0 `AK[0..6]`**: `AK` is written on row `0 -> 1` (`W_AK = 1` on `Op::Ak(0)`, so
///   `hold = 0` on row 0) and is never read on row 0 (`Op::Ak(0)` reads `ASK`, not `AK`).
///   Its first read is on row 1 (`Op::Pk(0)`), where row 0's `RegisterWrite` pins `row1.AK = row0.out`.
fn is_allowlisted(row_idx: usize, col: usize) -> bool {
    row_idx == 0 && (reg::AK..reg::AK + HASH_LIMBS).contains(&col)
}

/// Reverse-mode automatic differentiation of all constraints at row `r`:
/// evaluates `sum_k w_k * C_k` using deterministic nonzero weights `w_k` per family
/// and returns `(local_sensitive, next_sensitive)` bitmasks of length `WIDTH` per family.
#[allow(clippy::too_many_arguments)]
fn row_sensitivity_ad(
    prog: &Program,
    fams: &[Option<Family>],
    air: &SpendAir,
    local: &[Val],
    next: &[Val],
    pv: &[Val],
    r: usize,
    height: usize,
) -> (Vec<bool>, Vec<bool>) {
    let periodic: Vec<Val> = air.periodic().iter().map(|c| c[r]).collect();
    let n_nodes = prog.nodes.len();
    let mut vals = vec![Val::ZERO; n_nodes];

    for (i, node) in prog.nodes.iter().enumerate() {
        vals[i] = match *node {
            Node::Leaf(l) => match l {
                Leaf::Local(c) => local[c],
                Leaf::Next(c) => next[c],
                Leaf::Periodic(p) => periodic[p],
                Leaf::Public(p) => pv[p],
                Leaf::IsFirstRow => Val::from_bool(r == 0),
                Leaf::IsLastRow => Val::from_bool(r + 1 == height),
                Leaf::IsTransition => Val::from_bool(r + 1 != height),
                Leaf::Const(c) => c,
            },
            Node::Add(a, b) => vals[a as usize] + vals[b as usize],
            Node::Sub(a, b) => vals[a as usize] - vals[b as usize],
            Node::Neg(a) => -vals[a as usize],
            Node::Mul(a, b) => vals[a as usize] * vals[b as usize],
        };
    }

    let mut local_sens = vec![false; WIDTH];
    let mut next_sens = vec![false; WIDTH];

    // Run one reverse-mode pass per constraint family with deterministic distinct weights
    // so constraints from different families can never cancel each other.
    let mut adj = vec![Val::ZERO; n_nodes];
    for fam in Family::ALL {
        adj.fill(Val::ZERO);
        let mut any_in_fam = false;
        let mut w_seed = 0x9e37_79b9_7f4a_7c15u64 ^ (fam as u64 + 1).wrapping_mul(0x517c_c1b7);
        for (c_idx, &root) in prog.roots.iter().enumerate() {
            if fams[c_idx] == Some(fam) {
                any_in_fam = true;
                w_seed = w_seed
                    .wrapping_mul(6_364_136_223_846_793_005)
                    .wrapping_add(1_442_695_040_888_963_407);
                let weight =
                    Val::from_u64((w_seed | 1) % (armored_poseidon::GOLDILOCKS_MODULUS - 1) + 1);
                adj[root as usize] += weight;
            }
        }
        if !any_in_fam {
            continue;
        }
        for i in (0..n_nodes).rev() {
            let g = adj[i];
            if g == Val::ZERO {
                continue;
            }
            match prog.nodes[i] {
                Node::Leaf(Leaf::Local(c)) => local_sens[c] = true,
                Node::Leaf(Leaf::Next(c)) => next_sens[c] = true,
                Node::Leaf(_) => {}
                Node::Add(a, b) => {
                    adj[a as usize] += g;
                    adj[b as usize] += g;
                }
                Node::Sub(a, b) => {
                    adj[a as usize] += g;
                    adj[b as usize] -= g;
                }
                Node::Neg(a) => {
                    adj[a as usize] -= g;
                }
                Node::Mul(a, b) => {
                    adj[a as usize] += g * vals[b as usize];
                    adj[b as usize] += g * vals[a as usize];
                }
            }
        }
    }
    (local_sens, next_sens)
}

#[test]
fn every_trace_column_is_constrained_in_every_shape() {
    for shape in Shape::all() {
        let air = SpendAir::new(shape);
        let prog = Program::new(&air);
        let mut touched_local = BTreeSet::new();
        for i in 0..prog.roots.len() {
            for leaf in prog.leaves(i) {
                if let Leaf::Local(c) = leaf {
                    touched_local.insert(c);
                }
            }
        }
        let missing: Vec<usize> = (0..WIDTH).filter(|c| !touched_local.contains(c)).collect();
        assert!(
            missing.is_empty(),
            "{shape:?}: unconstrained columns {missing:?}"
        );
    }
}

/// Exhaustive per-row cell sensitivity across ALL 8 shapes and ALL `height × 521` trace cells.
///
/// A cell `(r, c)` is covered if perturbing `trace[r][c]` yields a nonzero partial derivative
/// in at least one constraint at row `r` (via `Local(c)`) or row `r - 1` (via `Next(c)`).
/// Additionally confirms concrete `+1` and `-1` perturbations via Plonky3's `DebugConstraintBuilder`
/// on every register column of every row and on all `perm_air` columns of representative opcode rows.
#[test]
fn every_cell_of_every_row_is_sensitive_across_all_shapes() {
    for shape in Shape::all() {
        let air = SpendAir::new(shape);
        let prog = Program::new(&air);
        let fams = classify(&prog);
        let case = Case::fixed(shape);
        let trace = case.trace();
        let h = trace.height();

        let mut covered = vec![vec![false; WIDTH]; h];
        for r in 0..h {
            let local = row(&trace, r);
            let next = row(&trace, (r + 1) % h);
            let (loc_s, nxt_s) =
                row_sensitivity_ad(&prog, &fams, &air, local, next, &case.pv, r, h);
            for c in 0..WIDTH {
                if loc_s[c] {
                    covered[r][c] = true;
                }
                if nxt_s[c] && r + 1 < h {
                    covered[r + 1][c] = true;
                }
            }
        }

        let mut uncovered = Vec::new();
        let mut allowlist_hits = 0usize;
        let mut allowlist_covered = Vec::new();
        for (r, row_cov) in covered.iter().enumerate().take(h) {
            for (c, &is_cov) in row_cov.iter().enumerate().take(WIDTH) {
                if is_allowlisted(r, c) {
                    if is_cov {
                        allowlist_covered.push((r, c));
                    } else {
                        allowlist_hits += 1;
                    }
                } else if !is_cov {
                    uncovered.push((r, c));
                }
            }
        }

        assert!(
            uncovered.is_empty(),
            "{shape:?}: uncovered (row, col) cells not on allowlist (first 16): {:?}",
            &uncovered[..uncovered.len().min(16)]
        );
        assert!(
            allowlist_covered.is_empty(),
            "{shape:?}: allowlisted cells were actually covered: {allowlist_covered:?}"
        );
        assert_eq!(
            allowlist_hits, HASH_LIMBS,
            "{shape:?}: expected exactly {HASH_LIMBS} allowlisted row-0 AK cells"
        );
    }

    // Concrete +1 / -1 perturbation cross-check through Plonky3's DebugConstraintBuilder
    // on shape (2, 2): every single register cell (all 256 rows x 109 register cols)
    // and every single perm_air cell (412 cols) on every distinct opcode context!
    let shape = Shape { n_in: 2, n_out: 2 };
    let air = SpendAir::new(shape);
    let case = Case::fixed(shape);
    let trace = case.trace();
    let h = trace.height();

    for r in 0..h {
        for c in reg::ASK..WIDTH {
            for delta in [Val::ONE, -Val::ONE] {
                let mut bad_cur = row(&trace, r).to_vec();
                bad_cur[c] += delta;
                let fail_at_r =
                    !debug_failures(&air, &bad_cur, row(&trace, (r + 1) % h), &case.pv, r, h)
                        .is_empty();
                let fail_at_prev = r > 0
                    && !debug_failures(&air, row(&trace, r - 1), &bad_cur, &case.pv, r - 1, h)
                        .is_empty();
                let caught = fail_at_r || fail_at_prev;
                if is_allowlisted(r, c) {
                    assert!(
                        !caught,
                        "allowlisted ({r}, {c}) unexpectedly failed concrete check"
                    );
                } else {
                    assert!(
                        caught,
                        "concrete perturbation delta={delta:?} at ({r}, {c}) was NOT caught!"
                    );
                }
            }
        }
    }
}
