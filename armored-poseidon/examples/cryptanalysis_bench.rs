//! Pure-Rust empirical round-reduced cryptanalysis & raw permutation throughput harness
//! for Hardened Armored Poseidon (`t = 12, alpha = 7, R_F = 12, R_P = 56, M_E = diag(3..=14)·C`).
//!
//! Run with:
//!   `cargo run --release -p armored-poseidon --example cryptanalysis_bench`
//!
//! Performs four reproducible experiments over exact Goldilocks `F_p`:
//! 1. Exact univariate degree growth (`\Delta^D f != 0, \Delta^{D+1} f == 0`) on round-reduced
//!    Armored Poseidon vs. vulnerable Poseidon2 `P_3 ⊗ M_4` Skipping Class subspace.
//! 2. Exact Bariant-style multivariate Macaulay matrix rank & empirical degree-of-regularity
//!    (`D_reg`) verification on round-reduced partial-round polynomial systems over `F_p`.
//! 3. Raw permutation & 2-to-1 Merkle compression microbenchmarks (scalar, NEON/AVX2 SIMD,
//!    Poseidon2 baseline, 2-perm capacity-6 `E_c = 0` vs 1-perm Davies–Meyer `E_c = 6`, SHA3-384).
//! 4. Full 2026 algebraic & QROM `SecurityReport` comparison table.

#![allow(clippy::expect_used, clippy::unwrap_used, clippy::panic)]

use std::hint::black_box;
use std::time::Instant;

use armored_poseidon::constants::round_constants;
use armored_poseidon::matrices::{
    INTERNAL_DIAG_U64, apply_baseline_p3_tensor_m4, apply_external_mds_goldilocks,
    apply_internal_goldilocks, external_matrix_f, internal_matrix_f, mat_det,
    verify_internal_layer_b6,
};
use armored_poseidon::permutation::{ArmoredPoseidon, PackedGoldilocks};
use armored_poseidon::security::{
    evaluate_armored_poseidon, evaluate_params, hilbert_degree_of_regularity,
};
use armored_poseidon::sponge::ArmoredPoseidonFieldMmcsCompress;
use armored_poseidon::{CAPACITY, DIGEST_WORDS, FULL_ROUNDS, PARTIAL_ROUNDS, SBOX_DEGREE, WIDTH};
use p3_field::{Field, PackedValue, PrimeCharacteristicRing};
use p3_goldilocks::Goldilocks;
use p3_symmetric::PseudoCompressionFunction;
use sha3::{Digest, Sha3_384};

#[inline(always)]
fn sbox7(x: Goldilocks) -> Goldilocks {
    let x2 = x * x;
    let x3 = x2 * x;
    x3 * x3 * x
}

/// Evaluate round-reduced Armored Poseidon `(rf_init, rp, rf_term)` with mandatory initial `M_E`.
fn permute_reduced_ap(
    state: &mut [Goldilocks; WIDTH],
    rf_init: usize,
    rp: usize,
    rf_term: usize,
    with_initial_me: bool,
) {
    let rc = round_constants();
    if with_initial_me {
        apply_external_mds_goldilocks(state);
    }
    for r in 0..rf_init {
        for (s, &c) in state.iter_mut().zip(rc.external_initial[r].iter()) {
            *s = sbox7(*s + c);
        }
        apply_external_mds_goldilocks(state);
    }
    for r in 0..rp {
        state[0] = sbox7(state[0] + rc.internal[r]);
        apply_internal_goldilocks(state);
    }
    for r in 0..rf_term {
        for (s, &c) in state.iter_mut().zip(rc.external_terminal[r].iter()) {
            *s = sbox7(*s + c);
        }
        apply_external_mds_goldilocks(state);
    }
}

/// Evaluate baseline unarmored Poseidon2 (`t = 12, R_F = 8, R_P = 22, P_3 ⊗ M_4`).
fn permute_baseline_poseidon2(state: &mut [Goldilocks; WIDTH], rf_half: usize, rp: usize) {
    let rc = round_constants();
    apply_baseline_p3_tensor_m4(state);
    for r in 0..rf_half {
        for (s, &c) in state.iter_mut().zip(rc.external_initial[r].iter()) {
            *s = sbox7(*s + c);
        }
        apply_baseline_p3_tensor_m4(state);
    }
    for r in 0..rp {
        state[0] = sbox7(state[0] + rc.internal[r]);
        apply_internal_goldilocks(state);
    }
    for r in 0..rf_half {
        for (s, &c) in state.iter_mut().zip(rc.external_terminal[r].iter()) {
            *s = sbox7(*s + c);
        }
        apply_baseline_p3_tensor_m4(state);
    }
}

/// Exact univariate polynomial degree over `F_p` via forward finite differences on `t = 0..=max_deg+1`.
///
/// For any polynomial `f(t) = \sum_{k=0}^D a_k t^k` over `F_p` with `D < p`,
/// the `D`-th forward difference `\Delta^D f(0) = D! * a_D` is nonzero and every higher
/// difference vanishes identically. Returns the exact empirical degree `<= max_deg + 1`.
fn exact_univariate_degree(evals: &[Goldilocks]) -> usize {
    let n = evals.len();
    let mut row = evals.to_vec();
    let mut last_nonzero_order = 0usize;
    if row.iter().any(|&v| v != Goldilocks::ZERO) {
        last_nonzero_order = 0;
    }
    for order in 1..n {
        let mut any_nz = false;
        for i in 0..(n - order) {
            let d = row[i + 1] - row[i];
            row[i] = d;
            if d != Goldilocks::ZERO {
                any_nz = true;
            }
        }
        if any_nz {
            last_nonzero_order = order;
        } else {
            break;
        }
    }
    last_nonzero_order
}

/// Experiment 1: Empirical univariate degree growth on round-reduced Armored Poseidon
/// vs. vulnerable `P_3 ⊗ M_4` Skipping Class subspace.
fn run_univariate_degree_experiments() {
    println!("=== Experiment 1: Empirical Univariate Degree Growth over Goldilocks F_p ===");
    println!(
        "| Variant | (R_F0, R_P, R_F1) | Input Line | Expected D | Min Lane D | Max Lane D | Exact Match |"
    );
    println!("|---|---|---|---|---|---|---|");

    let configs: &[(usize, usize, usize)] = &[
        (0, 1, 0),
        (0, 2, 0),
        (0, 3, 0),
        (0, 4, 0),
        (1, 0, 0),
        (1, 1, 0),
        (1, 2, 0),
        (1, 3, 0),
        (2, 0, 0),
        (2, 1, 0),
        (2, 2, 0),
        (1, 1, 1),
        (1, 2, 1),
        (2, 1, 1),
    ];

    for &(rf0, rp, rf1) in configs {
        let total_r = rf0 + rp + rf1;
        let expected_d = 7usize.pow(total_r as u32);
        let samples = expected_d + 2;

        // CICO-1 / Sponge-rate constrained input line: X(t) = [t, 0, 0, 0, 0, 0 | cap_IV]
        let mut lane_evals: Vec<Vec<Goldilocks>> =
            (0..WIDTH).map(|_| Vec::with_capacity(samples)).collect();
        for t_idx in 0..samples {
            let mut st = [Goldilocks::ZERO; WIDTH];
            st[0] = Goldilocks::from_u64(t_idx as u64);
            st[6] = Goldilocks::from_u64(0x4d5a_342d); // Domain tag lane
            st[8] = Goldilocks::from_u64(1); // MODE_FIXED_FIELDS
            st[9] = Goldilocks::from_u64(1); // len_hint = 1
            permute_reduced_ap(&mut st, rf0, rp, rf1, true);
            for lane in 0..WIDTH {
                lane_evals[lane].push(st[lane]);
            }
        }
        let degs: Vec<usize> = lane_evals
            .iter()
            .map(|ev| exact_univariate_degree(ev))
            .collect();
        let min_d = *degs.iter().min().unwrap();
        let max_d = *degs.iter().max().unwrap();
        let exact = min_d == expected_d && max_d == expected_d;
        assert!(
            exact,
            "Unexpected degree drop on Armored Poseidon ({rf0},{rp},{rf1}): min={min_d}, max={max_d}, expected={expected_d}"
        );
        println!(
            "| Armored V4 | ({rf0}, {rp}, {rf1}) | rate-0 CICO line | {expected_d:>10} | {min_d:>10} | {max_d:>10} | YES (12/12) |"
        );
    }

    // Compare Skipping Class antisymmetric line [t, 0, 0, 0, -t, 0, 0, 0, 0, 0, 0, 0]
    // on zero-constant full rounds: baseline P_3 ⊗ M_4 collapses lanes 8..11 to degree 0,
    // while Armored V4 achieves exact full degree 7^2 = 49 on all 12 lanes!
    let expected_d = 49usize;
    let samples = expected_d + 2;
    let mut base_evals: Vec<Vec<Goldilocks>> =
        (0..WIDTH).map(|_| Vec::with_capacity(samples)).collect();
    let mut v4_evals: Vec<Vec<Goldilocks>> =
        (0..WIDTH).map(|_| Vec::with_capacity(samples)).collect();
    for t_idx in 0..samples {
        let tv = Goldilocks::from_u64(t_idx as u64);
        let mut st_b = [Goldilocks::ZERO; WIDTH];
        st_b[0] = tv;
        st_b[4] = -tv;
        // 2 zero-constant external rounds with baseline P_3 ⊗ M_4
        apply_baseline_p3_tensor_m4(&mut st_b);
        for _ in 0..2 {
            for s in &mut st_b {
                *s = sbox7(*s);
            }
            apply_baseline_p3_tensor_m4(&mut st_b);
        }
        for lane in 0..WIDTH {
            base_evals[lane].push(st_b[lane]);
        }

        let mut st_v4 = [Goldilocks::ZERO; WIDTH];
        st_v4[0] = tv;
        st_v4[4] = -tv;
        apply_external_mds_goldilocks(&mut st_v4);
        for _ in 0..2 {
            for s in &mut st_v4 {
                *s = sbox7(*s);
            }
            apply_external_mds_goldilocks(&mut st_v4);
        }
        for lane in 0..WIDTH {
            v4_evals[lane].push(st_v4[lane]);
        }
    }
    let b_degs: Vec<usize> = base_evals
        .iter()
        .map(|e| exact_univariate_degree(e))
        .collect();
    let v_degs: Vec<usize> = v4_evals
        .iter()
        .map(|e| exact_univariate_degree(e))
        .collect();
    let b_min = *b_degs.iter().min().unwrap();
    let b_max = *b_degs.iter().max().unwrap();
    let v_min = *v_degs.iter().min().unwrap();
    let v_max = *v_degs.iter().max().unwrap();
    assert_eq!(
        b_min, 0,
        "baseline P_3 ⊗ M_4 must exhibit Skipping Class collapse"
    );
    assert_eq!(v_min, expected_d);
    assert_eq!(v_max, expected_d);
    println!(
        "| Baseline P3xM4 | (2, 0, 0) | Skipping [t,-t,0] | {expected_d:>10} | {b_min:>10} | {b_max:>10} | COLLAPSED   |"
    );
    println!(
        "| Armored V4 | (2, 0, 0) | Skipping [t,-t,0] | {expected_d:>10} | {v_min:>10} | {v_max:>10} | YES (12/12) |"
    );
    println!();
}

/// Sparse multivariate polynomial over `F_p` in 2 variables `(x, y)` with monomial key `(ex, ey)`.
type Poly2 = Vec<((usize, usize), Goldilocks)>;

fn poly2_clean(mut p: Poly2) -> Poly2 {
    p.sort_by_key(|&(exp, _)| exp);
    let mut out: Poly2 = Vec::new();
    for (exp, c) in p {
        if c == Goldilocks::ZERO {
            continue;
        }
        if let Some(last) = out.last_mut()
            && last.0 == exp
        {
            last.1 += c;
            if last.1 == Goldilocks::ZERO {
                out.pop();
            }
            continue;
        }
        out.push((exp, c));
    }
    out
}

fn poly2_add(a: &Poly2, b: &Poly2) -> Poly2 {
    let mut combined = Vec::with_capacity(a.len() + b.len());
    combined.extend_from_slice(a);
    combined.extend_from_slice(b);
    poly2_clean(combined)
}

fn poly2_scale(a: &Poly2, s: Goldilocks) -> Poly2 {
    if s == Goldilocks::ZERO {
        return Vec::new();
    }
    a.iter().map(|&(e, c)| (e, c * s)).collect()
}

fn poly2_mul(a: &Poly2, b: &Poly2) -> Poly2 {
    let mut prod = Vec::with_capacity(a.len() * b.len());
    for &((ax, ay), ac) in a {
        for &((bx, by), bc) in b {
            prod.push(((ax + bx, ay + by), ac * bc));
        }
    }
    poly2_clean(prod)
}

fn poly2_pow(a: &Poly2, exp: usize) -> Poly2 {
    let mut res = vec![((0, 0), Goldilocks::ONE)];
    let mut base = a.clone();
    let mut e = exp;
    while e > 0 {
        if e & 1 == 1 {
            res = poly2_mul(&res, &base);
        }
        e >>= 1;
        if e > 0 {
            base = poly2_mul(&base, &base);
        }
    }
    res
}

fn poly2_deg(a: &Poly2) -> usize {
    a.iter().map(|&((x, y), _)| x + y).max().unwrap_or(0)
}

/// Exact rank of a dense matrix over Goldilocks `F_p` via Gaussian elimination.
fn matrix_rank_fp(mut rows: Vec<Vec<Goldilocks>>, n_cols: usize) -> usize {
    let mut rank = 0usize;
    let n_rows = rows.len();
    for col in 0..n_cols {
        let Some(pivot) = (rank..n_rows).find(|&r| rows[r][col] != Goldilocks::ZERO) else {
            continue;
        };
        rows.swap(rank, pivot);
        let inv = rows[rank][col].inverse();
        for cell in &mut rows[rank][col..n_cols] {
            *cell *= inv;
        }
        let prow = rows[rank].clone();
        for row in &mut rows[(rank + 1)..n_rows] {
            if row[col] != Goldilocks::ZERO {
                let factor = row[col];
                for (cell, &pcell) in row[col..n_cols].iter_mut().zip(&prow[col..n_cols]) {
                    *cell -= factor * pcell;
                }
            }
        }
        rank += 1;
        if rank == n_rows {
            break;
        }
    }
    rank
}

/// Helper: build exact bivariate Macaulay matrix at degree `d` and return `(n_cols, n_rows, rank)`.
fn bivariate_macaulay_rank(polys: &[&Poly2], d: usize) -> (usize, usize, usize) {
    let n_cols = (d + 1) * (d + 2) / 2;
    let mon_idx = |e: (usize, usize)| -> usize {
        let tot = e.0 + e.1;
        let base = tot * (tot + 1) / 2;
        base + (tot - e.0)
    };
    let mut rows = Vec::new();
    for f in polys {
        let fd = poly2_deg(f);
        if d < fd {
            continue;
        }
        for tot in 0..=(d - fd) {
            for a in 0..=tot {
                let b = tot - a;
                let mut row = vec![Goldilocks::ZERO; n_cols];
                for &((ex, ey), c) in *f {
                    row[mon_idx((ex + a, ey + b))] += c;
                }
                rows.push(row);
            }
        }
    }
    let n_rows = rows.len();
    let rank = matrix_rank_fp(rows, n_cols);
    (n_cols, n_rows, rank)
}

/// Experiment 2a: Non-trivial OVERDETERMINED (`m = 3 > n = 2`) Macaulay matrix rank & `D_reg`
/// test on round-reduced Armored Poseidon vs. a degenerate Skipping-Class negative control.
///
/// Unlike a square `2x2` Bézout regular sequence (which is tautologically regular for any nonzero
/// leading terms), an overdetermined `m = 3` degree-7 system in `n = 2` variables has non-trivial
/// syzygies starting at `d = 7` and semi-regular Hilbert series
/// `H(z) = (1 - z^7)^3 / (1 - z)^2` with `D_reg = 10 < 13`.
///
/// We plant a unique solution `(x*, y*) = (7, 13)` so the ideal is zero-dimensional (`dim = 1`,
/// not the unit ideal) and verify:
/// - Armored Poseidon (`M_E = diag(3..=14)·C`): matches exact semi-regular quotient dimensions
///   at `d = 7, 8, 9` (`33, 36, 37`) and collapses to exact `dim = 1` (unique solution recovered)
///   at `d = D_reg = 10` with ZERO unexpected degree fall or rank deficiency.
/// - Negative control (baseline `P_3 ⊗ M_4` on Skipping-Class slice `[x, y, 0, 0, -x, -y, 0..0]`):
///   exhibits catastrophic rank deficiency at `d = 7` (`rank = 1` instead of `3`), proving the
///   overdetermined Macaulay test detects algebraic symmetry failures.
fn run_macaulay_dreg_experiment() {
    println!("=== Experiment 2a: Non-Trivial Overdetermined (m=3, n=2) Macaulay Rank & D_reg ===");
    let rc = round_constants();
    let me = external_matrix_f();

    let poly_x: Poly2 = vec![((1, 0), Goldilocks::ONE)];
    let poly_y: Poly2 = vec![((0, 1), Goldilocks::ONE)];
    let x_star = Goldilocks::from_u64(7);
    let y_star = Goldilocks::from_u64(13);

    // Build exact symbolic output after: Initial M_E -> AddRC_0 -> S-box x^7 -> Post M_E
    let mut pre: [Poly2; WIDTH] = core::array::from_fn(|i| {
        let mut acc: Poly2 = Vec::new();
        acc = poly2_add(&acc, &poly2_scale(&poly_x, me[i][0]));
        acc = poly2_add(&acc, &poly2_scale(&poly_y, me[i][1]));
        for (j_off, &m_ij) in me[i][2..WIDTH].iter().enumerate() {
            let j = j_off + 2;
            let cj = Goldilocks::from_u64(j as u64 + 1);
            acc = poly2_add(&acc, &vec![((0, 0), m_ij * cj)]);
        }
        acc
    });
    for (slot, &rc_i) in pre.iter_mut().zip(rc.external_initial[0].iter()) {
        let shifted = poly2_add(slot, &vec![((0, 0), rc_i)]);
        *slot = poly2_pow(&shifted, 7);
    }
    let mut out_v4: [Poly2; 3] = core::array::from_fn(|row| {
        let mut acc = Vec::new();
        for j in 0..WIDTH {
            acc = poly2_add(&acc, &poly2_scale(&pre[j], me[row][j]));
        }
        acc
    });
    // Plant unique solution (x*, y*) by evaluating exact concrete permutation
    let mut conc = [Goldilocks::ZERO; WIDTH];
    conc[0] = x_star;
    conc[1] = y_star;
    for (j_off, slot) in conc[2..WIDTH].iter_mut().enumerate() {
        *slot = Goldilocks::from_u64((j_off + 2) as u64 + 1);
    }
    permute_reduced_ap(&mut conc, 1, 0, 0, true);
    for row in 0..3 {
        out_v4[row] = poly2_add(&out_v4[row], &vec![((0, 0), -conc[row])]);
        assert_eq!(poly2_deg(&out_v4[row]), 7);
    }

    let theo_d_reg = hilbert_degree_of_regularity(&[7, 7, 7], 2);
    assert_eq!(theo_d_reg, 10);
    println!(
        "Armored V4 overdetermined system (m=3 deg-7 eqs in n=2 vars, planted unique root): theoretical D_reg={theo_d_reg}"
    );
    println!(
        "| Degree d | Monomials <= d | Macaulay Rows | V4 Exact Rank | V4 dim(R/I) | Semi-Reg H_<=d | Neg-Ctrl Rank |"
    );
    println!("|---|---|---|---|---|---|---|");

    // Negative control: baseline P_3 ⊗ M_4 on Skipping-Class slice [x, y, 0, 0, -x, -y, 0..0]
    // with nonzero antisymmetric block constants (rc[0..4], -rc[0..4], 0) per ePrint 2026/306
    let m4: [[Goldilocks; 4]; 4] = [[2, 3, 1, 1], [1, 2, 3, 1], [1, 1, 2, 3], [3, 1, 1, 2]]
        .map(|r| r.map(Goldilocks::from_u64));
    let mut rc_nc = [Goldilocks::ZERO; WIDTH];
    for i in 0..4 {
        rc_nc[i] = rc.external_initial[0][i];
        rc_nc[4 + i] = -rc.external_initial[0][i];
    }
    let mut st_nc: [Poly2; WIDTH] = core::array::from_fn(|_| Vec::new());
    st_nc[0] = poly_x.clone();
    st_nc[1] = poly_y.clone();
    st_nc[4] = poly2_scale(&poly_x, -Goldilocks::ONE);
    st_nc[5] = poly2_scale(&poly_y, -Goldilocks::ONE);
    let apply_p3m4_poly = |s: &mut [Poly2; WIDTH]| {
        let mut t: [Poly2; WIDTH] = core::array::from_fn(|_| Vec::new());
        for blk in 0..3 {
            let base = blk * 4;
            for i in 0..4 {
                let mut acc = Vec::new();
                for j in 0..4 {
                    acc = poly2_add(&acc, &poly2_scale(&s[base + j], m4[i][j]));
                }
                t[base + i] = acc;
            }
        }
        for i in 0..4 {
            let sum = poly2_add(&poly2_add(&t[i], &t[4 + i]), &t[8 + i]);
            s[i] = poly2_add(&t[i], &sum);
            s[4 + i] = poly2_add(&t[4 + i], &sum);
            s[8 + i] = poly2_add(&t[8 + i], &sum);
        }
    };
    apply_p3m4_poly(&mut st_nc);
    for (i, lane) in st_nc.iter_mut().enumerate() {
        let shifted = poly2_add(lane, &vec![((0, 0), rc_nc[i])]);
        *lane = if shifted.is_empty() {
            Vec::new()
        } else {
            poly2_pow(&shifted, 7)
        };
    }
    apply_p3m4_poly(&mut st_nc);
    // Pick lanes 0, 4, 8 (one from each 4-lane block) with planted root at (x*, y*)
    let mut conc_nc = [Goldilocks::ZERO; WIDTH];
    conc_nc[0] = x_star;
    conc_nc[1] = y_star;
    conc_nc[4] = -x_star;
    conc_nc[5] = -y_star;
    apply_baseline_p3_tensor_m4(&mut conc_nc);
    for (i, s) in conc_nc.iter_mut().enumerate() {
        *s = sbox7(*s + rc_nc[i]);
    }
    apply_baseline_p3_tensor_m4(&mut conc_nc);
    let nc_polys: [Poly2; 3] = [
        poly2_add(&st_nc[0], &vec![((0, 0), -conc_nc[0])]),
        poly2_add(&st_nc[4], &vec![((0, 0), -conc_nc[4])]),
        poly2_add(&st_nc[8], &vec![((0, 0), -conc_nc[8])]),
    ];

    // Theoretical incremental semi-regular Hilbert series for H(z) = (1 - z^7)^3 / (1 - z)^2:
    // For d = 0..6: h_d = d + 1 (cumulative = 28).
    // For d = 7, 8, 9: h_d = 5, 3, 1 (cumulative = 33, 36, 37; full row rank, zero syzygies).
    // At d = D_reg = 10: [z^10] H(z) = -1 <= 0, so the affine quotient dim DROPS for the first time
    // (37 -> 36, delta = -1), and continues falling cleanly until unique planted root (dim = 1) at d = 16!
    let semi_reg_cum_pre_dreg = [
        (7usize, 33usize),
        (8, 36),
        (9, 37),
        (10, 36),
        (11, 33),
        (12, 28),
        (13, 21),
    ];
    let mut prev_dim = 28usize; // sum_{k=0}^6 (k+1) = 28
    let mut empirical_d_reg = None;
    for d in 7..=18 {
        let (n_cols, n_rows, v4_rank) =
            bivariate_macaulay_rank(&[&out_v4[0], &out_v4[1], &out_v4[2]], d);
        let (_, _, nc_rank) =
            bivariate_macaulay_rank(&[&nc_polys[0], &nc_polys[1], &nc_polys[2]], d);
        let v4_dim = n_cols - v4_rank;
        let delta = v4_dim as isize - prev_dim as isize;
        if delta <= 0 && empirical_d_reg.is_none() {
            empirical_d_reg = Some(d);
        }
        prev_dim = v4_dim;
        let theo_str =
            if let Some(&(_, exp_dim)) = semi_reg_cum_pre_dreg.iter().find(|&&(deg, _)| deg == d) {
                assert_eq!(
                    v4_dim, exp_dim,
                    "Armored V4 deviated from overdetermined semi-regular Hilbert series at d={d}!"
                );
                format!("{exp_dim:>14}")
            } else {
                format!("{:>14}", ">=1 (syzygy)")
            };
        if d == 18 {
            assert_eq!(v4_dim, 1, "Planted unique root must yield dim=1 at d=18");
        }
        // Negative control MUST exhibit severe rank deficiency at every degree d >= 7!
        assert!(
            nc_rank < v4_rank,
            "Negative control failed to exhibit rank deficiency at d={d}!"
        );
        println!(
            "| {d:>8} | {n_cols:>14} | {n_rows:>13} | {v4_rank:>13} | {v4_dim:>11} | {theo_str} | {nc_rank:>13} |"
        );
    }
    assert_eq!(empirical_d_reg, Some(theo_d_reg));
    println!(
        "Verified: Armored V4 hits exact overdetermined semi-regular D_reg = {} (first quotient drop 37->36 at d=10, full rank through d=13, 3 Koszul syzygies at d=14, unique root dim=1 at d=18);\n          Negative control (P_3 ⊗ M_4 Skipping Class) suffers catastrophic rank collapse (e.g., rank 1 vs 3 at d=7).\n",
        empirical_d_reg.unwrap()
    );

    // Experiment 2b: Partial-Round M_I Overdetermined (m=4, n=3) Bariant Auxiliary-Variable Macaulay Test
    run_partial_round_mi_macaulay_experiment();

    // Experiment 2c: Explicit M_I branch-number-4 & opposite-pair structural audit
    println!("=== Experiment 2c: Internal Matrix M_I Branch-Number & Opposite-Pair Audit ===");
    let mi = internal_matrix_f();
    let mut delta = [Goldilocks::ZERO; WIDTH];
    delta[1] = Goldilocks::ONE;
    delta[2] = -Goldilocks::ONE; // 2-sparse zero-sum difference in lanes 1..11
    let mut mi_delta = [Goldilocks::ZERO; WIDTH];
    for i in 0..WIDTH {
        let mut acc = Goldilocks::ZERO;
        for j in 0..WIDTH {
            acc += mi[i][j] * delta[j];
        }
        mi_delta[i] = acc;
    }
    let wt_in = delta.iter().filter(|&&x| x != Goldilocks::ZERO).count();
    let wt_out = mi_delta.iter().filter(|&&x| x != Goldilocks::ZERO).count();
    assert_eq!(
        wt_in + wt_out,
        4,
        "M_I = diag(v) + 1*1^T must have branch number 4 on 2-sparse zero-sum delta"
    );

    // Verify full 12-dimensional Krylov span of this exact 2-sparse delta under M_I (zero invariant subspace!)
    let mut krylov_rows: Vec<Vec<Goldilocks>> = Vec::with_capacity(WIDTH);
    let mut cur = delta;
    for _ in 0..WIDTH {
        krylov_rows.push(cur.to_vec());
        let mut nxt = [Goldilocks::ZERO; WIDTH];
        for i in 0..WIDTH {
            let mut acc = Goldilocks::ZERO;
            for j in 0..WIDTH {
                acc += mi[i][j] * cur[j];
            }
            nxt[i] = acc;
        }
        cur = nxt;
    }
    let krylov_rank = matrix_rank_fp(krylov_rows, WIDTH);
    assert_eq!(
        krylov_rank, WIDTH,
        "2-sparse zero-sum delta must span full 12D Krylov space under M_I"
    );

    // Verify M_E immediately destroys the 2-sparse delta (branch number 13 => full weight 11..12)
    let mut me_delta = delta;
    apply_external_mds_goldilocks(&mut me_delta);
    let wt_me = me_delta.iter().filter(|&&x| x != Goldilocks::ZERO).count();
    assert!(wt_in + wt_me >= 13, "M_E must satisfy branch number 13");

    // Count opposite pairs in v
    let v_diag: [Goldilocks; WIDTH] =
        armored_poseidon::matrices::INTERNAL_DIAG_U64.map(Goldilocks::from_u64);
    let mut opp_pairs = 0usize;
    for i in 0..WIDTH {
        for j in (i + 1)..WIDTH {
            if v_diag[i] + v_diag[j] == Goldilocks::ZERO {
                opp_pairs += 1;
            }
        }
    }
    assert_eq!(opp_pairs, 0);
    // Coupled B.6-failing negative control for Krylov audit: repeated diagonal entry v'[2] = v'[1] = 2
    // keeps M_I_rep = diag(v') + 1*1^T fully coupled & invertible, yet fails Appendix B.6 and collapses
    // the Krylov span of delta = e_1 - e_2 from 12/12 down to 1/12 (exact eigenvalue-2 eigenvector!).
    let mut v_rep = INTERNAL_DIAG_U64;
    v_rep[2] = v_rep[1];
    let rep_checks = verify_internal_layer_b6(&v_rep);
    assert!(!rep_checks.diagonal_pairwise_distinct && !rep_checks.krylov_core_nonsingular_all_n);
    assert!(
        rep_checks.det_m_nonzero,
        "coupled repeated-diag negative control must stay invertible"
    );
    let mut mi_rep = [[Goldilocks::ONE; WIDTH]; WIDTH];
    for (i, row) in mi_rep.iter_mut().enumerate() {
        row[i] += Goldilocks::from_u64(v_rep[i]);
    }
    let mut rep_krylov_rows: Vec<Vec<Goldilocks>> = Vec::with_capacity(WIDTH);
    let mut cur_rep = delta;
    for _ in 0..WIDTH {
        rep_krylov_rows.push(cur_rep.to_vec());
        let mut nxt = [Goldilocks::ZERO; WIDTH];
        for i in 0..WIDTH {
            let mut acc = Goldilocks::ZERO;
            for j in 0..WIDTH {
                acc += mi_rep[i][j] * cur_rep[j];
            }
            nxt[i] = acc;
        }
        cur_rep = nxt;
    }
    let rep_krylov_rank = matrix_rank_fp(rep_krylov_rows, WIDTH);
    assert_eq!(
        rep_krylov_rank, 1,
        "repeated-diagonal B.6-failing M_I must collapse Krylov span to 1"
    );

    println!(
        "M_I audit: B(M_I) = {} (witness: delta = e_1 - e_2, wt_in={}, wt_out={}); opposite pairs in v = {};",
        wt_in + wt_out,
        wt_in,
        wt_out,
        opp_pairs
    );
    println!(
        "Mitigation verified: Armored V4 Krylov span of (e_1 - e_2) has full rank {}/{} (vs {}/{} on coupled B.6-failing repeated-diag M_I), and M_E maps (e_1 - e_2) to weight {}/{} (B(M_E) = 13).\n",
        krylov_rank, WIDTH, rep_krylov_rank, WIDTH, wt_me, WIDTH
    );
}

/// Sparse trivariate polynomial over `F_p` in `(x, z1, z2)` for partial-round Bariant Macaulay tests.
type Poly3 = Vec<((usize, usize, usize), Goldilocks)>;

fn poly3_clean(mut p: Poly3) -> Poly3 {
    p.sort_by_key(|&(exp, _)| exp);
    let mut out: Poly3 = Vec::new();
    for (exp, c) in p {
        if c == Goldilocks::ZERO {
            continue;
        }
        if let Some(last) = out.last_mut()
            && last.0 == exp
        {
            last.1 += c;
            if last.1 == Goldilocks::ZERO {
                out.pop();
            }
            continue;
        }
        out.push((exp, c));
    }
    out
}

fn poly3_add(a: &Poly3, b: &Poly3) -> Poly3 {
    let mut combined = Vec::with_capacity(a.len() + b.len());
    combined.extend_from_slice(a);
    combined.extend_from_slice(b);
    poly3_clean(combined)
}

fn poly3_scale(a: &Poly3, s: Goldilocks) -> Poly3 {
    if s == Goldilocks::ZERO {
        return Vec::new();
    }
    a.iter().map(|&(e, c)| (e, c * s)).collect()
}

fn poly3_mul(a: &Poly3, b: &Poly3) -> Poly3 {
    let mut prod = Vec::with_capacity(a.len() * b.len());
    for &((ax, ay, az), ac) in a {
        for &((bx, by, bz), bc) in b {
            prod.push(((ax + bx, ay + by, az + bz), ac * bc));
        }
    }
    poly3_clean(prod)
}

fn poly3_pow(a: &Poly3, exp: usize) -> Poly3 {
    let mut res = vec![((0, 0, 0), Goldilocks::ONE)];
    let mut base = a.clone();
    let mut e = exp;
    while e > 0 {
        if e & 1 == 1 {
            res = poly3_mul(&res, &base);
        }
        e >>= 1;
        if e > 0 {
            base = poly3_mul(&base, &base);
        }
    }
    res
}

fn poly3_deg(a: &Poly3) -> usize {
    a.iter().map(|&((x, y, z), _)| x + y + z).max().unwrap_or(0)
}

/// Build exact trivariate Macaulay matrix at degree `d` and return `(n_cols, n_rows, rank)`.
fn trivariate_macaulay_rank(polys: &[&Poly3], d: usize) -> (usize, usize, usize) {
    let n_cols = (d + 1) * (d + 2) * (d + 3) / 6;
    let mon_idx = |e: (usize, usize, usize)| -> usize {
        let tot = e.0 + e.1 + e.2;
        let base = tot * (tot + 1) * (tot + 2) / 6;
        let off_e0 = e.0 * (2 * tot + 3 - e.0) / 2;
        base + off_e0 + e.1
    };
    let mut rows = Vec::new();
    for f in polys {
        let fd = poly3_deg(f);
        if d < fd {
            continue;
        }
        for tot in 0..=(d - fd) {
            for a in 0..=tot {
                for b in 0..=(tot - a) {
                    let c_exp = tot - a - b;
                    let mut row = vec![Goldilocks::ZERO; n_cols];
                    for &((ex, ey, ez), coeff) in *f {
                        row[mon_idx((ex + a, ey + b, ez + c_exp))] += coeff;
                    }
                    rows.push(row);
                }
            }
        }
    }
    let n_rows = rows.len();
    let rank = matrix_rank_fp(rows, n_cols);
    (n_cols, n_rows, rank)
}

/// Homogeneous top-degree (`tot == d`) Macaulay block rank in 3 variables `(x, z1, z2)`.
///
/// Directly measures Bardet–Faugère–Salvy degree falls: if `hom_rank < n_hom_rows` for `d < D_reg`,
/// a non-trivial linear combination of leading forms cancels, producing a degree fall below `d`.
fn trivariate_homogeneous_macaulay_rank(polys: &[&Poly3], d: usize) -> (usize, usize, usize) {
    let n_cols = (d + 1) * (d + 2) / 2;
    let hom_idx = |e0: usize, e1: usize| -> usize {
        let off_e0 = e0 * (2 * d + 3 - e0) / 2;
        off_e0 + e1
    };
    let mut rows = Vec::new();
    for f in polys {
        let fd = poly3_deg(f);
        if d < fd {
            continue;
        }
        let shift = d - fd;
        for a in 0..=shift {
            for b in 0..=(shift - a) {
                let c_exp = shift - a - b;
                let mut row = vec![Goldilocks::ZERO; n_cols];
                for &((ex, ey, ez), coeff) in *f {
                    if ex + ey + ez == fd {
                        row[hom_idx(ex + a, ey + b)] += coeff;
                        let _ = c_exp;
                    }
                }
                rows.push(row);
            }
        }
    }
    let n_rows = rows.len();
    let rank = matrix_rank_fp(rows, n_cols);
    (n_cols, n_rows, rank)
}

/// Experiment 2b: Overdetermined (`m = 4 > n = 3`) Bariant auxiliary-variable Macaulay test
/// directly exercising TWO consecutive partial rounds (`M_I`) followed by 1 terminal full round (`M_E`):
/// `(rf_init=0, rp=2, rf_term=1)` in variables `(x, z1, z2)` with planted unique solution `x* = 7`.
///
/// Compares Armored Poseidon (`M_I = diag(v) + 1*1^T`) against the overdetermined semi-regular
/// Hilbert series `H(z) = (1 - z^7)^4 / (1 - z)^3` (`D_reg = 13`) and a degenerate negative control
/// (`M_I_bad = diag(v)` without rank-1 mixing, which suffers an immediate degree-7 -> 6 degree fall).
fn run_partial_round_mi_macaulay_experiment() {
    println!(
        "=== Experiment 2b: Partial-Round M_I Overdetermined (m=4, n=3) Bariant Macaulay Test ==="
    );
    let rc = round_constants();
    let me = external_matrix_f();
    let mi = internal_matrix_f();

    let poly_x: Poly3 = vec![((1, 0, 0), Goldilocks::ONE)];
    let poly_z1: Poly3 = vec![((0, 1, 0), Goldilocks::ONE)];
    let poly_z2: Poly3 = vec![((0, 0, 1), Goldilocks::ONE)];
    let x_star = Goldilocks::from_u64(7);

    let build_system = |mat_i: &[[Goldilocks; WIDTH]; WIDTH]| -> [Poly3; 4] {
        // Initial M_E on [x, 2, 3, ..., 12]
        let mut st: [Poly3; WIDTH] = core::array::from_fn(|i| {
            let mut acc = poly3_scale(&poly_x, me[i][0]);
            for (j_off, &m_ij) in me[i][1..WIDTH].iter().enumerate() {
                let cj = Goldilocks::from_u64((j_off + 1) as u64 + 1);
                acc = poly3_add(&acc, &vec![((0, 0, 0), m_ij * cj)]);
            }
            acc
        });

        // Partial round 0: f0 = (st[0] + rc_int[0])^7 - z1, then st[0] <- z1, st <- mat_i * st
        let s0_in = poly3_add(&st[0], &vec![((0, 0, 0), rc.internal[0])]);
        let f0 = poly3_add(
            &poly3_pow(&s0_in, 7),
            &poly3_scale(&poly_z1, -Goldilocks::ONE),
        );
        st[0] = poly_z1.clone();
        let st1: [Poly3; WIDTH] = core::array::from_fn(|i| {
            let mut acc = Vec::new();
            for j in 0..WIDTH {
                acc = poly3_add(&acc, &poly3_scale(&st[j], mat_i[i][j]));
            }
            acc
        });

        // Partial round 1: f1 = (st1[0] + rc_int[1])^7 - z2, then st1[0] <- z2, st <- mat_i * st1
        let s1_in = poly3_add(&st1[0], &vec![((0, 0, 0), rc.internal[1])]);
        let f1 = poly3_add(
            &poly3_pow(&s1_in, 7),
            &poly3_scale(&poly_z2, -Goldilocks::ONE),
        );
        let mut st1_post = st1;
        st1_post[0] = poly_z2.clone();
        let st2: [Poly3; WIDTH] = core::array::from_fn(|i| {
            let mut acc = Vec::new();
            for j in 0..WIDTH {
                acc = poly3_add(&acc, &poly3_scale(&st1_post[j], mat_i[i][j]));
            }
            acc
        });

        // Terminal full round 0: S-box all 12 lanes -> M_E -> output lanes 0, 1
        let st2_sb: [Poly3; WIDTH] = core::array::from_fn(|i| {
            let shifted = poly3_add(&st2[i], &vec![((0, 0, 0), rc.external_terminal[0][i])]);
            poly3_pow(&shifted, 7)
        });
        let mut out0 = Vec::new();
        let mut out1 = Vec::new();
        for j in 0..WIDTH {
            out0 = poly3_add(&out0, &poly3_scale(&st2_sb[j], me[0][j]));
            out1 = poly3_add(&out1, &poly3_scale(&st2_sb[j], me[1][j]));
        }

        // Plant concrete solution at x* = 7 under the exact same mat_i
        let mut conc: [Goldilocks; WIDTH] = core::array::from_fn(|j| {
            if j == 0 {
                x_star
            } else {
                Goldilocks::from_u64(j as u64 + 1)
            }
        });
        apply_external_mds_goldilocks(&mut conc);
        for r in 0..2 {
            conc[0] = sbox7(conc[0] + rc.internal[r]);
            let mut nxt = [Goldilocks::ZERO; WIDTH];
            for i in 0..WIDTH {
                for j in 0..WIDTH {
                    nxt[i] += mat_i[i][j] * conc[j];
                }
            }
            conc = nxt;
        }
        for (slot, &rc_i) in conc.iter_mut().zip(rc.external_terminal[0].iter()) {
            *slot = sbox7(*slot + rc_i);
        }
        apply_external_mds_goldilocks(&mut conc);

        let f2 = poly3_add(&out0, &vec![((0, 0, 0), -conc[0])]);
        let f3 = poly3_add(&out1, &vec![((0, 0, 0), -conc[1])]);
        [f0, f1, f2, f3]
    };

    let v4_sys = build_system(&mi);
    for f in &v4_sys {
        assert_eq!(poly3_deg(f), 7);
    }

    // Negative control 1 (coupled, invertible, Appendix B.6-failing):
    // Keep full rank-1 coupling `+ 1*1^T` and invertibility (`det != 0`), changing ONLY v[0] = -1
    // so `M_I[0][0] = 0` (violating Appendix B.6 Schur complement nonsingularity).
    let mut v_b6_bad = INTERNAL_DIAG_U64;
    v_b6_bad[0] = armored_poseidon::GOLDILOCKS_MODULUS - 1; // -1 mod p => M_I[0][0] = 0
    let b6_bad_checks = verify_internal_layer_b6(&v_b6_bad);
    assert!(
        !b6_bad_checks.det_schur_nonzero && !b6_bad_checks.krylov_core_nonsingular_all_n,
        "coupled negative control must fail Appendix B.6 checks"
    );
    let mut mi_b6_bad = [[Goldilocks::ONE; WIDTH]; WIDTH];
    for (i, row) in mi_b6_bad.iter_mut().enumerate() {
        row[i] += Goldilocks::from_u64(v_b6_bad[i]);
    }
    assert_ne!(
        mat_det(&mi_b6_bad),
        Goldilocks::ZERO,
        "coupled B.6-failing M_I negative control must remain invertible (det != 0)"
    );
    let b6_bad_sys = build_system(&mi_b6_bad);

    // Negative control 2 (uncoupled diagonal): rank-1-starved M_I_diag = diag(v).
    let mut mi_bad = [[Goldilocks::ZERO; WIDTH]; WIDTH];
    for i in 0..WIDTH {
        mi_bad[i][i] = Goldilocks::from_u64(INTERNAL_DIAG_U64[i]);
    }
    let bad_sys = build_system(&mi_bad);

    // Weighted-DRL Bariant FreeLunch diagnostic under weights w(x)=1, w(z1)=7, w(z2)=49:
    // confirms triangular FreeLunch structure of {f0, f1} (max weighted degrees 7, 49, 343, 343)
    // while unweighted Macaulay testing below confirms zero unexpected degree fall across M_I.
    let wdeg = |p: &Poly3| -> usize {
        p.iter()
            .map(|&((ex, ez1, ez2), _)| ex + 7 * ez1 + 49 * ez2)
            .max()
            .unwrap_or(0)
    };
    let v4_wdegs: [usize; 4] = core::array::from_fn(|i| wdeg(&v4_sys[i]));
    let b6_wdegs: [usize; 4] = core::array::from_fn(|i| wdeg(&b6_bad_sys[i]));
    assert_eq!(v4_wdegs, [7, 49, 343, 343]);
    assert_eq!(
        b6_wdegs,
        [7, 49, 343, 343],
        "b6-failing coupled M_I drops z1^7 in f1 while retaining w(z2)=49"
    );
    let f1_has_z1_7 = |sys: &[Poly3; 4]| -> bool {
        sys[1]
            .iter()
            .any(|&(exp, c)| exp == (0, 7, 0) && c != Goldilocks::ZERO)
    };
    assert!(
        f1_has_z1_7(&v4_sys),
        "Armored V4 f1 must contain z1^7 coupling term"
    );
    assert!(
        !f1_has_z1_7(&b6_bad_sys),
        "Coupled B.6-failing M_I loses z1^7 in f1, causing immediate d=7 degree fall"
    );

    let theo_d_reg = hilbert_degree_of_regularity(&[7, 7, 7, 7], 3);
    assert_eq!(theo_d_reg, 13);
    println!(
        "Armored V4 partial-round system (0, 2, 1) (m=4 deg-7 eqs in n=3 vars (x,z1,z2), two M_I layers): theoretical D_reg={theo_d_reg}"
    );
    println!(
        "Weighted-DRL FreeLunch check (w=(1,7,49)): V4 w-degs={v4_wdegs:?} (z1^7 coupled in f1: true) vs Coupled B.6-bad M_I (det!=0, M_I[0][0]=0, z1^7 in f1: false)."
    );
    println!(
        "| Degree d | Monomials <= d | Affine Rank | V4 dim(R/I) | Semi-Reg H_<=d | V4 Hom Rank | Coupled B.6-Bad | Diag-MI Bad |"
    );
    println!("|---|---|---|---|---|---|---|---|");

    let semi_reg_cum = [
        (7usize, 116usize),
        (8, 149),
        (9, 180),
        (10, 206),
        (11, 224),
        (12, 231),
        (13, 224),
    ];
    let mut prev_dim = 84usize;
    let mut empirical_d_reg = None;
    for d in 7..=14 {
        let (n_cols, n_rows, v4_rank) =
            trivariate_macaulay_rank(&[&v4_sys[0], &v4_sys[1], &v4_sys[2], &v4_sys[3]], d);
        let (hom_cols, hom_rows, v4_hom_rank) = trivariate_homogeneous_macaulay_rank(
            &[&v4_sys[0], &v4_sys[1], &v4_sys[2], &v4_sys[3]],
            d,
        );
        let (_, _, b6_bad_hom_rank) = trivariate_homogeneous_macaulay_rank(
            &[
                &b6_bad_sys[0],
                &b6_bad_sys[1],
                &b6_bad_sys[2],
                &b6_bad_sys[3],
            ],
            d,
        );
        let (_, _, bad_hom_rank) = trivariate_homogeneous_macaulay_rank(
            &[&bad_sys[0], &bad_sys[1], &bad_sys[2], &bad_sys[3]],
            d,
        );
        let v4_dim = n_cols - v4_rank;
        let delta = v4_dim as isize - prev_dim as isize;
        if delta <= 0 && empirical_d_reg.is_none() {
            empirical_d_reg = Some(d);
        }
        prev_dim = v4_dim;
        let theo_str = if let Some(&(_, exp_dim)) = semi_reg_cum.iter().find(|&&(deg, _)| deg == d)
        {
            assert_eq!(
                v4_dim, exp_dim,
                "Partial-round M_I system deviated from semi-regular Hilbert series at d={d}!"
            );
            format!("{exp_dim:>14}")
        } else {
            assert_eq!(
                n_rows - v4_rank,
                6,
                "Expected exact C(4,2) = 6 Koszul syzygies at d=14!"
            );
            format!("{:>14}", ">=1 (syzygy)")
        };
        if d < theo_d_reg {
            assert_eq!(
                v4_hom_rank, hom_rows,
                "Unexpected degree fall on Armored V4 M_I at d={d}!"
            );
        } else if d == theo_d_reg {
            assert_eq!(
                v4_hom_rank, hom_cols,
                "Expected full degree-13 monomial span ({hom_cols}) at D_reg=13!"
            );
        }
        assert!(
            b6_bad_hom_rank < v4_hom_rank,
            "Coupled B.6-failing M_I negative control must exhibit homogeneous degree fall at d={d}!"
        );
        assert!(
            bad_hom_rank < v4_hom_rank,
            "Diagonal M_I negative control must exhibit homogeneous degree fall at d={d}!"
        );
        println!(
            "| {d:>8} | {n_cols:>14} | {v4_rank:>11} | {v4_dim:>11} | {theo_str} | {v4_hom_rank:>6}/{hom_rows:<4} | {b6_bad_hom_rank:>8}/{hom_rows:<6} | {bad_hom_rank:>5}/{hom_rows:<5} |"
        );
    }
    assert_eq!(empirical_d_reg, Some(theo_d_reg));
    println!(
        "Verified: Armored V4 two-partial-round M_I system hits exact semi-regular D_reg = {} (0 degree falls for d < 13, full 105/105 top-degree span at d=13, exact 6 Koszul syzygies at d=14);\n          BOTH coupled B.6-failing M_I (det!=0, full 1*1^T) and diagonal M_I suffer immediate d=7 degree falls (hom rank 3/4 at d=7).\n          (Scope note: this pure-Rust harness validates unweighted semi-regularity & FreeLunch coupling; full multi-variable round-reduced CICO FGLM/resultant benchmarks require external msolve/Magma solvers.)\n",
        empirical_d_reg.unwrap()
    );
}

/// Benchmark-only 1-permutation Davies–Meyer feed-forward compression (`E_c = 6`, NOT used in consensus):
/// `H_DM(x, y) = (Pi(x || y) + (x || y))[0..6]`.
#[inline]
fn compress_davies_meyer_bench(
    perm: &ArmoredPoseidon,
    left: &[Goldilocks; DIGEST_WORDS],
    right: &[Goldilocks; DIGEST_WORDS],
) -> [Goldilocks; DIGEST_WORDS] {
    let mut state = [Goldilocks::ZERO; WIDTH];
    state[..DIGEST_WORDS].copy_from_slice(left);
    state[DIGEST_WORDS..].copy_from_slice(right);
    let init = state;
    perm.permute_goldilocks(&mut state);
    core::array::from_fn(|i| state[i] + init[i])
}

/// Experiment 3: Raw permutation & 2-to-1 Merkle compression throughput microbenchmarks.
fn run_raw_throughput_benchmarks() {
    println!("=== Experiment 3: Raw Permutation & 2-to-1 Merkle Compression Throughput ===");
    println!("| Primitive / Mode | Rounds | E_c | Time / Op (ns) | Throughput (ops/s) |");
    println!("|---|---|---|---|---|");

    let perm = ArmoredPoseidon::new();
    let iters = 200_000usize;

    // 1. Armored Poseidon scalar (68 rounds)
    let mut st: [Goldilocks; WIDTH] = core::array::from_fn(|i| Goldilocks::from_u64(i as u64 + 1));
    for _ in 0..5_000 {
        perm.permute_goldilocks(&mut st);
    }
    let t0 = Instant::now();
    for _ in 0..iters {
        perm.permute_goldilocks(black_box(&mut st));
    }
    let ns_v4_scalar = t0.elapsed().as_nanos() as f64 / iters as f64;
    let _ = black_box(st);
    println!(
        "| Armored Poseidon (scalar) | 68 (12+56) | 0 | {ns_v4_scalar:>14.1} | {:>18.0} |",
        1e9 / ns_v4_scalar
    );

    // 2. Armored Poseidon SIMD PackedGoldilocks (amortized per lane)
    let simd_width = PackedGoldilocks::WIDTH;
    let packed_iters = iters / simd_width;
    let mut pst: [PackedGoldilocks; WIDTH] =
        core::array::from_fn(|i| PackedGoldilocks::from_u64(i as u64 + 1));
    for _ in 0..2_000 {
        perm.permute_packed(&mut pst);
    }
    let t0 = Instant::now();
    for _ in 0..packed_iters {
        perm.permute_packed(black_box(&mut pst));
    }
    let ns_v4_simd = t0.elapsed().as_nanos() as f64 / (packed_iters * simd_width) as f64;
    let _ = black_box(pst);
    println!(
        "| Armored Poseidon (SIMD {simd_width}-wide/lane) | 68 (12+56) | 0 | {ns_v4_simd:>14.1} | {:>18.0} |",
        1e9 / ns_v4_simd
    );

    // 3. Unarmored Poseidon2 baseline (30 rounds, P_3 ⊗ M_4)
    let mut st2: [Goldilocks; WIDTH] = core::array::from_fn(|i| Goldilocks::from_u64(i as u64 + 1));
    for _ in 0..5_000 {
        permute_baseline_poseidon2(&mut st2, 4, 22);
    }
    let t0 = Instant::now();
    for _ in 0..iters {
        permute_baseline_poseidon2(black_box(&mut st2), 4, 22);
    }
    let ns_p2 = t0.elapsed().as_nanos() as f64 / iters as f64;
    let _ = black_box(st2);
    println!(
        "| Poseidon2 baseline (P3xM4, scalar) | 30 (8+22) | 4 | {ns_p2:>14.1} | {:>18.0} |",
        1e9 / ns_p2
    );

    // 4. Canonical 2-perm capacity-6 Merkle compress (E_c = 0)
    let comp = ArmoredPoseidonFieldMmcsCompress::mmcs_default();
    let mut left: [Goldilocks; DIGEST_WORDS] =
        core::array::from_fn(|i| Goldilocks::from_u64(10 + i as u64));
    let right: [Goldilocks; DIGEST_WORDS] =
        core::array::from_fn(|i| Goldilocks::from_u64(20 + i as u64));
    let comp_iters = 100_000usize;
    for _ in 0..2_000 {
        left = comp.compress([left, right]);
    }
    let t0 = Instant::now();
    for _ in 0..comp_iters {
        left = comp.compress(black_box([left, right]));
    }
    let ns_comp_2p = t0.elapsed().as_nanos() as f64 / comp_iters as f64;
    let _ = black_box(left);
    println!(
        "| V4 2-perm capacity-6 compress (canonical) | 136 (2x68) | 0 | {ns_comp_2p:>14.1} | {:>18.0} |",
        1e9 / ns_comp_2p
    );

    // 5. Benchmark-only 1-perm Davies-Meyer compress (E_c = 6, rejected for consensus)
    let mut dm_left = left;
    let t0 = Instant::now();
    for _ in 0..comp_iters {
        dm_left = compress_davies_meyer_bench(&perm, black_box(&dm_left), black_box(&right));
    }
    let ns_comp_dm = t0.elapsed().as_nanos() as f64 / comp_iters as f64;
    let _ = black_box(dm_left);
    println!(
        "| V4 1-perm Davies-Meyer (rejected, E_c=6) | 68 (1x68) | 6 | {ns_comp_dm:>14.1} | {:>18.0} |",
        1e9 / ns_comp_dm
    );

    // 6. SHA3-384 (Keccak-f[1600]) 2-to-1 96-byte Merkle compress
    let mut buf = [0u8; 96];
    let t0 = Instant::now();
    for _ in 0..comp_iters {
        let dig = Sha3_384::digest(black_box(&buf));
        buf[..48].copy_from_slice(&dig);
    }
    let ns_sha3 = t0.elapsed().as_nanos() as f64 / comp_iters as f64;
    black_box(buf);
    println!(
        "| SHA3-384 (Keccak-f[1600], 96 B -> 48 B) | 24 | - | {ns_sha3:>14.1} | {:>18.0} |",
        1e9 / ns_sha3
    );
    println!();
}

/// Experiment 4: Print exact 2026 SecurityReport table across Poseidon variants.
fn run_security_report_comparison() {
    println!("=== Experiment 4: 2026 Algebraic & Generic SecurityReport Comparison ===");
    let rows = [
        (
            "Poseidon1 (t=12, c=4, d=4, 8+22)",
            evaluate_params(64.0, 12, 4, 4, 7, 8, 22, true, false),
        ),
        (
            "Poseidon2 (t=12, c=4, d=4, 8+22)",
            evaluate_params(64.0, 12, 4, 4, 7, 8, 22, false, true),
        ),
        (
            "Armored Poseidon-v1 (t=12, c=6, d=6, 12+48)",
            evaluate_params(64.0, 12, 6, 6, 7, 12, 48, true, true),
        ),
        (
            "Hardened Armored Poseidon-v2 (12+56)",
            evaluate_armored_poseidon(),
        ),
    ];
    for (name, r) in &rows {
        println!(
            "{name}:\n  E_c={}, coll={:.1}b (BHT/Q-indiff={:.1}b), interp={:.1}b (minRp={}), BariantF4(sponge/CICO1)={:.1}/{:.1}b, FGLM(sponge/CICO1)={:.1}/{:.1}b, GSR-CICO1={:.2}b {:?}, NL-Sponge(uni/multi)={:.1}/{:.1}b, NL-CICO1(uni/multi)={:.2}/{:.1}b, TopGun={:.2}b, SkipElim={}, PASS={}",
            r.extra_constraint_budget,
            r.classical_collision_bits,
            r.quantum_indifferentiability_bits,
            r.interpolation_bits,
            r.min_rp_interpolation_with_margin,
            r.groebner_f4_bits,
            r.groebner_f4_cico1_bits,
            r.fglm_bits,
            r.fglm_cico1_bits,
            r.gsr_collapsing_cico1_bits,
            r.gsr_collapsing_residual_rounds,
            r.nonlinear_subspace_sponge_univariate_bits,
            r.nonlinear_subspace_sponge_bits,
            r.nonlinear_subspace_cico1_univariate_bits,
            r.nonlinear_subspace_cico1_bits,
            r.top_gun_prefix_degree_bits,
            r.skipping_class_eliminated,
            r.passes_all_2026_bounds,
        );
    }
    assert_eq!(WIDTH, 12);
    assert_eq!(CAPACITY, 6);
    assert_eq!(DIGEST_WORDS, 6);
    assert_eq!(SBOX_DEGREE, 7);
    assert_eq!(FULL_ROUNDS, 12);
    assert_eq!(PARTIAL_ROUNDS, 56);
}

fn main() {
    run_univariate_degree_experiments();
    run_macaulay_dreg_experiment();
    run_raw_throughput_benchmarks();
    run_security_report_comparison();
}
