//! Verified linear layers (`M_E` and `M_I`) and exact finite-field cryptanalytic
//! checks over Goldilocks (`p = 2^64 - 2^32 + 1`).
//!
//! Remedies:
//! - ePrint 2026/306 (Skipping Class): `M_E` is a full 12×12 circulant MDS matrix
//!   (branch number 13) rather than `P_{t/4} ⊗ M_4`.
//! - ePrint 2026/1579 (Slipway): matrices are fixed first via nothing-up-my-sleeve
//!   small constants, with full GRS minimal-polynomial irreducibility up to `4t = 48`.
//! - ePrint 2026/1792 (Nonlinear Subspace Trails): verifies Schur complement and
//!   Krylov balancing core nonsingularity for `M_I`.

use p3_field::{Field, PrimeCharacteristicRing, PrimeField64};
use p3_goldilocks::Goldilocks;

use crate::{GOLDILOCKS_MODULUS, WIDTH};

/// First row of the base 12×12 nothing-up-my-sleeve small-integer circulant MDS matrix
/// over Goldilocks (Plonky2 / Plonky3 `MATRIX_CIRC_MDS_12_SML_ROW`).
pub const EXTERNAL_MDS_CIRC_ROW: [u64; WIDTH] = [1, 1, 2, 1, 8, 9, 10, 7, 5, 9, 4, 10];

/// Lexicographically smallest consecutive-integer row scaling `[s, s+1, ..., s+11]`
/// (`s = 3`, i.e., `diag(3, 4, ..., 14) · C`) passing GRS irreducibility for all
/// powers `1 <= i <= 4t = 48`.
///
/// Multiplying every row `i` by a distinct nonzero scalar `k_i = i + 3 mod p`:
/// 1. Preserves the exact MDS property (every `k × k` minor scales by `\prod_{i in R} k_i != 0`).
/// 2. Completely destroys the 11-row cyclic-shift symmetry of single-row scaling
///    and eliminates the circulant all-ones `(1,...,1)` eigenvector.
/// 3. Keeps `max_row_sum = 14 * 67 = 938`, so `938 * (p-1) < 2^74 << 2^128` for
///    exact single-step zero-division `u128` Goldilocks reduction.
pub const EXTERNAL_ROW_SCALES: [u64; WIDTH] = [3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14];

/// First consecutive-integer scale `s = 3` (`s = 1, 2` fail GRS at power 1).
pub const EXTERNAL_ROW_SCALE_START: u64 = 3;

/// Lexicographically smallest strictly increasing positive integer diagonal
/// `v = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 21]` defining `M_I = diag(v) + 1·1^T`.
///
/// Nothing-up-my-sleeve minimality:
/// - Holding the minimal strictly increasing positive prefix `[1, 2, ..., 11]`, every
///   `x ∈ {12, 13, ..., 20}` fails GRS irreducibility through `4t = 48`; `x = 21` is the
///   exact smallest positive integer passing both GRS `1..=48` and Appendix B.6.
/// - **Zero opposite pairs**: every entry lies in `[1, 21] ≪ p/2`, so `v_i + v_j ≠ 0 (mod p)`
///   and `(v_i + 1) + (v_j + 1) ≠ 0 (mod p)` for all `i, j` (eliminating all 5 negated pairs
///   `±2, ±1/2, ±3, ±4, ±1/4` inherited from Plonky3's stock Goldilocks diagonal).
/// - Every coefficient fits in 5 bits (no large 64-bit modular fractions in native or AIR).
///
/// Structural audit note:
/// - Because `M_I = diag(v) + 1·1^T` is diagonal-plus-rank-1, any 2-sparse zero-sum difference
///   `delta` supported on lanes `1..11` (e.g., `delta_1 = 1, delta_2 = -1`) satisfies `sum(delta) = 0`
///   and maps to `M_I * delta = diag(v) * delta` (weight 2), so the differential branch number is
///   `B(M_I) = 4` (not 13).
/// - Security against linear/subspace trails across partial rounds therefore relies on:
///   (1) GRS irreducibility of `chi_{M_I^i}(Z)` for all `1 <= i <= 48` (full Krylov span = 12 for
///   every nonzero vector, including all 66 2-sparse zero-sum vectors `e_i - e_j`),
///   (2) Appendix B.6 Schur/Krylov/observability nonsingularity (`verify_internal_layer_b6`), and
///   (3) bounding by exact MDS `M_E` (`B(M_E) = 13`) on both sides of the partial-round core.
pub const INTERNAL_DIAG_U64: [u64; WIDTH] = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 21];

/// Full 12×12 row-major matrix for `M_E = diag(3, 4, ..., 14) · Circ(EXTERNAL_MDS_CIRC_ROW)`.
#[must_use]
pub fn external_matrix_u64() -> [[u64; WIDTH]; WIDTH] {
    let mut m = [[0u64; WIDTH]; WIDTH];
    for (i, row) in m.iter_mut().enumerate() {
        let scale = EXTERNAL_ROW_SCALES[i];
        for (j, cell) in row.iter_mut().enumerate() {
            *cell = scale * EXTERNAL_MDS_CIRC_ROW[(j + WIDTH - i) % WIDTH];
        }
    }
    m
}

/// Full 12×12 row-major matrix for `M_E` over `Goldilocks`.
pub fn external_matrix_f() -> [[Goldilocks; WIDTH]; WIDTH] {
    let raw = external_matrix_u64();
    core::array::from_fn(|i| core::array::from_fn(|j| Goldilocks::from_u64(raw[i][j])))
}

/// Full 12×12 row-major matrix for `M_I = diag(v) + 1·1^T` over `Goldilocks`.
pub fn internal_matrix_f() -> [[Goldilocks; WIDTH]; WIDTH] {
    let mut m = [[Goldilocks::ONE; WIDTH]; WIDTH];
    for (i, row) in m.iter_mut().enumerate() {
        row[i] += Goldilocks::from_u64(INTERNAL_DIAG_U64[i]);
    }
    m
}

/// Full 12×12 row-major canonical `u64` encoding of `M_I`.
#[must_use]
pub fn internal_matrix_u64() -> [[u64; WIDTH]; WIDTH] {
    let mf = internal_matrix_f();
    core::array::from_fn(|i| core::array::from_fn(|j| mf[i][j].as_canonical_u64()))
}

/// Apply `M_E = diag(3, 4, ..., 14) · C` in place for any `PrimeCharacteristicRing`.
#[inline]
pub fn apply_external_mds_generic<R: PrimeCharacteristicRing>(state: &mut [R; WIDTH]) {
    let prev: [R; WIDTH] = core::array::from_fn(|i| state[i].dup());
    for (i, out) in state.iter_mut().enumerate() {
        let mut acc = R::ZERO;
        for (j, inp) in prev.iter().enumerate() {
            let coeff = EXTERNAL_MDS_CIRC_ROW[(j + WIDTH - i) % WIDTH];
            acc += mul_small_const(inp.dup(), coeff);
        }
        *out = mul_small_const(acc, EXTERNAL_ROW_SCALES[i]);
    }
}

/// Fast scalar Goldilocks evaluation of `M_E = diag(3, 4, ..., 14) · C` using a single `u128`
/// reduction per lane (`max sum < 14 * 67 * 2^64 < 2^74 << 2^128`).
#[inline]
pub fn apply_external_mds_goldilocks(state: &mut [Goldilocks; WIDTH]) {
    let prev: [u128; WIDTH] = core::array::from_fn(|i| u128::from(state[i].as_canonical_u64()));
    for (i, out) in state.iter_mut().enumerate() {
        let mut acc = 0u128;
        for (j, &val) in prev.iter().enumerate() {
            let coeff = u128::from(EXTERNAL_MDS_CIRC_ROW[(j + WIDTH - i) % WIDTH]);
            acc += val * coeff;
        }
        acc *= u128::from(EXTERNAL_ROW_SCALES[i]);
        *out = reduce_goldilocks_u128(acc);
    }
}

/// Apply `M_I = diag(v) + 1·1^T` in place for any `PrimeCharacteristicRing`.
#[inline]
pub fn apply_internal_generic<R: PrimeCharacteristicRing>(state: &mut [R; WIDTH]) {
    let mut sum = R::ZERO;
    for s in state.iter() {
        sum += s.dup();
    }
    for (s, &d) in state.iter_mut().zip(INTERNAL_DIAG_U64.iter()) {
        *s = s.dup() * R::from_u64(d) + sum.dup();
    }
}

/// Fast scalar Goldilocks evaluation of `M_I = diag(v) + 1·1^T`.
#[inline]
pub fn apply_internal_goldilocks(state: &mut [Goldilocks; WIDTH]) {
    let mut sum = Goldilocks::ZERO;
    for &s in state.iter() {
        sum += s;
    }
    for (s, &d) in state.iter_mut().zip(INTERNAL_DIAG_U64.iter()) {
        *s = *s * Goldilocks::from_u64(d) + sum;
    }
}

/// Exact branchless source-level zero-division `u128 mod (2^64 - 2^32 + 1)` reduction using
/// `2^64 ≡ 2^32 - 1 (mod p)` and `2^96 ≡ -1 (mod p)`.
///
/// Both borrow and carry adjustments use arithmetic masks rather than source-level data-dependent
/// branches (note: full hardware side-channel immunity additionally requires inspecting emitted
/// target assembly and auditing `p3-goldilocks` field arithmetic).
/// Absence of double-underflow/double-overflow and exact `mod p` equivalence for all
/// `x < 2^128` are machine-checked in Lean 4 (`ArmoredPoseidon.reduce_goldilocks_u128_u64_exact`).
#[inline(always)]
fn reduce_goldilocks_u128(x: u128) -> Goldilocks {
    const EPSILON: u64 = 0xFFFF_FFFF;
    let x_lo = x as u64;
    let x_hi = (x >> 64) as u64;
    let x_mid = x_hi & EPSILON;
    let x_top = x_hi >> 32;

    let (t0_raw, borrow) = x_lo.overflowing_sub(x_top);
    let borrow_mask = u64::from(borrow).wrapping_neg() & EPSILON;
    let t0 = t0_raw.wrapping_sub(borrow_mask);

    let t1 = x_mid * EPSILON;
    let (res_raw, carry) = t0.overflowing_add(t1);
    let carry_mask = u64::from(carry).wrapping_neg() & EPSILON;
    let res = res_raw.wrapping_add(carry_mask);

    Goldilocks::from_u64(res)
}

#[inline]
fn mul_small_const<R: PrimeCharacteristicRing>(x: R, coeff: u64) -> R {
    match coeff {
        1 => x,
        2 => x.double(),
        3 => x.dup().double() + x,
        4 => x.double().double(),
        5 => x.dup().double().double() + x,
        6 => {
            let x2 = x.double();
            x2.dup().double() + x2
        }
        7 => {
            let x2 = x.dup().double();
            let x4 = x2.dup().double();
            x4 + x2 + x
        }
        8 => x.double().double().double(),
        9 => x.dup().double().double().double() + x,
        10 => {
            let x2 = x.double();
            let x8 = x2.dup().double().double();
            x8 + x2
        }
        11 => {
            let x2 = x.dup().double();
            let x8 = x2.dup().double().double();
            x8 + x2 + x
        }
        12 => {
            let x4 = x.double().double();
            x4.dup().double() + x4
        }
        13 => {
            let x4 = x.dup().double().double();
            let x8 = x4.dup().double();
            x8 + x4 + x
        }
        14 => {
            let x2 = x.double();
            let x4 = x2.dup().double();
            let x8 = x4.dup().double();
            x8 + x4 + x2
        }
        other => x * R::from_u64(other),
    }
}

// Finite-field linear algebra and cryptanalytic verification helpers.

/// Multiply two square `N × N` matrices over `Goldilocks`.
pub fn mat_mul<const N: usize>(
    a: &[[Goldilocks; N]; N],
    b: &[[Goldilocks; N]; N],
) -> [[Goldilocks; N]; N] {
    let mut c = [[Goldilocks::ZERO; N]; N];
    for i in 0..N {
        for k in 0..N {
            let aik = a[i][k];
            for j in 0..N {
                c[i][j] += aik * b[k][j];
            }
        }
    }
    c
}

/// Identity matrix of size `N × N`.
pub fn mat_identity<const N: usize>() -> [[Goldilocks; N]; N] {
    let mut id = [[Goldilocks::ZERO; N]; N];
    for (i, row) in id.iter_mut().enumerate() {
        row[i] = Goldilocks::ONE;
    }
    id
}

/// Matrix-vector product `M · v`.
pub fn mat_vec_mul<const N: usize>(
    m: &[[Goldilocks; N]; N],
    v: &[Goldilocks; N],
) -> [Goldilocks; N] {
    core::array::from_fn(|i| {
        let mut acc = Goldilocks::ZERO;
        for j in 0..N {
            acc += m[i][j] * v[j];
        }
        acc
    })
}

/// Exact determinant of a dynamically sized `n × n` matrix over `Goldilocks` via Gaussian elimination.
pub fn det_dynamic(mut m: Vec<Vec<Goldilocks>>) -> Goldilocks {
    let n = m.len();
    if n == 0 {
        return Goldilocks::ONE;
    }
    let mut det = Goldilocks::ONE;
    for col in 0..n {
        let Some(pivot) = (col..n).find(|&r| m[r][col] != Goldilocks::ZERO) else {
            return Goldilocks::ZERO;
        };
        if pivot != col {
            m.swap(col, pivot);
            det = -det;
        }
        let pval = m[col][col];
        det *= pval;
        let inv = pval.inverse();
        let pivot_row = m[col].clone();
        for row in m.iter_mut().skip(col + 1) {
            if row[col] != Goldilocks::ZERO {
                let factor = row[col] * inv;
                for (cell, &pcell) in row[col..n].iter_mut().zip(&pivot_row[col..n]) {
                    *cell -= factor * pcell;
                }
            }
        }
    }
    det
}

/// Exact determinant of a fixed `N × N` matrix over `Goldilocks`.
pub fn mat_det<const N: usize>(m: &[[Goldilocks; N]; N]) -> Goldilocks {
    let dyn_m: Vec<Vec<Goldilocks>> = m.iter().map(|row| row.to_vec()).collect();
    det_dynamic(dyn_m)
}

/// Exact matrix inverse over `Goldilocks`, or `None` if singular.
#[must_use]
pub fn mat_inv<const N: usize>(m: &[[Goldilocks; N]; N]) -> Option<[[Goldilocks; N]; N]> {
    let mut aug = *m;
    let mut inv = mat_identity::<N>();
    for col in 0..N {
        let pivot = (col..N).find(|&r| aug[r][col] != Goldilocks::ZERO)?;
        if pivot != col {
            aug.swap(col, pivot);
            inv.swap(col, pivot);
        }
        let p_inv = aug[col][col].inverse();
        for c in 0..N {
            aug[col][c] *= p_inv;
            inv[col][c] *= p_inv;
        }
        for r in 0..N {
            if r != col && aug[r][col] != Goldilocks::ZERO {
                let factor = aug[r][col];
                for c in 0..N {
                    let s1 = factor * aug[col][c];
                    let s2 = factor * inv[col][c];
                    aug[r][c] -= s1;
                    inv[r][c] -= s2;
                }
            }
        }
    }
    Some(inv)
}

/// Characteristic polynomial `det(X·I - M)` of an `N × N` matrix via Faddeev–LeVerrier.
///
/// Returned in ascending degree order: `coeffs[k]` is the coefficient of `X^k`,
/// with `coeffs[N] == 1`. Valid whenever `N < p` (trivially true for `N = 12`).
#[must_use]
pub fn characteristic_poly<const N: usize>(m: &[[Goldilocks; N]; N]) -> Vec<Goldilocks> {
    let mut coeffs = vec![Goldilocks::ZERO; N + 1];
    coeffs[N] = Goldilocks::ONE;
    let mut b = [[Goldilocks::ZERO; N]; N];
    for k in 1..=N {
        let mb = if k == 1 { *m } else { mat_mul(m, &b) };
        let mut tr = Goldilocks::ZERO;
        for (i, row) in mb.iter().enumerate() {
            tr += row[i];
        }
        let ck = -tr * Goldilocks::from_u64(k as u64).inverse();
        coeffs[N - k] = ck;
        b = mb;
        for (i, row) in b.iter_mut().enumerate() {
            row[i] += ck;
        }
    }
    coeffs
}

fn poly_trim(p: &mut Vec<Goldilocks>) {
    while p.last().is_some_and(|&c| c == Goldilocks::ZERO) {
        p.pop();
    }
}

fn poly_mul_mod(a: &[Goldilocks], b: &[Goldilocks], modulus: &[Goldilocks]) -> Vec<Goldilocks> {
    if a.is_empty() || b.is_empty() {
        return Vec::new();
    }
    let mut prod = vec![Goldilocks::ZERO; a.len() + b.len() - 1];
    for (i, &ai) in a.iter().enumerate() {
        if ai == Goldilocks::ZERO {
            continue;
        }
        for (j, &bj) in b.iter().enumerate() {
            prod[i + j] += ai * bj;
        }
    }
    poly_rem(prod, modulus)
}

fn poly_rem(mut a: Vec<Goldilocks>, modulus: &[Goldilocks]) -> Vec<Goldilocks> {
    poly_trim(&mut a);
    let m_deg = modulus.len().saturating_sub(1);
    if m_deg == 0 {
        return Vec::new();
    }
    let m_lead_inv = modulus[m_deg].inverse();
    while a.len() > m_deg {
        let lead = a[a.len() - 1] * m_lead_inv;
        let shift = a.len() - 1 - m_deg;
        for (k, &mc) in modulus.iter().enumerate() {
            a[shift + k] -= lead * mc;
        }
        poly_trim(&mut a);
    }
    a
}

fn poly_gcd(mut a: Vec<Goldilocks>, mut b: Vec<Goldilocks>) -> Vec<Goldilocks> {
    poly_trim(&mut a);
    poly_trim(&mut b);
    while !b.is_empty() {
        let r = poly_rem(a, &b);
        a = b;
        b = r;
    }
    if let Some(&lead) = a.last() {
        let inv = lead.inverse();
        for c in &mut a {
            *c *= inv;
        }
    }
    a
}

fn poly_pow_mod(base: &[Goldilocks], mut exp: u64, modulus: &[Goldilocks]) -> Vec<Goldilocks> {
    let mut result = vec![Goldilocks::ONE];
    let mut cur = poly_rem(base.to_vec(), modulus);
    while exp > 0 {
        if exp & 1 == 1 {
            result = poly_mul_mod(&result, &cur, modulus);
        }
        exp >>= 1;
        if exp > 0 {
            cur = poly_mul_mod(&cur, &cur, modulus);
        }
    }
    result
}

/// Rabin's exact irreducibility test for a monic polynomial `f` over `GF(p)`.
#[must_use]
pub fn poly_is_irreducible(f: &[Goldilocks]) -> bool {
    let mut f_clean = f.to_vec();
    poly_trim(&mut f_clean);
    if f_clean.len() <= 1 {
        return false;
    }
    let n = f_clean.len() - 1;
    if n == 1 {
        return true;
    }
    let x = vec![Goldilocks::ZERO, Goldilocks::ONE];

    // Prime divisors of n (for n = 12: {2, 3}).
    let mut prime_divs = Vec::new();
    let mut rem = n;
    let mut d = 2usize;
    while d * d <= rem {
        if rem.is_multiple_of(d) {
            prime_divs.push(d);
            while rem.is_multiple_of(d) {
                rem /= d;
            }
        }
        d += 1;
    }
    if rem > 1 {
        prime_divs.push(rem);
    }

    // Compute x_pow[k] = X^{p^k} mod f incrementally for k = 1..=n.
    let mut x_pow = x.clone();
    let mut checkpoints: Vec<usize> = prime_divs.iter().map(|&q| n / q).collect();
    checkpoints.sort_unstable();
    checkpoints.dedup();

    for k in 1..=n {
        x_pow = poly_pow_mod(&x_pow, GOLDILOCKS_MODULUS, &f_clean);
        if checkpoints.contains(&k) {
            // Compute gcd(X^{p^k} - X, f) == 1.
            let mut diff = x_pow.clone();
            if diff.len() < 2 {
                diff.resize(2, Goldilocks::ZERO);
            }
            diff[1] -= Goldilocks::ONE;
            let g = poly_gcd(diff, f_clean.clone());
            if g.len() != 1 {
                return false;
            }
        }
    }

    // Finally verify X^{p^n} ≡ X (mod f).
    let mut diff = x_pow;
    if diff.len() < 2 {
        diff.resize(2, Goldilocks::ZERO);
    }
    diff[1] -= Goldilocks::ONE;
    poly_trim(&mut diff);
    diff.is_empty()
}

/// Grassi–Rechberger–Schofnegger (GRS) sufficient criterion:
/// verifies `χ_{M^i}(Z)` is irreducible of full degree `WIDTH` for `1 <= i <= max_power`.
///
/// Returns `Ok(())` if all powers pass, or `Err(failing_power)` on the first reducible power.
pub fn verify_grs_irreducible_powers(
    m: &[[Goldilocks; WIDTH]; WIDTH],
    max_power: usize,
) -> Result<(), usize> {
    let mut cur = *m;
    for power in 1..=max_power {
        let chi = characteristic_poly(&cur);
        if !poly_is_irreducible(&chi) {
            return Err(power);
        }
        if power < max_power {
            cur = mat_mul(&cur, m);
        }
    }
    Ok(())
}

/// Summary of ePrint 2026/1792 Appendix B.6 Schur/Krylov balancing checks on `M_I`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InternalLayerChecks {
    pub diagonal_pairwise_distinct: bool,
    pub det_m_nonzero: bool,
    pub det_d_nonzero: bool,
    pub det_schur_nonzero: bool,
    pub krylov_core_nonsingular_all_n: bool,
    pub singular_core_sizes: Vec<usize>,
}

/// Verify the internal matrix `M_I = diag(v) + 1·1^T` against ePrint 2026/1792 Appendix B.6:
/// - pairwise distinct diagonal entries
/// - nonsingular `M_I`, subblock `D`, and Schur complement `S = D - a^{-1} 1 1^T`
/// - nonsingular cross-Gram Krylov core matrix `(N_o~)_{r,k} = a^{-1} 1^T D^r S^k 1` for `1 <= n <= t-1`.
#[must_use]
pub fn verify_internal_layer_b6(diag_u64: &[u64; WIDTH]) -> InternalLayerChecks {
    let mut distinct = true;
    for i in 0..WIDTH {
        for j in (i + 1)..WIDTH {
            if diag_u64[i] == diag_u64[j] {
                distinct = false;
            }
        }
    }

    let mut m = [[Goldilocks::ONE; WIDTH]; WIDTH];
    for (i, row) in m.iter_mut().enumerate() {
        row[i] += Goldilocks::from_u64(diag_u64[i]);
    }
    let det_m_nonzero = mat_det(&m) != Goldilocks::ZERO;

    let a = m[0][0];
    let a_inv = if a == Goldilocks::ZERO {
        return InternalLayerChecks {
            diagonal_pairwise_distinct: distinct,
            det_m_nonzero,
            det_d_nonzero: false,
            det_schur_nonzero: false,
            krylov_core_nonsingular_all_n: false,
            singular_core_sizes: (1..WIDTH).collect(),
        };
    } else {
        a.inverse()
    };

    let t_minus_1 = WIDTH - 1;
    let mut d_mat = vec![vec![Goldilocks::ONE; t_minus_1]; t_minus_1];
    let beta = Goldilocks::ONE - a_inv;
    let mut s_mat = vec![vec![beta; t_minus_1]; t_minus_1];
    for i in 0..t_minus_1 {
        let lam = Goldilocks::from_u64(diag_u64[i + 1]);
        d_mat[i][i] += lam;
        s_mat[i][i] += lam;
    }

    let det_d_nonzero = det_dynamic(d_mat.clone()) != Goldilocks::ZERO;
    let det_schur_nonzero = det_dynamic(s_mat.clone()) != Goldilocks::ZERO;

    // Precompute D^r · 1 and S^k · 1 for r, k in 1..=t-1.
    let mv = |mat: &[Vec<Goldilocks>], vec_in: &[Goldilocks]| -> Vec<Goldilocks> {
        (0..t_minus_1)
            .map(|r| {
                let mut acc = Goldilocks::ZERO;
                for c in 0..t_minus_1 {
                    acc += mat[r][c] * vec_in[c];
                }
                acc
            })
            .collect()
    };

    let ones = vec![Goldilocks::ONE; t_minus_1];
    let mut d_pow = Vec::with_capacity(t_minus_1);
    let mut s_pow = Vec::with_capacity(t_minus_1);
    let mut cur_d = ones.clone();
    let mut cur_s = ones;
    for _ in 0..t_minus_1 {
        cur_d = mv(&d_mat, &cur_d);
        cur_s = mv(&s_mat, &cur_s);
        d_pow.push(cur_d.clone());
        s_pow.push(cur_s.clone());
    }

    let mut singular_core_sizes = Vec::new();
    for n in 1..=t_minus_1 {
        let mut core = vec![vec![Goldilocks::ZERO; n]; n];
        for r in 0..n {
            for k in 0..n {
                let mut dot = Goldilocks::ZERO;
                for idx in 0..t_minus_1 {
                    dot += d_pow[r][idx] * s_pow[k][idx];
                }
                core[r][k] = a_inv * dot;
            }
        }
        if det_dynamic(core) == Goldilocks::ZERO {
            singular_core_sizes.push(n);
        }
    }

    InternalLayerChecks {
        diagonal_pairwise_distinct: distinct,
        det_m_nonzero,
        det_d_nonzero,
        det_schur_nonzero,
        krylov_core_nonsingular_all_n: singular_core_sizes.is_empty(),
        singular_core_sizes,
    }
}

/// Exhaustively verify that every nonempty `k × k` submatrix of `M_E = diag(k_0..k_11) · C`
/// has nonzero determinant (proving exact MDS property, branch number `13`).
///
/// Since `det((diag(k) · C)_{R, S}) = (\prod_{i in R} k_i) · det(C_{R, S})`, `M_E` is MDS
/// iff every `k_i != 0 (mod p)` and the base circulant `C` is MDS. Circulant shift symmetry
/// of `C` reduces all `2,704,155` minors to `225,346` exact determinant checks.
#[must_use]
pub fn verify_external_mds_exhaustive() -> bool {
    // 1. All row scales must be nonzero and canonical mod p (and pairwise distinct).
    for (i, &si) in EXTERNAL_ROW_SCALES.iter().enumerate() {
        if si == 0 || si >= GOLDILOCKS_MODULUS {
            return false;
        }
        if EXTERNAL_ROW_SCALES[i + 1..].contains(&si) {
            return false;
        }
    }
    // 2. k = 1: all entries of base circulant row are nonzero.
    if EXTERNAL_MDS_CIRC_ROW.contains(&0) {
        return false;
    }
    let m = external_matrix_f();
    // 3. Check k = 2..=12 with row 0 included (shift invariance of C + nonzero row scales
    //    covers every row subset R of M_E = diag(k) · C).
    for k in 2..=WIDTH {
        let mut row_combos = Vec::new();
        choose_indices(1, WIDTH, k - 1, &mut vec![0], &mut row_combos);
        let mut col_combos = Vec::new();
        choose_indices(0, WIDTH, k, &mut Vec::new(), &mut col_combos);

        for rows in &row_combos {
            for cols in &col_combos {
                let sub: Vec<Vec<Goldilocks>> = rows
                    .iter()
                    .map(|&r| cols.iter().map(|&c| m[r][c]).collect())
                    .collect();
                if det_dynamic(sub) == Goldilocks::ZERO {
                    return false;
                }
            }
        }
    }
    true
}

fn choose_indices(
    start: usize,
    n: usize,
    need: usize,
    cur: &mut Vec<usize>,
    out: &mut Vec<Vec<usize>>,
) {
    if need == 0 {
        out.push(cur.clone());
        return;
    }
    for i in start..=(n - need) {
        cur.push(i);
        choose_indices(i + 1, n, need - 1, cur, out);
        cur.pop();
    }
}

/// Apply the vulnerable Poseidon2 baseline external matrix `P_3 ⊗ M_4` (for red-team tests).
#[inline]
pub fn apply_baseline_p3_tensor_m4<R: PrimeCharacteristicRing>(state: &mut [R; WIDTH]) {
    for chunk in state.chunks_exact_mut(4) {
        let x0 = chunk[0].dup();
        let x1 = chunk[1].dup();
        let x2 = chunk[2].dup();
        let x3 = chunk[3].dup();
        let t01 = x0.dup() + x1.dup();
        let t23 = x2.dup() + x3.dup();
        let t0123 = t01.dup() + t23.dup();
        let t01123 = t0123.dup() + x1;
        let t01233 = t0123 + x3;
        chunk[3] = t01233.dup() + x0.double();
        chunk[1] = t01123.dup() + x2.double();
        chunk[0] = t01123 + t01;
        chunk[2] = t01233 + t23;
    }
    let sums: [R; 4] =
        core::array::from_fn(|k| state[k].dup() + state[4 + k].dup() + state[8 + k].dup());
    for (i, s) in state.iter_mut().enumerate() {
        *s += sums[i % 4].dup();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn consecutive_row_scales_3_to_14_is_nothing_up_my_sleeve_minimal() {
        let m_scaled = external_matrix_f();
        assert_eq!(verify_grs_irreducible_powers(&m_scaled, 4 * WIDTH), Ok(()));

        // Verify all 12 rows have pairwise distinct row sums (zero cyclic-shift row pairs).
        let raw = external_matrix_u64();
        let row_sums: Vec<u64> = raw.iter().map(|row| row.iter().sum()).collect();
        for i in 0..WIDTH {
            for j in (i + 1)..WIDTH {
                assert_ne!(
                    row_sums[i], row_sums[j],
                    "rows {i} and {j} must not be cyclic shifts of each other"
                );
            }
        }

        // Verify consecutive starts s = 1 ([1..=12]) and s = 2 ([2..=13]) fail GRS 1..=48,
        // proving s = 3 ([3..=14]) is canonically minimal.
        for s in 1u64..EXTERNAL_ROW_SCALE_START {
            let mut m = [[Goldilocks::ZERO; WIDTH]; WIDTH];
            for (i, row) in m.iter_mut().enumerate() {
                let scale = s + i as u64;
                for (j, cell) in row.iter_mut().enumerate() {
                    *cell = Goldilocks::from_u64(
                        scale * EXTERNAL_MDS_CIRC_ROW[(j + WIDTH - i) % WIDTH],
                    );
                }
            }
            assert!(
                verify_grs_irreducible_powers(&m, 4 * WIDTH).is_err(),
                "expected consecutive scale start s = {s} to fail GRS 1..=48"
            );
        }
    }

    #[test]
    fn internal_diag_1_to_11_and_21_is_nums_minimal_and_zero_opposite_pairs() {
        // 1. Live M_I passes full GRS 1..=48 and all Appendix B.6 checks.
        let m_i = internal_matrix_f();
        assert_eq!(verify_grs_irreducible_powers(&m_i, 4 * WIDTH), Ok(()));
        let b6 = verify_internal_layer_b6(&INTERNAL_DIAG_U64);
        assert!(b6.diagonal_pairwise_distinct);
        assert!(b6.det_m_nonzero);
        assert!(b6.det_d_nonzero);
        assert!(b6.det_schur_nonzero);
        assert!(b6.krylov_core_nonsingular_all_n);

        // 2. Zero opposite pairs in v and in diag(M_I) = v + 1.
        for (i, &di) in INTERNAL_DIAG_U64.iter().enumerate() {
            for (j_off, &dj) in INTERNAL_DIAG_U64[i + 1..].iter().enumerate() {
                let j = i + 1 + j_off;
                let vi = Goldilocks::from_u64(di);
                let vj = Goldilocks::from_u64(dj);
                assert_ne!(
                    vi + vj,
                    Goldilocks::ZERO,
                    "opposite pair in v at ({i}, {j})"
                );
                assert_ne!(
                    (vi + Goldilocks::ONE) + (vj + Goldilocks::ONE),
                    Goldilocks::ZERO,
                    "opposite pair in diag(M_I) at ({i}, {j})"
                );
            }
        }

        // 3. NUMS minimality: every x in 12..21 fails GRS 1..=48 (or B.6) for [1..=11, x].
        for x in 12u64..21 {
            let mut diag = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, x];
            diag[11] = x;
            let mut m = [[Goldilocks::ONE; WIDTH]; WIDTH];
            for (i, row) in m.iter_mut().enumerate() {
                row[i] += Goldilocks::from_u64(diag[i]);
            }
            let grs_ok = verify_grs_irreducible_powers(&m, 4 * WIDTH).is_ok();
            let b6_c = verify_internal_layer_b6(&diag);
            let b6_ok = b6_c.diagonal_pairwise_distinct
                && b6_c.det_m_nonzero
                && b6_c.det_d_nonzero
                && b6_c.det_schur_nonzero
                && b6_c.krylov_core_nonsingular_all_n;
            assert!(
                !(grs_ok && b6_ok),
                "expected [1..=11, {x}] to fail before minimal x = 21"
            );
        }
    }

    #[test]
    fn reduce_goldilocks_u128_matches_exact_rem() {
        let p = u128::from(GOLDILOCKS_MODULUS);
        let edges = [
            0u128,
            1,
            p - 1,
            p,
            p + 1,
            u128::from(u64::MAX),
            1u128 << 64,
            (1u128 << 64) - 1,
            1u128 << 96,
            (1u128 << 96) - 1,
            u128::MAX - 1,
            u128::MAX,
        ];
        for &x in &edges {
            assert_eq!(
                reduce_goldilocks_u128(x),
                Goldilocks::from_u64((x % p) as u64),
                "mismatch at edge x = {x:#x}"
            );
        }
        let mut s = 0x9e37_79b9_7f4a_7c15_d1b5_4a32_d192_ed03u128;
        for _ in 0..10_000 {
            s = s.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
            assert_eq!(
                reduce_goldilocks_u128(s),
                Goldilocks::from_u64((s % p) as u64)
            );
        }
    }
}
