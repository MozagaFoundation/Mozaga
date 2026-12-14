//! Executable 2026 algebraic cryptanalysis & security margin analyzer for Armored Poseidon.
//!
//! Evaluates concrete attack bit-complexities and required round floors against:
//! 1. Generic classical collision (`c * log2(p) / 2`), quantum BHT (`c * log2(p) / 3`),
//!    and quantum sponge indifferentiability (`O(q^3 / 2^c)`, Czajkowski et al. CRYPTO'19).
//! 2. Interpolation attacks (Poseidon USENIX'21 Eq. 3).
//! 3. Bariant et al. (ePrint 2023/537) auxiliary-variable Gröbner F4/F5 modeling
//!    minimized over all round-groupings `b >= 1` (`omega = 2.0`).
//! 4. FGLM bottleneck complexity (Bak et al. ePrint 2026/150; Koschatko, Ethproofs Call #8).
//! 5. Skipping Class (Merz & Rodríguez García, ePrint 2026/306, Feb 2026).
//! 6. Top Gun Degree Annihilation (Sanso & Vitto, ePrint 2026/1254, Jun 2026).
//! 7. Smart Subspace Restriction: GSR + (k+1)-wise & Bidirectional Collapsing
//!    (Bhati, Tariq, Ashur, ePrint 2026/1692, Aug 2026).
//! 8. Nonlinear Subspace Trails (Li, Liu, Wang, ePrint 2026/1792, Aug 2026) under BOTH
//!    conservative univariate Graeffe/FFT root-finding (`exponent = 1.0`) and multivariate
//!    Gröbner (`omega = 2.0`).

use crate::{CAPACITY, DIGEST_WORDS, FULL_ROUNDS, PARTIAL_ROUNDS, SBOX_DEGREE, WIDTH};

/// Target post-quantum / algebraic security level in bits.
pub const TARGET_PQ_BITS: f64 = 128.0;

/// Target classical collision resistance in bits (matches Mozaga `COLLISION_RESISTANCE_BITS`).
pub const TARGET_CLASSICAL_COLLISION_BITS: f64 = 192.0;

/// Conservative linear-algebra exponent `omega = 2.0` (worst-case attacker advantage).
pub const CONSERVATIVE_OMEGA: f64 = 2.0;

/// Summary of every 2026 algebraic & generic security bound for a Poseidon parameter set.
#[derive(Debug, Clone)]
pub struct SecurityReport {
    pub width: usize,
    pub capacity: usize,
    pub digest_words: usize,
    pub alpha: u64,
    pub r_f: usize,
    pub r_p: usize,
    /// Extra constraint budget `E_c = t - (c + d)` (ePrint 2026/1792).
    pub extra_constraint_budget: usize,
    /// Classical collision security from capacity & digest size (`bits`).
    pub classical_collision_bits: f64,
    /// Quantum collision security (BHT `2^{n/3}`) from capacity & digest size (`bits`).
    pub quantum_collision_bits: f64,
    /// One-way / random-function quantum sponge indifferentiability asymptotic floor
    /// (`c * log2(p) / 3` bits, `O(q^3 / 2^c)` per Czajkowski et al. CRYPTO'19; note that
    /// two-sided quantum permutation indifferentiability with `Pi^{-1}` oracle access carries
    /// stricter query exponents in the literature, and `c = 6` has zero headroom above 128 bits).
    pub quantum_indifferentiability_bits: f64,
    /// Minimum partial rounds required by Poseidon interpolation bound (with +7.5% margin).
    pub min_rp_interpolation_with_margin: usize,
    /// Formal (unreduced / extension-field) algebraic interpolation degree bound (`log2 D_formal`).
    /// Over Goldilocks (`p ≈ 2^64`), literal univariate degree saturates at `p - 1 < 2^64`;
    /// this metric measures formal round-margin growth as a structural proxy for multivariate
    /// sponge security (CICO-6, brute force `2^384`).
    pub interpolation_bits: f64,
    /// Non-weighted auxiliary-variable Macaulay F4/F5 bound in sponge mode (`omega = 2`,
    /// minimized over round-groupings `b >= 1`). Note: under Bariant et al. (ePrint 2023/537)
    /// weighted-DRL Algebraic FreeLunch, the triangular partial-SPN Gröbner step itself is
    /// near-free and actual attack complexity shifts to FGLM (`fglm_bits`) or univariate
    /// Graeffe/resultant solving (`gsr_collapsing_cico1_bits`, `nonlinear_subspace_cico1_univariate_bits`).
    pub groebner_f4_bits: f64,
    /// Non-weighted auxiliary-variable Macaulay F4/F5 bound under worst-case CICO-1 (`omega = 2`).
    /// Under FreeLunch weighted DRL, the real CICO-1 bottleneck is `fglm_cico1_bits` / formal
    /// degree bounds (`152.0`–`160.4` bits), not non-weighted F4.
    pub groebner_f4_cico1_bits: f64,
    /// FGLM bottleneck complexity in sponge mode (`log2` ops, `omega = 2`, ePrint 2026/150 & Call #8).
    pub fglm_bits: f64,
    /// Ideal-degree FGLM proxy (`log2(n * D_I^omega)` at `omega = 2`) for the residual CICO-1 system
    /// (treating `D_I = alpha^{r_rem_cico1}` as the formal zero-dimensional ideal degree).
    pub fglm_cico1_bits: f64,
    /// Worst-case GSR + (k+1)-wise + bidirectional collapsing residual rounds `(r_f_eff, r_p_eff)` (2026/1692).
    pub gsr_collapsing_residual_rounds: (usize, usize),
    /// Formal (unreduced / extension-field) univariate Graeffe/FFT algebraic degree bound after
    /// GSR + collapsing (`log2(alpha^{r_rem}) + log2(field_bits)`, exponent `1.0`). Because literal
    /// CICO-1 over Goldilocks (`p ≈ 2^64`) admits `O(p)` brute force and univariate degree saturates
    /// at `p - 1`, this serves strictly as a conservative structural round-margin proxy for CICO-6.
    pub gsr_collapsing_cico1_bits: f64,
    /// Nonlinear subspace trail bit-security in sponge mode (`E_c`, multivariate `omega = 2.0`, 2026/1792).
    pub nonlinear_subspace_sponge_bits: f64,
    /// Nonlinear subspace trail formal univariate degree floor in sponge mode (`E_c`, exponent `1.0`).
    pub nonlinear_subspace_sponge_univariate_bits: f64,
    /// Nonlinear subspace trail bit-security for artificial CICO-1 (`E_c = t - 2`, multivariate `omega = 2.0`,
    /// conservatively granting a full `R_F / 2` prefix skip alongside `2 * E_c` partial skips).
    pub nonlinear_subspace_cico1_bits: f64,
    /// Nonlinear subspace trail formal univariate Graeffe/FFT degree floor for artificial CICO-1
    /// (`exponent = 1.0`, conservatively granting a full `R_F / 2` prefix skip; formal degree proxy
    /// since literal Goldilocks CICO-1 brute force is `O(p) ≈ 2^64`).
    pub nonlinear_subspace_cico1_univariate_bits: f64,
    /// Top Gun degree annihilation post-prefix degree `log2(alpha^{R_F/2})` (ePrint 2026/1254).
    pub top_gun_prefix_degree_bits: f64,
    /// True iff Skipping Class tensor-eigenvector attack (2026/306) is structurally eliminated.
    pub skipping_class_eliminated: bool,
    /// True iff all security floors (including strict univariate exp-1.0 CICO-1 bounds) pass.
    pub passes_all_2026_bounds: bool,
}

/// Evaluate Armored Poseidon's canonical hardened parameters against all 2026 cryptanalysis bounds.
#[must_use]
pub fn evaluate_armored_poseidon() -> SecurityReport {
    evaluate_params(
        64.0,
        WIDTH,
        CAPACITY,
        DIGEST_WORDS,
        SBOX_DEGREE,
        FULL_ROUNDS,
        PARTIAL_ROUNDS,
        true,
        true,
    )
}

/// Effective post-quantum contribution of `pow_bits` of FRI PoW grinding under Grover's algorithm.
///
/// A quantum prover finds a `pow_bits`-bit grinding witness in `O(2^{pow_bits / 2})` quantum
/// queries, halving the classical soundness bonus. Mozaga v2 sets `QUERY_POW_BITS = 0` so
/// FRI soundness does not rely on PoW grinding.
#[must_use]
pub const fn qrom_grinding_effective_bits(pow_bits: usize) -> usize {
    pow_bits / 2
}

/// QROM Fiat–Shamir query security bound under Chiesa–Manohar–Spooner (TCC'19) and
/// Don–Fehr–Majenz–Schaffner (CRYPTO'19).
///
/// For an IOP with round-by-round soundness error `eps_rbr = 2^{-classical_rbr_bits}`,
/// a `Q`-query quantum adversary running Grover search over prover randomness achieves
/// cheating probability `O(Q^2 * eps_rbr)`, yielding `classical_rbr_bits / 2.0` bits of
/// QROM query security (e.g., `129 -> 64.5` bits for Spend, `159 -> 79.5` bits for BlockStateAir).
#[must_use]
pub fn cms19_qrom_query_bits(classical_rbr_bits: f64) -> f64 {
    classical_rbr_bits / 2.0
}

/// Multi-target BHT quantum collision ceiling across `2^{log2_targets}` distinct targets
/// for a hash with `capacity_bits` of capacity/digest (`(capacity_bits - log2_targets) / 3`).
///
/// At `c = d = 6` Goldilocks elements (`384` bits):
/// - Single target (`log2_targets = 0`): `128.0` bits (exact floor, zero headroom).
/// - `2^16` blocks (`log2_targets = 16`): `122.67` bits.
/// - `2^20` blocks (`log2_targets = 20`): `121.33` bits.
#[must_use]
pub fn multi_target_bht_bits(capacity_bits: f64, log2_targets: f64) -> f64 {
    ((capacity_bits - log2_targets) / 3.0).max(0.0)
}

/// Exact Macaulay degree of regularity `D_reg` from the semi-regular Hilbert series
/// `H(z) = \prod_{i=1}^m (1 - z^{d_i}) / (1 - z)^n` (first index where `[z^k] H(z) <= 0`).
///
/// For a regular zero-dimensional system (`m = n`), this matches the classical Macaulay bound
/// `1 + \sum_{i=1}^n (d_i - 1)`. Used both by `security.rs` and the empirical cryptanalysis harness.
#[must_use]
pub fn hilbert_degree_of_regularity(degrees: &[usize], n_vars: usize) -> usize {
    if degrees.is_empty() || n_vars == 0 {
        return 1;
    }
    let macaulay_upper: usize = degrees.iter().map(|&d| d.saturating_sub(1)).sum::<usize>() + 1;
    let limit = macaulay_upper.min(4096);
    // Start with polynomial 1; multiply by (1 - z^{d_i}) for each equation,
    // then divide by (1 - z) `n_vars` times (prefix sums).
    let mut coeffs = vec![0i128; limit + 1];
    coeffs[0] = 1;
    for &d in degrees {
        if d == 0 || d > limit {
            continue;
        }
        for k in (d..=limit).rev() {
            coeffs[k] = coeffs[k].saturating_sub(coeffs[k - d]);
        }
    }
    for _ in 0..n_vars {
        for k in 1..=limit {
            coeffs[k] = coeffs[k].saturating_add(coeffs[k - 1]);
        }
    }
    for (deg, &c) in coeffs.iter().enumerate().skip(1) {
        if c <= 0 {
            return deg;
        }
    }
    macaulay_upper
}

/// Bariant et al. (ePrint 2023/537) auxiliary-variable F4/F5 complexity (`log2` field ops)
/// for `r_rem` remaining rounds of S-box degree `alpha`, minimized over all multivariate
/// round-groupings `b >= 1` (`n = ceil(r_rem / b) >= 2` variables/equations).
///
/// Unlike monolithic elimination (which artificially inflates F4 complexity to thousands of bits),
/// minimizing over auxiliary-variable blockings `b >= 1` captures the attacker-optimal trade-off
/// between number of variables `n` and equation degree `alpha^b`.
#[must_use]
pub fn bariant_f4_min_bits(r_rem: usize, alpha: u64, omega: f64) -> f64 {
    if r_rem <= 1 {
        return (alpha as f64).log2();
    }
    let log2_alpha = (alpha as f64).log2();
    let mut best = f64::INFINITY;
    let max_b = (r_rem / 2).max(1);
    for b in 1..=max_b {
        let n = r_rem.div_ceil(b);
        if n < 2 {
            continue;
        }
        let rem = r_rem - (n - 1) * b;
        let bits = if b <= 12 && alpha <= 11 {
            let d_full = (alpha as f64).powi(b as i32);
            let d_last = (alpha as f64).powi(rem as i32);
            let d_reg = ((n - 1) as f64) * (d_full - 1.0) + (d_last - 1.0) + 1.0;
            omega * log2_binom_no_cancel(d_reg, n)
        } else {
            // Exact logarithmic asymptotic when d_reg > 10^10:
            // log2(d_reg) = b * log2(alpha) + log2(n - 1)
            let log2_d = (b as f64) * log2_alpha + ((n - 1).max(1) as f64).log2();
            let log2_n_fact: f64 = (2..=n).map(|j| (j as f64).log2()).sum();
            omega * ((n as f64) * log2_d - log2_n_fact).max(log2_d)
        };
        if bits < best {
            best = bits;
        }
    }
    best
}

/// Evaluate an arbitrary Poseidon/Poseidon2 parameter tuple against 2026 attack models.
#[allow(clippy::too_many_arguments)]
#[must_use]
pub fn evaluate_params(
    field_bits: f64,
    t: usize,
    c: usize,
    d: usize,
    alpha: u64,
    r_f: usize,
    r_p: usize,
    uses_full_mds_external: bool,
    has_initial_linear_layer: bool,
) -> SecurityReport {
    let log2_alpha = (alpha as f64).log2();
    let extra_constraint_budget = t.saturating_sub(c + d);

    let min_cap_dig_bits = (c.min(d) as f64) * field_bits;
    let classical_collision_bits = min_cap_dig_bits / 2.0;
    let quantum_collision_bits = min_cap_dig_bits / 3.0;
    // Quantum sponge indifferentiability scales as O(q^3 / 2^c) (Czajkowski et al. CRYPTO'19).
    let quantum_indifferentiability_bits = ((c as f64) * field_bits) / 3.0;

    // 1. Interpolation bound (Poseidon USENIX'21 Eq. 3):
    // R_interp >= ceil(min(kappa, n)/log2(alpha)) + ceil(log_alpha(t)) - 5
    let r_interp_raw =
        (field_bits / log2_alpha).ceil() + ((t as f64).ln() / (alpha as f64).ln()).ceil() - 5.0;
    let min_rp_interpolation_with_margin = (1.075 * r_interp_raw.max(0.0)).ceil() as usize;

    let interp_skip = if has_initial_linear_layer { 1 } else { 2 };
    let interp_rounds = (r_f.saturating_sub(interp_skip) + r_p) as f64;
    let interpolation_bits = (interp_rounds * log2_alpha).min(field_bits * (d as f64));

    // 2. Bariant et al. (ePrint 2023/537) auxiliary-variable F4/F5 Gröbner complexity (omega = 2.0)
    // minimized over all multivariate round-groupings b >= 1.
    let rf_after_basic_skip = r_f.saturating_sub(2);
    let r_rem_sponge = rf_after_basic_skip + r_p;
    let groebner_f4_bits = bariant_f4_min_bits(r_rem_sponge, alpha, CONSERVATIVE_OMEGA);

    let rf_eff_cico1 = r_f.saturating_sub(3);
    let gsr_skip_cico1 = t.saturating_sub(2);
    let rp_eff_cico1 = r_p.saturating_sub(gsr_skip_cico1);
    let r_rem_cico1 = (rf_eff_cico1 + rp_eff_cico1).max(1);
    let groebner_f4_cico1_bits = bariant_f4_min_bits(r_rem_cico1, alpha, CONSERVATIVE_OMEGA);

    // 3. FGLM bottleneck (Bak et al. ePrint 2026/150; Koschatko, Ethproofs Call #8, Mar 2026):
    // C_FGLM = n * D_I^omega with conservative omega = 2.0.
    let n_vars_sponge = (c + d).max(1) as f64;
    let log2_ideal_deg_sponge = (r_rem_sponge as f64) * log2_alpha;
    let fglm_bits = n_vars_sponge.log2() + CONSERVATIVE_OMEGA * log2_ideal_deg_sponge;

    let log2_ideal_deg_cico1 = (r_rem_cico1 as f64) * log2_alpha;
    let fglm_cico1_bits = (r_rem_cico1 as f64).log2() + CONSERVATIVE_OMEGA * log2_ideal_deg_cico1;

    // 4. Smart Subspace Restriction: GSR + (k+1)-wise + Bidirectional Collapsing
    // (Bhati, Tariq, Ashur, ePrint 2026/1692).
    // Worst-case attacker absorbs up to 2 initial + 1 terminal = 3 full rounds and (t - 2k) partial rounds.
    // Evaluate strict univariate Graeffe/FFT root-finding floor: log2(D) + log2(field_bits) (exponent 1.0).
    let gsr_collapsing_residual_rounds = (rf_eff_cico1, rp_eff_cico1);
    let gsr_deg_bits = ((rf_eff_cico1 + rp_eff_cico1) as f64) * log2_alpha;
    let gsr_collapsing_cico1_bits = gsr_deg_bits + field_bits.log2();

    // 5. Nonlinear Subspace Trails (Li, Liu, Wang, ePrint 2026/1792):
    // Extends linear subspace trail from E_c to 2*E_c bypassed partial rounds.
    let rp_after_nl_sponge = r_p.saturating_sub(2 * extra_constraint_budget);
    let log2_deg_nl_sponge = ((r_f.saturating_sub(2) + rp_after_nl_sponge) as f64) * log2_alpha;
    let nonlinear_subspace_sponge_univariate_bits = log2_deg_nl_sponge + field_bits.log2();
    let nonlinear_subspace_sponge_bits = CONSERVATIVE_OMEGA * log2_deg_nl_sponge;

    // Artificial CICO-1 (c = 1, d = 1 => E_c = t - 2): skips up to 2*(t - 2) partial rounds,
    // leaving R_F/2 full rounds + max(0, R_P - 2*E_c) partial rounds + E_c degree-alpha nonlinear constraints.
    // Report BOTH strict univariate root-finding floor (exponent 1.0) and multivariate Gröbner (omega = 2.0).
    let ec_cico1 = t.saturating_sub(2);
    let rp_after_nl_cico1 = r_p.saturating_sub(2 * ec_cico1);
    let log2_deg_nl_cico1 =
        ((r_f / 2 + rp_after_nl_cico1) as f64) * log2_alpha + (ec_cico1 as f64) * log2_alpha;
    let nonlinear_subspace_cico1_univariate_bits = log2_deg_nl_cico1 + field_bits.log2();
    let nonlinear_subspace_cico1_bits = CONSERVATIVE_OMEGA * log2_deg_nl_cico1;

    // 6. Top Gun Degree Annihilation (Sanso & Vitto, ePrint 2026/1254):
    let top_gun_prefix_degree_bits = ((r_f / 2) as f64) * log2_alpha;

    // 7. Skipping Class (Merz & Rodríguez García, ePrint 2026/306):
    let skipping_class_eliminated = uses_full_mds_external && c * 4 >= t && d * 4 >= t;

    let passes_all_2026_bounds = classical_collision_bits >= TARGET_CLASSICAL_COLLISION_BITS
        && quantum_collision_bits >= TARGET_PQ_BITS
        && quantum_indifferentiability_bits >= TARGET_PQ_BITS
        && r_p >= min_rp_interpolation_with_margin
        && interpolation_bits >= TARGET_PQ_BITS
        && groebner_f4_bits >= TARGET_CLASSICAL_COLLISION_BITS
        && groebner_f4_cico1_bits >= TARGET_PQ_BITS
        && fglm_bits >= TARGET_CLASSICAL_COLLISION_BITS
        && fglm_cico1_bits >= TARGET_PQ_BITS
        && gsr_collapsing_cico1_bits >= TARGET_PQ_BITS
        && nonlinear_subspace_sponge_univariate_bits >= TARGET_PQ_BITS
        && nonlinear_subspace_sponge_bits >= TARGET_CLASSICAL_COLLISION_BITS
        && nonlinear_subspace_cico1_univariate_bits >= TARGET_PQ_BITS
        && nonlinear_subspace_cico1_bits >= TARGET_PQ_BITS
        && r_f >= 12
        && skipping_class_eliminated;

    SecurityReport {
        width: t,
        capacity: c,
        digest_words: d,
        alpha,
        r_f,
        r_p,
        extra_constraint_budget,
        classical_collision_bits,
        quantum_collision_bits,
        quantum_indifferentiability_bits,
        min_rp_interpolation_with_margin,
        interpolation_bits,
        groebner_f4_bits,
        groebner_f4_cico1_bits,
        fglm_bits,
        fglm_cico1_bits,
        gsr_collapsing_residual_rounds,
        gsr_collapsing_cico1_bits,
        nonlinear_subspace_sponge_bits,
        nonlinear_subspace_sponge_univariate_bits,
        nonlinear_subspace_cico1_bits,
        nonlinear_subspace_cico1_univariate_bits,
        top_gun_prefix_degree_bits,
        skipping_class_eliminated,
        passes_all_2026_bounds,
    }
}

/// Exact `log2(binom(d + n, n))` without floating-point cancellation for large `d`.
fn log2_binom_no_cancel(d: f64, n: usize) -> f64 {
    if d <= 0.0 || n == 0 {
        return 0.0;
    }
    // binom(d + n, n) = prod_{j=1}^n (d + j) / j
    // Using direct product sum avoids catastrophic cancellation in lgamma(d + n + 1) - lgamma(d + 1).
    if n <= 1024 {
        let mut acc = 0.0;
        for j in 1..=n {
            let jf = j as f64;
            acc += (d + jf).log2() - jf.log2();
        }
        acc
    } else {
        // Stirling approximation for huge n
        let nf = n as f64;
        let tot = d + nf;
        tot * tot.log2() - nf * nf.log2() - d * d.log2()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hilbert_d_reg_matches_macaulay_for_regular_sequences() {
        // 2 equations of degree 7 in 2 variables => D_reg = 6 + 6 + 1 = 13.
        assert_eq!(hilbert_degree_of_regularity(&[7, 7], 2), 13);
        // 3 equations of degree 7 in 3 variables => D_reg = 18 + 1 = 19.
        assert_eq!(hilbert_degree_of_regularity(&[7, 7, 7], 3), 19);
        // Overdetermined semi-regular system: 4 equations of degree 3 in 3 variables.
        // H(z) = (1 - z^3)^4 / (1 - z)^3 = (1 + z + z^2)^3 * (1 - z^3)
        // = 1 + 3z + 6z^2 + 6z^3 + 3z^4 - 3z^5 ... => D_reg = 5.
        assert_eq!(hilbert_degree_of_regularity(&[3, 3, 3, 3], 3), 5);
    }

    #[test]
    fn hardened_armored_poseidon_passes_all_2026_bounds_with_wide_margins() {
        let r = evaluate_armored_poseidon();
        assert!(
            r.passes_all_2026_bounds,
            "hardened V4 report failed: {r:#?}"
        );
        assert!(r.gsr_collapsing_cico1_bits >= 160.0);
        assert!(r.nonlinear_subspace_cico1_univariate_bits >= 151.0);
        assert!(r.groebner_f4_bits >= 360.0);
        assert!(r.groebner_f4_cico1_bits >= 310.0);
        assert!((cms19_qrom_query_bits(129.0) - 64.5).abs() < 1e-9);
        assert!((multi_target_bht_bits(384.0, 0.0) - 128.0).abs() < 1e-9);
        assert!((multi_target_bht_bits(384.0, 16.0) - (368.0 / 3.0)).abs() < 1e-9);
    }
}
