//! Proven soundness of the configured parameters, per shape.

use p3_air::symbolic::{AirLayout, SymbolicAirBuilder};
use p3_air::{Air, BaseAir};
use p3_field::PrimeCharacteristicRing;
use p3_field::coset::TwoAdicMultiplicativeCoset;
use p3_uni_stark::{GrindingSites, OpeningShape, ProvenSecurity, StarkSecurityParams};
use rand_chacha::ChaCha20Rng;
use rand_chacha::rand_core::SeedableRng;

use crate::air::SpendAir;
use crate::config::{
    CHALLENGE_FIELD_BITS, COLLISION_RESISTANCE_BITS, Challenge, FriSettings, NUM_RANDOM_CODEWORDS,
    OOD_POW_BITS, TARGET_SECURITY_BITS, Val, fri_parameters_with,
};
use crate::schedule::Shape;

/// Proven (not conjectured) round-by-round soundness bits for one shape.
pub fn proven_bits(shape: Shape) -> ProvenSecurity {
    proven_bits_with(
        &SpendAir::new(shape),
        shape.log_height(),
        &FriSettings::CONSENSUS,
    )
}

/// Proven soundness of any AIR with `2^log_height` rows under `settings`.
pub fn proven_bits_with<A>(air: &A, log_height: usize, settings: &FriSettings) -> ProvenSecurity
where
    A: BaseAir<Val> + Air<SymbolicAirBuilder<Val, Challenge>>,
{
    let fri = fri_parameters_with(ChaCha20Rng::from_seed([0; 32]), settings);
    let Some(domain) = TwoAdicMultiplicativeCoset::new(Val::ONE, log_height) else {
        return ProvenSecurity {
            unique_decoding_bits: 0,
            list_decoding_bits: 0,
        };
    };
    let params = StarkSecurityParams::from_air::<Val, Challenge, _>(
        fri.security_regime(),
        air,
        AirLayout::from_air(air),
        domain,
        CHALLENGE_FIELD_BITS,
        COLLISION_RESISTANCE_BITS,
        2,
        OpeningShape::hiding(NUM_RANDOM_CODEWORDS),
        GrindingSites {
            out_of_domain: OOD_POW_BITS,
            ..fri.grinding_sites()
        },
    );
    // Hiding FRI commits polynomials of twice the trace length.
    ProvenSecurity::compute_from_proof(log_height + 1, &params)
}

/// Fewest queries that reach `TARGET_SECURITY_BITS` under `settings`; `None`
/// if 512 isn't enough.
pub fn min_queries<A>(air: &A, log_height: usize, settings: &FriSettings) -> Option<usize>
where
    A: BaseAir<Val> + Air<SymbolicAirBuilder<Val, Challenge>>,
{
    let meets = |q: usize| {
        let s = FriSettings {
            num_queries: q,
            ..*settings
        };
        proven_bits_with(air, log_height, &s).security_bits() >= TARGET_SECURITY_BITS
    };
    let (mut lo, mut hi) = (1, 512);
    if !meets(hi) {
        return None;
    }
    while lo < hi {
        let mid = (lo + hi) / 2;
        if meets(mid) { hi = mid } else { lo = mid + 1 }
    }
    Some(lo)
}

/// Three-tier soundness profile separating classical proven Johnson-bound soundness
/// from QROM Fiat–Shamir query bounds (CMS19/DFMS19) and quantum Merkle binding (BHT).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct SoundnessProfile {
    /// Classical proven Johnson-bound + DEEP-ALI soundness bits (`eps_rbr <= 2^{-bits}`).
    pub classical_proven_bits: usize,
    /// Oracle-cost-asymmetry grinding diagnostic (`base_query_bits + pow_bits / 2`).
    ///
    /// Note: under a formal QROM adversary (CMS19), Grover speeds up the entire query phase
    /// (`(base + pow) / 2`, captured by `qrom_cms19_query_bits`). This diagnostic isolates why
    /// query-phase PoW grinding is weaker per concrete quantum gate/depth (1 hash per grinding
    /// trial vs full FFT + Merkle commitment per IOP re-roll under Zalka parallel Grover), and
    /// equals `classical_proven_bits` when `pow_bits = 0`.
    pub grinding_adjusted_bits: usize,
    /// Formal QROM Fiat–Shamir query bound under CMS19/DFMS19 (`O(Q^2 * eps_rbr)` => `bits / 2`).
    pub qrom_cms19_query_bits: f64,
    /// Single-target BHT quantum Merkle collision ceiling (`384 / 3 = 128.0` bits at `c = d = 6`).
    pub quantum_merkle_bht_cap_bits: f64,
}

/// Compute the full three-tier [`SoundnessProfile`] for `shape` under consensus parameters.
#[must_use]
pub fn soundness_profile(shape: Shape) -> SoundnessProfile {
    soundness_profile_with(
        &SpendAir::new(shape),
        shape.log_height(),
        &FriSettings::CONSENSUS,
    )
}

/// Compute the full three-tier [`SoundnessProfile`] for any AIR under `settings`.
#[must_use]
pub fn soundness_profile_with<A>(
    air: &A,
    log_height: usize,
    settings: &FriSettings,
) -> SoundnessProfile
where
    A: BaseAir<Val> + Air<SymbolicAirBuilder<Val, Challenge>>,
{
    let classical_proven_bits = proven_bits_with(air, log_height, settings).security_bits();
    let grinding_adjusted_bits = qrom_effective_bits(air, log_height, settings);
    // Single-Grover CMS19/DFMS19 bound: O(Q^2 * 2^{-(base + pow)}) => classical_proven_bits / 2.
    // Do NOT apply a second Grover halving on top of `grinding_adjusted_bits` (which would
    // erroneously yield `base/2 + pow/4`).
    let qrom_cms19_query_bits =
        armored_poseidon::security::cms19_qrom_query_bits(classical_proven_bits as f64);
    let quantum_merkle_bht_cap_bits = armored_poseidon::security::multi_target_bht_bits(
        (armored_poseidon::CAPACITY * 64) as f64,
        0.0,
    );
    SoundnessProfile {
        classical_proven_bits,
        grinding_adjusted_bits,
        qrom_cms19_query_bits,
        quantum_merkle_bht_cap_bits,
    }
}

/// Grinding-adjusted classical FRI security bits under `settings` (`base_query_bits + pow / 2`).
///
/// Captures Grover's square-root speedup on PoW grinding (`pow_bits -> pow_bits / 2`).
/// Note: full QROM Fiat–Shamir soundness also incurs the CMS19/DFMS19 `O(Q^2 * eps_rbr)`
/// quadratic query factor and the `128`-bit BHT Merkle collision ceiling; see [`SoundnessProfile`].
pub fn qrom_effective_bits<A>(air: &A, log_height: usize, settings: &FriSettings) -> usize
where
    A: BaseAir<Val> + Air<SymbolicAirBuilder<Val, Challenge>>,
{
    let zero_pow = FriSettings {
        query_pow_bits: 0,
        commit_pow_bits: 0,
        ..*settings
    };
    let base_query_bits = proven_bits_with(air, log_height, &zero_pow).security_bits();
    let grover_pow_bonus =
        armored_poseidon::security::qrom_grinding_effective_bits(settings.query_pow_bits);
    base_query_bits + grover_pow_bonus
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_shape_meets_target() {
        for shape in Shape::all() {
            let s = proven_bits(shape);
            assert!(
                s.security_bits() >= TARGET_SECURITY_BITS,
                "{shape:?}: unique {} list {}",
                s.unique_decoding_bits,
                s.list_decoding_bits
            );
            let pq = qrom_effective_bits(
                &SpendAir::new(shape),
                shape.log_height(),
                &FriSettings::CONSENSUS,
            );
            assert!(
                pq >= TARGET_SECURITY_BITS,
                "{shape:?}: QROM effective bits {pq} < {TARGET_SECURITY_BITS}"
            );
        }
    }

    #[test]
    fn consensus_settings_are_unchanged() {
        assert_eq!(FriSettings::CONSENSUS.query_pow_bits, 0);
        let shape = Shape::transfer(2, 2).unwrap();
        assert!(proven_bits(shape).security_bits() >= TARGET_SECURITY_BITS);
        let q = min_queries(
            &SpendAir::new(shape),
            shape.log_height(),
            &FriSettings::CONSENSUS,
        );
        assert_eq!(q, Some(FriSettings::CONSENSUS.num_queries));
        let prof = soundness_profile(shape);
        assert_eq!(prof.classical_proven_bits, 129);
        assert_eq!(prof.grinding_adjusted_bits, 129);
        assert!((prof.qrom_cms19_query_bits - 64.5).abs() < 1e-9);
        assert!((prof.quantum_merkle_bht_cap_bits - 128.0).abs() < 1e-9);

        // Grinding baselines: verify CMS19 applies single Grover (classical / 2), not double Grover.
        let air = SpendAir::new(shape);
        let v1_16 = FriSettings {
            num_queries: 45,
            query_pow_bits: 16,
            ..FriSettings::CONSENSUS
        };
        let p16 = soundness_profile_with(&air, shape.log_height(), &v1_16);
        assert_eq!(p16.classical_proven_bits, 128);
        assert_eq!(p16.grinding_adjusted_bits, 120);
        assert!((p16.qrom_cms19_query_bits - 64.0).abs() < 1e-9);

        let k3_24 = FriSettings {
            num_queries: 42,
            query_pow_bits: 24,
            ..FriSettings::CONSENSUS
        };
        let p24 = soundness_profile_with(&air, shape.log_height(), &k3_24);
        assert_eq!(p24.classical_proven_bits, 128);
        assert_eq!(p24.grinding_adjusted_bits, 116);
        assert!((p24.qrom_cms19_query_bits - 64.0).abs() < 1e-9);
    }

    #[test]
    fn hiding_fri_zk_and_decoding_regimes_hold_for_all_shapes() {
        use crate::config::{NUM_QUERIES, SALT_ELEMS};
        assert_eq!(NUM_RANDOM_CODEWORDS, 5);
        assert_eq!(SALT_ELEMS, 4);
        for shape in Shape::all() {
            let trace_len = 1usize << shape.log_height();
            // HidingFriPcs statistical ZK requires trace_len > num_queries + ood_openings (2).
            assert!(
                trace_len > NUM_QUERIES + 2,
                "{shape:?}: trace_len {trace_len} <= NUM_QUERIES + 2 ({})",
                NUM_QUERIES + 2
            );
            let s = proven_bits(shape);
            assert!(
                s.list_decoding_bits >= TARGET_SECURITY_BITS,
                "{shape:?}: list_decoding_bits {} < {TARGET_SECURITY_BITS}",
                s.list_decoding_bits
            );
            assert!(
                s.unique_decoding_bits > 0 && s.unique_decoding_bits <= s.list_decoding_bits,
                "{shape:?}: unexpected unique_decoding_bits {} vs list {}",
                s.unique_decoding_bits,
                s.list_decoding_bits
            );
            eprintln!(
                "SpendAir {shape:?} (log_h={}, rows={trace_len}): unique={}b, list(Johnson)={}b",
                shape.log_height(),
                s.unique_decoding_bits,
                s.list_decoding_bits
            );
        }
    }
}
