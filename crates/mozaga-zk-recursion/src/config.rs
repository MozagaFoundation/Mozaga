//! Recursive STARK configuration targeting `>= 144` proven Johnson-bound soundness
//! bits over Goldilocks `F_p` and its degree-5 extension `F_{p^5}` (~320 bits).
//!
//! Block and chain state circuits (`BlockStateAir`, `ChainProof`) operate on public
//! commitments only (private spend witnesses stay inside the sender's `HidingFriPcs`
//! `SpendProof`), so they use non-hiding `TwoAdicFriPcs` over Armored Poseidon
//! SIMD MMCS and `ArmoredPoseidonChallenger`.

use armored_poseidon::challenger::{
    ArmoredPoseidonChallenger, TranscriptDomain, new_armored_poseidon_challenger,
};
use armored_poseidon::permutation::PackedGoldilocks;
use armored_poseidon::sponge::{
    ArmoredPoseidonFieldMmcsCompress, ArmoredPoseidonFieldMmcsHash, DomainTag,
};
use p3_air::symbolic::{AirLayout, SymbolicAirBuilder};
use p3_air::{Air, BaseAir};
use p3_commit::ExtensionMmcs;
use p3_dft::Radix2DitParallel;
use p3_field::PrimeCharacteristicRing;
use p3_field::coset::TwoAdicMultiplicativeCoset;
use p3_field::extension::BinomialExtensionField;
use p3_fri::{FriParameters, TwoAdicFriPcs};
use p3_goldilocks::Goldilocks;
use p3_merkle_tree::MerkleTreeMmcs;
use p3_uni_stark::{GrindingSites, OpeningShape, ProvenSecurity, StarkConfig, StarkSecurityParams};

pub type Val = Goldilocks;
pub type PackedVal = PackedGoldilocks;
pub type Challenge = BinomialExtensionField<Val, 5>;

pub const DIGEST_WORDS: usize = armored_poseidon::DIGEST_WORDS;

pub type FieldHash = ArmoredPoseidonFieldMmcsHash;
pub type Compress = ArmoredPoseidonFieldMmcsCompress;

pub type ValMmcs = MerkleTreeMmcs<PackedVal, PackedVal, FieldHash, Compress, 2, DIGEST_WORDS>;
pub type ChallengeMmcs = ExtensionMmcs<Val, Challenge, ValMmcs>;
pub type Dft = Radix2DitParallel<Val>;
pub type Pcs = TwoAdicFriPcs<Val, Dft, ValMmcs, ChallengeMmcs>;
pub type Challenger = ArmoredPoseidonChallenger;
pub type RecursiveConfig = StarkConfig<Pcs, Challenge, Challenger>;
pub type RecursiveProof = p3_uni_stark::Proof<RecursiveConfig>;

/// Minimum classical proven Johnson-bound soundness bits per step (`>= 128` after union bound).
pub const RECURSIVE_TARGET_SECURITY_BITS: usize = 144;
/// Classical birthday collision resistance of the 384-bit capacity-6 digest.
pub const COLLISION_RESISTANCE_BITS: usize = 192;
/// Single-target quantum BHT Merkle collision ceiling (`384 / 3 = 128` bits at `c = d = 6`).
pub const QUANTUM_MERKLE_BHT_CAP_BITS: usize = 128;
pub const CHALLENGE_FIELD_BITS: usize = 319;

/// Recursive FRI settings: blowup 16 (rate 1/16), 80 queries, ZERO PoW grinding
/// (`>= 144` proven Johnson-bound bits with zero Grover-halved grinding reliance).
pub const REC_LOG_BLOWUP: usize = 4;
pub const REC_NUM_QUERIES: usize = 80;
pub const REC_QUERY_POW_BITS: usize = 0;
pub const REC_LOG_FINAL_POLY_LEN: usize = 4;
pub const REC_MAX_LOG_ARITY: usize = 3;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RecursiveFriSettings {
    pub log_blowup: usize,
    pub num_queries: usize,
    pub query_pow_bits: usize,
    pub log_final_poly_len: usize,
    pub max_log_arity: usize,
}

impl RecursiveFriSettings {
    /// Consensus parameters for `BlockStateAir` and `ChainProof` (`>= 144` proven bits).
    pub const CONSENSUS: Self = Self {
        log_blowup: REC_LOG_BLOWUP,
        num_queries: REC_NUM_QUERIES,
        query_pow_bits: REC_QUERY_POW_BITS,
        log_final_poly_len: REC_LOG_FINAL_POLY_LEN,
        max_log_arity: REC_MAX_LOG_ARITY,
    };
}

fn mmcs() -> ValMmcs {
    ValMmcs::new(
        FieldHash::new(DomainTag::MMCS_LEAF),
        Compress::new(DomainTag::MMCS_NODE),
        0,
    )
}

#[must_use]
pub fn recursive_fri_parameters(s: &RecursiveFriSettings) -> FriParameters<ChallengeMmcs> {
    FriParameters {
        log_blowup: s.log_blowup,
        log_final_poly_len: s.log_final_poly_len,
        max_log_arity: s.max_log_arity,
        num_queries: s.num_queries,
        batch_proof_of_work_bits: 0,
        commit_proof_of_work_bits: 0,
        query_proof_of_work_bits: s.query_pow_bits,
        mmcs: ChallengeMmcs::new(mmcs()),
    }
}

/// Construct a domain-separated recursive `StarkConfig` (`MERGE`, `STATE`, or `CHAIN`).
#[must_use]
pub fn recursive_config(domain: TranscriptDomain, s: &RecursiveFriSettings) -> RecursiveConfig {
    let pcs = Pcs::new(Dft::default(), mmcs(), recursive_fri_parameters(s));
    let challenger = new_armored_poseidon_challenger(domain);
    StarkConfig::new(pcs, challenger)
}

/// Compute exact proven Johnson-bound + DEEP-ALI soundness bits for any recursive AIR.
#[must_use]
pub fn proven_recursive_bits<A>(
    air: &A,
    log_height: usize,
    settings: &RecursiveFriSettings,
) -> ProvenSecurity
where
    A: BaseAir<Val> + Air<SymbolicAirBuilder<Val, Challenge>>,
{
    let fri = recursive_fri_parameters(settings);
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
        OpeningShape::new(),
        GrindingSites {
            out_of_domain: 0,
            ..fri.grinding_sites()
        },
    );
    ProvenSecurity::compute_from_proof(log_height, &params)
}

/// Three-tier soundness profile for `BlockStateAir` / `ChainProof` separating
/// classical proven Johnson-bound soundness from QROM CMS19 query bounds and BHT Merkle caps.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct RecursiveSoundnessProfile {
    /// Classical proven Johnson-bound soundness bits per step (`159` bits at `log_h = 10..15`, `pow = 0`).
    pub classical_proven_bits: usize,
    /// Classical union-bound soundness across `2^16` chained blocks (`classical_proven_bits - 16`).
    pub classical_composed_2p16_bits: usize,
    /// QROM Fiat–Shamir query bound per step under CMS19/DFMS19 (`classical_proven_bits / 2`).
    pub qrom_cms19_query_bits: f64,
    /// Single-target BHT quantum Merkle collision ceiling (`128.0` bits at `c = d = 6`).
    pub quantum_merkle_bht_cap_bits: f64,
    /// Multi-target BHT quantum collision ceiling across `2^16` blocks (`(384 - 16) / 3 = 122.67` bits).
    pub quantum_merkle_2p16_multitarget_bits: f64,
}

/// Compute the full three-tier [`RecursiveSoundnessProfile`] for any recursive AIR.
#[must_use]
pub fn recursive_soundness_profile<A>(
    air: &A,
    log_height: usize,
    settings: &RecursiveFriSettings,
) -> RecursiveSoundnessProfile
where
    A: BaseAir<Val> + Air<SymbolicAirBuilder<Val, Challenge>>,
{
    let classical_proven_bits = proven_recursive_bits(air, log_height, settings).security_bits();
    let capacity_bits = (armored_poseidon::CAPACITY * 64) as f64;
    RecursiveSoundnessProfile {
        classical_proven_bits,
        classical_composed_2p16_bits: classical_proven_bits.saturating_sub(16),
        qrom_cms19_query_bits: armored_poseidon::security::cms19_qrom_query_bits(
            classical_proven_bits as f64,
        ),
        quantum_merkle_bht_cap_bits: armored_poseidon::security::multi_target_bht_bits(
            capacity_bits,
            0.0,
        ),
        quantum_merkle_2p16_multitarget_bits: armored_poseidon::security::multi_target_bht_bits(
            capacity_bits,
            16.0,
        ),
    }
}
