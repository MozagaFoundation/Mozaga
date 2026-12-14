//! Armored Poseidon STARK configuration for spend proofs.
//!
//! Goldilocks base field (`p = 2^64 - 2^32 + 1`), degree-5 extension challenges,
//! capacity-6 Armored Poseidon MMCS and duplex challenger, targeting `>= 128` proven
//! Johnson-bound + DEEP-ALI soundness bits for every transfer shape.

use armored_poseidon::challenger::{
    ArmoredPoseidonChallenger, TranscriptDomain, new_armored_poseidon_challenger,
};
use armored_poseidon::permutation::PackedGoldilocks;
use armored_poseidon::sponge::{
    ArmoredPoseidonFieldMmcsCompress, ArmoredPoseidonFieldMmcsHash, DomainTag,
};
use p3_commit::ExtensionMmcs;
use p3_dft::Radix2DitParallel;
use p3_field::extension::BinomialExtensionField;
use p3_fri::{FriParameters, HidingFriPcs};
use p3_goldilocks::Goldilocks;
use p3_merkle_tree::MerkleTreeHidingMmcs;
use p3_uni_stark::StarkConfig;
use rand_chacha::ChaCha20Rng;

pub type Val = Goldilocks;
pub type PackedVal = PackedGoldilocks;
/// Degree-5 extension (~320 bits) for all challenges.
pub type Challenge = BinomialExtensionField<Val, 5>;

pub const DIGEST_WORDS: usize = armored_poseidon::DIGEST_WORDS;
/// Per-leaf salt: 4 Goldilocks elements (256 bits) hide leaf contents.
pub const SALT_ELEMS: usize = 4;

pub type FieldHash = ArmoredPoseidonFieldMmcsHash;
pub type Compress = ArmoredPoseidonFieldMmcsCompress;

pub type ValMmcs = MerkleTreeHidingMmcs<
    PackedVal,
    PackedVal,
    FieldHash,
    Compress,
    ChaCha20Rng,
    2,
    DIGEST_WORDS,
    SALT_ELEMS,
>;
pub type ChallengeMmcs = ExtensionMmcs<Val, Challenge, ValMmcs>;
pub type Dft = Radix2DitParallel<Val>;
pub type Pcs = HidingFriPcs<Val, Dft, ValMmcs, ChallengeMmcs, ChaCha20Rng>;
pub type Challenger = ArmoredPoseidonChallenger;
pub type Config = StarkConfig<Pcs, Challenge, Challenger>;

/// FRI parameters. `ProvenSecurity` (Johnson bound + DEEP-ALI) must give at
/// least `TARGET_SECURITY_BITS` (128 bits) for every shape with ZERO reliance
/// on PoW grinding (`QUERY_POW_BITS = 0`), eliminating Grover's square-root
/// attack on grinding in the QROM. AIR degree is 3 (`armored_poseidon::air::MAX_DEGREE`),
/// blowup = 32 keeps proofs ~420 KB while removing grinding overhead completely.
pub const LOG_BLOWUP: usize = 5;
pub const NUM_QUERIES: usize = 52;
pub const QUERY_POW_BITS: usize = 0;
pub const COMMIT_POW_BITS: usize = 0;
pub const BATCH_POW_BITS: usize = 0;
pub const OOD_POW_BITS: usize = 0;
pub const LOG_FINAL_POLY_LEN: usize = 5;
pub const MAX_LOG_ARITY: usize = 3;
/// Random codewords added by hiding FRI (>= extension degree).
pub const NUM_RANDOM_CODEWORDS: usize = 5;
pub const TARGET_SECURITY_BITS: usize = 128;
pub const COLLISION_RESISTANCE_BITS: usize = 192;
/// `floor(log2 |Challenge|)` with `|Challenge| = p^5`, `p = 2^64 - 2^32 + 1`.
pub const CHALLENGE_FIELD_BITS: usize = 319;

fn mmcs(rng: ChaCha20Rng) -> ValMmcs {
    ValMmcs::new(
        FieldHash::new(DomainTag::MMCS_LEAF),
        Compress::new(DomainTag::MMCS_NODE),
        0,
        rng,
    )
}

/// FRI knobs trading proof size vs prover cost. Consensus uses
/// [`FriSettings::CONSENSUS`]; other values are for measurement only.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FriSettings {
    pub log_blowup: usize,
    pub num_queries: usize,
    pub query_pow_bits: usize,
    pub commit_pow_bits: usize,
    pub max_log_arity: usize,
    pub log_final_poly_len: usize,
}

impl FriSettings {
    pub const CONSENSUS: Self = Self {
        log_blowup: LOG_BLOWUP,
        num_queries: NUM_QUERIES,
        query_pow_bits: QUERY_POW_BITS,
        commit_pow_bits: COMMIT_POW_BITS,
        max_log_arity: MAX_LOG_ARITY,
        log_final_poly_len: LOG_FINAL_POLY_LEN,
    };
}

pub fn fri_parameters_with(rng: ChaCha20Rng, s: &FriSettings) -> FriParameters<ChallengeMmcs> {
    FriParameters {
        log_blowup: s.log_blowup,
        log_final_poly_len: s.log_final_poly_len,
        max_log_arity: s.max_log_arity,
        num_queries: s.num_queries,
        batch_proof_of_work_bits: BATCH_POW_BITS,
        commit_proof_of_work_bits: s.commit_pow_bits,
        query_proof_of_work_bits: s.query_pow_bits,
        mmcs: ChallengeMmcs::new(mmcs(rng)),
    }
}

/// Masking randomness comes from `seed`. Provers must pass fresh OS entropy;
/// verifiers never use it.
pub fn config_with(seed: [u8; 32], s: &FriSettings) -> Config {
    use rand_chacha::rand_core::SeedableRng;
    let mut master = ChaCha20Rng::from_seed(seed);
    let mut fork = || ChaCha20Rng::from_rng(&mut master);
    let pcs = Pcs::new(
        Dft::default(),
        mmcs(fork()),
        fri_parameters_with(fork(), s),
        NUM_RANDOM_CODEWORDS,
        fork(),
    );
    let challenger = new_armored_poseidon_challenger(TranscriptDomain::SPEND);
    Config::new(pcs, challenger).with_ood_proof_of_work_bits(OOD_POW_BITS)
}
