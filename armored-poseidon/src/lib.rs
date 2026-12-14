//! Armored Poseidon over the Goldilocks prime field (`p = 2^64 - 2^32 + 1`).
//!
//! Parameters: `t = 12`, `r = 6`, `c = 6`, `d = 6`, `alpha = 7`, `R_F = 12`,
//! `R_P = 56` (`68` total rounds), verified full distinct row-scaled 12×12
//! circulant MDS external matrix `diag(3..=14)·C`, and SAFE capacity-6
//! domain-separated sponge with injective `10*` padding (see [`security`]).

#![forbid(unsafe_code)]

pub mod air;
pub mod challenger;
pub mod constants;
pub mod matrices;
pub mod permutation;
pub mod security;
pub mod sponge;

pub use challenger::{
    ArmoredPoseidonChallenger, TranscriptDomain, new_armored_poseidon_challenger,
};
pub use constants::{ArmoredPoseidonConstants, round_constants};
pub use permutation::{ArmoredPoseidon, PackedGoldilocks};
pub use sponge::{
    ArmoredPoseidonSponge, DomainTag, bytes_to_digest, digest_to_bytes, hash_bytes_48,
    hash_fields_48,
};

/// Goldilocks prime `p = 2^64 - 2^32 + 1`.
pub const GOLDILOCKS_MODULUS: u64 = 0xFFFF_FFFF_0000_0001;

/// Permutation state width `t = 12` Goldilocks elements (768 bits).
pub const WIDTH: usize = 12;

/// Sponge rate `r = 6` Goldilocks elements (384 bits).
pub const RATE: usize = 6;

/// Sponge capacity `c = 6` Goldilocks elements (384 bits; 192-bit classical / 128-bit PQ).
pub const CAPACITY: usize = 6;

/// Digest length `d = 6` canonical Goldilocks elements (48 bytes).
pub const DIGEST_WORDS: usize = 6;

/// S-box exponent `alpha = 7` (smallest invertible power map over Goldilocks).
pub const SBOX_DEGREE: u64 = 7;

/// Half full rounds `R_F / 2 = 6` (`6` initial + `6` terminal = `12` full rounds).
pub const HALF_FULL_ROUNDS: usize = 6;

/// Total full (external) rounds `R_F = 12`.
pub const FULL_ROUNDS: usize = 2 * HALF_FULL_ROUNDS;

/// Internal (partial) rounds `R_P = 56`.
pub const PARTIAL_ROUNDS: usize = 56;

/// Total rounds per permutation (`12 + 56 = 68`).
pub const TOTAL_ROUNDS: usize = FULL_ROUNDS + PARTIAL_ROUNDS;
