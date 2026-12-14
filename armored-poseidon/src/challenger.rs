//! Domain-separated capacity-6 Armored Poseidon duplex Fiat-Shamir challenger.
//!
//! Pre-initializes Plonky3's [`DuplexChallenger`] with a SAFE capacity IV
//! (`MODE_DUPLEX_FS = 4`) and one initial permutation so Fiat-Shamir transcripts
//! stay disjoint from sponge domains and from one another.

use p3_challenger::DuplexChallenger;
use p3_field::PrimeCharacteristicRing;
use p3_goldilocks::Goldilocks;
use p3_symmetric::Permutation;

use crate::permutation::ArmoredPoseidon;
use crate::sponge::{DomainTag, initial_state};
use crate::{RATE, WIDTH};

/// Mode flag stored in capacity lane 8 for Fiat-Shamir duplex transcripts.
/// Strictly disjoint from `MODE_FIXED_FIELDS (1)`, `MODE_STREAM_10STAR (2)`,
/// and `MODE_BYTES_56BIT (3)`.
pub const MODE_DUPLEX_FS: u64 = 4;

/// Protocol version bound into capacity lane 9 of the duplex IV.
pub const DUPLEX_PROTOCOL_VERSION: u64 = 1;

/// Distinct Fiat-Shamir transcript domains for Mozaga STARK circuits.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct TranscriptDomain(pub DomainTag);

impl TranscriptDomain {
    /// Leaf shielded spend proofs (`SpendAir`, Hiding FRI).
    pub const SPEND: Self = Self(DomainTag(*b"MZ4-FS-S"));
    /// Transaction aggregation proofs (`TxAggProof`).
    pub const MERGE: Self = Self(DomainTag(*b"MZ4-FS-M"));
    /// Block state transition proofs (`BlockStateAir`).
    pub const STATE: Self = Self(DomainTag(*b"MZ4-FS-B"));
    /// Header-anchored chain state proofs (`ChainProof`).
    pub const CHAIN: Self = Self(DomainTag(*b"MZ4-FS-C"));
    /// Unit and soundness test domain.
    pub const TEST: Self = Self(DomainTag(*b"MZ4-FS-T"));

    #[inline]
    #[must_use]
    pub const fn tag(self) -> DomainTag {
        self.0
    }
}

/// Concrete capacity-6 Armored Poseidon duplex Fiat-Shamir challenger.
pub type ArmoredPoseidonChallenger = DuplexChallenger<Goldilocks, ArmoredPoseidon, WIDTH, RATE>;

/// Compute the initial post-IV sponge state for `domain` (identical to what an
/// in-circuit recursive verifier initializes at transcript step 0).
pub fn duplex_initial_state(domain: TranscriptDomain) -> [Goldilocks; WIDTH] {
    let mut state: [Goldilocks; WIDTH] =
        initial_state(domain.tag(), MODE_DUPLEX_FS, DUPLEX_PROTOCOL_VERSION);
    ArmoredPoseidon::new().permute_mut(&mut state);
    state
}

/// Construct a fresh domain-separated [`ArmoredPoseidonChallenger`] ready for STARK
/// proving/verification.
#[must_use]
pub fn new_armored_poseidon_challenger(domain: TranscriptDomain) -> ArmoredPoseidonChallenger {
    let mut challenger = DuplexChallenger::new(ArmoredPoseidon::new());
    challenger.sponge_state = duplex_initial_state(domain);
    challenger
}

/// Pure reference duplex step matching `DuplexChallenger::duplexing` bit-for-bit,
/// used by the recursive verifier AIR (`mozaga-zk-recursion`) witness generator.
///
/// - `inputs.len() == 0`: squeeze step (permutes `state` unchanged).
/// - `1 <= inputs.len() <= RATE`: absorb step (overwrites `state[0..len]`, zeroes
///   `state[len..RATE]`, adds `len` into capacity lane `state[RATE]`, then permutes).
///
/// # Panics
/// Never panics if `inputs.len() <= RATE`; callers must slice into chunks of `<= RATE`.
pub fn reference_duplex_step(
    state: &mut [Goldilocks; WIDTH],
    inputs: &[Goldilocks],
) -> Option<[Goldilocks; RATE]> {
    let n = inputs.len();
    if n > RATE {
        return None;
    }
    if n > 0 {
        for (slot, &val) in state.iter_mut().zip(inputs.iter()) {
            *slot = val;
        }
        for slot in &mut state[n..RATE] {
            *slot = Goldilocks::ZERO;
        }
        state[RATE] += Goldilocks::from_u64(n as u64);
    }
    ArmoredPoseidon::new().permute_goldilocks(state);
    Some(core::array::from_fn(|i| state[i]))
}
