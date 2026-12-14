//! Matrix-bound round constant derivation (ePrint 2026/1579 §6.3 anti-Slipway defense).
//!
//! All round constants are derived deterministically via SHAKE256 rejection sampling
//! from a canonical transcript that commits to `(p, t, alpha, R_F, R_P)` AND the full
//! row-major encodings of both `M_E` and `M_I`. Because the matrices are fixed first
//! via nothing-up-my-sleeve small constants, adaptive matrix-constant coupling
//! (`M · ε = -c`) reduces to an intractable SHAKE256 fixed-point problem.

use std::sync::LazyLock;

use p3_field::PrimeCharacteristicRing;
use p3_goldilocks::Goldilocks;
use shake::{ExtendableOutput, Shake256, Update, XofReader};

use crate::matrices::{external_matrix_u64, internal_matrix_u64};
use crate::{
    FULL_ROUNDS, GOLDILOCKS_MODULUS, HALF_FULL_ROUNDS, PARTIAL_ROUNDS, SBOX_DEGREE, WIDTH,
};

/// Canonical domain separator for hardened Armored Poseidon round-constant derivation
/// (`R_F = 12, R_P = 56, M_E = diag(3..=14) · C`).
pub const RC_TRANSCRIPT_DOMAIN: &[u8] = b"MZ-ARMORED-POSEIDON-RC-V2";

/// Complete round-constant schedule for Armored Poseidon (`R_F = 12`, `R_P = 56`, `t = 12`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArmoredPoseidonConstants {
    /// Commitment digest `SHAKE256(T)[0..32]` over parameters and both matrices.
    pub transcript_hash: [u8; 32],
    /// Initial `HALF_FULL_ROUNDS = 6` external full-round constant vectors.
    pub external_initial: [[Goldilocks; WIDTH]; HALF_FULL_ROUNDS],
    /// Middle `PARTIAL_ROUNDS = 56` internal partial-round scalar constants (applied to lane 0).
    pub internal: [Goldilocks; PARTIAL_ROUNDS],
    /// Terminal `HALF_FULL_ROUNDS = 6` external full-round constant vectors.
    pub external_terminal: [[Goldilocks; WIDTH]; HALF_FULL_ROUNDS],
}

static CACHED_CONSTANTS: LazyLock<ArmoredPoseidonConstants> =
    LazyLock::new(|| derive_constants_for_matrices(&external_matrix_u64(), &internal_matrix_u64()));

/// Returns the cached canonical Armored Poseidon round constants.
#[must_use]
pub fn round_constants() -> &'static ArmoredPoseidonConstants {
    &CACHED_CONSTANTS
}

/// Derive round constants bound to explicit `M_E` and `M_I` matrices (Vitto 2026/1579 §6.3).
///
/// Exposed publicly so security tests can verify avalanche independence when either
/// matrix is perturbed by a single bit.
#[must_use]
pub fn derive_constants_for_matrices(
    m_e: &[[u64; WIDTH]; WIDTH],
    m_i: &[[u64; WIDTH]; WIDTH],
) -> ArmoredPoseidonConstants {
    let transcript_hash = compute_transcript_hash(m_e, m_i);

    let external_initial = core::array::from_fn(|r| {
        core::array::from_fn(|lane| hash_to_goldilocks(&transcript_hash, 0, r as u64, lane as u64))
    });

    let internal = core::array::from_fn(|r| hash_to_goldilocks(&transcript_hash, 1, r as u64, 0));

    let external_terminal = core::array::from_fn(|r| {
        core::array::from_fn(|lane| hash_to_goldilocks(&transcript_hash, 2, r as u64, lane as u64))
    });

    ArmoredPoseidonConstants {
        transcript_hash,
        external_initial,
        internal,
        external_terminal,
    }
}

fn compute_transcript_hash(m_e: &[[u64; WIDTH]; WIDTH], m_i: &[[u64; WIDTH]; WIDTH]) -> [u8; 32] {
    let mut h = Shake256::default();
    h.update(&(RC_TRANSCRIPT_DOMAIN.len() as u64).to_le_bytes());
    h.update(RC_TRANSCRIPT_DOMAIN);
    h.update(&GOLDILOCKS_MODULUS.to_le_bytes());
    h.update(&(WIDTH as u64).to_le_bytes());
    h.update(&SBOX_DEGREE.to_le_bytes());
    h.update(&(FULL_ROUNDS as u64).to_le_bytes());
    h.update(&(PARTIAL_ROUNDS as u64).to_le_bytes());
    for row in m_e {
        for &cell in row {
            h.update(&cell.to_le_bytes());
        }
    }
    for row in m_i {
        for &cell in row {
            h.update(&cell.to_le_bytes());
        }
    }
    let mut out = [0u8; 32];
    h.finalize_xof().read(&mut out);
    out
}

/// Unbiased rejection sampling from SHAKE256 into `[0, p)`.
fn hash_to_goldilocks(transcript_hash: &[u8; 32], phase: u64, round: u64, lane: u64) -> Goldilocks {
    let mut counter = 0u64;
    loop {
        let mut h = Shake256::default();
        h.update(transcript_hash);
        h.update(&phase.to_le_bytes());
        h.update(&round.to_le_bytes());
        h.update(&lane.to_le_bytes());
        h.update(&counter.to_le_bytes());
        let mut buf = [0u8; 8];
        h.finalize_xof().read(&mut buf);
        let candidate = u64::from_le_bytes(buf);
        if candidate < GOLDILOCKS_MODULUS {
            return Goldilocks::from_u64(candidate);
        }
        counter += 1;
    }
}
