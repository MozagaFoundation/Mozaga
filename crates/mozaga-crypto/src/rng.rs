//! OS randomness and seeded CSPRNGs.

use rand_chacha::ChaCha20Rng;
use rand_core::SeedableRng;

use crate::CryptoError;

pub fn fill(dest: &mut [u8]) -> Result<(), CryptoError> {
    getrandom::fill(dest).map_err(|_| CryptoError::Randomness)
}

pub fn random_array<const N: usize>() -> Result<[u8; N], CryptoError> {
    let mut out = [0u8; N];
    fill(&mut out)?;
    Ok(out)
}

/// Deterministic CSPRNG for keygen from a derived seed.
pub fn seeded(seed: [u8; 32]) -> ChaCha20Rng {
    ChaCha20Rng::from_seed(seed)
}

pub fn os_seeded() -> Result<ChaCha20Rng, CryptoError> {
    Ok(seeded(random_array()?))
}
