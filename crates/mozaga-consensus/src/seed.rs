//! Zaga seed schedule over 48-byte block hashes.

use mozaga_primitives::Hash48;
use num_bigint::BigUint;
use sha3::{Digest, Sha3_512};

use crate::ChainParams;

/// Epoch of block `height` (>= 1).
pub fn epoch_of(height: u64, params: &ChainParams) -> u64 {
    (height - 1) / params.seed_epoch_length
}

/// Ancestor whose hash seeds the epoch of `height` (>= 1).
pub fn seed_source_height(height: u64, params: &ChainParams) -> u64 {
    let start = epoch_of(height, params) * params.seed_epoch_length + 1;
    start
        .saturating_sub(params.seed_delay)
        .max(if start > params.seed_delay { 1 } else { 0 })
}

/// `SHA3-512("ZAGA-SEED-V1" || BE64(epoch) || BE64(len(id)) || id || ancestor_hash)`
/// with `id` the minimal big-endian chain id.
pub fn seed_for_epoch(epoch: u64, chain_id: u64, ancestor_hash: &[u8]) -> [u8; 64] {
    let id = if chain_id == 0 {
        Vec::new()
    } else {
        BigUint::from(chain_id).to_bytes_be()
    };
    let mut h = Sha3_512::new();
    h.update(b"ZAGA-SEED-V1");
    h.update(epoch.to_be_bytes());
    h.update((id.len() as u64).to_be_bytes());
    h.update(&id);
    h.update(ancestor_hash);
    h.finalize().into()
}

pub fn seed_for_height(height: u64, source_hash: &Hash48, params: &ChainParams) -> [u8; 64] {
    seed_for_epoch(epoch_of(height, params), params.chain_id, source_hash)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn source_heights() {
        let p = ChainParams::mainnet();
        assert_eq!(seed_source_height(1, &p), 0);
        assert_eq!(seed_source_height(2048, &p), 0);
        assert_eq!(seed_source_height(2049, &p), 2049 - 64);
        assert_eq!(seed_source_height(4096, &p), 2049 - 64);
        assert_eq!(seed_source_height(4097, &p), 4097 - 64);
    }
}
