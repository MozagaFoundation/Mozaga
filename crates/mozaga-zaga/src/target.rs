use num_bigint::BigUint;
use num_traits::{One, Zero};

use crate::{Digest, ITEM_BYTES, ZagaError};

/// 512-bit little-endian target. A digest is valid iff `digest <= target`.
pub type Target = [u8; ITEM_BYTES];

fn max_target() -> BigUint {
    (BigUint::one() << 512u32) - BigUint::one()
}

/// `floor((2^512 - 1) / difficulty)`.
pub fn difficulty_to_target(difficulty: &BigUint) -> Result<Target, ZagaError> {
    if difficulty.is_zero() || difficulty.bits() > 512 {
        return Err(ZagaError::InvalidDifficulty);
    }
    let value = max_target() / difficulty;
    let le = value.to_bytes_le();
    let mut out = [0u8; ITEM_BYTES];
    out[..le.len()].copy_from_slice(&le);
    Ok(out)
}

/// `digest <= target` over LE words, branch-free.
pub fn meets_target(digest: &Digest, target: &Target) -> bool {
    let mut borrow = 0u64;
    let mut difference = 0u64;
    for w in 0..8 {
        let mut d = [0u8; 8];
        let mut t = [0u8; 8];
        d.copy_from_slice(&digest[w * 8..w * 8 + 8]);
        t.copy_from_slice(&target[w * 8..w * 8 + 8]);
        let (r1, b1) = u64::from_le_bytes(d).overflowing_sub(u64::from_le_bytes(t));
        let (r2, b2) = r1.overflowing_sub(borrow);
        borrow = u64::from(b1 | b2);
        difference |= r2;
    }
    let is_equal = 1 ^ ((difference | difference.wrapping_neg()) >> 63);
    (borrow | is_equal) == 1
}

/// `floor(2^512 / (target + 1))`: expected hashes to meet `target`.
pub fn work_for_target(target: &Target) -> BigUint {
    (BigUint::one() << 512u32) / (BigUint::from_bytes_le(target) + BigUint::one())
}

pub fn work_for_difficulty(difficulty: &BigUint) -> Result<BigUint, ZagaError> {
    Ok(work_for_target(&difficulty_to_target(difficulty)?))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn comparison_edges() {
        let mut t = [0u8; 64];
        t[0] = 5;
        let mut d = [0u8; 64];
        d[0] = 5;
        assert!(meets_target(&d, &t));
        d[0] = 6;
        assert!(!meets_target(&d, &t));
        d[0] = 4;
        assert!(meets_target(&d, &t));
        d[0] = 0;
        d[63] = 1;
        assert!(!meets_target(&d, &t));
        assert!(meets_target(&[0xff; 64], &[0xff; 64]));
    }

    #[test]
    fn invalid_difficulty() {
        assert!(difficulty_to_target(&BigUint::zero()).is_err());
        assert!(difficulty_to_target(&(BigUint::one() << 512u32)).is_err());
    }
}
