//! HKDF-SHA384 and Argon2id.

use argon2::{Algorithm, Argon2, Params, Version};
use hkdf::Hkdf;
use sha2::Sha384;
use zeroize::Zeroizing;

use crate::CryptoError;

pub fn hkdf_sha384(
    salt: &[u8],
    ikm: &[u8],
    info: &[u8],
    out: &mut [u8],
) -> Result<(), CryptoError> {
    Hkdf::<Sha384>::new(Some(salt), ikm)
        .expand(info, out)
        .map_err(|_| CryptoError::KdfFailed)
}

/// Argon2id cost, stored with each encrypted keystore.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Argon2Cost {
    pub memory_kib: u32,
    pub iterations: u32,
    pub parallelism: u32,
}

impl Argon2Cost {
    /// Production wallet cost.
    pub const WALLET: Self = Self {
        memory_kib: 256 * 1024,
        iterations: 3,
        parallelism: 1,
    };
    /// Tests only.
    pub const TEST: Self = Self {
        memory_kib: 64,
        iterations: 1,
        parallelism: 1,
    };
}

pub fn argon2id(
    password: &[u8],
    salt: &[u8],
    cost: Argon2Cost,
) -> Result<Zeroizing<[u8; 32]>, CryptoError> {
    let params = Params::new(cost.memory_kib, cost.iterations, cost.parallelism, Some(32))
        .map_err(|_| CryptoError::KdfFailed)?;
    let mut out = Zeroizing::new([0u8; 32]);
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into(password, salt, out.as_mut())
        .map_err(|_| CryptoError::KdfFailed)?;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    // RFC 5869 has no SHA-384 vectors. Expected value: case 1 inputs run
    // through HKDF-SHA384 with Python's hmac module.
    #[test]
    fn hkdf_sha384_rfc5869_case1_inputs() {
        let ikm = [0x0bu8; 22];
        let salt: Vec<u8> = (0x00..=0x0c).collect();
        let info: Vec<u8> = (0xf0..=0xf9).collect();
        let mut okm = [0u8; 42];
        hkdf_sha384(&salt, &ikm, &info, &mut okm).ok();
        assert_eq!(
            hex::encode(okm),
            "9b5097a86038b805309076a44b3a9f38063e25b516dcbf369f394cfab43685f748b6457763e4f0204fc5"
        );
    }

    // RFC 9106 section 5.3 Argon2id test vector.
    #[test]
    fn argon2id_rfc9106() -> Result<(), argon2::Error> {
        let params = argon2::ParamsBuilder::new()
            .m_cost(32)
            .t_cost(3)
            .p_cost(4)
            .output_len(32)
            .data(argon2::AssociatedData::new(&[4u8; 12])?)
            .build()?;
        let a = Argon2::new_with_secret(&[3u8; 8], Algorithm::Argon2id, Version::V0x13, params)?;
        let mut out = [0u8; 32];
        a.hash_password_into(&[1u8; 32], &[2u8; 16], &mut out)?;
        assert_eq!(
            hex::encode(out),
            "0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659"
        );
        Ok(())
    }
}
