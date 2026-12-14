//! AES-256-GCM.

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Key, Nonce};

use crate::CryptoError;

pub const KEY_BYTES: usize = 32;
pub const NONCE_BYTES: usize = 12;
pub const TAG_BYTES: usize = 16;

pub fn seal(
    key: &[u8; KEY_BYTES],
    nonce: &[u8; NONCE_BYTES],
    aad: &[u8],
    plaintext: &[u8],
) -> Vec<u8> {
    let cipher = Aes256Gcm::new(&Key::<Aes256Gcm>::from(*key));
    #[allow(clippy::expect_used)]
    cipher
        .encrypt(
            &Nonce::from(*nonce),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .expect("AES-GCM encryption is infallible for in-range lengths")
}

pub fn open(
    key: &[u8; KEY_BYTES],
    nonce: &[u8; NONCE_BYTES],
    aad: &[u8],
    ciphertext: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let cipher = Aes256Gcm::new(&Key::<Aes256Gcm>::from(*key));
    cipher
        .decrypt(
            &Nonce::from(*nonce),
            Payload {
                msg: ciphertext,
                aad,
            },
        )
        .map_err(|_| CryptoError::DecryptionFailed)
}

/// Nonce for message `counter` of a one-way stream.
pub fn counter_nonce(counter: u64) -> [u8; NONCE_BYTES] {
    let mut n = [0u8; NONCE_BYTES];
    n[4..].copy_from_slice(&counter.to_be_bytes());
    n
}

#[cfg(test)]
mod tests {
    use super::*;

    // NIST GCM test case 13 (AES-256, empty plaintext, zero key and IV).
    #[test]
    fn nist_gcm_case_13() {
        let ct = seal(&[0u8; 32], &[0u8; 12], &[], &[]);
        assert_eq!(hex::encode(ct), "530f8afbc74536b9a963b4f1c4cb738b");
    }

    // NIST GCM test case 14 (AES-256, one zero block).
    #[test]
    fn nist_gcm_case_14() {
        let ct = seal(&[0u8; 32], &[0u8; 12], &[], &[0u8; 16]);
        assert_eq!(
            hex::encode(ct),
            "cea7403d4d606b6e074ec5d3baf39d18d0d1c8a799996bf0265b98b5d48ab919"
        );
    }

    #[test]
    fn tamper_is_rejected() {
        let key = [7u8; 32];
        let mut ct = seal(&key, &counter_nonce(1), b"ad", b"hello");
        assert_eq!(
            open(&key, &counter_nonce(1), b"ad", &ct).ok(),
            Some(b"hello".to_vec())
        );
        ct[0] ^= 1;
        assert_eq!(
            open(&key, &counter_nonce(1), b"ad", &ct),
            Err(CryptoError::DecryptionFailed)
        );
        assert!(
            open(
                &key,
                &counter_nonce(2),
                b"ad",
                &seal(&key, &counter_nonce(1), b"ad", b"x")
            )
            .is_err()
        );
    }
}
