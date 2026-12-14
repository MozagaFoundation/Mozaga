use thiserror::Error;

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum CryptoError {
    #[error("invalid key encoding")]
    InvalidKey,
    #[error("invalid ciphertext encoding")]
    InvalidCiphertext,
    #[error("invalid signature encoding")]
    InvalidSignature,
    #[error("signature verification failed")]
    VerificationFailed,
    #[error("authenticated decryption failed")]
    DecryptionFailed,
    #[error("key derivation failed")]
    KdfFailed,
    #[error("stateful signing key exhausted")]
    KeyExhausted,
    #[error("operating system randomness unavailable")]
    Randomness,
    #[error("input too long: {0} bytes")]
    InputTooLong(usize),
}
