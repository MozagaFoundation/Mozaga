//! Crypto primitives for Mozaga v2.
//!
//! Every algorithm is listed in [`registry::AlgorithmId`]. Consensus code may
//! only use this crate.

pub mod aead;
pub mod error;
pub mod hash;
pub mod kdf;
pub mod kem;
pub mod note_kem;
pub mod registry;
pub mod rng;
pub mod sig;

pub use error::CryptoError;
pub use hash::{
    Digest48, ap_digest_to_bytes, ap_hash_bytes, ap_hash_fields, ap_hash_fields_raw,
    ap_is_canonical_24, ap_is_canonical_48, h48, sha3_384, sha384, tagged_sha384,
};
