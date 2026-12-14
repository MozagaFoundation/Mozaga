//! Zaga: Mozaga's memory-hard proof-of-work function.
//!
//! Tests check it bit for bit against `testdata/vectors/zaga.json`.
//!
//! Pipeline: seed -> cache (sequential, memory-hard) -> dataset (parallel,
//! from the cache) -> per-nonce VM over a private scratchpad.
//! Verifiers can run cache-only and derive dataset items on demand.

mod cache;
mod config;
mod dataset;
mod engine;
mod internal;
mod target;

#[cfg(all(feature = "metal", target_os = "macos"))]
pub mod metal;

pub use cache::{Cache, identifiers};
pub use config::{Config, MAX_SEED_BYTES};
pub use dataset::Dataset;
pub use engine::{Engine, MiningResult, NonceRange};
pub use target::{
    Target, difficulty_to_target, meets_target, work_for_difficulty, work_for_target,
};

/// 64-byte Zaga output, read as a little-endian 512-bit integer.
pub type Digest = [u8; ITEM_BYTES];

pub const ITEM_BYTES: usize = 64;
pub const DOMAIN_TAG: &str = "ZAGA-POW-V1";

#[derive(Debug, thiserror::Error, Clone, PartialEq, Eq)]
pub enum ZagaError {
    #[error("invalid config: {0}")]
    InvalidConfig(&'static str),
    #[error("input too large")]
    InputTooLarge,
    #[error("seed too large")]
    SeedTooLarge,
    #[error("dataset does not match cache")]
    DatasetMismatch,
    #[error("dataset index out of range")]
    DatasetIndex,
    #[error("difficulty must be positive and at most 512 bits")]
    InvalidDifficulty,
    #[error("invalid nonce range")]
    InvalidNonceRange,
    #[error("nonce not found")]
    NonceNotFound,
    #[error("cancelled")]
    Cancelled,
    #[error("metal backend: {0}")]
    Metal(String),
}

/// Cooperative cancellation, checked between nonces and dataset chunks.
pub trait Cancel: Sync {
    fn cancelled(&self) -> bool;
}

/// Never cancels.
#[derive(Debug, Clone, Copy, Default)]
pub struct NeverCancel;

impl Cancel for NeverCancel {
    fn cancelled(&self) -> bool {
        false
    }
}

impl Cancel for std::sync::atomic::AtomicBool {
    fn cancelled(&self) -> bool {
        self.load(std::sync::atomic::Ordering::Relaxed)
    }
}
