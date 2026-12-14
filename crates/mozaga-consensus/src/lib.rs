//! Consensus rules for Mozaga v2: difficulty, timestamps, Zaga seed schedule,
//! fork choice, emission and block weight.

pub mod difficulty;
pub mod emission;
pub mod header;
pub mod params;
pub mod pow;
pub mod seed;
pub mod time;
pub mod weight;

pub use header::{HeaderContext, verify_genesis, verify_header_context};
pub use params::ChainParams;

#[derive(Debug, thiserror::Error, Clone, PartialEq, Eq)]
pub enum ConsensusError {
    #[error("invalid difficulty parameters: {0}")]
    Params(&'static str),
    #[error("header: {0}")]
    Header(String),
    #[error("proof of work does not meet target")]
    InsufficientWork,
    #[error("zaga: {0}")]
    Zaga(#[from] mozaga_zaga::ZagaError),
    #[error("block weight {weight} exceeds limit {limit}")]
    Overweight { weight: u64, limit: u64 },
    #[error("{count} transactions exceed the block limit {limit}")]
    TooManyTransactions { count: usize, limit: usize },
    #[error("coinbase amount {have} does not equal {want}")]
    CoinbaseAmount { have: u64, want: u64 },
}

pub(crate) fn header_err(msg: impl Into<String>) -> ConsensusError {
    ConsensusError::Header(msg.into())
}
