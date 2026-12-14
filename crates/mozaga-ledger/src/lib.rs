//! Ledger state: commitment tree, nullifier set, anchor window, coinbase
//! maturity and block state transitions.

pub mod smt;
pub mod state;
pub mod tree;

pub use smt::{MemoryStore, SmtStore};
pub use state::{BlockSummary, ChainState, CoinbaseSplit, ProofVerifier};
pub use tree::{CommitmentTree, MerklePath, Witness};

use mozaga_primitives::Nullifier;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum LedgerError {
    #[error(transparent)]
    Consensus(#[from] mozaga_consensus::ConsensusError),
    #[error("encoding: {0}")]
    Codec(#[from] mozaga_primitives::CodecError),
    #[error("invalid block: {0}")]
    Block(&'static str),
    #[error("transaction {index}: {reason}")]
    Tx { index: usize, reason: &'static str },
    #[error("nullifier {} already spent", mozaga_primitives::to_hex(.0))]
    DoubleSpend(Nullifier),
    #[error("commitment tree is full")]
    TreeFull,
    #[error("storage: {0}")]
    Store(String),
}

impl From<tree::TreeFull> for LedgerError {
    fn from(_: tree::TreeFull) -> Self {
        Self::TreeFull
    }
}
