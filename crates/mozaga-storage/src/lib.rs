//! redb chain database: blocks, headers, main-chain index, state checkpoints,
//! nullifier SMT, connect/reorg, proof pruning, compact sync and fraud proofs.

mod chain;
#[cfg(test)]
mod growth;
mod smt;
pub mod stateless;

pub use chain::{
    AcceptOutcome, ChainDb, EvidenceOutcome, EvidenceScreen, MAX_EVIDENCE, PreparedHeaders,
};
pub use stateless::{NodeMode, StatelessStore};

#[derive(Debug, thiserror::Error)]
pub enum StorageError {
    #[error("database: {0}")]
    Db(String),
    #[error(transparent)]
    Ledger(#[from] mozaga_ledger::LedgerError),
    #[error(transparent)]
    Consensus(#[from] mozaga_consensus::ConsensusError),
    #[error("unknown parent {}", mozaga_primitives::to_hex(.0))]
    Orphan(mozaga_primitives::Hash48),
    #[error("block or ancestor previously found invalid")]
    KnownInvalid,
    #[error("database belongs to another network or genesis")]
    WrongNetwork,
    #[error("corrupt database: {0}")]
    Corrupt(String),
    #[error("compact block does not extend the tip")]
    NotNext,
    /// Compact blocks only go below the window of a known header chain.
    #[error("compact block is inside the history window")]
    InsideWindow,
    /// Peer's txs don't hash to `tx_root`; the block itself may be valid.
    #[error("block body does not match its header")]
    Mismatch,
    /// A reorg would reconnect a block with pruned proofs.
    #[error("block {} has pruned proofs and cannot be reconnected", mozaga_primitives::to_hex(.0))]
    Pruned(mozaga_primitives::Hash48),
    /// Header not stored: too little work or ahead of the local clock. Not the
    /// sending peer's fault.
    #[error("header ignored: {0}")]
    Ignored(&'static str),
    /// Block is off the chain the operator selected. Not the peer's fault.
    #[error("block is not on the selected chain")]
    NotSelected,
}

macro_rules! db_from {
    ($($t:ty),*) => {$(
        impl From<$t> for StorageError {
            fn from(e: $t) -> Self { Self::Db(e.to_string()) }
        }
    )*};
}
db_from!(
    redb::Error,
    redb::DatabaseError,
    redb::TransactionError,
    redb::TableError,
    redb::StorageError,
    redb::CommitError
);

impl From<mozaga_primitives::CodecError> for StorageError {
    fn from(e: mozaga_primitives::CodecError) -> Self {
        Self::Corrupt(e.to_string())
    }
}
