//! Mozaga v2 peer-to-peer layer.
//!
//! TCP (or SOCKS5 for Tor/I2P), hybrid X25519 + ML-KEM-1024 + FrodoKEM-976
//! handshake, ML-DSA-87 + SLH-DSA identities, AES-256-GCM frames.
//! No storage here: the node implements [`ChainView`] and handles [`NetEvent`]s.

pub mod addr;
pub mod budget;
pub mod dandelion;
pub mod frame;
pub mod handshake;
pub mod identity;
mod network;
pub mod socks;
pub mod wire;

#[cfg(test)]
mod tests;

use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;

use mozaga_crypto::CryptoError;
use mozaga_primitives::{
    Block, CodecError, Coinbase, CompactBlock, Hash48, Header, InvalidBlockEvidence, Transaction,
};
use num_bigint::BigUint;
use serde::Serialize;

pub use addr::PeerAddr;
pub use dandelion::DandelionConfig;
pub use handshake::{LocalIdentity, NetworkId};
pub use network::{NetHandle, start};

#[derive(Debug, thiserror::Error)]
pub enum P2pError {
    #[error("i/o: {0}")]
    Io(String),
    #[error("connection closed")]
    Closed,
    #[error("protocol violation: {0}")]
    Protocol(&'static str),
    #[error("crypto: {0}")]
    Crypto(String),
    #[error("decode: {0}")]
    Codec(#[from] CodecError),
    #[error("connected to self")]
    SelfConnection,
    #[error("peer is on another network")]
    WrongNetwork,
    #[error("proxy: {0}")]
    Proxy(&'static str),
    #[error("timed out")]
    Timeout,
    #[error("config: {0}")]
    Config(String),
}

impl P2pError {
    pub(crate) fn io(e: std::io::Error) -> Self {
        if e.kind() == std::io::ErrorKind::UnexpectedEof {
            Self::Closed
        } else {
            Self::Io(e.to_string())
        }
    }

    pub(crate) fn crypto(e: CryptoError) -> Self {
        Self::Crypto(e.to_string())
    }
}

/// Fingerprint of a peer's composite identity key.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct PeerId(pub Hash48);

impl core::fmt::Debug for PeerId {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "PeerId({self})")
    }
}

impl core::fmt::Display for PeerId {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(&hex::encode(&self.0[..8]))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChainStatus {
    pub height: u64,
    pub tip: Hash48,
    pub total_work: BigUint,
    /// First height still served in full; 0 if nothing is pruned.
    pub pruned_below: u64,
}

/// Header, coinbase and txids. Peers fill from their pool and fetch the rest
/// by index, so each message fits in a frame.
#[derive(Debug, Clone)]
pub struct BlockHead {
    pub header: Header,
    pub coinbase: Coinbase,
    pub txids: Vec<Hash48>,
}

/// How the node syncs history below the window.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyncPolicy {
    pub history_window: u64,
    pub min_chain_work: BigUint,
    /// Header requests stop at these so each batch ends on a checkpoint.
    pub checkpoint_heights: Vec<u64>,
}

/// Read access to the chain and mempool. Called from blocking worker threads.
pub trait ChainView: Send + Sync + 'static {
    fn network(&self) -> NetworkId;
    fn status(&self) -> ChainStatus;
    /// Hashes from the tip back, dense then exponentially sparse.
    fn locator(&self) -> Vec<Hash48>;
    /// Main-chain headers after the first known locator hash.
    fn headers_after(&self, locator: &[Hash48], max: usize) -> Vec<Header>;
    /// `None` if unknown or pruned.
    fn block_head(&self, hash: &Hash48) -> Option<BlockHead>;
    /// Txs at `indexes`, stopping past `max_bytes` (always at least one).
    /// `None` if the block is unknown, pruned, or an index is out of range.
    fn block_txs(
        &self,
        hash: &Hash48,
        indexes: &[u32],
        max_bytes: usize,
    ) -> Option<Vec<Transaction>>;
    /// Body is stored (genesis always is).
    fn has_block(&self, hash: &Hash48) -> bool;
    fn has_header(&self, hash: &Hash48) -> bool;
    fn header(&self, hash: &Hash48) -> Option<Header>;
    /// Context and PoW check; parent must be stored.
    fn precheck_header(&self, header: &Header) -> Result<(), HeaderRefusal>;
    /// Checks and stores a header chain, all or nothing. Returns how many were
    /// stored; the rest start at one ahead of the local clock.
    fn accept_headers(&self, headers: &[Header]) -> Result<usize, HeaderRefusal>;
    /// Proof-free main-chain blocks from `from`, stopping past `max_bytes`.
    fn compact_blocks(&self, from: u64, count: usize, max_bytes: usize) -> Vec<CompactBlock>;
    /// Fraud proofs for new peers.
    fn evidence(&self) -> Vec<InvalidBlockEvidence>;
    fn sync_policy(&self) -> SyncPolicy;
    /// In the pool or recently rejected.
    fn has_tx(&self, txid: &Hash48) -> bool;
    /// Pool tx for relay. Never returns stem txs.
    fn mempool_tx(&self, txid: &Hash48) -> Option<Transaction>;
    /// Lowest fee per KiB the pool accepts now; advertised to peers as a
    /// fee filter.
    fn min_fee_per_kib(&self) -> u64 {
        0
    }
    /// How to treat a peer whose best header is `tip`.
    fn tip_policy(&self, _tip: &Hash48) -> TipPolicy {
        TipPolicy::Follow
    }
    /// Whether to download the bodies of the chain to stored header `tip`,
    /// checked after the headers of every peer's chain are in. False while the
    /// node waits for the operator to pick between chains.
    fn may_sync(&self, _tip: &Hash48) -> bool {
        true
    }
    /// Serve a verified `ChainProof` advancing from `from_height` to our current
    /// proven tip (`(tip_height, tip_hash, encoded_chain_proof)`).
    fn chain_proof(&self, _from_height: u64) -> Option<(u64, Hash48, Vec<u8>)> {
        None
    }
}

/// What sync does with a peer's chain.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TipPolicy {
    /// Sync it if heavier.
    Follow,
    /// The operator selected it and our main chain is elsewhere: sync it even
    /// if lighter.
    Prefer,
    /// Never sync it, nor ask the peer to vouch: it would reorg deeper than
    /// allowed or is off the selected chain.
    Refuse,
}

/// A peer's best header as far as we know it.
#[derive(Debug, Clone)]
pub struct PeerTip {
    pub id: PeerId,
    pub addr: String,
    pub inbound: bool,
    pub tip: Hash48,
    pub height: u64,
    /// Work its headers proved, if they showed more than its handshake.
    pub verified_work: Option<BigUint>,
    /// The header that proved it.
    pub verified_tip: Option<Hash48>,
}

/// Fee filters are sent in levels `FEE_FILTER_BASE << k` per KiB.
pub const FEE_FILTER_BASE: u64 = 1000;

/// Rounds a minimum fee rate down to a level, so the filter reveals little
/// about the pool. Below the base there is no filter.
pub fn fee_filter_level(min_fee_per_kib: u64) -> u64 {
    if min_fee_per_kib < FEE_FILTER_BASE {
        return 0;
    }
    FEE_FILTER_BASE * (1 << (min_fee_per_kib / FEE_FILTER_BASE).ilog2())
}

/// Why a peer's headers were not stored.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HeaderRefusal {
    /// The headers break a consensus rule.
    Invalid(String),
    /// Not useful now (low work, future timestamp, local storage error).
    /// Not the peer's fault.
    Ignored(String),
}

impl std::fmt::Display for HeaderRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Invalid(e) => write!(f, "invalid: {e}"),
            Self::Ignored(e) => write!(f, "ignored: {e}"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BlockVerdict {
    Accepted,
    Known,
    /// Stored but not needed (side chain or orphan).
    Ignored,
    Invalid,
}

#[derive(Debug)]
pub enum NetEvent {
    /// Full block from `peer`. `toward` is the branch tip being downloaded;
    /// side blocks on the way to it keep their body.
    Block {
        peer: PeerId,
        block: Box<Block>,
        toward: Option<Hash48>,
        verdict: tokio::sync::oneshot::Sender<BlockVerdict>,
    },
    /// Blocks below the window on the chain to `until`, connected without
    /// proofs. Reply: how many connected, and the verdict of the first failure.
    CompactBlocks {
        peer: PeerId,
        blocks: Vec<CompactBlock>,
        until: Hash48,
        verdict: tokio::sync::oneshot::Sender<(usize, BlockVerdict)>,
    },
    /// Batch-verify proofs of upcoming blocks so they connect from cache.
    /// Bad proofs are rejected later with their block.
    VerifyProofs {
        txs: Vec<Transaction>,
        done: tokio::sync::oneshot::Sender<()>,
    },
    /// Fraud proof; `peer` is penalized if it is false.
    Evidence {
        peer: PeerId,
        evidence: Box<InvalidBlockEvidence>,
    },
    /// For the operator, e.g. peers disagreeing about history.
    Alert(String),
    /// Tx to validate. Stem txs skip the pool: validate, then
    /// [`NetHandle::relay_stem`].
    Tx {
        peer: PeerId,
        tx: Box<Transaction>,
        stem: bool,
    },
    /// Stem embargo expired: add to pool and broadcast.
    EmbargoExpired(Box<Transaction>),
    /// Permissionless aggregated mempool subtree proof (P2P message 23).
    AggSubtreeProof {
        peer: PeerId,
        tx_merkle_root: Hash48,
        total_fee: u64,
        tx_ids: Vec<Hash48>,
        proof_bytes: Vec<u8>,
    },
    /// Verified state chain proof (P2P message 25).
    ChainProof {
        peer: PeerId,
        height: u64,
        tip_hash: Hash48,
        proof_bytes: Vec<u8>,
    },
    PeerConnected(PeerInfo),
    PeerDisconnected(PeerId),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StemOutcome {
    Stemmed,
    /// Caller adds the tx to the pool and broadcasts it.
    Fluff,
}

#[derive(Debug, Clone, Serialize)]
pub struct PeerInfo {
    pub id: String,
    pub addr: String,
    pub inbound: bool,
    pub height: u64,
    pub user_agent: String,
    pub score: i32,
    pub connected_secs: u64,
    pub ping_ms: Option<u64>,
}

#[derive(Debug, Clone)]
pub struct NetConfig {
    pub listen: Option<SocketAddr>,
    /// Address we advertise, e.g. a `.onion`.
    pub advertise: Option<PeerAddr>,
    pub seeds: Vec<PeerAddr>,
    /// Always connected, outside address-book selection.
    pub fixed_peers: Vec<PeerAddr>,
    pub max_outbound: usize,
    pub max_inbound: usize,
    pub max_inbound_per_ip: usize,
    pub max_inbound_per_group: usize,
    /// SOCKS5 proxy for all outbound connections (Tor).
    pub proxy: Option<SocketAddr>,
    /// SOCKS5 proxy for `.onion`/`.i2p` when `proxy` is unset.
    pub overlay_proxy: Option<SocketAddr>,
    /// No clearnet connections.
    pub overlay_only: bool,
    pub addr_book: Option<PathBuf>,
    pub handshake_timeout: Duration,
    pub request_timeout: Duration,
    pub handshakes_per_sec: f64,
    pub max_pending_handshakes: usize,
    /// PoW header checks per peer per minute.
    pub header_checks_per_min: f64,
    pub serve_bytes_per_sec: f64,
    pub user_agent: String,
    pub dandelion: DandelionConfig,
    pub ban_secs: u64,
}

impl Default for NetConfig {
    fn default() -> Self {
        Self {
            listen: None,
            advertise: None,
            seeds: Vec::new(),
            fixed_peers: Vec::new(),
            max_outbound: 8,
            max_inbound: 64,
            max_inbound_per_ip: 2,
            max_inbound_per_group: 8,
            proxy: None,
            overlay_proxy: None,
            overlay_only: false,
            addr_book: None,
            handshake_timeout: Duration::from_secs(10),
            request_timeout: Duration::from_secs(60),
            handshakes_per_sec: 10.0,
            max_pending_handshakes: 32,
            header_checks_per_min: 256.0,
            serve_bytes_per_sec: 32.0 * 1024.0 * 1024.0,
            user_agent: concat!("mozaga/", env!("CARGO_PKG_VERSION")).to_string(),
            dandelion: DandelionConfig::default(),
            ban_secs: 86_400,
        }
    }
}

impl NetConfig {
    pub fn validate(&self) -> Result<(), P2pError> {
        if self.overlay_only && self.proxy.is_none() && self.overlay_proxy.is_none() {
            return Err(P2pError::Config(
                "overlay_only requires a SOCKS5 proxy".into(),
            ));
        }
        if self.overlay_only && self.listen.is_some_and(|l| !l.ip().is_loopback()) {
            return Err(P2pError::Config(
                "overlay_only nodes must listen on loopback (behind the hidden service)".into(),
            ));
        }
        if self.max_outbound == 0 && self.fixed_peers.is_empty() && self.listen.is_none() {
            return Err(P2pError::Config("node would have no peers".into()));
        }
        Ok(())
    }
}
