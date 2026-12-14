//! Node RPC methods and their param/result types. Binary objects are sent as
//! lowercase hex of their canonical encoding.

use serde::{Deserialize, Serialize};

pub const CHAIN_INFO: &str = "chain_info";
pub const CHAIN_HEADER: &str = "chain_header";
pub const CHAIN_BLOCK: &str = "chain_block";
pub const CHAIN_BLOCKS: &str = "chain_blocks";
pub const TX_SUBMIT: &str = "tx_submit";
pub const MEMPOOL_INFO: &str = "mempool_info";
pub const NULLIFIERS_SPENT: &str = "nullifiers_spent";
pub const PEERS_INFO: &str = "peers_info";
pub const MINING_STATUS: &str = "mining_status";
/// Proof-free blocks for wallet scanning. Params `BlockRange`, result
/// `Vec<BlockHex>` with `block` as a `CompactBlock` encoding.
pub const CHAIN_COMPACT_BLOCKS: &str = "chain_compact_blocks";
/// High-throughput bulk ciphertext sync served exclusively by `--mode archive`
/// nodes. Params `BlockRange`, result `Vec<BlockHex>` (`CompactBlock` encoding).
pub const CHAIN_BULK_CIPHERTEXTS: &str = "chain_bulk_ciphertexts";
/// Chain warnings to act on: peers disagreeing on history, fraud proofs
/// against the main chain, refused deep reorgs. Result `Vec<ChainAlert>`, oldest first.
pub const CHAIN_ALERTS: &str = "chain_alerts";
/// Chains this node and its peers are on. Result `Vec<ChainFork>`, ours first.
pub const CHAIN_FORKS: &str = "chain_forks";
/// Admin listeners only. Follow the chain through a stored block, however deep
/// the reorg. Params `ChainSelect`, result `ChainSelected`.
pub const CHAIN_SELECT: &str = "chain_select";

/// Max blocks per `chain_compact_blocks` call.
pub const MAX_COMPACT_RANGE: u64 = 200;
/// Max blocks per `chain_bulk_ciphertexts` call (`--mode archive` only).
pub const MAX_BULK_RANGE: u64 = 500;

/// Max blocks per `chain_blocks` call.
pub const MAX_BLOCK_RANGE: u64 = 16;
/// `chain_blocks` stops early once it has this many encoded bytes.
pub const MAX_RANGE_BYTES: usize = 32 << 20;
pub const MAX_NULLIFIER_QUERY: usize = 256;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChainInfo {
    pub network: String,
    pub chain_id: u64,
    pub height: u64,
    pub tip: String,
    pub total_work: String,
    pub difficulty: String,
    pub median_time_past: u64,
    /// Coins issued so far; nothing is ever burned.
    pub supply: u64,
    pub treasury_unclaimed: u64,
    pub treasury_claimed: u64,
    /// Height of the block that must pay out the treasury next.
    pub next_claim_height: u64,
    pub max_block_weight: u64,
    pub commitment_root: String,
    pub mempool_txs: usize,
    pub mempool_bytes: u64,
    pub peers: usize,
    /// Release identity, `mozagad/<version> (commit <id>; <os>-<arch>)`.
    #[serde(default)]
    pub version: String,
    /// `synced`, `syncing`, `awaiting_selection` (peers offer chains that
    /// fork too deep to pick one alone; see `chain_forks`) or `switching` (to
    /// the selected chain).
    #[serde(default)]
    pub sync_state: String,
    /// Storage/verification role: `stateless`, `stateful`, or `archive`.
    #[serde(default)]
    pub node_mode: String,
    /// Highest block height attested by a verified `ChainProof` (BlockStateAir STARKs).
    #[serde(default)]
    pub chain_proof_height: u64,
    /// Number of verified aggregated mempool subtrees (`TxAggProof`) currently cached.
    #[serde(default)]
    pub agg_subtrees: usize,
}

/// A chain seen at this node or its peers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChainFork {
    /// Best header known on it.
    pub tip: String,
    pub height: u64,
    pub total_work: String,
    /// Last block it shares with our main chain; `None` if deeper than the
    /// node looks.
    pub fork_height: Option<u64>,
    /// Peers whose best header is on it.
    pub peers: usize,
    /// `main`, `follow` (a shallow fork or extension), `refused` (would undo
    /// more than the reorg limit, or is off the selected chain), `selected`
    /// (being switched to), or `candidate` (waiting for the operator).
    pub status: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChainSelect {
    /// Any stored block on the chain, e.g. a `ChainFork::tip`.
    pub hash: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChainSelected {
    /// First block after the fork; only chains through it are followed.
    pub pin_height: u64,
    pub pin: String,
    /// Whether the main chain already runs through it. Otherwise the node
    /// syncs it from peers first.
    pub switched: bool,
}

/// Exactly one of `height` or `hash`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlockRef {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub height: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hash: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HeaderHex {
    pub height: u64,
    pub hash: String,
    pub header: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlockHex {
    pub height: u64,
    pub hash: String,
    pub block: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlockRange {
    pub from: u64,
    pub count: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubmitTx {
    pub tx: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Submitted {
    pub txid: String,
    /// Always true, so the node never reveals if it already had the tx
    /// (e.g. in Dandelion stem phase).
    pub new: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MempoolInfo {
    pub txs: usize,
    pub bytes: u64,
    pub max_bytes: u64,
    /// Least fee per KiB this node relays now (relay policy, not consensus).
    pub min_fee_per_kib: u64,
    /// Fee per KiB that would get a tx into the next block right now. Only
    /// this node's view; wallets estimate from blocks themselves.
    pub next_block_fee_per_kib: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NullifierQuery {
    pub nullifiers: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct NullifierStatus {
    pub spent: bool,
    pub pending: bool,
}

/// `id` and `address` are empty unless the node serves RPC with `--rpc-admin`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerInfo {
    pub id: String,
    pub address: String,
    pub inbound: bool,
    pub height: u64,
    pub score: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChainAlert {
    /// Unix time of the latest occurrence.
    pub time: u64,
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MiningStatus {
    pub enabled: bool,
    pub threads: usize,
    pub hashrate: f64,
    pub blocks_found: u64,
    pub paused_reason: Option<String>,
}
