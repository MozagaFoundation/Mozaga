//! Mozaga v2 full node: chain db, tx pool, p2p, JSON-RPC and miner.
//!
//! Lock order: `chain` before `pool`; no other lock is held while taking either.

mod forks;
mod miner;
mod rpc;
mod verify_cache;
mod view;

#[cfg(test)]
mod tests;

pub use forks::ChainChoice;
pub use miner::{MIN_MINING_PEERS, MiningConfig};
pub use mozaga_storage::NodeMode;

use std::collections::{HashMap, HashSet, VecDeque};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use armored_poseidon::sponge::DomainTag;
use mozaga_consensus::ChainParams;
use mozaga_crypto::ap_hash_fields;
use mozaga_ledger::LedgerError;
use mozaga_ledger::state::{ChainState, ProofVerifier, genesis_header};
use mozaga_mempool::{AggSubtreeEntry, AggSubtreePool, FeeRate, Mempool, PoolConfig, PoolError};
use mozaga_p2p::{
    BlockVerdict, LocalIdentity, NetConfig, NetEvent, NetHandle, NetworkId, P2pError, PeerId,
    StemOutcome,
};
use mozaga_primitives::note::hash48_to_fields;
use mozaga_primitives::{
    Block, CompactBlock, Hash48, InvalidBlockEvidence, Nullifier, Transaction, to_hex,
};
use mozaga_rpc::api::ChainAlert;
use mozaga_rpc::{RpcConfig, RpcHandler};
use mozaga_storage::{
    AcceptOutcome, ChainDb, EvidenceOutcome, EvidenceScreen, StatelessStore, StorageError,
};
use mozaga_zk::StarkVerifier;
use mozaga_zk_recursion::chain_air::{
    ChainProof, ChainProofStep, ChainStateStatement, prove_chain_genesis, prove_chain_step,
    verify_chain_proof, verify_chain_proof_from_anchor,
};
use mozaga_zk_recursion::config::RecursiveFriSettings;
use mozaga_zk_recursion::merge_air::{
    TxAggProof, TxAggStatement, VerifiedTxLeaf, accumulate_commitments, canonical_tx_agg_vk_hash,
    verify_tx_agg,
};
use mozaga_zk_recursion::smt_air::{
    BlockStateStatement, BlockStateWitness, append_commitment_with_witness, prove_block_state,
};
use parking_lot::{Mutex, RwLock};
use rayon::prelude::*;
use tokio::sync::{Notify, Semaphore, mpsc, watch};
use tracing::{debug, error, info, warn};

use crate::verify_cache::{CachingVerifier, VERIFIED_CAP};

/// Penalty for relaying a tx that can never be valid.
const INVALID_TX_PENALTY: i32 = 50;
/// Network txs validated at once.
const TX_WORKERS: usize = 4;
/// Blocks pruned per db write, so block processing never waits long.
const PRUNE_BATCH: usize = 4;
/// Distinct alerts kept for `chain_alerts`.
const MAX_ALERTS: usize = 64;
/// Penalty for a fraud proof that proves nothing.
const BAD_EVIDENCE_PENALTY: i32 = 100;
/// Maximum `BlockStateProof` steps packed into one P2P `ChainProof` frame
/// (`<= 8 * ~600 KB ≈ 4.8 MB`, well below `MAX_TXS_BYTES = 12 MiB`).
const MAX_WIRE_CHAIN_STEPS: usize = 8;
/// Soft wire byte cap for a P2P `ChainProof` response (`10 MiB < 12 MiB`).
const MAX_WIRE_CHAIN_BYTES: usize = 10 << 20;
/// Number of recent verified `(pre_state, step)` entries retained on
/// `Stateful`/`Archive` nodes to serve chunked `GetChainProof` sync requests.
const MAX_SERVED_CHAIN_STEPS: usize = 512;

#[derive(Debug, thiserror::Error)]
pub enum NodeError {
    #[error("storage: {0}")]
    Storage(#[from] StorageError),
    #[error("p2p: {0}")]
    P2p(#[from] P2pError),
    #[error("rpc: {0}")]
    Rpc(#[from] mozaga_rpc::ConfigError),
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    #[error("config: {0}")]
    Config(String),
}

#[derive(Debug, Clone)]
pub struct NodeConfig {
    pub params: ChainParams,
    pub data_dir: PathBuf,
    pub net: NetConfig,
    pub rpc: Option<RpcConfig>,
    pub pool: PoolConfig,
    pub mining: Option<MiningConfig>,
    pub chain_choice: ChainChoice,
    pub mode: NodeMode,
    pub aggregate: bool,
}

/// Version string for RPC. Release builds set `MOZAGA_BUILD_COMMIT` so
/// operators can check all nodes run the same commit.
pub fn version() -> String {
    format!(
        "mozagad/{} (commit {}; {}-{})",
        env!("CARGO_PKG_VERSION"),
        option_env!("MOZAGA_BUILD_COMMIT").unwrap_or("unknown"),
        std::env::consts::OS,
        std::env::consts::ARCH
    )
}

pub fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// Bounded set of recently seen ids, oldest evicted first.
#[derive(Debug)]
struct RecentSet {
    set: HashSet<Hash48>,
    order: VecDeque<Hash48>,
    cap: usize,
}

impl Default for RecentSet {
    fn default() -> Self {
        Self::with_cap(16_384)
    }
}

impl RecentSet {
    fn with_cap(cap: usize) -> Self {
        Self {
            set: HashSet::new(),
            order: VecDeque::new(),
            cap,
        }
    }

    /// Adds `id`; returns the id evicted to make room, if any.
    fn insert(&mut self, id: Hash48) -> Option<Hash48> {
        if self.set.insert(id) {
            self.order.push_back(id);
            if self.order.len() > self.cap
                && let Some(old) = self.order.pop_front()
            {
                self.set.remove(&old);
                return Some(old);
            }
        }
        None
    }

    fn contains(&self, id: &Hash48) -> bool {
        self.set.contains(id)
    }
}

/// How long a stem tx holds its notes against conflicting stem txs. Well past
/// the Dandelion embargo; after that the pool's replacement rule applies.
const STEM_SPEND_TTL: Duration = Duration::from_secs(300);
/// Max stem spends tracked. Above what all inbound peers' stem budgets can
/// produce within `STEM_SPEND_TTL`.
const MAX_STEM_SPENDS: usize = 1 << 17;

/// Stem txs we relayed (not in the pool) and the notes they spend, so
/// conflicting spends are not stem-relayed too.
#[derive(Debug, Default)]
struct Stemmed {
    ids: RecentSet,
    /// Nullifier -> (spender, fee rate, fee, when relayed).
    spends: HashMap<Nullifier, (Hash48, FeeRate, u64, Instant)>,
}

impl Stemmed {
    fn contains(&self, id: &Hash48) -> bool {
        self.ids.contains(id)
    }

    /// `tx` spends a note of a recent stem tx without outbidding it the way a
    /// pool replacement must.
    fn conflicts(&self, tx: &Transaction, bump_percent: u64, now: Instant) -> bool {
        let rate = FeeRate::of(tx.fee, tx.weight());
        let id = tx.txid();
        tx.nullifiers.iter().any(|nf| {
            self.spends.get(nf).is_some_and(|(other, r, fee, at)| {
                *other != id
                    && now.saturating_duration_since(*at) < STEM_SPEND_TTL
                    && (rate < r.bumped(bump_percent) || tx.fee <= *fee)
            })
        })
    }

    /// `insert` unless `tx` `conflicts`, in one step, so two conflicting txs
    /// verified at once are not both relayed.
    fn claim(&mut self, tx: &Transaction, bump_percent: u64, now: Instant) -> bool {
        if self.conflicts(tx, bump_percent, now) {
            return false;
        }
        self.insert(tx, now);
        true
    }

    /// Spends are kept for `STEM_SPEND_TTL` even if `ids` evicts `tx`, so a
    /// flood of stem txs can't free its notes for a conflicting spend.
    fn insert(&mut self, tx: &Transaction, now: Instant) {
        let id = tx.txid();
        self.ids.insert(id);
        let full = |s: &Self| s.spends.len() + tx.nullifiers.len() > MAX_STEM_SPENDS;
        if full(self) {
            self.spends
                .retain(|_, (.., at)| now.saturating_duration_since(*at) < STEM_SPEND_TTL);
        }
        if full(self) {
            // Over all peers' stem budgets for the TTL: drop the oldest eighth.
            let mut times: Vec<Instant> = self.spends.values().map(|(.., at)| *at).collect();
            let k = times.len() / 8;
            let cut = *times.select_nth_unstable(k).1;
            self.spends.retain(|_, (.., at)| *at > cut);
        }
        let rate = FeeRate::of(tx.fee, tx.weight());
        for nf in &tx.nullifiers {
            self.spends.insert(*nf, (id, rate, tx.fee, now));
        }
    }
}

/// Skips the proof in chain checks; the caller verifies it outside the chain
/// and pool locks.
struct ProofCheckedSeparately;

impl ProofVerifier for ProofCheckedSeparately {
    fn verify_transfer(&self, _: &mozaga_primitives::TransferStatement, _: &[u8]) -> bool {
        true
    }
}

/// Why a tx was not admitted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Rejection {
    Known,
    /// `malformed`: no chain state could make it valid (bad shape or proof).
    Invalid {
        reason: String,
        malformed: bool,
    },
}

impl std::fmt::Display for Rejection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Known => f.write_str("transaction already known"),
            Self::Invalid { reason, .. } => f.write_str(reason),
        }
    }
}

fn stem_conflict() -> Rejection {
    Rejection::Invalid {
        reason: "conflicts with a stem transaction and does not pay enough to replace it".into(),
        malformed: false,
    }
}

fn is_malformed(e: &StorageError) -> bool {
    matches!(
        e,
        StorageError::Ledger(
            LedgerError::Codec(_)
                | LedgerError::Tx {
                    reason: "invalid proof" | "malformed",
                    ..
                }
        )
    )
}

/// Work item dispatched to the background `BlockStateAir` STARK worker after a
/// main-chain block connects on a `Stateful` or `Archive` node.
struct BlockProofJob {
    block_header_hash: Hash48,
    block_work_lo: u64,
    witness: BlockStateWitness,
}

/// Armored Poseidon commitment over the sliding recent-commitment-roots window.
fn hash_recent_roots(roots: &VecDeque<Hash48>) -> Option<Hash48> {
    let mut elems = Vec::with_capacity(roots.len() * 6);
    for r in roots {
        elems.extend(hash48_to_fields(r)?);
    }
    Some(ap_hash_fields(DomainTag::BLOCK_STATE, &elems))
}

/// Extract the exact pre-block SMT + CommitmentTree witness for a block about to
/// extend the current main-chain tip. Read-only on `chain`.
fn build_block_proof_job(
    chain: &ChainDb,
    prev_state: &ChainState,
    block: &Block,
) -> Option<BlockProofJob> {
    if block.header.parent != prev_state.tip_hash
        || block.header.height != prev_state.height().checked_add(1)?
    {
        return None;
    }
    let params = chain.params();
    let fees = block
        .txs
        .iter()
        .try_fold(0u64, |acc, t| acc.checked_add(t.fee))?;
    let cut = prev_state.coinbase_amount(params, fees).ok()?;
    let claim = block.coinbase.treasury_claim;
    if block.coinbase.amount != cut.miner || claim != prev_state.claimable(params) {
        return None;
    }

    let mut sorted_nfs: Vec<Nullifier> = block
        .txs
        .iter()
        .flat_map(|t| t.nullifiers.iter().copied())
        .collect();
    sorted_nfs.sort_unstable();
    if sorted_nfs.windows(2).any(|w| w[0] == w[1]) {
        return None;
    }
    let smt_witnesses = chain.extract_smt_witnesses(&sorted_nfs).ok()?;
    let prev_nullifier_root = prev_state.tip.nullifier_root;
    let next_nullifier_root = block.header.nullifier_root;

    let mut tree = prev_state.tree.clone();
    let prev_commitment_root = tree.root();
    let prev_tree_size = tree.size();
    let mut cm_appends = Vec::new();
    for o in block.txs.iter().flat_map(|t| &t.outputs) {
        cm_appends.push(append_commitment_with_witness(&mut tree, o.cm).ok()?);
    }
    let matured_cms = prev_state.matured(block.header.height, params).ok()?;
    let mut matured_cm_appends = Vec::with_capacity(matured_cms.len());
    for &cm in &matured_cms {
        matured_cm_appends.push(append_commitment_with_witness(&mut tree, cm).ok()?);
    }
    let matured_commitments_hash = accumulate_commitments(&matured_cms)?;
    let next_commitment_root = tree.root();
    let next_tree_size = tree.size();

    let vk = canonical_tx_agg_vk_hash();
    let tx_stmts: Vec<(Hash48, mozaga_primitives::note::TransferStatement)> = block
        .txs
        .iter()
        .map(|tx| (tx.txid(), tx.statement(params.chain_id)))
        .collect();
    let tx_pairs: Vec<(Hash48, &mozaga_primitives::note::TransferStatement)> =
        tx_stmts.iter().map(|(id, st)| (*id, st)).collect();
    let tx_agg_stmt = TxAggStatement::from_transfers(vk, &tx_pairs)?;
    let tx_agg_statement_hash = tx_agg_stmt.digest_hash48()?;

    let mut next_recent = prev_state.recent_roots.clone();
    next_recent.push_back(next_commitment_root);
    while next_recent.len() > params.anchor_window as usize {
        next_recent.pop_front();
    }
    let recent_roots_hash = hash_recent_roots(&next_recent)?;

    let next_minted = prev_state.minted.checked_add(cut.reward)?;
    let next_treasury_unclaimed = prev_state
        .treasury_unclaimed
        .checked_sub(claim)?
        .checked_add(cut.treasury)?;

    let statement = BlockStateStatement {
        prev_nullifier_root,
        next_nullifier_root,
        prev_commitment_root,
        next_commitment_root,
        tx_agg_statement_hash,
        recent_roots_hash,
        matured_commitments_hash,
        prev_tree_size,
        next_tree_size,
        height: block.header.height,
        total_fees: fees,
        block_reward: cut.reward,
        treasury_share: cut.treasury,
        treasury_claim: claim,
        prev_minted: prev_state.minted,
        next_minted,
        prev_treasury_unclaimed: prev_state.treasury_unclaimed,
        next_treasury_unclaimed,
        coinbase_amount: cut.miner,
    };
    let block_work_lo = u64::try_from(&block.header.difficulty).unwrap_or(u64::MAX);
    Some(BlockProofJob {
        block_header_hash: block.header.hash(),
        block_work_lo,
        witness: BlockStateWitness {
            statement,
            tx_agg_statement: tx_agg_stmt,
            smt_witnesses,
            cm_appends,
            matured_cm_appends,
        },
    })
}

pub(crate) struct Inner {
    params: ChainParams,
    network: NetworkId,
    pub(crate) mode: NodeMode,
    aggregate: bool,
    chain: RwLock<ChainDb>,
    pool: Mutex<Mempool>,
    pub(crate) agg_pool: Mutex<AggSubtreePool>,
    stateless: Mutex<StatelessStore>,
    chain_proof: Mutex<ChainProof>,
    /// Recent verified `(anchor_before_step, step)` pairs retained on
    /// `Stateful`/`Archive` nodes to serve chunked `GetChainProof` requests.
    served_steps: Mutex<VecDeque<(ChainStateStatement, ChainProofStep)>>,
    proof_tx: Option<mpsc::Sender<BlockProofJob>>,
    verifier: Box<CachingVerifier<dyn ProofVerifier + Send>>,
    /// Txs that can never become valid; not fetched again.
    rejected: Mutex<RecentSet>,
    stemmed: Mutex<Stemmed>,
    net: OnceLock<NetHandle>,
    /// Bumped on every tip change so the miner drops stale work.
    tip_generation: AtomicU64,
    mining: miner::Stats,
    /// Last block served to peers; they fetch its head and missing txs separately.
    served: Mutex<Option<Arc<view::Served>>>,
    /// Wakes the pruner when the tip moves.
    prune_wake: Notify,
    alerts: Mutex<VecDeque<ChainAlert>>,
    forks: forks::Forks,
    shutdown: AtomicBool,
}

impl std::fmt::Debug for Inner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Inner")
            .field("network", &self.params.name)
            .finish_non_exhaustive()
    }
}

impl Inner {
    #[allow(clippy::too_many_arguments)]
    fn new(
        chain: ChainDb,
        genesis: Hash48,
        pool: PoolConfig,
        chain_choice: ChainChoice,
        mode: NodeMode,
        aggregate: bool,
        stateless: StatelessStore,
        chain_proof: ChainProof,
        proof_tx: Option<mpsc::Sender<BlockProofJob>>,
        verifier: impl ProofVerifier + Send + 'static,
    ) -> Self {
        let params = chain.params().clone();
        let forks = forks::Forks::new(chain_choice, chain.selected());
        Self {
            network: NetworkId {
                chain_id: params.chain_id,
                genesis,
            },
            mode,
            aggregate,
            params,
            chain: RwLock::new(chain),
            pool: Mutex::new(Mempool::new(pool)),
            agg_pool: Mutex::new(AggSubtreePool::new()),
            stateless: Mutex::new(stateless),
            chain_proof: Mutex::new(chain_proof),
            served_steps: Mutex::new(VecDeque::new()),
            proof_tx,
            verifier: Box::new(CachingVerifier::new(verifier, VERIFIED_CAP)),
            rejected: Mutex::default(),
            stemmed: Mutex::default(),
            net: OnceLock::new(),
            tip_generation: AtomicU64::new(0),
            mining: miner::Stats::default(),
            served: Mutex::new(None),
            prune_wake: Notify::new(),
            alerts: Mutex::default(),
            forks,
            shutdown: AtomicBool::new(false),
        }
    }

    pub(crate) fn chain_proof_height(&self) -> u64 {
        self.chain_proof.lock().statement.height
    }

    /// Serve a wire-bounded chunked `ChainProof` (`<= MAX_WIRE_CHAIN_STEPS` and
    /// `<= MAX_WIRE_CHAIN_BYTES`) advancing from `from_height` toward our proven tip.
    pub(crate) fn serve_chain_proof(&self, from_height: u64) -> Option<(u64, Hash48, Vec<u8>)> {
        let served = self.served_steps.lock();
        if let Some(start_idx) = served.iter().position(|(a, _)| a.height == from_height) {
            let anchor = served[start_idx].0.clone();
            let mut steps = Vec::new();
            let mut tip_stmt = anchor.clone();
            for (_, step) in served.iter().skip(start_idx).take(MAX_WIRE_CHAIN_STEPS) {
                let next = tip_stmt.advance(
                    &step.block_state_proof.statement,
                    step.block_header_hash,
                    step.block_work_lo,
                )?;
                let candidate = ChainProof {
                    anchor: anchor.clone(),
                    statement: next.clone(),
                    steps: {
                        let mut s = steps.clone();
                        s.push(step.clone());
                        s
                    },
                };
                if !steps.is_empty() && candidate.encode().len() > MAX_WIRE_CHAIN_BYTES {
                    break;
                }
                steps.push(step.clone());
                tip_stmt = next;
            }
            if !steps.is_empty() {
                let chunk = ChainProof {
                    anchor,
                    statement: tip_stmt,
                    steps,
                };
                return Some((
                    chunk.statement.height,
                    chunk.statement.tip_header_hash,
                    chunk.encode(),
                ));
            }
        }
        drop(served);

        // Fallback: slice the persisted `chain_proof` window directly.
        let cp = self.chain_proof.lock().clone();
        if cp.statement.height <= from_height || from_height < cp.anchor.height {
            return None;
        }
        let skip = usize::try_from(from_height - cp.anchor.height).ok()?;
        if skip >= cp.steps.len() {
            return None;
        }
        let mut anchor = cp.anchor.clone();
        for step in &cp.steps[..skip] {
            anchor = anchor.advance(
                &step.block_state_proof.statement,
                step.block_header_hash,
                step.block_work_lo,
            )?;
        }
        let mut steps = Vec::new();
        let mut tip_stmt = anchor.clone();
        for step in cp.steps[skip..].iter().take(MAX_WIRE_CHAIN_STEPS) {
            let next = tip_stmt.advance(
                &step.block_state_proof.statement,
                step.block_header_hash,
                step.block_work_lo,
            )?;
            let candidate = ChainProof {
                anchor: anchor.clone(),
                statement: next.clone(),
                steps: {
                    let mut s = steps.clone();
                    s.push(step.clone());
                    s
                },
            };
            if !steps.is_empty() && candidate.encode().len() > MAX_WIRE_CHAIN_BYTES {
                break;
            }
            steps.push(step.clone());
            tip_stmt = next;
        }
        if steps.is_empty() {
            return None;
        }
        let chunk = ChainProof {
            anchor,
            statement: tip_stmt,
            steps,
        };
        Some((
            chunk.statement.height,
            chunk.statement.tip_header_hash,
            chunk.encode(),
        ))
    }

    /// Verify and admit a peer's `AggSubtreeProof` (P2P message 23) by checking
    /// every leaf `SpendProof` with `StarkVerifier`.
    fn on_agg_subtree_proof(
        &self,
        net: &NetHandle,
        peer: PeerId,
        tx_merkle_root: Hash48,
        total_fee: u64,
        tx_ids: Vec<Hash48>,
        proof_bytes: Vec<u8>,
    ) {
        if self.agg_pool.lock().contains(&tx_merkle_root) {
            return;
        }
        let Some(agg) = TxAggProof::decode(&proof_bytes) else {
            net.penalize(peer, BAD_EVIDENCE_PENALTY, "malformed agg subtree proof");
            return;
        };
        let leaf_ids: Vec<Hash48> = agg.leaves.iter().map(|l| l.txid).collect();
        if agg.statement.tx_merkle_root != tx_merkle_root
            || agg.statement.total_fee != total_fee
            || leaf_ids != tx_ids
            || !verify_tx_agg(&agg, &StarkVerifier::new())
        {
            net.penalize(peer, BAD_EVIDENCE_PENALTY, "invalid agg subtree proof");
            return;
        }
        let entry = AggSubtreeEntry {
            tx_merkle_root,
            anchor_set_root: agg.statement.anchor_set_root,
            nullifiers_root: agg.statement.nullifiers_root,
            commitments_root: agg.statement.commitments_root,
            total_fee,
            tx_ids: tx_ids.clone(),
            proof_bytes: proof_bytes.clone(),
        };
        if self.agg_pool.lock().insert(entry).is_ok() {
            info!(
                root = %to_hex(&tx_merkle_root[..8]),
                txs = tx_ids.len(),
                total_fee,
                "verified aggregated mempool subtree"
            );
            net.broadcast_agg_subtree(tx_merkle_root, total_fee, tx_ids, proof_bytes, Some(peer));
        }
    }

    /// Volunteer permissionless mempool aggregator (`--aggregate`): builds a real
    /// `TxAggProof` over verified pool txs and gossips P2P message 23.
    fn try_aggregate_pool(&self, net: &NetHandle) {
        if !self.aggregate {
            return;
        }
        let txs: Vec<Transaction> = {
            let pool = self.pool.lock();
            pool.ids_by_rate()
                .take(16)
                .filter_map(|id| pool.get(id).map(|e| (*e.tx).clone()))
                .collect()
        };
        if txs.is_empty() {
            return;
        }
        let chain_id = self.params.chain_id;
        let verifier = StarkVerifier::new();
        let mut leaves = Vec::with_capacity(txs.len());
        for tx in &txs {
            match VerifiedTxLeaf::verify_and_new(
                &verifier,
                tx.txid(),
                tx.statement(chain_id),
                tx.proof.clone(),
            ) {
                Ok(leaf) => leaves.push(leaf),
                Err(e) => {
                    debug!("skipping tx during aggregation: {e}");
                }
            }
        }
        if leaves.is_empty() {
            return;
        }
        let Ok(agg) = TxAggProof::build(&verifier, leaves) else {
            return;
        };
        let root = agg.statement.tx_merkle_root;
        if self.agg_pool.lock().contains(&root) {
            return;
        }
        let tx_ids: Vec<Hash48> = agg.leaves.iter().map(|l| l.txid).collect();
        let total_fee = agg.statement.total_fee;
        let proof_bytes = agg.encode();
        let entry = AggSubtreeEntry {
            tx_merkle_root: root,
            anchor_set_root: agg.statement.anchor_set_root,
            nullifiers_root: agg.statement.nullifiers_root,
            commitments_root: agg.statement.commitments_root,
            total_fee,
            tx_ids: tx_ids.clone(),
            proof_bytes: proof_bytes.clone(),
        };
        if self.agg_pool.lock().insert(entry).is_ok() {
            info!(
                root = %to_hex(&root[..8]),
                txs = tx_ids.len(),
                total_fee,
                "built and broadcast TxAggProof"
            );
            net.broadcast_agg_subtree(root, total_fee, tx_ids, proof_bytes, None);
        }
    }

    /// Verify and persist a peer's `ChainProof` (P2P message 25) by checking
    /// every contiguous `>= 144`-bit `BlockStateAir` STARK proof in parallel.
    fn on_chain_proof(
        &self,
        net: &NetHandle,
        peer: PeerId,
        height: u64,
        tip_hash: Hash48,
        proof_bytes: Vec<u8>,
    ) {
        let cur = self.chain_proof.lock().clone();
        if height <= cur.statement.height {
            return;
        }
        let Some(cp) = ChainProof::decode(&proof_bytes) else {
            net.penalize(peer, BAD_EVIDENCE_PENALTY, "malformed chain proof");
            return;
        };
        if cp.statement.height != height
            || cp.statement.tip_header_hash != tip_hash
            || cp.anchor.genesis_hash != self.network.genesis
        {
            net.penalize(peer, BAD_EVIDENCE_PENALTY, "chain proof header mismatch");
            return;
        }
        let settings = RecursiveFriSettings::CONSENSUS;
        let valid = if cp.anchor.height == 0 {
            verify_chain_proof(&cp, &settings)
        } else if cp.anchor == cur.statement {
            verify_chain_proof_from_anchor(&cp, &cur.statement, &settings)
        } else if cp.anchor.height > cur.statement.height {
            // Peer broadcast is ahead of our proven height; fetch the missing chunk.
            debug!(
                peer = %peer,
                anchor = cp.anchor.height,
                ours = cur.statement.height,
                "requesting missing ChainProof chunk from peer"
            );
            net.request_chain_proof(peer, cur.statement.height);
            return;
        } else {
            return;
        };
        if !valid {
            net.penalize(peer, BAD_EVIDENCE_PENALTY, "invalid chain proof STARK");
            return;
        }
        let steps_received = cp.steps.len();
        let block_header_hash = cp.steps.last().map(|s| s.block_header_hash);
        let (state, canonical_hdr, on_fork) = {
            let chain = self.chain.read();
            let on_fork = block_header_hash.is_some_and(|bh| {
                chain
                    .hash_at(height)
                    .ok()
                    .flatten()
                    .is_some_and(|main_hash| main_hash != bh)
            });
            let hdr = block_header_hash.and_then(|bh| chain.header(&bh).ok().flatten());
            (chain.state().clone(), hdr, on_fork)
        };
        if on_fork {
            return;
        }
        if let Some(ref hdr) = canonical_hdr
            && (hdr.height != height
                || hdr.commitment_root != cp.statement.commitment_root
                || hdr.nullifier_root != cp.statement.nullifier_root)
        {
            net.penalize(peer, BAD_EVIDENCE_PENALTY, "chain proof root mismatch");
            return;
        }
        let state_height = state.height();
        let persist_header = canonical_hdr.unwrap_or_else(|| state.tip.clone());
        if let Err(e) = self.stateless.lock().save_chain_proof(
            persist_header,
            state.tree,
            state.recent_roots,
            &proof_bytes,
        ) {
            error!("failed to persist verified ChainProof: {e}");
            return;
        }
        let advanced = {
            let mut guard = self.chain_proof.lock();
            if cp.statement.height > guard.statement.height {
                *guard = cp;
                true
            } else {
                false
            }
        };
        if advanced {
            info!(
                height,
                tip = %to_hex(&tip_hash[..8]),
                steps = steps_received,
                mode = self.mode.as_str(),
                "verified and persisted ChainProof"
            );
            if steps_received >= MAX_WIRE_CHAIN_STEPS || height < state_height {
                net.request_chain_proof(peer, height);
            }
        }
    }

    fn net(&self) -> Option<&NetHandle> {
        self.net.get()
    }

    /// Adds a warning for `chain_alerts`. A repeat just moves to the end with
    /// a new time.
    fn alert(&self, message: String) {
        warn!(alert = %message, "chain alert");
        let mut alerts = self.alerts.lock();
        alerts.retain(|a| a.message != message);
        if alerts.len() >= MAX_ALERTS {
            alerts.pop_front();
        }
        alerts.push_back(ChainAlert {
            time: unix_now(),
            message,
        });
    }

    pub(crate) fn alerts(&self) -> Vec<ChainAlert> {
        self.alerts.lock().iter().cloned().collect()
    }

    /// Validates and stores a block from a peer or the miner. `toward`: stored
    /// header ending the branch being downloaded, if any.
    pub(crate) fn process_block(
        &self,
        block: &Block,
        now: u64,
        toward: Option<&Hash48>,
    ) -> BlockVerdict {
        if block.header.timestamp > now.saturating_add(self.params.future_drift) {
            return BlockVerdict::Ignored;
        }
        let (result, proof_job) = {
            let mut chain = self.chain.write();
            let job = if self.proof_tx.is_some() {
                let prev_state = chain.state().clone();
                build_block_proof_job(&chain, &prev_state, block)
            } else {
                None
            };
            let res = chain.accept_block_toward(block, now, &*self.verifier, toward);
            (res, job)
        };
        match result {
            Ok(AcceptOutcome::AlreadyKnown) => BlockVerdict::Known,
            Ok(AcceptOutcome::SideChain) => BlockVerdict::Ignored,
            Ok(AcceptOutcome::DeepFork { fork_height }) => {
                let tip = self.chain.read().state().height();
                self.alert(format!(
                    "refused a heavier chain that forks at block {fork_height}, {} blocks below the tip (deeper than the {}-block history window, or below the blocks whose proofs this node keeps); check which chain the rest of the network follows",
                    tip - fork_height,
                    self.params.history_window
                ));
                BlockVerdict::Ignored
            }
            Ok(AcceptOutcome::ReorgTooDeep { fork_height, depth }) => {
                debug!(fork_height, depth, "refused a deep reorg");
                self.alert_too_deep(Some(fork_height));
                BlockVerdict::Ignored
            }
            Ok(AcceptOutcome::NotSelected) => {
                debug!(
                    height = block.header.height,
                    "block is off the selected chain"
                );
                BlockVerdict::Ignored
            }
            Ok(AcceptOutcome::Connected {
                connected,
                disconnected,
            }) => {
                let confirmed_ids: Vec<Hash48> = block.txs.iter().map(Transaction::txid).collect();
                if !confirmed_ids.is_empty() {
                    self.agg_pool.lock().prune_confirmed(&confirmed_ids);
                }
                if let (Some(tx), Some(job)) = (&self.proof_tx, proof_job) {
                    let _ = tx.try_send(job);
                }
                self.on_connected(connected.len(), disconnected, now);
                info!(height = block.header.height, hash = %to_hex(&block.header.hash()[..8]), txs = block.txs.len(), "new tip");
                BlockVerdict::Accepted
            }
            Err(StorageError::Orphan(_) | StorageError::Ignored(_) | StorageError::NotSelected) => {
                BlockVerdict::Ignored
            }
            Err(e @ StorageError::Pruned(_)) => {
                warn!("cannot switch chains: {e}");
                BlockVerdict::Ignored
            }
            Err(
                e @ (StorageError::Db(_) | StorageError::Corrupt(_) | StorageError::WrongNetwork),
            ) => {
                error!("storage failure while accepting a block: {e}");
                BlockVerdict::Ignored
            }
            Err(e) => {
                debug!(height = block.header.height, "rejected block: {e}");
                BlockVerdict::Invalid
            }
        }
    }

    /// Full blocks bring proofs to prune; compact sync already advances the
    /// pruning boundary in storage.
    fn on_connected(&self, connected: usize, disconnected: Vec<Block>, now: u64) {
        if !disconnected.is_empty() {
            warn!(
                depth = disconnected.len(),
                connected, "chain reorganization"
            );
        }
        self.on_tip_changed(disconnected, now);
        self.prune_wake.notify_one();
    }

    /// Connects consecutive blocks below the history window, without proofs.
    /// P2P needs the entire consumed prefix, including blocks already stored.
    fn process_compact(
        &self,
        blocks: &[CompactBlock],
        until: &Hash48,
        now: u64,
    ) -> (usize, BlockVerdict) {
        let (n, err, progress) = {
            let mut chain = self.chain.write();
            let tip = chain.state().tip_hash;
            let before = chain.state().height();
            let (n, err) = chain.accept_compact_blocks(blocks, until, now);
            let progress =
                (chain.state().tip_hash != tip).then(|| (before, chain.state().height()));
            (n, err, progress)
        };
        // Storage may have committed part of the batch before an error.
        if let Some((before, height)) = progress {
            self.on_tip_changed(Vec::new(), now);
            if height / 1_000 > before / 1_000 {
                info!(height, "synced history (compact)");
            }
        }
        let verdict = match err {
            None => BlockVerdict::Accepted,
            Some(
                StorageError::NotNext | StorageError::InsideWindow | StorageError::NotSelected,
            ) => BlockVerdict::Ignored,
            Some(
                e @ (StorageError::Db(_) | StorageError::Corrupt(_) | StorageError::WrongNetwork),
            ) => {
                error!("storage failure while accepting a compact block: {e}");
                BlockVerdict::Ignored
            }
            Some(e) => {
                debug!(
                    height = blocks[n].header.height,
                    "rejected compact block: {e}"
                );
                BlockVerdict::Invalid
            }
        };
        (n, verdict)
    }

    /// Verifies proofs of blocks about to connect, in parallel, so connecting
    /// them hits the verifier cache.
    fn preverify(&self, txs: &[Transaction]) {
        let chain_id = self.params.chain_id;
        txs.par_iter()
            .filter(|tx| tx.check_shape().is_ok())
            .for_each(|tx| {
                self.verifier
                    .verify_transfer(&tx.statement(chain_id), &tx.proof);
            });
    }

    /// Checks and applies a peer's fraud proof: cheap checks first, then PoW
    /// (outside the chain lock), then the STARK.
    fn on_evidence(&self, net: &NetHandle, peer: PeerId, ev: &InvalidBlockEvidence) {
        let hash = ev.header.hash();
        let screen = self.chain.read().screen_evidence(&ev.header, unix_now());
        let seed = match screen {
            Ok(EvidenceScreen::Duplicate) => return,
            Ok(EvidenceScreen::Irrelevant) => {
                debug!(peer = %peer, height = ev.header.height, "ignoring a fraud proof against a light or future block");
                return;
            }
            Ok(EvidenceScreen::Stored) => None,
            Ok(EvidenceScreen::CheckPow(seed)) => Some(seed),
            Err(StorageError::KnownInvalid | StorageError::Orphan(_)) => return,
            Err(e @ (StorageError::Db(_) | StorageError::Corrupt(_))) => {
                error!("screening a fraud proof failed: {e}");
                return;
            }
            Err(e) => {
                net.penalize(
                    peer,
                    BAD_EVIDENCE_PENALTY,
                    &format!("fraud proof for a bad header: {e}"),
                );
                return;
            }
        };
        if !ev.binds() {
            net.penalize(peer, BAD_EVIDENCE_PENALTY, "fraud proof not in its block");
            return;
        }
        if let Some(seed) = seed {
            let engines = self.chain.read().engines();
            let pow = engines
                .engine(&seed)
                .and_then(|engine| mozaga_consensus::pow::verify_pow(&ev.header, &engine));
            if let Err(e) = pow {
                net.penalize(
                    peer,
                    BAD_EVIDENCE_PENALTY,
                    &format!("fraud proof for a bad header: {e}"),
                );
                return;
            }
        }
        if self
            .verifier
            .verify_transfer(&ev.tx.statement(self.params.chain_id), &ev.tx.proof)
        {
            net.penalize(
                peer,
                BAD_EVIDENCE_PENALTY,
                "fraud proof against a valid proof",
            );
            return;
        }
        let outcome = self.chain.read().reject_by_evidence(ev);
        match outcome {
            Ok(o) => {
                match o {
                    EvidenceOutcome::AlreadyInvalid { .. } => {}
                    EvidenceOutcome::Marked { .. } => {
                        info!(height = ev.header.height, hash = %to_hex(&hash[..8]), "block rejected by a fraud proof");
                    }
                    EvidenceOutcome::OnMainChain { .. } => {
                        self.alert(format!(
                            "fraud proof: main-chain block {} ({}) contains a transaction with an invalid proof; this node synced it without proofs. Resync from trusted peers",
                            ev.header.height,
                            to_hex(&hash[..8])
                        ));
                    }
                }
                // Relay only what made our bounded store, so a flood of proofs
                // against light blocks stops here.
                if o.stored() {
                    net.broadcast_evidence(ev, Some(peer));
                }
            }
            Err(e) => error!("storing a fraud proof failed: {e}"),
        }
    }

    /// Invalidates stale mining work, drops pool txs invalidated by the new
    /// tip and re-admits txs of disconnected blocks. Called without locks.
    fn on_tip_changed(&self, disconnected: Vec<Block>, now: u64) {
        self.tip_generation.fetch_add(1, Ordering::SeqCst);
        {
            let chain = self.chain.read();
            let state = chain.state();
            self.pool.lock().retain(|tx| {
                state.is_valid_anchor(&tx.anchor)
                    && tx
                        .nullifiers
                        .iter()
                        .all(|nf| matches!(chain.is_spent(nf), Ok(false)))
            });
        }
        for tx in disconnected.into_iter().rev().flat_map(|b| b.txs) {
            let _ = self.admit_tx(tx, now);
        }
    }

    /// Cheap pool checks: known, fee, conflicts, room.
    fn pool_precheck(&self, tx: &Transaction) -> Result<(), Rejection> {
        match self.pool.lock().precheck(tx) {
            Ok(()) => Ok(()),
            Err(PoolError::Known) => Err(Rejection::Known),
            Err(e) => Err(Rejection::Invalid {
                malformed: matches!(e, PoolError::Shape(_)),
                reason: e.to_string(),
            }),
        }
    }

    /// Chain checks, then the proof with no lock held so it can't stall blocks,
    /// the miner or other txs. Valid proofs are cached for the locked recheck.
    fn verify_unlocked(&self, tx: &Transaction) -> Result<(), Rejection> {
        let invalid = |e: StorageError| Rejection::Invalid {
            malformed: is_malformed(&e),
            reason: e.to_string(),
        };
        self.chain
            .read()
            .check_transaction(tx, &ProofCheckedSeparately)
            .map_err(invalid)?;
        if !self
            .verifier
            .verify_transfer(&tx.statement(self.params.chain_id), &tx.proof)
        {
            return Err(invalid(StorageError::Ledger(LedgerError::Tx {
                index: 0,
                reason: "invalid proof",
            })));
        }
        Ok(())
    }

    /// Full check without touching the pool (stem phase). Spending a note the
    /// pool or a recent stem tx already spends must outbid it like a replacement.
    fn check_tx(&self, tx: &Transaction) -> Result<(), Rejection> {
        self.pool_precheck(tx)?;
        let bump = self.pool.lock().config().replace_bump_percent;
        if self.stemmed.lock().conflicts(tx, bump, Instant::now()) {
            return Err(stem_conflict());
        }
        self.verify_unlocked(tx)
    }

    /// Marks a checked tx as stem-relayed, unless a conflicting one got in
    /// while it was being verified.
    fn claim_stem(&self, tx: &Transaction) -> Result<(), Rejection> {
        let bump = self.pool.lock().config().replace_bump_percent;
        if self.stemmed.lock().claim(tx, bump, Instant::now()) {
            Ok(())
        } else {
            Err(stem_conflict())
        }
    }

    /// Validates and adds a tx to the public pool.
    fn admit_tx(&self, tx: Transaction, now: u64) -> Result<Hash48, Rejection> {
        let id = tx.txid();
        if let Err(e) = self
            .pool_precheck(&tx)
            .and_then(|()| self.verify_unlocked(&tx))
        {
            if matches!(
                e,
                Rejection::Invalid {
                    malformed: true,
                    ..
                }
            ) {
                self.rejected.lock().insert(id);
            }
            return Err(e);
        }
        // Proof already checked. Rerun chain checks under the locks since the
        // tip may have moved.
        let chain = self.chain.read();
        let mut malformed = false;
        let result = self.pool.lock().insert(tx, now, |t| {
            chain
                .check_transaction(t, &ProofCheckedSeparately)
                .map_err(|e| {
                    malformed = is_malformed(&e);
                    e.to_string()
                })
        });
        match result {
            Ok(a) => Ok(a.id),
            Err(PoolError::Known) => Err(Rejection::Known),
            Err(e) => {
                let malformed = malformed || matches!(e, PoolError::Shape(_));
                if malformed {
                    self.rejected.lock().insert(id);
                }
                Err(Rejection::Invalid {
                    reason: e.to_string(),
                    malformed,
                })
            }
        }
    }

    fn fluff(
        &self,
        net: &NetHandle,
        tx: Transaction,
        except: Option<PeerId>,
        now: u64,
    ) -> Result<Hash48, Rejection> {
        let rate = tx.fee_per_kib();
        let id = self.admit_tx(tx, now)?;
        net.broadcast_tx(id, rate, except);
        self.try_aggregate_pool(net);
        Ok(id)
    }

    fn on_network_tx(&self, net: &NetHandle, peer: PeerId, tx: Transaction, stem: bool, now: u64) {
        let id = tx.txid();
        if self.rejected.lock().contains(&id) {
            return;
        }
        let result = if stem {
            self.check_tx(&tx)
                .and_then(|()| self.claim_stem(&tx))
                .and_then(|()| match net.relay_stem(tx.clone(), Some(peer)) {
                    StemOutcome::Stemmed => Ok(id),
                    StemOutcome::Fluff => self.fluff(net, tx, None, now),
                })
        } else {
            self.fluff(net, tx, Some(peer), now)
        };
        if let Err(Rejection::Invalid { reason, malformed }) = result {
            debug!(peer = %peer, "transaction rejected: {reason}");
            if malformed {
                self.rejected.lock().insert(id);
                net.penalize(peer, INVALID_TX_PENALTY, "invalid transaction");
            }
        }
    }

    /// Tx from local RPC; always starts in the stem phase. The bool is whether
    /// it was new.
    pub(crate) fn submit_local(
        &self,
        tx: Transaction,
        now: u64,
    ) -> Result<(Hash48, bool), Rejection> {
        let id = tx.txid();
        if self.stemmed.lock().contains(&id) {
            return Ok((id, false));
        }
        match self.check_tx(&tx) {
            Err(Rejection::Known) => return Ok((id, false)),
            r => r?,
        }
        match self.net() {
            Some(net) => {
                self.claim_stem(&tx)?;
                if let StemOutcome::Fluff = net.relay_stem(tx.clone(), None) {
                    self.fluff(net, tx, None, now)?;
                }
            }
            None => {
                self.admit_tx(tx, now)?;
            }
        }
        Ok((id, true))
    }

    /// Prunes one batch; returns how many heights were processed.
    fn prune_step(&self, depth: u64) -> usize {
        match self.chain.read().prune(depth, PRUNE_BATCH) {
            Ok(n) => n,
            Err(e) => {
                error!("pruning failed: {e}");
                0
            }
        }
    }

    /// A peer proved more work on a chain we'd follow.
    fn syncing(&self) -> bool {
        let ours = self.chain.read().tip().total_work.clone();
        let Some(net) = self.net() else {
            return false;
        };
        net.peer_tips().iter().any(|p| {
            p.verified_work.as_ref().is_some_and(|w| *w > ours)
                && self.tip_policy(&p.verified_tip.unwrap_or(p.tip))
                    != mozaga_p2p::TipPolicy::Refuse
        })
    }
}

struct ChainProofMsg {
    peer: PeerId,
    height: u64,
    tip_hash: Hash48,
    proof_bytes: Vec<u8>,
}

async fn handle_event(
    inner: &Arc<Inner>,
    net: &NetHandle,
    workers: &Arc<Semaphore>,
    cp_tx: &mpsc::Sender<ChainProofMsg>,
    ev: NetEvent,
) {
    match ev {
        NetEvent::Block {
            block,
            toward,
            verdict,
            ..
        } => {
            let i = inner.clone();
            let done = tokio::task::spawn_blocking(move || {
                let v = i.process_block(&block, unix_now(), toward.as_ref());
                (v, block)
            })
            .await;
            let v = match done {
                Ok((v, block)) => {
                    if v == BlockVerdict::Accepted
                        && toward.is_none_or(|u| u == block.header.hash())
                    {
                        net.announce_block(&block.header);
                    }
                    v
                }
                Err(_) => BlockVerdict::Ignored,
            };
            let _ = verdict.send(v);
        }
        NetEvent::Tx { peer, tx, stem } => {
            let Ok(permit) = workers.clone().acquire_owned().await else {
                return;
            };
            let (i, n) = (inner.clone(), net.clone());
            tokio::task::spawn_blocking(move || {
                i.on_network_tx(&n, peer, *tx, stem, unix_now());
                drop(permit);
            });
        }
        NetEvent::EmbargoExpired(tx) => {
            let Ok(permit) = workers.clone().acquire_owned().await else {
                return;
            };
            let (i, n) = (inner.clone(), net.clone());
            tokio::task::spawn_blocking(move || {
                let _ = i.fluff(&n, *tx, None, unix_now());
                drop(permit);
            });
        }
        NetEvent::CompactBlocks {
            blocks,
            until,
            verdict,
            ..
        } => {
            let i = inner.clone();
            let v =
                tokio::task::spawn_blocking(move || i.process_compact(&blocks, &until, unix_now()))
                    .await
                    .unwrap_or((0, BlockVerdict::Ignored));
            let _ = verdict.send(v);
        }
        NetEvent::VerifyProofs { txs, done } => {
            let i = inner.clone();
            let _ = tokio::task::spawn_blocking(move || i.preverify(&txs)).await;
            let _ = done.send(());
        }
        NetEvent::Evidence { peer, evidence } => {
            let Ok(permit) = workers.clone().acquire_owned().await else {
                return;
            };
            let (i, n) = (inner.clone(), net.clone());
            tokio::task::spawn_blocking(move || {
                i.on_evidence(&n, peer, &evidence);
                drop(permit);
            });
        }
        NetEvent::Alert(message) => inner.alert(message),
        NetEvent::AggSubtreeProof {
            peer,
            tx_merkle_root,
            total_fee,
            tx_ids,
            proof_bytes,
        } => {
            let Ok(permit) = workers.clone().acquire_owned().await else {
                return;
            };
            let (i, n) = (inner.clone(), net.clone());
            tokio::task::spawn_blocking(move || {
                i.on_agg_subtree_proof(&n, peer, tx_merkle_root, total_fee, tx_ids, proof_bytes);
                drop(permit);
            });
        }
        NetEvent::ChainProof {
            peer,
            height,
            tip_hash,
            proof_bytes,
        } => {
            let _ = cp_tx.try_send(ChainProofMsg {
                peer,
                height,
                tip_hash,
                proof_bytes,
            });
        }
        NetEvent::PeerConnected(p) => {
            debug!(peer = %p.id, addr = %p.addr, inbound = p.inbound, "peer connected");
            if inner.mode == NodeMode::Stateless {
                net.request_chain_proof_all(inner.chain_proof_height());
            }
        }
        NetEvent::PeerDisconnected(id) => debug!(peer = %id, "peer disconnected"),
    }
}

/// Proves real `>= 144`-bit `BlockStateAir` STARKs for connected main-chain
/// blocks on `Stateful` / `Archive` nodes, folds them into `ChainProof`, persists
/// to `StatelessStore`, and broadcasts P2P message `25` (`ChainProof`).
async fn chain_proof_worker(
    inner: Arc<Inner>,
    net: NetHandle,
    mut rx: mpsc::Receiver<BlockProofJob>,
    mut stop: watch::Receiver<bool>,
) {
    loop {
        let job = tokio::select! {
            j = rx.recv() => match j {
                Some(j) => j,
                None => break,
            },
            r = stop.changed() => if r.is_err() || *stop.borrow() {
                break;
            } else {
                continue;
            },
        };
        let i = inner.clone();
        let n = net.clone();
        let _ = tokio::task::spawn_blocking(move || {
            let prev_cp = i.chain_proof.lock().clone();
            let st = &job.witness.statement;
            if prev_cp.statement.height.saturating_add(1) != st.height
                || prev_cp.statement.nullifier_root != st.prev_nullifier_root
                || prev_cp.statement.commitment_root != st.prev_commitment_root
            {
                debug!(
                    chain_proof_height = prev_cp.statement.height,
                    block_height = st.height,
                    "skipping non-contiguous BlockStateProof job"
                );
                return;
            }
            let settings = RecursiveFriSettings::CONSENSUS;
            let block_proof = match prove_block_state(&job.witness, &settings) {
                Ok(bp) => bp,
                Err(e) => {
                    warn!(height = st.height, "BlockStateAir prove failed: {e}");
                    return;
                }
            };
            let next_cp = match prove_chain_step(
                &prev_cp,
                &block_proof,
                job.block_header_hash,
                job.block_work_lo,
                &settings,
            ) {
                Ok(cp) => cp,
                Err(e) => {
                    warn!(height = st.height, "ChainProof step failed: {e}");
                    return;
                }
            };
            let encoded = next_cp.encode();
            let state = i.chain.read().state().clone();
            if let Err(e) = i.stateless.lock().save_chain_proof(
                state.tip,
                state.tree,
                state.recent_roots,
                &encoded,
            ) {
                error!("failed to save ChainProof: {e}");
                return;
            }
            let step = ChainProofStep {
                block_header_hash: job.block_header_hash,
                block_work_lo: job.block_work_lo,
                block_state_proof: block_proof,
            };
            {
                let mut served = i.served_steps.lock();
                served.push_back((prev_cp.statement.clone(), step.clone()));
                while served.len() > MAX_SERVED_CHAIN_STEPS {
                    served.pop_front();
                }
            }
            // Broadcast a compact 1-step incremental `ChainProof` (~540 KB, strictly
            // under MAX_TXS_BYTES = 12 MiB) so peers at `h-1` advance in O(1) bandwidth
            // and lagging peers pull chunked windows via `GetChainProof`.
            let incremental = ChainProof {
                anchor: prev_cp.statement,
                statement: next_cp.statement.clone(),
                steps: vec![step],
            };
            let wire_bytes = incremental.encode();
            let height = next_cp.statement.height;
            let tip_hash = next_cp.statement.tip_header_hash;
            *i.chain_proof.lock() = next_cp;
            info!(
                height,
                tip = %to_hex(&tip_hash[..8]),
                wire_bytes = wire_bytes.len(),
                "proved and broadcast ChainProof"
            );
            n.broadcast_chain_proof(height, tip_hash, wire_bytes, None);
        })
        .await;
    }
}

/// Verifies incoming `ChainProof` messages sequentially off `event_loop`, so
/// STARK verification never stalls block verdicts and stale queued proofs
/// short-circuit before triggering duplicate `GetChainProof` requests.
async fn chain_proof_verify_loop(
    inner: Arc<Inner>,
    net: NetHandle,
    mut rx: mpsc::Receiver<ChainProofMsg>,
    mut stop: watch::Receiver<bool>,
) {
    loop {
        let msg = tokio::select! {
            m = rx.recv() => match m {
                Some(m) => m,
                None => break,
            },
            r = stop.changed() => if r.is_err() || *stop.borrow() {
                break;
            } else {
                continue;
            },
        };
        if msg.height <= inner.chain_proof_height() {
            continue;
        }
        let (i, n) = (inner.clone(), net.clone());
        let _ = tokio::task::spawn_blocking(move || {
            i.on_chain_proof(&n, msg.peer, msg.height, msg.tip_hash, msg.proof_bytes);
        })
        .await;
    }
}

async fn event_loop(
    inner: Arc<Inner>,
    net: NetHandle,
    mut rx: mpsc::Receiver<NetEvent>,
    mut stop: watch::Receiver<bool>,
) {
    let workers = Arc::new(Semaphore::new(TX_WORKERS));
    let (cp_tx, cp_rx) = mpsc::channel(32);
    tokio::spawn(chain_proof_verify_loop(
        inner.clone(),
        net.clone(),
        cp_rx,
        stop.clone(),
    ));
    let mut tick = tokio::time::interval(Duration::from_secs(60));
    loop {
        tokio::select! {
            ev = rx.recv() => match ev {
                Some(ev) => handle_event(&inner, &net, &workers, &cp_tx, ev).await,
                None => break,
            },
            _ = tick.tick() => {
                let expired = inner.pool.lock().expire(unix_now());
                if !expired.is_empty() {
                    debug!(count = expired.len(), "expired pool transactions");
                }
            }
            r = stop.changed() => if r.is_err() || *stop.borrow() {
                break;
            },
        }
    }
}

/// Drops proofs of blocks deeper than `depth`, in small batches whenever the
/// tip moves.
async fn prune_loop(inner: Arc<Inner>, depth: u64, mut stop: watch::Receiver<bool>) {
    let mut tick = tokio::time::interval(Duration::from_secs(60));
    loop {
        tokio::select! {
            _ = tick.tick() => {}
            _ = inner.prune_wake.notified() => {}
            r = stop.changed() => if r.is_err() || *stop.borrow() {
                break;
            },
        }
        let mut total = 0;
        while !inner.shutdown.load(Ordering::SeqCst) {
            let i = inner.clone();
            match tokio::task::spawn_blocking(move || i.prune_step(depth)).await {
                Ok(0) | Err(_) => break,
                Ok(n) => total += n,
            }
        }
        if total > 0 {
            let below = inner.chain.read().pruned_below();
            debug!(blocks = total, pruned_below = below, "pruned proofs");
        }
    }
}

/// A running node. Dropping the handle does not stop it; call [`Node::shutdown`].
#[derive(Clone)]
pub struct Node {
    inner: Arc<Inner>,
    net: NetHandle,
    rpc_addr: Option<SocketAddr>,
    stop: watch::Sender<bool>,
}

impl std::fmt::Debug for Node {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Node")
            .field("network", &self.inner.params.name)
            .field("rpc", &self.rpc_addr)
            .finish_non_exhaustive()
    }
}

#[cfg(unix)]
fn restrict_dir(path: &std::path::Path) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))
}

#[cfg(not(unix))]
fn restrict_dir(_: &std::path::Path) -> std::io::Result<()> {
    Ok(())
}

impl Node {
    /// Opens the database, starts the network, the RPC server and the miner.
    pub async fn start(cfg: NodeConfig) -> Result<Self, NodeError> {
        if cfg.params.history_window == 0 {
            return Err(NodeError::Config("history window must be positive".into()));
        }
        if cfg.mode == NodeMode::Stateless && cfg.mining.is_some() {
            return Err(NodeError::Config(
                "--mode stateless cannot run with mining enabled; use --mode stateful or --mode archive"
                    .into(),
            ));
        }
        std::fs::create_dir_all(&cfg.data_dir)?;
        restrict_dir(&cfg.data_dir)?;
        let genesis = genesis_header(&cfg.params);
        let genesis_hash = genesis.hash();
        let (db_path, stateless_path, params, genesis_clone) = (
            cfg.data_dir.join("chain.redb"),
            cfg.data_dir.join("stateless.redb"),
            cfg.params.clone(),
            genesis.clone(),
        );
        let (chain, stateless, chain_proof) = tokio::task::spawn_blocking(move || {
            let anchor_window = params.anchor_window as usize;
            let chain = ChainDb::open(db_path, params, &genesis_clone)?;
            let stateless = StatelessStore::open(&stateless_path, anchor_window)?;
            let settings = RecursiveFriSettings::CONSENSUS;
            let hydrated = stateless
                .latest_chain_proof()
                .ok()
                .flatten()
                .and_then(|bytes| ChainProof::decode(&bytes))
                .filter(|cp| {
                    cp.anchor.genesis_hash == genesis_hash
                        && if cp.anchor.height == 0 {
                            verify_chain_proof(cp, &settings)
                        } else {
                            verify_chain_proof_from_anchor(cp, &cp.anchor, &settings)
                        }
                });
            let cp = match hydrated {
                Some(cp) => cp,
                None => prove_chain_genesis(genesis_hash)
                    .map_err(|e| StorageError::Corrupt(format!("genesis ChainProof: {e}")))?,
            };
            Ok::<_, StorageError>((chain, stateless, cp))
        })
        .await
        .map_err(|e| NodeError::Config(e.to_string()))??;
        info!(
            network = cfg.params.name,
            mode = cfg.mode.as_str(),
            aggregate = cfg.aggregate,
            height = chain.state().height(),
            chain_proof_height = chain_proof.statement.height,
            "chain opened"
        );
        info!(
            window = cfg.params.history_window,
            "keeping proofs of the most recent blocks"
        );
        let mut identity = LocalIdentity::new(mozaga_p2p::identity::load_or_create(
            &cfg.data_dir.join("node.key"),
        )?);
        // Tor/I2P gets its own key so the onion service can't be linked to
        // the clearnet identity.
        if cfg.net.advertise.as_ref().is_some_and(|a| a.ip().is_none()) {
            identity = identity.with_overlay(mozaga_p2p::identity::load_or_create(
                &cfg.data_dir.join("node-overlay.key"),
            )?);
        }

        let (proof_tx, proof_rx) = if cfg.mode != NodeMode::Stateless {
            let (tx, rx) = mpsc::channel(64);
            (Some(tx), Some(rx))
        } else {
            (None, None)
        };

        let startup = cfg.chain_choice.select;
        let inner = Arc::new(Inner::new(
            chain,
            genesis_hash,
            cfg.pool,
            cfg.chain_choice,
            cfg.mode,
            cfg.aggregate,
            stateless,
            chain_proof,
            proof_tx,
            StarkVerifier::new(),
        ));

        // Resolve a known override before any RPC, peer or miner can use the
        // previous selection. Unknown headers are resolved by the sync driver.
        if let Some(want) = startup {
            let i = inner.clone();
            let applied = tokio::task::spawn_blocking(move || i.apply_startup_choice())
                .await
                .map_err(|e| NodeError::Config(e.to_string()))?
                .map_err(|e| NodeError::Config(format!("--select-chain: {e}")))?;
            if !applied {
                inner.alert(format!(
                    "waiting for a peer to serve block {} (--select-chain) before syncing",
                    to_hex(&want)
                ));
            }
        }

        let (stop, stop_rx) = watch::channel(false);
        let rpc_addr = match cfg.rpc {
            Some(rpc_cfg) => {
                let handler: Arc<dyn RpcHandler> = Arc::new(rpc::Handler(inner.clone()));
                let app = mozaga_rpc::router(&rpc_cfg, handler)?;
                let listener = tokio::net::TcpListener::bind(rpc_cfg.bind).await?;
                let addr = listener.local_addr()?;
                let mut s = stop_rx.clone();
                tokio::spawn(async move {
                    let served = mozaga_rpc::serve_listener(listener, &rpc_cfg, app, async move {
                        let _ = s.wait_for(|v| *v).await;
                    })
                    .await;
                    if let Err(e) = served {
                        error!("RPC server stopped: {e}");
                    }
                });
                info!(%addr, "RPC listening");
                Some(addr)
            }
            None => None,
        };

        let mut net_cfg = cfg.net.clone();
        if net_cfg.addr_book.is_none() {
            net_cfg.addr_book = Some(cfg.data_dir.join("peers.json"));
        }
        let (net, events) =
            mozaga_p2p::start(net_cfg, identity, Arc::new(view::View(inner.clone()))).await?;
        let _ = inner.net.set(net.clone());
        info!(id = %net.local_id(), listen = ?net.listen_addr(), "p2p started");
        match cfg.mode {
            NodeMode::Stateless => {
                let depth = cfg.params.max_reorg_depth.saturating_add(1);
                tokio::spawn(prune_loop(inner.clone(), depth, stop_rx.clone()));
            }
            NodeMode::Stateful => {
                tokio::spawn(prune_loop(
                    inner.clone(),
                    cfg.params.history_window,
                    stop_rx.clone(),
                ));
            }
            NodeMode::Archive => {
                info!("archive mode enabled: retaining full history without proof pruning");
            }
        }
        if let Some(rx) = proof_rx {
            tokio::spawn(chain_proof_worker(
                inner.clone(),
                net.clone(),
                rx,
                stop_rx.clone(),
            ));
        }
        tokio::spawn(event_loop(inner.clone(), net.clone(), events, stop_rx));

        if let Some(m) = cfg.mining {
            miner::spawn(inner.clone(), m)?;
        }
        Ok(Self {
            inner,
            net,
            rpc_addr,
            stop,
        })
    }

    pub fn params(&self) -> &ChainParams {
        &self.inner.params
    }

    pub fn height(&self) -> u64 {
        self.inner.chain.read().state().height()
    }

    pub fn tip(&self) -> Hash48 {
        self.inner.chain.read().state().tip_hash
    }

    pub fn net(&self) -> &NetHandle {
        &self.net
    }

    pub fn rpc_addr(&self) -> Option<SocketAddr> {
        self.rpc_addr
    }

    pub fn shutdown(&self) {
        self.inner.shutdown.store(true, Ordering::SeqCst);
        let _ = self.stop.send(true);
        self.net.shutdown();
    }
}
