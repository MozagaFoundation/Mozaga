use std::collections::{HashMap, VecDeque};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

use mozaga_consensus::header::{checkpoint_prefix, is_better_chain};
use mozaga_consensus::pow::{SeedEngines, verify_pow, verify_pow_batch};
use mozaga_consensus::seed::{epoch_of, seed_for_height, seed_source_height};
use mozaga_consensus::{ChainParams, ConsensusError, HeaderContext, verify_header_context};
use mozaga_ledger::state::{revert_nullifiers, revert_spent, spent};
use mozaga_ledger::tree::CommitmentTree;
use mozaga_ledger::{BlockSummary, ChainState, LedgerError, ProofVerifier, smt as lsmt};
use mozaga_primitives::{
    Block, Coinbase, CompactBlock, Hash48, Header, InvalidBlockEvidence, Nullifier, Reader,
    Transaction, ZERO_HASH, merkle_root,
};
use mozaga_zaga::{Engine, work_for_difficulty};
use num_bigint::BigUint;
use redb::{Database, ReadableTable, ReadableTableMetadata, TableDefinition, WriteTransaction};

use crate::StorageError;
use crate::smt::{OverlaySmt, ReadSmt, SMT, WriteSmt};

const HEADERS: TableDefinition<&[u8], &[u8]> = TableDefinition::new("headers");
const BLOCKS: TableDefinition<&[u8], &[u8]> = TableDefinition::new("blocks");
/// Main-chain blocks without proofs (pruned or compact-synced), as
/// `CompactBlock`s. A block is never in both `BLOCKS` and `PRUNED`.
const PRUNED: TableDefinition<&[u8], &[u8]> = TableDefinition::new("pruned");
const MAIN: TableDefinition<u64, &[u8]> = TableDefinition::new("main_chain");
const CHECKPOINTS: TableDefinition<&[u8], &[u8]> = TableDefinition::new("checkpoints");
const INVALID: TableDefinition<&[u8], &[u8]> = TableDefinition::new("invalid");
/// Fraud proofs by insertion sequence number.
const EVIDENCE: TableDefinition<u64, &[u8]> = TableDefinition::new("evidence");
const META: TableDefinition<&str, &[u8]> = TableDefinition::new("meta");

/// Max fraud proofs kept for peers.
pub const MAX_EVIDENCE: u64 = 8;
/// Version of the `PRUNED` encoding.
const COMPACT_FORMAT: u64 = 3;
/// New headers need total work within this many tip blocks of the tip. Deep forks
/// with late timestamps are nearly free (difficulty decays), so refuse before PoW.
const HEADER_WORK_MARGIN: u32 = 144;
/// Side block bodies are kept within this many tip blocks' work of the tip (see
/// `close_to_tip`), or if they lead to a stored header heavier than the tip.
const SIDE_BODY_MARGIN: u32 = 6;

type Bytes = &'static [u8];

/// Result of offering a block.
#[derive(Debug)]
pub enum AcceptOutcome {
    AlreadyKnown,
    /// Stored on a lighter side branch (body kept per `accept_block_toward`).
    SideChain,
    /// Main chain now ends here. `disconnected`: blocks dropped by a reorg,
    /// newest first, so their txs can be re-queued.
    Connected {
        connected: Vec<BlockSummary>,
        disconnected: Vec<Block>,
    },
    /// Heavier branch forking more than `history_window` below the tip, or
    /// below `pruned_below`. Stored, never connected.
    DeepFork {
        fork_height: u64,
    },
    /// Heavier branch that would disconnect more than `max_reorg_depth` blocks.
    /// Stored, connected only if the operator selects it.
    ReorgTooDeep {
        fork_height: u64,
        depth: u64,
    },
    /// Branch off the selected chain (`ChainDb::select`). Stored, never connected.
    NotSelected,
}

/// What a verified fraud proof changed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EvidenceOutcome {
    /// Block was already refused. `stored`: proof was new and is now kept.
    AlreadyInvalid { stored: bool },
    /// Block and all its descendants are now refused.
    Marked { stored: bool },
    /// Block is on our main chain below the window; nothing changed.
    OnMainChain { stored: bool },
}

impl EvidenceOutcome {
    /// Proof was stored, so worth relaying.
    pub fn stored(self) -> bool {
        match self {
            Self::AlreadyInvalid { stored }
            | Self::Marked { stored }
            | Self::OnMainChain { stored } => stored,
        }
    }
}

/// What's left to check of a peer's fraud proof, before verifying any proof.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EvidenceScreen {
    /// Already have a proof against this block.
    Duplicate,
    /// Too little work (or a future timestamp) to be worth a PoW check or storing.
    Irrelevant,
    /// Header is stored, so its PoW was already checked.
    Stored,
    /// Context checks passed; check PoW with this seed's engine (outside the
    /// chain lock).
    CheckPow([u8; 64]),
}

/// Whether a connect failure proves the block invalid. Storage errors and
/// bodies that don't match the header must never mark it invalid.
fn condemns(e: &StorageError) -> bool {
    match e {
        StorageError::Ledger(LedgerError::Store(_)) => false,
        StorageError::Ledger(_) | StorageError::Consensus(_) | StorageError::KnownInvalid => true,
        _ => false,
    }
}

fn below_checkpoint(height: u64) -> StorageError {
    StorageError::Consensus(ConsensusError::Header(format!(
        "block at height {height} forks at or below a release checkpoint"
    )))
}

/// Work of this block alone, from its context-checked difficulty.
fn block_work(header: &Header) -> Result<BigUint, StorageError> {
    Ok(work_for_difficulty(&header.difficulty).map_err(ConsensusError::from)?)
}

/// Per-block state that headers alone can't give.
struct Checkpoint {
    minted: u64,
    treasury_unclaimed: u64,
    treasury_claimed: u64,
    last_claim_height: u64,
    coinbase_cm: Hash48,
    /// The block's treasury claim note, if any.
    claim_cm: Option<Hash48>,
    tree: CommitmentTree,
}

impl Checkpoint {
    /// After applying a block with `coinbase`, giving `next`.
    fn after(next: &ChainState, coinbase: &Coinbase, params: &ChainParams) -> Self {
        Self {
            minted: next.minted,
            treasury_unclaimed: next.treasury_unclaimed,
            treasury_claimed: next.treasury_claimed,
            last_claim_height: next.last_claim_height,
            coinbase_cm: coinbase.output.cm,
            claim_cm: coinbase.claim_cm(params.chain_id, &params.treasury.inner),
            tree: next.tree.clone(),
        }
    }

    fn encode(&self) -> Vec<u8> {
        let mut out = self.minted.to_le_bytes().to_vec();
        out.extend_from_slice(&self.treasury_unclaimed.to_le_bytes());
        out.extend_from_slice(&self.treasury_claimed.to_le_bytes());
        out.extend_from_slice(&self.last_claim_height.to_le_bytes());
        out.extend_from_slice(&self.coinbase_cm);
        match &self.claim_cm {
            Some(cm) => {
                out.push(1);
                out.extend_from_slice(cm);
            }
            None => out.push(0),
        }
        out.extend_from_slice(&self.tree.encode());
        out
    }

    fn decode(bytes: &[u8]) -> Result<Self, StorageError> {
        let mut r = Reader::new(bytes);
        let minted = r.u64()?;
        let treasury_unclaimed = r.u64()?;
        let treasury_claimed = r.u64()?;
        let last_claim_height = r.u64()?;
        let coinbase_cm = r.array()?;
        let claim_cm = match r.u8()? {
            0 => None,
            1 => Some(r.array()?),
            _ => return Err(StorageError::Corrupt("bad checkpoint claim flag".into())),
        };
        let tree = CommitmentTree::decode_from(&mut r)?;
        r.finish()?;
        Ok(Self {
            minted,
            treasury_unclaimed,
            treasury_claimed,
            last_claim_height,
            coinbase_cm,
            claim_cm,
            tree,
        })
    }
}

fn get_header<T: ReadableTable<Bytes, Bytes>>(
    t: &T,
    hash: &Hash48,
) -> Result<Option<Header>, StorageError> {
    Ok(match t.get(hash.as_slice())? {
        Some(v) => Some(Header::decode(v.value())?),
        None => None,
    })
}

fn missing_header(hash: &Hash48) -> StorageError {
    StorageError::Corrupt(format!(
        "missing header {}",
        mozaga_primitives::to_hex(hash)
    ))
}

fn need_header<T: ReadableTable<Bytes, Bytes>>(
    t: &T,
    hash: &Hash48,
) -> Result<Header, StorageError> {
    get_header(t, hash)?.ok_or_else(|| missing_header(hash))
}

/// Parent and newest-first median-time window. Only the offered header's
/// immediate parent may be unknown; a gap farther back is corruption.
fn header_history(
    parent_hash: &Hash48,
    median_time_blocks: usize,
    lookup: impl Fn(&Hash48) -> Result<Option<Header>, StorageError>,
) -> Result<(Header, Vec<u64>), StorageError> {
    let parent = lookup(parent_hash)?.ok_or(StorageError::Orphan(*parent_hash))?;
    let mut timestamps = vec![parent.timestamp];
    let (mut height, mut next) = (parent.height, parent.parent);
    while timestamps.len() < median_time_blocks && height > 0 {
        let ancestor = lookup(&next)?.ok_or_else(|| missing_header(&next))?;
        timestamps.push(ancestor.timestamp);
        (height, next) = (ancestor.height, ancestor.parent);
    }
    Ok((parent, timestamps))
}

fn need_block<T: ReadableTable<Bytes, Bytes>>(t: &T, hash: &Hash48) -> Result<Block, StorageError> {
    let v = t
        .get(hash.as_slice())?
        .ok_or_else(|| StorageError::Corrupt("missing block body".into()))?;
    Ok(Block::decode(v.value())?)
}

fn need_compact<T: ReadableTable<Bytes, Bytes>>(
    t: &T,
    hash: &Hash48,
) -> Result<CompactBlock, StorageError> {
    let v = t
        .get(hash.as_slice())?
        .ok_or_else(|| StorageError::Corrupt("missing block body".into()))?;
    Ok(CompactBlock::decode(v.value())?)
}

fn need_checkpoint<T: ReadableTable<Bytes, Bytes>>(
    t: &T,
    hash: &Hash48,
) -> Result<Checkpoint, StorageError> {
    let v = t
        .get(hash.as_slice())?
        .ok_or_else(|| StorageError::Corrupt("missing checkpoint".into()))?;
    Checkpoint::decode(v.value())
}

fn read_u64(bytes: &[u8], what: &str) -> Result<u64, StorageError> {
    Ok(u64::from_le_bytes(bytes.try_into().map_err(|_| {
        StorageError::Corrupt(format!("bad {what}"))
    })?))
}

fn to_hash(bytes: &[u8]) -> Result<Hash48, StorageError> {
    bytes
        .try_into()
        .map_err(|_| StorageError::Corrupt("bad hash length".into()))
}

/// Consensus state after block `hash`, from its checkpoint and ancestors.
fn state_at<H, C>(
    headers: &H,
    checkpoints: &C,
    params: &ChainParams,
    hash: &Hash48,
) -> Result<ChainState, StorageError>
where
    H: ReadableTable<Bytes, Bytes>,
    C: ReadableTable<Bytes, Bytes>,
{
    let tip = need_header(headers, hash)?;
    let cp = need_checkpoint(checkpoints, hash)?;
    let depth = (params.anchor_window as usize)
        .max(params.median_time_blocks)
        .max(params.coinbase_maturity as usize);
    let mut chain = vec![(tip.clone(), *hash)];
    while chain.len() < depth {
        let (h, _) = &chain[chain.len() - 1];
        if h.height == 0 {
            break;
        }
        let parent = h.parent;
        chain.push((need_header(headers, &parent)?, parent));
    }
    chain.reverse();
    let tail = |n: usize| &chain[chain.len().saturating_sub(n)..];
    let mut immature = VecDeque::new();
    for (h, hh) in tail(params.coinbase_maturity as usize) {
        if h.height > 0 {
            let c = need_checkpoint(checkpoints, hh)?;
            immature.push_back((h.height, c.coinbase_cm));
            if let Some(cm) = c.claim_cm {
                immature.push_back((h.height, cm));
            }
        }
    }
    Ok(ChainState {
        tip_hash: *hash,
        tree: cp.tree,
        minted: cp.minted,
        treasury_unclaimed: cp.treasury_unclaimed,
        treasury_claimed: cp.treasury_claimed,
        last_claim_height: cp.last_claim_height,
        recent_roots: tail(params.anchor_window as usize)
            .iter()
            .map(|(h, _)| h.commitment_root)
            .collect(),
        recent_timestamps: tail(params.median_time_blocks)
            .iter()
            .map(|(h, _)| h.timestamp)
            .collect(),
        immature_coinbase: immature,
        tip,
    })
}

/// Result of `ChainDb::prepare_headers`.
#[derive(Debug)]
pub struct PreparedHeaders {
    /// Context-checked headers not yet stored, in order.
    pub new: Vec<Header>,
    /// `new[..pow_from]` lead to a release checkpoint and skip PoW; check the
    /// rest with `seeds`.
    pub pow_from: usize,
    pub seeds: Vec<[u8; 64]>,
    /// How many offered headers are stored or in `new`; the rest start at one
    /// ahead of the local clock.
    pub accepted: usize,
}

pub struct ChainDb {
    db: Database,
    params: ChainParams,
    genesis: Hash48,
    state: ChainState,
    engines: Arc<SeedEngines>,
    /// First main-chain height not yet pruned; 0 if nothing was pruned.
    pruned_below: AtomicU64,
    /// (target, tip, height -> hash) of the branch below a heavier stored
    /// header being downloaded; valid while the tip stays.
    branch: Option<(Hash48, Hash48, HashMap<u64, Hash48>)>,
    /// Operator's chain choice: the block (height, hash) right after the fork
    /// it settles. Only chains through it are followed past its height.
    selected: Option<(u64, Hash48)>,
}

impl std::fmt::Debug for ChainDb {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "ChainDb({}, height {})",
            self.params.name,
            self.state.height()
        )
    }
}

impl ChainDb {
    pub fn open(
        path: impl AsRef<Path>,
        params: ChainParams,
        genesis: &Header,
    ) -> Result<Self, StorageError> {
        Self::init(Database::create(path)?, params, genesis)
    }

    pub fn open_in_memory(params: ChainParams, genesis: &Header) -> Result<Self, StorageError> {
        let db = Database::builder().create_with_backend(redb::backends::InMemoryBackend::new())?;
        Self::init(db, params, genesis)
    }

    fn init(db: Database, params: ChainParams, genesis: &Header) -> Result<Self, StorageError> {
        let genesis_hash = genesis.hash();
        let w = db.begin_write()?;
        {
            let mut meta = w.open_table(META)?;
            let stored = meta.get("genesis")?.map(|v| v.value().to_vec());
            match stored {
                Some(g) if g != genesis_hash => return Err(StorageError::WrongNetwork),
                Some(_) => {}
                None => {
                    ChainState::genesis(genesis, &params)?;
                    w.open_table(HEADERS)?
                        .insert(genesis_hash.as_slice(), genesis.encode().as_slice())?;
                    w.open_table(MAIN)?.insert(0, genesis_hash.as_slice())?;
                    let cp = Checkpoint {
                        minted: 0,
                        treasury_unclaimed: 0,
                        treasury_claimed: 0,
                        last_claim_height: 0,
                        coinbase_cm: ZERO_HASH,
                        claim_cm: None,
                        tree: CommitmentTree::new(),
                    };
                    w.open_table(CHECKPOINTS)?
                        .insert(genesis_hash.as_slice(), cp.encode().as_slice())?;
                    meta.insert("genesis", genesis_hash.as_slice())?;
                    meta.insert("tip", genesis_hash.as_slice())?;
                    meta.insert("chain_id", params.chain_id.to_le_bytes().as_slice())?;
                }
            }
            for t in [BLOCKS, PRUNED, INVALID, SMT] {
                w.open_table(t)?;
            }
            w.open_table(EVIDENCE)?;
            let format = meta.get("compact_format")?.map(|v| v.value().to_vec());
            match format {
                Some(f) if read_u64(&f, "compact_format")? == COMPACT_FORMAT => {}
                None if w.open_table(PRUNED)?.is_empty()? => {
                    meta.insert("compact_format", COMPACT_FORMAT.to_le_bytes().as_slice())?;
                }
                _ => {
                    return Err(StorageError::Corrupt(
                        "this database uses an older format; delete chain.redb and resync".into(),
                    ));
                }
            }
        }
        w.commit()?;
        let r = db.begin_read()?;
        let meta = r.open_table(META)?;
        if meta.get("chain_id")?.map(|v| v.value().to_vec())
            != Some(params.chain_id.to_le_bytes().to_vec())
        {
            return Err(StorageError::WrongNetwork);
        }
        let tip = to_hash(
            meta.get("tip")?
                .ok_or_else(|| StorageError::Corrupt("no tip".into()))?
                .value(),
        )?;
        let state = state_at(
            &r.open_table(HEADERS)?,
            &r.open_table(CHECKPOINTS)?,
            &params,
            &tip,
        )?;
        let pruned_below = match meta.get("pruned_below")? {
            Some(v) => read_u64(v.value(), "pruned_below")?,
            None => 0,
        };
        let selected = match meta.get("selected")? {
            Some(v) => {
                let b = v.value();
                if b.len() != 56 {
                    return Err(StorageError::Corrupt("bad selected chain".into()));
                }
                Some((read_u64(&b[..8], "selected height")?, to_hash(&b[8..])?))
            }
            None => None,
        };
        drop(meta);
        drop(r);
        let engines = Arc::new(SeedEngines::new(params.clone()));
        let db = Self {
            db,
            params,
            genesis: genesis_hash,
            state,
            engines,
            pruned_below: AtomicU64::new(pruned_below),
            branch: None,
            selected,
        };
        db.pin_tip_engine();
        Ok(db)
    }

    pub fn params(&self) -> &ChainParams {
        &self.params
    }

    pub fn state(&self) -> &ChainState {
        &self.state
    }

    pub fn tip(&self) -> &Header {
        &self.state.tip
    }

    pub fn header(&self, hash: &Hash48) -> Result<Option<Header>, StorageError> {
        get_header(&self.db.begin_read()?.open_table(HEADERS)?, hash)
    }

    /// Full block with proofs; `None` if unknown or pruned.
    pub fn block(&self, hash: &Hash48) -> Result<Option<Block>, StorageError> {
        let r = self.db.begin_read()?;
        let t = r.open_table(BLOCKS)?;
        Ok(match t.get(hash.as_slice())? {
            Some(v) => Some(Block::decode(v.value())?),
            None => None,
        })
    }

    /// Proof-free view of a stored block, pruned or not.
    pub fn compact_block(&self, hash: &Hash48) -> Result<Option<CompactBlock>, StorageError> {
        let r = self.db.begin_read()?;
        if let Some(v) = r.open_table(BLOCKS)?.get(hash.as_slice())? {
            return Ok(Some(CompactBlock::from_block(&Block::decode(v.value())?)));
        }
        Ok(match r.open_table(PRUNED)?.get(hash.as_slice())? {
            Some(v) => Some(CompactBlock::decode(v.value())?),
            None => None,
        })
    }

    /// Body is stored, with or without proofs.
    pub fn has_body(&self, hash: &Hash48) -> Result<bool, StorageError> {
        let r = self.db.begin_read()?;
        Ok(r.open_table(BLOCKS)?.get(hash.as_slice())?.is_some()
            || r.open_table(PRUNED)?.get(hash.as_slice())?.is_some())
    }

    /// Genesis, or body stored. A header alone does not count.
    pub fn has_block(&self, hash: &Hash48) -> Result<bool, StorageError> {
        Ok(*hash == self.genesis || self.has_body(hash)?)
    }

    /// Stored with proofs pruned.
    pub fn is_pruned(&self, hash: &Hash48) -> Result<bool, StorageError> {
        let r = self.db.begin_read()?;
        Ok(r.open_table(PRUNED)?.get(hash.as_slice())?.is_some())
    }

    /// First main-chain height that still has proofs; 0 if nothing was pruned.
    pub fn pruned_below(&self) -> u64 {
        self.pruned_below.load(Ordering::SeqCst)
    }

    /// Drops proofs of up to `max_blocks` main-chain blocks more than `depth`
    /// below the tip, oldest first. Returns how many heights were processed.
    pub fn prune(&self, depth: u64, max_blocks: usize) -> Result<usize, StorageError> {
        let Some(last) = self.state.height().checked_sub(depth) else {
            return Ok(0);
        };
        let mut next = self.pruned_below().max(1);
        if next > last || max_blocks == 0 {
            return Ok(0);
        }
        let start = next;
        let w = self.db.begin_write()?;
        {
            let main = w.open_table(MAIN)?;
            let mut blocks = w.open_table(BLOCKS)?;
            let mut pruned = w.open_table(PRUNED)?;
            while next <= last && next - start < max_blocks as u64 {
                let hash = to_hash(
                    main.get(next)?
                        .ok_or_else(|| StorageError::Corrupt("main chain gap".into()))?
                        .value(),
                )?;
                let body = blocks.remove(hash.as_slice())?.map(|v| v.value().to_vec());
                if let Some(bytes) = body {
                    let compact = CompactBlock::from_block(&Block::decode(&bytes)?);
                    pruned.insert(hash.as_slice(), compact.encode().as_slice())?;
                }
                next += 1;
            }
            w.open_table(META)?
                .insert("pruned_below", next.to_le_bytes().as_slice())?;
        }
        w.commit()?;
        self.pruned_below.store(next, Ordering::SeqCst);
        Ok((next - start) as usize)
    }

    pub fn hash_at(&self, height: u64) -> Result<Option<Hash48>, StorageError> {
        let r = self.db.begin_read()?;
        let t = r.open_table(MAIN)?;
        Ok(match t.get(height)? {
            Some(v) => Some(to_hash(v.value())?),
            None => None,
        })
    }

    pub fn is_spent(&self, nf: &Nullifier) -> Result<bool, StorageError> {
        let smt = ReadSmt(self.db.begin_read()?.open_table(SMT)?);
        Ok(lsmt::contains(&smt, nf)?)
    }

    /// Mempool admission against the current tip.
    pub fn check_transaction<V: ProofVerifier + ?Sized>(
        &self,
        tx: &Transaction,
        verifier: &V,
    ) -> Result<(), StorageError> {
        let smt = ReadSmt(self.db.begin_read()?.open_table(SMT)?);
        Ok(self
            .state
            .check_transaction(tx, &self.params, &smt, verifier)?)
    }

    /// Commitment and nullifier roots for a block template on the tip.
    pub fn template_roots(&self, txs: &[Transaction]) -> Result<(Hash48, Hash48), StorageError> {
        let w = self.db.begin_write()?;
        let roots = {
            let mut table = w.open_table(SMT)?;
            let mut smt = WriteSmt(&mut table);
            self.state
                .template_roots(txs, &self.params, self.state.height() + 1, &mut smt)?
        };
        w.abort()?;
        Ok(roots)
    }

    /// Zaga seed for a child of `parent_hash` at `height`, on that branch.
    pub fn seed_for(&self, parent_hash: &Hash48, height: u64) -> Result<[u8; 64], StorageError> {
        let r = self.db.begin_read()?;
        let headers = r.open_table(HEADERS)?;
        let main = r.open_table(MAIN)?;
        self.seed_in(&headers, &main, &HashMap::new(), parent_hash, height)
    }

    /// `seed_for`, also following unstored headers in `batch`.
    fn seed_in(
        &self,
        headers: &impl ReadableTable<Bytes, Bytes>,
        main: &impl ReadableTable<u64, Bytes>,
        batch: &HashMap<Hash48, &Header>,
        parent_hash: &Hash48,
        height: u64,
    ) -> Result<[u8; 64], StorageError> {
        let lookup = |hash: &Hash48| match batch.get(hash) {
            Some(h) => Ok((*h).clone()),
            None => need_header(headers, hash),
        };
        let source = seed_source_height(height, &self.params);
        let mut hash = *parent_hash;
        let mut h = lookup(&hash)?;
        loop {
            if h.height == source {
                break;
            }
            if main.get(h.height)?.map(|v| v.value().to_vec()).as_deref() == Some(hash.as_slice()) {
                hash = to_hash(
                    main.get(source)?
                        .ok_or_else(|| StorageError::Corrupt("main chain gap".into()))?
                        .value(),
                )?;
                break;
            }
            hash = h.parent;
            h = lookup(&hash)?;
        }
        Ok(seed_for_height(height, &hash, &self.params))
    }

    pub fn engine_for(&self, parent_hash: &Hash48, height: u64) -> Result<Engine, StorageError> {
        Ok(self.engines.engine(&self.seed_for(parent_hash, height)?)?)
    }

    /// Engine cache, for checking PoW without holding the chain.
    pub fn engines(&self) -> Arc<SeedEngines> {
        self.engines.clone()
    }

    /// Header context and PoW for a block whose parent is stored. Stored
    /// headers already passed PoW.
    fn check_header(&self, header: &Header, now: u64) -> Result<(), StorageError> {
        if !self.check_context(header, now)? {
            verify_pow(header, &self.engine_for(&header.parent, header.height)?)?;
        }
        Ok(())
    }

    /// Height of the highest stored release checkpoint. Headers are stored parent
    /// first, so its chain is all stored and any new header at or below it is a fork.
    fn checkpoint_floor(
        &self,
        headers: &impl ReadableTable<Bytes, Bytes>,
    ) -> Result<Option<u64>, StorageError> {
        for (height, hash) in self.params.checkpoints.iter().rev() {
            if headers.get(hash.as_slice())?.is_some() {
                return Ok(Some(*height));
            }
        }
        Ok(None)
    }

    /// Min total work for a new header to be stored (`HEADER_WORK_MARGIN`).
    /// None while the main chain is off the selection, which may be lighter.
    fn work_floor(&self) -> Result<BigUint, StorageError> {
        if !self.main_selected()? {
            return Ok(BigUint::from(0u32));
        }
        let tip = &self.state.tip;
        let margin = block_work(tip)? * HEADER_WORK_MARGIN;
        Ok(if tip.total_work > margin {
            &tip.total_work - margin
        } else {
            BigUint::from(0u32)
        })
    }

    /// Context checks of `check_header`; true if already stored (no PoW needed).
    /// `Ignored` if ahead of the local clock, or new and below `work_floor`.
    fn check_context(&self, header: &Header, now: u64) -> Result<bool, StorageError> {
        if header.timestamp > now.saturating_add(self.params.future_drift) {
            return Err(StorageError::Ignored("timestamp ahead of the local clock"));
        }
        let r = self.db.begin_read()?;
        let headers = r.open_table(HEADERS)?;
        let stored = headers.get(header.hash().as_slice())?.is_some();
        if !stored
            && self
                .checkpoint_floor(&headers)?
                .is_some_and(|floor| header.height <= floor)
        {
            return Err(below_checkpoint(header.height));
        }
        let (parent, timestamps) =
            header_history(&header.parent, self.params.median_time_blocks, |hash| {
                get_header(&headers, hash)
            })?;
        drop(headers);
        drop(r);
        verify_header_context(
            header,
            &HeaderContext {
                parent: &parent,
                recent_timestamps: &timestamps,
                now,
            },
            &self.params,
        )?;
        if !stored && header.total_work < self.work_floor()? {
            return Err(StorageError::Ignored("too little work"));
        }
        Ok(stored)
    }

    /// Checks a peer's header before fetching its body. Clock skew isn't
    /// misbehaviour: future or too-light headers are `Ignored`.
    pub fn precheck_header(&self, header: &Header, now: u64) -> Result<(), StorageError> {
        if self.is_invalid(&header.hash())? || self.is_invalid(&header.parent)? {
            return Err(StorageError::KnownInvalid);
        }
        self.check_header(header, now)
    }

    /// Checks and stores a peer's header so its children can be checked before
    /// any body arrives (header-first sync). False if already stored.
    pub fn accept_header(&self, header: &Header, now: u64) -> Result<bool, StorageError> {
        Ok(self.accept_headers(std::slice::from_ref(header), now)? == 1)
    }

    /// `accept_header` for a header chain whose first parent is stored: parallel
    /// PoW, one commit, all or nothing. Returns how many were new.
    pub fn accept_headers(&self, headers: &[Header], now: u64) -> Result<usize, StorageError> {
        let p = self.prepare_headers(headers, now)?;
        verify_pow_batch(&self.engines, &p.new[p.pow_from..], &p.seeds)?;
        self.store_headers(&p.new)
    }

    /// Context-checks `headers`; returns the unstored ones and seeds for the PoW
    /// the caller must check. Headers up to a release checkpoint in the batch
    /// skip PoW (assume-valid). Stops before the first header ahead of the clock;
    /// `Ignored` if that's the first, or if the last new one is below `work_floor`.
    pub fn prepare_headers(
        &self,
        headers: &[Header],
        now: u64,
    ) -> Result<PreparedHeaders, StorageError> {
        let hashes: Vec<Hash48> = headers.iter().map(Header::hash).collect();
        let pinned = checkpoint_prefix(headers, &hashes, &self.params.checkpoints);
        let r = self.db.begin_read()?;
        let table = r.open_table(HEADERS)?;
        let main = r.open_table(MAIN)?;
        let invalid = r.open_table(INVALID)?;
        let floor = self.checkpoint_floor(&table)?;
        let floor_work = self.work_floor()?;
        let mut batch: HashMap<Hash48, &Header> = HashMap::new();
        let mut out = PreparedHeaders {
            new: Vec::new(),
            pow_from: 0,
            seeds: Vec::new(),
            accepted: 0,
        };
        // (hash, epoch, seed) of the previous header whose seed was computed.
        let mut prev: Option<(Hash48, u64, [u8; 64])> = None;
        for (k, (header, &hash)) in headers.iter().zip(&hashes).enumerate() {
            if header.timestamp > now.saturating_add(self.params.future_drift) {
                if k == 0 {
                    return Err(StorageError::Ignored("timestamp ahead of the local clock"));
                }
                break;
            }
            out.accepted = k + 1;
            if invalid.get(hash.as_slice())?.is_some()
                || invalid.get(header.parent.as_slice())?.is_some()
            {
                return Err(StorageError::KnownInvalid);
            }
            if table.get(hash.as_slice())?.is_some() {
                continue;
            }
            if floor.is_some_and(|f| header.height <= f) {
                return Err(below_checkpoint(header.height));
            }
            let lookup = |hash: &Hash48| match batch.get(hash) {
                Some(h) => Ok(Some((*h).clone())),
                None => get_header(&table, hash),
            };
            let (parent, timestamps) =
                header_history(&header.parent, self.params.median_time_blocks, lookup)?;
            verify_header_context(
                header,
                &HeaderContext {
                    parent: &parent,
                    recent_timestamps: &timestamps,
                    now,
                },
                &self.params,
            )?;
            if k < pinned {
                out.pow_from += 1;
            } else {
                let epoch = epoch_of(header.height, &self.params);
                let seed = match prev {
                    Some((p, e, seed)) if p == header.parent && e == epoch => seed,
                    _ => self.seed_in(&table, &main, &batch, &header.parent, header.height)?,
                };
                prev = Some((hash, epoch, seed));
                out.seeds.push(seed);
            }
            batch.insert(hash, header);
            out.new.push(header.clone());
        }
        if out
            .new
            .last()
            .is_some_and(|last| last.total_work < floor_work)
        {
            return Err(StorageError::Ignored("too little work"));
        }
        Ok(out)
    }

    /// Stores headers that passed `prepare_headers` and the PoW check.
    pub fn store_headers(&self, headers: &[Header]) -> Result<usize, StorageError> {
        if headers.is_empty() {
            return Ok(0);
        }
        let w = self.db.begin_write()?;
        {
            let mut table = w.open_table(HEADERS)?;
            for h in headers {
                table.insert(h.hash().as_slice(), h.encode().as_slice())?;
            }
        }
        w.commit()?;
        Ok(headers.len())
    }

    /// Connects a tip child without verifying proofs (compact sync). It must be
    /// `history_window` below stored header `until`, which needs `min_chain_work`.
    /// The caller checks that `until`'s chain contains this block.
    pub fn accept_compact_block(
        &mut self,
        block: &CompactBlock,
        until: &Hash48,
        now: u64,
    ) -> Result<AcceptOutcome, StorageError> {
        let hash = block.header.hash();
        if self.is_invalid(&hash)? || self.is_invalid(&block.header.parent)? {
            return Err(StorageError::KnownInvalid);
        }
        if self.has_block(&hash)? {
            return Ok(AcceptOutcome::AlreadyKnown);
        }
        if block.header.parent != self.state.tip_hash {
            return Err(StorageError::NotNext);
        }
        let until = self.header(until)?.ok_or(StorageError::InsideWindow)?;
        let w = self.db.begin_write()?;
        let (next, summary) = match self.write_compact(&w, &self.state, block, &until, now) {
            Ok(x) => x,
            Err(e) => {
                w.abort()?;
                // Txids commit to every field, so once they match `tx_root`
                // a ledger failure is the block's fault.
                if matches!(e, StorageError::Ledger(_)) && condemns(&e) {
                    self.mark_invalid(&hash, &e.to_string())?;
                }
                return Err(e);
            }
        };
        let pruned_below = self.pruned_below().max(block.header.height + 1);
        w.open_table(META)?
            .insert("pruned_below", pruned_below.to_le_bytes().as_slice())?;
        w.commit()?;
        self.state = next;
        self.pruned_below.store(pruned_below, Ordering::SeqCst);
        self.pin_tip_engine();
        Ok(AcceptOutcome::Connected {
            connected: vec![summary],
            disconnected: Vec::new(),
        })
    }

    /// `accept_compact_block` for consecutive blocks in one commit; a stored
    /// prefix is skipped. On failure, retries one by one so the bad block gets
    /// marked. Returns how many are connected and the error that stopped the rest.
    pub fn accept_compact_blocks(
        &mut self,
        blocks: &[CompactBlock],
        until: &Hash48,
        now: u64,
    ) -> (usize, Option<StorageError>) {
        match self.connect_compact_batch(blocks, until, now) {
            Ok(()) => return (blocks.len(), None),
            Err(e) => tracing::debug!("compact batch rolled back: {e}"),
        }
        for (n, block) in blocks.iter().enumerate() {
            if let Err(e) = self.accept_compact_block(block, until, now) {
                return (n, Some(e));
            }
        }
        (blocks.len(), None)
    }

    fn connect_compact_batch(
        &mut self,
        blocks: &[CompactBlock],
        until: &Hash48,
        now: u64,
    ) -> Result<(), StorageError> {
        let Some(last) = blocks.last() else {
            return Ok(());
        };
        if self.is_invalid(&blocks[0].header.parent)? {
            return Err(StorageError::KnownInvalid);
        }
        let until = self.header(until)?.ok_or(StorageError::InsideWindow)?;
        let started = Instant::now();
        let w = self.db.begin_write()?;
        let mut state = self.state.clone();
        let mut written = 0;
        for block in blocks {
            let hash = block.header.hash();
            if self.is_invalid(&hash)? {
                w.abort()?;
                return Err(StorageError::KnownInvalid);
            }
            if self.has_block(&hash)? {
                // Only a stored prefix (a range sent again) is skipped.
                if written == 0 {
                    continue;
                }
                w.abort()?;
                return Err(StorageError::NotNext);
            }
            match self.write_compact(&w, &state, block, &until, now) {
                Ok((next, _)) => state = next,
                Err(e) => {
                    w.abort()?;
                    return Err(e);
                }
            }
            written += 1;
        }
        if written == 0 {
            w.abort()?;
            return Ok(());
        }
        let applied_at = started.elapsed();
        let pruned_below = self.pruned_below().max(last.header.height + 1);
        w.open_table(META)?
            .insert("pruned_below", pruned_below.to_le_bytes().as_slice())?;
        w.commit()?;
        tracing::debug!(
            height = last.header.height,
            count = written,
            apply_us = applied_at.as_micros() as u64,
            write_us = (started.elapsed() - applied_at).as_micros() as u64,
            "compact blocks committed"
        );
        self.state = state;
        self.pruned_below.store(pruned_below, Ordering::SeqCst);
        self.pin_tip_engine();
        Ok(())
    }

    /// Keeps the next tip block's engine cached while other epochs are checked.
    fn pin_tip_engine(&self) {
        match self.seed_for(&self.state.tip_hash, self.state.height() + 1) {
            Ok(seed) => self.engines.pin(&seed),
            Err(e) => tracing::warn!("cannot compute the tip's Zaga seed: {e}"),
        }
    }

    /// Checks `block` as a child of `state`'s tip and writes it into `w`, except
    /// `pruned_below`. Leaves `w` dirty on error.
    fn write_compact(
        &self,
        w: &WriteTransaction,
        state: &ChainState,
        block: &CompactBlock,
        until: &Header,
        now: u64,
    ) -> Result<(ChainState, BlockSummary), StorageError> {
        if block.header.parent != state.tip_hash {
            return Err(StorageError::NotNext);
        }
        if let Some((height, pin)) = self.selected
            && block.header.height == height
            && block.header.hash() != pin
        {
            return Err(StorageError::NotSelected);
        }
        if until.height
            < block
                .header
                .height
                .saturating_add(self.params.history_window)
            || until.total_work < self.params.min_chain_work
        {
            return Err(StorageError::InsideWindow);
        }
        if block.header.tx_root != merkle_root(&block.txids()) {
            return Err(StorageError::Mismatch);
        }
        self.check_header(&block.header, now)?;
        let (next, summary) = {
            let mut table = w.open_table(SMT)?;
            let mut smt = WriteSmt(&mut table);
            state.apply_compact_block(block, now, &self.params, &mut smt)?
        };
        let hash = block.header.hash();
        w.open_table(HEADERS)?
            .insert(hash.as_slice(), block.header.encode().as_slice())?;
        w.open_table(PRUNED)?
            .insert(hash.as_slice(), block.encode().as_slice())?;
        let cp = Checkpoint::after(&next, &block.coinbase, &self.params);
        w.open_table(CHECKPOINTS)?
            .insert(hash.as_slice(), cp.encode().as_slice())?;
        w.open_table(MAIN)?
            .insert(block.header.height, hash.as_slice())?;
        w.open_table(META)?.insert("tip", hash.as_slice())?;
        Ok((next, summary))
    }

    /// Stored fraud proofs, oldest first.
    pub fn evidence(&self) -> Result<Vec<InvalidBlockEvidence>, StorageError> {
        let r = self.db.begin_read()?;
        let t = r.open_table(EVIDENCE)?;
        let mut out = Vec::new();
        for item in t.iter()? {
            let (_, v) = item?;
            out.push(InvalidBlockEvidence::decode(v.value())?);
        }
        Ok(out)
    }

    /// What's left to check of a peer's fraud proof against `header`, before any
    /// proof is verified. Nothing if we hold one or the block is too light: it needs
    /// 1/4 the work of the main block at its height (or the tip). Cheap late-timestamp
    /// blocks must not cost a PoW check (old engines take seconds) or evict proofs.
    pub fn screen_evidence(
        &self,
        header: &Header,
        now: u64,
    ) -> Result<EvidenceScreen, StorageError> {
        let hash = header.hash();
        if self.evidence()?.iter().any(|e| e.header.hash() == hash) {
            return Ok(EvidenceScreen::Duplicate);
        }
        if self.is_invalid(&header.parent)? {
            return Err(StorageError::KnownInvalid);
        }
        if self.hash_at(header.height)? == Some(hash) {
            return Ok(EvidenceScreen::Stored);
        }
        // Clock skew isn't misbehaviour: ignore too-new blocks, don't refuse them.
        if header.timestamp > now.saturating_add(self.params.future_drift) {
            return Ok(EvidenceScreen::Irrelevant);
        }
        let stored = match self.check_context(header, now) {
            Err(StorageError::Ignored(_)) => return Ok(EvidenceScreen::Irrelevant),
            r => r?,
        };
        if !self.evidence_relevant(header)? {
            return Ok(EvidenceScreen::Irrelevant);
        }
        Ok(if stored {
            EvidenceScreen::Stored
        } else {
            EvidenceScreen::CheckPow(self.seed_for(&header.parent, header.height)?)
        })
    }

    fn evidence_relevant(&self, header: &Header) -> Result<bool, StorageError> {
        let reference = match self.hash_at(header.height)? {
            Some(h) => need_header(&self.db.begin_read()?.open_table(HEADERS)?, &h)?,
            None => self.state.tip.clone(),
        };
        Ok(block_work(header)? * 4u32 >= block_work(&reference)?)
    }

    /// Side block worth its body on its own: within `SIDE_BODY_MARGIN` tip blocks'
    /// work of the tip, and at least 1/4 the work of the main block at its height.
    fn close_to_tip(&self, header: &Header) -> Result<bool, StorageError> {
        let margin = block_work(&self.state.tip)? * SIDE_BODY_MARGIN;
        Ok(&header.total_work + margin >= self.state.tip.total_work
            && self.evidence_relevant(header)?)
    }

    /// Whether `header` leads to a heavier tip or an explicit selection we
    /// haven't reached yet. Keep even the bodies before a lighter pin: without
    /// them the selected block cannot connect. Cache per tip and selection.
    fn leads_to(&mut self, toward: &Hash48, header: &Header) -> Result<bool, StorageError> {
        let tip = self.state.tip_hash;
        let cached = self
            .branch
            .as_ref()
            .is_some_and(|(t, at, _)| t == toward && *at == tip);
        if !cached {
            let r = self.db.begin_read()?;
            let headers = r.open_table(HEADERS)?;
            let main = r.open_table(MAIN)?;
            let mut path = HashMap::new();
            if let Some(mut h) = get_header(&headers, toward)?
                && (h.total_work > self.state.tip.total_work
                    || (!self.main_selected()? && self.on_selected(&h, toward)? == Some(true)))
            {
                let mut cur = *toward;
                while cur != self.genesis
                    && main.get(h.height)?.map(|v| v.value().to_vec()).as_deref()
                        != Some(cur.as_slice())
                {
                    path.insert(h.height, cur);
                    cur = h.parent;
                    h = need_header(&headers, &cur)?;
                }
            }
            self.branch = Some((*toward, tip, path));
        }
        Ok(self
            .branch
            .as_ref()
            .and_then(|(_, _, path)| path.get(&header.height))
            == Some(&header.hash()))
    }

    /// Stores a fraud proof for peers. When full, evicts the lightest side block's
    /// proof (oldest on ties); main-chain proofs never make way for side blocks.
    /// False if not stored.
    fn record_evidence(&self, ev: &InvalidBlockEvidence) -> Result<bool, StorageError> {
        let hash = ev.header.hash();
        let on_main = |h: &Header| -> Result<bool, StorageError> {
            Ok(self.hash_at(h.height)? == Some(h.hash()))
        };
        let mut stored: Vec<(u64, InvalidBlockEvidence)> = Vec::new();
        {
            let r = self.db.begin_read()?;
            for item in r.open_table(EVIDENCE)?.iter()? {
                let (k, v) = item?;
                stored.push((k.value(), InvalidBlockEvidence::decode(v.value())?));
            }
        }
        if stored.iter().any(|(_, e)| e.header.hash() == hash) {
            return Ok(false);
        }
        let mut evict = None;
        if stored.len() as u64 >= MAX_EVIDENCE {
            let new_main = on_main(&ev.header)?;
            let new_rank = block_work(&ev.header)?;
            // (on main chain, work, sequence): the smallest goes.
            let mut worst: Option<(bool, BigUint, u64)> = None;
            for (k, e) in &stored {
                let key = (on_main(&e.header)?, block_work(&e.header)?, *k);
                if worst.as_ref().is_none_or(|w| key < *w) {
                    worst = Some(key);
                }
            }
            match worst {
                Some((main, rank, k)) if (new_main, &new_rank) >= (main, &rank) => evict = Some(k),
                _ => return Ok(false),
            }
        }
        let w = self.db.begin_write()?;
        {
            let mut meta = w.open_table(META)?;
            let seq = match meta.get("evidence_seq")? {
                Some(v) => read_u64(v.value(), "evidence_seq")?,
                None => 0,
            };
            meta.insert("evidence_seq", (seq + 1).to_le_bytes().as_slice())?;
            let mut t = w.open_table(EVIDENCE)?;
            if let Some(k) = evict {
                t.remove(k)?;
            }
            t.insert(seq, ev.encode().as_slice())?;
        }
        w.commit()?;
        Ok(true)
    }

    /// Applies a fraud proof that `binds` to its header and whose proof failed.
    /// Stored even if the block is already refused, so we can tell peers.
    pub fn reject_by_evidence(
        &self,
        ev: &InvalidBlockEvidence,
    ) -> Result<EvidenceOutcome, StorageError> {
        let hash = ev.header.hash();
        let stored = self.record_evidence(ev)?;
        if self.is_invalid(&hash)? {
            return Ok(EvidenceOutcome::AlreadyInvalid { stored });
        }
        if self.hash_at(ev.header.height)? == Some(hash) {
            return Ok(EvidenceOutcome::OnMainChain { stored });
        }
        self.mark_invalid(&hash, "invalid proof (fraud proof from a peer)")?;
        Ok(EvidenceOutcome::Marked { stored })
    }

    /// Height where the branch ending at stored header `hash` leaves the main chain.
    fn fork_height(&self, hash: &Hash48) -> Result<u64, StorageError> {
        self.fork_with_main(hash, u64::MAX)?
            .ok_or_else(|| missing_header(hash))
    }

    pub fn has_header(&self, hash: &Hash48) -> Result<bool, StorageError> {
        Ok(self
            .db
            .begin_read()?
            .open_table(HEADERS)?
            .get(hash.as_slice())?
            .is_some())
    }

    fn is_invalid(&self, hash: &Hash48) -> Result<bool, StorageError> {
        Ok(self
            .db
            .begin_read()?
            .open_table(INVALID)?
            .get(hash.as_slice())?
            .is_some())
    }

    /// Keeps the header so branches through this block get refused.
    fn mark_invalid(&self, hash: &Hash48, reason: &str) -> Result<(), StorageError> {
        tracing::warn!(hash = %mozaga_primitives::to_hex(hash), reason, "invalid block");
        let w = self.db.begin_write()?;
        w.open_table(INVALID)?
            .insert(hash.as_slice(), reason.as_bytes())?;
        w.open_table(BLOCKS)?.remove(hash.as_slice())?;
        w.commit()?;
        Ok(())
    }

    /// Validates and stores a block; reorgs to it if it now has the most work.
    pub fn accept_block<V: ProofVerifier + ?Sized>(
        &mut self,
        block: &Block,
        now: u64,
        verifier: &V,
    ) -> Result<AcceptOutcome, StorageError> {
        self.accept_block_toward(block, now, verifier, None)
    }

    /// `accept_block` for a branch ending at stored header `toward`. Light side
    /// blocks keep their body only if close to the tip or leading to a heavier
    /// or explicitly selected `toward`; else just the header.
    pub fn accept_block_toward<V: ProofVerifier + ?Sized>(
        &mut self,
        block: &Block,
        now: u64,
        verifier: &V,
        toward: Option<&Hash48>,
    ) -> Result<AcceptOutcome, StorageError> {
        let hash = block.header.hash();
        if self.is_invalid(&hash)? || self.is_invalid(&block.header.parent)? {
            return Err(StorageError::KnownInvalid);
        }
        if self.has_body(&hash)? {
            return Ok(AcceptOutcome::AlreadyKnown);
        }
        let started = Instant::now();
        self.check_header(&block.header, now)?;
        if !self.has_block(&block.header.parent)? {
            return Err(StorageError::Orphan(block.header.parent));
        }
        // A body not matching its header says nothing about the block.
        if block.header.tx_root != merkle_root(&block.txids()) {
            return Err(StorageError::Mismatch);
        }

        let on_pin = self.on_selected(&block.header, &hash)?;
        // While the main chain is off the selection, the selected branch wins
        // even when lighter.
        let prefer = if on_pin == Some(true) && !self.main_selected()? {
            true
        } else {
            is_better_chain(&block.header, self.tip())
        };
        let keep_body = prefer
            || self.close_to_tip(&block.header)?
            || match toward {
                Some(t) => self.leads_to(t, &block.header)?,
                None => false,
            };
        let w = self.db.begin_write()?;
        w.open_table(HEADERS)?
            .insert(hash.as_slice(), block.header.encode().as_slice())?;
        if keep_body {
            w.open_table(BLOCKS)?
                .insert(hash.as_slice(), block.encode().as_slice())?;
        }
        w.commit()?;

        if !prefer {
            return Ok(AcceptOutcome::SideChain);
        }
        let fork_height = self.fork_height(&hash)?;
        // Blocks below `pruned_below` have no proofs and can't be reconnected,
        // so no fork may reach below them.
        if self.state.height() - fork_height > self.params.history_window
            || fork_height + 1 < self.pruned_below()
        {
            return Ok(AcceptOutcome::DeepFork { fork_height });
        }
        if let Some(refused) = self.refuse_reorg(on_pin, fork_height)? {
            return Ok(refused);
        }
        let stored = started.elapsed();
        let outcome = self.connect_branch(&hash, now, verifier)?;
        tracing::debug!(
            height = block.header.height,
            txs = block.txs.len(),
            store_us = stored.as_micros() as u64,
            connect_us = (started.elapsed() - stored).as_micros() as u64,
            "block connected"
        );
        Ok(outcome)
    }

    /// Operator's chain choice: (height, hash) of the first block after the fork.
    pub fn selected(&self) -> Option<(u64, Hash48)> {
        self.selected
    }

    /// Follows only chains through stored header `pin` past its height, and
    /// lets them replace the main chain however deep the fork. Persisted.
    pub fn select(&mut self, pin: &Hash48) -> Result<(), StorageError> {
        let header = self.header(pin)?.ok_or(StorageError::Orphan(*pin))?;
        let mut value = header.height.to_le_bytes().to_vec();
        value.extend_from_slice(pin);
        let w = self.db.begin_write()?;
        w.open_table(META)?.insert("selected", value.as_slice())?;
        w.commit()?;
        self.selected = Some((header.height, *pin));
        self.branch = None;
        Ok(())
    }

    pub fn clear_selection(&mut self) -> Result<(), StorageError> {
        let w = self.db.begin_write()?;
        w.open_table(META)?.remove("selected")?;
        w.commit()?;
        self.selected = None;
        self.branch = None;
        Ok(())
    }

    /// Whether the main chain runs through the selection; true with none.
    fn main_selected(&self) -> Result<bool, StorageError> {
        Ok(match self.selected {
            Some((height, pin)) => self.hash_at(height)? == Some(pin),
            None => true,
        })
    }

    /// Whether `header` (hash `hash`) is on the selected chain; `None` if there's no
    /// selection or `header` is below it. Its parent must be stored.
    fn on_selected(&self, header: &Header, hash: &Hash48) -> Result<Option<bool>, StorageError> {
        let Some((height, pin)) = self.selected else {
            return Ok(None);
        };
        Ok(match header.height.cmp(&height) {
            std::cmp::Ordering::Less => None,
            std::cmp::Ordering::Equal => Some(*hash == pin),
            std::cmp::Ordering::Greater => {
                Some(self.ancestor(&header.parent, height, u64::MAX)? == Some(pin))
            }
        })
    }

    /// Policy refusal of a branch forking at `fork_height`; `on_pin` as from
    /// `on_selected` for its tip. The selected chain is never refused.
    fn refuse_reorg(
        &self,
        on_pin: Option<bool>,
        fork_height: u64,
    ) -> Result<Option<AcceptOutcome>, StorageError> {
        match on_pin {
            Some(true) => return Ok(None),
            Some(false) => return Ok(Some(AcceptOutcome::NotSelected)),
            None => {}
        }
        if let Some((height, _)) = self.selected
            && fork_height < height
            && self.main_selected()?
        {
            return Ok(Some(AcceptOutcome::NotSelected));
        }
        let depth = self.state.height() - fork_height;
        if depth > self.params.max_reorg_depth {
            return Ok(Some(AcceptOutcome::ReorgTooDeep { fork_height, depth }));
        }
        Ok(None)
    }

    /// Ancestor at `height` of stored header `hash`, walking at most `max_steps`
    /// headers off the main chain. `None` if `hash` is lower, unknown, or the
    /// walk runs out.
    pub fn ancestor(
        &self,
        hash: &Hash48,
        height: u64,
        max_steps: u64,
    ) -> Result<Option<Hash48>, StorageError> {
        let r = self.db.begin_read()?;
        let headers = r.open_table(HEADERS)?;
        let main = r.open_table(MAIN)?;
        let mut cur = *hash;
        let Some(mut h) = get_header(&headers, &cur)? else {
            return Ok(None);
        };
        if h.height < height {
            return Ok(None);
        }
        let mut steps = 0;
        while h.height > height {
            if main.get(h.height)?.map(|v| v.value().to_vec()).as_deref() == Some(cur.as_slice()) {
                return Ok(match main.get(height)? {
                    Some(v) => Some(to_hash(v.value())?),
                    None => None,
                });
            }
            if steps == max_steps {
                return Ok(None);
            }
            steps += 1;
            cur = h.parent;
            h = need_header(&headers, &cur)?;
        }
        Ok(Some(cur))
    }

    /// Height where `hash`'s chain leaves the main chain, following at most
    /// `max_steps` parent links; `None` if the start is unknown or the walk runs out.
    pub fn fork_with_main(
        &self,
        hash: &Hash48,
        max_steps: u64,
    ) -> Result<Option<u64>, StorageError> {
        let r = self.db.begin_read()?;
        let headers = r.open_table(HEADERS)?;
        let main = r.open_table(MAIN)?;
        let mut cur = *hash;
        let Some(mut h) = get_header(&headers, &cur)? else {
            return Ok(None);
        };
        let mut remaining = max_steps;
        loop {
            if main
                .get(h.height)?
                .is_some_and(|v| v.value() == cur.as_slice())
            {
                return Ok(Some(h.height));
            }
            if remaining == 0 {
                return Ok(None);
            }
            remaining -= 1;
            cur = h.parent;
            h = need_header(&headers, &cur)?;
        }
    }

    /// Height where stored headers `a` and `b` branch apart, walking at most
    /// `max_steps` headers; `None` if unknown or the walk runs out.
    pub fn fork_point(
        &self,
        a: &Hash48,
        b: &Hash48,
        max_steps: u64,
    ) -> Result<Option<u64>, StorageError> {
        let r = self.db.begin_read()?;
        let headers = r.open_table(HEADERS)?;
        let (Some(mut ha), Some(mut hb)) = (get_header(&headers, a)?, get_header(&headers, b)?)
        else {
            return Ok(None);
        };
        let (mut a, mut b) = (*a, *b);
        for _ in 0..max_steps {
            if a == b {
                return Ok(Some(ha.height));
            }
            if ha.height >= hb.height {
                a = ha.parent;
                ha = need_header(&headers, &a)?;
            } else {
                b = hb.parent;
                hb = need_header(&headers, &b)?;
            }
        }
        Ok(None)
    }

    /// Connects the selected chain up to the last stored body on the way to its
    /// stored header `tip`, however deep the fork. `AlreadyKnown` if there's
    /// nothing to switch to.
    pub fn switch_to_selected<V: ProofVerifier + ?Sized>(
        &mut self,
        tip: &Hash48,
        now: u64,
        verifier: &V,
    ) -> Result<AcceptOutcome, StorageError> {
        let Some((height, pin)) = self.selected else {
            return Ok(AcceptOutcome::AlreadyKnown);
        };
        if self.main_selected()? {
            return Ok(AcceptOutcome::AlreadyKnown);
        }
        let mut path = Vec::new();
        {
            let r = self.db.begin_read()?;
            let headers = r.open_table(HEADERS)?;
            let mut cur = *tip;
            let Some(mut h) = get_header(&headers, &cur)? else {
                return Ok(AcceptOutcome::AlreadyKnown);
            };
            while h.height > height {
                path.push(cur);
                cur = h.parent;
                h = need_header(&headers, &cur)?;
            }
            if cur != pin {
                return Err(StorageError::NotSelected);
            }
            path.push(pin);
        }
        let mut target = None;
        for hash in path.iter().rev() {
            if self.is_invalid(hash)? || !self.has_body(hash)? {
                break;
            }
            target = Some(*hash);
        }
        let Some(target) = target else {
            return Ok(AcceptOutcome::AlreadyKnown);
        };
        let fork_height = self.fork_height(&target)?;
        if self.state.height() - fork_height > self.params.history_window
            || fork_height + 1 < self.pruned_below()
        {
            return Ok(AcceptOutcome::DeepFork { fork_height });
        }
        self.connect_branch(&target, now, verifier)
    }

    /// Makes stored block `target` the tip. On failure, marks the bad block.
    fn connect_branch<V: ProofVerifier + ?Sized>(
        &mut self,
        target: &Hash48,
        now: u64,
        verifier: &V,
    ) -> Result<AcceptOutcome, StorageError> {
        let w = self.db.begin_write()?;
        match self.switch_to(&w, target, now, verifier) {
            Ok((state, connected, disconnected)) => {
                w.commit()?;
                self.state = state;
                self.pin_tip_engine();
                Ok(AcceptOutcome::Connected {
                    connected,
                    disconnected,
                })
            }
            Err((bad, e)) => {
                w.abort()?;
                if let Some(bad) = bad.filter(|_| condemns(&e)) {
                    if let StorageError::Ledger(LedgerError::Tx {
                        index,
                        reason: "invalid proof",
                    }) = &e
                        && let Some(b) = self.block(&bad)?
                        && *index < b.txs.len()
                    {
                        self.record_evidence(&InvalidBlockEvidence::new(&b, *index))?;
                    }
                    self.mark_invalid(&bad, &e.to_string())?;
                }
                Err(e)
            }
        }
    }

    /// Makes `target` the tip inside `w`. On failure, returns the bad block if any.
    #[allow(clippy::type_complexity)]
    fn switch_to<V: ProofVerifier + ?Sized>(
        &self,
        w: &WriteTransaction,
        target: &Hash48,
        now: u64,
        verifier: &V,
    ) -> Result<(ChainState, Vec<BlockSummary>, Vec<Block>), (Option<Hash48>, StorageError)> {
        let fail = |e: StorageError| (None, e);
        let headers = w.open_table(HEADERS).map_err(|e| fail(e.into()))?;
        let blocks = w.open_table(BLOCKS).map_err(|e| fail(e.into()))?;
        let pruned = w.open_table(PRUNED).map_err(|e| fail(e.into()))?;
        let invalid = w.open_table(INVALID).map_err(|e| fail(e.into()))?;
        let mut main = w.open_table(MAIN).map_err(|e| fail(e.into()))?;
        let mut checkpoints = w.open_table(CHECKPOINTS).map_err(|e| fail(e.into()))?;
        let mut smt_table = w.open_table(SMT).map_err(|e| fail(e.into()))?;
        let mut meta = w.open_table(META).map_err(|e| fail(e.into()))?;

        let mut branch = Vec::new();
        let mut cur = *target;
        let fork = loop {
            let h = need_header(&headers, &cur).map_err(fail)?;
            let on_main = main
                .get(h.height)
                .map_err(|e| fail(e.into()))?
                .map(|v| v.value().to_vec());
            if on_main.as_deref() == Some(cur.as_slice()) {
                break (cur, h.height);
            }
            if invalid
                .get(cur.as_slice())
                .map_err(|e| fail(e.into()))?
                .is_some()
            {
                return Err((Some(*target), StorageError::KnownInvalid));
            }
            branch.push(cur);
            cur = h.parent;
        };
        branch.reverse();

        let mut disconnected = Vec::new();
        let mut smt = WriteSmt(&mut smt_table);
        let mut tip_hash = self.state.tip_hash;
        let mut height = self.state.height();
        while height > fork.1 {
            let parent = match blocks
                .get(tip_hash.as_slice())
                .map_err(|e| fail(e.into()))?
            {
                Some(v) => {
                    let b = Block::decode(v.value()).map_err(|e| fail(e.into()))?;
                    revert_nullifiers(&b, &mut smt).map_err(|e| fail(e.into()))?;
                    let parent = b.header.parent;
                    disconnected.push(b);
                    parent
                }
                // Proofs pruned: txs can't be re-queued.
                None => {
                    let cb = need_compact(&pruned, &tip_hash).map_err(fail)?;
                    revert_spent(&spent(&cb), &mut smt).map_err(|e| fail(e.into()))?;
                    cb.header.parent
                }
            };
            main.remove(height).map_err(|e| fail(e.into()))?;
            tip_hash = parent;
            height -= 1;
        }

        let mut state = if fork.0 == self.state.tip_hash {
            self.state.clone()
        } else {
            state_at(&headers, &checkpoints, &self.params, &fork.0).map_err(fail)?
        };
        let mut connected = Vec::new();
        for bh in &branch {
            if blocks
                .get(bh.as_slice())
                .map_err(|e| fail(e.into()))?
                .is_none()
                && pruned
                    .get(bh.as_slice())
                    .map_err(|e| fail(e.into()))?
                    .is_some()
            {
                return Err(fail(StorageError::Pruned(*bh)));
            }
            let b = need_block(&blocks, bh).map_err(fail)?;
            let (next, summary) = state
                .apply_block(&b, now, &self.params, &mut smt, verifier)
                .map_err(|e| (Some(*bh), e.into()))?;
            let cp = Checkpoint::after(&next, &b.coinbase, &self.params);
            checkpoints
                .insert(bh.as_slice(), cp.encode().as_slice())
                .map_err(|e| fail(e.into()))?;
            main.insert(b.header.height, bh.as_slice())
                .map_err(|e| fail(e.into()))?;
            state = next;
            connected.push(summary);
        }
        meta.insert("tip", target.as_slice())
            .map_err(|e| fail(e.into()))?;
        Ok((state, connected, disconnected))
    }

    /// Extract self-contained compressed Nullifier SMT non-membership + insertion
    /// witnesses for a strictly sorted slice of nullifiers against the current
    /// persisted main-chain SMT, without mutating redb.
    pub fn extract_smt_witnesses(
        &self,
        sorted_nfs: &[Nullifier],
    ) -> Result<Vec<lsmt::SmtInsertWitness>, StorageError> {
        let rtx = self.db.begin_read()?;
        let table = rtx.open_table(SMT)?;
        let read_smt = ReadSmt(table);
        let mut overlay = OverlaySmt::new(&read_smt);
        lsmt::insert_batch_with_witnesses(&mut overlay, sorted_nfs).map_err(StorageError::from)
    }
}

#[cfg(test)]
mod tests;
