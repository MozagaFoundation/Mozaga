//! Block templates and Zaga mining.
//!
//! Templates stay within `max_block_weight`, so the coinbase gets the full
//! base reward.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use mozaga_consensus::ChainParams;
use mozaga_consensus::header::{expected_difficulty, expected_total_work};
use mozaga_consensus::time::median_time_past;
use mozaga_p2p::BlockVerdict;
use mozaga_primitives::constants::HEADER_VERSION;
use mozaga_primitives::note::{coinbase_seed, note_inner};
use mozaga_primitives::{Block, Coinbase, Header, ZERO_HASH, merkle_root, to_hex};
use mozaga_rpc::api::MiningStatus;
use mozaga_wallet::KeyCard;
use mozaga_wallet::note::encrypt_coinbase;
use mozaga_zaga::{Cancel, Engine, NonceRange, Target, ZagaError, difficulty_to_target};
use parking_lot::Mutex;
use tracing::{info, warn};

use crate::{Inner, unix_now};

/// Peers needed before mining, so a cut-off node doesn't build a private fork.
pub const MIN_MINING_PEERS: usize = 3;
/// Max template age. Rebuilds pick up new txs and a newer timestamp
/// (difficulty decays over time).
const TEMPLATE_REFRESH: Duration = Duration::from_secs(20);
/// Nonces per CPU mining call.
const CHUNK: u64 = 256;

#[derive(Debug, Clone)]
pub struct MiningConfig {
    /// Payout wallet's key card.
    pub payout: KeyCard,
    pub threads: usize,
    pub min_peers: usize,
    /// Hash on the GPU (needs the `metal` feature on macOS).
    pub metal: bool,
}

#[derive(Debug, Default)]
pub(crate) struct Stats {
    enabled: AtomicBool,
    threads: AtomicUsize,
    hashes: AtomicU64,
    blocks: AtomicU64,
    paused: Mutex<Option<String>>,
    window: Mutex<Option<(Instant, u64, f64)>>,
    #[cfg(test)]
    pub(crate) held: AtomicBool,
}

impl Stats {
    fn set_paused(&self, reason: Option<String>) {
        let mut p = self.paused.lock();
        if *p != reason {
            if let Some(r) = &reason {
                info!("mining paused: {r}");
            }
            *p = reason;
        }
    }

    pub(crate) fn status(&self) -> MiningStatus {
        let hashes = self.hashes.load(Ordering::Relaxed);
        let now = Instant::now();
        let mut w = self.window.lock();
        let hashrate = match *w {
            Some((start, base, rate)) => {
                let secs = now.duration_since(start).as_secs_f64();
                if secs >= 5.0 {
                    let rate = hashes.saturating_sub(base) as f64 / secs;
                    *w = Some((now, hashes, rate));
                    rate
                } else {
                    rate
                }
            }
            None => {
                *w = Some((now, hashes, 0.0));
                0.0
            }
        };
        MiningStatus {
            enabled: self.enabled.load(Ordering::Relaxed),
            threads: self.threads.load(Ordering::Relaxed),
            hashrate,
            blocks_found: self.blocks.load(Ordering::Relaxed),
            paused_reason: self.paused.lock().clone(),
        }
    }
}

/// Tx weight a template can use next to the coinbase.
pub(crate) fn block_tx_budget(params: &ChainParams) -> u64 {
    params
        .max_block_weight
        .saturating_sub(Coinbase::ENCODED_BYTES as u64)
}

struct Template {
    block: Block,
    target: Target,
    seed: [u8; 64],
    generation: u64,
}

/// `inner` is public, so `r` must be fresh OS randomness: it alone hides
/// which address the coinbase pays.
fn make_coinbase(
    chain_id: u64,
    height: u64,
    amount: u64,
    treasury_claim: u64,
    to: &KeyCard,
) -> Result<Coinbase, String> {
    let r = mozaga_crypto::rng::random_array::<32>().map_err(|e| e.to_string())?;
    let (kem, output) = encrypt_coinbase(to, amount, &coinbase_seed(chain_id, height), &r)
        .map_err(|e| e.to_string())?;
    Ok(Coinbase {
        height,
        amount,
        kem,
        output,
        inner: note_inner(&to.address().pk, &r),
        treasury_claim,
    })
}

fn build_template(inner: &Inner, cfg: &MiningConfig, now: u64) -> Result<Template, String> {
    let generation = inner.tip_generation.load(Ordering::SeqCst);
    let (state, params, txs, roots, seed) = {
        let chain = inner.chain.read();
        let state = chain.state().clone();
        let params = chain.params().clone();
        let budget = block_tx_budget(&params);
        let txs: Vec<_> = inner
            .pool
            .lock()
            .select(budget, |a| state.is_valid_anchor(a))
            .into_iter()
            .filter(|t| {
                t.nullifiers
                    .iter()
                    .all(|nf| matches!(chain.is_spent(nf), Ok(false)))
            })
            .map(|t| (*t).clone())
            .collect();
        let roots = chain.template_roots(&txs).map_err(|e| e.to_string())?;
        let seed = chain
            .seed_for(&state.tip_hash, state.height() + 1)
            .map_err(|e| e.to_string())?;
        (state, params, txs, roots, seed)
    };
    let parent = &state.tip;
    let height = parent.height + 1;
    let recent: Vec<u64> = state.recent_timestamps.iter().rev().copied().collect();
    let mtp = median_time_past(&recent, params.median_time_blocks).unwrap_or(parent.timestamp);
    let timestamp = now.max(parent.timestamp + 1).max(mtp + 1);
    if timestamp > now + params.future_drift / 2 {
        return Err(format!(
            "tip timestamp is {}s ahead of the local clock",
            timestamp - now
        ));
    }
    let difficulty = expected_difficulty(parent, timestamp, &params).map_err(|e| e.to_string())?;
    let total_work = expected_total_work(parent, &difficulty).map_err(|e| e.to_string())?;
    let fees = txs
        .iter()
        .try_fold(0u64, |a, t| a.checked_add(t.fee))
        .ok_or("fee overflow")?;
    let amount = state
        .coinbase_amount(&params, fees)
        .map_err(|e| e.to_string())?
        .miner;
    let claim = state.claimable(&params);

    let coinbase = make_coinbase(params.chain_id, height, amount, claim, &cfg.payout)?;
    let mut block = Block {
        header: Header {
            version: HEADER_VERSION,
            height,
            parent: state.tip_hash,
            timestamp,
            difficulty,
            total_work,
            tx_root: ZERO_HASH,
            commitment_root: roots.0,
            nullifier_root: roots.1,
            block_weight: 0,
            nonce: 0,
        },
        coinbase,
        txs,
    };
    block.header.block_weight = block.weight();
    block.header.tx_root = merkle_root(&block.txids());
    let target = difficulty_to_target(&block.header.difficulty).map_err(|e| e.to_string())?;
    Ok(Template {
        block,
        target,
        seed,
        generation,
    })
}

/// Stops mining on a new tip, a found block, shutdown or template expiry.
struct Stop<'a> {
    inner: &'a Inner,
    generation: u64,
    found: &'a AtomicBool,
    deadline: Instant,
}

impl Cancel for Stop<'_> {
    fn cancelled(&self) -> bool {
        self.found.load(Ordering::Relaxed)
            || self.inner.shutdown.load(Ordering::Relaxed)
            || self.inner.tip_generation.load(Ordering::Relaxed) != self.generation
            || Instant::now() >= self.deadline
    }
}

/// Cancels only on shutdown. The dataset depends only on the seed and can take
/// longer than `TEMPLATE_REFRESH` to build, so tip changes must not abort it.
struct OnShutdown<'a>(&'a Inner);

impl Cancel for OnShutdown<'_> {
    fn cancelled(&self) -> bool {
        self.0.shutdown.load(Ordering::Relaxed)
    }
}

fn mine_cpu(
    inner: &Inner,
    engine: &Engine,
    tpl: &Template,
    threads: usize,
    stop: &Stop<'_>,
) -> Option<u64> {
    let blob = tpl.block.header.mining_blob();
    let result = Mutex::new(None);
    let base = u64::from_le_bytes(mozaga_crypto::rng::random_array::<8>().ok()?) >> 8;
    std::thread::scope(|s| {
        for t in 0..threads as u64 {
            let (blob, result) = (&blob, &result);
            s.spawn(move || {
                let mut next = (t << 56) | base;
                while !stop.cancelled() {
                    match engine.mine(
                        blob,
                        &tpl.target,
                        NonceRange {
                            start: next,
                            count: CHUNK,
                        },
                        stop,
                    ) {
                        Ok(r) => {
                            inner.mining.hashes.fetch_add(r.attempts, Ordering::Relaxed);
                            *result.lock() = Some(r.nonce);
                            stop.found.store(true, Ordering::Relaxed);
                        }
                        Err(ZagaError::NonceNotFound) => {
                            inner.mining.hashes.fetch_add(CHUNK, Ordering::Relaxed);
                            next = next.wrapping_add(CHUNK) & !(0xff << 56) | (t << 56);
                        }
                        Err(_) => break,
                    }
                }
            });
        }
    });
    result.into_inner()
}

#[cfg(all(feature = "metal", target_os = "macos"))]
mod gpu {
    use super::*;
    use mozaga_zaga::metal::MetalHasher;

    const BATCH: u64 = 1 << 14;

    #[derive(Default)]
    pub(super) struct Gpu(Option<([u8; 64], MetalHasher)>);

    impl Gpu {
        pub(super) fn mine(
            &mut self,
            inner: &Inner,
            engine: &Engine,
            tpl: &Template,
            stop: &Stop<'_>,
        ) -> Option<u64> {
            if self.0.as_ref().is_none_or(|(s, _)| *s != tpl.seed) {
                let hasher = MetalHasher::with_dataset(engine.cache().clone(), engine.dataset()?)
                    .map_err(|e| warn!("Metal unavailable: {e}"))
                    .ok()?;
                info!(device = %hasher.device_name(), "GPU mining");
                self.0 = Some((tpl.seed, hasher));
            }
            let (_, hasher) = self.0.as_ref()?;
            let blob = tpl.block.header.mining_blob();
            let mut next = u64::from_le_bytes(mozaga_crypto::rng::random_array::<8>().ok()?) >> 1;
            while !stop.cancelled() {
                let nonces: Vec<u64> = (next..next + BATCH).collect();
                let digests = hasher
                    .hash_batch(&blob, &nonces)
                    .map_err(|e| warn!("GPU hashing failed: {e}"))
                    .ok()?;
                inner.mining.hashes.fetch_add(BATCH, Ordering::Relaxed);
                if let Some(i) = digests
                    .iter()
                    .position(|d| mozaga_zaga::meets_target(d, &tpl.target))
                {
                    // Recheck on the CPU so a GPU fault can't yield an invalid block.
                    if engine
                        .verify(&blob, nonces[i], &tpl.target)
                        .unwrap_or(false)
                    {
                        return Some(nonces[i]);
                    }
                    warn!("GPU result failed CPU verification");
                    return None;
                }
                next += BATCH;
            }
            None
        }
    }
}

fn pause_reason(inner: &Inner, cfg: &MiningConfig) -> Option<String> {
    let Some(net) = inner.net() else {
        return Some("network not started".into());
    };
    let peers = net.peer_count();
    if peers < cfg.min_peers {
        return Some(format!("waiting for peers ({peers}/{})", cfg.min_peers));
    }
    #[cfg(test)]
    if inner.mining.held.load(Ordering::Relaxed) {
        return Some("held by a test".into());
    }
    if inner.awaiting_selection() {
        return Some("waiting for the operator to select a chain (see chain_forks)".into());
    }
    if inner.switching() {
        return Some("syncing the selected chain".into());
    }
    if inner.syncing() {
        return Some("syncing".into());
    }
    None
}

fn run(inner: Arc<Inner>, cfg: MiningConfig) {
    let threads = cfg.threads.clamp(1, 255);
    inner.mining.enabled.store(true, Ordering::Relaxed);
    inner.mining.threads.store(threads, Ordering::Relaxed);
    let mut engine: Option<([u8; 64], Engine)> = None;
    #[cfg(all(feature = "metal", target_os = "macos"))]
    let mut gpu = gpu::Gpu::default();
    let idle = || std::thread::sleep(Duration::from_secs(1));

    while !inner.shutdown.load(Ordering::Relaxed) {
        if let Some(reason) = pause_reason(&inner, &cfg) {
            inner.mining.set_paused(Some(reason));
            idle();
            continue;
        }
        let tpl = match build_template(&inner, &cfg, unix_now()) {
            Ok(t) => t,
            Err(e) => {
                inner.mining.set_paused(Some(e));
                idle();
                continue;
            }
        };
        if inner.tip_generation.load(Ordering::SeqCst) != tpl.generation {
            continue;
        }
        if engine.as_ref().is_none_or(|(s, _)| *s != tpl.seed) {
            engine = None;
            inner
                .mining
                .set_paused(Some("building the Zaga dataset for a new seed".into()));
            let started = Instant::now();
            let light = inner
                .chain
                .read()
                .engine_for(&tpl.block.header.parent, tpl.block.header.height);
            match light.map_err(|e| e.to_string()).and_then(|e| {
                e.with_dataset(&OnShutdown(&inner))
                    .map_err(|e| e.to_string())
            }) {
                Ok(e) => {
                    info!(secs = started.elapsed().as_secs(), "Zaga dataset ready");
                    engine = Some((tpl.seed, e));
                    // Template is stale after a long build; get a fresh one.
                    continue;
                }
                Err(e) => {
                    inner
                        .mining
                        .set_paused(Some(format!("preparing the Zaga dataset: {e}")));
                    idle();
                    continue;
                }
            }
        }
        let Some((_, eng)) = engine.as_ref() else {
            continue;
        };
        inner.mining.set_paused(None);
        let found = AtomicBool::new(false);
        let stop = Stop {
            inner: &inner,
            generation: tpl.generation,
            found: &found,
            deadline: Instant::now() + TEMPLATE_REFRESH,
        };

        #[cfg(all(feature = "metal", target_os = "macos"))]
        let nonce = if cfg.metal {
            gpu.mine(&inner, eng, &tpl, &stop)
        } else {
            mine_cpu(&inner, eng, &tpl, threads, &stop)
        };
        #[cfg(not(all(feature = "metal", target_os = "macos")))]
        let nonce = mine_cpu(&inner, eng, &tpl, threads, &stop);

        let Some(nonce) = nonce else { continue };
        let mut block = tpl.block;
        block.header.nonce = nonce;
        let header = block.header.clone();
        match inner.process_block(&block, unix_now(), None) {
            BlockVerdict::Accepted => {
                inner.mining.blocks.fetch_add(1, Ordering::Relaxed);
                info!(height = header.height, hash = %to_hex(&header.hash()[..8]), txs = block.txs.len(), "mined block");
                if let Some(net) = inner.net() {
                    net.announce_block(&header);
                }
            }
            v => warn!(height = header.height, ?v, "mined block was not accepted"),
        }
    }
    inner.mining.enabled.store(false, Ordering::Relaxed);
}

pub(crate) fn spawn(inner: Arc<Inner>, cfg: MiningConfig) -> std::io::Result<()> {
    if cfg.metal && !cfg!(all(feature = "metal", target_os = "macos")) {
        warn!("built without the `metal` feature; mining on the CPU");
    }
    std::thread::Builder::new()
        .name("miner".into())
        .spawn(move || run(inner, cfg))?;
    Ok(())
}
