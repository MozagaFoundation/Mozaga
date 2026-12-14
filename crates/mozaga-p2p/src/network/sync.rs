//! Header-first chain sync.
//!
//! Headers come in batches, are linkage-checked, then stored after the context
//! and PoW checks. Bodies are then fetched strictly in order.
//! Each block pulled from a peer costs one header-budget token, refunded if it
//! extends our best chain. Honest sync runs free; a peer feeding cheap
//! side-chain blocks (valid PoW at an old, low difficulty) is held to
//! `header_checks_per_min`.
//!
//! A block travels as its head (header, coinbase, txids). The receiver checks
//! the ids against `tx_root`, fills from its pool and fetches only the missing
//! indexes. Peers are never asked for full blocks below their `pruned_below`.
//!
//! A node more than the history window behind gets all headers first. Blocks
//! at least `history_window` below the last header (if that chain reaches
//! `min_chain_work`) connect in compact form, without proofs, once one of up to
//! four outbound peers from distinct network groups confirms the last such
//! block. Newer blocks are fetched in full with every proof verified.
//! A disagreeing witness must show a heavier header chain, which is then
//! synced instead; otherwise it is ignored (with an alert). Checking its
//! chain has no time limit while headers we didn't have keep arriving; one
//! that sends none for `DISPUTE_STALL` is ignored for `STALL_MUTE`. With no
//! witness, or a dispute that stalled, fetch full blocks if the peer still
//! has them; else wait `UNCONFIRMED_GRACE` from the first refusal, then go
//! ahead and alert.
//!
//! Only PoW-checked headers count as a peer's work (`verified_work`). A peer
//! claiming more work than it delivers has its claim lowered to ours.
//!
//! Before any bodies, the headers of other peers whose best header we lack
//! are fetched from where they leave the chain being synced, so the node sees
//! every chain on offer; it may hold off until the operator picks one
//! (`ChainView::may_sync`). Peers on a chain the node refuses
//! (`TipPolicy::Refuse`) are never synced from nor asked to vouch.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use mozaga_primitives::{Block, Hash48, Header, Transaction, merkle_root};
use tokio::sync::{mpsc, oneshot};
use tracing::{debug, info, warn};

use super::{Expect, Pending, Shared};
use crate::wire::{MAX_COMPACT_PER_REPLY, MAX_HEADERS, MAX_LOCATOR, MAX_TXS_PER_REPLY, Message};
use crate::{BlockVerdict, ChainStatus, HeaderRefusal, NetEvent, PeerId, SyncPolicy, TipPolicy};

const VERDICT_TIMEOUT: Duration = Duration::from_secs(900);
/// Max full blocks (and tx bytes) fetched ahead and proof-checked as one batch
/// before submitting.
const PREVERIFY_BLOCKS: usize = 16;
const PREVERIFY_BYTES: u64 = 64 << 20;
const COOLDOWN: Duration = Duration::from_secs(60);
/// Wait after the first compact sync refused for lack of a witness, before
/// going ahead on one peer's word.
const UNCONFIRMED_GRACE: Duration = Duration::from_secs(3600);
/// A disputing witness's header download is given up only after this long
/// without a batch of headers we didn't have. There is no overall limit:
/// checking a chain costs about 36 s per 2,048 headers on 10 cores
/// (`docs/BENCHMARKS_V2.md`), so any fixed limit is outgrown by a long
/// enough history. Known headers don't count, since resending them is free.
const DISPUTE_STALL: Duration = if cfg!(test) {
    Duration::from_secs(2)
} else {
    Duration::from_secs(600)
};
/// A witness whose dispute stalled is not asked again for this long, so it
/// can't hold back every round.
const STALL_MUTE: Duration = Duration::from_secs(3600);
/// Penalty for a conflicting chain that can't show more work.
const LIGHTER_DISPUTE_PENALTY: i32 = 20;
/// Most peers whose chains are fetched, as headers, before syncing bodies.
const MAX_SURVEY: usize = 8;
/// Other peers' chains are fetched again this often during a body download.
const RESURVEY: Duration = Duration::from_secs(60);
/// A node with only genesis waits this long at most for its first peers, so
/// it can compare their chains before syncing one.
const STARTUP_GRACE: Duration = Duration::from_secs(30);
/// Peers (beyond the fixed ones) worth waiting for at startup.
const STARTUP_PEERS: usize = 3;

#[derive(Debug, PartialEq, Eq)]
enum Fail {
    Gone,
    Timeout,
    Misbehaved,
    Budget,
    Busy,
    /// Peer lacks the block (maybe pruned).
    NotFound,
    /// Peer pruned the proofs of our next block.
    Pruned,
    /// Witnesses dispute the peer's chain below the window.
    Disputed,
    /// A witness dispute stalled, so nothing is confirmed this round.
    DisputePending,
    /// No witness has confirmed the chain below the window yet.
    Unconfirmed,
    /// Claimed more work but sent no headers.
    NoHeaders,
    /// Headers don't matter now (too little work or ahead of our clock).
    /// Not penalized.
    Ignored,
    /// The node waits for the operator to pick a chain, or picked another.
    AwaitingSelection,
}

/// How a witness dispute ended.
#[derive(Debug, PartialEq, Eq)]
enum Dispute {
    /// The witness showed more work; sync its chain.
    Heavier,
    /// It finished, or failed, without more work.
    Lighter,
    /// No header we didn't have arrived for `DISPUTE_STALL`.
    Stalled,
}

/// Peer's stored headers past the last block we share.
struct HeaderChain {
    first_height: u64,
    hashes: Vec<Hash48>,
    last: Header,
}

impl HeaderChain {
    fn contains(&self, height: u64, hash: &Hash48) -> bool {
        height
            .checked_sub(self.first_height)
            .and_then(|i| self.hashes.get(i as usize))
            == Some(hash)
    }
}

/// A witness's header download in a dispute against `chain`.
struct Against<'a> {
    locator: Vec<Hash48>,
    chain: &'a HeaderChain,
}

/// A peer with this `pruned_below` still serves the full block at `height`.
fn serves(pruned_below: u64, height: u64) -> bool {
    pruned_below == 0 || height >= pruned_below
}

/// Newest first: hashes spread evenly over `history` (oldest first), then
/// `ours` and genesis. A witness forked anywhere in `history` resends at most
/// `history.len() / 47` headers we have.
fn dispute_locator(history: &[Hash48], mut ours: Vec<Hash48>, genesis: Hash48) -> Vec<Hash48> {
    const SPREAD: usize = MAX_LOCATOR - 16;
    let n = history.len();
    let mut out: Vec<Hash48> = if n <= SPREAD {
        history.iter().rev().copied().collect()
    } else {
        (0..SPREAD)
            .map(|k| history[n - 1 - k * (n - 1) / (SPREAD - 1)])
            .collect()
    };
    ours.truncate(MAX_LOCATOR - 1 - out.len());
    out.extend(ours);
    out.push(genesis);
    out
}

impl Shared {
    async fn request(
        self: &Arc<Self>,
        peer: PeerId,
        msg: Message,
        expect: Expect,
    ) -> Result<Message, Fail> {
        let (tx, rx) = oneshot::channel();
        let out = {
            let mut st = self.state.lock();
            let p = st.peers.get_mut(&peer).ok_or(Fail::Gone)?;
            let now = Instant::now();
            p.pending
                .retain(|q| !q.tx.is_closed() || (q.expect.is_positional() && now < q.deadline));
            let live = p.pending.iter().filter(|q| !q.tx.is_closed()).count();
            if live >= 16 || p.pending.len() >= 64 {
                return Err(Fail::Busy);
            }
            p.pending.push(Pending {
                expect,
                tx,
                deadline: now + self.cfg.request_timeout,
            });
            p.out.clone()
        };
        out.send(msg.encode()).await.map_err(|_| Fail::Gone)?;
        match tokio::time::timeout(self.cfg.request_timeout, rx).await {
            Ok(Ok(m)) => Ok(m),
            Ok(Err(_)) => Err(Fail::Gone),
            Err(_) => {
                self.penalize(peer, 10, "request timed out");
                Err(Fail::Timeout)
            }
        }
    }

    fn misbehaved(&self, peer: PeerId, points: i32, reason: &str) -> Fail {
        self.penalize(peer, points, reason);
        Fail::Misbehaved
    }

    /// `peer` served `header`, which passed context and PoW checks. Raises its
    /// claimed tip to match.
    fn note_verified(&self, peer: PeerId, header: &Header) {
        let mut st = self.state.lock();
        let Some(p) = st.peers.get_mut(&peer) else {
            return;
        };
        if p.verified_work
            .as_ref()
            .is_none_or(|w| header.total_work > *w)
        {
            p.verified_work = Some(header.total_work.clone());
            p.verified_tip = Some(header.hash());
        }
        if let Some(s) = p.status.as_mut()
            && header.total_work > s.total_work
        {
            s.height = header.height;
            s.tip = header.hash();
            s.total_work = header.total_work.clone();
        }
    }

    /// Stops trusting `peer`'s claims beyond `ours` until it shows headers.
    fn downgrade_claim(&self, peer: PeerId, ours: &ChainStatus) {
        let mut st = self.state.lock();
        let Some(p) = st.peers.get_mut(&peer) else {
            return;
        };
        if p.verified_work
            .as_ref()
            .is_some_and(|w| *w > ours.total_work)
        {
            p.verified_work = None;
            p.verified_tip = None;
        }
        if let Some(s) = p.status.as_mut()
            && s.total_work > ours.total_work
        {
            s.height = ours.height;
            s.tip = ours.tip;
            s.total_work = ours.total_work.clone();
        }
    }

    /// Downloads and submits the block for `header`. Its parent must be stored.
    async fn fetch_block(
        self: &Arc<Self>,
        peer: PeerId,
        header: Header,
    ) -> Result<BlockVerdict, Fail> {
        let block = self.assemble(peer, header).await?;
        self.submit(peer, block, None).await
    }

    /// Builds the block for `header` from the pool plus fetched txs. Its parent
    /// header must be stored.
    async fn assemble(self: &Arc<Self>, peer: PeerId, header: Header) -> Result<Block, Fail> {
        let hash = header.hash();
        {
            let mut st = self.state.lock();
            let p = st.peers.get_mut(&peer).ok_or(Fail::Gone)?;
            if !p.header_budget.try_take(1.0) {
                return Err(Fail::Budget);
            }
        }
        let h = header.clone();
        match self
            .chain_call(move |c| {
                if c.has_header(&h.hash()) {
                    Ok(())
                } else {
                    c.precheck_header(&h)
                }
            })
            .await
        {
            Some(Ok(())) => {}
            Some(Err(HeaderRefusal::Ignored(e))) => {
                debug!(peer = %peer, "header ignored: {e}");
                return Err(Fail::Ignored);
            }
            Some(Err(HeaderRefusal::Invalid(e))) => {
                debug!(peer = %peer, "invalid header: {e}");
                return Err(self.misbehaved(peer, 100, "invalid header"));
            }
            None => return Err(Fail::Gone),
        }
        self.note_verified(peer, &header);

        let (coinbase, txids) = match self
            .request(peer, Message::GetBlockHead(hash), Expect::BlockHead(hash))
            .await?
        {
            Message::BlockHead {
                header: got,
                coinbase,
                txids,
            } if got == header => (*coinbase, txids),
            Message::NotFound(_) => return Err(Fail::NotFound),
            _ => return Err(self.misbehaved(peer, 100, "mismatched block head")),
        };
        let mut weight = coinbase.weight();
        if weight > header.block_weight {
            return Err(self.misbehaved(peer, 100, "block exceeds declared weight"));
        }
        let leaves: Vec<Hash48> = std::iter::once(coinbase.txid())
            .chain(txids.iter().copied())
            .collect();
        if merkle_root(&leaves) != header.tx_root {
            return Err(self.misbehaved(peer, 100, "block head does not match tx_root"));
        }

        let ids = txids.clone();
        let mut slots: Vec<Option<Transaction>> = self
            .chain_call(move |c| ids.iter().map(|t| c.mempool_tx(t)).collect())
            .await
            .ok_or(Fail::Gone)?;
        weight += slots.iter().flatten().map(Transaction::weight).sum::<u64>();
        if weight > header.block_weight {
            return Err(self.misbehaved(peer, 100, "block exceeds declared weight"));
        }
        let missing: Vec<u32> = (0..slots.len() as u32)
            .filter(|&i| slots[i as usize].is_none())
            .collect();
        let mut fetched_bytes = 0u64;
        let mut done = 0;
        while done < missing.len() {
            let want: Vec<u32> = missing[done..]
                .iter()
                .take(MAX_TXS_PER_REPLY)
                .copied()
                .collect();
            let msg = Message::GetBlockTxs {
                hash,
                indexes: want.clone(),
            };
            match self.request(peer, msg, Expect::BlockTxs(hash)).await? {
                Message::BlockTxs { txs: part, .. }
                    if !part.is_empty() && part.len() <= want.len() =>
                {
                    for (t, &i) in part.into_iter().zip(&want) {
                        if t.txid() != txids[i as usize] {
                            return Err(self.misbehaved(
                                peer,
                                100,
                                "transaction does not match its id",
                            ));
                        }
                        weight += t.weight();
                        if weight > header.block_weight {
                            return Err(self.misbehaved(
                                peer,
                                100,
                                "block exceeds declared weight",
                            ));
                        }
                        fetched_bytes += t.weight();
                        slots[i as usize] = Some(t);
                        done += 1;
                    }
                }
                Message::NotFound(_) => {
                    return Err(self.misbehaved(peer, 10, "block body not found"));
                }
                _ => return Err(self.misbehaved(peer, 100, "bad block body")),
            }
        }
        debug!(
            height = header.height,
            from_pool = slots.len() - missing.len(),
            fetched = missing.len(),
            fetched_bytes,
            "block reconstructed"
        );
        let Some(txs) = slots.into_iter().collect::<Option<Vec<_>>>() else {
            return Err(self.misbehaved(peer, 100, "incomplete block body"));
        };
        Ok(Block {
            header,
            coinbase,
            txs,
        })
    }

    async fn submit(
        self: &Arc<Self>,
        peer: PeerId,
        block: Block,
        toward: Option<Hash48>,
    ) -> Result<BlockVerdict, Fail> {
        let (vtx, vrx) = oneshot::channel();
        self.events
            .send(NetEvent::Block {
                peer,
                block: Box::new(block),
                toward,
                verdict: vtx,
            })
            .await
            .map_err(|_| Fail::Gone)?;
        let verdict = tokio::time::timeout(VERDICT_TIMEOUT, vrx)
            .await
            .map_err(|_| Fail::Timeout)?
            .map_err(|_| Fail::Gone)?;
        match verdict {
            BlockVerdict::Invalid => Err(self.misbehaved(peer, 100, "invalid block")),
            BlockVerdict::Accepted | BlockVerdict::Known => {
                if let Some(p) = self.state.lock().peers.get_mut(&peer) {
                    p.header_budget.refund(1.0);
                }
                Ok(verdict)
            }
            BlockVerdict::Ignored => Ok(verdict),
        }
    }

    /// Syncs the peer's chain: all headers, then (once the other peers' chains
    /// are known and the node agrees) compact blocks below the history window,
    /// then full blocks.
    async fn sync_from(self: &Arc<Self>, peer: PeerId) -> Result<(), Fail> {
        self.state.lock().checking_headers = true;
        let headers = self
            .download_headers(peer, None, &AtomicUsize::new(0))
            .await;
        self.state.lock().checking_headers = false;
        let Some(chain) = headers? else {
            return Err(Fail::NoHeaders);
        };
        self.survey(peer, &chain).await;
        let until = chain.last.hash();
        if !self
            .chain_call(move |c| c.may_sync(&until))
            .await
            .unwrap_or(false)
        {
            return Err(Fail::AwaitingSelection);
        }
        self.download_bodies(peer, &chain).await
    }

    /// Fetches the newest headers of up to `MAX_SURVEY` other peers (those
    /// whose best header we lack first), from where they leave `chain` or
    /// past their best header we have, so the node sees every chain on offer
    /// before it commits to one.
    async fn survey(self: &Arc<Self>, peer: PeerId, chain: &HeaderChain) {
        let tips: Vec<(PeerId, Hash48)> = {
            let st = self.state.lock();
            st.peers
                .iter()
                .filter(|(id, _)| **id != peer)
                .filter_map(|(id, p)| Some((*id, p.status.as_ref()?.tip)))
                .collect()
        };
        let mut others: Vec<(PeerId, Option<Hash48>)> = self
            .chain_call(move |c| {
                tips.into_iter()
                    .map(|(id, tip)| (id, c.has_header(&tip).then_some(tip)))
                    .collect()
            })
            .await
            .unwrap_or_default();
        others.sort_by_key(|(_, known)| known.is_some());
        let ours = self.chain_call(|c| c.locator()).await.unwrap_or_default();
        for (other, known) in others.into_iter().take(MAX_SURVEY) {
            let mut start = ours.clone();
            if let Some(tip) = known {
                start.insert(0, tip);
            }
            let against = Against {
                locator: dispute_locator(&chain.hashes, start, self.net.genesis),
                chain,
            };
            match self.headers_unless_stalled(other, against).await {
                Some(Ok(Some(c))) => {
                    debug!(peer = %other, height = c.last.height, "surveyed chain");
                }
                Some(Ok(None)) => {}
                Some(Err(e)) => debug!(peer = %other, "survey failed: {e:?}"),
                None => debug!(peer = %other, "survey stalled"),
            }
        }
    }

    /// `download_headers` against `against`, given up once no batch with
    /// headers we didn't have arrived for `DISPUTE_STALL`. `None` if so.
    async fn headers_unless_stalled(
        self: &Arc<Self>,
        peer: PeerId,
        against: Against<'_>,
    ) -> Option<Result<Option<HeaderChain>, Fail>> {
        let progress = AtomicUsize::new(0);
        let download = self.download_headers(peer, Some(against), &progress);
        tokio::pin!(download);
        let mut seen = 0;
        loop {
            match tokio::time::timeout(DISPUTE_STALL, &mut download).await {
                Ok(r) => return Some(r),
                Err(_) => {
                    let now = progress.load(Ordering::Relaxed);
                    if now == seen {
                        return None;
                    }
                    seen = now;
                }
            }
        }
    }

    /// Downloads, PoW-checks and stores the peer's headers past our last
    /// shared one, or from `against.locator`. Counts in `progress` the
    /// batches that showed something besides our blocks and the disputed
    /// chain, which cost nothing to resend.
    async fn download_headers(
        self: &Arc<Self>,
        peer: PeerId,
        against: Option<Against<'_>>,
        progress: &AtomicUsize,
    ) -> Result<Option<HeaderChain>, Fail> {
        let ours = self.local_status().await.ok_or(Fail::Gone)?;
        let (tip_locator, checkpoints) = self
            .chain_call(|c| (c.locator(), c.sync_policy().checkpoint_heights))
            .await
            .ok_or(Fail::Gone)?;
        let (mut locator, disputed) = match against {
            Some(a) => (a.locator, Some(a.chain)),
            None => (tip_locator, None),
        };
        let mut chain: Option<HeaderChain> = None;
        loop {
            let from = chain.as_ref().map_or(ours.height, |c| c.last.height);
            let max = checkpoints
                .iter()
                .find(|&&h| h > from)
                .map_or(MAX_HEADERS, |&h| ((h - from) as usize).min(MAX_HEADERS));
            let msg = Message::GetHeaders {
                locator,
                max: max as u16,
            };
            let headers = match self.request(peer, msg, Expect::Headers).await? {
                Message::Headers(h) => h,
                _ => return Err(self.misbehaved(peer, 100, "bad headers reply")),
            };
            let (Some(first), Some(last)) = (headers.first(), headers.last()) else {
                break;
            };
            let parent = first.parent;
            let connects = match &chain {
                Some(c) => parent == c.last.hash(),
                None => self
                    .chain_call(move |c| c.has_header(&parent))
                    .await
                    .unwrap_or(false),
            };
            if !connects {
                return Err(self.misbehaved(peer, 50, "headers do not connect"));
            }
            for w in headers.windows(2) {
                if w[1].parent != w[0].hash() || w[1].height != w[0].height.wrapping_add(1) {
                    return Err(self.misbehaved(peer, 100, "headers not a chain"));
                }
            }
            // Lighter chains cost header budget. A fake total work fails the
            // context check below.
            if last.total_work <= ours.total_work {
                let mut st = self.state.lock();
                let p = st.peers.get_mut(&peer).ok_or(Fail::Gone)?;
                if !p.header_budget.try_take(headers.len() as f64) {
                    return Err(Fail::Budget);
                }
            }
            let full = headers.len() >= max;
            let hashes: Vec<Hash48> = headers.iter().map(Header::hash).collect();
            let (first_height, last_height) = (first.height, last.height);
            let last_hash = hashes[hashes.len() - 1];
            let started = Instant::now();
            let batch = Arc::new(headers);
            let offered = batch.clone();
            // Headers are stored only after their parents, so if the last is
            // one of ours or the disputed chain's, so is the whole batch.
            let (resent, stored) = self
                .chain_call(move |c| (c.has_block(&last_hash), c.accept_headers(&offered)))
                .await
                .ok_or(Fail::Gone)?;
            let resent = resent || disputed.is_some_and(|d| d.contains(last_height, &last_hash));
            // Headers ahead of our clock end the chain for now.
            let count = match stored {
                Ok(n) if n > 0 => n.min(batch.len()),
                Ok(_) | Err(HeaderRefusal::Ignored(_)) => {
                    debug!(peer = %peer, "headers ignored: {stored:?}");
                    if chain.is_none() {
                        return Err(Fail::Ignored);
                    }
                    break;
                }
                Err(HeaderRefusal::Invalid(e)) => {
                    debug!(peer = %peer, "invalid header: {e}");
                    return Err(self.misbehaved(peer, 100, "invalid header"));
                }
            };
            let last = batch[count - 1].clone();
            self.note_verified(peer, &last);
            if !resent {
                progress.fetch_add(1, Ordering::Relaxed);
            }
            debug!(
                peer = %peer,
                count,
                ms = started.elapsed().as_millis() as u64,
                "headers stored"
            );
            let c = chain.get_or_insert_with(|| HeaderChain {
                first_height,
                hashes: Vec::new(),
                last: last.clone(),
            });
            c.hashes.extend_from_slice(&hashes[..count]);
            c.last = last;
            if c.hashes.len() % 100_000 < MAX_HEADERS {
                info!(height = c.last.height, peer = %peer, "downloading headers");
            }
            if !full || count < batch.len() {
                break;
            }
            locator = vec![c.last.hash()];
        }
        // Peer showed all it has, so its claimed tip is now what the headers
        // prove, higher or lower.
        if let Some(c) = &chain
            && let Some(s) = self
                .state
                .lock()
                .peers
                .get_mut(&peer)
                .and_then(|p| p.status.as_mut())
        {
            s.height = c.last.height;
            s.tip = c.last.hash();
            s.total_work = c.last.total_work.clone();
        }
        Ok(chain)
    }

    async fn download_bodies(
        self: &Arc<Self>,
        peer: PeerId,
        chain: &HeaderChain,
    ) -> Result<(), Fail> {
        let policy = self
            .chain_call(|c| c.sync_policy())
            .await
            .ok_or(Fail::Gone)?;
        let until = chain.last.hash();
        // Last height that may be connected without proofs.
        let compact_end = if chain.last.total_work >= policy.min_chain_work {
            chain.last.height.saturating_sub(policy.history_window)
        } else {
            0
        };
        let mut vouched: Option<bool> = None;
        let (started, mut compact_n, mut full_n) = (Instant::now(), 0, 0);
        let mut surveyed = Instant::now();
        let mut i = 0;
        while i < chain.hashes.len() {
            // A rival chain may show up during a long download.
            if surveyed.elapsed() >= RESURVEY {
                self.survey(peer, chain).await;
                if !self
                    .chain_call(move |c| c.may_sync(&until))
                    .await
                    .unwrap_or(false)
                {
                    return Err(Fail::AwaitingSelection);
                }
                surveyed = Instant::now();
            }
            let height = chain.first_height + i as u64;
            let hash = chain.hashes[i];
            if self
                .chain_call(move |c| c.has_block(&hash))
                .await
                .unwrap_or(true)
            {
                i += 1;
                continue;
            }
            let header = self
                .chain_call(move |c| c.header(&hash))
                .await
                .flatten()
                .ok_or(Fail::Gone)?;
            let tip = self.local_status().await.ok_or(Fail::Gone)?.tip;
            let compact = height <= compact_end && header.parent == tip;
            if compact && vouched.is_none() {
                let at = (compact_end - chain.first_height) as usize;
                let base = chain.hashes[at];
                // With no header after `base`, nothing can confirm it.
                let next = chain.hashes.get(at + 1).copied().unwrap_or(base);
                vouched = Some(
                    match self
                        .vouch(peer, (base, next), chain, compact_end, &policy)
                        .await
                    {
                        Ok(()) => true,
                        Err(Fail::Unconfirmed | Fail::DisputePending)
                            if serves(self.peer_pruned_below(peer), height) =>
                        {
                            false
                        }
                        Err(e) => return Err(e),
                    },
                );
            }
            if compact && vouched == Some(true) {
                let count = ((compact_end - height + 1) as usize).min(MAX_COMPACT_PER_REPLY);
                let n = self
                    .fetch_compact(peer, height, &chain.hashes[i..i + count], until)
                    .await?;
                i += n;
                compact_n += n;
                continue;
            }
            // Full blocks: fetch a run, verify its proofs as one batch (one
            // block has too few txs to use all cores), then submit in order.
            let mut run: Vec<Block> = Vec::new();
            let mut bytes = 0u64;
            let mut next = Some(header);
            while let Some(header) = next.take() {
                let height = header.height;
                if !serves(self.peer_pruned_below(peer), height) {
                    if run.is_empty() {
                        return Err(Fail::Pruned);
                    }
                    break;
                }
                let block = match self.assemble(peer, header).await {
                    Err(Fail::NotFound) => {
                        self.raise_pruned_below(peer, height + 1);
                        if run.is_empty() {
                            return Err(Fail::Pruned);
                        }
                        break;
                    }
                    r => r?,
                };
                bytes += block.txs.iter().map(Transaction::weight).sum::<u64>();
                run.push(block);
                let j = i + run.len();
                if run.len() >= PREVERIFY_BLOCKS
                    || bytes >= PREVERIFY_BYTES
                    || j >= chain.hashes.len()
                {
                    break;
                }
                if chain.first_height + j as u64 <= compact_end && vouched != Some(false) {
                    break;
                }
                let hash = chain.hashes[j];
                next = self
                    .chain_call(move |c| {
                        if c.has_block(&hash) {
                            None
                        } else {
                            c.header(&hash)
                        }
                    })
                    .await
                    .flatten();
            }
            let txs: Vec<Transaction> = run.iter().flat_map(|b| b.txs.iter().cloned()).collect();
            if run.len() > 1 && !txs.is_empty() {
                let (done, wait) = oneshot::channel();
                self.events
                    .send(NetEvent::VerifyProofs { txs, done })
                    .await
                    .map_err(|_| Fail::Gone)?;
                tokio::time::timeout(VERDICT_TIMEOUT, wait)
                    .await
                    .map_err(|_| Fail::Timeout)?
                    .map_err(|_| Fail::Gone)?;
            }
            for block in run {
                let height = block.header.height;
                self.submit(peer, block, Some(until)).await?;
                if height.is_multiple_of(1000) {
                    info!(height, peer = %peer, "syncing");
                }
                i += 1;
                full_n += 1;
            }
        }
        if compact_n + full_n > 0 {
            debug!(
                peer = %peer,
                compact = compact_n,
                full = full_n,
                ms = started.elapsed().as_millis() as u64,
                "blocks synced"
            );
        }
        Ok(())
    }

    /// Connects compact blocks from height `from`, which must hash to
    /// `expected`. Returns how many connected.
    async fn fetch_compact(
        self: &Arc<Self>,
        peer: PeerId,
        from: u64,
        expected: &[Hash48],
        until: Hash48,
    ) -> Result<usize, Fail> {
        let msg = Message::GetCompactBlocks {
            from,
            count: expected.len() as u16,
        };
        let mut blocks = match self.request(peer, msg, Expect::CompactBlocks).await? {
            Message::CompactBlocks(b) if b.len() <= expected.len() => b,
            _ => return Err(self.misbehaved(peer, 100, "bad compact blocks reply")),
        };
        if blocks.is_empty() {
            return Err(Fail::NotFound);
        }
        let started = Instant::now();
        let on_chain = blocks
            .iter()
            .zip(expected)
            .take_while(|(b, want)| b.header.hash() == **want)
            .count();
        let off_chain = on_chain < blocks.len();
        blocks.truncate(on_chain);
        let mut connected = 0;
        if !blocks.is_empty() {
            let (vtx, vrx) = oneshot::channel();
            self.events
                .send(NetEvent::CompactBlocks {
                    peer,
                    blocks,
                    until,
                    verdict: vtx,
                })
                .await
                .map_err(|_| Fail::Gone)?;
            let (n, verdict) = tokio::time::timeout(VERDICT_TIMEOUT, vrx)
                .await
                .map_err(|_| Fail::Timeout)?
                .map_err(|_| Fail::Gone)?;
            connected = n;
            match verdict {
                BlockVerdict::Invalid => {
                    return Err(self.misbehaved(peer, 100, "invalid compact block"));
                }
                BlockVerdict::Accepted | BlockVerdict::Known => {}
                BlockVerdict::Ignored => return Err(Fail::NotFound),
            }
        }
        if off_chain {
            return Err(self.misbehaved(peer, 20, "compact block off the announced chain"));
        }
        debug!(
            peer = %peer,
            from,
            connected,
            ms = started.elapsed().as_millis() as u64,
            "compact blocks connected"
        );
        if (from + connected as u64) % 1000 < connected as u64 {
            info!(height = from + connected as u64 - 1, peer = %peer, "syncing compact history");
        }
        Ok(connected)
    }

    /// Asks up to four outbound peers (we chose them) from distinct network
    /// groups, not `peer`'s, whether `base`, the last proofless block, is on
    /// their chain. Agreeing means returning `next`, the header after `base`.
    ///
    /// A disagreeing witness must show a chain heavier than `chain`, the one
    /// synced from `peer`; then compact sync from `peer` stops and that chain
    /// is synced. Otherwise it is ignored, so a lying witness can't stall
    /// sync. If a dispute stalled, nothing is confirmed this round.
    async fn vouch(
        self: &Arc<Self>,
        peer: PeerId,
        (base, next): (Hash48, Hash48),
        chain: &HeaderChain,
        base_height: u64,
        policy: &SyncPolicy,
    ) -> Result<(), Fail> {
        let refused = self.refused_peers().await;
        let witnesses: Vec<PeerId> = {
            let st = self.state.lock();
            // Loopback peers (behind Tor or I2P) share an address but not an operator.
            let distinct = |groups: &mut HashSet<Vec<u8>>, a: &crate::addr::PeerAddr| {
                a.ip().is_some_and(super::exempt) || groups.insert(a.group())
            };
            let mut groups = HashSet::new();
            if let Some(p) = st.peers.get(&peer) {
                distinct(&mut groups, &p.addr);
            }
            st.peers
                .iter()
                .filter(|(id, p)| **id != peer && !p.inbound && !refused.contains(*id))
                .filter(|(_, p)| {
                    p.status.as_ref().is_some_and(|s| {
                        s.height > base_height && s.total_work >= policy.min_chain_work
                    })
                })
                .filter(|(_, p)| distinct(&mut groups, &p.addr))
                .map(|(id, _)| *id)
                .take(4)
                .collect()
        };
        let mut agreed = 0;
        let mut stalled = false;
        for w in witnesses {
            let msg = Message::GetHeaders {
                locator: vec![base, self.net.genesis],
                max: 1,
            };
            match self.request(w, msg, Expect::Headers).await {
                // Must be the exact header after `base`, which a witness can't fake.
                Ok(Message::Headers(h)) if h.first().is_some_and(|x| x.hash() == next) => {
                    agreed += 1;
                }
                // An empty reply confirms nothing.
                Ok(Message::Headers(h)) if h.is_empty() => {}
                Ok(Message::Headers(_)) => {
                    let now = Instant::now();
                    let settled = {
                        let mut st = self.state.lock();
                        st.disputed.retain(|_, until| *until > now);
                        st.disputed.contains_key(&w)
                    };
                    if !settled {
                        match self.dispute(peer, w, chain, base_height).await {
                            Dispute::Heavier => return Err(Fail::Disputed),
                            Dispute::Stalled => stalled = true,
                            Dispute::Lighter => {}
                        }
                    }
                }
                Ok(_) => {
                    self.penalize(w, 100, "bad headers reply");
                }
                Err(_) => {}
            }
        }
        if stalled {
            return Err(Fail::DisputePending);
        }
        if agreed > 0 {
            self.state.lock().unconfirmed_since = None;
            info!(peer = %peer, witnesses = agreed, height = base_height, "chain below the history window confirmed");
        } else {
            let since = *self
                .state
                .lock()
                .unconfirmed_since
                .get_or_insert_with(Instant::now);
            if since.elapsed() < UNCONFIRMED_GRACE {
                debug!(peer = %peer, "waiting for a second peer to confirm the chain below the history window");
                return Err(Fail::Unconfirmed);
            }
            let alert = format!(
                "syncing history below block {base_height} without proofs on the word of {peer} alone: no other peer could confirm it"
            );
            warn!("{alert}");
            self.emit(NetEvent::Alert(alert));
        }
        Ok(())
    }

    /// Settles a witness dispute by work: downloads its headers (PoW-checked),
    /// starting from hashes spread over `chain` up to `base_height`, so an
    /// honest witness resends few we have. `Stalled` after `DISPUTE_STALL`
    /// with nothing but our blocks and `chain` resent; then the witness is
    /// muted for `STALL_MUTE`. `Heavier` if its chain outweighs `chain`. On
    /// `Lighter` it is muted for `COOLDOWN`, and penalized if it finished
    /// without more work. Always raises an alert.
    async fn dispute(
        self: &Arc<Self>,
        peer: PeerId,
        witness: PeerId,
        chain: &HeaderChain,
        base_height: u64,
    ) -> Dispute {
        let work = &chain.last.total_work;
        let ours = self.chain_call(|c| c.locator()).await.unwrap_or_default();
        let history = &chain.hashes[..=(base_height - chain.first_height) as usize];
        let against = Against {
            locator: dispute_locator(history, ours, self.net.genesis),
            chain,
        };
        let downloaded = self.headers_unless_stalled(witness, against).await;
        let outcome = match &downloaded {
            None => Dispute::Stalled,
            Some(Ok(Some(c))) if c.last.total_work > *work => Dispute::Heavier,
            Some(_) => Dispute::Lighter,
        };
        if outcome != Dispute::Heavier {
            let mute = if outcome == Dispute::Stalled {
                STALL_MUTE
            } else {
                COOLDOWN
            };
            self.state
                .lock()
                .disputed
                .insert(witness, Instant::now() + mute);
            if matches!(downloaded, Some(Ok(_))) {
                self.penalize(
                    witness,
                    LIGHTER_DISPUTE_PENALTY,
                    "conflicting chain without more work",
                );
            }
        }
        let alert = match outcome {
            Dispute::Heavier => format!(
                "peers disagree about block {base_height}: {witness} serves a heavier chain than {peer}; syncing that chain instead"
            ),
            Dispute::Lighter => format!(
                "peers disagree about block {base_height}: {witness} serves a different chain but could not show more work than {peer}'s; syncing the heavier chain"
            ),
            Dispute::Stalled => format!(
                "peers disagree about block {base_height}: {witness} stopped sending new headers before its chain could be checked against {peer}'s; ignoring it for an hour"
            ),
        };
        warn!("{alert}");
        self.emit(NetEvent::Alert(alert));
        outcome
    }

    fn peer_pruned_below(&self, peer: PeerId) -> u64 {
        self.state
            .lock()
            .peers
            .get(&peer)
            .and_then(|p| p.status.as_ref())
            .map_or(0, |s| s.pruned_below)
    }

    /// Records that `peer` no longer serves blocks below `height`.
    fn raise_pruned_below(&self, peer: PeerId, height: u64) {
        if let Some(s) = self
            .state
            .lock()
            .peers
            .get_mut(&peer)
            .and_then(|p| p.status.as_mut())
        {
            s.pruned_below = s.pruned_below.max(height);
        }
    }

    /// The node's `TipPolicy` for each peer's best header.
    async fn tip_policies(self: &Arc<Self>) -> HashMap<PeerId, TipPolicy> {
        let tips: Vec<(PeerId, Hash48, Option<Hash48>)> = {
            let st = self.state.lock();
            st.peers
                .iter()
                .filter_map(|(id, p)| Some((*id, p.status.as_ref()?.tip, p.verified_tip)))
                .collect()
        };
        self.chain_call(move |c| {
            tips.into_iter()
                .map(|(id, tip, verified)| {
                    let tip = match verified {
                        Some(v) if !c.has_header(&tip) => v,
                        _ => tip,
                    };
                    (id, c.tip_policy(&tip))
                })
                .collect()
        })
        .await
        .unwrap_or_default()
    }

    /// Peers on chains the node won't follow.
    async fn refused_peers(self: &Arc<Self>) -> HashSet<PeerId> {
        self.tip_policies()
            .await
            .into_iter()
            .filter(|(_, p)| *p == TipPolicy::Refuse)
            .map(|(id, _)| id)
            .collect()
    }

    /// Peer to sync from: on the selected chain while we're off it, else with
    /// more work than ours; never on a refused chain. Claims are free, so rank:
    /// proved more work, then outbound, then inbound. Within each, prefer one
    /// serving our next block in full, then the most work.
    fn best_sync_peer(
        &self,
        ours: &ChainStatus,
        cooldown: &HashMap<PeerId, Instant>,
        policies: &HashMap<PeerId, TipPolicy>,
    ) -> Option<PeerId> {
        let st = self.state.lock();
        let now = Instant::now();
        let policy = |id: &PeerId| policies.get(id).copied().unwrap_or(TipPolicy::Follow);
        st.peers
            .iter()
            .filter(|(id, _)| cooldown.get(*id).is_none_or(|t| *t <= now))
            .filter_map(|(id, p)| {
                let s = p.status.as_ref()?;
                let wanted = match policy(id) {
                    TipPolicy::Refuse => false,
                    TipPolicy::Prefer => true,
                    TipPolicy::Follow => s.total_work > ours.total_work,
                };
                wanted.then_some((*id, p, s))
            })
            .max_by_key(|(id, p, s)| {
                let proved = p.verified_work.as_ref().filter(|w| **w > ours.total_work);
                let tier = match proved {
                    Some(_) => 2,
                    None if !p.inbound => 1,
                    None => 0,
                };
                (
                    policy(id) == TipPolicy::Prefer,
                    tier,
                    serves(s.pruned_below, ours.height + 1),
                    proved.unwrap_or(&s.total_work).clone(),
                )
            })
            .map(|(id, _, _)| id)
    }

    /// With only genesis, waits up to `STARTUP_GRACE` from `since` for `want`
    /// peers, so their chains can be compared before syncing one.
    fn starting(&self, ours: &ChainStatus, since: Instant, want: usize) -> bool {
        ours.height == 0
            && since.elapsed() < STARTUP_GRACE
            && self
                .state
                .lock()
                .peers
                .values()
                .filter(|p| p.status.is_some())
                .count()
                < want
    }

    /// `peer` claims more work than `ours` without headers to prove it.
    fn claims_unproven(&self, peer: PeerId, ours: &ChainStatus) -> bool {
        self.state.lock().peers.get(&peer).is_some_and(|p| {
            p.status
                .as_ref()
                .is_some_and(|s| s.total_work > ours.total_work)
                && p.verified_work
                    .as_ref()
                    .is_none_or(|w| *w <= ours.total_work)
        })
    }

    async fn on_announce(self: &Arc<Self>, peer: PeerId, header: Header) -> Result<(), Fail> {
        let hash = header.hash();
        let parent = header.parent;
        let (known, parent_known, ours, policy) = self
            .chain_call(move |c| {
                (
                    c.has_block(&hash),
                    c.has_block(&parent),
                    c.status().total_work,
                    c.tip_policy(&parent),
                )
            })
            .await
            .ok_or(Fail::Gone)?;
        if known || header.total_work <= ours {
            return Ok(());
        }
        // Keep the header, so the refused chain's growth shows, but not the body.
        if policy == TipPolicy::Refuse {
            let h = header.clone();
            if let Some(Ok(_)) = self.chain_call(move |c| c.accept_headers(&[h])).await {
                self.note_verified(peer, &header);
            }
            return Ok(());
        }
        // A pending operator selection must go through the header survey and
        // may_sync even when an announcement directly extends our old tip.
        if parent_known && policy == TipPolicy::Follow {
            match self.fetch_block(peer, header).await {
                Ok(_) => Ok(()),
                Err(Fail::NotFound) => Err(self.misbehaved(peer, 10, "announced block not found")),
                Err(e) => Err(e),
            }
        } else {
            match self.sync_from(peer).await {
                Err(Fail::NoHeaders) => {
                    Err(self.misbehaved(peer, 20, "announced block without headers"))
                }
                r => r,
            }
        }
    }
}

pub(super) async fn sync_loop(sh: Arc<Shared>, mut announce: mpsc::Receiver<(PeerId, Header)>) {
    let mut stop = sh.shutdown.subscribe();
    let mut tick = tokio::time::interval(Duration::from_secs(5));
    let mut cooldown: HashMap<PeerId, Instant> = HashMap::new();
    let mut announced: HashMap<Hash48, Instant> = HashMap::new();
    let started = Instant::now();
    let startup_peers = sh
        .cfg
        .fixed_peers
        .len()
        .max(sh.cfg.max_outbound.min(STARTUP_PEERS));
    loop {
        tokio::select! {
            _ = stop.changed() => return,
            _ = tick.tick() => {}
            _ = sh.sync_wake.notified() => {}
            Some((peer, header)) = announce.recv() => {
                sh.release_announce(peer);
                if sh
                    .local_status()
                    .await
                    .is_none_or(|ours| sh.starting(&ours, started, startup_peers))
                {
                    continue;
                }
                let now = Instant::now();
                announced.retain(|_, t| now.saturating_duration_since(*t) < Duration::from_secs(600));
                let hash = header.hash();
                if announced.insert(hash, now).is_none()
                    && let Err(e) = sh.on_announce(peer, header).await
                {
                    debug!(peer = %peer, "announcement failed: {e:?}");
                    announced.remove(&hash);
                    cooldown.insert(peer, Instant::now() + COOLDOWN);
                }
            }
        }
        let now = Instant::now();
        cooldown.retain(|_, t| *t > now);
        if sh.sync_reset.swap(false, Ordering::SeqCst) {
            cooldown.clear();
        }
        let Some(ours) = sh.chain_call(|c| c.status()).await else {
            continue;
        };
        if sh.starting(&ours, started, startup_peers) {
            sh.state.lock().checking_headers = true;
            continue;
        }
        let policies = sh.tip_policies().await;
        if let Some(peer) = sh.best_sync_peer(&ours, &cooldown, &policies) {
            let res = sh.sync_from(peer).await;
            let Some(now_ours) = sh.local_status().await else {
                continue;
            };
            let still_behind = sh
                .state
                .lock()
                .peers
                .get(&peer)
                .and_then(|p| p.status.as_ref())
                .is_some_and(|ps| ps.total_work > now_ours.total_work);
            // Proven heavier headers keep the claim even if blocks can't
            // connect yet.
            let unproven = sh.claims_unproven(peer, &now_ours);
            match res {
                Ok(()) => {
                    if still_behind {
                        if unproven {
                            sh.downgrade_claim(peer, &now_ours);
                        }
                        cooldown.insert(peer, Instant::now() + COOLDOWN);
                    }
                }
                Err(e) => {
                    debug!(peer = %peer, "sync failed: {e:?}");
                    // Claimed work it didn't deliver: don't pick it again on
                    // that claim.
                    if unproven
                        && matches!(
                            e,
                            Fail::NoHeaders | Fail::Timeout | Fail::Misbehaved | Fail::Ignored
                        )
                    {
                        if e == Fail::NoHeaders {
                            sh.penalize(peer, 10, "claimed work without headers");
                        }
                        sh.downgrade_claim(peer, &now_ours);
                    }
                    if !matches!(e, Fail::Busy | Fail::Unconfirmed) {
                        cooldown.insert(peer, Instant::now() + COOLDOWN);
                    }
                }
            }
        } else {
            sh.state.lock().checking_headers = false;
        }
    }
}

#[cfg(test)]
#[test]
fn dispute_locator_spreads_over_history() {
    let hash = |n: u64| {
        let mut h = [0u8; 48];
        h[..8].copy_from_slice(&n.to_le_bytes());
        h
    };
    let index = |h: &Hash48| u64::from_le_bytes([h[0], h[1], h[2], h[3], h[4], h[5], h[6], h[7]]);
    let genesis = hash(u64::MAX);
    let history: Vec<Hash48> = (0..100_000).map(hash).collect();
    let ours: Vec<Hash48> = (0..64).map(|n| hash(1_000_000 + n)).collect();
    let loc = dispute_locator(&history, ours.clone(), genesis);
    assert_eq!(loc.len(), MAX_LOCATOR);
    assert_eq!((loc[0], loc[47]), (history[99_999], history[0]));
    assert_eq!(loc[48..63], ours[..15]);
    assert_eq!(loc[63], genesis);
    let gaps: Vec<u64> = loc[..48]
        .windows(2)
        .map(|w| index(&w[0]) - index(&w[1]))
        .collect();
    assert!(gaps.iter().all(|&g| g <= 100_000 / 47 + 1), "{gaps:?}");
    // A short history is sent whole.
    let short = dispute_locator(&history[..5], ours, genesis);
    assert_eq!(
        short[..5],
        [history[4], history[3], history[2], history[1], history[0]]
    );
    assert_eq!(short.len(), MAX_LOCATOR);
}

#[cfg(test)]
impl super::NetHandle {
    /// The peer sync would pick against a local chain of `work`.
    pub(crate) fn test_best_sync_peer(&self, work: u64) -> Option<PeerId> {
        let ours = ChainStatus {
            height: 0,
            tip: [0; 48],
            total_work: work.into(),
            pruned_below: 0,
        };
        self.shared
            .best_sync_peer(&ours, &HashMap::new(), &HashMap::new())
    }
}
