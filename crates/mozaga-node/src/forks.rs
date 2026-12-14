//! Competing chains and the operator's choice between them.
//!
//! The node follows the heaviest chain but never undoes more than
//! `max_reorg_depth` blocks on its own (storage answers `ReorgTooDeep`). Such
//! a chain is refused: not synced, not counted as being behind, and listed by
//! `chain_forks` so the operator can switch with `chain_select`.
//!
//! A node without that history (syncing from scratch, or long offline) first
//! fetches every peer's headers. If two chains each run more than
//! `max_reorg_depth` blocks past their fork, and the lighter has at least
//! `1 / MIN_RIVAL_SHARE` of the heavier one's work since then, it syncs
//! neither until the operator selects one, `--select-chain` names a block on
//! one, or `--auto-select-heaviest` is set. If the lighter has less, the node
//! syncs only the heavier.

use std::collections::HashMap;

use mozaga_p2p::TipPolicy;
use mozaga_primitives::{Hash48, Header, to_hex};
use mozaga_rpc::api::{ChainFork, ChainSelected};
use mozaga_storage::{AcceptOutcome, ChainDb, StorageError};
use num_bigint::BigUint;
use parking_lot::Mutex;
use tracing::{debug, info, warn};

use crate::{Inner, unix_now};

/// Max chains listed.
const MAX_CHAINS: usize = 16;
/// Max tip policies cached per main tip.
const MAX_CACHED: usize = 1024;
/// A rival chain counts if it has at least this fraction (1/n) of the other's
/// work since the fork.
const MIN_RIVAL_SHARE: u32 = 4;

/// How the node picks between deeply forked chains it has no history on.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ChainChoice {
    /// Follow only chains through this block (`--select-chain`).
    pub select: Option<Hash48>,
    /// Take the heaviest chain without asking (`--auto-select-heaviest`).
    pub auto_heaviest: bool,
}

type PolicyCache = (Hash48, Option<(u64, Hash48)>, HashMap<Hash48, TipPolicy>);

#[derive(Default)]
pub(crate) struct Forks {
    auto_heaviest: bool,
    /// One-shot CLI override. Keep the previous durable pin until this header
    /// has been verified, or the operator makes another choice over RPC.
    startup: Mutex<Option<Hash48>>,
    /// Tip policies for (main tip, selection).
    cache: Mutex<Option<PolicyCache>>,
    /// Tips of the chains the node waits for the operator to pick between.
    awaiting: Mutex<Option<Vec<Hash48>>>,
}

impl Forks {
    pub(crate) fn new(choice: ChainChoice, selected: Option<(u64, Hash48)>) -> Self {
        Self {
            auto_heaviest: choice.auto_heaviest,
            startup: Mutex::new(
                choice
                    .select
                    .filter(|want| selected.is_none_or(|(_, pin)| pin != *want)),
            ),
            ..Self::default()
        }
    }
}

/// A chain: its best known header and how many peers are on it.
struct Chain {
    tip: Hash48,
    header: Header,
    peers: usize,
}

fn off_selection(c: &ChainDb) -> bool {
    c.selected()
        .is_some_and(|(h, pin)| c.hash_at(h).ok().flatten() != Some(pin))
}

/// Work of the chain to `tip` (header `h`) since height `fork`.
fn work_since(c: &ChainDb, tip: &Hash48, h: &Header, fork: u64) -> Result<BigUint, StorageError> {
    let base = match c.ancestor(tip, fork, u64::MAX)? {
        Some(a) => c.header(&a)?.map(|h| h.total_work),
        None => None,
    };
    Ok(base.map_or_else(BigUint::default, |b| {
        &h.total_work - b.min(h.total_work.clone())
    }))
}

impl Inner {
    /// Steps fork walks may take: enough for any fork the node could connect.
    fn walk_cap(&self) -> u64 {
        2 * (self.params.history_window + self.params.max_reorg_depth) + 64
    }

    /// Sync policy for a peer whose best header is `tip`. Cached per main tip.
    pub(crate) fn tip_policy(&self, tip: &Hash48) -> TipPolicy {
        let c = self.chain.read();
        // Discover the requested header even on a lighter branch. This only
        // schedules header downloads: may_sync gates the bodies below.
        if self.forks.startup.lock().is_some() {
            return TipPolicy::Prefer;
        }
        let key = (c.state().tip_hash, c.selected());
        if let Some((main, sel, map)) = &*self.forks.cache.lock()
            && (*main, *sel) == key
            && let Some(p) = map.get(tip)
        {
            return *p;
        }
        // An unknown tip can become known without the main tip changing.
        let header = match c.header(tip) {
            Ok(Some(header)) => header,
            // A peer can extend a known, selected branch without yet having
            // more work than our main chain. Ask for its headers first.
            Ok(None) if off_selection(&c) => return TipPolicy::Prefer,
            _ => return TipPolicy::Follow,
        };
        let p = self.policy(&c, tip, &header).unwrap_or(TipPolicy::Follow);
        let mut cache = self.forks.cache.lock();
        match &mut *cache {
            Some((main, sel, map)) if (*main, *sel) == key => {
                if map.len() >= MAX_CACHED {
                    map.clear();
                }
                map.insert(*tip, p);
            }
            _ => *cache = Some((key.0, key.1, HashMap::from([(*tip, p)]))),
        }
        p
    }

    fn policy(&self, c: &ChainDb, tip: &Hash48, h: &Header) -> Result<TipPolicy, StorageError> {
        if let Some((height, pin)) = c.selected() {
            if h.height < height {
                return Ok(TipPolicy::Follow);
            }
            return Ok(if c.ancestor(tip, height, u64::MAX)? != Some(pin) {
                TipPolicy::Refuse
            } else if c.hash_at(height)? == Some(pin) {
                TipPolicy::Follow
            } else {
                TipPolicy::Prefer
            });
        }
        let ours = c.state().height();
        let cap = self.walk_cap();
        // Far ahead: we're syncing, and storage still refuses a deep reorg.
        if h.height > ours + cap {
            return Ok(TipPolicy::Follow);
        }
        Ok(match c.fork_with_main(tip, cap)? {
            Some(f) if f == h.height || ours - f <= self.params.max_reorg_depth => {
                TipPolicy::Follow
            }
            _ => TipPolicy::Refuse,
        })
    }

    /// Our chain (to our tip) first, then peers' chains by work. A peer whose
    /// tip is on a listed chain counts toward it. A peer's tip is the best of
    /// its headers we store: the one it announced, else the best it served.
    fn chains(&self) -> Vec<Chain> {
        let tips = self.net().map(|n| n.peer_tips()).unwrap_or_default();
        let c = self.chain.read();
        let cap = self.walk_cap();
        let main_tip = c.state().tip_hash;
        let mut seen: HashMap<Hash48, (Header, usize)> = HashMap::new();
        let mut main_peers = 0;
        for t in tips {
            let stored = |h: &Hash48| c.header(h).ok().flatten().map(|hd| (*h, hd));
            let Some((tip, h)) =
                stored(&t.tip).or_else(|| t.verified_tip.as_ref().and_then(stored))
            else {
                continue;
            };
            if tip == main_tip {
                main_peers += 1;
            } else if let Some(e) = seen.get_mut(&tip) {
                e.1 += 1;
            } else {
                seen.insert(tip, (h, 1));
            }
        }
        let mut tips: Vec<(Hash48, Header, usize)> =
            seen.into_iter().map(|(k, (h, n))| (k, h, n)).collect();
        tips.sort_by(|a, b| b.1.total_work.cmp(&a.1.total_work).then(a.0.cmp(&b.0)));
        let mut chains = vec![Chain {
            tip: main_tip,
            header: c.state().tip.clone(),
            peers: main_peers,
        }];
        for (tip, header, peers) in tips {
            let on = chains.iter().position(|ch| {
                ch.header.height >= header.height
                    && c.ancestor(&ch.tip, header.height, cap).ok().flatten() == Some(tip)
            });
            match on {
                Some(i) => chains[i].peers += peers,
                None if chains.len() < MAX_CHAINS => chains.push(Chain { tip, header, peers }),
                None => {}
            }
        }
        chains
    }

    /// Listed chains that `until`'s chain conflicts with: each runs more than
    /// `max_reorg_depth` blocks past the fork, the lighter has a fair share
    /// of the work since, and our main chain hasn't gone that far past it.
    /// Also whether such a chain is heavier and `until`'s has less than that
    /// share, so `until`'s chain isn't worth syncing.
    fn conflicts(
        &self,
        chains: &[Chain],
        until: &Hash48,
    ) -> Result<(Vec<Hash48>, bool), StorageError> {
        let c = self.chain.read();
        let Some(uh) = c.header(until)? else {
            return Ok((Vec::new(), false));
        };
        let cap = self.walk_cap();
        let depth = self.params.max_reorg_depth;
        let ours = c.state().height();
        let (u, uh) = chains
            .iter()
            .find(|ch| {
                ch.header.height >= uh.height
                    && c.ancestor(&ch.tip, uh.height, cap).ok().flatten() == Some(*until)
            })
            .map_or((*until, uh), |ch| (ch.tip, ch.header.clone()));
        let mut out = Vec::new();
        let mut outweighed = false;
        for ch in chains.iter().filter(|ch| ch.tip != u) {
            let Some(f) = c.fork_point(&u, &ch.tip, 2 * cap)? else {
                continue;
            };
            if uh.height.saturating_sub(f) <= depth
                || ch.header.height.saturating_sub(f) <= depth
                || ours > f + depth
            {
                continue;
            }
            let (a, b) = (
                work_since(&c, &u, &uh, f)?,
                work_since(&c, &ch.tip, &ch.header, f)?,
            );
            if a <= b {
                if a * MIN_RIVAL_SHARE >= b {
                    out.push(ch.tip);
                } else {
                    outweighed = true;
                }
            } else if b * MIN_RIVAL_SHARE >= a {
                out.push(ch.tip);
            }
        }
        if !out.is_empty() {
            out.insert(0, u);
        }
        Ok((out, outweighed))
    }

    /// Called before starting the network and again after surveying headers.
    pub(crate) fn apply_startup_choice(&self) -> Result<bool, String> {
        let pending = *self.forks.startup.lock();
        let Some(want) = pending else {
            return Ok(true);
        };
        if !self
            .chain
            .read()
            .has_header(&want)
            .map_err(|e| e.to_string())?
        {
            return Ok(false);
        }
        self.select_chain(&want, false)?;
        Ok(true)
    }

    /// Whether sync may download the bodies of the chain to `until`, whose
    /// headers and those of every peer are stored.
    pub(crate) fn may_sync(&self, until: &Hash48) -> bool {
        match self.apply_startup_choice() {
            Ok(true) => {}
            Ok(false) => return false,
            Err(e) => {
                warn!("--select-chain: {e}");
                return false;
            }
        }
        match self.tip_policy(until) {
            TipPolicy::Refuse => {
                self.note_refused(until);
                return false;
            }
            TipPolicy::Prefer => return true,
            TipPolicy::Follow => {}
        }
        if self.chain.read().selected().is_some() {
            return true;
        }
        let chains = self.chains();
        let (rivals, outweighed) = match self.conflicts(&chains, until) {
            Ok(r) => r,
            Err(e) => {
                warn!("comparing chains failed: {e}");
                return false;
            }
        };
        if rivals.is_empty() {
            *self.forks.awaiting.lock() = None;
            if outweighed {
                debug!(tip = %to_hex(until), "not syncing a chain outweighed by a deep fork");
            }
            return !outweighed;
        }
        if self.forks.auto_heaviest {
            let heaviest = chains
                .iter()
                .filter(|ch| rivals.contains(&ch.tip))
                .max_by(|a, b| a.header.total_work.cmp(&b.header.total_work))
                .map_or(*until, |ch| ch.tip);
            return match self.select_chain(&heaviest, true) {
                Ok(s) => {
                    info!(pin = %s.pin, height = s.pin_height, "selected the heaviest chain (--auto-select-heaviest)");
                    self.tip_policy(until) != TipPolicy::Refuse
                }
                Err(e) => {
                    warn!("--auto-select-heaviest: {e}");
                    false
                }
            };
        }
        let n = rivals.len();
        self.await_selection(
            rivals,
            format!(
                "peers offer {n} chains that fork more than {} blocks apart (listed by chain_forks). Not syncing until one is selected: chain_select (admin RPC), or restart with --select-chain HASH or --auto-select-heaviest",
                self.params.max_reorg_depth,
            ),
        );
        false
    }

    /// Alerts if refused `tip` is heavier than our chain and off no selection.
    fn note_refused(&self, tip: &Hash48) {
        let fork = {
            let c = self.chain.read();
            if c.selected().is_some() {
                return;
            }
            match c.header(tip) {
                Ok(Some(h)) if h.total_work > c.state().tip.total_work => {
                    c.fork_with_main(tip, self.walk_cap()).ok().flatten()
                }
                _ => return,
            }
        };
        self.alert_too_deep(fork);
    }

    /// The operator's cue that a heavier chain was refused.
    pub(crate) fn alert_too_deep(&self, fork_height: Option<u64>) {
        let at = fork_height.map_or_else(
            || "deeper than this node looks".to_string(),
            |f| format!("at block {f}"),
        );
        self.alert(format!(
            "refused a heavier chain that forks {at}: switching would undo more than {} blocks. This node stays on its chain and keeps mining. If the rest of the network follows the other chain, select it with chain_select (its tip is listed by chain_forks)",
            self.params.max_reorg_depth
        ));
    }

    /// Waits for the operator; alerts once per set of chains.
    fn await_selection(&self, tips: Vec<Hash48>, message: String) {
        let mut awaiting = self.forks.awaiting.lock();
        if awaiting.as_ref() != Some(&tips) {
            *awaiting = Some(tips);
            drop(awaiting);
            self.alert(message);
        }
    }

    pub(crate) fn awaiting_selection(&self) -> bool {
        self.forks.startup.lock().is_some() || self.forks.awaiting.lock().is_some()
    }

    /// A selection is set and the main chain doesn't run through it yet.
    pub(crate) fn switching(&self) -> bool {
        off_selection(&self.chain.read())
    }

    /// Follows only chains through stored block `hash`, switching to the best
    /// stored one now if its bodies are here. `normalize` moves the pin down
    /// to the first block distinguishing it from every listed rival.
    pub(crate) fn select_chain(
        &self,
        hash: &Hash48,
        normalize: bool,
    ) -> Result<ChainSelected, String> {
        let chains = self.chains();
        let cap = self.walk_cap();
        let now = unix_now();
        let (outcome, pin, pin_height) = {
            let mut c = self.chain.write();
            if !normalize && *self.forks.startup.lock() != Some(*hash) {
                return Err("startup choice superseded".into());
            }
            let header = c
                .header(hash)
                .map_err(|e| e.to_string())?
                .ok_or("unknown block: give a stored header, e.g. a tip from chain_forks")?;
            let through = |ch: &Chain| {
                ch.header.height >= header.height
                    && c.ancestor(&ch.tip, header.height, cap).ok().flatten() == Some(*hash)
            };
            let tip = chains
                .iter()
                .filter(|ch| through(ch))
                .max_by(|a, b| a.header.total_work.cmp(&b.header.total_work))
                .map_or(*hash, |ch| ch.tip);
            let mut pin = *hash;
            if normalize {
                // A shorter prefix (often our own genesis) is not a rival.
                // The latest split, not the earliest, separates all rivals.
                let mut latest = None;
                for ch in chains.iter().filter(|ch| !through(ch)) {
                    let Some(f) = c
                        .fork_point(hash, &ch.tip, 2 * cap)
                        .map_err(|e| e.to_string())?
                    else {
                        // The bounded walk did not establish a safe shorter pin.
                        latest = None;
                        break;
                    };
                    if f < ch.header.height && f < header.height {
                        latest = Some(latest.map_or(f, |l: u64| l.max(f)));
                    }
                }
                if let Some(f) = latest
                    && let Some(p) = c
                        .ancestor(hash, f + 1, u64::MAX)
                        .map_err(|e| e.to_string())?
                {
                    pin = p;
                }
            }
            let previous = c.selected();
            c.select(&pin).map_err(|e| e.to_string())?;
            let pin_height = c.selected().map_or(header.height, |(h, _)| h);
            let outcome = match c.switch_to_selected(&tip, now, &*self.verifier) {
                Ok(AcceptOutcome::DeepFork { fork_height }) => Err(format!(
                    "that chain forks at block {fork_height}, below the {} blocks whose proofs this node keeps, so it can't switch; resync into an empty data directory with --select-chain {}",
                    self.params.history_window,
                    to_hex(&pin)
                )),
                Ok(o) => Ok(o),
                Err(e) => Err(format!("switching to that chain failed: {e}")),
            };
            let outcome = outcome.or_else(|reason| {
                match previous {
                    Some((_, old)) => c.select(&old),
                    None => c.clear_selection(),
                }
                .map_err(|e| format!("{reason}; restoring previous selection failed: {e}"))?;
                Err(reason)
            })?;
            *self.forks.startup.lock() = None;
            *self.forks.awaiting.lock() = None;
            (outcome, pin, pin_height)
        };
        if let AcceptOutcome::Connected {
            connected,
            disconnected,
        } = outcome
        {
            self.on_connected(connected.len(), disconnected, now);
            if let Some(net) = self.net() {
                net.announce_block(&self.chain.read().state().tip);
            }
        }
        let switched = !self.switching();
        warn!(pin = %to_hex(&pin), height = pin_height, switched, "chain selected by the operator");
        if let Some(net) = self.net() {
            net.resync();
        }
        Ok(ChainSelected {
            pin_height,
            pin: to_hex(&pin),
            switched,
        })
    }

    /// For `chain_forks`.
    pub(crate) fn chain_forks(&self) -> Vec<ChainFork> {
        let chains = self.chains();
        let awaiting = self.awaiting_selection();
        let cap = self.walk_cap();
        chains
            .iter()
            .enumerate()
            .map(|(i, ch)| {
                let status = if i == 0 {
                    "main"
                } else {
                    match self.tip_policy(&ch.tip) {
                        TipPolicy::Refuse => "refused",
                        TipPolicy::Prefer | TipPolicy::Follow if awaiting => "candidate",
                        TipPolicy::Prefer => "selected",
                        TipPolicy::Follow => "follow",
                    }
                };
                ChainFork {
                    tip: to_hex(&ch.tip),
                    height: ch.header.height,
                    total_work: ch.header.total_work.to_string(),
                    fork_height: self
                        .chain
                        .read()
                        .fork_with_main(&ch.tip, cap)
                        .ok()
                        .flatten(),
                    peers: ch.peers,
                    status: status.into(),
                }
            })
            .collect()
    }

    /// RPC readiness includes the initial header check. Mining still uses
    /// only verified work in `syncing`, not peer announcements.
    pub(crate) fn sync_state(&self) -> &'static str {
        if self.awaiting_selection() {
            "awaiting_selection"
        } else if self.switching() {
            "switching"
        } else if self.syncing()
            || (self.chain.read().state().height() == 0
                && self.net().is_some_and(|net| net.checking_initial_headers()))
        {
            "syncing"
        } else {
            "synced"
        }
    }
}
