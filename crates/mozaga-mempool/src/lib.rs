//! Tx pool: no nullifier conflicts, ordered by fee per weight, bounded in
//! bytes, with fee-bump replacement.
//!
//! The pool never checks proofs or chain state. Callers pass a `validate`
//! closure (usually `ChainDb::check_transaction`), run after all cheap checks.

use std::collections::{BTreeSet, HashMap};
use std::sync::Arc;

use mozaga_primitives::{CodecError, Hash48, Nullifier, Transaction};

#[derive(Debug, Clone)]
pub struct PoolConfig {
    /// Max total encoded bytes.
    pub max_bytes: u64,
    /// Min relay fee, atomic units per KiB of weight.
    pub min_fee_per_kib: u64,
    /// Unconfirmed txs are dropped after this many seconds.
    pub ttl_secs: u64,
    /// A replacement must beat each conflict's fee rate by this percent and
    /// pay more than their fees combined.
    pub replace_bump_percent: u64,
}

impl Default for PoolConfig {
    fn default() -> Self {
        Self {
            max_bytes: 512 << 20,
            min_fee_per_kib: 1000,
            ttl_secs: 24 * 3600,
            replace_bump_percent: 25,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PoolError {
    #[error("transaction already in pool")]
    Known,
    #[error("malformed transaction: {0}")]
    Shape(#[from] CodecError),
    #[error("fee {fee} below minimum {min} for weight {weight}")]
    FeeTooLow { fee: u64, weight: u64, min: u64 },
    #[error("conflicts with a pool transaction and does not pay enough to replace it")]
    Conflict,
    #[error("pool is full of transactions paying at least as much")]
    Full,
    #[error("transaction larger than the pool")]
    TooLarge,
    #[error("invalid: {0}")]
    Invalid(String),
}

/// Fee per weight scaled by 2^40, exact for every fee below 2^60.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct FeeRate(u128);

impl FeeRate {
    pub fn of(fee: u64, weight: u64) -> Self {
        Self((u128::from(fee) << 40) / u128::from(weight.max(1)))
    }

    /// Least rate that outbids this one by `percent`.
    pub fn bumped(self, percent: u64) -> Self {
        Self(self.0 + self.0 * u128::from(percent) / 100)
    }
}

#[derive(Debug, Clone)]
pub struct Entry {
    pub tx: Arc<Transaction>,
    pub id: Hash48,
    pub weight: u64,
    pub rate: FeeRate,
    pub received: u64,
    seq: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Admitted {
    pub id: Hash48,
    /// Lower-paying txs removed for spending the same notes.
    pub replaced: Vec<Hash48>,
    /// Cheapest txs removed to make room.
    pub evicted: Vec<Hash48>,
}

struct Plan {
    id: Hash48,
    weight: u64,
    rate: FeeRate,
    conflicts: Vec<Hash48>,
    evict: Vec<Hash48>,
}

#[derive(Debug, Default)]
pub struct Mempool {
    cfg: PoolConfig,
    entries: HashMap<Hash48, Entry>,
    by_nullifier: HashMap<Nullifier, Hash48>,
    by_rate: BTreeSet<(FeeRate, std::cmp::Reverse<u64>, Hash48)>,
    bytes: u64,
    seq: u64,
}

impl Mempool {
    pub fn new(cfg: PoolConfig) -> Self {
        Self {
            cfg,
            ..Self::default()
        }
    }

    pub fn config(&self) -> &PoolConfig {
        &self.cfg
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn bytes(&self) -> u64 {
        self.bytes
    }

    pub fn contains(&self, id: &Hash48) -> bool {
        self.entries.contains_key(id)
    }

    pub fn get(&self, id: &Hash48) -> Option<&Entry> {
        self.entries.get(id)
    }

    /// Pool tx spending `nf`, if any.
    pub fn spender_of(&self, nf: &Nullifier) -> Option<&Hash48> {
        self.by_nullifier.get(nf)
    }

    /// Ids from highest to lowest fee rate (older first among equals).
    pub fn ids_by_rate(&self) -> impl Iterator<Item = &Hash48> {
        self.by_rate.iter().rev().map(|(_, _, id)| id)
    }

    pub fn min_fee(&self, weight: u64) -> u64 {
        let fee = u128::from(weight) * u128::from(self.cfg.min_fee_per_kib);
        u64::try_from(fee.div_ceil(1024)).unwrap_or(u64::MAX)
    }

    /// Least fee per KiB worth relaying now: the configured minimum, or just
    /// above the cheapest pool tx once the pool is 90% full.
    pub fn effective_min_fee_per_kib(&self) -> u64 {
        let floor = self.cfg.min_fee_per_kib;
        if self.bytes < self.cfg.max_bytes / 10 * 9 {
            return floor;
        }
        self.by_rate
            .first()
            .and_then(|(_, _, id)| self.entries.get(id))
            .map_or(floor, |e| floor.max(e.tx.fee_per_kib().saturating_add(1)))
    }

    /// Cheap checks of `insert`, without changing the pool. Run before the
    /// expensive validation done outside the pool lock.
    pub fn precheck(&self, tx: &Transaction) -> Result<(), PoolError> {
        self.plan(tx).map(drop)
    }

    /// Admits `tx` if it passes the cheap checks, outbids every conflict, fits
    /// (maybe by evicting cheaper txs) and `validate` accepts it.
    pub fn insert<F>(
        &mut self,
        tx: Transaction,
        now: u64,
        validate: F,
    ) -> Result<Admitted, PoolError>
    where
        F: FnOnce(&Transaction) -> Result<(), String>,
    {
        let Plan {
            id,
            weight,
            rate,
            conflicts,
            evict,
        } = self.plan(&tx)?;

        validate(&tx).map_err(PoolError::Invalid)?;

        for c in &conflicts {
            self.remove(c);
        }
        for v in &evict {
            self.remove(v);
        }
        self.seq += 1;
        for nf in &tx.nullifiers {
            self.by_nullifier.insert(*nf, id);
        }
        self.by_rate.insert((rate, std::cmp::Reverse(self.seq), id));
        self.bytes += weight;
        self.entries.insert(
            id,
            Entry {
                tx: Arc::new(tx),
                id,
                weight,
                rate,
                received: now,
                seq: self.seq,
            },
        );
        Ok(Admitted {
            id,
            replaced: conflicts,
            evicted: evict,
        })
    }

    /// What admitting `tx` would replace and evict.
    fn plan(&self, tx: &Transaction) -> Result<Plan, PoolError> {
        let id = tx.txid();
        if self.entries.contains_key(&id) {
            return Err(PoolError::Known);
        }
        tx.check_shape()?;
        let weight = tx.weight();
        if weight > self.cfg.max_bytes {
            return Err(PoolError::TooLarge);
        }
        let min = self.min_fee(weight);
        if tx.fee < min {
            return Err(PoolError::FeeTooLow {
                fee: tx.fee,
                weight,
                min,
            });
        }
        let rate = FeeRate::of(tx.fee, weight);

        let mut conflicts: Vec<Hash48> = tx
            .nullifiers
            .iter()
            .filter_map(|nf| self.by_nullifier.get(nf).copied())
            .collect();
        conflicts.sort_unstable();
        conflicts.dedup();
        let mut conflict_fees: u128 = 0;
        let mut conflict_bytes = 0u64;
        for c in &conflicts {
            let e = &self.entries[c];
            if rate < e.rate.bumped(self.cfg.replace_bump_percent) {
                return Err(PoolError::Conflict);
            }
            conflict_fees += u128::from(e.tx.fee);
            conflict_bytes += e.weight;
        }
        if !conflicts.is_empty() && u128::from(tx.fee) <= conflict_fees {
            return Err(PoolError::Conflict);
        }

        let mut evict = Vec::new();
        let mut after = self.bytes - conflict_bytes + weight;
        for (r, _, victim) in self.by_rate.iter() {
            if after <= self.cfg.max_bytes {
                break;
            }
            if conflicts.contains(victim) {
                continue;
            }
            if *r >= rate {
                return Err(PoolError::Full);
            }
            after -= self.entries[victim].weight;
            evict.push(*victim);
        }
        if after > self.cfg.max_bytes {
            return Err(PoolError::Full);
        }
        Ok(Plan {
            id,
            weight,
            rate,
            conflicts,
            evict,
        })
    }

    pub fn remove(&mut self, id: &Hash48) -> Option<Entry> {
        let e = self.entries.remove(id)?;
        for nf in &e.tx.nullifiers {
            if self.by_nullifier.get(nf) == Some(id) {
                self.by_nullifier.remove(nf);
            }
        }
        self.by_rate
            .remove(&(e.rate, std::cmp::Reverse(e.seq), e.id));
        self.bytes -= e.weight;
        Some(e)
    }

    /// Drops txs where `keep` is false (after a reorg, or when anchors leave
    /// the window).
    pub fn retain<F: FnMut(&Transaction) -> bool>(&mut self, mut keep: F) -> Vec<Hash48> {
        let drop: Vec<Hash48> = self
            .entries
            .values()
            .filter(|e| !keep(&e.tx))
            .map(|e| e.id)
            .collect();
        for id in &drop {
            self.remove(id);
        }
        drop
    }

    pub fn expire(&mut self, now: u64) -> Vec<Hash48> {
        let ttl = self.cfg.ttl_secs;
        let old: Vec<Hash48> = self
            .entries
            .values()
            .filter(|e| now.saturating_sub(e.received) > ttl)
            .map(|e| e.id)
            .collect();
        for id in &old {
            self.remove(id);
        }
        old
    }

    /// Highest-paying txs within `max_weight` whose anchor passes `anchor_ok`.
    /// No nullifier conflicts, by pool invariant.
    pub fn select<F: Fn(&Hash48) -> bool>(
        &self,
        max_weight: u64,
        anchor_ok: F,
    ) -> Vec<Arc<Transaction>> {
        let mut out = Vec::new();
        let mut used = 0u64;
        for id in self.ids_by_rate() {
            let e = &self.entries[id];
            if used + e.weight > max_weight || !anchor_ok(&e.tx.anchor) {
                continue;
            }
            used += e.weight;
            out.push(e.tx.clone());
            if out.len() == mozaga_primitives::constants::MAX_BLOCK_TXS {
                break;
            }
        }
        out
    }
}

/// Verified permissionless aggregated mempool subtree (`MergeAir` proof over a
/// set of disjoint mempool transactions).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AggSubtreeEntry {
    pub tx_merkle_root: Hash48,
    pub anchor_set_root: Hash48,
    pub nullifiers_root: Hash48,
    pub commitments_root: Hash48,
    pub total_fee: u64,
    pub tx_ids: Vec<Hash48>,
    pub proof_bytes: Vec<u8>,
}

/// Pool of permissionless aggregated transaction subtrees (`(S_A, S_B) -> S_{AB}`).
/// Guarantees every admitted subtree has non-empty unique `tx_ids` and allows
/// miners / volunteers to pick maximal disjoint pairs for parallel tree merging.
#[derive(Debug, Default)]
pub struct AggSubtreePool {
    subtrees: HashMap<Hash48, AggSubtreeEntry>,
}

/// Maximum cached aggregated subtrees held in `AggSubtreePool` (DoS cap).
pub const MAX_AGG_SUBTREES: usize = 128;

impl AggSubtreePool {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.subtrees.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.subtrees.is_empty()
    }

    #[must_use]
    pub fn contains(&self, root: &Hash48) -> bool {
        self.subtrees.contains_key(root)
    }

    #[must_use]
    pub fn get(&self, root: &Hash48) -> Option<&AggSubtreeEntry> {
        self.subtrees.get(root)
    }

    /// Admit a verified subtree proof. Rejects empty or duplicate-tx subtrees
    /// and bounds total entries at [`MAX_AGG_SUBTREES`].
    pub fn insert(&mut self, entry: AggSubtreeEntry) -> Result<(), PoolError> {
        if entry.tx_ids.is_empty() {
            return Err(PoolError::Invalid("empty aggregated subtree".into()));
        }
        let mut seen = BTreeSet::new();
        for &id in &entry.tx_ids {
            if !seen.insert(id) {
                return Err(PoolError::Invalid(
                    "duplicate transaction inside aggregated subtree".into(),
                ));
            }
        }
        if !self.subtrees.contains_key(&entry.tx_merkle_root)
            && self.subtrees.len() >= MAX_AGG_SUBTREES
            && let Some(victim) = self
                .subtrees
                .values()
                .min_by_key(|e| (e.tx_ids.len(), e.total_fee, e.tx_merkle_root))
                .map(|e| e.tx_merkle_root)
        {
            self.subtrees.remove(&victim);
        }
        self.subtrees.insert(entry.tx_merkle_root, entry);
        Ok(())
    }

    /// Remove any cached subtree containing a confirmed or evicted transaction.
    pub fn prune_confirmed(&mut self, confirmed_ids: &[Hash48]) {
        let drop_set: BTreeSet<Hash48> = confirmed_ids.iter().copied().collect();
        self.subtrees
            .retain(|_, entry| entry.tx_ids.iter().all(|id| !drop_set.contains(id)));
    }
}

#[cfg(test)]
mod tests;
