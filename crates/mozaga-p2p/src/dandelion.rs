//! Dandelion++ routing (Fanti et al., 2018), as deployed in Monero.
//!
//! Each epoch the node either fluffs all txs or stems them to up to two
//! outbound successors, each inbound source pinned to one. Local txs always
//! stem. Stemmed txs get an embargo: if not seen fluffed by then, we fluff them
//! ourselves, so a black-holing successor can't censor them.

use std::collections::HashMap;
use std::time::{Duration, Instant};

use mozaga_crypto::sha384;
use mozaga_primitives::Hash48;

use crate::PeerId;

#[derive(Debug, Clone)]
pub struct DandelionConfig {
    /// Chance, in percent, that an epoch is a fluff epoch.
    pub fluff_percent: u8,
    pub epoch: Duration,
    pub successors: usize,
    /// Minimum embargo, plus a random exponential delay with this mean.
    pub embargo: Duration,
}

impl Default for DandelionConfig {
    fn default() -> Self {
        Self {
            fluff_percent: 10,
            epoch: Duration::from_secs(600),
            successors: 2,
            embargo: Duration::from_secs(39),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Route {
    Stem(PeerId),
    Fluff,
}

#[derive(Debug)]
pub struct Dandelion {
    cfg: DandelionConfig,
    seed: [u8; 32],
    counter: u64,
    epoch_end: Option<Instant>,
    fluff_epoch: bool,
    successors: Vec<PeerId>,
    assignment: HashMap<Option<PeerId>, PeerId>,
    embargo: HashMap<Hash48, Instant>,
}

impl Dandelion {
    pub fn new(cfg: DandelionConfig, seed: [u8; 32]) -> Self {
        Self {
            cfg,
            seed,
            counter: 0,
            epoch_end: None,
            fluff_epoch: false,
            successors: Vec::new(),
            assignment: HashMap::new(),
            embargo: HashMap::new(),
        }
    }

    fn next_u64(&mut self) -> u64 {
        self.counter += 1;
        let d = sha384(&[b"MZ2-DANDELION", &self.seed, &self.counter.to_le_bytes()]);
        let mut b = [0u8; 8];
        b.copy_from_slice(&d[..8]);
        u64::from_le_bytes(b)
    }

    fn uniform(&mut self) -> f64 {
        (self.next_u64() >> 11) as f64 / (1u64 << 53) as f64
    }

    #[cfg(test)]
    fn is_fluff_epoch(&self) -> bool {
        self.fluff_epoch
    }

    pub fn successors(&self) -> &[PeerId] {
        &self.successors
    }

    /// Starts a new epoch if the current one ended or a successor vanished.
    pub fn maintain(&mut self, outbound: &[PeerId], now: Instant) {
        let lost = self.successors.iter().any(|s| !outbound.contains(s));
        let expired = self.epoch_end.is_none_or(|e| now >= e);
        let underfull = self.successors.len() < self.cfg.successors.min(outbound.len());
        if !(lost || expired || underfull) {
            return;
        }
        if expired {
            self.fluff_epoch = self.next_u64() % 100 < u64::from(self.cfg.fluff_percent);
            self.epoch_end = Some(now + self.cfg.epoch);
        }
        let mut pool: Vec<PeerId> = outbound.to_vec();
        pool.sort();
        self.successors.clear();
        while self.successors.len() < self.cfg.successors && !pool.is_empty() {
            let i = (self.next_u64() % pool.len() as u64) as usize;
            self.successors.push(pool.swap_remove(i));
        }
        self.assignment.clear();
    }

    /// Next hop for a transaction arriving from `source` (`None` = local).
    pub fn route(&mut self, source: Option<PeerId>, txid: Hash48, now: Instant) -> Route {
        if self.successors.is_empty() || (self.fluff_epoch && source.is_some()) {
            return Route::Fluff;
        }
        let hop = match self.assignment.get(&source) {
            Some(p) => *p,
            None => {
                let candidates: Vec<PeerId> = self
                    .successors
                    .iter()
                    .copied()
                    .filter(|p| Some(*p) != source)
                    .collect();
                if candidates.is_empty() {
                    return Route::Fluff;
                }
                let p = candidates[(self.next_u64() % candidates.len() as u64) as usize];
                self.assignment.insert(source, p);
                p
            }
        };
        if Some(hop) == source {
            return Route::Fluff;
        }
        let until = self.embargo_deadline(now);
        self.embargo.insert(txid, until);
        Route::Stem(hop)
    }

    fn embargo_deadline(&mut self, now: Instant) -> Instant {
        let mean = self.cfg.embargo.as_secs_f64();
        let extra = -mean * (1.0 - self.uniform()).max(1e-12).ln();
        now + self.cfg.embargo + Duration::from_secs_f64(extra.min(mean * 10.0))
    }

    /// Embargoes a local tx that can't be stemmed yet, keeping any existing
    /// embargo. Fluffed only on expiry, giving a successor time to appear.
    pub fn hold(&mut self, txid: Hash48, now: Instant) {
        if !self.embargo.contains_key(&txid) {
            let until = self.embargo_deadline(now);
            self.embargo.insert(txid, until);
        }
    }

    pub fn seen_fluffed(&mut self, txid: &Hash48) {
        self.embargo.remove(txid);
    }

    pub fn is_embargoed(&self, txid: &Hash48) -> bool {
        self.embargo.contains_key(txid)
    }

    /// Txs whose embargo expired; the caller must fluff them.
    pub fn expired(&mut self, now: Instant) -> Vec<Hash48> {
        let done: Vec<Hash48> = self
            .embargo
            .iter()
            .filter(|(_, t)| now >= **t)
            .map(|(id, _)| *id)
            .collect();
        for id in &done {
            self.embargo.remove(id);
        }
        done
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn peers(n: u8) -> Vec<PeerId> {
        (1..=n).map(|i| PeerId([i; 48])).collect()
    }

    #[test]
    fn local_transactions_are_stemmed_to_a_successor() {
        let now = Instant::now();
        let mut d = Dandelion::new(
            DandelionConfig {
                fluff_percent: 100,
                ..Default::default()
            },
            [1; 32],
        );
        d.maintain(&peers(8), now);
        assert!(d.is_fluff_epoch());
        assert_eq!(d.successors().len(), 2);
        match d.route(None, [9; 48], now) {
            Route::Stem(p) => assert!(d.successors().contains(&p)),
            Route::Fluff => panic!("local transactions must be stemmed"),
        }
        assert_eq!(d.route(Some(PeerId([50; 48])), [8; 48], now), Route::Fluff);
    }

    #[test]
    fn assignment_is_stable_within_an_epoch() {
        let now = Instant::now();
        let mut d = Dandelion::new(
            DandelionConfig {
                fluff_percent: 0,
                ..Default::default()
            },
            [2; 32],
        );
        d.maintain(&peers(8), now);
        let src = Some(PeerId([77; 48]));
        let first = d.route(src, [1; 48], now);
        for i in 0..20u8 {
            assert_eq!(d.route(src, [i; 48], now), first);
        }
    }

    #[test]
    fn embargo_expires_and_lost_successor_reshuffles() {
        let now = Instant::now();
        let mut d = Dandelion::new(
            DandelionConfig {
                fluff_percent: 0,
                ..Default::default()
            },
            [3; 32],
        );
        d.maintain(&peers(3), now);
        assert!(matches!(d.route(None, [5; 48], now), Route::Stem(_)));
        assert!(d.expired(now + Duration::from_secs(10)).is_empty());
        assert_eq!(d.expired(now + Duration::from_secs(1000)), vec![[5; 48]]);
        let gone = d.successors()[0];
        let rest: Vec<PeerId> = peers(3).into_iter().filter(|p| *p != gone).collect();
        d.maintain(&rest, now);
        assert!(!d.successors().contains(&gone));
        d.maintain(&[], now);
        assert_eq!(d.route(None, [6; 48], now), Route::Fluff);
    }

    #[test]
    fn held_transactions_wait_for_the_embargo() {
        let now = Instant::now();
        let mut d = Dandelion::new(DandelionConfig::default(), [4; 32]);
        d.hold([7; 48], now);
        assert!(d.is_embargoed(&[7; 48]));
        assert!(d.expired(now + Duration::from_secs(38)).is_empty());
        assert_eq!(d.expired(now + Duration::from_secs(1000)), vec![[7; 48]]);
    }
}
