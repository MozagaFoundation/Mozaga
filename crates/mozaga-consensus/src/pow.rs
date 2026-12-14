//! Proof-of-work verification with per-epoch Zaga engines.

use std::collections::{HashMap, VecDeque};
use std::sync::Arc;

use mozaga_primitives::Header;
use mozaga_zaga::{Cache, Cancel, Engine, NeverCancel, difficulty_to_target, meets_target};
use parking_lot::Mutex;
use rayon::prelude::*;

use crate::{ChainParams, ConsensusError};

/// LRU of per-seed engines, since a production cache takes seconds to build.
/// Holds `capacity` plus the pinned (tip epoch) engine, which is never evicted.
#[derive(Debug)]
pub struct SeedEngines {
    params: ChainParams,
    capacity: usize,
    cache: Mutex<EngineCache>,
    /// Per-seed build lock so concurrent misses build once.
    building: Mutex<HashMap<[u8; 64], Arc<Mutex<()>>>>,
    #[cfg(test)]
    builds: std::sync::atomic::AtomicUsize,
}

#[derive(Debug, Default)]
struct EngineCache {
    pinned: Option<[u8; 64]>,
    pinned_engine: Option<Engine>,
    /// Least recently used first.
    recent: VecDeque<([u8; 64], Engine)>,
}

impl EngineCache {
    fn get(&mut self, seed: &[u8; 64]) -> Option<Engine> {
        if self.pinned.as_ref() == Some(seed)
            && let Some(e) = &self.pinned_engine
        {
            return Some(e.clone());
        }
        let i = self.recent.iter().position(|(s, _)| s == seed)?;
        let entry = self.recent.remove(i)?;
        let e = entry.1.clone();
        self.recent.push_back(entry);
        Some(e)
    }

    fn put(&mut self, seed: [u8; 64], engine: Engine, capacity: usize) {
        if self.pinned == Some(seed) {
            self.pinned_engine = Some(engine);
            return;
        }
        if self.recent.iter().any(|(s, _)| *s == seed) {
            return;
        }
        self.recent.push_back((seed, engine));
        while self.recent.len() > capacity {
            self.recent.pop_front();
        }
    }
}

impl SeedEngines {
    pub fn new(params: ChainParams) -> Self {
        Self {
            params,
            capacity: 2,
            cache: Mutex::new(EngineCache::default()),
            building: Mutex::new(HashMap::new()),
            #[cfg(test)]
            builds: Default::default(),
        }
    }

    /// Exempts `seed` (next block's epoch) from eviction. The old pinned engine
    /// becomes a normal entry.
    pub fn pin(&self, seed: &[u8; 64]) {
        let mut c = self.cache.lock();
        if c.pinned.as_ref() == Some(seed) {
            return;
        }
        let old = c.pinned.replace(*seed).zip(c.pinned_engine.take());
        if let Some(i) = c.recent.iter().position(|(s, _)| s == seed) {
            c.pinned_engine = c.recent.remove(i).map(|(_, e)| e);
        }
        if let Some((s, e)) = old {
            c.put(s, e, self.capacity);
        }
    }

    /// Cache-only engine for `seed`, built on first use.
    pub fn engine(&self, seed: &[u8; 64]) -> Result<Engine, ConsensusError> {
        self.engine_with(seed, &NeverCancel)
    }

    pub fn engine_with(
        &self,
        seed: &[u8; 64],
        cancel: &dyn Cancel,
    ) -> Result<Engine, ConsensusError> {
        if let Some(e) = self.cache.lock().get(seed) {
            return Ok(e);
        }
        let slot = self.building.lock().entry(*seed).or_default().clone();
        let result = {
            let _building = slot.lock();
            let cached = self.cache.lock().get(seed);
            match cached {
                Some(e) => Ok(e),
                None => self.build(seed, cancel),
            }
        };
        let mut building = self.building.lock();
        if building.get(seed).is_some_and(|s| Arc::ptr_eq(s, &slot))
            && Arc::strong_count(&slot) == 2
        {
            building.remove(seed);
        }
        result
    }

    fn build(&self, seed: &[u8; 64], cancel: &dyn Cancel) -> Result<Engine, ConsensusError> {
        #[cfg(test)]
        self.builds
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let cache = Arc::new(Cache::new(self.params.zaga, seed, cancel)?);
        let engine = Engine::new(cache, None)?;
        self.cache.lock().put(*seed, engine.clone(), self.capacity);
        Ok(engine)
    }

    #[cfg(test)]
    fn cached(&self, seed: &[u8; 64]) -> bool {
        let c = self.cache.lock();
        (c.pinned.as_ref() == Some(seed) && c.pinned_engine.is_some())
            || c.recent.iter().any(|(s, _)| s == seed)
    }
}

/// Checks the header's Zaga digest against its difficulty.
pub fn verify_pow(header: &Header, engine: &Engine) -> Result<(), ConsensusError> {
    let target = difficulty_to_target(&header.difficulty)?;
    let digest = engine.hash(&header.mining_blob(), header.nonce)?;
    if meets_target(&digest, &target) {
        Ok(())
    } else {
        Err(ConsensusError::InsufficientWork)
    }
}

/// Checks `headers[i]` against `seeds[i]` in parallel, building the next epoch's
/// engine meanwhile (one build at a time). Returns the first failure by index.
pub fn verify_pow_batch(
    engines: &SeedEngines,
    headers: &[Header],
    seeds: &[[u8; 64]],
) -> Result<(), ConsensusError> {
    assert_eq!(headers.len(), seeds.len());
    let mut runs: Vec<(usize, usize)> = Vec::new();
    for i in 0..seeds.len() {
        match runs.last_mut() {
            Some((start, end)) if seeds[*start] == seeds[i] => *end = i + 1,
            _ => runs.push((i, i + 1)),
        }
    }
    let Some(&(first, _)) = runs.first() else {
        return Ok(());
    };
    std::thread::scope(|s| {
        let mut engine = engines.engine(&seeds[first])?;
        for (k, &(start, end)) in runs.iter().enumerate() {
            let next = runs
                .get(k + 1)
                .map(|&(n, _)| s.spawn(move || engines.engine(&seeds[n])));
            let failed = (start..end)
                .into_par_iter()
                .find_map_first(|i| verify_pow(&headers[i], &engine).err());
            let next = next.map(|h| h.join().unwrap_or_else(|e| std::panic::resume_unwind(e)));
            if let Some(e) = failed {
                return Err(e);
            }
            if let Some(n) = next {
                engine = n?;
            }
        }
        Ok(())
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use mozaga_primitives::constants::HEADER_VERSION;
    use mozaga_zaga::NonceRange;
    use num_bigint::BigUint;

    #[test]
    fn mine_and_verify_devnet_header() -> Result<(), ConsensusError> {
        let params = ChainParams::devnet();
        let engines = SeedEngines::new(params.clone());
        let seed = crate::seed::seed_for_height(1, &[7; 48], &params);
        let engine = engines.engine(&seed)?;
        let mut header = Header {
            version: HEADER_VERSION,
            height: 1,
            parent: [7; 48],
            timestamp: 60,
            difficulty: BigUint::from(16u32),
            total_work: BigUint::from(16u32),
            tx_root: [1; 48],
            commitment_root: [2; 48],
            nullifier_root: [3; 48],
            block_weight: 0,
            nonce: 0,
        };
        let target = difficulty_to_target(&header.difficulty)?;
        let found = engine.mine(
            &header.mining_blob(),
            &target,
            NonceRange {
                start: 0,
                count: 1 << 20,
            },
            &NeverCancel,
        )?;
        header.nonce = found.nonce;
        verify_pow(&header, &engine)?;
        header.timestamp += 1;
        let digest = engine.hash(&header.mining_blob(), header.nonce)?;
        assert_eq!(
            verify_pow(&header, &engine).is_ok(),
            meets_target(&digest, &target)
        );
        assert!(engines.engine(&seed).is_ok());
        Ok(())
    }

    #[test]
    fn pinned_engine_survives_old_epochs() -> Result<(), ConsensusError> {
        let engines = SeedEngines::new(ChainParams::devnet());
        let tip = [1u8; 64];
        engines.pin(&tip);
        engines.engine(&tip)?;
        for i in 2..6u8 {
            engines.engine(&[i; 64])?;
        }
        assert!(engines.cached(&tip), "old epochs evicted the tip's engine");
        assert!(!engines.cached(&[2; 64]));
        // Recently used entries outlive older ones.
        engines.engine(&[4; 64])?;
        engines.engine(&[9; 64])?;
        assert!(engines.cached(&[4; 64]));
        assert!(!engines.cached(&[5; 64]));
        // Re-pinning demotes the old tip engine to a normal entry.
        engines.pin(&[7; 64]);
        assert!(engines.cached(&tip));
        Ok(())
    }

    #[test]
    fn concurrent_misses_build_one_cache() {
        let engines = SeedEngines::new(ChainParams::devnet());
        std::thread::scope(|s| {
            for _ in 0..8 {
                s.spawn(|| engines.engine(&[3; 64]).map(|_| ()));
            }
        });
        assert_eq!(engines.builds.load(std::sync::atomic::Ordering::Relaxed), 1);
        assert!(engines.building.lock().is_empty());
    }
}
