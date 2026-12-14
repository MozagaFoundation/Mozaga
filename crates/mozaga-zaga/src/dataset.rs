use std::sync::atomic::{AtomicBool, Ordering};

use rayon::prelude::*;

use crate::internal::{
    DATASET_MIX, GOLDEN, avalanche64, decode_words, encode_words, rotl, sum_domain, word,
};
use crate::{Cache, Cancel, Config, ITEM_BYTES, ZagaError};

/// Full dataset, derived item by item from the cache. Miners keep it in memory.
pub struct Dataset {
    pub(crate) config: Config,
    pub(crate) config_id: [u8; ITEM_BYTES],
    pub(crate) seed_id: [u8; ITEM_BYTES],
    pub(crate) data: Vec<u8>,
}

impl core::fmt::Debug for Dataset {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Dataset")
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

impl Dataset {
    /// Builds all items in parallel; they don't depend on each other.
    pub fn new(cache: &Cache, cancel: &dyn Cancel) -> Result<Self, ZagaError> {
        let len = usize::try_from(cache.config.dataset_bytes).map_err(|_| {
            ZagaError::InvalidConfig("dataset bytes exceed platform allocation limit")
        })?;
        let mut data = vec![0u8; len];
        let stop = AtomicBool::new(false);
        data.par_chunks_mut(ITEM_BYTES * 64)
            .enumerate()
            .for_each(|(chunk, out)| {
                if stop.load(Ordering::Relaxed) || cancel.cancelled() {
                    stop.store(true, Ordering::Relaxed);
                    return;
                }
                for (i, item) in out.chunks_mut(ITEM_BYTES).enumerate() {
                    item.copy_from_slice(&cache.dataset_item((chunk * 64 + i) as u64));
                }
            });
        if stop.load(Ordering::Relaxed) || cancel.cancelled() {
            return Err(ZagaError::Cancelled);
        }
        Ok(Self {
            config: cache.config,
            config_id: cache.config_id,
            seed_id: cache.seed_id,
            data,
        })
    }

    pub fn config(&self) -> &Config {
        &self.config
    }

    pub fn item_count(&self) -> u64 {
        (self.data.len() / ITEM_BYTES) as u64
    }

    pub fn item(&self, index: u64) -> Result<[u8; ITEM_BYTES], ZagaError> {
        if index >= self.item_count() {
            return Err(ZagaError::DatasetIndex);
        }
        let off = index as usize * ITEM_BYTES;
        let mut out = [0u8; ITEM_BYTES];
        out.copy_from_slice(&self.data[off..off + ITEM_BYTES]);
        Ok(out)
    }

    pub(crate) fn slice(&self, index: u64) -> &[u8] {
        let off = index as usize * ITEM_BYTES;
        &self.data[off..off + ITEM_BYTES]
    }

    pub(crate) fn matches(&self, cache: &Cache) -> bool {
        self.config == cache.config
            && self.config_id == cache.config_id
            && self.seed_id == cache.seed_id
    }

    pub fn raw(&self) -> &[u8] {
        &self.data
    }
}

impl Cache {
    /// Dataset item `index` from the cache. Caller checks `index` is in range.
    pub(crate) fn dataset_item(&self, index: u64) -> [u8; ITEM_BYTES] {
        let cache_count = self.item_count();
        let seed_word = word(&self.seed_id, 0);
        let base = avalanche64(index ^ seed_word) % cache_count;
        let index_bytes = index.to_le_bytes();
        let state_bytes = sum_domain(
            "DATASET-INIT",
            &[
                &self.seed_id,
                &self.config_id,
                &index_bytes,
                self.item(base),
            ],
        );
        let mut state = decode_words(&state_bytes);
        for parent in 0..self.config.dataset_parents {
            let lane = (parent & 7) as usize;
            let selector = avalanche64(
                state[lane]
                    ^ state[(lane + 3) & 7]
                    ^ index
                    ^ u64::from(parent + 1).wrapping_mul(DATASET_MIX),
            );
            let parent_words = decode_words(self.item(selector % cache_count));
            for w in 0..8 {
                let left = state[(w + 7) & 7];
                let right = state[(w + 1) & 7];
                let source = parent_words[(w + parent as usize) & 7];
                let value = (state[w] ^ source)
                    .wrapping_add(left ^ selector)
                    .wrapping_add(((w + 1) as u64).wrapping_mul(GOLDEN));
                state[w] = rotl(
                    value,
                    right.wrapping_add(u64::from(parent)).wrapping_add(w as u64),
                );
            }
        }
        let mut mixed = [0u8; ITEM_BYTES];
        encode_words(&state, &mut mixed);
        sum_domain("DATASET-FINAL", &[&self.seed_id, &index_bytes, &mixed])
    }
}
