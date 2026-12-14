use std::sync::Arc;

use crate::internal::{
    DATASET_MIX, DomainHash, GOLDEN, avalanche64, decode_words, encode_words, rotl, sum_domain,
    word,
};
use crate::target::{Target, meets_target};
use crate::{Cache, Cancel, Config, Dataset, Digest, ITEM_BYTES, ZagaError};

/// Hashing engine. With a dataset: mining speed. Cache-only: derives dataset
/// items on demand (light verification).
#[derive(Debug, Clone)]
pub struct Engine {
    cache: Arc<Cache>,
    dataset: Option<Arc<Dataset>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NonceRange {
    pub start: u64,
    pub count: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MiningResult {
    pub nonce: u64,
    pub digest: Digest,
    pub attempts: u64,
}

impl NonceRange {
    pub fn validate(&self) -> Result<(), ZagaError> {
        if self.count > 0 && self.start > u64::MAX - (self.count - 1) {
            return Err(ZagaError::InvalidNonceRange);
        }
        Ok(())
    }
}

impl Engine {
    pub fn new(cache: Arc<Cache>, dataset: Option<Arc<Dataset>>) -> Result<Self, ZagaError> {
        if let Some(d) = &dataset
            && !d.matches(&cache)
        {
            return Err(ZagaError::DatasetMismatch);
        }
        Ok(Self { cache, dataset })
    }

    pub fn with_dataset(&self, cancel: &dyn Cancel) -> Result<Self, ZagaError> {
        if self.dataset.is_some() {
            return Ok(self.clone());
        }
        let d = Dataset::new(&self.cache, cancel)?;
        Self::new(self.cache.clone(), Some(Arc::new(d)))
    }

    pub fn cache_only(&self) -> Self {
        Self {
            cache: self.cache.clone(),
            dataset: None,
        }
    }

    pub fn config(&self) -> &Config {
        &self.cache.config
    }

    pub fn cache(&self) -> &Arc<Cache> {
        &self.cache
    }

    pub fn dataset(&self) -> Option<&Arc<Dataset>> {
        self.dataset.as_ref()
    }

    pub fn dataset_item(&self, index: u64) -> Result<[u8; ITEM_BYTES], ZagaError> {
        if index >= self.cache.config.dataset_items() {
            return Err(ZagaError::DatasetIndex);
        }
        Ok(match &self.dataset {
            Some(d) => d.item(index)?,
            None => self.cache.dataset_item(index),
        })
    }

    pub fn hash(&self, input: &[u8], nonce: u64) -> Result<Digest, ZagaError> {
        self.check_input(input)?;
        let mut scratchpad = vec![0u8; self.cache.config.scratchpad_bytes as usize];
        Ok(self.hash_with_scratchpad(input, nonce, &mut scratchpad))
    }

    pub fn verify(&self, input: &[u8], nonce: u64, target: &Target) -> Result<bool, ZagaError> {
        Ok(meets_target(&self.hash(input, nonce)?, target))
    }

    pub fn mine(
        &self,
        input: &[u8],
        target: &Target,
        range: NonceRange,
        cancel: &dyn Cancel,
    ) -> Result<MiningResult, ZagaError> {
        self.check_input(input)?;
        range.validate()?;
        let mut scratchpad = vec![0u8; self.cache.config.scratchpad_bytes as usize];
        for offset in 0..range.count {
            if cancel.cancelled() {
                return Err(ZagaError::Cancelled);
            }
            let nonce = range.start + offset;
            let digest = self.hash_with_scratchpad(input, nonce, &mut scratchpad);
            if meets_target(&digest, target) {
                return Ok(MiningResult {
                    nonce,
                    digest,
                    attempts: offset + 1,
                });
            }
        }
        Err(ZagaError::NonceNotFound)
    }

    fn check_input(&self, input: &[u8]) -> Result<(), ZagaError> {
        if input.len() as u64 > u64::from(self.cache.config.max_input_bytes) {
            return Err(ZagaError::InputTooLarge);
        }
        Ok(())
    }

    /// Initial scratchpad and registers for `(input, nonce)`. Shared with the GPU backend.
    pub(crate) fn hash_seed(&self, input: &[u8], nonce: u64) -> [u8; ITEM_BYTES] {
        let mut h = DomainHash::new("HASH-SEED");
        h.part(&self.cache.config_id);
        h.part(&self.cache.seed_id);
        h.part(&nonce.to_le_bytes());
        h.part(input);
        h.finish()
    }

    pub(crate) fn hash_with_scratchpad(
        &self,
        input: &[u8],
        nonce: u64,
        scratchpad: &mut [u8],
    ) -> Digest {
        let hash_seed = self.hash_seed(input, nonce);
        let lines = self.cache.config.scratchpad_lines();
        let mut previous = hash_seed;
        for index in 0..lines {
            let line = sum_domain("SCRATCHPAD", &[&hash_seed, &index.to_le_bytes(), &previous]);
            let off = index as usize * ITEM_BYTES;
            scratchpad[off..off + ITEM_BYTES].copy_from_slice(&line);
            previous = line;
        }

        let mut regs = [0u64; 16];
        let expanded = sum_domain("REGISTERS", &[&hash_seed]);
        for lane in 0..8 {
            regs[lane] = word(&hash_seed, lane);
            regs[lane + 8] = word(&expanded, lane);
        }

        let items = self.cache.config.dataset_items();
        for round in 0..self.cache.config.vm_rounds {
            let r = u64::from(round);
            let lane_a = (round & 15) as usize;
            let lane_b = ((round + 5) & 15) as usize;
            let scratch_index =
                avalanche64(regs[lane_a] ^ rotl(regs[lane_b], r) ^ (r + 1).wrapping_mul(GOLDEN))
                    % lines;
            let dataset_index = avalanche64(
                regs[(lane_a + 7) & 15]
                    .wrapping_add(regs[(lane_b + 3) & 15])
                    .wrapping_add(scratch_index)
                    ^ (r + 1).wrapping_mul(DATASET_MIX),
            ) % items;

            let data_words = match &self.dataset {
                Some(d) => decode_words(d.slice(dataset_index)),
                None => decode_words(&self.cache.dataset_item(dataset_index)),
            };
            let soff = scratch_index as usize * ITEM_BYTES;
            let mut scratch = decode_words(&scratchpad[soff..soff + ITEM_BYTES]);

            let opcode = regs[(lane_a + 11) & 15]
                ^ data_words[(round & 7) as usize]
                ^ scratch[((round + 3) & 7) as usize];
            for lane in 0..8usize {
                let dst = (lane + (round & 7) as usize) & 15;
                let src = (dst + 9) & 15;
                let x = scratch[lane];
                let y = data_words[(lane + (regs[src] & 7) as usize) & 7];
                let a = regs[dst];
                let b = regs[src];
                let value = match opcode.wrapping_add(lane as u64) & 7 {
                    0 => a.wrapping_add(x) ^ rotl(y, b),
                    1 => {
                        let p = u128::from(a ^ x) * u128::from(y | 1);
                        ((p >> 64) as u64) ^ (p as u64)
                    }
                    2 => a.wrapping_add(x.wrapping_mul(GOLDEN)).wrapping_add(y),
                    3 => rotl(a.wrapping_add(y), x) ^ b,
                    4 => ((a & y) ^ (!a & x)).wrapping_add(b),
                    5 => a.wrapping_add(x).swap_bytes() ^ rotl(y, r),
                    6 => (a ^ rotl(x, y)).wrapping_add(b ^ data_words[(lane + 5) & 7]),
                    _ => avalanche64(a.wrapping_add(x).wrapping_add(y).wrapping_add(b)),
                };
                regs[dst] = value;
                scratch[lane] ^= rotl(value.wrapping_add(data_words[(lane + 1) & 7]), regs[src]);
            }
            encode_words(&scratch, &mut scratchpad[soff..soff + ITEM_BYTES]);
        }

        let mut encoded = [0u8; 128];
        for (lane, v) in regs.iter().enumerate() {
            encoded[lane * 8..lane * 8 + 8].copy_from_slice(&v.to_le_bytes());
        }
        let mut h = DomainHash::new("FINAL");
        h.part(&hash_seed);
        h.part(&encoded);
        h.part(scratchpad);
        h.finish()
    }
}
