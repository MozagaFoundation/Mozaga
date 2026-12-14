use crate::internal::{GOLDEN, avalanche64, sum_domain, word};
use crate::{Cancel, Config, ITEM_BYTES, MAX_SEED_BYTES, ZagaError};

/// Seed-derived cache. Built sequentially.
pub struct Cache {
    pub(crate) config: Config,
    pub(crate) config_id: [u8; ITEM_BYTES],
    pub(crate) seed_id: [u8; ITEM_BYTES],
    pub(crate) data: Vec<u8>,
}

impl core::fmt::Debug for Cache {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Cache")
            .field("config", &self.config)
            .field("seed_id", &&self.seed_id[..8])
            .finish_non_exhaustive()
    }
}

/// `(config_id, seed_id)` for a configuration and seed.
pub fn identifiers(
    config: &Config,
    seed: &[u8],
) -> Result<([u8; ITEM_BYTES], [u8; ITEM_BYTES]), ZagaError> {
    config.validate()?;
    if seed.len() > MAX_SEED_BYTES {
        return Err(ZagaError::SeedTooLarge);
    }
    let config_id = sum_domain("CONFIG", &[&config.encode()]);
    let seed_id = sum_domain("SEED", &[&config_id, seed]);
    Ok((config_id, seed_id))
}

impl Cache {
    pub fn new(config: Config, seed: &[u8], cancel: &dyn Cancel) -> Result<Self, ZagaError> {
        let (config_id, seed_id) = identifiers(&config, seed)?;
        let count = config.cache_items();
        let len = usize::try_from(config.cache_bytes)
            .map_err(|_| ZagaError::InvalidConfig("cache too large"))?;
        let mut data = vec![0u8; len];

        let mut previous = seed_id;
        for index in 0..count {
            if index & 255 == 0 && cancel.cancelled() {
                return Err(ZagaError::Cancelled);
            }
            let item = sum_domain("CACHE-INIT", &[&seed_id, &index.to_le_bytes(), &previous]);
            let off = index as usize * ITEM_BYTES;
            data[off..off + ITEM_BYTES].copy_from_slice(&item);
            previous = item;
        }

        for round in 0..config.cache_rounds {
            let round_bytes = round.to_le_bytes();
            for index in 0..count {
                if index & 255 == 0 && cancel.cancelled() {
                    return Err(ZagaError::Cancelled);
                }
                let off = index as usize * ITEM_BYTES;
                let mut current = [0u8; ITEM_BYTES];
                current.copy_from_slice(&data[off..off + ITEM_BYTES]);
                let selector = word(&current, 0)
                    ^ word(&current, 3)
                    ^ u64::from(round + 1).wrapping_mul(GOLDEN)
                    ^ index;
                let reference = (avalanche64(selector) % count) as usize * ITEM_BYTES;
                let previous_index = ((index + count - 1) % count) as usize * ITEM_BYTES;
                let mixed = sum_domain(
                    "CACHE-MIX",
                    &[
                        &seed_id,
                        &round_bytes,
                        &index.to_le_bytes(),
                        &current,
                        &data[previous_index..previous_index + ITEM_BYTES],
                        &data[reference..reference + ITEM_BYTES],
                    ],
                );
                data[off..off + ITEM_BYTES].copy_from_slice(&mixed);
            }
        }

        if cancel.cancelled() {
            return Err(ZagaError::Cancelled);
        }
        Ok(Self {
            config,
            config_id,
            seed_id,
            data,
        })
    }

    pub fn config(&self) -> &Config {
        &self.config
    }

    pub fn config_id(&self) -> &[u8; ITEM_BYTES] {
        &self.config_id
    }

    pub fn seed_id(&self) -> &[u8; ITEM_BYTES] {
        &self.seed_id
    }

    pub fn item_count(&self) -> u64 {
        (self.data.len() / ITEM_BYTES) as u64
    }

    pub(crate) fn item(&self, index: u64) -> &[u8] {
        let off = index as usize * ITEM_BYTES;
        &self.data[off..off + ITEM_BYTES]
    }

    pub fn raw(&self) -> &[u8] {
        &self.data
    }
}
