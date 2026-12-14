use crate::{ITEM_BYTES, ZagaError};

const MIN_CACHE_BYTES: u64 = 4 << 10;
const MAX_CACHE_BYTES: u64 = 1 << 30;
const MIN_DATASET_BYTES: u64 = 16 << 10;
const MAX_DATASET_BYTES: u64 = 8 << 30;
const MIN_SCRATCHPAD_BYTES: u64 = 4 << 10;
const MAX_SCRATCHPAD_BYTES: u64 = 16 << 20;
const MAX_CACHE_ROUNDS: u32 = 8;
const MAX_DATASET_PARENTS: u32 = 256;
const MAX_VM_ROUNDS: u32 = 1 << 16;
const MAX_INPUT_LIMIT: u32 = 16 << 20;
const DEFAULT_INPUT_BYTES: u32 = 33547;

pub const MAX_SEED_BYTES: usize = 1 << 20;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Config {
    pub cache_bytes: u64,
    pub dataset_bytes: u64,
    pub scratchpad_bytes: u64,
    pub cache_rounds: u32,
    pub dataset_parents: u32,
    pub vm_rounds: u32,
    pub max_input_bytes: u32,
}

impl Config {
    pub const PRODUCTION: Self = Self {
        cache_bytes: 256 << 20,
        dataset_bytes: 1 << 30,
        scratchpad_bytes: 2 << 20,
        cache_rounds: 3,
        dataset_parents: 64,
        vm_rounds: 4096,
        max_input_bytes: DEFAULT_INPUT_BYTES,
    };

    /// Small parameters for tests and devnets.
    pub const TEST: Self = Self {
        cache_bytes: 32 << 10,
        dataset_bytes: 128 << 10,
        scratchpad_bytes: 16 << 10,
        cache_rounds: 2,
        dataset_parents: 8,
        vm_rounds: 128,
        max_input_bytes: 64 << 10,
    };

    pub fn validate(&self) -> Result<(), ZagaError> {
        validate_size(
            self.cache_bytes,
            MIN_CACHE_BYTES,
            MAX_CACHE_BYTES,
            "cache bytes",
        )?;
        validate_size(
            self.dataset_bytes,
            MIN_DATASET_BYTES,
            MAX_DATASET_BYTES,
            "dataset bytes",
        )?;
        validate_size(
            self.scratchpad_bytes,
            MIN_SCRATCHPAD_BYTES,
            MAX_SCRATCHPAD_BYTES,
            "scratchpad bytes",
        )?;
        if usize::try_from(self.dataset_bytes).is_err() {
            return Err(ZagaError::InvalidConfig(
                "dataset bytes exceed platform allocation limit",
            ));
        }
        if self.cache_rounds == 0 || self.cache_rounds > MAX_CACHE_ROUNDS {
            return Err(ZagaError::InvalidConfig("cache rounds must be in [1,8]"));
        }
        if self.dataset_parents == 0 || self.dataset_parents > MAX_DATASET_PARENTS {
            return Err(ZagaError::InvalidConfig(
                "dataset parents must be in [1,256]",
            ));
        }
        if self.vm_rounds == 0 || self.vm_rounds > MAX_VM_ROUNDS {
            return Err(ZagaError::InvalidConfig("VM rounds must be in [1,65536]"));
        }
        if self.max_input_bytes == 0 || self.max_input_bytes > MAX_INPUT_LIMIT {
            return Err(ZagaError::InvalidConfig(
                "maximum input bytes must be in [1,16777216]",
            ));
        }
        Ok(())
    }

    /// Canonical 40-byte LE encoding, hashed into the config id.
    pub(crate) fn encode(&self) -> [u8; 40] {
        let mut out = [0u8; 40];
        out[0..8].copy_from_slice(&self.cache_bytes.to_le_bytes());
        out[8..16].copy_from_slice(&self.dataset_bytes.to_le_bytes());
        out[16..24].copy_from_slice(&self.scratchpad_bytes.to_le_bytes());
        out[24..28].copy_from_slice(&self.cache_rounds.to_le_bytes());
        out[28..32].copy_from_slice(&self.dataset_parents.to_le_bytes());
        out[32..36].copy_from_slice(&self.vm_rounds.to_le_bytes());
        out[36..40].copy_from_slice(&self.max_input_bytes.to_le_bytes());
        out
    }

    pub fn cache_items(&self) -> u64 {
        self.cache_bytes / ITEM_BYTES as u64
    }

    pub fn dataset_items(&self) -> u64 {
        self.dataset_bytes / ITEM_BYTES as u64
    }

    pub fn scratchpad_lines(&self) -> u64 {
        self.scratchpad_bytes / ITEM_BYTES as u64
    }
}

fn validate_size(value: u64, min: u64, max: u64, what: &'static str) -> Result<(), ZagaError> {
    if value < min || value > max || !value.is_multiple_of(ITEM_BYTES as u64) {
        return Err(ZagaError::InvalidConfig(what));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn presets_are_valid() {
        assert_eq!(Config::PRODUCTION.validate(), Ok(()));
        assert_eq!(Config::TEST.validate(), Ok(()));
    }

    #[test]
    fn bounds_are_enforced() {
        let mut c = Config::TEST;
        c.cache_bytes += 1;
        assert!(c.validate().is_err());
        let mut c = Config::TEST;
        c.cache_rounds = 0;
        assert!(c.validate().is_err());
        let mut c = Config::TEST;
        c.vm_rounds = (1 << 16) + 1;
        assert!(c.validate().is_err());
        let mut c = Config::TEST;
        c.scratchpad_bytes = 32 << 20;
        assert!(c.validate().is_err());
    }
}
