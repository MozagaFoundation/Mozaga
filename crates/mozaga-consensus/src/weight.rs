//! Fixed block limits: `max_block_weight` bytes and `MAX_BLOCK_TXS` transfers.
//! No median, no reward penalty.

use mozaga_primitives::constants::MAX_BLOCK_TXS;

use crate::{ChainParams, ConsensusError};

pub fn check_block_limits(
    weight: u64,
    txs: usize,
    params: &ChainParams,
) -> Result<(), ConsensusError> {
    if weight > params.max_block_weight {
        return Err(ConsensusError::Overweight {
            weight,
            limit: params.max_block_weight,
        });
    }
    if txs > MAX_BLOCK_TXS {
        return Err(ConsensusError::TooManyTransactions {
            count: txs,
            limit: MAX_BLOCK_TXS,
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn limits() {
        let p = ChainParams::mainnet();
        assert_eq!(p.max_block_weight, 48 << 20);
        assert_eq!(MAX_BLOCK_TXS, 60);
        assert!(check_block_limits(p.max_block_weight, MAX_BLOCK_TXS, &p).is_ok());
        assert!(check_block_limits(p.max_block_weight + 1, 1, &p).is_err());
        assert!(check_block_limits(1, MAX_BLOCK_TXS + 1, &p).is_err());
        // The smallest transfer (1-in/1-out, ~0.86 MB) can't exceed 60 per block by weight.
        assert!(p.max_block_weight / 857_000 <= 60);
    }
}
