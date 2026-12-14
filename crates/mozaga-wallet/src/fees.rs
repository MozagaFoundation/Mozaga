//! Fee suggestions from the blocks the wallet already scans (PROTOCOL_V2 §10).
//!
//! Suggestions are levels `RELAY_MIN_FEE_PER_KIB << k`, so the fee a tx pays
//! says little about its wallet. Any other value needs an explicit fee rate.

use serde::Serialize;

/// Default relay minimum of nodes, per KiB. Policy, not consensus.
pub const RELAY_MIN_FEE_PER_KIB: u64 = 1000;

/// Fee rates per KiB.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct FeeSuggestion {
    /// The relay minimum: confirms when blocks have room.
    pub economy: u64,
    /// The median of recent blocks' lowest included rate, rounded up to a level.
    pub normal: u64,
    /// One level above `normal`.
    pub priority: u64,
}

/// Smallest level at or above `rate`.
pub fn level_up(rate: u64) -> u64 {
    let mut level = RELAY_MIN_FEE_PER_KIB;
    while level < rate {
        level = level.saturating_mul(2);
    }
    level
}

/// From a fee record (`ScanState::fee_record`: per block, its lowest included
/// rate if it was full, else 0). The lower median ignores any minority of
/// blocks, so a miner stuffing its own blocks with expensive txs to itself
/// moves nothing unless it mines most of them, and pays the treasury 10% of
/// those fees.
pub fn suggest(record: &[u64]) -> FeeSuggestion {
    let mut rates: Vec<u64> = record
        .iter()
        .map(|r| (*r).max(RELAY_MIN_FEE_PER_KIB))
        .collect();
    rates.sort_unstable();
    let median = rates
        .get(rates.len().saturating_sub(1) / 2)
        .copied()
        .unwrap_or(RELAY_MIN_FEE_PER_KIB);
    let normal = level_up(median);
    FeeSuggestion {
        economy: RELAY_MIN_FEE_PER_KIB,
        normal,
        priority: normal.saturating_mul(2),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quiet_full_and_manipulated() {
        let quiet = suggest(&[0; 20]);
        assert_eq!(
            (quiet.economy, quiet.normal, quiet.priority),
            (1000, 1000, 2000)
        );
        assert_eq!(suggest(&[]), quiet);

        let mut full = [0u64; 20];
        full[..10].fill(3000);
        assert_eq!(
            suggest(&full),
            quiet,
            "half the blocks full is not a majority"
        );
        full[10] = 3000;
        let busy = suggest(&full);
        assert_eq!((busy.normal, busy.priority), (4000, 8000));

        let mut stuffed = [0u64; 20];
        stuffed[..9].fill(1 << 40);
        assert_eq!(
            suggest(&stuffed),
            quiet,
            "a minority of blocks moves nothing"
        );

        assert_eq!(level_up(0), 1000);
        assert_eq!(level_up(1001), 2000);
        assert_eq!(level_up(u64::MAX), u64::MAX);
    }
}
