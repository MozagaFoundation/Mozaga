//! Block reward and its split, in atomic units.
//!
//! `reward(S) = max((cap - S) / decay_blocks, S * tail_rate_bps / (10_000 * blocks_per_year))`:
//! a smooth decline from the launch reward that hands over to a perpetual
//! tail of `tail_rate_bps` per year of current supply. Both terms are
//! continuous in `S`, so the reward never jumps. A per-block rate of 1.98%
//! compounds to 2.00% a year.

use crate::params::{Emission, Treasury};

/// Reward of the block at `height` after `minted` units were issued.
pub fn block_reward(minted: u64, height: u64, e: &Emission) -> u64 {
    let s = u128::from(minted);
    let curve = u128::from(e.cap.saturating_sub(minted)) / u128::from(e.decay_blocks.max(1));
    let tail = s * u128::from(e.tail_rate_bps) / (10_000 * u128::from(e.blocks_per_year.max(1)));
    let full = curve.max(tail);
    let ramped = if height < e.ramp_blocks {
        full * u128::from(height) / u128::from(e.ramp_blocks)
    } else {
        full
    };
    u64::try_from(ramped).unwrap_or(u64::MAX)
}

/// `(miner, treasury)` shares of a block's reward plus fees. The treasury
/// share rounds down; the remainder goes to the miner.
pub fn split(reward: u64, fees: u64, t: &Treasury) -> Option<(u64, u64)> {
    let total = reward.checked_add(fees)?;
    let treasury = u64::try_from(u128::from(total) * u128::from(t.share_bps) / 10_000).ok()?;
    Some((total - treasury, treasury))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ChainParams;
    use mozaga_primitives::constants::COIN;

    fn e() -> Emission {
        ChainParams::mainnet().emission
    }

    fn reward(minted: u64) -> u64 {
        block_reward(minted, u64::MAX, &e())
    }

    #[test]
    fn launch_and_tail() {
        assert_eq!(reward(0), 40 * COIN);
        // At 250M only the tail pays: 250M * 1.98% / 525,960 ~ 9.41 EXO.
        let at_cap = reward(250_000_000 * COIN);
        assert!((9 * COIN..10 * COIN).contains(&at_cap), "{at_cap}");
        assert!(reward(1_000_000_000 * COIN) > 37 * COIN);
        assert!(reward(u64::MAX) > 0);
    }

    #[test]
    fn crossover_is_continuous() {
        let e = e();
        let mut s = 0u64;
        let mut last = reward(0);
        let mut crossover = None;
        while s < 300_000_000 * COIN {
            s += 100_000 * COIN;
            let r = reward(s);
            let step = r.abs_diff(last);
            assert!(step < COIN / 50, "jump of {step} at {s}");
            let curve = (e.cap.saturating_sub(s)) / e.decay_blocks;
            if crossover.is_none() && curve < r {
                crossover = Some(s);
            }
            last = r;
        }
        let c = crossover.unwrap() / COIN;
        assert!((202_000_000..203_000_000).contains(&c), "crossover at {c}");
    }

    #[test]
    fn tail_compounds_to_two_percent_a_year() {
        let e = e();
        let start = 400_000_000 * COIN;
        let mut s = start;
        for _ in 0..e.blocks_per_year {
            s += reward(s);
        }
        let growth = (s - start) as f64 / start as f64;
        assert!((0.0199..0.0201).contains(&growth), "{growth}");
    }

    #[test]
    fn ramp() {
        let e = e();
        assert_eq!(block_reward(0, 0, &e), 0);
        assert_eq!(block_reward(0, e.ramp_blocks / 2, &e), 20 * COIN);
        assert_eq!(block_reward(0, e.ramp_blocks, &e), 40 * COIN);
        let dev = ChainParams::devnet().emission;
        assert_eq!(block_reward(0, 1, &dev), 40 * COIN);
    }

    #[test]
    fn treasury_split() {
        let t = ChainParams::mainnet().treasury;
        assert_eq!(
            split(38 * COIN, 192_500_000, &t),
            Some((3_593_250_000, 399_250_000))
        );
        assert_eq!(split(9, 0, &t), Some((9, 0)));
        assert_eq!(split(19, 0, &t), Some((18, 1)));
        assert_eq!(split(u64::MAX, 1, &t), None);
        let (m, tr) = split(u64::MAX - 7, 7, &t).unwrap();
        assert_eq!(m + tr, u64::MAX);
    }

    #[test]
    fn extreme_inputs_do_not_overflow() {
        let e = e();
        assert_eq!(block_reward(0, u64::MAX, &e), 40 * COIN);
        let past_cap = block_reward(u64::MAX, u64::MAX, &e);
        assert_eq!(
            u128::from(past_cap),
            u128::from(u64::MAX) * 198 / (10_000 * 525_960)
        );
        assert_eq!(block_reward(u64::MAX, 0, &e), 0);
    }
}
