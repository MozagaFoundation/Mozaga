//! Timestamp-driven difficulty with a symmetric exponential half-life.

use std::collections::HashMap;
use std::sync::{Mutex, OnceLock, PoisonError};

use num_bigint::BigUint;
use num_integer::Integer;
use num_traits::{One, Zero};

use crate::ConsensusError;

const PRECISION_BITS: u32 = 64;

fn scale() -> BigUint {
    BigUint::one() << PRECISION_BITS
}

fn max_difficulty() -> BigUint {
    (BigUint::one() << 512u32) - BigUint::one()
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DifficultyCalculator {
    minimum: BigUint,
    max_up: u64,
    half_life: u64,
    decay_per_second: BigUint,
}

impl DifficultyCalculator {
    pub fn new(minimum: BigUint, max_up: u64, half_life: u64) -> Result<Self, ConsensusError> {
        if minimum.is_zero() || minimum.bits() > 512 {
            return Err(ConsensusError::Params(
                "minimum difficulty must be positive and at most 512 bits",
            ));
        }
        if max_up == 0 || max_up > 1_000_000 {
            return Err(ConsensusError::Params("maximum upward factor out of range"));
        }
        if half_life == 0 || half_life > 3600 {
            return Err(ConsensusError::Params("decay half-life out of range"));
        }
        Ok(Self {
            minimum,
            max_up,
            half_life,
            decay_per_second: decay_per_second(half_life),
        })
    }

    /// Child difficulty from parent difficulty and elapsed seconds.
    pub fn calculate_symmetric(
        &self,
        parent: &BigUint,
        elapsed: u64,
        target: u64,
    ) -> Result<BigUint, ConsensusError> {
        if parent.is_zero() || parent.bits() > 512 {
            return Err(ConsensusError::Params("parent difficulty is invalid"));
        }
        if elapsed == 0 || target == 0 {
            return Err(ConsensusError::Params(
                "elapsed and target seconds must be positive",
            ));
        }
        if elapsed == target {
            return Ok(parent.clone());
        }
        if elapsed > target {
            if *parent <= self.minimum {
                return Ok(self.minimum.clone());
            }
            let factor = fixed_pow(&self.decay_per_second, elapsed - target);
            let adjusted = fixed_mul(parent, &factor);
            return Ok(adjusted.max(self.minimum.clone()));
        }
        let factor = fixed_pow(&self.decay_per_second, target - elapsed);
        let cap = parent * self.max_up;
        if factor.is_zero() {
            return Ok(cap.min(max_difficulty()));
        }
        let adjusted = ceil_div(&(parent * scale()), &factor);
        Ok(adjusted.min(cap).min(max_difficulty()))
    }
}

/// Memoized `compute_decay`: every header check builds a calculator, and the
/// search costs tens of ms at a 600 s half-life.
fn decay_per_second(half_life: u64) -> BigUint {
    static CACHE: OnceLock<Mutex<HashMap<u64, BigUint>>> = OnceLock::new();
    let cache = CACHE.get_or_init(Default::default);
    let lock = || cache.lock().unwrap_or_else(PoisonError::into_inner);
    if let Some(d) = lock().get(&half_life) {
        return d.clone();
    }
    let d = compute_decay(half_life);
    lock().insert(half_life, d.clone());
    d
}

/// Largest `d` with `d^half_life <= 2^(64*half_life - 1)`: `2^(-1/half_life)` in 2^64 fixed point.
fn compute_decay(half_life: u64) -> BigUint {
    let threshold = BigUint::one() << (PRECISION_BITS as u64 * half_life - 1);
    let mut low = BigUint::zero();
    let mut high = scale() + BigUint::one();
    let exp = half_life as u32;
    while &high - &low > BigUint::one() {
        let mid: BigUint = (&low + &high) >> 1u32;
        if mid.pow(exp) <= threshold {
            low = mid;
        } else {
            high = mid;
        }
    }
    low
}

fn fixed_mul(a: &BigUint, b: &BigUint) -> BigUint {
    (a * b) >> PRECISION_BITS
}

fn fixed_pow(base: &BigUint, mut exponent: u64) -> BigUint {
    let mut result = scale();
    let mut factor = base.clone();
    while exponent > 0 && !result.is_zero() {
        if exponent & 1 == 1 {
            result = fixed_mul(&result, &factor);
        }
        exponent >>= 1;
        if exponent > 0 {
            factor = fixed_mul(&factor, &factor);
        }
    }
    result
}

fn ceil_div(n: &BigUint, d: &BigUint) -> BigUint {
    let (q, r) = n.div_rem(d);
    if r.is_zero() { q } else { q + BigUint::one() }
}

/// `parent_total + block_work`, bounded to 4096 bits.
pub fn add_work(parent_total: &BigUint, block_work: &BigUint) -> Result<BigUint, ConsensusError> {
    if parent_total.bits() > 4096 {
        return Err(ConsensusError::Params("parent total work is invalid"));
    }
    if block_work.is_zero() || block_work.bits() > 512 {
        return Err(ConsensusError::Params("block work is invalid"));
    }
    let total = parent_total + block_work;
    if total.bits() > 4096 {
        return Err(ConsensusError::Params("total work exceeds 4096 bits"));
    }
    Ok(total)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn half_life_halves() {
        let c = DifficultyCalculator::new(BigUint::from(1u32), 16, 30).ok();
        let c = c.as_ref().map(|c| {
            c.calculate_symmetric(&BigUint::from(1u64 << 40), 15 + 30, 15)
                .ok()
        });
        let got = c.flatten().unwrap_or_default();
        let want = BigUint::from(1u64 << 39);
        let diff = if got > want {
            &got - &want
        } else {
            &want - &got
        };
        assert!(diff < BigUint::from(1u64 << 10), "got {got}");
    }

    /// Second-by-second mining at `hashrate(t)` against the real-time rule.
    /// Returns block timestamps.
    fn simulate(
        calc: &DifficultyCalculator,
        start: &BigUint,
        secs: u64,
        hashrate: impl Fn(u64) -> f64,
    ) -> Vec<u64> {
        let mut rng = 0x2545_f491_4f6c_dd1du64;
        let mut uniform = move || {
            rng ^= rng << 13;
            rng ^= rng >> 7;
            rng ^= rng << 17;
            (rng >> 11) as f64 / (1u64 << 53) as f64
        };
        let (mut parent, mut parent_t) = (start.clone(), 0u64);
        let mut blocks = Vec::new();
        for t in 1..=secs {
            let d = calc.calculate_symmetric(&parent, t - parent_t, 60).unwrap();
            let d_f = d.to_string().parse::<f64>().unwrap();
            if uniform() < hashrate(t) / d_f {
                blocks.push(t);
                parent = d;
                parent_t = t;
            }
        }
        blocks
    }

    fn intervals(blocks: &[u64], from: u64, to: u64) -> Vec<u64> {
        let b: Vec<u64> = blocks
            .iter()
            .copied()
            .filter(|t| (from..to).contains(t))
            .collect();
        b.windows(2).map(|w| w[1] - w[0]).collect()
    }

    fn mean(v: &[u64]) -> f64 {
        v.iter().sum::<u64>() as f64 / v.len().max(1) as f64
    }

    /// 2 h at full power, a 6 h outage of `loss`, then 6 h with power back.
    #[test]
    fn outage_recovery() {
        const H: u64 = 3600;
        let full = 1.0e6;
        let calc = DifficultyCalculator::new(BigUint::from(1u32), 16, 600).unwrap();
        let start = BigUint::from((full * 60.0) as u64);
        for loss in [0.5, 0.8, 0.95] {
            let rate = |t: u64| {
                if (2 * H..8 * H).contains(&t) {
                    full * (1.0 - loss)
                } else {
                    full
                }
            };
            let blocks = simulate(&calc, &start, 14 * H, rate);
            let first_gap = blocks.iter().find(|t| **t >= 2 * H).unwrap()
                - blocks.iter().rev().find(|t| **t < 2 * H).unwrap();
            assert!(
                first_gap < 45 * 60,
                "loss {loss}: first block after {first_gap}s"
            );
            let during = mean(&intervals(&blocks, 3 * H, 8 * H));
            assert!(
                (40.0..90.0).contains(&during),
                "loss {loss}: {during}s during"
            );
            let after = mean(&intervals(&blocks, 9 * H, 14 * H));
            assert!((40.0..90.0).contains(&after), "loss {loss}: {after}s after");
            // The rule anchors blocks to wall-clock time: an outage puts the
            // chain behind schedule and the catch-up afterwards restores it.
            let total = blocks.len() as f64;
            assert!(
                (820.0..860.0).contains(&total),
                "loss {loss}: {total} blocks in 14 h"
            );
        }
    }

    #[test]
    fn parameter_bounds() {
        assert!(DifficultyCalculator::new(BigUint::zero(), 16, 30).is_err());
        assert!(DifficultyCalculator::new(BigUint::one(), 0, 30).is_err());
        assert!(DifficultyCalculator::new(BigUint::one(), 16, 3601).is_err());
    }
}
