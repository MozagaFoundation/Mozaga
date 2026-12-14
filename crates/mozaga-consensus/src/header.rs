//! Contextual header checks. PoW is in `pow` since it needs a Zaga engine.

use std::borrow::Borrow;

use mozaga_primitives::constants::HEADER_VERSION;
use mozaga_primitives::{Hash48, Header, ZERO_HASH};
use num_traits::Zero;

use crate::difficulty::{DifficultyCalculator, add_work};
use crate::time::{median_time_past, within_future_drift};
use crate::{ChainParams, ConsensusError, header_err};

/// Chain data a header is validated against.
#[derive(Debug, Clone)]
pub struct HeaderContext<'a> {
    pub parent: &'a Header,
    /// Timestamps of the parent and its ancestors, newest first (at least 1).
    pub recent_timestamps: &'a [u64],
    pub now: u64,
}

pub fn verify_genesis(header: &Header, params: &ChainParams) -> Result<(), ConsensusError> {
    if header.version != HEADER_VERSION || header.height != 0 {
        return Err(header_err("genesis must be version 2 at height 0"));
    }
    if header.parent != ZERO_HASH {
        return Err(header_err("genesis parent hash must be zero"));
    }
    if header.difficulty != params.initial_difficulty {
        return Err(header_err("genesis difficulty mismatch"));
    }
    if !header.total_work.is_zero() {
        return Err(header_err("genesis total work must be zero"));
    }
    if header.nonce != 0 {
        return Err(header_err("genesis nonce must be zero"));
    }
    Ok(())
}

/// Difficulty required of a child of `parent` at `timestamp`.
pub fn expected_difficulty(
    parent: &Header,
    timestamp: u64,
    params: &ChainParams,
) -> Result<num_bigint::BigUint, ConsensusError> {
    let calc = DifficultyCalculator::new(
        params.minimum_difficulty.clone(),
        params.max_upward_factor,
        params.decay_half_life,
    )?;
    let elapsed = timestamp
        .checked_sub(parent.timestamp)
        .filter(|e| *e > 0)
        .ok_or_else(|| header_err("timestamp must be greater than parent"))?;
    calc.calculate_symmetric(&parent.difficulty, elapsed, params.target_block_time)
}

/// `parent.total_work` plus the work of `difficulty`.
pub fn expected_total_work(
    parent: &Header,
    difficulty: &num_bigint::BigUint,
) -> Result<num_bigint::BigUint, ConsensusError> {
    add_work(
        &parent.total_work,
        &mozaga_zaga::work_for_difficulty(difficulty)?,
    )
}

pub fn verify_header_context(
    header: &Header,
    ctx: &HeaderContext<'_>,
    params: &ChainParams,
) -> Result<(), ConsensusError> {
    if header.version != HEADER_VERSION {
        return Err(header_err(format!(
            "unsupported version {}",
            header.version
        )));
    }
    if header.height != ctx.parent.height + 1 {
        return Err(header_err("height must be parent height + 1"));
    }
    if header.parent != ctx.parent.hash() {
        return Err(header_err("parent hash mismatch"));
    }
    if header.timestamp <= ctx.parent.timestamp {
        return Err(header_err("timestamp must be greater than parent"));
    }
    if !within_future_drift(header.timestamp, ctx.now, params.future_drift) {
        return Err(header_err(format!(
            "timestamp {} too far in the future",
            header.timestamp
        )));
    }
    let median = median_time_past(ctx.recent_timestamps, params.median_time_blocks)
        .ok_or_else(|| header_err("cannot calculate median time"))?;
    if header.timestamp <= median {
        return Err(header_err(format!(
            "timestamp {} not above median time {median}",
            header.timestamp
        )));
    }
    let difficulty = expected_difficulty(ctx.parent, header.timestamp, params)?;
    if header.difficulty != difficulty {
        return Err(header_err(format!(
            "difficulty mismatch: have {} want {difficulty}",
            header.difficulty
        )));
    }
    let total = expected_total_work(ctx.parent, &difficulty)?;
    if header.total_work != total {
        return Err(header_err("total work mismatch"));
    }
    if let Ok(i) = params
        .checkpoints
        .binary_search_by_key(&header.height, |(h, _)| *h)
        && params.checkpoints[i].1 != header.hash()
    {
        return Err(header_err(format!(
            "block at checkpoint height {} does not match the release checkpoint",
            header.height
        )));
    }
    if mozaga_primitives::constants::MINING_DOMAIN.len() + header.encode().len()
        > params.zaga.max_input_bytes as usize
    {
        return Err(header_err("mining blob too large"));
    }
    Ok(())
}

/// Number of leading headers whose PoW is pinned by the last matching release
/// checkpoint. `hashes` must be the corresponding header hashes in order.
/// A broken link anywhere before that checkpoint disqualifies the whole prefix.
pub fn checkpoint_prefix(
    headers: &[impl Borrow<Header>],
    hashes: &[Hash48],
    checkpoints: &[(u64, Hash48)],
) -> usize {
    if checkpoints.is_empty() || headers.len() != hashes.len() {
        return 0;
    }
    headers
        .iter()
        .zip(hashes)
        .rposition(|(h, hash)| {
            checkpoints
                .binary_search_by_key(&h.borrow().height, |(height, _)| *height)
                .is_ok_and(|i| checkpoints[i].1 == *hash)
        })
        .filter(|&j| (0..j).all(|k| headers[k + 1].borrow().parent == hashes[k]))
        .map_or(0, |j| j + 1)
}

/// Fork choice: strictly more total work wins; ties keep the incumbent.
pub fn is_better_chain(candidate: &Header, incumbent: &Header) -> bool {
    candidate.total_work > incumbent.total_work
}

#[cfg(test)]
mod tests {
    use super::*;
    use num_bigint::BigUint;

    fn genesis(p: &ChainParams) -> Header {
        Header {
            version: HEADER_VERSION,
            height: 0,
            parent: ZERO_HASH,
            timestamp: 1_000_000,
            difficulty: p.initial_difficulty.clone(),
            total_work: BigUint::zero(),
            tx_root: [0; 48],
            commitment_root: [0; 48],
            nullifier_root: [0; 48],
            block_weight: 0,
            nonce: 0,
        }
    }

    fn child(p: &ChainParams, parent: &Header, dt: u64) -> Header {
        let ts = parent.timestamp + dt;
        let d = expected_difficulty(parent, ts, p).unwrap_or_default();
        let tw = expected_total_work(parent, &d).unwrap_or_default();
        Header {
            height: parent.height + 1,
            parent: parent.hash(),
            timestamp: ts,
            difficulty: d,
            total_work: tw,
            ..parent.clone()
        }
    }

    #[test]
    fn valid_chain_and_rejections() {
        let p = ChainParams::devnet();
        let g = genesis(&p);
        assert_eq!(verify_genesis(&g, &p), Ok(()));
        let c = child(&p, &g, 60);
        let ctx = HeaderContext {
            parent: &g,
            recent_timestamps: &[g.timestamp],
            now: c.timestamp,
        };
        assert_eq!(verify_header_context(&c, &ctx, &p), Ok(()));

        let mut bad = c.clone();
        bad.difficulty += 1u32;
        assert!(verify_header_context(&bad, &ctx, &p).is_err());
        let mut bad = c.clone();
        bad.total_work += 1u32;
        assert!(verify_header_context(&bad, &ctx, &p).is_err());
        let mut bad = c.clone();
        bad.timestamp = g.timestamp;
        assert!(verify_header_context(&bad, &ctx, &p).is_err());
        let future = HeaderContext {
            now: c.timestamp - p.future_drift - 1,
            ..ctx.clone()
        };
        assert!(verify_header_context(&c, &future, &p).is_err());
    }

    #[test]
    fn fork_choice_requires_strictly_more_work() {
        let p = ChainParams::devnet();
        let g = genesis(&p);
        let tip = child(&p, &g, 60);
        let mut tie = tip.clone();
        tie.nonce += 1;
        assert!(!is_better_chain(&g, &tip));
        assert!(!is_better_chain(&tie, &tip));
        assert!(is_better_chain(&child(&p, &tie, 60), &tip));
    }

    #[test]
    fn checkpoint_prefix_requires_every_link_to_the_last_match() {
        let p = ChainParams::devnet();
        let a = child(&p, &genesis(&p), 60);
        let b = child(&p, &a, 60);
        let c = child(&p, &b, 60);
        let d = child(&p, &c, 60);
        let mut headers = [a, b, c, d];
        let hashes = headers.each_ref().map(Header::hash);
        let pins = [(1, hashes[0]), (3, hashes[2])];
        assert_eq!(checkpoint_prefix(&headers, &hashes, &pins), 3);
        assert_eq!(checkpoint_prefix(&headers.each_ref(), &hashes, &pins), 3);
        assert_eq!(checkpoint_prefix(&headers, &hashes, &pins[..1]), 1);
        assert_eq!(checkpoint_prefix(&headers, &hashes, &[(3, hashes[1])]), 0);

        // Both checkpoints still match, but the second no longer pins the
        // offered middle header. Do not fall back to the first checkpoint.
        headers[1].nonce += 1;
        let hashes = headers.each_ref().map(Header::hash);
        assert_eq!(checkpoint_prefix(&headers, &hashes, &pins), 0);
    }

    #[test]
    fn checkpoints_pin_their_height_only() {
        let mut p = ChainParams::devnet();
        let g = genesis(&p);
        let c = child(&p, &g, 60);
        let ctx = HeaderContext {
            parent: &g,
            recent_timestamps: &[g.timestamp],
            now: c.timestamp,
        };
        p.checkpoints = vec![(1, c.hash())];
        assert_eq!(verify_header_context(&c, &ctx, &p), Ok(()));
        let other = child(&p, &g, 61);
        let ctx_other = HeaderContext {
            now: other.timestamp,
            ..ctx.clone()
        };
        assert!(verify_header_context(&other, &ctx_other, &p).is_err());
        p.checkpoints = vec![(2, [7; 48])];
        assert_eq!(verify_header_context(&other, &ctx_other, &p), Ok(()));
    }

    #[test]
    fn fast_blocks_raise_difficulty() {
        let p = ChainParams::devnet();
        let g = genesis(&p);
        let fast = child(&p, &g, 10);
        let slow = child(&p, &g, 600);
        assert!(fast.difficulty > g.difficulty);
        assert!(slow.difficulty <= g.difficulty);
    }
}
