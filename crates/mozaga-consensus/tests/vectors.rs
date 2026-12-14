//! Difficulty, total-work and seed KATs from `testdata/vectors/zaga.json`.
#![allow(clippy::panic)]

use mozaga_consensus::difficulty::{DifficultyCalculator, add_work};
use mozaga_consensus::seed::seed_for_epoch;
use num_bigint::BigUint;
use serde::Deserialize;

#[derive(Deserialize)]
struct Vectors {
    difficulty: Vec<DifficultyVector>,
    seeds: Vec<SeedVector>,
}

#[derive(Deserialize)]
struct DifficultyVector {
    minimum: String,
    max_up: u64,
    half_life: u64,
    parent: String,
    elapsed: u64,
    target: u64,
    expected: String,
    parent_total_work: String,
    child_total_work: String,
    child_work: String,
}

#[derive(Deserialize)]
struct SeedVector {
    epoch: u64,
    chain_id: u64,
    ancestor_hash: String,
    seed: String,
}

fn vectors() -> Vectors {
    let raw = include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../testdata/vectors/zaga.json"
    ));
    serde_json::from_str(raw).unwrap_or_else(|e| panic!("zaga.json: {e}"))
}

fn big(s: &str) -> BigUint {
    BigUint::parse_bytes(s.as_bytes(), 10).unwrap_or_else(|| panic!("bad integer {s}"))
}

#[test]
fn difficulty_matches_go() {
    let v = vectors();
    assert!(!v.difficulty.is_empty());
    for d in v.difficulty {
        let calc = DifficultyCalculator::new(big(&d.minimum), d.max_up, d.half_life)
            .unwrap_or_else(|e| panic!("{e}"));
        let got = calc
            .calculate_symmetric(&big(&d.parent), d.elapsed, d.target)
            .unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(
            got,
            big(&d.expected),
            "parent {} elapsed {} target {}",
            d.parent,
            d.elapsed,
            d.target
        );
        let work = mozaga_zaga::work_for_difficulty(&got).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(work, big(&d.child_work));
        let total = add_work(&big(&d.parent_total_work), &work).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(total, big(&d.child_total_work));
    }
}

#[test]
fn seeds_match_go() {
    let v = vectors();
    assert!(!v.seeds.is_empty());
    for s in v.seeds {
        let ancestor = hex::decode(&s.ancestor_hash).unwrap_or_default();
        assert_eq!(
            hex::encode(seed_for_epoch(s.epoch, s.chain_id, &ancestor)),
            s.seed,
            "epoch {}",
            s.epoch
        );
    }
}
