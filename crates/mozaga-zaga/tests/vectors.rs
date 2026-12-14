//! Known-answer tests against the frozen Zaga vectors in `testdata/vectors/zaga.json`.

use std::sync::Arc;

use mozaga_zaga::{
    Cache, Config, Engine, NeverCancel, difficulty_to_target, identifiers, work_for_difficulty,
    work_for_target,
};
use num_bigint::BigUint;
use serde::Deserialize;

#[derive(Deserialize)]
struct Vectors {
    zaga: Vec<Suite>,
    targets: Vec<TargetVector>,
}

#[derive(Deserialize)]
struct Suite {
    name: String,
    config: ConfigVector,
    seed: String,
    config_id: String,
    seed_id: String,
    dataset_items: Vec<ItemVector>,
    hashes: Vec<HashVector>,
}

#[derive(Deserialize)]
struct ConfigVector {
    cache_bytes: u64,
    dataset_bytes: u64,
    scratchpad_bytes: u64,
    cache_rounds: u32,
    dataset_parents: u32,
    vm_rounds: u32,
    max_input_bytes: u32,
}

#[derive(Deserialize)]
struct ItemVector {
    index: u64,
    item: String,
}

#[derive(Deserialize)]
struct HashVector {
    input: String,
    nonce: u64,
    digest: String,
}

#[derive(Deserialize)]
struct TargetVector {
    difficulty: String,
    target: String,
    work: String,
}

fn vectors() -> Vectors {
    let raw = include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../testdata/vectors/zaga.json"
    ));
    serde_json::from_str(raw).unwrap_or_else(|e| panic!("zaga.json: {e}"))
}

fn unhex(s: &str) -> Vec<u8> {
    hex::decode(s).unwrap_or_else(|e| panic!("hex: {e}"))
}

fn check_suite(suite: &Suite) {
    let c = &suite.config;
    let config = Config {
        cache_bytes: c.cache_bytes,
        dataset_bytes: c.dataset_bytes,
        scratchpad_bytes: c.scratchpad_bytes,
        cache_rounds: c.cache_rounds,
        dataset_parents: c.dataset_parents,
        vm_rounds: c.vm_rounds,
        max_input_bytes: c.max_input_bytes,
    };
    let seed = unhex(&suite.seed);
    let (config_id, seed_id) = identifiers(&config, &seed).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(
        hex::encode(config_id),
        suite.config_id,
        "{}: config id",
        suite.name
    );
    assert_eq!(
        hex::encode(seed_id),
        suite.seed_id,
        "{}: seed id",
        suite.name
    );

    let cache = Arc::new(Cache::new(config, &seed, &NeverCancel).unwrap_or_else(|e| panic!("{e}")));
    let light = Engine::new(cache, None).unwrap_or_else(|e| panic!("{e}"));
    for item in &suite.dataset_items {
        let got = light
            .dataset_item(item.index)
            .unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(
            hex::encode(got),
            item.item,
            "{}: dataset item {}",
            suite.name,
            item.index
        );
    }
    for h in &suite.hashes {
        let got = light
            .hash(&unhex(&h.input), h.nonce)
            .unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(
            hex::encode(got),
            h.digest,
            "{}: hash nonce {}",
            suite.name,
            h.nonce
        );
    }

    // Full-dataset mode must match cache-only mode (small suites only).
    if config.dataset_bytes <= 1 << 20 {
        let full = light
            .with_dataset(&NeverCancel)
            .unwrap_or_else(|e| panic!("{e}"));
        for h in &suite.hashes {
            let got = full
                .hash(&unhex(&h.input), h.nonce)
                .unwrap_or_else(|e| panic!("{e}"));
            assert_eq!(
                hex::encode(got),
                h.digest,
                "{}: full-dataset nonce {}",
                suite.name,
                h.nonce
            );
        }
    }
}

#[test]
fn test_config_matches_go() {
    let v = vectors();
    for s in v.zaga.iter().filter(|s| s.name != "production") {
        check_suite(s);
    }
}

#[test]
#[ignore = "builds the 256 MiB production cache; run with --ignored production"]
fn production_matches_go() {
    let v = vectors();
    let s = v
        .zaga
        .iter()
        .find(|s| s.name == "production")
        .unwrap_or_else(|| panic!("no production suite"));
    check_suite(s);
}

#[test]
fn targets_and_work_match_go() {
    for t in vectors().targets {
        let d = BigUint::parse_bytes(t.difficulty.as_bytes(), 10)
            .unwrap_or_else(|| panic!("difficulty"));
        let target = difficulty_to_target(&d).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(hex::encode(target), t.target, "target for {}", t.difficulty);
        let work = BigUint::parse_bytes(t.work.as_bytes(), 10).unwrap_or_else(|| panic!("work"));
        assert_eq!(work_for_target(&target), work);
        assert_eq!(work_for_difficulty(&d).ok(), Some(work));
    }
}

#[test]
fn mining_finds_a_valid_nonce() {
    let cache =
        Arc::new(Cache::new(Config::TEST, b"mine", &NeverCancel).unwrap_or_else(|e| panic!("{e}")));
    let engine = Engine::new(cache, None)
        .and_then(|e| e.with_dataset(&NeverCancel))
        .unwrap_or_else(|e| panic!("{e}"));
    let target = difficulty_to_target(&BigUint::from(16u32)).unwrap_or_else(|e| panic!("{e}"));
    let found = engine
        .mine(
            b"header",
            &target,
            mozaga_zaga::NonceRange {
                start: 0,
                count: 10_000,
            },
            &NeverCancel,
        )
        .unwrap_or_else(|e| panic!("{e}"));
    assert!(
        engine
            .cache_only()
            .verify(b"header", found.nonce, &target)
            .unwrap_or(false)
    );
}
