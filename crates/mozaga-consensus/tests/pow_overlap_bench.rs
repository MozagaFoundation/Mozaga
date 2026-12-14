//! Header-sync cost of one mainnet epoch: 2,048 parallel light hashes plus the
//! next cache build, run in sequence and then overlapped (as `verify_pow_batch`
//! does). Production Zaga sizes; takes ~2 minutes.
//!
//! cargo test --release -p mozaga-consensus --test pow_overlap_bench -- --ignored --nocapture

use std::sync::Arc;
use std::time::{Duration, Instant};

use mozaga_consensus::ChainParams;
use mozaga_zaga::{Cache, Engine, NeverCancel, ZagaError};
use rayon::prelude::*;

fn cache(seed: u8) -> Result<Arc<Cache>, ZagaError> {
    let p = ChainParams::mainnet();
    Ok(Arc::new(Cache::new(p.zaga, &[seed; 64], &NeverCancel)?))
}

fn hash_epoch(engine: &Engine) -> Result<Duration, ZagaError> {
    let n = ChainParams::mainnet().seed_epoch_length;
    let blob = vec![7u8; 200];
    let t = Instant::now();
    (0..n)
        .into_par_iter()
        .try_for_each(|nonce| engine.hash(&blob, nonce).map(drop))?;
    Ok(t.elapsed())
}

#[test]
#[ignore]
fn epoch_hashing_overlaps_the_next_cache_build() -> Result<(), ZagaError> {
    let engine = Engine::new(cache(1)?, None)?;

    let blob = vec![7u8; 200];
    let t = Instant::now();
    for nonce in 0..20 {
        engine.hash(&blob, nonce)?;
    }
    println!("one light hash on one thread: {:.1?}", t.elapsed() / 20);

    let t = Instant::now();
    drop(cache(2)?);
    let build = t.elapsed();
    let hashing = hash_epoch(&engine)?;
    println!(
        "sequential: cache build {build:.1?} + {} hashes {hashing:.1?} = {:.1?}",
        ChainParams::mainnet().seed_epoch_length,
        build + hashing
    );

    let t = Instant::now();
    let (overlapped_build, overlapped_hashing) = std::thread::scope(|s| {
        let b = s.spawn(|| {
            let t = Instant::now();
            cache(3).map(|_| t.elapsed())
        });
        let h = hash_epoch(&engine);
        (b.join().unwrap(), h)
    });
    let (overlapped_build, overlapped_hashing) = (overlapped_build?, overlapped_hashing?);
    println!(
        "overlapped: cache build {overlapped_build:.1?}, hashes {overlapped_hashing:.1?}, total {:.1?}",
        t.elapsed()
    );
    Ok(())
}
