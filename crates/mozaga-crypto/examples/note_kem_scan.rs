//! Wallet scan cost per transaction. Every foreign transaction costs one ML-KEM
//! decapsulation plus the view tag per issued key card; only a view-tag match
//! (1 in 256 per card) adds the McEliece decapsulation and combiner.
//!
//! `cargo run --release -p mozaga-crypto --example note_kem_scan`

#![allow(clippy::expect_used, clippy::panic)]

use std::time::{Duration, Instant};

use mozaga_crypto::note_kem::{NoteKemCiphertext, NoteSecretKey};

const CIPHERTEXTS: usize = 200;
const ROUNDS: usize = 5;
/// 60 transfers plus the coinbase, one encapsulation each.
const KEMS_PER_FULL_BLOCK: f64 = 61.0;
const BLOCKS_PER_YEAR: f64 = 525_960.0;
/// A wallet's key cards: one, and the most it can issue.
const CARD_COUNTS: [f64; 2] = [1.0, 20.0];

fn per_call(total: Duration, calls: usize) -> f64 {
    total.as_secs_f64() * 1e6 / calls as f64
}

fn time<F: Fn(&NoteKemCiphertext)>(cts: &[NoteKemCiphertext], f: F) -> f64 {
    for ct in cts.iter().take(10) {
        f(ct);
    }
    let start = Instant::now();
    for _ in 0..ROUNDS {
        for ct in cts {
            f(ct);
        }
    }
    per_call(start.elapsed(), ROUNDS * cts.len())
}

fn time_parallel<F: Fn(&NoteKemCiphertext) + Sync>(cts: &[NoteKemCiphertext], f: F) -> f64 {
    let threads = std::thread::available_parallelism().map_or(1, |n| n.get());
    let chunk = cts.len().div_ceil(threads);
    let start = Instant::now();
    for _ in 0..ROUNDS {
        std::thread::scope(|s| {
            for part in cts.chunks(chunk) {
                let f = &f;
                s.spawn(move || part.iter().for_each(f));
            }
        });
    }
    per_call(start.elapsed(), ROUNDS * cts.len())
}

/// Scanning a year of full blocks at `micros` per encapsulation.
fn year_of_full_blocks(micros: f64) -> String {
    let secs = micros * 1e-6 * KEMS_PER_FULL_BLOCK * BLOCKS_PER_YEAR;
    format!("{:.1} h", secs / 3600.0)
}

fn main() {
    let start = Instant::now();
    let ours = NoteSecretKey::generate().expect("keygen");
    let theirs = NoteSecretKey::generate().expect("keygen");
    let keygen = start.elapsed() / 2;

    let ctx = [7u8; 96];
    let start = Instant::now();
    let cts: Vec<NoteKemCiphertext> = (0..CIPHERTEXTS)
        .map(|_| {
            theirs
                .public()
                .encapsulate(&ctx)
                .expect("encapsulate")
                .ciphertext
        })
        .collect();
    let encaps = per_call(start.elapsed(), CIPHERTEXTS);

    let tag = time(&cts, |ct| {
        let _ = std::hint::black_box(ours.view_tag(&ct.mlkem));
    });
    let full = time(&cts, |ct| {
        let _ = std::hint::black_box(ours.decapsulate(ct, &ctx));
    });
    let tag_par = time_parallel(&cts, |ct| {
        let _ = std::hint::black_box(ours.view_tag(&ct.mlkem));
    });

    // A foreign tx matches a card's view tag with probability 1/256 and then
    // pays the rest of the full decapsulation.
    let per_card = tag + (full - tag) / 256.0;
    let threads = std::thread::available_parallelism().map_or(1, |n| n.get());
    let speedup = tag / tag_par;
    println!("keygen (once per card): {:.2} s", keygen.as_secs_f64());
    println!("encapsulate (sender, per tx): {encaps:.0} us");
    println!("ML-KEM + view tag: {tag:.1} us ({tag_par:.1} us across {threads} threads)");
    println!("full hybrid decap (view-tag match): {full:.0} us");
    println!();
    println!("expected foreign tx scan cost    1 thread    {threads} threads");
    for cards in CARD_COUNTS {
        println!(
            "  {cards:>2} card(s)                  {:>8.1} us  {:>8.1} us",
            per_card * cards,
            per_card * cards / speedup
        );
    }
    println!();
    println!(
        "one year of full blocks ({} KEMs):",
        KEMS_PER_FULL_BLOCK * BLOCKS_PER_YEAR
    );
    for cards in CARD_COUNTS {
        println!(
            "  {cards:>2} card(s): {} on 1 thread, {} on {threads}",
            year_of_full_blocks(per_card * cards),
            year_of_full_blocks(per_card * cards / speedup),
        );
    }
}
