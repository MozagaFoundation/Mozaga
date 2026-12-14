//! Grinding-ablated Spend STARK benchmark separating hash/trace proving gains
//! from FRI PoW grinding removal (`QUERY_POW_BITS = 0` vs `16` vs `24`).
//!
//! Run with:
//!   `cargo run --release -p mozaga-zk --example grinding_ablation`

#![allow(clippy::expect_used, clippy::unwrap_used, clippy::panic)]

use std::time::Instant;

mod bench_witness;
use bench_witness::{bytes, inputs, outputs};
use mozaga_ledger::ProofVerifier;
use mozaga_zk::security::soundness_profile_with;
use mozaga_zk::{FriSettings, Shape, SpendAir, StarkVerifier, prove_transfer_with};

fn main() {
    println!("=== Armored Poseidon Spend STARK Grinding Ablation (log_blowup = 5) ===");
    println!(
        "| Shape | Config | Queries | PoW bits | Cl. b | Gr.-Adj. | CMS19 | Proof B | Prove ms (med/3) | Verify ms (med/3) |"
    );
    println!("|---|---|---|---|---|---|---|---|---|---|");

    let configs: &[(&str, FriSettings)] = &[
        (
            "PQ-0 (consensus)",
            FriSettings {
                num_queries: 52,
                query_pow_bits: 0,
                ..FriSettings::CONSENSUS
            },
        ),
        (
            "V1-16 (16b pow)",
            FriSettings {
                num_queries: 45,
                query_pow_bits: 16,
                ..FriSettings::CONSENSUS
            },
        ),
        (
            "K3-24 (24b pow)",
            FriSettings {
                num_queries: 42,
                query_pow_bits: 24,
                ..FriSettings::CONSENSUS
            },
        ),
    ];

    let shapes = [
        Shape::transfer(1, 1).unwrap(),
        Shape::transfer(2, 2).unwrap(),
        Shape::transfer(4, 2).unwrap(),
    ];

    for shape in shapes {
        let air = SpendAir::new(shape);
        let ins = inputs(shape.n_in, 0);
        let outs = outputs(&ins, shape.n_out, 0);
        for &(label, ref settings) in configs {
            let verifier = StarkVerifier::with_settings(settings);
            let prof = soundness_profile_with(&air, shape.log_height(), settings);

            let mut prove_ms = Vec::with_capacity(3);
            let mut verify_ms = Vec::with_capacity(3);
            let mut proof_len = 0usize;
            for _ in 0..3 {
                let t0 = Instant::now();
                let (st, proof) = prove_transfer_with(&ins, &outs, bytes(9), settings)
                    .expect("prove_transfer_with");
                prove_ms.push(t0.elapsed().as_secs_f64() * 1e3);

                let tv = Instant::now();
                assert!(verifier.verify_transfer(&st, &proof));
                verify_ms.push(tv.elapsed().as_secs_f64() * 1e3);
                proof_len = proof.len();
            }
            prove_ms.sort_by(f64::total_cmp);
            verify_ms.sort_by(f64::total_cmp);
            println!(
                "| {}x{} | {label:<16} | {:>7} | {:>8} | {:>5} | {:>8} | {:>5.1} | {:>7} | {:>16.1} | {:>17.2} |",
                shape.n_in,
                shape.n_out,
                settings.num_queries,
                settings.query_pow_bits,
                prof.classical_proven_bits,
                prof.grinding_adjusted_bits,
                prof.qrom_cms19_query_bits,
                proof_len,
                prove_ms[1],
                verify_ms[1]
            );
        }
    }
}
