//! Proof verification time of a full block: 56 2-in/2-out transfers (the most
//! that fit in 48 MiB), verified in parallel as block validation does, and one
//! by one for comparison.
//!
//! `cargo run --release -p mozaga-zk --example block_verify_bench`

#![allow(clippy::expect_used, clippy::panic)]

use std::time::Instant;

mod bench_witness;
use bench_witness::{bytes, inputs, outputs};
use mozaga_ledger::ProofVerifier;
use mozaga_zk::{StarkVerifier, prove_transfer};
use p3_maybe_rayon::prelude::*;

const DISTINCT: usize = 8;
const BLOCK_TXS: usize = 56;
const RUNS: usize = 5;

fn main() {
    let verifier = StarkVerifier::new();
    let proofs: Vec<_> = (0..DISTINCT as u8)
        .map(|k| {
            let ins = inputs(2, k.wrapping_mul(17));
            let outs = outputs(&ins, 2, k);
            prove_transfer(&ins, &outs, bytes(9 + k)).expect("prove")
        })
        .collect();
    let block: Vec<_> = (0..BLOCK_TXS).map(|i| &proofs[i % DISTINCT]).collect();
    let bytes_total: usize = block.iter().map(|(_, p)| p.len()).sum();
    let threads = current_num_threads();
    println!("{BLOCK_TXS} proofs, {bytes_total} proof bytes, {threads} threads");
    println!(
        "| run | parallel ms | per proof ms (wall) | sequential ms | per proof ms (one at a time) |"
    );
    println!("|---|---|---|---|---|");
    for run in 1..=RUNS {
        let t = Instant::now();
        let ok = block
            .par_iter()
            .all(|(st, proof)| verifier.verify_transfer(st, proof));
        let par = t.elapsed().as_secs_f64() * 1e3;
        assert!(ok);
        let t = Instant::now();
        let ok = block
            .iter()
            .all(|(st, proof)| verifier.verify_transfer(st, proof));
        let seq = t.elapsed().as_secs_f64() * 1e3;
        assert!(ok);
        println!(
            "| {run} | {par:.0} | {:.1} | {seq:.0} | {:.1} |",
            par / BLOCK_TXS as f64,
            seq / BLOCK_TXS as f64
        );
    }
}
