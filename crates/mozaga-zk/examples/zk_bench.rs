//! Proof size and prove/verify time for every tx shape.
//!
//! `cargo run --release -p mozaga-zk --example zk_bench`

#![allow(clippy::expect_used, clippy::panic)]

use std::time::Instant;

mod bench_witness;
use bench_witness::{bytes, inputs, outputs};
use mozaga_ledger::ProofVerifier;
use mozaga_zk::security::proven_bits;
use mozaga_zk::{Shape, StarkVerifier, prove_transfer};

fn main() {
    let verifier = StarkVerifier::new();
    println!("| shape | rows | proven bits | proof bytes | prove ms | verify ms |");
    println!("|---|---|---|---|---|---|");
    for shape in Shape::all() {
        let ins = inputs(shape.n_in, 0);
        let outs = outputs(&ins, shape.n_out, 0);
        let start = Instant::now();
        let (st, proof) = prove_transfer(&ins, &outs, bytes(9)).expect("prove");
        let prove = start.elapsed();
        let v = Instant::now();
        let ok = verifier.verify_transfer(&st, &proof);
        let verify_ms = v.elapsed().as_secs_f64() * 1e3;
        let size = proof.len();
        assert!(ok, "{shape:?} failed to verify");
        assert!(
            size <= shape.max_proof_bytes(),
            "{shape:?}: {size} bytes exceeds max_proof_bytes"
        );
        println!(
            "| {}-in/{}-out | {} | {} | {} | {:.0} | {:.1} |",
            shape.n_in,
            shape.n_out,
            shape.height(),
            proven_bits(shape).security_bits(),
            size,
            prove.as_secs_f64() * 1e3,
            verify_ms
        );
    }
}
