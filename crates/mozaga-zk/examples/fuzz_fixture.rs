//! Writes a valid 1-in/1-out statement and proof for the `stark_proof` fuzz
//! target to mutate. Proving inside the fuzz binary takes minutes.
//!
//! `cargo run --release -p mozaga-zk --example fuzz_fixture -- fuzz/fixtures/stark_proof.bin`
//!
//! Layout: anchor (48) | nullifier (24) | commitment (48) | fee (8, LE) |
//! binding (48) | proof.

#![allow(clippy::expect_used)]

use mozaga_ledger::{CommitmentTree, MerklePath, ProofVerifier, Witness};
use mozaga_zk::{InputWitness, OutputWitness, StarkVerifier, prove_transfer};

fn main() {
    let path = std::env::args()
        .nth(1)
        .expect("usage: fuzz_fixture <output file>");
    let mut input = InputWitness {
        ask: [1; 32],
        nk: [2; 32],
        value: 1_000_000,
        seed: [3; 24],
        index: 0,
        r: [4; 32],
        path: MerklePath {
            position: 0,
            siblings: [[0; 48]; 32],
        },
    };
    input.path = Witness::for_next_leaf(&CommitmentTree::new(), input.commitment()).path();
    let output = OutputWitness {
        pk: [5; 48],
        value: 999_000,
        r: [6; 32],
    };
    let (st, proof) = prove_transfer(&[input], &[output], [7; 48]).expect("prove");
    assert!(StarkVerifier::new().verify_transfer(&st, &proof));
    let mut out = Vec::with_capacity(176 + proof.len());
    out.extend_from_slice(&st.anchor);
    out.extend_from_slice(&st.nullifiers[0]);
    out.extend_from_slice(&st.commitments[0]);
    out.extend_from_slice(&st.fee.to_le_bytes());
    out.extend_from_slice(&st.binding);
    out.extend_from_slice(&proof);
    if let Some(dir) = std::path::Path::new(&path).parent() {
        std::fs::create_dir_all(dir).expect("create the output directory");
    }
    std::fs::write(&path, out).expect("write the fixture");
    println!("wrote {path} ({} proof bytes)", proof.len());
}
