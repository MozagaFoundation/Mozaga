//! Spend proofs from untrusted transactions. Random bytes rarely decode as a
//! proof, so most inputs are edits of one real proof. No panics, and any proof
//! that differs from it must be rejected.
//!
//! Needs `fixtures/stark_proof.bin` (`make fuzz-fixture`).

#![no_main]

use std::sync::LazyLock;

use libfuzzer_sys::fuzz_target;
use mozaga_ledger::ProofVerifier;
use mozaga_primitives::TransferStatement;
use mozaga_zk::StarkVerifier;

const FIXTURE: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/fixtures/stark_proof.bin");

struct Fixture {
    verifier: StarkVerifier,
    statement: TransferStatement,
    proof: Vec<u8>,
}

fn take<const N: usize>(b: &mut &[u8]) -> [u8; N] {
    let (head, rest) = b.split_at(N);
    *b = rest;
    head.try_into().unwrap_or([0; N])
}

static FIXTURE_DATA: LazyLock<Fixture> = LazyLock::new(|| {
    let bytes = std::fs::read(FIXTURE)
        .unwrap_or_else(|e| unreachable!("{FIXTURE}: {e}; run `make fuzz-fixture`"));
    let mut b = bytes.as_slice();
    let statement = TransferStatement {
        anchor: take(&mut b),
        nullifiers: vec![take(&mut b)],
        commitments: vec![take(&mut b)],
        fee: u64::from_le_bytes(take(&mut b)),
        binding: take(&mut b),
    };
    let verifier = StarkVerifier::new();
    assert!(
        verifier.verify_transfer(&statement, b),
        "{FIXTURE} is stale; run `make fuzz-fixture`"
    );
    Fixture {
        verifier,
        statement,
        proof: b.to_vec(),
    }
});

fn offset(b: &[u8], len: usize) -> usize {
    (usize::from(b[0]) | usize::from(b[1]) << 8 | usize::from(b[2]) << 16) % len
}

fuzz_target!(|input: &[u8]| {
    let f = &*FIXTURE_DATA;
    let Some((&mode, data)) = input.split_first() else {
        return;
    };
    let proof = match mode % 3 {
        0 => {
            let mut p = f.proof.clone();
            for c in data.chunks_exact(4) {
                p[offset(c, f.proof.len())] ^= c[3];
            }
            p
        }
        1 if data.len() >= 3 => f.proof[..offset(data, f.proof.len())].to_vec(),
        _ => data.to_vec(),
    };
    if proof != f.proof {
        assert!(
            !f.verifier.verify_transfer(&f.statement, &proof),
            "accepted an altered proof"
        );
    }
});
