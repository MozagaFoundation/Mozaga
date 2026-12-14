//! Deterministic witnesses for the benchmark examples only.

use mozaga_ledger::{CommitmentTree, MerklePath, Witness};
use mozaga_zk::{InputWitness, OutputWitness};

pub fn bytes<const N: usize>(seed: u8) -> [u8; N] {
    std::array::from_fn(|i| seed.wrapping_mul(31).wrapping_add(i as u8))
}

pub fn inputs(count: usize, salt: u8) -> Vec<InputWitness> {
    let mut notes: Vec<_> = (0..count)
        .map(|i| InputWitness {
            ask: bytes(salt.wrapping_add(10 + 4 * i as u8)),
            nk: bytes(salt.wrapping_add(11 + 4 * i as u8)),
            value: 1_000_000 + i as u64,
            seed: bytes(salt.wrapping_add(12 + 4 * i as u8)),
            index: 0,
            r: bytes(salt.wrapping_add(13 + 4 * i as u8)),
            path: MerklePath {
                position: 0,
                siblings: [[0; 48]; 32],
            },
        })
        .collect();
    let mut tree = CommitmentTree::new();
    let mut witnesses: Vec<Witness> = Vec::new();
    for w in &notes {
        let cm = w.commitment();
        let wit = Witness::for_next_leaf(&tree, cm);
        for prev in &mut witnesses {
            prev.append(cm).expect("append");
        }
        witnesses.push(wit);
        tree.append(cm).expect("append");
    }
    for (w, wit) in notes.iter_mut().zip(&witnesses) {
        w.path = wit.path();
    }
    notes
}

pub fn outputs(inputs: &[InputWitness], count: usize, salt: u8) -> Vec<OutputWitness> {
    let total: u64 = inputs.iter().map(|i| i.value).sum();
    (0..count)
        .map(|j| OutputWitness {
            pk: bytes(40 + j as u8 + salt),
            value: total / 4,
            r: bytes(50 + j as u8 + salt),
        })
        .collect()
}
