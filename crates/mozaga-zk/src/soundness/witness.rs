//! Honest Armored Poseidon transfers for every shape, deterministic or random.

use armored_poseidon::sponge::DomainTag;
use mozaga_crypto::ap_hash_fields;
use mozaga_ledger::{CommitmentTree, Witness};
use mozaga_primitives::constants::MAX_NOTE_VALUE;
use mozaga_primitives::{Hash48, Nullifier};
use p3_field::PrimeCharacteristicRing;
use p3_matrix::dense::RowMajorMatrix;
use rand_chacha::ChaCha20Rng;
use rand_chacha::rand_core::{Rng, SeedableRng};

use crate::config::Val;
use crate::schedule::Shape;
use crate::trace;
use crate::{InputWitness, OutputWitness, transfer_public_values, transfer_statement};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Values {
    Random,
    /// Inputs and outputs at `MAX_NOTE_VALUE - 1` or 0, fee 0.
    Extreme,
}

#[derive(Debug, Clone)]
pub struct Case {
    pub shape: Shape,
    pub inputs: Vec<InputWitness>,
    pub outputs: Vec<OutputWitness>,
    pub pv: Vec<Val>,
}

fn fill<const N: usize>(rng: &mut ChaCha20Rng) -> [u8; N] {
    let mut b = [0u8; N];
    rng.fill_bytes(&mut b);
    b
}

fn canon_hash48(rng: &mut ChaCha20Rng) -> Hash48 {
    ap_hash_fields(
        DomainTag::NOTE_CM,
        &[Val::from_u64(rng.next_u64()), Val::from_u64(rng.next_u64())],
    )
}

fn canon_nullifier(rng: &mut ChaCha20Rng) -> Nullifier {
    let h = canon_hash48(rng);
    let mut nf = [0u8; 24];
    nf.copy_from_slice(&h[..24]);
    nf
}

impl Case {
    /// Deterministic honest transfer per shape.
    pub fn fixed(shape: Shape) -> Self {
        let seed = 10 * shape.n_in as u64 + shape.n_out as u64;
        Self::random(shape, &mut ChaCha20Rng::seed_from_u64(seed), Values::Random)
    }

    /// Valid transfer with canonical Armored Poseidon keys, seeds, and Merkle paths.
    pub fn random(shape: Shape, rng: &mut ChaCha20Rng, values: Values) -> Self {
        let max = MAX_NOTE_VALUE - 1;
        let in_values: Vec<u64> = match values {
            Values::Random => (0..shape.n_in)
                .map(|_| rng.next_u64() % (MAX_NOTE_VALUE / 8))
                .collect(),
            Values::Extreme => (0..shape.n_in)
                .map(|i| if i < shape.n_out { max } else { 0 })
                .collect(),
        };
        let mut inputs: Vec<InputWitness> = in_values
            .iter()
            .map(|&value| InputWitness {
                ask: fill(rng),
                nk: fill(rng),
                value,
                seed: canon_nullifier(rng),
                index: match values {
                    Values::Random => rng.next_u64() % (1 << 16),
                    Values::Extreme => u64::from(u16::MAX),
                },
                r: fill(rng),
                path: mozaga_ledger::MerklePath {
                    position: 0,
                    siblings: [[0; 48]; crate::schedule::TREE_DEPTH],
                },
            })
            .collect();

        let mut tree = CommitmentTree::new();
        for _ in 0..rng.next_u64() % 40 {
            tree.append(canon_hash48(rng)).expect("tree has room");
        }
        let mut witnesses: Vec<Witness> = Vec::new();
        for w in &inputs {
            let cm = w.commitment();
            for _ in 0..rng.next_u64() % 3 {
                let filler = canon_hash48(rng);
                for prev in &mut witnesses {
                    prev.append(filler).expect("witness has room");
                }
                tree.append(filler).expect("tree has room");
            }
            let wit = Witness::for_next_leaf(&tree, cm);
            for prev in &mut witnesses {
                prev.append(cm).expect("witness has room");
            }
            witnesses.push(wit);
            tree.append(cm).expect("tree has room");
        }
        for (w, wit) in inputs.iter_mut().zip(&witnesses) {
            w.path = wit.path();
        }

        let total: u64 = in_values.iter().sum();
        let out_values: Vec<u64> = match values {
            Values::Random => {
                let fee = total / 64;
                let mut left = total - fee;
                (0..shape.n_out)
                    .map(|j| {
                        let v = if j + 1 == shape.n_out {
                            left
                        } else {
                            rng.next_u64() % (left + 1)
                        }
                        .min(max);
                        left -= v;
                        v
                    })
                    .collect()
            }
            Values::Extreme => (0..shape.n_out)
                .map(|j| if j < shape.n_in { max } else { 0 })
                .collect(),
        };
        let outputs: Vec<OutputWitness> = out_values
            .into_iter()
            .map(|value| OutputWitness {
                pk: canon_hash48(rng),
                value,
                r: fill(rng),
            })
            .collect();

        let binding = canon_hash48(rng);
        let st = transfer_statement(&inputs, &outputs, binding).expect("honest statement");
        let (got_shape, pv) = transfer_public_values(&st).expect("honest pv");
        assert_eq!(got_shape, shape);
        Self {
            shape,
            inputs,
            outputs,
            pv,
        }
    }

    pub fn trace(&self) -> RowMajorMatrix<Val> {
        trace::build(self.shape, &self.inputs, &self.outputs)
            .expect("honest trace")
            .trace
    }
}
