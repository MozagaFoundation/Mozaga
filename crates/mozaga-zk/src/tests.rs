use armored_poseidon::air::perm_air;
use mozaga_ledger::MerklePath;
use mozaga_primitives::note;
use p3_air::check_all_constraints;
use p3_field::PrimeCharacteristicRing;
use p3_matrix::Matrix;

use super::*;
use crate::air::{MAX_DEGREE, WIDTH, reg};
use crate::schedule::{HASH_LIMBS, NF_LIMBS, TREE_DEPTH};

/// Produce canonical bytes (`< 2^56` per 8-byte lane so every 48-byte/24-byte
/// synthetic test value is guaranteed canonical in Goldilocks).
fn canonical_bytes<const N: usize>(seed: u8) -> [u8; N] {
    std::array::from_fn(|i| {
        if i % 8 == 7 {
            0x00
        } else {
            seed.wrapping_mul(31).wrapping_add(i as u8)
        }
    })
}

fn path(seed: u8, position: u64) -> MerklePath {
    MerklePath {
        position,
        siblings: std::array::from_fn(|l| canonical_bytes::<48>(seed.wrapping_add(l as u8))),
    }
}

fn input(seed: u8, value: u64, shared: &MerklePath) -> InputWitness {
    InputWitness {
        ask: canonical_bytes(seed),
        nk: canonical_bytes(seed + 1),
        value,
        seed: canonical_bytes(seed + 2),
        index: u64::from(seed % 2),
        r: canonical_bytes(seed + 3),
        path: shared.clone(),
    }
}

fn output(seed: u8, value: u64) -> OutputWitness {
    OutputWitness {
        pk: canonical_bytes(seed),
        value,
        r: canonical_bytes(seed + 1),
    }
}

fn shared_anchor_inputs(n: usize) -> Vec<InputWitness> {
    use mozaga_ledger::{CommitmentTree, Witness};
    let base = path(9, 0);
    let notes: Vec<InputWitness> = (0..n)
        .map(|i| input(10 + 4 * i as u8, 400_000 + i as u64, &base))
        .collect();
    let mut tree = CommitmentTree::new();
    let mut witnesses: Vec<Witness> = Vec::new();
    for w in &notes {
        let cm = w.commitment();
        let wit = Witness::for_next_leaf(&tree, cm);
        for prev in &mut witnesses {
            prev.append(cm).expect("witness append");
        }
        witnesses.push(wit);
        tree.append(cm).expect("append");
    }
    notes
        .into_iter()
        .zip(witnesses)
        .map(|(mut w, wit)| {
            w.path = wit.path();
            assert_eq!(w.anchor(), tree.root());
            w
        })
        .collect()
}

fn honest_trace(shape: Shape) -> (crate::trace::Built, Vec<Val>) {
    let ins = shared_anchor_inputs(shape.n_in);
    let total: u64 = ins.iter().map(|i| i.value).sum();
    let outs: Vec<OutputWitness> = (0..shape.n_out)
        .map(|j| output(50 + 2 * j as u8, total / 4))
        .collect();
    let st = transfer_statement(&ins, &outs, canonical_bytes(77)).expect("statement");
    let (_, pv) = transfer_public_values(&st).expect("pv");
    (trace::build(shape, &ins, &outs).expect("trace"), pv)
}

#[test]
fn honest_traces_satisfy_every_shape() {
    for shape in Shape::all() {
        let (built, pv) = honest_trace(shape);
        assert_eq!(built.trace.height(), shape.height());
        assert_eq!(built.trace.width(), WIDTH);
        let report =
            check_all_constraints(&SpendAir::new(shape), &built.trace, &pv, Some(MAX_DEGREE));
        assert!(report.is_ok(), "{shape:?}: {report:?}");
    }
}

#[test]
fn tampering_is_caught_by_constraints() {
    let shape = Shape { n_in: 1, n_out: 1 };
    let air = SpendAir::new(shape);
    let (built, pv) = honest_trace(shape);
    type Tamper<'a> = Box<dyn Fn(&mut Vec<Val>, &mut Vec<Val>) + 'a>;
    // Row layout for input 0:
    //   0: Ak(0) (1 row)
    //   1..3: Pk(0) (2 rows)
    //   3..5: NiIn(0) (2 rows)
    //   5..7: CmIn(0) (2 rows)
    //   7..9: Nf(0) (2 rows)
    //   9..73: Node(0, 0..32) (64 rows)
    //   73..75: NiOut(0) (2 rows)
    //   75..77: CmOut(0) (2 rows)
    let cases: Vec<(&str, Tamper)> = vec![
        ("fee", Box::new(|_, pv| pv[shape.pv_balance()] += Val::ONE)),
        (
            "nullifier",
            Box::new(|_, pv| pv[shape.pv_nf(0)] += Val::ONE),
        ),
        (
            "nullifier last limb",
            Box::new(|_, pv| pv[shape.pv_nf(0) + NF_LIMBS - 1] += Val::ONE),
        ),
        ("anchor", Box::new(|_, pv| pv[3] += Val::ONE)),
        (
            "commitment",
            Box::new(|_, pv| pv[shape.pv_cm(0) + HASH_LIMBS - 1] += Val::ONE),
        ),
        // Swap spend key mid-trace (between Ak and Nf).
        ("nk", Box::new(|t, _| t[2 * WIDTH + reg::NK] += Val::ONE)),
        // Change input value between NiIn and CmIn.
        ("value", Box::new(|t, _| t[5 * WIDTH + reg::V] += Val::ONE)),
        // Change r inside NiIn.
        ("r", Box::new(|t, _| t[4 * WIDTH + reg::R] += Val::ONE)),
        // Replace inner between NiIn and CmIn.
        (
            "inner",
            Box::new(|t, _| t[5 * WIDTH + reg::CUR + 2] += Val::ONE),
        ),
        // Nullifier uses a different seed or index than the commitment.
        (
            "seed",
            Box::new(|t, _| t[7 * WIDTH + reg::SEED + 1] += Val::ONE),
        ),
        (
            "seed last limb",
            Box::new(|t, _| t[7 * WIDTH + reg::SEED + NF_LIMBS - 1] += Val::ONE),
        ),
        // Output commitment seeded with something other than nf0.
        (
            "first nullifier",
            Box::new(|t, _| {
                for r in 9..t.len() / WIDTH {
                    t[r * WIDTH + reg::NF0 + NF_LIMBS - 1] += Val::ONE;
                }
            }),
        ),
        ("index", Box::new(|t, _| t[7 * WIDTH + reg::J] += Val::ONE)),
        // Flip a Merkle direction bit inside a 2-row Node op.
        (
            "dir",
            Box::new(|t, _| {
                t[10 * WIDTH + reg::DIR] = Val::ONE - t[10 * WIDTH + reg::DIR];
            }),
        ),
        // Tamper with capacity IV on block 0.
        (
            "capacity IV",
            Box::new(|t, _| t[perm_air::COL_INPUT + 6] += Val::ONE),
        ),
        // Tamper with capacity chaining between block 0 and block 1 of Pk.
        (
            "capacity chain",
            Box::new(|t, _| t[2 * WIDTH + perm_air::COL_INPUT + 8] += Val::ONE),
        ),
        // Tamper with balance register.
        (
            "balance",
            Box::new(|t, _| t[40 * WIDTH + reg::BAL] += Val::ONE),
        ),
    ];
    for (name, tamper) in cases {
        let mut t = built.trace.values.clone();
        let mut p = pv.clone();
        tamper(&mut t, &mut p);
        let m = p3_matrix::dense::RowMajorMatrix::new(t, WIDTH);
        assert!(
            !check_all_constraints(&air, &m, &p, Some(1)).is_ok(),
            "{name} not caught"
        );
    }
}

#[test]
fn value_range_rejects_60bit_overflow_and_mod_p_wraparound() {
    let shape = Shape { n_in: 1, n_out: 1 };
    let (built, pv) = honest_trace(shape);
    // Setting V = 2^60 (just above MAX_NOTE_VALUE) must fail bit decomposition.
    let mut t = built.trace.values.clone();
    for row in t.chunks_exact_mut(WIDTH) {
        row[reg::V] = Val::from_u64(1u64 << 60);
    }
    let m = p3_matrix::dense::RowMajorMatrix::new(t, WIDTH);
    assert!(!check_all_constraints(&SpendAir::new(shape), &m, &pv, Some(1)).is_ok());

    // Setting a non-boolean VBITS entry to forge V >= 2^60 must fail assert_bool.
    let mut t2 = built.trace.values.clone();
    for row in t2.chunks_exact_mut(WIDTH) {
        row[reg::VBITS + 59] = Val::from_u64(2);
        row[reg::V] += Val::from_u64(1u64 << 59);
    }
    let m2 = p3_matrix::dense::RowMajorMatrix::new(t2, WIDTH);
    assert!(!check_all_constraints(&SpendAir::new(shape), &m2, &pv, Some(1)).is_ok());
}

#[test]
fn created_notes_open_as_inputs() {
    let ask = canonical_bytes::<32>(70);
    let nk = canonical_bytes::<32>(71);
    let pk = note::derive_pk(&note::derive_ak(&ask), &nk);
    let ins = shared_anchor_inputs(1);
    let outs = vec![
        output(60, 300_000),
        OutputWitness {
            pk,
            ..output(62, 99_000)
        },
    ];
    let st = transfer_statement(&ins, &outs, canonical_bytes(8)).expect("statement");
    let spent = InputWitness {
        ask,
        nk,
        value: 99_000,
        seed: st.nullifiers[0],
        index: 1,
        r: outs[1].r,
        path: path(1, 0),
    };
    assert_eq!(spent.commitment(), st.commitments[1]);
    assert_ne!(
        InputWitness {
            index: 0,
            ..spent.clone()
        }
        .commitment(),
        st.commitments[1]
    );

    let coinbase = mozaga_primitives::Coinbase {
        height: 12,
        amount: 40 * mozaga_primitives::constants::COIN,
        treasury_claim: 0,
        kem: mozaga_primitives::NoteKem {
            view_tag: 0,
            mlkem_ct: vec![],
            mce_ct: vec![],
        },
        output: mozaga_primitives::Output {
            cm: [0; 48],
            aead: vec![],
        },
        inner: note::note_inner(&pk, &canonical_bytes(9)),
    };
    let mined = InputWitness {
        value: coinbase.amount,
        seed: note::coinbase_seed(0x4d5a4744, 12),
        index: 0,
        r: canonical_bytes(9),
        ..spent
    };
    assert_eq!(mined.commitment(), coinbase.expected_cm(0x4d5a4744));
}

#[test]
fn transfer_round_trip_and_rejections() {
    let ins = shared_anchor_inputs(1);
    let outs = vec![output(60, 300_000), output(62, 99_000)];
    let (st, proof) = prove_transfer(&ins, &outs, canonical_bytes(8)).expect("prove");
    assert!(
        proof.len() <= Shape::transfer(1, 2).unwrap().max_proof_bytes(),
        "proof size {} exceeded max {}",
        proof.len(),
        Shape::transfer(1, 2).unwrap().max_proof_bytes()
    );
    assert_eq!(st.fee, 400_000 - 399_000);
    let v = StarkVerifier::new();
    assert!(v.verify_transfer(&st, &proof));

    let mut bad = st.clone();
    bad.fee += 1;
    assert!(!v.verify_transfer(&bad, &proof));
    let mut bad = st.clone();
    bad.nullifiers[0][0] ^= 1;
    assert!(!v.verify_transfer(&bad, &proof));
    let mut bad = st.clone();
    bad.anchor[0] ^= 1;
    assert!(!v.verify_transfer(&bad, &proof));
    let mut bad = st.clone();
    bad.commitments.swap(0, 1);
    assert!(!v.verify_transfer(&bad, &proof));
    let mut bad = st.clone();
    bad.commitments.pop();
    assert!(!v.verify_transfer(&bad, &proof));
    let mut bad = st.clone();
    bad.binding[0] ^= 1;
    assert!(!v.verify_transfer(&bad, &proof));

    // Non-canonical limb (>= p) in statement must be rejected outright.
    let mut non_canon = st.clone();
    non_canon.anchor[0..8].copy_from_slice(&0xffff_ffff_0000_0001u64.to_le_bytes());
    assert!(transfer_public_values(&non_canon).is_none());
    assert!(!v.verify_transfer(&non_canon, &proof));

    let mut trailing = proof.clone();
    trailing.push(0);
    assert!(!v.verify_transfer(&st, &trailing));
    assert!(!v.verify_transfer(&st, &proof[..proof.len() - 1]));
    let mut flipped = proof.clone();
    let mid = flipped.len() / 2;
    flipped[mid] ^= 1;
    assert!(!v.verify_transfer(&st, &flipped));
    assert_eq!(
        decode_proof(&proof).map(|p| p.degree_bits),
        Some(Shape::transfer(1, 2).map_or(0, |s| s.log_height() + 1))
    );
}

fn deterministic_proof() -> Proof {
    let settings = FriSettings {
        query_pow_bits: 0,
        ..FriSettings::CONSENSUS
    };
    let ins = shared_anchor_inputs(2);
    let outs = vec![output(60, 500_000), output(62, 299_000)];
    let st = transfer_statement(&ins, &outs, canonical_bytes(8)).expect("statement");
    let (shape, pv) = transfer_public_values(&st).expect("pv");
    let built = trace::build(shape, &ins, &outs).expect("trace");
    let config = config::config_with([7; 32], &settings);
    let proof =
        p3_uni_stark::prove(&config, &SpendAir::new(shape), built.trace, &pv).expect("prove");
    let bytes = encode_proof(&proof).expect("encode");
    assert!(StarkVerifier::with_settings(&settings).verify(shape, &pv, &bytes));
    proof
}

#[test]
fn proof_codec_round_trip_and_rejections() {
    use p3_field::{BasedVectorSpace, PrimeField64};
    let proof = deterministic_proof();
    let bytes = encode_proof(&proof).expect("encode");
    let decoded = decode_proof(&bytes).expect("decode");
    assert_eq!(encode_proof(&decoded).expect("re-encode"), bytes);
    assert_eq!(measure::encoded_len(&proof), bytes.len());

    for cut in [0, 1, 8, 48, bytes.len() / 2, bytes.len() - 1] {
        assert!(decode_proof(&bytes[..cut]).is_none(), "truncated at {cut}");
    }
    let mut oversized = bytes.clone();
    oversized.resize(MAX_PROOF_BYTES + 1, 0);
    assert!(decode_proof(&oversized).is_none());
    let mut trailing = bytes.clone();
    trailing.push(0);
    assert!(decode_proof(&trailing).is_none());

    let at = measure::size(&proof.commitments) + 8;
    let p = 0xffff_ffff_0000_0001u64;
    let value = u64::from_le_bytes(bytes[at..at + 8].try_into().expect("8 bytes"));
    let first: Val = proof.opened_values.trace_local[0].as_basis_coefficients_slice()[0];
    assert_eq!(value, first.as_canonical_u64());
    let mut non_canonical = bytes.clone();
    non_canonical[at..at + 8].copy_from_slice(&p.to_le_bytes());
    assert!(decode_proof(&non_canonical).is_none(), "zero encoded as p");
    let mut zero = bytes;
    zero[at..at + 8].copy_from_slice(&[0; 8]);
    assert!(decode_proof(&zero).is_some(), "same field, canonical value");
}

#[test]
fn proofs_do_not_verify_under_another_shape() {
    let ins = shared_anchor_inputs(1);
    let outs = vec![output(60, 300_000), output(62, 99_000)];
    let (st, proof) = prove_transfer(&ins, &outs, canonical_bytes(8)).expect("prove");
    let (shape, pv) = transfer_public_values(&st).expect("pv");
    let v = StarkVerifier::new();
    assert!(v.verify(shape, &pv, &proof));
    let mut same_height = 0;
    for other in Shape::all().into_iter().filter(|s| *s != shape) {
        same_height += usize::from(other.height() == shape.height());
        let mut resized = pv.clone();
        resized.resize(other.num_public_values(), Val::ZERO);
        assert!(!v.verify(other, &resized, &proof), "{other:?}");
    }
    assert!(same_height > 0, "no other shape reaches the STARK check");
}

#[test]
fn witness_errors() {
    let ins = shared_anchor_inputs(2);
    let outs = vec![output(1, u64::MAX)];
    assert!(prove_transfer(&ins, &outs, canonical_bytes(1)).is_err());
    let dup = vec![ins[0].clone(), ins[0].clone()];
    assert!(transfer_statement(&dup, &[output(1, 1)], canonical_bytes(1)).is_err());
    let mut other = ins[1].clone();
    other.path.siblings[TREE_DEPTH - 1][0] ^= 1;
    assert!(
        transfer_statement(
            &[ins[0].clone(), other],
            &[output(1, 1)],
            canonical_bytes(1)
        )
        .is_err()
    );
    let wide = InputWitness {
        index: 1 << 16,
        ..ins[0].clone()
    };
    let shape = Shape { n_in: 1, n_out: 1 };
    assert!(trace::build(shape, &[wide], &[output(1, 1)]).is_err());
}
