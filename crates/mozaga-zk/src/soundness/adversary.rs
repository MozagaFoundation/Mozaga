//! Comprehensive adversarial dishonest-prover suite for Armored Poseidon `SpendAir`
//! (PROTOCOL_V2 §5.1). Every forgery must fail the exact expected constraint family,
//! and real STARK verification (`StarkVerifier::verify_transfer`) must reject forged statements.

use std::collections::BTreeSet;

use armored_poseidon::air::perm_air;
use mozaga_ledger::ProofVerifier;
use p3_field::PrimeCharacteristicRing;
use p3_matrix::Matrix;
use p3_matrix::dense::RowMajorMatrix;
use rand_chacha::ChaCha20Rng;
use rand_chacha::rand_core::SeedableRng;

use super::families::{Family, classify};
use super::program::Program;
use super::rows::all_failures;
use super::witness::{Case, Values};
use crate::air::{SpendAir, WIDTH, reg};
use crate::config::{FriSettings, Val};
use crate::schedule::{HASH_LIMBS, KEY_LIMBS, NF_LIMBS, Op, Shape, TREE_DEPTH, VALUE_BITS};
use crate::{StarkVerifier, prove_transfer_with};

fn failing_families(
    air: &SpendAir,
    prog: &Program,
    trace: &RowMajorMatrix<Val>,
    pv: &[Val],
) -> BTreeSet<Family> {
    let fams = classify(prog);
    all_failures(air, trace, pv)
        .into_iter()
        .map(|(_, c)| fams[c].expect("classified constraint"))
        .collect()
}

/// First row index of `target` opcode in `shape`'s schedule.
fn op_row(shape: Shape, target: Op) -> usize {
    let mut r = 0usize;
    for op in shape.ops() {
        if op == target {
            return r;
        }
        r += op.rows();
    }
    panic!("op {target:?} not in shape {shape:?}");
}

/// Refill `perm_air` columns on row `r` with modified input `inp` (preserving registers).
fn refill_perm(
    t: &mut RowMajorMatrix<Val>,
    r: usize,
    modify: impl FnOnce(&mut [Val; armored_poseidon::WIDTH]),
) {
    let base = r * WIDTH;
    let mut inp: [Val; armored_poseidon::WIDTH] =
        core::array::from_fn(|k| t.values[base + perm_air::COL_INPUT + k]);
    modify(&mut inp);
    let _ = perm_air::fill_row(&mut t.values[base..base + WIDTH], inp);
}

#[test]
fn honest_random_and_extreme_cases_pass_every_shape() {
    let mut rng = ChaCha20Rng::seed_from_u64(0x5EED_CAFE);
    for shape in Shape::all() {
        let air = SpendAir::new(shape);
        for mode in [Values::Random, Values::Extreme] {
            let case = Case::random(shape, &mut rng, mode);
            let trace = case.trace();
            let fails = all_failures(&air, &trace, &case.pv);
            assert!(
                fails.is_empty(),
                "{shape:?} {mode:?}: honest trace failed {fails:?}"
            );
        }
    }
}

/// 34 targeted semantic forgery scenarios spanning every clause of PROTOCOL_V2 §5.1,
/// plus an explicit check of the only accepted padding-tail permutation freedom.
#[test]
fn adversarial_forgeries_rejected_by_expected_families() {
    let shape = Shape { n_in: 2, n_out: 2 };
    let air = SpendAir::new(shape);
    let prog = Program::new(&air);
    let case = Case::fixed(shape);
    let honest = case.trace();
    let n = honest.height();

    let r_ak0 = op_row(shape, Op::Ak(0));
    let r_pk0 = op_row(shape, Op::Pk(0));
    let r_ni_in0 = op_row(shape, Op::NiIn(0));
    let r_cm_in0 = op_row(shape, Op::CmIn(0));
    let r_nf0 = op_row(shape, Op::Nf(0));
    let r_nd0_0 = op_row(shape, Op::Node(0, 0));
    let r_nd0_last = op_row(shape, Op::Node(0, TREE_DEPTH - 1));
    let r_ak1 = op_row(shape, Op::Ak(1));
    let r_nf1 = op_row(shape, Op::Nf(1));
    let r_nd1_last = op_row(shape, Op::Node(1, TREE_DEPTH - 1));
    let r_ni_out0 = op_row(shape, Op::NiOut(0));
    let r_cm_out0 = op_row(shape, Op::CmOut(0));
    let r_cm_out1 = op_row(shape, Op::CmOut(1));
    let r_pad = shape.perm_rows();

    // --- A. SAFE capacity IV (6 lanes) & sponge chaining ---

    // 1..6. Forge every capacity IV lane (tag_lo, tag_hi, mode, len, zero_4, zero_5).
    for cap_lane in 0..armored_poseidon::CAPACITY {
        let mut t = honest.clone();
        refill_perm(&mut t, r_ak0, |inp| {
            inp[armored_poseidon::RATE + cap_lane] += Val::ONE
        });
        let fams = failing_families(&air, &prog, &t, &case.pv);
        assert!(
            fams.contains(&Family::CapacityIv),
            "cap_lane={cap_lane}: {fams:?}"
        );
    }

    // 7. Break sponge capacity chaining on every 2-block opcode (Pk, NiIn, CmIn, Nf, Node, NiOut, CmOut).
    for r_b0 in [
        r_pk0, r_ni_in0, r_cm_in0, r_nf0, r_nd0_0, r_ni_out0, r_cm_out0,
    ] {
        let mut t = honest.clone();
        refill_perm(&mut t, r_b0 + 1, |inp| {
            inp[armored_poseidon::RATE] += Val::ONE
        });
        let fams = failing_families(&air, &prog, &t, &case.pv);
        assert!(fams.contains(&Family::SpongeChain), "r_b0={r_b0}: {fams:?}");
    }

    // 8. Missing domain-padding `1` sentinel on 1-block Ak and 2-block Pk/Ni/CmIn/CmOut/Nf.
    for (r_b0, b1_lane) in [
        (r_ak0, None),
        (r_pk0, Some(5)),
        (r_ni_in0, Some(5)),
        (r_cm_in0, Some(5)),
        (r_nf0, Some(3)),
        (r_cm_out0, Some(5)),
    ] {
        let mut t = honest.clone();
        match b1_lane {
            None => refill_perm(&mut t, r_b0, |inp| inp[5] -= Val::ONE),
            Some(lane) => refill_perm(&mut t, r_b0 + 1, |inp| inp[lane] -= Val::ONE),
        }
        let fams = failing_families(&air, &prog, &t, &case.pv);
        assert!(
            fams.contains(&Family::Opcode),
            "sentinel r_b0={r_b0}: {fams:?}"
        );
    }

    // 9. Non-zero trailing padding lanes (4, 5) on 9-element Nf block 1.
    for lane in [4usize, 5usize] {
        let mut t = honest.clone();
        refill_perm(&mut t, r_nf0 + 1, |inp| inp[lane] += Val::ONE);
        let fams = failing_families(&air, &prog, &t, &case.pv);
        assert!(
            fams.contains(&Family::Opcode),
            "nf pad lane={lane}: {fams:?}"
        );
    }

    // --- B. Key derivation & cross-input isolation ---

    // 10. Spend without knowing ASK: tamper ASK fed to Ak(0) perm while keeping AK register.
    {
        let mut t = honest.clone();
        refill_perm(&mut t, r_ak0, |inp| inp[0] += Val::ONE);
        let fams = failing_families(&air, &prog, &t, &case.pv);
        assert!(fams.contains(&Family::Opcode), "ask tamper: {fams:?}");
    }

    // 11. Foreign AK injected into Pk(0): mutate AK register on Pk(0) block 0.
    {
        let mut t = honest.clone();
        t.values[r_pk0 * WIDTH + reg::AK] += Val::ONE;
        let fams = failing_families(&air, &prog, &t, &case.pv);
        assert!(
            fams.contains(&Family::RegisterWrite),
            "foreign ak: {fams:?}"
        );
    }

    // 12. NK mismatch between Pk(0) and Nf(0): hold NK across input 0 must fail if mutated at Nf(0).
    {
        let mut t = honest.clone();
        t.values[r_nf0 * WIDTH + reg::NK] += Val::ONE;
        let fams = failing_families(&air, &prog, &t, &case.pv);
        assert!(
            fams.contains(&Family::RegisterHold),
            "nk mismatch: {fams:?}"
        );
    }

    // 13. Input 1 borrowing Input 0's NK by mutating NK mid-input 1 (between Pk(1) and Nf(1)).
    {
        let mut t = honest.clone();
        for k in 0..KEY_LIMBS {
            t.values[r_nf1 * WIDTH + reg::NK + k] = t.values[r_pk0 * WIDTH + reg::NK + k];
        }
        let fams = failing_families(&air, &prog, &t, &case.pv);
        assert!(
            fams.contains(&Family::RegisterHold),
            "borrowed nk: {fams:?}"
        );
    }

    // 14. Mutate ASK mid-input 0 (between Ak(0) and Pk(0)).
    {
        let mut t = honest.clone();
        t.values[r_pk0 * WIDTH + reg::ASK] += Val::ONE;
        let fams = failing_families(&air, &prog, &t, &case.pv);
        assert!(fams.contains(&Family::RegisterHold), "ask hold: {fams:?}");
    }

    // 15. Mutate PK between Pk(0) output and NiIn(0) input.
    {
        let mut t = honest.clone();
        t.values[r_ni_in0 * WIDTH + reg::PK] += Val::ONE;
        let fams = failing_families(&air, &prog, &t, &case.pv);
        assert!(fams.contains(&Family::RegisterWrite), "pk write: {fams:?}");
    }

    // --- C. Input commitment, inner hash, nullifier & seed/index binding ---

    // 16. Replace `inner` (`CUR`) between NiIn(0) and CmIn(0).
    {
        let mut t = honest.clone();
        t.values[r_cm_in0 * WIDTH + reg::CUR] += Val::ONE;
        let fams = failing_families(&air, &prog, &t, &case.pv);
        assert!(
            fams.contains(&Family::RegisterWrite),
            "inner replace: {fams:?}"
        );
    }

    // 17. SEED differs between CmIn(0) and Nf(0).
    {
        let mut t = honest.clone();
        t.values[r_nf0 * WIDTH + reg::SEED] += Val::ONE;
        let fams = failing_families(&air, &prog, &t, &case.pv);
        assert!(
            fams.contains(&Family::RegisterHold),
            "seed mismatch: {fams:?}"
        );
    }

    // 18. Output index J differs between CmIn(0) and Nf(0).
    {
        let mut t = honest.clone();
        t.values[r_nf0 * WIDTH + reg::J] += Val::ONE;
        let fams = failing_families(&air, &prog, &t, &case.pv);
        assert!(fams.contains(&Family::RegisterHold), "j mismatch: {fams:?}");
    }

    // 19. Replace note commitment (`CUR`) held across Nf(0) before entering Node(0, 0).
    {
        let mut t = honest.clone();
        t.values[r_nd0_0 * WIDTH + reg::CUR] += Val::ONE;
        let fams = failing_families(&air, &prog, &t, &case.pv);
        assert!(
            fams.contains(&Family::RegisterHold),
            "cm_in hold across nf: {fams:?}"
        );
    }

    // --- D. Merkle authentication path & anchor binding ---

    // 20. Non-boolean DIR = 2 on a Node row.
    {
        let mut t = honest.clone();
        t.values[r_nd0_0 * WIDTH + reg::DIR] = Val::from_u64(2);
        let fams = failing_families(&air, &prog, &t, &case.pv);
        assert!(fams.contains(&Family::DirBool), "dir=2: {fams:?}");
    }

    // 21. Flip DIR on Node(0, 0) without changing perm inputs (left/right mux mismatch).
    {
        let mut t = honest.clone();
        let d = t.values[r_nd0_0 * WIDTH + reg::DIR];
        t.values[r_nd0_0 * WIDTH + reg::DIR] = Val::ONE - d;
        let fams = failing_families(&air, &prog, &t, &case.pv);
        assert!(fams.contains(&Family::Opcode), "dir flip: {fams:?}");
    }

    // 22. Mutate SIB mid-Node (between block 0 and block 1 of Node(0, 0)).
    {
        let mut t = honest.clone();
        t.values[(r_nd0_0 + 1) * WIDTH + reg::SIB] += Val::ONE;
        let fams = failing_families(&air, &prog, &t, &case.pv);
        assert!(
            fams.contains(&Family::RegisterHold),
            "sib mid-node: {fams:?}"
        );
    }

    // 23. Skip a Merkle level (overwrite CUR between Node(0, 0) and Node(0, 1)).
    {
        let mut t = honest.clone();
        let r_nd0_1 = op_row(shape, Op::Node(0, 1));
        t.values[r_nd0_1 * WIDTH + reg::CUR] += Val::ONE;
        let fams = failing_families(&air, &prog, &t, &case.pv);
        assert!(
            fams.contains(&Family::RegisterWrite),
            "skip merkle level: {fams:?}"
        );
    }

    // 24. Forge anchor on input 1 (inputs claiming different anchors): tamper Node(1, 31) output.
    {
        let mut t = honest.clone();
        t.values[(r_nd1_last + 1) * WIDTH + perm_air::COL_OUTPUT] += Val::ONE;
        let fams = failing_families(&air, &prog, &t, &case.pv);
        assert!(
            fams.contains(&Family::PublicEq) && fams.contains(&Family::PoseidonRound),
            "different anchor input 1: {fams:?}"
        );
    }

    // 25. Use an intermediate Merkle node as the public anchor.
    {
        let mut bad_pv = case.pv.clone();
        bad_pv[..HASH_LIMBS].copy_from_slice(
            &honest.values[(r_nd0_0 + 1) * WIDTH + perm_air::COL_OUTPUT
                ..(r_nd0_0 + 1) * WIDTH + perm_air::COL_OUTPUT + HASH_LIMBS],
        );
        let fams = failing_families(&air, &prog, &honest, &bad_pv);
        assert_eq!(fams, BTreeSet::from([Family::PublicEq]));
    }

    // --- E. Output note derivation, NF0 & JVAL binding ---

    // 26. Tamper NF0 register between Nf(0) and CmOut(0).
    {
        let mut t = honest.clone();
        t.values[r_cm_out0 * WIDTH + reg::NF0] += Val::ONE;
        let fams = failing_families(&air, &prog, &t, &case.pv);
        assert!(fams.contains(&Family::RegisterHold), "nf0 tamper: {fams:?}");
    }

    // 27. Swap NF0 with NF(1) at CmOut(0) block 1.
    {
        let mut t = honest.clone();
        let nf1_0 = t.values[(r_nf1 + 1) * WIDTH + perm_air::COL_OUTPUT];
        let nf0_0 = t.values[r_cm_out0 * WIDTH + reg::NF0];
        let diff = nf1_0 - nf0_0;
        assert_ne!(diff, Val::ZERO);
        refill_perm(&mut t, r_cm_out0 + 1, |inp| inp[1] += diff);
        let fams = failing_families(&air, &prog, &t, &case.pv);
        assert!(
            fams.contains(&Family::Opcode),
            "nf0 swap with nf1: {fams:?}"
        );
    }

    // 28. Shift/reuse output index JVAL (feed j=0 into CmOut(1)).
    {
        let mut t = honest.clone();
        refill_perm(&mut t, r_cm_out1 + 1, |inp| inp[4] -= Val::ONE);
        let fams = failing_families(&air, &prog, &t, &case.pv);
        assert!(fams.contains(&Family::Opcode), "jval reuse: {fams:?}");
    }

    // --- F. 60-bit value range & Goldilocks balance conservation ---

    // 29. Value overflow: V = 2^60 (cannot be represented by 60 boolean bits) or V = p - 1.
    for bogus_v in [Val::from_u64(1u64 << VALUE_BITS), -Val::ONE] {
        let mut t = honest.clone();
        t.values[r_cm_in0 * WIDTH + reg::V] = bogus_v;
        let fams = failing_families(&air, &prog, &t, &case.pv);
        assert!(
            fams.contains(&Family::ValueRange),
            "bogus_v={bogus_v:?}: {fams:?}"
        );
    }

    // 30. Non-boolean VBITS = 2 on highest bit (bit 59) to synthesize V = 2^60.
    {
        let mut t = honest.clone();
        for b in 0..VALUE_BITS {
            t.values[r_cm_in0 * WIDTH + reg::VBITS + b] = Val::ZERO;
        }
        t.values[r_cm_in0 * WIDTH + reg::VBITS + (VALUE_BITS - 1)] = Val::from_u64(2);
        t.values[r_cm_in0 * WIDTH + reg::V] = Val::from_u64(1u64 << VALUE_BITS);
        let fams = failing_families(&air, &prog, &t, &case.pv);
        assert!(fams.contains(&Family::ValueBits), "vbits=2: {fams:?}");
    }

    // 31. Balance forgery: BAL != 0 on row 0; BAL bump on non-A_IN/A_OUT row; BAL bump on padding row;
    //     BAL != pv_balance on last row; public balance tamper.
    {
        let mut t = honest.clone();
        t.values[reg::BAL] = Val::ONE;
        let fams = failing_families(&air, &prog, &t, &case.pv);
        assert!(fams.contains(&Family::Balance), "bal row 0: {fams:?}");
    }
    {
        let mut t = honest.clone();
        t.values[r_ak1 * WIDTH + reg::BAL] += Val::from_u64(777);
        let fams = failing_families(&air, &prog, &t, &case.pv);
        assert!(fams.contains(&Family::Balance), "bal mid-trace: {fams:?}");
    }
    {
        let mut t = honest.clone();
        t.values[(r_pad + 1) * WIDTH + reg::BAL] += Val::from_u64(1000);
        let fams = failing_families(&air, &prog, &t, &case.pv);
        assert!(fams.contains(&Family::Balance), "bal padding: {fams:?}");
    }
    {
        let mut t = honest.clone();
        t.values[(n - 1) * WIDTH + reg::BAL] += Val::from_u64(12345);
        let fams = failing_families(&air, &prog, &t, &case.pv);
        assert!(fams.contains(&Family::Balance), "bal last row: {fams:?}");
    }
    {
        let mut bad_pv = case.pv.clone();
        bad_pv[shape.pv_balance()] += Val::ONE;
        let fams = failing_families(&air, &prog, &honest, &bad_pv);
        assert_eq!(fams, BTreeSet::from([Family::Balance]));
    }

    // --- G. Public output equality checks (anchor, nf_0, nf_1, cm_0, cm_1) ---

    // 32. Tamper every single public output slot.
    for idx in [
        0usize,
        HASH_LIMBS - 1,
        shape.pv_nf(0),
        shape.pv_nf(1),
        shape.pv_cm(0),
        shape.pv_cm(1),
        shape.pv_cm(1) + HASH_LIMBS - 1,
    ] {
        let mut bad_pv = case.pv.clone();
        bad_pv[idx] += Val::ONE;
        let fams = failing_families(&air, &prog, &honest, &bad_pv);
        assert_eq!(fams, BTreeSet::from([Family::PublicEq]), "idx={idx}");
    }

    // 33. Tamper last-row anchor output of input 0 (`Node(0, 31)`).
    {
        let mut t = honest.clone();
        t.values[(r_nd0_last + 1) * WIDTH + perm_air::COL_OUTPUT] += Val::ONE;
        let fams = failing_families(&air, &prog, &t, &case.pv);
        assert!(fams.contains(&Family::PublicEq), "anchor0 tamper: {fams:?}");
    }

    // --- H. Documented accepted freedom: padding-tail permutation input ---
    //
    // 34. On padding rows (`r >= shape.perm_rows()`), `perm_air` enforces a valid Armored Poseidon
    //     permutation, while no opcode/write/public/balance flag fires. Replacing a padding row
    //     with another valid Armored Poseidon permutation MUST still satisfy all constraints (proving
    //     padding rows have zero coupling to any public output or register).
    {
        let mut t = honest.clone();
        refill_perm(&mut t, r_pad, |inp| {
            for (k, lane) in inp.iter_mut().enumerate() {
                *lane = Val::from_u64(0xDEAD_BEEF + k as u64);
            }
        });
        assert!(
            all_failures(&air, &t, &case.pv).is_empty(),
            "valid Armored Poseidon permutation on padding row should be accepted"
        );
        // Yet an INVALID permutation on the same padding row MUST still be rejected!
        t.values[r_pad * WIDTH + perm_air::COL_OUTPUT] += Val::ONE;
        let fams = failing_families(&air, &prog, &t, &case.pv);
        assert!(
            fams.contains(&Family::PoseidonRound),
            "invalid pad perm: {fams:?}"
        );
    }

    // Sanity check schedule width constants.
    assert_eq!(KEY_LIMBS, 5);
    assert_eq!(HASH_LIMBS, 6);
    assert_eq!(NF_LIMBS, 3);
    assert_eq!(VALUE_BITS, 60);
}

/// End-to-end real STARK prover & verifier test: an honest transfer proof passes
/// `StarkVerifier::verify_transfer`, while mutating ANY field of the `TransferStatement`
/// (anchor, nullifier, commitment, fee, binding) causes cryptographic verification to reject.
#[test]
fn real_stark_verifier_rejects_every_forged_statement_field() {
    let shape = Shape { n_in: 1, n_out: 1 };
    let case = Case::fixed(shape);
    let binding = [0x42u8; 48];
    // Fast test FRI settings (still full cryptographic Fiat-Shamir + FRI folding + Merkle checks).
    let settings = FriSettings {
        num_queries: 16,
        ..FriSettings::CONSENSUS
    };
    let (st, proof) =
        prove_transfer_with(&case.inputs, &case.outputs, binding, &settings).expect("prove");
    let verifier = StarkVerifier::with_settings(&settings);
    assert!(
        verifier.verify_transfer(&st, &proof),
        "honest proof must verify"
    );

    // Mutate anchor
    let mut bad = st.clone();
    bad.anchor[0] ^= 1;
    assert!(
        !verifier.verify_transfer(&bad, &proof),
        "forged anchor accepted!"
    );

    // Mutate nullifier
    let mut bad = st.clone();
    bad.nullifiers[0][0] ^= 1;
    assert!(
        !verifier.verify_transfer(&bad, &proof),
        "forged nullifier accepted!"
    );

    // Mutate output commitment
    let mut bad = st.clone();
    bad.commitments[0][0] ^= 1;
    assert!(
        !verifier.verify_transfer(&bad, &proof),
        "forged commitment accepted!"
    );

    // Mutate fee
    let mut bad = st.clone();
    bad.fee = bad.fee.wrapping_add(1);
    assert!(
        !verifier.verify_transfer(&bad, &proof),
        "forged fee accepted!"
    );

    // Mutate tx binding hash (even though binding doesn't appear in AIR polynomial constraints,
    // it IS absorbed into the Fiat-Shamir transcript via public values!).
    let mut bad = st.clone();
    bad.binding[0] ^= 1;
    assert!(
        !verifier.verify_transfer(&bad, &proof),
        "forged binding accepted!"
    );
}
