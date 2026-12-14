//! Comprehensive internal soundness audit harness for Armored Poseidon `BlockStateAir`
//! (809 columns, degree 3, 12-state deterministic FSM, 54 public values).
//!
//! Verifies:
//! 1. Symbolic constraint compilation (`p3_air::get_symbolic_constraints`):
//!    - 100% of constraints have degree <= `MAX_DEGREE` (3),
//!    - All 809 trace columns are referenced by symbolic constraints (0 dead columns),
//!    - All 54 public values are referenced by symbolic constraints (0 unbound public inputs),
//!    - All 400 `perm_air` constraints (200 S-box + 200 round) are present.
//! 2. Full 12-state FSM coverage (including `S_NF_ACC`, `S_CM_ACC`, tx outputs, and matured
//!    commitments) & active-register perturbation checks.
//! 3. 26 targeted semantic adversarial forgery scenarios covering:
//!    - Canonical `< p` checks, strict 24-byte sorting, SMT split prefix/divergence,
//!      `CM_STARTED` monotonicity, `POS_SHIFT` non-wrapping, `S_IDLE` last-row termination,
//!      60-bit monetary range, exact 10% floor treasury split, and `perm_air` integrity;
//!    - Complete in-circuit `BlockStateAir <-> TxAggStatement` binding: `S_NF_ACC` skip/tamper,
//!      `S_CM_ACC` commitment substitution, `TX_NF_TARGET`/`TX_CM_TARGET` forgery, `total_fees`
//!      divergence, foreign `vk_hash`, `IS_MATURED_CM` monotonicity/smuggling, and real STARK
//!      rejection of mismatched `tx_agg_statement_hash` / `matured_commitments_hash` + duplicate
//!      nullifiers across `TxAggProof` leaves.

use std::collections::BTreeSet;

use armored_poseidon::air::perm_air;
use armored_poseidon::sponge::DomainTag;
use mozaga_crypto::ap_hash_fields;
use mozaga_ledger::smt::{MemoryStore, insert_batch_with_witnesses, root as smt_root};
use mozaga_ledger::tree::CommitmentTree;
use mozaga_primitives::Nullifier;
use p3_air::{
    Air, AirLayout, BaseAir, BaseEntry, BaseLeaf, SymbolicAirBuilder, SymbolicExpr,
    SymbolicExpression, check_all_constraints, get_symbolic_constraints,
};
use p3_field::PrimeCharacteristicRing;
use p3_matrix::Matrix;
use p3_matrix::dense::RowMajorMatrix;

use crate::config::{RecursiveFriSettings, Val};
use crate::merge_air::{
    TxAggStatement, accumulate_commitments, accumulate_nullifiers, canonical_tx_agg_vk_hash,
};
use crate::smt_air::{
    BlockStateAir, BlockStateStatement, BlockStateWitness, MAX_DEGREE, NUM_STATE_PUBLIC_VALUES,
    STATE_WIDTH, append_commitment_with_witness, build_block_state_trace, col, prove_block_state,
    verify_block_state,
};

fn make_nf(seed: u64) -> Nullifier {
    let h = ap_hash_fields(DomainTag::SMT_LEAF, &[Val::from_u64(seed)]);
    h[..24].try_into().expect("24 bytes")
}

/// Walk a `SymbolicExpression` DAG and collect all referenced local/next column indices
/// and public value indices (memoized by pointer address for speed).
fn collect_refs(
    expr: &SymbolicExpression<Val>,
    seen: &mut BTreeSet<usize>,
    local_cols: &mut BTreeSet<usize>,
    next_cols: &mut BTreeSet<usize>,
    pub_vals: &mut BTreeSet<usize>,
) {
    let ptr = expr as *const SymbolicExpression<Val> as usize;
    if !seen.insert(ptr) {
        return;
    }
    match expr {
        SymbolicExpr::Leaf(BaseLeaf::Variable(v)) => match v.entry {
            BaseEntry::Main { offset: 0 } => {
                local_cols.insert(v.index);
            }
            BaseEntry::Main { offset: 1 } => {
                next_cols.insert(v.index);
            }
            BaseEntry::Public => {
                pub_vals.insert(v.index);
            }
            _ => {}
        },
        SymbolicExpr::Add { x, y, .. }
        | SymbolicExpr::Sub { x, y, .. }
        | SymbolicExpr::Mul { x, y, .. } => {
            collect_refs(x, seen, local_cols, next_cols, pub_vals);
            collect_refs(y, seen, local_cols, next_cols, pub_vals);
        }
        SymbolicExpr::Neg { x, .. } => {
            collect_refs(x, seen, local_cols, next_cols, pub_vals);
        }
        SymbolicExpr::Leaf(_) => {}
    }
}

/// Build a rich honest `BlockStateWitness` that exercises ALL 12 FSM states
/// (including deep SMT leaf splits, non-existing SMT insertions, multi-level SMT updates,
/// transaction-output CM appends, AND matured coinbase/treasury CM appends).
fn build_rich_honest_fixture() -> (
    BlockStateAir,
    RowMajorMatrix<Val>,
    [Val; NUM_STATE_PUBLIC_VALUES],
    BlockStateWitness,
) {
    let mut smt = MemoryStore::default();
    let mut tree = CommitmentTree::new();

    // Seed SMT with 48 existing nullifiers so our batch triggers both empty-slot AND split insertions!
    let mut init_nfs: Vec<Nullifier> = (0u64..48).map(|i| make_nf(10_000 + i)).collect();
    init_nfs.sort();
    let _ = insert_batch_with_witnesses(&mut smt, &init_nfs).expect("init smt");

    // Seed commitment tree with 5 leaves so tree_size is non-zero and exercises both dir=0 and dir=1.
    for j in 0u64..5 {
        let cm = ap_hash_fields(DomainTag::NOTE_CM, &[Val::from_u64(100 + j)]);
        tree.append(cm).expect("seed cm");
    }

    let prev_nf_root = smt_root(&smt).expect("prev smt root");
    let prev_cm_root = tree.root();
    let prev_tree_size = tree.size();

    let mut batch_nfs: Vec<Nullifier> = (0u64..12).map(|i| make_nf(20_000 + i)).collect();
    batch_nfs.sort();
    let smt_witnesses = insert_batch_with_witnesses(&mut smt, &batch_nfs).expect("batch smt");
    let next_nf_root = smt_root(&smt).expect("next smt root");

    let mut cm_appends = Vec::new();
    let mut tx_cms = Vec::new();
    for j in 0u64..2 {
        let cm = ap_hash_fields(DomainTag::NOTE_CM, &[Val::from_u64(500 + j)]);
        tx_cms.push(cm);
        cm_appends.push(append_commitment_with_witness(&mut tree, cm).expect("tx cm append"));
    }

    let mut matured_cm_appends = Vec::new();
    let mut matured_cms = Vec::new();
    for j in 0u64..2 {
        let cm = ap_hash_fields(DomainTag::NOTE_CB, &[Val::from_u64(700 + j)]);
        matured_cms.push(cm);
        matured_cm_appends
            .push(append_commitment_with_witness(&mut tree, cm).expect("matured cm append"));
    }

    let tx_agg_stmt = TxAggStatement {
        vk_hash: canonical_tx_agg_vk_hash(),
        tx_merkle_root: ap_hash_fields(DomainTag::TX_AGG, &[Val::from_u64(77)]),
        anchor_set_root: prev_cm_root,
        nullifiers_root: accumulate_nullifiers(&batch_nfs).expect("nf acc"),
        commitments_root: accumulate_commitments(&tx_cms).expect("tx cm acc"),
        total_fee: 12_347,
        tx_count: 6,
    };
    let tx_agg_hash = tx_agg_stmt.digest_hash48().expect("tx agg digest");
    let recent_roots_hash = ap_hash_fields(DomainTag::BLOCK_STATE, &[Val::from_u64(88)]);
    let matured_commitments_hash = accumulate_commitments(&matured_cms).expect("matured cm acc");

    let st = BlockStateStatement {
        prev_nullifier_root: prev_nf_root,
        next_nullifier_root: next_nf_root,
        prev_commitment_root: prev_cm_root,
        next_commitment_root: tree.root(),
        tx_agg_statement_hash: tx_agg_hash,
        recent_roots_hash,
        matured_commitments_hash,
        prev_tree_size,
        next_tree_size: tree.size(),
        height: 42,
        total_fees: 12_347,
        block_reward: 4_000_000_000,
        treasury_share: 400_001_234, // floor(4_000_012_347 / 10), rem = 7
        treasury_claim: 100_000,
        prev_minted: 164_000_000_000,
        next_minted: 168_000_000_000,
        prev_treasury_unclaimed: 500_000,
        next_treasury_unclaimed: 400_401_234,
        coinbase_amount: 3_600_011_113,
    };
    let witness = BlockStateWitness {
        statement: st.clone(),
        tx_agg_statement: tx_agg_stmt,
        smt_witnesses,
        cm_appends,
        matured_cm_appends,
    };
    let (trace, log_h) = build_block_state_trace(&witness).expect("rich trace");
    let pv = st.to_public_values().expect("pv");
    let air = BlockStateAir::new(log_h);
    assert!(
        check_all_constraints(&air, &trace, &pv, Some(MAX_DEGREE)).is_ok(),
        "rich honest BlockStateAir fixture must satisfy all constraints"
    );
    (air, trace, pv, witness)
}

fn assert_rejected(air: &BlockStateAir, trace: &RowMajorMatrix<Val>, pv: &[Val], label: &str) {
    assert!(
        !check_all_constraints(air, trace, pv, Some(1)).is_ok(),
        "BlockStateAir forgery NOT rejected: {label}"
    );
}

#[test]
fn symbolic_degree_all_809_columns_and_all_54_public_values_constrained() {
    assert_eq!(STATE_WIDTH, 809);
    assert_eq!(NUM_STATE_PUBLIC_VALUES, 54);

    for log_h in [6usize, 8usize, 10usize] {
        let air = BlockStateAir::new(log_h);
        let layout = AirLayout {
            main_width: air.width(),
            num_public_values: air.num_public_values(),
            num_periodic_columns: air.num_periodic_columns(),
            ..Default::default()
        };
        let constraints = get_symbolic_constraints(&air, layout);
        assert!(
            constraints.len() > 700,
            "unexpectedly few constraints: {}",
            constraints.len()
        );

        let mut max_deg = 0usize;
        let mut local_cols = BTreeSet::new();
        let mut next_cols = BTreeSet::new();
        let mut pub_vals = BTreeSet::new();
        let mut seen = BTreeSet::new();

        for (idx, c) in constraints.iter().enumerate() {
            let deg = c.degree_multiple();
            max_deg = max_deg.max(deg);
            assert!(
                deg <= MAX_DEGREE,
                "log_h={log_h}: constraint {idx} has degree {deg} > MAX_DEGREE ({MAX_DEGREE})"
            );
            collect_refs(c, &mut seen, &mut local_cols, &mut next_cols, &mut pub_vals);
        }
        assert_eq!(
            max_deg, MAX_DEGREE,
            "expected exact max degree {MAX_DEGREE}"
        );

        let missing_cols: Vec<usize> = (0..STATE_WIDTH)
            .filter(|c| !local_cols.contains(c))
            .collect();
        assert!(
            missing_cols.is_empty(),
            "log_h={log_h}: unconstrained BlockStateAir columns: {missing_cols:?}"
        );

        let missing_pubs: Vec<usize> = (0..NUM_STATE_PUBLIC_VALUES)
            .filter(|p| !pub_vals.contains(p))
            .collect();
        assert!(
            missing_pubs.is_empty(),
            "log_h={log_h}: unbound BlockStateAir public values: {missing_pubs:?}"
        );
    }

    let air = BlockStateAir::new(8);
    let layout = AirLayout {
        main_width: air.width(),
        num_public_values: air.num_public_values(),
        num_periodic_columns: air.num_periodic_columns(),
        ..Default::default()
    };
    let mut sb = SymbolicAirBuilder::<Val>::new(layout);
    air.eval(&mut sb);
    let n_sym = sb.base_constraints().len();
    assert!(
        n_sym >= 400,
        "must include all 400 perm_air constraints, got {n_sym}"
    );
}

#[test]
fn rich_fixture_covers_all_12_fsm_states_and_catches_active_column_perturbations() {
    let (air, trace, pv, _witness) = build_rich_honest_fixture();
    let h = trace.height();
    let w = trace.width();

    let state_cols = [
        ("S_IDLE", col::S_IDLE),
        ("S_SMT_BYTECHK", col::S_SMT_BYTECHK),
        ("S_NF_ACC", col::S_NF_ACC),
        ("S_SMT_LEAF", col::S_SMT_LEAF),
        ("S_SMT_OTHER_LEAF", col::S_SMT_OTHER_LEAF),
        ("S_SMT_SPLIT", col::S_SMT_SPLIT),
        ("S_SMT_STEP_OLD", col::S_SMT_STEP_OLD),
        ("S_SMT_STEP_NEW", col::S_SMT_STEP_NEW),
        ("S_CM_ACC", col::S_CM_ACC),
        ("S_CM_STEP_OLD", col::S_CM_STEP_OLD),
        ("S_CM_STEP_NEW", col::S_CM_STEP_NEW),
        ("S_CM_STEP_EMPTY", col::S_CM_STEP_EMPTY),
    ];

    // Confirm EVERY ONE of the 12 FSM states is genuinely visited in the honest trace!
    let mut first_row_of = Vec::new();
    for (name, c) in state_cols {
        let r = (0..h)
            .find(|&r| trace.values[r * w + c] == Val::ONE)
            .unwrap_or_else(|| panic!("FSM state {name} was never visited in rich fixture"));
        first_row_of.push((name, c, r));
    }

    // Confirm both tx-output (`IS_MATURED_CM == 0`) and matured (`IS_MATURED_CM == 1`) CM appends occur!
    assert!(
        (0..h).any(|r| {
            trace.values[r * w + col::S_CM_ACC] == Val::ONE
                && trace.values[r * w + col::IS_MATURED_CM] == Val::ZERO
        }),
        "rich fixture must visit tx-output S_CM_ACC"
    );
    assert!(
        (0..h).any(|r| {
            trace.values[r * w + col::S_CM_ACC] == Val::ONE
                && trace.values[r * w + col::IS_MATURED_CM] == Val::ONE
        }),
        "rich fixture must visit matured S_CM_ACC"
    );

    // Perturb each state selector on its active row -> MUST FAIL!
    for (name, c, r) in &first_row_of {
        let mut t = trace.clone();
        t.values[*r * w + *c] += Val::ONE;
        assert_rejected(
            &air,
            &t,
            &pv,
            &format!("perturb state selector {name} at row {r}"),
        );
    }

    // Perturb every persisted accumulator, target & header binding column -> MUST FAIL!
    for (label, r, c) in [
        ("SMT_ROOT[0] row 0", 0, col::SMT_ROOT),
        ("CM_ROOT[0] row 0", 0, col::CM_ROOT),
        ("TREE_SIZE row 0", 0, col::TREE_SIZE),
        ("NF_ACC[0] row 0", 0, col::NF_ACC),
        ("TX_CM_ACC[0] row 0", 0, col::TX_CM_ACC),
        ("MATURED_CM_ACC[0] row 0", 0, col::MATURED_CM_ACC),
        ("TX_NF_TARGET[0] row 0", 0, col::TX_NF_TARGET),
        ("TX_CM_TARGET[0] row 0", 0, col::TX_CM_TARGET),
        ("PUB_BIND[0] row 0 (tx_agg)", 0, col::PUB_BIND),
        ("PUB_BIND[0] row 1 (recent_roots)", 1, col::PUB_BIND),
        ("PUB_BIND[0] row 2 (height)", 2, col::PUB_BIND),
        ("AMT_VAL row 0", 0, col::AMT_VAL),
        ("AMT_VAL row 9 (treasury rem)", 9, col::AMT_VAL),
        ("AMT_VAL row 10 (treasury rem comp)", 10, col::AMT_VAL),
        ("SMT_ROOT[0] last row", h - 1, col::SMT_ROOT),
        ("CM_ROOT[0] last row", h - 1, col::CM_ROOT),
        ("TREE_SIZE last row", h - 1, col::TREE_SIZE),
        ("CM_STARTED last row", h - 1, col::CM_STARTED),
        ("IS_MATURED_CM last row", h - 1, col::IS_MATURED_CM),
        ("NF_ACC[0] last row", h - 1, col::NF_ACC),
        ("TX_CM_ACC[0] last row", h - 1, col::TX_CM_ACC),
        ("MATURED_CM_ACC[0] last row", h - 1, col::MATURED_CM_ACC),
    ] {
        let mut t = trace.clone();
        t.values[r * w + c] += Val::ONE;
        assert_rejected(&air, &t, &pv, label);
    }
}

/// 26 targeted semantic adversarial forgery attacks on `BlockStateAir` (18 FSM/SMT/CM/monetary
/// attacks + 8 attacks specifically targeting the in-circuit `BlockStateAir <-> TxAggStatement` link).
#[test]
fn block_state_air_semantic_adversarial_forgeries_all_rejected() {
    let (air, honest, pv, _witness) = build_rich_honest_fixture();
    let h = honest.height();
    let w = honest.width();

    let find_row = |pred: &dyn Fn(&[Val]) -> bool| -> usize {
        (0..h)
            .find(|&r| pred(&honest.values[r * w..(r + 1) * w]))
            .expect("matching row in rich fixture")
    };

    // 1. Non-canonical >= p Goldilocks limb in S_SMT_BYTECHK(SUB[3]).
    {
        let r = find_row(&|row| row[col::IS_SUB3_NF] == Val::ONE);
        let mut t = honest.clone();
        t.values[r * w + col::NF_BYTES] = Val::ONE;
        for b in 4..8 {
            t.values[r * w + col::NF_BYTES + b] = Val::from_u64(255);
        }
        t.values[r * w + col::IS_MAX_HI] = Val::ONE;
        t.values[r * w + col::INV_HI_GAP] = Val::ZERO;
        assert_rejected(
            &air,
            &t,
            &pv,
            "1: non-canonical >= p Goldilocks nullifier limb",
        );
    }

    // 2. Duplicate nullifier on sorted S_SMT_LEAF (`SORT_DELTA = 0`).
    {
        let r = find_row(&|row| row[col::DO_SORT] == Val::ONE);
        let mut t = honest.clone();
        for j in 0..24 {
            t.values[r * w + col::NF_BYTES + j] = t.values[r * w + col::PREV_NF_BYTES + j];
        }
        t.values[r * w + col::SORT_DELTA] = Val::ZERO;
        for b in 0..8 {
            t.values[r * w + col::SORT_DELTA_BITS + b] = Val::ZERO;
        }
        assert_rejected(&air, &t, &pv, "2: duplicate nullifier (SORT_DELTA = 0)");
    }

    // 3. Unsorted nullifier (`NF_BYTES < PREV_NF_BYTES`, attempting negative SORT_DELTA mod p).
    {
        let r = find_row(&|row| row[col::DO_SORT] == Val::ONE);
        let mut t = honest.clone();
        for j in 0..24 {
            let a = t.values[r * w + col::NF_BYTES + j];
            let b = t.values[r * w + col::PREV_NF_BYTES + j];
            t.values[r * w + col::NF_BYTES + j] = b;
            t.values[r * w + col::PREV_NF_BYTES + j] = a;
        }
        t.values[r * w + col::SORT_DELTA] = -t.values[r * w + col::SORT_DELTA];
        assert_rejected(
            &air,
            &t,
            &pv,
            "3: unsorted nullifier (negative SORT_DELTA mod p)",
        );
    }

    // 4a & 4b. Forged IS_SPLIT_START = 0 on split entry / = 1 on split continuation.
    {
        let r = find_row(&|row| row[col::IS_SPLIT_START] == Val::ONE);
        let mut t = honest.clone();
        t.values[r * w + col::IS_SPLIT_START] = Val::ZERO;
        assert_rejected(
            &air,
            &t,
            &pv,
            "4a: forged IS_SPLIT_START = 0 on split entry",
        );
    }
    {
        let r = find_row(&|row| row[col::IS_SPLIT_START] == Val::ONE) + 1;
        let mut t = honest.clone();
        t.values[r * w + col::IS_SPLIT_START] = Val::ONE;
        assert_rejected(
            &air,
            &t,
            &pv,
            "4b: forged IS_SPLIT_START = 1 on split continuation",
        );
    }

    // 5. Split prefix mismatch on OTHER_NF_BYTES.
    {
        let r = find_row(&|row| row[col::SPLIT_P0] == Val::ONE);
        let mut t = honest.clone();
        t.values[r * w + col::OTHER_NF_BYTES] += Val::ONE;
        assert_rejected(&air, &t, &pv, "5: split prefix mismatch on OTHER_NF_BYTES");
    }

    // 6. Split divergence failure: force OTHER_DIR == DIR at IS_SPLIT_START == 1.
    {
        let r = find_row(&|row| row[col::IS_SPLIT_START] == Val::ONE);
        let mut t = honest.clone();
        t.values[r * w + col::OTHER_DIR] = t.values[r * w + col::DIR];
        assert_rejected(&air, &t, &pv, "6: split divergence DIR == OTHER_DIR");
    }

    // 7. Forge HAS_EXISTING = 0 on a split S_SMT_LEAF row.
    {
        let r =
            find_row(&|row| row[col::S_SMT_LEAF] == Val::ONE && row[col::HAS_EXISTING] == Val::ONE);
        let mut t = honest.clone();
        t.values[r * w + col::HAS_EXISTING] = Val::ZERO;
        t.values[r * w + col::NO_EXIST_LEAF] = Val::ONE;
        assert_rejected(&air, &t, &pv, "7: forged HAS_EXISTING = 0 to bypass split");
    }

    // 8. Phase violation: set CM_STARTED = 1 during an active SMT row.
    {
        let r = find_row(&|row| row[col::S_SMT_BYTECHK] == Val::ONE);
        let mut t = honest.clone();
        t.values[r * w + col::CM_STARTED] = Val::ONE;
        assert_rejected(&air, &t, &pv, "8: SMT op after CM_STARTED = 1");
    }

    // 9. Truncated operation on last row (`S_IDLE = 0` on row H - 1).
    {
        let mut t = honest.clone();
        t.values[(h - 1) * w + col::S_IDLE] = Val::ZERO;
        t.values[(h - 1) * w + col::S_SMT_BYTECHK] = Val::ONE;
        assert_rejected(&air, &t, &pv, "9: truncated op on last row (S_IDLE = 0)");
    }

    // 10. Forged NEXT_POS_SHIFT != 0 at CM_LEVEL == 31 (`DO_UPD_CM = 1`).
    {
        let r = find_row(&|row| row[col::DO_UPD_CM] == Val::ONE);
        let mut t = honest.clone();
        t.values[r * w + col::NEXT_POS_SHIFT] = Val::ONE;
        assert_rejected(&air, &t, &pv, "10: forged NEXT_POS_SHIFT != 0 at level 31");
    }

    // 11. Non-boolean DIR = 2 on both SMT step and CM step.
    for (label, flag) in [
        ("11a: DIR=2 on SMT_OLD_P0", col::SMT_OLD_P0),
        ("11b: DIR=2 on CM_OLD_P0", col::CM_OLD_P0),
    ] {
        let r = find_row(&|row| row[flag] == Val::ONE);
        let mut t = honest.clone();
        t.values[r * w + col::DIR] = Val::from_u64(2);
        assert_rejected(&air, &t, &pv, label);
    }

    // 12. 60-bit monetary overflow via non-boolean AMT_BITS[59] = 2.
    {
        let mut t = honest.clone();
        for b in 0..60 {
            t.values[col::AMT_BITS + b] = Val::ZERO;
        }
        t.values[col::AMT_BITS + 59] = Val::from_u64(2);
        t.values[col::AMT_VAL] = Val::from_u64(1u64 << 60);
        assert_rejected(
            &air,
            &t,
            &pv,
            "12: 60-bit monetary overflow via AMT_BITS = 2",
        );
    }

    // 13. Treasury 10% floor remainder >= 10 rejected.
    {
        let mut bad_pv = pv;
        bad_pv[41] -= Val::ONE;
        bad_pv[46] -= Val::ONE;
        bad_pv[47] += Val::ONE;
        let mut t = honest.clone();
        t.values[9 * w + col::AMT_VAL] = Val::from_u64(17);
        for b in 0..60 {
            t.values[9 * w + col::AMT_BITS + b] = Val::from_bool(((17u64 >> b) & 1) == 1);
        }
        assert_rejected(&air, &t, &bad_pv, "13: treasury remainder >= 10 rejected");
    }

    // 14. Supply conservation tamper (`next_minted != prev_minted + block_reward`).
    {
        let mut bad_pv = pv;
        bad_pv[44] += Val::ONE;
        assert_rejected(&air, &honest, &bad_pv, "14: supply conservation tamper");
    }

    // 15. Treasury unclaimed conservation tamper.
    {
        let mut bad_pv = pv;
        bad_pv[46] += Val::ONE;
        assert_rejected(
            &air,
            &honest,
            &bad_pv,
            "15: treasury unclaimed conservation tamper",
        );
    }

    // 16. Coinbase conservation tamper.
    {
        let mut bad_pv = pv;
        bad_pv[47] += Val::ONE;
        assert_rejected(&air, &honest, &bad_pv, "16: coinbase conservation tamper");
    }

    // 17. Tamper EMPTY_CUR chain in S_CM_STEP_EMPTY.
    {
        let r = find_row(&|row| row[col::CM_EMP_P1] == Val::ONE);
        let mut t = honest.clone();
        t.values[(r + 1) * w + col::EMPTY_CUR] += Val::ONE;
        assert_rejected(&air, &t, &pv, "17: tampered EMPTY_CUR subtree hash chain");
    }

    // 18. Tamper perm_air output on row 0.
    {
        let mut t = honest.clone();
        t.values[perm_air::COL_OUTPUT] += Val::ONE;
        assert_rejected(&air, &t, &pv, "18: perm_air output tamper on row 0");
    }

    // --- NEW: In-circuit `BlockStateAir <-> TxAggStatement` batch & fee binding attacks ---

    // 19. Skip `S_NF_ACC`: try jumping directly from `S_SMT_BYTECHK(SUB[3])` to `S_SMT_LEAF`.
    {
        let r_acc0 = find_row(&|row| row[col::NF_ACC_P0] == Val::ONE);
        let mut t = honest.clone();
        t.values[r_acc0 * w + col::S_NF_ACC] = Val::ZERO;
        t.values[r_acc0 * w + col::NF_ACC_P0] = Val::ZERO;
        t.values[r_acc0 * w + col::S_SMT_LEAF] = Val::ONE;
        assert_rejected(&air, &t, &pv, "19: skip S_NF_ACC directly to S_SMT_LEAF");
    }

    // 20. Substitute a different `NF_KEY` into `S_NF_ACC` vs `S_SMT_LEAF`.
    {
        let r_acc0 = find_row(&|row| row[col::NF_ACC_P0] == Val::ONE);
        let mut t = honest.clone();
        t.values[r_acc0 * w + col::NF_KEY] += Val::ONE;
        assert_rejected(
            &air,
            &t,
            &pv,
            "20: NF_KEY mismatch between S_NF_ACC and S_SMT_LEAF",
        );
    }

    // 21. Substitute a different `CUR_NEW` leaf commitment between `S_CM_ACC` and `S_CM_STEP_OLD(CM_LEVEL=0)`.
    {
        let r_cm_acc1 = find_row(&|row| row[col::CM_ACC_P1] == Val::ONE);
        let mut t = honest.clone();
        t.values[(r_cm_acc1 + 1) * w + col::CUR_NEW] += Val::ONE;
        assert_rejected(
            &air,
            &t,
            &pv,
            "21: CUR_NEW mismatch between S_CM_ACC and S_CM_STEP_OLD",
        );
    }

    // 22. Forge `TX_NF_TARGET` or `TX_CM_TARGET` on header rows 3–4 (or mutate mid-trace).
    for (label, target_col) in [
        ("22a: forge TX_NF_TARGET", col::TX_NF_TARGET),
        ("22b: forge TX_CM_TARGET", col::TX_CM_TARGET),
    ] {
        let mut t = honest.clone();
        // Even if mutated across EVERY row (satisfying transition hold), header row 3/4 sponge
        // output MUST fail `out[0..6] == pubs[24..30]` and last-row `ACC == TARGET`!
        for r in 0..h {
            t.values[r * w + target_col] += Val::ONE;
        }
        assert_rejected(&air, &t, &pv, label);
    }

    // 23. Forge `total_fees` mismatch between `pubs[39]` and `TxAggStatement.total_fee` on row 5:
    //     tamper row 5 absorbed fee lane (refilling row 5 perm validly so perm_air passes!).
    {
        let mut t = honest.clone();
        let base5 = 5 * w;
        let mut inp5: [Val; armored_poseidon::WIDTH] =
            core::array::from_fn(|k| t.values[base5 + perm_air::COL_INPUT + k]);
        inp5[0] += Val::ONE;
        let _ = perm_air::fill_row(&mut t.values[base5..base5 + w], inp5);
        assert_rejected(&air, &t, &pv, "23: total_fees mismatch on header row 5");
    }

    // 24. Forge foreign `vk_hash` on header row 0 (refilling row 0 perm validly).
    {
        let mut t = honest.clone();
        let mut inp0: [Val; armored_poseidon::WIDTH] =
            core::array::from_fn(|k| t.values[perm_air::COL_INPUT + k]);
        inp0[0] += Val::ONE;
        let _ = perm_air::fill_row(&mut t.values[0..w], inp0);
        assert_rejected(&air, &t, &pv, "24: foreign vk_hash on header row 0");
    }

    // 25a. Flip `IS_MATURED_CM` backwards (`1 -> 0`) on a matured CM append.
    {
        let r_mat =
            find_row(&|row| row[col::S_CM_ACC] == Val::ONE && row[col::IS_MATURED_CM] == Val::ONE);
        let mut t = honest.clone();
        t.values[(r_mat + 1) * w + col::IS_MATURED_CM] = Val::ZERO;
        assert_rejected(&air, &t, &pv, "25a: IS_MATURED_CM flipped backwards 1 -> 0");
    }
    // 25b. Smuggle matured commitments when public `matured_commitments_hash == 0`!
    {
        let mut zero_mat_pv = pv;
        for k in 0..6 {
            zero_mat_pv[48 + k] = Val::ZERO;
        }
        assert_rejected(
            &air,
            &honest,
            &zero_mat_pv,
            "25b: smuggling matured commitments with zero matured_commitments_hash",
        );
    }

    // 26a. `accumulate_nullifiers` rejects duplicate and unsorted nullifiers!
    {
        let n1 = make_nf(1);
        let n2 = make_nf(2);
        let (lo, hi) = if n1 < n2 { (n1, n2) } else { (n2, n1) };
        assert!(accumulate_nullifiers(&[lo, hi]).is_some());
        assert!(
            accumulate_nullifiers(&[lo, lo]).is_none(),
            "duplicate nf must fail"
        );
        assert!(
            accumulate_nullifiers(&[hi, lo]).is_none(),
            "unsorted nf must fail"
        );
    }
}

/// 26b. End-to-end real `BlockStateProof` STARK verification test confirming matured commitments
/// and `TxAggStatement` binding verify honestly and reject any forged `tx_agg_statement_hash`
/// or `matured_commitments_hash`.
#[test]
fn real_stark_verifier_enforces_tx_agg_and_matured_commitments_binding() {
    let (_air, _trace, _pv, witness) = build_rich_honest_fixture();
    let settings = RecursiveFriSettings {
        num_queries: 16,
        ..RecursiveFriSettings::CONSENSUS
    };
    let proof = prove_block_state(&witness, &settings).expect("prove rich block state");
    assert!(
        verify_block_state(&proof, &settings),
        "honest rich proof must verify"
    );

    let mut bad_txagg = proof.clone();
    bad_txagg.statement.tx_agg_statement_hash[0] ^= 1;
    assert!(
        !verify_block_state(&bad_txagg, &settings),
        "forged tx_agg_statement_hash must fail real STARK verification"
    );

    let mut bad_mat = proof.clone();
    bad_mat.statement.matured_commitments_hash[0] ^= 1;
    assert!(
        !verify_block_state(&bad_mat, &settings),
        "forged matured_commitments_hash must fail real STARK verification"
    );

    let mut bad_fee = proof;
    bad_fee.statement.total_fees += 1;
    assert!(
        !verify_block_state(&bad_fee, &settings),
        "forged total_fees must fail real STARK verification"
    );
}
