//! Succinct State Proofs & Verified Aggregation over Armored Poseidon
//! (`>= 144` proven Johnson-bound soundness bits):
//!
//! - [`smt_air::BlockStateAir`]: Deterministic-FSM Plonky3 STARK proving compressed
//!   Nullifier SMT sorted non-membership + batch insertion, depth-32 `CommitmentTree`
//!   sequential appends, 60-bit monetary conservation, and exact 10% treasury split
//!   (eliminating the 24 GB/yr Nullifier SMT on stateless nodes).
//! - [`merge_air::TxAggProof`]: Proof-carrying transaction subtree aggregation
//!   verifying real `HidingFriPcs` `SpendProof`s and committing all 4 Armored
//!   Poseidon Merkle roots.
//! - [`chain_air::ChainProof`]: Header-anchored state chain proof verifying
//!   contiguous `BlockStateProof` STARKs, carry-checked 128-bit cumulative PoW work,
//!   and consensus header hash linkage.

pub mod chain_air;
pub mod config;
pub mod ext5;
pub mod fri_verifier;
pub mod merge_air;
pub mod smt_air;
#[cfg(test)]
mod soundness;

pub use chain_air::{
    ChainProof, ChainProofStep, ChainStateStatement, MAX_CHAIN_PROOF_STEPS,
    NUM_CHAIN_PUBLIC_VALUES, build_chain_proof_window, canonical_chain_vk_hash,
    chain_tip_link_hash, empty_commitment_root, prove_chain_genesis, prove_chain_step,
    verify_chain_proof, verify_chain_proof_from_anchor,
};
pub use config::{
    Challenge, RECURSIVE_TARGET_SECURITY_BITS, RecursiveConfig, RecursiveFriSettings,
    RecursiveProof, Val, proven_recursive_bits, recursive_config,
};
pub use merge_air::{
    MAX_AGG_LEAVES, TxAggProof, TxAggStatement, VerifiedTxLeaf, accumulate_commitments,
    accumulate_nullifiers, canonical_tx_agg_vk_hash, combine_hash48, fold_leaf_statements,
    verify_tx_agg,
};
pub use smt_air::{
    BlockStateAir, BlockStateProof, BlockStateStatement, BlockStateWitness, CmAppendWitness,
    MAX_STATE_LOG_HEIGHT, MIN_STATE_LOG_HEIGHT, NUM_STATE_PUBLIC_VALUES,
    append_commitment_with_witness, block_state_meets_recursive_target,
    block_state_proven_security_bits, build_block_state_trace, prove_block_state,
    verify_block_state,
};

#[cfg(test)]
mod tests {
    use super::*;
    use armored_poseidon::sponge::DomainTag;
    use mozaga_crypto::ap_hash_fields;
    use mozaga_ledger::smt::{MemoryStore, insert_batch_with_witnesses, root as smt_root};
    use mozaga_ledger::tree::CommitmentTree;
    use mozaga_primitives::{Hash48, Nullifier};
    use p3_air::check_all_constraints;
    use p3_field::PrimeCharacteristicRing;
    use p3_matrix::Matrix;

    fn make_nf(seed: u64) -> Nullifier {
        let h = ap_hash_fields(DomainTag::SMT_LEAF, &[Val::from_u64(seed)]);
        h[..24].try_into().expect("24 bytes")
    }

    #[test]
    fn block_state_air_meets_144_bit_proven_soundness() {
        for log_h in [6usize, 8, 10, 12] {
            let bits = block_state_proven_security_bits(log_h, &RecursiveFriSettings::CONSENSUS);
            assert!(
                bits >= RECURSIVE_TARGET_SECURITY_BITS,
                "BlockStateAir log_height={log_h} proven bits {bits} < {RECURSIVE_TARGET_SECURITY_BITS}"
            );
        }
    }

    #[test]
    fn block_state_air_empty_block_prove_verify_and_treasury_split_enforced() {
        let smt = MemoryStore::default();
        let tree = CommitmentTree::new();
        let nf_root = smt_root(&smt).expect("smt root");
        let cm_root = tree.root();
        let tx_agg_stmt = TxAggStatement::empty();
        let tx_agg_hash = tx_agg_stmt.digest_hash48().expect("empty agg");
        let recent_roots_hash = ap_hash_fields(DomainTag::BLOCK_STATE, &[Val::from_u64(0)]);

        // Reward = 4_000_000_007 (non-zero remainder 7 mod 10!) -> share = 400_000_000, coinbase = 3_600_000_007
        let st = BlockStateStatement {
            prev_nullifier_root: nf_root,
            next_nullifier_root: nf_root,
            prev_commitment_root: cm_root,
            next_commitment_root: cm_root,
            tx_agg_statement_hash: tx_agg_hash,
            recent_roots_hash,
            matured_commitments_hash: [0u8; 48],
            prev_tree_size: 0,
            next_tree_size: 0,
            height: 1,
            total_fees: 0,
            block_reward: 4_000_000_007,
            treasury_share: 400_000_000,
            treasury_claim: 0,
            prev_minted: 0,
            next_minted: 4_000_000_007,
            prev_treasury_unclaimed: 0,
            next_treasury_unclaimed: 400_000_000,
            coinbase_amount: 3_600_000_007,
        };
        let witness = BlockStateWitness {
            statement: st.clone(),
            tx_agg_statement: tx_agg_stmt,
            smt_witnesses: Vec::new(),
            cm_appends: Vec::new(),
            matured_cm_appends: Vec::new(),
        };
        let (trace, log_h) = build_block_state_trace(&witness).expect("empty trace");
        let pv = st.to_public_values().expect("pv");
        let air = BlockStateAir::new(log_h);
        assert!(check_all_constraints(&air, &trace, &pv, Some(smt_air::MAX_DEGREE)).is_ok());

        let proof = prove_block_state(&witness, &RecursiveFriSettings::CONSENSUS).expect("prove");
        assert!(verify_block_state(&proof, &RecursiveFriSettings::CONSENSUS));

        // Canonical round-trip encode/decode
        let enc = proof.encode();
        let dec = BlockStateProof::decode(&enc, 8 << 20).expect("decode");
        assert_eq!(dec, proof);
        assert!(verify_block_state(&dec, &RecursiveFriSettings::CONSENSUS));

        // Adversarial: violate 10% treasury split by +1 (while keeping coinbase + share == reward + fees!)
        let mut bad_split_pv = pv;
        bad_split_pv[41] = Val::from_u64(400_000_001);
        bad_split_pv[46] = Val::from_u64(400_000_001);
        bad_split_pv[47] = Val::from_u64(3_600_000_006);
        assert!(!check_all_constraints(&air, &trace, &bad_split_pv, Some(1)).is_ok());

        // Adversarial: non-canonical proof bytes (trailing zero byte) rejected!
        let mut non_canon = proof.clone();
        non_canon.proof_bytes.push(0);
        assert!(!verify_block_state(
            &non_canon,
            &RecursiveFriSettings::CONSENSUS
        ));

        // Adversarial: tampered trace_commit rejected!
        let mut bad_tc = proof.clone();
        bad_tc.trace_commit[0] += Val::ONE;
        assert!(!verify_block_state(
            &bad_tc,
            &RecursiveFriSettings::CONSENSUS
        ));
    }

    #[test]
    fn block_state_air_smt_cm_prove_verify_and_adversarial_forgeries() {
        let mut smt = MemoryStore::default();
        let mut tree = CommitmentTree::new();

        // Pre-populate SMT with 32 existing nullifiers to trigger deep branches & leaf splits.
        let mut init_nfs: Vec<Nullifier> = (0u64..32).map(|i| make_nf(1000 + i)).collect();
        init_nfs.sort();
        let _ = insert_batch_with_witnesses(&mut smt, &init_nfs).expect("init smt");

        let prev_nf_root = smt_root(&smt).expect("prev smt root");
        let prev_cm_root = tree.root();
        let prev_tree_size = tree.size();

        let mut batch_nfs: Vec<Nullifier> = (0u64..8).map(|i| make_nf(5000 + i)).collect();
        batch_nfs.sort();
        let smt_witnesses = insert_batch_with_witnesses(&mut smt, &batch_nfs).expect("batch smt");
        let next_nf_root = smt_root(&smt).expect("next smt root");

        let mut cm_appends = Vec::new();
        let mut tx_cms = Vec::new();
        for j in 0u64..3 {
            let cm = ap_hash_fields(DomainTag::NOTE_CM, &[Val::from_u64(900 + j)]);
            tx_cms.push(cm);
            cm_appends.push(append_commitment_with_witness(&mut tree, cm).expect("cm append"));
        }

        let tx_agg_stmt = TxAggStatement {
            vk_hash: canonical_tx_agg_vk_hash(),
            tx_merkle_root: ap_hash_fields(DomainTag::TX_AGG, &[Val::from_u64(42)]),
            anchor_set_root: prev_cm_root,
            nullifiers_root: accumulate_nullifiers(&batch_nfs).expect("nf acc"),
            commitments_root: accumulate_commitments(&tx_cms).expect("cm acc"),
            total_fee: 50_000,
            tx_count: 3,
        };
        let tx_agg_hash = tx_agg_stmt.digest_hash48().expect("tx_agg digest");
        let recent_roots_hash = ap_hash_fields(DomainTag::BLOCK_STATE, &[Val::from_u64(1)]);
        let st = BlockStateStatement {
            prev_nullifier_root: prev_nf_root,
            next_nullifier_root: next_nf_root,
            prev_commitment_root: prev_cm_root,
            next_commitment_root: tree.root(),
            tx_agg_statement_hash: tx_agg_hash,
            recent_roots_hash,
            matured_commitments_hash: [0u8; 48],
            prev_tree_size,
            next_tree_size: tree.size(),
            height: 1,
            total_fees: 50_000,
            block_reward: 4_000_000_000,
            treasury_share: 400_005_000,
            treasury_claim: 0,
            prev_minted: 0,
            next_minted: 4_000_000_000,
            prev_treasury_unclaimed: 0,
            next_treasury_unclaimed: 400_005_000,
            coinbase_amount: 3_600_045_000,
        };
        let witness = BlockStateWitness {
            statement: st.clone(),
            tx_agg_statement: tx_agg_stmt,
            smt_witnesses: smt_witnesses.clone(),
            cm_appends,
            matured_cm_appends: Vec::new(),
        };

        let (trace, log_h) = build_block_state_trace(&witness).expect("build block state trace");
        let pv = st.to_public_values().expect("pv");
        let air = BlockStateAir::new(log_h);
        let report = check_all_constraints(&air, &trace, &pv, Some(smt_air::MAX_DEGREE));
        assert!(
            report.is_ok(),
            "honest deterministic-FSM BlockStateAir trace failed constraints: {report:?}"
        );

        let w = trace.width();

        // Forgery regressions: unconstrained FSM selectors must be rejected.
        // Forgery 1: Flip DO_UPD_SMT on an S_IDLE row to forge SMT_ROOT.
        let mut f1 = trace.values.clone();
        f1[11 * w + smt_air::col::DO_UPD_SMT] = Val::ONE;
        assert!(
            !check_all_constraints(
                &air,
                &p3_matrix::dense::RowMajorMatrix::new(f1, w),
                &pv,
                Some(1)
            )
            .is_ok(),
            "forged DO_UPD_SMT on S_IDLE must fail"
        );

        // Forgery 2: Flip DO_UPD_CM on an S_IDLE row to forge CM_ROOT.
        let mut f2 = trace.values.clone();
        f2[11 * w + smt_air::col::DO_UPD_CM] = Val::ONE;
        assert!(
            !check_all_constraints(
                &air,
                &p3_matrix::dense::RowMajorMatrix::new(f2, w),
                &pv,
                Some(1)
            )
            .is_ok(),
            "forged DO_UPD_CM on S_IDLE must fail"
        );

        // Forgery 3: Tamper SIB on an S_SMT_STEP_NEW row (mismatched OLD vs NEW sibling path!).
        let smt_new_row = (0..trace.height())
            .find(|&r| trace.values[r * w + smt_air::col::SMT_NEW_P0] == Val::ONE)
            .expect("at least one S_SMT_STEP_NEW row");
        let mut f3 = trace.values.clone();
        f3[smt_new_row * w + smt_air::col::SIB] += Val::ONE;
        assert!(
            !check_all_constraints(
                &air,
                &p3_matrix::dense::RowMajorMatrix::new(f3, w),
                &pv,
                Some(1)
            )
            .is_ok(),
            "OLD vs NEW SMT sibling mismatch must fail"
        );

        // Forgery 4: Tamper DIR on an S_SMT_STEP_OLD row (wrong key_bit!).
        let smt_old_row = (0..trace.height())
            .find(|&r| trace.values[r * w + smt_air::col::SMT_OLD_P0] == Val::ONE)
            .expect("at least one S_SMT_STEP_OLD row");
        let mut f4 = trace.values.clone();
        f4[smt_old_row * w + smt_air::col::DIR] =
            Val::ONE - f4[smt_old_row * w + smt_air::col::DIR];
        assert!(
            !check_all_constraints(
                &air,
                &p3_matrix::dense::RowMajorMatrix::new(f4, w),
                &pv,
                Some(1)
            )
            .is_ok(),
            "wrong key_bit DIR on SMT step must fail"
        );

        // Forgery 5: Tamper SIB on a right-empty S_CM_STEP_OLD row (wrong EMPTY_SUBTREE!).
        let cm_empty_sib_row = (0..trace.height())
            .find(|&r| {
                trace.values[r * w + smt_air::col::CM_OLD_P0] == Val::ONE
                    && trace.values[r * w + smt_air::col::DIR] == Val::ZERO
            })
            .expect("at least one right-empty CM_OLD_P0 row");
        let mut f5 = trace.values.clone();
        f5[cm_empty_sib_row * w + smt_air::col::SIB] += Val::ONE;
        assert!(
            !check_all_constraints(
                &air,
                &p3_matrix::dense::RowMajorMatrix::new(f5, w),
                &pv,
                Some(1)
            )
            .is_ok(),
            "forged EMPTY_SUBTREE sibling on CM append must fail"
        );

        // Forgery 6: Tamper SORT_DELTA on a sorted S_SMT_LEAF row.
        let sort_row = (0..trace.height())
            .find(|&r| trace.values[r * w + smt_air::col::DO_SORT] == Val::ONE)
            .expect("at least one DO_SORT row");
        let mut f6 = trace.values.clone();
        f6[sort_row * w + smt_air::col::SORT_DELTA] += Val::ONE;
        assert!(
            !check_all_constraints(
                &air,
                &p3_matrix::dense::RowMajorMatrix::new(f6, w),
                &pv,
                Some(1)
            )
            .is_ok(),
            "tampered SORT_DELTA must fail"
        );

        // Full 144-bit STARK prove & verify!
        let proof = prove_block_state(&witness, &RecursiveFriSettings::CONSENSUS)
            .expect("prove block state");
        assert!(verify_block_state(&proof, &RecursiveFriSettings::CONSENSUS));

        // Tampered public values rejected by full STARK verifier:
        for mutate in [
            |p: &mut BlockStateProof| p.statement.next_nullifier_root[0] ^= 1,
            |p: &mut BlockStateProof| p.statement.next_commitment_root[0] ^= 1,
            |p: &mut BlockStateProof| p.statement.next_minted += 1,
            |p: &mut BlockStateProof| p.statement.tx_agg_statement_hash[0] ^= 1,
            |p: &mut BlockStateProof| p.statement.recent_roots_hash[0] ^= 1,
            |p: &mut BlockStateProof| p.statement.height += 1,
        ] {
            let mut bad = proof.clone();
            mutate(&mut bad);
            assert!(!verify_block_state(&bad, &RecursiveFriSettings::CONSENSUS));
        }

        // Duplicate nullifier rejected eagerly:
        let mut dup_w = witness.clone();
        dup_w.smt_witnesses.push(smt_witnesses[0].clone());
        assert!(build_block_state_trace(&dup_w).is_err());

        // Differential fuzzing across 12 multi-tx blocks (including splits + appends)!
        for blk in 0u64..12 {
            let prev_nf = smt_root(&smt).expect("prev smt");
            let prev_cm = tree.root();
            let prev_sz = tree.size();
            let mut nfs: Vec<Nullifier> =
                (0u64..6).map(|k| make_nf(100_000 + blk * 31 + k)).collect();
            nfs.sort();
            let wits = insert_batch_with_witnesses(&mut smt, &nfs).expect("fuzz insert");
            let next_nf = smt_root(&smt).expect("next smt");
            let cm = ap_hash_fields(DomainTag::NOTE_CM, &[Val::from_u64(200_000 + blk)]);
            let app = append_commitment_with_witness(&mut tree, cm).expect("fuzz cm");
            let fuzz_agg = TxAggStatement {
                vk_hash: canonical_tx_agg_vk_hash(),
                tx_merkle_root: ap_hash_fields(DomainTag::TX_AGG, &[Val::from_u64(100 + blk)]),
                anchor_set_root: prev_cm,
                nullifiers_root: accumulate_nullifiers(&nfs).expect("fuzz nf acc"),
                commitments_root: accumulate_commitments(&[cm]).expect("fuzz cm acc"),
                total_fee: 1003,
                tx_count: 1,
            };
            let fuzz_agg_hash = fuzz_agg.digest_hash48().expect("fuzz agg digest");
            let bst = BlockStateStatement {
                prev_nullifier_root: prev_nf,
                next_nullifier_root: next_nf,
                prev_commitment_root: prev_cm,
                next_commitment_root: tree.root(),
                tx_agg_statement_hash: fuzz_agg_hash,
                recent_roots_hash,
                matured_commitments_hash: [0u8; 48],
                prev_tree_size: prev_sz,
                next_tree_size: tree.size(),
                height: blk + 2,
                total_fees: 1003,
                block_reward: 4_000_000_000,
                treasury_share: 400_000_100,
                treasury_claim: 0,
                prev_minted: (blk + 1) * 4_000_000_000,
                next_minted: (blk + 2) * 4_000_000_000,
                prev_treasury_unclaimed: 0,
                next_treasury_unclaimed: 400_000_100,
                coinbase_amount: 3_600_000_903,
            };
            let bw = BlockStateWitness {
                statement: bst.clone(),
                tx_agg_statement: fuzz_agg,
                smt_witnesses: wits,
                cm_appends: vec![app],
                matured_cm_appends: Vec::new(),
            };
            let (tr, lh) = build_block_state_trace(&bw).expect("fuzz trace");
            let fpv = bst.to_public_values().expect("fuzz pv");
            assert!(
                check_all_constraints(
                    &BlockStateAir::new(lh),
                    &tr,
                    &fpv,
                    Some(smt_air::MAX_DEGREE)
                )
                .is_ok(),
                "fuzz block {blk} failed AIR constraints"
            );
        }
    }

    #[test]
    fn tx_agg_proof_verifies_real_spend_proofs_and_rejects_forgeries() {
        use mozaga_ledger::tree::Witness as TreeWitness;
        use mozaga_primitives::note::{derive_ak, derive_pk, note_commitment, note_inner};
        use mozaga_zk::{InputWitness, OutputWitness, StarkVerifier, prove_transfer};

        let verifier = StarkVerifier::new();

        let make_real_leaf = |seed: u64, fee: u64| -> VerifiedTxLeaf {
            let mut tree = CommitmentTree::new();
            let mut ask = [0u8; 32];
            ask[..8].copy_from_slice(&seed.to_le_bytes());
            let mut nk = [0u8; 32];
            nk[..8].copy_from_slice(&(seed + 99).to_le_bytes());
            let ak = derive_ak(&ask);
            let pk = derive_pk(&ak, &nk);
            let mut r_in = [0u8; 32];
            r_in[..8].copy_from_slice(&(seed + 1).to_le_bytes());
            let mut nf_seed = [0u8; 24];
            nf_seed[..8].copy_from_slice(&(seed + 2).to_le_bytes());
            let value = 1_000_000u64;
            let cm_in = note_commitment(&note_inner(&pk, &r_in), value, &nf_seed, 0);
            let wit = TreeWitness::for_next_leaf(&tree, cm_in);
            tree.append(cm_in).expect("append");
            let path = wit.path();

            let mut r_out = [0u8; 32];
            r_out[..8].copy_from_slice(&(seed + 3).to_le_bytes());
            let binding = ap_hash_fields(DomainTag::TX_AGG, &[Val::from_u64(seed + 4)]);
            let txid = ap_hash_fields(DomainTag::TX_AGG, &[Val::from_u64(seed + 5)]);

            let inputs = [InputWitness {
                ask,
                nk,
                r: r_in,
                value,
                seed: nf_seed,
                index: 0,
                path,
            }];
            let outputs = [OutputWitness {
                pk,
                r: r_out,
                value: value - fee,
            }];
            let (stmt, proof_bytes) = prove_transfer(&inputs, &outputs, binding).expect("prove");
            VerifiedTxLeaf::verify_and_new(&verifier, txid, stmt, proof_bytes)
                .expect("verified leaf")
        };

        let leaf1 = make_real_leaf(10, 12_000);
        let leaf2 = make_real_leaf(20, 34_000);
        let agg1 = TxAggProof::build(&verifier, vec![leaf1]).expect("agg1");
        let agg2 = TxAggProof::build(&verifier, vec![leaf2]).expect("agg2");
        let merged = TxAggProof::merge(&verifier, &agg1, &agg2).expect("merge");
        assert_eq!(merged.statement.total_fee, 46_000);
        assert_eq!(merged.statement.tx_count, 2);
        assert!(verify_tx_agg(&merged, &verifier));

        // Canonical encode / decode round-trip
        let enc = merged.encode();
        let dec = TxAggProof::decode(&enc).expect("decode TxAggProof");
        assert_eq!(dec, merged);
        assert!(verify_tx_agg(&dec, &verifier));

        // Adversarial 1: Tampered total_fee rejected!
        let mut bad_fee = merged.clone();
        bad_fee.statement.total_fee += 1;
        assert!(!verify_tx_agg(&bad_fee, &verifier));

        // Adversarial 2: Foreign VK hash rejected!
        let mut bad_vk = merged.clone();
        bad_vk.statement.vk_hash[0] ^= 1;
        assert!(!verify_tx_agg(&bad_vk, &verifier));

        // Adversarial 3: Forged / corrupted leaf SpendProof rejected!
        let mut bad_leaf = merged.clone();
        bad_leaf.leaves[0].spend_proof_bytes[16] ^= 1;
        assert!(!verify_tx_agg(&bad_leaf, &verifier));
    }

    #[test]
    fn chain_proof_end_to_end_incremental_sync_and_adversarial_rejections() {
        let genesis_hash = ap_hash_fields(DomainTag::HEADER_ID, &[Val::from_u64(0)]);
        let settings = RecursiveFriSettings::CONSENSUS;

        let proof_0 = prove_chain_genesis(genesis_hash).expect("genesis");
        assert!(verify_chain_proof(&proof_0, &settings));
        assert_eq!(proof_0.statement.height, 0);

        let mut smt = MemoryStore::default();
        let mut tree = CommitmentTree::new();
        let mut curr_chain = proof_0.clone();

        for h in 1u64..=2 {
            let prev_nf = smt_root(&smt).expect("prev smt");
            let prev_cm = tree.root();
            let prev_sz = tree.size();

            let mut nfs: Vec<Nullifier> = (0u64..3).map(|k| make_nf(7000 + h * 10 + k)).collect();
            nfs.sort();
            let wits = insert_batch_with_witnesses(&mut smt, &nfs).expect("insert smt");
            let next_nf = smt_root(&smt).expect("next smt");

            let cm = ap_hash_fields(DomainTag::NOTE_CM, &[Val::from_u64(8000 + h)]);
            let app = append_commitment_with_witness(&mut tree, cm).expect("cm append");

            let step_agg = TxAggStatement {
                vk_hash: canonical_tx_agg_vk_hash(),
                tx_merkle_root: ap_hash_fields(DomainTag::TX_AGG, &[Val::from_u64(h)]),
                anchor_set_root: prev_cm,
                nullifiers_root: accumulate_nullifiers(&nfs).expect("nf acc"),
                commitments_root: accumulate_commitments(&[cm]).expect("cm acc"),
                total_fee: 2_000,
                tx_count: 1,
            };
            let tx_agg_hash = step_agg.digest_hash48().expect("step agg digest");
            let recent_roots_hash = ap_hash_fields(DomainTag::BLOCK_STATE, &[Val::from_u64(h)]);
            let hdr_hash: Hash48 = ap_hash_fields(DomainTag::HEADER_ID, &[Val::from_u64(h)]);

            let bst = BlockStateStatement {
                prev_nullifier_root: prev_nf,
                next_nullifier_root: next_nf,
                prev_commitment_root: prev_cm,
                next_commitment_root: tree.root(),
                tx_agg_statement_hash: tx_agg_hash,
                recent_roots_hash,
                matured_commitments_hash: [0u8; 48],
                prev_tree_size: prev_sz,
                next_tree_size: tree.size(),
                height: h,
                total_fees: 2_000,
                block_reward: 4_000_000_000,
                treasury_share: 400_000_200,
                treasury_claim: 0,
                prev_minted: (h - 1) * 4_000_000_000,
                next_minted: h * 4_000_000_000,
                prev_treasury_unclaimed: (h - 1) * 400_000_200,
                next_treasury_unclaimed: h * 400_000_200,
                coinbase_amount: 3_600_001_800,
            };
            let bw = BlockStateWitness {
                statement: bst,
                tx_agg_statement: step_agg,
                smt_witnesses: wits,
                cm_appends: vec![app],
                matured_cm_appends: Vec::new(),
            };
            let blk_proof = prove_block_state(&bw, &settings).expect("prove block state");

            // Test 128-bit work carry across `u64::MAX` on block 2!
            let work_delta = if h == 1 { u64::MAX - 5 } else { 10 };
            curr_chain = prove_chain_step(&curr_chain, &blk_proof, hdr_hash, work_delta, &settings)
                .expect("prove chain step");
            assert!(verify_chain_proof(&curr_chain, &settings));
        }
        assert_eq!(curr_chain.statement.total_work_hi, 1);
        assert_eq!(curr_chain.statement.total_work_lo, 4);

        // Canonical encode / decode round-trip!
        let enc = curr_chain.encode();
        let dec = ChainProof::decode(&enc).expect("decode ChainProof");
        assert_eq!(dec, curr_chain);
        assert!(verify_chain_proof(&dec, &settings));

        // Incremental stateless sync from height 1 -> height 2!
        let step1_stmt = proof_0
            .statement
            .advance(
                &curr_chain.steps[0].block_state_proof.statement,
                curr_chain.steps[0].block_header_hash,
                curr_chain.steps[0].block_work_lo,
            )
            .expect("step1 stmt");
        let inc = build_chain_proof_window(
            step1_stmt.clone(),
            vec![curr_chain.steps[1].clone()],
            &settings,
        )
        .expect("incremental window");
        assert!(verify_chain_proof_from_anchor(&inc, &step1_stmt, &settings));
        assert!(!verify_chain_proof(&inc, &settings)); // Not genesis-anchored!

        // Adversarial rejections:
        let mut fake_gen = proof_0.clone();
        fake_gen.statement.height = 1;
        assert!(!verify_chain_proof(&fake_gen, &settings));

        let mut bad_vk = curr_chain.clone();
        bad_vk.statement.vk_chain_hash[0] ^= 1;
        assert!(!verify_chain_proof(&bad_vk, &settings));

        let mut bad_nf = curr_chain.clone();
        bad_nf.statement.nullifier_root[0] ^= 1;
        assert!(!verify_chain_proof(&bad_nf, &settings));

        let mut bad_hdr = curr_chain.clone();
        bad_hdr.steps[0].block_header_hash[0] ^= 1;
        assert!(!verify_chain_proof(&bad_hdr, &settings));

        let mut bad_stark = curr_chain.clone();
        bad_stark.steps[1].block_state_proof.proof_bytes[32] ^= 1;
        assert!(!verify_chain_proof(&bad_stark, &settings));
    }
}
