//! Hardware & Succinct Block-State Benchmark on local hardware.
//!
//! Measures wall-clock proving/verifying latency, exact proof byte sizes,
//! and zero-grinding PQ proven Johnson-bound security bits (`>= 144` bits,
//! `REC_QUERY_POW_BITS = 0`) for:
//! 1. `BlockStateAir` smoke workload (`8` nullifiers + `3` commitments)
//! 2. `BlockStateAir` FULL 1-TPS block workload (`56` 2-in/2-out transfers = `112` nullifiers + `112` commitments)
//! 3. Multi-step `ChainProof` (`h = 1, 2, 3`) showing incremental block-state verification.

#![allow(clippy::expect_used, clippy::unwrap_used, clippy::panic)]

use std::time::Instant;

use armored_poseidon::sponge::DomainTag;
use mozaga_crypto::ap_hash_fields;
use mozaga_ledger::smt::{MemoryStore, insert_batch_with_witnesses, root as smt_root};
use mozaga_ledger::tree::CommitmentTree;
use mozaga_primitives::Nullifier;
use mozaga_zk_recursion::chain_air::{prove_chain_genesis, prove_chain_step, verify_chain_proof};
use mozaga_zk_recursion::config::{RecursiveFriSettings, Val};
use mozaga_zk_recursion::merge_air::{
    TxAggStatement, accumulate_commitments, accumulate_nullifiers, canonical_tx_agg_vk_hash,
};
use mozaga_zk_recursion::smt_air::{
    BlockStateProof, BlockStateStatement, BlockStateWitness, append_commitment_with_witness,
    block_state_proven_security_bits, prove_block_state, verify_block_state,
};
use p3_field::PrimeCharacteristicRing;

#[allow(clippy::too_many_arguments)]
fn prove_block_workload(
    smt: &mut MemoryStore,
    tree: &mut CommitmentTree,
    height: u64,
    prev_minted: u64,
    prev_treasury: u64,
    n_nullifiers: u64,
    n_commitments: u64,
    salt: u64,
    settings: &RecursiveFriSettings,
) -> (BlockStateProof, f64, f64) {
    let prev_nf = smt_root(smt).unwrap();
    let prev_cm = tree.root();
    let prev_tree_size = tree.size();

    let mut nfs: Vec<Nullifier> = (0..n_nullifiers)
        .map(|i| {
            ap_hash_fields(DomainTag::SMT_LEAF, &[Val::from_u64(salt + i)])[..24]
                .try_into()
                .unwrap()
        })
        .collect();
    nfs.sort();
    let wits = insert_batch_with_witnesses(smt, &nfs).unwrap();
    let next_nf = smt_root(smt).unwrap();

    let mut apps = Vec::with_capacity(n_commitments as usize);
    let mut cms = Vec::with_capacity(n_commitments as usize);
    for j in 0..n_commitments {
        let cm = ap_hash_fields(DomainTag::NOTE_CM, &[Val::from_u64(salt + 10_000 + j)]);
        cms.push(cm);
        apps.push(append_commitment_with_witness(tree, cm).unwrap());
    }

    let block_reward = 4_000_000_000u64;
    let total_fees = 25_000u64 * (n_nullifiers / 2).max(1);
    let treasury_share = (block_reward + total_fees) / 10;
    let coinbase_amount = block_reward + total_fees - treasury_share;

    let tx_agg = TxAggStatement {
        vk_hash: canonical_tx_agg_vk_hash(),
        tx_merkle_root: ap_hash_fields(DomainTag::TX_AGG, &[Val::from_u64(height)]),
        anchor_set_root: prev_cm,
        nullifiers_root: accumulate_nullifiers(&nfs).unwrap(),
        commitments_root: accumulate_commitments(&cms).unwrap(),
        total_fee: total_fees,
        tx_count: (n_nullifiers / 2).max(1),
    };

    let bst = BlockStateStatement {
        prev_nullifier_root: prev_nf,
        next_nullifier_root: next_nf,
        prev_commitment_root: prev_cm,
        next_commitment_root: tree.root(),
        tx_agg_statement_hash: tx_agg.digest_hash48().unwrap(),
        recent_roots_hash: ap_hash_fields(DomainTag::BLOCK_STATE, &[Val::from_u64(height)]),
        matured_commitments_hash: [0u8; 48],
        prev_tree_size,
        next_tree_size: tree.size(),
        height,
        total_fees,
        block_reward,
        treasury_share,
        treasury_claim: 0,
        prev_minted,
        next_minted: prev_minted + block_reward,
        prev_treasury_unclaimed: prev_treasury,
        next_treasury_unclaimed: prev_treasury + treasury_share,
        coinbase_amount,
    };
    let bw = BlockStateWitness {
        statement: bst,
        tx_agg_statement: tx_agg,
        smt_witnesses: wits,
        cm_appends: apps,
        matured_cm_appends: Vec::new(),
    };
    let t0 = Instant::now();
    let proof = prove_block_state(&bw, settings).expect("prove block state");
    let prove_ms = t0.elapsed().as_secs_f64() * 1000.0;
    let tv = Instant::now();
    assert!(verify_block_state(&proof, settings));
    let verify_ms = tv.elapsed().as_secs_f64() * 1000.0;
    (proof, prove_ms, verify_ms)
}

fn main() {
    let settings = RecursiveFriSettings::CONSENSUS;
    println!("=== Zero-Grinding PQ Armored Poseidon BlockStateAir & ChainProof Benchmark ===");
    println!(
        "Recursive FRI: log_blowup={}, num_queries={}, query_pow_bits={} (pure PQ queries)",
        settings.log_blowup, settings.num_queries, settings.query_pow_bits
    );

    // 1. Small smoke workload (8 nullifiers + 3 commitments) — continuity baseline
    {
        let mut smt = MemoryStore::default();
        let mut tree = CommitmentTree::new();
        let (proof, prove_ms, verify_ms) =
            prove_block_workload(&mut smt, &mut tree, 1, 0, 0, 8, 3, 500, &settings);
        println!(
            "BlockStateAir (smoke 8 nf / 3 cm)     | log_h={:>2} | proven={} bits | size={:>7} B | prove={:>8.1} ms | verify={:>6.2} ms",
            proof.log_height,
            block_state_proven_security_bits(proof.log_height, &settings),
            proof.proof_bytes.len(),
            prove_ms,
            verify_ms
        );
    }

    // 2. Full 1-TPS 56-transaction block workload (112 nullifiers + 112 commitments)
    let mut smt_full = MemoryStore::default();
    let mut tree_full = CommitmentTree::new();
    let (full_proof, full_prove_ms, full_verify_ms) = prove_block_workload(
        &mut smt_full,
        &mut tree_full,
        1,
        0,
        0,
        112,
        112,
        100_000,
        &settings,
    );
    println!(
        "BlockStateAir (FULL 56-tx 112/112)    | log_h={:>2} | proven={} bits | size={:>7} B | prove={:>8.1} ms | verify={:>6.2} ms",
        full_proof.log_height,
        block_state_proven_security_bits(full_proof.log_height, &settings),
        full_proof.proof_bytes.len(),
        full_prove_ms,
        full_verify_ms
    );

    // 3. Multi-step ChainProof (h = 1, 2, 3) over consecutive blocks
    let genesis_hash = ap_hash_fields(DomainTag::HEADER_ID, &[Val::from_u64(0)]);
    let mut chain = prove_chain_genesis(genesis_hash).expect("genesis");
    let hdr_1 = ap_hash_fields(DomainTag::HEADER_ID, &[Val::from_u64(1)]);
    chain = prove_chain_step(&chain, &full_proof, hdr_1, 1000, &settings).expect("step 1");
    let tv = Instant::now();
    assert!(verify_chain_proof(&chain, &settings));
    let v1_ms = tv.elapsed().as_secs_f64() * 1000.0;
    println!(
        "ChainProof (h=1, after full 56-tx)    | steps={} | encoded={:>7} B | verify={:>6.2} ms",
        chain.steps.len(),
        chain.encode().len(),
        v1_ms
    );

    for h in 2u64..=3 {
        let (step_proof, sp_prove_ms, sp_verify_ms) = prove_block_workload(
            &mut smt_full,
            &mut tree_full,
            h,
            chain.statement.minted,
            chain.statement.treasury_unclaimed,
            112,
            112,
            100_000 * h,
            &settings,
        );
        let hdr = ap_hash_fields(DomainTag::HEADER_ID, &[Val::from_u64(h)]);
        chain = prove_chain_step(&chain, &step_proof, hdr, 1000, &settings).expect("chain step");
        let tv = Instant::now();
        assert!(verify_chain_proof(&chain, &settings));
        let vh_ms = tv.elapsed().as_secs_f64() * 1000.0;
        println!(
            "ChainProof (h={h}, full 56-tx step)    | steps={} | step_prove={:>8.1} ms | step_verify={:>6.2} ms | encoded={:>7} B | chain_verify={:>6.2} ms",
            chain.steps.len(),
            sp_prove_ms,
            sp_verify_ms,
            chain.encode().len(),
            vh_ms
        );
    }
}
