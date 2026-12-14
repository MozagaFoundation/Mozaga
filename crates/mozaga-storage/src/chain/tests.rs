use super::*;
use crate::{EvidenceOutcome, EvidenceScreen, MAX_EVIDENCE};
use mozaga_consensus::ConsensusError;
use mozaga_consensus::header::{expected_difficulty, expected_total_work};
use mozaga_ledger::state::{AcceptAllProofs, genesis_tx_root};
use mozaga_ledger::tree::{DEPTH, empty_root};
use mozaga_primitives::constants::{HEADER_VERSION, MCE_CT_BYTES, MLKEM_CT_BYTES, NOTE_AEAD_BYTES};
use mozaga_primitives::{Coinbase, NoteKem, Output, merkle_root};
use mozaga_zaga::{NeverCancel, NonceRange, difficulty_to_target};
use num_traits::Zero;

fn output(cm: Hash48) -> Output {
    Output {
        cm,
        aead: vec![0; NOTE_AEAD_BYTES],
    }
}

fn kem() -> NoteKem {
    NoteKem {
        view_tag: 0,
        mlkem_ct: vec![0; MLKEM_CT_BYTES],
        mce_ct: vec![0; MCE_CT_BYTES],
    }
}

fn h(tag: u8, i: u64) -> Hash48 {
    let mut x = [tag; 48];
    x[..8].copy_from_slice(&i.to_le_bytes());
    x
}

fn nf(tag: u8, i: u64) -> Nullifier {
    let mut x = [tag; 24];
    x[..8].copy_from_slice(&i.to_le_bytes());
    x
}

fn genesis(params: &ChainParams) -> Header {
    Header {
        version: HEADER_VERSION,
        height: 0,
        parent: ZERO_HASH,
        timestamp: 1_700_000_000,
        difficulty: params.initial_difficulty.clone(),
        total_work: num_bigint::BigUint::zero(),
        tx_root: genesis_tx_root(),
        commitment_root: empty_root(DEPTH),
        nullifier_root: ZERO_HASH,
        block_weight: 0,
        nonce: 0,
    }
}

/// Mines a child of the tip, `dt` seconds after it, with any treasury claim
/// that is due.
fn mine_on_tip(db: &ChainDb, txs: Vec<Transaction>, dt: u64, tag: u8) -> Block {
    let claim = db.state().claimable(db.params());
    mine_claiming(db, txs, dt, tag, claim)
}

fn mine_claiming(
    db: &ChainDb,
    txs: Vec<Transaction>,
    dt: u64,
    tag: u8,
    treasury_claim: u64,
) -> Block {
    let state = db.state();
    let parent = &state.tip;
    let height = parent.height + 1;
    let timestamp = parent.timestamp + dt;
    let difficulty = expected_difficulty(parent, timestamp, db.params()).unwrap();
    let total_work = expected_total_work(parent, &difficulty).unwrap();
    let (cr, nr) = db.template_roots(&txs).unwrap();
    let fees: u64 = txs.iter().map(|t| t.fee).sum();
    let mut block = Block {
        header: Header {
            version: HEADER_VERSION,
            height,
            parent: state.tip_hash,
            timestamp,
            difficulty,
            total_work,
            tx_root: ZERO_HASH,
            commitment_root: cr,
            nullifier_root: nr,
            block_weight: 0,
            nonce: 0,
        },
        coinbase: Coinbase {
            height,
            amount: 0,
            kem: kem(),
            output: output(ZERO_HASH),
            inner: h(tag, height),
            treasury_claim,
        },
        txs,
    };
    let weight = block.weight();
    block.coinbase.amount = state.coinbase_amount(db.params(), fees).unwrap().miner;
    block.coinbase.output.cm = block.coinbase.expected_cm(db.params().chain_id);
    block.header.block_weight = weight;
    block.header.tx_root = merkle_root(&block.txids());
    let engine = db.engine_for(&block.header.parent, height).unwrap();
    let target = difficulty_to_target(&block.header.difficulty).unwrap();
    let found = engine
        .mine(
            &block.header.mining_blob(),
            &target,
            NonceRange {
                start: 0,
                count: 1 << 24,
            },
            &NeverCancel,
        )
        .unwrap();
    block.header.nonce = found.nonce;
    block
}

fn spend(anchor: Hash48, nf: Nullifier, out: Hash48) -> Transaction {
    Transaction {
        anchor,
        nullifiers: vec![nf],
        kem: kem(),
        outputs: vec![output(out)],
        fee: 3,
        proof: vec![2; 40],
    }
}

fn accept(db: &mut ChainDb, b: &Block) -> Result<AcceptOutcome, StorageError> {
    db.accept_block(b, b.header.timestamp, &AcceptAllProofs)
}

#[test]
fn extend_reorg_and_reopen() {
    let params = ChainParams::devnet();
    let g = genesis(&params);
    let path =
        std::env::temp_dir().join(format!("mozaga-storage-test-{}.redb", std::process::id()));
    let _ = std::fs::remove_file(&path);
    let mut db = ChainDb::open(&path, params.clone(), &g).unwrap();

    // Chain A: three blocks; the second spends X.
    let a1 = mine_on_tip(&db, vec![], 60, 0xa1);
    assert!(matches!(
        accept(&mut db, &a1).unwrap(),
        AcceptOutcome::Connected { .. }
    ));
    let anchor = db.state().tree.root();
    let x = nf(0x77, 1);
    let a2 = mine_on_tip(&db, vec![spend(anchor, x, h(0x55, 1))], 60, 0xa1);
    accept(&mut db, &a2).unwrap();
    let a3 = mine_on_tip(&db, vec![], 60, 0xa1);
    accept(&mut db, &a3).unwrap();
    assert!(db.is_spent(&x).unwrap());
    assert!(matches!(
        accept(&mut db, &a3).unwrap(),
        AcceptOutcome::AlreadyKnown
    ));
    let state_a = db.state().clone();

    // Branch B from genesis: faster blocks (more work), doesn't spend X.
    let mut fork = ChainDb::open_in_memory(params.clone(), &g).unwrap();
    let mut branch = Vec::new();
    for _ in 0..4 {
        let b = mine_on_tip(&fork, vec![], 20, 0xb2);
        accept(&mut fork, &b).unwrap();
        branch.push(b);
    }
    assert!(fork.tip().total_work > state_a.tip.total_work);
    let (mut connected, mut disconnected) = (0, Vec::new());
    for b in &branch {
        match accept(&mut db, b).unwrap() {
            AcceptOutcome::Connected {
                connected: c,
                disconnected: d,
            } => {
                connected += c.len();
                disconnected.extend(d);
            }
            AcceptOutcome::SideChain => {}
            other => panic!("unexpected {other:?}"),
        }
    }
    assert_eq!(connected, 4);
    assert_eq!(disconnected.len(), 3);
    assert_eq!(disconnected[0].header.hash(), a3.header.hash());
    assert_eq!(db.state(), fork.state());
    assert!(!db.is_spent(&x).unwrap());
    assert_eq!(db.hash_at(4).unwrap(), Some(branch[3].header.hash()));

    // Reopened state matches the live one.
    let live = db.state().clone();
    drop(db);
    let db = ChainDb::open(&path, params.clone(), &g).unwrap();
    assert_eq!(db.state(), &live);
    assert!(db.block(&a2.header.hash()).unwrap().is_some());
    drop(db);
    assert!(ChainDb::open(&path, ChainParams::testnet(), &g).is_err());
    let _ = std::fs::remove_file(&path);
}

#[test]
fn treasury_claim_survives_reopen() {
    let params = ChainParams::devnet();
    let g = genesis(&params);
    let path =
        std::env::temp_dir().join(format!("mozaga-storage-claim-{}.redb", std::process::id()));
    let _ = std::fs::remove_file(&path);
    let mut db = ChainDb::open(&path, params.clone(), &g).unwrap();
    let interval = params.treasury.claim_interval;
    let maturity = params.coinbase_maturity;
    for _ in 1..interval {
        let b = mine_on_tip(&db, vec![], 60, 0xc1);
        accept(&mut db, &b).unwrap();
    }
    let claim = db.state().claimable(&params);
    assert!(claim > 0);
    let b = mine_claiming(&db, vec![], 60, 0xc1, claim);
    accept(&mut db, &b).unwrap();
    assert_eq!(db.state().last_claim_height, interval);
    assert_eq!(db.state().treasury_claimed, claim);

    for extra in [1, maturity] {
        for _ in 0..extra {
            let b = mine_on_tip(&db, vec![], 60, 0xc1);
            accept(&mut db, &b).unwrap();
        }
        let live = db.state().clone();
        drop(db);
        db = ChainDb::open(&path, params.clone(), &g).unwrap();
        assert_eq!(db.state(), &live);
    }
    assert!(
        db.state()
            .immature_coinbase
            .iter()
            .all(|(h, _)| *h > interval)
    );
    drop(db);
    let _ = std::fs::remove_file(&path);
}

#[test]
fn rejects_bad_pow_orphans_and_invalid_bodies() {
    let params = ChainParams::devnet();
    let g = genesis(&params);
    let mut db = ChainDb::open_in_memory(params, &g).unwrap();

    let good = mine_on_tip(&db, vec![], 60, 1);
    let mut orphan = good.clone();
    orphan.header.parent = [9; 48];
    assert!(matches!(
        accept(&mut db, &orphan),
        Err(StorageError::Orphan(_))
    ));

    let mut bad_pow = good.clone();
    let engine = db.engine_for(&g.hash(), 1).unwrap();
    let target = difficulty_to_target(&bad_pow.header.difficulty).unwrap();
    bad_pow.header.nonce = (0..)
        .find(|n| {
            !mozaga_zaga::meets_target(
                &engine.hash(&bad_pow.header.mining_blob(), *n).unwrap(),
                &target,
            )
        })
        .unwrap();
    assert!(accept(&mut db, &bad_pow).is_err());

    // Good header and PoW, wrong coinbase amount: rejected on connect, marked invalid.
    let mut bad_body = good.clone();
    bad_body.coinbase.amount -= 1;
    let mut bad_body = Block {
        header: bad_body.header.clone(),
        ..bad_body
    };
    bad_body.header.tx_root = merkle_root(&bad_body.txids());
    let found = engine
        .mine(
            &bad_body.header.mining_blob(),
            &target,
            NonceRange {
                start: 0,
                count: 1 << 24,
            },
            &NeverCancel,
        )
        .unwrap();
    bad_body.header.nonce = found.nonce;
    assert!(matches!(
        accept(&mut db, &bad_body),
        Err(StorageError::Ledger(_))
    ));
    assert!(matches!(
        accept(&mut db, &bad_body),
        Err(StorageError::KnownInvalid)
    ));
    assert_eq!(db.state().height(), 0);

    accept(&mut db, &good).unwrap();
    assert_eq!(db.state().height(), 1);
}

#[test]
fn pruning_drops_deep_proofs_and_survives_reopen() {
    let params = ChainParams::devnet();
    let g = genesis(&params);
    let path =
        std::env::temp_dir().join(format!("mozaga-storage-prune-{}.redb", std::process::id()));
    let _ = std::fs::remove_file(&path);
    let mut db = ChainDb::open(&path, params.clone(), &g).unwrap();

    let x = nf(0x77, 1);
    let mut chain = Vec::new();
    for i in 1..=8 {
        let txs = if i == 2 {
            vec![spend(db.state().tree.root(), x, h(0x55, 1))]
        } else {
            vec![]
        };
        let b = mine_on_tip(&db, txs, 60, 0xa1);
        accept(&mut db, &b).unwrap();
        chain.push(b);
    }
    let hash = |i: usize| chain[i - 1].header.hash();

    // Depth 3 at height 8: heights 1..=5 are prunable, in batches.
    assert_eq!(db.pruned_below(), 0);
    assert_eq!(db.prune(3, 2).unwrap(), 2);
    assert_eq!(db.pruned_below(), 3);
    assert_eq!(db.prune(3, 100).unwrap(), 3);
    assert_eq!(db.pruned_below(), 6);
    assert_eq!(db.prune(3, 100).unwrap(), 0);

    for i in 1..=5 {
        assert!(db.block(&hash(i)).unwrap().is_none(), "height {i}");
        assert!(db.is_pruned(&hash(i)).unwrap());
        assert!(db.has_body(&hash(i)).unwrap());
    }
    for i in 6..=8 {
        assert!(db.block(&hash(i)).unwrap().is_some(), "height {i}");
        assert!(!db.is_pruned(&hash(i)).unwrap());
    }
    let compact = db.compact_block(&hash(2)).unwrap().unwrap();
    assert_eq!(compact, CompactBlock::from_block(&chain[1]));
    assert_eq!(compact.txs[0].body.nullifiers, vec![x]);
    assert_eq!(
        db.compact_block(&hash(7)).unwrap().unwrap(),
        CompactBlock::from_block(&chain[6])
    );
    assert!(db.is_spent(&x).unwrap());
    assert!(matches!(
        accept(&mut db, &chain[1]).unwrap(),
        AcceptOutcome::AlreadyKnown
    ));

    let live = db.state().clone();
    drop(db);
    let mut db = ChainDb::open(&path, params, &g).unwrap();
    assert_eq!(db.state(), &live);
    assert_eq!(db.pruned_below(), 6);
    assert!(db.block(&hash(3)).unwrap().is_none());

    // Pruning resumes where it stopped as the tip advances.
    let b = mine_on_tip(&db, vec![], 60, 0xa1);
    accept(&mut db, &b).unwrap();
    assert_eq!(db.prune(3, 100).unwrap(), 1);
    assert!(db.is_pruned(&hash(6)).unwrap());
    assert_eq!(db.pruned_below(), 7);
    drop(db);
    let _ = std::fs::remove_file(&path);
}

#[test]
fn reopen_rejects_missing_compact_format_with_pruned_data() {
    let params = ChainParams::devnet();
    let g = genesis(&params);
    let path = std::env::temp_dir().join(format!(
        "mozaga-storage-no-format-{}.redb",
        std::process::id()
    ));
    let _ = std::fs::remove_file(&path);
    let mut db = ChainDb::open(&path, params.clone(), &g).unwrap();
    let block = mine_on_tip(&db, vec![], 60, 1);
    accept(&mut db, &block).unwrap();
    assert_eq!(db.prune(0, 1).unwrap(), 1);
    assert!(db.is_pruned(&block.header.hash()).unwrap());
    let w = db.db.begin_write().unwrap();
    w.open_table(META)
        .unwrap()
        .remove("compact_format")
        .unwrap();
    w.commit().unwrap();
    drop(db);

    assert!(matches!(
        ChainDb::open(&path, params, &g),
        Err(StorageError::Corrupt(msg)) if msg.contains("resync")
    ));
    let _ = std::fs::remove_file(&path);
}

#[test]
fn reopen_rejects_unsupported_compact_format_even_without_pruned_data() {
    let params = ChainParams::devnet();
    let g = genesis(&params);
    let path = std::env::temp_dir().join(format!(
        "mozaga-storage-bad-format-{}.redb",
        std::process::id()
    ));
    let _ = std::fs::remove_file(&path);
    let db = ChainDb::open(&path, params.clone(), &g).unwrap();
    let w = db.db.begin_write().unwrap();
    w.open_table(META)
        .unwrap()
        .insert(
            "compact_format",
            (COMPACT_FORMAT + 1).to_le_bytes().as_slice(),
        )
        .unwrap();
    w.commit().unwrap();
    drop(db);

    assert!(matches!(
        ChainDb::open(&path, params, &g),
        Err(StorageError::Corrupt(msg)) if msg.contains("resync")
    ));
    let _ = std::fs::remove_file(&path);
}

#[test]
fn reorgs_above_pruned_blocks_and_none_across_them() {
    let params = ChainParams::devnet();
    let g = genesis(&params);
    let mut db = ChainDb::open_in_memory(params.clone(), &g).unwrap();
    // `base` mirrors chain A up to block 2, where branch B leaves it.
    let mut base = ChainDb::open_in_memory(params.clone(), &g).unwrap();

    let x = nf(0x77, 1);
    let mut a = Vec::new();
    for i in 1..=5 {
        let txs = if i == 2 {
            vec![spend(db.state().tree.root(), x, h(0x55, 1))]
        } else {
            vec![]
        };
        let b = mine_on_tip(&db, txs, 60, 0xa1);
        accept(&mut db, &b).unwrap();
        if i <= 2 {
            accept(&mut base, &b).unwrap();
        }
        a.push(b.header.hash());
    }
    assert_eq!(db.prune(3, 100).unwrap(), 2);
    assert_eq!(db.pruned_below(), 3);

    // Branch B from block 2 disconnects only blocks that kept their proofs.
    let mut disconnected = Vec::new();
    let a_work = db.tip().total_work.clone();
    while base.tip().total_work <= a_work {
        let b = mine_on_tip(&base, vec![], 20, 0xb2);
        accept(&mut base, &b).unwrap();
        if let AcceptOutcome::Connected {
            disconnected: d, ..
        } = accept(&mut db, &b).unwrap()
        {
            disconnected.extend(d);
        }
    }
    let back: Vec<Hash48> = disconnected.iter().map(|b| b.header.hash()).collect();
    assert_eq!(back, vec![a[4], a[3], a[2]]);
    assert_eq!(db.state(), base.state());
    assert!(db.is_spent(&x).unwrap());

    // A heavier branch from genesis would disconnect pruned blocks: refused.
    let b_state = db.state().clone();
    let mut fork = ChainDb::open_in_memory(params.clone(), &g).unwrap();
    let mut refused = false;
    for _ in 0..64 {
        let b = mine_on_tip(&fork, vec![], 20, 0xc3);
        accept(&mut fork, &b).unwrap();
        match accept(&mut db, &b) {
            Ok(AcceptOutcome::SideChain) => {}
            Ok(AcceptOutcome::DeepFork { fork_height: 0 }) => {
                refused = true;
                break;
            }
            other => panic!("unexpected {other:?}"),
        }
    }
    assert!(refused);
    assert_eq!(db.state(), &b_state);
    assert!(db.is_spent(&x).unwrap());
}

struct RejectAllProofs;

impl ProofVerifier for RejectAllProofs {
    fn verify_transfer(&self, _: &mozaga_primitives::TransferStatement, _: &[u8]) -> bool {
        false
    }
}

/// A main chain of `n` blocks; block 2 spends a nullifier.
fn build_chain(params: &ChainParams, g: &Header, n: u64) -> (ChainDb, Vec<Block>) {
    let mut db = ChainDb::open_in_memory(params.clone(), g).unwrap();
    let mut chain = Vec::new();
    for i in 1..=n {
        let txs = if i == 2 {
            vec![spend(db.state().tree.root(), nf(0x77, 1), h(0x55, 1))]
        } else {
            vec![]
        };
        let b = mine_on_tip(&db, txs, 60, 0xa1);
        accept(&mut db, &b).unwrap();
        chain.push(b);
    }
    (db, chain)
}

#[test]
fn compact_sync_below_the_window_then_full_blocks() {
    let params = ChainParams::devnet();
    let window = params.history_window;
    let g = genesis(&params);
    let n = window + 6;
    let (src, chain) = build_chain(&params, &g, n);
    let until = chain.last().unwrap().header.hash();

    let mut db = ChainDb::open_in_memory(params.clone(), &g).unwrap();
    let now = chain.last().unwrap().header.timestamp;
    for b in &chain {
        assert!(db.accept_header(&b.header, now).unwrap());
        assert!(!db.has_block(&b.header.hash()).unwrap());
    }
    assert!(!db.accept_header(&chain[0].header, now).unwrap());
    assert_eq!(db.state().height(), 0);

    let compact = |i: usize| CompactBlock::from_block(&chain[i]);
    assert!(matches!(
        db.accept_compact_block(&compact(1), &until, now),
        Err(StorageError::NotNext)
    ));
    let mut lying = compact(0);
    lying.coinbase.amount += 1;
    assert!(matches!(
        db.accept_compact_block(&lying, &until, now),
        Err(StorageError::Mismatch)
    ));
    let compact_end = (n - window) as usize;
    for i in 0..compact_end {
        assert!(matches!(
            db.accept_compact_block(&compact(i), &until, now).unwrap(),
            AcceptOutcome::Connected { .. }
        ));
    }
    assert!(matches!(
        db.accept_compact_block(&compact(compact_end), &until, now),
        Err(StorageError::InsideWindow)
    ));
    assert_eq!(db.pruned_below(), compact_end as u64 + 1);
    assert!(db.is_spent(&nf(0x77, 1)).unwrap());
    for b in &chain[compact_end..] {
        assert!(matches!(
            accept(&mut db, b).unwrap(),
            AcceptOutcome::Connected { .. }
        ));
    }
    assert_eq!(db.state(), src.state());
    assert_eq!(
        db.compact_block(&chain[1].header.hash()).unwrap(),
        Some(compact(1))
    );

    let mut strict = params.clone();
    strict.min_chain_work = chain.last().unwrap().header.total_work.clone() + 1u32;
    let mut db = ChainDb::open_in_memory(strict, &g).unwrap();
    for b in &chain {
        db.accept_header(&b.header, now).unwrap();
    }
    assert!(matches!(
        db.accept_compact_block(&compact(0), &until, now),
        Err(StorageError::InsideWindow)
    ));
}

#[test]
fn compact_batches_commit_once_and_fall_back_per_block() {
    let params = ChainParams::devnet();
    let window = params.history_window;
    let g = genesis(&params);
    let n = window + 12;
    let (src, chain) = build_chain(&params, &g, n);
    let until = chain.last().unwrap().header.hash();
    let now = chain.last().unwrap().header.timestamp;
    let compact: Vec<CompactBlock> = chain.iter().map(CompactBlock::from_block).collect();
    let compact_end = (n - window) as usize;
    let fresh = || {
        let db = ChainDb::open_in_memory(params.clone(), &g).unwrap();
        for b in &chain {
            db.accept_header(&b.header, now).unwrap();
        }
        db
    };

    let mut db = fresh();
    assert_eq!(db.accept_compact_blocks(&[], &until, now).0, 0);
    let (n_ok, err) = db.accept_compact_blocks(&compact[..compact_end], &until, now);
    assert_eq!((n_ok, err.is_none()), (compact_end, true));
    assert_eq!(db.state().height(), compact_end as u64);
    assert_eq!(db.pruned_below(), compact_end as u64 + 1);
    assert!(db.is_spent(&nf(0x77, 1)).unwrap());
    for b in &chain[compact_end..] {
        accept(&mut db, b).unwrap();
    }
    assert_eq!(db.state(), src.state());

    // A batch running into the window connects the blocks below it.
    let mut db = fresh();
    let (n_ok, err) = db.accept_compact_blocks(&compact[..compact_end + 3], &until, now);
    assert_eq!(n_ok, compact_end);
    assert!(matches!(err, Some(StorageError::InsideWindow)));
    assert_eq!(db.state().height(), compact_end as u64);

    // Bad block in the middle: earlier blocks are kept.
    let mut db = fresh();
    let mut bad = compact[..compact_end].to_vec();
    bad[4].coinbase.amount += 1;
    let (n_ok, err) = db.accept_compact_blocks(&bad, &until, now);
    assert_eq!(n_ok, 4);
    assert!(matches!(err, Some(StorageError::Mismatch)));
    assert_eq!(db.state().tip_hash, chain[3].header.hash());

    // Blocks already connected count as connected.
    let (n_ok, err) = db.accept_compact_blocks(&compact[2..compact_end], &until, now);
    assert_eq!((n_ok, err.is_none()), (compact_end - 2, true));
    assert_eq!(db.state().height(), compact_end as u64);
}

#[test]
fn header_batches_across_seed_epochs() {
    let params = ChainParams::devnet();
    let g = genesis(&params);
    let n = 2 * params.seed_epoch_length + 5;
    let (src, chain) = build_chain(&params, &g, n);
    let headers: Vec<Header> = chain.iter().map(|b| b.header.clone()).collect();
    let now = headers.last().unwrap().timestamp;

    let db = ChainDb::open_in_memory(params.clone(), &g).unwrap();
    let p = db.prepare_headers(&headers, now).unwrap();
    assert_eq!((p.new, p.pow_from), (headers.clone(), 0));
    for (h, seed) in headers.iter().zip(&p.seeds) {
        assert_eq!(src.seed_for(&h.parent, h.height).unwrap(), *seed);
    }

    let mut bad = headers.clone();
    let k = params.seed_epoch_length as usize + 3;
    let engine = src.engine_for(&bad[k].parent, bad[k].height).unwrap();
    while verify_pow(&bad[k], &engine).is_ok() {
        bad[k].nonce += 1;
    }
    bad.truncate(k + 1);
    assert!(matches!(
        db.accept_headers(&bad, now),
        Err(StorageError::Consensus(ConsensusError::InsufficientWork))
    ));
    assert!(!db.has_header(&headers[0].hash()).unwrap());

    let split = 10;
    assert_eq!(db.accept_headers(&headers[..split], now).unwrap(), split);
    assert_eq!(
        db.accept_headers(&headers, now).unwrap(),
        headers.len() - split
    );
    assert_eq!(db.accept_headers(&headers, now).unwrap(), 0);
    let mut db = db;
    for b in &chain {
        assert!(matches!(
            accept(&mut db, b).unwrap(),
            AcceptOutcome::Connected { .. }
        ));
    }
    assert_eq!(db.state(), src.state());
}

#[test]
fn headers_up_to_a_checkpoint_skip_proof_of_work() {
    let params = ChainParams::devnet();
    let g = genesis(&params);
    let (src, chain) = build_chain(&params, &g, 12);
    let honest: Vec<Header> = chain.iter().map(|b| b.header.clone()).collect();
    let now = honest.last().unwrap().timestamp;
    // Same context, but the first header fails PoW.
    let mut forged = honest.clone();
    let engine = src.engine_for(&g.hash(), 1).unwrap();
    while verify_pow(&forged[0], &engine).is_ok() {
        forged[0].nonce += 1;
    }
    for k in 1..forged.len() {
        forged[k].parent = forged[k - 1].hash();
    }
    let db = ChainDb::open_in_memory(params.clone(), &g).unwrap();
    assert!(matches!(
        db.accept_headers(&forged, now),
        Err(StorageError::Consensus(ConsensusError::InsufficientWork))
    ));

    let mut pinned = params.clone();
    pinned.checkpoints = vec![(8, forged[7].hash())];
    let db = ChainDb::open_in_memory(pinned.clone(), &g).unwrap();
    let p = db.prepare_headers(&forged, now).unwrap();
    assert_eq!((p.pow_from, p.seeds.len()), (8, 4));
    assert!(matches!(
        db.accept_headers(&forged[..7], now),
        Err(StorageError::Consensus(ConsensusError::InsufficientWork))
    ));
    assert_eq!(db.accept_headers(&forged[..8], now).unwrap(), 8);

    let mut wrong = params.clone();
    wrong.checkpoints = vec![(8, [9; 48])];
    let db = ChainDb::open_in_memory(wrong, &g).unwrap();
    assert!(matches!(
        db.accept_headers(&honest, now),
        Err(StorageError::Consensus(ConsensusError::Header(_)))
    ));
    assert!(!db.has_header(&honest[0].hash()).unwrap());
}

#[test]
fn reorgs_deeper_than_the_window_are_refused() {
    let params = ChainParams::devnet();
    let g = genesis(&params);
    let (mut db, _) = build_chain(&params, &g, params.history_window + 2);
    let tip = db.state().clone();

    // Header-first, as in sync: light prefix bodies are kept only because they
    // lead to the heavier `until`.
    let mut fork = ChainDb::open_in_memory(params.clone(), &g).unwrap();
    let mut blocks = Vec::new();
    while fork.tip().total_work <= tip.tip.total_work {
        let b = mine_on_tip(&fork, vec![], 20, 0xb2);
        accept(&mut fork, &b).unwrap();
        blocks.push(b);
    }
    let headers: Vec<Header> = blocks.iter().map(|b| b.header.clone()).collect();
    let until = headers.last().unwrap().hash();
    let now = headers.last().unwrap().timestamp;
    db.accept_headers(&headers, now).unwrap();
    let mut outcome = None;
    for b in &blocks {
        match db
            .accept_block_toward(b, now, &AcceptAllProofs, Some(&until))
            .unwrap()
        {
            AcceptOutcome::SideChain => {}
            AcceptOutcome::DeepFork { fork_height } => outcome = Some(fork_height),
            other => panic!("unexpected {other:?}"),
        }
    }
    assert_eq!(outcome, Some(0));
    assert_eq!(db.state(), &tip);
}

/// A heavier fast-block branch of `base` from `fork_height`, mined on a copy.
fn heavier_branch(
    params: &ChainParams,
    g: &Header,
    base: &[Block],
    fork_height: u64,
) -> Vec<Block> {
    let mut fork = ChainDb::open_in_memory(params.clone(), g).unwrap();
    for b in &base[..fork_height as usize] {
        accept(&mut fork, b).unwrap();
    }
    let work = base.last().unwrap().header.total_work.clone();
    let mut blocks = Vec::new();
    while fork.tip().total_work <= work {
        let b = mine_on_tip(&fork, vec![], 20, 0xb2);
        accept(&mut fork, &b).unwrap();
        blocks.push(b);
    }
    blocks
}

#[test]
fn reorgs_up_to_the_limit_connect() {
    let mut params = ChainParams::devnet();
    params.max_reorg_depth = 3;
    let g = genesis(&params);
    let (mut db, chain) = build_chain(&params, &g, 5);

    let mut last = None;
    for b in heavier_branch(&params, &g, &chain, 2) {
        last = Some(accept(&mut db, &b).unwrap());
    }
    let Some(AcceptOutcome::Connected { disconnected, .. }) = last else {
        panic!("unexpected {last:?}");
    };
    assert_eq!(disconnected.len(), 3);

    let (mut db, chain) = build_chain(&params, &g, 5);
    let tip = db.state().clone();
    let mut last = None;
    for b in heavier_branch(&params, &g, &chain, 1) {
        last = Some(accept(&mut db, &b).unwrap());
    }
    assert!(matches!(
        last,
        Some(AcceptOutcome::ReorgTooDeep {
            fork_height: 1,
            depth: 4
        })
    ));
    assert_eq!(db.state(), &tip);
}

#[test]
fn deeper_reorgs_wait_for_the_operator_to_select_the_chain() {
    let mut params = ChainParams::devnet();
    params.max_reorg_depth = 3;
    let g = genesis(&params);
    let path =
        std::env::temp_dir().join(format!("mozaga-storage-select-{}.redb", std::process::id()));
    let _ = std::fs::remove_file(&path);
    let mut db = ChainDb::open(&path, params.clone(), &g).unwrap();
    let (mut a, chain) = build_chain(&params, &g, 5);
    for b in &chain {
        accept(&mut db, b).unwrap();
    }
    let tip = db.state().clone();

    let branch = heavier_branch(&params, &g, &chain, 0);
    let mut last = None;
    for b in &branch {
        last = Some(accept(&mut db, b).unwrap());
    }
    assert!(matches!(
        last,
        Some(AcceptOutcome::ReorgTooDeep {
            fork_height: 0,
            depth: 5
        })
    ));
    assert_eq!(db.state(), &tip);
    let branch_tip = branch.last().unwrap().header.hash();
    assert_eq!(
        db.fork_point(&branch_tip, &tip.tip_hash, 100).unwrap(),
        Some(0)
    );
    assert_eq!(
        db.ancestor(&branch_tip, 1, 100).unwrap(),
        Some(branch[0].header.hash())
    );
    assert_eq!(db.ancestor(&branch_tip, 1, 0).unwrap(), None);

    db.select(&branch[0].header.hash()).unwrap();
    let Ok(AcceptOutcome::Connected { disconnected, .. }) = db.switch_to_selected(
        &branch_tip,
        branch.last().unwrap().header.timestamp,
        &AcceptAllProofs,
    ) else {
        panic!("not switched");
    };
    assert_eq!(disconnected.len(), 5);
    assert_eq!(db.state().tip_hash, branch_tip);
    assert!(!db.is_spent(&nf(0x77, 1)).unwrap());

    // The old chain is refused however heavy it gets.
    let mut refused = false;
    while !refused {
        let b = mine_on_tip(&a, vec![], 20, 0xa1);
        accept(&mut a, &b).unwrap();
        match accept(&mut db, &b).unwrap() {
            AcceptOutcome::SideChain => {}
            AcceptOutcome::NotSelected => refused = true,
            other => panic!("unexpected {other:?}"),
        }
    }
    assert_eq!(db.state().tip_hash, branch_tip);

    let selected = db.selected();
    drop(db);
    let mut db = ChainDb::open(&path, params.clone(), &g).unwrap();
    assert_eq!(db.selected(), selected);
    db.clear_selection().unwrap();
    let b = mine_on_tip(&a, vec![], 20, 0xa1);
    accept(&mut a, &b).unwrap();
    assert!(matches!(
        accept(&mut db, &b).unwrap(),
        AcceptOutcome::ReorgTooDeep { fork_height: 0, .. }
    ));
    drop(db);
    let _ = std::fs::remove_file(&path);
}

#[test]
fn invalid_proofs_leave_evidence_that_other_nodes_apply() {
    let params = ChainParams::devnet();
    let g = genesis(&params);
    let mut db = ChainDb::open_in_memory(params.clone(), &g).unwrap();
    let b1 = mine_on_tip(&db, vec![], 60, 1);
    accept(&mut db, &b1).unwrap();
    let anchor = db.state().tree.root();
    let bad = mine_on_tip(&db, vec![spend(anchor, nf(1, 1), h(2, 1))], 60, 1);

    let mut victim = ChainDb::open_in_memory(params.clone(), &g).unwrap();
    accept(&mut victim, &b1).unwrap();
    victim
        .accept_header(&bad.header, bad.header.timestamp)
        .unwrap();

    assert!(matches!(
        db.accept_block(&bad, bad.header.timestamp, &RejectAllProofs),
        Err(StorageError::Ledger(LedgerError::Tx {
            reason: "invalid proof",
            ..
        }))
    ));
    let ev = db.evidence().unwrap();
    assert_eq!(ev.len(), 1);
    assert!(ev[0].binds());
    assert_eq!(ev[0].header, bad.header);

    assert_eq!(
        victim
            .screen_evidence(&bad.header, bad.header.timestamp)
            .unwrap(),
        EvidenceScreen::Stored
    );
    assert_eq!(
        victim.reject_by_evidence(&ev[0]).unwrap(),
        EvidenceOutcome::Marked { stored: true }
    );
    assert_eq!(
        victim
            .screen_evidence(&bad.header, bad.header.timestamp)
            .unwrap(),
        EvidenceScreen::Duplicate
    );
    assert_eq!(
        victim.reject_by_evidence(&ev[0]).unwrap(),
        EvidenceOutcome::AlreadyInvalid { stored: false }
    );
    assert!(matches!(
        accept(&mut victim, &bad),
        Err(StorageError::KnownInvalid)
    ));
    let mut child = victim.state().tip.clone();
    child.parent = bad.header.hash();
    child.height = 3;
    assert!(matches!(
        victim.accept_header(&child, child.timestamp),
        Err(StorageError::KnownInvalid)
    ));
    assert_eq!(victim.evidence().unwrap(), ev);

    let mut synced = ChainDb::open_in_memory(params.clone(), &g).unwrap();
    accept(&mut synced, &b1).unwrap();
    accept(&mut synced, &bad).unwrap();
    assert_eq!(
        synced.reject_by_evidence(&ev[0]).unwrap(),
        EvidenceOutcome::OnMainChain { stored: true }
    );
    assert_eq!(synced.state().height(), 2);

    // A node that refused the block itself but holds no proof stores one.
    let mut refused = ChainDb::open_in_memory(params, &g).unwrap();
    accept(&mut refused, &b1).unwrap();
    refused
        .accept_header(&bad.header, bad.header.timestamp)
        .unwrap();
    refused.mark_invalid(&bad.header.hash(), "test").unwrap();
    assert_eq!(
        refused.reject_by_evidence(&ev[0]).unwrap(),
        EvidenceOutcome::AlreadyInvalid { stored: true }
    );
    assert_eq!(refused.evidence().unwrap(), ev);
}

#[test]
fn fraud_proofs_against_future_or_light_blocks_are_ignored() {
    let mut params = ChainParams::devnet();
    params.initial_difficulty = 64u32.into();
    let g = genesis(&params);
    let (db, chain) = build_chain(&params, &g, 6);
    let now = chain.last().unwrap().header.timestamp;
    let parent = &chain[2].header;

    // Too far ahead of our clock: ignored without a PoW check.
    let mut future = chain[3].header.clone();
    future.timestamp = now + params.future_drift + 1;
    assert_eq!(
        db.screen_evidence(&future, now).unwrap(),
        EvidenceScreen::Irrelevant
    );

    // Late timestamp decayed its difficulty: too cheap for a PoW check or a slot.
    let late = now + 50_000_000;
    let difficulty = expected_difficulty(parent, parent.timestamp + 50_000_000, &params).unwrap();
    let mut light = chain[3].header.clone();
    light.timestamp = parent.timestamp + 50_000_000;
    light.total_work = expected_total_work(parent, &difficulty).unwrap();
    light.difficulty = difficulty;
    light.nonce ^= 1;
    assert!(light.difficulty.clone() * 4u32 < chain[3].header.difficulty);
    assert_eq!(
        db.screen_evidence(&light, late).unwrap(),
        EvidenceScreen::Irrelevant
    );

    // A competitive side block needs a PoW check.
    let mut side = chain[3].header.clone();
    side.nonce ^= 1;
    assert_eq!(
        db.screen_evidence(&side, now).unwrap(),
        EvidenceScreen::CheckPow(db.seed_for(&side.parent, side.height).unwrap())
    );
    // Main-chain block: known, no check needed.
    assert_eq!(
        db.screen_evidence(&chain[3].header, now).unwrap(),
        EvidenceScreen::Stored
    );
}

#[test]
fn full_evidence_store_keeps_heavy_and_main_chain_proofs() {
    let params = ChainParams::devnet();
    let g = genesis(&params);
    let mut db = ChainDb::open_in_memory(params.clone(), &g).unwrap();
    let b1 = mine_on_tip(&db, vec![], 60, 1);
    accept(&mut db, &b1).unwrap();
    let anchor = db.state().tree.root();
    for i in 0..MAX_EVIDENCE {
        let bad = mine_on_tip(&db, vec![spend(anchor, nf(9, i), h(2, i))], 60, i as u8);
        assert!(
            db.accept_block(&bad, bad.header.timestamp, &RejectAllProofs)
                .is_err()
        );
    }
    let full = db.evidence().unwrap();

    // A proof against a lighter side block cannot push the others out.
    let mut light = full[0].clone();
    light.header.timestamp += 100_000;
    light.header.difficulty = full[0].header.difficulty.clone() / 2u32;
    assert_eq!(
        db.reject_by_evidence(&light).unwrap(),
        EvidenceOutcome::Marked { stored: false }
    );
    assert_eq!(db.evidence().unwrap(), full);
}

#[test]
fn storage_failures_do_not_condemn_blocks() {
    assert!(!condemns(&StorageError::Ledger(LedgerError::Store(
        "disk full".into()
    ))));
    assert!(!condemns(&StorageError::Db("io".into())));
    assert!(!condemns(&StorageError::Corrupt("bad".into())));
    assert!(!condemns(&StorageError::Mismatch));
    assert!(condemns(&StorageError::KnownInvalid));
    assert!(condemns(&StorageError::Consensus(
        ConsensusError::InsufficientWork
    )));
}

#[test]
fn mismatched_compact_blocks_are_not_marked_invalid() {
    let params = ChainParams::devnet();
    let window = params.history_window;
    let g = genesis(&params);
    let (_, chain) = build_chain(&params, &g, window + 4);
    let until = chain.last().unwrap().header.hash();
    let now = chain.last().unwrap().header.timestamp;
    let mut db = ChainDb::open_in_memory(params.clone(), &g).unwrap();
    for b in &chain {
        db.accept_header(&b.header, now).unwrap();
    }
    // A peer's altered copy says nothing about the block itself.
    let mut lying = CompactBlock::from_block(&chain[0]);
    lying.coinbase.amount += 1;
    assert!(matches!(
        db.accept_compact_block(&lying, &until, now),
        Err(StorageError::Mismatch)
    ));
    assert!(!db.is_invalid(&chain[0].header.hash()).unwrap());
    assert!(matches!(
        db.accept_compact_block(&CompactBlock::from_block(&chain[0]), &until, now)
            .unwrap(),
        AcceptOutcome::Connected { .. }
    ));
}

#[test]
fn forks_below_pruned_proofs_are_refused() {
    let params = ChainParams::devnet();
    let g = genesis(&params);
    let (mut db, _) = build_chain(&params, &g, 6);
    assert_eq!(db.prune(2, 100).unwrap(), 4);
    let tip = db.state().clone();

    let mut fork = ChainDb::open_in_memory(params.clone(), &g).unwrap();
    let mut outcome = None;
    while outcome.is_none() {
        let b = mine_on_tip(&fork, vec![], 20, 0xb2);
        accept(&mut fork, &b).unwrap();
        match accept(&mut db, &b).unwrap() {
            AcceptOutcome::SideChain => {}
            AcceptOutcome::DeepFork { fork_height } => outcome = Some(fork_height),
            other => panic!("unexpected {other:?}"),
        }
    }
    assert_eq!(outcome, Some(0));
    assert_eq!(db.state(), &tip);
}

#[test]
fn new_headers_below_a_stored_checkpoint_are_refused() {
    let params = ChainParams::devnet();
    let g = genesis(&params);
    let (_, chain) = build_chain(&params, &g, 6);
    let now = chain.last().unwrap().header.timestamp;
    let mut pinned = params.clone();
    pinned.checkpoints = vec![(4, chain[3].header.hash())];
    let mut db = ChainDb::open_in_memory(pinned, &g).unwrap();
    for b in &chain {
        accept(&mut db, b).unwrap();
    }

    // A fork at height 2, under the checkpoint, valid in every other way.
    let mut fork = ChainDb::open_in_memory(params.clone(), &g).unwrap();
    accept(&mut fork, &chain[0]).unwrap();
    let side = mine_on_tip(&fork, vec![], 20, 0xb2);
    assert!(matches!(
        db.accept_header(&side.header, now),
        Err(StorageError::Consensus(ConsensusError::Header(_)))
    ));
    assert!(matches!(
        accept(&mut db, &side),
        Err(StorageError::Consensus(ConsensusError::Header(_)))
    ));
    // The checkpointed chain's own headers are still accepted.
    assert!(!db.accept_header(&chain[1].header, now).unwrap());
}

#[test]
fn evidence_store_is_bounded() {
    let params = ChainParams::devnet();
    let g = genesis(&params);
    let mut db = ChainDb::open_in_memory(params, &g).unwrap();
    let b1 = mine_on_tip(&db, vec![], 60, 1);
    accept(&mut db, &b1).unwrap();
    let anchor = db.state().tree.root();
    let mut rejected = Vec::new();
    for i in 0..MAX_EVIDENCE + 3 {
        let bad = mine_on_tip(&db, vec![spend(anchor, nf(9, i), h(2, i))], 60, i as u8);
        assert!(
            db.accept_block(&bad, bad.header.timestamp, &RejectAllProofs)
                .is_err()
        );
        rejected.push(bad.header);
    }
    let kept: Vec<Header> = db
        .evidence()
        .unwrap()
        .into_iter()
        .map(|e| e.header)
        .collect();
    assert_eq!(kept, rejected[3..]);
}

/// A fork from genesis, `n` blocks of `dt` seconds.
fn fork_from_genesis(params: &ChainParams, g: &Header, n: usize, dt: u64) -> Vec<Block> {
    let mut fork = ChainDb::open_in_memory(params.clone(), g).unwrap();
    (0..n)
        .map(|_| {
            let b = mine_on_tip(&fork, vec![], dt, 0xc1);
            accept(&mut fork, &b).unwrap();
            b
        })
        .collect()
}

#[test]
fn unselected_chain_switches_only_for_strictly_more_work() {
    let params = ChainParams::devnet();
    let g = genesis(&params);
    let (mut db, _) = build_chain(&params, &g, 2);
    let incumbent = db.state().tip_hash;
    let branch = fork_from_genesis(&params, &g, 3, 60);
    assert!(branch[0].header.total_work < db.tip().total_work);
    assert_eq!(branch[1].header.total_work, db.tip().total_work);
    assert!(branch[2].header.total_work > db.tip().total_work);
    for block in &branch[..2] {
        assert!(matches!(
            accept(&mut db, block).unwrap(),
            AcceptOutcome::SideChain
        ));
        assert_eq!(db.state().tip_hash, incumbent);
    }
    assert!(matches!(
        accept(&mut db, &branch[2]).unwrap(),
        AcceptOutcome::Connected { .. }
    ));
    assert_eq!(db.state().tip_hash, branch[2].header.hash());
}

#[test]
fn fork_walk_stops_before_reading_past_the_limit() {
    let params = ChainParams::devnet();
    let g = genesis(&params);
    let db = ChainDb::open_in_memory(params.clone(), &g).unwrap();
    let headers: Vec<_> = fork_from_genesis(&params, &g, 3, 60)
        .into_iter()
        .map(|b| b.header)
        .collect();
    let tip = headers[2].hash();
    assert_eq!(db.fork_with_main(&g.hash(), 0).unwrap(), Some(0));
    assert_eq!(db.fork_with_main(&tip, 3).unwrap(), None);
    assert!(matches!(
        db.fork_height(&tip),
        Err(StorageError::Corrupt(_))
    ));

    // A gap two links away must be invisible with a one-step budget.
    db.store_headers(&headers[1..]).unwrap();
    assert_eq!(db.fork_with_main(&tip, 0).unwrap(), None);
    assert_eq!(db.fork_with_main(&tip, 1).unwrap(), None);
    assert!(matches!(
        db.fork_with_main(&tip, 2),
        Err(StorageError::Corrupt(_))
    ));
    db.store_headers(&headers[..1]).unwrap();
    assert_eq!(db.fork_with_main(&tip, 2).unwrap(), None);
    assert_eq!(db.fork_with_main(&tip, 3).unwrap(), Some(0));
    assert_eq!(db.fork_height(&tip).unwrap(), 0);
}

#[test]
fn light_deep_fork_headers_are_ignored_before_proof_of_work() {
    let params = ChainParams::devnet();
    let g = genesis(&params);
    let (db, chain) = build_chain(&params, &g, u64::from(HEADER_WORK_MARGIN) + 16);
    let now = chain.last().unwrap().header.timestamp;
    let mut headers: Vec<Header> = fork_from_genesis(&params, &g, 3, 60)
        .into_iter()
        .map(|b| b.header)
        .collect();
    // PoW is never checked, so the nonce doesn't matter.
    headers[2].nonce ^= 1;
    assert!(matches!(
        db.accept_headers(&headers, now),
        Err(StorageError::Ignored(_))
    ));
    assert!(matches!(
        db.precheck_header(&headers[0], now),
        Err(StorageError::Ignored(_))
    ));
    assert!(matches!(
        db.screen_evidence(&headers[0], now),
        Ok(EvidenceScreen::Irrelevant)
    ));
    assert!(!db.has_header(&headers[0].hash()).unwrap());
}

#[test]
fn headers_ahead_of_the_clock_are_ignored_not_stored() {
    let params = ChainParams::devnet();
    let g = genesis(&params);
    let (_, chain) = build_chain(&params, &g, 3);
    let headers: Vec<Header> = chain.iter().map(|b| b.header.clone()).collect();
    let db = ChainDb::open_in_memory(params.clone(), &g).unwrap();
    // Only the first header is within `future_drift` of the clock.
    let now = headers[1].timestamp - params.future_drift - 1;
    assert_eq!(db.prepare_headers(&headers, now).unwrap().accepted, 1);
    assert_eq!(db.accept_headers(&headers, now).unwrap(), 1);
    assert!(!db.has_header(&headers[1].hash()).unwrap());
    assert!(matches!(
        db.accept_headers(&headers[1..], now),
        Err(StorageError::Ignored(_))
    ));
    assert!(matches!(
        db.precheck_header(&headers[1], now),
        Err(StorageError::Ignored(_))
    ));
    assert!(!db.has_header(&headers[1].hash()).unwrap());
}

#[test]
fn light_side_blocks_keep_only_their_header_unless_they_lead_somewhere() {
    let params = ChainParams::devnet();
    let g = genesis(&params);
    let (mut db, chain) = build_chain(&params, &g, 12);
    let now = chain.last().unwrap().header.timestamp;
    let tip = db.state().clone();

    let mut fork = ChainDb::open_in_memory(params.clone(), &g).unwrap();
    let mut blocks = Vec::new();
    while fork.tip().total_work <= tip.tip.total_work {
        let b = mine_on_tip(&fork, vec![], 20, 0xc2);
        accept(&mut fork, &b).unwrap();
        blocks.push(b);
    }
    let first = blocks[0].header.hash();
    assert!(matches!(
        db.accept_block(&blocks[0], now, &AcceptAllProofs).unwrap(),
        AcceptOutcome::SideChain
    ));
    assert!(db.has_header(&first).unwrap());
    assert!(!db.has_body(&first).unwrap());

    // Once a heavier branch through it is known, its body is kept.
    let headers: Vec<Header> = blocks.iter().map(|b| b.header.clone()).collect();
    let until = headers.last().unwrap().hash();
    let now = now.max(headers.last().unwrap().timestamp);
    db.accept_headers(&headers, now).unwrap();
    // A `toward` no heavier than the tip doesn't count.
    assert!(matches!(
        db.accept_block_toward(&blocks[0], now, &AcceptAllProofs, Some(&headers[0].hash()))
            .unwrap(),
        AcceptOutcome::SideChain
    ));
    assert!(!db.has_body(&first).unwrap());
    let mut last = None;
    for b in &blocks {
        last = Some(
            db.accept_block_toward(b, now, &AcceptAllProofs, Some(&until))
                .unwrap(),
        );
    }
    assert!(db.has_body(&first).unwrap());
    assert!(matches!(last, Some(AcceptOutcome::Connected { .. })));
    assert_eq!(db.state().tip_hash, until);
}

#[test]
fn blocks_not_matching_their_tx_root_are_not_stored() {
    let params = ChainParams::devnet();
    let g = genesis(&params);
    let mut db = ChainDb::open_in_memory(params, &g).unwrap();
    let mut b = mine_on_tip(&db, vec![], 60, 1);
    b.txs.push(spend(db.state().tree.root(), nf(3, 1), h(4, 1)));
    assert!(matches!(accept(&mut db, &b), Err(StorageError::Mismatch)));
    assert!(!db.has_header(&b.header.hash()).unwrap());
    assert!(!db.is_invalid(&b.header.hash()).unwrap());
    // The real block is still accepted.
    b.txs.clear();
    assert!(matches!(
        accept(&mut db, &b).unwrap(),
        AcceptOutcome::Connected { .. }
    ));
}
