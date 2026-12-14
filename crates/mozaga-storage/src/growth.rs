//! Chain growth measurement (BENCHMARKS_V2 "Chain growth"). Ignored by default:
//!
//! `cargo test -p mozaga-storage --release --lib -- --ignored --nocapture chain_growth`
//!
//! `MOZAGA_GROWTH_NULLIFIERS` sets the largest nullifier set (default 2,000,000).
//! Fills the redb nullifier SMT through the node's own table code, then times
//! block-sized committed inserts at each set size.

use std::time::{Duration, Instant};

use mozaga_ledger::smt as lsmt;
use mozaga_primitives::constants::{HEADER_VERSION, MCE_CT_BYTES, MLKEM_CT_BYTES, NOTE_AEAD_BYTES};
use mozaga_primitives::{Coinbase, CompactTx, Header, NoteKem, Nullifier, Output, Transaction};
use redb::{Database, ReadableTableMetadata};

use crate::smt::{SMT, WriteSmt};

/// `MAX_BLOCK_WEIGHT` (48 MiB) holds about 55 two-input transfers.
const TRANSFERS_PER_FULL_BLOCK: u64 = 55;
/// Wallet transfers spend 1 to 4 notes.
const INPUTS_PER_TRANSFER: u64 = 2;
const BLOCKS_PER_YEAR: u64 = 365 * 24 * 60;
const NULLIFIERS_PER_BLOCK: u64 = TRANSFERS_PER_FULL_BLOCK * INPUTS_PER_TRANSFER;
const TIMED_BLOCKS: usize = 50;
const FILL_BATCH: u64 = 250_000;

/// Uniform nullifiers (they are hash outputs) from splitmix64.
struct Keys(u64);

impl Keys {
    fn next(&mut self) -> Nullifier {
        let mut out = [0u8; 24];
        for chunk in out.chunks_mut(8) {
            self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            chunk.copy_from_slice(&(z ^ (z >> 31)).to_le_bytes());
        }
        out
    }
}

fn insert(db: &Database, keys: &mut Keys, n: u64) {
    let w = db.begin_write().unwrap();
    {
        let mut table = w.open_table(SMT).unwrap();
        let mut smt = WriteSmt(&mut table);
        for _ in 0..n {
            lsmt::insert(&mut smt, &keys.next()).unwrap();
        }
    }
    w.commit().unwrap();
}

fn transfer_compact_bytes() -> u64 {
    let tx = Transaction {
        anchor: [1; 48],
        nullifiers: vec![[2; 24]; INPUTS_PER_TRANSFER as usize],
        kem: NoteKem {
            view_tag: 0,
            mlkem_ct: vec![0; MLKEM_CT_BYTES],
            mce_ct: vec![0; MCE_CT_BYTES],
        },
        outputs: vec![
            Output {
                cm: [3; 48],
                aead: vec![0; NOTE_AEAD_BYTES],
            };
            2
        ],
        fee: 90_000,
        proof: vec![0; 920_000],
    };
    let c = CompactTx::from_tx(&tx);
    (c.body.encode_unproven().len() + c.proof_hash.len() + 4) as u64
}

fn block_overhead_bytes() -> u64 {
    let header = Header {
        version: HEADER_VERSION,
        height: 1 << 20,
        parent: [0; 48],
        timestamp: 1 << 31,
        difficulty: num_bigint::BigUint::from(1u64 << 40),
        total_work: num_bigint::BigUint::from(1u64 << 62),
        tx_root: [0; 48],
        commitment_root: [0; 48],
        nullifier_root: [0; 48],
        block_weight: 48 << 20,
        nonce: 0,
    };
    (header.encode().len() + Coinbase::ENCODED_BYTES + 4) as u64
}

fn gb(bytes: f64) -> f64 {
    bytes / 1e9
}

#[test]
#[ignore = "takes minutes and gigabytes of disk; run with --release --ignored"]
fn chain_growth() {
    let max: u64 = std::env::var("MOZAGA_GROWTH_NULLIFIERS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(2_000_000);
    let mut milestones: Vec<u64> = [100_000, 1_000_000, 10_000_000, 100_000_000]
        .into_iter()
        .filter(|m| *m < max)
        .collect();
    milestones.push(max);

    let path = std::env::temp_dir().join(format!("mozaga-growth-{}.redb", std::process::id()));
    let _ = std::fs::remove_file(&path);
    let mut db = Database::create(&path).unwrap();
    let mut keys = Keys(7);
    let mut size = 0u64;
    let mut smt_bytes_per_nf = 0.0;

    println!(
        "| Nullifiers | SMT entries | File bytes per nullifier | Insert one full block ({NULLIFIERS_PER_BLOCK} nullifiers, committed): mean / max |"
    );
    println!("|---|---|---|---|");
    for m in milestones {
        while size < m {
            let n = (m - size).min(FILL_BATCH);
            insert(&db, &mut keys, n);
            size += n;
        }
        let mut times = Vec::with_capacity(TIMED_BLOCKS);
        for _ in 0..TIMED_BLOCKS {
            let t = Instant::now();
            insert(&db, &mut keys, NULLIFIERS_PER_BLOCK);
            times.push(t.elapsed());
        }
        size += NULLIFIERS_PER_BLOCK * TIMED_BLOCKS as u64;
        let mean = times.iter().sum::<Duration>() / TIMED_BLOCKS as u32;
        let worst = times.iter().max().copied().unwrap_or_default();
        while db.compact().unwrap() {}
        let entries = db
            .begin_read()
            .unwrap()
            .open_table(SMT)
            .unwrap()
            .len()
            .unwrap();
        let file = std::fs::metadata(&path).unwrap().len();
        smt_bytes_per_nf = file as f64 / size as f64;
        println!(
            "| {size} | {entries} | {smt_bytes_per_nf:.0} | {:.1} ms / {:.1} ms |",
            mean.as_secs_f64() * 1e3,
            worst.as_secs_f64() * 1e3
        );
    }
    drop(db);
    let _ = std::fs::remove_file(&path);

    let tx = transfer_compact_bytes();
    let block = block_overhead_bytes();
    let per_tx = tx as f64 + INPUTS_PER_TRANSFER as f64 * smt_bytes_per_nf;
    println!(
        "\ncompact transfer ({INPUTS_PER_TRANSFER}-in/2-out): {tx} bytes; header + coinbase: {block} bytes per block"
    );
    println!(
        "permanent bytes per transfer, nullifiers included: {per_tx:.0}\n\n| Load | Transfers per year | Nullifiers per year | Permanent growth per year |\n|---|---|---|---|"
    );
    for pct in [10u64, 50, 100] {
        let transfers = BLOCKS_PER_YEAR * TRANSFERS_PER_FULL_BLOCK * pct / 100;
        let bytes = transfers as f64 * per_tx + (BLOCKS_PER_YEAR * block) as f64;
        println!(
            "| {pct}% | {transfers} | {} | {:.1} GB |",
            transfers * INPUTS_PER_TRANSFER,
            gb(bytes)
        );
    }
}
