use super::*;
use crate::smt::MemoryStore;
use mozaga_consensus::emission::block_reward;
use mozaga_consensus::header::{expected_difficulty, expected_total_work};
use mozaga_primitives::constants::{HEADER_VERSION, MCE_CT_BYTES, MLKEM_CT_BYTES, NOTE_AEAD_BYTES};
use mozaga_primitives::{Coinbase, NoteKem, Nullifier, Output, note};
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

fn cm(tag: u8, i: u64) -> Hash48 {
    let mut h = [tag; 48];
    h[..8].copy_from_slice(&i.to_le_bytes());
    h
}

fn nf(tag: u8, i: u64) -> Nullifier {
    let mut h = [tag; 24];
    h[..8].copy_from_slice(&i.to_le_bytes());
    h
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

struct Chain {
    params: ChainParams,
    state: ChainState,
    smt: MemoryStore,
}

impl Chain {
    fn new() -> Self {
        let params = ChainParams::devnet();
        let state = ChainState::genesis(&genesis(&params), &params).unwrap();
        Self {
            params,
            state,
            smt: MemoryStore::default(),
        }
    }

    /// Carries the treasury claim when one is due.
    fn build(&mut self, txs: Vec<Transaction>) -> Block {
        let claim = self.state.claimable(&self.params);
        self.build_claim(txs, claim)
    }

    fn build_claim(&mut self, txs: Vec<Transaction>, treasury_claim: u64) -> Block {
        let parent = &self.state.tip;
        let height = parent.height + 1;
        let timestamp = parent.timestamp + 60;
        let difficulty = expected_difficulty(parent, timestamp, &self.params).unwrap();
        let total_work = expected_total_work(parent, &difficulty).unwrap();
        let fees: u64 = txs.iter().map(|t| t.fee).sum();
        let mut coinbase = Coinbase {
            height,
            amount: 0,
            kem: kem(),
            output: output(ZERO_HASH),
            inner: cm(0xcb, height),
            treasury_claim,
        };
        let (cr, nr) = self
            .state
            .template_roots(&txs, &self.params, height, &mut self.smt)
            .unwrap();
        let mut block = Block {
            header: Header {
                version: HEADER_VERSION,
                height,
                parent: self.state.tip_hash,
                timestamp,
                difficulty,
                total_work,
                tx_root: ZERO_HASH,
                commitment_root: cr,
                nullifier_root: nr,
                block_weight: 0,
                nonce: 0,
            },
            coinbase: coinbase.clone(),
            txs,
        };
        let weight = block.weight();
        coinbase.amount = self
            .state
            .coinbase_amount(&self.params, fees)
            .unwrap()
            .miner;
        coinbase.output.cm = coinbase.expected_cm(self.params.chain_id);
        block.coinbase = coinbase;
        block.header.block_weight = weight;
        block.header.tx_root = merkle_root(&block.txids());
        block
    }

    fn apply(&mut self, block: &Block) -> Result<BlockSummary, LedgerError> {
        let now = block.header.timestamp;
        let (next, summary) =
            self.state
                .apply_block(block, now, &self.params, &mut self.smt, &AcceptAllProofs)?;
        self.state = next;
        Ok(summary)
    }
}

fn spend(anchor: Hash48, nfs: &[Nullifier], outs: &[Hash48], fee: u64) -> Transaction {
    Transaction {
        anchor,
        nullifiers: nfs.to_vec(),
        kem: kem(),
        outputs: outs.iter().map(|c| output(*c)).collect(),
        fee,
        proof: vec![2; 100],
    }
}

#[test]
fn chain_with_transfers_maturity_and_double_spend() {
    let mut c = Chain::new();
    let maturity = c.params.coinbase_maturity;
    let mut first_amount = 0;
    let mut minted = 0;
    for h in 1..=maturity {
        let b = c.build(vec![]);
        let s = c.apply(&b).unwrap();
        assert!(s.inserted.is_empty());
        assert_eq!(s.reward, block_reward(minted, h, &c.params.emission));
        assert_eq!(b.coinbase.amount, s.reward - s.treasury_cut);
        minted += s.reward;
        if h == 1 {
            first_amount = b.coinbase.amount;
        }
    }
    assert_eq!(c.state.tree.size(), 0);

    let anchor = c.state.tree.root();
    let tx = spend(anchor, &[nf(1, 1), nf(1, 2)], &[cm(2, 1), cm(2, 2)], 500);
    let b = c.build(vec![tx.clone()]);
    let reward = block_reward(minted, maturity + 1, &c.params.emission);
    let treasury = (reward + 500) / 10;
    assert_eq!(b.coinbase.amount, reward + 500 - treasury);
    let s = c.apply(&b).unwrap();
    assert_eq!(s.treasury_cut, treasury);
    let first_coinbase = note::note_commitment(
        &cm(0xcb, 1),
        first_amount,
        &note::coinbase_seed(c.params.chain_id, 1),
        0,
    );
    assert_eq!(s.inserted, vec![cm(2, 1), cm(2, 2), first_coinbase]);
    assert_eq!(c.state.tree.size(), 3);
    assert_eq!(c.state.minted, minted + reward);

    // Same nullifier again: rejected by the store and the template.
    let replay = spend(anchor, &[nf(1, 2)], &[cm(2, 3)], 0);
    assert!(matches!(
        c.state
            .check_transaction(&replay, &c.params, &c.smt, &AcceptAllProofs),
        Err(LedgerError::DoubleSpend(_))
    ));
    assert!(
        c.state
            .template_roots(&[replay], &c.params, c.state.height() + 1, &mut c.smt)
            .is_err()
    );

    // Unknown anchor.
    let bad_anchor = spend([9; 48], &[nf(1, 9)], &[cm(2, 9)], 0);
    assert!(
        c.state
            .check_transaction(&bad_anchor, &c.params, &c.smt, &AcceptAllProofs)
            .is_err()
    );
}

#[test]
fn rejects_tampered_blocks_without_touching_state() {
    let mut c = Chain::new();
    let anchor = c.state.tree.root();
    let good = c.build(vec![spend(anchor, &[nf(1, 1)], &[cm(2, 1)], 7)]);
    let root_before = smt::root(&c.smt).unwrap();

    let mut b = good.clone();
    b.coinbase.amount += 1;
    assert!(c.apply(&b).is_err());

    let mut b = good.clone();
    b.header.nullifier_root = [5; 48];
    assert!(c.apply(&b).is_err());
    assert_eq!(smt::root(&c.smt).unwrap(), root_before);

    let mut b = good.clone();
    b.header.commitment_root = [5; 48];
    assert!(c.apply(&b).is_err());

    let mut b = good.clone();
    b.txs.push(b.txs[0].clone());
    assert!(c.apply(&b).is_err());

    let mut b = good.clone();
    b.coinbase.height += 1;
    assert!(c.apply(&b).is_err());

    // Commitments not paying exactly `amount` to `inner` at this height, each
    // with a fresh tx root so only the commitment check can fail.
    let chain_id = c.params.chain_id;
    let amount = good.coinbase.amount;
    let wrong_cms = [
        note::note_commitment(
            &good.coinbase.inner,
            amount + 1,
            &note::coinbase_seed(chain_id, 1),
            0,
        ),
        note::note_commitment(
            &good.coinbase.inner,
            amount,
            &note::coinbase_seed(chain_id, 2),
            0,
        ),
        note::note_commitment(
            &good.coinbase.inner,
            amount,
            &note::coinbase_seed(chain_id, 1),
            1,
        ),
        note::note_commitment(
            &good.coinbase.inner,
            amount,
            &note::coinbase_seed(chain_id + 1, 1),
            0,
        ),
    ];
    for wrong in wrong_cms {
        let mut b = good.clone();
        b.coinbase.output.cm = wrong;
        b.header.tx_root = merkle_root(&b.txids());
        assert!(matches!(
            c.apply(&b),
            Err(LedgerError::Block("coinbase commitment mismatch"))
        ));
    }
    let mut b = good.clone();
    b.coinbase.inner[0] ^= 1;
    b.header.tx_root = merkle_root(&b.txids());
    assert!(matches!(
        c.apply(&b),
        Err(LedgerError::Block("coinbase commitment mismatch"))
    ));

    assert_eq!(c.state.height(), 0);
    c.apply(&good).unwrap();
    assert_ne!(smt::root(&c.smt).unwrap(), root_before);
}

#[test]
fn reorg_revert_restores_nullifier_root() {
    let mut c = Chain::new();
    let anchor = c.state.tree.root();
    let saved_state = c.state.clone();
    let root0 = smt::root(&c.smt).unwrap();
    let b = c.build(vec![spend(anchor, &[nf(1, 1), nf(1, 2)], &[cm(2, 1)], 0)]);
    c.apply(&b).unwrap();
    revert_nullifiers(&b, &mut c.smt).unwrap();
    assert_eq!(smt::root(&c.smt).unwrap(), root0);
    c.state = saved_state;
    c.apply(&b).unwrap();
}

struct RejectAllProofs;

impl ProofVerifier for RejectAllProofs {
    fn verify_transfer(&self, _: &TransferStatement, _: &[u8]) -> bool {
        false
    }
}

#[test]
fn compact_blocks_get_every_check_but_proofs() {
    let mut c = Chain::new();
    let anchor = c.state.tree.root();
    let good = c.build(vec![spend(anchor, &[nf(1, 1)], &[cm(2, 1)], 7)]);
    let now = good.header.timestamp;
    let root_before = smt::root(&c.smt).unwrap();

    assert!(matches!(
        c.state
            .apply_block(&good, now, &c.params, &mut c.smt, &RejectAllProofs),
        Err(LedgerError::Tx {
            reason: "invalid proof",
            ..
        })
    ));
    assert_eq!(smt::root(&c.smt).unwrap(), root_before);

    let compact = CompactBlock::from_block(&good);
    let mut bad = compact.clone();
    bad.txs[0].proof_hash[0] ^= 1;
    assert!(matches!(
        c.state
            .apply_compact_block(&bad, now, &c.params, &mut c.smt),
        Err(LedgerError::Block("tx root mismatch"))
    ));
    let mut bad = compact.clone();
    bad.txs[0].proof_len += 1;
    assert!(matches!(
        c.state
            .apply_compact_block(&bad, now, &c.params, &mut c.smt),
        Err(LedgerError::Block("tx root mismatch"))
    ));
    let mut bad = compact.clone();
    bad.txs[0].body.fee += 1;
    assert!(
        c.state
            .apply_compact_block(&bad, now, &c.params, &mut c.smt)
            .is_err()
    );
    assert_eq!(smt::root(&c.smt).unwrap(), root_before);

    let (via_compact, s1) = c
        .state
        .apply_compact_block(&compact, now, &c.params, &mut c.smt)
        .unwrap();
    revert_nullifiers(&good, &mut c.smt).unwrap();
    let (via_full, s2) = c
        .state
        .apply_block(&good, now, &c.params, &mut c.smt, &AcceptAllProofs)
        .unwrap();
    assert_eq!(via_compact, via_full);
    assert_eq!(s1, s2);
}

#[test]
fn treasury_accrues_and_is_claimed_on_schedule() {
    let mut c = Chain::new();
    let interval = c.params.treasury.claim_interval;
    let maturity = c.params.coinbase_maturity;
    let chain_id = c.params.chain_id;
    let mut paid = 0u64;
    let mut claimed = 0u64;
    let mut fees = 0u64;
    // Coinbases, claims and the unclaimed balance hold all issued coins plus fees.
    fn check_supply(c: &Chain, paid: u64, claimed: u64, fees: u64) {
        assert_eq!(
            u128::from(paid) + u128::from(claimed) + u128::from(c.state.treasury_unclaimed),
            u128::from(c.state.minted) + u128::from(fees)
        );
    }

    for h in 1..interval {
        assert_eq!(c.state.claimable(&c.params), 0, "height {h}");
        if h == interval - 1 {
            let early = c.build_claim(vec![], c.state.treasury_unclaimed);
            assert!(c.apply(&early).is_err(), "claim before the interval");
        }
        let anchor = c.state.tree.root();
        let b = c.build(vec![spend(anchor, &[nf(3, h)], &[cm(4, h)], 1_000 + h)]);
        fees += 1_000 + h;
        paid += b.coinbase.amount;
        c.apply(&b).unwrap();
        check_supply(&c, paid, claimed, fees);
    }
    let balance = c.state.treasury_unclaimed;
    assert!(balance > 0);
    assert_eq!(c.state.claimable(&c.params), balance);
    let wrong = c.build_claim(vec![], balance - 1);
    assert!(c.apply(&wrong).is_err());
    let wrong = c.build_claim(vec![], balance + 1);
    assert!(c.apply(&wrong).is_err());
    let skipped = c.build_claim(vec![], 0);
    assert!(c.apply(&skipped).is_err(), "a due claim can't be left out");
    let compact = CompactBlock::from_block(&skipped);
    assert!(
        c.state
            .apply_compact_block(&compact, compact.header.timestamp, &c.params, &mut c.smt)
            .is_err()
    );

    let b = c.build_claim(vec![], balance);
    let claim_block_coinbase = b.coinbase.output.cm;
    let s = c.apply(&b).unwrap();
    paid += b.coinbase.amount;
    claimed += balance;
    check_supply(&c, paid, claimed, fees);
    assert_eq!(s.treasury_claim, balance);
    assert_eq!(c.state.treasury_unclaimed, s.treasury_cut);
    assert_eq!(c.state.last_claim_height, interval);
    let claim_cm = note::note_commitment(
        &c.params.treasury.inner,
        balance,
        &note::claim_seed(chain_id, interval),
        0,
    );
    assert_eq!(
        b.coinbase.claim_cm(chain_id, &c.params.treasury.inner),
        Some(claim_cm)
    );
    assert_eq!(
        c.state.immature_coinbase.back(),
        Some(&(interval, claim_cm))
    );

    // No second claim until `interval` more blocks.
    assert_eq!(c.state.claimable(&c.params), 0);
    let again = c.build_claim(vec![], c.state.treasury_unclaimed);
    assert!(c.apply(&again).is_err());

    // The claim note enters the tree right after its block's coinbase.
    for _ in 1..maturity {
        let b = c.build(vec![]);
        paid += b.coinbase.amount;
        c.apply(&b).unwrap();
    }
    let b = c.build(vec![]);
    paid += b.coinbase.amount;
    let s = c.apply(&b).unwrap();
    check_supply(&c, paid, claimed, fees);
    assert_eq!(s.inserted, vec![claim_block_coinbase, claim_cm]);
    assert!(c.state.immature_coinbase.iter().all(|(h, _)| *h > interval));

    // Every later interval pays out on its first block.
    for _ in c.state.height()..4 * interval {
        let due = c.state.claimable(&c.params);
        let b = c.build(vec![]);
        paid += b.coinbase.amount;
        claimed += due;
        c.apply(&b).unwrap();
        check_supply(&c, paid, claimed, fees);
        if due > 0 {
            assert_eq!(c.state.last_claim_height % interval, 0);
        }
    }
    assert_eq!(c.state.last_claim_height, 4 * interval);
}

#[test]
fn fixed_block_limits() {
    let mut c = Chain::new();
    let anchor = c.state.tree.root();
    let txs = |n: u64| -> Vec<Transaction> {
        (0..n)
            .map(|i| spend(anchor, &[nf(5, i)], &[cm(6, i)], 0))
            .collect()
    };
    let too_many = c.build(txs(MAX_BLOCK_TXS as u64 + 1));
    assert!(matches!(
        c.apply(&too_many),
        Err(LedgerError::Consensus(
            mozaga_consensus::ConsensusError::TooManyTransactions { .. }
        ))
    ));
    let full = c.build(txs(MAX_BLOCK_TXS as u64));
    c.apply(&full).unwrap();

    let heavy = c.build(vec![]);
    let mut p = c.params.clone();
    p.max_block_weight = heavy.weight() - 1;
    assert!(matches!(
        c.state.apply_block(
            &heavy,
            heavy.header.timestamp,
            &p,
            &mut c.smt,
            &AcceptAllProofs
        ),
        Err(LedgerError::Consensus(
            mozaga_consensus::ConsensusError::Overweight { .. }
        ))
    ));
}

#[test]
fn anchor_window_expires() {
    let mut c = Chain::new();
    let old = c.state.tree.root();
    let b = c.build(vec![spend(old, &[nf(1, 1)], &[cm(2, 1)], 0)]);
    c.apply(&b).unwrap();
    let mid = c.state.tree.root();
    for _ in 0..c.params.anchor_window {
        let b = c.build(vec![]);
        c.apply(&b).unwrap();
    }
    assert!(c.state.is_valid_anchor(&mid));
    assert!(!c.state.is_valid_anchor(&old));
    let stale = spend(old, &[nf(1, 2)], &[cm(2, 2)], 0);
    assert!(
        c.state
            .check_transaction(&stale, &c.params, &c.smt, &AcceptAllProofs)
            .is_err()
    );
    assert_eq!(c.state.recent_roots.len(), c.params.anchor_window as usize);
}
