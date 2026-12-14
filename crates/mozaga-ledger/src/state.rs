use std::collections::{HashSet, VecDeque};

use mozaga_consensus::emission::{block_reward, split};
use mozaga_consensus::weight::check_block_limits;
use mozaga_consensus::{ChainParams, HeaderContext, verify_genesis, verify_header_context};
use mozaga_primitives::constants::{MAX_BLOCK_TXS, MAX_NOTE_VALUE, MAX_PROOF_BYTES};
use mozaga_primitives::{
    Block, CompactBlock, Hash48, Header, Nullifier, Transaction, TransferStatement, ZERO_HASH,
    merkle_root,
};
use rayon::prelude::*;

use crate::LedgerError;
use crate::smt::{self, SmtStore};
use crate::tree::{CommitmentTree, DEPTH, empty_root};

/// Verifies spend STARKs. Implemented by `mozaga-zk`.
pub trait ProofVerifier: Sync {
    fn verify_transfer(&self, statement: &TransferStatement, proof: &[u8]) -> bool;
}

/// Accepts every proof. Tests only.
#[cfg(any(test, feature = "testing"))]
#[derive(Debug, Clone, Copy, Default)]
pub struct AcceptAllProofs;

#[cfg(any(test, feature = "testing"))]
impl ProofVerifier for AcceptAllProofs {
    fn verify_transfer(&self, _: &TransferStatement, _: &[u8]) -> bool {
        true
    }
}

/// Consensus state after the tip. Cheap to clone per block; nullifiers live in
/// an `SmtStore`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChainState {
    pub tip: Header,
    pub tip_hash: Hash48,
    pub tree: CommitmentTree,
    /// Supply: block rewards issued so far, fees excluded. Coins in notes,
    /// in `immature_coinbase` and in `treasury_unclaimed` add up to this.
    pub minted: u64,
    /// Treasury share of rewards and fees not yet claimed.
    pub treasury_unclaimed: u64,
    /// Treasury claims paid out so far.
    pub treasury_claimed: u64,
    /// Height of the last treasury claim; 0 if none.
    pub last_claim_height: u64,
    /// Commitment roots after the last `anchor_window` blocks, oldest first.
    pub recent_roots: VecDeque<Hash48>,
    /// Timestamps of the last `median_time_blocks` blocks, oldest first.
    pub recent_timestamps: VecDeque<u64>,
    /// `(height, cm)` of coinbase and treasury claim notes waiting to mature
    /// into the tree, oldest first; a claim follows its block's coinbase.
    pub immature_coinbase: VecDeque<(u64, Hash48)>,
}

/// What indexes and wallets need from an applied block.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlockSummary {
    pub hash: Hash48,
    pub height: u64,
    /// Tree position of the block's first commitment.
    pub first_position: u64,
    /// Commitments the block inserted, in tree order.
    pub inserted: Vec<Hash48>,
    pub reward: u64,
    pub fees: u64,
    /// Treasury share of `reward + fees`.
    pub treasury_cut: u64,
    pub treasury_claim: u64,
}

/// What the coinbase of the next block must pay.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CoinbaseSplit {
    pub reward: u64,
    /// The coinbase `amount`.
    pub miner: u64,
    pub treasury: u64,
}

pub fn genesis_tx_root() -> Hash48 {
    merkle_root(&[])
}

/// Canonical genesis header: empty state at `genesis_timestamp`.
pub fn genesis_header(params: &ChainParams) -> Header {
    Header {
        version: mozaga_primitives::constants::HEADER_VERSION,
        height: 0,
        parent: ZERO_HASH,
        timestamp: params.genesis_timestamp,
        difficulty: params.initial_difficulty.clone(),
        total_work: Default::default(),
        tx_root: genesis_tx_root(),
        commitment_root: empty_root(DEPTH),
        nullifier_root: ZERO_HASH,
        block_weight: 0,
        nonce: 0,
    }
}

fn tx_err(index: usize, reason: &'static str) -> LedgerError {
    LedgerError::Tx { index, reason }
}

fn push_bounded<T>(q: &mut VecDeque<T>, v: T, cap: usize) {
    q.push_back(v);
    while q.len() > cap {
        q.pop_front();
    }
}

impl ChainState {
    pub fn genesis(header: &Header, params: &ChainParams) -> Result<Self, LedgerError> {
        verify_genesis(header, params)?;
        if header.commitment_root != empty_root(DEPTH)
            || header.nullifier_root != ZERO_HASH
            || header.tx_root != genesis_tx_root()
            || header.block_weight != 0
        {
            return Err(LedgerError::Block("genesis must commit to the empty state"));
        }
        Ok(Self {
            tip: header.clone(),
            tip_hash: header.hash(),
            tree: CommitmentTree::new(),
            minted: 0,
            treasury_unclaimed: 0,
            treasury_claimed: 0,
            last_claim_height: 0,
            recent_roots: VecDeque::from([header.commitment_root]),
            recent_timestamps: VecDeque::from([header.timestamp]),
            immature_coinbase: VecDeque::new(),
        })
    }

    pub fn height(&self) -> u64 {
        self.tip.height
    }

    pub fn is_valid_anchor(&self, anchor: &Hash48) -> bool {
        self.recent_roots.contains(anchor)
    }

    /// Reward, miner amount and treasury share of the next block, given its fees.
    pub fn coinbase_amount(
        &self,
        params: &ChainParams,
        fees: u64,
    ) -> Result<CoinbaseSplit, LedgerError> {
        let reward = block_reward(self.minted, self.height() + 1, &params.emission);
        let (miner, treasury) = split(reward, fees, &params.treasury)
            .filter(|(m, _)| *m < MAX_NOTE_VALUE)
            .ok_or(LedgerError::Block("coinbase amount overflow"))?;
        Ok(CoinbaseSplit {
            reward,
            miner,
            treasury,
        })
    }

    /// Treasury claim the next block must carry: the whole unclaimed balance
    /// (capped below `MAX_NOTE_VALUE`) once `claim_interval` blocks passed
    /// since the last claim; else 0.
    pub fn claimable(&self, params: &ChainParams) -> u64 {
        let height = self.height() + 1;
        if height
            < self
                .last_claim_height
                .saturating_add(params.treasury.claim_interval)
        {
            return 0;
        }
        self.treasury_unclaimed.min(MAX_NOTE_VALUE - 1)
    }

    /// Height whose coinbase (and claim) matures into the tree at `height`.
    fn maturing(height: u64, params: &ChainParams) -> Option<u64> {
        height
            .checked_sub(params.coinbase_maturity)
            .filter(|h| *h > 0)
    }

    /// Immature commitments entering the tree at `height`, in queue order.
    pub fn matured(&self, height: u64, params: &ChainParams) -> Result<Vec<Hash48>, LedgerError> {
        let Some(from) = Self::maturing(height, params) else {
            return Ok(Vec::new());
        };
        let out: Vec<Hash48> = self
            .immature_coinbase
            .iter()
            .take_while(|(h, _)| *h == from)
            .map(|(_, cm)| *cm)
            .collect();
        if out.is_empty() {
            return Err(LedgerError::Store(
                "immature coinbase queue out of sync".into(),
            ));
        }
        Ok(out)
    }

    /// Mempool checks against this state: no double spends, valid anchor and proof.
    pub fn check_transaction<S: SmtStore + ?Sized, V: ProofVerifier + ?Sized>(
        &self,
        tx: &Transaction,
        params: &ChainParams,
        nullifiers: &S,
        verifier: &V,
    ) -> Result<(), LedgerError> {
        tx.check_shape()?;
        if !self.is_valid_anchor(&tx.anchor) {
            return Err(tx_err(0, "unknown anchor"));
        }
        for nf in &tx.nullifiers {
            if smt::contains(nullifiers, nf)? {
                return Err(LedgerError::DoubleSpend(*nf));
            }
        }
        if !verifier.verify_transfer(&tx.statement(params.chain_id), &tx.proof) {
            return Err(tx_err(0, "invalid proof"));
        }
        Ok(())
    }

    /// Validates `block` as a child of the tip; returns the next state. Nullifiers
    /// change only on success. The caller checks PoW (it owns the Zaga engines).
    pub fn apply_block<S: SmtStore + ?Sized, V: ProofVerifier + ?Sized>(
        &self,
        block: &Block,
        now: u64,
        params: &ChainParams,
        nullifiers: &mut S,
        verifier: &V,
    ) -> Result<(Self, BlockSummary), LedgerError> {
        check_block_limits(block.weight(), block.txs.len(), params)?;
        for (i, tx) in block.txs.iter().enumerate() {
            tx.check_shape().map_err(|_| tx_err(i, "malformed"))?;
        }
        let compact = CompactBlock::from_block(block);
        let (next, summary) = self.apply_compact_block(&compact, now, params, nullifiers)?;
        let chain_id = params.chain_id;
        if let Some(bad) = block
            .txs
            .par_iter()
            .position_any(|tx| !verifier.verify_transfer(&tx.statement(chain_id), &tx.proof))
        {
            remove_all(nullifiers, &spent(&compact))?;
            return Err(tx_err(bad, "invalid proof"));
        }
        Ok((next, summary))
    }

    /// `apply_block` minus proof checks. Compact txs carry proof hashes and
    /// lengths, so tx root, weight, coinbase and both state roots still hold.
    pub fn apply_compact_block<S: SmtStore + ?Sized>(
        &self,
        block: &CompactBlock,
        now: u64,
        params: &ChainParams,
        nullifiers: &mut S,
    ) -> Result<(Self, BlockSummary), LedgerError> {
        let header = &block.header;
        let timestamps: Vec<u64> = self.recent_timestamps.iter().rev().copied().collect();
        let ctx = HeaderContext {
            parent: &self.tip,
            recent_timestamps: &timestamps,
            now,
        };
        verify_header_context(header, &ctx, params)?;

        if block.coinbase.height != header.height {
            return Err(LedgerError::Block("coinbase height mismatch"));
        }
        block.coinbase.check_shape()?;
        if block.txs.len() > MAX_BLOCK_TXS {
            return Err(LedgerError::Block("too many transactions"));
        }
        for (i, tx) in block.txs.iter().enumerate() {
            tx.body.check_shape().map_err(|_| tx_err(i, "malformed"))?;
            if tx.proof_len as usize > MAX_PROOF_BYTES {
                return Err(tx_err(i, "malformed"));
            }
        }
        if header.tx_root != merkle_root(&block.txids()) {
            return Err(LedgerError::Block("tx root mismatch"));
        }

        let weight = block.weight();
        if header.block_weight != weight {
            return Err(LedgerError::Block("header weight mismatch"));
        }
        check_block_limits(weight, block.txs.len(), params)?;
        let fees = block
            .txs
            .iter()
            .try_fold(0u64, |acc, t| acc.checked_add(t.body.fee))
            .ok_or(LedgerError::Block("fee overflow"))?;
        let cut = self.coinbase_amount(params, fees)?;
        if block.coinbase.amount != cut.miner {
            return Err(mozaga_consensus::ConsensusError::CoinbaseAmount {
                have: block.coinbase.amount,
                want: cut.miner,
            }
            .into());
        }
        if block.coinbase.output.cm != block.coinbase.expected_cm(params.chain_id) {
            return Err(LedgerError::Block("coinbase commitment mismatch"));
        }
        let claim = block.coinbase.treasury_claim;
        if claim != self.claimable(params) {
            return Err(LedgerError::Block(
                "treasury claim must be the whole unclaimed balance, exactly once per claim interval",
            ));
        }

        let mut seen = HashSet::new();
        for (i, tx) in block.txs.iter().enumerate() {
            if !self.is_valid_anchor(&tx.body.anchor) {
                return Err(tx_err(i, "unknown anchor"));
            }
            for nf in &tx.body.nullifiers {
                if !seen.insert(*nf) {
                    return Err(tx_err(i, "nullifier repeated in block"));
                }
                if smt::contains(nullifiers, nf)? {
                    return Err(LedgerError::DoubleSpend(*nf));
                }
            }
        }

        let mut next = self.clone();
        let first_position = next.tree.size();
        let mut inserted: Vec<Hash48> = block
            .txs
            .iter()
            .flat_map(|t| t.body.outputs.iter().map(|o| o.cm))
            .collect();
        let matured = self.matured(header.height, params)?;
        next.immature_coinbase.drain(..matured.len());
        inserted.extend(matured);
        for cm in &inserted {
            next.tree.append(*cm)?;
        }
        let commitment_root = next.tree.root();
        if header.commitment_root != commitment_root {
            return Err(LedgerError::Block("commitment root mismatch"));
        }

        let spent = spent(block);
        insert_all(nullifiers, &spent)?;
        let nullifier_root = smt::root(nullifiers);
        if nullifier_root.as_ref().ok() != Some(&header.nullifier_root) {
            remove_all(nullifiers, &spent)?;
            nullifier_root?;
            return Err(LedgerError::Block("nullifier root mismatch"));
        }

        next.immature_coinbase
            .push_back((header.height, block.coinbase.output.cm));
        if let Some(cm) = block
            .coinbase
            .claim_cm(params.chain_id, &params.treasury.inner)
        {
            next.immature_coinbase.push_back((header.height, cm));
            next.last_claim_height = header.height;
        }
        let overflow = || LedgerError::Block("supply overflow");
        next.minted = next.minted.checked_add(cut.reward).ok_or_else(overflow)?;
        next.treasury_unclaimed = (next.treasury_unclaimed - claim)
            .checked_add(cut.treasury)
            .ok_or_else(overflow)?;
        next.treasury_claimed = next
            .treasury_claimed
            .checked_add(claim)
            .ok_or_else(overflow)?;
        push_bounded(
            &mut next.recent_roots,
            commitment_root,
            params.anchor_window as usize,
        );
        push_bounded(
            &mut next.recent_timestamps,
            header.timestamp,
            params.median_time_blocks,
        );
        next.tip = header.clone();
        next.tip_hash = header.hash();
        let summary = BlockSummary {
            hash: next.tip_hash,
            height: header.height,
            first_position,
            inserted,
            reward: cut.reward,
            fees,
            treasury_cut: cut.treasury,
            treasury_claim: claim,
        };
        Ok((next, summary))
    }

    /// Roots a block template must commit to. Leaves `nullifiers` unchanged.
    pub fn template_roots<S: SmtStore + ?Sized>(
        &self,
        txs: &[Transaction],
        params: &ChainParams,
        height: u64,
        nullifiers: &mut S,
    ) -> Result<(Hash48, Hash48), LedgerError> {
        let mut tree = self.tree.clone();
        for o in txs.iter().flat_map(|t| &t.outputs) {
            tree.append(o.cm)?;
        }
        for cm in self.matured(height, params)? {
            tree.append(cm)?;
        }
        let spent: Vec<Nullifier> = txs
            .iter()
            .flat_map(|t| t.nullifiers.iter().copied())
            .collect();
        insert_all(nullifiers, &spent)?;
        let root = smt::root(nullifiers);
        remove_all(nullifiers, &spent)?;
        Ok((tree.root(), root?))
    }
}

/// Undoes a block's nullifier inserts (reorg). The caller restores the
/// parent's `ChainState` from storage.
pub fn revert_nullifiers<S: SmtStore + ?Sized>(
    block: &Block,
    nullifiers: &mut S,
) -> Result<(), LedgerError> {
    let spent: Vec<Nullifier> = block
        .txs
        .iter()
        .flat_map(|t| t.nullifiers.iter().copied())
        .collect();
    revert_spent(&spent, nullifiers)
}

/// Nullifiers a block spends, in block order.
pub fn spent(block: &CompactBlock) -> Vec<Nullifier> {
    block
        .txs
        .iter()
        .flat_map(|t| t.body.nullifiers.iter().copied())
        .collect()
}

/// Removes a disconnected block's nullifiers, given in block order.
pub fn revert_spent<S: SmtStore + ?Sized>(
    spent: &[Nullifier],
    nullifiers: &mut S,
) -> Result<(), LedgerError> {
    for nf in spent.iter().rev() {
        smt::remove(nullifiers, nf)?;
    }
    Ok(())
}

fn insert_all<S: SmtStore + ?Sized>(store: &mut S, nfs: &[Nullifier]) -> Result<(), LedgerError> {
    for (i, nf) in nfs.iter().enumerate() {
        if let Err(e) = smt::insert(store, nf) {
            remove_all(store, &nfs[..i])?;
            return Err(e);
        }
    }
    Ok(())
}

fn remove_all<S: SmtStore + ?Sized>(store: &mut S, nfs: &[Nullifier]) -> Result<(), LedgerError> {
    for nf in nfs.iter().rev() {
        smt::remove(store, nf)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests;
