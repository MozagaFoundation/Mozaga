//! Transaction aggregation (`TxAggStatement` and `TxAggProof`) over Armored Poseidon.
//!
//! Each `TxAggProof` carries its leaf transactions (`VerifiedTxLeaf`) and their
//! `SpendProof`s. Verification checks:
//! 1. Pinned `vk_hash == canonical_tx_agg_vk_hash()`,
//! 2. `StarkVerifier::verify_transfer` on each leaf `SpendProof` in parallel,
//! 3. Deterministic Armored Poseidon Merkle roots (`tx_merkle_root`, `anchor_set_root`,
//!    `nullifiers_root`, `commitments_root`), 60-bit `total_fee` conservation,
//!    and `tx_count`.

use armored_poseidon::DIGEST_WORDS;
use armored_poseidon::sponge::{ArmoredPoseidonSponge, DomainTag};
use mozaga_crypto::ap_hash_fields;
use mozaga_ledger::ProofVerifier;
use mozaga_primitives::note::{
    TransferStatement, fields_to_hash48, hash48_to_fields, nullifier_to_fields,
};
use mozaga_primitives::{Hash48, Nullifier};
use p3_field::PrimeCharacteristicRing;
use rayon::prelude::*;

use crate::config::Val;

/// Bit width for fee conservation (`0 <= fee < 2^60`, preventing Goldilocks mod-p wrap).
pub const FEE_BITS: usize = 60;

/// Maximum leaf transactions allowed in a single `TxAggProof` (DoS bound).
pub const MAX_AGG_LEAVES: usize = 256;

/// Maximum encoded byte length of one leaf `SpendProof` (`2 MiB`).
pub const MAX_LEAF_PROOF_BYTES: usize = 2 << 20;

/// Number of public Goldilocks elements in `TxAggStatement`:
/// `vk_hash (6) + tx_root (6) + anchor_root (6) + nf_root (6) + cm_root (6) + fee (1) + tx_count (1) = 32`.
pub const NUM_PUBLIC_VALUES: usize = 5 * DIGEST_WORDS + 2;

/// Canonical running Armored Poseidon accumulator over a strictly sorted,
/// duplicate-free sequence of nullifiers (`DomainTag::BLOCK_STATE`, len 9 per step).
///
/// Empty slice maps to `[0u8; 48]` (`[Val::ZERO; 6]`), matching `TxAggStatement::empty()`.
/// Matches the in-circuit `S_NF_ACC` state of `BlockStateAir` identically.
#[must_use]
pub fn accumulate_nullifiers(sorted_unique_nfs: &[Nullifier]) -> Option<Hash48> {
    let mut acc = [Val::ZERO; DIGEST_WORDS];
    for pair in sorted_unique_nfs.windows(2) {
        if pair[0] >= pair[1] {
            return None;
        }
    }
    let sponge = ArmoredPoseidonSponge::new(DomainTag::BLOCK_STATE);
    for nf in sorted_unique_nfs {
        let kf = nullifier_to_fields(nf)?;
        let mut inp = [Val::ZERO; 9];
        inp[0..6].copy_from_slice(&acc);
        inp[6..9].copy_from_slice(&kf);
        acc = sponge.hash_fixed_fields(&inp);
    }
    Some(fields_to_hash48(&acc))
}

/// Canonical running Armored Poseidon accumulator over an ordered sequence of
/// note commitments (`DomainTag::BLOCK_STATE`, len 12 per step).
///
/// Empty slice maps to `[0u8; 48]` (`[Val::ZERO; 6]`), matching `TxAggStatement::empty()`.
/// Matches the in-circuit `S_CM_ACC` state of `BlockStateAir` identically.
#[must_use]
pub fn accumulate_commitments(cms: &[Hash48]) -> Option<Hash48> {
    let mut acc = [Val::ZERO; DIGEST_WORDS];
    let sponge = ArmoredPoseidonSponge::new(DomainTag::BLOCK_STATE);
    for cm in cms {
        let cf = hash48_to_fields(cm)?;
        let mut inp = [Val::ZERO; 12];
        inp[0..6].copy_from_slice(&acc);
        inp[6..12].copy_from_slice(&cf);
        acc = sponge.hash_fixed_fields(&inp);
    }
    Some(fields_to_hash48(&acc))
}

/// Balanced binary Merkle fold over a non-empty list of `Hash48` digests using `combine_hash48`
/// (odd last node paired with `[0u8; 48]`).
#[must_use]
fn fold_hash48_merkle(items: &[Hash48]) -> Option<Hash48> {
    if items.is_empty() {
        return Some([0u8; 48]);
    }
    let zero = [0u8; 48];
    let mut layer = items.to_vec();
    while layer.len() > 1 {
        let mut next = Vec::with_capacity(layer.len().div_ceil(2));
        for pair in layer.chunks(2) {
            if pair.len() == 2 {
                next.push(combine_hash48(&pair[0], &pair[1])?);
            } else {
                next.push(combine_hash48(&pair[0], &zero)?);
            }
        }
        layer = next;
    }
    layer.into_iter().next()
}

/// Canonical pinned verification key digest for `SpendAir` + `TxAggProof`.
#[must_use]
pub fn canonical_tx_agg_vk_hash() -> Hash48 {
    let tag = b"MZ4-VK-SPEND-AGG-V2";
    let elems: Vec<Val> = tag.iter().map(|&b| Val::from_u64(u64::from(b))).collect();
    ap_hash_fields(DomainTag::TX_AGG, &elems)
}

/// Public statement of a single transaction or aggregated transaction subtree.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TxAggStatement {
    pub vk_hash: Hash48,
    pub tx_merkle_root: Hash48,
    pub anchor_set_root: Hash48,
    pub nullifiers_root: Hash48,
    pub commitments_root: Hash48,
    pub total_fee: u64,
    pub tx_count: u64,
}

impl TxAggStatement {
    /// Canonical empty-block statement (0 transactions, 0 fees).
    #[must_use]
    pub fn empty() -> Self {
        Self {
            vk_hash: canonical_tx_agg_vk_hash(),
            tx_merkle_root: [0u8; 48],
            anchor_set_root: [0u8; 48],
            nullifiers_root: [0u8; 48],
            commitments_root: [0u8; 48],
            total_fee: 0,
            tx_count: 0,
        }
    }

    /// Build the canonical `TxAggStatement` over an ordered block/subtree of verified transfers.
    ///
    /// - `tx_merkle_root` and `anchor_set_root` are balanced binary `combine_hash48` folds.
    /// - `nullifiers_root` is `accumulate_nullifiers` over all nullifiers sorted and strictly
    ///   deduplicated (matching `BlockStateAir`'s in-circuit `NF_ACC`).
    /// - `commitments_root` is `accumulate_commitments` over all output commitments in tx order
    ///   (matching `BlockStateAir`'s in-circuit `TX_CM_ACC`).
    #[must_use]
    pub fn from_transfers(
        vk_hash: Hash48,
        transfers: &[(Hash48, &TransferStatement)],
    ) -> Option<Self> {
        let _ = hash48_to_fields(&vk_hash)?;
        if transfers.is_empty() {
            return Some(Self {
                vk_hash,
                tx_merkle_root: [0u8; 48],
                anchor_set_root: [0u8; 48],
                nullifiers_root: [0u8; 48],
                commitments_root: [0u8; 48],
                total_fee: 0,
                tx_count: 0,
            });
        }
        let mut txids = Vec::with_capacity(transfers.len());
        let mut anchors = Vec::with_capacity(transfers.len());
        let mut all_nfs = Vec::new();
        let mut all_cms = Vec::new();
        let mut total_fee = 0u64;

        for &(txid, st) in transfers {
            if st.fee >= (1u64 << FEE_BITS) || st.nullifiers.is_empty() || st.commitments.is_empty()
            {
                return None;
            }
            let _ = hash48_to_fields(&txid)?;
            let _ = hash48_to_fields(&st.anchor)?;
            total_fee = total_fee.checked_add(st.fee)?;
            if total_fee >= (1u64 << FEE_BITS) {
                return None;
            }
            txids.push(txid);
            anchors.push(st.anchor);
            all_nfs.extend_from_slice(&st.nullifiers);
            all_cms.extend_from_slice(&st.commitments);
        }

        all_nfs.sort_unstable();
        let nullifiers_root = accumulate_nullifiers(&all_nfs)?;
        let commitments_root = accumulate_commitments(&all_cms)?;
        let tx_merkle_root = fold_hash48_merkle(&txids)?;
        let anchor_set_root = fold_hash48_merkle(&anchors)?;

        Some(Self {
            vk_hash,
            tx_merkle_root,
            anchor_set_root,
            nullifiers_root,
            commitments_root,
            total_fee,
            tx_count: transfers.len() as u64,
        })
    }

    /// Convert a verified leaf transaction (`txid` + `TransferStatement`) into a
    /// canonical `TxAggStatement` (`tx_count = 1`).
    #[must_use]
    pub fn from_leaf_transfer(
        vk_hash: Hash48,
        txid: Hash48,
        st: &TransferStatement,
    ) -> Option<Self> {
        Self::from_transfers(vk_hash, &[(txid, st)])
    }

    /// Encode this statement into its exact 32 Goldilocks public values.
    #[must_use]
    pub fn to_public_values(&self) -> Option<[Val; NUM_PUBLIC_VALUES]> {
        if self.total_fee >= (1u64 << FEE_BITS) {
            return None;
        }
        let vk = hash48_to_fields(&self.vk_hash)?;
        let tx = hash48_to_fields(&self.tx_merkle_root)?;
        let anc = hash48_to_fields(&self.anchor_set_root)?;
        let nf = hash48_to_fields(&self.nullifiers_root)?;
        let cm = hash48_to_fields(&self.commitments_root)?;

        let mut pv = [Val::ZERO; NUM_PUBLIC_VALUES];
        pv[0..6].copy_from_slice(&vk);
        pv[6..12].copy_from_slice(&tx);
        pv[12..18].copy_from_slice(&anc);
        pv[18..24].copy_from_slice(&nf);
        pv[24..30].copy_from_slice(&cm);
        pv[30] = Val::from_u64(self.total_fee);
        pv[31] = Val::from_u64(self.tx_count);
        Some(pv)
    }

    /// Armored Poseidon digest of all 32 statement elements (`DomainTag::TX_AGG`, len 32).
    #[must_use]
    pub fn digest(&self) -> Option<[Val; DIGEST_WORDS]> {
        let pv = self.to_public_values()?;
        Some(ArmoredPoseidonSponge::new(DomainTag::TX_AGG).hash_fixed_fields(&pv))
    }

    /// Armored Poseidon `Hash48` digest of this statement (`tx_agg_statement_hash` in `BlockStateStatement`).
    #[must_use]
    pub fn digest_hash48(&self) -> Option<Hash48> {
        Some(fields_to_hash48(&self.digest()?))
    }

    /// Combine two child statements `(left, right)` deterministically into their parent.
    #[must_use]
    pub fn merge(left: &Self, right: &Self) -> Option<Self> {
        if left.vk_hash != right.vk_hash || left.vk_hash != canonical_tx_agg_vk_hash() {
            return None;
        }
        if left.total_fee >= (1u64 << FEE_BITS) || right.total_fee >= (1u64 << FEE_BITS) {
            return None;
        }
        let total_fee = left.total_fee.checked_add(right.total_fee)?;
        if total_fee >= (1u64 << FEE_BITS) {
            return None;
        }
        let tx_count = left.tx_count.checked_add(right.tx_count)?;

        Some(Self {
            vk_hash: left.vk_hash,
            tx_merkle_root: combine_hash48(&left.tx_merkle_root, &right.tx_merkle_root)?,
            anchor_set_root: combine_hash48(&left.anchor_set_root, &right.anchor_set_root)?,
            nullifiers_root: combine_hash48(&left.nullifiers_root, &right.nullifiers_root)?,
            commitments_root: combine_hash48(&left.commitments_root, &right.commitments_root)?,
            total_fee,
            tx_count,
        })
    }

    /// Canonical binary encoding (`5 * 48 + 2 * 8 = 256` bytes).
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(5 * 48 + 16);
        out.extend_from_slice(&self.vk_hash);
        out.extend_from_slice(&self.tx_merkle_root);
        out.extend_from_slice(&self.anchor_set_root);
        out.extend_from_slice(&self.nullifiers_root);
        out.extend_from_slice(&self.commitments_root);
        out.extend_from_slice(&self.total_fee.to_le_bytes());
        out.extend_from_slice(&self.tx_count.to_le_bytes());
        out
    }

    /// Decode from canonical 256-byte encoding.
    #[must_use]
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != 5 * 48 + 16 {
            return None;
        }
        let h = |off: usize| -> Hash48 {
            let mut a = [0u8; 48];
            a.copy_from_slice(&bytes[off..off + 48]);
            a
        };
        let mut f_buf = [0u8; 8];
        f_buf.copy_from_slice(&bytes[240..248]);
        let mut c_buf = [0u8; 8];
        c_buf.copy_from_slice(&bytes[248..256]);
        let st = Self {
            vk_hash: h(0),
            tx_merkle_root: h(48),
            anchor_set_root: h(96),
            nullifiers_root: h(144),
            commitments_root: h(192),
            total_fee: u64::from_le_bytes(f_buf),
            tx_count: u64::from_le_bytes(c_buf),
        };
        let _ = st.to_public_values()?;
        Some(st)
    }
}

/// Binary Armored Poseidon hash of two `Hash48` digests under `DomainTag::TX_AGG` (len 12).
#[must_use]
pub fn combine_hash48(left: &Hash48, right: &Hash48) -> Option<Hash48> {
    let lf = hash48_to_fields(left)?;
    let rf = hash48_to_fields(right)?;
    let mut inp = [Val::ZERO; 12];
    inp[..6].copy_from_slice(&lf);
    inp[6..12].copy_from_slice(&rf);
    let out = ArmoredPoseidonSponge::new(DomainTag::TX_AGG).hash_fixed_fields(&inp);
    Some(fields_to_hash48(&out))
}

/// Deterministic balanced binary Merkle fold over a non-empty list of leaf statements.
#[must_use]
pub fn fold_leaf_statements(leaves: &[TxAggStatement]) -> Option<TxAggStatement> {
    if leaves.is_empty() {
        return Some(TxAggStatement::empty());
    }
    let mut layer = leaves.to_vec();
    while layer.len() > 1 {
        let mut next = Vec::with_capacity(layer.len().div_ceil(2));
        for pair in layer.chunks(2) {
            if pair.len() == 2 {
                next.push(TxAggStatement::merge(&pair[0], &pair[1])?);
            } else {
                // Canonical odd-node promotion: pair with empty identity statement.
                next.push(TxAggStatement::merge(&pair[0], &TxAggStatement::empty())?);
            }
        }
        layer = next;
    }
    layer.into_iter().next()
}

/// Single verified leaf transaction carried inside `TxAggProof`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedTxLeaf {
    pub txid: Hash48,
    pub statement: TransferStatement,
    /// Real zero-knowledge `HidingFriPcs` `SpendProof` bytes.
    pub spend_proof_bytes: Vec<u8>,
}

impl VerifiedTxLeaf {
    /// Verify a real `mozaga_zk::SpendProof` via `StarkVerifier` and build a `VerifiedTxLeaf`.
    pub fn verify_and_new(
        verifier: &mozaga_zk::StarkVerifier,
        txid: Hash48,
        statement: TransferStatement,
        spend_proof_bytes: Vec<u8>,
    ) -> Result<Self, &'static str> {
        if spend_proof_bytes.len() > MAX_LEAF_PROOF_BYTES {
            return Err("SpendProof exceeds max allowed size");
        }
        if !verifier.verify_transfer(&statement, &spend_proof_bytes) {
            return Err("invalid leaf SpendProof");
        }
        if TxAggStatement::from_leaf_transfer(canonical_tx_agg_vk_hash(), txid, &statement)
            .is_none()
        {
            return Err("non-canonical leaf statement");
        }
        Ok(Self {
            txid,
            statement,
            spend_proof_bytes,
        })
    }

    /// Encode canonically into `out`.
    pub fn encode_into(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.txid);
        out.extend_from_slice(&self.statement.anchor);
        out.extend_from_slice(&(self.statement.nullifiers.len() as u16).to_le_bytes());
        for nf in &self.statement.nullifiers {
            out.extend_from_slice(nf);
        }
        out.extend_from_slice(&(self.statement.commitments.len() as u16).to_le_bytes());
        for cm in &self.statement.commitments {
            out.extend_from_slice(cm);
        }
        out.extend_from_slice(&self.statement.fee.to_le_bytes());
        out.extend_from_slice(&self.statement.binding);
        out.extend_from_slice(&(self.spend_proof_bytes.len() as u32).to_le_bytes());
        out.extend_from_slice(&self.spend_proof_bytes);
    }

    /// Decode canonically from `&mut &[u8]`.
    #[must_use]
    pub fn decode_from(cur: &mut &[u8]) -> Option<Self> {
        fn take<'a>(c: &mut &'a [u8], n: usize) -> Option<&'a [u8]> {
            if c.len() < n {
                return None;
            }
            let (head, tail) = c.split_at(n);
            *c = tail;
            Some(head)
        }
        let txid: Hash48 = take(cur, 48)?.try_into().ok()?;
        let anchor: Hash48 = take(cur, 48)?.try_into().ok()?;
        let nf_len = u16::from_le_bytes(take(cur, 2)?.try_into().ok()?) as usize;
        if nf_len == 0 || nf_len > 16 {
            return None;
        }
        let mut nullifiers = Vec::with_capacity(nf_len);
        for _ in 0..nf_len {
            let nf: Nullifier = take(cur, 24)?.try_into().ok()?;
            nullifiers.push(nf);
        }
        let cm_len = u16::from_le_bytes(take(cur, 2)?.try_into().ok()?) as usize;
        if cm_len == 0 || cm_len > 16 {
            return None;
        }
        let mut commitments = Vec::with_capacity(cm_len);
        for _ in 0..cm_len {
            let cm: Hash48 = take(cur, 48)?.try_into().ok()?;
            commitments.push(cm);
        }
        let fee = u64::from_le_bytes(take(cur, 8)?.try_into().ok()?);
        let binding: Hash48 = take(cur, 48)?.try_into().ok()?;
        let plen = u32::from_le_bytes(take(cur, 4)?.try_into().ok()?) as usize;
        if plen > MAX_LEAF_PROOF_BYTES {
            return None;
        }
        let spend_proof_bytes = take(cur, plen)?.to_vec();
        Some(Self {
            txid,
            statement: TransferStatement {
                anchor,
                nullifiers,
                commitments,
                fee,
                binding,
            },
            spend_proof_bytes,
        })
    }
}

/// Cryptographically sound proof-carrying transaction aggregation (`TxAggProof`).
///
/// Carries the real zero-knowledge `SpendProof`s for every leaf transaction and
/// commits their exact Armored Poseidon Merkle roots in `statement`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TxAggProof {
    pub statement: TxAggStatement,
    pub leaves: Vec<VerifiedTxLeaf>,
}

impl TxAggProof {
    /// Canonical empty-block aggregation (0 transactions).
    #[must_use]
    pub fn empty() -> Self {
        Self {
            statement: TxAggStatement::empty(),
            leaves: Vec::new(),
        }
    }

    /// Build a verified `TxAggProof` from a list of leaf transactions, verifying
    /// every real `SpendProof` in parallel with `StarkVerifier`.
    pub fn build(
        verifier: &mozaga_zk::StarkVerifier,
        leaves: Vec<VerifiedTxLeaf>,
    ) -> Result<Self, String> {
        if leaves.len() > MAX_AGG_LEAVES {
            return Err(format!(
                "TxAggProof leaf count {} exceeds max {}",
                leaves.len(),
                MAX_AGG_LEAVES
            ));
        }
        if leaves.is_empty() {
            return Ok(Self::empty());
        }
        let vk = canonical_tx_agg_vk_hash();
        leaves.par_iter().try_for_each(|leaf| {
            if leaf.spend_proof_bytes.len() > MAX_LEAF_PROOF_BYTES {
                return Err("leaf SpendProof too large".to_string());
            }
            if !verifier.verify_transfer(&leaf.statement, &leaf.spend_proof_bytes) {
                return Err("invalid leaf SpendProof".to_string());
            }
            TxAggStatement::from_leaf_transfer(vk, leaf.txid, &leaf.statement)
                .ok_or_else(|| "non-canonical leaf statement".to_string())?;
            Ok(())
        })?;

        let pairs: Vec<(Hash48, &TransferStatement)> =
            leaves.iter().map(|l| (l.txid, &l.statement)).collect();
        let statement = TxAggStatement::from_transfers(vk, &pairs).ok_or_else(|| {
            "failed to build canonical TxAggStatement (duplicate nullifier or overflow)".to_string()
        })?;
        Ok(Self { statement, leaves })
    }

    /// Merge two already-verified `TxAggProof` subtrees into a single verified `TxAggProof`.
    pub fn merge(
        verifier: &mozaga_zk::StarkVerifier,
        left: &Self,
        right: &Self,
    ) -> Result<Self, String> {
        if left.leaves.len() + right.leaves.len() > MAX_AGG_LEAVES {
            return Err("merged TxAggProof exceeds MAX_AGG_LEAVES".into());
        }
        let mut combined = Vec::with_capacity(left.leaves.len() + right.leaves.len());
        combined.extend(left.leaves.iter().cloned());
        combined.extend(right.leaves.iter().cloned());
        Self::build(verifier, combined)
    }

    /// Canonical binary encoding for P2P message `23` (`AggSubtreeProof`).
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = self.statement.encode();
        out.extend_from_slice(&(self.leaves.len() as u16).to_le_bytes());
        for leaf in &self.leaves {
            leaf.encode_into(&mut out);
        }
        out
    }

    /// Decode from canonical binary encoding with strict DoS size & leaf caps.
    #[must_use]
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < 256 + 2 {
            return None;
        }
        let statement = TxAggStatement::decode(&bytes[..256])?;
        let mut cur = &bytes[256..];
        let count = u16::from_le_bytes([cur[0], cur[1]]) as usize;
        cur = &cur[2..];
        if count > MAX_AGG_LEAVES {
            return None;
        }
        let mut leaves = Vec::with_capacity(count);
        for _ in 0..count {
            leaves.push(VerifiedTxLeaf::decode_from(&mut cur)?);
        }
        if !cur.is_empty() {
            return None;
        }
        Some(Self { statement, leaves })
    }
}

/// Cryptographically verify a `TxAggProof` by checking pinned `vk_hash`,
/// verifying EVERY leaf `SpendProof` via `StarkVerifier::verify_transfer`, and
/// recomputing all 4 Armored Poseidon Merkle roots, `total_fee`, and `tx_count`.
#[must_use]
pub fn verify_tx_agg(agg: &TxAggProof, verifier: &mozaga_zk::StarkVerifier) -> bool {
    let vk = canonical_tx_agg_vk_hash();
    if agg.statement.vk_hash != vk || agg.leaves.len() > MAX_AGG_LEAVES {
        return false;
    }
    if agg.leaves.is_empty() {
        return agg.statement == TxAggStatement::empty();
    }
    if agg.statement.tx_count != agg.leaves.len() as u64 {
        return false;
    }
    let all_valid = agg.leaves.par_iter().all(|leaf| {
        leaf.spend_proof_bytes.len() <= MAX_LEAF_PROOF_BYTES
            && verifier.verify_transfer(&leaf.statement, &leaf.spend_proof_bytes)
            && TxAggStatement::from_leaf_transfer(vk, leaf.txid, &leaf.statement).is_some()
    });
    if !all_valid {
        return false;
    }
    let pairs: Vec<(Hash48, &TransferStatement)> =
        agg.leaves.iter().map(|l| (l.txid, &l.statement)).collect();
    let Some(expected) = TxAggStatement::from_transfers(vk, &pairs) else {
        return false;
    };
    expected == agg.statement
}
