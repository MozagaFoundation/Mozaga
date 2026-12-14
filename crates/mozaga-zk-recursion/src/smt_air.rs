//! `BlockStateAir`: deterministic-FSM STARK proving compressed nullifier SMT
//! non-membership and sorted batch insertion, depth-32 `CommitmentTree` appends,
//! in-circuit `TxAggStatement` batch/fee binding, and emission/treasury-split
//! conservation over Armored Poseidon (`>= 144` proven Johnson-bound bits, max degree 3).
//!
//! Every row executes inside a 12-state one-hot FSM (`S_IDLE`, `S_SMT_BYTECHK`,
//! `S_NF_ACC`, `S_SMT_LEAF`, `S_SMT_OTHER_LEAF`, `S_SMT_SPLIT`, `S_SMT_STEP_OLD/NEW`,
//! `S_CM_ACC`, `S_CM_STEP_OLD/NEW/EMPTY`). Rows `0..12` are pinned to `S_IDLE` via
//! periodic columns for the 6-permutation `TxAggStatement::digest()` reconstruction,
//! 60-bit monetary range checks, the 10% treasury floor split, and public metadata
//! bindings; see [`col`] for column layout.

use std::borrow::Cow;

use armored_poseidon::air::{MAX_DEGREE as AP_MAX_DEGREE, perm_air};
use armored_poseidon::challenger::TranscriptDomain;
use armored_poseidon::sponge::{
    ArmoredPoseidonSponge, DomainTag, MODE_FIXED_FIELDS, initial_state,
};
use armored_poseidon::{DIGEST_WORDS, RATE, WIDTH as AP_WIDTH};
use mozaga_ledger::smt::{SmtInsertWitness, key_bit, verify_insert_witness};
use mozaga_ledger::tree::{CommitmentTree, DEPTH as CM_TREE_DEPTH};
use mozaga_primitives::note::{fields_to_hash48, hash48_to_fields, nullifier_to_fields};
use mozaga_primitives::{Hash48, Nullifier};
use p3_air::{Air, AirBuilder, BaseAir, WindowAccess};
use p3_field::{Field, PrimeCharacteristicRing};
use p3_matrix::dense::RowMajorMatrix;

use crate::config::{
    RECURSIVE_TARGET_SECURITY_BITS, RecursiveFriSettings, RecursiveProof, Val,
    proven_recursive_bits, recursive_config,
};
use crate::merge_air::{TxAggStatement, canonical_tx_agg_vk_hash};

/// Maximum algebraic degree of `BlockStateAir` (`3`).
pub const MAX_DEGREE: usize = AP_MAX_DEGREE;

/// Minimum trace log-height (`64` rows, leaving `>= 52` rows after the 12 reserved
/// periodic monetary/metadata rows `0..12`).
pub const MIN_STATE_LOG_HEIGHT: usize = 6;

/// Maximum accepted trace log-height (`2^18 = 262,144` rows).
pub const MAX_STATE_LOG_HEIGHT: usize = 18;

/// Number of reserved initial `S_IDLE` rows for periodic monetary & metadata bindings.
pub const RESERVED_HEADER_ROWS: usize = 12;

/// Bit width enforced on all monetary fields (`< 2^60`, zero mod-p wrap).
const AMOUNT_BITS: usize = 60;

/// Public-value count of `BlockStateStatement`:
/// `prev_nf_root(6) + next_nf_root(6) + prev_cm_root(6) + next_cm_root(6) +
///  tx_agg_hash(6) + recent_roots_hash(6) +
///  prev_tree_size(1) + next_tree_size(1) + height(1) +
///  total_fees(1) + block_reward(1) + treasury_share(1) + treasury_claim(1) +
///  prev_minted(1) + next_minted(1) + prev_treasury(1) + next_treasury(1) + coinbase_amount(1) +
///  matured_commitments_hash(6) = 54`.
pub const NUM_STATE_PUBLIC_VALUES: usize = 7 * DIGEST_WORDS + 12;

/// Public statement of a block's complete ledger state transition.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlockStateStatement {
    pub prev_nullifier_root: Hash48,
    pub next_nullifier_root: Hash48,
    pub prev_commitment_root: Hash48,
    pub next_commitment_root: Hash48,
    pub tx_agg_statement_hash: Hash48,
    pub recent_roots_hash: Hash48,
    /// Running Armored Poseidon accumulator (`accumulate_commitments`) over matured
    /// coinbase/treasury commitments appended after transaction outputs (`[0; 48]` if none).
    pub matured_commitments_hash: Hash48,
    pub prev_tree_size: u64,
    pub next_tree_size: u64,
    pub height: u64,
    pub total_fees: u64,
    pub block_reward: u64,
    pub treasury_share: u64,
    pub treasury_claim: u64,
    pub prev_minted: u64,
    pub next_minted: u64,
    pub prev_treasury_unclaimed: u64,
    pub next_treasury_unclaimed: u64,
    pub coinbase_amount: u64,
}

impl BlockStateStatement {
    /// Encode into 54 canonical Goldilocks field elements (`None` if any hash
    /// has a non-canonical limb `>= p`, tree size `>= 2^32`, or any monetary field `>= 2^60`).
    #[must_use]
    pub fn to_public_values(&self) -> Option<[Val; NUM_STATE_PUBLIC_VALUES]> {
        let cap = 1u64 << AMOUNT_BITS;
        for &amt in &[
            self.total_fees,
            self.block_reward,
            self.treasury_share,
            self.treasury_claim,
            self.prev_minted,
            self.next_minted,
            self.prev_treasury_unclaimed,
            self.next_treasury_unclaimed,
            self.coinbase_amount,
        ] {
            if amt >= cap {
                return None;
            }
        }
        if self.prev_tree_size >= (1u64 << CM_TREE_DEPTH)
            || self.next_tree_size > (1u64 << CM_TREE_DEPTH)
            || self.next_tree_size < self.prev_tree_size
        {
            return None;
        }
        let mut pv = [Val::ZERO; NUM_STATE_PUBLIC_VALUES];
        pv[0..6].copy_from_slice(&hash48_to_fields(&self.prev_nullifier_root)?);
        pv[6..12].copy_from_slice(&hash48_to_fields(&self.next_nullifier_root)?);
        pv[12..18].copy_from_slice(&hash48_to_fields(&self.prev_commitment_root)?);
        pv[18..24].copy_from_slice(&hash48_to_fields(&self.next_commitment_root)?);
        pv[24..30].copy_from_slice(&hash48_to_fields(&self.tx_agg_statement_hash)?);
        pv[30..36].copy_from_slice(&hash48_to_fields(&self.recent_roots_hash)?);
        pv[36] = Val::from_u64(self.prev_tree_size);
        pv[37] = Val::from_u64(self.next_tree_size);
        pv[38] = Val::from_u64(self.height);
        pv[39] = Val::from_u64(self.total_fees);
        pv[40] = Val::from_u64(self.block_reward);
        pv[41] = Val::from_u64(self.treasury_share);
        pv[42] = Val::from_u64(self.treasury_claim);
        pv[43] = Val::from_u64(self.prev_minted);
        pv[44] = Val::from_u64(self.next_minted);
        pv[45] = Val::from_u64(self.prev_treasury_unclaimed);
        pv[46] = Val::from_u64(self.next_treasury_unclaimed);
        pv[47] = Val::from_u64(self.coinbase_amount);
        pv[48..54].copy_from_slice(&hash48_to_fields(&self.matured_commitments_hash)?);
        Some(pv)
    }

    /// Armored Poseidon digest of this block state statement (`DomainTag::BLOCK_STATE`).
    #[must_use]
    pub fn digest(&self) -> Option<Hash48> {
        let pv = self.to_public_values()?;
        let out = ArmoredPoseidonSponge::new(DomainTag::BLOCK_STATE).hash_fixed_fields(&pv);
        Some(fields_to_hash48(&out))
    }

    /// Canonical binary encoding (`7 * 48 + 12 * 8 = 432` bytes).
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(7 * 48 + 12 * 8);
        out.extend_from_slice(&self.prev_nullifier_root);
        out.extend_from_slice(&self.next_nullifier_root);
        out.extend_from_slice(&self.prev_commitment_root);
        out.extend_from_slice(&self.next_commitment_root);
        out.extend_from_slice(&self.tx_agg_statement_hash);
        out.extend_from_slice(&self.recent_roots_hash);
        out.extend_from_slice(&self.matured_commitments_hash);
        for v in [
            self.prev_tree_size,
            self.next_tree_size,
            self.height,
            self.total_fees,
            self.block_reward,
            self.treasury_share,
            self.treasury_claim,
            self.prev_minted,
            self.next_minted,
            self.prev_treasury_unclaimed,
            self.next_treasury_unclaimed,
            self.coinbase_amount,
        ] {
            out.extend_from_slice(&v.to_le_bytes());
        }
        out
    }

    /// Decode from canonical 432-byte encoding.
    #[must_use]
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != 7 * 48 + 12 * 8 {
            return None;
        }
        let h = |off: usize| -> Hash48 {
            let mut a = [0u8; 48];
            a.copy_from_slice(&bytes[off..off + 48]);
            a
        };
        let u = |idx: usize| -> u64 {
            let off = 7 * 48 + idx * 8;
            let mut a = [0u8; 8];
            a.copy_from_slice(&bytes[off..off + 8]);
            u64::from_le_bytes(a)
        };
        let st = Self {
            prev_nullifier_root: h(0),
            next_nullifier_root: h(48),
            prev_commitment_root: h(96),
            next_commitment_root: h(144),
            tx_agg_statement_hash: h(192),
            recent_roots_hash: h(240),
            matured_commitments_hash: h(288),
            prev_tree_size: u(0),
            next_tree_size: u(1),
            height: u(2),
            total_fees: u(3),
            block_reward: u(4),
            treasury_share: u(5),
            treasury_claim: u(6),
            prev_minted: u(7),
            next_minted: u(8),
            prev_treasury_unclaimed: u(9),
            next_treasury_unclaimed: u(10),
            coinbase_amount: u(11),
        };
        let _ = st.to_public_values()?;
        Some(st)
    }
}

/// Witness for a single depth-32 `CommitmentTree` sequential append (`old_root -> new_root`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CmAppendWitness {
    pub position: u64,
    pub commitment: Hash48,
    /// Exact sibling hashes at levels `0..32` (for right-side empty slots, equals `EMPTY_SUBTREE[level]`).
    pub siblings: [Hash48; CM_TREE_DEPTH],
    pub old_root: Hash48,
    pub new_root: Hash48,
}

/// Extract a verified `CmAppendWitness` from `tree` and append `cm` to `tree`.
pub fn append_commitment_with_witness(
    tree: &mut CommitmentTree,
    cm: Hash48,
) -> Result<CmAppendWitness, String> {
    let old_root = tree.root();
    let position = tree.size();
    let wit = mozaga_ledger::tree::Witness::for_next_leaf(tree, cm);
    let siblings = wit.path().siblings;
    tree.append(cm).map_err(|e| format!("tree append: {e:?}"))?;
    let new_root = tree.root();
    Ok(CmAppendWitness {
        position,
        commitment: cm,
        siblings,
        old_root,
        new_root,
    })
}

/// Complete block state witness consumed by `BlockStateAir`.
#[derive(Debug, Clone)]
pub struct BlockStateWitness {
    pub statement: BlockStateStatement,
    /// Verified transaction-aggregation statement whose digest is bound in-circuit
    /// to `statement.tx_agg_statement_hash`, `statement.total_fees`, `smt_witnesses`,
    /// and `cm_appends`.
    pub tx_agg_statement: TxAggStatement,
    /// Strictly sorted (`nf_0 < nf_1 < ... < nf_{m-1}`) compressed SMT non-membership + insertion witnesses.
    pub smt_witnesses: Vec<SmtInsertWitness>,
    /// Sequential `CommitmentTree` append witnesses for transaction outputs (committed into `TX_CM_ACC`).
    pub cm_appends: Vec<CmAppendWitness>,
    /// Sequential `CommitmentTree` append witnesses for matured coinbase/treasury commitments
    /// appended after transaction outputs (committed into `MATURED_CM_ACC == statement.matured_commitments_hash`).
    pub matured_cm_appends: Vec<CmAppendWitness>,
}

/// Proven block state transition (`BlockStateAir` STARK >= 144 proven bits).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlockStateProof {
    pub statement: BlockStateStatement,
    pub log_height: usize,
    pub proof_bytes: Vec<u8>,
    pub trace_commit: [Val; DIGEST_WORDS],
}

impl BlockStateProof {
    /// Canonical binary encoding for storage and P2P transfer.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let st = self.statement.encode();
        let mut out = Vec::with_capacity(st.len() + 1 + 4 + self.proof_bytes.len() + 48);
        out.extend_from_slice(&st);
        out.push(self.log_height as u8);
        out.extend_from_slice(&(self.proof_bytes.len() as u32).to_le_bytes());
        out.extend_from_slice(&self.proof_bytes);
        out.extend_from_slice(&fields_to_hash48(&self.trace_commit));
        out
    }

    /// Decode from canonical binary encoding (bounded by `max_proof_bytes`).
    #[must_use]
    pub fn decode(bytes: &[u8], max_proof_bytes: usize) -> Option<Self> {
        const ST_LEN: usize = 7 * 48 + 12 * 8;
        if bytes.len() < ST_LEN + 1 + 4 + 48 {
            return None;
        }
        let statement = BlockStateStatement::decode(&bytes[..ST_LEN])?;
        let log_height = usize::from(bytes[ST_LEN]);
        if !(MIN_STATE_LOG_HEIGHT..=MAX_STATE_LOG_HEIGHT).contains(&log_height) {
            return None;
        }
        let mut len_buf = [0u8; 4];
        len_buf.copy_from_slice(&bytes[ST_LEN + 1..ST_LEN + 5]);
        let plen = u32::from_le_bytes(len_buf) as usize;
        if plen > max_proof_bytes || bytes.len() != ST_LEN + 5 + plen + 48 {
            return None;
        }
        let proof_bytes = bytes[ST_LEN + 5..ST_LEN + 5 + plen].to_vec();
        let mut tc_bytes = [0u8; 48];
        tc_bytes.copy_from_slice(&bytes[ST_LEN + 5 + plen..]);
        let trace_commit = hash48_to_fields(&tc_bytes)?;
        Some(Self {
            statement,
            log_height,
            proof_bytes,
            trace_commit,
        })
    }
}

/// Column layout of `BlockStateAir` (`perm_air` 412 cols + deterministic FSM registers = 809 cols).
pub mod col {
    use armored_poseidon::air::perm_air::PERM_WIDTH;

    use super::AMOUNT_BITS;

    // 12-state one-hot FSM.
    pub const S_IDLE: usize = PERM_WIDTH;
    pub const S_SMT_BYTECHK: usize = S_IDLE + 1;
    pub const S_NF_ACC: usize = S_SMT_BYTECHK + 1;
    pub const S_SMT_LEAF: usize = S_NF_ACC + 1;
    pub const S_SMT_OTHER_LEAF: usize = S_SMT_LEAF + 1;
    pub const S_SMT_SPLIT: usize = S_SMT_OTHER_LEAF + 1;
    pub const S_SMT_STEP_OLD: usize = S_SMT_SPLIT + 1;
    pub const S_SMT_STEP_NEW: usize = S_SMT_STEP_OLD + 1;
    pub const S_CM_ACC: usize = S_SMT_STEP_NEW + 1;
    pub const S_CM_STEP_OLD: usize = S_CM_ACC + 1;
    pub const S_CM_STEP_NEW: usize = S_CM_STEP_OLD + 1;
    pub const S_CM_STEP_EMPTY: usize = S_CM_STEP_NEW + 1;

    // Algebraically constrained degree-reducing helper flags.
    pub const PHASE: usize = S_CM_STEP_EMPTY + 1;
    pub const CHK_TARGET: usize = PHASE + 1;
    pub const SUB: usize = CHK_TARGET + 1; // 4 one-hot bits
    pub const IS_SUB3_NF: usize = SUB + 4;
    pub const IS_SUB3_OTH: usize = IS_SUB3_NF + 1;
    pub const NF_ACC_P0: usize = IS_SUB3_OTH + 1;
    pub const NF_ACC_P1: usize = NF_ACC_P0 + 1;
    pub const CM_ACC_P0: usize = NF_ACC_P1 + 1;
    pub const CM_ACC_P1: usize = CM_ACC_P0 + 1;
    pub const DO_UPD_TX_CM: usize = CM_ACC_P1 + 1;
    pub const DO_UPD_MATURED_CM: usize = DO_UPD_TX_CM + 1;
    pub const HAS_EXISTING: usize = DO_UPD_MATURED_CM + 1;
    pub const NO_EXIST_LEAF: usize = HAS_EXISTING + 1;
    pub const DO_SORT: usize = NO_EXIST_LEAF + 1;
    pub const IS_SPLIT_START: usize = DO_SORT + 1;
    pub const SPLIT_P0: usize = IS_SPLIT_START + 1;
    pub const SPLIT_P1: usize = SPLIT_P0 + 1;
    pub const SPLIT_AT_STOP: usize = SPLIT_P1 + 1;
    pub const SMT_OLD_P0: usize = SPLIT_AT_STOP + 1;
    pub const SMT_OLD_P1: usize = SMT_OLD_P0 + 1;
    pub const SMT_NEW_P0: usize = SMT_OLD_P1 + 1;
    pub const SMT_NEW_P1: usize = SMT_NEW_P0 + 1;
    pub const CM_OLD_P0: usize = SMT_NEW_P1 + 1;
    pub const CM_OLD_P1: usize = CM_OLD_P0 + 1;
    pub const CM_NEW_P0: usize = CM_OLD_P1 + 1;
    pub const CM_NEW_P1: usize = CM_NEW_P0 + 1;
    pub const CM_EMP_P0: usize = CM_NEW_P1 + 1;
    pub const CM_EMP_P1: usize = CM_EMP_P0 + 1;
    pub const DO_UPD_SMT: usize = CM_EMP_P1 + 1;
    pub const DO_UPD_CM: usize = DO_UPD_SMT + 1;

    // Persisted state accumulators.
    pub const SMT_ROOT: usize = DO_UPD_CM + 1;
    pub const CM_ROOT: usize = SMT_ROOT + 6;
    pub const TREE_SIZE: usize = CM_ROOT + 6;
    pub const HAS_PREV_NF: usize = TREE_SIZE + 1;
    pub const CM_STARTED: usize = HAS_PREV_NF + 1;
    pub const IS_MATURED_CM: usize = CM_STARTED + 1;
    pub const NF_ACC: usize = IS_MATURED_CM + 1;
    pub const TX_CM_ACC: usize = NF_ACC + 6;
    pub const MATURED_CM_ACC: usize = TX_CM_ACC + 6;
    pub const TX_NF_TARGET: usize = MATURED_CM_ACC + 6;
    pub const TX_CM_TARGET: usize = TX_NF_TARGET + 6;
    pub const PREV_NF_BYTES: usize = TX_CM_TARGET + 6;

    // Active SMT and commitment-tree working registers.
    pub const CUR_OLD: usize = PREV_NF_BYTES + 24;
    pub const CUR_NEW: usize = CUR_OLD + 6;
    pub const SIB: usize = CUR_NEW + 6;
    pub const EMPTY_CUR: usize = SIB + 6;
    pub const KEY_LEAF: usize = EMPTY_CUR + 6;
    pub const DIR: usize = KEY_LEAF + 6;
    pub const OTHER_DIR: usize = DIR + 1;
    pub const DEPTH: usize = OTHER_DIR + 1;
    pub const STOP_DEPTH: usize = DEPTH + 1;
    pub const CM_LEVEL: usize = STOP_DEPTH + 1;
    pub const POS_SHIFT: usize = CM_LEVEL + 1;
    pub const NEXT_POS_SHIFT: usize = POS_SHIFT + 1;

    // Exact zero-check gadgets (`IS_* == 1 <=> expr == 0`).
    pub const IS_DEPTH_ZERO: usize = NEXT_POS_SHIFT + 1;
    pub const INV_DEPTH: usize = IS_DEPTH_ZERO + 1;
    pub const IS_STOP_DEPTH: usize = INV_DEPTH + 1;
    pub const INV_STOP_DIFF: usize = IS_STOP_DEPTH + 1;
    pub const IS_LAST_CM_LVL: usize = INV_STOP_DIFF + 1;
    pub const INV_CM_REM: usize = IS_LAST_CM_LVL + 1;

    // Nullifier key and canonical 24-byte unpacking.
    pub const NF_KEY: usize = INV_CM_REM + 1;
    pub const NF_BYTES: usize = NF_KEY + 3;
    pub const OTHER_NF_BYTES: usize = NF_BYTES + 24;
    pub const IS_MAX_HI: usize = OTHER_NF_BYTES + 24;
    pub const INV_HI_GAP: usize = IS_MAX_HI + 3;

    // Strict 24-byte lexicographic sorting and `key_bit` extraction.
    pub const DIFF_SEL: usize = INV_HI_GAP + 3;
    pub const PREFIX_MATCH: usize = DIFF_SEL + 24;
    pub const SORT_DELTA: usize = PREFIX_MATCH + 24;
    pub const SORT_DELTA_BITS: usize = SORT_DELTA + 1;
    pub const BYTE_SEL: usize = SORT_DELTA_BITS + 8;
    pub const BIT_SEL: usize = BYTE_SEL + 24;
    pub const BIT_PREFIX: usize = BIT_SEL + 8;
    pub const BYTE_BITS: usize = BIT_PREFIX + 8;
    pub const OTHER_BYTE_BITS: usize = BYTE_BITS + 8;
    pub const ACTIVE_BYTE: usize = OTHER_BYTE_BITS + 8;
    pub const OTHER_ACTIVE_BYTE: usize = ACTIVE_BYTE + 1;

    // Monetary 60-bit range decomposition (`AMT_BITS[0..48]` reused by `S_SMT_BYTECHK`).
    pub const AMT_VAL: usize = OTHER_ACTIVE_BYTE + 1;
    pub const AMT_BITS: usize = AMT_VAL + 1;

    // Public metadata binding slots (`tx_agg_statement_hash`, `recent_roots_hash`, `height`).
    pub const PUB_BIND: usize = AMT_BITS + AMOUNT_BITS;
    pub const END: usize = PUB_BIND + 6;
}

pub const STATE_WIDTH: usize = col::END;

mod pc {
    pub const FORCE_IDLE: usize = 0;
    pub const BIND_AMT_0: usize = 1; // 9 periodic cols: rows 0..9 bind pubs[39..48]
    pub const BIND_TREASURY_REM: usize = BIND_AMT_0 + 9; // row 9: 10*share + rem == reward + fees, rem in 0..=9
    pub const BIND_TREASURY_REM_COMP: usize = BIND_TREASURY_REM + 1; // row 10: 9 - rem in 0..=15
    pub const BIND_META_0: usize = BIND_TREASURY_REM_COMP + 1; // row 0: tx_agg_hash + conservation
    pub const BIND_META_1: usize = BIND_META_0 + 1; // row 1: recent_roots_hash
    pub const BIND_META_2: usize = BIND_META_1 + 1; // row 2: height
    pub const BIND_TXAGG_0: usize = BIND_META_2 + 1; // 6 periodic cols: rows 0..6 reconstruct TxAggStatement::digest()
    pub const COUNT: usize = BIND_TXAGG_0 + 6;
}

fn build_state_periodic_columns(log_height: usize) -> Vec<Vec<Val>> {
    let h = 1usize << log_height;
    let mut cols = vec![vec![Val::ZERO; h]; pc::COUNT];
    cols[pc::FORCE_IDLE][..RESERVED_HEADER_ROWS].fill(Val::ONE);
    for i in 0..9 {
        cols[pc::BIND_AMT_0 + i][i] = Val::ONE;
    }
    cols[pc::BIND_TREASURY_REM][9] = Val::ONE;
    cols[pc::BIND_TREASURY_REM_COMP][10] = Val::ONE;
    cols[pc::BIND_META_0][0] = Val::ONE;
    cols[pc::BIND_META_1][1] = Val::ONE;
    cols[pc::BIND_META_2][2] = Val::ONE;
    for b in 0..6 {
        cols[pc::BIND_TXAGG_0 + b][b] = Val::ONE;
    }
    cols
}

/// Degree-3 Armored Poseidon deterministic-FSM `BlockStateAir`
/// (verified at `>= 144` proven Johnson-bound bits).
#[derive(Debug, Clone)]
pub struct BlockStateAir {
    pub log_height: usize,
    periodic: Vec<Vec<Val>>,
}

impl BlockStateAir {
    #[must_use]
    pub fn new(log_height: usize) -> Self {
        assert!(
            (MIN_STATE_LOG_HEIGHT..=MAX_STATE_LOG_HEIGHT).contains(&log_height),
            "BlockStateAir log_height {log_height} out of bounds"
        );
        Self {
            log_height,
            periodic: build_state_periodic_columns(log_height),
        }
    }
}

impl BaseAir<Val> for BlockStateAir {
    fn width(&self) -> usize {
        STATE_WIDTH
    }

    fn num_public_values(&self) -> usize {
        NUM_STATE_PUBLIC_VALUES
    }

    fn periodic_columns(&self) -> Cow<'_, [Vec<Val>]> {
        Cow::Borrowed(&self.periodic)
    }

    fn num_periodic_columns(&self) -> usize {
        pc::COUNT
    }

    fn periodic_statement(&self) -> Vec<u8> {
        let mut s = b"MZ4-BLOCK-STATE-FSM-V3:".to_vec();
        s.extend_from_slice(&(self.log_height as u32).to_le_bytes());
        s
    }

    fn max_constraint_degree(&self) -> Option<usize> {
        Some(MAX_DEGREE)
    }
}

impl<AB: AirBuilder<F = Val>> Air<AB> for BlockStateAir {
    #[allow(clippy::too_many_lines)]
    fn eval(&self, builder: &mut AB) {
        let main = builder.main();
        let local = main.current_slice();
        let next = main.next_slice();
        let per: Vec<AB::Expr> = builder
            .periodic_values()
            .iter()
            .map(|&v| v.into())
            .collect();
        let pubs: Vec<AB::Expr> = builder.public_values().iter().map(|&v| v.into()).collect();

        // 1. Armored Poseidon 68-round permutation on every row (degree 3).
        perm_air::eval_row(builder, local);

        let cur = |c: usize| -> AB::Expr { local[c].into() };
        let nxt = |c: usize| -> AB::Expr { next[c].into() };
        let inp = |k: usize| -> AB::Expr { local[perm_air::COL_INPUT + k].into() };
        let nxt_inp = |k: usize| -> AB::Expr { next[perm_air::COL_INPUT + k].into() };
        let out = |k: usize| -> AB::Expr { local[perm_air::COL_OUTPUT + k].into() };

        // 2. Strict 12-state one-hot FSM + boolean control flags.
        let s_idle = cur(col::S_IDLE);
        let s_byte = cur(col::S_SMT_BYTECHK);
        let s_nf_acc = cur(col::S_NF_ACC);
        let s_leaf = cur(col::S_SMT_LEAF);
        let s_other = cur(col::S_SMT_OTHER_LEAF);
        let s_split = cur(col::S_SMT_SPLIT);
        let s_smt_old = cur(col::S_SMT_STEP_OLD);
        let s_smt_new = cur(col::S_SMT_STEP_NEW);
        let s_cm_acc = cur(col::S_CM_ACC);
        let s_cm_old = cur(col::S_CM_STEP_OLD);
        let s_cm_new = cur(col::S_CM_STEP_NEW);
        let s_cm_emp = cur(col::S_CM_STEP_EMPTY);

        let states = [
            &s_idle, &s_byte, &s_nf_acc, &s_leaf, &s_other, &s_split, &s_smt_old, &s_smt_new,
            &s_cm_acc, &s_cm_old, &s_cm_new, &s_cm_emp,
        ];
        let mut state_sum = AB::Expr::ZERO;
        for st in states {
            builder.assert_bool(st.clone());
            state_sum += st.clone();
        }
        builder.assert_zero(state_sum - AB::Expr::ONE);

        // Rows 0..12 are forced to `S_IDLE`, and the final row MUST be `S_IDLE` (no truncated op).
        builder.assert_zero(per[pc::FORCE_IDLE].clone() * (AB::Expr::ONE - s_idle.clone()));
        builder
            .when_last_row()
            .assert_zero(AB::Expr::ONE - s_idle.clone());

        let phase = cur(col::PHASE);
        let chk_target = cur(col::CHK_TARGET);
        let has_existing = cur(col::HAS_EXISTING);
        let is_split_start = cur(col::IS_SPLIT_START);
        let has_prev_nf = cur(col::HAS_PREV_NF);
        let cm_started = cur(col::CM_STARTED);
        let is_matured_cm = cur(col::IS_MATURED_CM);
        let dir = cur(col::DIR);
        let other_dir = cur(col::OTHER_DIR);
        let is_depth_zero = cur(col::IS_DEPTH_ZERO);
        let is_stop_depth = cur(col::IS_STOP_DEPTH);
        let is_last_cm = cur(col::IS_LAST_CM_LVL);

        for flag in [
            &phase,
            &chk_target,
            &has_existing,
            &is_split_start,
            &has_prev_nf,
            &cm_started,
            &is_matured_cm,
            &dir,
            &other_dir,
            &is_depth_zero,
            &is_stop_depth,
            &is_last_cm,
        ] {
            builder.assert_bool(flag.clone());
        }

        // Exact zero-check gadgets (degree 2):
        //   is_depth_zero == 1 <=> DEPTH == 0
        //   is_stop_depth == 1 <=> DEPTH == STOP_DEPTH
        //   is_last_cm    == 1 <=> CM_LEVEL == 31
        let depth = cur(col::DEPTH);
        let stop_depth = cur(col::STOP_DEPTH);
        let cm_level = cur(col::CM_LEVEL);
        builder.assert_zero(is_depth_zero.clone() * depth.clone());
        builder.assert_zero(
            depth.clone() * cur(col::INV_DEPTH) + is_depth_zero.clone() - AB::Expr::ONE,
        );

        let stop_diff = depth.clone() - stop_depth.clone();
        builder.assert_zero(is_stop_depth.clone() * stop_diff.clone());
        builder.assert_zero(
            stop_diff * cur(col::INV_STOP_DIFF) + is_stop_depth.clone() - AB::Expr::ONE,
        );

        let cm_rem = AB::Expr::from_u64((CM_TREE_DEPTH - 1) as u64) - cm_level.clone();
        builder.assert_zero(is_last_cm.clone() * cm_rem.clone());
        builder.assert_zero(cm_rem * cur(col::INV_CM_REM) + is_last_cm.clone() - AB::Expr::ONE);

        // Pin degree-reducing helper columns algebraically.
        let sub0 = cur(col::SUB);
        let sub1 = cur(col::SUB + 1);
        let sub2 = cur(col::SUB + 2);
        let sub3 = cur(col::SUB + 3);
        for sb in [&sub0, &sub1, &sub2, &sub3] {
            builder.assert_bool(sb.clone());
        }
        builder.assert_zero(
            sub0.clone() + sub1.clone() + sub2.clone() + sub3.clone() - s_byte.clone(),
        );

        let is_sub3_nf = cur(col::IS_SUB3_NF);
        let is_sub3_oth = cur(col::IS_SUB3_OTH);
        let nf_acc_p0 = cur(col::NF_ACC_P0);
        let nf_acc_p1 = cur(col::NF_ACC_P1);
        let cm_acc_p0 = cur(col::CM_ACC_P0);
        let cm_acc_p1 = cur(col::CM_ACC_P1);
        let do_upd_tx_cm = cur(col::DO_UPD_TX_CM);
        let do_upd_matured_cm = cur(col::DO_UPD_MATURED_CM);
        let no_exist_leaf = cur(col::NO_EXIST_LEAF);
        let do_sort = cur(col::DO_SORT);
        let split_p0 = cur(col::SPLIT_P0);
        let split_p1 = cur(col::SPLIT_P1);
        let split_at_stop = cur(col::SPLIT_AT_STOP);
        let smt_old_p0 = cur(col::SMT_OLD_P0);
        let smt_old_p1 = cur(col::SMT_OLD_P1);
        let smt_new_p0 = cur(col::SMT_NEW_P0);
        let smt_new_p1 = cur(col::SMT_NEW_P1);
        let cm_old_p0 = cur(col::CM_OLD_P0);
        let cm_old_p1 = cur(col::CM_OLD_P1);
        let cm_new_p0 = cur(col::CM_NEW_P0);
        let cm_new_p1 = cur(col::CM_NEW_P1);
        let cm_emp_p0 = cur(col::CM_EMP_P0);
        let cm_emp_p1 = cur(col::CM_EMP_P1);
        let do_upd_smt = cur(col::DO_UPD_SMT);
        let do_upd_cm = cur(col::DO_UPD_CM);

        let one_m_p = AB::Expr::ONE - phase.clone();
        builder
            .assert_zero(is_sub3_nf.clone() - sub3.clone() * (AB::Expr::ONE - chk_target.clone()));
        builder.assert_zero(is_sub3_oth.clone() - sub3.clone() * chk_target.clone());
        builder.assert_zero(nf_acc_p0.clone() - s_nf_acc.clone() * one_m_p.clone());
        builder.assert_zero(nf_acc_p1.clone() - s_nf_acc.clone() * phase.clone());
        builder.assert_zero(cm_acc_p0.clone() - s_cm_acc.clone() * one_m_p.clone());
        builder.assert_zero(cm_acc_p1.clone() - s_cm_acc.clone() * phase.clone());
        builder.assert_zero(
            do_upd_tx_cm.clone() - cm_acc_p1.clone() * (AB::Expr::ONE - is_matured_cm.clone()),
        );
        builder.assert_zero(do_upd_matured_cm.clone() - cm_acc_p1.clone() * is_matured_cm.clone());
        builder.assert_zero(
            no_exist_leaf.clone() - s_leaf.clone() * (AB::Expr::ONE - has_existing.clone()),
        );
        builder.assert_zero(do_sort.clone() - s_leaf.clone() * has_prev_nf.clone());
        builder.assert_zero(split_p0.clone() - s_split.clone() * one_m_p.clone());
        builder.assert_zero(split_p1.clone() - s_split.clone() * phase.clone());
        builder.assert_zero(split_at_stop.clone() - split_p1.clone() * is_stop_depth.clone());
        builder.assert_zero(smt_old_p0.clone() - s_smt_old.clone() * one_m_p.clone());
        builder.assert_zero(smt_old_p1.clone() - s_smt_old.clone() * phase.clone());
        builder.assert_zero(smt_new_p0.clone() - s_smt_new.clone() * one_m_p.clone());
        builder.assert_zero(smt_new_p1.clone() - s_smt_new.clone() * phase.clone());
        builder.assert_zero(cm_old_p0.clone() - s_cm_old.clone() * one_m_p.clone());
        builder.assert_zero(cm_old_p1.clone() - s_cm_old.clone() * phase.clone());
        builder.assert_zero(cm_new_p0.clone() - s_cm_new.clone() * one_m_p.clone());
        builder.assert_zero(cm_new_p1.clone() - s_cm_new.clone() * phase.clone());
        builder.assert_zero(cm_emp_p0.clone() - s_cm_emp.clone() * one_m_p);
        builder.assert_zero(cm_emp_p1.clone() - s_cm_emp.clone() * phase.clone());

        // `DO_UPD_SMT` and `DO_UPD_CM` are deterministically pinned (degree 2).
        builder.assert_zero(
            do_upd_smt.clone()
                - (no_exist_leaf.clone() + split_at_stop.clone() + smt_new_p1.clone())
                    * is_depth_zero.clone(),
        );
        builder.assert_zero(do_upd_cm.clone() - cm_new_p1.clone() * is_last_cm.clone());

        // `IS_SPLIT_START` is ONLY permitted on `S_SMT_SPLIT` with `PHASE == 0`.
        builder.assert_zero(is_split_start.clone() * (AB::Expr::ONE - split_p0.clone()));

        // Monotonic `CM_STARTED` & `IS_MATURED_CM`:
        //   - `CM_STARTED`: 0 on row 0, monotonic 0 -> 1, forbids SMT after CM, forced 1 on CM ops.
        //   - `IS_MATURED_CM`: 0 on row 0, monotonic 0 -> 1, can only flip on `S_IDLE`.
        builder.when_first_row().assert_zero(cm_started.clone());
        builder.when_first_row().assert_zero(is_matured_cm.clone());
        builder.when_first_row().assert_zero(has_prev_nf.clone());
        builder
            .when_transition()
            .assert_zero(cm_started.clone() * (AB::Expr::ONE - nxt(col::CM_STARTED)));
        builder
            .when_transition()
            .assert_zero(is_matured_cm.clone() * (AB::Expr::ONE - nxt(col::IS_MATURED_CM)));
        builder.when_transition().assert_zero(
            (AB::Expr::ONE - s_idle.clone()) * (nxt(col::IS_MATURED_CM) - is_matured_cm.clone()),
        );
        builder.assert_zero((s_byte.clone() + s_nf_acc.clone()) * cm_started.clone());
        builder.assert_zero(
            (s_cm_acc.clone() + s_cm_old.clone()) * (AB::Expr::ONE - cm_started.clone()),
        );

        // 3. Monetary 60-bit range checks (`AMT_BITS[0..60]` boolean on every row!).
        let mut amt_rec = AB::Expr::ZERO;
        for b in (0..AMOUNT_BITS).rev() {
            let bit = cur(col::AMT_BITS + b);
            builder.assert_bool(bit.clone());
            amt_rec = amt_rec.double() + bit;
        }
        // On rows 0..12 (`FORCE_IDLE == 1`), `AMT_VAL == sum 2^b * AMT_BITS[b]`.
        builder.assert_zero(per[pc::FORCE_IDLE].clone() * (cur(col::AMT_VAL) - amt_rec));
        // Bind ALL 9 monetary public values (`pubs[39..48]`) to `AMT_VAL` on rows 0..9!
        for i in 0..9 {
            builder.assert_zero(
                per[pc::BIND_AMT_0 + i].clone() * (cur(col::AMT_VAL) - pubs[39 + i].clone()),
            );
        }
        // Row 9 & Row 10: exact 10% floor treasury split (`10 * share + rem == reward + fees`, `0 <= rem <= 9`).
        let sel_rem = per[pc::BIND_TREASURY_REM].clone();
        let sel_rem_comp = per[pc::BIND_TREASURY_REM_COMP].clone();
        builder.assert_zero(
            sel_rem.clone()
                * (AB::Expr::from_u64(10) * pubs[41].clone() + cur(col::AMT_VAL)
                    - pubs[40].clone()
                    - pubs[39].clone()),
        );
        // Both `row9.AMT_VAL` and `row10.AMT_VAL` have high bits `4..60 == 0` (so in `0..=15`) and sum to `9` => both in `0..=9`!
        let sel_rem_either = sel_rem.clone() + sel_rem_comp;
        for b in 4..AMOUNT_BITS {
            builder.assert_zero(sel_rem_either.clone() * cur(col::AMT_BITS + b));
        }
        builder
            .when_transition()
            .assert_zero(sel_rem * (cur(col::AMT_VAL) + nxt(col::AMT_VAL) - AB::Expr::from_u64(9)));

        // Row 0: exact supply, treasury & coinbase conservation + `tx_agg_statement_hash` binding!
        let sel_m0 = per[pc::BIND_META_0].clone();
        builder
            .assert_zero(sel_m0.clone() * (pubs[44].clone() - pubs[43].clone() - pubs[40].clone()));
        builder.assert_zero(
            sel_m0.clone()
                * (pubs[46].clone() + pubs[42].clone() - pubs[45].clone() - pubs[41].clone()),
        );
        builder.assert_zero(
            sel_m0.clone()
                * (pubs[47].clone() + pubs[41].clone() - pubs[40].clone() - pubs[39].clone()),
        );
        for k in 0..DIGEST_WORDS {
            builder.assert_zero(sel_m0.clone() * (cur(col::PUB_BIND + k) - pubs[24 + k].clone()));
            builder.assert_zero(
                per[pc::BIND_META_1].clone() * (cur(col::PUB_BIND + k) - pubs[30 + k].clone()),
            );
        }
        builder.assert_zero(per[pc::BIND_META_2].clone() * (cur(col::PUB_BIND) - pubs[38].clone()));

        // 3b. In-circuit `TxAggStatement::digest()` reconstruction on reserved header rows `0..6`
        //     (`DomainTag::TX_AGG`, len 32 = 6 permutations; degree 2):
        //     Row 0: pinned `canonical_tx_agg_vk_hash()` + SAFE IV
        //     Row 1..2: `tx_merkle_root`, `anchor_set_root` (capacity chained)
        //     Row 3: `TX_NF_TARGET` (bound to final `NF_ACC`)
        //     Row 4: `TX_CM_TARGET` (bound to final `TX_CM_ACC`)
        //     Row 5: `[pubs[39] (total_fees), tx_count, 1, 0, 0, 0]` => `out[0..6] == pubs[24..30]`!
        let (ta_lo, ta_hi) = DomainTag::TX_AGG.to_capacity_pair();
        // `canonical_tx_agg_vk_hash()` is an Armored Poseidon digest, so every limb is `< p`.
        let vk_fields = hash48_to_fields(&canonical_tx_agg_vk_hash()).unwrap_or([Val::ZERO; 6]);
        let sel_ta0 = per[pc::BIND_TXAGG_0].clone();
        let sel_ta2 = per[pc::BIND_TXAGG_0 + 2].clone();
        let sel_ta3 = per[pc::BIND_TXAGG_0 + 3].clone();
        let sel_ta4 = per[pc::BIND_TXAGG_0 + 4].clone();
        let sel_ta5 = per[pc::BIND_TXAGG_0 + 5].clone();
        let sel_ta_chain = sel_ta0.clone()
            + per[pc::BIND_TXAGG_0 + 1].clone()
            + sel_ta2.clone()
            + sel_ta3.clone()
            + sel_ta4.clone();

        for (k, &vk_w) in vk_fields.iter().enumerate() {
            builder.assert_zero(sel_ta0.clone() * (inp(k) - AB::Expr::from(vk_w)));
        }
        builder.assert_zero(sel_ta0.clone() * (inp(6) - AB::Expr::from_u64(ta_lo)));
        builder.assert_zero(sel_ta0.clone() * (inp(7) - AB::Expr::from_u64(ta_hi)));
        builder.assert_zero(sel_ta0.clone() * (inp(8) - AB::Expr::from_u64(MODE_FIXED_FIELDS)));
        builder.assert_zero(sel_ta0.clone() * (inp(9) - AB::Expr::from_u64(32)));
        builder.assert_zero(sel_ta0.clone() * inp(10));
        builder.assert_zero(sel_ta0 * inp(11));

        for k in RATE..AP_WIDTH {
            builder
                .when_transition()
                .assert_zero(sel_ta_chain.clone() * (nxt_inp(k) - out(k)));
        }
        for k in 0..DIGEST_WORDS {
            builder
                .when_transition()
                .assert_zero(sel_ta2.clone() * (nxt_inp(k) - out(k) - cur(col::TX_NF_TARGET + k)));
            builder
                .when_transition()
                .assert_zero(sel_ta3.clone() * (nxt_inp(k) - out(k) - cur(col::TX_CM_TARGET + k)));
            builder.assert_zero(sel_ta5.clone() * (out(k) - pubs[24 + k].clone()));
        }
        builder
            .when_transition()
            .assert_zero(sel_ta4.clone() * (nxt_inp(0) - out(0) - pubs[39].clone()));
        builder
            .when_transition()
            .assert_zero(sel_ta4.clone() * (nxt_inp(2) - out(2) - AB::Expr::ONE));
        for k in 3..RATE {
            builder
                .when_transition()
                .assert_zero(sel_ta4.clone() * (nxt_inp(k) - out(k)));
        }

        // 4. `S_SMT_BYTECHK`: 4-row 24-byte range check & canonical Goldilocks limb packing.
        let byte_recs: [AB::Expr; 6] = core::array::from_fn(|m| {
            let mut v = AB::Expr::ZERO;
            for b in (0..8).rev() {
                v = v.double() + cur(col::AMT_BITS + 8 * m + b);
            }
            v
        });
        let subs = [&sub0, &sub1, &sub2, &sub3];
        for (s_idx, sub_s) in subs.iter().enumerate() {
            for (m, brec) in byte_recs.iter().enumerate() {
                let b_idx = 6 * s_idx + m;
                builder.assert_zero(
                    (*sub_s).clone()
                        * (AB::Expr::ONE - chk_target.clone())
                        * (cur(col::NF_BYTES + b_idx) - brec.clone()),
                );
                builder.assert_zero(
                    (*sub_s).clone()
                        * chk_target.clone()
                        * (cur(col::OTHER_NF_BYTES + b_idx) - brec.clone()),
                );
            }
        }
        // On `SUB[3]`, bind `NF_KEY[0..3]` and enforce strict canonical Goldilocks injectivity!
        let max_u32 = AB::Expr::from_u64(0xFFFF_FFFF);
        for i in 0..3 {
            let is_max = cur(col::IS_MAX_HI + i);
            let inv_gap = cur(col::INV_HI_GAP + i);
            builder.assert_bool(is_max.clone());

            let mut nf_limb = AB::Expr::ZERO;
            let mut oth_limb = AB::Expr::ZERO;
            for j in (0..8).rev() {
                nf_limb = nf_limb * AB::Expr::from_u64(256) + cur(col::NF_BYTES + 8 * i + j);
                oth_limb =
                    oth_limb * AB::Expr::from_u64(256) + cur(col::OTHER_NF_BYTES + 8 * i + j);
            }
            builder.assert_zero(is_sub3_nf.clone() * (cur(col::NF_KEY + i) - nf_limb));
            builder.assert_zero(is_sub3_oth.clone() * (cur(col::NF_KEY + i) - oth_limb));

            let mut nf_hi = AB::Expr::ZERO;
            let mut oth_hi = AB::Expr::ZERO;
            for j in (0..4).rev() {
                nf_hi = nf_hi * AB::Expr::from_u64(256) + cur(col::NF_BYTES + 8 * i + 4 + j);
                oth_hi =
                    oth_hi * AB::Expr::from_u64(256) + cur(col::OTHER_NF_BYTES + 8 * i + 4 + j);
            }
            let nf_lo_sum = cur(col::NF_BYTES + 8 * i)
                + cur(col::NF_BYTES + 8 * i + 1)
                + cur(col::NF_BYTES + 8 * i + 2)
                + cur(col::NF_BYTES + 8 * i + 3);
            let oth_lo_sum = cur(col::OTHER_NF_BYTES + 8 * i)
                + cur(col::OTHER_NF_BYTES + 8 * i + 1)
                + cur(col::OTHER_NF_BYTES + 8 * i + 2)
                + cur(col::OTHER_NF_BYTES + 8 * i + 3);

            builder.assert_zero(
                is_sub3_nf.clone()
                    * (inv_gap.clone() * (max_u32.clone() - nf_hi) + is_max.clone()
                        - AB::Expr::ONE),
            );
            builder.assert_zero(is_sub3_nf.clone() * is_max.clone() * nf_lo_sum);

            builder.assert_zero(
                is_sub3_oth.clone()
                    * (inv_gap * (max_u32.clone() - oth_hi) + is_max.clone() - AB::Expr::ONE),
            );
            builder.assert_zero(is_sub3_oth.clone() * is_max * oth_lo_sum);
        }

        // 5. `SMT_LEAF` hash constraints on `S_SMT_LEAF` and `S_SMT_OTHER_LEAF`.
        let is_any_leaf = s_leaf.clone() + s_other.clone();
        let (sl_lo, sl_hi) = DomainTag::SMT_LEAF.to_capacity_pair();
        for k in 0..3 {
            builder.assert_zero(is_any_leaf.clone() * (inp(k) - cur(col::NF_KEY + k)));
        }
        builder.assert_zero(is_any_leaf.clone() * (inp(3) - AB::Expr::ONE));
        builder.assert_zero(is_any_leaf.clone() * inp(4));
        builder.assert_zero(is_any_leaf.clone() * inp(5));
        builder.assert_zero(is_any_leaf.clone() * (inp(6) - AB::Expr::from_u64(sl_lo)));
        builder.assert_zero(is_any_leaf.clone() * (inp(7) - AB::Expr::from_u64(sl_hi)));
        builder.assert_zero(is_any_leaf.clone() * (inp(8) - AB::Expr::from_u64(MODE_FIXED_FIELDS)));
        builder.assert_zero(is_any_leaf.clone() * (inp(9) - AB::Expr::from_u64(3)));
        builder.assert_zero(is_any_leaf.clone() * inp(10));
        builder.assert_zero(is_any_leaf * inp(11));

        // 5b. In-circuit running Armored Poseidon batch accumulators (`S_NF_ACC` and `S_CM_ACC`):
        //     - `S_NF_ACC`: `NF_ACC <- H(BLOCK_STATE, len=9, NF_ACC[0..6] || NF_KEY[0..3])` (2 rows, deg 2)
        //     - `S_CM_ACC`: `ACC <- H(BLOCK_STATE, len=12, ACC[0..6] || CUR_NEW[0..6])` (2 rows, deg 3),
        //       where `ACC` is `TX_CM_ACC` when `IS_MATURED_CM == 0`, else `MATURED_CM_ACC`.
        let (bs_lo, bs_hi) = DomainTag::BLOCK_STATE.to_capacity_pair();
        let any_acc_p0 = nf_acc_p0.clone() + cm_acc_p0.clone();
        builder.assert_zero(any_acc_p0.clone() * (inp(6) - AB::Expr::from_u64(bs_lo)));
        builder.assert_zero(any_acc_p0.clone() * (inp(7) - AB::Expr::from_u64(bs_hi)));
        builder.assert_zero(any_acc_p0.clone() * (inp(8) - AB::Expr::from_u64(MODE_FIXED_FIELDS)));
        builder.assert_zero(nf_acc_p0.clone() * (inp(9) - AB::Expr::from_u64(9)));
        builder.assert_zero(cm_acc_p0.clone() * (inp(9) - AB::Expr::from_u64(12)));
        builder.assert_zero(any_acc_p0.clone() * inp(10));
        builder.assert_zero(any_acc_p0.clone() * inp(11));

        for k in RATE..AP_WIDTH {
            builder
                .when_transition()
                .assert_zero(any_acc_p0.clone() * (nxt_inp(k) - out(k)));
        }

        // `S_NF_ACC` block 0 (`NF_ACC`) and block 1 (`[NF_KEY[0..3], 1, 0, 0]`).
        for k in 0..DIGEST_WORDS {
            builder.assert_zero(nf_acc_p0.clone() * (inp(k) - cur(col::NF_ACC + k)));
        }
        for k in 0..3 {
            builder
                .when_transition()
                .assert_zero(nf_acc_p0.clone() * (nxt_inp(k) - out(k) - cur(col::NF_KEY + k)));
        }
        builder
            .when_transition()
            .assert_zero(nf_acc_p0.clone() * (nxt_inp(3) - out(3) - AB::Expr::ONE));
        builder
            .when_transition()
            .assert_zero(nf_acc_p0.clone() * (nxt_inp(4) - out(4)));
        builder
            .when_transition()
            .assert_zero(nf_acc_p0.clone() * (nxt_inp(5) - out(5)));

        // `S_CM_ACC` block 0 (`TX_CM_ACC` or `MATURED_CM_ACC`) and block 1 (`CUR_NEW[0..6]`).
        for k in 0..DIGEST_WORDS {
            let cm_base_k = cur(col::TX_CM_ACC + k)
                + is_matured_cm.clone() * (cur(col::MATURED_CM_ACC + k) - cur(col::TX_CM_ACC + k));
            builder.assert_zero(cm_acc_p0.clone() * (inp(k) - cm_base_k));
            builder
                .when_transition()
                .assert_zero(cm_acc_p0.clone() * (nxt_inp(k) - out(k) - cur(col::CUR_NEW + k)));
        }

        // On `S_SMT_LEAF`, `DEPTH == STOP_DEPTH` (so `is_depth_zero` checks `STOP_DEPTH == 0`).
        builder.assert_zero(s_leaf.clone() * (depth.clone() - stop_depth.clone()));

        // 6. Strict 24-byte lexicographic sorting on `S_SMT_LEAF` when `HAS_PREV_NF == 1` (`DO_SORT`).
        let mut delta_rec = AB::Expr::ZERO;
        for b in (0..8).rev() {
            let bit = cur(col::SORT_DELTA_BITS + b);
            builder.assert_bool(bit.clone());
            delta_rec = delta_rec.double() + bit;
        }
        builder.assert_zero(do_sort.clone() * (cur(col::SORT_DELTA) - delta_rec));

        let mut diff_sum = AB::Expr::ZERO;
        for j in 0..24 {
            let ds = cur(col::DIFF_SEL + j);
            builder.assert_bool(ds.clone());
            diff_sum += ds;
        }
        builder.assert_zero(do_sort.clone() * (diff_sum - AB::Expr::ONE));
        builder.assert_zero(do_sort.clone() * (cur(col::PREFIX_MATCH) - AB::Expr::ONE));
        for j in 0..23 {
            builder.assert_zero(
                do_sort.clone()
                    * (cur(col::PREFIX_MATCH + j + 1) - cur(col::PREFIX_MATCH + j)
                        + cur(col::DIFF_SEL + j)),
            );
        }
        builder
            .assert_zero(do_sort.clone() * (cur(col::PREFIX_MATCH + 23) - cur(col::DIFF_SEL + 23)));
        for j in 0..24 {
            let eq_mask = cur(col::PREFIX_MATCH + j) - cur(col::DIFF_SEL + j);
            builder.assert_zero(
                do_sort.clone() * eq_mask * (cur(col::NF_BYTES + j) - cur(col::PREV_NF_BYTES + j)),
            );
            builder.assert_zero(
                do_sort.clone()
                    * cur(col::DIFF_SEL + j)
                    * (cur(col::NF_BYTES + j)
                        - cur(col::PREV_NF_BYTES + j)
                        - AB::Expr::ONE
                        - cur(col::SORT_DELTA)),
            );
        }

        // 7. Exact `key_bit(NF_BYTES, DEPTH)` binding on `SPLIT_P0` and `SMT_OLD_P0`
        //    + exact prefix equality & divergence against `OTHER_NF_BYTES` on `IS_SPLIT_START`!
        let need_key_bit = split_p0.clone() + smt_old_p0.clone();
        let mut byte_sel_sum = AB::Expr::ZERO;
        let mut depth_rec = AB::Expr::ZERO;
        let mut active_byte_rec = AB::Expr::ZERO;
        let mut other_active_rec = AB::Expr::ZERO;
        for j in 0..24 {
            let bs = cur(col::BYTE_SEL + j);
            builder.assert_bool(bs.clone());
            byte_sel_sum += bs.clone();
            depth_rec += AB::Expr::from_u64((8 * j) as u64) * bs.clone();
            active_byte_rec += bs.clone() * cur(col::NF_BYTES + j);
            other_active_rec += bs * cur(col::OTHER_NF_BYTES + j);
        }
        let mut bit_sel_sum = AB::Expr::ZERO;
        let mut byte_from_bits = AB::Expr::ZERO;
        let mut other_from_bits = AB::Expr::ZERO;
        let mut dir_rec = AB::Expr::ZERO;
        let mut other_dir_rec = AB::Expr::ZERO;
        for k in 0..8 {
            let ks = cur(col::BIT_SEL + k);
            let bb = cur(col::BYTE_BITS + k);
            let ob = cur(col::OTHER_BYTE_BITS + k);
            builder.assert_bool(ks.clone());
            builder.assert_bool(bb.clone());
            builder.assert_bool(ob.clone());
            bit_sel_sum += ks.clone();
            depth_rec += AB::Expr::from_u64(k as u64) * ks.clone();
            byte_from_bits = byte_from_bits.double() + bb.clone();
            other_from_bits = other_from_bits.double() + ob.clone();
            dir_rec += ks.clone() * bb;
            other_dir_rec += ks * ob;
        }
        builder.assert_zero(need_key_bit.clone() * (byte_sel_sum - AB::Expr::ONE));
        builder.assert_zero(need_key_bit.clone() * (bit_sel_sum - AB::Expr::ONE));
        builder.assert_zero(need_key_bit.clone() * (depth.clone() - depth_rec));
        builder.assert_zero(need_key_bit.clone() * (cur(col::ACTIVE_BYTE) - active_byte_rec));
        builder.assert_zero(need_key_bit.clone() * (cur(col::ACTIVE_BYTE) - byte_from_bits));
        builder.assert_zero(need_key_bit * (dir.clone() - dir_rec));

        // On `IS_SPLIT_START`: check `OTHER_DIR` + divergence + strict prefix equality above `DEPTH`!
        builder
            .assert_zero(is_split_start.clone() * (cur(col::OTHER_ACTIVE_BYTE) - other_active_rec));
        builder
            .assert_zero(is_split_start.clone() * (cur(col::OTHER_ACTIVE_BYTE) - other_from_bits));
        builder.assert_zero(is_split_start.clone() * (other_dir.clone() - other_dir_rec));
        builder.assert_zero(is_split_start.clone() * (dir.clone() + other_dir - AB::Expr::ONE));

        builder.assert_zero(is_split_start.clone() * (cur(col::PREFIX_MATCH) - AB::Expr::ONE));
        for j in 0..23 {
            builder.assert_zero(
                is_split_start.clone()
                    * (cur(col::PREFIX_MATCH + j + 1) - cur(col::PREFIX_MATCH + j)
                        + cur(col::BYTE_SEL + j)),
            );
        }
        for j in 0..24 {
            let pre_byte = cur(col::PREFIX_MATCH + j) - cur(col::BYTE_SEL + j);
            builder.assert_zero(
                is_split_start.clone()
                    * pre_byte
                    * (cur(col::NF_BYTES + j) - cur(col::OTHER_NF_BYTES + j)),
            );
        }
        builder.assert_zero(is_split_start.clone() * (cur(col::BIT_PREFIX) - AB::Expr::ONE));
        for k in 0..7 {
            builder.assert_zero(
                is_split_start.clone()
                    * (cur(col::BIT_PREFIX + k + 1) - cur(col::BIT_PREFIX + k)
                        + cur(col::BIT_SEL + k)),
            );
        }
        for k in 0..8 {
            let pre_bit = cur(col::BIT_PREFIX + k) - cur(col::BIT_SEL + k);
            builder.assert_zero(
                is_split_start.clone()
                    * pre_bit
                    * (cur(col::BYTE_BITS + k) - cur(col::OTHER_BYTE_BITS + k)),
            );
        }

        // Split sibling rules on `SPLIT_P0`:
        //   IS_SPLIT_START == 1 => SIB == CUR_OLD (`other_leaf`)
        //   IS_SPLIT_START == 0 => SIB == 0 (`EMPTY`)
        for k in 0..DIGEST_WORDS {
            builder
                .assert_zero(is_split_start.clone() * (cur(col::SIB + k) - cur(col::CUR_OLD + k)));
            builder.assert_zero(
                split_p0.clone() * (AB::Expr::ONE - is_split_start.clone()) * cur(col::SIB + k),
            );
        }

        // 8. Two-block `SMT_NODE` and `NOTE_ND` capacity IV + direction-muxed compression!
        let (sn_lo, sn_hi) = DomainTag::SMT_NODE.to_capacity_pair();
        let (nd_lo, nd_hi) = DomainTag::NOTE_ND.to_capacity_pair();
        let is_smt_node_p0 = split_p0.clone() + smt_old_p0.clone() + smt_new_p0.clone();
        let is_cm_node_p0 = cm_old_p0.clone() + cm_new_p0.clone() + cm_emp_p0.clone();

        builder.assert_zero(is_smt_node_p0.clone() * (inp(6) - AB::Expr::from_u64(sn_lo)));
        builder.assert_zero(is_smt_node_p0.clone() * (inp(7) - AB::Expr::from_u64(sn_hi)));
        builder
            .assert_zero(is_smt_node_p0.clone() * (inp(8) - AB::Expr::from_u64(MODE_FIXED_FIELDS)));
        builder.assert_zero(is_smt_node_p0.clone() * (inp(9) - AB::Expr::from_u64(12)));
        builder.assert_zero(is_smt_node_p0.clone() * inp(10));
        builder.assert_zero(is_smt_node_p0.clone() * inp(11));

        builder.assert_zero(is_cm_node_p0.clone() * (inp(6) - AB::Expr::from_u64(nd_lo)));
        builder.assert_zero(is_cm_node_p0.clone() * (inp(7) - AB::Expr::from_u64(nd_hi)));
        builder
            .assert_zero(is_cm_node_p0.clone() * (inp(8) - AB::Expr::from_u64(MODE_FIXED_FIELDS)));
        builder.assert_zero(is_cm_node_p0.clone() * (inp(9) - AB::Expr::from_u64(12)));
        builder.assert_zero(is_cm_node_p0.clone() * inp(10));
        builder.assert_zero(is_cm_node_p0.clone() * inp(11));

        // Capacity chaining on every 2-block node (`PHASE = 0 -> PHASE = 1`).
        let is_any_node_p0 = is_smt_node_p0 + is_cm_node_p0;
        for k in RATE..AP_WIDTH {
            builder
                .when_transition()
                .assert_zero(is_any_node_p0.clone() * (nxt_inp(k) - out(k)));
        }

        // Direction-muxed rate feeds:
        //   use_old_cur = smt_old_p0 + cm_old_p0  -> hashes `(CUR_OLD, SIB, DIR)`
        //   use_new_cur = split_p0 + smt_new_p0 + cm_new_p0 -> hashes `(CUR_NEW, SIB, DIR)`
        //   cm_emp_p0   -> hashes `(EMPTY_CUR, EMPTY_CUR)` with `DIR == 0`
        let use_old_cur = smt_old_p0.clone() + cm_old_p0.clone();
        let use_new_cur = split_p0.clone() + smt_new_p0.clone() + cm_new_p0.clone();
        for k in 0..DIGEST_WORDS {
            let old_l =
                cur(col::CUR_OLD + k) + dir.clone() * (cur(col::SIB + k) - cur(col::CUR_OLD + k));
            let old_r =
                cur(col::SIB + k) + dir.clone() * (cur(col::CUR_OLD + k) - cur(col::SIB + k));
            builder.assert_zero(use_old_cur.clone() * (inp(k) - old_l));
            builder
                .when_transition()
                .assert_zero(use_old_cur.clone() * (nxt_inp(k) - out(k) - old_r));

            let new_l =
                cur(col::CUR_NEW + k) + dir.clone() * (cur(col::SIB + k) - cur(col::CUR_NEW + k));
            let new_r =
                cur(col::SIB + k) + dir.clone() * (cur(col::CUR_NEW + k) - cur(col::SIB + k));
            builder.assert_zero(use_new_cur.clone() * (inp(k) - new_l));
            builder
                .when_transition()
                .assert_zero(use_new_cur.clone() * (nxt_inp(k) - out(k) - new_r));

            builder.assert_zero(cm_emp_p0.clone() * (inp(k) - cur(col::EMPTY_CUR + k)));
            builder
                .when_transition()
                .assert_zero(cm_emp_p0.clone() * (nxt_inp(k) - out(k) - cur(col::EMPTY_CUR + k)));
        }

        // `CommitmentTree` `POS_SHIFT` binary bit extraction & `EMPTY_SUBTREE` right-sibling enforcement!
        builder.assert_zero(
            cm_old_p0.clone()
                * (cur(col::POS_SHIFT) - cur(col::NEXT_POS_SHIFT).double() - dir.clone()),
        );
        for k in 0..DIGEST_WORDS {
            builder.assert_zero(
                cm_old_p0.clone()
                    * (AB::Expr::ONE - dir.clone())
                    * (cur(col::SIB + k) - cur(col::EMPTY_CUR + k)),
            );
        }

        // 9. Exact old-root verification right on the completion rows!
        //    - `NO_EXIST_LEAF * IS_DEPTH_ZERO`: SMT was empty (`SMT_ROOT == 0`).
        //    - `(SPLIT_AT_STOP + SMT_NEW_P1) * IS_DEPTH_ZERO`: `CUR_OLD == SMT_ROOT`.
        //    - `DO_UPD_CM`: `CUR_OLD == CM_ROOT` AND `NEXT_POS_SHIFT == 0` (`TREE_SIZE` exact 32-bit match!).
        let old_smt_check = (split_at_stop.clone() + smt_new_p1.clone()) * is_depth_zero.clone();
        for k in 0..DIGEST_WORDS {
            builder.assert_zero(
                no_exist_leaf.clone() * is_depth_zero.clone() * cur(col::SMT_ROOT + k),
            );
            builder.assert_zero(
                old_smt_check.clone() * (cur(col::CUR_OLD + k) - cur(col::SMT_ROOT + k)),
            );
            builder
                .assert_zero(do_upd_cm.clone() * (cur(col::CUR_OLD + k) - cur(col::CM_ROOT + k)));
        }
        builder.assert_zero(do_upd_cm.clone() * cur(col::NEXT_POS_SHIFT));

        // 10. Boundary & transition continuity for `SMT_ROOT`, `CM_ROOT`, `TREE_SIZE`, `PREV_NF_BYTES`, `HAS_PREV_NF`.
        for k in 0..DIGEST_WORDS {
            builder
                .when_first_row()
                .assert_zero(cur(col::SMT_ROOT + k) - pubs[k].clone());
            builder
                .when_first_row()
                .assert_zero(cur(col::CM_ROOT + k) - pubs[12 + k].clone());
            builder
                .when_last_row()
                .assert_zero(cur(col::SMT_ROOT + k) - pubs[6 + k].clone());
            builder
                .when_last_row()
                .assert_zero(cur(col::CM_ROOT + k) - pubs[18 + k].clone());

            builder.when_transition().assert_zero(
                (AB::Expr::ONE - do_upd_smt.clone())
                    * (nxt(col::SMT_ROOT + k) - cur(col::SMT_ROOT + k)),
            );
            builder
                .when_transition()
                .assert_zero(do_upd_smt.clone() * (nxt(col::SMT_ROOT + k) - out(k)));

            builder.when_transition().assert_zero(
                (AB::Expr::ONE - do_upd_cm.clone())
                    * (nxt(col::CM_ROOT + k) - cur(col::CM_ROOT + k)),
            );
            builder
                .when_transition()
                .assert_zero(do_upd_cm.clone() * (nxt(col::CM_ROOT + k) - out(k)));

            // Batch accumulators (`NF_ACC`, `TX_CM_ACC`, `MATURED_CM_ACC`) & immutable `TxAgg` targets!
            builder.when_first_row().assert_zero(cur(col::NF_ACC + k));
            builder
                .when_first_row()
                .assert_zero(cur(col::TX_CM_ACC + k));
            builder
                .when_first_row()
                .assert_zero(cur(col::MATURED_CM_ACC + k));

            builder
                .when_last_row()
                .assert_zero(cur(col::NF_ACC + k) - cur(col::TX_NF_TARGET + k));
            builder
                .when_last_row()
                .assert_zero(cur(col::TX_CM_ACC + k) - cur(col::TX_CM_TARGET + k));
            builder
                .when_last_row()
                .assert_zero(cur(col::MATURED_CM_ACC + k) - pubs[48 + k].clone());

            builder
                .when_transition()
                .assert_zero(nxt(col::TX_NF_TARGET + k) - cur(col::TX_NF_TARGET + k));
            builder
                .when_transition()
                .assert_zero(nxt(col::TX_CM_TARGET + k) - cur(col::TX_CM_TARGET + k));

            builder.when_transition().assert_zero(
                (AB::Expr::ONE - nf_acc_p1.clone()) * (nxt(col::NF_ACC + k) - cur(col::NF_ACC + k)),
            );
            builder
                .when_transition()
                .assert_zero(nf_acc_p1.clone() * (nxt(col::NF_ACC + k) - out(k)));

            builder.when_transition().assert_zero(
                (AB::Expr::ONE - do_upd_tx_cm.clone())
                    * (nxt(col::TX_CM_ACC + k) - cur(col::TX_CM_ACC + k)),
            );
            builder
                .when_transition()
                .assert_zero(do_upd_tx_cm.clone() * (nxt(col::TX_CM_ACC + k) - out(k)));

            builder.when_transition().assert_zero(
                (AB::Expr::ONE - do_upd_matured_cm.clone())
                    * (nxt(col::MATURED_CM_ACC + k) - cur(col::MATURED_CM_ACC + k)),
            );
            builder
                .when_transition()
                .assert_zero(do_upd_matured_cm.clone() * (nxt(col::MATURED_CM_ACC + k) - out(k)));
        }
        builder
            .when_first_row()
            .assert_zero(cur(col::TREE_SIZE) - pubs[36].clone());
        builder
            .when_last_row()
            .assert_zero(cur(col::TREE_SIZE) - pubs[37].clone());
        builder
            .when_transition()
            .assert_zero(nxt(col::TREE_SIZE) - cur(col::TREE_SIZE) - do_upd_cm.clone());

        for j in 0..24 {
            builder.when_transition().assert_zero(
                s_leaf.clone() * (nxt(col::PREV_NF_BYTES + j) - cur(col::NF_BYTES + j)),
            );
            builder.when_transition().assert_zero(
                (AB::Expr::ONE - s_leaf.clone())
                    * (nxt(col::PREV_NF_BYTES + j) - cur(col::PREV_NF_BYTES + j)),
            );
        }
        builder
            .when_transition()
            .assert_zero(s_leaf.clone() * (nxt(col::HAS_PREV_NF) - AB::Expr::ONE));
        builder
            .when_transition()
            .assert_zero((AB::Expr::ONE - s_leaf.clone()) * (nxt(col::HAS_PREV_NF) - has_prev_nf));

        // 11. Complete Deterministic FSM Transition Graph & Register Persistence!
        let mut tr = builder.when_transition();

        // (a) From `S_IDLE`:
        tr.assert_zero(
            s_idle.clone()
                * (AB::Expr::ONE - nxt(col::S_IDLE) - nxt(col::S_SMT_BYTECHK) - nxt(col::S_CM_ACC)),
        );
        tr.assert_zero(s_idle.clone() * nxt(col::S_SMT_BYTECHK) * nxt(col::CHK_TARGET));
        tr.assert_zero(s_idle.clone() * nxt(col::S_SMT_BYTECHK) * (AB::Expr::ONE - nxt(col::SUB)));
        tr.assert_zero(s_idle * nxt(col::S_CM_ACC) * nxt(col::PHASE));

        // Hold `NF_BYTES` identically throughout any active SMT operation (up to completion)!
        let hold_nf = s_byte.clone()
            + s_nf_acc.clone()
            + s_leaf.clone()
            + s_other.clone()
            + s_split.clone()
            + s_smt_old.clone()
            + s_smt_new
            - do_upd_smt;
        for j in 0..24 {
            tr.assert_zero(hold_nf.clone() * (nxt(col::NF_BYTES + j) - cur(col::NF_BYTES + j)));
        }

        // (b) From `S_SMT_BYTECHK` (`SUB[0] -> SUB[1] -> SUB[2] -> SUB[3] -> S_NF_ACC / OTHER_LEAF`):
        let sub_012 = sub0.clone() + sub1.clone() + sub2.clone();
        tr.assert_zero(sub0 * (AB::Expr::ONE - nxt(col::SUB + 1)));
        tr.assert_zero(sub1 * (AB::Expr::ONE - nxt(col::SUB + 2)));
        tr.assert_zero(sub2 * (AB::Expr::ONE - nxt(col::SUB + 3)));
        tr.assert_zero(sub_012.clone() * (nxt(col::CHK_TARGET) - chk_target.clone()));
        tr.assert_zero(is_sub3_nf.clone() * (AB::Expr::ONE - nxt(col::S_NF_ACC)));
        tr.assert_zero(is_sub3_nf * nxt(col::PHASE));
        tr.assert_zero(is_sub3_oth * (AB::Expr::ONE - nxt(col::S_SMT_OTHER_LEAF)));
        for i in 0..3 {
            tr.assert_zero(sub3.clone() * (nxt(col::NF_KEY + i) - cur(col::NF_KEY + i)));
        }

        // (b2) From `S_NF_ACC` (`PHASE=0 -> PHASE=1 -> S_SMT_LEAF`, holding `NF_KEY` identically):
        tr.assert_zero(nf_acc_p0.clone() * (AB::Expr::ONE - nxt(col::S_NF_ACC)));
        tr.assert_zero(nf_acc_p0 * (AB::Expr::ONE - nxt(col::PHASE)));
        tr.assert_zero(nf_acc_p1 * (AB::Expr::ONE - nxt(col::S_SMT_LEAF)));
        for i in 0..3 {
            tr.assert_zero(s_nf_acc.clone() * (nxt(col::NF_KEY + i) - cur(col::NF_KEY + i)));
        }
        // Hold `OTHER_NF_BYTES` & `STOP_DEPTH` across `S_SMT_BYTECHK(CHK_TARGET=1)` and `S_SMT_OTHER_LEAF`,
        // and hold `KEY_LEAF` across `S_SMT_BYTECHK(CHK_TARGET=1)` into `S_SMT_OTHER_LEAF`.
        let byte_oth = s_byte * chk_target;
        let hold_oth = byte_oth.clone() + s_other.clone();
        for j in 0..24 {
            tr.assert_zero(
                hold_oth.clone() * (nxt(col::OTHER_NF_BYTES + j) - cur(col::OTHER_NF_BYTES + j)),
            );
        }
        for k in 0..DIGEST_WORDS {
            tr.assert_zero(byte_oth.clone() * (nxt(col::KEY_LEAF + k) - cur(col::KEY_LEAF + k)));
        }
        tr.assert_zero(hold_oth * (nxt(col::STOP_DEPTH) - stop_depth.clone()));

        // (c) From `S_SMT_LEAF`:
        //   - HAS_EXISTING == 1 -> S_SMT_BYTECHK (CHK_TARGET=1, SUB[0]=1), carry KEY_LEAF=out & STOP_DEPTH
        //   - NO_EXIST_LEAF && IS_DEPTH_ZERO == 1 -> S_IDLE
        //   - NO_EXIST_LEAF && IS_DEPTH_ZERO == 0 -> S_SMT_STEP_OLD (PHASE=0, DEPTH=STOP_DEPTH-1, CUR_OLD=0, CUR_NEW=out)
        let leaf_with_oth = s_leaf.clone() * has_existing;
        tr.assert_zero(leaf_with_oth.clone() * (AB::Expr::ONE - nxt(col::SUB)));
        tr.assert_zero(leaf_with_oth.clone() * (AB::Expr::ONE - nxt(col::CHK_TARGET)));
        tr.assert_zero(leaf_with_oth.clone() * (nxt(col::STOP_DEPTH) - stop_depth.clone()));
        for k in 0..DIGEST_WORDS {
            tr.assert_zero(leaf_with_oth.clone() * (nxt(col::KEY_LEAF + k) - out(k)));
        }
        tr.assert_zero(
            no_exist_leaf.clone() * is_depth_zero.clone() * (AB::Expr::ONE - nxt(col::S_IDLE)),
        );
        let leaf_to_old = no_exist_leaf * (AB::Expr::ONE - is_depth_zero.clone());
        tr.assert_zero(leaf_to_old.clone() * (AB::Expr::ONE - nxt(col::S_SMT_STEP_OLD)));
        tr.assert_zero(leaf_to_old.clone() * nxt(col::PHASE));
        tr.assert_zero(leaf_to_old.clone() * (nxt(col::DEPTH) - depth.clone() + AB::Expr::ONE));
        for k in 0..DIGEST_WORDS {
            tr.assert_zero(leaf_to_old.clone() * nxt(col::CUR_OLD + k));
            tr.assert_zero(leaf_to_old.clone() * (nxt(col::CUR_NEW + k) - out(k)));
        }

        // (d) From `S_SMT_OTHER_LEAF` -> `S_SMT_SPLIT` (PHASE=0, IS_SPLIT_START=1, CUR_OLD=out, CUR_NEW=KEY_LEAF):
        tr.assert_zero(s_other.clone() * (AB::Expr::ONE - nxt(col::S_SMT_SPLIT)));
        tr.assert_zero(s_other.clone() * nxt(col::PHASE));
        tr.assert_zero(s_other.clone() * (AB::Expr::ONE - nxt(col::IS_SPLIT_START)));
        for k in 0..DIGEST_WORDS {
            tr.assert_zero(s_other.clone() * (nxt(col::CUR_OLD + k) - out(k)));
            tr.assert_zero(s_other.clone() * (nxt(col::CUR_NEW + k) - cur(col::KEY_LEAF + k)));
        }

        // (e) From `S_SMT_SPLIT`:
        //   PHASE=0 -> S_SMT_SPLIT (PHASE=1), hold CUR_OLD, DEPTH, STOP_DEPTH
        //   PHASE=1 && !IS_STOP_DEPTH -> S_SMT_SPLIT (PHASE=0, DEPTH=DEPTH-1, CUR_NEW=out), hold CUR_OLD, STOP_DEPTH
        //   PHASE=1 && IS_STOP_DEPTH && IS_DEPTH_ZERO -> S_IDLE
        //   PHASE=1 && IS_STOP_DEPTH && !IS_DEPTH_ZERO -> S_SMT_STEP_OLD (PHASE=0, DEPTH=DEPTH-1, CUR_NEW=out), hold CUR_OLD
        tr.assert_zero(s_split.clone() * nxt(col::IS_SPLIT_START));
        tr.assert_zero(split_p0.clone() * (AB::Expr::ONE - nxt(col::S_SMT_SPLIT)));
        tr.assert_zero(split_p0.clone() * (AB::Expr::ONE - nxt(col::PHASE)));
        tr.assert_zero(split_p0.clone() * (nxt(col::DEPTH) - depth.clone()));
        tr.assert_zero(split_p0.clone() * (nxt(col::STOP_DEPTH) - stop_depth.clone()));
        for k in 0..DIGEST_WORDS {
            tr.assert_zero(split_p0.clone() * (nxt(col::CUR_OLD + k) - cur(col::CUR_OLD + k)));
        }

        let split_cont = split_p1.clone() * (AB::Expr::ONE - is_stop_depth.clone());
        tr.assert_zero(split_cont.clone() * (AB::Expr::ONE - nxt(col::S_SMT_SPLIT)));
        tr.assert_zero(split_cont.clone() * nxt(col::PHASE));
        tr.assert_zero(split_cont.clone() * (nxt(col::DEPTH) - depth.clone() + AB::Expr::ONE));
        tr.assert_zero(split_cont.clone() * (nxt(col::STOP_DEPTH) - stop_depth));
        for k in 0..DIGEST_WORDS {
            tr.assert_zero(split_cont.clone() * (nxt(col::CUR_OLD + k) - cur(col::CUR_OLD + k)));
            tr.assert_zero(split_cont.clone() * (nxt(col::CUR_NEW + k) - out(k)));
        }

        tr.assert_zero(
            split_at_stop.clone() * is_depth_zero.clone() * (AB::Expr::ONE - nxt(col::S_IDLE)),
        );
        let split_to_old = split_at_stop * (AB::Expr::ONE - is_depth_zero.clone());
        tr.assert_zero(split_to_old.clone() * (AB::Expr::ONE - nxt(col::S_SMT_STEP_OLD)));
        tr.assert_zero(split_to_old.clone() * nxt(col::PHASE));
        tr.assert_zero(split_to_old.clone() * (nxt(col::DEPTH) - depth.clone() + AB::Expr::ONE));
        for k in 0..DIGEST_WORDS {
            tr.assert_zero(split_to_old.clone() * (nxt(col::CUR_OLD + k) - cur(col::CUR_OLD + k)));
            tr.assert_zero(split_to_old.clone() * (nxt(col::CUR_NEW + k) - out(k)));
        }

        // (f) Interleaved `S_SMT_STEP_OLD` -> `S_SMT_STEP_NEW` (locks `SIB` & `DIR` identically!):
        tr.assert_zero(smt_old_p0.clone() * (AB::Expr::ONE - nxt(col::S_SMT_STEP_OLD)));
        tr.assert_zero(smt_old_p0.clone() * (AB::Expr::ONE - nxt(col::PHASE)));
        tr.assert_zero(smt_old_p1.clone() * (AB::Expr::ONE - nxt(col::S_SMT_STEP_NEW)));
        tr.assert_zero(smt_old_p1.clone() * nxt(col::PHASE));
        // Hold `SIB`, `DIR`, `DEPTH`, `CUR_NEW` across BOTH `smt_old_p0` and `smt_old_p1`!
        tr.assert_zero(s_smt_old.clone() * (nxt(col::DIR) - dir.clone()));
        tr.assert_zero(s_smt_old.clone() * (nxt(col::DEPTH) - depth.clone()));
        for k in 0..DIGEST_WORDS {
            tr.assert_zero(s_smt_old.clone() * (nxt(col::SIB + k) - cur(col::SIB + k)));
            tr.assert_zero(s_smt_old.clone() * (nxt(col::CUR_NEW + k) - cur(col::CUR_NEW + k)));
            tr.assert_zero(smt_old_p1.clone() * (nxt(col::CUR_OLD + k) - out(k)));
        }

        // `S_SMT_STEP_NEW`:
        tr.assert_zero(smt_new_p0.clone() * (AB::Expr::ONE - nxt(col::S_SMT_STEP_NEW)));
        tr.assert_zero(smt_new_p0.clone() * (AB::Expr::ONE - nxt(col::PHASE)));
        tr.assert_zero(smt_new_p0.clone() * (nxt(col::DEPTH) - depth.clone()));
        for k in 0..DIGEST_WORDS {
            tr.assert_zero(smt_new_p0.clone() * (nxt(col::CUR_OLD + k) - cur(col::CUR_OLD + k)));
        }
        tr.assert_zero(
            smt_new_p1.clone() * is_depth_zero.clone() * (AB::Expr::ONE - nxt(col::S_IDLE)),
        );
        let smt_next_lvl = smt_new_p1 * (AB::Expr::ONE - is_depth_zero);
        tr.assert_zero(smt_next_lvl.clone() * (AB::Expr::ONE - nxt(col::S_SMT_STEP_OLD)));
        tr.assert_zero(smt_next_lvl.clone() * nxt(col::PHASE));
        tr.assert_zero(smt_next_lvl.clone() * (nxt(col::DEPTH) - depth + AB::Expr::ONE));
        for k in 0..DIGEST_WORDS {
            tr.assert_zero(smt_next_lvl.clone() * (nxt(col::CUR_OLD + k) - cur(col::CUR_OLD + k)));
            tr.assert_zero(smt_next_lvl.clone() * (nxt(col::CUR_NEW + k) - out(k)));
        }

        // (g0) From `S_CM_ACC` (`PHASE=0 -> PHASE=1 -> S_CM_STEP_OLD(CM_LEVEL=0)`, holding `CUR_NEW`):
        tr.assert_zero(cm_acc_p0.clone() * (AB::Expr::ONE - nxt(col::S_CM_ACC)));
        tr.assert_zero(cm_acc_p0 * (AB::Expr::ONE - nxt(col::PHASE)));
        tr.assert_zero(cm_acc_p1.clone() * (AB::Expr::ONE - nxt(col::S_CM_STEP_OLD)));
        tr.assert_zero(cm_acc_p1.clone() * nxt(col::PHASE));
        tr.assert_zero(cm_acc_p1.clone() * nxt(col::CM_LEVEL));
        tr.assert_zero(cm_acc_p1.clone() * (nxt(col::POS_SHIFT) - cur(col::TREE_SIZE)));
        for k in 0..DIGEST_WORDS {
            tr.assert_zero(cm_acc_p1.clone() * nxt(col::CUR_OLD + k));
            tr.assert_zero(cm_acc_p1.clone() * nxt(col::EMPTY_CUR + k));
            tr.assert_zero(s_cm_acc.clone() * (nxt(col::CUR_NEW + k) - cur(col::CUR_NEW + k)));
        }

        // (g) Interleaved `S_CM_STEP_OLD` -> `S_CM_STEP_NEW` -> `S_CM_STEP_EMPTY`:
        tr.assert_zero(cm_old_p0.clone() * (AB::Expr::ONE - nxt(col::S_CM_STEP_OLD)));
        tr.assert_zero(cm_old_p0.clone() * (AB::Expr::ONE - nxt(col::PHASE)));
        tr.assert_zero(cm_old_p1.clone() * (AB::Expr::ONE - nxt(col::S_CM_STEP_NEW)));
        tr.assert_zero(cm_old_p1.clone() * nxt(col::PHASE));
        // Hold `SIB`, `DIR`, `CM_LEVEL`, `CUR_NEW`, `EMPTY_CUR`, `NEXT_POS_SHIFT` across BOTH `cm_old_p0` and `cm_old_p1`!
        tr.assert_zero(s_cm_old.clone() * (nxt(col::DIR) - dir));
        tr.assert_zero(s_cm_old.clone() * (nxt(col::CM_LEVEL) - cm_level.clone()));
        tr.assert_zero(s_cm_old.clone() * (nxt(col::NEXT_POS_SHIFT) - cur(col::NEXT_POS_SHIFT)));
        for k in 0..DIGEST_WORDS {
            tr.assert_zero(s_cm_old.clone() * (nxt(col::SIB + k) - cur(col::SIB + k)));
            tr.assert_zero(s_cm_old.clone() * (nxt(col::CUR_NEW + k) - cur(col::CUR_NEW + k)));
            tr.assert_zero(s_cm_old.clone() * (nxt(col::EMPTY_CUR + k) - cur(col::EMPTY_CUR + k)));
            tr.assert_zero(cm_old_p1.clone() * (nxt(col::CUR_OLD + k) - out(k)));
        }

        // `S_CM_STEP_NEW`:
        tr.assert_zero(cm_new_p0.clone() * (AB::Expr::ONE - nxt(col::S_CM_STEP_NEW)));
        tr.assert_zero(cm_new_p0.clone() * (AB::Expr::ONE - nxt(col::PHASE)));
        tr.assert_zero(cm_new_p0.clone() * (nxt(col::CM_LEVEL) - cm_level.clone()));
        tr.assert_zero(cm_new_p0.clone() * (nxt(col::NEXT_POS_SHIFT) - cur(col::NEXT_POS_SHIFT)));
        for k in 0..DIGEST_WORDS {
            tr.assert_zero(cm_new_p0.clone() * (nxt(col::CUR_OLD + k) - cur(col::CUR_OLD + k)));
            tr.assert_zero(cm_new_p0.clone() * (nxt(col::EMPTY_CUR + k) - cur(col::EMPTY_CUR + k)));
        }
        tr.assert_zero(do_upd_cm * (AB::Expr::ONE - nxt(col::S_IDLE)));
        let cm_to_emp = cm_new_p1 * (AB::Expr::ONE - is_last_cm);
        tr.assert_zero(cm_to_emp.clone() * (AB::Expr::ONE - nxt(col::S_CM_STEP_EMPTY)));
        tr.assert_zero(cm_to_emp.clone() * nxt(col::PHASE));
        tr.assert_zero(cm_to_emp.clone() * (nxt(col::CM_LEVEL) - cm_level.clone()));
        tr.assert_zero(cm_to_emp.clone() * (nxt(col::NEXT_POS_SHIFT) - cur(col::NEXT_POS_SHIFT)));
        for k in 0..DIGEST_WORDS {
            tr.assert_zero(cm_to_emp.clone() * (nxt(col::CUR_OLD + k) - cur(col::CUR_OLD + k)));
            tr.assert_zero(cm_to_emp.clone() * (nxt(col::CUR_NEW + k) - out(k)));
            tr.assert_zero(cm_to_emp.clone() * (nxt(col::EMPTY_CUR + k) - cur(col::EMPTY_CUR + k)));
        }

        // `S_CM_STEP_EMPTY`:
        tr.assert_zero(cm_emp_p0.clone() * (AB::Expr::ONE - nxt(col::S_CM_STEP_EMPTY)));
        tr.assert_zero(cm_emp_p0.clone() * (AB::Expr::ONE - nxt(col::PHASE)));
        tr.assert_zero(cm_emp_p0.clone() * (nxt(col::CM_LEVEL) - cm_level.clone()));
        tr.assert_zero(cm_emp_p0.clone() * (nxt(col::NEXT_POS_SHIFT) - cur(col::NEXT_POS_SHIFT)));
        for k in 0..DIGEST_WORDS {
            tr.assert_zero(cm_emp_p0.clone() * (nxt(col::CUR_OLD + k) - cur(col::CUR_OLD + k)));
            tr.assert_zero(cm_emp_p0.clone() * (nxt(col::CUR_NEW + k) - cur(col::CUR_NEW + k)));
        }
        tr.assert_zero(cm_emp_p1.clone() * (AB::Expr::ONE - nxt(col::S_CM_STEP_OLD)));
        tr.assert_zero(cm_emp_p1.clone() * nxt(col::PHASE));
        tr.assert_zero(cm_emp_p1.clone() * (nxt(col::CM_LEVEL) - cm_level - AB::Expr::ONE));
        tr.assert_zero(cm_emp_p1.clone() * (nxt(col::POS_SHIFT) - cur(col::NEXT_POS_SHIFT)));
        for k in 0..DIGEST_WORDS {
            tr.assert_zero(cm_emp_p1.clone() * (nxt(col::CUR_OLD + k) - cur(col::CUR_OLD + k)));
            tr.assert_zero(cm_emp_p1.clone() * (nxt(col::CUR_NEW + k) - cur(col::CUR_NEW + k)));
            tr.assert_zero(cm_emp_p1.clone() * (nxt(col::EMPTY_CUR + k) - out(k)));
        }
    }
}

/// Precompute the 32 empty subtree hashes of `CommitmentTree` (matching `mozaga-ledger::tree`).
fn empty_cm_subtrees() -> [Hash48; CM_TREE_DEPTH] {
    let mut empty = [[0u8; 48]; CM_TREE_DEPTH];
    for l in 1..CM_TREE_DEPTH {
        empty[l] = mozaga_primitives::note::tree_node(&empty[l - 1], &empty[l - 1]);
    }
    empty
}

/// Populate all constrained zero-check and degree-reducing helper columns on a single row.
fn finalize_row_helpers(row: &mut [Val]) {
    let depth = row[col::DEPTH];
    let stop_depth = row[col::STOP_DEPTH];
    let cm_level = row[col::CM_LEVEL];

    if depth == Val::ZERO {
        row[col::IS_DEPTH_ZERO] = Val::ONE;
        row[col::INV_DEPTH] = Val::ZERO;
    } else {
        row[col::IS_DEPTH_ZERO] = Val::ZERO;
        row[col::INV_DEPTH] = depth.inverse();
    }

    let stop_diff = depth - stop_depth;
    if stop_diff == Val::ZERO {
        row[col::IS_STOP_DEPTH] = Val::ONE;
        row[col::INV_STOP_DIFF] = Val::ZERO;
    } else {
        row[col::IS_STOP_DEPTH] = Val::ZERO;
        row[col::INV_STOP_DIFF] = stop_diff.inverse();
    }

    let cm_rem = Val::from_u64((CM_TREE_DEPTH - 1) as u64) - cm_level;
    if cm_rem == Val::ZERO {
        row[col::IS_LAST_CM_LVL] = Val::ONE;
        row[col::INV_CM_REM] = Val::ZERO;
    } else {
        row[col::IS_LAST_CM_LVL] = Val::ZERO;
        row[col::INV_CM_REM] = cm_rem.inverse();
    }

    let phase = row[col::PHASE];
    let one_m_p = Val::ONE - phase;
    let chk_target = row[col::CHK_TARGET];

    row[col::IS_SUB3_NF] = row[col::SUB + 3] * (Val::ONE - chk_target);
    row[col::IS_SUB3_OTH] = row[col::SUB + 3] * chk_target;
    row[col::NF_ACC_P0] = row[col::S_NF_ACC] * one_m_p;
    row[col::NF_ACC_P1] = row[col::S_NF_ACC] * phase;
    row[col::CM_ACC_P0] = row[col::S_CM_ACC] * one_m_p;
    row[col::CM_ACC_P1] = row[col::S_CM_ACC] * phase;
    row[col::DO_UPD_TX_CM] = row[col::CM_ACC_P1] * (Val::ONE - row[col::IS_MATURED_CM]);
    row[col::DO_UPD_MATURED_CM] = row[col::CM_ACC_P1] * row[col::IS_MATURED_CM];
    row[col::NO_EXIST_LEAF] = row[col::S_SMT_LEAF] * (Val::ONE - row[col::HAS_EXISTING]);
    row[col::DO_SORT] = row[col::S_SMT_LEAF] * row[col::HAS_PREV_NF];
    row[col::SPLIT_P0] = row[col::S_SMT_SPLIT] * one_m_p;
    row[col::SPLIT_P1] = row[col::S_SMT_SPLIT] * phase;
    row[col::SPLIT_AT_STOP] = row[col::SPLIT_P1] * row[col::IS_STOP_DEPTH];
    row[col::SMT_OLD_P0] = row[col::S_SMT_STEP_OLD] * one_m_p;
    row[col::SMT_OLD_P1] = row[col::S_SMT_STEP_OLD] * phase;
    row[col::SMT_NEW_P0] = row[col::S_SMT_STEP_NEW] * one_m_p;
    row[col::SMT_NEW_P1] = row[col::S_SMT_STEP_NEW] * phase;
    row[col::CM_OLD_P0] = row[col::S_CM_STEP_OLD] * one_m_p;
    row[col::CM_OLD_P1] = row[col::S_CM_STEP_OLD] * phase;
    row[col::CM_NEW_P0] = row[col::S_CM_STEP_NEW] * one_m_p;
    row[col::CM_NEW_P1] = row[col::S_CM_STEP_NEW] * phase;
    row[col::CM_EMP_P0] = row[col::S_CM_STEP_EMPTY] * one_m_p;
    row[col::CM_EMP_P1] = row[col::S_CM_STEP_EMPTY] * phase;

    row[col::DO_UPD_SMT] =
        (row[col::NO_EXIST_LEAF] + row[col::SPLIT_AT_STOP] + row[col::SMT_NEW_P1])
            * row[col::IS_DEPTH_ZERO];
    row[col::DO_UPD_CM] = row[col::CM_NEW_P1] * row[col::IS_LAST_CM_LVL];
}

/// Populate `key_bit` selector columns for depth `d` on a `SPLIT_P0` or `SMT_OLD_P0` row.
fn fill_key_bit_cols(
    row: &mut [Val],
    d: u16,
    nf_bytes: &Nullifier,
    other_bytes: Option<&Nullifier>,
) {
    let byte_idx = (d / 8) as usize;
    let bit_idx = (d % 8) as usize;
    row[col::BYTE_SEL + byte_idx] = Val::ONE;
    row[col::BIT_SEL + bit_idx] = Val::ONE;
    let b = nf_bytes[byte_idx];
    row[col::ACTIVE_BYTE] = Val::from_u64(u64::from(b));
    for k in 0..8 {
        row[col::BYTE_BITS + k] = Val::from_u64(u64::from((b >> (7 - k)) & 1));
    }
    row[col::DIR] = Val::from_u64(u64::from((b >> (7 - bit_idx)) & 1));

    if let Some(ob_arr) = other_bytes {
        let ob = ob_arr[byte_idx];
        row[col::OTHER_ACTIVE_BYTE] = Val::from_u64(u64::from(ob));
        for k in 0..8 {
            row[col::OTHER_BYTE_BITS + k] = Val::from_u64(u64::from((ob >> (7 - k)) & 1));
        }
        row[col::OTHER_DIR] = Val::from_u64(u64::from((ob >> (7 - bit_idx)) & 1));
        for j in 0..=byte_idx {
            row[col::PREFIX_MATCH + j] = Val::ONE;
        }
        for k in 0..=bit_idx {
            row[col::BIT_PREFIX + k] = Val::ONE;
        }
    }
}

/// Build the deterministic-FSM `BlockStateAir` execution trace from a verified `BlockStateWitness`.
#[allow(clippy::too_many_lines)]
pub fn build_block_state_trace(
    w: &BlockStateWitness,
) -> Result<(RowMajorMatrix<Val>, usize), String> {
    let st = &w.statement;
    let pv = st
        .to_public_values()
        .ok_or_else(|| "non-canonical or out-of-range BlockStateStatement".to_string())?;

    // Check monetary conservation & exact 10% floor treasury split eagerly.
    let total_in = st
        .block_reward
        .checked_add(st.total_fees)
        .ok_or_else(|| "block reward + fees overflow".to_string())?;
    let expected_share = total_in / 10;
    let treasury_rem = total_in % 10;
    if st.treasury_share != expected_share {
        return Err(format!(
            "treasury_share {} != expected 10% floor {}",
            st.treasury_share, expected_share
        ));
    }
    if st.next_minted != st.prev_minted.wrapping_add(st.block_reward)
        || st.next_treasury_unclaimed.wrapping_add(st.treasury_claim)
            != st.prev_treasury_unclaimed.wrapping_add(st.treasury_share)
        || st.coinbase_amount.wrapping_add(st.treasury_share) != total_in
    {
        return Err("block monetary conservation violated".into());
    }

    // Validate `TxAggStatement` consistency with `BlockStateStatement` eagerly.
    if w.tx_agg_statement.vk_hash != canonical_tx_agg_vk_hash() {
        return Err("tx_agg_statement vk_hash does not match canonical_tx_agg_vk_hash".into());
    }
    let tx_agg_pv = w
        .tx_agg_statement
        .to_public_values()
        .ok_or_else(|| "non-canonical tx_agg_statement".to_string())?;
    if w.tx_agg_statement.digest_hash48() != Some(st.tx_agg_statement_hash) {
        return Err("tx_agg_statement digest != statement.tx_agg_statement_hash".into());
    }
    if w.tx_agg_statement.total_fee != st.total_fees {
        return Err("tx_agg_statement.total_fee != statement.total_fees".into());
    }
    let tx_nf_target: [Val; 6] = core::array::from_fn(|k| tx_agg_pv[18 + k]);
    let tx_cm_target: [Val; 6] = core::array::from_fn(|k| tx_agg_pv[24 + k]);

    // Verify strict sorting on nullifier batch.
    for pair in w.smt_witnesses.windows(2) {
        if pair[0].key >= pair[1].key {
            return Err("SMT nullifier witnesses are not strictly sorted".into());
        }
    }
    let total_cm_appends = w.cm_appends.len() as u64 + w.matured_cm_appends.len() as u64;
    if st.prev_tree_size + total_cm_appends != st.next_tree_size {
        return Err("CommitmentTree append count mismatch".into());
    }

    struct RowState {
        smt_root: [Val; 6],
        cm_root: [Val; 6],
        tree_size: u64,
        prev_nf_bytes: [u8; 24],
        has_prev_nf: bool,
        cm_started: bool,
        is_matured_cm: bool,
        nf_acc: [Val; 6],
        tx_cm_acc: [Val; 6],
        matured_cm_acc: [Val; 6],
        tx_nf_target: [Val; 6],
        tx_cm_target: [Val; 6],
    }

    let mut rs = RowState {
        smt_root: hash48_to_fields(&st.prev_nullifier_root)
            .ok_or_else(|| "non-canonical prev_nullifier_root".to_string())?,
        cm_root: hash48_to_fields(&st.prev_commitment_root)
            .ok_or_else(|| "non-canonical prev_commitment_root".to_string())?,
        tree_size: st.prev_tree_size,
        prev_nf_bytes: [0u8; 24],
        has_prev_nf: false,
        cm_started: false,
        is_matured_cm: false,
        nf_acc: [Val::ZERO; 6],
        tx_cm_acc: [Val::ZERO; 6],
        matured_cm_acc: [Val::ZERO; 6],
        tx_nf_target,
        tx_cm_target,
    };

    let dummy_in = [Val::ZERO; AP_WIDTH];
    let mut rows: Vec<Vec<Val>> = Vec::new();

    let make_base_row = |s: &RowState, nf_b: &[u8; 24]| -> Vec<Val> {
        let mut r = vec![Val::ZERO; STATE_WIDTH];
        r[col::SMT_ROOT..col::SMT_ROOT + 6].copy_from_slice(&s.smt_root);
        r[col::CM_ROOT..col::CM_ROOT + 6].copy_from_slice(&s.cm_root);
        r[col::TREE_SIZE] = Val::from_u64(s.tree_size);
        r[col::HAS_PREV_NF] = Val::from_bool(s.has_prev_nf);
        r[col::CM_STARTED] = Val::from_bool(s.cm_started);
        r[col::IS_MATURED_CM] = Val::from_bool(s.is_matured_cm);
        r[col::NF_ACC..col::NF_ACC + 6].copy_from_slice(&s.nf_acc);
        r[col::TX_CM_ACC..col::TX_CM_ACC + 6].copy_from_slice(&s.tx_cm_acc);
        r[col::MATURED_CM_ACC..col::MATURED_CM_ACC + 6].copy_from_slice(&s.matured_cm_acc);
        r[col::TX_NF_TARGET..col::TX_NF_TARGET + 6].copy_from_slice(&s.tx_nf_target);
        r[col::TX_CM_TARGET..col::TX_CM_TARGET + 6].copy_from_slice(&s.tx_cm_target);
        for j in 0..24 {
            r[col::PREV_NF_BYTES + j] = Val::from_u64(u64::from(s.prev_nf_bytes[j]));
            r[col::NF_BYTES + j] = Val::from_u64(u64::from(nf_b[j]));
        }
        r
    };

    // Rows 0..12: periodic `S_IDLE` rows for monetary range checks, metadata,
    // and in-circuit 6-permutation `TxAggStatement::digest()` reconstruction (rows 0..6).
    let amounts = [
        st.total_fees,
        st.block_reward,
        st.treasury_share,
        st.treasury_claim,
        st.prev_minted,
        st.next_minted,
        st.prev_treasury_unclaimed,
        st.next_treasury_unclaimed,
        st.coinbase_amount,
        treasury_rem,
        9 - treasury_rem,
        0,
    ];
    let mut ta_state = initial_state::<Val>(DomainTag::TX_AGG, MODE_FIXED_FIELDS, 32);
    for (idx, &amt) in amounts.iter().enumerate() {
        let mut r = make_base_row(&rs, &[0u8; 24]);
        r[col::S_IDLE] = Val::ONE;
        r[col::AMT_VAL] = Val::from_u64(amt);
        for b in 0..AMOUNT_BITS {
            r[col::AMT_BITS + b] = Val::from_u64((amt >> b) & 1);
        }
        if idx == 0 {
            r[col::PUB_BIND..col::PUB_BIND + 6].copy_from_slice(&pv[24..30]);
        } else if idx == 1 {
            r[col::PUB_BIND..col::PUB_BIND + 6].copy_from_slice(&pv[30..36]);
        } else if idx == 2 {
            r[col::PUB_BIND] = pv[38];
        }
        if idx < 6 {
            if idx < 5 {
                for k in 0..RATE {
                    ta_state[k] += tx_agg_pv[6 * idx + k];
                }
            } else {
                ta_state[0] += tx_agg_pv[30];
                ta_state[1] += tx_agg_pv[31];
                ta_state[2] += Val::ONE;
            }
            ta_state = perm_air::fill_row(&mut r, ta_state);
        } else {
            let _ = perm_air::fill_row(&mut r, dummy_in);
        }
        finalize_row_helpers(&mut r);
        rows.push(r);
    }

    // Helper: emit 4 `S_SMT_BYTECHK` rows for `target_bytes` (`chk_target = false => NF_BYTES`, `true => OTHER_NF_BYTES`).
    let push_bytechk = |rows: &mut Vec<Vec<Val>>,
                        s: &RowState,
                        nf_b: &[u8; 24],
                        oth_b: &[u8; 24],
                        chk_target: bool,
                        key_leaf: &[Val; 6],
                        stop_depth: u16|
     -> Result<[Val; 3], String> {
        let target = if chk_target { oth_b } else { nf_b };
        let kf = nullifier_to_fields(target)
            .ok_or_else(|| "non-canonical nullifier limb (>= p)".to_string())?;
        for s_idx in 0..4 {
            let mut r = make_base_row(s, nf_b);
            r[col::S_SMT_BYTECHK] = Val::ONE;
            r[col::CHK_TARGET] = Val::from_bool(chk_target);
            r[col::SUB + s_idx] = Val::ONE;
            if chk_target {
                for j in 0..24 {
                    r[col::OTHER_NF_BYTES + j] = Val::from_u64(u64::from(oth_b[j]));
                }
                r[col::KEY_LEAF..col::KEY_LEAF + 6].copy_from_slice(key_leaf);
                r[col::STOP_DEPTH] = Val::from_u64(u64::from(stop_depth));
            }
            for m in 0..6 {
                let bval = target[6 * s_idx + m];
                for bit in 0..8 {
                    r[col::AMT_BITS + 8 * m + bit] = Val::from_u64(u64::from((bval >> bit) & 1));
                }
            }
            if s_idx == 3 {
                r[col::NF_KEY..col::NF_KEY + 3].copy_from_slice(&kf);
                for i in 0..3 {
                    let hi32 = u32::from_le_bytes([
                        target[8 * i + 4],
                        target[8 * i + 5],
                        target[8 * i + 6],
                        target[8 * i + 7],
                    ]);
                    if hi32 == u32::MAX {
                        r[col::IS_MAX_HI + i] = Val::ONE;
                        r[col::INV_HI_GAP + i] = Val::ZERO;
                    } else {
                        r[col::IS_MAX_HI + i] = Val::ZERO;
                        let gap = Val::from_u64(u64::from(u32::MAX - hi32));
                        r[col::INV_HI_GAP + i] = gap.inverse();
                    }
                }
            }
            let _ = perm_air::fill_row(&mut r, dummy_in);
            finalize_row_helpers(&mut r);
            rows.push(r);
        }
        Ok(kf)
    };

    // Helper: fill a 2-row `SMT_NODE` or `NOTE_ND` permutation pair.
    let fill_node_pair = |r0: &mut [Val],
                          r1: &mut [Val],
                          tag: DomainTag,
                          a: [Val; 6],
                          b: [Val; 6],
                          dir: bool|
     -> [Val; 6] {
        let (left_blk, right_blk) = if dir { (b, a) } else { (a, b) };
        let mut s0 = initial_state::<Val>(tag, MODE_FIXED_FIELDS, 12);
        for k in 0..RATE {
            s0[k] += left_blk[k];
        }
        let out0 = perm_air::fill_row(r0, s0);
        let mut s1 = out0;
        for k in 0..RATE {
            s1[k] += right_blk[k];
        }
        let out1 = perm_air::fill_row(r1, s1);
        core::array::from_fn(|k| out1[k])
    };

    // SMT batch: nullifier non-membership, running `NF_ACC` accumulation, and sorted insertion.
    let empty_f = [Val::ZERO; 6];
    for wit in &w.smt_witnesses {
        let old_root_bytes = fields_to_hash48(&rs.smt_root);
        let expected_new = verify_insert_witness(&old_root_bytes, wit)
            .map_err(|e| format!("invalid SMT witness: {e:?}"))?;
        let expected_new_f = hash48_to_fields(&expected_new)
            .ok_or_else(|| "non-canonical SMT new root".to_string())?;

        // Step A1: 4 `S_SMT_BYTECHK` rows for `wit.key`.
        let kf = push_bytechk(
            &mut rows,
            &rs,
            &wit.key,
            &[0u8; 24],
            false,
            &empty_f,
            wit.stop_depth,
        )?;

        // Step A1b: 2 `S_NF_ACC` rows folding `kf` into `rs.nf_acc`.
        {
            let mut a0 = make_base_row(&rs, &wit.key);
            let mut a1 = make_base_row(&rs, &wit.key);
            for (r, ph) in [(&mut a0, Val::ZERO), (&mut a1, Val::ONE)] {
                r[col::S_NF_ACC] = Val::ONE;
                r[col::PHASE] = ph;
                r[col::NF_KEY..col::NF_KEY + 3].copy_from_slice(&kf);
            }
            let mut s0 = initial_state::<Val>(DomainTag::BLOCK_STATE, MODE_FIXED_FIELDS, 9);
            for (slot, &acc_k) in s0.iter_mut().zip(rs.nf_acc.iter()) {
                *slot += acc_k;
            }
            let out0 = perm_air::fill_row(&mut a0, s0);
            let mut s1 = out0;
            for k in 0..3 {
                s1[k] += kf[k];
            }
            s1[3] += Val::ONE;
            let out1 = perm_air::fill_row(&mut a1, s1);
            finalize_row_helpers(&mut a0);
            finalize_row_helpers(&mut a1);
            rows.push(a0);
            rows.push(a1);
            rs.nf_acc = core::array::from_fn(|k| out1[k]);
        }

        // Step A2: 1 `S_SMT_LEAF` row (+ strict 24-byte sorting when `has_prev_nf == true`).
        let mut r_leaf = make_base_row(&rs, &wit.key);
        r_leaf[col::S_SMT_LEAF] = Val::ONE;
        r_leaf[col::NF_KEY..col::NF_KEY + 3].copy_from_slice(&kf);
        r_leaf[col::HAS_EXISTING] = Val::from_bool(wit.existing.is_some());
        r_leaf[col::DEPTH] = Val::from_u64(u64::from(wit.stop_depth));
        r_leaf[col::STOP_DEPTH] = Val::from_u64(u64::from(wit.stop_depth));
        if rs.has_prev_nf {
            let diff_idx = (0..24)
                .find(|&j| rs.prev_nf_bytes[j] != wit.key[j])
                .ok_or_else(|| "duplicate nullifier in block batch".to_string())?;
            let delta = wit.key[diff_idx]
                .checked_sub(rs.prev_nf_bytes[diff_idx])
                .and_then(|d| d.checked_sub(1))
                .ok_or_else(|| "nullifiers not strictly increasing".to_string())?;
            r_leaf[col::DIFF_SEL + diff_idx] = Val::ONE;
            for j in 0..=diff_idx {
                r_leaf[col::PREFIX_MATCH + j] = Val::ONE;
            }
            r_leaf[col::SORT_DELTA] = Val::from_u64(u64::from(delta));
            for bit in 0..8 {
                r_leaf[col::SORT_DELTA_BITS + bit] = Val::from_u64(u64::from((delta >> bit) & 1));
            }
        }
        let mut ls = initial_state::<Val>(DomainTag::SMT_LEAF, MODE_FIXED_FIELDS, 3);
        ls[0] = kf[0];
        ls[1] = kf[1];
        ls[2] = kf[2];
        ls[3] = Val::ONE;
        let leaf_out = perm_air::fill_row(&mut r_leaf, ls);
        let key_leaf: [Val; 6] = core::array::from_fn(|k| leaf_out[k]);
        finalize_row_helpers(&mut r_leaf);
        rows.push(r_leaf);

        // `PREV_NF_BYTES` and `HAS_PREV_NF` update immediately after `S_SMT_LEAF`.
        rs.prev_nf_bytes = wit.key;
        rs.has_prev_nf = true;

        // Step A3: Optional `OTHER_LEAF` + `S_SMT_SPLIT` (when `existing.is_some()`).
        let (mut cur_old, mut cur_new) = match wit.existing {
            None => {
                if wit.stop_depth == 0 {
                    if rs.smt_root != empty_f {
                        return Err("SMT root not empty at stop_depth 0".into());
                    }
                    rs.smt_root = key_leaf;
                    // Return to S_IDLE before next operation.
                    let mut r_idle = make_base_row(&rs, &[0u8; 24]);
                    r_idle[col::S_IDLE] = Val::ONE;
                    let _ = perm_air::fill_row(&mut r_idle, dummy_in);
                    finalize_row_helpers(&mut r_idle);
                    rows.push(r_idle);
                    continue;
                }
                (empty_f, key_leaf)
            }
            Some(other) => {
                let oth_kf = push_bytechk(
                    &mut rows,
                    &rs,
                    &wit.key,
                    &other,
                    true,
                    &key_leaf,
                    wit.stop_depth,
                )?;

                let mut r_oth = make_base_row(&rs, &wit.key);
                r_oth[col::S_SMT_OTHER_LEAF] = Val::ONE;
                r_oth[col::NF_KEY..col::NF_KEY + 3].copy_from_slice(&oth_kf);
                for j in 0..24 {
                    r_oth[col::OTHER_NF_BYTES + j] = Val::from_u64(u64::from(other[j]));
                }
                r_oth[col::KEY_LEAF..col::KEY_LEAF + 6].copy_from_slice(&key_leaf);
                r_oth[col::STOP_DEPTH] = Val::from_u64(u64::from(wit.stop_depth));
                let mut os = initial_state::<Val>(DomainTag::SMT_LEAF, MODE_FIXED_FIELDS, 3);
                os[0] = oth_kf[0];
                os[1] = oth_kf[1];
                os[2] = oth_kf[2];
                os[3] = Val::ONE;
                let oth_out = perm_air::fill_row(&mut r_oth, os);
                let other_leaf: [Val; 6] = core::array::from_fn(|k| oth_out[k]);
                finalize_row_helpers(&mut r_oth);
                rows.push(r_oth);

                let mut h = key_leaf;
                for d in (wit.stop_depth..=wit.split_depth).rev() {
                    let is_start = d == wit.split_depth;
                    let sib_h = if is_start { other_leaf } else { empty_f };
                    let dir_d = key_bit(&wit.key, d) == 1;

                    let mut r0 = make_base_row(&rs, &wit.key);
                    let mut r1 = make_base_row(&rs, &wit.key);
                    r0[col::S_SMT_SPLIT] = Val::ONE;
                    r1[col::S_SMT_SPLIT] = Val::ONE;
                    r0[col::PHASE] = Val::ZERO;
                    r1[col::PHASE] = Val::ONE;
                    r0[col::IS_SPLIT_START] = Val::from_bool(is_start);
                    r0[col::DEPTH] = Val::from_u64(u64::from(d));
                    r1[col::DEPTH] = Val::from_u64(u64::from(d));
                    r0[col::STOP_DEPTH] = Val::from_u64(u64::from(wit.stop_depth));
                    r1[col::STOP_DEPTH] = Val::from_u64(u64::from(wit.stop_depth));
                    r0[col::CUR_OLD..col::CUR_OLD + 6].copy_from_slice(&other_leaf);
                    r1[col::CUR_OLD..col::CUR_OLD + 6].copy_from_slice(&other_leaf);
                    r0[col::CUR_NEW..col::CUR_NEW + 6].copy_from_slice(&h);
                    r0[col::SIB..col::SIB + 6].copy_from_slice(&sib_h);
                    if is_start {
                        for j in 0..24 {
                            r0[col::OTHER_NF_BYTES + j] = Val::from_u64(u64::from(other[j]));
                        }
                    }
                    fill_key_bit_cols(&mut r0, d, &wit.key, is_start.then_some(&other));

                    h = fill_node_pair(&mut r0, &mut r1, DomainTag::SMT_NODE, h, sib_h, dir_d);
                    finalize_row_helpers(&mut r0);
                    finalize_row_helpers(&mut r1);
                    rows.push(r0);
                    rows.push(r1);
                }

                if wit.stop_depth == 0 {
                    if other_leaf != rs.smt_root {
                        return Err("SMT root mismatch at split stop_depth 0".into());
                    }
                    rs.smt_root = h;
                    let mut r_idle = make_base_row(&rs, &[0u8; 24]);
                    r_idle[col::S_IDLE] = Val::ONE;
                    let _ = perm_air::fill_row(&mut r_idle, dummy_in);
                    finalize_row_helpers(&mut r_idle);
                    rows.push(r_idle);
                    continue;
                }
                (other_leaf, h)
            }
        };

        // Step A4: Interleaved `S_SMT_STEP_OLD` -> `S_SMT_STEP_NEW` for `d = STOP_DEPTH - 1 ..= 0`.
        for d in (0..wit.stop_depth).rev() {
            let sib = hash48_to_fields(&wit.siblings[usize::from(d)])
                .ok_or_else(|| "non-canonical SMT sibling".to_string())?;
            let dir_d = key_bit(&wit.key, d) == 1;

            // OLD 2 rows:
            let mut o0 = make_base_row(&rs, &wit.key);
            let mut o1 = make_base_row(&rs, &wit.key);
            for (r, ph) in [(&mut o0, Val::ZERO), (&mut o1, Val::ONE)] {
                r[col::S_SMT_STEP_OLD] = Val::ONE;
                r[col::PHASE] = ph;
                r[col::DEPTH] = Val::from_u64(u64::from(d));
                r[col::SIB..col::SIB + 6].copy_from_slice(&sib);
                r[col::DIR] = Val::from_bool(dir_d);
                r[col::CUR_NEW..col::CUR_NEW + 6].copy_from_slice(&cur_new);
            }
            o0[col::CUR_OLD..col::CUR_OLD + 6].copy_from_slice(&cur_old);
            fill_key_bit_cols(&mut o0, d, &wit.key, None);
            cur_old = fill_node_pair(&mut o0, &mut o1, DomainTag::SMT_NODE, cur_old, sib, dir_d);
            finalize_row_helpers(&mut o0);
            finalize_row_helpers(&mut o1);
            rows.push(o0);
            rows.push(o1);

            // NEW 2 rows (EXACT same `sib` and `dir_d`!):
            let mut n0 = make_base_row(&rs, &wit.key);
            let mut n1 = make_base_row(&rs, &wit.key);
            for (r, ph) in [(&mut n0, Val::ZERO), (&mut n1, Val::ONE)] {
                r[col::S_SMT_STEP_NEW] = Val::ONE;
                r[col::PHASE] = ph;
                r[col::DEPTH] = Val::from_u64(u64::from(d));
                r[col::CUR_OLD..col::CUR_OLD + 6].copy_from_slice(&cur_old);
            }
            n0[col::CUR_NEW..col::CUR_NEW + 6].copy_from_slice(&cur_new);
            n0[col::SIB..col::SIB + 6].copy_from_slice(&sib);
            n0[col::DIR] = Val::from_bool(dir_d);
            cur_new = fill_node_pair(&mut n0, &mut n1, DomainTag::SMT_NODE, cur_new, sib, dir_d);
            finalize_row_helpers(&mut n0);
            finalize_row_helpers(&mut n1);
            rows.push(n0);
            rows.push(n1);
        }

        if cur_old != rs.smt_root {
            return Err("SMT old root fold mismatch".into());
        }
        debug_assert_eq!(cur_new, expected_new_f);
        rs.smt_root = cur_new;

        // Return to `S_IDLE` cleanly.
        let mut r_idle = make_base_row(&rs, &[0u8; 24]);
        r_idle[col::S_IDLE] = Val::ONE;
        let _ = perm_air::fill_row(&mut r_idle, dummy_in);
        finalize_row_helpers(&mut r_idle);
        rows.push(r_idle);
    }

    if fields_to_hash48(&rs.smt_root) != st.next_nullifier_root {
        return Err("final SMT root does not match statement.next_nullifier_root".into());
    }
    if rs.nf_acc != rs.tx_nf_target {
        return Err("final NF_ACC does not match tx_agg_statement.nullifiers_root".into());
    }

    // Commitment-tree sequential appends: first tx outputs (`is_matured = false`),
    // then matured coinbase/treasury commitments (`is_matured = true`).
    let empty_sub = empty_cm_subtrees();
    for (is_matured, appends) in [(false, &w.cm_appends), (true, &w.matured_cm_appends)] {
        for app in appends {
            if app.position != rs.tree_size || app.old_root != fields_to_hash48(&rs.cm_root) {
                return Err("CommitmentTree append position or old_root mismatch".into());
            }
            rs.cm_started = true;
            rs.is_matured_cm = is_matured;
            let cm_f = hash48_to_fields(&app.commitment)
                .ok_or_else(|| "non-canonical commitment".to_string())?;

            // Step B0: 2 `S_CM_ACC` rows folding `cm_f` into `TX_CM_ACC` or `MATURED_CM_ACC`.
            {
                let mut a0 = make_base_row(&rs, &[0u8; 24]);
                let mut a1 = make_base_row(&rs, &[0u8; 24]);
                for (r, ph) in [(&mut a0, Val::ZERO), (&mut a1, Val::ONE)] {
                    r[col::S_CM_ACC] = Val::ONE;
                    r[col::PHASE] = ph;
                    r[col::CUR_NEW..col::CUR_NEW + 6].copy_from_slice(&cm_f);
                }
                let base_acc = if is_matured {
                    rs.matured_cm_acc
                } else {
                    rs.tx_cm_acc
                };
                let new_acc = fill_node_pair(
                    &mut a0,
                    &mut a1,
                    DomainTag::BLOCK_STATE,
                    base_acc,
                    cm_f,
                    false,
                );
                finalize_row_helpers(&mut a0);
                finalize_row_helpers(&mut a1);
                rows.push(a0);
                rows.push(a1);
                if is_matured {
                    rs.matured_cm_acc = new_acc;
                } else {
                    rs.tx_cm_acc = new_acc;
                }
            }

            let mut cur_old = empty_f;
            let mut cur_new = cm_f;
            let mut empty_cur = empty_f;
            let mut pos_shift = app.position;

            for (l, &empty_l) in empty_sub.iter().enumerate().take(CM_TREE_DEPTH) {
                let dir_l = (pos_shift & 1) == 1;
                let next_pos_shift = pos_shift >> 1;
                let sib_bytes = if dir_l { app.siblings[l] } else { empty_l };
                let sib_f = hash48_to_fields(&sib_bytes)
                    .ok_or_else(|| "non-canonical CM sibling".to_string())?;

                // OLD 2 rows:
                let mut o0 = make_base_row(&rs, &[0u8; 24]);
                let mut o1 = make_base_row(&rs, &[0u8; 24]);
                for (r, ph) in [(&mut o0, Val::ZERO), (&mut o1, Val::ONE)] {
                    r[col::S_CM_STEP_OLD] = Val::ONE;
                    r[col::PHASE] = ph;
                    r[col::CM_LEVEL] = Val::from_u64(l as u64);
                    r[col::SIB..col::SIB + 6].copy_from_slice(&sib_f);
                    r[col::DIR] = Val::from_bool(dir_l);
                    r[col::CUR_NEW..col::CUR_NEW + 6].copy_from_slice(&cur_new);
                    r[col::EMPTY_CUR..col::EMPTY_CUR + 6].copy_from_slice(&empty_cur);
                    r[col::NEXT_POS_SHIFT] = Val::from_u64(next_pos_shift);
                }
                o0[col::POS_SHIFT] = Val::from_u64(pos_shift);
                o0[col::CUR_OLD..col::CUR_OLD + 6].copy_from_slice(&cur_old);
                cur_old =
                    fill_node_pair(&mut o0, &mut o1, DomainTag::NOTE_ND, cur_old, sib_f, dir_l);
                finalize_row_helpers(&mut o0);
                finalize_row_helpers(&mut o1);
                rows.push(o0);
                rows.push(o1);

                // NEW 2 rows (EXACT same `sib_f` and `dir_l`!):
                let mut n0 = make_base_row(&rs, &[0u8; 24]);
                let mut n1 = make_base_row(&rs, &[0u8; 24]);
                for (r, ph) in [(&mut n0, Val::ZERO), (&mut n1, Val::ONE)] {
                    r[col::S_CM_STEP_NEW] = Val::ONE;
                    r[col::PHASE] = ph;
                    r[col::CM_LEVEL] = Val::from_u64(l as u64);
                    r[col::CUR_OLD..col::CUR_OLD + 6].copy_from_slice(&cur_old);
                    r[col::EMPTY_CUR..col::EMPTY_CUR + 6].copy_from_slice(&empty_cur);
                    r[col::NEXT_POS_SHIFT] = Val::from_u64(next_pos_shift);
                }
                n0[col::CUR_NEW..col::CUR_NEW + 6].copy_from_slice(&cur_new);
                n0[col::SIB..col::SIB + 6].copy_from_slice(&sib_f);
                n0[col::DIR] = Val::from_bool(dir_l);
                cur_new =
                    fill_node_pair(&mut n0, &mut n1, DomainTag::NOTE_ND, cur_new, sib_f, dir_l);
                finalize_row_helpers(&mut n0);
                finalize_row_helpers(&mut n1);
                rows.push(n0);
                rows.push(n1);

                if l + 1 < CM_TREE_DEPTH {
                    // EMPTY 2 rows: `empty_cur = NOTE_ND(empty_cur, empty_cur)`.
                    let mut e0 = make_base_row(&rs, &[0u8; 24]);
                    let mut e1 = make_base_row(&rs, &[0u8; 24]);
                    for (r, ph) in [(&mut e0, Val::ZERO), (&mut e1, Val::ONE)] {
                        r[col::S_CM_STEP_EMPTY] = Val::ONE;
                        r[col::PHASE] = ph;
                        r[col::CM_LEVEL] = Val::from_u64(l as u64);
                        r[col::CUR_OLD..col::CUR_OLD + 6].copy_from_slice(&cur_old);
                        r[col::CUR_NEW..col::CUR_NEW + 6].copy_from_slice(&cur_new);
                        r[col::NEXT_POS_SHIFT] = Val::from_u64(next_pos_shift);
                    }
                    e0[col::EMPTY_CUR..col::EMPTY_CUR + 6].copy_from_slice(&empty_cur);
                    empty_cur = fill_node_pair(
                        &mut e0,
                        &mut e1,
                        DomainTag::NOTE_ND,
                        empty_cur,
                        empty_cur,
                        false,
                    );
                    finalize_row_helpers(&mut e0);
                    finalize_row_helpers(&mut e1);
                    rows.push(e0);
                    rows.push(e1);
                }
                pos_shift = next_pos_shift;
            }

            if cur_old != rs.cm_root || pos_shift != 0 {
                return Err("CommitmentTree old root or position mismatch".into());
            }
            if fields_to_hash48(&cur_new) != app.new_root {
                return Err("CommitmentTree new root fold mismatch".into());
            }
            rs.cm_root = cur_new;
            rs.tree_size += 1;

            let mut r_idle = make_base_row(&rs, &[0u8; 24]);
            r_idle[col::S_IDLE] = Val::ONE;
            let _ = perm_air::fill_row(&mut r_idle, dummy_in);
            finalize_row_helpers(&mut r_idle);
            rows.push(r_idle);
        }
    }

    if fields_to_hash48(&rs.cm_root) != st.next_commitment_root || rs.tree_size != st.next_tree_size
    {
        return Err("final CommitmentTree state does not match statement".into());
    }
    if rs.tx_cm_acc != rs.tx_cm_target {
        return Err("final TX_CM_ACC does not match tx_agg_statement.commitments_root".into());
    }
    if fields_to_hash48(&rs.matured_cm_acc) != st.matured_commitments_hash {
        return Err(
            "final MATURED_CM_ACC does not match statement.matured_commitments_hash".into(),
        );
    }

    // Pad with trailing `S_IDLE` rows to next power-of-two height >= 64.
    let min_height = (rows.len() + 1)
        .max(1usize << MIN_STATE_LOG_HEIGHT)
        .next_power_of_two();
    let log_height = min_height.trailing_zeros() as usize;
    if log_height > MAX_STATE_LOG_HEIGHT {
        return Err(format!(
            "BlockStateAir trace height 2^{log_height} exceeds max 2^{MAX_STATE_LOG_HEIGHT}"
        ));
    }
    while rows.len() < min_height {
        let mut r = make_base_row(&rs, &[0u8; 24]);
        r[col::S_IDLE] = Val::ONE;
        let _ = perm_air::fill_row(&mut r, dummy_in);
        finalize_row_helpers(&mut r);
        rows.push(r);
    }

    let mut flat = Vec::with_capacity(min_height * STATE_WIDTH);
    for r in rows {
        flat.extend_from_slice(&r);
    }
    Ok((RowMajorMatrix::new(flat, STATE_WIDTH), log_height))
}

/// Prove a `BlockStateAir` STARK at >= 144 proven Johnson-bound soundness bits.
pub fn prove_block_state(
    witness: &BlockStateWitness,
    settings: &RecursiveFriSettings,
) -> Result<BlockStateProof, String> {
    let (trace, log_height) = build_block_state_trace(witness)?;
    let pv = witness
        .statement
        .to_public_values()
        .ok_or_else(|| "non-canonical statement".to_string())?;
    let air = BlockStateAir::new(log_height);
    let config = recursive_config(TranscriptDomain::STATE, settings);
    let proof = p3_uni_stark::prove(&config, &air, trace, &pv)
        .map_err(|e| format!("BlockStateAir prove failed: {e:?}"))?;
    let trace_commit = proof
        .commitments
        .trace
        .roots()
        .first()
        .copied()
        .ok_or_else(|| "missing trace commitment".to_string())?;
    let proof_bytes = mozaga_zk::codec::to_vec(&proof)
        .map_err(|_| "failed to encode BlockStateProof".to_string())?;
    Ok(BlockStateProof {
        statement: witness.statement.clone(),
        log_height,
        proof_bytes,
        trace_commit,
    })
}

/// Verify a `BlockStateProof` against its public `BlockStateStatement`, enforcing
/// exact `degree_bits`, canonical proof re-encoding, and matching `trace_commit`.
#[must_use]
pub fn verify_block_state(proof: &BlockStateProof, settings: &RecursiveFriSettings) -> bool {
    if !(MIN_STATE_LOG_HEIGHT..=MAX_STATE_LOG_HEIGHT).contains(&proof.log_height) {
        return false;
    }
    let Some(pv) = proof.statement.to_public_values() else {
        return false;
    };
    let Ok(decoded): Result<RecursiveProof, _> =
        mozaga_zk::codec::from_slice(&proof.proof_bytes, 8 << 20)
    else {
        return false;
    };
    if decoded.degree_bits != proof.log_height {
        return false;
    }
    // Reject non-canonical / malleable proof encodings.
    let Ok(canonical_bytes) = mozaga_zk::codec::to_vec(&decoded) else {
        return false;
    };
    if canonical_bytes != proof.proof_bytes {
        return false;
    }
    let Some(&root0) = decoded.commitments.trace.roots().first() else {
        return false;
    };
    if root0 != proof.trace_commit {
        return false;
    }
    let air = BlockStateAir::new(proof.log_height);
    let config = recursive_config(TranscriptDomain::STATE, settings);
    p3_uni_stark::verify(&config, &air, &decoded, &pv).is_ok()
}

/// Check that `BlockStateAir` meets the >= 144-bit recursive soundness floor.
#[must_use]
pub fn block_state_proven_security_bits(
    log_height: usize,
    settings: &RecursiveFriSettings,
) -> usize {
    proven_recursive_bits(&BlockStateAir::new(log_height), log_height, settings).security_bits()
}

/// Verify `BlockStateAir` meets >= 144 proven bits across operational block trace heights.
#[must_use]
pub fn block_state_meets_recursive_target(log_height: usize) -> bool {
    block_state_proven_security_bits(log_height, &RecursiveFriSettings::CONSENSUS)
        >= RECURSIVE_TARGET_SECURITY_BITS
}
