//! Header-anchored state chain proof (`ChainStateStatement` and `ChainProof`)
//! over Armored Poseidon (`>= 144` proven Johnson-bound bits per step).
//!
//! Anchors to canonical genesis (`height = 0`) or a verified checkpoint and
//! carries contiguous `BlockStateProof` STARKs. Verification checks:
//! 1. Pinned `vk_chain_hash == canonical_chain_vk_hash()`,
//! 2. Anchor / genesis invariants,
//! 3. `verify_block_state` on every step in parallel,
//! 4. Continuity of `commitment_root`, `nullifier_root`, `commitment_tree_size`,
//!    `minted`, `treasury_unclaimed`, `recent_roots_hash`, `height = prev + 1`,
//!    128-bit `total_work`, and `tip_header_hash` linkage to consensus headers.

use armored_poseidon::DIGEST_WORDS;
use armored_poseidon::sponge::{ArmoredPoseidonSponge, DomainTag};
use mozaga_crypto::ap_hash_fields;
use mozaga_ledger::tree::CommitmentTree;
use mozaga_primitives::Hash48;
use mozaga_primitives::note::{fields_to_hash48, hash48_to_fields};
use p3_field::PrimeCharacteristicRing;
use rayon::prelude::*;

use crate::config::{RecursiveFriSettings, Val};
use crate::smt_air::{BlockStateProof, BlockStateStatement, verify_block_state};

const AMOUNT_BITS: usize = 60;

/// Maximum `BlockStateProof` steps per single P2P `ChainProof` message (DoS bound).
pub const MAX_CHAIN_PROOF_STEPS: usize = 64;

/// Maximum encoded size of a single `BlockStateProof` inside a `ChainProof` (`4 MiB`).
pub const MAX_STEP_PROOF_BYTES: usize = 4 << 20;

/// Number of public Goldilocks elements in `ChainStateStatement`:
/// `genesis_hash(6) + tip_header_hash(6) + commitment_root(6) + nullifier_root(6) +
///  recent_roots_hash(6) + total_work_hash(6) + vk_chain_hash(6) +
///  height(1) + tree_size(1) + minted(1) + treasury_unclaimed(1) +
///  total_work_lo(1) + total_work_hi(1) = 48`.
pub const NUM_CHAIN_PUBLIC_VALUES: usize = 7 * DIGEST_WORDS + 6;

/// Canonical pinned verification key digest for `ChainProof` + `BlockStateAir`.
#[must_use]
pub fn canonical_chain_vk_hash() -> Hash48 {
    let tag = b"MZ4-VK-CHAIN-STATE-V2";
    let elems: Vec<Val> = tag.iter().map(|&b| Val::from_u64(u64::from(b))).collect();
    ap_hash_fields(DomainTag::CHAIN_IVC, &elems)
}

/// Canonical empty CommitmentTree root (depth 32, 0 leaves).
#[must_use]
pub fn empty_commitment_root() -> Hash48 {
    CommitmentTree::new().root()
}

/// Header linkage hash binding `(prev_tip, block_header_hash, block_state_digest)`
/// under `DomainTag::HEADER_ID` (18 canonical Goldilocks elements).
#[must_use]
pub fn chain_tip_link_hash(
    prev_tip: &Hash48,
    block_header_hash: &Hash48,
    block_state_digest: &Hash48,
) -> Option<Hash48> {
    let pf = hash48_to_fields(prev_tip)?;
    let hf = hash48_to_fields(block_header_hash)?;
    let bf = hash48_to_fields(block_state_digest)?;
    let mut inp = [Val::ZERO; 18];
    inp[0..6].copy_from_slice(&pf);
    inp[6..12].copy_from_slice(&hf);
    inp[12..18].copy_from_slice(&bf);
    let out = ArmoredPoseidonSponge::new(DomainTag::HEADER_ID).hash_fixed_fields(&inp);
    Some(fields_to_hash48(&out))
}

/// Public state commitment carried by `ChainProof` at height `h`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChainStateStatement {
    pub genesis_hash: Hash48,
    pub tip_header_hash: Hash48,
    pub commitment_root: Hash48,
    pub nullifier_root: Hash48,
    pub recent_roots_hash: Hash48,
    pub total_work_hash: Hash48,
    pub vk_chain_hash: Hash48,
    pub height: u64,
    pub commitment_tree_size: u64,
    pub minted: u64,
    pub treasury_unclaimed: u64,
    pub total_work_lo: u64,
    pub total_work_hi: u64,
}

impl ChainStateStatement {
    /// Canonical genesis (`height = 0`) chain state commitment.
    #[must_use]
    pub fn genesis(genesis_hash: Hash48) -> Self {
        Self {
            genesis_hash,
            tip_header_hash: genesis_hash,
            commitment_root: empty_commitment_root(),
            nullifier_root: [0u8; 48],
            recent_roots_hash: [0u8; 48],
            total_work_hash: [0u8; 48],
            vk_chain_hash: canonical_chain_vk_hash(),
            height: 0,
            commitment_tree_size: 0,
            minted: 0,
            treasury_unclaimed: 0,
            total_work_lo: 0,
            total_work_hi: 0,
        }
    }

    /// Check that `self` is a valid canonical genesis (`height = 0`) statement.
    #[must_use]
    pub fn is_valid_genesis(&self) -> bool {
        self.to_public_values().is_some() && *self == Self::genesis(self.genesis_hash)
    }

    /// Encode into 48 canonical Goldilocks field elements (`None` if non-canonical).
    #[must_use]
    pub fn to_public_values(&self) -> Option<[Val; NUM_CHAIN_PUBLIC_VALUES]> {
        if self.minted >= (1u64 << AMOUNT_BITS) || self.treasury_unclaimed >= (1u64 << AMOUNT_BITS)
        {
            return None;
        }
        let mut pv = [Val::ZERO; NUM_CHAIN_PUBLIC_VALUES];
        pv[0..6].copy_from_slice(&hash48_to_fields(&self.genesis_hash)?);
        pv[6..12].copy_from_slice(&hash48_to_fields(&self.tip_header_hash)?);
        pv[12..18].copy_from_slice(&hash48_to_fields(&self.commitment_root)?);
        pv[18..24].copy_from_slice(&hash48_to_fields(&self.nullifier_root)?);
        pv[24..30].copy_from_slice(&hash48_to_fields(&self.recent_roots_hash)?);
        pv[30..36].copy_from_slice(&hash48_to_fields(&self.total_work_hash)?);
        pv[36..42].copy_from_slice(&hash48_to_fields(&self.vk_chain_hash)?);
        pv[42] = Val::from_u64(self.height);
        pv[43] = Val::from_u64(self.commitment_tree_size);
        pv[44] = Val::from_u64(self.minted);
        pv[45] = Val::from_u64(self.treasury_unclaimed);
        pv[46] = Val::from_u64(self.total_work_lo);
        pv[47] = Val::from_u64(self.total_work_hi);
        Some(pv)
    }

    /// Armored Poseidon digest of all 48 chain state elements (`DomainTag::CHAIN_IVC`).
    #[must_use]
    pub fn digest(&self) -> Option<[Val; DIGEST_WORDS]> {
        let pv = self.to_public_values()?;
        Some(ArmoredPoseidonSponge::new(DomainTag::CHAIN_IVC).hash_fixed_fields(&pv))
    }

    /// Advance `self` by applying a verified `BlockStateStatement`, real consensus
    /// `block_header_hash`, and block work delta (`block_work_lo`, carry-checked 128-bit).
    #[must_use]
    pub fn advance(
        &self,
        block: &BlockStateStatement,
        block_header_hash: Hash48,
        block_work_lo: u64,
    ) -> Option<Self> {
        if self.vk_chain_hash != canonical_chain_vk_hash()
            || block.height != self.height.checked_add(1)?
            || block.prev_nullifier_root != self.nullifier_root
            || block.prev_commitment_root != self.commitment_root
            || block.prev_tree_size != self.commitment_tree_size
            || block.prev_minted != self.minted
            || block.prev_treasury_unclaimed != self.treasury_unclaimed
        {
            return None;
        }
        let block_digest = block.digest()?;
        let tip_header_hash =
            chain_tip_link_hash(&self.tip_header_hash, &block_header_hash, &block_digest)?;
        let (new_work_lo, carry) = self.total_work_lo.overflowing_add(block_work_lo);
        let new_work_hi = self.total_work_hi.checked_add(u64::from(carry))?;
        let total_work_hash = ap_hash_fields(
            DomainTag::CHAIN_IVC,
            &[Val::from_u64(new_work_lo), Val::from_u64(new_work_hi)],
        );
        Some(Self {
            genesis_hash: self.genesis_hash,
            tip_header_hash,
            commitment_root: block.next_commitment_root,
            nullifier_root: block.next_nullifier_root,
            recent_roots_hash: block.recent_roots_hash,
            total_work_hash,
            vk_chain_hash: self.vk_chain_hash,
            height: block.height,
            commitment_tree_size: block.next_tree_size,
            minted: block.next_minted,
            treasury_unclaimed: block.next_treasury_unclaimed,
            total_work_lo: new_work_lo,
            total_work_hi: new_work_hi,
        })
    }

    /// Canonical binary encoding (`7 * 48 + 6 * 8 = 384` bytes).
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(7 * 48 + 6 * 8);
        out.extend_from_slice(&self.genesis_hash);
        out.extend_from_slice(&self.tip_header_hash);
        out.extend_from_slice(&self.commitment_root);
        out.extend_from_slice(&self.nullifier_root);
        out.extend_from_slice(&self.recent_roots_hash);
        out.extend_from_slice(&self.total_work_hash);
        out.extend_from_slice(&self.vk_chain_hash);
        for v in [
            self.height,
            self.commitment_tree_size,
            self.minted,
            self.treasury_unclaimed,
            self.total_work_lo,
            self.total_work_hi,
        ] {
            out.extend_from_slice(&v.to_le_bytes());
        }
        out
    }

    /// Decode from canonical 384-byte encoding.
    #[must_use]
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != 7 * 48 + 6 * 8 {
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
            genesis_hash: h(0),
            tip_header_hash: h(48),
            commitment_root: h(96),
            nullifier_root: h(144),
            recent_roots_hash: h(192),
            total_work_hash: h(240),
            vk_chain_hash: h(288),
            height: u(0),
            commitment_tree_size: u(1),
            minted: u(2),
            treasury_unclaimed: u(3),
            total_work_lo: u(4),
            total_work_hi: u(5),
        };
        let _ = st.to_public_values()?;
        Some(st)
    }
}

/// One verified block state transition step inside a `ChainProof`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChainProofStep {
    /// Real consensus header ID of block `h` (verified against Zaga PoW headers).
    pub block_header_hash: Hash48,
    /// Work added by block `h`.
    pub block_work_lo: u64,
    /// Real `>= 144`-bit `BlockStateAir` STARK proof for block `h`.
    pub block_state_proof: BlockStateProof,
}

impl ChainProofStep {
    pub fn encode_into(&self, out: &mut Vec<u8>) {
        let bp = self.block_state_proof.encode();
        out.extend_from_slice(&self.block_header_hash);
        out.extend_from_slice(&self.block_work_lo.to_le_bytes());
        out.extend_from_slice(&(bp.len() as u32).to_le_bytes());
        out.extend_from_slice(&bp);
    }

    #[must_use]
    pub fn decode_from(cur: &mut &[u8]) -> Option<Self> {
        if cur.len() < 48 + 8 + 4 {
            return None;
        }
        let block_header_hash: Hash48 = cur[..48].try_into().ok()?;
        let block_work_lo = u64::from_le_bytes(cur[48..56].try_into().ok()?);
        let blen = u32::from_le_bytes(cur[56..60].try_into().ok()?) as usize;
        *cur = &cur[60..];
        if blen > MAX_STEP_PROOF_BYTES + 1024 || cur.len() < blen {
            return None;
        }
        let (head, tail) = cur.split_at(blen);
        *cur = tail;
        let block_state_proof = BlockStateProof::decode(head, MAX_STEP_PROOF_BYTES)?;
        Some(Self {
            block_header_hash,
            block_work_lo,
            block_state_proof,
        })
    }
}

/// Cryptographically sound proof-carrying state chain (`anchor -> statement`)
/// backed by real `>= 144`-bit `BlockStateAir` STARK proofs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChainProof {
    /// Anchor state (canonical genesis at height `0`, or a verified checkpoint for incremental sync).
    pub anchor: ChainStateStatement,
    /// Final proven tip state after applying all `steps`.
    pub statement: ChainStateStatement,
    /// Contiguous sequence of real `BlockStateProof` STARKs (`anchor.height + 1 ..= statement.height`).
    pub steps: Vec<ChainProofStep>,
}

impl ChainProof {
    /// Canonical binary encoding for `StatelessStore` and P2P message `25` (`ChainProof`).
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = self.anchor.encode();
        out.extend_from_slice(&self.statement.encode());
        out.extend_from_slice(&(self.steps.len() as u32).to_le_bytes());
        for step in &self.steps {
            step.encode_into(&mut out);
        }
        out
    }

    /// Decode from canonical binary encoding with strict DoS caps.
    #[must_use]
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        const ST_LEN: usize = 7 * 48 + 6 * 8;
        if bytes.len() < 2 * ST_LEN + 4 {
            return None;
        }
        let anchor = ChainStateStatement::decode(&bytes[..ST_LEN])?;
        let statement = ChainStateStatement::decode(&bytes[ST_LEN..2 * ST_LEN])?;
        let mut cur = &bytes[2 * ST_LEN..];
        let count = u32::from_le_bytes(cur[..4].try_into().ok()?) as usize;
        cur = &cur[4..];
        if count > MAX_CHAIN_PROOF_STEPS {
            return None;
        }
        let mut steps = Vec::with_capacity(count);
        for _ in 0..count {
            steps.push(ChainProofStep::decode_from(&mut cur)?);
        }
        if !cur.is_empty() {
            return None;
        }
        Some(Self {
            anchor,
            statement,
            steps,
        })
    }
}

/// Create the canonical genesis (`height = 0`) `ChainProof`.
pub fn prove_chain_genesis(genesis_hash: Hash48) -> Result<ChainProof, String> {
    let st = ChainStateStatement::genesis(genesis_hash);
    if st.to_public_values().is_none() {
        return Err("non-canonical genesis hash".into());
    }
    Ok(ChainProof {
        anchor: st.clone(),
        statement: st,
        steps: Vec::new(),
    })
}

/// Extend a verified `ChainProof` by one verified `BlockStateProof` step
/// (`height -> height + 1`), verifying the new `BlockStateProof` STARK eagerly.
pub fn prove_chain_step(
    prev: &ChainProof,
    block: &BlockStateProof,
    block_header_hash: Hash48,
    block_work_lo: u64,
    settings: &RecursiveFriSettings,
) -> Result<ChainProof, String> {
    if !verify_block_state(block, settings) {
        return Err("BlockStateProof failed verification".into());
    }
    let next_stmt = prev
        .statement
        .advance(&block.statement, block_header_hash, block_work_lo)
        .ok_or_else(|| {
            "incompatible prev ChainStateStatement and BlockStateStatement".to_string()
        })?;
    let mut steps = prev.steps.clone();
    steps.push(ChainProofStep {
        block_header_hash,
        block_work_lo,
        block_state_proof: block.clone(),
    });
    // Keep a rolling window if a caller builds > MAX_CHAIN_PROOF_STEPS in memory,
    // advancing the anchor cleanly; for full genesis proofs <= MAX_CHAIN_PROOF_STEPS
    // `anchor` remains canonical genesis.
    let mut anchor = prev.anchor.clone();
    while steps.len() > MAX_CHAIN_PROOF_STEPS {
        let popped = steps.remove(0);
        anchor = anchor
            .advance(
                &popped.block_state_proof.statement,
                popped.block_header_hash,
                popped.block_work_lo,
            )
            .ok_or_else(|| "failed to advance rolling anchor".to_string())?;
    }
    Ok(ChainProof {
        anchor,
        statement: next_stmt,
        steps,
    })
}

/// Build an incremental `ChainProof` window starting from a verified `anchor`
/// statement across a contiguous slice of verified `ChainProofStep`s (used by
/// P2P `GetChainProof` / `ChainProof` handlers for incremental stateless sync).
pub fn build_chain_proof_window(
    anchor: ChainStateStatement,
    steps: Vec<ChainProofStep>,
    settings: &RecursiveFriSettings,
) -> Result<ChainProof, String> {
    if steps.len() > MAX_CHAIN_PROOF_STEPS {
        return Err("chain proof window exceeds MAX_CHAIN_PROOF_STEPS".into());
    }
    let mut cur = anchor.clone();
    for step in &steps {
        cur = cur
            .advance(
                &step.block_state_proof.statement,
                step.block_header_hash,
                step.block_work_lo,
            )
            .ok_or_else(|| "discontinuous step in chain proof window".to_string())?;
    }
    let proof = ChainProof {
        anchor: anchor.clone(),
        statement: cur,
        steps,
    };
    if !verify_chain_proof_from_anchor(&proof, &anchor, settings) {
        return Err("one or more BlockStateProofs failed verification".into());
    }
    Ok(proof)
}

/// Verify a genesis-anchored `ChainProof` from `height = 0` to `proof.statement.height`.
#[must_use]
pub fn verify_chain_proof(proof: &ChainProof, settings: &RecursiveFriSettings) -> bool {
    if !proof.anchor.is_valid_genesis() {
        return false;
    }
    verify_chain_proof_from_anchor(proof, &proof.anchor, settings)
}

/// Verify an incremental `ChainProof` starting from a known-verified `expected_anchor`
/// (`expected_anchor.height -> proof.statement.height`).
///
/// Verifies EVERY step's `>= 144`-bit `BlockStateAir` STARK in parallel and checks
/// exact sequential continuity of every state root, tree size, supply, treasury,
/// cumulative work, and consensus header linkage.
#[must_use]
pub fn verify_chain_proof_from_anchor(
    proof: &ChainProof,
    expected_anchor: &ChainStateStatement,
    settings: &RecursiveFriSettings,
) -> bool {
    let vk = canonical_chain_vk_hash();
    if proof.anchor != *expected_anchor
        || proof.anchor.vk_chain_hash != vk
        || proof.statement.vk_chain_hash != vk
        || proof.steps.len() > MAX_CHAIN_PROOF_STEPS
    {
        return false;
    }
    if proof.anchor.to_public_values().is_none() || proof.statement.to_public_values().is_none() {
        return false;
    }

    // 1. Check exact sequential state & work continuity first (cheap, O(steps)).
    let mut cur = proof.anchor.clone();
    for step in &proof.steps {
        let Some(next) = cur.advance(
            &step.block_state_proof.statement,
            step.block_header_hash,
            step.block_work_lo,
        ) else {
            return false;
        };
        cur = next;
    }
    if cur != proof.statement {
        return false;
    }

    // 2. Cryptographically verify EVERY step's real `>= 144`-bit `BlockStateAir` STARK in parallel!
    proof
        .steps
        .par_iter()
        .all(|step| verify_block_state(&step.block_state_proof, settings))
}
