//! Key, note, nullifier and tree-node hashes over Armored Poseidon (Goldilocks
//! `p = 2^64 - 2^32 + 1`, `t = 12, r = 6, c = 6, d = 6`, 60 rounds) and the spend
//! circuit's public statement.
//!
//! Every hash output is a canonical 6-element Goldilocks digest (`Hash48 = [u8; 48]`),
//! and every nullifier is a canonical 3-element Goldilocks value (`Nullifier = [u8; 24]`),
//! allowing native field-element verification inside `SpendAir`, `BlockStateAir`, and
//! recursive aggregation circuits with zero extra constraint budget (`E_c = 0`).

use armored_poseidon::GOLDILOCKS_MODULUS;
use armored_poseidon::sponge::{DomainTag, bytes_to_digest};
use mozaga_crypto::{
    ap_digest_to_bytes, ap_hash_bytes, ap_hash_fields, ap_is_canonical_24, ap_is_canonical_48,
};
use p3_field::{PrimeCharacteristicRing, PrimeField64};
use p3_goldilocks::Goldilocks;

use crate::tx::{Coinbase, Transaction};
use crate::{Hash48, Nullifier};

pub type Tag = [u8; 8];

pub const TAG_AK: Tag = DomainTag::NOTE_AK.0;
pub const TAG_PK: Tag = DomainTag::NOTE_PK.0;
pub const TAG_CM: Tag = DomainTag::NOTE_CM.0;
pub const TAG_NF: Tag = DomainTag::NOTE_NF.0;
pub const TAG_ND: Tag = DomainTag::NOTE_ND.0;
pub const TAG_NI: Tag = DomainTag::NOTE_NI.0;
pub const TAG_CB: Tag = DomainTag::NOTE_CB.0;
pub const TAG_TR: Tag = DomainTag::NOTE_TR.0;

/// Injective packing of an arbitrary 32-byte secret (`ask`, `nk`, `r`) into 5
/// Goldilocks field elements via 56-bit (7-byte) little-endian chunks (`< 2^56 << p`).
pub fn bytes32_to_fields(bytes: &[u8; 32]) -> [Goldilocks; 5] {
    let chunk_u64 = |start: usize, len: usize| -> Goldilocks {
        let mut acc = 0u64;
        for i in 0..len {
            acc |= u64::from(bytes[start + i]) << (8 * i);
        }
        Goldilocks::from_u64(acc)
    };
    [
        chunk_u64(0, 7),
        chunk_u64(7, 7),
        chunk_u64(14, 7),
        chunk_u64(21, 7),
        chunk_u64(28, 4),
    ]
}

/// Decode a canonical `Hash48` into 6 Goldilocks elements; returns `None` if any
/// 8-byte LE limb is `>= p = 2^64 - 2^32 + 1`.
#[must_use]
pub fn hash48_to_fields(h: &Hash48) -> Option<[Goldilocks; 6]> {
    bytes_to_digest(h).ok()
}

/// Decode a canonical `Nullifier` into 3 Goldilocks elements; returns `None` if any
/// 8-byte LE limb is `>= p`.
#[must_use]
pub fn nullifier_to_fields(nf: &Nullifier) -> Option<[Goldilocks; 3]> {
    let mut out = [Goldilocks::ZERO; 3];
    for (lane, slot) in out.iter_mut().enumerate() {
        let mut buf = [0u8; 8];
        buf.copy_from_slice(&nf[8 * lane..8 * (lane + 1)]);
        let v = u64::from_le_bytes(buf);
        if v >= GOLDILOCKS_MODULUS {
            return None;
        }
        *slot = Goldilocks::from_u64(v);
    }
    Some(out)
}

/// Encode 6 Goldilocks elements into a canonical `Hash48`.
#[must_use]
pub fn fields_to_hash48(f: &[Goldilocks; 6]) -> Hash48 {
    ap_digest_to_bytes(f)
}

/// Encode 3 Goldilocks elements into a canonical `Nullifier`.
#[must_use]
pub fn fields_to_nullifier(f: &[Goldilocks; 3]) -> Nullifier {
    let mut out = [0u8; 24];
    for (i, elem) in f.iter().enumerate() {
        out[8 * i..8 * (i + 1)].copy_from_slice(&elem.as_canonical_u64().to_le_bytes());
    }
    out
}

/// Returns `true` iff every 8-byte lane of `h` is canonical (`< p`).
#[must_use]
pub fn is_canonical_hash48(h: &Hash48) -> bool {
    ap_is_canonical_48(h)
}

/// Returns `true` iff every 8-byte lane of `nf` is canonical (`< p`).
#[must_use]
pub fn is_canonical_nullifier(nf: &Nullifier) -> bool {
    ap_is_canonical_24(nf)
}

/// Internal helper: decode `Hash48` to 6 field elements, reducing any synthetic
/// non-canonical (`>= p`) limb modulo `p` so low-level hash helpers never panic.
/// Consensus boundaries (`Transaction::check_shape`, `Coinbase::check_shape`,
/// `transfer_public_values`) strictly reject non-canonical limbs before hashing.
fn hash48_fields_mod_p(h: &Hash48) -> [Goldilocks; 6] {
    hash48_to_fields(h).unwrap_or_else(|| {
        core::array::from_fn(|i| {
            let mut buf = [0u8; 8];
            buf.copy_from_slice(&h[8 * i..8 * (i + 1)]);
            Goldilocks::from_u64(u64::from_le_bytes(buf))
        })
    })
}

fn nullifier_fields_mod_p(nf: &Nullifier) -> [Goldilocks; 3] {
    nullifier_to_fields(nf).unwrap_or_else(|| {
        core::array::from_fn(|i| {
            let mut buf = [0u8; 8];
            buf.copy_from_slice(&nf[8 * i..8 * (i + 1)]);
            Goldilocks::from_u64(u64::from_le_bytes(buf))
        })
    })
}

/// `AK = ArmoredPoseidon(NOTE_AK, [ask_0..ask_4])` (5 elements -> 1 permutation).
#[must_use]
pub fn derive_ak(ask: &[u8; 32]) -> Hash48 {
    let f = bytes32_to_fields(ask);
    ap_hash_fields(DomainTag::NOTE_AK, &f)
}

/// `PK = ArmoredPoseidon(NOTE_PK, [ak_0..ak_5, nk_0..nk_4])` (11 elements -> 2 permutations).
#[must_use]
pub fn derive_pk(ak: &Hash48, nk: &[u8; 32]) -> Hash48 {
    let ak_f = hash48_fields_mod_p(ak);
    let nk_f = bytes32_to_fields(nk);
    let mut input = [Goldilocks::ZERO; 11];
    input[..6].copy_from_slice(&ak_f);
    input[6..11].copy_from_slice(&nk_f);
    ap_hash_fields(DomainTag::NOTE_PK, &input)
}

/// Hides the recipient. `r` must be uniform random since a coinbase publishes its `inner`.
/// `NI = ArmoredPoseidon(NOTE_NI, [pk_0..pk_5, r_0..r_4])` (11 elements -> 2 permutations).
#[must_use]
pub fn note_inner(pk: &Hash48, r: &[u8; 32]) -> Hash48 {
    let pk_f = hash48_fields_mod_p(pk);
    let r_f = bytes32_to_fields(r);
    let mut input = [Goldilocks::ZERO; 11];
    input[..6].copy_from_slice(&pk_f);
    input[6..11].copy_from_slice(&r_f);
    ap_hash_fields(DomainTag::NOTE_NI, &input)
}

/// `(seed, index)` makes each commitment unique: first nullifier + output index
/// for a tx, `coinbase_seed` + 0 for a coinbase.
/// `CM = ArmoredPoseidon(NOTE_CM, [inner_0..inner_5, value, seed_0..seed_2, index])` (11 elems -> 2 perms).
#[must_use]
pub fn note_commitment(inner: &Hash48, value: u64, seed: &Nullifier, index: u64) -> Hash48 {
    let in_f = hash48_fields_mod_p(inner);
    let sd_f = nullifier_fields_mod_p(seed);
    let mut input = [Goldilocks::ZERO; 11];
    input[..6].copy_from_slice(&in_f);
    input[6] = Goldilocks::from_u64(value);
    input[7..10].copy_from_slice(&sd_f);
    input[10] = Goldilocks::from_u64(index);
    ap_hash_fields(DomainTag::NOTE_CM, &input)
}

fn truncate(h: Hash48) -> Nullifier {
    let mut out = [0u8; 24];
    out.copy_from_slice(&h[..24]);
    out
}

/// `NF = ArmoredPoseidon(NOTE_NF, [nk_0..nk_4, seed_0..seed_2, index])[0..3]` (9 elems -> 2 perms).
#[must_use]
pub fn nullifier(nk: &[u8; 32], seed: &Nullifier, index: u64) -> Nullifier {
    let nk_f = bytes32_to_fields(nk);
    let sd_f = nullifier_fields_mod_p(seed);
    let mut input = [Goldilocks::ZERO; 9];
    input[..5].copy_from_slice(&nk_f);
    input[5..8].copy_from_slice(&sd_f);
    input[8] = Goldilocks::from_u64(index);
    truncate(ap_hash_fields(DomainTag::NOTE_NF, &input))
}

#[must_use]
pub fn coinbase_seed(chain_id: u64, height: u64) -> Nullifier {
    let input = [Goldilocks::from_u64(chain_id), Goldilocks::from_u64(height)];
    truncate(ap_hash_fields(DomainTag::NOTE_CB, &input))
}

/// Nullifier seed of the treasury claim note created at `height`.
#[must_use]
pub fn claim_seed(chain_id: u64, height: u64) -> Nullifier {
    let input = [Goldilocks::from_u64(chain_id), Goldilocks::from_u64(height)];
    truncate(ap_hash_fields(DomainTag::NOTE_TR, &input))
}

/// Commitment-tree internal node: `ArmoredPoseidon(NOTE_ND, [left_0..left_5, right_0..right_5])` (12 elems -> 2 perms).
#[must_use]
pub fn tree_node(left: &Hash48, right: &Hash48) -> Hash48 {
    let l_f = hash48_fields_mod_p(left);
    let r_f = hash48_fields_mod_p(right);
    let mut input = [Goldilocks::ZERO; 12];
    input[..6].copy_from_slice(&l_f);
    input[6..12].copy_from_slice(&r_f);
    ap_hash_fields(DomainTag::NOTE_ND, &input)
}

/// Unconstrained public input; ties the proof to the tx body and chain via Armored Poseidon.
#[must_use]
pub fn binding(chain_id: u64, unproven_bytes: &[u8]) -> Hash48 {
    let mut buf = Vec::with_capacity(8 + unproven_bytes.len());
    buf.extend_from_slice(&chain_id.to_le_bytes());
    buf.extend_from_slice(unproven_bytes);
    ap_hash_bytes(DomainTag::NOTE_BIND, &buf)
}

/// Public inputs of a transfer proof.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransferStatement {
    pub anchor: Hash48,
    pub nullifiers: Vec<Nullifier>,
    pub commitments: Vec<Hash48>,
    pub fee: u64,
    pub binding: Hash48,
}

impl Transaction {
    pub fn statement(&self, chain_id: u64) -> TransferStatement {
        TransferStatement {
            anchor: self.anchor,
            nullifiers: self.nullifiers.clone(),
            commitments: self.outputs.iter().map(|o| o.cm).collect(),
            fee: self.fee,
            binding: binding(chain_id, &self.encode_unproven()),
        }
    }
}

impl Coinbase {
    /// Only commitment consensus accepts: `inner` paid exactly `amount` at this
    /// height's seed.
    pub fn expected_cm(&self, chain_id: u64) -> Hash48 {
        note_commitment(
            &self.inner,
            self.amount,
            &coinbase_seed(chain_id, self.height),
            0,
        )
    }

    /// Note this block's treasury claim creates, if it has one.
    pub fn claim_cm(&self, chain_id: u64, treasury_inner: &Hash48) -> Option<Hash48> {
        (self.treasury_claim > 0).then(|| {
            note_commitment(
                treasury_inner,
                self.treasury_claim,
                &claim_seed(chain_id, self.height),
                0,
            )
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn armored_poseidon_note_hashes_are_canonical_and_domain_separated() {
        let ak = derive_ak(&[1; 32]);
        assert!(is_canonical_hash48(&ak));
        let pk = derive_pk(&ak, &[2; 32]);
        assert!(is_canonical_hash48(&pk));
        let inner = note_inner(&pk, &[4; 32]);
        assert!(is_canonical_hash48(&inner));
        assert_ne!(inner, note_inner(&pk, &[5; 32]));
        let seed = coinbase_seed(1, 2);
        assert!(is_canonical_nullifier(&seed));
        let cm = note_commitment(&inner, 5, &seed, 0);
        assert!(is_canonical_hash48(&cm));
        assert_ne!(cm, note_commitment(&inner, 6, &seed, 0));
        assert_ne!(cm, note_commitment(&inner, 5, &seed, 1));
        assert_ne!(cm, note_commitment(&inner, 5, &coinbase_seed(2, 2), 0));
        assert_ne!(claim_seed(1, 2), seed);
        let nf0 = nullifier(&[2; 32], &seed, 0);
        let nf1 = nullifier(&[2; 32], &seed, 1);
        assert!(is_canonical_nullifier(&nf0));
        assert_ne!(nf0, nf1);
        let nd = tree_node(&cm, &ak);
        assert!(is_canonical_hash48(&nd));
        assert_ne!(nd, tree_node(&ak, &cm));
        assert_eq!(&TAG_AK[..7], b"MZ4-AK\0");
    }
}
