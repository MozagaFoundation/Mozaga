//! Note encryption (PROTOCOL_V2 §6.2–6.3).
//!
//! A tx has one ML-KEM-1024 + Classic McEliece encapsulation to the payee, bound
//! to all output commitments; it seals the payee's note. Change is sealed under
//! a key from the sender's seed, the tx's first nullifier and `cm`. Either way
//!
//! `aead = AES-256-GCM(k, 0^12, ad = cm, version || LE64(v) || r)`.

use mozaga_crypto::aead::{open, seal};
use mozaga_crypto::note_kem::NoteKemCiphertext;
use mozaga_crypto::sha3_384;
use mozaga_primitives::constants::{MAX_NOTE_VALUE, NOTE_PLAINTEXT_BYTES};
use mozaga_primitives::note::{note_commitment, note_inner};
use mozaga_primitives::{Hash48, NoteKem, Nullifier, Output};
use zeroize::{Zeroize, Zeroizing};

use crate::WalletError;
use crate::keys::{KeyCard, Keys};

pub const NOTE_VERSION: u8 = 2;
const NONCE: [u8; 12] = [0u8; 12];

#[derive(Clone, PartialEq, Eq)]
pub struct NotePlaintext {
    pub value: u64,
    pub r: [u8; 32],
}

impl core::fmt::Debug for NotePlaintext {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("NotePlaintext")
            .field("value", &self.value)
            .finish_non_exhaustive()
    }
}

/// Commitment to note `(pk, value, r)` at `(seed, index)`.
pub fn commit(
    pk: &Hash48,
    value: u64,
    seed: &Nullifier,
    index: u64,
    r: &[u8; 32],
) -> Result<Hash48, WalletError> {
    if value >= MAX_NOTE_VALUE {
        return Err(WalletError::Amount("note value too large"));
    }
    Ok(note_commitment(&note_inner(pk, r), value, seed, index))
}

fn kem_context(cms: &[Hash48]) -> Vec<u8> {
    cms.concat()
}

/// Encapsulates to `to`, bound to all output commitments.
pub fn encapsulate(
    to: &KeyCard,
    cms: &[Hash48],
) -> Result<(NoteKem, Zeroizing<[u8; 32]>), WalletError> {
    let e = to
        .kem()
        .encapsulate(&kem_context(cms))
        .map_err(|e| WalletError::Crypto(e.to_string()))?;
    let kem = NoteKem {
        view_tag: e.view_tag,
        mlkem_ct: e.ciphertext.mlkem,
        mce_ct: e.ciphertext.mce,
    };
    Ok((kem, e.key))
}

/// `(card, KEM key)` for each of our cards the tx may be for. The view tag
/// drops 255 of 256 foreign txs per card after the ML-KEM step alone; a match
/// is only confirmed when a note opens, so all matches are returned.
pub fn decapsulate(
    keys: &Keys,
    kem: &NoteKem,
    cms: &[Hash48],
) -> Vec<(usize, Zeroizing<[u8; 32]>)> {
    let ct = NoteKemCiphertext {
        mlkem: kem.mlkem_ct.clone(),
        mce: kem.mce_ct.clone(),
    };
    let context = kem_context(cms);
    keys.cards()
        .iter()
        .enumerate()
        .filter_map(|(slot, card)| {
            let (tag, ss1) = card.kem.view_tag(&kem.mlkem_ct).ok()?;
            if tag != kem.view_tag {
                return None;
            }
            let key = card.kem.finish_decapsulate(&ss1, &ct, &context).ok()?;
            Some((slot, key))
        })
        .collect()
}

/// Key for our change note `cm` in the tx whose first nullifier is `nf0`.
pub fn change_key(keys: &Keys, nf0: &Nullifier, cm: &Hash48) -> Zeroizing<[u8; 32]> {
    let mut d = sha3_384(&[b"MZ2-CHANGE-NOTE", keys.change_key.as_ref(), nf0, cm]);
    let mut k = Zeroizing::new([0u8; 32]);
    k.copy_from_slice(&d[..32]);
    d.zeroize();
    k
}

/// Seals the opening of `cm`. Each key seals one note, so a fixed nonce is safe.
pub fn seal_note(key: &[u8; 32], cm: Hash48, value: u64, r: &[u8; 32]) -> Output {
    let mut pt = Zeroizing::new([0u8; NOTE_PLAINTEXT_BYTES]);
    pt[0] = NOTE_VERSION;
    pt[1..9].copy_from_slice(&value.to_le_bytes());
    pt[9..41].copy_from_slice(r);
    Output {
        cm,
        aead: seal(key, &NONCE, &cm, pt.as_ref()),
    }
}

/// `None` unless `out` opens to a note of `pk` at `(seed, index)`.
pub fn open_note(
    key: &[u8; 32],
    out: &Output,
    pk: &Hash48,
    seed: &Nullifier,
    index: u64,
) -> Option<NotePlaintext> {
    let pt = Zeroizing::new(open(key, &NONCE, &out.cm, &out.aead).ok()?);
    if pt.len() != NOTE_PLAINTEXT_BYTES || pt[0] != NOTE_VERSION {
        return None;
    }
    let mut v = [0u8; 8];
    v.copy_from_slice(&pt[1..9]);
    let value = u64::from_le_bytes(v);
    let mut r = [0u8; 32];
    r.copy_from_slice(&pt[9..41]);
    (commit(pk, value, seed, index, &r).ok()? == out.cm).then_some(NotePlaintext { value, r })
}

/// Coinbase: one note to `to` at `(seed, 0)` plus its encapsulation.
pub fn encrypt_coinbase(
    to: &KeyCard,
    value: u64,
    seed: &Nullifier,
    r: &[u8; 32],
) -> Result<(NoteKem, Output), WalletError> {
    let cm = commit(&to.address().pk, value, seed, 0, r)?;
    let (kem, key) = encapsulate(to, &[cm])?;
    Ok((kem, seal_note(&key, cm, value, r)))
}
