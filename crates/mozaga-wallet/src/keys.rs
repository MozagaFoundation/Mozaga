//! Key derivation (PROTOCOL_V2 §3), addresses and key cards.

use std::sync::Arc;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use mozaga_crypto::hash::shake256;
use mozaga_crypto::kem::MLKEM_EK_BYTES;
use mozaga_crypto::note_kem::{
    MCE_PK_BYTES, NotePublicKey, NoteSecretKey, check_mlkem_ek, mce_digest,
};
use mozaga_crypto::{sha3_384, sha384};
use mozaga_primitives::Hash48;
use mozaga_primitives::note::{derive_ak, derive_pk, note_inner};
use zeroize::Zeroizing;

use crate::WalletError;

/// Key cards a wallet can issue. Each is scanned for every tx.
pub const MAX_CARDS: usize = 20;

pub const ADDRESS_VERSION: u8 = 3;
pub const ADDRESS_PREFIX: &str = "mzg4";
const LEGACY_ADDRESS_PREFIX: &str = "mzg3";
const ADDRESS_BYTES: usize = 1 + 48 + 48 + 4;
const CARD_MAGIC: &[u8; 8] = b"MZGCARD2";
pub const CARD_BYTES: usize = CARD_MAGIC.len() + ADDRESS_BYTES + MLKEM_EK_BYTES + MCE_PK_BYTES;
/// `MZGCARD1 || version 2 address (pk || ek || h_mce || checksum) || pk_mce`.
const LEGACY_CARD_MAGIC: &[u8; 8] = b"MZGCARD1";
const LEGACY_ADDRESS_BYTES: usize = 1 + 48 + MLKEM_EK_BYTES + 48 + 4;
const LEGACY_CARD_BYTES: usize = LEGACY_CARD_MAGIC.len() + LEGACY_ADDRESS_BYTES + MCE_PK_BYTES;

/// `KDF(label) = SHAKE256("MOZAGA-V2-KEY" || LE64(|label|) || label || s)`.
fn kdf<const N: usize>(seed: &[u8; 32], label: &[u8]) -> Zeroizing<[u8; N]> {
    let mut out = Zeroizing::new([0u8; N]);
    shake256(
        &[
            b"MOZAGA-V2-KEY",
            &(label.len() as u64).to_le_bytes(),
            label,
            seed,
        ],
        &mut out[..],
    );
    out
}

/// Card 0 keeps the original labels, so its keys predate multiple cards.
fn card_label(slot: usize, name: &str) -> Vec<u8> {
    if slot == 0 {
        name.as_bytes().to_vec()
    } else {
        format!("card-{slot}/{name}").into_bytes()
    }
}

/// `SHA3-384("MZ2-KEYCARD-V2" || ek || pk_mce)`: what an address commits to.
fn card_digest(kem: &NotePublicKey) -> Hash48 {
    sha3_384(&[b"MZ2-KEYCARD-V2", &kem.mlkem_bytes(), kem.mce_bytes()])
}

/// Spend, nullifier and note-encryption keys of one key card.
pub struct CardKeys {
    pub(crate) ask: Zeroizing<[u8; 32]>,
    pub(crate) nk: Zeroizing<[u8; 32]>,
    pub(crate) pk: Hash48,
    pub(crate) kem: NoteSecretKey,
    card: KeyCard,
}

impl core::fmt::Debug for CardKeys {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("CardKeys")
            .field("address", &self.address().fingerprint_hex())
            .finish_non_exhaustive()
    }
}

impl CardKeys {
    /// Runs Classic McEliece keygen.
    fn derive(seed: &[u8; 32], slot: usize) -> Result<Self, WalletError> {
        let ask = kdf::<32>(seed, &card_label(slot, "ask"));
        let nk = kdf::<32>(seed, &card_label(slot, "nk"));
        let ak = derive_ak(&ask);
        let pk = derive_pk(&ak, &nk);
        let mlkem = kdf::<64>(seed, &card_label(slot, "ml-kem-1024"));
        let mce = kdf::<32>(seed, &card_label(slot, "classic-mceliece-460896"));
        let kem = NoteSecretKey::from_seeds(&mlkem, *mce)
            .map_err(|e| WalletError::Crypto(e.to_string()))?;
        let card = KeyCard {
            address: Address {
                pk,
                card_digest: card_digest(kem.public()),
            },
            kem: kem.public().clone(),
        };
        Ok(Self {
            ask,
            nk,
            pk,
            kem,
            card,
        })
    }

    pub fn address(&self) -> &Address {
        &self.card.address
    }

    pub fn card(&self) -> &KeyCard {
        &self.card
    }
}

/// All wallet keys, derived from the 32-byte master seed: wallet-wide keys
/// plus the issued key cards, card 0 first.
pub struct Keys {
    seed: Zeroizing<[u8; 32]>,
    /// Seals change notes; no KEM needed since the sender owns them.
    pub(crate) change_key: Zeroizing<[u8; 32]>,
    /// `r` of treasury claim notes, if this wallet holds the treasury.
    pub(crate) treasury_r: Zeroizing<[u8; 32]>,
    cards: Vec<CardKeys>,
}

impl core::fmt::Debug for Keys {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Keys")
            .field("address", &self.address().fingerprint_hex())
            .field("cards", &self.cards.len())
            .finish_non_exhaustive()
    }
}

impl Keys {
    /// Keys with only card 0. Runs Classic McEliece keygen.
    pub fn from_seed(seed: &[u8; 32]) -> Result<Self, WalletError> {
        Self::with_cards(seed, 1)
    }

    /// Keys with cards `0..n`.
    pub fn with_cards(seed: &[u8; 32], n: usize) -> Result<Self, WalletError> {
        let mut keys = Self {
            seed: Zeroizing::new(*seed),
            change_key: kdf::<32>(seed, b"change-note"),
            treasury_r: kdf::<32>(seed, b"treasury-r"),
            cards: Vec::new(),
        };
        keys.grow_to(n)?;
        Ok(keys)
    }

    /// Derives cards up to `n` (at most `MAX_CARDS`), several at a time.
    pub(crate) fn grow_to(&mut self, n: usize) -> Result<(), WalletError> {
        if n > MAX_CARDS {
            return Err(WalletError::Cards(format!(
                "a wallet has at most {MAX_CARDS} key cards"
            )));
        }
        let threads = std::thread::available_parallelism().map_or(4, |p| p.get());
        let slots: Vec<usize> = (self.cards.len()..n).collect();
        for chunk in slots.chunks(threads.max(1)) {
            let seed = &self.seed;
            let derived: Vec<Result<CardKeys, WalletError>> = std::thread::scope(|s| {
                let handles: Vec<_> = chunk
                    .iter()
                    .map(|&slot| s.spawn(move || CardKeys::derive(seed, slot)))
                    .collect();
                handles
                    .into_iter()
                    .map(|h| {
                        h.join()
                            .unwrap_or_else(|_| Err(WalletError::Crypto("keygen panicked".into())))
                    })
                    .collect()
            });
            for card in derived {
                self.cards.push(card?);
            }
        }
        Ok(())
    }

    /// Issued cards, by slot.
    pub fn cards(&self) -> &[CardKeys] {
        &self.cards
    }

    pub fn card_keys(&self, slot: usize) -> Option<&CardKeys> {
        self.cards.get(slot)
    }

    pub(crate) fn default_card(&self) -> &CardKeys {
        &self.cards[0]
    }

    /// `inner` treasury claims must pay for this wallet to receive them; goes
    /// into `ChainParams::treasury.inner`. Public, like any coinbase `inner`.
    pub fn treasury_inner(&self) -> Hash48 {
        note_inner(&self.default_card().pk, &self.treasury_r)
    }

    pub fn seed(&self) -> &[u8; 32] {
        &self.seed
    }

    /// Address of card 0.
    pub fn address(&self) -> &Address {
        self.default_card().address()
    }

    /// Card 0, for payers.
    pub fn card(&self) -> &KeyCard {
        self.default_card().card()
    }

    /// Encrypts the scan state at rest.
    pub(crate) fn state_key(&self) -> Zeroizing<[u8; 32]> {
        kdf::<32>(&self.seed, b"wallet-state")
    }
}

/// `(pk, h_card)`. Paying it needs the payee's [`KeyCard`], which holds the
/// ML-KEM and McEliece keys `h_card` commits to.
#[derive(Clone, PartialEq, Eq)]
pub struct Address {
    pub pk: Hash48,
    card_digest: Hash48,
}

impl core::fmt::Debug for Address {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "Address({})", self.fingerprint_hex())
    }
}

impl Address {
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut b = Vec::with_capacity(ADDRESS_BYTES);
        b.push(ADDRESS_VERSION);
        b.extend_from_slice(&self.pk);
        b.extend_from_slice(&self.card_digest);
        let check = sha384(&[&b]);
        b.extend_from_slice(&check[..4]);
        b
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, WalletError> {
        if bytes.len() != ADDRESS_BYTES {
            return Err(WalletError::Address("wrong length"));
        }
        let (body, check) = bytes.split_at(ADDRESS_BYTES - 4);
        if sha384(&[body])[..4] != *check {
            return Err(WalletError::Address("checksum mismatch"));
        }
        if body[0] != ADDRESS_VERSION {
            return Err(WalletError::Address("unknown version"));
        }
        let mut pk = [0u8; 48];
        pk.copy_from_slice(&body[1..49]);
        let mut card_digest = [0u8; 48];
        card_digest.copy_from_slice(&body[49..97]);
        Ok(Self { pk, card_digest })
    }

    pub fn encode(&self) -> String {
        format!(
            "{ADDRESS_PREFIX}{}",
            URL_SAFE_NO_PAD.encode(self.to_bytes())
        )
    }

    pub fn decode(s: &str) -> Result<Self, WalletError> {
        let s = s.trim();
        if s.starts_with(LEGACY_ADDRESS_PREFIX) {
            return Err(WalletError::Address(
                "old mzg3 address format; ask the payee for a new key card",
            ));
        }
        let body = s
            .strip_prefix(ADDRESS_PREFIX)
            .ok_or(WalletError::Address("missing mzg4 prefix"))?;
        let bytes = URL_SAFE_NO_PAD
            .decode(body)
            .map_err(|_| WalletError::Address("invalid base64url"))?;
        Self::from_bytes(&bytes)
    }

    /// `SHA384(address bytes)[0..20]`: for humans to compare, not payable.
    pub fn fingerprint(&self) -> [u8; 20] {
        let mut f = [0u8; 20];
        f.copy_from_slice(&sha384(&[&self.to_bytes()])[..20]);
        f
    }

    pub fn fingerprint_hex(&self) -> String {
        hex::encode(self.fingerprint())
    }
}

/// Address plus the ML-KEM and McEliece keys it commits to. Public only; a
/// payee gives it to each payer once, like a contact card. Labels never go
/// into it.
#[derive(Clone, PartialEq, Eq)]
pub struct KeyCard {
    address: Address,
    kem: NotePublicKey,
}

impl core::fmt::Debug for KeyCard {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "KeyCard({})", self.address.fingerprint_hex())
    }
}

impl KeyCard {
    /// Fails unless the keys are the ones the address commits to.
    pub fn new(address: Address, mlkem_ek: &[u8], mce_pk: Arc<[u8]>) -> Result<Self, WalletError> {
        let kem = NotePublicKey::new(mlkem_ek, mce_pk)
            .map_err(|_| WalletError::Card("invalid ML-KEM or McEliece key"))?;
        if card_digest(&kem) != address.card_digest {
            return Err(WalletError::Card("keys do not match the address"));
        }
        Ok(Self { address, kem })
    }

    pub fn address(&self) -> &Address {
        &self.address
    }

    pub fn kem(&self) -> &NotePublicKey {
        &self.kem
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(CARD_BYTES);
        out.extend_from_slice(CARD_MAGIC);
        out.extend_from_slice(&self.address.to_bytes());
        out.extend_from_slice(&self.kem.mlkem_bytes());
        out.extend_from_slice(self.kem.mce_bytes());
        out
    }

    /// Also accepts `MZGCARD1` cards, which hold the same keys.
    pub fn decode(bytes: &[u8]) -> Result<Self, WalletError> {
        if bytes.starts_with(LEGACY_CARD_MAGIC) {
            return Self::decode_legacy(bytes);
        }
        if bytes.len() != CARD_BYTES {
            return Err(WalletError::Card("wrong length"));
        }
        let (magic, rest) = bytes.split_at(CARD_MAGIC.len());
        if magic != CARD_MAGIC {
            return Err(WalletError::Card("not a Mozaga key card"));
        }
        let (address, keys) = rest.split_at(ADDRESS_BYTES);
        let (ek, mce_pk) = keys.split_at(MLKEM_EK_BYTES);
        Self::new(Address::from_bytes(address)?, ek, Arc::from(mce_pk))
    }

    fn decode_legacy(bytes: &[u8]) -> Result<Self, WalletError> {
        if bytes.len() != LEGACY_CARD_BYTES {
            return Err(WalletError::Card("wrong length"));
        }
        let (address, mce_pk) = bytes[LEGACY_CARD_MAGIC.len()..].split_at(LEGACY_ADDRESS_BYTES);
        let (body, check) = address.split_at(LEGACY_ADDRESS_BYTES - 4);
        if sha384(&[body])[..4] != *check || body[0] != 2 {
            return Err(WalletError::Card("corrupt legacy address"));
        }
        let ek = &body[49..49 + MLKEM_EK_BYTES];
        if mce_digest(mce_pk) != body[49 + MLKEM_EK_BYTES..] {
            return Err(WalletError::Card("key does not match the address"));
        }
        check_mlkem_ek(ek).map_err(|_| WalletError::Card("invalid ML-KEM key"))?;
        let kem = NotePublicKey::new(ek, Arc::from(mce_pk))
            .map_err(|_| WalletError::Card("invalid ML-KEM or McEliece key"))?;
        let mut pk = [0u8; 48];
        pk.copy_from_slice(&body[1..49]);
        Ok(Self {
            address: Address {
                pk,
                card_digest: card_digest(&kem),
            },
            kem,
        })
    }
}

/// 64 hex digits plus an 8-digit checksum, grouped for writing down.
pub fn seed_to_backup(seed: &[u8; 32]) -> Zeroizing<String> {
    let check = sha384(&[b"MZ2-SEED-BACKUP", seed]);
    let mut raw = hex::encode(seed);
    raw.push_str(&hex::encode(&check[..4]));
    let grouped: Vec<String> = raw
        .as_bytes()
        .chunks(8)
        .map(|c| String::from_utf8_lossy(c).into_owned())
        .collect();
    raw.clear();
    Zeroizing::new(grouped.join("-"))
}

pub fn seed_from_backup(text: &str) -> Result<Zeroizing<[u8; 32]>, WalletError> {
    let clean: Zeroizing<String> = Zeroizing::new(
        text.chars()
            .filter(|c| c.is_ascii_hexdigit())
            .collect::<String>()
            .to_ascii_lowercase(),
    );
    if clean.len() != 72 {
        return Err(WalletError::Seed("backup must contain 72 hex digits"));
    }
    let bytes = Zeroizing::new(
        hex::decode(clean.as_bytes()).map_err(|_| WalletError::Seed("invalid hex"))?,
    );
    let mut seed = Zeroizing::new([0u8; 32]);
    seed.copy_from_slice(&bytes[..32]);
    if sha384(&[b"MZ2-SEED-BACKUP", &seed[..]])[..4] != bytes[32..] {
        return Err(WalletError::Seed("checksum mismatch"));
    }
    Ok(seed)
}
