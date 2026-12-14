//! ML-KEM-1024 + Classic McEliece 460896 combined KEM for note encryption.
//!
//! Secure if either KEM is IND-CCA; they rest on unrelated problems (lattices,
//! Goppa codes). The McEliece key is 524,160 bytes, so addresses carry only its
//! [`mce_digest`] and senders fetch the key once per recipient as a key card.
//! Its 156-byte ciphertext keeps txs small.

use std::sync::Arc;

use classic_mceliece_rust as mce;
use ml_kem::array::Array;
use ml_kem::{Decapsulate, DecapsulationKey, Encapsulate, EncapsulationKey, KeyExport, MlKem1024};
use rand_chacha::ChaCha20Rng;
use zeroize::{Zeroize, Zeroizing};

use crate::hash::{sha3_384, shake256};
use crate::kem::{MLKEM_CT_BYTES, MLKEM_EK_BYTES};
use crate::{CryptoError, rng};

pub const MCE_PK_BYTES: usize = mce::CRYPTO_PUBLICKEYBYTES;
pub const MCE_SK_BYTES: usize = mce::CRYPTO_SECRETKEYBYTES;
pub const MCE_CT_BYTES: usize = mce::CRYPTO_CIPHERTEXTBYTES;
pub const CIPHERTEXT_BYTES: usize = MLKEM_CT_BYTES + MCE_CT_BYTES;

const _: () = assert!(MCE_PK_BYTES == 524_160 && MCE_SK_BYTES == 13_608 && MCE_CT_BYTES == 156);

/// McEliece keygen puts large matrices on the stack.
const KEYGEN_STACK: usize = 16 << 20;

/// Addresses commit to this.
pub fn mce_digest(mce_pk: &[u8]) -> [u8; 48] {
    sha3_384(&[b"MZ2-MCE-KEYCARD", mce_pk])
}

pub struct NoteSecretKey {
    mlkem: DecapsulationKey<MlKem1024>,
    mce: mce::SecretKey<'static>,
    public: NotePublicKey,
}

impl core::fmt::Debug for NoteSecretKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("NoteSecretKey(..)")
    }
}

/// The McEliece key is half a megabyte, so it is shared.
#[derive(Clone)]
pub struct NotePublicKey {
    mlkem: EncapsulationKey<MlKem1024>,
    mce: Arc<[u8]>,
}

impl core::fmt::Debug for NotePublicKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "NotePublicKey({})", hex::encode(&self.mce_digest()[..8]))
    }
}

impl PartialEq for NotePublicKey {
    fn eq(&self, other: &Self) -> bool {
        self.mlkem_bytes() == other.mlkem_bytes() && self.mce == other.mce
    }
}
impl Eq for NotePublicKey {}

#[derive(Clone, PartialEq, Eq)]
pub struct NoteKemCiphertext {
    pub mlkem: Vec<u8>,
    pub mce: Vec<u8>,
}

impl core::fmt::Debug for NoteKemCiphertext {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(
            f,
            "NoteKemCiphertext({} + {} bytes)",
            self.mlkem.len(),
            self.mce.len()
        )
    }
}

#[derive(Debug)]
pub struct NoteEncapsulated {
    pub ciphertext: NoteKemCiphertext,
    pub key: Zeroizing<[u8; 32]>,
    pub view_tag: u8,
}

/// `rand_core` 0.6 wrapper for the McEliece crate.
struct Rng06(ChaCha20Rng);

impl rand_core_06::RngCore for Rng06 {
    fn next_u32(&mut self) -> u32 {
        rand_core::Rng::next_u32(&mut self.0)
    }

    fn next_u64(&mut self) -> u64 {
        rand_core::Rng::next_u64(&mut self.0)
    }

    fn fill_bytes(&mut self, dest: &mut [u8]) {
        rand_core::Rng::fill_bytes(&mut self.0, dest);
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand_core_06::Error> {
        rand_core::Rng::fill_bytes(&mut self.0, dest);
        Ok(())
    }
}

impl rand_core_06::CryptoRng for Rng06 {}

impl NoteSecretKey {
    /// Deterministic keygen. `mlkem_seed` is FIPS 203 `d || z`; `mce_seed`
    /// seeds the ChaCha20 RNG for McEliece keygen.
    pub fn from_seeds(mlkem_seed: &[u8; 64], mce_seed: [u8; 32]) -> Result<Self, CryptoError> {
        let mlkem = DecapsulationKey::<MlKem1024>::from_seed(Array::from(*mlkem_seed));
        let mut rng = Rng06(rng::seeded(mce_seed));
        let (pk, sk) = std::thread::scope(|s| {
            std::thread::Builder::new()
                .name("mceliece-keygen".into())
                .stack_size(KEYGEN_STACK)
                .spawn_scoped(s, || mce::keypair_boxed(&mut rng))
                .map_err(|_| CryptoError::Randomness)?
                .join()
                .map_err(|_| CryptoError::InvalidKey)
        })?;
        let public = NotePublicKey {
            mlkem: mlkem.encapsulation_key().clone(),
            mce: Arc::from(pk.as_array().as_slice()),
        };
        Ok(Self {
            mlkem,
            mce: sk,
            public,
        })
    }

    pub fn generate() -> Result<Self, CryptoError> {
        let mut a = Zeroizing::new([0u8; 64]);
        rng::fill(a.as_mut())?;
        let b = Zeroizing::new(rng::random_array::<32>()?);
        Self::from_seeds(&a, *b)
    }

    pub fn public(&self) -> &NotePublicKey {
        &self.public
    }

    /// Cheap first scan step: ML-KEM decap and view tag.
    pub fn view_tag(&self, mlkem_ct: &[u8]) -> Result<(u8, Zeroizing<[u8; 32]>), CryptoError> {
        let ss = self
            .mlkem
            .decapsulate_slice(mlkem_ct)
            .map_err(|_| CryptoError::InvalidCiphertext)?;
        let mut ss1 = Zeroizing::new([0u8; 32]);
        ss1.copy_from_slice(ss.as_slice());
        Ok((view_tag_of(&ss1), ss1))
    }

    /// Returns the combined key.
    pub fn decapsulate(
        &self,
        ct: &NoteKemCiphertext,
        context: &[u8],
    ) -> Result<Zeroizing<[u8; 32]>, CryptoError> {
        let (_, ss1) = self.view_tag(&ct.mlkem)?;
        self.finish_decapsulate(&ss1, ct, context)
    }

    /// Second step after a view-tag match; reuses the ML-KEM secret.
    pub fn finish_decapsulate(
        &self,
        ss1: &[u8; 32],
        ct: &NoteKemCiphertext,
        context: &[u8],
    ) -> Result<Zeroizing<[u8; 32]>, CryptoError> {
        let c: [u8; MCE_CT_BYTES] = ct
            .mce
            .as_slice()
            .try_into()
            .map_err(|_| CryptoError::InvalidCiphertext)?;
        let ss2 = mce::decapsulate_boxed(&mce::Ciphertext::from(c), &self.mce);
        Ok(combine(ss1, ss2.as_array(), &ct.mlkem, &ct.mce, context))
    }
}

/// FIPS 203 key check (length and modulus).
fn parse_mlkem_ek(bytes: &[u8]) -> Result<EncapsulationKey<MlKem1024>, CryptoError> {
    let key = Array::try_from(bytes).map_err(|_| CryptoError::InvalidKey)?;
    EncapsulationKey::<MlKem1024>::new(&key).map_err(|_| CryptoError::InvalidKey)
}

pub fn check_mlkem_ek(bytes: &[u8]) -> Result<(), CryptoError> {
    parse_mlkem_ek(bytes).map(drop)
}

impl NotePublicKey {
    /// Validates the ML-KEM key and the McEliece key length.
    pub fn new(mlkem_ek: &[u8], mce_pk: Arc<[u8]>) -> Result<Self, CryptoError> {
        if mlkem_ek.len() != MLKEM_EK_BYTES || mce_pk.len() != MCE_PK_BYTES {
            return Err(CryptoError::InvalidKey);
        }
        Ok(Self {
            mlkem: parse_mlkem_ek(mlkem_ek)?,
            mce: mce_pk,
        })
    }

    pub fn mlkem_bytes(&self) -> Vec<u8> {
        self.mlkem.to_bytes().to_vec()
    }

    pub fn mce_bytes(&self) -> &Arc<[u8]> {
        &self.mce
    }

    pub fn mce_digest(&self) -> [u8; 48] {
        mce_digest(&self.mce)
    }

    /// Uses fresh OS randomness.
    pub fn encapsulate(&self, context: &[u8]) -> Result<NoteEncapsulated, CryptoError> {
        let seed = Zeroizing::new(rng::random_array::<32>()?);
        self.encapsulate_seeded(*seed, context)
    }

    /// `seed` must be uniform random and never reused.
    pub fn encapsulate_seeded(
        &self,
        seed: [u8; 32],
        context: &[u8],
    ) -> Result<NoteEncapsulated, CryptoError> {
        let mut expanded = Zeroizing::new([0u8; 64]);
        shake256(&[b"MZ2-NOTE-KEM-ENCAPS", &seed], expanded.as_mut());
        let mut r1 = [0u8; 32];
        let mut r2 = [0u8; 32];
        r1.copy_from_slice(&expanded[..32]);
        r2.copy_from_slice(&expanded[32..]);
        let (ct1, ss1) = self.mlkem.encapsulate_with_rng(&mut rng::seeded(r1));
        let pk: Box<[u8; MCE_PK_BYTES]> = self
            .mce
            .to_vec()
            .into_boxed_slice()
            .try_into()
            .map_err(|_| CryptoError::InvalidKey)?;
        let (ct2, ss2) =
            mce::encapsulate_boxed(&mce::PublicKey::from(pk), &mut Rng06(rng::seeded(r2)));
        r1.zeroize();
        r2.zeroize();
        let mut s1 = Zeroizing::new([0u8; 32]);
        s1.copy_from_slice(ss1.as_slice());
        let ciphertext = NoteKemCiphertext {
            mlkem: ct1.to_vec(),
            mce: ct2.as_array().to_vec(),
        };
        let key = combine(
            s1.as_ref(),
            ss2.as_array(),
            &ciphertext.mlkem,
            &ciphertext.mce,
            context,
        );
        Ok(NoteEncapsulated {
            view_tag: view_tag_of(&s1),
            key,
            ciphertext,
        })
    }
}

fn view_tag_of(ss1: &[u8; 32]) -> u8 {
    sha3_384(&[b"MZ2-NOTE-VIEWTAG", ss1])[0]
}

fn combine(ss1: &[u8], ss2: &[u8], ct1: &[u8], ct2: &[u8], context: &[u8]) -> Zeroizing<[u8; 32]> {
    let h1 = sha3_384(&[ct1]);
    let h2 = sha3_384(&[ct2]);
    let ctx_len = (context.len() as u64).to_le_bytes();
    let mut d = sha3_384(&[
        b"MZ2-NOTE-KEM-COMBINE",
        ss1,
        ss2,
        &h1,
        &h2,
        &ctx_len,
        context,
    ]);
    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(&d[..32]);
    d.zeroize();
    out
}

#[cfg(test)]
mod tests {
    use std::sync::OnceLock;

    use super::*;

    /// McEliece keygen is slow; tests share two keys.
    fn key(n: usize) -> &'static NoteSecretKey {
        static KEYS: OnceLock<Vec<NoteSecretKey>> = OnceLock::new();
        let keys = KEYS.get_or_init(|| {
            (1u8..=2)
                .filter_map(|i| NoteSecretKey::from_seeds(&[i; 64], [i.wrapping_add(1); 32]).ok())
                .collect()
        });
        &keys[n]
    }

    #[test]
    fn sizes_match_the_parameter_set() -> Result<(), CryptoError> {
        let pk = key(0).public();
        assert_eq!(pk.mlkem_bytes().len(), MLKEM_EK_BYTES);
        assert_eq!(pk.mce_bytes().len(), MCE_PK_BYTES);
        let e = pk.encapsulate_seeded([9; 32], b"ctx")?;
        assert_eq!(e.ciphertext.mlkem.len(), MLKEM_CT_BYTES);
        assert_eq!(e.ciphertext.mce.len(), MCE_CT_BYTES);
        Ok(())
    }

    #[test]
    fn round_trip_and_view_tag() -> Result<(), CryptoError> {
        let sk = key(0);
        let pk = NotePublicKey::new(&sk.public().mlkem_bytes(), sk.public().mce_bytes().clone())?;
        assert_eq!(&pk, sk.public());
        let e = pk.encapsulate(b"cms")?;
        let (tag, ss1) = sk.view_tag(&e.ciphertext.mlkem)?;
        assert_eq!(tag, e.view_tag);
        assert_eq!(*sk.finish_decapsulate(&ss1, &e.ciphertext, b"cms")?, *e.key);
        assert_eq!(*sk.decapsulate(&e.ciphertext, b"cms")?, *e.key);
        assert_ne!(*sk.decapsulate(&e.ciphertext, b"other")?, *e.key);
        Ok(())
    }

    #[test]
    fn wrong_recipient_gets_unrelated_key() -> Result<(), CryptoError> {
        let e = key(0).public().encapsulate(b"c")?;
        assert_ne!(*key(1).decapsulate(&e.ciphertext, b"c")?, *e.key);
        Ok(())
    }

    #[test]
    fn tampered_component_changes_key() -> Result<(), CryptoError> {
        let sk = key(0);
        let e = sk.public().encapsulate(b"c")?;
        let mut ct = e.ciphertext.clone();
        ct.mce[100] ^= 1;
        assert_ne!(*sk.decapsulate(&ct, b"c")?, *e.key);
        let mut ct = e.ciphertext.clone();
        ct.mlkem[100] ^= 1;
        assert_ne!(*sk.decapsulate(&ct, b"c")?, *e.key);
        Ok(())
    }

    #[test]
    fn deterministic_keygen_and_encaps_are_pinned() -> Result<(), CryptoError> {
        let pk = key(1).public();
        let e = pk.encapsulate_seeded([0x42; 32], b"kat")?;
        let digest = sha3_384(&[
            &pk.mlkem_bytes(),
            pk.mce_bytes(),
            &e.ciphertext.mlkem,
            &e.ciphertext.mce,
            e.key.as_ref(),
        ]);
        assert_eq!(hex::encode(&digest[..16]), PINNED_NOTE_KEM_DIGEST);
        Ok(())
    }

    // Pins keygen + encaps + combiner output. Upstream tests McEliece against
    // the NIST KAT.
    const PINNED_NOTE_KEM_DIGEST: &str = "d7643b98f9fb5ecee738b8fa59b05808";

    #[test]
    fn malformed_inputs_rejected() {
        let pk = key(0).public();
        assert_eq!(
            NotePublicKey::new(&[0u8; 10], pk.mce_bytes().clone()).err(),
            Some(CryptoError::InvalidKey)
        );
        assert_eq!(
            NotePublicKey::new(&pk.mlkem_bytes(), Arc::from(&[0u8; 10][..])).err(),
            Some(CryptoError::InvalidKey)
        );
        let sk = key(0);
        assert!(sk.view_tag(&[0u8; 5]).is_err());
        let bad = NoteKemCiphertext {
            mlkem: vec![0; MLKEM_CT_BYTES],
            mce: vec![0; 3],
        };
        assert!(sk.decapsulate(&bad, b"").is_err());
    }

    #[test]
    fn digest_commits_to_the_mceliece_key() {
        let a = key(0).public();
        let b = key(1).public();
        assert_ne!(a.mce_digest(), b.mce_digest());
        assert_eq!(a.mce_digest(), mce_digest(a.mce_bytes()));
    }
}
