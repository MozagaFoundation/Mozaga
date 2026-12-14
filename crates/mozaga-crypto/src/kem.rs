//! ML-KEM-1024 + FrodoKEM-976-SHAKE combined KEM.
//!
//! Secure if either KEM is IND-CCA. The combiner hashes both secrets, both
//! ciphertexts and a caller context (note commitment or handshake transcript).

use frodo_kem::Algorithm as FrodoAlgorithm;
use ml_kem::array::Array;
use ml_kem::{Decapsulate, DecapsulationKey, Encapsulate, EncapsulationKey, KeyExport, MlKem1024};
use zeroize::{Zeroize, Zeroizing};

use crate::hash::{sha3_384, shake256};
use crate::{CryptoError, rng};

pub const MLKEM_EK_BYTES: usize = 1568;
pub const MLKEM_CT_BYTES: usize = 1568;
pub const FRODO_PK_BYTES: usize = 15632;
pub const FRODO_CT_BYTES: usize = 15792;
pub const PUBLIC_KEY_BYTES: usize = MLKEM_EK_BYTES + FRODO_PK_BYTES;
pub const CIPHERTEXT_BYTES: usize = MLKEM_CT_BYTES + FRODO_CT_BYTES;

const FRODO: FrodoAlgorithm = FrodoAlgorithm::FrodoKem976Shake;

pub struct KemSecretKey {
    mlkem: DecapsulationKey<MlKem1024>,
    frodo: frodo_kem::DecryptionKey,
}

impl core::fmt::Debug for KemSecretKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("KemSecretKey(..)")
    }
}

/// Validated on construction.
#[derive(Clone)]
pub struct KemPublicKey {
    mlkem: EncapsulationKey<MlKem1024>,
    frodo: frodo_kem::EncryptionKey,
}

impl core::fmt::Debug for KemPublicKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(
            f,
            "KemPublicKey({})",
            hex::encode(&sha3_384(&[&self.to_bytes()])[..8])
        )
    }
}

impl PartialEq for KemPublicKey {
    fn eq(&self, other: &Self) -> bool {
        self.to_bytes() == other.to_bytes()
    }
}
impl Eq for KemPublicKey {}

#[derive(Clone, PartialEq, Eq)]
pub struct KemCiphertext {
    pub mlkem: Vec<u8>,
    pub frodo: Vec<u8>,
}

impl core::fmt::Debug for KemCiphertext {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(
            f,
            "KemCiphertext({} + {} bytes)",
            self.mlkem.len(),
            self.frodo.len()
        )
    }
}

#[derive(Debug)]
pub struct Encapsulated {
    pub ciphertext: KemCiphertext,
    pub key: Zeroizing<[u8; 32]>,
    pub view_tag: u8,
}

impl KemSecretKey {
    /// Deterministic keygen. `mlkem_seed` is FIPS 203 `d || z`; `frodo_seed`
    /// seeds the ChaCha20 RNG for FrodoKEM keygen.
    pub fn from_seeds(mlkem_seed: &[u8; 64], frodo_seed: [u8; 32]) -> Self {
        let mlkem = DecapsulationKey::<MlKem1024>::from_seed(Array::from(*mlkem_seed));
        let mut rng = rng::seeded(frodo_seed);
        let (_, frodo) = FRODO.generate_keypair(&mut rng);
        Self { mlkem, frodo }
    }

    pub fn generate() -> Result<Self, CryptoError> {
        let mut a = Zeroizing::new([0u8; 64]);
        rng::fill(a.as_mut())?;
        let b = Zeroizing::new(rng::random_array::<32>()?);
        Ok(Self::from_seeds(&a, *b))
    }

    pub fn public(&self) -> KemPublicKey {
        KemPublicKey {
            mlkem: self.mlkem.encapsulation_key().clone(),
            frodo: FRODO.encryption_key_from_decryption_key(&self.frodo),
        }
    }

    /// Cheap first scan step: ML-KEM decap and view tag.
    pub fn view_tag(&self, mlkem_ct: &[u8]) -> Result<(u8, Zeroizing<[u8; 32]>), CryptoError> {
        let ss1 = self.decap_mlkem(mlkem_ct)?;
        Ok((view_tag_of(&ss1), ss1))
    }

    /// Returns the combined key.
    pub fn decapsulate(
        &self,
        ct: &KemCiphertext,
        context: &[u8],
    ) -> Result<Zeroizing<[u8; 32]>, CryptoError> {
        let ss1 = self.decap_mlkem(&ct.mlkem)?;
        self.finish_decapsulate(&ss1, ct, context)
    }

    /// Second step after a view-tag match; reuses the ML-KEM secret.
    pub fn finish_decapsulate(
        &self,
        ss1: &[u8; 32],
        ct: &KemCiphertext,
        context: &[u8],
    ) -> Result<Zeroizing<[u8; 32]>, CryptoError> {
        if ct.frodo.len() != FRODO_CT_BYTES {
            return Err(CryptoError::InvalidCiphertext);
        }
        let fct = FRODO
            .ciphertext_from_bytes(&ct.frodo)
            .map_err(|_| CryptoError::InvalidCiphertext)?;
        let (ss2, mut msg) = FRODO
            .decapsulate(&self.frodo, &fct)
            .map_err(|_| CryptoError::InvalidCiphertext)?;
        msg.zeroize();
        Ok(combine(ss1, ss2.value(), &ct.mlkem, &ct.frodo, context))
    }

    fn decap_mlkem(&self, ct: &[u8]) -> Result<Zeroizing<[u8; 32]>, CryptoError> {
        let ss = self
            .mlkem
            .decapsulate_slice(ct)
            .map_err(|_| CryptoError::InvalidCiphertext)?;
        let mut out = Zeroizing::new([0u8; 32]);
        out.copy_from_slice(ss.as_slice());
        Ok(out)
    }
}

impl KemPublicKey {
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        if bytes.len() != PUBLIC_KEY_BYTES {
            return Err(CryptoError::InvalidKey);
        }
        let (a, b) = bytes.split_at(MLKEM_EK_BYTES);
        let key = Array::try_from(a).map_err(|_| CryptoError::InvalidKey)?;
        let mlkem =
            EncapsulationKey::<MlKem1024>::new(&key).map_err(|_| CryptoError::InvalidKey)?;
        let frodo = FRODO
            .encryption_key_from_bytes(b)
            .map_err(|_| CryptoError::InvalidKey)?;
        Ok(Self { mlkem, frodo })
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(PUBLIC_KEY_BYTES);
        out.extend_from_slice(self.mlkem.to_bytes().as_slice());
        out.extend_from_slice(self.frodo.value());
        out
    }

    /// Uses fresh OS randomness.
    pub fn encapsulate(&self, context: &[u8]) -> Result<Encapsulated, CryptoError> {
        let seed = Zeroizing::new(rng::random_array::<32>()?);
        self.encapsulate_seeded(*seed, context)
    }

    /// `seed` must be uniform random and never reused.
    pub fn encapsulate_seeded(
        &self,
        seed: [u8; 32],
        context: &[u8],
    ) -> Result<Encapsulated, CryptoError> {
        let mut expanded = Zeroizing::new([0u8; 64]);
        shake256(&[b"MZ2-KEM-ENCAPS", &seed], expanded.as_mut());
        let mut r1 = [0u8; 32];
        let mut r2 = [0u8; 32];
        r1.copy_from_slice(&expanded[..32]);
        r2.copy_from_slice(&expanded[32..]);
        let (ct1, ss1) = self.mlkem.encapsulate_with_rng(&mut rng::seeded(r1));
        let (ct2, ss2) = FRODO
            .encapsulate_with_rng(&self.frodo, &mut rng::seeded(r2))
            .map_err(|_| CryptoError::InvalidKey)?;
        r1.zeroize();
        r2.zeroize();
        let mut s1 = Zeroizing::new([0u8; 32]);
        s1.copy_from_slice(ss1.as_slice());
        let ciphertext = KemCiphertext {
            mlkem: ct1.to_vec(),
            frodo: ct2.value().to_vec(),
        };
        let key = combine(
            s1.as_ref(),
            ss2.value(),
            &ciphertext.mlkem,
            &ciphertext.frodo,
            context,
        );
        Ok(Encapsulated {
            view_tag: view_tag_of(&s1),
            key,
            ciphertext,
        })
    }
}

fn view_tag_of(ss1: &[u8; 32]) -> u8 {
    sha3_384(&[b"MZ2-VIEWTAG", ss1])[0]
}

fn combine(ss1: &[u8], ss2: &[u8], ct1: &[u8], ct2: &[u8], context: &[u8]) -> Zeroizing<[u8; 32]> {
    let h1 = sha3_384(&[ct1]);
    let h2 = sha3_384(&[ct2]);
    let ctx_len = (context.len() as u64).to_le_bytes();
    let mut d = sha3_384(&[b"MZ2-KEM-COMBINE", ss1, ss2, &h1, &h2, &ctx_len, context]);
    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(&d[..32]);
    d.zeroize();
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(n: u8) -> KemSecretKey {
        KemSecretKey::from_seeds(&[n; 64], [n.wrapping_add(1); 32])
    }

    #[test]
    fn sizes_match_standards() {
        let pk = key(1).public().to_bytes();
        assert_eq!(pk.len(), PUBLIC_KEY_BYTES);
        let e = key(1).public().encapsulate_seeded([9; 32], b"ctx").ok();
        let e = e
            .as_ref()
            .map(|e| (e.ciphertext.mlkem.len(), e.ciphertext.frodo.len()));
        assert_eq!(e, Some((MLKEM_CT_BYTES, FRODO_CT_BYTES)));
    }

    #[test]
    fn round_trip_and_view_tag() -> Result<(), CryptoError> {
        let sk = key(2);
        let pk = KemPublicKey::from_bytes(&sk.public().to_bytes())?;
        let e = pk.encapsulate(b"note-cm")?;
        let (tag, ss1) = sk.view_tag(&e.ciphertext.mlkem)?;
        assert_eq!(tag, e.view_tag);
        assert_eq!(
            *sk.finish_decapsulate(&ss1, &e.ciphertext, b"note-cm")?,
            *e.key
        );
        assert_eq!(*sk.decapsulate(&e.ciphertext, b"note-cm")?, *e.key);
        // Other context, unrelated key.
        assert_ne!(*sk.decapsulate(&e.ciphertext, b"other")?, *e.key);
        Ok(())
    }

    #[test]
    fn wrong_recipient_gets_unrelated_key() -> Result<(), CryptoError> {
        let e = key(3).public().encapsulate(b"c")?;
        assert_ne!(*key(4).decapsulate(&e.ciphertext, b"c")?, *e.key);
        Ok(())
    }

    #[test]
    fn tampered_component_changes_key() -> Result<(), CryptoError> {
        let sk = key(5);
        let e = sk.public().encapsulate(b"c")?;
        let mut ct = e.ciphertext.clone();
        ct.frodo[100] ^= 1;
        assert_ne!(*sk.decapsulate(&ct, b"c")?, *e.key);
        let mut ct = e.ciphertext.clone();
        ct.mlkem[100] ^= 1;
        assert_ne!(*sk.decapsulate(&ct, b"c")?, *e.key);
        Ok(())
    }

    #[test]
    fn deterministic_keygen_and_encaps_are_pinned() -> Result<(), CryptoError> {
        let pk = key(7).public();
        let e = pk.encapsulate_seeded([0x42; 32], b"kat")?;
        let digest = sha3_384(&[
            &pk.to_bytes(),
            &e.ciphertext.mlkem,
            &e.ciphertext.frodo,
            e.key.as_ref(),
        ]);
        assert_eq!(hex::encode(&digest[..16]), PINNED_KEM_DIGEST);
        Ok(())
    }

    // Pins keygen + encaps + combiner output. Upstream crates test against NIST
    // ACVP; this catches behavior changes on upgrade.
    const PINNED_KEM_DIGEST: &str = "337ef6762ad3b5a2009dcd21ca83476e";

    #[test]
    fn malformed_inputs_rejected() {
        assert_eq!(
            KemPublicKey::from_bytes(&[0u8; 10]).err(),
            Some(CryptoError::InvalidKey)
        );
        let sk = key(6);
        assert!(sk.view_tag(&[0u8; 5]).is_err());
        let bad = KemCiphertext {
            mlkem: vec![0; MLKEM_CT_BYTES],
            frodo: vec![0; 3],
        };
        assert!(sk.decapsulate(&bad, b"").is_err());
    }
}
