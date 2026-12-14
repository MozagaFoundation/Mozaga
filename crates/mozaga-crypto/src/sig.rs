//! Composite signatures.
//!
//! * Node identity: ML-DSA-87 + SLH-DSA-SHAKE-192f. Both must verify, so a
//!   forger must break a lattice scheme and a hash scheme.
//! * Release signing: LMS (SP 800-208, stateful) + SLH-DSA-SHAKE-256s.
//!
//! Txs are never signed; spend authority is proven in the STARK.

use lms_signature::lms::{
    LmsSha256M32H10, SigningKey as LmsSigningKey, VerifyingKey as LmsVerifyingKey,
};
use lms_signature::ots::LmsOtsSha256N32W8;
use ml_dsa::signature::{Keypair, RandomizedSignerMut, SignatureEncoding, Verifier};
use ml_dsa::{EncodedSignature, EncodedVerifyingKey, MlDsa87};
use ml_kem::array::Array;
use slh_dsa::{Shake192f, Shake256s};
use zeroize::Zeroizing;

use crate::hash::shake256;
use crate::{CryptoError, rng};

pub const MLDSA87_VK_BYTES: usize = 2592;
pub const MLDSA87_SIG_BYTES: usize = 4627;
pub const SLH192F_VK_BYTES: usize = 48;
pub const SLH192F_SIG_BYTES: usize = 35664;

const COMPOSITE_CTX_PREFIX: &[u8] = b"MZ2-COMPOSITE-V1:";
const RELEASE_CTX: &[u8] = b"MZ2-RELEASE-V1";

type Lms = LmsSha256M32H10<LmsOtsSha256N32W8>;

fn composite_ctx(ctx: &[u8]) -> Result<Vec<u8>, CryptoError> {
    let mut out = COMPOSITE_CTX_PREFIX.to_vec();
    out.extend_from_slice(ctx);
    if out.len() > 255 {
        return Err(CryptoError::InputTooLong(ctx.len()));
    }
    Ok(out)
}

// Node identity

pub struct IdentitySecretKey {
    mldsa: ml_dsa::SigningKey<MlDsa87>,
    slh: slh_dsa::SigningKey<Shake192f>,
}

impl core::fmt::Debug for IdentitySecretKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("IdentitySecretKey(..)")
    }
}

#[derive(Clone)]
pub struct IdentityPublicKey {
    mldsa: ml_dsa::VerifyingKey<MlDsa87>,
    slh: slh_dsa::VerifyingKey<Shake192f>,
}

impl PartialEq for IdentityPublicKey {
    fn eq(&self, other: &Self) -> bool {
        self.to_bytes() == other.to_bytes()
    }
}
impl Eq for IdentityPublicKey {}

impl core::fmt::Debug for IdentityPublicKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(
            f,
            "IdentityPublicKey({})",
            hex::encode(&self.fingerprint()[..8])
        )
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CompositeSignature {
    pub mldsa: Vec<u8>,
    pub slh: Vec<u8>,
}

impl IdentitySecretKey {
    pub fn from_seed(seed: &[u8; 32]) -> Self {
        let mut material = Zeroizing::new([0u8; 32 + 3 * 24]);
        shake256(&[b"MZ2-IDENTITY-KEYGEN", seed], material.as_mut());
        let xi = ml_dsa::Seed::try_from(&material[..32]).unwrap_or_default();
        let mldsa = ml_dsa::SigningKey::<MlDsa87>::from_seed(&xi);
        let slh = slh_dsa::SigningKey::<Shake192f>::slh_keygen_internal(
            &material[32..56],
            &material[56..80],
            &material[80..104],
        );
        Self { mldsa, slh }
    }

    pub fn generate() -> Result<Self, CryptoError> {
        let seed = Zeroizing::new(rng::random_array::<32>()?);
        Ok(Self::from_seed(&seed))
    }

    pub fn public(&self) -> IdentityPublicKey {
        IdentityPublicKey {
            mldsa: self.mldsa.verifying_key(),
            slh: self.slh.as_ref().clone(),
        }
    }

    pub fn sign(&self, msg: &[u8], ctx: &[u8]) -> Result<CompositeSignature, CryptoError> {
        let ctx = composite_ctx(ctx)?;
        let s1 = self
            .mldsa
            .expanded_key()
            .sign_deterministic(msg, &ctx)
            .map_err(|_| CryptoError::InputTooLong(ctx.len()))?;
        let s2 = self
            .slh
            .try_sign_with_context(msg, &ctx, None)
            .map_err(|_| CryptoError::InputTooLong(ctx.len()))?;
        Ok(CompositeSignature {
            mldsa: s1.encode().to_vec(),
            slh: s2.to_bytes().to_vec(),
        })
    }
}

impl IdentityPublicKey {
    pub const BYTES: usize = MLDSA87_VK_BYTES + SLH192F_VK_BYTES;

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = self.mldsa.encode().to_vec();
        out.extend_from_slice(&self.slh.to_bytes());
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        if bytes.len() != Self::BYTES {
            return Err(CryptoError::InvalidKey);
        }
        let (a, b) = bytes.split_at(MLDSA87_VK_BYTES);
        let enc =
            EncodedVerifyingKey::<MlDsa87>::try_from(a).map_err(|_| CryptoError::InvalidKey)?;
        let mldsa = ml_dsa::VerifyingKey::<MlDsa87>::decode(&enc);
        let slh =
            slh_dsa::VerifyingKey::<Shake192f>::try_from(b).map_err(|_| CryptoError::InvalidKey)?;
        Ok(Self { mldsa, slh })
    }

    /// Node id: tagged SHA-384 of the public key.
    pub fn fingerprint(&self) -> [u8; 48] {
        crate::tagged_sha384(b"MZ2-NODE-ID", &[&self.to_bytes()])
    }

    pub fn verify(
        &self,
        msg: &[u8],
        ctx: &[u8],
        sig: &CompositeSignature,
    ) -> Result<(), CryptoError> {
        let ctx = composite_ctx(ctx)?;
        let enc = EncodedSignature::<MlDsa87>::try_from(sig.mldsa.as_slice())
            .map_err(|_| CryptoError::InvalidSignature)?;
        let s1 = ml_dsa::Signature::<MlDsa87>::decode(&enc).ok_or(CryptoError::InvalidSignature)?;
        let s2 = slh_dsa::Signature::<Shake192f>::try_from(sig.slh.as_slice())
            .map_err(|_| CryptoError::InvalidSignature)?;
        let ok1 = self.mldsa.verify_with_context(msg, &ctx, &s1);
        let ok2 = self.slh.try_verify_with_context(msg, &ctx, &s2).is_ok();
        if ok1 && ok2 {
            Ok(())
        } else {
            Err(CryptoError::VerificationFailed)
        }
    }
}

impl CompositeSignature {
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = self.mldsa.clone();
        out.extend_from_slice(&self.slh);
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        if bytes.len() != MLDSA87_SIG_BYTES + SLH192F_SIG_BYTES {
            return Err(CryptoError::InvalidSignature);
        }
        let (a, b) = bytes.split_at(MLDSA87_SIG_BYTES);
        Ok(Self {
            mldsa: a.to_vec(),
            slh: b.to_vec(),
        })
    }
}

// Release signing

/// Stateful. Serialized form holds the next LMS leaf; persist it after each
/// signature, before publishing the signature.
pub struct ReleaseSigningKey {
    lms_id: [u8; 16],
    lms_seed: Zeroizing<[u8; 32]>,
    q: u32,
    slh: slh_dsa::SigningKey<Shake256s>,
    seed: Zeroizing<[u8; 32]>,
}

impl core::fmt::Debug for ReleaseSigningKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "ReleaseSigningKey(q = {})", self.q)
    }
}

/// RFC 8554 type codes: LMS_SHA256_M32_H10 and LMOTS_SHA256_N32_W8.
const LMS_TYPECODE: u32 = 6;
const LMOTS_TYPECODE: u32 = 4;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReleaseSignature {
    pub lms: Vec<u8>,
    pub slh: Vec<u8>,
}

#[derive(Clone, Debug)]
pub struct ReleaseVerifyingKey {
    lms: LmsVerifyingKey<Lms>,
    slh: slh_dsa::VerifyingKey<Shake256s>,
}

impl ReleaseSigningKey {
    /// Max signatures for an LMS H10 key.
    pub const CAPACITY: u32 = 1 << 10;

    /// `seed(32) || LE32(q)`.
    pub const BYTES: usize = 36;

    pub fn from_seed(seed: &[u8; 32]) -> Result<Self, CryptoError> {
        Self::with_state(seed, 0)
    }

    fn with_state(seed: &[u8; 32], q: u32) -> Result<Self, CryptoError> {
        let mut m = Zeroizing::new([0u8; 16 + 32 + 3 * 32]);
        shake256(&[b"MZ2-RELEASE-KEYGEN", seed], m.as_mut());
        let mut lms_id = [0u8; 16];
        lms_id.copy_from_slice(&m[..16]);
        let mut lms_seed = Zeroizing::new([0u8; 32]);
        lms_seed.copy_from_slice(&m[16..48]);
        let slh = slh_dsa::SigningKey::<Shake256s>::slh_keygen_internal(
            &m[48..80],
            &m[80..112],
            &m[112..144],
        );
        Ok(Self {
            lms_id,
            lms_seed,
            q,
            slh,
            seed: Zeroizing::new(*seed),
        })
    }

    /// RFC 8554 private key: `type || otstype || q || I || SEED`.
    fn lms_key(&self) -> Result<LmsSigningKey<Lms>, CryptoError> {
        self.lms_key_at(self.q)
    }

    fn lms_key_at(&self, q: u32) -> Result<LmsSigningKey<Lms>, CryptoError> {
        let mut raw = Zeroizing::new(Vec::with_capacity(60));
        raw.extend_from_slice(&LMS_TYPECODE.to_be_bytes());
        raw.extend_from_slice(&LMOTS_TYPECODE.to_be_bytes());
        raw.extend_from_slice(&q.to_be_bytes());
        raw.extend_from_slice(&self.lms_id);
        raw.extend_from_slice(self.lms_seed.as_ref());
        LmsSigningKey::<Lms>::try_from(raw.as_slice()).map_err(|_| CryptoError::InvalidKey)
    }

    pub fn remaining(&self) -> u32 {
        Self::CAPACITY.saturating_sub(self.q)
    }

    pub fn public(&self) -> Result<ReleaseVerifyingKey, CryptoError> {
        Ok(ReleaseVerifyingKey {
            lms: self.lms_key()?.public(),
            slh: self.slh.as_ref().clone(),
        })
    }

    /// Tests only. Real signers must `reserve`, persist `to_bytes()`, then
    /// `sign_reserved`, or a crash could reuse an LMS leaf.
    #[cfg(test)]
    fn sign(&mut self, msg: &[u8]) -> Result<ReleaseSignature, CryptoError> {
        let q = self.reserve()?;
        self.sign_reserved(q, msg)
    }

    /// Claims the next LMS leaf. Persist `to_bytes()` before signing with it so
    /// a crash or second signer can't reuse it.
    pub fn reserve(&mut self) -> Result<u32, CryptoError> {
        if self.remaining() == 0 {
            return Err(CryptoError::KeyExhausted);
        }
        let q = self.q;
        self.q += 1;
        Ok(q)
    }

    /// `q` must come from `reserve`.
    pub fn sign_reserved(&self, q: u32, msg: &[u8]) -> Result<ReleaseSignature, CryptoError> {
        if q >= self.q {
            return Err(CryptoError::InvalidKey);
        }
        let mut lms = self.lms_key_at(q)?;
        let mut r = rng::os_seeded()?;
        let s1 = lms
            .try_sign_with_rng(&mut r, msg)
            .map_err(|_| CryptoError::KeyExhausted)?;
        let s2 = self
            .slh
            .try_sign_with_context(msg, RELEASE_CTX, None)
            .map_err(|_| CryptoError::InvalidKey)?;
        Ok(ReleaseSignature {
            lms: s1.to_vec(),
            slh: s2.to_bytes().to_vec(),
        })
    }

    pub fn to_bytes(&self) -> Zeroizing<Vec<u8>> {
        let mut out = Zeroizing::new(Vec::with_capacity(Self::BYTES));
        out.extend_from_slice(self.seed.as_ref());
        out.extend_from_slice(&self.q.to_le_bytes());
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        if bytes.len() != Self::BYTES {
            return Err(CryptoError::InvalidKey);
        }
        let mut seed = Zeroizing::new([0u8; 32]);
        seed.copy_from_slice(&bytes[..32]);
        let mut q = [0u8; 4];
        q.copy_from_slice(&bytes[32..]);
        Self::with_state(&seed, u32::from_le_bytes(q))
    }
}

impl ReleaseVerifyingKey {
    pub fn to_bytes(&self) -> Vec<u8> {
        let lms: Vec<u8> = Array::from(self.lms.clone()).to_vec();
        let mut out = (lms.len() as u32).to_le_bytes().to_vec();
        out.extend_from_slice(&lms);
        out.extend_from_slice(&self.slh.to_bytes());
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        let len = bytes
            .get(..4)
            .and_then(|b| b.try_into().ok())
            .map(u32::from_le_bytes)
            .ok_or(CryptoError::InvalidKey)? as usize;
        let lms =
            LmsVerifyingKey::<Lms>::try_from(bytes.get(4..4 + len).ok_or(CryptoError::InvalidKey)?)
                .map_err(|_| CryptoError::InvalidKey)?;
        let slh = slh_dsa::VerifyingKey::<Shake256s>::try_from(&bytes[4 + len..])
            .map_err(|_| CryptoError::InvalidKey)?;
        Ok(Self { lms, slh })
    }

    pub fn verify(&self, msg: &[u8], sig: &ReleaseSignature) -> Result<(), CryptoError> {
        let s1 = lms_signature::lms::Signature::<Lms>::try_from(sig.lms.as_slice())
            .map_err(|_| CryptoError::InvalidSignature)?;
        let s2 = slh_dsa::Signature::<Shake256s>::try_from(sig.slh.as_slice())
            .map_err(|_| CryptoError::InvalidSignature)?;
        let ok1 = self.lms.verify(msg, &s1).is_ok();
        let ok2 = self
            .slh
            .try_verify_with_context(msg, RELEASE_CTX, &s2)
            .is_ok();
        if ok1 && ok2 {
            Ok(())
        } else {
            Err(CryptoError::VerificationFailed)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identity_sign_verify() -> Result<(), CryptoError> {
        let sk = IdentitySecretKey::from_seed(&[1; 32]);
        let pk = IdentityPublicKey::from_bytes(&sk.public().to_bytes())?;
        let sig = sk.sign(b"handshake transcript", b"p2p")?;
        assert_eq!(sig.mldsa.len(), MLDSA87_SIG_BYTES);
        assert_eq!(sig.slh.len(), SLH192F_SIG_BYTES);
        let sig = CompositeSignature::from_bytes(&sig.to_bytes())?;
        pk.verify(b"handshake transcript", b"p2p", &sig)?;
        assert!(pk.verify(b"other", b"p2p", &sig).is_err());
        assert!(pk.verify(b"handshake transcript", b"rpc", &sig).is_err());
        Ok(())
    }

    #[test]
    fn identity_requires_both_components() -> Result<(), CryptoError> {
        let a = IdentitySecretKey::from_seed(&[2; 32]);
        let b = IdentitySecretKey::from_seed(&[3; 32]);
        let sa = a.sign(b"m", b"x")?;
        let sb = b.sign(b"m", b"x")?;
        let mixed = CompositeSignature {
            mldsa: sa.mldsa.clone(),
            slh: sb.slh.clone(),
        };
        assert_eq!(
            a.public().verify(b"m", b"x", &mixed),
            Err(CryptoError::VerificationFailed)
        );
        let mixed = CompositeSignature {
            mldsa: sb.mldsa,
            slh: sa.slh,
        };
        assert_eq!(
            a.public().verify(b"m", b"x", &mixed),
            Err(CryptoError::VerificationFailed)
        );
        Ok(())
    }

    #[test]
    fn identity_keygen_is_deterministic() {
        let a = IdentitySecretKey::from_seed(&[9; 32]).public();
        let b = IdentitySecretKey::from_seed(&[9; 32]).public();
        assert_eq!(a, b);
        assert_eq!(a.to_bytes().len(), IdentityPublicKey::BYTES);
    }

    #[test]
    #[ignore = "LMS H10 key generation hashes ~9M blocks; run with --ignored"]
    fn release_sign_verify_and_state() -> Result<(), CryptoError> {
        let mut sk = ReleaseSigningKey::from_seed(&[4; 32])?;
        let vk = ReleaseVerifyingKey::from_bytes(&sk.public()?.to_bytes())?;
        let s1 = sk.sign(b"mozagad-0.2.0.tar.gz sha384=...")?;
        vk.verify(b"mozagad-0.2.0.tar.gz sha384=...", &s1)?;
        assert!(vk.verify(b"tampered", &s1).is_err());
        assert_eq!(sk.remaining(), ReleaseSigningKey::CAPACITY - 1);
        let restored = ReleaseSigningKey::from_bytes(&sk.to_bytes())?;
        assert_eq!(restored.remaining(), sk.remaining());
        let q = sk.reserve()?;
        let s2 = sk.sign_reserved(q, b"second")?;
        vk.verify(b"second", &s2)?;
        assert_eq!(s1.lms[..4], 0u32.to_be_bytes());
        assert_eq!(s2.lms[..4], 1u32.to_be_bytes());
        Ok(())
    }

    #[test]
    fn reserve_advances_and_only_reserved_leaves_sign() -> Result<(), CryptoError> {
        let mut sk = ReleaseSigningKey::from_seed(&[5; 32])?;
        assert_eq!(sk.sign_reserved(0, b"m"), Err(CryptoError::InvalidKey));
        assert_eq!(sk.reserve()?, 0);
        assert_eq!(sk.reserve()?, 1);
        let restored = ReleaseSigningKey::from_bytes(&sk.to_bytes())?;
        assert_eq!(restored.remaining(), ReleaseSigningKey::CAPACITY - 2);
        let mut last = ReleaseSigningKey::with_state(&[5; 32], ReleaseSigningKey::CAPACITY - 1)?;
        assert_eq!(last.reserve()?, ReleaseSigningKey::CAPACITY - 1);
        assert_eq!(last.reserve(), Err(CryptoError::KeyExhausted));
        Ok(())
    }
}
