//! Hybrid authenticated key exchange.
//!
//! ```text
//! I -> R  HelloInit  magic, version, chain_id, genesis, x25519_I, ek_I (ML-KEM-1024 + FrodoKEM-976), nonce_I
//! R -> I  HelloResp  magic, version, x25519_R, Encaps(ek_I, ctx = H("MZ2-P2P-KEM", msg1)), nonce_R
//! th      = H("MZ2-P2P-HS1", msg1, msg2)
//! keys    = HKDF-SHA384(salt = th, ikm = X25519(I, R) || kem_key, "MZ2-P2P-KEYS")
//! R -> I  {identity_R, Sign_R(th, "MZ2-P2P-AUTH-R")}   under the R->I key
//! I -> R  {identity_I, Sign_I(th, "MZ2-P2P-AUTH-I")}   under the I->R key
//! ```
//!
//! Secret if any of X25519, ML-KEM-1024, FrodoKEM-976 holds; authenticated if
//! ML-DSA-87 or SLH-DSA holds. The responder signs first so the initiator
//! never reveals its identity to an unauthenticated peer.

use std::sync::Arc;

use mozaga_crypto::kdf::hkdf_sha384;
use mozaga_crypto::kem::{
    CIPHERTEXT_BYTES, KemCiphertext, KemPublicKey, KemSecretKey, MLKEM_CT_BYTES, PUBLIC_KEY_BYTES,
};
use mozaga_crypto::rng::random_array;
use mozaga_crypto::sig::{CompositeSignature, IdentityPublicKey, IdentitySecretKey};
use mozaga_crypto::tagged_sha384;
use mozaga_primitives::{Hash48, Reader};
use tokio::io::{AsyncRead, AsyncWrite, ReadHalf, WriteHalf};
use x25519_dalek::{PublicKey as XPublic, StaticSecret};
use zeroize::Zeroizing;

use crate::frame::{SecureReader, SecureWriter, read_plain, write_plain};
use crate::{P2pError, PeerId};

pub const MAGIC: [u8; 4] = *b"MZ2P";
pub const PROTOCOL_VERSION: u16 = 10;
const HELLO_INIT_BYTES: usize = 4 + 2 + 8 + 48 + 32 + PUBLIC_KEY_BYTES + 32;
const HELLO_RESP_BYTES: usize = 4 + 2 + 32 + CIPHERTEXT_BYTES + 32;
const MAX_AUTH: usize = 64 << 10;
const CTX_RESPONDER: &[u8] = b"MZ2-P2P-AUTH-R";
const CTX_INITIATOR: &[u8] = b"MZ2-P2P-AUTH-I";

/// Long-term node identity.
///
/// Anonymous dials (via proxy or to an overlay address) each use a fresh
/// [`LocalIdentity::ephemeral`] key, so Tor/I2P peers can't link us to our
/// clearnet key. Inbound overlay connections can get a separate `overlay` key.
#[derive(Debug, Clone)]
pub struct LocalIdentity {
    secret: Arc<IdentitySecretKey>,
    public: IdentityPublicKey,
    id: PeerId,
    overlay: Option<Box<LocalIdentity>>,
}

impl LocalIdentity {
    pub fn new(secret: IdentitySecretKey) -> Self {
        let public = secret.public();
        let id = PeerId(public.fingerprint());
        Self {
            secret: Arc::new(secret),
            public,
            id,
            overlay: None,
        }
    }

    /// One-off identity for a single outbound connection.
    pub fn ephemeral() -> Result<Self, P2pError> {
        let seed = Zeroizing::new(random_array::<32>().map_err(P2pError::crypto)?);
        Ok(Self::new(IdentitySecretKey::from_seed(&seed)))
    }

    pub fn with_overlay(mut self, overlay: IdentitySecretKey) -> Self {
        self.overlay = Some(Box::new(Self::new(overlay)));
        self
    }

    pub fn id(&self) -> PeerId {
        self.id
    }

    pub fn public(&self) -> &IdentityPublicKey {
        &self.public
    }

    /// Identity shown on inbound overlay connections.
    pub fn overlay(&self) -> &LocalIdentity {
        self.overlay.as_deref().unwrap_or(self)
    }

    /// `id` is one of our long-term identities.
    pub fn is_self(&self, id: PeerId) -> bool {
        id == self.id || self.overlay.as_ref().is_some_and(|o| o.id == id)
    }
}

/// Network a handshake is bound to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NetworkId {
    pub chain_id: u64,
    pub genesis: Hash48,
}

pub struct Session<S> {
    pub reader: SecureReader<ReadHalf<S>>,
    pub writer: SecureWriter<WriteHalf<S>>,
    pub peer: PeerId,
    pub peer_key: IdentityPublicKey,
    pub session_id: Hash48,
}

impl<S> core::fmt::Debug for Session<S> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Session")
            .field("peer", &self.peer)
            .finish_non_exhaustive()
    }
}

struct Keys {
    i2r: Zeroizing<[u8; 32]>,
    r2i: Zeroizing<[u8; 32]>,
    session_id: Hash48,
}

fn derive(th: &Hash48, dh: &[u8; 32], kem: &[u8; 32]) -> Result<Keys, P2pError> {
    let mut ikm = Zeroizing::new([0u8; 64]);
    ikm[..32].copy_from_slice(dh);
    ikm[32..].copy_from_slice(kem);
    let mut okm = Zeroizing::new([0u8; 112]);
    hkdf_sha384(th, &ikm[..], b"MZ2-P2P-KEYS", &mut okm[..]).map_err(P2pError::crypto)?;
    let mut i2r = Zeroizing::new([0u8; 32]);
    let mut r2i = Zeroizing::new([0u8; 32]);
    i2r.copy_from_slice(&okm[..32]);
    r2i.copy_from_slice(&okm[32..64]);
    let mut session_id = [0u8; 48];
    session_id.copy_from_slice(&okm[64..]);
    Ok(Keys {
        i2r,
        r2i,
        session_id,
    })
}

fn x25519(secret: &StaticSecret, peer: [u8; 32]) -> Result<Zeroizing<[u8; 32]>, P2pError> {
    let ss = secret.diffie_hellman(&XPublic::from(peer));
    if !ss.was_contributory() {
        return Err(P2pError::Protocol("non-contributory X25519 share"));
    }
    Ok(Zeroizing::new(ss.to_bytes()))
}

async fn blocking<T: Send + 'static>(
    f: impl FnOnce() -> Result<T, P2pError> + Send + 'static,
) -> Result<T, P2pError> {
    tokio::task::spawn_blocking(f)
        .await
        .map_err(|_| P2pError::Protocol("worker panicked"))?
}

async fn auth_message(
    local: &LocalIdentity,
    th: Hash48,
    ctx: &'static [u8],
) -> Result<Vec<u8>, P2pError> {
    let secret = Arc::clone(&local.secret);
    let mut out = local.public.to_bytes();
    let sig = blocking(move || secret.sign(&th, ctx).map_err(P2pError::crypto)).await?;
    out.extend_from_slice(&sig.to_bytes());
    Ok(out)
}

async fn verify_auth(
    msg: Vec<u8>,
    th: Hash48,
    ctx: &'static [u8],
) -> Result<IdentityPublicKey, P2pError> {
    blocking(move || {
        if msg.len() < IdentityPublicKey::BYTES {
            return Err(P2pError::Protocol("short auth"));
        }
        let (pk, sig) = msg.split_at(IdentityPublicKey::BYTES);
        let pk = IdentityPublicKey::from_bytes(pk)
            .map_err(|_| P2pError::Protocol("bad identity key"))?;
        let sig = CompositeSignature::from_bytes(sig)
            .map_err(|_| P2pError::Protocol("bad signature encoding"))?;
        pk.verify(&th, ctx, &sig)
            .map_err(|_| P2pError::Protocol("bad handshake signature"))?;
        Ok(pk)
    })
    .await
}

fn finish<S>(
    reader: SecureReader<ReadHalf<S>>,
    writer: SecureWriter<WriteHalf<S>>,
    local: &LocalIdentity,
    peer_key: IdentityPublicKey,
    session_id: Hash48,
) -> Result<Session<S>, P2pError> {
    let peer = PeerId(peer_key.fingerprint());
    if local.is_self(peer) {
        return Err(P2pError::SelfConnection);
    }
    Ok(Session {
        reader,
        writer,
        peer,
        peer_key,
        session_id,
    })
}

pub async fn initiate<S>(
    stream: S,
    local: &LocalIdentity,
    net: NetworkId,
) -> Result<Session<S>, P2pError>
where
    S: AsyncRead + AsyncWrite + Send + 'static,
{
    let (mut rd, mut wr) = tokio::io::split(stream);
    let (x_sk, kem_sk) = blocking(|| {
        let x = StaticSecret::from(*Zeroizing::new(
            random_array::<32>().map_err(P2pError::crypto)?,
        ));
        Ok((x, KemSecretKey::generate().map_err(P2pError::crypto)?))
    })
    .await?;
    let mut msg1 = Vec::with_capacity(HELLO_INIT_BYTES);
    msg1.extend_from_slice(&MAGIC);
    msg1.extend_from_slice(&PROTOCOL_VERSION.to_le_bytes());
    msg1.extend_from_slice(&net.chain_id.to_le_bytes());
    msg1.extend_from_slice(&net.genesis);
    msg1.extend_from_slice(XPublic::from(&x_sk).as_bytes());
    msg1.extend_from_slice(&kem_sk.public().to_bytes());
    msg1.extend_from_slice(&random_array::<32>().map_err(P2pError::crypto)?);
    write_plain(&mut wr, &msg1).await?;

    let msg2 = read_plain(&mut rd, HELLO_RESP_BYTES).await?;
    if msg2.len() != HELLO_RESP_BYTES {
        return Err(P2pError::Protocol("bad hello response length"));
    }
    let mut r = Reader::new(&msg2);
    if r.array::<4>()? != MAGIC {
        return Err(P2pError::Protocol("bad magic"));
    }
    if r.u16()? != PROTOCOL_VERSION {
        return Err(P2pError::Protocol("unsupported version"));
    }
    let x_peer: [u8; 32] = r.array()?;
    let ct = KemCiphertext {
        mlkem: r.take(MLKEM_CT_BYTES)?.to_vec(),
        frodo: r.take(CIPHERTEXT_BYTES - MLKEM_CT_BYTES)?.to_vec(),
    };
    let ctx = tagged_sha384(b"MZ2-P2P-KEM", &[&msg1]);
    let kem_key = blocking(move || kem_sk.decapsulate(&ct, &ctx).map_err(P2pError::crypto)).await?;
    let dh = x25519(&x_sk, x_peer)?;
    let th = tagged_sha384(b"MZ2-P2P-HS1", &[&msg1, &msg2]);
    let keys = derive(&th, &dh, &kem_key)?;

    let mut reader = SecureReader::new(rd, keys.r2i);
    let mut writer = SecureWriter::new(wr, keys.i2r);
    let peer_key = verify_auth(reader.recv_limited(MAX_AUTH).await?, th, CTX_RESPONDER).await?;
    if local.is_self(PeerId(peer_key.fingerprint())) {
        return Err(P2pError::SelfConnection);
    }
    writer
        .send(&auth_message(local, th, CTX_INITIATOR).await?)
        .await?;
    finish(reader, writer, local, peer_key, keys.session_id)
}

pub async fn respond<S>(
    stream: S,
    local: &LocalIdentity,
    net: NetworkId,
) -> Result<Session<S>, P2pError>
where
    S: AsyncRead + AsyncWrite + Send + 'static,
{
    let (mut rd, mut wr) = tokio::io::split(stream);
    let msg1 = read_plain(&mut rd, HELLO_INIT_BYTES).await?;
    if msg1.len() != HELLO_INIT_BYTES {
        return Err(P2pError::Protocol("bad hello length"));
    }
    let mut r = Reader::new(&msg1);
    if r.array::<4>()? != MAGIC {
        return Err(P2pError::Protocol("bad magic"));
    }
    if r.u16()? != PROTOCOL_VERSION {
        return Err(P2pError::Protocol("unsupported version"));
    }
    if r.u64()? != net.chain_id || r.array::<48>()? != net.genesis {
        return Err(P2pError::WrongNetwork);
    }
    let x_peer: [u8; 32] = r.array()?;
    let ek = KemPublicKey::from_bytes(r.take(PUBLIC_KEY_BYTES)?)
        .map_err(|_| P2pError::Protocol("bad KEM key"))?;
    let ctx = tagged_sha384(b"MZ2-P2P-KEM", &[&msg1]);
    let (x_sk, enc) = blocking(move || {
        let x = StaticSecret::from(*Zeroizing::new(
            random_array::<32>().map_err(P2pError::crypto)?,
        ));
        Ok((x, ek.encapsulate(&ctx).map_err(P2pError::crypto)?))
    })
    .await?;
    let mut msg2 = Vec::with_capacity(HELLO_RESP_BYTES);
    msg2.extend_from_slice(&MAGIC);
    msg2.extend_from_slice(&PROTOCOL_VERSION.to_le_bytes());
    msg2.extend_from_slice(XPublic::from(&x_sk).as_bytes());
    msg2.extend_from_slice(&enc.ciphertext.mlkem);
    msg2.extend_from_slice(&enc.ciphertext.frodo);
    msg2.extend_from_slice(&random_array::<32>().map_err(P2pError::crypto)?);
    if msg2.len() != HELLO_RESP_BYTES {
        return Err(P2pError::Protocol("KEM ciphertext size"));
    }
    let dh = x25519(&x_sk, x_peer)?;
    let th = tagged_sha384(b"MZ2-P2P-HS1", &[&msg1, &msg2]);
    let keys = derive(&th, &dh, &enc.key)?;
    write_plain(&mut wr, &msg2).await?;

    let mut reader = SecureReader::new(rd, keys.i2r);
    let mut writer = SecureWriter::new(wr, keys.r2i);
    writer
        .send(&auth_message(local, th, CTX_RESPONDER).await?)
        .await?;
    let peer_key = verify_auth(reader.recv_limited(MAX_AUTH).await?, th, CTX_INITIATOR).await?;
    finish(reader, writer, local, peer_key, keys.session_id)
}
