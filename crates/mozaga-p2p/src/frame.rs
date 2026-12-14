//! Length-prefixed frames. Plaintext during the handshake, then AES-256-GCM
//! with a per-direction key, a counter nonce and the length prefix as AAD.

use mozaga_crypto::aead::{TAG_BYTES, counter_nonce, open, seal};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use zeroize::Zeroizing;

use crate::P2pError;

/// Largest plaintext of one encrypted frame.
pub const MAX_FRAME: usize = 16 << 20;

async fn read_len<R: AsyncRead + Unpin>(r: &mut R) -> Result<usize, P2pError> {
    let mut len = [0u8; 4];
    r.read_exact(&mut len).await.map_err(P2pError::io)?;
    Ok(u32::from_be_bytes(len) as usize)
}

/// Reads exactly `n` bytes. Grows the buffer as data arrives so a slow peer
/// can't pin a max-size allocation.
async fn read_body<R: AsyncRead + Unpin>(r: &mut R, n: usize) -> Result<Vec<u8>, P2pError> {
    let mut buf = Vec::with_capacity(n.min(64 << 10));
    let got = r
        .take(n as u64)
        .read_to_end(&mut buf)
        .await
        .map_err(P2pError::io)?;
    if got != n {
        return Err(P2pError::Closed);
    }
    Ok(buf)
}

pub async fn write_plain<W: AsyncWrite + Unpin>(w: &mut W, payload: &[u8]) -> Result<(), P2pError> {
    let len = u32::try_from(payload.len()).map_err(|_| P2pError::Protocol("frame too large"))?;
    let mut out = Vec::with_capacity(4 + payload.len());
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(payload);
    w.write_all(&out).await.map_err(P2pError::io)?;
    w.flush().await.map_err(P2pError::io)
}

pub async fn read_plain<R: AsyncRead + Unpin>(r: &mut R, max: usize) -> Result<Vec<u8>, P2pError> {
    let n = read_len(r).await?;
    if n > max {
        return Err(P2pError::Protocol("handshake frame too large"));
    }
    read_body(r, n).await
}

pub struct SecureWriter<W> {
    io: W,
    key: Zeroizing<[u8; 32]>,
    counter: u64,
}

impl<W> core::fmt::Debug for SecureWriter<W> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SecureWriter")
            .field("counter", &self.counter)
            .finish_non_exhaustive()
    }
}

impl<W: AsyncWrite + Unpin> SecureWriter<W> {
    pub fn new(io: W, key: Zeroizing<[u8; 32]>) -> Self {
        Self {
            io,
            key,
            counter: 0,
        }
    }

    pub async fn send(&mut self, plaintext: &[u8]) -> Result<(), P2pError> {
        if plaintext.len() > MAX_FRAME {
            return Err(P2pError::Protocol("frame too large"));
        }
        let len = ((plaintext.len() + TAG_BYTES) as u32).to_be_bytes();
        let ct = seal(&self.key, &counter_nonce(self.counter), &len, plaintext);
        self.counter = self
            .counter
            .checked_add(1)
            .ok_or(P2pError::Protocol("nonce exhausted"))?;
        let mut out = Vec::with_capacity(4 + ct.len());
        out.extend_from_slice(&len);
        out.extend_from_slice(&ct);
        self.io.write_all(&out).await.map_err(P2pError::io)?;
        self.io.flush().await.map_err(P2pError::io)
    }

    pub async fn shutdown(&mut self) {
        let _ = self.io.shutdown().await;
    }
}

pub struct SecureReader<R> {
    io: R,
    key: Zeroizing<[u8; 32]>,
    counter: u64,
}

impl<R> core::fmt::Debug for SecureReader<R> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SecureReader")
            .field("counter", &self.counter)
            .finish_non_exhaustive()
    }
}

impl<R: AsyncRead + Unpin> SecureReader<R> {
    pub fn new(io: R, key: Zeroizing<[u8; 32]>) -> Self {
        Self {
            io,
            key,
            counter: 0,
        }
    }

    pub async fn recv(&mut self) -> Result<Vec<u8>, P2pError> {
        self.recv_limited(MAX_FRAME).await
    }

    pub async fn recv_limited(&mut self, max: usize) -> Result<Vec<u8>, P2pError> {
        let n = read_len(&mut self.io).await?;
        if !(TAG_BYTES..=max + TAG_BYTES).contains(&n) {
            return Err(P2pError::Protocol("bad frame length"));
        }
        let ct = read_body(&mut self.io, n).await?;
        let pt = open(
            &self.key,
            &counter_nonce(self.counter),
            &(n as u32).to_be_bytes(),
            &ct,
        )
        .map_err(|_| P2pError::Protocol("frame authentication failed"))?;
        self.counter = self
            .counter
            .checked_add(1)
            .ok_or(P2pError::Protocol("nonce exhausted"))?;
        Ok(pt)
    }
}
