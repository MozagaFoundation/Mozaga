//! Small HTTP/1.1 JSON-RPC client for a local node (wallet, CLI, tests).
//! Plain TCP only: reach remote nodes through a TLS tunnel.

use std::borrow::Cow;
use std::net::SocketAddr;
use std::time::Duration;

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use zeroize::Zeroizing;

use crate::api::{MAX_COMPACT_RANGE, MAX_RANGE_BYTES};
use crate::server::RpcError;

/// Max compact block size at 2x the full reward zone (64 MiB). Each Armored Poseidon
/// transfer proof is at least 500 KB, so at most 128 fit, each under 2.3 KB
/// without its proof, plus header and coinbase.
const MAX_COMPACT_BLOCK_BYTES: usize = 128 * 2_300 + 4_096;

/// Max response: a full `chain_compact_blocks` range in hex plus JSON framing.
/// Also covers a `chain_blocks` page.
pub const MAX_RESPONSE_BYTES: usize =
    MAX_COMPACT_RANGE as usize * (2 * MAX_COMPACT_BLOCK_BYTES + 256) + (1 << 20);

const _: () = assert!(MAX_RESPONSE_BYTES > 2 * MAX_RANGE_BYTES + (1 << 20));

#[derive(Debug, thiserror::Error)]
pub enum ClientError {
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    #[error("timed out")]
    Timeout,
    #[error("malformed HTTP response")]
    Http,
    #[error("HTTP status {0}")]
    Status(u16),
    #[error("json: {0}")]
    Json(#[from] serde_json::Error),
    #[error(transparent)]
    Rpc(#[from] RpcError),
}

#[derive(Deserialize)]
struct Response<R> {
    result: Option<R>,
    error: Option<RpcError>,
}

#[derive(Clone)]
pub struct RpcClient {
    addr: SocketAddr,
    api_key: Option<Zeroizing<String>>,
    timeout: Duration,
}

impl core::fmt::Debug for RpcClient {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("RpcClient")
            .field("addr", &self.addr)
            .finish_non_exhaustive()
    }
}

impl RpcClient {
    /// Key is zeroized on drop.
    pub fn new(addr: SocketAddr, api_key: Option<String>) -> Self {
        Self {
            addr,
            api_key: api_key.map(Zeroizing::new),
            timeout: Duration::from_secs(120),
        }
    }

    pub fn with_api_key(mut self, key: Zeroizing<String>) -> Self {
        self.api_key = Some(key);
        self
    }

    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    pub async fn call<P: Serialize, R: DeserializeOwned>(
        &self,
        method: &str,
        params: &P,
    ) -> Result<R, ClientError> {
        tokio::time::timeout(self.timeout, self.call_inner(method, params))
            .await
            .map_err(|_| ClientError::Timeout)?
    }

    async fn call_inner<P: Serialize, R: DeserializeOwned>(
        &self,
        method: &str,
        params: &P,
    ) -> Result<R, ClientError> {
        let body = serde_json::to_vec(
            &json!({ "jsonrpc": "2.0", "method": method, "params": params, "id": 1 }),
        )?;
        let start = format!(
            "POST /rpc HTTP/1.1\r\nHost: {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n",
            self.addr,
            body.len()
        );
        // Sized up front so the key buffer never reallocates and leaves an
        // unzeroed copy behind.
        let key_len = self.api_key.as_ref().map_or(0, |k| k.len());
        let mut head = Zeroizing::new(String::with_capacity(start.len() + key_len + 32));
        head.push_str(&start);
        if let Some(k) = &self.api_key {
            head.push_str("Authorization: Bearer ");
            head.push_str(k);
            head.push_str("\r\n");
        }
        head.push_str("\r\n");
        let mut stream = TcpStream::connect(self.addr).await?;
        stream.write_all(head.as_bytes()).await?;
        stream.write_all(&body).await?;
        let mut raw = Vec::new();
        (&mut stream)
            .take(MAX_RESPONSE_BYTES as u64 + 1)
            .read_to_end(&mut raw)
            .await?;
        if raw.len() > MAX_RESPONSE_BYTES {
            return Err(ClientError::Http);
        }
        let (status, payload) = parse_response(&raw)?;
        decode_response(status, &payload)
    }
}

fn decode_response<R: DeserializeOwned>(status: u16, payload: &[u8]) -> Result<R, ClientError> {
    let r: Response<R> = serde_json::from_slice(payload).map_err(|e| {
        if status == 200 {
            e.into()
        } else {
            ClientError::Status(status)
        }
    })?;
    if let Some(err) = r.error {
        return Err(ClientError::Rpc(err));
    }
    if status != 200 {
        return Err(ClientError::Status(status));
    }
    match r.result {
        Some(v) => Ok(v),
        None => Ok(R::deserialize(serde_json::Value::Null)?),
    }
}

fn parse_response(raw: &[u8]) -> Result<(u16, Cow<'_, [u8]>), ClientError> {
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or(ClientError::Http)?;
    let head = std::str::from_utf8(&raw[..split]).map_err(|_| ClientError::Http)?;
    let body = &raw[split + 4..];
    let mut lines = head.split("\r\n");
    let status: u16 = lines
        .next()
        .and_then(|l| l.split(' ').nth(1))
        .and_then(|s| s.parse().ok())
        .ok_or(ClientError::Http)?;
    let mut length = None;
    let mut chunked = false;
    for line in lines {
        let (k, v) = line.split_once(':').ok_or(ClientError::Http)?;
        if k.eq_ignore_ascii_case("content-length") {
            length = Some(v.trim().parse::<usize>().map_err(|_| ClientError::Http)?);
        } else if k.eq_ignore_ascii_case("transfer-encoding")
            && v.trim().eq_ignore_ascii_case("chunked")
        {
            chunked = true;
        }
    }
    if chunked {
        return Ok((status, Cow::Owned(dechunk(body)?)));
    }
    match length {
        Some(n) if n <= body.len() => Ok((status, Cow::Borrowed(&body[..n]))),
        Some(_) => Err(ClientError::Http),
        None => Ok((status, Cow::Borrowed(body))),
    }
}

fn dechunk(mut body: &[u8]) -> Result<Vec<u8>, ClientError> {
    let mut out = Vec::new();
    loop {
        let eol = body
            .windows(2)
            .position(|w| w == b"\r\n")
            .ok_or(ClientError::Http)?;
        let size_str = std::str::from_utf8(&body[..eol]).map_err(|_| ClientError::Http)?;
        let size = usize::from_str_radix(size_str.split(';').next().unwrap_or("").trim(), 16)
            .map_err(|_| ClientError::Http)?;
        body = &body[eol + 2..];
        if size == 0 {
            return Ok(out);
        }
        let end = size
            .checked_add(2)
            .filter(|&end| end <= body.len() && &body[size..end] == b"\r\n")
            .ok_or(ClientError::Http)?;
        out.extend_from_slice(&body[..size]);
        body = &body[end..];
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parsed(r: &[u8]) -> Option<(u16, Vec<u8>)> {
        parse_response(r).ok().map(|(s, b)| (s, b.into_owned()))
    }

    #[test]
    fn parses_length_and_chunked_bodies() {
        let r = b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\n{}";
        assert_eq!(parsed(r), Some((200, b"{}".to_vec())));
        let r =
            b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n1\r\n{\r\n1\r\n}\r\n0\r\n\r\n";
        assert_eq!(parsed(r), Some((200, b"{}".to_vec())));
        assert!(parse_response(b"garbage").is_err());
        assert!(parse_response(b"HTTP/1.1 200 OK\r\ncontent-length: 9\r\n\r\n{}").is_err());
    }

    #[test]
    fn huge_chunk_size_is_rejected_without_overflow() {
        let r = b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\nffffffffffffffff\r\nx";
        assert!(parse_response(r).is_err());
        let r = b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n1\r\n{xx0\r\n\r\n";
        assert!(parse_response(r).is_err(), "chunk must end with CRLF");
    }

    #[test]
    fn responses_decode_into_the_typed_result() {
        let ok: Vec<u64> =
            decode_response(200, br#"{"jsonrpc":"2.0","result":[1,2],"id":1}"#).unwrap();
        assert_eq!(ok, vec![1, 2]);
        decode_response::<()>(200, br#"{"jsonrpc":"2.0","id":1}"#).unwrap();
        let opt: Option<u64> = decode_response(200, br#"{"result":null}"#).unwrap();
        assert_eq!(opt, None);
        let err = decode_response::<u64>(400, br#"{"error":{"code":-32602,"message":"bad"}}"#);
        assert!(matches!(err, Err(ClientError::Rpc(e)) if e.code == -32602));
        assert!(matches!(
            decode_response::<u64>(502, b"<html>"),
            Err(ClientError::Status(502))
        ));
        assert!(matches!(
            decode_response::<u64>(200, br#"{"result":"x"}"#),
            Err(ClientError::Json(_))
        ));
        assert!(matches!(
            decode_response::<u64>(500, br#"{"result":1}"#),
            Err(ClientError::Status(500))
        ));
    }

    #[test]
    fn response_cap_fits_a_full_compact_range() {
        let block_hex = 2 * MAX_COMPACT_BLOCK_BYTES;
        let entry = format!(
            r#"{{"height":18446744073709551615,"hash":"{}","block":""}},"#,
            "0".repeat(96)
        );
        assert!(MAX_COMPACT_RANGE as usize * (block_hex + entry.len()) + 64 < MAX_RESPONSE_BYTES);
        const { assert!(MAX_RESPONSE_BYTES < 160 << 20) };
    }
}
