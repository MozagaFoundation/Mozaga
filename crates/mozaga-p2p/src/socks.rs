//! Minimal SOCKS5 CONNECT client (RFC 1928/1929) for Tor and I2P.
//!
//! With `isolate`, random user/password creds make Tor (`IsolateSOCKSAuth`, on
//! by default) use one circuit per peer. Hostnames go to the proxy; nothing is
//! resolved locally.

use std::net::SocketAddr;

use mozaga_crypto::rng::random_array;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use crate::P2pError;
use crate::addr::PeerAddr;

pub async fn connect(
    proxy: SocketAddr,
    target: &PeerAddr,
    isolate: bool,
) -> Result<TcpStream, P2pError> {
    let mut s = TcpStream::connect(proxy).await.map_err(P2pError::io)?;
    let _ = s.set_nodelay(true);
    let greeting: &[u8] = if isolate {
        &[5, 2, 0x00, 0x02]
    } else {
        &[5, 1, 0x00]
    };
    s.write_all(greeting).await.map_err(P2pError::io)?;
    let mut sel = [0u8; 2];
    s.read_exact(&mut sel).await.map_err(P2pError::io)?;
    match sel {
        [5, 0x00] => {}
        [5, 0x02] if isolate => {
            let user = hex::encode(random_array::<16>().map_err(P2pError::crypto)?);
            let pass = hex::encode(random_array::<16>().map_err(P2pError::crypto)?);
            let mut auth = vec![1, user.len() as u8];
            auth.extend_from_slice(user.as_bytes());
            auth.push(pass.len() as u8);
            auth.extend_from_slice(pass.as_bytes());
            s.write_all(&auth).await.map_err(P2pError::io)?;
            let mut rep = [0u8; 2];
            s.read_exact(&mut rep).await.map_err(P2pError::io)?;
            if rep[1] != 0 {
                return Err(P2pError::Proxy("authentication rejected"));
            }
        }
        _ => return Err(P2pError::Proxy("no acceptable authentication method")),
    }

    let mut req = vec![5, 1, 0];
    match target {
        PeerAddr::Ip(SocketAddr::V4(a)) => {
            req.push(1);
            req.extend_from_slice(&a.ip().octets());
        }
        PeerAddr::Ip(SocketAddr::V6(a)) => {
            req.push(4);
            req.extend_from_slice(&a.ip().octets());
        }
        PeerAddr::Onion(h, _) | PeerAddr::I2p(h, _) => {
            req.push(3);
            req.push(h.len() as u8);
            req.extend_from_slice(h.as_bytes());
        }
    }
    req.extend_from_slice(&target.port().to_be_bytes());
    s.write_all(&req).await.map_err(P2pError::io)?;

    let mut head = [0u8; 4];
    s.read_exact(&mut head).await.map_err(P2pError::io)?;
    if head[0] != 5 {
        return Err(P2pError::Proxy("bad reply version"));
    }
    if head[1] != 0 {
        return Err(P2pError::Proxy(match head[1] {
            1 => "general failure",
            2 => "connection not allowed",
            3 => "network unreachable",
            4 => "host unreachable",
            5 => "connection refused",
            6 => "TTL expired",
            _ => "request failed",
        }));
    }
    let skip = match head[3] {
        1 => 4,
        4 => 16,
        3 => s.read_u8().await.map_err(P2pError::io)? as usize,
        _ => return Err(P2pError::Proxy("bad bound address type")),
    };
    let mut rest = vec![0u8; skip + 2];
    s.read_exact(&mut rest).await.map_err(P2pError::io)?;
    Ok(s)
}
