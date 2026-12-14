//! Listener security policy.

use std::net::SocketAddr;

use crate::limit::Rates;
use crate::net::{Cidr, ForwardedHeader};

/// Max request body. A hex tx with a max-size proof is about 4.3 MB.
pub const MAX_BODY_BYTES: usize = 8 << 20;
/// Min API key length, in bytes.
pub const MIN_API_KEY_LEN: usize = 32;

#[derive(Clone)]
pub struct RpcConfig {
    pub bind: SocketAddr,
    pub api_key: Option<String>,
    /// Development only: no API key, loopback bind, no proxies.
    pub allow_unauthenticated_loopback: bool,
    /// Exact origins (`scheme://host[:port]`) allowed for browser access.
    pub cors_origins: Vec<String>,
    /// Immediate peers whose `forwarded_header` is honoured.
    pub trusted_proxies: Vec<Cidr>,
    pub forwarded_header: ForwardedHeader,
    /// Clients granted the higher trusted rate.
    pub trusted_clients: Vec<Cidr>,
    pub rates: Rates,
    /// Node serves plain HTTP; a non-loopback bind needs the operator to say
    /// TLS ends in front of it.
    pub tls_terminated_upstream: bool,
    /// Token holders can see operator-only detail, e.g. peer addresses.
    pub admin: bool,
    pub max_body_bytes: usize,
    pub method_timeout_secs: u64,
    /// Whole request head, and idle time between requests on a connection.
    pub header_timeout_secs: u64,
    pub body_timeout_secs: u64,
    pub max_connections: usize,
    /// Method calls running at once, including ones whose caller timed out.
    pub max_blocking_calls: usize,
}

impl core::fmt::Debug for RpcConfig {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("RpcConfig")
            .field("bind", &self.bind)
            .field("api_key", &self.api_key.as_ref().map(|_| "<redacted>"))
            .field(
                "allow_unauthenticated_loopback",
                &self.allow_unauthenticated_loopback,
            )
            .field("cors_origins", &self.cors_origins)
            .field("trusted_proxies", &self.trusted_proxies)
            .field("forwarded_header", &self.forwarded_header)
            .field("tls_terminated_upstream", &self.tls_terminated_upstream)
            .field("admin", &self.admin)
            .finish_non_exhaustive()
    }
}

impl RpcConfig {
    pub fn loopback(port: u16, api_key: Option<String>) -> Self {
        Self {
            bind: SocketAddr::from(([127, 0, 0, 1], port)),
            api_key,
            allow_unauthenticated_loopback: false,
            cors_origins: Vec::new(),
            trusted_proxies: Vec::new(),
            forwarded_header: ForwardedHeader::default(),
            trusted_clients: Vec::new(),
            rates: Rates::default(),
            tls_terminated_upstream: false,
            admin: false,
            max_body_bytes: MAX_BODY_BYTES,
            method_timeout_secs: 60,
            header_timeout_secs: 10,
            body_timeout_secs: 60,
            max_connections: 512,
            max_blocking_calls: 64,
        }
    }

    pub fn validate(&self) -> Result<Vec<String>, ConfigError> {
        let origins = self
            .cors_origins
            .iter()
            .map(|o| normalize_origin(o))
            .collect::<Result<Vec<_>, _>>()?;
        let loopback = self.bind.ip().is_loopback();
        match &self.api_key {
            None => {
                if !self.allow_unauthenticated_loopback {
                    return Err(ConfigError::ApiKeyRequired);
                }
                if !loopback {
                    return Err(ConfigError::UnauthenticatedRemote);
                }
                if !self.trusted_proxies.is_empty() {
                    return Err(ConfigError::UnauthenticatedProxy);
                }
            }
            Some(k)
                if k.len() < MIN_API_KEY_LEN
                    || k.chars().any(|c| c.is_whitespace() || c.is_control()) =>
            {
                return Err(ConfigError::WeakApiKey);
            }
            Some(_) => {}
        }
        if !loopback && !self.tls_terminated_upstream {
            return Err(ConfigError::PlaintextRemote);
        }
        // A trusted proxy picks which client address gets rate limited, so the
        // range must be the operator's own network; with a reachable bind, only the proxy.
        for c in &self.trusted_proxies {
            let (widest, single) = if c.is_ipv4() { (8, 32) } else { (32, 128) };
            if c.prefix() < widest {
                return Err(ConfigError::WideProxyRange);
            }
            if !loopback && c.prefix() < single {
                return Err(ConfigError::RemoteProxyRange);
            }
        }
        if self.max_body_bytes == 0 || self.max_body_bytes > 64 << 20 {
            return Err(ConfigError::BodyLimit);
        }
        if self.header_timeout_secs == 0
            || self.body_timeout_secs == 0
            || self.max_connections == 0
            || self.max_blocking_calls == 0
        {
            return Err(ConfigError::Limits);
        }
        Ok(origins)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ConfigError {
    #[error(
        "an RPC API key is required (development-only unauthenticated loopback must be enabled explicitly)"
    )]
    ApiKeyRequired,
    #[error("unauthenticated RPC requires a loopback bind")]
    UnauthenticatedRemote,
    #[error("unauthenticated RPC cannot trust proxies")]
    UnauthenticatedProxy,
    #[error("trusted proxy ranges may be no wider than /8 (IPv4) or /32 (IPv6)")]
    WideProxyRange,
    #[error("with a non-loopback RPC bind, each trusted proxy must be a single address")]
    RemoteProxyRange,
    #[error("API key must be at least {MIN_API_KEY_LEN} characters without whitespace")]
    WeakApiKey,
    #[error("refusing to expose RPC on a non-loopback address without upstream TLS")]
    PlaintextRemote,
    #[error("invalid CORS origin {0:?}")]
    Origin(String),
    #[error("request body limit must be between 1 byte and 64 MiB")]
    BodyLimit,
    #[error("RPC timeouts, connection and call limits must be at least 1")]
    Limits,
}

/// Normalizes an exact origin: lowercase scheme and host, default port
/// removed, no path, query, user info or wildcard.
pub fn normalize_origin(raw: &str) -> Result<String, ConfigError> {
    let bad = || ConfigError::Origin(raw.to_string());
    let s = raw.trim().to_ascii_lowercase();
    let (scheme, rest) = s.split_once("://").ok_or_else(bad)?;
    let default_port = match scheme {
        "http" => "80",
        "https" => "443",
        _ => return Err(bad()),
    };
    if rest.is_empty() || rest.contains(['/', '?', '#', '@', '*', ' ']) {
        return Err(bad());
    }
    let (host, port) = if let Some(v6) = rest.strip_prefix('[') {
        let (h, tail) = v6.split_once(']').ok_or_else(bad)?;
        h.parse::<std::net::Ipv6Addr>().map_err(|_| bad())?;
        (format!("[{h}]"), tail.strip_prefix(':'))
    } else {
        match rest.rsplit_once(':') {
            Some((h, p)) => (h.to_string(), Some(p)),
            None => (rest.to_string(), None),
        }
    };
    if !host.starts_with('[') && !valid_hostname(&host) {
        return Err(bad());
    }
    match port {
        Some(p) if p.parse::<u16>().map_or(true, |n| n == 0) => Err(bad()),
        Some(p) if p == default_port => Ok(format!("{scheme}://{host}")),
        Some(p) => Ok(format!("{scheme}://{host}:{p}")),
        None => Ok(format!("{scheme}://{host}")),
    }
}

fn valid_hostname(h: &str) -> bool {
    !h.is_empty()
        && h.len() <= 253
        && h.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn origins() {
        assert_eq!(
            normalize_origin("HTTPS://Wallet.Example:443"),
            Ok("https://wallet.example".into())
        );
        assert_eq!(
            normalize_origin("http://127.0.0.1:8080"),
            Ok("http://127.0.0.1:8080".into())
        );
        assert_eq!(
            normalize_origin("http://[::1]:3000"),
            Ok("http://[::1]:3000".into())
        );
        for bad in [
            "*",
            "https://*.x.com",
            "https://x.com/path",
            "ftp://x.com",
            "https://u@x.com",
            "https://x.com:0",
            "https://-x.com",
        ] {
            assert!(normalize_origin(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn policy() {
        let key = Some("k".repeat(40));
        assert_eq!(
            RpcConfig::loopback(1, None).validate(),
            Err(ConfigError::ApiKeyRequired)
        );
        let mut c = RpcConfig::loopback(1, None);
        c.allow_unauthenticated_loopback = true;
        assert!(c.validate().is_ok());
        c.bind = "0.0.0.0:1".parse().unwrap_or(c.bind);
        assert_eq!(c.validate(), Err(ConfigError::UnauthenticatedRemote));
        assert_eq!(
            RpcConfig::loopback(1, Some("short".into())).validate(),
            Err(ConfigError::WeakApiKey)
        );
        let mut c = RpcConfig::loopback(1, key);
        c.bind = "0.0.0.0:1".parse().unwrap_or(c.bind);
        assert_eq!(c.validate(), Err(ConfigError::PlaintextRemote));
        c.tls_terminated_upstream = true;
        assert!(c.validate().is_ok());
        assert!(!format!("{c:?}").contains("kkkk"));
        c.max_blocking_calls = 0;
        assert_eq!(c.validate(), Err(ConfigError::Limits));
    }

    #[test]
    fn trusted_proxy_ranges_are_bounded() {
        let cidr = |s: &str| Cidr::parse(s).unwrap_or_else(|| panic!("{s}"));
        let mut c = RpcConfig::loopback(1, Some("k".repeat(40)));
        for ok in [
            "127.0.0.1/32",
            "10.0.0.0/8",
            "2001:db8::/32",
            "::ffff:10.0.0.0/104",
        ] {
            c.trusted_proxies = vec![cidr(ok)];
            assert!(c.validate().is_ok(), "{ok}");
        }
        for wide in [
            "0.0.0.0/0",
            "10.0.0.0/7",
            "::/0",
            "2000::/3",
            "::ffff:0.0.0.0/96",
        ] {
            c.trusted_proxies = vec![cidr(wide)];
            assert_eq!(c.validate(), Err(ConfigError::WideProxyRange), "{wide}");
        }
        // Reachable from the network: only the proxy itself is trusted.
        c.bind = "0.0.0.0:1".parse().unwrap_or(c.bind);
        c.tls_terminated_upstream = true;
        c.trusted_proxies = vec![cidr("172.18.0.2/32")];
        assert!(c.validate().is_ok());
        c.trusted_proxies = vec![cidr("172.18.0.0/16")];
        assert_eq!(c.validate(), Err(ConfigError::RemoteProxyRange));
    }
}
