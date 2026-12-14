//! CIDR matching and client-IP resolution behind trusted proxies.

use std::net::IpAddr;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cidr {
    addr: IpAddr,
    prefix: u8,
}

impl Cidr {
    /// Parses `ip` or `ip/prefix`. The address must be the network address.
    pub fn parse(s: &str) -> Option<Self> {
        let (ip, prefix) = match s.trim().split_once('/') {
            Some((ip, p)) => (ip.parse::<IpAddr>().ok()?, p.parse::<u8>().ok()?),
            None => {
                let ip: IpAddr = s.trim().parse().ok()?;
                (ip, if ip.is_ipv4() { 32 } else { 128 })
            }
        };
        let max = if ip.is_ipv4() { 32 } else { 128 };
        if prefix > max {
            return None;
        }
        let (ip, prefix) = match (ip, canonical(ip)) {
            (IpAddr::V6(_), v4 @ IpAddr::V4(_)) => (v4, prefix.checked_sub(96)?),
            _ => (ip, prefix),
        };
        (mask(ip, prefix) == bits(ip)).then_some(Self { addr: ip, prefix })
    }

    /// Prefix length; an IPv4-mapped range counts as IPv4.
    pub fn prefix(&self) -> u8 {
        self.prefix
    }

    pub fn is_ipv4(&self) -> bool {
        self.addr.is_ipv4()
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        let ip = canonical(ip);
        ip.is_ipv4() == self.addr.is_ipv4() && mask(ip, self.prefix) == mask(self.addr, self.prefix)
    }
}

fn canonical(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(ip, IpAddr::V4),
        v4 => v4,
    }
}

fn bits(ip: IpAddr) -> u128 {
    match ip {
        IpAddr::V4(v) => u128::from(u32::from(v)),
        IpAddr::V6(v) => u128::from(v),
    }
}

fn mask(ip: IpAddr, prefix: u8) -> u128 {
    let width = if ip.is_ipv4() { 32 } else { 128 };
    let b = bits(ip);
    if prefix == 0 {
        0
    } else {
        b & (u128::MAX << (width - u32::from(prefix))) & (u128::MAX >> (128 - width))
    }
}

pub fn contains_any(nets: &[Cidr], ip: IpAddr) -> bool {
    nets.iter().any(|n| n.contains(ip))
}

/// `1.2.3.4`, `1.2.3.4:5`, `[::1]`, `[::1]:5` or `::1`.
pub fn parse_ip_with_port(v: &str) -> Option<IpAddr> {
    let v = v.trim();
    if let Ok(ip) = v.parse() {
        return Some(ip);
    }
    if let Some(rest) = v.strip_prefix('[') {
        let (host, tail) = rest.split_once(']')?;
        if !(tail.is_empty()
            || tail
                .strip_prefix(':')
                .is_some_and(|p| p.parse::<u16>().is_ok()))
        {
            return None;
        }
        return host.parse().ok();
    }
    let (host, port) = v.rsplit_once(':')?;
    port.parse::<u16>().ok()?;
    host.parse::<std::net::Ipv4Addr>().ok().map(IpAddr::V4)
}

/// RFC 7239 `Forwarded` `for=` values. `None` if any element is malformed.
fn parse_forwarded(values: &[&str]) -> Option<Vec<IpAddr>> {
    let mut out = Vec::new();
    for element in values.iter().flat_map(|v| v.split(',')) {
        let mut found = None;
        for param in element.split(';') {
            let Some((name, value)) = param.split_once('=') else {
                continue;
            };
            if !name.trim().eq_ignore_ascii_case("for") {
                continue;
            }
            if found.is_some() {
                return None;
            }
            let value = value.trim();
            let value = match value.strip_prefix('"') {
                Some(q) => q.strip_suffix('"')?,
                None => value,
            };
            found = Some(parse_ip_with_port(value)?);
        }
        out.push(found?);
    }
    (!out.is_empty()).then_some(out)
}

fn parse_xff(values: &[&str]) -> Option<Vec<IpAddr>> {
    let out: Option<Vec<IpAddr>> = values
        .iter()
        .flat_map(|v| v.split(','))
        .map(parse_ip_with_port)
        .collect();
    out.filter(|v| !v.is_empty())
}

/// The one forwarding header trusted proxies set. The other is ignored, so a
/// proxy that passes it through can't be bypassed.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum ForwardedHeader {
    #[default]
    XForwardedFor,
    Forwarded,
}

impl ForwardedHeader {
    pub fn name(self) -> &'static str {
        match self {
            Self::XForwardedFor => "x-forwarded-for",
            Self::Forwarded => "forwarded",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "x-forwarded-for" => Some(Self::XForwardedFor),
            "forwarded" => Some(Self::Forwarded),
            _ => None,
        }
    }
}

/// Client address for rate limiting. The forwarding header counts only if the
/// direct peer is a trusted proxy; picks the rightmost non-proxy hop.
/// `None`: a trusted proxy sent an unparseable header.
pub fn client_ip(
    remote: IpAddr,
    header: ForwardedHeader,
    values: &[&str],
    trusted_proxies: &[Cidr],
) -> Option<IpAddr> {
    if !contains_any(trusted_proxies, remote) || values.is_empty() {
        return Some(remote);
    }
    let mut chain = match header {
        ForwardedHeader::XForwardedFor => parse_xff(values),
        ForwardedHeader::Forwarded => parse_forwarded(values),
    }?;
    chain.push(remote);
    chain
        .iter()
        .rev()
        .find(|ip| !contains_any(trusted_proxies, **ip))
        .or(chain.first())
        .copied()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap_or(IpAddr::from([0, 0, 0, 0]))
    }

    #[test]
    fn cidr_parsing_and_matching() {
        let n = Cidr::parse("10.0.0.0/8");
        assert!(n.is_some_and(|n| n.contains(ip("10.9.8.7")) && !n.contains(ip("11.0.0.1"))));
        assert!(Cidr::parse("10.0.0.1/8").is_none());
        assert!(Cidr::parse("10.0.0.0/33").is_none());
        assert!(Cidr::parse("::ffff:10.0.0.1").is_some());
        assert!(Cidr::parse("10.0.0.0/8").is_some_and(|n| n.contains(ip("::ffff:10.1.2.3"))));
        assert!(
            Cidr::parse("fd00::/8")
                .is_some_and(|n| n.contains(ip("fd12::1")) && !n.contains(ip("fe80::1")))
        );
        assert!(
            Cidr::parse("0.0.0.0/0")
                .is_some_and(|n| n.contains(ip("8.8.8.8")) && !n.contains(ip("::1")))
        );
    }

    #[test]
    fn forwarding_only_from_trusted_proxies() {
        let proxies = vec![Cidr::parse("10.0.0.0/8").unwrap_or(Cidr {
            addr: ip("0.0.0.0"),
            prefix: 32,
        })];
        let xff = ForwardedHeader::XForwardedFor;
        let fwd = ForwardedHeader::Forwarded;
        assert_eq!(
            client_ip(ip("8.8.8.8"), xff, &["1.1.1.1"], &proxies),
            Some(ip("8.8.8.8"))
        );
        assert_eq!(
            client_ip(ip("10.0.0.2"), xff, &["9.9.9.9, 10.0.0.5"], &proxies),
            Some(ip("9.9.9.9"))
        );
        assert_eq!(
            client_ip(
                ip("10.0.0.2"),
                fwd,
                &["for=\"[2001:db8::1]:4711\";proto=https"],
                &proxies
            ),
            Some(ip("2001:db8::1"))
        );
        assert_eq!(
            client_ip(ip("10.0.0.2"), fwd, &["for=1.2.3.4;for=5.6.7.8"], &proxies),
            None
        );
        assert_eq!(client_ip(ip("10.0.0.2"), xff, &["garbage"], &proxies), None);
        assert_eq!(
            client_ip(ip("10.0.0.2"), xff, &[], &proxies),
            Some(ip("10.0.0.2"))
        );
        assert_eq!(
            client_ip(ip("10.0.0.2"), xff, &["10.0.0.9"], &proxies),
            Some(ip("10.0.0.9"))
        );
        assert_eq!(ForwardedHeader::parse("Forwarded"), Some(fwd));
        assert_eq!(ForwardedHeader::parse("x-real-ip"), None);
        assert_eq!(parse_ip_with_port("[::1]:80"), Some(ip("::1")));
        assert_eq!(parse_ip_with_port("1.2.3.4:80"), Some(ip("1.2.3.4")));
        assert_eq!(parse_ip_with_port("[::1]x"), None);
    }
}
