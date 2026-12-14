//! Peer addresses (IP, Tor onion, I2P) and the persistent address book.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::path::Path;

use mozaga_primitives::{CodecError, Reader};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum PeerAddr {
    Ip(SocketAddr),
    /// `<56 base32 chars>.onion`, reached through SOCKS5.
    Onion(String, u16),
    /// `<52 base32 chars>.b32.i2p`, reached through an I2P SOCKS5 proxy.
    I2p(String, u16),
}

const MAX_HOST: usize = 80;

fn valid_onion(h: &str) -> bool {
    h.strip_suffix(".onion").is_some_and(|b| {
        b.len() == 56
            && b.bytes()
                .all(|c| c.is_ascii_lowercase() || (b'2'..=b'7').contains(&c))
    })
}

fn valid_i2p(h: &str) -> bool {
    h.strip_suffix(".b32.i2p").is_some_and(|b| {
        b.len() == 52
            && b.bytes()
                .all(|c| c.is_ascii_lowercase() || (b'2'..=b'7').contains(&c))
    })
}

impl PeerAddr {
    pub fn parse(s: &str) -> Option<Self> {
        let s = s.trim();
        if let Ok(a) = s.parse::<SocketAddr>() {
            return Some(Self::Ip(a));
        }
        let (host, port) = s.rsplit_once(':')?;
        let port: u16 = port.parse().ok().filter(|p| *p != 0)?;
        let host = host.to_ascii_lowercase();
        if valid_onion(&host) {
            Some(Self::Onion(host, port))
        } else if valid_i2p(&host) {
            Some(Self::I2p(host, port))
        } else {
            None
        }
    }

    pub fn port(&self) -> u16 {
        match self {
            Self::Ip(a) => a.port(),
            Self::Onion(_, p) | Self::I2p(_, p) => *p,
        }
    }

    pub fn ip(&self) -> Option<IpAddr> {
        match self {
            Self::Ip(a) => Some(a.ip()),
            _ => None,
        }
    }

    /// Worth gossiping: a global IP or an overlay address.
    pub fn is_routable(&self) -> bool {
        match self {
            Self::Ip(a) => is_global(a.ip()) && a.port() != 0,
            _ => true,
        }
    }

    /// Network group, to cap how many peers share an origin.
    pub fn group(&self) -> Vec<u8> {
        match self {
            Self::Ip(a) => ip_group(a.ip()),
            Self::Onion(h, _) => [b"onion:".as_slice(), h.as_bytes()].concat(),
            Self::I2p(h, _) => [b"i2p:".as_slice(), h.as_bytes()].concat(),
        }
    }

    pub fn encode_into(&self, out: &mut Vec<u8>) {
        match self {
            Self::Ip(SocketAddr::V4(a)) => {
                out.push(4);
                out.extend_from_slice(&a.ip().octets());
                out.extend_from_slice(&a.port().to_le_bytes());
            }
            Self::Ip(SocketAddr::V6(a)) => {
                out.push(6);
                out.extend_from_slice(&a.ip().octets());
                out.extend_from_slice(&a.port().to_le_bytes());
            }
            Self::Onion(h, p) | Self::I2p(h, p) => {
                out.push(if matches!(self, Self::Onion(..)) {
                    0x0E
                } else {
                    0x12
                });
                out.push(h.len() as u8);
                out.extend_from_slice(h.as_bytes());
                out.extend_from_slice(&p.to_le_bytes());
            }
        }
    }

    pub fn decode_from(r: &mut Reader<'_>) -> Result<Self, CodecError> {
        match r.u8()? {
            4 => {
                let ip: [u8; 4] = r.array()?;
                Ok(Self::Ip(SocketAddr::from((ip, r.u16()?))))
            }
            6 => {
                let ip: [u8; 16] = r.array()?;
                Ok(Self::Ip(SocketAddr::from((ip, r.u16()?))))
            }
            t @ (0x0E | 0x12) => {
                let n = r.u8()? as usize;
                if n > MAX_HOST {
                    return Err(CodecError::TooLong("host"));
                }
                let h = std::str::from_utf8(r.take(n)?)
                    .map_err(|_| CodecError::Invalid("host"))?
                    .to_string();
                let p = r.u16()?;
                let ok = if t == 0x0E {
                    valid_onion(&h)
                } else {
                    valid_i2p(&h)
                };
                if !ok || p == 0 {
                    return Err(CodecError::Invalid("overlay address"));
                }
                Ok(if t == 0x0E {
                    Self::Onion(h, p)
                } else {
                    Self::I2p(h, p)
                })
            }
            _ => Err(CodecError::Invalid("address type")),
        }
    }
}

impl core::fmt::Display for PeerAddr {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Ip(a) => write!(f, "{a}"),
            Self::Onion(h, p) | Self::I2p(h, p) => write!(f, "{h}:{p}"),
        }
    }
}

/// /16 for IPv4, /32 for IPv6 (IPv4-mapped addresses group as IPv4).
pub fn ip_group(ip: IpAddr) -> Vec<u8> {
    match ip {
        IpAddr::V4(v) => vec![4, v.octets()[0], v.octets()[1]],
        IpAddr::V6(v) => match v.to_ipv4_mapped() {
            Some(v4) => vec![4, v4.octets()[0], v4.octets()[1]],
            None => [&[6u8][..], &v.octets()[..4]].concat(),
        },
    }
}

fn is_global(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v) => {
            let o = v.octets();
            !(v.is_private()
                || v.is_loopback()
                || v.is_link_local()
                || v.is_broadcast()
                || v.is_documentation()
                || v.is_unspecified()
                || o[0] == 0
                || (o[0] == 100 && (o[1] & 0xC0) == 64)
                || o[0] >= 240)
        }
        IpAddr::V6(v) => {
            if let Some(v4) = v.to_ipv4_mapped() {
                return is_global(IpAddr::V4(v4));
            }
            let s = v.segments();
            !(v.is_loopback()
                || v.is_unspecified()
                || (s[0] & 0xfe00) == 0xfc00
                || (s[0] & 0xffc0) == 0xfe80
                || s[0] == 0x2001 && s[1] == 0x0db8)
        }
    }
}

/// Connection kind an address was learned on. Only gossiped back on the same
/// kind, so a peer can't plant it on one side to link our two identities.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Via {
    Clearnet,
    Overlay,
}

impl Via {
    pub const BOTH: [Via; 2] = [Via::Clearnet, Via::Overlay];

    /// For addresses saved before `heard` was recorded.
    fn of(addr: &PeerAddr) -> Self {
        if addr.ip().is_some() {
            Self::Clearnet
        } else {
            Self::Overlay
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AddrEntry {
    pub addr: PeerAddr,
    pub last_seen: u64,
    pub last_success: u64,
    pub failures: u32,
    /// Last heard on clearnet and on overlay (0: never). Kept apart so one
    /// network's gossip can't reorder the other's replies.
    #[serde(default)]
    pub heard: [u64; 2],
}

impl AddrEntry {
    fn heard(&self, via: Via) -> u64 {
        self.heard[via as usize]
    }
}

/// Known addresses, capped per network group so one operator can't fill it.
#[derive(Debug, Default)]
pub struct AddrBook {
    entries: HashMap<PeerAddr, AddrEntry>,
    max_entries: usize,
    max_per_group: usize,
}

impl AddrBook {
    pub fn new(max_entries: usize, max_per_group: usize) -> Self {
        Self {
            entries: HashMap::new(),
            max_entries,
            max_per_group,
        }
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Adds `addr`, learned on a `via` connection. True if new.
    pub fn add(&mut self, addr: PeerAddr, now: u64, via: Via) -> bool {
        if let Some(e) = self.entries.get_mut(&addr) {
            e.last_seen = e.last_seen.max(now);
            let h = &mut e.heard[via as usize];
            *h = (*h).max(now);
            return false;
        }
        let group = addr.group();
        if self.entries.keys().filter(|a| a.group() == group).count() >= self.max_per_group {
            return false;
        }
        if self.entries.len() >= self.max_entries && !self.evict_untried() {
            return false;
        }
        let mut heard = [0; 2];
        heard[via as usize] = now;
        self.entries.insert(
            addr.clone(),
            AddrEntry {
                addr,
                last_seen: now,
                last_success: 0,
                failures: 0,
                heard,
            },
        );
        true
    }

    /// Drops the worst never-connected or failing address. Ones that worked
    /// are never evicted, so a gossip flood can't push them out.
    fn evict_untried(&mut self) -> bool {
        let worst = self
            .entries
            .values()
            .filter(|e| e.last_success == 0 || e.failures >= 10)
            .max_by_key(|e| (e.failures, u64::MAX - e.last_seen))
            .map(|e| e.addr.clone());
        worst.is_some_and(|w| self.entries.remove(&w).is_some())
    }

    pub fn mark_success(&mut self, addr: &PeerAddr, now: u64) {
        if let Some(e) = self.entries.get_mut(addr) {
            e.last_success = now;
            e.last_seen = now;
            e.failures = 0;
        }
    }

    pub fn mark_failure(&mut self, addr: &PeerAddr) {
        let drop = match self.entries.get_mut(addr) {
            Some(e) => {
                e.failures += 1;
                e.failures >= 10 && e.last_success == 0
            }
            None => false,
        };
        if drop {
            self.entries.remove(addr);
        }
    }

    /// Dial candidates, best first, skipping `exclude`.
    pub fn candidates(&self, exclude: &dyn Fn(&PeerAddr) -> bool, limit: usize) -> Vec<PeerAddr> {
        let mut v: Vec<&AddrEntry> = self
            .entries
            .values()
            .filter(|e| !exclude(&e.addr))
            .collect();
        v.sort_by_key(|e| {
            (
                e.failures,
                std::cmp::Reverse(e.last_success),
                std::cmp::Reverse(e.last_seen),
            )
        });
        v.into_iter().take(limit).map(|e| e.addr.clone()).collect()
    }

    /// For `Peers` replies on `via`: routable addresses recently heard on `via`.
    pub fn sample(&self, limit: usize, now: u64, via: Via) -> Vec<PeerAddr> {
        let mut v: Vec<&AddrEntry> = self
            .entries
            .values()
            .filter(|e| {
                e.addr.is_routable()
                    && e.heard(via) > 0
                    && now.saturating_sub(e.heard(via)) < 7 * 86_400
            })
            .collect();
        v.sort_by_key(|e| std::cmp::Reverse(e.heard(via)));
        v.into_iter().take(limit).map(|e| e.addr.clone()).collect()
    }

    pub fn save(&self, path: &Path) -> std::io::Result<()> {
        let list: Vec<&AddrEntry> = self.entries.values().collect();
        let tmp = path.with_extension("tmp");
        std::fs::write(
            &tmp,
            serde_json::to_vec(&list).map_err(std::io::Error::other)?,
        )?;
        std::fs::rename(tmp, path)
    }

    pub fn load(path: &Path, max_entries: usize, max_per_group: usize) -> Self {
        let mut book = Self::new(max_entries, max_per_group);
        if let Ok(bytes) = std::fs::read(path)
            && let Ok(list) = serde_json::from_slice::<Vec<AddrEntry>>(&bytes)
        {
            for mut e in list.into_iter().take(max_entries) {
                if e.heard == [0; 2] {
                    e.heard[Via::of(&e.addr) as usize] = e.last_seen;
                }
                if book.add(e.addr.clone(), e.last_seen, Via::of(&e.addr))
                    && let Some(slot) = book.entries.get_mut(&e.addr)
                {
                    *slot = e;
                }
            }
        }
        book
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_and_encode() {
        let onion = format!("{}.onion:18080", "a".repeat(56));
        for s in ["1.2.3.4:5", "[2001:db8::1]:9", onion.as_str()] {
            let a = PeerAddr::parse(s);
            assert!(a.is_some(), "{s}");
            let a = a.unwrap_or(PeerAddr::Ip(SocketAddr::from(([0, 0, 0, 0], 1))));
            let mut buf = Vec::new();
            a.encode_into(&mut buf);
            let mut r = Reader::new(&buf);
            assert_eq!(PeerAddr::decode_from(&mut r).ok(), Some(a));
        }
        assert!(PeerAddr::parse("example.com:5").is_none());
        assert!(PeerAddr::parse(&format!("{}.onion:0", "a".repeat(56))).is_none());
        assert!(!PeerAddr::parse("10.0.0.1:5").is_some_and(|a| a.is_routable()));
        assert!(PeerAddr::parse("8.8.8.8:5").is_some_and(|a| a.is_routable()));
    }

    #[test]
    fn book_limits_groups_and_evicts() {
        let mut b = AddrBook::new(4, 2);
        for i in 1..=3u8 {
            b.add(
                PeerAddr::Ip(SocketAddr::from(([9, 9, i, 1], 1))),
                10,
                Via::Clearnet,
            );
        }
        assert_eq!(b.len(), 2);
        for i in 1..=4u8 {
            b.add(
                PeerAddr::Ip(SocketAddr::from(([i, 1, 1, 1], 1))),
                10,
                Via::Clearnet,
            );
        }
        assert_eq!(b.len(), 4);
        let a = PeerAddr::Ip(SocketAddr::from(([1, 1, 1, 1], 1)));
        for _ in 0..10 {
            b.mark_failure(&a);
        }
        assert!(b.candidates(&|_| false, 10).iter().all(|x| x != &a));
    }

    #[test]
    fn gossip_flood_cannot_evict_tried_addresses() {
        let mut b = AddrBook::new(4, 4);
        let good: Vec<PeerAddr> = (1..=4u8)
            .map(|i| PeerAddr::Ip(SocketAddr::from(([i, 2, 2, 2], 1))))
            .collect();
        for a in &good {
            b.add(a.clone(), 10, Via::Clearnet);
            b.mark_success(a, 10);
        }
        for i in 0..200u8 {
            assert!(!b.add(
                PeerAddr::Ip(SocketAddr::from(([50, i, 1, 1], 1))),
                20,
                Via::Clearnet
            ));
        }
        assert!(good.iter().all(|a| b.entries.contains_key(a)));
    }

    #[test]
    fn full_group_does_not_cost_an_eviction() {
        let mut b = AddrBook::new(2, 1);
        let a = PeerAddr::Ip(SocketAddr::from(([7, 7, 1, 1], 1)));
        b.add(a.clone(), 10, Via::Clearnet);
        b.add(
            PeerAddr::Ip(SocketAddr::from(([8, 8, 1, 1], 1))),
            10,
            Via::Clearnet,
        );
        assert!(!b.add(
            PeerAddr::Ip(SocketAddr::from(([7, 7, 2, 2], 1))),
            20,
            Via::Clearnet
        ));
        assert!(b.entries.contains_key(&a));
        assert_eq!(b.len(), 2);
    }

    #[test]
    fn samples_only_show_addresses_heard_on_the_same_kind_of_connection() {
        let mut b = AddrBook::new(16, 4);
        let planted = PeerAddr::Ip(SocketAddr::from(([8, 1, 1, 1], 1)));
        let clear = PeerAddr::Ip(SocketAddr::from(([8, 2, 2, 2], 1)));
        let seed = PeerAddr::Ip(SocketAddr::from(([8, 3, 3, 3], 1)));
        b.add(planted.clone(), 10, Via::Overlay);
        b.add(clear.clone(), 20, Via::Clearnet);
        for via in Via::BOTH {
            b.add(seed.clone(), 5, via);
        }
        assert_eq!(
            b.sample(10, 30, Via::Clearnet),
            vec![clear.clone(), seed.clone()]
        );
        assert_eq!(b.sample(10, 30, Via::Overlay), vec![planted, seed.clone()]);
        // Hearing it over the overlay doesn't move it up in clearnet replies.
        b.add(seed.clone(), 25, Via::Overlay);
        assert_eq!(b.sample(10, 30, Via::Clearnet), vec![clear, seed]);
    }

    #[test]
    fn saved_books_without_provenance_classify_by_address_type() {
        let dir = std::env::temp_dir().join(format!("mozaga-addr-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("dir");
        let path = dir.join("peers.json");
        let ip = PeerAddr::Ip(SocketAddr::from(([8, 4, 4, 4], 1)));
        let onion = PeerAddr::Onion(format!("{}.onion", "b".repeat(56)), 1);
        let legacy = serde_json::json!([
            {"addr": ip, "last_seen": 10, "last_success": 0, "failures": 0},
            {"addr": onion, "last_seen": 10, "last_success": 0, "failures": 0},
        ]);
        std::fs::write(&path, legacy.to_string()).expect("write");
        let b = AddrBook::load(&path, 16, 4);
        assert_eq!(b.sample(10, 20, Via::Clearnet), vec![ip]);
        assert_eq!(b.sample(10, 20, Via::Overlay), vec![onion]);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
