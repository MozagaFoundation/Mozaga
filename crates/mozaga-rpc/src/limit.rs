//! Token-bucket rate limits: one per client IP (bounded, LRU evicted), one
//! shared by clients a trusted proxy couldn't identify, one for unauthenticated
//! requests, and one global for authenticated requests.

use std::collections::{BTreeMap, HashMap};
use std::net::IpAddr;
use std::time::Instant;

use parking_lot::Mutex;

#[derive(Debug, Clone, Copy)]
struct Bucket {
    tokens: f64,
    last: Instant,
}

impl Bucket {
    fn new(burst: f64, now: Instant) -> Self {
        Self {
            tokens: burst,
            last: now,
        }
    }

    fn take(&mut self, rate: f64, burst: f64, now: Instant) -> bool {
        let elapsed = now.saturating_duration_since(self.last).as_secs_f64();
        self.tokens = (self.tokens + elapsed * rate).min(burst);
        self.last = now;
        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            true
        } else {
            false
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct Rates {
    pub per_ip: f64,
    pub trusted: f64,
    /// Shared by all authenticated requests.
    pub global: f64,
    /// Shared by requests without valid credentials (preflights, rejections).
    pub unauthenticated: f64,
    /// Shared by clients behind a trusted proxy with a malformed forwarding header.
    pub unidentified: f64,
    pub max_clients: usize,
}

impl Default for Rates {
    fn default() -> Self {
        Self {
            per_ip: 100.0,
            trusted: 500.0,
            global: 10_000.0,
            unauthenticated: 200.0,
            unidentified: 20.0,
            max_clients: 100_000,
        }
    }
}

/// Bucket key for a client. An IPv6 host often owns a whole /64, so the /64
/// shares a bucket; IPv4-mapped addresses count as IPv4.
fn client_key(ip: IpAddr) -> IpAddr {
    match ip.to_canonical() {
        IpAddr::V6(v6) => IpAddr::V6((u128::from(v6) & !u128::from(u64::MAX)).into()),
        v4 => v4,
    }
}

#[derive(Debug, Default)]
struct Clients {
    buckets: HashMap<IpAddr, (Bucket, u64)>,
    order: BTreeMap<u64, IpAddr>,
    clock: u64,
}

#[derive(Debug)]
pub struct RateLimiter {
    rates: Rates,
    clients: Mutex<Clients>,
    unidentified: Mutex<Bucket>,
    unauthenticated: Mutex<Bucket>,
    global: Mutex<Bucket>,
}

impl RateLimiter {
    pub fn new(rates: Rates) -> Self {
        let now = Instant::now();
        Self {
            rates,
            clients: Mutex::new(Clients::default()),
            unidentified: Mutex::new(Bucket::new(rates.unidentified, now)),
            unauthenticated: Mutex::new(Bucket::new(rates.unauthenticated, now)),
            global: Mutex::new(Bucket::new(rates.global, now)),
        }
    }

    /// Client's own bucket; `None` uses the shared unidentified bucket.
    pub fn check_client(&self, ip: Option<IpAddr>, trusted: bool) -> bool {
        self.check_client_at(ip, trusted, Instant::now())
    }

    pub fn check_client_at(&self, ip: Option<IpAddr>, trusted: bool, now: Instant) -> bool {
        let Some(ip) = ip else {
            let r = self.rates.unidentified;
            return self.unidentified.lock().take(r, r, now);
        };
        let ip = client_key(ip);
        let rate = if trusted {
            self.rates.trusted
        } else {
            self.rates.per_ip
        };
        let mut c = self.clients.lock();
        c.clock += 1;
        let stamp = c.clock;
        let previous = c.buckets.get(&ip).map(|(_, s)| *s);
        if let Some(old) = previous {
            c.order.remove(&old);
        } else if c.buckets.len() >= self.rates.max_clients.max(1)
            && let Some((&oldest, &victim)) = c.order.iter().next()
        {
            c.order.remove(&oldest);
            c.buckets.remove(&victim);
        }
        c.order.insert(stamp, ip);
        let entry = c
            .buckets
            .entry(ip)
            .or_insert((Bucket::new(rate, now), stamp));
        entry.1 = stamp;
        entry.0.take(rate, rate, now)
    }

    pub fn check_unauthenticated(&self) -> bool {
        self.check_unauthenticated_at(Instant::now())
    }

    pub fn check_unauthenticated_at(&self, now: Instant) -> bool {
        let r = self.rates.unauthenticated;
        self.unauthenticated.lock().take(r, r, now)
    }

    pub fn check_global(&self) -> bool {
        self.check_global_at(Instant::now())
    }

    pub fn check_global_at(&self, now: Instant) -> bool {
        let r = self.rates.global;
        self.global.lock().take(r, r, now)
    }

    pub fn tracked_clients(&self) -> usize {
        self.clients.lock().buckets.len()
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    fn rates(per_ip: f64, global: f64) -> Rates {
        Rates {
            per_ip,
            trusted: 2.0 * per_ip,
            global,
            unauthenticated: 3.0,
            unidentified: 2.0,
            max_clients: 2,
        }
    }

    #[test]
    fn buckets_refill_and_cap() {
        let l = RateLimiter::new(rates(2.0, 100.0));
        let t0 = Instant::now();
        let a = Some([1, 1, 1, 1].into());
        assert!(l.check_client_at(a, false, t0));
        assert!(l.check_client_at(a, false, t0));
        assert!(!l.check_client_at(a, false, t0));
        assert!(l.check_client_at(a, false, t0 + Duration::from_millis(600)));
        let b = Some([2, 2, 2, 2].into());
        for _ in 0..4 {
            assert!(l.check_client_at(b, true, t0));
        }
        assert!(!l.check_client_at(b, true, t0));
        l.check_client_at(Some([3, 3, 3, 3].into()), false, t0);
        assert_eq!(l.tracked_clients(), 2);
    }

    #[test]
    fn shared_buckets_are_separate() {
        let l = RateLimiter::new(rates(10.0, 3.0));
        let t0 = Instant::now();
        assert_eq!((0..6).filter(|_| l.check_global_at(t0)).count(), 3);
        assert_eq!((0..6).filter(|_| l.check_unauthenticated_at(t0)).count(), 3);
        assert_eq!(
            (0..6).filter(|_| l.check_client_at(None, true, t0)).count(),
            2
        );
        assert!(l.check_client_at(Some([10, 0, 0, 1].into()), false, t0));
        assert_eq!(l.tracked_clients(), 1);
    }

    #[test]
    fn ipv6_clients_share_a_bucket_per_64() {
        let l = RateLimiter::new(rates(2.0, 100.0));
        let t0 = Instant::now();
        let ip = |s: &str| Some(s.parse::<IpAddr>().unwrap_or_else(|_| panic!("{s}")));
        assert!(l.check_client_at(ip("2001:db8:1:2::1"), false, t0));
        assert!(l.check_client_at(ip("2001:db8:1:2:ffff::9"), false, t0));
        assert!(
            !l.check_client_at(ip("2001:db8:1:2:abcd::"), false, t0),
            "another address in the same /64"
        );
        assert!(l.check_client_at(ip("2001:db8:1:3::1"), false, t0));
        assert_eq!(l.tracked_clients(), 2);
        // IPv4-mapped counts as IPv4, not as the ::ffff:0:0/96 bucket.
        assert!(l.check_client_at(ip("::ffff:192.0.2.1"), false, t0));
        assert!(l.check_client_at(ip("::ffff:192.0.2.2"), false, t0));
    }
}
