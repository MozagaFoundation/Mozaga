//! Token buckets for per-peer work budgets.

use std::time::{Duration, Instant};

#[derive(Debug, Clone)]
pub struct Bucket {
    capacity: f64,
    rate: f64,
    tokens: f64,
    last: Instant,
}

impl Bucket {
    /// `capacity` tokens, refilled at `per_sec`.
    pub fn new(capacity: f64, per_sec: f64) -> Self {
        Self {
            capacity,
            rate: per_sec,
            tokens: capacity,
            last: Instant::now(),
        }
    }

    fn refill(&mut self, now: Instant) {
        let dt = now.saturating_duration_since(self.last).as_secs_f64();
        self.tokens = (self.tokens + dt * self.rate).min(self.capacity);
        self.last = now;
    }

    pub fn try_take(&mut self, n: f64) -> bool {
        self.try_take_at(n, Instant::now())
    }

    pub fn try_take_at(&mut self, n: f64, now: Instant) -> bool {
        self.refill(now);
        if self.tokens >= n {
            self.tokens -= n;
            true
        } else {
            false
        }
    }

    /// Tokens available now.
    #[cfg(test)]
    pub fn tokens(&mut self) -> f64 {
        self.refill(Instant::now());
        self.tokens
    }

    pub fn refund(&mut self, n: f64) {
        self.tokens = (self.tokens + n).min(self.capacity);
    }

    /// Takes `n` tokens, going into debt if needed. Returns how long to wait,
    /// so work is paced, not dropped.
    pub fn take_paced(&mut self, n: f64) -> Duration {
        self.refill(Instant::now());
        self.tokens -= n;
        if self.tokens >= 0.0 || self.rate <= 0.0 {
            Duration::ZERO
        } else {
            Duration::from_secs_f64(-self.tokens / self.rate)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refills_over_time() {
        let t0 = Instant::now();
        let mut b = Bucket::new(2.0, 1.0);
        b.last = t0;
        assert!(b.try_take_at(1.0, t0));
        assert!(b.try_take_at(1.0, t0));
        assert!(!b.try_take_at(1.0, t0));
        assert!(b.try_take_at(1.0, t0 + Duration::from_millis(1100)));
        assert!(!b.try_take_at(1.0, t0 + Duration::from_millis(1200)));
        assert!(b.take_paced(3.0) > Duration::from_secs(2));
    }
}
