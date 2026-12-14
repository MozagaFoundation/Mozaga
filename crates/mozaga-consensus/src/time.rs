//! Timestamp rules.

/// Median of the newest `count` timestamps (input newest first): `sorted[len/2]`.
pub fn median_time_past(recent_newest_first: &[u64], count: usize) -> Option<u64> {
    let mut times: Vec<u64> = recent_newest_first.iter().take(count).copied().collect();
    if times.is_empty() {
        return None;
    }
    times.sort_unstable();
    Some(times[times.len() / 2])
}

pub fn within_future_drift(timestamp: u64, now: u64, drift: u64) -> bool {
    timestamp <= now.saturating_add(drift)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn median() {
        assert_eq!(median_time_past(&[], 11), None);
        assert_eq!(median_time_past(&[5], 11), Some(5));
        assert_eq!(median_time_past(&[1, 2], 11), Some(2));
        assert_eq!(median_time_past(&[9, 1, 5, 3, 7], 11), Some(5));
        let many: Vec<u64> = (0..20).rev().collect();
        assert_eq!(median_time_past(&many, 11), Some(14));
    }
}
