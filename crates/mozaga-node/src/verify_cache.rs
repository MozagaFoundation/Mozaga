//! Cache of verified proofs. A tx checked at pool admission costs only a hash
//! when its block arrives, not a STARK check.

use mozaga_crypto::tagged_sha384;
use mozaga_ledger::ProofVerifier;
use mozaga_primitives::{Hash48, TransferStatement};
use parking_lot::Mutex;

use crate::RecentSet;

/// Enough for a full block plus a full pool of typical txs.
pub(crate) const VERIFIED_CAP: usize = 8192;

/// Keys cover every public input and proof byte, so a hit means this exact
/// statement and proof passed before.
pub(crate) struct CachingVerifier<V: ?Sized> {
    verified: Mutex<RecentSet>,
    inner: V,
}

impl<V: ProofVerifier> CachingVerifier<V> {
    pub(crate) fn new(inner: V, cap: usize) -> Self {
        Self {
            verified: Mutex::new(RecentSet::with_cap(cap)),
            inner,
        }
    }
}

impl<V: ProofVerifier + ?Sized> CachingVerifier<V> {
    fn check(&self, key: Hash48, verify: impl FnOnce() -> bool) -> bool {
        if self.verified.lock().contains(&key) {
            return true;
        }
        let ok = verify();
        if ok {
            self.verified.lock().insert(key);
        }
        ok
    }
}

fn transfer_key(s: &TransferStatement, proof: &[u8]) -> Hash48 {
    let mut st = Vec::with_capacity(48 * (3 + s.nullifiers.len() + s.commitments.len()));
    st.extend_from_slice(&s.anchor);
    st.push(s.nullifiers.len() as u8);
    s.nullifiers.iter().for_each(|n| st.extend_from_slice(n));
    st.push(s.commitments.len() as u8);
    s.commitments.iter().for_each(|c| st.extend_from_slice(c));
    st.extend_from_slice(&s.fee.to_le_bytes());
    st.extend_from_slice(&s.binding);
    tagged_sha384(b"MZ2-VERIFIED-TRANSFER", &[&st, proof])
}

impl<V: ProofVerifier + ?Sized> ProofVerifier for CachingVerifier<V> {
    fn verify_transfer(&self, statement: &TransferStatement, proof: &[u8]) -> bool {
        self.check(transfer_key(statement, proof), || {
            self.inner.verify_transfer(statement, proof)
        })
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;

    /// Accepts proofs whose first byte is 1 and counts real verifications.
    #[derive(Default)]
    struct Counting(AtomicUsize);

    impl ProofVerifier for Counting {
        fn verify_transfer(&self, _: &TransferStatement, proof: &[u8]) -> bool {
            self.0.fetch_add(1, Ordering::SeqCst);
            proof.first() == Some(&1)
        }
    }

    fn statement() -> TransferStatement {
        TransferStatement {
            anchor: [1; 48],
            nullifiers: vec![[2; 24], [3; 24]],
            commitments: vec![[4; 48]],
            fee: 10,
            binding: [5; 48],
        }
    }

    #[test]
    fn hits_skip_verification_and_any_change_misses() {
        let v = CachingVerifier::new(Counting::default(), 16);
        let calls = || v.inner.0.load(Ordering::SeqCst);
        let (st, proof) = (statement(), vec![1u8, 7, 7]);
        assert!(v.verify_transfer(&st, &proof));
        assert!(v.verify_transfer(&st, &proof));
        assert_eq!(calls(), 1, "second check is a cache hit");

        let mut other_proof = proof.clone();
        other_proof[2] ^= 1;
        assert!(v.verify_transfer(&st, &other_proof));
        assert_eq!(calls(), 2);

        let mut fee = st.clone();
        fee.fee += 1;
        let mut moved = st.clone();
        moved.commitments = vec![];
        moved.nullifiers.push([4; 24]);
        for changed in [fee, moved] {
            let before = calls();
            assert!(v.verify_transfer(&changed, &proof));
            assert_eq!(calls(), before + 1, "a changed statement is verified again");
        }
    }

    #[test]
    fn failures_are_not_cached_and_capacity_is_bounded() {
        let v = CachingVerifier::new(Counting::default(), 2);
        let calls = || v.inner.0.load(Ordering::SeqCst);
        let st = statement();
        assert!(!v.verify_transfer(&st, &[0]));
        assert!(!v.verify_transfer(&st, &[0]));
        assert_eq!(calls(), 2);

        for tag in 0..3u8 {
            assert!(v.verify_transfer(&st, &[1, tag]));
        }
        let before = calls();
        assert!(v.verify_transfer(&st, &[1, 0]));
        assert_eq!(calls(), before + 1, "oldest entry was evicted");
    }
}
