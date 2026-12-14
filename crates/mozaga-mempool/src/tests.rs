use mozaga_primitives::constants::{MCE_CT_BYTES, MLKEM_CT_BYTES, NOTE_AEAD_BYTES};
use mozaga_primitives::{NoteKem, Output};
use proptest::prelude::*;

use super::*;

fn output(seed: u8) -> Output {
    Output {
        cm: [seed; 48],
        aead: vec![seed; NOTE_AEAD_BYTES],
    }
}

fn kem(seed: u8) -> NoteKem {
    NoteKem {
        view_tag: seed,
        mlkem_ct: vec![seed; MLKEM_CT_BYTES],
        mce_ct: vec![seed; MCE_CT_BYTES],
    }
}

fn tx(nfs: &[u8], fee: u64) -> Transaction {
    Transaction {
        anchor: [7; 48],
        nullifiers: nfs.iter().map(|n| [*n; 24]).collect(),
        kem: kem(fee as u8),
        outputs: vec![output(fee as u8)],
        fee,
        proof: vec![1; 1000],
    }
}

fn ok(_: &Transaction) -> Result<(), String> {
    Ok(())
}

fn pool() -> Mempool {
    Mempool::new(PoolConfig {
        min_fee_per_kib: 1,
        ..PoolConfig::default()
    })
}

#[test]
fn admits_and_rejects_duplicates_and_low_fees() {
    let mut p = pool();
    let a = p.insert(tx(&[1], 1000), 0, ok).map(|a| a.id);
    assert!(a.is_ok());
    assert_eq!(p.insert(tx(&[1], 1000), 0, ok), Err(PoolError::Known));
    assert!(matches!(
        p.insert(tx(&[2], 1), 0, ok),
        Err(PoolError::FeeTooLow { .. })
    ));
    assert_eq!(
        p.insert(tx(&[3], 1000), 0, |_| Err("bad proof".into())),
        Err(PoolError::Invalid("bad proof".into()))
    );
    assert_eq!(p.len(), 1);
    assert_eq!(p.bytes(), tx(&[1], 1000).weight());
}

#[test]
fn conflicts_need_a_real_bump() {
    let mut p = pool();
    let first = p
        .insert(tx(&[1, 2], 1000), 0, ok)
        .map(|a| a.id)
        .unwrap_or([0; 48]);
    assert_eq!(p.insert(tx(&[2], 1100), 0, ok), Err(PoolError::Conflict));
    let r = p.insert(tx(&[2, 3], 2000), 0, ok);
    assert_eq!(r.as_ref().map(|a| a.replaced.clone()), Ok(vec![first]));
    assert!(!p.contains(&first));
    assert!(p.spender_of(&[1; 24]).is_none());
    assert!(p.spender_of(&[3; 24]).is_some());
}

#[test]
fn eviction_prefers_cheapest_and_refuses_when_outbid() {
    let w = tx(&[1], 1000).weight();
    let mut p = Mempool::new(PoolConfig {
        max_bytes: 2 * w + 10,
        min_fee_per_kib: 1,
        ..PoolConfig::default()
    });
    let cheap = p
        .insert(tx(&[1], 1000), 0, ok)
        .map(|a| a.id)
        .unwrap_or([0; 48]);
    p.insert(tx(&[2], 3000), 0, ok).ok();
    assert_eq!(p.insert(tx(&[3], 900), 0, ok), Err(PoolError::Full));
    let r = p.insert(tx(&[4], 2000), 0, ok);
    assert_eq!(r.map(|a| a.evicted), Ok(vec![cheap]));
    assert_eq!(p.len(), 2);
}

#[test]
fn selection_orders_by_rate_and_respects_limits() {
    let mut p = pool();
    for (i, fee) in [(1u8, 1000u64), (2, 5000), (3, 3000)] {
        p.insert(tx(&[i], fee), 0, ok).ok();
    }
    let w = tx(&[1], 1000).weight();
    let picked: Vec<u64> = p.select(2 * w, |_| true).iter().map(|t| t.fee).collect();
    assert_eq!(picked, vec![5000, 3000]);
    assert!(p.select(10 * w, |a| a != &[7; 48]).is_empty());
}

#[test]
fn retain_drops_spent_inputs_and_stale_anchors() -> Result<(), PoolError> {
    let mut p = pool();
    let confirmed = p.insert(tx(&[1], 1000), 10, ok)?.id;
    let conflict = p.insert(tx(&[2, 3], 1000), 10, ok)?.id;
    let mut stale = tx(&[4], 1000);
    stale.anchor = [6; 48];
    let stale = p.insert(stale, 10, ok)?.id;
    let valid = tx(&[5], 1000);
    let weight = valid.weight();
    let kept = p.insert(valid, 10, ok)?.id;

    let spent = [[1; 24], [3; 24]];
    let mut removed =
        p.retain(|t| t.anchor == [7; 48] && t.nullifiers.iter().all(|nf| !spent.contains(nf)));
    let mut expected = [confirmed, conflict, stale];
    removed.sort_unstable();
    expected.sort_unstable();
    assert_eq!(removed, expected);
    assert_eq!(p.len(), 1);
    assert_eq!(p.bytes(), weight);
    assert_eq!(p.ids_by_rate().copied().collect::<Vec<_>>(), [kept]);
    assert_eq!(p.spender_of(&[5; 24]), Some(&kept));
    for n in 1..=4 {
        assert_eq!(p.spender_of(&[n; 24]), None);
    }
    Ok(())
}

#[test]
fn expiry_removes_only_transactions_older_than_ttl() -> Result<(), PoolError> {
    let mut p = pool();
    let old = p.insert(tx(&[1], 1000), 10, ok)?.id;
    let recent = p.insert(tx(&[2], 1000), 20, ok)?.id;
    let now = 20 + p.config().ttl_secs;
    assert_eq!(p.expire(now), [old]);
    assert_eq!(p.expire(now + 1), [recent]);
    assert!(p.is_empty());
    assert_eq!(p.bytes(), 0);
    Ok(())
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    /// For any mix of inserts and removals: indexes agree, no two pool txs
    /// share a nullifier, and the byte count is exact.
    #[test]
    fn invariants_hold(ops in prop::collection::vec((0u8..12, 0u8..12, 1u64..10_000, any::<bool>()), 1..60)) {
        let w = tx(&[1], 1).weight();
        let mut p = Mempool::new(PoolConfig { max_bytes: 6 * w, min_fee_per_kib: 1, ..PoolConfig::default() });
        for (a, b, fee, remove) in ops {
            let nfs = if a == b { vec![a] } else { vec![a, b] };
            let t = tx(&nfs, fee + 1000);
            if remove {
                let id = t.txid();
                p.remove(&id);
            } else {
                let _ = p.insert(t, 0, ok);
            }
            let mut seen = std::collections::HashSet::new();
            let mut bytes = 0;
            for id in p.ids_by_rate() {
                let e = p.get(id).expect("indexed");
                bytes += e.weight;
                for nf in &e.tx.nullifiers {
                    prop_assert!(seen.insert(*nf));
                    prop_assert_eq!(p.spender_of(nf), Some(id));
                }
            }
            prop_assert_eq!(bytes, p.bytes());
            prop_assert!(p.bytes() <= p.config().max_bytes);
            prop_assert_eq!(p.ids_by_rate().count(), p.len());
        }
    }
}

#[test]
fn effective_minimum_rises_when_nearly_full() {
    let w = tx(&[1], 1000).weight();
    let mut p = Mempool::new(PoolConfig {
        max_bytes: 2 * w,
        min_fee_per_kib: 1,
        ..PoolConfig::default()
    });
    assert_eq!(p.effective_min_fee_per_kib(), 1);
    p.insert(tx(&[1], 5000), 0, ok).ok();
    assert_eq!(p.effective_min_fee_per_kib(), 1, "half full");
    p.insert(tx(&[2], 3000), 0, ok).ok();
    let cheapest = tx(&[2], 3000).fee_per_kib();
    assert_eq!(p.effective_min_fee_per_kib(), cheapest + 1);
}
