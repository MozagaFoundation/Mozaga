//! Nullifier set as a compressed SMT keyed by 192-bit nullifiers over Armored
//! Armored Poseidon. Nodes are stored by position, so insert/remove touch one path
//! and removal exactly undoes insertion.
//!
//! Also provides `SmtInsertWitness` extraction and standalone verification for
//! `BlockStateAir` nullifier-set transition proofs.

use std::collections::HashMap;

use armored_poseidon::sponge::DomainTag;
use mozaga_crypto::ap_hash_fields;
use mozaga_primitives::note::{hash48_to_fields, nullifier_to_fields};
use mozaga_primitives::{Hash48, Nullifier};
use p3_field::PrimeCharacteristicRing;
use p3_goldilocks::Goldilocks;

use crate::LedgerError;

/// Nullifiers are 24-byte (3 canonical Goldilocks elements) hash outputs.
pub type Key = Nullifier;
const KEY_BYTES: usize = std::mem::size_of::<Key>();

/// Decode `Hash48` to 6 field elements, reducing any synthetic non-canonical
/// (`>= p`) limb modulo `p`; consensus `Transaction::check_shape` rejects
/// non-canonical nullifiers/commitments before insertion.
fn hash48_to_fields_mod_p(h: &Hash48) -> [Goldilocks; 6] {
    hash48_to_fields(h).unwrap_or_else(|| {
        core::array::from_fn(|i| {
            let mut buf = [0u8; 8];
            buf.copy_from_slice(&h[8 * i..8 * (i + 1)]);
            Goldilocks::from_u64(u64::from_le_bytes(buf))
        })
    })
}

fn key_to_fields_mod_p(key: &Key) -> [Goldilocks; 3] {
    nullifier_to_fields(key).unwrap_or_else(|| {
        core::array::from_fn(|i| {
            let mut buf = [0u8; 8];
            buf.copy_from_slice(&key[8 * i..8 * (i + 1)]);
            Goldilocks::from_u64(u64::from_le_bytes(buf))
        })
    })
}

/// Compressed SMT leaf hash over Armored Poseidon:
/// `ArmoredPoseidon(SMT_LEAF, [key_0, key_1, key_2])` (3 field elements -> 1 permutation).
#[must_use]
pub fn leaf_hash(key: &Key) -> Hash48 {
    let f = key_to_fields_mod_p(key);
    ap_hash_fields(DomainTag::SMT_LEAF, &f)
}

/// Compressed SMT internal node hash over Armored Poseidon:
/// `ArmoredPoseidon(SMT_NODE, [l_0..l_5, r_0..r_5])` (12 field elements -> 2 permutations).
#[must_use]
pub fn node_hash(l: &Hash48, r: &Hash48) -> Hash48 {
    let lf = hash48_to_fields_mod_p(l);
    let rf = hash48_to_fields_mod_p(r);
    let mut input = [Goldilocks::ZERO; 12];
    input[..6].copy_from_slice(&lf);
    input[6..12].copy_from_slice(&rf);
    ap_hash_fields(DomainTag::SMT_NODE, &input)
}

pub const EMPTY: Hash48 = [0u8; 48];
pub const KEY_BITS: u16 = 8 * KEY_BYTES as u16;

/// Node position: depth and the key prefix of that length (other bits zero).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct NodeKey {
    pub depth: u16,
    pub prefix: Key,
}

impl NodeKey {
    fn of(key: &Key, depth: u16) -> Self {
        let mut prefix = [0u8; KEY_BYTES];
        let full = (depth / 8) as usize;
        prefix[..full].copy_from_slice(&key[..full]);
        if !depth.is_multiple_of(8) {
            prefix[full] = key[full] & (0xffu8 << (8 - depth % 8));
        }
        Self { depth, prefix }
    }

    fn child(&self, bit: u8) -> Self {
        let mut prefix = self.prefix;
        if bit == 1 {
            prefix[(self.depth / 8) as usize] |= 0x80 >> (self.depth % 8);
        }
        Self {
            depth: self.depth + 1,
            prefix,
        }
    }

    pub fn encode(&self) -> [u8; 2 + KEY_BYTES] {
        let mut out = [0u8; 2 + KEY_BYTES];
        out[..2].copy_from_slice(&self.depth.to_be_bytes());
        out[2..].copy_from_slice(&self.prefix);
        out
    }
}

/// Bit `depth` (`0..192`, MSB-first within each byte) of a 192-bit nullifier key.
#[must_use]
pub fn key_bit(key: &Key, depth: u16) -> u8 {
    (key[(depth / 8) as usize] >> (7 - depth % 8)) & 1
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SmtNode {
    /// Subtree with exactly one key.
    Leaf { key: Key },
    /// Subtree with two or more keys.
    Branch { hash: Hash48 },
}

impl SmtNode {
    pub fn hash(&self) -> Hash48 {
        match self {
            Self::Leaf { key } => leaf_hash(key),
            Self::Branch { hash } => *hash,
        }
    }

    pub fn encode(&self) -> Vec<u8> {
        match self {
            Self::Leaf { key } => [&[1u8][..], key].concat(),
            Self::Branch { hash } => [&[2u8][..], hash].concat(),
        }
    }

    pub fn decode(bytes: &[u8]) -> Option<Self> {
        match (bytes.first()?, bytes.len()) {
            (1, n) if n == 1 + KEY_BYTES => Some(Self::Leaf {
                key: bytes[1..].try_into().ok()?,
            }),
            (2, 49) => Some(Self::Branch {
                hash: bytes[1..49].try_into().ok()?,
            }),
            _ => None,
        }
    }
}

/// Node storage: in memory here, redb in `mozaga-storage`.
pub trait SmtStore {
    fn get(&self, key: &NodeKey) -> Result<Option<SmtNode>, LedgerError>;
    fn put(&mut self, key: NodeKey, node: SmtNode) -> Result<(), LedgerError>;
    fn delete(&mut self, key: &NodeKey) -> Result<(), LedgerError>;
}

#[derive(Debug, Default, Clone)]
pub struct MemoryStore {
    nodes: HashMap<NodeKey, SmtNode>,
}

impl MemoryStore {
    pub fn len(&self) -> usize {
        self.nodes.len()
    }

    pub fn is_empty(&self) -> bool {
        self.nodes.is_empty()
    }
}

impl SmtStore for MemoryStore {
    fn get(&self, key: &NodeKey) -> Result<Option<SmtNode>, LedgerError> {
        Ok(self.nodes.get(key).copied())
    }
    fn put(&mut self, key: NodeKey, node: SmtNode) -> Result<(), LedgerError> {
        self.nodes.insert(key, node);
        Ok(())
    }
    fn delete(&mut self, key: &NodeKey) -> Result<(), LedgerError> {
        self.nodes.remove(key);
        Ok(())
    }
}

const ROOT: NodeKey = NodeKey {
    depth: 0,
    prefix: [0u8; KEY_BYTES],
};

fn hash_at<S: SmtStore + ?Sized>(store: &S, pos: &NodeKey) -> Result<Hash48, LedgerError> {
    Ok(store.get(pos)?.map_or(EMPTY, |n| n.hash()))
}

pub fn root<S: SmtStore + ?Sized>(store: &S) -> Result<Hash48, LedgerError> {
    hash_at(store, &ROOT)
}

pub fn contains<S: SmtStore + ?Sized>(store: &S, key: &Key) -> Result<bool, LedgerError> {
    let mut pos = ROOT;
    loop {
        match store.get(&pos)? {
            None => return Ok(false),
            Some(SmtNode::Leaf { key: k }) => return Ok(k == *key),
            Some(SmtNode::Branch { .. }) => {
                if pos.depth >= KEY_BITS {
                    return Err(LedgerError::Store(
                        "nullifier tree branch at maximum depth".into(),
                    ));
                }
                pos = pos.child(key_bit(key, pos.depth));
            }
        }
    }
}

fn rehash<S: SmtStore + ?Sized>(store: &mut S, pos: NodeKey) -> Result<(), LedgerError> {
    let hash = node_hash(
        &hash_at(store, &pos.child(0))?,
        &hash_at(store, &pos.child(1))?,
    );
    store.put(pos, SmtNode::Branch { hash })
}

/// Fails with `DoubleSpend` if already present.
pub fn insert<S: SmtStore + ?Sized>(store: &mut S, key: &Key) -> Result<(), LedgerError> {
    insert_at(store, ROOT, key)
}

fn insert_at<S: SmtStore + ?Sized>(
    store: &mut S,
    pos: NodeKey,
    key: &Key,
) -> Result<(), LedgerError> {
    match store.get(&pos)? {
        None => store.put(pos, SmtNode::Leaf { key: *key }),
        Some(SmtNode::Leaf { key: other }) => {
            if other == *key {
                return Err(LedgerError::DoubleSpend(*key));
            }
            if pos.depth >= KEY_BITS {
                return Err(LedgerError::Store("nullifier tree overflow".into()));
            }
            store.put(
                NodeKey::of(&other, pos.depth + 1),
                SmtNode::Leaf { key: other },
            )?;
            insert_at(store, pos.child(key_bit(key, pos.depth)), key)?;
            rehash(store, pos)
        }
        Some(SmtNode::Branch { .. }) => {
            insert_at(store, pos.child(key_bit(key, pos.depth)), key)?;
            rehash(store, pos)
        }
    }
}

/// Self-contained witness for a single compressed-SMT non-membership + insertion
/// step `(old_root, key) -> new_root`.
///
/// Consumed by `BlockStateAir` to prove every nullifier in a block was
/// absent from `old_root` and deterministically produces `new_root`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SmtInsertWitness {
    pub key: Key,
    /// Depth at which the traversal from `ROOT` stopped (`siblings.len() == stop_depth`).
    pub stop_depth: u16,
    /// Sibling hashes from depth `0` down to `stop_depth - 1`.
    pub siblings: Vec<Hash48>,
    /// Existing compressed leaf at `stop_depth`, or `None` if that slot was `EMPTY`.
    pub existing: Option<Key>,
    /// First diverging bit depth `>= stop_depth` when `existing.is_some()` (`0` when `None`).
    pub split_depth: u16,
}

/// Extract a self-contained non-membership + insertion witness for `key` WITHOUT
/// mutating `store`. Fails with `DoubleSpend` if `key` is already in `store`.
pub fn extract_insert_witness<S: SmtStore + ?Sized>(
    store: &S,
    key: &Key,
) -> Result<SmtInsertWitness, LedgerError> {
    let mut pos = ROOT;
    let mut siblings = Vec::new();
    loop {
        match store.get(&pos)? {
            None => {
                return Ok(SmtInsertWitness {
                    key: *key,
                    stop_depth: pos.depth,
                    siblings,
                    existing: None,
                    split_depth: 0,
                });
            }
            Some(SmtNode::Leaf { key: other }) => {
                if other == *key {
                    return Err(LedgerError::DoubleSpend(*key));
                }
                let mut split = pos.depth;
                while split < KEY_BITS && key_bit(&other, split) == key_bit(key, split) {
                    split += 1;
                }
                if split >= KEY_BITS {
                    return Err(LedgerError::Store("nullifier tree overflow".into()));
                }
                return Ok(SmtInsertWitness {
                    key: *key,
                    stop_depth: pos.depth,
                    siblings,
                    existing: Some(other),
                    split_depth: split,
                });
            }
            Some(SmtNode::Branch { .. }) => {
                if pos.depth >= KEY_BITS {
                    return Err(LedgerError::Store(
                        "nullifier tree branch at maximum depth".into(),
                    ));
                }
                let b = key_bit(key, pos.depth);
                siblings.push(hash_at(store, &pos.child(1 - b))?);
                pos = pos.child(b);
            }
        }
    }
}

/// Verify a single `SmtInsertWitness` against `old_root`, returning the exact
/// `new_root` after inserting `witness.key`.
pub fn verify_insert_witness(
    old_root: &Hash48,
    w: &SmtInsertWitness,
) -> Result<Hash48, LedgerError> {
    if usize::from(w.stop_depth) != w.siblings.len() || w.stop_depth > KEY_BITS {
        return Err(LedgerError::Store("invalid SMT witness depth".into()));
    }

    let key_leaf = leaf_hash(&w.key);
    let (old_sub, new_sub) = match w.existing {
        None => (EMPTY, key_leaf),
        Some(other) => {
            if other == w.key {
                return Err(LedgerError::DoubleSpend(w.key));
            }
            if w.split_depth < w.stop_depth || w.split_depth >= KEY_BITS {
                return Err(LedgerError::Store("invalid SMT witness split_depth".into()));
            }
            for d in 0..w.split_depth {
                if key_bit(&other, d) != key_bit(&w.key, d) {
                    return Err(LedgerError::Store(
                        "SMT witness existing leaf diverges before split_depth".into(),
                    ));
                }
            }
            let kb = key_bit(&w.key, w.split_depth);
            let ob = key_bit(&other, w.split_depth);
            if kb == ob {
                return Err(LedgerError::Store(
                    "SMT witness existing leaf does not diverge at split_depth".into(),
                ));
            }
            let other_leaf = leaf_hash(&other);
            let mut h = if kb == 0 {
                node_hash(&key_leaf, &other_leaf)
            } else {
                node_hash(&other_leaf, &key_leaf)
            };
            for d in (w.stop_depth..w.split_depth).rev() {
                h = if key_bit(&w.key, d) == 0 {
                    node_hash(&h, &EMPTY)
                } else {
                    node_hash(&EMPTY, &h)
                };
            }
            (other_leaf, h)
        }
    };

    let mut cur_old = old_sub;
    let mut cur_new = new_sub;
    for d in (0..w.stop_depth).rev() {
        let sib = &w.siblings[usize::from(d)];
        if key_bit(&w.key, d) == 0 {
            cur_old = node_hash(&cur_old, sib);
            cur_new = node_hash(&cur_new, sib);
        } else {
            cur_old = node_hash(sib, &cur_old);
            cur_new = node_hash(sib, &cur_new);
        }
    }

    if cur_old != *old_root {
        return Err(LedgerError::Store("SMT witness old_root mismatch".into()));
    }
    Ok(cur_new)
}

/// Extract sequential witnesses for a batch of nullifiers while inserting them
/// into `store`. Fails on double spend without partial root inconsistency if
/// caller rolls back on error.
pub fn insert_batch_with_witnesses<S: SmtStore + ?Sized>(
    store: &mut S,
    keys: &[Key],
) -> Result<Vec<SmtInsertWitness>, LedgerError> {
    let mut witnesses = Vec::with_capacity(keys.len());
    for key in keys {
        let w = extract_insert_witness(store, key)?;
        insert(store, key)?;
        witnesses.push(w);
    }
    Ok(witnesses)
}

/// Verify a batch of sequential `SmtInsertWitness` values from `old_root`,
/// returning the final root. When `require_sorted` is true, also enforces strict
/// lexicographic ordering `w[i-1].key < w[i].key`.
pub fn verify_batch_insert_witnesses(
    old_root: &Hash48,
    witnesses: &[SmtInsertWitness],
    require_sorted: bool,
) -> Result<Hash48, LedgerError> {
    let mut cur = *old_root;
    for (i, w) in witnesses.iter().enumerate() {
        if require_sorted && i > 0 && witnesses[i - 1].key >= w.key {
            return Err(LedgerError::Store(
                "SMT batch witnesses are not strictly sorted".into(),
            ));
        }
        cur = verify_insert_witness(&cur, w)?;
    }
    Ok(cur)
}

/// Reorg rewind; the root goes back to its value before the insert.
pub fn remove<S: SmtStore + ?Sized>(store: &mut S, key: &Key) -> Result<(), LedgerError> {
    remove_at(store, ROOT, key)
}

fn remove_at<S: SmtStore + ?Sized>(
    store: &mut S,
    pos: NodeKey,
    key: &Key,
) -> Result<(), LedgerError> {
    match store.get(&pos)? {
        None => Err(LedgerError::Store("nullifier to remove is absent".into())),
        Some(SmtNode::Leaf { key: k }) => {
            if k != *key {
                return Err(LedgerError::Store("nullifier to remove is absent".into()));
            }
            store.delete(&pos)
        }
        Some(SmtNode::Branch { .. }) => {
            if pos.depth >= KEY_BITS {
                return Err(LedgerError::Store(
                    "nullifier tree branch at maximum depth".into(),
                ));
            }
            remove_at(store, pos.child(key_bit(key, pos.depth)), key)?;
            let (l, r) = (pos.child(0), pos.child(1));
            match (store.get(&l)?, store.get(&r)?) {
                (Some(leaf @ SmtNode::Leaf { .. }), None) => {
                    store.delete(&l)?;
                    store.put(pos, leaf)
                }
                (None, Some(leaf @ SmtNode::Leaf { .. })) => {
                    store.delete(&r)?;
                    store.put(pos, leaf)
                }
                (None, None) => store.delete(&pos),
                _ => rehash(store, pos),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn nf(i: u32) -> Key {
        let h = ap_hash_fields(DomainTag::SMT_LEAF, &[Goldilocks::from_u64(u64::from(i))]);
        h[..KEY_BYTES].try_into().unwrap()
    }

    /// Root computed directly from the key set.
    fn reference_root(mut entries: Vec<Key>) -> Hash48 {
        fn go(entries: &[Key], depth: u16) -> Hash48 {
            match entries.len() {
                0 => EMPTY,
                1 => leaf_hash(&entries[0]),
                _ => {
                    let split = entries.partition_point(|k| key_bit(k, depth) == 0);
                    node_hash(
                        &go(&entries[..split], depth + 1),
                        &go(&entries[split..], depth + 1),
                    )
                }
            }
        }
        entries.sort();
        go(&entries, 0)
    }

    #[test]
    fn insert_remove_and_reference() {
        let mut s = MemoryStore::default();
        let mut roots = vec![root(&s).unwrap()];
        let mut entries = Vec::new();
        for i in 0..200 {
            let old_r = root(&s).unwrap();
            let w = extract_insert_witness(&s, &nf(i)).unwrap();
            insert(&mut s, &nf(i)).unwrap();
            entries.push(nf(i));
            let r = root(&s).unwrap();
            assert_eq!(verify_insert_witness(&old_r, &w).unwrap(), r);
            assert_eq!(r, reference_root(entries.clone()));
            roots.push(r);
        }
        assert!(contains(&s, &nf(5)).unwrap());
        assert!(!contains(&s, &nf(500)).unwrap());
        assert!(matches!(
            insert(&mut s, &nf(5)),
            Err(LedgerError::DoubleSpend(_))
        ));
        assert!(matches!(
            extract_insert_witness(&s, &nf(5)),
            Err(LedgerError::DoubleSpend(_))
        ));
        assert_eq!(root(&s).unwrap(), roots[200]);
        for i in (0..200).rev() {
            remove(&mut s, &nf(i)).unwrap();
            assert_eq!(root(&s).unwrap(), roots[i as usize], "after removing {i}");
        }
        assert!(s.is_empty());
    }

    #[test]
    fn sorted_batch_witness_verification() {
        let mut s = MemoryStore::default();
        let mut batch: Vec<Key> = (0..64).map(nf).collect();
        batch.sort();
        let old_r = root(&s).unwrap();
        let witnesses = insert_batch_with_witnesses(&mut s, &batch).unwrap();
        let new_r = root(&s).unwrap();
        assert_eq!(
            verify_batch_insert_witnesses(&old_r, &witnesses, true).unwrap(),
            new_r
        );
        // Tampering with any sibling must fail old_root check.
        let mut bad = witnesses.clone();
        if !bad[10].siblings.is_empty() {
            bad[10].siblings[0][0] ^= 1;
            assert!(verify_batch_insert_witnesses(&old_r, &bad, true).is_err());
        }
    }

    #[test]
    fn order_independent() {
        let mut a = MemoryStore::default();
        let mut b = MemoryStore::default();
        for i in 0..50 {
            insert(&mut a, &nf(i)).unwrap();
            insert(&mut b, &nf(49 - i)).unwrap();
        }
        assert_eq!(root(&a).unwrap(), root(&b).unwrap());
        remove(&mut a, &nf(10)).unwrap();
        remove(&mut b, &nf(10)).unwrap();
        assert_eq!(root(&a).unwrap(), root(&b).unwrap());
        assert_eq!(a.len(), b.len());
    }

    #[test]
    fn node_codec() {
        let leaf = SmtNode::Leaf {
            key: [1; KEY_BYTES],
        };
        let br = SmtNode::Branch { hash: [3; 48] };
        assert_eq!(SmtNode::decode(&leaf.encode()), Some(leaf));
        assert_eq!(SmtNode::decode(&br.encode()), Some(br));
        assert_eq!(SmtNode::decode(&[2, 0]), None);
        assert_eq!(NodeKey::of(&[0xff; KEY_BYTES], 3).prefix[0], 0xe0);
    }
}
