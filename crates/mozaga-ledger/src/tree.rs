//! Append-only commitment tree of depth 32 (PROTOCOL_V2 §4.1), kept as a
//! frontier (one node per level), plus wallet witnesses.

use std::sync::OnceLock;

use mozaga_primitives::note::tree_node;
use mozaga_primitives::{CodecError, Hash48, Reader};

pub const DEPTH: usize = 32;
pub const MAX_LEAVES: u64 = 1 << DEPTH;

/// `E_0 = 0^48`, `E_{i+1} = node(E_i, E_i)`.
pub fn empty_root(level: usize) -> Hash48 {
    static ROOTS: OnceLock<[Hash48; DEPTH + 1]> = OnceLock::new();
    ROOTS.get_or_init(|| {
        let mut r = [[0u8; 48]; DEPTH + 1];
        for i in 0..DEPTH {
            r[i + 1] = tree_node(&r[i], &r[i]);
        }
        r
    })[level]
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("commitment tree is full")]
pub struct TreeFull;

#[derive(Clone, PartialEq, Eq)]
pub struct CommitmentTree {
    size: u64,
    /// `left[i]`: full left subtree at level `i`, set when bit `i` of `size` is.
    left: [Hash48; DEPTH],
}

impl core::fmt::Debug for CommitmentTree {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "CommitmentTree(size={})", self.size)
    }
}

impl Default for CommitmentTree {
    fn default() -> Self {
        Self::new()
    }
}

impl CommitmentTree {
    pub fn new() -> Self {
        Self {
            size: 0,
            left: [[0u8; 48]; DEPTH],
        }
    }

    pub fn size(&self) -> u64 {
        self.size
    }

    /// The last of the 2^32 slots stays empty, so the top level is never full.
    pub fn append(&mut self, leaf: Hash48) -> Result<(), TreeFull> {
        self.append_bounded(leaf, MAX_LEAVES - 1)
    }

    fn append_bounded(&mut self, leaf: Hash48, capacity: u64) -> Result<(), TreeFull> {
        if self.size >= capacity {
            return Err(TreeFull);
        }
        let mut node = leaf;
        let mut level = 0;
        while self.size >> level & 1 == 1 {
            node = tree_node(&self.left[level], &node);
            self.left[level] = [0u8; 48];
            level += 1;
        }
        if level < DEPTH {
            self.left[level] = node;
        }
        self.size += 1;
        Ok(())
    }

    pub fn root(&self) -> Hash48 {
        self.root_at(DEPTH)
    }

    /// Root as a subtree of height `depth`. Needs `size <= 2^depth`.
    fn root_at(&self, depth: usize) -> Hash48 {
        if depth < DEPTH && self.size == 1 << depth {
            return self.left[depth];
        }
        let mut node = empty_root(0);
        for level in 0..depth {
            node = if self.size >> level & 1 == 1 {
                tree_node(&self.left[level], &node)
            } else {
                tree_node(&node, &empty_root(level))
            };
        }
        node
    }

    /// `LE64(size) || left[i]` for each set bit `i`, ascending.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = self.size.to_le_bytes().to_vec();
        for (i, l) in self.left.iter().enumerate() {
            if self.size >> i & 1 == 1 {
                out.extend_from_slice(l);
            }
        }
        out
    }

    pub fn decode_from(r: &mut Reader<'_>) -> Result<Self, CodecError> {
        let size = r.u64()?;
        if size > MAX_LEAVES {
            return Err(CodecError::Invalid("tree size"));
        }
        let mut t = Self {
            size,
            left: [[0u8; 48]; DEPTH],
        };
        for i in 0..DEPTH {
            if size >> i & 1 == 1 {
                t.left[i] = r.array()?;
            }
        }
        Ok(t)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, CodecError> {
        let mut r = Reader::new(bytes);
        let t = Self::decode_from(&mut r)?;
        r.finish()?;
        Ok(t)
    }
}

/// Auth path of one leaf: sibling per level, bottom up.
#[derive(Clone, PartialEq, Eq)]
pub struct MerklePath {
    pub position: u64,
    pub siblings: [Hash48; DEPTH],
}

impl core::fmt::Debug for MerklePath {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "MerklePath(position={})", self.position)
    }
}

impl MerklePath {
    pub fn root(&self, leaf: &Hash48) -> Hash48 {
        let mut node = *leaf;
        for (level, sib) in self.siblings.iter().enumerate() {
            node = if self.position >> level & 1 == 1 {
                tree_node(sib, &node)
            } else {
                tree_node(&node, sib)
            };
        }
        node
    }
}

/// Tracks one leaf's auth path as later leaves are appended.
#[derive(Clone, PartialEq, Eq)]
pub struct Witness {
    position: u64,
    leaf: Hash48,
    siblings: [Hash48; DEPTH],
    /// Level of the right sibling being filled, if any.
    cursor_level: Option<usize>,
    cursor: CommitmentTree,
}

impl core::fmt::Debug for Witness {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "Witness(position={})", self.position)
    }
}

fn next_zero_bit(position: u64, from: usize) -> Option<usize> {
    (from..DEPTH).find(|&l| position >> l & 1 == 0)
}

impl Witness {
    /// Witness for `leaf` as the next leaf of `tree`. Call before appending it.
    pub fn for_next_leaf(tree: &CommitmentTree, leaf: Hash48) -> Self {
        let position = tree.size;
        let mut siblings = [[0u8; 48]; DEPTH];
        for (level, s) in siblings.iter_mut().enumerate() {
            *s = if position >> level & 1 == 1 {
                tree.left[level]
            } else {
                empty_root(level)
            };
        }
        Self {
            position,
            leaf,
            siblings,
            cursor_level: next_zero_bit(position, 0),
            cursor: CommitmentTree::new(),
        }
    }

    pub fn position(&self) -> u64 {
        self.position
    }

    pub fn leaf(&self) -> &Hash48 {
        &self.leaf
    }

    /// Records a leaf appended after this witness's leaf.
    pub fn append(&mut self, leaf: Hash48) -> Result<(), TreeFull> {
        let level = self.cursor_level.ok_or(TreeFull)?;
        self.cursor.append_bounded(leaf, 1 << level)?;
        if self.cursor.size == 1 << level {
            self.siblings[level] = self.cursor.root_at(level);
            self.cursor = CommitmentTree::new();
            self.cursor_level = next_zero_bit(self.position, level + 1);
        }
        Ok(())
    }

    pub fn path(&self) -> MerklePath {
        let mut siblings = self.siblings;
        if let Some(level) = self.cursor_level {
            siblings[level] = self.cursor.root_at(level);
        }
        MerklePath {
            position: self.position,
            siblings,
        }
    }

    pub fn root(&self) -> Hash48 {
        self.path().root(&self.leaf)
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = self.position.to_le_bytes().to_vec();
        out.extend_from_slice(&self.leaf);
        for s in &self.siblings {
            out.extend_from_slice(s);
        }
        out.push(self.cursor_level.map_or(u8::MAX, |l| l as u8));
        out.extend_from_slice(&self.cursor.encode());
        out
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, CodecError> {
        let mut r = Reader::new(bytes);
        let position = r.u64()?;
        if position >= MAX_LEAVES {
            return Err(CodecError::Invalid("witness position"));
        }
        let leaf = r.array()?;
        let mut siblings = [[0u8; 48]; DEPTH];
        for s in siblings.iter_mut() {
            *s = r.array()?;
        }
        let cursor_level = match r.u8()? {
            u8::MAX => None,
            l if (l as usize) < DEPTH && position >> l & 1 == 0 => Some(l as usize),
            _ => return Err(CodecError::Invalid("witness cursor")),
        };
        let cursor = CommitmentTree::decode_from(&mut r)?;
        if cursor_level.is_some_and(|l| cursor.size >= 1 << l) {
            return Err(CodecError::Invalid("witness cursor size"));
        }
        r.finish()?;
        Ok(Self {
            position,
            leaf,
            siblings,
            cursor_level,
            cursor,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn leaf(i: u64) -> Hash48 {
        let mut l = [0u8; 48];
        l[..8].copy_from_slice(&i.to_le_bytes());
        l[47] = 1;
        l
    }

    fn naive_root(leaves: &[Hash48]) -> Hash48 {
        let mut level: Vec<Hash48> = leaves.to_vec();
        for depth in 0..DEPTH {
            if level.is_empty() {
                return empty_root(DEPTH);
            }
            if level.len() % 2 == 1 {
                level.push(empty_root(depth));
            }
            level = level.chunks(2).map(|p| tree_node(&p[0], &p[1])).collect();
        }
        level[0]
    }

    #[test]
    fn frontier_matches_naive_tree() {
        let mut t = CommitmentTree::new();
        let mut leaves = Vec::new();
        assert_eq!(t.root(), empty_root(DEPTH));
        for i in 0..70 {
            leaves.push(leaf(i));
            t.append(leaf(i)).unwrap();
            assert_eq!(t.root(), naive_root(&leaves), "size {}", i + 1);
            assert_eq!(CommitmentTree::decode(&t.encode()).unwrap(), t);
        }
    }

    #[test]
    fn witnesses_track_root() {
        let total = 67;
        let mut t = CommitmentTree::new();
        let mut witnesses: Vec<Witness> = Vec::new();
        for i in 0..total {
            let w = Witness::for_next_leaf(&t, leaf(i));
            for existing in witnesses.iter_mut() {
                existing.append(leaf(i)).unwrap();
            }
            t.append(leaf(i)).unwrap();
            witnesses.push(w);
            for w in &witnesses {
                assert_eq!(w.root(), t.root(), "leaf {} after {}", w.position(), i);
            }
        }
        for w in &witnesses {
            let back = Witness::decode(&w.encode()).unwrap();
            assert_eq!(&back, w);
            assert_eq!(w.path().root(w.leaf()), t.root());
        }
    }

    #[test]
    fn decode_rejects_garbage() {
        let mut bytes = CommitmentTree::new().encode();
        bytes[7] = 0xff;
        assert!(CommitmentTree::decode(&bytes).is_err());
        let mut t = CommitmentTree::new();
        t.append(leaf(0)).unwrap();
        let mut b = t.encode();
        b.push(0);
        assert!(CommitmentTree::decode(&b).is_err());
    }
}
