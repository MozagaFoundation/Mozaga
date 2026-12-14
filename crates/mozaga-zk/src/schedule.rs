//! Fixed per-shape schedule of Armored Poseidon permutations (1 row per
//! permutation), encoded as periodic columns: capacity IV metadata, opcode
//! selectors, sponge chaining, register load/write flags, public-equality and
//! balance flags.

use armored_poseidon::sponge::DomainTag;
use p3_field::PrimeCharacteristicRing;

use crate::config::{NUM_QUERIES, Val};

pub const TREE_DEPTH: usize = 32;
/// Native Goldilocks field elements per `Hash48` (6 × 64-bit canonical limbs).
pub const HASH_LIMBS: usize = 6;
/// Native Goldilocks field elements per `Nullifier` (3 × 64-bit canonical limbs).
pub const NF_LIMBS: usize = 3;
/// Native Goldilocks field elements per 32-byte secret (5 × 56-bit LE chunks).
pub const KEY_LIMBS: usize = 5;
/// Bit width enforced on every note value (`0 <= V < 2^60`).
pub const VALUE_BITS: usize = 60;
pub const MAX_INPUTS: usize = 4;
pub const MAX_OUTPUTS: usize = 2;

/// Transfer shape: 1–4 inputs, 1–2 outputs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Shape {
    pub n_in: usize,
    pub n_out: usize,
}

impl Shape {
    pub fn transfer(n_in: usize, n_out: usize) -> Option<Self> {
        ((1..=MAX_INPUTS).contains(&n_in) && (1..=MAX_OUTPUTS).contains(&n_out))
            .then_some(Self { n_in, n_out })
    }

    pub fn all() -> Vec<Self> {
        let mut v = Vec::new();
        for n_in in 1..=MAX_INPUTS {
            for n_out in 1..=MAX_OUTPUTS {
                v.push(Self { n_in, n_out });
            }
        }
        v
    }

    pub fn ops(&self) -> Vec<Op> {
        let mut ops = Vec::new();
        for i in 0..self.n_in {
            ops.extend([Op::Ak(i), Op::Pk(i), Op::NiIn(i), Op::CmIn(i), Op::Nf(i)]);
            ops.extend((0..TREE_DEPTH).map(|level| Op::Node(i, level)));
        }
        for j in 0..self.n_out {
            ops.extend([Op::NiOut(j), Op::CmOut(j)]);
        }
        ops
    }

    /// Total Armored Poseidon permutation rows used by all opcodes in this shape.
    pub fn perm_rows(&self) -> usize {
        self.ops().iter().map(|op| op.rows()).sum()
    }

    /// Rows for all permutations plus 1 trailing row, at least the hiding
    /// budget, rounded up to a power of two.
    pub fn height(&self) -> usize {
        let rows = self.perm_rows() + 1;
        rows.max(hiding_budget(NUM_QUERIES)).next_power_of_two()
    }

    pub fn log_height(&self) -> usize {
        self.height().trailing_zeros() as usize
    }

    /// Max consensus proof size; wallets pay fees on it before proving. About
    /// 3–5% above the largest measured zero-grinding PQ Armored Poseidon proof per height.
    pub fn max_proof_bytes(&self) -> usize {
        425_000 + 22_000 * self.log_height().saturating_sub(7)
    }

    /// Public-value layout:
    /// `anchor (6) · nf_i (3 each) · cm_j (6 each) · balance (1) · binding (6)`.
    pub fn num_public_values(&self) -> usize {
        self.pv_binding() + HASH_LIMBS
    }

    pub fn pv_nf(&self, i: usize) -> usize {
        HASH_LIMBS + NF_LIMBS * i
    }

    pub fn pv_cm(&self, j: usize) -> usize {
        self.pv_nf(self.n_in) + HASH_LIMBS * j
    }

    pub fn pv_balance(&self) -> usize {
        self.pv_cm(self.n_out)
    }

    pub fn pv_binding(&self) -> usize {
        self.pv_balance() + 1
    }
}

/// Fewest rows for hiding FRI to stay ZK with `num_queries` queries.
pub fn hiding_budget(num_queries: usize) -> usize {
    2 * (num_queries + 5 * 2) + 1
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Op {
    Ak(usize),
    Pk(usize),
    /// `inner` of input note i.
    NiIn(usize),
    CmIn(usize),
    Nf(usize),
    Node(usize, usize),
    /// `inner` of output note j.
    NiOut(usize),
    CmOut(usize),
}

impl Op {
    /// Number of Armored Poseidon permutations (`RATE = 6`, `MODE_FIXED_FIELDS = 1`)
    /// required by this opcode.
    #[must_use]
    pub const fn rows(self) -> usize {
        match self {
            Self::Ak(_) => 1,
            Self::Pk(_)
            | Self::NiIn(_)
            | Self::CmIn(_)
            | Self::Nf(_)
            | Self::Node(_, _)
            | Self::NiOut(_)
            | Self::CmOut(_) => 2,
        }
    }

    /// Domain tag and exact field-element input length bound into capacity lanes.
    #[must_use]
    pub const fn domain_and_len(self) -> (DomainTag, u64) {
        match self {
            Self::Ak(_) => (DomainTag::NOTE_AK, 5),
            Self::Pk(_) => (DomainTag::NOTE_PK, 11),
            Self::NiIn(_) | Self::NiOut(_) => (DomainTag::NOTE_NI, 11),
            Self::CmIn(_) | Self::CmOut(_) => (DomainTag::NOTE_CM, 11),
            Self::Nf(_) => (DomainTag::NOTE_NF, 9),
            Self::Node(_, _) => (DomainTag::NOTE_ND, 12),
        }
    }
}

/// Periodic (public, fixed) columns.
pub mod pc {
    /// Active on block 0 of every opcode; enforces SAFE capacity IV.
    pub const IS_BLOCK0: usize = 0;
    pub const CAP_TAG_LO: usize = 1;
    pub const CAP_TAG_HI: usize = 2;
    pub const CAP_LEN: usize = 3;
    /// Active on block 0 of every 2-block opcode; enforces sponge chaining into row + 1.
    pub const CHAIN: usize = 4;

    /// Opcode selectors (active on block 0 of the corresponding opcode).
    pub const S_AK: usize = 5;
    pub const S_PK: usize = 6;
    pub const S_NI: usize = 7;
    pub const S_CM_IN: usize = 8;
    pub const S_CM_OUT: usize = 9;
    pub const S_NF: usize = 10;
    pub const S_ND: usize = 11;

    /// Output index `j` hashed by the `CM_OUT` opcode (on block 0).
    pub const JVAL: usize = 12;

    /// Load flags (on last row of previous op): register may change on next row.
    pub const L_KEY: usize = 13;
    pub const L_NOTE: usize = 14;
    pub const L_OUT: usize = 15;
    pub const L_PATH: usize = 16;

    /// Write flags (on last row of op): next row register equals this row's output.
    pub const W_AK: usize = 17;
    pub const W_PK: usize = 18;
    pub const W_CUR: usize = 19;
    pub const W_NF0: usize = 20;

    /// Public equalities (on last row of op).
    pub const E_ANCHOR: usize = 21;
    pub const E_NF: usize = 22; // 4 columns (22..26)
    pub const E_CM: usize = 26; // 2 columns (26..28)

    /// Add/subtract `V` into `BAL` on block 0 of `CmIn` / `CmOut`.
    pub const A_IN: usize = 28;
    pub const A_OUT: usize = 29;

    pub const COUNT: usize = 30;
}

/// Periodic columns for a shape, each `height` long.
pub fn periodic_columns(shape: &Shape) -> Vec<Vec<Val>> {
    let n = shape.height();
    let mut cols = vec![vec![Val::ZERO; n]; pc::COUNT];
    let ops = shape.ops();
    let set =
        |cols: &mut Vec<Vec<Val>>, c: usize, row: usize, v: u64| cols[c][row] = Val::from_u64(v);

    let mut row = 0usize;
    for (p, &op) in ops.iter().enumerate() {
        let rows = op.rows();
        let first = row;
        let last = row + rows - 1;
        let (tag, len) = op.domain_and_len();
        let (tag_lo, tag_hi) = tag.to_capacity_pair();

        set(&mut cols, pc::IS_BLOCK0, first, 1);
        set(&mut cols, pc::CAP_TAG_LO, first, tag_lo);
        set(&mut cols, pc::CAP_TAG_HI, first, tag_hi);
        set(&mut cols, pc::CAP_LEN, first, len);
        if rows == 2 {
            set(&mut cols, pc::CHAIN, first, 1);
        }

        match op {
            Op::Ak(_) => {
                set(&mut cols, pc::S_AK, first, 1);
                set(&mut cols, pc::W_AK, last, 1);
            }
            Op::Pk(_) => {
                set(&mut cols, pc::S_PK, first, 1);
                set(&mut cols, pc::W_PK, last, 1);
            }
            Op::NiIn(_) | Op::NiOut(_) => {
                set(&mut cols, pc::S_NI, first, 1);
                set(&mut cols, pc::W_CUR, last, 1);
            }
            Op::CmIn(_) => {
                set(&mut cols, pc::S_CM_IN, first, 1);
                set(&mut cols, pc::A_IN, first, 1);
                set(&mut cols, pc::W_CUR, last, 1);
            }
            Op::Nf(i) => {
                set(&mut cols, pc::S_NF, first, 1);
                set(&mut cols, pc::E_NF + i, last, 1);
                if i == 0 {
                    set(&mut cols, pc::W_NF0, last, 1);
                }
            }
            Op::Node(_, level) => {
                set(&mut cols, pc::S_ND, first, 1);
                set(&mut cols, pc::W_CUR, last, 1);
                if level == TREE_DEPTH - 1 {
                    set(&mut cols, pc::E_ANCHOR, last, 1);
                }
            }
            Op::CmOut(j) => {
                set(&mut cols, pc::S_CM_OUT, first, 1);
                set(&mut cols, pc::JVAL, first, j as u64);
                set(&mut cols, pc::A_OUT, first, 1);
                set(&mut cols, pc::E_CM + j, last, 1);
            }
        }

        match ops.get(p + 1) {
            Some(Op::Ak(_)) => set(&mut cols, pc::L_KEY, last, 1),
            Some(Op::NiIn(_)) => set(&mut cols, pc::L_NOTE, last, 1),
            Some(Op::Node(..)) => set(&mut cols, pc::L_PATH, last, 1),
            Some(Op::NiOut(_)) => set(&mut cols, pc::L_OUT, last, 1),
            _ => {}
        }

        row += rows;
    }
    cols
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn heights_and_counts() {
        let want = [
            ((1, 1), 77, 128),
            ((1, 2), 81, 128),
            ((2, 1), 150, 256),
            ((2, 2), 154, 256),
            ((3, 1), 223, 256),
            ((3, 2), 227, 256),
            ((4, 1), 296, 512),
            ((4, 2), 300, 512),
        ];
        for ((n_in, n_out), perm_rows, height) in want {
            let s = Shape::transfer(n_in, n_out).unwrap();
            assert_eq!((s.perm_rows(), s.height()), (perm_rows, height), "{s:?}");
            assert!(s.height() >= hiding_budget(NUM_QUERIES));
        }
        assert_eq!(Shape::all().len(), 8);
        assert!(Shape::transfer(0, 1).is_none() && Shape::transfer(5, 1).is_none());
    }
}
