//! Constraint families for Armored Poseidon `SpendAir`, classified purely
//! from the variables each constraint reads (never by position in `eval`).

use std::collections::BTreeMap;

use armored_poseidon::air::perm_air;

use super::program::{Leaf, Program};
use crate::air::reg;
use crate::schedule::{VALUE_BITS, pc};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Family {
    /// Cubic S-box auxiliary constraint `y_i - x_i^3 = 0` inside `perm_air`.
    PoseidonSbox,
    /// Post-round state / partial-round S-box output constraint inside `perm_air`.
    PoseidonRound,
    /// SAFE capacity-6 IV binding on block 0 of every opcode.
    CapacityIv,
    /// Capacity chaining `next.inp[6..12] == cur.out[6..12]` across 2-block opcodes.
    SpongeChain,
    /// Boolean constraint `dir * (dir - 1) = 0`.
    DirBool,
    /// Opcode rate input binding (AK, PK, NI, CM_IN, CM_OUT, NF, ND).
    Opcode,
    /// Register persistence across transitions unless loaded or written.
    RegisterHold,
    /// Written register takes the permutation's digest limb.
    RegisterWrite,
    /// Boolean bit constraint `VBITS[i] * (VBITS[i] - 1) = 0`.
    ValueBits,
    /// Value reconstruction `V - sum_{i=0}^{59} 2^i * VBITS[i] = 0`.
    ValueRange,
    /// Digest equals public anchor, nullifier, or output commitment.
    PublicEq,
    /// Balance initialization, accumulation, and final fee conservation.
    Balance,
}

impl Family {
    pub const ALL: [Self; 12] = [
        Self::PoseidonSbox,
        Self::PoseidonRound,
        Self::CapacityIv,
        Self::SpongeChain,
        Self::DirBool,
        Self::Opcode,
        Self::RegisterHold,
        Self::RegisterWrite,
        Self::ValueBits,
        Self::ValueRange,
        Self::PublicEq,
        Self::Balance,
    ];
}

fn is_reg(c: usize) -> bool {
    (reg::ASK..reg::END).contains(&c)
}

fn is_perm(c: usize) -> bool {
    c < perm_air::PERM_WIDTH
}

fn is_perm_output(c: usize) -> bool {
    (perm_air::COL_OUTPUT..perm_air::COL_OUTPUT + armored_poseidon::WIDTH).contains(&c)
}

fn is_sbox_aux_col(c: usize) -> bool {
    if (perm_air::COL_INIT_FULL..perm_air::COL_PARTIAL).contains(&c) {
        let rel = (c - perm_air::COL_INIT_FULL) % perm_air::FULL_ROUND_COLS;
        return rel < armored_poseidon::WIDTH;
    }
    if (perm_air::COL_PARTIAL..perm_air::COL_TERM_FULL).contains(&c) {
        let rel = (c - perm_air::COL_PARTIAL) % perm_air::PARTIAL_ROUND_COLS;
        return rel == 0;
    }
    if (perm_air::COL_TERM_FULL..perm_air::PERM_WIDTH).contains(&c) {
        let rel = (c - perm_air::COL_TERM_FULL) % perm_air::FULL_ROUND_COLS;
        return rel < armored_poseidon::WIDTH;
    }
    false
}

/// Classify one constraint by the set of leaves it reads.
pub fn family(leaves: &[Leaf]) -> Option<Family> {
    let mut locals = Vec::new();
    let mut nexts = Vec::new();
    let mut periodics = Vec::new();
    let mut public = false;
    for l in leaves {
        match *l {
            Leaf::Local(c) => locals.push(c),
            Leaf::Next(c) => nexts.push(c),
            Leaf::Periodic(i) => periodics.push(i),
            Leaf::Public(_) => public = true,
            _ => {}
        }
    }

    let has_per = |p: usize| periodics.contains(&p);
    let any_opcode = periodics
        .iter()
        .any(|&i| (pc::S_AK..=pc::S_ND).contains(&i));
    let vbit = |c: usize| (reg::VBITS..reg::VBITS + VALUE_BITS).contains(&c);

    if any_opcode {
        return Some(Family::Opcode);
    }
    if has_per(pc::IS_BLOCK0) {
        return Some(Family::CapacityIv);
    }
    if has_per(pc::CHAIN) {
        return Some(Family::SpongeChain);
    }
    if locals.contains(&reg::BAL) || nexts.contains(&reg::BAL) {
        return Some(Family::Balance);
    }
    if public {
        return Some(Family::PublicEq);
    }
    if nexts.iter().any(|&c| is_reg(c)) {
        return if locals.iter().any(|&c| is_perm_output(c)) {
            Some(Family::RegisterWrite)
        } else {
            Some(Family::RegisterHold)
        };
    }
    if locals == [reg::DIR] && nexts.is_empty() {
        return Some(Family::DirBool);
    }
    if locals.len() == 1 && vbit(locals[0]) && nexts.is_empty() {
        return Some(Family::ValueBits);
    }
    if locals.contains(&reg::V) && locals.iter().any(|&c| vbit(c)) && nexts.is_empty() {
        return Some(Family::ValueRange);
    }
    if nexts.is_empty() && !locals.is_empty() && locals.iter().all(|&c| is_perm(c)) {
        // Every `perm_air` constraint is either an S-box cubic aux (`y - x^3 = 0`)
        // or a post-round / partial-output binding (`post - expr = 0`).
        // The highest column index touched in a `y - x^3` constraint is an aux col,
        // whereas in a post-round / s0_post constraint it is a post-state col.
        let max_col = *locals.iter().max()?;
        return if is_sbox_aux_col(max_col) {
            Some(Family::PoseidonSbox)
        } else {
            Some(Family::PoseidonRound)
        };
    }
    None
}

pub fn classify(prog: &Program) -> Vec<Option<Family>> {
    (0..prog.roots.len())
        .map(|i| family(&prog.leaves(i)))
        .collect()
}

pub fn counts(fams: &[Option<Family>]) -> BTreeMap<Option<Family>, usize> {
    let mut m = BTreeMap::new();
    for &f in fams {
        *m.entry(f).or_insert(0) += 1;
    }
    m
}
