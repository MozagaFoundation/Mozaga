//! F2 symbolic wiring & dataflow equivalence checker for Armored Poseidon `SpendAir`.
//!
//! Operates DIRECTLY on the compiled symbolic constraint graph [`Program`] emitted by
//! `SpendAir::eval` — NOT on concrete witness traces.
//!
//! By substituting a fixed boolean assignment for Merkle `DIR ∈ {0, 1}` on every `Node` row,
//! EVERY non-Poseidon, non-boolean constraint (`CapacityIv`, `SpongeChain`, `Opcode`,
//! `RegisterHold`, `RegisterWrite`, `PublicEq`, `Balance`, `ValueRange`) reduces to an exact
//! affine equation `c_0 + sum_i a_i * v_i == 0` over Goldilocks `Val`.
//!
//! From ONLY those emitted affine equations, this module:
//! 1. Builds exact symbolic equivalence classes (Union-Find over trace cells, public values,
//!    and field constants),
//! 2. Verifies every PROTOCOL_V2 §5.1 dataflow & wiring invariant across ALL 8 shapes and
//!    multiple `DIR` patterns (all-0, all-1, alternating),
//! 3. Proves symbolically that `0 + sum_i V_in_i - sum_j V_out_j == Pub(pv_balance)`,
//! 4. Confirms cross-input register isolation (`ASK_i`, `NK_i`, `SEED_i`, `R_i` are distinct),
//! 5. Runs negative controls: dropping single constraints from each non-Poseidon family
//!    MUST cause the symbolic checker to fail!

use std::collections::{BTreeMap, BTreeSet};

use armored_poseidon::air::perm_air;
use armored_poseidon::sponge::MODE_FIXED_FIELDS;
use p3_field::{Field, PrimeCharacteristicRing};

use super::families::{Family, classify};
use super::program::{Leaf, Node, Program};
use crate::air::{SpendAir, reg};
use crate::config::Val;
use crate::schedule::{HASH_LIMBS, KEY_LIMBS, NF_LIMBS, Op, Shape, TREE_DEPTH, VALUE_BITS};

/// Symbolic variable in the affine constraint system.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum SymVar {
    Cell(usize, usize),
    Pub(usize),
}

/// Exact affine expression: `constant + sum_v coeffs[v] * v`.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Affine {
    constant: Val,
    terms: BTreeMap<SymVar, Val>,
}

impl Affine {
    fn from_const(c: Val) -> Self {
        Self {
            constant: c,
            terms: BTreeMap::new(),
        }
    }

    fn from_var(v: SymVar) -> Self {
        let mut terms = BTreeMap::new();
        terms.insert(v, Val::ONE);
        Self {
            constant: Val::ZERO,
            terms,
        }
    }

    fn is_zero(&self) -> bool {
        self.constant == Val::ZERO && self.terms.is_empty()
    }

    fn is_const(&self) -> Option<Val> {
        self.terms.is_empty().then_some(self.constant)
    }

    fn add(&self, rhs: &Self) -> Self {
        let mut out = self.clone();
        out.constant += rhs.constant;
        for (&v, &c) in &rhs.terms {
            let entry = out.terms.entry(v).or_insert(Val::ZERO);
            *entry += c;
            if *entry == Val::ZERO {
                out.terms.remove(&v);
            }
        }
        out
    }

    fn neg(&self) -> Self {
        Self {
            constant: -self.constant,
            terms: self.terms.iter().map(|(&v, &c)| (v, -c)).collect(),
        }
    }

    fn sub(&self, rhs: &Self) -> Self {
        self.add(&rhs.neg())
    }

    fn scale(&self, s: Val) -> Self {
        if s == Val::ZERO {
            return Self::from_const(Val::ZERO);
        }
        Self {
            constant: self.constant * s,
            terms: self.terms.iter().map(|(&v, &c)| (v, c * s)).collect(),
        }
    }

    fn mul(&self, rhs: &Self) -> Result<Self, String> {
        if let Some(c) = self.is_const() {
            Ok(rhs.scale(c))
        } else if let Some(c) = rhs.is_const() {
            Ok(self.scale(c))
        } else {
            Err(format!("unexpected non-linear product: {self:?} * {rhs:?}"))
        }
    }
}

/// Union-Find over `SymVar` with optional pinned field constant per equivalence class.
#[derive(Default)]
struct Equiv {
    parent: BTreeMap<SymVar, SymVar>,
    pinned: BTreeMap<SymVar, Val>,
}

impl Equiv {
    fn find(&mut self, x: SymVar) -> SymVar {
        let p = *self.parent.entry(x).or_insert(x);
        if p == x {
            return x;
        }
        let r = self.find(p);
        self.parent.insert(x, r);
        r
    }

    fn unify_vars(&mut self, a: SymVar, b: SymVar) -> Result<(), String> {
        let ra = self.find(a);
        let rb = self.find(b);
        if ra == rb {
            return Ok(());
        }
        match (self.pinned.get(&ra).copied(), self.pinned.get(&rb).copied()) {
            (Some(ca), Some(cb)) if ca != cb => {
                return Err(format!("contradictory constants {ca:?} != {cb:?}"));
            }
            (Some(c), None) => {
                self.pinned.insert(rb, c);
            }
            _ => {}
        }
        self.parent.insert(ra, rb);
        Ok(())
    }

    fn unify_const(&mut self, a: SymVar, val: Val) -> Result<(), String> {
        let r = self.find(a);
        if let Some(existing) = self.pinned.get(&r).copied() {
            if existing != val {
                return Err(format!(
                    "contradictory const on {a:?}: {existing:?} != {val:?}"
                ));
            }
        } else {
            self.pinned.insert(r, val);
        }
        Ok(())
    }

    fn same(&mut self, a: SymVar, b: SymVar) -> bool {
        let ra = self.find(a);
        let rb = self.find(b);
        if ra == rb {
            return true;
        }
        matches!(
            (self.pinned.get(&ra), self.pinned.get(&rb)),
            (Some(ca), Some(cb)) if ca == cb
        )
    }

    fn const_of(&mut self, a: SymVar) -> Option<Val> {
        let r = self.find(a);
        self.pinned.get(&r).copied()
    }
}

/// Evaluate all active non-Poseidon, non-boolean constraints of `prog` across all rows
/// for a fixed boolean direction vector `dirs` (length `height`), skipping any constraint
/// index in `drop_constraints` (for negative controls).
fn extract_affine_equations(
    air: &SpendAir,
    prog: &Program,
    fams: &[Option<Family>],
    dirs: &[bool],
    drop_constraints: &BTreeSet<usize>,
) -> Result<Vec<(usize, Family, Affine)>, String> {
    let h = air.shape.height();
    let mut eqs = Vec::new();
    let n_nodes = prog.nodes.len();

    // Precompute which constraint roots to extract.
    let active_roots: Vec<(usize, Family, u32)> = prog
        .roots
        .iter()
        .enumerate()
        .filter_map(|(idx, &root)| {
            if drop_constraints.contains(&idx) {
                return None;
            }
            let fam = fams[idx]?;
            match fam {
                Family::PoseidonSbox
                | Family::PoseidonRound
                | Family::DirBool
                | Family::ValueBits => None,
                _ => Some((idx, fam, root)),
            }
        })
        .collect();

    // Mark only nodes reachable from `active_roots` so we don't evaluate perm_air's cubic DAG!
    let mut needed = vec![false; n_nodes];
    for &(_, _, root) in &active_roots {
        needed[root as usize] = true;
    }
    for i in (0..n_nodes).rev() {
        if !needed[i] {
            continue;
        }
        match prog.nodes[i] {
            Node::Add(a, b) | Node::Sub(a, b) | Node::Mul(a, b) => {
                needed[a as usize] = true;
                needed[b as usize] = true;
            }
            Node::Neg(a) => needed[a as usize] = true,
            Node::Leaf(_) => {}
        }
    }

    let periodic = air.periodic();
    for r in 0..h {
        let mut vals: Vec<Option<Affine>> = vec![None; n_nodes];
        for i in 0..n_nodes {
            if !needed[i] {
                continue;
            }
            let v = match prog.nodes[i] {
                Node::Leaf(leaf) => match leaf {
                    Leaf::Local(c) => {
                        if c == reg::DIR {
                            Affine::from_const(Val::from_bool(dirs[r]))
                        } else {
                            Affine::from_var(SymVar::Cell(r, c))
                        }
                    }
                    Leaf::Next(c) => {
                        let nr = (r + 1) % h;
                        if c == reg::DIR {
                            Affine::from_const(Val::from_bool(dirs[nr]))
                        } else {
                            Affine::from_var(SymVar::Cell(nr, c))
                        }
                    }
                    Leaf::Periodic(p) => Affine::from_const(periodic[p][r]),
                    Leaf::Public(p) => Affine::from_var(SymVar::Pub(p)),
                    Leaf::IsFirstRow => Affine::from_const(Val::from_bool(r == 0)),
                    Leaf::IsLastRow => Affine::from_const(Val::from_bool(r + 1 == h)),
                    Leaf::IsTransition => Affine::from_const(Val::from_bool(r + 1 != h)),
                    Leaf::Const(c) => Affine::from_const(c),
                },
                Node::Add(a, b) => vals[a as usize]
                    .as_ref()
                    .unwrap()
                    .add(vals[b as usize].as_ref().unwrap()),
                Node::Sub(a, b) => vals[a as usize]
                    .as_ref()
                    .unwrap()
                    .sub(vals[b as usize].as_ref().unwrap()),
                Node::Neg(a) => vals[a as usize].as_ref().unwrap().neg(),
                Node::Mul(a, b) => vals[a as usize]
                    .as_ref()
                    .unwrap()
                    .mul(vals[b as usize].as_ref().unwrap())?,
            };
            vals[i] = Some(v);
        }
        for &(_, fam, root) in &active_roots {
            let expr = vals[root as usize].as_ref().unwrap();
            if !expr.is_zero() {
                eqs.push((r, fam, expr.clone()));
            }
        }
    }
    Ok(eqs)
}

/// Normalize a 3-term sponge-block1 equation `nxt_inp(k) - out(k) - msg == 0` into `msg`.
/// Returns `Ok(msg)` where `msg` is either a `SymVar` or a `Val` constant.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MsgAtom {
    Var(SymVar),
    Const(Val),
}

fn check_wiring_for_shape(
    shape: Shape,
    dirs_pattern: &[bool],
    drop_constraints: &BTreeSet<usize>,
) -> Result<(), String> {
    let air = SpendAir::new(shape);
    let prog = Program::new(&air);
    let fams = classify(&prog);
    let h = shape.height();
    let dirs: Vec<bool> = (0..h)
        .map(|r| dirs_pattern[r % dirs_pattern.len()])
        .collect();

    let eqs = extract_affine_equations(&air, &prog, &fams, &dirs, drop_constraints)?;

    // 1. Build equivalence classes from all 1-var (`a*x + c = 0`) and 2-var (`a*x + b*y = 0, a+b=0`) equations.
    let mut eqv = Equiv::default();
    // Map `(row_b0, lane)` -> extracted absorbed block-1 message atom from `nxt_inp(k) - out(k) - msg = 0`.
    let mut b1_msgs: BTreeMap<(usize, usize), MsgAtom> = BTreeMap::new();
    // Map `row` -> verified value-range equation `V(r) == sum 2^b VBITS[b](r)`.
    let mut vrange_rows: BTreeSet<usize> = BTreeSet::new();
    // Map `row` -> balance transition delta `BAL(r+1) - BAL(r) == delta`.
    let mut bal_deltas: BTreeMap<usize, Affine> = BTreeMap::new();

    for (r, fam, expr) in &eqs {
        // Check 1-term constant pinning: `c0 + a * v == 0` => `v = -c0 / a`.
        if expr.terms.len() == 1 {
            let (&v, &a) = expr.terms.iter().next().unwrap();
            let val = (-expr.constant) * a.inverse();
            eqv.unify_const(v, val)?;
            continue;
        }
        // Check 2-term pure equality: `a * x - a * y == 0` (constant == 0).
        if expr.terms.len() == 2 && expr.constant == Val::ZERO {
            let mut it = expr.terms.iter();
            let (&v1, &a1) = it.next().unwrap();
            let (&v2, &a2) = it.next().unwrap();
            if a1 + a2 == Val::ZERO {
                if *fam == Family::Balance {
                    // Could be `BAL(H-1) - Pub(pv_bal) == 0` OR `BAL(r+1) - BAL(r) == 0`.
                    let c_cur = SymVar::Cell(*r, reg::BAL);
                    let c_nxt = SymVar::Cell(*r + 1, reg::BAL);
                    if (v1 == c_cur && v2 == c_nxt) || (v1 == c_nxt && v2 == c_cur) {
                        bal_deltas.insert(*r, Affine::from_const(Val::ZERO));
                    }
                }
                eqv.unify_vars(v1, v2)?;
                continue;
            }
        }
        // Check sponge block-1 constant absorption: `a * (nxt_inp - out - c) == 0`.
        if *fam == Family::Opcode && expr.terms.len() == 2 && expr.constant != Val::ZERO {
            for k in 0..armored_poseidon::RATE {
                let ni = SymVar::Cell(*r + 1, perm_air::COL_INPUT + k);
                let oo = SymVar::Cell(*r, perm_air::COL_OUTPUT + k);
                if let (Some(&ani), Some(&aoo)) = (expr.terms.get(&ni), expr.terms.get(&oo))
                    && ani + aoo == Val::ZERO
                {
                    // `ani * (ni - oo) + c = 0` => `ni - oo = -c / ani`
                    let msg_c = (-expr.constant) * ani.inverse();
                    b1_msgs.insert((*r, k), MsgAtom::Const(msg_c));
                }
            }
            continue;
        }
        // Check sponge block-1 variable absorption: `a * (nxt_inp - out - var) == 0`.
        if *fam == Family::Opcode && expr.terms.len() == 3 && expr.constant == Val::ZERO {
            for k in 0..armored_poseidon::RATE {
                let ni = SymVar::Cell(*r + 1, perm_air::COL_INPUT + k);
                let oo = SymVar::Cell(*r, perm_air::COL_OUTPUT + k);
                if let (Some(&ani), Some(&aoo)) = (expr.terms.get(&ni), expr.terms.get(&oo))
                    && ani + aoo == Val::ZERO
                    && let Some((&mv, &am)) = expr.terms.iter().find(|&(&v, _)| v != ni && v != oo)
                    && am == aoo
                {
                    b1_msgs.insert((*r, k), MsgAtom::Var(mv));
                }
            }
            continue;
        }
        // Check zero-absorption block-1 lanes (`nxt_inp - out == 0` on `Nf` lanes 4, 5).
        // (Already unified by 2-term branch above; we'll check `eqv.same(ni, oo)` below.)

        // Check `Balance` transition with `V`: `nxt(BAL) - cur(BAL) -/+ cur(V) == 0`.
        if *fam == Family::Balance && expr.terms.len() == 3 && expr.constant == Val::ZERO {
            let c_cur = SymVar::Cell(*r, reg::BAL);
            let c_nxt = SymVar::Cell(*r + 1, reg::BAL);
            let c_v = SymVar::Cell(*r, reg::V);
            if let (Some(&an), Some(&ac), Some(&av)) = (
                expr.terms.get(&c_nxt),
                expr.terms.get(&c_cur),
                expr.terms.get(&c_v),
            ) && an + ac == Val::ZERO
            {
                // `an * (nxt - cur) + av * V = 0` => `nxt - cur = (-av / an) * V`
                let coeff = (-av) * an.inverse();
                let mut terms = BTreeMap::new();
                terms.insert(c_v, coeff);
                bal_deltas.insert(
                    *r,
                    Affine {
                        constant: Val::ZERO,
                        terms,
                    },
                );
            }
            continue;
        }

        // Check `ValueRange`: `V(r) - sum_{b=0}^{59} 2^b VBITS[b](r) == 0`.
        if *fam == Family::ValueRange
            && expr.constant == Val::ZERO
            && expr.terms.len() == VALUE_BITS + 1
        {
            let c_v = SymVar::Cell(*r, reg::V);
            if let Some(&av) = expr.terms.get(&c_v) {
                let mut ok = true;
                for b in 0..VALUE_BITS {
                    let want = -av * Val::from_u64(1u64 << b);
                    if expr.terms.get(&SymVar::Cell(*r, reg::VBITS + b)) != Some(&want) {
                        ok = false;
                        break;
                    }
                }
                if ok {
                    vrange_rows.insert(*r);
                }
            }
        }
    }

    // Helper assertions
    let require_eq = |eqv: &mut Equiv, a: SymVar, b: SymVar, msg: &str| -> Result<(), String> {
        if !eqv.same(a, b) {
            return Err(format!(
                "{shape:?}: wiring mismatch ({msg}): {a:?} != {b:?}"
            ));
        }
        Ok(())
    };
    let require_const = |eqv: &mut Equiv, a: SymVar, want: Val, msg: &str| -> Result<(), String> {
        if eqv.const_of(a) != Some(want) {
            return Err(format!(
                "{shape:?}: const mismatch ({msg}): {a:?} = {:?}, want {want:?}",
                eqv.const_of(a)
            ));
        }
        Ok(())
    };
    let require_b1_var =
        |eqv: &mut Equiv, r: usize, k: usize, want: SymVar, msg: &str| -> Result<(), String> {
            match b1_msgs.get(&(r, k)).copied() {
                Some(MsgAtom::Var(got)) if eqv.same(got, want) => Ok(()),
                other => Err(format!(
                    "{shape:?}: b1 var mismatch ({msg}) at ({r},{k}): got {other:?}, want {want:?}"
                )),
            }
        };
    let require_b1_const = |eqv: &mut Equiv,
                            r: usize,
                            k: usize,
                            want: Val,
                            msg: &str|
     -> Result<(), String> {
        if want == Val::ZERO {
            // `nxt_inp(k) - out(k) == 0` -> unified in `eqv`
            let ni = SymVar::Cell(r + 1, perm_air::COL_INPUT + k);
            let oo = SymVar::Cell(r, perm_air::COL_OUTPUT + k);
            if eqv.same(ni, oo) {
                return Ok(());
            }
        }
        match b1_msgs.get(&(r, k)).copied() {
            Some(MsgAtom::Const(got)) if got == want => Ok(()),
            other => Err(format!(
                "{shape:?}: b1 const mismatch ({msg}) at ({r},{k}): got {other:?}, want {want:?}"
            )),
        }
    };

    // 2. Verify ValueRange on EVERY row 0..H.
    for r in 0..h {
        if !vrange_rows.contains(&r) {
            return Err(format!("{shape:?}: missing ValueRange on row {r}"));
        }
    }

    // 3. Walk every opcode in the schedule and verify SAFE IV, chaining, rate wiring,
    //    register handoffs, and public output bindings!
    let mut row = 0usize;
    let mut ak_out: Vec<[SymVar; HASH_LIMBS]> = Vec::new();
    let mut ask_vars: Vec<SymVar> = Vec::new();
    let mut nk_vars: Vec<SymVar> = Vec::new();
    let mut seed_vars: Vec<SymVar> = Vec::new();
    let mut r_in_vars: Vec<SymVar> = Vec::new();
    let mut nf0_out: Option<[SymVar; NF_LIMBS]> = None;
    let mut in_v_vars: Vec<SymVar> = Vec::new();
    let mut out_v_vars: Vec<SymVar> = Vec::new();
    let mut prev_cur_out: Option<[SymVar; HASH_LIMBS]> = None;
    let mut cm_in_out: Option<[SymVar; HASH_LIMBS]> = None;

    for op in shape.ops() {
        let rows = op.rows();
        let last = row + rows - 1;
        let (tag, len) = op.domain_and_len();
        let (tag_lo, tag_hi) = tag.to_capacity_pair();

        // SAFE capacity-6 IV check on block 0.
        let want_cap = [
            Val::from_u64(tag_lo),
            Val::from_u64(tag_hi),
            Val::from_u64(MODE_FIXED_FIELDS),
            Val::from_u64(len),
            Val::ZERO,
            Val::ZERO,
        ];
        for (c, &w) in want_cap.iter().enumerate() {
            require_const(
                &mut eqv,
                SymVar::Cell(row, perm_air::COL_INPUT + armored_poseidon::RATE + c),
                w,
                "SAFE IV",
            )?;
        }

        // Sponge capacity chaining on 2-block ops.
        if rows == 2 {
            for c in armored_poseidon::RATE..armored_poseidon::WIDTH {
                require_eq(
                    &mut eqv,
                    SymVar::Cell(row + 1, perm_air::COL_INPUT + c),
                    SymVar::Cell(row, perm_air::COL_OUTPUT + c),
                    "sponge capacity chain",
                )?;
            }
        }

        match op {
            Op::Ak(i) => {
                ask_vars.push(SymVar::Cell(row, reg::ASK));
                nk_vars.push(SymVar::Cell(row, reg::NK));
                for k in 0..KEY_LIMBS {
                    require_eq(
                        &mut eqv,
                        SymVar::Cell(row, perm_air::COL_INPUT + k),
                        SymVar::Cell(row, reg::ASK + k),
                        "Ak ASK input",
                    )?;
                }
                require_const(
                    &mut eqv,
                    SymVar::Cell(row, perm_air::COL_INPUT + 5),
                    Val::ONE,
                    "Ak pad 1",
                )?;
                let out_arr =
                    core::array::from_fn(|k| SymVar::Cell(last, perm_air::COL_OUTPUT + k));
                ak_out.push(out_arr);
                assert_eq!(ak_out.len(), i + 1);
            }
            Op::Pk(i) => {
                for (k, &ak_k) in ak_out[i].iter().enumerate() {
                    require_eq(
                        &mut eqv,
                        SymVar::Cell(row, perm_air::COL_INPUT + k),
                        ak_k,
                        "Pk absorbs Ak.out",
                    )?;
                }
                for k in 0..KEY_LIMBS {
                    require_b1_var(&mut eqv, row, k, SymVar::Cell(row, reg::NK + k), "Pk NK b1")?;
                    require_eq(
                        &mut eqv,
                        SymVar::Cell(row, reg::NK + k),
                        SymVar::Cell(row - 1, reg::NK + k),
                        "Pk NK held from Ak",
                    )?;
                }
                require_b1_const(&mut eqv, row, 5, Val::ONE, "Pk pad 1")?;
                prev_cur_out = Some(core::array::from_fn(|k| {
                    SymVar::Cell(last, perm_air::COL_OUTPUT + k)
                }));
            }
            Op::NiIn(_) => {
                let pk_out = prev_cur_out.take().unwrap();
                r_in_vars.push(SymVar::Cell(row, reg::R));
                seed_vars.push(SymVar::Cell(row, reg::SEED));
                for (k, &pk_k) in pk_out.iter().enumerate() {
                    require_eq(
                        &mut eqv,
                        SymVar::Cell(row, perm_air::COL_INPUT + k),
                        pk_k,
                        "NiIn absorbs Pk.out",
                    )?;
                }
                for k in 0..KEY_LIMBS {
                    require_b1_var(&mut eqv, row, k, SymVar::Cell(row, reg::R + k), "NiIn R b1")?;
                }
                require_b1_const(&mut eqv, row, 5, Val::ONE, "NiIn pad 1")?;
                prev_cur_out = Some(core::array::from_fn(|k| {
                    SymVar::Cell(last, perm_air::COL_OUTPUT + k)
                }));
            }
            Op::CmIn(_) => {
                let inner_out = prev_cur_out.take().unwrap();
                for (k, &in_k) in inner_out.iter().enumerate() {
                    require_eq(
                        &mut eqv,
                        SymVar::Cell(row, perm_air::COL_INPUT + k),
                        in_k,
                        "CmIn absorbs NiIn.out",
                    )?;
                }
                in_v_vars.push(SymVar::Cell(row, reg::V));
                require_b1_var(&mut eqv, row, 0, SymVar::Cell(row, reg::V), "CmIn V")?;
                for k in 0..NF_LIMBS {
                    require_b1_var(
                        &mut eqv,
                        row,
                        1 + k,
                        SymVar::Cell(row, reg::SEED + k),
                        "CmIn SEED",
                    )?;
                }
                require_b1_var(&mut eqv, row, 4, SymVar::Cell(row, reg::J), "CmIn J")?;
                require_b1_const(&mut eqv, row, 5, Val::ONE, "CmIn pad 1")?;
                cm_in_out = Some(core::array::from_fn(|k| {
                    SymVar::Cell(last, perm_air::COL_OUTPUT + k)
                }));
            }
            Op::Nf(i) => {
                // Must share EXACT SAME NK as Pk(i) and EXACT SAME SEED & J as CmIn(i)!
                for k in 0..KEY_LIMBS {
                    require_eq(
                        &mut eqv,
                        SymVar::Cell(row, perm_air::COL_INPUT + k),
                        SymVar::Cell(row - 2, reg::NK + k),
                        "Nf NK == CmIn/Pk NK",
                    )?;
                }
                require_eq(
                    &mut eqv,
                    SymVar::Cell(row, perm_air::COL_INPUT + 5),
                    SymVar::Cell(row - 2, reg::SEED),
                    "Nf SEED[0] == CmIn SEED[0]",
                )?;
                require_b1_var(
                    &mut eqv,
                    row,
                    0,
                    SymVar::Cell(row - 2, reg::SEED + 1),
                    "Nf SEED[1]",
                )?;
                require_b1_var(
                    &mut eqv,
                    row,
                    1,
                    SymVar::Cell(row - 2, reg::SEED + 2),
                    "Nf SEED[2]",
                )?;
                require_b1_var(&mut eqv, row, 2, SymVar::Cell(row - 2, reg::J), "Nf J")?;
                require_b1_const(&mut eqv, row, 3, Val::ONE, "Nf pad 1")?;
                require_b1_const(&mut eqv, row, 4, Val::ZERO, "Nf pad 0 (4)")?;
                require_b1_const(&mut eqv, row, 5, Val::ZERO, "Nf pad 0 (5)")?;
                // Public nullifier binding.
                for k in 0..NF_LIMBS {
                    require_eq(
                        &mut eqv,
                        SymVar::Cell(last, perm_air::COL_OUTPUT + k),
                        SymVar::Pub(shape.pv_nf(i) + k),
                        "Nf == pv_nf",
                    )?;
                }
                if i == 0 {
                    nf0_out = Some(core::array::from_fn(|k| {
                        SymVar::Cell(last, perm_air::COL_OUTPUT + k)
                    }));
                }
            }
            Op::Node(_, level) => {
                let expected_cur = if level == 0 {
                    cm_in_out.take().unwrap()
                } else {
                    prev_cur_out.take().unwrap()
                };
                let dir = dirs[row];
                for (k, &cur_k) in expected_cur.iter().enumerate() {
                    let sib = SymVar::Cell(row, reg::SIB + k);
                    if !dir {
                        // dir == 0 => left = CUR, right = SIB
                        require_eq(
                            &mut eqv,
                            SymVar::Cell(row, perm_air::COL_INPUT + k),
                            cur_k,
                            "Node dir=0 left=CUR",
                        )?;
                        require_b1_var(&mut eqv, row, k, sib, "Node dir=0 right=SIB")?;
                    } else {
                        // dir == 1 => left = SIB, right = CUR
                        require_eq(
                            &mut eqv,
                            SymVar::Cell(row, perm_air::COL_INPUT + k),
                            sib,
                            "Node dir=1 left=SIB",
                        )?;
                        require_b1_var(&mut eqv, row, k, cur_k, "Node dir=1 right=CUR")?;
                    }
                }
                let node_out =
                    core::array::from_fn(|k| SymVar::Cell(last, perm_air::COL_OUTPUT + k));
                if level == TREE_DEPTH - 1 {
                    for (k, &out_k) in node_out.iter().enumerate() {
                        require_eq(&mut eqv, out_k, SymVar::Pub(k), "Node(31) == pv_anchor")?;
                    }
                } else {
                    prev_cur_out = Some(node_out);
                }
            }
            Op::NiOut(_) => {
                for k in 0..HASH_LIMBS {
                    require_eq(
                        &mut eqv,
                        SymVar::Cell(row, perm_air::COL_INPUT + k),
                        SymVar::Cell(row, reg::PK + k),
                        "NiOut PK",
                    )?;
                }
                for k in 0..KEY_LIMBS {
                    require_b1_var(&mut eqv, row, k, SymVar::Cell(row, reg::R + k), "NiOut R")?;
                }
                require_b1_const(&mut eqv, row, 5, Val::ONE, "NiOut pad 1")?;
                prev_cur_out = Some(core::array::from_fn(|k| {
                    SymVar::Cell(last, perm_air::COL_OUTPUT + k)
                }));
            }
            Op::CmOut(j) => {
                let inner_out = prev_cur_out.take().unwrap();
                let nf0 = nf0_out.unwrap();
                for (k, &in_k) in inner_out.iter().enumerate() {
                    require_eq(
                        &mut eqv,
                        SymVar::Cell(row, perm_air::COL_INPUT + k),
                        in_k,
                        "CmOut absorbs NiOut.out",
                    )?;
                }
                out_v_vars.push(SymVar::Cell(row, reg::V));
                require_b1_var(&mut eqv, row, 0, SymVar::Cell(row, reg::V), "CmOut V")?;
                for (k, &nf0_k) in nf0.iter().enumerate() {
                    require_b1_var(&mut eqv, row, 1 + k, nf0_k, "CmOut NF0 == Nf(0).out")?;
                }
                require_b1_const(&mut eqv, row, 4, Val::from_u64(j as u64), "CmOut JVAL == j")?;
                require_b1_const(&mut eqv, row, 5, Val::ONE, "CmOut pad 1")?;
                for k in 0..HASH_LIMBS {
                    require_eq(
                        &mut eqv,
                        SymVar::Cell(last, perm_air::COL_OUTPUT + k),
                        SymVar::Pub(shape.pv_cm(j) + k),
                        "CmOut == pv_cm",
                    )?;
                }
            }
        }
        row += rows;
    }

    // 4. Verify symbolic balance conservation:
    //    `BAL(0) == 0`, every transition `r ∈ 0..H-1` has an exact balance delta,
    //    `BAL(H-1) == Pub(pv_balance)`, and telescoping yields `sum(V_in) - sum(V_out) == Pub(pv_balance)`.
    require_const(
        &mut eqv,
        SymVar::Cell(0, reg::BAL),
        Val::ZERO,
        "BAL(0) == 0",
    )?;
    require_eq(
        &mut eqv,
        SymVar::Cell(h - 1, reg::BAL),
        SymVar::Pub(shape.pv_balance()),
        "BAL(H-1) == pv_balance",
    )?;
    let mut telescoped = Affine::from_const(Val::ZERO);
    for r in 0..(h - 1) {
        let delta = bal_deltas
            .get(&r)
            .ok_or_else(|| format!("{shape:?}: missing balance transition on row {r}"))?;
        telescoped = telescoped.add(delta);
    }
    let mut want_bal = Affine::from_const(Val::ZERO);
    for &v in &in_v_vars {
        want_bal = want_bal.add(&Affine::from_var(v));
    }
    for &v in &out_v_vars {
        want_bal = want_bal.sub(&Affine::from_var(v));
    }
    if telescoped != want_bal {
        return Err(format!(
            "{shape:?}: telescoped balance {telescoped:?} != expected {want_bal:?}"
        ));
    }

    // 5. Cross-input register isolation: distinct inputs must NOT be forced equal.
    for i in 0..shape.n_in {
        for j in (i + 1)..shape.n_in {
            if eqv.same(ask_vars[i], ask_vars[j])
                || eqv.same(nk_vars[i], nk_vars[j])
                || eqv.same(seed_vars[i], seed_vars[j])
                || eqv.same(r_in_vars[i], r_in_vars[j])
            {
                return Err(format!(
                    "{shape:?}: accidental cross-input register collapse ({i}, {j})"
                ));
            }
        }
    }

    Ok(())
}

#[test]
fn f2_symbolic_wiring_holds_for_all_shapes_and_dir_patterns() {
    let patterns: &[&[bool]] = &[&[false], &[true], &[false, true, true, false, true]];
    let empty = BTreeSet::new();
    for shape in Shape::all() {
        for &pat in patterns {
            check_wiring_for_shape(shape, pat, &empty)
                .unwrap_or_else(|e| panic!("F2 symbolic wiring failed: {e}"));
        }
    }
}

/// Negative controls: dropping ANY single constraint from each non-Poseidon/non-bool family
/// MUST cause the F2 symbolic wiring checker to fail.
#[test]
fn f2_symbolic_wiring_negative_controls_catch_dropped_constraints() {
    let shape = Shape { n_in: 2, n_out: 2 };
    let air = SpendAir::new(shape);
    let prog = Program::new(&air);
    let fams = classify(&prog);

    let test_families = [
        Family::CapacityIv,
        Family::SpongeChain,
        Family::Opcode,
        Family::RegisterWrite,
        Family::PublicEq,
        Family::Balance,
        Family::ValueRange,
    ];

    for fam in test_families {
        let first_idx = fams
            .iter()
            .position(|&f| f == Some(fam))
            .unwrap_or_else(|| panic!("no constraint in {fam:?}"));
        let dropped = BTreeSet::from([first_idx]);
        // Test across both dir=0 and dir=1 so mux-specific constraints are exercised.
        let res0 = check_wiring_for_shape(shape, &[false], &dropped);
        let res1 = check_wiring_for_shape(shape, &[true], &dropped);
        assert!(
            res0.is_err() || res1.is_err(),
            "negative control failed: dropping constraint {first_idx} ({fam:?}) was NOT caught!"
        );
    }

    // Also test dropping a RegisterHold constraint on NK (first NK limb) — must break Pk/Nf NK binding!
    let nk_hold_idx = (0..prog.roots.len())
        .find(|&idx| {
            fams[idx] == Some(Family::RegisterHold)
                && prog.leaves(idx).contains(&Leaf::Local(reg::NK))
        })
        .expect("NK RegisterHold constraint");
    let res = check_wiring_for_shape(shape, &[false], &BTreeSet::from([nk_hold_idx]));
    assert!(
        res.is_err(),
        "negative control failed: dropping NK RegisterHold ({nk_hold_idx}) was NOT caught!"
    );
}
