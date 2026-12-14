//! The spend AIR's constraints as one deduplicated expression graph,
//! recorded from `SpendAir::eval` by Plonky3's symbolic builder.
//!
//! Every soundness check interprets this graph, so the checks always see the
//! constraints the prover and verifier use, never a copy of them.

use std::collections::HashMap;

use p3_air::{AirLayout, BaseEntry, BaseLeaf, SymbolicExpr, SymbolicExpression};

use crate::air::SpendAir;
use crate::config::Val;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Leaf {
    /// Main column on the current row.
    Local(usize),
    /// Main column on the next row.
    Next(usize),
    Periodic(usize),
    Public(usize),
    IsFirstRow,
    IsLastRow,
    IsTransition,
    Const(Val),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Node {
    Leaf(Leaf),
    Add(u32, u32),
    Sub(u32, u32),
    Neg(u32),
    Mul(u32, u32),
}

/// Constraints of one shape. Children precede their parents in `nodes`.
#[derive(Debug, Clone)]
pub struct Program {
    pub nodes: Vec<Node>,
    /// One node per constraint, in `eval` order (the order Plonky3 numbers them).
    pub roots: Vec<u32>,
    /// Plonky3's degree bound per constraint.
    pub degrees: Vec<usize>,
}

/// An algebra the graph can be evaluated in.
pub trait Interp {
    type T: Clone;
    fn leaf(&self, leaf: Leaf) -> Self::T;
    fn add(&self, a: &Self::T, b: &Self::T) -> Self::T;
    fn sub(&self, a: &Self::T, b: &Self::T) -> Self::T;
    fn neg(&self, a: &Self::T) -> Self::T;
    fn mul(&self, a: &Self::T, b: &Self::T) -> Self::T;
}

#[derive(Default)]
struct Compiler {
    nodes: Vec<Node>,
    by_ptr: HashMap<usize, u32>,
    by_leaf: HashMap<Leaf, u32>,
}

impl Compiler {
    fn push(&mut self, n: Node) -> u32 {
        self.nodes.push(n);
        (self.nodes.len() - 1) as u32
    }

    fn leaf(&mut self, l: &BaseLeaf<Val>) -> u32 {
        let leaf = match l {
            BaseLeaf::Variable(v) => match v.entry {
                BaseEntry::Main { offset: 0 } => Leaf::Local(v.index),
                BaseEntry::Main { offset: 1 } => Leaf::Next(v.index),
                BaseEntry::Periodic => Leaf::Periodic(v.index),
                BaseEntry::Public => Leaf::Public(v.index),
                e => panic!("the spend AIR has no {e:?} variables"),
            },
            BaseLeaf::IsFirstRow => Leaf::IsFirstRow,
            BaseLeaf::IsLastRow => Leaf::IsLastRow,
            BaseLeaf::IsTransition => Leaf::IsTransition,
            BaseLeaf::Constant(c) => Leaf::Const(*c),
        };
        if let Some(&i) = self.by_leaf.get(&leaf) {
            return i;
        }
        let i = self.push(Node::Leaf(leaf));
        self.by_leaf.insert(leaf, i);
        i
    }

    fn expr(&mut self, e: &SymbolicExpression<Val>) -> u32 {
        let key = std::ptr::from_ref(e) as usize;
        if let Some(&i) = self.by_ptr.get(&key) {
            return i;
        }
        let i = match e {
            SymbolicExpr::Leaf(l) => self.leaf(l),
            SymbolicExpr::Add { x, y, .. } => {
                let (a, b) = (self.expr(x), self.expr(y));
                self.push(Node::Add(a, b))
            }
            SymbolicExpr::Sub { x, y, .. } => {
                let (a, b) = (self.expr(x), self.expr(y));
                self.push(Node::Sub(a, b))
            }
            SymbolicExpr::Neg { x, .. } => {
                let a = self.expr(x);
                self.push(Node::Neg(a))
            }
            SymbolicExpr::Mul { x, y, .. } => {
                let (a, b) = (self.expr(x), self.expr(y));
                self.push(Node::Mul(a, b))
            }
        };
        self.by_ptr.insert(key, i);
        i
    }
}

impl Program {
    pub fn new(air: &SpendAir) -> Self {
        let constraints = p3_air::get_symbolic_constraints::<Val, _>(air, AirLayout::from_air(air));
        let mut c = Compiler::default();
        let roots = constraints.iter().map(|e| c.expr(e)).collect();
        Self {
            nodes: c.nodes,
            roots,
            degrees: constraints.iter().map(|e| e.degree_multiple()).collect(),
        }
    }

    /// Nodes that the given constraints depend on.
    pub fn reachable(&self, constraints: impl IntoIterator<Item = usize>) -> Vec<bool> {
        let mut seen = vec![false; self.nodes.len()];
        let mut stack: Vec<u32> = constraints.into_iter().map(|i| self.roots[i]).collect();
        while let Some(n) = stack.pop() {
            if std::mem::replace(&mut seen[n as usize], true) {
                continue;
            }
            match self.nodes[n as usize] {
                Node::Leaf(_) => {}
                Node::Neg(a) => stack.push(a),
                Node::Add(a, b) | Node::Sub(a, b) | Node::Mul(a, b) => stack.extend([a, b]),
            }
        }
        seen
    }

    /// Leaves one constraint depends on.
    pub fn leaves(&self, constraint: usize) -> Vec<Leaf> {
        let seen = self.reachable([constraint]);
        self.nodes
            .iter()
            .zip(seen)
            .filter_map(|(n, s)| match (n, s) {
                (Node::Leaf(l), true) => Some(*l),
                _ => None,
            })
            .collect()
    }

    /// Values of the `constraints` (indices into `roots`), evaluating only
    /// the nodes in `mask` (from [`Self::reachable`] over a superset).
    pub fn eval<I: Interp>(&self, interp: &I, mask: &[bool], constraints: &[usize]) -> Vec<I::T> {
        let mut vals: Vec<Option<I::T>> = vec![None; self.nodes.len()];
        let get = |vals: &[Option<I::T>], i: u32| -> I::T {
            vals[i as usize]
                .clone()
                .expect("children are evaluated before their parents")
        };
        for (i, node) in self.nodes.iter().enumerate() {
            if !mask[i] {
                continue;
            }
            let v = match *node {
                Node::Leaf(l) => interp.leaf(l),
                Node::Add(a, b) => interp.add(&get(&vals, a), &get(&vals, b)),
                Node::Sub(a, b) => interp.sub(&get(&vals, a), &get(&vals, b)),
                Node::Neg(a) => interp.neg(&get(&vals, a)),
                Node::Mul(a, b) => interp.mul(&get(&vals, a), &get(&vals, b)),
            };
            vals[i] = Some(v);
        }
        constraints
            .iter()
            .map(|&c| get(&vals, self.roots[c]))
            .collect()
    }
}

/// Field evaluation at one row of a concrete trace.
#[derive(Debug)]
pub struct Concrete<'a> {
    pub local: &'a [Val],
    pub next: &'a [Val],
    pub periodic: &'a [Val],
    pub public: &'a [Val],
    pub row: usize,
    pub height: usize,
}

impl Interp for Concrete<'_> {
    type T = Val;

    fn leaf(&self, leaf: Leaf) -> Val {
        use p3_field::PrimeCharacteristicRing;
        match leaf {
            Leaf::Local(c) => self.local[c],
            Leaf::Next(c) => self.next[c],
            Leaf::Periodic(i) => self.periodic[i],
            Leaf::Public(i) => self.public[i],
            Leaf::IsFirstRow => Val::from_bool(self.row == 0),
            Leaf::IsLastRow => Val::from_bool(self.row + 1 == self.height),
            Leaf::IsTransition => Val::from_bool(self.row + 1 != self.height),
            Leaf::Const(c) => c,
        }
    }

    fn add(&self, a: &Val, b: &Val) -> Val {
        *a + *b
    }

    fn sub(&self, a: &Val, b: &Val) -> Val {
        *a - *b
    }

    fn neg(&self, a: &Val) -> Val {
        -*a
    }

    fn mul(&self, a: &Val, b: &Val) -> Val {
        *a * *b
    }
}
