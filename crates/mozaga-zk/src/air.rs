//! Pure Armored Poseidon Spend AIR: 1-row-per-permutation `perm_air` (412
//! columns, degree 3) plus native Goldilocks witness registers (109 columns,
//! including 60-bit boolean value range decomposition `VBITS[0..60]` preventing
//! modular wrap-around modulo `p = 2^64 - 2^32 + 1`).
//!
//! Total width: 521 columns. Maximum constraint degree: 3.

use std::borrow::Cow;

use armored_poseidon::air::{MAX_DEGREE as AP_MAX_DEGREE, perm_air};
use armored_poseidon::sponge::MODE_FIXED_FIELDS;
use armored_poseidon::{RATE, WIDTH as AP_STATE_WIDTH};
use p3_air::{Air, AirBuilder, BaseAir, WindowAccess};
use p3_field::PrimeCharacteristicRing;

use crate::config::Val;
use crate::schedule::{HASH_LIMBS, KEY_LIMBS, NF_LIMBS, Shape, VALUE_BITS, pc, periodic_columns};

/// Maximum algebraic constraint degree of `SpendAir` (`3`).
pub const MAX_DEGREE: usize = AP_MAX_DEGREE;

/// Register columns, directly after the 412 `perm_air` columns.
pub mod reg {
    use armored_poseidon::air::perm_air::PERM_WIDTH;

    use crate::schedule::{HASH_LIMBS, KEY_LIMBS, NF_LIMBS, VALUE_BITS};

    pub const ASK: usize = PERM_WIDTH;
    pub const NK: usize = ASK + KEY_LIMBS;
    pub const AK: usize = NK + KEY_LIMBS;
    pub const PK: usize = AK + HASH_LIMBS;
    /// Single native Goldilocks element (`0 <= V < 2^60`).
    pub const V: usize = PK + HASH_LIMBS;
    /// 60 boolean bit columns enforcing `V = sum_{i=0}^{59} 2^i * VBITS[i]`.
    pub const VBITS: usize = V + 1;
    /// Input note's seed (3 field elements) and output index (1 field element).
    pub const SEED: usize = VBITS + VALUE_BITS;
    pub const J: usize = SEED + NF_LIMBS;
    pub const R: usize = J + 1;
    /// Note `inner` after `NI`, commitment after `CM_IN`, then Merkle nodes.
    pub const CUR: usize = R + KEY_LIMBS;
    pub const SIB: usize = CUR + HASH_LIMBS;
    pub const DIR: usize = SIB + HASH_LIMBS;
    pub const NF0: usize = DIR + 1;
    pub const BAL: usize = NF0 + NF_LIMBS;
    pub const END: usize = BAL + 1;
}

pub const WIDTH: usize = reg::END;
pub const REGISTERS: usize = reg::END - reg::ASK;

/// A register with its load selectors and write source.
struct RegRule {
    col: usize,
    limbs: usize,
    loads: &'static [usize],
    write: Option<(usize, usize)>,
}

const RULES: &[RegRule] = &[
    RegRule {
        col: reg::ASK,
        limbs: KEY_LIMBS,
        loads: &[pc::L_KEY],
        write: None,
    },
    RegRule {
        col: reg::NK,
        limbs: KEY_LIMBS,
        loads: &[pc::L_KEY],
        write: None,
    },
    RegRule {
        col: reg::AK,
        limbs: HASH_LIMBS,
        loads: &[],
        write: Some((pc::W_AK, 0)),
    },
    RegRule {
        col: reg::PK,
        limbs: HASH_LIMBS,
        loads: &[pc::L_OUT],
        write: Some((pc::W_PK, 0)),
    },
    RegRule {
        col: reg::V,
        limbs: 1 + VALUE_BITS,
        loads: &[pc::L_NOTE, pc::L_OUT],
        write: None,
    },
    RegRule {
        col: reg::SEED,
        limbs: NF_LIMBS + 1,
        loads: &[pc::L_NOTE],
        write: None,
    },
    RegRule {
        col: reg::R,
        limbs: KEY_LIMBS,
        loads: &[pc::L_NOTE, pc::L_OUT],
        write: None,
    },
    RegRule {
        col: reg::CUR,
        limbs: HASH_LIMBS,
        loads: &[],
        write: Some((pc::W_CUR, 0)),
    },
    RegRule {
        col: reg::SIB,
        limbs: HASH_LIMBS + 1,
        loads: &[pc::L_PATH],
        write: None,
    },
    RegRule {
        col: reg::NF0,
        limbs: NF_LIMBS,
        loads: &[],
        write: Some((pc::W_NF0, 0)),
    },
];

/// One AIR per tx shape; the shape fixes the schedule.
#[derive(Debug, Clone)]
pub struct SpendAir {
    pub shape: Shape,
    periodic: Vec<Vec<Val>>,
}

impl SpendAir {
    pub fn new(shape: Shape) -> Self {
        Self {
            shape,
            periodic: periodic_columns(&shape),
        }
    }

    pub fn periodic(&self) -> &[Vec<Val>] {
        &self.periodic
    }
}

impl BaseAir<Val> for SpendAir {
    fn width(&self) -> usize {
        WIDTH
    }

    fn num_public_values(&self) -> usize {
        self.shape.num_public_values()
    }

    fn periodic_columns(&self) -> Cow<'_, [Vec<Val>]> {
        Cow::Borrowed(&self.periodic)
    }

    fn num_periodic_columns(&self) -> usize {
        pc::COUNT
    }

    fn periodic_statement(&self) -> Vec<u8> {
        let mut s = b"MZ4-SPEND-SCHED-V5".to_vec();
        s.push(self.shape.n_in as u8);
        s.push(self.shape.n_out as u8);
        s
    }

    fn max_constraint_degree(&self) -> Option<usize> {
        Some(MAX_DEGREE)
    }
}

impl<AB: AirBuilder<F = Val>> Air<AB> for SpendAir {
    fn eval(&self, builder: &mut AB) {
        let main = builder.main();
        let local_row = main.current_slice();
        let next_row = main.next_slice();
        let per: Vec<AB::Expr> = builder
            .periodic_values()
            .iter()
            .map(|&v| v.into())
            .collect();
        let pubs: Vec<AB::Expr> = builder.public_values().iter().map(|&v| v.into()).collect();

        // 1. Armored Poseidon 68-round permutation on every row (degree 3).
        perm_air::eval_row(builder, local_row);

        let cur = |c: usize| -> AB::Expr { local_row[c].into() };
        let nxt = |c: usize| -> AB::Expr { next_row[c].into() };
        let inp = |k: usize| -> AB::Expr { local_row[perm_air::COL_INPUT + k].into() };
        let nxt_inp = |k: usize| -> AB::Expr { next_row[perm_air::COL_INPUT + k].into() };
        let out = |k: usize| -> AB::Expr { local_row[perm_air::COL_OUTPUT + k].into() };

        // 2. SAFE capacity-6 IV on block 0 of every opcode (degree 2).
        let is_b0 = per[pc::IS_BLOCK0].clone();
        builder.assert_zero(is_b0.clone() * (inp(RATE) - per[pc::CAP_TAG_LO].clone()));
        builder.assert_zero(is_b0.clone() * (inp(RATE + 1) - per[pc::CAP_TAG_HI].clone()));
        builder
            .assert_zero(is_b0.clone() * (inp(RATE + 2) - AB::Expr::from_u64(MODE_FIXED_FIELDS)));
        builder.assert_zero(is_b0.clone() * (inp(RATE + 3) - per[pc::CAP_LEN].clone()));
        builder.assert_zero(is_b0.clone() * inp(RATE + 4));
        builder.assert_zero(is_b0 * inp(RATE + 5));

        // 3. Sponge capacity chaining across 2-block opcodes (degree 2).
        let chain = per[pc::CHAIN].clone();
        for k in RATE..AP_STATE_WIDTH {
            builder
                .when_transition()
                .assert_zero(chain.clone() * (nxt_inp(k) - out(k)));
        }

        // 4. Opcode rate inputs (block 0 on local_row; chained block 1 on transition).
        let dir = cur(reg::DIR);
        builder.assert_bool(dir.clone());

        // AK (5 elems, 1 block): [ASK[0..5], 1]
        let s_ak = per[pc::S_AK].clone();
        for k in 0..KEY_LIMBS {
            builder.assert_zero(s_ak.clone() * (inp(k) - cur(reg::ASK + k)));
        }
        builder.assert_zero(s_ak * (inp(5) - AB::Expr::ONE));

        // PK (11 elems, 2 blocks): block0 = AK[0..6], block1 = [NK[0..5], 1]
        let s_pk = per[pc::S_PK].clone();
        for k in 0..HASH_LIMBS {
            builder.assert_zero(s_pk.clone() * (inp(k) - cur(reg::AK + k)));
        }
        for k in 0..KEY_LIMBS {
            builder
                .when_transition()
                .assert_zero(s_pk.clone() * (nxt_inp(k) - out(k) - cur(reg::NK + k)));
        }
        builder
            .when_transition()
            .assert_zero(s_pk * (nxt_inp(5) - out(5) - AB::Expr::ONE));

        // NI (11 elems, 2 blocks): block0 = PK[0..6], block1 = [R[0..5], 1]
        let s_ni = per[pc::S_NI].clone();
        for k in 0..HASH_LIMBS {
            builder.assert_zero(s_ni.clone() * (inp(k) - cur(reg::PK + k)));
        }
        for k in 0..KEY_LIMBS {
            builder
                .when_transition()
                .assert_zero(s_ni.clone() * (nxt_inp(k) - out(k) - cur(reg::R + k)));
        }
        builder
            .when_transition()
            .assert_zero(s_ni * (nxt_inp(5) - out(5) - AB::Expr::ONE));

        // CM_IN (11 elems, 2 blocks): block0 = CUR[0..6], block1 = [V, SEED[0..3], J, 1]
        let s_cm_in = per[pc::S_CM_IN].clone();
        for k in 0..HASH_LIMBS {
            builder.assert_zero(s_cm_in.clone() * (inp(k) - cur(reg::CUR + k)));
        }
        let cm_in_b1 = [
            cur(reg::V),
            cur(reg::SEED),
            cur(reg::SEED + 1),
            cur(reg::SEED + 2),
            cur(reg::J),
            AB::Expr::ONE,
        ];
        for (k, want) in cm_in_b1.into_iter().enumerate() {
            builder
                .when_transition()
                .assert_zero(s_cm_in.clone() * (nxt_inp(k) - out(k) - want));
        }

        // CM_OUT (11 elems, 2 blocks): block0 = CUR[0..6], block1 = [V, NF0[0..3], JVAL, 1]
        let s_cm_out = per[pc::S_CM_OUT].clone();
        for k in 0..HASH_LIMBS {
            builder.assert_zero(s_cm_out.clone() * (inp(k) - cur(reg::CUR + k)));
        }
        let cm_out_b1 = [
            cur(reg::V),
            cur(reg::NF0),
            cur(reg::NF0 + 1),
            cur(reg::NF0 + 2),
            per[pc::JVAL].clone(),
            AB::Expr::ONE,
        ];
        for (k, want) in cm_out_b1.into_iter().enumerate() {
            builder
                .when_transition()
                .assert_zero(s_cm_out.clone() * (nxt_inp(k) - out(k) - want));
        }

        // NF (9 elems, 2 blocks): block0 = [NK[0..5], SEED[0]], block1 = [SEED[1], SEED[2], J, 1, 0, 0]
        let s_nf = per[pc::S_NF].clone();
        for k in 0..KEY_LIMBS {
            builder.assert_zero(s_nf.clone() * (inp(k) - cur(reg::NK + k)));
        }
        builder.assert_zero(s_nf.clone() * (inp(5) - cur(reg::SEED)));
        let nf_b1 = [
            cur(reg::SEED + 1),
            cur(reg::SEED + 2),
            cur(reg::J),
            AB::Expr::ONE,
            AB::Expr::ZERO,
            AB::Expr::ZERO,
        ];
        for (k, want) in nf_b1.into_iter().enumerate() {
            builder
                .when_transition()
                .assert_zero(s_nf.clone() * (nxt_inp(k) - out(k) - want));
        }

        // ND (12 elems, 2 blocks): block0 = Left[0..6], block1 = Right[0..6] (degree 3!)
        let s_nd = per[pc::S_ND].clone();
        for k in 0..HASH_LIMBS {
            let left_k = cur(reg::CUR + k) + dir.clone() * (cur(reg::SIB + k) - cur(reg::CUR + k));
            let right_k = cur(reg::SIB + k) + dir.clone() * (cur(reg::CUR + k) - cur(reg::SIB + k));
            builder.assert_zero(s_nd.clone() * (inp(k) - left_k));
            builder
                .when_transition()
                .assert_zero(s_nd.clone() * (nxt_inp(k) - out(k) - right_k));
        }

        // 5. Register persistence, loads and writes (degree 2).
        for rule in RULES {
            let mut hold = AB::Expr::ONE;
            for &l in rule.loads {
                hold -= per[l].clone();
            }
            if let Some((w, _)) = rule.write {
                hold -= per[w].clone();
            }
            for k in 0..rule.limbs {
                let c = rule.col + k;
                builder
                    .when_transition()
                    .assert_zero(hold.clone() * (nxt(c) - cur(c)));
                if let Some((w, off)) = rule.write {
                    builder
                        .when_transition()
                        .assert_zero(per[w].clone() * (nxt(c) - out(off + k)));
                }
            }
        }

        // 6. Strict 60-bit value range check: V = sum_{i=0}^{59} 2^i * VBITS[i],
        //    VBITS[i] in {0, 1}. Prevents modular wrap-around modulo Goldilocks p.
        let mut reconstructed = AB::Expr::ZERO;
        for i in (0..VALUE_BITS).rev() {
            let b = cur(reg::VBITS + i);
            builder.assert_bool(b.clone());
            reconstructed = reconstructed.double() + b;
        }
        builder.assert_zero(cur(reg::V) - reconstructed);

        // 7. Public equalities (native Goldilocks elements).
        let shape = self.shape;
        for k in 0..HASH_LIMBS {
            builder.assert_zero(per[pc::E_ANCHOR].clone() * (out(k) - pubs[k].clone()));
            for i in (0..shape.n_in).filter(|_| k < NF_LIMBS) {
                builder.assert_zero(
                    per[pc::E_NF + i].clone() * (out(k) - pubs[shape.pv_nf(i) + k].clone()),
                );
            }
            for j in 0..shape.n_out {
                builder.assert_zero(
                    per[pc::E_CM + j].clone() * (out(k) - pubs[shape.pv_cm(j) + k].clone()),
                );
            }
        }

        // 8. Balance conservation: sum(inputs) - sum(outputs) = fee.
        let bal = cur(reg::BAL);
        builder.when_first_row().assert_zero(bal.clone());
        builder.when_transition().assert_zero(
            nxt(reg::BAL)
                - bal.clone()
                - (per[pc::A_IN].clone() - per[pc::A_OUT].clone()) * cur(reg::V),
        );
        builder
            .when_last_row()
            .assert_zero(bal - pubs[shape.pv_balance()].clone());
    }
}
