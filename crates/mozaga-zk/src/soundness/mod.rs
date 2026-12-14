//! Soundness checks of Armored Poseidon `SpendAir` (PROTOCOL_V2 §5.1), run
//! directly on the compiled symbolic constraints `SpendAir::eval` emits:
//!
//! - `families`: 100% of emitted constraints belong to an explicit family, degree <= 3.
//! - `poseidon_eq`: `perm_air` uniquely enforces `ArmoredPoseidon` and catches every single-cell tamper.
//! - `coverage`: every trace cell across all 521 cols and all 8 shapes is sensitivity-covered.
//! - `wiring`: F2 symbolic dataflow & algebraic equivalence checker over compiled `Program` DAG.
//! - `adversary`: 34+ dishonest provers for each §5.1 clause + end-to-end STARK rejection.
//! - `export`: deterministic JSON & Lean 4 constraint export (`crates/mozaga-zk/formal/`).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "soundness analysis and export code"
)]

pub mod export;
pub mod families;
pub mod program;
pub mod rows;
pub mod witness;

#[cfg(test)]
mod adversary;
#[cfg(test)]
mod coverage;
#[cfg(test)]
mod poseidon_eq;
#[cfg(test)]
mod wiring;

#[cfg(test)]
mod tests {
    use p3_matrix::Matrix;
    use rand_chacha::ChaCha20Rng;
    use rand_chacha::rand_core::{Rng, SeedableRng};

    use super::families::{Family, classify, counts};
    use super::program::Program;
    use super::rows::{debug_failures, program_failures, row};
    use super::witness::Case;
    use crate::air::{MAX_DEGREE, SpendAir, WIDTH};
    use crate::config::Val;
    use crate::schedule::{HASH_LIMBS, NF_LIMBS, Shape, VALUE_BITS};

    #[test]
    fn every_constraint_has_a_family_and_degree_le_3() {
        for shape in Shape::all() {
            let prog = Program::new(&SpendAir::new(shape));
            let fams = classify(&prog);
            let unknown: Vec<usize> = (0..fams.len()).filter(|&i| fams[i].is_none()).collect();
            assert!(unknown.is_empty(), "{shape:?}: unclassified {unknown:?}");
            let c = counts(&fams);
            let expected_sboxes = armored_poseidon::FULL_ROUNDS * armored_poseidon::WIDTH
                + armored_poseidon::PARTIAL_ROUNDS;
            let want = [
                // 12 full rounds * 12 lanes + 56 partial rounds * 1 lane = 200 S-box aux eqs
                (Family::PoseidonSbox, expected_sboxes),
                // 12 full rounds * 12 post-state eqs + 56 partial s0_post eqs = 200 round eqs
                (Family::PoseidonRound, expected_sboxes),
                (Family::CapacityIv, 6),
                (Family::SpongeChain, 6),
                (Family::DirBool, 1),
                (Family::ValueBits, VALUE_BITS),
                (Family::ValueRange, 1),
                (
                    Family::PublicEq,
                    HASH_LIMBS + NF_LIMBS * shape.n_in + HASH_LIMBS * shape.n_out,
                ),
                (Family::Balance, 3),
            ];
            for (f, n) in want {
                assert_eq!(c.get(&Some(f)).copied(), Some(n), "{shape:?} {f:?}");
            }
            assert!(
                prog.degrees.iter().all(|&d| d <= MAX_DEGREE),
                "{shape:?}: constraint degree exceeded {MAX_DEGREE}"
            );
        }
    }

    /// Compiled symbolic DAG and Plonky3's debug builder agree on honest and mutated rows.
    #[test]
    fn program_matches_debug_builder() {
        let shape = Shape::all()[1];
        let air = SpendAir::new(shape);
        let prog = Program::new(&air);
        let case = Case::fixed(shape);
        let trace = case.trace();
        let n = trace.height();
        let mut rng = ChaCha20Rng::seed_from_u64(1);
        for r in [0, 1, 2, 3, 4, 5, 10, n - 2, n - 1] {
            let (mut local, mut next) =
                (row(&trace, r).to_vec(), row(&trace, (r + 1) % n).to_vec());
            for round in 0..4 {
                let want = debug_failures(&air, &local, &next, &case.pv, r, n);
                let got = program_failures(&prog, &air, &local, &next, &case.pv, r, n);
                assert_eq!(got, want, "row {r} round {round}");
                if round == 0 {
                    assert!(want.is_empty(), "honest row {r} fails {want:?}");
                }
                let c = (rng.next_u64() % (2 * WIDTH as u64)) as usize;
                let delta = Val::new(rng.next_u64());
                if c < WIDTH {
                    local[c] += delta;
                } else {
                    next[c - WIDTH] += delta;
                }
            }
        }
    }
}
