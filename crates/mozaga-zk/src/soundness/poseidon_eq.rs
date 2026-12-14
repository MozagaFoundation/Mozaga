//! Exact equivalence between `SpendAir`'s `perm_air` constraints and the
//! reference Armored Poseidon permutation (`armored_poseidon::permutation::ArmoredPoseidon`).

use armored_poseidon::WIDTH as AP_WIDTH;
use armored_poseidon::air::perm_air;
use armored_poseidon::permutation::ArmoredPoseidon;
use p3_field::PrimeCharacteristicRing;
use p3_matrix::Matrix;
use p3_symmetric::Permutation;

use super::families::{Family, classify};
use super::program::Program;
use super::rows::debug_failures;
use super::witness::Case;
use crate::air::SpendAir;
use crate::config::Val;
use crate::schedule::Shape;

#[test]
fn perm_air_uniquely_forces_reference_armored_poseidon_and_rejects_every_single_cell_tamper() {
    let shape = Shape { n_in: 1, n_out: 1 };
    let air = SpendAir::new(shape);
    let prog = Program::new(&air);
    let fams = classify(&prog);
    let case = Case::fixed(shape);
    let trace = case.trace();
    let n = trace.height();
    let perm = ArmoredPoseidon::new();

    // Verify row 0 output matches reference ArmoredPoseidon bit-for-bit.
    let r0 = &trace.values[0..crate::air::WIDTH];
    let r1 = &trace.values[crate::air::WIDTH..2 * crate::air::WIDTH];
    let mut ref_state: [Val; AP_WIDTH] = core::array::from_fn(|i| r0[perm_air::COL_INPUT + i]);
    perm.permute_mut(&mut ref_state);
    assert_eq!(
        &r0[perm_air::COL_OUTPUT..perm_air::COL_OUTPUT + AP_WIDTH],
        &ref_state
    );
    assert!(debug_failures(&air, r0, r1, &case.pv, 0, n).is_empty());

    // Tamper EVERY SINGLE ONE of the 412 perm_air columns on row 0 and assert
    // that a PoseidonSbox or PoseidonRound (or input/output binding) constraint fires!
    for c in 0..perm_air::PERM_WIDTH {
        let mut bad = r0.to_vec();
        bad[c] += Val::ONE;
        let fails = debug_failures(&air, &bad, r1, &case.pv, 0, n);
        assert!(
            !fails.is_empty(),
            "perm_air column {c} was unconstrained on row 0"
        );
        let hit_perm = fails.iter().any(|&idx| {
            matches!(
                fams[idx],
                Some(Family::PoseidonSbox | Family::PoseidonRound)
            )
        });
        assert!(
            hit_perm,
            "tampering perm_air col {c} did not trigger PoseidonSbox/PoseidonRound (got {:?})",
            fails.iter().map(|&i| fams[i]).collect::<Vec<_>>()
        );
    }
}
