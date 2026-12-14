//! Row-level constraint evaluation on concrete traces, through both the
//! compiled graph and Plonky3's own debug builder.

use p3_air::{Air, BaseAir, DebugConstraintBuilder};
use p3_matrix::Matrix;
use p3_matrix::dense::{RowMajorMatrix, RowMajorMatrixView};
use p3_matrix::stack::ViewPair;

use super::program::{Concrete, Program};
use crate::air::{SpendAir, WIDTH};
use crate::config::Val;

pub fn row(trace: &RowMajorMatrix<Val>, r: usize) -> &[Val] {
    &trace.values[r * WIDTH..(r + 1) * WIDTH]
}

/// Indices of the constraints Plonky3's debug builder finds violated at row
/// `r`, given that row and the next.
pub fn debug_failures(
    air: &SpendAir,
    local: &[Val],
    next: &[Val],
    pv: &[Val],
    r: usize,
    height: usize,
) -> Vec<usize> {
    let periodic = air.periodic_values(r);
    let main = ViewPair::new(
        RowMajorMatrixView::new_row(local),
        RowMajorMatrixView::new_row(next),
    );
    let empty: [Val; 0] = [];
    let pre = ViewPair::new(
        RowMajorMatrixView::new(&empty, 0),
        RowMajorMatrixView::new(&empty, 0),
    );
    let mut b = DebugConstraintBuilder::new(
        r,
        main,
        pre,
        pv,
        p3_field::PrimeCharacteristicRing::from_bool(r == 0),
        p3_field::PrimeCharacteristicRing::from_bool(r + 1 == height),
        p3_field::PrimeCharacteristicRing::from_bool(r + 1 != height),
        &periodic,
    );
    air.eval(&mut b);
    b.failures().iter().map(|f| f.constraint).collect()
}

/// Same as [`debug_failures`], through the compiled graph.
pub fn program_failures(
    prog: &Program,
    air: &SpendAir,
    local: &[Val],
    next: &[Val],
    pv: &[Val],
    r: usize,
    height: usize,
) -> Vec<usize> {
    use p3_field::PrimeCharacteristicRing;
    let periodic = air.periodic_values(r);
    let all: Vec<usize> = (0..prog.roots.len()).collect();
    let interp = Concrete {
        local,
        next,
        periodic: &periodic,
        public: pv,
        row: r,
        height,
    };
    prog.eval(&interp, &vec![true; prog.nodes.len()], &all)
        .into_iter()
        .enumerate()
        .filter_map(|(i, v)| (v != Val::ZERO).then_some(i))
        .collect()
}

/// Every violated constraint of a full trace, as `(row, constraint)`.
pub fn all_failures(
    air: &SpendAir,
    trace: &RowMajorMatrix<Val>,
    pv: &[Val],
) -> Vec<(usize, usize)> {
    use p3_maybe_rayon::prelude::*;
    let n = trace.height();
    (0..n)
        .into_par_iter()
        .flat_map_iter(|r| {
            debug_failures(air, row(trace, r), row(trace, (r + 1) % n), pv, r, n)
                .into_iter()
                .map(move |c| (r, c))
        })
        .collect()
}
