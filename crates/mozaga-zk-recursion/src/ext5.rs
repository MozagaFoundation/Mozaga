//! Native Goldilocks degree-5 binomial extension field `F_{p^5} = F_p[X] / (X^5 - W)`
//! arithmetic gadgets for in-circuit STARK OOD quotient evaluation, DEEP-ALI
//! combination, and FRI folding.
//!
//! For Plonky3's `BinomialExtensionField<Goldilocks, 5>`, the non-residue is `W = 3`
//! (verified by unit tests against `p3_field::extension::BinomialExtensionField`).

use p3_air::AirBuilder;
use p3_field::{BasedVectorSpace, Dup, PrimeCharacteristicRing};
use p3_goldilocks::Goldilocks;

use crate::config::{Challenge, Val};

/// Extension degree of the recursive challenge field `F_{p^5}`.
pub const EXT_DEGREE: usize = 5;

/// Irreducible binomial constant `W = 3` in `F_p[X] / (X^5 - 3)` for Goldilocks.
pub const EXT_W: u64 = 3;

/// Convert a concrete `Challenge` element into its 5 canonical base-field coefficients.
pub fn challenge_to_limbs(c: Challenge) -> [Val; EXT_DEGREE] {
    let s = c.as_basis_coefficients_slice();
    core::array::from_fn(|i| s[i])
}

/// Reconstruct a `Challenge` element from 5 base-field coefficients.
pub fn limbs_to_challenge(limbs: [Val; EXT_DEGREE]) -> Challenge {
    Challenge::from_basis_coefficients_slice(&limbs).unwrap_or(Challenge::ZERO)
}

/// Concrete multiplication in `F_{p^5} = F_p[X] / (X^5 - 3)` over 5 base limbs.
pub fn ext5_mul_val(a: [Val; EXT_DEGREE], b: [Val; EXT_DEGREE]) -> [Val; EXT_DEGREE] {
    let w = Val::from_u64(EXT_W);
    let mut out = [Val::ZERO; EXT_DEGREE];
    for i in 0..EXT_DEGREE {
        for j in 0..EXT_DEGREE {
            let prod = a[i] * b[j];
            if i + j < EXT_DEGREE {
                out[i + j] += prod;
            } else {
                out[i + j - EXT_DEGREE] += w * prod;
            }
        }
    }
    out
}

/// Symbolic AIR addition in `F_{p^5}` (degree `max(deg(a), deg(b))`).
#[must_use]
pub fn ext5_add_expr<AB: AirBuilder<F = Val>>(
    a: &[AB::Expr; EXT_DEGREE],
    b: &[AB::Expr; EXT_DEGREE],
) -> [AB::Expr; EXT_DEGREE] {
    core::array::from_fn(|i| a[i].dup() + b[i].dup())
}

/// Symbolic AIR subtraction in `F_{p^5}`.
#[must_use]
pub fn ext5_sub_expr<AB: AirBuilder<F = Val>>(
    a: &[AB::Expr; EXT_DEGREE],
    b: &[AB::Expr; EXT_DEGREE],
) -> [AB::Expr; EXT_DEGREE] {
    core::array::from_fn(|i| a[i].dup() - b[i].dup())
}

/// Symbolic AIR multiplication in `F_{p^5} = F_p[X] / (X^5 - 3)` (degree `deg(a) + deg(b)`).
#[must_use]
pub fn ext5_mul_expr<AB: AirBuilder<F = Val>>(
    a: &[AB::Expr; EXT_DEGREE],
    b: &[AB::Expr; EXT_DEGREE],
) -> [AB::Expr; EXT_DEGREE] {
    let w = AB::Expr::from_u64(EXT_W);
    let mut out: [AB::Expr; EXT_DEGREE] = core::array::from_fn(|_| AB::Expr::ZERO);
    for i in 0..EXT_DEGREE {
        for j in 0..EXT_DEGREE {
            let prod = a[i].dup() * b[j].dup();
            if i + j < EXT_DEGREE {
                out[i + j] = out[i + j].dup() + prod;
            } else {
                out[i + j - EXT_DEGREE] = out[i + j - EXT_DEGREE].dup() + w.dup() * prod;
            }
        }
    }
    out
}

/// Enforce `sel * (a * b - c) == 0` in `F_{p^5}` (degree 3 when `a, b, c` are degree-1 columns
/// and `sel` is a degree-1 periodic/selector column!).
pub fn assert_ext5_mul_when<AB: AirBuilder<F = Val>>(
    builder: &mut AB,
    sel: AB::Expr,
    a: &[AB::Expr; EXT_DEGREE],
    b: &[AB::Expr; EXT_DEGREE],
    c: &[AB::Expr; EXT_DEGREE],
) {
    let prod = ext5_mul_expr::<AB>(a, b);
    for k in 0..EXT_DEGREE {
        builder.assert_zero(sel.dup() * (prod[k].dup() - c[k].dup()));
    }
}

/// Enforce a FRI arity-2 folding identity in `F_{p^5}` when `sel == 1`:
///   `2 * folded == (y0 + y1) + beta_inv_x * (y0 - y1)`
/// where `beta_inv_x = beta * x^{-1}` in `F_{p^5}` (degree 3 total!).
pub fn assert_fri_fold2_when<AB: AirBuilder<F = Val>>(
    builder: &mut AB,
    sel: AB::Expr,
    y0: &[AB::Expr; EXT_DEGREE],
    y1: &[AB::Expr; EXT_DEGREE],
    beta_inv_x: &[AB::Expr; EXT_DEGREE],
    folded: &[AB::Expr; EXT_DEGREE],
) {
    let sum = ext5_add_expr::<AB>(y0, y1);
    let diff = ext5_sub_expr::<AB>(y0, y1);
    let scaled = ext5_mul_expr::<AB>(beta_inv_x, &diff);
    for k in 0..EXT_DEGREE {
        let lhs = folded[k].dup().double();
        let rhs = sum[k].dup() + scaled[k].dup();
        builder.assert_zero(sel.dup() * (lhs - rhs));
    }
}

/// Concrete reference FRI arity-2 fold matching `assert_fri_fold2_when`.
pub fn fri_fold2_val(y0: Challenge, y1: Challenge, beta_inv_x: Challenge) -> Challenge {
    use p3_field::Field;
    let inv2 = Challenge::from_prime_subfield(Goldilocks::TWO.inverse());
    inv2 * ((y0 + y1) + beta_inv_x * (y0 - y1))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ext5_mul_matches_plonky3_binomial_extension() {
        let a = limbs_to_challenge([
            Val::from_u64(11),
            Val::from_u64(23),
            Val::from_u64(37),
            Val::from_u64(53),
            Val::from_u64(71),
        ]);
        let b = limbs_to_challenge([
            Val::from_u64(101),
            Val::from_u64(211),
            Val::from_u64(307),
            Val::from_u64(401),
            Val::from_u64(509),
        ]);
        let expected = challenge_to_limbs(a * b);
        let got = ext5_mul_val(challenge_to_limbs(a), challenge_to_limbs(b));
        assert_eq!(got, expected);
    }
}
