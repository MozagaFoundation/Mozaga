//! Armored Poseidon permutation (`t = 12, alpha = 7, R_F = 12 (6+6), R_P = 56`).
//!
//! Structure:
//! 1. Initial external MDS linear layer `M_E = diag(3..=14) · C` (before round 0).
//! 2. `6` initial full rounds: `AddRC -> SBox(x^7) on all 12 lanes -> M_E`.
//! 3. `56` internal partial rounds: `AddRC_0 -> SBox(x^7) on lane 0 -> M_I`.
//! 4. `6` terminal full rounds: `AddRC -> SBox(x^7) on all 12 lanes -> M_E`.
//!
//! Supports scalar `Goldilocks`, platform SIMD [`PackedGoldilocks`] (NEON on aarch64,
//! AVX2/AVX-512 on x86_64, SIMD128 on wasm32) with `#![forbid(unsafe_code)]`, and
//! generic `PrimeCharacteristicRing` for symbolic AIR evaluation.

use std::sync::LazyLock;

use p3_field::{PackedValue, PrimeCharacteristicRing, PrimeField64};
use p3_goldilocks::Goldilocks;
use p3_symmetric::{CryptographicPermutation, Permutation};

use crate::constants::{ArmoredPoseidonConstants, round_constants};
use crate::matrices::{
    INTERNAL_DIAG_U64, apply_external_mds_generic, apply_external_mds_goldilocks,
    apply_internal_generic, apply_internal_goldilocks,
};
use crate::{HALF_FULL_ROUNDS, PARTIAL_ROUNDS, WIDTH};

/// Platform-native SIMD packing for `Goldilocks` (`PackedGoldilocksNeon` on aarch64,
/// `PackedGoldilocksAVX2`/`AVX512` on x86_64, `PackedGoldilocksWasmSimd128` on wasm32,
/// scalar `Goldilocks` fallback elsewhere).
///
/// Uses concrete platform types (matching `p3-goldilocks`'s `Field::Packing`) rather
/// than `<Goldilocks as Field>::Packing` so Rust's trait coherence checker sees the
/// SIMD packing type as distinct from scalar `Goldilocks` (`E0119`).
#[cfg(all(
    target_arch = "x86_64",
    target_feature = "avx2",
    not(target_feature = "avx512f")
))]
pub type PackedGoldilocks = p3_goldilocks::PackedGoldilocksAVX2;

#[cfg(all(target_arch = "x86_64", target_feature = "avx512f"))]
pub type PackedGoldilocks = p3_goldilocks::PackedGoldilocksAVX512;

#[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
pub type PackedGoldilocks = p3_goldilocks::PackedGoldilocksNeon;

#[cfg(all(target_arch = "wasm32", target_feature = "simd128"))]
pub type PackedGoldilocks = p3_goldilocks::PackedGoldilocksWasmSimd128;

#[cfg(not(any(
    all(
        target_arch = "x86_64",
        target_feature = "avx2",
        not(target_feature = "avx512f")
    ),
    all(target_arch = "x86_64", target_feature = "avx512f"),
    all(target_arch = "aarch64", target_feature = "neon"),
    all(target_arch = "wasm32", target_feature = "simd128")
)))]
pub type PackedGoldilocks = Goldilocks;

struct PackedConstants {
    external_initial: [[PackedGoldilocks; WIDTH]; HALF_FULL_ROUNDS],
    internal: [PackedGoldilocks; PARTIAL_ROUNDS],
    external_terminal: [[PackedGoldilocks; WIDTH]; HALF_FULL_ROUNDS],
    internal_diag: [PackedGoldilocks; WIDTH],
}

static PACKED_CONSTANTS: LazyLock<PackedConstants> = LazyLock::new(|| {
    let rc = round_constants();
    let broadcast = |g: Goldilocks| PackedGoldilocks::from_u64(g.as_canonical_u64());
    PackedConstants {
        external_initial: core::array::from_fn(|r| {
            core::array::from_fn(|i| broadcast(rc.external_initial[r][i]))
        }),
        internal: core::array::from_fn(|r| broadcast(rc.internal[r])),
        external_terminal: core::array::from_fn(|r| {
            core::array::from_fn(|i| broadcast(rc.external_terminal[r][i]))
        }),
        internal_diag: core::array::from_fn(|i| PackedGoldilocks::from_u64(INTERNAL_DIAG_U64[i])),
    }
});

/// Armored Poseidon cryptographic permutation over `[Goldilocks; 12]`.
#[derive(Debug, Clone, Copy, Default)]
pub struct ArmoredPoseidon;

impl ArmoredPoseidon {
    #[inline]
    #[must_use]
    pub const fn new() -> Self {
        Self
    }

    /// Returns the canonical matrix-bound round constants.
    #[inline]
    #[must_use]
    pub fn constants(&self) -> &'static ArmoredPoseidonConstants {
        round_constants()
    }

    /// Evaluate the permutation over any `PrimeCharacteristicRing` (e.g., symbolic AIR
    /// expressions or extension fields).
    #[inline]
    pub fn permute_generic<R: PrimeCharacteristicRing>(&self, state: &mut [R; WIDTH]) {
        let rc = round_constants();

        // Initial external MDS layer before round 0 (mitigates Top Gun & round skipping).
        apply_external_mds_generic(state);

        // 6 initial full rounds.
        for r in 0..HALF_FULL_ROUNDS {
            for (s, &c) in state.iter_mut().zip(rc.external_initial[r].iter()) {
                let x = s.dup() + R::from_u64(c.as_canonical_u64());
                *s = sbox_7(x);
            }
            apply_external_mds_generic(state);
        }

        // 56 internal partial rounds.
        for r in 0..PARTIAL_ROUNDS {
            let x = state[0].dup() + R::from_u64(rc.internal[r].as_canonical_u64());
            state[0] = sbox_7(x);
            apply_internal_generic(state);
        }

        // 6 terminal full rounds.
        for r in 0..HALF_FULL_ROUNDS {
            for (s, &c) in state.iter_mut().zip(rc.external_terminal[r].iter()) {
                let x = s.dup() + R::from_u64(c.as_canonical_u64());
                *s = sbox_7(x);
            }
            apply_external_mds_generic(state);
        }
    }

    /// Fast SIMD permutation over `[PackedGoldilocks; 12]` using pre-broadcast
    /// round constants and internal diagonal vectors (NEON / AVX2 / AVX-512),
    /// with zero-division `u128` lane accumulation for the dense external MDS layer `M_E`.
    #[inline]
    pub fn permute_packed(&self, state: &mut [PackedGoldilocks; WIDTH]) {
        if PackedGoldilocks::WIDTH == 1 {
            let mut scalar: [Goldilocks; WIDTH] = core::array::from_fn(|i| state[i].as_slice()[0]);
            self.permute_goldilocks(&mut scalar);
            for i in 0..WIDTH {
                state[i].as_slice_mut()[0] = scalar[i];
            }
            return;
        }

        let pc = &*PACKED_CONSTANTS;

        apply_external_mds_packed(state);

        for r in 0..HALF_FULL_ROUNDS {
            for (s, &c) in state.iter_mut().zip(pc.external_initial[r].iter()) {
                *s = sbox_7_packed(*s + c);
            }
            apply_external_mds_packed(state);
        }

        for r in 0..PARTIAL_ROUNDS {
            state[0] = sbox_7_packed(state[0] + pc.internal[r]);
            apply_internal_packed(state, &pc.internal_diag);
        }

        for r in 0..HALF_FULL_ROUNDS {
            for (s, &c) in state.iter_mut().zip(pc.external_terminal[r].iter()) {
                *s = sbox_7_packed(*s + c);
            }
            apply_external_mds_packed(state);
        }
    }

    /// Fast scalar permutation over `[Goldilocks; 12]`.
    #[inline]
    pub fn permute_goldilocks(&self, state: &mut [Goldilocks; WIDTH]) {
        let rc = round_constants();

        apply_external_mds_goldilocks(state);

        for r in 0..HALF_FULL_ROUNDS {
            for (s, &c) in state.iter_mut().zip(rc.external_initial[r].iter()) {
                *s = sbox_7_f(*s + c);
            }
            apply_external_mds_goldilocks(state);
        }

        for r in 0..PARTIAL_ROUNDS {
            state[0] = sbox_7_f(state[0] + rc.internal[r]);
            apply_internal_goldilocks(state);
        }

        for r in 0..HALF_FULL_ROUNDS {
            for (s, &c) in state.iter_mut().zip(rc.external_terminal[r].iter()) {
                *s = sbox_7_f(*s + c);
            }
            apply_external_mds_goldilocks(state);
        }
    }
}

#[inline(always)]
fn apply_external_mds_packed(state: &mut [PackedGoldilocks; WIDTH]) {
    let w = PackedGoldilocks::WIDTH;
    for lane in 0..w {
        let mut s: [Goldilocks; WIDTH] = core::array::from_fn(|i| state[i].as_slice()[lane]);
        apply_external_mds_goldilocks(&mut s);
        for i in 0..WIDTH {
            state[i].as_slice_mut()[lane] = s[i];
        }
    }
}

#[inline(always)]
fn apply_internal_packed(state: &mut [PackedGoldilocks; WIDTH], diag: &[PackedGoldilocks; WIDTH]) {
    let mut sum = state[0];
    for s in &state[1..] {
        sum += *s;
    }
    for (s, &d) in state.iter_mut().zip(diag.iter()) {
        *s = *s * d + sum;
    }
}

/// Degree-7 S-box `x -> x^7` via `y = x^3, z = y^2 * x` (4 multiplications).
#[inline(always)]
pub fn sbox_7<R: PrimeCharacteristicRing>(x: R) -> R {
    let x2 = x.dup().square();
    let x3 = x2 * x.dup();
    let x6 = x3.square();
    x6 * x
}

#[inline(always)]
fn sbox_7_f(x: Goldilocks) -> Goldilocks {
    let x2 = x * x;
    let x3 = x2 * x;
    let x6 = x3 * x3;
    x6 * x
}

#[inline(always)]
fn sbox_7_packed(x: PackedGoldilocks) -> PackedGoldilocks {
    let x2 = x * x;
    let x3 = x2 * x;
    let x6 = x3 * x3;
    x6 * x
}

impl Permutation<[Goldilocks; WIDTH]> for ArmoredPoseidon {
    #[inline]
    fn permute_mut(&self, input: &mut [Goldilocks; WIDTH]) {
        self.permute_goldilocks(input);
    }
}

impl CryptographicPermutation<[Goldilocks; WIDTH]> for ArmoredPoseidon {}

#[cfg(any(
    all(target_arch = "aarch64", target_feature = "neon"),
    all(
        target_arch = "x86_64",
        any(target_feature = "avx2", target_feature = "avx512f")
    ),
    all(target_arch = "wasm32", target_feature = "simd128")
))]
impl Permutation<[PackedGoldilocks; WIDTH]> for ArmoredPoseidon {
    #[inline]
    fn permute_mut(&self, input: &mut [PackedGoldilocks; WIDTH]) {
        self.permute_packed(input);
    }
}

#[cfg(any(
    all(target_arch = "aarch64", target_feature = "neon"),
    all(
        target_arch = "x86_64",
        any(target_feature = "avx2", target_feature = "avx512f")
    ),
    all(target_arch = "wasm32", target_feature = "simd128")
))]
impl CryptographicPermutation<[PackedGoldilocks; WIDTH]> for ArmoredPoseidon {}

/// Generic array-of-packed / vector permutation support for Plonky3 MMCS.
impl<R: PrimeCharacteristicRing + Copy + Sync> Permutation<[[R; WIDTH]; 1]> for ArmoredPoseidon {
    #[inline]
    fn permute_mut(&self, input: &mut [[R; WIDTH]; 1]) {
        self.permute_generic(&mut input[0]);
    }
}
