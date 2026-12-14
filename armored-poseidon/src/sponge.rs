//! SAFE capacity-6 sponge and domain-separated Merkle compression for Armored Poseidon.
//!
//! Uses injective `10*` padding for streaming inputs, an explicit `(domain, mode, len)`
//! capacity IV for fixed-length inputs, and capacity-6 sponge compression for MMCS nodes.

use p3_field::{PrimeCharacteristicRing, PrimeField64};
use p3_goldilocks::Goldilocks;
use p3_symmetric::{CryptographicHasher, PseudoCompressionFunction};
use thiserror::Error;

use crate::permutation::ArmoredPoseidon;
use crate::{DIGEST_WORDS, GOLDILOCKS_MODULUS, RATE, WIDTH};

/// Errors when decoding canonical Goldilocks digests from bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum CodecError {
    /// A 64-bit little-endian lane was `>= p = 2^64 - 2^32 + 1`.
    #[error("non-canonical Goldilocks limb {value:#018x} at lane {lane}")]
    NonCanonicalLimb { lane: usize, value: u64 },
}

/// 8-byte domain separation tag bound injectively into capacity lanes 6 and 7.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct DomainTag(pub [u8; 8]);

impl DomainTag {
    pub const NOTE_AK: Self = Self(*b"MZ4-AK\0\0");
    pub const NOTE_PK: Self = Self(*b"MZ4-PK\0\0");
    pub const NOTE_NI: Self = Self(*b"MZ4-NI\0\0");
    pub const NOTE_CM: Self = Self(*b"MZ4-CM\0\0");
    pub const NOTE_NF: Self = Self(*b"MZ4-NF\0\0");
    pub const NOTE_ND: Self = Self(*b"MZ4-ND\0\0");
    pub const NOTE_CB: Self = Self(*b"MZ4-CB\0\0");
    pub const NOTE_TR: Self = Self(*b"MZ4-TR\0\0");
    pub const NOTE_BIND: Self = Self(*b"MZ4-BIND");
    pub const SMT_LEAF: Self = Self(*b"MZ4-SMTL");
    pub const SMT_NODE: Self = Self(*b"MZ4-SMTN");
    pub const TX_AGG: Self = Self(*b"MZ4-TXAG");
    pub const BLOCK_STATE: Self = Self(*b"MZ4-BLKS");
    pub const CHAIN_IVC: Self = Self(*b"MZ4-CHIV");
    pub const HEADER_ID: Self = Self(*b"MZ4-HDR\0");
    pub const MMCS_LEAF: Self = Self(*b"MZ4-LEAF");
    pub const MMCS_NODE: Self = Self(*b"MZ4-NODE");
    pub const BYTES_48: Self = Self(*b"MZ4-BYTE");

    #[inline]
    #[must_use]
    pub const fn from_bytes(tag: [u8; 8]) -> Self {
        Self(tag)
    }

    /// Split into two 32-bit little-endian `u64` values (each `< 2^32 << p`, strictly injective).
    #[inline]
    #[must_use]
    pub const fn to_capacity_pair(self) -> (u64, u64) {
        let lo = u32::from_le_bytes([self.0[0], self.0[1], self.0[2], self.0[3]]) as u64;
        let hi = u32::from_le_bytes([self.0[4], self.0[5], self.0[6], self.0[7]]) as u64;
        (lo, hi)
    }
}

/// Mode flag stored in capacity lane 8 to make fixed-length, streaming, and byte modes disjoint.
pub const MODE_FIXED_FIELDS: u64 = 1;
pub const MODE_STREAM_10STAR: u64 = 2;
pub const MODE_BYTES_56BIT: u64 = 3;

/// Build the initial SAFE capacity-6 state `[0; 6] || [tag_lo, tag_hi, mode, len, 0, 0]`.
#[inline]
#[must_use]
pub fn initial_state<R: PrimeCharacteristicRing>(
    domain: DomainTag,
    mode: u64,
    len_hint: u64,
) -> [R; WIDTH] {
    let (lo, hi) = domain.to_capacity_pair();
    let mut state = core::array::from_fn(|_| R::ZERO);
    state[RATE] = R::from_u64(lo);
    state[RATE + 1] = R::from_u64(hi);
    state[RATE + 2] = R::from_u64(mode);
    state[RATE + 3] = R::from_u64(len_hint);
    state
}

/// Armored Poseidon sponge implementing Plonky3 `CryptographicHasher` with
/// SAFE capacity IV + mandatory injective `10*` padding (anti-CVE-2026-32129).
#[derive(Debug, Clone, Copy)]
pub struct ArmoredPoseidonSponge {
    perm: ArmoredPoseidon,
    domain: DomainTag,
}

impl ArmoredPoseidonSponge {
    #[inline]
    #[must_use]
    pub const fn new(domain: DomainTag) -> Self {
        Self {
            perm: ArmoredPoseidon::new(),
            domain,
        }
    }

    #[inline]
    #[must_use]
    pub const fn domain(&self) -> DomainTag {
        self.domain
    }

    /// Hash a known-length slice of Goldilocks elements with exact length bound in capacity
    /// (`mode = 1`). Any partial final block is padded with `1, 0, ...`.
    ///
    /// Strictly injective: distinct lengths yield distinct capacity lane 9 before round 0;
    /// equal lengths differing at any index yield distinct absorbed rate blocks.
    pub fn hash_fixed_fields(&self, input: &[Goldilocks]) -> [Goldilocks; DIGEST_WORDS] {
        let mut state: [Goldilocks; WIDTH] =
            initial_state(self.domain, MODE_FIXED_FIELDS, input.len() as u64);

        if input.is_empty() {
            state[0] += Goldilocks::ONE;
            self.perm.permute_goldilocks(&mut state);
            return core::array::from_fn(|i| state[i]);
        }

        let mut chunks = input.chunks_exact(RATE);
        for chunk in &mut chunks {
            for (s, &x) in state.iter_mut().take(RATE).zip(chunk.iter()) {
                *s += x;
            }
            self.perm.permute_goldilocks(&mut state);
        }

        let rem = chunks.remainder();
        if !rem.is_empty() {
            for (s, &x) in state.iter_mut().take(rem.len()).zip(rem.iter()) {
                *s += x;
            }
            state[rem.len()] += Goldilocks::ONE;
            self.perm.permute_goldilocks(&mut state);
        }

        core::array::from_fn(|i| state[i])
    }

    /// Generic fixed-length field slice hashing over any `PrimeCharacteristicRing`.
    #[must_use]
    pub fn hash_fixed_generic<R: PrimeCharacteristicRing>(&self, input: &[R]) -> [R; DIGEST_WORDS] {
        let mut state: [R; WIDTH] =
            initial_state(self.domain, MODE_FIXED_FIELDS, input.len() as u64);

        if input.is_empty() {
            state[0] += R::ONE;
            self.perm.permute_generic(&mut state);
            return core::array::from_fn(|i| state[i].dup());
        }

        let mut chunks = input.chunks_exact(RATE);
        for chunk in &mut chunks {
            for (s, x) in state.iter_mut().take(RATE).zip(chunk.iter()) {
                *s += x.dup();
            }
            self.perm.permute_generic(&mut state);
        }

        let rem = chunks.remainder();
        if !rem.is_empty() {
            for (s, x) in state.iter_mut().take(rem.len()).zip(rem.iter()) {
                *s += x.dup();
            }
            state[rem.len()] += R::ONE;
            self.perm.permute_generic(&mut state);
        }

        core::array::from_fn(|i| state[i].dup())
    }

    /// Streaming `10*`-padded sponge absorption over any `PrimeCharacteristicRing` (`mode = 2`).
    ///
    /// Always appends sentinel `R::ONE` after the final input element; when `len % RATE == 0`,
    /// an explicit padding block `[1, 0, 0, 0, 0, 0]` is absorbed. Strictly injective on all
    /// finite sequences `List F_p` regardless of trailing zeros (remedies CVE-2026-32129).
    #[must_use]
    pub fn hash_stream_10star<R, I>(&self, input: I) -> [R; DIGEST_WORDS]
    where
        R: PrimeCharacteristicRing,
        I: IntoIterator<Item = R>,
    {
        let mut state: [R; WIDTH] = initial_state(self.domain, MODE_STREAM_10STAR, 0);
        let mut pos = 0usize;

        for elem in input {
            state[pos] += elem;
            pos += 1;
            if pos == RATE {
                self.perm.permute_generic(&mut state);
                pos = 0;
            }
        }

        // Mandatory `10*` sentinel: guaranteed injective even when `pos == 0`.
        state[pos] += R::ONE;
        self.perm.permute_generic(&mut state);

        core::array::from_fn(|i| state[i].dup())
    }

    /// Fast scalar `Goldilocks` streaming `10*` sponge absorb (identical semantics to
    /// `hash_stream_10star`, using `permute_goldilocks`).
    pub fn hash_stream_10star_goldilocks<I>(&self, input: I) -> [Goldilocks; DIGEST_WORDS]
    where
        I: IntoIterator<Item = Goldilocks>,
    {
        let mut state: [Goldilocks; WIDTH] = initial_state(self.domain, MODE_STREAM_10STAR, 0);
        let mut pos = 0usize;

        for elem in input {
            state[pos] += elem;
            pos += 1;
            if pos == RATE {
                self.perm.permute_goldilocks(&mut state);
                pos = 0;
            }
        }

        // Mandatory `10*` sentinel: guaranteed injective even when `pos == 0`.
        state[pos] += Goldilocks::ONE;
        self.perm.permute_goldilocks(&mut state);

        core::array::from_fn(|i| state[i])
    }

    /// Hash an arbitrary byte slice injectively using 7-byte (56-bit `< p`) little-endian
    /// chunks with exact byte length bound in capacity (`mode = 3`) plus `10*` sentinel.
    pub fn hash_bytes(&self, bytes: &[u8]) -> [Goldilocks; DIGEST_WORDS] {
        let mut state: [Goldilocks; WIDTH] =
            initial_state(self.domain, MODE_BYTES_56BIT, bytes.len() as u64);

        let mut pos = 0usize;
        for chunk in bytes.chunks(7) {
            let mut acc = 0u64;
            for (i, &b) in chunk.iter().enumerate() {
                acc |= u64::from(b) << (8 * i);
            }
            state[pos] += Goldilocks::from_u64(acc);
            pos += 1;
            if pos == RATE {
                self.perm.permute_goldilocks(&mut state);
                pos = 0;
            }
        }

        // Always append `1` sentinel so empty and full-block inputs are unambiguously finalized.
        state[pos] += Goldilocks::ONE;
        self.perm.permute_goldilocks(&mut state);

        core::array::from_fn(|i| state[i])
    }
}

impl<R: PrimeCharacteristicRing + Sync> CryptographicHasher<R, [R; DIGEST_WORDS]>
    for ArmoredPoseidonSponge
{
    #[inline]
    fn hash_iter<I>(&self, input: I) -> [R; DIGEST_WORDS]
    where
        I: IntoIterator<Item = R>,
    {
        self.hash_stream_10star(input)
    }
}

/// Domain-separated 2-to-1 Merkle compression built on the capacity-6 sponge (`MMCS_NODE`).
///
/// Unlike Poseidon2's raw `TruncatedPermutation` compression mode (vulnerable to increased
/// extra constraint budget `E_c = t - d` in ePrint 2026/306 & 2026/1792), this compresses
/// two 6-element digests via 2 sponge absorbs with fixed capacity `c = 6` (`E_c = 0`).
#[derive(Debug, Clone, Copy)]
pub struct ArmoredPoseidonCompress {
    sponge: ArmoredPoseidonSponge,
}

impl ArmoredPoseidonCompress {
    #[inline]
    #[must_use]
    pub const fn new(domain: DomainTag) -> Self {
        Self {
            sponge: ArmoredPoseidonSponge::new(domain),
        }
    }

    #[inline]
    #[must_use]
    pub const fn mmcs_default() -> Self {
        Self::new(DomainTag::MMCS_NODE)
    }
}

impl Default for ArmoredPoseidonCompress {
    fn default() -> Self {
        Self::mmcs_default()
    }
}

impl<R: PrimeCharacteristicRing + Sync> PseudoCompressionFunction<[R; DIGEST_WORDS], 2>
    for ArmoredPoseidonCompress
{
    #[inline]
    fn compress(&self, input: [[R; DIGEST_WORDS]; 2]) -> [R; DIGEST_WORDS] {
        let [left, right] = input;
        let mut flat: [R; 2 * DIGEST_WORDS] = core::array::from_fn(|i| {
            if i < DIGEST_WORDS {
                left[i].dup()
            } else {
                right[i - DIGEST_WORDS].dup()
            }
        });
        // Run fixed-length capacity-6 sponge (exact_len = 12, 2 absorbs).
        let out = self.sponge.hash_fixed_generic(&flat);
        // Explicitly silence unused mut warning if any; flat is read-only.
        let _ = &mut flat;
        out
    }
}

/// Serialize a 6-element Goldilocks digest as 48 little-endian canonical bytes.
#[must_use]
pub fn digest_to_bytes(digest: &[Goldilocks; DIGEST_WORDS]) -> [u8; 48] {
    let mut out = [0u8; 48];
    for (i, elem) in digest.iter().enumerate() {
        out[8 * i..8 * (i + 1)].copy_from_slice(&elem.as_canonical_u64().to_le_bytes());
    }
    out
}

/// Deserialize 48 little-endian bytes into 6 canonical Goldilocks elements, rejecting
/// any limb `>= p = 2^64 - 2^32 + 1`.
pub fn bytes_to_digest(bytes: &[u8; 48]) -> Result<[Goldilocks; DIGEST_WORDS], CodecError> {
    let mut out = [Goldilocks::ZERO; DIGEST_WORDS];
    for (lane, slot) in out.iter_mut().enumerate() {
        let mut buf = [0u8; 8];
        buf.copy_from_slice(&bytes[8 * lane..8 * (lane + 1)]);
        let value = u64::from_le_bytes(buf);
        if value >= GOLDILOCKS_MODULUS {
            return Err(CodecError::NonCanonicalLimb { lane, value });
        }
        *slot = Goldilocks::from_u64(value);
    }
    Ok(out)
}

/// Convenience helper: hash arbitrary bytes to a canonical 48-byte digest.
#[must_use]
pub fn hash_bytes_48(domain: DomainTag, bytes: &[u8]) -> [u8; 48] {
    let digest = ArmoredPoseidonSponge::new(domain).hash_bytes(bytes);
    digest_to_bytes(&digest)
}

/// Convenience helper: hash fixed-length Goldilocks fields to a canonical 48-byte digest.
#[must_use]
pub fn hash_fields_48(domain: DomainTag, elems: &[Goldilocks]) -> [u8; 48] {
    let digest = ArmoredPoseidonSponge::new(domain).hash_fixed_fields(elems);
    digest_to_bytes(&digest)
}

/// Plonky3 MMCS leaf hasher outputting canonical `[u64; 6]` digests.
#[derive(Debug, Clone, Copy)]
pub struct ArmoredPoseidonMmcsHash {
    sponge: ArmoredPoseidonSponge,
}

impl ArmoredPoseidonMmcsHash {
    #[inline]
    #[must_use]
    pub const fn new(domain: DomainTag) -> Self {
        Self {
            sponge: ArmoredPoseidonSponge::new(domain),
        }
    }

    #[inline]
    #[must_use]
    pub const fn mmcs_default() -> Self {
        Self::new(DomainTag::MMCS_LEAF)
    }
}

impl Default for ArmoredPoseidonMmcsHash {
    fn default() -> Self {
        Self::mmcs_default()
    }
}

impl CryptographicHasher<Goldilocks, [u64; DIGEST_WORDS]> for ArmoredPoseidonMmcsHash {
    #[inline]
    fn hash_iter<I: IntoIterator<Item = Goldilocks>>(&self, input: I) -> [u64; DIGEST_WORDS] {
        let dig = self.sponge.hash_stream_10star_goldilocks(input);
        core::array::from_fn(|i| dig[i].as_canonical_u64())
    }
}

/// Plonky3 MMCS 2-to-1 compressor outputting canonical `[u64; 6]` digests via capacity-6 sponge.
#[derive(Debug, Clone, Copy)]
pub struct ArmoredPoseidonMmcsCompress {
    compress: ArmoredPoseidonCompress,
}

impl ArmoredPoseidonMmcsCompress {
    #[inline]
    #[must_use]
    pub const fn new(domain: DomainTag) -> Self {
        Self {
            compress: ArmoredPoseidonCompress::new(domain),
        }
    }

    #[inline]
    #[must_use]
    pub const fn mmcs_default() -> Self {
        Self::new(DomainTag::MMCS_NODE)
    }
}

impl Default for ArmoredPoseidonMmcsCompress {
    fn default() -> Self {
        Self::mmcs_default()
    }
}

impl PseudoCompressionFunction<[u64; DIGEST_WORDS], 2> for ArmoredPoseidonMmcsCompress {
    #[inline]
    fn compress(&self, input: [[u64; DIGEST_WORDS]; 2]) -> [u64; DIGEST_WORDS] {
        let flat: [Goldilocks; 2 * DIGEST_WORDS] = core::array::from_fn(|i| {
            if i < DIGEST_WORDS {
                Goldilocks::from_u64(input[0][i])
            } else {
                Goldilocks::from_u64(input[1][i - DIGEST_WORDS])
            }
        });
        let dig = self.compress.sponge.hash_fixed_fields(&flat);
        core::array::from_fn(|i| dig[i].as_canonical_u64())
    }
}

/// Native field-element MMCS leaf hasher outputting `[Goldilocks; 6]` (scalar) and
/// `[PackedGoldilocks; 6]` (NEON/AVX2 SIMD) for direct use with `ArmoredPoseidonChallenger`
/// and Plonky3 `MerkleTreeHidingMmcs<PackedGoldilocks, PackedGoldilocks, ...>`.
#[derive(Debug, Clone, Copy)]
pub struct ArmoredPoseidonFieldMmcsHash {
    sponge: ArmoredPoseidonSponge,
}

impl ArmoredPoseidonFieldMmcsHash {
    #[inline]
    #[must_use]
    pub const fn new(domain: DomainTag) -> Self {
        Self {
            sponge: ArmoredPoseidonSponge::new(domain),
        }
    }

    #[inline]
    #[must_use]
    pub const fn mmcs_default() -> Self {
        Self::new(DomainTag::MMCS_LEAF)
    }

    /// Packed SIMD streaming `10*` sponge absorb (identical semantics to scalar).
    pub fn hash_stream_10star_packed<I>(
        &self,
        input: I,
    ) -> [crate::permutation::PackedGoldilocks; DIGEST_WORDS]
    where
        I: IntoIterator<Item = crate::permutation::PackedGoldilocks>,
    {
        use crate::permutation::PackedGoldilocks;
        let mut state: [PackedGoldilocks; WIDTH] =
            initial_state(self.sponge.domain, MODE_STREAM_10STAR, 0);
        let mut pos = 0usize;
        for elem in input {
            state[pos] += elem;
            pos += 1;
            if pos == RATE {
                self.sponge.perm.permute_packed(&mut state);
                pos = 0;
            }
        }
        state[pos] += PackedGoldilocks::ONE;
        self.sponge.perm.permute_packed(&mut state);
        core::array::from_fn(|i| state[i])
    }
}

impl Default for ArmoredPoseidonFieldMmcsHash {
    fn default() -> Self {
        Self::mmcs_default()
    }
}

impl CryptographicHasher<Goldilocks, [Goldilocks; DIGEST_WORDS]> for ArmoredPoseidonFieldMmcsHash {
    #[inline]
    fn hash_iter<I: IntoIterator<Item = Goldilocks>>(
        &self,
        input: I,
    ) -> [Goldilocks; DIGEST_WORDS] {
        self.sponge.hash_stream_10star_goldilocks(input)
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
impl
    CryptographicHasher<
        crate::permutation::PackedGoldilocks,
        [crate::permutation::PackedGoldilocks; DIGEST_WORDS],
    > for ArmoredPoseidonFieldMmcsHash
{
    #[inline]
    fn hash_iter<I: IntoIterator<Item = crate::permutation::PackedGoldilocks>>(
        &self,
        input: I,
    ) -> [crate::permutation::PackedGoldilocks; DIGEST_WORDS] {
        self.hash_stream_10star_packed(input)
    }
}

/// Native field-element MMCS 2-to-1 compressor outputting `[Goldilocks; 6]` (scalar)
/// and `[PackedGoldilocks; 6]` (SIMD), using the capacity-6 sponge (`MMCS_NODE`).
#[derive(Debug, Clone, Copy)]
pub struct ArmoredPoseidonFieldMmcsCompress {
    sponge: ArmoredPoseidonSponge,
}

impl ArmoredPoseidonFieldMmcsCompress {
    #[inline]
    #[must_use]
    pub const fn new(domain: DomainTag) -> Self {
        Self {
            sponge: ArmoredPoseidonSponge::new(domain),
        }
    }

    #[inline]
    #[must_use]
    pub const fn mmcs_default() -> Self {
        Self::new(DomainTag::MMCS_NODE)
    }
}

impl Default for ArmoredPoseidonFieldMmcsCompress {
    fn default() -> Self {
        Self::mmcs_default()
    }
}

impl PseudoCompressionFunction<[Goldilocks; DIGEST_WORDS], 2> for ArmoredPoseidonFieldMmcsCompress {
    #[inline]
    fn compress(&self, input: [[Goldilocks; DIGEST_WORDS]; 2]) -> [Goldilocks; DIGEST_WORDS] {
        let mut flat = [Goldilocks::ZERO; 2 * DIGEST_WORDS];
        flat[..DIGEST_WORDS].copy_from_slice(&input[0]);
        flat[DIGEST_WORDS..].copy_from_slice(&input[1]);
        self.sponge.hash_fixed_fields(&flat)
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
impl PseudoCompressionFunction<[crate::permutation::PackedGoldilocks; DIGEST_WORDS], 2>
    for ArmoredPoseidonFieldMmcsCompress
{
    #[inline]
    fn compress(
        &self,
        input: [[crate::permutation::PackedGoldilocks; DIGEST_WORDS]; 2],
    ) -> [crate::permutation::PackedGoldilocks; DIGEST_WORDS] {
        use crate::permutation::PackedGoldilocks;
        let mut state: [PackedGoldilocks; WIDTH] = initial_state(
            self.sponge.domain,
            MODE_FIXED_FIELDS,
            (2 * DIGEST_WORDS) as u64,
        );
        for i in 0..RATE {
            state[i] += input[0][i];
        }
        self.sponge.perm.permute_packed(&mut state);
        for i in 0..RATE {
            state[i] += input[1][i];
        }
        self.sponge.perm.permute_packed(&mut state);
        core::array::from_fn(|i| state[i])
    }
}
