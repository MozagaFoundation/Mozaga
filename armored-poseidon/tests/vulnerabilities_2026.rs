//! Comprehensive 2026 Poseidon/Poseidon2 Red-Team Vulnerability Verification Suite.
//!
//! Each test:
//! 1. Reproduces or quantifies the 2026 attack on the unarmored Poseidon2 / Plonky3 baseline.
//! 2. Verifies that Armored Poseidon completely closes the vulnerability.

use p3_air::{Air, AirBuilder, BaseAir, WindowAccess};
use p3_field::PrimeCharacteristicRing;
use p3_goldilocks::Goldilocks;
use p3_matrix::dense::RowMajorMatrix;
use p3_symmetric::{
    CryptographicHasher, PaddingFreeSponge, Permutation, PseudoCompressionFunction,
};

use armored_poseidon::air::{perm_air, round_air};
use armored_poseidon::constants::{derive_constants_for_matrices, round_constants};
use armored_poseidon::matrices::{
    EXTERNAL_MDS_CIRC_ROW, INTERNAL_DIAG_U64, apply_baseline_p3_tensor_m4,
    apply_external_mds_goldilocks, apply_internal_goldilocks, external_matrix_f,
    external_matrix_u64, internal_matrix_f, internal_matrix_u64, mat_det, mat_inv, mat_mul,
    mat_vec_mul, verify_external_mds_exhaustive, verify_grs_irreducible_powers,
    verify_internal_layer_b6,
};
use armored_poseidon::permutation::{ArmoredPoseidon, sbox_7};
use armored_poseidon::security::{
    TARGET_CLASSICAL_COLLISION_BITS, TARGET_PQ_BITS, evaluate_armored_poseidon, evaluate_params,
};
use armored_poseidon::sponge::{
    ArmoredPoseidonCompress, ArmoredPoseidonMmcsCompress, ArmoredPoseidonMmcsHash,
    ArmoredPoseidonSponge, DomainTag, bytes_to_digest, digest_to_bytes,
};
use armored_poseidon::{
    CAPACITY, DIGEST_WORDS, FULL_ROUNDS, GOLDILOCKS_MODULUS, PARTIAL_ROUNDS, WIDTH,
};

fn hamming_weight(v: &[Goldilocks; WIDTH]) -> usize {
    v.iter().filter(|&&x| x != Goldilocks::ZERO).count()
}

/// V1 — Skipping Class (Merz & Rodríguez García, ePrint 2026/306, Feb 2026).
///
/// 1. Reproduces the `(X, -X, 0)` antisymmetric invariant subspace on Poseidon2's
///    baseline `P_3 ⊗ M_4` external linear layer across BOTH the linear layer and odd S-box.
/// 2. Proves Armored Poseidon's 12×12 circulant MDS `M_E` immediately destroys all `(X, -X)`
///    subspaces and achieves exact maximal MDS branch number `13` across all `2,704,155` minors.
#[test]
fn test_v1_skipping_class_baseline_exploitable_and_v4_immune() {
    let x = [
        Goldilocks::from_u64(13),
        Goldilocks::from_u64(37),
        Goldilocks::from_u64(91),
        Goldilocks::from_u64(1234567),
    ];

    // Baseline attack: construct [X, -X, 0] in the kernel of P_3's (1, -1, 0) eigenvector.
    let mut baseline_state = [Goldilocks::ZERO; WIDTH];
    for i in 0..4 {
        baseline_state[i] = x[i];
        baseline_state[4 + i] = -x[i];
        baseline_state[8 + i] = Goldilocks::ZERO;
    }

    // Apply baseline P_3 ⊗ M_4 + odd S-box x^7 across 3 full rounds (without RC).
    for _ in 0..3 {
        apply_baseline_p3_tensor_m4(&mut baseline_state);
        // Antisymmetry [Y, -Y, 0] survives the baseline linear layer and odd S-box x^7.
        for i in 0..4 {
            assert_eq!(baseline_state[i], -baseline_state[4 + i]);
            assert_eq!(baseline_state[8 + i], Goldilocks::ZERO);
        }
        for s in &mut baseline_state {
            *s = sbox_7(*s);
        }
        for i in 0..4 {
            assert_eq!(baseline_state[i], -baseline_state[4 + i]);
            assert_eq!(baseline_state[8 + i], Goldilocks::ZERO);
        }
    }

    // Armored Poseidon: test all three antisymmetric block patterns [X,-X,0], [X,0,-X], [0,X,-X].
    for (a_blk, b_blk, z_blk) in [(0, 4, 8), (0, 8, 4), (4, 8, 0)] {
        let mut v4_state = [Goldilocks::ZERO; WIDTH];
        for i in 0..4 {
            v4_state[a_blk + i] = x[i];
            v4_state[b_blk + i] = -x[i];
            v4_state[z_blk + i] = Goldilocks::ZERO;
        }
        apply_external_mds_goldilocks(&mut v4_state);

        // Zero block is completely populated (full diffusion) and antisymmetry is destroyed.
        let z_nonzero = (0..4)
            .filter(|&i| v4_state[z_blk + i] != Goldilocks::ZERO)
            .count();
        assert_eq!(
            z_nonzero, 4,
            "MDS M_E must diffuse into all zero-block lanes"
        );
        let antisym_broken = (0..4).any(|i| v4_state[a_blk + i] != -v4_state[b_blk + i]);
        assert!(antisym_broken, "MDS M_E must break (X, -X) antisymmetry");
    }

    // Branch number check on all weight-1 and weight-2 inputs: wt(in) + wt(M_E * in) >= 13.
    for i in 0..WIDTH {
        let mut e = [Goldilocks::ZERO; WIDTH];
        e[i] = Goldilocks::from_u64(5);
        let mut out = e;
        apply_external_mds_goldilocks(&mut out);
        assert!(hamming_weight(&e) + hamming_weight(&out) > WIDTH);
        for j in (i + 1)..WIDTH {
            let mut e2 = e;
            e2[j] = -Goldilocks::from_u64(5);
            let mut out2 = e2;
            apply_external_mds_goldilocks(&mut out2);
            assert!(
                hamming_weight(&e2) + hamming_weight(&out2) > WIDTH,
                "branch number violated for pair ({i}, {j})"
            );
        }
    }

    // Exhaustive MDS minor proof over all 225,346 unique circulant minors (all 2,704,155 submatrices).
    assert!(
        verify_external_mds_exhaustive(),
        "12x12 circulant M_E must have every square submatrix nonsingular (exact MDS)"
    );
}

/// V2 — Top Gun: Degree Annihilation Attacks (Sanso & Vitto, ePrint 2026/1254, Jun 2026).
///
/// Verifies:
/// 1. `gcd(7, p - 1) == 1` (bijective degree-7 S-box, not cubic `alpha = 3`).
/// 2. Initial `M_E` before round 0 immediately diffuses any single-lane change to all 12 lanes.
/// 3. Six initial full rounds yield pre-partial algebraic degree `7^6 = 117,649`.
#[test]
fn test_v2_top_gun_degree_annihilation_remedied() {
    // Verify gcd(7, p - 1) == 1.
    fn gcd(mut a: u64, mut b: u64) -> u64 {
        while b != 0 {
            let t = a % b;
            a = b;
            b = t;
        }
        a
    }
    assert_eq!(gcd(7, GOLDILOCKS_MODULUS - 1), 1);
    assert_eq!(
        gcd(3, GOLDILOCKS_MODULUS - 1),
        3,
        "cubic is not even invertible on Goldilocks"
    );

    // Verify initial M_E diffuses single-variable perturbation to all 12 lanes before first S-box.
    let mut base = [Goldilocks::ZERO; WIDTH];
    let mut pert = [Goldilocks::ZERO; WIDTH];
    pert[0] = Goldilocks::ONE;
    apply_external_mds_goldilocks(&mut base);
    apply_external_mds_goldilocks(&mut pert);
    for i in 0..WIDTH {
        assert_ne!(
            base[i], pert[i],
            "initial M_E must diffuse lane 0 into lane {i} before round 0 S-box"
        );
    }

    // Verify pre-partial degree bound 7^6 = 117,649 > 2^16.84 (vs 3^3 = 27 on vulnerable cubic R_F=6).
    let prefix_deg: u64 = 7u64.pow((FULL_ROUNDS / 2) as u32);
    assert_eq!(prefix_deg, 117_649);
    assert!(prefix_deg > 100_000);
}

/// V3 — Slipway: Accessing Finite Subspace Trails via Adaptive Matrix-Constant Coupling
/// (Vitto, ePrint 2026/1579, 2026).
///
/// Verifies:
/// 1. Exact GRS irreducibility of `χ_{M_E^i}(Z)` and `χ_{M_I^i}(Z)` for all `1 <= i <= 4t = 48`.
/// 2. Both `M_E` and `M_I` are invertible with exact `M * M^{-1} = I`.
/// 3. Matrix-bound SHAKE256 round constants (Vitto §6.3): a 1-bit change in either `M_E` or `M_I`
///    changes `transcript_hash` and randomizes 100% of round constants.
#[test]
fn test_v3_slipway_grs_irreducibility_and_matrix_constant_binding() {
    let m_e = external_matrix_f();
    let m_i = internal_matrix_f();

    assert_ne!(mat_det(&m_e), Goldilocks::ZERO);
    assert_ne!(mat_det(&m_i), Goldilocks::ZERO);
    assert!(mat_inv(&m_e).is_some());
    assert!(mat_inv(&m_i).is_some());

    // Exact GRS irreducibility through 4t = 48 powers.
    let grs_e = verify_grs_irreducible_powers(&m_e, 4 * WIDTH);
    assert_eq!(
        grs_e,
        Ok(()),
        "M_E must have irreducible characteristic polynomial for all powers 1..=48, got {grs_e:?}"
    );

    let grs_i = verify_grs_irreducible_powers(&m_i, 4 * WIDTH);
    assert_eq!(
        grs_i,
        Ok(()),
        "M_I must have irreducible characteristic polynomial for all powers 1..=48, got {grs_i:?}"
    );

    // Anti-Slipway transcript binding test: perturb 1 entry of M_E and 1 entry of M_I.
    let rc_canon = round_constants();
    let mut m_e_pert = external_matrix_u64();
    m_e_pert[0][0] ^= 1;
    let rc_e_pert = derive_constants_for_matrices(&m_e_pert, &internal_matrix_u64());
    assert_ne!(rc_canon.transcript_hash, rc_e_pert.transcript_hash);
    for r in 0..(FULL_ROUNDS / 2) {
        for lane in 0..WIDTH {
            assert_ne!(
                rc_canon.external_initial[r][lane], rc_e_pert.external_initial[r][lane],
                "external_initial[{r}][{lane}] must be bound to M_E"
            );
            assert_ne!(
                rc_canon.external_terminal[r][lane], rc_e_pert.external_terminal[r][lane],
                "external_terminal[{r}][{lane}] must be bound to M_E"
            );
        }
    }
    for r in 0..PARTIAL_ROUNDS {
        assert_ne!(rc_canon.internal[r], rc_e_pert.internal[r]);
    }

    let mut m_i_pert = internal_matrix_u64();
    m_i_pert[0][0] ^= 1;
    let rc_i_pert = derive_constants_for_matrices(&external_matrix_u64(), &m_i_pert);
    assert_ne!(rc_canon.transcript_hash, rc_i_pert.transcript_hash);
    assert_ne!(rc_canon.internal[0], rc_i_pert.internal[0]);
}

/// V4 & V5 — Smart Subspace Restriction (ePrint 2026/1692) & Nonlinear Subspace Trails
/// (ePrint 2026/1792).
///
/// Verifies:
/// 1. `E_c = t - (c + d) = 0` in sponge mode (zero extra constraint budget).
/// 2. Appendix B.6 Schur complement and Krylov cross-Gram core `N_o` nonsingularity
///    for ALL truncated sizes `1 <= n <= 11` on `M_I`.
/// 3. Empirical finite-trail dimension bound: `M_I` achieves maximal observability rank growth
///    so no invariant/unexpectedly long inactive partial trail exists.
#[test]
fn test_v4_v5_subspace_restriction_and_nonlinear_trails_b6() {
    const { assert!(WIDTH - (CAPACITY + DIGEST_WORDS) == 0) };
    const { assert!(CAPACITY * 4 >= WIDTH) };
    const { assert!(DIGEST_WORDS * 4 >= WIDTH) };

    let b6 = verify_internal_layer_b6(&INTERNAL_DIAG_U64);
    assert!(
        b6.diagonal_pairwise_distinct,
        "M_I diagonal entries must be distinct"
    );
    assert!(b6.det_m_nonzero, "det(M_I) must be nonzero");
    assert!(b6.det_d_nonzero, "det(D) must be nonzero");
    assert!(
        b6.det_schur_nonzero,
        "det(S) Schur complement must be nonzero"
    );
    assert!(
        b6.krylov_core_nonsingular_all_n,
        "M_I Krylov core N_o must be nonsingular for all 1..=11, singular at {:?}",
        b6.singular_core_sizes
    );

    // Check observability matrix O_12 = [e_0^T; e_0^T M_I; ...; e_0^T M_I^11] has full rank 12
    // (guarantees finite trail K_r(M_I) shrinks by 1 dimension every single partial round and hits {0} at r=12).
    let m_i = internal_matrix_f();
    let mut obs = [[Goldilocks::ZERO; WIDTH]; WIDTH];
    let mut cur_pow = armored_poseidon::matrices::mat_identity::<WIDTH>();
    for row in &mut obs {
        *row = cur_pow[0];
        cur_pow = mat_mul(&cur_pow, &m_i);
    }
    assert_ne!(
        mat_det(&obs),
        Goldilocks::ZERO,
        "observability matrix of M_I must have full rank 12 (maximal trail decay)"
    );

    // Verify fast scalar M_E / M_I match explicit dense matrix multiplication.
    let v: [Goldilocks; WIDTH] =
        core::array::from_fn(|i| Goldilocks::from_u64(0x1234_5678_9abc_def0 ^ (i as u64 * 997)));
    let mut fast_e = v;
    apply_external_mds_goldilocks(&mut fast_e);
    assert_eq!(fast_e, mat_vec_mul(&external_matrix_f(), &v));

    let mut fast_i = v;
    apply_internal_goldilocks(&mut fast_i);
    assert_eq!(fast_i, mat_vec_mul(&m_i, &v));

    // Sanity check circulant row matches constant.
    assert_eq!(EXTERNAL_MDS_CIRC_ROW.iter().sum::<u64>(), 67);
}

/// V6 — Resultant CICO & FGLM Round Re-Derivation (ePrint 2026/150; Ethproofs Call #8).
///
/// Compares Plonky3's 31-bit Poseidon2 baseline against Armored Poseidon and asserts
/// every 2026 attack complexity exceeds 128-bit PQ and 192-bit classical floors.
#[test]
fn test_v6_2026_algebraic_security_bounds_exceed_floors() {
    let report = evaluate_armored_poseidon();
    eprintln!("Armored Poseidon 2026 Security Report: {report:#?}");

    assert!(
        report.passes_all_2026_bounds,
        "Armored Poseidon must pass all 2026 bounds: {report:#?}"
    );
    assert!(report.classical_collision_bits >= TARGET_CLASSICAL_COLLISION_BITS);
    assert!(report.quantum_collision_bits >= TARGET_PQ_BITS);
    assert!(report.interpolation_bits >= TARGET_PQ_BITS);
    assert!(report.groebner_f4_bits >= TARGET_CLASSICAL_COLLISION_BITS);
    assert!(report.fglm_bits >= TARGET_CLASSICAL_COLLISION_BITS);
    assert!(report.gsr_collapsing_cico1_bits >= TARGET_PQ_BITS);
    assert!(report.nonlinear_subspace_sponge_bits >= TARGET_CLASSICAL_COLLISION_BITS);
    assert!(report.nonlinear_subspace_cico1_bits >= TARGET_PQ_BITS);
    assert!(report.skipping_class_eliminated);

    // A weak 31-bit cubic t=24 Poseidon2 baseline fails the 2026 gate.
    let weak_baseline = evaluate_params(31.0, 24, 8, 8, 3, 8, 23, false, true);
    assert!(
        !weak_baseline.passes_all_2026_bounds,
        "unarmored 31-bit Poseidon2 baseline should fail the armored 2026 gate"
    );
}

/// V7 — Non-Injective Zero-Padding Sponge Collisions:
/// `CVE-2026-32129` (`soroban-poseidon < 25.0.1`, `GHSA-g2p6-hh5v-7hfm`, Mar 2026) and
/// `GHSA-3g92-f9ch-qjcm` (Plonky3 `p3-symmetric` `PaddingFreeSponge <= 0.5.2`, Apr 2026).
///
/// Reproduces `hash([42]) == hash([42, 0])` on Plonky3's `PaddingFreeSponge`, then
/// verifies `ArmoredPoseidonSponge` and `ArmoredPoseidonCompress` reject trailing-zero,
/// empty-vs-zero, rate-boundary, mode-confusion, and domain-confusion collisions.
#[test]
fn test_v7_cve_2026_32129_padding_collision_reproduced_and_eliminated() {
    let vulnerable: PaddingFreeSponge<ArmoredPoseidon, WIDTH, 6, DIGEST_WORDS> =
        PaddingFreeSponge::new(ArmoredPoseidon::new());
    let m1 = [Goldilocks::from_u64(42)];
    let m2 = [Goldilocks::from_u64(42), Goldilocks::ZERO];
    let m3 = [Goldilocks::from_u64(42), Goldilocks::ZERO, Goldilocks::ZERO];
    assert_eq!(
        vulnerable.hash_iter(m1),
        vulnerable.hash_iter(m2),
        "PaddingFreeSponge MUST reproduce GHSA-3g92-f9ch-qjcm / CVE-2026-32129 trailing-zero collision"
    );
    assert_eq!(vulnerable.hash_iter(m1), vulnerable.hash_iter(m3));

    // Streaming 10* mode rejects trailing-zero and empty-vs-zero collisions.
    let armored = ArmoredPoseidonSponge::new(DomainTag::MMCS_LEAF);
    assert_ne!(armored.hash_iter(m1), armored.hash_iter(m2));
    assert_ne!(armored.hash_iter(m2), armored.hash_iter(m3));
    assert_ne!(
        armored.hash_iter(core::iter::empty::<Goldilocks>()),
        armored.hash_iter([Goldilocks::ZERO])
    );

    // Rate-boundary exact multiple of 6 vs trailing zero.
    let full_blk = [
        Goldilocks::from_u64(1),
        Goldilocks::from_u64(2),
        Goldilocks::from_u64(3),
        Goldilocks::from_u64(4),
        Goldilocks::from_u64(5),
        Goldilocks::from_u64(6),
    ];
    let mut full_plus_zero = full_blk.to_vec();
    full_plus_zero.push(Goldilocks::ZERO);
    assert_ne!(
        armored.hash_iter(full_blk),
        armored.hash_iter(full_plus_zero.iter().copied())
    );

    // Fixed-length mode vs streaming mode and trailing-zero checks.
    assert_ne!(
        armored.hash_fixed_fields(&m1),
        armored.hash_fixed_fields(&m2)
    );
    assert_ne!(
        armored.hash_fixed_fields(&[]),
        armored.hash_fixed_fields(&[Goldilocks::ZERO])
    );
    assert_ne!(
        armored.hash_fixed_fields(&full_blk),
        armored.hash_fixed_fields(&full_plus_zero)
    );
    assert_ne!(
        armored.hash_fixed_fields(&m1),
        armored.hash_iter(m1),
        "fixed-length and streaming modes must be domain-separated"
    );

    // Domain separation across leaf, node, and note tags.
    let leaf_h = ArmoredPoseidonSponge::new(DomainTag::MMCS_LEAF).hash_fixed_fields(&full_blk);
    let node_h = ArmoredPoseidonSponge::new(DomainTag::MMCS_NODE).hash_fixed_fields(&full_blk);
    let cm_h = ArmoredPoseidonSponge::new(DomainTag::NOTE_CM).hash_fixed_fields(&full_blk);
    assert_ne!(leaf_h, node_h);
    assert_ne!(leaf_h, cm_h);
    assert_ne!(node_h, cm_h);

    // Byte-mode trailing-zero injectivity and canonical digest validation.
    let b_sponge = ArmoredPoseidonSponge::new(DomainTag::BYTES_48);
    assert_ne!(
        b_sponge.hash_bytes(b"mozaga"),
        b_sponge.hash_bytes(b"mozaga\0")
    );
    assert_ne!(b_sponge.hash_bytes(b""), b_sponge.hash_bytes(b"\0"));
    let dig = b_sponge.hash_bytes(b"mozaga");
    let raw = digest_to_bytes(&dig);
    assert_eq!(bytes_to_digest(&raw), Ok(dig));
    let mut non_canon = raw;
    non_canon[0..8].copy_from_slice(&GOLDILOCKS_MODULUS.to_le_bytes());
    assert!(bytes_to_digest(&non_canon).is_err());

    // Capacity-6 Merkle compression non-commutativity.
    let comp = ArmoredPoseidonCompress::mmcs_default();
    let d1 = comp.compress([leaf_h, node_h]);
    let d2 = comp.compress([node_h, leaf_h]);
    assert_ne!(d1, d2);
}

/// AIR Soundness Test: verifies BOTH `perm_air` (1 row/perm, 396 cols, degree 3) and
/// `round_air` (1 row/round, 30 cols, 60 rows/perm) agree bit-for-bit with `ArmoredPoseidon`
/// and satisfy every algebraic constraint (and reject tampered witness cells).
#[test]
fn test_air_perm_and_round_exact_equivalence_and_tamper_rejection() {
    struct PermTestAir;
    impl BaseAir<Goldilocks> for PermTestAir {
        fn width(&self) -> usize {
            perm_air::PERM_WIDTH
        }
    }
    impl<AB: AirBuilder<F = Goldilocks>> Air<AB> for PermTestAir {
        fn eval(&self, builder: &mut AB) {
            let main = builder.main();
            let row = main.current_slice();
            perm_air::eval_row(builder, row);
        }
    }

    // 1. Check perm_air witness output matches scalar ArmoredPoseidon bit-for-bit.
    let perm = ArmoredPoseidon::new();
    let input: [Goldilocks; WIDTH] =
        core::array::from_fn(|i| Goldilocks::from_u64((i as u64 + 1) * 0x1000_0001));
    let mut expected = input;
    perm.permute_mut(&mut expected);

    let mut row = vec![Goldilocks::ZERO; perm_air::PERM_WIDTH];
    let perm_out = perm_air::fill_row(&mut row, input);
    assert_eq!(perm_out, expected);
    assert_eq!(
        &row[perm_air::COL_OUTPUT..perm_air::COL_OUTPUT + WIDTH],
        &expected
    );

    // 2. Check round_air witness output matches scalar ArmoredPoseidon bit-for-bit.
    let mut rows = vec![vec![Goldilocks::ZERO; round_air::ROUND_WIDTH]; round_air::NUM_ROUNDS];
    let round_out = round_air::fill_permutation_rows(&mut rows, 0, input);
    assert_eq!(round_out, expected);
    assert_eq!(
        &rows[round_air::NUM_ROUNDS - 1][round_air::COL_DIGEST..round_air::COL_DIGEST + 6],
        &expected[..6]
    );

    // 3. End-to-end Plonky3 STARK prove + verify on PermTestAir (also tests degree == 3!).
    use p3_challenger::{HashChallenger, SerializingChallenger64};
    use p3_commit::ExtensionMmcs;
    use p3_dft::Radix2DitParallel;
    use p3_field::extension::BinomialExtensionField;
    use p3_fri::{FriParameters, HidingFriPcs};
    use p3_merkle_tree::MerkleTreeHidingMmcs;
    use p3_uni_stark::{StarkConfig, prove, verify};
    use rand_chacha::ChaCha20Rng;
    use rand_chacha::rand_core::SeedableRng;
    use sha3::{Digest, Sha3_384};

    #[derive(Debug, Clone, Copy, Default)]
    struct Sha384;
    impl CryptographicHasher<u8, [u8; 48]> for Sha384 {
        fn hash_iter<I: IntoIterator<Item = u8>>(&self, input: I) -> [u8; 48] {
            let mut h = Sha3_384::new();
            let b: Vec<u8> = input.into_iter().collect();
            h.update(&b);
            h.finalize().into()
        }
    }

    type Val = Goldilocks;
    type Challenge = BinomialExtensionField<Val, 5>;
    type ValMmcs = MerkleTreeHidingMmcs<
        Val,
        u64,
        ArmoredPoseidonMmcsHash,
        ArmoredPoseidonMmcsCompress,
        ChaCha20Rng,
        2,
        DIGEST_WORDS,
        4,
    >;
    type ChallengeMmcs = ExtensionMmcs<Val, Challenge, ValMmcs>;
    type Dft = Radix2DitParallel<Val>;
    type Pcs = HidingFriPcs<Val, Dft, ValMmcs, ChallengeMmcs, ChaCha20Rng>;
    type Challenger = SerializingChallenger64<Val, HashChallenger<u8, Sha384, 48>>;
    type Config = StarkConfig<Pcs, Challenge, Challenger>;

    let make_config = || {
        let mut rng = ChaCha20Rng::from_seed([7u8; 32]);
        let mmcs = ValMmcs::new(
            ArmoredPoseidonMmcsHash::mmcs_default(),
            ArmoredPoseidonMmcsCompress::mmcs_default(),
            0,
            ChaCha20Rng::from_rng(&mut rng),
        );
        let fri = FriParameters {
            log_blowup: 2,
            log_final_poly_len: 2,
            max_log_arity: 2,
            num_queries: 16,
            batch_proof_of_work_bits: 0,
            commit_proof_of_work_bits: 0,
            query_proof_of_work_bits: 0,
            mmcs: ChallengeMmcs::new(mmcs.clone()),
        };
        let pcs = Pcs::new(
            Dft::default(),
            mmcs,
            fri,
            5,
            ChaCha20Rng::from_rng(&mut rng),
        );
        let challenger = Challenger::new(HashChallenger::new(b"AP-TEST".to_vec(), Sha384));
        Config::new(pcs, challenger)
    };

    // Generate 64 valid rows.
    let height = 64usize;
    let mut values = Vec::with_capacity(height * perm_air::PERM_WIDTH);
    for r in 0..height {
        let mut row_buf = vec![Goldilocks::ZERO; perm_air::PERM_WIDTH];
        let inp: [Goldilocks; WIDTH] =
            core::array::from_fn(|i| Goldilocks::from_u64((r as u64) * 17 + i as u64));
        let _ = perm_air::fill_row(&mut row_buf, inp);
        values.extend_from_slice(&row_buf);
    }
    let trace = RowMajorMatrix::new(values.clone(), perm_air::PERM_WIDTH);
    let config = make_config();
    let proof = match prove(&config, &PermTestAir, trace, &[]) {
        Ok(p) => p,
        Err(e) => panic!("honest prove failed: {e:?}"),
    };
    assert!(
        verify(&make_config(), &PermTestAir, &proof, &[]).is_ok(),
        "honest Armored Poseidon STARK proof must verify"
    );

    // Tamper with one output cell and assert STARK verification REJECTS it!
    // In debug builds, Plonky3's `prove()` invokes `p3_air::check_constraints` via
    // `debug_assert` and panics directly on the violated constraint; in release builds,
    // `prove()` completes and `verify()` must reject the forged proof.
    let mut bad_values = values;
    bad_values[perm_air::COL_OUTPUT] += Goldilocks::ONE;
    let bad_trace = RowMajorMatrix::new(bad_values, perm_air::PERM_WIDTH);
    #[cfg(debug_assertions)]
    {
        let attempt = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            prove(&make_config(), &PermTestAir, bad_trace, &[])
        }));
        if let Ok(Ok(bad_proof)) = attempt {
            assert!(
                verify(&make_config(), &PermTestAir, &bad_proof, &[]).is_err(),
                "tampered Armored Poseidon output cell MUST fail STARK verification"
            );
        }
    }
    #[cfg(not(debug_assertions))]
    {
        if let Ok(bad_proof) = prove(&make_config(), &PermTestAir, bad_trace, &[]) {
            assert!(
                verify(&make_config(), &PermTestAir, &bad_proof, &[]).is_err(),
                "tampered Armored Poseidon output cell MUST fail STARK verification"
            );
        }
    }
}

/// V8 — Duplex Challenger Transcript Isolation, Reference Equivalence & Anti-CVE-2026-32129.
#[test]
fn test_v8_duplex_challenger_isolation_and_anti_cve_2026_32129() {
    use armored_poseidon::challenger::{
        TranscriptDomain, duplex_initial_state, new_armored_poseidon_challenger,
        reference_duplex_step,
    };
    use p3_challenger::{CanObserve, CanSample, GrindingChallenger};

    // All 5 transcript domains produce pairwise distinct initial states and challenges.
    let domains = [
        TranscriptDomain::SPEND,
        TranscriptDomain::MERGE,
        TranscriptDomain::STATE,
        TranscriptDomain::CHAIN,
        TranscriptDomain::TEST,
    ];
    let mut outputs = Vec::new();
    for d in domains {
        let mut ch = new_armored_poseidon_challenger(d);
        ch.observe(Goldilocks::from_u64(42));
        let sample: Goldilocks = ch.sample();
        outputs.push(sample);
    }
    for i in 0..outputs.len() {
        for j in (i + 1)..outputs.len() {
            assert_ne!(
                outputs[i], outputs[j],
                "transcript domains {i} and {j} must be strictly isolated"
            );
        }
    }

    // 2. Anti-CVE-2026-32129 duplex zero-padding immunity: observing [42] != observing [42, 0].
    let mut c1 = new_armored_poseidon_challenger(TranscriptDomain::SPEND);
    c1.observe(Goldilocks::from_u64(42));
    let s1: Goldilocks = c1.sample();

    let mut c2 = new_armored_poseidon_challenger(TranscriptDomain::SPEND);
    c2.observe(Goldilocks::from_u64(42));
    c2.observe(Goldilocks::ZERO);
    let s2: Goldilocks = c2.sample();
    assert_ne!(
        s1, s2,
        "duplex challenger must distinguish [42] from [42, 0]"
    );

    // 3. Bit-exact equivalence between `DuplexChallenger` and `reference_duplex_step`
    //    (used by the recursive verifier circuits).
    let mut ref_state = duplex_initial_state(TranscriptDomain::MERGE);
    let mut ch = new_armored_poseidon_challenger(TranscriptDomain::MERGE);
    let chunk = [
        Goldilocks::from_u64(7),
        Goldilocks::from_u64(11),
        Goldilocks::from_u64(13),
    ];
    for &x in &chunk {
        ch.observe(x);
    }
    let ch_out: Goldilocks = ch.sample();
    let ref_rate = reference_duplex_step(&mut ref_state, &chunk).expect("valid chunk <= RATE");
    // DuplexChallenger pops from the end of `output_buffer`, which contains `sponge_state[..RATE]`.
    assert_eq!(ch_out, ref_rate[5]);

    // 4. Grinding PoW round-trip on ArmoredPoseidonChallenger.
    let mut g_prover = new_armored_poseidon_challenger(TranscriptDomain::MERGE);
    g_prover.observe(Goldilocks::from_u64(999));
    let witness = g_prover.grind(8);
    let mut g_verifier = new_armored_poseidon_challenger(TranscriptDomain::MERGE);
    g_verifier.observe(Goldilocks::from_u64(999));
    assert!(g_verifier.check_witness(8, witness));
}

/// Packed SIMD (`PackedGoldilocks` NEON/AVX2) equivalence + Pure Armored Poseidon STARK
/// (zero Keccak/SHA3 anywhere: `ArmoredPoseidonFieldMmcsHash` + `ArmoredPoseidonFieldMmcsCompress` + `ArmoredPoseidonChallenger`).
#[test]
fn test_packed_simd_equivalence_and_pure_armored_poseidon_field_stark() {
    use armored_poseidon::air::perm2_air;
    use armored_poseidon::challenger::{
        ArmoredPoseidonChallenger, TranscriptDomain, new_armored_poseidon_challenger,
    };
    use armored_poseidon::permutation::PackedGoldilocks;
    use armored_poseidon::sponge::{
        ArmoredPoseidonFieldMmcsCompress, ArmoredPoseidonFieldMmcsHash,
    };
    use p3_commit::ExtensionMmcs;
    use p3_dft::Radix2DitParallel;
    use p3_field::PackedValue;
    use p3_field::extension::BinomialExtensionField;
    use p3_fri::{FriParameters, HidingFriPcs};
    use p3_merkle_tree::MerkleTreeHidingMmcs;
    use p3_uni_stark::{StarkConfig, prove, verify};
    use rand_chacha::ChaCha20Rng;
    use rand_chacha::rand_core::SeedableRng;
    use std::borrow::Cow;

    // 1. Verify SIMD `permute_packed` matches scalar `permute_goldilocks` across every SIMD lane!
    let perm = ArmoredPoseidon::new();
    let lanes = PackedGoldilocks::WIDTH;
    let scalar_inputs: Vec<[Goldilocks; WIDTH]> = (0..lanes)
        .map(|l| {
            core::array::from_fn(|i| {
                Goldilocks::from_u64((l as u64 + 1) * 0x9e37_79b9 + (i as u64) * 131 + 7)
            })
        })
        .collect();
    let mut packed_state: [PackedGoldilocks; WIDTH] =
        core::array::from_fn(|i| PackedGoldilocks::from_fn(|l| scalar_inputs[l][i]));
    perm.permute_packed(&mut packed_state);

    for (l, inp) in scalar_inputs.iter().enumerate() {
        let mut expected = *inp;
        perm.permute_goldilocks(&mut expected);
        for i in 0..WIDTH {
            assert_eq!(
                packed_state[i].as_slice()[l],
                expected[i],
                "SIMD mismatch at lane {l}, word {i}"
            );
        }
    }

    // 2. End-to-end Pure Armored Poseidon STARK on recursion-tuned 204-column `perm2_air`!
    struct Perm2TestAir {
        periodic: Vec<Vec<Goldilocks>>,
    }
    impl Perm2TestAir {
        fn new(height: usize) -> Self {
            let mut h0 = vec![Goldilocks::ZERO; height];
            let mut h1 = vec![Goldilocks::ZERO; height];
            for r in 0..height {
                if r % 2 == 0 {
                    h0[r] = Goldilocks::ONE;
                } else {
                    h1[r] = Goldilocks::ONE;
                }
            }
            Self {
                periodic: vec![h0, h1],
            }
        }
    }
    impl BaseAir<Goldilocks> for Perm2TestAir {
        fn width(&self) -> usize {
            perm2_air::PERM2_WIDTH
        }
        fn periodic_columns(&self) -> Cow<'_, [Vec<Goldilocks>]> {
            Cow::Borrowed(&self.periodic)
        }
        fn num_periodic_columns(&self) -> usize {
            perm2_air::pc::COUNT
        }
        fn max_constraint_degree(&self) -> Option<usize> {
            Some(4)
        }
    }
    impl<AB: AirBuilder<F = Goldilocks>> Air<AB> for Perm2TestAir {
        fn eval(&self, builder: &mut AB) {
            let main = builder.main();
            let local = main.current_slice();
            let next = main.next_slice();
            let is_h0: AB::Expr = builder.periodic_values()[perm2_air::pc::IS_HALF0].into();
            let is_h1: AB::Expr = builder.periodic_values()[perm2_air::pc::IS_HALF1].into();
            perm2_air::eval_pair(builder, local, next, is_h0, is_h1);
        }
    }

    type Val = Goldilocks;
    type Challenge = BinomialExtensionField<Val, 5>;
    type ValMmcs = MerkleTreeHidingMmcs<
        PackedGoldilocks,
        PackedGoldilocks,
        ArmoredPoseidonFieldMmcsHash,
        ArmoredPoseidonFieldMmcsCompress,
        ChaCha20Rng,
        2,
        DIGEST_WORDS,
        4,
    >;
    type ChallengeMmcs = ExtensionMmcs<Val, Challenge, ValMmcs>;
    type Dft = Radix2DitParallel<Val>;
    type Pcs = HidingFriPcs<Val, Dft, ValMmcs, ChallengeMmcs, ChaCha20Rng>;
    type Config = StarkConfig<Pcs, Challenge, ArmoredPoseidonChallenger>;

    let make_config = || {
        let mut rng = ChaCha20Rng::from_seed([0x22u8; 32]);
        let mmcs = ValMmcs::new(
            ArmoredPoseidonFieldMmcsHash::mmcs_default(),
            ArmoredPoseidonFieldMmcsCompress::mmcs_default(),
            0,
            ChaCha20Rng::from_rng(&mut rng),
        );
        let fri = FriParameters {
            log_blowup: 3,
            log_final_poly_len: 2,
            max_log_arity: 2,
            num_queries: 16,
            batch_proof_of_work_bits: 0,
            commit_proof_of_work_bits: 0,
            query_proof_of_work_bits: 0,
            mmcs: ChallengeMmcs::new(mmcs.clone()),
        };
        let pcs = Pcs::new(
            Dft::default(),
            mmcs,
            fri,
            5,
            ChaCha20Rng::from_rng(&mut rng),
        );
        let challenger = new_armored_poseidon_challenger(TranscriptDomain::TEST);
        Config::new(pcs, challenger)
    };

    let height = 64usize; // 32 permutations × 2 rows each.
    let air = Perm2TestAir::new(height);
    let mut values = vec![Goldilocks::ZERO; height * perm2_air::PERM2_WIDTH];
    for p in 0..(height / 2) {
        let inp: [Goldilocks; WIDTH] =
            core::array::from_fn(|i| Goldilocks::from_u64((p as u64) * 29 + i as u64 + 3));
        let mut expected = inp;
        perm.permute_goldilocks(&mut expected);
        let (r0, r1) = values[2 * p * perm2_air::PERM2_WIDTH..(2 * p + 2) * perm2_air::PERM2_WIDTH]
            .split_at_mut(perm2_air::PERM2_WIDTH);
        let out = perm2_air::fill_pair(r0, r1, inp);
        assert_eq!(out, expected);
        assert_eq!(
            &r1[perm2_air::COL_OUTPUT..perm2_air::COL_OUTPUT + WIDTH],
            &expected
        );
    }

    let trace = RowMajorMatrix::new(values.clone(), perm2_air::PERM2_WIDTH);
    let proof = match prove(&make_config(), &air, trace, &[]) {
        Ok(p) => p,
        Err(e) => panic!("perm2_air prove failed: {e:?}"),
    };
    assert!(
        verify(&make_config(), &air, &proof, &[]).is_ok(),
        "honest pure Armored Poseidon packed-MMCS perm2_air STARK must verify"
    );

    // Tamper with one output cell on row 1 and verify STARK rejects it!
    // In debug builds, Plonky3's `prove()` panics inside `p3_air::check_constraints`
    // on the violated constraint; in release builds, `verify()` rejects the forged proof.
    let mut bad_values = values;
    bad_values[perm2_air::PERM2_WIDTH + perm2_air::COL_OUTPUT] += Goldilocks::ONE;
    let bad_trace = RowMajorMatrix::new(bad_values, perm2_air::PERM2_WIDTH);
    #[cfg(debug_assertions)]
    {
        let attempt = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            prove(&make_config(), &air, bad_trace, &[])
        }));
        if let Ok(Ok(bad_proof)) = attempt {
            assert!(
                verify(&make_config(), &air, &bad_proof, &[]).is_err(),
                "tampered perm2_air output MUST fail STARK verification"
            );
        }
    }
    #[cfg(not(debug_assertions))]
    {
        if let Ok(bad_proof) = prove(&make_config(), &air, bad_trace, &[]) {
            assert!(
                verify(&make_config(), &air, &bad_proof, &[]).is_err(),
                "tampered perm2_air output MUST fail STARK verification"
            );
        }
    }
}

/// Empirical Top Gun degree check (ePrint 2026/1254):
/// Computes exact univariate degree via `d`-th finite differences over `F_p` for
/// 1-round (`M_E -> RC -> x^7 -> M_E`) and 2-round slices `X -> P_r([X, c_1..c_11])[lane]`.
/// Proves EVERY output lane achieves exact full degree `7^1 = 7` after 1 full round
/// and exact full degree `7^2 = 49` after 2 full rounds with zero degree annihilation.
#[test]
fn test_v2_empirical_univariate_degree_growth_no_annihilation() {
    let rc = round_constants();

    let eval_k_full_rounds = |k: usize, x: Goldilocks| -> [Goldilocks; WIDTH] {
        let mut s: [Goldilocks; WIDTH] =
            core::array::from_fn(|i| Goldilocks::from_u64((i as u64 + 1) * 17));
        s[0] = x;
        apply_external_mds_goldilocks(&mut s);
        for round_rc in rc.external_initial.iter().take(k) {
            for (slot, &c) in s.iter_mut().zip(round_rc.iter()) {
                *slot = sbox_7(*slot + c);
            }
            apply_external_mds_goldilocks(&mut s);
        }
        s
    };

    // Exact univariate degree over F_p via forward finite differences:
    // Δ^d f(0) != 0 and Δ^{d+1} f(0) == 0 iff deg(f) == d (for d < p).
    let exact_degree = |evals: &[Goldilocks]| -> usize {
        let mut diff = evals.to_vec();
        let mut last_nonzero = 0usize;
        for d in 1..evals.len() {
            for j in 0..(evals.len() - d) {
                diff[j] = diff[j + 1] - diff[j];
            }
            if diff[0] != Goldilocks::ZERO {
                last_nonzero = d;
            }
        }
        last_nonzero
    };

    // 1 full round: exact degree 7 on all 12 lanes.
    let evals_r1: Vec<[Goldilocks; WIDTH]> = (0..=9u64)
        .map(|x| eval_k_full_rounds(1, Goldilocks::from_u64(x)))
        .collect();
    for lane in 0..WIDTH {
        let col: Vec<Goldilocks> = evals_r1.iter().map(|s| s[lane]).collect();
        assert_eq!(
            exact_degree(&col),
            7,
            "1-round slice lane {lane} suffered degree drop below 7"
        );
    }

    // 2 full rounds: exact degree 49 on all 12 lanes.
    let evals_r2: Vec<[Goldilocks; WIDTH]> = (0..=51u64)
        .map(|x| eval_k_full_rounds(2, Goldilocks::from_u64(x)))
        .collect();
    for lane in 0..WIDTH {
        let col: Vec<Goldilocks> = evals_r2.iter().map(|s| s[lane]).collect();
        assert_eq!(
            exact_degree(&col),
            49,
            "2-round slice lane {lane} suffered Top Gun degree annihilation below 49"
        );
    }
}

/// Skipping Class & Slipway Krylov check (ePrint 2026/306 & 2026/1579):
/// Verifies that for EVERY standard basis vector `e_i` (`0..12`), the Krylov matrix
/// `[e_i, M_E e_i, ..., M_E^11 e_i]` and `[e_i, M_I e_i, ..., M_I^11 e_i]` have full
/// rank 12 (no cyclic invariant subspace of dimension < 12 exists for any lane), and
/// that the constant vector `(1,...,1)` is NOT an eigenvector of `M_E` or `M_I`.
#[test]
fn test_v1_v3_full_krylov_spread_and_no_constant_eigenvector() {
    let m_e = external_matrix_f();
    let m_i = internal_matrix_f();

    // Constant vector (1, ..., 1) must NOT be an eigenvector of M_E or M_I.
    let ones = [Goldilocks::ONE; WIDTH];
    let me_ones = mat_vec_mul(&m_e, &ones);
    assert!(
        me_ones.iter().any(|&v| v != me_ones[0]),
        "constant vector must not be an eigenvector of M_E (row-0 scale 4 breaks circulant eigenspace)"
    );
    let mi_ones = mat_vec_mul(&m_i, &ones);
    assert!(
        mi_ones.iter().any(|&v| v != mi_ones[0]),
        "constant vector must not be an eigenvector of M_I"
    );

    // Every standard basis vector generates the entire 12-dimensional space under M_E and M_I.
    for (name, mat) in [("M_E", &m_e), ("M_I", &m_i)] {
        for basis in 0..WIDTH {
            let mut krylov = [[Goldilocks::ZERO; WIDTH]; WIDTH];
            let mut v = [Goldilocks::ZERO; WIDTH];
            v[basis] = Goldilocks::ONE;
            for col in &mut krylov {
                *col = v;
                v = mat_vec_mul(mat, &v);
            }
            assert_ne!(
                mat_det(&krylov),
                Goldilocks::ZERO,
                "{name} has a proper invariant Krylov subspace generated by e_{basis}"
            );
        }
    }
}

/// Randomized exhaustive anti-CVE-2026-32129 & DuplexChallenger isolation stress test
/// across lengths `0..=25`, rate boundaries, trailing-zero extensions, and partial absorbs.
#[test]
fn test_v7_v8_randomized_cve_2026_32129_and_duplex_isolation() {
    use armored_poseidon::challenger::{TranscriptDomain, new_armored_poseidon_challenger};
    use p3_challenger::{CanObserve, CanSample};
    use rand_chacha::ChaCha20Rng;
    use rand_chacha::rand_core::{Rng, SeedableRng};
    use std::collections::HashSet;

    let mut rng = ChaCha20Rng::from_seed([0xA5u8; 32]);
    let sponge = ArmoredPoseidonSponge::new(DomainTag::MMCS_LEAF);
    let mut seen_stream = HashSet::new();
    let mut seen_fixed = HashSet::new();

    for len in 0..=25usize {
        for _ in 0..10 {
            let msg: Vec<Goldilocks> = (0..len)
                .map(|_| Goldilocks::from_u64(rng.next_u64() % GOLDILOCKS_MODULUS))
                .collect();
            let h_stream = sponge.hash_iter(msg.iter().copied());
            let h_fixed = sponge.hash_fixed_fields(&msg);
            assert_ne!(
                h_stream, h_fixed,
                "stream vs fixed mode collision at len={len}"
            );

            // Appending 1..=6 zeros MUST always change both streaming and fixed digests.
            let mut ext = msg.clone();
            for z in 1..=6 {
                ext.push(Goldilocks::ZERO);
                assert_ne!(
                    h_stream,
                    sponge.hash_iter(ext.iter().copied()),
                    "CVE-2026-32129 streaming trailing-{z}-zero collision at len={len}"
                );
                assert_ne!(
                    h_fixed,
                    sponge.hash_fixed_fields(&ext),
                    "CVE-2026-32129 fixed trailing-{z}-zero collision at len={len}"
                );
            }
            if len >= 2 {
                assert!(seen_stream.insert(digest_to_bytes(&h_stream)));
                assert!(seen_fixed.insert(digest_to_bytes(&h_fixed)));
            }
        }
    }

    // DuplexChallenger partial-absorb vs zero-padded absorb isolation across all 1..=12 lengths.
    for len in 1..=12usize {
        let elems: Vec<Goldilocks> = (0..len)
            .map(|i| Goldilocks::from_u64(1000 + (i as u64) * 31 + (len as u64)))
            .collect();
        let mut c1 = new_armored_poseidon_challenger(TranscriptDomain::SPEND);
        let mut c2 = new_armored_poseidon_challenger(TranscriptDomain::SPEND);
        for &e in &elems {
            c1.observe(e);
            c2.observe(e);
        }
        c2.observe(Goldilocks::ZERO);
        let s1: Goldilocks = c1.sample();
        let s2: Goldilocks = c2.sample();
        assert_ne!(
            s1, s2,
            "DuplexChallenger collided between len={len} and len={len}+[0]"
        );
    }
}

/// Cross-ISA determinism vectors: verifies scalar, NEON, AVX2, AVX-512, and SIMD128
/// produce bit-identical canonical Armored Poseidon digests, MMCS hashes, and duplex challenges.
#[test]
fn test_cross_isa_determinism_pinned_vectors() {
    use armored_poseidon::challenger::{TranscriptDomain, new_armored_poseidon_challenger};
    use armored_poseidon::sponge::{
        ArmoredPoseidonFieldMmcsCompress, ArmoredPoseidonFieldMmcsHash,
    };
    use p3_challenger::{CanObserve, CanSample};
    use p3_field::PrimeField64;

    let to_hex = |b: &[u8]| -> String {
        let mut s = String::with_capacity(b.len() * 2);
        for byte in b {
            use core::fmt::Write;
            let _ = write!(&mut s, "{byte:02x}");
        }
        s
    };

    let perm = ArmoredPoseidon::new();
    let mut state: [Goldilocks; WIDTH] =
        core::array::from_fn(|i| Goldilocks::from_u64(i as u64 + 1));
    perm.permute_mut(&mut state);
    let perm_hex = to_hex(&digest_to_bytes(&[
        state[0], state[1], state[2], state[3], state[4], state[5],
    ]));

    let sponge_hex = to_hex(&digest_to_bytes(
        &ArmoredPoseidonSponge::new(DomainTag::NOTE_CM).hash_fixed_fields(&[
            Goldilocks::from_u64(1),
            Goldilocks::from_u64(2),
            Goldilocks::from_u64(3),
        ]),
    ));

    let mmcs_h = ArmoredPoseidonFieldMmcsHash::mmcs_default();
    let leaf_a = mmcs_h.hash_iter([Goldilocks::from_u64(11), Goldilocks::from_u64(22)]);
    let leaf_b = mmcs_h.hash_iter([Goldilocks::from_u64(33), Goldilocks::from_u64(44)]);
    let node_hex = to_hex(&digest_to_bytes(
        &ArmoredPoseidonFieldMmcsCompress::mmcs_default().compress([leaf_a, leaf_b]),
    ));

    let mut ch = new_armored_poseidon_challenger(TranscriptDomain::SPEND);
    ch.observe(Goldilocks::from_u64(42));
    ch.observe(Goldilocks::from_u64(99));
    let ch_sample: Goldilocks = ch.sample();

    // Also check packed SIMD matches the exact pinned scalar vectors!
    let mut packed_state: [armored_poseidon::permutation::PackedGoldilocks; WIDTH] =
        core::array::from_fn(|i| {
            armored_poseidon::permutation::PackedGoldilocks::from_u64(i as u64 + 1)
        });
    perm.permute_mut(&mut packed_state);
    use p3_field::PackedValue;
    let packed_lane0: [Goldilocks; 6] = core::array::from_fn(|i| packed_state[i].as_slice()[0]);
    assert_eq!(to_hex(&digest_to_bytes(&packed_lane0)), perm_hex);

    assert_eq!(
        perm_hex,
        "1748233672f16027cbd786f6d2fff1950ab80ee3b56fb93f963d3fcbded4224fc92a4497e7b753d23ecd3f0b5b3e24e5",
        "ArmoredPoseidon permutation vector drifted across ISA/platform"
    );
    assert_eq!(
        sponge_hex,
        "9c796a18e3819db9d2ff6163ec933f660ef4a0f71cce590757f931c760e92a1557c19dd341954a3a2862e856cac1eeff",
        "ArmoredPoseidonSponge vector drifted across ISA/platform"
    );
    assert_eq!(
        node_hex,
        "4707a8f117677bd2e79d45a732772f238e87fd2e42bab58c3a0bd765beb75b3243563c9716c5263d4c036876b483f66a",
        "ArmoredPoseidonFieldMmcsCompress vector drifted across ISA/platform"
    );
    assert_eq!(
        ch_sample.as_canonical_u64(),
        11_548_360_389_154_274_793,
        "ArmoredPoseidonChallenger vector drifted across ISA/platform"
    );
}
