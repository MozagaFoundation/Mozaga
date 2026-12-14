//! Automated Rust-to-Lean constant synchronization guard.
//!
//! Parses `armored-poseidon/formal/ArmoredPoseidon.lean` directly and asserts exact bit-for-bit equality
//! between Lean 4 definitions and live Rust consensus constants (`p`, `width`, `rate`,
//! `capacity`, `fullRounds`, `partialRounds`, `M_E`, `M_I`, and all 18 `DomainTag` capacity
//! encodings) so the Lean formalization and Rust implementation can never silently diverge.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use armored_poseidon::matrices::{external_matrix_u64, internal_matrix_u64};
use armored_poseidon::sponge::DomainTag;
use armored_poseidon::{
    CAPACITY, DIGEST_WORDS, FULL_ROUNDS, GOLDILOCKS_MODULUS, PARTIAL_ROUNDS, RATE, SBOX_DEGREE,
    WIDTH,
};

fn read_lean_source() -> String {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/formal/ArmoredPoseidon.lean");
    std::fs::read_to_string(path)
        .expect("failed to read armored-poseidon/formal/ArmoredPoseidon.lean")
}

fn extract_nat_def(src: &str, name: &str) -> u64 {
    let needle = format!("def {name} : Nat := ");
    let line = src
        .lines()
        .find(|l| l.trim_start().starts_with(&needle))
        .unwrap_or_else(|| panic!("missing Lean definition `{needle}`"));
    let rhs = line.split(":= ").nth(1).unwrap().trim();
    rhs.parse::<u64>()
        .unwrap_or_else(|e| panic!("failed parsing `{name}` rhs `{rhs}`: {e}"))
}

fn extract_matrix_def(src: &str, name: &str) -> Vec<Vec<u64>> {
    let start_needle = format!("def {name} : List (List Nat) := [");
    let start = src
        .find(&start_needle)
        .unwrap_or_else(|| panic!("missing Lean matrix `{start_needle}`"))
        + start_needle.len();
    let tail = &src[start..];
    let mut rows = Vec::new();
    for line in tail.lines() {
        let trimmed = line.trim();
        if trimmed == "]" {
            break;
        }
        if let (Some(l), Some(r)) = (trimmed.find('['), trimmed.find(']')) {
            let row: Vec<u64> = trimmed[l + 1..r]
                .split(',')
                .map(|tok| tok.trim().parse::<u64>().expect("valid u64 matrix entry"))
                .collect();
            rows.push(row);
        }
    }
    rows
}

fn extract_tag_list(src: &str, def_name: &str) -> Vec<(u64, u64)> {
    let start_needle = format!("def {def_name} : List (Nat × Nat) := [");
    let start = src
        .find(&start_needle)
        .unwrap_or_else(|| panic!("missing `{def_name}` in ArmoredPoseidon.lean"))
        + start_needle.len();
    let tail = &src[start..];
    let mut tags = Vec::new();
    for line in tail.lines() {
        let trimmed = line.trim();
        if trimmed == "]" {
            break;
        }
        if let Some(rest) = trimmed.strip_prefix("domainTagPair ") {
            let code_part = rest
                .split("--")
                .next()
                .unwrap()
                .trim()
                .trim_end_matches(',');
            let bytes: Vec<u64> = code_part
                .split_whitespace()
                .map(|tok| tok.parse::<u64>().expect("valid u8 byte in domainTagPair"))
                .collect();
            assert_eq!(bytes.len(), 8, "domainTagPair must have 8 bytes");
            let lo = bytes[0] | (bytes[1] << 8) | (bytes[2] << 16) | (bytes[3] << 24);
            let hi = bytes[4] | (bytes[5] << 8) | (bytes[6] << 16) | (bytes[7] << 24);
            tags.push((lo, hi));
        }
    }
    tags
}

#[test]
fn lean_armored_poseidon_constants_and_matrices_match_rust_exactly() {
    let src = read_lean_source();

    assert_eq!(extract_nat_def(&src, "p"), GOLDILOCKS_MODULUS);
    assert_eq!(extract_nat_def(&src, "width"), WIDTH as u64);
    assert_eq!(extract_nat_def(&src, "rate"), RATE as u64);
    assert_eq!(extract_nat_def(&src, "capacity"), CAPACITY as u64);
    assert_eq!(extract_nat_def(&src, "digestWords"), DIGEST_WORDS as u64);
    assert_eq!(extract_nat_def(&src, "sboxAlpha"), SBOX_DEGREE);
    assert_eq!(extract_nat_def(&src, "fullRounds"), FULL_ROUNDS as u64);
    assert_eq!(
        extract_nat_def(&src, "partialRounds"),
        PARTIAL_ROUNDS as u64
    );

    // Exact 12x12 M_E and M_I sync
    let lean_me = extract_matrix_def(&src, "M_E");
    let rust_me = external_matrix_u64();
    assert_eq!(lean_me.len(), WIDTH);
    for i in 0..WIDTH {
        assert_eq!(
            lean_me[i],
            rust_me[i].to_vec(),
            "M_E row {i} drifted between Rust and Lean"
        );
    }

    let lean_mi = extract_matrix_def(&src, "M_I");
    let rust_mi = internal_matrix_u64();
    assert_eq!(lean_mi.len(), WIDTH);
    for i in 0..WIDTH {
        assert_eq!(
            lean_mi[i],
            rust_mi[i].to_vec(),
            "M_I row {i} drifted between Rust and Lean"
        );
    }

    // Exact all-18 DomainTag sync
    let rust_tags = [
        DomainTag::NOTE_AK,
        DomainTag::NOTE_PK,
        DomainTag::NOTE_NI,
        DomainTag::NOTE_CM,
        DomainTag::NOTE_NF,
        DomainTag::NOTE_ND,
        DomainTag::NOTE_CB,
        DomainTag::NOTE_TR,
        DomainTag::NOTE_BIND,
        DomainTag::SMT_LEAF,
        DomainTag::SMT_NODE,
        DomainTag::TX_AGG,
        DomainTag::BLOCK_STATE,
        DomainTag::CHAIN_IVC,
        DomainTag::HEADER_ID,
        DomainTag::MMCS_LEAF,
        DomainTag::MMCS_NODE,
        DomainTag::BYTES_48,
    ];
    let lean_tags = extract_tag_list(&src, "all18DomainTags");
    assert_eq!(lean_tags.len(), rust_tags.len());
    for (idx, (&tag, &(llo, lhi))) in rust_tags.iter().zip(lean_tags.iter()).enumerate() {
        let (rlo, rhi) = tag.to_capacity_pair();
        assert_eq!(
            (llo, lhi),
            (rlo, rhi),
            "DomainTag #{idx} drifted between Rust and Lean"
        );
    }

    // Exact all-5 TranscriptDomain 8-byte tag sync
    use armored_poseidon::challenger::TranscriptDomain;
    let rust_transcript_tags = [
        TranscriptDomain::SPEND.tag(),
        TranscriptDomain::MERGE.tag(),
        TranscriptDomain::STATE.tag(),
        TranscriptDomain::CHAIN.tag(),
        TranscriptDomain::TEST.tag(),
    ];
    let lean_transcript_tags = extract_tag_list(&src, "all5TranscriptTags");
    assert_eq!(lean_transcript_tags.len(), rust_transcript_tags.len());
    for (idx, (&tag, &(llo, lhi))) in rust_transcript_tags
        .iter()
        .zip(lean_transcript_tags.iter())
        .enumerate()
    {
        let (rlo, rhi) = tag.to_capacity_pair();
        assert_eq!(
            (llo, lhi),
            (rlo, rhi),
            "TranscriptDomain #{idx} drifted between Rust and Lean"
        );
    }
}

#[test]
fn kat_vectors_json_matches_live_rust() {
    use armored_poseidon::constants::round_constants;
    use armored_poseidon::permutation::ArmoredPoseidon;
    use armored_poseidon::sponge::{ArmoredPoseidonCompress, ArmoredPoseidonSponge};
    use p3_field::{PrimeCharacteristicRing, PrimeField64};
    use p3_goldilocks::Goldilocks;
    use p3_symmetric::PseudoCompressionFunction;

    let kat_path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../docs/whitepaper/results/armored-poseidon-v2/kat-vectors.json"
    );
    let kat = std::fs::read_to_string(kat_path).expect("failed to read kat-vectors.json");

    // Verify RC-V2 transcript hash
    let rc = round_constants();
    let mut ht_hex = String::with_capacity(64);
    for b in rc.transcript_hash {
        use std::fmt::Write;
        let _ = write!(&mut ht_hex, "{b:02x}");
    }
    assert!(kat.contains(&format!("\"rc_transcript_hash_hex\": \"{ht_hex}\"")));

    // Verify permutation Pi_AP([0; 12]) first and last lanes
    let perm = ArmoredPoseidon::new();
    let mut st = [Goldilocks::ZERO; WIDTH];
    perm.permute_goldilocks(&mut st);
    assert!(kat.contains(&format!("\"0x{:016x}\"", st[0].as_canonical_u64())));
    assert!(kat.contains(&format!("\"0x{:016x}\"", st[WIDTH - 1].as_canonical_u64())));

    // Verify Mode-3 trailing-zero separation vectors
    let sp_b = ArmoredPoseidonSponge::new(DomainTag::BYTES_48);
    let b1 = sp_b.hash_bytes(&[0x42]);
    let b2 = sp_b.hash_bytes(&[0x42, 0x00]);
    assert_ne!(b1, b2);
    assert!(kat.contains(&format!("\"0x{:016x}\"", b1[0].as_canonical_u64())));
    assert!(kat.contains(&format!("\"0x{:016x}\"", b2[0].as_canonical_u64())));

    // Verify 2-to-1 MMCS compression
    let cmp = ArmoredPoseidonCompress::new(DomainTag::MMCS_NODE);
    let l: [Goldilocks; DIGEST_WORDS] =
        core::array::from_fn(|i| Goldilocks::from_u64(i as u64 + 1));
    let r: [Goldilocks; DIGEST_WORDS] =
        core::array::from_fn(|i| Goldilocks::from_u64(i as u64 + 101));
    let out = cmp.compress([l, r]);
    assert!(kat.contains(&format!("\"0x{:016x}\"", out[0].as_canonical_u64())));
}
