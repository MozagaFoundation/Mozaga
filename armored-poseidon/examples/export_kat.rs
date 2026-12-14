//! Standalone Known-Answer Test (KAT) vector exporter for Hardened Armored Poseidon.
//!
//! Emits canonical JSON vectors for independent third-party cryptanalysis and re-implementation:
//! - Parameter tuple (`p`, `t`, `r`, `c`, `d`, `alpha`, `R_F`, `R_P`)
//! - `RC-V2` transcript hash `h_T` and sample initial/internal/terminal round constants
//! - Permutation `Pi_AP([0, 1, ..., 11])` and `Pi_AP([0; 12])`
//! - All 4 sponge modes (`MODE_FIXED_FIELDS`, `MODE_STREAM_10STAR`, `MODE_BYTES_56BIT`, `MODE_DUPLEX_FS`)
//! - 2-to-1 capacity-6 `ArmoredPoseidonCompress`
//!
//! Run with:
//!   `cargo run --release -p armored-poseidon --example export_kat > docs/whitepaper/results/armored-poseidon-v2/kat-vectors.json`

#![allow(clippy::expect_used, clippy::unwrap_used)]

use armored_poseidon::challenger::{TranscriptDomain, new_armored_poseidon_challenger};
use armored_poseidon::constants::{RC_TRANSCRIPT_DOMAIN, round_constants};
use armored_poseidon::permutation::ArmoredPoseidon;
use armored_poseidon::sponge::{ArmoredPoseidonCompress, ArmoredPoseidonSponge, DomainTag};
use armored_poseidon::{
    CAPACITY, DIGEST_WORDS, FULL_ROUNDS, PARTIAL_ROUNDS, RATE, SBOX_DEGREE, WIDTH,
};
use p3_challenger::{CanObserve, CanSample};
use p3_field::{PrimeCharacteristicRing, PrimeField64};
use p3_goldilocks::Goldilocks;
use p3_symmetric::PseudoCompressionFunction;

fn fmt_u64_hex_array(vals: &[Goldilocks]) -> String {
    let items: Vec<String> = vals
        .iter()
        .map(|v| format!("\"0x{:016x}\"", v.as_canonical_u64()))
        .collect();
    format!("[{}]", items.join(", "))
}

fn fmt_bytes_hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut s, "{b:02x}");
    }
    s
}

fn main() {
    let rc = round_constants();
    let h_t = rc.transcript_hash;
    let perm = ArmoredPoseidon::new();

    let mut st_zero = [Goldilocks::ZERO; WIDTH];
    perm.permute_goldilocks(&mut st_zero);

    let mut st_seq: [Goldilocks; WIDTH] = core::array::from_fn(|i| Goldilocks::from_u64(i as u64));
    perm.permute_goldilocks(&mut st_seq);

    let sp_cm = ArmoredPoseidonSponge::new(DomainTag::NOTE_CM);
    let fixed_empty = sp_cm.hash_fixed_fields(&[] as &[Goldilocks]);
    let fixed_123 = sp_cm.hash_fixed_fields(&[
        Goldilocks::from_u64(1),
        Goldilocks::from_u64(2),
        Goldilocks::from_u64(3),
    ]);
    let stream_123 = sp_cm.hash_stream_10star_goldilocks([
        Goldilocks::from_u64(1),
        Goldilocks::from_u64(2),
        Goldilocks::from_u64(3),
    ]);

    let sp_bytes = ArmoredPoseidonSponge::new(DomainTag::BYTES_48);
    let bytes_42 = sp_bytes.hash_bytes(&[0x42]);
    let bytes_42_00 = sp_bytes.hash_bytes(&[0x42, 0x00]);
    let bytes_hello = sp_bytes.hash_bytes(b"mozaga-armored-poseidon-kat");

    let compress = ArmoredPoseidonCompress::new(DomainTag::MMCS_NODE);
    let left: [Goldilocks; DIGEST_WORDS] =
        core::array::from_fn(|i| Goldilocks::from_u64(i as u64 + 1));
    let right: [Goldilocks; DIGEST_WORDS] =
        core::array::from_fn(|i| Goldilocks::from_u64(i as u64 + 101));
    let compressed = compress.compress([left, right]);

    let mut ch = new_armored_poseidon_challenger(TranscriptDomain::SPEND);
    ch.observe(Goldilocks::from_u64(0x4d5a_342d));
    let fs0: Goldilocks = ch.sample();
    let fs1: Goldilocks = ch.sample();

    println!("{{");
    println!("  \"spec\": \"Armored Poseidon (hardened v2)\",");
    println!("  \"prime_hex\": \"0xffffffff00000001\",");
    println!(
        "  \"params\": {{ \"t\": {WIDTH}, \"r\": {RATE}, \"c\": {CAPACITY}, \"d\": {DIGEST_WORDS}, \"alpha\": {SBOX_DEGREE}, \"R_F\": {FULL_ROUNDS}, \"R_P\": {PARTIAL_ROUNDS} }},"
    );
    println!(
        "  \"rc_domain\": \"{}\",",
        String::from_utf8_lossy(RC_TRANSCRIPT_DOMAIN)
    );
    println!("  \"rc_transcript_hash_hex\": \"{}\",", fmt_bytes_hex(&h_t));
    println!("  \"sample_rc\": {{");
    println!(
        "    \"external_initial_0_0\": \"0x{:016x}\",",
        rc.external_initial[0][0].as_canonical_u64()
    );
    println!(
        "    \"internal_0\": \"0x{:016x}\",",
        rc.internal[0].as_canonical_u64()
    );
    println!(
        "    \"internal_55\": \"0x{:016x}\",",
        rc.internal[PARTIAL_ROUNDS - 1].as_canonical_u64()
    );
    println!(
        "    \"external_terminal_5_11\": \"0x{:016x}\"",
        rc.external_terminal[FULL_ROUNDS / 2 - 1][WIDTH - 1].as_canonical_u64()
    );
    println!("  }},");
    println!("  \"permutation\": {{");
    println!("    \"all_zero_out\": {},", fmt_u64_hex_array(&st_zero));
    println!("    \"seq_0_to_11_out\": {}", fmt_u64_hex_array(&st_seq));
    println!("  }},");
    println!("  \"sponge_modes\": {{");
    println!(
        "    \"mode1_fixed_NOTE_CM_empty\": {},",
        fmt_u64_hex_array(&fixed_empty)
    );
    println!(
        "    \"mode1_fixed_NOTE_CM_1_2_3\": {},",
        fmt_u64_hex_array(&fixed_123)
    );
    println!(
        "    \"mode2_stream_NOTE_CM_1_2_3\": {},",
        fmt_u64_hex_array(&stream_123)
    );
    println!(
        "    \"mode3_bytes_0x42\": {},",
        fmt_u64_hex_array(&bytes_42)
    );
    println!(
        "    \"mode3_bytes_0x42_0x00\": {},",
        fmt_u64_hex_array(&bytes_42_00)
    );
    println!(
        "    \"mode3_bytes_kat_str\": {},",
        fmt_u64_hex_array(&bytes_hello)
    );
    println!(
        "    \"mode4_duplex_SPEND_obs_4d5a342d_samples\": {}",
        fmt_u64_hex_array(&[fs0, fs1])
    );
    println!("  }},");
    println!(
        "  \"compress_MMCS_NODE_1_6_and_101_106\": {}",
        fmt_u64_hex_array(&compressed)
    );
    println!("}}");
}
