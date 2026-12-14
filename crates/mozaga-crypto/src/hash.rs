//! Hash functions: Armored Poseidon (in-circuit & consensus Merkle/note hashes),
//! SHA-384 / SHA3-384 / SHAKE256 (out-of-circuit defense-in-depth, Zaga PoW, KDF, KEM).

use armored_poseidon::sponge::{
    ArmoredPoseidonSponge, DomainTag, bytes_to_digest, digest_to_bytes, hash_bytes_48,
    hash_fields_48,
};
use p3_goldilocks::Goldilocks;
use sha2::{Digest, Sha384};
use sha3::Sha3_384;
use shake::{ExtendableOutput, Shake256, Update, XofReader};

pub type Digest48 = [u8; 48];

/// Armored Poseidon fixed-length Goldilocks field hash -> canonical 48-byte digest.
#[must_use]
pub fn ap_hash_fields(domain: DomainTag, elems: &[Goldilocks]) -> Digest48 {
    hash_fields_48(domain, elems)
}

/// Armored Poseidon injective byte hash -> canonical 48-byte digest.
#[must_use]
pub fn ap_hash_bytes(domain: DomainTag, bytes: &[u8]) -> Digest48 {
    hash_bytes_48(domain, bytes)
}

/// Armored Poseidon fixed-length field hash returning 6 Goldilocks elements directly.
pub fn ap_hash_fields_raw(domain: DomainTag, elems: &[Goldilocks]) -> [Goldilocks; 6] {
    ArmoredPoseidonSponge::new(domain).hash_fixed_fields(elems)
}

/// Returns `true` iff every 8-byte LE limb of `bytes` is strictly `< p = 2^64 - 2^32 + 1`.
#[must_use]
pub fn ap_is_canonical_48(bytes: &Digest48) -> bool {
    bytes_to_digest(bytes).is_ok()
}

/// Returns `true` iff every 8-byte LE limb of a 24-byte nullifier is strictly `< p`.
#[must_use]
pub fn ap_is_canonical_24(bytes: &[u8; 24]) -> bool {
    for lane in 0..3 {
        let mut buf = [0u8; 8];
        buf.copy_from_slice(&bytes[8 * lane..8 * (lane + 1)]);
        if u64::from_le_bytes(buf) >= armored_poseidon::GOLDILOCKS_MODULUS {
            return false;
        }
    }
    true
}

/// Convert 6 Goldilocks elements into canonical 48-byte little-endian form.
#[must_use]
pub fn ap_digest_to_bytes(digest: &[Goldilocks; 6]) -> Digest48 {
    digest_to_bytes(digest)
}

/// Max `h48` input: one SHAKE256 block (rate 136) minus the pad byte.
pub const H48_MAX_INPUT: usize = 135;

/// `SHAKE256(m)[0..48]`, restricted to a single absorb block (`<= H48_MAX_INPUT`).
pub fn h48(msg: &[u8]) -> Digest48 {
    assert!(msg.len() <= H48_MAX_INPUT, "h48 input exceeds one block");
    let mut out = [0u8; 48];
    shake256(&[msg], &mut out);
    out
}

pub fn shake256(parts: &[&[u8]], out: &mut [u8]) {
    let mut h = Shake256::default();
    for p in parts {
        h.update(p);
    }
    h.finalize_xof().read(out);
}

pub fn sha384(parts: &[&[u8]]) -> Digest48 {
    let mut h = Sha384::new();
    for p in parts {
        Digest::update(&mut h, p);
    }
    h.finalize().into()
}

/// SHA-384 over `LE64(len(tag)) || tag || (LE64(len(p)) || p)...`. Unambiguous.
pub fn tagged_sha384(tag: &[u8], parts: &[&[u8]]) -> Digest48 {
    let mut h = Sha384::new();
    Digest::update(&mut h, (tag.len() as u64).to_le_bytes());
    Digest::update(&mut h, tag);
    for p in parts {
        Digest::update(&mut h, (p.len() as u64).to_le_bytes());
        Digest::update(&mut h, p);
    }
    h.finalize().into()
}

pub fn sha3_384(parts: &[&[u8]]) -> Digest48 {
    let mut h = Sha3_384::new();
    for p in parts {
        Digest::update(&mut h, p);
    }
    h.finalize().into()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex_of(b: &[u8]) -> String {
        hex::encode(b)
    }

    // FIPS 180-4 / FIPS 202 example vectors for the message "abc".
    #[test]
    fn sha384_abc() {
        assert_eq!(
            hex_of(&sha384(&[b"abc"])),
            "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7"
        );
    }

    #[test]
    fn sha3_384_abc() {
        assert_eq!(
            hex_of(&sha3_384(&[b"abc"])),
            "ec01498288516fc926459f58e2c6ad8df9b473cb0fc08c2596da7cf0e49be4b298d88cea927ac7f539f1edf228376d25"
        );
    }

    #[test]
    fn sha3_512_abc() {
        assert_eq!(
            hex_of(&sha3::Sha3_512::digest(b"abc")),
            "b751850b1a57168a5693cd924b6b096e08f621827444f70d884f5d0240d2712e10e116e9192af3c91a7ec57647e3934057340b4cf408d5a56592f8274eec53f0"
        );
    }

    #[test]
    fn shake256_abc_prefix() {
        let mut out = [0u8; 32];
        shake256(&[b"abc"], &mut out);
        assert_eq!(
            hex_of(&out),
            "483366601360a8771c6863080cc4114d8db44530f8f1e1ee4f94ea37e78b5739"
        );
    }

    #[test]
    fn h48_is_shake_prefix() {
        let mut long = [0u8; 64];
        shake256(&[b"mozaga"], &mut long);
        assert_eq!(h48(b"mozaga")[..], long[..48]);
    }

    #[test]
    #[should_panic(expected = "one block")]
    fn h48_rejects_multi_block() {
        let _ = h48(&[0u8; 136]);
    }

    #[test]
    fn tagged_hash_is_unambiguous() {
        assert_ne!(
            tagged_sha384(b"T", &[b"ab", b"c"]),
            tagged_sha384(b"T", &[b"a", b"bc"])
        );
    }
}
