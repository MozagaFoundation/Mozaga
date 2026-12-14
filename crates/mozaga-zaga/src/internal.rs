use sha3::{Digest as _, Sha3_512};

use crate::{DOMAIN_TAG, ITEM_BYTES};

/// SHA3-512 over `LE32(|tag|) || tag || LE32(|label|) || label`, then length-prefixed parts.
pub(crate) struct DomainHash(Sha3_512);

impl DomainHash {
    pub(crate) fn new(label: &str) -> Self {
        let mut h = Sha3_512::new();
        h.update((DOMAIN_TAG.len() as u32).to_le_bytes());
        h.update(DOMAIN_TAG.as_bytes());
        h.update((label.len() as u32).to_le_bytes());
        h.update(label.as_bytes());
        Self(h)
    }

    pub(crate) fn part(&mut self, part: &[u8]) {
        self.0.update((part.len() as u64).to_le_bytes());
        self.0.update(part);
    }

    pub(crate) fn finish(self) -> [u8; ITEM_BYTES] {
        self.0.finalize().into()
    }
}

pub(crate) fn sum_domain(label: &str, parts: &[&[u8]]) -> [u8; ITEM_BYTES] {
    let mut h = DomainHash::new(label);
    for p in parts {
        h.part(p);
    }
    h.finish()
}

#[inline]
pub(crate) fn word(data: &[u8], i: usize) -> u64 {
    let mut b = [0u8; 8];
    b.copy_from_slice(&data[i * 8..i * 8 + 8]);
    u64::from_le_bytes(b)
}

#[inline]
pub(crate) fn decode_words(data: &[u8]) -> [u64; 8] {
    core::array::from_fn(|i| word(data, i))
}

#[inline]
pub(crate) fn encode_words(words: &[u64; 8], out: &mut [u8]) {
    for (i, w) in words.iter().enumerate() {
        out[i * 8..i * 8 + 8].copy_from_slice(&w.to_le_bytes());
    }
}

#[inline]
pub(crate) fn avalanche64(mut v: u64) -> u64 {
    v ^= v >> 30;
    v = v.wrapping_mul(0xbf58_476d_1ce4_e5b9);
    v ^= v >> 27;
    v = v.wrapping_mul(0x94d0_49bb_1331_11eb);
    v ^ (v >> 31)
}

#[inline]
pub(crate) fn rotl(v: u64, amount: u64) -> u64 {
    v.rotate_left((amount & 63) as u32)
}

pub(crate) const GOLDEN: u64 = 0x9e37_79b9_7f4a_7c15;
pub(crate) const DATASET_MIX: u64 = 0xd6e8_feb8_6659_fd93;
