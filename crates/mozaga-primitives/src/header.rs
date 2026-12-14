use num_bigint::BigUint;

use crate::Hash48;
use crate::codec::{CodecError, Reader, put_biguint};
use crate::constants::{HEADER_VERSION, MAX_DIFFICULTY_BYTES, MAX_TOTAL_WORK_BYTES, MINING_DOMAIN};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Header {
    pub version: u16,
    pub height: u64,
    pub parent: Hash48,
    pub timestamp: u64,
    pub difficulty: BigUint,
    pub total_work: BigUint,
    pub tx_root: Hash48,
    pub commitment_root: Hash48,
    pub nullifier_root: Hash48,
    pub block_weight: u64,
    pub nonce: u64,
}

impl Header {
    fn encode_without_nonce(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.version.to_le_bytes());
        out.extend_from_slice(&self.height.to_le_bytes());
        out.extend_from_slice(&self.parent);
        out.extend_from_slice(&self.timestamp.to_le_bytes());
        put_biguint(out, &self.difficulty);
        put_biguint(out, &self.total_work);
        out.extend_from_slice(&self.tx_root);
        out.extend_from_slice(&self.commitment_root);
        out.extend_from_slice(&self.nullifier_root);
        out.extend_from_slice(&self.block_weight.to_le_bytes());
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(320);
        self.encode_without_nonce(&mut out);
        out.extend_from_slice(&self.nonce.to_le_bytes());
        out
    }

    pub fn decode_from(r: &mut Reader<'_>) -> Result<Self, CodecError> {
        let version = r.u16()?;
        if version != HEADER_VERSION {
            return Err(CodecError::Version(version));
        }
        Ok(Self {
            version,
            height: r.u64()?,
            parent: r.array()?,
            timestamp: r.u64()?,
            difficulty: r.biguint(MAX_DIFFICULTY_BYTES, "difficulty")?,
            total_work: r.biguint(MAX_TOTAL_WORK_BYTES, "total_work")?,
            tx_root: r.array()?,
            commitment_root: r.array()?,
            nullifier_root: r.array()?,
            block_weight: r.u64()?,
            nonce: r.u64()?,
        })
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, CodecError> {
        let mut r = Reader::new(bytes);
        let h = Self::decode_from(&mut r)?;
        r.finish()?;
        Ok(h)
    }

    /// Block id: tagged SHA-384 (`MZ2-HEADER`) of the encoded header.
    pub fn hash(&self) -> Hash48 {
        mozaga_crypto::tagged_sha384(b"MZ2-HEADER", &[&self.encode()])
    }

    /// Zaga input: `MINING_DOMAIN` + all header fields but the nonce.
    pub fn mining_blob(&self) -> Vec<u8> {
        let mut out = MINING_DOMAIN.to_vec();
        self.encode_without_nonce(&mut out);
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    pub(crate) fn sample() -> Header {
        Header {
            version: HEADER_VERSION,
            height: 7,
            parent: [1; 48],
            timestamp: 1_800_000_000,
            difficulty: BigUint::from(123_456u32),
            total_work: BigUint::from(9_999_999u64),
            tx_root: [2; 48],
            commitment_root: [3; 48],
            nullifier_root: [4; 48],
            block_weight: 1000,
            nonce: 42,
        }
    }

    #[test]
    fn round_trip() {
        let h = sample();
        assert_eq!(Header::decode(&h.encode()), Ok(h.clone()));
        let mut h2 = h.clone();
        h2.nonce += 1;
        assert_ne!(h.hash(), h2.hash());
        assert_eq!(h.mining_blob(), h2.mining_blob());
    }

    #[test]
    fn rejects_non_canonical() {
        let mut bytes = sample().encode();
        bytes.push(0);
        assert_eq!(Header::decode(&bytes), Err(CodecError::Trailing));
        let mut h = sample();
        h.version = 1;
        assert_eq!(Header::decode(&h.encode()), Err(CodecError::Version(1)));
        // Leading zero byte in difficulty is not minimal.
        let mut bytes = sample().encode();
        let at = 2 + 8 + 48 + 8;
        let len = u16::from_le_bytes([bytes[at], bytes[at + 1]]) as usize;
        bytes[at] = (len + 1) as u8;
        bytes.insert(at + 2, 0);
        assert_eq!(
            Header::decode(&bytes),
            Err(CodecError::NonCanonical("difficulty"))
        );
    }
}
