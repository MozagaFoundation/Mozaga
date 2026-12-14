//! Block without proofs, for old-block storage, compact sync and wallet scans.
//! Keeps each tx body plus proof hash and length, so all but the proofs can
//! still be checked.

use crate::codec::{CodecError, Reader};
use crate::constants::{MAX_BLOCK_TXS, MAX_PROOF_BYTES};
use crate::tx::{Block, Coinbase, NoteKem, Transaction, proof_hash, txid_from_parts};
use crate::{Hash48, Header};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompactTx {
    /// Tx with an empty proof.
    pub body: Transaction,
    pub proof_hash: Hash48,
    pub proof_len: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompactBlock {
    pub header: Header,
    pub coinbase: Coinbase,
    pub txs: Vec<CompactTx>,
}

impl CompactTx {
    pub fn from_tx(t: &Transaction) -> Self {
        Self {
            body: Transaction {
                proof: Vec::new(),
                ..t.clone()
            },
            proof_hash: proof_hash(&t.proof),
            proof_len: t.proof.len() as u32,
        }
    }

    pub fn txid(&self) -> Hash48 {
        txid_from_parts(&self.body.body_hash(), &self.proof_hash, self.proof_len)
    }

    /// Same as the full tx's `Transaction::weight`.
    pub fn weight(&self) -> u64 {
        self.body.weight() + u64::from(self.proof_len)
    }

    /// Same as the full tx's `Transaction::fee_per_kib`.
    pub fn fee_per_kib(&self) -> u64 {
        crate::tx::fee_per_kib(self.body.fee, self.weight())
    }
}

impl CompactBlock {
    pub fn from_block(b: &Block) -> Self {
        Self {
            header: b.header.clone(),
            coinbase: b.coinbase.clone(),
            txs: b.txs.iter().map(CompactTx::from_tx).collect(),
        }
    }

    /// Same as `Block::txids`.
    pub fn txids(&self) -> Vec<Hash48> {
        std::iter::once(self.coinbase.txid())
            .chain(self.txs.iter().map(CompactTx::txid))
            .collect()
    }

    /// Same as `Block::weight`.
    pub fn weight(&self) -> u64 {
        self.coinbase.weight() + self.txs.iter().map(CompactTx::weight).sum::<u64>()
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = self.header.encode();
        out.extend_from_slice(&self.coinbase.encode());
        out.extend_from_slice(&(self.txs.len() as u32).to_le_bytes());
        for t in &self.txs {
            out.extend_from_slice(&t.body.encode_unproven());
            out.extend_from_slice(&t.proof_hash);
            out.extend_from_slice(&t.proof_len.to_le_bytes());
        }
        out
    }

    pub fn decode_from(r: &mut Reader<'_>) -> Result<Self, CodecError> {
        let header = Header::decode_from(r)?;
        let coinbase = Coinbase::decode_from(r)?;
        let n = r.u32()? as usize;
        if n > MAX_BLOCK_TXS {
            return Err(CodecError::TooLong("transactions"));
        }
        let mut txs = Vec::with_capacity(n.min(r.remaining() / NoteKem::ENCODED_BYTES + 1));
        for _ in 0..n {
            let body = Transaction::decode_unproven_from(r)?;
            let proof_hash = r.array()?;
            let proof_len = r.u32()?;
            if proof_len as usize > MAX_PROOF_BYTES {
                return Err(CodecError::TooLong("proof"));
            }
            txs.push(CompactTx {
                body,
                proof_hash,
                proof_len,
            });
        }
        Ok(Self {
            header,
            coinbase,
            txs,
        })
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, CodecError> {
        let mut r = Reader::new(bytes);
        let b = Self::decode_from(&mut r)?;
        r.finish()?;
        Ok(b)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::constants::HEADER_VERSION;
    use crate::merkle_root;
    use crate::tx::tests::{kem, output};

    fn block() -> Block {
        let tx = |seed: u8| Transaction {
            anchor: [seed; 48],
            nullifiers: vec![[seed; 24]],
            kem: kem(seed),
            outputs: vec![output(seed), output(seed + 1)],
            fee: u64::from(seed),
            proof: vec![seed; 500 + usize::from(seed)],
        };
        Block {
            header: Header {
                version: HEADER_VERSION,
                height: 4,
                parent: [1; 48],
                timestamp: 9,
                difficulty: 3u32.into(),
                total_work: 12u32.into(),
                tx_root: [2; 48],
                commitment_root: [3; 48],
                nullifier_root: [4; 48],
                block_weight: 0,
                nonce: 5,
            },
            coinbase: Coinbase {
                height: 4,
                amount: 70,
                kem: kem(8),
                output: output(9),
                inner: [6; 48],
                treasury_claim: 0,
            },
            txs: vec![tx(1), tx(2), tx(3)],
        }
    }

    #[test]
    fn compact_block_keeps_ids_and_weight() {
        let b = block();
        let c = CompactBlock::from_block(&b);
        assert_eq!(c.txids(), b.txids());
        assert_eq!(c.weight(), b.weight());
        assert!(c.txs.iter().all(|t| t.body.proof.is_empty()));
        assert_eq!(CompactBlock::decode(&c.encode()), Ok(c.clone()));
        let full = b.encode().len();
        assert!(c.encode().len() < full);

        let mut bytes = c.encode();
        bytes.push(0);
        assert!(CompactBlock::decode(&bytes).is_err());
    }

    #[test]
    fn altered_proof_length_changes_the_txid() {
        let b = block();
        let mut c = CompactBlock::from_block(&b);
        c.txs[0].proof_len += 1;
        assert_ne!(merkle_root(&c.txids()), merkle_root(&b.txids()));
    }

    #[test]
    fn oversized_proof_length_is_rejected() {
        let mut c = CompactBlock::from_block(&block());
        c.txs[0].proof_len = MAX_PROOF_BYTES as u32 + 1;
        assert_eq!(
            CompactBlock::decode(&c.encode()),
            Err(CodecError::TooLong("proof"))
        );
    }
}
