//! Fraud proof for a block with a bad spend proof. Nodes synced without proofs
//! check it with one proof verification.

use crate::codec::{CodecError, Reader};
use crate::constants::MAX_BLOCK_TXS;
use crate::tx::{Block, Transaction, merkle_path, merkle_verify};
use crate::{Hash48, Header};

/// Cap on Merkle path length; covers `MAX_BLOCK_TXS` + coinbase.
const MAX_PATH: usize = 32;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InvalidBlockEvidence {
    pub header: Header,
    pub tx: Transaction,
    /// Merkle leaf index of `tx`; the coinbase is 0.
    pub index: u32,
    pub leaves: u32,
    pub path: Vec<Hash48>,
}

impl InvalidBlockEvidence {
    /// `tx_index` indexes `block.txs` (coinbase excluded).
    pub fn new(block: &Block, tx_index: usize) -> Self {
        let txids = block.txids();
        Self {
            header: block.header.clone(),
            tx: block.txs[tx_index].clone(),
            index: (tx_index + 1) as u32,
            leaves: txids.len() as u32,
            path: merkle_path(&txids, tx_index + 1),
        }
    }

    /// `tx` is in the block `header` commits to. If its proof then fails, the
    /// header hash names an invalid block.
    pub fn binds(&self) -> bool {
        self.index >= 1
            && merkle_verify(
                &self.header.tx_root,
                &self.tx.txid(),
                u64::from(self.index),
                u64::from(self.leaves),
                &self.path,
            )
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = self.header.encode();
        out.extend_from_slice(&self.tx.encode());
        out.extend_from_slice(&self.index.to_le_bytes());
        out.extend_from_slice(&self.leaves.to_le_bytes());
        out.push(self.path.len() as u8);
        self.path.iter().for_each(|h| out.extend_from_slice(h));
        out
    }

    pub fn decode_from(r: &mut Reader<'_>) -> Result<Self, CodecError> {
        let header = Header::decode_from(r)?;
        let tx = Transaction::decode_from(r)?;
        let index = r.u32()?;
        let leaves = r.u32()?;
        if leaves as usize > MAX_BLOCK_TXS + 1 {
            return Err(CodecError::TooLong("leaves"));
        }
        let n = r.u8()? as usize;
        if n > MAX_PATH {
            return Err(CodecError::TooLong("merkle path"));
        }
        let path = (0..n).map(|_| r.array()).collect::<Result<_, _>>()?;
        Ok(Self {
            header,
            tx,
            index,
            leaves,
            path,
        })
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, CodecError> {
        let mut r = Reader::new(bytes);
        let e = Self::decode_from(&mut r)?;
        r.finish()?;
        Ok(e)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::constants::HEADER_VERSION;
    use crate::tx::tests::{kem, output};
    use crate::tx::{Coinbase, merkle_root};

    fn block(n: u8) -> Block {
        let mut b = Block {
            header: Header {
                version: HEADER_VERSION,
                height: 4,
                parent: [1; 48],
                timestamp: 9,
                difficulty: 3u32.into(),
                total_work: 12u32.into(),
                tx_root: [0; 48],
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
            txs: (0..n)
                .map(|i| Transaction {
                    anchor: [i; 48],
                    nullifiers: vec![[i; 24]],
                    kem: kem(i),
                    outputs: vec![output(i)],
                    fee: 1,
                    proof: vec![i; 64],
                })
                .collect(),
        };
        b.header.tx_root = merkle_root(&b.txids());
        b
    }

    #[test]
    fn evidence_binds_to_its_block_only() {
        for n in 1..=5 {
            let b = block(n);
            for i in 0..usize::from(n) {
                let e = InvalidBlockEvidence::new(&b, i);
                assert!(e.binds());
                assert_eq!(InvalidBlockEvidence::decode(&e.encode()), Ok(e.clone()));

                let mut other_proof = e.clone();
                other_proof.tx.proof[0] ^= 1;
                assert!(!other_proof.binds());
                let mut other_header = e.clone();
                other_header.header.tx_root[0] ^= 1;
                assert!(!other_header.binds());
                let mut coinbase_slot = e.clone();
                coinbase_slot.index = 0;
                assert!(!coinbase_slot.binds());
            }
        }
    }
}
