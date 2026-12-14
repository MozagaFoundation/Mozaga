use crate::codec::{CodecError, Reader, put_bytes_u32};
use crate::constants::*;
use crate::header::Header;
use crate::{Hash48, Nullifier};

/// One encapsulation to the payee, shared by all outputs (PROTOCOL_V2 §6.3).
#[derive(Clone, PartialEq, Eq)]
pub struct NoteKem {
    pub view_tag: u8,
    pub mlkem_ct: Vec<u8>,
    pub mce_ct: Vec<u8>,
}

impl core::fmt::Debug for NoteKem {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "NoteKem(tag={:02x})", self.view_tag)
    }
}

/// Note commitment and its AES-256-GCM encrypted opening.
#[derive(Clone, PartialEq, Eq)]
pub struct Output {
    pub cm: Hash48,
    pub aead: Vec<u8>,
}

impl core::fmt::Debug for Output {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "Output({})", hex::encode(&self.cm[..8]))
    }
}

/// Shielded transfer: 1-4 inputs, 1-2 outputs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Transaction {
    pub anchor: Hash48,
    pub nullifiers: Vec<Nullifier>,
    pub kem: NoteKem,
    pub outputs: Vec<Output>,
    pub fee: u64,
    pub proof: Vec<u8>,
}

/// One hidden output paying exactly `amount`. No proof: `output.cm` must equal
/// `expected_cm`, rebuilt from the public `inner`, `amount` and height.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Coinbase {
    pub height: u64,
    pub amount: u64,
    pub kem: NoteKem,
    pub output: Output,
    /// `note_inner(pk, r)` of the output; random `r` hides `pk`.
    pub inner: Hash48,
    /// Treasury balance this block pays out as one note to the treasury
    /// `inner` (`claim_cm`); 0 for no claim.
    pub treasury_claim: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Block {
    pub header: Header,
    pub coinbase: Coinbase,
    pub txs: Vec<Transaction>,
}

impl NoteKem {
    pub const ENCODED_BYTES: usize = 1 + MLKEM_CT_BYTES + MCE_CT_BYTES;

    pub fn encode_into(&self, out: &mut Vec<u8>) {
        out.push(self.view_tag);
        out.extend_from_slice(&self.mlkem_ct);
        out.extend_from_slice(&self.mce_ct);
    }

    pub fn decode_from(r: &mut Reader<'_>) -> Result<Self, CodecError> {
        Ok(Self {
            view_tag: r.u8()?,
            mlkem_ct: r.take(MLKEM_CT_BYTES)?.to_vec(),
            mce_ct: r.take(MCE_CT_BYTES)?.to_vec(),
        })
    }

    fn well_formed(&self) -> bool {
        self.mlkem_ct.len() == MLKEM_CT_BYTES && self.mce_ct.len() == MCE_CT_BYTES
    }
}

impl Output {
    pub const ENCODED_BYTES: usize = 48 + NOTE_AEAD_BYTES;

    pub fn encode_into(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.cm);
        out.extend_from_slice(&self.aead);
    }

    pub fn decode_from(r: &mut Reader<'_>) -> Result<Self, CodecError> {
        Ok(Self {
            cm: r.array()?,
            aead: r.take(NOTE_AEAD_BYTES)?.to_vec(),
        })
    }

    fn well_formed(&self) -> bool {
        self.aead.len() == NOTE_AEAD_BYTES
    }
}

impl Transaction {
    /// Bytes without the proof; the proof's `binding` input commits to these.
    pub fn encode_unproven(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(
            64 + NoteKem::ENCODED_BYTES + self.outputs.len() * Output::ENCODED_BYTES,
        );
        out.extend_from_slice(&TX_VERSION.to_le_bytes());
        out.extend_from_slice(&self.anchor);
        out.push(self.nullifiers.len() as u8);
        for nf in &self.nullifiers {
            out.extend_from_slice(nf);
        }
        self.kem.encode_into(&mut out);
        out.push(self.outputs.len() as u8);
        for o in &self.outputs {
            o.encode_into(&mut out);
        }
        out.extend_from_slice(&self.fee.to_le_bytes());
        out
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = self.encode_unproven();
        put_bytes_u32(&mut out, &self.proof);
        out
    }

    pub fn decode_from(r: &mut Reader<'_>) -> Result<Self, CodecError> {
        let mut tx = Self::decode_unproven_from(r)?;
        tx.proof = r.bytes_u32(MAX_PROOF_BYTES, "proof")?.to_vec();
        Ok(tx)
    }

    /// Reads `encode_unproven` bytes; proof left empty.
    pub fn decode_unproven_from(r: &mut Reader<'_>) -> Result<Self, CodecError> {
        let version = r.u16()?;
        if version != TX_VERSION {
            return Err(CodecError::Version(version));
        }
        let anchor = r.array()?;
        let n_in = r.u8()? as usize;
        if n_in == 0 || n_in > MAX_INPUTS {
            return Err(CodecError::Invalid("input count"));
        }
        let mut nullifiers = Vec::with_capacity(n_in);
        for _ in 0..n_in {
            nullifiers.push(r.array()?);
        }
        let kem = NoteKem::decode_from(r)?;
        let n_out = r.u8()? as usize;
        if n_out == 0 || n_out > MAX_OUTPUTS {
            return Err(CodecError::Invalid("output count"));
        }
        let mut outputs = Vec::with_capacity(n_out);
        for _ in 0..n_out {
            outputs.push(Output::decode_from(r)?);
        }
        let fee = r.u64()?;
        Ok(Self {
            anchor,
            nullifiers,
            kem,
            outputs,
            fee,
            proof: Vec::new(),
        })
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, CodecError> {
        let mut r = Reader::new(bytes);
        let t = Self::decode_from(&mut r)?;
        r.finish()?;
        Ok(t)
    }

    pub fn body_hash(&self) -> Hash48 {
        mozaga_crypto::tagged_sha384(b"MZ2-TX-BODY", &[&self.encode_unproven()])
    }

    pub fn proof_hash(&self) -> Hash48 {
        proof_hash(&self.proof)
    }

    /// Hashes body and proof apart so a node that pruned the proof can still
    /// check the body against `tx_root` (PROTOCOL_V2 §6.1).
    pub fn txid(&self) -> Hash48 {
        txid_from_parts(
            &self.body_hash(),
            &self.proof_hash(),
            self.proof.len() as u32,
        )
    }

    /// Consensus weight: encoded length in bytes.
    pub fn weight(&self) -> u64 {
        (self.encode_unproven().len() + 4 + self.proof.len()) as u64
    }

    /// Fee per KiB of weight, rounded down. A tx paying a relay minimum of
    /// `m` per KiB has `fee_per_kib() >= m`.
    pub fn fee_per_kib(&self) -> u64 {
        fee_per_kib(self.fee, self.weight())
    }

    /// Checks that need no chain state.
    pub fn check_shape(&self) -> Result<(), CodecError> {
        if self.nullifiers.is_empty() || self.nullifiers.len() > MAX_INPUTS {
            return Err(CodecError::Invalid("input count"));
        }
        if self.outputs.is_empty() || self.outputs.len() > MAX_OUTPUTS {
            return Err(CodecError::Invalid("output count"));
        }
        if !crate::note::is_canonical_hash48(&self.anchor) {
            return Err(CodecError::Invalid("non-canonical anchor"));
        }
        if !self
            .nullifiers
            .iter()
            .all(crate::note::is_canonical_nullifier)
        {
            return Err(CodecError::Invalid("non-canonical nullifier"));
        }
        if !self
            .outputs
            .iter()
            .all(|o| crate::note::is_canonical_hash48(&o.cm))
        {
            return Err(CodecError::Invalid("non-canonical commitment"));
        }
        if !self.kem.well_formed() || !self.outputs.iter().all(Output::well_formed) {
            return Err(CodecError::Invalid("output encoding"));
        }
        if self.fee >= MAX_NOTE_VALUE {
            return Err(CodecError::Invalid("fee"));
        }
        if self.proof.len() > MAX_PROOF_BYTES {
            return Err(CodecError::TooLong("proof"));
        }
        for (i, a) in self.nullifiers.iter().enumerate() {
            if self.nullifiers[i + 1..].contains(a) {
                return Err(CodecError::Invalid("duplicate nullifier"));
            }
        }
        Ok(())
    }
}

impl Coinbase {
    pub const ENCODED_BYTES: usize =
        2 + 8 + 8 + NoteKem::ENCODED_BYTES + Output::ENCODED_BYTES + 48 + 8;

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(Self::ENCODED_BYTES);
        out.extend_from_slice(&TX_VERSION.to_le_bytes());
        out.extend_from_slice(&self.height.to_le_bytes());
        out.extend_from_slice(&self.amount.to_le_bytes());
        self.kem.encode_into(&mut out);
        self.output.encode_into(&mut out);
        out.extend_from_slice(&self.inner);
        out.extend_from_slice(&self.treasury_claim.to_le_bytes());
        out
    }

    pub fn decode_from(r: &mut Reader<'_>) -> Result<Self, CodecError> {
        let version = r.u16()?;
        if version != TX_VERSION {
            return Err(CodecError::Version(version));
        }
        Ok(Self {
            height: r.u64()?,
            amount: r.u64()?,
            kem: NoteKem::decode_from(r)?,
            output: Output::decode_from(r)?,
            inner: r.array()?,
            treasury_claim: r.u64()?,
        })
    }

    pub fn txid(&self) -> Hash48 {
        mozaga_crypto::tagged_sha384(b"MZ2-TXID", &[&self.encode()])
    }

    pub fn weight(&self) -> u64 {
        self.encode().len() as u64
    }

    pub fn check_shape(&self) -> Result<(), CodecError> {
        if !self.kem.well_formed() || !self.output.well_formed() {
            return Err(CodecError::Invalid("output encoding"));
        }
        if !crate::note::is_canonical_hash48(&self.inner)
            || !crate::note::is_canonical_hash48(&self.output.cm)
        {
            return Err(CodecError::Invalid("non-canonical coinbase hash"));
        }
        if self.amount >= MAX_NOTE_VALUE || self.treasury_claim >= MAX_NOTE_VALUE {
            return Err(CodecError::Invalid("amount"));
        }
        Ok(())
    }
}

impl Block {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = self.header.encode();
        out.extend_from_slice(&self.coinbase.encode());
        out.extend_from_slice(&(self.txs.len() as u32).to_le_bytes());
        for t in &self.txs {
            out.extend_from_slice(&t.encode());
        }
        out
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, CodecError> {
        let mut r = Reader::new(bytes);
        let header = Header::decode_from(&mut r)?;
        let coinbase = Coinbase::decode_from(&mut r)?;
        let n = r.u32()? as usize;
        if n > MAX_BLOCK_TXS {
            return Err(CodecError::TooLong("transactions"));
        }
        let mut txs = Vec::with_capacity(n.min(r.remaining() / NoteKem::ENCODED_BYTES + 1));
        for _ in 0..n {
            txs.push(Transaction::decode_from(&mut r)?);
        }
        r.finish()?;
        Ok(Self {
            header,
            coinbase,
            txs,
        })
    }

    /// Merkle order: coinbase first, then txs in block order.
    pub fn txids(&self) -> Vec<Hash48> {
        std::iter::once(self.coinbase.txid())
            .chain(self.txs.iter().map(Transaction::txid))
            .collect()
    }

    pub fn weight(&self) -> u64 {
        self.coinbase.weight() + self.txs.iter().map(Transaction::weight).sum::<u64>()
    }
}

pub fn fee_per_kib(fee: u64, weight: u64) -> u64 {
    u64::try_from(u128::from(fee) * 1024 / u128::from(weight.max(1))).unwrap_or(u64::MAX)
}

pub fn proof_hash(proof: &[u8]) -> Hash48 {
    mozaga_crypto::tagged_sha384(b"MZ2-TX-PROOF", &[proof])
}

/// Commits to `proof_len` since compact blocks carry it next to `proof_hash`
/// and block weight is computed from it.
pub fn txid_from_parts(body_hash: &Hash48, proof_hash: &Hash48, proof_len: u32) -> Hash48 {
    mozaga_crypto::tagged_sha384(
        b"MZ2-TXID",
        &[body_hash, proof_hash, &u64::from(proof_len).to_le_bytes()],
    )
}

/// SHA-384 Merkle root; an odd node pairs with itself. Leaf count is hashed in
/// and leaves/nodes are domain-separated, so CVE-2012-2459 can't apply.
pub fn merkle_root(leaves: &[Hash48]) -> Hash48 {
    let count = (leaves.len() as u64).to_le_bytes();
    if leaves.is_empty() {
        return mozaga_crypto::tagged_sha384(b"MZ2-TXROOT-EMPTY", &[&count]);
    }
    let mut level: Vec<Hash48> = leaves.iter().map(merkle_leaf).collect();
    while level.len() > 1 {
        level = level
            .chunks(2)
            .map(|p| merkle_node(&p[0], p.get(1).unwrap_or(&p[0])))
            .collect();
    }
    mozaga_crypto::tagged_sha384(b"MZ2-TXROOT", &[&count, &level[0]])
}

fn merkle_leaf(l: &Hash48) -> Hash48 {
    mozaga_crypto::tagged_sha384(b"MZ2-TXROOT-LEAF", &[l])
}

fn merkle_node(l: &Hash48, r: &Hash48) -> Hash48 {
    mozaga_crypto::tagged_sha384(b"MZ2-TXROOT-NODE", &[l, r])
}

/// Sibling hashes from leaf `index` up to the root.
pub fn merkle_path(leaves: &[Hash48], mut index: usize) -> Vec<Hash48> {
    let mut level: Vec<Hash48> = leaves.iter().map(merkle_leaf).collect();
    let mut path = Vec::new();
    while level.len() > 1 {
        path.push(*level.get(index ^ 1).unwrap_or(&level[index]));
        level = level
            .chunks(2)
            .map(|p| merkle_node(&p[0], p.get(1).unwrap_or(&p[0])))
            .collect();
        index /= 2;
    }
    path
}

/// `leaf` is at `index` in a `count`-leaf tree with this `root`.
pub fn merkle_verify(
    root: &Hash48,
    leaf: &Hash48,
    mut index: u64,
    count: u64,
    path: &[Hash48],
) -> bool {
    if index >= count {
        return false;
    }
    let mut node = merkle_leaf(leaf);
    let mut width = count;
    let mut siblings = path.iter();
    while width > 1 {
        let Some(s) = siblings.next() else {
            return false;
        };
        let last_odd = index == width - 1 && width % 2 == 1;
        if last_odd && s != &node {
            return false;
        }
        node = if index.is_multiple_of(2) {
            merkle_node(&node, s)
        } else {
            merkle_node(s, &node)
        };
        index /= 2;
        width = width.div_ceil(2);
    }
    siblings.next().is_none()
        && mozaga_crypto::tagged_sha384(b"MZ2-TXROOT", &[&count.to_le_bytes(), &node]) == *root
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub(crate) fn output(seed: u8) -> Output {
        Output {
            cm: [seed; 48],
            aead: vec![seed; NOTE_AEAD_BYTES],
        }
    }

    pub(crate) fn kem(seed: u8) -> NoteKem {
        NoteKem {
            view_tag: seed,
            mlkem_ct: vec![seed; MLKEM_CT_BYTES],
            mce_ct: vec![seed; MCE_CT_BYTES],
        }
    }

    fn tx() -> Transaction {
        Transaction {
            anchor: [9; 48],
            nullifiers: vec![[1; 24], [2; 24]],
            kem: kem(6),
            outputs: vec![output(3), output(4)],
            fee: 1000,
            proof: vec![5; 777],
        }
    }

    #[test]
    fn tx_round_trip_and_weight() {
        let t = tx();
        let bytes = t.encode();
        assert_eq!(Transaction::decode(&bytes), Ok(t.clone()));
        assert_eq!(t.weight(), bytes.len() as u64);
        assert_eq!(t.check_shape(), Ok(()));
    }

    #[test]
    fn tx_shape_rules() {
        let mut t = tx();
        t.nullifiers = vec![[1; 24], [1; 24]];
        assert!(t.check_shape().is_err());
        let mut t = tx();
        t.fee = MAX_NOTE_VALUE;
        assert!(t.check_shape().is_err());
        let mut bytes = tx().encode();
        bytes[2 + 48] = 5;
        assert_eq!(
            Transaction::decode(&bytes),
            Err(CodecError::Invalid("input count"))
        );
    }

    #[test]
    fn oversized_proof_length_is_rejected_before_allocation() {
        let mut bytes = tx().encode_unproven();
        bytes.extend_from_slice(&u32::MAX.to_le_bytes());
        assert_eq!(
            Transaction::decode(&bytes),
            Err(CodecError::TooLong("proof"))
        );
    }

    #[test]
    fn block_round_trip() {
        let b = Block {
            header: Header {
                version: HEADER_VERSION,
                height: 1,
                parent: [0; 48],
                timestamp: 5,
                difficulty: 1u32.into(),
                total_work: 1u32.into(),
                tx_root: [0; 48],
                commitment_root: [0; 48],
                nullifier_root: [0; 48],
                block_weight: 0,
                nonce: 0,
            },
            coinbase: Coinbase {
                height: 1,
                amount: 50,
                kem: kem(6),
                output: output(7),
                inner: [8; 48],
                treasury_claim: 9,
            },
            txs: vec![tx()],
        };
        assert_eq!(Block::decode(&b.encode()), Ok(b.clone()));
        assert_eq!(b.txids().len(), 2);
        assert_eq!(b.coinbase.weight(), Coinbase::ENCODED_BYTES as u64);
        const { assert!(Coinbase::ENCODED_BYTES < 1_910) };
        let mut big = b.coinbase.clone();
        big.treasury_claim = MAX_NOTE_VALUE;
        assert!(big.check_shape().is_err());
    }

    #[test]
    fn transfer_without_proof_is_about_two_kilobytes() {
        let t = tx();
        assert_eq!(
            t.encode_unproven().len(),
            2 + 48 + 1 + 2 * 24 + NoteKem::ENCODED_BYTES + 1 + 2 * Output::ENCODED_BYTES + 8
        );
        assert!(t.encode_unproven().len() < 2_100);
        let mut bad = tx();
        bad.kem.mce_ct.pop();
        assert!(bad.check_shape().is_err());
    }

    #[test]
    fn txid_covers_body_and_proof_separately() {
        let t = tx();
        assert_eq!(
            t.txid(),
            txid_from_parts(&t.body_hash(), &proof_hash(&t.proof), t.proof.len() as u32)
        );
        assert_ne!(
            t.txid(),
            txid_from_parts(
                &t.body_hash(),
                &proof_hash(&t.proof),
                t.proof.len() as u32 + 1
            )
        );
        let mut other_proof = t.clone();
        other_proof.proof[0] ^= 1;
        assert_eq!(other_proof.body_hash(), t.body_hash());
        assert_ne!(other_proof.txid(), t.txid());
        let mut other_fee = t.clone();
        other_fee.fee += 1;
        assert_ne!(other_fee.body_hash(), t.body_hash());
        assert_ne!(other_fee.txid(), t.txid());
    }

    #[test]
    fn merkle_root_properties() {
        let a = [1u8; 48];
        let b = [2u8; 48];
        assert_ne!(merkle_root(&[a, b]), merkle_root(&[b, a]));
        assert_ne!(merkle_root(&[a]), merkle_root(&[a, a]));
        assert_ne!(merkle_root(&[]), merkle_root(&[a]));
        let c = [3u8; 48];
        assert_ne!(merkle_root(&[a, b, c]), merkle_root(&[a, b, c, c]));
    }

    #[test]
    fn merkle_paths_verify_only_their_leaf() {
        for n in 1..=9u8 {
            let leaves: Vec<Hash48> = (0..n).map(|i| [i; 48]).collect();
            let root = merkle_root(&leaves);
            let count = u64::from(n);
            for (i, leaf) in leaves.iter().enumerate() {
                let path = merkle_path(&leaves, i);
                let i = i as u64;
                assert!(merkle_verify(&root, leaf, i, count, &path), "n={n} i={i}");
                assert!(!merkle_verify(&root, &[99; 48], i, count, &path));
                assert!(!merkle_verify(&root, leaf, i, count + 1, &path));
                assert!(!merkle_verify(&root, leaf, count, count, &path));
                if n > 1 {
                    assert!(!merkle_verify(&root, leaf, i ^ 1, count, &path) || i ^ 1 >= count);
                    assert!(!merkle_verify(&root, leaf, i, count, &path[1..]));
                }
            }
        }
        let leaves = [[1u8; 48], [2; 48], [3; 48]];
        let mut fake = merkle_path(&leaves, 2);
        fake[0] = [7; 48];
        assert!(!merkle_verify(
            &merkle_root(&leaves),
            &leaves[2],
            2,
            3,
            &fake
        ));
    }
}
