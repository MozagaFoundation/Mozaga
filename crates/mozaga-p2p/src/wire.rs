//! Post-handshake messages. Lists and blobs are bounded before allocation;
//! decode rejects trailing bytes.

use mozaga_primitives::codec::put_biguint;
use mozaga_primitives::constants::{MAX_BLOCK_TXS, MAX_TOTAL_WORK_BYTES};
use mozaga_primitives::{
    CodecError, Coinbase, CompactBlock, Hash48, Header, InvalidBlockEvidence, Reader, Transaction,
};
use num_bigint::BigUint;

use crate::addr::PeerAddr;

pub const MAX_LOCATOR: usize = 64;
pub const MAX_HEADERS: usize = 2000;
pub const MAX_PEERS: usize = 1000;
/// Byte budget of one `BlockTxs` reply.
pub const MAX_TXS_BYTES: usize = 12 << 20;
pub const MAX_TXS_PER_REPLY: usize = 64;
pub const MAX_USER_AGENT: usize = 64;
pub const MAX_INV: usize = 256;
pub const MAX_GET_TXS: usize = 16;
/// Compact blocks per `CompactBlocks` reply; replies also stop at `MAX_TXS_BYTES`.
pub const MAX_COMPACT_PER_REPLY: usize = 64;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Status {
    pub height: u64,
    pub tip: Hash48,
    pub total_work: BigUint,
    /// Sender's listen address, if any.
    pub listen: Option<PeerAddr>,
    pub user_agent: String,
    /// Main-chain blocks below this are served compact only (the window base);
    /// 0 while the chain is shorter than the window.
    pub pruned_below: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Message {
    Status(Status),
    Ping(u64),
    Pong(u64),
    GetHeaders {
        locator: Vec<Hash48>,
        max: u16,
    },
    Headers(Vec<Header>),
    GetBlockHead(Hash48),
    /// Header, coinbase and other txids; the receiver fills most from its pool.
    BlockHead {
        header: Header,
        coinbase: Box<Coinbase>,
        txids: Vec<Hash48>,
    },
    /// Txs at strictly increasing block indexes.
    GetBlockTxs {
        hash: Hash48,
        indexes: Vec<u32>,
    },
    /// Non-empty prefix of the requested txs, in request order.
    BlockTxs {
        hash: Hash48,
        txs: Vec<Transaction>,
    },
    NotFound(Hash48),
    NewBlock(Header),
    /// Dandelion++ stem hop: full tx to exactly one relay.
    TxStem(Transaction),
    /// Fluff-phase announcement; peers fetch unknown ids with `GetTxs`.
    InvTx(Vec<Hash48>),
    GetTxs(Vec<Hash48>),
    Txs(Vec<Transaction>),
    GetPeers,
    Peers(Vec<PeerAddr>),
    /// Main-chain blocks `from..from + count` without proofs.
    GetCompactBlocks {
        from: u64,
        count: u16,
    },
    /// Prefix of the requested range; empty if the sender has none of it.
    CompactBlocks(Vec<CompactBlock>),
    /// Fraud proof against a block with an invalid spend proof.
    InvalidBlockEvidence(Box<InvalidBlockEvidence>),
    /// Don't send us transactions paying less than this per KiB (BIP 133).
    FeeFilter(u64),
    /// Aggregated mempool transaction subtree proof (`TxAggProof`).
    AggSubtreeProof {
        tx_merkle_root: Hash48,
        total_fee: u64,
        tx_ids: Vec<Hash48>,
        proof_bytes: Vec<u8>,
    },
    /// Request verified `ChainProof` steps starting from `height`.
    GetChainProof {
        height: u64,
    },
    /// Verified `ChainProof` (~600 KB per step, chunked within frame limits).
    ChainProof {
        height: u64,
        tip_hash: Hash48,
        proof_bytes: Vec<u8>,
    },
}

impl Message {
    pub fn kind(&self) -> &'static str {
        match self {
            Self::Status(_) => "status",
            Self::Ping(_) => "ping",
            Self::Pong(_) => "pong",
            Self::GetHeaders { .. } => "get_headers",
            Self::Headers(_) => "headers",
            Self::GetBlockHead(_) => "get_block_head",
            Self::BlockHead { .. } => "block_head",
            Self::GetBlockTxs { .. } => "get_block_txs",
            Self::BlockTxs { .. } => "block_txs",
            Self::NotFound(_) => "not_found",
            Self::NewBlock(_) => "new_block",
            Self::TxStem(_) => "tx_stem",
            Self::InvTx(_) => "inv_tx",
            Self::GetTxs(_) => "get_txs",
            Self::Txs(_) => "txs",
            Self::GetPeers => "get_peers",
            Self::Peers(_) => "peers",
            Self::GetCompactBlocks { .. } => "get_compact_blocks",
            Self::CompactBlocks(_) => "compact_blocks",
            Self::InvalidBlockEvidence(_) => "invalid_block_evidence",
            Self::FeeFilter(_) => "fee_filter",
            Self::AggSubtreeProof { .. } => "agg_subtree_proof",
            Self::GetChainProof { .. } => "get_chain_proof",
            Self::ChainProof { .. } => "chain_proof",
        }
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut o = Vec::new();
        match self {
            Self::Status(s) => {
                o.push(1);
                o.extend_from_slice(&s.height.to_le_bytes());
                o.extend_from_slice(&s.tip);
                put_biguint(&mut o, &s.total_work);
                match &s.listen {
                    Some(a) => {
                        o.push(1);
                        a.encode_into(&mut o);
                    }
                    None => o.push(0),
                }
                let ua = &s.user_agent.as_bytes()[..s.user_agent.len().min(MAX_USER_AGENT)];
                o.push(ua.len() as u8);
                o.extend_from_slice(ua);
                o.extend_from_slice(&s.pruned_below.to_le_bytes());
            }
            Self::Ping(n) => {
                o.push(2);
                o.extend_from_slice(&n.to_le_bytes());
            }
            Self::Pong(n) => {
                o.push(3);
                o.extend_from_slice(&n.to_le_bytes());
            }
            Self::GetHeaders { locator, max } => {
                o.push(4);
                o.push(locator.len() as u8);
                locator.iter().for_each(|h| o.extend_from_slice(h));
                o.extend_from_slice(&max.to_le_bytes());
            }
            Self::Headers(hs) => {
                o.push(5);
                o.extend_from_slice(&(hs.len() as u16).to_le_bytes());
                hs.iter().for_each(|h| o.extend_from_slice(&h.encode()));
            }
            Self::GetBlockHead(h) => {
                o.push(6);
                o.extend_from_slice(h);
            }
            Self::BlockHead {
                header,
                coinbase,
                txids,
            } => {
                o.push(7);
                o.extend_from_slice(&header.encode());
                o.extend_from_slice(&coinbase.encode());
                o.extend_from_slice(&(txids.len() as u32).to_le_bytes());
                txids.iter().for_each(|t| o.extend_from_slice(t));
            }
            Self::GetBlockTxs { hash, indexes } => {
                o.push(8);
                o.extend_from_slice(hash);
                o.push(indexes.len() as u8);
                indexes
                    .iter()
                    .for_each(|i| o.extend_from_slice(&i.to_le_bytes()));
            }
            Self::BlockTxs { hash, txs } => {
                o.push(9);
                o.extend_from_slice(hash);
                o.push(txs.len() as u8);
                txs.iter().for_each(|t| o.extend_from_slice(&t.encode()));
            }
            Self::NotFound(h) => {
                o.push(10);
                o.extend_from_slice(h);
            }
            Self::NewBlock(h) => {
                o.push(11);
                o.extend_from_slice(&h.encode());
            }
            Self::TxStem(t) => {
                o.push(12);
                o.extend_from_slice(&t.encode());
            }
            Self::InvTx(ids) | Self::GetTxs(ids) => {
                o.push(if matches!(self, Self::InvTx(_)) {
                    13
                } else {
                    16
                });
                o.extend_from_slice(&(ids.len() as u16).to_le_bytes());
                ids.iter().for_each(|h| o.extend_from_slice(h));
            }
            Self::Txs(txs) => {
                o.push(17);
                o.push(txs.len() as u8);
                txs.iter().for_each(|t| o.extend_from_slice(&t.encode()));
            }
            Self::GetPeers => o.push(14),
            Self::Peers(ps) => {
                o.push(15);
                o.extend_from_slice(&(ps.len() as u16).to_le_bytes());
                ps.iter().for_each(|p| p.encode_into(&mut o));
            }
            Self::GetCompactBlocks { from, count } => {
                o.push(18);
                o.extend_from_slice(&from.to_le_bytes());
                o.extend_from_slice(&count.to_le_bytes());
            }
            Self::CompactBlocks(bs) => {
                o.push(19);
                o.push(bs.len() as u8);
                bs.iter().for_each(|b| o.extend_from_slice(&b.encode()));
            }
            Self::InvalidBlockEvidence(e) => {
                o.push(20);
                o.extend_from_slice(&e.encode());
            }
            Self::FeeFilter(rate) => {
                o.push(21);
                o.extend_from_slice(&rate.to_le_bytes());
            }
            Self::AggSubtreeProof {
                tx_merkle_root,
                total_fee,
                tx_ids,
                proof_bytes,
            } => {
                o.push(23);
                o.extend_from_slice(tx_merkle_root);
                o.extend_from_slice(&total_fee.to_le_bytes());
                o.push(tx_ids.len() as u8);
                tx_ids.iter().for_each(|id| o.extend_from_slice(id));
                o.extend_from_slice(&(proof_bytes.len() as u32).to_le_bytes());
                o.extend_from_slice(proof_bytes);
            }
            Self::GetChainProof { height } => {
                o.push(24);
                o.extend_from_slice(&height.to_le_bytes());
            }
            Self::ChainProof {
                height,
                tip_hash,
                proof_bytes,
            } => {
                o.push(25);
                o.extend_from_slice(&height.to_le_bytes());
                o.extend_from_slice(tip_hash);
                o.extend_from_slice(&(proof_bytes.len() as u32).to_le_bytes());
                o.extend_from_slice(proof_bytes);
            }
        }
        o
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, CodecError> {
        let mut r = Reader::new(bytes);
        let m = match r.u8()? {
            1 => {
                let height = r.u64()?;
                let tip = r.array()?;
                let total_work = r.biguint(MAX_TOTAL_WORK_BYTES, "total_work")?;
                let listen = match r.u8()? {
                    0 => None,
                    1 => Some(PeerAddr::decode_from(&mut r)?),
                    _ => return Err(CodecError::Invalid("listen flag")),
                };
                let n = r.u8()? as usize;
                if n > MAX_USER_AGENT {
                    return Err(CodecError::TooLong("user agent"));
                }
                let ua = std::str::from_utf8(r.take(n)?)
                    .map_err(|_| CodecError::Invalid("user agent"))?;
                if ua.chars().any(char::is_control) {
                    return Err(CodecError::Invalid("user agent"));
                }
                Self::Status(Status {
                    height,
                    tip,
                    total_work,
                    listen,
                    user_agent: ua.to_string(),
                    pruned_below: r.u64()?,
                })
            }
            2 => Self::Ping(r.u64()?),
            3 => Self::Pong(r.u64()?),
            4 => {
                let n = r.u8()? as usize;
                if n > MAX_LOCATOR {
                    return Err(CodecError::TooLong("locator"));
                }
                let locator = (0..n).map(|_| r.array()).collect::<Result<_, _>>()?;
                let max = r.u16()?;
                Self::GetHeaders { locator, max }
            }
            5 => {
                let n = r.u16()? as usize;
                if n > MAX_HEADERS {
                    return Err(CodecError::TooLong("headers"));
                }
                Self::Headers(
                    (0..n)
                        .map(|_| Header::decode_from(&mut r))
                        .collect::<Result<_, _>>()?,
                )
            }
            6 => Self::GetBlockHead(r.array()?),
            7 => {
                let header = Header::decode_from(&mut r)?;
                let coinbase = Box::new(Coinbase::decode_from(&mut r)?);
                let n = r.u32()? as usize;
                if n > MAX_BLOCK_TXS {
                    return Err(CodecError::TooLong("txids"));
                }
                let txids = (0..n).map(|_| r.array()).collect::<Result<_, _>>()?;
                Self::BlockHead {
                    header,
                    coinbase,
                    txids,
                }
            }
            8 => {
                let hash = r.array()?;
                let n = r.u8()? as usize;
                if n == 0 {
                    return Err(CodecError::Invalid("no indexes"));
                }
                if n > MAX_TXS_PER_REPLY {
                    return Err(CodecError::TooLong("indexes"));
                }
                let indexes: Vec<u32> = (0..n).map(|_| r.u32()).collect::<Result<_, _>>()?;
                if indexes.windows(2).any(|w| w[0] >= w[1]) {
                    return Err(CodecError::Invalid("indexes not increasing"));
                }
                Self::GetBlockTxs { hash, indexes }
            }
            9 => {
                let hash = r.array()?;
                let n = r.u8()? as usize;
                if n > MAX_TXS_PER_REPLY {
                    return Err(CodecError::TooLong("txs"));
                }
                let txs = (0..n)
                    .map(|_| Transaction::decode_from(&mut r))
                    .collect::<Result<_, _>>()?;
                Self::BlockTxs { hash, txs }
            }
            10 => Self::NotFound(r.array()?),
            11 => Self::NewBlock(Header::decode_from(&mut r)?),
            12 => Self::TxStem(Transaction::decode_from(&mut r)?),
            t @ (13 | 16) => {
                let n = r.u16()? as usize;
                let max = if t == 13 { MAX_INV } else { MAX_GET_TXS };
                if n > max {
                    return Err(CodecError::TooLong("txids"));
                }
                let ids = (0..n).map(|_| r.array()).collect::<Result<_, _>>()?;
                if t == 13 {
                    Self::InvTx(ids)
                } else {
                    Self::GetTxs(ids)
                }
            }
            17 => {
                let n = r.u8()? as usize;
                if n > MAX_GET_TXS {
                    return Err(CodecError::TooLong("txs"));
                }
                Self::Txs(
                    (0..n)
                        .map(|_| Transaction::decode_from(&mut r))
                        .collect::<Result<_, _>>()?,
                )
            }
            14 => Self::GetPeers,
            15 => {
                let n = r.u16()? as usize;
                if n > MAX_PEERS {
                    return Err(CodecError::TooLong("peers"));
                }
                Self::Peers(
                    (0..n)
                        .map(|_| PeerAddr::decode_from(&mut r))
                        .collect::<Result<_, _>>()?,
                )
            }
            18 => {
                let from = r.u64()?;
                let count = r.u16()?;
                if count == 0 || usize::from(count) > MAX_COMPACT_PER_REPLY {
                    return Err(CodecError::Invalid("compact block count"));
                }
                Self::GetCompactBlocks { from, count }
            }
            19 => {
                let n = r.u8()? as usize;
                if n > MAX_COMPACT_PER_REPLY {
                    return Err(CodecError::TooLong("compact blocks"));
                }
                Self::CompactBlocks(
                    (0..n)
                        .map(|_| CompactBlock::decode_from(&mut r))
                        .collect::<Result<_, _>>()?,
                )
            }
            20 => Self::InvalidBlockEvidence(Box::new(InvalidBlockEvidence::decode_from(&mut r)?)),
            21 => Self::FeeFilter(r.u64()?),
            // 22 was the treasury claim request of protocol 8; don't reuse it.
            23 => {
                let tx_merkle_root = r.array()?;
                let total_fee = r.u64()?;
                let n = r.u8()? as usize;
                if n == 0 || n > MAX_BLOCK_TXS {
                    return Err(CodecError::Invalid("agg subtree tx count"));
                }
                let tx_ids = (0..n).map(|_| r.array()).collect::<Result<_, _>>()?;
                let proof_len = r.u32()? as usize;
                if proof_len == 0 || proof_len > MAX_TXS_BYTES {
                    return Err(CodecError::TooLong("agg subtree proof"));
                }
                let proof_bytes = r.take(proof_len)?.to_vec();
                Self::AggSubtreeProof {
                    tx_merkle_root,
                    total_fee,
                    tx_ids,
                    proof_bytes,
                }
            }
            24 => Self::GetChainProof { height: r.u64()? },
            25 => {
                let height = r.u64()?;
                let tip_hash = r.array()?;
                let proof_len = r.u32()? as usize;
                if proof_len == 0 || proof_len > MAX_TXS_BYTES {
                    return Err(CodecError::TooLong("chain proof"));
                }
                let proof_bytes = r.take(proof_len)?.to_vec();
                Self::ChainProof {
                    height,
                    tip_hash,
                    proof_bytes,
                }
            }
            _ => return Err(CodecError::Invalid("message type")),
        };
        r.finish()?;
        Ok(m)
    }
}

#[cfg(test)]
mod tests {
    use std::net::SocketAddr;

    use super::*;

    fn header() -> Header {
        Header {
            version: mozaga_primitives::constants::HEADER_VERSION,
            height: 3,
            parent: [1; 48],
            timestamp: 4,
            difficulty: 5u32.into(),
            total_work: 6u32.into(),
            tx_root: [2; 48],
            commitment_root: [3; 48],
            nullifier_root: [4; 48],
            block_weight: 7,
            nonce: 8,
        }
    }

    fn coinbase() -> Coinbase {
        use mozaga_primitives::NoteKem;
        use mozaga_primitives::constants::{MCE_CT_BYTES, MLKEM_CT_BYTES, NOTE_AEAD_BYTES};
        Coinbase {
            height: 3,
            amount: 50,
            kem: NoteKem {
                view_tag: 1,
                mlkem_ct: vec![0; MLKEM_CT_BYTES],
                mce_ct: vec![0; MCE_CT_BYTES],
            },
            output: mozaga_primitives::Output {
                cm: [8; 48],
                aead: vec![0; NOTE_AEAD_BYTES],
            },
            inner: [6; 48],
            treasury_claim: 9,
        }
    }

    #[test]
    fn round_trips() {
        let msgs = vec![
            Message::Status(Status {
                height: 1,
                tip: [9; 48],
                total_work: BigUint::from(1u64 << 40),
                listen: Some(PeerAddr::Ip(SocketAddr::from(([1, 2, 3, 4], 5)))),
                user_agent: "mozaga/0.2".into(),
                pruned_below: 12_345,
            }),
            Message::Ping(7),
            Message::GetHeaders {
                locator: vec![[1; 48], [2; 48]],
                max: 2000,
            },
            Message::Headers(vec![header(), header()]),
            Message::BlockHead {
                header: header(),
                coinbase: Box::new(coinbase()),
                txids: vec![[6; 48], [7; 48]],
            },
            Message::GetBlockTxs {
                hash: [5; 48],
                indexes: vec![0, 3, 4095],
            },
            Message::BlockTxs {
                hash: [5; 48],
                txs: vec![],
            },
            Message::NewBlock(header()),
            Message::GetPeers,
            Message::Peers(vec![PeerAddr::Ip(SocketAddr::from(([8, 8, 8, 8], 1)))]),
            Message::NotFound([0; 48]),
            Message::InvTx(vec![[1; 48]; 3]),
            Message::GetTxs(vec![[2; 48]]),
            Message::Txs(vec![]),
            Message::GetCompactBlocks { from: 7, count: 64 },
            Message::CompactBlocks(vec![CompactBlock {
                header: header(),
                coinbase: coinbase(),
                txs: vec![],
            }]),
            Message::FeeFilter(4_000),
            Message::AggSubtreeProof {
                tx_merkle_root: [3; 48],
                total_fee: 42_000,
                tx_ids: vec![[4; 48], [5; 48]],
                proof_bytes: vec![0xAB; 64],
            },
            Message::GetChainProof { height: 7 },
            Message::ChainProof {
                height: 8,
                tip_hash: [6; 48],
                proof_bytes: vec![0xCD; 64],
            },
        ];
        assert!(Message::decode(&[22]).is_err(), "retired message type");
        for m in msgs {
            assert_eq!(
                Message::decode(&m.encode()).as_ref(),
                Ok(&m),
                "{}",
                m.kind()
            );
            let mut trailing = m.encode();
            trailing.push(0);
            assert!(Message::decode(&trailing).is_err());
        }
    }

    #[test]
    fn rejects_oversized_lists() {
        let mut get = vec![18u8];
        get.extend_from_slice(&0u64.to_le_bytes());
        get.extend_from_slice(&((MAX_COMPACT_PER_REPLY + 1) as u16).to_le_bytes());
        assert_eq!(
            Message::decode(&get),
            Err(CodecError::Invalid("compact block count"))
        );
        assert_eq!(
            Message::decode(&[19, (MAX_COMPACT_PER_REPLY + 1) as u8]),
            Err(CodecError::TooLong("compact blocks"))
        );
        let mut b = vec![4u8, (MAX_LOCATOR + 1) as u8];
        b.extend(std::iter::repeat_n(0u8, 48 * (MAX_LOCATOR + 1) + 2));
        assert_eq!(Message::decode(&b), Err(CodecError::TooLong("locator")));
        assert!(Message::decode(&[5, 0xff, 0xff]).is_err());
        assert!(Message::decode(&[99]).is_err());
        assert!(Message::decode(&[]).is_err());
    }

    fn get_block_txs(indexes: &[u32]) -> Vec<u8> {
        let mut b = vec![8u8];
        b.extend_from_slice(&[5; 48]);
        b.push(indexes.len() as u8);
        indexes
            .iter()
            .for_each(|i| b.extend_from_slice(&i.to_le_bytes()));
        b
    }

    #[test]
    fn rejects_bad_tx_requests() {
        assert!(Message::decode(&get_block_txs(&[1, 2, 9])).is_ok());
        assert_eq!(
            Message::decode(&get_block_txs(&[])),
            Err(CodecError::Invalid("no indexes"))
        );
        assert_eq!(
            Message::decode(&get_block_txs(&[2, 2])),
            Err(CodecError::Invalid("indexes not increasing"))
        );
        assert_eq!(
            Message::decode(&get_block_txs(&[3, 1])),
            Err(CodecError::Invalid("indexes not increasing"))
        );
        let many: Vec<u32> = (0..=MAX_TXS_PER_REPLY as u32).collect();
        assert_eq!(
            Message::decode(&get_block_txs(&many)),
            Err(CodecError::TooLong("indexes"))
        );

        let mut head = Message::BlockHead {
            header: header(),
            coinbase: Box::new(coinbase()),
            txids: vec![],
        }
        .encode();
        let n = head.len();
        head[n - 4..].copy_from_slice(&(MAX_BLOCK_TXS as u32 + 1).to_le_bytes());
        assert_eq!(Message::decode(&head), Err(CodecError::TooLong("txids")));
    }
}
