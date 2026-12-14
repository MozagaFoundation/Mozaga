use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use mozaga_crypto::sig::IdentitySecretKey;
use mozaga_primitives::constants::{MCE_CT_BYTES, MLKEM_CT_BYTES, NOTE_AEAD_BYTES};
use mozaga_primitives::{
    Block, Coinbase, CompactBlock, Hash48, Header, InvalidBlockEvidence, NoteKem, Output,
    Transaction, merkle_root,
};
use num_bigint::BigUint;
use parking_lot::Mutex;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::mpsc;

use crate::frame::{SecureReader, SecureWriter};
use crate::handshake::{initiate, respond};
use crate::*;

fn ident(seed: u8) -> LocalIdentity {
    LocalIdentity::new(IdentitySecretKey::from_seed(&[seed; 32]))
}

const NET: NetworkId = NetworkId {
    chain_id: 7,
    genesis: [9; 48],
};

#[tokio::test]
async fn handshake_round_trip() {
    let (a, b) = tokio::io::duplex(1 << 20);
    let (ia, ib) = (ident(1), ident(2));
    let (ra, rb) = tokio::join!(initiate(a, &ia, NET), respond(b, &ib, NET));
    let (mut sa, mut sb) = (ra.unwrap(), rb.unwrap());
    assert_eq!(sa.peer, ib.id());
    assert_eq!(sb.peer, ia.id());
    assert_eq!(sa.session_id, sb.session_id);
    assert_eq!(&sa.peer_key, ib.public());
    sa.writer.send(b"hello").await.unwrap();
    sb.writer.send(b"world").await.unwrap();
    assert_eq!(sb.reader.recv().await.unwrap(), b"hello");
    assert_eq!(sa.reader.recv().await.unwrap(), b"world");
}

#[tokio::test]
async fn handshake_rejects_wrong_network_and_self() {
    let (a, b) = tokio::io::duplex(1 << 20);
    let other = NetworkId { chain_id: 8, ..NET };
    let (i1, i2) = (ident(1), ident(2));
    let (ra, rb) = tokio::join!(initiate(a, &i1, NET), respond(b, &i2, other));
    assert!(matches!(rb, Err(P2pError::WrongNetwork)));
    assert!(ra.is_err());

    let (a, b) = tokio::io::duplex(1 << 20);
    let me = ident(3);
    let (ra, rb) = tokio::join!(initiate(a, &me, NET), respond(b, &me, NET));
    assert!(matches!(ra, Err(P2pError::SelfConnection)));
    assert!(rb.is_err());
}

/// A relay flips one byte of the responder's hello; both sides must fail.
#[tokio::test]
async fn handshake_detects_tampering() {
    for offset in [20usize, 4 + 2 + 32 + 100, 4 + 2 + 32 + MLKEM_CT_BYTES + 500] {
        let (a, a_mid) = tokio::io::duplex(1 << 20);
        let (b_mid, b) = tokio::io::duplex(1 << 20);
        let (mut am_r, mut am_w) = tokio::io::split(a_mid);
        let (mut bm_r, mut bm_w) = tokio::io::split(b_mid);
        let up = tokio::spawn(async move { tokio::io::copy(&mut am_r, &mut bm_w).await });
        let down = tokio::spawn(async move {
            let mut seen = 0usize;
            let mut buf = vec![0u8; 8192];
            loop {
                let n = match bm_r.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => n,
                };
                let at = offset + 4;
                if (seen..seen + n).contains(&at) {
                    buf[at - seen] ^= 0x01;
                }
                seen += n;
                if am_w.write_all(&buf[..n]).await.is_err() {
                    break;
                }
            }
        });
        let (i1, i2) = (ident(1), ident(2));
        let limit = Duration::from_secs(4);
        let (ra, rb) = tokio::join!(
            tokio::time::timeout(limit, initiate(a, &i1, NET)),
            tokio::time::timeout(limit, respond(b, &i2, NET))
        );
        assert!(
            !matches!(ra, Ok(Ok(_))),
            "initiator accepted a tampered handshake (offset {offset})"
        );
        assert!(
            !matches!(rb, Ok(Ok(_))),
            "responder completed a tampered handshake (offset {offset})"
        );
        up.abort();
        down.abort();
    }
}

#[tokio::test]
async fn frames_reject_tamper_replay_and_oversize() {
    let key = zeroize::Zeroizing::new([5u8; 32]);
    let mut w = SecureWriter::new(Vec::new(), key.clone());
    w.send(b"one").await.unwrap();
    w.send(b"two").await.unwrap();
    assert!(w.send(&vec![0u8; frame::MAX_FRAME + 1]).await.is_err());
    let bytes = format!("{w:?}");
    assert!(bytes.contains("counter: 2"));
    let wire = {
        let mut v = Vec::new();
        let mut w2 = SecureWriter::new(&mut v, key.clone());
        w2.send(b"one").await.unwrap();
        w2.send(b"two").await.unwrap();
        v
    };
    let mut r = SecureReader::new(&wire[..], key.clone());
    assert_eq!(r.recv().await.unwrap(), b"one");
    assert_eq!(r.recv().await.unwrap(), b"two");

    let mut flipped = wire.clone();
    flipped[6] ^= 1;
    assert!(
        SecureReader::new(&flipped[..], key.clone())
            .recv()
            .await
            .is_err()
    );

    let first_len = 4 + u32::from_be_bytes([wire[0], wire[1], wire[2], wire[3]]) as usize;
    let mut replay = wire[..first_len].to_vec();
    replay.extend_from_slice(&wire[..first_len]);
    let mut r = SecureReader::new(&replay[..], key.clone());
    assert!(r.recv().await.is_ok());
    assert!(r.recv().await.is_err(), "replayed frame accepted");

    let huge = ((frame::MAX_FRAME + 100) as u32).to_be_bytes();
    assert!(SecureReader::new(&huge[..], key).recv().await.is_err());
}

#[tokio::test]
async fn socks5_connect_with_isolation() {
    let proxy = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = proxy.local_addr().unwrap();
    let onion = PeerAddr::Onion(format!("{}.onion", "b".repeat(56)), 18080);
    let expect_host = match &onion {
        PeerAddr::Onion(h, _) => h.clone(),
        _ => unreachable!(),
    };
    let server = tokio::spawn(async move {
        let (mut s, _) = proxy.accept().await.unwrap();
        let mut g = [0u8; 4];
        s.read_exact(&mut g).await.unwrap();
        assert_eq!(g, [5, 2, 0, 2]);
        s.write_all(&[5, 2]).await.unwrap();
        let mut v = [0u8; 2];
        s.read_exact(&mut v).await.unwrap();
        let mut user = vec![0u8; v[1] as usize];
        s.read_exact(&mut user).await.unwrap();
        let plen = s.read_u8().await.unwrap();
        let mut pass = vec![0u8; plen as usize];
        s.read_exact(&mut pass).await.unwrap();
        assert_eq!(user.len(), 32);
        s.write_all(&[1, 0]).await.unwrap();
        let mut head = [0u8; 5];
        s.read_exact(&mut head).await.unwrap();
        assert_eq!(&head[..4], &[5, 1, 0, 3]);
        let mut host = vec![0u8; head[4] as usize];
        s.read_exact(&mut host).await.unwrap();
        assert_eq!(String::from_utf8(host).unwrap(), expect_host);
        assert_eq!(s.read_u16().await.unwrap(), 18080);
        s.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).await.unwrap();
        let mut ping = [0u8; 4];
        s.read_exact(&mut ping).await.unwrap();
        s.write_all(&ping).await.unwrap();
    });
    let mut s = socks::connect(proxy_addr, &onion, true).await.unwrap();
    s.write_all(b"ping").await.unwrap();
    let mut back = [0u8; 4];
    s.read_exact(&mut back).await.unwrap();
    assert_eq!(&back, b"ping");
    server.await.unwrap();
}

// Two-node tests over real TCP with an in-memory chain.

fn output(tag: u8) -> Output {
    Output {
        cm: [tag; 48],
        aead: vec![0; NOTE_AEAD_BYTES],
    }
}

fn kem(tag: u8) -> NoteKem {
    NoteKem {
        view_tag: tag,
        mlkem_ct: vec![0; MLKEM_CT_BYTES],
        mce_ct: vec![0; MCE_CT_BYTES],
    }
}

fn tx(tag: u32) -> Transaction {
    let mut nf = [0u8; 24];
    nf[..4].copy_from_slice(&tag.to_le_bytes());
    Transaction {
        anchor: [0; 48],
        nullifiers: vec![nf],
        kem: kem(1),
        outputs: vec![output(1)],
        fee: 1,
        proof: vec![7; 64],
    }
}

fn make_block(parent: &Header, txs: Vec<Transaction>, nonce: u64) -> Block {
    let coinbase = Coinbase {
        height: parent.height + 1,
        amount: 1,
        kem: kem(2),
        output: output(2),
        inner: [1; 48],
        treasury_claim: 0,
    };
    let mut header = Header {
        version: mozaga_primitives::constants::HEADER_VERSION,
        height: parent.height + 1,
        parent: parent.hash(),
        timestamp: parent.timestamp + 60,
        difficulty: BigUint::from(1u8),
        total_work: &parent.total_work + 1u8,
        tx_root: [0; 48],
        commitment_root: [0; 48],
        nullifier_root: [0; 48],
        block_weight: 0,
        nonce,
    };
    let mut b = Block {
        header: header.clone(),
        coinbase,
        txs,
    };
    header.block_weight = b.weight();
    header.tx_root = merkle_root(&b.txids());
    b.header = header;
    b
}

fn genesis() -> Block {
    let zero = Header {
        version: mozaga_primitives::constants::HEADER_VERSION,
        height: 0,
        parent: [0; 48],
        timestamp: 1_700_000_000,
        difficulty: BigUint::from(1u8),
        total_work: BigUint::from(0u8),
        tx_root: [0; 48],
        commitment_root: [0; 48],
        nullifier_root: [0; 48],
        block_weight: 0,
        nonce: 0,
    };
    let mut g = make_block(&zero, vec![], 0);
    g.header.height = 0;
    g.header.parent = [0; 48];
    g.header.total_work = BigUint::from(1u8);
    g
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Lie {
    /// Block heads carry an extra txid, so they don't match `tx_root`.
    TxRoot,
    /// First served tx is swapped for another.
    WrongTx,
    /// Header requests get an empty reply.
    NoHeaders,
    /// Served headers are altered copies (same parent, another hash).
    OtherHeaders,
    /// Answers a one-header probe with an altered header (a disagreement),
    /// and any longer locator from genesis, resending what the asker has.
    Replay,
}

#[derive(Default)]
struct Inner {
    blocks: HashMap<Hash48, Block>,
    /// Every stored header, with or without a body.
    headers: HashMap<Hash48, Header>,
    /// Blocks connected without proofs; their `blocks` entry has no txs.
    compact: HashMap<Hash48, CompactBlock>,
    main: Vec<Hash48>,
    /// History window; `None` means no compact sync.
    compact_window: Option<u64>,
    checkpoint_heights: Vec<u64>,
    /// Size of every `accept_headers` call.
    header_batches: Vec<usize>,
    /// Time each `accept_headers` call takes, standing in for PoW checks.
    header_delay: Duration,
    /// Time each `status` call takes, to order peers' first statuses.
    status_delay: Duration,
    /// Time each `headers_after` call takes, to serve headers slowly.
    serve_delay: Duration,
    /// Size of every compact block batch.
    compact_batches: Vec<usize>,
    /// (tx count, height) of each `VerifyProofs` event.
    preverified: Vec<(usize, u64)>,
    evidence: Vec<InvalidBlockEvidence>,
    evidence_received: usize,
    alerts: Vec<String>,
    pool: HashMap<Hash48, Transaction>,
    /// Main-chain blocks below this aren't served (0: nothing pruned).
    pruned_below: u64,
    /// `status` reports `pruned_below`; false fakes a stale status.
    advertise_pruned: bool,
    /// Heads served by `block_head`.
    served_heads: usize,
    /// Txs served by `block_txs`.
    served_txs: usize,
    lie: Option<Lie>,
    /// Extra work claimed in `status`, to fake an overstated chain.
    claim_extra: u64,
    min_fee_per_kib: u64,
}

struct MockChain {
    net: NetworkId,
    inner: Mutex<Inner>,
}

impl MockChain {
    fn new() -> Arc<Self> {
        let g = genesis();
        let h = g.header.hash();
        let mut inner = Inner::default();
        inner.headers.insert(h, g.header.clone());
        inner.blocks.insert(h, g);
        inner.main.push(h);
        Arc::new(Self {
            net: NetworkId {
                chain_id: 99,
                genesis: h,
            },
            inner: Mutex::new(inner),
        })
    }

    fn tip(&self) -> Header {
        let i = self.inner.lock();
        i.blocks[i.main.last().unwrap()].header.clone()
    }

    fn height(&self) -> u64 {
        self.tip().height
    }

    fn accept(&self, b: Block) -> BlockVerdict {
        let mut i = self.inner.lock();
        let hash = b.header.hash();
        if i.blocks.contains_key(&hash) {
            return BlockVerdict::Known;
        }
        let Some(parent) = i.blocks.get(&b.header.parent) else {
            return BlockVerdict::Invalid;
        };
        if b.header.height != parent.header.height + 1 || b.weight() != b.header.block_weight {
            return BlockVerdict::Invalid;
        }
        let better = b.header.total_work > i.blocks[i.main.last().unwrap()].header.total_work;
        for t in &b.txs {
            i.pool.remove(&t.txid());
        }
        i.headers.insert(hash, b.header.clone());
        i.blocks.insert(hash, b);
        if !better {
            return BlockVerdict::Ignored;
        }
        let mut path = vec![hash];
        let mut cur = hash;
        while let Some(p) = i
            .blocks
            .get(&cur)
            .map(|b| b.header.parent)
            .filter(|p| i.blocks.contains_key(p))
        {
            path.push(p);
            cur = p;
        }
        path.reverse();
        i.main = path;
        BlockVerdict::Accepted
    }

    /// Connects a compact block on the tip, like `ChainDb::accept_compact_block`.
    fn accept_compact(&self, b: CompactBlock, until: &Hash48) -> BlockVerdict {
        let mut i = self.inner.lock();
        let hash = b.header.hash();
        if i.blocks.contains_key(&hash) {
            return BlockVerdict::Known;
        }
        let window = i.compact_window.expect("compact sync is off");
        let tip = *i.main.last().unwrap();
        let below = i
            .headers
            .get(until)
            .is_some_and(|u| u.height >= b.header.height + window);
        if b.header.parent != tip || !below {
            return BlockVerdict::Ignored;
        }
        if merkle_root(&b.txids()) != b.header.tx_root || b.weight() != b.header.block_weight {
            return BlockVerdict::Invalid;
        }
        let stub = Block {
            header: b.header.clone(),
            coinbase: b.coinbase.clone(),
            txs: vec![],
        };
        i.blocks.insert(hash, stub);
        i.compact.insert(hash, b);
        i.main.push(hash);
        BlockVerdict::Accepted
    }

    fn mine(&self, txs: Vec<Transaction>) -> Header {
        let b = make_block(&self.tip(), txs, 0);
        let h = b.header.clone();
        assert_eq!(self.accept(b), BlockVerdict::Accepted);
        h
    }

    /// Copy of this chain, pruned below `height`.
    fn pruned_copy(&self, height: u64, advertise: bool) -> Arc<Self> {
        let i = self.inner.lock();
        Arc::new(Self {
            net: self.net,
            inner: Mutex::new(Inner {
                blocks: i.blocks.clone(),
                headers: i.headers.clone(),
                main: i.main.clone(),
                pruned_below: height,
                advertise_pruned: advertise,
                ..Default::default()
            }),
        })
    }

    fn served_txs(&self) -> usize {
        self.inner.lock().served_txs
    }
}

impl Inner {
    /// The block, if stored and not pruned.
    fn servable(&self, hash: &Hash48) -> Option<&Block> {
        let b = self.blocks.get(hash)?;
        let on_main = self.main.get(b.header.height as usize) == Some(hash);
        let pruned = on_main && self.pruned_below > 0 && b.header.height < self.pruned_below;
        (!pruned && !self.compact.contains_key(hash)).then_some(b)
    }
}

impl ChainView for MockChain {
    fn network(&self) -> NetworkId {
        self.net
    }

    fn status(&self) -> ChainStatus {
        let delay = self.inner.lock().status_delay;
        std::thread::sleep(delay);
        let t = self.tip();
        let i = self.inner.lock();
        ChainStatus {
            height: t.height,
            tip: t.hash(),
            total_work: t.total_work + i.claim_extra,
            pruned_below: if i.advertise_pruned {
                i.pruned_below
            } else {
                0
            },
        }
    }

    fn locator(&self) -> Vec<Hash48> {
        let i = self.inner.lock();
        let mut out = Vec::new();
        let mut step = 1usize;
        let mut idx = i.main.len() as i64 - 1;
        while idx >= 0 && out.len() < 63 {
            out.push(i.main[idx as usize]);
            if out.len() >= 10 {
                step *= 2;
            }
            idx -= step as i64;
        }
        if out.last() != i.main.first() {
            out.push(i.main[0]);
        }
        out
    }

    fn headers_after(&self, locator: &[Hash48], max: usize) -> Vec<Header> {
        let delay = self.inner.lock().serve_delay;
        std::thread::sleep(delay);
        let i = self.inner.lock();
        let start = if i.lie == Some(Lie::Replay) && locator.len() > 1 {
            Some(0)
        } else {
            locator
                .iter()
                .find_map(|h| i.main.iter().position(|m| m == h))
        };
        let Some(start) = start else {
            return vec![];
        };
        let headers = i.main[start + 1..]
            .iter()
            .take(max)
            .map(|h| i.blocks[h].header.clone());
        let alter = i.lie == Some(Lie::OtherHeaders) || (i.lie == Some(Lie::Replay) && max == 1);
        match i.lie {
            Some(Lie::NoHeaders) => vec![],
            _ if alter => headers
                .map(|mut h| {
                    h.nonce ^= 1;
                    h
                })
                .collect(),
            _ => headers.collect(),
        }
    }

    fn block_head(&self, hash: &Hash48) -> Option<BlockHead> {
        let mut i = self.inner.lock();
        let b = i.servable(hash)?;
        let mut txids: Vec<Hash48> = b.txs.iter().map(Transaction::txid).collect();
        if i.lie == Some(Lie::TxRoot) {
            txids.push([0xee; 48]);
        }
        let head = BlockHead {
            header: b.header.clone(),
            coinbase: b.coinbase.clone(),
            txids,
        };
        i.served_heads += 1;
        Some(head)
    }

    fn block_txs(
        &self,
        hash: &Hash48,
        indexes: &[u32],
        max_bytes: usize,
    ) -> Option<Vec<Transaction>> {
        let mut i = self.inner.lock();
        let b = i.servable(hash)?;
        let mut bytes = 0;
        let mut out = Vec::new();
        for &ix in indexes {
            let t = b.txs.get(ix as usize)?;
            bytes += t.weight() as usize;
            if bytes > max_bytes && !out.is_empty() {
                break;
            }
            out.push(t.clone());
        }
        if i.lie == Some(Lie::WrongTx) {
            out[0] = tx(999_999);
        }
        i.served_txs += out.len();
        Some(out)
    }

    fn has_block(&self, hash: &Hash48) -> bool {
        self.inner.lock().blocks.contains_key(hash)
    }

    fn has_header(&self, hash: &Hash48) -> bool {
        self.inner.lock().headers.contains_key(hash)
    }

    fn header(&self, hash: &Hash48) -> Option<Header> {
        self.inner.lock().headers.get(hash).cloned()
    }

    fn accept_headers(&self, headers: &[Header]) -> Result<usize, HeaderRefusal> {
        let invalid = |e: &str| HeaderRefusal::Invalid(e.into());
        let delay = {
            let mut i = self.inner.lock();
            i.header_batches.push(headers.len());
            i.header_delay
        };
        std::thread::sleep(delay);
        let new: Vec<&Header> = headers
            .iter()
            .filter(|h| !self.has_header(&h.hash()))
            .collect();
        let mut added = HashMap::new();
        for h in &new {
            let i = self.inner.lock();
            let p = added
                .get(&h.parent)
                .or_else(|| i.headers.get(&h.parent))
                .ok_or_else(|| invalid("unknown parent"))?;
            if h.height != p.height + 1 || h.total_work != &p.total_work + 1u8 {
                return Err(invalid("bad context"));
            }
            if h.nonce == u64::MAX {
                return Err(invalid("bad proof of work"));
            }
            drop(i);
            added.insert(h.hash(), (*h).clone());
        }
        self.inner.lock().headers.extend(added);
        Ok(headers.len())
    }

    fn compact_blocks(&self, from: u64, count: usize, _max_bytes: usize) -> Vec<CompactBlock> {
        let i = self.inner.lock();
        i.main
            .iter()
            .skip(from as usize)
            .take(count)
            .map(|h| {
                i.compact
                    .get(h)
                    .cloned()
                    .unwrap_or_else(|| CompactBlock::from_block(&i.blocks[h]))
            })
            .collect()
    }

    fn evidence(&self) -> Vec<InvalidBlockEvidence> {
        self.inner.lock().evidence.clone()
    }

    fn sync_policy(&self) -> SyncPolicy {
        let i = self.inner.lock();
        SyncPolicy {
            history_window: i.compact_window.unwrap_or(u64::MAX),
            min_chain_work: BigUint::from(0u8),
            checkpoint_heights: i.checkpoint_heights.clone(),
        }
    }

    fn precheck_header(&self, header: &Header) -> Result<(), HeaderRefusal> {
        let invalid = |e: &str| HeaderRefusal::Invalid(e.into());
        let i = self.inner.lock();
        let p = i
            .headers
            .get(&header.parent)
            .ok_or_else(|| invalid("unknown parent"))?;
        if header.height != p.height + 1 || header.total_work != &p.total_work + 1u8 {
            return Err(invalid("bad context"));
        }
        if header.nonce == u64::MAX {
            return Err(invalid("bad proof of work"));
        }
        Ok(())
    }

    fn has_tx(&self, txid: &Hash48) -> bool {
        self.inner.lock().pool.contains_key(txid)
    }

    fn mempool_tx(&self, txid: &Hash48) -> Option<Transaction> {
        self.inner.lock().pool.get(txid).cloned()
    }

    fn min_fee_per_kib(&self) -> u64 {
        self.inner.lock().min_fee_per_kib
    }
}

/// Minimal node event loop.
fn drive(chain: Arc<MockChain>, net: NetHandle, mut rx: mpsc::Receiver<NetEvent>) {
    tokio::spawn(async move {
        while let Some(ev) = rx.recv().await {
            match ev {
                NetEvent::Block { block, verdict, .. } => {
                    let header = block.header.clone();
                    let v = chain.accept(*block);
                    if v == BlockVerdict::Accepted {
                        net.announce_block(&header);
                    }
                    let _ = verdict.send(v);
                }
                NetEvent::Tx { peer, tx, stem } => {
                    let id = tx.txid();
                    if stem && net.relay_stem((*tx).clone(), Some(peer)) == StemOutcome::Stemmed {
                        continue;
                    }
                    let rate = tx.fee_per_kib();
                    chain.inner.lock().pool.insert(id, *tx);
                    net.broadcast_tx(id, rate, if stem { None } else { Some(peer) });
                }
                NetEvent::EmbargoExpired(tx) => {
                    let id = tx.txid();
                    let rate = tx.fee_per_kib();
                    chain.inner.lock().pool.insert(id, *tx);
                    net.broadcast_tx(id, rate, None);
                }
                NetEvent::CompactBlocks {
                    blocks,
                    until,
                    verdict,
                    ..
                } => {
                    chain.inner.lock().compact_batches.push(blocks.len());
                    let mut reply = (0, BlockVerdict::Accepted);
                    for b in blocks {
                        match chain.accept_compact(b, &until) {
                            BlockVerdict::Accepted | BlockVerdict::Known => reply.0 += 1,
                            v => {
                                reply.1 = v;
                                break;
                            }
                        }
                    }
                    let _ = verdict.send(reply);
                }
                NetEvent::VerifyProofs { txs, done } => {
                    let mut i = chain.inner.lock();
                    let height = i.main.len() as u64 - 1;
                    i.preverified.push((txs.len(), height));
                    drop(i);
                    let _ = done.send(());
                }
                NetEvent::Evidence { .. } => chain.inner.lock().evidence_received += 1,
                NetEvent::Alert(a) => chain.inner.lock().alerts.push(a),
                NetEvent::PeerConnected(_)
                | NetEvent::PeerDisconnected(_)
                | NetEvent::AggSubtreeProof { .. }
                | NetEvent::ChainProof { .. } => {}
            }
        }
    });
}

fn local_cfg(fixed: Vec<SocketAddr>) -> NetConfig {
    NetConfig {
        listen: Some(SocketAddr::from(([127, 0, 0, 1], 0))),
        fixed_peers: fixed.into_iter().map(PeerAddr::Ip).collect(),
        max_outbound: 0,
        dandelion: DandelionConfig {
            embargo: Duration::from_secs(1),
            ..Default::default()
        },
        ..Default::default()
    }
}

async fn wait_for(what: &str, mut cond: impl FnMut() -> bool) {
    for _ in 0..600 {
        if cond() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("timed out waiting for {what}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_nodes_sync_relay_and_ban() {
    let chain_a = MockChain::new();
    for h in 1..=30u32 {
        let txs = match h {
            5 => (0..60).map(|i| tx(1000 + i)).collect(),
            9 => vec![tx(1), tx(2)],
            _ => vec![],
        };
        chain_a.mine(txs);
    }
    let chain_b = MockChain::new();
    assert_eq!(chain_a.net, chain_b.net);

    let (net_a, rx_a) = start(local_cfg(vec![]), ident(10), chain_a.clone())
        .await
        .unwrap();
    drive(chain_a.clone(), net_a.clone(), rx_a);
    let addr_a = net_a.listen_addr().unwrap();
    let (net_b, rx_b) = start(local_cfg(vec![addr_a]), ident(11), chain_b.clone())
        .await
        .unwrap();
    drive(chain_b.clone(), net_b.clone(), rx_b);

    wait_for("initial sync", || chain_b.height() == 30).await;
    assert_eq!(chain_b.tip(), chain_a.tip());
    assert_eq!(net_a.peer_count(), 1);
    assert!(net_b.peers()[0].height >= 30 || net_b.best_peer_work().is_some());

    let h31 = chain_a.mine(vec![tx(3)]);
    net_a.announce_block(&h31);
    wait_for("announced block", || chain_b.height() == 31).await;

    let t = tx(4242);
    let id = t.txid();
    assert_eq!(net_b.relay_stem(t, None), StemOutcome::Stemmed);
    wait_for("stem then fluff to A", || chain_a.has_tx(&id)).await;
    wait_for("fluff back to B", || chain_b.has_tx(&id)).await;

    let b_id = net_b.local_id();
    net_a.penalize(b_id, 1000, "test");
    wait_for("ban disconnect", || net_a.peer_count() == 0).await;
    tokio::time::sleep(Duration::from_secs(12)).await;
    assert_eq!(net_a.peer_count(), 0, "banned peer reconnected");

    net_a.shutdown();
    net_b.shutdown();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn invalid_header_gets_peer_banned() {
    let chain_a = MockChain::new();
    chain_a.mine(vec![]);
    let bad = make_block(&chain_a.tip(), vec![], u64::MAX);
    let bad_header = bad.header.clone();
    chain_a.inner.lock().blocks.insert(bad_header.hash(), bad);
    chain_a.inner.lock().main.push(bad_header.hash());
    let chain_b = MockChain::new();

    let (net_a, rx_a) = start(local_cfg(vec![]), ident(20), chain_a.clone())
        .await
        .unwrap();
    drive(chain_a.clone(), net_a.clone(), rx_a);
    let (net_b, rx_b) = start(
        local_cfg(vec![net_a.listen_addr().unwrap()]),
        ident(21),
        chain_b.clone(),
    )
    .await
    .unwrap();
    drive(chain_b.clone(), net_b.clone(), rx_b);

    wait_for("ban", || net_b.peer_count() == 0).await;
    assert!(!chain_b.has_header(&bad_header.hash()));
    assert!(chain_b.height() <= 1);
    net_a.shutdown();
    net_b.shutdown();
}

async fn node(chain: &Arc<MockChain>, seed: u8, fixed: Vec<SocketAddr>) -> NetHandle {
    let (net, rx) = start(local_cfg(fixed), ident(seed), chain.clone())
        .await
        .unwrap();
    drive(chain.clone(), net.clone(), rx);
    net
}

#[tokio::test]
async fn block_replies_match_kind_and_hash_in_request_order() {
    use crate::network::Expect;
    use crate::wire::Message;

    let net = node(&MockChain::new(), 91, vec![]).await;
    let id = PeerId([1; 48]);
    let _out = net.test_register(id, SocketAddr::from(([8, 1, 1, 1], 1)), true);
    let block = genesis();
    let hash = block.header.hash();
    let mut other = net.test_pending(id, Expect::BlockHead([2; 48]));
    drop(net.test_pending(id, Expect::BlockTxs(hash)));
    let mut txs = net.test_pending(id, Expect::BlockTxs(hash));
    let mut head = net.test_pending(id, Expect::BlockHead(hash));
    let reply = Message::BlockHead {
        header: block.header,
        coinbase: Box::new(block.coinbase),
        txids: vec![],
    };
    net.test_handle(id, reply.clone()).await;
    assert_eq!(head.try_recv(), Ok(reply));

    // NotFound can answer either kind, but only the first live match.
    let mut next = net.test_pending(id, Expect::BlockHead(hash));
    net.test_handle(id, Message::NotFound(hash)).await;
    assert_eq!(txs.try_recv(), Ok(Message::NotFound(hash)));
    assert!(next.try_recv().is_err());
    net.test_handle(id, Message::NotFound(hash)).await;
    assert_eq!(next.try_recv(), Ok(Message::NotFound(hash)));
    net.test_handle(id, Message::NotFound([2; 48])).await;
    assert_eq!(other.try_recv(), Ok(Message::NotFound([2; 48])));
    assert_eq!(net.peers()[0].score, 0);
    net.test_handle(id, Message::NotFound(hash)).await;
    assert_eq!(net.peers()[0].score, -20);
    net.shutdown();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn blocks_are_rebuilt_from_the_pool() {
    let chain_a = MockChain::new();
    chain_a.mine(vec![tx(1)]);
    let chain_b = MockChain::new();
    let net_a = node(&chain_a, 30, vec![]).await;
    let net_b = node(&chain_b, 31, vec![net_a.listen_addr().unwrap()]).await;
    wait_for("initial sync", || chain_b.height() == 1).await;

    // All txs already in B's pool: only the head is sent.
    let all: Vec<Transaction> = (10..15).map(tx).collect();
    for t in &all {
        chain_b.inner.lock().pool.insert(t.txid(), t.clone());
    }
    let served = chain_a.served_txs();
    net_a.announce_block(&chain_a.mine(all));
    wait_for("block from pool", || chain_b.height() == 2).await;
    assert_eq!(chain_a.served_txs(), served, "no transaction was fetched");
    assert!(chain_b.inner.lock().pool.is_empty());

    // Two of five in B's pool: only the other three are fetched.
    let some: Vec<Transaction> = (20..25).map(tx).collect();
    for t in &some[1..3] {
        chain_b.inner.lock().pool.insert(t.txid(), t.clone());
    }
    let served = chain_a.served_txs();
    net_a.announce_block(&chain_a.mine(some));
    wait_for("partly rebuilt block", || chain_b.height() == 3).await;
    assert_eq!(chain_a.served_txs(), served + 3);
    assert_eq!(chain_b.tip(), chain_a.tip());
    assert_eq!(net_b.peer_count(), 1);

    net_a.shutdown();
    net_b.shutdown();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn lying_block_servers_are_banned() {
    for (seed, lie) in [(40u8, Lie::TxRoot), (42, Lie::WrongTx)] {
        let chain_a = MockChain::new();
        chain_a.mine(vec![tx(1), tx(2)]);
        chain_a.inner.lock().lie = Some(lie);
        let chain_b = MockChain::new();
        let net_a = node(&chain_a, seed, vec![]).await;
        let net_b = node(&chain_b, seed + 1, vec![net_a.listen_addr().unwrap()]).await;
        // The ban can land right after connecting, so wait on the lie itself.
        wait_for("lie served", || chain_a.inner.lock().served_heads > 0).await;
        wait_for("ban", || net_a.peer_count() == 0 && net_b.peer_count() == 0).await;
        tokio::time::sleep(Duration::from_secs(3)).await;
        assert_eq!(net_b.peer_count(), 0, "{lie:?}: banned peer reconnected");
        assert_eq!(chain_b.height(), 0, "{lie:?}");
        net_a.shutdown();
        net_b.shutdown();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sync_skips_pruned_peers() {
    let full = MockChain::new();
    for h in 1..=30u32 {
        full.mine(if h % 3 == 0 { vec![tx(h)] } else { vec![] });
    }
    // One peer advertises its pruning; the other's stale status says nothing is pruned.
    let pruned = full.pruned_copy(20, true);
    let stale = full.pruned_copy(20, false);
    let fresh = MockChain::new();
    let net_p = node(&pruned, 50, vec![]).await;
    let net_s = node(&stale, 51, vec![]).await;
    let net_f = node(
        &fresh,
        52,
        vec![net_p.listen_addr().unwrap(), net_s.listen_addr().unwrap()],
    )
    .await;
    wait_for("connections", || net_f.peer_count() == 2).await;
    tokio::time::sleep(Duration::from_secs(8)).await;
    assert_eq!(fresh.height(), 0, "pruned peers served old blocks");
    assert_eq!(net_f.peer_count(), 2, "a pruned peer was penalized out");

    let net_a = node(&full, 53, vec![net_f.listen_addr().unwrap()]).await;
    wait_for("sync from the full peer", || fresh.height() == 30).await;
    assert_eq!(fresh.tip(), full.tip());
    assert_eq!(net_f.peer_count(), 3);

    for n in [net_p, net_s, net_f, net_a] {
        n.shutdown();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn header_requests_end_at_checkpoints() {
    let miner = MockChain::new();
    for h in 1..=30u32 {
        miner.mine(if h % 5 == 0 { vec![tx(h)] } else { vec![] });
    }
    let fresh = MockChain::new();
    fresh.inner.lock().checkpoint_heights = vec![7, 14, 21];
    let net_m = node(&miner, 90, vec![]).await;
    let net_f = node(&fresh, 91, vec![net_m.listen_addr().unwrap()]).await;
    wait_for("sync", || fresh.height() == 30).await;
    assert_eq!(fresh.tip(), miner.tip());
    assert_eq!(fresh.inner.lock().header_batches, vec![7, 7, 7, 9]);
    net_m.shutdown();
    net_f.shutdown();
}

fn compact_node_chain(window: u64) -> Arc<MockChain> {
    let c = MockChain::new();
    c.inner.lock().compact_window = Some(window);
    c
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn history_below_the_window_syncs_without_proofs() {
    let miner = MockChain::new();
    for h in 1..=40u32 {
        miner.mine(if h % 4 == 0 {
            vec![tx(h), tx(h + 100)]
        } else {
            vec![]
        });
    }
    // Both keep proofs for the last 10 blocks only; the second vouches for the window base.
    let source = miner.pruned_copy(31, true);
    let witness = miner.pruned_copy(31, true);
    let fresh = compact_node_chain(10);
    let net_s = node(&source, 60, vec![]).await;
    let net_w = node(&witness, 61, vec![]).await;
    let net_f = node(
        &fresh,
        62,
        vec![net_s.listen_addr().unwrap(), net_w.listen_addr().unwrap()],
    )
    .await;
    wait_for("sync", || fresh.height() == 40).await;
    assert_eq!(fresh.tip(), source.tip());
    {
        let i = fresh.inner.lock();
        assert_eq!(
            i.compact.len(),
            30,
            "blocks 1..=30 connected without proofs"
        );
        assert!(i.alerts.is_empty());
        let full = &i.blocks[&i.main[36]];
        assert_eq!(full.txs.len(), 2, "blocks in the window arrive in full");
        assert_eq!(i.compact_batches, vec![30], "one batch per reply");
        assert_eq!(
            i.preverified,
            vec![(6, 30)],
            "proofs of blocks 31..=40 verified together before any is connected"
        );
    }
    // The compact-synced node serves compact history to the next one.
    let next = compact_node_chain(10);
    let net_n = node(
        &next,
        63,
        vec![net_f.listen_addr().unwrap(), net_s.listen_addr().unwrap()],
    )
    .await;
    wait_for("second-hand sync", || next.height() == 40).await;
    assert_eq!(next.tip(), source.tip());
    for n in [net_s, net_w, net_f, net_n] {
        n.shutdown();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn overstated_history_is_disputed_by_a_heavier_witness() {
    let honest_miner = MockChain::new();
    let liar_miner = MockChain::new();
    for h in 1..=30u32 {
        honest_miner.mine(vec![tx(h)]);
        liar_miner.mine(vec![tx(h + 500)]);
    }
    honest_miner.mine(vec![]);
    let honest = honest_miner.pruned_copy(22, true);
    // The liar's chain is lighter, but its status claims far more work.
    let liar = liar_miner.pruned_copy(21, true);
    liar.inner.lock().claim_extra = 1000;
    let fresh = compact_node_chain(10);
    let net_h = node(&honest, 70, vec![]).await;
    let net_l = node(&liar, 71, vec![]).await;
    let net_f = node(
        &fresh,
        72,
        vec![net_l.listen_addr().unwrap(), net_h.listen_addr().unwrap()],
    )
    .await;
    // The liar is either the sync peer (and the honest witness shows more work)
    // or a witness that can't show more work. Both raise an alert.
    wait_for("alert", || {
        fresh
            .inner
            .lock()
            .alerts
            .iter()
            .any(|a| a.contains("peers disagree"))
    })
    .await;
    tokio::time::sleep(Duration::from_secs(2)).await;
    let i = fresh.inner.lock();
    assert!(
        i.compact
            .keys()
            .all(|h| !liar.inner.lock().blocks.contains_key(h)),
        "the liar's history was connected without proofs"
    );
    drop(i);
    for n in [net_h, net_l, net_f] {
        n.shutdown();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_slow_heavier_witness_is_not_cut_off() {
    let honest_miner = MockChain::new();
    let liar_miner = MockChain::new();
    for h in 1..=30u32 {
        honest_miner.mine(vec![tx(h)]);
        liar_miner.mine(vec![tx(h + 500)]);
    }
    honest_miner.mine(vec![]);
    let honest = honest_miner.pruned_copy(22, true);
    let honest_copy = honest_miner.pruned_copy(22, true);
    let liar = liar_miner.pruned_copy(21, true);
    liar.inner.lock().claim_extra = 1000;
    // The liar's status arrives first, so it is the sync peer and the
    // honest nodes are the witnesses.
    for c in [&honest, &honest_copy] {
        c.inner.lock().status_delay = Duration::from_secs(1);
    }
    // Checking the honest chain takes 16 batches of 0.5 s: far longer in
    // total than the 2 s stall limit, but never 2 s without progress.
    let fresh = compact_node_chain(10);
    {
        let mut i = fresh.inner.lock();
        i.checkpoint_heights = (2..=30).step_by(2).collect();
        i.header_delay = Duration::from_millis(500);
    }
    let net_h = node(&honest, 79, vec![]).await;
    let net_c = node(&honest_copy, 80, vec![]).await;
    let net_l = node(&liar, 81, vec![]).await;
    let net_f = node(
        &fresh,
        82,
        vec![
            net_l.listen_addr().unwrap(),
            net_h.listen_addr().unwrap(),
            net_c.listen_addr().unwrap(),
        ],
    )
    .await;
    wait_for("sync", || fresh.tip() == honest.tip()).await;
    let i = fresh.inner.lock();
    assert!(
        i.compact
            .keys()
            .all(|h| !liar.inner.lock().blocks.contains_key(h)),
        "the liar's history was connected without proofs"
    );
    assert!(
        i.alerts
            .iter()
            .any(|a| a.contains("serves a heavier chain"))
            && !i
                .alerts
                .iter()
                .any(|a| a.contains("stopped sending new headers")),
        "{:?}",
        i.alerts
    );
    drop(i);
    let honest_ids = [net_h.local_id().to_string(), net_c.local_id().to_string()];
    for p in net_f.peers() {
        if honest_ids.contains(&p.id) {
            assert_eq!(p.score, 0, "an honest witness was penalized");
        }
    }
    for n in [net_h, net_c, net_l, net_f] {
        n.shutdown();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_witness_resending_known_headers_cannot_hold_a_dispute_open() {
    let miner = MockChain::new();
    for h in 1..=30u32 {
        miner.mine(vec![tx(h)]);
    }
    miner.mine(vec![]);
    // The sync peer serves every block, so a stalled dispute falls back to
    // full blocks instead of waiting.
    let honest = miner.pruned_copy(0, true);
    let witness = miner.pruned_copy(22, true);
    let liar = miner.pruned_copy(22, true);
    {
        let mut i = liar.inner.lock();
        i.lie = Some(Lie::Replay);
        i.serve_delay = Duration::from_millis(500);
    }
    // The honest node is the sync peer; the others' statuses arrive while
    // its 15 batches of 2 headers are stored, so both are witnesses.
    for c in [&witness, &liar] {
        c.inner.lock().status_delay = Duration::from_millis(500);
    }
    // Resending all 15 batches at 0.7 s each would keep the dispute open
    // far past the 2 s stall limit.
    let fresh = compact_node_chain(10);
    {
        let mut i = fresh.inner.lock();
        i.checkpoint_heights = (2..=30).step_by(2).collect();
        i.header_delay = Duration::from_millis(200);
    }
    let net_h = node(&honest, 40, vec![]).await;
    let net_w = node(&witness, 41, vec![]).await;
    let net_l = node(&liar, 42, vec![]).await;
    let net_f = node(
        &fresh,
        43,
        vec![
            net_h.listen_addr().unwrap(),
            net_w.listen_addr().unwrap(),
            net_l.listen_addr().unwrap(),
        ],
    )
    .await;
    wait_for("sync", || fresh.tip() == honest.tip()).await;
    let i = fresh.inner.lock();
    assert!(
        i.alerts
            .iter()
            .any(|a| a.contains("stopped sending new headers"))
            && !i
                .alerts
                .iter()
                .any(|a| a.contains("could not show more work")),
        "{:?}",
        i.alerts
    );
    drop(i);
    for n in [net_h, net_w, net_l, net_f] {
        n.shutdown();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_lighter_witness_cannot_stall_compact_sync() {
    let heavy_miner = MockChain::new();
    let light_miner = MockChain::new();
    for h in 1..=30u32 {
        heavy_miner.mine(vec![tx(h)]);
        light_miner.mine(vec![tx(h + 500)]);
    }
    heavy_miner.mine(vec![]);
    let heavy = heavy_miner.pruned_copy(22, true);
    let heavy_copy = heavy_miner.pruned_copy(22, true);
    let light = light_miner.pruned_copy(21, true);
    let fresh = compact_node_chain(10);
    let net_h = node(&heavy, 73, vec![]).await;
    let net_c = node(&heavy_copy, 74, vec![]).await;
    let net_l = node(&light, 75, vec![]).await;
    let net_f = node(
        &fresh,
        76,
        vec![
            net_l.listen_addr().unwrap(),
            net_h.listen_addr().unwrap(),
            net_c.listen_addr().unwrap(),
        ],
    )
    .await;
    wait_for("sync", || fresh.height() == 31).await;
    assert_eq!(fresh.tip(), heavy.tip());
    assert!(!fresh.inner.lock().compact.is_empty());
    for n in [net_h, net_c, net_l, net_f] {
        n.shutdown();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_lighter_witness_is_disputed_once_per_cooldown() {
    let heavy_miner = MockChain::new();
    let light_miner = MockChain::new();
    for h in 1..=30u32 {
        heavy_miner.mine(vec![tx(h)]);
        light_miner.mine(vec![tx(h + 500)]);
    }
    heavy_miner.mine(vec![]);
    // No second heavy copy, so compact sync stays unconfirmed and retries each tick.
    let heavy = heavy_miner.pruned_copy(22, true);
    let light = light_miner.pruned_copy(21, true);
    let fresh = compact_node_chain(10);
    let net_h = node(&heavy, 64, vec![]).await;
    let net_l = node(&light, 65, vec![]).await;
    let net_f = node(
        &fresh,
        66,
        vec![net_l.listen_addr().unwrap(), net_h.listen_addr().unwrap()],
    )
    .await;
    // If the light status comes first it is tried once as sync peer and
    // overruled. Only disputes lost by the light witness count.
    let disputes = || {
        fresh
            .inner
            .lock()
            .alerts
            .iter()
            .filter(|a| a.contains("could not show more work"))
            .count()
    };
    wait_for("dispute", || disputes() > 0).await;
    tokio::time::sleep(Duration::from_secs(12)).await;
    assert_eq!(
        disputes(),
        1,
        "the lighter witness was disputed again: {:?}",
        fresh.inner.lock().alerts
    );
    assert!(fresh.inner.lock().compact.is_empty());
    for n in [net_h, net_l, net_f] {
        n.shutdown();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn claimed_work_without_headers_does_not_count() {
    let liar = MockChain::new();
    liar.inner.lock().claim_extra = 1_000_000;
    let fresh = MockChain::new();
    let net_l = node(&liar, 77, vec![]).await;
    let net_f = node(&fresh, 78, vec![net_l.listen_addr().unwrap()]).await;
    wait_for("connection", || net_f.peer_count() == 1).await;
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert!(
        net_f.best_peer_work().is_none(),
        "an unproven claim made the node think it is behind"
    );
    let p = &net_f.peers()[0];
    assert!(p.score < 0, "claiming work without headers costs score");
    net_l.shutdown();
    net_f.shutdown();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn many_stored_fraud_proofs_do_not_block_new_peers() {
    let a = MockChain::new();
    let parent = a.tip();
    for i in 0..12u32 {
        let bad = make_block(&parent, vec![tx(100 + i)], 0);
        a.inner
            .lock()
            .evidence
            .push(InvalidBlockEvidence::new(&bad, 0));
    }
    for h in 1..=3u32 {
        a.mine(vec![tx(h)]);
    }
    let b = MockChain::new();
    let net_a = node(&a, 82, vec![]).await;
    let net_b = node(&b, 83, vec![net_a.listen_addr().unwrap()]).await;
    wait_for("sync past the proofs", || b.height() == 3).await;
    wait_for("capped proofs", || b.inner.lock().evidence_received == 8).await;
    assert_eq!(net_a.peer_count(), 1);
    net_a.shutdown();
    net_b.shutdown();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn local_transactions_are_held_not_fluffed_without_successors() {
    let chain = MockChain::new();
    let net = node(&chain, 84, vec![]).await;
    let t = tx(7777);
    let id = t.txid();
    assert_eq!(net.relay_stem(t, None), StemOutcome::Stemmed);
    assert_eq!(net.test_held(), 1);
    assert!(
        !chain.has_tx(&id),
        "the origin diffused its own transaction"
    );
    // Only the embargo releases it (1 s here, checked on the 15 s tick).
    wait_for("embargo", || chain.has_tx(&id)).await;
    net.shutdown();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn overlay_connections_see_a_separate_identity() {
    let chain_a = MockChain::new();
    let mut cfg = local_cfg(vec![]);
    cfg.advertise = PeerAddr::parse(&format!("{}.onion:18080", "a".repeat(56)));
    let overlay = IdentitySecretKey::from_seed(&[86; 32]);
    let overlay_id = LocalIdentity::new(IdentitySecretKey::from_seed(&[86; 32])).id();
    let (net_a, rx) = start(cfg, ident(85).with_overlay(overlay), chain_a.clone())
        .await
        .unwrap();
    drive(chain_a.clone(), net_a.clone(), rx);
    let chain_b = MockChain::new();
    let net_b = node(&chain_b, 87, vec![net_a.listen_addr().unwrap()]).await;
    wait_for("connection", || net_b.peer_count() == 1).await;
    let seen = net_b.peers()[0].id.clone();
    assert_eq!(seen, overlay_id.to_string());
    assert_ne!(seen, net_a.local_id().to_string());
    net_a.shutdown();
    net_b.shutdown();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pending_handshakes_count_against_per_ip_limits() {
    let chain = MockChain::new();
    let net = node(&chain, 88, vec![]).await;
    let ip: std::net::IpAddr = [8, 8, 8, 8].into();
    let first = net.test_admit(ip).expect("first");
    let second = net.test_admit(ip).expect("second");
    assert!(
        net.test_admit(ip).is_none(),
        "a third handshake from one IP"
    );
    assert!(
        net.test_admit([8, 9, 9, 9].into()).is_some(),
        "other IPs still get in"
    );
    drop(first);
    assert!(net.test_admit(ip).is_some());
    drop(second);
    net.shutdown();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn undelivered_transactions_are_asked_from_other_announcers() {
    let chain = MockChain::new();
    let net = node(&chain, 89, vec![]).await;
    let (slow, other) = (PeerId([1; 48]), PeerId([2; 48]));
    let _slow_rx = net.test_register(slow, SocketAddr::from(([8, 1, 1, 1], 1)), true);
    let mut other_rx = net.test_register(other, SocketAddr::from(([9, 1, 1, 1], 1)), false);
    net.test_request_tx([5; 48], slow, &[other]);
    net.test_unregister(slow);
    let frame = other_rx
        .try_recv()
        .expect("request moved to the other announcer");
    assert_eq!(
        crate::wire::Message::decode(&frame).ok(),
        Some(crate::wire::Message::GetTxs(vec![[5; 48]]))
    );
    net.shutdown();
}

/// Whether a `GetTxs` for `txid` was sent on `rx`.
fn asked_for(rx: &mut mpsc::Receiver<Vec<u8>>, txid: Hash48) -> bool {
    std::iter::from_fn(|| rx.try_recv().ok()).any(|f| {
        matches!(
            crate::wire::Message::decode(&f),
            Ok(crate::wire::Message::GetTxs(ids)) if ids.contains(&txid)
        )
    })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn reassigned_requests_keep_the_other_announcers() {
    let chain = MockChain::new();
    let net = node(&chain, 93, vec![]).await;
    let ids = [PeerId([11; 48]), PeerId([12; 48]), PeerId([13; 48])];
    let mut rx: Vec<_> = ids
        .iter()
        .zip(1u8..)
        .map(|(id, i)| net.test_register(*id, SocketAddr::from(([8, i, 1, 1], 1)), true))
        .collect();
    net.test_request_tx([6; 48], ids[0], &ids[1..]);
    net.test_unregister(ids[0]);
    assert!(asked_for(&mut rx[1], [6; 48]), "second announcer asked");
    net.test_unregister(ids[1]);
    assert!(
        asked_for(&mut rx[2], [6; 48]),
        "the third announcer is still remembered"
    );
    net.shutdown();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn unproven_inbound_claims_do_not_choose_the_sync_peer() {
    let chain = MockChain::new();
    let net = node(&chain, 94, vec![]).await;
    let (sybil, outbound, proven) = (PeerId([21; 48]), PeerId([22; 48]), PeerId([23; 48]));
    let _s = net.test_register(sybil, SocketAddr::from(([8, 2, 1, 1], 1)), true);
    let _o = net.test_register(outbound, SocketAddr::from(([9, 2, 1, 1], 1)), false);
    net.test_set_work(sybil, 1_000_000, None);
    net.test_set_work(outbound, 100, None);
    assert_eq!(net.test_best_sync_peer(10), Some(outbound));
    // Headers that proved more work than ours outrank any claim.
    let _p = net.test_register(proven, SocketAddr::from(([10, 2, 1, 1], 1)), true);
    net.test_set_work(proven, 50, Some(50));
    assert_eq!(net.test_best_sync_peer(10), Some(proven));
    // Proof of less work than ours proves nothing.
    net.test_set_work(proven, 200, Some(50));
    assert_eq!(net.test_best_sync_peer(60), Some(outbound));
    net.shutdown();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn connections_without_a_handshake_slot_spend_no_rate_tokens() {
    let chain = MockChain::new();
    let net = node(&chain, 95, vec![]).await;
    let addr = net.listen_addr().unwrap();
    let slots = net.test_fill_handshake_slots();
    let before = net.test_handshake_tokens();
    let mut conns = Vec::new();
    for _ in 0..32 {
        conns.push(tokio::net::TcpStream::connect(addr).await.unwrap());
    }
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(net.test_handshake_tokens() >= before);
    drop((slots, conns));
    let other = MockChain::new();
    let net_o = node(&other, 96, vec![addr]).await;
    wait_for("a real peer still gets in", || net.peer_count() == 1).await;
    net_o.shutdown();
    net.shutdown();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn witnesses_confirm_only_with_the_next_header() {
    for (seed, lie) in [
        (100u8, Some(Lie::NoHeaders)),
        (103, Some(Lie::OtherHeaders)),
        (106, None),
    ] {
        let miner = MockChain::new();
        for h in 1..=28u32 {
            miner.mine(vec![tx(h)]);
        }
        // Lighter than the source: never the sync peer, only a witness.
        let witness = miner.pruned_copy(22, true);
        witness.inner.lock().lie = lie;
        for h in 29..=31u32 {
            miner.mine(vec![tx(h)]);
        }
        let source = miner.pruned_copy(22, true);
        let fresh = compact_node_chain(10);
        let net_s = node(&source, seed, vec![]).await;
        let net_w = node(&witness, seed + 1, vec![]).await;
        let net_f = node(
            &fresh,
            seed + 2,
            vec![net_s.listen_addr().unwrap(), net_w.listen_addr().unwrap()],
        )
        .await;
        if lie.is_none() {
            wait_for("an honest witness confirms", || fresh.height() == 31).await;
            assert!(!fresh.inner.lock().compact.is_empty());
        } else {
            wait_for("headers", || fresh.inner.lock().headers.len() > 31).await;
            tokio::time::sleep(Duration::from_secs(3)).await;
            assert!(
                fresh.inner.lock().compact.is_empty(),
                "{lie:?}: history synced without proofs on an unconfirmed word"
            );
        }
        for n in [net_s, net_w, net_f] {
            n.shutdown();
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn penalties_after_disconnect_still_ban() {
    let chain = MockChain::new();
    let net = node(&chain, 92, vec![]).await;
    let id = PeerId([3; 48]);
    let _rx = net.test_register(id, SocketAddr::from(([8, 3, 3, 3], 1)), true);
    net.test_unregister(id);
    net.penalize(id, 1000, "late fraud proof verdict");
    assert!(net.test_is_banned(id));
    net.shutdown();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn stored_evidence_reaches_new_peers() {
    let a = MockChain::new();
    let parent = a.tip();
    let bad = make_block(&parent, vec![tx(1)], 0);
    a.inner
        .lock()
        .evidence
        .push(InvalidBlockEvidence::new(&bad, 0));
    let b = MockChain::new();
    let net_a = node(&a, 80, vec![]).await;
    let net_b = node(&b, 81, vec![net_a.listen_addr().unwrap()]).await;
    wait_for("evidence", || b.inner.lock().evidence_received == 1).await;
    net_a.shutdown();
    net_b.shutdown();
}

fn status_listing(listen: PeerAddr) -> crate::wire::Message {
    crate::wire::Message::Status(crate::wire::Status {
        height: 0,
        tip: [0; 48],
        total_work: BigUint::from(0u8),
        listen: Some(listen),
        user_agent: "test".into(),
        pruned_below: 0,
    })
}

async fn peers_reply(net: &NetHandle, id: PeerId) -> Vec<PeerAddr> {
    net.test_handle(id, crate::wire::Message::GetPeers)
        .await
        .into_iter()
        .find_map(|m| match m {
            crate::wire::Message::Peers(v) => Some(v),
            _ => None,
        })
        .unwrap_or_default()
}

/// Node advertising an onion address, with an overlay identity.
async fn overlay_node(chain: &Arc<MockChain>, seed: u8) -> NetHandle {
    let mut cfg = local_cfg(vec![]);
    cfg.advertise = PeerAddr::parse(&format!("{}.onion:18080", "a".repeat(56)));
    let overlay = IdentitySecretKey::from_seed(&[seed.wrapping_add(1); 32]);
    let (net, rx) = start(cfg, ident(seed).with_overlay(overlay), chain.clone())
        .await
        .unwrap();
    drive(chain.clone(), net.clone(), rx);
    net
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn addresses_are_gossiped_only_over_the_network_they_came_from() {
    let chain = MockChain::new();
    let net = overlay_node(&chain, 95).await;
    let ids: Vec<PeerId> = (31..35u8).map(|i| PeerId([i; 48])).collect();
    // Tor and I2P inbound connections arrive on loopback.
    let _rx = [
        net.test_register(ids[0], SocketAddr::from(([127, 0, 0, 1], 40001)), true),
        net.test_register(ids[1], SocketAddr::from(([127, 0, 0, 1], 40002)), true),
        net.test_register(ids[2], SocketAddr::from(([8, 31, 1, 1], 1)), true),
        net.test_register(ids[3], SocketAddr::from(([8, 32, 1, 1], 1)), true),
    ];
    // Markers an attacker plants on one side to look for on the other.
    let via_tor = PeerAddr::Ip(SocketAddr::from(([8, 77, 1, 1], 9)));
    let via_clearnet = PeerAddr::Onion(format!("{}.onion", "c".repeat(56)), 9);
    net.test_handle(ids[0], status_listing(via_tor.clone()))
        .await;
    net.test_handle(ids[2], status_listing(via_clearnet.clone()))
        .await;
    let overlay = peers_reply(&net, ids[1]).await;
    let clearnet = peers_reply(&net, ids[3]).await;
    assert!(overlay.contains(&via_tor), "{overlay:?}");
    assert!(!overlay.contains(&via_clearnet), "{overlay:?}");
    assert!(clearnet.contains(&via_clearnet), "{clearnet:?}");
    assert!(!clearnet.contains(&via_tor), "{clearnet:?}");
    net.shutdown();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn full_peers_replies_are_cached() {
    let chain = MockChain::new();
    let net = node(&chain, 97, vec![]).await;
    for i in 0..150u8 {
        for j in 1..=2u8 {
            net.add_addr(PeerAddr::Ip(SocketAddr::from(([9, i, j, 1], 1))));
        }
    }
    let ids: Vec<PeerId> = (41..44u8).map(|i| PeerId([i; 48])).collect();
    let _rx: Vec<_> = ids
        .iter()
        .zip(41u8..)
        .map(|(id, i)| net.test_register(*id, SocketAddr::from(([8, i, 1, 1], 1)), true))
        .collect();
    let first = peers_reply(&net, ids[0]).await;
    assert_eq!(first.len(), 250);
    let fresh = PeerAddr::Ip(SocketAddr::from(([8, 88, 1, 1], 9)));
    net.test_handle(ids[1], status_listing(fresh.clone())).await;
    let second = peers_reply(&net, ids[2]).await;
    assert_eq!(
        first, second,
        "a fresh address is not visible by asking again"
    );
    assert!(!second.contains(&fresh));
    net.shutdown();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn short_peers_replies_grow_with_the_book() {
    let chain = MockChain::new();
    let net = node(&chain, 98, vec![]).await;
    for i in 0..5u8 {
        net.add_addr(PeerAddr::Ip(SocketAddr::from(([9, i, 1, 1], 1))));
    }
    let ids: Vec<PeerId> = (51..55u8).map(|i| PeerId([i; 48])).collect();
    let _rx: Vec<_> = ids
        .iter()
        .zip(51u8..)
        .map(|(id, i)| net.test_register(*id, SocketAddr::from(([8, i, 1, 1], 1)), true))
        .collect();
    let first = peers_reply(&net, ids[0]).await;
    assert_eq!(first.len(), 5);
    assert_eq!(peers_reply(&net, ids[1]).await, first);
    let fresh = PeerAddr::Ip(SocketAddr::from(([8, 99, 1, 1], 9)));
    net.test_handle(ids[2], status_listing(fresh.clone())).await;
    let grown = peers_reply(&net, ids[3]).await;
    assert_eq!(grown.len(), 6);
    assert!(grown.contains(&fresh));
    net.shutdown();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn nodes_never_dial_their_own_addresses() {
    let chain = MockChain::new();
    let ours = PeerAddr::Ip(SocketAddr::from(([192, 0, 2, 1], 18080)));
    let known_self = PeerAddr::Ip(SocketAddr::from(([198, 51, 100, 1], 18080)));
    let other = PeerAddr::Ip(SocketAddr::from(([203, 0, 113, 1], 18080)));
    let mut cfg = local_cfg(vec![]);
    cfg.max_outbound = 8;
    cfg.advertise = Some(ours.clone());
    let (net, events) = start(cfg, ident(99), chain.clone()).await.unwrap();
    drive(chain.clone(), net.clone(), events);
    net.test_mark_self(known_self.clone());
    for a in [&ours, &known_self, &other] {
        net.add_addr(a.clone());
    }
    wait_for("the dial loop runs", || net.test_dialed().contains(&other)).await;
    let dialed = net.test_dialed();
    assert!(!dialed.contains(&ours), "{dialed:?}");
    assert!(!dialed.contains(&known_self), "{dialed:?}");
    net.shutdown();
}

/// Whether a `TxStem` for `txid` was sent on `rx`.
fn stemmed_to(rx: &mut mpsc::Receiver<Vec<u8>>, txid: Hash48) -> bool {
    std::iter::from_fn(|| rx.try_recv().ok()).any(|f| {
        matches!(
            crate::wire::Message::decode(&f),
            Ok(crate::wire::Message::TxStem(t)) if t.txid() == txid
        )
    })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn relayed_stems_are_held_not_fluffed_when_the_successor_is_full() {
    let chain = MockChain::new();
    let mut cfg = local_cfg(vec![]);
    cfg.dandelion = DandelionConfig {
        fluff_percent: 0,
        embargo: Duration::from_secs(600),
        ..Default::default()
    };
    let (net, events) = start(cfg, ident(98), chain.clone()).await.unwrap();
    drive(chain.clone(), net.clone(), events);
    // Both outbound peers are successors; `source` sends the stems, so only
    // `next` may receive them.
    let (source, next) = (PeerId([51; 48]), PeerId([52; 48]));
    let mut source_rx = net.test_register(source, SocketAddr::from(([8, 51, 1, 1], 1)), false);
    let mut next_rx = net.test_register(next, SocketAddr::from(([8, 52, 1, 1], 1)), false);
    let mut held = None;
    for tag in 0..40u32 {
        let t = tx(7000 + tag);
        let id = t.txid();
        assert_eq!(
            net.relay_stem(t, Some(source)),
            StemOutcome::Stemmed,
            "a full successor queue must not fluff a relayed stem"
        );
        if net.test_held() > 0 {
            held = Some(id);
            break;
        }
    }
    let held = held.expect("the successor's queue filled up");
    assert!(
        !stemmed_to(&mut source_rx, held),
        "never sent back to its source"
    );
    // `next` drains its queue; the held tx goes to it, not back.
    while next_rx.try_recv().is_ok() {}
    net.test_retry_held();
    assert_eq!(net.test_held(), 0);
    assert!(stemmed_to(&mut next_rx, held));
    assert!(!stemmed_to(&mut source_rx, held));
    net.shutdown();
}

#[test]
fn fee_filter_levels() {
    // A node relaying from 100/KiB asks for nothing.
    assert_eq!(fee_filter_level(100), 0);
    assert_eq!(fee_filter_level(1000), 1000);
    assert_eq!(fee_filter_level(1999), 1000);
    assert_eq!(fee_filter_level(2000), 2000);
    assert_eq!(fee_filter_level(7999), 4000);
    assert!(fee_filter_level(u64::MAX) > u64::MAX / 4);
}

fn paying(tag: u32) -> Transaction {
    let mut t = tx(tag);
    t.fee = 1 << 30;
    t
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn fee_filters_gate_relay() {
    use crate::wire::Message;
    let chain = MockChain::new();
    chain.inner.lock().min_fee_per_kib = 4500;
    let mut cfg = local_cfg(vec![]);
    cfg.dandelion = DandelionConfig {
        fluff_percent: 0,
        embargo: Duration::from_secs(600),
        ..Default::default()
    };
    let (net, events) = start(cfg, ident(97), chain.clone()).await.unwrap();
    drive(chain.clone(), net.clone(), events);
    let (picky, open) = (PeerId([61; 48]), PeerId([62; 48]));
    let mut picky_rx = net.test_register(picky, SocketAddr::from(([8, 61, 1, 1], 1)), false);
    let _open_rx = net.test_register(open, SocketAddr::from(([8, 62, 1, 1], 1)), false);

    // Our minimum goes out rounded down to a level.
    net.test_flush_fee_filters();
    let sent: Vec<Message> = std::iter::from_fn(|| picky_rx.try_recv().ok())
        .filter_map(|f| Message::decode(&f).ok())
        .collect();
    assert!(sent.contains(&Message::FeeFilter(4000)), "{sent:?}");

    // Cheap txs aren't announced to a peer whose filter they miss.
    net.test_handle(picky, Message::FeeFilter(2000)).await;
    let (cheap, rich) = (tx(8000), paying(8001));
    for t in [&cheap, &rich] {
        net.broadcast_tx(t.txid(), t.fee_per_kib(), None);
    }
    assert_eq!(net.test_inv_queue(picky), vec![rich.txid()]);
    assert_eq!(net.test_inv_queue(open).len(), 2);

    // A relayed stem the only other successor refuses fluffs instead of waiting.
    assert_eq!(net.relay_stem(tx(8002), Some(open)), StemOutcome::Fluff);
    let stem = paying(8003);
    assert_eq!(
        net.relay_stem(stem.clone(), Some(open)),
        StemOutcome::Stemmed
    );
    assert!(stemmed_to(&mut picky_rx, stem.txid()));

    // Relaying below our filter costs score once it has had time to arrive.
    let score = |id: PeerId| {
        net.peers()
            .into_iter()
            .find(|p| p.id == id.to_string())
            .map(|p| p.score)
    };
    net.test_handle(open, Message::TxStem(tx(8004))).await;
    assert_eq!(score(open), Some(0), "grace period");
    net.test_age_fee_filter(open);
    net.test_handle(open, Message::TxStem(tx(8005))).await;
    let penalized = score(open);
    assert!(penalized.is_some_and(|s| s < 0));

    // So does a cheap tx it announced after our filter had time to arrive...
    let announced = tx(8006);
    let request = net
        .test_handle(open, Message::InvTx(vec![announced.txid()]))
        .await;
    assert_eq!(request, vec![Message::GetTxs(vec![announced.txid()])]);
    net.test_handle(open, Message::Txs(vec![announced])).await;
    let penalized = {
        let s = score(open);
        assert!(s < penalized, "{s:?}");
        s
    };
    // ...but not one fetched from it for another announcer, however late,
    // nor one announced before our filter could arrive.
    let fallback = tx(8007);
    net.test_request_tx(fallback.txid(), open, &[]);
    net.test_handle(open, Message::Txs(vec![fallback])).await;
    assert_eq!(score(open), penalized);
    let early = tx(8008);
    let request = net
        .test_handle(picky, Message::InvTx(vec![early.txid()]))
        .await;
    assert_eq!(request, vec![Message::GetTxs(vec![early.txid()])]);
    net.test_handle(picky, Message::Txs(vec![early])).await;
    assert_eq!(score(picky), Some(0));
    net.shutdown();
}
