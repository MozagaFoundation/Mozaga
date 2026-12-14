//! One connected peer: writer queue, reader dispatch, serving and relay.

use std::sync::Arc;
use std::time::{Duration, Instant};

use mozaga_primitives::Hash48;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::{mpsc, oneshot};
use tracing::debug;

use super::{
    Expect, FILTER_PENALTY, INFLIGHT_TTL, MAX_INFLIGHT, MAX_REQUESTED_PER_PEER, PEERS_REPLY,
    Shared, unix_now,
};
use crate::addr::{PeerAddr, Via};
use crate::handshake::Session;
use crate::wire::{
    MAX_COMPACT_PER_REPLY, MAX_GET_TXS, MAX_HEADERS, MAX_PEERS, MAX_TXS_BYTES, Message, Status,
};
use crate::{NetEvent, PeerId};

const IDLE_TIMEOUT: Duration = Duration::from_secs(300);
const WRITE_TIMEOUT: Duration = Duration::from_secs(120);
const MAX_PACE: Duration = Duration::from_secs(30);
/// Fraud proofs accepted per connection; honest nodes keep at most 8.
const MAX_EVIDENCE_PER_PEER: u64 = 8;

pub(super) async fn run<S>(
    sh: Arc<Shared>,
    sess: Session<S>,
    addr: PeerAddr,
    inbound: bool,
    fixed: bool,
) where
    S: AsyncRead + AsyncWrite + Send + 'static,
{
    let Session {
        mut reader,
        mut writer,
        peer: id,
        ..
    } = sess;
    let (out_tx, mut out_rx) = mpsc::channel::<Vec<u8>>(super::OUT_QUEUE);
    let (kill_tx, kill_rx) = oneshot::channel::<()>();
    let info = match sh.register(id, &addr, inbound, fixed, out_tx.clone(), kill_tx) {
        Ok(info) => info,
        Err(reason) => {
            debug!(peer = %id, %addr, reason, "rejecting peer");
            writer.shutdown().await;
            return;
        }
    };
    debug!(peer = %id, %addr, inbound, "peer connected");
    if let Some(s) = sh.local_status().await {
        let status = Status {
            height: s.height,
            tip: s.tip,
            total_work: s.total_work,
            listen: sh.advertised_to(inbound, &addr),
            user_agent: sh.cfg.user_agent.clone(),
            pruned_below: s.pruned_below,
        };
        // Queue is still empty, so this can't fail for lack of space.
        let _ = out_tx.try_send(Message::Status(status).encode());
    }
    {
        let mut st = sh.state.lock();
        let ours = st.fee_filter;
        if let Some(p) = st.peers.get_mut(&id)
            && (ours == 0 || out_tx.try_send(Message::FeeFilter(ours).encode()).is_ok())
        {
            p.sent_filter = Some((ours, Instant::now()));
        }
    }
    sh.emit(NetEvent::PeerConnected(info));

    // Runs alongside the reader: the queue is smaller than the stored fraud
    // proofs, so the writer must already be draining it.
    let opening = async {
        let evidence = sh.chain_call(|c| c.evidence()).await.unwrap_or_default();
        for e in evidence {
            pace(&sh, id, e.tx.weight() as usize).await;
            if out_tx
                .send(Message::InvalidBlockEvidence(Box::new(e)).encode())
                .await
                .is_err()
            {
                return;
            }
        }
        if !inbound {
            if let Some(p) = sh.state.lock().peers.get_mut(&id) {
                p.peers_requested = true;
            }
            let _ = out_tx.send(Message::GetPeers.encode()).await;
        }
    };

    let write = async move {
        while let Some(frame) = out_rx.recv().await {
            if !matches!(
                tokio::time::timeout(WRITE_TIMEOUT, writer.send(&frame)).await,
                Ok(Ok(()))
            ) {
                break;
            }
        }
        writer.shutdown().await;
    };
    let read_loop = async {
        loop {
            let frame = match tokio::time::timeout(IDLE_TIMEOUT, reader.recv()).await {
                Ok(Ok(f)) => f,
                Ok(Err(e)) => {
                    debug!(peer = %id, "read: {e}");
                    break;
                }
                Err(_) => break,
            };
            let msg = match Message::decode(&frame) {
                Ok(m) => m,
                Err(e) => {
                    debug!(peer = %id, "undecodable message: {e}");
                    sh.penalize(id, 100, "undecodable message");
                    break;
                }
            };
            if handle(&sh, id, &out_tx, msg).await.is_err() {
                break;
            }
        }
    };
    let read = async {
        tokio::pin!(opening);
        tokio::pin!(read_loop);
        let mut opened = false;
        loop {
            tokio::select! {
                _ = &mut opening, if !opened => opened = true,
                _ = &mut read_loop => break,
            }
        }
    };
    tokio::select! {
        _ = write => {}
        _ = read => {}
        _ = kill_rx => {}
    }
    sh.unregister(id);
    debug!(peer = %id, "peer disconnected");
    sh.emit(NetEvent::PeerDisconnected(id));
}

async fn send(out: &mpsc::Sender<Vec<u8>>, msg: Message) -> Result<(), ()> {
    out.send(msg.encode()).await.map_err(|_| ())
}

/// Charges `bytes` to the peer's serve budget; waits if in debt.
async fn pace(sh: &Shared, id: PeerId, bytes: usize) {
    let wait = sh
        .state
        .lock()
        .peers
        .get_mut(&id)
        .map_or(Duration::ZERO, |p| p.serve_budget.take_paced(bytes as f64));
    if !wait.is_zero() {
        tokio::time::sleep(wait.min(MAX_PACE)).await;
    }
}

enum ReplyKey {
    Exact(Expect),
    NotFound(Hash48),
}

impl ReplyKey {
    fn matches(&self, expect: &Expect) -> bool {
        match self {
            Self::Exact(key) => key == expect,
            Self::NotFound(hash) => {
                matches!(expect, Expect::BlockHead(h) | Expect::BlockTxs(h) if h == hash)
            }
        }
    }
}

/// Hands a response to the request waiting for it; false if unsolicited.
fn resolve(sh: &Shared, id: PeerId, msg: Message) -> bool {
    let key = match &msg {
        Message::Headers(_) => ReplyKey::Exact(Expect::Headers),
        Message::BlockHead { header, .. } => ReplyKey::Exact(Expect::BlockHead(header.hash())),
        Message::BlockTxs { hash, .. } => ReplyKey::Exact(Expect::BlockTxs(*hash)),
        Message::NotFound(hash) => ReplyKey::NotFound(*hash),
        Message::CompactBlocks(_) => ReplyKey::Exact(Expect::CompactBlocks),
        _ => return false,
    };
    let mut st = sh.state.lock();
    let Some(p) = st.peers.get_mut(&id) else {
        return false;
    };
    let now = Instant::now();
    p.pending
        .retain(|q| !q.tx.is_closed() || (q.expect.is_positional() && now < q.deadline));
    match p.pending.iter().position(|q| key.matches(&q.expect)) {
        Some(i) => {
            let q = p.pending.remove(i);
            let _ = q.tx.send(msg);
            true
        }
        None => false,
    }
}

async fn handle(
    sh: &Arc<Shared>,
    id: PeerId,
    out: &mpsc::Sender<Vec<u8>>,
    msg: Message,
) -> Result<(), ()> {
    let flooding = sh
        .state
        .lock()
        .peers
        .get_mut(&id)
        .is_none_or(|p| !p.msg_budget.try_take(1.0));
    if flooding {
        sh.penalize(id, 5, "message flood");
        return Ok(());
    }
    match msg {
        Message::Status(s) => {
            let theirs = s.total_work.clone();
            let first = {
                let mut st = sh.state.lock();
                let now = unix_now();
                match st.peers.get_mut(&id) {
                    Some(p) if p.status.is_none() => {
                        let inbound = p.inbound;
                        let via = sh.via(inbound, &p.addr);
                        let listen = s.listen.clone();
                        p.status = Some(s);
                        if inbound
                            && let Some(l) = listen
                            && l.is_routable()
                        {
                            st.book.add(l, now, via);
                        }
                        true
                    }
                    _ => false,
                }
            };
            // Later claims arrive only as headers we can check.
            if !first {
                sh.penalize(id, 20, "repeated status");
                return Ok(());
            }
            if sh
                .local_status()
                .await
                .is_some_and(|ours| theirs > ours.total_work)
            {
                sh.sync_wake.notify_one();
            }
        }
        Message::Ping(n) => send(out, Message::Pong(n)).await?,
        Message::Pong(n) => {
            let mut st = sh.state.lock();
            if let Some(p) = st.peers.get_mut(&id)
                && let Some((nonce, at)) = p.ping
                && nonce == n
            {
                p.rtt = Some(at.elapsed());
                p.ping = None;
            }
        }
        Message::GetHeaders { locator, max } => {
            let max = usize::from(max).min(MAX_HEADERS);
            let hs = sh
                .chain_call(move |c| c.headers_after(&locator, max))
                .await
                .unwrap_or_default();
            pace(sh, id, hs.len() * 400).await;
            send(out, Message::Headers(hs)).await?;
        }
        Message::GetBlockHead(hash) => {
            let reply = match sh.chain_call(move |c| c.block_head(&hash)).await.flatten() {
                Some(b) => {
                    pace(sh, id, b.coinbase.weight() as usize + b.txids.len() * 48).await;
                    Message::BlockHead {
                        header: b.header,
                        coinbase: Box::new(b.coinbase),
                        txids: b.txids,
                    }
                }
                None => Message::NotFound(hash),
            };
            send(out, reply).await?;
        }
        Message::GetBlockTxs { hash, indexes } => {
            let reply = match sh
                .chain_call(move |c| c.block_txs(&hash, &indexes, MAX_TXS_BYTES))
                .await
                .flatten()
            {
                Some(txs) if !txs.is_empty() => {
                    pace(sh, id, txs.iter().map(|t| t.weight() as usize).sum()).await;
                    Message::BlockTxs { hash, txs }
                }
                _ => Message::NotFound(hash),
            };
            send(out, reply).await?;
        }
        Message::GetCompactBlocks { from, count } => {
            let count = usize::from(count).min(MAX_COMPACT_PER_REPLY);
            let bs = sh
                .chain_call(move |c| c.compact_blocks(from, count, MAX_TXS_BYTES))
                .await
                .unwrap_or_default();
            pace(sh, id, bs.iter().map(|b| b.encode().len()).sum()).await;
            send(out, Message::CompactBlocks(bs)).await?;
        }
        Message::InvalidBlockEvidence(e) => {
            let allowed = sh.state.lock().peers.get_mut(&id).is_some_and(|p| {
                p.evidence_received += 1;
                p.evidence_received <= MAX_EVIDENCE_PER_PEER
            });
            if allowed {
                sh.emit(NetEvent::Evidence {
                    peer: id,
                    evidence: e,
                });
            } else {
                debug!(peer = %id, "dropping fraud proof over the per-connection limit");
            }
        }
        m @ (Message::Headers(_)
        | Message::BlockHead { .. }
        | Message::BlockTxs { .. }
        | Message::NotFound(_)
        | Message::CompactBlocks(_)) => {
            if !resolve(sh, id, m) {
                sh.penalize(id, 20, "unsolicited response");
            }
        }
        Message::NewBlock(header) => {
            // The claim is raised only after the header passes its checks.
            sh.queue_announce(id, header);
        }
        Message::TxStem(tx) => {
            let txid = tx.txid();
            let now = Instant::now();
            let fresh = {
                let mut st = sh.state.lock();
                let allowed = st
                    .peers
                    .get_mut(&id)
                    .is_some_and(|p| p.stem_budget.try_take(1.0));
                if !allowed {
                    drop(st);
                    sh.penalize(id, 10, "stem flood");
                    return Ok(());
                }
                let dup = st.seen.contains_key(&txid)
                    || st.seen_stem.contains_key(&txid)
                    || st.stempool.contains_key(&txid);
                if !dup {
                    st.seen_stem.insert(txid, now);
                }
                !dup
            };
            sh.check_fee_filter(id, tx.fee_per_kib());
            if fresh {
                sh.emit(NetEvent::Tx {
                    peer: id,
                    tx: Box::new(tx),
                    stem: true,
                });
            }
        }
        Message::FeeFilter(rate) => {
            if let Some(p) = sh.state.lock().peers.get_mut(&id) {
                p.fee_filter = rate;
            }
        }
        Message::AggSubtreeProof {
            tx_merkle_root,
            total_fee,
            tx_ids,
            proof_bytes,
        } => {
            sh.emit(NetEvent::AggSubtreeProof {
                peer: id,
                tx_merkle_root,
                total_fee,
                tx_ids,
                proof_bytes,
            });
        }
        Message::GetChainProof { height } => {
            let reply = sh
                .chain_call(move |c| c.chain_proof(height))
                .await
                .flatten();
            if let Some((tip_height, tip_hash, proof_bytes)) = reply {
                let encoded = Message::ChainProof {
                    height: tip_height,
                    tip_hash,
                    proof_bytes,
                }
                .encode();
                pace(sh, id, encoded.len()).await;
                let _ = out.send(encoded).await;
            }
        }
        Message::ChainProof {
            height,
            tip_hash,
            proof_bytes,
        } => {
            sh.emit(NetEvent::ChainProof {
                peer: id,
                height,
                tip_hash,
                proof_bytes,
            });
        }
        Message::InvTx(ids) => {
            let candidates: Vec<Hash48> = {
                let mut st = sh.state.lock();
                if let Some(p) = st.peers.get_mut(&id) {
                    ids.iter().for_each(|t| p.knows(*t));
                }
                let mut fresh = Vec::new();
                for t in ids {
                    if st.seen.contains_key(&t) {
                        continue;
                    }
                    if st.inflight.contains_key(&t) {
                        st.add_alternate(t, id);
                    } else {
                        fresh.push(t);
                    }
                }
                fresh
            };
            if candidates.is_empty() {
                return Ok(());
            }
            let want: Vec<Hash48> = sh
                .chain_call(move |c| candidates.into_iter().filter(|t| !c.has_tx(t)).collect())
                .await
                .unwrap_or_default();
            let deadline = Instant::now() + INFLIGHT_TTL;
            let mut requests = Vec::new();
            {
                let mut st = sh.state.lock();
                let room = st
                    .peers
                    .get(&id)
                    .map_or(0, |p| {
                        MAX_REQUESTED_PER_PEER.saturating_sub(p.requested_txs.len())
                    })
                    .min(MAX_INFLIGHT.saturating_sub(st.inflight.len()));
                let mut fresh = Vec::new();
                for t in want {
                    if st.inflight.contains_key(&t) {
                        st.add_alternate(t, id);
                    } else if fresh.len() < room {
                        fresh.push(t);
                    }
                }
                let want = fresh;
                for t in &want {
                    st.inflight.insert(*t, deadline);
                }
                if let Some(p) = st.peers.get_mut(&id) {
                    let floor = p.filter_floor();
                    for t in &want {
                        p.requested_txs.insert(*t, (deadline, floor));
                    }
                }
                for chunk in want.chunks(MAX_GET_TXS) {
                    requests.push(Message::GetTxs(chunk.to_vec()));
                }
            }
            for r in requests {
                send(out, r).await?;
            }
        }
        Message::GetTxs(ids) => {
            let txs = sh
                .chain_call(move |c| {
                    let mut bytes = 0usize;
                    let mut v = Vec::new();
                    for t in ids {
                        if let Some(tx) = c.mempool_tx(&t) {
                            bytes += tx.weight() as usize;
                            if bytes > MAX_TXS_BYTES && !v.is_empty() {
                                break;
                            }
                            v.push(tx);
                        }
                    }
                    v
                })
                .await
                .unwrap_or_default();
            pace(sh, id, txs.iter().map(|t| t.weight() as usize).sum()).await;
            send(out, Message::Txs(txs)).await?;
        }
        Message::Txs(txs) => {
            let now = Instant::now();
            let mut deliver = Vec::new();
            let mut unsolicited = false;
            // Only its own announcements bind a peer; a tx fetched from it as
            // a fallback for another announcer (floor 0) never costs score.
            let mut below_filter = false;
            {
                let mut st = sh.state.lock();
                for tx in txs {
                    let txid = tx.txid();
                    let Some((_, floor)) = st
                        .peers
                        .get_mut(&id)
                        .and_then(|p| p.requested_txs.remove(&txid))
                    else {
                        unsolicited = true;
                        continue;
                    };
                    below_filter |= tx.fee_per_kib() < floor;
                    st.inflight.remove(&txid);
                    st.alternates.remove(&txid);
                    st.stempool.remove(&txid);
                    st.dandelion.seen_fluffed(&txid);
                    if st.seen.contains_key(&txid) {
                        continue;
                    }
                    st.mark_seen(txid, now);
                    deliver.push(tx);
                }
            }
            if unsolicited {
                sh.penalize(id, 20, "unsolicited transaction");
            }
            if below_filter {
                sh.penalize(id, FILTER_PENALTY, "ignored fee filter");
            }
            for tx in deliver {
                sh.emit(NetEvent::Tx {
                    peer: id,
                    tx: Box::new(tx),
                    stem: false,
                });
            }
        }
        Message::GetPeers => {
            let sample = {
                let mut st = sh.state.lock();
                let recent = st
                    .peers
                    .get(&id)
                    .and_then(|p| p.last_get_peers)
                    .is_some_and(|t| t.elapsed() < Duration::from_secs(600));
                if recent {
                    None
                } else {
                    let mut ours = None;
                    let mut via = Via::Clearnet;
                    if let Some(p) = st.peers.get_mut(&id) {
                        p.last_get_peers = Some(Instant::now());
                        ours = sh.advertised_to(p.inbound, &p.addr);
                        via = sh.via(p.inbound, &p.addr);
                    }
                    let mut v = st.peers_reply(via, sh.cfg.advertise.as_ref(), Instant::now());
                    if let Some(a) = ours {
                        v.insert(0, a);
                        v.truncate(PEERS_REPLY);
                    }
                    Some(v)
                }
            };
            if let Some(v) = sample {
                send(out, Message::Peers(v)).await?;
            }
        }
        Message::Peers(list) => {
            let expected = {
                let mut st = sh.state.lock();
                let via = st.peers.get_mut(&id).and_then(|p| {
                    std::mem::take(&mut p.peers_requested).then(|| sh.via(p.inbound, &p.addr))
                });
                let expected = via.is_some();
                if let Some(via) = via {
                    let now = unix_now();
                    for a in list
                        .into_iter()
                        .take(MAX_PEERS)
                        .filter(PeerAddr::is_routable)
                    {
                        st.book.add(a, now, via);
                    }
                }
                expected
            };
            if !expected {
                sh.penalize(id, 10, "unsolicited peers");
            }
        }
    }
    Ok(())
}

#[cfg(test)]
impl super::NetHandle {
    /// Handles `msg` as if sent by registered peer `id`; returns the replies.
    pub(crate) async fn test_handle(&self, id: PeerId, msg: Message) -> Vec<Message> {
        let (out, mut rx) = mpsc::channel(64);
        let _ = handle(&self.shared, id, &out, msg).await;
        drop(out);
        let mut replies = Vec::new();
        while let Some(f) = rx.recv().await {
            replies.extend(Message::decode(&f).ok());
        }
        replies
    }
}
