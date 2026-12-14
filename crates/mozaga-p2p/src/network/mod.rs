//! Connection management, relay and discovery.

mod peer;
mod sync;

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use mozaga_crypto::rng::random_array;
use mozaga_primitives::{Hash48, Header, InvalidBlockEvidence, Transaction};
use num_bigint::BigUint;
use parking_lot::Mutex;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Notify, Semaphore, mpsc, oneshot, watch};
use tracing::{debug, info, warn};

use crate::addr::{AddrBook, PeerAddr, Via, ip_group};
use crate::budget::Bucket;
use crate::dandelion::{Dandelion, Route};
use crate::handshake::{LocalIdentity, NetworkId, initiate, respond};
use crate::wire::{MAX_GET_TXS, MAX_INV, Message, Status};
use crate::{
    ChainStatus, ChainView, NetConfig, NetEvent, P2pError, PeerId, PeerInfo, PeerTip, StemOutcome,
    socks,
};

const OUT_QUEUE: usize = 8;
const KNOWN_TXS_CAP: usize = 8192;
const SEEN_TTL: Duration = Duration::from_secs(1200);
const SEEN_CAP: usize = 200_000;
const INFLIGHT_TTL: Duration = Duration::from_secs(60);
/// Retry delay when every announcer of a tx is busy.
const REASSIGN_RETRY: Duration = Duration::from_secs(10);
/// Undelivered tx requests per peer.
const MAX_REQUESTED_PER_PEER: usize = 2048;
/// Undelivered tx requests across all peers.
const MAX_INFLIGHT: usize = 50_000;
/// Backup announcers kept per in-flight tx, asked in turn if the first
/// doesn't deliver.
const MAX_ALTERNATES: usize = 4;
/// Block announcements per peer waiting in the sync queue.
const MAX_ANNOUNCES_PER_PEER: usize = 4;
/// How long a departed peer's score is kept, so late penalties still ban.
const DEPARTED_TTL: Duration = Duration::from_secs(600);
const DEPARTED_CAP: usize = 1024;
const BAN_SCORE: i32 = -100;
const BOOK_MAX: usize = 4096;
const BOOK_PER_GROUP: usize = 32;
const PEERS_REPLY: usize = 250;
/// A raised fee filter is announced within this many seconds (plus a tick).
const FILTER_RISE_SECS: u64 = 30;
/// A lowered one waits 1-10 minutes, so peers can't watch the pool drain.
const FILTER_FALL_SECS: (u64, u64) = (60, 600);
/// Txs below a filter we sent at least this long ago count against the sender.
const FILTER_GRACE: Duration = Duration::from_secs(60);
const FILTER_PENALTY: i32 = 2;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum BanKey {
    Id(PeerId),
    Ip(IpAddr),
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Expect {
    Headers,
    BlockHead(Hash48),
    BlockTxs(Hash48),
    CompactBlocks,
}

impl Expect {
    /// Replies without a hash key are matched strictly in TCP FIFO order, so
    /// cancelled requests must remain until their reply arrives (or expires)
    /// to avoid delivering a stale reply to a later request.
    pub(crate) fn is_positional(&self) -> bool {
        matches!(self, Self::Headers | Self::CompactBlocks)
    }
}

#[derive(Debug)]
struct Pending {
    expect: Expect,
    tx: oneshot::Sender<Message>,
    deadline: Instant,
}

#[derive(Debug)]
struct Peer {
    addr: PeerAddr,
    inbound: bool,
    fixed: bool,
    out: mpsc::Sender<Vec<u8>>,
    kill: Option<oneshot::Sender<()>>,
    status: Option<Status>,
    pending: Vec<Pending>,
    score: i32,
    connected: Instant,
    ping: Option<(u64, Instant)>,
    rtt: Option<Duration>,
    header_budget: Bucket,
    serve_budget: Bucket,
    msg_budget: Bucket,
    stem_budget: Bucket,
    known_txs: HashSet<Hash48>,
    /// Deadline, and the filter its announcement had to meet (0 for none).
    requested_txs: HashMap<Hash48, (Instant, u64)>,
    inv_queue: Vec<Hash48>,
    peers_requested: bool,
    last_get_peers: Option<Instant>,
    /// Fraud proofs received on this connection.
    evidence_received: u64,
    /// Highest total work of a PoW-checked header from this peer. Claims in
    /// `status` are only used to pick whom to ask.
    verified_work: Option<BigUint>,
    /// Hash of that header.
    verified_tip: Option<Hash48>,
    /// Announcements from this peer waiting in the sync queue.
    announces: usize,
    /// Highest-work `NewBlock` that arrived while `announces` was at its cap,
    /// promoted as soon as a slot frees so a burst never drops the newest tip.
    pending_announce: Option<Header>,
    /// Its fee filter per KiB; 0 until it sends one.
    fee_filter: u64,
    /// Our filter as last sent to it, and when.
    sent_filter: Option<(u64, Instant)>,
    /// When our changed filter is due to be sent.
    filter_due: Option<Instant>,
}

/// Recently disconnected peer, kept so a late penalty (fraud proofs are
/// checked after the fact) can still ban it.
#[derive(Debug)]
struct Departed {
    ip: Option<IpAddr>,
    score: i32,
    at: Instant,
}

impl Peer {
    fn knows(&mut self, txid: Hash48) {
        if self.known_txs.len() >= KNOWN_TXS_CAP {
            self.known_txs.clear();
        }
        self.known_txs.insert(txid);
    }

    /// Our filter if it was sent long enough ago to have arrived; else 0.
    fn filter_floor(&self) -> u64 {
        self.sent_filter
            .filter(|(_, at)| at.elapsed() >= FILTER_GRACE)
            .map_or(0, |(f, _)| f)
    }

    fn info(&self, id: PeerId) -> PeerInfo {
        PeerInfo {
            id: id.to_string(),
            addr: self.addr.to_string(),
            inbound: self.inbound,
            height: self.status.as_ref().map_or(0, |s| s.height),
            user_agent: self
                .status
                .as_ref()
                .map(|s| s.user_agent.clone())
                .unwrap_or_default(),
            score: self.score,
            connected_secs: self.connected.elapsed().as_secs(),
            ping_ms: self.rtt.map(|d| d.as_millis() as u64),
        }
    }
}

#[derive(Debug)]
struct State {
    peers: HashMap<PeerId, Peer>,
    /// Startup grace or a header download, before verified work is available.
    checking_headers: bool,
    bans: HashMap<BanKey, Instant>,
    book: AddrBook,
    dialing: HashSet<PeerAddr>,
    backoff: HashMap<PeerAddr, Instant>,
    self_addrs: HashSet<PeerAddr>,
    dandelion: Dandelion,
    stempool: HashMap<Hash48, Transaction>,
    seen: HashMap<Hash48, Instant>,
    seen_stem: HashMap<Hash48, Instant>,
    inflight: HashMap<Hash48, Instant>,
    alternates: HashMap<Hash48, Vec<PeerId>>,
    /// Stem txs waiting for a successor to take them, with their source peer
    /// (`None`: local).
    held: HashMap<Hash48, Option<PeerId>>,
    departed: HashMap<PeerId, Departed>,
    /// Inbound handshakes in progress, per IP and per network group.
    pending_ips: HashMap<IpAddr, usize>,
    pending_groups: HashMap<Vec<u8>, usize>,
    /// First time compact sync was refused for lack of a confirming witness.
    unconfirmed_since: Option<Instant>,
    /// Witnesses whose dispute settled without more work, and when they may
    /// be heard again.
    disputed: HashMap<PeerId, Instant>,
    handshakes: Bucket,
    rng: u64,
    /// Cached `Peers` replies for clearnet and overlay, with rebuild times.
    peers_replies: [Option<(Instant, Vec<PeerAddr>)>; 2],
    /// Our fee filter, a [`crate::fee_filter_level`].
    fee_filter: u64,
}

impl State {
    /// `Peers` reply for `via`. Rebuilt at random 21-27h intervals (as in
    /// Bitcoin Core) or early while the book offers more, so re-asking doesn't
    /// reveal new addresses.
    fn peers_reply(
        &mut self,
        via: Via,
        advertise: Option<&PeerAddr>,
        now: Instant,
    ) -> Vec<PeerAddr> {
        let mut offer = None;
        let fresh = match &self.peers_replies[via as usize] {
            Some((until, v)) if now < *until => {
                v.len() >= PEERS_REPLY || {
                    let mut o = self.book.sample(PEERS_REPLY, unix_now(), via);
                    o.retain(|x| Some(x) != advertise);
                    let complete = v.len() >= o.len();
                    offer = Some(o);
                    complete
                }
            }
            _ => false,
        };
        if !fresh {
            let v = offer.unwrap_or_else(|| {
                let mut v = self.book.sample(PEERS_REPLY, unix_now(), via);
                v.retain(|x| Some(x) != advertise);
                v
            });
            let secs = 21 * 3600 + self.next_rand() % (6 * 3600);
            self.peers_replies[via as usize] = Some((now + Duration::from_secs(secs), v));
        }
        self.peers_replies[via as usize]
            .as_ref()
            .map(|(_, v)| v.clone())
            .unwrap_or_default()
    }

    /// `id` also announced in-flight `txid`. Outbound peers go first and evict
    /// inbound ones when the list is full.
    fn add_alternate(&mut self, txid: Hash48, id: PeerId) {
        let outbound = self.peers.get(&id).is_some_and(|p| !p.inbound);
        let peers = &self.peers;
        let alts = self.alternates.entry(txid).or_default();
        if alts.contains(&id) {
            return;
        }
        if alts.len() < MAX_ALTERNATES {
            if outbound {
                alts.insert(0, id);
            } else {
                alts.push(id);
            }
        } else if outbound
            && let Some(i) = alts
                .iter()
                .rposition(|a| peers.get(a).is_none_or(|p| p.inbound))
        {
            alts.remove(i);
            alts.insert(0, id);
        }
    }

    /// Re-requests `txids` (expired or peer gone) from the next announcer.
    /// If all are at their cap, the txid stays in flight and is retried.
    fn reassign(&mut self, txids: impl IntoIterator<Item = Hash48>, now: Instant) {
        let deadline = now + INFLIGHT_TTL;
        let mut batches: HashMap<PeerId, Vec<Hash48>> = HashMap::new();
        for txid in txids {
            self.inflight.remove(&txid);
            let Some(mut alts) = self.alternates.remove(&txid) else {
                continue;
            };
            alts.retain(|a| self.peers.contains_key(a));
            let free = alts.iter().position(|a| {
                self.peers
                    .get(a)
                    .is_some_and(|p| p.requested_txs.len() < MAX_REQUESTED_PER_PEER)
            });
            match free {
                Some(i) => {
                    let next = alts.remove(i);
                    if let Some(p) = self.peers.get_mut(&next) {
                        p.requested_txs.insert(txid, (deadline, 0));
                    }
                    self.inflight.insert(txid, deadline);
                    batches.entry(next).or_default().push(txid);
                }
                None if !alts.is_empty() => {
                    self.inflight.insert(txid, now + REASSIGN_RETRY);
                }
                None => {}
            }
            if !alts.is_empty() {
                self.alternates.insert(txid, alts);
            }
        }
        for (id, ids) in batches {
            if let Some(p) = self.peers.get(&id) {
                for chunk in ids.chunks(MAX_GET_TXS) {
                    let _ = p.out.try_send(Message::GetTxs(chunk.to_vec()).encode());
                }
            }
        }
    }

    fn remember_departed(&mut self, id: PeerId, ip: Option<IpAddr>, score: i32, now: Instant) {
        if self.departed.len() >= DEPARTED_CAP {
            self.departed
                .retain(|_, d| now.saturating_duration_since(d.at) < DEPARTED_TTL);
            if self.departed.len() >= DEPARTED_CAP
                && let Some(oldest) = self
                    .departed
                    .iter()
                    .min_by_key(|(_, d)| d.at)
                    .map(|(k, _)| *k)
            {
                self.departed.remove(&oldest);
            }
        }
        self.departed.insert(id, Departed { ip, score, at: now });
    }

    fn next_rand(&mut self) -> u64 {
        // xorshift64*, only for trickle timing and ping nonces.
        self.rng ^= self.rng >> 12;
        self.rng ^= self.rng << 25;
        self.rng ^= self.rng >> 27;
        self.rng.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    fn is_banned(&self, key: &BanKey, now: Instant) -> bool {
        self.bans.get(key).is_some_and(|t| *t > now)
    }

    fn outbound_ids(&self) -> Vec<PeerId> {
        self.peers
            .iter()
            .filter(|(_, p)| !p.inbound)
            .map(|(id, _)| *id)
            .collect()
    }

    fn mark_seen(&mut self, txid: Hash48, now: Instant) {
        if self.seen.len() >= SEEN_CAP {
            self.seen
                .retain(|_, t| now.saturating_duration_since(*t) < SEEN_TTL / 4);
        }
        self.seen.insert(txid, now);
    }

    /// Sends our fee filter to peers whose copy is stale once their random
    /// delay has passed: soon when it rose, later when it fell.
    fn send_fee_filters(&mut self, now: Instant) {
        let ours = self.fee_filter;
        let rands: Vec<u64> = (0..self.peers.len()).map(|_| self.next_rand()).collect();
        for (p, r) in self.peers.values_mut().zip(rands) {
            let sent = p.sent_filter.map_or(0, |(f, _)| f);
            if sent == ours {
                p.filter_due = None;
                continue;
            }
            let due = *p.filter_due.get_or_insert_with(|| {
                let secs = if ours > sent {
                    r % (FILTER_RISE_SECS + 1)
                } else {
                    FILTER_FALL_SECS.0 + r % (FILTER_FALL_SECS.1 - FILTER_FALL_SECS.0 + 1)
                };
                now + Duration::from_secs(secs)
            });
            if now >= due && p.out.try_send(Message::FeeFilter(ours).encode()).is_ok() {
                p.sent_filter = Some((ours, now));
                p.filter_due = None;
            }
        }
    }
}

pub(crate) struct Shared {
    cfg: NetConfig,
    identity: LocalIdentity,
    chain: Arc<dyn ChainView>,
    net: NetworkId,
    events: mpsc::Sender<NetEvent>,
    announce: mpsc::Sender<(PeerId, Header)>,
    sync_wake: Notify,
    /// Set when the next sync round should forget peer cooldowns.
    sync_reset: std::sync::atomic::AtomicBool,
    shutdown: watch::Sender<bool>,
    handshake_slots: Arc<Semaphore>,
    listen_addr: Option<SocketAddr>,
    state: Mutex<State>,
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn exempt(ip: IpAddr) -> bool {
    ip.is_loopback() || ip.to_canonical().is_loopback()
}

impl Shared {
    async fn chain_call<T: Send + 'static>(
        self: &Arc<Self>,
        f: impl FnOnce(&dyn ChainView) -> T + Send + 'static,
    ) -> Option<T> {
        let chain = Arc::clone(&self.chain);
        tokio::task::spawn_blocking(move || f(chain.as_ref()))
            .await
            .ok()
    }

    async fn local_status(self: &Arc<Self>) -> Option<ChainStatus> {
        self.chain_call(|c| c.status()).await
    }

    fn emit(&self, ev: NetEvent) {
        use tokio::sync::mpsc::error::TrySendError;
        match self.events.try_send(ev) {
            Ok(()) => {}
            Err(TrySendError::Full(ev)) => warn!(
                "node event queue full; dropping {:?}",
                std::mem::discriminant(&ev)
            ),
            // The node is shutting down.
            Err(TrySendError::Closed(ev)) => debug!(
                "node event queue closed; dropping {:?}",
                std::mem::discriminant(&ev)
            ),
        }
    }

    fn penalize(&self, id: PeerId, points: i32, reason: &str) {
        let mut st = self.state.lock();
        let now = Instant::now();
        let ban_until = now + Duration::from_secs(self.cfg.ban_secs);
        let (score, ip) = if let Some(p) = st.peers.get_mut(&id) {
            p.score -= points;
            (p.score, p.addr.ip())
        } else if let Some(d) = st.departed.get_mut(&id) {
            d.score -= points;
            (d.score, d.ip)
        } else {
            return;
        };
        debug!(peer = %id, points, reason, score, "penalized");
        if score > BAN_SCORE {
            return;
        }
        warn!(peer = %id, ip = ?ip, reason, "banning peer");
        if let Some(k) = st.peers.get_mut(&id).and_then(|p| p.kill.take()) {
            let _ = k.send(());
        }
        st.departed.remove(&id);
        st.bans.insert(BanKey::Id(id), ban_until);
        if let Some(ip) = ip.filter(|ip| !exempt(*ip)) {
            st.bans.insert(BanKey::Ip(ip), ban_until);
        }
    }

    /// Penalizes `id` for relaying a tx paying `rate` if that's below a
    /// filter we sent it long enough ago for it to have arrived.
    fn check_fee_filter(&self, id: PeerId, rate: u64) {
        let floor = self
            .state
            .lock()
            .peers
            .get(&id)
            .map_or(0, Peer::filter_floor);
        if rate < floor {
            self.penalize(id, FILTER_PENALTY, "ignored fee filter");
        }
    }

    /// Cheap inbound check before the handshake. Pending handshakes count toward
    /// the per-IP and per-group limits, checked before the rate token is spent,
    /// so one origin can't hold every slot.
    fn admit_inbound(self: &Arc<Self>, ip: IpAddr) -> Option<HandshakeGuard> {
        let canonical = ip.to_canonical();
        let mut st = self.state.lock();
        let now = Instant::now();
        if st.is_banned(&BanKey::Ip(ip), now) || st.is_banned(&BanKey::Ip(canonical), now) {
            return None;
        }
        let inbound: Vec<IpAddr> = st
            .peers
            .values()
            .filter(|p| p.inbound)
            .filter_map(|p| p.addr.ip())
            .map(|a| a.to_canonical())
            .collect();
        if inbound.len() >= self.cfg.max_inbound {
            return None;
        }
        let tracked = !exempt(ip);
        let group = ip_group(canonical);
        if tracked {
            let same_ip = inbound.iter().filter(|a| **a == canonical).count()
                + st.pending_ips.get(&canonical).copied().unwrap_or(0);
            let same_group = inbound.iter().filter(|a| ip_group(**a) == group).count()
                + st.pending_groups.get(&group).copied().unwrap_or(0);
            if same_ip >= self.cfg.max_inbound_per_ip
                || same_group >= self.cfg.max_inbound_per_group
            {
                return None;
            }
        }
        if !st.handshakes.try_take(1.0) {
            return None;
        }
        if tracked {
            *st.pending_ips.entry(canonical).or_default() += 1;
            *st.pending_groups.entry(group).or_default() += 1;
        }
        Some(HandshakeGuard {
            sh: Arc::clone(self),
            ip: tracked.then_some(canonical),
        })
    }

    fn register(
        &self,
        id: PeerId,
        addr: &PeerAddr,
        inbound: bool,
        fixed: bool,
        out: mpsc::Sender<Vec<u8>>,
        kill: oneshot::Sender<()>,
    ) -> Result<PeerInfo, &'static str> {
        let mut st = self.state.lock();
        let now = Instant::now();
        if st.is_banned(&BanKey::Id(id), now) {
            return Err("banned");
        }
        if st.peers.contains_key(&id) {
            return Err("duplicate connection");
        }
        if inbound && st.peers.values().filter(|p| p.inbound).count() >= self.cfg.max_inbound {
            return Err("inbound slots full");
        }
        let per_min = self.cfg.header_checks_per_min;
        let score = st.departed.remove(&id).map_or(0, |d| d.score);
        let peer = Peer {
            addr: addr.clone(),
            inbound,
            fixed,
            out,
            kill: Some(kill),
            status: None,
            pending: Vec::new(),
            score,
            connected: now,
            ping: None,
            rtt: None,
            header_budget: Bucket::new(per_min, per_min / 60.0),
            serve_budget: Bucket::new(
                self.cfg.serve_bytes_per_sec * 4.0,
                self.cfg.serve_bytes_per_sec,
            ),
            msg_budget: Bucket::new(1000.0, 200.0),
            stem_budget: Bucket::new(60.0, 1.0),
            known_txs: HashSet::new(),
            requested_txs: HashMap::new(),
            inv_queue: Vec::new(),
            peers_requested: false,
            last_get_peers: None,
            evidence_received: 0,
            verified_work: None,
            verified_tip: None,
            announces: 0,
            pending_announce: None,
            fee_filter: 0,
            sent_filter: None,
            filter_due: None,
        };
        let info = peer.info(id);
        st.peers.insert(id, peer);
        if !inbound {
            let outbound = st.outbound_ids();
            st.dandelion.maintain(&outbound, now);
        }
        Ok(info)
    }

    fn unregister(&self, id: PeerId) {
        let mut st = self.state.lock();
        let now = Instant::now();
        if let Some(p) = st.peers.remove(&id) {
            st.reassign(p.requested_txs.into_keys(), now);
            st.remember_departed(id, p.addr.ip(), p.score, now);
            if !p.inbound {
                let outbound = st.outbound_ids();
                st.dandelion.maintain(&outbound, now);
            }
        }
    }

    /// Queues a `NewBlock` announcement for `peer`, bounding in-flight items
    /// to `MAX_ANNOUNCES_PER_PEER` while retaining the highest-work overflow
    /// header so a burst never drops the peer's newest tip.
    fn queue_announce(&self, peer: PeerId, header: Header) {
        let send = {
            let mut st = self.state.lock();
            let Some(p) = st.peers.get_mut(&peer) else {
                return;
            };
            if p.announces < MAX_ANNOUNCES_PER_PEER {
                p.announces += 1;
                true
            } else {
                if p.pending_announce
                    .as_ref()
                    .is_none_or(|cur| header.total_work > cur.total_work)
                {
                    p.pending_announce = Some(header);
                }
                return;
            }
        };
        if send && self.announce.try_send((peer, header)).is_err() {
            self.release_announce(peer);
        }
    }

    /// Frees one of `peer`'s announcement queue slots and promotes any stashed
    /// overflow tip header.
    fn release_announce(&self, peer: PeerId) {
        let promoted = {
            let mut st = self.state.lock();
            let Some(p) = st.peers.get_mut(&peer) else {
                return;
            };
            p.announces = p.announces.saturating_sub(1);
            if p.announces < MAX_ANNOUNCES_PER_PEER
                && let Some(header) = p.pending_announce.take()
            {
                p.announces += 1;
                Some(header)
            } else {
                None
            }
        };
        if let Some(header) = promoted
            && let Err(err) = self.announce.try_send((peer, header))
        {
            let (_, header) = match err {
                mpsc::error::TrySendError::Full(v) | mpsc::error::TrySendError::Closed(v) => v,
            };
            let mut st = self.state.lock();
            if let Some(p) = st.peers.get_mut(&peer) {
                p.announces = p.announces.saturating_sub(1);
                if p.pending_announce
                    .as_ref()
                    .is_none_or(|cur| header.total_work > cur.total_work)
                {
                    p.pending_announce = Some(header);
                }
            }
        }
    }

    async fn connect_stream(&self, addr: &PeerAddr) -> Result<TcpStream, P2pError> {
        if let Some(proxy) = self.cfg.proxy {
            return socks::connect(proxy, addr, true).await;
        }
        match addr {
            PeerAddr::Ip(a) if !self.cfg.overlay_only => {
                let s = TcpStream::connect(a).await.map_err(P2pError::io)?;
                let _ = s.set_nodelay(true);
                Ok(s)
            }
            PeerAddr::Ip(_) => Err(P2pError::Config("clearnet disabled".into())),
            _ => match self.cfg.overlay_proxy {
                Some(proxy) => socks::connect(proxy, addr, true).await,
                None => Err(P2pError::Config("no proxy for overlay address".into())),
            },
        }
    }

    /// Inbound loopback is the overlay daemon if we advertise an overlay address.
    fn via_overlay(&self, remote: IpAddr) -> bool {
        exempt(remote)
            && self
                .cfg
                .advertise
                .as_ref()
                .is_some_and(|a| a.ip().is_none())
    }

    /// Anonymous: inbound via the overlay, or outbound via a proxy or to an
    /// overlay address.
    fn anonymous(&self, inbound: bool, addr: &PeerAddr) -> bool {
        if inbound {
            addr.ip().is_some_and(|ip| self.via_overlay(ip))
        } else {
            self.cfg.proxy.is_some() || addr.ip().is_none()
        }
    }

    /// Which side's address gossip this connection may hear and add to.
    fn via(&self, inbound: bool, addr: &PeerAddr) -> Via {
        if self.anonymous(inbound, addr) {
            Via::Overlay
        } else {
            Via::Clearnet
        }
    }

    /// Listen address we may reveal here: overlay only to anonymous peers,
    /// clearnet only to clearnet peers, so no peer learns both.
    fn advertised_to(&self, inbound: bool, addr: &PeerAddr) -> Option<PeerAddr> {
        let a = self.cfg.advertise.clone()?;
        (self.anonymous(inbound, addr) == a.ip().is_none()).then_some(a)
    }

    fn can_reach(&self, addr: &PeerAddr) -> bool {
        match addr {
            PeerAddr::Ip(_) => !self.cfg.overlay_only || self.cfg.proxy.is_some(),
            _ => self.cfg.proxy.is_some() || self.cfg.overlay_proxy.is_some(),
        }
    }
}

/// Admitted inbound handshake; frees its per-IP count on drop.
struct HandshakeGuard {
    sh: Arc<Shared>,
    ip: Option<IpAddr>,
}

impl Drop for HandshakeGuard {
    fn drop(&mut self) {
        let Some(ip) = self.ip else {
            return;
        };
        let mut st = self.sh.state.lock();
        fn release<K: Eq + std::hash::Hash>(m: &mut HashMap<K, usize>, k: K) {
            if let Some(n) = m.get_mut(&k) {
                *n -= 1;
                if *n == 0 {
                    m.remove(&k);
                }
            }
        }
        release(&mut st.pending_ips, ip);
        release(&mut st.pending_groups, ip_group(ip));
    }
}

/// Starts the listener, dialer, sync driver and maintenance tasks.
pub async fn start(
    cfg: NetConfig,
    identity: LocalIdentity,
    chain: Arc<dyn ChainView>,
) -> Result<(NetHandle, mpsc::Receiver<NetEvent>), P2pError> {
    cfg.validate()?;
    let net = chain.network();
    let listener = match cfg.listen {
        Some(a) => Some(TcpListener::bind(a).await.map_err(P2pError::io)?),
        None => None,
    };
    let listen_addr = listener.as_ref().and_then(|l| l.local_addr().ok());
    let mut book = match &cfg.addr_book {
        Some(p) => AddrBook::load(p, BOOK_MAX, BOOK_PER_GROUP),
        None => AddrBook::new(BOOK_MAX, BOOK_PER_GROUP),
    };
    let now = unix_now();
    for s in &cfg.seeds {
        for via in Via::BOTH {
            book.add(s.clone(), now, via);
        }
    }
    let seed = random_array::<32>().map_err(P2pError::crypto)?;
    let rng = u64::from_le_bytes(random_array::<8>().map_err(P2pError::crypto)?) | 1;
    let (events, events_rx) = mpsc::channel(4096);
    let (announce, announce_rx) = mpsc::channel(256);
    let (shutdown, _) = watch::channel(false);
    let state = State {
        peers: HashMap::new(),
        checking_headers: true,
        bans: HashMap::new(),
        book,
        dialing: HashSet::new(),
        backoff: HashMap::new(),
        self_addrs: HashSet::new(),
        dandelion: Dandelion::new(cfg.dandelion.clone(), seed),
        stempool: HashMap::new(),
        seen: HashMap::new(),
        seen_stem: HashMap::new(),
        inflight: HashMap::new(),
        alternates: HashMap::new(),
        held: HashMap::new(),
        departed: HashMap::new(),
        pending_ips: HashMap::new(),
        pending_groups: HashMap::new(),
        unconfirmed_since: None,
        disputed: HashMap::new(),
        handshakes: Bucket::new(cfg.handshakes_per_sec * 2.0, cfg.handshakes_per_sec),
        rng,
        peers_replies: [None, None],
        fee_filter: crate::fee_filter_level(chain.min_fee_per_kib()),
    };
    let shared = Arc::new(Shared {
        handshake_slots: Arc::new(Semaphore::new(cfg.max_pending_handshakes)),
        cfg,
        identity,
        chain,
        net,
        events,
        announce,
        sync_wake: Notify::new(),
        sync_reset: Default::default(),
        shutdown,
        listen_addr,
        state: Mutex::new(state),
    });
    if let Some(l) = listener {
        info!(addr = ?listen_addr, id = %shared.identity.id(), "p2p listening");
        tokio::spawn(listen_loop(Arc::clone(&shared), l));
    }
    tokio::spawn(dial_loop(Arc::clone(&shared)));
    tokio::spawn(maintenance_loop(Arc::clone(&shared)));
    tokio::spawn(trickle_loop(Arc::clone(&shared)));
    tokio::spawn(sync::sync_loop(Arc::clone(&shared), announce_rx));
    Ok((NetHandle { shared }, events_rx))
}

async fn listen_loop(sh: Arc<Shared>, listener: TcpListener) {
    let mut stop = sh.shutdown.subscribe();
    loop {
        let (stream, remote) = tokio::select! {
            r = listener.accept() => match r {
                Ok(x) => x,
                Err(e) => {
                    warn!("accept failed: {e}");
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    continue;
                }
            },
            _ = stop.changed() => return,
        };
        // Slot first, so a connection refused for lack of one spends no rate token.
        let Ok(permit) = Arc::clone(&sh.handshake_slots).try_acquire_owned() else {
            continue;
        };
        let Some(guard) = sh.admit_inbound(remote.ip()) else {
            continue;
        };
        let sh = Arc::clone(&sh);
        tokio::spawn(async move {
            let _ = stream.set_nodelay(true);
            let identity = if sh.via_overlay(remote.ip()) {
                sh.identity.overlay()
            } else {
                &sh.identity
            };
            let res =
                tokio::time::timeout(sh.cfg.handshake_timeout, respond(stream, identity, sh.net))
                    .await;
            drop(permit);
            drop(guard);
            match res {
                // Our clearnet and overlay identities are both us.
                Ok(Ok(sess)) if sh.identity.is_self(sess.peer) => {
                    debug!(%remote, "inbound connection from ourselves");
                }
                Ok(Ok(sess)) => peer::run(sh, sess, PeerAddr::Ip(remote), true, false).await,
                Ok(Err(e)) => debug!(%remote, "inbound handshake failed: {e}"),
                Err(_) => debug!(%remote, "inbound handshake timed out"),
            }
        });
    }
}

async fn dial(sh: Arc<Shared>, addr: PeerAddr, fixed: bool) {
    let hs_timeout = sh.cfg.handshake_timeout;
    let res = tokio::time::timeout(hs_timeout * 3, async {
        // On anonymous paths a long-term key would link our connections, so
        // use a fresh one.
        let identity = if sh.anonymous(false, &addr) {
            tokio::task::spawn_blocking(LocalIdentity::ephemeral)
                .await
                .map_err(|_| P2pError::Protocol("worker panicked"))??
        } else {
            sh.identity.clone()
        };
        let stream = sh.connect_stream(&addr).await?;
        let sess = tokio::time::timeout(hs_timeout, initiate(stream, &identity, sh.net))
            .await
            .map_err(|_| P2pError::Timeout)??;
        if sh.identity.is_self(sess.peer) {
            return Err(P2pError::SelfConnection);
        }
        Ok(sess)
    })
    .await
    .unwrap_or(Err(P2pError::Timeout));
    {
        let mut st = sh.state.lock();
        st.dialing.remove(&addr);
        match &res {
            Ok(_) => st.book.mark_success(&addr, unix_now()),
            Err(P2pError::SelfConnection) => {
                st.self_addrs.insert(addr.clone());
            }
            Err(_) => st.book.mark_failure(&addr),
        }
    }
    match res {
        Ok(sess) => peer::run(sh, sess, addr, false, fixed).await,
        Err(e) => debug!(%addr, "dial failed: {e}"),
    }
}

fn dial_candidates(sh: &Shared) -> Vec<(PeerAddr, bool)> {
    let mut st = sh.state.lock();
    let now = Instant::now();
    st.backoff.retain(|_, t| *t > now);
    let connected: HashSet<PeerAddr> = st.peers.values().map(|p| p.addr.clone()).collect();
    let mut out = Vec::new();
    for f in &sh.cfg.fixed_peers {
        if !connected.contains(f)
            && !st.dialing.contains(f)
            && !st.backoff.contains_key(f)
            && sh.can_reach(f)
        {
            out.push((f.clone(), true));
        }
    }
    let outbound = st.peers.values().filter(|p| !p.inbound && !p.fixed).count() + st.dialing.len();
    let want = sh.cfg.max_outbound.saturating_sub(outbound);
    if want > 0 {
        let groups: HashSet<Vec<u8>> = st
            .peers
            .values()
            .filter(|p| !p.inbound && !p.addr.ip().is_some_and(exempt))
            .map(|p| p.addr.group())
            .chain(
                st.dialing
                    .iter()
                    .filter(|a| !a.ip().is_some_and(exempt))
                    .map(PeerAddr::group),
            )
            .collect();
        let exclude = |a: &PeerAddr| {
            connected.contains(a)
                || st.dialing.contains(a)
                || st.backoff.contains_key(a)
                || st.self_addrs.contains(a)
                || Some(a) == sh.cfg.advertise.as_ref()
                || a.ip().is_some_and(|ip| st.is_banned(&BanKey::Ip(ip), now))
                || (!a.ip().is_some_and(exempt) && groups.contains(&a.group()))
                || !sh.can_reach(a)
        };
        let mut used = HashSet::new();
        for a in st.book.candidates(&exclude, want * 4) {
            if out.len() >= want + sh.cfg.fixed_peers.len() {
                break;
            }
            if a.ip().is_some_and(exempt) || used.insert(a.group()) {
                out.push((a, false));
            }
        }
    }
    for (a, fixed) in &out {
        st.dialing.insert(a.clone());
        let delay = if *fixed { 10 } else { 60 };
        st.backoff
            .insert(a.clone(), now + Duration::from_secs(delay));
    }
    out
}

async fn dial_loop(sh: Arc<Shared>) {
    let mut stop = sh.shutdown.subscribe();
    let mut tick = tokio::time::interval(Duration::from_secs(2));
    loop {
        tokio::select! {
            _ = tick.tick() => {}
            _ = stop.changed() => return,
        }
        for (addr, fixed) in dial_candidates(&sh) {
            tokio::spawn(dial(Arc::clone(&sh), addr, fixed));
        }
    }
}

async fn maintenance_loop(sh: Arc<Shared>) {
    let mut stop = sh.shutdown.subscribe();
    let mut tick = tokio::time::interval(Duration::from_secs(15));
    let mut last_save = Instant::now();
    loop {
        tokio::select! {
            _ = tick.tick() => {}
            _ = stop.changed() => {
                save_book(&sh);
                return;
            }
        }
        let min_fee = sh.chain_call(|c| c.min_fee_per_kib()).await;
        let now = Instant::now();
        let mut expired_txs = Vec::new();
        {
            let mut st = sh.state.lock();
            if let Some(m) = min_fee {
                st.fee_filter = crate::fee_filter_level(m);
            }
            st.send_fee_filters(now);
            st.bans.retain(|_, t| *t > now);
            st.seen
                .retain(|_, t| now.saturating_duration_since(*t) < SEEN_TTL);
            st.seen_stem
                .retain(|_, t| now.saturating_duration_since(*t) < SEEN_TTL);
            for p in st.peers.values_mut() {
                p.requested_txs.retain(|_, (t, _)| *t > now);
            }
            let late: Vec<Hash48> = st
                .inflight
                .iter()
                .filter(|(_, t)| **t <= now)
                .map(|(id, _)| *id)
                .collect();
            st.reassign(late, now);
            let State {
                alternates,
                inflight,
                ..
            } = &mut *st;
            alternates.retain(|id, _| inflight.contains_key(id));
            let outbound = st.outbound_ids();
            st.dandelion.maintain(&outbound, now);
            for id in st.dandelion.expired(now) {
                if let Some(tx) = st.stempool.remove(&id) {
                    expired_txs.push(tx);
                }
            }
            let State {
                stempool,
                dandelion,
                held,
                ..
            } = &mut *st;
            stempool.retain(|id, _| dandelion.is_embargoed(id));
            held.retain(|id, _| stempool.contains_key(id));
            retry_held(&mut st);
            let nonces: Vec<u64> = (0..st.peers.len()).map(|_| st.next_rand()).collect();
            let book_small = st.book.len() < BOOK_MAX / 2;
            for (p, nonce) in st.peers.values_mut().zip(nonces) {
                if p.ping.is_none() && p.out.try_send(Message::Ping(nonce).encode()).is_ok() {
                    p.ping = Some((nonce, now));
                } else if p.ping.is_some_and(|(_, t)| {
                    now.saturating_duration_since(t) > Duration::from_secs(120)
                }) && let Some(k) = p.kill.take()
                {
                    let _ = k.send(());
                }
                if book_small
                    && !p.inbound
                    && !p.peers_requested
                    && p.connected.elapsed() > Duration::from_secs(600)
                    && p.out.try_send(Message::GetPeers.encode()).is_ok()
                {
                    p.peers_requested = true;
                }
            }
        }
        for tx in expired_txs {
            debug!(txid = %hex::encode(&tx.txid()[..8]), "embargo expired; fluffing");
            sh.emit(NetEvent::EmbargoExpired(Box::new(tx)));
        }
        if last_save.elapsed() > Duration::from_secs(300) {
            save_book(&sh);
            last_save = Instant::now();
        }
    }
}

/// Re-offers held stem txs to a successor, never to their source.
fn retry_held(st: &mut State) {
    let successors = st.dandelion.successors().to_vec();
    if successors.is_empty() {
        return;
    }
    let held: Vec<(Hash48, Option<PeerId>)> = st.held.iter().map(|(t, s)| (*t, *s)).collect();
    for (txid, source) in held {
        let Some(tx) = st.stempool.get(&txid) else {
            continue;
        };
        let rate = tx.fee_per_kib();
        let msg = Message::TxStem(tx.clone()).encode();
        if successors.iter().any(|s| {
            Some(*s) != source
                && st
                    .peers
                    .get(s)
                    .is_some_and(|p| p.fee_filter <= rate && p.out.try_send(msg.clone()).is_ok())
        }) {
            st.held.remove(&txid);
        }
    }
}

fn save_book(sh: &Shared) {
    if let Some(path) = &sh.cfg.addr_book
        && let Err(e) = sh.state.lock().book.save(path)
    {
        warn!("saving address book: {e}");
    }
}

/// Flushes queued tx announcements with random per-peer delays (diffusion),
/// so the first announcer is a poor guess at the origin.
async fn trickle_loop(sh: Arc<Shared>) {
    let mut stop = sh.shutdown.subscribe();
    let mut tick = tokio::time::interval(Duration::from_millis(500));
    loop {
        tokio::select! {
            _ = tick.tick() => {}
            _ = stop.changed() => return,
        }
        let mut st = sh.state.lock();
        let coins: Vec<u64> = (0..st.peers.len()).map(|_| st.next_rand()).collect();
        for (p, coin) in st.peers.values_mut().zip(coins) {
            if p.inv_queue.is_empty() || coin % 2 == 0 {
                continue;
            }
            let n = p.inv_queue.len().min(MAX_INV);
            let batch: Vec<Hash48> = p.inv_queue.drain(..n).collect();
            let _ = p.out.try_send(Message::InvTx(batch).encode());
        }
    }
}

/// The node's interface to the network.
#[derive(Clone)]
pub struct NetHandle {
    shared: Arc<Shared>,
}

impl core::fmt::Debug for NetHandle {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("NetHandle")
            .field("id", &self.shared.identity.id())
            .finish_non_exhaustive()
    }
}

impl NetHandle {
    pub fn local_id(&self) -> PeerId {
        self.shared.identity.id()
    }

    pub fn listen_addr(&self) -> Option<SocketAddr> {
        self.shared.listen_addr
    }

    pub fn peer_count(&self) -> usize {
        self.shared.state.lock().peers.len()
    }

    pub fn peers(&self) -> Vec<PeerInfo> {
        let st = self.shared.state.lock();
        let mut v: Vec<PeerInfo> = st.peers.iter().map(|(id, p)| p.info(*id)).collect();
        v.sort_by(|a, b| a.id.cmp(&b.id));
        v
    }

    /// For reporting at genesis only. A peer claim must not pause mining or
    /// count as verified work, and stops affecting readiness after the check.
    pub fn checking_initial_headers(&self) -> bool {
        let st = self.shared.state.lock();
        st.checking_headers
            && st
                .peers
                .values()
                .any(|p| p.status.as_ref().is_some_and(|s| s.height > 0))
    }

    /// Highest PoW-checked header work from any peer, for sync status.
    /// Claims alone never count.
    pub fn best_peer_work(&self) -> Option<BigUint> {
        let st = self.shared.state.lock();
        st.peers
            .values()
            .filter_map(|p| p.verified_work.clone())
            .max()
    }

    /// Every handshaken peer's best header as far as we know it.
    pub fn peer_tips(&self) -> Vec<PeerTip> {
        let st = self.shared.state.lock();
        let mut v: Vec<PeerTip> = st
            .peers
            .iter()
            .filter_map(|(id, p)| {
                let s = p.status.as_ref()?;
                Some(PeerTip {
                    id: *id,
                    addr: p.addr.to_string(),
                    inbound: p.inbound,
                    tip: s.tip,
                    height: s.height,
                    verified_work: p.verified_work.clone(),
                    verified_tip: p.verified_tip,
                })
            })
            .collect();
        v.sort_by_key(|t| t.id);
        v
    }

    /// Runs a sync round now with every peer eligible again, e.g. after the
    /// operator selected a chain.
    pub fn resync(&self) {
        self.shared
            .sync_reset
            .store(true, std::sync::atomic::Ordering::SeqCst);
        self.shared.sync_wake.notify_one();
    }

    /// Announces a block that became our tip.
    pub fn announce_block(&self, header: &Header) {
        let hash = header.hash();
        let msg = Message::NewBlock(header.clone()).encode();
        let st = self.shared.state.lock();
        for p in st.peers.values() {
            if p.status.as_ref().is_none_or(|s| s.tip != hash) {
                let _ = p.out.try_send(msg.clone());
            }
        }
    }

    /// Sends a verified fraud proof to every peer but its source.
    pub fn broadcast_evidence(&self, ev: &InvalidBlockEvidence, except: Option<PeerId>) {
        let msg = Message::InvalidBlockEvidence(Box::new(ev.clone())).encode();
        let st = self.shared.state.lock();
        for (id, p) in st.peers.iter() {
            if Some(*id) != except {
                let _ = p.out.try_send(msg.clone());
            }
        }
    }

    /// Routes a validated stem tx (`source = None`: local). Only a relayed tx
    /// in a fluff epoch (or with no successor but its source) fluffs here.
    /// If no successor takes it, it is held and retried each tick, and only
    /// the embargo fluffs it: a stalled successor must not make us diffuse a
    /// tx one hop from its origin. A relayed tx every successor's fee filter
    /// refuses fluffs; a local one is held, so only the embargo reveals us.
    pub fn relay_stem(&self, tx: Transaction, source: Option<PeerId>) -> StemOutcome {
        let txid = tx.txid();
        let rate = tx.fee_per_kib();
        let now = Instant::now();
        let mut st = self.shared.state.lock();
        let outbound = st.outbound_ids();
        st.dandelion.maintain(&outbound, now);
        let route = st.dandelion.route(source, txid, now);
        if route == Route::Fluff && source.is_some() {
            st.dandelion.seen_fluffed(&txid);
            return StemOutcome::Fluff;
        }
        let msg = Message::TxStem(tx.clone()).encode();
        let send = |st: &State, hop: &PeerId| {
            st.peers
                .get(hop)
                .is_some_and(|p| p.fee_filter <= rate && p.out.try_send(msg.clone()).is_ok())
        };
        let mut sent = matches!(route, Route::Stem(hop) if send(&st, &hop));
        if !sent {
            sent = st
                .dandelion
                .successors()
                .iter()
                .any(|s| route != Route::Stem(*s) && Some(*s) != source && send(&st, s));
        }
        if !sent && source.is_some() {
            let mut hops = st
                .dandelion
                .successors()
                .iter()
                .filter(|s| Some(**s) != source)
                .peekable();
            let filtered = hops.peek().is_some()
                && hops.all(|s| st.peers.get(s).is_some_and(|p| p.fee_filter > rate));
            if filtered {
                st.dandelion.seen_fluffed(&txid);
                return StemOutcome::Fluff;
            }
        }
        st.seen_stem.insert(txid, now);
        st.stempool.insert(txid, tx);
        if !sent {
            st.dandelion.hold(txid, now);
            st.held.insert(txid, source);
        }
        StemOutcome::Stemmed
    }

    /// Queues an announcement of a pool tx paying `fee_per_kib` to every peer
    /// that doesn't know it and whose fee filter it passes.
    pub fn broadcast_tx(&self, txid: Hash48, fee_per_kib: u64, except: Option<PeerId>) {
        let now = Instant::now();
        let mut st = self.shared.state.lock();
        st.mark_seen(txid, now);
        st.stempool.remove(&txid);
        st.dandelion.seen_fluffed(&txid);
        for (id, p) in st.peers.iter_mut() {
            if Some(*id) != except && !p.known_txs.contains(&txid) && p.fee_filter <= fee_per_kib {
                p.knows(txid);
                p.inv_queue.push(txid);
            }
        }
    }

    /// Broadcast a verified aggregated mempool subtree proof (message 23).
    pub fn broadcast_agg_subtree(
        &self,
        tx_merkle_root: Hash48,
        total_fee: u64,
        tx_ids: Vec<Hash48>,
        proof_bytes: Vec<u8>,
        except: Option<PeerId>,
    ) {
        let msg = Message::AggSubtreeProof {
            tx_merkle_root,
            total_fee,
            tx_ids,
            proof_bytes,
        }
        .encode();
        let st = self.shared.state.lock();
        for (id, p) in &st.peers {
            if Some(*id) != except {
                let _ = p.out.try_send(msg.clone());
            }
        }
    }

    /// Request a `ChainProof` advancing from `from_height` from a peer (message 24).
    pub fn request_chain_proof(&self, peer: PeerId, from_height: u64) {
        let msg = Message::GetChainProof {
            height: from_height,
        }
        .encode();
        let st = self.shared.state.lock();
        if let Some(p) = st.peers.get(&peer) {
            let _ = p.out.try_send(msg);
        }
    }

    /// Request a `ChainProof` advancing from `from_height` from all connected peers (message 24).
    pub fn request_chain_proof_all(&self, from_height: u64) {
        let msg = Message::GetChainProof {
            height: from_height,
        }
        .encode();
        let st = self.shared.state.lock();
        for p in st.peers.values() {
            let _ = p.out.try_send(msg.clone());
        }
    }

    /// Broadcast a verified `ChainProof` to peers (message 25).
    pub fn broadcast_chain_proof(
        &self,
        height: u64,
        tip_hash: Hash48,
        proof_bytes: Vec<u8>,
        except: Option<PeerId>,
    ) {
        let msg = Message::ChainProof {
            height,
            tip_hash,
            proof_bytes,
        }
        .encode();
        let st = self.shared.state.lock();
        for (id, p) in &st.peers {
            if Some(*id) != except {
                let _ = p.out.try_send(msg.clone());
            }
        }
    }

    pub fn penalize(&self, peer: PeerId, points: i32, reason: &str) {
        self.shared.penalize(peer, points, reason);
    }

    /// Adds an operator-supplied address. It's public, so gossip it on both sides.
    pub fn add_addr(&self, addr: PeerAddr) {
        let mut st = self.shared.state.lock();
        for via in Via::BOTH {
            st.book.add(addr.clone(), unix_now(), via);
        }
    }

    pub fn shutdown(&self) {
        let _ = self.shared.shutdown.send(true);
        let mut st = self.shared.state.lock();
        for p in st.peers.values_mut() {
            if let Some(k) = p.kill.take() {
                let _ = k.send(());
            }
        }
    }
}

#[cfg(test)]
impl NetHandle {
    /// Admits an inbound handshake from `ip` like the listener; the slot is
    /// held until the guard drops.
    pub(crate) fn test_admit(&self, ip: IpAddr) -> Option<impl Drop> {
        self.shared.admit_inbound(ip)
    }

    /// Registers a fake peer and returns what is sent to it.
    pub(crate) fn test_register(
        &self,
        id: PeerId,
        addr: SocketAddr,
        inbound: bool,
    ) -> mpsc::Receiver<Vec<u8>> {
        let (tx, rx) = mpsc::channel(OUT_QUEUE);
        let (kill, _) = oneshot::channel();
        self.shared
            .register(id, &PeerAddr::Ip(addr), inbound, false, tx, kill)
            .expect("register");
        rx
    }

    pub(crate) fn test_unregister(&self, id: PeerId) {
        self.shared.unregister(id);
    }

    pub(crate) fn test_pending(&self, id: PeerId, expect: Expect) -> oneshot::Receiver<Message> {
        let (tx, rx) = oneshot::channel();
        let mut st = self.shared.state.lock();
        let peer = st.peers.get_mut(&id).expect("registered");
        peer.pending.push(Pending {
            expect,
            tx,
            deadline: Instant::now() + self.shared.cfg.request_timeout,
        });
        rx
    }

    /// Records `txid` as requested from `from`, as if `others` announced it too.
    pub(crate) fn test_request_tx(&self, txid: Hash48, from: PeerId, others: &[PeerId]) {
        let mut st = self.shared.state.lock();
        let deadline = Instant::now() + INFLIGHT_TTL;
        st.inflight.insert(txid, deadline);
        if let Some(p) = st.peers.get_mut(&from) {
            p.requested_txs.insert(txid, (deadline, 0));
        }
        for o in others {
            st.add_alternate(txid, *o);
        }
    }

    pub(crate) fn test_is_banned(&self, id: PeerId) -> bool {
        self.shared
            .state
            .lock()
            .is_banned(&BanKey::Id(id), Instant::now())
    }

    pub(crate) fn test_held(&self) -> usize {
        self.shared.state.lock().held.len()
    }

    /// Re-offers held stem txs, as each maintenance tick does.
    pub(crate) fn test_retry_held(&self) {
        retry_held(&mut self.shared.state.lock());
    }

    pub(crate) fn test_mark_self(&self, addr: PeerAddr) {
        self.shared.state.lock().self_addrs.insert(addr);
    }

    /// Addresses the dial loop has picked recently.
    pub(crate) fn test_dialed(&self) -> HashSet<PeerAddr> {
        self.shared.state.lock().backoff.keys().cloned().collect()
    }

    /// Sets the status `id` claims and the work its headers proved.
    pub(crate) fn test_set_work(&self, id: PeerId, claimed: u64, verified: Option<u64>) {
        let mut st = self.shared.state.lock();
        let p = st.peers.get_mut(&id).expect("registered");
        p.status = Some(Status {
            height: claimed,
            tip: [0; 48],
            total_work: claimed.into(),
            listen: None,
            user_agent: String::new(),
            pruned_below: 0,
        });
        p.verified_work = verified.map(Into::into);
    }

    /// Takes every handshake slot until the returned permit is dropped.
    pub(crate) fn test_fill_handshake_slots(&self) -> tokio::sync::OwnedSemaphorePermit {
        let n = self.shared.handshake_slots.available_permits() as u32;
        Arc::clone(&self.shared.handshake_slots)
            .try_acquire_many_owned(n)
            .expect("free slots")
    }

    pub(crate) fn test_handshake_tokens(&self) -> f64 {
        self.shared.state.lock().handshakes.tokens()
    }

    /// Sends our fee filter to every peer with a stale copy, skipping the delay.
    pub(crate) fn test_flush_fee_filters(&self) {
        let mut st = self.shared.state.lock();
        let now = Instant::now();
        for p in st.peers.values_mut() {
            p.filter_due = Some(now);
        }
        st.send_fee_filters(now);
    }

    /// Pretends our filter reached `id` long enough ago to be enforced.
    pub(crate) fn test_age_fee_filter(&self, id: PeerId) {
        let mut st = self.shared.state.lock();
        let p = st.peers.get_mut(&id).expect("registered");
        if let Some((_, at)) = &mut p.sent_filter {
            *at -= FILTER_GRACE;
        }
    }

    pub(crate) fn test_inv_queue(&self, id: PeerId) -> Vec<Hash48> {
        self.shared.state.lock().peers[&id].inv_queue.clone()
    }
}
