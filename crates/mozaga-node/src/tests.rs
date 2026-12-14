use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;

use mozaga_consensus::ChainParams;
use mozaga_p2p::{DandelionConfig, NetConfig, PeerAddr};
use mozaga_primitives::constants::COIN;
use mozaga_primitives::{Block, CompactBlock, Header, NoteKem, Output, hash_from_hex};
use mozaga_rpc::api::*;
use mozaga_rpc::{RpcClient, RpcConfig};
use mozaga_wallet::sync::{submit, sync};
use mozaga_wallet::{Keys, TransferRequest, Wallet, WalletConfig};

use crate::*;

fn temp_dir(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("mozaga-node-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    d
}

fn config(name: &str, fixed: Vec<SocketAddr>, mining: Option<MiningConfig>) -> NodeConfig {
    let mut rpc = RpcConfig::loopback(0, None);
    rpc.allow_unauthenticated_loopback = true;
    rpc.method_timeout_secs = 120;
    NodeConfig {
        params: ChainParams::devnet(),
        data_dir: temp_dir(name),
        net: NetConfig {
            listen: Some(SocketAddr::from(([127, 0, 0, 1], 0))),
            fixed_peers: fixed.into_iter().map(PeerAddr::Ip).collect(),
            max_outbound: 0,
            dandelion: DandelionConfig {
                embargo: Duration::from_secs(1),
                ..Default::default()
            },
            ..Default::default()
        },
        rpc: Some(rpc),
        pool: PoolConfig::default(),
        mining,
        chain_choice: ChainChoice::default(),
        mode: NodeMode::Stateful,
        aggregate: false,
    }
}

async fn wait_for(what: &str, secs: u64, mut cond: impl FnMut() -> bool) {
    for _ in 0..secs * 10 {
        if cond() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("timed out waiting for {what}");
}

fn wallet(seed: u8) -> Wallet {
    let cfg = WalletConfig {
        min_confirmations: 1,
        ..Default::default()
    };
    Wallet::in_memory(&[seed; 32], ChainParams::devnet().chain_id, cfg).unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn mine_sync_pay_and_serve() {
    let alice = Keys::from_seed(&[1; 32]).unwrap();
    let bob = Keys::from_seed(&[2; 32]).unwrap();
    let mining = MiningConfig {
        payout: alice.card().clone(),
        threads: 2,
        min_peers: 0,
        metal: false,
    };
    // A keeps full history so fast mining never prunes block 1 before B or C
    // syncs from it.
    let mut cfg_a = config("a", vec![], Some(mining));
    cfg_a.params.history_window = 10_000;
    let a = Node::start(cfg_a).await.unwrap();
    // B keeps proofs for the last 3 blocks; it still verifies everything.
    let mut cfg_b = config("b", vec![a.net().listen_addr().unwrap()], None);
    cfg_b.params.history_window = 3;
    let b = Node::start(cfg_b).await.unwrap();

    wait_for("coinbase maturity", 300, || a.height() >= 7).await;
    wait_for("B to sync", 120, || b.height() >= 7).await;
    wait_for("pruning", 30, || b.inner.chain.read().pruned_below() >= 3).await;
    assert_eq!(a.inner.chain.read().pruned_below(), 0);
    let (rpc_a, rpc_b) = (
        RpcClient::new(a.rpc_addr().unwrap(), None),
        RpcClient::new(b.rpc_addr().unwrap(), None),
    );

    let info: ChainInfo = rpc_b.call(CHAIN_INFO, &()).await.unwrap();
    assert_eq!(
        (info.network.as_str(), info.chain_id, info.peers),
        ("devnet", ChainParams::devnet().chain_id, 1)
    );
    assert!(info.supply > 0);
    assert!(info.treasury_unclaimed > 0);
    let status: MiningStatus = rpc_a.call(MINING_STATUS, &()).await.unwrap();
    assert!(status.enabled && status.blocks_found >= 7);
    let peers: Vec<PeerInfo> = rpc_a.call(PEERS_INFO, &()).await.unwrap();
    assert_eq!(peers.len(), 1);

    let h1: HeaderHex = rpc_b
        .call(
            CHAIN_HEADER,
            &BlockRef {
                height: Some(1),
                hash: None,
            },
        )
        .await
        .unwrap();
    let header = Header::decode(&hex::decode(&h1.header).unwrap()).unwrap();
    assert_eq!(hex::encode(header.hash()), h1.hash);
    let blocks: Vec<BlockHex> = rpc_a
        .call(CHAIN_BLOCKS, &BlockRange { from: 1, count: 2 })
        .await
        .unwrap();
    assert_eq!(blocks.len(), 2);
    let b1 = Block::decode(&hex::decode(&blocks[0].block).unwrap()).unwrap();
    assert_eq!(b1.header, header);
    assert!(
        rpc_a
            .call::<_, Vec<BlockHex>>(CHAIN_BLOCKS, &BlockRange { from: 1, count: 99 })
            .await
            .is_err()
    );
    let err = rpc_b
        .call::<_, Vec<BlockHex>>(CHAIN_BLOCKS, &BlockRange { from: 1, count: 2 })
        .await
        .unwrap_err();
    assert!(err.to_string().contains("history window"), "{err}");
    let compact: Vec<BlockHex> = rpc_b
        .call(CHAIN_COMPACT_BLOCKS, &BlockRange { from: 0, count: 2 })
        .await
        .unwrap();
    assert_eq!(
        CompactBlock::decode(&hex::decode(&compact[1].block).unwrap())
            .unwrap()
            .header,
        header
    );

    // Alice's wallet syncs from node B and pays Bob through B (stem phase).
    let mut wa = wallet(1);
    sync(&mut wa, &rpc_b).await.unwrap();
    let now = unix_now();
    assert!(wa.balance(now).spendable > COIN);
    let req = TransferRequest {
        to: bob.card().clone(),
        amount: COIN,
        fee_per_kib: 1000,
    };
    let p = wa.prepare_transfer(&req, now).unwrap();
    let mut forged = p.tx.clone();
    forged.fee += 1;
    assert!(
        submit(&rpc_b, &forged).await.is_err(),
        "proof no longer binds the fee"
    );
    assert!(submit(&rpc_b, &p.tx).await.unwrap().new);
    // A resubmit looks the same, so it can't probe the stem pool.
    assert!(submit(&rpc_b, &p.tx).await.unwrap().new);
    wa.record_sent(&p, now);

    let nf = NullifierQuery {
        nullifiers: vec![hex::encode(p.tx.nullifiers[0])],
    };
    let mut mined = false;
    for _ in 0..1200 {
        let st: Vec<NullifierStatus> = rpc_a.call(NULLIFIERS_SPENT, &nf).await.unwrap();
        if st[0].spent {
            mined = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(mined, "transfer was not mined");
    let tip = a.height();
    wait_for("B to see the transfer", 120, || b.height() >= tip).await;

    let mut wb = wallet(2);
    sync(&mut wb, &rpc_b).await.unwrap();
    let got: Vec<_> = wb
        .notes()
        .iter()
        .filter(|n| !n.coinbase)
        .map(|n| n.value)
        .collect();
    assert_eq!(got, vec![COIN]);
    sync(&mut wa, &rpc_a).await.unwrap();
    assert_eq!(wa.balance(unix_now()).pending_out, 0);
    let pool: MempoolInfo = rpc_a.call(MEMPOOL_INFO, &()).await.unwrap();
    assert_eq!(pool.txs, 0, "mined transfer still in the pool");
    assert_eq!(pool.min_fee_per_kib, PoolConfig::default().min_fee_per_kib);

    // Miner A pays out the treasury on schedule, without being asked, and B
    // accepts it.
    let interval = ChainParams::devnet().treasury.claim_interval;
    wait_for("a treasury payout", 300, || a.height() >= interval).await;
    wait_for("B to catch up", 120, || b.height() >= interval).await;
    let info: ChainInfo = rpc_b.call(CHAIN_INFO, &()).await.unwrap();
    assert!(info.treasury_claimed > 0, "treasury was not claimed");
    assert_eq!(info.next_claim_height % interval, 0);

    // C joins late and gets old history without proofs once A and B agree on
    // it. If C reaches A first it syncs in full, so retry until it goes compact.
    let mut attempt = 0;
    let c = loop {
        attempt += 1;
        let mut cfg_c = config(
            &format!("c{attempt}"),
            vec![
                a.net().listen_addr().unwrap(),
                b.net().listen_addr().unwrap(),
            ],
            None,
        );
        cfg_c.params.history_window = 3;
        let c = Node::start(cfg_c).await.unwrap();
        let tip = a.height();
        wait_for("C to sync", 120, || c.height() >= tip).await;
        if c.inner.chain.read().pruned_below() > tip - 3 {
            break c;
        }
        assert!(attempt < 6, "C never synced history in compact form");
        c.shutdown();
    };
    let rpc_c = RpcClient::new(c.rpc_addr().unwrap(), None);
    let alerts: Vec<ChainAlert> = rpc_c.call(CHAIN_ALERTS, &()).await.unwrap();
    assert!(alerts.is_empty(), "{alerts:?}");
    let mut wc = wallet(2);
    sync(&mut wc, &rpc_c).await.unwrap();
    assert_eq!(
        wc.balance(unix_now()).spendable,
        wb.balance(unix_now()).spendable
    );

    a.shutdown();
    b.shutdown();
    c.shutdown();
}

fn miner(seed: u8, threads: usize) -> MiningConfig {
    MiningConfig {
        payout: Keys::from_seed(&[seed; 32]).unwrap().card().clone(),
        threads,
        min_peers: 0,
        metal: false,
    }
}

/// A 3-block reorg limit instead of 29, so short chains fork "deep". Proofs
/// are kept, so new nodes sync in full without witnesses.
fn fork_config(name: &str, fixed: Vec<SocketAddr>, mining: Option<MiningConfig>) -> NodeConfig {
    let mut cfg = config(name, fixed, mining);
    cfg.params.max_reorg_depth = 3;
    cfg.params.history_window = 10_000;
    cfg
}

/// Deterministic devnet chains sharing blocks 1..=3, then diverging by nonce.
fn seeded_fork(name: &str, branch: u64, height: u64) -> (NodeConfig, Vec<Hash48>) {
    seeded_branch(name, branch, height, 3)
}

/// Deterministic devnet chains sharing `shared` blocks, then diverging by nonce.
fn seeded_branch(name: &str, branch: u64, height: u64, shared: u64) -> (NodeConfig, Vec<Hash48>) {
    let mut cfg = fork_config(name, vec![], None);
    cfg.params.initial_difficulty = 1u32.into();
    std::fs::create_dir_all(&cfg.data_dir).unwrap();
    let genesis = genesis_header(&cfg.params);
    let mut db = ChainDb::open(
        cfg.data_dir.join("chain.redb"),
        cfg.params.clone(),
        &genesis,
    )
    .unwrap();
    let mut hashes = vec![genesis.hash()];
    for h in 1..=height {
        let block = append_test_block(&mut db, vec![], if h <= shared { 0 } else { branch });
        hashes.push(block.header.hash());
    }
    (cfg, hashes)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn selection_distinguishes_rivals_with_a_shared_prefix() {
    let (cfg_a, a_chain) = seeded_fork("prefix-a", 1, 10);
    let (cfg_b, b_chain) = seeded_fork("prefix-b", 2, 9);
    let a = Node::start(cfg_a).await.unwrap();
    let b = Node::start(cfg_b).await.unwrap();
    let (mut cfg, _) = seeded_fork("prefix-new", 0, 0);
    cfg.net.fixed_peers = [&a, &b]
        .map(|n| PeerAddr::Ip(n.net().listen_addr().unwrap()))
        .into();
    let c = Node::start(cfg).await.unwrap();
    wait_for("shared-prefix rivals", 60, || c.inner.awaiting_selection()).await;
    assert!(!rpc::Handler(c.inner.clone()).health().ready);
    // Deliberately choose the lighter branch. Genesis is also listed as main.
    let selected = c.inner.select_chain(&b_chain[9], true).unwrap();
    assert_eq!(selected.pin_height, 4);
    assert_eq!(selected.pin, to_hex(&b_chain[4]));
    assert_eq!(
        c.inner.tip_policy(&a_chain[10]),
        mozaga_p2p::TipPolicy::Refuse
    );
    wait_for("lighter branch", 60, || c.tip() == b_chain[9]).await;
    assert!(rpc::Handler(c.inner.clone()).health().ready);

    let (mut auto, _) = seeded_fork("prefix-auto", 0, 0);
    auto.net.fixed_peers = [&a, &b]
        .map(|n| PeerAddr::Ip(n.net().listen_addr().unwrap()))
        .into();
    auto.chain_choice.auto_heaviest = true;
    let d = Node::start(auto).await.unwrap();
    wait_for("automatic heavier branch", 60, || d.tip() == a_chain[10]).await;
    assert_eq!(d.inner.chain.read().selected(), Some((4, a_chain[4])));
    for n in [a, b, c, d] {
        n.shutdown();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn missing_startup_header_keeps_old_pin_until_a_new_choice() {
    let (mut cfg, chain) = seeded_fork("override-wait", 1, 6);
    {
        let mut db = ChainDb::open(
            cfg.data_dir.join("chain.redb"),
            cfg.params.clone(),
            &genesis_header(&cfg.params),
        )
        .unwrap();
        db.select(&chain[4]).unwrap();
    }
    cfg.chain_choice.select = Some([0x77; 48]);
    let node = Node::start(cfg).await.unwrap();
    assert_eq!(node.inner.sync_state(), "awaiting_selection");
    assert!(!node.inner.may_sync(&chain[6]));
    assert_eq!(node.inner.chain.read().selected(), Some((4, chain[4])));
    // A subsequent operator decision must cancel the outstanding CLI request.
    node.inner.select_chain(&chain[5], true).unwrap();
    assert!(node.inner.may_sync(&chain[6]));
    assert_eq!(node.inner.chain.read().selected(), Some((5, chain[5])));
    assert_eq!(node.inner.sync_state(), "synced");
    node.shutdown();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn startup_choice_replaces_old_pin_after_fetching_a_lighter_branch() {
    let (source, wanted) = seeded_fork("override-source", 2, 9);
    let (mut cfg, old) = seeded_fork("override-local", 1, 15);
    {
        let mut db = ChainDb::open(
            cfg.data_dir.join("chain.redb"),
            cfg.params.clone(),
            &genesis_header(&cfg.params),
        )
        .unwrap();
        db.select(&old[4]).unwrap();
        assert!(!db.has_header(&wanted[8]).unwrap());
    }
    cfg.chain_choice.select = Some(wanted[8]);
    let peer = Node::start(source).await.unwrap();
    cfg.net
        .fixed_peers
        .push(PeerAddr::Ip(peer.net().listen_addr().unwrap()));
    let node = Node::start(cfg).await.unwrap();
    wait_for("explicit startup override", 60, || node.tip() == wanted[9]).await;
    assert_eq!(node.inner.chain.read().selected(), Some((8, wanted[8])));
    assert_eq!(
        node.inner.tip_policy(&old[15]),
        mozaga_p2p::TipPolicy::Refuse
    );
    assert_eq!(node.inner.sync_state(), "synced");
    node.shutdown();
    peer.shutdown();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn genesis_waiting_for_headers_is_not_reported_ready() {
    let (source, _) = seeded_fork("startup-source", 1, 5);
    let peer = Node::start(source).await.unwrap();
    let (mut cfg, _) = seeded_fork("startup-empty", 0, 0);
    cfg.net
        .fixed_peers
        .push(PeerAddr::Ip(peer.net().listen_addr().unwrap()));
    cfg.net.max_outbound = 2; // Stay in the startup grace period with just one peer.
    let node = Node::start(cfg).await.unwrap();
    wait_for("peer status before header verification", 60, || {
        node.net().peer_tips().iter().any(|t| t.height == 5)
    })
    .await;
    assert_eq!(node.height(), 0);
    assert!(!node.inner.syncing(), "a claim is not verified mining work");
    assert_eq!(node.inner.sync_state(), "syncing");
    assert!(!rpc::Handler(node.inner.clone()).health().ready);
    node.shutdown();
    peer.shutdown();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn deep_forks_wait_for_the_operator_to_select_a_chain() {
    // Seed A (7 blocks) and B (6 blocks) diverging at height 1: A is strictly
    // heavier than B, yet within MIN_RIVAL_SHARE = 4 so C asks the operator
    // instead of following either automatically.
    let (cfg_a, _) = seeded_branch("fork-a", 1, 7, 0);
    let (cfg_b, _) = seeded_branch("fork-b", 2, 6, 0);
    let a = Node::start(cfg_a).await.unwrap();
    let b = Node::start(cfg_b).await.unwrap();
    let node_cfg = |name, fixed| {
        let mut cfg = fork_config(name, fixed, None);
        cfg.params.initial_difficulty = 1u32.into();
        cfg
    };

    // C, new, sees both and syncs neither.
    let peers = vec![
        a.net().listen_addr().unwrap(),
        b.net().listen_addr().unwrap(),
    ];
    let c = Node::start(node_cfg("fork-c", peers.clone()))
        .await
        .unwrap();
    wait_for("C to wait for a selection", 120, || {
        c.inner.awaiting_selection()
    })
    .await;
    assert_eq!(c.height(), 0);
    let rpc_c = RpcClient::new(c.rpc_addr().unwrap(), None);
    let info: ChainInfo = rpc_c.call(CHAIN_INFO, &()).await.unwrap();
    assert_eq!(info.sync_state, "awaiting_selection");
    let status: MiningStatus = rpc_c.call(MINING_STATUS, &()).await.unwrap();
    assert!(!status.enabled);
    let alerts: Vec<ChainAlert> = rpc_c.call(CHAIN_ALERTS, &()).await.unwrap();
    assert!(
        alerts
            .iter()
            .any(|a| a.message.contains("fork more than 3 blocks apart")),
        "{alerts:?}"
    );
    let forks: Vec<ChainFork> = rpc_c.call(CHAIN_FORKS, &()).await.unwrap();
    assert_eq!(forks[0].status, "main");
    let mut rivals: Vec<&ChainFork> = forks.iter().filter(|f| f.status == "candidate").collect();
    assert_eq!(rivals.len(), 2, "{forks:?}");
    rivals.sort_by_key(|f| std::cmp::Reverse(f.total_work.parse::<num_bigint::BigUint>().unwrap()));
    assert!(
        rivals[0].total_work.parse::<num_bigint::BigUint>().unwrap()
            > rivals[1].total_work.parse::<num_bigint::BigUint>().unwrap(),
        "expected strictly heavier rival: {rivals:?}"
    );
    let on = |n: &Node, f: &ChainFork| {
        n.inner.chain.read().hash_at(f.height).unwrap() == hash_from_hex(&f.tip)
    };
    let (heavy, light) = if on(&a, rivals[0]) {
        (&a, &b)
    } else {
        (&b, &a)
    };
    assert!(on(heavy, rivals[0]) && on(light, rivals[1]));
    let light_tip = hash_from_hex(&rivals[1].tip).unwrap();

    // The operator picks the heavier chain; only an admin listener may.
    let handler = rpc::Handler(c.inner.clone());
    let pick = serde_json::json!({ "hash": rivals[0].tip });
    assert!(handler.call(CHAIN_SELECT, pick.clone()).is_err());
    let sel: ChainSelected =
        serde_json::from_value(handler.call_admin(CHAIN_SELECT, pick).unwrap()).unwrap();
    assert_eq!(sel.pin_height, 1);
    assert!(!sel.switched);
    let first = |n: &Node| n.inner.chain.read().hash_at(1).unwrap();
    wait_for("C to sync the selected chain", 120, || {
        c.height() >= 6 && first(&c) == first(heavy)
    })
    .await;
    assert_eq!(
        c.inner.tip_policy(&light_tip),
        mozaga_p2p::TipPolicy::Refuse
    );

    // The lighter chain's miner refuses the heavier one through C, and mines on.
    wait_for("the lighter miner to refuse the deep reorg", 120, || {
        light
            .inner
            .alerts()
            .iter()
            .any(|a| a.message.contains("refused a heavier chain"))
    })
    .await;
    let mined = light.height();
    miner::spawn(light.inner.clone(), miner(2, 1)).unwrap();
    wait_for("the lighter miner to keep mining", 120, || {
        light.height() > mined
    })
    .await;
    assert_ne!(first(light), first(heavy));
    assert!(!light.inner.syncing());

    // New nodes told which chain to take, or to take the heaviest.
    let want = light.inner.chain.read().hash_at(2).unwrap().unwrap();
    let mut cfg_d = node_cfg("fork-d", peers.clone());
    cfg_d.chain_choice.select = Some(want);
    let d = Node::start(cfg_d).await.unwrap();
    let mut cfg_e = node_cfg("fork-e", peers);
    cfg_e.chain_choice.auto_heaviest = true;
    let e = Node::start(cfg_e).await.unwrap();
    wait_for("D to sync the chain it was given", 120, || {
        d.height() >= 6 && d.inner.chain.read().hash_at(2).unwrap() == Some(want)
    })
    .await;
    // Which chain is heaviest by now is up to the miners.
    wait_for("E to sync a chain without asking", 120, || {
        e.height() >= 6 && [first(&a), first(&b)].contains(&first(&e))
    })
    .await;
    assert!(!e.inner.awaiting_selection());
    assert!(e.inner.chain.read().selected().is_none_or(|(h, _)| h == 1));

    for n in [&a, &b, &c, &d, &e] {
        n.shutdown();
    }
}

/// Node core on an in-memory genesis-only chain, no network.
fn bare_inner(params: ChainParams, verifier: impl ProofVerifier + Send + 'static) -> Arc<Inner> {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let genesis = genesis_header(&params);
    let dir = temp_dir(&format!("bare-{}", NEXT.fetch_add(1, Ordering::Relaxed)));
    std::fs::create_dir_all(&dir).unwrap();
    let anchor_window = params.anchor_window as usize;
    let stateless = StatelessStore::open(&dir.join("stateless.redb"), anchor_window).unwrap();
    let cp = prove_chain_genesis(genesis.hash()).unwrap();
    Arc::new(Inner::new(
        ChainDb::open_in_memory(params, &genesis).unwrap(),
        genesis.hash(),
        PoolConfig::default(),
        ChainChoice::default(),
        NodeMode::Stateful,
        false,
        stateless,
        cp,
        None,
        verifier,
    ))
}

fn test_note(out: u8) -> (NoteKem, Output) {
    use mozaga_primitives::constants::{MCE_CT_BYTES, MLKEM_CT_BYTES, NOTE_AEAD_BYTES};
    (
        NoteKem {
            view_tag: 0,
            mlkem_ct: vec![0; MLKEM_CT_BYTES],
            mce_ct: vec![0; MCE_CT_BYTES],
        },
        Output {
            cm: [out; 48],
            aead: vec![0; NOTE_AEAD_BYTES],
        },
    )
}

/// Tx valid except for its proof, which `SlowProofs` accepts (slowly if the
/// first byte is 1).
fn test_tx(inner: &Inner, nf: u8, out: u8, fee: u64, slow: bool) -> Transaction {
    let (kem, output) = test_note(out);
    Transaction {
        anchor: inner.chain.read().state().tree.root(),
        nullifiers: vec![[nf; 24]],
        kem,
        outputs: vec![output],
        fee,
        proof: vec![u8::from(slow); 40],
    }
}

#[derive(Default)]
struct SlowState {
    started: AtomicBool,
    release: AtomicBool,
}

struct SlowProofs(Arc<SlowState>);

impl ProofVerifier for SlowProofs {
    fn verify_transfer(&self, _: &mozaga_primitives::TransferStatement, proof: &[u8]) -> bool {
        if proof.first() == Some(&1) {
            self.0.started.store(true, Ordering::SeqCst);
            while !self.0.release.load(Ordering::SeqCst) {
                std::thread::sleep(Duration::from_millis(2));
            }
        }
        true
    }
}

const FEE: u64 = 1_000_000;

/// At the target interval difficulty stays at one, so any nonce works.
fn append_test_block(src: &mut ChainDb, txs: Vec<Transaction>, nonce: u64) -> Block {
    use mozaga_consensus::header::expected_total_work;
    use mozaga_primitives::{Coinbase, ZERO_HASH, merkle_root};

    let params = src.params();
    let state = src.state();
    let parent = &state.tip;
    let height = parent.height + 1;
    let timestamp = parent.timestamp + params.target_block_time;
    let (commitment_root, nullifier_root) = src.template_roots(&txs).unwrap();
    let fees = txs.iter().map(|tx| tx.fee).sum();
    let (kem, output) = test_note(0);
    let mut block = Block {
        header: Header {
            version: parent.version,
            height,
            parent: state.tip_hash,
            timestamp,
            difficulty: parent.difficulty.clone(),
            total_work: expected_total_work(parent, &parent.difficulty).unwrap(),
            tx_root: ZERO_HASH,
            commitment_root,
            nullifier_root,
            block_weight: 0,
            nonce,
        },
        coinbase: Coinbase {
            height,
            amount: state.coinbase_amount(params, fees).unwrap().miner,
            kem,
            output,
            inner: [height as u8; 48],
            treasury_claim: state.claimable(params),
        },
        txs,
    };
    block.coinbase.output.cm = block.coinbase.expected_cm(params.chain_id);
    block.header.block_weight = block.weight();
    block.header.tx_root = merkle_root(&block.txids());
    assert!(matches!(
        src.accept_block(&block, timestamp, &ProofCheckedSeparately)
            .unwrap(),
        AcceptOutcome::Connected { .. }
    ));
    block
}

/// Four verified headers, three compact bodies. Block two spends nullifier `[1; 24]`.
fn compact_fixture(anchor_window: u64) -> (Arc<Inner>, Vec<CompactBlock>, Hash48, u64) {
    let mut params = ChainParams::devnet();
    params.initial_difficulty = 1u32.into();
    params.history_window = 1;
    params.anchor_window = anchor_window;
    let inner = bare_inner(params.clone(), ProofCheckedSeparately);
    let mut src = ChainDb::open_in_memory(params.clone(), &genesis_header(&params)).unwrap();
    let spend = test_tx(&inner, 1, 1, FEE, false);
    let mut blocks = Vec::new();
    for txs in [vec![], vec![spend], vec![], vec![]] {
        let block = append_test_block(&mut src, txs, 0);
        assert!(
            inner
                .chain
                .read()
                .accept_header(&block.header, block.header.timestamp)
                .unwrap()
        );
        if block.header.height <= 3 {
            blocks.push(CompactBlock::from_block(&block));
        }
    }
    (inner, blocks, src.state().tip_hash, src.tip().timestamp)
}

#[test]
fn compact_replay_consumes_the_batch_without_changing_generation() {
    let (inner, blocks, until, now) = compact_fixture(4);
    for _ in 0..2 {
        assert_eq!(
            inner.process_compact(&blocks, &until, now),
            (blocks.len(), BlockVerdict::Accepted)
        );
        assert_eq!(inner.chain.read().state().tip_hash, blocks[2].header.hash());
        assert_eq!(inner.tip_generation.load(Ordering::SeqCst), 1);
    }
}

#[test]
fn compact_partial_advance_counts_replay_and_refreshes_pool_before_error() {
    let (inner, mut blocks, until, now) = compact_fixture(4);
    assert_eq!(
        inner.process_compact(&blocks[..1], &until, now),
        (1, BlockVerdict::Accepted)
    );
    let id = inner
        .admit_tx(test_tx(&inner, 1, 2, FEE, false), now)
        .unwrap();
    blocks[2].coinbase.amount += 1;
    // First attempt commits block two; the retry consumes only known blocks.
    for _ in 0..2 {
        assert_eq!(
            inner.process_compact(&blocks, &until, now),
            (2, BlockVerdict::Invalid)
        );
        assert_eq!(inner.chain.read().state().tip_hash, blocks[1].header.hash());
        assert_eq!(inner.tip_generation.load(Ordering::SeqCst), 2);
        assert!(!inner.pool.lock().contains(&id));
    }
}

#[test]
fn compact_progress_drops_only_conflicting_pool_transactions() {
    let (inner, blocks, until, now) = compact_fixture(4);
    let conflict = inner
        .admit_tx(test_tx(&inner, 1, 2, FEE, false), now)
        .unwrap();
    let valid = inner
        .admit_tx(test_tx(&inner, 2, 3, FEE, false), now)
        .unwrap();
    assert_eq!(inner.pool.lock().len(), 2);
    assert_eq!(
        inner.process_compact(&blocks, &until, now),
        (blocks.len(), BlockVerdict::Accepted)
    );
    let pool = inner.pool.lock();
    assert!(!pool.contains(&conflict));
    assert!(pool.contains(&valid));
}

#[test]
fn compact_progress_expires_a_pool_anchor_without_a_conflicting_spend() {
    let (inner, blocks, until, now) = compact_fixture(2);
    let tx = test_tx(&inner, 2, 3, FEE, false);
    let anchor = tx.anchor;
    let id = inner.admit_tx(tx, now).unwrap();
    // The first block retains the genesis root. Block two changes it, and
    // block three pushes the last copy out of the two-block anchor window.
    assert_eq!(inner.process_compact(&blocks[..2], &until, now).0, 2);
    assert!(inner.pool.lock().contains(&id));
    assert_eq!(inner.process_compact(&blocks[2..], &until, now).0, 1);
    assert!(!inner.chain.read().state().is_valid_anchor(&anchor));
    assert!(!inner.pool.lock().contains(&id));
}

#[test]
fn transactions_are_admitted_while_another_proof_verifies() {
    let state = Arc::new(SlowState::default());
    let inner = bare_inner(ChainParams::devnet(), SlowProofs(state.clone()));
    let slow = test_tx(&inner, 1, 1, FEE, true);
    let fast = test_tx(&inner, 2, 2, FEE, false);
    let worker = {
        let inner = inner.clone();
        std::thread::spawn(move || inner.admit_tx(slow, unix_now()))
    };
    while !state.started.load(Ordering::SeqCst) {
        std::thread::sleep(Duration::from_millis(1));
    }
    // The slow proof holds no lock: blocks and other txs go on.
    assert!(inner.chain.try_write().is_some());
    let id = inner.admit_tx(fast, unix_now()).unwrap();
    assert!(inner.pool.lock().contains(&id));
    assert!(!worker.is_finished());
    state.release.store(true, Ordering::SeqCst);
    worker.join().unwrap().unwrap();
    assert_eq!(inner.pool.lock().len(), 2);
}

#[test]
fn conflicting_stem_transactions_are_refused() {
    let inner = bare_inner(ChainParams::devnet(), SlowProofs(Arc::default()));
    let conflict = |r: Result<(), Rejection>| {
        matches!(
            r,
            Err(Rejection::Invalid {
                malformed: false,
                ..
            })
        )
    };

    let a = test_tx(&inner, 3, 1, FEE, false);
    inner.check_tx(&a).unwrap();
    inner.claim_stem(&a).unwrap();
    // Another spend of the same note must outbid it, as in the pool.
    assert!(conflict(inner.check_tx(&test_tx(&inner, 3, 2, FEE, false))));
    assert!(conflict(inner.check_tx(&test_tx(
        &inner,
        3,
        2,
        FEE + 1,
        false
    ))));
    let bump = inner.pool.lock().config().replace_bump_percent;
    let rich = test_tx(&inner, 3, 2, FEE * (100 + bump) / 100 + 1, false);
    inner.check_tx(&rich).unwrap();
    // A tx doesn't conflict with itself.
    inner.check_tx(&a).unwrap();

    // Two conflicting txs checked at once: only one is relayed.
    let (b, c) = (
        test_tx(&inner, 4, 1, FEE, false),
        test_tx(&inner, 4, 2, FEE, false),
    );
    inner.check_tx(&b).unwrap();
    inner.check_tx(&c).unwrap();
    inner.claim_stem(&b).unwrap();
    assert!(conflict(inner.claim_stem(&c)));

    // Spending a note a pool tx spends follows the pool rule too.
    inner
        .admit_tx(test_tx(&inner, 5, 1, FEE, false), unix_now())
        .unwrap();
    assert!(conflict(inner.check_tx(&test_tx(&inner, 5, 2, FEE, false))));
}

#[test]
fn stem_spends_outlive_the_id_set() {
    let inner = bare_inner(ChainParams::devnet(), SlowProofs(Arc::default()));
    let mut stemmed = Stemmed {
        ids: RecentSet::with_cap(2),
        ..Default::default()
    };
    let now = Instant::now();
    let first = test_tx(&inner, 3, 1, FEE, false);
    assert!(stemmed.claim(&first, 10, now));
    for nf in 4..8 {
        assert!(stemmed.claim(&test_tx(&inner, nf, 1, FEE, false), 10, now));
    }
    assert!(!stemmed.contains(&first.txid()), "evicted from the id set");
    let rival = test_tx(&inner, 3, 2, FEE, false);
    assert!(!stemmed.claim(&rival, 10, now), "its note is still held");
    assert!(stemmed.claim(&rival, 10, now + STEM_SPEND_TTL));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn multi_role_stateless_archive_stateful_end_to_end() {
    // 1. Stateless mode must refuse mining.
    let miner_keys = Keys::from_seed(&[0x42; 32]).unwrap();
    let mut bad_cfg = config(
        "stateless-mine",
        vec![],
        Some(MiningConfig {
            payout: miner_keys.card().clone(),
            threads: 1,
            min_peers: 0,
            metal: false,
        }),
    );
    bad_cfg.mode = NodeMode::Stateless;
    assert!(Node::start(bad_cfg).await.is_err());

    // Start a 3-node multi-role network: stateful miner/aggregator, archive, stateless.
    let mut cfg1 = config(
        "optb-stateful",
        vec![],
        Some(MiningConfig {
            payout: miner_keys.card().clone(),
            threads: 2,
            min_peers: 0,
            metal: false,
        }),
    );
    cfg1.params.initial_difficulty = 1u32.into();
    cfg1.params.history_window = 10_000;
    cfg1.mode = NodeMode::Stateful;
    cfg1.aggregate = true;
    let n1 = Node::start(cfg1).await.unwrap();
    let n1_p2p = n1.net().listen_addr().unwrap();

    let mut cfg2 = config("optb-archive", vec![n1_p2p], None);
    cfg2.params.initial_difficulty = 1u32.into();
    cfg2.mode = NodeMode::Archive;
    let n2 = Node::start(cfg2).await.unwrap();

    let mut cfg3 = config("optb-stateless", vec![n1_p2p], None);
    cfg3.params.initial_difficulty = 1u32.into();
    cfg3.mode = NodeMode::Stateless;
    let n3 = Node::start(cfg3).await.unwrap();

    let c1 = RpcClient::new(n1.rpc_addr().unwrap(), None);
    let c2 = RpcClient::new(n2.rpc_addr().unwrap(), None);
    let c3 = RpcClient::new(n3.rpc_addr().unwrap(), None);

    // Wait for stateful mining/proving and stateless ChainProof verification.
    let deadline = Instant::now() + Duration::from_secs(180);
    loop {
        let i3: ChainInfo = c3.call(CHAIN_INFO, &serde_json::json!({})).await.unwrap();
        let i2: ChainInfo = c2.call(CHAIN_INFO, &serde_json::json!({})).await.unwrap();
        if i3.chain_proof_height >= 2 && i2.height >= 2 {
            assert_eq!(i3.node_mode, "stateless");
            assert_eq!(i2.node_mode, "archive");
            break;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for Stateless ChainProof sync: i2={i2:?}, i3={i3:?}"
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
    }

    // Archive serves chain_bulk_ciphertexts; stateful and stateless reject it.
    let bulk: Vec<BlockHex> = c2
        .call(CHAIN_BULK_CIPHERTEXTS, &BlockRange { from: 0, count: 3 })
        .await
        .unwrap();
    assert_eq!(bulk.len(), 3);
    assert!(
        c1.call::<_, Vec<BlockHex>>(CHAIN_BULK_CIPHERTEXTS, &BlockRange { from: 0, count: 2 })
            .await
            .is_err()
    );
    assert!(
        c3.call::<_, Vec<BlockHex>>(CHAIN_BULK_CIPHERTEXTS, &BlockRange { from: 0, count: 2 })
            .await
            .is_err()
    );

    let i1: ChainInfo = c1.call(CHAIN_INFO, &serde_json::json!({})).await.unwrap();
    assert_eq!(i1.node_mode, "stateful");
    assert!(i1.chain_proof_height >= 2);

    n3.shutdown();
    n2.shutdown();
    n1.shutdown();
}
