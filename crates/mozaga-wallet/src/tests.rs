use std::collections::{HashMap, VecDeque};
use std::net::SocketAddr;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use mozaga_consensus::header::{expected_difficulty, expected_total_work};
use mozaga_consensus::pow::{SeedEngines, verify_pow};
use mozaga_consensus::seed::{seed_for_height, seed_source_height};
use mozaga_crypto::kdf::Argon2Cost;
use mozaga_ledger::{CommitmentTree, ProofVerifier};
use mozaga_primitives::constants::{COIN, HEADER_VERSION, MAX_NOTE_VALUE};
use mozaga_primitives::note::{coinbase_seed, note_inner};
use mozaga_primitives::{
    Coinbase, CompactBlock, CompactTx, Hash48, Header, NoteKem, Nullifier, Output, Transaction,
    merkle_root,
};
use mozaga_rpc::RpcClient;
use mozaga_rpc::api::{
    BlockHex, BlockRange, CHAIN_BULK_CIPHERTEXTS, CHAIN_COMPACT_BLOCKS, CHAIN_INFO, ChainInfo,
    MAX_COMPACT_RANGE, Submitted,
};
use mozaga_zaga::{Engine, NeverCancel, NonceRange, difficulty_to_target};
use num_bigint::BigUint;
use parking_lot::Mutex;
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::note::{
    change_key, commit, decapsulate, encapsulate, encrypt_coinbase, open_note, seal_note,
};
use crate::service::{TransferParams, TransferResult, WalletService};
use crate::sync::{PREFETCH_RANGES, Range, fetch, sanitize, sync};
use crate::*;

const CHAIN: u64 = 0x4d5a_4744; // devnet, maturity 4

/// McEliece keygen is slow, so tests share `Keys`.
fn keys(n: u8) -> &'static Keys {
    static CACHE: OnceLock<Mutex<HashMap<u8, &'static Keys>>> = OnceLock::new();
    let mut cache = CACHE.get_or_init(Default::default).lock();
    cache
        .entry(n)
        .or_insert_with(|| Box::leak(Box::new(Keys::from_seed(&[n; 32]).unwrap())))
}

fn cfg(min_conf: u64) -> WalletConfig {
    WalletConfig {
        min_confirmations: min_conf,
        ..Default::default()
    }
}

fn engines() -> &'static SeedEngines {
    static ENGINES: OnceLock<SeedEngines> = OnceLock::new();
    ENGINES.get_or_init(|| SeedEngines::new(ChainParams::devnet()))
}

/// Coinbase to a key no test holds, reusing one encryption.
fn filler_coinbase(h: u64) -> Coinbase {
    static TEMPLATE: OnceLock<(NoteKem, Output)> = OnceLock::new();
    let (kem, output) = TEMPLATE
        .get_or_init(|| encrypt_coinbase(keys(250).card(), 0, &[0; 24], &[0; 32]).unwrap())
        .clone();
    let mut cm = [0xcb; 48];
    cm[..8].copy_from_slice(&h.to_le_bytes());
    Coinbase {
        height: h,
        amount: 0,
        kem,
        output: Output { cm, ..output },
        inner: [0; 48],
        treasury_claim: 0,
    }
}

/// Compact blocks with ledger tree order (outputs, then coinbase of `h - 4`),
/// mined on devnet. With `forge`, headers are valid except for the PoW.
#[derive(Clone)]
struct SimChain {
    params: ChainParams,
    tree: CommitmentTree,
    queue: VecDeque<(u64, Hash48)>,
    blocks: Vec<CompactBlock>,
    forge: bool,
}

impl SimChain {
    fn new() -> Self {
        let params = ChainParams::devnet();
        let genesis = CompactBlock {
            header: mozaga_ledger::state::genesis_header(&params),
            coinbase: filler_coinbase(0),
            txs: vec![],
        };
        Self {
            params,
            tree: CommitmentTree::new(),
            queue: VecDeque::new(),
            blocks: vec![genesis],
            forge: false,
        }
    }

    fn height(&self) -> u64 {
        self.blocks.len() as u64 - 1
    }

    fn push(
        &mut self,
        coinbase_to: &KeyCard,
        amount: u64,
        txs: Vec<CompactTx>,
        salt: u64,
    ) -> CompactBlock {
        let h = self.height() + 1;
        let r = [h as u8; 32];
        let (coinbase_kem, coinbase) =
            encrypt_coinbase(coinbase_to, amount, &coinbase_seed(CHAIN, h), &r).unwrap();
        let consensus = Coinbase {
            height: h,
            amount,
            kem: coinbase_kem,
            output: coinbase,
            treasury_claim: 0,
            inner: note_inner(&coinbase_to.address().pk, &r),
        };
        assert_eq!(consensus.expected_cm(CHAIN), consensus.output.cm);
        self.push_with(consensus, txs, salt)
    }

    fn push_empty(&mut self, salt: u64) -> CompactBlock {
        self.push_with(filler_coinbase(self.height() + 1), vec![], salt)
    }

    fn push_with(&mut self, coinbase: Coinbase, txs: Vec<CompactTx>, salt: u64) -> CompactBlock {
        let h = self.height() + 1;
        for o in txs.iter().flat_map(|t| &t.body.outputs) {
            self.tree.append(o.cm).unwrap();
        }
        if h > 4 {
            let (ch, cm) = self.queue.pop_front().unwrap();
            assert_eq!(ch, h - 4);
            self.tree.append(cm).unwrap();
            while self.queue.front().is_some_and(|(ch, _)| *ch == h - 4) {
                let (_, cm) = self.queue.pop_front().unwrap();
                self.tree.append(cm).unwrap();
            }
        }
        self.queue.push_back((h, coinbase.output.cm));
        if let Some(cm) = coinbase.claim_cm(CHAIN, &self.params.treasury.inner) {
            self.queue.push_back((h, cm));
        }
        let parent = &self.blocks.last().unwrap().header;
        let timestamp = parent.timestamp + 60 + salt;
        let difficulty = expected_difficulty(parent, timestamp, &self.params).unwrap();
        let mut b = CompactBlock {
            header: Header {
                version: HEADER_VERSION,
                height: h,
                parent: parent.hash(),
                timestamp,
                total_work: expected_total_work(parent, &difficulty).unwrap(),
                difficulty,
                tx_root: [0; 48],
                commitment_root: self.tree.root(),
                nullifier_root: [0; 48],
                block_weight: 0,
                nonce: 0,
            },
            coinbase,
            txs,
        };
        b.header.tx_root = merkle_root(&b.txids());
        if self.forge {
            self.unmine(&mut b.header);
        } else {
            self.mine(&mut b.header);
        }
        self.blocks.push(b.clone());
        b
    }

    fn engine(&self, height: u64) -> Engine {
        let source = seed_source_height(height, &self.params) as usize;
        let seed = seed_for_height(height, &self.blocks[source].header.hash(), &self.params);
        engines().engine(&seed).unwrap()
    }

    fn mine(&self, header: &mut Header) {
        let target = difficulty_to_target(&header.difficulty).unwrap();
        let range = NonceRange {
            start: 0,
            count: 1 << 20,
        };
        let engine = self.engine(header.height);
        header.nonce = engine
            .mine(&header.mining_blob(), &target, range, &NeverCancel)
            .unwrap()
            .nonce;
    }

    /// Picks a nonce that fails PoW.
    fn unmine(&self, header: &mut Header) {
        let engine = self.engine(header.height);
        while verify_pow(header, &engine).is_ok() {
            header.nonce += 1;
        }
    }
}

fn pay(to: &KeyCard, value: u64, nf_seed: u8) -> CompactTx {
    let nf = [nf_seed; 24];
    let r = [nf_seed; 32];
    let cm = commit(&to.address().pk, value, &nf, 0, &r).unwrap();
    let (kem, key) = encapsulate(to, &[cm]).unwrap();
    CompactTx {
        body: Transaction {
            anchor: [0; 48],
            nullifiers: vec![nf],
            kem,
            outputs: vec![seal_note(&key, cm, value, &r)],
            fee: 0,
            proof: Vec::new(),
        },
        proof_hash: [nf_seed.wrapping_add(1); 48],
        proof_len: 0,
    }
}

fn sync_all(w: &mut Wallet, chain: &SimChain) {
    while w.next_height() <= chain.height() {
        let b = &chain.blocks[w.next_height() as usize];
        match w.apply_block(b, chain.height()).unwrap() {
            Applied::Ok { .. } => {}
            Applied::Reorg => {
                w.rollback();
            }
        }
    }
}

#[test]
fn addresses_and_seed_backups() {
    let k = keys(1);
    let a = k.address();
    let text = a.encode();
    assert!(
        text.starts_with("mzg4") && text.len() < 150,
        "{}",
        text.len()
    );
    assert_eq!(&Address::decode(&text).unwrap(), a);
    assert!(matches!(
        Address::decode(&format!("mzg3{}", &text[4..])),
        Err(WalletError::Address(m)) if m.contains("new key card")
    ));
    let mut bad = text.clone();
    bad.replace_range(10..11, if &text[10..11] == "A" { "B" } else { "A" });
    assert!(Address::decode(&bad).is_err());
    assert_eq!(Keys::from_seed(&[1; 32]).unwrap().address(), a);
    assert_ne!(keys(2).address(), a);

    let backup = seed_to_backup(&[7; 32]);
    assert_eq!(*seed_from_backup(&backup).unwrap(), [7; 32]);
    let mut wrong = backup.to_string();
    wrong.replace_range(0..1, "8");
    assert!(seed_from_backup(&wrong).is_err());
}

#[test]
fn amounts_parse_exactly() {
    assert_eq!(parse_amount("12.5").unwrap(), 1_250_000_000);
    assert_eq!(parse_amount("0.00000001").unwrap(), 1);
    assert_eq!(parse_amount("7").unwrap(), 700_000_000);
    for bad in ["", ".5", "1.", "1.000000001", "-1", "1e3", "184467440738"] {
        assert!(parse_amount(bad).is_err(), "{bad}");
    }
    assert_eq!(format_amount(1_250_000_001), "12.50000001");
}

#[test]
fn notes_open_only_for_their_owner() {
    let (a, b) = (keys(1), keys(2));
    let (a_pk, b_pk) = (a.address().pk, b.address().pk);
    let seed = [3; 24];
    let r = [4; 32];
    let cm = commit(&a_pk, 42, &seed, 1, &r).unwrap();
    let cms = [[7; 48], cm];
    let (kem, key) = encapsulate(a.card(), &cms).unwrap();
    let out = seal_note(&key, cm, 42, &r);
    let opened = |k: &Keys, cms: &[Hash48], seed: &Nullifier, index: u64| {
        decapsulate(k, &kem, cms)
            .iter()
            .find_map(|(slot, key)| open_note(key, &out, &k.cards()[*slot].pk, seed, index))
    };
    assert_eq!(opened(a, &cms, &seed, 1).unwrap().value, 42);
    assert!(opened(b, &cms, &seed, 1).is_none());
    assert!(
        opened(a, &[cm, [7; 48]], &seed, 1).is_none(),
        "the key binds every output commitment"
    );
    assert!(
        opened(a, &cms, &[9; 24], 1).is_none(),
        "wrong seed must not open"
    );
    assert!(
        opened(a, &cms, &seed, 0).is_none(),
        "wrong index must not open"
    );
    let mut tampered = out.clone();
    tampered.aead[0] ^= 1;
    assert!(open_note(&key, &tampered, &a_pk, &seed, 1).is_none());
    assert!(commit(&a_pk, MAX_NOTE_VALUE, &seed, 0, &r).is_err());

    let change = seal_note(&change_key(a, &seed, &cm), cm, 42, &r);
    assert!(open_note(&change_key(a, &seed, &cm), &change, &a_pk, &seed, 1).is_some());
    assert!(open_note(&change_key(b, &seed, &cm), &change, &b_pk, &seed, 1).is_none());
}

#[test]
fn key_cards_bind_their_address() {
    let (a, b) = (keys(1), keys(2));
    let bytes = a.card().encode();
    assert_eq!(bytes.len(), CARD_BYTES);
    assert_eq!(&KeyCard::decode(&bytes).unwrap(), a.card());
    let ek = a.card().kem().mlkem_bytes();
    assert!(matches!(
        KeyCard::new(a.address().clone(), &ek, b.card().kem().mce_bytes().clone()),
        Err(WalletError::Card(_))
    ));
    assert!(matches!(
        KeyCard::new(
            a.address().clone(),
            &b.card().kem().mlkem_bytes(),
            a.card().kem().mce_bytes().clone()
        ),
        Err(WalletError::Card(_))
    ));
    let mut bad = bytes.clone();
    bad[CARD_BYTES - 1] ^= 1;
    assert!(KeyCard::decode(&bad).is_err());

    let mut w = Wallet::in_memory(&[1; 32], CHAIN, cfg(1)).unwrap();
    assert!(matches!(
        w.card_for(b.address()),
        Err(WalletError::UnknownRecipient(_))
    ));
    assert_eq!(&w.card_for(a.address()).unwrap(), a.card());
    w.import_card(b.card().clone());
    assert_eq!(&w.card_for(b.address()).unwrap(), b.card());
}

#[test]
fn keystore_round_trip_and_tamper() {
    let ks = Keystore::seal(&[5; 32], b"pw", CHAIN, "ff", Argon2Cost::TEST).unwrap();
    assert_eq!(*ks.unseal(b"pw").unwrap(), [5; 32]);
    assert!(matches!(
        ks.unseal(b"nope"),
        Err(WalletError::WrongPassword)
    ));
    let mut moved = ks.clone();
    moved.chain_id += 1;
    assert!(
        moved.unseal(b"pw").is_err(),
        "header fields are authenticated"
    );
    assert!(Keystore::seal(&[5; 32], b"", CHAIN, "ff", Argon2Cost::TEST).is_err());
}

#[test]
fn scanning_maturity_spends_and_persistence() {
    let me = keys(1);
    let other = keys(2);
    let mut chain = SimChain::new();
    chain.push(me.card(), 500, vec![], 0);
    chain.push(other.card(), 500, vec![pay(me.card(), 70, 11)], 0);
    chain.push(other.card(), 500, vec![pay(other.card(), 5, 12)], 0);

    let dir = std::env::temp_dir().join(format!("mozaga-wallet-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let mut w =
        Wallet::create(&dir, b"pw", Some(&[1; 32]), CHAIN, Argon2Cost::TEST, cfg(2)).unwrap();
    sync_all(&mut w, &chain);
    let b = w.balance(0);
    assert_eq!(
        (b.immature, b.spendable, b.confirming, b.total),
        (500, 70, 0, 570)
    );
    assert!(w.history().iter().any(|h| matches!(
        h,
        HistoryEntry::Received {
            value: 70,
            coinbase: false,
            ..
        }
    )));

    chain.push(other.card(), 1, vec![], 0);
    sync_all(&mut w, &chain);
    assert_eq!(w.balance(0).immature, 500, "maturity is 4 blocks");
    chain.push(other.card(), 1, vec![], 0);
    sync_all(&mut w, &chain);
    let b = w.balance(0);
    assert_eq!(
        (b.immature, b.confirming, b.spendable),
        (0, 0, 570),
        "a coinbase entering the tree at height 5 is already 5 blocks deep"
    );
    chain.push(other.card(), 1, vec![], 0);
    sync_all(&mut w, &chain);
    assert_eq!(w.balance(0).spendable, 570);
    for n in w.notes() {
        assert_eq!(
            n.witness.as_ref().unwrap().root(),
            chain.tree.root(),
            "witnesses track the tree"
        );
    }

    let spent_nf = w.notes().iter().find(|n| n.value == 70).unwrap().nf;
    let mut spend = pay(other.card(), 1, 13);
    spend.body.nullifiers = vec![spent_nf];
    chain.push(other.card(), 1, vec![spend], 0);
    sync_all(&mut w, &chain);
    assert_eq!(w.balance(0).total, 500);
    w.import_card(other.card().clone());
    w.save().unwrap();

    let mut reopened = Wallet::open(&dir, b"pw", cfg(2)).unwrap();
    assert_eq!(reopened.contacts().collect::<Vec<_>>(), vec![other.card()]);
    assert_eq!(reopened.notes(), w.notes());
    assert_eq!(reopened.balance(0), w.balance(0));
    assert_eq!(reopened.tip(), w.tip());
    assert_eq!(reopened.history(), w.history());
    assert_eq!(reopened.state.window, w.state.window);
    chain.push_empty(0);
    sync_all(&mut reopened, &chain);
    assert_eq!(
        reopened.tip(),
        Some(chain.blocks.last().unwrap().header.hash()),
        "the persisted header window verifies the next block"
    );
    assert!(matches!(
        Wallet::open(&dir, b"bad", cfg(2)),
        Err(WalletError::WrongPassword)
    ));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn outdated_scan_state_is_rescanned() {
    let current = ScanState::default().encode();
    assert!(!ScanState::is_outdated(&current));
    for version in [1u16, 4, 6] {
        let mut old = current.clone();
        old[..2].copy_from_slice(&version.to_le_bytes());
        assert!(ScanState::is_outdated(&old), "version {version}");
        assert!(ScanState::decode(&old, keys(1)).is_err());
    }
    assert!(!ScanState::is_outdated(&[]));
    assert!(ScanState::decode(&current, keys(1)).is_ok());
}

#[test]
fn scan_state_round_trips_its_header_window() {
    let mut chain = SimChain::new();
    for _ in 0..20 {
        chain.push_empty(0);
    }
    let mut w = Wallet::in_memory(&[1; 32], CHAIN, cfg(1)).unwrap();
    sync_all(&mut w, &chain);
    let bytes = w.state.encode();
    let decoded = ScanState::decode(&bytes, keys(1)).unwrap();
    assert_eq!(decoded.window, w.state.window);
    assert_eq!(decoded.encode(), bytes);
    let mut stale = w.state.clone();
    stale.tip = Some([9; 48]);
    assert!(
        ScanState::decode(&stale.encode(), keys(1)).is_err(),
        "the window must end at the tip"
    );
}

/// Audit attack: a node fakes a block paying the wallet (difficulty 1, or right
/// difficulty with an unmined nonce) and buries it under fake confirmations.
#[test]
fn fabricated_blocks_are_refused() {
    let me = keys(1);
    let mut chain = SimChain::new();
    chain.push_empty(0);
    let mut w = Wallet::in_memory(&[1; 32], CHAIN, cfg(10)).unwrap();
    sync_all(&mut w, &chain);
    let before = w.state.encode();

    let mut easy = chain
        .clone()
        .push(me.card(), 0, vec![pay(me.card(), 1_000, 51)], 0);
    easy.header.difficulty = BigUint::from(1u8);
    easy.header.total_work = &chain.blocks[1].header.total_work + 1u8;
    chain.mine(&mut easy.header);
    assert!(matches!(
        w.apply_block(&easy, 12),
        Err(WalletError::Node(m)) if m.contains("difficulty")
    ));

    let mut forged = chain.clone();
    forged.forge = true;
    forged.push(me.card(), 0, vec![pay(me.card(), 1_000, 51)], 0);
    for _ in 0..10 {
        forged.push_empty(0);
    }
    assert!(matches!(
        w.apply_block(&forged.blocks[2], 12),
        Err(WalletError::Node(m)) if m.contains("proof of work")
    ));
    assert!(matches!(
        w.apply_blocks(&forged.blocks[2..], 12, service::unix_now()),
        Err(WalletError::Node(m)) if m.contains("proof of work")
    ));
    assert_eq!(
        w.state.encode(),
        before,
        "nothing of the forgery was applied"
    );
    assert_eq!(w.balance(0).total, 0);
}

#[test]
fn genesis_of_another_network_is_refused() {
    let chain = SimChain::new();
    let mut w = Wallet::in_memory(&[1; 32], CHAIN, cfg(1)).unwrap();
    let mut other = chain.blocks[0].clone();
    other.header.timestamp += 1;
    assert!(matches!(
        w.apply_block(&other, 0),
        Err(WalletError::Node(m)) if m.contains("genesis")
    ));
    w.apply_block(&chain.blocks[0], 0).unwrap();
    assert_eq!(w.tip(), Some(chain.blocks[0].header.hash()));
}

#[test]
fn future_timestamps_are_refused() {
    let mut chain = SimChain::new();
    chain.push_empty(0);
    let mut w = Wallet::in_memory(&[1; 32], CHAIN, cfg(1)).unwrap();
    let ts = chain.blocks[1].header.timestamp;
    let drift = chain.params.future_drift;
    assert!(matches!(
        w.apply_blocks(&chain.blocks, 1, ts - drift - 1),
        Err(WalletError::Node(m)) if m.contains("future")
    ));
    assert_eq!(w.next_height(), 0);
    w.apply_blocks(&chain.blocks, 1, ts - drift).unwrap();
    assert_eq!(w.next_height(), 2);
}

#[test]
fn checkpoints_pin_history_and_allow_assume_valid() {
    let mut chain = SimChain::new();
    chain.forge = true;
    for _ in 0..4 {
        chain.push_empty(0);
    }
    chain.forge = false;
    chain.push_empty(0);
    chain.push_empty(0);
    let now = service::unix_now();
    let mut params = ChainParams::devnet();
    params.checkpoints = vec![(4, chain.blocks[4].header.hash())];

    let mut plain = Wallet::in_memory(&[1; 32], CHAIN, cfg(1)).unwrap();
    assert!(plain.apply_blocks(&chain.blocks, 6, now).is_err());

    let mut w = Wallet::with_params(&[1; 32], params.clone(), cfg(1)).unwrap();
    assert!(
        matches!(
            w.apply_blocks(&chain.blocks[..4], 6, now),
            Err(WalletError::Node(m)) if m.contains("proof of work")
        ),
        "a run that does not reach the checkpoint is not assumed valid"
    );
    w.apply_blocks(&chain.blocks, 6, now).unwrap();
    assert_eq!(w.next_height(), 7);

    let mut tail = chain.clone();
    tail.forge = true;
    tail.push_empty(0);
    assert!(
        w.apply_blocks(&tail.blocks[7..], 7, now).is_err(),
        "headers above the last checkpoint need proof of work"
    );

    let mut other = SimChain::new();
    for _ in 0..4 {
        other.push_empty(1);
    }
    let mut w = Wallet::with_params(&[1; 32], params, cfg(1)).unwrap();
    assert!(matches!(
        w.apply_blocks(&other.blocks, 4, now),
        Err(WalletError::Node(m)) if m.contains("checkpoint")
    ));
}

#[test]
fn headers_verify_across_seed_epochs() {
    let mut chain = SimChain::new();
    let epoch = chain.params.seed_epoch_length;
    for _ in 0..2 * epoch + 3 {
        chain.push_empty(0);
    }
    let mut w = Wallet::in_memory(&[1; 32], CHAIN, cfg(1)).unwrap();
    for part in chain.blocks.chunks(37) {
        w.apply_blocks(part, chain.height(), service::unix_now())
            .unwrap();
    }
    assert_eq!(w.next_height(), chain.height() + 1);
}

#[test]
fn reorg_rolls_back_orphaned_notes() {
    let me = keys(1);
    let other = keys(2);
    let mut main = SimChain::new();
    for _ in 0..5 {
        main.push(other.card(), 1, vec![], 0);
    }
    let mut fork = main.clone();
    main.push(other.card(), 1, vec![pay(me.card(), 9, 21)], 0);
    fork.push(other.card(), 1, vec![], 7);
    fork.push(other.card(), 1, vec![], 7);

    let mut w = Wallet::in_memory(&[1; 32], CHAIN, cfg(1)).unwrap();
    sync_all(&mut w, &main);
    assert_eq!(w.balance(0).total, 9);
    sync_all(&mut w, &fork);
    assert_eq!(
        w.balance(0).total,
        0,
        "note from the orphaned block is gone"
    );
    assert_eq!(w.tip(), Some(fork.blocks.last().unwrap().header.hash()));
}

#[test]
fn root_mismatch_leaves_state_unchanged() {
    let me = keys(1);
    let mut chain = SimChain::new();
    chain.push(me.card(), 7, vec![], 0);
    let mut w = Wallet::in_memory(&[1; 32], CHAIN, cfg(1)).unwrap();
    sync_all(&mut w, &chain);
    let mut spend = pay(keys(2).card(), 5, 30);
    spend.body.nullifiers = vec![w.notes()[0].nf];
    let good = chain.push(keys(2).card(), 1, vec![spend, pay(me.card(), 3, 31)], 0);
    let mut bad = good.clone();
    bad.header.commitment_root = [1; 48];
    chain.mine(&mut bad.header);
    let before = w.state.encode();
    for _ in 0..2 {
        assert!(matches!(
            w.apply_block(&bad, 2),
            Err(WalletError::Node(m)) if m.contains("commitment root")
        ));
        assert_eq!(w.state.encode(), before, "a refused block changes nothing");
    }
    w.apply_block(&good, 2).unwrap();
    assert_eq!(
        w.state.tree.size(),
        chain.tree.size(),
        "no duplicated leaves"
    );
    assert_eq!(w.state.tree.root(), chain.tree.root());
    let b = w.balance(0);
    assert_eq!((b.total, w.notes()[1].value), (3, 3));
    assert!(w.notes()[0].spent_height.is_some());
}

#[test]
fn a_batch_failing_midway_applies_nothing() {
    let me = keys(1);
    let mut chain = SimChain::new();
    for _ in 0..6 {
        chain.push(me.card(), 7, vec![], 0);
    }
    let mut w = Wallet::in_memory(&[1; 32], CHAIN, cfg(1)).unwrap();
    let now = service::unix_now();
    w.apply_blocks(&chain.blocks[..2], 6, now).unwrap();
    let before = w.state.encode();
    let snapshots: Vec<u64> = w.snapshots.keys().copied().collect();
    let mut batch = chain.blocks[2..=5].to_vec();
    let last = batch.last_mut().unwrap();
    last.header.commitment_root = [1; 48];
    chain.mine(&mut last.header);
    assert!(matches!(
        w.apply_blocks(&batch, 6, now),
        Err(WalletError::Node(m)) if m.contains("commitment root")
    ));
    assert_eq!(
        w.state.encode(),
        before,
        "earlier blocks of the batch stayed"
    );
    assert_eq!(w.next_height(), 2);
    assert_eq!(w.snapshots.keys().copied().collect::<Vec<_>>(), snapshots);
    w.apply_blocks(&chain.blocks[2..], 6, now).unwrap();
    assert_eq!(w.tip(), Some(chain.blocks[6].header.hash()));
}

#[test]
fn altered_transactions_are_reported() {
    let mut chain = SimChain::new();
    let mut b = chain.push(keys(2).card(), 1, vec![pay(keys(1).card(), 3, 31)], 0);
    b.txs[0].body.nullifiers = vec![[5; 24]];
    let mut w = Wallet::in_memory(&[1; 32], CHAIN, cfg(1)).unwrap();
    w.apply_block(&chain.blocks[0], 1).unwrap();
    assert!(matches!(w.apply_block(&b, 1), Err(WalletError::Node(_))));
    w.apply_block(&chain.blocks[1], 1).unwrap();
}

#[test]
fn transfer_is_proven_verified_and_received() {
    let alice = keys(1);
    let bob = keys(2);
    let mut chain = SimChain::new();
    chain.push(bob.card(), 1, vec![pay(alice.card(), 5_000_000_000, 41)], 0);
    chain.push(bob.card(), 1, vec![], 0);

    let mut a = Wallet::in_memory(&[1; 32], CHAIN, cfg(1)).unwrap();
    let mut b = Wallet::in_memory(&[2; 32], CHAIN, cfg(1)).unwrap();
    sync_all(&mut a, &chain);
    let req = TransferRequest {
        to: bob.card().clone(),
        amount: 1_000_000_000,
        fee_per_kib: 100,
    };
    let p = a.prepare_transfer(&req, 0).unwrap();
    assert_eq!(p.fee, estimate_fee(1, 100));
    assert_eq!(p.change, 5_000_000_000 - 1_000_000_000 - p.fee);
    assert_eq!(p.tx.outputs.len(), 2);
    let verifier = mozaga_zk::StarkVerifier::new();
    assert!(verifier.verify_transfer(&p.tx.statement(CHAIN), &p.tx.proof));
    assert!(
        p.tx.fee * 1024 >= p.tx.weight() * 100,
        "fee meets the pool floor"
    );

    a.record_sent(&p, 0);
    assert_eq!(a.balance(0).pending_out, 5_000_000_000);
    assert!(matches!(
        a.prepare_transfer(&req, 0),
        Err(WalletError::InsufficientFunds { .. })
    ));

    chain.push(bob.card(), 1, vec![compact(&p.tx)], 0);
    sync_all(&mut a, &chain);
    sync_all(&mut b, &chain);
    let received: Vec<_> = b
        .notes()
        .iter()
        .filter(|n| !n.coinbase)
        .map(|n| n.value)
        .collect();
    assert_eq!(received, vec![1_000_000_000]);
    let ab = a.balance(0);
    assert_eq!(
        (ab.total, ab.pending_out),
        (p.change, 0),
        "the sender finds its change without a KEM"
    );
}

fn compact(tx: &Transaction) -> CompactTx {
    CompactTx::from_tx(tx)
}

#[test]
fn zero_value_notes_are_not_kept() {
    let me = keys(1);
    let mut chain = SimChain::new();
    chain.push(me.card(), 0, vec![pay(me.card(), 0, 61)], 0);
    chain.push(me.card(), 0, vec![pay(me.card(), 4, 62)], 0);
    let mut w = Wallet::in_memory(&[1; 32], CHAIN, cfg(1)).unwrap();
    sync_all(&mut w, &chain);
    let values: Vec<u64> = w.notes().iter().map(|n| n.value).collect();
    assert_eq!(
        values,
        vec![4],
        "zero-value outputs and coinbases are skipped"
    );
    assert_eq!(w.history().len(), 1);
    assert_eq!(
        w.state.tree.root(),
        chain.tree.root(),
        "their leaves still count"
    );

    let mut stale = w.state.clone();
    stale.add_note(OwnedNote {
        value: 0,
        nf: [77; 24],
        cm: [77; 48],
        ..w.notes()[0].clone()
    });
    assert_eq!(
        stale.prune(),
        vec![[77; 24]],
        "old wallets drop them on load"
    );
    assert_eq!(stale.notes, w.state.notes);
}

#[test]
fn spent_notes_are_pruned_after_the_horizon() {
    let me = keys(1);
    let other = keys(2);
    let mut chain = SimChain::new();
    chain.push(other.card(), 1, vec![pay(me.card(), 9, 71)], 0);
    chain.push(other.card(), 1, vec![pay(me.card(), 5, 72)], 0);
    let mut w = Wallet::in_memory(&[1; 32], CHAIN, cfg(1)).unwrap();
    sync_all(&mut w, &chain);
    let nf = w.notes().iter().find(|n| n.value == 9).unwrap().nf;
    let mut spend = pay(other.card(), 1, 73);
    spend.body.nullifiers = vec![nf];
    chain.push(other.card(), 1, vec![spend], 0);
    sync_all(&mut w, &chain);
    let spent_at = chain.height();
    w.extra.pending.push(PendingSpend {
        nullifier: hex::encode(nf),
        txid: "aa".into(),
        created: service::unix_now(),
    });

    while chain.height() + 1 < spent_at + scan::SPENT_NOTE_HORIZON {
        chain.push_empty(0);
    }
    sync_all(&mut w, &chain);
    assert_eq!(
        w.notes().len(),
        2,
        "kept while a reorg could undo the spend"
    );
    assert_eq!(w.extra.pending.len(), 1);

    chain.push_empty(0);
    sync_all(&mut w, &chain);
    let values: Vec<u64> = w.notes().iter().map(|n| n.value).collect();
    assert_eq!(values, vec![5]);
    assert!(
        w.extra.pending.is_empty(),
        "the pruned note's spend is confirmed"
    );
    assert!(
        w.history()
            .iter()
            .any(|h| matches!(h, HistoryEntry::Spent { value: 9, .. })),
        "history keeps the record"
    );
    assert_eq!(w.balance(service::unix_now()).total, 5);
}

#[test]
fn rollback_across_a_spend_restores_the_note() {
    let me = keys(1);
    let other = keys(2);
    let mut main = SimChain::new();
    main.push(other.card(), 1, vec![pay(me.card(), 9, 81)], 0);
    for _ in 0..3 {
        main.push(other.card(), 1, vec![], 0);
    }
    let mut w = Wallet::in_memory(&[1; 32], CHAIN, cfg(1)).unwrap();
    sync_all(&mut w, &main);
    let mut fork = main.clone();
    let mut spend = pay(other.card(), 1, 82);
    spend.body.nullifiers = vec![w.notes()[0].nf];
    main.push(other.card(), 1, vec![spend], 0);
    sync_all(&mut w, &main);
    assert_eq!(w.balance(0).total, 0);

    fork.push(other.card(), 1, vec![], 7);
    fork.push(other.card(), 1, vec![], 7);
    sync_all(&mut w, &fork);
    let note = &w.notes()[0];
    assert!(note.spent_height.is_none() && note.witness.is_some());
    assert_eq!(w.balance(0).spendable, 9);
    assert_eq!(note.witness.as_ref().unwrap().root(), fork.tree.root());
}

#[test]
fn dust_is_swept_into_free_input_slots() {
    let fee = |n| estimate_fee(n, 100);
    let extra = |n: usize| fee(n + 1) - fee(n);
    let tiny = extra(1);
    let values = [
        1_000_000_000,
        50_000_000,
        30_000,
        tiny,
        tiny - 1,
        900,
        800,
        700,
        600,
    ];
    let amount = 500_000_000;
    let s = transfer::select_inputs(&values, amount, 100, 8)
        .unwrap()
        .unwrap();
    assert_eq!(
        s.inputs,
        vec![0, 2, 1],
        "smallest first, skipping notes worth no more than their fee"
    );
    assert_eq!(s.fee, fee(3));
    assert_eq!(s.change, 1_050_030_000 - amount - fee(3));

    let plain = transfer::select_inputs(&values, amount, 100, 0)
        .unwrap()
        .unwrap();
    assert_eq!((plain.inputs, plain.fee), (vec![0], fee(1)));
    assert_eq!(plain.change, 1_000_000_000 - amount - fee(1));
    let few = transfer::select_inputs(&values, amount, 100, values.len())
        .unwrap()
        .unwrap();
    assert_eq!(few.inputs, vec![0], "sweeping starts above the threshold");

    let full = transfer::select_inputs(
        &[
            9_000_000, 8_000_000, 7_000_000, 5_000_000, 4_000_000, 3_000_000, 2_000_000, 1_000_000,
            900_000,
        ],
        16_000_000,
        100,
        8,
    )
    .unwrap()
    .unwrap();
    assert_eq!(full.inputs, vec![0, 1, 8, 7], "never more than four inputs");

    let crumbs = [1_000_000; 10];
    assert!(matches!(
        transfer::select_inputs(&crumbs, 5_000_000, 100, 8),
        Ok(None)
    ));
    assert!(matches!(
        transfer::select_inputs(&crumbs, 50_000_000, 100, 8),
        Err(WalletError::InsufficientFunds {
            spendable: 10_000_000,
            ..
        })
    ));
}

#[test]
fn consolidation_merges_notes_into_one() {
    let me = keys(1);
    let other = keys(2);
    let mut chain = SimChain::new();
    chain.push(
        other.card(),
        1,
        vec![
            pay(me.card(), 2_000_000_000, 91),
            pay(me.card(), 1_000_000_000, 92),
        ],
        0,
    );
    chain.push(other.card(), 1, vec![], 0);
    let mut w = Wallet::in_memory(&[1; 32], CHAIN, cfg(1)).unwrap();
    sync_all(&mut w, &chain);
    assert!(
        !w.consolidation_due(100, 0),
        "two notes are not worth merging on a timer"
    );

    let p = w.prepare_consolidation(100, 0).unwrap();
    assert_eq!(p.tx.nullifiers.len(), 2);
    assert_eq!((p.fee, p.change), (estimate_fee(2, 100), 0));
    assert_eq!(p.amount, 3_000_000_000 - p.fee);
    assert_eq!(p.to_fingerprint, w.address().fingerprint_hex());
    assert!(mozaga_zk::StarkVerifier::new().verify_transfer(&p.tx.statement(CHAIN), &p.tx.proof));

    w.record_sent(&p, 0);
    assert!(matches!(
        w.prepare_consolidation(100, 0),
        Err(WalletError::NothingToConsolidate)
    ));
    chain.push(other.card(), 1, vec![compact(&p.tx)], 0);
    sync_all(&mut w, &chain);
    let unspent: Vec<u64> = w
        .notes()
        .iter()
        .filter(|n| n.spent_height.is_none())
        .map(|n| n.value)
        .collect();
    assert_eq!(
        unspent,
        vec![p.amount],
        "one note, and no zero-value change kept"
    );
    assert_eq!(w.balance(0).pending_out, 0);
}

#[test]
fn fragmented_transfer_needs_merge_but_send_prepares_real_merges() {
    let mut chain = SimChain::new();
    let notes = (0..5).map(|i| pay(keys(1).card(), COIN, 160 + i)).collect();
    chain.push(keys(2).card(), 1, notes, 0);
    let mut w = Wallet::in_memory(&[1; 32], CHAIN, cfg(1)).unwrap();
    sync_all(&mut w, &chain);
    let req = TransferRequest {
        to: keys(2).card().clone(),
        amount: 4 * COIN + COIN / 2,
        fee_per_kib: 100,
    };
    assert!(matches!(
        w.prepare_transfer(&req, 0),
        Err(WalletError::NeedsMerge)
    ));
    let SendStep::Merge(merges) = w.prepare_send(&req, 0).unwrap() else {
        panic!("five notes cannot be paid directly");
    };
    assert_eq!(merges.len(), 1);
    let merge = &merges[0];
    assert_eq!(merge.tx.nullifiers.len(), 2);
    assert_eq!(merge.to_fingerprint, w.address().fingerprint_hex());
    assert_eq!(merge.amount + merge.fee, 2 * COIN);
    assert!(!merge.tx.proof.is_empty());
}

#[test]
fn only_our_own_txs_hold_back_merges() {
    let me = keys(1);
    let other = keys(2);
    let mut chain = SimChain::new();
    let notes = (0..6).map(|i| pay(me.card(), COIN, 140 + i)).collect();
    chain.push(other.card(), 1, notes, 0);
    chain.push(other.card(), 1, vec![], 0);
    chain.push(other.card(), 1, vec![], 0);
    let mut w = Wallet::in_memory(&[1; 32], CHAIN, cfg(3)).unwrap();
    sync_all(&mut w, &chain);
    assert!(!w.own_txs_settling(0));

    chain.push(other.card(), 1, vec![pay(me.card(), 1000, 151)], 0);
    sync_all(&mut w, &chain);
    assert_eq!(w.balance(0).confirming, 1000);
    assert!(
        !w.own_txs_settling(0),
        "a stranger's fresh note must not block merges"
    );

    let own = pay(me.card(), 5 * COIN, 152).body;
    w.record_sent(
        &PreparedTransfer {
            tx: own.clone(),
            amount: 5 * COIN,
            fee: 0,
            change: 0,
            to_fingerprint: w.address().fingerprint_hex(),
        },
        0,
    );
    assert!(w.own_txs_settling(0), "our spend is unconfirmed");
    chain.push(other.card(), 1, vec![compact(&own)], 0);
    sync_all(&mut w, &chain);
    let lock_expired = WalletConfig::default().pending_ttl_secs;
    assert!(
        w.own_txs_settling(lock_expired),
        "our own output is still confirming"
    );
    chain.push(other.card(), 1, vec![], 0);
    chain.push(other.card(), 1, vec![], 0);
    sync_all(&mut w, &chain);
    assert!(!w.own_txs_settling(lock_expired));
}

/// Worth more than the fee it adds at 100/KiB in any position.
fn dust_over_fee() -> u64 {
    (1..mozaga_primitives::constants::MAX_INPUTS)
        .map(|n| transfer::input_fee(n, 100))
        .max()
        .unwrap()
        + 1
}

#[test]
fn consolidation_window_leaves_no_dust() {
    let dust = dust_over_fee();
    let fee1 = transfer::input_fee(1, 100);
    assert_eq!(
        transfer::consolidation_window(&[dust; 10], 100),
        None,
        "merging notes just over their fee leaves a note not worth spending"
    );
    let mut values = vec![fee1; 3];
    values.extend([dust, dust, dust, 1_000_000_000, 2_000_000_000]);
    assert_eq!(
        transfer::consolidation_window(&values, 100),
        Some(vec![3, 4, 5, 6]),
        "dust merges with a larger note; notes worth no more than their fee stay"
    );
    assert_eq!(
        transfer::consolidation_window(&[dust, dust, dust, dust, 1_000_000_000], 100),
        Some(vec![1, 2, 3, 4]),
        "slides toward larger notes"
    );
    assert_eq!(transfer::consolidation_window(&[1_000_000_000], 100), None);
}

#[test]
fn consolidation_due_agrees_with_prepare() {
    let me = keys(1);
    let mut chain = SimChain::new();
    let dust = (0..10).map(|i| pay(me.card(), dust_over_fee(), 100 + i));
    chain.push(keys(2).card(), 1, dust.collect(), 0);
    chain.push(keys(2).card(), 1, vec![], 0);
    let mut w = Wallet::in_memory(&[1; 32], CHAIN, cfg(1)).unwrap();
    sync_all(&mut w, &chain);
    assert_eq!(w.spendable_notes(0).len(), 10);
    assert!(
        !w.consolidation_due(100, 0),
        "ten notes, but merging them leaves dust"
    );
    assert!(matches!(
        w.prepare_consolidation(100, 0),
        Err(WalletError::NothingToConsolidate)
    ));
}

#[test]
fn auto_consolidation_is_blocked_by_a_pending_spend() {
    let me = keys(1);
    let mut chain = SimChain::new();
    let mut txs: Vec<CompactTx> = (0..3)
        .map(|i| pay(me.card(), transfer::input_fee(1, 100), 120 + i))
        .collect();
    txs.push(pay(me.card(), 2_000_000_000, 123));
    txs.push(pay(me.card(), 1_000_000_000, 124));
    chain.push(keys(2).card(), 1, txs, 0);
    chain.push(keys(2).card(), 1, vec![], 0);
    let cfg = WalletConfig {
        sweep_threshold: 0,
        ..cfg(1)
    };
    let mut w = Wallet::in_memory(&[1; 32], CHAIN, cfg).unwrap();
    sync_all(&mut w, &chain);
    assert!(w.consolidation_due(100, service::unix_now()));

    // `Handle::block_on` needs a worker to drive IO.
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .enable_all()
        .build()
        .unwrap();
    let wallet = Arc::new(Mutex::new(w));
    let node = RpcClient::new("127.0.0.1:9".parse().unwrap(), None);
    let svc = WalletService::new(Arc::clone(&wallet), node, rt.handle().clone(), Some(100));
    let r = svc.consolidate_if_due().expect("due");
    assert!(
        matches!(r, Err(WalletError::Node(_))),
        "no node, so the merge may have gone out: {r:?}"
    );
    let now = service::unix_now();
    assert_eq!(wallet.lock().balance(now).pending_out, 3_000_000_000);
    assert!(!wallet.lock().consolidation_due(100, now));
    assert!(
        svc.consolidate_if_due().is_none(),
        "a pending spend blocks the next round"
    );
}

#[test]
fn consolidation_and_transfer_ids_do_not_mix() {
    let (svc, _rt) = service();
    let ok = TransferResult {
        txid: "ab".into(),
        fee: 1,
        change: 0,
        warning: None,
    };
    let merge = service::ConsolidateParams {
        fee_per_kib: None,
        request_id: Some("merge-1".into()),
    };
    let sends = AtomicUsize::new(0);
    let send = |_: &service::ConsolidateParams| {
        sends.fetch_add(1, Ordering::SeqCst);
        Ok(ok.clone())
    };
    assert_eq!(svc.transfer_once(merge.clone(), send).unwrap(), ok);
    assert_eq!(svc.transfer_once(merge, send).unwrap(), ok);
    assert_eq!(sends.load(Ordering::SeqCst), 1);
    let pay = TransferParams {
        to: "mzg3x".into(),
        amount: 5,
        fee_per_kib: None,
        request_id: Some("merge-1".into()),
    };
    assert!(
        svc.transfer_once(pay, |_| Ok(ok.clone())).is_err(),
        "a consolidation id can't be replayed as a payment"
    );
}

#[test]
fn matured_coinbase_is_spendable_to_ourselves() {
    let miner = keys(1);
    let mut chain = SimChain::new();
    chain.push(miner.card(), 5_000_000_000, vec![], 0);
    for _ in 0..4 {
        chain.push(keys(2).card(), 1, vec![], 0);
    }
    let mut w = Wallet::in_memory(&[1; 32], CHAIN, cfg(1)).unwrap();
    sync_all(&mut w, &chain);
    let note = &w.notes()[0];
    assert!(note.coinbase && note.position.is_some());
    assert_eq!((note.seed, note.index), (coinbase_seed(CHAIN, 1), 0));
    let req = TransferRequest {
        to: w.card().clone(),
        amount: 1_000_000_000,
        fee_per_kib: 100,
    };
    let p = w.prepare_transfer(&req, 0).unwrap();
    assert_eq!(p.tx.nullifiers, vec![note.nf]);
    let estimate = crate::transfer::estimate_weight(1);
    assert!(
        p.tx.weight() <= estimate && p.tx.weight() * 110 > estimate * 100,
        "weight={} estimate={estimate}",
        p.tx.weight()
    );
    assert!(mozaga_zk::StarkVerifier::new().verify_transfer(&p.tx.statement(CHAIN), &p.tx.proof));

    chain.push(keys(2).card(), 1, vec![compact(&p.tx)], 0);
    sync_all(&mut w, &chain);
    let mut values: Vec<u64> = w
        .notes()
        .iter()
        .filter(|n| n.spent_height.is_none())
        .map(|n| n.value)
        .collect();
    values.sort_unstable();
    assert_eq!(values, vec![1_000_000_000, p.change]);
}

/// Raw HTTP node serving `chain` and logging requested ranges. With
/// `short_at`, the range starting there comes back one block short.
async fn fake_node(
    chain: SimChain,
    short_at: Option<u64>,
) -> (SocketAddr, Arc<Mutex<Vec<BlockRange>>>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let log = Arc::new(Mutex::new(Vec::new()));
    let chain = Arc::new(chain);
    let requests = Arc::clone(&log);
    tokio::spawn(async move {
        while let Ok((mut s, _)) = listener.accept().await {
            let chain = Arc::clone(&chain);
            let log = Arc::clone(&requests);
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut tmp = [0u8; 4096];
                let (start, len) = loop {
                    let n = s.read(&mut tmp).await.unwrap_or(0);
                    if n == 0 {
                        return;
                    }
                    buf.extend_from_slice(&tmp[..n]);
                    if let Some(p) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        let head = String::from_utf8_lossy(&buf[..p]).to_ascii_lowercase();
                        let len = head
                            .lines()
                            .find_map(|l| l.strip_prefix("content-length:"))
                            .map_or(0, |v| v.trim().parse().unwrap());
                        break (p + 4, len);
                    }
                };
                while buf.len() < start + len {
                    let n = s.read(&mut tmp).await.unwrap_or(0);
                    if n == 0 {
                        return;
                    }
                    buf.extend_from_slice(&tmp[..n]);
                }
                let req: Value = serde_json::from_slice(&buf[start..start + len]).unwrap();
                let result = node_reply(&chain, &req, &log, short_at);
                let body =
                    serde_json::to_vec(&json!({ "jsonrpc": "2.0", "id": 1, "result": result }))
                        .unwrap();
                let head = format!("HTTP/1.1 200 OK\r\ncontent-length: {}\r\n\r\n", body.len());
                let _ = s.write_all(head.as_bytes()).await;
                let _ = s.write_all(&body).await;
            });
        }
    });
    (addr, log)
}

fn node_reply(
    chain: &SimChain,
    req: &Value,
    log: &Mutex<Vec<BlockRange>>,
    short_at: Option<u64>,
) -> Value {
    let hash = |h: u64| hex::encode(chain.blocks[h as usize].header.hash());
    match req["method"].as_str() {
        Some(CHAIN_INFO) => serde_json::to_value(ChainInfo {
            network: "devnet".into(),
            chain_id: CHAIN,
            height: chain.height(),
            tip: hash(chain.height()),
            total_work: String::new(),
            difficulty: String::new(),
            median_time_past: 0,
            supply: 0,
            treasury_unclaimed: 0,
            treasury_claimed: 0,
            next_claim_height: 0,
            max_block_weight: 0,
            commitment_root: String::new(),
            mempool_txs: 0,
            mempool_bytes: 0,
            peers: 0,
            version: String::new(),
            sync_state: String::new(),
            node_mode: "stateful".into(),
            chain_proof_height: 0,
            agg_subtrees: 0,
        })
        .unwrap(),
        Some(CHAIN_COMPACT_BLOCKS) => {
            let r: BlockRange = serde_json::from_value(req["params"].clone()).unwrap();
            log.lock().push(r);
            let mut end = (r.from + r.count).min(chain.height() + 1);
            if short_at == Some(r.from) {
                end -= 1;
            }
            let blocks: Vec<BlockHex> = (r.from..end)
                .map(|h| BlockHex {
                    height: h,
                    hash: hash(h),
                    block: hex::encode(chain.blocks[h as usize].encode()),
                })
                .collect();
            serde_json::to_value(blocks).unwrap()
        }
        _ => Value::Null,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sync_fetches_fixed_ranges_ahead_and_refuses_short_replies() {
    let mut chain = SimChain::new();
    for _ in 0..MAX_COMPACT_RANGE + 20 {
        chain.push_empty(0);
    }
    let tip = chain.height();
    let full = |from| BlockRange {
        from,
        count: MAX_COMPACT_RANGE,
    };

    let (addr, log) = fake_node(chain.clone(), None).await;
    let node = RpcClient::new(addr, None);
    let (tx, mut rx) = tokio::sync::mpsc::channel::<Range>(PREFETCH_RANGES);
    let fetcher = tokio::spawn(fetch(node.clone(), 0, tip, tx));
    for _ in 0..200 {
        if log.lock().len() == 2 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(
        *log.lock(),
        vec![
            full(0),
            BlockRange {
                from: 200,
                count: 21
            }
        ],
        "the next range is requested before the first is processed"
    );
    assert_eq!(rx.recv().await.unwrap().unwrap().len(), 200);
    assert_eq!(rx.recv().await.unwrap().unwrap().len(), 21);
    assert!(rx.recv().await.is_none());
    fetcher.await.unwrap();

    let (addr, _) = fake_node(chain.clone(), Some(0)).await;
    let mut w = Wallet::in_memory(&[1; 32], CHAIN, cfg(1)).unwrap();
    let err = sync(&mut w, &RpcClient::new(addr, None)).await.unwrap_err();
    assert!(
        matches!(&err, WalletError::Node(m) if m.contains("199 of 200")),
        "{err}"
    );
    assert_eq!(w.next_height(), 0);

    let (addr, log) = fake_node(chain.clone(), Some(200)).await;
    let err = sync(&mut w, &RpcClient::new(addr, None)).await.unwrap_err();
    assert!(
        matches!(&err, WalletError::Node(m) if m.contains("20 of 21")),
        "{err}"
    );
    assert_eq!(log.lock()[0], full(0));

    let (addr, log) = fake_node(chain.clone(), None).await;
    let mut w = Wallet::in_memory(&[1; 32], CHAIN, cfg(1)).unwrap();
    let r = sync(&mut w, &RpcClient::new(addr, None)).await.unwrap();
    assert_eq!(
        (r.height, r.blocks, w.next_height()),
        (tip, tip + 1, tip + 1)
    );
    assert_eq!(
        *log.lock(),
        vec![
            full(0),
            BlockRange {
                from: 200,
                count: 21
            }
        ]
    );
}

async fn fake_archive_node(
    chain: SimChain,
    fail_bulk: bool,
) -> (SocketAddr, Arc<Mutex<Vec<(String, BlockRange)>>>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let log = Arc::new(Mutex::new(Vec::<(String, BlockRange)>::new()));
    let log2 = log.clone();
    tokio::spawn(async move {
        let chain = Arc::new(chain);
        while let Ok((mut s, _)) = listener.accept().await {
            let (chain, log) = (chain.clone(), log2.clone());
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut tmp = [0u8; 1024];
                let (start, len) = loop {
                    let n = s.read(&mut tmp).await.unwrap_or(0);
                    if n == 0 {
                        return;
                    }
                    buf.extend_from_slice(&tmp[..n]);
                    if let Some(p) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        let head = String::from_utf8_lossy(&buf[..p]).to_ascii_lowercase();
                        let len = head
                            .lines()
                            .find_map(|l| l.strip_prefix("content-length:"))
                            .map_or(0, |v| v.trim().parse().unwrap());
                        break (p + 4, len);
                    }
                };
                while buf.len() < start + len {
                    let n = s.read(&mut tmp).await.unwrap_or(0);
                    if n == 0 {
                        return;
                    }
                    buf.extend_from_slice(&tmp[..n]);
                }
                let req: Value = serde_json::from_slice(&buf[start..start + len]).unwrap();
                let hash = |h: u64| hex::encode(chain.blocks[h as usize].header.hash());
                let resp = match req["method"].as_str() {
                    Some(CHAIN_INFO) => json!({
                        "jsonrpc": "2.0",
                        "id": 1,
                        "result": ChainInfo {
                            network: "devnet".into(),
                            chain_id: CHAIN,
                            height: chain.height(),
                            tip: hash(chain.height()),
                            total_work: String::new(),
                            difficulty: String::new(),
                            median_time_past: 0,
                            supply: 0,
                            treasury_unclaimed: 0,
                            treasury_claimed: 0,
                            next_claim_height: 0,
                            max_block_weight: 0,
                            commitment_root: String::new(),
                            mempool_txs: 0,
                            mempool_bytes: 0,
                            peers: 0,
                            version: String::new(),
                            sync_state: String::new(),
                            node_mode: "archive".into(),
                            chain_proof_height: 0,
                            agg_subtrees: 0,
                        }
                    }),
                    Some(m @ (CHAIN_BULK_CIPHERTEXTS | CHAIN_COMPACT_BLOCKS)) => {
                        let r: BlockRange = serde_json::from_value(req["params"].clone()).unwrap();
                        log.lock().push((m.to_string(), r));
                        if m == CHAIN_BULK_CIPHERTEXTS && fail_bulk {
                            json!({
                                "jsonrpc": "2.0",
                                "id": 1,
                                "error": { "code": -32000, "message": "bulk disabled" }
                            })
                        } else {
                            let end = (r.from + r.count).min(chain.height() + 1);
                            let blocks: Vec<BlockHex> = (r.from..end)
                                .map(|h| BlockHex {
                                    height: h,
                                    hash: hash(h),
                                    block: hex::encode(chain.blocks[h as usize].encode()),
                                })
                                .collect();
                            json!({ "jsonrpc": "2.0", "id": 1, "result": blocks })
                        }
                    }
                    _ => json!({ "jsonrpc": "2.0", "id": 1, "result": Value::Null }),
                };
                let body = serde_json::to_vec(&resp).unwrap();
                let head = format!("HTTP/1.1 200 OK\r\ncontent-length: {}\r\n\r\n", body.len());
                let _ = s.write_all(head.as_bytes()).await;
                let _ = s.write_all(&body).await;
            });
        }
    });
    (addr, log)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sync_uses_archive_bulk_ciphertexts_and_falls_back_to_compact() {
    let mut chain = SimChain::new();
    for _ in 0..MAX_COMPACT_RANGE + 20 {
        chain.push_empty(0);
    }
    let tip = chain.height();

    // Archive node serves all 221 blocks in a single bulk call.
    let (addr, log) = fake_archive_node(chain.clone(), false).await;
    let mut w = Wallet::in_memory(&[1; 32], CHAIN, cfg(1)).unwrap();
    let r = sync(&mut w, &RpcClient::new(addr, None)).await.unwrap();
    assert_eq!(
        (r.height, r.blocks, w.next_height()),
        (tip, tip + 1, tip + 1)
    );
    assert_eq!(
        *log.lock(),
        vec![(
            CHAIN_BULK_CIPHERTEXTS.to_string(),
            BlockRange {
                from: 0,
                count: tip + 1,
            }
        )]
    );

    // If bulk fails, wallet seamlessly falls back to chain_compact_blocks.
    let (addr, log) = fake_archive_node(chain, true).await;
    let mut w = Wallet::in_memory(&[1; 32], CHAIN, cfg(1)).unwrap();
    let r = sync(&mut w, &RpcClient::new(addr, None)).await.unwrap();
    assert_eq!(
        (r.height, r.blocks, w.next_height()),
        (tip, tip + 1, tip + 1)
    );
    assert_eq!(
        *log.lock(),
        vec![
            (
                CHAIN_BULK_CIPHERTEXTS.to_string(),
                BlockRange {
                    from: 0,
                    count: tip + 1,
                }
            ),
            (
                CHAIN_COMPACT_BLOCKS.to_string(),
                BlockRange {
                    from: 0,
                    count: MAX_COMPACT_RANGE,
                }
            ),
            (
                CHAIN_COMPACT_BLOCKS.to_string(),
                BlockRange {
                    from: MAX_COMPACT_RANGE,
                    count: 21,
                }
            ),
        ]
    );
}

fn service() -> (WalletService, tokio::runtime::Runtime) {
    let rt = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();
    let wallet = Wallet::in_memory(&[1; 32], CHAIN, cfg(1)).unwrap();
    let node = RpcClient::new("127.0.0.1:9".parse().unwrap(), None);
    let svc = WalletService::new(
        Arc::new(Mutex::new(wallet)),
        node,
        rt.handle().clone(),
        Some(100),
    );
    (svc, rt)
}

/// Retrying `wallet_transfer` after an RPC timeout must not pay twice.
#[test]
fn repeated_transfer_request_is_sent_once() {
    let (svc, _rt) = service();
    let sends = AtomicUsize::new(0);
    let result = TransferResult {
        txid: "ab".into(),
        fee: 1,
        change: 2,
        warning: None,
    };
    let send = |_: &TransferParams| {
        sends.fetch_add(1, Ordering::SeqCst);
        Ok(result.clone())
    };
    let p = TransferParams {
        to: "mzg3x".into(),
        amount: 5,
        fee_per_kib: None,
        request_id: Some("pay-1".into()),
    };
    assert_eq!(svc.transfer_once(p.clone(), send).unwrap(), result);
    assert_eq!(svc.transfer_once(p.clone(), send).unwrap(), result);
    assert_eq!(sends.load(Ordering::SeqCst), 1);
    let other = TransferParams {
        amount: 6,
        ..p.clone()
    };
    assert!(
        svc.transfer_once(other, send).is_err(),
        "id reused for another payment"
    );

    let running = TransferParams {
        request_id: Some("pay-2".into()),
        ..p.clone()
    };
    svc.transfer_once(running.clone(), |q| {
        let retry = svc.transfer_once(q.clone(), send);
        assert!(matches!(retry, Err(e) if e.message.contains("in progress")));
        send(q)
    })
    .unwrap();
    assert_eq!(sends.load(Ordering::SeqCst), 2);

    let failing = TransferParams {
        request_id: Some("pay-3".into()),
        ..p.clone()
    };
    assert!(
        svc.transfer_once(failing.clone(), |_| Err(WalletError::Node("down".into())))
            .is_err()
    );
    svc.transfer_once(failing, send).unwrap();
    assert_eq!(
        sends.load(Ordering::SeqCst),
        3,
        "a failed transfer may be retried"
    );

    let anonymous = TransferParams {
        request_id: None,
        ..p.clone()
    };
    svc.transfer_once(anonymous.clone(), send).unwrap();
    svc.transfer_once(anonymous, send).unwrap();
    assert_eq!(sends.load(Ordering::SeqCst), 5);
    let empty = TransferParams {
        request_id: Some(String::new()),
        ..p.clone()
    };
    assert!(svc.transfer_once(empty, send).is_err());

    for i in 0..service::MAX_REMEMBERED_TRANSFERS {
        let q = TransferParams {
            request_id: Some(format!("bulk-{i}")),
            ..p.clone()
        };
        svc.transfer_once(q, send).unwrap();
    }
    let sent = sends.load(Ordering::SeqCst);
    svc.transfer_once(p, send).unwrap();
    assert_eq!(
        sends.load(Ordering::SeqCst),
        sent + 1,
        "the oldest id was evicted"
    );
}

// Exercise the real atomic state writer and inject only the node's response.
// A directory in place of wallet.tmp fails even when running as root.
fn submission_wallet(name: &str) -> (PathBuf, Wallet) {
    let dir = std::env::temp_dir().join(format!("mozaga-wallet-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let w = Wallet::create(&dir, b"pw", Some(&[1; 32]), CHAIN, Argon2Cost::TEST, cfg(1)).unwrap();
    (dir, w)
}

fn test_spend(seed: u8) -> PreparedTransfer {
    let to = keys(2).card();
    PreparedTransfer {
        tx: pay(to, COIN, seed).body,
        amount: COIN,
        fee: 0,
        change: 0,
        to_fingerprint: to.address().fingerprint_hex(),
    }
}

fn fill_transfer_records(w: &mut Wallet) {
    for i in 0..MAX_TRANSFER_RECORDS {
        w.remember_transfer(TransferRecord {
            request_id: format!("old-{i}"),
            params: "{}".into(),
            txid: format!("tx-{i}"),
            fee: 1,
            change: 0,
            submitted: true,
        });
    }
}

#[tokio::test]
async fn failed_initial_save_and_refusal_restore_full_transfer_history() {
    let (dir, mut w) = submission_wallet("full");
    fill_transfer_records(&mut w);
    let now = w.cfg.pending_ttl_secs;
    w.record_sent(&test_spend(1), 0);
    w.record_sent(&test_spend(2), 1);
    w.save().unwrap();
    let original = std::fs::read(dir.join(STATE_FILE)).unwrap();
    let before = serde_json::to_vec(&w.extra).unwrap();
    let tmp = dir.join(STATE_FILE).with_extension("tmp");
    std::fs::create_dir(&tmp).unwrap();
    let prepared = test_spend(3);
    let request = || Some(("new", "{}".to_string()));
    let result = w
        .submit_with(&prepared, now, request(), async {
            panic!("a failed initial write must prevent submission")
        })
        .await;
    assert!(matches!(result, Err(WalletError::Io(_))));
    assert_eq!(serde_json::to_vec(&w.extra).unwrap(), before);
    assert_eq!(std::fs::read(dir.join(STATE_FILE)).unwrap(), original);

    std::fs::remove_dir(&tmp).unwrap();
    let result = w
        .submit_with(&prepared, now, request(), async {
            Err(WalletError::Refused("rejected".into()))
        })
        .await;
    assert!(matches!(result, Err(WalletError::Refused(_))));
    assert_eq!(serde_json::to_vec(&w.extra).unwrap(), before);
    let reopened = Wallet::open(&dir, b"pw", cfg(1)).unwrap();
    assert_eq!(serde_json::to_vec(&reopened.extra).unwrap(), before);
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn failed_refusal_rollback_matches_restart_and_blocks_retry() {
    let (dir, mut w) = submission_wallet("rollback");
    fill_transfer_records(&mut w);
    let prepared = test_spend(4);
    let p = TransferParams {
        request_id: Some("new".into()),
        to: "recipient".into(),
        amount: COIN,
        fee_per_kib: None,
    };
    let request = Some(("new", serde_json::to_string(&p).unwrap()));
    let err = w
        .submit_with(&prepared, 10, request, async {
            std::fs::create_dir(dir.join(STATE_FILE).with_extension("tmp")).unwrap();
            Err(WalletError::Refused("fee too low".into()))
        })
        .await
        .unwrap_err();
    assert!(matches!(err, WalletError::RollbackFailed { .. }));
    let message = err.to_string();
    assert!(
        message.contains("fee too low") && message.contains(STATE_FILE),
        "{message}"
    );
    assert_eq!(w.extra.transfers.len(), MAX_TRANSFER_RECORDS);
    assert!(w.transfer_record("old-0").is_none());
    assert!(!w.transfer_record("new").unwrap().submitted);
    assert_eq!(w.extra.pending.len(), 1);
    assert_eq!(w.extra.sent.len(), 1);
    let reopened = Wallet::open(&dir, b"pw", cfg(1)).unwrap();
    assert_eq!(w.extra.pending, reopened.extra.pending);
    assert_eq!(w.extra.sent, reopened.extra.sent);
    assert_eq!(w.extra.transfers, reopened.extra.transfers);
    for wallet in [w, reopened] {
        let svc = WalletService::new(
            Arc::new(Mutex::new(wallet)),
            RpcClient::new("127.0.0.1:9".parse().unwrap(), None),
            tokio::runtime::Handle::current(),
            None,
        );
        let result = svc
            .transfer_once(p.clone(), |_| panic!("must not resubmit"))
            .unwrap();
        assert_eq!(result.txid, hex::encode(prepared.tx.txid()));
        assert!(result.warning.is_some());
    }
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn accepted_and_uncertain_spends_keep_their_saved_locks() {
    let (dir, mut w) = submission_wallet("outcomes");
    let first = test_spend(5);
    let txid = hex::encode(first.tx.txid());
    let result = w
        .submit_with(&first, 20, Some(("accepted", "{}".into())), async {
            let checkpoint = Wallet::open(&dir, b"pw", cfg(1)).unwrap();
            assert_eq!(checkpoint.extra.pending[0].txid, txid);
            assert!(!checkpoint.transfer_record("accepted").unwrap().submitted);
            Ok(Submitted {
                txid: txid.clone(),
                new: true,
            })
        })
        .await
        .unwrap();
    assert_eq!(result.txid, txid);
    assert_eq!(result.warning, None);
    w.load_state().unwrap();
    assert!(w.transfer_record("accepted").unwrap().submitted);

    // Both keyed payments and anonymous intermediate merges retain their
    // locks if the node may have received the transaction.
    for (seed, request) in [(6, Some(("uncertain", "{}".into()))), (7, None)] {
        let result = w
            .submit_with(&test_spend(seed), 21, request, async {
                Err(WalletError::Node("lost reply".into()))
            })
            .await;
        assert!(matches!(result, Err(WalletError::Node(_))));
    }
    // A later refused merge rolls back only its own inputs.
    let result = w
        .submit_with(&test_spend(8), 22, None, async {
            Err(WalletError::Refused("rejected".into()))
        })
        .await;
    assert!(matches!(result, Err(WalletError::Refused(_))));
    let reopened = Wallet::open(&dir, b"pw", cfg(1)).unwrap();
    assert_eq!(reopened.extra.pending.len(), 3);
    assert_eq!(reopened.extra.sent.len(), 3);
    assert_eq!(reopened.extra.transfers.len(), 2);
    assert!(reopened.transfer_record("accepted").unwrap().submitted);
    assert!(!reopened.transfer_record("uncertain").unwrap().submitted);
    assert_eq!(w.extra.pending, reopened.extra.pending);
    assert_eq!(w.extra.sent, reopened.extra.sent);
    assert_eq!(w.extra.transfers, reopened.extra.transfers);
    std::fs::remove_dir_all(dir).unwrap();
}

/// Transfer saved, then a crash before submit: after restart the saved record
/// answers and nothing is resent.
#[test]
fn transfer_retried_after_a_restart_is_sent_once() {
    let dir = std::env::temp_dir().join(format!("mozaga-wallet-retry-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let p = TransferParams {
        to: "mzg3x".into(),
        amount: 5,
        fee_per_kib: None,
        request_id: Some("pay-crash".into()),
    };
    let mut w =
        Wallet::create(&dir, b"pw", Some(&[1; 32]), CHAIN, Argon2Cost::TEST, cfg(1)).unwrap();
    w.remember_transfer(TransferRecord {
        request_id: "pay-crash".into(),
        params: serde_json::to_string(&p).unwrap(),
        txid: "cd".into(),
        fee: 3,
        change: 4,
        submitted: false,
    });
    w.save().unwrap();
    drop(w);

    let rt = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();
    let reopen = || Wallet::open(&dir, b"pw", cfg(1)).unwrap();
    let node = || RpcClient::new("127.0.0.1:9".parse().unwrap(), None);
    let svc = WalletService::new(
        Arc::new(Mutex::new(reopen())),
        node(),
        rt.handle().clone(),
        Some(100),
    );
    let sends = AtomicUsize::new(0);
    let send = |_: &TransferParams| {
        sends.fetch_add(1, Ordering::SeqCst);
        Err(WalletError::Node("must not be called".into()))
    };
    let r = svc.transfer_once(p.clone(), send).unwrap();
    assert_eq!((r.txid.as_str(), r.fee, r.change), ("cd", 3, 4));
    assert!(r.warning.is_some(), "the submission was never confirmed");
    let other = TransferParams {
        amount: 6,
        ..p.clone()
    };
    assert!(svc.transfer_once(other, send).is_err());
    assert_eq!(sends.load(Ordering::SeqCst), 0);

    let mut w = reopen();
    w.mark_submitted("pay-crash");
    w.save().unwrap();
    let svc = WalletService::new(
        Arc::new(Mutex::new(reopen())),
        node(),
        rt.handle().clone(),
        Some(100),
    );
    assert_eq!(svc.transfer_once(p, send).unwrap().warning, None);
    assert_eq!(sends.load(Ordering::SeqCst), 0);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn weak_or_huge_keystore_costs_are_refused() {
    use crate::keystore::check_cost;
    assert!(check_cost(Argon2Cost::WALLET).is_ok());
    assert!(check_cost(Argon2Cost::TEST).is_err());
    let weak = [
        Argon2Cost {
            memory_kib: 1024,
            ..Argon2Cost::WALLET
        },
        Argon2Cost {
            iterations: 1,
            ..Argon2Cost::WALLET
        },
        Argon2Cost {
            memory_kib: u32::MAX,
            ..Argon2Cost::WALLET
        },
        Argon2Cost {
            parallelism: 0,
            ..Argon2Cost::WALLET
        },
    ];
    for c in weak {
        assert!(check_cost(c).is_err(), "{c:?}");
    }
}

#[test]
fn node_text_is_sanitized() {
    assert_eq!(sanitize("a\x1b[2Jb\u{202e}c\r\n\u{7}"), "a[2Jbc");
    assert_eq!(sanitize(&"x".repeat(5_000)).len(), 1_024);
}

#[test]
fn devnet_treasury_belongs_to_the_published_seed() {
    let keys = Keys::from_seed(&crate::DEVNET_TREASURY_SEED).unwrap();
    assert_eq!(
        hex::encode(keys.treasury_inner()),
        hex::encode(mozaga_consensus::params::DEVNET_TREASURY_INNER)
    );
    assert_eq!(
        ChainParams::devnet().treasury.inner,
        mozaga_consensus::params::DEVNET_TREASURY_INNER
    );
}

#[test]
fn dust_change_goes_to_the_fee() {
    let fee = |n| estimate_fee(n, 1000);
    let dust = fee(2) - fee(1);
    let amount = 10_000_000;
    let s = transfer::select_inputs(&[amount + fee(1) + dust], amount, 1000, 0)
        .unwrap()
        .unwrap();
    assert_eq!((s.fee, s.change), (fee(1) + dust, 0));
    let s = transfer::select_inputs(&[amount + fee(1) + dust + 1], amount, 1000, 0)
        .unwrap()
        .unwrap();
    assert_eq!((s.fee, s.change), (fee(1), dust + 1));
}

/// Merge rounds of `merge_groups` until the payment fits in four notes.
fn merge_rounds(mut values: Vec<u64>, amount: u64) -> Vec<usize> {
    let mut rounds = Vec::new();
    loop {
        values.sort_unstable_by(|a, b| b.cmp(a));
        if transfer::select_inputs(&values, amount, 1000, 0)
            .unwrap()
            .is_some()
        {
            return rounds;
        }
        let groups = transfer::merge_groups(&values, amount, 1000).unwrap();
        assert!(!groups.is_empty() && rounds.len() < 10);
        rounds.push(groups.len());
        let mut merged = Vec::new();
        let mut used = vec![false; values.len()];
        for g in &groups {
            assert!((2..=4).contains(&g.len()));
            merged.push(g.iter().map(|&i| values[i]).sum::<u64>() - estimate_fee(g.len(), 1000));
            g.iter().for_each(|&i| used[i] = true);
        }
        values = values
            .iter()
            .zip(&used)
            .filter(|(_, u)| !**u)
            .map(|(v, _)| *v)
            .chain(merged)
            .collect();
    }
}

#[test]
fn fragmented_payments_merge_only_what_they_need() {
    // 100 notes of 1 EXO paying 50: 13 merges, then 3, then the payment.
    assert_eq!(merge_rounds(vec![COIN; 100], 50 * COIN), vec![13, 3]);
    assert_eq!(merge_rounds(vec![COIN; 6], 5 * COIN - COIN / 10), vec![1]);
    assert!(matches!(
        transfer::merge_groups(&[COIN; 10], 10 * COIN, 1000),
        Err(WalletError::InsufficientFunds { .. })
    ));
}

#[test]
fn treasury_claims_are_found_and_spendable() {
    let mut chain = SimChain::new();
    chain.push_empty(0);
    let claim = 7 * COIN;
    let mut cb = filler_coinbase(2);
    cb.treasury_claim = claim;
    chain.push_with(cb, vec![], 0);
    for _ in 0..6 {
        chain.push_empty(0);
    }
    let mut treasury = Wallet::in_memory(&DEVNET_TREASURY_SEED, CHAIN, cfg(1)).unwrap();
    let mut other = Wallet::in_memory(&[1; 32], CHAIN, cfg(1)).unwrap();
    sync_all(&mut treasury, &chain);
    sync_all(&mut other, &chain);
    assert!(
        other.notes().is_empty(),
        "only the treasury key finds the claim"
    );
    let notes = treasury.notes();
    assert_eq!(notes.len(), 1);
    assert!(notes[0].coinbase && notes[0].position.is_some());
    assert_eq!(treasury.balance(0).spendable, claim);

    let req = TransferRequest {
        to: keys(2).card().clone(),
        amount: COIN,
        fee_per_kib: RELAY_MIN_FEE_PER_KIB,
    };
    let p = treasury.prepare_transfer(&req, 0).unwrap();
    assert_eq!(p.tx.anchor, chain.tree.root());
    assert!(mozaga_zk::StarkVerifier::new().verify_transfer(&p.tx.statement(CHAIN), &p.tx.proof));
}

#[test]
fn fee_record_keeps_the_cheapest_rate_of_full_blocks() {
    use mozaga_primitives::constants::MAX_BLOCK_TXS;
    let mut chain = SimChain::new();
    let txs: Vec<CompactTx> = (0..MAX_BLOCK_TXS as u32)
        .map(|i| {
            let mut t = pay(keys(250).card(), 1, i as u8);
            t.body.fee = 1_000_000 + u64::from(i) * 1000;
            t.body.nullifiers[0][1] = 0xfe;
            t
        })
        .collect();
    let lowest = txs.iter().map(CompactTx::fee_per_kib).min().unwrap();
    chain.push_with(filler_coinbase(1), txs, 0);
    chain.push_with(filler_coinbase(2), vec![pay(keys(250).card(), 1, 77)], 0);
    let mut w = Wallet::in_memory(&[1; 32], CHAIN, cfg(1)).unwrap();
    sync_all(&mut w, &chain);
    assert_eq!(Vec::from(w.state.fee_record.clone()), vec![lowest, 0]);
    let s = fees::suggest(&[lowest; 20]);
    assert_eq!(s.normal, fees::level_up(lowest));
}

fn legacy_kdf<const N: usize>(seed: &[u8; 32], label: &[u8]) -> [u8; N] {
    let mut out = [0u8; N];
    mozaga_crypto::hash::shake256(
        &[
            b"MOZAGA-V2-KEY",
            &(label.len() as u64).to_le_bytes(),
            label,
            seed,
        ],
        &mut out,
    );
    out
}

#[test]
fn card_zero_keeps_the_single_card_keys() {
    let k = keys(1);
    let seed = [1; 32];
    let (ask, nk) = (
        legacy_kdf::<32>(&seed, b"ask"),
        legacy_kdf::<32>(&seed, b"nk"),
    );
    let pk = mozaga_primitives::note::derive_pk(&mozaga_primitives::note::derive_ak(&ask), &nk);
    assert_eq!(k.address().pk, pk);
    assert_eq!(*k.default_card().nk, nk);
    let kem = mozaga_crypto::note_kem::NoteSecretKey::from_seeds(
        &legacy_kdf::<64>(&seed, b"ml-kem-1024"),
        legacy_kdf::<32>(&seed, b"classic-mceliece-460896"),
    )
    .unwrap();
    assert_eq!(kem.public(), k.card().kem());

    // An MZGCARD1 card of the same keys converts to card 0.
    let public = k.card().kem();
    let mut address = vec![2u8];
    address.extend_from_slice(&pk);
    address.extend_from_slice(&public.mlkem_bytes());
    address.extend_from_slice(&mozaga_crypto::note_kem::mce_digest(public.mce_bytes()));
    let check = mozaga_crypto::sha384(&[&address]);
    address.extend_from_slice(&check[..4]);
    let mut legacy = b"MZGCARD1".to_vec();
    legacy.extend_from_slice(&address);
    legacy.extend_from_slice(public.mce_bytes());
    assert_eq!(&KeyCard::decode(&legacy).unwrap(), k.card());
    let mut bad = legacy.clone();
    if let Some(b) = bad.last_mut() {
        *b ^= 1;
    }
    assert!(KeyCard::decode(&bad).is_err());
}

#[test]
fn named_cards_receive_spend_and_persist() {
    let dir = std::env::temp_dir().join(format!("mozaga-wallet-cards-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let mut w =
        Wallet::create(&dir, b"pw", Some(&[1; 32]), CHAIN, Argon2Cost::TEST, cfg(1)).unwrap();
    for label in ["family", "friends", "business", "untrustworthy", "work"] {
        w.new_card(label).unwrap();
    }
    let long = "x".repeat(MAX_CARD_LABEL_CHARS + 1);
    for bad in [" family ", "", long.as_str(), "a\nb"] {
        assert!(
            matches!(w.new_card(bad), Err(WalletError::Cards(_))),
            "{bad:?}"
        );
    }
    let work = w.card_by_label(Some("work")).unwrap().clone();
    let cards = w.keys().cards();
    assert_eq!(cards.len(), 6);
    for (i, a) in cards.iter().enumerate() {
        for b in &cards[i + 1..] {
            assert_ne!(a.address().pk, b.address().pk);
            assert_ne!(a.card().kem().mlkem_bytes(), b.card().kem().mlkem_bytes());
            assert_ne!(a.card().kem().mce_bytes(), b.card().kem().mce_bytes());
        }
    }
    assert_eq!(cards[5].card(), &work);
    assert_eq!(w.card_for(work.address()).unwrap(), work);
    let untrusted = w.card_by_label(Some("untrustworthy")).unwrap().encode();
    assert!(
        !untrusted.windows(13).any(|x| x == b"untrustworthy"),
        "labels stay out of the card"
    );

    let other = keys(2);
    let mut chain = SimChain::new();
    let txs = vec![pay(w.card(), 3 * COIN, 41), pay(&work, 2 * COIN, 42)];
    chain.push(other.card(), 1, txs, 0);
    chain.push(other.card(), 1, vec![], 0);
    sync_all(&mut w, &chain);
    let mut by_card: Vec<(u8, u64)> = w.notes().iter().map(|n| (n.card, n.value)).collect();
    by_card.sort_unstable();
    assert_eq!(by_card, vec![(0, 3 * COIN), (5, 2 * COIN)]);
    assert!(w.history().iter().any(|h| matches!(
        h,
        HistoryEntry::Received { card: 5, value, .. } if *value == 2 * COIN
    )));
    let balances: Vec<u64> = w.cards().iter().map(|c| c.balance).collect();
    assert_eq!(balances, vec![3 * COIN, 0, 0, 0, 0, 2 * COIN]);

    let mut single = Wallet::in_memory(&[1; 32], CHAIN, cfg(1)).unwrap();
    sync_all(&mut single, &chain);
    assert_eq!(
        single.balance(0).total,
        3 * COIN,
        "only issued cards are scanned"
    );

    let mut restored = Wallet::in_memory(&[1; 32], CHAIN, cfg(1)).unwrap();
    restored.issue_all_cards().unwrap();
    assert!(matches!(
        restored.new_card("more"),
        Err(WalletError::Cards(_))
    ));
    assert!(matches!(
        restored.keys.grow_to(MAX_CARDS + 1),
        Err(WalletError::Cards(_))
    ));
    sync_all(&mut restored, &chain);
    assert_eq!(restored.balance(0).total, 5 * COIN);
    assert_eq!(
        (
            restored.cards()[5].label.as_str(),
            restored.cards()[5].balance
        ),
        ("card-5", 2 * COIN)
    );

    let req = TransferRequest {
        to: other.card().clone(),
        amount: 4 * COIN,
        fee_per_kib: 100,
    };
    let p = w.prepare_transfer(&req, 0).unwrap();
    assert_eq!(
        p.tx.nullifiers.len(),
        2,
        "spends card 0 and card 5 together"
    );
    assert!(mozaga_zk::StarkVerifier::new().verify_transfer(&p.tx.statement(CHAIN), &p.tx.proof));
    chain.push(other.card(), 1, vec![compact(&p.tx)], 0);
    sync_all(&mut w, &chain);
    let unspent: Vec<(u8, u64)> = w
        .notes()
        .iter()
        .filter(|n| n.spent_height.is_none())
        .map(|n| (n.card, n.value))
        .collect();
    assert_eq!(unspent, vec![(0, p.change)], "change goes to card 0");

    w.rename_card("untrustworthy", "acquaintances").unwrap();
    assert!(matches!(
        w.rename_card("family", "friends"),
        Err(WalletError::Cards(_))
    ));
    assert!(matches!(
        w.rename_card("nobody", "x"),
        Err(WalletError::Cards(_))
    ));
    w.save().unwrap();
    let reopened = Wallet::open(&dir, b"pw", cfg(1)).unwrap();
    assert_eq!(reopened.cards(), w.cards());
    assert_eq!(reopened.cards()[4].label, "acquaintances");
    assert_eq!(reopened.notes(), w.notes());
    let _ = std::fs::remove_dir_all(&dir);
}
