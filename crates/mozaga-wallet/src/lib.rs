//! Mozaga v2 wallet: keys, keystore, scanning, note selection, transfer proving.
//! Sync core with no storage deps; `sync` feeds it from a node, `service` serves JSON-RPC.

pub mod fees;
pub mod headers;
pub mod keys;
pub mod keystore;
pub mod note;
pub mod scan;
pub mod service;
pub mod sync;
mod transfer;

#[cfg(test)]
mod tests;

use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use mozaga_consensus::ChainParams;
use mozaga_consensus::pow::SeedEngines;
use mozaga_crypto::aead::{open, seal};
use mozaga_crypto::kdf::Argon2Cost;
use mozaga_crypto::rng::random_array;
use mozaga_ledger::state::genesis_header;
use mozaga_primitives::{CompactBlock, Hash48, Header, Reader};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

pub use fees::{FeeSuggestion, RELAY_MIN_FEE_PER_KIB};
pub use keys::{
    Address, CARD_BYTES, CardKeys, KeyCard, Keys, MAX_CARDS, seed_from_backup, seed_to_backup,
};
pub use keystore::Keystore;
pub use scan::{Applied, HistoryEntry, OwnedNote, ScanState};
pub use transfer::{PreparedTransfer, SendStep, TransferRequest, estimate_fee};

pub const KEYSTORE_FILE: &str = "keystore.json";
pub const STATE_FILE: &str = "wallet.state";

/// Label of card 0.
pub const DEFAULT_CARD_LABEL: &str = "default";
pub const MAX_CARD_LABEL_CHARS: usize = 32;

/// Seed of the devnet treasury wallet, public so devnet tests can claim and
/// spend the treasury. Its `treasury_inner` is `DEVNET_TREASURY_INNER`.
pub const DEVNET_TREASURY_SEED: [u8; 32] = [0x54; 32];

#[derive(Debug, thiserror::Error)]
pub enum WalletError {
    #[error("invalid address: {0}")]
    Address(&'static str),
    #[error("invalid key card: {0}")]
    Card(&'static str),
    #[error("key cards: {0}")]
    Cards(String),
    #[error("no key card for address {0}; import the payee's key card first")]
    UnknownRecipient(String),
    #[error("invalid seed backup: {0}")]
    Seed(&'static str),
    #[error("keystore: {0}")]
    Keystore(&'static str),
    #[error("wrong password")]
    WrongPassword,
    #[error("crypto: {0}")]
    Crypto(String),
    #[error("i/o: {0}")]
    Io(String),
    #[error("wallet state: {0}")]
    State(&'static str),
    #[error("node: {0}")]
    Node(String),
    /// Node refused the tx, so it was not sent.
    #[error("node refused the transaction: {0}")]
    Refused(String),
    #[error("{refusal}; saving the rollback failed: {save}; the spend remains pending")]
    RollbackFailed {
        refusal: Box<WalletError>,
        save: Box<WalletError>,
    },
    #[error("amount: {0}")]
    Amount(&'static str),
    #[error("insufficient funds: spendable {spendable}, needed {needed}")]
    InsufficientFunds { spendable: u64, needed: u64 },
    /// The payment needs more than 4 notes and `prepare_transfer` doesn't
    /// merge; `prepare_send` does.
    #[error("the payment needs more than 4 notes; send merges them first")]
    NeedsMerge,
    #[error(
        "funds are split across too many notes and earlier transactions of this wallet are still confirming; send again once they are spendable"
    )]
    MergesPending,
    #[error(
        "the payment needs more than 4 notes: submitted {0} merge transactions; send again once they are spendable"
    )]
    MergesSubmitted(usize),
    #[error(
        "no two spendable notes merge into more than the fee to spend the result; nothing to consolidate"
    )]
    NothingToConsolidate,
    #[error("prover: {0}")]
    Prover(String),
    #[error("unknown chain id {0:#x}")]
    UnknownChain(u64),
}

#[derive(Debug, Clone, Copy)]
pub struct WalletConfig {
    /// Blocks a note must be buried under before it is spent.
    pub min_confirmations: u64,
    /// Seconds after which an unconfirmed outgoing spend is forgotten.
    pub pending_ttl_secs: u64,
    /// With more spendable notes than this, payments also spend the smallest
    /// notes in their unused input slots. 0 disables it.
    pub sweep_threshold: usize,
}

impl Default for WalletConfig {
    fn default() -> Self {
        Self {
            min_confirmations: 10,
            pending_ttl_secs: 24 * 3600,
            sweep_threshold: 8,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct Balance {
    pub spendable: u64,
    /// In the tree but with fewer than `min_confirmations`.
    pub confirming: u64,
    /// Coinbase outputs waiting for maturity.
    pub immature: u64,
    /// Notes locked by our unconfirmed outgoing transactions.
    pub pending_out: u64,
    pub total: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CardInfo {
    pub index: u8,
    /// Local name; never part of the card or the chain.
    pub label: String,
    pub address: String,
    pub fingerprint: String,
    /// Unspent notes paid to this card (change counts toward card 0).
    pub balance: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PendingSpend {
    pub nullifier: String,
    pub txid: String,
    pub created: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SentRecord {
    pub txid: String,
    pub to: String,
    pub amount: u64,
    pub fee: u64,
    pub created: u64,
}

/// Transfer with a client request id. Saved with its inputs locked before
/// submit, so a retry after a crash or timeout returns it instead of paying twice.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TransferRecord {
    pub request_id: String,
    /// Request params (JSON); reusing the id for another transfer is refused.
    pub params: String,
    pub txid: String,
    pub fee: u64,
    pub change: u64,
    /// Node accepted it; false if the wallet stopped or the node didn't
    /// answer during submit.
    pub submitted: bool,
}

/// Persisted request IDs, oldest dropped first. The RPC cache uses the same
/// bound but also counts in-flight requests and can evict in a different order.
pub const MAX_TRANSFER_RECORDS: usize = 256;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct Extra {
    pending: Vec<PendingSpend>,
    sent: Vec<SentRecord>,
    #[serde(default)]
    transfers: Vec<TransferRecord>,
}

/// Only the changes needed to reverse one spend under exclusive wallet access.
struct SpendUndo {
    kept_pending: usize,
    expired: Vec<(usize, PendingSpend)>,
    keyed: bool,
    displaced: Option<(usize, TransferRecord)>,
}

pub struct Wallet {
    keys: Keys,
    chain_id: u64,
    params: ChainParams,
    /// Genesis header hash; a node serving another is refused.
    genesis: Hash48,
    /// Zaga engines for recent seeds, to verify PoW.
    engines: Arc<SeedEngines>,
    cfg: WalletConfig,
    state: ScanState,
    /// State before block `h`, for recent `h` (reorg rollback).
    snapshots: BTreeMap<u64, ScanState>,
    extra: Extra,
    /// Imported key cards by address fingerprint.
    contacts: BTreeMap<String, KeyCard>,
    /// Labels of our issued key cards, by slot; same length as `keys.cards()`.
    card_labels: Vec<String>,
    dir: Option<PathBuf>,
}

impl core::fmt::Debug for Wallet {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Wallet")
            .field("chain_id", &self.chain_id)
            .field("address", &self.keys.address().fingerprint_hex())
            .field("state", &self.state)
            .finish_non_exhaustive()
    }
}

/// Parses a decimal EXO amount (up to 8 fractional digits) into atomic units.
pub fn parse_amount(s: &str) -> Result<u64, WalletError> {
    let s = s.trim();
    let (whole, frac) = match s.split_once('.') {
        Some((w, f)) => (w, Some(f)),
        None => (s, None),
    };
    let digits = |x: &str| !x.is_empty() && x.bytes().all(|b| b.is_ascii_digit());
    if !digits(whole) || frac.is_some_and(|f| !digits(f) || f.len() > 8) {
        return Err(WalletError::Amount(
            "expected a decimal amount with at most 8 fractional digits",
        ));
    }
    let w: u64 = whole
        .parse()
        .map_err(|_| WalletError::Amount("amount too large"))?;
    let f: u64 = format!("{:0<8}", frac.unwrap_or(""))
        .parse()
        .map_err(|_| WalletError::Amount("bad fraction"))?;
    w.checked_mul(mozaga_primitives::constants::COIN)
        .and_then(|x| x.checked_add(f))
        .ok_or(WalletError::Amount("amount too large"))
}

pub fn format_amount(units: u64) -> String {
    let coin = mozaga_primitives::constants::COIN;
    format!("{}.{:08}", units / coin, units % coin)
}

impl Wallet {
    /// Never persisted (tests, watch tools).
    pub fn in_memory(
        seed: &[u8; 32],
        chain_id: u64,
        cfg: WalletConfig,
    ) -> Result<Self, WalletError> {
        let params =
            ChainParams::by_chain_id(chain_id).ok_or(WalletError::UnknownChain(chain_id))?;
        Self::with_params(seed, params, cfg)
    }

    pub(crate) fn with_params(
        seed: &[u8; 32],
        params: ChainParams,
        cfg: WalletConfig,
    ) -> Result<Self, WalletError> {
        Ok(Self {
            keys: Keys::from_seed(seed)?,
            chain_id: params.chain_id,
            genesis: genesis_header(&params).hash(),
            engines: Arc::new(SeedEngines::new(params.clone())),
            params,
            cfg,
            state: ScanState::default(),
            snapshots: BTreeMap::new(),
            extra: Extra::default(),
            contacts: BTreeMap::new(),
            card_labels: vec![DEFAULT_CARD_LABEL.to_string()],
            dir: None,
        })
    }

    /// Writes `dir/keystore.json` from `seed` (or a fresh one).
    pub fn create(
        dir: &Path,
        password: &[u8],
        seed: Option<&[u8; 32]>,
        chain_id: u64,
        cost: Argon2Cost,
        cfg: WalletConfig,
    ) -> Result<Self, WalletError> {
        let fresh;
        let seed = match seed {
            Some(s) => s,
            None => {
                fresh = Zeroizing::new(
                    random_array::<32>().map_err(|e| WalletError::Crypto(e.to_string()))?,
                );
                &*fresh
            }
        };
        let mut w = Self::in_memory(seed, chain_id, cfg)?;
        let ks = Keystore::seal(
            seed,
            password,
            chain_id,
            &w.keys.address().fingerprint_hex(),
            cost,
        )?;
        ks.save(&dir.join(KEYSTORE_FILE))?;
        w.dir = Some(dir.to_path_buf());
        w.save()?;
        Ok(w)
    }

    pub fn open(dir: &Path, password: &[u8], cfg: WalletConfig) -> Result<Self, WalletError> {
        let path = dir.join(KEYSTORE_FILE);
        let ks = Keystore::load(&path)?;
        let seed = ks.unseal(password)?;
        let mut w = Self::in_memory(&seed, ks.chain_id, cfg)?;
        let fingerprint = w.keys.address().fingerprint_hex();
        if fingerprint != ks.address_fingerprint {
            // AEAD authenticated the seed, so only the address format changed
            // (e.g. mzg3 to mzg4): store the new fingerprint.
            Keystore::seal(&seed, password, ks.chain_id, &fingerprint, ks.cost())?
                .replace(&path)?;
        }
        w.dir = Some(dir.to_path_buf());
        w.load_state()?;
        Ok(w)
    }

    fn state_ad(&self) -> Vec<u8> {
        [
            b"MZ2-WALLET-STATE-V1".as_slice(),
            &self.chain_id.to_le_bytes(),
        ]
        .concat()
    }

    fn load_state(&mut self) -> Result<(), WalletError> {
        let Some(dir) = &self.dir else { return Ok(()) };
        let path = dir.join(STATE_FILE);
        let bytes = match std::fs::read(&path) {
            Ok(b) => b,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(WalletError::Io(format!("{}: {e}", path.display()))),
        };
        if bytes.len() < 12 {
            return Err(WalletError::State("truncated state file"));
        }
        let (nonce, ct) = bytes.split_at(12);
        let nonce: [u8; 12] = nonce
            .try_into()
            .map_err(|_| WalletError::State("bad nonce"))?;
        let pt = Zeroizing::new(
            open(&self.keys.state_key(), &nonce, &self.state_ad(), ct)
                .map_err(|_| WalletError::State("state file corrupt"))?,
        );
        let mut r = Reader::new(&pt);
        let scan = r
            .bytes_u32(usize::MAX, "scan")
            .map_err(|_| WalletError::State("bad state"))?;
        let extra = r
            .bytes_u32(usize::MAX, "extra")
            .map_err(|_| WalletError::State("bad state"))?;
        if r.remaining() > 0 {
            let n = r.u32().map_err(|_| WalletError::State("bad contacts"))?;
            for _ in 0..n {
                let card = KeyCard::decode(
                    r.bytes_u32(CARD_BYTES, "card")
                        .map_err(|_| WalletError::State("bad contacts"))?,
                )?;
                self.contacts.insert(card.address().fingerprint_hex(), card);
            }
        }
        if r.remaining() > 0 {
            let bad = |_| WalletError::State("bad card labels");
            let n = usize::from(r.u8().map_err(bad)?);
            let mut labels = Vec::with_capacity(n);
            for _ in 0..n {
                let b = r
                    .bytes_u32(4 * MAX_CARD_LABEL_CHARS, "label")
                    .map_err(bad)?;
                labels.push(
                    String::from_utf8(b.to_vec())
                        .map_err(|_| WalletError::State("bad card labels"))?,
                );
            }
            if labels.is_empty() || labels.len() > MAX_CARDS {
                return Err(WalletError::State("bad card labels"));
            }
            self.keys.grow_to(labels.len())?;
            self.card_labels = labels;
        }
        if ScanState::is_outdated(scan) {
            return Ok(());
        }
        self.state = ScanState::decode(scan, &self.keys)
            .map_err(|_| WalletError::State("bad scan state"))?;
        self.extra =
            serde_json::from_slice(extra).map_err(|_| WalletError::State("bad pending records"))?;
        self.prune_notes();
        Ok(())
    }

    pub fn save(&self) -> Result<(), WalletError> {
        let Some(dir) = &self.dir else { return Ok(()) };
        let mut pt = Zeroizing::new(Vec::new());
        mozaga_primitives::codec::put_bytes_u32(&mut pt, &Zeroizing::new(self.state.encode()));
        let extra = Zeroizing::new(
            serde_json::to_vec(&self.extra).map_err(|e| WalletError::Io(e.to_string()))?,
        );
        mozaga_primitives::codec::put_bytes_u32(&mut pt, &extra);
        pt.extend_from_slice(&(self.contacts.len() as u32).to_le_bytes());
        for card in self.contacts.values() {
            mozaga_primitives::codec::put_bytes_u32(&mut pt, &card.encode());
        }
        pt.push(self.card_labels.len() as u8);
        for label in &self.card_labels {
            mozaga_primitives::codec::put_bytes_u32(&mut pt, label.as_bytes());
        }
        let nonce = random_array::<12>().map_err(|e| WalletError::Crypto(e.to_string()))?;
        let mut out = nonce.to_vec();
        out.extend_from_slice(&seal(&self.keys.state_key(), &nonce, &self.state_ad(), &pt));
        keystore::write_private(&dir.join(STATE_FILE), &out, true)
    }

    pub fn keys(&self) -> &Keys {
        &self.keys
    }

    pub fn address(&self) -> &Address {
        self.keys.address()
    }

    pub fn card(&self) -> &KeyCard {
        self.keys.card()
    }

    /// Remembers a payee's key card; returns its address fingerprint.
    pub fn import_card(&mut self, card: KeyCard) -> String {
        let fp = card.address().fingerprint_hex();
        self.contacts.insert(fp.clone(), card);
        fp
    }

    pub fn contacts(&self) -> impl Iterator<Item = &KeyCard> {
        self.contacts.values()
    }

    /// Our issued key cards with their labels and balances.
    pub fn cards(&self) -> Vec<CardInfo> {
        let mut balances = vec![0u64; self.card_labels.len()];
        for n in self.state.notes.iter().filter(|n| n.spent_height.is_none()) {
            if let Some(b) = balances.get_mut(usize::from(n.card)) {
                *b = b.saturating_add(n.value);
            }
        }
        self.keys
            .cards()
            .iter()
            .zip(&self.card_labels)
            .zip(balances)
            .enumerate()
            .map(|(i, ((k, label), balance))| CardInfo {
                index: i as u8,
                label: label.clone(),
                address: k.address().encode(),
                fingerprint: k.address().fingerprint_hex(),
                balance,
            })
            .collect()
    }

    /// Our card named `label`; card 0 if `None`.
    pub fn card_by_label(&self, label: Option<&str>) -> Result<&KeyCard, WalletError> {
        let Some(label) = label else {
            return Ok(self.card());
        };
        let label = label.trim();
        self.card_labels
            .iter()
            .position(|l| l == label)
            .and_then(|i| self.keys.card_keys(i))
            .map(CardKeys::card)
            .ok_or_else(|| WalletError::Cards(format!("no key card named {label:?}")))
    }

    fn check_new_label(&self, label: &str) -> Result<String, WalletError> {
        let label = label.trim();
        if label.is_empty()
            || label.chars().count() > MAX_CARD_LABEL_CHARS
            || label.chars().any(char::is_control)
        {
            return Err(WalletError::Cards(format!(
                "a card name needs 1 to {MAX_CARD_LABEL_CHARS} printable characters"
            )));
        }
        if self.card_labels.iter().any(|l| l == label) {
            return Err(WalletError::Cards(format!(
                "a key card named {label:?} already exists"
            )));
        }
        Ok(label.to_string())
    }

    /// Issues the next key card under `label` (runs McEliece keygen). Payments
    /// to it are found from the next scanned block on.
    pub fn new_card(&mut self, label: &str) -> Result<&KeyCard, WalletError> {
        let label = self.check_new_label(label)?;
        let n = self.card_labels.len();
        if n >= MAX_CARDS {
            return Err(WalletError::Cards(format!(
                "all {MAX_CARDS} key cards are issued; rename one instead"
            )));
        }
        self.keys.grow_to(n + 1)?;
        self.card_labels.push(label);
        Ok(self.keys.cards()[n].card())
    }

    pub fn rename_card(&mut self, from: &str, to: &str) -> Result<(), WalletError> {
        let from = from.trim();
        let i = self
            .card_labels
            .iter()
            .position(|l| l == from)
            .ok_or_else(|| WalletError::Cards(format!("no key card named {from:?}")))?;
        let to = self.check_new_label(to)?;
        self.card_labels[i] = to;
        Ok(())
    }

    /// After restoring from a seed: which cards were handed out isn't
    /// recoverable, so all `MAX_CARDS` are issued (named `card-N`) and scanned.
    pub fn issue_all_cards(&mut self) -> Result<(), WalletError> {
        self.keys.grow_to(MAX_CARDS)?;
        for i in self.card_labels.len()..MAX_CARDS {
            self.card_labels.push(format!("card-{i}"));
        }
        Ok(())
    }

    /// Card for paying `address`: one of ours or an imported one.
    pub fn card_for(&self, address: &Address) -> Result<KeyCard, WalletError> {
        if let Some(k) = self.keys.cards().iter().find(|k| k.address() == address) {
            return Ok(k.card().clone());
        }
        let fp = address.fingerprint_hex();
        self.contacts
            .get(&fp)
            .filter(|c| c.address() == address)
            .cloned()
            .ok_or(WalletError::UnknownRecipient(fp))
    }

    pub fn chain_id(&self) -> u64 {
        self.chain_id
    }

    pub fn params(&self) -> &ChainParams {
        &self.params
    }

    pub fn config(&self) -> WalletConfig {
        self.cfg
    }

    pub fn next_height(&self) -> u64 {
        self.state.next_height
    }

    pub fn tip(&self) -> Option<Hash48> {
        self.state.tip
    }

    pub fn notes(&self) -> &[OwnedNote] {
        &self.state.notes
    }

    pub fn history(&self) -> &[HistoryEntry] {
        &self.state.history
    }

    pub fn sent(&self) -> &[SentRecord] {
        &self.extra.sent
    }

    /// Fee rates suggested by the last `FEE_RECORD_BLOCKS` scanned blocks.
    pub fn fee_suggestion(&self) -> FeeSuggestion {
        let record: Vec<u64> = self.state.fee_record.iter().copied().collect();
        fees::suggest(&record)
    }

    /// Applies the next block (see `apply_blocks`).
    pub fn apply_block(
        &mut self,
        block: &CompactBlock,
        node_height: u64,
    ) -> Result<Applied, WalletError> {
        self.apply_blocks(
            std::slice::from_ref(block),
            node_height,
            service::unix_now(),
        )
    }

    /// Verifies headers (`headers::verify`), then applies consecutive blocks all
    /// or nothing. `Reorg` if the first doesn't extend our tip. Snapshots are
    /// kept only near `node_height`.
    pub fn apply_blocks(
        &mut self,
        blocks: &[CompactBlock],
        node_height: u64,
        now: u64,
    ) -> Result<Applied, WalletError> {
        let Some(first) = blocks.first() else {
            return Ok(Applied::Ok {
                received: 0,
                spent: 0,
            });
        };
        if first.header.height != self.state.next_height {
            return Err(WalletError::State("block out of order"));
        }
        if self.state.tip.is_some_and(|t| first.header.parent != t) {
            return Ok(Applied::Reorg);
        }
        let headers: Vec<&Header> = blocks.iter().map(|b| &b.header).collect();
        headers::verify(
            &self.state.window,
            &self.genesis,
            &self.params,
            &self.engines,
            &headers,
            now,
        )?;
        let start = first.header.height;
        let state = self.state.clone();
        let pending = self.extra.pending.clone();
        let (mut received, mut spent) = (0, 0);
        for b in blocks {
            let err = match self.apply_verified(b, node_height) {
                Ok(Applied::Ok {
                    received: r,
                    spent: s,
                }) => {
                    received += r;
                    spent += s;
                    continue;
                }
                Ok(Applied::Reorg) => WalletError::State("verified blocks do not link"),
                Err(e) => e,
            };
            self.state = state;
            self.extra.pending = pending;
            self.snapshots.retain(|h, _| *h < start);
            return Err(err);
        }
        Ok(Applied::Ok { received, spent })
    }

    fn apply_verified(
        &mut self,
        block: &CompactBlock,
        node_height: u64,
    ) -> Result<Applied, WalletError> {
        let h = block.header.height;
        let snapshot = h.saturating_add(120) > node_height;
        let before = snapshot.then(|| self.state.clone());
        let out = self.state.apply(&self.keys, &self.params, block)?;
        if let Applied::Ok { spent, .. } = out {
            if let Some(before) = before {
                self.snapshots.insert(h, before);
                self.snapshots
                    .retain(|k, _| *k + 110 > h && (*k + 12 > h || k % 10 == 0));
            }
            if spent > 0 {
                self.drop_confirmed_pending();
            }
            self.prune_notes();
        }
        Ok(out)
    }

    /// Drops dead notes (`ScanState::prune`) and the pending spends of those
    /// that were spent: their spend is confirmed.
    fn prune_notes(&mut self) {
        let dropped: std::collections::HashSet<String> =
            self.state.prune().iter().map(hex::encode).collect();
        if !dropped.is_empty() {
            self.extra
                .pending
                .retain(|p| !dropped.contains(&p.nullifier));
        }
    }

    fn drop_confirmed_pending(&mut self) {
        let spent: std::collections::HashSet<String> = self
            .state
            .notes
            .iter()
            .filter(|n| n.spent_height.is_some())
            .map(|n| hex::encode(n.nf))
            .collect();
        self.extra.pending.retain(|p| !spent.contains(&p.nullifier));
    }

    /// Undoes at least the tip block. False if no snapshot was deep enough and
    /// the wallet restarted from genesis.
    pub fn rollback(&mut self) -> bool {
        let tip_height = self.state.next_height.saturating_sub(1);
        match self
            .snapshots
            .range(..=tip_height)
            .next_back()
            .map(|(k, _)| *k)
        {
            Some(k) => {
                if let Some(s) = self.snapshots.remove(&k) {
                    self.state = s;
                }
                self.snapshots.retain(|h, _| *h < k);
                true
            }
            None => {
                self.state = ScanState::default();
                self.snapshots.clear();
                false
            }
        }
    }

    /// Drops all scan state; rescans from genesis.
    pub fn reset_scan(&mut self) {
        self.state = ScanState::default();
        self.snapshots.clear();
    }

    fn pending_nullifiers(&self, now: u64) -> HashMap<String, &PendingSpend> {
        self.extra
            .pending
            .iter()
            .filter(|p| now.saturating_sub(p.created) < self.cfg.pending_ttl_secs)
            .map(|p| (p.nullifier.clone(), p))
            .collect()
    }

    /// From the creating block, not tree insertion: a coinbase enters the tree
    /// only after maturity, already that deep.
    fn confirmations(&self, n: &OwnedNote) -> u64 {
        match (n.inserted_at, self.state.height()) {
            (Some(_), Some(tip)) if tip >= n.height => tip - n.height + 1,
            _ => 0,
        }
    }

    pub(crate) fn spendable_notes(&self, now: u64) -> Vec<&OwnedNote> {
        let pending = self.pending_nullifiers(now);
        let mut v: Vec<&OwnedNote> = self
            .state
            .notes
            .iter()
            .filter(|n| n.spent_height.is_none() && n.witness.is_some() && n.value > 0)
            .filter(|n| !pending.contains_key(&hex::encode(n.nf)))
            .filter(|n| self.confirmations(n) >= self.cfg.min_confirmations)
            .collect();
        v.sort_by(|a, b| b.value.cmp(&a.value).then(a.position.cmp(&b.position)));
        v
    }

    /// For automatic consolidation: more spendable notes than one payment can
    /// spend and than `sweep_threshold`, no spend of ours unconfirmed, and
    /// `prepare_consolidation` at this fee rate has notes to merge.
    pub fn consolidation_due(&self, fee_per_kib: u64, now: u64) -> bool {
        let threshold = self
            .cfg
            .sweep_threshold
            .max(mozaga_primitives::constants::MAX_INPUTS);
        self.pending_nullifiers(now).is_empty()
            && self.spendable_notes(now).len() > threshold
            && self.consolidation_inputs(fee_per_kib, now).is_some()
    }

    pub fn balance(&self, now: u64) -> Balance {
        let pending = self.pending_nullifiers(now);
        let mut b = Balance::default();
        for n in self.state.notes.iter().filter(|n| n.spent_height.is_none()) {
            b.total = b.total.saturating_add(n.value);
            let bucket = if pending.contains_key(&hex::encode(n.nf)) {
                &mut b.pending_out
            } else if n.position.is_none() {
                &mut b.immature
            } else if self.confirmations(n) < self.cfg.min_confirmations {
                &mut b.confirming
            } else {
                &mut b.spendable
            };
            *bucket = bucket.saturating_add(n.value);
        }
        b
    }

    /// A spend of ours is unconfirmed, or an output of a tx we sent (change,
    /// merges) has fewer than `min_confirmations`. Notes from others don't
    /// count, so incoming payments can't hold back our merges.
    pub fn own_txs_settling(&self, now: u64) -> bool {
        if !self.pending_nullifiers(now).is_empty() {
            return true;
        }
        let sent: std::collections::HashSet<&str> =
            self.extra.sent.iter().map(|s| s.txid.as_str()).collect();
        self.state.notes.iter().any(|n| {
            n.spent_height.is_none()
                && !n.coinbase
                && self.confirmations(n) < self.cfg.min_confirmations
                && sent.contains(hex::encode(n.txid).as_str())
        })
    }

    /// Records a tx and locks its inputs, including before node submission.
    pub fn record_sent(&mut self, p: &PreparedTransfer, now: u64) {
        self.stage_spend(p, now, None);
    }

    fn stage_spend(
        &mut self,
        p: &PreparedTransfer,
        now: u64,
        record: Option<TransferRecord>,
    ) -> SpendUndo {
        let mut expired = Vec::new();
        let mut index = 0;
        self.extra.pending.retain(|lock| {
            let keep = now.saturating_sub(lock.created) < self.cfg.pending_ttl_secs;
            if !keep {
                expired.push((index, lock.clone()));
            }
            index += 1;
            keep
        });
        let kept_pending = self.extra.pending.len();
        let txid = hex::encode(p.tx.txid());
        if self.cfg.pending_ttl_secs > 0 {
            for nf in &p.tx.nullifiers {
                self.extra.pending.push(PendingSpend {
                    nullifier: hex::encode(nf),
                    txid: txid.clone(),
                    created: now,
                });
            }
        }
        self.extra.sent.push(SentRecord {
            txid,
            to: p.to_fingerprint.clone(),
            amount: p.amount,
            fee: p.fee,
            created: now,
        });
        SpendUndo {
            kept_pending,
            expired,
            keyed: record.is_some(),
            displaced: record.and_then(|r| self.insert_transfer(r)),
        }
    }

    /// Returns the staged record so a failed rollback write can reapply it.
    fn undo_spend(&mut self, undo: SpendUndo) -> Option<TransferRecord> {
        self.extra.sent.pop();
        self.extra.pending.truncate(undo.kept_pending);
        for (index, lock) in undo.expired {
            self.extra.pending.insert(index, lock);
        }
        let record = if undo.keyed {
            self.extra.transfers.pop()
        } else {
            None
        };
        if let Some((index, old)) = undo.displaced {
            self.extra.transfers.insert(index, old);
        }
        record
    }

    pub fn transfer_record(&self, request_id: &str) -> Option<&TransferRecord> {
        self.extra
            .transfers
            .iter()
            .find(|t| t.request_id == request_id)
    }

    #[cfg(test)]
    fn remember_transfer(&mut self, record: TransferRecord) {
        let _ = self.insert_transfer(record);
    }

    fn insert_transfer(&mut self, record: TransferRecord) -> Option<(usize, TransferRecord)> {
        let t = &mut self.extra.transfers;
        let displaced = t
            .iter()
            .position(|x| x.request_id == record.request_id)
            .or_else(|| (t.len() >= MAX_TRANSFER_RECORDS).then_some(0))
            .map(|i| (i, t.remove(i)));
        t.push(record);
        displaced
    }

    pub fn mark_submitted(&mut self, request_id: &str) {
        if let Some(t) = self
            .extra
            .transfers
            .iter_mut()
            .find(|t| t.request_id == request_id)
        {
            t.submitted = true;
        }
    }

    /// Unlocks all inputs (e.g. after the tx was dropped).
    pub fn forget_pending(&mut self) {
        self.extra.pending.clear();
    }
}
