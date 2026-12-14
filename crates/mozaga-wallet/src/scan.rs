//! Scan state: tree frontier, owned notes and witnesses, history, recent headers.
//! Inserts in ledger order (tx outputs in block order, then the coinbase and
//! treasury claim of `h - maturity`) and checks the root against every header.

use std::collections::{HashMap, VecDeque};

use mozaga_consensus::ChainParams;
use mozaga_ledger::tree::{DEPTH, empty_root};
use mozaga_ledger::{CommitmentTree, Witness};
use mozaga_primitives::codec::put_bytes_u32;
use mozaga_primitives::constants::MAX_BLOCK_TXS;
use mozaga_primitives::note::{claim_seed, coinbase_seed, nullifier};
use mozaga_primitives::{
    CodecError, CompactBlock, Hash48, Nullifier, Reader, ZERO_HASH, merkle_root,
};
use serde::{Deserialize, Serialize};

use crate::WalletError;
use crate::headers::HeaderWindow;
use crate::keys::Keys;
use crate::note::{change_key, decapsulate, open_note};

const STATE_VERSION: u16 = 7;

/// Blocks in the fee record behind the wallet's fee suggestion.
pub const FEE_RECORD_BLOCKS: usize = 20;

/// Blocks after its spend that a spent note is kept. Deeper than any reorg
/// the wallet undoes from snapshots (`Wallet::rollback`).
pub const SPENT_NOTE_HORIZON: u64 = 120;

#[derive(Clone, PartialEq, Eq)]
pub struct OwnedNote {
    /// Key card the note pays; change, treasury claims and merges use card 0.
    pub card: u8,
    pub value: u64,
    /// Nullifier seed: first nullifier of the creating tx, or the block's coinbase seed.
    pub seed: Nullifier,
    /// Output index in the creating tx (0 for coinbase).
    pub index: u64,
    pub r: [u8; 32],
    pub cm: Hash48,
    pub nf: Nullifier,
    /// Creating block.
    pub height: u64,
    pub coinbase: bool,
    /// Creating tx (zero for coinbase).
    pub txid: Hash48,
    /// Leaf position once in the tree (coinbase: after maturity).
    pub position: Option<u64>,
    /// Height the commitment entered the tree.
    pub inserted_at: Option<u64>,
    pub witness: Option<Witness>,
    pub spent_height: Option<u64>,
    pub spent_txid: Option<Hash48>,
}

impl core::fmt::Debug for OwnedNote {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("OwnedNote")
            .field("card", &self.card)
            .field("value", &self.value)
            .field("height", &self.height)
            .field("position", &self.position)
            .field("spent_height", &self.spent_height)
            .finish_non_exhaustive()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum HistoryEntry {
    Received {
        height: u64,
        txid: String,
        value: u64,
        coinbase: bool,
        /// Key card that was paid.
        #[serde(default)]
        card: u8,
    },
    Spent {
        height: u64,
        txid: String,
        value: u64,
    },
}

#[derive(Clone, Default)]
pub struct ScanState {
    /// Height of the next block to apply.
    pub next_height: u64,
    pub tip: Option<Hash48>,
    pub tree: CommitmentTree,
    /// Coinbase and claim notes waiting for maturity, in insertion order.
    pub coinbase_queue: VecDeque<(u64, Hash48)>,
    /// Per recent block, oldest first: the lowest fee per KiB it included if
    /// it was full, else 0 (it had room for any fee).
    pub fee_record: VecDeque<u64>,
    pub notes: Vec<OwnedNote>,
    pub history: Vec<HistoryEntry>,
    pub window: HeaderWindow,
    by_nf: HashMap<Nullifier, usize>,
    by_cm: HashMap<Hash48, usize>,
}

impl core::fmt::Debug for ScanState {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ScanState")
            .field("next_height", &self.next_height)
            .field("notes", &self.notes.len())
            .finish_non_exhaustive()
    }
}

/// Result of applying one block.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Applied {
    Ok {
        received: usize,
        spent: usize,
    },
    /// Block doesn't extend our tip: roll back and refetch.
    Reorg,
}

impl ScanState {
    fn index(&mut self) {
        self.by_nf = self
            .notes
            .iter()
            .enumerate()
            .map(|(i, n)| (n.nf, i))
            .collect();
        self.by_cm = self
            .notes
            .iter()
            .enumerate()
            .map(|(i, n)| (n.cm, i))
            .collect();
    }

    pub fn height(&self) -> Option<u64> {
        self.next_height.checked_sub(1)
    }

    /// Drops notes that can never be spent again: unspent zero-value notes
    /// and notes spent `SPENT_NOTE_HORIZON` or more blocks ago. Returns their
    /// nullifiers. History keeps the record.
    pub fn prune(&mut self) -> Vec<Nullifier> {
        let tip = self.height().unwrap_or(0);
        let mut dropped = Vec::new();
        self.notes.retain(|n| {
            let keep = match n.spent_height {
                Some(s) => s.saturating_add(SPENT_NOTE_HORIZON) > tip,
                None => n.value > 0,
            };
            if !keep {
                dropped.push(n.nf);
            }
            keep
        });
        if !dropped.is_empty() {
            self.index();
        }
        dropped
    }

    pub(crate) fn add_note(&mut self, n: OwnedNote) -> usize {
        let i = self.notes.len();
        self.by_nf.insert(n.nf, i);
        self.by_cm.insert(n.cm, i);
        self.notes.push(n);
        i
    }

    /// Appends a leaf and advances live witnesses. The witness for `mine` is
    /// made before the leaf enters the tree.
    fn append_leaf(
        &mut self,
        cm: Hash48,
        mine: Option<usize>,
        height: u64,
    ) -> Result<(), WalletError> {
        for n in self.notes.iter_mut() {
            if let Some(w) = n.witness.as_mut() {
                w.append(cm)
                    .map_err(|_| WalletError::State("commitment tree full"))?;
            }
        }
        if let Some(i) = mine {
            let n = &mut self.notes[i];
            n.witness = Some(Witness::for_next_leaf(&self.tree, cm));
            n.position = Some(self.tree.size());
            n.inserted_at = Some(height);
        }
        self.tree
            .append(cm)
            .map_err(|_| WalletError::State("commitment tree full"))
    }

    /// Checks tx and commitment roots on a tree copy, so a bad block is
    /// refused before any state changes.
    fn check_roots(&self, block: &CompactBlock, maturity: u64) -> Result<(), WalletError> {
        let h = block.header.height;
        if merkle_root(&block.txids()) != block.header.tx_root {
            return Err(WalletError::Node(format!(
                "transactions at height {h} do not match the header: the node altered the block"
            )));
        }
        let full = |_| WalletError::Node(format!("block {h} overflows the commitment tree"));
        let mut tree = self.tree.clone();
        for out in block.txs.iter().flat_map(|t| &t.body.outputs) {
            tree.append(out.cm).map_err(full)?;
        }
        if h > maturity {
            let matured = self.matured(h - maturity)?;
            for (_, cm) in self.coinbase_queue.iter().take(matured) {
                tree.append(*cm).map_err(full)?;
            }
        }
        if tree.root() != block.header.commitment_root {
            return Err(WalletError::Node(format!(
                "commitment root mismatch at height {h}: the node omitted or reordered outputs"
            )));
        }
        Ok(())
    }

    /// How many queue entries (coinbase, then any claim) were created at
    /// `height`; there is always a coinbase.
    fn matured(&self, height: u64) -> Result<usize, WalletError> {
        let n = self
            .coinbase_queue
            .iter()
            .take_while(|(h, _)| *h == height)
            .count();
        if n == 0 {
            return Err(WalletError::State(
                "coinbase queue out of sync; rescan required",
            ));
        }
        Ok(n)
    }

    /// Applies a block with a verified header (`headers::verify`). State is
    /// unchanged on error.
    pub fn apply(
        &mut self,
        keys: &Keys,
        params: &ChainParams,
        block: &CompactBlock,
    ) -> Result<Applied, WalletError> {
        let header = &block.header;
        let h = header.height;
        if h != self.next_height {
            return Err(WalletError::State("block out of order"));
        }
        if let Some(tip) = self.tip
            && header.parent != tip
        {
            return Ok(Applied::Reorg);
        }
        let hash = header.hash();
        if h == 0 {
            if header.commitment_root != empty_root(DEPTH) {
                return Err(WalletError::Node(
                    "genesis commits to a non-empty tree".into(),
                ));
            }
            self.tip = Some(hash);
            self.next_height = 1;
            self.window.push(header, hash, params);
            return Ok(Applied::Ok {
                received: 0,
                spent: 0,
            });
        }

        let maturity = params.coinbase_maturity;
        self.check_roots(block, maturity)?;
        let mut received = 0;
        let mut spent = 0;
        for ctx in &block.txs {
            let txid = ctx.txid();
            let tx = &ctx.body;
            let ours = tx.nullifiers.iter().any(|nf| self.by_nf.contains_key(nf));
            for nf in &tx.nullifiers {
                if let Some(&i) = self.by_nf.get(nf) {
                    let n = &mut self.notes[i];
                    if n.spent_height.is_none() {
                        n.spent_height = Some(h);
                        n.spent_txid = Some(txid);
                        n.witness = None;
                        let value = n.value;
                        self.history.push(HistoryEntry::Spent {
                            height: h,
                            txid: hex::encode(txid),
                            value,
                        });
                        spent += 1;
                    }
                }
            }
            let first_nf = tx.nullifiers.first().copied().unwrap_or_default();
            let cms: Vec<Hash48> = tx.outputs.iter().map(|o| o.cm).collect();
            let kem_keys = decapsulate(keys, &tx.kem, &cms);
            let change_pk = keys.default_card().pk;
            for (j, out) in tx.outputs.iter().enumerate() {
                let index = j as u64;
                let note = kem_keys
                    .iter()
                    .find_map(|(slot, k)| {
                        let pk = &keys.cards()[*slot].pk;
                        open_note(k, out, pk, &first_nf, index).map(|pt| (*slot, pt))
                    })
                    .or_else(|| {
                        ours.then(|| change_key(keys, &first_nf, &out.cm))
                            .and_then(|k| open_note(&k, out, &change_pk, &first_nf, index))
                            .map(|pt| (0, pt))
                    });
                let mine = match note {
                    Some((slot, pt)) if pt.value > 0 && !self.by_cm.contains_key(&out.cm) => {
                        received += 1;
                        self.history.push(HistoryEntry::Received {
                            height: h,
                            txid: hex::encode(txid),
                            value: pt.value,
                            coinbase: false,
                            card: slot as u8,
                        });
                        Some(self.add_note(OwnedNote {
                            card: slot as u8,
                            value: pt.value,
                            seed: first_nf,
                            index,
                            r: pt.r,
                            cm: out.cm,
                            nf: nullifier(&keys.cards()[slot].nk, &first_nf, index),
                            height: h,
                            coinbase: false,
                            txid,
                            position: None,
                            inserted_at: None,
                            witness: None,
                            spent_height: None,
                            spent_txid: None,
                        }))
                    }
                    _ => None,
                };
                self.append_leaf(out.cm, mine, h)?;
            }
        }
        if h > maturity {
            for _ in 0..self.matured(h - maturity)? {
                let Some((_, cm)) = self.coinbase_queue.pop_front() else {
                    break;
                };
                let mine = self
                    .by_cm
                    .get(&cm)
                    .copied()
                    .filter(|i| self.notes[*i].coinbase && self.notes[*i].position.is_none());
                self.append_leaf(cm, mine, h)?;
            }
        }
        let coinbase = &block.coinbase.output;
        self.coinbase_queue.push_back((h, coinbase.cm));
        let seed = coinbase_seed(params.chain_id, h);
        let coinbase_note = decapsulate(keys, &block.coinbase.kem, &[coinbase.cm])
            .iter()
            .find_map(|(slot, k)| {
                open_note(k, coinbase, &keys.cards()[*slot].pk, &seed, 0).map(|pt| (*slot, pt))
            });
        if let Some((slot, pt)) = coinbase_note
            && pt.value > 0
            && !self.by_cm.contains_key(&coinbase.cm)
        {
            received += 1;
            self.history.push(HistoryEntry::Received {
                height: h,
                txid: String::new(),
                value: pt.value,
                coinbase: true,
                card: slot as u8,
            });
            self.add_note(OwnedNote {
                card: slot as u8,
                value: pt.value,
                seed,
                index: 0,
                r: pt.r,
                cm: coinbase.cm,
                nf: nullifier(&keys.cards()[slot].nk, &seed, 0),
                height: h,
                coinbase: true,
                txid: ZERO_HASH,
                position: None,
                inserted_at: None,
                witness: None,
                spent_height: None,
                spent_txid: None,
            });
        }
        if let Some(cm) = block
            .coinbase
            .claim_cm(params.chain_id, &params.treasury.inner)
        {
            self.coinbase_queue.push_back((h, cm));
            let value = block.coinbase.treasury_claim;
            if keys.treasury_inner() == params.treasury.inner && !self.by_cm.contains_key(&cm) {
                let seed = claim_seed(params.chain_id, h);
                received += 1;
                self.history.push(HistoryEntry::Received {
                    height: h,
                    txid: String::new(),
                    value,
                    coinbase: true,
                    card: 0,
                });
                self.add_note(OwnedNote {
                    card: 0,
                    value,
                    seed,
                    index: 0,
                    r: *keys.treasury_r,
                    cm,
                    nf: nullifier(&keys.default_card().nk, &seed, 0),
                    height: h,
                    coinbase: true,
                    txid: ZERO_HASH,
                    position: None,
                    inserted_at: None,
                    witness: None,
                    spent_height: None,
                    spent_txid: None,
                });
            }
        }
        let full = block.txs.len() >= MAX_BLOCK_TXS
            || header
                .block_weight
                .saturating_add(crate::transfer::estimate_weight(2))
                > params.max_block_weight;
        let lowest = block.txs.iter().map(|t| t.fee_per_kib()).min();
        if self.fee_record.len() >= FEE_RECORD_BLOCKS {
            self.fee_record.pop_front();
        }
        self.fee_record
            .push_back(lowest.filter(|_| full).unwrap_or(0));
        self.tip = Some(hash);
        self.next_height = h + 1;
        self.window.push(header, hash, params);
        Ok(Applied::Ok { received, spent })
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut o = STATE_VERSION.to_le_bytes().to_vec();
        o.extend_from_slice(&self.next_height.to_le_bytes());
        match &self.tip {
            Some(t) => {
                o.push(1);
                o.extend_from_slice(t);
            }
            None => o.push(0),
        }
        self.window.encode(&mut o);
        o.extend_from_slice(&self.tree.encode());
        o.extend_from_slice(&(self.coinbase_queue.len() as u32).to_le_bytes());
        for (h, cm) in &self.coinbase_queue {
            o.extend_from_slice(&h.to_le_bytes());
            o.extend_from_slice(cm);
        }
        o.push(self.fee_record.len() as u8);
        for f in &self.fee_record {
            o.extend_from_slice(&f.to_le_bytes());
        }
        o.extend_from_slice(&(self.notes.len() as u32).to_le_bytes());
        for n in &self.notes {
            o.push(n.card);
            o.extend_from_slice(&n.value.to_le_bytes());
            o.extend_from_slice(&n.seed);
            o.extend_from_slice(&n.index.to_le_bytes());
            o.extend_from_slice(&n.r);
            o.extend_from_slice(&n.cm);
            o.extend_from_slice(&n.height.to_le_bytes());
            o.push(u8::from(n.coinbase));
            o.extend_from_slice(&n.txid);
            put_opt_u64(&mut o, n.position);
            put_opt_u64(&mut o, n.inserted_at);
            match &n.witness {
                Some(w) => {
                    o.push(1);
                    put_bytes_u32(&mut o, &w.encode());
                }
                None => o.push(0),
            }
            put_opt_u64(&mut o, n.spent_height);
            match &n.spent_txid {
                Some(t) => {
                    o.push(1);
                    o.extend_from_slice(t);
                }
                None => o.push(0),
            }
        }
        let history = serde_json::to_vec(&self.history).unwrap_or_default();
        put_bytes_u32(&mut o, &history);
        o
    }

    /// State from an older wallet version (stale note derivations or no header
    /// window). Discarded and rescanned.
    pub fn is_outdated(bytes: &[u8]) -> bool {
        bytes
            .get(..2)
            .is_some_and(|v| u16::from_le_bytes([v[0], v[1]]) < STATE_VERSION)
    }

    pub fn decode(bytes: &[u8], keys: &Keys) -> Result<Self, CodecError> {
        let mut r = Reader::new(bytes);
        if r.u16()? != STATE_VERSION {
            return Err(CodecError::Invalid("wallet state version"));
        }
        let next_height = r.u64()?;
        let tip = match r.u8()? {
            0 => None,
            1 => Some(r.array()?),
            _ => return Err(CodecError::Invalid("tip flag")),
        };
        let window = HeaderWindow::decode(&mut r)?;
        let consistent = match (next_height.checked_sub(1), window.tip()) {
            (None, None) => tip.is_none(),
            (Some(h), Some(t)) => t.height == h && tip == Some(t.hash()),
            _ => false,
        };
        if !consistent {
            return Err(CodecError::Invalid("header window"));
        }
        let tree = CommitmentTree::decode_from(&mut r)?;
        let nq = r.u32()? as usize;
        let mut coinbase_queue = VecDeque::with_capacity(nq.min(4096));
        for _ in 0..nq {
            coinbase_queue.push_back((r.u64()?, r.array()?));
        }
        let nf = usize::from(r.u8()?);
        if nf > FEE_RECORD_BLOCKS {
            return Err(CodecError::TooLong("fee record"));
        }
        let fee_record = (0..nf).map(|_| r.u64()).collect::<Result<_, _>>()?;
        let nn = r.u32()? as usize;
        let mut notes = Vec::with_capacity(nn.min(1 << 16));
        for _ in 0..nn {
            let card = r.u8()?;
            let card_keys = keys
                .card_keys(usize::from(card))
                .ok_or(CodecError::Invalid("note of an unknown key card"))?;
            let value = r.u64()?;
            let seed: Nullifier = r.array()?;
            let index = r.u64()?;
            let rr = r.array()?;
            let cm = r.array()?;
            let height = r.u64()?;
            let coinbase = r.u8()? == 1;
            let txid = r.array()?;
            let position = opt_u64(&mut r)?;
            let inserted_at = opt_u64(&mut r)?;
            let witness = match r.u8()? {
                0 => None,
                1 => Some(Witness::decode(r.bytes_u32(1 << 16, "witness")?)?),
                _ => return Err(CodecError::Invalid("witness flag")),
            };
            let spent_height = opt_u64(&mut r)?;
            let spent_txid = match r.u8()? {
                0 => None,
                1 => Some(r.array()?),
                _ => return Err(CodecError::Invalid("spent flag")),
            };
            notes.push(OwnedNote {
                card,
                value,
                seed,
                index,
                r: rr,
                cm,
                nf: nullifier(&card_keys.nk, &seed, index),
                height,
                coinbase,
                txid,
                position,
                inserted_at,
                witness,
                spent_height,
                spent_txid,
            });
        }
        let history_bytes = r.bytes_u32(64 << 20, "history")?;
        let history =
            serde_json::from_slice(history_bytes).map_err(|_| CodecError::Invalid("history"))?;
        r.finish()?;
        let mut s = Self {
            next_height,
            tip,
            tree,
            coinbase_queue,
            fee_record,
            notes,
            history,
            window,
            ..Default::default()
        };
        s.index();
        Ok(s)
    }
}

fn put_opt_u64(o: &mut Vec<u8>, v: Option<u64>) {
    match v {
        Some(x) => {
            o.push(1);
            o.extend_from_slice(&x.to_le_bytes());
        }
        None => o.push(0),
    }
}

fn opt_u64(r: &mut Reader<'_>) -> Result<Option<u64>, CodecError> {
    match r.u8()? {
        0 => Ok(None),
        1 => Ok(Some(r.u64()?)),
        _ => Err(CodecError::Invalid("option flag")),
    }
}
