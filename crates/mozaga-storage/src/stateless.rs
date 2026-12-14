//! Constant-size persistent store and node storage modes.
//!
//! - [`NodeMode::Stateless`]: retains the latest `ChainProof`, tip `Header`,
//!   `CommitmentTree` frontier, `recent_roots` anchor ring, and a bounded
//!   `MAX_REORG_DEPTH + 1` reorg window.
//! - [`NodeMode::Stateful`]: also maintains the nullifier SMT for mining and
//!   local `BlockStateAir` witness generation.
//! - [`NodeMode::Archive`]: retains full compact-block ciphertext history and
//!   serves oblivious height ranges via `chain_bulk_ciphertexts`.

use std::collections::VecDeque;
use std::path::Path;

use mozaga_consensus::params::MAX_REORG_DEPTH;
use mozaga_ledger::tree::CommitmentTree;
use mozaga_primitives::{Hash48, Header};
use redb::{Database, ReadableTable, TableDefinition};

use crate::StorageError;

/// Node storage and RPC serving mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum NodeMode {
    /// Pruned validating node retaining only the latest `ChainProof` and reorg window.
    #[default]
    Stateless,
    /// Full state node maintaining the nullifier SMT for mining and proving.
    Stateful,
    /// Full history node serving bulk ciphertext ranges for wallet recovery.
    Archive,
}

impl NodeMode {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Stateless => "stateless",
            Self::Stateful => "stateful",
            Self::Archive => "archive",
        }
    }

    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "stateless" => Some(Self::Stateless),
            "stateful" => Some(Self::Stateful),
            "archive" => Some(Self::Archive),
            _ => None,
        }
    }

    #[must_use]
    pub const fn retains_nullifier_smt(self) -> bool {
        matches!(self, Self::Stateful | Self::Archive)
    }

    #[must_use]
    pub const fn serves_bulk_ciphertexts(self) -> bool {
        matches!(self, Self::Archive)
    }
}

impl core::fmt::Display for NodeMode {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(self.as_str())
    }
}

const STATELESS_META: TableDefinition<&str, &[u8]> = TableDefinition::new("stateless_meta");
const STATELESS_REORG: TableDefinition<u64, &[u8]> = TableDefinition::new("stateless_reorg");

/// Constant-size persistent store for verified `ChainProof` state.
///
/// Retains at most `MAX_REORG_DEPTH + 1` reorg slots, the latest `ChainProof`
/// (~600 KB per step), tip `Header`, `CommitmentTree` frontier, and the
/// `recent_roots` anchor ring.
#[derive(Debug)]
pub struct StatelessStore {
    db: Database,
    reorg_window: usize,
    recent_roots: VecDeque<Hash48>,
    anchor_window: usize,
    tip_height: u64,
    tip_header: Option<Header>,
    commitment_tree: CommitmentTree,
}

impl StatelessStore {
    pub fn open(path: &Path, anchor_window: usize) -> Result<Self, StorageError> {
        let db = Database::create(path)?;
        let wtx = db.begin_write()?;
        {
            let _ = wtx.open_table(STATELESS_META)?;
            let _ = wtx.open_table(STATELESS_REORG)?;
        }
        wtx.commit()?;

        let rtx = db.begin_read()?;
        let meta = rtx.open_table(STATELESS_META)?;
        let tip_header = match meta.get("tip_header")? {
            Some(v) => Some(
                Header::decode(v.value())
                    .map_err(|e| StorageError::Corrupt(format!("stateless tip_header: {e}")))?,
            ),
            None => None,
        };
        let tip_height = tip_header.as_ref().map_or(0, |h| h.height);
        let commitment_tree = match meta.get("tree_frontier")? {
            Some(v) => CommitmentTree::decode(v.value())
                .map_err(|e| StorageError::Corrupt(format!("stateless tree_frontier: {e}")))?,
            None => CommitmentTree::new(),
        };
        let mut recent_roots = VecDeque::with_capacity(anchor_window);
        if let Some(v) = meta.get("recent_roots")? {
            let raw = v.value();
            if raw.len() % 48 != 0 {
                return Err(StorageError::Corrupt(
                    "stateless recent_roots length".into(),
                ));
            }
            for chunk in raw.chunks_exact(48) {
                let mut h = [0u8; 48];
                h.copy_from_slice(chunk);
                recent_roots.push_back(h);
            }
            while recent_roots.len() > anchor_window {
                let _ = recent_roots.pop_front();
            }
        }
        drop(meta);
        drop(rtx);

        Ok(Self {
            db,
            reorg_window: MAX_REORG_DEPTH as usize + 1,
            recent_roots,
            anchor_window,
            tip_height,
            tip_header,
            commitment_tree,
        })
    }

    /// Persist a verified `ChainProof` and its matching tip metadata, pruning
    /// reorg slots older than `reorg_window`.
    pub fn save_chain_proof(
        &mut self,
        header: Header,
        commitment_tree: CommitmentTree,
        mut recent_roots: VecDeque<Hash48>,
        chain_proof_bytes: &[u8],
    ) -> Result<(), StorageError> {
        let h = header.height;
        while recent_roots.len() > self.anchor_window {
            let _ = recent_roots.pop_front();
        }
        let mut roots_buf = Vec::with_capacity(recent_roots.len() * 48);
        for root in &recent_roots {
            roots_buf.extend_from_slice(root);
        }
        let wtx = self.db.begin_write()?;
        {
            let mut meta = wtx.open_table(STATELESS_META)?;
            meta.insert("tip_header", header.encode().as_slice())?;
            meta.insert("chain_proof", chain_proof_bytes)?;
            meta.insert("tree_frontier", commitment_tree.encode().as_slice())?;
            meta.insert("recent_roots", roots_buf.as_slice())?;

            let mut reorg = wtx.open_table(STATELESS_REORG)?;
            reorg.insert(h, header.encode().as_slice())?;
            let prune_below = h.saturating_sub((self.reorg_window as u64).saturating_sub(1));
            let stale_keys: Vec<u64> = reorg
                .range(0..prune_below)?
                .filter_map(|res| res.ok().map(|(k, _)| k.value()))
                .collect();
            for k in stale_keys {
                let _ = reorg.remove(k)?;
            }
        }
        wtx.commit()?;

        self.tip_height = h;
        self.tip_header = Some(header);
        self.commitment_tree = commitment_tree;
        self.recent_roots = recent_roots;
        Ok(())
    }

    #[must_use]
    pub fn recent_roots(&self) -> &VecDeque<Hash48> {
        &self.recent_roots
    }

    #[must_use]
    pub fn tip_height(&self) -> u64 {
        self.tip_height
    }

    #[must_use]
    pub fn tip_header(&self) -> Option<&Header> {
        self.tip_header.as_ref()
    }

    #[must_use]
    pub fn commitment_tree(&self) -> &CommitmentTree {
        &self.commitment_tree
    }

    /// Read the stored `ChainProof` bytes.
    pub fn latest_chain_proof(&self) -> Result<Option<Vec<u8>>, StorageError> {
        let rtx = self.db.begin_read()?;
        let meta = rtx.open_table(STATELESS_META)?;
        Ok(meta.get("chain_proof")?.map(|v| v.value().to_vec()))
    }

    /// Count of retained reorg slots (bounded by `MAX_REORG_DEPTH + 1`).
    pub fn retained_reorg_slots(&self) -> Result<usize, StorageError> {
        let rtx = self.db.begin_read()?;
        let reorg = rtx.open_table(STATELESS_REORG)?;
        let count = reorg.iter()?.count();
        Ok(count)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use mozaga_primitives::constants::HEADER_VERSION;

    #[test]
    fn stateless_store_stays_o1_over_10_000_blocks() {
        let dir = std::env::temp_dir().join(format!("mozaga-stateless-10k-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let db_path = dir.join("stateless.redb");
        let _ = std::fs::remove_file(&db_path);

        let mut store = StatelessStore::open(&db_path, 100).expect("open stateless store");
        let fake_chain_proof = vec![0xA5u8; 600_000];
        let mut prev_hash = [0u8; 48];
        let mut tree = CommitmentTree::new();
        let mut roots = VecDeque::with_capacity(100);

        for h in 1u64..=10_000 {
            let cm = mozaga_crypto::ap_hash_fields(
                armored_poseidon::sponge::DomainTag::NOTE_CM,
                &[p3_field::PrimeCharacteristicRing::from_u64(h)],
            );
            tree.append(cm).expect("append");
            let hdr = Header {
                version: HEADER_VERSION,
                height: h,
                parent: prev_hash,
                timestamp: 1_700_000_000 + h * 60,
                difficulty: 4u32.into(),
                total_work: (4u64 * h).into(),
                tx_root: [1; 48],
                commitment_root: tree.root(),
                nullifier_root: [3; 48],
                block_weight: 2048,
                nonce: h,
            };
            prev_hash = hdr.hash();
            roots.push_back(hdr.commitment_root);
            while roots.len() > 100 {
                let _ = roots.pop_front();
            }
            store
                .save_chain_proof(hdr, tree.clone(), roots.clone(), &fake_chain_proof)
                .expect("save chain proof");
        }

        assert_eq!(store.tip_height(), 10_000);
        let slots = store.retained_reorg_slots().expect("reorg slots");
        assert!(
            slots <= (MAX_REORG_DEPTH as usize + 1),
            "retained {slots} > {}",
            MAX_REORG_DEPTH + 1
        );
        assert_eq!(
            store
                .latest_chain_proof()
                .expect("read proof")
                .map(|p| p.len()),
            Some(600_000)
        );

        let disk_bytes = std::fs::metadata(&db_path).expect("db metadata").len();
        assert!(
            disk_bytes < 50 * 1024 * 1024,
            "StatelessStore grew to {disk_bytes} bytes (>= 50 MB) after 10,000 blocks"
        );

        let expected_root = store.commitment_tree().root();
        let expected_tip = store.tip_header().cloned().expect("tip");
        let expected_roots = store.recent_roots().clone();
        drop(store);

        let reopened = StatelessStore::open(&db_path, 100).expect("reopen stateless store");
        assert_eq!(reopened.tip_height(), 10_000);
        assert_eq!(reopened.tip_header(), Some(&expected_tip));
        assert_eq!(reopened.commitment_tree().root(), expected_root);
        assert_eq!(reopened.recent_roots(), &expected_roots);
        assert_eq!(
            reopened
                .latest_chain_proof()
                .expect("read proof")
                .map(|p| p.len()),
            Some(600_000)
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
