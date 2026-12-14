//! Chain and pool as seen by the p2p layer.

use std::sync::Arc;

use mozaga_consensus::pow::verify_pow_batch;
use mozaga_p2p::{
    BlockHead, ChainStatus, ChainView, HeaderRefusal, NetworkId, SyncPolicy, TipPolicy,
};
use mozaga_primitives::{Block, CompactBlock, Hash48, Header, InvalidBlockEvidence, Transaction};
use mozaga_storage::StorageError;

use crate::{Inner, unix_now};

/// Max hashes in a locator (wire limit).
const MAX_LOCATOR: usize = 64;

/// Headers that can't matter now, or that we failed to store, are not held
/// against the peer.
fn refusal(e: StorageError) -> HeaderRefusal {
    match e {
        StorageError::Ignored(_)
        | StorageError::Db(_)
        | StorageError::Corrupt(_)
        | StorageError::WrongNetwork => HeaderRefusal::Ignored(e.to_string()),
        _ => HeaderRefusal::Invalid(e.to_string()),
    }
}

/// Block being served to peers, with its txids.
pub(crate) struct Served {
    hash: Hash48,
    block: Block,
    txids: Vec<Hash48>,
}

pub(crate) struct View(pub Arc<Inner>);

impl View {
    fn served(&self, hash: &Hash48) -> Option<Arc<Served>> {
        if let Some(s) = &*self.0.served.lock()
            && s.hash == *hash
        {
            return Some(s.clone());
        }
        let block = self.0.chain.read().block(hash).ok()??;
        let txids = block.txs.iter().map(Transaction::txid).collect();
        let s = Arc::new(Served {
            hash: *hash,
            block,
            txids,
        });
        *self.0.served.lock() = Some(s.clone());
        Some(s)
    }
}

impl ChainView for View {
    fn network(&self) -> NetworkId {
        self.0.network
    }

    fn status(&self) -> ChainStatus {
        let c = self.0.chain.read();
        let s = c.state();
        ChainStatus {
            height: s.height(),
            tip: s.tip_hash,
            total_work: s.tip.total_work.clone(),
            pruned_below: c.pruned_below(),
        }
    }

    fn locator(&self) -> Vec<Hash48> {
        let c = self.0.chain.read();
        let mut heights = Vec::new();
        let mut h = c.state().height();
        let mut step = 1;
        while h > 0 && heights.len() < MAX_LOCATOR - 1 {
            heights.push(h);
            if heights.len() >= 10 {
                step *= 2;
            }
            h = h.saturating_sub(step);
        }
        heights.push(0);
        heights
            .into_iter()
            .filter_map(|h| c.hash_at(h).ok().flatten())
            .collect()
    }

    fn headers_after(&self, locator: &[Hash48], max: usize) -> Vec<Header> {
        let c = self.0.chain.read();
        let start = locator.iter().find_map(|hash| {
            let h = c.header(hash).ok()??;
            (c.hash_at(h.height).ok()?? == *hash).then_some(h.height)
        });
        let Some(start) = start else {
            return Vec::new();
        };
        let tip = c.state().height();
        let mut out = Vec::new();
        for height in start + 1..=tip {
            if out.len() >= max {
                break;
            }
            match c
                .hash_at(height)
                .ok()
                .flatten()
                .and_then(|h| c.header(&h).ok().flatten())
            {
                Some(h) => out.push(h),
                None => break,
            }
        }
        out
    }

    fn block_head(&self, hash: &Hash48) -> Option<BlockHead> {
        let s = self.served(hash)?;
        Some(BlockHead {
            header: s.block.header.clone(),
            coinbase: s.block.coinbase.clone(),
            txids: s.txids.clone(),
        })
    }

    fn block_txs(
        &self,
        hash: &Hash48,
        indexes: &[u32],
        max_bytes: usize,
    ) -> Option<Vec<Transaction>> {
        let s = self.served(hash)?;
        let mut bytes = 0usize;
        let mut out = Vec::new();
        for &i in indexes {
            let t = s.block.txs.get(i as usize)?;
            bytes += t.weight() as usize;
            if bytes > max_bytes && !out.is_empty() {
                break;
            }
            out.push(t.clone());
        }
        Some(out)
    }

    fn has_block(&self, hash: &Hash48) -> bool {
        self.0.chain.read().has_block(hash).unwrap_or(false)
    }

    fn has_header(&self, hash: &Hash48) -> bool {
        self.0.chain.read().has_header(hash).unwrap_or(false)
    }

    fn header(&self, hash: &Hash48) -> Option<Header> {
        self.0.chain.read().header(hash).ok().flatten()
    }

    fn accept_headers(&self, headers: &[Header]) -> Result<usize, HeaderRefusal> {
        let (p, engines) = {
            let chain = self.0.chain.read();
            let p = chain
                .prepare_headers(headers, unix_now())
                .map_err(refusal)?;
            (p, chain.engines())
        };
        verify_pow_batch(&engines, &p.new[p.pow_from..], &p.seeds)
            .map_err(|e| HeaderRefusal::Invalid(e.to_string()))?;
        self.0.chain.read().store_headers(&p.new).map_err(refusal)?;
        Ok(p.accepted)
    }

    fn compact_blocks(&self, from: u64, count: usize, max_bytes: usize) -> Vec<CompactBlock> {
        let c = self.0.chain.read();
        let mut bytes = 0usize;
        let mut out = Vec::new();
        for height in from..from.saturating_add(count as u64) {
            let Some(b) = c
                .hash_at(height)
                .ok()
                .flatten()
                .and_then(|h| c.compact_block(&h).ok().flatten())
            else {
                break;
            };
            bytes += b.encode().len();
            if bytes > max_bytes && !out.is_empty() {
                break;
            }
            out.push(b);
        }
        out
    }

    fn evidence(&self) -> Vec<InvalidBlockEvidence> {
        self.0.chain.read().evidence().unwrap_or_default()
    }

    fn sync_policy(&self) -> SyncPolicy {
        let p = &self.0.params;
        SyncPolicy {
            history_window: p.history_window,
            min_chain_work: p.min_chain_work.clone(),
            checkpoint_heights: p.checkpoints.iter().map(|(h, _)| *h).collect(),
        }
    }

    fn precheck_header(&self, header: &Header) -> Result<(), HeaderRefusal> {
        self.0
            .chain
            .read()
            .precheck_header(header, unix_now())
            .map_err(refusal)
    }

    fn has_tx(&self, txid: &Hash48) -> bool {
        self.0.pool.lock().contains(txid) || self.0.rejected.lock().contains(txid)
    }

    fn mempool_tx(&self, txid: &Hash48) -> Option<Transaction> {
        self.0.pool.lock().get(txid).map(|e| (*e.tx).clone())
    }

    fn min_fee_per_kib(&self) -> u64 {
        self.0.pool.lock().effective_min_fee_per_kib()
    }

    fn tip_policy(&self, tip: &Hash48) -> TipPolicy {
        self.0.tip_policy(tip)
    }

    fn may_sync(&self, tip: &Hash48) -> bool {
        self.0.may_sync(tip)
    }

    fn chain_proof(&self, from_height: u64) -> Option<(u64, Hash48, Vec<u8>)> {
        self.0.serve_chain_proof(from_height)
    }
}
