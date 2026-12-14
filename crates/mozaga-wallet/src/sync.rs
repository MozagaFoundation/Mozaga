//! Drives a [`Wallet`] from a node's RPC.
//!
//! A background task fetches fixed `MAX_COMPACT_RANGE` ranges (only the last,
//! ending at the reported tip, may be shorter), up to `PREFETCH_RANGES` ahead.
//! So request sizes don't depend on what the wallet found, and timing shows at
//! most which range was slow, not which block. Short replies are refused.

use mozaga_primitives::{CompactBlock, Transaction, hash_from_hex};
use mozaga_rpc::api::{
    BlockHex, BlockRange, CHAIN_BULK_CIPHERTEXTS, CHAIN_COMPACT_BLOCKS, CHAIN_INFO, ChainInfo,
    MAX_BULK_RANGE, MAX_COMPACT_RANGE, SubmitTx, Submitted, TX_SUBMIT,
};
use mozaga_rpc::{ClientError, RpcClient};
use serde::Serialize;
use tokio::sync::mpsc;

use crate::service::unix_now;
use crate::{Applied, Wallet, WalletError};

/// Ranges fetched ahead of the one being processed.
pub(crate) const PREFETCH_RANGES: usize = 2;
/// Max blocks held back so a batch reaches the next release checkpoint, whose
/// hash fixes the headers below it (assume-valid).
const MAX_ASSUME_VALID_SPAN: u64 = 2_048;
/// Longest node-supplied text shown to the user.
const MAX_NODE_TEXT: usize = 1_024;

#[derive(Debug, Clone, Default, Serialize)]
pub struct SyncReport {
    pub height: u64,
    pub blocks: u64,
    pub received: usize,
    pub spent: usize,
    pub rollbacks: usize,
    pub rescanned: bool,
}

/// Strips control and bidi chars and truncates, so node text can't rewrite
/// the terminal.
pub fn sanitize(s: &str) -> String {
    s.chars()
        .filter(|c| {
            !c.is_control()
                && !matches!(c, '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
        })
        .take(MAX_NODE_TEXT)
        .collect()
}

fn node_err(e: impl std::fmt::Display) -> WalletError {
    WalletError::Node(sanitize(&e.to_string()))
}

pub(crate) type Range = Result<Vec<CompactBlock>, WalletError>;

struct AbortOnDrop(tokio::task::JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Scans to the node's tip, saving after every batch.
pub async fn sync(wallet: &mut Wallet, node: &RpcClient) -> Result<SyncReport, WalletError> {
    let mut report = SyncReport::default();
    loop {
        let info: ChainInfo = node.call(CHAIN_INFO, &()).await.map_err(node_err)?;
        if info.chain_id != wallet.chain_id() {
            return Err(WalletError::Node(format!(
                "node is on chain {:#x}, wallet on {:#x}",
                info.chain_id,
                wallet.chain_id()
            )));
        }
        let node_tip = hash_from_hex(&info.tip).ok_or_else(|| node_err("bad tip hash"))?;
        let use_bulk = info.node_mode == "archive";
        let next = wallet.next_height();
        if next > info.height {
            if wallet.tip() == Some(node_tip) || next == 0 {
                report.height = info.height;
                return Ok(report);
            }
        } else if scan(wallet, node, info.height, use_bulk, &mut report).await? {
            report.height = info.height;
            return Ok(report);
        }
        report.rollbacks += 1;
        report.rescanned |= !wallet.rollback();
    }
}

/// Applies blocks from the next height to `tip`. False on a reorg.
async fn scan(
    wallet: &mut Wallet,
    node: &RpcClient,
    tip: u64,
    use_bulk: bool,
    report: &mut SyncReport,
) -> Result<bool, WalletError> {
    let (tx, mut rx) = mpsc::channel(PREFETCH_RANGES);
    let _fetcher = AbortOnDrop(tokio::spawn(fetch_with_mode(
        node.clone(),
        wallet.next_height(),
        tip,
        use_bulk,
        tx,
    )));
    let mut batch: Vec<CompactBlock> = Vec::new();
    loop {
        let range = rx.recv().await;
        let done = range.is_none();
        if let Some(r) = range {
            batch.extend(r?);
        }
        let (Some(first), Some(last)) = (batch.first(), batch.last()) else {
            return Ok(true);
        };
        if !done && awaits_checkpoint(wallet, first.header.height, last.header.height, tip) {
            continue;
        }
        match wallet.apply_blocks(&batch, tip, unix_now())? {
            Applied::Ok { received, spent } => {
                report.blocks += batch.len() as u64;
                report.received += received;
                report.spent += spent;
            }
            Applied::Reorg => return Ok(false),
        }
        batch.clear();
        wallet.save()?;
        if done {
            return Ok(true);
        }
    }
}

/// A checkpoint `<= tip` lies after `last` and within `MAX_ASSUME_VALID_SPAN` of `first`.
fn awaits_checkpoint(wallet: &Wallet, first: u64, last: u64, tip: u64) -> bool {
    wallet
        .params()
        .checkpoints
        .iter()
        .any(|&(c, _)| c > last && c <= tip && c - first < MAX_ASSUME_VALID_SPAN)
}

#[cfg(test)]
pub(crate) async fn fetch(node: RpcClient, next: u64, tip: u64, tx: mpsc::Sender<Range>) {
    fetch_with_mode(node, next, tip, false, tx).await;
}

/// Fetches fixed-size compact block ranges, preferring `chain_bulk_ciphertexts`
/// on Archive nodes and falling back to `chain_compact_blocks` if unavailable.
async fn fetch_with_mode(
    node: RpcClient,
    mut next: u64,
    tip: u64,
    mut use_bulk: bool,
    tx: mpsc::Sender<Range>,
) {
    while next <= tip {
        let (count, range) = if use_bulk {
            let bulk_count = (tip + 1 - next).min(MAX_BULK_RANGE);
            match fetch_range(&node, CHAIN_BULK_CIPHERTEXTS, next, bulk_count).await {
                Ok(blocks) => (bulk_count, Ok(blocks)),
                Err(_) => {
                    use_bulk = false;
                    let compact_count = (tip + 1 - next).min(MAX_COMPACT_RANGE);
                    (
                        compact_count,
                        fetch_range(&node, CHAIN_COMPACT_BLOCKS, next, compact_count).await,
                    )
                }
            }
        } else {
            let compact_count = (tip + 1 - next).min(MAX_COMPACT_RANGE);
            (
                compact_count,
                fetch_range(&node, CHAIN_COMPACT_BLOCKS, next, compact_count).await,
            )
        };
        let failed = range.is_err();
        if tx.send(range).await.is_err() || failed {
            return;
        }
        next += count;
    }
}

async fn fetch_range(node: &RpcClient, method: &str, from: u64, count: u64) -> Range {
    let blocks: Vec<BlockHex> = node
        .call(method, &BlockRange { from, count })
        .await
        .map_err(node_err)?;
    if blocks.len() as u64 != count {
        return Err(WalletError::Node(format!(
            "node returned {} of {count} blocks from height {from}",
            blocks.len()
        )));
    }
    blocks
        .iter()
        .zip(from..)
        .map(|(b, height)| {
            let bytes = hex::decode(&b.block).map_err(node_err)?;
            let cb = CompactBlock::decode(&bytes).map_err(node_err)?;
            if b.height != height
                || cb.header.height != height
                || hex::encode(cb.header.hash()) != b.hash
            {
                return Err(node_err("node returned an inconsistent block"));
            }
            Ok(cb)
        })
        .collect()
}

pub async fn submit(node: &RpcClient, tx: &Transaction) -> Result<Submitted, WalletError> {
    node.call(
        TX_SUBMIT,
        &SubmitTx {
            tx: hex::encode(tx.encode()),
        },
    )
    .await
    .map_err(|e| match e {
        ClientError::Rpc(e) => WalletError::Refused(sanitize(&e.message)),
        e => node_err(e),
    })
}
