//! Node JSON-RPC methods (`mozaga_rpc::api`).

use std::sync::Arc;

use mozaga_consensus::ChainParams;
use mozaga_consensus::time::median_time_past;
use mozaga_ledger::ChainState;
use mozaga_primitives::constants::{MCE_CT_BYTES, MLKEM_CT_BYTES, NOTE_AEAD_BYTES};
use mozaga_primitives::{
    Coinbase, CompactBlock, Hash48, Header, NoteKem, Nullifier, Output, Transaction, ZERO_HASH,
    hash_from_hex, to_hex,
};
use mozaga_rpc::api::{
    self, BlockHex, BlockRange, BlockRef, ChainInfo, HeaderHex, MempoolInfo, NullifierQuery,
    NullifierStatus,
};
use mozaga_rpc::server::INTERNAL_ERROR;
use mozaga_rpc::{Health, RpcError, RpcHandler, hex_array, params as parse};
use mozaga_storage::ChainDb;
use serde::Serialize;
use serde_json::Value;

use crate::{Inner, Rejection, miner, unix_now};

pub(crate) struct Handler(pub Arc<Inner>);

fn ok<T: Serialize>(v: T) -> Result<Value, RpcError> {
    serde_json::to_value(v).map_err(|e| RpcError::new(INTERNAL_ERROR, e.to_string()))
}

fn server(e: impl std::fmt::Display) -> RpcError {
    RpcError::server(e.to_string())
}

fn not_found() -> RpcError {
    RpcError::server("block not found")
}

/// Why a stored block has no full body: genesis has none, others were pruned.
fn no_body(c: &ChainDb, hash: &Hash48) -> RpcError {
    match c.is_pruned(hash) {
        Ok(true) => RpcError::server(
            "proofs older than the history window are not kept; use chain_compact_blocks",
        ),
        Ok(false) => RpcError::server("genesis has no body"),
        Err(e) => server(e),
    }
}

fn hash_param(s: &str) -> Result<Hash48, RpcError> {
    hash_from_hex(s).ok_or_else(|| RpcError::invalid_params("expected a 48-byte hex hash"))
}

fn nullifier_param(s: &str) -> Result<Nullifier, RpcError> {
    hex_array(s).map_err(|_| RpcError::invalid_params("expected a 24-byte hex nullifier"))
}

/// Height and hash for a ref. Heights are main chain; hashes can be any stored block.
fn resolve(c: &ChainDb, r: &BlockRef) -> Result<(u64, Hash48), RpcError> {
    match (r.height, &r.hash) {
        (Some(h), None) => Ok((h, c.hash_at(h).map_err(server)?.ok_or_else(not_found)?)),
        (None, Some(s)) => {
            let hash = hash_param(s)?;
            let header = c.header(&hash).map_err(server)?.ok_or_else(not_found)?;
            Ok((header.height, hash))
        }
        _ => Err(RpcError::invalid_params(
            "give exactly one of height or hash",
        )),
    }
}

/// Genesis has no body; wallets only read its header.
fn genesis_compact(header: Header) -> CompactBlock {
    CompactBlock {
        header,
        coinbase: Coinbase {
            height: 0,
            amount: 0,
            kem: NoteKem {
                view_tag: 0,
                mlkem_ct: vec![0; MLKEM_CT_BYTES],
                mce_ct: vec![0; MCE_CT_BYTES],
            },
            output: Output {
                cm: ZERO_HASH,
                aead: vec![0; NOTE_AEAD_BYTES],
            },
            inner: ZERO_HASH,
            treasury_claim: 0,
        },
        txs: Vec::new(),
    }
}

fn next_claim_height(state: &ChainState, params: &ChainParams) -> u64 {
    state
        .last_claim_height
        .saturating_add(params.treasury.claim_interval)
        .max(state.height() + 1)
}

fn check_range(r: &BlockRange, max: u64, tip: u64) -> Result<u64, RpcError> {
    if r.count == 0 || r.count > max {
        return Err(RpcError::invalid_params(format!(
            "count must be between 1 and {max}"
        )));
    }
    if r.from > tip {
        return Err(RpcError::invalid_params("range starts above the tip"));
    }
    Ok(r.from.saturating_add(r.count - 1).min(tip))
}

impl Handler {
    fn chain_info(&self) -> ChainInfo {
        let (state, params) = {
            let c = self.0.chain.read();
            (c.state().clone(), c.params().clone())
        };
        let (mempool_txs, mempool_bytes) = {
            let p = self.0.pool.lock();
            (p.len(), p.bytes())
        };
        let recent: Vec<u64> = state.recent_timestamps.iter().rev().copied().collect();
        ChainInfo {
            network: params.name.to_string(),
            chain_id: params.chain_id,
            height: state.height(),
            tip: to_hex(&state.tip_hash),
            total_work: state.tip.total_work.to_string(),
            difficulty: state.tip.difficulty.to_string(),
            median_time_past: median_time_past(&recent, params.median_time_blocks)
                .unwrap_or(state.tip.timestamp),
            supply: state.minted,
            treasury_unclaimed: state.treasury_unclaimed,
            treasury_claimed: state.treasury_claimed,
            next_claim_height: next_claim_height(&state, &params),
            max_block_weight: params.max_block_weight,
            commitment_root: to_hex(&state.tree.root()),
            mempool_txs,
            mempool_bytes,
            peers: self.0.net().map_or(0, |n| n.peer_count()),
            version: crate::version(),
            sync_state: self.0.sync_state().into(),
            node_mode: self.0.mode.as_str().into(),
            chain_proof_height: self.0.chain_proof_height(),
            agg_subtrees: self.0.agg_pool.lock().len(),
        }
    }

    fn chain_select(
        &self,
        p: api::ChainSelect,
        admin: bool,
    ) -> Result<api::ChainSelected, RpcError> {
        if !admin {
            return Err(RpcError::server(
                "chain_select needs an admin RPC listener (--rpc-admin)",
            ));
        }
        let hash = hash_param(&p.hash)?;
        self.0.select_chain(&hash, true).map_err(RpcError::server)
    }

    fn header(&self, r: BlockRef) -> Result<HeaderHex, RpcError> {
        let c = self.0.chain.read();
        let (height, hash) = resolve(&c, &r)?;
        let header = c.header(&hash).map_err(server)?.ok_or_else(not_found)?;
        Ok(HeaderHex {
            height,
            hash: to_hex(&hash),
            header: to_hex(&header.encode()),
        })
    }

    fn block(&self, r: BlockRef) -> Result<BlockHex, RpcError> {
        let c = self.0.chain.read();
        let (height, hash) = resolve(&c, &r)?;
        let block = c
            .block(&hash)
            .map_err(server)?
            .ok_or_else(|| no_body(&c, &hash))?;
        Ok(BlockHex {
            height,
            hash: to_hex(&hash),
            block: to_hex(&block.encode()),
        })
    }

    /// Main-chain blocks in `r`, read under one lock so they form one chain.
    /// `f` returns `None` to stop early.
    fn range<T>(
        &self,
        r: BlockRange,
        max: u64,
        mut f: impl FnMut(&ChainDb, u64, Hash48) -> Result<Option<T>, RpcError>,
    ) -> Result<Vec<T>, RpcError> {
        let c = self.0.chain.read();
        let last = check_range(&r, max, c.state().height())?;
        let mut out = Vec::new();
        for height in r.from..=last {
            let hash = c.hash_at(height).map_err(server)?.ok_or_else(not_found)?;
            match f(&c, height, hash)? {
                Some(v) => out.push(v),
                None => break,
            }
        }
        Ok(out)
    }

    fn blocks(&self, r: BlockRange) -> Result<Vec<BlockHex>, RpcError> {
        if r.from == 0 {
            return Err(RpcError::invalid_params(
                "genesis has no body; start at height 1",
            ));
        }
        let mut bytes = 0usize;
        self.range(r, api::MAX_BLOCK_RANGE, |c, height, hash| {
            let block = c
                .block(&hash)
                .map_err(server)?
                .ok_or_else(|| no_body(c, &hash))?;
            let enc = block.encode();
            bytes += enc.len();
            Ok(
                (bytes <= api::MAX_RANGE_BYTES || height == r.from).then(|| BlockHex {
                    height,
                    hash: to_hex(&hash),
                    block: to_hex(&enc),
                }),
            )
        })
    }

    fn compact_blocks(&self, r: BlockRange) -> Result<Vec<BlockHex>, RpcError> {
        self.range(r, api::MAX_COMPACT_RANGE, |c, height, hash| {
            let cb = if height == 0 {
                genesis_compact(c.header(&hash).map_err(server)?.ok_or_else(not_found)?)
            } else {
                c.compact_block(&hash)
                    .map_err(server)?
                    .ok_or_else(not_found)?
            };
            Ok(Some(BlockHex {
                height,
                hash: to_hex(&hash),
                block: to_hex(&cb.encode()),
            }))
        })
    }

    /// High-throughput bulk ciphertext sync served exclusively by `--mode archive`.
    fn bulk_ciphertexts(&self, r: BlockRange) -> Result<Vec<BlockHex>, RpcError> {
        if self.0.mode != crate::NodeMode::Archive {
            return Err(RpcError::server(
                "chain_bulk_ciphertexts is only served by --mode archive nodes",
            ));
        }
        self.range(r, api::MAX_BULK_RANGE, |c, height, hash| {
            let cb = if height == 0 {
                genesis_compact(c.header(&hash).map_err(server)?.ok_or_else(not_found)?)
            } else {
                c.compact_block(&hash)
                    .map_err(server)?
                    .ok_or_else(not_found)?
            };
            Ok(Some(BlockHex {
                height,
                hash: to_hex(&hash),
                block: to_hex(&cb.encode()),
            }))
        })
    }

    /// New, known and stem txs get the same answer, so callers can't tell if
    /// this node is on a stem path.
    fn submit(&self, p: api::SubmitTx) -> Result<api::Submitted, RpcError> {
        let bytes = hex::decode(p.tx.trim())
            .map_err(|_| RpcError::invalid_params("transaction is not hex"))?;
        let tx = Transaction::decode(&bytes)
            .map_err(|e| RpcError::invalid_params(format!("malformed transaction: {e}")))?;
        let id = tx.txid();
        match self.0.submit_local(tx, unix_now()) {
            Ok(_) | Err(Rejection::Known) => Ok(api::Submitted {
                txid: to_hex(&id),
                new: true,
            }),
            Err(e) => Err(RpcError::server(format!("transaction rejected: {e}"))),
        }
    }

    fn mempool_info(&self) -> MempoolInfo {
        let budget = miner::block_tx_budget(&self.0.params);
        let pool = self.0.pool.lock();
        let min = pool.effective_min_fee_per_kib();
        let mut used = 0u64;
        let mut next = min;
        for id in pool.ids_by_rate() {
            let Some(e) = pool.get(id) else { continue };
            used = used.saturating_add(e.weight);
            if used > budget {
                let per_kib =
                    (u128::from(e.tx.fee) * 1024).div_ceil(u128::from(e.weight.max(1))) + 1;
                next = u64::try_from(per_kib).unwrap_or(u64::MAX).max(min);
                break;
            }
        }
        MempoolInfo {
            txs: pool.len(),
            bytes: pool.bytes(),
            max_bytes: pool.config().max_bytes,
            min_fee_per_kib: min,
            next_block_fee_per_kib: next,
        }
    }

    fn nullifiers(&self, q: NullifierQuery) -> Result<Vec<NullifierStatus>, RpcError> {
        if q.nullifiers.len() > api::MAX_NULLIFIER_QUERY {
            return Err(RpcError::invalid_params(format!(
                "at most {} nullifiers",
                api::MAX_NULLIFIER_QUERY
            )));
        }
        let nfs = q
            .nullifiers
            .iter()
            .map(|s| nullifier_param(s))
            .collect::<Result<Vec<_>, _>>()?;
        let c = self.0.chain.read();
        let pool = self.0.pool.lock();
        nfs.iter()
            .map(|nf| {
                Ok(NullifierStatus {
                    spent: c.is_spent(nf).map_err(server)?,
                    pending: pool.spender_of(nf).is_some(),
                })
            })
            .collect()
    }

    /// Peer ids and addresses (incl. inbound and stem successors) only on
    /// admin listeners.
    fn peers(&self, admin: bool) -> Vec<api::PeerInfo> {
        self.0.net().map_or_else(Vec::new, |n| {
            n.peers()
                .into_iter()
                .map(|p| api::PeerInfo {
                    id: if admin { p.id } else { String::new() },
                    address: if admin { p.addr } else { String::new() },
                    inbound: p.inbound,
                    height: p.height,
                    score: i64::from(p.score),
                })
                .collect()
        })
    }

    fn dispatch(&self, method: &str, params: Value, admin: bool) -> Result<Value, RpcError> {
        match method {
            api::CHAIN_INFO => ok(self.chain_info()),
            api::CHAIN_HEADER => ok(self.header(parse(params)?)?),
            api::CHAIN_BLOCK => ok(self.block(parse(params)?)?),
            api::CHAIN_BLOCKS => ok(self.blocks(parse(params)?)?),
            api::CHAIN_COMPACT_BLOCKS => ok(self.compact_blocks(parse(params)?)?),
            api::CHAIN_BULK_CIPHERTEXTS => ok(self.bulk_ciphertexts(parse(params)?)?),
            api::TX_SUBMIT => ok(self.submit(parse(params)?)?),
            api::MEMPOOL_INFO => ok(self.mempool_info()),
            api::NULLIFIERS_SPENT => ok(self.nullifiers(parse(params)?)?),
            api::PEERS_INFO => ok(self.peers(admin)),
            api::MINING_STATUS => ok(self.0.mining.status()),
            api::CHAIN_ALERTS => ok(self.0.alerts()),
            api::CHAIN_FORKS => ok(self.0.chain_forks()),
            api::CHAIN_SELECT => ok(self.chain_select(parse(params)?, admin)?),
            _ => Err(RpcError::not_found(method)),
        }
    }
}

impl RpcHandler for Handler {
    fn call(&self, method: &str, params: Value) -> Result<Value, RpcError> {
        self.dispatch(method, params, false)
    }

    fn call_admin(&self, method: &str, params: Value) -> Result<Value, RpcError> {
        self.dispatch(method, params, true)
    }

    fn health(&self) -> Health {
        Health {
            ready: self.0.sync_state() == "synced",
            height: self.0.chain.read().state().height(),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::net::SocketAddr;
    use std::time::Duration;

    use mozaga_consensus::ChainParams;
    use mozaga_mempool::PoolConfig;
    use mozaga_p2p::{NetConfig, PeerAddr};
    use serde_json::json;

    use super::*;
    use crate::{Node, NodeConfig};

    #[test]
    fn nullifier_param_requires_exactly_24_hex_bytes() {
        assert_eq!(nullifier_param(&"aB".repeat(24)), Ok([0xab; 24]));
        for invalid in ["gg".repeat(24), "ab".repeat(23), "ab".repeat(25)] {
            assert_eq!(
                nullifier_param(&invalid),
                Err(RpcError::invalid_params("expected a 24-byte hex nullifier"))
            );
        }
    }

    fn node(name: &str, fixed: Vec<SocketAddr>) -> NodeConfig {
        let data_dir =
            std::env::temp_dir().join(format!("mozaga-node-rpc-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&data_dir);
        NodeConfig {
            params: ChainParams::devnet(),
            data_dir,
            net: NetConfig {
                listen: Some(SocketAddr::from(([127, 0, 0, 1], 0))),
                fixed_peers: fixed.into_iter().map(PeerAddr::Ip).collect(),
                max_outbound: 0,
                ..Default::default()
            },
            rpc: None,
            pool: PoolConfig::default(),
            mining: None,
            chain_choice: Default::default(),
            mode: crate::NodeMode::Stateful,
            aggregate: false,
        }
    }

    fn unproven_tx() -> Transaction {
        Transaction {
            anchor: [7; 48],
            nullifiers: vec![[1; 24]],
            kem: NoteKem {
                view_tag: 0,
                mlkem_ct: vec![2; MLKEM_CT_BYTES],
                mce_ct: vec![3; MCE_CT_BYTES],
            },
            outputs: vec![Output {
                cm: [4; 48],
                aead: vec![5; NOTE_AEAD_BYTES],
            }],
            fee: 1000,
            proof: vec![6; 64],
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn stem_phase_submission_is_indistinguishable() {
        let n = Node::start(node("stem", vec![])).await.unwrap();
        let h = Handler(n.inner.clone());
        let tx = unproven_tx();
        n.inner
            .stemmed
            .lock()
            .insert(&tx, std::time::Instant::now());
        let v = h
            .call(api::TX_SUBMIT, json!({ "tx": hex::encode(tx.encode()) }))
            .unwrap();
        assert_eq!(v, json!({ "txid": to_hex(&tx.txid()), "new": true }));
        n.shutdown();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn peer_addresses_need_an_admin_listener() {
        let a = Node::start(node("peers-a", vec![])).await.unwrap();
        let b = Node::start(node("peers-b", vec![a.net().listen_addr().unwrap()]))
            .await
            .unwrap();
        for _ in 0..300 {
            if b.net().peer_count() > 0 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        let h = Handler(b.inner.clone());
        let user: Vec<api::PeerInfo> =
            parse(h.call(api::PEERS_INFO, Value::Null).unwrap()).unwrap();
        assert_eq!(user.len(), 1);
        assert!(user.iter().all(|p| p.id.is_empty() && p.address.is_empty()));
        let admin: Vec<api::PeerInfo> =
            parse(h.call_admin(api::PEERS_INFO, Value::Null).unwrap()).unwrap();
        assert!(
            admin
                .iter()
                .all(|p| !p.id.is_empty() && !p.address.is_empty())
        );
        b.shutdown();
        a.shutdown();
    }
}
