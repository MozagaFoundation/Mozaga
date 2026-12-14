//! Header-chain checks. Each applied header gets the node's context and PoW
//! checks (PROTOCOL_V2 §7), so a node can't fake blocks or payments without mining.

use std::collections::VecDeque;

use mozaga_consensus::header::checkpoint_prefix;
use mozaga_consensus::pow::{SeedEngines, verify_pow_batch};
use mozaga_consensus::seed::{seed_for_height, seed_source_height};
use mozaga_consensus::{ChainParams, HeaderContext, verify_header_context};
use mozaga_primitives::{CodecError, Hash48, Header, Reader};

use crate::WalletError;

/// Seed sources kept: current epoch, next epoch, plus a spare.
const MAX_SOURCES: usize = 3;

/// Newest scanned headers (parent and median-time window for the next one)
/// and hashes of seed-source blocks still needed.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct HeaderWindow {
    recent: VecDeque<Header>,
    sources: VecDeque<(u64, Hash48)>,
}

impl core::fmt::Debug for HeaderWindow {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("HeaderWindow")
            .field("tip", &self.tip().map(|h| h.height))
            .field("sources", &self.sources.len())
            .finish_non_exhaustive()
    }
}

impl HeaderWindow {
    pub fn tip(&self) -> Option<&Header> {
        self.recent.back()
    }

    pub(crate) fn push(&mut self, header: &Header, hash: Hash48, params: &ChainParams) {
        self.recent.push_back(header.clone());
        while self.recent.len() > params.median_time_blocks.max(1) {
            self.recent.pop_front();
        }
        let user = header.height.saturating_add(params.seed_delay).max(1);
        if seed_source_height(user, params) == header.height {
            self.sources.push_back((header.height, hash));
            while self.sources.len() > MAX_SOURCES {
                self.sources.pop_front();
            }
        }
    }

    fn seed(&self, height: u64, params: &ChainParams) -> Option<[u8; 64]> {
        let source = seed_source_height(height, params);
        self.sources
            .iter()
            .find(|(h, _)| *h == source)
            .map(|(_, hash)| seed_for_height(height, hash, params))
    }

    pub(crate) fn encode(&self, o: &mut Vec<u8>) {
        o.extend_from_slice(&(self.recent.len() as u32).to_le_bytes());
        for h in &self.recent {
            o.extend_from_slice(&h.encode());
        }
        o.extend_from_slice(&(self.sources.len() as u32).to_le_bytes());
        for (h, hash) in &self.sources {
            o.extend_from_slice(&h.to_le_bytes());
            o.extend_from_slice(hash);
        }
    }

    pub(crate) fn decode(r: &mut Reader<'_>) -> Result<Self, CodecError> {
        let n = r.u32()? as usize;
        if n > 1024 {
            return Err(CodecError::TooLong("header window"));
        }
        let mut recent = VecDeque::with_capacity(n);
        for _ in 0..n {
            recent.push_back(Header::decode_from(r)?);
        }
        if recent
            .iter()
            .zip(recent.iter().skip(1))
            .any(|(a, b)| b.height != a.height + 1 || b.parent != a.hash())
        {
            return Err(CodecError::Invalid("header window"));
        }
        let n = r.u32()? as usize;
        if n > MAX_SOURCES {
            return Err(CodecError::TooLong("seed sources"));
        }
        let mut sources = VecDeque::with_capacity(n);
        for _ in 0..n {
            sources.push_back((r.u64()?, r.array()?));
        }
        Ok(Self { recent, sources })
    }
}

/// `headers` extend `window` validly: network genesis, context rules (height,
/// parent, timestamps, difficulty, work, checkpoints) and PoW, run in parallel
/// and skipped only for the checkpoint prefix.
pub(crate) fn verify(
    window: &HeaderWindow,
    genesis: &Hash48,
    params: &ChainParams,
    engines: &SeedEngines,
    headers: &[&Header],
    now: u64,
) -> Result<(), WalletError> {
    let hashes: Vec<Hash48> = headers.iter().map(|h| h.hash()).collect();
    let pinned = checkpoint_prefix(headers, &hashes, &params.checkpoints);
    let mut window = window.clone();
    let mut pow = Vec::new();
    let mut seeds = Vec::new();
    for (k, (header, hash)) in headers.iter().zip(&hashes).enumerate() {
        if header.height == 0 {
            if hash != genesis {
                return Err(WalletError::Node(
                    "genesis block does not match this network".into(),
                ));
            }
        } else {
            let parent = window
                .tip()
                .ok_or(WalletError::State("missing parent header; rescan required"))?;
            let timestamps: Vec<u64> = window.recent.iter().rev().map(|h| h.timestamp).collect();
            let ctx = HeaderContext {
                parent,
                recent_timestamps: &timestamps,
                now,
            };
            verify_header_context(header, &ctx, params).map_err(|e| {
                WalletError::Node(format!("invalid header at height {}: {e}", header.height))
            })?;
            if k >= pinned {
                seeds.push(
                    window
                        .seed(header.height, params)
                        .ok_or(WalletError::State("missing seed source; rescan required"))?,
                );
                pow.push((*header).clone());
            }
        }
        window.push(header, *hash, params);
    }
    verify_pow_batch(engines, &pow, &seeds)
        .map_err(|e| WalletError::Node(format!("invalid proof of work: {e}")))
}
