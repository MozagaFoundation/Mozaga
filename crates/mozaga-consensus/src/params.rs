use mozaga_primitives::Hash48;
use mozaga_primitives::constants::COIN;
use mozaga_zaga::Config as ZagaConfig;
use num_bigint::BigUint;

/// Consensus parameters of a network. Changing any field forks the chain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChainParams {
    pub name: &'static str,
    pub chain_id: u64,
    pub zaga: ZagaConfig,
    pub genesis_timestamp: u64,
    pub initial_difficulty: BigUint,
    pub minimum_difficulty: BigUint,
    pub target_block_time: u64,
    pub decay_half_life: u64,
    pub max_upward_factor: u64,
    pub median_time_blocks: usize,
    pub future_drift: u64,
    pub seed_epoch_length: u64,
    pub seed_delay: u64,
    pub coinbase_maturity: u64,
    pub anchor_window: u64,
    /// Max block weight in bytes, coinbase included. Transfer count is capped
    /// separately by `MAX_BLOCK_TXS`.
    pub max_block_weight: u64,
    pub emission: Emission,
    pub treasury: Treasury,
    /// Recent blocks kept with proofs; older ones are compact. No branch
    /// forking deeper can be connected.
    pub history_window: u64,
    /// Node policy, not consensus: deepest reorg made without an operator
    /// selecting the chain.
    pub max_reorg_depth: u64,
    /// Work a header chain needs before a new node trusts proof-less history
    /// below the window. Raised each release.
    pub min_chain_work: BigUint,
    /// Reviewed `(height, block hash)` pairs per release; chains without them
    /// are refused.
    pub checkpoints: Vec<(u64, Hash48)>,
}

/// Emission schedule in atomic units (see `emission`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Emission {
    pub cap: u64,
    /// `cap / decay_blocks` is the launch reward.
    pub decay_blocks: u64,
    pub tail_rate_bps: u64,
    pub blocks_per_year: u64,
    /// Rewards ramp up linearly over the first `ramp_blocks` blocks.
    pub ramp_blocks: u64,
}

impl Emission {
    /// 40 EXO per 60 s block at launch, a smooth decline, and a permanent 2%
    /// a year from about year 20 (S ~ 202.4M).
    pub const STANDARD: Self = Self {
        cap: 250_000_000 * COIN,
        decay_blocks: 6_250_000,
        tail_rate_bps: 198,
        blocks_per_year: 525_960,
        ramp_blocks: 20_160,
    };
}

/// Share of every block's reward plus fees owed to the treasury. It accrues
/// in `ChainState::treasury_unclaimed` and leaves as one note to `inner` per
/// claim (PROTOCOL_V2 §7.6).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Treasury {
    /// `note_inner(pk, KDF("treasury-r"))` of the treasury wallet.
    pub inner: Hash48,
    pub share_bps: u64,
    /// Blocks between claims. The block `claim_interval` after the last
    /// claim must carry the next one.
    pub claim_interval: u64,
}

/// ~5 days of 60 s blocks.
pub const CLAIM_INTERVAL: u64 = 7_200;

/// `inner` of the mainnet treasury wallet (`mozaga-keygen treasury-inner`,
/// Hardened Armored Poseidon `note_inner`). Its seed is never in the repository
/// and must be kept offline (docs/PRE_PRODUCTION_REVERTS.md).
pub const MAINNET_TREASURY_INNER: Hash48 = [
    0x28, 0x18, 0x25, 0xae, 0xfc, 0x26, 0x33, 0xec, 0xcc, 0xae, 0x65, 0xa8, 0x03, 0x19, 0x2b, 0x01,
    0x8e, 0x2a, 0xba, 0x4f, 0x82, 0x12, 0x53, 0x68, 0x53, 0x2f, 0x57, 0x5a, 0x4e, 0x2a, 0xff, 0x8c,
    0xd3, 0xcc, 0x8a, 0xca, 0xa0, 0xa3, 0x1d, 0xce, 0x13, 0x9d, 0x81, 0x72, 0x51, 0x8a, 0xde, 0x4e,
];

/// `inner` of the testnet treasury wallet (Hardened Armored Poseidon `note_inner`),
/// a seed separate from mainnet's.
pub const TESTNET_TREASURY_INNER: Hash48 = [
    0xbc, 0x79, 0x09, 0x63, 0x81, 0x57, 0x2b, 0x5f, 0x85, 0x30, 0x2f, 0x3c, 0x66, 0x6f, 0x91, 0xcf,
    0xac, 0x09, 0xab, 0x37, 0xab, 0xeb, 0x19, 0x0c, 0x2b, 0x94, 0x61, 0x97, 0xc7, 0xf6, 0x7b, 0xb5,
    0x28, 0x59, 0xd5, 0x96, 0xc6, 0x87, 0x51, 0x46, 0xfb, 0x32, 0x1b, 0x4b, 0x65, 0xf4, 0xf4, 0xf6,
];

/// `inner` of the devnet treasury wallet, seed `DEVNET_TREASURY_SEED` in
/// `mozaga-wallet` (Armored Poseidon `note_inner`). Public: devnet only.
pub const DEVNET_TREASURY_INNER: Hash48 = [
    0x04, 0x04, 0xd8, 0xd4, 0xa1, 0x24, 0x82, 0xbe, 0x44, 0xc2, 0xd3, 0xea, 0xa8, 0xe0, 0x4a, 0x34,
    0x7a, 0x33, 0x59, 0x9c, 0xbd, 0xca, 0xcd, 0x5a, 0x67, 0x5e, 0x7e, 0x2a, 0xf6, 0x4b, 0x52, 0x3d,
    0xa1, 0x28, 0x68, 0xca, 0x4f, 0x24, 0x90, 0xdd, 0xe3, 0xab, 0xb9, 0xd1, 0xd5, 0xad, 0x2c, 0xbd,
];

/// 1 TPS: 60 transfers per 60 s block, well within 48 MiB.
pub const MAX_BLOCK_WEIGHT: u64 = 48 << 20;

/// ~14 days of 60 s blocks.
pub const HISTORY_WINDOW: u64 = 20_000;

/// ~29 minutes of 60 s blocks. A heavier chain forking deeper is listed for the
/// operator instead of followed.
pub const MAX_REORG_DEPTH: u64 = 29;

/// Format: `height hash_hex` per line, `#` comments, heights strictly increasing.
pub fn parse_checkpoints(text: &str) -> Result<Vec<(u64, Hash48)>, String> {
    let mut out: Vec<(u64, Hash48)> = Vec::new();
    for (n, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let bad = || format!("checkpoint line {}: {line:?}", n + 1);
        let mut parts = line.split_whitespace();
        let (Some(height), Some(hash), None) = (parts.next(), parts.next(), parts.next()) else {
            return Err(bad());
        };
        let height: u64 = height.parse().map_err(|_| bad())?;
        let hash = mozaga_primitives::hash_from_hex(hash).ok_or_else(bad)?;
        if height == 0 || out.last().is_some_and(|(h, _)| *h >= height) {
            return Err(bad());
        }
        out.push((height, hash));
    }
    Ok(out)
}

/// Compiled into the binary; tests check the files.
#[allow(clippy::panic)]
fn shipped_checkpoints(text: &str) -> Vec<(u64, Hash48)> {
    parse_checkpoints(text).unwrap_or_else(|e| panic!("bad shipped checkpoint file: {e}"))
}

impl ChainParams {
    pub fn mainnet() -> Self {
        Self {
            name: "mainnet",
            chain_id: 0x4d5a_4732,
            zaga: ZagaConfig::PRODUCTION,
            // Provisional; set at launch after audits and testnet.
            genesis_timestamp: 1_830_297_600,
            initial_difficulty: BigUint::from(1u64 << 24),
            minimum_difficulty: BigUint::from(1u64 << 16),
            target_block_time: 60,
            decay_half_life: 600,
            max_upward_factor: 16,
            median_time_blocks: 11,
            future_drift: 60,
            seed_epoch_length: 2048,
            seed_delay: 64,
            coinbase_maturity: 60,
            anchor_window: 100,
            max_block_weight: MAX_BLOCK_WEIGHT,
            emission: Emission::STANDARD,
            treasury: Treasury {
                inner: MAINNET_TREASURY_INNER,
                share_bps: 1000,
                claim_interval: CLAIM_INTERVAL,
            },
            history_window: HISTORY_WINDOW,
            max_reorg_depth: MAX_REORG_DEPTH,
            // Set from the live chain each release, once it exists.
            min_chain_work: BigUint::from(0u32),
            checkpoints: shipped_checkpoints(include_str!("../checkpoints/mainnet.txt")),
        }
    }

    pub fn testnet() -> Self {
        Self {
            name: "testnet",
            chain_id: 0x4d5a_4754,
            genesis_timestamp: 1_796_792_400,
            initial_difficulty: BigUint::from(1u64 << 12),
            minimum_difficulty: BigUint::from(1u64 << 8),
            treasury: Treasury {
                inner: TESTNET_TREASURY_INNER,
                share_bps: 1000,
                claim_interval: CLAIM_INTERVAL,
            },
            checkpoints: shipped_checkpoints(include_str!("../checkpoints/testnet.txt")),
            ..Self::mainnet()
        }
    }

    /// Local dev: tiny Zaga params, trivial difficulty.
    pub fn devnet() -> Self {
        Self {
            name: "devnet",
            chain_id: 0x4d5a_4744,
            genesis_timestamp: 1_700_000_000,
            zaga: ZagaConfig::TEST,
            initial_difficulty: BigUint::from(4u32),
            minimum_difficulty: BigUint::from(1u32),
            seed_epoch_length: 64,
            seed_delay: 4,
            coinbase_maturity: 4,
            history_window: 32,
            emission: Emission {
                ramp_blocks: 0,
                ..Emission::STANDARD
            },
            treasury: Treasury {
                inner: DEVNET_TREASURY_INNER,
                share_bps: 1000,
                claim_interval: 8,
            },
            checkpoints: Vec::new(),
            ..Self::mainnet()
        }
    }

    pub fn by_name(name: &str) -> Option<Self> {
        match name {
            "mainnet" => Some(Self::mainnet()),
            "testnet" => Some(Self::testnet()),
            "devnet" => Some(Self::devnet()),
            _ => None,
        }
    }

    pub fn by_chain_id(chain_id: u64) -> Option<Self> {
        [Self::mainnet(), Self::testnet(), Self::devnet()]
            .into_iter()
            .find(|p| p.chain_id == chain_id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn production_maturity_and_window() {
        for p in [ChainParams::mainnet(), ChainParams::testnet()] {
            assert_eq!(p.coinbase_maturity, 60, "{}", p.name);
            assert_eq!(p.history_window, HISTORY_WINDOW, "{}", p.name);
        }
        for p in [
            ChainParams::mainnet(),
            ChainParams::testnet(),
            ChainParams::devnet(),
        ] {
            assert_eq!(p.max_reorg_depth, 29, "{}", p.name);
            assert!(p.max_reorg_depth < p.history_window, "{}", p.name);
        }
    }

    #[test]
    fn treasury_keys_are_distinct_and_set() {
        let inners = [
            ChainParams::mainnet().treasury.inner,
            ChainParams::testnet().treasury.inner,
            ChainParams::devnet().treasury.inner,
        ];
        for (i, a) in inners.iter().enumerate() {
            assert_ne!(*a, [0x54; 48], "old placeholder");
            assert!(
                mozaga_primitives::note::is_canonical_hash48(a),
                "network {i} treasury inner has non-canonical Goldilocks limb"
            );
            assert!(
                inners[i + 1..].iter().all(|b| b != a),
                "network {i} shares a key"
            );
        }
    }

    /// `make release-check`, and CI on `v*` tags: fails until a release sets
    /// `min_chain_work`, `checkpoints`, and Armored Poseidon-regenerated mainnet/testnet
    /// treasury inners (docs/PRE_PRODUCTION_REVERTS.md).
    #[test]
    #[ignore = "release only: make release-check"]
    fn release_values_set() {
        // Legacy SHAKE256 treasury inners from pre-Armored Poseidon protocol revision;
        // must be regenerated offline with `mozaga-keygen treasury-inner`.
        const LEGACY_SHAKE_MAINNET_PREFIX: [u8; 4] = [0xfa, 0x95, 0xfd, 0x84];
        const LEGACY_SHAKE_TESTNET_PREFIX: [u8; 4] = [0x51, 0x8b, 0x38, 0x22];
        assert_ne!(
            &MAINNET_TREASURY_INNER[..4],
            &LEGACY_SHAKE_MAINNET_PREFIX,
            "MAINNET_TREASURY_INNER is still the legacy SHAKE256 digest; regenerate offline with `mozaga-keygen treasury-inner`"
        );
        assert_ne!(
            &TESTNET_TREASURY_INNER[..4],
            &LEGACY_SHAKE_TESTNET_PREFIX,
            "TESTNET_TREASURY_INNER is still the legacy SHAKE256 digest; regenerate offline with `mozaga-keygen treasury-inner`"
        );
        let p = ChainParams::mainnet();
        assert!(
            p.min_chain_work > BigUint::from(0u32),
            "mainnet min_chain_work is 0"
        );
        assert!(!p.checkpoints.is_empty(), "mainnet has no checkpoints");
    }

    #[test]
    fn checkpoint_files() {
        for p in [ChainParams::mainnet(), ChainParams::testnet()] {
            assert!(p.checkpoints.windows(2).all(|w| w[0].0 < w[1].0));
        }
        let hash = "ab".repeat(48);
        assert_eq!(
            parse_checkpoints(&format!("# c\n\n2000 {hash}\n 4000  {hash} \n")).unwrap(),
            vec![(2000, [0xab; 48]), (4000, [0xab; 48])]
        );
        for bad in [
            format!("2000 {hash}\n2000 {hash}"),
            format!("0 {hash}"),
            format!("x {hash}"),
            "2000 abcd".to_string(),
            format!("2000 {hash} extra"),
        ] {
            assert!(parse_checkpoints(&bad).is_err(), "{bad}");
        }
    }
}
