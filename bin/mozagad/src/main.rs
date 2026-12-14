//! `mozagad`: the Mozaga v2 full node.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use clap::Parser;
use mozaga_consensus::ChainParams;
use mozaga_mempool::PoolConfig;
use mozaga_node::{ChainChoice, MIN_MINING_PEERS, MiningConfig, Node, NodeConfig, NodeMode};
use mozaga_p2p::{NetConfig, PeerAddr};
use mozaga_rpc::RpcConfig;
use mozaga_rpc::net::{Cidr, ForwardedHeader};
use mozaga_wallet::KeyCard;
use zeroize::Zeroizing;

#[derive(Parser, Debug)]
#[command(
    name = "mozagad",
    version,
    about = "Mozaga v2 full node (post-quantum, shielded, proof of work)"
)]
struct Cli {
    /// mainnet, testnet or devnet.
    #[arg(long, env = "MOZAGA_NETWORK", default_value = "mainnet")]
    network: String,
    /// Data directory (default ~/.mozaga/<network>).
    #[arg(long, env = "MOZAGA_DATA_DIR")]
    data_dir: Option<PathBuf>,
    /// Log filter (tracing env-filter syntax).
    #[arg(long, env = "MOZAGA_LOG", default_value = "info")]
    log: String,

    /// P2P listen address.
    #[arg(long, default_value = "0.0.0.0:30303")]
    listen: SocketAddr,
    /// Do not accept inbound connections.
    #[arg(long)]
    no_listen: bool,
    /// Address advertised to peers (e.g. `abc…xyz.onion:30303`).
    #[arg(long)]
    advertise: Option<String>,
    /// Peer to learn addresses from (repeatable).
    #[arg(long = "seed")]
    seeds: Vec<String>,
    /// Seed file, one `host:port` per line (default <data-dir>/bootnodes.txt, then /etc/mozaga/bootnodes.txt).
    #[arg(long)]
    seeds_file: Option<PathBuf>,
    /// Always-connected peer (repeatable).
    #[arg(long = "peer")]
    fixed_peers: Vec<String>,
    #[arg(long, default_value_t = 8)]
    max_outbound: usize,
    #[arg(long, default_value_t = 64)]
    max_inbound: usize,
    /// SOCKS5 proxy for every outbound connection (Tor).
    #[arg(long)]
    proxy: Option<SocketAddr>,
    /// SOCKS5 proxy used only for .onion and .i2p peers.
    #[arg(long)]
    overlay_proxy: Option<SocketAddr>,
    /// Never connect over clearnet.
    #[arg(long)]
    overlay_only: bool,

    /// RPC bind address.
    #[arg(long, default_value = "127.0.0.1:8545")]
    rpc_bind: SocketAddr,
    /// File holding the RPC bearer token (at least 32 characters).
    #[arg(long, env = "MOZAGA_RPC_API_KEY_FILE")]
    rpc_api_key_file: Option<PathBuf>,
    /// Development only: serve RPC on loopback without a token.
    #[arg(long)]
    rpc_allow_unauthenticated_loopback: bool,
    /// Exact browser origin allowed by CORS (repeatable).
    #[arg(long = "rpc-cors-origin")]
    rpc_cors_origins: Vec<String>,
    /// Proxy whose forwarding header is trusted (CIDR, repeatable).
    #[arg(long = "rpc-trusted-proxy")]
    rpc_trusted_proxies: Vec<String>,
    /// The one header trusted proxies set: x-forwarded-for or forwarded.
    #[arg(long, default_value = "x-forwarded-for")]
    rpc_forwarded_header: String,
    /// A reverse proxy terminates TLS in front of a non-loopback RPC bind.
    #[arg(long)]
    rpc_tls_terminated_upstream: bool,
    /// Show peer ids and addresses in `peers_info` to RPC token holders.
    #[arg(long)]
    rpc_admin: bool,
    /// Disable RPC.
    #[arg(long)]
    no_rpc: bool,

    /// Minimum relay fee in atomic units per KiB.
    #[arg(long, default_value_t = PoolConfig::default().min_fee_per_kib)]
    min_fee_per_kib: u64,
    /// Transaction pool size limit in MiB.
    #[arg(long, default_value_t = 512)]
    mempool_mb: u64,

    /// Storage and verification mode: `stateless`, `stateful`, or `archive`.
    #[arg(long, env = "MOZAGA_MODE", default_value = "stateful")]
    mode: String,
    /// Volunteer as a permissionless mempool transaction aggregator (gossips `TxAggProof`).
    #[arg(long, env = "MOZAGA_AGGREGATE")]
    aggregate: bool,

    /// Mine blocks.
    #[arg(long)]
    mine: bool,
    /// Key card of the payout wallet (from `mozaga-wallet card --out` or `mozaga-keygen wallet`).
    #[arg(long)]
    mine_card_file: Option<PathBuf>,
    /// CPU mining threads (default: all cores).
    #[arg(long)]
    mine_threads: Option<usize>,
    /// Connected peers required before mining.
    #[arg(long, default_value_t = MIN_MINING_PEERS)]
    mine_min_peers: usize,
    /// Mine on the GPU (Metal; build with `--features metal`).
    #[arg(long)]
    mine_metal: bool,

    /// Follow only chains through this block (hex hash), however deep the
    /// reorg. Use when peers offer chains forked more than the reorg limit
    /// apart (see `chain_forks`).
    #[arg(long)]
    select_chain: Option<String>,
    /// When peers offer such chains, take the heaviest without asking.
    #[arg(long, conflicts_with = "select_chain")]
    auto_select_heaviest: bool,
}

fn expand_home(p: &str) -> PathBuf {
    match (p.strip_prefix("~/"), std::env::var_os("HOME")) {
        (Some(rest), Some(home)) => Path::new(&home).join(rest),
        _ => PathBuf::from(p),
    }
}

fn parse_peer(s: &str) -> Result<PeerAddr> {
    if let Some(a) = PeerAddr::parse(s) {
        return Ok(a);
    }
    use std::net::ToSocketAddrs;
    let resolved = s
        .to_socket_addrs()
        .with_context(|| format!("cannot resolve peer {s}"))?
        .next();
    resolved
        .map(PeerAddr::Ip)
        .with_context(|| format!("no address for peer {s}"))
}

fn read_seed_file(path: &Path) -> Result<Vec<String>> {
    let text =
        std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
    Ok(text
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(String::from)
        .collect())
}

fn read_secret(path: &Path) -> Result<Zeroizing<String>> {
    check_secret_permissions(path)?;
    let s = Zeroizing::new(
        std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?,
    );
    Ok(Zeroizing::new(s.trim().to_string()))
}

/// Refuses a secret file other users can read or the group can change. Group
/// read is OK for the `root:mozaga 0640` layout: the service reads a key it can't modify.
#[cfg(unix)]
fn check_secret_permissions(path: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let mode = std::fs::metadata(path)
        .with_context(|| format!("reading {}", path.display()))?
        .permissions()
        .mode();
    if mode & 0o027 != 0 {
        bail!(
            "{} is accessible by other users (mode {:o}); chmod 600 it (or 640 for the service's group)",
            path.display(),
            mode & 0o777
        );
    }
    Ok(())
}

#[cfg(not(unix))]
fn check_secret_permissions(_: &Path) -> Result<()> {
    Ok(())
}

fn build_config(cli: &Cli) -> Result<NodeConfig> {
    let params = ChainParams::by_name(&cli.network)
        .with_context(|| format!("unknown network {}", cli.network))?;
    let data_dir = cli
        .data_dir
        .clone()
        .unwrap_or_else(|| expand_home(&format!("~/.mozaga/{}", params.name)));

    let mut seed_lines = cli.seeds.clone();
    let seed_file = cli.seeds_file.clone().or_else(|| {
        [
            data_dir.join("bootnodes.txt"),
            PathBuf::from("/etc/mozaga/bootnodes.txt"),
        ]
        .into_iter()
        .find(|p| p.exists())
    });
    if let Some(f) = seed_file {
        seed_lines.extend(read_seed_file(&f)?);
    }
    let mut seeds = Vec::new();
    for s in &seed_lines {
        match parse_peer(s) {
            Ok(a) => seeds.push(a),
            Err(e) => tracing::warn!("skipping seed: {e:#}"),
        }
    }
    let net = NetConfig {
        listen: (!cli.no_listen).then_some(cli.listen),
        advertise: cli
            .advertise
            .as_deref()
            .map(|a| PeerAddr::parse(a).with_context(|| format!("bad advertise address {a}")))
            .transpose()?,
        seeds,
        fixed_peers: cli
            .fixed_peers
            .iter()
            .map(|p| parse_peer(p))
            .collect::<Result<_>>()?,
        max_outbound: cli.max_outbound,
        max_inbound: cli.max_inbound,
        proxy: cli.proxy,
        overlay_proxy: cli.overlay_proxy,
        overlay_only: cli.overlay_only,
        ..Default::default()
    };

    let rpc = if cli.no_rpc {
        None
    } else {
        let api_key = cli
            .rpc_api_key_file
            .as_deref()
            .map(read_secret)
            .transpose()?;
        let mut rpc = RpcConfig::loopback(0, api_key.as_deref().cloned());
        rpc.bind = cli.rpc_bind;
        rpc.allow_unauthenticated_loopback = cli.rpc_allow_unauthenticated_loopback;
        rpc.cors_origins = cli.rpc_cors_origins.clone();
        rpc.trusted_proxies = cli
            .rpc_trusted_proxies
            .iter()
            .map(|c| Cidr::parse(c).with_context(|| format!("bad CIDR {c}")))
            .collect::<Result<_>>()?;
        rpc.forwarded_header = ForwardedHeader::parse(&cli.rpc_forwarded_header)
            .with_context(|| format!("bad --rpc-forwarded-header {}", cli.rpc_forwarded_header))?;
        rpc.tls_terminated_upstream = cli.rpc_tls_terminated_upstream;
        rpc.admin = cli.rpc_admin;
        rpc.validate()?;
        Some(rpc)
    };

    let mode = NodeMode::parse(&cli.mode).with_context(|| {
        format!(
            "invalid --mode {} (expected stateless, stateful, or archive)",
            cli.mode
        )
    })?;
    if mode == NodeMode::Stateless && cli.mine {
        bail!(
            "--mode stateless cannot be combined with --mine; use --mode stateful or --mode archive"
        );
    }

    let mining = if cli.mine {
        let Some(path) = &cli.mine_card_file else {
            bail!("--mine needs --mine-card-file")
        };
        let bytes = std::fs::read(path).with_context(|| format!("reading {}", path.display()))?;
        let payout = KeyCard::decode(&bytes).context("invalid payout key card")?;
        tracing::info!(payout = %payout.address().fingerprint_hex(), "mining payout");
        let threads = cli
            .mine_threads
            .unwrap_or_else(|| std::thread::available_parallelism().map_or(1, |n| n.get()));
        Some(MiningConfig {
            payout,
            threads,
            min_peers: cli.mine_min_peers,
            metal: cli.mine_metal,
        })
    } else {
        None
    };

    let pool = PoolConfig {
        min_fee_per_kib: cli.min_fee_per_kib,
        max_bytes: cli.mempool_mb << 20,
        ..Default::default()
    };
    let select = cli
        .select_chain
        .as_deref()
        .map(|h| {
            mozaga_primitives::hash_from_hex(h.trim())
                .with_context(|| format!("--select-chain {h}: expected a 48-byte hex block hash"))
        })
        .transpose()?;
    Ok(NodeConfig {
        params,
        data_dir,
        net,
        rpc,
        pool,
        mining,
        chain_choice: ChainChoice {
            select,
            auto_heaviest: cli.auto_select_heaviest,
        },
        mode,
        aggregate: cli.aggregate,
    })
}

async fn shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        match signal(SignalKind::terminate()) {
            Ok(mut term) => {
                tokio::select! {
                    _ = tokio::signal::ctrl_c() => {}
                    _ = term.recv() => {}
                }
            }
            Err(_) => {
                let _ = tokio::signal::ctrl_c().await;
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_new(&cli.log).context("bad --log filter")?,
        )
        .init();
    let cfg = build_config(&cli)?;
    tracing::info!(network = cfg.params.name, data_dir = %cfg.data_dir.display(), "starting mozagad {}", env!("CARGO_PKG_VERSION"));
    let node = Node::start(cfg).await?;
    shutdown_signal().await;
    tracing::info!("shutting down");
    node.shutdown();
    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    Ok(())
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[test]
    fn api_key_files_open_to_other_users_are_refused() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("mozagad-cli-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("rpc.api.key");
        std::fs::write(&path, "token\n").unwrap();
        for (mode, ok) in [
            (0o644, false),
            (0o604, false),
            (0o660, false),
            (0o640, true),
            (0o600, true),
            (0o400, true),
        ] {
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
            match read_secret(&path) {
                Ok(key) => {
                    assert!(ok, "mode {mode:o} accepted");
                    assert_eq!(key.as_str(), "token");
                }
                Err(e) => {
                    assert!(!ok, "mode {mode:o} refused: {e}");
                    assert!(e.to_string().contains("chmod 600"), "{e}");
                }
            }
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
