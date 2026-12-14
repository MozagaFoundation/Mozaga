//! `mozaga-wallet`: command-line wallet and wallet RPC daemon.

use std::io::{BufRead, Write};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand};
use mozaga_crypto::kdf::Argon2Cost;
use mozaga_primitives::Header;
use mozaga_rpc::api::{
    BlockRef, CHAIN_ALERTS, CHAIN_HEADER, CHAIN_INFO, ChainAlert, ChainInfo, HeaderHex,
    MEMPOOL_INFO, MempoolInfo,
};
use mozaga_rpc::{RpcClient, RpcConfig};
use mozaga_wallet::service::{WalletService, unix_now};
use mozaga_wallet::sync::{sanitize, sync};
use mozaga_wallet::{
    Address, KeyCard, MAX_CARDS, SendStep, TransferRequest, Wallet, WalletConfig, WalletError,
    estimate_fee, format_amount, parse_amount, seed_from_backup, seed_to_backup,
};
use parking_lot::Mutex;
use zeroize::Zeroizing;

#[derive(Parser, Debug)]
#[command(
    name = "mozaga-wallet",
    version,
    about = "Mozaga v2 post-quantum shielded wallet"
)]
struct Cli {
    /// Wallet directory (keystore.json, wallet.state).
    #[arg(long, env = "MOZAGA_WALLET_DIR", default_value = "~/.mozaga/wallet")]
    dir: String,
    /// Node RPC address. Must be local (plain HTTP with the bearer token); use an
    /// SSH or TLS tunnel for a remote node, e.g. `ssh -L 8545:127.0.0.1:8545 host`.
    #[arg(long, env = "MOZAGA_NODE_RPC", default_value = "127.0.0.1:8545")]
    node: SocketAddr,
    /// Allow a non-loopback --node. Token, sync pattern and txs then go unencrypted.
    #[arg(long)]
    insecure_remote_node: bool,
    /// File with the node RPC bearer token (overrides the options below).
    #[arg(long)]
    node_api_key_file: Option<PathBuf>,
    /// Node RPC bearer token. Visible in the process list; prefer
    /// --node-api-key-file or the env var.
    #[arg(long, env = "MOZAGA_NODE_API_KEY", hide_env_values = true)]
    node_api_key: Option<String>,
    /// File with the wallet password (else MOZAGA_WALLET_PASSWORD or a prompt).
    #[arg(long)]
    password_file: Option<PathBuf>,
    /// Confirmations before a received note can be spent.
    #[arg(long, default_value_t = 10)]
    min_confirmations: u64,
    /// With more spendable notes than this, payments also spend the smallest
    /// notes in their free input slots (slower proving, fewer notes). 0 disables.
    #[arg(long, default_value_t = 8)]
    sweep_threshold: usize,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand, Debug)]
enum Cmd {
    /// Create a wallet with a fresh seed and print its backup.
    Create {
        #[arg(long, default_value = "mainnet")]
        network: String,
    },
    /// Restore a wallet from a seed backup file.
    Restore {
        #[arg(long, default_value = "mainnet")]
        network: String,
        #[arg(long)]
        backup_file: PathBuf,
    },
    /// Print a card's payment address (~140 characters) and its fingerprint.
    Address {
        /// Write the address here instead of stdout.
        #[arg(long)]
        out: Option<PathBuf>,
        /// Card name (see `cards`); the default card if omitted.
        #[arg(long)]
        label: Option<String>,
    },
    /// Write a key card (~512 KiB, public keys only). Give it once to each
    /// payer; paying an address needs its card. The card name is not in it.
    Card {
        #[arg(long)]
        out: PathBuf,
        /// Card name (see `cards`); the default card if omitted.
        #[arg(long)]
        label: Option<String>,
    },
    /// Issue a new named key card (up to 20), e.g. one per group of payers:
    /// family, friends, business. Each has its own keys, so holders of
    /// different cards can't link them.
    NewCard {
        /// Local name, never shared.
        label: String,
        /// Also write the card here.
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// List your key cards with their balances.
    Cards,
    /// Rename one of your key cards.
    RenameCard {
        from: String,
        to: String,
    },
    /// Import a payee's key card so you can pay them.
    ImportCard {
        #[arg(long)]
        card: PathBuf,
    },
    /// List imported key cards.
    Contacts,
    /// Scan new blocks from the node.
    Sync,
    Balance,
    History,
    /// Send to a key card holder, or to an address whose card was imported.
    Send {
        /// Payee's key card (imported for later payments).
        #[arg(long, conflicts_with_all = ["to", "to_file"])]
        card: Option<PathBuf>,
        /// Payee's address.
        #[arg(long, conflicts_with = "to_file")]
        to: Option<String>,
        /// File with the payee's address.
        #[arg(long)]
        to_file: Option<PathBuf>,
        /// Amount in EXO, e.g. 12.5
        #[arg(long)]
        amount: String,
        /// Fee rate per KiB; default: the `normal` suggestion (see `fees`).
        #[arg(long)]
        fee_per_kib: Option<u64>,
    },
    /// Merge up to four of the smallest notes into one note paid to yourself.
    Consolidate {
        /// Fee rate per KiB; default: the `economy` suggestion.
        #[arg(long)]
        fee_per_kib: Option<u64>,
    },
    /// Fee rates suggested by the last 20 blocks, and the node's view.
    Fees,
    /// Unlock inputs of txs that never confirmed.
    ForgetPending,
    /// Discard scan state and rescan from genesis.
    Rescan,
    /// Run the wallet JSON-RPC daemon with background sync.
    Serve {
        #[arg(long, default_value = "127.0.0.1:8546")]
        bind: SocketAddr,
        /// File with the wallet RPC bearer token (32+ chars).
        #[arg(long)]
        api_key_file: PathBuf,
        /// Fee rate per KiB when a call gives none; default: the suggestion.
        #[arg(long)]
        fee_per_kib: Option<u64>,
        #[arg(long, default_value_t = 20)]
        sync_interval_secs: u64,
        /// Merge small notes automatically (spends fees) when there are more
        /// spendable notes than --sweep-threshold (at least 4) and no spend of
        /// ours is unconfirmed.
        #[arg(long)]
        auto_consolidate: bool,
        /// Checks for automatic consolidation happen after random delays of up
        /// to this long, so its timing doesn't reveal when funds arrived.
        #[arg(long, default_value_t = 6 * 3600)]
        auto_consolidate_max_delay_secs: u64,
    },
    /// Print checkpoint lines (`height hash`) from the node's main chain, to
    /// compare with other operators. No wallet needed.
    Checkpoints {
        #[arg(long, default_value_t = 2000)]
        every: u64,
        /// Only blocks at least this deep.
        #[arg(long, default_value_t = 20_000)]
        below_tip: u64,
        /// Count depth from this main-chain height instead of the node's tip,
        /// so nodes at different heights print the same lines.
        #[arg(long)]
        tip: Option<u64>,
        /// Also print `min_chain_work` for `params.rs`: the total work of the
        /// block `--below-tip` deep.
        #[arg(long)]
        min_chain_work: bool,
    },
}

fn expand(p: &str) -> PathBuf {
    match p.strip_prefix("~/") {
        Some(rest) => std::env::var_os("HOME")
            .map_or_else(|| PathBuf::from(p), |h| PathBuf::from(h).join(rest)),
        None => PathBuf::from(p),
    }
}

/// File must be owner-only.
fn read_secret_file(path: &Path) -> Result<Zeroizing<String>> {
    read_secret(path, false)
}

/// Also allows group read, like `mozagad`, for the deployed
/// `root:mozaga 0640` key file.
fn read_api_key_file(path: &Path) -> Result<Zeroizing<String>> {
    read_secret(path, true)
}

fn read_secret(path: &Path, group_read: bool) -> Result<Zeroizing<String>> {
    check_permissions(path, group_read)?;
    let s = Zeroizing::new(
        std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?,
    );
    Ok(Zeroizing::new(s.trim_end_matches(['\r', '\n']).to_string()))
}

#[cfg(unix)]
fn check_permissions(path: &Path, group_read: bool) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let mode = std::fs::metadata(path)
        .with_context(|| format!("reading {}", path.display()))?
        .permissions()
        .mode();
    let (forbidden, hint) = if group_read {
        (0o027, "chmod 600 it (or 640 for the service's group)")
    } else {
        (0o077, "chmod 600 it")
    };
    if mode & forbidden != 0 {
        bail!(
            "{} is accessible by other users (mode {:o}); {hint}",
            path.display(),
            mode & 0o777
        );
    }
    Ok(())
}

#[cfg(not(unix))]
fn check_permissions(_: &Path, _: bool) -> Result<()> {
    Ok(())
}

const MIN_PASSWORD_CHARS: usize = 12;

/// A new password (`confirm`) needs `MIN_PASSWORD_CHARS` from any source; a
/// shorter existing one still opens, with a warning.
fn password(cli: &Cli, confirm: bool) -> Result<Zeroizing<String>> {
    let p = read_password(cli, confirm)?;
    if p.chars().count() < MIN_PASSWORD_CHARS {
        if confirm {
            bail!("use a password of at least {MIN_PASSWORD_CHARS} characters");
        }
        eprintln!(
            "warning: the wallet password has fewer than {MIN_PASSWORD_CHARS} characters; \
             restore the wallet under a longer one"
        );
    }
    Ok(p)
}

fn read_password(cli: &Cli, confirm: bool) -> Result<Zeroizing<String>> {
    if let Some(p) = &cli.password_file {
        return read_secret_file(p);
    }
    if let Ok(p) = std::env::var("MOZAGA_WALLET_PASSWORD") {
        return Ok(Zeroizing::new(p));
    }
    let prompt = |label: &str| -> Result<Zeroizing<String>> {
        eprint!("{label}: ");
        std::io::stderr().flush()?;
        let mut line = Zeroizing::new(String::new());
        std::io::stdin().lock().read_line(&mut line)?;
        Ok(Zeroizing::new(
            line.trim_end_matches(['\r', '\n']).to_string(),
        ))
    };
    let p = prompt("Wallet password (input is visible; prefer --password-file)")?;
    if confirm && *prompt("Repeat password")? != *p {
        bail!("passwords do not match");
    }
    Ok(p)
}

fn chain_id(network: &str) -> Result<u64> {
    mozaga_consensus::ChainParams::by_name(network)
        .map(|p| p.chain_id)
        .with_context(|| format!("unknown network {network}"))
}

fn wallet_cfg(cli: &Cli) -> WalletConfig {
    WalletConfig {
        min_confirmations: cli.min_confirmations,
        sweep_threshold: cli.sweep_threshold,
        ..Default::default()
    }
}

fn open(cli: &Cli) -> Result<Wallet> {
    let pw = password(cli, false)?;
    Ok(Wallet::open(
        &expand(&cli.dir),
        pw.as_bytes(),
        wallet_cfg(cli),
    )?)
}

fn read_card(path: &Path) -> Result<KeyCard> {
    let bytes = std::fs::read(path).with_context(|| format!("reading {}", path.display()))?;
    KeyCard::decode(&bytes).with_context(|| format!("{} is not a valid key card", path.display()))
}

fn write_card(card: &KeyCard, out: &Path) -> Result<()> {
    std::fs::write(out, card.encode()).with_context(|| format!("writing {}", out.display()))?;
    println!(
        "key card for {} written to {}",
        card.address().fingerprint_hex(),
        out.display()
    );
    Ok(())
}

fn node(cli: &Cli) -> Result<RpcClient> {
    if !cli.node.ip().is_loopback() {
        if !cli.insecure_remote_node {
            bail!(
                "--node {} is not on this machine: the RPC connection is unencrypted and \
                 carries the API key. Reach the node through an SSH or TLS tunnel bound to \
                 127.0.0.1, or pass --insecure-remote-node to accept the risk",
                cli.node
            );
        }
        eprintln!(
            "warning: talking to {} over unencrypted HTTP (--insecure-remote-node)",
            cli.node
        );
    }
    let key = match (&cli.node_api_key_file, &cli.node_api_key) {
        (Some(path), _) => Some(read_api_key_file(path)?),
        (None, Some(k)) => {
            if std::env::var("MOZAGA_NODE_API_KEY").ok().as_ref() != Some(k) {
                eprintln!(
                    "warning: --node-api-key is visible to other users in the process list; \
                     use --node-api-key-file"
                );
            }
            Some(Zeroizing::new(k.clone()))
        }
        (None, None) => None,
    };
    let client = RpcClient::new(cli.node, None).with_timeout(Duration::from_secs(120));
    Ok(match key {
        Some(k) => client.with_api_key(k),
        None => client,
    })
}

/// Prints node chain alerts; balances may be wrong while one stands.
async fn show_alerts(client: &RpcClient) {
    let Ok(alerts) = client.call::<_, Vec<ChainAlert>>(CHAIN_ALERTS, &()).await else {
        return;
    };
    for a in &alerts {
        eprintln!(
            "WARNING from the node (unix time {}): {}",
            a.time,
            sanitize(&a.message)
        );
    }
    if !alerts.is_empty() {
        eprintln!("Do not rely on received payments until the warning above is resolved.");
    }
}

/// Syncs until our own txs have settled (`own_txs_settling`), so merged
/// notes are spendable.
async fn wait_spendable(w: &mut Wallet, client: &RpcClient) -> Result<()> {
    loop {
        sync(w, client).await?;
        let now = unix_now();
        if !w.own_txs_settling(now) {
            return Ok(());
        }
        let b = w.balance(now);
        eprintln!(
            "waiting for merges to confirm (pending {} EXO, confirming {} EXO)...",
            format_amount(b.pending_out),
            format_amount(b.confirming)
        );
        tokio::time::sleep(Duration::from_secs(20)).await;
    }
}

/// Uniform in `0..=max`.
fn random_delay(max: Duration) -> Result<Duration> {
    let r = u64::from_le_bytes(mozaga_crypto::rng::random_array::<8>()?);
    Ok(Duration::from_secs(r % max.as_secs().saturating_add(1)))
}

#[tokio::main]
async fn main() -> ExitCode {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .with_writer(std::io::stderr)
        .init();
    match run(Cli::parse()).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("Error: {}", sanitize(&format!("{e:#}")));
            ExitCode::FAILURE
        }
    }
}

async fn run(cli: Cli) -> Result<()> {
    let dir = expand(&cli.dir);
    match &cli.cmd {
        Cmd::Create { network } | Cmd::Restore { network, .. } => {
            if dir.join(mozaga_wallet::KEYSTORE_FILE).exists() {
                bail!("{} already contains a wallet", dir.display());
            }
            let restore = match &cli.cmd {
                Cmd::Restore { backup_file, .. } => {
                    Some(seed_from_backup(&read_secret_file(backup_file)?)?)
                }
                _ => None,
            };
            let pw = password(&cli, true)?;
            let mut w = Wallet::create(
                &dir,
                pw.as_bytes(),
                restore.as_deref(),
                chain_id(network)?,
                Argon2Cost::WALLET,
                wallet_cfg(&cli),
            )?;
            if restore.is_some() {
                eprintln!("deriving all {MAX_CARDS} key cards...");
                w.issue_all_cards()?;
                w.save()?;
                println!(
                    "all {MAX_CARDS} key cards are active as card-1..card-{}: card names \
                     are not in the seed; rename them with `rename-card`",
                    MAX_CARDS - 1
                );
            }
            println!("wallet created in {}", dir.display());
            println!("address fingerprint: {}", w.address().fingerprint_hex());
            if restore.is_none() {
                println!(
                    "\nSEED BACKUP (write it down offline; anyone with it can spend your funds):\n"
                );
                println!("  {}\n", seed_to_backup(w.keys().seed()).as_str());
            }
        }
        Cmd::Checkpoints {
            every,
            below_tip,
            tip,
            min_chain_work,
        } => {
            if *every == 0 {
                bail!("--every must be at least 1");
            }
            let client = node(&cli)?;
            let info: ChainInfo = client.call(CHAIN_INFO, &()).await?;
            let tip = tip.unwrap_or(info.height);
            if tip > info.height {
                bail!("--tip {tip} is above the node's tip {}", info.height);
            }
            let header_at = |height: u64| {
                let client = client.clone();
                async move {
                    let at = BlockRef {
                        height: Some(height),
                        hash: None,
                    };
                    client.call::<_, HeaderHex>(CHAIN_HEADER, &at).await
                }
            };
            let last = tip.saturating_sub(*below_tip);
            println!(
                "# {} at tip {} ({}): every {every} blocks, at least {below_tip} deep",
                sanitize(&info.network),
                tip,
                sanitize(&header_at(tip).await?.hash)
            );
            for height in (1..=last / every).map(|k| k * every) {
                println!("{height} {}", sanitize(&header_at(height).await?.hash));
            }
            if *min_chain_work {
                if last == 0 {
                    bail!("the chain is not {below_tip} blocks deep yet");
                }
                let h = header_at(last).await?;
                let header = Header::decode(&hex::decode(&h.header).context("header hex")?)?;
                if header.height != last || hex::encode(header.hash()) != h.hash {
                    bail!("node returned a header that is not block {last}");
                }
                let work = u128::try_from(&header.total_work)
                    .context("total work above u128; write it with BigUint::parse_bytes")?;
                println!("# total work of block {last} ({})", sanitize(&h.hash));
                println!("min_chain_work: BigUint::from({work}u128),");
            }
        }
        Cmd::Address { out, label } => {
            let w = open(&cli)?;
            let address = w.card_by_label(label.as_deref())?.address();
            let text = address.encode();
            match out {
                Some(p) => {
                    std::fs::write(p, &text)?;
                    eprintln!("address written to {}", p.display());
                }
                None => println!("{text}"),
            }
            eprintln!("fingerprint: {}", address.fingerprint_hex());
        }
        Cmd::Card { out, label } => {
            let w = open(&cli)?;
            write_card(w.card_by_label(label.as_deref())?, out)?;
        }
        Cmd::NewCard { label, out } => {
            let mut w = open(&cli)?;
            let card = w.new_card(label)?.clone();
            w.save()?;
            println!(
                "key card {:?} issued: {}",
                label.trim(),
                card.address().fingerprint_hex()
            );
            if let Some(out) = out {
                write_card(&card, out)?;
            }
        }
        Cmd::Cards => {
            let w = open(&cli)?;
            for c in w.cards() {
                println!(
                    "{:>2}  {:<32}  {}  {} EXO",
                    c.index,
                    c.label,
                    c.fingerprint,
                    format_amount(c.balance)
                );
            }
        }
        Cmd::RenameCard { from, to } => {
            let mut w = open(&cli)?;
            w.rename_card(from, to)?;
            w.save()?;
            println!("renamed {:?} to {:?}", from.trim(), to.trim());
        }
        Cmd::ImportCard { card } => {
            let mut w = open(&cli)?;
            let fp = w.import_card(read_card(card)?);
            w.save()?;
            println!("imported key card for {fp}");
        }
        Cmd::Contacts => {
            let w = open(&cli)?;
            for c in w.contacts() {
                println!("{}", c.address().fingerprint_hex());
            }
        }
        Cmd::Sync => {
            let mut w = open(&cli)?;
            let client = node(&cli)?;
            let r = sync(&mut w, &client).await?;
            println!("{}", serde_json::to_string_pretty(&r)?);
            show_alerts(&client).await;
        }
        Cmd::Balance => {
            let w = open(&cli)?;
            let b = w.balance(unix_now());
            println!("height     {}", w.next_height().saturating_sub(1));
            println!("spendable  {}", format_amount(b.spendable));
            println!("confirming {}", format_amount(b.confirming));
            println!("immature   {}", format_amount(b.immature));
            println!("pending    {}", format_amount(b.pending_out));
            println!("total      {}", format_amount(b.total));
        }
        Cmd::History => {
            let w = open(&cli)?;
            println!(
                "{}",
                serde_json::to_string_pretty(
                    &serde_json::json!({ "history": w.history(), "sent": w.sent() })
                )?
            );
        }
        Cmd::Send {
            card,
            to,
            to_file,
            amount,
            fee_per_kib,
        } => {
            let mut w = open(&cli)?;
            let to = match (card, to, to_file) {
                (Some(path), _, _) => {
                    let card = read_card(path)?;
                    w.import_card(card.clone());
                    w.save()?;
                    card
                }
                (None, Some(text), _) => w.card_for(&Address::decode(text)?)?,
                (None, None, Some(path)) => {
                    w.card_for(&Address::decode(&std::fs::read_to_string(path)?)?)?
                }
                (None, None, None) => bail!("give --card, --to or --to-file"),
            };
            let client = node(&cli)?;
            sync(&mut w, &client).await?;
            show_alerts(&client).await;
            let req = TransferRequest {
                to,
                amount: parse_amount(amount)?,
                fee_per_kib: fee_per_kib.unwrap_or_else(|| w.fee_suggestion().normal),
            };
            // A payment needing more than four notes merges them first, one
            // round per block, each round waiting until its notes are spendable.
            loop {
                eprintln!("proving (this takes seconds and up to ~4 GB of memory)...");
                let now = unix_now();
                let r = req.clone();
                let (w2, step) = tokio::task::spawn_blocking(move || {
                    let s = w.prepare_send(&r, now);
                    (w, s)
                })
                .await?;
                w = w2;
                match step {
                    Ok(SendStep::Pay(prepared)) => {
                        let txid = w.submit_prepared(&client, &prepared, now).await?;
                        println!(
                            "sent {} EXO, fee {} EXO, txid {}",
                            format_amount(prepared.amount),
                            format_amount(prepared.fee),
                            sanitize(&txid)
                        );
                        break;
                    }
                    Ok(SendStep::Merge(merges)) => {
                        eprintln!(
                            "the payment needs more than 4 notes: merging them in {} transactions first",
                            merges.len()
                        );
                        for m in &merges {
                            w.submit_prepared(&client, m, now).await?;
                        }
                        wait_spendable(&mut w, &client).await?;
                    }
                    Err(WalletError::MergesPending) => wait_spendable(&mut w, &client).await?,
                    Err(e) => return Err(e.into()),
                }
            }
        }
        Cmd::Fees => {
            let mut w = open(&cli)?;
            let client = node(&cli)?;
            sync(&mut w, &client).await?;
            let s = w.fee_suggestion();
            let pool: MempoolInfo = client.call(MEMPOOL_INFO, &()).await?;
            println!("per KiB    (a 2-input transfer pays)");
            for (name, rate) in [
                ("economy", s.economy),
                ("normal", s.normal),
                ("priority", s.priority),
            ] {
                println!(
                    "{name:<10} {rate:>10}  ({} EXO)",
                    format_amount(estimate_fee(2, rate))
                );
            }
            println!(
                "node: relays from {}/KiB, next block from {}/KiB",
                pool.min_fee_per_kib, pool.next_block_fee_per_kib
            );
        }
        Cmd::Consolidate { fee_per_kib } => {
            let mut w = open(&cli)?;
            let client = node(&cli)?;
            sync(&mut w, &client).await?;
            show_alerts(&client).await;
            eprintln!("proving (this takes seconds and up to ~4 GB of memory)...");
            let now = unix_now();
            let fee_per_kib = fee_per_kib.unwrap_or_else(|| w.fee_suggestion().economy);
            let (mut w, prepared) = tokio::task::spawn_blocking(move || {
                let p = w.prepare_consolidation(fee_per_kib, now);
                (w, p)
            })
            .await?;
            let prepared = prepared?;
            let txid = w.submit_prepared(&client, &prepared, now).await?;
            println!(
                "merged {} notes into {} EXO, fee {} EXO, txid {}",
                prepared.tx.nullifiers.len(),
                format_amount(prepared.amount),
                format_amount(prepared.fee),
                sanitize(&txid)
            );
        }
        Cmd::ForgetPending => {
            let mut w = open(&cli)?;
            w.forget_pending();
            w.save()?;
            println!("pending spends released");
        }
        Cmd::Rescan => {
            let mut w = open(&cli)?;
            w.reset_scan();
            let client = node(&cli)?;
            let r = sync(&mut w, &client).await?;
            println!("{}", serde_json::to_string_pretty(&r)?);
            show_alerts(&client).await;
        }
        Cmd::Serve {
            bind,
            api_key_file,
            fee_per_kib,
            sync_interval_secs,
            auto_consolidate,
            auto_consolidate_max_delay_secs,
        } => {
            let wallet = Arc::new(Mutex::new(open(&cli)?));
            let client = node(&cli)?;
            let key = read_secret_file(api_key_file)?;
            let mut cfg = RpcConfig::loopback(bind.port(), Some(key.to_string()));
            cfg.bind = *bind;
            cfg.method_timeout_secs = 600;
            cfg.validate()?;
            let service = Arc::new(WalletService::new(
                Arc::clone(&wallet),
                client.clone(),
                tokio::runtime::Handle::current(),
                *fee_per_kib,
            ));
            // Fixed schedule, not a pause after each sync, so timing doesn't
            // reveal how long scanning took.
            let mut ticks =
                tokio::time::interval(Duration::from_secs((*sync_interval_secs).max(1)));
            ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            let syncer = Arc::clone(&wallet);
            tokio::spawn(async move {
                loop {
                    ticks.tick().await;
                    let w = Arc::clone(&syncer);
                    let c = client.clone();
                    let res = tokio::task::spawn_blocking(move || {
                        let mut guard = w.lock();
                        tokio::runtime::Handle::current().block_on(sync(&mut guard, &c))
                    })
                    .await;
                    match res {
                        Ok(Ok(r)) if r.blocks > 0 => {
                            tracing::info!(height = r.height, blocks = r.blocks, "wallet synced")
                        }
                        Ok(Err(e)) => tracing::warn!("sync failed: {e}"),
                        _ => {}
                    }
                }
            });
            if *auto_consolidate {
                let max_delay = Duration::from_secs((*auto_consolidate_max_delay_secs).max(1));
                let merger = Arc::clone(&service);
                tokio::spawn(async move {
                    loop {
                        match random_delay(max_delay) {
                            Ok(d) => tokio::time::sleep(d).await,
                            Err(e) => {
                                tracing::warn!("auto-consolidation stopped: {e}");
                                return;
                            }
                        }
                        let s = Arc::clone(&merger);
                        let res = tokio::task::spawn_blocking(move || s.consolidate_if_due()).await;
                        match res {
                            Ok(Some(Ok(r))) => {
                                tracing::info!(txid = %sanitize(&r.txid), fee = r.fee, "notes consolidated")
                            }
                            Ok(Some(Err(e))) => tracing::warn!("auto-consolidation failed: {e}"),
                            _ => {}
                        }
                    }
                });
            }
            tracing::info!(%bind, "wallet RPC listening");
            mozaga_rpc::serve(cfg, service, async {
                let _ = tokio::signal::ctrl_c().await;
            })
            .await?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cli(args: &[&str]) -> Cli {
        Cli::try_parse_from(["mozaga-wallet"].iter().chain(args)).unwrap()
    }

    fn secret_file(name: &str, contents: &str, mode: u32) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("mozaga-wallet-cli-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join(name);
        std::fs::write(&path, contents).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
        }
        #[cfg(not(unix))]
        let _ = mode;
        path
    }

    #[test]
    fn remote_node_needs_explicit_opt_in() {
        let err = node(&cli(&["--node", "203.0.113.7:8545", "sync"])).unwrap_err();
        assert!(err.to_string().contains("tunnel"), "{err}");
        assert!(
            node(&cli(&[
                "--node",
                "203.0.113.7:8545",
                "--insecure-remote-node",
                "sync"
            ]))
            .is_ok()
        );
        assert!(node(&cli(&["--node", "127.0.0.1:8545", "sync"])).is_ok());
        assert!(node(&cli(&["--node", "[::1]:8545", "sync"])).is_ok());
    }

    #[cfg(unix)]
    #[test]
    fn secret_files_readable_by_others_are_refused() {
        let open = secret_file("open.key", "token\n", 0o644);
        assert!(
            read_secret_file(&open)
                .unwrap_err()
                .to_string()
                .contains("chmod 600")
        );
        let private = secret_file("private.key", "token\n", 0o600);
        assert_eq!(read_secret_file(&private).unwrap().as_str(), "token");
        let path = private.to_str().unwrap();
        assert!(node(&cli(&["--node-api-key-file", path, "sync"])).is_ok());
    }

    #[cfg(unix)]
    #[test]
    fn api_key_files_may_be_group_readable_but_other_secrets_not() {
        for (mode, key_ok, secret_ok) in [
            (0o600, true, true),
            (0o400, true, true),
            (0o640, true, false),
            (0o660, false, false),
            (0o604, false, false),
            (0o644, false, false),
        ] {
            let f = secret_file(&format!("mode-{mode:o}.key"), "token\n", mode);
            assert_eq!(
                read_api_key_file(&f).is_ok(),
                key_ok,
                "api key mode {mode:o}"
            );
            assert_eq!(
                read_secret_file(&f).is_ok(),
                secret_ok,
                "secret mode {mode:o}"
            );
            let path = f.to_str().unwrap();
            assert_eq!(
                node(&cli(&["--node-api-key-file", path, "sync"])).is_ok(),
                key_ok,
                "--node-api-key-file mode {mode:o}"
            );
        }
    }

    #[test]
    fn short_password_files_cannot_create_wallets() {
        let short = secret_file("short.pw", "hunter2\n", 0o600);
        let c = cli(&["--password-file", short.to_str().unwrap(), "create"]);
        assert!(
            password(&c, true)
                .unwrap_err()
                .to_string()
                .contains("12 characters")
        );
        assert_eq!(password(&c, false).unwrap().as_str(), "hunter2");
        let long = secret_file("long.pw", "correct horse battery\n", 0o600);
        let c = cli(&["--password-file", long.to_str().unwrap(), "create"]);
        assert_eq!(
            password(&c, true).unwrap().as_str(),
            "correct horse battery"
        );
    }
}
