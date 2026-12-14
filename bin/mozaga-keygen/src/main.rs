//! `mozaga-keygen`: offline key generation. Needs no network or node.

use std::fs::{File, TryLockError};
use std::io::Write;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand};
use mozaga_crypto::rng::random_array;
use mozaga_crypto::sig::{ReleaseSignature, ReleaseSigningKey, ReleaseVerifyingKey};
use mozaga_p2p::LocalIdentity;
use mozaga_wallet::{Keys, seed_from_backup, seed_to_backup};
use zeroize::Zeroizing;

#[derive(Parser, Debug)]
#[command(
    name = "mozaga-keygen",
    version,
    about = "Offline key generation for Mozaga v2"
)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand, Debug)]
enum Cmd {
    /// Create (or show) a P2P node identity (ML-DSA-87 + SLH-DSA) and print its id.
    NodeKey {
        #[arg(long)]
        out: PathBuf,
    },
    /// Create a random RPC bearer token file.
    ApiKey {
        #[arg(long)]
        out: PathBuf,
    },
    /// Create a wallet seed backup, its address and key card (for cold mining payouts).
    Wallet {
        #[arg(long)]
        out_dir: PathBuf,
    },
    /// Print the address of a seed backup, optionally writing its key card.
    Address {
        #[arg(long)]
        backup_file: PathBuf,
        #[arg(long)]
        out: Option<PathBuf>,
        #[arg(long)]
        card_out: Option<PathBuf>,
    },
    /// Print the treasury `inner` of a seed backup: put it in
    /// `ChainParams::treasury.inner` so treasury claims pay that wallet.
    TreasuryInner {
        #[arg(long)]
        backup_file: PathBuf,
    },
    /// Create a stateful release signing key (LMS H10 + SLH-DSA, 1024 signatures).
    ReleaseKey {
        #[arg(long)]
        out: PathBuf,
        #[arg(long)]
        pubkey_out: PathBuf,
    },
    /// Sign a release file (e.g. SHA384SUMS). Advances and persists the LMS state first.
    Sign {
        #[arg(long)]
        key: PathBuf,
        #[arg(long)]
        file: PathBuf,
        #[arg(long)]
        out: PathBuf,
    },
    /// Verify a release signature against a release public key.
    Verify {
        #[arg(long)]
        pubkey: PathBuf,
        #[arg(long)]
        file: PathBuf,
        #[arg(long)]
        sig: PathBuf,
    },
}

fn read_hex(path: &Path) -> Result<Zeroizing<Vec<u8>>> {
    let text = Zeroizing::new(
        std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?,
    );
    Ok(Zeroizing::new(hex::decode(text.trim()).with_context(
        || format!("{} is not hex", path.display()),
    )?))
}

/// Refuses a secret file anyone but its owner can access.
#[cfg(unix)]
fn check_private(path: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let mode = std::fs::metadata(path)
        .with_context(|| format!("reading {}", path.display()))?
        .permissions()
        .mode();
    if mode & 0o077 != 0 {
        bail!(
            "{} is accessible by other users (mode {:o}); chmod 600 it",
            path.display(),
            mode & 0o777
        );
    }
    Ok(())
}

#[cfg(not(unix))]
fn check_private(_: &Path) -> Result<()> {
    Ok(())
}

/// `read_hex` after `check_private`.
fn read_secret_hex(path: &Path) -> Result<Zeroizing<Vec<u8>>> {
    check_private(path)?;
    read_hex(path)
}

/// Exclusive lock on `<key>.lock` for the whole signing run. Never removed:
/// unlinking would let two signers lock different inodes.
fn lock_release_key(key: &Path) -> Result<File> {
    let mut path = key.as_os_str().to_owned();
    path.push(".lock");
    let path = PathBuf::from(path);
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true).write(true).create(true).truncate(false);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut opts, 0o600);
    let f = opts
        .open(&path)
        .with_context(|| format!("opening {}", path.display()))?;
    match f.try_lock() {
        Ok(()) => Ok(f),
        Err(TryLockError::WouldBlock) => {
            bail!("{} is in use by another signer", key.display())
        }
        Err(TryLockError::Error(e)) => {
            Err(e).with_context(|| format!("locking {}", path.display()))
        }
    }
}

/// Moves the stored LMS state past the next leaf and syncs it; only then may
/// that leaf sign. Needs the `lock_release_key` lock.
fn reserve_leaf(key: &Path, _lock: &File) -> Result<(ReleaseSigningKey, u32)> {
    let mut signer = ReleaseSigningKey::from_bytes(&read_secret_hex(key)?)?;
    let q = signer.reserve()?;
    persist_release_key(key, &signer)?;
    Ok((signer, q))
}

/// Replaces the key file via a fresh temp file, so a crash never rolls LMS state back.
fn persist_release_key(path: &Path, key: &ReleaseSigningKey) -> Result<()> {
    let tmp = path.with_extension("next");
    match std::fs::remove_file(&tmp) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e.into()),
        _ => {}
    }
    write_private(&tmp, hex::encode(&*key.to_bytes()).as_bytes())?;
    std::fs::rename(&tmp, path)?;
    #[cfg(unix)]
    File::open(
        path.parent()
            .filter(|d| !d.as_os_str().is_empty())
            .unwrap_or(Path::new(".")),
    )?
    .sync_all()?;
    Ok(())
}

fn sign_release(key: &Path, msg: &[u8]) -> Result<(ReleaseSignature, u32)> {
    let lock = lock_release_key(key)?;
    let (signer, q) = reserve_leaf(key, &lock)?;
    Ok((signer.sign_reserved(q, msg)?, signer.remaining()))
}

fn parse_signature(text: &str) -> Result<ReleaseSignature> {
    let field = |name: &str| -> Result<Vec<u8>> {
        let line = text
            .lines()
            .find_map(|l| l.strip_prefix(name).and_then(|r| r.strip_prefix(' ')))
            .with_context(|| format!("signature has no `{name}` line"))?;
        Ok(hex::decode(line.trim())?)
    };
    Ok(ReleaseSignature {
        lms: field("lms")?,
        slh: field("slh")?,
    })
}

/// Creates `path` with owner-only permissions; never overwrites.
fn write_private(path: &Path, bytes: &[u8]) -> Result<()> {
    if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
        std::fs::create_dir_all(dir)?;
    }
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut opts, 0o600);
    let mut f = opts
        .open(path)
        .with_context(|| format!("creating {} (it must not exist)", path.display()))?;
    f.write_all(bytes)?;
    f.sync_all()?;
    Ok(())
}

fn main() -> Result<()> {
    match Cli::parse().cmd {
        Cmd::NodeKey { out } => {
            let existed = out.exists();
            let identity = LocalIdentity::new(mozaga_p2p::identity::load_or_create(&out)?);
            println!(
                "{} node identity {}",
                if existed { "existing" } else { "created" },
                identity.id()
            );
            println!("fingerprint {}", hex::encode(identity.id().0));
        }
        Cmd::ApiKey { out } => {
            let token = Zeroizing::new(hex::encode(random_array::<32>()?));
            write_private(&out, token.as_bytes())?;
            println!("wrote a 64-character RPC token to {}", out.display());
        }
        Cmd::Wallet { out_dir } => {
            let seed = Zeroizing::new(random_array::<32>()?);
            let keys = Keys::from_seed(&seed)?;
            let backup = seed_to_backup(&seed);
            write_private(
                &out_dir.join("seed-backup.txt"),
                format!("{}\n", backup.as_str()).as_bytes(),
            )?;
            write_private(
                &out_dir.join("address.txt"),
                keys.address().encode().as_bytes(),
            )?;
            write_private(&out_dir.join("key-card.bin"), &keys.card().encode())?;
            println!("seed backup: {}", out_dir.join("seed-backup.txt").display());
            println!("address:     {}", out_dir.join("address.txt").display());
            println!("key card:    {}", out_dir.join("key-card.bin").display());
            println!("fingerprint: {}", keys.address().fingerprint_hex());
            println!("Store the seed backup offline; anyone holding it can spend the funds.");
        }
        Cmd::Address {
            backup_file,
            out,
            card_out,
        } => {
            check_private(&backup_file)?;
            let text =
                Zeroizing::new(std::fs::read_to_string(&backup_file).context("reading backup")?);
            let keys = Keys::from_seed(&*seed_from_backup(&text)?)?;
            if let Some(p) = &card_out {
                std::fs::write(p, keys.card().encode())?;
                println!("wrote key card to {}", p.display());
            }
            let address = keys.address().encode();
            match out {
                Some(p) => {
                    std::fs::write(&p, address)?;
                    println!(
                        "wrote address {} to {}",
                        keys.address().fingerprint_hex(),
                        p.display()
                    );
                }
                None => println!("{address}"),
            }
        }
        Cmd::TreasuryInner { backup_file } => {
            check_private(&backup_file)?;
            let text =
                Zeroizing::new(std::fs::read_to_string(&backup_file).context("reading backup")?);
            let keys = Keys::from_seed(&*seed_from_backup(&text)?)?;
            println!("{}", hex::encode(keys.treasury_inner()));
        }
        Cmd::ReleaseKey { out, pubkey_out } => {
            let key = ReleaseSigningKey::from_seed(&random_array::<32>()?)?;
            write_private(&out, hex::encode(&*key.to_bytes()).as_bytes())?;
            std::fs::write(&pubkey_out, hex::encode(key.public()?.to_bytes()))?;
            println!(
                "release key {} ({} signatures), public key {}",
                out.display(),
                key.remaining(),
                pubkey_out.display()
            );
            println!(
                "Keep the key offline and never restore an older copy: reusing LMS state breaks it."
            );
        }
        Cmd::Sign { key, file, out } => {
            let msg =
                std::fs::read(&file).with_context(|| format!("reading {}", file.display()))?;
            let (sig, remaining) = sign_release(&key, &msg)?;
            std::fs::write(
                &out,
                format!(
                    "lms {}\nslh {}\n",
                    hex::encode(&sig.lms),
                    hex::encode(&sig.slh)
                ),
            )?;
            println!(
                "signed {} -> {} ({} signatures left)",
                file.display(),
                out.display(),
                remaining
            );
        }
        Cmd::Verify { pubkey, file, sig } => {
            let key = ReleaseVerifyingKey::from_bytes(&read_hex(&pubkey)?)?;
            let msg =
                std::fs::read(&file).with_context(|| format!("reading {}", file.display()))?;
            let sig =
                parse_signature(&std::fs::read_to_string(&sig).context("reading signature")?)?;
            key.verify(&msg, &sig)
                .context("release signature is NOT valid")?;
            println!("valid release signature for {}", file.display());
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn release_key(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("mozaga-keygen-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let key = dir.join("release.key");
        let sk = ReleaseSigningKey::from_seed(&[3; 32]).unwrap();
        write_private(&key, hex::encode(&*sk.to_bytes()).as_bytes()).unwrap();
        key
    }

    fn stored_remaining(key: &Path) -> u32 {
        ReleaseSigningKey::from_bytes(&read_hex(key).unwrap())
            .unwrap()
            .remaining()
    }

    #[test]
    fn concurrent_signers_never_share_a_leaf() {
        let key = release_key("lock");
        let lock = lock_release_key(&key).unwrap();
        let err = sign_release(&key, b"SHA384SUMS").unwrap_err();
        assert!(err.to_string().contains("another signer"), "{err}");
        assert_eq!(stored_remaining(&key), ReleaseSigningKey::CAPACITY);

        std::fs::write(key.with_extension("next"), "stale").unwrap();
        let (_, q0) = reserve_leaf(&key, &lock).unwrap();
        let (_, q1) = reserve_leaf(&key, &lock).unwrap();
        assert_eq!((q0, q1), (0, 1));
        assert_eq!(stored_remaining(&key), ReleaseSigningKey::CAPACITY - 2);
        drop(lock);
        assert!(lock_release_key(&key).is_ok());
    }

    #[cfg(unix)]
    #[test]
    fn readable_release_keys_are_refused() {
        use std::os::unix::fs::PermissionsExt;
        let key = release_key("perms");
        let before = std::fs::read_to_string(&key).unwrap();
        std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o644)).unwrap();
        let err = sign_release(&key, b"SHA384SUMS").unwrap_err();
        assert!(err.to_string().contains("chmod 600"), "{err}");
        assert_eq!(std::fs::read_to_string(&key).unwrap(), before);
    }

    #[test]
    #[ignore = "LMS H10 signing and key generation hash ~9M blocks; run with --ignored"]
    fn sign_persists_before_the_signature_exists() {
        let key = release_key("sign");
        let (sig, remaining) = sign_release(&key, b"SHA384SUMS").unwrap();
        assert_eq!(remaining, ReleaseSigningKey::CAPACITY - 1);
        assert_eq!(stored_remaining(&key), remaining);
        let vk = ReleaseSigningKey::from_seed(&[3; 32])
            .unwrap()
            .public()
            .unwrap();
        vk.verify(b"SHA384SUMS", &sig).unwrap();
        let (sig2, _) = sign_release(&key, b"SHA384SUMS").unwrap();
        assert_ne!(sig.lms[..4], sig2.lms[..4]);
    }
}
