//! Encrypted seed file (PROTOCOL_V2 §10): Argon2id + AES-256-GCM.

use std::io::Write;
use std::path::Path;

use mozaga_crypto::aead::{open, seal};
use mozaga_crypto::kdf::{Argon2Cost, argon2id};
use mozaga_crypto::registry::AlgorithmId;
use mozaga_crypto::rng::random_array;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::WalletError;

pub const FORMAT: &str = "mozaga-wallet-keystore";
pub const VERSION: u32 = 1;

/// Refuses Argon2id costs too weak to slow password guessing, or so large
/// that opening would exhaust memory or hang.
pub fn check_cost(c: Argon2Cost) -> Result<(), WalletError> {
    if c.memory_kib < 8 * 1024 {
        return Err(WalletError::Keystore("Argon2id memory cost below 8 MiB"));
    }
    if c.iterations < Argon2Cost::WALLET.iterations {
        return Err(WalletError::Keystore("Argon2id iterations below 3"));
    }
    if c.memory_kib > 4 * 1024 * 1024 || c.iterations > 64 || !(1..=16).contains(&c.parallelism) {
        return Err(WalletError::Keystore("Argon2id cost out of range"));
    }
    Ok(())
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KdfParams {
    pub alg: String,
    pub alg_id: u8,
    pub memory_kib: u32,
    pub iterations: u32,
    pub parallelism: u32,
    pub salt: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CipherParams {
    pub alg: String,
    pub alg_id: u8,
    pub nonce: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Keystore {
    pub format: String,
    pub version: u32,
    pub chain_id: u64,
    pub address_fingerprint: String,
    pub kdf: KdfParams,
    pub cipher: CipherParams,
    pub ciphertext: String,
}

impl Keystore {
    /// AD covers every header field, so none can be swapped unnoticed.
    fn ad(&self) -> Vec<u8> {
        format!(
            "MZ2-KEYSTORE|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}",
            self.format,
            self.version,
            self.chain_id,
            self.address_fingerprint,
            self.kdf.alg_id,
            self.kdf.memory_kib,
            self.kdf.iterations,
            self.kdf.parallelism,
            self.kdf.salt,
            self.cipher.alg_id
        )
        .into_bytes()
    }

    pub fn seal(
        seed: &[u8; 32],
        password: &[u8],
        chain_id: u64,
        fingerprint: &str,
        cost: Argon2Cost,
    ) -> Result<Self, WalletError> {
        if password.is_empty() {
            return Err(WalletError::Keystore("empty password"));
        }
        let salt = random_array::<16>().map_err(|e| WalletError::Crypto(e.to_string()))?;
        let nonce = random_array::<12>().map_err(|e| WalletError::Crypto(e.to_string()))?;
        let mut ks = Self {
            format: FORMAT.into(),
            version: VERSION,
            chain_id,
            address_fingerprint: fingerprint.into(),
            kdf: KdfParams {
                alg: "argon2id".into(),
                alg_id: AlgorithmId::Argon2id as u8,
                memory_kib: cost.memory_kib,
                iterations: cost.iterations,
                parallelism: cost.parallelism,
                salt: hex::encode(salt),
            },
            cipher: CipherParams {
                alg: "aes-256-gcm".into(),
                alg_id: AlgorithmId::Aes256Gcm as u8,
                nonce: hex::encode(nonce),
            },
            ciphertext: String::new(),
        };
        let key =
            argon2id(password, &salt, cost).map_err(|e| WalletError::Crypto(e.to_string()))?;
        ks.ciphertext = hex::encode(seal(&key, &nonce, &ks.ad(), seed));
        Ok(ks)
    }

    pub fn unseal(&self, password: &[u8]) -> Result<Zeroizing<[u8; 32]>, WalletError> {
        if self.format != FORMAT || self.version != VERSION {
            return Err(WalletError::Keystore("unsupported keystore format"));
        }
        if self.kdf.alg_id != AlgorithmId::Argon2id as u8
            || self.cipher.alg_id != AlgorithmId::Aes256Gcm as u8
        {
            return Err(WalletError::Keystore("unsupported algorithms"));
        }
        if !cfg!(test) {
            check_cost(self.cost())?;
        }
        let salt = hex::decode(&self.kdf.salt).map_err(|_| WalletError::Keystore("bad salt"))?;
        let nonce: [u8; 12] = hex::decode(&self.cipher.nonce)
            .ok()
            .and_then(|v| v.try_into().ok())
            .ok_or(WalletError::Keystore("bad nonce"))?;
        let ct =
            hex::decode(&self.ciphertext).map_err(|_| WalletError::Keystore("bad ciphertext"))?;
        let key = argon2id(password, &salt, self.cost())
            .map_err(|e| WalletError::Crypto(e.to_string()))?;
        let pt = Zeroizing::new(
            open(&key, &nonce, &self.ad(), &ct).map_err(|_| WalletError::WrongPassword)?,
        );
        let mut seed = Zeroizing::new([0u8; 32]);
        if pt.len() != 32 {
            return Err(WalletError::Keystore("bad seed length"));
        }
        seed.copy_from_slice(&pt);
        Ok(seed)
    }

    pub fn cost(&self) -> Argon2Cost {
        Argon2Cost {
            memory_kib: self.kdf.memory_kib,
            iterations: self.kdf.iterations,
            parallelism: self.kdf.parallelism,
        }
    }

    pub fn save(&self, path: &Path) -> Result<(), WalletError> {
        let json = serde_json::to_vec_pretty(self).map_err(|e| WalletError::Io(e.to_string()))?;
        write_private(path, &json, false)
    }

    pub fn replace(&self, path: &Path) -> Result<(), WalletError> {
        let json = serde_json::to_vec_pretty(self).map_err(|e| WalletError::Io(e.to_string()))?;
        write_private(path, &json, true)
    }

    pub fn load(path: &Path) -> Result<Self, WalletError> {
        let bytes =
            std::fs::read(path).map_err(|e| WalletError::Io(format!("{}: {e}", path.display())))?;
        serde_json::from_slice(&bytes).map_err(|_| WalletError::Keystore("malformed keystore file"))
    }
}

/// Owner-only file. With `replace`, writes a temp file and renames it over the
/// target atomically.
pub(crate) fn write_private(path: &Path, bytes: &[u8], replace: bool) -> Result<(), WalletError> {
    let io = |e: std::io::Error| WalletError::Io(format!("{}: {e}", path.display()));
    if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
        std::fs::create_dir_all(dir).map_err(io)?;
    }
    let target = if replace {
        path.with_extension("tmp")
    } else {
        path.to_path_buf()
    };
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true);
    if replace {
        opts.create(true).truncate(true);
    } else {
        opts.create_new(true);
    }
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut opts, 0o600);
    let mut f = opts.open(&target).map_err(io)?;
    f.write_all(bytes).map_err(io)?;
    f.sync_all().map_err(io)?;
    if replace {
        std::fs::rename(&target, path).map_err(io)?;
    }
    Ok(())
}
