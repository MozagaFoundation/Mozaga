//! Persistent node identity: a 32-byte seed file readable only by its owner.

use std::io::Write;
use std::path::Path;

use mozaga_crypto::rng::random_array;
use mozaga_crypto::sig::IdentitySecretKey;
use zeroize::Zeroizing;

use crate::P2pError;

/// Loads or creates the key at `path`. Refuses an existing file others can access.
pub fn load_or_create(path: &Path) -> Result<IdentitySecretKey, P2pError> {
    match std::fs::metadata(path) {
        Ok(_) => {
            check_permissions(path)?;
            let bytes = Zeroizing::new(std::fs::read(path).map_err(P2pError::io)?);
            let seed: Zeroizing<[u8; 32]> = Zeroizing::new(
                bytes
                    .as_slice()
                    .try_into()
                    .map_err(|_| P2pError::Config("node key file must be 32 bytes".into()))?,
            );
            Ok(IdentitySecretKey::from_seed(&seed))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let seed = Zeroizing::new(random_array::<32>().map_err(P2pError::crypto)?);
            if let Some(dir) = path.parent() {
                std::fs::create_dir_all(dir).map_err(P2pError::io)?;
            }
            let mut opts = std::fs::OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            std::os::unix::fs::OpenOptionsExt::mode(&mut opts, 0o600);
            let mut f = opts.open(path).map_err(P2pError::io)?;
            f.write_all(&seed[..]).map_err(P2pError::io)?;
            f.sync_all().map_err(P2pError::io)?;
            Ok(IdentitySecretKey::from_seed(&seed))
        }
        Err(e) => Err(P2pError::io(e)),
    }
}

#[cfg(unix)]
fn check_permissions(path: &Path) -> Result<(), P2pError> {
    use std::os::unix::fs::PermissionsExt;
    let mode = std::fs::metadata(path)
        .map_err(P2pError::io)?
        .permissions()
        .mode();
    if mode & 0o077 != 0 {
        return Err(P2pError::Config(format!(
            "{} is accessible by other users (mode {:o}); chmod 600 it",
            path.display(),
            mode & 0o777
        )));
    }
    Ok(())
}

#[cfg(not(unix))]
fn check_permissions(_: &Path) -> Result<(), P2pError> {
    Ok(())
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn readable_key_files_are_refused() {
        let dir = std::env::temp_dir().join(format!("mozaga-identity-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let path = dir.join("node.key");
        let created = load_or_create(&path).unwrap();
        assert_eq!(
            load_or_create(&path).unwrap().public().fingerprint(),
            created.public().fingerprint()
        );
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(load_or_create(&path).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
