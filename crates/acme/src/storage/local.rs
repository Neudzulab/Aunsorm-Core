use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use super::{CertificateBundle, CertificateStorageBackend, StorageError, StorageOutcome};

#[allow(clippy::struct_field_names)]
pub struct LocalStorage {
    certificate_path: PathBuf,
    chain_path: PathBuf,
    private_key_path: PathBuf,
}

impl LocalStorage {
    #[must_use]
    #[allow(clippy::missing_const_for_fn)]
    pub fn new(certificate_path: PathBuf, chain_path: PathBuf, private_key_path: PathBuf) -> Self {
        Self {
            certificate_path,
            chain_path,
            private_key_path,
        }
    }

    fn write_pem(path: &Path, value: &str) -> Result<(), StorageError> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }
        let mut normalized = value.trim().to_owned();
        normalized.push('\n');
        fs::write(path, normalized)?;
        Ok(())
    }

    /// Like `write_pem`, but the file is readable by its owner only.
    fn write_private_pem(path: &Path, value: &str) -> Result<(), StorageError> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }
        let mut normalized = value.trim().to_owned();
        normalized.push('\n');
        write_secret_file(path, normalized.as_bytes())?;
        Ok(())
    }
}

impl CertificateStorageBackend for LocalStorage {
    fn store(&self, bundle: &CertificateBundle) -> Result<StorageOutcome, StorageError> {
        let chain_pem = bundle.full_chain_pem();
        Self::write_pem(&self.certificate_path, bundle.leaf_certificate())?;
        Self::write_pem(&self.chain_path, &chain_pem)?;
        Self::write_private_pem(&self.private_key_path, bundle.private_key_pem())?;

        Ok(StorageOutcome {
            certificate_path: self.certificate_path.clone(),
            chain_path: self.chain_path.clone(),
            private_key_path: Some(self.private_key_path.clone()),
            wrapped_key_path: None,
        })
    }
}

/// Writes secret material so that only the file owner can read it.
///
/// The data goes to a new file in the destination directory, created
/// exclusively with mode 0o600, which is then renamed over the destination:
/// a symlink there is replaced rather than followed and the mode of an older
/// file is not kept. The temporary file is removed if any step fails.
#[cfg(unix)]
fn write_secret_file(path: &Path, data: &[u8]) -> io::Result<()> {
    use std::io::Write as _;

    // An entry of `/dev` or `/proc` (`/dev/stdout`, `/dev/fd/N`) is a stream, not a
    // file to replace: nothing is staged there and the entry itself is kept.
    let directory = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    if fs::canonicalize(directory)
        .is_ok_and(|directory| directory.starts_with("/dev") || directory.starts_with("/proc"))
    {
        return fs::write(path, data);
    }

    let (temporary, mut file) = create_private_sibling(path)?;
    let written = file
        .write_all(data)
        .and_then(|()| file.sync_all())
        .and_then(|()| fs::rename(&temporary, path));
    if written.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    written
}

/// Platforms without Unix modes rely on the directory's access controls.
#[cfg(not(unix))]
fn write_secret_file(path: &Path, data: &[u8]) -> io::Result<()> {
    fs::write(path, data)
}

/// Creates a new owner-only file next to `path`. Creation is exclusive, so
/// the result is never a file or symlink that was placed there beforehand.
#[cfg(unix)]
fn create_private_sibling(path: &Path) -> io::Result<(PathBuf, fs::File)> {
    use std::os::unix::fs::OpenOptionsExt as _;

    const ATTEMPTS: u32 = 64;

    let pid = std::process::id();
    for attempt in 0..ATTEMPTS {
        let candidate = path.with_file_name(format!(".aunsorm-{pid}-{attempt}.tmp"));
        let created = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&candidate);
        match created {
            Ok(file) => return Ok((candidate, file)),
            // A leftover or a concurrent writer owns this name; try the next.
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {}
            Err(err) => return Err(err),
        }
    }
    Err(io::Error::new(
        io::ErrorKind::AlreadyExists,
        "no free temporary name next to the private key",
    ))
}

#[cfg(all(test, unix))]
mod tests {
    use std::os::unix::fs::{symlink, PermissionsExt as _};
    use std::sync::atomic::{AtomicU32, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};

    use super::*;

    const KEY_PEM: &str = "-----BEGIN PRIVATE KEY-----\nc3ludGhldGlj\n-----END PRIVATE KEY-----";
    const CERT_PEM: &str = "-----BEGIN CERTIFICATE-----\nc3ludGhldGlj\n-----END CERTIFICATE-----";

    /// Scratch directory that is removed again on drop.
    struct Scratch(PathBuf);

    impl Scratch {
        fn new() -> Self {
            static NEXT: AtomicU32 = AtomicU32::new(0);

            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |elapsed| elapsed.subsec_nanos());
            let path = std::env::temp_dir().join(format!(
                "aunsorm-acme-local-{}-{nanos}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir(&path).expect("scratch directory");
            Self(path)
        }

        fn store_key_at(&self, private_key_path: &Path) {
            let bundle = CertificateBundle::new(KEY_PEM.to_owned(), vec![CERT_PEM.to_owned()])
                .expect("bundle");
            LocalStorage::new(
                self.0.join("cert.pem"),
                self.0.join("chain.pem"),
                private_key_path.to_path_buf(),
            )
            .store(&bundle)
            .expect("store bundle");
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn mode(path: &Path) -> u32 {
        fs::symlink_metadata(path)
            .expect("metadata")
            .permissions()
            .mode()
            & 0o777
    }

    #[test]
    fn private_key_is_created_owner_only() {
        let scratch = Scratch::new();
        let key = scratch.0.join("private").join("privkey.pem");
        scratch.store_key_at(&key);

        assert_eq!(mode(&key), 0o600);
        assert_eq!(
            fs::read_to_string(&key).expect("key"),
            format!("{KEY_PEM}\n")
        );
        // No temporary file is left next to the key.
        let siblings = fs::read_dir(key.parent().expect("parent")).expect("directory");
        assert_eq!(siblings.count(), 1);
    }

    #[test]
    fn private_key_replaces_a_file_with_wider_permissions() {
        let scratch = Scratch::new();
        let key = scratch.0.join("privkey.pem");
        fs::write(&key, "previous key").expect("previous key");
        fs::set_permissions(&key, fs::Permissions::from_mode(0o644)).expect("wide mode");
        scratch.store_key_at(&key);

        assert_eq!(mode(&key), 0o600);
        assert_eq!(
            fs::read_to_string(&key).expect("key"),
            format!("{KEY_PEM}\n")
        );
    }

    #[test]
    fn private_key_replaces_a_symlink_and_leaves_its_target_alone() {
        let scratch = Scratch::new();
        let target = scratch.0.join("elsewhere");
        fs::write(&target, "untouched").expect("link target");
        let key = scratch.0.join("privkey.pem");
        symlink(&target, &key).expect("symlink");
        scratch.store_key_at(&key);

        assert_eq!(
            fs::read_to_string(&target).expect("link target"),
            "untouched"
        );
        assert!(fs::symlink_metadata(&key).expect("metadata").is_file());
        assert_eq!(mode(&key), 0o600);
        assert_eq!(
            fs::read_to_string(&key).expect("key"),
            format!("{KEY_PEM}\n")
        );
    }
}
