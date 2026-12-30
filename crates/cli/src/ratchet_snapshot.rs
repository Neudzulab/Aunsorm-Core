use std::fs;
use std::io::{self, Read as _};
#[cfg(unix)]
use std::os::unix::fs::MetadataExt as _;
use std::path::Path;

use zeroize::Zeroizing;

use serde::Serialize;

use crate::{ensure_parent_dir, is_stdout_path, CliResult};

#[cfg(target_os = "linux")]
use crate::CliError;

/// Creating a snapshot must not overwrite an existing one.
#[derive(Clone, Copy)]
pub enum SnapshotWrite {
    Create,
    Replace,
}

const FILE_REQUIRED: &str =
    "ratchet state requires a regular file without link aliases; stdout is not supported";

fn validate_snapshot(metadata: &fs::Metadata) -> io::Result<()> {
    if !metadata.is_file() {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, FILE_REQUIRED));
    }
    #[cfg(unix)]
    {
        if metadata.nlink() != 1 {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, FILE_REQUIRED));
        }
    }
    Ok(())
}

fn validate_private_snapshot(metadata: &fs::Metadata) -> io::Result<()> {
    validate_snapshot(metadata)?;
    #[cfg(unix)]
    if metadata.mode() & 0o077 != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "ratchet state must not grant group or other access",
        ));
    }
    Ok(())
}

/// Read legacy JSON only after checking the final path and opened file.
/// The caller must use a trusted parent directory.
pub fn read_json(path: &Path) -> io::Result<Zeroizing<String>> {
    let before = fs::symlink_metadata(path)?;
    validate_private_snapshot(&before)?;
    let mut file = fs::File::open(path)?;
    let after = file.metadata()?;
    validate_private_snapshot(&after)?;
    #[cfg(unix)]
    if (before.dev(), before.ino()) != (after.dev(), after.ino()) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "ratchet state changed while opening",
        ));
    }
    let mut json = Zeroizing::new(String::new());
    file.read_to_string(&mut json)?;
    Ok(json)
}

/// Only check the final path component. The caller must use a trusted parent directory.
pub fn exists(path: &Path) -> io::Result<bool> {
    if is_stdout_path(path) || path.file_name().is_none() {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, FILE_REQUIRED));
    }

    match fs::symlink_metadata(path) {
        Ok(metadata) => {
            validate_snapshot(&metadata)?;
            Ok(true)
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(err) => Err(err),
    }
}

/// Take the exclusive advisory lock that serializes load-modify-store cycles
/// on one snapshot across processes. Dropping the returned handle releases it.
///
/// The snapshot is replaced on every update, so the lock lives in a separate
/// file next to it. That file is never removed.
pub fn lock(path: &Path) -> io::Result<fs::File> {
    exists(path)?;
    // The lock file can be the first entry of new directories. A later
    // snapshot write finds them already present, so synchronize them here.
    #[cfg(target_os = "linux")]
    let sync_paths = publication_directories(
        path.parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new(".")),
    )?;
    ensure_parent_dir(path)?;

    let mut lock_name = path.as_os_str().to_owned();
    lock_name.push(".lock");
    let lock_path = Path::new(&lock_name);
    let mut options = fs::OpenOptions::new();
    options.write(true).create(true).truncate(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;

        options.mode(0o600);
    }
    let file = options.open(lock_path)?;
    #[cfg(target_os = "linux")]
    for directory in sync_paths {
        fs::File::open(directory)?.sync_all()?;
    }
    file.lock()?;

    // A lock on a replaced or linked file would not exclude other holders.
    let named = fs::symlink_metadata(lock_path)?;
    if !named.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "ratchet state lock requires a regular file that is not a link",
        ));
    }
    #[cfg(unix)]
    {
        let locked = file.metadata()?;
        if (named.dev(), named.ino()) != (locked.dev(), locked.ino()) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "ratchet state lock changed while locking",
            ));
        }
    }
    Ok(file)
}

pub fn write<T: Serialize>(path: &Path, value: &T, mode: SnapshotWrite) -> CliResult<()> {
    write_with(path, mode, |file| {
        serde_json::to_writer_pretty(file, value)?;
        Ok(())
    })
}

fn write_with(
    path: &Path,
    mode: SnapshotWrite,
    write_content: impl FnOnce(&mut fs::File) -> CliResult<()>,
) -> CliResult<()> {
    match (mode, exists(path)?) {
        (SnapshotWrite::Create, true) => {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "ratchet state already exists",
            )
            .into());
        }
        (SnapshotWrite::Replace, false) => {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                "ratchet state is no longer present",
            )
            .into());
        }
        _ => {}
    }
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    #[cfg(target_os = "linux")]
    let sync_paths = publication_directories(parent)?;
    ensure_parent_dir(path)?;
    #[cfg(target_os = "linux")]
    let directories = sync_paths
        .into_iter()
        .map(fs::File::open)
        .collect::<io::Result<Vec<_>>>()?;

    // tempfile defaults to owner-only access on Unix. On non-Unix platforms
    // the containing directory must already provide private access controls.
    let mut file = tempfile::NamedTempFile::new_in(parent)?;
    write_content(file.as_file_mut())?;
    file.as_file().sync_all()?;

    // Single-file publication only; this is not a transaction with packet
    // output or the replay store, and provides no rollback protection.
    let published = match mode {
        SnapshotWrite::Create => file.persist_noclobber(path),
        SnapshotWrite::Replace => file.persist(path),
    };
    published.map_err(|err| err.error)?;
    // File sync alone does not make the replacement's directory entry durable.
    // If this fails, the new name might already be visible.
    #[cfg(target_os = "linux")]
    for directory in directories {
        directory
            .sync_all()
            .map_err(CliError::SnapshotDurabilityUnconfirmed)?;
    }
    Ok(())
}

/// Synchronize the leaf directory and the entries for any new ancestor
/// directories, from the leaf up to the existing anchor. Pre-existing
/// directories above that anchor are assumed to be durably provisioned.
#[cfg(target_os = "linux")]
fn publication_directories(parent: &Path) -> io::Result<Vec<&Path>> {
    let mut directories = Vec::new();
    let mut directory = parent;
    loop {
        directories.push(directory);
        match fs::metadata(directory) {
            Ok(metadata) if metadata.is_dir() => return Ok(directories),
            Ok(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::NotADirectory,
                    "ratchet state requires a parent directory",
                ));
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                directory = directory
                    .parent()
                    .map(|ancestor| {
                        if ancestor.as_os_str().is_empty() {
                            Path::new(".")
                        } else {
                            ancestor
                        }
                    })
                    .filter(|ancestor| *ancestor != directory)
                    .ok_or(error)?;
            }
            Err(error) => return Err(error),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[cfg(unix)]
    #[test]
    fn existing_snapshot_requires_private_unix_permissions() {
        use std::os::unix::fs::PermissionsExt as _;

        let dir = tempfile::tempdir().expect("test directory");
        let path = dir.path().join("state.json");
        write(&path, &json!({"message_no": 0}), SnapshotWrite::Create).expect("create");
        assert!(exists(&path).expect("private file"));
        assert!(read_json(&path)
            .expect("read private file")
            .contains("message_no"));

        fs::set_permissions(&path, fs::Permissions::from_mode(0o640)).expect("set fixture mode");
        assert_eq!(
            read_json(&path).expect_err("non-private file").kind(),
            io::ErrorKind::PermissionDenied
        );
    }

    #[test]
    fn create_and_replace_preserve_json_format() {
        let dir = tempfile::tempdir().expect("test directory");
        let path = dir.path().join("nested").join("state.json");
        let data = json!({"message_no": 0, "strict": false});
        write(&path, &data, SnapshotWrite::Create).expect("create");
        assert_eq!(
            fs::read_to_string(&path).expect("initial file"),
            serde_json::to_string_pretty(&data).expect("initial JSON")
        );

        let next = json!({"message_no": 1, "strict": false});
        let err = write(&path, &next, SnapshotWrite::Create).expect_err("no clobber");
        assert!(
            matches!(err, crate::CliError::Io(err) if err.kind() == io::ErrorKind::AlreadyExists)
        );
        assert_eq!(
            fs::read_to_string(&path).expect("unchanged file"),
            serde_json::to_string_pretty(&data).expect("unchanged JSON")
        );

        write(&path, &next, SnapshotWrite::Replace).expect("replace");
        assert_eq!(
            fs::read_to_string(&path).expect("updated file"),
            serde_json::to_string_pretty(&next).expect("updated JSON")
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn new_nested_state_synchronizes_entries_up_to_the_existing_anchor() {
        let dir = tempfile::tempdir().expect("test directory");
        let outer = dir.path().join("outer");
        let leaf = outer.join("leaf");
        assert_eq!(
            publication_directories(&leaf).expect("new directory chain"),
            [leaf.as_path(), outer.as_path(), dir.path()]
        );

        let state = leaf.join("state.json");
        let value = json!({"message_no": 1});
        write(&state, &value, SnapshotWrite::Create).expect("publish nested state");
        assert_eq!(
            serde_json::from_reader::<_, serde_json::Value>(
                fs::File::open(&state).expect("reopen published snapshot")
            )
            .expect("reload JSON"),
            value
        );
        assert_eq!(
            publication_directories(&leaf).expect("pre-existing directory"),
            [leaf.as_path()]
        );
    }

    #[test]
    fn failed_serialization_preserves_existing_snapshot() {
        struct InvalidSnapshot;

        impl Serialize for InvalidSnapshot {
            fn serialize<S: serde::Serializer>(&self, _: S) -> Result<S::Ok, S::Error> {
                Err(serde::ser::Error::custom("fixture serialization failed"))
            }
        }

        let dir = tempfile::tempdir().expect("test directory");
        let path = dir.path().join("state.json");
        let data = json!({"message_no": 0});
        write(&path, &data, SnapshotWrite::Create).expect("create");
        let err = write(&path, &InvalidSnapshot, SnapshotWrite::Replace).expect_err("reject");
        assert!(matches!(err, crate::CliError::Json(_)));
        assert_eq!(
            fs::read_to_string(&path).expect("existing state"),
            serde_json::to_string_pretty(&data).expect("original JSON")
        );
        assert_eq!(fs::read_dir(dir.path()).expect("directory").count(), 1);
    }

    #[cfg(unix)]
    #[test]
    fn snapshots_are_owner_only_when_created_and_replaced() {
        use std::os::unix::fs::PermissionsExt as _;

        let dir = tempfile::tempdir().expect("test directory");
        let path = dir.path().join("state.json");
        write(&path, &json!({"message_no": 0}), SnapshotWrite::Create).expect("create");
        assert_eq!(fs::metadata(&path).expect("metadata").mode() & 0o077, 0);

        // A valid regular legacy file is readable, but updates never retain its old mode.
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).expect("legacy mode");
        write(&path, &json!({"message_no": 1}), SnapshotWrite::Replace).expect("replace");
        assert_eq!(fs::metadata(&path).expect("metadata").mode() & 0o077, 0);
    }

    #[test]
    fn lock_excludes_other_holders_until_it_is_dropped() {
        let dir = tempfile::tempdir().expect("test directory");
        let path = dir.path().join("nested").join("state.json");
        let held = lock(&path).expect("first lock");
        // The lock file is not a snapshot and does not stand in the way of one.
        assert!(!exists(&path).expect("no snapshot yet"));
        write(&path, &json!({"message_no": 0}), SnapshotWrite::Create).expect("create");

        let other = fs::OpenOptions::new()
            .write(true)
            .open(dir.path().join("nested").join("state.json.lock"))
            .expect("lock file");
        let contended = other.try_lock().map_err(io::Error::from);
        assert!(matches!(contended, Err(error) if error.kind() == io::ErrorKind::WouldBlock));
        drop(held);
        other.try_lock().expect("lock after release");
        drop(other);
        drop(lock(&path).expect("lock again"));
        assert!(exists(&path).expect("snapshot"));
    }

    #[cfg(unix)]
    #[test]
    fn state_paths_must_not_be_symlinks_or_have_other_hard_links() {
        use std::os::unix::fs::symlink;

        let dir = tempfile::tempdir().expect("test directory");
        let original = dir.path().join("regular.json");
        fs::write(&original, "{}").expect("regular file");

        let symbolic_alias = dir.path().join("symbolic.json");
        symlink(&original, &symbolic_alias).expect("symlink");
        assert_eq!(
            exists(&symbolic_alias).expect_err("reject symlink").kind(),
            io::ErrorKind::InvalidInput
        );

        let hard_alias = dir.path().join("hard.json");
        fs::hard_link(&original, &hard_alias).expect("hard link");
        assert_eq!(
            exists(&original)
                .expect_err("reject other hard links")
                .kind(),
            io::ErrorKind::InvalidInput
        );
    }
}
