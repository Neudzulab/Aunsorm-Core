// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Oğuzhan Özbay
// Inspired by the legacy Aunsorm-Security-Platform SQLite prototype,
// commit 4ae7cd6201c8d39c5208df91da48abc3d73e73ab.
//! Opt-in Unix reservation bookkeeping; no cryptographic operations.

use rusqlite::{params, Connection, DatabaseName, OpenFlags, TransactionBehavior};
use std::fs::{self, OpenOptions};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::time::Duration;

type Outcome<T> = std::result::Result<T, Box<dyn std::error::Error + Send + Sync>>;
const MAX: u32 = 1 << 20;
const TABLE: &str = "CREATE TABLE reservations(
    namespace BLOB NOT NULL CHECK(length(namespace)=32),
    budget INTEGER NOT NULL CHECK(budget BETWEEN 1 AND 1048576),
    spent INTEGER NOT NULL CHECK(spent BETWEEN 0 AND budget),
    PRIMARY KEY(namespace)
) STRICT, WITHOUT ROWID";

/// Directory identity pinned by trusted deployment configuration. The directory
/// and its ancestors must be pre-provisioned and protected against renames,
/// symlinks and mount changes by other principals.
#[derive(Clone, Copy)]
pub struct SeedReservationAnchor<'a> {
    /// Absolute directory path, not a database filename.
    pub directory: &'a Path,
    /// Expected service user ID.
    pub uid: u32,
    /// Expected filesystem device.
    pub device: u64,
    /// Expected directory inode.
    pub inode: u64,
}

const FILE: &str = "seed-reservations.sqlite";

fn verify_anchor(anchor: SeedReservationAnchor<'_>) -> Outcome<PathBuf> {
    if !anchor.directory.is_absolute() {
        return Err("ledger directory must be absolute".into());
    }
    let dir = fs::symlink_metadata(anchor.directory)?;
    if !dir.is_dir()
        || dir.mode() & 0o7777 != 0o700
        || dir.uid() != anchor.uid
        || dir.dev() != anchor.device
        || dir.ino() != anchor.inode
    {
        return Err("ledger directory anchor mismatch".into());
    }
    Ok(anchor.directory.join(FILE))
}

fn verify_file(path: &Path, anchor: SeedReservationAnchor<'_>) -> Outcome<()> {
    let file = fs::symlink_metadata(path)?;
    if !file.is_file()
        || file.mode() & 0o7777 != 0o600
        || file.nlink() != 1
        || file.uid() != anchor.uid
        || file.dev() != anchor.device
    {
        return Err("ledger custody check failed".into());
    }
    Ok(())
}

fn open(anchor: SeedReservationAnchor<'_>) -> Outcome<Connection> {
    let path = verify_anchor(anchor)?;
    verify_file(&path, anchor)?;
    let flags = OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NOFOLLOW;
    let db = Connection::open_with_flags(&path, flags)?;
    if db.is_readonly(DatabaseName::Main)? {
        return Err("ledger cannot be opened read-write".into());
    }
    db.busy_timeout(Duration::from_secs(5))?;
    db.pragma_update(None, "synchronous", "FULL")?;
    if db.pragma_query_value(None, "synchronous", |row| row.get::<_, u32>(0))? != 2 {
        return Err("ledger durability setting unavailable".into());
    }
    let journal: String = db.pragma_query_value(None, "journal_mode", |row| row.get(0))?;
    if !matches!(journal.as_str(), "delete" | "truncate" | "persist" | "wal") {
        return Err("unsafe ledger journal mode".into());
    }
    Ok(db)
}

fn create(anchor: SeedReservationAnchor<'_>, id: &[u8; 16]) -> Outcome<Connection> {
    let path = verify_anchor(anchor)?;
    OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(&path)?;
    let mut db = open(anchor)?;
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    tx.execute_batch("CREATE TABLE authority(
        singleton INTEGER PRIMARY KEY CHECK(singleton=1),
        id BLOB NOT NULL CHECK(length(id)=16)
    ) STRICT;")?;
    tx.execute("INSERT INTO authority VALUES(1, ?1)", [&id[..]])?;
    tx.execute_batch(TABLE)?;
    tx.commit()?;
    Ok(db)
}

fn identify(db: &Connection, id: &[u8; 16]) -> Outcome<()> {
    let found: Vec<u8> =
        db.query_row("SELECT id FROM authority WHERE singleton=1", [], |row| {
            row.get(0)
        })?;
    if found.as_slice() != id {
        return Err("wrong reservation authority".into());
    }
    Ok(())
}

fn register(
    db: &mut Connection,
    id: &[u8; 16],
    namespace: &[u8; 32],
    budget: u32,
) -> Outcome<()> {
    if !(1..=MAX).contains(&budget) {
        return Err("invalid budget".into());
    }
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    identify(&tx, id)?;
    tx.execute(
        "INSERT INTO reservations VALUES(?1, ?2, 0)",
        params![&namespace[..], budget],
    )?;
    tx.commit()?;
    Ok(())
}

// Return only after commit. Dropping the returned ordinal never refunds it.
fn reserve(db: &mut Connection, id: &[u8; 16], namespace: &[u8; 32]) -> Outcome<u32> {
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    identify(&tx, id)?;
    let ordinal: u32 = tx.query_row(
        "UPDATE reservations SET spent=spent+1
         WHERE namespace=?1 AND spent<budget AND budget BETWEEN 1 AND 1048576
           AND spent>=0 RETURNING spent",
        [&namespace[..]],
        |row| row.get(0),
    )?;
    tx.commit()?;
    Ok(ordinal)
}

/// Local SQLite reservation bookkeeping. No encryption or provisioning is performed.
///
/// Only one intact, authoritative database may serve a given wrapping namespace.
/// This object does not detect restoration, cloning, or key aliases. Before use,
/// enforce service ownership of the directory and its ancestors and an independent
/// binding from each opaque namespace to a unique dedicated wrapping key.
pub struct SeedReservationLedger {
    db: Connection,
    authority: [u8; 16],
}

/// A durably burned slot, not a nonce or a credential.
#[derive(Debug, PartialEq, Eq)]
pub struct SeedReservationReceipt {
    /// The caller's independently authorized wrapping namespace.
    pub namespace: [u8; 32],
    /// The one-based, per-namespace slot consumed in this ledger.
    pub ordinal: u32,
}

impl SeedReservationLedger {
    /// Create a new ledger exclusively for fresh wrapping namespaces.
    ///
    /// # Errors
    /// Refuses existing paths, unsafe file custody, and storage errors.
    pub fn initialize(anchor: SeedReservationAnchor<'_>, authority: [u8; 16]) -> Outcome<Self> {
        let db = create(anchor, &authority)?;
        Ok(Self { db, authority })
    }

    /// Reopen an existing ledger at an independently configured identity.
    ///
    /// # Errors
    /// Refuses missing or unsafe files, wrong identity, and storage errors.
    pub fn open_existing(anchor: SeedReservationAnchor<'_>, authority: [u8; 16]) -> Outcome<Self> {
        let db = open(anchor)?;
        identify(&db, &authority)?;
        Ok(Self { db, authority })
    }

    /// Register a new namespace. Existing rows cannot be reset or replaced.
    ///
    /// # Errors
    /// Refuses duplicate registrations, invalid budgets, and storage errors.
    pub fn register_namespace(&mut self, namespace: [u8; 32], budget: u32) -> Outcome<()> {
        register(&mut self.db, &self.authority, &namespace, budget)
    }

    /// Commit consumption of a slot before returning its receipt. Never refunds.
    ///
    /// # Errors
    /// Refuses unknown or exhausted namespaces, wrong authority, and storage errors.
    pub fn reserve_slot(&mut self, namespace: [u8; 32]) -> Outcome<SeedReservationReceipt> {
        let ordinal = reserve(&mut self.db, &self.authority, &namespace)?;
        Ok(SeedReservationReceipt { namespace, ordinal })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{symlink, PermissionsExt};

    fn test_anchor(directory: &Path) -> Outcome<SeedReservationAnchor<'_>> {
        fs::set_permissions(directory, fs::Permissions::from_mode(0o700))?;
        let meta = fs::symlink_metadata(directory)?;
        Ok(SeedReservationAnchor {
            directory,
            uid: meta.uid(),
            device: meta.dev(),
            inode: meta.ino(),
        })
    }

    #[test]
    fn strict_custody_restart_and_burn() -> Outcome<()> {
        let dir = tempfile::tempdir()?;
        let anchor = test_anchor(dir.path())?;
        let path = dir.path().join(FILE);
        let id = [1; 16];
        assert!(SeedReservationLedger::open_existing(anchor, id).is_err());
        let wrong_uid = SeedReservationAnchor {
            uid: anchor.uid ^ 1,
            ..anchor
        };
        let wrong_device = SeedReservationAnchor {
            device: anchor.device ^ 1,
            ..anchor
        };
        for wrong in [wrong_uid, wrong_device] {
            assert!(SeedReservationLedger::initialize(wrong, id).is_err());
            assert!(!path.exists());
        }
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o755))?;
        assert!(SeedReservationLedger::initialize(anchor, id).is_err());
        assert!(!path.exists());
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700))?;
        let ns = [2; 32];
        let mut db = SeedReservationLedger::initialize(anchor, id)?;
        assert!(SeedReservationLedger::initialize(anchor, id).is_err());
        assert!(db.register_namespace(ns, MAX + 1).is_err());
        db.register_namespace(ns, 2)?;
        assert!(db.register_namespace(ns, 2).is_err());
        assert_eq!(db.reserve_slot(ns)?.ordinal, 1);
        drop(db);
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644))?;
        assert!(SeedReservationLedger::open_existing(anchor, id).is_err());
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;
        let moved = dir.path().join("original");
        fs::rename(&path, &moved)?;
        symlink(&moved, &path)?;
        assert!(SeedReservationLedger::open_existing(anchor, id).is_err());
        assert!(SeedReservationLedger::initialize(anchor, id).is_err());
        fs::remove_file(&path)?;
        fs::hard_link(&moved, &path)?;
        assert!(SeedReservationLedger::open_existing(anchor, id).is_err());
        fs::remove_file(&path)?;
        fs::rename(&moved, &path)?;
        let mut db = SeedReservationLedger::open_existing(anchor, id)?;
        assert!(SeedReservationLedger::open_existing(anchor, [3; 16]).is_err());
        assert!(db.reserve_slot([4; 32]).is_err());
        assert_eq!(db.reserve_slot(ns)?.ordinal, 2);
        assert!(db.reserve_slot(ns).is_err());
        Ok(())
    }

    #[test]
    fn independent_connections_share_budget() -> Outcome<()> {
        let dir = tempfile::tempdir()?;
        let anchor = test_anchor(dir.path())?;
        let id = [5; 16];
        let ns = [6; 32];
        let mut db = SeedReservationLedger::initialize(anchor, id)?;
        db.register_namespace(ns, 4)?;
        let mut handles = Vec::new();
        for _ in 0..4 {
            let directory = anchor.directory.to_path_buf();
            let (uid, device, inode) = (anchor.uid, anchor.device, anchor.inode);
            handles.push(std::thread::spawn(move || {
                let anchor = SeedReservationAnchor {
                    directory: &directory,
                    uid,
                    device,
                    inode,
                };
                let mut connection = SeedReservationLedger::open_existing(anchor, id).unwrap();
                connection.reserve_slot(ns).unwrap().ordinal
            }));
        }
        let mut got: Vec<_> = handles.into_iter().map(|h| h.join().unwrap()).collect();
        got.sort_unstable();
        assert_eq!(got, [1, 2, 3, 4]);
        assert!(db.reserve_slot(ns).is_err());
        Ok(())
    }
}
