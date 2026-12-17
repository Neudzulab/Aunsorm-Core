// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Oğuzhan Özbay
// Inspired by the legacy Aunsorm-Security-Platform SQLite prototype,
// commit 4ae7cd6201c8d39c5208df91da48abc3d73e73ab.
//! Opt-in Unix reservation bookkeeping; no cryptographic operations.

use rusqlite::{params, Connection, OpenFlags, TransactionBehavior};
use std::fs::{self, OpenOptions};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;
use std::time::Duration;

type Outcome<T> = std::result::Result<T, Box<dyn std::error::Error + Send + Sync>>;
const MAX: u32 = 1 << 20;
const TABLE: &str = "CREATE TABLE reservations(
    namespace BLOB NOT NULL CHECK(length(namespace)=32),
    budget INTEGER NOT NULL CHECK(budget BETWEEN 1 AND 1048576),
    spent INTEGER NOT NULL CHECK(spent BETWEEN 0 AND budget),
    PRIMARY KEY(namespace)
) STRICT, WITHOUT ROWID";

// Assumes exclusive OS ownership of the private directory (including
// control over its ancestors). Does not defend against the owner.
fn open(path: &Path) -> Outcome<Connection> {
    let dir = fs::symlink_metadata(path.parent().ok_or("missing parent")?)?;
    let file = fs::symlink_metadata(path)?;
    if !dir.is_dir()
        || dir.mode() & 0o777 != 0o700
        || !file.is_file()
        || file.mode() & 0o777 != 0o600
        || file.nlink() != 1
        || file.uid() != dir.uid()
    {
        return Err("ledger custody check failed".into());
    }
    let db = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_WRITE)?;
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

fn create(path: &Path, id: &[u8; 16]) -> Outcome<Connection> {
    OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(path)?;
    let mut db = open(path)?;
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
    pub fn initialize(path: &Path, authority: [u8; 16]) -> Outcome<Self> {
        let db = create(path, &authority)?;
        Ok(Self { db, authority })
    }

    /// Reopen an existing ledger at an independently configured identity.
    ///
    /// # Errors
    /// Refuses missing or unsafe files, wrong identity, and storage errors.
    pub fn open_existing(path: &Path, authority: [u8; 16]) -> Outcome<Self> {
        let db = open(path)?;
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

    #[test]
    fn strict_custody_restart_and_burn() -> Outcome<()> {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir()?;
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700))?;
        let path = dir.path().join("ledger.sqlite");
        let id = [1; 16];
        assert!(SeedReservationLedger::open_existing(&path, id).is_err());
        let ns = [2; 32];
        let mut db = SeedReservationLedger::initialize(&path, id)?;
        assert!(SeedReservationLedger::initialize(&path, id).is_err());
        assert!(db.register_namespace(ns, MAX + 1).is_err());
        db.register_namespace(ns, 2)?;
        assert!(db.register_namespace(ns, 2).is_err());
        assert_eq!(db.reserve_slot(ns)?.ordinal, 1);
        drop(db);
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644))?;
        assert!(SeedReservationLedger::open_existing(&path, id).is_err());
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;
        let mut db = SeedReservationLedger::open_existing(&path, id)?;
        assert!(SeedReservationLedger::open_existing(&path, [3; 16]).is_err());
        assert!(db.reserve_slot([4; 32]).is_err());
        assert_eq!(db.reserve_slot(ns)?.ordinal, 2);
        assert!(db.reserve_slot(ns).is_err());
        Ok(())
    }

    #[test]
    fn independent_connections_share_budget() -> Outcome<()> {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir()?;
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700))?;
        let path = dir.path().join("ledger.sqlite");
        let id = [5; 16];
        let ns = [6; 32];
        let mut db = SeedReservationLedger::initialize(&path, id)?;
        db.register_namespace(ns, 4)?;
        let mut handles = Vec::new();
        for _ in 0..4 {
            let path = path.clone();
            handles.push(std::thread::spawn(move || {
                let mut connection = SeedReservationLedger::open_existing(&path, id).unwrap();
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
