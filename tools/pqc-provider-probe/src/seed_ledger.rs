//! Isolated SQLite nonce reservation and current-record transaction candidate.
//! This is not a rollback-resistant authority or a production KMS.
use std::{fmt, path::Path, time::Duration};

use rand_core::TryRng;
use rusqlite::{params, Connection, OpenFlags, OptionalExtension, TransactionBehavior};

use crate::protected_seed::seal_with_reserved_nonce;
use crate::{open_seed, NativeRngBridge, ProtectedSeed, RecordContext, SeedAlgorithm, SeedKey};

const MAX_INVOCATIONS: i64 = 1 << 20;
const APPLICATION_ID: i64 = 0x4155_4e53; // AUNS
const SCHEMA_VERSION: i64 = 2;
const SCHEMA: &str = "
CREATE TABLE ledger_metadata (
    singleton INTEGER PRIMARY KEY CHECK(singleton = 1),
    identity BLOB NOT NULL CHECK(typeof(identity) = 'blob' AND length(identity) = 16)
);
CREATE TABLE wrapping_keys (
    id BLOB PRIMARY KEY NOT NULL CHECK(length(id) = 16),
    budget INTEGER NOT NULL CHECK(budget BETWEEN 1 AND 1048576),
    reserved INTEGER NOT NULL DEFAULT 0 CHECK(reserved BETWEEN 0 AND budget),
    retired INTEGER NOT NULL DEFAULT 0 CHECK(retired IN (0, 1))
);
CREATE TABLE nonce_reservations (
    wrapping_id BLOB NOT NULL REFERENCES wrapping_keys(id),
    nonce BLOB NOT NULL CHECK(length(nonce) = 12),
    PRIMARY KEY(wrapping_id, nonce)
);
CREATE TABLE current_records (
    tenant BLOB NOT NULL CHECK(length(tenant) = 16),
    recipient BLOB NOT NULL CHECK(length(recipient) = 16),
    wrapping_id BLOB NOT NULL REFERENCES wrapping_keys(id),
    generation INTEGER NOT NULL CHECK(generation > 0),
    suite INTEGER NOT NULL CHECK(suite IN (1, 2)),
    public BLOB NOT NULL CHECK((suite = 1 AND length(public) = 1184)
                              OR (suite = 2 AND length(public) = 1568)),
    envelope BLOB NOT NULL CHECK(length(envelope) = 92),
    PRIMARY KEY(tenant, recipient)
);
";

/// Deliberately coarse errors; no secret or SQL parameter values.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LedgerError {
    Storage,
    Policy,
    Entropy,
    InvalidRecord,
}

impl fmt::Display for LedgerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Storage => "seed ledger storage error",
            Self::Policy => "seed ledger policy rejected operation",
            Self::Entropy => "seed ledger entropy error",
            Self::InvalidRecord => "invalid current seed record",
        })
    }
}

impl std::error::Error for LedgerError {}

impl From<rusqlite::Error> for LedgerError {
    fn from(_: rusqlite::Error) -> Self {
        Self::Storage
    }
}

/// Single database authority for a dedicated wrapping-key namespace.
/// No key material is persisted here except authenticated ciphertext.
/// The caller must bind each ID to exactly one fresh, dedicated actual key
/// and must not reuse its material under a second ID or another ledger.
pub struct SeedLedger {
    db: Connection,
}

fn suite_code(suite: SeedAlgorithm) -> i64 {
    match suite {
        SeedAlgorithm::MlKem768 => 1,
        SeedAlgorithm::MlKem1024 => 2,
    }
}

fn generation(ctx: &RecordContext) -> Result<i64, LedgerError> {
    let value = i64::try_from(ctx.generation).map_err(|_| LedgerError::Policy)?;
    if value == 0 {
        return Err(LedgerError::Policy);
    }
    Ok(value)
}

impl SeedLedger {
    fn configure(db: &Connection) -> Result<(), LedgerError> {
        db.busy_timeout(Duration::from_secs(5))?;
        db.execute_batch("PRAGMA foreign_keys = ON; PRAGMA synchronous = FULL;")?;
        Ok(())
    }

    /// Initialize only a new authority for fresh wrapping keys.
    /// Never use initialization to recover an existing key's lost ledger.
    /// `identity` must be unique and recorded in trusted provisioning state.
    ///
    /// # Errors
    /// Rejects a nonempty or incompatible database and storage errors.
    pub fn create(path: &Path, identity: &[u8; 16]) -> Result<Self, LedgerError> {
        if identity == &[0; 16] {
            return Err(LedgerError::Policy);
        }
        let mut db = Connection::open(path)?;
        Self::configure(&db)?;
        let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let version: i64 = tx.pragma_query_value(None, "user_version", |r| r.get(0))?;
        let app_id: i64 = tx.pragma_query_value(None, "application_id", |r| r.get(0))?;
        let objects: i64 = tx.query_row(
            "SELECT count(*) FROM sqlite_master WHERE name NOT LIKE 'sqlite_%'",
            [],
            |r| r.get(0),
        )?;
        if version != 0 || app_id != 0 || objects != 0 {
            return Err(LedgerError::Policy);
        }
        tx.execute_batch(SCHEMA)?;
        tx.execute(
            "INSERT INTO ledger_metadata (singleton, identity) VALUES (1, ?1)",
            params![&identity[..]],
        )?;
        tx.pragma_update(None, "application_id", APPLICATION_ID)?;
        tx.pragma_update(None, "user_version", SCHEMA_VERSION)?;
        tx.commit()?;
        Ok(Self { db })
    }

    /// Reopen an existing ledger without silently creating a missing one.
    /// The expected identity must come from trusted provisioning state, not
    /// the file being opened. This check does not distinguish restored copies
    /// of the same ledger or establish freshness or authorization.
    ///
    /// # Errors
    /// Rejects a missing database, format/identity mismatch or storage error.
    pub fn open(path: &Path, expected_identity: &[u8; 16]) -> Result<Self, LedgerError> {
        if expected_identity == &[0; 16] {
            return Err(LedgerError::Policy);
        }
        let db = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_WRITE)?;
        Self::configure(&db)?;
        let version: i64 = db.pragma_query_value(None, "user_version", |r| r.get(0))?;
        let app_id: i64 = db.pragma_query_value(None, "application_id", |r| r.get(0))?;
        if version != SCHEMA_VERSION || app_id != APPLICATION_ID {
            return Err(LedgerError::Policy);
        }
        let identity: Option<Vec<u8>> = db
            .query_row(
                "SELECT identity FROM ledger_metadata WHERE singleton = 1",
                [],
                |r| r.get(0),
            )
            .optional()?;
        if identity.as_deref() != Some(&expected_identity[..]) {
            return Err(LedgerError::Policy);
        }
        Ok(Self { db })
    }

    /// Register a fresh, dedicated wrapping-key identity. Never reset a row.
    ///
    /// # Errors
    /// Rejects a duplicate ID, out-of-range budget or storage error.
    pub fn register(&self, id: &[u8; 16], budget: i64) -> Result<(), LedgerError> {
        if !(1..=MAX_INVOCATIONS).contains(&budget) {
            return Err(LedgerError::Policy);
        }
        self.db.execute(
            "INSERT INTO wrapping_keys(id, budget) VALUES (?1, ?2)",
            params![&id[..], budget],
        )?;
        Ok(())
    }

    /// Permanently stop new seals for this key; preserve reservations.
    /// Does not authorize or revoke decrypt access; that is external policy.
    ///
    /// # Errors
    /// Rejects missing or already retired identities and storage errors.
    pub fn retire(&self, id: &[u8; 16]) -> Result<(), LedgerError> {
        if self.db.execute(
            "UPDATE wrapping_keys SET retired = 1 WHERE id = ?1 AND retired = 0",
            params![&id[..]],
        )? != 1
        {
            return Err(LedgerError::Policy);
        }
        Ok(())
    }

    // Commit before any AES-GCM invocation. A later error burns this nonce.
    // A collision is an error, not a retry or a second use.
    fn reserve(&mut self, id: &[u8; 16], nonce: &[u8; 12]) -> Result<(), LedgerError> {
        let tx = self.db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        if tx.execute(
            "UPDATE wrapping_keys SET reserved = reserved + 1
             WHERE id = ?1 AND retired = 0 AND reserved < budget",
            params![&id[..]],
        )? != 1
        {
            return Err(LedgerError::Policy);
        }
        tx.execute(
            "INSERT INTO nonce_reservations(wrapping_id, nonce) VALUES (?1, ?2)",
            params![&id[..], &nonce[..]],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Reserve nonce, seal, then atomically publish a new current record.
    /// Generation 1 creates a recipient; later generations rewrap the same
    /// public key, with exactly one increment. Fresh recipient keys must use
    /// fresh recipient IDs. The caller authenticates all IDs and permissions.
    ///
    /// # Errors
    /// Rejects stale generation, changed recipient identity, retired/exhausted
    /// wrapping key, entropy failure and storage/cryptographic errors.
    pub fn seal_current(
        &mut self,
        key: &SeedKey,
        ctx: &RecordContext,
        wrapping_key: &[u8; 32],
        rng: &mut NativeRngBridge,
    ) -> Result<ProtectedSeed, LedgerError> {
        let next = generation(ctx)?;
        if key.algorithm() != ctx.algorithm {
            return Err(LedgerError::Policy);
        }
        let public = key.public_key();
        let mut nonce = [0_u8; 12];
        rng.try_fill_bytes(&mut nonce).map_err(|_| LedgerError::Entropy)?;
        self.reserve(&ctx.wrapping_key_id, &nonce)?;
        let record = seal_with_reserved_nonce(key, ctx, wrapping_key, nonce)
            .map_err(|_| LedgerError::InvalidRecord)?;

        let tx = self.db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let active: Option<i64> = tx.query_row(
            "SELECT retired FROM wrapping_keys WHERE id = ?1",
            params![&ctx.wrapping_key_id[..]],
            |r| r.get(0),
        ).optional()?;
        if active != Some(0) {
            return Err(LedgerError::Policy);
        }
        let prior: Option<i64> = tx.query_row(
            "SELECT generation FROM current_records WHERE tenant = ?1 AND recipient = ?2",
            params![&ctx.tenant_id[..], &ctx.recipient_id[..]],
            |r| r.get(0),
        ).optional()?;
        let changed = match prior {
            None if next == 1 => tx.execute(
                "INSERT INTO current_records
                 (tenant, recipient, wrapping_id, generation, suite, public, envelope)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                params![&ctx.tenant_id[..], &ctx.recipient_id[..], &ctx.wrapping_key_id[..],
                    next, suite_code(ctx.algorithm), &public, &record.as_bytes()[..]],
            )?,
            Some(previous) if previous.checked_add(1) == Some(next) => tx.execute(
                "UPDATE current_records SET wrapping_id = ?3, generation = ?4, envelope = ?7
                 WHERE tenant = ?1 AND recipient = ?2 AND suite = ?5 AND public = ?6
                 AND generation = ?8",
                params![&ctx.tenant_id[..], &ctx.recipient_id[..], &ctx.wrapping_key_id[..],
                    next, suite_code(ctx.algorithm), &public, &record.as_bytes()[..], previous],
            )?,
            _ => return Err(LedgerError::Policy),
        };
        if changed != 1 {
            return Err(LedgerError::Policy);
        }
        tx.commit()?;
        Ok(record)
    }

    /// Open only the exact current database record for independently trusted
    /// metadata. The caller must also enforce authorization and revocation.
    ///
    /// # Errors
    /// Rejects missing/stale records, authentication and storage errors.
    pub fn open_current(
        &self,
        expected: &RecordContext,
        expected_public: &[u8],
        wrapping_key: &[u8; 32],
    ) -> Result<SeedKey, LedgerError> {
        let envelope: Option<Vec<u8>> = self.db.query_row(
            "SELECT envelope FROM current_records
             WHERE tenant = ?1 AND recipient = ?2 AND wrapping_id = ?3
             AND generation = ?4 AND suite = ?5 AND public = ?6",
            params![&expected.tenant_id[..], &expected.recipient_id[..],
                &expected.wrapping_key_id[..], generation(expected)?,
                suite_code(expected.algorithm), expected_public],
            |r| r.get(0),
        ).optional()?;
        let bytes = envelope.ok_or(LedgerError::Policy)?
            .try_into().map_err(|_| LedgerError::InvalidRecord)?;
        open_seed(&ProtectedSeed::from_bytes(bytes), expected, expected_public, wrapping_key)
            .map_err(|_| LedgerError::InvalidRecord)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use zeroize::Zeroizing;

    const TEST_LEDGER_ID: [u8; 16] = [11; 16];

    // Actual filesystem database; unique test path from Native RNG.
    struct TestDb(std::path::PathBuf);
    impl TestDb {
        fn new(rng: &mut NativeRngBridge) -> Self {
            let mut suffix = [0_u8; 16];
            rng.try_fill_bytes(&mut suffix).unwrap();
            let path = std::env::temp_dir().join(format!("aunsorm-seed-ledger-{suffix:02x?}"));
            fs::create_dir(&path).unwrap();
            Self(path)
        }
        fn path(&self) -> std::path::PathBuf {
            self.0.join("ledger.sqlite")
        }
    }
    impl Drop for TestDb {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn reopen_requires_the_provisioned_ledger_identity() {
        let mut rng = NativeRngBridge::try_new().unwrap();
        let primary = TestDb::new(&mut rng);
        let other = TestDb::new(&mut rng);
        let other_id = [12; 16];

        assert!(matches!(
            SeedLedger::create(&primary.path(), &[0; 16]),
            Err(LedgerError::Policy)
        ));
        assert!(!primary.path().exists());
        drop(SeedLedger::create(&primary.path(), &TEST_LEDGER_ID).unwrap());
        drop(SeedLedger::create(&other.path(), &other_id).unwrap());

        assert!(SeedLedger::open(&primary.path(), &TEST_LEDGER_ID).is_ok());
        assert!(SeedLedger::open(&other.path(), &other_id).is_ok());
        assert!(matches!(
            SeedLedger::open(&other.path(), &TEST_LEDGER_ID),
            Err(LedgerError::Policy)
        ));
    }

    #[test]
    fn unsupported_ledger_version_is_not_reinitialized() {
        let mut rng = NativeRngBridge::try_new().unwrap();
        let legacy = TestDb::new(&mut rng);
        let path = legacy.path();
        let db = Connection::open(&path).unwrap();
        db.pragma_update(None, "user_version", 1).unwrap();
        drop(db);
        assert!(matches!(
            SeedLedger::open(&path, &TEST_LEDGER_ID),
            Err(LedgerError::Policy)
        ));
        assert!(matches!(
            SeedLedger::create(&path, &TEST_LEDGER_ID),
            Err(LedgerError::Policy)
        ));
        let db = Connection::open(&path).unwrap();
        let version: i64 = db
            .pragma_query_value(None, "user_version", |r| r.get(0))
            .unwrap();
        assert_eq!(version, 1);
    }

    #[test]
    fn durable_reservations_and_generation() {
        let mut rng = NativeRngBridge::try_new().unwrap();
        let temp = TestDb::new(&mut rng);
        let path = temp.path();
        assert!(SeedLedger::open(&path, &TEST_LEDGER_ID).is_err());
        let mut ledger = SeedLedger::create(&path, &TEST_LEDGER_ID).unwrap();
        let id = [3_u8; 16];
        ledger.register(&id, 4).unwrap();
        assert!(ledger.register(&id, 4).is_err());
        // Synthetic nonce fixture only: no AES invocation from this reservation.
        let reserved = [7_u8; 12];
        ledger.reserve(&id, &reserved).unwrap();
        drop(ledger);
        let mut ledger = SeedLedger::open(&path, &TEST_LEDGER_ID).unwrap();
        assert!(ledger.reserve(&id, &reserved).is_err());
        assert!(SeedLedger::create(&path, &TEST_LEDGER_ID).is_err());

        let mut wrap = Zeroizing::new([0_u8; 32]);
        rng.try_fill_bytes(&mut wrap[..]).unwrap();
        let key = SeedKey::generate(SeedAlgorithm::MlKem768, &mut rng).unwrap();
        let public = key.public_key();
        let ctx = RecordContext {
            tenant_id: [1; 16], recipient_id: [2; 16], wrapping_key_id: id,
            generation: 1, algorithm: SeedAlgorithm::MlKem768,
        };
        ledger.seal_current(&key, &ctx, &wrap, &mut rng).unwrap();
        // Failed CAS still consumes a reservation.
        assert!(ledger.seal_current(&key, &ctx, &wrap, &mut rng).is_err());
        let next = RecordContext { generation: 2, ..ctx };
        let mut second = SeedLedger::open(&path, &TEST_LEDGER_ID).unwrap();
        second.seal_current(&key, &next, &wrap, &mut rng).unwrap();
        assert!(ledger.open_current(&ctx, &public, &wrap).is_err());
        let restored = ledger.open_current(&next, &public, &wrap).unwrap();
        assert!(restored.export_seed()[..] == key.export_seed()[..]);
        let exhausted = RecordContext { generation: 3, ..ctx };
        assert!(ledger.seal_current(&key, &exhausted, &wrap, &mut rng).is_err());
        ledger.retire(&id).unwrap();
        assert!(second.register(&id, 4).is_err());

        // Rewrap existing recipient with a new dedicated identity and key.
        let new_id = [4_u8; 16];
        second.register(&new_id, 3).unwrap();
        let mut new_wrap = Zeroizing::new([0_u8; 32]);
        rng.try_fill_bytes(&mut new_wrap[..]).unwrap();
        let rotated = RecordContext { generation: 3, wrapping_key_id: new_id, ..ctx };
        second.seal_current(&key, &rotated, &new_wrap, &mut rng).unwrap();
        assert!(ledger.open_current(&next, &public, &wrap).is_err());
        let restored = ledger.open_current(&rotated, &public, &new_wrap).unwrap();
        assert!(restored.export_seed()[..] == key.export_seed()[..]);

        // A new recipient public key cannot replace an existing identity.
        let other = SeedKey::generate(SeedAlgorithm::MlKem768, &mut rng).unwrap();
        let fourth = RecordContext { generation: 4, ..rotated };
        assert!(second.seal_current(&other, &fourth, &new_wrap, &mut rng).is_err());
        assert!(ledger.open_current(&rotated, &public, &new_wrap).is_ok());
    }

    #[test]
    fn concurrent_reservation_has_one_winner() {
        let mut rng = NativeRngBridge::try_new().unwrap();
        let temp = TestDb::new(&mut rng);
        let path = temp.path();
        let ledger = SeedLedger::create(&path, &TEST_LEDGER_ID).unwrap();
        let id = [5_u8; 16];
        ledger.register(&id, 2).unwrap();
        let barrier = std::sync::Arc::new(std::sync::Barrier::new(2));
        let handles: Vec<_> = (0..2).map(|_| {
            let path = path.clone();
            let barrier = barrier.clone();
            std::thread::spawn(move || {
                let mut db = SeedLedger::open(&path, &TEST_LEDGER_ID).unwrap();
                barrier.wait();
                db.reserve(&id, &[8_u8; 12]).is_ok()
            })
        }).collect();
        let successes = handles.into_iter().map(|h| h.join().unwrap())
            .filter(|ok| *ok).count();
        assert_eq!(successes, 1);
        let mut reopened = SeedLedger::open(&path, &TEST_LEDGER_ID).unwrap();
        reopened.reserve(&id, &[9_u8; 12]).unwrap();
        assert!(reopened.reserve(&id, &[10_u8; 12]).is_err());
    }
}
