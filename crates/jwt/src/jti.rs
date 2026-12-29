use std::collections::HashMap;
#[cfg(feature = "sqlite")]
use std::convert::TryFrom;
#[cfg(feature = "sqlite")]
use std::path::Path;
use std::sync::Mutex;
use std::time::SystemTime;
#[cfg(feature = "sqlite")]
use std::time::UNIX_EPOCH;

use crate::error::{JwtError, Result};

/// JTI store arayüzü.
pub trait JtiStore: Send + Sync {
    /// `jti` değerini ekler, daha önce varsa `false` döner.
    ///
    /// # Errors
    ///
    /// Kilit zehirlenirse veya süre hesaplaması başarısız olursa `JwtError` döner.
    fn check_and_insert(&self, jti: &str, expires_at: Option<SystemTime>) -> Result<bool>;
    /// Süresi dolan kayıtları temizler ve silinen kayıt sayısını döner.
    ///
    /// # Errors
    ///
    /// Kilit zehirlenirse veya süre hesaplaması başarısız olursa `JwtError` döner.
    fn purge_expired(&self, now: SystemTime) -> Result<usize>;
}

/// Entries below this count are never swept on insert.
const MIN_SWEEP_LEN: usize = 1024;

#[derive(Debug, Default)]
struct InMemoryJtiState {
    entries: HashMap<String, Option<SystemTime>>,
    /// Number of entries that survived the previous sweep.
    retained: usize,
}

impl InMemoryJtiState {
    fn sweep(&mut self, now: SystemTime) -> usize {
        let before = self.entries.len();
        self.entries
            .retain(|_, expires| expires.is_none_or(|exp| exp > now));
        self.retained = self.entries.len();
        before - self.retained
    }
}

/// Bellek içi JTI store.
///
/// Expired identifiers are dropped in amortized constant time: a full sweep
/// runs only after the table has doubled since the previous one, so a single
/// verification never scans every live identifier while holding the lock.
#[derive(Debug, Default)]
pub struct InMemoryJtiStore {
    inner: Mutex<InMemoryJtiState>,
}

impl JtiStore for InMemoryJtiStore {
    fn check_and_insert(&self, jti: &str, expires_at: Option<SystemTime>) -> Result<bool> {
        let now = SystemTime::now();
        {
            let mut guard = self
                .inner
                .lock()
                .map_err(|_| JwtError::JtiStore("lock poisoned"))?;
            // An unexpired record is a replay; an expired one may be reused.
            if guard
                .entries
                .get(jti)
                .is_some_and(|expires| expires.is_none_or(|exp| exp > now))
            {
                return Ok(false);
            }
            guard.entries.insert(jti.to_owned(), expires_at);
            if guard.entries.len() >= MIN_SWEEP_LEN.max(guard.retained.saturating_mul(2)) {
                guard.sweep(now);
            }
        }
        Ok(true)
    }

    fn purge_expired(&self, now: SystemTime) -> Result<usize> {
        let removed = self
            .inner
            .lock()
            .map_err(|_| JwtError::JtiStore("lock poisoned"))?
            .sweep(now);
        Ok(removed)
    }
}

/// `SQLite` tabanlı JTI store.
#[cfg(feature = "sqlite")]
pub struct SqliteJtiStore {
    conn: Mutex<rusqlite::Connection>,
}

#[cfg(feature = "sqlite")]
impl SqliteJtiStore {
    /// Yeni bir `SQLite` store oluşturur.
    ///
    /// # Errors
    ///
    /// Veritabanı bağlantısı açılamazsa veya şema oluşturulamazsa `JwtError` döner.
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        use rusqlite::{Connection, OpenFlags};

        let path_buf = path.as_ref().to_path_buf();
        if let Some(parent) = path_buf.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }

        let conn = Connection::open_with_flags(
            &path_buf,
            OpenFlags::SQLITE_OPEN_CREATE
                | OpenFlags::SQLITE_OPEN_READ_WRITE
                | OpenFlags::SQLITE_OPEN_FULL_MUTEX,
        )?;
        conn.pragma_update(None, "journal_mode", "WAL")?;
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS jti (
                jti TEXT PRIMARY KEY,
                expires_at INTEGER
            );
            CREATE INDEX IF NOT EXISTS idx_jti_expires ON jti(expires_at);",
        )?;

        Ok(Self {
            conn: Mutex::new(conn),
        })
    }

    fn delete_expired(conn: &rusqlite::Connection, now: i64) -> Result<usize> {
        Ok(conn.execute(
            "DELETE FROM jti WHERE expires_at IS NOT NULL AND expires_at <= ?1",
            [now],
        )?)
    }
}

#[cfg(feature = "sqlite")]
impl JtiStore for SqliteJtiStore {
    fn check_and_insert(&self, jti: &str, expires_at: Option<SystemTime>) -> Result<bool> {
        use rusqlite::params;

        let inserted = {
            let conn = self
                .conn
                .lock()
                .map_err(|_| JwtError::JtiStore("lock poisoned"))?;
            let now = unix_seconds(SystemTime::now())?;
            let _ = Self::delete_expired(&conn, now)?;
            let expiry = expires_at.map(unix_seconds).transpose()?;
            conn.execute(
                "INSERT OR IGNORE INTO jti(jti, expires_at) VALUES (?1, ?2)",
                params![jti, expiry],
            )?
        };
        Ok(inserted > 0)
    }

    fn purge_expired(&self, now: SystemTime) -> Result<usize> {
        let removed = {
            let conn = self
                .conn
                .lock()
                .map_err(|_| JwtError::JtiStore("lock poisoned"))?;
            let now = unix_seconds(now)?;
            Self::delete_expired(&conn, now)?
        };
        Ok(removed)
    }
}

#[cfg(feature = "sqlite")]
fn unix_seconds(time: SystemTime) -> Result<i64> {
    time.duration_since(UNIX_EPOCH)
        .map_err(|_| JwtError::TimeConversion)
        .and_then(|dur| i64::try_from(dur.as_secs()).map_err(|_| JwtError::TimeConversion))
}
