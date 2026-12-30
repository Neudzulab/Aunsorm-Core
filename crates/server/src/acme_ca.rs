//! ACME'nin imza anahtarı, verdiği sertifikaların kaydı ve iptal listesi.
//!
//! `AUNSORM_ACME_CA_DIR` verilirse anahtar, CA sertifikası ve kayıt o klasörde kalır;
//! yeniden başlatma aynı CA ile sürer ve iptaller unutulmaz. Verilmezse hepsi bellektedir.

use std::path::{Path, PathBuf};
use std::sync::Mutex;

use rcgen::{
    BasicConstraints, CertificateParams, CertificateRevocationListParams, DnType, IsCa, Issuer,
    KeyIdMethod, KeyPair, KeyUsagePurpose, PublicKeyData as _, RevocationReason, RevokedCertParams,
    SerialNumber, PKCS_ED25519,
};
use rusqlite::{params, Connection, OptionalExtension as _};
use sha2::{Digest, Sha256};
use time::{Duration, OffsetDateTime};
use x509_parser::prelude::{FromDer, X509Certificate};

use crate::error::ServerError;

const CA_DIR_ENV: &str = "AUNSORM_ACME_CA_DIR";
const KEY_FILE: &str = "ca.key.pem";
const CERTIFICATE_FILE: &str = "ca.cert.pem";
const REGISTRY_FILE: &str = "issued.sqlite";
const CA_LIFETIME: Duration = Duration::days(365 * 5);
/// İptal listesinin geçerliliği; her istekte yeniden imzalanır.
const CRL_LIFETIME: Duration = Duration::days(7);

/// CA klasörünü ortamdan okur; boş değer verilmemiş sayılır.
pub fn directory_from_env() -> Option<PathBuf> {
    std::env::var_os(CA_DIR_ENV)
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
}

pub struct AcmeCa {
    issuer: Issuer<'static, KeyPair>,
    certificate_pem: String,
    not_after: OffsetDateTime,
    registry: Mutex<Connection>,
}

/// Verilmiş bir sertifikanın kaydı.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IssuedRecord {
    pub account_thumbprint: String,
    pub revoked: bool,
}

fn configuration(message: impl std::fmt::Display) -> ServerError {
    ServerError::Configuration(format!("ACME CA: {message}"))
}

impl AcmeCa {
    /// Klasördeki CA'yı açar, yoksa oluşturur. Klasör verilmezse geçici bir CA üretir.
    pub fn open(directory: Option<&Path>, host: &str) -> Result<Self, ServerError> {
        let Some(directory) = directory else {
            let (key, certificate_pem) = generate(host)?;
            return Self::assemble(key, certificate_pem, Connection::open_in_memory()?);
        };
        create_private_directory(directory)?;
        let (key_path, certificate_path) =
            (directory.join(KEY_FILE), directory.join(CERTIFICATE_FILE));
        match (key_path.try_exists()?, certificate_path.try_exists()?) {
            (false, false) => {
                let (key, certificate_pem) = generate(host)?;
                write_new(&key_path, key.serialize_pem().as_bytes(), 0o600)?;
                write_new(&certificate_path, certificate_pem.as_bytes(), 0o644)?;
                tracing::info!(directory = %directory.display(), "ACME CA oluşturuldu");
            }
            (true, true) => {}
            // Yarım kalan ya da elle silinen bir CA'nın yerine sessizce yenisi konmaz.
            _ => {
                return Err(configuration(format!(
                    "{KEY_FILE} ve {CERTIFICATE_FILE} birlikte bulunmalı ({})",
                    directory.display()
                )))
            }
        }
        ensure_owner_only(&key_path)?;
        let key = KeyPair::from_pem(&std::fs::read_to_string(&key_path)?)
            .map_err(|error| configuration(format!("anahtar okunamadı: {error}")))?;
        let certificate_pem = std::fs::read_to_string(&certificate_path)?;
        let registry = Connection::open(directory.join(REGISTRY_FILE))?;
        registry.pragma_update(None, "journal_mode", "WAL")?;
        registry.busy_timeout(std::time::Duration::from_secs(5))?;
        Self::assemble(key, certificate_pem, registry)
    }

    fn assemble(
        key: KeyPair,
        certificate_pem: String,
        registry: Connection,
    ) -> Result<Self, ServerError> {
        let block = pem::parse(&certificate_pem)
            .map_err(|error| configuration(format!("sertifika okunamadı: {error}")))?;
        let (_, certificate) = X509Certificate::from_der(block.contents())
            .map_err(|error| configuration(format!("sertifika okunamadı: {error}")))?;
        if certificate.public_key().raw != key.subject_public_key_info() {
            return Err(configuration("anahtar sertifikaya ait değil"));
        }
        if !certificate.is_ca() {
            return Err(configuration("sertifika bir CA sertifikası değil"));
        }
        let not_after = certificate.validity().not_after.to_datetime();
        if not_after <= OffsetDateTime::now_utc() {
            return Err(configuration("CA sertifikasının süresi dolmuş"));
        }
        registry.execute_batch(
            "CREATE TABLE IF NOT EXISTS issued (
                 der_sha256 BLOB PRIMARY KEY,
                 serial BLOB NOT NULL,
                 account_thumbprint TEXT NOT NULL,
                 not_after INTEGER NOT NULL,
                 revoked_at INTEGER,
                 reason INTEGER
             ) STRICT;
             CREATE INDEX IF NOT EXISTS issued_revoked ON issued (revoked_at, not_after);",
        )?;
        let issuer = Issuer::from_ca_cert_pem(&certificate_pem, key)
            .map_err(|error| configuration(format!("sertifika kullanılamıyor: {error}")))?;
        Ok(Self {
            issuer,
            certificate_pem,
            not_after,
            registry: Mutex::new(registry),
        })
    }

    pub const fn issuer(&self) -> &Issuer<'static, KeyPair> {
        &self.issuer
    }

    pub fn certificate_pem(&self) -> &str {
        &self.certificate_pem
    }

    pub const fn not_after(&self) -> OffsetDateTime {
        self.not_after
    }

    fn registry(&self) -> std::sync::MutexGuard<'_, Connection> {
        self.registry
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    pub fn record_issued(
        &self,
        der: &[u8],
        serial: &SerialNumber,
        account_thumbprint: &str,
        not_after: OffsetDateTime,
    ) -> Result<(), ServerError> {
        self.registry().execute(
            "INSERT INTO issued (der_sha256, serial, account_thumbprint, not_after)
             VALUES (?1, ?2, ?3, ?4)",
            params![
                fingerprint(der),
                serial.to_bytes(),
                account_thumbprint,
                not_after.unix_timestamp()
            ],
        )?;
        Ok(())
    }

    pub fn find(&self, der: &[u8]) -> Result<Option<IssuedRecord>, ServerError> {
        Ok(self
            .registry()
            .query_row(
                "SELECT account_thumbprint, revoked_at IS NOT NULL FROM issued
                 WHERE der_sha256 = ?1",
                params![fingerprint(der)],
                |row| {
                    Ok(IssuedRecord {
                        account_thumbprint: row.get(0)?,
                        revoked: row.get(1)?,
                    })
                },
            )
            .optional()?)
    }

    /// Sertifikayı iptal eder; daha önce iptal edilmişse `false` döner.
    pub fn revoke(
        &self,
        der: &[u8],
        at: OffsetDateTime,
        reason: Option<u8>,
    ) -> Result<bool, ServerError> {
        let changed = self.registry().execute(
            "UPDATE issued SET revoked_at = ?2, reason = ?3
             WHERE der_sha256 = ?1 AND revoked_at IS NULL",
            params![fingerprint(der), at.unix_timestamp(), reason],
        )?;
        Ok(changed == 1)
    }

    /// Süresi dolmamış iptallerin imzalı listesi (RFC 5280 §5), DER.
    pub fn revocation_list(&self, now: OffsetDateTime) -> Result<Vec<u8>, ServerError> {
        let revoked_certs = {
            let registry = self.registry();
            let mut statement = registry.prepare(
                "SELECT serial, revoked_at, reason FROM issued
                 WHERE revoked_at IS NOT NULL AND not_after > ?1 ORDER BY revoked_at",
            )?;
            let rows = statement.query_map(params![now.unix_timestamp()], |row| {
                Ok((
                    row.get::<_, Vec<u8>>(0)?,
                    row.get::<_, i64>(1)?,
                    row.get::<_, Option<u8>>(2)?,
                ))
            })?;
            rows.map(|row| {
                let (serial, revoked_at, reason) = row?;
                Ok(RevokedCertParams {
                    serial_number: SerialNumber::from(serial),
                    revocation_time: OffsetDateTime::from_unix_timestamp(revoked_at)
                        .map_err(|error| configuration(format!("iptal zamanı: {error}")))?,
                    reason_code: reason.and_then(reason_code),
                    invalidity_date: None,
                })
            })
            .collect::<Result<Vec<_>, ServerError>>()?
        };
        // Milisaniye olarak zaman; her yeni listede artar.
        let number = u64::try_from(now.unix_timestamp_nanos() / 1_000_000).unwrap_or_default();
        let list = CertificateRevocationListParams {
            this_update: now,
            next_update: now + CRL_LIFETIME,
            crl_number: SerialNumber::from(number),
            issuing_distribution_point: None,
            revoked_certs,
            key_identifier_method: KeyIdMethod::Sha256,
        };
        let signed = list
            .signed_by(&self.issuer)
            .map_err(|error| configuration(format!("iptal listesi imzalanamadı: {error}")))?;
        Ok(signed.der().to_vec())
    }
}

fn fingerprint(der: &[u8]) -> Vec<u8> {
    Sha256::digest(der).to_vec()
}

const fn reason_code(reason: u8) -> Option<RevocationReason> {
    match reason {
        1 => Some(RevocationReason::KeyCompromise),
        2 => Some(RevocationReason::CaCompromise),
        3 => Some(RevocationReason::AffiliationChanged),
        4 => Some(RevocationReason::Superseded),
        5 => Some(RevocationReason::CessationOfOperation),
        6 => Some(RevocationReason::CertificateHold),
        9 => Some(RevocationReason::PrivilegeWithdrawn),
        10 => Some(RevocationReason::AaCompromise),
        _ => None,
    }
}

fn generate(host: &str) -> Result<(KeyPair, String), ServerError> {
    let mut params = CertificateParams::new(Vec::<String>::new())
        .map_err(|error| configuration(format!("parametreler oluşturulamadı: {error}")))?;
    params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let now = OffsetDateTime::now_utc();
    params.not_before = now - Duration::days(1);
    params.not_after = now + CA_LIFETIME;
    params.serial_number = Some(crate::acme::random_serial_number());
    params
        .distinguished_name
        .push(DnType::OrganizationName, "Aunsorm Security Platform");
    params.distinguished_name.push(
        DnType::CommonName,
        format!("Aunsorm ACME Issuing CA ({host})"),
    );
    let key = KeyPair::generate_for(&PKCS_ED25519)
        .map_err(|error| configuration(format!("anahtar üretilemedi: {error}")))?;
    let certificate = params
        .self_signed(&key)
        .map_err(|error| configuration(format!("sertifika oluşturulamadı: {error}")))?;
    Ok((key, certificate.pem()))
}

#[cfg(unix)]
fn create_private_directory(path: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::DirBuilderExt as _;
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(path)
}

#[cfg(not(unix))]
fn create_private_directory(path: &Path) -> std::io::Result<()> {
    std::fs::create_dir_all(path)
}

/// Var olan bir dosyanın üstüne yazmaz.
fn write_new(path: &Path, contents: &[u8], mode: u32) -> std::io::Result<()> {
    use std::io::Write as _;
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, mode);
    #[cfg(not(unix))]
    let _ = mode;
    let mut file = options.open(path)?;
    file.write_all(contents)?;
    file.sync_all()
}

#[cfg(unix)]
fn ensure_owner_only(path: &Path) -> Result<(), ServerError> {
    use std::os::unix::fs::PermissionsExt as _;
    let mode = std::fs::metadata(path)?.permissions().mode();
    if mode & 0o077 != 0 {
        return Err(configuration(format!(
            "{} yalnız sahibine açık olmalı (chmod 600)",
            path.display()
        )));
    }
    Ok(())
}

#[cfg(not(unix))]
#[allow(clippy::unnecessary_wraps)]
fn ensure_owner_only(_path: &Path) -> Result<(), ServerError> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use x509_parser::revocation_list::CertificateRevocationList;

    fn serials(ca: &AcmeCa) -> Vec<Vec<u8>> {
        let der = ca.revocation_list(OffsetDateTime::now_utc()).expect("crl");
        let (_, list) = CertificateRevocationList::from_der(&der).expect("parse");
        let block = pem::parse(ca.certificate_pem()).expect("pem");
        let (_, issuer) = X509Certificate::from_der(block.contents()).expect("ca");
        list.verify_signature(issuer.public_key())
            .expect("signature");
        list.iter_revoked_certificates()
            .map(|entry| entry.raw_serial().to_vec())
            .collect()
    }

    #[test]
    fn a_restart_keeps_the_ca_and_its_revocations() {
        let folder = tempfile::tempdir().expect("folder");
        let directory = folder.path().join("ca");
        let later = OffsetDateTime::now_utc() + Duration::days(30);
        let pem = {
            let ca = AcmeCa::open(Some(&directory), "ca.test").expect("create");
            for (der, serial) in [(b"one", 7_u64), (b"two", 8), (b"old", 9)] {
                let end = if der == b"old" {
                    OffsetDateTime::now_utc() - Duration::days(1)
                } else {
                    later
                };
                ca.record_issued(der, &SerialNumber::from(serial), "thumb", end)
                    .expect("record");
            }
            assert!(serials(&ca).is_empty());
            for der in [b"one", b"old"] {
                assert!(ca
                    .revoke(der, OffsetDateTime::now_utc(), Some(1))
                    .expect("revoke"));
            }
            ca.certificate_pem().to_owned()
        };
        let ca = AcmeCa::open(Some(&directory), "ca.test").expect("reopen");
        assert_eq!(ca.certificate_pem(), pem);
        // Süresi dolan sertifika listeden düşer.
        assert_eq!(serials(&ca), vec![vec![7]]);
        assert!(!ca
            .revoke(b"one", OffsetDateTime::now_utc(), None)
            .expect("again"));
        assert_eq!(
            ca.find(b"two").expect("find"),
            Some(IssuedRecord {
                account_thumbprint: "thumb".to_owned(),
                revoked: false
            })
        );
        assert_eq!(ca.find(b"none").expect("find"), None);
    }

    #[test]
    fn a_damaged_directory_is_not_replaced_by_a_new_ca() {
        let folder = tempfile::tempdir().expect("folder");
        let directory = folder.path().join("ca");
        drop(AcmeCa::open(Some(&directory), "ca.test").expect("create"));
        let (key, certificate) = (directory.join(KEY_FILE), directory.join(CERTIFICATE_FILE));

        let other = folder.path().join("other");
        drop(AcmeCa::open(Some(&other), "ca.test").expect("create"));
        let original = std::fs::read(&certificate).expect("read");
        std::fs::copy(other.join(CERTIFICATE_FILE), &certificate).expect("copy");
        assert!(AcmeCa::open(Some(&directory), "ca.test").is_err());
        std::fs::write(&certificate, original).expect("restore");
        assert!(AcmeCa::open(Some(&directory), "ca.test").is_ok());

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = |bits| std::fs::Permissions::from_mode(bits);
            assert_eq!(
                std::fs::metadata(&key).expect("key").permissions().mode() & 0o777,
                0o600
            );
            std::fs::set_permissions(&key, mode(0o640)).expect("chmod");
            assert!(AcmeCa::open(Some(&directory), "ca.test").is_err());
            std::fs::set_permissions(&key, mode(0o600)).expect("chmod");
        }
        std::fs::remove_file(&key).expect("remove");
        assert!(AcmeCa::open(Some(&directory), "ca.test").is_err());
        assert!(!key.exists());
    }
}
