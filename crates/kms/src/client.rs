use std::collections::BTreeMap;
use std::convert::TryFrom;
use std::io;
use std::sync::{Mutex, MutexGuard};

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use ed25519_dalek::{Signature, VerifyingKey};
use sha2::{Digest as _, Sha256};
use time::OffsetDateTime;

use crate::approval::{ApprovalBundle, ApprovalPolicy, ApprovalPolicyConfig, ApprovalSignerConfig};
#[cfg(feature = "kms-azure")]
use crate::azure::AzureBackend;
use crate::checkpoint::LocalRestoreCheckpoint;
use crate::config::{BackendKind, BackendLocator, KeyDescriptor, KmsConfig};
use crate::error::{KmsError, Result};
#[cfg(feature = "kms-gcp")]
use crate::gcp::GcpBackend;
use crate::local::LocalBackend;
#[cfg(feature = "kms-pkcs11")]
use crate::pkcs11::Pkcs11Backend;
use crate::RotationEvent;

#[derive(Clone, Copy)]
struct LocalRestoreScope {
    target: [u8; 16],
    expected_backup_sha256: Option<[u8; 32]>,
    checkpoint: Option<CheckpointBinding>,
}

#[derive(Clone, Copy)]
struct CheckpointBinding {
    authority_identity: [u8; 32],
    verified_at: i64,
    expires_at: i64,
}

/// KMS backend'leri üzerinde ortak operasyonları gerçekleştiren istemci.
pub struct KmsClient {
    strict: bool,
    allow_fallback: bool,
    restore_scope: Option<LocalRestoreScope>,
    local: Option<Mutex<LocalBackend>>,
    #[cfg(feature = "kms-gcp")]
    gcp: Option<GcpBackend>,
    #[cfg(feature = "kms-azure")]
    azure: Option<AzureBackend>,
    #[cfg(feature = "kms-pkcs11")]
    pkcs11: Option<Pkcs11Backend>,
}

/// Operation label for signatures on a scoped local restore.
pub const BOUND_LOCAL_RESTORE_OPERATION: &str = "kms.restore.local-store.v2";

/// Bytes signed by each approver for a scoped local restore. The target ID
/// must come from trusted deployment configuration and identify one local
/// store. The expiry is a signed Unix timestamp in seconds.
#[must_use]
pub fn bound_local_restore_message(
    target: &[u8; 16],
    encrypted_backup: &[u8],
    expires_at: i64,
) -> Vec<u8> {
    let backup_sha256 = Sha256::digest(encrypted_backup).into();
    bound_local_restore_message_for_digest(target, &backup_sha256, expires_at)
}

fn bound_local_restore_message_for_digest(
    target: &[u8; 16],
    backup_sha256: &[u8; 32],
    expires_at: i64,
) -> Vec<u8> {
    let mut message = b"Aunsorm/KMS/local-restore-approval/v2\0".to_vec();
    message.extend_from_slice(target);
    message.extend_from_slice(&expires_at.to_be_bytes());
    message.extend_from_slice(backup_sha256);
    message
}

/// Operation label for signatures on a customer-held local backup.
pub const BOUND_LOCAL_BACKUP_OPERATION: &str = "kms.backup.local-store.v2";

/// Build the message for a specific encrypted store, customer backup key and
/// Unix expiry. Approvers must verify the source and the customer's key
/// commitment independently before signing these bytes.
#[must_use]
pub fn bound_local_backup_message(
    encrypted_store: &[u8],
    customer_key: &[u8; 32],
    expires_at: i64,
) -> Vec<u8> {
    let mut message = b"Aunsorm/KMS/local-backup-approval/v2\0".to_vec();
    message.extend_from_slice(&expires_at.to_be_bytes());
    message.extend_from_slice(&Sha256::digest(encrypted_store));
    message.extend_from_slice(&Sha256::digest(customer_key));
    message
}

const ROTATE_OPERATION: &str = "kms.rotate-ed25519";
const BACKUP_OPERATION: &str = "kms.backup.local-store";
const RESTORE_OPERATION: &str = "kms.restore.local-store";

impl KmsClient {
    /// Yapılandırmadan yeni istemci oluşturur.
    ///
    /// # Errors
    ///
    /// Yerel store okunamazsa veya yapılandırma geçersizse `KmsError` döner.
    pub fn from_config(mut config: KmsConfig) -> Result<Self> {
        let local = match config.local_store.take() {
            Some(store) => Some(Mutex::new(LocalBackend::from_config(&store)?)),
            None => None,
        };
        #[cfg(feature = "kms-gcp")]
        let gcp = match config.gcp.take() {
            Some(cfg) => Some(GcpBackend::new(cfg, config.strict)?),
            None => None,
        };
        #[cfg(feature = "kms-azure")]
        let azure = match config.azure.take() {
            Some(cfg) => Some(AzureBackend::new(cfg, config.strict)?),
            None => None,
        };
        #[cfg(feature = "kms-pkcs11")]
        let pkcs11 = match config.pkcs11.take() {
            Some(cfg) => Some(Pkcs11Backend::new(cfg, config.strict)?),
            None => None,
        };
        Ok(Self {
            strict: config.strict,
            allow_fallback: config.allow_fallback,
            restore_scope: None,
            local,
            #[cfg(feature = "kms-gcp")]
            gcp,
            #[cfg(feature = "kms-azure")]
            azure,
            #[cfg(feature = "kms-pkcs11")]
            pkcs11,
        })
    }

    /// Create a client bound to a distinct, independently provisioned
    /// local restore target. Never derive this identifier from a request
    /// or from the backup.
    ///
    /// # Errors
    /// Rejects a zero target ID, missing local store or invalid configuration.
    pub fn from_config_for_bound_restore(config: KmsConfig, target: [u8; 16]) -> Result<Self> {
        if target == [0; 16] || config.local_store.is_none() {
            return Err(KmsError::Approval(
                "bound local restore target is not configured".into(),
            ));
        }
        let mut client = Self::from_config(config)?;
        client.restore_scope = Some(LocalRestoreScope {
            target,
            expected_backup_sha256: None,
            checkpoint: None,
        });
        Ok(client)
    }

    /// Require both bound multi-party approval and an exact backup digest
    /// chosen by an independent, trusted recovery process. The expected
    /// SHA-256 must be provisioned outside the backup, restore request, and
    /// approval bundle. Never compute it from the candidate at restore time.
    ///
    /// The client does not discover the newest backup, update the pin, or
    /// persist replay state. A stale pin remains stale; the operator must
    /// maintain its freshness independently.
    ///
    /// # Errors
    /// Rejects an all-zero digest, missing local store, zero target ID or
    /// invalid backend configuration.
    pub fn from_config_for_pinned_local_restore(
        config: KmsConfig,
        target: [u8; 16],
        expected_backup_sha256: [u8; 32],
    ) -> Result<Self> {
        if expected_backup_sha256 == [0; 32] {
            return Err(KmsError::Approval(
                "independent local restore backup digest is not configured".into(),
            ));
        }
        let mut client = Self::from_config_for_bound_restore(config, target)?;
        client.restore_scope = Some(LocalRestoreScope {
            target,
            expected_backup_sha256: Some(expected_backup_sha256),
            checkpoint: None,
        });
        Ok(client)
    }

    /// Require an independently signed recovery checkpoint in addition to the
    /// current store's bound approval policy. Obtain the expected generation,
    /// recovery target and authority key from trusted state outside the
    /// restore bundle. Do not derive them from the checkpoint being checked.
    ///
    /// This client does not maintain that external state or consume checkpoints.
    /// An old trusted generation can still authorize an old backup; callers
    /// must obtain the current generation independently for each recovery.
    pub fn from_config_for_checkpointed_local_restore(
        config: KmsConfig,
        target: [u8; 16],
        expected_generation: u64,
        authority: &VerifyingKey,
        checkpoint: &LocalRestoreCheckpoint,
        signature: &Signature,
    ) -> Result<Self> {
        let verified_at = OffsetDateTime::now_utc().unix_timestamp();
        checkpoint.verify(
            target,
            expected_generation,
            authority,
            signature,
            verified_at,
        )?;
        let mut client =
            Self::from_config_for_pinned_local_restore(config, target, checkpoint.backup_sha256)?;
        client.restore_scope = Some(LocalRestoreScope {
            target,
            expected_backup_sha256: Some(checkpoint.backup_sha256),
            checkpoint: Some(CheckpointBinding {
                authority_identity: authority.to_montgomery().to_bytes(),
                verified_at,
                expires_at: checkpoint.expires_at,
            }),
        });
        Ok(client)
    }

    /// Ed25519 imzası üretir.
    ///
    /// # Errors
    ///
    /// İstenen backend yapılandırılmamışsa veya imzalama işlemi başarısız olursa
    /// `KmsError` döner.
    pub fn sign_ed25519(&self, descriptor: &KeyDescriptor, message: &[u8]) -> Result<Vec<u8>> {
        self.execute_with_fallback(descriptor, |locator| match locator.kind() {
            BackendKind::Local => {
                let mut backend = self.require_local()?;
                backend.sign_ed25519(locator.key_id(), message)
            }
            #[cfg(feature = "kms-gcp")]
            BackendKind::Gcp => {
                let backend = self.require_gcp()?;
                backend.sign_ed25519(locator.key_id(), message)
            }
            #[cfg(not(feature = "kms-gcp"))]
            BackendKind::Gcp => Err(KmsError::BackendNotConfigured {
                backend: locator.kind(),
            }),
            #[cfg(feature = "kms-azure")]
            BackendKind::Azure => {
                let backend = self.require_azure()?;
                backend.sign_ed25519(locator.key_id(), message)
            }
            #[cfg(not(feature = "kms-azure"))]
            BackendKind::Azure => Err(KmsError::BackendNotConfigured {
                backend: locator.kind(),
            }),
            #[cfg(feature = "kms-pkcs11")]
            BackendKind::Pkcs11 => {
                let backend = self.require_pkcs11()?;
                backend.sign_ed25519(locator.key_id(), message)
            }
            #[cfg(not(feature = "kms-pkcs11"))]
            BackendKind::Pkcs11 => Err(KmsError::BackendNotConfigured {
                backend: locator.kind(),
            }),
        })
    }

    /// Ed25519 public anahtarını döndürür.
    ///
    /// # Errors
    ///
    /// Backend yapılandırılmamışsa veya anahtar bulunamazsa `KmsError`
    /// döner.
    pub fn public_ed25519(&self, descriptor: &KeyDescriptor) -> Result<Vec<u8>> {
        self.execute_with_fallback(descriptor, |locator| match locator.kind() {
            BackendKind::Local => {
                let backend = self.require_local()?;
                Ok(backend
                    .public_ed25519(locator.key_id())?
                    .to_bytes()
                    .to_vec())
            }
            #[cfg(feature = "kms-gcp")]
            BackendKind::Gcp => {
                let backend = self.require_gcp()?;
                backend.public_ed25519(locator.key_id())
            }
            #[cfg(not(feature = "kms-gcp"))]
            BackendKind::Gcp => Err(KmsError::BackendNotConfigured {
                backend: locator.kind(),
            }),
            #[cfg(feature = "kms-azure")]
            BackendKind::Azure => {
                let backend = self.require_azure()?;
                backend.public_ed25519(locator.key_id())
            }
            #[cfg(not(feature = "kms-azure"))]
            BackendKind::Azure => Err(KmsError::BackendNotConfigured {
                backend: locator.kind(),
            }),
            #[cfg(feature = "kms-pkcs11")]
            BackendKind::Pkcs11 => {
                let backend = self.require_pkcs11()?;
                backend.public_ed25519(locator.key_id())
            }
            #[cfg(not(feature = "kms-pkcs11"))]
            BackendKind::Pkcs11 => Err(KmsError::BackendNotConfigured {
                backend: locator.kind(),
            }),
        })
    }

    /// Anahtar kimliği için `kid` değerini döndürür.
    ///
    /// # Errors
    ///
    /// Backend yapılandırılmamışsa veya anahtar mevcut değilse `KmsError`
    /// döner.
    pub fn key_kid(&self, descriptor: &KeyDescriptor) -> Result<String> {
        self.execute_with_fallback(descriptor, |locator| match locator.kind() {
            BackendKind::Local => {
                let backend = self.require_local()?;
                backend.kid(locator.key_id())
            }
            #[cfg(feature = "kms-gcp")]
            BackendKind::Gcp => {
                let backend = self.require_gcp()?;
                backend.key_kid(locator.key_id())
            }
            #[cfg(not(feature = "kms-gcp"))]
            BackendKind::Gcp => Err(KmsError::BackendNotConfigured {
                backend: locator.kind(),
            }),
            #[cfg(feature = "kms-azure")]
            BackendKind::Azure => {
                let backend = self.require_azure()?;
                backend.key_kid(locator.key_id())
            }
            #[cfg(not(feature = "kms-azure"))]
            BackendKind::Azure => Err(KmsError::BackendNotConfigured {
                backend: locator.kind(),
            }),
            #[cfg(feature = "kms-pkcs11")]
            BackendKind::Pkcs11 => {
                let backend = self.require_pkcs11()?;
                backend.key_kid(locator.key_id())
            }
            #[cfg(not(feature = "kms-pkcs11"))]
            BackendKind::Pkcs11 => Err(KmsError::BackendNotConfigured {
                backend: locator.kind(),
            }),
        })
    }

    /// Mevcut ve grace dönemindeki tüm Ed25519 public anahtarlarını döndürür.
    pub fn public_ed25519_versions(
        &self,
        descriptor: &KeyDescriptor,
    ) -> Result<Vec<(String, Vec<u8>)>> {
        self.execute_with_fallback(descriptor, |locator| match locator.kind() {
            BackendKind::Local => {
                let backend = self.require_local()?;
                backend.public_ed25519_versions(locator.key_id())
            }
            #[cfg(feature = "kms-gcp")]
            BackendKind::Gcp => Err(KmsError::Unsupported {
                backend: locator.kind(),
            }),
            #[cfg(not(feature = "kms-gcp"))]
            BackendKind::Gcp => Err(KmsError::BackendNotConfigured {
                backend: locator.kind(),
            }),
            #[cfg(feature = "kms-azure")]
            BackendKind::Azure => Err(KmsError::Unsupported {
                backend: locator.kind(),
            }),
            #[cfg(not(feature = "kms-azure"))]
            BackendKind::Azure => Err(KmsError::BackendNotConfigured {
                backend: locator.kind(),
            }),
            #[cfg(feature = "kms-pkcs11")]
            BackendKind::Pkcs11 => {
                let backend = self.require_pkcs11()?;
                backend.public_ed25519_versions(locator.key_id())
            }
            #[cfg(not(feature = "kms-pkcs11"))]
            BackendKind::Pkcs11 => Err(KmsError::BackendNotConfigured {
                backend: locator.kind(),
            }),
        })
    }

    /// Ed25519 anahtarını onay bundle'ı ile döndürür.
    pub fn rotate_ed25519_with_approvals(
        &self,
        locator: &BackendLocator,
        approvals: &ApprovalBundle,
    ) -> Result<RotationEvent> {
        match locator.kind() {
            BackendKind::Local => {
                let mut backend = self.require_local()?;
                let policy = backend.approvals(locator.key_id())?.cloned();
                self.ensure_approvals(approvals, ROTATE_OPERATION, locator.key_id(), policy)?;
                backend.rotate_ed25519(locator.key_id())
            }
            #[cfg(feature = "kms-pkcs11")]
            BackendKind::Pkcs11 => {
                let backend = self.require_pkcs11()?;
                let policy = backend.approvals(locator.key_id())?;
                self.ensure_approvals(approvals, ROTATE_OPERATION, locator.key_id(), policy)?;
                backend.rotate_ed25519(locator.key_id())
            }
            #[cfg(not(feature = "kms-pkcs11"))]
            BackendKind::Pkcs11 => Err(KmsError::BackendNotConfigured {
                backend: locator.kind(),
            }),
            _ => Err(KmsError::Unsupported {
                backend: locator.kind(),
            }),
        }
    }

    /// Yerel store'u onay bundle'ı ile şifreli olarak dışa aktarır.
    pub fn export_local_backup_with_approvals(
        &self,
        encryption_key: &[u8; 32],
        approvals: &ApprovalBundle,
    ) -> Result<Vec<u8>> {
        let backend = self.require_local()?;
        let aggregated = Self::aggregate_local_policy(&backend)?;
        self.ensure_approvals(approvals, BACKUP_OPERATION, "local-store", aggregated)?;
        Self::ensure_each_key_quorum(
            &backend,
            approvals,
            &approval_message(BACKUP_OPERATION, "local-store"),
            false,
        )?;
        backend.export_encrypted(encryption_key)
    }

    /// Export an approved copy of the exact encrypted source file under a
    /// different customer key. The source file is never changed.
    ///
    /// # Errors
    /// Rejects an invalid input store, missing or invalid approval policy,
    /// expired authorization, source or destination substitution, or a backup
    /// key equal to the source encryption key.
    pub fn export_local_backup_bound(
        encrypted_store: &[u8],
        store_key: &[u8; 32],
        customer_key: &[u8; 32],
        expires_at: i64,
        approvals: &ApprovalBundle,
    ) -> Result<Vec<u8>> {
        let started = OffsetDateTime::now_utc().unix_timestamp();
        let bad_deadline = || KmsError::Approval("bound local backup deadline rejected".into());
        if expires_at <= started || expires_at > started.saturating_add(3600) {
            return Err(bad_deadline());
        }
        if approvals.operation() != BOUND_LOCAL_BACKUP_OPERATION || store_key == customer_key {
            return Err(KmsError::Approval(
                "bound local backup requires a distinct customer key".into(),
            ));
        }
        let backend = LocalBackend::from_encrypted_bytes(encrypted_store, store_key)?;
        let policy = Self::aggregate_local_policy(&backend)?.ok_or_else(|| {
            KmsError::Approval("approval policy required for bound local backup".into())
        })?;
        let message = bound_local_backup_message(encrypted_store, customer_key, expires_at);
        approvals.verify_bound(&message, &policy)?;
        Self::ensure_each_key_quorum(&backend, approvals, &message, true)?;
        let backup = backend.export_encrypted(customer_key)?;
        let completed = OffsetDateTime::now_utc().unix_timestamp();
        if completed < started || completed >= expires_at {
            return Err(bad_deadline());
        }
        Ok(backup)
    }

    /// Şifreli yedekten yerel store'u geri yükler.
    /// A client configured for bound restores refuses this legacy method.
    pub fn restore_local_backup_with_approvals(
        &self,
        encrypted: &[u8],
        encryption_key: &[u8; 32],
        approvals: &ApprovalBundle,
    ) -> Result<()> {
        if self.restore_scope.is_some() {
            return Err(KmsError::Approval(
                "this client requires bound local restore".into(),
            ));
        }
        let mut backend = self.require_local()?;
        if backend.contains_wrapping_keys() {
            return Err(KmsError::Approval(
                "local stores with wrapping keys require bound restore".into(),
            ));
        }
        let aggregated = Self::aggregate_local_policy(&backend)?;
        self.ensure_approvals(approvals, RESTORE_OPERATION, "local-store", aggregated)?;
        Self::ensure_each_key_quorum(
            &backend,
            approvals,
            &approval_message(RESTORE_OPERATION, "local-store"),
            false,
        )?;
        let restored = LocalBackend::from_encrypted_bytes(encrypted, encryption_key)?;
        if restored.contains_wrapping_keys() {
            return Err(KmsError::Approval(
                "local stores with wrapping keys require bound restore".into(),
            ));
        }
        *backend = restored;
        Ok(())
    }

    /// Restore only the exact approved encrypted backup into this client's
    /// configured local store. Verification uses the current store's policy,
    /// even in permissive mode. The signed deadline must be in the next hour.
    ///
    /// This is an in-memory restore, not independent freshness, single-use
    /// approval, or proof that the backup is the latest authorized state.
    /// Establish backup freshness externally before calling.
    ///
    /// # Errors
    /// Rejects an unconfigured target, missing policy, invalid authorization
    /// or expired deadline, or an invalid encrypted backup.
    pub fn restore_local_backup_bound(
        &self,
        encrypted: &[u8],
        encryption_key: &[u8; 32],
        expires_at: i64,
        approvals: &ApprovalBundle,
    ) -> Result<()> {
        if self.restore_scope.is_none() {
            return Err(KmsError::Approval(
                "bound local restore target is not configured".into(),
            ));
        }
        let mut backend = self.require_local()?;
        let (restored, started_at, deadline) = self.validate_local_restore(
            &backend,
            encrypted,
            encryption_key,
            expires_at,
            approvals,
        )?;
        check_restore_time(started_at, deadline)?;
        *backend = restored;
        Ok(())
    }

    /// Stage an approved customer-encrypted recovery file for a new local
    /// store without changing the running store.
    ///
    /// The client must have an independently verified checkpoint for the
    /// intended target. The caller must supply a new absolute path under a
    /// trusted operator directory and govern activation separately.
    ///
    /// # Errors
    /// Rejects invalid approvals, expired checkpoints, an existing destination,
    /// or failures to write and sync the recovery file. After a directory sync
    /// error, verify the output before retrying.
    #[cfg(unix)]
    pub fn stage_local_recovery_file(
        &self,
        encrypted: &[u8],
        encryption_key: &[u8; 32],
        expires_at: i64,
        approvals: &ApprovalBundle,
        output: &std::path::Path,
    ) -> Result<()> {
        use std::io::Write as _;

        if self
            .restore_scope
            .and_then(|scope| scope.checkpoint)
            .is_none()
        {
            return Err(KmsError::Approval(
                "verified checkpoint required to stage a recovery file".into(),
            ));
        }
        let parent = output
            .parent()
            .filter(|_| output.is_absolute() && output.file_name().is_some())
            .ok_or_else(|| KmsError::Backup("absolute recovery file path required".into()))?;
        let backend = self.require_local()?;
        let (_, started_at, deadline) = self.validate_local_restore(
            &backend,
            encrypted,
            encryption_key,
            expires_at,
            approvals,
        )?;
        let directory = std::fs::File::open(parent).map_err(|error| recovery_io_error(&error))?;
        let mut temporary =
            tempfile::NamedTempFile::new_in(parent).map_err(|error| recovery_io_error(&error))?;
        temporary
            .write_all(encrypted)
            .map_err(|error| recovery_io_error(&error))?;
        temporary
            .as_file()
            .sync_all()
            .map_err(|error| recovery_io_error(&error))?;
        check_restore_time(started_at, deadline)?;
        temporary
            .persist_noclobber(output)
            .map_err(|error| recovery_io_error(&error.error))?;
        directory
            .sync_all()
            .map_err(|error| recovery_io_error(&error))
    }

    fn validate_local_restore(
        &self,
        backend: &LocalBackend,
        encrypted: &[u8],
        encryption_key: &[u8; 32],
        expires_at: i64,
        approvals: &ApprovalBundle,
    ) -> Result<(LocalBackend, i64, i64)> {
        let scope = self.restore_scope.ok_or_else(|| {
            KmsError::Approval("bound local restore target is not configured".into())
        })?;
        let now = OffsetDateTime::now_utc().unix_timestamp();
        if expires_at <= now || expires_at > now.saturating_add(3600) {
            return Err(KmsError::Approval(
                "bound local restore deadline rejected".into(),
            ));
        }
        if approvals.operation() != BOUND_LOCAL_RESTORE_OPERATION {
            return Err(KmsError::Approval(
                "bound local restore operation required".into(),
            ));
        }
        let policy = Self::aggregate_local_policy(backend)?.ok_or_else(|| {
            KmsError::Approval("approval policy required for bound local restore".into())
        })?;
        let effective_deadline = if let Some(checkpoint) = scope.checkpoint {
            if now < checkpoint.verified_at || now >= checkpoint.expires_at {
                return Err(KmsError::Approval(
                    "local restore checkpoint expired or clock moved backwards".into(),
                ));
            }
            if policy
                .signer_ids()
                .filter_map(|id| policy.verifying_key(id))
                .any(|key| key.to_montgomery().to_bytes() == checkpoint.authority_identity)
            {
                return Err(KmsError::Approval(
                    "local restore checkpoint authority must be independent of approval keys"
                        .into(),
                ));
            }
            expires_at.min(checkpoint.expires_at)
        } else {
            expires_at
        };
        let backup_sha256: [u8; 32] = Sha256::digest(encrypted).into();
        if scope
            .expected_backup_sha256
            .is_some_and(|expected| expected != backup_sha256)
        {
            return Err(KmsError::Approval(
                "encrypted backup does not match the independent restore digest".into(),
            ));
        }
        let message =
            bound_local_restore_message_for_digest(&scope.target, &backup_sha256, expires_at);
        approvals.verify_bound(&message, &policy)?;
        Self::ensure_each_key_quorum(backend, approvals, &message, true)?;
        let restored = LocalBackend::from_encrypted_bytes(encrypted, encryption_key)?;
        Ok((restored, now, effective_deadline))
    }

    /// AES anahtar sarma işlemini gerçekleştirir.
    ///
    /// # Errors
    ///
    /// Backend desteklemiyorsa veya kriptografik hata oluşursa `KmsError`
    /// döner.
    pub fn wrap_key(
        &self,
        locator: &BackendLocator,
        plaintext: &[u8],
        aad: &[u8],
    ) -> Result<Vec<u8>> {
        match locator.kind() {
            BackendKind::Local => {
                let backend = self.require_local()?;
                backend.wrap_key(locator.key_id(), plaintext, aad)
            }
            BackendKind::Gcp | BackendKind::Azure | BackendKind::Pkcs11 => {
                Err(KmsError::Unsupported {
                    backend: locator.kind(),
                })
            }
        }
    }

    /// Sarılmış anahtarı çözer.
    ///
    /// # Errors
    ///
    /// Backend desteklemiyorsa veya doğrulama başarısız olursa `KmsError`
    /// döner.
    pub fn unwrap_key(
        &self,
        locator: &BackendLocator,
        ciphertext: &[u8],
        aad: &[u8],
    ) -> Result<Vec<u8>> {
        match locator.kind() {
            BackendKind::Local => {
                let backend = self.require_local()?;
                backend.unwrap_key(locator.key_id(), ciphertext, aad)
            }
            BackendKind::Gcp | BackendKind::Azure | BackendKind::Pkcs11 => {
                Err(KmsError::Unsupported {
                    backend: locator.kind(),
                })
            }
        }
    }

    /// Open an experimental protected ML-KEM seed using the local backend only.
    ///
    /// No write, fallback, remote backend, authorization or rollback authority
    /// is provided. The caller must supply independently authenticated current
    /// metadata and public key. The local AES wrapping key must have the
    /// `mlkem-seed-wrap` purpose and be provisioned under the lowercase hex ID.
    /// Generic wrap/unwrap reject that entry. Never reuse its material under
    /// another ID, purpose, store, or backup key.
    ///
    /// ```no_run
    /// # use aunsorm_kms::{KmsClient, MlKemSeedContext, SeedKey, Result};
    /// fn restore(
    ///     kms: &KmsClient,
    ///     record: &[u8; 92],
    ///     trusted: &MlKemSeedContext,
    ///     public: &[u8],
    /// ) -> Result<SeedKey> {
    ///     kms.open_mlkem_seed(record, trusted, public)
    /// }
    /// ```
    #[cfg(feature = "kms-mlkem-seed")]
    pub fn open_mlkem_seed(
        &self,
        record: &[u8; 92],
        expected: &crate::MlKemSeedContext,
        expected_public: &[u8],
    ) -> Result<crate::SeedKey> {
        self.require_local()?
            .open_mlkem_seed(record, expected, expected_public)
    }

    /// Generate a new ML-KEM seed inside this process and wrap it with the
    /// local `mlkem-seed-wrap` key named by `context.wrapping_key_id`.
    ///
    /// The seed comes from the sealed native RNG, exists only in zeroizing
    /// memory during this call and is never returned, logged or persisted.
    /// The result carries the 92-byte record bound to tenant, recipient,
    /// wrapping key, generation and public key, the public key and its
    /// `sha256:` key reference. The record is reopened before it is returned.
    /// Nothing is written to the store; the caller persists the record.
    ///
    /// This does not decide which generation is current, authorize a write,
    /// or reserve the generation number: the caller must enforce its own
    /// monotonic generation policy and never provision one number twice.
    /// Each record uses a fresh random 96-bit nonce, so keep the number of
    /// records per wrapping key small (well below 2^32).
    ///
    /// ```no_run
    /// # use aunsorm_kms::{KmsClient, MlKemSeedContext, Result};
    /// fn provision(kms: &KmsClient, next: &MlKemSeedContext) -> Result<String> {
    ///     let created = kms.provision_mlkem_seed(next)?;
    ///     Ok(created.key_ref().to_owned())
    /// }
    /// ```
    #[cfg(feature = "kms-mlkem-seed-provision")]
    pub fn provision_mlkem_seed(
        &self,
        context: &crate::MlKemSeedContext,
    ) -> Result<crate::ProvisionedMlKemSeed> {
        self.require_local()?.provision_mlkem_seed(context)
    }

    /// Decrypt an experimental KEM-bound one-shot packet with a protected
    /// local ML-KEM seed. The prepared key is not returned to the caller.
    ///
    /// The caller must supply independently authorized current record
    /// metadata, the expected public key and the expected packet context.
    /// Use distinct recipient keys across authorization domains. This method
    /// does not authorize a principal, determine the current generation,
    /// negotiate a session, or fall back to another format or key. Encoded
    /// packets larger than 8 MiB are refused before opening the record.
    ///
    /// # Errors
    ///
    /// Returns an error if the local record cannot be opened or packet
    /// decryption and integrity verification fail.
    #[cfg(feature = "kms-mlkem-packet")]
    pub fn decrypt_mlkem_seed_packet(
        &self,
        record: &[u8; 92],
        expected: &crate::MlKemSeedContext,
        expected_public: &[u8],
        params: &aunsorm_packet::DecryptParams<'_>,
    ) -> Result<aunsorm_packet::DecryptOk> {
        const MAX_ENCODED_PACKET_BYTES: usize = 8 * 1024 * 1024;
        if params.packet.len() > MAX_ENCODED_PACKET_BYTES {
            return Err(KmsError::Crypto(
                "encoded ML-KEM packet is too large".into(),
            ));
        }
        let recipient = self.open_mlkem_seed(record, expected, expected_public)?;
        aunsorm_packet::decrypt_pqc_one_shot_seed(params, &recipient)
            .map_err(|_| KmsError::Crypto("ML-KEM packet integrity verification failed".into()))
    }

    fn require_local(&self) -> Result<MutexGuard<'_, LocalBackend>> {
        let Some(mutex) = self.local.as_ref() else {
            return Err(KmsError::BackendNotConfigured {
                backend: BackendKind::Local,
            });
        };
        mutex.lock().map_err(|err| {
            let io_err = io::Error::other(err.to_string());
            KmsError::unavailable(BackendKind::Local, io_err)
        })
    }

    /// Requires every key of the store to reach its own approval threshold.
    ///
    /// The aggregated policy accepts the highest threshold out of the union of all
    /// keys' signers. On its own that lets the signers of one key approve a store-wide
    /// export or restore that also covers keys whose policies do not list them, so a
    /// store-wide operation is checked against each key's policy as well.
    fn ensure_each_key_quorum(
        backend: &LocalBackend,
        bundle: &ApprovalBundle,
        message: &[u8],
        bound: bool,
    ) -> Result<()> {
        for policy in backend.store_approval_policies() {
            bundle
                .verify_own_quorum(message, policy, bound)
                .map_err(|error| match error {
                    KmsError::Approval(reason) => KmsError::Approval(format!(
                        "every key in the local store must reach its own approval threshold: \
                         {reason}"
                    )),
                    other => other,
                })?;
        }
        Ok(())
    }

    fn aggregate_local_policy(backend: &LocalBackend) -> Result<Option<ApprovalPolicy>> {
        let mut signer_map: BTreeMap<String, String> = BTreeMap::new();
        let mut required = 0usize;
        let mut has_policy = false;
        for policy in backend.store_approval_policies() {
            has_policy = true;
            required = required.max(policy.threshold());
            for signer_id in policy.signer_ids() {
                let verifying = policy.verifying_key(signer_id).ok_or_else(|| {
                    KmsError::Approval(format!("approval signer {signer_id} missing verifying key"))
                })?;
                let encoded = STANDARD.encode(verifying.as_bytes());
                match signer_map.entry(signer_id.clone()) {
                    std::collections::btree_map::Entry::Vacant(entry) => {
                        entry.insert(encoded);
                    }
                    std::collections::btree_map::Entry::Occupied(entry) => {
                        if entry.get() != &encoded {
                            return Err(KmsError::Approval(format!(
                                "conflicting approval signer key for {signer_id}"
                            )));
                        }
                    }
                }
            }
        }
        if !has_policy {
            if backend.contains_wrapping_keys() {
                return Err(KmsError::Approval(
                    "approval policy required for a local store with wrapping keys".into(),
                ));
            }
            return Ok(None);
        }
        let required_u8 = u8::try_from(required)
            .map_err(|_| KmsError::Approval("aggregated approval threshold exceeds 255".into()))?;
        let signers = signer_map
            .into_iter()
            .map(|(id, public_key)| ApprovalSignerConfig { id, public_key })
            .collect();
        let config = ApprovalPolicyConfig {
            required: required_u8,
            signers,
        };
        ApprovalPolicy::from_config(&config).map(Some)
    }

    fn ensure_approvals(
        &self,
        bundle: &ApprovalBundle,
        expected_operation: &str,
        key_id: &str,
        policy: Option<ApprovalPolicy>,
    ) -> Result<()> {
        if bundle.operation() != expected_operation {
            return Err(KmsError::Approval(format!(
                "approval bundle operation mismatch: expected {expected_operation}, got {}",
                bundle.operation()
            )));
        }
        let Some(policy) = policy else {
            if self.strict {
                return Err(KmsError::Approval(format!(
                    "approval policy required for key {key_id}"
                )));
            }
            return Ok(());
        };
        let message = approval_message(expected_operation, key_id);
        bundle.verify(&message, &policy)
    }

    #[cfg(feature = "kms-gcp")]
    fn require_gcp(&self) -> Result<&GcpBackend> {
        self.gcp.as_ref().ok_or(KmsError::BackendNotConfigured {
            backend: BackendKind::Gcp,
        })
    }

    #[cfg(feature = "kms-azure")]
    fn require_azure(&self) -> Result<&AzureBackend> {
        self.azure.as_ref().ok_or(KmsError::BackendNotConfigured {
            backend: BackendKind::Azure,
        })
    }

    #[cfg(feature = "kms-pkcs11")]
    fn require_pkcs11(&self) -> Result<&Pkcs11Backend> {
        self.pkcs11.as_ref().ok_or(KmsError::BackendNotConfigured {
            backend: BackendKind::Pkcs11,
        })
    }

    fn execute_with_fallback<T, F>(&self, descriptor: &KeyDescriptor, mut op: F) -> Result<T>
    where
        F: FnMut(&BackendLocator) -> Result<T>,
    {
        match op(descriptor.primary()) {
            Ok(result) => Ok(result),
            Err(first_err) => {
                if !Self::should_attempt_fallback(&first_err) {
                    return Err(first_err);
                }
                let Some(fallback) = descriptor.fallback() else {
                    return Err(first_err);
                };
                if !self.allow_fallback {
                    return Err(first_err);
                }
                if self.strict {
                    return Err(KmsError::StrictFallback {
                        from: descriptor.primary().kind(),
                        to: fallback.kind(),
                    });
                }
                op(fallback)
            }
        }
    }

    const fn should_attempt_fallback(err: &KmsError) -> bool {
        matches!(
            err,
            KmsError::BackendNotConfigured { .. }
                | KmsError::BackendUnavailable { .. }
                | KmsError::Unsupported { .. }
                | KmsError::KeyNotFound { .. }
        )
    }
}

fn approval_message(operation: &str, key_id: &str) -> Vec<u8> {
    format!("{operation}:{key_id}").into_bytes()
}

fn check_restore_time(started_at: i64, deadline: i64) -> Result<()> {
    let now = OffsetDateTime::now_utc().unix_timestamp();
    if now < started_at || now >= deadline {
        return Err(KmsError::Approval(
            "bound local restore deadline rejected".into(),
        ));
    }
    Ok(())
}

#[cfg(unix)]
fn recovery_io_error(error: &io::Error) -> KmsError {
    KmsError::Backup(format!("could not stage recovery file: {error}"))
}
