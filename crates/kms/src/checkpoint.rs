use ed25519_dalek::{Signature, VerifyingKey};

use crate::error::{KmsError, Result};

/// Statement made by an independent recovery authority for one target generation.
///
/// A statement is not trusted until its signature and externally pinned
/// target and generation have been verified by the restore client.
#[derive(Debug, Clone, Copy)]
pub struct LocalRestoreCheckpoint {
    /// Stable destination identity, not supplied by a backup.
    pub target: [u8; 16],
    /// Exact external checkpoint generation.
    pub generation: u64,
    /// SHA-256 of the full encrypted backup.
    pub backup_sha256: [u8; 32],
    /// Expiration as UNIX seconds, excluded from the accepted interval.
    pub expires_at: i64,
}

impl LocalRestoreCheckpoint {
    /// Domain-separated, fixed-width signing representation.
    /// Sign with a dedicated authority independent of restore approvers.
    pub fn signing_message(&self) -> Vec<u8> {
        let mut bytes = b"aunsorm-kms-local-restore-checkpoint-v1\0".to_vec();
        bytes.extend_from_slice(&self.target);
        bytes.extend_from_slice(&self.generation.to_be_bytes());
        bytes.extend_from_slice(&self.backup_sha256);
        bytes.extend_from_slice(&self.expires_at.to_be_bytes());
        bytes
    }

    pub(crate) fn verify(
        &self,
        target: [u8; 16],
        expected_generation: u64,
        authority: &VerifyingKey,
        signature: &Signature,
        now: i64,
    ) -> Result<()> {
        if target == [0; 16]
            || self.target != target
            || expected_generation == 0
            || self.generation != expected_generation
            || self.backup_sha256 == [0; 32]
            || self.expires_at <= now
            || self.expires_at > now.saturating_add(3600)
        {
            return Err(KmsError::Approval(
                "local restore checkpoint scope or expiration rejected".into(),
            ));
        }
        if authority.is_weak()
            || authority
                .verify_strict(&self.signing_message(), signature)
                .is_err()
        {
            return Err(KmsError::Approval(
                "local restore checkpoint signature rejected".into(),
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use ed25519_dalek::{Signer as _, SigningKey};

    use super::LocalRestoreCheckpoint;

    #[test]
    fn restore_checkpoint_scope_and_time_are_independently_checked() {
        let authority = SigningKey::from_bytes(&[17; 32]);
        let now = 1_700_000_000;
        let valid = LocalRestoreCheckpoint {
            target: [1; 16],
            generation: 45,
            backup_sha256: [2; 32],
            expires_at: now + 60,
        };
        for invalid in [
            LocalRestoreCheckpoint {
                target: [3; 16],
                ..valid
            },
            LocalRestoreCheckpoint {
                generation: 44,
                ..valid
            },
            LocalRestoreCheckpoint {
                expires_at: now,
                ..valid
            },
            LocalRestoreCheckpoint {
                expires_at: now + 3601,
                ..valid
            },
            LocalRestoreCheckpoint {
                backup_sha256: [0; 32],
                ..valid
            },
        ] {
            let signature = authority.sign(&invalid.signing_message());
            assert!(invalid
                .verify(
                    valid.target,
                    valid.generation,
                    &authority.verifying_key(),
                    &signature,
                    now
                )
                .is_err());
        }
        let signature = authority.sign(&valid.signing_message());
        valid
            .verify(
                valid.target,
                valid.generation,
                &authority.verifying_key(),
                &signature,
                now,
            )
            .unwrap();
        let modified = LocalRestoreCheckpoint {
            backup_sha256: [3; 32],
            ..valid
        };
        assert!(modified
            .verify(
                valid.target,
                valid.generation,
                &authority.verifying_key(),
                &signature,
                now
            )
            .is_err());
    }
}
