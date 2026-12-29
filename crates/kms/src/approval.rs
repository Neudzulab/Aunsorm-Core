use std::collections::{HashMap, HashSet};

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use ed25519_dalek::{Signature, Verifier as _, VerifyingKey};
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

use crate::error::{KmsError, Result};

/// Runtime representation of a multi-signature approval policy.
#[derive(Debug, Clone)]
pub struct ApprovalPolicy {
    threshold: usize,
    signers: HashMap<String, VerifyingKey>,
}

impl ApprovalPolicy {
    /// Constructs a policy from configuration.
    pub fn from_config(config: &ApprovalPolicyConfig) -> Result<Self> {
        if config.required == 0 {
            return Err(KmsError::Approval(
                "approval policy must require at least one signature".into(),
            ));
        }
        if config.signers.is_empty() {
            return Err(KmsError::Approval(
                "approval policy requires at least one signer".into(),
            ));
        }
        if usize::from(config.required) > config.signers.len() {
            return Err(KmsError::Approval(
                "approval threshold cannot exceed signer list".into(),
            ));
        }
        let mut signers = HashMap::with_capacity(config.signers.len());
        for signer in &config.signers {
            if signer.id.trim().is_empty() {
                return Err(KmsError::Approval(
                    "approval signer id cannot be empty".into(),
                ));
            }
            if signers.contains_key(&signer.id) {
                return Err(KmsError::Approval(format!(
                    "duplicate approval signer id detected: {}",
                    signer.id
                )));
            }
            let decoded = STANDARD
                .decode(signer.public_key.as_bytes())
                .map_err(|err| {
                    KmsError::Approval(format!(
                        "invalid approval signer public key for {}: {err}",
                        signer.id
                    ))
                })?;
            let verifying_key =
                VerifyingKey::from_bytes(decoded.as_slice().try_into().map_err(|_| {
                    KmsError::Approval(format!(
                        "approval signer public key for {} must be 32 bytes",
                        signer.id
                    ))
                })?)
                .map_err(|err| {
                    KmsError::Approval(format!(
                        "invalid approval signer key for {}: {err}",
                        signer.id
                    ))
                })?;
            signers.insert(signer.id.clone(), verifying_key);
        }
        Ok(Self {
            threshold: usize::from(config.required),
            signers,
        })
    }

    fn require_distinct_keys(&self) -> Result<()> {
        let mut identities = HashSet::with_capacity(self.signers.len());
        for key in self.signers.values() {
            // Point-based comparison also rejects aliases with a different
            // encoding or opposite Edwards sign for the same Montgomery key.
            if key.is_weak() || !identities.insert(key.to_montgomery().to_bytes()) {
                return Err(KmsError::Approval(
                    "bound restore requires distinct non-weak approval keys".into(),
                ));
            }
        }
        Ok(())
    }

    /// Returns approval threshold.
    pub const fn threshold(&self) -> usize {
        self.threshold
    }

    /// Returns the list of signer identifiers.
    pub fn signer_ids(&self) -> impl Iterator<Item = &String> {
        self.signers.keys()
    }

    /// Resolves a verifying key for a signer.
    pub fn verifying_key(&self, signer_id: &str) -> Option<&VerifyingKey> {
        self.signers.get(signer_id)
    }
}

/// Declarative configuration for an approval policy.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct ApprovalPolicyConfig {
    pub required: u8,
    #[serde(default)]
    pub signers: Vec<ApprovalSignerConfig>,
}

/// Individual signer configuration.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct ApprovalSignerConfig {
    pub id: String,
    pub public_key: String,
}

type SignatureCheck =
    fn(&VerifyingKey, &[u8], &Signature) -> std::result::Result<(), ed25519_dalek::SignatureError>;

/// What a bundle check does with a signature whose signer the policy does not list.
#[derive(Clone, Copy)]
enum UnlistedSigner {
    Reject,
    Skip,
}

/// Signature bundle presented when performing a privileged operation.
#[derive(Debug, Clone)]
pub struct ApprovalBundle {
    operation: String,
    signatures: Vec<ApprovalSignature>,
    expires_at: Option<i64>,
}

impl ApprovalBundle {
    /// Creates a new bundle.
    #[must_use]
    pub fn new(
        operation: impl Into<String>,
        signatures: Vec<ApprovalSignature>,
        expires_at: Option<i64>,
    ) -> Self {
        Self {
            operation: operation.into(),
            signatures,
            expires_at,
        }
    }

    /// Operation name associated with bundle.
    pub fn operation(&self) -> &str {
        &self.operation
    }

    /// Verifies bundle against policy and message to be signed.
    pub fn verify(&self, message: &[u8], policy: &ApprovalPolicy) -> Result<()> {
        self.verify_with(
            message,
            policy,
            VerifyingKey::verify,
            UnlistedSigner::Reject,
        )
    }

    pub(crate) fn verify_bound(&self, message: &[u8], policy: &ApprovalPolicy) -> Result<()> {
        policy.require_distinct_keys()?;
        self.verify_with(
            message,
            policy,
            VerifyingKey::verify_strict,
            UnlistedSigner::Reject,
        )
    }

    /// Verifies that the bundle reaches `policy`'s threshold with that policy's own signers.
    ///
    /// Signatures by signers the policy does not list are skipped: they neither count
    /// towards the threshold nor fail the check. An operation that covers several keys
    /// calls this once per key, so the signers of one key cannot stand in for the signers
    /// of another. `bound` selects the strict signature check of [`Self::verify_bound`].
    pub(crate) fn verify_own_quorum(
        &self,
        message: &[u8],
        policy: &ApprovalPolicy,
        bound: bool,
    ) -> Result<()> {
        let check: SignatureCheck = if bound {
            VerifyingKey::verify_strict
        } else {
            VerifyingKey::verify
        };
        self.verify_with(message, policy, check, UnlistedSigner::Skip)
    }

    fn verify_with(
        &self,
        message: &[u8],
        policy: &ApprovalPolicy,
        verify_signature: SignatureCheck,
        unlisted: UnlistedSigner,
    ) -> Result<()> {
        if let Some(expiration) = self.expires_at {
            let now = OffsetDateTime::now_utc().unix_timestamp();
            if now > expiration {
                return Err(KmsError::Approval("approval bundle expired".into()));
            }
        }
        if self.signatures.is_empty() {
            return Err(KmsError::Approval(
                "approval bundle contains no signatures".into(),
            ));
        }
        let mut verified: HashSet<String> = HashSet::new();
        for signature in &self.signatures {
            if verified.contains(signature.signer_id()) {
                continue;
            }
            let signer_id = signature.signer_id();
            let Some(verifying_key) = policy.verifying_key(signer_id) else {
                match unlisted {
                    UnlistedSigner::Skip => continue,
                    UnlistedSigner::Reject => {
                        return Err(KmsError::Approval(format!(
                            "unknown approval signer: {}",
                            signer_id
                        )))
                    }
                }
            };
            let signature_bytes: [u8; 64] = signature
                .signature()
                .try_into()
                .map_err(|_| KmsError::Approval("invalid approval signature length".into()))?;
            let signature = Signature::from(signature_bytes);
            verify_signature(verifying_key, message, &signature)
                .map_err(|_| KmsError::Approval("approval signature verification failed".into()))?;
            verified.insert(signer_id.to_string());
            if verified.len() >= policy.threshold() {
                return Ok(());
            }
        }
        Err(KmsError::Approval("insufficient approvals provided".into()))
    }
}

/// Individual approval signature entry.
#[derive(Debug, Clone)]
pub struct ApprovalSignature {
    signer_id: String,
    signature: Vec<u8>,
}

impl ApprovalSignature {
    /// Constructs a new approval signature entry.
    #[must_use]
    pub fn new(signer_id: impl Into<String>, signature: Vec<u8>) -> Self {
        Self {
            signer_id: signer_id.into(),
            signature,
        }
    }

    /// Returns signer identifier.
    pub fn signer_id(&self) -> &str {
        &self.signer_id
    }

    /// Returns raw signature bytes.
    pub fn signature(&self) -> &[u8] {
        &self.signature
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::SigningKey;

    #[test]
    fn bound_restore_policy_requires_distinct_non_weak_keys() {
        let first = SigningKey::from_bytes(&[0x45; 32]).verifying_key();
        let second = SigningKey::from_bytes(&[0x46; 32]).verifying_key();
        let make = |other| {
            ApprovalPolicy::from_config(&ApprovalPolicyConfig {
                required: 2,
                signers: [first.to_bytes(), other]
                    .into_iter()
                    .enumerate()
                    .map(|(index, key)| ApprovalSignerConfig {
                        id: format!("fixture-{index}"),
                        public_key: STANDARD.encode(key),
                    })
                    .collect(),
            })
            .unwrap()
        };
        assert!(make(second.to_bytes()).require_distinct_keys().is_ok());
        assert!(make(first.to_bytes()).require_distinct_keys().is_err());
        let mut weak = [0; 32];
        weak[0] = 1; // Ed25519 identity, not an acceptable approval key.
        assert!(make(weak).require_distinct_keys().is_err());
    }
}
