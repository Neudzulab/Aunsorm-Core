#![allow(clippy::module_name_repetitions)]

use std::collections::HashMap;
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use aunsorm_jwt::{Ed25519KeyPair, Ed25519PublicKey, JwtError};
use ed25519_dalek::{Signature, Verifier};
use reqwest::Client;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;

use crate::config::FabricChaincodeConfig;

const DEFAULT_CLOCK_SKEW_MS: u64 = 30_000;
const DEFAULT_DID_CACHE_TTL: Duration = Duration::from_secs(300);
const ANCHOR_CONTEXT: &[u8] = b"aunsorm-fabric-anchor:v1";

pub const FABRIC_POC_DID: &str = "did:fabric:testnet:aunsorm:device-root";
pub const FABRIC_POC_CONTROLLER: &str = "did:fabric:testnet:aunsorm:controller";
pub const FABRIC_POC_CHANNEL: &str = "aunsorm-channel";
pub const FABRIC_POC_METHOD_ID: &str = "did:fabric:testnet:aunsorm:device-root#key-1";
pub const FABRIC_POC_TRANSACTION_ID: &str = "b9f8a6d97f4c41b89f0dfcc0aunsorm";
pub const FABRIC_POC_MSP_ID: &str = "AUNSORMMSP";
pub const FABRIC_POC_SERVICE_ID: &str = "#ledger-audit";
pub const FABRIC_POC_SERVICE_ENDPOINT: &str = "https://api.aunsorm.local/blockchain/did";
pub const FABRIC_POC_KEY_SEED: [u8; 32] = [0x37; 32];
pub const FABRIC_POC_BLOCK_INDEX: u64 = 42;
pub const FABRIC_POC_ANCHOR_TIMESTAMP_MS: u64 = 1_728_000_200_000;

#[derive(Debug)]
pub struct FabricDidRegistry {
    documents: Arc<HashMap<String, FabricDidDocument>>,
    allowed_clock_skew_ms: u64,
    cache_ttl: Duration,
    cache: RwLock<HashMap<String, CachedFabricDid>>,
}

#[derive(Debug, Clone)]
struct CachedFabricDid {
    document: FabricDidDocument,
    expires_at: Instant,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FabricDidStatus {
    Active,
}

impl FabricDidStatus {
    #[allow(dead_code)]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
        }
    }
}

#[derive(Debug, Clone)]
#[allow(dead_code)]
pub struct FabricDidDocument {
    pub(crate) did: String,
    pub(crate) controller: String,
    pub(crate) channel: String,
    pub(crate) msp_id: String,
    pub(crate) status: FabricDidStatus,
    pub(crate) verification_method: FabricDidVerificationMethod,
    pub(crate) service: Option<FabricDidService>,
    pub(crate) anchor: FabricLedgerAnchor,
}

#[derive(Debug, Clone)]
#[allow(dead_code)]
pub struct FabricDidVerificationMethod {
    pub(crate) id: String,
    pub(crate) controller: String,
    pub(crate) r#type: &'static str,
    pub(crate) public_key: Ed25519PublicKey,
}

impl FabricDidVerificationMethod {
    #[allow(dead_code)]
    pub const fn algorithm(&self) -> &'static str {
        self.r#type
    }

    #[allow(dead_code)]
    pub fn public_key_bytes(&self) -> &[u8] {
        self.public_key.verifying_key().as_bytes()
    }
}

#[derive(Debug, Clone)]
#[allow(dead_code)]
pub struct FabricDidService {
    pub(crate) id: String,
    pub(crate) r#type: &'static str,
    pub(crate) endpoint: String,
}

#[derive(Debug, Clone)]
#[allow(dead_code)]
pub struct FabricLedgerAnchor {
    pub(crate) block_index: u64,
    pub(crate) block_hash: [u8; 32],
    pub(crate) transaction_id: String,
    pub(crate) timestamp_ms: u64,
}

impl FabricLedgerAnchor {
    pub fn block_hash_hex(&self) -> String {
        hex::encode(self.block_hash)
    }
}

#[derive(Debug)]
#[allow(dead_code)]
pub struct FabricDidVerification {
    pub(crate) document: FabricDidDocument,
    pub(crate) challenge: Vec<u8>,
    pub(crate) checked_at_ms: u64,
    pub(crate) clock_skew_ms: u64,
}

#[derive(Debug)]
pub enum FabricDidError {
    UnknownDid(String),
    ChannelMismatch { expected: String, found: String },
    BlockHashMismatch { expected: [u8; 32], found: [u8; 32] },
    TransactionMismatch { expected: String, found: String },
    ChallengeMismatch,
    SignatureInvalid,
    Clock(std::time::SystemTimeError),
    ClockOverflow,
    ClockSkew { delta_ms: u64, allowed_ms: u64 },
}

impl From<std::time::SystemTimeError> for FabricDidError {
    fn from(value: std::time::SystemTimeError) -> Self {
        Self::Clock(value)
    }
}

#[derive(Debug, Clone, Copy)]
pub struct FabricDidVerificationRequest<'a> {
    pub did: &'a str,
    pub channel: &'a str,
    pub block_hash: [u8; 32],
    pub transaction_id: &'a str,
    pub timestamp_ms: u64,
    pub challenge: &'a [u8],
    pub signature: [u8; 64],
}

impl FabricDidRegistry {
    pub fn poc() -> Result<Self, JwtError> {
        let mut documents = HashMap::new();
        let key_pair = Ed25519KeyPair::from_seed(FABRIC_POC_METHOD_ID, FABRIC_POC_KEY_SEED)?;
        let mut hasher = Sha256::new();
        hasher.update(ANCHOR_CONTEXT);
        hasher.update(FABRIC_POC_TRANSACTION_ID.as_bytes());
        hasher.update(FABRIC_POC_KEY_SEED);
        let block_hash: [u8; 32] = hasher.finalize().into();
        let document = FabricDidDocument {
            did: FABRIC_POC_DID.to_owned(),
            controller: FABRIC_POC_CONTROLLER.to_owned(),
            channel: FABRIC_POC_CHANNEL.to_owned(),
            msp_id: FABRIC_POC_MSP_ID.to_owned(),
            status: FabricDidStatus::Active,
            verification_method: FabricDidVerificationMethod {
                id: FABRIC_POC_METHOD_ID.to_owned(),
                controller: FABRIC_POC_CONTROLLER.to_owned(),
                r#type: "Ed25519VerificationKey2018",
                public_key: key_pair.public_key(),
            },
            service: Some(FabricDidService {
                id: FABRIC_POC_SERVICE_ID.to_owned(),
                r#type: "LedgerAuditChannel",
                endpoint: FABRIC_POC_SERVICE_ENDPOINT.to_owned(),
            }),
            anchor: FabricLedgerAnchor {
                block_index: FABRIC_POC_BLOCK_INDEX,
                block_hash,
                transaction_id: FABRIC_POC_TRANSACTION_ID.to_owned(),
                timestamp_ms: FABRIC_POC_ANCHOR_TIMESTAMP_MS,
            },
        };
        documents.insert(document.did.clone(), document);
        Ok(Self::with_documents(documents))
    }

    /// A registry that knows no DID, so every verification is refused.
    ///
    /// The key of the proof-of-concept DID is derived from a constant in this file.
    /// Anyone can sign with it, so strict mode does not register that DID.
    pub fn empty() -> Self {
        Self::with_documents(HashMap::new())
    }

    fn with_documents(documents: HashMap<String, FabricDidDocument>) -> Self {
        Self {
            documents: Arc::new(documents),
            allowed_clock_skew_ms: DEFAULT_CLOCK_SKEW_MS,
            cache_ttl: DEFAULT_DID_CACHE_TTL,
            cache: RwLock::new(HashMap::new()),
        }
    }

    #[cfg_attr(not(test), allow(dead_code))]
    pub fn document(&self, did: &str) -> Option<&FabricDidDocument> {
        self.documents.get(did)
    }

    pub fn verify(
        &self,
        request: FabricDidVerificationRequest<'_>,
    ) -> Result<FabricDidVerification, FabricDidError> {
        let document = self.resolve_document(request.did)?;
        if document.channel != request.channel {
            return Err(FabricDidError::ChannelMismatch {
                expected: document.channel,
                found: request.channel.to_owned(),
            });
        }
        if document.anchor.block_hash != request.block_hash {
            return Err(FabricDidError::BlockHashMismatch {
                expected: document.anchor.block_hash,
                found: request.block_hash,
            });
        }
        if document.anchor.transaction_id != request.transaction_id {
            return Err(FabricDidError::TransactionMismatch {
                expected: document.anchor.transaction_id,
                found: request.transaction_id.to_owned(),
            });
        }
        let now = SystemTime::now().duration_since(UNIX_EPOCH)?;
        let now_ms = checked_millis(now).ok_or(FabricDidError::ClockOverflow)?;
        let delta = now_ms.abs_diff(request.timestamp_ms);
        if delta > self.allowed_clock_skew_ms {
            return Err(FabricDidError::ClockSkew {
                delta_ms: delta,
                allowed_ms: self.allowed_clock_skew_ms,
            });
        }
        let block_hash_hex = document.anchor.block_hash_hex();
        let canonical = canonical_challenge(request.did, &block_hash_hex, request.timestamp_ms);
        if request.challenge != canonical.as_slice() {
            return Err(FabricDidError::ChallengeMismatch);
        }
        let signature = Signature::from_bytes(&request.signature);
        document
            .verification_method
            .public_key
            .verifying_key()
            .verify(&canonical, &signature)
            .map_err(|_| FabricDidError::SignatureInvalid)?;
        Ok(FabricDidVerification {
            document,
            challenge: canonical,
            checked_at_ms: now_ms,
            clock_skew_ms: delta,
        })
    }

    fn resolve_document(&self, did: &str) -> Result<FabricDidDocument, FabricDidError> {
        let now = Instant::now();
        if let Ok(mut cache) = self.cache.write() {
            if let Some(entry) = cache.get(did) {
                if entry.expires_at > now {
                    return Ok(entry.document.clone());
                }
            }
            cache.retain(|_, entry| entry.expires_at > now);
        }
        let document = self
            .documents
            .get(did)
            .ok_or_else(|| FabricDidError::UnknownDid(did.to_owned()))?
            .clone();
        if let Ok(mut cache) = self.cache.write() {
            cache.insert(
                did.to_owned(),
                CachedFabricDid {
                    document: document.clone(),
                    expires_at: now + self.cache_ttl,
                },
            );
        }
        Ok(document)
    }
}

pub fn canonical_challenge(did: &str, block_hash_hex: &str, timestamp_ms: u64) -> Vec<u8> {
    format!("{did}|{block_hash_hex}|{timestamp_ms}").into_bytes()
}

fn checked_millis(duration: Duration) -> Option<u64> {
    duration
        .as_secs()
        .checked_mul(1_000)?
        .checked_add(u64::from(duration.subsec_millis()))
}

/// Media submission payload sent to the Fabric chaincode endpoint.
#[derive(Debug, Clone)]
#[allow(dead_code)] // Future blockchain media recording integration
pub struct MediaRecordSubmission<'a> {
    pub video_hash: &'a str,
    pub image_hash: &'a str,
    pub audio_hash: &'a str,
    pub calibration_id: &'a str,
    pub captured_at: &'a str,
}

impl MediaRecordSubmission<'_> {
    #[allow(dead_code)] // Future blockchain media recording integration
    fn validate(&self) -> Result<OffsetDateTime, FabricClientError> {
        for (value, field) in [
            (self.video_hash, "video_hash"),
            (self.image_hash, "image_hash"),
            (self.audio_hash, "audio_hash"),
            (self.calibration_id, "calibration_id"),
        ] {
            if value.trim().is_empty() {
                return Err(FabricClientError::EmptyField { field });
            }
        }
        let timestamp = OffsetDateTime::parse(self.captured_at, &Rfc3339).map_err(|_| {
            FabricClientError::InvalidTimestamp {
                value: self.captured_at.to_owned(),
            }
        })?;
        if timestamp.unix_timestamp_nanos() < 0 {
            return Err(FabricClientError::TimestampOutOfRange {
                value: self.captured_at.to_owned(),
            });
        }
        Ok(timestamp)
    }
}

#[derive(Debug, Error)]
#[allow(dead_code)] // Future blockchain media recording integration
pub enum FabricClientError {
    #[error("media record field {field} must not be empty")]
    EmptyField { field: &'static str },
    #[error("media record timestamp is not RFC3339: {value}")]
    InvalidTimestamp { value: String },
    #[error("media record timestamp predates unix epoch: {value}")]
    TimestampOutOfRange { value: String },
    #[error("fabric gateway rejected submission with status {status}: {body}")]
    Rejected { status: u16, body: String },
    #[error(transparent)]
    Http(#[from] reqwest::Error),
}

#[derive(Debug, Clone, Serialize)]
#[allow(dead_code)] // Future blockchain media recording integration
struct FabricInvokeRequest<'a> {
    channel: &'a str,
    chaincode: &'a str,
    function: &'a str,
    #[serde(flatten)]
    payload: FabricMediaPayload<'a>,
}

#[derive(Debug, Clone, Serialize)]
#[allow(dead_code)] // Future blockchain media recording integration
struct FabricMediaPayload<'a> {
    video_hash: &'a str,
    image_hash: &'a str,
    audio_hash: &'a str,
    calibration_id: &'a str,
    captured_at: &'a str,
    captured_at_ms: u64,
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
#[allow(dead_code)] // Future blockchain media recording integration
pub struct FabricTransactionReceipt {
    pub transaction_id: String,
    #[serde(default)]
    pub block_number: Option<u64>,
    #[serde(default)]
    pub status: Option<String>,
}

/// Audit trail payload for sensitive operation records.
#[derive(Debug, Clone, Serialize)]
pub struct FabricAuditProofPayload {
    pub calibration_fingerprint: String,
    pub authority: String,
    pub authority_fingerprint: String,
    pub attested_unix_ms: u64,
    pub audit_digest_hex: String,
    pub clock_signature: String,
}

#[derive(Debug, Clone)]
pub struct AuditTrailSubmission {
    pub media_hash: String,
    pub session_id: String,
    pub audit_proof: FabricAuditProofPayload,
}

impl AuditTrailSubmission {
    fn validate(&self) -> Result<(), FabricClientError> {
        for (value, field) in [
            (self.media_hash.as_str(), "media_hash"),
            (self.session_id.as_str(), "session_id"),
            (
                self.audit_proof.calibration_fingerprint.as_str(),
                "calibration_fingerprint",
            ),
            (self.audit_proof.authority.as_str(), "authority"),
            (
                self.audit_proof.authority_fingerprint.as_str(),
                "authority_fingerprint",
            ),
            (
                self.audit_proof.audit_digest_hex.as_str(),
                "audit_digest_hex",
            ),
            (self.audit_proof.clock_signature.as_str(), "clock_signature"),
        ] {
            if value.trim().is_empty() {
                return Err(FabricClientError::EmptyField { field });
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize)]
struct FabricAuditTrailRequest {
    channel: String,
    chaincode: String,
    function: String,
    #[serde(rename = "mediaHash")]
    media_hash: String,
    #[serde(rename = "sessionId")]
    session_id: String,
    #[serde(rename = "auditProof")]
    audit_proof: FabricAuditProofPayload,
    #[serde(rename = "attestedAtMs")]
    attested_at_ms: u64,
}

/// Submits a media transparency record to the configured Fabric chaincode endpoint.
#[allow(dead_code)] // Future blockchain media recording integration
pub async fn submit_media_record(
    client: &Client,
    endpoint: &str,
    config: &FabricChaincodeConfig,
    record: &MediaRecordSubmission<'_>,
) -> Result<FabricTransactionReceipt, FabricClientError> {
    const FUNCTION: &str = "submitMediaRecord";
    let captured_at = record.validate()?;
    let nanos = captured_at.unix_timestamp_nanos();
    let captured_at_ms = u64::try_from(nanos / 1_000_000).expect("timestamp already validated");

    let request = FabricInvokeRequest {
        channel: config.channel(),
        chaincode: config.chaincode(),
        function: FUNCTION,
        payload: FabricMediaPayload {
            video_hash: record.video_hash,
            image_hash: record.image_hash,
            audio_hash: record.audio_hash,
            calibration_id: record.calibration_id,
            captured_at: record.captured_at,
            captured_at_ms,
        },
    };

    let response = client.post(endpoint).json(&request).send().await?;
    if !response.status().is_success() {
        let status = response.status().as_u16();
        let body = response.text().await.unwrap_or_default();
        return Err(FabricClientError::Rejected { status, body });
    }
    let receipt = response.json::<FabricTransactionReceipt>().await?;
    Ok(receipt)
}

/// Submits a sensitive operation audit trail to the configured Fabric chaincode endpoint.
pub async fn submit_audit_trail(
    client: &Client,
    endpoint: &str,
    config: &FabricChaincodeConfig,
    submission: &AuditTrailSubmission,
) -> Result<FabricTransactionReceipt, FabricClientError> {
    const FUNCTION: &str = "recordAuditTrail";
    submission.validate()?;
    let request = FabricAuditTrailRequest {
        channel: config.channel().to_owned(),
        chaincode: config.chaincode().to_owned(),
        function: FUNCTION.to_owned(),
        media_hash: submission.media_hash.clone(),
        session_id: submission.session_id.clone(),
        audit_proof: submission.audit_proof.clone(),
        attested_at_ms: submission.audit_proof.attested_unix_ms,
    };

    let response = client.post(endpoint).json(&request).send().await?;
    if !response.status().is_success() {
        let status = response.status().as_u16();
        let body = response.text().await.unwrap_or_default();
        return Err(FabricClientError::Rejected { status, body });
    }
    let receipt = response.json::<FabricTransactionReceipt>().await?;
    Ok(receipt)
}
