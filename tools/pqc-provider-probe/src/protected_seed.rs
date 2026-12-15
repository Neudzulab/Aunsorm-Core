//! Isolated authenticated storage candidate; not a production KMS.
use std::fmt;

use aes_gcm::{aead::AeadInPlace, Aes256Gcm, KeyInit, Nonce, Tag};
#[cfg(test)]
use rand_core::TryRng;
use zeroize::Zeroizing;

#[cfg(test)]
use crate::NativeRngBridge;
use crate::{SeedAlgorithm, SeedKey, SEED_FORMAT};

const DOMAIN: &[u8] = b"Aunsorm/ML-KEM/seed-record/v1/AES-256-GCM";
const RECORD_LEN: usize = 92;

/// Trusted record metadata. IDs are opaque fixed-width bytes, not text.
/// The caller must enforce tenant authorization and current generation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RecordContext {
    pub tenant_id: [u8; 16],
    pub recipient_id: [u8; 16],
    pub wrapping_key_id: [u8; 16],
    pub generation: u64,
    pub algorithm: SeedAlgorithm,
}

/// Fixed nonce (12), encrypted seed (64), detached tag (16).
/// Store only with the versioned metadata and authenticated recipient record.
/// No variable-length parser or automatic legacy fallback.
#[derive(Clone)]
pub struct ProtectedSeed {
    bytes: [u8; RECORD_LEN],
}

impl fmt::Debug for ProtectedSeed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ProtectedSeed { bytes: [REDACTED] }")
    }
}

impl ProtectedSeed {
    /// Load exactly one fixed-width encrypted record. Authentication is
    /// deferred to open_seed; constructing this value establishes no trust.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; RECORD_LEN]) -> Self {
        Self { bytes }
    }

    /// Export encrypted storage bytes, never the plaintext seed.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; RECORD_LEN] {
        &self.bytes
    }
}

/// No secret material is included in errors.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecordError {
    Entropy,
    InvalidRecord,
}

impl fmt::Display for RecordError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Entropy => "seed-record nonce generation failed",
            Self::InvalidRecord => "invalid or unauthenticated seed record",
        })
    }
}

impl std::error::Error for RecordError {}

fn associated_data(ctx: &RecordContext, public: &[u8]) -> Result<Vec<u8>, RecordError> {
    let (suite, expected_len) = match ctx.algorithm {
        SeedAlgorithm::MlKem768 => (1_u8, 1184),
        SeedAlgorithm::MlKem1024 => (2_u8, 1568),
    };
    if public.len() != expected_len || ctx.generation == 0 {
        return Err(RecordError::InvalidRecord);
    }
    // Canonical domain + suite + fixed IDs + big-endian generation + public
    // key of suite-defined length. No ambiguous delimiter concatenation.
    let mut aad = Vec::with_capacity(DOMAIN.len() + 1 + 48 + 8 + expected_len);
    aad.extend_from_slice(DOMAIN);
    aad.push(suite);
    aad.extend_from_slice(&ctx.tenant_id);
    aad.extend_from_slice(&ctx.recipient_id);
    aad.extend_from_slice(&ctx.wrapping_key_id);
    aad.extend_from_slice(&ctx.generation.to_be_bytes());
    aad.extend_from_slice(public);
    Ok(aad)
}

// Envelope fixtures only. External candidate writers must use SeedLedger.
#[cfg(test)]
fn seal_seed(
    key: &SeedKey,
    ctx: &RecordContext,
    wrapping_key: &[u8; 32],
    rng: &mut NativeRngBridge,
) -> Result<ProtectedSeed, RecordError> {
    if key.algorithm() != ctx.algorithm {
        return Err(RecordError::InvalidRecord);
    }
    let mut nonce = [0_u8; 12];
    rng.try_fill_bytes(&mut nonce)
        .map_err(|_| RecordError::Entropy)?;
    seal_with_reserved_nonce(key, ctx, wrapping_key, nonce)
}

// Internal only: the ledger commits the reservation before using this path.
// Never expose arbitrary nonce selection as an external API.
pub(crate) fn seal_with_reserved_nonce(
    key: &SeedKey,
    ctx: &RecordContext,
    wrapping_key: &[u8; 32],
    nonce: [u8; 12],
) -> Result<ProtectedSeed, RecordError> {
    if key.algorithm() != ctx.algorithm {
        return Err(RecordError::InvalidRecord);
    }
    let aad = associated_data(ctx, &key.public_key())?;
    let cipher = Aes256Gcm::new_from_slice(wrapping_key).map_err(|_| RecordError::InvalidRecord)?;
    let mut seed = key.export_seed();
    let tag = cipher
        .encrypt_in_place_detached(&Nonce::from(nonce), &aad, &mut seed[..])
        .map_err(|_| RecordError::InvalidRecord)?;
    let mut bytes = [0_u8; RECORD_LEN];
    bytes[..12].copy_from_slice(&nonce);
    bytes[12..76].copy_from_slice(&seed[..]);
    bytes[76..].copy_from_slice(&tag);
    Ok(ProtectedSeed { bytes })
}

/// Authenticate the entire seed before reconstructing the ML-KEM key.
///
/// All expected metadata and public key must come from trusted, current
/// records. Valid old records are not automatically revoked by AES-GCM.
///
/// # Errors
/// Rejects invalid metadata, authentication failure or seed/public mismatch.
pub fn open_seed(
    record: &ProtectedSeed,
    expected: &RecordContext,
    expected_public: &[u8],
    wrapping_key: &[u8; 32],
) -> Result<SeedKey, RecordError> {
    let aad = associated_data(expected, expected_public)?;
    let cipher = Aes256Gcm::new_from_slice(wrapping_key).map_err(|_| RecordError::InvalidRecord)?;
    let mut nonce = [0_u8; 12];
    nonce.copy_from_slice(&record.bytes[..12]);
    let mut tag = [0_u8; 16];
    tag.copy_from_slice(&record.bytes[76..]);
    let mut seed = Zeroizing::new([0_u8; 64]);
    seed.copy_from_slice(&record.bytes[12..76]);
    cipher
        .decrypt_in_place_detached(&Nonce::from(nonce), &aad, &mut seed[..], &Tag::from(tag))
        .map_err(|_| RecordError::InvalidRecord)?;
    SeedKey::import(SEED_FORMAT, expected.algorithm, &seed[..], expected_public)
        .map_err(|_| RecordError::InvalidRecord)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{try_encapsulate_1024, try_encapsulate_768};
    use ml_kem::{ml_kem_1024, ml_kem_768, Key};

    fn exercise(algorithm: SeedAlgorithm, other: SeedAlgorithm) {
        let mut rng = NativeRngBridge::try_new().unwrap();
        let mut wrap = Zeroizing::new([0_u8; 32]);
        rng.try_fill_bytes(&mut wrap[..]).unwrap();
        let key = SeedKey::generate(algorithm, &mut rng).unwrap();
        let public = key.public_key();
        let ctx = RecordContext {
            tenant_id: [1; 16],
            recipient_id: [2; 16],
            wrapping_key_id: [3; 16],
            generation: 1,
            algorithm,
        };
        let record = seal_seed(&key, &ctx, &wrap, &mut rng).unwrap();
        let second = seal_seed(&key, &ctx, &wrap, &mut rng).unwrap();
        assert_ne!(&record.as_bytes()[..12], &second.as_bytes()[..12]);
        assert_eq!(format!("{record:?}"), "ProtectedSeed { bytes: [REDACTED] }");
        let restored = open_seed(
            &ProtectedSeed::from_bytes(*record.as_bytes()),
            &ctx,
            &public,
            &wrap,
        )
        .unwrap();
        assert!(restored.export_seed()[..] == key.export_seed()[..]);
        let (ct, shared) = match algorithm {
            SeedAlgorithm::MlKem768 => {
                let ek = ml_kem_768::EncapsulationKey::new(
                    &Key::<ml_kem_768::EncapsulationKey>::try_from(public.as_slice()).unwrap(),
                )
                .unwrap();
                let (ct, shared) = try_encapsulate_768(&ek, &mut rng).unwrap();
                (ct.to_vec(), shared)
            }
            SeedAlgorithm::MlKem1024 => {
                let ek = ml_kem_1024::EncapsulationKey::new(
                    &Key::<ml_kem_1024::EncapsulationKey>::try_from(public.as_slice()).unwrap(),
                )
                .unwrap();
                let (ct, shared) = try_encapsulate_1024(&ek, &mut rng).unwrap();
                (ct.to_vec(), shared)
            }
        };
        let received = restored.decapsulate(&ct).unwrap();
        assert!(received[..] == shared[..]);

        // Every byte of nonce, encrypted d and z, and tag is authenticated.
        for i in 0..RECORD_LEN {
            let mut bytes = *record.as_bytes();
            bytes[i] ^= 1;
            assert!(matches!(
                open_seed(&ProtectedSeed::from_bytes(bytes), &ctx, &public, &wrap),
                Err(RecordError::InvalidRecord)
            ), "tamper byte {i}");
        }
        let mut wrong_wrap = Zeroizing::new(*wrap);
        wrong_wrap[0] ^= 1;
        assert!(open_seed(&record, &ctx, &public, &wrong_wrap).is_err());
        let mut wrong_public = public.clone();
        wrong_public[0] ^= 1;
        assert!(open_seed(&record, &ctx, &wrong_public, &wrap).is_err());
        assert!(open_seed(&record, &ctx, &public[..1], &wrap).is_err());
        for changed in [
            RecordContext { tenant_id: [9; 16], ..ctx },
            RecordContext { recipient_id: [9; 16], ..ctx },
            RecordContext { wrapping_key_id: [9; 16], ..ctx },
            RecordContext { generation: 2, ..ctx },
            RecordContext { generation: 0, ..ctx },
            RecordContext { algorithm: other, ..ctx },
        ] {
            assert!(open_seed(&record, &changed, &public, &wrap).is_err());
        }
        assert!(seal_seed(
            &key,
            &RecordContext { algorithm: other, ..ctx },
            &wrap,
            &mut rng,
        )
        .is_err());

        // A valid tag does not replace seed/public-key identity verification.
        let another = SeedKey::generate(algorithm, &mut rng).unwrap();
        let mut payload = another.export_seed();
        let aad = associated_data(&ctx, &public).unwrap();
        let mut nonce = [0_u8; 12];
        rng.try_fill_bytes(&mut nonce).unwrap();
        let cipher = Aes256Gcm::new_from_slice(&wrap[..]).unwrap();
        let tag = cipher.encrypt_in_place_detached(
            &Nonce::from(nonce), &aad, &mut payload[..],
        ).unwrap();
        let mut bytes = [0_u8; RECORD_LEN];
        bytes[..12].copy_from_slice(&nonce);
        bytes[12..76].copy_from_slice(&payload[..]);
        bytes[76..].copy_from_slice(&tag);
        assert!(open_seed(&ProtectedSeed::from_bytes(bytes), &ctx, &public, &wrap).is_err());
    }

    #[test]
    fn protected_seed_768() {
        exercise(SeedAlgorithm::MlKem768, SeedAlgorithm::MlKem1024);
    }

    #[test]
    fn protected_seed_1024() {
        exercise(SeedAlgorithm::MlKem1024, SeedAlgorithm::MlKem768);
    }
}
