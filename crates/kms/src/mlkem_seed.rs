//! Experimental read-only protected ML-KEM seed boundary.
use aes_gcm::{aead::AeadInPlace, Aes256Gcm, KeyInit, Nonce, Tag};
use aunsorm_pqc::experimental_mlkem::{SeedAlgorithm, SeedKey, SEED_FORMAT};
use zeroize::Zeroizing;

use crate::{KmsError, Result};

const DOMAIN: &[u8] = b"Aunsorm/ML-KEM/seed-record/v1/AES-256-GCM";

/// Trusted metadata for a version-one protected seed record.
/// The caller must independently authorize the tenant and recipient and
/// establish the current generation and wrapping-key identity.
///
/// ```
/// use aunsorm_kms::{MlKemSeedContext, SeedAlgorithm};
/// let context = MlKemSeedContext {
///     tenant_id: [1; 16],
///     recipient_id: [2; 16],
///     wrapping_key_id: [3; 16],
///     generation: 1,
///     algorithm: SeedAlgorithm::MlKem768,
/// };
/// assert_eq!(context.generation, 1);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MlKemSeedContext {
    pub tenant_id: [u8; 16],
    pub recipient_id: [u8; 16],
    pub wrapping_key_id: [u8; 16],
    pub generation: u64,
    pub algorithm: SeedAlgorithm,
}

pub fn invalid_record() -> KmsError {
    KmsError::Crypto("invalid or unauthenticated ML-KEM seed record".into())
}

pub fn open(
    record: &[u8; 92],
    expected: &MlKemSeedContext,
    expected_public: &[u8],
    wrapping_key: &[u8],
) -> Result<SeedKey> {
    let (suite, public_len) = match expected.algorithm {
        SeedAlgorithm::MlKem768 => (1_u8, 1184),
        SeedAlgorithm::MlKem1024 => (2_u8, 1568),
    };
    if expected.generation == 0 || expected_public.len() != public_len {
        return Err(invalid_record());
    }
    let mut aad = Vec::with_capacity(DOMAIN.len() + 1 + 48 + 8 + public_len);
    aad.extend_from_slice(DOMAIN);
    aad.push(suite);
    aad.extend_from_slice(&expected.tenant_id);
    aad.extend_from_slice(&expected.recipient_id);
    aad.extend_from_slice(&expected.wrapping_key_id);
    aad.extend_from_slice(&expected.generation.to_be_bytes());
    aad.extend_from_slice(expected_public);

    let cipher = Aes256Gcm::new_from_slice(wrapping_key).map_err(|_| invalid_record())?;
    let mut nonce = [0_u8; 12];
    nonce.copy_from_slice(&record[..12]);
    let mut tag = [0_u8; 16];
    tag.copy_from_slice(&record[76..]);
    let mut seed = Zeroizing::new([0_u8; 64]);
    seed.copy_from_slice(&record[12..76]);
    cipher
        .decrypt_in_place_detached(&Nonce::from(nonce), &aad, &mut seed[..], &Tag::from(tag))
        .map_err(|_| invalid_record())?;
    SeedKey::import(SEED_FORMAT, expected.algorithm, &seed[..], expected_public)
        .map_err(|_| invalid_record())
}
