//! Experimental protected ML-KEM seed boundary. Reading is always available
//! with `kms-mlkem-seed`; generating a new wrapped seed needs
//! `kms-mlkem-seed-provision`.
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

fn record_aad(expected: &MlKemSeedContext, expected_public: &[u8]) -> Result<(Vec<u8>, u8)> {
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
    Ok((aad, suite))
}

pub fn open(
    record: &[u8; 92],
    expected: &MlKemSeedContext,
    expected_public: &[u8],
    wrapping_key: &[u8],
) -> Result<SeedKey> {
    let (aad, _) = record_aad(expected, expected_public)?;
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

/// `sha256:` followed by the lowercase hex SHA-256 of the encoded ML-KEM
/// encapsulation (public) key. This is an identifier, not an authorization.
#[cfg(feature = "kms-mlkem-seed-provision")]
pub fn mlkem_public_key_ref(public_key: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    format!("sha256:{}", hex::encode(Sha256::digest(public_key)))
}

/// Result of [`crate::KmsClient::provision_mlkem_seed`]: only the wrapped
/// 92-byte record and public data. The raw seed is never part of this value.
#[cfg(feature = "kms-mlkem-seed-provision")]
#[derive(Clone, PartialEq, Eq)]
pub struct ProvisionedMlKemSeed {
    pub(crate) context: MlKemSeedContext,
    pub(crate) record: [u8; 92],
    pub(crate) public_key: Vec<u8>,
    pub(crate) key_ref: String,
}

#[cfg(feature = "kms-mlkem-seed-provision")]
impl ProvisionedMlKemSeed {
    /// Seed metadata the record is bound to.
    pub const fn context(&self) -> &MlKemSeedContext {
        &self.context
    }

    /// Version-one wrapped seed record (nonce || AES-256-GCM ciphertext || tag).
    pub const fn wrapped_record(&self) -> &[u8; 92] {
        &self.record
    }

    /// Encoded ML-KEM encapsulation key.
    pub fn public_key(&self) -> &[u8] {
        &self.public_key
    }

    /// [`mlkem_public_key_ref`] of [`Self::public_key`].
    pub fn key_ref(&self) -> &str {
        &self.key_ref
    }
}

#[cfg(feature = "kms-mlkem-seed-provision")]
impl std::fmt::Debug for ProvisionedMlKemSeed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProvisionedMlKemSeed")
            .field("generation", &self.context.generation)
            .field("algorithm", &self.context.algorithm)
            .field("key_ref", &self.key_ref)
            .field("wrapped_record", &"[92 bytes]")
            .finish_non_exhaustive()
    }
}

/// Generate a fresh seed with the sealed native RNG, wrap it under the
/// dedicated local key and verify the record reopens before returning it.
/// The plaintext seed only exists in `Zeroizing` buffers inside this call.
#[cfg(feature = "kms-mlkem-seed-provision")]
pub fn provision(context: &MlKemSeedContext, wrapping_key: &[u8]) -> Result<ProvisionedMlKemSeed> {
    use aunsorm_pqc::experimental_mlkem::NativeRngBridge;
    use rand_core::RngCore as _;

    let entropy = || KmsError::Crypto("ML-KEM seed provisioning entropy unavailable".into());
    if context.generation == 0 {
        return Err(invalid_record());
    }
    let cipher = Aes256Gcm::new_from_slice(wrapping_key).map_err(|_| invalid_record())?;
    let mut rng = NativeRngBridge::try_new().map_err(|_| entropy())?;
    let key = SeedKey::generate(context.algorithm, &mut rng).map_err(|_| entropy())?;
    let public_key = key.public_key();
    let (aad, _) = record_aad(context, &public_key)?;
    let mut nonce = [0_u8; 12];
    crate::AunsormNativeRng::try_new()
        .and_then(|mut native| native.try_fill_bytes(&mut nonce))
        .map_err(|_| entropy())?;
    let mut seed = key.export_seed();
    drop(key);
    let tag = cipher
        .encrypt_in_place_detached(&Nonce::from(nonce), &aad, &mut seed[..])
        .map_err(|_| KmsError::Crypto("ML-KEM seed wrapping failed".into()))?;
    let mut record = [0_u8; 92];
    record[..12].copy_from_slice(&nonce);
    record[12..76].copy_from_slice(&seed[..]);
    record[76..].copy_from_slice(&tag);
    drop(seed);
    // Self-check through the same reader used for every later open.
    drop(open(&record, context, &public_key, wrapping_key)?);
    let key_ref = mlkem_public_key_ref(&public_key);
    Ok(ProvisionedMlKemSeed {
        context: *context,
        record,
        public_key,
        key_ref,
    })
}
