//! Experimental seed-key lifecycle. Not an authenticated storage format.

use std::fmt;

use ml_kem::{ml_kem_1024, ml_kem_768, Decapsulate, Generate, KeyExport, Seed, SharedKey};
use zeroize::Zeroizing;

use super::NativeRngBridge;

/// Candidate storage metadata label, not a wire protocol version.
pub const SEED_FORMAT: &str = "aunsorm-ml-kem-seed-v1";

/// Explicit algorithm identity; both suites use 64-byte seeds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SeedAlgorithm {
    MlKem768,
    MlKem1024,
}

impl SeedAlgorithm {
    const fn public_key_len(self) -> usize {
        match self {
            Self::MlKem768 => 1184,
            Self::MlKem1024 => 1568,
        }
    }
}

/// Errors contain no key bytes or shared secrets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SeedKeyError {
    UnsupportedFormat,
    InvalidSeedLength,
    InvalidPublicKeyLength,
    PublicKeyMismatch,
    InvalidCiphertextLength,
}

impl fmt::Display for SeedKeyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::UnsupportedFormat => "unsupported seed key format",
            Self::InvalidSeedLength => "invalid seed key length",
            Self::InvalidPublicKeyLength => "invalid expected public key length",
            Self::PublicKeyMismatch => "seed does not match expected public key",
            Self::InvalidCiphertextLength => "invalid ciphertext length",
        })
    }
}

impl std::error::Error for SeedKeyError {}

// Box the prepared keys to avoid a large enum on the caller's stack.
// Upstream zeroize is enabled; this does not prove erasure of every copy.
enum PreparedKey {
    MlKem768(Box<ml_kem_768::DecapsulationKey>),
    MlKem1024(Box<ml_kem_1024::DecapsulationKey>),
}

/// Candidate private key with a fixed suite and redacted `Debug`.
/// No `Serialize`, `Deserialize`, `Clone`, or automatic expanded-key import.
pub struct SeedKey {
    inner: PreparedKey,
}

impl fmt::Debug for SeedKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SeedKey")
            .field("algorithm", &self.algorithm())
            .field("format", &SEED_FORMAT)
            .field("inner", &"[REDACTED]")
            .finish()
    }
}

impl SeedKey {
    /// Generate a new recipient key through the fallible native RNG bridge.
    ///
    /// # Errors
    /// Propagates RNG errors without returning a key.
    pub fn generate(
        algorithm: SeedAlgorithm,
        rng: &mut NativeRngBridge,
    ) -> Result<Self, rand_core_06::Error> {
        let inner = match algorithm {
            SeedAlgorithm::MlKem768 => PreparedKey::MlKem768(Box::new(
                ml_kem_768::DecapsulationKey::try_generate_from_rng(rng)?,
            )),
            SeedAlgorithm::MlKem1024 => PreparedKey::MlKem1024(Box::new(
                ml_kem_1024::DecapsulationKey::try_generate_from_rng(rng)?,
            )),
        };
        Ok(Self { inner })
    }

    /// Restore a seed key using explicitly selected format and suite.
    ///
    /// The expected public key must come from an independently authenticated
    /// recipient record, not from the same untrusted import. The caller must
    /// protect the seed at rest and in transit. This API does not authenticate
    /// metadata, authorize a rotation, or convert expanded keys.
    /// Public-key matching does not authenticate the implicit-rejection seed
    /// component `z`; protect the entire secret record independently.
    ///
    /// # Errors
    /// Rejects unknown formats, incorrect lengths, or public key mismatches.
    pub fn import(
        format: &str,
        algorithm: SeedAlgorithm,
        bytes: &[u8],
        expected_public: &[u8],
    ) -> Result<Self, SeedKeyError> {
        if format != SEED_FORMAT {
            return Err(SeedKeyError::UnsupportedFormat);
        }
        if bytes.len() != 64 {
            return Err(SeedKeyError::InvalidSeedLength);
        }
        if expected_public.len() != algorithm.public_key_len() {
            return Err(SeedKeyError::InvalidPublicKeyLength);
        }
        let seed =
            Zeroizing::new(Seed::try_from(bytes).map_err(|_| SeedKeyError::InvalidSeedLength)?);
        let inner = match algorithm {
            SeedAlgorithm::MlKem768 => {
                let key = ml_kem_768::DecapsulationKey::from_seed(*seed);
                PreparedKey::MlKem768(Box::new(key))
            }
            SeedAlgorithm::MlKem1024 => {
                let key = ml_kem_1024::DecapsulationKey::from_seed(*seed);
                PreparedKey::MlKem1024(Box::new(key))
            }
        };
        let key = Self { inner };
        // Public data only; no secret equality or early-exit secret comparison.
        if key.public_key().as_slice() != expected_public {
            return Err(SeedKeyError::PublicKeyMismatch);
        }
        Ok(key)
    }

    /// The selected suite cannot change for this key.
    #[must_use]
    pub const fn algorithm(&self) -> SeedAlgorithm {
        match &self.inner {
            PreparedKey::MlKem768(_) => SeedAlgorithm::MlKem768,
            PreparedKey::MlKem1024(_) => SeedAlgorithm::MlKem1024,
        }
    }

    /// Export the standardized public key bytes.
    #[must_use]
    pub fn public_key(&self) -> Vec<u8> {
        match &self.inner {
            PreparedKey::MlKem768(key) => key.encapsulation_key().to_bytes().to_vec(),
            PreparedKey::MlKem1024(key) => key.encapsulation_key().to_bytes().to_vec(),
        }
    }

    /// Explicit secret export for protected storage only.
    /// Never log or serialize this result into a public record.
    #[must_use]
    pub fn export_seed(&self) -> Zeroizing<Seed> {
        Zeroizing::new(match &self.inner {
            PreparedKey::MlKem768(key) => key.to_bytes(),
            PreparedKey::MlKem1024(key) => key.to_bytes(),
        })
    }

    /// Decapsulate with the prepared key. Incorrect lengths are rejected;
    /// same-length invalid ciphertexts retain ML-KEM implicit rejection.
    ///
    /// # Errors
    /// Returns an error for incorrect ciphertext length.
    pub fn decapsulate(&self, ciphertext: &[u8]) -> Result<Zeroizing<SharedKey>, SeedKeyError> {
        let shared = match &self.inner {
            PreparedKey::MlKem768(key) => {
                let ct = ml_kem_768::Ciphertext::try_from(ciphertext)
                    .map_err(|_| SeedKeyError::InvalidCiphertextLength)?;
                key.decapsulate(&ct)
            }
            PreparedKey::MlKem1024(key) => {
                let ct = ml_kem_1024::Ciphertext::try_from(ciphertext)
                    .map_err(|_| SeedKeyError::InvalidCiphertextLength)?;
                key.decapsulate(&ct)
            }
        };
        Ok(Zeroizing::new(shared))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::experimental_mlkem::{try_encapsulate_1024, try_encapsulate_768};
    use ml_kem::Key;

    fn roundtrip(algorithm: SeedAlgorithm) {
        let mut rng = NativeRngBridge::try_new().unwrap();
        let original = SeedKey::generate(algorithm, &mut rng).unwrap();
        let public = original.public_key();
        let seed = original.export_seed();
        let restored = SeedKey::import(SEED_FORMAT, algorithm, &seed[..], &public).unwrap();
        assert_eq!(restored.algorithm(), algorithm);
        assert_eq!(restored.public_key(), public);
        assert!(restored.export_seed()[..] == seed[..]);

        let (ciphertext, shared) = match algorithm {
            SeedAlgorithm::MlKem768 => {
                let encoded =
                    Key::<ml_kem_768::EncapsulationKey>::try_from(public.as_slice()).unwrap();
                let recipient = ml_kem_768::EncapsulationKey::new(&encoded).unwrap();
                let (ct, shared) = try_encapsulate_768(&recipient, &mut rng).unwrap();
                (ct.to_vec(), shared)
            }
            SeedAlgorithm::MlKem1024 => {
                let encoded =
                    Key::<ml_kem_1024::EncapsulationKey>::try_from(public.as_slice()).unwrap();
                let recipient = ml_kem_1024::EncapsulationKey::new(&encoded).unwrap();
                let (ct, shared) = try_encapsulate_1024(&recipient, &mut rng).unwrap();
                (ct.to_vec(), shared)
            }
        };
        let received = restored.decapsulate(&ciphertext).unwrap();
        assert!(received[..] == shared[..]);
        assert!(matches!(
            restored.decapsulate(&ciphertext[..1]),
            Err(SeedKeyError::InvalidCiphertextLength)
        ));

        let mut wrong_d = Zeroizing::new(*seed);
        wrong_d[0] ^= 1;
        assert!(matches!(
            SeedKey::import(SEED_FORMAT, algorithm, &wrong_d[..], &public),
            Err(SeedKeyError::PublicKeyMismatch)
        ));

        // z is not bound by the public key. This is why the entire private
        // record must be independently authenticated before import.
        let mut wrong_z = Zeroizing::new(*seed);
        wrong_z[32] ^= 1;
        let changed = SeedKey::import(SEED_FORMAT, algorithm, &wrong_z[..], &public).unwrap();
        assert_eq!(changed.public_key(), public);
        let mut corrupted = ciphertext;
        corrupted[0] ^= 1;
        let rejected = restored.decapsulate(&corrupted).unwrap();
        let different = changed.decapsulate(&corrupted).unwrap();
        assert!(rejected[..] != shared[..]);
        assert!(rejected[..] != different[..]);
    }

    #[test]
    fn seed_roundtrip_768_without_legacy() {
        roundtrip(SeedAlgorithm::MlKem768);
    }

    #[test]
    fn seed_roundtrip_1024_without_legacy() {
        roundtrip(SeedAlgorithm::MlKem1024);
    }
}
