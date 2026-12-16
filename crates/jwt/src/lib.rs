#![forbid(unsafe_code)]
#![deny(warnings)]
#![deny(clippy::all, clippy::pedantic, clippy::nursery)]
#![allow(clippy::module_name_repetitions)]

//! Aunsorm JWT/JWKS ve JTI store bileşeni: Ed25519 (`EdDSA`) ve `ML-DSA-65` (FIPS 204) imzaları.

pub mod calibration_v2;
mod claims;
mod error;
mod jti;
mod jwe;
mod jwk;
mod mldsa;
// mod rng; // DEPRECATED: Use aunsorm-core::AunsormNativeRng instead
mod signer;
mod verifier;

// Re-export sealed RNG from aunsorm-core
pub use aunsorm_core::AunsormNativeRng;

/// Create a new Aunsorm native RNG instance
#[must_use]
pub fn create_aunsorm_rng() -> AunsormNativeRng {
    AunsormNativeRng::new()
}

pub use claims::{Audience, Claims};
pub use error::{JwtError, Result};
pub use jti::{InMemoryJtiStore, JtiStore};
pub use jwe::{CalibrationDescriptor, HybridJwe, JweProtectedHeader};
pub use jwk::{Ed25519KeyPair, Ed25519PublicKey, Jwk, Jwks, VerificationKey};
pub use mldsa::{
    MlDsa65KeyPair, MlDsa65PublicKey, AKP_KTY, ML_DSA_65_ALG, ML_DSA_65_PUBLIC_KEY_LEN,
    ML_DSA_65_SIGNATURE_LEN,
};
// pub use rng::{create_aunsorm_rng, AunsormNativeRng}; // Now re-exported from aunsorm-core above
pub use signer::JwtSigner;
#[cfg(feature = "kms")]
pub use signer::KmsJwtSigner;
pub use verifier::{JwtVerifier, VerificationOptions};

#[cfg(feature = "sqlite")]
pub use jti::SqliteJtiStore;

#[cfg(test)]
mod tests;
