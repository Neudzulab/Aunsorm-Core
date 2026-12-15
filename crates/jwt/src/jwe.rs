use aunsorm_core::{calibration::Calibration, salts::Salts};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use rand_core::{CryptoRng, RngCore};
use serde::{Deserialize, Serialize};

use crate::{
    error::{JwtError, Result},
    jwk::{Ed25519KeyPair, Ed25519PublicKey},
};

const RETIRED_JWE_ALGORITHM: &str = "Ed25519-XC20P";

fn retired_jwe<T>() -> Result<T> {
    Err(JwtError::UnsupportedAlgorithm(
        RETIRED_JWE_ALGORITHM.to_owned(),
    ))
}

/// Kalibrasyon metadatasını taşıyan descriptor.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CalibrationDescriptor {
    #[serde(rename = "calibration_id")]
    pub calibration_id: String,
    #[serde(rename = "calibration_fingerprint")]
    pub calibration_fingerprint: String,
    #[serde(rename = "salt_calibration")]
    pub salt_calibration: String,
    #[serde(rename = "salt_chain")]
    pub salt_chain: String,
    #[serde(rename = "salt_coord")]
    pub salt_coord: String,
}

impl CalibrationDescriptor {
    /// Kalibrasyon ve salt verilerinden descriptor üretir.
    #[must_use]
    pub fn from_parts(calibration: &Calibration, salts: &Salts) -> Self {
        Self {
            calibration_id: calibration.id.as_str().to_owned(),
            calibration_fingerprint: calibration.fingerprint_b64(),
            salt_calibration: URL_SAFE_NO_PAD.encode(salts.calibration()),
            salt_chain: URL_SAFE_NO_PAD.encode(salts.chain()),
            salt_coord: URL_SAFE_NO_PAD.encode(salts.coord()),
        }
    }
}

/// JWE protected header içeriği.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JweProtectedHeader {
    pub alg: String,
    pub enc: String,
    pub typ: String,
    pub kid: String,
    #[serde(rename = "apu")]
    pub calibration: CalibrationDescriptor,
}

impl JweProtectedHeader {
    /// Kalibrasyon bilgisiyle yeni protected header oluşturur.
    #[must_use]
    pub fn new(kid: impl Into<String>, calibration: &Calibration, salts: &Salts) -> Self {
        Self {
            alg: RETIRED_JWE_ALGORITHM.to_owned(),
            enc: "XC20P".to_string(),
            typ: "JWE".to_string(),
            kid: kid.into(),
            calibration: CalibrationDescriptor::from_parts(calibration, salts),
        }
    }
}

/// Historical envelope representation for inspection only.
///
/// The legacy format no longer supports encryption or decryption. Inspecting
/// an envelope does not authenticate it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HybridJwe {
    pub protected: String,
    pub nonce: String,
    pub ciphertext: String,
    pub tag: String,
    pub signature: String,
}

impl HybridJwe {
    /// Parses the untrusted protected header without authenticating it.
    ///
    /// # Errors
    /// Base64 çözülememesi veya JSON serileştirmesi başarısız olduğunda hata döner.
    pub fn protected_header(&self) -> Result<JweProtectedHeader> {
        let data = URL_SAFE_NO_PAD.decode(&self.protected)?;
        Ok(serde_json::from_slice(&data)?)
    }

    /// Legacy encryption is not supported.
    ///
    /// # Errors
    /// Always returns [`JwtError::UnsupportedAlgorithm`].
    pub fn encrypt_with_calibration_text(
        _payload: &[u8],
        _key_pair: &Ed25519KeyPair,
        _org_salt: &[u8],
        _calibration_note: &str,
        _salts: &Salts,
    ) -> Result<Self> {
        retired_jwe()
    }

    /// Legacy encryption is not supported.
    ///
    /// # Errors
    /// Always returns [`JwtError::UnsupportedAlgorithm`].
    pub fn encrypt(
        _payload: &[u8],
        _key_pair: &Ed25519KeyPair,
        _calibration: &Calibration,
        _salts: &Salts,
    ) -> Result<Self> {
        retired_jwe()
    }

    /// Legacy encryption is not supported. The random source is not used.
    ///
    /// # Errors
    /// Always returns [`JwtError::UnsupportedAlgorithm`].
    pub fn encrypt_with_rng(
        _payload: &[u8],
        _key_pair: &Ed25519KeyPair,
        _calibration: &Calibration,
        _salts: &Salts,
        _rng: &mut (impl CryptoRng + RngCore),
    ) -> Result<Self> {
        retired_jwe()
    }

    /// Legacy decryption is not supported.
    ///
    /// # Errors
    /// Always returns [`JwtError::UnsupportedAlgorithm`].
    pub fn decrypt(
        &self,
        _verifying_key: &Ed25519PublicKey,
        _calibration: &Calibration,
        _salts: &Salts,
    ) -> Result<Vec<u8>> {
        retired_jwe()
    }

    /// Legacy decryption is not supported.
    ///
    /// # Errors
    /// Always returns [`JwtError::UnsupportedAlgorithm`].
    pub fn decrypt_with_calibration_text(
        &self,
        _verifying_key: &Ed25519PublicKey,
        _org_salt: &[u8],
        _calibration_note: &str,
        _salts: &Salts,
    ) -> Result<Vec<u8>> {
        retired_jwe()
    }
}
