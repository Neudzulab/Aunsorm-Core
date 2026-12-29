use std::collections::HashMap;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use ed25519_dalek::{SecretKey, SigningKey, VerifyingKey};
use rand_core::{CryptoRng, RngCore};
use serde::{Deserialize, Serialize};
use std::convert::TryFrom;
use zeroize::Zeroize;

use crate::error::{JwtError, Result};
use crate::mldsa::{MlDsa65PublicKey, AKP_KTY, ML_DSA_65_ALG};

/// Ed25519 anahtar çifti.
pub struct Ed25519KeyPair {
    kid: String,
    signing: SigningKey,
    verifying: VerifyingKey,
}

impl Clone for Ed25519KeyPair {
    fn clone(&self) -> Self {
        // Cloning the key itself avoids a plain, unerased copy of the seed.
        Self {
            kid: self.kid.clone(),
            signing: self.signing.clone(),
            verifying: self.verifying,
        }
    }
}

impl Ed25519KeyPair {
    /// Aunsorm native RNG ile rastgele Ed25519 anahtar çifti üretir.
    ///
    /// # Errors
    ///
    /// RNG'den seed alınırken veya seed doğrulanırken hata oluşursa `JwtError` döner.
    pub fn generate(kid: impl Into<String>) -> Result<Self> {
        use aunsorm_core::AunsormNativeRng;
        let mut rng = AunsormNativeRng::new();
        Self::generate_with_rng(kid, &mut rng)
    }

    /// Harici RNG ile anahtar üretir.
    ///
    /// # Errors
    ///
    /// RNG kaynaklı hatalar `from_seed` tarafından döndürülen hatalara aktarılır.
    pub fn generate_with_rng(
        kid: impl Into<String>,
        rng: &mut (impl CryptoRng + RngCore),
    ) -> Result<Self> {
        let mut seed = [0_u8; 32];
        rng.fill_bytes(&mut seed);
        Self::from_seed(kid, seed)
    }

    /// 32 baytlık seed'den anahtar oluşturur.
    ///
    /// # Errors
    ///
    /// Geçersiz bir Ed25519 gizli anahtarı sağlanırsa `JwtError::InvalidClaim` döner.
    pub fn from_seed(kid: impl Into<String>, mut seed: [u8; 32]) -> Result<Self> {
        let secret = SecretKey::try_from(&seed[..])
            .map_err(|_| JwtError::InvalidClaim("seed", "invalid ed25519 secret key"))?;
        seed.zeroize();
        let signing = SigningKey::from(&secret);
        let verifying = signing.verifying_key();
        Ok(Self {
            kid: kid.into(),
            signing,
            verifying,
        })
    }

    /// Anahtar kimliğini döndürür.
    #[must_use]
    pub fn kid(&self) -> &str {
        &self.kid
    }

    /// İmza anahtarını döndürür.
    #[must_use]
    #[allow(clippy::missing_const_for_fn)]
    pub fn signing_key(&self) -> &SigningKey {
        &self.signing
    }

    /// Doğrulama anahtarını döndürür.
    #[must_use]
    #[allow(clippy::missing_const_for_fn)]
    pub fn verifying_key(&self) -> &VerifyingKey {
        &self.verifying
    }

    /// Public anahtarı döndürür.
    #[must_use]
    pub fn public_key(&self) -> Ed25519PublicKey {
        Ed25519PublicKey {
            kid: self.kid.clone(),
            verifying: self.verifying,
        }
    }

    /// JWK olarak dışa aktarır.
    #[must_use]
    #[allow(clippy::missing_const_for_fn)]
    pub fn to_jwk(&self) -> Jwk {
        self.public_key().to_jwk()
    }
}

/// Ed25519 doğrulama anahtarı.
#[derive(Clone, Debug)]
pub struct Ed25519PublicKey {
    kid: String,
    verifying: VerifyingKey,
}

impl Ed25519PublicKey {
    /// Anahtar kimliği.
    #[must_use]
    pub fn kid(&self) -> &str {
        &self.kid
    }

    /// Doğrulama anahtarı.
    #[must_use]
    #[allow(clippy::missing_const_for_fn)]
    pub fn verifying_key(&self) -> &VerifyingKey {
        &self.verifying
    }

    /// JWK çıktısı.
    #[must_use]
    #[allow(clippy::missing_const_for_fn)]
    pub fn to_jwk(&self) -> Jwk {
        Jwk {
            kid: self.kid.clone(),
            kty: "OKP".to_string(),
            crv: "Ed25519".to_string(),
            alg: "EdDSA".to_string(),
            x: URL_SAFE_NO_PAD.encode(self.verifying.as_bytes()),
            pub_key: String::new(),
        }
    }

    /// JWK'tan doğrulama anahtarı oluşturur.
    ///
    /// # Errors
    ///
    /// Anahtar alanları beklenen formatta değilse `JwtError::UnsupportedAlgorithm`
    /// veya `JwtError::InvalidClaim` döner.
    pub fn from_jwk(value: &Jwk) -> Result<Self> {
        if value.kty != "OKP" || value.crv != "Ed25519" || value.alg != "EdDSA" {
            return Err(JwtError::UnsupportedAlgorithm(value.crv.clone()));
        }
        if !value.pub_key.is_empty() {
            return Err(JwtError::InvalidClaim(
                "jwk",
                "unexpected AKP member on OKP key",
            ));
        }
        let mut buf = [0_u8; 32];
        let decoded = URL_SAFE_NO_PAD.decode(&value.x)?;
        if decoded.len() != buf.len() {
            return Err(JwtError::InvalidClaim("x", "invalid length"));
        }
        buf.copy_from_slice(&decoded);
        let verifying = VerifyingKey::from_bytes(&buf)
            .map_err(|_| JwtError::InvalidClaim("x", "invalid key"))?;
        // A small-order point verifies forged signatures for any message.
        if verifying.is_weak() {
            return Err(JwtError::InvalidClaim("x", "weak key"));
        }
        Ok(Self {
            kid: value.kid.clone(),
            verifying,
        })
    }
}

/// Tekil JWK.
///
/// Ed25519 keys use `kty: "OKP"`, `crv` and `x`. ML-DSA-65 keys use
/// `kty: "AKP"` and `pub`; empty members are not serialized.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Jwk {
    #[serde(rename = "kid")]
    pub kid: String,
    #[serde(rename = "kty")]
    pub kty: String,
    #[serde(rename = "crv", default, skip_serializing_if = "String::is_empty")]
    pub crv: String,
    #[serde(rename = "alg")]
    pub alg: String,
    #[serde(rename = "x", default, skip_serializing_if = "String::is_empty")]
    pub x: String,
    /// `pub` member of an `AKP` (ML-DSA) key.
    #[serde(rename = "pub", default, skip_serializing_if = "String::is_empty")]
    pub pub_key: String,
}

impl From<Ed25519PublicKey> for Jwk {
    fn from(value: Ed25519PublicKey) -> Self {
        value.to_jwk()
    }
}

/// JWKS koleksiyonu.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Jwks {
    pub keys: Vec<Jwk>,
}

impl Jwks {
    /// Ed25519 anahtarlarının map yapısını döndürür.
    ///
    /// ML-DSA (`kty: "AKP"`) anahtarları atlanır; bunlar için
    /// [`Jwks::to_verification_keys`] kullanılır.
    ///
    /// # Errors
    ///
    /// JWKS içindeki OKP anahtarları geçerli Ed25519 parametreleri değilse hata döner.
    pub fn to_map(&self) -> Result<HashMap<String, Ed25519PublicKey>> {
        let mut map = HashMap::with_capacity(self.keys.len());
        for jwk in self.keys.iter().filter(|jwk| jwk.kty != AKP_KTY) {
            let key = Ed25519PublicKey::from_jwk(jwk)?;
            map.insert(jwk.kid.clone(), key);
        }
        Ok(map)
    }

    /// All verification keys (Ed25519 and ML-DSA-65), in JWKS order.
    ///
    /// # Errors
    ///
    /// Any key that is not a valid Ed25519 or ML-DSA-65 JWK, or a `kid` that
    /// appears more than once.
    pub fn to_verification_keys(&self) -> Result<Vec<VerificationKey>> {
        let mut seen = std::collections::HashSet::with_capacity(self.keys.len());
        self.keys
            .iter()
            .map(|jwk| {
                if !seen.insert(jwk.kid.as_str()) {
                    return Err(JwtError::InvalidClaim("kid", "duplicate kid in JWKS"));
                }
                if jwk.kty == AKP_KTY {
                    MlDsa65PublicKey::from_jwk(jwk).map(VerificationKey::MlDsa65)
                } else {
                    Ed25519PublicKey::from_jwk(jwk).map(VerificationKey::Ed25519)
                }
            })
            .collect()
    }
}

/// A JWS verification key of any supported algorithm.
#[derive(Clone, Debug)]
pub enum VerificationKey {
    /// `alg: "EdDSA"`.
    Ed25519(Ed25519PublicKey),
    /// `alg: "ML-DSA-65"`.
    MlDsa65(MlDsa65PublicKey),
}

impl VerificationKey {
    /// Key id.
    #[must_use]
    pub fn kid(&self) -> &str {
        match self {
            Self::Ed25519(key) => key.kid(),
            Self::MlDsa65(key) => key.kid(),
        }
    }

    /// The only JWS `alg` this key accepts.
    #[must_use]
    pub const fn alg(&self) -> &'static str {
        match self {
            Self::Ed25519(_) => "EdDSA",
            Self::MlDsa65(_) => ML_DSA_65_ALG,
        }
    }

    /// JWK form.
    #[must_use]
    pub fn to_jwk(&self) -> Jwk {
        match self {
            Self::Ed25519(key) => key.to_jwk(),
            Self::MlDsa65(key) => key.to_jwk(),
        }
    }
}

impl From<Ed25519PublicKey> for VerificationKey {
    fn from(value: Ed25519PublicKey) -> Self {
        Self::Ed25519(value)
    }
}

impl From<MlDsa65PublicKey> for VerificationKey {
    fn from(value: MlDsa65PublicKey) -> Self {
        Self::MlDsa65(value)
    }
}
