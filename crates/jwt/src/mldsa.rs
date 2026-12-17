//! ML-DSA-65 (FIPS 204) keys for JWS.
//!
//! JOSE representation follows the IETF "ML-DSA for JOSE and COSE" draft:
//! JWS `alg` is `ML-DSA-65`; the JWK uses `kty: "AKP"`, `alg: "ML-DSA-65"` and
//! `pub` (base64url of the 1952-byte encoded public key). Signatures are
//! pure ML-DSA over the JWS signing input with an empty context string, using
//! the hedged (randomized) variant of ML-DSA.Sign (FIPS 204 Algorithm 2, the
//! recommended default): fresh `rnd` from `AunsormNativeRng` for every signature.

use aunsorm_core::AunsormNativeRng;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use ml_dsa::{EncodedSignature, EncodedVerifyingKey, MlDsa65, Signature, SigningKey, VerifyingKey};
use rand_core::{CryptoRng, RngCore};
use zeroize::{Zeroize, Zeroizing};

use crate::error::{JwtError, Result};
use crate::jwk::Jwk;

/// JWS `alg` value for ML-DSA-65.
pub const ML_DSA_65_ALG: &str = "ML-DSA-65";
/// JWK `kty` for algorithm key pairs (ML-DSA).
pub const AKP_KTY: &str = "AKP";
/// Encoded ML-DSA-65 public key length in bytes.
pub const ML_DSA_65_PUBLIC_KEY_LEN: usize = 1952;
/// Encoded ML-DSA-65 signature length in bytes.
pub const ML_DSA_65_SIGNATURE_LEN: usize = 3309;

/// ML-DSA-65 signing key pair with a key id.
pub struct MlDsa65KeyPair {
    kid: String,
    signing: Box<SigningKey<MlDsa65>>,
    public: MlDsa65PublicKey,
}

impl Clone for MlDsa65KeyPair {
    fn clone(&self) -> Self {
        let seed = Zeroizing::new(self.signing.to_seed());
        Self::from_seed_array(self.kid.clone(), &seed)
    }
}

impl MlDsa65KeyPair {
    /// Generates a key pair from a fresh 32-byte seed drawn from `AunsormNativeRng`.
    ///
    /// # Errors
    ///
    /// Never fails today; the `Result` keeps the signature aligned with `Ed25519KeyPair::generate`.
    pub fn generate(kid: impl Into<String>) -> Result<Self> {
        let mut rng = AunsormNativeRng::new();
        Self::generate_with_rng(kid, &mut rng)
    }

    /// Generates a key pair from a seed drawn from `rng`.
    ///
    /// # Errors
    ///
    /// Never fails today; see [`Self::generate`].
    pub fn generate_with_rng(
        kid: impl Into<String>,
        rng: &mut (impl CryptoRng + RngCore),
    ) -> Result<Self> {
        let mut seed = Zeroizing::new(ml_dsa::Seed::default());
        rng.fill_bytes(seed.as_mut_slice());
        Ok(Self::from_seed_array(kid.into(), &seed))
    }

    /// Derives the key pair from a 32-byte seed (FIPS 204 `ML-DSA.KeyGen_internal`, ξ).
    #[must_use]
    pub fn from_seed(kid: impl Into<String>, mut seed: [u8; 32]) -> Self {
        let xi = Zeroizing::new(ml_dsa::Seed::from(seed));
        seed.zeroize();
        Self::from_seed_array(kid.into(), &xi)
    }

    fn from_seed_array(kid: String, seed: &ml_dsa::Seed) -> Self {
        let signing = Box::new(SigningKey::<MlDsa65>::from_seed(seed));
        let verifying = Box::new(signing.expanded_key().verifying_key());
        let public = MlDsa65PublicKey {
            kid: kid.clone(),
            verifying,
        };
        Self {
            kid,
            signing,
            public,
        }
    }

    /// Key id.
    #[must_use]
    pub fn kid(&self) -> &str {
        &self.kid
    }

    /// Public (verification) key.
    #[must_use]
    pub fn public_key(&self) -> MlDsa65PublicKey {
        self.public.clone()
    }

    /// Public key as a JWK.
    #[must_use]
    pub fn to_jwk(&self) -> Jwk {
        self.public.to_jwk()
    }

    /// Signs `message` with an empty context (hedged ML-DSA.Sign, fresh `rnd`).
    ///
    /// # Errors
    ///
    /// Returns `JwtError::Signature` if the native RNG cannot be seeded or
    /// signing fails (rejection sampling exhausted).
    pub(crate) fn sign(&self, message: &[u8]) -> Result<Vec<u8>> {
        let mut rng = NativeRngBridge::try_new().map_err(|_| JwtError::Signature)?;
        let signature = self
            .signing
            .expanded_key()
            .sign_randomized(message, &[], &mut rng)
            .map_err(|_| JwtError::Signature)?;
        Ok(signature.encode().to_vec())
    }
}

/// ML-DSA-65 verification key with a key id.
#[derive(Clone)]
pub struct MlDsa65PublicKey {
    kid: String,
    verifying: Box<VerifyingKey<MlDsa65>>,
}

impl std::fmt::Debug for MlDsa65PublicKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MlDsa65PublicKey")
            .field("kid", &self.kid)
            .finish_non_exhaustive()
    }
}

impl MlDsa65PublicKey {
    /// Builds a verification key from its 1952-byte FIPS 204 encoding.
    ///
    /// # Errors
    ///
    /// Returns `JwtError::InvalidClaim` if the length is wrong.
    pub fn from_bytes(kid: impl Into<String>, bytes: &[u8]) -> Result<Self> {
        let encoded = EncodedVerifyingKey::<MlDsa65>::try_from(bytes)
            .map_err(|_| JwtError::InvalidClaim("pub", "invalid ML-DSA-65 public key length"))?;
        Ok(Self {
            kid: kid.into(),
            verifying: Box::new(VerifyingKey::<MlDsa65>::decode(&encoded)),
        })
    }

    /// Key id.
    #[must_use]
    pub fn kid(&self) -> &str {
        &self.kid
    }

    /// FIPS 204 encoding of the public key.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        self.verifying.encode().to_vec()
    }

    /// JWK (`kty: "AKP"`, `alg: "ML-DSA-65"`, `pub`).
    #[must_use]
    pub fn to_jwk(&self) -> Jwk {
        Jwk {
            kid: self.kid.clone(),
            kty: AKP_KTY.to_string(),
            crv: String::new(),
            alg: ML_DSA_65_ALG.to_string(),
            x: String::new(),
            pub_key: URL_SAFE_NO_PAD.encode(self.to_bytes()),
        }
    }

    /// Parses an ML-DSA-65 JWK.
    ///
    /// # Errors
    ///
    /// `JwtError::UnsupportedAlgorithm` if the JWK is not `AKP`/`ML-DSA-65`;
    /// `JwtError::InvalidClaim` if `pub` is missing or has the wrong length.
    pub fn from_jwk(value: &Jwk) -> Result<Self> {
        if value.kty != AKP_KTY || value.alg != ML_DSA_65_ALG {
            return Err(JwtError::UnsupportedAlgorithm(value.alg.clone()));
        }
        if !value.crv.is_empty() || !value.x.is_empty() {
            return Err(JwtError::InvalidClaim(
                "jwk",
                "unexpected OKP members on AKP key",
            ));
        }
        let bytes = URL_SAFE_NO_PAD.decode(&value.pub_key)?;
        if bytes.len() != ML_DSA_65_PUBLIC_KEY_LEN {
            return Err(JwtError::InvalidClaim(
                "pub",
                "invalid ML-DSA-65 public key length",
            ));
        }
        Self::from_bytes(value.kid.clone(), &bytes)
    }

    /// Verifies `signature` over `message` with an empty context.
    pub(crate) fn verify(&self, message: &[u8], signature: &[u8]) -> bool {
        let Ok(encoded) = EncodedSignature::<MlDsa65>::try_from(signature) else {
            return false;
        };
        let Some(signature) = Signature::<MlDsa65>::decode(&encoded) else {
            return false;
        };
        self.verifying.verify_with_context(message, &[], &signature)
    }
}

/// Bridges `ml-dsa`'s `rand_core` 0.10 traits to the sealed native RNG (same
/// pattern as `aunsorm-pqc`); no new entropy source is introduced.
struct NativeRngBridge(AunsormNativeRng);

impl NativeRngBridge {
    fn try_new() -> std::result::Result<Self, rand_core::Error> {
        AunsormNativeRng::try_new().map(Self)
    }
}

impl rand_core_10::TryRng for NativeRngBridge {
    type Error = rand_core::Error;

    fn try_next_u32(&mut self) -> std::result::Result<u32, Self::Error> {
        let mut bytes = Zeroizing::new([0_u8; 4]);
        self.0.try_fill_bytes(&mut bytes[..])?;
        Ok(u32::from_le_bytes(*bytes))
    }

    fn try_next_u64(&mut self) -> std::result::Result<u64, Self::Error> {
        let mut bytes = Zeroizing::new([0_u8; 8]);
        self.0.try_fill_bytes(&mut bytes[..])?;
        Ok(u64::from_le_bytes(*bytes))
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> std::result::Result<(), Self::Error> {
        self.0.try_fill_bytes(dst)
    }
}

impl rand_core_10::TryCryptoRng for NativeRngBridge {}
