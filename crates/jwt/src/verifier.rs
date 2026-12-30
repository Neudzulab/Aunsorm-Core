use std::borrow::Cow;
use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use ed25519_dalek::Signature;
use serde::Deserialize;

use crate::claims::{Audience, Claims, BLANK_JTI_ERROR};
use crate::error::{JwtError, Result};
use crate::jti::JtiStore;
use crate::jwk::{Jwks, VerificationKey};
use crate::mldsa::{ML_DSA_65_ALG, ML_DSA_65_SIGNATURE_LEN};

/// JWT doğrulayıcı yapılandırması.
#[derive(Clone)]
pub struct JwtVerifier {
    keys: HashMap<String, VerificationKey>,
    default_kid: Option<String>,
    store: Option<Arc<dyn JtiStore>>,
    leeway: Duration,
    require_expiration: bool,
}

impl JwtVerifier {
    /// Anahtar koleksiyonu ile doğrulayıcı oluşturur.
    ///
    /// Accepts Ed25519 and ML-DSA-65 keys (anything `Into<VerificationKey>`).
    /// Each key only verifies tokens whose header `alg` matches its type.
    pub fn new<I>(keys: I) -> Self
    where
        I: IntoIterator,
        I::Item: Into<VerificationKey>,
    {
        let mut map = HashMap::new();
        let mut default_kid = None;
        for key in keys {
            let key: VerificationKey = key.into();
            default_kid.get_or_insert_with(|| key.kid().to_owned());
            map.insert(key.kid().to_owned(), key);
        }
        Self {
            keys: map,
            default_kid,
            store: None,
            leeway: Duration::from_secs(30),
            require_expiration: false,
        }
    }

    /// JWKS ile doğrulayıcı oluşturur.
    ///
    /// # Errors
    ///
    /// Sağlanan JWK'lar Ed25519/EdDSA veya ML-DSA-65 formatında değilse hata döner.
    pub fn from_jwks(jwks: &Jwks) -> Result<Self> {
        Ok(Self::new(jwks.to_verification_keys()?))
    }

    /// JTI store ekler.
    #[must_use]
    #[allow(clippy::missing_const_for_fn)]
    pub fn with_store(mut self, store: Arc<dyn JtiStore>) -> Self {
        self.store = Some(store);
        self
    }

    /// Leeway süresi belirler.
    #[must_use]
    #[allow(clippy::missing_const_for_fn)]
    pub fn with_leeway(mut self, leeway: Duration) -> Self {
        self.leeway = leeway;
        self
    }

    /// Require an explicit protected header `kid` instead of using the first
    /// configured key for older tokens without one.
    ///
    /// Existing verifiers keep their compatibility default unless they opt in.
    /// This does not change the accepted algorithms or token format.
    #[must_use]
    pub fn with_required_key_id(mut self) -> Self {
        self.default_kid = None;
        self
    }

    /// Reject tokens that carry no `exp` claim.
    ///
    /// A signed token without an expiry stays valid for as long as its key is
    /// trusted and its replay record can never be purged. Existing verifiers
    /// keep accepting such tokens unless they opt in; bearer credentials
    /// should always opt in.
    #[must_use]
    pub const fn with_required_expiration(mut self) -> Self {
        self.require_expiration = true;
        self
    }

    /// JWT'yi doğrular ve claim'leri döndürür.
    ///
    /// # Errors
    ///
    /// İmza doğrulaması, claim kontrolleri veya JTI store işlemleri başarısız olursa `JwtError` döner.
    pub fn verify(&self, token: &str, options: &VerificationOptions) -> Result<Claims> {
        let mut segments = token.split('.');
        let header_part = segments.next().ok_or(JwtError::Malformed)?;
        let payload_part = segments.next().ok_or(JwtError::Malformed)?;
        let signature_part = segments.next().ok_or(JwtError::Malformed)?;
        if segments.next().is_some() {
            return Err(JwtError::Malformed);
        }

        let header_raw = URL_SAFE_NO_PAD
            .decode(header_part)
            .map_err(|_| JwtError::Malformed)?;
        let payload_raw = URL_SAFE_NO_PAD
            .decode(payload_part)
            .map_err(|_| JwtError::Malformed)?;
        let signature_raw = URL_SAFE_NO_PAD
            .decode(signature_part)
            .map_err(|_| JwtError::Malformed)?;

        let header: Header = serde_json::from_slice(&header_raw)?;
        if header.alg != "EdDSA" && header.alg != ML_DSA_65_ALG {
            return Err(JwtError::UnsupportedAlgorithm(header.alg));
        }
        if let Some(ref typ) = header.typ {
            if typ != "JWT" {
                return Err(JwtError::InvalidClaim("typ", "must be JWT"));
            }
        }
        // RFC 7515 §4.1.11: a recipient that does not understand a critical
        // extension must reject the JWS. No extension is implemented here.
        if header.crit.is_some() {
            return Err(JwtError::InvalidClaim(
                "crit",
                "critical header extensions are not supported",
            ));
        }
        let kid = header
            .kid
            .or_else(|| self.default_kid.clone())
            .ok_or(JwtError::MissingKeyId)?;
        let key = self
            .keys
            .get(&kid)
            .ok_or_else(|| JwtError::UnknownKey(kid.clone()))?;
        let mut signing_input = Vec::with_capacity(header_part.len() + payload_part.len() + 1);
        signing_input.extend_from_slice(header_part.as_bytes());
        signing_input.push(b'.');
        signing_input.extend_from_slice(payload_part.as_bytes());
        // The key decides the algorithm: a header alg that does not match the
        // key's type is rejected (no algorithm confusion across key types).
        if header.alg != key.alg() {
            return Err(JwtError::UnsupportedAlgorithm(header.alg));
        }
        match key {
            VerificationKey::Ed25519(key) => {
                let signature =
                    Signature::from_slice(&signature_raw).map_err(|_| JwtError::Signature)?;
                // Strict verification also refuses small-order keys and
                // commitments, for which a signature is not bound to one
                // message or one signer.
                key.verifying_key()
                    .verify_strict(&signing_input, &signature)
                    .map_err(|_| JwtError::Signature)?;
            }
            VerificationKey::MlDsa65(key) => {
                if signature_raw.len() != ML_DSA_65_SIGNATURE_LEN
                    || !key.verify(&signing_input, &signature_raw)
                {
                    return Err(JwtError::Signature);
                }
            }
        }
        let claims: Claims = serde_json::from_slice(&payload_raw)?;
        self.validate_claims(&claims, options)?;

        let jti = claims.jwt_id.as_deref();
        if let Some(value) = jti {
            if value.trim().is_empty() {
                return Err(JwtError::InvalidClaim("jti", BLANK_JTI_ERROR));
            }
        }
        if options.require_jti && jti.is_none() {
            return Err(JwtError::MissingJti);
        }

        if let Some(store) = &self.store {
            if let Some(jti_value) = jti {
                // A token remains acceptable through exp + leeway. Retain its
                // consumption beyond that inclusive boundary, including stores
                // (SQLite) that round expiry down to whole seconds.
                let expires_at = claims
                    .expiration
                    .map(|expiry| {
                        expiry
                            .checked_add(self.leeway)
                            .and_then(|deadline| deadline.checked_add(Duration::from_secs(1)))
                            .ok_or(JwtError::TimeConversion)
                    })
                    .transpose()?;
                let replay_key = replay_store_key(jti_value, options.replay_namespace.as_deref());
                if !store.check_and_insert(replay_key.as_ref(), expires_at)? {
                    return Err(JwtError::Replay);
                }
            }
        } else if options.require_jti {
            return Err(JwtError::MissingJtiStore);
        }
        Ok(claims)
    }

    fn validate_claims(&self, claims: &Claims, options: &VerificationOptions) -> Result<()> {
        claims.validate_custom_claims()?;
        let now = options.now.unwrap_or_else(SystemTime::now);
        let leeway = self.leeway;
        claims.validate_temporal_consistency()?;
        if self.require_expiration && claims.expiration.is_none() {
            return Err(JwtError::InvalidClaim("exp", "expiration is required"));
        }
        if let Some(exp) = claims.expiration {
            if now
                .duration_since(exp)
                .is_ok_and(|elapsed| elapsed > leeway)
            {
                return Err(JwtError::Expired);
            }
        }
        if let Some(nbf) = claims.not_before {
            if nbf.duration_since(now).is_ok_and(|delta| delta > leeway) {
                return Err(JwtError::NotYetValid);
            }
        }
        if let Some(iat) = claims.issued_at {
            if iat.duration_since(now).is_ok_and(|delta| delta > leeway) {
                return Err(JwtError::IssuedInFuture);
            }
        }
        if let Some(expected) = &options.issuer {
            if claims.issuer.as_deref() != Some(expected.as_str()) {
                return Err(JwtError::ClaimMismatch("iss"));
            }
        }
        if let Some(expected) = &options.subject {
            if claims.subject.as_deref() != Some(expected.as_str()) {
                return Err(JwtError::ClaimMismatch("sub"));
            }
        }
        if let Some(expected_aud) = &options.audience {
            match &claims.audience {
                Some(Audience::Single(aud)) if aud == expected_aud => {}
                Some(Audience::Multiple(list)) if list.iter().any(|aud| aud == expected_aud) => {}
                _ => return Err(JwtError::ClaimMismatch("aud")),
            }
        }
        Ok(())
    }
}

/// Doğrulama seçenekleri.
#[derive(Debug, Clone)]
pub struct VerificationOptions {
    pub issuer: Option<String>,
    pub subject: Option<String>,
    pub audience: Option<String>,
    pub replay_namespace: Option<String>,
    pub require_jti: bool,
    pub now: Option<SystemTime>,
}

impl Default for VerificationOptions {
    fn default() -> Self {
        Self {
            issuer: None,
            subject: None,
            audience: None,
            replay_namespace: None,
            require_jti: true,
            now: None,
        }
    }
}

fn replay_store_key<'a>(jti: &'a str, namespace: Option<&str>) -> Cow<'a, str> {
    match namespace {
        Some(scope) if !scope.trim().is_empty() => Cow::Owned(format!("{scope}::{jti}")),
        _ => Cow::Borrowed(jti),
    }
}

#[derive(Deserialize)]
struct Header {
    alg: String,
    kid: Option<String>,
    #[serde(default)]
    typ: Option<String>,
    #[serde(default)]
    crit: Option<serde_json::Value>,
}
