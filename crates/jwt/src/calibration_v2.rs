//! Experimental signed Calibration V2 configuration, not access tokens.

use std::time::{Duration, SystemTime};

use aunsorm_core::{calibration_v2::CalibrationContextV2, salts::Salts, CoreError};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use serde::{Deserialize, Deserializer};
use zeroize::Zeroizing;

use crate::{Audience, Claims, Ed25519PublicKey, JwtSigner, JwtVerifier, VerificationOptions};

const AUDIENCE: &str = "urn:aunsorm:calibration:v2:context";
const MAX_LIFETIME: Duration = Duration::from_secs(3600);
const MAX_TOKEN_BYTES: usize = 8192;

/// Failure to construct or verify signed V2 configuration.
#[derive(Debug, thiserror::Error)]
pub enum CalibrationV2Error {
    /// Invalid independently configured context.
    #[error("invalid expected V2 calibration context")]
    Context,
    /// Invalid signing key or registered claims.
    #[error("V2 context assertion signature or registered claims rejected")]
    Signature,
    /// Invalid assertion syntax or shape.
    #[error("V2 context assertion schema rejected")]
    Schema,
    /// Bad lifetime.
    #[error("V2 assertion outside its permitted lifetime")]
    Lifetime,
    /// Unexpected commitment, version or purpose.
    #[error("V2 assertion does not match the expected version and context")]
    Mismatch,
}

/// Independently configured V2 inputs; never construct these from the token.
pub struct ExpectedCalibrationV2<'a> {
    issuer: &'a str,
    subject: String,
    context: CalibrationContextV2,
}

/// Locally reconstructed context confirmed against the dedicated issuer's
/// signed assertion. Not a bearer credential or a negotiation transcript.
pub struct VerifiedCalibrationV2 {
    context: CalibrationContextV2,
    verified_at: SystemTime,
    expiry: SystemTime,
}

impl<'a> ExpectedCalibrationV2<'a> {
    /// Bind trusted version-two inputs to the configured authority and tenant.
    ///
    /// # Errors
    /// Rejects invalid context dimensions and an empty issuer.
    pub fn new(
        issuer: &'a str,
        tenant: &[u8],
        organization_salt: &[u8],
        note: &str,
    ) -> Result<Self, CalibrationV2Error> {
        if issuer.trim().is_empty() {
            return Err(CalibrationV2Error::Context);
        }
        let context = CalibrationContextV2::new(tenant, organization_salt, note)
            .map_err(|_| CalibrationV2Error::Context)?;
        Ok(Self {
            issuer,
            subject: URL_SAFE_NO_PAD.encode(tenant),
            context,
        })
    }

    /// Issue a short-lived assertion with the dedicated Ed25519 signer.
    ///
    /// The operator is responsible for independently authorizing its issuer key
    /// and context and supplying correct time. This grants no bearer privileges.
    ///
    /// # Errors
    ///
    /// Rejects invalid lifetime, unsupported or weak signing key, signing
    /// errors, or failure to independently verify the resulting assertion.
    pub fn issue_assertion(
        &self,
        signer: &JwtSigner,
        now: SystemTime,
        lifetime: Duration,
    ) -> Result<String, CalibrationV2Error> {
        if lifetime < Duration::from_secs(1)
            || lifetime > MAX_LIFETIME
            || lifetime.subsec_nanos() != 0
        {
            return Err(CalibrationV2Error::Lifetime);
        }
        let expiry = now
            .checked_add(lifetime)
            .ok_or(CalibrationV2Error::Lifetime)?;
        let key = signer
            .key_pair()
            .ok_or(CalibrationV2Error::Signature)?
            .public_key();
        if key.verifying_key().is_weak() {
            return Err(CalibrationV2Error::Signature);
        }
        let mut claims = Claims::new();
        claims.issuer = Some(self.issuer.to_owned());
        claims.subject = Some(self.subject.clone());
        claims.audience = Some(Audience::Single(AUDIENCE.to_owned()));
        claims.issued_at = Some(now);
        claims.not_before = Some(now);
        claims.expiration = Some(expiry);
        claims
            .extras
            .insert("calibrationVersion".to_owned(), 2.into());
        claims.extras.insert(
            "contextCommitment".to_owned(),
            URL_SAFE_NO_PAD.encode(self.context.commitment()).into(),
        );
        let token = signer
            .sign(&mut claims)
            .map_err(|_| CalibrationV2Error::Signature)?;
        self.verify_assertion(&key, &token, now)?;
        Ok(token)
    }

    /// Match a bounded assertion against the locally configured values.
    /// The caller supplies a trusted clock and a dedicated issuer key already
    /// authorized for this tenant. This does not check freshness beyond expiry.
    ///
    /// # Errors
    /// Rejects untrusted signatures, invalid claims and context mismatches.
    pub fn verify_assertion(
        &self,
        key: &Ed25519PublicKey,
        token: &str,
        now: SystemTime,
    ) -> Result<VerifiedCalibrationV2, CalibrationV2Error> {
        if token.len() > MAX_TOKEN_BYTES {
            return Err(CalibrationV2Error::Schema);
        }
        if key.verifying_key().is_weak() {
            return Err(CalibrationV2Error::Signature);
        }
        let options = VerificationOptions {
            issuer: Some(self.issuer.to_owned()),
            subject: Some(self.subject.clone()),
            audience: Some(AUDIENCE.to_owned()),
            require_jti: false,
            now: Some(now),
            ..VerificationOptions::default()
        };
        let claims = JwtVerifier::new([key.clone()])
            .with_leeway(Duration::ZERO)
            .verify(token, &options)
            .map_err(|_| CalibrationV2Error::Signature)?;
        let (Some(issued), Some(expiry)) = (claims.issued_at, claims.expiration) else {
            return Err(CalibrationV2Error::Lifetime);
        };
        if now >= expiry
            || expiry
                .duration_since(issued)
                .map_or(true, |d| d > MAX_LIFETIME)
        {
            return Err(CalibrationV2Error::Lifetime);
        }
        let payload = strict_assertion_payload(token)?;
        if payload.aud != AUDIENCE
            || payload.extras.calibration_version != 2
            || payload.extras.context_commitment
                != URL_SAFE_NO_PAD.encode(self.context.commitment())
        {
            return Err(CalibrationV2Error::Mismatch);
        }
        Ok(VerifiedCalibrationV2 {
            context: self.context,
            verified_at: now,
            expiry,
        })
    }
}

impl VerifiedCalibrationV2 {
    /// The public commitment is not by itself an authenticator.
    #[must_use]
    pub const fn commitment(&self) -> &[u8; 32] {
        self.context.commitment()
    }

    /// Perform V2 derivation only while the assertion remains unexpired.
    /// Use a trusted current clock; an error must not trigger V1 fallback.
    ///
    /// # Errors
    /// Rejects clock regression relative to verification, expiration, and invalid inputs.
    pub fn derive_coordinate(
        &self,
        seed: &[u8; 64],
        salts: &Salts,
        now: SystemTime,
    ) -> Result<Zeroizing<[u8; 32]>, CoreError> {
        if now < self.verified_at || now >= self.expiry {
            return Err(CoreError::InvalidInput(
                "V2 context assertion is not currently usable",
            ));
        }
        self.context.derive_coordinate(seed, salts)
    }
}

// Assertion-specific JOSE and claim shapes. Do not change the general JWT
// parser: other callers have their own compatibility rules.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AssertionHeader {
    #[serde(rename = "alg")]
    _algorithm: String,
    #[serde(rename = "kid", default, deserialize_with = "non_null_optional")]
    _key_id: Option<String>,
    #[serde(rename = "typ", default, deserialize_with = "non_null_optional")]
    _kind: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AssertionPayload {
    #[serde(rename = "iss")]
    _issuer: String,
    #[serde(rename = "sub")]
    _subject: String,
    aud: String,
    #[serde(rename = "iat")]
    _issued: u64,
    #[serde(rename = "exp")]
    _expiry: u64,
    #[serde(rename = "nbf", default, deserialize_with = "non_null_optional")]
    _not_before: Option<u64>,
    #[serde(rename = "jti", default, deserialize_with = "non_null_optional")]
    _token_id: Option<String>,
    extras: AssertionExtras,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct AssertionExtras {
    calibration_version: u64,
    context_commitment: String,
}

fn non_null_optional<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    T::deserialize(deserializer).map(Some)
}

// Apply to the very same bounded token after signature verification.
// Deserializing directly from the original bytes also rejects duplicate keys.
fn strict_assertion_payload(token: &str) -> Result<AssertionPayload, CalibrationV2Error> {
    let (header, remainder) = token.split_once('.').ok_or(CalibrationV2Error::Schema)?;
    let (payload, _) = remainder
        .split_once('.')
        .ok_or(CalibrationV2Error::Schema)?;
    let header = URL_SAFE_NO_PAD
        .decode(header)
        .map_err(|_| CalibrationV2Error::Schema)?;
    let payload = URL_SAFE_NO_PAD
        .decode(payload)
        .map_err(|_| CalibrationV2Error::Schema)?;
    serde_json::from_slice::<AssertionHeader>(&header).map_err(|_| CalibrationV2Error::Schema)?;
    serde_json::from_slice(&payload).map_err(|_| CalibrationV2Error::Schema)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verified_v2_context_derives_only_during_verified_lifetime() {
        use crate::{Audience, Claims, Ed25519KeyPair, JwtSigner};

        let issuer = "urn:fixture:configuration-authority";
        let tenant = b"tenant-fixture";
        let expected =
            ExpectedCalibrationV2::new(issuer, tenant, b"fixture-salt", "fixture note").unwrap();
        let pair = Ed25519KeyPair::from_seed("fixture", [0x37; 32]).unwrap();
        let public = pair.public_key();
        let signer = JwtSigner::new(pair);
        let now = SystemTime::UNIX_EPOCH + Duration::from_secs(1_600_000_000);
        let expiry = now + Duration::from_secs(60);
        let mut claims = Claims::new();
        claims.issuer = Some(issuer.to_owned());
        claims.subject = Some(URL_SAFE_NO_PAD.encode(tenant));
        claims.audience = Some(Audience::Single(AUDIENCE.to_owned()));
        claims.issued_at = Some(now - Duration::from_secs(1));
        claims.expiration = Some(expiry);
        claims
            .extras
            .insert("calibrationVersion".to_owned(), 2.into());
        claims.extras.insert(
            "contextCommitment".to_owned(),
            URL_SAFE_NO_PAD.encode(expected.context.commitment()).into(),
        );
        let token = signer.sign(&mut claims).unwrap();
        let verified = expected.verify_assertion(&public, &token, now).unwrap();
        let salts = Salts::new(vec![1; 16], vec![2; 16], vec![3; 16]).unwrap();
        let seed = [0x43; 64];
        let local = expected.context.derive_coordinate(&seed, &salts).unwrap();
        let authenticated = verified.derive_coordinate(&seed, &salts, now).unwrap();
        assert_eq!(authenticated.as_ref(), local.as_ref());
        assert!(verified.derive_coordinate(&seed, &salts, expiry).is_err());
        assert!(verified
            .derive_coordinate(&seed, &salts, now - Duration::from_secs(1))
            .is_err());
    }

    #[test]
    fn v2_assertion_schema_rejects_unknown_duplicate_and_null_fields() {
        const HEADER: &str = r#"{"alg":"EdDSA","typ":"JWT","kid":"fixture"}"#;
        const PAYLOAD: &str = r#"{"iss":"fixture","sub":"fixture","aud":"fixture","iat":100,"exp":200,"extras":{"calibrationVersion":2,"contextCommitment":"example"}}"#;
        let shape = |header: &str, payload: &str| {
            // Only exercise the schema parser on local JSON fixtures.
            strict_assertion_payload(&format!(
                "{}.{}.fixture",
                URL_SAFE_NO_PAD.encode(header),
                URL_SAFE_NO_PAD.encode(payload),
            ))
        };
        assert!(shape(HEADER, PAYLOAD).is_ok());
        assert!(shape(r#"{"alg":"EdDSA"}"#, PAYLOAD).is_ok());
        for header in [
            r#"{"alg":"EdDSA","typ":"JWT","extra":"unexpected"}"#,
            r#"{"alg":"EdDSA","alg":"EdDSA"}"#,
            r#"{"alg":"EdDSA","kid":null}"#,
        ] {
            assert!(shape(header, PAYLOAD).is_err());
        }
        for payload in [
            PAYLOAD.replacen("\"iss\":", "\"unexpected\":true,\"iss\":", 1),
            PAYLOAD.replacen("\"exp\":200", "\"exp\":200,\"exp\":200", 1),
            PAYLOAD.replacen("\"iat\":100", "\"iat\":100,\"nbf\":null", 1),
            PAYLOAD.replacen(
                "\"calibrationVersion\":2",
                "\"calibrationVersion\":2,\"calibrationVersion\":2",
                1,
            ),
            PAYLOAD.replacen(
                "\"calibrationVersion\":2",
                "\"calibrationVersion\":2,\"unlisted\":false",
                1,
            ),
        ] {
            assert_ne!(payload, PAYLOAD);
            assert!(shape(HEADER, &payload).is_err());
        }
    }
}
