//! Opt-in managed record boundary. This is not transport E2EE.
use aunsorm_packet::{encrypt_pqc_one_shot_rustcrypto, DecryptParams, EncryptParams};
use aunsorm_pqc::kem::{KemAlgorithm, KemPublicKey};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use ed25519_dalek::{Signature, VerifyingKey};
use serde::Deserialize;

use crate::{KmsClient, KmsError, MlKemSeedContext, Result, SeedAlgorithm};

const PROFILE: &str = "mlkem768-v2";
const MAX_JSON_INTEGER: u64 = (1_u64 << 53) - 1;

/// Independently provisioned deployment identity and selected key metadata.
/// Readers must obtain historical values from authenticated local metadata.
pub struct ManagedPacketScope<'a> {
    /// Case application slug.
    pub application: &'a str,
    /// Case deployment identity.
    pub deployment: &'a str,
    /// Case license identity.
    pub license_id: &'a str,
    /// Trusted V2 calibration fingerprint, not secret key material.
    pub calibration_sha256: &'a [u8; 32],
    /// Local key version identifier.
    pub key_ref: &'a str,
    /// Authenticated local seed metadata.
    pub seed: &'a MlKemSeedContext,
    /// Authenticated public key for this exact local seed.
    pub public_key: &'a [u8],
    /// Protected local seed record.
    pub seed_record: &'a [u8; 92],
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct GrantHeader {
    alg: String,
    kid: String,
    typ: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct GrantClaims {
    iss: String,
    aud: String,
    sub: String,
    jti: String,
    iat: u64,
    nbf: u64,
    exp: u64,
    extras: GrantExtras,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct GrantExtras {
    license_version: u8,
    operation: String,
    license_id: String,
    profile: String,
    calibration_sha256: String,
    rotation: GrantRotation,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct GrantRotation {
    generation: u64,
    key_ref: String,
}

/// Explicit write authorization, checked anew for each packet.
pub struct ManagedWriteGrant<'a> {
    /// Untrusted signed Case token.
    pub compact_jws: &'a str,
    /// Trusted Case Ed25519 verifying key (never token-provided).
    pub verifying_key: &'a VerifyingKey,
    /// Trusted Case issuer.
    pub issuer: &'a str,
    /// Trusted Case key identifier.
    pub kid: &'a str,
    /// Operating time from a trusted server clock, in Unix seconds.
    pub now: u64,
}

fn valid_issuer(origin: &str) -> bool {
    let Some(origin) = origin.strip_prefix("https://") else {
        return false;
    };
    let host = if let Some((host, port)) = origin.split_once(':') {
        if port.starts_with('0')
            || !port.bytes().all(|b| b.is_ascii_digit())
            || !matches!(port.parse::<u16>(), Ok(p) if p != 0 && p != 443)
        {
            return false;
        }
        host
    } else {
        origin
    };
    let Some((_, last)) = host.rsplit_once('.') else {
        return false;
    };
    host.len() <= 253
        && last.bytes().any(|b| b.is_ascii_lowercase())
        && host.split('.').all(|label| {
            let alnum = |b: u8| b.is_ascii_digit() || b.is_ascii_lowercase();
            (1..=63).contains(&label.len())
                && label.bytes().next().is_some_and(alnum)
                && label.bytes().last().is_some_and(alnum)
                && label.bytes().all(|b| alnum(b) || b == b'-')
        })
}

fn invalid_grant() -> KmsError {
    KmsError::Approval("managed PQ write grant rejected".into())
}

fn invalid_scope() -> KmsError {
    KmsError::Crypto("invalid managed PQ record scope".into())
}

impl ManagedWriteGrant<'_> {
    fn verify(&self, scope: &ManagedPacketScope<'_>) -> Result<()> {
        let jws = self.compact_jws;
        if jws.len() > 4096 || !valid_issuer(self.issuer) || self.kid.is_empty() {
            return Err(invalid_grant());
        }
        let (signed, signature) = jws.rsplit_once('.').ok_or_else(invalid_grant)?;
        let signature = URL_SAFE_NO_PAD
            .decode(signature)
            .ok()
            .and_then(|bytes| Signature::from_slice(&bytes).ok())
            .ok_or_else(invalid_grant)?;
        self.verifying_key
            .verify_strict(signed.as_bytes(), &signature)
            .map_err(|_| invalid_grant())?;
        let (header, claims) = signed.split_once('.').ok_or_else(invalid_grant)?;
        let header: GrantHeader = serde_json::from_slice(
            &URL_SAFE_NO_PAD
                .decode(header)
                .map_err(|_| invalid_grant())?,
        )
        .map_err(|_| invalid_grant())?;
        let claims: GrantClaims = serde_json::from_slice(
            &URL_SAFE_NO_PAD
                .decode(claims)
                .map_err(|_| invalid_grant())?,
        )
        .map_err(|_| invalid_grant())?;
        if header.alg != "EdDSA"
            || header.typ != "aunsorm-managed-pq+jwt"
            || header.kid != self.kid
            || claims.iss != self.issuer
            || claims.aud != format!("urn:aunsorm:managed-pq:{}", scope.application)
            || claims.sub != scope.deployment
            || claims.jti.len() != 32
            || !claims
                .jti
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            || claims.iat == 0
            || claims.iat != claims.nbf
            || claims.nbf > self.now
            || self.now >= claims.exp
            || claims.exp > MAX_JSON_INTEGER
            || claims.iat.checked_add(86_400) != Some(claims.exp)
            || claims.extras.license_version != 2
            || claims.extras.operation != "managed-pq:write"
            || claims.extras.license_id != scope.license_id
            || claims.extras.profile != PROFILE
            || claims.extras.calibration_sha256 != hex::encode(scope.calibration_sha256)
            || claims.extras.rotation.generation != scope.seed.generation
            || claims.extras.rotation.key_ref != scope.key_ref
        {
            return Err(invalid_grant());
        }
        Ok(())
    }
}

impl ManagedPacketScope<'_> {
    fn bind(&self, record_context: &[u8]) -> Result<Vec<u8>> {
        if self.seed.algorithm != SeedAlgorithm::MlKem768
            || !(1..=MAX_JSON_INTEGER).contains(&self.seed.generation)
            || record_context.len() > 4096
        {
            return Err(invalid_scope());
        }
        let generation = self.seed.generation.to_be_bytes();
        let fields: [&[u8]; 11] = [
            PROFILE.as_bytes(),
            self.application.as_bytes(),
            self.deployment.as_bytes(),
            self.license_id.as_bytes(),
            self.calibration_sha256,
            self.key_ref.as_bytes(),
            &self.seed.tenant_id,
            &self.seed.recipient_id,
            &self.seed.wrapping_key_id,
            &generation,
            record_context,
        ];
        let mut aad = b"Aunsorm/managed-pq/packet/v1".to_vec();
        for field in fields {
            if field.is_empty() || field.len() > 4096 {
                return Err(invalid_scope());
            }
            let len = u32::try_from(field.len()).map_err(|_| invalid_scope())?;
            aad.extend_from_slice(&len.to_be_bytes());
            aad.extend_from_slice(field);
        }
        Ok(aad)
    }
}

/// Seal one record under the configured current managed key. No grace or
/// classical fallback. Use canonical per-record AAD in `params.aad`.
/// The grant authorizes key selection; the existing packet implementation
/// still performs its own calibration/KDF and maintained ML-KEM encapsulation.
pub fn seal_managed_packet(
    client: &KmsClient,
    scope: &ManagedPacketScope<'_>,
    grant: &ManagedWriteGrant<'_>,
    params: &EncryptParams<'_>,
) -> Result<String> {
    if params.kem.is_some() || params.plaintext.len() > 4 * 1024 * 1024 {
        return Err(invalid_scope());
    }
    let aad = scope.bind(params.aad)?;
    grant.verify(scope)?;
    // Verify the retained local seed belongs to this exact scope and key.
    drop(client.open_mlkem_seed(scope.seed_record, scope.seed, scope.public_key)?);
    let recipient = KemPublicKey::from_bytes_rustcrypto(KemAlgorithm::MlKem768, scope.public_key)
        .map_err(|_| invalid_scope())?;
    let bound = EncryptParams {
        aad: &aad,
        strict: true,
        kem: None,
        ..*params
    };
    let encoded = encrypt_pqc_one_shot_rustcrypto(&bound, &recipient)
        .and_then(|packet| packet.to_base64())
        .map_err(|_| KmsError::Crypto("managed PQ packet sealing failed".into()))?;
    if encoded.len() > 8 * 1024 * 1024 {
        return Err(KmsError::Crypto("managed PQ packet is too large".into()));
    }
    Ok(encoded)
}

/// Open an existing managed record with its retained local key, regardless of
/// the current license or issuer availability. Caller must enforce application
/// authorization before invoking. An error never enters a classical decoder.
pub fn open_managed_packet(
    client: &KmsClient,
    historical_scope: &ManagedPacketScope<'_>,
    params: &DecryptParams<'_>,
) -> Result<Vec<u8>> {
    let aad = historical_scope.bind(params.aad)?;
    let bound = DecryptParams {
        aad: &aad,
        strict: true,
        ..*params
    };
    Ok(client
        .decrypt_mlkem_seed_packet(
            historical_scope.seed_record,
            historical_scope.seed,
            historical_scope.public_key,
            &bound,
        )?
        .plaintext)
}
