//! Local clock authority for the signed clock attestation v1 profile.
#![forbid(unsafe_code)]

use std::env;
use std::fs::File;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use aunsorm_core::clock::SecureClockSnapshot;
use axum::{
    extract::State,
    http::{header, StatusCode},
    response::{IntoResponse, Response},
    routing::get,
    Json, Router,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use ed25519_dalek::{Signer, SigningKey};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

const MAX_EVIDENCE_BYTES: u64 = 4096;
const MAX_CAPTURE_AGE_MS: u64 = 15_000;
const MAX_SAMPLE_AGE_MS: u64 = 40_000;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Evidence {
    observed_unix_ms: u64,
    sample_unix_ms: u64,
    stratum: u8,
    round_trip_ms: u32,
    root_distance_ms: u32,
    estimated_offset_ms: i64,
}

struct Authority {
    id: String,
    fingerprint: String,
    key: SigningKey,
    evidence_path: PathBuf,
}

fn unix_ms() -> Option<u64> {
    let now = SystemTime::now().duration_since(UNIX_EPOCH).ok()?;
    u64::try_from(now.as_millis()).ok()
}

fn read_evidence(path: &Path) -> Option<Evidence> {
    let file = File::open(path).ok()?;
    if !file.metadata().ok()?.is_file() {
        return None;
    }
    let mut bytes = Vec::new();
    file.take(MAX_EVIDENCE_BYTES + 1)
        .read_to_end(&mut bytes)
        .ok()?;
    if u64::try_from(bytes.len()).ok()? > MAX_EVIDENCE_BYTES {
        return None;
    }
    serde_json::from_slice(&bytes).ok()
}

impl Authority {
    fn snapshot(&self, evidence: &Evidence, now: u64) -> Option<SecureClockSnapshot> {
        let capture_age = now.checked_sub(evidence.observed_unix_ms)?;
        let sample_age = now.checked_sub(evidence.sample_unix_ms)?;
        if capture_age > MAX_CAPTURE_AGE_MS
            || sample_age > MAX_SAMPLE_AGE_MS
            || evidence.sample_unix_ms > evidence.observed_unix_ms
            || !(1..=3).contains(&evidence.stratum)
            || evidence.round_trip_ms > 50
            || evidence.estimated_offset_ms.unsigned_abs() > 150
        {
            return None;
        }

        // Include a conservative holdover allowance of 500 ppm.
        // This is a local timing policy, not a guarantee of upstream accuracy.
        let holdover_ms = u32::try_from(sample_age.div_ceil(2000)).ok()?;
        let dispersion_ms = evidence.root_distance_ms.checked_add(holdover_ms)?;
        if dispersion_ms > 25 {
            return None;
        }

        let mut snapshot = SecureClockSnapshot {
            authority_id: self.id.clone(),
            authority_fingerprint_hex: self.fingerprint.clone(),
            unix_time_ms: now,
            stratum: evidence.stratum,
            round_trip_ms: evidence.round_trip_ms,
            dispersion_ms,
            estimated_offset_ms: evidence.estimated_offset_ms,
            signature_b64: String::new(),
        };
        let payload = snapshot.signature_payload_v1().ok()?;
        snapshot.signature_b64 = URL_SAFE_NO_PAD.encode(self.key.sign(&payload).to_bytes());
        Some(snapshot)
    }

    fn current(&self) -> Option<SecureClockSnapshot> {
        let evidence = read_evidence(&self.evidence_path)?;
        self.snapshot(&evidence, unix_ms()?)
    }
}

async fn attestation(State(authority): State<Arc<Authority>>) -> Response {
    let response = match tokio::task::spawn_blocking(move || authority.current()).await {
        Ok(Some(snapshot)) => Json(snapshot).into_response(),
        _ => StatusCode::SERVICE_UNAVAILABLE.into_response(),
    };
    ([(header::CACHE_CONTROL, "no-store")], response).into_response()
}

async fn health(State(authority): State<Arc<Authority>>) -> StatusCode {
    if matches!(
        tokio::task::spawn_blocking(move || authority.current()).await,
        Ok(Some(_))
    ) {
        StatusCode::OK
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    }
}

fn read_key(path: &Path) -> io::Result<SigningKey> {
    let mut file = File::open(path)?;
    if !file.metadata()?.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid clock key file",
        ));
    }
    let mut raw = Zeroizing::new([0_u8; 32]);
    file.read_exact(&mut *raw)?;
    let mut extra = Zeroizing::new([0_u8; 1]);
    if file.read(&mut *extra)? != 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid clock key length",
        ));
    }
    Ok(SigningKey::from_bytes(&raw))
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let key_path = PathBuf::from(env::var("AUNSORM_CLOCK_SIGNING_KEY_FILE")?);
    let key = read_key(&key_path)?;
    if env::args().nth(1).as_deref() == Some("--public-key") {
        println!("{}", URL_SAFE_NO_PAD.encode(key.verifying_key().as_bytes()));
        return Ok(());
    }
    let id = env::var("AUNSORM_CLOCK_AUTHORITY_ID")?;
    if id.trim().is_empty() || id.len() > 256 {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "invalid authority id").into());
    }
    let fingerprint = hex::encode(Sha256::digest(key.verifying_key().as_bytes()));
    let evidence_path = PathBuf::from(env::var("AUNSORM_CLOCK_EVIDENCE_FILE")?);
    let authority = Arc::new(Authority {
        id,
        fingerprint,
        key,
        evidence_path,
    });
    let app = Router::new()
        .route("/attestation", get(attestation))
        .route("/health", get(health))
        .with_state(authority);
    let listener = tokio::net::TcpListener::bind("0.0.0.0:50117").await?;
    axum::serve(listener, app).await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use aunsorm_core::clock::SecureClockVerifier;
    use aunsorm_server::ClockSigningAuthority;
    use std::time::Duration;

    fn fixture() -> (Authority, Evidence, u64) {
        let now = unix_ms().expect("time");
        let key = SigningKey::from_bytes(&[42; 32]);
        let fingerprint = hex::encode(Sha256::digest(key.verifying_key().as_bytes()));
        (
            Authority {
                id: "clock-fixture".into(),
                fingerprint,
                key,
                evidence_path: PathBuf::new(),
            },
            Evidence {
                observed_unix_ms: now - 100,
                sample_unix_ms: now - 2000,
                stratum: 2,
                round_trip_ms: 8,
                root_distance_ms: 4,
                estimated_offset_ms: 1,
            },
            now,
        )
    }

    #[test]
    fn profile_round_trip() {
        let (issuer, evidence, now) = fixture();
        let public_key = URL_SAFE_NO_PAD.encode(issuer.key.verifying_key().as_bytes());
        let anchor = ClockSigningAuthority::new(issuer.id.clone(), &public_key).expect("anchor");
        let verifier = SecureClockVerifier::authenticated(
            vec![anchor.authority()],
            Duration::from_secs(30),
            Arc::new(anchor),
        )
        .expect("verifier");
        let snapshot = issuer.snapshot(&evidence, now).expect("snapshot");
        assert!(verifier.verify(&snapshot).is_ok());
    }

    #[test]
    fn evidence_age_policy() {
        let (issuer, mut evidence, now) = fixture();
        evidence.sample_unix_ms = now - MAX_SAMPLE_AGE_MS - 1;
        assert!(issuer.snapshot(&evidence, now).is_none());
        evidence.sample_unix_ms = now - 100;
        evidence.observed_unix_ms = now + 1;
        assert!(issuer.snapshot(&evidence, now).is_none());
    }
}
