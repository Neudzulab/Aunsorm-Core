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
const MAX_DISPERSION_MS: u32 = 25;
/// Assumed worst drift of the host clock: 500 ppm, the kernel's own limit.
const DRIFT_DIVISOR: u64 = 2000;
const MAX_HOLDOVER_HOURS: u64 = 24;
/// Largest wall clock step since the sample that holdover still signs as error.
const MAX_HOLDOVER_STEP_MS: u64 = 1_000;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Evidence {
    observed_unix_ms: u64,
    sample_unix_ms: u64,
    stratum: u8,
    round_trip_ms: u32,
    root_distance_ms: u32,
    estimated_offset_ms: i64,
    /// Written only by the collector's holdover mode: the running boot and its
    /// uptime at the sample, which a change of the wall clock cannot move.
    boot_id: Option<String>,
    sample_uptime_ms: Option<u64>,
}

struct Uptime {
    boot_id: String,
    uptime_ms: u64,
}

fn parse_uptime(uptime: &str) -> Option<u64> {
    let (seconds, fraction) = uptime.split_whitespace().next()?.split_once('.')?;
    if fraction.len() != 2 || !fraction.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let hundredths = fraction.parse::<u64>().ok()?;
    seconds
        .parse::<u64>()
        .ok()?
        .checked_mul(1000)?
        .checked_add(hundredths * 10)
}

fn read_uptime() -> Option<Uptime> {
    let boot_id = std::fs::read_to_string("/proc/sys/kernel/random/boot_id").ok()?;
    Some(Uptime {
        boot_id: boot_id.trim().to_owned(),
        uptime_ms: parse_uptime(&std::fs::read_to_string("/proc/uptime").ok()?)?,
    })
}

fn parse_holdover(hours: Option<&str>) -> io::Result<Option<u64>> {
    let Some(hours) = hours.filter(|value| !value.is_empty()) else {
        return Ok(None);
    };
    match hours.parse::<u64>() {
        Ok(value) if (1..=MAX_HOLDOVER_HOURS).contains(&value) => Ok(Some(value * 3_600_000)),
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "AUNSORM_CLOCK_HOLDOVER_HOURS must be 1 to 24",
        )),
    }
}

struct Authority {
    id: String,
    fingerprint: String,
    key: SigningKey,
    evidence_path: PathBuf,
    /// `None` keeps the strict policy: a synchronization within 40 seconds.
    holdover_ms: Option<u64>,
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
    /// Signed timing error, or `None` when the evidence is outside the policy.
    /// Evidence without a boot id always gets the strict policy.
    fn dispersion_ms(&self, evidence: &Evidence, now: u64, uptime: Option<&Uptime>) -> Option<u32> {
        let root_ms = evidence.root_distance_ms;
        let (Some(holdover_ms), Some(boot_id)) = (self.holdover_ms, &evidence.boot_id) else {
            let capture_age = now.checked_sub(evidence.observed_unix_ms)?;
            let sample_age = now.checked_sub(evidence.sample_unix_ms)?;
            if capture_age > MAX_CAPTURE_AGE_MS || sample_age > MAX_SAMPLE_AGE_MS {
                return None;
            }
            // Include a conservative holdover allowance of 500 ppm.
            let drift_ms = u32::try_from(sample_age.div_ceil(DRIFT_DIVISOR)).ok()?;
            return root_ms
                .checked_add(drift_ms)
                .filter(|total| *total <= MAX_DISPERSION_MS);
        };
        // The host keeps its own time between synchronizations. Measure the
        // interval with the uptime clock: a reboot or a changed wall clock
        // ends the holdover until the next successful synchronization.
        let uptime = uptime?;
        if *boot_id != uptime.boot_id || root_ms > MAX_DISPERSION_MS {
            return None;
        }
        let elapsed = uptime.uptime_ms.checked_sub(evidence.sample_uptime_ms?)?;
        if elapsed > holdover_ms {
            return None;
        }
        // Both clocks share the kernel's rate, so a difference is a step.
        let step = now.abs_diff(evidence.sample_unix_ms.checked_add(elapsed)?);
        if step > MAX_HOLDOVER_STEP_MS {
            return None;
        }
        root_ms.checked_add(u32::try_from(elapsed.div_ceil(DRIFT_DIVISOR) + step).ok()?)
    }

    fn snapshot(
        &self,
        evidence: &Evidence,
        now: u64,
        uptime: Option<&Uptime>,
    ) -> Option<SecureClockSnapshot> {
        let dispersion_ms = self.dispersion_ms(evidence, now, uptime)?;
        if evidence.sample_unix_ms > evidence.observed_unix_ms
            || !(1..=3).contains(&evidence.stratum)
            || evidence.round_trip_ms > 50
            || evidence.estimated_offset_ms.unsigned_abs() > 150
        {
            return None;
        }

        // This is a local timing policy, not a guarantee of upstream accuracy.
        // In holdover the signed dispersion states the grown error; consumers
        // with the standard 25 ms limit refuse it unless they opt in too.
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
        self.snapshot(&evidence, unix_ms()?, read_uptime().as_ref())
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
    let holdover_ms = parse_holdover(env::var("AUNSORM_CLOCK_HOLDOVER_HOURS").ok().as_deref())?;
    let authority = Arc::new(Authority {
        id,
        fingerprint,
        key,
        evidence_path,
        holdover_ms,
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
                holdover_ms: None,
            },
            Evidence {
                observed_unix_ms: now - 100,
                sample_unix_ms: now - 2000,
                stratum: 2,
                round_trip_ms: 8,
                root_distance_ms: 4,
                estimated_offset_ms: 1,
                boot_id: None,
                sample_uptime_ms: None,
            },
            now,
        )
    }

    const HOUR: u64 = 3_600_000;

    /// Holdover of 24 hours, synchronized at uptime 1 hour.
    fn holdover() -> (Authority, Evidence, u64) {
        let (mut issuer, mut evidence, now) = fixture();
        issuer.holdover_ms = Some(24 * HOUR);
        evidence.boot_id = Some("boot-a".into());
        evidence.sample_uptime_ms = Some(HOUR);
        evidence.sample_unix_ms = now;
        evidence.observed_unix_ms = now + 100;
        (issuer, evidence, now)
    }

    fn uptime(boot_id: &str, uptime_ms: u64) -> Uptime {
        Uptime {
            boot_id: boot_id.into(),
            uptime_ms,
        }
    }

    #[test]
    fn holdover_keeps_local_time_and_signs_the_growing_error() {
        let (issuer, evidence, sample) = holdover();
        for (elapsed, dispersion) in [(0, 4), (HOUR, 1_804), (24 * HOUR, 43_204)] {
            let snapshot = issuer
                .snapshot(
                    &evidence,
                    sample + elapsed,
                    Some(&uptime("boot-a", HOUR + elapsed)),
                )
                .expect("snapshot");
            assert_eq!(snapshot.unix_time_ms, sample + elapsed);
            assert_eq!(snapshot.dispersion_ms, dispersion);
        }
        let late = 24 * HOUR + 1;
        assert!(issuer
            .snapshot(
                &evidence,
                sample + late,
                Some(&uptime("boot-a", HOUR + late))
            )
            .is_none());
    }

    #[test]
    fn holdover_ends_on_reboot_or_changed_wall_clock() {
        let (issuer, evidence, sample) = holdover();
        let now = sample + 2 * HOUR;
        let running = uptime("boot-a", 3 * HOUR);
        assert!(issuer.snapshot(&evidence, now, Some(&running)).is_some());
        assert!(issuer
            .snapshot(&evidence, now, Some(&uptime("boot-b", 3 * HOUR)))
            .is_none());
        assert!(issuer
            .snapshot(&evidence, now, Some(&uptime("boot-a", HOUR - 1)))
            .is_none());
        assert!(issuer.snapshot(&evidence, now, None).is_none());
        // A small step is signed as error, so consumers can follow it back.
        for moved in [now + 500, now - 500] {
            let snapshot = issuer
                .snapshot(&evidence, moved, Some(&running))
                .expect("step");
            assert_eq!(snapshot.dispersion_ms, 4 + 3_600 + 500);
        }
        for moved in [now + 1_001, now - 1_001, now + 24 * HOUR, sample - HOUR] {
            assert!(issuer.snapshot(&evidence, moved, Some(&running)).is_none());
        }
        // Evidence of a collector without holdover keeps the strict policy.
        let mut plain = evidence;
        plain.boot_id = None;
        assert!(issuer.snapshot(&plain, now, Some(&running)).is_none());
        assert!(issuer.snapshot(&plain, sample + 2_000, None).is_some());
        plain.root_distance_ms = 25;
        assert!(issuer.snapshot(&plain, sample + 2_000, None).is_none());
    }

    #[test]
    fn holdover_still_requires_a_good_synchronization() {
        let running = uptime("boot-a", HOUR + 1000);
        for worsen in [
            (|e: &mut Evidence| e.stratum = 4) as fn(&mut Evidence),
            |e| e.round_trip_ms = 51,
            |e| e.root_distance_ms = 26,
            |e| e.estimated_offset_ms = -151,
        ] {
            let (issuer, mut evidence, sample) = holdover();
            assert!(issuer
                .snapshot(&evidence, sample + 1000, Some(&running))
                .is_some());
            worsen(&mut evidence);
            assert!(issuer
                .snapshot(&evidence, sample + 1000, Some(&running))
                .is_none());
        }
    }

    #[test]
    fn holdover_setting_and_uptime_are_strict() {
        assert_eq!(parse_holdover(None).expect("unset"), None);
        assert_eq!(parse_holdover(Some("")).expect("empty"), None);
        assert_eq!(parse_holdover(Some("24")).expect("limit"), Some(24 * HOUR));
        for value in ["0", "25", "-1", "1h", " 1"] {
            assert!(parse_holdover(Some(value)).is_err());
        }
        assert_eq!(parse_uptime("12345.67 999.00\n"), Some(12_345_670));
        for value in ["", "12345", "1.2 3", "x.00 1", "1.+5 1"] {
            assert_eq!(parse_uptime(value), None);
        }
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
        let snapshot = issuer.snapshot(&evidence, now, None).expect("snapshot");
        assert!(verifier.verify(&snapshot).is_ok());
    }

    #[test]
    fn evidence_age_policy() {
        let (issuer, mut evidence, now) = fixture();
        evidence.sample_unix_ms = now - MAX_SAMPLE_AGE_MS - 1;
        assert!(issuer.snapshot(&evidence, now, None).is_none());
        evidence.sample_unix_ms = now - 100;
        evidence.observed_unix_ms = now + 1;
        assert!(issuer.snapshot(&evidence, now, None).is_none());
    }
}
