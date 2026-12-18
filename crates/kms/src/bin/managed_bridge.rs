#![forbid(unsafe_code)]
#![deny(warnings)]

//! One-shot local status interface. No listener, mutation or record plaintext.

use aunsorm_kms::{
    managed_packet::{
        assess_managed_bridge, ManagedGrantTemporalEvidence, ManagedPacketScope, ManagedWriteGrant,
    },
    KmsClient, KmsConfig, MlKemSeedContext, SeedAlgorithm,
};
use ed25519_dalek::VerifyingKey;
use serde::{Deserialize, Serialize};
use std::{
    env, fs,
    io::{self, Read, Write},
    path::{Path, PathBuf},
    process::ExitCode,
    time::{SystemTime, UNIX_EPOCH},
};
use zeroize::Zeroizing;

const MAX_PROFILE: u64 = 8192;
const MAX_STORE: u64 = 4 * 1024 * 1024;
const MAX_GRANT: u64 = 4096;
const SCHEMA: &str = "aunsorm-managed-bridge/v1";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Profile {
    schema: String,
    application: String,
    deployment: String,
    license_id: String,
    calibration_sha256: String,
    key_ref: String,
    case_issuer: String,
    case_kid: String,
    case_ed25519_public_key_hex: String,
    tenant_id: String,
    recipient_id: String,
    wrapping_key_id: String,
    generation: u64,
    kms_store: PathBuf,
    kms_store_key: PathBuf,
    mlkem_public_key: PathBuf,
    protected_seed_record: PathBuf,
}

#[derive(Clone, Copy)]
enum Failure {
    Usage,
    Input,
    Verification,
    Transport,
}

impl Failure {
    const fn description(self) -> &'static str {
        match self {
            Self::Usage => {
                "usage: aunsorm-managed-bridge capabilities | status PROFILE_PATH GRANT_PATH"
            }
            Self::Input => "managed bridge input unavailable or invalid",
            Self::Verification => "managed bridge verification rejected",
            Self::Transport => "managed bridge response unavailable",
        }
    }
}

#[derive(Serialize)]
#[serde(rename_all = "snake_case")]
enum GrantWindow {
    WithinWindow,
    NotYetValid,
    Expired,
}

#[derive(Serialize)]
struct Report {
    schema: &'static str,
    profile: &'static str,
    mode: &'static str,
    status: bool,
    write: bool,
    decrypt: bool,
    fallback: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    grant_window: Option<GrantWindow>,
    #[serde(skip_serializing_if = "Option::is_none")]
    clock: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    local_kms_record: Option<&'static str>,
}

impl Report {
    const fn capabilities() -> Self {
        Self {
            schema: SCHEMA,
            profile: "mlkem768-v2",
            mode: "read_only",
            status: true,
            write: false,
            decrypt: false,
            fallback: false,
            grant_window: None,
            clock: None,
            local_kms_record: None,
        }
    }
}

fn check_file(path: &Path, limit: u64) -> Result<(), Failure> {
    if !path.is_absolute() {
        return Err(Failure::Input);
    }
    let metadata = fs::metadata(path).map_err(|_| Failure::Input)?;
    if !metadata.is_file() || metadata.len() > limit {
        return Err(Failure::Input);
    }
    Ok(())
}

fn read_bounded(path: &Path, limit: u64) -> Result<Zeroizing<Vec<u8>>, Failure> {
    check_file(path, limit)?;
    let file = fs::File::open(path).map_err(|_| Failure::Input)?;
    let mut bytes = Zeroizing::new(Vec::new());
    let read = file
        .take(limit + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| Failure::Input)?;
    if u64::try_from(read).map_err(|_| Failure::Input)? > limit {
        return Err(Failure::Input);
    }
    Ok(bytes)
}

fn read_exact<const N: usize>(path: &Path) -> Result<Zeroizing<[u8; N]>, Failure> {
    check_file(path, u64::try_from(N).map_err(|_| Failure::Input)?)?;
    let mut bytes = Zeroizing::new([0; N]);
    let mut file = fs::File::open(path).map_err(|_| Failure::Input)?;
    file.read_exact(&mut bytes[..])
        .map_err(|_| Failure::Input)?;
    let mut extra = Zeroizing::new([0]);
    if file.read(&mut extra[..]).map_err(|_| Failure::Input)? != 0 {
        return Err(Failure::Input);
    }
    Ok(bytes)
}

fn hex_array<const N: usize>(value: &str) -> Result<[u8; N], Failure> {
    if value.len() != N * 2
        || !value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(Failure::Input);
    }
    let mut bytes = [0; N];
    hex::decode_to_slice(value, &mut bytes).map_err(|_| Failure::Input)?;
    Ok(bytes)
}

fn status(profile_path: &Path, grant_path: &Path, now: u64) -> Result<Report, Failure> {
    let data = read_bounded(profile_path, MAX_PROFILE)?;
    let shape: serde_json::Value = serde_json::from_slice(&data).map_err(|_| Failure::Input)?;
    if !shape.is_object() {
        return Err(Failure::Input);
    }
    let profile: Profile = serde_json::from_slice(&data).map_err(|_| Failure::Input)?;
    if profile.schema != SCHEMA {
        return Err(Failure::Input);
    }
    let verifier = VerifyingKey::from_bytes(&hex_array(&profile.case_ed25519_public_key_hex)?)
        .map_err(|_| Failure::Input)?;
    let token = read_bounded(grant_path, MAX_GRANT + 2)?;
    let token = std::str::from_utf8(&token).map_err(|_| Failure::Input)?;
    let token = token
        .strip_suffix("\r\n")
        .or_else(|| token.strip_suffix('\n'))
        .unwrap_or(token);
    if u64::try_from(token.len()).map_err(|_| Failure::Input)? > MAX_GRANT {
        return Err(Failure::Input);
    }

    let calibration = hex_array(&profile.calibration_sha256)?;
    let public_key = read_exact::<1184>(&profile.mlkem_public_key)?;
    let seed_record = read_exact::<92>(&profile.protected_seed_record)?;
    let seed = MlKemSeedContext {
        tenant_id: hex_array(&profile.tenant_id)?,
        recipient_id: hex_array(&profile.recipient_id)?,
        wrapping_key_id: hex_array(&profile.wrapping_key_id)?,
        generation: profile.generation,
        algorithm: SeedAlgorithm::MlKem768,
    };
    let scope = ManagedPacketScope {
        application: &profile.application,
        deployment: &profile.deployment,
        license_id: &profile.license_id,
        calibration_sha256: &calibration,
        key_ref: &profile.key_ref,
        seed: &seed,
        public_key: &public_key[..],
        seed_record: &seed_record,
    };
    let grant = ManagedWriteGrant {
        compact_jws: token,
        verifying_key: &verifier,
        issuer: &profile.case_issuer,
        kid: &profile.case_kid,
        now,
    };

    // These are read-only operator mounts. Core opens the encrypted store
    // itself; the path must not be replaceable by another local writer.
    check_file(&profile.kms_store, MAX_STORE)?;
    let key = read_exact::<32>(&profile.kms_store_key)?;
    let config = KmsConfig::local_only_with_key(&profile.kms_store, &key[..])
        .map_err(|_| Failure::Verification)?;
    let client = KmsClient::from_config(config).map_err(|_| Failure::Verification)?;
    let grant_window =
        match assess_managed_bridge(&client, &scope, &grant).map_err(|_| Failure::Verification)? {
            ManagedGrantTemporalEvidence::NotYetValid => GrantWindow::NotYetValid,
            ManagedGrantTemporalEvidence::WithinWindow => GrantWindow::WithinWindow,
            ManagedGrantTemporalEvidence::Expired(_) => GrantWindow::Expired,
            _ => return Err(Failure::Verification),
        };
    Ok(Report {
        grant_window: Some(grant_window),
        clock: Some("local_os_unattested"),
        local_kms_record: Some("authenticated"),
        ..Report::capabilities()
    })
}

fn run() -> Result<(), Failure> {
    let args: Vec<_> = env::args_os().skip(1).collect();
    let report = match args.as_slice() {
        [command] if command == "capabilities" => Report::capabilities(),
        [command, profile, grant] if command == "status" => {
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_err(|_| Failure::Input)?
                .as_secs();
            status(Path::new(profile), Path::new(grant), now)?
        }
        _ => return Err(Failure::Usage),
    };
    let mut out = io::BufWriter::new(io::stdout().lock());
    serde_json::to_writer(&mut out, &report).map_err(|_| Failure::Transport)?;
    out.write_all(b"\n").map_err(|_| Failure::Transport)?;
    out.flush().map_err(|_| Failure::Transport)
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(failure) => {
            let _ = writeln!(io::stderr().lock(), "{}", failure.description());
            ExitCode::FAILURE
        }
    }
}
