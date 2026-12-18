//! Offline, Linux-only V2 context issuance for a trusted operator.

use std::{
    fs::{self, File},
    io::{self, Read, Write},
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
    time::{Duration, SystemTime},
};

use aunsorm_jwt::{calibration_v2::ExpectedCalibrationV2, Ed25519KeyPair, JwtSigner};
use base64::{
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
    Engine as _,
};
use rustix::{
    fs::{open, Mode, OFlags},
    process::geteuid,
};
use serde::Deserialize;
use sha2::{Digest as _, Sha256};
use zeroize::Zeroizing;

use crate::{CliError, CliResult};

const POLICY_LIMIT: u64 = 8192;
const NOTE_LIMIT: u64 = 8192;
const SALT_LIMIT: u64 = 5466;
const SCHEMA: &str = "aunsorm-calibration-v2-issuer/v1";

#[derive(clap::Args)]
pub struct Args {
    /// Private operator-owned JSON policy independently pinning the signer and scope
    #[arg(long)]
    policy_file: PathBuf,
    /// Private operator-owned file with exactly 32 raw Ed25519 seed bytes
    #[arg(long)]
    signing_key_file: PathBuf,
    /// New assertion file in a private operator-owned directory; never overwritten
    #[arg(long)]
    output: PathBuf,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Policy {
    schema: String,
    issuer: String,
    tenant: String,
    key_id: String,
    issuer_key_sha256: String,
    organization_salt_file: PathBuf,
    calibration_note_file: PathBuf,
    lifetime_secs: u64,
}

fn invalid(message: &'static str) -> CliError {
    io::Error::new(io::ErrorKind::InvalidData, message).into()
}

fn private_input(path: &Path, limit: u64) -> CliResult<Zeroizing<Vec<u8>>> {
    if !path.is_absolute() {
        return Err(invalid("V2 issuer inputs require absolute paths"));
    }
    let fd = open(
        path,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|_| invalid("V2 issuer input cannot be opened"))?;
    let file = File::from(fd);
    let meta = file.metadata()?;
    if !meta.is_file()
        || meta.nlink() != 1
        || meta.uid() != geteuid().as_raw()
        || !matches!(meta.mode() & 0o7777, 0o400 | 0o600)
        || meta.len() > limit
    {
        return Err(invalid(
            "V2 issuer input must be a bounded private operator-owned regular file",
        ));
    }
    let capacity =
        usize::try_from(limit + 1).map_err(|_| invalid("V2 issuer input limit rejected"))?;
    let mut bytes = Zeroizing::new(Vec::with_capacity(capacity));
    if file.take(limit + 1).read_to_end(&mut bytes)? as u64 > limit {
        return Err(invalid("V2 issuer input is too large"));
    }
    Ok(bytes)
}

fn load_policy(path: &Path) -> CliResult<Policy> {
    let bytes = private_input(path, POLICY_LIMIT)?;
    let shape: serde_json::Value = serde_json::from_slice(&bytes)
        .map_err(|_| invalid("V2 issuer policy is not valid JSON"))?;
    if !shape.is_object() {
        return Err(invalid("V2 issuer policy must be a JSON object"));
    }
    let policy: Policy =
        serde_json::from_slice(&bytes).map_err(|_| invalid("V2 issuer policy schema rejected"))?;
    if policy.schema != SCHEMA
        || !(1..=256).contains(&policy.issuer.len())
        || !policy.issuer.bytes().all(|b| b.is_ascii_graphic())
        || !(1..=128).contains(&policy.key_id.len())
        || !policy
            .key_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._:-".contains(&b))
        || policy.tenant.len() > 342
        || !(1..=3600).contains(&policy.lifetime_secs)
        || policy.issuer_key_sha256.len() != 64
        || !policy
            .issuer_key_sha256
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(invalid("V2 issuer policy is outside supported bounds"));
    }
    Ok(policy)
}

fn signer_for(path: &Path, policy: &Policy) -> CliResult<JwtSigner> {
    let bytes = private_input(path, 32)?;
    let mut seed = Zeroizing::new([0_u8; 32]);
    if bytes.len() != seed.len() || bytes.iter().all(|&b| b == 0) {
        return Err(invalid("V2 issuer signing key format rejected"));
    }
    seed.copy_from_slice(&bytes);
    let key = Ed25519KeyPair::from_seed(policy.key_id.clone(), *seed)
        .map_err(|_| invalid("V2 issuer signing key rejected"))?;
    let pin = hex::encode(Sha256::digest(key.verifying_key().as_bytes()));
    if key.verifying_key().is_weak() || pin != policy.issuer_key_sha256 {
        return Err(invalid(
            "V2 issuer signing key does not match the provisioned pin",
        ));
    }
    Ok(JwtSigner::new(key))
}

fn issue_from_policy(args: &Args) -> CliResult<Zeroizing<String>> {
    let policy = load_policy(&args.policy_file)?;
    let tenant = URL_SAFE_NO_PAD
        .decode(&policy.tenant)
        .map_err(|_| invalid("V2 issuer tenant encoding rejected"))?;
    if tenant.is_empty() || URL_SAFE_NO_PAD.encode(&tenant) != policy.tenant {
        return Err(invalid("V2 issuer tenant encoding rejected"));
    }
    let encoded_salt = private_input(&policy.organization_salt_file, SALT_LIMIT)?;
    let encoded_salt = std::str::from_utf8(&encoded_salt)
        .map_err(|_| invalid("V2 issuer organization salt encoding rejected"))?
        .trim_end_matches(['\r', '\n']);
    let mut salt = Zeroizing::new(vec![0_u8; 4098]);
    let salt_len = STANDARD
        .decode_slice(encoded_salt, &mut salt)
        .map_err(|_| invalid("V2 issuer organization salt encoding rejected"))?;
    let note = private_input(&policy.calibration_note_file, NOTE_LIMIT)?;
    let note = std::str::from_utf8(&note)
        .map_err(|_| invalid("V2 issuer calibration note encoding rejected"))?;
    let expected = ExpectedCalibrationV2::new(&policy.issuer, &tenant, &salt[..salt_len], note)
        .map_err(|_| invalid("V2 issuer context rejected"))?;
    let signer = signer_for(&args.signing_key_file, &policy)?;
    let token = expected
        .issue_assertion(
            &signer,
            SystemTime::now(),
            Duration::from_secs(policy.lifetime_secs),
        )
        .map_err(|_| invalid("V2 issuer could not issue and verify the assertion"))?;
    Ok(Zeroizing::new(token))
}

fn write_private(path: &Path, token: &str) -> CliResult<()> {
    let parent = path
        .parent()
        .filter(|_| path.is_absolute() && path.file_name().is_some())
        .ok_or_else(|| invalid("V2 issuer output requires an absolute file path"))?;
    let meta = fs::symlink_metadata(parent)?;
    if !meta.is_dir() || meta.uid() != geteuid().as_raw() || meta.mode() & 0o077 != 0 {
        return Err(invalid(
            "V2 issuer output directory must be private and operator-owned",
        ));
    }
    let mut temporary = tempfile::NamedTempFile::new_in(parent)?;
    temporary.write_all(token.as_bytes())?;
    temporary.write_all(b"\n")?;
    temporary.as_file().sync_all()?;
    temporary
        .persist_noclobber(path)
        .map_err(|_| invalid("V2 issuer output must not already exist"))?;
    File::open(parent)?.sync_all()?;
    Ok(())
}

pub fn issue(args: &Args) -> CliResult<()> {
    write_private(&args.output, &issue_from_policy(args)?)
}
