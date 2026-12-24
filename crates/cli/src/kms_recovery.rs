use std::fs::{self, File};
use std::io::{self, Read as _, Write as _};
use std::os::fd::AsRawFd as _;
use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use aunsorm_kms::{
    bound_local_backup_message, ApprovalBundle, ApprovalSignature, KmsClient, KmsConfig,
    LocalRestoreCheckpoint, BOUND_LOCAL_BACKUP_OPERATION, BOUND_LOCAL_RESTORE_OPERATION,
};
use clap::Args;
use ed25519_dalek::{Signature, VerifyingKey};
use rustix::fs::{open, Mode, OFlags};
use rustix::process::geteuid;
use serde::Deserialize;
use zeroize::Zeroizing;

use super::{CliError, CliResult};

const STORE_LIMIT: u64 = 64 * 1024 * 1024;
const EVIDENCE_LIMIT: u64 = 32 * 1024;

#[derive(Args)]
pub struct RecoveryArgs {
    #[arg(long)]
    policy_store: PathBuf,
    #[arg(long)]
    policy_store_key: PathBuf,
    #[arg(long)]
    backup: PathBuf,
    #[arg(long)]
    backup_key: PathBuf,
    #[arg(long)]
    target: String,
    #[arg(long)]
    generation: u64,
    #[arg(long)]
    authority_key: PathBuf,
    #[arg(long)]
    checkpoint: PathBuf,
    #[arg(long)]
    approvals: PathBuf,
    #[arg(long)]
    output: PathBuf,
}

#[derive(Args)]
pub struct BackupRequestArgs {
    #[arg(long)]
    policy_store: PathBuf,
    #[arg(long)]
    backup_key: PathBuf,
    #[arg(long)]
    expires_at: i64,
}

#[derive(Args)]
pub struct BackupArgs {
    #[arg(long)]
    policy_store: PathBuf,
    #[arg(long)]
    policy_store_key: PathBuf,
    #[arg(long)]
    backup_key: PathBuf,
    #[arg(long)]
    approvals: PathBuf,
    #[arg(long)]
    output: PathBuf,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CheckpointFile {
    target: String,
    generation: u64,
    backup_sha256: String,
    expires_at: i64,
    signature: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ApprovalFile {
    expires_at: i64,
    signatures: Vec<OperatorSignature>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct OperatorSignature {
    signer_id: String,
    signature: String,
}

fn invalid(message: &'static str) -> CliError {
    io::Error::new(io::ErrorKind::InvalidData, message).into()
}

fn private_file(path: &Path, limit: u64) -> CliResult<File> {
    if !path.is_absolute() {
        return Err(invalid("recovery files require absolute paths"));
    }
    let fd = open(
        path,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|_| invalid("unable to open recovery input"))?;
    let file = File::from(fd);
    let meta = file.metadata()?;
    if !meta.is_file()
        || meta.nlink() != 1
        || meta.uid() != geteuid().as_raw()
        || !matches!(meta.mode() & 0o7777, 0o400 | 0o600)
        || meta.len() > limit
    {
        return Err(invalid(
            "recovery input must be a bounded private operator-owned regular file",
        ));
    }
    Ok(file)
}

fn read_input(path: &Path, limit: u64) -> CliResult<Zeroizing<Vec<u8>>> {
    let mut bytes = Zeroizing::new(Vec::new());
    if private_file(path, limit)?
        .take(limit + 1)
        .read_to_end(&mut bytes)? as u64
        > limit
    {
        return Err(invalid("recovery input is too large"));
    }
    Ok(bytes)
}

fn raw_key(path: &Path) -> CliResult<Zeroizing<[u8; 32]>> {
    let bytes = read_input(path, 32)?;
    let material = bytes
        .as_slice()
        .try_into()
        .map_err(|_| invalid("expected a raw 32-byte key"))?;
    Ok(Zeroizing::new(material))
}

fn fixed_hex<const SIZE: usize>(text: &str) -> CliResult<[u8; SIZE]> {
    let mut bytes = [0; SIZE];
    hex::decode_to_slice(text, &mut bytes)?;
    Ok(bytes)
}

fn output_parent(output: &Path) -> CliResult<&Path> {
    let parent = output
        .parent()
        .filter(|_| output.is_absolute() && output.file_name().is_some())
        .ok_or_else(|| invalid("KMS output requires a new absolute path"))?;
    let meta = fs::symlink_metadata(parent)?;
    if !meta.is_dir() || meta.uid() != geteuid().as_raw() || meta.mode() & 0o077 != 0 {
        return Err(invalid(
            "KMS output directory must be private and operator-owned",
        ));
    }
    Ok(parent)
}

fn approval_bundle(path: &Path, operation: &str) -> CliResult<(ApprovalBundle, i64)> {
    let approved: ApprovalFile = serde_json::from_slice(&read_input(path, EVIDENCE_LIMIT)?)?;
    let signatures: CliResult<Vec<_>> = approved
        .signatures
        .into_iter()
        .map(|entry| {
            Ok(ApprovalSignature::new(
                entry.signer_id,
                fixed_hex::<64>(&entry.signature)?.to_vec(),
            ))
        })
        .collect();
    Ok((
        ApprovalBundle::new(operation, signatures?, Some(approved.expires_at)),
        approved.expires_at,
    ))
}

pub fn backup_request(args: &BackupRequestArgs) -> CliResult<()> {
    io::stdout().write_all(&bound_local_backup_message(
        &read_input(&args.policy_store, STORE_LIMIT)?,
        &*raw_key(&args.backup_key)?,
        args.expires_at,
    ))?;
    Ok(())
}

pub fn backup(args: &BackupArgs) -> CliResult<()> {
    let parent = output_parent(&args.output)?;
    let directory = File::from(
        open(
            parent,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(io::Error::from)?,
    );
    let meta = directory.metadata()?;
    if meta.uid() != geteuid().as_raw() || meta.mode() & 0o077 != 0 {
        return Err(invalid(
            "KMS output directory must be private and operator-owned",
        ));
    }
    let pinned = PathBuf::from(format!("/proc/self/fd/{}", directory.as_raw_fd()));
    let output = pinned.join(
        args.output
            .file_name()
            .ok_or_else(|| invalid("KMS output name"))?,
    );
    let (approvals, expiry) = approval_bundle(&args.approvals, BOUND_LOCAL_BACKUP_OPERATION)?;
    let backup = KmsClient::export_local_backup_bound(
        &read_input(&args.policy_store, STORE_LIMIT)?,
        &*raw_key(&args.policy_store_key)?,
        &*raw_key(&args.backup_key)?,
        expiry,
        &approvals,
    )?;
    let mut temporary = tempfile::NamedTempFile::new_in(pinned)?;
    temporary.write_all(&backup)?;
    temporary.as_file().sync_all()?;
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(io::Error::other)?;
    if now.as_secs() >= u64::try_from(expiry).map_err(io::Error::other)? {
        return Err(invalid("bound local backup deadline rejected"));
    }
    temporary
        .persist_noclobber(output)
        .map_err(|error| error.error)?;
    directory.sync_all()?;
    Ok(())
}

pub fn recover(args: &RecoveryArgs) -> CliResult<()> {
    output_parent(&args.output)?;
    let checkpoint: CheckpointFile =
        serde_json::from_slice(&read_input(&args.checkpoint, EVIDENCE_LIMIT)?)?;
    let statement = LocalRestoreCheckpoint {
        target: fixed_hex(&checkpoint.target)?,
        generation: checkpoint.generation,
        backup_sha256: fixed_hex(&checkpoint.backup_sha256)?,
        expires_at: checkpoint.expires_at,
    };
    let authority = VerifyingKey::from_bytes(&*raw_key(&args.authority_key)?)
        .map_err(|_| invalid("invalid recovery authority public key"))?;
    let (bundle, approved_expiry) =
        approval_bundle(&args.approvals, BOUND_LOCAL_RESTORE_OPERATION)?;
    let policy = private_file(&args.policy_store, STORE_LIMIT)?;
    let policy_path = PathBuf::from(format!("/proc/self/fd/{}", policy.as_raw_fd()));
    let config = KmsConfig::local_only_with_key(&policy_path, &*raw_key(&args.policy_store_key)?)?;
    let client = KmsClient::from_config_for_checkpointed_local_restore(
        config,
        fixed_hex(&args.target)?,
        args.generation,
        &authority,
        &statement,
        &Signature::from_bytes(&fixed_hex(&checkpoint.signature)?),
    )?;
    client.stage_local_recovery_file(
        &read_input(&args.backup, STORE_LIMIT)?,
        &*raw_key(&args.backup_key)?,
        approved_expiry,
        &bundle,
        &args.output,
    )?;
    Ok(())
}
