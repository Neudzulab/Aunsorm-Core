//! Opt-in recoverable receiver. Delivery itself is not an acknowledgement.
use super::*;
use aunsorm_cli::receive_outbox::{self, OutboxContext, OutboxKey, MAX_ENVELOPE_BYTES};
use base64::{engine::general_purpose::STANDARD, Engine as _};
use clap::Subcommand;
use rand_core::RngCore as _;
use rustix::fs::{
    openat, renameat, renameat_with, statat, unlinkat, AtFlags, FileType, Mode, OFlags, RenameFlags,
};
use std::os::unix::fs::DirBuilderExt as _;
use subtle::ConstantTimeEq as _;
use zeroize::ZeroizeOnDrop;

pub(super) const STATE: &str = "receive-outbox-v1.bin";
const MAX_PACKET_BYTES: u64 = 2 * 1024 * 1024;
type Receipt = [u8; 16];

#[derive(Args)]
pub struct DurableArgs {
    #[command(flatten)]
    security: SessionSecurityArgs,
    /// New path for initialization, existing private path for ordinary restart.
    #[arg(long)]
    checkpoint_dir: PathBuf,
    #[arg(long)]
    storage_key_file: PathBuf,
    #[arg(long)]
    session_id: String,
    #[arg(long)]
    metadata: PathBuf,
    #[command(subcommand)]
    command: Action,
}

#[derive(Subcommand)]
enum Action {
    Stage(StageArgs),
    Status,
    Deliver {
        #[arg(long)]
        receipt: String,
        /// Write plaintext to a new private file instead of stdout.
        #[arg(long)]
        output: Option<PathBuf>,
    },
    /// Verify an already published file without writing or acknowledging delivery.
    VerifyDelivery {
        #[arg(long)]
        receipt: String,
        #[arg(long)]
        output: PathBuf,
    },
    Ack {
        #[arg(long)]
        receipt: String,
    },
    /// Re-encrypt the current outbox using an independently provisioned key.
    RotateStorageKey {
        #[arg(long)]
        new_storage_key_file: PathBuf,
    },
}

#[derive(Args)]
struct StageArgs {
    #[arg(long)]
    input: PathBuf,
    /// Fresh peer-provisioned session root; never for a restored session.
    #[arg(long)]
    initialize_with_root_file: Option<PathBuf>,
    #[arg(long, conflicts_with = "aad_file")]
    aad: Option<String>,
    #[arg(long)]
    aad_file: Option<PathBuf>,
}

struct SessionContext<'a> {
    id: [u8; 16],
    strict: bool,
    metadata: &'a SessionMetadata,
    digest: String,
}

#[derive(Serialize, Deserialize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
struct Pending {
    receipt: Receipt,
    payload_base64: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Record {
    checkpoint: Checkpoint,
    pending: Option<Pending>,
    last_ack: Option<Receipt>,
}

fn reject(message: &'static str) -> CliError {
    io::Error::new(io::ErrorKind::InvalidData, message).into()
}

fn key_error() -> CliError {
    reject("could not seal or authenticate private receive outbox record")
}

fn read_record(
    directory: &File,
    key: &OutboxKey,
    context: OutboxContext,
) -> CliResult<Option<Record>> {
    let file = match openat(
        directory,
        STATE,
        OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NONBLOCK,
        Mode::empty(),
    ) {
        Ok(fd) => File::from(fd),
        Err(rustix::io::Errno::NOENT) => return Ok(None),
        Err(error) => return Err(io::Error::from(error).into()),
    };
    let meta = file.metadata()?;
    if !meta.is_file()
        || meta.uid() != rustix::process::geteuid().as_raw()
        || meta.nlink() != 1
        || meta.mode() & 0o077 != 0
    {
        return Err(reject(
            "receive outbox requires a private owner-controlled regular file",
        ));
    }
    let mut bytes = Vec::new();
    file.take((MAX_ENVELOPE_BYTES + 1) as u64)
        .read_to_end(&mut bytes)?;
    let record = receive_outbox::open(key, context, &bytes).map_err(|_| key_error())?;
    serde_json::from_slice(&record)
        .map(Some)
        .map_err(|_| reject("invalid private receive outbox record"))
}

fn store_record(
    directory: &File,
    key: &OutboxKey,
    context: OutboxContext,
    record: &Record,
    mode: SnapshotWrite,
) -> CliResult<()> {
    let bytes = Zeroizing::new(serde_json::to_vec(record)?);
    let sealed = receive_outbox::seal(key, context, &bytes).map_err(|_| key_error())?;
    publish_record(directory, &sealed, mode)
}

/// Publish in the same opened directory whose lock guards the record read.
fn publish_record(directory: &File, sealed: &[u8], mode: SnapshotWrite) -> CliResult<()> {
    if matches!(mode, SnapshotWrite::Replace) {
        let meta = statat(directory, STATE, AtFlags::SYMLINK_NOFOLLOW).map_err(io::Error::from)?;
        if FileType::from_raw_mode(meta.st_mode) != FileType::RegularFile
            || meta.st_uid != rustix::process::geteuid().as_raw()
            || meta.st_nlink != 1
            || meta.st_mode & 0o077 != 0
        {
            return Err(reject(
                "receive outbox requires a private owner-controlled regular file",
            ));
        }
    }
    let mut suffix = [0_u8; 16];
    aunsorm_core::AunsormNativeRng::new()
        .try_fill_bytes(&mut suffix)
        .map_err(|_| reject("receive outbox temporary name randomness unavailable"))?;
    let name = format!(".outbox-{}.tmp", hex::encode(suffix));
    let fd = openat(
        directory,
        name.as_str(),
        OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::CLOEXEC | OFlags::NOFOLLOW,
        Mode::RUSR | Mode::WUSR,
    )
    .map_err(io::Error::from)?;
    let mut file = File::from(fd);
    let result = (|| -> io::Result<()> {
        file.write_all(sealed)?;
        file.sync_all()?;
        match mode {
            SnapshotWrite::Create => renameat_with(
                directory,
                name.as_str(),
                directory,
                STATE,
                RenameFlags::NOREPLACE,
            ),
            SnapshotWrite::Replace => renameat(directory, name.as_str(), directory, STATE),
        }
        .map_err(io::Error::from)
    })();
    if let Err(error) = result {
        let _ = unlinkat(directory, name.as_str(), AtFlags::empty());
        return Err(error.into());
    }
    directory
        .sync_all()
        .map_err(CliError::SnapshotDurabilityUnconfirmed)
}

fn open_fresh_directory(path: &Path) -> CliResult<(LockedDirectory, File)> {
    let leaf = path
        .file_name()
        .ok_or_else(|| reject("fresh receive outbox requires a new directory name"))?;
    let parent = path
        .parent()
        .filter(|dir| !dir.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let parent = fs::canonicalize(parent)?;
    let anchor = File::open(&parent)?;
    validate_directory(&anchor.metadata()?)?;
    let path = parent.join(leaf);
    // Single mkdir with no reuse, even if an existing directory is empty.
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&path)
        .map_err(|error| {
            if error.kind() == io::ErrorKind::AlreadyExists {
                reject("fresh initialization requires a previously unused directory path")
            } else {
                error.into()
            }
        })?;
    Ok((LockedDirectory::open(&path)?, anchor))
}

fn read_external_storage_key(path: &Path, directory: &Path) -> CliResult<Zeroizing<[u8; 32]>> {
    if fs::canonicalize(path)?.starts_with(fs::canonicalize(directory)?) {
        return Err(reject(
            "keep the storage key outside the receive checkpoint directory",
        ));
    }
    Ok(ratchet_root_file::read(path)?)
}

pub fn run_durable(args: &DurableArgs, strict: bool) -> CliResult<()> {
    args.security
        .ensure_supported(SessionStateProtection::EncryptedOutbox)?;
    let initialize = match &args.command {
        Action::Stage(stage) => stage.initialize_with_root_file.is_some(),
        _ => false,
    };
    let (dir, new_directory_parent) = if initialize {
        let (dir, anchor) = open_fresh_directory(&args.checkpoint_dir)?;
        (dir, Some(anchor))
    } else {
        (LockedDirectory::open(&args.checkpoint_dir)?, None)
    };
    if dir.lock.metadata()?.uid() != rustix::process::geteuid().as_raw() {
        return Err(reject(
            "receive outbox requires an owner-controlled directory",
        ));
    }
    match statat(&dir.lock, super::FILE_NAME, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(_) => {
            return Err(reject(
                "use a new outbox directory and a freshly provisioned session",
            ));
        }
        Err(rustix::io::Errno::NOENT) => (),
        Err(error) => return Err(io::Error::from(error).into()),
    }
    let storage = read_external_storage_key(&args.storage_key_file, &dir.path)?;
    let key = OutboxKey::from_storage_key(&storage).map_err(|_| key_error())?;
    let session = decode_fixed(&args.session_id, "session-id")?;
    let metadata = load_metadata_file(&args.metadata)?;
    metadata.ensure_strict(strict)?;
    let digest = metadata_digest(&metadata)?;
    let digest_bytes = hex::decode(&digest)?
        .try_into()
        .map_err(|_| invalid_data())?;
    let context = OutboxContext::new(session, digest_bytes, strict);
    let current = read_record(&dir.lock, &key, context)?;
    if let Some(record) = &current {
        record.checkpoint.to_ratchet(session, strict, &digest)?;
    }

    match &args.command {
        Action::Stage(stage_args) => {
            let session = SessionContext {
                id: session,
                strict,
                metadata: &metadata,
                digest,
            };
            let (record, mode, receipt) = stage(stage_args, current, session, &storage)?;
            store_record(&dir.lock, &key, context, &record, mode)?;
            if let Some(anchor) = new_directory_parent {
                anchor
                    .sync_all()
                    .map_err(CliError::SnapshotDurabilityUnconfirmed)?;
            }
            writeln!(io::stdout().lock(), "{}", hex::encode(receipt))?;
        }
        Action::Status => {
            let record = current.ok_or_else(|| reject("receive outbox is not initialized"))?;
            if let Some(pending) = record.pending {
                writeln!(io::stdout().lock(), "{}", hex::encode(pending.receipt))?;
            }
        }
        Action::Deliver { receipt, output } => {
            deliver(current, receipt, output.as_deref(), &dir.path)?;
        }
        Action::VerifyDelivery { receipt, output } => {
            let bytes = pending_bytes(current, receipt)?;
            verify_delivery(output, &dir.path, &bytes)?;
        }
        Action::Ack { receipt } => {
            let receipt = parse_receipt(receipt)?;
            let mut record = current.ok_or_else(|| reject("receive outbox is not initialized"))?;
            if record.last_ack == Some(receipt) {
                return Ok(());
            }
            if record.pending.as_ref().is_none_or(|p| p.receipt != receipt) {
                return Err(reject("no matching pending delivery"));
            }
            record.pending = None;
            record.last_ack = Some(receipt);
            store_record(&dir.lock, &key, context, &record, SnapshotWrite::Replace)?;
        }
        Action::RotateStorageKey {
            new_storage_key_file,
        } => {
            rotate(
                &dir.lock,
                &dir.path,
                new_storage_key_file,
                &storage,
                context,
                current,
            )?;
        }
    }
    Ok(())
}

fn deliver(
    current: Option<Record>,
    receipt: &str,
    output: Option<&Path>,
    checkpoint: &Path,
) -> CliResult<()> {
    let bytes = pending_bytes(current, receipt)?;
    if let Some(path) = output {
        return publish_delivery(path, checkpoint, &bytes);
    }
    let mut out = io::stdout().lock();
    out.write_all(&bytes)?;
    out.flush()?;
    Ok(())
}

fn pending_bytes(current: Option<Record>, receipt: &str) -> CliResult<Zeroizing<Vec<u8>>> {
    let receipt = parse_receipt(receipt)?;
    let pending = current
        .and_then(|record| record.pending)
        .filter(|pending| pending.receipt == receipt)
        .ok_or_else(|| reject("no matching pending delivery"))?;
    STANDARD
        .decode(&pending.payload_base64)
        .map(Zeroizing::new)
        .map_err(|_| reject("invalid private pending payload"))
}

fn delivery_destination<'a>(
    path: &'a Path,
    checkpoint: &Path,
) -> CliResult<(PathBuf, &'a std::ffi::OsStr, File)> {
    let leaf = path
        .file_name()
        .filter(|name| *name != "-")
        .ok_or_else(|| reject("delivery requires an output file name"))?;
    let parent = path
        .parent()
        .filter(|dir| !dir.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let parent = fs::canonicalize(parent)?;
    if parent.starts_with(fs::canonicalize(checkpoint)?) {
        return Err(reject(
            "keep delivery files outside the receive checkpoint directory",
        ));
    }
    let directory = File::open(&parent)?;
    validate_directory(&directory.metadata()?)?;
    Ok((parent, leaf, directory))
}

// The consumer owns this file and must explicitly acknowledge the receipt.
fn publish_delivery(path: &Path, checkpoint: &Path, bytes: &[u8]) -> CliResult<()> {
    let (parent, leaf, directory) = delivery_destination(path, checkpoint)?;
    let mut file = tempfile::NamedTempFile::new_in(&parent)?;
    file.as_file_mut().write_all(bytes)?;
    file.as_file().sync_all()?;
    file.persist_noclobber(parent.join(leaf))
        .map_err(|err| err.error)?;
    directory
        .sync_all()
        .map_err(CliError::SnapshotDurabilityUnconfirmed)?;
    Ok(())
}

fn verify_delivery(path: &Path, checkpoint: &Path, expected: &[u8]) -> CliResult<()> {
    const MISMATCH: &str = "existing delivery does not match the pending receipt";
    let (_, leaf, dir) = delivery_destination(path, checkpoint)?;
    let uid = rustix::process::geteuid().as_raw();
    if dir.metadata()?.uid() != uid {
        return Err(reject(
            "delivery verification requires an owner-controlled directory",
        ));
    }
    // Anchor to the validated directory. Nonblocking prevents hangs on special files.
    let fd = openat(
        &dir,
        leaf,
        OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NONBLOCK,
        Mode::empty(),
    )
    .map_err(io::Error::from)?;
    let mut file = File::from(fd);
    let meta = file.metadata()?;
    if !meta.is_file() || meta.uid() != uid || meta.nlink() != 1 || meta.mode() & 0o077 != 0 {
        return Err(reject(
            "delivery verification requires a private regular file without aliases",
        ));
    }
    if meta.len() != expected.len() as u64 {
        return Err(reject(MISMATCH));
    }
    let mut actual = Zeroizing::new(vec![0; expected.len()]);
    file.read_exact(&mut actual)?;
    let mut extra = Zeroizing::new([0u8; 1]);
    if file.read(&mut extra[..])? != 0 || !bool::from(actual.as_slice().ct_eq(expected)) {
        return Err(reject(MISMATCH));
    }
    file.sync_all()
        .map_err(CliError::SnapshotDurabilityUnconfirmed)?;
    dir.sync_all()
        .map_err(CliError::SnapshotDurabilityUnconfirmed)?;
    Ok(())
}

fn rotate(
    lock: &File,
    directory: &Path,
    new_key_file: &Path,
    storage: &[u8; 32],
    context: OutboxContext,
    current: Option<Record>,
) -> CliResult<()> {
    let record = current.ok_or_else(|| reject("receive outbox is not initialized"))?;
    let replacement = read_external_storage_key(new_key_file, directory)?;
    if replacement.as_ref() == storage {
        return Err(reject(
            "replacement storage key must differ from the current key",
        ));
    }
    let key = OutboxKey::from_storage_key(&replacement).map_err(|_| key_error())?;
    store_record(lock, &key, context, &record, SnapshotWrite::Replace)
}

fn stage(
    args: &StageArgs,
    current: Option<Record>,
    session: SessionContext<'_>,
    storage: &[u8; 32],
) -> CliResult<(Record, SnapshotWrite, Receipt)> {
    let (mut ratchet, last_ack, mode) = match (current, &args.initialize_with_root_file) {
        (Some(record), None) if record.pending.is_none() => (
            record.checkpoint.to_ratchet(session.id, session.strict, &session.digest)?,
            record.last_ack,
            SnapshotWrite::Replace,
        ),
        (None, Some(root_path)) => {
            let root = ratchet_root_file::read(root_path)?;
            if root.as_ref() == storage {
                return Err(reject("a separate storage key is required"));
            }
            (SessionRatchet::from_state(SessionRatchetState::new(*root, session.id, 0, session.strict)), None, SnapshotWrite::Create)
        }
        _ => return Err(reject("receive requires explicit fresh initialization, or acknowledgement of the current pending delivery")),
    };
    let mut packet = String::new();
    File::open(&args.input)?
        .take(MAX_PACKET_BYTES + 1)
        .read_to_string(&mut packet)?;
    if packet.len() as u64 > MAX_PACKET_BYTES {
        return Err(reject("receive outbox input packet exceeds the limit"));
    }
    let aad = load_aad(args.aad.as_deref(), args.aad_file.as_deref())?;
    let mut replay = SessionStore::new();
    let (decrypted, outcome) = decrypt_session(SessionDecryptParams {
        ratchet: &mut ratchet,
        metadata: session.metadata,
        store: &mut replay,
        aad: &aad,
        packet: packet.trim(),
    })?;
    let plaintext = Zeroizing::new(decrypted.plaintext);
    // Bound the payload before its Base64 representation is allocated.
    if plaintext.len() > MAX_ENVELOPE_BYTES / 2 {
        return Err(reject("receive outbox payload exceeds the limit"));
    }
    let state = ratchet.export_state();
    if outcome.session_id != session.id
        || outcome.message_no.checked_add(1) != Some(state.message_no)
    {
        return Err(invalid_data().into());
    }
    let mut receipt = [0_u8; 16];
    aunsorm_core::AunsormNativeRng::new()
        .try_fill_bytes(&mut receipt)
        .map_err(|_| reject("receive receipt randomness unavailable"))?;
    if last_ack == Some(receipt) {
        return Err(reject("receive receipt collision"));
    }
    let record = Record {
        checkpoint: Checkpoint {
            schema: SCHEMA,
            metadata_sha256: session.digest,
            last_accepted: outcome.message_no,
            ratchet: PersistedRatchet::from_state(&state),
        },
        pending: Some(Pending {
            receipt,
            payload_base64: STANDARD.encode(&plaintext),
        }),
        last_ack,
    };
    Ok((record, mode, receipt))
}

fn parse_receipt(s: &str) -> CliResult<Receipt> {
    let mut receipt = [0_u8; 16];
    hex::decode_to_slice(s, &mut receipt).map_err(|_| reject("invalid delivery receipt"))?;
    Ok(receipt)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn publication_preserves_exclusive_create_and_atomic_replacement() {
        let temp = tempfile::tempdir().expect("test directory");
        let path = temp.path().join("outbox");
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&path)
            .expect("private outbox");
        let directory = LockedDirectory::open(&path).expect("lock private outbox");
        let state = path.join(STATE);
        publish_record(&directory.lock, b"first", SnapshotWrite::Create).expect("publish");
        assert!(matches!(
            publish_record(&directory.lock, b"other", SnapshotWrite::Create),
            Err(CliError::Io(error)) if error.kind() == io::ErrorKind::AlreadyExists
        ));
        assert_eq!(fs::read(&state).expect("first value"), b"first");
        publish_record(&directory.lock, b"second", SnapshotWrite::Replace).expect("replace");
        assert_eq!(fs::read(&state).expect("second value"), b"second");
        assert_eq!(
            fs::metadata(state).expect("private mode").mode() & 0o777,
            0o600
        );
        assert_eq!(fs::read_dir(path).expect("list private outbox").count(), 1);
    }
}
