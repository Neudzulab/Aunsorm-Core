//! Experimental Linux receiver. Its committed state is the acceptance record;
//! stdout is a separate, non-recoverable delivery channel.

use std::fs::{self, File, Metadata};
use std::io::{self, Read as _, Write as _};
use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};

use aunsorm_core::{SessionRatchet, SessionRatchetState};
use aunsorm_packet::{decrypt_session, SessionDecryptParams, SessionMetadata, SessionStore};
use clap::Args;
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use zeroize::Zeroizing;

use crate::{
    decode_fixed, load_aad, load_metadata_file, ratchet_root_file, ratchet_snapshot, CliError,
    CliResult, PersistedRatchet, SessionSecurityArgs, SessionStateProtection, SnapshotWrite,
};

mod durable_delivery;
pub use durable_delivery::{run_durable, DurableArgs};

const FILE_NAME: &str = "receive-v1.json";
const SCHEMA: u8 = 1;
const MAX_CHECKPOINT: usize = 2048;
const INVALID: &str = "invalid receive checkpoint; no legacy fallback";

#[derive(Args)]
pub struct ReceiveArgs {
    #[command(flatten)]
    security: SessionSecurityArgs,
    /// Önceden oluşturulmuş, yalnızca sahibinin eriştiği oturum dizini
    #[arg(long, value_name = "DIR")]
    checkpoint_dir: PathBuf,
    /// Güvenilir oturum başlangıcından alınan meta veri JSON dosyası
    #[arg(long, value_name = "PATH")]
    metadata: PathBuf,
    /// Beklenen oturum kimliği (Base64)
    #[arg(long, value_name = "B64")]
    session_id: String,
    /// Şifreli girdi paketi (Base64)
    #[arg(long, value_name = "PATH")]
    r#in: PathBuf,
    /// Yalnızca yeni oturumu başlatırken özel kök anahtar dosyası
    #[arg(long, value_name = "PATH")]
    initialize_with_root_file: Option<PathBuf>,
    /// Ek AAD metni
    #[arg(long, value_name = "TEXT", conflicts_with = "aad_file")]
    aad: Option<String>,
    /// Ek AAD dosyası
    #[arg(long, value_name = "PATH")]
    aad_file: Option<PathBuf>,
}

struct LockedDirectory {
    path: PathBuf,
    // Linux flock follows the open directory, not the replaceable state file.
    _lock: File,
}

impl LockedDirectory {
    fn open(path: &Path) -> io::Result<Self> {
        let path: PathBuf = path.components().collect();
        let before = fs::symlink_metadata(&path)?;
        validate_directory(&before)?;
        let lock = File::open(&path)?;
        let after = lock.metadata()?;
        validate_directory(&after)?;
        if (before.dev(), before.ino()) != (after.dev(), after.ino()) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "receive checkpoint directory changed while opening",
            ));
        }
        lock.try_lock().map_err(io::Error::from)?;
        Ok(Self { path, _lock: lock })
    }

    fn state_path(&self) -> PathBuf {
        self.path.join(FILE_NAME)
    }
}

fn validate_directory(metadata: &Metadata) -> io::Result<()> {
    if !metadata.is_dir() || metadata.mode() & 0o077 != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "receive checkpoint requires a private directory (mode 0700)",
        ));
    }
    Ok(())
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Checkpoint {
    schema: u8,
    metadata_sha256: String,
    last_accepted: u64,
    ratchet: PersistedRatchet,
}

impl Checkpoint {
    fn read(path: &Path) -> CliResult<Self> {
        let mut file = File::open(path)?;
        let info = file.metadata()?;
        if !info.is_file() || info.nlink() != 1 || info.mode() & 0o077 != 0 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "receive checkpoint requires a private regular file without aliases",
            )
            .into());
        }
        let len = usize::try_from(info.len()).map_err(|_| invalid_data())?;
        if len > MAX_CHECKPOINT {
            return Err(invalid_data().into());
        }
        let mut json = Zeroizing::new([0_u8; MAX_CHECKPOINT]);
        file.read_exact(&mut json[..len])?;
        let mut extra = Zeroizing::new([0_u8; 1]);
        if file.read(&mut extra[..])? != 0 {
            return Err(invalid_data().into());
        }
        serde_json::from_slice(&json[..len]).map_err(|_| invalid_data().into())
    }

    fn to_ratchet(
        &self,
        expected_id: [u8; 16],
        strict: bool,
        metadata_sha256: &str,
    ) -> CliResult<SessionRatchet> {
        if self.schema != SCHEMA
            || self.metadata_sha256 != metadata_sha256
            || self.last_accepted.checked_add(1) != Some(self.ratchet.message_no)
        {
            return Err(invalid_data().into());
        }
        let state = self.ratchet.to_state().map_err(|_| invalid_data())?;
        if state.session_id != expected_id {
            return Err(CliError::StateSessionMismatch);
        }
        if state.strict != strict {
            return Err(CliError::StateStrictMismatch);
        }
        Ok(SessionRatchet::from_state(state))
    }
}

fn invalid_data() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, INVALID)
}

fn metadata_digest(metadata: &SessionMetadata) -> CliResult<String> {
    let mut hash = Sha256::new();
    hash.update(b"Aunsorm/cli/receive-checkpoint-metadata/v1\0");
    hash.update(serde_json::to_vec(metadata)?);
    Ok(hex::encode(hash.finalize()))
}

pub fn run(args: &ReceiveArgs, strict: bool) -> CliResult<()> {
    args.security
        .ensure_supported(SessionStateProtection::PlaintextJson)?;
    let directory = LockedDirectory::open(&args.checkpoint_dir)?;
    let path = directory.state_path();
    if ratchet_snapshot::exists(&directory.path.join(durable_delivery::STATE))? {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "use the durable receive command for an outbox directory",
        )
        .into());
    }
    let exists = ratchet_snapshot::exists(&path)?;
    let session_id = decode_fixed(&args.session_id, "session-id")?;
    let metadata = load_metadata_file(&args.metadata)?;
    metadata.ensure_strict(strict)?;
    let metadata_sha256 = metadata_digest(&metadata)?;

    let (mut ratchet, write_mode) = match (exists, args.initialize_with_root_file.as_deref()) {
        (true, None) => (
            Checkpoint::read(&path)?.to_ratchet(session_id, strict, &metadata_sha256)?,
            SnapshotWrite::Replace,
        ),
        (false, Some(root_file)) => {
            let root = ratchet_root_file::read(root_file)?;
            (
                SessionRatchet::from_state(SessionRatchetState::new(*root, session_id, 0, strict)),
                SnapshotWrite::Create,
            )
        }
        (true, Some(_)) => {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "receive checkpoint exists; omit --initialize-with-root-file to continue",
            )
            .into());
        }
        (false, None) => {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                "receive checkpoint not found; explicit initialization requires a fresh session",
            )
            .into());
        }
    };

    let packet = fs::read_to_string(&args.r#in)?;
    let aad = load_aad(args.aad.as_deref(), args.aad_file.as_deref())?;
    // The underlying packet API requires exactly the ratchet's next number.
    // The durable last_accepted record is cross-checked when reopening.
    let mut store = SessionStore::new();
    let (decrypted, outcome) = decrypt_session(SessionDecryptParams {
        ratchet: &mut ratchet,
        metadata: &metadata,
        store: &mut store,
        aad: &aad,
        packet: packet.trim(),
    })?;
    let plaintext = Zeroizing::new(decrypted.plaintext);
    let state = ratchet.export_state();
    if outcome.session_id != session_id
        || outcome.message_no.checked_add(1) != Some(state.message_no)
    {
        return Err(invalid_data().into());
    }
    let checkpoint = Checkpoint {
        schema: SCHEMA,
        metadata_sha256,
        last_accepted: outcome.message_no,
        ratchet: PersistedRatchet::from_state(&state),
    };

    ratchet_snapshot::write(&path, &checkpoint, write_mode)?;

    let mut stdout = io::stdout().lock();
    stdout
        .write_all(&plaintext)
        .and_then(|()| stdout.flush())
        .map_err(|error| {
            io::Error::new(
                error.kind(),
                format!("receive checkpoint is committed; stdout delivery failed: {error}"),
            )
        })?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn receive_checkpoint_directory_allows_only_one_open_writer() {
        let dir = tempfile::tempdir().expect("test directory");
        fs::set_permissions(
            dir.path(),
            std::os::unix::fs::PermissionsExt::from_mode(0o700),
        )
        .expect("make checkpoint directory private");
        let first = LockedDirectory::open(dir.path()).expect("first writer");
        let second = LockedDirectory::open(dir.path());
        assert!(matches!(second, Err(error) if error.kind() == io::ErrorKind::WouldBlock));
        drop(first);
        let next = LockedDirectory::open(dir.path()).expect("writer after release");
        assert_eq!(next.state_path(), dir.path().join(FILE_NAME));
    }
}
