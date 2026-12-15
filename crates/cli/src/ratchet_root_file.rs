use std::fs::{self, File, Metadata};
use std::io::{self, Read as _};
#[cfg(unix)]
use std::os::unix::fs::MetadataExt as _;
use std::path::Path;

use base64::{engine::general_purpose::STANDARD, Engine as _};
use zeroize::Zeroizing;

const MAX_FILE_SIZE: usize = 128;
const ROOT_BYTES: usize = 32;
const ENCODED_LEN: usize = 44;
const KEY_FORMAT: &str = "ratchet root file must contain a 32-byte standard Base64 key";
const FILE_KIND: &str = "ratchet root requires a private regular file without link aliases";

/// Read only on initialization. The parent directory must be trusted.
pub fn read(path: &Path) -> io::Result<Zeroizing<[u8; ROOT_BYTES]>> {
    if crate::is_stdout_path(path) {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, FILE_KIND));
    }

    validate_file(&fs::symlink_metadata(path)?)?;
    let mut file = File::open(path)?;
    validate_file(&file.metadata()?)?;

    let mut encoded = Zeroizing::new([0_u8; MAX_FILE_SIZE + 1]);
    let mut filled = 0;
    while filled < encoded.len() {
        match file.read(&mut encoded[filled..]) {
            Ok(0) => break,
            Ok(read) => filled += read,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(error),
        }
    }
    if filled > MAX_FILE_SIZE {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "ratchet root file must be at most 128 bytes",
        ));
    }

    let encoded = encoded[..filled].trim_ascii();
    let mut decoded = Zeroizing::new([0_u8; ROOT_BYTES + 1]);
    if encoded.len() != ENCODED_LEN
        || STANDARD.decode_slice(encoded, &mut decoded[..]) != Ok(ROOT_BYTES)
    {
        return Err(io::Error::new(io::ErrorKind::InvalidData, KEY_FORMAT));
    }
    let mut root = Zeroizing::new([0_u8; ROOT_BYTES]);
    root.copy_from_slice(&decoded[..ROOT_BYTES]);
    Ok(root)
}

fn validate_file(metadata: &Metadata) -> io::Result<()> {
    if !metadata.is_file() {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, FILE_KIND));
    }
    #[cfg(unix)]
    {
        if metadata.nlink() != 1 {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, FILE_KIND));
        }
        if metadata.mode() & 0o077 != 0 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "ratchet root file must not grant group or other access",
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::io::Write as _;

    use super::*;

    fn key_file(contents: &[u8]) -> tempfile::NamedTempFile {
        let mut file = tempfile::NamedTempFile::new().expect("private key fixture");
        file.write_all(contents).expect("fixture contents");
        file
    }

    #[test]
    fn accepts_standard_base64_with_surrounding_whitespace() {
        let expected = [42; ROOT_BYTES];
        let b64 = STANDARD.encode(expected);
        let with_spaces = format!(" \t{b64}\r\n");
        let file = key_file(with_spaces.as_bytes());
        let actual = read(file.path()).expect("read private key fixture");
        assert_eq!(*actual, expected);
    }

    #[test]
    fn enforces_size_and_decoded_length_without_echoing_contents() {
        let b64 = STANDARD.encode([3; ROOT_BYTES]);
        let mut contents = b64.into_bytes();
        contents.resize(MAX_FILE_SIZE, b' ');
        let at_limit = key_file(&contents);
        assert!(read(at_limit.path()).is_ok());

        contents.push(b' ');
        let over_limit = key_file(&contents);
        let error = read(over_limit.path()).expect_err("file too large");
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert!(error.to_string().contains("128 bytes"));

        let wrong_len = key_file(STANDARD.encode([1; ROOT_BYTES + 1]).as_bytes());
        let malformed = key_file(b"not a valid private key");
        for file in [wrong_len, malformed] {
            let error = read(file.path()).expect_err("invalid key");
            assert_eq!(error.to_string(), KEY_FORMAT);
        }
    }

    #[test]
    fn rejects_directory_and_dash() {
        let dir = tempfile::tempdir().expect("fixture directory");
        for path in [dir.path(), Path::new("-")] {
            assert_eq!(
                read(path).expect_err("regular file required").kind(),
                io::ErrorKind::InvalidInput
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn rejects_nonprivate_permissions_and_file_aliases() {
        use std::os::unix::fs::{symlink, PermissionsExt as _};

        let fixture = STANDARD.encode([7; ROOT_BYTES]);
        let file = key_file(fixture.as_bytes());
        fs::set_permissions(file.path(), fs::Permissions::from_mode(0o640)).expect("set mode");
        assert_eq!(
            read(file.path()).expect_err("private permissions").kind(),
            io::ErrorKind::PermissionDenied
        );
        fs::set_permissions(file.path(), fs::Permissions::from_mode(0o600)).expect("restore mode");
        let dir = tempfile::tempdir().expect("fixture directory");
        let symlink_path = dir.path().join("symlink");
        symlink(file.path(), &symlink_path).expect("symlink fixture");
        assert_eq!(
            read(&symlink_path).expect_err("reject symlink").kind(),
            io::ErrorKind::InvalidInput
        );
        let hard_link_path = dir.path().join("hard-link");
        fs::hard_link(file.path(), &hard_link_path).expect("hard-link fixture");
        assert_eq!(
            read(file.path()).expect_err("reject hard link").kind(),
            io::ErrorKind::InvalidInput
        );
    }
}
