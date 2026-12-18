#![cfg(all(target_os = "linux", feature = "calibration-v2-issuer"))]
#![forbid(unsafe_code)]

use std::{
    fs,
    io::Write as _,
    os::unix::fs::{symlink, PermissionsExt as _},
    path::{Path, PathBuf},
    process::Command,
};

use aunsorm_jwt::Ed25519KeyPair;
use base64::{
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
    Engine as _,
};
use serde_json::{json, Value};
use sha2::{Digest as _, Sha256};

fn write_private(path: &Path, bytes: &[u8]) {
    use std::os::unix::fs::OpenOptionsExt as _;
    fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .unwrap()
        .write_all(bytes)
        .unwrap();
}

fn command() -> Command {
    Command::new(env!("CARGO_BIN_EXE_aunsorm-cli"))
}

struct Fixture {
    _dir: tempfile::TempDir,
    policy: Value,
    policy_path: PathBuf,
    seed: PathBuf,
    jwk: PathBuf,
    salt: PathBuf,
    note: PathBuf,
    output: PathBuf,
}

impl Fixture {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let policy_path = dir.path().join("policy.json");
        let seed = dir.path().join("signing.bin");
        let jwk = dir.path().join("trusted-public.json");
        let salt = dir.path().join("salt.b64");
        let note = dir.path().join("calibration.txt");
        let output = dir.path().join("assertion.jwt");
        let fake_seed = [23; 32];
        let key = Ed25519KeyPair::from_seed("offline-fixture", fake_seed).unwrap();
        write_private(&seed, &fake_seed);
        write_private(
            &jwk,
            &serde_json::to_vec(&key.public_key().to_jwk()).unwrap(),
        );
        write_private(
            &salt,
            STANDARD.encode(b"test-only organization salt").as_bytes(),
        );
        write_private(&note, b"fixture scoped calibration note");
        let policy = json!({
            "schema": "aunsorm-calibration-v2-issuer/v1",
            "issuer": "urn:aunsorm:issuance-fixture",
            "tenant": URL_SAFE_NO_PAD.encode(b"tenant-checked"),
            "key_id": "offline-fixture",
            "issuer_key_sha256": hex::encode(Sha256::digest(key.verifying_key().as_bytes())),
            "organization_salt_file": salt, "calibration_note_file": note,
            "lifetime_secs": 90,
        });
        write_private(&policy_path, &serde_json::to_vec(&policy).unwrap());
        Self {
            _dir: dir,
            policy,
            policy_path,
            seed,
            jwk,
            salt,
            note,
            output,
        }
    }

    fn issue(&self, key: &Path) -> std::process::Output {
        command()
            .args(["calib", "issue-v2-context", "--policy-file"])
            .arg(&self.policy_path)
            .arg("--signing-key-file")
            .arg(key)
            .arg("--output")
            .arg(&self.output)
            .output()
            .unwrap()
    }

    fn verify(&self, tenant: &[u8]) -> std::process::Output {
        command()
            .args(["calib", "verify-v2-context", "--issuer-key"])
            .arg(&self.jwk)
            .args([
                "--issuer-key-sha256",
                self.policy["issuer_key_sha256"].as_str().unwrap(),
            ])
            .args([
                "--issuer",
                self.policy["issuer"].as_str().unwrap(),
                "--tenant",
            ])
            .arg(URL_SAFE_NO_PAD.encode(tenant))
            .arg("--org-salt-file")
            .arg(&self.salt)
            .arg("--calib-file")
            .arg(&self.note)
            .arg("--assertion")
            .arg(&self.output)
            .output()
            .unwrap()
    }
}

#[test]
fn offline_issuer_matches_existing_verifier_and_does_not_overwrite() {
    let f = Fixture::new();
    let issued = f.issue(&f.seed);
    assert!(issued.status.success(), "{issued:?}");
    assert!(issued.stdout.is_empty() && issued.stderr.is_empty());
    let bytes = fs::read(&f.output).unwrap();
    assert_eq!(
        fs::metadata(&f.output).unwrap().permissions().mode() & 0o777,
        0o600
    );
    let verified = f.verify(b"tenant-checked");
    assert!(verified.status.success(), "{verified:?}");
    assert_eq!(
        serde_json::from_slice::<Value>(&verified.stdout).unwrap()["version"],
        2
    );
    assert!(!f.verify(b"other-tenant").status.success());
    assert!(!f.issue(&f.seed).status.success());
    assert_eq!(fs::read(&f.output).unwrap(), bytes);
}

#[test]
fn offline_issuer_refuses_unpinned_or_insecure_operator_inputs() {
    let f = Fixture::new();
    let assert_rejected = |path: &Path| {
        let refused = f.issue(path);
        assert!(!refused.status.success());
        assert!(refused.stdout.is_empty());
        assert!(!f.output.exists());
    };

    let alias = f._dir.path().join("symlink");
    symlink(&f.seed, &alias).unwrap();
    assert_rejected(&alias);
    fs::set_permissions(&f.seed, fs::Permissions::from_mode(0o640)).unwrap();
    assert_rejected(&f.seed);
    fs::set_permissions(&f.seed, fs::Permissions::from_mode(0o600)).unwrap();
    let wrong = f._dir.path().join("wrong.bin");
    write_private(&wrong, &[24; 32]);
    assert_rejected(&wrong);
    let invalid = f._dir.path().join("zero.bin");
    write_private(&invalid, &[0; 32]);
    assert_rejected(&invalid);

    let mut policy = f.policy.clone();
    policy["lifetime_secs"] = json!(3601);
    fs::write(&f.policy_path, serde_json::to_vec(&policy).unwrap()).unwrap();
    assert_rejected(&f.seed);
}
