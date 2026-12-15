use std::fs;
use std::io::Write as _;
use std::path::Path;

use assert_cmd::cargo::cargo_bin_cmd;
use assert_cmd::Command;
use base64::{engine::general_purpose::STANDARD, Engine as _};
use predicates::prelude::*;
use tempfile::NamedTempFile;

fn cli(dir: &Path) -> Command {
    let mut command = cargo_bin_cmd!("aunsorm-cli");
    command.current_dir(dir).env_remove("AUNSORM_STRICT");
    command
}

#[test]
fn initializes_both_session_directions_from_private_file_and_resumes() {
    let temp = tempfile::tempdir().expect("fixture directory");
    let dir = temp.path();
    let message = b"synthetic session message";
    fs::write(dir.join("source"), message).expect("fixture message");

    let common = [
        "--password",
        "test fixture password",
        "--org-salt",
        "V2VBcmVLdXQuZXU=",
        "--calib-text",
        "Synthetic CLI session",
        "--kdf",
        "low",
    ];
    cli(dir)
        .args(["encrypt", "--in", "source", "--out", "bootstrap"])
        .args(common)
        .assert()
        .success();
    cli(dir)
        .args([
            "decrypt",
            "--in",
            "bootstrap",
            "--out",
            "bootstrap-plain",
            "--metadata-out",
            "metadata.json",
        ])
        .args(common)
        .assert()
        .success();

    let root = STANDARD.encode([0x5a; 32]);
    let session_id = STANDARD.encode([0x41; 16]);
    let mut key = NamedTempFile::new_in(dir).expect("private root file");
    writeln!(key, "{root}").expect("fixture root");
    let key_file = key.into_temp_path();
    let key_path = key_file.to_path_buf();

    for turn in [0, 1] {
        let mut send = cli(dir);
        send.args([
            "session-encrypt",
            "--metadata",
            "metadata.json",
            "--state",
            "sender.json",
            "--in",
            "source",
            "--out",
            "packet",
            "--session-id",
            &session_id,
            "--ratchet-root-file",
        ])
        .arg(&key_path);
        let mut receive = cli(dir);
        receive
            .args([
                "session-decrypt",
                "--metadata",
                "metadata.json",
                "--state",
                "receiver.json",
                "--store",
                "replay.json",
                "--in",
                "packet",
                "--out",
                "recovered",
                "--session-id",
                &session_id,
                "--ratchet-root-file",
            ])
            .arg(&key_path);
        if turn == 1 {
            assert!(!key_path.exists(), "resume does not need the key file");
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt as _;

                for (path, command) in [
                    (dir.join("sender.json"), &mut send),
                    (dir.join("receiver.json"), &mut receive),
                ] {
                    let original_mode = fs::metadata(&path).expect("snapshot").permissions();
                    fs::set_permissions(&path, fs::Permissions::from_mode(0o640))
                        .expect("set fixture permissions");
                    command.assert().failure().stderr(predicate::str::contains(
                        "ratchet state must not grant group or other access",
                    ));
                    fs::set_permissions(path, original_mode).expect("restore private mode");
                }
            }
        }
        for command in [&mut send, &mut receive] {
            command
                .assert()
                .success()
                .stdout(predicate::str::contains(&root).not())
                .stderr(predicate::str::contains(&root).not());
        }
        assert_eq!(fs::read(dir.join("recovered")).expect("plaintext"), message);
        if turn == 0 {
            cli(dir)
                .args([
                    "session-encrypt",
                    "--metadata",
                    "metadata.json",
                    "--state",
                    "legacy-sender.json",
                    "--in",
                    "source",
                    "--out",
                    "legacy-packet",
                    "--session-id",
                    &session_id,
                    "--ratchet-root",
                    &root,
                ])
                .assert()
                .success();
            assert_eq!(
                fs::read(dir.join("sender.json")).expect("file-based snapshot"),
                fs::read(dir.join("legacy-sender.json")).expect("legacy snapshot"),
            );
            fs::remove_file(&key_path).expect("remove bootstrap key");
        }
    }
}

#[test]
fn both_session_commands_reject_two_root_input_options() {
    let temp = tempfile::tempdir().expect("fixture directory");
    for subcommand in ["session-encrypt", "session-decrypt"] {
        let mut command = cli(temp.path());
        command.args([
            subcommand,
            "--metadata",
            "metadata.json",
            "--state",
            "state.json",
            "--in",
            "message",
            "--out",
            "output",
            "--ratchet-root",
            "synthetic-inline-root",
            "--ratchet-root-file",
            "root-key.b64",
        ]);
        if subcommand == "session-decrypt" {
            command.args(["--store", "replay.json"]);
        }
        command
            .assert()
            .code(2)
            .stdout(predicate::str::is_empty())
            .stderr(predicate::str::contains("cannot be used with"))
            .stderr(predicate::str::contains("synthetic-inline-root").not());
        assert!(!temp.path().join("state.json").exists());
        assert!(!temp.path().join("output").exists());
    }
}

#[test]
fn pq_bootstrap_requirement_rejects_legacy_session_commands_without_side_effects() {
    let temp = tempfile::tempdir().expect("fixture directory");
    let dir = temp.path();
    for direction in ["session-encrypt", "session-decrypt"] {
        let mut cmd = cli(dir);
        cmd.args([
            direction,
            "--require-pq-bootstrap",
            "--metadata",
            "missing-metadata.json",
            "--state",
            "state.json",
            "--in",
            "missing-input",
            "--out",
            "output",
        ]);
        if direction == "session-decrypt" {
            cmd.args(["--store", "replay.json"]);
        }
        cmd.assert()
            .failure()
            .stdout(predicate::str::is_empty())
            .stderr(predicate::str::contains(
                "verified post-quantum session bootstrap is not supported",
            ));
        assert_eq!(fs::read_dir(dir).expect("fixture entries").count(), 0);
    }
}

#[test]
fn encrypted_state_requirement_refuses_legacy_session_commands() {
    let temp = tempfile::tempdir().expect("fixture directory");
    let dir = temp.path();
    for direction in ["session-encrypt", "session-decrypt"] {
        let mut cmd = cli(dir);
        cmd.args([
            direction,
            "--require-encrypted-state",
            "--metadata",
            "missing-metadata",
            "--state",
            "state.json",
            "--in",
            "missing-input",
            "--out",
            "output",
        ]);
        if direction == "session-decrypt" {
            cmd.args(["--store", "replay.json"]);
        }
        cmd.assert()
            .failure()
            .stdout(predicate::str::is_empty())
            .stderr(predicate::str::contains(
                "encrypted session state is not supported by this command",
            ));
    }
    assert_eq!(fs::read_dir(dir).expect("fixture entries").count(), 0);
}
