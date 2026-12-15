#![cfg(all(target_os = "linux", feature = "experimental-receive-checkpoint"))]

use std::fs::{self, File, Permissions};
use std::io::Write as _;
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
use std::path::Path;

use assert_cmd::cargo::cargo_bin_cmd;
use assert_cmd::Command;
use base64::{engine::general_purpose::STANDARD, Engine as _};
use predicates::prelude::*;
use serde_json::Value;
use tempfile::NamedTempFile;

fn cli(dir: &Path) -> Command {
    let mut cmd = cargo_bin_cmd!("aunsorm-cli");
    cmd.current_dir(dir).env_remove("AUNSORM_STRICT");
    cmd
}

fn prepare_metadata(dir: &Path) {
    let common = [
        "--password",
        "test fixture password",
        "--org-salt",
        "V2VBcmVLdXQuZXU=",
        "--calib-text",
        "Synthetic checkpoint session",
        "--kdf",
        "low",
    ];
    fs::write(dir.join("bootstrap-input"), b"synthetic bootstrap").expect("bootstrap fixture");
    cli(dir)
        .args(["encrypt", "--in", "bootstrap-input", "--out", "bootstrap"])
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
}

fn receive(dir: &Path, session: &str) -> Command {
    let mut cmd = cli(dir);
    cmd.args([
        "session-receive-checkpoint",
        "--checkpoint-dir",
        "receiver",
        "--metadata",
        "metadata.json",
        "--session-id",
        session,
        "--in",
        "packet",
    ]);
    cmd
}

#[test]
fn receive_checkpoint_commits_one_record_and_reopens_across_cli_processes() {
    let d = tempfile::tempdir().expect("fixture directory");
    let dir = d.path();
    let receiver = dir.join("receiver");
    fs::create_dir(&receiver).expect("create receiver directory");
    fs::set_permissions(&receiver, Permissions::from_mode(0o700)).expect("private receiver");
    let checkpoint = receiver.join("receive-v1.json");
    prepare_metadata(dir);
    let session = STANDARD.encode([0x77; 16]);
    let mut root = NamedTempFile::new_in(dir).expect("private root fixture");
    writeln!(root, "{}", STANDARD.encode([0x28; 32])).expect("write root fixture");

    for (index, body) in ["synthetic payload one", "synthetic payload two"]
        .into_iter()
        .enumerate()
    {
        fs::write(dir.join("source"), body).expect("write synthetic payload");
        let mut sender = cli(dir);
        sender.args([
            "session-encrypt",
            "--metadata",
            "metadata.json",
            "--state",
            "sender-state.json",
            "--in",
            "source",
            "--out",
            "packet",
            "--session-id",
            &session,
        ]);
        if index == 0 {
            sender.arg("--ratchet-root-file").arg(root.path());
        }
        sender.assert().success();

        if index == 0 {
            receive(dir, &session)
                .assert()
                .failure()
                .stdout(predicate::str::is_empty())
                .stderr(predicate::str::contains("explicit initialization"));
            assert!(!checkpoint.exists());

            let occupied = File::open(&receiver).expect("open directory as another caller");
            occupied.try_lock().expect("claim ordinary exclusive lock");
            receive(dir, &session)
                .arg("--initialize-with-root-file")
                .arg(root.path())
                .assert()
                .failure()
                .stdout(predicate::str::is_empty());
            assert!(!checkpoint.exists());
            drop(occupied);
        }

        let mut receiver_cmd = receive(dir, &session);
        if index == 0 {
            receiver_cmd
                .arg("--initialize-with-root-file")
                .arg(root.path());
        }
        receiver_cmd.assert().success().stdout(body);
        let bytes = fs::read(&checkpoint).expect("committed checkpoint");
        let record: Value = serde_json::from_slice(&bytes).expect("read committed JSON");
        assert_eq!(record["schema"], 1);
        assert_eq!(record["last_accepted"], index);
        assert_eq!(record["ratchet"]["message_no"], index + 1);
        assert!(!String::from_utf8(bytes).expect("state utf8").contains(body));
        assert_eq!(
            fs::metadata(&checkpoint).expect("checkpoint mode").mode() & 0o077,
            0
        );
        assert_eq!(fs::read_dir(&receiver).expect("directory").count(), 1);
    }
}

#[test]
fn receive_checkpoint_durable_delivery_can_reopen_deliver_and_ack() {
    let temp = tempfile::tempdir().expect("fixture directory");
    let dir = temp.path();
    let receiver = dir.join("receiver");
    fs::set_permissions(dir, Permissions::from_mode(0o700)).expect("private parent");
    prepare_metadata(dir);
    let session = STANDARD.encode([0x62; 16]);
    let mut root = NamedTempFile::new_in(dir).expect("private root fixture");
    writeln!(root, "{}", STANDARD.encode([0x71; 32])).expect("root fixture");
    let mut storage = NamedTempFile::new_in(dir).expect("private storage fixture");
    writeln!(storage, "{}", STANDARD.encode([0x29; 32])).expect("storage fixture");
    let content = b"synthetic pending delivery";
    fs::write(dir.join("source"), content).expect("payload");
    cli(dir)
        .args([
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
            &session,
            "--ratchet-root-file",
        ])
        .arg(root.path())
        .assert()
        .success();
    let make = |key: &Path| {
        let mut cmd = cli(dir);
        cmd.args([
            "session-receive-durable",
            "--require-encrypted-state",
            "--checkpoint-dir",
            "receiver",
            "--session-id",
            &session,
            "--metadata",
            "metadata.json",
            "--storage-key-file",
        ])
        .arg(key);
        cmd
    };
    make(storage.path()).arg("status").assert().failure();
    assert!(!receiver.exists(), "reopen must not provision a directory");
    fs::create_dir(&receiver).expect("existing directory");
    fs::set_permissions(&receiver, Permissions::from_mode(0o700)).expect("private fixture");
    make(storage.path())
        .args(["stage", "--input", "packet", "--initialize-with-root-file"])
        .arg(root.path())
        .assert()
        .failure()
        .stdout(predicate::str::is_empty())
        .stderr(predicate::str::contains("previously unused directory path"));
    assert_eq!(
        fs::read_dir(&receiver)
            .expect("unchanged directory")
            .count(),
        0
    );
    fs::remove_dir(&receiver).expect("remove empty test fixture before provisioning");

    let staged = make(storage.path())
        .args(["stage", "--input", "packet", "--initialize-with-root-file"])
        .arg(root.path())
        .assert()
        .success();
    let id = std::str::from_utf8(&staged.get_output().stdout)
        .expect("receipt")
        .trim();
    assert_eq!(id.len(), 32);
    assert_eq!(
        fs::metadata(&receiver).expect("private leaf").mode() & 0o777,
        0o700
    );
    make(storage.path())
        .args(["stage", "--input", "packet", "--initialize-with-root-file"])
        .arg(root.path())
        .assert()
        .failure()
        .stdout(predicate::str::is_empty())
        .stderr(predicate::str::contains("previously unused directory path"));
    let file = receiver.join("receive-outbox-v1.bin");
    let before = fs::read(&file).expect("staged encryption");
    assert!(before.starts_with(b"ARDO\x01"));
    assert!(!before.windows(content.len()).any(|bytes| bytes == content));
    fs::set_permissions(&file, Permissions::from_mode(0o640)).expect("fixture file mode");
    make(storage.path())
        .arg("status")
        .assert()
        .failure()
        .stdout(predicate::str::is_empty())
        .stderr(predicate::str::contains(
            "private owner-controlled regular file",
        ));
    fs::set_permissions(&file, Permissions::from_mode(0o600)).expect("restore fixture mode");
    assert_eq!(
        before,
        fs::read(&file).expect("rejected read did not write")
    );
    make(storage.path())
        .arg("status")
        .assert()
        .success()
        .stdout(format!("{id}\n"));

    make(storage.path())
        .args(["rotate-storage-key", "--new-storage-key-file"])
        .arg(storage.path())
        .assert()
        .failure()
        .stdout(predicate::str::is_empty())
        .stderr(predicate::str::contains(
            "replacement storage key must differ",
        ));
    assert_eq!(
        before,
        fs::read(&file).expect("failed rotation does not write")
    );
    let mut new_storage = NamedTempFile::new_in(dir).expect("second private key");
    writeln!(new_storage, "{}", STANDARD.encode([0x39; 32])).expect("replacement fixture");
    make(storage.path())
        .args(["rotate-storage-key", "--new-storage-key-file"])
        .arg(new_storage.path())
        .assert()
        .success()
        .stdout(predicate::str::is_empty());
    let rotated = fs::read(&file).expect("rotated encryption");
    assert_ne!(before, rotated);
    assert!(rotated.starts_with(b"ARDO\x01"));
    assert!(!rotated.windows(content.len()).any(|bytes| bytes == content));
    make(storage.path())
        .arg("status")
        .assert()
        .failure()
        .stdout(predicate::str::is_empty());

    make(new_storage.path())
        .arg("status")
        .assert()
        .success()
        .stdout(format!("{id}\n"));
    for _ in 0..2 {
        make(new_storage.path())
            .args(["deliver", "--receipt", id])
            .assert()
            .success()
            .stdout(content.as_slice());
    }
    let wrong_receipt = if id == "00000000000000000000000000000000" {
        "11111111111111111111111111111111"
    } else {
        "00000000000000000000000000000000"
    };
    for (receipt, path) in [
        (wrong_receipt, "wrong-receipt"),
        (id, "receiver/inside"),
        (id, "-"),
    ] {
        make(new_storage.path())
            .args(["deliver", "--receipt", receipt, "--output", path])
            .assert()
            .failure()
            .stdout(predicate::str::is_empty());
        assert!(!dir.join(path).exists());
    }
    fs::create_dir(dir.join("shared")).expect("non-private fixture");
    fs::set_permissions(dir.join("shared"), Permissions::from_mode(0o755))
        .expect("non-private directory mode");
    make(new_storage.path())
        .args(["deliver", "--receipt", id, "--output", "shared/message"])
        .assert()
        .failure()
        .stdout(predicate::str::is_empty());
    assert!(!dir.join("shared/message").exists());
    make(new_storage.path())
        .args(["deliver", "--receipt", id, "--output", "delivered"])
        .assert()
        .success()
        .stdout(predicate::str::is_empty());
    let delivered = dir.join("delivered");
    assert_eq!(fs::read(&delivered).expect("published payload"), content);
    assert_eq!(
        fs::metadata(&delivered).expect("file mode").mode() & 0o077,
        0
    );
    make(new_storage.path())
        .args(["deliver", "--receipt", id, "--output", "delivered"])
        .assert()
        .failure()
        .stdout(predicate::str::is_empty());
    assert_eq!(fs::read(&delivered).expect("unchanged payload"), content);
    let verify = |receipt: &str, output: &str| {
        let mut cmd = make(new_storage.path());
        cmd.args(["verify-delivery", "--receipt", receipt, "--output", output]);
        cmd
    };
    verify(id, "delivered")
        .assert()
        .success()
        .stdout(predicate::str::is_empty());
    verify(wrong_receipt, "delivered")
        .assert()
        .failure()
        .stdout(predicate::str::is_empty());
    let mut different = NamedTempFile::new_in(dir).expect("other private delivery");
    let unrelated = vec![b'x'; content.len()];
    different.write_all(&unrelated).expect("synthetic payload");
    verify(id, different.path().to_str().expect("fixture path"))
        .assert()
        .failure()
        .stdout(predicate::str::is_empty())
        .stderr(predicate::str::contains(
            "does not match the pending receipt",
        ));
    assert_eq!(
        fs::read(different.path()).expect("different payload"),
        unrelated
    );

    make(new_storage.path())
        .arg("status")
        .assert()
        .success()
        .stdout(format!("{id}\n"));
    assert_eq!(rotated, fs::read(&file).expect("delivery does not write"));
    for _ in 0..2 {
        make(new_storage.path())
            .args(["ack", "--receipt", id])
            .assert()
            .success()
            .stdout(predicate::str::is_empty());
    }
    make(new_storage.path())
        .arg("status")
        .assert()
        .success()
        .stdout(predicate::str::is_empty());
    verify(id, "delivered")
        .assert()
        .failure()
        .stdout(predicate::str::is_empty());
    assert_eq!(fs::read(delivered).expect("untouched plaintext"), content);
}

#[test]
fn receive_checkpoint_fresh_session_leaves_retired_state_untouched() {
    let temp = tempfile::tempdir().expect("fixture directory");
    let dir = temp.path();
    fs::set_permissions(dir, Permissions::from_mode(0o700)).expect("private parent");
    prepare_metadata(dir);

    let stage = |name: &str, fixture: u8, payload: &[u8]| {
        let session = STANDARD.encode([fixture; 16]);
        let mut root = NamedTempFile::new_in(dir).expect("private peer root fixture");
        writeln!(root, "{}", STANDARD.encode([fixture + 1; 32])).expect("peer root");
        let mut storage = NamedTempFile::new_in(dir).expect("private storage key fixture");
        writeln!(storage, "{}", STANDARD.encode([fixture + 2; 32])).expect("storage key");
        let sender_state = format!("{name}-sender.json");
        let packet = format!("{name}-packet");
        fs::write(dir.join("fixture-message"), payload).expect("synthetic message");
        cli(dir)
            .args([
                "session-encrypt",
                "--metadata",
                "metadata.json",
                "--state",
                &sender_state,
                "--in",
                "fixture-message",
                "--out",
                &packet,
                "--session-id",
                &session,
                "--ratchet-root-file",
            ])
            .arg(root.path())
            .assert()
            .success();
        let result = cli(dir)
            .args([
                "session-receive-durable",
                "--require-encrypted-state",
                "--checkpoint-dir",
                name,
                "--session-id",
                &session,
                "--metadata",
                "metadata.json",
                "--storage-key-file",
            ])
            .arg(storage.path())
            .args(["stage", "--input", &packet, "--initialize-with-root-file"])
            .arg(root.path())
            .assert()
            .success();
        let receipt = std::str::from_utf8(&result.get_output().stdout)
            .expect("receipt")
            .trim()
            .to_owned();
        (session, storage, receipt)
    };

    let (_, _, retired_receipt) = stage("retired", 0x10, b"prior pending message");
    let retired = dir.join("retired/receive-outbox-v1.bin");
    let original = fs::read(&retired).expect("retired outbox");
    let message = b"fresh session message";
    let (session, storage, receipt) = stage("fresh", 0x20, message);
    assert_ne!(retired_receipt, receipt);
    let make = || {
        let mut cmd = cli(dir);
        cmd.args([
            "session-receive-durable",
            "--require-encrypted-state",
            "--checkpoint-dir",
            "fresh",
            "--session-id",
            &session,
            "--metadata",
            "metadata.json",
            "--storage-key-file",
        ])
        .arg(storage.path());
        cmd
    };
    make()
        .arg("status")
        .assert()
        .success()
        .stdout(format!("{receipt}\n"));
    make()
        .args(["deliver", "--receipt", &receipt])
        .assert()
        .success()
        .stdout(message.as_slice());
    make()
        .args(["ack", "--receipt", &receipt])
        .assert()
        .success()
        .stdout(predicate::str::is_empty());
    make()
        .arg("status")
        .assert()
        .success()
        .stdout(predicate::str::is_empty());
    assert_eq!(
        fs::read(retired).expect("retired outbox retained"),
        original
    );
}

#[test]
fn receive_checkpoint_shared_pq_requirement_rejects_before_state_io() {
    let temp = tempfile::tempdir().expect("fixture directory");
    let dir = temp.path();
    let common = [
        "--require-pq-bootstrap",
        "--checkpoint-dir",
        "receiver",
        "--session-id",
        "fixture",
        "--metadata",
        "missing-metadata",
    ];
    let error = "verified post-quantum session bootstrap is not supported";
    cli(dir)
        .arg("session-receive-checkpoint")
        .args(common)
        .args(["--in", "missing-packet"])
        .assert()
        .failure()
        .stdout(predicate::str::is_empty())
        .stderr(predicate::str::contains(error));
    let actions: &[&[&str]] = &[
        &[
            "stage",
            "--input",
            "missing-packet",
            "--initialize-with-root-file",
            "missing-root",
        ],
        &["status"],
        &["deliver", "--receipt", "fixture"],
        &["ack", "--receipt", "fixture"],
    ];
    for args in actions {
        cli(dir)
            .arg("session-receive-durable")
            .args(common)
            .args(["--storage-key-file", "missing-key"])
            .args(*args)
            .assert()
            .failure()
            .stdout(predicate::str::is_empty())
            .stderr(predicate::str::contains(error));
    }
    assert_eq!(fs::read_dir(dir).expect("fixture entries").count(), 0);
}

#[test]
fn receive_checkpoint_plaintext_state_refuses_encrypted_requirement() {
    let temp = tempfile::tempdir().expect("fixture directory");
    cli(temp.path())
        .args([
            "session-receive-checkpoint",
            "--require-encrypted-state",
            "--checkpoint-dir",
            "receiver",
            "--session-id",
            "fixture",
            "--metadata",
            "missing-metadata",
            "--in",
            "missing-packet",
        ])
        .assert()
        .failure()
        .stdout(predicate::str::is_empty())
        .stderr(predicate::str::contains(
            "encrypted session state is not supported by this command",
        ));
    assert_eq!(
        fs::read_dir(temp.path()).expect("fixture entries").count(),
        0
    );
}
