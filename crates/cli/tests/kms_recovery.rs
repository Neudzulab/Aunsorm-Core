#![cfg(all(target_os = "linux", feature = "kms-recovery"))]

use std::fs::{self, OpenOptions};
use std::io::Write as _;
use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};
use std::path::Path;

use assert_cmd::cargo::cargo_bin_cmd;
use aunsorm_kms::{
    bound_local_restore_message, BackupMetadata, EncryptedBackup, LocalRestoreCheckpoint,
};
use base64::{engine::general_purpose::STANDARD, Engine as _};
use ed25519_dalek::{Signer as _, SigningKey};
use serde_json::json;
use sha2::{Digest as _, Sha256};

fn write(path: &Path, bytes: impl AsRef<[u8]>) {
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .unwrap()
        .write_all(bytes.as_ref())
        .unwrap();
}

#[test]
fn cli_recovery_stages_only_the_checkpointed_customer_backup() {
    let work = tempfile::tempdir().unwrap();
    let root = work.path();
    fs::set_permissions(root, fs::Permissions::from_mode(0o700)).unwrap();
    let first = SigningKey::from_bytes(&[2; 32]);
    let second = SigningKey::from_bytes(&[3; 32]);
    let authority = SigningKey::from_bytes(&[4; 32]);
    let operators = [("first", first), ("second", second)];
    let make_store = |value, key: &[u8; 32]| {
        let content = json!({"version":2, "keys":[
            {"id":"historical","purpose":"aes256-wrap","material":STANDARD.encode([value;32])},
            {"id":"operator-policy","purpose":"ed25519-sign","material":STANDARD.encode([8;32]),
             "metadata":{"approvals":{"required":2,"signers":operators.iter().map(|(id,key)| json!({
                "id":id,"public_key":STANDARD.encode(key.verifying_key().as_bytes())
             })).collect::<Vec<_>>()}}}
        ]});
        let metadata = BackupMetadata::new(
            time::OffsetDateTime::UNIX_EPOCH,
            vec!["historical".into(), "operator-policy".into()],
            2,
        );
        EncryptedBackup::seal(&serde_json::to_vec(&content).unwrap(), key, metadata)
            .unwrap()
            .to_bytes()
            .unwrap()
    };
    let policy_key = [5; 32];
    let backup_key = [6; 32];
    let policy = make_store(9_u8, &policy_key);
    let backup = make_store(10_u8, &backup_key);
    let checkpoint = LocalRestoreCheckpoint {
        target: [7; 16],
        generation: 11,
        backup_sha256: Sha256::digest(&backup).into(),
        expires_at: time::OffsetDateTime::now_utc().unix_timestamp() + 120,
    };
    let checkpoint_signature = authority.sign(&checkpoint.signing_message());
    let message = bound_local_restore_message(&checkpoint.target, &backup, checkpoint.expires_at);
    let signatures: Vec<_> = operators
        .iter()
        .map(|(id, key)| {
            json!({
                "signer_id": id, "signature": hex::encode(key.sign(&message).to_bytes()),
            })
        })
        .collect();
    write(&root.join("policy"), &policy);
    write(&root.join("policy-key"), policy_key);
    write(&root.join("backup"), &backup);
    write(&root.join("backup-key"), backup_key);
    write(
        &root.join("authority"),
        authority.verifying_key().as_bytes(),
    );
    write(&root.join("checkpoint"), serde_json::to_vec(&json!({
        "target": hex::encode(checkpoint.target), "generation": checkpoint.generation,
        "backup_sha256": hex::encode(checkpoint.backup_sha256), "expires_at": checkpoint.expires_at,
        "signature": hex::encode(checkpoint_signature.to_bytes()),
    })).unwrap());
    write(
        &root.join("approvals"),
        serde_json::to_vec(&json!({
            "expires_at": checkpoint.expires_at, "signatures": signatures,
        }))
        .unwrap(),
    );
    let output = root.join("recovered");
    let run = |generation: &str| {
        let mut command = cargo_bin_cmd!("aunsorm-cli");
        command.args([
            "kms-recover",
            "--generation",
            generation,
            "--target",
            &hex::encode(checkpoint.target),
        ]);
        for (flag, file) in [
            ("--policy-store", "policy"),
            ("--policy-store-key", "policy-key"),
            ("--backup", "backup"),
            ("--backup-key", "backup-key"),
            ("--authority-key", "authority"),
            ("--checkpoint", "checkpoint"),
            ("--approvals", "approvals"),
            ("--output", "recovered"),
        ] {
            command.arg(flag).arg(root.join(file));
        }
        command
    };
    run("12").assert().failure();
    assert!(!output.exists());
    run("11").assert().success().stdout("");
    run("11").assert().failure();
    assert_eq!(fs::read(&output).unwrap(), backup);
    assert_eq!(fs::read(root.join("policy")).unwrap(), policy);
}

#[test]
fn cli_backup_requires_approvals_bound_to_source_and_customer_key() {
    let work = tempfile::tempdir().unwrap();
    let root = work.path();
    fs::set_permissions(root, fs::Permissions::from_mode(0o700)).unwrap();
    let operators = [
        ("first", SigningKey::from_bytes(&[20; 32])),
        ("second", SigningKey::from_bytes(&[21; 32])),
    ];
    let signers: Vec<_> = operators.iter().map(|(id, key)| {
        json!({"id":id, "public_key":STANDARD.encode(key.verifying_key().as_bytes())})
    }).collect();
    let content = json!({"version":2, "keys":[
        {"id":"22222222222222222222222222222222","purpose":"mlkem-seed-wrap","material":STANDARD.encode([22;32])},
        {"id":"operator-policy","purpose":"ed25519-sign","material":STANDARD.encode([23;32]),
         "metadata":{"approvals":{"required":2,"signers":signers}}}
    ]});
    let source_key = [24; 32];
    let customer_key = [25; 32];
    let plain = serde_json::to_vec(&content).unwrap();
    let seal = || {
        EncryptedBackup::seal(
            &plain,
            &source_key,
            BackupMetadata::new(
                time::OffsetDateTime::UNIX_EPOCH,
                vec![
                    "22222222222222222222222222222222".into(),
                    "operator-policy".into(),
                ],
                2,
            ),
        )
        .unwrap()
        .to_bytes()
        .unwrap()
    };
    let source = seal();
    write(&root.join("source"), &source);
    write(&root.join("substituted-source"), seal());
    write(&root.join("store-key"), source_key);
    write(&root.join("customer-key"), customer_key);
    write(&root.join("substituted-key"), [26; 32]);
    let expiry = time::OffsetDateTime::now_utc().unix_timestamp() + 120;
    let request = cargo_bin_cmd!("aunsorm-cli")
        .arg("kms-backup-request")
        .arg("--policy-store")
        .arg(root.join("source"))
        .arg("--backup-key")
        .arg(root.join("customer-key"))
        .args(["--expires-at", &expiry.to_string()])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let approvals: Vec<_> = operators.iter().map(|(id, key)| {
        json!({"signer_id":id,"signature":hex::encode(key.sign(&request).to_bytes())})
    }).collect();
    for (name, signatures) in [("one", &approvals[..1]), ("two", &approvals[..])] {
        write(
            &root.join(name),
            serde_json::to_vec(&json!({"expires_at":expiry,"signatures":signatures})).unwrap(),
        );
    }
    let run = |source: &str, key: &str, approvals: &str| {
        let mut command = cargo_bin_cmd!("aunsorm-cli");
        command
            .arg("kms-backup")
            .arg("--policy-store")
            .arg(root.join(source))
            .arg("--policy-store-key")
            .arg(root.join("store-key"))
            .arg("--backup-key")
            .arg(root.join(key))
            .arg("--approvals")
            .arg(root.join(approvals))
            .arg("--output")
            .arg(root.join("backup"));
        command
    };
    run("source", "customer-key", "one").assert().failure();
    run("substituted-source", "customer-key", "two")
        .assert()
        .failure();
    run("source", "substituted-key", "two").assert().failure();
    assert!(!root.join("backup").exists());
    run("source", "customer-key", "two")
        .assert()
        .success()
        .stdout("");
    run("source", "customer-key", "two").assert().failure();
    let backup = EncryptedBackup::from_bytes(&fs::read(root.join("backup")).unwrap()).unwrap();
    let decrypted: serde_json::Value =
        serde_json::from_slice(&backup.open(&customer_key).unwrap()).unwrap();
    let preserved = decrypted["keys"]
        .as_array()
        .unwrap()
        .iter()
        .find(|key| key["id"] == "22222222222222222222222222222222")
        .unwrap();
    assert_eq!(preserved["material"], content["keys"][0]["material"]);
    assert!(backup.open(&source_key).is_err());
    assert_eq!(fs::read(root.join("source")).unwrap(), source);
}
