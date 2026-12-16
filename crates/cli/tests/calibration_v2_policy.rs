use std::fs;
use std::time::{Duration, SystemTime};

use assert_cmd::cargo::cargo_bin_cmd;
use aunsorm_core::calibration_v2::CalibrationContextV2;
use aunsorm_jwt::{Audience, Claims, Ed25519KeyPair, JwtSigner};
use base64::{
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
    Engine as _,
};
use predicates::prelude::*;
use serde_json::json;
use sha2::{Digest as _, Sha256};

#[test]
fn calibration_v2_assertion_binds_signer_scope_version_and_context() {
    let dir = tempfile::tempdir().expect("fixture directory");
    let key_path = dir.path().join("authority.json");
    let assertion_path = dir.path().join("context.jwt");
    let salt_path = dir.path().join("salt.b64");
    let authority = Ed25519KeyPair::from_seed("synthetic-key", [5; 32]).expect("fixture key");
    fs::write(
        &key_path,
        serde_json::to_vec(&authority.public_key().to_jwk()).expect("public JWK"),
    )
    .expect("save public JWK");
    let other_authority =
        Ed25519KeyPair::from_seed("synthetic-key", [6; 32]).expect("second fixture");
    let pin = hex::encode(Sha256::digest(
        authority.public_key().verifying_key().as_bytes(),
    ));
    let other_pin = hex::encode(Sha256::digest(
        other_authority.public_key().verifying_key().as_bytes(),
    ));
    let other_signer = JwtSigner::new(other_authority);
    let signer = JwtSigner::new(authority);
    let salt = b"synthetic calibration salt";
    let note = "expected calibration note";
    let tenant = b"tenant-example";
    let ctx = CalibrationContextV2::new(tenant, salt, note).expect("context");
    let commitment = URL_SAFE_NO_PAD.encode(ctx.commitment());
    let issuer = "urn:fixture:configuration-authority";
    let aud = "urn:aunsorm:calibration:v2:context".to_owned();
    let now = SystemTime::now();
    let mut valid = Claims::new();
    valid.issuer = Some(issuer.to_owned());
    valid.subject = Some(URL_SAFE_NO_PAD.encode(tenant));
    valid.audience = Some(Audience::Single(aud.clone()));
    valid.issued_at = Some(now - Duration::from_secs(1));
    valid.expiration = Some(now + Duration::from_secs(120));
    valid
        .extras
        .insert("calibrationVersion".to_owned(), json!(2));
    valid
        .extras
        .insert("contextCommitment".to_owned(), json!(commitment));
    let write = |signer: &JwtSigner, mut claims| {
        fs::write(
            &assertion_path,
            signer.sign(&mut claims).expect("sign fixture"),
        )
        .expect("save fixture");
    };
    let command = |note: &str, from_file: bool| {
        let mut cmd = cargo_bin_cmd!("aunsorm-cli");
        cmd.args(["calib", "verify-v2-context", "--issuer-key"])
            .arg(&key_path)
            .args(["--issuer", issuer, "--tenant"])
            .arg(URL_SAFE_NO_PAD.encode(tenant));
        if from_file {
            cmd.arg("--org-salt-file").arg(&salt_path);
        } else {
            cmd.arg("--org-salt").arg(STANDARD.encode(salt));
        }
        cmd.args(["--calib-text", note, "--assertion"])
            .arg(&assertion_path);
        cmd
    };
    let no_result = predicate::str::is_empty();
    write(&signer, valid.clone());
    let invoked = command(note, false).assert().success();
    let result: serde_json::Value =
        serde_json::from_slice(&invoked.get_output().stdout).expect("verified result");
    assert_eq!(
        result,
        json!({"version": 2, "context_commitment": commitment})
    );
    command(note, false)
        .arg("--issuer-key-sha256")
        .arg(pin)
        .assert()
        .success()
        .stdout(invoked.get_output().stdout.clone());
    command(note, false)
        .arg("--issuer-key-sha256")
        .arg(other_pin)
        .assert()
        .failure()
        .stdout(no_result)
        .stderr(predicate::str::contains(
            "does not match the configured SHA-256 pin",
        ));
    command(note, false)
        .args(["--issuer-key-sha256", "not-a-digest"])
        .assert()
        .failure()
        .stdout(no_result)
        .stderr(predicate::str::contains("must be 64 hex characters"));
    fs::write(&salt_path, format!("{}\n", STANDARD.encode(salt))).expect("save salt");
    command(note, true)
        .assert()
        .success()
        .stdout(invoked.get_output().stdout.clone());
    command(note, true)
        .arg("--org-salt")
        .arg(STANDARD.encode(salt))
        .assert()
        .failure()
        .stdout(no_result);
    fs::write(&salt_path, b"!not-a-salt!").expect("invalid fixture");
    command(note, true).assert().failure().stdout(no_result);
    fs::write(&salt_path, "A".repeat(5505)).expect("oversized fixture");
    command(note, true).assert().failure().stdout(no_result);
    command("different context", false)
        .assert()
        .failure()
        .stdout(no_result);
    write(&other_signer, valid.clone());
    command(note, false).assert().failure().stdout(no_result);

    let mut other_tenant = valid.clone();
    other_tenant.subject = Some(URL_SAFE_NO_PAD.encode(b"other tenant"));
    let mut other_issuer = valid.clone();
    other_issuer.issuer = Some("urn:fixture:other-authority".to_owned());
    let mut other_audience = valid.clone();
    other_audience.audience = Some(Audience::Multiple(vec![
        aud,
        "urn:fixture:other-purpose".to_owned(),
    ]));
    let mut other_version = valid.clone();
    other_version
        .extras
        .insert("calibrationVersion".to_owned(), json!(1));
    let mut missing_expiry = valid.clone();
    missing_expiry.expiration = None;
    let mut expired = valid.clone();
    expired.issued_at = Some(now - Duration::from_secs(120));
    expired.expiration = Some(now - Duration::from_secs(60));
    let mut long_lived = valid;
    long_lived.expiration = Some(now + Duration::from_secs(7200));
    for case in [
        other_tenant,
        other_issuer,
        other_audience,
        other_version,
        missing_expiry,
        expired,
        long_lived,
    ] {
        write(&signer, case);
        command(note, false).assert().failure().stdout(no_result);
    }
}
