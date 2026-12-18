#![cfg(feature = "managed-bridge")]
#![forbid(unsafe_code)]

use serde_json::Value;
use std::process::{Command, Output};

fn bridge() -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_aunsorm-managed-bridge"));
    command.env_clear();
    command
}

fn report(output: &Output) -> Value {
    assert!(output.status.success(), "{output:?}");
    assert!(output.stderr.is_empty());
    assert_eq!(output.stdout.iter().filter(|&&b| b == b'\n').count(), 1);
    serde_json::from_slice(&output.stdout).unwrap()
}

#[test]
fn capabilities_are_read_only_and_never_take_credentials() {
    let output = bridge().arg("capabilities").output().unwrap();
    assert_eq!(
        report(&output),
        serde_json::json!({
            "schema": "aunsorm-managed-bridge/v1",
            "profile": "mlkem768-v2",
            "mode": "read_only",
            "status": true,
            "write": false,
            "decrypt": false,
            "fallback": false,
        })
    );
    let output = bridge().arg("seal").output().unwrap();
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
}

#[cfg(feature = "kms-mlkem-seed-provision")]
mod custody {
    use super::{bridge, report};
    use aunsorm_kms::{
        BackupMetadata, EncryptedBackup, KmsClient, KmsConfig, MlKemSeedContext, SeedAlgorithm,
    };
    use base64::{
        engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
        Engine as _,
    };
    use ed25519_dalek::{Signer, SigningKey};
    use serde_json::{json, Value};
    use std::{
        fs,
        time::{SystemTime, UNIX_EPOCH},
    };
    use time::OffsetDateTime;

    const ISSUER: &str = "https://issuer.example.test";
    const KID: &str = "fixture-signer";
    const APP: &str = "customer-fixture";
    const DEPLOYMENT: &str = "fixture-instance";
    const LICENSE: &str = "2a0a9f3e-aa4d-45bb-b9f8-6baba7537fbc";

    fn signed_grant(signer: &SigningKey, profile: &Value, audience: &str, started: u64) -> String {
        let header = json!({"alg": "EdDSA", "kid": KID, "typ": "aunsorm-managed-pq+jwt"});
        let claims = json!({
            "iss": ISSUER,
            "aud": audience,
            "sub": DEPLOYMENT,
            "jti": "01020304050607080910111213141516",
            "iat": started,
            "nbf": started,
            "exp": started + 86_400,
            "extras": {
                "licenseVersion": 2,
                "operation": "managed-pq:write",
                "licenseId": LICENSE,
                "profile": "mlkem768-v2",
                "calibrationSha256": profile["calibration_sha256"],
                "rotation": {"generation": 7, "keyRef": profile["key_ref"]}
            }
        });
        let signed = format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header).unwrap()),
            URL_SAFE_NO_PAD.encode(serde_json::to_vec(&claims).unwrap()),
        );
        format!(
            "{signed}.{}",
            URL_SAFE_NO_PAD.encode(signer.sign(signed.as_bytes()).to_bytes()),
        )
    }

    #[test]
    fn independently_signed_grant_and_real_local_kms_record_are_required() {
        let dir = tempfile::tempdir().unwrap();
        let scope = MlKemSeedContext {
            tenant_id: [11; 16],
            recipient_id: [12; 16],
            wrapping_key_id: [13; 16],
            generation: 7,
            algorithm: SeedAlgorithm::MlKem768,
        };
        let wrap_id = hex::encode(scope.wrapping_key_id);
        let store_path = dir.path().join("store.enc");
        let local_key_path = dir.path().join("store.key");
        let public_key_path = dir.path().join("public.bin");
        let seed_record_path = dir.path().join("seed.enc");
        let profile_path = dir.path().join("profile.json");
        let grant_path = dir.path().join("grant.jws");
        let fixture_store_key = [15; 32];
        let document = json!({
            "version": 2,
            "keys": [{"id": wrap_id, "purpose": "mlkem-seed-wrap", "material": STANDARD.encode([14; 32])}]
        });
        let metadata = BackupMetadata::new(OffsetDateTime::UNIX_EPOCH, vec![wrap_id.clone()], 2);
        let backup = EncryptedBackup::seal(
            &serde_json::to_vec(&document).unwrap(),
            &fixture_store_key,
            metadata,
        )
        .unwrap();
        fs::write(&store_path, backup.to_bytes().unwrap()).unwrap();
        fs::write(&local_key_path, fixture_store_key).unwrap();
        let config = KmsConfig::local_only_with_key(&store_path, &fixture_store_key).unwrap();
        let client = KmsClient::from_config(config).unwrap();
        let seed = client.provision_mlkem_seed(&scope).unwrap();
        fs::write(&public_key_path, seed.public_key()).unwrap();
        fs::write(&seed_record_path, seed.wrapped_record()).unwrap();
        let signer = SigningKey::from_bytes(&[16; 32]);
        let profile = json!({
            "schema": "aunsorm-managed-bridge/v1",
            "application": APP,
            "deployment": DEPLOYMENT,
            "license_id": LICENSE,
            "calibration_sha256": hex::encode([17; 32]),
            "key_ref": seed.key_ref(),
            "case_issuer": ISSUER,
            "case_kid": KID,
            "case_ed25519_public_key_hex": hex::encode(signer.verifying_key().to_bytes()),
            "tenant_id": hex::encode(scope.tenant_id),
            "recipient_id": hex::encode(scope.recipient_id),
            "wrapping_key_id": wrap_id,
            "generation": scope.generation,
            "kms_store": store_path,
            "kms_store_key": local_key_path,
            "mlkem_public_key": public_key_path,
            "protected_seed_record": seed_record_path
        });
        fs::write(&profile_path, serde_json::to_vec(&profile).unwrap()).unwrap();
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let query = || {
            bridge()
                .arg("status")
                .arg(&profile_path)
                .arg(&grant_path)
                .output()
                .unwrap()
        };
        let audience = format!("urn:aunsorm:managed-pq:{APP}");
        for (start, expected) in [
            (now - 3600, "within_window"),
            (now - 90_000, "expired"),
            (now + 3600, "not_yet_valid"),
        ] {
            let token = signed_grant(&signer, &profile, &audience, start);
            fs::write(&grant_path, format!("{token}\r\n")).unwrap();
            let output = query();
            let status = report(&output);
            assert_eq!(
                status,
                json!({
                    "schema": "aunsorm-managed-bridge/v1",
                    "profile": "mlkem768-v2",
                    "mode": "read_only",
                    "status": true,
                    "write": false,
                    "decrypt": false,
                    "fallback": false,
                    "grant_window": expected,
                    "clock": "local_os_unattested",
                    "local_kms_record": "authenticated",
                })
            );
        }
        let wrong = signed_grant(
            &signer,
            &profile,
            "urn:aunsorm:managed-pq:other-app",
            now - 3600,
        );
        fs::write(&grant_path, wrong).unwrap();
        let output = query();
        assert!(!output.status.success());
        assert!(output.stdout.is_empty());
        assert_eq!(output.stderr, b"managed bridge verification rejected\n");

        let good = signed_grant(&signer, &profile, &audience, now - 3600);
        fs::write(&grant_path, good).unwrap();
        fs::write(&local_key_path, [18; 32]).unwrap();
        let output = query();
        assert!(!output.status.success());
        assert!(output.stdout.is_empty());
        assert_eq!(output.stderr, b"managed bridge verification rejected\n");
    }
}
