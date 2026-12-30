use std::sync::Arc;
use std::time::{Duration, SystemTime};

use rand::rngs::StdRng;
use rand::SeedableRng;
use serde_json::json;

use crate::{
    Claims, Ed25519KeyPair, InMemoryJtiStore, JtiStore, JwtError, JwtSigner, JwtVerifier,
    VerificationOptions,
};

#[cfg(feature = "kms")]
use aunsorm_kms::{
    BackendKind, BackendLocator, BackupMetadata, EncryptedBackup, KeyDescriptor, KmsClient,
    KmsConfig,
};
#[cfg(feature = "kms")]
use base64::{
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
    Engine as _,
};
#[cfg(feature = "kms")]
use ed25519_dalek::{SigningKey, VerifyingKey};
#[cfg(feature = "kms")]
use sha2::{Digest, Sha256};
#[cfg(feature = "kms")]
use tempfile::NamedTempFile;
#[cfg(feature = "kms")]
use time::OffsetDateTime;

#[cfg(feature = "sqlite")]
use crate::SqliteJtiStore;

#[test]
fn sign_and_verify_roundtrip() {
    let mut rng = StdRng::seed_from_u64(42);
    let key = Ed25519KeyPair::generate_with_rng("kid-1", &mut rng).expect("key");
    let signer = JwtSigner::new(key.clone());
    let mut claims = Claims::new();
    claims.issuer = Some("https://issuer".into());
    claims.subject = Some("user-1".into());
    claims.audience = Some(crate::Audience::Single("api".into()));
    claims.set_issued_now();
    claims.set_expiration_from_now(Duration::from_secs(600));
    claims.ensure_jwt_id();
    claims.extras.insert("role".into(), json!("admin"));

    let token = signer.sign(&mut claims).expect("jwt");

    let store = Arc::new(InMemoryJtiStore::default());
    let verifier =
        JwtVerifier::new([key.public_key()]).with_store(Arc::clone(&store) as Arc<dyn JtiStore>);
    let verified_claims = verifier
        .verify(&token, &VerificationOptions::default())
        .expect("verified");
    assert_eq!(verified_claims.subject, claims.subject);
    assert_eq!(verified_claims.extras.get("role"), Some(&json!("admin")));
}

#[test]
fn signer_generates_missing_jti() {
    let key = Ed25519KeyPair::generate("kid-auto").expect("key");
    let signer = JwtSigner::new(key);
    let mut claims = Claims::new();
    assert!(claims.jwt_id.is_none(), "jti must start empty");

    let token = signer.sign(&mut claims).expect("jwt");

    let jti = claims.jwt_id.as_ref().expect("signer populated jti");
    assert_eq!(jti.len(), 32, "jti should be 16-byte hex");
    assert!(jti.chars().all(|c| c.is_ascii_hexdigit()));
    assert_eq!(token.split('.').count(), 3, "token must be JWT format");
}

#[test]
fn signer_rejects_blank_jti() {
    let key = Ed25519KeyPair::generate("kid-blank").expect("key");
    let signer = JwtSigner::new(key);
    let mut claims = Claims::new();
    claims.jwt_id = Some("  \t".into());

    let err = signer
        .sign(&mut claims)
        .expect_err("blank jti must be rejected before signing");
    assert!(matches!(
        err,
        JwtError::InvalidClaim("jti", "must not be blank")
    ));
}

#[test]
fn signer_rejects_reserved_extra_claims() {
    let key = Ed25519KeyPair::generate("kid-extra-res").expect("key");
    let signer = JwtSigner::new(key);
    let mut claims = Claims::new();
    claims.extras.insert("iss".into(), json!("override"));

    let err = signer
        .sign(&mut claims)
        .expect_err("reserved claim must be rejected");
    assert!(matches!(
        err,
        JwtError::InvalidClaim("extras", "reserved claim name must not appear in extras")
    ));
}

#[test]
fn signer_rejects_non_camel_case_custom_claims() {
    let key = Ed25519KeyPair::generate("kid-extra-format").expect("key");
    let signer = JwtSigner::new(key);
    let mut claims = Claims::new();
    claims.extras.insert(
        "metadata".into(),
        json!({
            "codec": "vp9",
            "app_data": {"role": "host"}
        }),
    );

    let err = signer
        .sign(&mut claims)
        .expect_err("non-camelCase key must be rejected");
    assert!(matches!(
        err,
        JwtError::InvalidClaim("extras", "custom claim keys must be camelCase alphanumeric")
    ));
}

#[test]
fn verifier_rejects_invalid_custom_claims() {
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use base64::Engine as _;
    use ed25519_dalek::Signer as _;

    let mut rng = StdRng::seed_from_u64(1337);
    let key = Ed25519KeyPair::generate_with_rng("kid-verify-extra", &mut rng).expect("key");

    let header = json!({
        "alg": "EdDSA",
        "typ": "JWT",
        "kid": key.kid(),
    });

    let mut claims = Claims::new();
    claims.ensure_jwt_id();
    claims
        .extras
        .insert("app_data".into(), json!({"role": "host"}));

    let header_encoded = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header).expect("header json"));
    let payload_encoded = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&claims).expect("claims json"));
    let signing_input = format!("{header_encoded}.{payload_encoded}");
    let signature = key.signing_key().sign(signing_input.as_bytes()).to_bytes();
    let token = format!("{signing_input}.{}", URL_SAFE_NO_PAD.encode(signature));

    let store: Arc<dyn JtiStore> = Arc::new(InMemoryJtiStore::default());
    let verifier = JwtVerifier::new([key.public_key()]).with_store(store);
    let err = verifier
        .verify(&token, &VerificationOptions::default())
        .expect_err("invalid custom claims must be rejected");
    assert!(matches!(
        err,
        JwtError::InvalidClaim("extras", "custom claim keys must be camelCase alphanumeric")
    ));
}

#[test]
fn verifier_rejects_blank_jti() {
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use base64::Engine as _;
    use ed25519_dalek::Signer as _;

    let mut rng = StdRng::seed_from_u64(4242);
    let key = Ed25519KeyPair::generate_with_rng("kid-blank-jti", &mut rng).expect("key");

    let header = json!({
        "alg": "EdDSA",
        "typ": "JWT",
        "kid": key.kid(),
    });

    let mut claims = Claims::new();
    claims.jwt_id = Some("   ".into());

    let header_encoded = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header).expect("header json"));
    let payload_encoded = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&claims).expect("claims json"));
    let signing_input = format!("{header_encoded}.{payload_encoded}");
    let signature = key.signing_key().sign(signing_input.as_bytes()).to_bytes();
    let token = format!("{signing_input}.{}", URL_SAFE_NO_PAD.encode(signature));

    let store: Arc<dyn JtiStore> = Arc::new(InMemoryJtiStore::default());
    let verifier = JwtVerifier::new([key.public_key()]).with_store(store);
    let err = verifier
        .verify(&token, &VerificationOptions::default())
        .expect_err("blank jti must be rejected");
    assert!(matches!(
        err,
        JwtError::InvalidClaim("jti", "must not be blank")
    ));
}

#[test]
fn rejects_replay_in_memory_store() {
    let key = Ed25519KeyPair::generate("kid-replay").expect("key");
    let signer = JwtSigner::new(key.clone());
    let mut claims = Claims::new();
    claims.set_expiration_from_now(Duration::from_secs(60));
    claims.ensure_jwt_id();
    let token = signer.sign(&mut claims).expect("jwt");
    let store = Arc::new(InMemoryJtiStore::default());
    let verifier = JwtVerifier::new([key.public_key()]).with_store(store.clone());
    verifier
        .verify(&token, &VerificationOptions::default())
        .expect("first ok");
    let err = verifier
        .verify(&token, &VerificationOptions::default())
        .expect_err("replay");
    assert!(matches!(err, JwtError::Replay));
    // purge expired entries should be no-op since token still valid
    let _ = store
        .purge_expired(SystemTime::now() + Duration::from_secs(3600))
        .expect("purge");
}

fn signed_token_inside_expiration_leeway() -> (Ed25519KeyPair, String, SystemTime) {
    let key = Ed25519KeyPair::generate("kid-leeway-replay").expect("key");
    let mut claims = Claims::new();
    let now = SystemTime::now();
    claims.expiration = Some(now - Duration::from_secs(1));
    let token = JwtSigner::new(key.clone())
        .sign(&mut claims)
        .expect("signed token");
    (key, token, now)
}

#[test]
fn expiration_leeway_does_not_reopen_consumed_in_memory_jti() {
    let (key, token, now) = signed_token_inside_expiration_leeway();
    let store = Arc::new(InMemoryJtiStore::default());
    let verifier = JwtVerifier::new([key.public_key()])
        .with_store(store.clone())
        .with_leeway(Duration::from_secs(3600));
    let options = VerificationOptions {
        now: Some(now),
        ..VerificationOptions::default()
    };
    let token_claims = verifier
        .verify(&token, &options)
        .expect("first use within leeway");
    let deadline = token_claims.expiration.unwrap() + Duration::from_secs(3600);
    assert_eq!(
        store
            .purge_expired(deadline)
            .expect("purge at inclusive deadline"),
        0
    );
    let boundary = VerificationOptions {
        now: Some(deadline),
        ..options
    };
    assert!(matches!(
        verifier.verify(&token, &boundary),
        Err(JwtError::Replay)
    ));
    assert_eq!(
        store
            .purge_expired(deadline + Duration::from_secs(1))
            .expect("purge after acceptance"),
        1
    );
    let expired = VerificationOptions {
        now: Some(deadline + Duration::from_secs(1)),
        ..boundary
    };
    assert!(matches!(
        verifier.verify(&token, &expired),
        Err(JwtError::Expired)
    ));
}

#[cfg(feature = "sqlite")]
#[test]
fn expiration_leeway_consumption_survives_sqlite_reopen() {
    let (key, token, now) = signed_token_inside_expiration_leeway();
    let dir = tempfile::tempdir().expect("temporary database directory");
    let path = dir.path().join("leeway.db");
    let options = VerificationOptions {
        now: Some(now),
        ..VerificationOptions::default()
    };
    {
        let store = Arc::new(SqliteJtiStore::open(&path).expect("store"));
        let verifier = JwtVerifier::new([key.public_key()])
            .with_store(store.clone())
            .with_leeway(Duration::from_secs(3600));
        let token_claims = verifier
            .verify(&token, &options)
            .expect("first use within leeway");
        let deadline = token_claims.expiration.unwrap() + Duration::from_secs(3600);
        assert_eq!(
            store
                .purge_expired(deadline)
                .expect("purge at inclusive deadline"),
            0
        );
        let boundary = VerificationOptions {
            now: Some(deadline),
            ..options.clone()
        };
        assert!(matches!(
            verifier.verify(&token, &boundary),
            Err(JwtError::Replay)
        ));
    }
    let reopened = Arc::new(SqliteJtiStore::open(&path).expect("reopened WAL store"));
    let verifier = JwtVerifier::new([key.public_key()])
        .with_store(reopened)
        .with_leeway(Duration::from_secs(3600));
    assert!(matches!(
        verifier.verify(&token, &options),
        Err(JwtError::Replay)
    ));
}

#[test]
fn replay_retention_time_overflow_is_an_error_not_an_unbounded_acceptance() {
    let (key, token, now) = signed_token_inside_expiration_leeway();
    let verifier = JwtVerifier::new([key.public_key()])
        .with_store(Arc::new(InMemoryJtiStore::default()))
        .with_leeway(Duration::MAX);
    let options = VerificationOptions {
        now: Some(now),
        ..VerificationOptions::default()
    };
    assert!(matches!(
        verifier.verify(&token, &options),
        Err(JwtError::TimeConversion)
    ));
}

#[test]
fn replay_namespace_partitions_jti_replay_scope() {
    let key = Ed25519KeyPair::generate("kid-replay-scope").expect("key");
    let signer = JwtSigner::new(key.clone());
    let mut claims = Claims::new();
    claims.set_expiration_from_now(Duration::from_secs(60));
    claims.ensure_jwt_id();
    let token = signer.sign(&mut claims).expect("jwt");
    let store = Arc::new(InMemoryJtiStore::default());
    let verifier = JwtVerifier::new([key.public_key()]).with_store(store);

    verifier
        .verify(
            &token,
            &VerificationOptions {
                replay_namespace: Some("purpose=control-join;transport=ws".to_string()),
                ..VerificationOptions::default()
            },
        )
        .expect("first scope should pass");

    verifier
        .verify(
            &token,
            &VerificationOptions {
                replay_namespace: Some("purpose=quic-join;transport=quic".to_string()),
                ..VerificationOptions::default()
            },
        )
        .expect("different scope should pass");

    let err = verifier
        .verify(
            &token,
            &VerificationOptions {
                replay_namespace: Some("purpose=quic-join;transport=quic".to_string()),
                ..VerificationOptions::default()
            },
        )
        .expect_err("same scope should replay");
    assert!(matches!(err, JwtError::Replay));
}

#[test]
fn purge_expired_allows_reuse_after_expiration() {
    let store = Arc::new(InMemoryJtiStore::default());

    let jti = "replay-id";
    let expires_soon = SystemTime::now() + Duration::from_millis(50);

    assert!(
        store
            .check_and_insert(jti, Some(expires_soon))
            .expect("first insert"),
        "initial insert must succeed"
    );

    assert!(
        !store
            .check_and_insert(jti, Some(expires_soon))
            .expect("second insert"),
        "duplicate insert before expiration must be rejected"
    );

    // Purging before expiration should leave the entry intact.
    assert_eq!(
        store
            .purge_expired(SystemTime::now())
            .expect("purge before expiration"),
        0,
        "entry should remain until it actually expires"
    );

    // Wait slightly past the expiration boundary and purge again.
    std::thread::sleep(Duration::from_millis(60));
    assert_eq!(
        store
            .purge_expired(SystemTime::now())
            .expect("purge after expiration"),
        1,
        "expired entry must be removed"
    );

    assert!(
        store
            .check_and_insert(jti, Some(SystemTime::now() + Duration::from_secs(1)))
            .expect("insert after purge"),
        "JTI should be reusable after purge removes expired entry"
    );
}

#[test]
fn audience_and_claim_validation() {
    let key = Ed25519KeyPair::generate("kid-claim").expect("key");
    let signer = JwtSigner::new(key.clone());
    let mut claims = Claims::new();
    claims.issuer = Some("https://issuer".into());
    claims.subject = Some("user-123".into());
    claims.audience = Some(crate::Audience::Multiple(vec![
        "aud-a".into(),
        "aud-b".into(),
    ]));
    claims.set_expiration_from_now(Duration::from_secs(120));
    claims.ensure_jwt_id();
    let token = signer.sign(&mut claims).expect("jwt");
    let store: Arc<dyn JtiStore> = Arc::new(InMemoryJtiStore::default());
    let verifier = JwtVerifier::new([key.public_key()]).with_store(store);
    let options = VerificationOptions {
        issuer: Some("https://issuer".into()),
        subject: Some("user-123".into()),
        audience: Some("aud-b".into()),
        require_jti: true,
        ..VerificationOptions::default()
    };
    let verified_claims = verifier.verify(&token, &options).expect("valid token");
    assert_eq!(verified_claims.subject.as_deref(), Some("user-123"));

    let mut wrong = options;
    wrong.audience = Some("aud-x".into());
    let err = verifier
        .verify(&token, &wrong)
        .expect_err("audience mismatch");
    assert!(matches!(err, JwtError::ClaimMismatch("aud")));
}

#[test]
fn expired_token_is_rejected() {
    let key = Ed25519KeyPair::generate("kid-exp").expect("key");
    let signer = JwtSigner::new(key.clone());
    let mut claims = Claims::new();
    claims.set_expiration_from_now(Duration::from_secs(1));
    claims.ensure_jwt_id();
    let token = signer.sign(&mut claims).expect("jwt");
    let store: Arc<dyn JtiStore> = Arc::new(InMemoryJtiStore::default());
    let verifier = JwtVerifier::new([key.public_key()])
        .with_store(store)
        .with_leeway(Duration::from_secs(0));
    std::thread::sleep(Duration::from_millis(1500));
    let err = verifier
        .verify(&token, &VerificationOptions::default())
        .expect_err("expired");
    assert!(matches!(err, JwtError::Expired));
}

#[cfg(feature = "sqlite")]
#[test]
fn sqlite_store_roundtrip() {
    let dir = tempfile::tempdir().expect("tmp");
    let path = dir.path().join("jti.db");
    let store = Arc::new(SqliteJtiStore::open(&path).expect("store"));
    let key = Ed25519KeyPair::generate("kid-sqlite").expect("key");
    let signer = JwtSigner::new(key.clone());
    let mut claims = Claims::new();
    claims.set_expiration_from_now(Duration::from_secs(120));
    claims.ensure_jwt_id();
    let token = signer.sign(&mut claims).expect("jwt");
    let verifier = JwtVerifier::new([key.public_key()]).with_store(store.clone());
    verifier
        .verify(&token, &VerificationOptions::default())
        .expect("verified");
    let err = verifier
        .verify(&token, &VerificationOptions::default())
        .expect_err("replay");
    assert!(matches!(err, JwtError::Replay));
    let _ = store
        .purge_expired(SystemTime::now() + Duration::from_secs(3600))
        .expect("purge");
}

#[cfg(feature = "sqlite")]
#[test]
fn sqlite_store_creates_parent_directories() {
    let dir = tempfile::tempdir().expect("tmp");
    let nested = dir.path().join("nested").join("levels");
    let path = nested.join("jti.db");

    assert!(
        !nested.exists(),
        "parent directory should not exist before open"
    );

    {
        let store = SqliteJtiStore::open(&path).expect("store");
        drop(store);
    }

    assert!(nested.exists(), "parent directory must be created");
    assert!(path.exists(), "database file should be created");
}

#[cfg(feature = "kms")]
#[test]
fn kms_signer_roundtrip() {
    use std::io::Write;

    let mut file = NamedTempFile::new().expect("tmp");
    let signing_seed = [5u8; 32];
    let signing_key = SigningKey::from_bytes(&signing_seed);
    let verifying = VerifyingKey::from(&signing_key);
    let kid = hex::encode(Sha256::digest(verifying.as_bytes()));
    let created_at = OffsetDateTime::from_unix_timestamp(1).expect("timestamp");
    let document = serde_json::json!({
        "version": 2,
        "keys": [{
            "id": "jwt-kms",
            "purpose": "ed25519-sign",
            "material": STANDARD.encode(signing_seed),
            "kid": kid,
            "public_key": STANDARD.encode(verifying.to_bytes()),
            "metadata": {
                "created_at": created_at
                    .format(&time::format_description::well_known::Rfc3339)
                    .expect("format timestamp"),
            },
        }]
    });
    let plaintext = serde_json::to_vec(&document).expect("local json");
    let encryption_key = [11u8; 32];
    let metadata = BackupMetadata::new(
        OffsetDateTime::from_unix_timestamp(5).expect("metadata timestamp"),
        vec!["jwt-kms".to_string()],
        2,
    );
    let backup = EncryptedBackup::seal(&plaintext, &encryption_key, metadata).expect("seal");
    let bytes = backup.to_bytes().expect("serialise backup");
    file.write_all(&bytes).expect("write backup");
    file.flush().expect("flush");
    std::env::set_var(
        "AUNSORM_KMS_LOCAL_STORE_KEY",
        STANDARD.encode(encryption_key),
    );

    let config = KmsConfig::local_only(file.path()).expect("config");
    let client = KmsClient::from_config(config).expect("kms");
    let descriptor = KeyDescriptor::new(BackendLocator::new(BackendKind::Local, "jwt-kms"));
    let signer = crate::KmsJwtSigner::new(&client, descriptor).expect("kms signer");
    let mut claims = Claims::new();
    claims.ensure_jwt_id();
    claims.set_expiration_from_now(Duration::from_secs(30));
    let token = signer.sign(&mut claims).expect("jwt");
    let verifying = signer.public_key().expect("public");
    let jwk = crate::Jwk {
        kid: signer.kid().to_string(),
        kty: "OKP".into(),
        crv: "Ed25519".into(),
        alg: "EdDSA".into(),
        x: URL_SAFE_NO_PAD.encode(verifying.as_bytes()),
        pub_key: String::new(),
    };
    let public = crate::Ed25519PublicKey::from_jwk(&jwk).expect("public jwk");
    let store: Arc<dyn JtiStore> = Arc::new(InMemoryJtiStore::default());
    let verifier = JwtVerifier::new([public]).with_store(store);
    verifier
        .verify(&token, &VerificationOptions::default())
        .expect("verify");
}

#[test]
fn verify_requires_store_when_jti_enforced() {
    let key = Ed25519KeyPair::generate("kid-no-store").expect("key");
    let signer = JwtSigner::new(key.clone());
    let mut claims = Claims::new();
    claims.set_expiration_from_now(Duration::from_secs(60));
    claims.ensure_jwt_id();
    let token = signer.sign(&mut claims).expect("jwt");
    let verifier = JwtVerifier::new([key.public_key()]);
    let err = verifier
        .verify(&token, &VerificationOptions::default())
        .expect_err("store required");
    assert!(matches!(err, JwtError::MissingJtiStore));
}

fn sign_raw_ed25519(key: &Ed25519KeyPair, header: &serde_json::Value, claims: &Claims) -> String {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
    use ed25519_dalek::Signer as _;

    let encode = |value: Vec<u8>| URL_SAFE_NO_PAD.encode(value);
    let input = format!(
        "{}.{}",
        encode(serde_json::to_vec(header).expect("header")),
        encode(serde_json::to_vec(claims).expect("claims"))
    );
    let signature = key.signing_key().sign(input.as_bytes());
    format!("{input}.{}", encode(signature.to_bytes().to_vec()))
}

#[test]
fn verifier_rejects_critical_header_extensions() {
    let key = Ed25519KeyPair::generate("kid-crit").expect("key");
    let mut claims = Claims::new();
    claims.set_expiration_from_now(Duration::from_secs(60));
    claims.ensure_jwt_id();
    let options = VerificationOptions {
        require_jti: false,
        ..VerificationOptions::default()
    };
    let verifier = JwtVerifier::new([key.public_key()]);

    let plain = json!({"alg": "EdDSA", "typ": "JWT", "kid": "kid-crit"});
    verifier
        .verify(&sign_raw_ed25519(&key, &plain, &claims), &options)
        .expect("token without extensions");

    let critical = json!({
        "alg": "EdDSA", "typ": "JWT", "kid": "kid-crit",
        "crit": ["exp-policy"], "exp-policy": "strict",
    });
    let err = verifier
        .verify(&sign_raw_ed25519(&key, &critical, &claims), &options)
        .expect_err("unknown critical extension");
    assert!(matches!(err, JwtError::InvalidClaim("crit", _)));
}

#[test]
fn verifier_can_require_expiration() {
    let key = Ed25519KeyPair::generate("kid-exp").expect("key");
    let signer = JwtSigner::new(key.clone());
    let mut claims = Claims::new();
    claims.ensure_jwt_id();
    let token = signer.sign(&mut claims).expect("jwt");
    let options = VerificationOptions {
        require_jti: false,
        ..VerificationOptions::default()
    };
    JwtVerifier::new([key.public_key()])
        .verify(&token, &options)
        .expect("compatibility default accepts a token without exp");
    let err = JwtVerifier::new([key.public_key()])
        .with_required_expiration()
        .verify(&token, &options)
        .expect_err("expiration required");
    assert!(matches!(err, JwtError::InvalidClaim("exp", _)));

    claims.set_expiration_from_now(Duration::from_secs(60));
    let token = signer.sign(&mut claims).expect("jwt");
    JwtVerifier::new([key.public_key()])
        .with_required_expiration()
        .verify(&token, &options)
        .expect("token with exp");
}

#[test]
fn jwk_import_rejects_small_order_ed25519_keys() {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};

    // The identity point: every (R, S) with R = [S]B verifies under it.
    let mut identity = [0_u8; 32];
    identity[0] = 1;
    let mut jwk = Ed25519KeyPair::generate("kid-weak").expect("key").to_jwk();
    crate::Ed25519PublicKey::from_jwk(&jwk).expect("ordinary key");
    jwk.x = URL_SAFE_NO_PAD.encode(identity);
    let err = crate::Ed25519PublicKey::from_jwk(&jwk).expect_err("weak key");
    assert!(matches!(err, JwtError::InvalidClaim("x", "weak key")));
}

#[test]
fn in_memory_jti_store_reuses_expired_and_bounds_growth() {
    let store = InMemoryJtiStore::default();
    let now = SystemTime::now();
    let past = now - Duration::from_secs(5);
    let future = now + Duration::from_secs(3600);

    assert!(store
        .check_and_insert("live", Some(future))
        .expect("insert"));
    assert!(!store
        .check_and_insert("live", Some(future))
        .expect("replay"));
    assert!(store.check_and_insert("forever", None).expect("insert"));
    assert!(!store.check_and_insert("forever", None).expect("replay"));
    // An expired record no longer blocks its identifier, swept or not.
    assert!(store.check_and_insert("stale", Some(past)).expect("insert"));
    assert!(store
        .check_and_insert("stale", Some(future))
        .expect("reuse"));
    assert!(!store
        .check_and_insert("stale", Some(future))
        .expect("replay"));

    // Expired identifiers are dropped without an explicit purge.
    for index in 0..10_000 {
        assert!(store
            .check_and_insert(&format!("expired-{index}"), Some(past))
            .expect("insert"));
    }
    let remaining = store.purge_expired(now).expect("purge");
    assert!(
        remaining < 2_048,
        "insert-time sweeps left {remaining} expired records"
    );
    assert!(!store
        .check_and_insert("live", Some(future))
        .expect("replay"));
    assert!(!store.check_and_insert("forever", None).expect("replay"));
}

// --- ML-DSA-65 (FIPS 204) JWS -------------------------------------------------

fn mldsa_claims() -> Claims {
    let mut claims = Claims::new();
    claims.issuer = Some("https://issuer".into());
    claims.subject = Some("user-pq".into());
    claims.set_issued_now();
    claims.set_expiration_from_now(Duration::from_secs(600));
    claims
}

fn mldsa_options() -> VerificationOptions {
    VerificationOptions {
        require_jti: false,
        ..VerificationOptions::default()
    }
}

fn decode_segment(segment: &str) -> Vec<u8> {
    use base64::Engine as _;
    base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(segment)
        .expect("base64url")
}

fn encode_segment(bytes: &[u8]) -> String {
    use base64::Engine as _;
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
}

#[test]
fn ml_dsa_65_sign_and_verify_roundtrip() {
    let key = crate::MlDsa65KeyPair::from_seed("pq-1", [3_u8; 32]);
    let signer = JwtSigner::new_ml_dsa_65(key.clone());
    assert_eq!(signer.alg(), crate::ML_DSA_65_ALG);
    let token = signer.sign(&mut mldsa_claims()).expect("jwt");

    let parts: Vec<&str> = token.split('.').collect();
    let header: serde_json::Value = serde_json::from_slice(&decode_segment(parts[0])).unwrap();
    assert_eq!(header["alg"], "ML-DSA-65");
    assert_eq!(header["kid"], "pq-1");
    assert_eq!(
        decode_segment(parts[2]).len(),
        crate::ML_DSA_65_SIGNATURE_LEN
    );

    let verifier = JwtVerifier::new([key.public_key()]);
    let claims = verifier.verify(&token, &mldsa_options()).expect("verified");
    assert_eq!(claims.subject.as_deref(), Some("user-pq"));
}

#[test]
fn ml_dsa_65_key_from_seed_is_deterministic() {
    let a = crate::MlDsa65KeyPair::from_seed("k", [9_u8; 32])
        .public_key()
        .to_bytes();
    let b = crate::MlDsa65KeyPair::from_seed("k", [9_u8; 32])
        .public_key()
        .to_bytes();
    let c = crate::MlDsa65KeyPair::from_seed("k", [8_u8; 32])
        .public_key()
        .to_bytes();
    assert_eq!(a.len(), crate::ML_DSA_65_PUBLIC_KEY_LEN);
    assert_eq!(a, b);
    assert_ne!(a, c);
}

#[test]
fn ml_dsa_65_rejects_tampered_signature_and_payload() {
    let key = crate::MlDsa65KeyPair::from_seed("pq-1", [4_u8; 32]);
    let token = JwtSigner::new_ml_dsa_65(key.clone())
        .sign(&mut mldsa_claims())
        .expect("jwt");
    let verifier = JwtVerifier::new([key.public_key()]);
    let parts: Vec<&str> = token.split('.').collect();

    let mut sig = decode_segment(parts[2]);
    sig[100] ^= 0x01;
    let tampered_sig = format!("{}.{}.{}", parts[0], parts[1], encode_segment(&sig));
    assert!(matches!(
        verifier.verify(&tampered_sig, &mldsa_options()),
        Err(JwtError::Signature)
    ));

    let mut payload: serde_json::Value = serde_json::from_slice(&decode_segment(parts[1])).unwrap();
    payload["sub"] = json!("attacker");
    let tampered_payload = format!(
        "{}.{}.{}",
        parts[0],
        encode_segment(&serde_json::to_vec(&payload).unwrap()),
        parts[2]
    );
    assert!(matches!(
        verifier.verify(&tampered_payload, &mldsa_options()),
        Err(JwtError::Signature)
    ));

    let truncated = format!("{}.{}.{}", parts[0], parts[1], encode_segment(&sig[..64]));
    assert!(matches!(
        verifier.verify(&truncated, &mldsa_options()),
        Err(JwtError::Signature)
    ));
}

#[test]
fn rejects_algorithm_confusion_between_key_types() {
    let mut rng = StdRng::seed_from_u64(7);
    let ed = Ed25519KeyPair::generate_with_rng("shared-kid", &mut rng).expect("ed25519");
    let pq = crate::MlDsa65KeyPair::from_seed("shared-kid", [5_u8; 32]);

    // EdDSA token presented to a verifier that holds an ML-DSA key under the same kid.
    let ed_token = JwtSigner::new(ed.clone())
        .sign(&mut mldsa_claims())
        .expect("jwt");
    let pq_verifier = JwtVerifier::new([pq.public_key()]);
    assert!(matches!(
        pq_verifier.verify(&ed_token, &mldsa_options()),
        Err(JwtError::UnsupportedAlgorithm(_))
    ));

    // ML-DSA token presented to an Ed25519-only verifier.
    let pq_token = JwtSigner::new_ml_dsa_65(pq)
        .sign(&mut mldsa_claims())
        .expect("jwt");
    let ed_verifier = JwtVerifier::new([ed.public_key()]);
    assert!(matches!(
        ed_verifier.verify(&pq_token, &mldsa_options()),
        Err(JwtError::UnsupportedAlgorithm(_))
    ));

    // Header rewritten to EdDSA over an ML-DSA signature: still rejected.
    let parts: Vec<&str> = pq_token.split('.').collect();
    let forged_header = encode_segment(br#"{"alg":"EdDSA","typ":"JWT","kid":"shared-kid"}"#);
    let forged = format!("{forged_header}.{}.{}", parts[1], parts[2]);
    assert!(ed_verifier.verify(&forged, &mldsa_options()).is_err());

    let none_header = encode_segment(br#"{"alg":"none","typ":"JWT","kid":"shared-kid"}"#);
    let none_token = format!("{none_header}.{}.", parts[1]);
    assert!(matches!(
        pq_verifier.verify(&none_token, &mldsa_options()),
        Err(JwtError::UnsupportedAlgorithm(_))
    ));
}

#[test]
fn mixed_jwks_verifies_both_algorithms_and_serializes_akp() {
    let mut rng = StdRng::seed_from_u64(11);
    let ed = Ed25519KeyPair::generate_with_rng("ed-1", &mut rng).expect("ed25519");
    let pq = crate::MlDsa65KeyPair::from_seed("pq-1", [6_u8; 32]);
    let jwks = crate::Jwks {
        keys: vec![ed.to_jwk(), pq.to_jwk()],
    };

    let json = serde_json::to_value(&jwks).expect("json");
    let ed_jwk = &json["keys"][0];
    assert_eq!(ed_jwk["kty"], "OKP");
    assert!(ed_jwk.get("pub").is_none(), "Ed25519 JWK shape unchanged");
    let pq_jwk = &json["keys"][1];
    assert_eq!(pq_jwk["kty"], "AKP");
    assert_eq!(pq_jwk["alg"], "ML-DSA-65");
    assert!(pq_jwk.get("crv").is_none() && pq_jwk.get("x").is_none());
    assert_eq!(
        decode_segment(pq_jwk["pub"].as_str().unwrap()).len(),
        crate::ML_DSA_65_PUBLIC_KEY_LEN
    );

    let parsed: crate::Jwks = serde_json::from_value(json).expect("parse");
    // Ed25519-only consumers keep working: to_map skips AKP keys.
    let ed_map = parsed.to_map().expect("map");
    assert_eq!(ed_map.len(), 1);
    assert!(ed_map.contains_key("ed-1"));

    let verifier = JwtVerifier::from_jwks(&parsed).expect("verifier");
    let ed_token = JwtSigner::new(ed).sign(&mut mldsa_claims()).expect("jwt");
    let pq_token = JwtSigner::new_ml_dsa_65(pq)
        .sign(&mut mldsa_claims())
        .expect("jwt");
    verifier.verify(&ed_token, &mldsa_options()).expect("ed");
    verifier.verify(&pq_token, &mldsa_options()).expect("pq");
}

#[test]
fn ml_dsa_65_jwk_rejects_bad_members() {
    let pq = crate::MlDsa65KeyPair::from_seed("pq-1", [6_u8; 32]);
    let mut jwk = pq.to_jwk();
    jwk.pub_key = encode_segment(&[0_u8; 100]);
    assert!(crate::MlDsa65PublicKey::from_jwk(&jwk).is_err());

    let mut jwk = pq.to_jwk();
    jwk.x = "AAAA".into();
    assert!(crate::MlDsa65PublicKey::from_jwk(&jwk).is_err());

    let mut jwk = pq.to_jwk();
    jwk.alg = "ML-DSA-87".into();
    assert!(crate::MlDsa65PublicKey::from_jwk(&jwk).is_err());
}

#[test]
fn ml_dsa_65_signature_verifies_with_independent_pqcrypto_implementation() {
    use aunsorm_pqc::signature::{verify, SignatureAlgorithm, SignaturePublicKey};

    let key = crate::MlDsa65KeyPair::from_seed("pq-x", [12_u8; 32]);
    let token = JwtSigner::new_ml_dsa_65(key.clone())
        .sign(&mut mldsa_claims())
        .expect("jwt");
    let (signing_input, signature) = token.rsplit_once('.').expect("jws");
    let public =
        SignaturePublicKey::from_bytes(SignatureAlgorithm::MlDsa65, &key.public_key().to_bytes())
            .expect("pqcrypto public key");
    verify(
        SignatureAlgorithm::MlDsa65,
        &public,
        signing_input.as_bytes(),
        &decode_segment(signature),
    )
    .expect("pqcrypto accepts the RustCrypto ML-DSA-65 JWS signature");
}

#[test]
fn ml_dsa_65_signing_is_hedged_and_clone_keeps_key() {
    let key = crate::MlDsa65KeyPair::from_seed("pq-h", [13_u8; 32]);
    let message = b"same signing input";
    let first = key.sign(message).expect("sig 1");
    let second = key.sign(message).expect("sig 2");
    assert_ne!(first, second, "fresh rnd per signature (FIPS 204 hedged)");
    let public = key.public_key();
    assert!(public.verify(message, &first));
    assert!(public.verify(message, &second));
    let cloned = key.clone();
    assert_eq!(cloned.public_key().to_bytes(), key.public_key().to_bytes());
}

#[test]
fn ml_dsa_65_rejects_wrong_signature_lengths() {
    let key = crate::MlDsa65KeyPair::from_seed("pq-1", [14_u8; 32]);
    let token = JwtSigner::new_ml_dsa_65(key.clone())
        .sign(&mut mldsa_claims())
        .expect("jwt");
    let verifier = JwtVerifier::new([key.public_key()]);
    let parts: Vec<&str> = token.split('.').collect();
    let sig = decode_segment(parts[2]);
    let short = format!(
        "{}.{}.{}",
        parts[0],
        parts[1],
        encode_segment(&sig[..sig.len() - 1])
    );
    let mut longer = sig;
    longer.push(0);
    let long = format!("{}.{}.{}", parts[0], parts[1], encode_segment(&longer));
    for bad in [short, long] {
        assert!(matches!(
            verifier.verify(&bad, &mldsa_options()),
            Err(JwtError::Signature)
        ));
    }
}

#[test]
fn jwks_rejects_duplicate_kids_and_mixed_members() {
    let mut rng = StdRng::seed_from_u64(21);
    let ed = Ed25519KeyPair::generate_with_rng("same", &mut rng).expect("ed25519");
    let pq = crate::MlDsa65KeyPair::from_seed("same", [15_u8; 32]);
    let duplicate = crate::Jwks {
        keys: vec![ed.to_jwk(), pq.to_jwk()],
    };
    assert!(JwtVerifier::from_jwks(&duplicate).is_err());

    let mut okp_with_pub = ed.to_jwk();
    okp_with_pub.pub_key = pq.to_jwk().pub_key;
    assert!(crate::Ed25519PublicKey::from_jwk(&okp_with_pub).is_err());

    let mut bad_base64 = pq.to_jwk();
    bad_base64.pub_key = "not base64url!".into();
    assert!(crate::MlDsa65PublicKey::from_jwk(&bad_base64).is_err());
}

#[test]
fn token_without_kid_uses_first_key_and_its_algorithm() {
    let mut rng = StdRng::seed_from_u64(23);
    let ed = Ed25519KeyPair::generate_with_rng("ed-1", &mut rng).expect("ed25519");
    let pq = crate::MlDsa65KeyPair::from_seed("pq-1", [16_u8; 32]);
    let verifier = JwtVerifier::new([
        crate::VerificationKey::from(ed.public_key()),
        crate::VerificationKey::from(pq.public_key()),
    ]);
    let pq_token = JwtSigner::new_ml_dsa_65(pq)
        .sign(&mut mldsa_claims())
        .expect("jwt");
    let parts: Vec<&str> = pq_token.split('.').collect();
    let no_kid = encode_segment(br#"{"alg":"ML-DSA-65","typ":"JWT"}"#);
    let token = format!("{no_kid}.{}.{}", parts[1], parts[2]);
    // The default key is the first (Ed25519); an ML-DSA header cannot use it.
    assert!(matches!(
        verifier.verify(&token, &mldsa_options()),
        Err(JwtError::UnsupportedAlgorithm(_))
    ));
}

#[test]
fn explicit_key_id_policy_preserves_legacy_default_and_checks_signed_tokens() {
    use ed25519_dalek::Signer as _;

    let mut rng = StdRng::seed_from_u64(37);
    let key = Ed25519KeyPair::generate_with_rng("legacy", &mut rng).expect("key");
    let compatibility = JwtVerifier::new([key.public_key()]);
    let strict = compatibility.clone().with_required_key_id();
    let options = mldsa_options();
    let payload = encode_segment(&serde_json::to_vec(&mldsa_claims()).expect("claims"));
    let sign = |header: &[u8]| {
        let header = encode_segment(header);
        let input = format!("{header}.{payload}");
        let signature = key.signing_key().sign(input.as_bytes()).to_bytes();
        format!("{input}.{}", encode_segment(&signature))
    };

    for header in [
        br#"{"alg":"EdDSA","typ":"JWT"}"#.as_slice(),
        br#"{"alg":"EdDSA","typ":"JWT","kid":null}"#.as_slice(),
    ] {
        let token = sign(header);
        assert!(compatibility.verify(&token, &options).is_ok());
        assert!(matches!(
            strict.verify(&token, &options),
            Err(JwtError::MissingKeyId)
        ));
    }

    let known = sign(br#"{"alg":"EdDSA","typ":"JWT","kid":"legacy"}"#);
    assert!(strict.verify(&known, &options).is_ok());
    let unknown = sign(br#"{"alg":"EdDSA","typ":"JWT","kid":"other"}"#);
    assert!(matches!(
        strict.verify(&unknown, &options),
        Err(JwtError::UnknownKey(kid)) if kid == "other"
    ));
}
