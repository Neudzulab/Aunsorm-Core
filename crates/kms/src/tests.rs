use std::io::Write;
use std::path::Path;

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use ed25519_dalek::Signer as _;
use ed25519_dalek::{Signature, SigningKey, VerifyingKey};
use tempfile::NamedTempFile;
use time::OffsetDateTime;

use crate::local::LocalBackend;
use crate::util::compute_kid;
#[cfg(feature = "kms-azure")]
use crate::{AzureBackendConfig, AzureKeyConfig};
use crate::{BackendKind, BackendLocator, KeyDescriptor, KmsClient, KmsConfig};
use crate::{BackupMetadata, EncryptedBackup};
#[cfg(feature = "kms-gcp")]
use crate::{GcpBackendConfig, GcpKeyConfig};
#[cfg(feature = "kms-pkcs11")]
use crate::{Pkcs11BackendConfig, Pkcs11KeyConfig};
#[cfg(any(feature = "kms-gcp", feature = "kms-azure"))]
use std::sync::{
    atomic::{AtomicUsize, Ordering},
    Arc,
};
#[cfg(any(feature = "kms-gcp", feature = "kms-azure"))]
use std::thread;
#[cfg(any(feature = "kms-gcp", feature = "kms-azure"))]
use tiny_http::{Header, Method, Response, Server};

#[cfg(any(feature = "kms-gcp", feature = "kms-azure", feature = "kms-pkcs11"))]
fn empty_config() -> KmsConfig {
    KmsConfig {
        strict: false,
        allow_fallback: false,
        local_store: None,
        #[cfg(feature = "kms-gcp")]
        gcp: None,
        #[cfg(feature = "kms-azure")]
        azure: None,
        #[cfg(feature = "kms-pkcs11")]
        pkcs11: None,
    }
}

struct LocalStoreFixture {
    file: NamedTempFile,
    key_b64: String,
    expected_kid: String,
}

impl LocalStoreFixture {
    fn path(&self) -> &Path {
        self.file.path()
    }

    fn install_env(&self) {
        std::env::set_var("AUNSORM_KMS_LOCAL_STORE_KEY", &self.key_b64);
    }
}

fn write_local_store() -> LocalStoreFixture {
    let mut file = NamedTempFile::new().expect("tempfile");
    let signing_seed = [42u8; 32];
    let wrap_seed = [7u8; 32];
    let signing_key = SigningKey::from_bytes(&signing_seed);
    let verifying = VerifyingKey::from(&signing_key);
    let expected_kid = compute_kid(&verifying.to_bytes());
    let created_at = OffsetDateTime::from_unix_timestamp(1).expect("timestamp");
    let document = serde_json::json!({
        "version": 2,
        "keys": [
            {
                "id": "jwt-sign",
                "purpose": "ed25519-sign",
                "material": STANDARD.encode(signing_seed),
                "kid": expected_kid,
                "public_key": STANDARD.encode(verifying.to_bytes()),
                "metadata": {
                    "created_at": created_at
                        .format(&time::format_description::well_known::Rfc3339)
                        .expect("format timestamp"),
                },
            },
            {
                "id": "wrap",
                "purpose": "aes256-wrap",
                "material": STANDARD.encode(wrap_seed),
            }
        ]
    });
    let plaintext = serde_json::to_vec(&document).expect("local json");
    let encryption_key = [9u8; 32];
    let metadata = BackupMetadata::new(
        OffsetDateTime::from_unix_timestamp(10).expect("metadata timestamp"),
        vec!["jwt-sign".to_string(), "wrap".to_string()],
        2,
    );
    let backup = EncryptedBackup::seal(&plaintext, &encryption_key, metadata).expect("seal");
    let bytes = backup.to_bytes().expect("serialise backup");
    file.write_all(&bytes).expect("write backup");
    file.flush().expect("flush backup");
    let key_b64 = STANDARD.encode(encryption_key);

    let backend = LocalBackend::from_encrypted_bytes(&bytes, &encryption_key).expect("backend");
    let _ = backend.store_version();
    let _ = backend.key_kids("jwt-sign").expect("key ids");
    let _ = backend
        .rotation_policy("jwt-sign")
        .expect("rotation policy");
    let _ = backend.create_backup(&encryption_key).expect("backup");

    LocalStoreFixture {
        file,
        key_b64,
        expected_kid,
    }
}

#[test]
fn local_sign_roundtrip() {
    let store = write_local_store();
    store.install_env();
    let config = KmsConfig::local_only(store.path()).expect("config");
    let client = KmsClient::from_config(config).expect("client");
    let descriptor = KeyDescriptor::new(BackendLocator::new(BackendKind::Local, "jwt-sign"));
    assert_eq!(
        client.key_kid(&descriptor).expect("kid"),
        store.expected_kid
    );
    let message = b"aunsorm";
    let signature = client.sign_ed25519(&descriptor, message).expect("sign");
    assert_eq!(signature.len(), 64);
    let public = client.public_ed25519(&descriptor).expect("public");
    let verifying = VerifyingKey::from_bytes(&public.try_into().expect("len")).expect("verify");
    let sig_bytes: [u8; 64] = signature.as_slice().try_into().expect("sig");
    let sig = Signature::from_bytes(&sig_bytes);
    verifying.verify_strict(message, &sig).expect("valid");
}

#[test]
fn wrap_and_unwrap_roundtrip() {
    let store = write_local_store();
    store.install_env();
    let config = KmsConfig::local_only(store.path()).expect("config");
    let client = KmsClient::from_config(config).expect("client");
    let locator = BackendLocator::new(BackendKind::Local, "wrap");
    let plaintext = b"top-secret";
    let wrapped = client.wrap_key(&locator, plaintext, b"aad").expect("wrap");
    assert!(wrapped.len() > plaintext.len());
    let unwrapped = client
        .unwrap_key(&locator, &wrapped, b"aad")
        .expect("unwrap");
    assert_eq!(unwrapped, plaintext);
}

#[test]
fn fallback_respects_strict_mode() {
    let store = write_local_store();
    store.install_env();
    let base_config = KmsConfig::local_only(store.path()).expect("config");
    let descriptor = KeyDescriptor::new(BackendLocator::new(BackendKind::Gcp, "projects/demo"))
        .with_fallback(BackendLocator::new(BackendKind::Local, "jwt-sign"));
    let message = b"ratchet";

    // Varsayılan yapılandırmada fallback devre dışıdır.
    let default_client = KmsClient::from_config(base_config.clone()).expect("client");
    let err = default_client
        .sign_ed25519(&descriptor, message)
        .unwrap_err();
    assert!(matches!(err, crate::KmsError::BackendNotConfigured { .. }));

    // Fallback yalnızca açıkça etkinleştirildiğinde başarılı olur.
    let fallback_config = base_config.with_fallback(true);
    let fallback_client = KmsClient::from_config(fallback_config.clone()).expect("client");
    let signature = fallback_client
        .sign_ed25519(&descriptor, message)
        .expect("fallback sign");
    assert_eq!(signature.len(), 64);

    // strict kip fallback'ı reddeder
    let strict_client =
        KmsClient::from_config(fallback_config.clone().with_strict(true)).expect("strict");
    let err = strict_client
        .sign_ed25519(&descriptor, message)
        .unwrap_err();
    assert!(matches!(err, crate::KmsError::StrictFallback { .. }));

    // fallback kapatıldığında ilk hata döner
    let no_fallback_client =
        KmsClient::from_config(fallback_config.with_fallback(false)).expect("nofallback");
    let err = no_fallback_client
        .sign_ed25519(&descriptor, message)
        .unwrap_err();
    assert!(matches!(err, crate::KmsError::BackendNotConfigured { .. }));
}

#[test]
fn fallback_when_primary_key_missing() {
    let store = write_local_store();
    store.install_env();
    let config = KmsConfig::local_only(store.path())
        .expect("config")
        .with_fallback(true);
    let client = KmsClient::from_config(config).expect("client");
    let descriptor = KeyDescriptor::new(BackendLocator::new(BackendKind::Local, "missing"))
        .with_fallback(BackendLocator::new(BackendKind::Local, "jwt-sign"));
    let signature = client
        .sign_ed25519(&descriptor, b"fallback")
        .expect("fallback sign");
    assert_eq!(signature.len(), 64);
}

#[cfg(feature = "kms-gcp")]
#[test]
fn gcp_remote_sign_and_public_with_retry() {
    use serde_json::json;

    let signing = SigningKey::from_bytes(&[5u8; 32]);
    let verifying = VerifyingKey::from(&signing);
    let verifying_bytes = verifying.to_bytes();
    let verifying_array: [u8; 32] = verifying_bytes
        .as_slice()
        .try_into()
        .expect("verifying len");
    let kid = compute_kid(&verifying_array);
    let server = Server::http(("127.0.0.1", 0)).expect("server");
    let base_url = format!("http://{}", server.server_addr());
    let get_attempts = Arc::new(AtomicUsize::new(0));
    let total = Arc::new(AtomicUsize::new(0));
    let get_attempts_thread = Arc::clone(&get_attempts);
    let total_thread = Arc::clone(&total);
    let verifying_vec = verifying_bytes.to_vec();
    let verifying_vec_thread = verifying_vec.clone();
    let kid_thread = kid.clone();
    let signing_thread = signing;
    let handle = thread::spawn(move || {
        for mut request in server.incoming_requests() {
            let url = request.url().to_string();
            let method = request.method().clone();
            if method == Method::Get
                && url
                    == "/v1/projects/demo/locations/global/keyRings/ring/cryptoKeys/key/cryptoKeyVersions/1"
            {
                let attempt = get_attempts_thread.fetch_add(1, Ordering::SeqCst);
                if attempt == 0 {
                    let response = Response::from_string("temporary error").with_status_code(500);
                    request.respond(response).expect("respond");
                } else {
                    let body = json!({
                        "public_key": STANDARD.encode(&verifying_vec_thread),
                        "kid": kid_thread.clone(),
                    });
                    let mut response = Response::from_string(body.to_string());
                    response
                        .add_header(Header::from_bytes("content-type", "application/json").unwrap());
                    request.respond(response).expect("respond");
                }
            } else if method == Method::Post
                && url
                    == "/v1/projects/demo/locations/global/keyRings/ring/cryptoKeys/key/cryptoKeyVersions/1:signEd25519"
            {
                let mut buf = String::new();
                let mut reader = request.as_reader();
                std::io::Read::read_to_string(&mut reader, &mut buf).expect("read body");
                let payload: serde_json::Value = serde_json::from_str(&buf).expect("json");
                let message_b64 = payload
                    .get("message")
                    .and_then(|value| value.as_str())
                    .expect("message field");
                let message = STANDARD.decode(message_b64.as_bytes()).expect("decode message");
                let signature = signing_thread.sign(&message);
                let body = json!({
                    "signature": STANDARD.encode(signature.to_bytes()),
                    "public_key": STANDARD.encode(&verifying_vec_thread),
                    "kid": kid_thread.clone(),
                });
                let mut response = Response::from_string(body.to_string());
                response
                    .add_header(Header::from_bytes("content-type", "application/json").unwrap());
                request.respond(response).expect("respond");
            } else {
                let response = Response::from_string("not found").with_status_code(404);
                request.respond(response).expect("respond");
            }
            let served_requests = total_thread.fetch_add(1, Ordering::SeqCst) + 1;
            if served_requests >= 3 {
                break;
            }
        }
    });

    let resource =
        "projects/demo/locations/global/keyRings/ring/cryptoKeys/key/cryptoKeyVersions/1";
    let gcp_config = GcpBackendConfig {
        base_url,
        access_token: None,
        max_retries: 2,
        retry_backoff_ms: 1,
        keys: vec![GcpKeyConfig {
            key_id: "gcp-key".into(),
            resource: Some(resource.into()),
            public_key: None,
            kid: None,
        }],
    };

    let mut config = empty_config();
    config.gcp = Some(gcp_config);
    let client = KmsClient::from_config(config).expect("client");
    let descriptor = KeyDescriptor::new(BackendLocator::new(BackendKind::Gcp, "gcp-key"));

    let public = client.public_ed25519(&descriptor).expect("public");
    assert_eq!(public, verifying_vec);

    let signature = client.sign_ed25519(&descriptor, b"payload").expect("sign");
    assert_eq!(signature.len(), 64);

    let kid_value = client.key_kid(&descriptor).expect("kid");
    assert_eq!(kid_value, kid);

    handle.join().expect("join");
}

#[cfg(feature = "kms-azure")]
#[test]
fn azure_local_fallback_uses_private_key() {
    let signing = SigningKey::from_bytes(&[9u8; 32]);
    let verifying = VerifyingKey::from(&signing);
    let private_b64 = STANDARD.encode([9u8; 32]);

    let azure_config = AzureBackendConfig {
        base_url: "https://example.com".into(),
        access_token: None,
        max_retries: 1,
        retry_backoff_ms: 1,
        keys: vec![AzureKeyConfig {
            key_id: "azure-local".into(),
            resource: Some("keys/local/1".into()),
            key_name: None,
            key_version: None,
            public_key: None,
            kid: None,
            local_private_key: Some(private_b64),
        }],
    };

    let mut config = empty_config();
    config.azure = Some(azure_config);
    let client = KmsClient::from_config(config).expect("client");
    let descriptor = KeyDescriptor::new(BackendLocator::new(BackendKind::Azure, "azure-local"));

    let signature = client.sign_ed25519(&descriptor, b"payload").expect("sign");
    assert_eq!(signature.len(), 64);

    let public = client.public_ed25519(&descriptor).expect("public");
    assert_eq!(public, verifying.to_bytes().to_vec());

    let kid_value = client.key_kid(&descriptor).expect("kid");
    let expected_kid = compute_kid(verifying.as_bytes());
    assert_eq!(kid_value, expected_kid);
}

#[cfg(feature = "kms-azure")]
#[test]
fn azure_local_key_must_match_the_configured_public_key() {
    let public_of =
        |seed: [u8; 32]| STANDARD.encode(VerifyingKey::from(&SigningKey::from_bytes(&seed)));
    for (public, accepted) in [([9u8; 32], true), ([10u8; 32], false)] {
        let mut config = empty_config();
        config.azure = Some(AzureBackendConfig {
            base_url: "https://example.com".into(),
            access_token: None,
            max_retries: 1,
            retry_backoff_ms: 1,
            keys: vec![AzureKeyConfig {
                key_id: "azure-local".into(),
                resource: Some("keys/local/1".into()),
                key_name: None,
                key_version: None,
                public_key: Some(public_of(public)),
                kid: None,
                local_private_key: Some(STANDARD.encode([9u8; 32])),
            }],
        });
        let outcome = KmsClient::from_config(config);
        assert_eq!(outcome.is_ok(), accepted);
    }
}

#[cfg(feature = "kms-azure")]
#[test]
fn azure_missing_public_strict_fails() {
    let private_b64 = STANDARD.encode([11u8; 32]);
    let azure_config = AzureBackendConfig {
        base_url: "https://example.com".into(),
        access_token: None,
        max_retries: 1,
        retry_backoff_ms: 1,
        keys: vec![AzureKeyConfig {
            key_id: "azure-strict".into(),
            resource: Some("keys/strict/1".into()),
            key_name: None,
            key_version: None,
            public_key: None,
            kid: None,
            local_private_key: Some(private_b64),
        }],
    };

    let mut config = empty_config();
    config.strict = true;
    config.azure = Some(azure_config);
    let err = KmsClient::from_config(config)
        .err()
        .expect("config should fail");
    assert!(matches!(err, crate::KmsError::Config(_)));
}

#[cfg(feature = "kms-azure")]
#[test]
fn azure_remote_sign_and_public() {
    use serde_json::json;

    let signing = SigningKey::from_bytes(&[13u8; 32]);
    let verifying = VerifyingKey::from(&signing);
    let verifying_bytes = verifying.to_bytes();
    let verifying_array: [u8; 32] = verifying_bytes
        .as_slice()
        .try_into()
        .expect("verifying len");
    let kid = compute_kid(&verifying_array);
    let server = Server::http(("127.0.0.1", 0)).expect("server");
    let base_url = format!("http://{}", server.server_addr());
    let total = Arc::new(AtomicUsize::new(0));
    let total_thread = Arc::clone(&total);
    let verifying_vec = verifying_bytes.to_vec();
    let verifying_vec_thread = verifying_vec.clone();
    let kid_thread = kid.clone();
    let signing_thread = signing;
    let handle = thread::spawn(move || {
        for mut request in server.incoming_requests() {
            let url = request.url().to_string();
            let method = request.method().clone();
            if method == Method::Get && url == "/keys/demo/123" {
                let body = json!({
                    "public_key": STANDARD.encode(&verifying_vec_thread),
                    "kid": kid_thread.clone(),
                });
                let mut response = Response::from_string(body.to_string());
                response
                    .add_header(Header::from_bytes("content-type", "application/json").unwrap());
                request.respond(response).expect("respond");
            } else if method == Method::Post && url == "/keys/demo/123/sign" {
                let mut buf = String::new();
                let mut reader = request.as_reader();
                std::io::Read::read_to_string(&mut reader, &mut buf).expect("read body");
                let payload: serde_json::Value = serde_json::from_str(&buf).expect("json");
                let message_b64 = payload
                    .get("message")
                    .and_then(|value| value.as_str())
                    .expect("message field");
                let message = STANDARD
                    .decode(message_b64.as_bytes())
                    .expect("decode message");
                let signature = signing_thread.sign(&message);
                let body = json!({
                    "signature": STANDARD.encode(signature.to_bytes()),
                    "public_key": STANDARD.encode(&verifying_vec_thread),
                    "kid": kid_thread.clone(),
                });
                let mut response = Response::from_string(body.to_string());
                response
                    .add_header(Header::from_bytes("content-type", "application/json").unwrap());
                request.respond(response).expect("respond");
            } else {
                let response = Response::from_string("not found").with_status_code(404);
                request.respond(response).expect("respond");
            }
            let served_requests = total_thread.fetch_add(1, Ordering::SeqCst) + 1;
            if served_requests >= 2 {
                break;
            }
        }
    });

    let azure_config = AzureBackendConfig {
        base_url,
        access_token: None,
        max_retries: 1,
        retry_backoff_ms: 1,
        keys: vec![AzureKeyConfig {
            key_id: "azure-remote".into(),
            resource: Some("keys/demo/123".into()),
            key_name: None,
            key_version: None,
            public_key: None,
            kid: None,
            local_private_key: None,
        }],
    };

    let mut config = empty_config();
    config.azure = Some(azure_config);
    let client = KmsClient::from_config(config).expect("client");
    let descriptor = KeyDescriptor::new(BackendLocator::new(BackendKind::Azure, "azure-remote"));

    let public = client.public_ed25519(&descriptor).expect("public");
    assert_eq!(public, verifying_vec);

    let signature = client.sign_ed25519(&descriptor, b"payload").expect("sign");
    assert_eq!(signature.len(), 64);

    let kid_value = client.key_kid(&descriptor).expect("kid");
    assert_eq!(kid_value, kid);

    handle.join().expect("join");
}

#[cfg(feature = "kms-azure")]
#[test]
fn azure_duplicate_identifier_rejected() {
    let secret = STANDARD.encode([0xAAu8; 32]);
    let azure_config = AzureBackendConfig {
        base_url: "https://example.com".into(),
        access_token: None,
        max_retries: 1,
        retry_backoff_ms: 1,
        keys: vec![
            AzureKeyConfig {
                key_id: "dup".into(),
                resource: Some("keys/dup/1".into()),
                key_name: None,
                key_version: None,
                public_key: None,
                kid: None,
                local_private_key: Some(secret.clone()),
            },
            AzureKeyConfig {
                key_id: " dup ".into(),
                resource: Some("keys/dup/2".into()),
                key_name: None,
                key_version: None,
                public_key: None,
                kid: None,
                local_private_key: Some(secret),
            },
        ],
    };

    let mut config = empty_config();
    config.azure = Some(azure_config);
    let Err(err) = KmsClient::from_config(config) else {
        panic!("config should fail");
    };
    match err {
        crate::KmsError::Config(message) => {
            assert!(message.contains("duplicate azure key identifier"));
        }
        other => panic!("unexpected error variant: {other:?}"),
    }
}

#[cfg(feature = "kms-gcp")]
#[test]
fn gcp_resource_validation_rejected() {
    let gcp_config = GcpBackendConfig {
        base_url: "https://gcp.example".into(),
        access_token: None,
        max_retries: 1,
        retry_backoff_ms: 1,
        keys: vec![GcpKeyConfig {
            key_id: "dup".into(),
            resource: Some("///".into()),
            public_key: None,
            kid: None,
        }],
    };

    let mut config = empty_config();
    config.gcp = Some(gcp_config);
    let Err(err) = KmsClient::from_config(config) else {
        panic!("config should fail");
    };
    match err {
        crate::KmsError::Config(message) => {
            assert!(message.contains("cannot be empty") || message.contains("resource"));
        }
        other => panic!("unexpected error variant: {other:?}"),
    }
}

#[cfg(any(feature = "kms-gcp", feature = "kms-azure"))]
type MockResponse = Response<std::io::Cursor<Vec<u8>>>;

/// Loopback mock that answers every request through `respond` until `finish`.
#[cfg(any(feature = "kms-gcp", feature = "kms-azure"))]
struct MockEndpoint {
    server: Arc<Server>,
    worker: thread::JoinHandle<()>,
}

#[cfg(any(feature = "kms-gcp", feature = "kms-azure"))]
impl MockEndpoint {
    fn start<F>(respond: F) -> Self
    where
        F: Fn(&Method, &str, &str) -> MockResponse + Send + 'static,
    {
        let server = Arc::new(Server::http(("127.0.0.1", 0)).expect("server"));
        let listener = Arc::clone(&server);
        let worker = thread::spawn(move || {
            for mut request in listener.incoming_requests() {
                let mut body = String::new();
                let mut reader = request.as_reader();
                std::io::Read::read_to_string(&mut reader, &mut body).expect("read body");
                let response = respond(request.method(), request.url(), &body);
                request.respond(response).expect("respond");
            }
        });
        Self { server, worker }
    }

    fn base_url(&self) -> String {
        format!("http://{}", self.server.server_addr())
    }

    fn finish(self) {
        self.server.unblock();
        self.worker.join().expect("mock endpoint thread");
    }
}

#[cfg(any(feature = "kms-gcp", feature = "kms-azure"))]
fn json_response(body: &serde_json::Value) -> MockResponse {
    Response::from_string(body.to_string())
        .with_header(Header::from_bytes("content-type", "application/json").unwrap())
}

/// Describes `trusted` on GET. On POST it signs the posted message and
/// misbehaves when the message names one of the attacks.
#[cfg(any(feature = "kms-gcp", feature = "kms-azure"))]
fn substituting_endpoint(trusted: &SigningKey, rogue: &SigningKey) -> MockEndpoint {
    let trusted = trusted.clone();
    let rogue = rogue.clone();
    MockEndpoint::start(move |method, _url, body| {
        let public = |key: &SigningKey| STANDARD.encode(key.verifying_key().as_bytes());
        if *method == Method::Get {
            return json_response(&serde_json::json!({ "public_key": public(&trusted) }));
        }
        let payload: serde_json::Value = serde_json::from_str(body).expect("json body");
        let message = STANDARD
            .decode(payload["message"].as_str().expect("message field"))
            .expect("message base64");
        let sign = |key: &SigningKey| STANDARD.encode(key.sign(&message).to_bytes());
        let answer = match message.as_slice() {
            b"substituted key" => serde_json::json!({
                "signature": sign(&rogue),
                "public_key": public(&rogue),
            }),
            b"forged signature" => serde_json::json!({ "signature": sign(&rogue) }),
            b"renamed kid" => serde_json::json!({
                "signature": sign(&trusted),
                "kid": "rogue-kid",
            }),
            _ => serde_json::json!({
                "signature": sign(&trusted),
                "public_key": public(&trusted),
            }),
        };
        json_response(&answer)
    })
}

/// A key and kid that are pinned or were learned on first use stay in force.
#[cfg(any(feature = "kms-gcp", feature = "kms-azure"))]
fn assert_remote_identity_is_stable(
    client: &KmsClient,
    descriptor: &KeyDescriptor,
    trusted: &VerifyingKey,
    kid: &str,
) {
    let assert_identity = |context: &str| {
        assert_eq!(
            client.public_ed25519(descriptor).expect("public"),
            trusted.to_bytes(),
            "{context}"
        );
        assert_eq!(client.key_kid(descriptor).expect("kid"), kid, "{context}");
    };
    assert_identity("first use");
    for attack in ["substituted key", "forged signature", "renamed kid"] {
        assert!(
            matches!(
                client.sign_ed25519(descriptor, attack.as_bytes()),
                Err(crate::KmsError::Crypto(_))
            ),
            "{attack}"
        );
        assert_identity(attack);
    }
    let signature = client
        .sign_ed25519(descriptor, b"honest")
        .expect("honest signature");
    let signature = Signature::from_slice(&signature).expect("signature bytes");
    trusted
        .verify_strict(b"honest", &signature)
        .expect("honest signature verifies");
}

/// `(base_url, strict, accepted)` cases shared by the remote backends.
#[cfg(any(feature = "kms-gcp", feature = "kms-azure"))]
const ENDPOINT_CASES: [(&str, bool, bool); 12] = [
    ("https://kms.example", false, true),
    ("https://kms.example", true, true),
    ("http://localhost:8080", false, true),
    ("http://127.0.0.1:8080", false, true),
    ("http://127.8.9.10", false, true),
    ("http://[::1]:8080", false, true),
    ("http://127.0.0.1:8080", true, false),
    ("http://localhost:8080", true, false),
    ("http://kms.example", false, false),
    ("http://localhost.example", false, false),
    ("http://10.0.0.1", false, false),
    ("ftp://kms.example", false, false),
];

#[cfg(any(feature = "kms-gcp", feature = "kms-azure"))]
fn assert_endpoint_policy(build: impl Fn(&str, bool) -> KmsConfig) {
    for (base_url, strict, accepted) in ENDPOINT_CASES {
        match KmsClient::from_config(build(base_url, strict)) {
            Ok(_) => assert!(accepted, "{base_url} (strict: {strict}) must be rejected"),
            Err(crate::KmsError::Config(message)) => {
                assert!(!accepted, "{base_url} (strict: {strict}): {message}");
                assert!(message.contains("must use https"), "{message}");
            }
            Err(other) => panic!("unexpected error for {base_url}: {other}"),
        }
    }
}

/// Redirects every request to a path that would serve a usable key.
#[cfg(any(feature = "kms-gcp", feature = "kms-azure"))]
fn redirecting_endpoint(followed: &Arc<AtomicUsize>) -> MockEndpoint {
    let followed = Arc::clone(followed);
    MockEndpoint::start(move |_method, url, _body| {
        if url == "/redirected" {
            followed.fetch_add(1, Ordering::SeqCst);
            let public = SigningKey::from_bytes(&[44u8; 32]).verifying_key();
            return json_response(&serde_json::json!({
                "public_key": STANDARD.encode(public.as_bytes()),
            }));
        }
        Response::from_string("moved")
            .with_status_code(307)
            .with_header(Header::from_bytes("location", "/redirected").unwrap())
    })
}

#[cfg(feature = "kms-azure")]
fn azure_remote_config(
    base_url: String,
    public_key: Option<String>,
    kid: Option<String>,
) -> KmsConfig {
    let mut config = empty_config();
    config.azure = Some(AzureBackendConfig {
        base_url,
        access_token: None,
        max_retries: 0,
        retry_backoff_ms: 1,
        keys: vec![AzureKeyConfig {
            key_id: "azure-remote".into(),
            resource: Some("keys/demo/123".into()),
            key_name: None,
            key_version: None,
            public_key,
            kid,
            local_private_key: None,
        }],
    });
    config
}

#[cfg(feature = "kms-azure")]
#[test]
fn azure_known_key_and_kid_cannot_be_replaced_by_responses() {
    let trusted = SigningKey::from_bytes(&[41u8; 32]);
    let rogue = SigningKey::from_bytes(&[42u8; 32]);
    let endpoint = substituting_endpoint(&trusted, &rogue);
    let verifying = trusted.verifying_key();
    let descriptor = KeyDescriptor::new(BackendLocator::new(BackendKind::Azure, "azure-remote"));
    for pinned in [true, false] {
        for kid in [None, Some("ops-kid")] {
            let config = azure_remote_config(
                endpoint.base_url(),
                pinned.then(|| STANDARD.encode(verifying.as_bytes())),
                kid.map(str::to_owned),
            );
            let client = KmsClient::from_config(config).expect("client");
            let expected_kid = kid.map_or_else(|| compute_kid(verifying.as_bytes()), str::to_owned);
            assert_remote_identity_is_stable(&client, &descriptor, &verifying, &expected_kid);
        }
    }
    endpoint.finish();
}

#[cfg(feature = "kms-azure")]
#[test]
fn azure_endpoint_must_be_https_or_loopback_outside_strict_mode() {
    let verifying = SigningKey::from_bytes(&[43u8; 32]).verifying_key();
    let pin = STANDARD.encode(verifying.as_bytes());
    assert_endpoint_policy(|base_url, strict| {
        azure_remote_config(base_url.to_owned(), Some(pin.clone()), None).with_strict(strict)
    });
}

#[cfg(feature = "kms-azure")]
#[test]
fn azure_does_not_follow_redirects() {
    let followed = Arc::new(AtomicUsize::new(0));
    let endpoint = redirecting_endpoint(&followed);
    let config = azure_remote_config(endpoint.base_url(), None, None);
    let client = KmsClient::from_config(config).expect("client");
    let descriptor = KeyDescriptor::new(BackendLocator::new(BackendKind::Azure, "azure-remote"));
    assert!(matches!(
        client.public_ed25519(&descriptor),
        Err(crate::KmsError::BackendUnavailable { .. })
    ));
    assert!(client.sign_ed25519(&descriptor, b"payload").is_err());
    endpoint.finish();
    assert_eq!(followed.load(Ordering::SeqCst), 0);
}

#[cfg(feature = "kms-gcp")]
fn gcp_remote_config(
    base_url: String,
    public_key: Option<String>,
    kid: Option<String>,
) -> KmsConfig {
    let mut config = empty_config();
    config.gcp = Some(GcpBackendConfig {
        base_url,
        access_token: None,
        max_retries: 0,
        retry_backoff_ms: 1,
        keys: vec![GcpKeyConfig {
            key_id: "gcp-key".into(),
            resource: Some("projects/demo/cryptoKeys/key/cryptoKeyVersions/1".into()),
            public_key,
            kid,
        }],
    });
    config
}

#[cfg(feature = "kms-gcp")]
#[test]
fn gcp_known_key_and_kid_cannot_be_replaced_by_responses() {
    let trusted = SigningKey::from_bytes(&[51u8; 32]);
    let rogue = SigningKey::from_bytes(&[52u8; 32]);
    let endpoint = substituting_endpoint(&trusted, &rogue);
    let verifying = trusted.verifying_key();
    let descriptor = KeyDescriptor::new(BackendLocator::new(BackendKind::Gcp, "gcp-key"));
    for pinned in [true, false] {
        for kid in [None, Some("ops-kid")] {
            let config = gcp_remote_config(
                endpoint.base_url(),
                pinned.then(|| STANDARD.encode(verifying.as_bytes())),
                kid.map(str::to_owned),
            );
            let client = KmsClient::from_config(config).expect("client");
            let expected_kid = kid.map_or_else(|| compute_kid(verifying.as_bytes()), str::to_owned);
            assert_remote_identity_is_stable(&client, &descriptor, &verifying, &expected_kid);
        }
    }
    endpoint.finish();
}

#[cfg(feature = "kms-gcp")]
#[test]
fn gcp_endpoint_must_be_https_or_loopback_outside_strict_mode() {
    let verifying = SigningKey::from_bytes(&[53u8; 32]).verifying_key();
    let pin = STANDARD.encode(verifying.as_bytes());
    assert_endpoint_policy(|base_url, strict| {
        gcp_remote_config(base_url.to_owned(), Some(pin.clone()), None).with_strict(strict)
    });
}

#[cfg(feature = "kms-gcp")]
#[test]
fn gcp_does_not_follow_redirects() {
    let followed = Arc::new(AtomicUsize::new(0));
    let endpoint = redirecting_endpoint(&followed);
    let config = gcp_remote_config(endpoint.base_url(), None, None);
    let client = KmsClient::from_config(config).expect("client");
    let descriptor = KeyDescriptor::new(BackendLocator::new(BackendKind::Gcp, "gcp-key"));
    assert!(matches!(
        client.public_ed25519(&descriptor),
        Err(crate::KmsError::BackendUnavailable { .. })
    ));
    assert!(client.sign_ed25519(&descriptor, b"payload").is_err());
    endpoint.finish();
    assert_eq!(followed.load(Ordering::SeqCst), 0);
}

#[cfg(feature = "kms-gcp")]
#[test]
fn gcp_strict_mode_requires_a_public_key_pin() {
    let verifying = SigningKey::from_bytes(&[54u8; 32]).verifying_key();
    let unpinned = gcp_remote_config("https://gcp.example".into(), None, Some("ops-kid".into()));
    match KmsClient::from_config(unpinned.with_strict(true)) {
        Err(crate::KmsError::Config(message)) => {
            assert!(message.contains("requires public_key"), "{message}");
        }
        Err(other) => panic!("unexpected error: {other}"),
        Ok(_) => panic!("strict mode must require a public key pin"),
    }

    // A pinned key is served from configuration without contacting the endpoint.
    let pinned = gcp_remote_config(
        "https://gcp.example".into(),
        Some(STANDARD.encode(verifying.as_bytes())),
        None,
    );
    let client = KmsClient::from_config(pinned.with_strict(true)).expect("pinned strict client");
    let descriptor = KeyDescriptor::new(BackendLocator::new(BackendKind::Gcp, "gcp-key"));
    assert_eq!(
        client.public_ed25519(&descriptor).expect("pinned public"),
        verifying.to_bytes()
    );
    assert_eq!(
        client.key_kid(&descriptor).expect("pinned kid"),
        compute_kid(verifying.as_bytes())
    );
}

#[cfg(feature = "kms-pkcs11")]
static PKCS11_WRAP_ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

#[cfg(feature = "kms-pkcs11")]
struct Pkcs11WrapEnv {
    _lock: std::sync::MutexGuard<'static, ()>,
    previous: Option<std::ffi::OsString>,
}

#[cfg(feature = "kms-pkcs11")]
impl Pkcs11WrapEnv {
    fn install(value: &str) -> Self {
        let lock = PKCS11_WRAP_ENV_LOCK
            .lock()
            .expect("PKCS11 environment lock");
        let previous = std::env::var_os("AUNSORM_KMS_PKCS11_WRAP_KEY");
        std::env::set_var("AUNSORM_KMS_PKCS11_WRAP_KEY", value);
        Self {
            _lock: lock,
            previous,
        }
    }
}

#[cfg(feature = "kms-pkcs11")]
impl Drop for Pkcs11WrapEnv {
    fn drop(&mut self) {
        if let Some(previous) = self.previous.take() {
            std::env::set_var("AUNSORM_KMS_PKCS11_WRAP_KEY", previous);
        } else {
            std::env::remove_var("AUNSORM_KMS_PKCS11_WRAP_KEY");
        }
    }
}

#[cfg(feature = "kms-pkcs11")]
fn wrapped_pkcs11_seed(key: &[u8; 32], seed: &[u8], key_id: &str) -> String {
    use aead::{Aead, Payload};
    use aes_gcm::{Aes256Gcm, KeyInit, Nonce};
    use rand_core::RngCore;

    let mut rng = crate::AunsormNativeRng::new();
    let mut nonce_bytes = [0u8; 12];
    rng.fill_bytes(&mut nonce_bytes);
    let nonce = Nonce::from(nonce_bytes);
    let cipher = Aes256Gcm::new_from_slice(key).expect("AES key");
    let ciphertext = cipher
        .encrypt(
            &nonce,
            Payload {
                msg: seed,
                aad: key_id.as_bytes(),
            },
        )
        .expect("actual seed encryption");
    let mut envelope = nonce_bytes.to_vec();
    envelope.extend_from_slice(&ciphertext);
    STANDARD.encode(envelope)
}

#[cfg(feature = "kms-pkcs11")]
fn software_pkcs11_config(key_id: &str, wrapped_seed: String) -> KmsConfig {
    let mut config = empty_config();
    config.pkcs11 = Some(Pkcs11BackendConfig {
        module: None,
        slot: None,
        token_label: None,
        user_pin_env: None,
        keys: vec![Pkcs11KeyConfig {
            key_id: key_id.into(),
            label: None,
            wrapped_seed: Some(wrapped_seed),
            public_key: None,
            kid: None,
            rotation: None,
            approvals: None,
        }],
    });
    config
}

#[cfg(feature = "kms-pkcs11")]
#[test]
fn pkcs11_wrapped_software_seed_sign_and_public_roundtrip() {
    let wrap_key = [7u8; 32];
    let _env = Pkcs11WrapEnv::install(&STANDARD.encode(wrap_key));
    let signing_seed = [21u8; 32];
    let signing = SigningKey::from_bytes(&signing_seed);
    let verifying = VerifyingKey::from(&signing);
    let wrapped = wrapped_pkcs11_seed(&wrap_key, &signing_seed, "pkcs-key");
    assert_eq!(STANDARD.decode(&wrapped).expect("envelope").len(), 60);
    for strict in [false, true] {
        let mut config = software_pkcs11_config("pkcs-key", wrapped.clone());
        config.strict = strict;
        let client = KmsClient::from_config(config).expect("real wrapped software client");
        let descriptor = KeyDescriptor::new(BackendLocator::new(BackendKind::Pkcs11, "pkcs-key"));
        let signature = client.sign_ed25519(&descriptor, b"payload").expect("sign");
        let signature = Signature::from_slice(&signature).expect("signature bytes");
        verifying
            .verify_strict(b"payload", &signature)
            .expect("actual signature verification");
        assert!(verifying
            .verify_strict(b"different payload", &signature)
            .is_err());
        assert_eq!(
            client.public_ed25519(&descriptor).expect("public"),
            verifying.to_bytes()
        );
        assert_eq!(
            client.key_kid(&descriptor).expect("kid"),
            compute_kid(verifying.as_bytes())
        );
    }
}

#[cfg(feature = "kms-pkcs11")]
#[test]
fn pkcs11_wrapped_seed_rejects_nonce_ciphertext_tag_and_identity_changes() {
    let wrap_key = [7u8; 32];
    let _env = Pkcs11WrapEnv::install(&STANDARD.encode(wrap_key));
    let wrapped = wrapped_pkcs11_seed(&wrap_key, &[21u8; 32], "pkcs-key");
    for index in [0, 11, 12, 43, 44, 59] {
        let mut bytes = STANDARD.decode(&wrapped).expect("envelope");
        bytes[index] ^= 1;
        let config = software_pkcs11_config("pkcs-key", STANDARD.encode(bytes));
        let error = KmsClient::from_config(config)
            .err()
            .expect("tamper must fail");
        assert!(
            matches!(error, crate::KmsError::Config(message) if message.contains("failed to unwrap seed"))
        );
    }
    let config = software_pkcs11_config("other-key", wrapped.clone());
    assert!(KmsClient::from_config(config).is_err());
    std::env::set_var("AUNSORM_KMS_PKCS11_WRAP_KEY", STANDARD.encode([8u8; 32]));
    assert!(KmsClient::from_config(software_pkcs11_config("pkcs-key", wrapped)).is_err());
}

#[cfg(feature = "kms-pkcs11")]
#[test]
fn pkcs11_rejects_raw_truncated_oversized_and_wrong_length_seed_envelopes() {
    let key = [7u8; 32];
    let _env = Pkcs11WrapEnv::install(&STANDARD.encode(key));
    let wrapped = wrapped_pkcs11_seed(&key, &[21u8; 32], "pkcs-key");
    for material in [
        STANDARD.encode([31u8; 32]),
        wrapped[..79].into(),
        "A".repeat(1_000_000),
        wrapped_pkcs11_seed(&key, &[21u8; 31], "pkcs-key"),
        wrapped_pkcs11_seed(&key, &[21u8; 33], "pkcs-key"),
    ] {
        let mut config = software_pkcs11_config("pkcs-key", material);
        config.strict = true;
        let error = KmsClient::from_config(config)
            .err()
            .expect("invalid envelope must fail");
        assert!(matches!(error, crate::KmsError::Config(message) if message.contains("60-byte")));
    }
}

#[cfg(feature = "kms-pkcs11")]
#[test]
fn pkcs11_wrap_environment_bounds_and_encoding_reject_before_decryption() {
    let key = [7u8; 32];
    let _env = Pkcs11WrapEnv::install(&STANDARD.encode(key));
    let wrapped = wrapped_pkcs11_seed(&key, &[21u8; 32], "pkcs-key");
    for value in [
        String::new(),
        "A".repeat(1_000_000),
        "!".repeat(44),
        STANDARD.encode([7u8; 31]),
    ] {
        std::env::set_var("AUNSORM_KMS_PKCS11_WRAP_KEY", value);
        assert!(
            KmsClient::from_config(software_pkcs11_config("pkcs-key", wrapped.clone())).is_err()
        );
    }
    std::env::remove_var("AUNSORM_KMS_PKCS11_WRAP_KEY");
    assert!(KmsClient::from_config(software_pkcs11_config("pkcs-key", wrapped)).is_err());
}

#[test]
fn signing_keys_enable_zeroize_on_drop_without_feature_unification() {
    fn requires_zeroize_on_drop<T: zeroize::ZeroizeOnDrop>() {}
    requires_zeroize_on_drop::<SigningKey>();
}

#[cfg(feature = "kms-pkcs11")]
#[test]
fn pkcs11_wrapped_public_metadata_matches_actual_software_key_in_both_modes() {
    let key = [7u8; 32];
    let _env = Pkcs11WrapEnv::install(&STANDARD.encode(key));
    let signing = SigningKey::from_bytes(&[21u8; 32]);
    let public = signing.verifying_key();
    let wrapped = wrapped_pkcs11_seed(&key, &[21u8; 32], "pkcs-key");
    for strict in [false, true] {
        let mut config = software_pkcs11_config("pkcs-key", wrapped.clone());
        config.strict = strict;
        config.pkcs11.as_mut().expect("configured").keys[0].public_key =
            Some(STANDARD.encode(public.as_bytes()));
        let client = KmsClient::from_config(config).expect("matching public metadata");
        let descriptor = KeyDescriptor::new(BackendLocator::new(BackendKind::Pkcs11, "pkcs-key"));
        let bytes = client
            .sign_ed25519(&descriptor, b"public metadata binding")
            .expect("signature");
        let signature = Signature::from_slice(&bytes).expect("signature bytes");
        public
            .verify_strict(b"public metadata binding", &signature)
            .expect("actual verification");
    }
}

#[cfg(feature = "kms-pkcs11")]
#[test]
fn pkcs11_wrapped_public_metadata_mismatch_and_malformed_values_fail_closed() {
    let key = [7u8; 32];
    let _env = Pkcs11WrapEnv::install(&STANDARD.encode(key));
    let wrapped = wrapped_pkcs11_seed(&key, &[21u8; 32], "pkcs-key");
    let other = SigningKey::from_bytes(&[22u8; 32]).verifying_key();
    for strict in [false, true] {
        for (value, expected_error) in [
            (
                STANDARD.encode(other.as_bytes()),
                "does not match wrapped seed",
            ),
            ("!".repeat(44), "failed to decode pkcs11 public key"),
            ("A".repeat(1_000_000), "must encode 32 bytes"),
            (STANDARD.encode([0u8; 31]), "must be 32 bytes"),
            (STANDARD.encode([0u8; 33]), "must be 32 bytes"),
            (STANDARD.encode([0u8; 32]), "weak Ed25519 public key"),
        ] {
            let mut config = software_pkcs11_config("pkcs-key", wrapped.clone());
            config.strict = strict;
            config.pkcs11.as_mut().expect("configured").keys[0].public_key = Some(value);
            let error = KmsClient::from_config(config)
                .err()
                .expect("invalid public metadata must fail");
            assert!(
                matches!(error, crate::KmsError::Config(message) if message.contains(expected_error))
            );
        }
    }
}

#[cfg(feature = "kms-mlkem-seed")]
fn local_seed_store_fixture(
    purpose: &str,
    wrapping_id: [u8; 16],
    wrapping_key: &[u8],
    fallback: bool,
) -> (NamedTempFile, KmsClient) {
    use zeroize::Zeroizing;

    let id = hex::encode(wrapping_id);
    let mut file = NamedTempFile::new().unwrap();
    let doc = serde_json::json!({
        "version": 2,
        "keys": [{
            "id": id,
            "purpose": purpose,
            "material": STANDARD.encode(wrapping_key),
        }]
    });
    let plaintext = Zeroizing::new(serde_json::to_vec(&doc).unwrap());
    let metadata = BackupMetadata::new(OffsetDateTime::UNIX_EPOCH, vec![id], 2);
    let backup = EncryptedBackup::seal(&plaintext, &[9; 32], metadata).unwrap();
    file.write_all(&backup.to_bytes().unwrap()).unwrap();
    file.flush().unwrap();
    let config = KmsConfig::local_only_with_key(file.path(), &[9; 32])
        .unwrap()
        .with_fallback(fallback);
    let client = KmsClient::from_config(config).unwrap();
    (file, client)
}

#[cfg(feature = "kms-mlkem-packet")]
fn exercise_protected_packet(
    client: &KmsClient,
    record: &[u8; 92],
    expected: &crate::MlKemSeedContext,
    recipient: &aunsorm_pqc::kem::KemPublicKey,
) {
    use aunsorm_core::{calibration::calib_from_text, salts::Salts, KdfPreset, KdfProfile};
    use aunsorm_packet::{
        encrypt_pqc_one_shot_rustcrypto, AeadAlgorithm, DecryptParams, EncryptParams,
    };

    let (calibration, _) = calib_from_text(b"fixture-org-salt", "protected packet").unwrap();
    let salts = Salts::new(vec![1; 16], vec![2; 16], vec![3; 16]).unwrap();
    let profile = KdfProfile::preset(KdfPreset::Low);
    let payload = b"synthetic protected packet";
    let params = EncryptParams {
        password: "test fixture password",
        password_salt: b"fixture-password",
        calibration: &calibration,
        salts: &salts,
        plaintext: payload,
        aad: b"trusted application context",
        profile,
        algorithm: AeadAlgorithm::AesGcm,
        strict: true,
        kem: None,
    };
    let encoded = encrypt_pqc_one_shot_rustcrypto(&params, recipient)
        .unwrap()
        .to_base64()
        .unwrap();
    let open = DecryptParams {
        password: params.password,
        password_salt: params.password_salt,
        calibration: &calibration,
        salts: &salts,
        profile,
        aad: params.aad,
        strict: true,
        packet: &encoded,
    };
    let decrypted = client
        .decrypt_mlkem_seed_packet(record, expected, recipient.as_bytes(), &open)
        .unwrap();
    assert_eq!(decrypted.plaintext, payload);
    let oversized = "A".repeat(8 * 1024 * 1024 + 1);
    let oversized_packet = DecryptParams {
        packet: &oversized,
        ..open
    };
    assert!(matches!(
        client.decrypt_mlkem_seed_packet(&[0; 92], expected, recipient.as_bytes(), &oversized_packet),
        Err(crate::KmsError::Crypto(message)) if message == "encoded ML-KEM packet is too large"
    ));
    let other_context = DecryptParams {
        aad: b"other context",
        ..open
    };
    assert!(client
        .decrypt_mlkem_seed_packet(record, expected, recipient.as_bytes(), &other_context)
        .is_err());
}

#[cfg(feature = "kms-mlkem-seed")]
fn seal_seed_fixture(
    key: &crate::SeedKey,
    expected: &crate::MlKemSeedContext,
    public: &[u8],
    suite: u8,
    wrapping_key: &[u8],
    native: &mut crate::AunsormNativeRng,
) -> [u8; 92] {
    use aes_gcm::{aead::AeadInPlace, Aes256Gcm, KeyInit, Nonce};
    use rand_core::RngCore;

    // Independent synthetic writer follows the provider probe's v1 format.
    let mut aad = b"Aunsorm/ML-KEM/seed-record/v1/AES-256-GCM".to_vec();
    aad.push(suite);
    aad.extend_from_slice(&expected.tenant_id);
    aad.extend_from_slice(&expected.recipient_id);
    aad.extend_from_slice(&expected.wrapping_key_id);
    aad.extend_from_slice(&expected.generation.to_be_bytes());
    aad.extend_from_slice(public);
    let mut nonce = [0_u8; 12];
    native.try_fill_bytes(&mut nonce).unwrap();
    let cipher = Aes256Gcm::new_from_slice(wrapping_key).unwrap();
    let mut seed = key.export_seed();
    let tag = cipher
        .encrypt_in_place_detached(&Nonce::from(nonce), &aad, &mut seed[..])
        .unwrap();
    let mut record = [0_u8; 92];
    record[..12].copy_from_slice(&nonce);
    record[12..76].copy_from_slice(&seed[..]);
    record[76..].copy_from_slice(&tag);
    record
}

#[cfg(feature = "kms-mlkem-seed")]
#[test]
fn protected_mlkem_seed_local_backend() {
    use aunsorm_pqc::experimental_mlkem::NativeRngBridge;
    use aunsorm_pqc::kem::{self, KemAlgorithm, KemPublicKey};
    use rand_core::RngCore;
    use zeroize::Zeroizing;

    use crate::{MlKemSeedContext, SeedAlgorithm, SeedKey};

    let mut rng = NativeRngBridge::try_new().unwrap();
    let mut native = crate::AunsormNativeRng::try_new().unwrap();
    let mut wrapping_key = Zeroizing::new([0_u8; 32]);
    native.try_fill_bytes(&mut wrapping_key[..]).unwrap();
    let (_file, client) =
        local_seed_store_fixture("mlkem-seed-wrap", [3; 16], &wrapping_key[..], true);
    let locator = BackendLocator::new(BackendKind::Local, hex::encode([3_u8; 16]));
    assert!(matches!(
        client.wrap_key(&locator, b"generic payload", b"aad"),
        Err(crate::KmsError::Unsupported { .. })
    ));
    assert!(matches!(
        client.unwrap_key(&locator, &[0; 92], b"aad"),
        Err(crate::KmsError::Unsupported { .. })
    ));

    // A valid seed envelope must not be accepted by a generic-purpose key,
    // even if the identifier and AES material are exactly the same.
    let (_generic_file, generic_client) =
        local_seed_store_fixture("aes256-wrap", [3; 16], &wrapping_key[..], false);

    for (algorithm, kem_algorithm, suite) in [
        (SeedAlgorithm::MlKem768, KemAlgorithm::MlKem768, 1_u8),
        (SeedAlgorithm::MlKem1024, KemAlgorithm::MlKem1024, 2_u8),
    ] {
        let key = SeedKey::generate(algorithm, &mut rng).unwrap();
        let public = key.public_key();
        let expected = MlKemSeedContext {
            tenant_id: [1; 16],
            recipient_id: [2; 16],
            wrapping_key_id: [3; 16],
            generation: 1,
            algorithm,
        };
        let record = seal_seed_fixture(
            &key,
            &expected,
            &public,
            suite,
            &wrapping_key[..],
            &mut native,
        );
        let restored = client.open_mlkem_seed(&record, &expected, &public).unwrap();
        assert!(generic_client
            .open_mlkem_seed(&record, &expected, &public)
            .is_err());
        assert!(matches!(
            client.unwrap_key(&locator, &record, b"generic aad"),
            Err(crate::KmsError::Unsupported { .. })
        ));
        let recipient = KemPublicKey::from_bytes_rustcrypto(kem_algorithm, &public).unwrap();
        let capsule = kem::encapsulate_rustcrypto(kem_algorithm, &recipient, &mut rng).unwrap();
        let shared = restored.decapsulate(capsule.ciphertext()).unwrap();
        assert!(&shared[..] == capsule.shared_secret());
        #[cfg(feature = "kms-mlkem-packet")]
        exercise_protected_packet(&client, &record, &expected, &recipient);
        for index in 0..record.len() {
            let mut altered = record;
            altered[index] ^= 1;
            assert!(client
                .open_mlkem_seed(&altered, &expected, &public)
                .is_err());
        }
        for altered in [
            MlKemSeedContext {
                tenant_id: [4; 16],
                ..expected
            },
            MlKemSeedContext {
                recipient_id: [4; 16],
                ..expected
            },
            MlKemSeedContext {
                wrapping_key_id: [4; 16],
                ..expected
            },
            MlKemSeedContext {
                generation: 2,
                ..expected
            },
            MlKemSeedContext {
                generation: 0,
                ..expected
            },
        ] {
            assert!(client.open_mlkem_seed(&record, &altered, &public).is_err());
        }
        let mut wrong = public;
        wrong[0] ^= 1;
        assert!(client.open_mlkem_seed(&record, &expected, &wrong).is_err());
    }
}

#[test]
fn dedicated_seed_purpose_survives_local_store_roundtrip() {
    let id = "abcdef0123456789abcdef0123456789";
    let document = serde_json::json!({
        "version": 2,
        "keys": [
            {"id": id, "purpose": "mlkem-seed-wrap", "material": STANDARD.encode([5_u8; 32])},
            {"id": "generic", "purpose": "aes256-wrap", "material": STANDARD.encode([6_u8; 32])}
        ]
    });
    let key = [9_u8; 32];
    let metadata = BackupMetadata::new(
        OffsetDateTime::UNIX_EPOCH,
        vec![id.to_owned(), "generic".to_owned()],
        2,
    );
    let backup =
        EncryptedBackup::seal(&serde_json::to_vec(&document).unwrap(), &key, metadata).unwrap();
    let backend = LocalBackend::from_encrypted_bytes(&backup.to_bytes().unwrap(), &key).unwrap();
    let exported = backend.export_encrypted(&key).unwrap();
    let restored = LocalBackend::from_encrypted_bytes(&exported, &key).unwrap();
    for store in [&backend, &restored] {
        assert!(matches!(
            store.wrap_key(id, b"payload", b"aad"),
            Err(crate::KmsError::Unsupported { .. })
        ));
        assert!(matches!(
            store.unwrap_key(id, &[0; 92], b"aad"),
            Err(crate::KmsError::Unsupported { .. })
        ));
        let wrapped = store.wrap_key("generic", b"payload", b"aad").unwrap();
        assert_eq!(
            store.unwrap_key("generic", &wrapped, b"aad").unwrap(),
            b"payload"
        );
    }

    for bad_id in [
        "ABCDEF0123456789abcdef0123456789",
        "short",
        "zbcdef0123456789abcdef0123456789",
    ] {
        let mut invalid = document.clone();
        invalid["keys"][0]["id"] = serde_json::json!(bad_id);
        let metadata = BackupMetadata::new(
            OffsetDateTime::UNIX_EPOCH,
            vec![bad_id.to_owned(), "generic".to_owned()],
            2,
        );
        let backup =
            EncryptedBackup::seal(&serde_json::to_vec(&invalid).unwrap(), &key, metadata).unwrap();
        assert!(matches!(
            LocalBackend::from_encrypted_bytes(&backup.to_bytes().unwrap(), &key),
            Err(crate::KmsError::Config(_))
        ));
    }
}

#[test]
fn local_store_rejects_public_key_not_derived_from_seed() {
    let load = |entry: serde_json::Value| {
        let metadata = BackupMetadata::new(OffsetDateTime::UNIX_EPOCH, vec!["signing".into()], 2);
        let doc = serde_json::json!({"version": 2, "keys": [entry]});
        let key = [9_u8; 32];
        let backup =
            EncryptedBackup::seal(&serde_json::to_vec(&doc).unwrap(), &key, metadata).unwrap();
        LocalBackend::from_encrypted_bytes(&backup.to_bytes().unwrap(), &key)
    };
    let own = SigningKey::from_bytes(&[7; 32]).verifying_key();
    let foreign = SigningKey::from_bytes(&[8; 32]).verifying_key();
    let entry = |public: &VerifyingKey| {
        serde_json::json!({
            "id": "signing",
            "purpose": "ed25519-sign",
            "material": STANDARD.encode([7_u8; 32]),
            "public_key": STANDARD.encode(public.to_bytes()),
        })
    };
    assert!(load(entry(&own)).is_ok());
    assert!(matches!(
        load(entry(&foreign)),
        Err(crate::KmsError::Config(message))
            if message == "public key for signing does not match its signing seed"
    ));

    let historical = |public: &VerifyingKey| {
        let mut value = entry(&own);
        value["metadata"] = serde_json::json!({
            "previous_versions": [{
                "kid": "previous",
                "public_key": STANDARD.encode(public.to_bytes()),
                "seed": STANDARD.encode([8_u8; 32]),
            }]
        });
        value
    };
    assert!(load(historical(&foreign)).is_ok());
    assert!(matches!(
        load(historical(&own)),
        Err(crate::KmsError::Config(message))
            if message == "historical public key for signing does not match its signing seed"
    ));
}

#[test]
fn local_store_enforces_dedicated_seed_material_uniqueness() {
    let seed_id = "abcdef0123456789abcdef0123456789";
    let other_seed_id = "00112233445566778899aabbccddeeff";
    let entry = |id: &str, purpose: &str, secret: u8| {
        serde_json::json!({
            "id": id,
            "purpose": purpose,
            "material": STANDARD.encode([secret; 32]),
        })
    };
    let load = |keys: Vec<serde_json::Value>| {
        let key_ids = keys
            .iter()
            .map(|entry| entry["id"].as_str().unwrap().to_owned())
            .collect();
        let metadata = BackupMetadata::new(OffsetDateTime::UNIX_EPOCH, key_ids, 2);
        let doc = serde_json::json!({"version": 2, "keys": keys});
        let key = [9_u8; 32];
        let backup =
            EncryptedBackup::seal(&serde_json::to_vec(&doc).unwrap(), &key, metadata).unwrap();
        LocalBackend::from_encrypted_bytes(&backup.to_bytes().unwrap(), &key)
    };
    let dedicated = entry(seed_id, "mlkem-seed-wrap", 5);
    let mut signing_with_previous = entry("signing", "ed25519-sign", 7);
    let historical_signing_key = ed25519_dalek::SigningKey::from_bytes(&[5; 32]);
    signing_with_previous["metadata"] = serde_json::json!({
        "previous_versions": [{
            "kid": "previous",
            "public_key": STANDARD.encode(historical_signing_key.verifying_key().to_bytes()),
            "seed": STANDARD.encode([5_u8; 32]),
        }]
    });
    for alias in [
        entry(other_seed_id, "mlkem-seed-wrap", 5),
        entry("generic", "aes256-wrap", 5),
        entry("signing", "ed25519-sign", 5),
        signing_with_previous,
    ] {
        for keys in [
            vec![dedicated.clone(), alias.clone()],
            vec![alias, dedicated.clone()],
        ] {
            assert!(matches!(
                load(keys),
                Err(crate::KmsError::Config(message))
                    if message == "ML-KEM seed wrapping material must not be reused"
            ));
        }
    }
    let backend = load(vec![
        dedicated,
        entry(other_seed_id, "mlkem-seed-wrap", 8),
        entry("generic-one", "aes256-wrap", 6),
        entry("generic-two", "aes256-wrap", 6),
        entry("signing", "ed25519-sign", 7),
    ])
    .unwrap();
    let bytes = backend.export_encrypted(&[9; 32]).unwrap();
    let reloaded = LocalBackend::from_encrypted_bytes(&bytes, &[9; 32]).unwrap();
    assert_eq!(backend.key_ids(), reloaded.key_ids());
}

#[test]
fn bound_local_restore_commits_only_the_approved_backup_and_target() {
    use crate::{
        bound_local_restore_message, ApprovalBundle, ApprovalSignature,
        BOUND_LOCAL_RESTORE_OPERATION,
    };

    use sha2::{Digest as _, Sha256};

    let signer = SigningKey::from_bytes(&[0x34; 32]);
    let second = SigningKey::from_bytes(&[0x37; 32]);
    let encryption_key = [9; 32];
    let before = make_bound_restore_backup(0x35, &signer, &second, &encryption_key);
    let intended = make_bound_restore_backup(0x36, &signer, &second, &encryption_key);
    let mut file = NamedTempFile::new().unwrap();
    file.write_all(&before).unwrap();
    file.flush().unwrap();
    let target = [0x21; 16];
    let config = || KmsConfig::local_only_with_key(file.path(), &encryption_key).unwrap();
    let client = KmsClient::from_config_for_bound_restore(config(), target).unwrap();
    let separate = KmsClient::from_config_for_bound_restore(config(), [0x22; 16]).unwrap();
    let pinned = KmsClient::from_config_for_pinned_local_restore(
        config(),
        target,
        Sha256::digest(&intended).into(),
    )
    .unwrap();
    assert!(KmsClient::from_config_for_pinned_local_restore(config(), target, [0; 32]).is_err());
    let expiry = OffsetDateTime::now_utc().unix_timestamp() + 120;
    let approve = |backup: &[u8], deadline| {
        let message = bound_local_restore_message(&target, backup, deadline);
        ApprovalBundle::new(
            BOUND_LOCAL_RESTORE_OPERATION,
            [("fixture", &signer), ("fixture-two", &second)]
                .into_iter()
                .map(|(id, key)| ApprovalSignature::new(id, key.sign(&message).to_bytes().to_vec()))
                .collect(),
            None,
        )
    };
    let approval = approve(&intended, expiry);
    let expired = expiry - 121;
    let descriptor = KeyDescriptor::new(BackendLocator::new(BackendKind::Local, "jwt-sign"));
    assert!(matches!(
        client.restore_local_backup_with_approvals(&intended, &encryption_key, &approval),
        Err(crate::KmsError::Approval(message)) if message == "this client requires bound local restore"
    ));
    assert!(client
        .restore_local_backup_bound(
            &intended,
            &encryption_key,
            expired,
            &approve(&intended, expired)
        )
        .is_err());
    let prior = client.key_kid(&descriptor).unwrap();
    assert!(client
        .restore_local_backup_bound(&before, &encryption_key, expiry, &approval)
        .is_err());
    assert!(client
        .restore_local_backup_bound(&intended, &encryption_key, expiry + 1, &approval)
        .is_err());
    assert!(separate
        .restore_local_backup_bound(&intended, &encryption_key, expiry, &approval)
        .is_err());
    assert_eq!(client.key_kid(&descriptor).unwrap(), prior);
    assert_eq!(separate.key_kid(&descriptor).unwrap(), prior);
    client
        .restore_local_backup_bound(&intended, &encryption_key, expiry, &approval)
        .unwrap();
    assert_ne!(client.key_kid(&descriptor).unwrap(), prior);
    check_pinned_local_restore(
        &pinned,
        &before,
        &intended,
        &encryption_key,
        expiry,
        &approve,
    );
    assert_eq!(
        pinned.key_kid(&descriptor).unwrap(),
        client.key_kid(&descriptor).unwrap()
    );
}

fn make_bound_restore_backup(
    seed: u8,
    signer: &SigningKey,
    second: &SigningKey,
    encryption_key: &[u8; 32],
) -> Vec<u8> {
    let document = serde_json::json!({
        "version": 2,
        "keys": [{
            "id": "jwt-sign",
            "purpose": "ed25519-sign",
            "material": STANDARD.encode([seed; 32]),
            "metadata": {
                "approvals": {
                    "required": 2,
                    "signers": [
                        { "id": "fixture", "public_key": STANDARD.encode(signer.verifying_key().to_bytes()) },
                        { "id": "fixture-two", "public_key": STANDARD.encode(second.verifying_key().to_bytes()) }
                    ]
                }
            }
        }]
    });
    let metadata = BackupMetadata::new(OffsetDateTime::UNIX_EPOCH, vec!["jwt-sign".into()], 2);
    EncryptedBackup::seal(
        &serde_json::to_vec(&document).unwrap(),
        encryption_key,
        metadata,
    )
    .unwrap()
    .to_bytes()
    .unwrap()
}

fn check_pinned_local_restore(
    pinned: &KmsClient,
    before: &[u8],
    intended: &[u8],
    encryption_key: &[u8; 32],
    expiry: i64,
    approve: &impl Fn(&[u8], i64) -> crate::ApprovalBundle,
) {
    let approval = approve(intended, expiry);
    let descriptor = KeyDescriptor::new(BackendLocator::new(BackendKind::Local, "jwt-sign"));
    assert!(matches!(
        pinned.restore_local_backup_with_approvals(intended, encryption_key, &approval),
        Err(crate::KmsError::Approval(message)) if message == "this client requires bound local restore"
    ));
    let prior_pinned = pinned.key_kid(&descriptor).unwrap();
    assert!(matches!(
        pinned.restore_local_backup_bound(before, encryption_key, expiry, &approve(before, expiry)),
        Err(crate::KmsError::Approval(message)) if message == "encrypted backup does not match the independent restore digest"
    ));
    assert!(pinned
        .restore_local_backup_bound(intended, encryption_key, expiry, &approve(before, expiry))
        .is_err());
    assert_eq!(pinned.key_kid(&descriptor).unwrap(), prior_pinned);
    pinned
        .restore_local_backup_bound(intended, encryption_key, expiry, &approval)
        .unwrap();
}

#[test]
fn bound_local_restore_approval_message_keeps_v2_encoding() {
    let bytes = crate::bound_local_restore_message(&[1; 16], b"backup fixture", 1_700_000_000);
    assert_eq!(
        hex::encode(bytes),
        concat!(
            "41756e736f726d2f4b4d532f6c6f63616c2d726573746f72652d617070726f76616c2f763200",
            "01010101010101010101010101010101",
            "000000006553f100",
            "a7b6eee186ba2958474c4b9d819bb5c7d367630488bd256a47b4e87e0ea375d7",
        ),
    );
}

#[test]
fn checkpointed_local_restore_checks_independent_authority_and_generation() {
    use crate::{
        ApprovalBundle, ApprovalSignature, LocalRestoreCheckpoint, BOUND_LOCAL_RESTORE_OPERATION,
    };
    use sha2::{Digest as _, Sha256};

    let signer = SigningKey::from_bytes(&[0x34; 32]);
    let second = SigningKey::from_bytes(&[0x37; 32]);
    let authority = SigningKey::from_bytes(&[0x38; 32]);
    let encryption_key = [9; 32];
    let old = make_bound_restore_backup(0x35, &signer, &second, &encryption_key);
    let intended = make_bound_restore_backup(0x36, &signer, &second, &encryption_key);
    let mut file = NamedTempFile::new().unwrap();
    file.write_all(&old).unwrap();
    file.flush().unwrap();
    let target = [0x21; 16];
    let config = || KmsConfig::local_only_with_key(file.path(), &encryption_key).unwrap();
    let deadline = OffsetDateTime::now_utc().unix_timestamp() + 120;
    let checkpoint = LocalRestoreCheckpoint {
        target,
        generation: 17,
        backup_sha256: Sha256::digest(&intended).into(),
        expires_at: deadline,
    };
    let signature = authority.sign(&checkpoint.signing_message());
    let construct = |expected, key: &VerifyingKey, signature| {
        KmsClient::from_config_for_checkpointed_local_restore(
            config(),
            target,
            expected,
            key,
            &checkpoint,
            signature,
        )
    };
    assert!(construct(18, &authority.verifying_key(), &signature).is_err());
    assert!(construct(17, &signer.verifying_key(), &signature).is_err());
    let client = construct(17, &authority.verifying_key(), &signature).unwrap();
    let reused = construct(
        17,
        &signer.verifying_key(),
        &signer.sign(&checkpoint.signing_message()),
    )
    .unwrap();
    let approve = |backup: &[u8], expires_at| {
        let message = crate::bound_local_restore_message(&target, backup, expires_at);
        ApprovalBundle::new(
            BOUND_LOCAL_RESTORE_OPERATION,
            [("fixture", &signer), ("fixture-two", &second)]
                .into_iter()
                .map(|(id, key)| ApprovalSignature::new(id, key.sign(&message).to_bytes().to_vec()))
                .collect(),
            None,
        )
    };
    let descriptor = KeyDescriptor::new(BackendLocator::new(BackendKind::Local, "jwt-sign"));
    let before = client.key_kid(&descriptor).unwrap();
    assert!(matches!(
        client.restore_local_backup_bound(&old, &encryption_key, deadline, &approve(&old, deadline)),
        Err(crate::KmsError::Approval(message)) if message == "encrypted backup does not match the independent restore digest"
    ));
    let approval = approve(&intended, deadline);
    assert!(matches!(
        reused.restore_local_backup_bound(&intended, &encryption_key, deadline, &approval),
        Err(crate::KmsError::Approval(message)) if message == "local restore checkpoint authority must be independent of approval keys"
    ));
    assert_eq!(client.key_kid(&descriptor).unwrap(), before);
    assert_eq!(reused.key_kid(&descriptor).unwrap(), before);
    client
        .restore_local_backup_bound(&intended, &encryption_key, deadline, &approval)
        .unwrap();
    assert_ne!(client.key_kid(&descriptor).unwrap(), before);
}

fn custody_store(
    ids: [&str; 2],
    values: [u8; 2],
    initial_store_key: &[u8; 32],
    operator_keys: Option<[(&str, &SigningKey); 2]>,
) -> NamedTempFile {
    let mut keys: Vec<_> = ids
        .into_iter()
        .zip(values)
        .map(|(id, value)| {
            serde_json::json!({
                "id": id, "purpose": "aes256-wrap", "material": STANDARD.encode([value; 32]),
            })
        })
        .collect();
    if let Some(operator_keys) = operator_keys {
        let approvals = serde_json::json!({
            "required": 2,
            "signers": operator_keys.map(|(id, key)| serde_json::json!({
                "id": id, "public_key": STANDARD.encode(key.verifying_key().as_bytes())
            })),
        });
        keys.push(serde_json::json!({
            "id": "store-approval", "purpose": "ed25519-sign", "material": STANDARD.encode([27; 32]),
            "metadata": { "approvals": approvals },
        }));
    }
    let plaintext = zeroize::Zeroizing::new(
        serde_json::to_vec(&serde_json::json!({
            "version": 2, "keys": keys
        }))
        .unwrap(),
    );
    let metadata = BackupMetadata::new(
        OffsetDateTime::UNIX_EPOCH,
        keys.iter()
            .map(|key| key["id"].as_str().unwrap().to_owned())
            .collect(),
        2,
    );
    let sealed = EncryptedBackup::seal(&plaintext, initial_store_key, metadata)
        .unwrap()
        .to_bytes()
        .unwrap();
    let mut file = NamedTempFile::new().unwrap();
    file.write_all(&sealed).unwrap();
    file
}

fn assert_refuses_unguarded_custody(
    customer: &KmsClient,
    ids: [&str; 2],
    initial_store_key: &[u8; 32],
    customer_backup_key: &[u8; 32],
    backup: &[u8],
    both: &crate::ApprovalBundle,
    approvals: impl Fn(&[u8]) -> Vec<crate::ApprovalSignature>,
) {
    let ungoverned = custody_store(ids, [21, 22], initial_store_key, None);
    let ungoverned_client = KmsClient::from_config(
        KmsConfig::local_only_with_key(ungoverned.path(), initial_store_key).unwrap(),
    )
    .unwrap();
    assert!(matches!(
        ungoverned_client.export_local_backup_with_approvals(customer_backup_key, both),
        Err(crate::KmsError::Approval(_))
    ));
    let legacy = crate::ApprovalBundle::new(
        "kms.restore.local-store",
        approvals(b"kms.restore.local-store:local-store"),
        None,
    );
    assert!(matches!(
        customer.restore_local_backup_with_approvals(backup, customer_backup_key, &legacy),
        Err(crate::KmsError::Approval(_))
    ));
}

#[test]
fn customer_custody_backup_relocates_historical_keys_after_bound_approval() {
    use crate::{
        ApprovalBundle, ApprovalSignature, LocalRestoreCheckpoint, BOUND_LOCAL_RESTORE_OPERATION,
    };
    use sha2::{Digest as _, Sha256};

    let first = SigningKey::from_bytes(&[11; 32]);
    let second = SigningKey::from_bytes(&[12; 32]);
    let authority = SigningKey::from_bytes(&[13; 32]);
    let operator_keys = [("first", &first), ("second", &second)];
    let customer_backup_key = [14; 32];
    let initial_store_key = [15; 32];
    let ids = ["old-generation", "current-generation"];
    let source = custody_store(ids, [21, 22], &initial_store_key, Some(operator_keys));
    let customer = KmsClient::from_config(
        KmsConfig::local_only_with_key(source.path(), &initial_store_key).unwrap(),
    )
    .unwrap();
    let protected = ids.map(|id| {
        customer
            .wrap_key(
                &BackendLocator::new(BackendKind::Local, id),
                &[23; 32],
                id.as_bytes(),
            )
            .unwrap()
    });
    let approvals = |message: &[u8]| {
        operator_keys
            .map(|(id, key)| ApprovalSignature::new(id, key.sign(message).to_bytes().to_vec()))
            .to_vec()
    };
    let operation = "kms.backup.local-store";
    let mut single = approvals(b"kms.backup.local-store:local-store");
    single.truncate(1);
    let one = ApprovalBundle::new(operation, single, None);
    assert!(customer
        .export_local_backup_with_approvals(&customer_backup_key, &one)
        .is_err());
    let both = ApprovalBundle::new(
        operation,
        approvals(b"kms.backup.local-store:local-store"),
        None,
    );
    let backup = customer
        .export_local_backup_with_approvals(&customer_backup_key, &both)
        .unwrap();
    assert_refuses_unguarded_custody(
        &customer,
        ids,
        &initial_store_key,
        &customer_backup_key,
        &backup,
        &both,
        approvals,
    );

    let destination = custody_store(ids, [24, 25], &initial_store_key, Some(operator_keys));
    let target = [26; 16];
    let deadline = OffsetDateTime::now_utc().unix_timestamp() + 120;
    let checkpoint = LocalRestoreCheckpoint {
        target,
        generation: 7,
        backup_sha256: Sha256::digest(&backup).into(),
        expires_at: deadline,
    };
    let relocated = KmsClient::from_config_for_checkpointed_local_restore(
        KmsConfig::local_only_with_key(destination.path(), &initial_store_key).unwrap(),
        target,
        7,
        &authority.verifying_key(),
        &checkpoint,
        &authority.sign(&checkpoint.signing_message()),
    )
    .unwrap();
    let restore = ApprovalBundle::new(
        BOUND_LOCAL_RESTORE_OPERATION,
        approvals(&crate::bound_local_restore_message(
            &target, &backup, deadline,
        )),
        None,
    );
    check_recovery(
        &relocated,
        &backup,
        &initial_store_key,
        &customer_backup_key,
        deadline,
        &restore,
        ids.into_iter().zip(protected),
    );
}

fn check_recovery<'a>(
    relocated: &KmsClient,
    backup: &[u8],
    initial_store_key: &[u8; 32],
    customer_backup_key: &[u8; 32],
    deadline: i64,
    restore: &crate::ApprovalBundle,
    records: impl Clone + IntoIterator<Item = (&'a str, Vec<u8>)>,
) {
    assert!(relocated
        .restore_local_backup_bound(backup, initial_store_key, deadline, restore)
        .is_err());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let directory = tempfile::tempdir().unwrap();
        let output = directory.path().join("recovered.store");
        assert!(relocated
            .stage_local_recovery_file(backup, initial_store_key, deadline, restore, &output)
            .is_err());
        assert!(!output.exists());
        relocated
            .stage_local_recovery_file(backup, customer_backup_key, deadline, restore, &output)
            .unwrap();
        assert!(relocated
            .stage_local_recovery_file(backup, customer_backup_key, deadline, restore, &output)
            .is_err());
        assert_eq!(
            std::fs::metadata(&output).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(std::fs::read(&output).unwrap(), backup);
        let restarted = KmsClient::from_config(
            KmsConfig::local_only_with_key(&output, customer_backup_key).unwrap(),
        )
        .unwrap();
        for (id, wrapped) in records.clone() {
            let locator = BackendLocator::new(BackendKind::Local, id);
            assert!(relocated
                .unwrap_key(&locator, &wrapped, id.as_bytes())
                .is_err());
            assert_eq!(
                restarted
                    .unwrap_key(&locator, &wrapped, id.as_bytes())
                    .unwrap(),
                [23; 32]
            );
        }
    }
    relocated
        .restore_local_backup_bound(backup, customer_backup_key, deadline, restore)
        .unwrap();
    for (id, wrapped) in records {
        assert_eq!(
            relocated
                .unwrap_key(
                    &BackendLocator::new(BackendKind::Local, id),
                    &wrapped,
                    id.as_bytes()
                )
                .unwrap(),
            [23; 32]
        );
    }
}

#[cfg(feature = "kms-managed-pq")]
#[test]
fn managed_pq_packet_accepts_case_grant_and_preserves_historical_reads() {
    use aunsorm_pqc::experimental_mlkem::NativeRngBridge;
    use rand_core::RngCore;
    use zeroize::Zeroizing;

    use crate::{MlKemSeedContext, SeedAlgorithm, SeedKey};

    let mut rng = NativeRngBridge::try_new().unwrap();
    let mut native = crate::AunsormNativeRng::try_new().unwrap();
    let mut wrapping_key = Zeroizing::new([0_u8; 32]);
    native.try_fill_bytes(&mut wrapping_key[..]).unwrap();
    let (_file, client) =
        local_seed_store_fixture("mlkem-seed-wrap", [3; 16], &wrapping_key[..], true);
    let seed = MlKemSeedContext {
        tenant_id: [1; 16],
        recipient_id: [2; 16],
        wrapping_key_id: [3; 16],
        generation: 7,
        algorithm: SeedAlgorithm::MlKem768,
    };
    let key = SeedKey::generate(seed.algorithm, &mut rng).unwrap();
    let public = key.public_key();
    let record = seal_seed_fixture(&key, &seed, &public, 1, &wrapping_key[..], &mut native);
    exercise_managed_packet(&client, &record, &seed, &public);
}

#[cfg(feature = "kms-managed-pq")]
fn exercise_managed_packet(
    client: &KmsClient,
    seed_record: &[u8; 92],
    seed: &crate::MlKemSeedContext,
    public_key: &[u8],
) {
    use crate::managed_packet::{
        open_managed_packet, seal_managed_packet, ManagedPacketScope, ManagedWriteGrant,
    };
    use aunsorm_core::{calibration::calib_from_text, salts::Salts, KdfPreset, KdfProfile};
    use aunsorm_packet::{AeadAlgorithm, DecryptParams, EncryptParams};
    let fixture: serde_json::Value =
        serde_json::from_str(include_str!("../tests/fixtures/managed_pq_case_v2.json")).unwrap();
    let expected = &fixture["expected_binding"];
    let binding = |key: &str| expected[key].as_str().unwrap();
    let verifier_bytes = hex::decode(fixture["public_key_hex"].as_str().unwrap()).unwrap();
    let verifier = VerifyingKey::from_bytes(&verifier_bytes.try_into().unwrap()).unwrap();
    let calibration_sha256: [u8; 32] = hex::decode(binding("calibration_sha256"))
        .unwrap()
        .try_into()
        .unwrap();
    let scope = ManagedPacketScope {
        application: binding("application"),
        deployment: binding("deployment"),
        license_id: binding("license_id"),
        calibration_sha256: &calibration_sha256,
        key_ref: binding("key_ref"),
        seed,
        public_key,
        seed_record,
    };
    assert_eq!(expected["generation"].as_u64(), Some(seed.generation));
    let grant = ManagedWriteGrant {
        compact_jws: fixture["jws"].as_str().unwrap(),
        verifying_key: &verifier,
        issuer: binding("issuer"),
        kid: binding("kid"),
        now: fixture["now"].as_u64().unwrap(),
    };
    let (calibration, _) = calib_from_text(b"fixture-org-salt", "managed packet").unwrap();
    let salts = Salts::new(vec![1; 16], vec![2; 16], vec![3; 16]).unwrap();
    let profile = KdfProfile::preset(KdfPreset::Low);
    let write = EncryptParams {
        password: "test fixture password",
        password_salt: b"fixture-password",
        calibration: &calibration,
        salts: &salts,
        aad: b"row:42 sender:1 recipient:2",
        plaintext: b"synthetic managed record",
        profile,
        algorithm: AeadAlgorithm::AesGcm,
        kem: None,
        strict: true,
    };
    let packet = seal_managed_packet(client, &scope, &grant, &write).unwrap();
    assert_managed_grant_bounds(client, &scope, &grant, &write, &fixture);

    let read = DecryptParams {
        password: write.password,
        password_salt: write.password_salt,
        calibration: &calibration,
        salts: &salts,
        aad: write.aad,
        strict: true,
        profile,
        packet: &packet,
    };
    assert_eq!(
        open_managed_packet(client, &scope, &read).unwrap(),
        write.plaintext
    );
    let wrong_row = DecryptParams {
        aad: b"row:43 sender:1 recipient:2",
        ..read
    };
    assert!(open_managed_packet(client, &scope, &wrong_row).is_err());
    let wrong_recipient = DecryptParams {
        aad: b"row:42 sender:1 recipient:3",
        ..read
    };
    assert!(open_managed_packet(client, &scope, &wrong_recipient).is_err());
    let mismatched_seed = crate::MlKemSeedContext {
        recipient_id: [99; 16],
        ..*seed
    };
    let wrong_kms_recipient = ManagedPacketScope {
        seed: &mismatched_seed,
        ..scope
    };
    assert!(open_managed_packet(client, &wrong_kms_recipient, &read).is_err());
    let corrupt = DecryptParams {
        packet: "not-a-packet",
        ..read
    };
    assert!(open_managed_packet(client, &scope, &corrupt).is_err());
    let wrong_scope = ManagedPacketScope {
        deployment: "another-deployment",
        ..scope
    };
    assert!(open_managed_packet(client, &wrong_scope, &read).is_err());
    assert!(seal_managed_packet(client, &wrong_scope, &grant, &write).is_err());
    let other_issuer = SigningKey::from_bytes(&[18; 32]).verifying_key();
    let wrong_signature_key = ManagedWriteGrant {
        verifying_key: &other_issuer,
        ..grant
    };
    assert!(seal_managed_packet(client, &scope, &wrong_signature_key, &write).is_err());
}

#[cfg(feature = "kms-managed-pq")]
fn assert_managed_grant_bounds(
    client: &KmsClient,
    scope: &crate::managed_packet::ManagedPacketScope<'_>,
    grant: &crate::managed_packet::ManagedWriteGrant<'_>,
    write: &aunsorm_packet::EncryptParams<'_>,
    fixture: &serde_json::Value,
) {
    use crate::managed_packet::{seal_managed_packet, ManagedWriteGrant};

    let epoch = ManagedWriteGrant {
        compact_jws: fixture["epoch_jws"].as_str().unwrap(),
        now: 0,
        ..*grant
    };
    assert!(seal_managed_packet(client, scope, &epoch, write).is_ok());
    let signed_array_cases = fixture["signed_array_cases"].as_array().unwrap();
    assert_eq!(signed_array_cases.len(), 4);
    for malformed in signed_array_cases {
        let malformed = ManagedWriteGrant {
            compact_jws: malformed.as_str().unwrap(),
            ..*grant
        };
        assert!(seal_managed_packet(client, scope, &malformed, write).is_err());
    }
    let expired = ManagedWriteGrant {
        now: grant.now + 86_400,
        ..*grant
    };
    assert!(seal_managed_packet(client, scope, &expired, write).is_err());
}

#[cfg(all(unix, feature = "kms-mlkem-seed", feature = "kms-seed-reservation"))]
#[test]
fn local_seed_rotation_rehearsal_reopens_both_generations() {
    use aunsorm_pqc::experimental_mlkem::NativeRngBridge;
    use aunsorm_pqc::kem::{self, KemAlgorithm, KemPublicKey};
    use rand_core::RngCore;
    use std::fs;
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    use zeroize::Zeroizing;

    use crate::seed_reservation::{SeedReservationAnchor, SeedReservationLedger};
    use crate::{MlKemSeedContext, SeedAlgorithm, SeedKey};

    // Fixture-only: independent test namespaces and a trusted temporary directory
    // are not an independently freshness-protected production authority.
    let dir = tempfile::tempdir().unwrap();
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let metadata = fs::symlink_metadata(dir.path()).unwrap();
    let anchor = SeedReservationAnchor {
        directory: dir.path(),
        uid: metadata.uid(),
        device: metadata.dev(),
        inode: metadata.ino(),
    };
    let authority = [1; 16];
    let mut ledger = SeedReservationLedger::initialize(anchor, authority).unwrap();
    let mut rng = NativeRngBridge::try_new().unwrap();
    let mut native = crate::AunsormNativeRng::try_new().unwrap();
    let mut stored = Vec::new();

    for version in [1_u8, 2] {
        let scope = [version; 32];
        let wrapping_id = [version; 16];
        let mut wrapping_key = Zeroizing::new([0_u8; 32]);
        native.try_fill_bytes(&mut wrapping_key[..]).unwrap();
        let (file, client) =
            local_seed_store_fixture("mlkem-seed-wrap", wrapping_id, &wrapping_key[..], false);
        let seed = SeedKey::generate(SeedAlgorithm::MlKem768, &mut rng).unwrap();
        let public = seed.public_key();
        let ctx = MlKemSeedContext {
            tenant_id: [42; 16],
            recipient_id: [version; 16],
            wrapping_key_id: wrapping_id,
            generation: u64::from(version),
            algorithm: SeedAlgorithm::MlKem768,
        };

        ledger.register_namespace(scope, 1).unwrap();
        assert_eq!(ledger.reserve_slot(scope).unwrap().ordinal, 1);
        // The synthetic writer is not a production use of the receipt.
        // It stays in the test and consumes a fresh dedicated KEK once.
        let record = seal_seed_fixture(&seed, &ctx, &public, 1, &wrapping_key[..], &mut native);
        drop(client);
        stored.push((file, ctx, public, record));
    }
    assert_ne!(stored[0].2, stored[1].2);
    drop(ledger);

    let mut ledger = SeedReservationLedger::open_existing(anchor, authority).unwrap();
    for (i, (file, ctx, public, record)) in stored.iter().enumerate() {
        let scope = [ctx.recipient_id[0]; 32];
        assert!(ledger.reserve_slot(scope).is_err());
        let config = KmsConfig::local_only_with_key(file.path(), &[9; 32]).unwrap();
        let client = KmsClient::from_config(config).unwrap();
        let restored = client.open_mlkem_seed(record, ctx, public).unwrap();
        let recipient =
            KemPublicKey::from_bytes_rustcrypto(KemAlgorithm::MlKem768, public).unwrap();
        let capsule =
            kem::encapsulate_rustcrypto(KemAlgorithm::MlKem768, &recipient, &mut rng).unwrap();
        let shared = restored.decapsulate(capsule.ciphertext()).unwrap();
        assert!(&shared[..] == capsule.shared_secret());
        let (_, other_ctx, other_public, _) = &stored[1 - i];
        assert!(client
            .open_mlkem_seed(record, other_ctx, other_public)
            .is_err());
    }
}

#[cfg(feature = "kms-mlkem-seed-provision")]
fn provision_context(generation: u64) -> crate::MlKemSeedContext {
    crate::MlKemSeedContext {
        tenant_id: [1; 16],
        recipient_id: [2; 16],
        wrapping_key_id: [3; 16],
        generation,
        algorithm: crate::SeedAlgorithm::MlKem768,
    }
}

#[cfg(feature = "kms-mlkem-seed-provision")]
#[test]
fn provisioned_mlkem_seed_generations_are_distinct_and_context_bound() {
    use rand_core::RngCore;
    use sha2::{Digest, Sha256};
    use zeroize::Zeroizing;

    // Test-only wrapping key generated here; never a deployment secret.
    let mut native = crate::AunsormNativeRng::try_new().unwrap();
    let mut wrapping_key = Zeroizing::new([0_u8; 32]);
    native.try_fill_bytes(&mut wrapping_key[..]).unwrap();
    let (_file, client) =
        local_seed_store_fixture("mlkem-seed-wrap", [3; 16], &wrapping_key[..], false);

    let first_ctx = provision_context(1);
    let second_ctx = provision_context(2);
    let first = client.provision_mlkem_seed(&first_ctx).unwrap();
    let second = client.provision_mlkem_seed(&second_ctx).unwrap();
    assert_eq!(first.public_key().len(), 1184);
    assert_ne!(first.public_key(), second.public_key());
    assert_ne!(first.key_ref(), second.key_ref());
    assert_ne!(first.wrapped_record(), second.wrapped_record());
    for created in [&first, &second] {
        let expected = format!(
            "sha256:{}",
            hex::encode(Sha256::digest(created.public_key()))
        );
        assert_eq!(created.key_ref(), expected);
        assert_eq!(crate::mlkem_public_key_ref(created.public_key()), expected);
        // Debug output exposes no record or seed bytes.
        let debug = format!("{created:?}");
        assert!(!debug.contains(&hex::encode(created.wrapped_record())));
        assert!(debug.contains("[92 bytes]"));
    }
    assert_eq!(first.context(), &first_ctx);

    // Each record reopens only under its own generation and public key, and
    // the wrapped bytes never contain the plaintext seed.
    let reopened = client
        .open_mlkem_seed(first.wrapped_record(), &first_ctx, first.public_key())
        .unwrap();
    let seed = reopened.export_seed();
    assert!(!first
        .wrapped_record()
        .windows(16)
        .any(|w| seed.windows(16).any(|s| s == w)));
    client
        .open_mlkem_seed(second.wrapped_record(), &second_ctx, second.public_key())
        .unwrap();
    assert!(client
        .open_mlkem_seed(first.wrapped_record(), &second_ctx, first.public_key())
        .is_err());
    assert!(client
        .open_mlkem_seed(first.wrapped_record(), &second_ctx, second.public_key())
        .is_err());
    assert!(client
        .open_mlkem_seed(second.wrapped_record(), &first_ctx, second.public_key())
        .is_err());
    for other in [
        crate::MlKemSeedContext {
            tenant_id: [9; 16],
            ..first_ctx
        },
        crate::MlKemSeedContext {
            recipient_id: [9; 16],
            ..first_ctx
        },
    ] {
        assert!(client
            .open_mlkem_seed(first.wrapped_record(), &other, first.public_key())
            .is_err());
    }

    // Same wrapping-key ID with different material, a generic-purpose key, an
    // unknown wrapping ID and generation zero all fail closed.
    let mut other_key = Zeroizing::new([0_u8; 32]);
    native.try_fill_bytes(&mut other_key[..]).unwrap();
    let (_other_file, other_client) =
        local_seed_store_fixture("mlkem-seed-wrap", [3; 16], &other_key[..], false);
    assert!(other_client
        .open_mlkem_seed(first.wrapped_record(), &first_ctx, first.public_key())
        .is_err());
    let (_generic_file, generic_client) =
        local_seed_store_fixture("aes256-wrap", [3; 16], &wrapping_key[..], false);
    assert!(generic_client.provision_mlkem_seed(&first_ctx).is_err());
    assert!(client
        .provision_mlkem_seed(&crate::MlKemSeedContext {
            wrapping_key_id: [4; 16],
            ..first_ctx
        })
        .is_err());
    assert!(client.provision_mlkem_seed(&provision_context(0)).is_err());
}

#[cfg(all(feature = "kms-managed-pq", feature = "kms-mlkem-seed-provision"))]
fn sign_test_grant(signing: &SigningKey, generation: u64, key_ref: &str, iat: u64) -> String {
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    // Test-only issuer key generated by the caller; mirrors Case v2 claims.
    let header = serde_json::json!({"alg":"EdDSA","kid":"test-v2","typ":"aunsorm-managed-pq+jwt"});
    let claims = serde_json::json!({
        "iss": "https://case.example.test",
        "aud": "urn:aunsorm:managed-pq:myeoffice",
        "sub": "myeoffice-test-01",
        "jti": format!("{:032x}", generation),
        "iat": iat, "nbf": iat, "exp": iat + 86_400,
        "extras": {
            "licenseVersion": 2,
            "operation": "managed-pq:write",
            "licenseId": "2a0a9f3e-aa4d-45bb-b9f8-6baba7537fbc",
            "profile": "mlkem768-v2",
            "calibrationSha256": hex::encode([0xab_u8; 32]),
            "rotation": {"generation": generation, "keyRef": key_ref}
        }
    });
    let signed = format!(
        "{}.{}",
        URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header).unwrap()),
        URL_SAFE_NO_PAD.encode(serde_json::to_vec(&claims).unwrap())
    );
    let signature = signing.sign(signed.as_bytes());
    format!("{signed}.{}", URL_SAFE_NO_PAD.encode(signature.to_bytes()))
}

#[cfg(all(feature = "kms-managed-pq", feature = "kms-mlkem-seed-provision"))]
#[test]
fn provisioned_generation_one_packets_open_after_generation_two() {
    use crate::managed_packet::{
        open_managed_packet, seal_managed_packet, ManagedPacketScope, ManagedWriteGrant,
    };
    use aunsorm_core::{calibration::calib_from_text, salts::Salts, KdfPreset, KdfProfile};
    use aunsorm_packet::{AeadAlgorithm, DecryptParams, EncryptParams};
    use rand_core::RngCore;
    use zeroize::Zeroizing;

    let mut native = crate::AunsormNativeRng::try_new().unwrap();
    let mut wrapping_key = Zeroizing::new([0_u8; 32]);
    native.try_fill_bytes(&mut wrapping_key[..]).unwrap();
    let (_file, client) =
        local_seed_store_fixture("mlkem-seed-wrap", [3; 16], &wrapping_key[..], false);
    // Test-only Case issuer key generated inside the test.
    let mut issuer_seed = Zeroizing::new([0_u8; 32]);
    native.try_fill_bytes(&mut issuer_seed[..]).unwrap();
    let issuer = SigningKey::from_bytes(&issuer_seed);
    let verifier = issuer.verifying_key();
    let calibration_sha256 = [0xab_u8; 32];
    let (calibration, _) = calib_from_text(b"fixture-org-salt", "managed packet").unwrap();
    let salts = Salts::new(vec![1; 16], vec![2; 16], vec![3; 16]).unwrap();
    let profile = KdfProfile::preset(KdfPreset::Low);
    let now = 2_000_000;

    let ctx1 = provision_context(1);
    let ctx2 = provision_context(2);
    let gen1 = client.provision_mlkem_seed(&ctx1).unwrap();
    macro_rules! scope {
        ($created:expr) => {
            ManagedPacketScope {
                application: "myeoffice",
                deployment: "myeoffice-test-01",
                license_id: "2a0a9f3e-aa4d-45bb-b9f8-6baba7537fbc",
                calibration_sha256: &calibration_sha256,
                key_ref: $created.key_ref(),
                seed: $created.context(),
                public_key: $created.public_key(),
                seed_record: $created.wrapped_record(),
            }
        };
    }
    let write = |plaintext: &'static [u8]| EncryptParams {
        password: "test fixture password",
        password_salt: b"fixture-password",
        calibration: &calibration,
        salts: &salts,
        aad: b"row:42 sender:1 recipient:2",
        plaintext,
        profile,
        algorithm: AeadAlgorithm::AesGcm,
        kem: None,
        strict: true,
    };
    let jws1 = sign_test_grant(&issuer, 1, gen1.key_ref(), now);
    let grant1 = ManagedWriteGrant {
        compact_jws: &jws1,
        verifying_key: &verifier,
        issuer: "https://case.example.test",
        kid: "test-v2",
        now: now + 10,
    };
    let old_packet =
        seal_managed_packet(&client, &scope!(gen1), &grant1, &write(b"first")).unwrap();

    let gen2 = client.provision_mlkem_seed(&ctx2).unwrap();
    // The gen1 grant cannot write under gen2, and a gen2 grant naming the
    // gen1 keyRef (version change only) is not a rotation either.
    assert!(seal_managed_packet(&client, &scope!(gen2), &grant1, &write(b"x")).is_err());
    let relabel = sign_test_grant(&issuer, 2, gen1.key_ref(), now);
    let relabel_grant = ManagedWriteGrant {
        compact_jws: &relabel,
        ..grant1
    };
    assert!(seal_managed_packet(&client, &scope!(gen2), &relabel_grant, &write(b"x")).is_err());
    let jws2 = sign_test_grant(&issuer, 2, gen2.key_ref(), now);
    let grant2 = ManagedWriteGrant {
        compact_jws: &jws2,
        ..grant1
    };
    let new_packet =
        seal_managed_packet(&client, &scope!(gen2), &grant2, &write(b"second")).unwrap();

    let base = DecryptParams {
        password: "test fixture password",
        password_salt: b"fixture-password",
        calibration: &calibration,
        salts: &salts,
        aad: b"row:42 sender:1 recipient:2",
        strict: true,
        profile,
        packet: "",
    };
    macro_rules! read {
        ($packet:expr) => {
            DecryptParams {
                packet: $packet,
                ..base
            }
        };
    }
    let old_plain = open_managed_packet(&client, &scope!(gen1), &read!(&old_packet));
    assert_eq!(old_plain.unwrap(), b"first");
    let new_plain = open_managed_packet(&client, &scope!(gen2), &read!(&new_packet));
    assert_eq!(new_plain.unwrap(), b"second");
    assert!(open_managed_packet(&client, &scope!(gen2), &read!(&old_packet)).is_err());
    assert!(open_managed_packet(&client, &scope!(gen1), &read!(&new_packet)).is_err());
}

/// A sealed store with two signing keys: `alpha` needs both of its signers, `beta` its one.
fn two_policy_store(store_key: &[u8; 32], alpha: [&SigningKey; 2], beta: &SigningKey) -> Vec<u8> {
    let signer = |id: &str, key: &SigningKey| {
        serde_json::json!({
            "id": id, "public_key": STANDARD.encode(key.verifying_key().to_bytes())
        })
    };
    let document = serde_json::json!({
        "version": 2,
        "keys": [
            {
                "id": "alpha", "purpose": "ed25519-sign", "material": STANDARD.encode([64u8; 32]),
                "metadata": { "approvals": {
                    "required": 2,
                    "signers": [signer("alpha-one", alpha[0]), signer("alpha-two", alpha[1])],
                } },
            },
            {
                "id": "beta", "purpose": "ed25519-sign", "material": STANDARD.encode([65u8; 32]),
                "metadata": { "approvals": { "required": 1, "signers": [signer("beta", beta)] } },
            },
        ]
    });
    let metadata = BackupMetadata::new(
        OffsetDateTime::UNIX_EPOCH,
        vec!["alpha".into(), "beta".into()],
        2,
    );
    EncryptedBackup::seal(&serde_json::to_vec(&document).unwrap(), store_key, metadata)
        .unwrap()
        .to_bytes()
        .unwrap()
}

#[test]
fn store_wide_approval_needs_the_quorum_of_every_key() {
    use crate::{ApprovalBundle, ApprovalSignature, BOUND_LOCAL_BACKUP_OPERATION};

    let alpha_one = SigningKey::from_bytes(&[61; 32]);
    let alpha_two = SigningKey::from_bytes(&[62; 32]);
    let beta = SigningKey::from_bytes(&[63; 32]);
    let store_key = [66u8; 32];
    let sealed = two_policy_store(&store_key, [&alpha_one, &alpha_two], &beta);
    let mut file = NamedTempFile::new().unwrap();
    file.write_all(&sealed).unwrap();
    file.flush().unwrap();
    let client =
        KmsClient::from_config(KmsConfig::local_only_with_key(file.path(), &store_key).unwrap())
            .unwrap();

    let all = [
        ("alpha-one", &alpha_one),
        ("beta", &beta),
        ("alpha-two", &alpha_two),
    ];
    // One of alpha's two signers together with beta's signer reaches the highest
    // threshold over the union of all signers, but not alpha's own two-of-two policy.
    let borrowed = [("beta", &beta), ("alpha-one", &alpha_one)];
    // Alpha's full quorum does not speak for beta's key either.
    let alpha_only = [("alpha-one", &alpha_one), ("alpha-two", &alpha_two)];
    let bundle = |operation: &str, message: &[u8], signers: &[(&str, &SigningKey)]| {
        ApprovalBundle::new(
            operation,
            signers
                .iter()
                .map(|(id, key)| ApprovalSignature::new(*id, key.sign(message).to_bytes().to_vec()))
                .collect(),
            None,
        )
    };
    let refused =
        |result: crate::Result<Vec<u8>>| matches!(result, Err(crate::KmsError::Approval(_)));

    let customer_key = [67u8; 32];
    let backup_message = b"kms.backup.local-store:local-store";
    let backup = |signers: &[(&str, &SigningKey)]| {
        client.export_local_backup_with_approvals(
            &customer_key,
            &bundle("kms.backup.local-store", backup_message, signers),
        )
    };
    assert!(refused(backup(&borrowed)));
    assert!(refused(backup(&alpha_only)));
    let exported = backup(&all).expect("every key's quorum approved the backup");

    let expires_at = OffsetDateTime::now_utc().unix_timestamp() + 120;
    let bound_message = crate::bound_local_backup_message(&sealed, &customer_key, expires_at);
    let bound = |signers: &[(&str, &SigningKey)]| {
        KmsClient::export_local_backup_bound(
            &sealed,
            &store_key,
            &customer_key,
            expires_at,
            &bundle(BOUND_LOCAL_BACKUP_OPERATION, &bound_message, signers),
        )
    };
    assert!(refused(bound(&borrowed)));
    assert!(refused(bound(&alpha_only)));
    bound(&all).expect("every key's quorum approved the bound backup");

    let restore_message = b"kms.restore.local-store:local-store";
    let restore = |signers: &[(&str, &SigningKey)]| {
        client.restore_local_backup_with_approvals(
            &exported,
            &customer_key,
            &bundle("kms.restore.local-store", restore_message, signers),
        )
    };
    assert!(matches!(
        restore(&borrowed),
        Err(crate::KmsError::Approval(_))
    ));
    assert!(matches!(
        restore(&alpha_only),
        Err(crate::KmsError::Approval(_))
    ));
    restore(&all).expect("every key's quorum approved the restore");
}

#[test]
fn rotation_policy_rejects_durations_that_cannot_be_scheduled() {
    use crate::rotation::{RotationPolicy, RotationPolicyConfig};

    let policy = |expires_after_seconds: u64, grace_period_seconds: Option<u64>| {
        RotationPolicy::from_config(&RotationPolicyConfig {
            auto_rotate: false,
            expires_after_seconds,
            grace_period_seconds,
        })
    };
    let far = u64::try_from(i64::MAX).expect("fits");
    assert!(matches!(
        policy(far, None),
        Err(crate::KmsError::Rotation(_))
    ));
    assert!(matches!(
        policy(3_600, Some(far)),
        Err(crate::KmsError::Rotation(_))
    ));

    // A stored creation time close to the end of the calendar must not panic either:
    // the deadline counts as already passed.
    let hour = policy(3_600, Some(60)).expect("ordinary policy");
    let end_of_calendar = time::PrimitiveDateTime::MAX.assume_utc();
    assert_eq!(
        hour.compute_expiration(end_of_calendar),
        OffsetDateTime::UNIX_EPOCH
    );
    assert_eq!(
        hour.compute_grace_deadline(end_of_calendar),
        OffsetDateTime::UNIX_EPOCH
    );
    assert!(hour.is_expired(end_of_calendar, OffsetDateTime::now_utc()));
    let created = OffsetDateTime::from_unix_timestamp(1_700_000_000).expect("timestamp");
    assert_eq!(
        hour.compute_expiration(created).unix_timestamp(),
        1_700_003_600
    );
}

#[cfg(feature = "kms-pkcs11")]
fn pkcs11_governed_client(
    wrap_key: &[u8; 32],
    seed: &[u8; 32],
    approver: &SigningKey,
    auto_rotate: bool,
) -> KmsClient {
    use crate::approval::{ApprovalPolicyConfig, ApprovalSignerConfig};
    use crate::rotation::RotationPolicyConfig;

    let mut config =
        software_pkcs11_config("pkcs-key", wrapped_pkcs11_seed(wrap_key, seed, "pkcs-key"));
    let key = &mut config.pkcs11.as_mut().expect("configured").keys[0];
    key.rotation = Some(RotationPolicyConfig {
        auto_rotate,
        expires_after_seconds: 1,
        grace_period_seconds: None,
    });
    key.approvals = Some(ApprovalPolicyConfig {
        required: 1,
        signers: vec![ApprovalSignerConfig {
            id: "approver".into(),
            public_key: STANDARD.encode(approver.verifying_key().to_bytes()),
        }],
    });
    KmsClient::from_config(config).expect("client")
}

#[cfg(feature = "kms-pkcs11")]
#[test]
fn pkcs11_expiry_alone_does_not_rotate_the_key() {
    let wrap_key = [7u8; 32];
    let _env = Pkcs11WrapEnv::install(&STANDARD.encode(wrap_key));
    let seed = [31u8; 32];
    let original = SigningKey::from_bytes(&seed).verifying_key().to_bytes();
    let approver = SigningKey::from_bytes(&[32u8; 32]);
    let descriptor = KeyDescriptor::new(BackendLocator::new(BackendKind::Pkcs11, "pkcs-key"));
    let manual = pkcs11_governed_client(&wrap_key, &seed, &approver, false);
    let automatic = pkcs11_governed_client(&wrap_key, &seed, &approver, true);
    std::thread::sleep(std::time::Duration::from_millis(1_100));

    // Both keys are past their expiry. Only the one that asked for automatic rotation
    // is replaced when it signs.
    manual.sign_ed25519(&descriptor, b"payload").expect("sign");
    assert_eq!(
        manual.public_ed25519(&descriptor).expect("public"),
        original
    );
    automatic
        .sign_ed25519(&descriptor, b"payload")
        .expect("sign");
    assert_ne!(
        automatic.public_ed25519(&descriptor).expect("public"),
        original
    );
}

#[cfg(feature = "kms-pkcs11")]
#[test]
fn pkcs11_rotation_needs_an_approval_signed_for_rotation() {
    use crate::{ApprovalBundle, ApprovalSignature};

    let wrap_key = [7u8; 32];
    let _env = Pkcs11WrapEnv::install(&STANDARD.encode(wrap_key));
    let seed = [33u8; 32];
    let original = SigningKey::from_bytes(&seed).verifying_key().to_bytes();
    let approver = SigningKey::from_bytes(&[34u8; 32]);
    let locator = BackendLocator::new(BackendKind::Pkcs11, "pkcs-key");
    let descriptor = KeyDescriptor::new(locator.clone());
    let client = pkcs11_governed_client(&wrap_key, &seed, &approver, false);

    let approval = |operation: &str, signed_operation: &str| {
        let message = format!("{signed_operation}:pkcs-key");
        ApprovalBundle::new(
            operation,
            vec![ApprovalSignature::new(
                "approver",
                approver.sign(message.as_bytes()).to_bytes().to_vec(),
            )],
            None,
        )
    };
    // An approval that was signed for another operation does not authorise a rotation,
    // whether it is presented as it is or relabelled as a rotation.
    for bundle in [
        approval("kms.backup.local-store", "kms.backup.local-store"),
        approval("kms.rotate-ed25519", "kms.backup.local-store"),
    ] {
        assert!(matches!(
            client.rotate_ed25519_with_approvals(&locator, &bundle),
            Err(crate::KmsError::Approval(_))
        ));
    }
    assert_eq!(
        client.public_ed25519(&descriptor).expect("public"),
        original
    );
    client
        .rotate_ed25519_with_approvals(
            &locator,
            &approval("kms.rotate-ed25519", "kms.rotate-ed25519"),
        )
        .expect("approved rotation");
    assert_ne!(
        client.public_ed25519(&descriptor).expect("public"),
        original
    );
}
