use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::body::{to_bytes, Body};
use axum::extract::State;
use axum::http::{header, HeaderMap, Request, StatusCode};
use axum::routing::any;
use axum::{serve, Router};
use tower::util::ServiceExt;

use aunsorm_acme::{
    AccountContact, Ed25519AccountKey, KeyBinding, NewAccountRequest, NewOrderRequest,
    OrderIdentifier, ReplayNonce, REPLAY_NONCE_HEADER,
};
use aunsorm_core::{calibration::calib_from_text, clock::SecureClockSnapshot};
use aunsorm_jwt::{Audience, Claims, Ed25519KeyPair, Jwk};
use aunsorm_mdm::{DeviceCertificatePlan, DevicePlatform, DeviceRecord, PolicyDocument};
use base64::{
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
    Engine as _,
};
use hmac::{Hmac, Mac};
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use time::{Duration as TimeDuration, OffsetDateTime};
use url::Url;
use x509_parser::{
    certificate::X509Certificate, extensions::GeneralName, pem::parse_x509_pem, prelude::FromDer,
};

use tempfile::tempdir;

use crate::build_router;
use crate::config::{LedgerBackend, RevocationWebhookConfig, ServerConfig};
use crate::fabric::{
    canonical_challenge, FABRIC_POC_CHANNEL, FABRIC_POC_DID, FABRIC_POC_KEY_SEED,
    FABRIC_POC_METHOD_ID, FABRIC_POC_TRANSACTION_ID,
};
use crate::state::{debug_totp_for, MfaOutcome, ServerState};
use ed25519_dalek::Signer;
use rcgen::{
    CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, KeyPair,
    KeyUsagePurpose, SanType, PKCS_ED25519,
};
use tokio::net::TcpListener;
use tokio::sync::{oneshot, Mutex as AsyncMutex};
use tokio::time::timeout;

#[derive(Debug, Deserialize)]
struct TransparencyTree {
    domain: String,
    tree_head: String,
    latest_sequence: u64,
    #[serde(default)]
    transcript_hash: Option<String>,
    records: Vec<TransparencyTreeRecord>,
}

#[derive(Debug, Deserialize)]
struct TransparencyTreeRecord {
    sequence: u64,
    timestamp: u64,
    key_id: String,
    action: String,
}

#[derive(Debug, Deserialize)]
struct RandomNumberPayload {
    value: u64,
    min: u64,
    max: u64,
    entropy: String,
}

#[allow(dead_code)]
#[derive(Debug, Deserialize)]
struct CalibrationRangeBody {
    start: u16,
    end: u16,
    step: u16,
}

#[allow(dead_code)]
#[derive(Debug, Deserialize)]
struct CalibrationInspectBody {
    calibration_id: String,
    note_text: String,
    alpha_long: u16,
    alpha_short: u16,
    beta_long: u16,
    beta_short: u16,
    tau: u16,
    fingerprint: String,
    fingerprint_hex: String,
    ranges: Vec<CalibrationRangeBody>,
}

#[allow(dead_code)]
#[derive(Debug, Deserialize)]
struct CalibrationVerifyExpectationsBody {
    id: Option<String>,
    fingerprint_b64: Option<String>,
    fingerprint_hex: Option<String>,
}

#[allow(dead_code)]
#[derive(Debug, Deserialize)]
struct CalibrationVerifyResultsBody {
    id: Option<bool>,
    fingerprint_b64: Option<bool>,
    fingerprint_hex: Option<bool>,
}

#[allow(dead_code)]
#[derive(Debug, Deserialize)]
struct CalibrationVerifyBody {
    calibration_id: String,
    fingerprint_b64: String,
    fingerprint_hex: String,
    expectations: CalibrationVerifyExpectationsBody,
    results: CalibrationVerifyResultsBody,
}

#[derive(Debug, Deserialize)]
struct MediaTokenResponseBody {
    token: String,
    #[serde(rename = "roomId")]
    room_id: String,
    identity: String,
}

#[derive(Debug, Deserialize)]
struct JwtVerifyResponseBody {
    valid: bool,
    #[serde(default)]
    payload: Option<Value>,
    #[serde(default)]
    error: Option<String>,
}

#[allow(clippy::struct_field_names)]
#[derive(Debug, Deserialize)]
struct AcmeDirectoryPayload {
    #[serde(rename = "newNonce")]
    new_nonce: String,
    #[serde(rename = "newAccount")]
    new_account: String,
    #[serde(rename = "newOrder")]
    new_order: String,
}

#[derive(Debug, Deserialize)]
struct TestAccountResponseBody {
    status: String,
    contact: Vec<String>,
    #[serde(rename = "orders")]
    _orders: String,
    #[serde(rename = "termsOfServiceAgreed")]
    terms_of_service_agreed: bool,
    kid: String,
}

#[derive(Debug, Deserialize)]
struct TestOrderResponseBody {
    status: String,
    identifiers: Vec<TestOrderIdentifierBody>,
    authorizations: Vec<String>,
    finalize: String,
    #[serde(rename = "expires")]
    _expires: String,
    #[serde(rename = "notBefore")]
    _not_before: Option<String>,
    #[serde(rename = "notAfter")]
    _not_after: Option<String>,
    certificate: Option<String>,
}

#[derive(Debug, Deserialize)]
struct TestOrderIdentifierBody {
    #[serde(rename = "type")]
    ty: String,
    value: String,
}

#[derive(Debug, Deserialize)]
struct AcmeProblemResponse {
    #[serde(rename = "type")]
    problem_type: String,
    detail: String,
    status: u16,
}

#[derive(Debug, Deserialize)]
struct RevokeCertResponseBody {
    status: String,
    #[serde(rename = "revokedAt", with = "time::serde::rfc3339")]
    revoked_at: OffsetDateTime,
    #[serde(default)]
    reason: Option<u8>,
}

#[derive(Debug, Deserialize)]
struct FabricVerificationResponse {
    did: String,
    verified: bool,
    controller: String,
    status: String,
    channel: String,
    #[serde(rename = "mspId")]
    msp_id: String,
    #[serde(rename = "ledger_anchor")]
    ledger_anchor: FabricLedgerAnchorResponse,
    #[serde(rename = "verification_method")]
    verification_method: FabricVerificationMethodResponse,
    service: Option<FabricVerificationServiceResponse>,
    audit: FabricVerificationAuditResponse,
}

#[allow(dead_code)]
#[derive(Debug, Deserialize)]
struct FabricLedgerAnchorResponse {
    #[serde(rename = "blockIndex")]
    block_index: u64,
    #[serde(rename = "blockHash")]
    block_hash: String,
    #[serde(rename = "transactionId")]
    transaction_id: String,
    #[serde(rename = "timestampMs")]
    timestamp_ms: u64,
}

#[allow(dead_code)]
#[derive(Debug, Deserialize)]
struct FabricVerificationMethodResponse {
    id: String,
    #[serde(rename = "type")]
    ty: String,
    controller: String,
    #[serde(rename = "publicKeyBase64")]
    public_key_base64: String,
}

#[allow(dead_code)]
#[derive(Debug, Deserialize)]
struct FabricVerificationServiceResponse {
    id: String,
    #[serde(rename = "type")]
    ty: String,
    endpoint: String,
}

#[allow(dead_code)]
#[derive(Debug, Deserialize)]
struct FabricVerificationAuditResponse {
    challenge: String,
    #[serde(rename = "checkedAtMs")]
    checked_at_ms: u64,
    #[serde(rename = "clockSkewMs")]
    clock_skew_ms: u64,
}

const INTERNAL_SECRET_HEADER: &str = "x-aunsorm-internal-secret";
const TEST_INTERNAL_SECRET: &str = "test-internal-secret-0123456789abcdef";
const TEST_ANTARYON_SECRET: &str = "test-antaryon-secret-0123456789";

/// Ortak test ortamı: tüm testler aynı değerleri yazar (paralel çalışmada çakışma yok).
fn set_shared_test_env() {
    std::env::set_var("AUNSORM_INTERNAL_SECRET", TEST_INTERNAL_SECRET);
    std::env::set_var("AUNSORM_ANTARYON_CLIENT_SECRET", TEST_ANTARYON_SECRET);
}

fn test_seed() -> [u8; 32] {
    [7_u8; 32]
}

fn setup_state() -> Arc<ServerState> {
    setup_state_with_profile(false, None, None)
}

fn setup_state_with_profile(
    strict: bool,
    calibration_override: Option<String>,
    webhook: Option<RevocationWebhookConfig>,
) -> Arc<ServerState> {
    let config = test_config(strict, calibration_override, webhook);
    Arc::new(ServerState::try_new(config).expect("state"))
}

fn test_config(
    strict: bool,
    calibration_override: Option<String>,
    webhook: Option<RevocationWebhookConfig>,
) -> ServerConfig {
    const ROLE_BINDINGS_JSON: &str = r#"{"alice":["user","admin"],"client:demo-client":["service","user"],"client:webapp-123":["user"]}"#;
    const MFA_SECRETS_JSON: &str =
        r#"{"alice":{"secret":"YWRtaW4tc2hhcmVkLXNlY3JldC1vdHA=","digits":6}}"#;
    set_shared_test_env();
    let key = Ed25519KeyPair::from_seed("test", test_seed()).expect("seed");
    let now_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("time")
        .as_millis() as u64;
    let clock_snapshot = SecureClockSnapshot {
        authority_id: "ntp.test.aunsorm".to_owned(),
        authority_fingerprint_hex:
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_owned(),
        unix_time_ms: now_ms,
        stratum: 2,
        round_trip_ms: 8,
        dispersion_ms: 12,
        estimated_offset_ms: 4,
        signature_b64: "dGVzdC1jbG9jay1zaWc".to_owned(),
    };
    let (calibration, _) =
        calib_from_text(b"test-salt", "Test calibration for audit proof").expect("calibration");
    let calibration_fingerprint =
        calibration_override.unwrap_or_else(|| calibration.fingerprint_hex());
    let ledger = if strict {
        let dir = tempdir().expect("tempdir");
        #[allow(deprecated)]
        let path = dir.into_path().join("jti.sqlite");
        LedgerBackend::Sqlite(path)
    } else {
        LedgerBackend::Memory
    };
    if strict {
        std::env::set_var("AUNSORM_ROLE_BINDINGS", ROLE_BINDINGS_JSON);
        std::env::set_var("AUNSORM_MFA_SECRETS", MFA_SECRETS_JSON);
    }
    ServerConfig::new(
        "127.0.0.1:0".parse::<SocketAddr>().expect("addr"),
        "https://issuer",
        "aunsorm-audience",
        Duration::from_secs(600),
        strict,
        key,
        ledger,
        None,
        None,
        calibration_fingerprint,
        if strict {
            Duration::from_secs(30)
        } else {
            Duration::from_secs(300)
        },
        clock_snapshot,
        None,
        webhook,
        None,
    )
    .expect("config")
}

type WebhookSender = Arc<AsyncMutex<Option<oneshot::Sender<(HeaderMap, Vec<u8>)>>>>;

async fn webhook_sink_handler(
    State(sender): State<WebhookSender>,
    req: Request<Body>,
) -> StatusCode {
    let headers = req.headers().clone();
    let body = to_bytes(req.into_body(), usize::MAX)
        .await
        .map(|bytes| bytes.to_vec())
        .unwrap_or_default();
    let value = sender.lock().await.take();
    if let Some(ch) = value {
        let _ = ch.send((headers, body));
    }
    StatusCode::OK
}

async fn spawn_webhook_sink() -> (
    Url,
    oneshot::Receiver<(HeaderMap, Vec<u8>)>,
    tokio::task::JoinHandle<()>,
) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("listener");
    let addr = listener.local_addr().expect("addr");
    let (tx, rx) = oneshot::channel();
    let shared: WebhookSender = Arc::new(AsyncMutex::new(Some(tx)));
    let router = Router::new()
        .route("/", any(webhook_sink_handler))
        .with_state(shared);
    let handle = tokio::spawn(async move {
        if let Err(err) = serve(listener, router).await {
            eprintln!("webhook sink server error: {err}");
        }
    });
    let url = Url::parse(&format!("http://{}", addr)).expect("url");
    (url, rx, handle)
}

#[tokio::test]
async fn acme_directory_and_order_flow() {
    let state = setup_state();

    // Debug: test simple route first
    let app = build_router(&state);
    let health_response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/health")
                .body(Body::empty())
                .expect("health request"),
        )
        .await
        .expect("health response");
    eprintln!(
        "DEBUG: Health endpoint status: {}",
        health_response.status()
    );

    let body = to_bytes(health_response.into_body(), usize::MAX)
        .await
        .expect("health body");
    let health_json: Value = serde_json::from_slice(&body).expect("health json");
    assert_eq!(health_json["status"], "OK");
    assert_eq!(health_json["clock"]["status"], "ok");
    assert!(health_json["clock"]["refreshEnabled"].is_boolean());

    let app = build_router(&state);

    // Debug: test ACME directory specifically
    eprintln!("DEBUG: Attempting ACME directory...");

    // Directory discovery returns fully qualified endpoints.
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/acme/directory")
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("response");
    eprintln!(
        "DEBUG: ACME directory response status: {}",
        response.status()
    );
    assert_eq!(
        response.status(),
        StatusCode::OK,
        "ACME directory endpoint returned: {}",
        response.status()
    );
    let replay = response
        .headers()
        .get(REPLAY_NONCE_HEADER)
        .expect("nonce header present")
        .to_str()
        .expect("nonce str");
    assert!(!replay.is_empty(), "nonce must not be empty");
    let body = to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("body bytes");
    let directory: AcmeDirectoryPayload = serde_json::from_slice(&body).expect("directory json");
    assert_eq!(directory.new_nonce, state.acme().new_nonce_url().as_str());
    assert_eq!(
        directory.new_account,
        state.acme().new_account_url().as_str()
    );
    assert_eq!(directory.new_order, state.acme().new_order_url().as_str());

    // Fetch a nonce for new-account.
    let nonce_response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/acme/new-nonce")
                .body(Body::empty())
                .expect("nonce request"),
        )
        .await
        .expect("nonce response");
    assert_eq!(nonce_response.status(), StatusCode::OK);
    let account_nonce = nonce_response
        .headers()
        .get(REPLAY_NONCE_HEADER)
        .expect("nonce header")
        .to_str()
        .expect("nonce str");
    let account_nonce = ReplayNonce::parse(account_nonce).expect("valid nonce value");

    // Create a new account with Ed25519 key.
    let key = Ed25519AccountKey::from_seed([7_u8; 32]);
    let account_payload = NewAccountRequest::builder()
        .contact(AccountContact::email("security@example.com").expect("contact"))
        .terms_of_service_agreed(true)
        .build();
    let account_jws = key
        .sign_json(
            &account_payload,
            &account_nonce,
            state.acme().new_account_url(),
            KeyBinding::Jwk,
        )
        .expect("jws");
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/acme/new-account")
                .header(header::CONTENT_TYPE, "application/jose+json")
                .body(Body::from(
                    serde_json::to_vec(&account_jws).expect("serialize"),
                ))
                .expect("account request"),
        )
        .await
        .expect("account response");
    assert_eq!(response.status(), StatusCode::CREATED);
    let account_nonce = response
        .headers()
        .get(REPLAY_NONCE_HEADER)
        .expect("account nonce header")
        .to_str()
        .expect("nonce str")
        .to_owned();
    assert_ne!(account_nonce, "");
    let location = response
        .headers()
        .get(header::LOCATION)
        .expect("location header")
        .to_str()
        .expect("location str")
        .to_owned();
    let body = to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("account body");
    let account: TestAccountResponseBody = serde_json::from_slice(&body).expect("account json");
    assert_eq!(account.status, "valid");
    assert!(account.terms_of_service_agreed);
    assert_eq!(
        account.contact,
        vec!["mailto:security@example.com".to_string()]
    );
    assert_eq!(account.kid, location);

    let account_nonce_value = ReplayNonce::parse(account_nonce).expect("account nonce parse");
    let account_url = Url::parse(&location).expect("account url");
    let account_status_jws = key
        .sign_payload(
            &[],
            &account_nonce_value,
            &account_url,
            KeyBinding::Kid(&account.kid),
        )
        .expect("account status jws");
    let account_status_response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(account_url.path())
                .header(header::CONTENT_TYPE, "application/jose+json")
                .body(Body::from(
                    serde_json::to_vec(&account_status_jws).expect("serialize"),
                ))
                .expect("account status request"),
        )
        .await
        .expect("account status response");
    assert_eq!(account_status_response.status(), StatusCode::OK);
    let account_status_nonce = account_status_response
        .headers()
        .get(REPLAY_NONCE_HEADER)
        .expect("account status nonce header")
        .to_str()
        .expect("nonce str");
    assert_ne!(account_status_nonce, "");
    let account_status_body = to_bytes(account_status_response.into_body(), usize::MAX)
        .await
        .expect("account status body");
    let account_status: TestAccountResponseBody =
        serde_json::from_slice(&account_status_body).expect("account status json");
    assert_eq!(account_status.kid, location);
    assert_eq!(account_status.contact, account.contact);

    // Fetch another nonce for new-order.
    let nonce_response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/acme/new-nonce")
                .body(Body::empty())
                .expect("nonce request"),
        )
        .await
        .expect("nonce response");
    let order_nonce = nonce_response
        .headers()
        .get(REPLAY_NONCE_HEADER)
        .expect("order nonce header")
        .to_str()
        .expect("nonce str");
    let order_nonce = ReplayNonce::parse(order_nonce).expect("valid nonce value");

    let order_request = NewOrderRequest::builder()
        .identifier(OrderIdentifier::dns("example.com").expect("dns"))
        .build()
        .expect("order build");
    let order_jws = key
        .sign_json(
            &order_request,
            &order_nonce,
            state.acme().new_order_url(),
            KeyBinding::Kid(&account.kid),
        )
        .expect("order jws");

    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/acme/new-order")
                .header(header::CONTENT_TYPE, "application/jose+json")
                .body(Body::from(
                    serde_json::to_vec(&order_jws).expect("serialize"),
                ))
                .expect("order request"),
        )
        .await
        .expect("order response");
    assert_eq!(response.status(), StatusCode::CREATED);
    let order_nonce_header = response
        .headers()
        .get(REPLAY_NONCE_HEADER)
        .expect("order nonce header")
        .to_str()
        .expect("nonce str")
        .to_owned();
    assert_ne!(order_nonce_header, "");
    let order_location = response
        .headers()
        .get(header::LOCATION)
        .expect("location header")
        .to_str()
        .expect("location str")
        .to_owned();
    let order_url = Url::parse(&order_location).expect("order url");
    let body = to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("order body");
    let order: TestOrderResponseBody = serde_json::from_slice(&body).expect("order json");
    assert_eq!(order.status, "pending");
    assert_eq!(order.identifiers.len(), 1);
    assert_eq!(order.identifiers[0].ty, "dns");
    assert_eq!(order.identifiers[0].value, "example.com");
    assert_eq!(order.authorizations.len(), 1);
    assert!(order_location.contains("/acme/order/"));
    let finalize_endpoint = order.finalize.clone();
    assert!(order.certificate.is_none());

    let order_status_nonce = ReplayNonce::parse(order_nonce_header).expect("order nonce parse");
    let order_status_jws = key
        .sign_payload(
            &[],
            &order_status_nonce,
            &order_url,
            KeyBinding::Kid(&account.kid),
        )
        .expect("order status jws");
    let order_status_response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(order_url.path())
                .header(header::CONTENT_TYPE, "application/jose+json")
                .body(Body::from(
                    serde_json::to_vec(&order_status_jws).expect("serialize"),
                ))
                .expect("order status request"),
        )
        .await
        .expect("order status response");
    assert_eq!(order_status_response.status(), StatusCode::OK);
    let order_status_nonce_header = order_status_response
        .headers()
        .get(REPLAY_NONCE_HEADER)
        .expect("order status nonce header")
        .to_str()
        .expect("nonce str");
    assert_ne!(order_status_nonce_header, "");
    let order_status_body = to_bytes(order_status_response.into_body(), usize::MAX)
        .await
        .expect("order status body");
    let order_status: TestOrderResponseBody =
        serde_json::from_slice(&order_status_body).expect("order status json");
    assert_eq!(order_status.status, "pending");
    assert_eq!(order_status.identifiers.len(), 1);
    assert_eq!(order_status.finalize, finalize_endpoint);

    // Sahiplik kanıtlanmadan order sonlandırılamaz; kanıt HTTP uçlarından sunulur.
    let authz_url = Url::parse(&order.authorizations[0]).expect("authz url");
    let authz = acme_test_post(&app, &state, &key, &account.kid, &authz_url).await;
    let authz = aunsorm_acme::Authorization::from_json_value(authz).expect("authorization");
    assert_eq!(authz.challenges().len(), 2);
    let challenge = &authz.challenges()[0];
    acme_test_publish(&state, &key, challenge.token().expect("token"));
    let validated = acme_test_post(&app, &state, &key, &account.kid, challenge.url()).await;
    assert_eq!(validated["status"], "valid");
    assert_eq!(validated["type"], "http-01");
    let refreshed = acme_test_post(&app, &state, &key, &account.kid, &authz_url).await;
    assert_eq!(refreshed["status"], "valid");
    let ready = acme_test_post(&app, &state, &key, &account.kid, &order_url).await;
    assert_eq!(ready["status"], "ready");

    // Fetch nonce for finalize request.
    let nonce_response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/acme/new-nonce")
                .body(Body::empty())
                .expect("nonce request"),
        )
        .await
        .expect("nonce response");
    let finalize_nonce = nonce_response
        .headers()
        .get(REPLAY_NONCE_HEADER)
        .expect("finalize nonce header")
        .to_str()
        .expect("nonce str");
    let finalize_nonce = ReplayNonce::parse(finalize_nonce).expect("valid finalize nonce");

    // Build CSR covering the identifier.
    let mut params =
        CertificateParams::new(vec!["example.com".to_string()]).expect("certificate params");
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, "example.com");
    params.distinguished_name = dn;
    let key_pair = KeyPair::generate_for(&PKCS_ED25519).expect("csr key");
    let csr = params.serialize_request(&key_pair).expect("csr");
    let csr_b64 = URL_SAFE_NO_PAD.encode(csr.der().as_ref());

    let finalize_url = Url::parse(&finalize_endpoint).expect("finalize url");
    let finalize_payload = json!({ "csr": csr_b64 });
    let finalize_jws = key
        .sign_json(
            &finalize_payload,
            &finalize_nonce,
            &finalize_url,
            KeyBinding::Kid(&account.kid),
        )
        .expect("finalize jws");

    let finalize_response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(finalize_url.path())
                .header(header::CONTENT_TYPE, "application/jose+json")
                .body(Body::from(
                    serde_json::to_vec(&finalize_jws).expect("serialize"),
                ))
                .expect("finalize request"),
        )
        .await
        .expect("finalize response");
    assert_eq!(finalize_response.status(), StatusCode::OK);
    let finalize_nonce_header = finalize_response
        .headers()
        .get(REPLAY_NONCE_HEADER)
        .expect("nonce header")
        .to_str()
        .expect("nonce str")
        .to_owned();
    assert_ne!(finalize_nonce_header, "");
    let finalize_location = finalize_response
        .headers()
        .get(header::LOCATION)
        .expect("location header")
        .to_str()
        .expect("location str");
    assert_eq!(finalize_location, order_location);
    let body = to_bytes(finalize_response.into_body(), usize::MAX)
        .await
        .expect("finalize body");
    let finalized: TestOrderResponseBody = serde_json::from_slice(&body).expect("finalized json");
    assert_eq!(finalized.status, "valid");
    assert_eq!(finalized.finalize, finalize_endpoint);
    let order_id = order_location
        .trim_end_matches('/')
        .rsplit('/')
        .next()
        .expect("order id");
    let expected_certificate = format!("https://issuer/acme/cert/{order_id}");
    assert_eq!(
        finalized.certificate.as_deref(),
        Some(expected_certificate.as_str())
    );

    let finalize_nonce_value = ReplayNonce::parse(finalize_nonce_header).expect("finalize nonce");
    let order_refresh_jws = key
        .sign_payload(
            &[],
            &finalize_nonce_value,
            &order_url,
            KeyBinding::Kid(&account.kid),
        )
        .expect("order refresh jws");
    let order_refresh_response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(order_url.path())
                .header(header::CONTENT_TYPE, "application/jose+json")
                .body(Body::from(
                    serde_json::to_vec(&order_refresh_jws).expect("serialize"),
                ))
                .expect("order refresh request"),
        )
        .await
        .expect("order refresh response");
    assert_eq!(order_refresh_response.status(), StatusCode::OK);
    let order_refresh_body = to_bytes(order_refresh_response.into_body(), usize::MAX)
        .await
        .expect("order refresh body");
    let refreshed: TestOrderResponseBody =
        serde_json::from_slice(&order_refresh_body).expect("order refresh json");
    assert_eq!(refreshed.status, "valid");
    assert_eq!(refreshed.certificate, finalized.certificate);

    let certificate_response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(format!("/acme/cert/{order_id}"))
                .body(Body::empty())
                .expect("certificate request"),
        )
        .await
        .expect("certificate response");
    assert_eq!(certificate_response.status(), StatusCode::OK);
    let certificate_nonce = certificate_response
        .headers()
        .get(REPLAY_NONCE_HEADER)
        .expect("certificate nonce header")
        .to_str()
        .expect("nonce str");
    assert_ne!(certificate_nonce, "");
    let content_type = certificate_response
        .headers()
        .get(header::CONTENT_TYPE)
        .expect("content-type header")
        .to_str()
        .expect("content-type str");
    assert_eq!(content_type, "text/plain; charset=utf-8");
    let certificate_body = to_bytes(certificate_response.into_body(), usize::MAX)
        .await
        .expect("certificate body");
    let certificate_text = String::from_utf8(certificate_body.to_vec()).expect("pem text");
    let begin_markers = certificate_text
        .matches("-----BEGIN CERTIFICATE-----")
        .count();
    assert_eq!(
        begin_markers, 2,
        "chain should contain leaf and issuer certificates"
    );
    let (_, pem) = parse_x509_pem(certificate_text.as_bytes()).expect("leaf pem");
    let (_, leaf) = X509Certificate::from_der(&pem.contents).expect("leaf certificate");
    let san_extension = leaf
        .subject_alternative_name()
        .expect("subjectAltName lookup should succeed")
        .expect("san extension should exist");
    let names = &san_extension.value.general_names;
    assert!(names
        .iter()
        .any(|name| { matches!(name, GeneralName::DNSName(value) if *value == "example.com") }));

    let nonce_response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/acme/new-nonce")
                .body(Body::empty())
                .expect("nonce request"),
        )
        .await
        .expect("nonce response");
    let revoke_nonce = nonce_response
        .headers()
        .get(REPLAY_NONCE_HEADER)
        .expect("revoke nonce header")
        .to_str()
        .expect("nonce str");
    let revoke_nonce = ReplayNonce::parse(revoke_nonce).expect("revoke nonce parse");

    let certificate_b64 = URL_SAFE_NO_PAD.encode(&pem.contents);
    let revoke_payload = json!({
        "certificate": certificate_b64,
        "reason": 1u8,
    });
    let revoke_jws = key
        .sign_json(
            &revoke_payload,
            &revoke_nonce,
            state.acme().revoke_cert_url(),
            KeyBinding::Kid(&account.kid),
        )
        .expect("revoke jws");
    let revoke_response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/acme/revoke-cert")
                .header(header::CONTENT_TYPE, "application/jose+json")
                .body(Body::from(
                    serde_json::to_vec(&revoke_jws).expect("serialize"),
                ))
                .expect("revoke request"),
        )
        .await
        .expect("revoke response");
    assert_eq!(revoke_response.status(), StatusCode::OK);
    let revoke_nonce_header = revoke_response
        .headers()
        .get(REPLAY_NONCE_HEADER)
        .expect("revoke nonce header")
        .to_str()
        .expect("nonce str");
    assert_ne!(revoke_nonce_header, "");
    let revoke_body = to_bytes(revoke_response.into_body(), usize::MAX)
        .await
        .expect("revoke body");
    let revoke: RevokeCertResponseBody = serde_json::from_slice(&revoke_body).expect("revoke json");
    assert_eq!(revoke.status, "revoked");
    assert_eq!(revoke.reason, Some(1));
    assert!(revoke.revoked_at >= OffsetDateTime::now_utc() - TimeDuration::minutes(5));

    let revoked_fetch = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(format!("/acme/cert/{order_id}"))
                .body(Body::empty())
                .expect("revoked certificate request"),
        )
        .await
        .expect("revoked certificate response");
    assert_eq!(revoked_fetch.status(), StatusCode::UNAUTHORIZED);
    let revoked_problem = to_bytes(revoked_fetch.into_body(), usize::MAX)
        .await
        .expect("revoked problem body");
    let revoked_error: AcmeProblemResponse =
        serde_json::from_slice(&revoked_problem).expect("revoked problem json");
    assert_eq!(
        revoked_error.problem_type,
        "urn:ietf:params:acme:error:unauthorized"
    );
    assert_eq!(revoked_error.status, StatusCode::UNAUTHORIZED.as_u16());
    assert_ne!(revoked_error.detail, "");

    let nonce_response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/acme/new-nonce")
                .body(Body::empty())
                .expect("nonce request"),
        )
        .await
        .expect("nonce response");
    let retry_nonce = nonce_response
        .headers()
        .get(REPLAY_NONCE_HEADER)
        .expect("retry nonce header")
        .to_str()
        .expect("nonce str");
    let retry_nonce = ReplayNonce::parse(retry_nonce).expect("retry nonce parse");

    let second_revoke_jws = key
        .sign_json(
            &revoke_payload,
            &retry_nonce,
            state.acme().revoke_cert_url(),
            KeyBinding::Kid(&account.kid),
        )
        .expect("second revoke jws");
    let second_revoke = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/acme/revoke-cert")
                .header(header::CONTENT_TYPE, "application/jose+json")
                .body(Body::from(
                    serde_json::to_vec(&second_revoke_jws).expect("serialize"),
                ))
                .expect("second revoke request"),
        )
        .await
        .expect("second revoke response");
    assert_eq!(second_revoke.status(), StatusCode::OK);
    let second_body = to_bytes(second_revoke.into_body(), usize::MAX)
        .await
        .expect("second revoke body");
    let second_problem: AcmeProblemResponse =
        serde_json::from_slice(&second_body).expect("second revoke json");
    assert_eq!(
        second_problem.problem_type,
        "urn:ietf:params:acme:error:alreadyRevoked"
    );
    assert_eq!(second_problem.status, StatusCode::OK.as_u16());
    assert_ne!(second_problem.detail, "");
}

#[tokio::test]
async fn calibration_inspect_reports_cli_equivalent_payload() {
    let state = setup_state();
    let app = build_router(&state);
    let org_salt_b64 = STANDARD.encode(b"test-salt");
    let payload = json!({
        "org_salt": org_salt_b64,
        "calib_text": "Test calibration for audit proof",
    });

    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/calib/inspect")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(payload.to_string()))
                .expect("inspect request"),
        )
        .await
        .expect("inspect response");

    assert_eq!(response.status(), StatusCode::OK);

    let body = to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("body");
    let report: CalibrationInspectBody = serde_json::from_slice(&body).expect("inspect json");

    let (calibration, _) =
        calib_from_text(b"test-salt", "Test calibration for audit proof").expect("calibration");

    assert_eq!(report.calibration_id, calibration.id.as_str());
    assert_eq!(report.fingerprint_hex, calibration.fingerprint_hex());
    assert_eq!(report.fingerprint, calibration.fingerprint_b64());
    assert_eq!(report.ranges.len(), 5);
}

#[tokio::test]
async fn calibration_verify_accepts_matching_calibration() {
    let state = setup_state();
    let app = build_router(&state);
    let org_salt_b64 = STANDARD.encode(b"test-salt");
    let payload = json!({
        "org_salt": org_salt_b64,
        "calib_text": "Test calibration for audit proof",
    });

    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/calib/verify")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(payload.to_string()))
                .expect("verify request"),
        )
        .await
        .expect("verify response");

    assert_eq!(response.status(), StatusCode::OK);

    let body = to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("body");
    let report: CalibrationVerifyBody = serde_json::from_slice(&body).expect("verify json");

    let expected_hex = state.audit_proof_document().await.calibration_fingerprint;
    assert_eq!(
        report.expectations.fingerprint_hex.as_deref(),
        Some(expected_hex.as_str())
    );
    assert_eq!(report.results.fingerprint_hex, Some(true));
    assert_eq!(report.results.fingerprint_b64, Some(true));
}

#[tokio::test]
async fn calibration_verify_rejects_mismatch_in_strict_mode() {
    let state = setup_state_with_profile(true, None, None);
    let app = build_router(&state);
    let org_salt_b64 = STANDARD.encode(b"test-salt");
    let payload = json!({
        "org_salt": org_salt_b64,
        "calib_text": "Different calibration payload",
    });

    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/calib/verify")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(payload.to_string()))
                .expect("verify request"),
        )
        .await
        .expect("verify response");

    assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY);

    let body = to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("body");
    let report: CalibrationVerifyBody = serde_json::from_slice(&body).expect("verify json");

    assert_eq!(report.results.fingerprint_hex, Some(false));
    assert_eq!(report.results.fingerprint_b64, Some(false));
}

#[allow(clippy::too_many_lines)]
#[tokio::test]
async fn pkce_flow_succeeds() {
    let state = setup_state();
    let app = build_router(&state);
    let code_verifier = "correcthorsebatterystaplepkce-verifier-000000000000000000000";
    let digest = Sha256::digest(code_verifier.as_bytes());
    let code_challenge = URL_SAFE_NO_PAD.encode(digest);
    let begin_payload = json!({
        "subject": "alice",
        "client_id": "  demo-client  ",
        "redirect_uri": "https://app.example.com/callback",
        "state": "random-csrf-token-123",
        "scope": "read write",
        "code_challenge": code_challenge,
        "code_challenge_method": "S256"
    });
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/oauth/begin-auth")
                .header(INTERNAL_SECRET_HEADER, TEST_INTERNAL_SECRET)
                .header("content-type", "application/json")
                .body(Body::from(begin_payload.to_string()))
                .expect("request"),
        )
        .await
        .expect("response");
    assert_eq!(response.status(), StatusCode::OK);
    let body = to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("body");
    let begin: BeginAuthResponse = serde_json::from_slice(&body).expect("json");
    assert_eq!(begin.state.as_deref(), Some("random-csrf-token-123"));
    assert!(!begin.mfa_required);
    assert_eq!(begin.role, "user");

    let token_payload = json!({
        "grant_type": "authorization_code",
        "code": begin.code,
        "code_verifier": code_verifier,
        "client_id": "demo-client",
        "redirect_uri": "https://app.example.com/callback"
    });
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/oauth/token")
                .header("content-type", "application/json")
                .body(Body::from(token_payload.to_string()))
                .expect("request"),
        )
        .await
        .expect("response");
    assert_eq!(response.status(), StatusCode::OK);
    let body = to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("body");
    let token: TokenResponse = serde_json::from_slice(&body).expect("token");
    assert_eq!(token.token_type, "Bearer");
    assert_ne!(token.refresh_token, "");
    assert!(token.refresh_expires_in > 0);
    assert_eq!(token.role, "user");
    assert!(!token.mfa_verified);

    let introspect_payload = json!({ "token": token.access_token });
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/oauth/introspect")
                .header(INTERNAL_SECRET_HEADER, TEST_INTERNAL_SECRET)
                .header("content-type", "application/json")
                .body(Body::from(introspect_payload.to_string()))
                .expect("request"),
        )
        .await
        .expect("response");
    assert_eq!(response.status(), StatusCode::OK);
    let body = to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("body");
    let introspect: IntrospectResponse = serde_json::from_slice(&body).expect("introspect");
    assert!(introspect.active);
    assert_eq!(introspect.sub.as_deref(), Some("alice"));
    assert_eq!(introspect.client_id.as_deref(), Some("demo-client"));
    assert_eq!(introspect.scope.as_deref(), Some("read write"));
    assert_eq!(introspect.role.as_deref(), Some("user"));
    assert_eq!(introspect.mfa_verified, Some(false));

    let metrics_response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/metrics")
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("metrics");
    assert_eq!(metrics_response.status(), StatusCode::OK);
    let metrics_body = to_bytes(metrics_response.into_body(), usize::MAX)
        .await
        .expect("metrics body");
    let metrics_text = String::from_utf8(metrics_body.to_vec()).expect("metrics str");
    assert!(metrics_text.contains("# TYPE aunsorm_pending_auth_requests gauge"));
    assert!(metrics_text.contains("# TYPE aunsorm_active_tokens gauge"));
    assert!(metrics_text.contains("# TYPE aunsorm_sfu_contexts gauge"));
    assert!(metrics_text.contains("# TYPE aunsorm_mdm_registered_devices gauge"));

    let versioned_metrics_response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/v1/metrics")
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("versioned metrics");
    assert_eq!(versioned_metrics_response.status(), StatusCode::OK);
    let versioned_metrics_body = to_bytes(versioned_metrics_response.into_body(), usize::MAX)
        .await
        .expect("versioned metrics body");
    let versioned_metrics_text =
        String::from_utf8(versioned_metrics_body.to_vec()).expect("versioned metrics str");
    assert!(versioned_metrics_text.contains("# TYPE aunsorm_pending_auth_requests gauge"));
    assert!(versioned_metrics_text.contains("# TYPE aunsorm_active_tokens gauge"));
    assert!(versioned_metrics_text.contains("# TYPE aunsorm_sfu_contexts gauge"));
    assert!(versioned_metrics_text.contains("# TYPE aunsorm_mdm_registered_devices gauge"));

    let transparency_response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/oauth/transparency")
                .header(INTERNAL_SECRET_HEADER, TEST_INTERNAL_SECRET)
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("transparency");
    assert_eq!(transparency_response.status(), StatusCode::OK);
    let transparency_body = to_bytes(transparency_response.into_body(), usize::MAX)
        .await
        .expect("transparency body");
    let transparency: TransparencySnapshotResponse =
        serde_json::from_slice(&transparency_body).expect("transparency json");
    assert!(transparency.transcript_hash.is_some());
    assert!(transparency.entries.len() >= 2);
    assert!(matches!(
        transparency.entries.first().map(|entry| &entry.event),
        Some(TransparencyEventResponse::KeyPublished { .. })
    ));
    let last_hash = transparency.entries.last().map(|entry| entry.hash.clone());
    assert_eq!(last_hash, transparency.transcript_hash);
    let token_entry = transparency
        .entries
        .iter()
        .find(|entry| matches!(entry.event, TransparencyEventResponse::TokenIssued { .. }))
        .expect("token entry");
    let expected_subject_hash = URL_SAFE_NO_PAD.encode(Sha256::digest(b"alice"));
    match &token_entry.event {
        TransparencyEventResponse::TokenIssued {
            jti,
            subject_hash,
            audience,
            expires_at,
        } => {
            assert_eq!(jti, introspect.jti.as_ref().expect("jti"));
            assert_eq!(
                subject_hash.as_deref(),
                Some(expected_subject_hash.as_str())
            );
            assert_eq!(audience.as_deref(), Some("\"aunsorm-audience\""));
            assert_eq!(*expires_at, introspect.exp.expect("exp"));
        }
        TransparencyEventResponse::KeyPublished { .. } => panic!("unexpected event kind"),
        TransparencyEventResponse::MediaRecord { .. } => {
            panic!("media records are not expected in this smoke test")
        }
    }
}

#[tokio::test]
async fn admin_flow_requires_mfa() {
    let state = setup_state();
    let app = build_router(&state);
    let code_verifier = "admin-flow-super-secret-code-verifier-000000000000000000000000";
    let digest = Sha256::digest(code_verifier.as_bytes());
    let code_challenge = URL_SAFE_NO_PAD.encode(digest);
    let begin_payload = json!({
        "subject": "alice",
        "client_id": "demo-client",
        "redirect_uri": "https://app.example.com/callback",
        "role": "admin",
        "code_challenge": code_challenge,
        "code_challenge_method": "S256"
    });
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/oauth/begin-auth")
                .header(INTERNAL_SECRET_HEADER, TEST_INTERNAL_SECRET)
                .header("content-type", "application/json")
                .body(Body::from(begin_payload.to_string()))
                .expect("request"),
        )
        .await
        .expect("response");
    assert_eq!(response.status(), StatusCode::OK);
    let body = to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("body");
    let begin: BeginAuthResponse = serde_json::from_slice(&body).expect("json");
    assert!(begin.mfa_required);
    assert_eq!(begin.role, "admin");

    let now = SystemTime::now();
    let mfa_code = debug_totp_for(&state, "alice", now).expect("mfa code");
    let token_payload = json!({
        "grant_type": "authorization_code",
        "code": begin.code,
        "code_verifier": code_verifier,
        "client_id": "demo-client",
        "redirect_uri": "https://app.example.com/callback",
        "mfa_code": mfa_code,
    });
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/oauth/token")
                .header("content-type", "application/json")
                .body(Body::from(token_payload.to_string()))
                .expect("request"),
        )
        .await
        .expect("response");
    assert_eq!(response.status(), StatusCode::OK);
    let body = to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("body");
    let token: TokenResponse = serde_json::from_slice(&body).expect("token");
    assert_eq!(token.role, "admin");
    assert!(token.mfa_verified);

    let introspect_payload = json!({ "token": token.access_token });
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/oauth/introspect")
                .header(INTERNAL_SECRET_HEADER, TEST_INTERNAL_SECRET)
                .header("content-type", "application/json")
                .body(Body::from(introspect_payload.to_string()))
                .expect("request"),
        )
        .await
        .expect("response");
    assert_eq!(response.status(), StatusCode::OK);
    let body = to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("body");
    let introspect: IntrospectResponse = serde_json::from_slice(&body).expect("introspect");
    assert!(introspect.active);
    assert_eq!(introspect.role.as_deref(), Some("admin"));
    assert_eq!(introspect.mfa_verified, Some(true));
}

#[derive(Debug, Deserialize)]
struct DeviceEnrollmentEnvelope {
    device: DeviceRecord,
    policy: PolicyDocument,
    certificate: DeviceCertificatePlan,
}

#[derive(Debug, Deserialize)]
struct ErrorResponse {
    error: String,
    error_description: String,
}

#[tokio::test]
async fn mdm_registration_flow() {
    let state = setup_state();
    let app = build_router(&state);
    let payload = json!({
        "device_id": "mdm-device-1",
        "owner": "alice",
        "platform": "ios",
        "display_name": "Alice's iPhone"
    });
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/mdm/register")
                .header("content-type", "application/json")
                .body(Body::from(payload.to_string()))
                .expect("request"),
        )
        .await
        .expect("response");
    assert_eq!(response.status(), StatusCode::OK);
    let body = to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("body");
    let envelope: DeviceEnrollmentEnvelope = serde_json::from_slice(&body).expect("json");
    assert_eq!(envelope.device.device_id, "mdm-device-1");
    assert_eq!(envelope.device.owner, "alice");
    assert_eq!(envelope.policy.version, "2025.10-ios");
    assert_eq!(envelope.certificate.profile_name, "aunsorm-mdm-default");

    let conflict = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/mdm/register")
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({
                        "device_id": "mdm-device-1",
                        "owner": "alice",
                        "platform": "ios"
                    })
                    .to_string(),
                ))
                .expect("request"),
        )
        .await
        .expect("response");
    assert_eq!(conflict.status(), StatusCode::BAD_REQUEST);

    let policy = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/mdm/policy/ios")
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("policy");
    assert_eq!(policy.status(), StatusCode::OK);
    let policy_body = to_bytes(policy.into_body(), usize::MAX)
        .await
        .expect("policy body");
    let policy_doc: PolicyDocument = serde_json::from_slice(&policy_body).expect("policy json");
    assert_eq!(policy_doc.rules.len(), 3);

    let plan = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/mdm/cert-plan/mdm-device-1")
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("plan");
    assert_eq!(plan.status(), StatusCode::OK);
    let plan_body = to_bytes(plan.into_body(), usize::MAX)
        .await
        .expect("plan body");
    let plan_doc: DeviceCertificatePlan = serde_json::from_slice(&plan_body).expect("plan json");
    assert_eq!(plan_doc.device_id, "mdm-device-1");

    let missing_plan = app
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/mdm/cert-plan/unknown-device")
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("missing");
    assert_eq!(missing_plan.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn mdm_rejects_empty_identifiers() {
    let state = setup_state();
    let app = build_router(&state);

    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/mdm/register")
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({
                        "device_id": "   ",
                        "owner": "alice",
                        "platform": "ios"
                    })
                    .to_string(),
                ))
                .expect("request"),
        )
        .await
        .expect("response");
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let body = to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("body");
    let error: ErrorResponse = serde_json::from_slice(&body).expect("json");
    assert_eq!(error.error, "invalid_request");
    assert!(
        error
            .error_description
            .contains("device_id cannot be empty"),
        "unexpected error message: {}",
        error.error_description
    );

    let count = state.mdm_directory().device_count().expect("device count");
    assert_eq!(count, 0);
}

#[tokio::test]
async fn mdm_rejects_control_characters_in_platform() {
    let state = setup_state();
    let app = build_router(&state);

    let response = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/mdm/register")
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({
                        "device_id": "valid-device",
                        "owner": "alice",
                        "platform": "ios\u{0007}",
                        "display_name": "Alice test"
                    })
                    .to_string(),
                ))
                .expect("request"),
        )
        .await
        .expect("response");
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let body = to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("body");
    let error: ErrorResponse = serde_json::from_slice(&body).expect("json");
    assert_eq!(error.error, "invalid_request");
    assert!(
        error
            .error_description
            .contains("Platform contains control characters"),
        "unexpected error message: {}",
        error.error_description
    );
}

#[tokio::test]
async fn mdm_registration_trims_and_deduplicates_whitespace() {
    let state = setup_state();
    let app = build_router(&state);

    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/mdm/register")
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({
                        "device_id": "  mdm-device-2  ",
                        "owner": "  alice  ",
                        "platform": " ios ",
                        "display_name": "  Alice's tablet  "
                    })
                    .to_string(),
                ))
                .expect("request"),
        )
        .await
        .expect("response");

    assert_eq!(response.status(), StatusCode::OK);
    let body = to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("body");
    let enrollment: DeviceEnrollmentEnvelope = serde_json::from_slice(&body).expect("json");
    assert_eq!(enrollment.device.device_id, "mdm-device-2");
    assert_eq!(enrollment.device.owner, "alice");
    assert_eq!(enrollment.device.platform, DevicePlatform::Ios);
    assert_eq!(
        enrollment.device.display_name.as_deref(),
        Some("Alice's tablet")
    );

    let duplicate = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/mdm/register")
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({
                        "device_id": "mdm-device-2",
                        "owner": "alice",
                        "platform": "ios"
                    })
                    .to_string(),
                ))
                .expect("request"),
        )
        .await
        .expect("duplicate response");

    assert_eq!(duplicate.status(), StatusCode::BAD_REQUEST);
    let dup_body = to_bytes(duplicate.into_body(), usize::MAX)
        .await
        .expect("duplicate body");
    let error: ErrorResponse = serde_json::from_slice(&dup_body).expect("duplicate json");
    assert_eq!(error.error, "invalid_request");
    assert!(
        error
            .error_description
            .contains("Device already registered"),
        "unexpected error message: {}",
        error.error_description,
    );
}

#[tokio::test]
async fn mdm_policy_returns_not_found_for_unknown_platform() {
    let state = setup_state();
    let app = build_router(&state);

    let response = app
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/mdm/policy/unknown-os")
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("response");
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
    let body = to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("body");
    let error: ErrorResponse = serde_json::from_slice(&body).expect("json");
    assert_eq!(error.error, "not_found");
    assert!(
        error.error_description.contains("Platform not supported"),
        "unexpected error message: {}",
        error.error_description
    );
}

#[tokio::test]
async fn mdm_certificate_plan_rejects_blank_identifier() {
    let state = setup_state();
    let app = build_router(&state);

    let response = app
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/mdm/cert-plan/%20%20")
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("response");
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let body = to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("body");
    let error: ErrorResponse = serde_json::from_slice(&body).expect("json");
    assert_eq!(error.error, "invalid_request");
    assert!(
        error
            .error_description
            .contains("device_id cannot be empty"),
        "unexpected error message: {}",
        error.error_description
    );
}

#[tokio::test]
async fn transparency_endpoint_returns_snapshot() {
    let state = setup_state();
    let app = build_router(&state);
    let response = app
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/transparency/tree")
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("response");
    assert_eq!(response.status(), StatusCode::OK);
    let body = to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("body");
    let tree: TransparencyTree = serde_json::from_slice(&body).expect("json");
    assert_eq!(tree.domain, "aunsorm-server");
    let first = tree.records.first().expect("records");
    assert!(tree.latest_sequence >= first.sequence);
    assert_ne!(tree.tree_head, "");
    assert_eq!(first.key_id, "test");
    assert_eq!(first.action, "publish");
    assert!(first.timestamp > 0);
    let snapshot = state.transparency_tree_snapshot().await;
    // The response is the server's own log, not a fixed placeholder.
    assert_eq!(tree.tree_head, hex::encode(snapshot.head));
    assert_eq!(tree.latest_sequence, snapshot.latest_sequence());
    assert_eq!(tree.records.len(), snapshot.records.len());
    for (served, logged) in tree.records.iter().zip(&snapshot.records) {
        assert_eq!(served.sequence, logged.sequence);
        assert_eq!(served.timestamp, logged.timestamp);
        assert_eq!(served.key_id, logged.event.key_id);
        assert_eq!(served.action, logged.event.action.to_string());
    }
    let expected_hash = snapshot
        .transcript_hash()
        .expect("transcript hash")
        .map(hex::encode);
    assert_eq!(tree.transcript_hash, expected_hash);
}

async fn oauth_begin_code(app: &Router, code_challenge: &str) -> String {
    let payload = json!({
        "subject": "alice",
        "client_id": "demo-client",
        "redirect_uri": "https://app.example.com/callback",
        "code_challenge": code_challenge,
        "code_challenge_method": "S256"
    });
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/oauth/begin-auth")
                .header(INTERNAL_SECRET_HEADER, TEST_INTERNAL_SECRET)
                .header("content-type", "application/json")
                .body(Body::from(payload.to_string()))
                .expect("request"),
        )
        .await
        .expect("response");
    assert_eq!(response.status(), StatusCode::OK);
    let body = to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("body");
    let begin: BeginAuthResponse = serde_json::from_slice(&body).expect("json");
    begin.code
}

async fn oauth_redeem_code(
    app: &Router,
    code: &str,
    code_verifier: &str,
    client_id: &str,
    redirect_uri: &str,
) -> StatusCode {
    let payload = json!({
        "grant_type": "authorization_code",
        "code": code,
        "code_verifier": code_verifier,
        "client_id": client_id,
        "redirect_uri": redirect_uri
    });
    app.clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/oauth/token")
                .header("content-type", "application/json")
                .body(Body::from(payload.to_string()))
                .expect("request"),
        )
        .await
        .expect("response")
        .status()
}

#[tokio::test]
async fn authorization_code_is_single_use_and_bound_to_its_request() {
    const REDIRECT: &str = "https://app.example.com/callback";
    let state = setup_state();
    let app = build_router(&state);
    let verifier = "correcthorsebatterystaplepkce-verifier-000000000000000000000";
    let other_verifier = "another-verifier-that-is-long-enough-to-be-accepted-0000000";
    let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));

    // The code is redeemed once; a second presentation is refused.
    let code = oauth_begin_code(&app, &challenge).await;
    assert_eq!(
        oauth_redeem_code(&app, &code, verifier, "demo-client", REDIRECT).await,
        StatusCode::OK
    );
    assert_eq!(
        oauth_redeem_code(&app, &code, verifier, "demo-client", REDIRECT).await,
        StatusCode::BAD_REQUEST
    );

    // A verifier that does not match the challenge is refused, and the attempt spends the
    // code: whoever intercepted it cannot keep guessing.
    let code = oauth_begin_code(&app, &challenge).await;
    assert_eq!(
        oauth_redeem_code(&app, &code, other_verifier, "demo-client", REDIRECT).await,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        oauth_redeem_code(&app, &code, verifier, "demo-client", REDIRECT).await,
        StatusCode::BAD_REQUEST
    );

    // Another client cannot redeem the code.
    let code = oauth_begin_code(&app, &challenge).await;
    assert_eq!(
        oauth_redeem_code(&app, &code, verifier, "webapp-123", REDIRECT).await,
        StatusCode::UNAUTHORIZED
    );

    // Nor can it be redeemed for a different redirect URI, even a registered one.
    let code = oauth_begin_code(&app, &challenge).await;
    assert_eq!(
        oauth_redeem_code(
            &app,
            &code,
            verifier,
            "demo-client",
            "https://demo.example.com/oauth/callback"
        )
        .await,
        StatusCode::BAD_REQUEST
    );
}

#[tokio::test]
async fn reject_non_s256_method() {
    let state = setup_state();
    let app = build_router(&state);
    let begin_payload = json!({
        "client_id": "demo-client",
        "redirect_uri": "https://app.example.com/callback",
        "code_challenge": "abcd",
        "code_challenge_method": "plain"
    });
    let response = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/oauth/begin-auth")
                .header(INTERNAL_SECRET_HEADER, TEST_INTERNAL_SECRET)
                .header("content-type", "application/json")
                .body(Body::from(begin_payload.to_string()))
                .expect("request"),
        )
        .await
        .expect("response");
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn revoke_refresh_token_prevents_reuse() {
    let state = setup_state();
    let app = build_router(&state);
    let code_verifier = "oauth-refresh-revoke-verifier-aaaaaaaaaaaaaaaaaa";
    let digest = Sha256::digest(code_verifier.as_bytes());
    let code_challenge = URL_SAFE_NO_PAD.encode(digest);
    let begin_payload = json!({
        "subject": "alice",
        "client_id": "demo-client",
        "redirect_uri": "https://app.example.com/callback",
        "code_challenge": code_challenge,
        "code_challenge_method": "S256"
    });
    let begin_response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/oauth/begin-auth")
                .header(INTERNAL_SECRET_HEADER, TEST_INTERNAL_SECRET)
                .header("content-type", "application/json")
                .body(Body::from(begin_payload.to_string()))
                .expect("request"),
        )
        .await
        .expect("response");
    assert_eq!(begin_response.status(), StatusCode::OK);
    let begin_body = to_bytes(begin_response.into_body(), usize::MAX)
        .await
        .expect("begin body");
    let begin: BeginAuthResponse = serde_json::from_slice(&begin_body).expect("begin json");

    let token_payload = json!({
        "grant_type": "authorization_code",
        "code": begin.code,
        "code_verifier": code_verifier,
        "client_id": "demo-client",
        "redirect_uri": "https://app.example.com/callback"
    });
    let token_response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/oauth/token")
                .header("content-type", "application/json")
                .body(Body::from(token_payload.to_string()))
                .expect("token request"),
        )
        .await
        .expect("token response");
    assert_eq!(token_response.status(), StatusCode::OK);
    let token_body = to_bytes(token_response.into_body(), usize::MAX)
        .await
        .expect("token body");
    let token: TokenResponse = serde_json::from_slice(&token_body).expect("token json");

    let revoke_payload = json!({
        "token": token.refresh_token,
        "token_type_hint": "refresh_token"
    });
    let revoke_response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/oauth/revoke")
                .header("content-type", "application/json")
                .body(Body::from(revoke_payload.to_string()))
                .expect("revoke request"),
        )
        .await
        .expect("revoke response");
    assert_eq!(revoke_response.status(), StatusCode::OK);

    let refresh_payload = json!({
        "grant_type": "refresh_token",
        "refresh_token": token.refresh_token,
        "client_id": "demo-client"
    });
    let refresh_response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/oauth/token")
                .header("content-type", "application/json")
                .body(Body::from(refresh_payload.to_string()))
                .expect("refresh request"),
        )
        .await
        .expect("refresh response");
    assert_eq!(refresh_response.status(), StatusCode::BAD_REQUEST);
    let refresh_body = to_bytes(refresh_response.into_body(), usize::MAX)
        .await
        .expect("refresh body");
    let refresh_error: ApiErrorBody =
        serde_json::from_slice(&refresh_body).expect("refresh error json");
    assert_eq!(refresh_error.error, "invalid_grant");
    assert_eq!(
        refresh_error.error_description,
        "Refresh token geçersiz veya süresi dolmuş"
    );

    let introspect_payload = json!({ "token": token.access_token });
    let introspect_response = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/oauth/introspect")
                .header(INTERNAL_SECRET_HEADER, TEST_INTERNAL_SECRET)
                .header("content-type", "application/json")
                .body(Body::from(introspect_payload.to_string()))
                .expect("introspect request"),
        )
        .await
        .expect("introspect response");
    assert_eq!(introspect_response.status(), StatusCode::OK);
    let introspect_body = to_bytes(introspect_response.into_body(), usize::MAX)
        .await
        .expect("introspect body");
    let introspect: IntrospectResponse =
        serde_json::from_slice(&introspect_body).expect("introspect json");
    assert!(introspect.active);
}

#[tokio::test]
async fn revoke_endpoint_emits_signed_webhook() {
    let (endpoint, receiver, handle) = spawn_webhook_sink().await;
    let secret = "test-webhook-secret-0123456789abcdef".repeat(2);
    let webhook_cfg =
        RevocationWebhookConfig::new(endpoint.clone(), secret.clone(), Duration::from_millis(750))
            .expect("webhook config");
    let state = setup_state_with_profile(false, None, Some(webhook_cfg));
    let app = build_router(&state);

    let code_verifier = "oauth-webhook-verifier-aaaaaaaaaaaaaaaaaaaa";
    let digest = Sha256::digest(code_verifier.as_bytes());
    let code_challenge = URL_SAFE_NO_PAD.encode(digest);
    let begin_payload = json!({
        "subject": "alice",
        "client_id": "demo-client",
        "redirect_uri": "https://app.example.com/callback",
        "code_challenge": code_challenge,
        "code_challenge_method": "S256"
    });
    let begin_response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/oauth/begin-auth")
                .header(INTERNAL_SECRET_HEADER, TEST_INTERNAL_SECRET)
                .header("content-type", "application/json")
                .body(Body::from(begin_payload.to_string()))
                .expect("begin request"),
        )
        .await
        .expect("begin response");
    assert_eq!(begin_response.status(), StatusCode::OK);
    let begin_body = to_bytes(begin_response.into_body(), usize::MAX)
        .await
        .expect("begin body");
    let begin: BeginAuthResponse = serde_json::from_slice(&begin_body).expect("begin json");

    let token_payload = json!({
        "grant_type": "authorization_code",
        "code": begin.code,
        "code_verifier": code_verifier,
        "client_id": "demo-client",
        "redirect_uri": "https://app.example.com/callback"
    });
    let token_response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/oauth/token")
                .header("content-type", "application/json")
                .body(Body::from(token_payload.to_string()))
                .expect("token request"),
        )
        .await
        .expect("token response");
    assert_eq!(token_response.status(), StatusCode::OK);
    let token_body = to_bytes(token_response.into_body(), usize::MAX)
        .await
        .expect("token body");
    let token: TokenResponse = serde_json::from_slice(&token_body).expect("token json");

    let revoke_payload = json!({
        "token": token.refresh_token,
        "token_type_hint": "refresh_token"
    });
    let revoke_response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/oauth/revoke")
                .header("content-type", "application/json")
                .body(Body::from(revoke_payload.to_string()))
                .expect("revoke request"),
        )
        .await
        .expect("revoke response");
    assert_eq!(revoke_response.status(), StatusCode::OK);

    let (headers, body) = timeout(Duration::from_secs(5), receiver)
        .await
        .expect("webhook timeout")
        .expect("webhook payload");
    handle.abort();
    let payload: Value = serde_json::from_slice(&body).expect("webhook json");
    assert_eq!(payload["event"], "token.revoked");
    assert_eq!(
        payload["revocation"]["tokenType"].as_str(),
        Some("refresh_token")
    );
    assert_eq!(payload["revocation"]["revoked"], true);
    assert_eq!(
        payload["revocation"]["clientId"].as_str(),
        Some("demo-client")
    );
    let client_context = payload["revocation"]["client"]
        .as_object()
        .expect("client context");
    assert_eq!(
        client_context.get("id").and_then(Value::as_str),
        Some("demo-client")
    );
    assert_eq!(
        client_context.get("subject").and_then(Value::as_str),
        Some("alice")
    );
    assert_eq!(
        client_context.get("role").and_then(Value::as_str),
        Some("user")
    );
    assert!(client_context
        .get("scope")
        .is_none_or(|value| value.is_null()));
    assert_eq!(
        client_context.get("mfaVerified").and_then(Value::as_bool),
        Some(false)
    );
    let token_hash = payload["revocation"]["tokenHash"].as_str().expect("hash");
    assert_eq!(token_hash.len(), 64);
    assert_eq!(payload["timestampMs"], payload["revocation"]["revokedAtMs"]);

    let signature_header = headers
        .get("Aunsorm-Signature")
        .and_then(|value| value.to_str().ok())
        .expect("signature header");
    let mut timestamp = None;
    let mut nonce = None;
    let mut signature = None;
    for part in signature_header.split(';') {
        if let Some((key, value)) = part.split_once('=') {
            match key {
                "t" => timestamp = Some(value.to_owned()),
                "nonce" => nonce = Some(value.to_owned()),
                "v1" => signature = Some(value.to_owned()),
                _ => {}
            }
        }
    }
    let timestamp = timestamp.expect("timestamp");
    assert_eq!(
        timestamp.parse::<u64>().expect("ts"),
        payload["timestampMs"].as_u64().expect("payload timestamp")
    );
    let nonce = nonce.expect("nonce");
    let received_signature = signature.expect("signature value");
    type TestHmac = Hmac<Sha256>;
    let mut mac = TestHmac::new_from_slice(secret.as_bytes()).expect("mac");
    let mut canonical = Vec::new();
    canonical.extend_from_slice(timestamp.as_bytes());
    canonical.push(b'.');
    canonical.extend_from_slice(nonce.as_bytes());
    canonical.push(b'.');
    canonical.extend_from_slice(&body);
    mac.update(&canonical);
    let expected_signature = hex::encode(mac.finalize().into_bytes());
    assert_eq!(received_signature, expected_signature);
}

#[tokio::test]
async fn revoke_access_token_includes_client_context() {
    let (endpoint, receiver, handle) = spawn_webhook_sink().await;
    let secret = "test-webhook-secret-abcdef0123456789".repeat(2);
    let webhook_cfg =
        RevocationWebhookConfig::new(endpoint.clone(), secret, Duration::from_millis(750))
            .expect("webhook config");
    let state = setup_state_with_profile(false, None, Some(webhook_cfg));
    let app = build_router(&state);

    let code_verifier = "oauth-webhook-verifier-bbbbbbbbbbbbbbbbbbbb";
    let digest = Sha256::digest(code_verifier.as_bytes());
    let code_challenge = URL_SAFE_NO_PAD.encode(digest);
    let begin_payload = json!({
        "subject": "alice",
        "client_id": "demo-client",
        "redirect_uri": "https://app.example.com/callback",
        "code_challenge": code_challenge,
        "code_challenge_method": "S256",
        "scope": "read write"
    });
    let begin_response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/oauth/begin-auth")
                .header(INTERNAL_SECRET_HEADER, TEST_INTERNAL_SECRET)
                .header("content-type", "application/json")
                .body(Body::from(begin_payload.to_string()))
                .expect("begin request"),
        )
        .await
        .expect("begin response");
    assert_eq!(begin_response.status(), StatusCode::OK);
    let begin_body = to_bytes(begin_response.into_body(), usize::MAX)
        .await
        .expect("begin body");
    let begin: BeginAuthResponse = serde_json::from_slice(&begin_body).expect("begin json");

    let token_payload = json!({
        "grant_type": "authorization_code",
        "code": begin.code,
        "code_verifier": code_verifier,
        "client_id": "demo-client",
        "redirect_uri": "https://app.example.com/callback"
    });
    let token_response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/oauth/token")
                .header("content-type", "application/json")
                .body(Body::from(token_payload.to_string()))
                .expect("token request"),
        )
        .await
        .expect("token response");
    assert_eq!(token_response.status(), StatusCode::OK);
    let token_body = to_bytes(token_response.into_body(), usize::MAX)
        .await
        .expect("token body");
    let token: TokenResponse = serde_json::from_slice(&token_body).expect("token json");

    let revoke_payload = json!({
        "token": token.access_token,
        "token_type_hint": "access_token"
    });
    let revoke_response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/oauth/revoke")
                .header("content-type", "application/json")
                .body(Body::from(revoke_payload.to_string()))
                .expect("revoke request"),
        )
        .await
        .expect("revoke response");
    assert_eq!(revoke_response.status(), StatusCode::OK);

    let (_headers, body) = timeout(Duration::from_secs(5), receiver)
        .await
        .expect("webhook timeout")
        .expect("webhook payload");
    handle.abort();

    let payload: Value = serde_json::from_slice(&body).expect("webhook json");
    assert_eq!(payload["event"], "token.revoked");
    assert_eq!(
        payload["revocation"]["tokenType"].as_str(),
        Some("access_token")
    );
    assert_eq!(payload["revocation"]["revoked"], true);
    assert_eq!(
        payload["revocation"]["clientId"].as_str(),
        Some("demo-client")
    );
    let client_context = payload["revocation"]["client"]
        .as_object()
        .expect("client context");
    assert_eq!(
        client_context.get("id").and_then(Value::as_str),
        Some("demo-client")
    );
    assert_eq!(
        client_context.get("subject").and_then(Value::as_str),
        Some("alice")
    );
    assert_eq!(
        client_context.get("role").and_then(Value::as_str),
        Some("user")
    );
    assert_eq!(
        client_context.get("scope").and_then(Value::as_str),
        Some("read write")
    );
    assert_eq!(
        client_context.get("mfaVerified").and_then(Value::as_bool),
        Some(false)
    );
    let token_hash = payload["revocation"]["tokenHash"].as_str().expect("hash");
    assert_eq!(token_hash.len(), 64);
    assert_eq!(payload["timestampMs"], payload["revocation"]["revokedAtMs"]);
}

#[tokio::test]
async fn revoke_access_token_marks_introspection_inactive() {
    let state = setup_state();
    let app = build_router(&state);
    let code_verifier = "oauth-access-revoke-verifier-aaaaaaaaaaaaaaaaaaa";
    let digest = Sha256::digest(code_verifier.as_bytes());
    let code_challenge = URL_SAFE_NO_PAD.encode(digest);
    let begin_payload = json!({
        "subject": "alice",
        "client_id": "demo-client",
        "redirect_uri": "https://app.example.com/callback",
        "code_challenge": code_challenge,
        "code_challenge_method": "S256"
    });
    let begin_response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/oauth/begin-auth")
                .header(INTERNAL_SECRET_HEADER, TEST_INTERNAL_SECRET)
                .header("content-type", "application/json")
                .body(Body::from(begin_payload.to_string()))
                .expect("request"),
        )
        .await
        .expect("response");
    assert_eq!(begin_response.status(), StatusCode::OK);
    let begin_body = to_bytes(begin_response.into_body(), usize::MAX)
        .await
        .expect("begin body");
    let begin: BeginAuthResponse = serde_json::from_slice(&begin_body).expect("begin json");

    let token_payload = json!({
        "grant_type": "authorization_code",
        "code": begin.code,
        "code_verifier": code_verifier,
        "client_id": "demo-client",
        "redirect_uri": "https://app.example.com/callback"
    });
    let token_response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/oauth/token")
                .header("content-type", "application/json")
                .body(Body::from(token_payload.to_string()))
                .expect("token request"),
        )
        .await
        .expect("token response");
    assert_eq!(token_response.status(), StatusCode::OK);
    let token_body = to_bytes(token_response.into_body(), usize::MAX)
        .await
        .expect("token body");
    let token: TokenResponse = serde_json::from_slice(&token_body).expect("token json");

    let introspect_payload = json!({ "token": token.access_token });
    let introspect_response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/oauth/introspect")
                .header(INTERNAL_SECRET_HEADER, TEST_INTERNAL_SECRET)
                .header("content-type", "application/json")
                .body(Body::from(introspect_payload.to_string()))
                .expect("introspect request"),
        )
        .await
        .expect("introspect response");
    assert_eq!(introspect_response.status(), StatusCode::OK);
    let introspect_body = to_bytes(introspect_response.into_body(), usize::MAX)
        .await
        .expect("introspect body");
    let introspect: IntrospectResponse =
        serde_json::from_slice(&introspect_body).expect("introspect json");
    assert!(introspect.active);

    let revoke_payload = json!({
        "token": token.access_token,
        "token_type_hint": "access_token"
    });
    let revoke_response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/oauth/revoke")
                .header("content-type", "application/json")
                .body(Body::from(revoke_payload.to_string()))
                .expect("revoke request"),
        )
        .await
        .expect("revoke response");
    assert_eq!(revoke_response.status(), StatusCode::OK);

    let introspect_payload = json!({ "token": token.access_token });
    let introspect_response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/oauth/introspect")
                .header(INTERNAL_SECRET_HEADER, TEST_INTERNAL_SECRET)
                .header("content-type", "application/json")
                .body(Body::from(introspect_payload.to_string()))
                .expect("introspect request"),
        )
        .await
        .expect("introspect response");
    let introspect_status = introspect_response.status();
    let introspect_body = to_bytes(introspect_response.into_body(), usize::MAX)
        .await
        .expect("introspect body");
    if introspect_status == StatusCode::OK {
        let introspect: IntrospectResponse =
            serde_json::from_slice(&introspect_body).expect("introspect json");
        assert!(!introspect.active);
    } else {
        assert_eq!(introspect_status, StatusCode::BAD_REQUEST);
        let error: ApiErrorBody = serde_json::from_slice(&introspect_body).expect("error json");
        assert_eq!(error.error, "invalid_request");
        assert!(error.error_description.contains("Token doğrulanamadı"));
    }

    let refresh_payload = json!({
        "grant_type": "refresh_token",
        "refresh_token": token.refresh_token,
        "client_id": "demo-client"
    });
    let refresh_response = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/oauth/token")
                .header("content-type", "application/json")
                .body(Body::from(refresh_payload.to_string()))
                .expect("refresh request"),
        )
        .await
        .expect("refresh response");
    let refresh_status = refresh_response.status();
    let refresh_body = to_bytes(refresh_response.into_body(), usize::MAX)
        .await
        .expect("refresh body");
    assert!(
        (refresh_status == StatusCode::OK),
        "unexpected refresh error (status {}): {}",
        refresh_status,
        String::from_utf8_lossy(&refresh_body)
    );
    let refreshed: TokenResponse = serde_json::from_slice(&refresh_body).expect("refresh json");
    assert_ne!(refreshed.access_token, token.access_token);
}

#[tokio::test]
async fn reject_blank_identity_fields() {
    let state = setup_state();
    let app = build_router(&state);
    let verifier = "identity-verifier-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let digest = Sha256::digest(verifier.as_bytes());
    let code_challenge = URL_SAFE_NO_PAD.encode(digest);
    let payloads = vec![
        (
            "blank subject",
            json!({
                "subject": "   ",
                "client_id": "demo-client",
                "redirect_uri": "https://app.example.com/callback",
                "code_challenge": code_challenge.clone(),
                "code_challenge_method": "S256"
            }),
            "invalid_request",
        ),
        (
            "client_id with control characters",
            json!({
                "subject": "alice",
                "client_id": "\n\tdemo",
                "redirect_uri": "https://app.example.com/callback",
                "code_challenge": code_challenge.clone(),
                "code_challenge_method": "S256"
            }),
            "invalid_request",
        ),
        (
            "subject with control characters",
            json!({
                "subject": "alice\u{0007}",
                "client_id": "demo-client",
                "redirect_uri": "https://app.example.com/callback",
                "code_challenge": code_challenge.clone(),
                "code_challenge_method": "S256"
            }),
            "invalid_request",
        ),
        (
            "blank client_id",
            json!({
                "subject": "alice",
                "client_id": "   ",
                "redirect_uri": "https://app.example.com/callback",
                "code_challenge": code_challenge.clone(),
                "code_challenge_method": "S256"
            }),
            "invalid_request",
        ),
        (
            "blank redirect",
            json!({
                "client_id": "demo-client",
                "redirect_uri": "   ",
                "code_challenge": code_challenge,
                "code_challenge_method": "S256"
            }),
            "invalid_redirect_uri",
        ),
    ];

    for (case, payload, expected_error) in payloads {
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/oauth/begin-auth")
                    .header(INTERNAL_SECRET_HEADER, TEST_INTERNAL_SECRET)
                    .header("content-type", "application/json")
                    .body(Body::from(payload.to_string()))
                    .expect("request"),
            )
            .await
            .expect("response");
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        let body = to_bytes(response.into_body(), usize::MAX)
            .await
            .expect("body");
        let error: ApiErrorBody = serde_json::from_slice(&body).expect("error json");
        assert_eq!(error.error, expected_error, "case: {case}");
    }
}

#[tokio::test]
async fn reject_unregistered_redirect_uri() {
    let state = setup_state();
    let app = build_router(&state);
    let verifier = "identity-verifier-redirect-check-aaaaaaaaaaaaaaaaaaaa";
    let digest = Sha256::digest(verifier.as_bytes());
    let code_challenge = URL_SAFE_NO_PAD.encode(digest);
    let payload = json!({
        "subject": "alice",
        "client_id": "demo-client",
        "redirect_uri": "https://malicious.example.com/callback",
        "code_challenge": code_challenge,
        "code_challenge_method": "S256"
    });
    let response = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/oauth/begin-auth")
                .header(INTERNAL_SECRET_HEADER, TEST_INTERNAL_SECRET)
                .header("content-type", "application/json")
                .body(Body::from(payload.to_string()))
                .expect("request"),
        )
        .await
        .expect("response");
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let body = to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("body");
    let error: ApiErrorBody = serde_json::from_slice(&body).expect("error json");
    assert_eq!(error.error, "invalid_redirect_uri");
    assert!(error.error_description.contains("yetkili değil"));
}

#[tokio::test]
async fn reject_scope_outside_registration() {
    let state = setup_state();
    let app = build_router(&state);
    let verifier = "identity-verifier-scope-check-aaaaaaaaaaaaaaaaaaaaaa";
    let digest = Sha256::digest(verifier.as_bytes());
    let code_challenge = URL_SAFE_NO_PAD.encode(digest);
    let payload = json!({
        "subject": "alice",
        "client_id": "demo-client",
        "redirect_uri": "https://app.example.com/callback",
        "scope": "read delete",
        "code_challenge": code_challenge,
        "code_challenge_method": "S256"
    });
    let response = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/oauth/begin-auth")
                .header(INTERNAL_SECRET_HEADER, TEST_INTERNAL_SECRET)
                .header("content-type", "application/json")
                .body(Body::from(payload.to_string()))
                .expect("request"),
        )
        .await
        .expect("response");
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let body = to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("body");
    let error: ApiErrorBody = serde_json::from_slice(&body).expect("error json");
    assert_eq!(error.error, "invalid_scope");
    assert!(error.error_description.contains("delete"));
}

#[tokio::test]
async fn sfu_context_flow() {
    let state = setup_state();
    let app = build_router(&state);
    let create_payload = json!({
        "room_id": "zasian-room",
        "participant": "bob",
        "enable_e2ee": true
    });
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/sfu/context")
                .header(INTERNAL_SECRET_HEADER, TEST_INTERNAL_SECRET)
                .header("content-type", "application/json")
                .body(Body::from(create_payload.to_string()))
                .expect("request"),
        )
        .await
        .expect("response");
    assert_eq!(response.status(), StatusCode::OK);
    let body = to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("body");
    let context: CreateSfuContextResponse = serde_json::from_slice(&body).expect("context json");
    assert!(context.expires_in > 0);
    assert_eq!(context.room_id, "zasian-room");
    assert_eq!(context.participant, "bob");
    let e2ee = context.e2ee.expect("e2ee");
    let key_bytes = URL_SAFE_NO_PAD.decode(&e2ee.key).expect("decode key");
    assert_eq!(key_bytes.len(), 32);
    let nonce_bytes = URL_SAFE_NO_PAD.decode(&e2ee.nonce).expect("decode nonce");
    assert_eq!(nonce_bytes.len(), 12);

    let step_payload = json!({ "context_id": context.context_id });
    let response = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/sfu/context/step")
                .header(INTERNAL_SECRET_HEADER, TEST_INTERNAL_SECRET)
                .header("content-type", "application/json")
                .body(Body::from(step_payload.to_string()))
                .expect("request"),
        )
        .await
        .expect("step response");
    assert_eq!(response.status(), StatusCode::OK);
    let body = to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("step body");
    let step: NextSfuStepResponse = serde_json::from_slice(&body).expect("step json");
    assert_eq!(step.context_id, context.context_id);
    assert_eq!(step.room_id, context.room_id);
    assert_eq!(step.participant, context.participant);
    assert_eq!(step.session_id, e2ee.session_id);
    assert!(step.message_no > e2ee.message_no);
    assert!(step.expires_in <= context.expires_in);
    let step_key = URL_SAFE_NO_PAD.decode(&step.key).expect("decode step key");
    assert_eq!(step_key.len(), 32);
    let step_nonce = URL_SAFE_NO_PAD
        .decode(&step.nonce)
        .expect("decode step nonce");
    assert_eq!(step_nonce.len(), 12);
}

#[tokio::test]
async fn sfu_context_step_rejects_unknown() {
    let state = setup_state();
    let app = build_router(&state);
    let payload = json!({ "context_id": "does-not-exist" });
    let response = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/sfu/context/step")
                .header(INTERNAL_SECRET_HEADER, TEST_INTERNAL_SECRET)
                .header("content-type", "application/json")
                .body(Body::from(payload.to_string()))
                .expect("request"),
        )
        .await
        .expect("response");
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn random_number_endpoint_returns_entropy() {
    let state = setup_state();
    let app = build_router(&state);

    // Test 1: Default range (0-100)
    let response = app
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/random/number")
                .header(INTERNAL_SECRET_HEADER, TEST_INTERNAL_SECRET)
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("response");
    assert_eq!(response.status(), StatusCode::OK);
    let (parts, body) = response.into_parts();
    let cache_control = parts
        .headers
        .get(header::CACHE_CONTROL)
        .expect("cache-control header");
    assert_eq!(cache_control, "no-store, no-cache, must-revalidate");
    let pragma = parts.headers.get(header::PRAGMA).expect("pragma header");
    assert_eq!(pragma, "no-cache");
    let expires = parts.headers.get(header::EXPIRES).expect("expires header");
    assert_eq!(expires, "0");
    let policy = parts
        .headers
        .get("x-aunsorm-rng-policy")
        .expect("rng policy header");
    assert_eq!(policy, "external-only");
    let body = to_bytes(body, usize::MAX).await.expect("body");
    let payload: RandomNumberPayload = serde_json::from_slice(&body).expect("random json");
    assert!((0..=100).contains(&payload.value));
    assert_eq!(payload.min, 0);
    assert_eq!(payload.max, 100);
    assert_eq!(payload.entropy.len(), 64);
    assert!(payload.entropy.chars().all(|ch| ch.is_ascii_hexdigit()));

    // Test 2: Custom range (15-5000)
    let app2 = build_router(&state);
    let response2 = app2
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/random/number?min=15&max=5000")
                .header(INTERNAL_SECRET_HEADER, TEST_INTERNAL_SECRET)
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("response");
    assert_eq!(response2.status(), StatusCode::OK);
    let (parts2, body2) = response2.into_parts();
    let cache_control2 = parts2
        .headers
        .get(header::CACHE_CONTROL)
        .expect("cache-control header");
    assert_eq!(cache_control2, "no-store, no-cache, must-revalidate");
    let pragma2 = parts2.headers.get(header::PRAGMA).expect("pragma header");
    assert_eq!(pragma2, "no-cache");
    let expires2 = parts2.headers.get(header::EXPIRES).expect("expires header");
    assert_eq!(expires2, "0");
    let policy2 = parts2
        .headers
        .get("x-aunsorm-rng-policy")
        .expect("rng policy header");
    assert_eq!(policy2, "external-only");
    let body2 = to_bytes(body2, usize::MAX).await.expect("body");
    let payload2: RandomNumberPayload = serde_json::from_slice(&body2).expect("random json");
    assert!((15..=5000).contains(&payload2.value));
    assert_eq!(payload2.min, 15);
    assert_eq!(payload2.max, 5000);

    // Test 3: Invalid range (min > max)
    let app3 = build_router(&state);
    let response3 = app3
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/random/number?min=100&max=50")
                .header(INTERNAL_SECRET_HEADER, TEST_INTERNAL_SECRET)
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("response");
    assert_eq!(response3.status(), StatusCode::BAD_REQUEST);

    // Test 4: Range near u64::MAX
    let app4 = build_router(&setup_state());
    let high_min = u64::MAX - 10;
    let high_max = u64::MAX;
    let high_uri = format!("/random/number?min={high_min}&max={high_max}");
    let response4 = app4
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(&high_uri)
                .header(INTERNAL_SECRET_HEADER, TEST_INTERNAL_SECRET)
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("response");
    assert_eq!(response4.status(), StatusCode::OK);
    let (parts4, body4) = response4.into_parts();
    let cache_control4 = parts4
        .headers
        .get(header::CACHE_CONTROL)
        .expect("cache-control header");
    assert_eq!(cache_control4, "no-store, no-cache, must-revalidate");
    let pragma4 = parts4.headers.get(header::PRAGMA).expect("pragma header");
    assert_eq!(pragma4, "no-cache");
    let expires4 = parts4.headers.get(header::EXPIRES).expect("expires header");
    assert_eq!(expires4, "0");
    let policy4 = parts4
        .headers
        .get("x-aunsorm-rng-policy")
        .expect("rng policy header");
    assert_eq!(policy4, "external-only");
    let body4 = to_bytes(body4, usize::MAX).await.expect("body");
    let payload4: RandomNumberPayload = serde_json::from_slice(&body4).expect("random json");
    assert!((high_min..=high_max).contains(&payload4.value));
    assert_eq!(payload4.min, high_min);
    assert_eq!(payload4.max, high_max);
}

/// Smoke test: Random number distribution check (quick validation)
#[test]
fn random_distribution_smoke_test() {
    let state = setup_state();
    let samples: u64 = 1_000; // Smoke test - sadece 1K örnek
    let mut sum: u64 = 0;
    let mut min_value: u64 = u64::MAX;
    let mut max_value: u64 = 0;

    for _ in 0..samples {
        let draw = state.random_inclusive(1, 100);
        assert!((1..=100).contains(&draw), "Value out of range: {}", draw);
        sum += draw;
        min_value = min_value.min(draw);
        max_value = max_value.max(draw);
    }

    let sum_u32 = u32::try_from(sum).expect("sum within bounds");
    let samples_u32 = u32::try_from(samples).expect("samples within bounds");
    let mean = f64::from(sum_u32) / f64::from(samples_u32);
    let expected = 50.5_f64;
    let deviation = (mean - expected).abs();

    // Smoke test - sadece genel sınırları kontrol et
    assert!(
        min_value >= 1 && max_value <= 100,
        "Range check failed: min={min_value}, max={max_value}"
    );
    assert!(
        deviation < 5.0, // Gevşek tolerans - smoke test
        "Mean deviation too high: mean={mean}, expected={expected}, deviation={deviation}"
    );
}

#[tokio::test]
async fn fabric_did_verification_succeeds() {
    let state = setup_state();
    let app = build_router(&state);
    let document = state
        .fabric_registry()
        .document(FABRIC_POC_DID)
        .expect("fabric did");
    let anchor_hash_hex = document.anchor.block_hash_hex();
    let expected_controller = document.controller.clone();
    let expected_msp = document.msp_id.clone();
    let expected_tx = document.anchor.transaction_id.clone();
    let now = SystemTime::now().duration_since(UNIX_EPOCH).expect("time");
    let timestamp_ms = now
        .as_secs()
        .saturating_mul(1_000)
        .saturating_add(u64::from(now.subsec_millis()));
    let challenge = canonical_challenge(FABRIC_POC_DID, &anchor_hash_hex, timestamp_ms);
    let key_pair =
        Ed25519KeyPair::from_seed(FABRIC_POC_METHOD_ID, FABRIC_POC_KEY_SEED).expect("seed");
    let signature = key_pair.signing_key().sign(&challenge);
    let payload = json!({
        "did": FABRIC_POC_DID,
        "channel": FABRIC_POC_CHANNEL,
        "proof": {
            "challenge": URL_SAFE_NO_PAD.encode(&challenge),
            "signature": URL_SAFE_NO_PAD.encode(signature.to_bytes()),
            "block_hash": anchor_hash_hex,
            "transaction_id": FABRIC_POC_TRANSACTION_ID,
            "timestamp_ms": timestamp_ms,
        }
    });

    let response = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/blockchain/fabric/did/verify")
                .header("content-type", "application/json")
                .body(Body::from(payload.to_string()))
                .expect("request"),
        )
        .await
        .expect("response");
    assert_eq!(response.status(), StatusCode::OK);
    let body = to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("body");
    let verification: FabricVerificationResponse =
        serde_json::from_slice(&body).expect("verification json");
    assert!(verification.verified);
    assert_eq!(verification.did, FABRIC_POC_DID);
    assert_eq!(verification.controller, expected_controller);
    assert_eq!(verification.channel, FABRIC_POC_CHANNEL);
    assert_eq!(verification.msp_id, expected_msp);
    assert_eq!(verification.ledger_anchor.block_hash, anchor_hash_hex);
    assert_eq!(verification.ledger_anchor.transaction_id, expected_tx);
    assert!(verification.audit.clock_skew_ms <= 30_000);
    assert_eq!(
        verification.audit.challenge,
        URL_SAFE_NO_PAD.encode(&challenge)
    );
    assert_eq!(verification.status, "active");
    assert!(verification.service.is_some());
    assert!(verification.verification_method.public_key_base64.len() >= 40);
}

#[tokio::test]
async fn strict_mode_knows_no_proof_of_concept_did() {
    let state = setup_state_with_profile(true, None, None);
    assert!(state.fabric_registry().document(FABRIC_POC_DID).is_none());
}

#[tokio::test]
async fn fabric_did_verification_rejects_tampered_anchor() {
    let state = setup_state();
    let document = state
        .fabric_registry()
        .document(FABRIC_POC_DID)
        .expect("fabric did");
    let anchor_hash_hex = document.anchor.block_hash_hex();
    let now = SystemTime::now().duration_since(UNIX_EPOCH).expect("time");
    let timestamp_ms = now
        .as_secs()
        .saturating_mul(1_000)
        .saturating_add(u64::from(now.subsec_millis()));
    let challenge = canonical_challenge(FABRIC_POC_DID, &anchor_hash_hex, timestamp_ms);
    let key_pair =
        Ed25519KeyPair::from_seed(FABRIC_POC_METHOD_ID, FABRIC_POC_KEY_SEED).expect("seed");
    let signature = key_pair.signing_key().sign(&challenge);
    let mut tampered_hash = anchor_hash_hex.clone();
    if let Some(last) = tampered_hash.pop() {
        let replacement = if last == '0' { '1' } else { '0' };
        tampered_hash.push(replacement);
    }
    let payload = json!({
        "did": FABRIC_POC_DID,
        "channel": FABRIC_POC_CHANNEL,
        "proof": {
            "challenge": URL_SAFE_NO_PAD.encode(&challenge),
            "signature": URL_SAFE_NO_PAD.encode(signature.to_bytes()),
            "block_hash": tampered_hash,
            "transaction_id": FABRIC_POC_TRANSACTION_ID,
            "timestamp_ms": timestamp_ms,
        }
    });
    let app = build_router(&state);
    let response = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/blockchain/fabric/did/verify")
                .header("content-type", "application/json")
                .body(Body::from(payload.to_string()))
                .expect("request"),
        )
        .await
        .expect("response");
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let body = to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("body");
    let error: ApiErrorBody = serde_json::from_slice(&body).expect("error json");
    assert_eq!(error.error, "invalid_request");
    assert!(error
        .error_description
        .contains("block_hash ledger kaydıyla eşleşmiyor"));
}

#[tokio::test]
async fn jwt_verify_endpoint_accepts_valid_token() {
    let state = setup_state();
    let app = build_router(&state);

    let token_payload = json!({
        "roomId": "room-hall-1",
        "identity": "participant-42",
        "participantName": "Test User",
        "metadata": { "role": "speaker" }
    });

    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/security/generate-media-token")
                .header(INTERNAL_SECRET_HEADER, TEST_INTERNAL_SECRET)
                .header("content-type", "application/json")
                .body(Body::from(token_payload.to_string()))
                .expect("request"),
        )
        .await
        .expect("token response");
    assert_eq!(response.status(), StatusCode::OK);
    let body = to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("token body");
    let token_body: MediaTokenResponseBody = serde_json::from_slice(&body).expect("token json");
    assert_eq!(token_body.room_id, "room-hall-1");
    assert_eq!(token_body.identity, "participant-42");

    let verify_payload = json!({ "token": token_body.token });
    let verify_response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/security/jwt-verify")
                .header("content-type", "application/json")
                .body(Body::from(verify_payload.to_string()))
                .expect("verify request"),
        )
        .await
        .expect("verify response");
    assert_eq!(verify_response.status(), StatusCode::OK);
    let verify_body = to_bytes(verify_response.into_body(), usize::MAX)
        .await
        .expect("verify body");
    let verify: JwtVerifyResponseBody = serde_json::from_slice(&verify_body).expect("verify json");
    assert!(verify.valid);
    assert!(verify.error.is_none());
    let payload = verify.payload.expect("payload");
    let issued_at = payload
        .get("issuedAt")
        .and_then(serde_json::Value::as_u64)
        .expect("issuedAt claim");
    assert!(issued_at > 0);
    assert_eq!(
        payload.get("issuer").and_then(|value| value.as_str()),
        Some(state.issuer())
    );
    assert_eq!(
        payload.get("audience").and_then(|value| value.as_str()),
        Some("zasian-media")
    );
    assert_eq!(
        payload.get("subject").and_then(|value| value.as_str()),
        Some("participant-42")
    );
    // extras are now nested under "extras" object
    let extras = payload
        .get("extras")
        .and_then(|v| v.as_object())
        .expect("extras");
    assert_eq!(
        extras.get("roomId").and_then(|value| value.as_str()),
        Some("room-hall-1")
    );
    assert_eq!(
        extras
            .get("participantName")
            .and_then(|value| value.as_str()),
        Some("Test User")
    );
    assert!(payload
        .get("jwtId")
        .and_then(|value| value.as_str())
        .is_some());
}

#[tokio::test]
async fn jwt_verify_endpoint_reports_all_audiences() {
    let state = setup_state();
    let app = build_router(&state);

    let mut claims = Claims::new();
    claims.subject = Some("participant-multi-aud".to_string());
    claims.issuer = Some(state.issuer().to_owned());
    claims.audience = Some(Audience::Multiple(vec![
        "zasian-media".to_string(),
        "edge-ingest".to_string(),
        "aunsorm-cli".to_string(),
    ]));
    claims.set_issued_now();
    claims.set_expiration_from_now(state.token_ttl());
    claims.extras.insert(
        "roomId".to_string(),
        Value::String("room-multi-aud".to_string()),
    );

    let signer = state.signer().clone();
    let token = signer.sign(&mut claims).expect("token");
    let jti = claims.jwt_id.clone().expect("jti");
    let expiration = claims.expiration.expect("exp");
    state
        .record_token(
            &jti,
            expiration,
            claims.subject.as_deref(),
            Some("zasian-media"),
        )
        .await
        .expect("record token");

    let verify_payload = json!({ "token": token });
    let verify_response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/security/jwt-verify")
                .header("content-type", "application/json")
                .body(Body::from(verify_payload.to_string()))
                .expect("verify request"),
        )
        .await
        .expect("verify response");

    assert_eq!(verify_response.status(), StatusCode::OK);
    let verify_body = to_bytes(verify_response.into_body(), usize::MAX)
        .await
        .expect("verify body");
    let verify: JwtVerifyResponseBody = serde_json::from_slice(&verify_body).expect("verify json");
    assert!(verify.valid);
    let payload = verify.payload.expect("payload");
    assert_eq!(
        payload.get("audience").and_then(|value| value.as_str()),
        Some("zasian-media, edge-ingest, aunsorm-cli")
    );
}

#[tokio::test]
async fn jwt_verify_endpoint_accepts_bearer_prefix() {
    let state = setup_state();
    let app = build_router(&state);

    let token_payload = json!({
        "roomId": "room-bearer",
        "identity": "participant-99"
    });

    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/security/generate-media-token")
                .header(INTERNAL_SECRET_HEADER, TEST_INTERNAL_SECRET)
                .header("content-type", "application/json")
                .body(Body::from(token_payload.to_string()))
                .expect("token request"),
        )
        .await
        .expect("token response");
    assert_eq!(response.status(), StatusCode::OK);
    let body = to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("token body");
    let token_body: MediaTokenResponseBody = serde_json::from_slice(&body).expect("token json");

    let verify_payload = json!({
        "token": format!(" BEARER  {}", token_body.token)
    });

    let verify_response = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/security/jwt-verify")
                .header("content-type", "application/json")
                .body(Body::from(verify_payload.to_string()))
                .expect("verify request"),
        )
        .await
        .expect("verify response");

    assert_eq!(verify_response.status(), StatusCode::OK);
    let verify_body = to_bytes(verify_response.into_body(), usize::MAX)
        .await
        .expect("verify body");
    let verify: JwtVerifyResponseBody = serde_json::from_slice(&verify_body).expect("verify json");
    assert!(verify.valid);
    assert!(verify.error.is_none());
    let payload = verify.payload.expect("payload");
    assert_eq!(
        payload.get("audience").and_then(|value| value.as_str()),
        Some("zasian-media"),
    );
    assert_eq!(
        payload.get("subject").and_then(|value| value.as_str()),
        Some("participant-99"),
    );
}

#[tokio::test]
async fn jwt_verify_endpoint_rejects_tampered_token() {
    let state = setup_state();
    let app = build_router(&state);

    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/security/generate-media-token")
                .header(INTERNAL_SECRET_HEADER, TEST_INTERNAL_SECRET)
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({
                        "roomId": "room-compromised",
                        "identity": "intruder"
                    })
                    .to_string(),
                ))
                .expect("token request"),
        )
        .await
        .expect("token response");
    assert_eq!(response.status(), StatusCode::OK);
    let body = to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("token body");
    let token_body: MediaTokenResponseBody = serde_json::from_slice(&body).expect("token json");

    let mut tampered = token_body.token;
    let last = tampered.pop().expect("token char");
    let replacement = if last == 'A' { 'B' } else { 'A' };
    tampered.push(replacement);

    let verify_response = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/security/jwt-verify")
                .header("content-type", "application/json")
                .body(Body::from(json!({ "token": tampered }).to_string()))
                .expect("verify request"),
        )
        .await
        .expect("verify response");
    assert_eq!(verify_response.status(), StatusCode::OK);
    let verify_body = to_bytes(verify_response.into_body(), usize::MAX)
        .await
        .expect("verify body");
    let verify: JwtVerifyResponseBody = serde_json::from_slice(&verify_body).expect("verify json");
    assert!(!verify.valid);
    assert!(verify.payload.is_none());
    let error = verify.error.expect("error");
    assert!(error.contains("Invalid token"));
}

#[tokio::test]
async fn jwt_verify_endpoint_rejects_missing_token() {
    let state = setup_state();
    let app = build_router(&state);

    let verify_response = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/security/jwt-verify")
                .header("content-type", "application/json")
                .body(Body::from(json!({ "token": "   " }).to_string()))
                .expect("verify request"),
        )
        .await
        .expect("verify response");

    assert_eq!(verify_response.status(), StatusCode::OK);
    let verify_body = to_bytes(verify_response.into_body(), usize::MAX)
        .await
        .expect("verify body");
    let verify: JwtVerifyResponseBody = serde_json::from_slice(&verify_body).expect("verify json");
    assert!(!verify.valid);
    assert!(verify.payload.is_none());
    assert_eq!(verify.error.as_deref(), Some("Token is required"));
}

#[tokio::test]
async fn jwt_verify_endpoint_rejects_tokens_missing_jti() {
    let state = setup_state();
    let app = build_router(&state);

    let mut claims = Claims::new();
    claims.subject = Some("participant-007".to_string());
    claims.issuer = Some(state.issuer().to_owned());
    claims.audience = Some(Audience::Single("zasian-media".to_owned()));
    claims.set_issued_now();
    claims.set_expiration_from_now(state.token_ttl());
    claims.extras.insert(
        "roomId".to_string(),
        Value::String("room-missing-jti".to_string()),
    );

    let header = json!({
        "alg": "EdDSA",
        "typ": "JWT",
        "kid": state.signer().kid(),
    });
    let header_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header).expect("header json"));
    let payload_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&claims).expect("claims json"));
    let signing_input = format!("{header_b64}.{payload_b64}");

    let signing_key = Ed25519KeyPair::from_seed("test", test_seed()).expect("seed");
    let signature = signing_key.signing_key().sign(signing_input.as_bytes());
    let token = format!(
        "{signing_input}.{}",
        URL_SAFE_NO_PAD.encode(signature.to_bytes())
    );

    let verify_response = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/security/jwt-verify")
                .header("content-type", "application/json")
                .body(Body::from(json!({ "token": token }).to_string()))
                .expect("verify request"),
        )
        .await
        .expect("verify response");

    assert_eq!(verify_response.status(), StatusCode::OK);
    let verify_body = to_bytes(verify_response.into_body(), usize::MAX)
        .await
        .expect("verify body");
    let verify: JwtVerifyResponseBody = serde_json::from_slice(&verify_body).expect("verify json");
    assert!(!verify.valid);
    assert!(verify.payload.is_none());
    assert_eq!(verify.error.as_deref(), Some("Token missing jti claim"));
}

#[tokio::test]
async fn jwt_verify_endpoint_reports_temporal_claims() {
    let state = setup_state();
    let app = build_router(&state);

    let mut claims = Claims::new();
    claims.subject = Some("participant-temporal".to_string());
    claims.issuer = Some(state.issuer().to_owned());
    claims.audience = Some(Audience::Single("zasian-media".to_owned()));
    let issued_at = SystemTime::now();
    claims.issued_at = Some(issued_at);
    let not_before = issued_at + Duration::from_secs(5);
    claims.not_before = Some(not_before);
    claims.set_expiration_from_now(state.token_ttl());
    claims.extras.insert(
        "roomId".to_string(),
        Value::String("room-temporal".to_string()),
    );

    let signer = state.signer().clone();
    let token = signer.sign(&mut claims).expect("token");

    let jti = claims.jwt_id.clone().expect("jti");
    let expiration = claims.expiration.expect("exp");
    state
        .record_token(
            &jti,
            expiration,
            claims.subject.as_deref(),
            Some("zasian-media"),
        )
        .await
        .expect("record token");

    let verify_response = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/security/jwt-verify")
                .header("content-type", "application/json")
                .body(Body::from(json!({ "token": token }).to_string()))
                .expect("verify request"),
        )
        .await
        .expect("verify response");

    assert_eq!(verify_response.status(), StatusCode::OK);
    let verify_body = to_bytes(verify_response.into_body(), usize::MAX)
        .await
        .expect("verify body");
    let verify: JwtVerifyResponseBody = serde_json::from_slice(&verify_body).expect("verify json");
    assert!(verify.valid);
    let payload = verify.payload.expect("payload");

    let issued_at_value = payload
        .get("issuedAt")
        .and_then(serde_json::Value::as_u64)
        .expect("issuedAt field");
    let expected_issued_at = issued_at
        .duration_since(UNIX_EPOCH)
        .expect("iat epoch")
        .as_secs();
    assert_eq!(issued_at_value, expected_issued_at);

    let not_before_value = payload
        .get("notBefore")
        .and_then(serde_json::Value::as_u64)
        .expect("notBefore field");
    let expected_not_before = not_before
        .duration_since(UNIX_EPOCH)
        .expect("nbf epoch")
        .as_secs();
    assert_eq!(not_before_value, expected_not_before);
}

#[allow(dead_code)]
#[derive(Debug, Deserialize)]
struct BeginAuthResponse {
    code: String,
    #[serde(default)]
    state: Option<String>,
    expires_in: u64,
    #[serde(rename = "mfaRequired")]
    mfa_required: bool,
    role: String,
}

#[allow(dead_code)]
#[derive(Debug, Deserialize)]
struct TokenResponse {
    access_token: String,
    token_type: String,
    expires_in: u64,
    #[serde(rename = "refreshToken")]
    refresh_token: String,
    #[serde(rename = "refreshExpiresIn")]
    refresh_expires_in: u64,
    role: String,
    #[serde(rename = "mfaVerified")]
    mfa_verified: bool,
}

#[derive(Debug, Deserialize)]
struct ApiErrorBody {
    error: String,
    #[serde(rename = "error_description")]
    error_description: String,
}

#[allow(dead_code)]
#[derive(Debug, Deserialize)]
struct IntrospectResponse {
    active: bool,
    scope: Option<String>,
    client_id: Option<String>,
    username: Option<String>,
    token_type: Option<String>,
    exp: Option<u64>,
    iat: Option<u64>,
    iss: Option<String>,
    aud: Option<String>,
    sub: Option<String>,
    jti: Option<String>,
    role: Option<String>,
    #[serde(rename = "mfaVerified")]
    mfa_verified: Option<bool>,
}

#[allow(dead_code)]
#[derive(Debug, Deserialize)]
struct TransparencySnapshotResponse {
    transcript_hash: Option<String>,
    entries: Vec<TransparencyEntryResponse>,
}

#[allow(dead_code)]
#[derive(Debug, Deserialize)]
struct TransparencyEntryResponse {
    index: u64,
    timestamp: u64,
    event: TransparencyEventResponse,
    hash: String,
    #[serde(default)]
    previous_hash: Option<String>,
}

#[allow(dead_code)]
#[derive(Debug, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
enum TransparencyEventResponse {
    KeyPublished {
        jwk: Jwk,
    },
    TokenIssued {
        jti: String,
        #[serde(default)]
        subject_hash: Option<String>,
        #[serde(default)]
        audience: Option<String>,
        expires_at: u64,
    },
    MediaRecord {
        calibration_id: String,
        media_commitment_sha256: String,
        blockchain_tx_hash: String,
        #[serde(default)]
        blockchain_height: Option<u64>,
        #[serde(default)]
        media_profile: Option<String>,
    },
}

#[derive(Debug, Deserialize)]
struct CreateSfuContextResponse {
    context_id: String,
    room_id: String,
    participant: String,
    expires_in: u64,
    #[serde(default)]
    e2ee: Option<SfuE2eeEnvelope>,
}

#[derive(Debug, Deserialize)]
struct SfuE2eeEnvelope {
    session_id: String,
    message_no: u64,
    key: String,
    nonce: String,
}

#[derive(Debug, Deserialize)]
struct NextSfuStepResponse {
    context_id: String,
    room_id: String,
    participant: String,
    session_id: String,
    message_no: u64,
    key: String,
    nonce: String,
    expires_in: u64,
}

#[tokio::test]
async fn test_acme_service_debug() {
    let state = setup_state();
    println!("✓ State created successfully");

    let acme_service = state.acme();
    println!("✓ ACME service accessed successfully");

    let nonce_url = acme_service.new_nonce_url();
    println!("✓ Nonce URL: {}", nonce_url);
}

/// One endpoint of every group, and the service modes that serve it.
///
/// Every known mode has to match this table exactly, so a new mode cannot fall through to the
/// router that serves everything.
#[tokio::test]
async fn each_service_mode_serves_only_its_own_endpoints() {
    const OWNERS: [(&str, &str, &[&str]); 19] = [
        ("POST", "/oauth/begin-auth", &["auth-service"]),
        ("POST", "/oauth/token", &["auth-service"]),
        ("POST", "/oauth/revoke", &["auth-service"]),
        ("GET", "/oauth/transparency", &["auth-service"]),
        ("POST", "/sessions", &["gateway", "auth-service"]),
        (
            "POST",
            "/security/generate-media-token",
            &["gateway", "auth-service"],
        ),
        ("POST", "/security/jwt-verify", &["gateway", "auth-service"]),
        (
            "POST",
            "/security/encrypt",
            &["auth-service", "crypto-service"],
        ),
        (
            "POST",
            "/security/hmac-sign",
            &["gateway", "auth-service", "crypto-service"],
        ),
        ("POST", "/cli/jwt/verify", &["auth-service", "cli-gateway"]),
        ("GET", "/acme/directory", &["acme-service"]),
        ("POST", "/acme/new-order", &["acme-service"]),
        ("POST", "/mdm/register", &["mdm-service"]),
        ("POST", "/blockchain/media/record", &["blockchain-service"]),
        ("POST", "/id/generate", &["gateway", "id-service"]),
        ("POST", "/sfu/context", &["sfu-service", "e2ee-service"]),
        (
            "GET",
            "/random/number",
            &["gateway", "rng-service", "crypto-service"],
        ),
        ("GET", "/pqc/capabilities", &["gateway", "pqc-service"]),
        ("POST", "/calib/verify", &["gateway", "crypto-service"]),
    ];

    let state = setup_state();
    for mode in crate::routes::KNOWN_SERVICE_MODES {
        let app = crate::routes::build_router_for_service_mode(&state, false, Some(mode));
        for prefix in ["", "/v1"] {
            let served = |method: &'static str, path: &str| {
                let app = app.clone();
                let uri = format!("{prefix}{path}");
                async move {
                    // The opposite method tells a served path (405) from an absent one (404)
                    // without running its handler.
                    let probe = if method == "GET" { "DELETE" } else { "GET" };
                    let request = Request::builder()
                        .method(probe)
                        .uri(uri)
                        .header(INTERNAL_SECRET_HEADER, TEST_INTERNAL_SECRET)
                        .body(Body::empty())
                        .expect("request");
                    match app.oneshot(request).await.expect("response").status() {
                        StatusCode::METHOD_NOT_ALLOWED => true,
                        StatusCode::NOT_FOUND => false,
                        other => panic!("unexpected probe status {other}"),
                    }
                }
            };
            assert!(served("GET", "/health").await, "{mode} {prefix}/health");
            for (method, path, owners) in OWNERS {
                assert_eq!(
                    served(method, path).await,
                    owners.contains(&mode),
                    "{mode} {prefix}{path}"
                );
            }
        }
    }
}

#[tokio::test]
async fn retired_jwe_routes_reject_without_processing_a_body() {
    let state = setup_state();
    for mode in [None, Some("auth-service"), Some("e2ee-service")] {
        let app = crate::routes::build_router_for_service_mode(&state, false, mode);
        for prefix in ["", "/v1"] {
            for operation in ["encrypt", "decrypt"] {
                let path = format!("{prefix}/security/jwe/{operation}");
                let request = Request::builder()
                    .method("POST")
                    .uri(&path)
                    .header("content-type", "application/json")
                    .header(INTERNAL_SECRET_HEADER, TEST_INTERNAL_SECRET)
                    .body(Body::from("not valid JSON"))
                    .expect("request");
                let response = app.clone().oneshot(request).await.expect("response");
                assert_eq!(response.status(), StatusCode::GONE, "{mode:?} {path}");
                let body = to_bytes(response.into_body(), 2048).await.expect("body");
                let body: Value = serde_json::from_slice(&body).expect("json");
                assert_eq!(body["error"], "jwe_retired");
                assert_eq!(body.as_object().expect("error object").len(), 2);
            }
        }
    }
}

#[tokio::test]
async fn security_encrypt_decrypt_roundtrip() {
    let state = setup_state();
    let app = build_router(&state);

    let payload = URL_SAFE_NO_PAD.encode([1_u8, 2, 3, 4, 5, 6]);
    let key_material = URL_SAFE_NO_PAD.encode([7_u8; 32]);
    let encrypt_request = json!({
        "payload_b64": payload,
        "key_material": key_material,
        "session_id": "hd-session-1"
    });

    let encrypt_response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/security/encrypt")
                .header("content-type", "application/json")
                .body(Body::from(encrypt_request.to_string()))
                .expect("request"),
        )
        .await
        .expect("response");

    assert_eq!(encrypt_response.status(), StatusCode::CREATED);
    let encrypt_body = to_bytes(encrypt_response.into_body(), usize::MAX)
        .await
        .expect("body");
    let encrypted: Value = serde_json::from_slice(&encrypt_body).expect("json");
    assert_eq!(encrypted["algorithm"], "aes-256-gcm");
    assert!(encrypted["encrypted_payload_b64"].as_str().is_some());
    assert!(encrypted["iv_b64"].as_str().is_some());
    assert!(encrypted["auth_tag_b64"].as_str().is_some());

    let decrypt_request = json!({
        "encrypted_payload_b64": encrypted["encrypted_payload_b64"],
        "iv_b64": encrypted["iv_b64"],
        "auth_tag_b64": encrypted["auth_tag_b64"],
        "key_material": key_material,
        "session_id": "hd-session-1"
    });
    let decrypt_response = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/security/decrypt")
                .header("content-type", "application/json")
                .body(Body::from(decrypt_request.to_string()))
                .expect("request"),
        )
        .await
        .expect("response");

    assert_eq!(decrypt_response.status(), StatusCode::OK);
    let decrypt_body = to_bytes(decrypt_response.into_body(), usize::MAX)
        .await
        .expect("body");
    let decrypted: Value = serde_json::from_slice(&decrypt_body).expect("json");
    assert_eq!(decrypted["algorithm"], "aes-256-gcm");
    assert_eq!(decrypted["payload_b64"], payload);
}

#[tokio::test]
async fn security_decrypt_rejects_wrong_key() {
    let state = setup_state();
    let app = build_router(&state);

    let encrypt_request = json!({
        "payload_b64": URL_SAFE_NO_PAD.encode([9_u8, 8, 7, 6]),
        "key_material": URL_SAFE_NO_PAD.encode([5_u8; 32]),
        "session_id": "hd-session-2"
    });
    let encrypt_response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/security/encrypt")
                .header("content-type", "application/json")
                .body(Body::from(encrypt_request.to_string()))
                .expect("request"),
        )
        .await
        .expect("response");
    let encrypt_body = to_bytes(encrypt_response.into_body(), usize::MAX)
        .await
        .expect("body");
    let encrypted: Value = serde_json::from_slice(&encrypt_body).expect("json");

    let decrypt_request = json!({
        "encrypted_payload_b64": encrypted["encrypted_payload_b64"],
        "iv_b64": encrypted["iv_b64"],
        "auth_tag_b64": encrypted["auth_tag_b64"],
        "key_material": URL_SAFE_NO_PAD.encode([4_u8; 32]),
        "session_id": "hd-session-2"
    });
    let decrypt_response = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/security/decrypt")
                .header("content-type", "application/json")
                .body(Body::from(decrypt_request.to_string()))
                .expect("request"),
        )
        .await
        .expect("response");

    assert_eq!(decrypt_response.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
#[ignore = "pending /blockchain/media/record implementation"]
async fn blockchain_media_record_contract() {
    // Request: POST /blockchain/media/record with signed media session identifiers,
    //          ledger anchor hints, and transparency checksum fields generated by the
    //          Zasian bridge.
    // Response: 202 Accepted acknowledging ledger persistence, returning a JSON envelope
    //           with `recordId`, `ledgerAnchor`, and `nextPollAfter` fields for follow-up polling.
    todo!("Enable once blockchain media recording ledger is implemented");
}

// ── client_credentials grant (RFC 6749 §4.4) ─────────────────────────────────

#[tokio::test]
async fn client_credentials_grant_succeeds_with_correct_secret() {
    let state = setup_state();
    let app = build_router(&state);

    let payload = json!({
        "grant_type": "client_credentials",
        "client_id": "service-client",
        "client_secret": "aunsorm-service-secret"
    });
    let response = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/oauth/token")
                .header("content-type", "application/json")
                .body(Body::from(payload.to_string()))
                .expect("request"),
        )
        .await
        .expect("response");

    assert_eq!(response.status(), StatusCode::OK);
    let body = to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("body");
    let token_response: Value = serde_json::from_slice(&body).expect("json");

    assert!(
        token_response["access_token"].as_str().is_some(),
        "access_token must be present"
    );
    assert_eq!(token_response["token_type"], "Bearer");
    assert_eq!(token_response["mfaVerified"], false);
    assert_eq!(token_response["role"], "service");
}

#[tokio::test]
async fn client_credentials_grant_rejects_wrong_secret() {
    let state = setup_state();
    let app = build_router(&state);

    let payload = json!({
        "grant_type": "client_credentials",
        "client_id": "service-client",
        "client_secret": "wrong-secret"
    });
    let response = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/oauth/token")
                .header("content-type", "application/json")
                .body(Body::from(payload.to_string()))
                .expect("request"),
        )
        .await
        .expect("response");

    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn client_credentials_grant_rejects_client_without_secret() {
    // demo-client has no client_secret_hash configured, so client_credentials must fail.
    let state = setup_state();
    let app = build_router(&state);

    let payload = json!({
        "grant_type": "client_credentials",
        "client_id": "demo-client",
        "client_secret": "anything"
    });
    let response = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/oauth/token")
                .header("content-type", "application/json")
                .body(Body::from(payload.to_string()))
                .expect("request"),
        )
        .await
        .expect("response");

    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

// ── Mahzen M0: service caller auth, antaryon client, JWKS ────────────────────

async fn send_json(
    app: &Router,
    method: &str,
    uri: &str,
    body: Option<Value>,
    headers: &[(&str, &str)],
) -> (StatusCode, Value) {
    let mut builder = Request::builder().method(method).uri(uri);
    for (name, value) in headers {
        builder = builder.header(*name, *value);
    }
    if body.is_some() {
        builder = builder.header("content-type", "application/json");
    }
    let body = body.map_or_else(Body::empty, |json_body| Body::from(json_body.to_string()));
    let response = app
        .clone()
        .oneshot(builder.body(body).expect("request"))
        .await
        .expect("response");
    let status = response.status();
    let bytes = to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("body");
    let value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, value)
}

fn media_token_body() -> Value {
    json!({ "roomId": "antaryon-meydan", "identity": "antaryon:player:42" })
}

fn decode_claims(token: &str) -> Value {
    let payload = token.split('.').nth(1).expect("payload");
    serde_json::from_slice(&URL_SAFE_NO_PAD.decode(payload).expect("b64")).expect("claims")
}

async fn antaryon_token(
    app: &Router,
    extras: Value,
    scope: &str,
    secret: &str,
) -> (StatusCode, Value) {
    send_json(
        app,
        "POST",
        "/oauth/token",
        Some(json!({
            "grant_type": "client_credentials",
            "client_id": "antaryon",
            "client_secret": secret,
            "scope": scope,
            "extras": extras,
        })),
        &[],
    )
    .await
}

#[tokio::test]
async fn protected_endpoints_reject_anonymous_callers() {
    let state = setup_state();
    let app = build_router(&state);
    let cases = [
        ("/security/generate-media-token", media_token_body()),
        ("/v1/security/generate-media-token", media_token_body()),
        ("/sessions", json!({ "room": "r", "identity": "x" })),
        ("/sessions/abc/keys", json!({})),
        (
            "/sfu/context",
            json!({ "room_id": "r", "participant": "p" }),
        ),
        ("/sfu/context/step", json!({ "context_id": "c" })),
    ];
    for (uri, body) in cases {
        let (status, error) = send_json(&app, "POST", uri, Some(body), &[]).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{uri}");
        assert_eq!(error["error"], "invalid_token", "{uri}");
    }
    for uri in ["/oauth/transparency", "/v1/oauth/transparency"] {
        let (status, error) = send_json(&app, "GET", uri, None, &[]).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{uri}");
        assert_eq!(error["error"], "invalid_token", "{uri}");
    }
}

#[tokio::test]
async fn media_token_rejects_wrong_internal_secret_and_accepts_right_one() {
    let state = setup_state();
    let app = build_router(&state);
    let (status, _) = send_json(
        &app,
        "POST",
        "/security/generate-media-token",
        Some(media_token_body()),
        &[(INTERNAL_SECRET_HEADER, "wrong-secret-wrong-secret-wrong")],
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    let (status, body) = send_json(
        &app,
        "POST",
        "/security/generate-media-token",
        Some(media_token_body()),
        &[(INTERNAL_SECRET_HEADER, TEST_INTERNAL_SECRET)],
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["identity"], "antaryon:player:42");
}

#[tokio::test]
async fn media_token_accepts_confidential_service_bearer() {
    let state = setup_state();
    let app = build_router(&state);
    let (status, token) = send_json(
        &app,
        "POST",
        "/oauth/token",
        Some(json!({
            "grant_type": "client_credentials",
            "client_id": "service-client",
            "client_secret": "aunsorm-service-secret"
        })),
        &[],
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let bearer = format!("Bearer {}", token["access_token"].as_str().expect("token"));
    let (status, _) = send_json(
        &app,
        "POST",
        "/security/generate-media-token",
        Some(media_token_body()),
        &[("authorization", bearer.as_str())],
    )
    .await;
    assert_eq!(status, StatusCode::OK);
}

#[tokio::test]
async fn revoked_service_bearer_is_refused_by_service_auth() {
    let state = setup_state();
    let app = build_router(&state);
    let (status, token) = send_json(
        &app,
        "POST",
        "/oauth/token",
        Some(json!({
            "grant_type": "client_credentials",
            "client_id": "service-client",
            "client_secret": "aunsorm-service-secret"
        })),
        &[],
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let access_token = token["access_token"].as_str().expect("token").to_owned();
    let bearer = format!("Bearer {access_token}");
    let (status, _) = send_json(
        &app,
        "POST",
        "/security/generate-media-token",
        Some(media_token_body()),
        &[("authorization", bearer.as_str())],
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let (status, _) = send_json(
        &app,
        "POST",
        "/oauth/revoke",
        Some(json!({ "token": access_token, "token_type_hint": "access_token" })),
        &[],
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // İptal edilen token, süresi dolmamış olsa da iç servis çağrılarını yetkilendirmez.
    let (status, _) = send_json(
        &app,
        "POST",
        "/security/generate-media-token",
        Some(media_token_body()),
        &[("authorization", bearer.as_str())],
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // Yeni alınan token etkilenmez.
    let (status, fresh) = send_json(
        &app,
        "POST",
        "/oauth/token",
        Some(json!({
            "grant_type": "client_credentials",
            "client_id": "service-client",
            "client_secret": "aunsorm-service-secret"
        })),
        &[],
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let bearer = format!("Bearer {}", fresh["access_token"].as_str().expect("token"));
    let (status, _) = send_json(
        &app,
        "POST",
        "/security/generate-media-token",
        Some(media_token_body()),
        &[("authorization", bearer.as_str())],
    )
    .await;
    assert_eq!(status, StatusCode::OK);
}

#[tokio::test]
async fn media_token_rejects_non_service_bearers() {
    let state = setup_state();
    let app = build_router(&state);

    // Player token from the confidential antaryon client: valid JWT, wrong role.
    let (status, player) = antaryon_token(
        &app,
        json!({ "sub": "antaryon:player:7", "role": "admin" }),
        "mahzen:read",
        TEST_ANTARYON_SECRET,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let bearer = format!("Bearer {}", player["access_token"].as_str().expect("token"));
    let (status, error) = send_json(
        &app,
        "POST",
        "/security/generate-media-token",
        Some(media_token_body()),
        &[("authorization", bearer.as_str())],
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(error["error"], "insufficient_scope");

    // Public client (no secret) asking for the service role and spoofing clientId.
    let (status, spoof) = send_json(
        &app,
        "POST",
        "/oauth/token",
        Some(json!({
            "grant_type": "client_credentials",
            "client_id": "demo-client",
            "extras": { "role": "service", "clientId": "service-client" }
        })),
        &[],
    )
    .await;
    // Gizli anahtarsız istemci client_credentials ile hiç token alamaz.
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert!(spoof.get("access_token").is_none());

    // Garbage bearer
    let (status, _) = send_json(
        &app,
        "POST",
        "/sfu/context",
        Some(json!({ "room_id": "r", "participant": "p" })),
        &[("authorization", "Bearer not.a.jwt")],
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn unprotected_endpoints_stay_open() {
    let state = setup_state();
    let app = build_router(&state);
    let (status, _) = send_json(&app, "GET", "/health", None, &[]).await;
    assert_eq!(status, StatusCode::OK);
}

#[test]
fn dev_bypass_is_off_by_default_and_ignored_in_strict_mode() {
    use crate::service_auth::{authorize, ServiceAuthConfig};
    let relaxed = setup_state();
    let headers = HeaderMap::new();
    assert!(authorize(
        &relaxed,
        &headers,
        &ServiceAuthConfig::new(None, false, vec![])
    )
    .is_err());
    assert!(authorize(
        &relaxed,
        &headers,
        &ServiceAuthConfig::new(None, true, vec![])
    )
    .is_ok());
    let strict = setup_state_with_profile(true, None, None);
    assert!(authorize(
        &strict,
        &headers,
        &ServiceAuthConfig::new(None, true, vec![])
    )
    .is_err());
}

#[tokio::test]
async fn antaryon_client_issues_player_tokens() {
    let state = setup_state();
    let app = build_router(&state);
    let (status, body) = antaryon_token(
        &app,
        json!({
            "sub": "antaryon:player:42",
            "role": "moderator",
            "name": "Zabkaf",
            "kidem": 7,
            "clientId": "service-client",
            "grantType": "authorization_code"
        }),
        "mahzen:read mahzen:write mahzen:voice mahzen:dm",
        TEST_ANTARYON_SECRET,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["role"], "moderator");
    assert!(body["expires_in"].as_u64().expect("ttl") <= 900);
    let claims = decode_claims(body["access_token"].as_str().expect("token"));
    assert_eq!(claims["sub"], "antaryon:player:42");
    assert_eq!(claims["extras"]["clientId"], "antaryon");
    assert_eq!(claims["extras"]["grantType"], "client_credentials");
    assert_eq!(claims["extras"]["role"], "moderator");
    assert_eq!(claims["extras"]["name"], "Zabkaf");
    assert_eq!(claims["extras"]["kidem"], 7);
}

#[tokio::test]
async fn antaryon_client_rejects_bad_requests() {
    let state = setup_state();
    let app = build_router(&state);
    let ok_extras = json!({ "sub": "antaryon:player:1", "role": "user" });

    let (status, _) = antaryon_token(&app, ok_extras.clone(), "mahzen:read", "wrong").await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    let cases = [
        (json!({ "role": "user" }), "mahzen:read"),
        (json!({ "sub": "player:1", "role": "user" }), "mahzen:read"),
        (
            json!({ "sub": "antaryon:player:", "role": "user" }),
            "mahzen:read",
        ),
        (
            json!({ "sub": "antaryon:player:1 OR 1", "role": "user" }),
            "mahzen:read",
        ),
        (
            json!({ "sub": "antaryon:admin:1", "role": "user" }),
            "mahzen:read",
        ),
        (
            json!({ "sub": "antaryon:player:1", "role": "service" }),
            "mahzen:read",
        ),
        (ok_extras.clone(), "admin"),
    ];
    for (extras, scope) in cases {
        let (status, body) =
            antaryon_token(&app, extras.clone(), scope, TEST_ANTARYON_SECRET).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{extras} {scope} {body}");
    }
}

#[tokio::test]
async fn other_clients_cannot_mint_antaryon_subjects() {
    let state = setup_state();
    let app = build_router(&state);
    for sub in ["antaryon:player:1", "ANTARYON:player:1", " antaryon:x"] {
        let (status, body) = send_json(
            &app,
            "POST",
            "/oauth/token",
            Some(json!({
                "grant_type": "client_credentials",
                "client_id": "service-client",
                "client_secret": "aunsorm-service-secret",
                "extras": { "sub": sub }
            })),
            &[],
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{sub} {body}");
        assert_eq!(body["error"], "invalid_grant");
    }
}

#[test]
fn antaryon_client_requires_configured_secret() {
    assert!(crate::state::antaryon_oauth_client(None).is_none());
    assert!(crate::state::antaryon_oauth_client(Some("  ")).is_none());
    let client = crate::state::antaryon_oauth_client(Some("s3cret")).expect("client");
    assert!(client.has_secret());
    assert!(client.verify_secret("s3cret"));
    assert!(client.policy("service").is_none());
    for role in ["user", "moderator", "admin"] {
        assert!(client.policy(role).expect(role).allows_scope("mahzen:dm"));
    }
    assert_eq!(crate::state::service_client_secret(None, true), None);
    assert_eq!(
        crate::state::service_client_secret(Some(String::new()), true),
        None
    );
    assert_eq!(
        crate::state::service_client_secret(None, false).as_deref(),
        Some("aunsorm-service-secret")
    );
    assert_eq!(
        crate::state::service_client_secret(Some("x".into()), true).as_deref(),
        Some("x")
    );
}

#[tokio::test]
async fn jwks_endpoint_verifies_issued_tokens() {
    let state = setup_state();
    let app = build_router(&state);
    let (status, jwks) = send_json(&app, "GET", "/.well-known/jwks.json", None, &[]).await;
    assert_eq!(status, StatusCode::OK);
    let key = &jwks["keys"][0];
    assert_eq!(key["kty"], "OKP");
    assert_eq!(key["crv"], "Ed25519");
    assert_eq!(key["alg"], "EdDSA");
    assert_eq!(key["kid"], "test");
    assert!(
        key.get("d").is_none(),
        "private key must never be published"
    );
    let (status, _) = send_json(&app, "GET", "/v1/.well-known/jwks.json", None, &[]).await;
    assert_eq!(status, StatusCode::OK);

    let (_, token) = antaryon_token(
        &app,
        json!({ "sub": "antaryon:player:9", "role": "user" }),
        "mahzen:read",
        TEST_ANTARYON_SECRET,
    )
    .await;
    let parsed: aunsorm_jwt::Jwks = serde_json::from_value(jwks).expect("jwks");
    let verifier = aunsorm_jwt::JwtVerifier::from_jwks(&parsed).expect("verifier");
    let claims = verifier
        .verify(
            token["access_token"].as_str().expect("token"),
            &aunsorm_jwt::VerificationOptions {
                issuer: Some("https://issuer".to_owned()),
                require_jti: false,
                ..aunsorm_jwt::VerificationOptions::default()
            },
        )
        .expect("verifies with published key");
    assert_eq!(claims.subject.as_deref(), Some("antaryon:player:9"));
}

// ── Denetim 2026-11: client_credentials ve parola doğrulama sertleştirmesi ───

#[tokio::test]
async fn client_credentials_cannot_mint_mfa_role_for_public_client() {
    // demo-client gizli anahtarsızdır; admin rolü MFA ister ve bu akışta MFA adımı yoktur.
    let state = setup_state();
    let app = build_router(&state);
    let (status, _) = send_json(
        &app,
        "POST",
        "/oauth/token",
        Some(json!({
            "grant_type": "client_credentials",
            "client_id": "demo-client",
            "extras": { "role": "admin" }
        })),
        &[],
    )
    .await;
    assert_ne!(status, StatusCode::OK);
}

#[tokio::test]
async fn client_credentials_is_refused_for_clients_without_a_secret() {
    // RFC 6749 §4.4: yalnız gizli istemciler. Gizli anahtarsız bir istemci, seçtiği
    // özne ve rol için imzalı token alabiliyordu.
    let state = setup_state();
    let app = build_router(&state);
    for (client_id, extras) in [
        ("demo-client", json!({})),
        ("demo-client", json!({ "sub": "alice", "role": "user" })),
        ("takemdm-auth", json!({ "sub": "victim", "role": "admin" })),
        ("takemdm-auth", json!({ "role": "service" })),
    ] {
        let (status, body) = send_json(
            &app,
            "POST",
            "/oauth/token",
            Some(json!({
                "grant_type": "client_credentials",
                "client_id": client_id,
                "extras": extras
            })),
            &[],
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{client_id}");
        assert_eq!(body["error"], "invalid_client", "{client_id}");
        assert!(body.get("access_token").is_none(), "{client_id}");
    }
}

#[tokio::test]
async fn a_client_with_a_secret_proves_it_in_every_grant() {
    // RFC 6749 §3.2.1. Sır eksik ya da yanlışken yenileme anahtarı harcanmaz.
    let state = setup_state();
    let app = build_router(&state);
    let post = |body: Value| send_json(&app, "POST", "/oauth/token", Some(body), &[]);
    let (status, body) = post(json!({
        "grant_type": "client_credentials",
        "client_id": "service-client",
        "client_secret": "aunsorm-service-secret"
    }))
    .await;
    assert_eq!(status, StatusCode::OK);
    let refresh = body["refreshToken"].as_str().expect("refresh").to_owned();

    for secret in [Value::Null, json!("wrong")] {
        let (status, body) = post(json!({
            "grant_type": "refresh_token",
            "client_id": "service-client",
            "client_secret": secret,
            "refresh_token": refresh
        }))
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{secret}");
        assert_eq!(body["error"], "invalid_client", "{secret}");
        let (status, body) = post(json!({
            "grant_type": "authorization_code",
            "client_id": "service-client",
            "client_secret": secret,
            "code": "any",
            "code_verifier": "a".repeat(43),
            "redirect_uri": "https://app.example.com/callback"
        }))
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{secret}");
        assert_eq!(body["error"], "invalid_client", "{secret}");
    }

    let (status, body) = post(json!({
        "grant_type": "refresh_token",
        "client_id": "service-client",
        "client_secret": "aunsorm-service-secret",
        "refresh_token": refresh
    }))
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

#[tokio::test]
async fn client_credentials_extras_cannot_claim_mfa_verified() {
    let state = setup_state();
    let app = build_router(&state);
    let (status, body) = send_json(
        &app,
        "POST",
        "/oauth/token",
        Some(json!({
            "grant_type": "client_credentials",
            "client_id": "service-client",
            "client_secret": "aunsorm-service-secret",
            "extras": { "mfaVerified": true }
        })),
        &[],
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let token = body["access_token"].as_str().expect("access token");
    let payload_b64 = token.split('.').nth(1).expect("payload segment");
    let payload: Value =
        serde_json::from_slice(&URL_SAFE_NO_PAD.decode(payload_b64).expect("base64"))
            .expect("json");
    assert!(payload.get("mfaVerified").is_none());
    assert!(payload
        .get("extras")
        .and_then(|extras| extras.get("mfaVerified"))
        .is_none());
}

#[tokio::test]
async fn password_verify_rejects_hash_with_excessive_cost() {
    let state = setup_state();
    let app = build_router(&state);
    let (status, body) = send_json(
        &app,
        "POST",
        "/security/password-verify",
        Some(json!({
            "password": "irrelevant",
            "hash": "$argon2id$v=19$m=4194304,t=1,p=1$c2FsdHNhbHRzYWx0$aGFzaGhhc2hoYXNoaGFzaGhhc2hoYXNoaGFzaA"
        })),
        &[(INTERNAL_SECRET_HEADER, TEST_INTERNAL_SECRET)],
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["valid"], false);
}

#[tokio::test]
async fn password_hash_round_trip_still_verifies() {
    let state = setup_state();
    let app = build_router(&state);
    let (status, body) = send_json(
        &app,
        "POST",
        "/security/password-hash",
        Some(json!({ "password": "correct horse" })),
        &[(INTERNAL_SECRET_HEADER, TEST_INTERNAL_SECRET)],
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let hash = body["hash"].as_str().expect("hash").to_owned();
    let (status, body) = send_json(
        &app,
        "POST",
        "/security/password-verify",
        Some(json!({ "password": "correct horse", "hash": hash })),
        &[(INTERNAL_SECRET_HEADER, TEST_INTERNAL_SECRET)],
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["valid"], true);
}

#[tokio::test]
async fn jwe_decrypt_requires_service_caller() {
    let state = setup_state();
    let app = build_router(&state);
    let (status, _) = send_json(
        &app,
        "POST",
        "/security/jwe/decrypt",
        Some(json!({ "token": "x", "org_salt": "s", "calibration_note": "n" })),
        &[],
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn introspect_does_not_consume_token_and_revoke_still_applies() {
    let state = setup_state();
    let app = build_router(&state);
    let (status, body) = send_json(
        &app,
        "POST",
        "/oauth/token",
        Some(json!({
            "grant_type": "client_credentials",
            "client_id": "service-client",
            "client_secret": "aunsorm-service-secret"
        })),
        &[],
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let token = body["access_token"]
        .as_str()
        .expect("access token")
        .to_owned();

    for _ in 0..2 {
        let (status, body) = send_json(
            &app,
            "POST",
            "/oauth/introspect",
            Some(json!({ "token": token })),
            &[(INTERNAL_SECRET_HEADER, TEST_INTERNAL_SECRET)],
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["active"], true);
    }

    let (status, _) = send_json(
        &app,
        "POST",
        "/oauth/revoke",
        Some(json!({ "token": token, "token_type_hint": "access_token" })),
        &[],
    )
    .await;
    assert!(status.is_success(), "revoke status {status}");

    let (status, body) = send_json(
        &app,
        "POST",
        "/oauth/introspect",
        Some(json!({ "token": token })),
        &[(INTERNAL_SECRET_HEADER, TEST_INTERNAL_SECRET)],
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["active"], false);
}

#[tokio::test]
async fn server_side_helpers_require_service_caller() {
    let state = setup_state();
    let app = build_router(&state);
    for (method, uri, body) in [
        (
            "POST",
            "/security/password-hash",
            Some(json!({ "password": "x" })),
        ),
        (
            "POST",
            "/security/generate-secret",
            Some(json!({ "length": 32 })),
        ),
        (
            "POST",
            "/security/hmac-sign",
            Some(json!({ "data": "d", "secret": "s" })),
        ),
        ("POST", "/oauth/introspect", Some(json!({ "token": "t" }))),
        ("GET", "/random/number", None),
    ] {
        let (status, _) = send_json(&app, method, uri, body, &[]).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{uri}");
    }
    // Tarayıcıdaki HD ses bu ucu kimliksiz çağırır; açık kalmalı.
    let (status, _) = send_json(
        &app,
        "POST",
        "/security/encrypt",
        Some(json!({ "plaintext": "x" })),
        &[],
    )
    .await;
    assert_ne!(status, StatusCode::UNAUTHORIZED);
}

// ── ML-DSA-65 JWT keys (Aunsorm PQ plan, Evre 2) ─────────────────────────────

async fn issue_media_token(app: &axum::Router) -> String {
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/security/generate-media-token")
                .header(INTERNAL_SECRET_HEADER, TEST_INTERNAL_SECRET)
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({ "roomId": "room-pq", "identity": "participant-pq" }).to_string(),
                ))
                .expect("request"),
        )
        .await
        .expect("token response");
    assert_eq!(response.status(), StatusCode::OK);
    let body = to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("token body");
    let token: MediaTokenResponseBody = serde_json::from_slice(&body).expect("token json");
    token.token
}

async fn remote_verify(app: &axum::Router, token: &str) -> JwtVerifyResponseBody {
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/security/jwt-verify")
                .header("content-type", "application/json")
                .body(Body::from(json!({ "token": token }).to_string()))
                .expect("verify request"),
        )
        .await
        .expect("verify response");
    assert_eq!(response.status(), StatusCode::OK);
    let body = to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("verify body");
    serde_json::from_slice(&body).expect("verify json")
}

fn token_header(token: &str) -> serde_json::Value {
    use base64::Engine as _;
    let header = token.split('.').next().expect("header");
    let raw = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(header)
        .expect("base64url");
    serde_json::from_slice(&raw).expect("header json")
}

#[tokio::test]
async fn ml_dsa_key_is_published_but_eddsa_signing_stays_default() {
    let key = aunsorm_jwt::MlDsa65KeyPair::from_seed("test-mldsa65", [9_u8; 32]);
    let config = test_config(false, None, None)
        .with_ml_dsa(key, false)
        .expect("ml-dsa config");
    let state = Arc::new(ServerState::try_new(config).expect("state"));
    let app = build_router(&state);

    let (status, jwks) = send_json(&app, "GET", "/.well-known/jwks.json", None, &[]).await;
    assert_eq!(status, StatusCode::OK);
    let keys = jwks["keys"].as_array().expect("keys");
    assert_eq!(keys.len(), 2);
    assert_eq!(keys[0]["kty"], "OKP");
    assert_eq!(keys[1]["kty"], "AKP");
    assert_eq!(keys[1]["alg"], "ML-DSA-65");
    assert_eq!(keys[1]["kid"], "test-mldsa65");
    assert!(keys[1].get("priv").is_none() && keys[1].get("d").is_none());

    let token = issue_media_token(&app).await;
    assert_eq!(token_header(&token)["alg"], "EdDSA");
    assert!(remote_verify(&app, &token).await.valid);

    // Ed25519-only consumers still read the JWKS.
    let parsed: aunsorm_jwt::Jwks = serde_json::from_value(jwks).expect("jwks");
    assert_eq!(parsed.to_map().expect("ed25519 map").len(), 1);
}

#[tokio::test]
async fn ml_dsa_key_is_recorded_in_the_transparency_log() {
    let key = aunsorm_jwt::MlDsa65KeyPair::from_seed("test-mldsa65", [9_u8; 32]);
    let config = test_config(false, None, None)
        .with_ml_dsa(key, true)
        .expect("ml-dsa config");
    let state = Arc::new(ServerState::try_new(config).expect("state"));
    let tree = state.transparency_tree_snapshot().await;
    let logged: Vec<&str> = tree
        .records
        .iter()
        .map(|record| record.event.key_id.as_str())
        .collect();
    assert_eq!(logged, vec!["test", "test-mldsa65"]);
    let ledger = serde_json::to_value(state.transparency_ledger_snapshot().await.expect("ledger"))
        .expect("ledger json")
        .to_string();
    assert!(ledger.contains("test-mldsa65") && ledger.contains("AKP"));
}

#[tokio::test]
async fn media_tokens_can_be_post_quantum_while_other_tokens_stay_ed25519() {
    let key = aunsorm_jwt::MlDsa65KeyPair::from_seed("test-mldsa65", [9_u8; 32]);
    let config = test_config(false, None, None)
        .with_ml_dsa(key, false)
        .expect("ml-dsa config")
        .with_ml_dsa_media_tokens(true);
    let state = Arc::new(ServerState::try_new(config).expect("state"));
    let app = build_router(&state);

    let token = issue_media_token(&app).await;
    assert_eq!(token_header(&token)["alg"], "ML-DSA-65");
    assert!(remote_verify(&app, &token).await.valid);

    let mut claims = aunsorm_jwt::Claims::new();
    claims.set_issued_now();
    claims.set_expiration_from_now(Duration::from_secs(60));
    let other = state.signer().sign(&mut claims).expect("other token");
    assert_eq!(token_header(&other)["alg"], "EdDSA");
}

#[tokio::test]
async fn ml_dsa_signing_issues_and_verifies_post_quantum_tokens() {
    let key = aunsorm_jwt::MlDsa65KeyPair::from_seed("test-mldsa65", [9_u8; 32]);
    let config = test_config(false, None, None)
        .with_ml_dsa(key, true)
        .expect("ml-dsa config");
    let state = Arc::new(ServerState::try_new(config).expect("state"));
    let app = build_router(&state);

    let token = issue_media_token(&app).await;
    let header = token_header(&token);
    assert_eq!(header["alg"], "ML-DSA-65");
    assert_eq!(header["kid"], "test-mldsa65");

    let remote = remote_verify(&app, &token).await;
    assert!(
        remote.valid,
        "jwt-verify accepts ML-DSA-65: {:?}",
        remote.error
    );

    let (_, jwks) = send_json(&app, "GET", "/.well-known/jwks.json", None, &[]).await;
    let parsed: aunsorm_jwt::Jwks = serde_json::from_value(jwks).expect("jwks");
    let verifier = aunsorm_jwt::JwtVerifier::from_jwks(&parsed).expect("verifier");
    verifier
        .verify(
            &token,
            &aunsorm_jwt::VerificationOptions {
                issuer: Some("https://issuer".to_owned()),
                require_jti: false,
                ..aunsorm_jwt::VerificationOptions::default()
            },
        )
        .expect("verifies with the published ML-DSA key");
}

#[test]
fn ml_dsa_kid_must_differ_from_ed25519_kid() {
    let key = aunsorm_jwt::MlDsa65KeyPair::from_seed("test", [9_u8; 32]);
    assert!(test_config(false, None, None)
        .with_ml_dsa(key, true)
        .is_err());
}

#[tokio::test]
async fn ml_dsa_overlap_preserves_old_tokens_without_signing_with_the_old_key() {
    let fixture = tempdir().expect("tempdir");
    let old = || aunsorm_jwt::MlDsa65KeyPair::from_seed("previous", [19; 32]);
    let new = || aunsorm_jwt::MlDsa65KeyPair::from_seed("current", [23; 32]);
    let start = |config: ServerConfig| {
        let mut config = config;
        config.ledger = LedgerBackend::Sqlite(fixture.path().join("ledger.sqlite"));
        build_router(&Arc::new(ServerState::try_new(config).expect("state")))
    };
    let config = || test_config(false, None, None);
    let old_app = start(config().with_ml_dsa(old(), true).expect("old config"));
    let old_token = issue_media_token(&old_app).await;
    let old_for_retirement = issue_media_token(&old_app).await;
    drop(old_app);

    let overlap = start(
        config()
            .with_ml_dsa(new(), true)
            .expect("new config")
            .with_previous_ml_dsa(old().public_key())
            .expect("overlap config"),
    );
    let (_, jwks) = send_json(&overlap, "GET", "/.well-known/jwks.json", None, &[]).await;
    let keys = jwks["keys"].as_array().expect("keys");
    assert_eq!(keys.len(), 3);
    assert_eq!(keys[2]["kid"], "previous");
    assert!(keys[2].get("priv").is_none() && keys[2].get("d").is_none());
    assert!(remote_verify(&overlap, &old_token).await.valid);
    let replay = remote_verify(&overlap, &old_token).await;
    assert!(!replay.valid);
    assert_eq!(replay.error.as_deref(), Some("Token replay detected"));
    let new_token = issue_media_token(&overlap).await;
    assert_eq!(token_header(&new_token)["kid"], "current");
    assert!(remote_verify(&overlap, &new_token).await.valid);
    let new_for_retirement = issue_media_token(&overlap).await;
    drop(overlap);

    let retired = start(config().with_ml_dsa(new(), true).expect("retired config"));
    let old_result = remote_verify(&retired, &old_for_retirement).await;
    assert!(!old_result.valid);
    assert_eq!(
        old_result.error.as_deref(),
        Some("Unknown key id: previous")
    );
    assert!(remote_verify(&retired, &new_for_retirement).await.valid);
}

#[test]
fn previous_ml_dsa_overlap_rejects_collisions_and_requires_current_key() {
    let pair = |kid| aunsorm_jwt::MlDsa65KeyPair::from_seed(kid, [17; 32]);
    let config = || test_config(false, None, None);
    assert!(config()
        .with_previous_ml_dsa(pair("old").public_key())
        .is_err());
    for key in [
        aunsorm_jwt::MlDsa65KeyPair::from_seed("test", [18; 32]),
        aunsorm_jwt::MlDsa65KeyPair::from_seed("current", [18; 32]),
        pair("old"),
    ] {
        assert!(config()
            .with_ml_dsa(pair("current"), true)
            .expect("current")
            .with_previous_ml_dsa(key.public_key())
            .is_err());
    }
}

// ── Denetim 2026-12: MFA deneme sınırı, bekleyen istek sınırı, uç doğrulama ──

/// Verilen an için geçerli üç TOTP adımının hiçbirine eşit olmayan bir kod.
fn wrong_totp_for(state: &ServerState, subject: &str, at: SystemTime) -> String {
    let valid: Vec<String> = [
        at - Duration::from_secs(30),
        at,
        at + Duration::from_secs(30),
    ]
    .into_iter()
    .filter_map(|moment| debug_totp_for(state, subject, moment))
    .collect();
    (0..10)
        .map(|value| format!("{value:06}"))
        .find(|candidate| !valid.contains(candidate))
        .expect("a code outside the accepted window")
}

#[tokio::test]
async fn mfa_codes_are_single_use_and_guessing_locks_the_subject() {
    let state = setup_state();
    let now = SystemTime::now();
    let code = debug_totp_for(&state, "alice", now).expect("mfa code");
    assert_eq!(
        state.verify_mfa_code("alice", &code, now).expect("verify"),
        MfaOutcome::Accepted
    );
    // Aynı kod, penceresi içinde ikinci kez kabul edilmez.
    assert_eq!(
        state.verify_mfa_code("alice", &code, now).expect("verify"),
        MfaOutcome::Rejected
    );

    let state = setup_state();
    let wrong = wrong_totp_for(&state, "alice", now);
    for _ in 0..5 {
        assert_eq!(
            state.verify_mfa_code("alice", &wrong, now).expect("verify"),
            MfaOutcome::Rejected
        );
    }
    // Kilit sırasında doğru kod da kabul edilmez.
    assert_eq!(
        state.verify_mfa_code("alice", &code, now).expect("verify"),
        MfaOutcome::Locked
    );
    let later = now + Duration::from_secs(61);
    let later_code = debug_totp_for(&state, "alice", later).expect("mfa code");
    assert_eq!(
        state
            .verify_mfa_code("alice", &later_code, later)
            .expect("verify"),
        MfaOutcome::Accepted
    );

    // Kayıtlı olmayan özneler için durum tutulmaz ve kilit oluşmaz.
    for _ in 0..20 {
        assert_eq!(
            state
                .verify_mfa_code("nobody", "000000", now)
                .expect("verify"),
            MfaOutcome::Rejected
        );
    }
}

/// The subject of a sign-in is vouched for by the caller, so only a trusted server may
/// start one.
#[tokio::test]
async fn only_a_trusted_server_starts_a_sign_in() {
    let state = setup_state();
    let app = build_router(&state);
    let code_verifier = "trusted-server-code-verifier-000000000000000000000000000";
    let body = |client_id: &str, redirect_uri: &str| {
        json!({
            "subject": "alice",
            "client_id": client_id,
            "redirect_uri": redirect_uri,
            "code_challenge": URL_SAFE_NO_PAD.encode(Sha256::digest(code_verifier.as_bytes())),
            "code_challenge_method": "S256"
        })
    };
    let demo = body("demo-client", "https://app.example.com/callback");

    let user_token = {
        let (status, begin) = send_json(
            &app,
            "POST",
            "/oauth/begin-auth",
            Some(demo.clone()),
            &[(INTERNAL_SECRET_HEADER, TEST_INTERNAL_SECRET)],
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let (status, token) = send_json(
            &app,
            "POST",
            "/oauth/token",
            Some(json!({
                "grant_type": "authorization_code",
                "code": begin["code"],
                "code_verifier": code_verifier,
                "client_id": "demo-client",
                "redirect_uri": "https://app.example.com/callback",
            })),
            &[],
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        format!("Bearer {}", token["access_token"].as_str().expect("token"))
    };

    for path in ["/oauth/begin-auth", "/v1/oauth/begin-auth"] {
        // No credentials, a wrong secret, and a signed-in user's own token.
        for (headers, expected) in [
            (vec![], StatusCode::UNAUTHORIZED),
            (
                vec![(INTERNAL_SECRET_HEADER, "wrong-secret-wrong-secret-wrong")],
                StatusCode::UNAUTHORIZED,
            ),
            (
                vec![("authorization", user_token.as_str())],
                StatusCode::FORBIDDEN,
            ),
        ] {
            let (status, answer) =
                send_json(&app, "POST", path, Some(demo.clone()), &headers).await;
            assert_eq!(status, expected, "{path}");
            assert!(answer.get("code").is_none(), "{path}");
        }
    }

    let (status, token) = send_json(
        &app,
        "POST",
        "/oauth/token",
        Some(json!({
            "grant_type": "client_credentials",
            "client_id": "service-client",
            "client_secret": "aunsorm-service-secret",
        })),
        &[],
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let service = format!("Bearer {}", token["access_token"].as_str().expect("token"));
    let (status, _) = send_json(
        &app,
        "POST",
        "/oauth/begin-auth",
        Some(demo),
        &[("authorization", service.as_str())],
    )
    .await;
    assert_eq!(status, StatusCode::OK);
}

#[test]
fn a_client_vouches_only_for_its_own_users() {
    use crate::service_auth::ServiceCaller;

    let client = ServiceCaller::Client("takemdm-auth".to_owned());
    assert!(client.may_start_sign_in_for("takemdm-auth"));
    assert!(!client.may_start_sign_in_for("demo-client"));
    assert!(ServiceCaller::Platform.may_start_sign_in_for("takemdm-auth"));
}

#[tokio::test]
async fn token_endpoint_reports_mfa_lockout() {
    let state = setup_state();
    let app = build_router(&state);
    let code_verifier = "mfa-lockout-code-verifier-0000000000000000000000000000";
    let code_challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(code_verifier.as_bytes()));
    let now = SystemTime::now();
    let wrong = wrong_totp_for(&state, "alice", now);
    let good = debug_totp_for(&state, "alice", now).expect("mfa code");

    let mut statuses = Vec::new();
    for mfa_code in [&wrong, &wrong, &wrong, &wrong, &wrong, &good] {
        let (status, begin) = send_json(
            &app,
            "POST",
            "/oauth/begin-auth",
            Some(json!({
                "subject": "alice",
                "client_id": "demo-client",
                "redirect_uri": "https://app.example.com/callback",
                "role": "admin",
                "code_challenge": code_challenge,
                "code_challenge_method": "S256"
            })),
            &[(INTERNAL_SECRET_HEADER, TEST_INTERNAL_SECRET)],
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let (status, _) = send_json(
            &app,
            "POST",
            "/oauth/token",
            Some(json!({
                "grant_type": "authorization_code",
                "code": begin["code"],
                "code_verifier": code_verifier,
                "client_id": "demo-client",
                "redirect_uri": "https://app.example.com/callback",
                "mfa_code": mfa_code,
            })),
            &[],
        )
        .await;
        statuses.push(status);
    }
    assert_eq!(statuses[..5], [StatusCode::BAD_REQUEST; 5]);
    assert_eq!(statuses[5], StatusCode::TOO_MANY_REQUESTS);
}

#[tokio::test]
async fn begin_auth_bounds_caller_supplied_values() {
    let state = setup_state();
    let app = build_router(&state);
    let trusted = [(INTERNAL_SECRET_HEADER, TEST_INTERNAL_SECRET)];
    let code_challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(b"bounded-values-verifier"));
    let base = json!({
        "subject": "alice",
        "client_id": "demo-client",
        "redirect_uri": "https://app.example.com/callback",
        "code_challenge": code_challenge,
        "code_challenge_method": "S256"
    });

    let mut long_state = base.clone();
    long_state["state"] = json!("s".repeat(513));
    let (status, _) = send_json(
        &app,
        "POST",
        "/oauth/begin-auth",
        Some(long_state),
        &trusted,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    let mut long_subject = base.clone();
    long_subject["subject"] = json!("a".repeat(257));
    let (status, _) = send_json(
        &app,
        "POST",
        "/oauth/begin-auth",
        Some(long_subject),
        &trusted,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    let mut accepted = base;
    accepted["state"] = json!("s".repeat(512));
    let (status, _) = send_json(&app, "POST", "/oauth/begin-auth", Some(accepted), &trusted).await;
    assert_eq!(status, StatusCode::OK);
}

#[tokio::test]
async fn revoke_ignores_unknown_token_type_hints() {
    let state = setup_state();
    let app = build_router(&state);
    let (status, _) = send_json(
        &app,
        "POST",
        "/oauth/revoke",
        Some(json!({ "token": "not-a-token", "token_type_hint": "x".repeat(4096) })),
        &[],
    )
    .await;
    assert_eq!(status, StatusCode::OK);
}

#[tokio::test]
async fn endpoint_validation_requires_a_service_caller_and_a_public_target() {
    let state = setup_state();
    let app = crate::routes::build_router_for_service_mode(&state, false, Some("gateway"));
    let internal_target = json!({ "url": "http://127.0.0.1:50011/health", "method": "GET" });

    // Kimlik bilgisi olmadan uç hiç çalışmaz.
    let (status, _) = send_json(
        &app,
        "POST",
        "/validate/endpoint",
        Some(internal_target.clone()),
        &[],
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // Doğrulanmış çağıran için de iç ağ ve metadata adresleri reddedilir.
    for url in [
        "http://127.0.0.1:50011/health",
        "http://169.254.169.254/latest/meta-data/",
        "http://10.0.0.5/",
        "http://[::1]/",
        "http://localhost:50011/health",
        "file:///etc/passwd",
    ] {
        let (status, body) = send_json(
            &app,
            "POST",
            "/validate/endpoint",
            Some(json!({ "url": url, "method": "GET" })),
            &[(INTERNAL_SECRET_HEADER, TEST_INTERNAL_SECRET)],
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{url}");
        assert_eq!(body["success"], false, "{url}");
        assert!(body["body"].is_null(), "{url}");
    }
}

#[tokio::test]
async fn jwt_verify_rejects_unbounded_contract_values() {
    let state = setup_state();
    let app = build_router(&state);
    for field in ["tokenPurpose", "tokenIntent", "transport"] {
        for value in [
            "p".repeat(65),
            "has space".to_owned(),
            "semi;colon".to_owned(),
        ] {
            let mut payload = json!({ "token": "placeholder" });
            payload[field] = json!(value);
            let (status, body) =
                send_json(&app, "POST", "/security/jwt-verify", Some(payload), &[]).await;
            assert_eq!(status, StatusCode::OK, "{field}");
            assert_eq!(body["valid"], false, "{field}");
            assert_eq!(
                body["replay"]["reason"], "contract-value-invalid",
                "{field}"
            );
        }
    }
}

// ── Denetim 2026-12: ACME sertifika içeriği ve geçerlilik politikası ──

async fn acme_test_nonce(state: &ServerState) -> ReplayNonce {
    ReplayNonce::parse(state.acme().next_nonce().await).expect("nonce")
}

/// Servis üzerinde bir ACME hesabı açar ve `kid` değerini döndürür.
async fn acme_test_account(state: &ServerState, key: &Ed25519AccountKey) -> String {
    let payload = NewAccountRequest::builder()
        .contact(AccountContact::email("security@example.com").expect("contact"))
        .terms_of_service_agreed(true)
        .build();
    let jws = key
        .sign_json(
            &payload,
            &acme_test_nonce(state).await,
            state.acme().new_account_url(),
            KeyBinding::Jwk,
        )
        .expect("account jws");
    state
        .acme()
        .handle_new_account(jws)
        .await
        .expect("account")
        .location
}

/// POST-as-GET isteğini yönlendiriciden geçirir ve başarılı yanıtın gövdesini döndürür.
async fn acme_test_post(
    app: &axum::Router,
    state: &Arc<ServerState>,
    key: &Ed25519AccountKey,
    kid: &str,
    url: &Url,
) -> Value {
    let jws = key
        .sign_payload(
            &[],
            &acme_test_nonce(state).await,
            url,
            KeyBinding::Kid(kid),
        )
        .expect("jws");
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(url.path())
                .header(header::CONTENT_TYPE, "application/jose+json")
                .body(Body::from(serde_json::to_vec(&jws).expect("serialize")))
                .expect("request"),
        )
        .await
        .expect("response");
    assert_eq!(response.status(), StatusCode::OK, "{url}");
    assert!(response.headers().contains_key(REPLAY_NONCE_HEADER));
    let body = to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("body");
    serde_json::from_slice(&body).expect("json")
}

/// `example.com` sunucusuna bir challenge'ın doğru yanıtını koyar.
fn acme_test_publish(state: &Arc<ServerState>, key: &Ed25519AccountKey, token: &str) {
    state.acme().serve_http01_page(
        &format!("http://example.com/.well-known/acme-challenge/{token}"),
        &format!("{token}.{}", key.jwk_thumbprint()),
    );
}

/// Order açar ve `example.com` için sahipliği kanıtlar.
async fn acme_test_order(
    state: &Arc<ServerState>,
    key: &Ed25519AccountKey,
    kid: &str,
    request: &NewOrderRequest,
) -> Result<(String, Url), crate::acme::AcmeProblem> {
    let order = acme_test_unvalidated_order(state, key, kid, request).await?;
    let id = format!("{}-00", order.0);
    let token = acme_test_token(state, key, kid, &id).await;
    acme_test_publish(state, key, &token);
    assert_eq!(acme_test_validate(state, key, kid, &id).await, "valid");
    Ok(order)
}

async fn acme_test_token(
    state: &Arc<ServerState>,
    key: &Ed25519AccountKey,
    kid: &str,
    authorization_id: &str,
) -> String {
    let url = Url::parse(&format!("https://issuer/acme/authz/{authorization_id}")).expect("url");
    let body = acme_test_post(&build_router(state), state, key, kid, &url).await;
    body["challenges"][0]["token"]
        .as_str()
        .expect("token")
        .to_owned()
}

/// Challenge'ı tetikler ve sonuç durumunu döndürür.
async fn acme_test_validate(
    state: &Arc<ServerState>,
    key: &Ed25519AccountKey,
    kid: &str,
    authorization_id: &str,
) -> String {
    let url =
        Url::parse(&format!("https://issuer/acme/challenge/{authorization_id}")).expect("url");
    let body = acme_test_post(&build_router(state), state, key, kid, &url).await;
    body["status"].as_str().expect("status").to_owned()
}

/// Order açar; order kimliğini ve finalize adresini döndürür.
async fn acme_test_unvalidated_order(
    state: &Arc<ServerState>,
    key: &Ed25519AccountKey,
    kid: &str,
    request: &NewOrderRequest,
) -> Result<(String, Url), crate::acme::AcmeProblem> {
    let jws = key
        .sign_json(
            request,
            &acme_test_nonce(state).await,
            state.acme().new_order_url(),
            KeyBinding::Kid(kid),
        )
        .expect("order jws");
    let outcome = state.acme().handle_new_order(jws).await?;
    let order_id = outcome
        .location
        .trim_end_matches('/')
        .rsplit('/')
        .next()
        .expect("order id")
        .to_owned();
    let body = serde_json::to_value(&outcome.response).expect("order json");
    let finalize = Url::parse(body["finalize"].as_str().expect("finalize")).expect("finalize url");
    Ok((order_id, finalize))
}

/// CSR ile order'ı sonlandırır ve verilen yaprak sertifikanın DER gövdesini döndürür.
async fn acme_test_finalize(
    state: &Arc<ServerState>,
    key: &Ed25519AccountKey,
    kid: &str,
    order: &(String, Url),
    csr: &CertificateParams,
) -> Result<Vec<u8>, crate::acme::AcmeProblem> {
    let csr_key = KeyPair::generate_for(&PKCS_ED25519).expect("csr key");
    let csr = csr.serialize_request(&csr_key).expect("csr");
    let payload = json!({ "csr": URL_SAFE_NO_PAD.encode(csr.der().as_ref()) });
    let jws = key
        .sign_json(
            &payload,
            &acme_test_nonce(state).await,
            &order.1,
            KeyBinding::Kid(kid),
        )
        .expect("finalize jws");
    state.acme().handle_finalize_order(&order.0, jws).await?;
    let bundle = state.acme().certificate_pem_bundle(&order.0).await?;
    let (_, pem) = parse_x509_pem(bundle.as_bytes()).expect("leaf pem");
    Ok(pem.contents)
}

#[tokio::test]
async fn acme_certificate_content_comes_from_the_order_not_the_csr() {
    let state = setup_state();
    let key = Ed25519AccountKey::from_seed([11_u8; 32]);
    let kid = acme_test_account(&state, &key).await;
    let request = NewOrderRequest::builder()
        .identifier(OrderIdentifier::dns("example.com").expect("dns"))
        .build()
        .expect("order");
    let order = acme_test_order(&state, &key, &kid, &request)
        .await
        .expect("order");

    // CSR, order ile aynı adı taşır ama kendine bir CA sertifikası tarif eder.
    let mut csr = CertificateParams::new(vec!["example.com".to_string()]).expect("params");
    let mut subject = DistinguishedName::new();
    subject.push(DnType::CommonName, "bank.example");
    subject.push(DnType::OrganizationName, "Trusted Bank");
    csr.distinguished_name = subject;
    csr.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    csr.extended_key_usages = vec![
        ExtendedKeyUsagePurpose::ClientAuth,
        ExtendedKeyUsagePurpose::CodeSigning,
    ];
    let leaf_der = acme_test_finalize(&state, &key, &kid, &order, &csr)
        .await
        .expect("finalize");
    let (_, leaf) = X509Certificate::from_der(&leaf_der).expect("leaf certificate");

    let subject = leaf.subject().to_string();
    assert_eq!(subject, "CN=example.com", "{subject}");

    let key_usage = leaf.key_usage().expect("key usage").expect("present").value;
    assert!(key_usage.digital_signature());
    assert!(key_usage.key_encipherment());
    assert!(!key_usage.key_cert_sign());
    assert!(!key_usage.crl_sign());

    let extended = leaf
        .extended_key_usage()
        .expect("extended key usage")
        .expect("present")
        .value;
    assert!(extended.server_auth);
    assert!(!extended.client_auth);
    assert!(!extended.code_signing);
    assert!(!extended.any);

    let constraints = leaf
        .basic_constraints()
        .expect("basic constraints")
        .expect("basicConstraints must be explicit")
        .value;
    assert!(!constraints.ca);

    let names = &leaf
        .subject_alternative_name()
        .expect("san")
        .expect("present")
        .value
        .general_names;
    assert_eq!(names.len(), 1);
    assert!(matches!(names[0], GeneralName::DNSName("example.com")));
}

#[tokio::test]
async fn acme_finalize_rejects_names_outside_the_order() {
    let state = setup_state();
    let key = Ed25519AccountKey::from_seed([12_u8; 32]);
    let kid = acme_test_account(&state, &key).await;
    let request = NewOrderRequest::builder()
        .identifier(OrderIdentifier::dns("example.com").expect("dns"))
        .build()
        .expect("order");

    // Order kapsamında olmayan ek bir DNS adı.
    let order = acme_test_order(&state, &key, &kid, &request)
        .await
        .expect("order");
    let csr = CertificateParams::new(vec![
        "example.com".to_string(),
        "admin.internal.example".to_string(),
    ])
    .expect("params");
    let problem = acme_test_finalize(&state, &key, &kid, &order, &csr)
        .await
        .expect_err("extra name must be refused");
    assert_eq!(problem.status(), StatusCode::BAD_REQUEST);
    assert!(state.acme().certificate_pem_bundle(&order.0).await.is_err());

    // Order kapsamında olmayan bir IP adresi.
    let order = acme_test_order(&state, &key, &kid, &request)
        .await
        .expect("order");
    let mut csr = CertificateParams::new(vec!["example.com".to_string()]).expect("params");
    csr.subject_alt_names
        .push(SanType::IpAddress("10.0.0.1".parse().expect("ip")));
    let problem = acme_test_finalize(&state, &key, &kid, &order, &csr)
        .await
        .expect_err("extra address must be refused");
    assert_eq!(problem.status(), StatusCode::BAD_REQUEST);

    // DNS/IP dışındaki ad türleri (ör. e-posta) hiç kabul edilmez.
    let order = acme_test_order(&state, &key, &kid, &request)
        .await
        .expect("order");
    let mut csr = CertificateParams::new(vec!["example.com".to_string()]).expect("params");
    csr.subject_alt_names.push(SanType::Rfc822Name(
        "ceo@example.com".try_into().expect("email"),
    ));
    let problem = acme_test_finalize(&state, &key, &kid, &order, &csr)
        .await
        .expect_err("other name types must be refused");
    assert_eq!(problem.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn acme_validity_is_bounded_by_policy() {
    let state = setup_state();
    let key = Ed25519AccountKey::from_seed([13_u8; 32]);
    let kid = acme_test_account(&state, &key).await;
    let now = OffsetDateTime::now_utc();
    let slack = TimeDuration::minutes(5);

    // On yıl geriye ve on yıl ileriye uzanan bir istek politikaya kırpılır.
    let request = NewOrderRequest::builder()
        .identifier(OrderIdentifier::dns("example.com").expect("dns"))
        .not_before(now - TimeDuration::days(3650))
        .not_after(now + TimeDuration::days(3650))
        .build()
        .expect("order");
    let order = acme_test_order(&state, &key, &kid, &request)
        .await
        .expect("order");
    let csr = CertificateParams::new(vec!["example.com".to_string()]).expect("params");
    let leaf_der = acme_test_finalize(&state, &key, &kid, &order, &csr)
        .await
        .expect("finalize");
    let (_, leaf) = X509Certificate::from_der(&leaf_der).expect("leaf certificate");
    let not_before = leaf.validity().not_before.to_datetime();
    let not_after = leaf.validity().not_after.to_datetime();
    assert!(
        not_before >= now - TimeDuration::hours(1) - slack,
        "{not_before}"
    );
    assert!(
        not_after <= now + TimeDuration::days(90) + slack,
        "{not_after}"
    );

    // Tümüyle politika dışında kalan bir aralık order aşamasında reddedilir.
    let request = NewOrderRequest::builder()
        .identifier(OrderIdentifier::dns("example.com").expect("dns"))
        .not_before(now + TimeDuration::days(200))
        .not_after(now + TimeDuration::days(300))
        .build()
        .expect("order");
    let problem = acme_test_order(&state, &key, &kid, &request)
        .await
        .expect_err("window outside policy");
    assert_eq!(problem.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn acme_issues_only_after_every_name_is_validated() {
    let state = setup_state();
    let key = Ed25519AccountKey::from_seed([14_u8; 32]);
    let kid = acme_test_account(&state, &key).await;
    let csr = CertificateParams::new(vec!["example.com".to_string()]).expect("params");
    let request = NewOrderRequest::builder()
        .identifier(OrderIdentifier::dns("example.com").expect("dns"))
        .identifier(OrderIdentifier::dns("other.example").expect("dns"))
        .build()
        .expect("order");
    let order = acme_test_unvalidated_order(&state, &key, &kid, &request)
        .await
        .expect("order");

    // Hiçbir ad, sonra yalnız bir ad doğrulanmışken sertifika verilmez.
    let (first, second) = (format!("{}-00", order.0), format!("{}-01", order.0));
    for validate_first in [false, true] {
        if validate_first {
            let token = acme_test_token(&state, &key, &kid, &first).await;
            // Durum kaydı ucu tek başına kanıt sayılmaz.
            state
                .acme()
                .publish_http01_challenge(&token, &key.jwk_thumbprint())
                .await
                .expect("publish");
            acme_test_publish(&state, &key, &token);
            assert_eq!(
                acme_test_validate(&state, &key, &kid, &first).await,
                "valid"
            );
        }
        let problem = acme_test_finalize(&state, &key, &kid, &order, &csr)
            .await
            .expect_err("unvalidated order");
        assert_eq!(problem.status(), StatusCode::FORBIDDEN);
        assert!(state.acme().certificate_pem_bundle(&order.0).await.is_err());
    }

    // Başarısız doğrulama kesindir: sayfa sonradan düzelse de order açılmaz.
    let token = acme_test_token(&state, &key, &kid, &second).await;
    let page = format!("http://other.example/.well-known/acme-challenge/{token}");
    state.acme().serve_http01_page(&page, "wrong");
    assert_eq!(
        acme_test_validate(&state, &key, &kid, &second).await,
        "invalid"
    );
    state
        .acme()
        .serve_http01_page(&page, &format!("{token}.{}", key.jwk_thumbprint()));
    assert_eq!(
        acme_test_validate(&state, &key, &kid, &second).await,
        "invalid"
    );
    let problem = acme_test_finalize(&state, &key, &kid, &order, &csr)
        .await
        .expect_err("invalid order");
    assert_eq!(problem.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn acme_authorizations_belong_to_one_account() {
    let state = setup_state();
    let owner = Ed25519AccountKey::from_seed([15_u8; 32]);
    let owner_kid = acme_test_account(&state, &owner).await;
    let stranger = Ed25519AccountKey::from_seed([16_u8; 32]);
    let stranger_kid = acme_test_account(&state, &stranger).await;
    let request = NewOrderRequest::builder()
        .identifier(OrderIdentifier::dns("example.com").expect("dns"))
        .build()
        .expect("order");
    let order = acme_test_unvalidated_order(&state, &owner, &owner_kid, &request)
        .await
        .expect("order");
    let id = format!("{}-00", order.0);

    for (kid, id) in [
        (&stranger_kid, id.clone()),
        (&owner_kid, format!("{}-01", order.0)),
        (&owner_kid, format!("{}-0", order.0)),
        (&owner_kid, "missing".to_owned()),
    ] {
        let key = if kid == &owner_kid { &owner } else { &stranger };
        for resource in ["authz", "challenge"] {
            let url = Url::parse(&format!("https://issuer/acme/{resource}/{id}")).expect("url");
            let jws = key
                .sign_payload(
                    &[],
                    &acme_test_nonce(&state).await,
                    &url,
                    KeyBinding::Kid(kid),
                )
                .expect("jws");
            let status = if resource == "authz" {
                state
                    .acme()
                    .handle_authorization_lookup(&id, jws)
                    .await
                    .expect_err("authz")
                    .status()
            } else {
                state
                    .acme()
                    .handle_challenge(&id, jws)
                    .await
                    .expect_err("challenge")
                    .status()
            };
            assert_eq!(status, StatusCode::UNAUTHORIZED, "{resource} {id}");
        }
    }

    // Bir hesabın yanıtı başka bir hesabın challenge'ını karşılamaz.
    let token = acme_test_token(&state, &owner, &owner_kid, &id).await;
    acme_test_publish(&state, &stranger, &token);
    assert_eq!(
        acme_test_validate(&state, &owner, &owner_kid, &id).await,
        "invalid"
    );
}

#[tokio::test]
async fn acme_refuses_oversized_orders() {
    let state = setup_state();
    let key = Ed25519AccountKey::from_seed([17_u8; 32]);
    let kid = acme_test_account(&state, &key).await;
    let mut oversized = NewOrderRequest::builder();
    for index in 0..=100 {
        oversized = oversized
            .identifier(OrderIdentifier::dns(&format!("n{index}.example.com")).expect("dns"));
    }
    let request = oversized.build().expect("order");
    let problem = acme_test_unvalidated_order(&state, &key, &kid, &request)
        .await
        .expect_err("order must be refused");
    assert_eq!(problem.status(), StatusCode::BAD_REQUEST);
}

/// `_acme-challenge` TXT kaydına bir dns-01 yanıtı ekler.
fn acme_test_publish_dns(
    state: &Arc<ServerState>,
    key: &Ed25519AccountKey,
    domain: &str,
    token: &str,
) {
    let identifier = OrderIdentifier::dns(domain).expect("dns");
    let record =
        aunsorm_acme::Dns01TxtRecord::new(token, &identifier, &key.jwk_thumbprint()).expect("txt");
    let mut records = state.acme().dns().txt_records.lock().expect("txt records");
    records
        .entry(record.name().to_owned())
        .or_default()
        .push(record.value().to_owned());
}

#[tokio::test]
async fn acme_wildcards_are_proven_through_dns_only() {
    let state = setup_state();
    let key = Ed25519AccountKey::from_seed([18_u8; 32]);
    let kid = acme_test_account(&state, &key).await;
    let names = ["*.example.com".to_owned(), "example.com".to_owned()];
    let request = NewOrderRequest::builder()
        .identifier(OrderIdentifier::dns(&names[0]).expect("dns"))
        .identifier(OrderIdentifier::dns(&names[1]).expect("dns"))
        .identifier(OrderIdentifier::ip("192.0.2.7").expect("ip"))
        .build()
        .expect("order");
    let order = acme_test_unvalidated_order(&state, &key, &kid, &request)
        .await
        .expect("order");

    let mut authorizations = Vec::new();
    for index in 0..3 {
        let url =
            Url::parse(&format!("https://issuer/acme/authz/{}-0{index}", order.0)).expect("url");
        authorizations.push(acme_test_post(&build_router(&state), &state, &key, &kid, &url).await);
    }
    let offered = |index: usize| {
        let body: &Value = &authorizations[index];
        body["challenges"]
            .as_array()
            .expect("challenges")
            .iter()
            .map(|entry| entry["type"].as_str().expect("type").to_owned())
            .collect::<Vec<_>>()
    };
    assert_eq!(offered(0), ["dns-01"]);
    assert_eq!(offered(1), ["http-01", "dns-01"]);
    assert_eq!(offered(2), ["http-01"]);
    // RFC 8555 §7.1.4: joker işareti adda değil, ayrı alanda bildirilir.
    assert_eq!(authorizations[0]["identifier"]["value"], "example.com");
    assert_eq!(authorizations[0]["wildcard"], true);
    assert!(authorizations[1].get("wildcard").is_none());

    // Joker ad için http-01 challenge'ı yoktur.
    let url = Url::parse(&format!("https://issuer/acme/challenge/{}-00", order.0)).expect("url");
    let jws = key
        .sign_payload(
            &[],
            &acme_test_nonce(&state).await,
            &url,
            KeyBinding::Kid(&kid),
        )
        .expect("jws");
    let problem = state
        .acme()
        .handle_challenge(&format!("{}-00", order.0), jws)
        .await
        .expect_err("no http-01 for a wildcard");
    assert_eq!(problem.status(), StatusCode::UNAUTHORIZED);

    // İki ad aynı kayıt adını kullanır; iki değer yan yana durur.
    let request = NewOrderRequest::builder()
        .identifier(OrderIdentifier::dns(&names[0]).expect("dns"))
        .identifier(OrderIdentifier::dns(&names[1]).expect("dns"))
        .build()
        .expect("order");
    let order = acme_test_unvalidated_order(&state, &key, &kid, &request)
        .await
        .expect("order");
    for (index, name) in names.iter().enumerate() {
        let url =
            Url::parse(&format!("https://issuer/acme/authz/{}-0{index}", order.0)).expect("url");
        let body = acme_test_post(&build_router(&state), &state, &key, &kid, &url).await;
        let challenge = body["challenges"]
            .as_array()
            .and_then(|entries| entries.iter().find(|entry| entry["type"] == "dns-01"))
            .expect("dns-01");
        acme_test_publish_dns(
            &state,
            &key,
            name,
            challenge["token"].as_str().expect("token"),
        );
    }
    for index in 0..2 {
        let id = format!("{}-0{index}-dns", order.0);
        assert_eq!(acme_test_validate(&state, &key, &kid, &id).await, "valid");
    }
    let csr = CertificateParams::new(names.to_vec()).expect("params");
    let der = acme_test_finalize(&state, &key, &kid, &order, &csr)
        .await
        .expect("wildcard certificate");
    let (_, certificate) = X509Certificate::from_der(&der).expect("certificate");
    let san = certificate
        .subject_alternative_name()
        .expect("san")
        .expect("san");
    assert_eq!(san.value.general_names.len(), 2);
}

#[tokio::test]
async fn acme_dns_proof_must_match_and_settles_the_authorization() {
    let state = setup_state();
    let key = Ed25519AccountKey::from_seed([19_u8; 32]);
    let kid = acme_test_account(&state, &key).await;
    let request = NewOrderRequest::builder()
        .identifier(OrderIdentifier::dns("example.com").expect("dns"))
        .build()
        .expect("order");
    let order = acme_test_unvalidated_order(&state, &key, &kid, &request)
        .await
        .expect("order");
    let id = format!("{}-00", order.0);
    // http-01 belirteci dns-01 kanıtı yerine geçmez.
    let token = acme_test_token(&state, &key, &kid, &id).await;
    acme_test_publish_dns(&state, &key, "example.com", &token);
    assert_eq!(
        acme_test_validate(&state, &key, &kid, &format!("{id}-dns")).await,
        "invalid"
    );
    // Sonuçlanan authorization öteki challenge ile yeniden açılmaz.
    acme_test_publish(&state, &key, &token);
    assert_eq!(acme_test_validate(&state, &key, &kid, &id).await, "pending");
    let csr = CertificateParams::new(vec!["example.com".to_string()]).expect("params");
    assert!(acme_test_finalize(&state, &key, &kid, &order, &csr)
        .await
        .is_err());
}

#[tokio::test]
async fn acme_issues_only_where_caa_records_permit_it() {
    let state = setup_state();
    let key = Ed25519AccountKey::from_seed([20_u8; 32]);
    let kid = acme_test_account(&state, &key).await;
    let request = NewOrderRequest::builder()
        .identifier(OrderIdentifier::dns("example.com").expect("dns"))
        .build()
        .expect("order");
    let csr = CertificateParams::new(vec!["example.com".to_string()]).expect("params");
    let order = acme_test_order(&state, &key, &kid, &request)
        .await
        .expect("order");
    let record = |value: &str| crate::acme_dns::CaaRecord {
        critical: false,
        tag: "issue".to_owned(),
        value: value.to_owned(),
    };
    for (records, permitted) in [
        (Ok(vec![record("other.example")]), false),
        (Err(crate::acme_dns::DnsLookupError), false),
        (Ok(vec![record("issuer; validationmethods=http-01")]), true),
    ] {
        state
            .acme()
            .dns()
            .caa_records
            .lock()
            .expect("caa records")
            .insert("example.com".to_owned(), records);
        let result = acme_test_finalize(&state, &key, &kid, &order, &csr).await;
        // Reddedilen order açık kalır; kayıt düzelince aynı order sonuçlanır.
        assert_eq!(result.is_ok(), permitted);
        if let Err(problem) = result {
            assert_eq!(problem.status(), StatusCode::FORBIDDEN);
        }
    }
}

#[tokio::test]
async fn acme_revocations_are_published_in_a_signed_list() {
    let state = setup_state();
    let key = Ed25519AccountKey::from_seed([21_u8; 32]);
    let kid = acme_test_account(&state, &key).await;
    let stranger = Ed25519AccountKey::from_seed([22_u8; 32]);
    let stranger_kid = acme_test_account(&state, &stranger).await;
    let request = NewOrderRequest::builder()
        .identifier(OrderIdentifier::dns("example.com").expect("dns"))
        .build()
        .expect("order");
    let order = acme_test_order(&state, &key, &kid, &request)
        .await
        .expect("order");
    let csr = CertificateParams::new(vec!["example.com".to_string()]).expect("params");
    let der = acme_test_finalize(&state, &key, &kid, &order, &csr)
        .await
        .expect("certificate");
    let (_, leaf) = X509Certificate::from_der(&der).expect("leaf");
    assert!(leaf.extensions().iter().any(|extension| extension
        .value
        .windows(23)
        .any(|part| part == b"https://issuer/acme/crl")));

    let url = Url::parse("https://issuer/acme/revoke-cert").expect("url");
    let payload = json!({ "certificate": URL_SAFE_NO_PAD.encode(&der), "reason": 1 });
    for (key, kid, permitted) in [
        (&stranger, &stranger_kid, false),
        (&key, &kid, true),
        (&key, &kid, false),
    ] {
        let jws = key
            .sign_json(
                &payload,
                &acme_test_nonce(&state).await,
                &url,
                KeyBinding::Kid(kid),
            )
            .expect("jws");
        let result = state.acme().revoke_certificate(jws).await;
        assert_eq!(result.is_ok(), permitted);

        let response = build_router(&state)
            .oneshot(
                Request::builder()
                    .uri("/acme/crl")
                    .body(Body::empty())
                    .expect("request"),
            )
            .await
            .expect("response");
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            response.headers()[header::CONTENT_TYPE],
            "application/pkix-crl"
        );
        let list = to_bytes(response.into_body(), usize::MAX)
            .await
            .expect("body");
        let (_, list) =
            x509_parser::revocation_list::CertificateRevocationList::from_der(&list).expect("crl");
        let revoked: Vec<_> = list
            .iter_revoked_certificates()
            .map(|entry| entry.serial().clone())
            .collect();
        let expected = if kid == &stranger_kid {
            Vec::new()
        } else {
            vec![leaf.serial.clone()]
        };
        assert_eq!(revoked, expected);
    }
    assert!(state.acme().certificate_pem_bundle(&order.0).await.is_err());
}

#[tokio::test]
async fn acme_strict_mode_issues_only_from_a_persistent_ca() {
    let folder = tempfile::tempdir().expect("folder");
    let key = Ed25519AccountKey::from_seed([23_u8; 32]);
    for (directory, status) in [
        (None, Some(StatusCode::SERVICE_UNAVAILABLE)),
        (Some(folder.path()), None),
    ] {
        let service = crate::acme::AcmeService::new("https://issuer", directory, true)
            .expect("the service starts either way");
        let nonce = || async { ReplayNonce::parse(service.next_nonce().await).expect("nonce") };
        let account = NewAccountRequest::builder()
            .terms_of_service_agreed(true)
            .build();
        let jws = key
            .sign_json(
                &account,
                &nonce().await,
                service.new_account_url(),
                KeyBinding::Jwk,
            )
            .expect("jws");
        let kid = service
            .handle_new_account(jws)
            .await
            .expect("account")
            .location;
        let order = NewOrderRequest::builder()
            .identifier(OrderIdentifier::dns("example.com").expect("dns"))
            .build()
            .expect("order");
        let jws = key
            .sign_json(
                &order,
                &nonce().await,
                service.new_order_url(),
                KeyBinding::Kid(&kid),
            )
            .expect("jws");
        let refused = service.handle_new_order(jws).await.err();
        assert_eq!(refused.map(|problem| problem.status()), status);
    }
}
