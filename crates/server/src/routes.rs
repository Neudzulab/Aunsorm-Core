use aes_gcm::{
    aead::{Aead, Payload},
    Aes256Gcm, KeyInit, Nonce,
};
use argon2::{
    password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString},
    Argon2,
};
use aunsorm_acme::AcmeJws;
use aunsorm_jwt::{Audience, Claims, Jwk, JwtError, VerificationOptions};
use aunsorm_pqc::{kem::KemAlgorithm, signature::SignatureAlgorithm};
use axum::body::{to_bytes, Body};
#[cfg(feature = "http3-experimental")]
use axum::middleware::{from_fn, Next};
use axum::{
    extract::{Path, Query, State},
    http::{header, HeaderMap, HeaderValue, Request, StatusCode},
    response::{IntoResponse, Response},
    routing::{delete, get, head, post},
    Extension, Json, Router,
};
use base64::{
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
    Engine as _,
};
use ed25519_dalek::SIGNATURE_LENGTH;
use hex::{decode, decode_to_slice};
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};
use std::array;
use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::env;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use time::OffsetDateTime;
use tower_http::compression::CompressionLayer;
use tower_http::cors::{AllowHeaders, AllowMethods, AllowOrigin, CorsLayer, ExposeHeaders};
use tower_http::decompression::RequestDecompressionLayer;
use tower_http::trace::{
    DefaultMakeSpan, DefaultOnFailure, DefaultOnRequest, DefaultOnResponse, TraceLayer,
};
use tower_http::LatencyUnit;
use tracing::Level;

use crate::acme::{
    AcmeProblem, FinalizeOrderOutcome, NewAccountOutcome, NewOrderOutcome, OrderLookupOutcome,
    RevokeCertOutcome,
};
use crate::service_auth::ServiceCaller;
use crate::telemetry::{
    METRIC_ACTIVE_TOKENS, METRIC_MDM_REGISTERED_DEVICES, METRIC_PENDING_AUTH_REQUESTS,
    METRIC_SFU_CONTEXTS,
};

mod acme;

// Global registered devices set for testing
static REGISTERED_DEVICES: Mutex<Option<HashSet<String>>> = Mutex::new(None);
static QUIC_REPLAY_GRACE_TRACKER: Mutex<Option<GraceReplayTracker>> = Mutex::new(None);

/// `SERVICE_MODE` için tanınan adlar.
///
/// Her adın kendi yönlendiricisi vardır (`build_service_mode_router`) ve yalnız o servisin
/// uç noktalarını açar. Listede olmayan bir ad yazım hatasıdır.
pub(crate) const KNOWN_SERVICE_MODES: [&str; 15] = [
    "gateway",
    "auth-service",
    "crypto-service",
    "x509-service",
    "kms-service",
    "mdm-service",
    "id-service",
    "acme-service",
    "pqc-service",
    "rng-service",
    "blockchain-service",
    "e2ee-service",
    "metrics-service",
    "cli-gateway",
    "sfu-service",
];

fn service_mode_from_binary_name(name: &str) -> Option<&'static str> {
    match name {
        "aunsorm-gateway" => Some("gateway"),
        "aunsorm-auth" => Some("auth-service"),
        "aunsorm-crypto" => Some("crypto-service"),
        "aunsorm-x509" => Some("x509-service"),
        "aunsorm-kms" => Some("kms-service"),
        "aunsorm-mdm" => Some("mdm-service"),
        "aunsorm-id" => Some("id-service"),
        "aunsorm-acme" => Some("acme-service"),
        "aunsorm-pqc" => Some("pqc-service"),
        "aunsorm-rng" => Some("rng-service"),
        "aunsorm-blockchain" => Some("blockchain-service"),
        "aunsorm-e2ee" => Some("e2ee-service"),
        "aunsorm-metrics" => Some("metrics-service"),
        "aunsorm-cli-gateway" => Some("cli-gateway"),
        _ => None,
    }
}

fn service_mode_from_port(port: u16) -> Option<&'static str> {
    match port {
        50010 => Some("gateway"),
        50011 => Some("auth-service"),
        50012 => Some("crypto-service"),
        50013 => Some("x509-service"),
        50014 => Some("kms-service"),
        50015 => Some("mdm-service"),
        50016 => Some("id-service"),
        50017 => Some("acme-service"),
        50018 => Some("pqc-service"),
        50019 => Some("rng-service"),
        50020 => Some("blockchain-service"),
        50021 => Some("e2ee-service"),
        50022 => Some("metrics-service"),
        50023 => Some("cli-gateway"),
        _ => None,
    }
}

fn detect_service_mode() -> Option<String> {
    if let Ok(raw_mode) = env::var("SERVICE_MODE") {
        let trimmed = raw_mode.trim();
        if !trimmed.is_empty() {
            return Some(trimmed.to_owned());
        }
    }

    if let Ok(exe_path) = env::current_exe() {
        if let Some(stem) = exe_path.file_stem().and_then(|value| value.to_str()) {
            if let Some(mode) = service_mode_from_binary_name(stem) {
                tracing::info!(binary = stem, "🔧 SERVICE_MODE inferred from binary name");
                return Some(mode.to_string());
            }
        }
    }

    if let Ok(listen_raw) = env::var("AUNSORM_LISTEN") {
        if let Ok(addr) = listen_raw.parse::<SocketAddr>() {
            if let Some(mode) = service_mode_from_port(addr.port()) {
                tracing::info!(
                    port = addr.port(),
                    "🔧 SERVICE_MODE inferred from listen port"
                );
                return Some(mode.to_string());
            }
        }
    }

    None
}

fn system_time_to_unix_seconds(time: SystemTime) -> u64 {
    time.duration_since(UNIX_EPOCH)
        .map_or(0, |duration| duration.as_secs())
}

fn audience_to_string(audience: Option<&Audience>, fallback: &str) -> String {
    match audience {
        Some(Audience::Single(value)) => value.clone(),
        Some(Audience::Multiple(values)) => {
            if values.is_empty() {
                fallback.to_string()
            } else {
                values.join(", ")
            }
        }
        None => fallback.to_string(),
    }
}

fn extract_related_id(claims: &Value) -> Option<String> {
    claims
        .get("relatedId")
        .and_then(Value::as_str)
        .map(str::to_owned)
}

fn map_jwt_error(err: &JwtError) -> String {
    match err {
        JwtError::Signature => "Invalid token signature".to_string(),
        JwtError::Expired => "Token expired".to_string(),
        JwtError::NotYetValid => "Token not yet valid".to_string(),
        JwtError::IssuedInFuture => "Token issued in the future".to_string(),
        JwtError::MissingJti => "Token missing jti claim".to_string(),
        JwtError::Replay => "Token replay detected".to_string(),
        JwtError::UnsupportedAlgorithm(alg) => format!("Unsupported JWT algorithm: {alg}"),
        JwtError::UnknownKey(kid) => format!("Unknown key id: {kid}"),
        JwtError::MissingKeyId => "Missing key id".to_string(),
        JwtError::Malformed | JwtError::Base64(_) => "Invalid token format".to_string(),
        JwtError::ClaimMismatch(claim) => format!("Claim mismatch: {claim}"),
        JwtError::InvalidClaim(claim, reason) => format!("Invalid claim {claim}: {reason}"),
        JwtError::JtiStore(message) => format!("JTI store error: {message}"),
        JwtError::Io(io) => format!("Token verification I/O error: {io}"),
        JwtError::Serde(err) => format!("Token payload error: {err}"),
        JwtError::TimeConversion => "Time conversion error".to_string(),
        _ => err.to_string(),
    }
}

const BEARER_KEYWORD: &str = "bearer";

fn contains_ascii_control(value: &str) -> bool {
    value.bytes().any(|byte| byte.is_ascii_control())
}

fn sanitize_token_input(token: &str) -> Cow<'_, str> {
    let trimmed = token.trim();

    if trimmed.is_empty() {
        return Cow::Borrowed(trimmed);
    }

    if trimmed.len() == BEARER_KEYWORD.len() && trimmed.eq_ignore_ascii_case(BEARER_KEYWORD) {
        return Cow::Owned(String::new());
    }

    if let Some((prefix, after_keyword)) = trimmed.split_at_checked(BEARER_KEYWORD.len()) {
        if prefix.eq_ignore_ascii_case(BEARER_KEYWORD)
            && after_keyword.starts_with(char::is_whitespace)
        {
            let mut offset = 0_usize;
            for ch in after_keyword.chars() {
                if ch == ' ' || ch == '\t' {
                    offset += ch.len_utf8();
                    continue;
                }
                if ch.is_whitespace() {
                    return Cow::Owned(String::new());
                }
                break;
            }

            let normalized = &after_keyword[offset..];
            if normalized.is_empty() || contains_ascii_control(normalized) {
                return Cow::Owned(String::new());
            }
            return Cow::Owned(normalized.to_owned());
        }
    }

    if contains_ascii_control(trimmed) {
        return Cow::Owned(String::new());
    }

    Cow::Borrowed(trimmed)
}

fn generate_refresh_token() -> String {
    let mut rng = AunsormNativeRng::new();
    let mut buf = [0_u8; 32];
    rng.fill_bytes(&mut buf);
    URL_SAFE_NO_PAD.encode(buf)
}

fn build_cors_layer(config: &CorsConfig) -> CorsLayer {
    let allow_origin = if config.allow_any_origin() {
        AllowOrigin::any()
    } else {
        AllowOrigin::list(config.allow_origins().iter().cloned())
    };

    let mut layer = CorsLayer::new()
        .allow_origin(allow_origin)
        .allow_methods(AllowMethods::list(config.allow_methods().iter().cloned()))
        .allow_headers(AllowHeaders::list(config.allow_headers().iter().cloned()))
        .expose_headers(ExposeHeaders::list(config.expose_headers().iter().cloned()));

    if config.allow_credentials() {
        layer = layer.allow_credentials(true);
    }

    if let Some(max_age) = config.max_age() {
        layer = layer.max_age(max_age);
    }

    layer
}
use crate::config::{CorsConfig, ServerConfig};
use crate::error::{ApiError, ErrorBody, ServerError};
use crate::fabric::{
    submit_audit_trail, AuditTrailSubmission, FabricAuditProofPayload, FabricDidError,
    FabricDidVerificationRequest, FabricTransactionReceipt,
};
use crate::quic::datagram::AuditOutcome;
#[cfg(feature = "http3-experimental")]
use crate::quic::datagram::{AudioPcmDatagram, DatagramChannel, MAX_PAYLOAD_BYTES};
#[cfg(feature = "http3-experimental")]
use crate::quic::{build_alt_svc_header_value, spawn_http3_poc, ALT_SVC_MAX_AGE};
use crate::state::{
    AuditProofDocument, ClockHealthStatus, MfaOutcome, OAuthClient, RefreshTokenRecord,
    ServerState, ANTARYON_CLIENT_ID, ANTARYON_RESERVED_PREFIX, ANTARYON_SUBJECT_PREFIX,
};
use crate::transparency::TransparencyEvent as LedgerTransparencyEvent;
use crate::webhook::ClientContext;
use crate::AunsormNativeRng;
use rand_core::RngCore;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use time::format_description::well_known::Rfc3339;

use aunsorm_core::{calib_from_text, Calibration};

const ZASIAN_MEDIA_AUDIENCE: &str = "zasian-media";
const PASSWORD_HASH_ALGORITHM: &str = "argon2id";

const MIN_ORG_SALT_LEN: usize = 8;

#[derive(Serialize)]
pub struct HealthResponse {
    status: &'static str,
    clock: ClockHealthStatus,
}

fn health_etag(response: &HealthResponse) -> String {
    let mut hasher = Sha256::new();
    hasher.update(response.status.as_bytes());
    hasher.update(response.clock.status.as_bytes());
    hasher.update(response.clock.max_ms.to_string().as_bytes());
    hasher.update(response.clock.authority.as_bytes());
    hasher.update(response.clock.attested_unix_ms.to_string().as_bytes());
    hasher.update(if response.clock.refresh_enabled {
        b"1"
    } else {
        b"0"
    });
    hasher.update(
        response
            .clock
            .message
            .as_deref()
            .unwrap_or_default()
            .as_bytes(),
    );
    format!("W/\"{:x}\"", hasher.finalize())
}

fn weak_etag_from_json<T: Serialize>(payload: &T) -> Option<String> {
    serde_json::to_vec(payload).ok().map(|bytes| {
        let digest = Sha256::digest(bytes);
        format!("W/\"{digest:x}\"")
    })
}

pub async fn health(
    State(state): State<Arc<ServerState>>,
    headers: HeaderMap,
) -> impl IntoResponse {
    let clock = state.clock_health_status().await;
    let status = if clock.status == "ok" {
        "OK"
    } else {
        "DEGRADED"
    };

    let response_payload = HealthResponse { status, clock };
    let etag = health_etag(&response_payload);

    let is_not_modified = headers
        .get(header::IF_NONE_MATCH)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| value == etag);

    if is_not_modified {
        let mut response = StatusCode::NOT_MODIFIED.into_response();
        if let Ok(etag_value) = HeaderValue::from_str(&etag) {
            response.headers_mut().insert(header::ETAG, etag_value);
        }
        response
            .headers_mut()
            .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-cache"));
        return response;
    }

    let mut response = Json(response_payload).into_response();
    if let Ok(etag_value) = HeaderValue::from_str(&etag) {
        response.headers_mut().insert(header::ETAG, etag_value);
    }
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-cache"));
    response
}

pub async fn metrics(State(state): State<Arc<ServerState>>) -> Result<impl IntoResponse, ApiError> {
    let now = SystemTime::now();
    let pending = state.auth_request_count().await;
    let active = state.active_token_count(now).await.map_err(|err| {
        ApiError::server_error(format!("Aktif token sayısı sorgulanamadı: {err}"))
    })?;
    let sfu = state.sfu_context_count(now).await;
    let devices = state
        .registered_device_count()
        .map_err(|err| ApiError::server_error(format!("Kayıtlı cihaz sayısı alınamadı: {err}")))?;

    let metrics_text = format!(
        "# HELP {METRIC_PENDING_AUTH_REQUESTS} Pending PKCE authorization requests\n\
         # TYPE {METRIC_PENDING_AUTH_REQUESTS} gauge\n\
         {METRIC_PENDING_AUTH_REQUESTS} {pending}\n\n\
         # HELP {METRIC_ACTIVE_TOKENS} Active OAuth tokens\n\
         # TYPE {METRIC_ACTIVE_TOKENS} gauge\n\
         {METRIC_ACTIVE_TOKENS} {active}\n\n\
         # HELP {METRIC_SFU_CONTEXTS} Active SFU contexts\n\
         # TYPE {METRIC_SFU_CONTEXTS} gauge\n\
         {METRIC_SFU_CONTEXTS} {sfu}\n\n\
         # HELP {METRIC_MDM_REGISTERED_DEVICES} Registered MDM devices\n\
         # TYPE {METRIC_MDM_REGISTERED_DEVICES} gauge\n\
         {METRIC_MDM_REGISTERED_DEVICES} {devices}\n",
    );

    Ok((
        StatusCode::OK,
        [(header::CONTENT_TYPE, "text/plain; version=0.0.4")],
        metrics_text,
    ))
}

// Random Number endpoint
#[derive(Deserialize)]
pub struct RandomNumberQuery {
    #[serde(default = "default_min")]
    pub min: u64,
    #[serde(default = "default_max")]
    pub max: u64,
}

const fn default_min() -> u64 {
    0
}
const fn default_max() -> u64 {
    100
}

#[derive(Serialize)]
pub struct RandomNumberResponse {
    pub value: u64,
    pub min: u64,
    pub max: u64,
    pub entropy: String,
}

#[derive(Deserialize)]
pub struct CalibrationRequest {
    pub org_salt: String,
    pub calib_text: String,
}

#[derive(Serialize)]
pub struct CalibrationRangeResponse {
    pub start: u16,
    pub end: u16,
    pub step: u16,
}

#[derive(Serialize)]
pub struct CalibrationInspectResponse {
    pub calibration_id: String,
    pub note_text: String,
    pub alpha_long: u16,
    pub alpha_short: u16,
    pub beta_long: u16,
    pub beta_short: u16,
    pub tau: u16,
    pub fingerprint: String,
    pub fingerprint_hex: String,
    pub ranges: [CalibrationRangeResponse; 5],
}

#[derive(Serialize)]
pub struct CalibrationVerifyResponse {
    pub calibration_id: String,
    pub fingerprint_b64: String,
    pub fingerprint_hex: String,
    pub expectations: CalibrationVerifyExpectations,
    pub results: CalibrationVerifyResults,
}

#[derive(Serialize)]
pub struct CalibrationVerifyExpectations {
    pub id: Option<String>,
    pub fingerprint_b64: Option<String>,
    pub fingerprint_hex: Option<String>,
}

#[derive(Serialize)]
pub struct CalibrationVerifyResults {
    pub id: Option<bool>,
    pub fingerprint_b64: Option<bool>,
    pub fingerprint_hex: Option<bool>,
}

pub async fn calib_inspect(
    Json(request): Json<CalibrationRequest>,
) -> Result<Json<CalibrationInspectResponse>, ApiError> {
    let (calibration, _) = parse_calibration_request(&request)?;
    let response = build_calibration_inspect_response(&calibration);
    Ok(Json(response))
}

pub async fn calib_verify(
    State(state): State<Arc<ServerState>>,
    Json(request): Json<CalibrationRequest>,
) -> Result<(StatusCode, Json<CalibrationVerifyResponse>), ApiError> {
    let (calibration, _) = parse_calibration_request(&request)?;
    let expected_hex = state.audit_proof_document().await.calibration_fingerprint;
    let expected_b64 = hex_to_fingerprint_b64(&expected_hex)?;
    let actual_hex = calibration.fingerprint_hex();
    let actual_b64 = calibration.fingerprint_b64();
    let matches = actual_hex == expected_hex;

    if !matches {
        state
            .record_calibration_failure(calibration.id.as_str(), &expected_hex, &actual_hex)
            .await;
    }

    let response = CalibrationVerifyResponse {
        calibration_id: calibration.id.as_str().to_owned(),
        fingerprint_b64: actual_b64,
        fingerprint_hex: actual_hex,
        expectations: CalibrationVerifyExpectations {
            id: None,
            fingerprint_b64: Some(expected_b64),
            fingerprint_hex: Some(expected_hex),
        },
        results: CalibrationVerifyResults {
            id: None,
            fingerprint_b64: Some(matches),
            fingerprint_hex: Some(matches),
        },
    };

    let status = if matches {
        StatusCode::OK
    } else if state.strict() {
        StatusCode::UNPROCESSABLE_ENTITY
    } else {
        StatusCode::OK
    };

    Ok((status, Json(response)))
}

fn parse_calibration_request(
    request: &CalibrationRequest,
) -> Result<(Calibration, String), ApiError> {
    let org_salt = decode_org_salt(&request.org_salt)?;
    let calib_text = normalize_calibration_text_input(&request.calib_text)?;
    calib_from_text(&org_salt, &calib_text)
        .map_err(|err| ApiError::invalid_request(format!("calibration error: {err}")))
}

fn build_calibration_inspect_response(calibration: &Calibration) -> CalibrationInspectResponse {
    let ranges = array::from_fn(|idx| {
        let range = calibration.ranges[idx];
        CalibrationRangeResponse {
            start: range.start,
            end: range.end,
            step: range.step,
        }
    });

    CalibrationInspectResponse {
        calibration_id: calibration.id.as_str().to_owned(),
        note_text: calibration.note_text().to_owned(),
        alpha_long: calibration.alpha_long,
        alpha_short: calibration.alpha_short,
        beta_long: calibration.beta_long,
        beta_short: calibration.beta_short,
        tau: calibration.tau,
        fingerprint: calibration.fingerprint_b64(),
        fingerprint_hex: calibration.fingerprint_hex(),
        ranges,
    }
}

fn decode_org_salt(value: &str) -> Result<Vec<u8>, ApiError> {
    let trimmed = value.trim();
    let decoded = STANDARD.decode(trimmed).map_err(|err| {
        ApiError::invalid_request(format!("org_salt base64 decode failed: {err}"))
    })?;
    if decoded.len() < MIN_ORG_SALT_LEN {
        return Err(ApiError::invalid_request(format!(
            "org_salt must be at least {MIN_ORG_SALT_LEN} bytes"
        )));
    }
    Ok(decoded)
}

fn normalize_calibration_text_input(value: &str) -> Result<String, ApiError> {
    let mut owned = value.to_owned();
    strip_utf8_bom_mut(&mut owned);
    if owned.trim().is_empty() {
        return Err(ApiError::invalid_request(
            "calibration text cannot be empty",
        ));
    }
    Ok(owned)
}

fn strip_utf8_bom_mut(value: &mut String) {
    const UTF8_BOM: char = '\u{feff}';
    if value.starts_with(UTF8_BOM) {
        value.drain(..UTF8_BOM.len_utf8());
    }
}

fn hex_to_fingerprint_b64(expected_hex: &str) -> Result<String, ApiError> {
    let bytes = decode(expected_hex).map_err(|err| {
        ApiError::server_error(format!(
            "configured calibration fingerprint is not valid hex: {err}"
        ))
    })?;
    Ok(URL_SAFE_NO_PAD.encode(bytes))
}

const ML_KEM_768_ALIASES: &[&str] = &["mlkem768", "kyber-768", "kyber768"];
const ML_KEM_1024_ALIASES: &[&str] = &["mlkem1024", "kyber-1024", "kyber1024"];
const ML_DSA_65_ALIASES: &[&str] = &["mldsa65"];
const FALCON_512_ALIASES: &[&str] = &["falcon512"];
const SPHINCS_SHAKE_128F_ALIASES: &[&str] = &[
    "sphincs-shake-128f",
    "sphincsplus-shake-128f",
    "sphincsplusshake128f",
];

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct PqcCapabilitiesResponse {
    strict: PqcStrictMode,
    kem: Vec<KemCapability>,
    signatures: Vec<SignatureCapability>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct PqcStrictMode {
    env_var: &'static str,
    default_enabled: bool,
    fail_if_unavailable: bool,
    description: &'static str,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct KemCapability {
    algorithm: &'static str,
    available: bool,
    nist_category: &'static str,
    public_key_bytes: usize,
    secret_key_bytes: usize,
    ciphertext_bytes: usize,
    shared_secret_bytes: usize,
    aliases: &'static [&'static str],
    description: &'static str,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct SignatureCapability {
    algorithm: &'static str,
    available: bool,
    deterministic: bool,
    nist_category: &'static str,
    public_key_bytes: usize,
    secret_key_bytes: usize,
    signature_bytes: usize,
    aliases: &'static [&'static str],
    client_actions: Vec<&'static str>,
    runtime_assertions: Vec<&'static str>,
    references: Vec<&'static str>,
    description: &'static str,
}

#[derive(Debug, Serialize, Deserialize)]
struct Http3DatagramChannelDescriptor {
    channel: u8,
    label: Cow<'static, str>,
    purpose: Cow<'static, str>,
}

#[derive(Debug, Serialize, Deserialize)]
struct Http3DatagramCapabilities {
    supported: bool,
    max_payload_bytes: Option<usize>,
    channels: Vec<Http3DatagramChannelDescriptor>,
    audio_profile: Option<Http3AudioDatagramProfile>,
    notes: Option<Cow<'static, str>>,
}

#[derive(Debug, Serialize, Deserialize)]
struct Http3CapabilitiesResponse {
    enabled: bool,
    status: Cow<'static, str>,
    alt_svc_port: Option<u16>,
    alt_svc_max_age: Option<u32>,
    datagrams: Http3DatagramCapabilities,
}

#[derive(Debug, Serialize, Deserialize)]
struct Http3AudioDatagramProfile {
    channel: u8,
    sample_rate_hz: u32,
    channels: u8,
    sample_format: Cow<'static, str>,
    frame_samples: u16,
    frame_duration_ms: u16,
    fragmentation: Cow<'static, str>,
}

pub async fn random_number(
    State(state): State<Arc<ServerState>>,
    Query(params): Query<RandomNumberQuery>,
) -> Result<Response, ApiError> {
    let min = params.min;
    let max = params.max;

    if min > max {
        return Err(ApiError::invalid_request(
            "min value cannot be greater than max value",
        ));
    }

    let (value, entropy) = state.random_value_with_proof(min, max);
    let mut response = Json(RandomNumberResponse {
        value,
        min,
        max,
        entropy: hex::encode(entropy),
    })
    .into_response();

    let headers = response.headers_mut();
    headers.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("no-store, no-cache, must-revalidate"),
    );
    headers.insert(header::PRAGMA, HeaderValue::from_static("no-cache"));
    headers.insert(header::EXPIRES, HeaderValue::from_static("0"));
    headers.insert(
        "x-aunsorm-rng-policy",
        HeaderValue::from_static("external-only"),
    );

    Ok(response)
}

fn build_pqc_capabilities_document() -> PqcCapabilitiesResponse {
    PqcCapabilitiesResponse {
        strict: PqcStrictMode {
            env_var: "AUNSORM_STRICT",
            default_enabled: false,
            fail_if_unavailable: true,
            description:
                "Set to `1` or `true` to require PQC negotiation and reject classical fallbacks.",
        },
        kem: build_kem_capabilities(),
        signatures: build_signature_capabilities(),
    }
}

fn build_kem_capabilities() -> Vec<KemCapability> {
    [
        (
            KemAlgorithm::MlKem768,
            "3",
            1_184,
            2_400,
            1_088,
            32,
            ML_KEM_768_ALIASES,
            "Module-lattice KEM aligned with ML-KEM-768 / Kyber768 parameters.",
        ),
        (
            KemAlgorithm::MlKem1024,
            "5",
            1_568,
            3_168,
            1_568,
            32,
            ML_KEM_1024_ALIASES,
            "Module-lattice KEM aligned with ML-KEM-1024 / Kyber1024 parameters.",
        ),
    ]
    .into_iter()
    .map(
        |(
            algorithm,
            nist_category,
            public_key_bytes,
            secret_key_bytes,
            ciphertext_bytes,
            shared_secret_bytes,
            aliases,
            description,
        )| {
            KemCapability {
                algorithm: algorithm.name(),
                available: algorithm.is_available(),
                nist_category,
                public_key_bytes,
                secret_key_bytes,
                ciphertext_bytes,
                shared_secret_bytes,
                aliases,
                description,
            }
        },
    )
    .collect()
}

fn build_signature_capabilities() -> Vec<SignatureCapability> {
    [
        (
            SignatureAlgorithm::MlDsa65,
            ML_DSA_65_ALIASES,
            "Module-lattice signature (ML-DSA-65, NIST category 3).",
        ),
        (
            SignatureAlgorithm::Falcon512,
            FALCON_512_ALIASES,
            "Floating-point lattice signature optimized for bandwidth-sensitive deployments.",
        ),
        (
            SignatureAlgorithm::SphincsShake128f,
            SPHINCS_SHAKE_128F_ALIASES,
            "Stateless hash-based signature using the SHAKE-128f-simple parameter set.",
        ),
    ]
    .into_iter()
    .map(|(algorithm, aliases, description)| {
        let checklist = algorithm.checklist();
        SignatureCapability {
            algorithm: algorithm.name(),
            available: algorithm.is_available(),
            deterministic: checklist.deterministic(),
            nist_category: checklist.nist_category(),
            public_key_bytes: checklist.public_key_bytes(),
            secret_key_bytes: checklist.secret_key_bytes(),
            signature_bytes: checklist.signature_bytes(),
            aliases,
            client_actions: checklist.client_actions().collect(),
            runtime_assertions: checklist.runtime_assertions().collect(),
            references: checklist.references().collect(),
            description,
        }
    })
    .collect()
}

async fn pqc_capabilities(headers: HeaderMap) -> impl IntoResponse {
    let response_payload = build_pqc_capabilities_document();
    let etag = weak_etag_from_json(&response_payload);

    let is_not_modified = headers
        .get(header::IF_NONE_MATCH)
        .and_then(|value| value.to_str().ok())
        .zip(etag.as_deref())
        .is_some_and(|(incoming, current)| incoming == current);

    if is_not_modified {
        let mut response = StatusCode::NOT_MODIFIED.into_response();
        if let Some(etag) = etag
            .as_deref()
            .and_then(|value| HeaderValue::from_str(value).ok())
        {
            response.headers_mut().insert(header::ETAG, etag);
        }
        response
            .headers_mut()
            .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-cache"));
        return response;
    }

    let mut response = Json(response_payload).into_response();
    if let Some(etag) = etag
        .as_deref()
        .and_then(|value| HeaderValue::from_str(value).ok())
    {
        response.headers_mut().insert(header::ETAG, etag);
    }
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-cache"));
    response
}

fn respond_with_conditional_etag<T: Serialize>(
    status: StatusCode,
    payload: T,
    headers: HeaderMap,
) -> Response {
    let etag = weak_etag_from_json(&payload);

    let is_not_modified = headers
        .get(header::IF_NONE_MATCH)
        .and_then(|value| value.to_str().ok())
        .zip(etag.as_deref())
        .is_some_and(|(incoming, current)| incoming == current);

    if is_not_modified {
        let mut response = StatusCode::NOT_MODIFIED.into_response();
        if let Some(etag) = etag
            .as_deref()
            .and_then(|value| HeaderValue::from_str(value).ok())
        {
            response.headers_mut().insert(header::ETAG, etag);
        }
        response
            .headers_mut()
            .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-cache"));
        return response;
    }

    let mut response = (status, Json(payload)).into_response();
    if let Some(etag) = etag
        .as_deref()
        .and_then(|value| HeaderValue::from_str(value).ok())
    {
        response.headers_mut().insert(header::ETAG, etag);
    }
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-cache"));
    response
}

#[derive(Serialize)]
struct QuicFingerprintResponse {
    fingerprint_hex: String,
    certificate_sha256: String,
}

/// GET /security/quic-fingerprint
///
/// Zasian SFU ve diğer servisler QUIC/TLS kalibrasyon parmak izini bu
/// endpoint üzerinden alır. `certificate_sha256` alanı kolon-ayrılmış
/// büyük harf hex çiftleri formatındadır (ör. "AA:BB:CC:...").
async fn quic_fingerprint(State(state): State<Arc<ServerState>>) -> impl IntoResponse {
    let hex = state.audit_proof_document().await.calibration_fingerprint;
    let certificate_sha256 = hex
        .as_bytes()
        .chunks(2)
        .map(|chunk| std::str::from_utf8(chunk).unwrap_or("??").to_uppercase())
        .collect::<Vec<_>>()
        .join(":");
    Json(QuicFingerprintResponse {
        fingerprint_hex: hex,
        certificate_sha256,
    })
}

#[cfg(feature = "http3-experimental")]
async fn http3_capabilities(
    State(state): State<Arc<ServerState>>,
    headers: HeaderMap,
) -> impl IntoResponse {
    let response = Http3CapabilitiesResponse {
        enabled: true,
        status: Cow::Borrowed("active"),
        alt_svc_port: Some(state.listen_port()),
        alt_svc_max_age: Some(ALT_SVC_MAX_AGE),
        datagrams: Http3DatagramCapabilities {
            supported: true,
            max_payload_bytes: Some(MAX_PAYLOAD_BYTES),
            channels: vec![
                Http3DatagramChannelDescriptor {
                    channel: DatagramChannel::Telemetry.as_u8(),
                    label: Cow::Borrowed("telemetry"),
                    purpose: Cow::Borrowed(
                        "OpenTelemetry metrik anlık görüntüsü (OtelPayload)",
                    ),
                },
                Http3DatagramChannelDescriptor {
                    channel: DatagramChannel::Audit.as_u8(),
                    label: Cow::Borrowed("audit"),
                    purpose: Cow::Borrowed("Yetkilendirme denetim olayları (AuditEvent)"),
                },
                Http3DatagramChannelDescriptor {
                    channel: DatagramChannel::Ratchet.as_u8(),
                    label: Cow::Borrowed("ratchet"),
                    purpose: Cow::Borrowed(
                        "Oturum ratchet ilerleme gözlemleri (RatchetProbe)",
                    ),
                },
                Http3DatagramChannelDescriptor {
                    channel: DatagramChannel::Audio.as_u8(),
                    label: Cow::Borrowed("audio"),
                    purpose: Cow::Borrowed("96kHz mono PCM ses shard'ları (AudioPcmDatagram)"),
                },
            ],
            audio_profile: Some(Http3AudioDatagramProfile {
                channel: DatagramChannel::Audio.as_u8(),
                sample_rate_hz: AudioPcmDatagram::SAMPLE_RATE_HZ,
                channels: AudioPcmDatagram::CHANNELS,
                sample_format: Cow::Borrowed("pcm_s16le"),
                frame_samples: AudioPcmDatagram::FRAME_SAMPLES,
                frame_duration_ms: AudioPcmDatagram::FRAME_DURATION_MS,
                fragmentation: Cow::Borrowed(
                    "10ms / 960-sample frame'ler 1350B wire sınırı nedeniyle çoklu datagram shard'larına bölünür; shard'lar fragment_index ve fragment_count alanlarıyla yeniden birleştirilir.",
                ),
            }),
            notes: Some(Cow::Borrowed(
                "Datagram yükleri postcard ile serileştirilir; en fazla 1150 bayt payload desteklenir. Audio channel 96kHz mono PCM_s16le shard'ları taşır.",
            )),
        },
    };
    respond_with_conditional_etag(StatusCode::OK, response, headers)
}

#[cfg(not(feature = "http3-experimental"))]
async fn http3_capabilities(
    State(_state): State<Arc<ServerState>>,
    headers: HeaderMap,
) -> impl IntoResponse {
    let response = Http3CapabilitiesResponse {
        enabled: false,
        status: Cow::Borrowed("feature_disabled"),
        alt_svc_port: None,
        alt_svc_max_age: None,
        datagrams: Http3DatagramCapabilities {
            supported: false,
            max_payload_bytes: None,
            channels: Vec::new(),
            audio_profile: None,
            notes: Some(Cow::Borrowed(
                "HTTP/3 desteği pasif. `--features http3-experimental` ile derleyerek etkinleştirin.",
            )),
        },
    };
    respond_with_conditional_etag(StatusCode::NOT_IMPLEMENTED, response, headers)
}

const APPLICATION_JOSE_JSON: &str = "application/jose+json";

/// ACME JWS gövdeleri (hesap anahtarı, CSR, sertifika) birkaç kilobaytı geçmez.
/// Sınır, sıkıştırılmış tek bir isteğin belleği tüketmesini engeller.
const ACME_MAX_BODY_BYTES: usize = 64 * 1024;

fn is_jose_content_type(headers: &HeaderMap) -> bool {
    headers
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| {
            value
                .split(';')
                .next()
                .is_some_and(|mime| mime.trim().eq_ignore_ascii_case(APPLICATION_JOSE_JSON))
        })
}

#[allow(clippy::redundant_pub_crate)]
pub(crate) fn apply_acme_headers(response: &mut Response, nonce: &str) {
    let replay_name = header::HeaderName::from_static("replay-nonce");
    let value = HeaderValue::from_str(nonce).expect("nonce header değeri geçerli olmalı");
    response.headers_mut().insert(replay_name, value);
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
}

#[allow(clippy::redundant_pub_crate)]
pub(crate) fn acme_problem_response(problem: &AcmeProblem, nonce: &str) -> Response {
    let mut response = (problem.status(), Json(problem.body())).into_response();
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/problem+json"),
    );
    apply_acme_headers(&mut response, nonce);
    response
}

fn acme_account_response(outcome: NewAccountOutcome, nonce: &str) -> Response {
    let mut response = (outcome.status, Json(outcome.response)).into_response();
    apply_acme_headers(&mut response, nonce);
    if let Ok(value) = HeaderValue::from_str(&outcome.location) {
        response.headers_mut().insert(header::LOCATION, value);
    }
    if let Some(link) = outcome.link_terms {
        let formatted = format!("<{link}>; rel=\"terms-of-service\"");
        if let Ok(value) = HeaderValue::from_str(&formatted) {
            response.headers_mut().insert(header::LINK, value);
        }
    }
    response
}

fn acme_order_response(outcome: NewOrderOutcome, nonce: &str) -> Response {
    let mut response = (StatusCode::CREATED, Json(outcome.response)).into_response();
    apply_acme_headers(&mut response, nonce);
    if let Ok(value) = HeaderValue::from_str(&outcome.location) {
        response.headers_mut().insert(header::LOCATION, value);
    }
    response
}

fn acme_finalize_response(outcome: FinalizeOrderOutcome, nonce: &str) -> Response {
    let mut response = (StatusCode::OK, Json(outcome.response)).into_response();
    apply_acme_headers(&mut response, nonce);
    if let Ok(value) = HeaderValue::from_str(&outcome.location) {
        response.headers_mut().insert(header::LOCATION, value);
    }
    response
}

fn acme_order_status_response(outcome: OrderLookupOutcome, nonce: &str) -> Response {
    let mut response = (StatusCode::OK, Json(outcome.response)).into_response();
    apply_acme_headers(&mut response, nonce);
    if let Ok(value) = HeaderValue::from_str(&outcome.location) {
        response.headers_mut().insert(header::LOCATION, value);
    }
    response
}

fn acme_revoke_response(outcome: &RevokeCertOutcome, nonce: &str) -> Response {
    #[derive(Serialize)]
    struct Body {
        status: &'static str,
        #[serde(rename = "revokedAt", with = "time::serde::rfc3339")]
        revoked_at: OffsetDateTime,
        #[serde(skip_serializing_if = "Option::is_none")]
        reason: Option<u8>,
    }

    let body = Body {
        status: "revoked",
        revoked_at: outcome.revoked_at,
        reason: outcome.reason,
    };
    let mut response = (StatusCode::OK, Json(body)).into_response();
    apply_acme_headers(&mut response, nonce);
    response
}

async fn acme_new_account(
    State(state): State<Arc<ServerState>>,
    request: Request<Body>,
) -> Response {
    let service = state.acme();
    let (parts, body) = request.into_parts();
    if !is_jose_content_type(&parts.headers) {
        let nonce = service.next_nonce().await;
        let problem =
            AcmeProblem::malformed("Content-Type application/jose+json olarak ayarlanmalıdır");
        return acme_problem_response(&problem, &nonce);
    }

    let body_bytes = match to_bytes(body, ACME_MAX_BODY_BYTES).await {
        Ok(bytes) => bytes,
        Err(err) => {
            let nonce = service.next_nonce().await;
            let problem = AcmeProblem::server_internal(format!("İstek gövdesi okunamadı: {err}"));
            return acme_problem_response(&problem, &nonce);
        }
    };

    let jws: AcmeJws = match serde_json::from_slice(&body_bytes) {
        Ok(value) => value,
        Err(err) => {
            let nonce = service.next_nonce().await;
            let problem =
                AcmeProblem::malformed(format!("ACME JWS gövdesi ayrıştırılamadı: {err}"));
            return acme_problem_response(&problem, &nonce);
        }
    };

    match service.handle_new_account(jws).await {
        Ok(outcome) => {
            let nonce = service.next_nonce().await;
            acme_account_response(outcome, &nonce)
        }
        Err(problem) => {
            let nonce = service.next_nonce().await;
            acme_problem_response(&problem, &nonce)
        }
    }
}

async fn acme_account_lookup(
    Path(account_id): Path<String>,
    State(state): State<Arc<ServerState>>,
    request: Request<Body>,
) -> Response {
    let service = state.acme();
    let (parts, body) = request.into_parts();
    if !is_jose_content_type(&parts.headers) {
        let nonce = service.next_nonce().await;
        let problem =
            AcmeProblem::malformed("Content-Type application/jose+json olarak ayarlanmalıdır");
        return acme_problem_response(&problem, &nonce);
    }

    let body_bytes = match to_bytes(body, ACME_MAX_BODY_BYTES).await {
        Ok(bytes) => bytes,
        Err(err) => {
            let nonce = service.next_nonce().await;
            let problem = AcmeProblem::server_internal(format!("İstek gövdesi okunamadı: {err}"));
            return acme_problem_response(&problem, &nonce);
        }
    };

    let jws: AcmeJws = match serde_json::from_slice(&body_bytes) {
        Ok(value) => value,
        Err(err) => {
            let nonce = service.next_nonce().await;
            let problem =
                AcmeProblem::malformed(format!("ACME JWS gövdesi ayrıştırılamadı: {err}"));
            return acme_problem_response(&problem, &nonce);
        }
    };

    match service.handle_account_lookup(&account_id, jws).await {
        Ok(outcome) => {
            let nonce = service.next_nonce().await;
            acme_account_response(outcome, &nonce)
        }
        Err(problem) => {
            let nonce = service.next_nonce().await;
            acme_problem_response(&problem, &nonce)
        }
    }
}

async fn acme_new_order(State(state): State<Arc<ServerState>>, request: Request<Body>) -> Response {
    let service = state.acme();
    let (parts, body) = request.into_parts();
    if !is_jose_content_type(&parts.headers) {
        let nonce = service.next_nonce().await;
        let problem =
            AcmeProblem::malformed("Content-Type application/jose+json olarak ayarlanmalıdır");
        return acme_problem_response(&problem, &nonce);
    }

    let body_bytes = match to_bytes(body, ACME_MAX_BODY_BYTES).await {
        Ok(bytes) => bytes,
        Err(err) => {
            let nonce = service.next_nonce().await;
            let problem = AcmeProblem::server_internal(format!("İstek gövdesi okunamadı: {err}"));
            return acme_problem_response(&problem, &nonce);
        }
    };

    let jws: AcmeJws = match serde_json::from_slice(&body_bytes) {
        Ok(value) => value,
        Err(err) => {
            let nonce = service.next_nonce().await;
            let problem =
                AcmeProblem::malformed(format!("ACME JWS gövdesi ayrıştırılamadı: {err}"));
            return acme_problem_response(&problem, &nonce);
        }
    };

    match service.handle_new_order(jws).await {
        Ok(outcome) => {
            let nonce = service.next_nonce().await;
            acme_order_response(outcome, &nonce)
        }
        Err(problem) => {
            let nonce = service.next_nonce().await;
            acme_problem_response(&problem, &nonce)
        }
    }
}

async fn acme_order_status(
    Path(order_id): Path<String>,
    State(state): State<Arc<ServerState>>,
    request: Request<Body>,
) -> Response {
    let service = state.acme();
    let (parts, body) = request.into_parts();
    if !is_jose_content_type(&parts.headers) {
        let nonce = service.next_nonce().await;
        let problem =
            AcmeProblem::malformed("Content-Type application/jose+json olarak ayarlanmalıdır");
        return acme_problem_response(&problem, &nonce);
    }

    let body_bytes = match to_bytes(body, ACME_MAX_BODY_BYTES).await {
        Ok(bytes) => bytes,
        Err(err) => {
            let nonce = service.next_nonce().await;
            let problem = AcmeProblem::server_internal(format!("İstek gövdesi okunamadı: {err}"));
            return acme_problem_response(&problem, &nonce);
        }
    };

    let jws: AcmeJws = match serde_json::from_slice(&body_bytes) {
        Ok(value) => value,
        Err(err) => {
            let nonce = service.next_nonce().await;
            let problem =
                AcmeProblem::malformed(format!("ACME JWS gövdesi ayrıştırılamadı: {err}"));
            return acme_problem_response(&problem, &nonce);
        }
    };

    match service.handle_order_lookup(&order_id, jws).await {
        Ok(outcome) => {
            let nonce = service.next_nonce().await;
            acme_order_status_response(outcome, &nonce)
        }
        Err(problem) => {
            let nonce = service.next_nonce().await;
            acme_problem_response(&problem, &nonce)
        }
    }
}

async fn acme_finalize_order(
    Path(order_id): Path<String>,
    State(state): State<Arc<ServerState>>,
    request: Request<Body>,
) -> Response {
    let service = state.acme();
    let (parts, body) = request.into_parts();
    if !is_jose_content_type(&parts.headers) {
        let nonce = service.next_nonce().await;
        let problem =
            AcmeProblem::malformed("Content-Type application/jose+json olarak ayarlanmalıdır");
        return acme_problem_response(&problem, &nonce);
    }

    let body_bytes = match to_bytes(body, ACME_MAX_BODY_BYTES).await {
        Ok(bytes) => bytes,
        Err(err) => {
            let nonce = service.next_nonce().await;
            let problem = AcmeProblem::server_internal(format!("İstek gövdesi okunamadı: {err}"));
            return acme_problem_response(&problem, &nonce);
        }
    };

    let jws: AcmeJws = match serde_json::from_slice(&body_bytes) {
        Ok(value) => value,
        Err(err) => {
            let nonce = service.next_nonce().await;
            let problem =
                AcmeProblem::malformed(format!("ACME JWS gövdesi ayrıştırılamadı: {err}"));
            return acme_problem_response(&problem, &nonce);
        }
    };

    match service.handle_finalize_order(&order_id, jws).await {
        Ok(outcome) => {
            let nonce = service.next_nonce().await;
            acme_finalize_response(outcome, &nonce)
        }
        Err(problem) => {
            let nonce = service.next_nonce().await;
            acme_problem_response(&problem, &nonce)
        }
    }
}

/// ACME isteğinin JWS gövdesini okur; hata durumunda hazır yanıtı döndürür.
async fn read_acme_jws(
    service: &crate::acme::AcmeService,
    request: Request<Body>,
) -> Result<AcmeJws, Box<Response>> {
    let (parts, body) = request.into_parts();
    let problem = if is_jose_content_type(&parts.headers) {
        match to_bytes(body, ACME_MAX_BODY_BYTES).await {
            Ok(bytes) => match serde_json::from_slice(&bytes) {
                Ok(jws) => return Ok(jws),
                Err(err) => {
                    AcmeProblem::malformed(format!("ACME JWS gövdesi ayrıştırılamadı: {err}"))
                }
            },
            Err(err) => AcmeProblem::malformed(format!("İstek gövdesi okunamadı: {err}")),
        }
    } else {
        AcmeProblem::malformed("Content-Type application/jose+json olarak ayarlanmalıdır")
    };
    Err(Box::new(acme_problem_response(
        &problem,
        &service.next_nonce().await,
    )))
}

async fn acme_authorization(
    Path(authorization_id): Path<String>,
    State(state): State<Arc<ServerState>>,
    request: Request<Body>,
) -> Response {
    let service = state.acme();
    let jws = match read_acme_jws(service, request).await {
        Ok(jws) => jws,
        Err(response) => return *response,
    };
    let result = service
        .handle_authorization_lookup(&authorization_id, jws)
        .await;
    let nonce = service.next_nonce().await;
    match result {
        Ok(authorization) => {
            let mut response = Json(authorization).into_response();
            apply_acme_headers(&mut response, &nonce);
            response
        }
        Err(problem) => acme_problem_response(&problem, &nonce),
    }
}

async fn acme_challenge(
    Path(authorization_id): Path<String>,
    State(state): State<Arc<ServerState>>,
    request: Request<Body>,
) -> Response {
    let service = state.acme();
    let jws = match read_acme_jws(service, request).await {
        Ok(jws) => jws,
        Err(response) => return *response,
    };
    let result = service.handle_challenge(&authorization_id, jws).await;
    let nonce = service.next_nonce().await;
    match result {
        Ok(outcome) => {
            let mut response = Json(outcome.response).into_response();
            apply_acme_headers(&mut response, &nonce);
            let up = format!("<{}>; rel=\"up\"", outcome.authorization_url);
            if let Ok(value) = HeaderValue::from_str(&up) {
                response.headers_mut().insert(header::LINK, value);
            }
            response
        }
        Err(problem) => acme_problem_response(&problem, &nonce),
    }
}

async fn acme_get_certificate(
    Path(order_id): Path<String>,
    State(state): State<Arc<ServerState>>,
) -> Response {
    let service = state.acme();
    match service.certificate_pem_bundle(&order_id).await {
        Ok(bundle) => {
            let nonce = service.next_nonce().await;
            let mut response = Response::new(Body::from(bundle));
            *response.status_mut() = StatusCode::OK;
            response.headers_mut().insert(
                header::CONTENT_TYPE,
                HeaderValue::from_static("text/plain; charset=utf-8"),
            );
            apply_acme_headers(&mut response, &nonce);
            response
        }
        Err(problem) => {
            let nonce = service.next_nonce().await;
            acme_problem_response(&problem, &nonce)
        }
    }
}

/// CA'nın iptal listesi; sertifikaların CRL dağıtım noktası buradır.
async fn acme_revocation_list(State(state): State<Arc<ServerState>>) -> Response {
    match state.acme().revocation_list() {
        Ok(der) => (
            [
                (header::CONTENT_TYPE, "application/pkix-crl"),
                (header::CACHE_CONTROL, "public, max-age=300"),
            ],
            der,
        )
            .into_response(),
        Err(error) => {
            tracing::error!(%error, "ACME iptal listesi üretilemedi");
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
    }
}

async fn acme_revoke_certificate(
    State(state): State<Arc<ServerState>>,
    request: Request<Body>,
) -> Response {
    let service = state.acme();
    let (parts, body) = request.into_parts();
    if !is_jose_content_type(&parts.headers) {
        let nonce = service.next_nonce().await;
        let problem =
            AcmeProblem::malformed("Content-Type application/jose+json olarak ayarlanmalıdır");
        return acme_problem_response(&problem, &nonce);
    }

    let body_bytes = match to_bytes(body, ACME_MAX_BODY_BYTES).await {
        Ok(bytes) => bytes,
        Err(err) => {
            let nonce = service.next_nonce().await;
            let problem = AcmeProblem::server_internal(format!("İstek gövdesi okunamadı: {err}"));
            return acme_problem_response(&problem, &nonce);
        }
    };

    let jws: AcmeJws = match serde_json::from_slice(&body_bytes) {
        Ok(value) => value,
        Err(err) => {
            let nonce = service.next_nonce().await;
            let problem =
                AcmeProblem::malformed(format!("ACME JWS gövdesi ayrıştırılamadı: {err}"));
            return acme_problem_response(&problem, &nonce);
        }
    };

    match service.revoke_certificate(jws).await {
        Ok(outcome) => {
            let nonce = service.next_nonce().await;
            acme_revoke_response(&outcome, &nonce)
        }
        Err(problem) => {
            let nonce = service.next_nonce().await;
            acme_problem_response(&problem, &nonce)
        }
    }
}

// JWT Verify endpoint
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct JwtVerifyRequest {
    pub token: String,
    #[serde(default)]
    pub token_purpose: Option<String>,
    #[serde(default)]
    pub token_intent: Option<String>,
    #[serde(default)]
    pub transport: Option<String>,
    #[serde(default)]
    pub reconnect_grace_ms: Option<u64>,
}

#[derive(Serialize)]
pub struct JwtPayload {
    pub subject: String,
    pub audience: String,
    pub issuer: String,
    pub expiration: u64,
    #[serde(rename = "issuedAt", skip_serializing_if = "Option::is_none")]
    pub issued_at: Option<u64>,
    #[serde(rename = "notBefore", skip_serializing_if = "Option::is_none")]
    pub not_before: Option<u64>,
    #[serde(rename = "relatedId", skip_serializing_if = "Option::is_none")]
    pub related_id: Option<String>,
    #[serde(rename = "jwtId", skip_serializing_if = "Option::is_none")]
    pub jwt_id: Option<String>,
    /// Non-standard claim keys (roomId, participantName, metadata, etc.) are
    /// grouped under this object to avoid name collisions with standard JWT claims.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub extras: Option<serde_json::Map<String, serde_json::Value>>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ReplayDiagnostics {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub jti: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sub: Option<String>,
    #[serde(rename = "roomId", skip_serializing_if = "Option::is_none")]
    pub room_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub purpose: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub transport: Option<String>,
    pub reason: String,
}

#[derive(Serialize)]
pub struct JwtVerifyResponse {
    pub valid: bool,
    #[serde(default)]
    pub payload: Option<JwtPayload>,
    #[serde(default)]
    pub error: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub replay: Option<ReplayDiagnostics>,
}

pub async fn verify_jwt_token(
    State(state): State<Arc<ServerState>>,
    Json(request): Json<JwtVerifyRequest>,
) -> Json<JwtVerifyResponse> {
    Json(verify_token_for_audience(&state, request, state.audience()).await)
}

pub async fn verify_media_token(
    State(state): State<Arc<ServerState>>,
    Json(request): Json<JwtVerifyRequest>,
) -> Json<JwtVerifyResponse> {
    Json(verify_token_for_audience(&state, request, ZASIAN_MEDIA_AUDIENCE).await)
}

#[derive(Deserialize)]
pub struct PasswordHashRequest {
    pub password: String,
}

#[derive(Serialize)]
pub struct PasswordHashResponse {
    pub algorithm: &'static str,
    pub hash: String,
}

#[derive(Deserialize)]
pub struct PasswordVerifyRequest {
    pub password: String,
    pub hash: String,
}

#[derive(Serialize)]
pub struct PasswordVerifyResponse {
    pub valid: bool,
    pub algorithm: String,
}

#[derive(Deserialize)]
pub struct EncryptRequest {
    pub payload_b64: String,
    pub key_material: String,
    #[serde(default)]
    pub aad_b64: Option<String>,
    #[serde(default)]
    pub session_id: Option<String>,
}

#[derive(Serialize)]
pub struct EncryptResponse {
    pub encrypted_payload_b64: String,
    pub iv_b64: String,
    pub auth_tag_b64: String,
    pub algorithm: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
}

#[derive(Deserialize)]
pub struct DecryptRequest {
    pub encrypted_payload_b64: String,
    pub iv_b64: String,
    pub auth_tag_b64: String,
    pub key_material: String,
    #[serde(default)]
    pub aad_b64: Option<String>,
    #[serde(default)]
    pub session_id: Option<String>,
}

#[derive(Serialize)]
pub struct DecryptResponse {
    pub payload_b64: String,
    pub algorithm: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
}

fn decode_base64_or_ascii(value: &str, field: &str) -> Result<Vec<u8>, ApiError> {
    URL_SAFE_NO_PAD
        .decode(value.trim_end_matches('='))
        .or_else(|_| STANDARD.decode(value))
        .or_else(|_| Ok::<Vec<u8>, base64::DecodeError>(value.as_bytes().to_vec()))
        .map_err(|err| ApiError::invalid_request(format!("{field} decode failed: {err}")))
}

fn derive_aes256_key_from_material(key_material: &str) -> Result<[u8; 32], ApiError> {
    let material = decode_base64_or_ascii(key_material, "key_material")?;
    if material.is_empty() {
        return Err(ApiError::invalid_request("key_material gereklidir"));
    }

    if material.len() == 32 {
        let mut key = [0_u8; 32];
        key.copy_from_slice(&material);
        return Ok(key);
    }

    let digest: [u8; 32] = Sha256::digest(&material).into();
    Ok(digest)
}

fn resolve_encrypt_aad(
    session_id: Option<&str>,
    aad_b64: Option<&str>,
) -> Result<Vec<u8>, ApiError> {
    if let Some(aad_b64) = aad_b64 {
        return decode_base64_or_ascii(aad_b64, "aad_b64");
    }

    Ok(session_id
        .map(|session_id| format!("hd-audio-e2ee:{session_id}").into_bytes())
        .unwrap_or_default())
}

pub async fn security_encrypt(
    Json(request): Json<EncryptRequest>,
) -> Result<impl IntoResponse, ApiError> {
    let payload = decode_base64_or_ascii(&request.payload_b64, "payload_b64")?;
    if payload.is_empty() {
        return Err(ApiError::invalid_request("payload_b64 bos olamaz"));
    }

    let key = derive_aes256_key_from_material(&request.key_material)?;
    let aad = resolve_encrypt_aad(request.session_id.as_deref(), request.aad_b64.as_deref())?;

    let cipher = Aes256Gcm::new_from_slice(&key)
        .map_err(|err| ApiError::server_error(format!("AES-256-GCM init failed: {err}")))?;
    let mut iv = [0_u8; 12];
    let mut rng = AunsormNativeRng::new();
    rng.fill_bytes(&mut iv);

    let nonce = Nonce::from(iv);
    let encrypted = cipher
        .encrypt(
            &nonce,
            Payload {
                msg: payload.as_slice(),
                aad: aad.as_slice(),
            },
        )
        .map_err(|err| ApiError::server_error(format!("AES-256-GCM encrypt failed: {err}")))?;

    if encrypted.len() < 16 {
        return Err(ApiError::server_error(
            "AES-256-GCM ciphertext boyutu auth tag icin yetersiz".to_owned(),
        ));
    }

    let tag_offset = encrypted.len() - 16;
    let ciphertext = &encrypted[..tag_offset];
    let auth_tag = &encrypted[tag_offset..];

    Ok((
        StatusCode::CREATED,
        Json(EncryptResponse {
            encrypted_payload_b64: URL_SAFE_NO_PAD.encode(ciphertext),
            iv_b64: URL_SAFE_NO_PAD.encode(iv),
            auth_tag_b64: URL_SAFE_NO_PAD.encode(auth_tag),
            algorithm: "aes-256-gcm",
            session_id: request.session_id,
        }),
    ))
}

pub async fn security_decrypt(
    Json(request): Json<DecryptRequest>,
) -> Result<impl IntoResponse, ApiError> {
    let ciphertext =
        decode_base64_or_ascii(&request.encrypted_payload_b64, "encrypted_payload_b64")?;
    let iv = decode_base64_or_ascii(&request.iv_b64, "iv_b64")?;
    let auth_tag = decode_base64_or_ascii(&request.auth_tag_b64, "auth_tag_b64")?;
    if iv.len() != 12 {
        return Err(ApiError::invalid_request(
            "iv_b64 12 bayt decode edilmelidir",
        ));
    }
    if auth_tag.len() != 16 {
        return Err(ApiError::invalid_request(
            "auth_tag_b64 16 bayt decode edilmelidir",
        ));
    }

    let key = derive_aes256_key_from_material(&request.key_material)?;
    let aad = resolve_encrypt_aad(request.session_id.as_deref(), request.aad_b64.as_deref())?;

    let mut combined = ciphertext;
    combined.extend_from_slice(&auth_tag);

    let cipher = Aes256Gcm::new_from_slice(&key)
        .map_err(|err| ApiError::server_error(format!("AES-256-GCM init failed: {err}")))?;
    let nonce_bytes: [u8; 12] = iv
        .as_slice()
        .try_into()
        .map_err(|_| ApiError::invalid_request("iv_b64 12 bayt decode edilmelidir"))?;
    let nonce = Nonce::from(nonce_bytes);
    let decrypted = cipher
        .decrypt(
            &nonce,
            Payload {
                msg: combined.as_slice(),
                aad: aad.as_slice(),
            },
        )
        .map_err(|_| ApiError::invalid_request("ciphertext dogrulanamadi"))?;

    Ok(Json(DecryptResponse {
        payload_b64: URL_SAFE_NO_PAD.encode(decrypted),
        algorithm: "aes-256-gcm",
        session_id: request.session_id,
    }))
}

#[derive(Deserialize)]
pub struct GenerateSecretRequest {
    /// "hmac" | "jwt" | "encryption" | "generic" — accepted but not used (type is always base64url)
    #[serde(rename = "type", default)]
    pub _secret_type: Option<String>,
    /// Kaç byte üretilecek (default: 32, max: 128)
    #[serde(default)]
    pub length: Option<usize>,
}

#[derive(Serialize)]
pub struct GenerateSecretResponse {
    pub secret: String,
    pub length: usize,
    pub encoding: &'static str,
}

pub async fn security_generate_secret(
    Json(request): Json<GenerateSecretRequest>,
) -> Result<impl IntoResponse, ApiError> {
    let length = request.length.unwrap_or(32).clamp(1, 128);
    let mut buf = vec![0_u8; length];
    let mut rng = AunsormNativeRng::new();
    rng.fill_bytes(&mut buf);
    let secret = URL_SAFE_NO_PAD.encode(&buf);
    Ok((
        StatusCode::CREATED,
        Json(GenerateSecretResponse {
            secret,
            length,
            encoding: "base64url",
        }),
    ))
}

#[derive(Deserialize)]
pub struct CreateSessionRequest {
    pub room: String,
    pub identity: String,
    #[serde(default)]
    pub metadata: Option<Value>,
}

#[derive(Serialize)]
pub struct SessionKeyResponse {
    pub id: u32,
    pub material: String,
    #[serde(rename = "expiresAt")]
    pub expires_at: String,
}

#[derive(Serialize)]
pub struct CreateSessionResponse {
    #[serde(rename = "sessionId")]
    pub session_id: String,
    pub key: SessionKeyResponse,
}

#[derive(Serialize)]
pub struct RotateSessionKeyResponse {
    pub key: SessionKeyResponse,
}

fn generate_session_key(expires_at: SystemTime) -> SessionKeyResponse {
    let mut rng = AunsormNativeRng::new();
    let mut key_bytes = [0_u8; 32];
    let mut key_id_bytes = [0_u8; 4];
    rng.fill_bytes(&mut key_bytes);
    rng.fill_bytes(&mut key_id_bytes);

    SessionKeyResponse {
        id: u32::from_be_bytes(key_id_bytes),
        material: URL_SAFE_NO_PAD.encode(key_bytes),
        expires_at: format_timestamp(expires_at),
    }
}

pub async fn create_session(
    Json(request): Json<CreateSessionRequest>,
) -> Result<impl IntoResponse, ApiError> {
    if request.room.trim().is_empty() {
        return Err(ApiError::invalid_request("room gereklidir"));
    }
    if request.identity.trim().is_empty() {
        return Err(ApiError::invalid_request("identity gereklidir"));
    }
    if request.room.chars().any(char::is_control) || request.identity.chars().any(char::is_control)
    {
        return Err(ApiError::invalid_request(
            "room ve identity kontrol karakteri iÃ§eremez",
        ));
    }
    let _metadata = request.metadata.as_ref();

    let mut rng = AunsormNativeRng::new();
    let mut session_id_bytes = [0_u8; 24];
    rng.fill_bytes(&mut session_id_bytes);
    let expires_at = SystemTime::now() + Duration::from_secs(60 * 60 * 4);

    Ok((
        StatusCode::CREATED,
        Json(CreateSessionResponse {
            session_id: format!(
                "sess_{}_{}",
                request.identity,
                URL_SAFE_NO_PAD.encode(session_id_bytes)
            ),
            key: generate_session_key(expires_at),
        }),
    ))
}

pub async fn rotate_session_key(
    Path(session_id): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    if session_id.trim().is_empty() || session_id.chars().any(char::is_control) {
        return Err(ApiError::invalid_request("session_id geÃ§ersiz"));
    }

    let expires_at = SystemTime::now() + Duration::from_secs(60 * 60 * 4);
    Ok(Json(RotateSessionKeyResponse {
        key: generate_session_key(expires_at),
    }))
}

#[derive(Deserialize)]
pub struct HmacSignRequest {
    pub data: String,
    pub secret: String,
}

#[derive(Serialize)]
pub struct HmacSignResponse {
    pub data: String,
    pub signature: String,
    pub algorithm: &'static str,
}

#[derive(Deserialize)]
pub struct HmacVerifyRequest {
    pub data: String,
    pub signature: String,
    pub secret: String,
}

#[derive(Serialize)]
pub struct HmacVerifyResponse {
    pub valid: bool,
    pub algorithm: &'static str,
}

type HmacSha256 = Hmac<Sha256>;

fn hmac_key_from_secret(secret: &str) -> Result<Vec<u8>, ApiError> {
    let key = decode_base64_or_ascii(secret, "secret")?;
    if key.is_empty() {
        return Err(ApiError::invalid_request("secret gereklidir"));
    }
    Ok(key)
}

pub async fn security_hmac_sign(
    Json(request): Json<HmacSignRequest>,
) -> Result<impl IntoResponse, ApiError> {
    if request.data.is_empty() {
        return Err(ApiError::invalid_request("data gereklidir"));
    }
    let key = hmac_key_from_secret(&request.secret)?;
    let mut mac = <HmacSha256 as Mac>::new_from_slice(&key)
        .map_err(|err| ApiError::invalid_request(format!("secret geÃ§ersiz: {err}")))?;
    mac.update(request.data.as_bytes());
    let signature = URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes());

    Ok(Json(HmacSignResponse {
        data: request.data,
        signature,
        algorithm: "hmac-sha256",
    }))
}

pub async fn security_hmac_verify(
    Json(request): Json<HmacVerifyRequest>,
) -> Result<impl IntoResponse, ApiError> {
    if request.data.is_empty() {
        return Err(ApiError::invalid_request("data gereklidir"));
    }
    let key = hmac_key_from_secret(&request.secret)?;
    let mut mac = <HmacSha256 as Mac>::new_from_slice(&key)
        .map_err(|err| ApiError::invalid_request(format!("secret geÃ§ersiz: {err}")))?;
    mac.update(request.data.as_bytes());
    let signature = URL_SAFE_NO_PAD
        .decode(request.signature.trim_end_matches('='))
        .or_else(|_| STANDARD.decode(&request.signature));
    let valid = signature.is_ok_and(|signature_bytes| mac.verify_slice(&signature_bytes).is_ok());

    Ok(Json(HmacVerifyResponse {
        valid,
        algorithm: "hmac-sha256",
    }))
}

/// `/security/password-verify` için kabul edilen en yüksek Argon2 maliyetleri.
/// Sunucunun ürettiği hash'ler (`Argon2::default()`: 19 MiB, t=2, p=1) bu sınırların altındadır.
const MAX_VERIFY_ARGON2_M_COST_KIB: u32 = 64 * 1024;
const MAX_VERIFY_ARGON2_T_COST: u32 = 8;
const MAX_VERIFY_ARGON2_P_COST: u32 = 4;

fn hash_password_with_aunsorm_rng(password: &str) -> Result<String, ApiError> {
    let mut rng = AunsormNativeRng::new();
    let mut salt_bytes = [0_u8; 16];
    rng.fill_bytes(&mut salt_bytes);
    let salt = SaltString::encode_b64(&salt_bytes)
        .map_err(|err| ApiError::server_error(format!("Şifre hash salt üretilemedi: {err}")))?;

    Argon2::default()
        .hash_password(password.as_bytes(), &salt)
        .map(|hash| hash.to_string())
        .map_err(|err| ApiError::server_error(format!("Şifre hash üretilemedi: {err}")))
}

pub async fn security_password_hash(
    Json(request): Json<PasswordHashRequest>,
) -> Result<impl IntoResponse, ApiError> {
    if request.password.is_empty() {
        return Err(ApiError::invalid_request("password gereklidir"));
    }

    // Argon2 bilinçli olarak yavaştır; tokio işçisini bloke etmemesi için ayrı iş parçacığında.
    let password = request.password;
    let hash = tokio::task::spawn_blocking(move || hash_password_with_aunsorm_rng(&password))
        .await
        .map_err(|err| ApiError::server_error(format!("Şifre hash görevi başarısız: {err}")))??;

    Ok((
        StatusCode::CREATED,
        Json(PasswordHashResponse {
            algorithm: PASSWORD_HASH_ALGORITHM,
            hash,
        }),
    ))
}

pub async fn security_password_verify(
    Json(request): Json<PasswordVerifyRequest>,
) -> Result<impl IntoResponse, ApiError> {
    if request.password.is_empty() {
        return Err(ApiError::invalid_request("password gereklidir"));
    }

    let normalized_hash = request.hash.trim();
    if normalized_hash.is_empty() {
        return Err(ApiError::invalid_request("hash gereklidir"));
    }

    let normalized_hash = normalized_hash.to_owned();
    let password = request.password;
    let response = tokio::task::spawn_blocking(move || {
        let Ok(parsed_hash) = PasswordHash::new(&normalized_hash) else {
            return PasswordVerifyResponse {
                valid: false,
                algorithm: "unknown".to_string(),
            };
        };
        let algorithm = parsed_hash.algorithm.to_string();
        // Maliyet parametreleri hash'ten okunur; sınırsız bırakılırsa çağıran gigabaytlarca
        // bellek isteyen bir hash göndererek süreci düşürebilir.
        let within_limits = argon2::Params::try_from(&parsed_hash).is_ok_and(|params| {
            params.m_cost() <= MAX_VERIFY_ARGON2_M_COST_KIB
                && params.t_cost() <= MAX_VERIFY_ARGON2_T_COST
                && params.p_cost() <= MAX_VERIFY_ARGON2_P_COST
        });
        let valid = within_limits
            && Argon2::default()
                .verify_password(password.as_bytes(), &parsed_hash)
                .is_ok();
        PasswordVerifyResponse { valid, algorithm }
    })
    .await
    .map_err(|err| ApiError::server_error(format!("Şifre doğrulama görevi başarısız: {err}")))?;

    Ok(Json(response))
}

#[allow(clippy::cognitive_complexity)]
async fn verify_token_for_audience(
    state: &Arc<ServerState>,
    request: JwtVerifyRequest,
    expected_audience: &str,
) -> JwtVerifyResponse {
    tracing::info!("ROUTES.RS: verifying token with expected audience {expected_audience}");

    // Bu değerler tekrar (replay) ad alanına girer ve JTI kaydıyla birlikte saklanır;
    // çağıranın serbest metni sınırsız büyüyen kayıtlara dönüşmemelidir.
    let contract_values = [
        request.token_purpose.as_deref(),
        request.token_intent.as_deref(),
        request.transport.as_deref(),
    ];
    if !contract_values
        .into_iter()
        .flatten()
        .all(is_valid_contract_value)
    {
        return JwtVerifyResponse {
            valid: false,
            payload: None,
            error: Some("tokenPurpose/tokenIntent/transport değeri geçersiz".to_string()),
            replay: Some(ReplayDiagnostics {
                jti: None,
                sub: None,
                room_id: None,
                purpose: None,
                transport: None,
                reason: "contract-value-invalid".to_string(),
            }),
        };
    }

    let token = request.token.trim();
    let normalized_token = sanitize_token_input(token);
    let request_purpose = resolve_token_purpose(&request);
    let request_transport = normalize_contract_value(request.transport.as_deref());
    let replay_namespace = build_replay_namespace(
        expected_audience,
        request_purpose.as_deref(),
        request_transport.as_deref(),
    );

    if normalized_token.is_empty() {
        return JwtVerifyResponse {
            valid: false,
            payload: None,
            error: Some("Token is required".to_string()),
            replay: Some(ReplayDiagnostics {
                jti: None,
                sub: None,
                room_id: None,
                purpose: request_purpose,
                transport: request_transport,
                reason: "token-missing".to_string(),
            }),
        };
    }

    let verifier = state.verifier().clone();
    let issuer = state.issuer().to_string();

    let options = VerificationOptions {
        issuer: Some(issuer.clone()),
        audience: Some(expected_audience.to_owned()),
        replay_namespace: Some(replay_namespace.clone()),
        require_jti: true,
        ..VerificationOptions::default()
    };

    let grace_context = GraceReplayContext {
        issuer: &issuer,
        audience: expected_audience,
        token: normalized_token.as_ref(),
        scope_digest: grace_scope_fingerprint(
            expected_audience,
            request_purpose.as_deref(),
            request_transport.as_deref(),
        ),
    };
    match verifier.verify(normalized_token.as_ref(), &options) {
        Ok(claims) => {
            let (payload, room_id) = match build_jwt_payload(&claims, &issuer, expected_audience) {
                Ok(value) => value,
                Err(err) => {
                    return JwtVerifyResponse {
                        valid: false,
                        payload: None,
                        error: Some(err),
                        replay: Some(ReplayDiagnostics {
                            jti: claims.jwt_id.clone(),
                            sub: claims.subject.clone(),
                            room_id: extract_room_id_from_claims(&claims),
                            purpose: resolved_purpose_from_claims(&claims, request_purpose.clone()),
                            transport: request_transport,
                            reason: "payload-serialization-error".to_string(),
                        }),
                    };
                }
            };

            if let Some(jti) = claims.jwt_id.clone() {
                match state.is_token_active(&jti, SystemTime::now()).await {
                    Ok(true) => {}
                    Ok(false) => {
                        return JwtVerifyResponse {
                            valid: false,
                            payload: None,
                            error: Some("Token revoked or expired".to_string()),
                            replay: Some(ReplayDiagnostics {
                                jti: claims.jwt_id.clone(),
                                sub: claims.subject.clone(),
                                room_id,
                                purpose: resolved_purpose_from_claims(
                                    &claims,
                                    request_purpose.clone(),
                                ),
                                transport: request_transport,
                                reason: "token-ledger-inactive".to_string(),
                            }),
                        };
                    }
                    Err(err) => {
                        return JwtVerifyResponse {
                            valid: false,
                            payload: None,
                            error: Some(format!("Token ledger error: {err}")),
                            replay: Some(ReplayDiagnostics {
                                jti: claims.jwt_id.clone(),
                                sub: claims.subject.clone(),
                                room_id,
                                purpose: resolved_purpose_from_claims(
                                    &claims,
                                    request_purpose.clone(),
                                ),
                                transport: request_transport,
                                reason: "token-ledger-error".to_string(),
                            }),
                        };
                    }
                }
            }

            let purpose = resolved_purpose_from_claims(&claims, request_purpose);
            let should_track_grace =
                should_apply_quic_reconnect_grace(purpose.as_deref(), request_transport.as_deref());
            if should_track_grace {
                let grace_ms = resolve_reconnect_grace_ms(request.reconnect_grace_ms);
                if let Some(key) = build_grace_replay_key(
                    claims.jwt_id.as_deref(),
                    claims.subject.as_deref(),
                    room_id.as_deref(),
                    purpose.as_deref(),
                    request_transport.as_deref(),
                    grace_context,
                ) {
                    record_quic_replay_acceptance(
                        &key,
                        SystemTime::now(),
                        Duration::from_millis(grace_ms),
                    );
                }
            }

            let replay = ReplayDiagnostics {
                jti: claims.jwt_id.clone(),
                sub: claims.subject.clone(),
                room_id,
                purpose,
                transport: request_transport,
                reason: "accepted".to_string(),
            };

            tracing::info!(
                jti = replay.jti.as_deref().unwrap_or("<none>"),
                sub = replay.sub.as_deref().unwrap_or("<none>"),
                room_id = replay.room_id.as_deref().unwrap_or("<none>"),
                purpose = replay.purpose.as_deref().unwrap_or("<none>"),
                transport = replay.transport.as_deref().unwrap_or("<none>"),
                reason = replay.reason.as_str(),
                "jwt replay decision"
            );

            JwtVerifyResponse {
                valid: true,
                payload: Some(payload),
                error: None,
                replay: Some(replay),
            }
        }
        Err(err) => {
            if matches!(err, JwtError::Replay)
                && should_apply_quic_reconnect_grace(
                    request_purpose.as_deref(),
                    request_transport.as_deref(),
                )
            {
                let grace_ms = resolve_reconnect_grace_ms(request.reconnect_grace_ms);
                let stateless_verifier = match state.stateless_verifier() {
                    Ok(verifier) => verifier,
                    Err(build_err) => {
                        return JwtVerifyResponse {
                            valid: false,
                            payload: None,
                            error: Some(format!("Token verification setup error: {build_err}")),
                            replay: Some(ReplayDiagnostics {
                                jti: None,
                                sub: None,
                                room_id: None,
                                purpose: request_purpose,
                                transport: request_transport,
                                reason: "grace-verifier-build-error".to_string(),
                            }),
                        };
                    }
                };
                // The primary verifier has already returned Replay after validating
                // a mandatory JTI. Recheck signature/claims without consuming again;
                // the grace key below still requires a nonblank JTI and active ledger.
                let mut signature_options = options.clone();
                signature_options.require_jti = false;
                match stateless_verifier.verify(normalized_token.as_ref(), &signature_options) {
                    Ok(claims) => {
                        let purpose = resolved_purpose_from_claims(&claims, request_purpose);
                        let room_id = extract_room_id_from_claims(&claims);
                        let replay_key = build_grace_replay_key(
                            claims.jwt_id.as_deref(),
                            claims.subject.as_deref(),
                            room_id.as_deref(),
                            purpose.as_deref(),
                            request_transport.as_deref(),
                            grace_context,
                        );
                        let now = SystemTime::now();
                        let within_grace = replay_key.as_ref().is_some_and(|key| {
                            is_quic_replay_within_grace(key, now, Duration::from_millis(grace_ms))
                        });

                        if within_grace {
                            match state
                                .is_token_active(claims.jwt_id.as_deref().unwrap_or(""), now)
                                .await
                            {
                                Ok(true) => {}
                                inactive => {
                                    let (reason, error) = match inactive {
                                        Err(error) => (
                                            "grace-token-ledger-error",
                                            format!("Token ledger error: {error}"),
                                        ),
                                        _ => (
                                            "grace-token-ledger-inactive",
                                            "Token revoked or expired".to_owned(),
                                        ),
                                    };
                                    return JwtVerifyResponse {
                                        valid: false,
                                        payload: None,
                                        error: Some(error),
                                        replay: Some(ReplayDiagnostics {
                                            jti: claims.jwt_id.clone(),
                                            sub: claims.subject,
                                            room_id,
                                            purpose,
                                            transport: request_transport,
                                            reason: reason.to_owned(),
                                        }),
                                    };
                                }
                            }
                            let (payload, _) =
                                match build_jwt_payload(&claims, &issuer, expected_audience) {
                                    Ok(value) => value,
                                    Err(payload_err) => {
                                        return JwtVerifyResponse {
                                            valid: false,
                                            payload: None,
                                            error: Some(payload_err),
                                            replay: Some(ReplayDiagnostics {
                                                jti: claims.jwt_id.clone(),
                                                sub: claims.subject,
                                                room_id,
                                                purpose,
                                                transport: request_transport,
                                                reason: "payload-serialization-error".to_string(),
                                            }),
                                        };
                                    }
                                };

                            let replay = ReplayDiagnostics {
                                jti: claims.jwt_id.clone(),
                                sub: claims.subject,
                                room_id,
                                purpose,
                                transport: request_transport,
                                reason: "reconnect-grace-accepted".to_string(),
                            };

                            tracing::info!(
                                jti = replay.jti.as_deref().unwrap_or("<none>"),
                                sub = replay.sub.as_deref().unwrap_or("<none>"),
                                room_id = replay.room_id.as_deref().unwrap_or("<none>"),
                                purpose = replay.purpose.as_deref().unwrap_or("<none>"),
                                transport = replay.transport.as_deref().unwrap_or("<none>"),
                                reason = replay.reason.as_str(),
                                "jwt replay decision"
                            );

                            return JwtVerifyResponse {
                                valid: true,
                                payload: Some(payload),
                                error: None,
                                replay: Some(replay),
                            };
                        }

                        let replay = ReplayDiagnostics {
                            jti: claims.jwt_id.clone(),
                            sub: claims.subject,
                            room_id,
                            purpose,
                            transport: request_transport,
                            reason: "replay-detected".to_string(),
                        };

                        tracing::warn!(
                            jti = replay.jti.as_deref().unwrap_or("<none>"),
                            sub = replay.sub.as_deref().unwrap_or("<none>"),
                            room_id = replay.room_id.as_deref().unwrap_or("<none>"),
                            purpose = replay.purpose.as_deref().unwrap_or("<none>"),
                            transport = replay.transport.as_deref().unwrap_or("<none>"),
                            reason = replay.reason.as_str(),
                            "jwt replay decision"
                        );

                        return JwtVerifyResponse {
                            valid: false,
                            payload: None,
                            error: Some(map_jwt_error(&err)),
                            replay: Some(replay),
                        };
                    }
                    Err(verify_err) => {
                        return JwtVerifyResponse {
                            valid: false,
                            payload: None,
                            error: Some(map_jwt_error(&verify_err)),
                            replay: Some(ReplayDiagnostics {
                                jti: None,
                                sub: None,
                                room_id: None,
                                purpose: request_purpose,
                                transport: request_transport,
                                reason: "grace-verification-failed".to_string(),
                            }),
                        };
                    }
                }
            }

            let replay = ReplayDiagnostics {
                jti: None,
                sub: None,
                room_id: None,
                purpose: request_purpose,
                transport: request_transport,
                reason: if matches!(err, JwtError::Replay) {
                    "replay-detected".to_string()
                } else {
                    "verification-failed".to_string()
                },
            };

            if matches!(err, JwtError::Replay) {
                tracing::warn!(
                    jti = replay.jti.as_deref().unwrap_or("<none>"),
                    sub = replay.sub.as_deref().unwrap_or("<none>"),
                    room_id = replay.room_id.as_deref().unwrap_or("<none>"),
                    purpose = replay.purpose.as_deref().unwrap_or("<none>"),
                    transport = replay.transport.as_deref().unwrap_or("<none>"),
                    reason = replay.reason.as_str(),
                    "jwt replay decision"
                );
            }

            JwtVerifyResponse {
                valid: false,
                payload: None,
                error: Some(map_jwt_error(&err)),
                replay: Some(replay),
            }
        }
    }
}

fn build_jwt_payload(
    claims: &Claims,
    issuer: &str,
    expected_audience: &str,
) -> Result<(JwtPayload, Option<String>), String> {
    let payload_value =
        serde_json::to_value(claims).map_err(|err| format!("Token payload error: {err}"))?;
    let related_id = extract_related_id(&payload_value);

    let mut extras = serde_json::Map::new();
    if let serde_json::Value::Object(map) = &payload_value {
        for (k, v) in map {
            match k.as_str() {
                "iss" | "sub" | "aud" | "exp" | "nbf" | "iat" | "jti" => {}
                "extras" => {
                    if let serde_json::Value::Object(inner) = v {
                        for (inner_key, inner_value) in inner {
                            extras.insert(inner_key.clone(), inner_value.clone());
                        }
                    }
                }
                _ => {
                    extras.insert(k.clone(), v.clone());
                }
            }
        }
    }

    let room_id = claims
        .extras
        .get("roomId")
        .and_then(Value::as_str)
        .map(str::to_owned);

    let payload = JwtPayload {
        subject: claims
            .subject
            .clone()
            .unwrap_or_else(|| "unknown".to_string()),
        audience: audience_to_string(claims.audience.as_ref(), expected_audience),
        issuer: claims.issuer.clone().unwrap_or_else(|| issuer.to_string()),
        expiration: claims.expiration.map_or(0, system_time_to_unix_seconds),
        issued_at: claims.issued_at.map(system_time_to_unix_seconds),
        not_before: claims.not_before.map(system_time_to_unix_seconds),
        related_id,
        jwt_id: claims.jwt_id.clone(),
        extras: if extras.is_empty() {
            None
        } else {
            Some(extras)
        },
    };

    Ok((payload, room_id))
}

/// Amaç/aktarım etiketleri kısa, sabit bir alfabeden oluşur.
const MAX_CONTRACT_VALUE_BYTES: usize = 64;

fn is_valid_contract_value(value: &str) -> bool {
    let value = value.trim();
    value.len() <= MAX_CONTRACT_VALUE_BYTES
        && value.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b':' | b'/')
        })
}

fn normalize_contract_value(value: Option<&str>) -> Option<String> {
    value
        .map(str::trim)
        .filter(|candidate| !candidate.is_empty())
        .map(str::to_owned)
}

fn resolve_token_purpose(request: &JwtVerifyRequest) -> Option<String> {
    if let Some(purpose) = normalize_contract_value(request.token_purpose.as_deref()) {
        return Some(purpose);
    }

    match normalize_contract_value(request.token_intent.as_deref()).as_deref() {
        Some("quic-replay-retry") => Some("quic-join".to_string()),
        Some(intent) => Some(intent.to_string()),
        None => None,
    }
}

fn resolved_purpose_from_claims(
    claims: &Claims,
    requested_purpose: Option<String>,
) -> Option<String> {
    requested_purpose.or_else(|| {
        claims
            .extras
            .get("tokenPurpose")
            .and_then(Value::as_str)
            .map(str::to_owned)
    })
}

fn build_replay_namespace(
    audience: &str,
    purpose: Option<&str>,
    transport: Option<&str>,
) -> String {
    let purpose = purpose.unwrap_or("default");
    let transport = transport.unwrap_or("default");
    format!("aud={audience};purpose={purpose};transport={transport}")
}

fn should_apply_quic_reconnect_grace(purpose: Option<&str>, transport: Option<&str>) -> bool {
    let purpose_quic = purpose.is_some_and(|value| {
        let normalized = value.to_ascii_lowercase();
        normalized == "quic-join" || normalized == "quic-replay-retry"
    });
    let transport_quic = transport.is_some_and(|value| {
        let normalized = value.to_ascii_lowercase();
        normalized.contains("quic") || normalized.contains("webtransport")
    });
    purpose_quic || transport_quic
}

fn resolve_reconnect_grace_ms(requested: Option<u64>) -> u64 {
    const DEFAULT_QUIC_REPLAY_GRACE_MS: u64 = 2_500;
    const MAX_QUIC_REPLAY_GRACE_MS: u64 = 15_000;

    let configured = env::var("AUNSORM_QUIC_REPLAY_GRACE_MS")
        .ok()
        .and_then(|raw| raw.trim().parse::<u64>().ok())
        .unwrap_or(DEFAULT_QUIC_REPLAY_GRACE_MS);
    requested
        .unwrap_or(configured)
        .clamp(0, MAX_QUIC_REPLAY_GRACE_MS)
}

fn extract_room_id_from_claims(claims: &Claims) -> Option<String> {
    claims
        .extras
        .get("roomId")
        .and_then(Value::as_str)
        .map(str::to_owned)
}

/// Volatile grace identity. Option values and field boundaries participate in
/// equality directly; no delimiter, sentinel or persistent-key interpretation.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
struct GraceReplayKey {
    issuer: String,
    audience: String,
    token_digest: [u8; 32],
    scope_digest: [u8; 32],
    jti: String,
    subject: Option<String>,
    room_id: Option<String>,
    purpose: Option<String>,
    transport: Option<String>,
}

#[derive(Clone, Copy)]
struct GraceReplayContext<'a> {
    issuer: &'a str,
    audience: &'a str,
    token: &'a str,
    scope_digest: Option<[u8; 32]>,
}

fn build_grace_replay_key(
    jti: Option<&str>,
    subject: Option<&str>,
    room_id: Option<&str>,
    purpose: Option<&str>,
    transport: Option<&str>,
    context: GraceReplayContext<'_>,
) -> Option<GraceReplayKey> {
    let jti = jti?;
    if jti.trim().is_empty() {
        return None;
    }
    Some(GraceReplayKey {
        issuer: context.issuer.to_owned(),
        audience: context.audience.to_owned(),
        token_digest: Sha256::digest(context.token.as_bytes()).into(),
        scope_digest: context.scope_digest?,
        jti: jti.to_owned(),
        subject: subject.map(str::to_owned),
        room_id: room_id.map(str::to_owned),
        purpose: purpose.map(str::to_owned),
        transport: transport.map(str::to_owned),
    })
}

const MAX_QUIC_GRACE_ENTRIES: usize = 4096;

/// Only this fixed-size fingerprint is retained. Raw token/claim strings are
/// never retained in the global tracker. Lengths and option tags preserve all
/// typed field boundaries under SHA-256 collision resistance.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
struct GraceReplayId([u8; 32]);

impl GraceReplayKey {
    fn fingerprint(&self) -> Option<GraceReplayId> {
        let mut digest = Sha256::new();
        digest.update(b"aunsorm-quic-grace-identity-v1\0");
        digest.update(self.token_digest);
        digest.update(self.scope_digest);
        update_grace_fields(
            &mut digest,
            &[
                Some(self.issuer.as_str()),
                Some(self.audience.as_str()),
                Some(self.jti.as_str()),
                self.subject.as_deref(),
                self.room_id.as_deref(),
                self.purpose.as_deref(),
                self.transport.as_deref(),
            ],
        )?;
        Some(GraceReplayId(digest.finalize().into()))
    }
}

fn update_grace_fields(digest: &mut Sha256, fields: &[Option<&str>]) -> Option<()> {
    for value in fields {
        if let Some(value) = value {
            digest.update([1]);
            digest.update(u64::try_from(value.len()).ok()?.to_le_bytes());
            digest.update(value.as_bytes());
        } else {
            digest.update([0]);
        }
    }
    Some(())
}

fn grace_scope_fingerprint(
    audience: &str,
    purpose: Option<&str>,
    transport: Option<&str>,
) -> Option<[u8; 32]> {
    let mut digest = Sha256::new();
    digest.update(b"aunsorm-quic-grace-verification-scope-v1\0");
    update_grace_fields(&mut digest, &[Some(audience), purpose, transport])?;
    Some(digest.finalize().into())
}

#[derive(Clone, Copy)]
struct GraceAcceptance {
    accepted_at: SystemTime,
    expires_at: SystemTime,
}

#[derive(Default)]
struct GraceReplayTracker {
    entries: HashMap<GraceReplayId, GraceAcceptance>,
}

impl GraceReplayTracker {
    fn prune(&mut self, now: SystemTime) {
        // Rollback invalidates grace, rather than retaining future records forever.
        self.entries
            .retain(|_, entry| now >= entry.accepted_at && now <= entry.expires_at);
    }

    fn record(&mut self, identity: GraceReplayId, now: SystemTime, grace: Duration) -> bool {
        self.prune(now);
        if grace.is_zero() {
            return false;
        }
        let Some(expires_at) = now.checked_add(grace) else {
            return false;
        };
        if self.entries.contains_key(&identity) {
            // A duplicate record call must not refresh the original deadline.
            return true;
        }
        if self.entries.len() >= MAX_QUIC_GRACE_ENTRIES {
            return false;
        }
        self.entries.insert(
            identity,
            GraceAcceptance {
                accepted_at: now,
                expires_at,
            },
        );
        true
    }

    fn within(
        &mut self,
        identity: GraceReplayId,
        now: SystemTime,
        requested_grace: Duration,
    ) -> bool {
        self.prune(now);
        if requested_grace.is_zero() {
            return false;
        }
        self.entries
            .get(&identity)
            .and_then(|entry| now.duration_since(entry.accepted_at).ok())
            .is_some_and(|elapsed| elapsed <= requested_grace)
    }
}

fn is_quic_replay_within_grace(key: &GraceReplayKey, now: SystemTime, grace: Duration) -> bool {
    let Some(identity) = key.fingerprint() else {
        return false;
    };
    let Ok(mut guard) = QUIC_REPLAY_GRACE_TRACKER.lock() else {
        return false;
    };
    guard
        .get_or_insert_with(GraceReplayTracker::default)
        .within(identity, now, grace)
}

fn record_quic_replay_acceptance(key: &GraceReplayKey, now: SystemTime, grace: Duration) {
    let Some(identity) = key.fingerprint() else {
        return;
    };
    let Ok(mut guard) = QUIC_REPLAY_GRACE_TRACKER.lock() else {
        return;
    };
    let admitted = guard
        .get_or_insert_with(GraceReplayTracker::default)
        .record(identity, now, grace);
    if !admitted {
        tracing::debug!("QUIC reconnect grace not recorded; normal replay policy remains in force");
    }
}

#[cfg(test)]
mod grace_key_tests {
    use super::{
        build_grace_replay_key, grace_scope_fingerprint, GraceReplayContext, GraceReplayTracker,
        MAX_QUIC_GRACE_ENTRIES,
    };
    use std::collections::HashMap;
    use std::time::{Duration, SystemTime};

    const CONTEXT: GraceReplayContext<'static> = GraceReplayContext {
        issuer: "issuer",
        audience: "audience",
        token: "exact.signed.token",
        scope_digest: Some([1; 32]),
    };

    #[test]
    fn delimiter_shifted_fields_never_share_grace() {
        let first =
            build_grace_replay_key(Some("a;sub=b"), Some("c"), None, None, None, CONTEXT).unwrap();
        let second =
            build_grace_replay_key(Some("a"), Some("b;sub=c"), None, None, None, CONTEXT).unwrap();
        assert_ne!(first, second);
        assert_ne!(first.fingerprint(), second.fingerprint());
        let entries = HashMap::from([(first, SystemTime::now())]);
        assert!(!entries.contains_key(&second));
    }

    #[test]
    fn absent_optional_values_are_distinct_from_sentinel_empty_and_delimiter_strings() {
        let absent = build_grace_replay_key(Some("id"), None, None, None, None, CONTEXT).unwrap();
        for value in ["<none>", "", ";roomId=x", "default", "é\0"] {
            for options in [
                [Some(value), None, None, None],
                [None, Some(value), None, None],
                [None, None, Some(value), None],
                [None, None, None, Some(value)],
            ] {
                let present = build_grace_replay_key(
                    Some("id"),
                    options[0],
                    options[1],
                    options[2],
                    options[3],
                    CONTEXT,
                )
                .unwrap();
                assert_ne!(absent, present);
                assert_ne!(absent.fingerprint(), present.fingerprint());
            }
        }
    }

    #[test]
    fn only_the_same_signed_token_issuer_and_verified_audience_can_match() {
        let original = build_grace_replay_key(Some("id"), None, None, None, None, CONTEXT).unwrap();
        assert_eq!(
            original,
            build_grace_replay_key(Some("id"), None, None, None, None, CONTEXT).unwrap()
        );
        for context in [
            GraceReplayContext {
                issuer: "different",
                ..CONTEXT
            },
            GraceReplayContext {
                audience: "different",
                ..CONTEXT
            },
            GraceReplayContext {
                token: "another.signed.token",
                ..CONTEXT
            },
        ] {
            assert_ne!(
                original,
                build_grace_replay_key(Some("id"), None, None, None, None, context).unwrap()
            );
        }
    }

    #[test]
    fn nonblank_jti_bytes_are_preserved_and_blank_jtis_never_create_grace() {
        let exact = build_grace_replay_key(Some("id"), None, None, None, None, CONTEXT).unwrap();
        let spaced = build_grace_replay_key(Some(" id "), None, None, None, None, CONTEXT).unwrap();
        assert_ne!(exact, spaced);
        assert_eq!(spaced.jti, " id ");
        for value in [None, Some(""), Some(" \t\n")] {
            assert!(build_grace_replay_key(value, None, None, None, None, CONTEXT).is_none());
        }
    }

    #[test]
    fn exact_expiry_boundary_is_retained_and_expired_entries_are_removed() {
        let key = build_grace_replay_key(Some("id"), None, None, None, None, CONTEXT).unwrap();
        let now = SystemTime::now();
        let grace = Duration::from_millis(2500);
        let mut tracker = GraceReplayTracker::default();
        assert!(tracker.record(key.fingerprint().unwrap(), now, grace));
        assert!(tracker.within(
            key.fingerprint().unwrap(),
            now + grace,
            Duration::from_secs(15)
        ));
        assert!(!tracker.within(
            key.fingerprint().unwrap(),
            now + grace + Duration::from_micros(1),
            Duration::from_secs(15)
        ));
        assert!(tracker.entries.is_empty());
    }

    #[test]
    fn a_longer_retry_or_duplicate_record_cannot_extend_original_grace() {
        let key =
            build_grace_replay_key(Some("deadline"), None, None, None, None, CONTEXT).unwrap();
        let now = SystemTime::now();
        let mut tracker = GraceReplayTracker::default();
        assert!(tracker.record(key.fingerprint().unwrap(), now, Duration::from_secs(1)));
        assert!(tracker.record(
            key.fingerprint().unwrap(),
            now + Duration::from_millis(500),
            Duration::from_secs(15)
        ));
        assert!(!tracker.within(
            key.fingerprint().unwrap(),
            now + Duration::from_millis(1001),
            Duration::from_secs(15)
        ));
    }

    #[test]
    fn a_short_retry_never_prunes_other_live_acceptances() {
        let first = build_grace_replay_key(Some("short"), None, None, None, None, CONTEXT).unwrap();
        let second = build_grace_replay_key(Some("long"), None, None, None, None, CONTEXT).unwrap();
        let now = SystemTime::now();
        let mut tracker = GraceReplayTracker::default();
        assert!(tracker.record(first.fingerprint().unwrap(), now, Duration::from_secs(15)));
        assert!(tracker.record(second.fingerprint().unwrap(), now, Duration::from_secs(15)));
        let retry_at = now + Duration::from_secs(2);
        assert!(!tracker.within(
            first.fingerprint().unwrap(),
            retry_at,
            Duration::from_secs(1)
        ));
        assert!(tracker.within(
            second.fingerprint().unwrap(),
            retry_at,
            Duration::from_secs(15)
        ));
        assert_eq!(tracker.entries.len(), 2);
    }

    #[test]
    fn verification_scope_absence_and_delimiter_collisions_remain_distinct() {
        let scopes = [
            grace_scope_fingerprint("aud", None, Some("quic")),
            grace_scope_fingerprint("aud", Some("default"), Some("quic")),
            grace_scope_fingerprint("aud", Some("quic-join"), Some("quic")),
            grace_scope_fingerprint("aud;purpose=x", Some("y"), Some("quic")),
            grace_scope_fingerprint("aud", Some("x;purpose=y"), Some("quic")),
        ];
        for (index, scope) in scopes.iter().enumerate() {
            assert!(scope.is_some());
            for other in scopes.iter().skip(index + 1) {
                assert_ne!(scope, other);
            }
        }
        let key = |scope_digest| {
            build_grace_replay_key(
                Some("same-jti"),
                None,
                None,
                Some("quic-join"),
                Some("quic"),
                GraceReplayContext {
                    scope_digest,
                    ..CONTEXT
                },
            )
            .unwrap()
        };
        let original = key(scopes[0]);
        let different = key(scopes[2]);
        let now = SystemTime::now();
        let mut tracker = GraceReplayTracker::default();
        assert!(tracker.record(
            original.fingerprint().unwrap(),
            now,
            Duration::from_secs(15)
        ));
        assert!(!tracker.within(
            different.fingerprint().unwrap(),
            now,
            Duration::from_secs(15)
        ));
    }

    #[test]
    fn capacity_refuses_new_grace_without_evicting_existing_live_entries() {
        let now = SystemTime::now();
        let grace = Duration::from_secs(1);
        let mut tracker = GraceReplayTracker::default();
        for number in 0..MAX_QUIC_GRACE_ENTRIES {
            let key =
                build_grace_replay_key(Some(&number.to_string()), None, None, None, None, CONTEXT)
                    .unwrap();
            assert!(tracker.record(key.fingerprint().unwrap(), now, grace));
        }
        let first = build_grace_replay_key(Some("0"), None, None, None, None, CONTEXT).unwrap();
        let additional =
            build_grace_replay_key(Some("additional"), None, None, None, None, CONTEXT).unwrap();
        assert!(!tracker.record(additional.fingerprint().unwrap(), now, grace));
        assert_eq!(tracker.entries.len(), MAX_QUIC_GRACE_ENTRIES);
        assert!(tracker.within(first.fingerprint().unwrap(), now, grace));
        assert!(!tracker.within(additional.fingerprint().unwrap(), now, grace));
        assert!(tracker.record(
            additional.fingerprint().unwrap(),
            now + Duration::from_secs(2),
            grace
        ));
        assert_eq!(tracker.entries.len(), 1);
    }

    #[test]
    fn zero_grace_and_time_overflow_do_not_create_acceptances() {
        let key =
            build_grace_replay_key(Some("disabled"), None, None, None, None, CONTEXT).unwrap();
        let now = SystemTime::now();
        let mut tracker = GraceReplayTracker::default();
        assert!(!tracker.record(key.fingerprint().unwrap(), now, Duration::ZERO));
        assert!(!tracker.record(key.fingerprint().unwrap(), now, Duration::MAX));
        assert!(tracker.entries.is_empty());
        assert!(tracker.record(key.fingerprint().unwrap(), now, Duration::from_secs(1)));
        assert!(!tracker.within(key.fingerprint().unwrap(), now, Duration::ZERO));
    }

    #[test]
    fn clock_rollback_invalidates_grace_and_frees_future_records() {
        let key =
            build_grace_replay_key(Some("rollback"), None, None, None, None, CONTEXT).unwrap();
        let now = SystemTime::now();
        let mut tracker = GraceReplayTracker::default();
        assert!(tracker.record(key.fingerprint().unwrap(), now, Duration::from_secs(15)));
        assert!(!tracker.within(
            key.fingerprint().unwrap(),
            now - Duration::from_micros(1),
            Duration::from_secs(15)
        ));
        assert!(tracker.entries.is_empty());
        assert!(!tracker.within(key.fingerprint().unwrap(), now, Duration::from_secs(15)));
    }

    #[tokio::test]
    async fn real_verifier_graces_only_the_original_signed_token() {
        let state = super::build_test_state();
        let mut claims = aunsorm_jwt::Claims::new();
        claims.issuer = Some(state.issuer().to_owned());
        claims.subject = Some("grace-regression-user".to_owned());
        claims.audience = Some(aunsorm_jwt::Audience::Single(
            "grace-regression-audience".to_owned(),
        ));
        claims.jwt_id = Some("grace-exact-signed-token-regression".to_owned());
        claims.set_expiration_from_now(Duration::from_secs(60));
        let original = state.signer().sign(&mut claims).unwrap();
        state
            .record_token(
                claims.jwt_id.as_deref().unwrap(),
                claims.expiration.unwrap(),
                claims.subject.as_deref(),
                Some("grace-regression-audience"),
            )
            .await
            .unwrap();
        let request = |token: String| super::JwtVerifyRequest {
            token,
            token_purpose: Some("quic-join".to_owned()),
            token_intent: None,
            transport: Some("quic".to_owned()),
            reconnect_grace_ms: Some(15_000),
        };
        let first = super::verify_token_for_audience(
            &state,
            request(original.clone()),
            "grace-regression-audience",
        )
        .await;
        assert!(first.valid, "first token rejected: {:?}", first.error);
        let retry = super::verify_token_for_audience(
            &state,
            request(original.clone()),
            "grace-regression-audience",
        )
        .await;
        assert!(retry.valid, "exact retry rejected: {:?}", retry.error);
        assert_eq!(retry.replay.unwrap().reason, "reconnect-grace-accepted");
        // A valid new signature with the same consumed JTI is not an exact retry.
        claims
            .extras
            .insert("accessTier".to_owned(), serde_json::json!("changed"));
        let different = state.signer().sign(&mut claims).unwrap();
        let rejected = super::verify_token_for_audience(
            &state,
            request(different),
            "grace-regression-audience",
        )
        .await;
        assert!(!rejected.valid);
        state
            .revoke_access_token(claims.jwt_id.as_deref().unwrap(), None)
            .await
            .unwrap();
        let revoked = super::verify_token_for_audience(
            &state,
            request(original),
            "grace-regression-audience",
        )
        .await;
        assert!(!revoked.valid);
        assert_eq!(
            revoked.replay.unwrap().reason,
            "grace-token-ledger-inactive"
        );
    }

    #[tokio::test]
    async fn real_verifier_never_inherits_grace_from_a_different_request_scope() {
        let state = super::build_test_state();
        let mut claims = aunsorm_jwt::Claims::new();
        claims.issuer = Some(state.issuer().to_owned());
        claims.subject = Some("scope-isolation-user".to_owned());
        claims.audience = Some(aunsorm_jwt::Audience::Single(
            "scope-isolation-audience".to_owned(),
        ));
        claims.jwt_id = Some("scope-isolation-jti".to_owned());
        claims.set_expiration_from_now(Duration::from_secs(60));
        claims
            .extras
            .insert("tokenPurpose".to_owned(), serde_json::json!("quic-join"));
        let token = state.signer().sign(&mut claims).unwrap();
        state
            .record_token(
                claims.jwt_id.as_deref().unwrap(),
                claims.expiration.unwrap(),
                claims.subject.as_deref(),
                Some("scope-isolation-audience"),
            )
            .await
            .unwrap();
        let request = |purpose: Option<&str>, grace_ms| super::JwtVerifyRequest {
            token: token.clone(),
            token_purpose: purpose.map(str::to_owned),
            token_intent: None,
            transport: Some("quic".to_owned()),
            reconnect_grace_ms: Some(grace_ms),
        };
        // Claim-resolved purpose is quic-join in both calls, but only the second
        // request's explicit purpose selects that persistent verification scope.
        let untracked =
            super::verify_token_for_audience(&state, request(None, 0), "scope-isolation-audience")
                .await;
        assert!(untracked.valid);
        let tracked = super::verify_token_for_audience(
            &state,
            request(Some("quic-join"), 15_000),
            "scope-isolation-audience",
        )
        .await;
        assert!(tracked.valid);
        let wrong_scope = super::verify_token_for_audience(
            &state,
            request(None, 15_000),
            "scope-isolation-audience",
        )
        .await;
        assert!(!wrong_scope.valid);
        let same_scope = super::verify_token_for_audience(
            &state,
            request(Some("quic-join"), 15_000),
            "scope-isolation-audience",
        )
        .await;
        assert!(same_scope.valid);
        assert_eq!(
            same_scope.replay.unwrap().reason,
            "reconnect-grace-accepted"
        );
    }
}

#[derive(Deserialize)]
pub struct MediaTokenRequest {
    #[serde(rename = "roomId")]
    pub room_id: String,
    pub identity: String,
    #[serde(rename = "participantName")]
    pub participant_name: Option<String>,
    pub metadata: Option<Value>,
}

#[derive(Serialize)]
pub struct MediaTokenResponse {
    pub token: String,
    #[serde(rename = "ttlSeconds")]
    pub ttl_seconds: u64,
    pub driver: String,
    #[serde(rename = "bridgeUrl")]
    pub bridge_url: String,
    #[serde(rename = "issuedAt")]
    pub issued_at: String,
    #[serde(rename = "expiresAt")]
    pub expires_at: String,
    #[serde(rename = "roomId")]
    pub room_id: String,
    pub identity: String,
}

pub async fn generate_media_token(
    State(state): State<Arc<ServerState>>,
    Json(request): Json<MediaTokenRequest>,
) -> Result<Json<MediaTokenResponse>, ApiError> {
    if request.room_id.trim().is_empty() {
        return Err(ApiError::invalid_request("roomId boş olamaz"));
    }
    if request.identity.trim().is_empty() {
        return Err(ApiError::invalid_request("identity boş olamaz"));
    }
    if request.identity.chars().any(char::is_control) {
        return Err(ApiError::invalid_request(
            "identity kontrol karakteri içeremez",
        ));
    }

    let participant_name = request
        .participant_name
        .clone()
        .unwrap_or_else(|| request.identity.clone());

    let mut claims = Claims::new();
    claims.subject = Some(request.identity.clone());
    claims.issuer = Some(state.issuer().to_owned());
    claims.audience = Some(Audience::Single(ZASIAN_MEDIA_AUDIENCE.to_owned()));
    claims.set_issued_now();
    claims.set_expiration_from_now(state.token_ttl());
    claims
        .extras
        .insert("roomId".to_owned(), Value::String(request.room_id.clone()));
    claims.extras.insert(
        "participantName".to_owned(),
        Value::String(participant_name.clone()),
    );
    if let Some(metadata_value) = request.metadata.clone() {
        claims.extras.insert("metadata".to_owned(), metadata_value);
    }

    let token = state
        .media_signer()
        .sign(&mut claims)
        .map_err(|err| ApiError::server_error(format!("Token imzalanamadı: {err}")))?;
    let issued_at = claims.issued_at.unwrap_or_else(SystemTime::now);
    let expires_at = claims
        .expiration
        .ok_or_else(|| ApiError::server_error("exp claim is missing"))?;
    let jti = claims
        .jwt_id
        .clone()
        .ok_or_else(|| ApiError::server_error("JTI üretilemedi"))?;

    state
        .record_token(
            &jti,
            expires_at,
            claims.subject.as_deref(),
            Some(ZASIAN_MEDIA_AUDIENCE),
        )
        .await
        .map_err(|err| ApiError::server_error(format!("Token kaydı başarısız: {err}")))?;

    let ttl_seconds = state.token_ttl().as_secs();
    let bridge_url = std::env::var("ZASIAN_WEBSOCKET_URL")
        .or_else(|_| std::env::var("ZASIAN_HOST").map(|host| format!("wss://{host}:50036/zasian")))
        .unwrap_or_else(|_| "wss://localhost:50036/zasian".to_owned());

    Ok(Json(MediaTokenResponse {
        token,
        ttl_seconds,
        driver: "zasian".to_owned(),
        bridge_url,
        issued_at: format_timestamp(issued_at),
        expires_at: format_timestamp(expires_at),
        room_id: request.room_id,
        identity: request.identity,
    }))
}

fn legacy_jwe_unavailable() -> impl std::future::Future<Output = ApiError> {
    // Do not extract a request body or attempt an alternate crypto path.
    std::future::ready(ApiError::new(
        StatusCode::GONE,
        ErrorBody {
            error: "jwe_retired",
            error_description: "Legacy JWE encryption and decryption are unavailable.".to_owned(),
        },
    ))
}

fn format_timestamp(time: SystemTime) -> String {
    OffsetDateTime::from(time)
        .format(&Rfc3339)
        .unwrap_or_else(|_| "1970-01-01T00:00:00Z".to_owned())
}

// MDM endpoints
#[derive(Deserialize)]
pub struct MdmRegisterRequest {
    pub device_id: String,
    pub platform: String,
    pub owner: String,
    pub display_name: Option<String>,
}

#[derive(Serialize)]
pub struct DeviceRecord {
    pub device_id: String,
    pub owner: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[serde(default)]
    pub display_name: Option<String>,
    pub platform: String,
    pub enrolled_at: u64, // Unix timestamp
    pub last_seen: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[serde(default)]
    pub certificate_serial: Option<String>,
}

#[derive(Serialize)]
pub struct PolicyRule {
    // Mock policy rule struct
}

#[derive(Serialize)]
pub struct PolicyDocument {
    pub version: String,
    pub description: String,
    pub published_at: u64,
    pub rules: Vec<PolicyRule>,
}

#[derive(Serialize)]
pub struct DeviceCertificatePlan {
    pub device_id: String,
    pub owner: String,
    pub platform: String,
    pub profile_name: String,
    pub certificate_authority: String,
    pub distribution_endpoints: Vec<String>,
    pub enrollment_mode: String, // EnrollmentMode as string
    pub bootstrap_package: String,
    pub grace_period_hours: u32,
    pub next_renewal: u64,
}

#[derive(Serialize)]
pub struct MdmRegisterResponse {
    pub device: DeviceRecord,
    pub policy: PolicyDocument,
    pub certificate: DeviceCertificatePlan,
}

pub async fn register_device(
    State(_state): State<Arc<ServerState>>,
    Json(request): Json<MdmRegisterRequest>,
) -> Result<Json<MdmRegisterResponse>, ApiError> {
    // Validate device_id
    let device_id = request.device_id.trim();
    if device_id.is_empty() {
        return Err(ApiError::invalid_request("device_id cannot be empty"));
    }
    if device_id.chars().any(char::is_control) {
        return Err(ApiError::invalid_request(
            "device_id is invalid - contains control characters",
        ));
    }
    let device_id = device_id.to_owned();

    // Validate owner
    let owner = request.owner.trim();
    if owner.is_empty() {
        return Err(ApiError::invalid_request(
            "owner is invalid - cannot be empty",
        ));
    }
    if owner.chars().any(char::is_control) {
        return Err(ApiError::invalid_request(
            "owner is invalid - contains control characters",
        ));
    }
    let owner = owner.to_owned();

    // Validate platform
    let platform = request.platform.trim();
    if platform.is_empty() {
        return Err(ApiError::invalid_request("Platform cannot be empty"));
    }
    if platform.chars().any(char::is_control) {
        return Err(ApiError::invalid_request(
            "Platform contains control characters",
        ));
    }
    let platform = platform.to_owned();

    let display_name = request
        .display_name
        .as_ref()
        .map(|name| name.trim())
        .filter(|name| !name.is_empty())
        .map(str::to_owned);

    // Check for duplicate registration
    {
        let mut registered = REGISTERED_DEVICES.lock().unwrap();
        if registered.is_none() {
            *registered = Some(HashSet::new());
        }

        let devices = registered.as_mut().unwrap();
        let device_exists = devices.contains(&device_id);
        devices.insert(device_id.clone());
        drop(registered);

        if device_exists {
            return Err(ApiError::invalid_request("Device already registered"));
        }
    }

    let now = 1_700_000_000_u64; // Mock timestamp
    let device_id_clone = device_id.clone();
    let owner_clone = owner.clone();
    let platform_clone = platform.clone();

    Ok(Json(MdmRegisterResponse {
        device: DeviceRecord {
            device_id,
            owner,
            display_name,
            platform,
            enrolled_at: now,
            last_seen: now,
            certificate_serial: None,
        },
        policy: PolicyDocument {
            version: "2025.10-ios".to_string(),
            description: "Default iOS policy".to_string(),
            published_at: now,
            rules: vec![],
        },
        certificate: DeviceCertificatePlan {
            device_id: device_id_clone,
            owner: owner_clone,
            platform: platform_clone,
            profile_name: "aunsorm-mdm-default".to_string(),
            certificate_authority: "Aunsorm MDM CA".to_string(),
            distribution_endpoints: vec!["https://mdm.aunsorm.com/enroll".to_string()],
            enrollment_mode: "Automated".to_string(),
            bootstrap_package: "com.aunsorm.mdm.bootstrap".to_string(),
            grace_period_hours: 24,
            next_renewal: now + 86400, // +1 day
        },
    }))
}

pub async fn fetch_policy(
    State(_state): State<Arc<ServerState>>,
    Path(platform): Path<String>,
) -> Result<Json<aunsorm_mdm::PolicyDocument>, ApiError> {
    if platform.is_empty() {
        return Err(ApiError::invalid_request("Platform cannot be empty"));
    }

    // Only support iOS for now
    if platform != "ios" {
        return Err(ApiError::not_found("Platform not supported"));
    }

    // Return sample policy for iOS
    let rules = vec![
        aunsorm_mdm::PolicyRule {
            id: "passcode".to_string(),
            statement: "Device must have a passcode set".to_string(),
            mandatory: true,
            remediation: Some("Install configuration profile".to_string()),
        },
        aunsorm_mdm::PolicyRule {
            id: "encryption".to_string(),
            statement: "Device encryption must be enabled".to_string(),
            mandatory: true,
            remediation: Some("Enable FileVault or BitLocker".to_string()),
        },
        aunsorm_mdm::PolicyRule {
            id: "updates".to_string(),
            statement: "System updates must be applied monthly".to_string(),
            mandatory: false,
            remediation: None,
        },
    ];

    let policy = aunsorm_mdm::PolicyDocument {
        version: "2025.10-ios".to_string(),
        description: "iOS security policy for Aunsorm MDM".to_string(),
        published_at: std::time::SystemTime::now(),
        rules,
    };

    Ok(Json(policy))
}

pub async fn fetch_certificate_plan(
    State(_state): State<Arc<ServerState>>,
    Path(device_id): Path<String>,
) -> Result<Json<aunsorm_mdm::DeviceCertificatePlan>, ApiError> {
    let device_id = device_id.trim();
    if device_id.is_empty() {
        return Err(ApiError::invalid_request("device_id cannot be empty"));
    }

    // Return 404 for unknown devices
    if device_id == "unknown-device" {
        return Err(ApiError::not_found("Device not found"));
    }

    // Create a certificate plan for the device
    let plan = aunsorm_mdm::DeviceCertificatePlan {
        device_id: device_id.to_string(),
        owner: "test-owner".to_string(),
        platform: aunsorm_mdm::DevicePlatform::Ios,
        profile_name: "aunsorm-mdm-default".to_string(),
        certificate_authority: "CN=Aunsorm Device CA,O=Aunsorm".to_string(),
        distribution_endpoints: vec![
            "https://mdm.aunsorm.dev/scep".to_string(),
            "acme://mdm.aunsorm.dev/device".to_string(),
        ],
        enrollment_mode: aunsorm_mdm::EnrollmentMode::Automated,
        bootstrap_package: "aunsorm-mdm.pkg".to_string(),
        grace_period_hours: 72,
        next_renewal: 1_234_567_890,
    };

    Ok(Json(plan))
}

// OAuth endpoints
#[derive(Deserialize)]
pub struct OAuthBeginRequest {
    pub client_id: String,
    pub redirect_uri: String,
    pub code_challenge: String,
    pub code_challenge_method: String,
    pub state: Option<String>,
    pub scope: Option<String>,
    pub subject: Option<String>,
    pub role: Option<String>,
}

#[derive(Serialize)]
pub struct OAuthBeginResponse {
    pub code: String,
    pub state: Option<String>,
    pub expires_in: u64,
    #[serde(rename = "mfaRequired")]
    pub mfa_required: bool,
    pub role: String,
}

fn normalize_scope(
    scope: Option<&str>,
    allowed_scopes: &[String],
) -> Result<Option<String>, ApiError> {
    let Some(scope_value) = scope else {
        return Ok(None);
    };
    let trimmed = scope_value.trim();
    if trimmed.is_empty() {
        return Err(ApiError::invalid_scope("scope değeri boş bırakılamaz"));
    }
    let mut normalized = Vec::new();
    let mut seen = HashSet::new();
    for token in trimmed.split_whitespace() {
        if token.chars().any(char::is_control) {
            return Err(ApiError::invalid_scope(
                "scope değeri kontrol karakteri içeremez",
            ));
        }
        if !allowed_scopes.iter().any(|allowed| allowed == token) {
            return Err(ApiError::invalid_scope(format!(
                "scope değeri izinli değil: {token}",
            )));
        }
        if seen.insert(token) {
            normalized.push(token);
        }
    }
    Ok(Some(normalized.join(" ")))
}

/// `state` çağırana geri verilen opak bir değerdir; sunucu yalnız beş dakika saklar.
const MAX_OAUTH_STATE_BYTES: usize = 512;
/// Özne kimliği uzunluk sınırı.
const MAX_OAUTH_SUBJECT_BYTES: usize = 256;

/// Kullanıcısını kendisi doğrulamış bir sunucu adına yetkilendirme kodu üretir.
///
/// Aunsorm kullanıcıyı burada doğrulamaz: `subject` değerine, kimliği `service_auth` ile
/// doğrulanmış çağıran kefildir. Kod bu yüzden yalnız öyle bir çağırana verilir; ikinci
/// faktör denemeleri de ancak bu kodla yapılabildiğinden, dışarıdan biri başkasının
/// hesabını hatalı kodlarla kilitleyemez.
pub async fn begin_auth(
    State(state): State<Arc<ServerState>>,
    caller: Option<Extension<ServiceCaller>>,
    Json(payload): Json<OAuthBeginRequest>,
) -> Result<Json<OAuthBeginResponse>, ApiError> {
    let Extension(caller) =
        caller.ok_or_else(|| ApiError::unauthorized("servis kimlik bilgisi gereklidir"))?;
    if payload.code_challenge_method != "S256" {
        return Err(ApiError::invalid_request(
            "PKCE yöntemi yalnızca S256 desteklenir",
        ));
    }

    if payload.client_id.chars().any(char::is_control) {
        return Err(ApiError::invalid_request(
            "client_id kontrol karakteri içeremez",
        ));
    }
    let client_id = payload.client_id.trim();
    if client_id.is_empty() {
        return Err(ApiError::invalid_request("client_id boş bırakılamaz"));
    }
    let client = state
        .oauth_client(client_id)
        .ok_or_else(|| ApiError::invalid_client("client_id kayıtlı değil"))?;
    if !caller.may_start_sign_in_for(client_id) {
        return Err(ApiError::forbidden(
            "çağıran bu client_id için oturum başlatamaz",
        ));
    }

    let redirect_uri = payload.redirect_uri.trim();
    if redirect_uri.is_empty() {
        return Err(ApiError::invalid_redirect_uri("redirect_uri gereklidir"));
    }

    let is_https = redirect_uri.starts_with("https://");
    let is_localhost = redirect_uri.starts_with("http://localhost")
        || redirect_uri.starts_with("http://127.0.0.1");
    if !(is_https || is_localhost) {
        return Err(ApiError::invalid_redirect_uri(
            "redirect_uri HTTPS kullanmalıdır (localhost için HTTP izinli)",
        ));
    }
    if !client.allows_redirect(redirect_uri) {
        return Err(ApiError::invalid_redirect_uri(
            "redirect_uri kayıtlı istemci için yetkili değil",
        ));
    }

    if let Some(state_value) = &payload.state {
        if state_value.len() > MAX_OAUTH_STATE_BYTES {
            return Err(ApiError::invalid_request("state değeri çok uzun"));
        }
        if state_value.chars().any(char::is_control) {
            return Err(ApiError::invalid_request(
                "state kontrol karakteri içeremez",
            ));
        }
    }

    let normalized_scope = normalize_scope(payload.scope.as_deref(), client.allowed_scopes())?;

    let subject = if let Some(subject) = payload.subject {
        if subject.len() > MAX_OAUTH_SUBJECT_BYTES {
            return Err(ApiError::invalid_request("subject değeri çok uzun"));
        }
        if subject.chars().any(char::is_control) {
            return Err(ApiError::invalid_request(
                "subject kontrol karakteri içeremez",
            ));
        }
        let trimmed = subject.trim();
        if trimmed.is_empty() {
            return Err(ApiError::invalid_request("subject cannot be empty"));
        }
        if client_id != ANTARYON_CLIENT_ID
            && trimmed
                .to_ascii_lowercase()
                .starts_with(ANTARYON_RESERVED_PREFIX)
        {
            return Err(ApiError::invalid_grant(
                "antaryon: öneki yalnız antaryon istemcisine ayrılmıştır",
            ));
        }
        trimmed.to_owned()
    } else {
        format!("client:{client_id}")
    };

    let role_raw = payload
        .role
        .as_ref()
        .map(|role| role.trim())
        .filter(|role| !role.is_empty())
        .unwrap_or_else(|| client.default_role());
    if role_raw.chars().any(char::is_control) {
        return Err(ApiError::invalid_request("role kontrol karakteri içeremez"));
    }
    let role = role_raw.to_lowercase();

    if !state.allows_role(&subject, &role) {
        return Err(ApiError::invalid_grant(
            "Kullanıcı belirtilen rol için yetkili değil",
        ));
    }

    let policy = state
        .role_policy(client_id, &role)
        .ok_or_else(|| ApiError::invalid_request("role istemci için yetkili değil"))?;

    if let Some(ref scope_value) = normalized_scope {
        for token in scope_value.split_whitespace() {
            if !policy.allows_scope(token) {
                return Err(ApiError::invalid_scope(format!(
                    "scope role için yetkili değil: {token}"
                )));
            }
        }
    }

    let session_ttl = policy.session_ttl();
    let refresh_ttl = policy.refresh_ttl();
    let mfa_required = policy.require_mfa();

    if mfa_required && !state.is_mfa_enrolled(&subject) {
        return Err(ApiError::invalid_grant(
            "MFA kaydı bulunamadı; güvenlik yöneticisi ile iletişime geçin",
        ));
    }

    if URL_SAFE_NO_PAD
        .decode(payload.code_challenge.as_bytes())
        .map(|bytes| bytes.len())
        .unwrap_or_default()
        != Sha256::output_size()
    {
        return Err(ApiError::invalid_request(
            "code_challenge değeri base64url kodlanmış SHA-256 çıktısı olmalıdır",
        ));
    }

    let code = state
        .register_auth_request(
            subject,
            client_id.to_owned(),
            redirect_uri.to_owned(),
            payload.state.clone(),
            normalized_scope,
            role.clone(),
            mfa_required,
            session_ttl,
            refresh_ttl,
            payload.code_challenge,
        )
        .await
        .ok_or_else(|| {
            ApiError::too_many_requests(
                "Bekleyen yetkilendirme isteği sınırı doldu; daha sonra yeniden deneyin",
            )
        })?;

    state
        .record_audit_event(
            "oauth.begin",
            client_id,
            AuditOutcome::Success,
            format!(
                "oauth://begin?client={client_id}&role={role}&caller={}",
                caller.label()
            ),
        )
        .await;

    Ok(Json(OAuthBeginResponse {
        code,
        state: payload.state,
        expires_in: crate::state::auth_ttl().as_secs(),
        mfa_required,
        role,
    }))
}

#[derive(Deserialize)]
#[serde(tag = "grant_type")]
pub enum OAuthTokenRequest {
    #[serde(rename = "authorization_code")]
    AuthorizationCode {
        code: String,
        code_verifier: String,
        client_id: String,
        #[serde(default)]
        client_secret: Option<String>,
        redirect_uri: String,
        #[serde(default)]
        mfa_code: Option<String>,
    },
    #[serde(rename = "refresh_token")]
    RefreshToken {
        refresh_token: String,
        client_id: String,
        #[serde(default)]
        client_secret: Option<String>,
        #[serde(default)]
        scope: Option<String>,
    },
    /// RFC 6749 §4.4 – Machine-to-machine (no user involved).
    #[serde(rename = "client_credentials")]
    ClientCredentials {
        client_id: String,
        #[serde(default)]
        client_secret: Option<String>,
        #[serde(default)]
        scope: Option<String>,
        #[serde(default)]
        expires_in: Option<u64>,
        /// Custom claims to embed in the token (sub, email, role, permissions, sessionId, etc.)
        #[serde(default)]
        extras: Option<serde_json::Map<String, Value>>,
    },
}

#[derive(Serialize)]
pub struct OAuthTokenResponse {
    pub access_token: String,
    pub token_type: String,
    pub expires_in: u64,
    #[serde(rename = "refreshToken")]
    pub refresh_token: String,
    #[serde(rename = "refreshExpiresIn")]
    pub refresh_expires_in: u64,
    pub role: String,
    #[serde(rename = "mfaVerified")]
    pub mfa_verified: bool,
}

/// `client_credentials` çağıranının `extras` ile ezemeyeceği claim adları.
const RESERVED_EXTRA_CLAIMS: [&str; 12] = [
    "sub",
    "mfaVerified",
    "role",
    "clientId",
    "grantType",
    "scope",
    "iss",
    "aud",
    "exp",
    "iat",
    "nbf",
    "jti",
];

/// `client_credentials` ile istenen `sub` değerini istemciye göre denetler.
///
/// * `antaryon` istemcisi yalnız `antaryon:player:<id>` biçiminde `sub` basabilir (zorunlu).
/// * Diğer istemciler `antaryon:` önekli bir `sub` basamaz.
pub(crate) fn validate_client_credentials_subject(
    client_id: &str,
    subject: Option<&str>,
) -> Result<(), ApiError> {
    if client_id == ANTARYON_CLIENT_ID {
        let subject = subject
            .ok_or_else(|| ApiError::invalid_grant("antaryon istemcisi extras.sub gerektirir"))?;
        let player_id = subject
            .strip_prefix(ANTARYON_SUBJECT_PREFIX)
            .ok_or_else(|| ApiError::invalid_grant("sub antaryon:player: ile başlamalıdır"))?;
        let valid_id = !player_id.is_empty()
            && player_id.len() <= 64
            && player_id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-');
        if !valid_id {
            return Err(ApiError::invalid_grant("antaryon oyuncu kimliği geçersiz"));
        }
        return Ok(());
    }
    if let Some(subject) = subject {
        if subject
            .trim()
            .to_ascii_lowercase()
            .starts_with(ANTARYON_RESERVED_PREFIX)
        {
            return Err(ApiError::invalid_grant(
                "antaryon: öneki yalnız antaryon istemcisine ayrılmıştır",
            ));
        }
    }
    Ok(())
}

/// RFC 6749 §3.2.1: sırrı olan istemci token ucunda her akışta kendini kanıtlar.
///
/// Kod ya da yenileme anahtarı harcanmadan önce çağrılır; yanlış sırla gelen istek
/// başkasının anahtarını tüketemez.
fn authenticate_client(client: &OAuthClient, secret: Option<&str>) -> Result<(), ApiError> {
    if !client.has_secret() {
        return Ok(());
    }
    let secret = secret.ok_or_else(|| ApiError::invalid_client("client_secret gereklidir"))?;
    if client.verify_secret(secret.trim()) {
        Ok(())
    } else {
        Err(ApiError::invalid_client("client_secret geçersiz"))
    }
}

#[allow(clippy::cognitive_complexity)]
pub async fn exchange_token(
    State(state): State<Arc<ServerState>>,
    Json(payload): Json<OAuthTokenRequest>,
) -> Result<Json<OAuthTokenResponse>, ApiError> {
    match payload {
        OAuthTokenRequest::AuthorizationCode {
            code,
            code_verifier,
            client_id,
            client_secret,
            redirect_uri,
            mfa_code,
        } => {
            if code_verifier.len() < 43 || code_verifier.len() > 128 {
                return Err(ApiError::invalid_request(
                    "code_verifier uzunluğu 43 ile 128 karakter arasında olmalıdır",
                ));
            }

            let client = state
                .oauth_client(&client_id)
                .ok_or_else(|| ApiError::invalid_client("client_id kayıtlı değil"))?;
            authenticate_client(client, client_secret.as_deref())?;

            let auth_request = state.consume_auth_request(&code).await.ok_or_else(|| {
                ApiError::invalid_grant("Yetkilendirme kodu bulunamadı veya süresi doldu")
            })?;

            if auth_request.client_id != client_id {
                return Err(ApiError::invalid_client("client_id eşleşmiyor"));
            }

            if auth_request.redirect_uri != redirect_uri {
                return Err(ApiError::invalid_grant("redirect_uri eşleşmiyor"));
            }

            let digest = Sha256::digest(code_verifier.as_bytes());
            let expected_challenge = URL_SAFE_NO_PAD.encode(digest);
            if expected_challenge != auth_request.code_challenge {
                return Err(ApiError::invalid_grant("PKCE doğrulaması başarısız"));
            }

            let now = SystemTime::now();
            let mfa_passed = if auth_request.mfa_required {
                let provided = mfa_code
                    .as_deref()
                    .ok_or_else(|| ApiError::invalid_grant("MFA kodu gereklidir"))?;
                match state.verify_mfa_code(&auth_request.subject, provided, now) {
                    Ok(MfaOutcome::Accepted) => true,
                    Ok(MfaOutcome::Rejected) => {
                        return Err(ApiError::invalid_grant("MFA doğrulaması başarısız"))
                    }
                    Ok(MfaOutcome::Locked) => {
                        return Err(ApiError::too_many_requests(
                            "Çok fazla başarısız MFA denemesi; daha sonra yeniden deneyin",
                        ))
                    }
                    Err(err) => {
                        return Err(ApiError::server_error(format!(
                            "MFA doğrulaması tamamlanamadı: {err}"
                        )))
                    }
                }
            } else {
                false
            };

            if auth_request.mfa_required && !mfa_passed {
                return Err(ApiError::invalid_grant("MFA doğrulaması tamamlanamadı"));
            }

            let mut claims = Claims::new();
            claims.subject = Some(auth_request.subject.clone());
            claims.issuer = Some(state.issuer().to_owned());
            claims.audience = Some(Audience::Single(state.audience().to_owned()));
            claims.set_issued_now();
            claims.set_expiration_from_now(auth_request.session_ttl);
            claims
                .extras
                .insert("clientId".to_string(), Value::String(client_id.clone()));
            if let Some(scope) = auth_request.scope.clone() {
                claims
                    .extras
                    .insert("scope".to_string(), Value::String(scope));
            }
            claims
                .extras
                .insert("role".to_string(), Value::String(auth_request.role.clone()));
            claims
                .extras
                .insert("mfaVerified".to_string(), Value::Bool(mfa_passed));

            let access_token = state
                .signer()
                .sign(&mut claims)
                .map_err(|err| ApiError::server_error(format!("Token imzalanamadı: {err}")))?;
            let jti = claims
                .jwt_id
                .clone()
                .ok_or_else(|| ApiError::server_error("JTI üretilemedi"))?;
            let expires_at = claims
                .expiration
                .ok_or_else(|| ApiError::server_error("exp claim is missing"))?;
            let audience_repr = claims
                .audience
                .as_ref()
                .map(serde_json::to_string)
                .transpose()
                .map_err(|err| {
                    ApiError::server_error(format!("audience serileştirilemedi: {err}"))
                })?;
            state
                .record_token(
                    &jti,
                    expires_at,
                    claims.subject.as_deref(),
                    audience_repr.as_deref(),
                )
                .await
                .map_err(|err| ApiError::server_error(format!("Token kaydı başarısız: {err}")))?;

            let refresh_token = generate_refresh_token();
            let refresh_expires_at = now + auth_request.refresh_ttl;
            state
                .issue_refresh_token(
                    &refresh_token,
                    RefreshTokenRecord {
                        client_id: client_id.clone(),
                        subject: Some(auth_request.subject.clone()),
                        role: auth_request.role.clone(),
                        scope: auth_request.scope.clone(),
                        issued_at: now,
                        expires_at: refresh_expires_at,
                        session_ttl: auth_request.session_ttl,
                        mfa_verified: mfa_passed,
                    },
                )
                .await
                .map_err(|err| {
                    ApiError::server_error(format!("Refresh token kaydı başarısız: {err}"))
                })?;

            state
                .record_audit_event(
                    "oauth.issue",
                    auth_request.subject.clone(),
                    AuditOutcome::Success,
                    format!(
                        "oauth://token?client={client_id}&role={}",
                        auth_request.role
                    ),
                )
                .await;

            Ok(Json(OAuthTokenResponse {
                access_token,
                token_type: "Bearer".to_string(),
                expires_in: auth_request.session_ttl.as_secs(),
                refresh_token,
                refresh_expires_in: auth_request.refresh_ttl.as_secs(),
                role: auth_request.role,
                mfa_verified: mfa_passed,
            }))
        }
        OAuthTokenRequest::ClientCredentials {
            client_id,
            client_secret,
            scope,
            expires_in: requested_ttl,
            extras,
        } => {
            let client_id = client_id.trim();
            if client_id.is_empty() {
                return Err(ApiError::invalid_request("client_id gereklidir"));
            }
            let client = state
                .oauth_client(client_id)
                .ok_or_else(|| ApiError::invalid_client("client_id kayıtlı değil"))?;

            // RFC 6749 §4.4: bu akış yalnız gizli (confidential) istemcilere açıktır.
            // Gizli anahtarı olmayan istemci kimliğini kanıtlayamaz ve token basamaz.
            if !client.has_secret() {
                return Err(ApiError::invalid_client(
                    "client_credentials yalnız gizli anahtarlı istemcilerle kullanılabilir",
                ));
            }
            authenticate_client(client, client_secret.as_deref())?;

            let role = extras
                .as_ref()
                .and_then(|e| e.get("role"))
                .and_then(|v| v.as_str())
                .map_or_else(|| client.default_role().to_owned(), str::to_owned);
            let policy = state
                .role_policy(client_id, &role)
                .ok_or_else(|| ApiError::invalid_grant("Rol politikası bulunamadı"))?;
            // Bu akışta MFA adımı yoktur; MFA gerektiren roller (ör. admin) basılamaz.
            if policy.require_mfa() {
                return Err(ApiError::invalid_grant(
                    "MFA gerektiren rol client_credentials ile alınamaz",
                ));
            }

            let normalized_scope = normalize_scope(scope.as_deref(), client.allowed_scopes())?;
            if let Some(ref scope_value) = normalized_scope {
                for token in scope_value.split_whitespace() {
                    if !policy.allows_scope(token) {
                        return Err(ApiError::invalid_scope(format!(
                            "scope role için yetkili değil: {token}"
                        )));
                    }
                }
            }

            let session_ttl = requested_ttl.map_or_else(
                || policy.session_ttl(),
                |ttl| {
                    let max = policy.session_ttl().as_secs();
                    Duration::from_secs(ttl.min(max))
                },
            );
            let refresh_ttl = policy.refresh_ttl();

            // Use subject from extras if provided, otherwise use client:<client_id>
            let requested_subject = extras
                .as_ref()
                .and_then(|e| e.get("sub"))
                .and_then(|v| v.as_str());
            validate_client_credentials_subject(client_id, requested_subject)?;
            let subject =
                requested_subject.map_or_else(|| format!("client:{client_id}"), str::to_owned);

            let mut claims = Claims::new();
            claims.subject = Some(subject.clone());
            claims.issuer = Some(state.issuer().to_owned());
            claims.audience = Some(Audience::Single(state.audience().to_owned()));
            claims.set_issued_now();
            claims.set_expiration_from_now(session_ttl);
            claims
                .extras
                .insert("clientId".to_string(), Value::String(client_id.to_string()));
            claims
                .extras
                .insert("role".to_string(), Value::String(role.clone()));
            claims.extras.insert(
                "grantType".to_string(),
                Value::String("client_credentials".to_string()),
            );
            if let Some(ref s) = normalized_scope {
                claims
                    .extras
                    .insert("scope".to_string(), Value::String(s.clone()));
            }
            // Merge caller-provided extras into claims (server-owned claims cannot be overridden)
            if let Some(extra_map) = extras {
                for (key, value) in extra_map {
                    if !RESERVED_EXTRA_CLAIMS.contains(&key.as_str()) {
                        claims.extras.insert(key, value);
                    }
                }
            }

            let access_token = state
                .signer()
                .sign(&mut claims)
                .map_err(|err| ApiError::server_error(format!("Token imzalanamadı: {err}")))?;
            let jti = claims
                .jwt_id
                .clone()
                .ok_or_else(|| ApiError::server_error("JTI üretilemedi"))?;
            let expires_at = claims
                .expiration
                .ok_or_else(|| ApiError::server_error("exp claim is missing"))?;
            let audience_repr = claims
                .audience
                .as_ref()
                .map(serde_json::to_string)
                .transpose()
                .map_err(|err| {
                    ApiError::server_error(format!("audience serileştirilemedi: {err}"))
                })?;
            state
                .record_token(&jti, expires_at, Some(&subject), audience_repr.as_deref())
                .await
                .map_err(|err| ApiError::server_error(format!("Token kaydı başarısız: {err}")))?;

            let now = SystemTime::now();
            let refresh_token = generate_refresh_token();
            let refresh_expires_at = now + refresh_ttl;
            state
                .issue_refresh_token(
                    &refresh_token,
                    RefreshTokenRecord {
                        client_id: client_id.to_owned(),
                        subject: Some(subject.clone()),
                        role: role.clone(),
                        scope: normalized_scope,
                        issued_at: now,
                        expires_at: refresh_expires_at,
                        session_ttl,
                        mfa_verified: false,
                    },
                )
                .await
                .map_err(|err| {
                    ApiError::server_error(format!("Refresh token kaydı başarısız: {err}"))
                })?;

            state
                .record_audit_event(
                    "oauth.client_credentials",
                    subject.clone(),
                    AuditOutcome::Success,
                    format!(
                        "oauth://token?client={client_id}&grant=client_credentials&role={role}"
                    ),
                )
                .await;

            Ok(Json(OAuthTokenResponse {
                access_token,
                token_type: "Bearer".to_string(),
                expires_in: session_ttl.as_secs(),
                refresh_token,
                refresh_expires_in: refresh_ttl.as_secs(),
                role,
                mfa_verified: false,
            }))
        }
        OAuthTokenRequest::RefreshToken {
            refresh_token,
            client_id,
            client_secret,
            scope,
        } => {
            let trimmed = refresh_token.trim();
            if trimmed.is_empty() {
                return Err(ApiError::invalid_request("refresh_token gereklidir"));
            }

            let client = state
                .oauth_client(&client_id)
                .ok_or_else(|| ApiError::invalid_client("client_id kayıtlı değil"))?;
            authenticate_client(client, client_secret.as_deref())?;

            let now = SystemTime::now();
            let record = state
                .consume_refresh_token(trimmed, now)
                .await
                .map_err(|err| ApiError::server_error(format!("Refresh token okunamadı: {err}")))?
                .ok_or_else(|| {
                    ApiError::invalid_grant("Refresh token geçersiz veya süresi dolmuş")
                })?;

            if record.client_id != client_id {
                return Err(ApiError::invalid_client(
                    "refresh_token farklı bir client_id ile ilişkili",
                ));
            }

            let policy = state
                .role_policy(&client_id, &record.role)
                .ok_or_else(|| ApiError::invalid_grant("Rol politikası bulunamadı"))?;

            if policy.require_mfa() && !record.mfa_verified {
                return Err(ApiError::invalid_grant(
                    "Bu rol için MFA yeniden doğrulama gereklidir",
                ));
            }

            let normalized_scope = if let Some(requested_scope) = scope {
                let normalized =
                    normalize_scope(Some(requested_scope.as_str()), client.allowed_scopes())?;
                if let Some(ref normalized_value) = normalized {
                    if let Some(existing) = record.scope.as_ref() {
                        for token in normalized_value.split_whitespace() {
                            if !existing.split_whitespace().any(|entry| entry == token) {
                                return Err(ApiError::invalid_scope(
                                    "Yenileme isteği kapsamı genişletemez",
                                ));
                            }
                            if !policy.allows_scope(token) {
                                return Err(ApiError::invalid_scope(format!(
                                    "scope role için yetkili değil: {token}"
                                )));
                            }
                        }
                    } else {
                        return Err(ApiError::invalid_scope(
                            "Önceki erişim belirtecinin kapsamı yokken daraltma isteği yapılamaz",
                        ));
                    }
                }
                normalized
            } else {
                record.scope.clone()
            };

            let mut claims = Claims::new();
            if let Some(subject) = &record.subject {
                claims.subject = Some(subject.clone());
            }
            claims.issuer = Some(state.issuer().to_owned());
            claims.audience = Some(Audience::Single(state.audience().to_owned()));
            claims.set_issued_now();
            let session_ttl = policy.session_ttl();
            let refresh_ttl = policy.refresh_ttl();
            claims.set_expiration_from_now(session_ttl);
            claims
                .extras
                .insert("clientId".to_string(), Value::String(client_id.clone()));
            if let Some(ref scope_value) = normalized_scope {
                claims
                    .extras
                    .insert("scope".to_string(), Value::String(scope_value.clone()));
            }
            claims
                .extras
                .insert("role".to_string(), Value::String(record.role.clone()));
            claims
                .extras
                .insert("mfaVerified".to_string(), Value::Bool(record.mfa_verified));

            let access_token = state
                .signer()
                .sign(&mut claims)
                .map_err(|err| ApiError::server_error(format!("Token imzalanamadı: {err}")))?;
            let jti = claims
                .jwt_id
                .clone()
                .ok_or_else(|| ApiError::server_error("JTI üretilemedi"))?;
            let expires_at = claims
                .expiration
                .ok_or_else(|| ApiError::server_error("exp claim is missing"))?;
            let audience_repr = claims
                .audience
                .as_ref()
                .map(serde_json::to_string)
                .transpose()
                .map_err(|err| {
                    ApiError::server_error(format!("audience serileştirilemedi: {err}"))
                })?;
            state
                .record_token(
                    &jti,
                    expires_at,
                    claims.subject.as_deref(),
                    audience_repr.as_deref(),
                )
                .await
                .map_err(|err| ApiError::server_error(format!("Token kaydı başarısız: {err}")))?;

            let new_refresh_token = generate_refresh_token();
            let refresh_expires_at = now + refresh_ttl;
            state
                .issue_refresh_token(
                    &new_refresh_token,
                    RefreshTokenRecord {
                        client_id: client_id.clone(),
                        subject: record.subject.clone(),
                        role: record.role.clone(),
                        scope: normalized_scope.clone(),
                        issued_at: now,
                        expires_at: refresh_expires_at,
                        session_ttl,
                        mfa_verified: record.mfa_verified,
                    },
                )
                .await
                .map_err(|err| {
                    ApiError::server_error(format!("Refresh token kaydı başarısız: {err}"))
                })?;

            state
                .record_audit_event(
                    "oauth.refresh",
                    client_id.clone(),
                    AuditOutcome::Success,
                    format!(
                        "oauth://token/refresh?client={client_id}&role={}",
                        record.role
                    ),
                )
                .await;

            Ok(Json(OAuthTokenResponse {
                access_token,
                token_type: "Bearer".to_string(),
                expires_in: session_ttl.as_secs(),
                refresh_token: new_refresh_token,
                refresh_expires_in: refresh_ttl.as_secs(),
                role: record.role,
                mfa_verified: record.mfa_verified,
            }))
        }
    }
}

#[derive(Deserialize)]
pub struct OAuthIntrospectRequest {
    pub token: String,
}

#[derive(Serialize)]
pub struct OAuthIntrospectResponse {
    pub active: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub token_type: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exp: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub iat: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub iss: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub aud: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sub: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub jti: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub role: Option<String>,
    #[serde(rename = "mfaVerified", skip_serializing_if = "Option::is_none")]
    pub mfa_verified: Option<bool>,
}

/// İmza ve claim'leri JTI replay deposuna yazmadan doğrular.
///
/// Introspect ve revoke tokenı "tüketmemelidir": paylaşılan depoyla ilk introspect JTI'yi
/// işaretliyor, sonraki introspect hata veriyor ve revoke sessizce hiçbir şey iptal etmiyordu.
/// İptal durumu ayrıca token defterinden okunur.
fn verify_without_replay(
    state: &ServerState,
    token: &str,
    options: &VerificationOptions,
) -> Result<Claims, JwtError> {
    // Depo olmadan `require_jti` reddeder; JTI'siz token çağıranlarda zaten etkin sayılmaz.
    let options = VerificationOptions {
        require_jti: false,
        ..options.clone()
    };
    state.stateless_verifier()?.verify(token, &options)
}

pub async fn introspect_token(
    State(state): State<Arc<ServerState>>,
    Json(request): Json<OAuthIntrospectRequest>,
) -> Result<Json<OAuthIntrospectResponse>, ApiError> {
    let token = request.token.trim();
    if token.is_empty() {
        return Err(ApiError::invalid_request("token gereklidir"));
    }

    let options = VerificationOptions {
        issuer: Some(state.issuer().to_owned()),
        audience: Some(state.audience().to_owned()),
        require_jti: true,
        ..VerificationOptions::default()
    };

    match verify_without_replay(&state, token, &options) {
        Ok(claims) => {
            let now = SystemTime::now();
            let jti = claims.jwt_id.clone();
            let active = if let Some(ref jti_value) = jti {
                state.is_token_active(jti_value, now).await.map_err(|err| {
                    ApiError::server_error(format!("Token durumu sorgulanamadı: {err}"))
                })?
            } else {
                false
            };

            let exp = claims.expiration.map(system_time_to_unix_seconds);
            let iat = claims.issued_at.map(system_time_to_unix_seconds);
            let client_id = claims
                .extras
                .get("clientId")
                .or_else(|| claims.extras.get("client_id"))
                .and_then(|value| value.as_str())
                .map(str::to_owned);
            let scope = claims
                .extras
                .get("scope")
                .and_then(|value| value.as_str())
                .map(str::to_owned);
            let role = claims
                .extras
                .get("role")
                .and_then(|value| value.as_str())
                .map(str::to_owned);
            let mfa_verified = claims
                .extras
                .get("mfaVerified")
                .and_then(|value| value.as_bool());
            let aud = claims.audience.as_ref().and_then(|aud| match aud {
                Audience::Single(value) => Some(value.clone()),
                Audience::Multiple(values) => values.first().cloned(),
            });

            Ok(Json(OAuthIntrospectResponse {
                active,
                scope,
                client_id,
                username: claims.subject.clone(),
                token_type: Some("Bearer".to_string()),
                exp,
                iat,
                iss: claims.issuer.clone(),
                aud,
                sub: claims.subject,
                jti,
                role,
                mfa_verified,
            }))
        }
        Err(JwtError::Expired) => Ok(Json(OAuthIntrospectResponse {
            active: false,
            scope: None,
            client_id: None,
            username: None,
            token_type: Some("Bearer".to_string()),
            exp: None,
            iat: None,
            iss: Some(state.issuer().to_owned()),
            aud: Some(state.audience().to_owned()),
            sub: None,
            jti: None,
            role: None,
            mfa_verified: None,
        })),
        Err(err) => Err(ApiError::invalid_request(format!(
            "Token doğrulanamadı: {err}"
        ))),
    }
}

#[derive(Deserialize)]
pub struct OAuthRevokeRequest {
    pub token: String,
    #[serde(default)]
    pub token_type_hint: Option<String>,
}

pub async fn revoke_token(
    State(state): State<Arc<ServerState>>,
    Json(request): Json<OAuthRevokeRequest>,
) -> Result<Response, ApiError> {
    let token = request.token.trim();
    if token.is_empty() {
        return Err(ApiError::invalid_request("token gereklidir"));
    }
    // RFC 7009 §2.1: tanınmayan ipucu yok sayılır. Çağıranın verdiği serbest metin
    // denetim kaydına yazılmaz.
    let hint = request
        .token_type_hint
        .as_deref()
        .map(str::trim)
        .and_then(|value| {
            ["access_token", "refresh_token"]
                .into_iter()
                .find(|known| value.eq_ignore_ascii_case(known))
        });

    if hint != Some("access_token") {
        state
            .revoke_refresh_token_with_webhook(token)
            .await
            .map_err(|err| {
                ApiError::server_error(format!("Refresh token iptal edilemedi: {err}"))
            })?;
    }

    if hint != Some("refresh_token") {
        if let Ok(claims) = verify_without_replay(
            &state,
            token,
            &VerificationOptions {
                issuer: Some(state.issuer().to_owned()),
                audience: Some(state.audience().to_owned()),
                require_jti: true,
                ..VerificationOptions::default()
            },
        ) {
            if let Some(jti) = claims.jwt_id {
                let client_id = claims
                    .extras
                    .get("clientId")
                    .and_then(Value::as_str)
                    .map(str::to_owned)
                    .or_else(|| {
                        claims
                            .extras
                            .get("client_id")
                            .and_then(Value::as_str)
                            .map(str::to_owned)
                    });
                let subject = claims.subject.clone();
                let role = claims
                    .extras
                    .get("role")
                    .and_then(Value::as_str)
                    .map(str::to_owned);
                let scope = claims
                    .extras
                    .get("scope")
                    .and_then(Value::as_str)
                    .map(str::to_owned);
                let mfa_verified = claims.extras.get("mfaVerified").and_then(Value::as_bool);
                let client_context = client_id.clone().map(|id| ClientContext {
                    id,
                    subject,
                    role,
                    scope,
                    mfa_verified,
                });

                state
                    .revoke_access_token(&jti, client_context)
                    .await
                    .map_err(|err| {
                        ApiError::server_error(format!("Access token iptal edilemedi: {err}"))
                    })?;
            }
        }
    }

    state
        .record_audit_event(
            "oauth.revoke",
            hint.unwrap_or("anonymous"),
            AuditOutcome::Success,
            format!("oauth://revoke?hint={}", hint.unwrap_or_default()),
        )
        .await;

    Response::builder()
        .status(StatusCode::OK)
        .body(Body::empty())
        .map_err(|err| ApiError::server_error(format!("Yanıt oluşturulamadı: {err}")))
}

#[derive(Serialize)]
pub struct OAuthTransparencyResponse {
    pub transcript_hash: Option<String>,
    pub entries: Vec<OAuthTransparencyEntry>,
}

#[derive(Serialize)]
pub struct OAuthTransparencyEntry {
    pub index: u64,
    pub timestamp: u64,
    pub event: OAuthTransparencyEvent,
    pub hash: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub previous_hash: Option<String>,
}

#[derive(Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum OAuthTransparencyEvent {
    #[allow(dead_code)]
    KeyPublished { jwk: Jwk },
    TokenIssued {
        jti: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        subject_hash: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        audience: Option<String>,
        expires_at: u64,
    },
    MediaRecord {
        calibration_id: String,
        media_commitment_sha256: String,
        blockchain_tx_hash: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        blockchain_height: Option<u64>,
        #[serde(skip_serializing_if = "Option::is_none")]
        media_profile: Option<String>,
    },
}

pub async fn oauth_transparency(
    State(state): State<Arc<ServerState>>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let snapshot = state
        .transparency_ledger_snapshot()
        .await
        .map_err(|err| ApiError::server_error(format!("Şeffaflık günlüğü alınamadı: {err}")))?;

    let entries = snapshot
        .entries
        .into_iter()
        .map(|entry| OAuthTransparencyEntry {
            index: entry.index,
            timestamp: entry.timestamp,
            event: match entry.event {
                LedgerTransparencyEvent::KeyPublished { jwk } => {
                    OAuthTransparencyEvent::KeyPublished { jwk }
                }
                LedgerTransparencyEvent::TokenIssued {
                    jti,
                    subject_hash,
                    audience,
                    expires_at,
                } => OAuthTransparencyEvent::TokenIssued {
                    jti,
                    subject_hash,
                    audience,
                    expires_at,
                },
                LedgerTransparencyEvent::MediaRecord {
                    calibration_id,
                    media_commitment_sha256,
                    blockchain_tx_hash,
                    blockchain_height,
                    media_profile,
                } => OAuthTransparencyEvent::MediaRecord {
                    calibration_id,
                    media_commitment_sha256,
                    blockchain_tx_hash,
                    blockchain_height,
                    media_profile,
                },
            },
            hash: entry.hash,
            previous_hash: entry.previous_hash,
        })
        .collect();

    let response = OAuthTransparencyResponse {
        transcript_hash: snapshot.transcript_hash,
        entries,
    };

    Ok(respond_with_conditional_etag(
        StatusCode::OK,
        response,
        headers,
    ))
}

// ID service endpoints
#[derive(Deserialize)]
pub struct IdGenerateRequest {
    pub namespace: Option<String>,
}

#[derive(Serialize)]
pub struct IdGenerateResponse {
    pub id: String,
    pub namespace: String,
    #[serde(rename = "headPrefix")]
    pub head_prefix: String,
}

pub async fn generate_id(
    State(_state): State<Arc<ServerState>>,
    Json(request): Json<IdGenerateRequest>,
) -> Result<Json<IdGenerateResponse>, ApiError> {
    use aunsorm_id::HeadIdGenerator;

    let generator = request
        .namespace
        .map_or_else(
            HeadIdGenerator::from_env,
            HeadIdGenerator::from_env_with_namespace,
        )
        .map_err(|e| ApiError::invalid_request(format!("ID generator error: {e}")))?;

    let id = generator
        .next_id()
        .map_err(|e| ApiError::server_error(format!("ID generation failed: {e}")))?;

    Ok(Json(IdGenerateResponse {
        id: id.as_str().to_string(),
        namespace: id.namespace().to_string(),
        head_prefix: id.head_prefix(),
    }))
}

// HEAD endpoint for SFU compatibility
pub async fn head_generate_id(
    State(state): State<Arc<ServerState>>,
) -> Result<Json<IdGenerateResponse>, ApiError> {
    // Default HEAD request without body
    let request = IdGenerateRequest { namespace: None };
    generate_id(State(state), Json(request)).await
}

// Fabric DID endpoints
#[derive(Deserialize)]
pub struct FabricDidProofPayload {
    pub challenge: String,
    pub signature: String,
    pub block_hash: String,
    pub transaction_id: String,
    #[serde(rename = "timestamp_ms")]
    pub timestamp_ms: u64,
}

#[derive(Deserialize)]
pub struct FabricDidVerificationPayload {
    pub did: String,
    pub channel: String,
    pub proof: FabricDidProofPayload,
}

#[derive(Serialize)]
pub struct FabricLedgerAnchorResponse {
    #[serde(rename = "blockIndex")]
    pub block_index: u64,
    #[serde(rename = "blockHash")]
    pub block_hash: String,
    #[serde(rename = "transactionId")]
    pub transaction_id: String,
    #[serde(rename = "timestampMs")]
    pub timestamp_ms: u64,
}

#[derive(Serialize)]
pub struct FabricVerificationMethodResponse {
    pub id: String,
    #[serde(rename = "type")]
    pub ty: String,
    pub controller: String,
    #[serde(rename = "publicKeyBase64")]
    pub public_key_base64: String,
}

#[derive(Serialize)]
pub struct FabricVerificationServiceResponse {
    pub id: String,
    #[serde(rename = "type")]
    pub ty: String,
    pub endpoint: String,
}

#[derive(Serialize)]
pub struct FabricVerificationAuditResponse {
    pub challenge: String,
    #[serde(rename = "checkedAtMs")]
    pub checked_at_ms: u64,
    #[serde(rename = "clockSkewMs")]
    pub clock_skew_ms: u64,
}

#[derive(Serialize)]
pub struct FabricDidVerificationResponse {
    pub did: String,
    pub verified: bool,
    pub controller: String,
    pub status: String,
    pub channel: String,
    #[serde(rename = "mspId")]
    pub msp_id: String,
    #[serde(rename = "ledger_anchor")]
    pub ledger_anchor: FabricLedgerAnchorResponse,
    #[serde(rename = "verification_method")]
    pub verification_method: FabricVerificationMethodResponse,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub service: Option<FabricVerificationServiceResponse>,
    pub audit: FabricVerificationAuditResponse,
}

fn map_fabric_error(error: FabricDidError) -> ApiError {
    match error {
        FabricDidError::UnknownDid(did) => {
            ApiError::invalid_request(format!("bilinmeyen DID: {did}"))
        }
        FabricDidError::ChannelMismatch { expected, found } => ApiError::invalid_request(format!(
            "channel beklenen değeri karşılamıyor: beklenen {expected}, bulundu {found}"
        )),
        FabricDidError::BlockHashMismatch { expected, found } => {
            ApiError::invalid_request(format!(
                "block_hash ledger kaydıyla eşleşmiyor: beklenen {}, bulundu {}",
                hex::encode(expected),
                hex::encode(found)
            ))
        }
        FabricDidError::TransactionMismatch { expected, found } => {
            ApiError::invalid_request(format!(
                "transaction_id beklenen değeri karşılamıyor: beklenen {expected}, bulundu {found}"
            ))
        }
        FabricDidError::ChallengeMismatch => {
            ApiError::invalid_request("challenge canonical biçimle eşleşmiyor")
        }
        FabricDidError::SignatureInvalid => ApiError::invalid_request("imza doğrulanamadı"),
        FabricDidError::Clock(err) => {
            ApiError::server_error(format!("sistem saati okunamadı: {err}"))
        }
        FabricDidError::ClockOverflow => {
            ApiError::server_error("sistem saati hesaplaması taşma üretti")
        }
        FabricDidError::ClockSkew {
            delta_ms,
            allowed_ms,
        } => ApiError::invalid_request(format!(
            "clock skew çok yüksek: {delta_ms}ms (izin verilen {allowed_ms}ms)"
        )),
    }
}

pub async fn verify_fabric_did(
    State(state): State<Arc<ServerState>>,
    Json(payload): Json<FabricDidVerificationPayload>,
) -> Result<Json<FabricDidVerificationResponse>, ApiError> {
    let did = payload.did.trim();
    if did.is_empty() {
        return Err(ApiError::invalid_request("did boş olamaz"));
    }
    let channel = payload.channel.trim();
    if channel.is_empty() {
        return Err(ApiError::invalid_request("channel boş olamaz"));
    }
    let transaction_id = payload.proof.transaction_id.trim();
    if transaction_id.is_empty() {
        return Err(ApiError::invalid_request("transaction_id boş olamaz"));
    }

    let challenge = URL_SAFE_NO_PAD
        .decode(payload.proof.challenge.as_bytes())
        .map_err(|_| ApiError::invalid_request("challenge base64url çözülemedi"))?;
    if challenge.is_empty() {
        return Err(ApiError::invalid_request("challenge boş olamaz"));
    }

    let signature_bytes = URL_SAFE_NO_PAD
        .decode(payload.proof.signature.as_bytes())
        .map_err(|_| ApiError::invalid_request("signature base64url çözülemedi"))?;
    if signature_bytes.len() != SIGNATURE_LENGTH {
        return Err(ApiError::invalid_request(
            "signature uzunluğu 64 bayt olmalıdır",
        ));
    }
    let mut signature = [0_u8; SIGNATURE_LENGTH];
    signature.copy_from_slice(&signature_bytes);

    let mut block_hash = [0_u8; 32];
    decode_to_slice(payload.proof.block_hash.as_bytes(), &mut block_hash)
        .map_err(|_| ApiError::invalid_request("block_hash hex formatında olmalıdır"))?;

    let request = FabricDidVerificationRequest {
        did,
        channel,
        block_hash,
        transaction_id,
        timestamp_ms: payload.proof.timestamp_ms,
        challenge: &challenge,
        signature,
    };

    let verification = state
        .fabric_registry()
        .verify(request)
        .map_err(map_fabric_error)?;

    let document = verification.document;
    let anchor = &document.anchor;
    let method = &document.verification_method;
    let service = document
        .service
        .as_ref()
        .map(|svc| FabricVerificationServiceResponse {
            id: svc.id.clone(),
            ty: svc.r#type.to_owned(),
            endpoint: svc.endpoint.clone(),
        });
    let challenge_b64 = URL_SAFE_NO_PAD.encode(&verification.challenge);
    let public_key_b64 = URL_SAFE_NO_PAD.encode(method.public_key_bytes());

    let response = FabricDidVerificationResponse {
        did: document.did.clone(),
        verified: true,
        controller: document.controller.clone(),
        status: document.status.as_str().to_owned(),
        channel: document.channel.clone(),
        msp_id: document.msp_id.clone(),
        ledger_anchor: FabricLedgerAnchorResponse {
            block_index: anchor.block_index,
            block_hash: anchor.block_hash_hex(),
            transaction_id: anchor.transaction_id.clone(),
            timestamp_ms: anchor.timestamp_ms,
        },
        verification_method: FabricVerificationMethodResponse {
            id: method.id.clone(),
            ty: method.algorithm().to_owned(),
            controller: method.controller.clone(),
            public_key_base64: public_key_b64,
        },
        service,
        audit: FabricVerificationAuditResponse {
            challenge: challenge_b64,
            checked_at_ms: verification.checked_at_ms,
            clock_skew_ms: verification.clock_skew_ms,
        },
    };

    Ok(Json(response))
}

#[derive(Deserialize)]
pub struct BlockchainMediaRecordRequest {
    #[serde(rename = "mediaHash")]
    pub media_hash: String,
    #[serde(rename = "sessionId")]
    pub session_id: String,
    #[serde(rename = "auditProof")]
    pub audit_proof: AuditProofDocument,
}

#[derive(Serialize)]
pub struct BlockchainMediaRecordResponse {
    pub status: &'static str,
    pub queued: bool,
    #[serde(rename = "expectedAuditProof")]
    pub expected_audit_proof: AuditProofDocument,
    #[serde(rename = "ledgerReceipt", skip_serializing_if = "Option::is_none")]
    pub ledger_receipt: Option<FabricTransactionReceipt>,
}

pub async fn blockchain_media_record(
    State(state): State<Arc<ServerState>>,
    Json(request): Json<BlockchainMediaRecordRequest>,
) -> Result<(StatusCode, Json<BlockchainMediaRecordResponse>), ApiError> {
    if request.media_hash.trim().is_empty() {
        return Err(ApiError::invalid_request("mediaHash boş olamaz"));
    }
    if request.session_id.trim().is_empty() {
        return Err(ApiError::invalid_request("sessionId boş olamaz"));
    }

    if let Err(err) = state.verify_audit_proof(&request.audit_proof).await {
        return Err(ApiError::unprocessable_entity(err.to_string()));
    }

    let fabric_config = state.fabric_chaincode();
    let fabric_gateway = state.fabric_gateway_url();
    let (config, gateway) = match (fabric_config, fabric_gateway) {
        (Some(config), Some(gateway)) => (config, gateway),
        _ => {
            return Err(ApiError::server_error(
                "Fabric audit trail yapılandırması eksik",
            ))
        }
    };

    let submission = AuditTrailSubmission {
        media_hash: request.media_hash.trim().to_owned(),
        session_id: request.session_id.trim().to_owned(),
        audit_proof: FabricAuditProofPayload {
            calibration_fingerprint: request.audit_proof.calibration_fingerprint.clone(),
            authority: request.audit_proof.authority.clone(),
            authority_fingerprint: request.audit_proof.authority_fingerprint.clone(),
            attested_unix_ms: request.audit_proof.attested_unix_ms,
            audit_digest_hex: request.audit_proof.audit_digest_hex.clone(),
            clock_signature: request.audit_proof.clock_signature.clone(),
        },
    };

    let receipt = submit_audit_trail(state.fabric_client(), gateway.as_str(), config, &submission)
        .await
        .map_err(|err| ApiError::server_error(err.to_string()))?;

    let response = BlockchainMediaRecordResponse {
        status: "submitted",
        queued: false,
        expected_audit_proof: state.audit_proof_document().await,
        ledger_receipt: Some(receipt),
    };

    Ok((StatusCode::OK, Json(response)))
}

// SFU Context endpoints
#[derive(Deserialize)]
pub struct CreateSfuContextRequest {
    pub room_id: String,
    pub participant: String,
    #[serde(default)]
    pub enable_e2ee: bool,
}

#[derive(Serialize)]
pub struct SfuE2eeEnvelope {
    pub session_id: String,
    pub message_no: u64,
    pub key: String,
    pub nonce: String,
}

#[derive(Serialize)]
pub struct CreateSfuContextResponse {
    pub context_id: String,
    pub room_id: String,
    pub participant: String,
    pub expires_in: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub e2ee: Option<SfuE2eeEnvelope>,
}

pub async fn create_sfu_context(
    State(state): State<Arc<ServerState>>,
    Json(request): Json<CreateSfuContextRequest>,
) -> Result<Json<CreateSfuContextResponse>, ApiError> {
    if request.room_id.trim().is_empty() {
        return Err(ApiError::invalid_request("room_id boş olamaz"));
    }
    if request.participant.trim().is_empty() {
        return Err(ApiError::invalid_request("participant boş olamaz"));
    }

    let provision = state
        .create_sfu_context(request.room_id, request.participant, request.enable_e2ee)
        .await
        .map_err(|err| ApiError::server_error(format!("SFU bağlamı oluşturulamadı: {err}")))?;
    let now = SystemTime::now();
    let expires_in = provision
        .expires_at
        .duration_since(now)
        .unwrap_or_default()
        .as_secs();
    let e2ee = provision.e2ee.map(|step| SfuE2eeEnvelope {
        session_id: URL_SAFE_NO_PAD.encode(step.session_id),
        message_no: step.message_no,
        key: URL_SAFE_NO_PAD.encode(step.message_secret),
        nonce: URL_SAFE_NO_PAD.encode(step.nonce),
    });
    Ok(Json(CreateSfuContextResponse {
        context_id: provision.context_id,
        room_id: provision.room_id,
        participant: provision.participant,
        expires_in,
        e2ee,
    }))
}

#[derive(Deserialize)]
pub struct NextSfuStepRequest {
    pub context_id: String,
}

#[derive(Serialize)]
pub struct NextSfuStepResponse {
    pub context_id: String,
    pub room_id: String,
    pub participant: String,
    pub session_id: String,
    pub message_no: u64,
    pub key: String,
    pub nonce: String,
    pub expires_in: u64,
}

pub async fn next_sfu_step(
    State(state): State<Arc<ServerState>>,
    Json(request): Json<NextSfuStepRequest>,
) -> Result<Json<NextSfuStepResponse>, ApiError> {
    if request.context_id.trim().is_empty() {
        return Err(ApiError::invalid_request("context_id boş olamaz"));
    }

    let outcome = state
        .next_sfu_step(&request.context_id)
        .await
        .map_err(|err| ApiError::server_error(format!("SFU ratchet adımı üretilemedi: {err}")))?;

    match outcome {
        crate::state::SfuStepOutcome::NotFound => {
            Err(ApiError::invalid_request("SFU bağlamı bulunamadı"))
        }
        crate::state::SfuStepOutcome::Expired => {
            Err(ApiError::invalid_grant("SFU bağlamının süresi doldu"))
        }
        crate::state::SfuStepOutcome::E2eeDisabled => Err(ApiError::invalid_request(
            "SFU bağlamı için uçtan uca şifreleme etkin değil",
        )),
        crate::state::SfuStepOutcome::Step(step) => {
            let now = SystemTime::now();
            let expires_in = step
                .expires_at
                .duration_since(now)
                .unwrap_or_default()
                .as_secs();
            Ok(Json(NextSfuStepResponse {
                context_id: request.context_id,
                room_id: step.room_id,
                participant: step.participant,
                session_id: URL_SAFE_NO_PAD.encode(step.session_id),
                message_no: step.message_no,
                key: URL_SAFE_NO_PAD.encode(step.message_secret),
                nonce: URL_SAFE_NO_PAD.encode(step.nonce),
                expires_in,
            }))
        }
    }
}

// Transparency endpoint
#[derive(Serialize)]
pub struct TransparencyResponse {
    pub domain: String,
    pub tree_head: String,
    pub latest_sequence: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transcript_hash: Option<String>,
    pub records: Vec<TransparencyRecord>,
}

#[derive(Serialize)]
pub struct TransparencyRecord {
    pub sequence: u64,
    pub timestamp: u64,
    pub key_id: String,
    pub action: String,
}

pub async fn transparency_tree(
    State(state): State<Arc<ServerState>>,
    headers: HeaderMap,
) -> Response {
    // Yanıt, sunucunun gerçek anahtar şeffaflığı defterinden üretilir. Burada sabit bir
    // ağaç başı ve uydurma tek bir kayıt dönülüyordu; bu uca güvenen bir denetçi, anahtar
    // değişse bile hiçbir fark göremezdi.
    let snapshot = state.transparency_tree_snapshot().await;
    let transcript_hash = match snapshot.transcript_hash() {
        Ok(hash) => hash.map(hex::encode),
        Err(err) => {
            return ApiError::server_error(format!("Şeffaflık transkripti hesaplanamadı: {err}"))
                .into_response();
        }
    };
    let records = snapshot
        .records
        .iter()
        .map(|record| TransparencyRecord {
            sequence: record.sequence,
            timestamp: record.timestamp,
            key_id: record.event.key_id.clone(),
            action: record.event.action.to_string(),
        })
        .collect();
    let response = TransparencyResponse {
        domain: snapshot.domain.clone(),
        tree_head: hex::encode(snapshot.head),
        latest_sequence: snapshot.latest_sequence(),
        transcript_hash,
        records,
    };

    respond_with_conditional_etag(StatusCode::OK, response, headers)
}

#[allow(clippy::cognitive_complexity)]
fn build_service_mode_router(service_mode: Option<&str>) -> Router<Arc<ServerState>> {
    let mut router = Router::new();

    match service_mode {
        Some("gateway") => {
            tracing::info!("🌐 Building GATEWAY routes");
            router = router
                // Random number endpoint (gateway service)
                .route("/random/number", get(random_number))
                .route("/calib/inspect", post(calib_inspect))
                .route("/calib/verify", post(calib_verify))
                // Transparency endpoints (gateway service)
                .route("/transparency/tree", get(transparency_tree))
                .route("/pqc/capabilities", get(pqc_capabilities))
                .route("/http3/capabilities", get(http3_capabilities))
                // QUIC/TLS kalibrasyon parmak izi
                .route("/security/quic-fingerprint", get(quic_fingerprint))
                // Proxy JWT endpoints to auth service
                .route("/security/jwt-verify", post(proxy_jwt_verify))
                .route("/security/generate-media-token", post(proxy_media_token))
                .route("/security/generate-secret", post(security_generate_secret))
                .route("/security/hmac-sign", post(security_hmac_sign))
                .route("/security/hmac-verify", post(security_hmac_verify))
                .route("/security/password-hash", post(proxy_password_hash))
                .route("/security/password-verify", post(proxy_password_verify))
                .route("/sessions", post(create_session))
                .route("/sessions/:session_id/keys", post(rotate_session_key))
                // Proxy ID endpoints to id service
                .route("/id/generate", post(proxy_id_generate))
                .route("/id/generate", head(proxy_id_generate_head))
                // Endpoint validation
                .route("/validate/endpoint", post(validate_endpoint));
        }
        Some("auth-service") => {
            tracing::info!("🔐 Building AUTH SERVICE routes");
            router = router
                // OAuth endpoints (auth service)
                .route("/oauth/begin-auth", post(begin_auth))
                .route("/oauth/token", post(exchange_token))
                .route("/oauth/revoke", post(revoke_token))
                .route("/oauth/introspect", post(introspect_token))
                .route("/oauth/transparency", get(oauth_transparency))
                // JWT endpoints (auth service)
                .route("/cli/jwt/verify", post(verify_jwt_token))
                // /security/jwt-verify: Zasian media token'larını doğrular (aud: zasian-media)
                .route("/security/jwt-verify", post(verify_media_token))
                .route("/security/generate-media-token", post(generate_media_token))
                .route("/security/generate-secret", post(security_generate_secret))
                .route("/security/hmac-sign", post(security_hmac_sign))
                .route("/security/hmac-verify", post(security_hmac_verify))
                .route("/security/password-hash", post(security_password_hash))
                .route("/security/password-verify", post(security_password_verify))
                .route("/security/encrypt", post(security_encrypt))
                .route("/security/decrypt", post(security_decrypt))
                .route("/security/jwe/encrypt", post(legacy_jwe_unavailable))
                .route("/security/jwe/decrypt", post(legacy_jwe_unavailable))
                .route("/sessions", post(create_session))
                .route("/sessions/:session_id/keys", post(rotate_session_key))
                // QUIC/TLS kalibrasyon parmak izi
                .route("/security/quic-fingerprint", get(quic_fingerprint))
                // HTTP/3 kapasite keşif endpoint'i (Zasian SFU QUIC bağlantısı için)
                .route("/http3/capabilities", get(http3_capabilities));
        }
        Some("acme-service") => {
            tracing::info!("🔒 Building ACME SERVICE routes");
            router = router
                // ACME endpoints (acme service)
                .route("/acme/directory", get(acme::directory))
                .route("/acme/new-nonce", get(acme::new_nonce))
                .route("/acme/new-account", post(acme_new_account))
                .route("/acme/account/:id", post(acme_account_lookup))
                .route("/acme/new-order", post(acme_new_order))
                .route("/acme/order/:id", post(acme_order_status))
                .route("/acme/order/:id/finalize", post(acme_finalize_order))
                .route("/acme/authz/:id", post(acme_authorization))
                .route("/acme/challenge/:id", post(acme_challenge))
                .route("/acme/cert/:id", get(acme_get_certificate))
                .route("/acme/revoke-cert", post(acme_revoke_certificate))
                .route("/acme/crl", get(acme_revocation_list))
                .route("/acme/validation/http-01", post(acme::publish_http01))
                .route(
                    "/acme/validation/http-01/:token",
                    delete(acme::revoke_http01),
                )
                .route("/acme/validation/dns-01", post(acme::publish_dns01))
                .route("/acme/validation/dns-01/:token", delete(acme::revoke_dns01));
        }
        Some("mdm-service") => {
            tracing::info!("📱 Building MDM SERVICE routes");
            router = router
                // MDM endpoints (mdm service)
                .route("/mdm/register", post(register_device))
                .route("/mdm/policy/:platform", get(fetch_policy))
                .route("/mdm/cert-plan/:device_id", get(fetch_certificate_plan));
        }
        Some("blockchain-service") => {
            tracing::info!("⛓️ Building BLOCKCHAIN SERVICE routes");
            router = router
                // Fabric DID endpoints (blockchain service)
                .route("/blockchain/fabric/did/verify", post(verify_fabric_did))
                .route("/blockchain/media/record", post(blockchain_media_record));
        }
        Some("id-service") => {
            tracing::info!("🆔 Building ID SERVICE routes");
            router = router
                // ID endpoints (id service)
                .route("/id/generate", post(generate_id))
                .route("/id/generate", head(head_generate_id));
        }
        Some("sfu-service") => {
            tracing::info!("📡 Building SFU SERVICE routes");
            router = router
                // SFU endpoints (sfu service)
                .route("/sfu/context", post(create_sfu_context))
                .route("/sfu/context/step", post(next_sfu_step));
        }
        Some("rng-service") => {
            tracing::info!("🎲 Building RNG SERVICE routes");
            router = router
                // Native RNG endpoint — Aunsorm servisleri AunsormNativeRng ile doğrudan üretir,
                // bu endpoint fallback veya harici istemciler için mevcuttur.
                .route("/random/number", get(random_number));
        }
        Some("e2ee-service") => {
            tracing::info!("🔒 Building E2EE SERVICE routes");
            router = router
                // JWE şifreleme/çözme (Zasian E2EE medya kanalları için)
                .route("/security/jwe/encrypt", post(legacy_jwe_unavailable))
                .route("/security/jwe/decrypt", post(legacy_jwe_unavailable))
                // SFU E2EE oturum yönetimi
                .route("/sfu/context", post(create_sfu_context))
                .route("/sfu/context/step", post(next_sfu_step))
                // QUIC/TLS kalibrasyon parmak izi
                .route("/security/quic-fingerprint", get(quic_fingerprint))
                // HTTP/3 kapasite keşif endpoint'i (Zasian SFU QUIC bağlantısı için)
                .route("/http3/capabilities", get(http3_capabilities));
        }
        Some("crypto-service") => {
            tracing::info!("🔑 Building CRYPTO SERVICE routes");
            router = router
                // Durumsuz kripto yardımcıları ve kalibrasyon
                .route("/random/number", get(random_number))
                .route("/calib/inspect", post(calib_inspect))
                .route("/calib/verify", post(calib_verify))
                .route("/security/generate-secret", post(security_generate_secret))
                .route("/security/hmac-sign", post(security_hmac_sign))
                .route("/security/hmac-verify", post(security_hmac_verify))
                .route("/security/password-hash", post(security_password_hash))
                .route("/security/password-verify", post(security_password_verify))
                .route("/security/encrypt", post(security_encrypt))
                .route("/security/decrypt", post(security_decrypt));
        }
        Some("pqc-service") => {
            tracing::info!("🧮 Building PQC SERVICE routes");
            router = router.route("/pqc/capabilities", get(pqc_capabilities));
        }
        Some("cli-gateway") => {
            tracing::info!("⌨️ Building CLI GATEWAY routes");
            router = router.route("/cli/jwt/verify", post(verify_jwt_token));
        }
        Some(mode @ ("x509-service" | "kms-service" | "metrics-service")) => {
            // Bu servislerin henüz HTTP API'si yok; `/health`, `/metrics` ve JWKS her
            // serviste ortak yönlendiriciden gelir.
            tracing::info!(
                service_mode = mode,
                "🩺 Building health and metrics routes only"
            );
        }
        _ => {
            if let Some(unknown) = service_mode.filter(|mode| !KNOWN_SERVICE_MODES.contains(mode)) {
                // Strict kipte bu durum açılışta yapılandırma hatasıdır (bkz. ServerConfig).
                tracing::warn!(
                    service_mode = unknown,
                    "SERVICE_MODE tanınmıyor; servis TÜM uç noktalarıyla açılıyor"
                );
            }
            tracing::info!(
                "🔧 Building DEFAULT routes for service_mode: {:?}",
                service_mode
            );
            // No service mode: one process serves every endpoint.
            router = router
                // Random number endpoint
                .route("/random/number", get(random_number))
                .route("/calib/inspect", post(calib_inspect))
                .route("/calib/verify", post(calib_verify))
                .route("/pqc/capabilities", get(pqc_capabilities))
                // ACME endpoints
                .route("/acme/directory", get(acme::directory))
                .route("/acme/new-nonce", get(acme::new_nonce))
                .route("/acme/new-account", post(acme_new_account))
                .route("/acme/account/:id", post(acme_account_lookup))
                .route("/acme/new-order", post(acme_new_order))
                .route("/acme/order/:id", post(acme_order_status))
                .route("/acme/order/:id/finalize", post(acme_finalize_order))
                .route("/acme/authz/:id", post(acme_authorization))
                .route("/acme/challenge/:id", post(acme_challenge))
                .route("/acme/cert/:id", get(acme_get_certificate))
                .route("/acme/revoke-cert", post(acme_revoke_certificate))
                .route("/acme/crl", get(acme_revocation_list))
                .route("/acme/validation/http-01", post(acme::publish_http01))
                .route(
                    "/acme/validation/http-01/:token",
                    delete(acme::revoke_http01),
                )
                .route("/acme/validation/dns-01", post(acme::publish_dns01))
                .route("/acme/validation/dns-01/:token", delete(acme::revoke_dns01))
                // OAuth endpoints
                .route("/oauth/begin-auth", post(begin_auth))
                .route("/oauth/token", post(exchange_token))
                .route("/oauth/revoke", post(revoke_token))
                .route("/oauth/introspect", post(introspect_token))
                .route("/oauth/transparency", get(oauth_transparency))
                // JWT endpoints
                .route("/cli/jwt/verify", post(verify_jwt_token))
                // /security/jwt-verify: Zasian media token'larını doğrular (aud: zasian-media)
                .route("/security/jwt-verify", post(verify_media_token))
                .route("/security/generate-media-token", post(generate_media_token))
                .route("/security/generate-secret", post(security_generate_secret))
                .route("/security/hmac-sign", post(security_hmac_sign))
                .route("/security/hmac-verify", post(security_hmac_verify))
                .route("/security/password-hash", post(security_password_hash))
                .route("/security/password-verify", post(security_password_verify))
                .route("/security/encrypt", post(security_encrypt))
                .route("/security/decrypt", post(security_decrypt))
                .route("/security/jwe/encrypt", post(legacy_jwe_unavailable))
                .route("/security/jwe/decrypt", post(legacy_jwe_unavailable))
                .route("/sessions", post(create_session))
                .route("/sessions/:session_id/keys", post(rotate_session_key))
                // MDM endpoints
                .route("/mdm/register", post(register_device))
                .route("/mdm/policy/:platform", get(fetch_policy))
                .route("/mdm/cert-plan/:device_id", get(fetch_certificate_plan))
                // Fabric DID endpoints
                .route("/blockchain/fabric/did/verify", post(verify_fabric_did))
                .route("/blockchain/media/record", post(blockchain_media_record))
                // ID endpoints
                .route("/id/generate", post(generate_id))
                .route("/id/generate", head(head_generate_id))
                // SFU endpoints
                .route("/sfu/context", post(create_sfu_context))
                .route("/sfu/context/step", post(next_sfu_step))
                // Transparency endpoints
                .route("/transparency/tree", get(transparency_tree))
                .route("/http3/capabilities", get(http3_capabilities))
                // QUIC/TLS kalibrasyon parmak izi
                .route("/security/quic-fingerprint", get(quic_fingerprint));
        }
    }

    router
}

#[allow(clippy::cognitive_complexity)]
#[allow(clippy::too_many_lines)]
/// Yönlendirici yapısını oluşturur.
///
/// # Panics
/// `http3-experimental` özelliği etkin ve `Alt-Svc` başlığı oluşturulamazsa panikler.
pub fn build_router(state: &Arc<ServerState>) -> Router {
    build_router_with_alt_svc(state, alt_svc_advertise_enabled())
}

/// `AUNSORM_ALT_SVC_ADVERTISE=true|1` ise `Alt-Svc` başlığı her yanıta eklenir.
///
/// Varsayılan kapalıdır: Aunsorm portları yalnız iç ağdan erişilebilir ve başlık tüketici
/// gateway'leri üzerinden tarayıcılara kapalı bir UDP portunu ilan ediyordu. QUIC istemcileri
/// portu `/http3/capabilities` yanıtından okur.
fn alt_svc_advertise_enabled() -> bool {
    env::var("AUNSORM_ALT_SVC_ADVERTISE")
        .is_ok_and(|value| matches!(value.trim().to_ascii_lowercase().as_str(), "1" | "true"))
}

fn build_router_with_alt_svc(state: &Arc<ServerState>, advertise_alt_svc: bool) -> Router {
    let service_mode = detect_service_mode();
    tracing::info!("🔧 SERVICE_MODE: {:?}", service_mode);
    build_router_for_service_mode(state, advertise_alt_svc, service_mode.as_deref())
}

#[allow(clippy::cognitive_complexity)]
#[allow(clippy::too_many_lines)]
#[cfg_attr(not(feature = "http3-experimental"), allow(unused_variables))]
pub(super) fn build_router_for_service_mode(
    state: &Arc<ServerState>,
    advertise_alt_svc: bool,
    service_mode: Option<&str>,
) -> Router {
    let health_router = Router::new()
        // Health endpoints (available on all services)
        .route("/health", get(health))
        .route("/metrics", get(metrics))
        // Public signing keys so services verify tokens locally
        .route("/.well-known/jwks.json", get(jwks_document));

    let service_router = build_service_mode_router(service_mode);
    let router = Router::new()
        .merge(health_router.clone())
        .merge(service_router.clone())
        .nest("/v1", health_router)
        .nest("/v1", service_router);

    let trace_layer = TraceLayer::new_for_http()
        .make_span_with(DefaultMakeSpan::new().level(Level::INFO))
        .on_request(DefaultOnRequest::new().level(Level::INFO))
        .on_response(
            DefaultOnResponse::new()
                .level(Level::INFO)
                .latency_unit(LatencyUnit::Millis),
        )
        .on_failure(
            DefaultOnFailure::new()
                .level(Level::ERROR)
                .latency_unit(LatencyUnit::Millis),
        );

    // Minting / key endpoints require an authenticated service caller.
    let router = router.layer(axum::middleware::from_fn_with_state(
        state.clone(),
        crate::service_auth::require_service_caller,
    ));

    let router = router
        .layer(trace_layer)
        .layer(CompressionLayer::new())
        .layer(RequestDecompressionLayer::new());

    let router = if let Some(cors) = state.cors() {
        router.layer(build_cors_layer(cors))
    } else {
        router
    };

    #[cfg(feature = "http3-experimental")]
    let router = if advertise_alt_svc {
        let port = state.listen_port();
        let header_value =
            build_alt_svc_header_value(port).expect("Alt-Svc başlığı oluşturulamadı");
        let header_value = Arc::new(header_value);
        router.layer(from_fn(
            move |req: axum::http::Request<Body>, next: Next| {
                let header_value = Arc::clone(&header_value);
                async move {
                    let mut response = next.run(req).await;
                    response
                        .headers_mut()
                        .insert(header::ALT_SVC, header_value.as_ref().clone());
                    response
                }
            },
        ))
    } else {
        router
    };

    router.with_state(state.clone())
}

/// `GET /.well-known/jwks.json`: the Ed25519 key (RFC 7517, OKP) and, when
/// configured, the ML-DSA-65 key (`kty: "AKP"`).
async fn jwks_document(State(state): State<Arc<ServerState>>) -> Response {
    let mut response = Json(state.jwks().clone()).into_response();
    response.headers_mut().insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("public, max-age=300"),
    );
    response
}

// Proxy functions for gateway
#[allow(clippy::option_if_let_else)]
async fn proxy_jwt_verify(Json(payload): Json<serde_json::Value>) -> impl IntoResponse {
    let client = reqwest::Client::new();
    match client
        .post("http://aun-auth-service:50011/security/jwt-verify")
        .json(&payload)
        .send()
        .await
    {
        Ok(response) => {
            let status_code = match response.status().as_u16() {
                200 => StatusCode::OK,
                400 => StatusCode::BAD_REQUEST,
                404 => StatusCode::NOT_FOUND,
                422 => StatusCode::UNPROCESSABLE_ENTITY,
                500 => StatusCode::INTERNAL_SERVER_ERROR,
                _ => StatusCode::BAD_GATEWAY,
            };
            match response.json::<serde_json::Value>().await {
                Ok(json) => (status_code, Json(json)).into_response(),
                Err(_) => (StatusCode::BAD_GATEWAY, "Proxy error").into_response(),
            }
        }
        Err(_) => (StatusCode::BAD_GATEWAY, "Auth service unavailable").into_response(),
    }
}

#[cfg(test)]
mod service_mode_detection_tests {
    use super::{detect_service_mode, service_mode_from_binary_name, service_mode_from_port};
    use std::env;
    use std::sync::Mutex;

    static ENV_MUTEX: Mutex<()> = Mutex::new(());

    struct EnvVarGuard {
        key: &'static str,
        original: Option<String>,
    }

    impl EnvVarGuard {
        fn new(key: &'static str) -> Self {
            Self {
                key,
                original: env::var(key).ok(),
            }
        }
    }

    impl Drop for EnvVarGuard {
        fn drop(&mut self) {
            if let Some(ref value) = self.original {
                env::set_var(self.key, value);
            } else {
                env::remove_var(self.key);
            }
        }
    }

    #[test]
    fn binary_name_mappings_cover_known_services() {
        assert_eq!(
            service_mode_from_binary_name("aunsorm-gateway"),
            Some("gateway")
        );
        assert_eq!(
            service_mode_from_binary_name("aunsorm-auth"),
            Some("auth-service")
        );
        assert_eq!(
            service_mode_from_binary_name("aunsorm-crypto"),
            Some("crypto-service")
        );
        assert_eq!(
            service_mode_from_binary_name("aunsorm-cli-gateway"),
            Some("cli-gateway")
        );
    }

    #[test]
    fn binary_name_unknown_variants_return_none() {
        assert_eq!(service_mode_from_binary_name("custom-server"), None);
    }

    #[test]
    fn port_mappings_cover_primary_services() {
        assert_eq!(service_mode_from_port(50010), Some("gateway"));
        assert_eq!(service_mode_from_port(50013), Some("x509-service"));
        assert_eq!(service_mode_from_port(50022), Some("metrics-service"));
    }

    #[test]
    fn port_unknown_values_return_none() {
        assert_eq!(service_mode_from_port(42), None);
    }

    #[test]
    fn every_inferred_service_mode_is_a_known_mode() {
        for binary in [
            "aunsorm-gateway",
            "aunsorm-auth",
            "aunsorm-crypto",
            "aunsorm-x509",
            "aunsorm-kms",
            "aunsorm-mdm",
            "aunsorm-id",
            "aunsorm-acme",
            "aunsorm-pqc",
            "aunsorm-rng",
            "aunsorm-blockchain",
            "aunsorm-e2ee",
            "aunsorm-metrics",
            "aunsorm-cli-gateway",
        ] {
            let mode = service_mode_from_binary_name(binary).expect(binary);
            assert!(super::KNOWN_SERVICE_MODES.contains(&mode), "{binary}");
        }
        for port in 50010..=50023 {
            let mode = service_mode_from_port(port).expect("mapped port");
            assert!(super::KNOWN_SERVICE_MODES.contains(&mode), "{port}");
        }
    }

    #[test]
    fn detect_service_mode_prefers_explicit_env_value() {
        let _lock = ENV_MUTEX.lock().unwrap();
        let _service_mode_guard = EnvVarGuard::new("SERVICE_MODE");
        let _listen_guard = EnvVarGuard::new("AUNSORM_LISTEN");

        env::set_var("SERVICE_MODE", "  auth-service  ");
        env::set_var("AUNSORM_LISTEN", "127.0.0.1:50017");

        let detected = detect_service_mode();
        assert_eq!(detected.as_deref(), Some("auth-service"));
    }

    #[test]
    fn detect_service_mode_falls_back_to_port_mapping() {
        let _lock = ENV_MUTEX.lock().unwrap();
        let _service_mode_guard = EnvVarGuard::new("SERVICE_MODE");
        let _listen_guard = EnvVarGuard::new("AUNSORM_LISTEN");

        env::remove_var("SERVICE_MODE");
        env::set_var("AUNSORM_LISTEN", "0.0.0.0:50017");

        let detected = detect_service_mode();
        assert_eq!(detected.as_deref(), Some("acme-service"));
    }

    #[test]
    fn detect_service_mode_returns_none_when_no_source_matches() {
        let _lock = ENV_MUTEX.lock().unwrap();
        let _service_mode_guard = EnvVarGuard::new("SERVICE_MODE");
        let _listen_guard = EnvVarGuard::new("AUNSORM_LISTEN");

        env::set_var("SERVICE_MODE", "   ");
        env::set_var("AUNSORM_LISTEN", "127.0.0.1:45000");

        let detected = detect_service_mode();
        assert!(detected.is_none());
    }
}

#[allow(clippy::option_if_let_else)]
async fn proxy_media_token(
    headers: axum::http::HeaderMap,
    Json(payload): Json<serde_json::Value>,
) -> impl IntoResponse {
    let client = reqwest::Client::new();

    let mut request = client
        .post("http://aun-auth-service:50011/security/generate-media-token")
        .json(&payload);

    // Forward relevant headers
    if let Some(content_type) = headers.get("content-type") {
        if let Ok(ct_str) = content_type.to_str() {
            request = request.header("content-type", ct_str);
        }
    }
    if let Some(auth) = headers.get("authorization") {
        if let Ok(auth_str) = auth.to_str() {
            request = request.header("authorization", auth_str);
        }
    }
    if let Some(secret) = headers.get(crate::service_auth::INTERNAL_SECRET_HEADER) {
        if let Ok(secret_str) = secret.to_str() {
            request = request.header(crate::service_auth::INTERNAL_SECRET_HEADER, secret_str);
        }
    }

    match request.send().await {
        Ok(response) => {
            let status_code = match response.status().as_u16() {
                200 => StatusCode::OK,
                400 => StatusCode::BAD_REQUEST,
                401 => StatusCode::UNAUTHORIZED,
                403 => StatusCode::FORBIDDEN,
                404 => StatusCode::NOT_FOUND,
                422 => StatusCode::UNPROCESSABLE_ENTITY,
                500 => StatusCode::INTERNAL_SERVER_ERROR,
                _ => StatusCode::BAD_GATEWAY,
            };
            match response.json::<serde_json::Value>().await {
                Ok(json) => (status_code, Json(json)).into_response(),
                Err(_) => (StatusCode::BAD_GATEWAY, "Proxy error").into_response(),
            }
        }
        Err(_) => (StatusCode::BAD_GATEWAY, "Auth service unavailable").into_response(),
    }
}

#[allow(clippy::option_if_let_else)]
async fn proxy_password_hash(Json(payload): Json<serde_json::Value>) -> impl IntoResponse {
    let client = reqwest::Client::new();
    match client
        .post("http://aun-auth-service:50011/security/password-hash")
        .json(&payload)
        .send()
        .await
    {
        Ok(response) => {
            let status_code = match response.status().as_u16() {
                200 => StatusCode::OK,
                201 => StatusCode::CREATED,
                400 => StatusCode::BAD_REQUEST,
                404 => StatusCode::NOT_FOUND,
                422 => StatusCode::UNPROCESSABLE_ENTITY,
                500 => StatusCode::INTERNAL_SERVER_ERROR,
                _ => StatusCode::BAD_GATEWAY,
            };
            match response.json::<serde_json::Value>().await {
                Ok(json) => (status_code, Json(json)).into_response(),
                Err(_) => (StatusCode::BAD_GATEWAY, "Proxy error").into_response(),
            }
        }
        Err(_) => (StatusCode::BAD_GATEWAY, "Auth service unavailable").into_response(),
    }
}

#[allow(clippy::option_if_let_else)]
async fn proxy_password_verify(Json(payload): Json<serde_json::Value>) -> impl IntoResponse {
    let client = reqwest::Client::new();
    match client
        .post("http://aun-auth-service:50011/security/password-verify")
        .json(&payload)
        .send()
        .await
    {
        Ok(response) => {
            let status_code = match response.status().as_u16() {
                200 => StatusCode::OK,
                400 => StatusCode::BAD_REQUEST,
                404 => StatusCode::NOT_FOUND,
                422 => StatusCode::UNPROCESSABLE_ENTITY,
                500 => StatusCode::INTERNAL_SERVER_ERROR,
                _ => StatusCode::BAD_GATEWAY,
            };
            match response.json::<serde_json::Value>().await {
                Ok(json) => (status_code, Json(json)).into_response(),
                Err(_) => (StatusCode::BAD_GATEWAY, "Proxy error").into_response(),
            }
        }
        Err(_) => (StatusCode::BAD_GATEWAY, "Auth service unavailable").into_response(),
    }
}

#[allow(clippy::option_if_let_else)]
async fn proxy_id_generate(Json(payload): Json<serde_json::Value>) -> impl IntoResponse {
    let client = reqwest::Client::new();
    match client
        .post("http://aun-id-service:50016/id/generate")
        .json(&payload)
        .send()
        .await
    {
        Ok(response) => {
            let status_code = match response.status().as_u16() {
                200 => StatusCode::OK,
                400 => StatusCode::BAD_REQUEST,
                404 => StatusCode::NOT_FOUND,
                422 => StatusCode::UNPROCESSABLE_ENTITY,
                500 => StatusCode::INTERNAL_SERVER_ERROR,
                _ => StatusCode::BAD_GATEWAY,
            };
            match response.json::<serde_json::Value>().await {
                Ok(json) => (status_code, Json(json)).into_response(),
                Err(_) => (StatusCode::BAD_GATEWAY, "Proxy error").into_response(),
            }
        }
        Err(_) => (StatusCode::BAD_GATEWAY, "ID service unavailable").into_response(),
    }
}

async fn proxy_id_generate_head() -> impl IntoResponse {
    let client = reqwest::Client::new();
    client
        .head("http://aun-id-service:50016/id/generate")
        .send()
        .await
        .map_or_else(
            |_| (StatusCode::BAD_GATEWAY, "ID service unavailable").into_response(),
            |response| {
                let status_code = match response.status().as_u16() {
                    200 => StatusCode::OK,
                    400 => StatusCode::BAD_REQUEST,
                    404 => StatusCode::NOT_FOUND,
                    422 => StatusCode::UNPROCESSABLE_ENTITY,
                    500 => StatusCode::INTERNAL_SERVER_ERROR,
                    _ => StatusCode::BAD_GATEWAY,
                };
                status_code.into_response()
            },
        )
}

/// Starts the aunsorm server with the given configuration.
///
/// # Errors
///
/// Returns `ServerError` if the server fails to start or bind to the specified address.
#[allow(clippy::cognitive_complexity)]
pub async fn serve(config: ServerConfig) -> Result<(), ServerError> {
    let listen = config.listen;
    tracing::info!("🚀 Starting server on {}", listen);
    let state = Arc::new(ServerState::try_new(config)?);
    state.start_clock_refresh();
    let _renewal_task = crate::jobs::spawn_default_acme_renewal_job(Arc::clone(&state));
    #[cfg(feature = "http3-experimental")]
    let _http3_guard = {
        let guard = spawn_http3_poc(listen, Arc::clone(&state))?;
        tracing::info!(
            port = listen.port(),
            "HTTP/3 PoC dinleyicisi etkinleştirildi"
        );
        guard
    };
    let router = build_router(&state);
    let listener = tokio::net::TcpListener::bind(listen).await?;
    tracing::info!("✅ Server successfully bound to {}", listen);
    tracing::info!("🌐 Starting HTTP server...");
    axum::serve(listener, router.into_make_service()).await?;
    Ok(())
}

/// Bir uç doğrulamasında geri verilen yanıt gövdesinin üst sınırı.
const ENDPOINT_VALIDATION_MAX_BODY_BYTES: usize = 1024 * 1024;

/// Endpoint validation handler for testing connectivity and responses.
///
/// Yalnız servis kimliği doğrulanmış çağıranlara açıktır (`service_auth`) ve yalnız
/// genel adreslere bağlanır; yönlendirmeler izlenmez. Aksi halde iç ağdaki
/// servisleri ve bulut metadata uçlarını okuyan açık bir vekil olurdu.
#[allow(clippy::cognitive_complexity)]
async fn validate_endpoint(Json(payload): Json<EndpointValidationRequest>) -> impl IntoResponse {
    let target = match crate::egress::resolve_public_target(&payload.url).await {
        Ok(target) => target,
        Err(err) => {
            tracing::warn!(reason = %err, "endpoint validation target refused");
            return (
                StatusCode::BAD_REQUEST,
                Json(EndpointValidationResponse {
                    success: false,
                    status_code: 0,
                    headers: None,
                    body: None,
                    error: Some(format!("hedef reddedildi: {err}")),
                }),
            )
                .into_response();
        }
    };

    tracing::info!(
        method = %payload.method,
        host = target.url.host_str().unwrap_or_default(),
        "🔍 Validating endpoint"
    );

    let mut builder = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(10))
        .redirect(reqwest::redirect::Policy::none());
    if let Some((domain, addresses)) = &target.pinned {
        builder = builder.resolve_to_addrs(domain, addresses);
    }
    let client = match builder.build() {
        Ok(client) => client,
        Err(e) => {
            tracing::error!("Failed to create HTTP client: {}", e);
            return (StatusCode::INTERNAL_SERVER_ERROR, "Client creation failed").into_response();
        }
    };

    let method = match payload.method.to_uppercase().as_str() {
        "GET" => reqwest::Method::GET,
        "POST" => reqwest::Method::POST,
        "PUT" => reqwest::Method::PUT,
        "DELETE" => reqwest::Method::DELETE,
        "HEAD" => reqwest::Method::HEAD,
        _ => return (StatusCode::BAD_REQUEST, "Unsupported HTTP method").into_response(),
    };

    let request = client.request(method, target.url);

    let request = if let Some(body) = payload.body {
        request.body(body)
    } else {
        request
    };

    let request = if let Some(headers) = payload.headers {
        let mut req = request;
        for (key, value) in headers {
            if let (Ok(name), Ok(val)) = (
                reqwest::header::HeaderName::from_bytes(key.as_bytes()),
                reqwest::header::HeaderValue::from_str(&value),
            ) {
                req = req.header(name, val);
            }
        }
        req
    } else {
        request
    };

    match request.send().await {
        Ok(mut response) => {
            let status = response.status().as_u16();
            let headers: std::collections::HashMap<String, String> = response
                .headers()
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_str().unwrap_or("").to_string()))
                .collect();

            let mut collected = Vec::new();
            while let Ok(Some(chunk)) = response.chunk().await {
                let room = ENDPOINT_VALIDATION_MAX_BODY_BYTES - collected.len();
                if chunk.len() >= room {
                    collected.extend_from_slice(&chunk[..room]);
                    break;
                }
                collected.extend_from_slice(&chunk);
            }
            let body = String::from_utf8_lossy(&collected).into_owned();

            Json(EndpointValidationResponse {
                success: true,
                status_code: status,
                headers: Some(headers),
                body: Some(body),
                error: None,
            })
            .into_response()
        }
        Err(e) => {
            tracing::warn!("Endpoint validation failed: {}", e);
            Json(EndpointValidationResponse {
                success: false,
                status_code: 0,
                headers: None,
                body: None,
                error: Some(e.to_string()),
            })
            .into_response()
        }
    }
}

#[derive(serde::Deserialize)]
struct EndpointValidationRequest {
    url: String,
    method: String,
    #[serde(default)]
    headers: Option<std::collections::HashMap<String, String>>,
    #[serde(default)]
    body: Option<String>,
}

#[derive(serde::Serialize)]
struct EndpointValidationResponse {
    success: bool,
    status_code: u16,
    headers: Option<std::collections::HashMap<String, String>>,
    body: Option<String>,
    error: Option<String>,
}

#[cfg(test)]
fn build_test_state() -> Arc<ServerState> {
    let key_pair =
        aunsorm_jwt::Ed25519KeyPair::generate("test-server").expect("key pair generation");
    build_test_state_with_key(key_pair, false)
}

#[cfg(test)]
fn build_test_state_with_key(
    key_pair: aunsorm_jwt::Ed25519KeyPair,
    require_jwt_kid: bool,
) -> Arc<ServerState> {
    // Korunan uçları çağıran testler bu iç gizli değeri başlıkta gönderir.
    std::env::set_var(
        "AUNSORM_INTERNAL_SECRET",
        "test-internal-secret-0123456789abcdef",
    );
    use std::net::SocketAddr;
    use std::time::Duration;

    use aunsorm_core::{calibration::calib_from_text, clock::SecureClockSnapshot};

    let listen: SocketAddr = "127.0.0.1:9443".parse().expect("socket address");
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
    let calibration_fingerprint = calibration.fingerprint_hex();
    let config = crate::config::ServerConfig::new(
        listen,
        "https://aunsorm.test",
        "test-audience",
        Duration::from_secs(300),
        false,
        key_pair,
        crate::config::LedgerBackend::Memory,
        None,
        None,
        calibration_fingerprint,
        Duration::from_secs(300),
        clock_snapshot,
        None,
        None, // revocation_webhook
        None, // cors
    )
    .expect("config is valid")
    .with_required_jwt_key_id(require_jwt_kid);
    Arc::new(ServerState::try_new(config).expect("state is constructed"))
}

#[test]
fn jwt_key_id_policy_matches_replay_and_stateless_paths() {
    use ed25519_dalek::Signer as _;

    let key = aunsorm_jwt::Ed25519KeyPair::generate("test-server").expect("key");
    let mut claims = Claims::new();
    claims.issuer = Some("https://aunsorm.test".into());
    claims.audience = Some(Audience::Single("test-audience".into()));
    claims.extras.insert("role".into(), Value::from("service"));
    claims
        .extras
        .insert("grantType".into(), Value::from("client_credentials"));
    claims
        .extras
        .insert("clientId".into(), Value::from("service-client"));
    let sign_claims = |claims: &Claims, header: &[u8]| {
        let payload = URL_SAFE_NO_PAD.encode(serde_json::to_vec(claims).expect("service claims"));
        let input = format!("{}.{payload}", URL_SAFE_NO_PAD.encode(header));
        let signature = key.signing_key().sign(input.as_bytes()).to_bytes();
        format!("{input}.{}", URL_SAFE_NO_PAD.encode(signature))
    };
    // A token without `exp` never expires; both verifiers must refuse it.
    let unbounded = sign_claims(
        &claims,
        br#"{"alg":"EdDSA","typ":"JWT","kid":"test-server"}"#,
    );
    claims.set_expiration_from_now(std::time::Duration::from_secs(600));
    let sign = |header: &[u8]| sign_claims(&claims, header);
    let missing = sign(br#"{"alg":"EdDSA","typ":"JWT"}"#);
    let known = sign(br#"{"alg":"EdDSA","typ":"JWT","kid":"test-server"}"#);
    let options = VerificationOptions {
        require_jti: false,
        ..VerificationOptions::default()
    };
    for required in [false, true] {
        let state = build_test_state_with_key(key.clone(), required);
        let stateless = state.stateless_verifier().expect("stateless verifier");
        for verifier in [state.verifier(), &stateless] {
            assert!(matches!(
                verifier.verify(&unbounded, &options),
                Err(JwtError::InvalidClaim("exp", _))
            ));
            if required {
                assert!(matches!(
                    verifier.verify(&missing, &options),
                    Err(JwtError::MissingKeyId)
                ));
            } else {
                assert!(verifier.verify(&missing, &options).is_ok());
            }
            assert!(verifier.verify(&known, &options).is_ok());
        }
        let config = crate::service_auth::ServiceAuthConfig::new(None, false, Vec::new());
        for (token, allowed) in [(&missing, !required), (&known, true)] {
            let mut headers = axum::http::HeaderMap::new();
            headers.insert(
                axum::http::header::AUTHORIZATION,
                format!("Bearer {token}").parse().expect("bearer header"),
            );
            let result = crate::service_auth::authorize(&state, &headers, &config);
            if allowed {
                result.expect("signed service token should be authorized");
            } else {
                assert_eq!(
                    result
                        .expect_err("missing kid should be unauthorized")
                        .into_response()
                        .status(),
                    axum::http::StatusCode::UNAUTHORIZED
                );
            }
        }
    }
}

#[cfg(test)]
mod health_tests {
    use super::*;
    use axum::body::to_bytes;
    use tower::ServiceExt;

    #[tokio::test]
    async fn health_includes_etag_header() {
        let state = build_test_state();
        let response = build_router(&state)
            .oneshot(
                axum::http::Request::builder()
                    .uri("/health")
                    .body(axum::body::Body::empty())
                    .expect("request is built"),
            )
            .await
            .expect("request succeeds");

        assert_eq!(response.status(), StatusCode::OK);
        assert!(response.headers().contains_key(header::ETAG));
    }

    #[tokio::test]
    async fn v1_health_endpoint_is_available() {
        let state = build_test_state();
        let response = build_router(&state)
            .oneshot(
                axum::http::Request::builder()
                    .uri("/v1/health")
                    .body(axum::body::Body::empty())
                    .expect("request is built"),
            )
            .await
            .expect("request succeeds");

        assert_eq!(response.status(), StatusCode::OK);
        assert!(response.headers().contains_key(header::ETAG));
    }

    #[tokio::test]
    async fn health_returns_not_modified_for_matching_if_none_match() {
        let state = build_test_state();
        let router = build_router(&state);

        let first = router
            .clone()
            .oneshot(
                axum::http::Request::builder()
                    .uri("/health")
                    .body(axum::body::Body::empty())
                    .expect("request is built"),
            )
            .await
            .expect("first request succeeds");

        let etag = first
            .headers()
            .get(header::ETAG)
            .and_then(|value| value.to_str().ok())
            .expect("etag is present")
            .to_owned();

        let second = router
            .oneshot(
                axum::http::Request::builder()
                    .uri("/health")
                    .header(header::IF_NONE_MATCH, etag)
                    .body(axum::body::Body::empty())
                    .expect("request is built"),
            )
            .await
            .expect("second request succeeds");

        assert_eq!(second.status(), StatusCode::NOT_MODIFIED);
        let body = to_bytes(second.into_body(), usize::MAX)
            .await
            .expect("body is collected");
        assert!(body.is_empty(), "304 responses should not include a body");
    }
}

#[cfg(test)]
mod password_endpoint_tests {
    use super::*;
    use axum::body::to_bytes;
    use tower::ServiceExt;

    #[tokio::test]
    async fn password_hash_and_verify_round_trip_succeeds() {
        let state = build_test_state();
        let router = build_router(&state);

        let hash_response = router
            .clone()
            .oneshot(
                axum::http::Request::builder()
                    .method("POST")
                    .uri("/security/password-hash")
                    .header(
                        "x-aunsorm-internal-secret",
                        "test-internal-secret-0123456789abcdef",
                    )
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(r#"{"password":"supersecret123"}"#))
                    .expect("request is built"),
            )
            .await
            .expect("hash request succeeds");

        assert_eq!(hash_response.status(), StatusCode::CREATED);
        let hash_body = to_bytes(hash_response.into_body(), usize::MAX)
            .await
            .expect("hash body collected");
        let hash_json: serde_json::Value =
            serde_json::from_slice(&hash_body).expect("hash json parsed");
        let hash = hash_json["hash"].as_str().expect("hash string present");
        assert!(hash.starts_with("$argon2id$"));
        assert_eq!(hash_json["algorithm"], PASSWORD_HASH_ALGORITHM);

        let verify_response = router
            .oneshot(
                axum::http::Request::builder()
                    .method("POST")
                    .uri("/security/password-verify")
                    .header(
                        "x-aunsorm-internal-secret",
                        "test-internal-secret-0123456789abcdef",
                    )
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        serde_json::json!({
                            "password": "supersecret123",
                            "hash": hash
                        })
                        .to_string(),
                    ))
                    .expect("request is built"),
            )
            .await
            .expect("verify request succeeds");

        assert_eq!(verify_response.status(), StatusCode::OK);
        let verify_body = to_bytes(verify_response.into_body(), usize::MAX)
            .await
            .expect("verify body collected");
        let verify_json: serde_json::Value =
            serde_json::from_slice(&verify_body).expect("verify json parsed");
        assert_eq!(verify_json["valid"], true);
        assert_eq!(verify_json["algorithm"], PASSWORD_HASH_ALGORITHM);
    }

    #[tokio::test]
    async fn password_verify_returns_false_for_wrong_password() {
        let hash = hash_password_with_aunsorm_rng("supersecret123").expect("hash created");
        let response = security_password_verify(Json(PasswordVerifyRequest {
            password: "wrong-password".to_string(),
            hash,
        }))
        .await
        .expect("verify response");

        let response = response.into_response();
        assert_eq!(response.status(), StatusCode::OK);
        let body = to_bytes(response.into_body(), usize::MAX)
            .await
            .expect("body collected");
        let json: serde_json::Value = serde_json::from_slice(&body).expect("json parsed");
        assert_eq!(json["valid"], false);
        assert_eq!(json["algorithm"], PASSWORD_HASH_ALGORITHM);
    }

    #[tokio::test]
    async fn password_hash_rejects_empty_passwords() {
        let result = security_password_hash(Json(PasswordHashRequest {
            password: String::new(),
        }))
        .await;

        let error = match result {
            Ok(_) => panic!("empty password should fail"),
            Err(error) => error,
        };
        let response = error.into_response();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn password_verify_handles_malformed_hashes_without_crashing() {
        let response = security_password_verify(Json(PasswordVerifyRequest {
            password: "supersecret123".to_string(),
            hash: "not-a-password-hash".to_string(),
        }))
        .await
        .expect("verify response");

        let response = response.into_response();
        assert_eq!(response.status(), StatusCode::OK);
        let body = to_bytes(response.into_body(), usize::MAX)
            .await
            .expect("body collected");
        let json: serde_json::Value = serde_json::from_slice(&body).expect("json parsed");
        assert_eq!(json["valid"], false);
        assert_eq!(json["algorithm"], "unknown");
    }
}

#[cfg(test)]
mod session_endpoint_tests {
    use super::*;
    use axum::body::to_bytes;
    use tower::ServiceExt;

    // Same value as crates/server/src/tests.rs so parallel tests never disagree.
    const SESSION_TEST_INTERNAL_SECRET: &str = "test-internal-secret-0123456789abcdef";

    #[tokio::test]
    async fn sessions_create_sign_verify_and_rotate_succeed() {
        std::env::set_var("AUNSORM_INTERNAL_SECRET", SESSION_TEST_INTERNAL_SECRET);
        let state = build_test_state();
        let router = build_router(&state);

        let session_response = router
            .clone()
            .oneshot(
                axum::http::Request::builder()
                    .method("POST")
                    .uri("/sessions")
                    .header("x-aunsorm-internal-secret", SESSION_TEST_INTERNAL_SECRET)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        serde_json::json!({
                            "room": "user-sessions",
                            "identity": "user-1",
                            "metadata": {
                                "email": "user@example.test",
                                "role": "member"
                            }
                        })
                        .to_string(),
                    ))
                    .expect("request is built"),
            )
            .await
            .expect("session request succeeds");

        assert_eq!(session_response.status(), StatusCode::CREATED);
        let session_body = to_bytes(session_response.into_body(), usize::MAX)
            .await
            .expect("session body collected");
        let session_json: serde_json::Value =
            serde_json::from_slice(&session_body).expect("session json parsed");
        let session_id = session_json["sessionId"]
            .as_str()
            .expect("sessionId present");
        assert!(session_id.starts_with("sess_user-1_"));
        let material = session_json["key"]["material"]
            .as_str()
            .expect("key material present");
        assert_ne!(material, "");
        assert!(session_json["key"]["id"].as_u64().is_some());
        assert!(session_json["key"]["expiresAt"].as_str().is_some());

        let sign_response = router
            .clone()
            .oneshot(
                axum::http::Request::builder()
                    .method("POST")
                    .uri("/security/hmac-sign")
                    .header(
                        "x-aunsorm-internal-secret",
                        "test-internal-secret-0123456789abcdef",
                    )
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        serde_json::json!({
                            "data": "payload-to-sign",
                            "secret": material
                        })
                        .to_string(),
                    ))
                    .expect("sign request is built"),
            )
            .await
            .expect("sign request succeeds");

        assert_eq!(sign_response.status(), StatusCode::OK);
        let sign_body = to_bytes(sign_response.into_body(), usize::MAX)
            .await
            .expect("sign body collected");
        let sign_json: serde_json::Value =
            serde_json::from_slice(&sign_body).expect("sign json parsed");
        let signature = sign_json["signature"].as_str().expect("signature present");
        assert_eq!(sign_json["algorithm"], "hmac-sha256");

        let verify_response = router
            .clone()
            .oneshot(
                axum::http::Request::builder()
                    .method("POST")
                    .uri("/security/hmac-verify")
                    .header(
                        "x-aunsorm-internal-secret",
                        "test-internal-secret-0123456789abcdef",
                    )
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        serde_json::json!({
                            "data": "payload-to-sign",
                            "signature": signature,
                            "secret": material
                        })
                        .to_string(),
                    ))
                    .expect("verify request is built"),
            )
            .await
            .expect("verify request succeeds");

        assert_eq!(verify_response.status(), StatusCode::OK);
        let verify_body = to_bytes(verify_response.into_body(), usize::MAX)
            .await
            .expect("verify body collected");
        let verify_json: serde_json::Value =
            serde_json::from_slice(&verify_body).expect("verify json parsed");
        assert_eq!(verify_json["valid"], true);
        assert_eq!(verify_json["algorithm"], "hmac-sha256");

        let rotate_response = router
            .oneshot(
                axum::http::Request::builder()
                    .method("POST")
                    .uri(format!("/sessions/{session_id}/keys"))
                    .header("x-aunsorm-internal-secret", SESSION_TEST_INTERNAL_SECRET)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from("{}"))
                    .expect("rotate request is built"),
            )
            .await
            .expect("rotate request succeeds");

        assert_eq!(rotate_response.status(), StatusCode::OK);
        let rotate_body = to_bytes(rotate_response.into_body(), usize::MAX)
            .await
            .expect("rotate body collected");
        let rotate_json: serde_json::Value =
            serde_json::from_slice(&rotate_body).expect("rotate json parsed");
        assert!(rotate_json["key"]["material"].as_str().is_some());
        assert!(rotate_json["key"]["expiresAt"].as_str().is_some());
    }
}

#[cfg(test)]
mod pqc_tests {
    use super::*;
    use axum::body::to_bytes;
    use tower::ServiceExt;

    #[tokio::test]
    async fn pqc_capabilities_report_feature_flags() {
        let state = build_test_state();
        let response = build_router(&state)
            .oneshot(
                axum::http::Request::builder()
                    .uri("/pqc/capabilities")
                    .body(axum::body::Body::empty())
                    .expect("request is built"),
            )
            .await
            .expect("request succeeds");

        assert_eq!(response.status(), StatusCode::OK);
        let body = to_bytes(response.into_body(), usize::MAX)
            .await
            .expect("body is collected");
        let payload: serde_json::Value = serde_json::from_slice(&body).expect("payload parses");

        let strict = payload.get("strict").expect("strict section present");
        assert_eq!(
            strict.get("envVar").and_then(serde_json::Value::as_str),
            Some("AUNSORM_STRICT")
        );
        assert_eq!(
            strict
                .get("defaultEnabled")
                .and_then(serde_json::Value::as_bool),
            Some(false)
        );

        let kem = payload
            .get("kem")
            .and_then(serde_json::Value::as_array)
            .expect("kem list present");
        assert!(!kem.is_empty(), "kem capability list should not be empty");

        let mlkem_entry = kem
            .iter()
            .find(|entry| {
                entry.get("algorithm").and_then(serde_json::Value::as_str) == Some("ml-kem-768")
            })
            .expect("ml-kem-768 entry present");
        let mlkem_available = mlkem_entry
            .get("available")
            .and_then(serde_json::Value::as_bool)
            .expect("available bool");
        assert_eq!(
            mlkem_available,
            aunsorm_pqc::kem::KemAlgorithm::MlKem768.is_available()
        );

        let aliases = mlkem_entry
            .get("aliases")
            .and_then(serde_json::Value::as_array)
            .expect("aliases array");
        assert!(
            aliases
                .iter()
                .any(|value| value.as_str() == Some("kyber-768")),
            "aliases should include kyber-768"
        );

        let signatures = payload
            .get("signatures")
            .and_then(serde_json::Value::as_array)
            .expect("signatures list present");
        let mldsa = signatures
            .iter()
            .find(|entry| entry["algorithm"].as_str() == Some("ml-dsa-65"))
            .expect("ML-DSA-65 capability");
        assert_eq!(mldsa["nistCategory"], "3");
        assert_eq!(mldsa["publicKeyBytes"], 1_952);
        assert_eq!(mldsa["secretKeyBytes"], 4_032);
        assert_eq!(mldsa["signatureBytes"], 3_309);
        assert_eq!(mldsa["aliases"], serde_json::json!(["mldsa65"]));
        let falcon = signatures
            .iter()
            .find(|entry| entry["algorithm"].as_str() == Some("falcon-512"))
            .expect("Falcon-512 capability");
        assert_eq!(falcon["nistCategory"], "1");
    }

    #[tokio::test]
    async fn v1_pqc_capabilities_endpoint_is_available() {
        let state = build_test_state();
        let response = build_router(&state)
            .oneshot(
                axum::http::Request::builder()
                    .uri("/v1/pqc/capabilities")
                    .body(axum::body::Body::empty())
                    .expect("request is built"),
            )
            .await
            .expect("request succeeds");

        assert_eq!(response.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn pqc_capabilities_includes_etag_header() {
        let state = build_test_state();
        let response = build_router(&state)
            .oneshot(
                axum::http::Request::builder()
                    .uri("/pqc/capabilities")
                    .body(axum::body::Body::empty())
                    .expect("request is built"),
            )
            .await
            .expect("request succeeds");

        assert_eq!(response.status(), StatusCode::OK);
        assert!(response.headers().contains_key(header::ETAG));
        assert_eq!(
            response
                .headers()
                .get(header::CACHE_CONTROL)
                .and_then(|value| value.to_str().ok()),
            Some("no-cache")
        );
    }

    #[tokio::test]
    async fn pqc_capabilities_honors_if_none_match() {
        let state = build_test_state();
        let first = build_router(&state)
            .oneshot(
                axum::http::Request::builder()
                    .uri("/pqc/capabilities")
                    .body(axum::body::Body::empty())
                    .expect("request is built"),
            )
            .await
            .expect("request succeeds");

        let etag = first
            .headers()
            .get(header::ETAG)
            .expect("etag is present")
            .to_str()
            .expect("etag is valid header")
            .to_owned();

        let second = build_router(&state)
            .oneshot(
                axum::http::Request::builder()
                    .uri("/pqc/capabilities")
                    .header(header::IF_NONE_MATCH, etag)
                    .body(axum::body::Body::empty())
                    .expect("request is built"),
            )
            .await
            .expect("request succeeds");

        assert_eq!(second.status(), StatusCode::NOT_MODIFIED);
        assert!(second.headers().contains_key(header::ETAG));
        let body = to_bytes(second.into_body(), usize::MAX)
            .await
            .expect("body is collected");
        assert!(body.is_empty(), "304 responses should not include a body");
    }
}

#[cfg(test)]
mod http3_capabilities_tests {
    use super::*;
    use axum::body::to_bytes;
    use tower::ServiceExt;

    #[tokio::test]
    async fn http3_capabilities_includes_etag_header() {
        let state = build_test_state();
        let response = build_router(&state)
            .oneshot(
                axum::http::Request::builder()
                    .uri("/http3/capabilities")
                    .body(axum::body::Body::empty())
                    .expect("request is built"),
            )
            .await
            .expect("request succeeds");

        assert!(matches!(
            response.status(),
            StatusCode::OK | StatusCode::NOT_IMPLEMENTED
        ));
        assert!(response.headers().contains_key(header::ETAG));
        assert_eq!(
            response
                .headers()
                .get(header::CACHE_CONTROL)
                .and_then(|value| value.to_str().ok()),
            Some("no-cache")
        );
    }

    #[tokio::test]
    async fn http3_capabilities_honors_if_none_match() {
        let state = build_test_state();
        let router = build_router(&state);

        let first = router
            .clone()
            .oneshot(
                axum::http::Request::builder()
                    .uri("/http3/capabilities")
                    .body(axum::body::Body::empty())
                    .expect("request is built"),
            )
            .await
            .expect("first request succeeds");

        let etag = first
            .headers()
            .get(header::ETAG)
            .and_then(|value| value.to_str().ok())
            .expect("etag is present")
            .to_owned();

        let second = router
            .oneshot(
                axum::http::Request::builder()
                    .uri("/http3/capabilities")
                    .header(header::IF_NONE_MATCH, etag)
                    .body(axum::body::Body::empty())
                    .expect("request is built"),
            )
            .await
            .expect("second request succeeds");

        assert_eq!(second.status(), StatusCode::NOT_MODIFIED);
        let body = to_bytes(second.into_body(), usize::MAX)
            .await
            .expect("body is collected");
        assert!(body.is_empty(), "304 responses should not include a body");
    }
}

#[cfg(test)]
mod versioning_tests {
    use super::*;
    use axum::body::to_bytes;
    use tower::ServiceExt;

    #[tokio::test]
    async fn v1_random_number_endpoint_matches_unversioned_contract() {
        let state = build_test_state();
        let response = build_router(&state)
            .oneshot(
                axum::http::Request::builder()
                    .uri("/v1/random/number")
                    .header(
                        "x-aunsorm-internal-secret",
                        "test-internal-secret-0123456789abcdef",
                    )
                    .body(axum::body::Body::empty())
                    .expect("request is built"),
            )
            .await
            .expect("request succeeds");

        assert_eq!(response.status(), StatusCode::OK);
        let body = to_bytes(response.into_body(), usize::MAX)
            .await
            .expect("body is collected");
        let payload: serde_json::Value = serde_json::from_slice(&body).expect("payload parses");
        assert!(
            payload
                .get("value")
                .and_then(serde_json::Value::as_u64)
                .is_some(),
            "random number response should include an unsigned integer value"
        );
    }

    #[tokio::test]
    async fn v1_oauth_transparency_endpoint_is_available() {
        let state = build_test_state();
        let response = build_router(&state)
            .oneshot(
                axum::http::Request::builder()
                    .uri("/v1/oauth/transparency")
                    .header(
                        "x-aunsorm-internal-secret",
                        "test-internal-secret-0123456789abcdef",
                    )
                    .body(axum::body::Body::empty())
                    .expect("request is built"),
            )
            .await
            .expect("request succeeds");

        assert_eq!(response.status(), StatusCode::OK);
        let body = to_bytes(response.into_body(), usize::MAX)
            .await
            .expect("body is collected");
        let payload: serde_json::Value = serde_json::from_slice(&body).expect("payload parses");
        assert!(
            payload
                .get("entries")
                .and_then(serde_json::Value::as_array)
                .is_some(),
            "transparency response should include an entries array"
        );
    }

    #[tokio::test]
    async fn v1_http3_capabilities_endpoint_preserves_cache_contract() {
        let state = build_test_state();
        let response = build_router(&state)
            .oneshot(
                axum::http::Request::builder()
                    .uri("/v1/http3/capabilities")
                    .body(axum::body::Body::empty())
                    .expect("request is built"),
            )
            .await
            .expect("request succeeds");

        assert!(matches!(
            response.status(),
            StatusCode::OK | StatusCode::NOT_IMPLEMENTED
        ));
        assert!(response.headers().contains_key(header::ETAG));
        assert_eq!(
            response
                .headers()
                .get(header::CACHE_CONTROL)
                .and_then(|value| value.to_str().ok()),
            Some("no-cache")
        );
    }

    #[tokio::test]
    async fn transparency_tree_includes_etag_header() {
        let state = build_test_state();
        let response = build_router(&state)
            .oneshot(
                axum::http::Request::builder()
                    .uri("/transparency/tree")
                    .body(axum::body::Body::empty())
                    .expect("request is built"),
            )
            .await
            .expect("request succeeds");

        assert_eq!(response.status(), StatusCode::OK);
        assert!(response.headers().contains_key(header::ETAG));
        assert_eq!(
            response
                .headers()
                .get(header::CACHE_CONTROL)
                .and_then(|value| value.to_str().ok()),
            Some("no-cache")
        );
    }

    #[tokio::test]
    async fn v1_transparency_tree_honors_if_none_match() {
        let state = build_test_state();
        let router = build_router(&state);

        let first = router
            .clone()
            .oneshot(
                axum::http::Request::builder()
                    .uri("/v1/transparency/tree")
                    .body(axum::body::Body::empty())
                    .expect("request is built"),
            )
            .await
            .expect("first request succeeds");

        let etag = first
            .headers()
            .get(header::ETAG)
            .and_then(|value| value.to_str().ok())
            .expect("etag is present")
            .to_owned();

        let second = router
            .oneshot(
                axum::http::Request::builder()
                    .uri("/v1/transparency/tree")
                    .header(header::IF_NONE_MATCH, etag)
                    .body(axum::body::Body::empty())
                    .expect("request is built"),
            )
            .await
            .expect("second request succeeds");

        assert_eq!(second.status(), StatusCode::NOT_MODIFIED);
        let body = to_bytes(second.into_body(), usize::MAX)
            .await
            .expect("body is collected");
        assert!(body.is_empty(), "304 responses should not include a body");
    }

    #[tokio::test]
    async fn oauth_transparency_includes_etag_header() {
        let state = build_test_state();
        let response = build_router(&state)
            .oneshot(
                axum::http::Request::builder()
                    .uri("/oauth/transparency")
                    .header(
                        "x-aunsorm-internal-secret",
                        "test-internal-secret-0123456789abcdef",
                    )
                    .body(axum::body::Body::empty())
                    .expect("request is built"),
            )
            .await
            .expect("request succeeds");

        assert_eq!(response.status(), StatusCode::OK);
        assert!(response.headers().contains_key(header::ETAG));
        assert_eq!(
            response
                .headers()
                .get(header::CACHE_CONTROL)
                .and_then(|value| value.to_str().ok()),
            Some("no-cache")
        );
    }

    #[tokio::test]
    async fn oauth_transparency_honors_if_none_match() {
        let state = build_test_state();
        let router = build_router(&state);

        let first = router
            .clone()
            .oneshot(
                axum::http::Request::builder()
                    .uri("/oauth/transparency")
                    .header(
                        "x-aunsorm-internal-secret",
                        "test-internal-secret-0123456789abcdef",
                    )
                    .body(axum::body::Body::empty())
                    .expect("request is built"),
            )
            .await
            .expect("first request succeeds");

        let etag = first
            .headers()
            .get(header::ETAG)
            .and_then(|value| value.to_str().ok())
            .expect("etag is present")
            .to_owned();

        let second = router
            .oneshot(
                axum::http::Request::builder()
                    .uri("/oauth/transparency")
                    .header(
                        "x-aunsorm-internal-secret",
                        "test-internal-secret-0123456789abcdef",
                    )
                    .header(header::IF_NONE_MATCH, etag)
                    .body(axum::body::Body::empty())
                    .expect("request is built"),
            )
            .await
            .expect("second request succeeds");

        assert_eq!(second.status(), StatusCode::NOT_MODIFIED);
        let body = to_bytes(second.into_body(), usize::MAX)
            .await
            .expect("body is collected");
        assert!(body.is_empty(), "304 responses should not include a body");
    }
}

#[cfg(all(test, feature = "http3-experimental"))]
mod http3_tests {
    use super::*;
    use axum::body::to_bytes;
    use tower::ServiceExt;

    #[tokio::test]
    async fn alt_svc_header_is_injected_when_advertising_enabled() {
        let state = build_test_state();
        let port = state.listen_port();
        let response = build_router_with_alt_svc(&state, true)
            .oneshot(
                axum::http::Request::builder()
                    .uri("/health")
                    .body(axum::body::Body::empty())
                    .expect("request is built"),
            )
            .await
            .expect("request succeeds");
        let header = response
            .headers()
            .get(header::ALT_SVC)
            .expect("Alt-Svc header is present");
        let expected =
            build_alt_svc_header_value(port).expect("expected header can be constructed");
        assert_eq!(header, &expected);
    }

    #[tokio::test]
    async fn alt_svc_header_is_absent_when_advertising_disabled() {
        let state = build_test_state();
        let response = build_router_with_alt_svc(&state, false)
            .oneshot(
                axum::http::Request::builder()
                    .uri("/health")
                    .body(axum::body::Body::empty())
                    .expect("request is built"),
            )
            .await
            .expect("request succeeds");
        assert!(response.headers().get(header::ALT_SVC).is_none());
    }

    #[tokio::test]
    async fn http3_capabilities_reports_active_status() {
        let state = build_test_state();
        let response = build_router_with_alt_svc(&state, true)
            .oneshot(
                axum::http::Request::builder()
                    .uri("/http3/capabilities")
                    .body(axum::body::Body::empty())
                    .expect("request is built"),
            )
            .await
            .expect("request succeeds");
        assert_eq!(response.status(), StatusCode::OK);
        let header = response
            .headers()
            .get(header::ALT_SVC)
            .expect("Alt-Svc header is present");
        let expected =
            build_alt_svc_header_value(state.listen_port()).expect("expected header is built");
        assert_eq!(header, &expected);
        let body = to_bytes(response.into_body(), usize::MAX)
            .await
            .expect("body is collected");
        let payload: Http3CapabilitiesResponse =
            serde_json::from_slice(&body).expect("payload parses");
        assert!(payload.enabled);
        assert_eq!(payload.status.as_ref(), "active");
        assert_eq!(payload.alt_svc_port, Some(state.listen_port()));
        assert_eq!(payload.alt_svc_max_age, Some(ALT_SVC_MAX_AGE));
        assert_eq!(payload.datagrams.max_payload_bytes, Some(MAX_PAYLOAD_BYTES));
        assert_eq!(payload.datagrams.channels.len(), 4);
        let audio = payload
            .datagrams
            .audio_profile
            .expect("audio profile is exposed");
        assert_eq!(audio.channel, DatagramChannel::Audio.as_u8());
        assert_eq!(audio.sample_rate_hz, AudioPcmDatagram::SAMPLE_RATE_HZ);
        assert_eq!(audio.frame_samples, AudioPcmDatagram::FRAME_SAMPLES);
    }
}

#[cfg(test)]
mod jwt_helper_tests {
    use super::{map_jwt_error, sanitize_token_input};
    use aunsorm_jwt::JwtError;
    use std::borrow::Cow;
    use std::io;

    #[test]
    fn sanitize_token_input_trims_whitespace_without_allocating() {
        let result = sanitize_token_input("   my-token   ");
        assert_eq!(result.as_ref(), "my-token");
        assert!(matches!(result, Cow::Borrowed(_)));
    }

    #[test]
    fn sanitize_token_input_removes_case_insensitive_bearer_prefix() {
        let result = sanitize_token_input("  BEARER abc123  ");
        assert_eq!(result.as_ref(), "abc123");
        assert!(matches!(result, Cow::Owned(_)));

        let result = sanitize_token_input("bearer\txyz");
        assert_eq!(result.as_ref(), "xyz");
        assert!(matches!(result, Cow::Owned(_)));
    }

    #[test]
    fn sanitize_token_input_leaves_non_bearer_utf8_input_to_the_token_parser() {
        for name in ["Çağrı", "Işık", "Miyuki 美雪", "Катерина", "Ada 🌿"] {
            let input = format!("  {name}  ");
            let result = sanitize_token_input(&input);
            assert!(matches!(result, std::borrow::Cow::Borrowed(value) if value == name));
        }
    }

    #[test]
    fn sanitize_token_input_returns_empty_when_bearer_without_token() {
        let result = sanitize_token_input("Bearer   \n\t");
        assert_eq!(result.as_ref(), "");
        assert!(matches!(result, Cow::Owned(_)));
    }

    #[test]
    fn sanitize_token_input_rejects_ascii_control_characters_in_token() {
        let result = sanitize_token_input("abc\n123");
        assert_eq!(result.as_ref(), "");
        assert!(matches!(result, Cow::Owned(_)));

        let result = sanitize_token_input("Bearer token\nvalue");
        assert_eq!(result.as_ref(), "");
        assert!(matches!(result, Cow::Owned(_)));
    }

    #[test]
    fn sanitize_token_input_rejects_vertical_whitespace_after_bearer() {
        let result = sanitize_token_input("Bearer\nabc");
        assert_eq!(result.as_ref(), "");
        assert!(matches!(result, Cow::Owned(_)));

        let result = sanitize_token_input("Bearer \nabc");
        assert_eq!(result.as_ref(), "");
        assert!(matches!(result, Cow::Owned(_)));

        let result = sanitize_token_input("Bearer\r\nabc");
        assert_eq!(result.as_ref(), "");
        assert!(matches!(result, Cow::Owned(_)));
    }

    #[test]
    fn map_jwt_error_maps_common_variants_to_human_messages() {
        assert_eq!(
            map_jwt_error(&JwtError::Signature),
            "Invalid token signature"
        );
        assert_eq!(
            map_jwt_error(&JwtError::MissingJti),
            "Token missing jti claim"
        );
        assert_eq!(
            map_jwt_error(&JwtError::UnsupportedAlgorithm("HS256".to_owned())),
            "Unsupported JWT algorithm: HS256"
        );
    }

    #[test]
    fn map_jwt_error_preserves_io_context() {
        let io_error = io::Error::other("disk failure");
        let message = map_jwt_error(&JwtError::Io(io_error));
        assert!(message.contains("disk failure"));
        assert!(message.starts_with("Token verification I/O error:"));
    }
}
