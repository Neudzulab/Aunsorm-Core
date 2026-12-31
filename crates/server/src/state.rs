use std::collections::{HashMap, HashSet, VecDeque};
use std::convert::TryFrom;
use std::fmt;
use std::iter::FromIterator;
use std::sync::{Arc, Mutex as StdMutex, OnceLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::AunsormNativeRng;
use aunsorm_core::{
    clock::{ClockAuthority, ClockValidation, SecureClockSnapshot, SecureClockVerifier},
    transparency::{
        unix_timestamp, KeyTransparencyLog, TransparencyError,
        TransparencyEvent as CoreTransparencyEvent, TransparencyRecord,
    },
    CoreError, SessionRatchet,
};
use aunsorm_jwt::{
    InMemoryJtiStore, JtiStore, Jwk, Jwks, JwtSigner, JwtVerifier, SqliteJtiStore, VerificationKey,
};
use aunsorm_mdm::{
    CertificateDistributionPlan, DevicePlatform, EnrollmentMode, MdmDirectory, MdmError,
    PolicyDocument, PolicyRule,
};
use base64::{engine::general_purpose::STANDARD as BASE64_STANDARD, Engine as _};
use hmac::{Hmac, Mac};
use rand_core::RngCore;
use reqwest::Client;
use serde::{Deserialize, Serialize};
use sha1::Sha1;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use tokio::sync::{Mutex, RwLock};
use tokio::task::JoinHandle;
use url::Url;

use crate::acme::AcmeService;
use crate::clock_refresh::ClockRefreshService;
use crate::config::{
    ClockRefreshConfig, CorsConfig, FabricChaincodeConfig, LedgerBackend, ServerConfig,
};
use crate::error::ServerError;
use crate::fabric::FabricDidRegistry;
use crate::quic::datagram::{AuditEvent, AuditOutcome};
#[cfg(feature = "http3-experimental")]
use crate::quic::datagram::{
    DatagramPayload, OtelPayload, QuicDatagramV1, RatchetProbe, RatchetStatus,
};
use crate::transparency::{
    TransparencyEvent as LedgerTransparencyEvent, TransparencyLedger,
    TransparencySnapshot as LedgerTransparencySnapshot,
};
use crate::webhook::{ClientContext, WebhookClient};

const AUTH_TTL: Duration = Duration::from_secs(300);
const SFU_CONTEXT_TTL: Duration = Duration::from_secs(900);
/// Bellek içi denetim olayı üst sınırı (sınırsız büyüme bellek sızıntısıydı).
const MAX_AUDIT_EVENTS: usize = 10_000;
const DEFAULT_TOTP_DIGITS: u32 = 6;
const TOTP_STEP_SECONDS: u64 = 30;
const DEFAULT_ADMIN_SUBJECT: &str = "alice";
const DEFAULT_ADMIN_MFA_SECRET_B64: &str = "YWRtaW4tc2hhcmVkLXNlY3JldC1vdHA=";
/// Platformun kendi sunucularının (ör. MYE) `client_credentials` hesabı.
pub(crate) const PLATFORM_CLIENT_ID: &str = "service-client";
pub(crate) const DEFAULT_SERVICE_ROLE: &str = "service";
/// Antaryon oyun sunucusunun gizli OAuth istemcisi.
pub(crate) const ANTARYON_CLIENT_ID: &str = "antaryon";
/// Antaryon oyuncu kimlikleri için ayrılmış `sub` öneki.
pub(crate) const ANTARYON_SUBJECT_PREFIX: &str = "antaryon:player:";
/// Yalnız `antaryon` istemcisinin kullanabileceği ayrılmış önek.
pub(crate) const ANTARYON_RESERVED_PREFIX: &str = "antaryon:";
const ANTARYON_ROLES: [&str; 3] = ["user", "moderator", "admin"];
const ANTARYON_SCOPES: [&str; 4] = ["mahzen:read", "mahzen:write", "mahzen:voice", "mahzen:dm"];
const DEV_SERVICE_CLIENT_SECRET: &str = "aunsorm-service-secret";

#[derive(Debug, Clone)]
pub struct RolePolicy {
    allowed_scopes: Vec<String>,
    session_ttl: Duration,
    refresh_ttl: Duration,
    require_mfa: bool,
}

impl RolePolicy {
    pub fn new(
        allowed_scopes: Vec<String>,
        session_ttl: Duration,
        refresh_ttl: Duration,
        require_mfa: bool,
    ) -> Self {
        Self {
            allowed_scopes,
            session_ttl,
            refresh_ttl,
            require_mfa,
        }
    }

    pub fn allows_scope(&self, scope: &str) -> bool {
        self.allowed_scopes.iter().any(|allowed| allowed == scope)
    }

    pub fn allowed_scopes(&self) -> &[String] {
        &self.allowed_scopes
    }

    pub const fn session_ttl(&self) -> Duration {
        self.session_ttl
    }

    pub const fn refresh_ttl(&self) -> Duration {
        self.refresh_ttl
    }

    pub const fn require_mfa(&self) -> bool {
        self.require_mfa
    }
}

#[derive(Debug, Default, Clone)]
pub struct RoleDirectory {
    entries: HashMap<String, HashSet<String>>,
}

impl RoleDirectory {
    pub fn new(entries: HashMap<String, HashSet<String>>) -> Self {
        Self { entries }
    }

    pub fn allows(&self, subject: &str, role: &str) -> bool {
        self.entries
            .get(subject)
            .is_some_and(|roles| roles.contains(role))
    }
}

#[derive(Debug, Clone)]
struct MfaSecret {
    secret: Vec<u8>,
    digits: u32,
}

impl MfaSecret {
    fn new(secret: Vec<u8>, digits: u32) -> Self {
        Self { secret, digits }
    }
}

#[derive(Debug, Default, Clone)]
pub struct MfaDirectory {
    entries: HashMap<String, MfaSecret>,
}

impl MfaDirectory {
    fn new(entries: HashMap<String, MfaSecret>) -> Self {
        Self { entries }
    }

    pub fn is_enrolled(&self, subject: &str) -> bool {
        self.entries.contains_key(subject)
    }

    /// Kod geçerliyse eşleşen TOTP zaman adımını döndürür.
    fn matching_counter(
        &self,
        subject: &str,
        code: &str,
        at: SystemTime,
    ) -> Result<Option<u64>, ServerError> {
        let Some(secret) = self.entries.get(subject) else {
            return Ok(None);
        };
        matching_totp_counter(secret, code, at)
    }

    #[cfg(test)]
    fn secret(&self, subject: &str) -> Option<&MfaSecret> {
        self.entries.get(subject)
    }
}

/// Bir özne için kilit öncesi kabul edilen ardışık başarısız MFA denemesi sayısı.
const MFA_MAX_FAILURES: u32 = 5;
/// İlk kilit süresi (saniye); ardışık her kilitte iki katına çıkar.
const MFA_LOCKOUT_BASE_SECS: u64 = 60;
/// Kilit süresinin üst sınırı (saniye).
const MFA_LOCKOUT_MAX_SECS: u64 = 3_600;

/// Bir MFA doğrulama denemesinin sonucu.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MfaOutcome {
    /// Kod geçerli ve bu özne için ilk kez kullanılıyor.
    Accepted,
    /// Kod yanlış ya da daha önce kullanılmış.
    Rejected,
    /// Çok sayıda başarısız deneme nedeniyle özne geçici olarak kilitli.
    Locked,
}

/// Özne başına MFA deneme durumu. Altı haneli bir kod, deneme sınırı olmadan
/// dakikalar içinde tahmin edilebilir; kabul edilen kod da penceresi boyunca
/// yeniden kullanılabilirdi.
#[derive(Debug, Default)]
struct MfaAttempts {
    failures: u32,
    lockouts: u32,
    locked_until: Option<SystemTime>,
    last_counter: Option<u64>,
}

impl MfaAttempts {
    fn is_locked(&self, at: SystemTime) -> bool {
        self.locked_until.is_some_and(|until| at < until)
    }

    fn record_failure(&mut self, at: SystemTime) {
        self.failures += 1;
        if self.failures < MFA_MAX_FAILURES {
            return;
        }
        self.failures = 0;
        let doubling = 1_u64 << self.lockouts.min(16);
        self.lockouts = self.lockouts.saturating_add(1);
        let seconds = MFA_LOCKOUT_BASE_SECS
            .saturating_mul(doubling)
            .min(MFA_LOCKOUT_MAX_SECS);
        self.locked_until = at.checked_add(Duration::from_secs(seconds));
    }

    fn record_success(&mut self, counter: u64) {
        self.failures = 0;
        self.lockouts = 0;
        self.locked_until = None;
        self.last_counter = Some(counter);
    }
}

fn matching_totp_counter(
    secret: &MfaSecret,
    code: &str,
    at: SystemTime,
) -> Result<Option<u64>, ServerError> {
    if code.len() != secret.digits as usize || !code.chars().all(|ch| ch.is_ascii_digit()) {
        return Ok(None);
    }
    let expected = match code.parse::<u32>() {
        Ok(value) => value,
        Err(_) => return Ok(None),
    };
    let counter = at
        .duration_since(UNIX_EPOCH)
        .map_err(|_| ServerError::Configuration("timestamp before epoch".to_string()))?
        .as_secs()
        / TOTP_STEP_SECONDS;

    for window in [-1_i64, 0, 1] {
        let candidate_counter = match window {
            -1 => counter.saturating_sub(1),
            0 => counter,
            1 => counter.saturating_add(1),
            _ => counter,
        };
        let value = generate_totp(secret, candidate_counter)?;
        if value == expected {
            return Ok(Some(candidate_counter));
        }
    }
    Ok(None)
}

fn generate_totp(secret: &MfaSecret, counter: u64) -> Result<u32, ServerError> {
    if secret.digits == 0 || secret.digits > 9 {
        return Err(ServerError::Configuration(
            "MFA digits must be between 1 and 9".to_string(),
        ));
    }
    type HmacSha1 = Hmac<Sha1>;
    let mut mac = HmacSha1::new_from_slice(&secret.secret)
        .map_err(|_| ServerError::Configuration("MFA secret length invalid".to_string()))?;
    mac.update(&counter.to_be_bytes());
    let result = mac.finalize().into_bytes();
    let offset = usize::from(result[result.len() - 1] & 0x0f);
    if offset + 4 > result.len() {
        return Err(ServerError::Configuration(
            "HMAC output truncated unexpectedly".to_string(),
        ));
    }
    let slice = &result[offset..offset + 4];
    let mut bytes = [0_u8; 4];
    bytes.copy_from_slice(slice);
    let binary = u32::from_be_bytes(bytes) & 0x7fff_ffff;
    let divisor = 10_u32.pow(secret.digits);
    Ok(binary % divisor)
}

#[cfg(test)]
pub fn debug_totp_for(state: &ServerState, subject: &str, at: SystemTime) -> Option<String> {
    let secret = state.mfa_directory.secret(subject)?;
    let counter = at.duration_since(UNIX_EPOCH).ok()?.as_secs() / TOTP_STEP_SECONDS;
    let value = generate_totp(secret, counter).ok()?;
    Some(format!("{:01$}", value, secret.digits as usize))
}

#[derive(Debug, Clone)]
pub struct OAuthClient {
    allowed_redirects: Vec<String>,
    allowed_scopes: Vec<String>,
    default_role: String,
    role_policies: HashMap<String, RolePolicy>,
    /// SHA-256 hash of the client secret. `None` means this client cannot use
    /// the `client_credentials` grant.
    client_secret_hash: Option<[u8; 32]>,
}

impl OAuthClient {
    pub fn new(
        allowed_redirects: Vec<String>,
        allowed_scopes: Vec<String>,
        default_role: impl Into<String>,
        role_policies: HashMap<String, RolePolicy>,
    ) -> Self {
        Self {
            allowed_redirects,
            allowed_scopes,
            default_role: default_role.into(),
            role_policies,
            client_secret_hash: None,
        }
    }

    /// Create a client that supports `client_credentials` grant using the
    /// SHA-256 hash of the provided `secret`.
    pub fn new_with_secret(
        allowed_redirects: Vec<String>,
        allowed_scopes: Vec<String>,
        default_role: impl Into<String>,
        role_policies: HashMap<String, RolePolicy>,
        secret: &str,
    ) -> Self {
        let hash: [u8; 32] = Sha256::digest(secret.as_bytes()).into();
        Self {
            allowed_redirects,
            allowed_scopes,
            default_role: default_role.into(),
            role_policies,
            client_secret_hash: Some(hash),
        }
    }

    /// Verify a plaintext `client_secret` in constant time.
    /// Returns `false` if this client has no secret configured.
    pub fn verify_secret(&self, candidate: &str) -> bool {
        let Some(expected) = &self.client_secret_hash else {
            return false;
        };
        let actual: [u8; 32] = Sha256::digest(candidate.as_bytes()).into();
        expected.ct_eq(&actual).into()
    }

    /// Returns `true` if this client has a secret configured (i.e. requires
    /// `client_secret` for `client_credentials` grant).
    pub fn has_secret(&self) -> bool {
        self.client_secret_hash.is_some()
    }

    pub fn allows_redirect(&self, candidate: &str) -> bool {
        self.allowed_redirects
            .iter()
            .any(|allowed| allowed == candidate)
    }

    pub fn allowed_scopes(&self) -> &[String] {
        &self.allowed_scopes
    }

    pub fn default_role(&self) -> &str {
        &self.default_role
    }

    pub fn policy(&self, role: &str) -> Option<&RolePolicy> {
        self.role_policies.get(role)
    }
}

#[derive(Debug, Clone)]
pub struct AuthRequest {
    pub subject: String,
    pub client_id: String,
    pub redirect_uri: String,
    pub state: Option<String>,
    pub scope: Option<String>,
    pub role: String,
    pub mfa_required: bool,
    pub session_ttl: Duration,
    pub refresh_ttl: Duration,
    pub code_challenge: String,
    pub created_at: SystemTime,
    pub expires_at: SystemTime,
}

/// Aynı anda bekleyebilecek yetkilendirme isteği sayısı.
const MAX_PENDING_AUTH_REQUESTS: usize = 10_000;

#[derive(Debug, Default)]
struct AuthStore {
    entries: Mutex<HashMap<String, AuthRequest>>,
}

impl AuthStore {
    fn new() -> Self {
        Self {
            entries: Mutex::new(HashMap::new()),
        }
    }

    /// Kaydı ekler; bekleyen istek sınırı doluysa `None` döner.
    async fn insert(&self, request: AuthRequest) -> Option<String> {
        let mut guard = self.entries.lock().await;
        Self::purge_locked(&mut guard, SystemTime::now());
        if guard.len() >= MAX_PENDING_AUTH_REQUESTS {
            return None;
        }
        let id = generate_id();
        guard.insert(id.clone(), request);
        drop(guard);
        Some(id)
    }

    async fn take(&self, id: &str) -> Option<AuthRequest> {
        let mut guard = self.entries.lock().await;
        Self::purge_locked(&mut guard, SystemTime::now());
        guard.remove(id)
    }

    async fn len(&self, now: SystemTime) -> usize {
        let mut guard = self.entries.lock().await;
        Self::purge_locked(&mut guard, now);
        guard.len()
    }

    fn purge_locked(map: &mut HashMap<String, AuthRequest>, now: SystemTime) {
        map.retain(|_, value| value.expires_at > now);
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditProofDocument {
    pub calibration_fingerprint: String,
    pub authority: String,
    pub authority_fingerprint: String,
    pub attested_unix_ms: u64,
    pub clock_signature: String,
    pub audit_digest_hex: String,
}

#[derive(Debug, Clone)]
pub struct AuditProof {
    calibration_fingerprint: String,
    authority: String,
    authority_fingerprint: String,
    attested_unix_ms: u64,
    digest: [u8; 32],
    clock_signature: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuditProofValidationError {
    CalibrationFingerprint,
    Authority,
    AuthorityFingerprint,
    Timestamp,
    ClockSignature,
    Digest,
}

impl fmt::Display for AuditProofValidationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            Self::CalibrationFingerprint => "kalibrasyon fingerprint doğrulanamadı",
            Self::Authority => "audit proof beklenen saat otoritesiyle uyuşmuyor",
            Self::AuthorityFingerprint => "saat otoritesi sertifika parmak izi eşleşmiyor",
            Self::Timestamp => "audit proof zaman damgası beklenen değerle uyuşmuyor",
            Self::ClockSignature => "saat imzası beklenen değeri sağlamıyor",
            Self::Digest => "audit proof özeti beklenen değeri sağlamıyor",
        };
        f.write_str(message)
    }
}

impl std::error::Error for AuditProofValidationError {}

impl AuditProof {
    fn compute_digest(calibration_fingerprint: &str, validation: &ClockValidation) -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update(b"Aunsorm/1.01/audit-proof");
        hasher.update(calibration_fingerprint.as_bytes());
        hasher.update(validation.authority_fingerprint_hex.as_bytes());
        hasher.update(validation.unix_time_ms.to_be_bytes());
        hasher.update(validation.signature_b64.as_bytes());
        let digest = hasher.finalize();
        let mut out = [0_u8; 32];
        out.copy_from_slice(&digest[..32]);
        out
    }

    pub fn new(calibration_fingerprint: impl Into<String>, validation: ClockValidation) -> Self {
        let calibration_fingerprint = calibration_fingerprint.into();
        let digest = Self::compute_digest(&calibration_fingerprint, &validation);
        Self {
            calibration_fingerprint,
            authority: validation.authority_id,
            authority_fingerprint: validation.authority_fingerprint_hex,
            attested_unix_ms: validation.unix_time_ms,
            digest,
            clock_signature: validation.signature_b64,
        }
    }

    #[must_use]
    pub fn digest_hex(&self) -> String {
        hex::encode(self.digest)
    }

    #[must_use]
    pub fn document(&self) -> AuditProofDocument {
        AuditProofDocument {
            calibration_fingerprint: self.calibration_fingerprint.clone(),
            authority: self.authority.clone(),
            authority_fingerprint: self.authority_fingerprint.clone(),
            attested_unix_ms: self.attested_unix_ms,
            clock_signature: self.clock_signature.clone(),
            audit_digest_hex: self.digest_hex(),
        }
    }

    pub fn verify_document(
        &self,
        candidate: &AuditProofDocument,
    ) -> Result<(), AuditProofValidationError> {
        if candidate.calibration_fingerprint != self.calibration_fingerprint {
            return Err(AuditProofValidationError::CalibrationFingerprint);
        }
        if candidate.authority != self.authority {
            return Err(AuditProofValidationError::Authority);
        }
        if candidate.authority_fingerprint != self.authority_fingerprint {
            return Err(AuditProofValidationError::AuthorityFingerprint);
        }
        if candidate.attested_unix_ms != self.attested_unix_ms {
            return Err(AuditProofValidationError::Timestamp);
        }
        if candidate.clock_signature != self.clock_signature {
            return Err(AuditProofValidationError::ClockSignature);
        }
        if candidate.audit_digest_hex != self.digest_hex() {
            return Err(AuditProofValidationError::Digest);
        }
        Ok(())
    }
}

fn generate_id() -> String {
    static RNG: OnceLock<StdMutex<AunsormNativeRng>> = OnceLock::new();
    let mut buf = [0_u8; 16];
    RNG.get_or_init(|| StdMutex::new(AunsormNativeRng::new()))
        .lock()
        .expect("Aunsorm native RNG mutex poisoned while generating id")
        .fill_bytes(&mut buf);
    hex::encode(buf)
}

/// Antaryon gizli istemcisini kurar. Gizli boşsa istemci kaydedilmez.
pub(crate) fn antaryon_oauth_client(secret: Option<&str>) -> Option<OAuthClient> {
    let secret = secret.map(str::trim).filter(|value| !value.is_empty())?;
    let scopes: Vec<String> = ANTARYON_SCOPES.iter().map(|s| (*s).to_owned()).collect();
    let mut roles = HashMap::new();
    for role in ANTARYON_ROLES {
        roles.insert(
            role.to_owned(),
            RolePolicy::new(
                scopes.clone(),
                Duration::from_secs(900),
                Duration::from_secs(3_600),
                false,
            ),
        );
    }
    Some(OAuthClient::new_with_secret(
        vec![],
        scopes,
        "user",
        roles,
        secret,
    ))
}

/// `service-client` gizi: ortam değişkeni, yoksa yalnız katı olmayan kipte geliştirme varsayılanı.
pub(crate) fn service_client_secret(env_value: Option<String>, strict: bool) -> Option<String> {
    match env_value.map(|value| value.trim().to_owned()) {
        Some(value) if !value.is_empty() => Some(value),
        _ if strict => None,
        _ => {
            // Bu gizi bilen herkes servis tokenı alıp korunan uçları çağırabilir.
            tracing::warn!(
                "AUNSORM_SERVICE_CLIENT_SECRET tanımsız: kaynak kodunda yer alan geliştirme \
                 gizi kullanılıyor. Ağa açık kurulumlarda bu değişkeni ve AUNSORM_STRICT=1 \
                 ayarını tanımlayın"
            );
            Some(DEV_SERVICE_CLIENT_SECRET.to_owned())
        }
    }
}

fn default_oauth_clients(strict: bool) -> HashMap<String, OAuthClient> {
    let mut clients = HashMap::new();

    // Build redirect URIs with environment variable support
    let mut redirect_uris = vec![
        "https://app.example.com/callback".to_string(),
        "https://demo.example.com/oauth/callback".to_string(),
    ];

    // Add localhost callbacks (development/testing)
    if let Ok(host) = std::env::var("HOST") {
        redirect_uris.extend(vec![
            format!("http://{}:3000/callback", host),
            format!("http://{}:8080/callback", host),
        ]);
    } else {
        // Fallback to localhost for development
        redirect_uris.extend(vec![
            "http://localhost:3000/callback".to_string(),
            "http://127.0.0.1:3000/callback".to_string(),
            "http://localhost:8080/callback".to_string(),
        ]);
    }

    // Add production callback if configured
    if let Ok(prod_callback) = std::env::var("OAUTH_PRODUCTION_CALLBACK") {
        redirect_uris.push(prod_callback);
    }

    let mut demo_roles = HashMap::new();
    demo_roles.insert(
        "user".to_owned(),
        RolePolicy::new(
            vec!["read".to_owned(), "write".to_owned()],
            Duration::from_secs(3_600),
            Duration::from_secs(86_400),
            false,
        ),
    );
    demo_roles.insert(
        "admin".to_owned(),
        RolePolicy::new(
            vec![
                "read".to_owned(),
                "write".to_owned(),
                "introspect".to_owned(),
                "admin".to_owned(),
            ],
            Duration::from_secs(900),
            Duration::from_secs(7_200),
            true,
        ),
    );
    demo_roles.insert(
        DEFAULT_SERVICE_ROLE.to_owned(),
        RolePolicy::new(
            vec!["introspect".to_owned()],
            Duration::from_secs(600),
            Duration::from_secs(7_200),
            false,
        ),
    );
    // Demo/örnek istemciler gizli anahtarsızdır; strict kipte kaydedilmez.
    if !strict {
        clients.insert(
            "demo-client".to_string(),
            OAuthClient::new(
                redirect_uris,
                vec![
                    "read".to_string(),
                    "write".to_string(),
                    "introspect".to_string(),
                    "admin".to_string(),
                ],
                "user",
                demo_roles,
            ),
        );

        let mut webapp_roles = HashMap::new();
        webapp_roles.insert(
            "user".to_owned(),
            RolePolicy::new(
                vec!["read".to_owned(), "write".to_owned()],
                Duration::from_secs(3_600),
                Duration::from_secs(43_200),
                false,
            ),
        );
        clients.insert(
            "webapp-123".to_string(),
            OAuthClient::new(
                vec!["https://app.example.com/callback".to_string()],
                vec!["read".to_string(), "write".to_string()],
                "user",
                webapp_roles,
            ),
        );
    }

    // Machine-to-machine service account that uses client_credentials grant.
    // Secret: AUNSORM_SERVICE_CLIENT_SECRET. Strict kipte zorunludur (yoksa istemci kaydedilmez);
    // geliştirmede "aunsorm-service-secret" varsayılanı kullanılır.
    let service_secret =
        service_client_secret(std::env::var("AUNSORM_SERVICE_CLIENT_SECRET").ok(), strict);
    let mut service_roles = HashMap::new();
    service_roles.insert(
        DEFAULT_SERVICE_ROLE.to_owned(),
        RolePolicy::new(
            vec!["introspect".to_owned()],
            Duration::from_secs(600),
            Duration::from_secs(7_200),
            false,
        ),
    );
    if let Some(service_secret) = service_secret {
        clients.insert(
            PLATFORM_CLIENT_ID.to_string(),
            OAuthClient::new_with_secret(
                vec![],
                vec!["introspect".to_string()],
                DEFAULT_SERVICE_ROLE,
                service_roles,
                &service_secret,
            ),
        );
    }

    // Antaryon oyun sunucusu (Mahzen token zinciri). Secret: AUNSORM_ANTARYON_CLIENT_SECRET.
    if let Some(antaryon) = antaryon_oauth_client(
        std::env::var("AUNSORM_ANTARYON_CLIENT_SECRET")
            .ok()
            .as_deref(),
    ) {
        clients.insert(ANTARYON_CLIENT_ID.to_string(), antaryon);
    }

    // TakeMDM auth-service client — used by auth-service for client_credentials token delegation
    let mut takemdm_roles = HashMap::new();
    takemdm_roles.insert(
        DEFAULT_SERVICE_ROLE.to_owned(),
        RolePolicy::new(
            vec![
                "read".to_owned(),
                "write".to_owned(),
                "introspect".to_owned(),
                "admin".to_owned(),
            ],
            Duration::from_secs(900),     // 15 min access token
            Duration::from_secs(604_800), // 7 day refresh token
            false,
        ),
    );
    takemdm_roles.insert(
        "admin".to_owned(),
        RolePolicy::new(
            vec![
                "read".to_owned(),
                "write".to_owned(),
                "introspect".to_owned(),
                "admin".to_owned(),
            ],
            Duration::from_secs(900),
            Duration::from_secs(604_800),
            false,
        ),
    );
    takemdm_roles.insert(
        "user".to_owned(),
        RolePolicy::new(
            vec!["read".to_owned(), "write".to_owned()],
            Duration::from_secs(900),
            Duration::from_secs(604_800),
            false,
        ),
    );
    // Also accept client_id from environment if customized
    let takemdm_client_id =
        std::env::var("TAKEMDM_CLIENT_ID").unwrap_or_else(|_| "takemdm-auth".to_string());
    let takemdm_redirects = vec!["https://mdm.taketaxi.eu/panel/auth/callback".to_string()];
    let takemdm_scopes = vec![
        "read".to_string(),
        "write".to_string(),
        "introspect".to_string(),
        "admin".to_string(),
    ];
    // AUNSORM_TAKEMDM_CLIENT_SECRET tanımlıysa istemci gizli anahtarlıdır ve
    // client_credentials kullanabilir. Tanımsızsa public kalır: yalnız PKCE'li
    // authorization_code akışı çalışır, client_credentials reddedilir.
    let takemdm_client = if let Some(secret) = std::env::var("AUNSORM_TAKEMDM_CLIENT_SECRET")
        .ok()
        .map(|value| value.trim().to_owned())
        .filter(|value| !value.is_empty())
    {
        OAuthClient::new_with_secret(
            takemdm_redirects,
            takemdm_scopes,
            DEFAULT_SERVICE_ROLE,
            takemdm_roles,
            &secret,
        )
    } else {
        tracing::warn!(
            client_id = %takemdm_client_id,
            "AUNSORM_TAKEMDM_CLIENT_SECRET tanımsız: istemci client_credentials kullanamaz"
        );
        OAuthClient::new(
            takemdm_redirects,
            takemdm_scopes,
            DEFAULT_SERVICE_ROLE,
            takemdm_roles,
        )
    };
    clients.insert(takemdm_client_id, takemdm_client);
    clients
}

#[derive(Debug, Deserialize)]
struct MfaEntryConfig {
    secret: String,
    #[serde(default = "default_totp_digits")]
    digits: u32,
}

const fn default_totp_digits() -> u32 {
    DEFAULT_TOTP_DIGITS
}

fn parse_role_bindings(raw: &str) -> Result<HashMap<String, HashSet<String>>, ServerError> {
    let bindings: HashMap<String, Vec<String>> = serde_json::from_str(raw).map_err(|err| {
        ServerError::Configuration(format!("AUNSORM_ROLE_BINDINGS JSON parse edilemedi: {err}"))
    })?;
    let mut map = HashMap::new();
    for (subject, roles) in bindings {
        let normalized = roles
            .into_iter()
            .map(|role| role.trim().to_lowercase())
            .filter(|role| !role.is_empty())
            .collect::<HashSet<_>>();
        if normalized.is_empty() {
            return Err(ServerError::Configuration(format!(
                "Role binding list cannot be empty for subject {subject}"
            )));
        }
        map.insert(subject, normalized);
    }
    Ok(map)
}

fn default_role_directory(strict: bool) -> Result<RoleDirectory, ServerError> {
    if let Ok(raw) = std::env::var("AUNSORM_ROLE_BINDINGS") {
        let bindings = parse_role_bindings(&raw)?;
        return Ok(RoleDirectory::new(bindings));
    }
    if strict {
        return Err(ServerError::Configuration(
            "Strict kipte AUNSORM_ROLE_BINDINGS yapılandırması zorunludur".to_string(),
        ));
    }
    let mut map: HashMap<String, HashSet<String>> = HashMap::new();
    map.insert(
        DEFAULT_ADMIN_SUBJECT.to_owned(),
        HashSet::from_iter(["user".to_owned(), "admin".to_owned()]),
    );
    map.insert(
        "client:demo-client".to_owned(),
        HashSet::from_iter([DEFAULT_SERVICE_ROLE.to_owned(), "user".to_owned()]),
    );
    map.insert(
        "client:webapp-123".to_owned(),
        HashSet::from_iter(["user".to_owned()]),
    );
    Ok(RoleDirectory::new(map))
}

fn default_mfa_directory(strict: bool) -> Result<MfaDirectory, ServerError> {
    if let Ok(raw) = std::env::var("AUNSORM_MFA_SECRETS") {
        let configs: HashMap<String, MfaEntryConfig> =
            serde_json::from_str(&raw).map_err(|err| {
                ServerError::Configuration(format!(
                    "AUNSORM_MFA_SECRETS JSON parse edilemedi: {err}"
                ))
            })?;
        let mut entries = HashMap::new();
        for (subject, cfg) in configs {
            let secret = BASE64_STANDARD
                .decode(cfg.secret.as_bytes())
                .map_err(|err| {
                    ServerError::Configuration(format!(
                        "MFA secret base64 çözülemedi ({subject}): {err}"
                    ))
                })?;
            entries.insert(subject, MfaSecret::new(secret, cfg.digits));
        }
        return Ok(MfaDirectory::new(entries));
    }
    if strict {
        return Err(ServerError::Configuration(
            "Strict kipte AUNSORM_MFA_SECRETS yapılandırması zorunludur".to_string(),
        ));
    }
    // Bu sırrı bilen herkes varsayılan yönetici öznesi için geçerli kod üretebilir.
    tracing::warn!(
        subject = DEFAULT_ADMIN_SUBJECT,
        "AUNSORM_MFA_SECRETS tanımsız: kaynak kodunda yer alan geliştirme TOTP sırrı \
         kullanılıyor. Ağa açık kurulumlarda bu değişkeni ve AUNSORM_STRICT=1 ayarını tanımlayın"
    );
    let mut entries = HashMap::new();
    let default_secret = BASE64_STANDARD
        .decode(DEFAULT_ADMIN_MFA_SECRET_B64.as_bytes())
        .map_err(|err| {
            ServerError::Configuration(format!("Varsayılan MFA sırrı decode edilemedi: {err}"))
        })?;
    entries.insert(
        DEFAULT_ADMIN_SUBJECT.to_owned(),
        MfaSecret::new(default_secret, DEFAULT_TOTP_DIGITS),
    );
    Ok(MfaDirectory::new(entries))
}

#[derive(Debug, Clone)]
pub struct SfuStepInfo {
    pub session_id: [u8; 16],
    pub message_no: u64,
    pub message_secret: [u8; 32],
    pub nonce: [u8; 12],
    pub expires_at: SystemTime,
    pub room_id: String,
    pub participant: String,
}

#[derive(Debug, Clone)]
pub struct SfuContextProvision {
    pub context_id: String,
    pub expires_at: SystemTime,
    pub room_id: String,
    pub participant: String,
    pub e2ee: Option<SfuStepInfo>,
}

#[derive(Debug, Clone)]
pub enum SfuStepOutcome {
    NotFound,
    Expired,
    E2eeDisabled,
    Step(SfuStepInfo),
}

#[derive(Debug)]
struct SfuContext {
    room_id: String,
    participant: String,
    expires_at: SystemTime,
    ratchet: Option<Mutex<SessionRatchet>>,
    session_id: Option<[u8; 16]>,
}

impl SfuContext {
    fn new(
        room_id: String,
        participant: String,
        strict: bool,
        enable_e2ee: bool,
        now: SystemTime,
    ) -> Self {
        let expires_at = now + SFU_CONTEXT_TTL;
        if enable_e2ee {
            let mut rng = AunsormNativeRng::new();
            let mut root = [0_u8; 32];
            rng.fill_bytes(&mut root);
            let mut session_id = [0_u8; 16];
            rng.fill_bytes(&mut session_id);
            let ratchet = SessionRatchet::new(root, session_id, strict);
            Self {
                room_id,
                participant,
                expires_at,
                ratchet: Some(Mutex::new(ratchet)),
                session_id: Some(session_id),
            }
        } else {
            Self {
                room_id,
                participant,
                expires_at,
                ratchet: None,
                session_id: None,
            }
        }
    }

    fn is_expired(&self, now: SystemTime) -> bool {
        self.expires_at <= now
    }

    const fn has_e2ee(&self) -> bool {
        self.ratchet.is_some()
    }

    async fn produce_step(&self) -> Result<Option<SfuStepInfo>, CoreError> {
        let Some(ratchet) = &self.ratchet else {
            return Ok(None);
        };
        let Some(session_id) = self.session_id else {
            return Ok(None);
        };
        let step = {
            let mut guard = ratchet.lock().await;
            guard.next_step()?
        };
        Ok(Some(SfuStepInfo {
            session_id,
            message_no: step.message_no(),
            message_secret: *step.message_secret(),
            nonce: *step.nonce(),
            expires_at: self.expires_at,
            room_id: self.room_id.clone(),
            participant: self.participant.clone(),
        }))
    }
}

#[derive(Debug, Default)]
struct SfuStore {
    entries: Mutex<HashMap<String, Arc<SfuContext>>>,
}

impl SfuStore {
    fn new() -> Self {
        Self {
            entries: Mutex::new(HashMap::new()),
        }
    }

    async fn create(
        &self,
        room_id: String,
        participant: String,
        strict: bool,
        enable_e2ee: bool,
    ) -> Result<SfuContextProvision, ServerError> {
        let now = SystemTime::now();
        let context = Arc::new(SfuContext::new(
            room_id,
            participant,
            strict,
            enable_e2ee,
            now,
        ));
        let e2ee = context.produce_step().await.map_err(|err| {
            ServerError::Configuration(format!("SFU ratchet adımı üretilemedi: {err}"))
        })?;
        let id = generate_id();
        {
            let mut guard = self.entries.lock().await;
            Self::purge_locked(&mut guard, now);
            guard.insert(id.clone(), Arc::clone(&context));
        }
        Ok(SfuContextProvision {
            context_id: id,
            expires_at: context.expires_at,
            room_id: context.room_id.clone(),
            participant: context.participant.clone(),
            e2ee,
        })
    }

    async fn next_step(&self, id: &str, now: SystemTime) -> Result<SfuStepOutcome, ServerError> {
        let mut guard = self.entries.lock().await;
        let context = match guard.get(id) {
            Some(ctx) if ctx.is_expired(now) => {
                guard.remove(id);
                return Ok(SfuStepOutcome::Expired);
            }
            Some(ctx) => Arc::clone(ctx),
            None => {
                Self::purge_locked(&mut guard, now);
                return Ok(SfuStepOutcome::NotFound);
            }
        };
        Self::purge_locked(&mut guard, now);
        drop(guard);
        if !context.has_e2ee() {
            return Ok(SfuStepOutcome::E2eeDisabled);
        }
        let step = context.produce_step().await.map_err(|err| {
            ServerError::Configuration(format!("SFU ratchet adımı üretilemedi: {err}"))
        })?;
        let Some(step) = step else {
            return Ok(SfuStepOutcome::E2eeDisabled);
        };
        Ok(SfuStepOutcome::Step(step))
    }

    async fn count(&self, now: SystemTime) -> usize {
        let mut guard = self.entries.lock().await;
        Self::purge_locked(&mut guard, now);
        guard.len()
    }

    fn purge_locked(map: &mut HashMap<String, Arc<SfuContext>>, now: SystemTime) {
        map.retain(|_, ctx| !ctx.is_expired(now));
    }
}

pub struct TokenLedger {
    inner: TokenLedgerInner,
}

enum TokenLedgerInner {
    Memory {
        entries: Mutex<HashMap<String, SystemTime>>,
    },
    Sqlite {
        conn: Arc<StdMutex<rusqlite::Connection>>,
    },
}

impl TokenLedger {
    pub fn new(backend: LedgerBackend) -> Result<Self, ServerError> {
        match backend {
            LedgerBackend::Memory => Ok(Self {
                inner: TokenLedgerInner::Memory {
                    entries: Mutex::new(HashMap::new()),
                },
            }),
            LedgerBackend::Sqlite(path) => {
                use rusqlite::{Connection, OpenFlags};
                let conn = Connection::open_with_flags(
                    path,
                    OpenFlags::SQLITE_OPEN_CREATE
                        | OpenFlags::SQLITE_OPEN_READ_WRITE
                        | OpenFlags::SQLITE_OPEN_FULL_MUTEX,
                )?;
                conn.pragma_update(None, "journal_mode", "WAL")?;
                conn.execute_batch(
                    "CREATE TABLE IF NOT EXISTS tokens (
                        jti TEXT PRIMARY KEY,
                        expires_at INTEGER NOT NULL
                    );
                    CREATE INDEX IF NOT EXISTS idx_tokens_expires ON tokens(expires_at);",
                )?;
                Ok(Self {
                    inner: TokenLedgerInner::Sqlite {
                        conn: Arc::new(StdMutex::new(conn)),
                    },
                })
            }
        }
    }

    pub async fn insert(&self, jti: &str, expires_at: SystemTime) -> Result<(), ServerError> {
        match &self.inner {
            TokenLedgerInner::Memory { entries } => {
                {
                    let mut guard = entries.lock().await;
                    purge_map(&mut guard, SystemTime::now());
                    guard.insert(jti.to_owned(), expires_at);
                }
                Ok(())
            }
            TokenLedgerInner::Sqlite { conn } => {
                let conn = Arc::clone(conn);
                let jti = jti.to_owned();
                let expires = unix_seconds(expires_at)?;
                tokio::task::spawn_blocking(move || -> Result<(), ServerError> {
                    {
                        let conn_guard = conn.lock().map_err(|_| {
                            ServerError::Configuration("SQLite lock poisoned".to_string())
                        })?;
                        conn_guard.execute(
                            "INSERT OR REPLACE INTO tokens(jti, expires_at) VALUES (?1, ?2)",
                            (jti, expires),
                        )?;
                    }
                    Ok(())
                })
                .await
                .map_err(|err| {
                    ServerError::Configuration(format!("SQLite task failed: {err}"))
                })??;
                Ok(())
            }
        }
    }

    pub async fn is_active(&self, jti: &str, now: SystemTime) -> Result<bool, ServerError> {
        match &self.inner {
            TokenLedgerInner::Memory { entries } => {
                let mut guard = entries.lock().await;
                purge_map(&mut guard, now);
                Ok(guard.contains_key(jti))
            }
            TokenLedgerInner::Sqlite { conn } => {
                let conn = Arc::clone(conn);
                let jti = jti.to_owned();
                let now_val = unix_seconds(now)?;
                let exists = tokio::task::spawn_blocking(move || -> Result<bool, ServerError> {
                    {
                        let conn_guard = conn.lock().map_err(|_| {
                            ServerError::Configuration("SQLite lock poisoned".to_string())
                        })?;
                        conn_guard
                            .execute("DELETE FROM tokens WHERE expires_at <= ?1", [now_val])?;
                    }
                    let exists = {
                        let conn_guard = conn.lock().map_err(|_| {
                            ServerError::Configuration("SQLite lock poisoned".to_string())
                        })?;
                        let mut stmt =
                            conn_guard.prepare("SELECT 1 FROM tokens WHERE jti = ?1 LIMIT 1")?;
                        let mut rows = stmt.query([jti])?;
                        let result = rows.next()?.is_some();
                        drop(rows);
                        drop(stmt);
                        drop(conn_guard);
                        result
                    };
                    Ok(exists)
                })
                .await
                .map_err(|err| {
                    ServerError::Configuration(format!("SQLite task failed: {err}"))
                })??;
                Ok(exists)
            }
        }
    }

    pub async fn purge(&self, now: SystemTime) -> Result<usize, ServerError> {
        match &self.inner {
            TokenLedgerInner::Memory { entries } => {
                let mut guard = entries.lock().await;
                let before = guard.len();
                purge_map(&mut guard, now);
                Ok(before - guard.len())
            }
            TokenLedgerInner::Sqlite { conn } => {
                let conn = Arc::clone(conn);
                let now_val = unix_seconds(now)?;
                let removed = tokio::task::spawn_blocking(move || -> Result<usize, ServerError> {
                    let removed = {
                        let conn_guard = conn.lock().map_err(|_| {
                            ServerError::Configuration("SQLite lock poisoned".to_string())
                        })?;
                        conn_guard
                            .execute("DELETE FROM tokens WHERE expires_at <= ?1", [now_val])?
                    };
                    Ok(removed)
                })
                .await
                .map_err(|err| {
                    ServerError::Configuration(format!("SQLite task failed: {err}"))
                })??;
                Ok(removed)
            }
        }
    }

    pub async fn count_active(&self, now: SystemTime) -> Result<usize, ServerError> {
        match &self.inner {
            TokenLedgerInner::Memory { entries } => {
                let mut guard = entries.lock().await;
                purge_map(&mut guard, now);
                Ok(guard.len())
            }
            TokenLedgerInner::Sqlite { conn } => {
                let conn = Arc::clone(conn);
                let now_val = unix_seconds(now)?;
                let count = tokio::task::spawn_blocking(move || -> Result<usize, ServerError> {
                    let count = {
                        let conn_guard = conn.lock().map_err(|_| {
                            ServerError::Configuration("SQLite lock poisoned".to_string())
                        })?;
                        let mut stmt = conn_guard
                            .prepare("SELECT COUNT(*) FROM tokens WHERE expires_at > ?1")?;
                        let result: i64 = stmt.query_row([now_val], |row| row.get(0))?;
                        drop(stmt);
                        drop(conn_guard);
                        result
                    };
                    usize::try_from(count).map_err(|_| {
                        ServerError::Configuration(
                            "SQLite active token count out of range".to_string(),
                        )
                    })
                })
                .await
                .map_err(|err| {
                    ServerError::Configuration(format!("SQLite task failed: {err}"))
                })??;
                Ok(count)
            }
        }
    }

    pub async fn revoke(&self, jti: &str) -> Result<bool, ServerError> {
        match &self.inner {
            TokenLedgerInner::Memory { entries } => {
                let mut guard = entries.lock().await;
                let existed = guard.remove(jti).is_some();
                Ok(existed)
            }
            TokenLedgerInner::Sqlite { conn } => {
                let conn = Arc::clone(conn);
                let jti = jti.to_owned();
                let removed = tokio::task::spawn_blocking(move || -> Result<bool, ServerError> {
                    let conn_guard = conn.lock().map_err(|_| {
                        ServerError::Configuration("SQLite lock poisoned".to_string())
                    })?;
                    let changes = conn_guard.execute("DELETE FROM tokens WHERE jti = ?1", [jti])?;
                    Ok(changes > 0)
                })
                .await
                .map_err(|err| {
                    ServerError::Configuration(format!("SQLite task failed: {err}"))
                })??;
                Ok(removed)
            }
        }
    }
}

#[derive(Debug, Clone)]
pub struct RefreshTokenRecord {
    pub client_id: String,
    pub subject: Option<String>,
    pub role: String,
    pub scope: Option<String>,
    pub issued_at: SystemTime,
    pub expires_at: SystemTime,
    pub session_ttl: Duration,
    pub mfa_verified: bool,
}

pub struct RefreshTokenStore {
    inner: RefreshTokenStoreInner,
}

/// İptal edilen token kimliklerinin en az tutulma süresi; token ömrü daha uzunsa o kullanılır.
const REVOKED_TOKEN_MIN_RETENTION: Duration = Duration::from_secs(24 * 60 * 60);
/// İptal listesinin kaç eklemede bir süresi dolmuş kayıtlardan arındırılacağı.
const REVOKED_TOKEN_PURGE_INTERVAL: usize = 256;

/// Bellek içi depoda süresi dolmuş refresh token kayıtlarının kaç eklemede bir
/// süpürüleceği. Kayıtlar yalnız kullanıldıklarında siliniyordu; hiç kullanılmayan
/// tokenlar süresiz birikiyordu.
const REFRESH_TOKEN_PURGE_INTERVAL: usize = 1_024;

enum RefreshTokenStoreInner {
    Memory {
        entries: Mutex<HashMap<String, RefreshTokenRecord>>,
    },
    Sqlite {
        conn: Arc<StdMutex<rusqlite::Connection>>,
    },
}

impl RefreshTokenStore {
    pub fn new(backend: LedgerBackend) -> Result<Self, ServerError> {
        match backend {
            LedgerBackend::Memory => Ok(Self {
                inner: RefreshTokenStoreInner::Memory {
                    entries: Mutex::new(HashMap::new()),
                },
            }),
            LedgerBackend::Sqlite(path) => {
                use rusqlite::{Connection, OpenFlags};
                let conn = Connection::open_with_flags(
                    path,
                    OpenFlags::SQLITE_OPEN_CREATE
                        | OpenFlags::SQLITE_OPEN_READ_WRITE
                        | OpenFlags::SQLITE_OPEN_FULL_MUTEX,
                )?;
                conn.pragma_update(None, "journal_mode", "WAL")?;
                conn.execute_batch(
                    "CREATE TABLE IF NOT EXISTS refresh_tokens (
                        token_hash TEXT PRIMARY KEY,
                        client_id TEXT NOT NULL,
                        subject TEXT,
                        role TEXT NOT NULL,
                        scope TEXT,
                        mfa_verified INTEGER NOT NULL,
                        issued_at INTEGER NOT NULL,
                        expires_at INTEGER NOT NULL,
                        session_ttl INTEGER NOT NULL
                    );
                    CREATE INDEX IF NOT EXISTS idx_refresh_tokens_expiry ON refresh_tokens(expires_at);",
                )?;
                Ok(Self {
                    inner: RefreshTokenStoreInner::Sqlite {
                        conn: Arc::new(StdMutex::new(conn)),
                    },
                })
            }
        }
    }

    pub async fn insert(&self, token: &str, record: RefreshTokenRecord) -> Result<(), ServerError> {
        let hash = hash_refresh_token(token);
        match &self.inner {
            RefreshTokenStoreInner::Memory { entries } => {
                let mut guard = entries.lock().await;
                guard.insert(hash, record);
                if guard.len() % REFRESH_TOKEN_PURGE_INTERVAL == 0 {
                    let now = SystemTime::now();
                    guard.retain(|_, stored| stored.expires_at > now);
                }
                drop(guard);
                Ok(())
            }
            RefreshTokenStoreInner::Sqlite { conn } => {
                let conn = Arc::clone(conn);
                let purge_before = unix_seconds(SystemTime::now())?;
                tokio::task::spawn_blocking(move || -> Result<(), ServerError> {
                    let issued_at = unix_seconds(record.issued_at)?;
                    let expires_at = unix_seconds(record.expires_at)?;
                    let session_ttl = i64::try_from(record.session_ttl.as_secs()).map_err(|_| {
                        ServerError::Configuration("session ttl overflow".to_string())
                    })?;
                    let subject = record.subject.clone();
                    let scope = record.scope.clone();
                    let conn_guard = conn.lock().map_err(|_| {
                        ServerError::Configuration("SQLite lock poisoned".to_string())
                    })?;
                    let mfa_flag: i64 = i64::from(record.mfa_verified);
                    conn_guard.execute(
                        "DELETE FROM refresh_tokens WHERE expires_at <= ?1",
                        [purge_before],
                    )?;
                    conn_guard.execute(
                        "INSERT OR REPLACE INTO refresh_tokens(
                            token_hash, client_id, subject, role, scope, mfa_verified, issued_at, expires_at, session_ttl
                        ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
                        (
                            hash,
                            record.client_id,
                            subject,
                            record.role,
                            scope,
                            mfa_flag,
                            issued_at,
                            expires_at,
                            session_ttl,
                        ),
                    )?;
                    Ok(())
                })
                .await
                .map_err(|err| {
                    ServerError::Configuration(format!("SQLite task failed: {err}"))
                })??;
                Ok(())
            }
        }
    }

    pub async fn consume(
        &self,
        token: &str,
        now: SystemTime,
    ) -> Result<Option<RefreshTokenRecord>, ServerError> {
        let hash = hash_refresh_token(token);
        match &self.inner {
            RefreshTokenStoreInner::Memory { entries } => {
                let mut guard = entries.lock().await;
                if let Some(record) = guard.remove(&hash) {
                    if record.expires_at > now {
                        return Ok(Some(record));
                    }
                }
                Ok(None)
            }
            RefreshTokenStoreInner::Sqlite { conn } => {
                let conn = Arc::clone(conn);
                let now_secs = unix_seconds(now)?;
                let record = tokio::task::spawn_blocking(move || -> Result<Option<RefreshTokenRecord>, ServerError> {
                    let conn_guard = conn.lock().map_err(|_| {
                        ServerError::Configuration("SQLite lock poisoned".to_string())
                    })?;
                    let mut stmt = conn_guard.prepare(
                        "SELECT client_id, subject, role, scope, mfa_verified, issued_at, expires_at, session_ttl
                         FROM refresh_tokens WHERE token_hash = ?1 LIMIT 1",
                    )?;
                    let mut rows = stmt.query([&hash])?;
                    let row = match rows.next()? {
                        Some(row) => row,
                        None => return Ok(None),
                    };
                    let client_id: String = row.get(0)?;
                    let subject: Option<String> = row.get(1)?;
                    let role: String = row.get(2)?;
                    let scope: Option<String> = row.get(3)?;
                    let mfa_verified_raw: i64 = row.get(4)?;
                    let issued_at_secs: i64 = row.get(5)?;
                    let expires_at_secs: i64 = row.get(6)?;
                    let session_ttl_secs: i64 = row.get(7)?;
                    drop(rows);
                    drop(stmt);
                    conn_guard.execute("DELETE FROM refresh_tokens WHERE token_hash = ?1", [&hash])?;
                    drop(conn_guard);
                    if expires_at_secs <= now_secs {
                        return Ok(None);
                    }
                    let issued_at = system_time_from_secs(issued_at_secs)?;
                    let expires_at = system_time_from_secs(expires_at_secs)?;
                    let session_ttl = duration_from_secs(session_ttl_secs)?;
                    Ok(Some(RefreshTokenRecord {
                        client_id,
                        subject,
                        role,
                        scope,
                        issued_at,
                        expires_at,
                        session_ttl,
                        mfa_verified: mfa_verified_raw != 0,
                    }))
                })
                .await
                .map_err(|err| {
                    ServerError::Configuration(format!("SQLite task failed: {err}"))
                })??;
                Ok(record)
            }
        }
    }

    pub async fn revoke(&self, token: &str) -> Result<bool, ServerError> {
        let hash = hash_refresh_token(token);
        match &self.inner {
            RefreshTokenStoreInner::Memory { entries } => {
                let mut guard = entries.lock().await;
                Ok(guard.remove(&hash).is_some())
            }
            RefreshTokenStoreInner::Sqlite { conn } => {
                let conn = Arc::clone(conn);
                let removed = tokio::task::spawn_blocking(move || -> Result<bool, ServerError> {
                    let conn_guard = conn.lock().map_err(|_| {
                        ServerError::Configuration("SQLite lock poisoned".to_string())
                    })?;
                    let changes = conn_guard
                        .execute("DELETE FROM refresh_tokens WHERE token_hash = ?1", [&hash])?;
                    Ok(changes > 0)
                })
                .await
                .map_err(|err| {
                    ServerError::Configuration(format!("SQLite task failed: {err}"))
                })??;
                Ok(removed)
            }
        }
    }

    pub async fn revoke_with_record(
        &self,
        token: &str,
    ) -> Result<Option<RefreshTokenRecord>, ServerError> {
        let hash = hash_refresh_token(token);
        match &self.inner {
            RefreshTokenStoreInner::Memory { entries } => {
                let mut guard = entries.lock().await;
                Ok(guard.remove(&hash))
            }
            RefreshTokenStoreInner::Sqlite { conn } => {
                let conn = Arc::clone(conn);
                let record = tokio::task::spawn_blocking(move || -> Result<Option<RefreshTokenRecord>, ServerError> {
                    let conn_guard = conn.lock().map_err(|_| {
                        ServerError::Configuration("SQLite lock poisoned".to_string())
                    })?;

                    let mut stmt = conn_guard.prepare(
                        "SELECT client_id, subject, role, scope, mfa_verified, issued_at, expires_at, session_ttl \
                         FROM refresh_tokens WHERE token_hash = ?1 LIMIT 1",
                    )?;
                    let mut rows = stmt.query([&hash])?;
                    let row = match rows.next()? {
                        Some(row) => row,
                        None => return Ok(None),
                    };

                    let client_id: String = row.get(0)?;
                    let subject: Option<String> = row.get(1)?;
                    let role: String = row.get(2)?;
                    let scope: Option<String> = row.get(3)?;
                    let mfa_verified_raw: i64 = row.get(4)?;
                    let issued_at_secs: i64 = row.get(5)?;
                    let expires_at_secs: i64 = row.get(6)?;
                    let session_ttl_secs: i64 = row.get(7)?;
                    drop(rows);
                    drop(stmt);

                    conn_guard.execute("DELETE FROM refresh_tokens WHERE token_hash = ?1", [&hash])?;

                    let issued_at = system_time_from_secs(issued_at_secs)?;
                    let expires_at = system_time_from_secs(expires_at_secs)?;
                    let session_ttl = duration_from_secs(session_ttl_secs)?;

                    Ok(Some(RefreshTokenRecord {
                        client_id,
                        subject,
                        role,
                        scope,
                        issued_at,
                        expires_at,
                        session_ttl,
                        mfa_verified: mfa_verified_raw != 0,
                    }))
                })
                .await
                .map_err(|err| {
                    ServerError::Configuration(format!("SQLite task failed: {err}"))
                })??;

                Ok(record)
            }
        }
    }
}

fn hash_refresh_token(token: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(token.as_bytes());
    hex::encode(hasher.finalize())
}

fn purge_map(map: &mut HashMap<String, SystemTime>, now: SystemTime) {
    map.retain(|_, expires| *expires > now);
}

fn unix_seconds(time: SystemTime) -> Result<i64, ServerError> {
    let duration = time
        .duration_since(UNIX_EPOCH)
        .map_err(|_| ServerError::Configuration("timestamp before epoch".to_string()))?;
    i64::try_from(duration.as_secs())
        .map_err(|_| ServerError::Configuration("timestamp overflow".to_string()))
}

fn system_time_from_secs(secs: i64) -> Result<SystemTime, ServerError> {
    if secs < 0 {
        return Err(ServerError::Configuration(
            "timestamp before epoch".to_string(),
        ));
    }
    Ok(UNIX_EPOCH + Duration::from_secs(secs as u64))
}

fn duration_from_secs(secs: i64) -> Result<Duration, ServerError> {
    if secs < 0 {
        return Err(ServerError::Configuration(
            "duration cannot be negative".to_string(),
        ));
    }
    Ok(Duration::from_secs(secs as u64))
}

fn map_mdm_error(err: &MdmError) -> ServerError {
    ServerError::Configuration(format!("MDM directory error: {err}"))
}

#[allow(clippy::too_many_lines)]
fn default_mdm_directory() -> Result<MdmDirectory, ServerError> {
    let directory = MdmDirectory::new(CertificateDistributionPlan {
        profile_name: "aunsorm-mdm-default".to_owned(),
        certificate_authority: "CN=Aunsorm Device CA,O=Aunsorm".to_owned(),
        enrollment_mode: EnrollmentMode::Automated,
        distribution_endpoints: vec![
            "https://mdm.aunsorm.dev/scep".to_owned(),
            "https://mdm.aunsorm.dev/acme/device".to_owned(),
        ],
        renewal_window_days: 45,
        grace_period_hours: 96,
        bootstrap_package: "https://downloads.aunsorm.dev/mdm/bootstrap.pkg".to_owned(),
    });
    let now = SystemTime::now();
    directory
        .upsert_policy(
            DevicePlatform::Ios,
            PolicyDocument {
                version: "2025.10-ios".to_owned(),
                description: "iOS cihazları için temel güvenlik gereksinimleri".to_owned(),
                published_at: now,
                rules: vec![
                    PolicyRule {
                        id: "screen-lock".to_owned(),
                        statement: "Cihazlar 60 saniye içinde otomatik kilitlenmelidir".to_owned(),
                        mandatory: true,
                        remediation: Some("MDM profilini yeniden dağıt".to_owned()),
                    },
                    PolicyRule {
                        id: "os-version".to_owned(),
                        statement: "Minimum iOS sürümü 18.0".to_owned(),
                        mandatory: true,
                        remediation: Some(
                            "Güncelleme tamamlanana kadar erişimi kısıtla".to_owned(),
                        ),
                    },
                    PolicyRule {
                        id: "calibration-binding".to_owned(),
                        statement: "Aunsorm ajanı EXTERNAL kalibrasyon kimliğini doğrulamalıdır"
                            .to_owned(),
                        mandatory: true,
                        remediation: Some("Ajan yapılandırmasını yeniden uygula".to_owned()),
                    },
                ],
            },
        )
        .map_err(|err| map_mdm_error(&err))?;
    directory
        .upsert_policy(
            DevicePlatform::Android,
            PolicyDocument {
                version: "2025.10-android".to_owned(),
                description: "Android cihazları için temel güvenlik gereksinimleri".to_owned(),
                published_at: now,
                rules: vec![
                    PolicyRule {
                        id: "play-protect".to_owned(),
                        statement: "Play Protect ve zararlı yazılım taraması aktif olmalıdır"
                            .to_owned(),
                        mandatory: true,
                        remediation: Some("Uzak komut ile taramayı etkinleştir".to_owned()),
                    },
                    PolicyRule {
                        id: "os-version".to_owned(),
                        statement: "Minimum Android sürümü 15".to_owned(),
                        mandatory: true,
                        remediation: Some("OTA güncellemesini zorunlu tut".to_owned()),
                    },
                    PolicyRule {
                        id: "storage-encryption".to_owned(),
                        statement: "Tam disk şifreleme devre dışı bırakılamaz".to_owned(),
                        mandatory: true,
                        remediation: Some(
                            "Cihazı yeniden başlatıp şifrelemeyi zorunlu kıl".to_owned(),
                        ),
                    },
                ],
            },
        )
        .map_err(|err| map_mdm_error(&err))?;
    directory
        .upsert_policy(
            DevicePlatform::Macos,
            PolicyDocument {
                version: "2025.10-macos".to_owned(),
                description: "macOS cihazları için temel güvenlik gereksinimleri".to_owned(),
                published_at: now,
                rules: vec![
                    PolicyRule {
                        id: "filevault".to_owned(),
                        statement: "FileVault tüm cihazlarda aktif olmalıdır".to_owned(),
                        mandatory: true,
                        remediation: Some("FileVault profilini yeniden uygula".to_owned()),
                    },
                    PolicyRule {
                        id: "gatekeeper".to_owned(),
                        statement: "Gatekeeper yalnızca imzalı uygulamalara izin vermelidir"
                            .to_owned(),
                        mandatory: true,
                        remediation: Some("Yetkisiz uygulamaları kaldır".to_owned()),
                    },
                    PolicyRule {
                        id: "agent-health".to_owned(),
                        statement: "Aunsorm MDM ajanı 30 dakikadan uzun süre çevrimdışı kalamaz"
                            .to_owned(),
                        mandatory: true,
                        remediation: Some("Ajan servislerini yeniden başlat".to_owned()),
                    },
                ],
            },
        )
        .map_err(|err| map_mdm_error(&err))?;
    directory
        .upsert_policy(
            DevicePlatform::Windows,
            PolicyDocument {
                version: "2025.10-windows".to_owned(),
                description: "Windows cihazları için temel güvenlik gereksinimleri".to_owned(),
                published_at: now,
                rules: vec![
                    PolicyRule {
                        id: "bitlocker".to_owned(),
                        statement: "BitLocker koruması devre dışı bırakılamaz".to_owned(),
                        mandatory: true,
                        remediation: Some("TPM kilidini uzaktan yeniden anahtarla".to_owned()),
                    },
                    PolicyRule {
                        id: "secure-boot".to_owned(),
                        statement: "Secure Boot her zaman aktif olmalıdır".to_owned(),
                        mandatory: true,
                        remediation: Some("BIOS yapılandırmasını doğrula".to_owned()),
                    },
                    PolicyRule {
                        id: "defender".to_owned(),
                        statement: "Microsoft Defender gerçek zamanlı koruması açık kalmalıdır"
                            .to_owned(),
                        mandatory: true,
                        remediation: Some("Koruma politikalarını yeniden uygula".to_owned()),
                    },
                ],
            },
        )
        .map_err(|err| map_mdm_error(&err))?;
    directory
        .upsert_policy(
            DevicePlatform::Linux,
            PolicyDocument {
                version: "2025.10-linux".to_owned(),
                description: "Linux cihazları için temel güvenlik gereksinimleri".to_owned(),
                published_at: now,
                rules: vec![
                    PolicyRule {
                        id: "disk-encryption".to_owned(),
                        statement: "LUKS tam disk şifrelemesi zorunludur".to_owned(),
                        mandatory: true,
                        remediation: Some("Initramfs politikasını yeniden oluştur".to_owned()),
                    },
                    PolicyRule {
                        id: "secure-boot".to_owned(),
                        statement: "Secure Boot devre dışı bırakılamaz".to_owned(),
                        mandatory: true,
                        remediation: Some("EFI imza paketini yenile".to_owned()),
                    },
                    PolicyRule {
                        id: "agent-service".to_owned(),
                        statement: "Aunsorm ajan servisi systemd üzerinden etkin olmalıdır"
                            .to_owned(),
                        mandatory: true,
                        remediation: Some("systemctl ile servisi yeniden başlat".to_owned()),
                    },
                ],
            },
        )
        .map_err(|err| map_mdm_error(&err))?;
    Ok(directory)
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ClockHealthStatus {
    pub status: &'static str,
    pub age_ms: u128,
    pub max_ms: u128,
    pub authority: String,
    pub attested_unix_ms: u64,
    pub refresh_enabled: bool,
    pub message: Option<String>,
}

pub struct ServerState {
    listen_port: u16,
    issuer: String,
    audience: String,
    token_ttl: Duration,
    strict: bool,
    signer: JwtSigner,
    media_signer: JwtSigner,
    verifier: JwtVerifier,
    require_jwt_kid: bool,
    jwks: Jwks,
    oauth_clients: Arc<HashMap<String, OAuthClient>>,
    role_directory: RoleDirectory,
    mfa_directory: MfaDirectory,
    mfa_attempts: StdMutex<HashMap<String, MfaAttempts>>,
    /// İptal edilen access token kimlikleri ve kaydın tutulacağı son an.
    ///
    /// Servis doğrulaması durumsuzdur (token başka bir örnekte üretilmiş olabilir) ve
    /// token defterine bakamaz; iptal edilmiş bir servis tokenı bu liste ile reddedilir.
    revoked_access_tokens: StdMutex<HashMap<String, SystemTime>>,
    auth_store: AuthStore,
    ledger: TokenLedger,
    refresh_tokens: RefreshTokenStore,
    sfu_store: SfuStore,
    transparency_tree: RwLock<KeyTransparencyLog>,
    transparency_ledger: TransparencyLedger,
    mdm: MdmDirectory,
    fabric: FabricDidRegistry,
    fabric_chaincode: Option<FabricChaincodeConfig>,
    fabric_gateway_url: Option<Url>,
    fabric_client: Client,
    acme: AcmeService,
    rng: StdMutex<AunsormNativeRng>,
    audit_proof: Arc<RwLock<AuditProof>>,
    audit_events: RwLock<VecDeque<AuditEvent>>,
    calibration_fingerprint: String,
    clock_max_age: Duration,
    clock_snapshot: Arc<RwLock<SecureClockSnapshot>>,
    clock_verifier: Arc<SecureClockVerifier>,
    clock_refresh_service: Option<Arc<ClockRefreshService>>,
    clock_refresh_task: OnceLock<JoinHandle<()>>,
    clock_monitor_task: OnceLock<JoinHandle<()>>,
    webhook_client: Option<Arc<WebhookClient>>,
    cors: Option<CorsConfig>,
}

struct ClockRuntime {
    verifier: Arc<SecureClockVerifier>,
    audit_proof: Arc<RwLock<AuditProof>>,
    snapshot_store: Arc<RwLock<SecureClockSnapshot>>,
    refresh_service: Option<Arc<ClockRefreshService>>,
    calibration_fingerprint: String,
}

impl ServerState {
    /// Yapılandırmadan sunucu durumunu üretir.
    ///
    /// # Errors
    ///
    /// JTI defteri başlatılırken hata oluşursa `ServerError` döner.
    pub fn try_new(config: ServerConfig) -> Result<Self, ServerError> {
        let ServerConfig {
            listen,
            issuer,
            audience,
            token_ttl,
            strict,
            key_pair,
            ml_dsa_key,
            previous_ml_dsa_key,
            sign_with_ml_dsa,
            sign_media_with_ml_dsa,
            require_jwt_kid,
            ledger,
            fabric: fabric_chaincode,
            fabric_gateway_url,
            calibration_fingerprint,
            clock_snapshot,
            clock_max_age,
            clock_refresh,
            revocation_webhook,
            cors,
        } = config;
        // Ed25519 stays the transparency-log key. An optional ML-DSA-65 key is
        // published in the JWKS and accepted by the verifier; it signs new tokens
        // only with AUNSORM_JWT_SIGNING_ALG or AUNSORM_MEDIA_TOKEN_SIGNING_ALG set to
        // ML-DSA-65 (Aunsorm PQ plan, Evre 2).
        let public = key_pair.public_key();
        let public_jwk = public.to_jwk();
        let mut verification_keys = vec![VerificationKey::Ed25519(public.clone())];
        let mut jwks_keys = vec![public_jwk.clone()];
        let mut transparency_keys = vec![(
            key_pair.kid().to_owned(),
            public.verifying_key().as_bytes().to_vec(),
            public_jwk,
        )];
        if let Some(ml_dsa) = &ml_dsa_key {
            let ml_public = ml_dsa.public_key();
            transparency_keys.push((
                ml_dsa.kid().to_owned(),
                ml_public.to_bytes(),
                ml_dsa.to_jwk(),
            ));
            verification_keys.push(VerificationKey::MlDsa65(ml_public));
            jwks_keys.push(ml_dsa.to_jwk());
        }
        if let Some(previous) = previous_ml_dsa_key {
            let jwk = previous.to_jwk();
            transparency_keys.push((previous.kid().to_owned(), previous.to_bytes(), jwk.clone()));
            jwks_keys.push(jwk);
            verification_keys.push(VerificationKey::MlDsa65(previous));
        }
        let signer_for = |post_quantum: bool| match &ml_dsa_key {
            Some(ml_dsa) if post_quantum => JwtSigner::new_ml_dsa_65(ml_dsa.clone()),
            _ => JwtSigner::new(key_pair.clone()),
        };
        let signer = signer_for(sign_with_ml_dsa);
        let media_signer = signer_for(sign_media_with_ml_dsa);
        let store: Arc<dyn JtiStore> = match &ledger {
            LedgerBackend::Memory => Arc::new(InMemoryJtiStore::default()),
            LedgerBackend::Sqlite(path) => Arc::new(SqliteJtiStore::open(path)?),
        };
        // Every token this service issues carries `exp`; one without it would
        // never expire and its replay record could never be purged.
        let verifier = JwtVerifier::new(verification_keys)
            .with_store(store)
            .with_required_expiration();
        let verifier = if require_jwt_kid {
            verifier.with_required_key_id()
        } else {
            verifier
        };
        let jwks = Jwks { keys: jwks_keys };

        let role_directory = default_role_directory(strict)?;
        let mfa_directory = default_mfa_directory(strict)?;
        let refresh_backend = ledger.clone();

        let ClockRuntime {
            verifier: clock_verifier,
            audit_proof,
            snapshot_store: clock_snapshot_store,
            refresh_service: clock_refresh_service,
            calibration_fingerprint: calibration_fingerprint_owned,
        } = Self::build_clock_components(
            clock_snapshot,
            clock_max_age,
            calibration_fingerprint,
            clock_refresh,
        )?;

        let (ledger, transparency_tree, transparency_ledger) =
            Self::build_transparency_components(ledger, transparency_keys)?;
        let refresh_tokens = RefreshTokenStore::new(refresh_backend)?;

        let mdm = default_mdm_directory()?;
        let fabric = if strict {
            FabricDidRegistry::empty()
        } else {
            FabricDidRegistry::poc()?
        };
        let acme = AcmeService::new(
            &issuer,
            crate::acme_ca::directory_from_env().as_deref(),
            strict,
        )?;
        let oauth_clients = Arc::new(default_oauth_clients(strict));

        let webhook_client = revocation_webhook
            .map(|config| WebhookClient::new(Arc::new(config)))
            .transpose()?;

        Ok(Self {
            listen_port: listen.port(),
            issuer,
            audience,
            token_ttl,
            strict,
            signer,
            media_signer,
            verifier,
            require_jwt_kid,
            jwks,
            oauth_clients,
            role_directory,
            mfa_directory,
            mfa_attempts: StdMutex::new(HashMap::new()),
            revoked_access_tokens: StdMutex::new(HashMap::new()),
            auth_store: AuthStore::new(),
            ledger,
            refresh_tokens,
            sfu_store: SfuStore::new(),
            transparency_tree: RwLock::new(transparency_tree),
            transparency_ledger,
            mdm,
            fabric,
            fabric_chaincode,
            fabric_gateway_url,
            fabric_client: Client::new(),
            acme,
            rng: StdMutex::new(AunsormNativeRng::new()),
            audit_proof,
            audit_events: RwLock::new(VecDeque::new()),
            calibration_fingerprint: calibration_fingerprint_owned,
            clock_max_age,
            clock_snapshot: clock_snapshot_store,
            clock_verifier,
            clock_refresh_service,
            clock_refresh_task: OnceLock::new(),
            clock_monitor_task: OnceLock::new(),
            webhook_client: webhook_client.map(Arc::new),
            cors,
        })
    }

    fn build_clock_components(
        clock_snapshot: SecureClockSnapshot,
        clock_max_age: Duration,
        calibration_fingerprint: String,
        clock_refresh: Option<ClockRefreshConfig>,
    ) -> Result<ClockRuntime, ServerError> {
        let max_age_secs = clock_max_age.as_secs();
        if max_age_secs > 60 {
            tracing::warn!(
                "⚠️  Clock max_age set to {} seconds (production should use ≤30s with NTP refresh)",
                max_age_secs
            );
        }
        let clock_verifier = Arc::new(if let Some(refresh) = &clock_refresh {
            let authority = refresh.signing_authority().ok_or_else(|| {
                ServerError::Configuration("clock refresh requires a signing authority".into())
            })?;
            SecureClockVerifier::authenticated(
                vec![authority.authority()],
                clock_max_age,
                Arc::new((*authority).clone()),
            )?
        } else {
            let authority = ClockAuthority::new(
                clock_snapshot.authority_id.clone(),
                clock_snapshot.authority_fingerprint_hex.clone(),
            );
            SecureClockVerifier::configurable(vec![authority], clock_max_age)?
        });
        let validation = clock_verifier.verify(&clock_snapshot)?;
        let calibration_fingerprint_owned = calibration_fingerprint;
        let audit_proof = Arc::new(RwLock::new(AuditProof::new(
            calibration_fingerprint_owned.clone(),
            validation,
        )));
        let (clock_refresh_service, clock_snapshot_store) = match (clock_refresh, clock_snapshot) {
            (Some(refresh), snapshot) => {
                let service = Arc::new(ClockRefreshService::new(
                    snapshot,
                    Some(refresh.url().to_string()),
                    refresh.interval(),
                    Arc::clone(&clock_verifier),
                )?);
                let store = service.attestation();
                (Some(service), store)
            }
            (None, snapshot) => (None, Arc::new(RwLock::new(snapshot))),
        };
        Ok(ClockRuntime {
            verifier: clock_verifier,
            audit_proof,
            snapshot_store: clock_snapshot_store,
            refresh_service: clock_refresh_service,
            calibration_fingerprint: calibration_fingerprint_owned,
        })
    }

    /// Records every published JWT key (Ed25519 first, then the optional
    /// ML-DSA-65 key) in the key transparency log and the ledger, so the key
    /// that actually signs tokens is always auditable.
    fn build_transparency_components(
        ledger: LedgerBackend,
        keys: Vec<(String, Vec<u8>, Jwk)>,
    ) -> Result<(TokenLedger, KeyTransparencyLog, TransparencyLedger), ServerError> {
        let transparency_backend = ledger.clone();
        let token_ledger = TokenLedger::new(ledger)?;
        let mut transparency_tree = KeyTransparencyLog::new("aunsorm-server");
        let timestamp = unix_timestamp(SystemTime::now())?;
        let mut ledger_events = Vec::with_capacity(keys.len());
        for (key_id, public_key_bytes, public_jwk) in keys {
            let publish = CoreTransparencyEvent::publish(
                key_id,
                &public_key_bytes,
                timestamp,
                Some("initial-jwks".to_string()),
            );
            transparency_tree.append(publish)?;
            ledger_events.push(LedgerTransparencyEvent::key_published(public_jwk));
        }
        let transparency_ledger = TransparencyLedger::new(transparency_backend, ledger_events)?;
        Ok((token_ledger, transparency_tree, transparency_ledger))
    }

    pub fn issuer(&self) -> &str {
        &self.issuer
    }

    pub fn audience(&self) -> &str {
        &self.audience
    }

    pub const fn listen_port(&self) -> u16 {
        self.listen_port
    }

    pub const fn token_ttl(&self) -> Duration {
        self.token_ttl
    }

    pub const fn signer(&self) -> &JwtSigner {
        &self.signer
    }

    /// Signs the media tokens that only `/security/jwt-verify` checks.
    pub const fn media_signer(&self) -> &JwtSigner {
        &self.media_signer
    }

    pub const fn verifier(&self) -> &JwtVerifier {
        &self.verifier
    }

    pub(crate) fn stateless_verifier(&self) -> Result<JwtVerifier, aunsorm_jwt::JwtError> {
        let verifier = JwtVerifier::from_jwks(&self.jwks)?.with_required_expiration();
        Ok(if self.require_jwt_kid {
            verifier.with_required_key_id()
        } else {
            verifier
        })
    }

    pub const fn jwks(&self) -> &Jwks {
        &self.jwks
    }

    pub fn role_policy(&self, client_id: &str, role: &str) -> Option<&RolePolicy> {
        self.oauth_clients
            .get(client_id)
            .and_then(|client| client.policy(role))
    }

    pub fn allows_role(&self, subject: &str, role: &str) -> bool {
        self.role_directory.allows(subject, role)
    }

    pub fn is_mfa_enrolled(&self, subject: &str) -> bool {
        self.mfa_directory.is_enrolled(subject)
    }

    /// Öznenin MFA kodunu doğrular.
    ///
    /// Art arda başarısız denemeler özneyi geçici olarak kilitler ve kabul edilen
    /// bir kod aynı özne için ikinci kez kullanılamaz.
    ///
    /// # Errors
    ///
    /// TOTP hesaplanamazsa veya deneme durumu kilidi zehirlenmişse `ServerError` döner.
    pub fn verify_mfa_code(
        &self,
        subject: &str,
        code: &str,
        at: SystemTime,
    ) -> Result<MfaOutcome, ServerError> {
        if !self.mfa_directory.is_enrolled(subject) {
            return Ok(MfaOutcome::Rejected);
        }
        let mut attempts = self
            .mfa_attempts
            .lock()
            .map_err(|_| ServerError::Configuration("MFA attempt lock poisoned".to_string()))?;
        let entry = attempts.entry(subject.to_owned()).or_default();
        if entry.is_locked(at) {
            return Ok(MfaOutcome::Locked);
        }
        let matched = self.mfa_directory.matching_counter(subject, code, at)?;
        match matched {
            Some(counter) if entry.last_counter.is_none_or(|last| counter > last) => {
                entry.record_success(counter);
                Ok(MfaOutcome::Accepted)
            }
            _ => {
                entry.record_failure(at);
                Ok(MfaOutcome::Rejected)
            }
        }
    }

    pub async fn issue_refresh_token(
        &self,
        token: &str,
        record: RefreshTokenRecord,
    ) -> Result<(), ServerError> {
        self.refresh_tokens.insert(token, record).await
    }

    pub async fn consume_refresh_token(
        &self,
        token: &str,
        now: SystemTime,
    ) -> Result<Option<RefreshTokenRecord>, ServerError> {
        self.refresh_tokens.consume(token, now).await
    }

    pub async fn revoke_refresh_token(&self, token: &str) -> Result<bool, ServerError> {
        self.refresh_tokens.revoke(token).await
    }

    /// İptal edilen token kimliğini, tokenın süresi dolana kadar ret listesinde tutar.
    fn remember_revoked_access_token(&self, jti: &str, now: SystemTime) -> Result<(), ServerError> {
        let keep_until = now + self.token_ttl.max(REVOKED_TOKEN_MIN_RETENTION);
        let mut revoked = self
            .revoked_access_tokens
            .lock()
            .map_err(|_| ServerError::Configuration("revoked token lock poisoned".to_string()))?;
        revoked.insert(jti.to_owned(), keep_until);
        if revoked.len() % REVOKED_TOKEN_PURGE_INTERVAL == 0 {
            revoked.retain(|_, until| *until > now);
        }
        drop(revoked);
        Ok(())
    }

    /// Token kimliği bu örnekte iptal edilmişse `true` döner.
    ///
    /// Kilit zehirlenmişse token iptal edilmiş sayılır (fail-closed).
    #[must_use]
    pub fn is_access_token_revoked(&self, jti: &str, now: SystemTime) -> bool {
        self.revoked_access_tokens.lock().map_or(true, |revoked| {
            revoked.get(jti).is_some_and(|until| *until > now)
        })
    }

    pub async fn revoke_access_token(
        &self,
        jti: &str,
        client_context: Option<ClientContext>,
    ) -> Result<bool, ServerError> {
        let revoked = self.ledger.revoke(jti).await?;
        self.remember_revoked_access_token(jti, SystemTime::now())?;

        // Trigger webhook if configured
        if revoked {
            if let Some(webhook) = &self.webhook_client {
                // Fire and forget - don't block revocation on webhook delivery
                let webhook_clone = Arc::clone(webhook);
                let issuer = self.issuer.clone();
                let jti_owned = jti.to_string();
                let client_context = client_context.map(|context| {
                    let id = context.id.clone();
                    (id, context)
                });

                tokio::spawn(async move {
                    let (client_id, client_context) = match client_context {
                        Some((id, context)) => (Some(id), Some(context)),
                        None => (None, None),
                    };
                    if let Err(err) = webhook_clone
                        .send_revocation_event(
                            &issuer,
                            &jti_owned,
                            "access_token",
                            client_id.as_deref(),
                            client_context,
                        )
                        .await
                    {
                        eprintln!("Webhook delivery failed: {err}");
                    }
                });
            }
        }

        Ok(revoked)
    }

    pub async fn revoke_refresh_token_with_webhook(
        &self,
        token: &str,
    ) -> Result<bool, ServerError> {
        let record = self.refresh_tokens.revoke_with_record(token).await?;

        // Trigger webhook if configured
        if let Some(record) = &record {
            if let Some(webhook) = &self.webhook_client {
                // Fire and forget - don't block revocation on webhook delivery
                let webhook_clone = Arc::clone(webhook);
                let issuer = self.issuer.clone();
                let token_hash = {
                    use sha2::{Digest, Sha256};
                    let mut hasher = Sha256::new();
                    hasher.update(token.as_bytes());
                    hex::encode(hasher.finalize())
                };
                let client_id = record.client_id.clone();
                let client_id_borrow = client_id.clone();
                let subject = record.subject.clone();
                let role = record.role.clone();
                let scope = record.scope.clone();
                let mfa_verified = record.mfa_verified;

                tokio::spawn(async move {
                    if let Err(err) = webhook_clone
                        .send_revocation_event(
                            &issuer,
                            &token_hash,
                            "refresh_token",
                            Some(client_id_borrow.as_str()),
                            Some(ClientContext {
                                id: client_id,
                                subject,
                                role: Some(role),
                                scope,
                                mfa_verified: Some(mfa_verified),
                            }),
                        )
                        .await
                    {
                        eprintln!("Webhook delivery failed: {err}");
                    }
                });
            }
        }

        Ok(record.is_some())
    }

    pub async fn audit_proof_document(&self) -> AuditProofDocument {
        self.audit_proof.read().await.document()
    }

    /// Verilen audit kanıtını beklenen değerlerle karşılaştırır.
    ///
    /// # Errors
    /// Sağlanan kanıtın herhangi bir bileşeni uyuşmadığında
    /// [`AuditProofValidationError`] döndürür.
    pub async fn verify_audit_proof(
        &self,
        candidate: &AuditProofDocument,
    ) -> Result<(), AuditProofValidationError> {
        self.audit_proof.read().await.verify_document(candidate)
    }

    fn attestation_age_ms(unix_ms: u64) -> u128 {
        let now_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |duration| duration.as_millis());
        now_ms.saturating_sub(u128::from(unix_ms))
    }

    pub async fn current_clock_snapshot(&self) -> SecureClockSnapshot {
        if let Some(service) = &self.clock_refresh_service {
            service.get_current().await
        } else {
            self.clock_snapshot.read().await.clone()
        }
    }

    pub const fn clock_refresh_enabled(&self) -> bool {
        self.clock_refresh_service.is_some()
    }

    pub const fn clock_max_age(&self) -> Duration {
        self.clock_max_age
    }

    #[must_use]
    pub(crate) fn cors(&self) -> Option<&CorsConfig> {
        self.cors.as_ref()
    }

    pub async fn clock_health_status(&self) -> ClockHealthStatus {
        let snapshot = self.current_clock_snapshot().await;
        let refresh_enabled = self.clock_refresh_enabled();
        match self.clock_verifier.verify(&snapshot) {
            Ok(validation) => {
                let age_ms = Self::attestation_age_ms(validation.unix_time_ms);
                ClockHealthStatus {
                    status: "ok",
                    age_ms,
                    max_ms: self.clock_max_age.as_millis(),
                    authority: validation.authority_id,
                    attested_unix_ms: validation.unix_time_ms,
                    refresh_enabled,
                    message: None,
                }
            }
            Err(err) => {
                let age_ms = Self::attestation_age_ms(snapshot.unix_time_ms);
                ClockHealthStatus {
                    status: "error",
                    age_ms,
                    max_ms: self.clock_max_age.as_millis(),
                    authority: snapshot.authority_id.clone(),
                    attested_unix_ms: snapshot.unix_time_ms,
                    refresh_enabled,
                    message: Some(err.to_string()),
                }
            }
        }
    }

    pub fn start_clock_refresh(self: &Arc<Self>) {
        if let Some(service) = &self.clock_refresh_service {
            if self.clock_refresh_task.get().is_none() {
                let refresh_handle = Arc::clone(service).start();
                let _ = self.clock_refresh_task.set(refresh_handle);

                let mut receiver = service.subscribe();
                let verifier = Arc::clone(&self.clock_verifier);
                let audit_proof = Arc::clone(&self.audit_proof);
                let calibration_fingerprint = self.calibration_fingerprint.clone();
                let snapshot_store: Arc<RwLock<SecureClockSnapshot>> =
                    Arc::clone(&self.clock_snapshot);
                let monitor = tokio::spawn(async move {
                    while receiver.changed().await.is_ok() {
                        let snapshot = receiver.borrow().clone();
                        match verifier.verify(&snapshot) {
                            Ok(validation) => {
                                {
                                    let mut guard = audit_proof.write().await;
                                    *guard = AuditProof::new(
                                        calibration_fingerprint.clone(),
                                        validation.clone(),
                                    );
                                }
                                *snapshot_store.write().await = snapshot.clone();
                                tracing::info!(
                                    unix_ms = validation.unix_time_ms,
                                    authority = %validation.authority_id,
                                    "Clock attestation validated"
                                );
                            }
                            Err(err) => {
                                tracing::error!("Clock attestation validation failed: {}", err);
                            }
                        }
                    }
                });
                let _ = self.clock_monitor_task.set(monitor);
            }
        }
    }

    pub fn oauth_client(&self, client_id: &str) -> Option<&OAuthClient> {
        self.oauth_clients.get(client_id)
    }

    pub const fn acme(&self) -> &AcmeService {
        &self.acme
    }

    pub const fn strict(&self) -> bool {
        self.strict
    }

    pub const fn mdm_directory(&self) -> &MdmDirectory {
        &self.mdm
    }

    pub const fn fabric_registry(&self) -> &FabricDidRegistry {
        &self.fabric
    }

    pub const fn fabric_chaincode(&self) -> Option<&FabricChaincodeConfig> {
        self.fabric_chaincode.as_ref()
    }

    pub const fn fabric_gateway_url(&self) -> Option<&Url> {
        self.fabric_gateway_url.as_ref()
    }

    pub const fn fabric_client(&self) -> &Client {
        &self.fabric_client
    }

    /// Returns the number of devices registered in the in-memory MDM directory.
    ///
    /// # Errors
    ///
    /// Propagates [`ServerError::Configuration`] when the underlying directory
    /// locks are poisoned.
    pub fn registered_device_count(&self) -> Result<usize, ServerError> {
        self.mdm.device_count().map_err(|err| map_mdm_error(&err))
    }

    #[cfg(feature = "http3-experimental")]
    /// HTTP/3 denetim ve telemetri datagramlarını üretir.
    ///
    /// # Errors
    ///
    /// İç metrik sorguları başarısız olursa veya değerler temsil sınırlarını
    /// aşarsa `ServerError` döner.
    pub async fn http3_datagram_batch(
        &self,
        base_sequence: u32,
        timestamp_ms: u64,
    ) -> Result<Vec<QuicDatagramV1>, ServerError> {
        const MAX_EXACT_IN_F64: u64 = 1_u64 << f64::MANTISSA_DIGITS;

        let now = SystemTime::now();
        let pending = self.auth_request_count().await;
        let active = self.active_token_count(now).await?;
        let sfu = self.sfu_context_count(now).await;
        let devices = self.registered_device_count()?;

        let to_u64 = |value: usize, field: &str| -> Result<u64, ServerError> {
            u64::try_from(value)
                .map_err(|_| ServerError::Configuration(format!("{field} 64-bit sınırını aştı")))
        };

        let pending_u64 = to_u64(pending, "bekleyen yetkilendirme sayısı")?;
        let active_u64 = to_u64(active, "aktif token sayısı")?;
        let sfu_u64 = to_u64(sfu, "SFU bağlam sayısı")?;
        let devices_u64 = to_u64(devices, "MDM cihaz sayısı")?;

        let coerce_to_f64 = |value: u64, field: &str| -> Result<f64, ServerError> {
            if value > MAX_EXACT_IN_F64 {
                return Err(ServerError::Configuration(format!(
                    "{field} f64 hassasiyet sınırını aştı"
                )));
            }
            #[allow(clippy::cast_precision_loss)]
            // Yukarıda doğrulanan değerler f64 mantissa sınırları içinde kalır.
            let coerced = value as f64;
            Ok(coerced)
        };

        let map_err = |err: crate::quic::datagram::DatagramError| {
            ServerError::Configuration(format!("HTTP/3 datagram üretilemedi: {err}"))
        };

        let mut otel = OtelPayload::new();
        otel.add_counter("pending_auth_requests", pending_u64);
        otel.add_counter("active_tokens", active_u64);
        let sfu_gauge = coerce_to_f64(sfu_u64, "SFU bağlam sayısı")?;
        otel.add_gauge("sfu_contexts", sfu_gauge).map_err(map_err)?;
        let devices_gauge = coerce_to_f64(devices_u64, "MDM cihaz sayısı")?;
        otel.add_gauge("mdm_registered_devices", devices_gauge)
            .map_err(map_err)?;

        let mut sequence = base_sequence;
        let telemetry = QuicDatagramV1::new(sequence, timestamp_ms, DatagramPayload::Otel(otel))
            .map_err(map_err)?;

        sequence = sequence.wrapping_add(1);
        let audit = QuicDatagramV1::new(
            sequence,
            timestamp_ms,
            DatagramPayload::Audit(AuditEvent {
                event_id: format!("{timestamp_ms:016x}:{sequence:08x}"),
                principal_id: "system@aunsorm".to_owned(),
                outcome: AuditOutcome::Success,
                resource: format!("telemetry://{}", self.issuer()),
            }),
        )
        .map_err(map_err)?;

        sequence = sequence.wrapping_add(1);
        let mut session_id = [0_u8; 16];
        session_id[..4].copy_from_slice(&sequence.to_be_bytes());
        let drift = if pending_u64 >= active_u64 {
            i64::try_from(pending_u64 - active_u64).unwrap_or(i64::MAX)
        } else {
            -i64::try_from(active_u64 - pending_u64).unwrap_or(i64::MAX)
        };
        let ratchet = QuicDatagramV1::new(
            sequence,
            timestamp_ms,
            DatagramPayload::Ratchet(RatchetProbe {
                session_id,
                step: u64::from(sequence),
                drift,
                status: if pending_u64 > 0 {
                    RatchetStatus::Advancing
                } else {
                    RatchetStatus::Stalled
                },
            }),
        )
        .map_err(map_err)?;

        Ok(vec![telemetry, audit, ratchet])
    }

    pub async fn register_auth_request(
        &self,
        subject: String,
        client_id: String,
        redirect_uri: String,
        state: Option<String>,
        scope: Option<String>,
        role: String,
        mfa_required: bool,
        session_ttl: Duration,
        refresh_ttl: Duration,
        code_challenge: String,
    ) -> Option<String> {
        let now = SystemTime::now();
        let request = AuthRequest {
            subject,
            client_id,
            redirect_uri,
            state,
            scope,
            role,
            mfa_required,
            session_ttl,
            refresh_ttl,
            code_challenge,
            created_at: now,
            expires_at: now + AUTH_TTL,
        };
        self.auth_store.insert(request).await
    }

    pub async fn consume_auth_request(&self, id: &str) -> Option<AuthRequest> {
        self.auth_store.take(id).await
    }

    pub async fn auth_request_count(&self) -> usize {
        self.auth_store.len(SystemTime::now()).await
    }

    /// Aktif belirteç defterine bir kayıt ekler ve şeffaflık günlüğüne yazar.
    ///
    /// # Errors
    ///
    /// `SQLite` işlemi, bellek kilidi veya günlük kaydı başarısız olursa `ServerError` döner.
    pub async fn record_token(
        &self,
        jti: &str,
        expires_at: SystemTime,
        subject: Option<&str>,
        audience: Option<&str>,
    ) -> Result<(), ServerError> {
        self.ledger.insert(jti, expires_at).await?;
        self.transparency_ledger
            .record_token(jti, subject, audience, expires_at)
            .await?;
        Ok(())
    }

    /// Belirtilen `jti` değerinin aktif olup olmadığını döndürür.
    ///
    /// # Errors
    ///
    /// Depo sorgusu sırasında hata oluşursa `ServerError` döner.
    pub async fn is_token_active(&self, jti: &str, now: SystemTime) -> Result<bool, ServerError> {
        self.ledger.is_active(jti, now).await
    }

    /// Süresi geçmiş token kayıtlarını temizler.
    ///
    /// # Errors
    ///
    /// Depo temizliği sırasında hata oluşursa `ServerError` döner.
    pub async fn purge_tokens(&self, now: SystemTime) -> Result<usize, ServerError> {
        self.ledger.purge(now).await
    }

    /// Aktif token sayısını döndürür.
    ///
    /// # Errors
    ///
    /// Depo sorgusu başarısız olursa `ServerError` döner.
    pub async fn active_token_count(&self, now: SystemTime) -> Result<usize, ServerError> {
        self.ledger.count_active(now).await
    }

    fn next_entropy_block(&self) -> [u8; 32] {
        let mut buf = [0_u8; 32];
        let mut rng = self
            .rng
            .lock()
            .expect("Aunsorm native RNG mutex poisoned while deriving entropy");
        rng.fill_bytes(&mut buf);
        buf
    }

    /// Constant-time rejection sampling ile timing attack koruması
    ///
    /// # Güvenlik
    /// - Her 8-byte chunk işlenir (early return yok)
    /// - Conditional logic yerine bitwise operations
    /// - Execution time entropy'ye bağlı değil (timing leak yok)
    fn map_entropy_to_range(entropy: &[u8; 32], min: u64, max: u64) -> Option<u64> {
        if min == max {
            return Some(min);
        }
        let span = max.checked_sub(min)?;
        let range = u128::from(span) + 1;
        let total_space = u128::from(u64::MAX) + 1;
        let threshold = total_space - total_space % range;

        // Constant-time rejection sampling:
        // Tüm chunk'lar işlenir ve veri bağımlı dallanma kullanılmaz
        let mut selected = 0_u64;
        let mut found_mask = 0_u64; // 0 -> bulunmadı, 1 -> bulundu

        for chunk in entropy.as_chunks::<8>().0 {
            let mut buf = [0_u8; 8];
            buf.copy_from_slice(chunk);
            let candidate = u128::from(u64::from_be_bytes(buf));

            // Her zaman hesapla: hem mod işlemi hem de eşik kontrolü
            let offset = u64::try_from(candidate % range)
                .expect("entropy map offset should always fit within u64 range");
            let result = min
                .checked_add(offset)
                .expect("result overflow when sampling randomness");
            let is_valid = u64::from(candidate < threshold);

            // Sadece ilk geçerli değeri seç: (1 ^ found_mask) bitwise olarak "bulunmadı"yı temsil eder
            let take_mask = is_valid & (1_u64 ^ found_mask);
            let full_mask = u64::MAX.wrapping_mul(take_mask);

            // Branchless seçim: maske 0xFFFF.. ise result, aksi halde mevcut değer korunur
            selected = (selected & !full_mask) | (result & full_mask);
            found_mask |= take_mask;
        }

        if found_mask == 1 {
            Some(selected)
        } else {
            None
        }
    }

    /// Üretilen rastgele değeri ve kaynak entropisini döndürür.
    ///
    /// # Panics
    ///
    /// `min` değeri `max` değerinden büyükse paniğe neden olur.
    pub fn random_value_with_proof(&self, min: u64, max: u64) -> (u64, [u8; 32]) {
        assert!(min <= max, "min must not exceed max");
        loop {
            let entropy = self.next_entropy_block();
            if let Some(value) = Self::map_entropy_to_range(&entropy, min, max) {
                return (value, entropy);
            }
        }
    }

    pub fn random_inclusive(&self, min: u64, max: u64) -> u64 {
        self.random_value_with_proof(min, max).0
    }

    /// Şeffaflık günlüğünün (token kayıtları) anlık görüntüsünü döndürür.
    ///
    /// # Errors
    ///
    /// Günlük sorgusu sırasında hata oluşursa `ServerError` döner.
    pub async fn transparency_ledger_snapshot(
        &self,
    ) -> Result<LedgerTransparencySnapshot, ServerError> {
        self.transparency_ledger.snapshot().await
    }

    /// SFU entegrasyonu için yeni bir bağlam oluşturur.
    ///
    /// # Errors
    ///
    /// Ratchet üretimi veya depo erişimi başarısız olursa `ServerError` döner.
    pub async fn create_sfu_context(
        &self,
        room_id: String,
        participant: String,
        enable_e2ee: bool,
    ) -> Result<SfuContextProvision, ServerError> {
        self.sfu_store
            .create(room_id, participant, self.strict, enable_e2ee)
            .await
    }

    /// Mevcut SFU bağlamı için bir sonraki anahtar adımını hesaplar.
    ///
    /// # Errors
    ///
    /// Depo erişimi veya ratchet üretimi başarısız olursa `ServerError` döner.
    pub async fn next_sfu_step(&self, context_id: &str) -> Result<SfuStepOutcome, ServerError> {
        self.sfu_store
            .next_step(context_id, SystemTime::now())
            .await
    }

    pub async fn sfu_context_count(&self, now: SystemTime) -> usize {
        self.sfu_store.count(now).await
    }

    /// Şeffaflık ağacının anlık görüntüsünü döndürür.
    pub async fn transparency_tree_snapshot(&self) -> TransparencyTreeSnapshot {
        let guard = self.transparency_tree.read().await;
        TransparencyTreeSnapshot {
            domain: guard.domain().to_owned(),
            head: guard.tree_head(),
            records: guard.records().to_vec(),
        }
    }

    pub async fn record_audit_event(
        &self,
        prefix: &str,
        principal: impl Into<String>,
        outcome: AuditOutcome,
        resource: impl Into<String>,
    ) {
        let event = AuditEvent {
            event_id: format!("{prefix}::{}", generate_id()),
            principal_id: principal.into(),
            outcome,
            resource: resource.into(),
        };
        self.push_audit_event(event).await;
    }

    pub async fn record_calibration_failure(
        &self,
        calibration_id: &str,
        expected_hex: &str,
        actual_hex: &str,
    ) {
        let timestamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis();
        let event = AuditEvent {
            event_id: format!("calibration::{timestamp:016x}:{calibration_id}"),
            principal_id: "system@aunsorm".to_owned(),
            outcome: AuditOutcome::Failure,
            resource: format!(
                "calibration://{calibration_id}?expected={expected_hex}&actual={actual_hex}"
            ),
        };
        self.push_audit_event(event).await;
    }

    /// Bellek içi denetim kaydı sınırlıdır; en eski olay düşürülür.
    async fn push_audit_event(&self, event: AuditEvent) {
        let mut events = self.audit_events.write().await;
        if events.len() >= MAX_AUDIT_EVENTS {
            events.pop_front();
        }
        events.push_back(event);
    }

    pub async fn audit_events(&self) -> Vec<AuditEvent> {
        self.audit_events.read().await.iter().cloned().collect()
    }
}

#[allow(dead_code)]
pub const fn auth_ttl() -> Duration {
    AUTH_TTL
}

#[derive(Debug, Clone)]
pub struct TransparencyTreeSnapshot {
    pub domain: String,
    pub head: [u8; 32],
    pub records: Vec<TransparencyRecord>,
}

impl TransparencyTreeSnapshot {
    #[must_use]
    pub fn latest_sequence(&self) -> u64 {
        self.records.last().map_or(0, |record| record.sequence)
    }

    /// Transkript karmasını döndürür.
    pub fn transcript_hash(&self) -> Result<Option<[u8; 32]>, TransparencyError> {
        if self.records.is_empty() {
            return Ok(None);
        }
        KeyTransparencyLog::transcript_hash(&self.domain, &self.records).map(Some)
    }
}

#[cfg(test)]
mod tests {
    #[tokio::test]
    async fn sqlite_active_token_count_survives_reopen_and_filters_expiry() {
        use super::{LedgerBackend, TokenLedger};
        use std::time::{Duration, UNIX_EPOCH};

        let directory = tempfile::tempdir().expect("temporary token ledger directory");
        let backend = LedgerBackend::Sqlite(directory.path().join("tokens.sqlite"));
        let now = UNIX_EPOCH + Duration::from_secs(100);
        let ledger = TokenLedger::new(backend.clone()).expect("open token ledger");
        assert_eq!(ledger.count_active(now).await.expect("empty ledger"), 0);
        ledger
            .insert("at-cutoff", now)
            .await
            .expect("insert expired token");
        ledger
            .insert("after-cutoff", now + Duration::from_secs(1))
            .await
            .expect("insert active token");
        drop(ledger);

        let ledger = TokenLedger::new(backend).expect("reopen token ledger");
        assert_eq!(
            ledger.count_active(now).await.expect("count active token"),
            1
        );
        assert_eq!(
            ledger
                .count_active(now + Duration::from_secs(1))
                .await
                .expect("count at next cutoff"),
            0
        );
    }

    #[tokio::test]
    async fn expired_refresh_tokens_are_purged_from_both_backends() {
        use super::{
            LedgerBackend, RefreshTokenRecord, RefreshTokenStore, RefreshTokenStoreInner,
            REFRESH_TOKEN_PURGE_INTERVAL,
        };
        use std::time::{Duration, SystemTime};

        async fn stored(store: &RefreshTokenStore) -> usize {
            match &store.inner {
                RefreshTokenStoreInner::Memory { entries } => entries.lock().await.len(),
                RefreshTokenStoreInner::Sqlite { conn } => {
                    let count: i64 = conn
                        .lock()
                        .expect("sqlite lock")
                        .query_row("SELECT COUNT(*) FROM refresh_tokens", [], |row| row.get(0))
                        .expect("count refresh tokens");
                    usize::try_from(count).expect("count")
                }
            }
        }

        let now = SystemTime::now();
        let record = |expires_at: SystemTime| RefreshTokenRecord {
            client_id: "demo-client".to_owned(),
            subject: Some("alice".to_owned()),
            role: "user".to_owned(),
            scope: None,
            issued_at: now - Duration::from_secs(7_200),
            expires_at,
            session_ttl: Duration::from_secs(300),
            mfa_verified: false,
        };
        let expired = now - Duration::from_secs(60);
        let live = now + Duration::from_secs(3_600);

        let memory = RefreshTokenStore::new(LedgerBackend::Memory).expect("memory store");
        memory.insert("live", record(live)).await.expect("insert");
        for index in 1..REFRESH_TOKEN_PURGE_INTERVAL - 1 {
            memory
                .insert(&format!("expired-{index}"), record(expired))
                .await
                .expect("insert");
        }
        assert_eq!(stored(&memory).await, REFRESH_TOKEN_PURGE_INTERVAL - 1);
        memory.insert("newest", record(live)).await.expect("insert");
        assert_eq!(stored(&memory).await, 2);
        assert!(memory
            .consume("live", now)
            .await
            .expect("consume")
            .is_some());

        let directory = tempfile::tempdir().expect("temporary refresh token directory");
        let backend = LedgerBackend::Sqlite(directory.path().join("refresh.sqlite"));
        let sqlite = RefreshTokenStore::new(backend).expect("sqlite store");
        sqlite.insert("live", record(live)).await.expect("insert");
        for index in 0..8 {
            sqlite
                .insert(&format!("expired-{index}"), record(expired))
                .await
                .expect("insert");
        }
        // Her ekleme, kendisinden önceki süresi dolmuş kayıtları siler.
        assert_eq!(stored(&sqlite).await, 2);
        sqlite.insert("newest", record(live)).await.expect("insert");
        assert_eq!(stored(&sqlite).await, 2);
        assert!(sqlite
            .consume("live", now)
            .await
            .expect("consume")
            .is_some());
    }

    #[tokio::test]
    async fn sqlite_refresh_token_revocation_returns_and_removes_the_record() {
        use super::{LedgerBackend, RefreshTokenRecord, RefreshTokenStore};
        use std::time::{Duration, UNIX_EPOCH};

        let directory = tempfile::tempdir().expect("temporary refresh token directory");
        let backend = LedgerBackend::Sqlite(directory.path().join("refresh.sqlite"));
        let store = RefreshTokenStore::new(backend).expect("open refresh token store");
        let issued_at = UNIX_EPOCH + Duration::from_secs(1_000);
        store
            .insert(
                "refresh-token",
                RefreshTokenRecord {
                    client_id: "demo-client".to_owned(),
                    subject: Some("alice".to_owned()),
                    role: "user".to_owned(),
                    scope: Some("read".to_owned()),
                    issued_at,
                    expires_at: issued_at + Duration::from_secs(600),
                    session_ttl: Duration::from_secs(300),
                    mfa_verified: true,
                },
            )
            .await
            .expect("insert refresh token");

        let revoked = store
            .revoke_with_record("refresh-token")
            .await
            .expect("revocation query")
            .expect("stored record");
        assert_eq!(revoked.client_id, "demo-client");
        assert_eq!(revoked.subject.as_deref(), Some("alice"));
        assert_eq!(revoked.role, "user");
        assert_eq!(revoked.scope.as_deref(), Some("read"));
        assert_eq!(revoked.issued_at, issued_at);
        assert_eq!(revoked.expires_at, issued_at + Duration::from_secs(600));
        assert_eq!(revoked.session_ttl, Duration::from_secs(300));
        assert!(revoked.mfa_verified);
        assert!(store
            .revoke_with_record("refresh-token")
            .await
            .expect("second revocation query")
            .is_none());
    }

    #[test]
    fn mfa_attempts_lock_after_repeated_failures_and_back_off() {
        use super::{MfaAttempts, MFA_LOCKOUT_BASE_SECS, MFA_LOCKOUT_MAX_SECS, MFA_MAX_FAILURES};
        use std::time::{Duration, UNIX_EPOCH};

        let start = UNIX_EPOCH + Duration::from_secs(1_000_000);
        let mut attempts = MfaAttempts::default();
        for _ in 1..MFA_MAX_FAILURES {
            attempts.record_failure(start);
            assert!(!attempts.is_locked(start));
        }
        attempts.record_failure(start);
        assert!(attempts.is_locked(start));
        let first = Duration::from_secs(MFA_LOCKOUT_BASE_SECS);
        assert!(attempts.is_locked(start + first - Duration::from_secs(1)));
        assert!(!attempts.is_locked(start + first));

        // Each further lockout doubles until the cap.
        let mut at = start + first;
        let mut expected = MFA_LOCKOUT_BASE_SECS;
        for _ in 0..12 {
            expected = (expected * 2).min(MFA_LOCKOUT_MAX_SECS);
            for _ in 0..MFA_MAX_FAILURES {
                attempts.record_failure(at);
            }
            assert!(attempts.is_locked(at + Duration::from_secs(expected - 1)));
            assert!(!attempts.is_locked(at + Duration::from_secs(expected)));
            at += Duration::from_secs(expected);
        }
        assert_eq!(expected, MFA_LOCKOUT_MAX_SECS);

        attempts.record_success(42);
        assert!(!attempts.is_locked(at));
        assert_eq!(attempts.last_counter, Some(42));
        for _ in 0..MFA_MAX_FAILURES {
            attempts.record_failure(at);
        }
        assert!(!attempts.is_locked(at + first));
    }

    use super::{default_oauth_clients, AuditProof, AuditProofValidationError, ServerState};
    use aunsorm_core::clock::ClockValidation;

    #[test]
    fn strict_mode_does_not_register_demo_clients() {
        let strict_clients = default_oauth_clients(true);
        assert!(!strict_clients.contains_key("demo-client"));
        assert!(!strict_clients.contains_key("webapp-123"));
        let dev_clients = default_oauth_clients(false);
        assert!(dev_clients.contains_key("demo-client"));
        assert!(dev_clients.contains_key("webapp-123"));
    }

    fn sample_validation() -> ClockValidation {
        ClockValidation {
            authority_id: "ntp.test.aunsorm".to_owned(),
            authority_fingerprint_hex:
                "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_owned(),
            unix_time_ms: 1_720_000_000_000,
            skew_ms: 4,
            round_trip_ms: 8,
            dispersion_ms: 12,
            signature_b64: "dGVzdC1jbG9jay1zaWc".to_owned(),
        }
    }

    #[test]
    fn map_entropy_to_range_selects_first_valid_candidate() {
        let entropy = [0_u8; 32];
        let result = ServerState::map_entropy_to_range(&entropy, 10, 15);
        assert_eq!(result, Some(10));
    }

    #[test]
    fn map_entropy_to_range_returns_none_when_all_candidates_invalid() {
        let entropy = [0xFF_u8; 32];
        let result = ServerState::map_entropy_to_range(&entropy, 10, 15);
        assert_eq!(result, None);
    }

    #[test]
    fn map_entropy_to_range_preserves_first_valid_value() {
        let mut entropy = [0xFF_u8; 32];
        // İlk chunk geçersiz (0xFF..). İkinci chunk 0 → 10 değeri.
        entropy[8..16].copy_from_slice(&0_u64.to_be_bytes());
        // Sonraki chunk'lar farklı geçerli değerler üretse bile ilk değer korunmalı.
        entropy[16..24].copy_from_slice(&1_u64.to_be_bytes());
        entropy[24..32].copy_from_slice(&2_u64.to_be_bytes());

        let result = ServerState::map_entropy_to_range(&entropy, 10, 15);
        assert_eq!(result, Some(10));
    }

    #[test]
    fn map_entropy_to_range_handles_full_u64_span() {
        let mut entropy = [0_u8; 32];
        entropy[..8].copy_from_slice(&u64::MAX.to_be_bytes());

        let result = ServerState::map_entropy_to_range(&entropy, 0, u64::MAX);
        assert_eq!(result, Some(u64::MAX));

        let min = u64::MAX - 5;
        let max = u64::MAX;
        let range = u128::from(max - min) + 1;
        let total_space = u128::from(u64::MAX) + 1;
        let threshold = total_space - total_space % range;
        let valid_candidate = u64::try_from(threshold - 1).expect("threshold fits in u64");
        entropy[8..16].copy_from_slice(&valid_candidate.to_be_bytes());

        let expected_offset =
            u64::try_from(valid_candidate as u128 % range).expect("offset fits in u64");
        let result = ServerState::map_entropy_to_range(&entropy, min, max);
        assert_eq!(result, Some(min + expected_offset));
    }

    #[test]
    fn audit_proof_valid_document_passes() {
        let validation = sample_validation();
        let proof = AuditProof::new(
            "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
            validation,
        );
        let document = proof.document();
        assert!(proof.verify_document(&document).is_ok());
    }

    #[test]
    fn audit_proof_mismatch_detected() {
        let validation = sample_validation();
        let proof = AuditProof::new(
            "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
            validation,
        );
        let mut document = proof.document();
        document.audit_digest_hex = "deadbeef".to_owned();
        let err = proof.verify_document(&document).unwrap_err();
        assert_eq!(err, AuditProofValidationError::Digest);
    }
}
