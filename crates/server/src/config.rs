use std::env;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;

use axum::http::{HeaderName, HeaderValue, Method};
use base64::{
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
    Engine as _,
};
use zeroize::Zeroizing;

use aunsorm_core::clock::SecureClockSnapshot;
use aunsorm_jwt::{Ed25519KeyPair, MlDsa65KeyPair, MlDsa65PublicKey};
use url::Url;

use crate::clock_refresh::ClockSigningAuthority;
use crate::error::ServerError;

/// JTI defterinin arka ucunu temsil eder.
#[derive(Debug, Clone)]
pub enum LedgerBackend {
    /// Bellek içi; yalnızca geliştirme içindir.
    Memory,
    /// `SQLite` tabanlı kalıcı depolama.
    Sqlite(PathBuf),
}

impl LedgerBackend {
    fn from_env(strict: bool) -> Result<Self, ServerError> {
        // Compose dosyaları `AUNSORM_LEDGER_PATH` kullanıyor; okunmadığı için üretim defteri
        // sessizce bellekte kalıyordu. İkisi de kabul edilir, `AUNSORM_JTI_DB` önceliklidir.
        let raw = match env::var("AUNSORM_JTI_DB") {
            Err(env::VarError::NotPresent) => env::var("AUNSORM_LEDGER_PATH"),
            other => other,
        };
        match raw {
            Ok(path) if path.trim().is_empty() && !strict => Ok(Self::Memory),
            Ok(path) if path.trim().is_empty() => Err(ServerError::Configuration(
                "AUNSORM_STRICT=1 iken AUNSORM_JTI_DB boş olamaz".to_string(),
            )),
            Ok(path) => Ok(Self::Sqlite(PathBuf::from(path.trim()))),
            Err(env::VarError::NotPresent) if strict => Err(ServerError::Configuration(
                "AUNSORM_STRICT=1 iken AUNSORM_JTI_DB zorunludur".to_string(),
            )),
            Err(env::VarError::NotPresent) => Ok(Self::Memory),
            Err(env::VarError::NotUnicode(_)) => Err(ServerError::Configuration(
                "AUNSORM_JTI_DB geçerli bir yol değil".to_string(),
            )),
        }
    }
}

/// Hyperledger Fabric chaincode invocation configuration.
#[derive(Debug, Clone)]
#[allow(dead_code)] // Future blockchain integration
pub struct FabricChaincodeConfig {
    pub(crate) channel: String,
    pub(crate) chaincode: String,
}

impl FabricChaincodeConfig {
    pub fn new(channel: impl Into<String>, chaincode: impl Into<String>) -> Self {
        Self {
            channel: channel.into(),
            chaincode: chaincode.into(),
        }
    }

    #[must_use]
    #[allow(dead_code)] // Future blockchain integration
    pub(crate) fn channel(&self) -> &str {
        &self.channel
    }

    #[must_use]
    #[allow(dead_code)] // Future blockchain integration
    pub(crate) fn chaincode(&self) -> &str {
        &self.chaincode
    }
}

fn invalid_listen_address(err: impl std::fmt::Display) -> ServerError {
    ServerError::Configuration(format!("Dinleme adresi geçersiz: {err}"))
}

fn derive_listen_addr(
    listen_raw: Option<String>,
    host_raw: Option<String>,
) -> Result<SocketAddr, ServerError> {
    if let Some(raw) = listen_raw {
        return raw.parse().map_err(invalid_listen_address);
    }

    if let Some(host_value) = host_raw {
        let normalized = normalize_host_value(host_value)?;
        return normalized.parse().map_err(invalid_listen_address);
    }

    Ok(SocketAddr::from(([127, 0, 0, 1], 8080)))
}

fn normalize_host_value(host_raw: String) -> Result<String, ServerError> {
    let trimmed = host_raw.trim();
    if trimmed.is_empty() {
        return Err(ServerError::Configuration(
            "HOST değeri boş olamaz".to_string(),
        ));
    }

    if trimmed.parse::<SocketAddr>().is_ok() {
        return Ok(trimmed.to_string());
    }

    let without_scheme = match trimmed.split_once("://") {
        Some((_, rest)) => rest,
        None => trimmed,
    };

    let authority = without_scheme
        .split(|ch| matches!(ch, '/' | '?'))
        .next()
        .unwrap_or("")
        .trim();

    if authority.is_empty() {
        return Err(ServerError::Configuration(
            "HOST değeri geçerli bir adres içermiyor".to_string(),
        ));
    }

    if authority.parse::<SocketAddr>().is_ok() {
        return Ok(authority.to_string());
    }

    if authority.contains(':') && !authority.contains('[') && !authority.contains(']') {
        if authority.matches(':').count() == 1 {
            return Err(invalid_listen_address(authority));
        }
    }

    let host_body = authority.trim_matches(['[', ']']);
    if host_body.is_empty() {
        return Err(ServerError::Configuration(
            "HOST değeri geçerli bir ana bilgisayar içermiyor".to_string(),
        ));
    }

    let default_port = 8080;
    let candidate = if host_body.contains(':') {
        format!("[{host_body}]:{default_port}")
    } else {
        format!("{host_body}:{default_port}")
    };

    Ok(candidate)
}

/// Strict kip bileşenleri. `clock`, NTP attestation sunucusu kurulana dek
/// `AUNSORM_STRICT_CLOCK=0` ile kimlik/anahtar katılığından ayrı gevşetilebilir.
#[derive(Debug, Clone, Copy)]
struct StrictMode {
    identity: bool,
    clock: bool,
}

/// Strict kipte, açıkça verilmiş ama tanınmayan `SERVICE_MODE` yapılandırma hatasıdır.
///
/// Tanınmayan ad varsayılan yönlendiriciye düşer ve servisi bütün uç noktalarıyla açar;
/// yanlış yazılmış bir ad, yalnız tek bir işi yapması beklenen servisi sessizce
/// token, ACME ve MDM uçlarıyla yayınlardı.
fn validate_service_mode(strict: bool, raw: Option<&str>) -> Result<(), ServerError> {
    let Some(mode) = raw.map(str::trim).filter(|value| !value.is_empty()) else {
        return Ok(());
    };
    if !strict || crate::routes::KNOWN_SERVICE_MODES.contains(&mode) {
        return Ok(());
    }
    Err(ServerError::Configuration(format!(
        "SERVICE_MODE tanınmıyor: {mode:?} (beklenen: {})",
        crate::routes::KNOWN_SERVICE_MODES.join(", ")
    )))
}

/// `AUNSORM_STRICT` değerini yorumlar.
///
/// Tanınmayan bir değer sessizce "kapalı" sayılmaz: yanlış yazılmış bir bayrağın
/// üretimi geliştirme varsayılanlarıyla çalıştırmaması için yapılandırma hatasıdır.
fn strict_from_env(raw: Option<String>) -> Result<bool, ServerError> {
    let Some(raw) = raw else {
        return Ok(false);
    };
    match raw.trim().to_ascii_lowercase().as_str() {
        "" | "0" | "false" | "no" | "off" => Ok(false),
        "1" | "true" | "yes" | "on" => Ok(true),
        other => Err(ServerError::Configuration(format!(
            "AUNSORM_STRICT değeri tanınmıyor: {other:?} \
             (1/true/yes/on veya 0/false/no/off bekleniyor)"
        ))),
    }
}

/// `AUNSORM_STRICT_CLOCK` değerini çözer; tanımsız ya da tanınmıyorsa strict kipi izler.
fn strict_clock_from_env(strict: bool, raw: Option<String>) -> bool {
    match raw
        .as_deref()
        .map(|value| value.trim().to_ascii_lowercase())
    {
        Some(value) if matches!(value.as_str(), "0" | "false") => false,
        Some(value) if matches!(value.as_str(), "1" | "true") => true,
        _ => strict,
    }
}

/// Sunucu yapılandırması.
#[allow(clippy::struct_excessive_bools)] // Independent settings.
pub struct ServerConfig {
    pub(crate) listen: SocketAddr,
    pub(crate) issuer: String,
    pub(crate) audience: String,
    pub(crate) token_ttl: Duration,
    pub(crate) strict: bool,
    pub(crate) key_pair: Ed25519KeyPair,
    /// Optional ML-DSA-65 JWT key: published in the JWKS and accepted by the verifier.
    pub(crate) ml_dsa_key: Option<MlDsa65KeyPair>,
    pub(crate) previous_ml_dsa_key: Option<MlDsa65PublicKey>,
    /// Sign new tokens with `ml_dsa_key` (`AUNSORM_JWT_SIGNING_ALG=ML-DSA-65`) instead of Ed25519.
    pub(crate) sign_with_ml_dsa: bool,
    /// The same choice for media tokens (`AUNSORM_MEDIA_TOKEN_SIGNING_ALG`).
    pub(crate) sign_media_with_ml_dsa: bool,
    pub(crate) require_jwt_kid: bool,
    pub(crate) ledger: LedgerBackend,
    pub(crate) fabric: Option<FabricChaincodeConfig>,
    pub(crate) fabric_gateway_url: Option<Url>,
    pub(crate) calibration_fingerprint: String,
    pub(crate) clock_max_age: Duration,
    pub(crate) clock_snapshot: SecureClockSnapshot,
    pub(crate) clock_refresh: Option<ClockRefreshConfig>,
    pub(crate) revocation_webhook: Option<RevocationWebhookConfig>,
    pub(crate) cors: Option<CorsConfig>,
}

/// Configuration for the background clock refresh worker.
#[derive(Debug, Clone)]
pub struct ClockRefreshConfig {
    pub(crate) url: String,
    pub(crate) interval: Duration,
    signing_authority: Option<ClockSigningAuthority>,
}

impl ClockRefreshConfig {
    #[must_use]
    pub fn new(url: impl Into<String>, interval: Duration) -> Self {
        Self {
            url: url.into(),
            interval,
            signing_authority: None,
        }
    }

    /// Configures the independently provisioned clock authority.
    #[must_use]
    pub fn with_signing_authority(mut self, authority: ClockSigningAuthority) -> Self {
        self.signing_authority = Some(authority);
        self
    }

    #[must_use]
    pub(crate) const fn signing_authority(&self) -> Option<&ClockSigningAuthority> {
        self.signing_authority.as_ref()
    }

    #[must_use]
    pub(crate) fn url(&self) -> &str {
        &self.url
    }

    #[must_use]
    pub(crate) const fn interval(&self) -> Duration {
        self.interval
    }
}

/// Webhook configuration for token revocation events.
#[derive(Debug, Clone)]
pub struct RevocationWebhookConfig {
    endpoint: Url,
    secret: String,
    timeout: Duration,
}

impl RevocationWebhookConfig {
    /// Builds a new webhook configuration, validating URL and secret inputs.
    ///
    /// # Errors
    /// Returns [`ServerError::Configuration`] when the URL scheme is unsupported or
    /// the provided secret is empty.
    pub fn new(
        endpoint: Url,
        secret: impl Into<String>,
        timeout: Duration,
    ) -> Result<Self, ServerError> {
        if endpoint.scheme() != "https" && endpoint.scheme() != "http" {
            return Err(ServerError::Configuration(
                "Webhook URL sadece http(s) şemasını destekler".to_string(),
            ));
        }
        if timeout.is_zero() {
            return Err(ServerError::Configuration(
                "Webhook zaman aşımı 0 olamaz".to_string(),
            ));
        }
        let secret = secret.into();
        if secret.trim().len() < 32 {
            return Err(ServerError::Configuration(
                "Webhook secret en az 32 karakter olmalıdır".to_string(),
            ));
        }
        Ok(Self {
            endpoint,
            secret,
            timeout,
        })
    }

    #[must_use]
    pub(crate) fn endpoint(&self) -> &Url {
        &self.endpoint
    }

    #[must_use]
    pub(crate) fn secret(&self) -> &str {
        &self.secret
    }

    #[must_use]
    pub(crate) const fn timeout(&self) -> Duration {
        self.timeout
    }
}

#[derive(Debug, Clone)]
pub struct CorsConfig {
    allow_any_origin: bool,
    allow_origins: Vec<HeaderValue>,
    allow_methods: Vec<Method>,
    allow_headers: Vec<HeaderName>,
    expose_headers: Vec<HeaderName>,
    allow_credentials: bool,
    max_age: Option<Duration>,
}

impl CorsConfig {
    fn parse_csv(value: &str) -> Vec<String> {
        value
            .split(',')
            .map(str::trim)
            .filter(|entry| !entry.is_empty())
            .map(str::to_owned)
            .collect()
    }

    fn parse_bool(value: &str, key: &str) -> Result<bool, ServerError> {
        match value.trim() {
            "1" | "true" | "TRUE" | "True" => Ok(true),
            "0" | "false" | "FALSE" | "False" => Ok(false),
            _ => Err(ServerError::Configuration(format!(
                "{key} true/false veya 1/0 olmalıdır"
            ))),
        }
    }

    pub fn from_env() -> Result<Option<Self>, ServerError> {
        let raw_origins = match env::var("AUNSORM_CORS_ALLOW_ORIGINS") {
            Ok(value) => value,
            Err(env::VarError::NotPresent) => return Ok(None),
            Err(env::VarError::NotUnicode(_)) => {
                return Err(ServerError::Configuration(
                    "AUNSORM_CORS_ALLOW_ORIGINS ASCII olmayan karakterler içeriyor".to_string(),
                ))
            }
        };

        let origin_entries = Self::parse_csv(&raw_origins);
        if origin_entries.is_empty() {
            return Err(ServerError::Configuration(
                "AUNSORM_CORS_ALLOW_ORIGINS boş olamaz".to_string(),
            ));
        }

        let allow_any_origin = origin_entries.iter().any(|entry| entry == "*");
        if allow_any_origin && origin_entries.len() > 1 {
            return Err(ServerError::Configuration(
                "AUNSORM_CORS_ALLOW_ORIGINS '*' ile birlikte başka origin içeremez".to_string(),
            ));
        }

        let allow_origins = if allow_any_origin {
            Vec::new()
        } else {
            origin_entries
                .iter()
                .map(|entry| {
                    HeaderValue::from_str(entry).map_err(|_| {
                        ServerError::Configuration(format!(
                            "AUNSORM_CORS_ALLOW_ORIGINS geçersiz origin içeriyor: {entry}"
                        ))
                    })
                })
                .collect::<Result<Vec<_>, _>>()?
        };

        let methods_raw = env::var("AUNSORM_CORS_ALLOW_METHODS")
            .unwrap_or_else(|_| "GET,POST,HEAD,DELETE,OPTIONS".to_string());
        let method_entries = Self::parse_csv(&methods_raw);
        if method_entries.is_empty() {
            return Err(ServerError::Configuration(
                "AUNSORM_CORS_ALLOW_METHODS boş olamaz".to_string(),
            ));
        }
        let allow_methods = method_entries
            .iter()
            .map(|entry| {
                let normalized = entry.trim().to_ascii_uppercase();
                Method::from_bytes(normalized.as_bytes()).map_err(|_| {
                    ServerError::Configuration(format!(
                        "AUNSORM_CORS_ALLOW_METHODS geçersiz method içeriyor: {entry}"
                    ))
                })
            })
            .collect::<Result<Vec<_>, _>>()?;

        let headers_raw = env::var("AUNSORM_CORS_ALLOW_HEADERS")
            .unwrap_or_else(|_| "Authorization,Content-Type,Accept".to_string());
        let header_entries = Self::parse_csv(&headers_raw);
        if header_entries.is_empty() {
            return Err(ServerError::Configuration(
                "AUNSORM_CORS_ALLOW_HEADERS boş olamaz".to_string(),
            ));
        }
        let allow_headers = header_entries
            .iter()
            .map(|entry| {
                let normalized = entry.trim().to_ascii_lowercase();
                HeaderName::from_bytes(normalized.as_bytes()).map_err(|_| {
                    ServerError::Configuration(format!(
                        "AUNSORM_CORS_ALLOW_HEADERS geçersiz header içeriyor: {entry}"
                    ))
                })
            })
            .collect::<Result<Vec<_>, _>>()?;

        let expose_headers = match env::var("AUNSORM_CORS_EXPOSE_HEADERS") {
            Ok(raw) => {
                let entries = Self::parse_csv(&raw);
                if entries.is_empty() {
                    return Err(ServerError::Configuration(
                        "AUNSORM_CORS_EXPOSE_HEADERS boş olamaz".to_string(),
                    ));
                }
                entries
                    .iter()
                    .map(|entry| {
                        let normalized = entry.trim().to_ascii_lowercase();
                        HeaderName::from_bytes(normalized.as_bytes()).map_err(|_| {
                            ServerError::Configuration(format!(
                                "AUNSORM_CORS_EXPOSE_HEADERS geçersiz header içeriyor: {entry}"
                            ))
                        })
                    })
                    .collect::<Result<Vec<_>, _>>()?
            }
            Err(env::VarError::NotPresent) => Vec::new(),
            Err(env::VarError::NotUnicode(_)) => {
                return Err(ServerError::Configuration(
                    "AUNSORM_CORS_EXPOSE_HEADERS ASCII olmayan karakterler içeriyor".to_string(),
                ))
            }
        };

        let allow_credentials = match env::var("AUNSORM_CORS_ALLOW_CREDENTIALS") {
            Ok(raw) => Self::parse_bool(&raw, "AUNSORM_CORS_ALLOW_CREDENTIALS")?,
            Err(env::VarError::NotPresent) => false,
            Err(env::VarError::NotUnicode(_)) => {
                return Err(ServerError::Configuration(
                    "AUNSORM_CORS_ALLOW_CREDENTIALS ASCII olmayan karakterler içeriyor".to_string(),
                ))
            }
        };

        if allow_any_origin && allow_credentials {
            return Err(ServerError::Configuration(
                "AUNSORM_CORS_ALLOW_CREDENTIALS etkinse origin '*' olamaz".to_string(),
            ));
        }

        let max_age = match env::var("AUNSORM_CORS_MAX_AGE_SECS") {
            Ok(raw) => {
                let value = raw.parse::<u64>().map_err(|err| {
                    ServerError::Configuration(format!(
                        "AUNSORM_CORS_MAX_AGE_SECS geçerli bir sayı değil: {err}"
                    ))
                })?;
                if value == 0 {
                    return Err(ServerError::Configuration(
                        "AUNSORM_CORS_MAX_AGE_SECS 0 olamaz".to_string(),
                    ));
                }
                Some(Duration::from_secs(value))
            }
            Err(env::VarError::NotPresent) => None,
            Err(env::VarError::NotUnicode(_)) => {
                return Err(ServerError::Configuration(
                    "AUNSORM_CORS_MAX_AGE_SECS ASCII olmayan karakterler içeriyor".to_string(),
                ))
            }
        };

        Ok(Some(Self {
            allow_any_origin,
            allow_origins,
            allow_methods,
            allow_headers,
            expose_headers,
            allow_credentials,
            max_age,
        }))
    }

    #[must_use]
    pub(crate) const fn allow_any_origin(&self) -> bool {
        self.allow_any_origin
    }

    #[must_use]
    pub(crate) fn allow_origins(&self) -> &[HeaderValue] {
        &self.allow_origins
    }

    #[must_use]
    pub(crate) fn allow_methods(&self) -> &[Method] {
        &self.allow_methods
    }

    #[must_use]
    pub(crate) fn allow_headers(&self) -> &[HeaderName] {
        &self.allow_headers
    }

    #[must_use]
    pub(crate) fn expose_headers(&self) -> &[HeaderName] {
        &self.expose_headers
    }

    #[must_use]
    pub(crate) const fn allow_credentials(&self) -> bool {
        self.allow_credentials
    }

    #[must_use]
    pub(crate) const fn max_age(&self) -> Option<Duration> {
        self.max_age
    }
}

use std::time::{SystemTime, UNIX_EPOCH};

impl ServerConfig {
    /// Çevre değişkenlerinden yapılandırmayı oluşturur.
    ///
    /// # Errors
    ///
    /// Gerekli alanlar eksikse veya geçersizse `ServerError` döner.
    #[allow(clippy::too_many_lines)]
    pub fn from_env() -> Result<Self, ServerError> {
        let listen = derive_listen_addr(env::var("AUNSORM_LISTEN").ok(), env::var("HOST").ok())?;
        let issuer =
            env::var("AUNSORM_ISSUER").unwrap_or_else(|_| "https://aunsorm.local".to_string());
        let audience =
            env::var("AUNSORM_AUDIENCE").unwrap_or_else(|_| "aunsorm-clients".to_string());
        let token_ttl = env::var("AUNSORM_TOKEN_TTL_SECS")
            .ok()
            .and_then(|value| value.parse::<u64>().ok())
            .map_or_else(|| Duration::from_secs(3600), Duration::from_secs);
        let strict = match env::var("AUNSORM_STRICT") {
            Ok(raw) => strict_from_env(Some(raw))?,
            Err(env::VarError::NotPresent) => strict_from_env(None)?,
            Err(env::VarError::NotUnicode(_)) => {
                return Err(ServerError::Configuration(
                    "AUNSORM_STRICT geçerli unicode değil".to_string(),
                ));
            }
        };
        validate_service_mode(strict, env::var("SERVICE_MODE").ok().as_deref())?;
        let strict_clock = strict_clock_from_env(strict, env::var("AUNSORM_STRICT_CLOCK").ok());
        if strict && !strict_clock {
            tracing::warn!(
                "AUNSORM_STRICT_CLOCK=0: strict kip etkin, saat attestation koşulları gevşek"
            );
        }

        let ledger = LedgerBackend::from_env(strict)?;

        let clock_max_age_secs = match env::var("AUNSORM_CLOCK_MAX_AGE_SECS") {
            Ok(value) => value.parse::<u64>().map_err(|err| {
                ServerError::Configuration(format!(
                    "AUNSORM_CLOCK_MAX_AGE_SECS geçerli bir sayı değil: {err}"
                ))
            })?,
            Err(env::VarError::NotPresent) => {
                if strict_clock {
                    30
                } else {
                    300
                }
            }
            Err(env::VarError::NotUnicode(_)) => {
                return Err(ServerError::Configuration(
                    "AUNSORM_CLOCK_MAX_AGE_SECS ASCII olmayan karakterler içeriyor".to_string(),
                ));
            }
        };

        if clock_max_age_secs == 0 {
            return Err(ServerError::Configuration(
                "AUNSORM_CLOCK_MAX_AGE_SECS değeri 0 olamaz".to_string(),
            ));
        }

        if strict_clock && clock_max_age_secs > 30 {
            return Err(ServerError::Configuration(format!(
                "Strict kipte AUNSORM_CLOCK_MAX_AGE_SECS en fazla 30 saniye olabilir (şu an {clock_max_age_secs})"
            )));
        }

        let clock_max_age = Duration::from_secs(clock_max_age_secs);

        let clock_refresh = match env::var("AUNSORM_CLOCK_REFRESH_URL") {
            Ok(value) => {
                let trimmed = value.trim();
                if trimmed.is_empty() {
                    return Err(ServerError::Configuration(
                        "AUNSORM_CLOCK_REFRESH_URL boş olamaz".to_string(),
                    ));
                }

                let interval_secs = match env::var("AUNSORM_CLOCK_REFRESH_INTERVAL_SECS") {
                    Ok(raw) => raw.parse::<u64>().map_err(|err| {
                        ServerError::Configuration(format!(
                            "AUNSORM_CLOCK_REFRESH_INTERVAL_SECS geçerli bir sayı değil: {err}"
                        ))
                    })?,
                    Err(env::VarError::NotPresent) => 15,
                    Err(env::VarError::NotUnicode(_)) => {
                        return Err(ServerError::Configuration(
                            "AUNSORM_CLOCK_REFRESH_INTERVAL_SECS ASCII olmayan karakterler içeriyor"
                                .to_string(),
                        ));
                    }
                };

                if interval_secs == 0 {
                    return Err(ServerError::Configuration(
                        "AUNSORM_CLOCK_REFRESH_INTERVAL_SECS 0 olamaz".to_string(),
                    ));
                }

                if strict_clock {
                    let half_window = clock_max_age_secs / 2;
                    if half_window == 0 || interval_secs > half_window {
                        return Err(ServerError::Configuration(format!(
                            "Strict kipte AUNSORM_CLOCK_REFRESH_INTERVAL_SECS en fazla {} saniye olabilir (şu an {interval_secs})",
                            half_window.max(1)
                        )));
                    }
                }

                let authority_id = env::var("AUNSORM_CLOCK_AUTHORITY_ID").map_err(|_| {
                    ServerError::Configuration(
                        "AUNSORM_CLOCK_AUTHORITY_ID is required for clock refresh".to_string(),
                    )
                })?;
                let public_key =
                    env::var("AUNSORM_CLOCK_AUTHORITY_PUBKEY_B64URL").map_err(|_| {
                        ServerError::Configuration(
                            "AUNSORM_CLOCK_AUTHORITY_PUBKEY_B64URL is required for clock refresh"
                                .to_string(),
                        )
                    })?;
                let authority = ClockSigningAuthority::new(authority_id, public_key.trim())?;
                Some(
                    ClockRefreshConfig::new(
                        trimmed.to_string(),
                        Duration::from_secs(interval_secs),
                    )
                    .with_signing_authority(authority),
                )
            }
            Err(env::VarError::NotPresent) => {
                if strict_clock {
                    return Err(ServerError::Configuration(
                        "Strict kipte AUNSORM_CLOCK_REFRESH_URL zorunludur".to_string(),
                    ));
                }
                None
            }
            Err(env::VarError::NotUnicode(_)) => {
                return Err(ServerError::Configuration(
                    "AUNSORM_CLOCK_REFRESH_URL ASCII olmayan karakterler içeriyor".to_string(),
                ));
            }
        };

        let revocation_webhook = match env::var("AUNSORM_WEBHOOK_URL") {
            Ok(value) => {
                let trimmed = value.trim();
                if trimmed.is_empty() {
                    return Err(ServerError::Configuration(
                        "AUNSORM_WEBHOOK_URL boş olamaz".to_string(),
                    ));
                }
                let endpoint = Url::parse(trimmed).map_err(|err| {
                    ServerError::Configuration(format!(
                        "AUNSORM_WEBHOOK_URL parse edilemedi: {err}"
                    ))
                })?;
                let secret = env::var("AUNSORM_WEBHOOK_SECRET").map_err(|_| {
                    ServerError::Configuration(
                        "AUNSORM_WEBHOOK_SECRET çevre değişkeni zorunludur".to_string(),
                    )
                })?;
                let timeout_ms = env::var("AUNSORM_WEBHOOK_TIMEOUT_MS")
                    .ok()
                    .and_then(|raw| raw.parse::<u64>().ok())
                    .unwrap_or(1_500);
                if timeout_ms == 0 {
                    return Err(ServerError::Configuration(
                        "AUNSORM_WEBHOOK_TIMEOUT_MS 0 olamaz".to_string(),
                    ));
                }
                Some(RevocationWebhookConfig::new(
                    endpoint,
                    secret,
                    Duration::from_millis(timeout_ms),
                )?)
            }
            Err(env::VarError::NotPresent) => None,
            Err(env::VarError::NotUnicode(_)) => {
                return Err(ServerError::Configuration(
                    "AUNSORM_WEBHOOK_URL ASCII olmayan karakterler içeriyor".to_string(),
                ));
            }
        };

        let cors = CorsConfig::from_env()?;

        let kid = env::var("AUNSORM_JWT_KID").unwrap_or_else(|_| "aunsorm-server".to_string());
        let key_pair = jwt_key_pair(kid, env::var("AUNSORM_JWT_SEED_B64"), strict)?;

        let fabric = match (
            env::var("AUNSORM_FABRIC_CHANNEL").ok(),
            env::var("AUNSORM_FABRIC_CHAINCODE").ok(),
        ) {
            (Some(channel), Some(chaincode)) => Some(FabricChaincodeConfig::new(channel, chaincode)),
            (None, None) => None,
            (Some(_), None) | (None, Some(_)) => {
                return Err(ServerError::Configuration(
                    "Fabric entegrasyonu için hem AUNSORM_FABRIC_CHANNEL hem de AUNSORM_FABRIC_CHAINCODE gereklidir"
                        .to_string(),
                ))
            }
        };

        let fabric_gateway_url = match env::var("AUNSORM_FABRIC_GATEWAY_URL") {
            Ok(value) => {
                let url = Url::parse(&value).map_err(|err| {
                    ServerError::Configuration(format!(
                        "AUNSORM_FABRIC_GATEWAY_URL geçersiz: {err}"
                    ))
                })?;
                if url.scheme() != "https" && url.scheme() != "http" {
                    return Err(ServerError::Configuration(
                        "AUNSORM_FABRIC_GATEWAY_URL sadece http(s) şeması destekler".to_string(),
                    ));
                }
                Some(url)
            }
            Err(env::VarError::NotPresent) => None,
            Err(env::VarError::NotUnicode(_)) => {
                return Err(ServerError::Configuration(
                    "AUNSORM_FABRIC_GATEWAY_URL geçerli bir URL değil".to_string(),
                ))
            }
        };

        if fabric.is_some() && fabric_gateway_url.is_none() {
            return Err(ServerError::Configuration(
                "Fabric entegrasyonu için AUNSORM_FABRIC_GATEWAY_URL zorunludur".to_string(),
            ));
        }

        let calibration_fingerprint =
            env::var("AUNSORM_CALIBRATION_FINGERPRINT").map_err(|_| {
                ServerError::Configuration(
                    "AUNSORM_CALIBRATION_FINGERPRINT çevre değişkeni zorunludur".to_string(),
                )
            })?;

        if calibration_fingerprint.len() != 64
            || !calibration_fingerprint
                .chars()
                .all(|ch| ch.is_ascii_hexdigit())
        {
            return Err(ServerError::Configuration(
                "AUNSORM_CALIBRATION_FINGERPRINT 64 karakterlik hex dizesi olmalıdır".to_string(),
            ));
        }

        let attestation = env::var("AUNSORM_CLOCK_ATTESTATION").map_err(|_| {
            ServerError::Configuration(
                "AUNSORM_CLOCK_ATTESTATION çevre değişkeni zorunludur".to_string(),
            )
        })?;
        let mut clock_snapshot: SecureClockSnapshot =
            serde_json::from_str(&attestation).map_err(|err| {
                ServerError::Configuration(format!(
                    "AUNSORM_CLOCK_ATTESTATION JSON parse edilemedi: {err}"
                ))
            })?;

        if clock_snapshot.signature_b64.trim().is_empty() {
            return Err(ServerError::Configuration(
                "AUNSORM_CLOCK_ATTESTATION.signature_b64 boş bırakılamaz".to_string(),
            ));
        }

        if !strict_clock && clock_refresh.is_none() {
            // Auto-update timestamp to current time (development mode)
            // Production should use NTP attestation server with real signatures
            let now_ms = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_err(|err| ServerError::Configuration(format!("System time error: {err}")))?
                .as_millis()
                .try_into()
                .map_err(|_| ServerError::Configuration("Timestamp overflow".to_string()))?;

            clock_snapshot.unix_time_ms = now_ms;
            tracing::debug!(
                "🕐 Clock attestation timestamp updated to current time: {}",
                now_ms
            );
        }

        let ed_kid = key_pair.kid().to_string();
        let config = Self::build(
            listen,
            issuer,
            audience,
            token_ttl,
            StrictMode {
                identity: strict,
                clock: strict_clock,
            },
            key_pair,
            ledger,
            fabric,
            fabric_gateway_url,
            calibration_fingerprint,
            clock_max_age,
            clock_snapshot,
            clock_refresh,
            revocation_webhook,
            cors,
        )?;
        let config = config
            .with_required_jwt_key_id(jwt_key_id_policy(env::var("AUNSORM_JWT_REQUIRE_KID"))?);
        let config = match jwt_ml_dsa_settings(
            &ed_kid,
            env::var("AUNSORM_JWT_SIGNING_ALG"),
            env::var("AUNSORM_MEDIA_TOKEN_SIGNING_ALG"),
            env::var("AUNSORM_JWT_MLDSA_SEED_B64"),
            env::var("AUNSORM_JWT_MLDSA_KID").ok(),
        )? {
            Some((key, sign, sign_media)) => config
                .with_ml_dsa(key, sign)
                .map(|config| config.with_ml_dsa_media_tokens(sign_media)),
            None => Ok(config),
        }?;
        match previous_ml_dsa_settings(
            env::var("AUNSORM_JWT_MLDSA_PREVIOUS_KID"),
            env::var("AUNSORM_JWT_MLDSA_PREVIOUS_PUBLIC_B64URL"),
        )? {
            Some(key) => config.with_previous_ml_dsa(key),
            None => Ok(config),
        }
    }

    /// Elle yapılandırma oluşturur.
    ///
    /// # Errors
    ///
    /// Strict kip ve in-memory defter kombinasyonu gibi tutarsızlıklar `ServerError` üretir.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        listen: SocketAddr,
        issuer: impl Into<String>,
        audience: impl Into<String>,
        token_ttl: Duration,
        strict: bool,
        key_pair: Ed25519KeyPair,
        ledger: LedgerBackend,
        fabric: Option<FabricChaincodeConfig>,
        fabric_gateway_url: Option<Url>,
        calibration_fingerprint: impl Into<String>,
        clock_max_age: Duration,
        clock_snapshot: SecureClockSnapshot,
        clock_refresh: Option<ClockRefreshConfig>,
        revocation_webhook: Option<RevocationWebhookConfig>,
        cors: Option<CorsConfig>,
    ) -> Result<Self, ServerError> {
        Self::build(
            listen,
            issuer,
            audience,
            token_ttl,
            StrictMode {
                identity: strict,
                clock: strict,
            },
            key_pair,
            ledger,
            fabric,
            fabric_gateway_url,
            calibration_fingerprint,
            clock_max_age,
            clock_snapshot,
            clock_refresh,
            revocation_webhook,
            cors,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn build(
        listen: SocketAddr,
        issuer: impl Into<String>,
        audience: impl Into<String>,
        token_ttl: Duration,
        mode: StrictMode,
        key_pair: Ed25519KeyPair,
        ledger: LedgerBackend,
        fabric: Option<FabricChaincodeConfig>,
        fabric_gateway_url: Option<Url>,
        calibration_fingerprint: impl Into<String>,
        clock_max_age: Duration,
        clock_snapshot: SecureClockSnapshot,
        clock_refresh: Option<ClockRefreshConfig>,
        revocation_webhook: Option<RevocationWebhookConfig>,
        cors: Option<CorsConfig>,
    ) -> Result<Self, ServerError> {
        let strict = mode.identity;
        if strict && matches!(ledger, LedgerBackend::Memory) {
            return Err(ServerError::Configuration(
                "Strict kipte bellek içi JTI deposu kullanılamaz".to_string(),
            ));
        }
        if clock_max_age.is_zero() {
            return Err(ServerError::Configuration(
                "Saat doğrulama penceresi 0 olamaz".to_string(),
            ));
        }
        if mode.clock && clock_max_age > Duration::from_secs(30) {
            return Err(ServerError::Configuration(format!(
                "Strict kipte saat doğrulama penceresi en fazla 30 saniye olabilir (şu an {} saniye)",
                clock_max_age.as_secs()
            )));
        }
        if clock_snapshot.signature_b64.trim().is_empty() {
            return Err(ServerError::Configuration(
                "Saat doğrulama imzası boş olamaz".to_string(),
            ));
        }
        let calibration_fingerprint = calibration_fingerprint.into();
        if calibration_fingerprint.len() != 64
            || !calibration_fingerprint
                .chars()
                .all(|ch| ch.is_ascii_hexdigit())
        {
            return Err(ServerError::Configuration(
                "Kalibrasyon fingerprint'i 64 haneli hex dize olmalıdır".to_string(),
            ));
        }
        Ok(Self {
            listen,
            issuer: issuer.into(),
            audience: audience.into(),
            token_ttl,
            strict,
            key_pair,
            ml_dsa_key: None,
            previous_ml_dsa_key: None,
            sign_with_ml_dsa: false,
            sign_media_with_ml_dsa: false,
            require_jwt_kid: false,
            ledger,
            fabric,
            fabric_gateway_url,
            calibration_fingerprint,
            clock_max_age,
            clock_snapshot,
            clock_refresh,
            revocation_webhook,
            cors,
        })
    }

    /// Require an explicit key ID on inbound tokens verified with server-owned keys.
    /// Disabled by default for compatibility with legacy tokens.
    #[must_use]
    pub const fn with_required_jwt_key_id(mut self, required: bool) -> Self {
        self.require_jwt_kid = required;
        self
    }

    /// Adds an ML-DSA-65 JWT key. It is published in the JWKS and accepted by
    /// the verifier; with `sign_with_ml_dsa` new tokens are signed with it.
    ///
    /// # Errors
    ///
    /// The ML-DSA `kid` equals the Ed25519 `kid` (both must be addressable in the JWKS).
    pub fn with_ml_dsa(
        mut self,
        key: MlDsa65KeyPair,
        sign_with_ml_dsa: bool,
    ) -> Result<Self, ServerError> {
        if key.kid() == self.key_pair.kid() {
            return Err(ServerError::Configuration(
                "AUNSORM_JWT_MLDSA_KID Ed25519 kid ile aynı olamaz".to_string(),
            ));
        }
        if let Some(previous) = &self.previous_ml_dsa_key {
            validate_previous_ml_dsa(&self.key_pair, &key, previous)?;
        }
        self.ml_dsa_key = Some(key);
        self.sign_with_ml_dsa = sign_with_ml_dsa;
        self.sign_media_with_ml_dsa = sign_with_ml_dsa;
        Ok(self)
    }

    /// Chooses ML-DSA-65 for media tokens apart from the other tokens. Call it after
    /// [`Self::with_ml_dsa`]; without that key it has no effect.
    #[must_use]
    pub const fn with_ml_dsa_media_tokens(mut self, enabled: bool) -> Self {
        self.sign_media_with_ml_dsa = enabled;
        self
    }

    /// Retains one previous ML-DSA-65 public key for verification only.
    ///
    /// # Errors
    ///
    /// Requires a current ML-DSA key and distinct key IDs and key material.
    pub fn with_previous_ml_dsa(mut self, key: MlDsa65PublicKey) -> Result<Self, ServerError> {
        let current = self.ml_dsa_key.as_ref().ok_or_else(|| {
            ServerError::Configuration("previous ML-DSA key requires a current ML-DSA key".into())
        })?;
        validate_previous_ml_dsa(&self.key_pair, current, &key)?;
        self.previous_ml_dsa_key = Some(key);
        Ok(self)
    }

    #[must_use]
    #[allow(dead_code)] // Future blockchain integration
    pub(crate) const fn fabric(&self) -> Option<&FabricChaincodeConfig> {
        match &self.fabric {
            Some(cfg) => Some(cfg),
            None => None,
        }
    }

    #[must_use]
    #[allow(clippy::missing_const_for_fn)]
    #[allow(dead_code)] // Available for external audit proof verification
    pub(crate) fn calibration_fingerprint(&self) -> &str {
        &self.calibration_fingerprint
    }

    #[must_use]
    #[allow(clippy::missing_const_for_fn)]
    #[allow(dead_code)] // Available for clock refresh service integration
    pub(crate) fn clock_snapshot(&self) -> &SecureClockSnapshot {
        &self.clock_snapshot
    }

    #[must_use]
    #[allow(dead_code)] // Exposed for background refresh scheduling
    pub(crate) const fn clock_max_age(&self) -> Duration {
        self.clock_max_age
    }
}

/// Builds the server's JWT signing key from `AUNSORM_JWT_SEED_B64`.
///
/// Without a seed (non-strict) an ephemeral key is generated; it still carries
/// `kid`, so tokens and the JWKS name the same key id.
fn jwt_key_pair(
    kid: String,
    seed_b64: Result<String, env::VarError>,
    strict: bool,
) -> Result<Ed25519KeyPair, ServerError> {
    let key_pair = match seed_b64 {
        Ok(value) => {
            let decoded = STANDARD.decode(value).map_err(|err| {
                ServerError::Configuration(format!("JWT seed base64 çözülemedi: {err}"))
            })?;
            if decoded.len() != 32 {
                return Err(ServerError::Configuration(
                    "AUNSORM_JWT_SEED_B64 değeri 32 bayt olmalıdır".to_string(),
                ));
            }
            let mut seed = Zeroizing::new([0_u8; 32]);
            seed.copy_from_slice(&decoded);
            Ed25519KeyPair::from_seed(kid, *seed)?
        }
        Err(env::VarError::NotPresent) if strict => {
            return Err(ServerError::Configuration(
                "Strict kipte AUNSORM_JWT_SEED_B64 zorunludur".to_string(),
            ))
        }
        Err(env::VarError::NotPresent) => Ed25519KeyPair::generate(kid)?,
        Err(env::VarError::NotUnicode(_)) => {
            return Err(ServerError::Configuration(
                "AUNSORM_JWT_SEED_B64 ASCII olmayan karakterler içeriyor".to_string(),
            ))
        }
    };
    Ok(key_pair)
}

fn jwt_key_id_policy(value: Result<String, env::VarError>) -> Result<bool, ServerError> {
    match value {
        Err(env::VarError::NotPresent) => Ok(false),
        Ok(value) if value == "false" => Ok(false),
        Ok(value) if value == "true" => Ok(true),
        _ => Err(ServerError::Configuration(
            "AUNSORM_JWT_REQUIRE_KID must be true or false".into(),
        )),
    }
}

/// Reads the optional ML-DSA-65 JWT key (Aunsorm PQ plan, Evre 2).
///
/// - `AUNSORM_JWT_MLDSA_SEED_B64` (32 bytes, base64): the key, published in the
///   JWKS and accepted by the verifier. Tokens are still signed with Ed25519.
/// - `AUNSORM_JWT_SIGNING_ALG=ML-DSA-65`: new tokens are signed with ML-DSA-65.
///   Always requires the seed, strict or not: the services verify each other's
///   tokens, so an ephemeral per-process key would break them.
/// - `AUNSORM_MEDIA_TOKEN_SIGNING_ALG`: the same choice for media tokens only, which
///   `/security/jwt-verify` checks for the media server. Unset follows the setting above.
/// - `AUNSORM_JWT_MLDSA_KID`: key id (default `<Ed25519 kid>-mldsa65`).
///
/// Returns the key and whether it signs other tokens and media tokens, or `None` when
/// neither a seed nor ML-DSA signing is configured.
fn jwt_ml_dsa_settings(
    ed_kid: &str,
    signing_alg: Result<String, env::VarError>,
    media_signing_alg: Result<String, env::VarError>,
    seed_b64: Result<String, env::VarError>,
    kid: Option<String>,
) -> Result<Option<(MlDsa65KeyPair, bool, bool)>, ServerError> {
    let sign = signs_with_ml_dsa("AUNSORM_JWT_SIGNING_ALG", signing_alg)?.unwrap_or(false);
    let sign_media =
        signs_with_ml_dsa("AUNSORM_MEDIA_TOKEN_SIGNING_ALG", media_signing_alg)?.unwrap_or(sign);
    let kid = kid
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
        .unwrap_or_else(|| format!("{ed_kid}-mldsa65"));
    let key = match seed_b64 {
        Ok(value) => {
            let decoded = Zeroizing::new(STANDARD.decode(value.trim()).map_err(|err| {
                ServerError::Configuration(format!("ML-DSA seed base64 çözülemedi: {err}"))
            })?);
            if decoded.len() != 32 {
                return Err(ServerError::Configuration(
                    "AUNSORM_JWT_MLDSA_SEED_B64 değeri 32 bayt olmalıdır".to_string(),
                ));
            }
            let mut seed = Zeroizing::new([0_u8; 32]);
            seed.copy_from_slice(&decoded);
            Some(MlDsa65KeyPair::from_seed(kid, *seed))
        }
        // Never an ephemeral ML-DSA key: the auth, e2ee, id and rng services
        // verify each other's tokens, so every process must load the same seed.
        Err(env::VarError::NotPresent) if sign || sign_media => {
            return Err(ServerError::Configuration(
                "ML-DSA-65 imzası için AUNSORM_JWT_MLDSA_SEED_B64 zorunludur".to_string(),
            ))
        }
        Err(env::VarError::NotPresent) => None,
        Err(env::VarError::NotUnicode(_)) => {
            return Err(ServerError::Configuration(
                "AUNSORM_JWT_MLDSA_SEED_B64 ASCII olmayan karakterler içeriyor".to_string(),
            ))
        }
    };
    Ok(key.map(|key| (key, sign, sign_media)))
}

/// `None` when the setting is absent or empty.
fn signs_with_ml_dsa(
    name: &str,
    value: Result<String, env::VarError>,
) -> Result<Option<bool>, ServerError> {
    match value {
        Err(env::VarError::NotPresent) => Ok(None),
        Ok(value) => match value.trim() {
            "" => Ok(None),
            "EdDSA" => Ok(Some(false)),
            "ML-DSA-65" => Ok(Some(true)),
            other => Err(ServerError::Configuration(format!(
                "{name} desteklenmiyor: {other} (EdDSA veya ML-DSA-65)"
            ))),
        },
        Err(env::VarError::NotUnicode(_)) => Err(ServerError::Configuration(format!(
            "{name} ASCII olmayan karakterler içeriyor"
        ))),
    }
}

fn validate_previous_ml_dsa(
    ed: &Ed25519KeyPair,
    current: &MlDsa65KeyPair,
    previous: &MlDsa65PublicKey,
) -> Result<(), ServerError> {
    let kid = previous.kid();
    if kid.is_empty()
        || kid == ed.kid()
        || kid == current.kid()
        || previous.to_bytes() == current.public_key().to_bytes()
    {
        return Err(ServerError::Configuration(
            "previous ML-DSA key must have a distinct non-empty kid and distinct key material"
                .into(),
        ));
    }
    Ok(())
}

fn previous_ml_dsa_settings(
    kid: Result<String, env::VarError>,
    public: Result<String, env::VarError>,
) -> Result<Option<MlDsa65PublicKey>, ServerError> {
    match (kid, public) {
        (Err(env::VarError::NotPresent), Err(env::VarError::NotPresent)) => Ok(None),
        (Ok(kid), Ok(encoded)) if !kid.trim().is_empty() => {
            let bytes = URL_SAFE_NO_PAD.decode(encoded.trim()).map_err(|_| {
                ServerError::Configuration("invalid previous ML-DSA public key encoding".into())
            })?;
            MlDsa65PublicKey::from_bytes(kid.trim(), &bytes)
                .map(Some)
                .map_err(|_| {
                    ServerError::Configuration("invalid previous ML-DSA public key length".into())
                })
        }
        _ => Err(ServerError::Configuration(
            "set both previous ML-DSA public key and kid, or neither".into(),
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strict_mode_refuses_an_unrecognised_service_mode() {
        assert!(validate_service_mode(true, None).is_ok());
        assert!(validate_service_mode(true, Some("  ")).is_ok());
        assert!(validate_service_mode(true, Some(" auth-service ")).is_ok());
        assert!(validate_service_mode(true, Some("metrics-service")).is_ok());
        assert!(matches!(
            validate_service_mode(true, Some("auth_service")),
            Err(ServerError::Configuration(_))
        ));
        assert!(matches!(
            validate_service_mode(true, Some("Auth-Service")),
            Err(ServerError::Configuration(_))
        ));
        // Strict dışında yalnız uyarı verilir; mevcut kurulumlar bozulmaz.
        assert!(validate_service_mode(false, Some("auth_service")).is_ok());
    }

    #[test]
    fn strict_flag_accepts_common_spellings_and_rejects_unknown_values() {
        assert!(!strict_from_env(None).expect("absent"));
        for value in ["", "  ", "0", "false", "FALSE", "no", "Off", " off "] {
            assert!(
                !strict_from_env(Some(value.to_owned())).expect("off"),
                "{value:?}"
            );
        }
        for value in ["1", "true", "TRUE", "True", " yes ", "on", "ON\n"] {
            assert!(
                strict_from_env(Some(value.to_owned())).expect("on"),
                "{value:?}"
            );
        }
        // A misspelt flag must stop the server instead of silently running relaxed.
        for value in ["enabled", "2", "strict", "tru"] {
            assert!(
                matches!(
                    strict_from_env(Some(value.to_owned())),
                    Err(ServerError::Configuration(_))
                ),
                "{value:?}"
            );
        }
    }

    #[test]
    fn jwt_key_id_policy_defaults_off_and_rejects_invalid_values() {
        assert!(!jwt_key_id_policy(Err(env::VarError::NotPresent)).expect("absent"));
        assert!(!jwt_key_id_policy(Ok("false".into())).expect("false"));
        assert!(jwt_key_id_policy(Ok("true".into())).expect("true"));
        assert!(jwt_key_id_policy(Ok("other".into())).is_err());
    }

    #[test]
    fn previous_ml_dsa_settings_accept_only_a_complete_public_key() {
        let key = MlDsa65KeyPair::from_seed("retired", [42; 32]).public_key();
        let encoded = URL_SAFE_NO_PAD.encode(key.to_bytes());
        let parsed = previous_ml_dsa_settings(Ok("retired".into()), Ok(encoded.clone()))
            .expect("decode")
            .expect("previous key");
        assert_eq!(parsed.kid(), key.kid());
        assert_eq!(parsed.to_bytes(), key.to_bytes());
        assert!(previous_ml_dsa_settings(Err(env::VarError::NotPresent), Ok(encoded)).is_err());
        assert!(previous_ml_dsa_settings(Ok("retired".into()), Ok("AA".into())).is_err());
        assert!(previous_ml_dsa_settings(
            Err(env::VarError::NotPresent),
            Err(env::VarError::NotPresent),
        )
        .expect("unconfigured")
        .is_none());
    }

    use std::path::PathBuf;

    use aunsorm_core::clock::SecureClockSnapshot;
    use aunsorm_jwt::Ed25519KeyPair;

    fn sample_snapshot() -> SecureClockSnapshot {
        SecureClockSnapshot {
            authority_id: "ntp.test.aunsorm".to_string(),
            authority_fingerprint_hex:
                "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string(),
            unix_time_ms: 1_730_000_000_000,
            stratum: 2,
            round_trip_ms: 8,
            dispersion_ms: 12,
            estimated_offset_ms: 0,
            signature_b64: "dGVzdC1zaWduYXR1cmU=".to_string(),
        }
    }

    fn sample_calibration() -> String {
        "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".to_string()
    }

    #[test]
    fn ml_dsa_settings_default_off_and_publish_only_with_seed() {
        let none = jwt_ml_dsa_settings(
            "ed",
            Err(env::VarError::NotPresent),
            Err(env::VarError::NotPresent),
            Err(env::VarError::NotPresent),
            None,
        )
        .expect("settings");
        assert!(none.is_none());

        let (key, sign, sign_media) = jwt_ml_dsa_settings(
            "ed",
            Err(env::VarError::NotPresent),
            Err(env::VarError::NotPresent),
            Ok(STANDARD.encode([5_u8; 32])),
            None,
        )
        .expect("settings")
        .expect("key");
        assert!(
            !sign && !sign_media,
            "a seed alone publishes the key but keeps EdDSA signing"
        );
        assert_eq!(key.kid(), "ed-mldsa65");
    }

    #[test]
    fn ml_dsa_signing_always_requires_seed_and_rejects_bad_values() {
        assert!(
            jwt_ml_dsa_settings(
                "ed",
                Ok("ML-DSA-65".into()),
                Err(env::VarError::NotPresent),
                Err(env::VarError::NotPresent),
                Some("pq".into()),
            )
            .is_err(),
            "no ephemeral ML-DSA key: services must share one seed"
        );
        let (key, sign, sign_media) = jwt_ml_dsa_settings(
            "ed",
            Ok(" ML-DSA-65 ".into()),
            Err(env::VarError::NotPresent),
            Ok(STANDARD.encode([2_u8; 32])),
            Some("pq".into()),
        )
        .expect("settings")
        .expect("key");
        assert!(
            sign && sign_media,
            "media tokens follow the general setting"
        );
        assert_eq!(key.kid(), "pq");
        assert!(jwt_ml_dsa_settings(
            "ed",
            Ok("RS256".into()),
            Err(env::VarError::NotPresent),
            Err(env::VarError::NotPresent),
            None,
        )
        .is_err());
        assert!(jwt_ml_dsa_settings(
            "ed",
            Ok("ml-dsa-65".into()),
            Err(env::VarError::NotPresent),
            Ok(STANDARD.encode([2_u8; 32])),
            None,
        )
        .is_err());
        assert!(jwt_ml_dsa_settings(
            "ed",
            Err(env::VarError::NotPresent),
            Err(env::VarError::NotPresent),
            Ok(STANDARD.encode([1_u8; 16])),
            None,
        )
        .is_err());
    }

    #[test]
    fn media_tokens_can_use_ml_dsa_alone() {
        let settings = |general: &str, media: &str, seed: bool| {
            jwt_ml_dsa_settings(
                "ed",
                Ok(general.into()),
                Ok(media.into()),
                if seed {
                    Ok(STANDARD.encode([2_u8; 32]))
                } else {
                    Err(env::VarError::NotPresent)
                },
                None,
            )
        };
        let chosen = |general, media| {
            let (_, sign, sign_media) = settings(general, media, true)
                .expect("settings")
                .expect("key");
            (sign, sign_media)
        };
        assert_eq!(chosen("", "ML-DSA-65"), (false, true));
        assert_eq!(chosen("ML-DSA-65", "EdDSA"), (true, false));
        assert_eq!(chosen("ML-DSA-65", ""), (true, true));
        assert!(settings("", "ML-DSA-65", false).is_err(), "needs the seed");
        assert!(settings("", "RS256", true).is_err());
    }

    #[test]
    fn ephemeral_jwt_key_keeps_configured_kid() {
        let key = jwt_key_pair(
            "kid-configured".to_string(),
            Err(env::VarError::NotPresent),
            false,
        )
        .expect("ephemeral key");
        assert_eq!(key.kid(), "kid-configured");
    }

    #[test]
    fn seeded_jwt_key_keeps_configured_kid_and_strict_requires_seed() {
        let seed = STANDARD.encode([7_u8; 32]);
        let key = jwt_key_pair("kid-seeded".to_string(), Ok(seed), true).expect("seeded key");
        assert_eq!(key.kid(), "kid-seeded");
        assert!(jwt_key_pair("k".to_string(), Err(env::VarError::NotPresent), true).is_err());
        assert!(jwt_key_pair("k".to_string(), Ok(STANDARD.encode([1_u8; 16])), false).is_err());
    }

    #[test]
    fn strict_clock_follows_strict_unless_overridden() {
        assert!(strict_clock_from_env(true, None));
        assert!(!strict_clock_from_env(false, None));
        assert!(!strict_clock_from_env(true, Some(" 0 ".to_owned())));
        assert!(!strict_clock_from_env(true, Some("FALSE".to_owned())));
        assert!(strict_clock_from_env(false, Some("1".to_owned())));
        assert!(strict_clock_from_env(true, Some("bogus".to_owned())));
    }

    #[test]
    fn strict_identity_with_relaxed_clock_accepts_large_clock_window() {
        let config = ServerConfig::build(
            "127.0.0.1:0".parse().expect("addr"),
            "issuer",
            "audience",
            Duration::from_secs(60),
            StrictMode {
                identity: true,
                clock: false,
            },
            Ed25519KeyPair::generate("test").expect("key"),
            LedgerBackend::Sqlite(PathBuf::from("./strict-identity-ledger.db")),
            None,
            None,
            sample_calibration(),
            Duration::from_secs(300),
            sample_snapshot(),
            None,
            None,
            None,
        )
        .expect("relaxed clock allows a 300 s window");
        assert!(config.strict);
    }

    #[test]
    fn strict_mode_rejects_large_clock_max_age() {
        let result = ServerConfig::new(
            "127.0.0.1:18080".parse().expect("socket"),
            "https://strict.test",
            "strict-audience",
            Duration::from_secs(300),
            true,
            Ed25519KeyPair::generate("strict-test").expect("key pair"),
            LedgerBackend::Sqlite(PathBuf::from("./strict-ledger.db")),
            None,
            None,
            sample_calibration(),
            Duration::from_secs(45),
            sample_snapshot(),
            None,
            None,
            None,
        );

        assert!(
            matches!(result, Err(ServerError::Configuration(message)) if message.contains("30 saniye"))
        );
    }

    #[test]
    fn rejects_zero_clock_max_age() {
        let result = ServerConfig::new(
            "127.0.0.1:18081".parse().expect("socket"),
            "https://dev.test",
            "dev-audience",
            Duration::from_secs(300),
            false,
            Ed25519KeyPair::generate("dev-test").expect("key pair"),
            LedgerBackend::Memory,
            None,
            None,
            sample_calibration(),
            Duration::from_secs(0),
            sample_snapshot(),
            None,
            None,
            None,
        );

        assert!(
            matches!(result, Err(ServerError::Configuration(message)) if message.contains("0 olamaz"))
        );
    }

    #[test]
    fn derive_listen_addr_prefers_aunsorm_listen() {
        let addr = derive_listen_addr(
            Some("0.0.0.0:18080".to_string()),
            Some("127.0.0.1".to_string()),
        )
        .expect("listen address");

        assert_eq!(addr, "0.0.0.0:18080".parse().expect("addr"));
    }

    #[test]
    fn derive_listen_addr_uses_host_with_port() {
        let addr =
            derive_listen_addr(None, Some("0.0.0.0:19090".to_string())).expect("listen address");

        assert_eq!(addr, "0.0.0.0:19090".parse().expect("addr"));
    }

    #[test]
    fn derive_listen_addr_appends_default_port_when_missing() {
        let addr = derive_listen_addr(None, Some("0.0.0.0".to_string())).expect("listen address");

        assert_eq!(addr, "0.0.0.0:8080".parse().expect("addr"));
    }

    #[test]
    fn derive_listen_addr_respects_scheme_and_path() {
        let addr = derive_listen_addr(
            None,
            Some("https://0.0.0.0:50010/api/v1?token=1".to_string()),
        )
        .expect("listen address");

        assert_eq!(addr, "0.0.0.0:50010".parse().expect("addr"));
    }

    #[test]
    fn derive_listen_addr_supports_ipv6_without_port() {
        let addr = derive_listen_addr(None, Some("::1".to_string())).expect("listen address");

        assert_eq!(addr, "[::1]:8080".parse().expect("addr"));
    }
}
