#![allow(clippy::module_name_repetitions)]

use std::borrow::ToOwned;
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::convert::{Infallible, TryFrom};
use std::fmt;
use std::future::Future;
use std::future::{ready, Ready};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};

use crate::AunsormNativeRng;
use axum::http::StatusCode;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use ed25519_dalek::{Signature as Ed25519Signature, VerifyingKey as Ed25519VerifyingKey};
use p256::ecdsa::{Signature as P256Signature, VerifyingKey as P256VerifyingKey};
use pem::Pem;
use rand_core::RngCore;
use rcgen::string::Ia5String;
use rcgen::{
    CertificateSigningRequestParams, CrlDistributionPoint, DistinguishedName, DnType,
    ExtendedKeyUsagePurpose, IsCa, KeyUsagePurpose, SanType, SerialNumber,
};
use rsa::pkcs1v15::{Signature as RsaSignature, VerifyingKey as RsaVerifyingKey};
use rsa::{BigUint, RsaPublicKey};
use rustls_pki_types::CertificateSigningRequestDer;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use signature::Verifier;
use time::{Duration, OffsetDateTime};
use tokio::sync::{Mutex, Semaphore};
use tracing::{info, warn};
use url::{ParseError, Url};
use x509_parser::certificate::X509Certificate;
use x509_parser::certification_request::X509CertificationRequest;
use x509_parser::extensions::{GeneralName, ParsedExtension};
use x509_parser::prelude::FromDer;

use aunsorm_acme::{
    AccountContact, AccountService, AcmeDirectory, AcmeDirectoryMeta, AcmeJws, ChallengeState,
    DirectoryService, Dns01Publication, Dns01StateMachine, Dns01TxtRecord, Dns01ValidationError,
    Http01KeyAuthorization, Http01Publication, Http01StateMachine, Http01ValidationError,
    IdentifierKind, ManagedCertificate, NonceService, OrderIdentifier, OrderIdentifierError,
    OrderService, ReplayNonce,
};

use thiserror::Error;

use crate::acme_ca::AcmeCa;
use crate::acme_dns::{CaaCheck, CaaRequest, DnsClient, DnsLookupError};
use crate::acme_http01::{self, Http01FetchError};
use crate::error::ServerError;

/// Bir order'ın taşıyabileceği identifier sayısı; her biri ayrı bir doğrulama ister.
const MAX_ORDER_IDENTIFIERS: usize = 100;

/// Aynı anda yürüyebilecek doğrulama ve CAA denetimi sayısı.
const MAX_CONCURRENT_VALIDATIONS: usize = 64;

const ORDER_EXPIRATION: Duration = Duration::hours(8);

/// Bir order'daki tüm adların CAA sorgularına ayrılan süre.
const CAA_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(20);

/// dns-01 kaydı görünmezse kaç kez ve hangi arayla sorulacağı.
const DNS_ATTEMPTS: u32 = 3;
#[cfg(not(test))]
const DNS_RETRY_DELAY: std::time::Duration = std::time::Duration::from_secs(3);
#[cfg(test)]
const DNS_RETRY_DELAY: std::time::Duration = std::time::Duration::ZERO;

#[derive(Debug, Error)]
pub enum RenewalInventoryError {
    #[error("ACME sertifikası ayrıştırılamadı: {0}")]
    CertificateParse(String),
}

pub struct AcmeService {
    endpoints: AcmeEndpoints,
    directory: AcmeDirectory,
    terms_of_service: Option<String>,
    nonces: Mutex<NonceState>,
    accounts: Mutex<AccountStore>,
    orders: Mutex<HashMap<String, AcmeOrder>>,
    ca: AcmeCa,
    /// Strict kipte kalıcı CA klasörü yoksa sertifika verilmez.
    can_issue: bool,
    /// CAA kayıtlarında bu CA'yı gösteren ad.
    caa_identity: String,
    dns: DnsClient,
    issued_certificates: Mutex<HashMap<String, StoredCertificate>>,
    next_account: AtomicU64,
    next_order: AtomicU64,
    validations: Mutex<ValidationStore>,
    validation_slots: Semaphore,
    allow_private_targets: bool,
    /// Testlerde ağ yerine geçer: URL → sunulan gövde.
    #[cfg(test)]
    http01_pages: std::sync::Mutex<HashMap<String, String>>,
}

impl fmt::Debug for AcmeService {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AcmeService")
            .field("endpoints", &self.endpoints)
            .field("directory", &self.directory)
            .field("terms_of_service", &self.terms_of_service)
            .field("next_account", &self.next_account.load(Ordering::SeqCst))
            .field("next_order", &self.next_order.load(Ordering::SeqCst))
            .finish_non_exhaustive()
    }
}

#[derive(Debug, Default)]
struct ValidationStore {
    http01: HashMap<String, Http01StateMachine>,
    dns01: HashMap<String, Dns01StateMachine>,
}

#[derive(Debug, Clone)]
pub struct HttpChallengeInfo {
    pub state: ChallengeState,
    pub publication: Http01Publication,
}

#[derive(Debug, Clone)]
pub struct DnsChallengeInfo {
    pub state: ChallengeState,
    pub publication: Dns01Publication,
}

impl AcmeService {
    /// `ca_directory` verilmezse CA bellektedir ve yeniden başlatmada değişir; `strict`
    /// bu durumda order kabul etmez.
    pub fn new(
        base_url: &str,
        ca_directory: Option<&std::path::Path>,
        strict: bool,
    ) -> Result<Self, ServerError> {
        let mut base = Url::parse(base_url).map_err(|err| {
            ServerError::Configuration(format!("ACME taban URL'i geçersiz: {err}"))
        })?;
        if !base.path().ends_with('/') {
            let mut path = base.path().to_owned();
            if !path.ends_with('/') {
                path.push('/');
            }
            base.set_path(&path);
        }

        let endpoints = AcmeEndpoints::try_new(&base).map_err(|err| {
            ServerError::Configuration(format!("ACME endpoint'leri oluşturulamadı: {err}"))
        })?;

        let host = endpoints.base.host_str().unwrap_or("aunsorm.local");
        let caa_identity = std::env::var("AUNSORM_ACME_CAA_IDENTITY")
            .ok()
            .map(|value| value.trim().trim_end_matches('.').to_ascii_lowercase())
            .filter(|value| !value.is_empty())
            .unwrap_or_else(|| host.to_ascii_lowercase());
        let ca = AcmeCa::open(ca_directory, host)?;

        let terms_url = endpoints.base.join("docs/terms-of-service").ok();
        let website_url = endpoints.base.join("docs").ok();
        let directory = AcmeDirectory {
            new_nonce: endpoints.new_nonce.clone(),
            new_account: endpoints.new_account.clone(),
            new_order: endpoints.new_order.clone(),
            revoke_cert: endpoints.revoke_cert.clone(),
            key_change: endpoints.key_change.clone(),
            new_authz: None,
            renewal_info: None,
            meta: Some(AcmeDirectoryMeta {
                terms_of_service: terms_url.clone(),
                website: website_url,
                caa_identities: vec![caa_identity.clone()],
                external_account_required: false,
            }),
            additional_endpoints: BTreeMap::new(),
        };
        let terms = terms_url.map(|url| url.to_string());

        Ok(Self {
            endpoints,
            directory,
            terms_of_service: terms,
            nonces: Mutex::new(NonceState::default()),
            accounts: Mutex::new(AccountStore::default()),
            orders: Mutex::new(HashMap::new()),
            ca,
            can_issue: ca_directory.is_some() || !strict,
            caa_identity,
            dns: DnsClient::default(),
            issued_certificates: Mutex::new(HashMap::new()),
            next_account: AtomicU64::new(0),
            next_order: AtomicU64::new(0),
            validations: Mutex::new(ValidationStore::default()),
            validation_slots: Semaphore::new(MAX_CONCURRENT_VALIDATIONS),
            allow_private_targets: acme_http01::private_targets_allowed(),
            #[cfg(test)]
            http01_pages: std::sync::Mutex::new(HashMap::new()),
        })
    }

    #[must_use]
    pub fn directory_document(&self) -> AcmeDirectory {
        self.directory.clone()
    }

    #[must_use]
    pub const fn directory_url(&self) -> &Url {
        &self.endpoints.directory
    }

    #[must_use]
    pub const fn new_nonce_url(&self) -> &Url {
        &self.endpoints.new_nonce
    }

    #[must_use]
    pub const fn new_account_url(&self) -> &Url {
        &self.endpoints.new_account
    }

    #[must_use]
    pub const fn new_order_url(&self) -> &Url {
        &self.endpoints.new_order
    }

    #[must_use]
    pub const fn revoke_cert_url(&self) -> &Url {
        &self.endpoints.revoke_cert
    }

    pub async fn next_nonce(&self) -> String {
        let mut guard = self.nonces.lock().await;
        guard.issue()
    }

    pub async fn publish_http01_challenge(
        &self,
        token: &str,
        account_thumbprint: &str,
    ) -> Result<HttpChallengeInfo, Http01ValidationError> {
        let mut machine = Http01StateMachine::for_token(token, account_thumbprint)?;
        let publication = machine.publication();
        let state = machine.publish();
        store_publication(&mut self.validations.lock().await.http01, token, machine);
        Ok(HttpChallengeInfo { state, publication })
    }

    pub async fn revoke_http01_challenge(&self, token: &str) -> Option<ChallengeState> {
        let mut guard = self.validations.lock().await;
        guard
            .http01
            .remove(token)
            .map(|mut machine| machine.revoke())
    }

    pub async fn publish_dns01_challenge(
        &self,
        token: &str,
        identifier: &OrderIdentifier,
        account_thumbprint: &str,
    ) -> Result<DnsChallengeInfo, Dns01ValidationError> {
        let mut machine = Dns01StateMachine::new(token, identifier, account_thumbprint)?;
        let publication = machine.publication();
        let state = machine.publish();
        store_publication(&mut self.validations.lock().await.dns01, token, machine);
        Ok(DnsChallengeInfo { state, publication })
    }

    pub async fn revoke_dns01_challenge(&self, token: &str) -> Option<ChallengeState> {
        let mut guard = self.validations.lock().await;
        guard
            .dns01
            .remove(token)
            .map(|mut machine| machine.revoke())
    }

    pub async fn http01_state(&self, token: &str) -> Option<ChallengeState> {
        let guard = self.validations.lock().await;
        guard.http01.get(token).map(Http01StateMachine::state)
    }

    pub async fn dns01_state(&self, token: &str) -> Option<ChallengeState> {
        let guard = self.validations.lock().await;
        guard.dns01.get(token).map(Dns01StateMachine::state)
    }

    async fn consume_nonce(&self, nonce: &str) -> Result<(), AcmeProblem> {
        let parsed = ReplayNonce::parse(nonce).map_err(|_| AcmeProblem::bad_nonce())?;
        let mut guard = self.nonces.lock().await;
        if guard.consume(&parsed) {
            Ok(())
        } else {
            Err(AcmeProblem::bad_nonce())
        }
    }

    pub async fn handle_new_account(&self, jws: AcmeJws) -> Result<NewAccountOutcome, AcmeProblem> {
        let header = parse_protected_header(&jws.protected)?;
        if header.url != self.endpoints.new_account.as_str() {
            return Err(AcmeProblem::malformed(
                "protected header içindeki url new-account uç noktasını göstermeli",
            ));
        }
        if header.kid.is_some() {
            return Err(AcmeProblem::malformed(
                "newAccount isteği kid alanı içeremez",
            ));
        }
        let account_jwk = header
            .jwk
            .ok_or_else(|| AcmeProblem::malformed("newAccount isteği JWK içermeli"))?;
        let (key, thumbprint) = parse_account_key(&header.alg, account_jwk)?;
        self.consume_nonce(&header.nonce).await?;
        verify_signature(&key, &jws)?;
        let IncomingNewAccountPayload {
            contact,
            terms_of_service_agreed,
            only_return_existing,
            external_account_binding,
        } = parse_new_account_payload(&jws.payload)?;
        let contacts = normalize_contacts(&contact)?;
        let created_at = OffsetDateTime::now_utc();

        let existing = {
            let mut accounts = self.accounts.lock().await;
            accounts
                .get_by_thumbprint_mut(&thumbprint)
                .map(|account| {
                    if !only_return_existing {
                        account.contacts.clone_from(&contacts);
                        account.terms_of_service_agreed = terms_of_service_agreed;
                    }
                    AccountResponse::from_account(account)
                })
                .map(|response| NewAccountOutcome {
                    location: response.kid.clone(),
                    status: StatusCode::OK,
                    link_terms: self.terms_of_service.clone(),
                    response,
                })
        };

        if let Some(outcome) = existing {
            return Ok(outcome);
        }

        if only_return_existing {
            return Err(AcmeProblem::account_does_not_exist());
        }

        let account_id = format!(
            "acct-{:016x}",
            self.next_account.fetch_add(1, Ordering::SeqCst) + 1
        );
        let location = self
            .endpoints
            .account_url(&account_id)
            .map_err(|err| {
                AcmeProblem::server_internal(format!("Hesap URL'i oluşturulamadı: {err}"))
            })?
            .to_string();
        let orders_url = self
            .endpoints
            .account_orders_url(&account_id)
            .map_err(|err| {
                AcmeProblem::server_internal(format!("Order URL'i oluşturulamadı: {err}"))
            })?
            .to_string();

        let account = AcmeAccount {
            id: account_id,
            location: location.clone(),
            orders_url: orders_url.clone(),
            thumbprint,
            key,
            contacts: contacts.clone(),
            terms_of_service_agreed,
            created_at,
            _external_account_binding: external_account_binding,
        };
        let response = AccountResponse::from_account(&account);
        self.accounts.lock().await.insert_new(account);
        Ok(NewAccountOutcome {
            response,
            location,
            status: StatusCode::CREATED,
            link_terms: self.terms_of_service.clone(),
        })
    }

    pub async fn handle_account_lookup(
        &self,
        account_id: &str,
        jws: AcmeJws,
    ) -> Result<NewAccountOutcome, AcmeProblem> {
        let account_url = self.endpoints.account_url(account_id).map_err(|err| {
            AcmeProblem::server_internal(format!("Hesap URL'i oluşturulamadı: {err}"))
        })?;
        let account_url_string = account_url.to_string();
        let header = parse_protected_header(&jws.protected)?;
        if header.url != account_url_string {
            return Err(AcmeProblem::malformed(
                "protected header içindeki url hesap kaynağını göstermeli",
            ));
        }
        let kid = header
            .kid
            .as_deref()
            .ok_or_else(|| AcmeProblem::malformed("account sorgusu kid alanı içermeli"))?;
        if header.jwk.is_some() {
            return Err(AcmeProblem::malformed(
                "account sorgusu JWK taşıyamaz; mevcut hesabın kid'i kullanılmalıdır",
            ));
        }

        self.consume_nonce(&header.nonce).await?;
        ensure_post_as_get_payload(&jws.payload)?;

        let accounts = self.accounts.lock().await;
        let account = accounts
            .get_by_kid(kid)
            .ok_or_else(|| AcmeProblem::unauthorized("Hesap bulunamadı"))?;
        if account.location != account_url_string {
            return Err(AcmeProblem::unauthorized(
                "Hesap isteği farklı bir account kaynağını hedefliyor",
            ));
        }
        let key = account.key.clone();
        let response = AccountResponse::from_account(account);
        let location = account.location.clone();
        drop(accounts);

        verify_signature(&key, &jws)?;

        Ok(NewAccountOutcome {
            response,
            location,
            status: StatusCode::OK,
            link_terms: self.terms_of_service.clone(),
        })
    }

    #[allow(clippy::too_many_lines)] // ACME RFC 8555 validations require a single flow for clarity
    pub async fn handle_new_order(&self, jws: AcmeJws) -> Result<NewOrderOutcome, AcmeProblem> {
        let header = parse_protected_header(&jws.protected)?;
        if header.url != self.endpoints.new_order.as_str() {
            return Err(AcmeProblem::malformed(
                "protected header içindeki url new-order uç noktasını göstermeli",
            ));
        }
        let kid = header
            .kid
            .as_deref()
            .ok_or_else(|| AcmeProblem::malformed("newOrder isteği kid alanı içermeli"))?;
        if header.jwk.is_some() {
            return Err(AcmeProblem::malformed(
                "newOrder isteği JWK taşıyamaz; mevcut hesabın kid'i kullanılmalıdır",
            ));
        }

        self.consume_nonce(&header.nonce).await?;

        let accounts = self.accounts.lock().await;
        let account = accounts
            .get_by_kid(kid)
            .ok_or_else(|| AcmeProblem::unauthorized("Hesap bulunamadı"))?;
        verify_signature(&account.key, &jws)?;
        let payload = parse_new_order_payload(&jws.payload)?;
        drop(accounts);

        let IncomingNewOrderPayload {
            identifiers: identifier_payloads,
            not_before,
            not_after,
        } = payload;
        if let (Some(nb), Some(na)) = (not_before, not_after) {
            if na < nb {
                return Err(AcmeProblem::malformed(
                    "notAfter değeri notBefore değerinden önce olamaz",
                ));
            }
        }

        if !self.can_issue {
            return Err(AcmeProblem::ca_unavailable());
        }
        let identifiers = convert_identifiers(&identifier_payloads)?;
        let now = OffsetDateTime::now_utc();
        effective_validity(now, not_before, not_after)?;
        let expires = now + ORDER_EXPIRATION;
        let order_id = format!(
            "ord-{:016x}",
            self.next_order.fetch_add(1, Ordering::SeqCst) + 1
        );
        let order_url = self
            .endpoints
            .order_url(&order_id)
            .map_err(|err| {
                AcmeProblem::server_internal(format!("Order URL'i oluşturulamadı: {err}"))
            })?
            .to_string();
        let finalize = self
            .endpoints
            .order_finalize_url(&order_id)
            .map_err(|err| {
                AcmeProblem::server_internal(format!("Finalize URL'i oluşturulamadı: {err}"))
            })?
            .to_string();

        let mut authorizations = Vec::with_capacity(identifiers.len());
        for (index, identifier) in identifiers.iter().enumerate() {
            let id = authorization_id(&order_id, index);
            let authorization = self.new_authorization(&id, identifier).map_err(|err| {
                AcmeProblem::server_internal(format!("Authorization URL'i oluşturulamadı: {err}"))
            })?;
            authorizations.push(authorization);
        }

        let order = AcmeOrder {
            id: order_id.clone(),
            account_id: kid.to_owned(),
            status: OrderStatus::Pending,
            identifiers,
            not_before,
            not_after,
            expires,
            authorizations,
            finalize,
            certificate: None,
        };
        let response = order.to_response();
        let account_for_log = order.account_id.clone();

        let mut orders = self.orders.lock().await;
        // Sonuçlanmadan süresi dolan order'lar birikmez.
        orders.retain(|_, order| order.certificate.is_some() || order.expires > now);
        orders.insert(order.id.clone(), order);
        drop(orders);

        info!(order_id = %order_id, account = %account_for_log, "ACME order oluşturuldu");

        Ok(NewOrderOutcome {
            response,
            location: order_url,
        })
    }

    /// Joker ad yalnız dns-01, IP adresi yalnız http-01 ile kanıtlanır (RFC 8555 §7.1.3,
    /// RFC 8738 §7).
    fn new_authorization(
        &self,
        id: &str,
        identifier: &OrderIdentifier,
    ) -> Result<AcmeAuthorization, ParseError> {
        let wildcard = is_wildcard(identifier);
        let kinds: &[ChallengeKind] = match identifier {
            OrderIdentifier::Ip(_) => &[ChallengeKind::Http01],
            OrderIdentifier::Dns(_) if wildcard => &[ChallengeKind::Dns01],
            OrderIdentifier::Dns(_) => &[ChallengeKind::Http01, ChallengeKind::Dns01],
        };
        let challenges = kinds
            .iter()
            .map(|&kind| {
                let url = self.endpoints.challenge_url(&challenge_id(id, kind))?;
                Ok(AcmeChallenge {
                    kind,
                    url: url.to_string(),
                    token: random_challenge_token(),
                    status: AuthorizationStatus::Pending,
                    validated: None,
                    error: None,
                })
            })
            .collect::<Result<Vec<_>, ParseError>>()?;
        Ok(AcmeAuthorization {
            url: self.endpoints.authorization_url(id)?.to_string(),
            wildcard,
            challenges,
        })
    }

    pub async fn handle_order_lookup(
        &self,
        order_id: &str,
        jws: AcmeJws,
    ) -> Result<OrderLookupOutcome, AcmeProblem> {
        let order_url = self.endpoints.order_url(order_id).map_err(|err| {
            AcmeProblem::server_internal(format!("Order URL'i oluşturulamadı: {err}"))
        })?;
        let order_url_string = order_url.to_string();
        let header = parse_protected_header(&jws.protected)?;
        if header.url != order_url_string {
            return Err(AcmeProblem::malformed(
                "protected header içindeki url order kaynağını göstermeli",
            ));
        }
        let kid = header
            .kid
            .as_deref()
            .ok_or_else(|| AcmeProblem::malformed("order sorgusu kid alanı içermeli"))?;
        if header.jwk.is_some() {
            return Err(AcmeProblem::malformed(
                "order sorgusu JWK taşıyamaz; mevcut hesabın kid'i kullanılmalıdır",
            ));
        }

        self.consume_nonce(&header.nonce).await?;
        ensure_post_as_get_payload(&jws.payload)?;

        let accounts = self.accounts.lock().await;
        let account = accounts
            .get_by_kid(kid)
            .ok_or_else(|| AcmeProblem::unauthorized("Hesap bulunamadı"))?;
        let key = account.key.clone();
        drop(accounts);
        verify_signature(&key, &jws)?;

        let orders = self.orders.lock().await;
        let order = orders
            .get(order_id)
            .ok_or_else(|| AcmeProblem::unauthorized("Order bulunamadı"))?;
        if order.account_id != kid {
            return Err(AcmeProblem::unauthorized(
                "Order belirtilen hesapla ilişkili değil",
            ));
        }
        let response = order.to_response();
        drop(orders);

        Ok(OrderLookupOutcome {
            response,
            location: order_url_string,
        })
    }

    #[allow(clippy::significant_drop_tightening)] // Mutex guard intentionally spans full finalize update for atomicity
    pub async fn handle_finalize_order(
        &self,
        order_id: &str,
        jws: AcmeJws,
    ) -> Result<FinalizeOrderOutcome, AcmeProblem> {
        let finalize_url = self
            .endpoints
            .order_finalize_url(order_id)
            .map_err(|err| {
                AcmeProblem::server_internal(format!("Finalize URL'i oluşturulamadı: {err}"))
            })?
            .to_string();
        let order_url = self
            .endpoints
            .order_url(order_id)
            .map_err(|err| {
                AcmeProblem::server_internal(format!("Order URL'i oluşturulamadı: {err}"))
            })?
            .to_string();
        let certificate_url = self
            .endpoints
            .certificate_url(order_id)
            .map_err(|err| {
                AcmeProblem::server_internal(format!("Certificate URL'i oluşturulamadı: {err}"))
            })?
            .to_string();

        let header = parse_protected_header(&jws.protected)?;
        if header.url != finalize_url {
            return Err(AcmeProblem::malformed(
                "protected header içindeki url finalize uç noktasını göstermeli",
            ));
        }
        let kid = header
            .kid
            .as_deref()
            .ok_or_else(|| AcmeProblem::malformed("finalize isteği kid alanı içermeli"))?;
        if header.jwk.is_some() {
            return Err(AcmeProblem::malformed(
                "finalize isteği JWK taşıyamaz; mevcut hesabın kid'i kullanılmalıdır",
            ));
        }

        self.consume_nonce(&header.nonce).await?;

        let accounts = self.accounts.lock().await;
        let account = accounts
            .get_by_kid(kid)
            .ok_or_else(|| AcmeProblem::unauthorized("Hesap bulunamadı"))?;
        verify_signature(&account.key, &jws)?;
        let thumbprint = account.thumbprint.clone();
        drop(accounts);

        let finalize_payload = parse_finalize_payload(&jws.payload)?;
        let csr_bytes = decode_base64(&finalize_payload.csr)
            .map_err(|_| AcmeProblem::malformed("CSR base64url olarak çözülemedi"))?;
        let (_, csr) = X509CertificationRequest::from_der(&csr_bytes)
            .map_err(|err| AcmeProblem::malformed(format!("CSR ayrıştırılamadı: {err}")))?;
        csr.verify_signature()
            .map_err(|err| AcmeProblem::malformed(format!("CSR imzası doğrulanamadı: {err}")))?;
        let csr_der = CertificateSigningRequestDer::from(csr_bytes.as_slice());
        let mut signing_request =
            CertificateSigningRequestParams::from_der(&csr_der).map_err(|err| {
                AcmeProblem::malformed(format!("CSR imzalama isteği ayrıştırılamadı: {err}"))
            })?;
        let csr_identifiers = collect_csr_identifiers(&csr)?;

        let (not_before, not_after, proven) = {
            let orders = self.orders.lock().await;
            let order = orders
                .get(order_id)
                .ok_or_else(|| AcmeProblem::unauthorized("Order bulunamadı"))?;
            if order.account_id != kid {
                return Err(AcmeProblem::unauthorized(
                    "Order belirtilen hesapla ilişkili değil",
                ));
            }
            if OffsetDateTime::now_utc() > order.expires {
                return Err(AcmeProblem::malformed("Order süresi doldu"));
            }
            if !matches!(order.status, OrderStatus::Ready | OrderStatus::Valid) {
                return Err(AcmeProblem::order_not_validated(
                    "Order'daki alan adlarının tümü doğrulanmadan sertifika verilmez",
                ));
            }
            ensure_identifiers_covered(&csr_identifiers, &order.identifiers)?;
            let proven = order.proven_identifiers()?;
            (order.not_before, order.not_after, proven)
        };

        if !self.issued_certificates.lock().await.contains_key(order_id) {
            self.ensure_caa_permits(&proven, kid).await?;
            let identifiers: Vec<_> = proven.into_iter().map(|(name, _)| name).collect();
            self.issue_certificate(
                order_id,
                &mut signing_request,
                &identifiers,
                &thumbprint,
                (not_before, not_after),
            )
            .await?;
        }

        // Order ancak sertifika gerçekten üretildikten sonra `valid` olur.
        let mut orders = self.orders.lock().await;
        let order = orders
            .get_mut(order_id)
            .ok_or_else(|| AcmeProblem::unauthorized("Order bulunamadı"))?;
        order.status = OrderStatus::Valid;
        order.certificate = Some(certificate_url);
        let response = order.to_response();
        drop(orders);

        Ok(FinalizeOrderOutcome {
            response,
            location: order_url,
        })
    }

    /// `kid` ile imzalanmış bir isteği doğrular; hesabın kid'ini ve thumbprint'ini döndürür.
    async fn authenticate_account_request(
        &self,
        jws: &AcmeJws,
        expected_url: &str,
    ) -> Result<(String, String), AcmeProblem> {
        let header = parse_protected_header(&jws.protected)?;
        if header.url != expected_url {
            return Err(AcmeProblem::malformed(
                "protected header içindeki url istenen kaynağı göstermeli",
            ));
        }
        if header.jwk.is_some() {
            return Err(AcmeProblem::malformed(
                "istek JWK taşıyamaz; mevcut hesabın kid'i kullanılmalıdır",
            ));
        }
        let kid = header
            .kid
            .ok_or_else(|| AcmeProblem::malformed("istek kid alanı içermeli"))?;
        self.consume_nonce(&header.nonce).await?;

        let accounts = self.accounts.lock().await;
        let account = accounts
            .get_by_kid(&kid)
            .ok_or_else(|| AcmeProblem::unauthorized("Hesap bulunamadı"))?;
        let key = account.key.clone();
        let thumbprint = account.thumbprint.clone();
        drop(accounts);
        verify_signature(&key, jws)?;
        Ok((kid, thumbprint))
    }

    /// Bir authorization kaynağını döndürür (RFC 8555 §7.5, POST-as-GET).
    pub async fn handle_authorization_lookup(
        &self,
        authorization_id: &str,
        jws: AcmeJws,
    ) -> Result<AuthorizationResponse, AcmeProblem> {
        let url = self
            .endpoints
            .authorization_url(authorization_id)
            .map_err(|_| AcmeProblem::malformed("Authorization kimliği geçersiz"))?;
        let (kid, _) = self
            .authenticate_account_request(&jws, url.as_str())
            .await?;
        ensure_post_as_get_payload(&jws.payload)?;
        let orders = self.orders.lock().await;
        let (order, index) = find_authorization(&orders, authorization_id, &kid)?;
        Ok(order.authorization_response(index))
    }

    /// CAA kayıtları bu CA'ya izin veriyor mu (RFC 8659)? Her sertifikadan önce sorulur.
    async fn ensure_caa_permits(
        &self,
        proven: &[(OrderIdentifier, ChallengeKind)],
        account_uri: &str,
    ) -> Result<(), AcmeProblem> {
        let _slot = self.validation_slot()?;
        let mut check = CaaCheck::new(&self.dns, self.allow_private_targets);
        let all = async {
            for (identifier, kind) in proven {
                let OrderIdentifier::Dns(name) = identifier else {
                    continue;
                };
                let request = CaaRequest {
                    identity: &self.caa_identity,
                    wildcard: is_wildcard(identifier),
                    method: kind.as_str(),
                    account_uri,
                };
                let domain = name.strip_prefix("*.").unwrap_or(name);
                match check.permits(domain, request).await {
                    Ok(true) => {}
                    Ok(false) => return Err(AcmeProblem::caa_forbids(name)),
                    Err(error) => return Err(AcmeProblem::caa_unknown(name, error)),
                }
            }
            Ok(())
        };
        tokio::time::timeout(CAA_TIMEOUT, all)
            .await
            .unwrap_or_else(|_| Err(AcmeProblem::rate_limited("CAA sorguları zamanında bitmedi")))
    }

    fn validation_slot(&self) -> Result<tokio::sync::SemaphorePermit<'_>, AcmeProblem> {
        self.validation_slots
            .try_acquire()
            .map_err(|_| AcmeProblem::rate_limited("Şu anda çok fazla doğrulama yürüyor"))
    }

    /// Bir challenge'ı doğrular (RFC 8555 §7.5.1, §8.3 ve §8.4).
    ///
    /// Doğrulama istek içinde yürür ve sonucu kesindir: başarısız olan authorization
    /// ile order'ı `invalid` olur, istemci yeni bir order açar.
    pub async fn handle_challenge(
        &self,
        challenge_id: &str,
        jws: AcmeJws,
    ) -> Result<ChallengeOutcome, AcmeProblem> {
        let url = self
            .endpoints
            .challenge_url(challenge_id)
            .map_err(|_| AcmeProblem::malformed("Challenge kimliği geçersiz"))?;
        let (kid, thumbprint) = self
            .authenticate_account_request(&jws, url.as_str())
            .await?;
        ensure_post_as_get_payload(&jws.payload)?;

        let (authorization_id, kind) = split_challenge_id(challenge_id);
        let (identifier, token) = {
            let orders = self.orders.lock().await;
            let (order, index) = find_authorization(&orders, authorization_id, &kid)?;
            let authorization = &order.authorizations[index];
            let challenge = authorization.challenge(kind)?;
            // Biri sonuçlanınca authorization kesinleşir; öteki challenge denenmez.
            if authorization.status() != AuthorizationStatus::Pending {
                return Ok(authorization.challenge_outcome(challenge));
            }
            if OffsetDateTime::now_utc() > order.expires {
                return Err(AcmeProblem::malformed("Order süresi doldu"));
            }
            (order.identifiers[index].clone(), challenge.token.clone())
        };

        let slot = self.validation_slot()?;
        let result = match kind {
            ChallengeKind::Http01 => self.prove_http01(&identifier, &token, &thumbprint).await?,
            ChallengeKind::Dns01 => self.prove_dns01(&identifier, &token, &thumbprint).await?,
        };
        drop(slot);

        let mut orders = self.orders.lock().await;
        let (order_id, index) = split_authorization_id(authorization_id)
            .ok_or_else(|| AcmeProblem::malformed("Challenge kimliği geçersiz"))?;
        let order = orders
            .get_mut(order_id)
            .ok_or_else(|| AcmeProblem::unauthorized("Order bulunamadı"))?;
        order.record_validation(index, kind, result);
        let authorization = &order.authorizations[index];
        let outcome = authorization.challenge_outcome(authorization.challenge(kind)?);
        drop(orders);
        Ok(outcome)
    }

    async fn prove_http01(
        &self,
        identifier: &OrderIdentifier,
        token: &str,
        thumbprint: &str,
    ) -> Result<Result<(), ChallengeError>, AcmeProblem> {
        let expected = Http01KeyAuthorization::new(token, thumbprint).map_err(|err| {
            AcmeProblem::server_internal(format!("Challenge hazırlanamadı: {err}"))
        })?;
        Ok(self
            .fetch_http01_page(identifier, expected.resource_path())
            .await
            .and_then(|body| {
                expected
                    .verify_body(&body)
                    .map_err(|_| Http01FetchError::UnexpectedContent)
            })
            .map_err(ChallengeError::Http01))
    }

    /// Yeni eklenen kayıt çözümleyiciye geç ulaşabilir; birkaç saniye arayla sorulur.
    async fn prove_dns01(
        &self,
        identifier: &OrderIdentifier,
        token: &str,
        thumbprint: &str,
    ) -> Result<Result<(), ChallengeError>, AcmeProblem> {
        let expected = Dns01TxtRecord::new(token, identifier, thumbprint).map_err(|err| {
            AcmeProblem::server_internal(format!("Challenge hazırlanamadı: {err}"))
        })?;
        let mut result = Err(ChallengeError::DnsRecordMissing);
        for attempt in 0..DNS_ATTEMPTS {
            if attempt > 0 {
                tokio::time::sleep(DNS_RETRY_DELAY).await;
            }
            result = match self.dns.txt(expected.name()).await {
                Ok(values) if values.iter().any(|value| value.trim() == expected.value()) => Ok(()),
                Ok(_) => Err(ChallengeError::DnsRecordMissing),
                Err(_) => Err(ChallengeError::DnsUnavailable),
            };
            if result.is_ok() {
                break;
            }
        }
        Ok(result)
    }

    #[cfg(not(test))]
    async fn fetch_http01_page(
        &self,
        identifier: &OrderIdentifier,
        resource_path: &str,
    ) -> Result<String, Http01FetchError> {
        let url = acme_http01::challenge_page_url(identifier, resource_path);
        acme_http01::fetch(&url, self.allow_private_targets).await
    }

    #[cfg(test)]
    #[allow(clippy::unused_async, clippy::unused_async_trait_impl)]
    async fn fetch_http01_page(
        &self,
        identifier: &OrderIdentifier,
        resource_path: &str,
    ) -> Result<String, Http01FetchError> {
        let url = acme_http01::challenge_page_url(identifier, resource_path);
        self.http01_pages
            .lock()
            .expect("http01 pages")
            .get(&url)
            .cloned()
            .ok_or(Http01FetchError::Unreachable)
    }

    /// Testlerde bir alan adının sunucusuna sayfa koyar.
    #[cfg(test)]
    pub(crate) const fn dns(&self) -> &DnsClient {
        &self.dns
    }

    #[cfg(test)]
    pub(crate) fn serve_http01_page(&self, url: &str, body: &str) {
        self.http01_pages
            .lock()
            .expect("http01 pages")
            .insert(url.to_owned(), body.to_owned());
    }

    async fn issue_certificate(
        &self,
        order_id: &str,
        csr: &mut CertificateSigningRequestParams,
        identifiers: &[OrderIdentifier],
        account_thumbprint: &str,
        (not_before, not_after): (Option<OffsetDateTime>, Option<OffsetDateTime>),
    ) -> Result<(), AcmeProblem> {
        let (start, end) = effective_validity(OffsetDateTime::now_utc(), not_before, not_after)?;
        // Sertifika kendisini imzalayan CA'dan uzun yaşamaz.
        let end = end.min(self.ca.not_after());
        csr.params.not_before = start;
        csr.params.not_after = end;

        // Sertifikanın içeriğini CSR değil order belirler; CSR'dan yalnız açık anahtar
        // alınır. Aksi halde istekte bulunan keyCertSign, başka EKU'lar, doğrulanmamış
        // bir özne adı ya da order dışı adları kendi sertifikasına yazdırabilirdi.
        csr.params.is_ca = IsCa::ExplicitNoCa;
        csr.params.name_constraints = None;
        csr.params.custom_extensions = Vec::new();
        csr.params.crl_distribution_points = vec![CrlDistributionPoint {
            uris: vec![self.endpoints.crl.to_string()],
        }];
        csr.params.key_usages = vec![
            KeyUsagePurpose::DigitalSignature,
            KeyUsagePurpose::KeyEncipherment,
        ];
        csr.params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        csr.params.subject_alt_names = identifiers
            .iter()
            .map(|identifier| match identifier {
                OrderIdentifier::Dns(value) => Ia5String::try_from(value.as_str())
                    .map(SanType::DnsName)
                    .map_err(|err| {
                        AcmeProblem::malformed(format!("Identifier sertifikaya yazılamıyor: {err}"))
                    }),
                OrderIdentifier::Ip(address) => Ok(SanType::IpAddress(*address)),
            })
            .collect::<Result<Vec<_>, _>>()?;
        let mut subject = DistinguishedName::new();
        subject.push(
            DnType::CommonName,
            identifiers
                .first()
                .map(|identifier| identifier.value().into_owned())
                .filter(|name| name.len() <= MAX_COMMON_NAME_BYTES)
                .unwrap_or_else(|| "Aunsorm ACME certificate".to_owned()),
        );
        csr.params.distinguished_name = subject;
        csr.params.use_authority_key_identifier_extension = true;
        let serial = random_serial_number();
        csr.params.serial_number = Some(serial.clone());

        let leaf_certificate = csr.signed_by(self.ca.issuer()).map_err(|err| {
            AcmeProblem::server_internal(format!("Sertifika imzalanamadı: {err}"))
        })?;
        let leaf_der = leaf_certificate.der().to_vec();
        let leaf_pem = pem::encode(&Pem::new("CERTIFICATE", leaf_der.clone()));
        // Kaydı tutulamayan sertifika verilmez: sonradan iptal edilemezdi.
        self.ca
            .record_issued(&leaf_der, &serial, account_thumbprint, end)
            .map_err(|err| {
                AcmeProblem::server_internal(format!("Sertifika kaydedilemedi: {err}"))
            })?;
        let ca_pem = self.ca.certificate_pem().to_owned();
        let stored = StoredCertificate::new(leaf_pem, leaf_der, ca_pem);
        let mut issued = self.issued_certificates.lock().await;
        if issued.contains_key(order_id) {
            return Ok(());
        }
        issued.insert(order_id.to_owned(), stored);
        drop(issued);
        Ok(())
    }

    pub async fn certificate_pem_bundle(&self, order_id: &str) -> Result<String, AcmeProblem> {
        let status = self
            .orders
            .lock()
            .await
            .get(order_id)
            .map(|order| order.status)
            .ok_or_else(|| AcmeProblem::unauthorized("Order bulunamadı"))?;
        if !matches!(status, OrderStatus::Valid) {
            return Err(AcmeProblem::order_not_ready(
                "Order henüz valid durumda değil",
            ));
        }

        let stored = self
            .issued_certificates
            .lock()
            .await
            .get(order_id)
            .cloned()
            .ok_or_else(|| AcmeProblem::order_not_ready("Order için sertifika yayınlanmadı"))?;
        if stored.is_revoked() {
            return Err(AcmeProblem::unauthorized("Sertifika iptal edildi"));
        }
        Ok(stored.as_pem_bundle())
    }

    pub async fn renewal_inventory(
        &self,
    ) -> Result<Vec<ManagedCertificate>, RenewalInventoryError> {
        let orders_snapshot = {
            let orders = self.orders.lock().await;
            let mut snapshot = HashMap::with_capacity(orders.len());
            for (order_id, order) in orders.iter() {
                let identifiers = order
                    .identifiers
                    .iter()
                    .map(|identifier| identifier.value().into_owned())
                    .collect::<Vec<_>>();
                snapshot.insert(
                    order_id.clone(),
                    (
                        identifiers,
                        order.account_id.clone(),
                        order.finalize.clone(),
                        order.certificate.clone(),
                    ),
                );
            }
            drop(orders);
            snapshot
        };
        let issued_snapshot = {
            let issued = self.issued_certificates.lock().await;
            let snapshot = issued.clone();
            drop(issued);
            snapshot
        };
        let mut inventory = Vec::with_capacity(issued_snapshot.len());
        for (order_id, stored) in issued_snapshot {
            if stored.is_revoked() {
                continue;
            }
            let expires_at = stored
                .not_after()
                .map_err(|err| RenewalInventoryError::CertificateParse(err.to_string()))?;
            let Some((identifiers, account_id, finalize, certificate_url)) =
                orders_snapshot.get(&order_id)
            else {
                continue;
            };
            let mut managed = ManagedCertificate::new(order_id, identifiers.clone(), expires_at);
            managed
                .metadata_mut()
                .insert("account_id".to_string(), account_id.clone());
            managed
                .metadata_mut()
                .insert("finalize_url".to_string(), finalize.clone());
            if let Some(url) = certificate_url {
                managed
                    .metadata_mut()
                    .insert("certificate_url".to_string(), url.clone());
            }
            inventory.push(managed);
        }
        Ok(inventory)
    }

    pub async fn revoke_certificate(&self, jws: AcmeJws) -> Result<RevokeCertOutcome, AcmeProblem> {
        let header = parse_protected_header(&jws.protected)?;
        if header.url != self.endpoints.revoke_cert.as_str() {
            return Err(AcmeProblem::malformed(
                "protected header içindeki url revoke-cert uç noktasını göstermeli",
            ));
        }
        if header.jwk.is_some() {
            return Err(AcmeProblem::malformed("revokeCert isteği JWK içeremez"));
        }
        let kid = header
            .kid
            .ok_or_else(|| AcmeProblem::malformed("revokeCert isteği kid alanı içermeli"))?;

        let accounts_guard = self.accounts.lock().await;
        let account = accounts_guard
            .get_by_kid(&kid)
            .ok_or_else(AcmeProblem::account_does_not_exist)?;
        let thumbprint = account.thumbprint.clone();
        let key = account.key.clone();
        drop(accounts_guard);

        self.consume_nonce(&header.nonce).await?;
        verify_signature(&key, &jws)?;

        let payload = parse_revoke_payload(&jws.payload)?;
        if let Some(reason) = payload.reason {
            validate_revocation_reason(reason)?;
        }
        let certificate_der = decode_base64(&payload.certificate).map_err(|_| {
            AcmeProblem::malformed("certificate değeri base64url olarak çözülemedi")
        })?;

        // Kayıt CA ile birlikte kalıcıdır; hesap da anahtarının izinden tanınır. Böylece
        // yeniden başlatmadan önce verilen sertifika da iptal edilebilir.
        let registry_error = |err: ServerError| {
            AcmeProblem::server_internal(format!("Sertifika kaydına ulaşılamadı: {err}"))
        };
        let record = self
            .ca
            .find(&certificate_der)
            .map_err(registry_error)?
            .ok_or_else(|| AcmeProblem::malformed("Bu sertifikayı bu CA vermedi"))?;
        if record.account_thumbprint != thumbprint {
            return Err(AcmeProblem::unauthorized(
                "Sertifika belirtilen hesapla ilişkili değil",
            ));
        }
        let revoked_at = OffsetDateTime::now_utc();
        if record.revoked
            || !self
                .ca
                .revoke(&certificate_der, revoked_at, payload.reason)
                .map_err(registry_error)?
        {
            return Err(AcmeProblem::already_revoked(
                "Sertifika daha önce iptal edildi",
            ));
        }
        if let Some(stored) = self
            .issued_certificates
            .lock()
            .await
            .values_mut()
            .find(|stored| stored.matches_der(&certificate_der))
        {
            stored.revoked = true;
        }

        info!(%kid, reason = ?payload.reason, "ACME sertifika iptal edildi");

        Ok(RevokeCertOutcome {
            revoked_at,
            reason: payload.reason,
        })
    }

    /// İmzalı iptal listesi; sertifikalar bu adresi taşır.
    pub fn revocation_list(&self) -> Result<Vec<u8>, ServerError> {
        self.ca.revocation_list(OffsetDateTime::now_utc())
    }

    #[must_use]
    pub fn terms_of_service(&self) -> Option<&str> {
        self.terms_of_service.as_deref()
    }
}

impl DirectoryService for AcmeService {
    type Error = Infallible;

    type DirectoryFuture<'a>
        = Ready<Result<AcmeDirectory, Self::Error>>
    where
        Self: 'a;

    fn directory(&self) -> Self::DirectoryFuture<'_> {
        ready(Ok(self.directory_document()))
    }
}

impl NonceService for AcmeService {
    type Error = AcmeProblem;

    type IssueFuture<'a>
        = Pin<Box<dyn Future<Output = Result<String, Self::Error>> + Send + 'a>>
    where
        Self: 'a;

    type ConsumeFuture<'a>
        = Pin<Box<dyn Future<Output = Result<(), Self::Error>> + Send + 'a>>
    where
        Self: 'a;

    fn issue_nonce(&self) -> Self::IssueFuture<'_> {
        Box::pin(async move { Ok(Self::next_nonce(self).await) })
    }

    fn consume_nonce<'a>(&'a self, nonce: &'a str) -> Self::ConsumeFuture<'a> {
        Box::pin(async move { Self::consume_nonce(self, nonce).await })
    }
}

impl AccountService for AcmeService {
    type Error = AcmeProblem;

    type Account = NewAccountOutcome;

    type RegistrationFuture<'a>
        = Pin<Box<dyn Future<Output = Result<Self::Account, Self::Error>> + Send + 'a>>
    where
        Self: 'a;

    type LookupFuture<'a>
        = Pin<Box<dyn Future<Output = Result<Self::Account, Self::Error>> + Send + 'a>>
    where
        Self: 'a;

    fn register_account(&self, jws: AcmeJws) -> Self::RegistrationFuture<'_> {
        Box::pin(async move { Self::handle_new_account(self, jws).await })
    }

    fn query_account<'a>(&'a self, account_id: &'a str, jws: AcmeJws) -> Self::LookupFuture<'a> {
        Box::pin(async move { Self::handle_account_lookup(self, account_id, jws).await })
    }
}

impl OrderService for AcmeService {
    type Error = AcmeProblem;

    type NewOrder = NewOrderOutcome;

    type LookupOrder = OrderLookupOutcome;

    type FinalizeOrder = FinalizeOrderOutcome;

    type RevokeOutcome = RevokeCertOutcome;

    type NewOrderFuture<'a>
        = Pin<Box<dyn Future<Output = Result<Self::NewOrder, Self::Error>> + Send + 'a>>
    where
        Self: 'a;

    type LookupFuture<'a>
        = Pin<Box<dyn Future<Output = Result<Self::LookupOrder, Self::Error>> + Send + 'a>>
    where
        Self: 'a;

    type FinalizeFuture<'a>
        = Pin<Box<dyn Future<Output = Result<Self::FinalizeOrder, Self::Error>> + Send + 'a>>
    where
        Self: 'a;

    type RevokeFuture<'a>
        = Pin<Box<dyn Future<Output = Result<Self::RevokeOutcome, Self::Error>> + Send + 'a>>
    where
        Self: 'a;

    fn create_order(&self, jws: AcmeJws) -> Self::NewOrderFuture<'_> {
        Box::pin(async move { Self::handle_new_order(self, jws).await })
    }

    fn query_order<'a>(&'a self, order_id: &'a str, jws: AcmeJws) -> Self::LookupFuture<'a> {
        Box::pin(async move { Self::handle_order_lookup(self, order_id, jws).await })
    }

    fn finalize_order<'a>(&'a self, order_id: &'a str, jws: AcmeJws) -> Self::FinalizeFuture<'a> {
        Box::pin(async move { Self::handle_finalize_order(self, order_id, jws).await })
    }

    fn revoke_certificate(&self, jws: AcmeJws) -> Self::RevokeFuture<'_> {
        Box::pin(async move { Self::revoke_certificate(self, jws).await })
    }
}

#[derive(Debug, Clone)]
struct AcmeEndpoints {
    base: Url,
    directory: Url,
    new_nonce: Url,
    new_account: Url,
    new_order: Url,
    revoke_cert: Url,
    key_change: Url,
    account_base: Url,
    order_base: Url,
    authz_base: Url,
    challenge_base: Url,
    certificate_base: Url,
    crl: Url,
}

impl AcmeEndpoints {
    fn try_new(base: &Url) -> Result<Self, ParseError> {
        Ok(Self {
            base: base.clone(),
            directory: base.join("acme/directory")?,
            new_nonce: base.join("acme/new-nonce")?,
            new_account: base.join("acme/new-account")?,
            new_order: base.join("acme/new-order")?,
            revoke_cert: base.join("acme/revoke-cert")?,
            key_change: base.join("acme/key-change")?,
            account_base: base.join("acme/account/")?,
            order_base: base.join("acme/order/")?,
            authz_base: base.join("acme/authz/")?,
            challenge_base: base.join("acme/challenge/")?,
            certificate_base: base.join("acme/cert/")?,
            crl: base.join("acme/crl")?,
        })
    }

    fn account_url(&self, id: &str) -> Result<Url, ParseError> {
        self.account_base.join(id)
    }

    fn account_orders_url(&self, id: &str) -> Result<Url, ParseError> {
        self.account_url(id)?.join("orders")
    }

    fn order_url(&self, id: &str) -> Result<Url, ParseError> {
        self.order_base.join(id)
    }

    fn order_finalize_url(&self, id: &str) -> Result<Url, ParseError> {
        self.order_base.join(&format!("{id}/finalize"))
    }

    fn authorization_url(&self, id: &str) -> Result<Url, ParseError> {
        self.authz_base.join(id)
    }

    fn challenge_url(&self, id: &str) -> Result<Url, ParseError> {
        self.challenge_base.join(id)
    }

    fn certificate_url(&self, order_id: &str) -> Result<Url, ParseError> {
        self.certificate_base.join(order_id)
    }
}

/// Aynı anda geçerli olabilecek nonce sayısı. `newNonce` kimlik doğrulaması
/// istemediği için sınırsız birikim belleği tüketirdi; sınır aşılınca en eski
/// nonce geçersiz olur ve istemci `badNonce` yanıtıyla yenisini alır.
const MAX_OUTSTANDING_NONCES: usize = 16_384;

/// Upper bound on stored challenge publications of each type.
const MAX_CHALLENGE_PUBLICATIONS: usize = 1_024;

/// Stores a publication; when the store is full, an earlier one makes room.
///
/// Publications only record what a client announced. Issuance does not read them.
fn store_publication<M>(store: &mut HashMap<String, M>, token: &str, machine: M) {
    if store.len() >= MAX_CHALLENGE_PUBLICATIONS && !store.contains_key(token) {
        if let Some(evicted) = store.keys().next().cloned() {
            store.remove(&evicted);
        }
    }
    store.insert(token.to_owned(), machine);
}

#[derive(Debug, Default)]
struct NonceState {
    minted: HashSet<String>,
    issued_order: VecDeque<String>,
    rng: AunsormNativeRng,
}

impl NonceState {
    fn issue(&mut self) -> String {
        loop {
            let mut bytes = [0_u8; 16];
            self.rng.fill_bytes(&mut bytes);
            let value = URL_SAFE_NO_PAD.encode(bytes);
            if self.minted.insert(value.clone()) {
                self.issued_order.push_back(value.clone());
                while self.issued_order.len() > MAX_OUTSTANDING_NONCES {
                    if let Some(oldest) = self.issued_order.pop_front() {
                        self.minted.remove(&oldest);
                    }
                }
                return value;
            }
        }
    }

    fn consume(&mut self, nonce: &ReplayNonce) -> bool {
        self.minted.remove(nonce.as_str())
    }
}

#[derive(Debug, Default)]
struct AccountStore {
    accounts: HashMap<String, AcmeAccount>,
    by_thumbprint: HashMap<String, String>,
    by_kid: HashMap<String, String>,
}

impl AccountStore {
    fn get_by_thumbprint_mut(&mut self, thumbprint: &str) -> Option<&mut AcmeAccount> {
        let id = self.by_thumbprint.get(thumbprint)?;
        self.accounts.get_mut(id)
    }

    fn get_by_kid(&self, kid: &str) -> Option<&AcmeAccount> {
        let id = self.by_kid.get(kid)?;
        self.accounts.get(id)
    }

    fn insert_new(&mut self, account: AcmeAccount) {
        let thumbprint = account.thumbprint.clone();
        let kid = account.location.clone();
        let id = account.id.clone();
        self.accounts.insert(id.clone(), account);
        self.by_thumbprint.insert(thumbprint, id.clone());
        self.by_kid.insert(kid, id);
    }
}

#[derive(Debug)]
struct AcmeAccount {
    id: String,
    location: String,
    orders_url: String,
    thumbprint: String,
    key: AccountKey,
    contacts: Vec<String>,
    terms_of_service_agreed: bool,
    created_at: OffsetDateTime,
    _external_account_binding: Option<Value>,
}

impl AcmeAccount {
    fn contacts(&self) -> Vec<String> {
        self.contacts.clone()
    }
}

#[derive(Debug)]
struct AcmeOrder {
    id: String,
    account_id: String,
    status: OrderStatus,
    identifiers: Vec<OrderIdentifier>,
    not_before: Option<OffsetDateTime>,
    not_after: Option<OffsetDateTime>,
    expires: OffsetDateTime,
    /// `identifiers` ile aynı sırada, her identifier için bir authorization.
    authorizations: Vec<AcmeAuthorization>,
    finalize: String,
    certificate: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AuthorizationStatus {
    Pending,
    Valid,
    Invalid,
}

impl AuthorizationStatus {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Valid => "valid",
            Self::Invalid => "invalid",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ChallengeKind {
    Http01,
    Dns01,
}

impl ChallengeKind {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Http01 => "http-01",
            Self::Dns01 => "dns-01",
        }
    }
}

/// Kanıtın kabul edilmeme nedeni.
#[derive(Debug, Clone, PartialEq, Eq)]
enum ChallengeError {
    Http01(Http01FetchError),
    DnsUnavailable,
    DnsRecordMissing,
}

impl fmt::Display for ChallengeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Http01(error) => error.fmt(f),
            Self::DnsUnavailable => f.write_str("alan adının DNS sunucusu yanıt vermedi"),
            Self::DnsRecordMissing => {
                f.write_str("_acme-challenge TXT kaydında beklenen değer bulunamadı")
            }
        }
    }
}

#[derive(Debug)]
struct AcmeChallenge {
    kind: ChallengeKind,
    url: String,
    token: String,
    status: AuthorizationStatus,
    validated: Option<OffsetDateTime>,
    error: Option<ChallengeError>,
}

impl AcmeChallenge {
    fn response(&self) -> ChallengeResponse {
        ChallengeResponse {
            ty: self.kind.as_str(),
            url: self.url.clone(),
            status: self.status.as_str(),
            token: self.token.clone(),
            validated: self.validated,
            error: self
                .error
                .as_ref()
                .map(|error| AcmeProblem::validation_failed(error).body()),
        }
    }
}

#[derive(Debug)]
struct AcmeAuthorization {
    url: String,
    wildcard: bool,
    challenges: Vec<AcmeChallenge>,
}

impl AcmeAuthorization {
    /// Sonuçlanan ilk challenge authorization'ın durumunu belirler.
    fn status(&self) -> AuthorizationStatus {
        self.challenges
            .iter()
            .map(|challenge| challenge.status)
            .find(|status| *status != AuthorizationStatus::Pending)
            .unwrap_or(AuthorizationStatus::Pending)
    }

    fn proven_by(&self) -> Option<ChallengeKind> {
        self.challenges
            .iter()
            .find(|challenge| challenge.status == AuthorizationStatus::Valid)
            .map(|challenge| challenge.kind)
    }

    fn challenge(&self, kind: ChallengeKind) -> Result<&AcmeChallenge, AcmeProblem> {
        self.challenges
            .iter()
            .find(|challenge| challenge.kind == kind)
            .ok_or_else(|| AcmeProblem::unauthorized("Challenge bulunamadı"))
    }

    fn challenge_outcome(&self, challenge: &AcmeChallenge) -> ChallengeOutcome {
        ChallengeOutcome {
            response: challenge.response(),
            authorization_url: self.url.clone(),
        }
    }
}

fn is_wildcard(identifier: &OrderIdentifier) -> bool {
    matches!(identifier, OrderIdentifier::Dns(name) if name.starts_with("*."))
}

const DNS_CHALLENGE_SUFFIX: &str = "-dns";

/// http-01 challenge'ı authorization'ın kimliğini taşır, dns-01 bir sonek ekler.
fn challenge_id(authorization_id: &str, kind: ChallengeKind) -> String {
    match kind {
        ChallengeKind::Http01 => authorization_id.to_owned(),
        ChallengeKind::Dns01 => format!("{authorization_id}{DNS_CHALLENGE_SUFFIX}"),
    }
}

fn split_challenge_id(id: &str) -> (&str, ChallengeKind) {
    id.strip_suffix(DNS_CHALLENGE_SUFFIX)
        .map_or((id, ChallengeKind::Http01), |id| (id, ChallengeKind::Dns01))
}

fn authorization_id(order_id: &str, index: usize) -> String {
    format!("{order_id}-{index:02}")
}

fn split_authorization_id(id: &str) -> Option<(&str, usize)> {
    let (order_id, index) = id.rsplit_once('-')?;
    let index = index.parse().ok()?;
    // Aynı kaynağın tek bir yazımı olsun ("-0", "-+0" gibi biçimler kabul edilmez).
    (authorization_id(order_id, index) == id).then_some((order_id, index))
}

fn find_authorization<'a>(
    orders: &'a HashMap<String, AcmeOrder>,
    id: &str,
    kid: &str,
) -> Result<(&'a AcmeOrder, usize), AcmeProblem> {
    split_authorization_id(id)
        .and_then(|(order_id, index)| Some((orders.get(order_id)?, index)))
        .filter(|(order, index)| order.account_id == kid && *index < order.authorizations.len())
        .ok_or_else(|| AcmeProblem::unauthorized("Authorization bulunamadı"))
}

fn random_challenge_token() -> String {
    let mut bytes = [0_u8; 32];
    AunsormNativeRng::new().fill_bytes(&mut bytes);
    URL_SAFE_NO_PAD.encode(bytes)
}

impl AcmeOrder {
    /// Bir doğrulamanın sonucunu işler. Kesinleşmiş bir authorization değişmez.
    fn record_validation(
        &mut self,
        index: usize,
        kind: ChallengeKind,
        result: Result<(), ChallengeError>,
    ) {
        let authorization = &mut self.authorizations[index];
        if authorization.status() != AuthorizationStatus::Pending {
            return;
        }
        let Some(challenge) = authorization
            .challenges
            .iter_mut()
            .find(|challenge| challenge.kind == kind)
        else {
            return;
        };
        match result {
            Ok(()) => {
                challenge.status = AuthorizationStatus::Valid;
                challenge.validated = Some(OffsetDateTime::now_utc());
            }
            Err(error) => {
                warn!(order_id = %self.id, index, method = kind.as_str(), %error, "ACME doğrulaması başarısız");
                challenge.status = AuthorizationStatus::Invalid;
                challenge.error = Some(error);
                self.status = OrderStatus::Invalid;
            }
        }
        if matches!(self.status, OrderStatus::Pending)
            && self
                .authorizations
                .iter()
                .all(|entry| entry.status() == AuthorizationStatus::Valid)
        {
            self.status = OrderStatus::Ready;
        }
    }

    /// Order'ın adları ve her birinin hangi yöntemle kanıtlandığı.
    fn proven_identifiers(&self) -> Result<Vec<(OrderIdentifier, ChallengeKind)>, AcmeProblem> {
        self.identifiers
            .iter()
            .zip(&self.authorizations)
            .map(|(identifier, authorization)| {
                let kind = authorization.proven_by().ok_or_else(|| {
                    AcmeProblem::order_not_ready("Tüm identifier'lar doğrulanmadı")
                })?;
                Ok((identifier.clone(), kind))
            })
            .collect()
    }

    fn authorization_response(&self, index: usize) -> AuthorizationResponse {
        let authorization = &self.authorizations[index];
        let mut identifier = OrderIdentifierBody::from_identifier(&self.identifiers[index]);
        if authorization.wildcard {
            // RFC 8555 §7.1.4: joker işareti addan çıkar, `wildcard` alanında bildirilir.
            identifier.value = identifier.value.trim_start_matches("*.").to_owned();
        }
        AuthorizationResponse {
            identifier,
            status: authorization.status().as_str(),
            expires: self.expires,
            challenges: authorization
                .challenges
                .iter()
                .map(AcmeChallenge::response)
                .collect(),
            wildcard: authorization.wildcard,
        }
    }

    fn to_response(&self) -> OrderResponse {
        OrderResponse {
            status: self.status.as_str(),
            identifiers: self
                .identifiers
                .iter()
                .map(OrderIdentifierBody::from_identifier)
                .collect(),
            authorizations: self
                .authorizations
                .iter()
                .map(|authorization| authorization.url.clone())
                .collect(),
            finalize: self.finalize.clone(),
            expires: self.expires,
            not_before: self.not_before,
            not_after: self.not_after,
            certificate: self.certificate.clone(),
        }
    }
}

#[derive(Debug, Clone)]
struct StoredCertificate {
    leaf_pem: String,
    leaf_der: Vec<u8>,
    issuer_chain: Vec<String>,
    revoked: bool,
}

impl StoredCertificate {
    fn new(leaf_pem: String, leaf_der: Vec<u8>, issuer_pem: String) -> Self {
        Self {
            leaf_pem,
            leaf_der,
            issuer_chain: vec![issuer_pem],
            revoked: false,
        }
    }

    fn as_pem_bundle(&self) -> String {
        let mut bundle = String::new();
        append_pem_block(&mut bundle, &self.leaf_pem);
        for certificate in &self.issuer_chain {
            append_pem_block(&mut bundle, certificate);
        }
        bundle
    }

    fn not_after(&self) -> Result<OffsetDateTime, x509_parser::error::X509Error> {
        let (_, certificate) = X509Certificate::from_der(&self.leaf_der)?;
        Ok(certificate.validity().not_after.to_datetime())
    }

    fn matches_der(&self, candidate: &[u8]) -> bool {
        self.leaf_der == candidate
    }

    const fn is_revoked(&self) -> bool {
        self.revoked
    }
}

fn append_pem_block(target: &mut String, pem: &str) {
    target.push_str(pem);
    if !pem.ends_with('\n') {
        target.push('\n');
    }
}

pub(crate) fn random_serial_number() -> SerialNumber {
    let mut bytes = [0_u8; 16];
    let mut rng = AunsormNativeRng::new();
    rng.fill_bytes(&mut bytes);
    SerialNumber::from(bytes.to_vec())
}

#[derive(Debug, Clone, Copy)]
enum OrderStatus {
    /// Doğrulanmamış identifier var.
    Pending,
    /// Tüm identifier'lar doğrulandı; CSR bekleniyor.
    Ready,
    Valid,
    /// Bir doğrulama başarısız oldu.
    Invalid,
}

impl OrderStatus {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Ready => "ready",
            Self::Valid => "valid",
            Self::Invalid => "invalid",
        }
    }
}

#[derive(Debug, Clone)]
enum AccountKey {
    Ed25519(Ed25519VerifyingKey),
    Es256(P256VerifyingKey),
    Rs256(RsaVerifyingKey<Sha256>),
}

impl AccountKey {
    fn verify(&self, signing_input: &[u8], signature_b64: &str) -> Result<(), AcmeProblem> {
        let signature_bytes = decode_base64(signature_b64)
            .map_err(|_| AcmeProblem::bad_signature("İmza base64 olarak çözülemedi"))?;
        match self {
            Self::Ed25519(key) => {
                let signature = Ed25519Signature::try_from(signature_bytes.as_slice())
                    .map_err(|_| AcmeProblem::bad_signature("Ed25519 imzası ayrıştırılamadı"))?;
                key.verify_strict(signing_input, &signature)
                    .map_err(|_| AcmeProblem::bad_signature("Ed25519 imzası doğrulanamadı"))
            }
            Self::Es256(key) => {
                let signature = P256Signature::from_der(&signature_bytes).map_err(|_| {
                    AcmeProblem::bad_signature("ES256 imzası DER olarak ayrıştırılamadı")
                })?;
                key.verify(signing_input, &signature)
                    .map_err(|_| AcmeProblem::bad_signature("ES256 imzası doğrulanamadı"))
            }
            Self::Rs256(key) => {
                let signature = RsaSignature::try_from(signature_bytes.as_slice())
                    .map_err(|_| AcmeProblem::bad_signature("RS256 imzası ayrıştırılamadı"))?;
                key.verify(signing_input, &signature)
                    .map_err(|_| AcmeProblem::bad_signature("RS256 imzası doğrulanamadı"))
            }
        }
    }
}

#[derive(Debug)]
pub struct NewAccountOutcome {
    pub response: AccountResponse,
    pub location: String,
    pub status: StatusCode,
    pub link_terms: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct AccountResponse {
    status: &'static str,
    contact: Vec<String>,
    orders: String,
    #[serde(rename = "termsOfServiceAgreed")]
    terms_of_service_agreed: bool,
    kid: String,
    #[serde(rename = "createdAt", with = "time::serde::rfc3339")]
    created_at: OffsetDateTime,
}

impl AccountResponse {
    fn from_account(account: &AcmeAccount) -> Self {
        Self {
            status: "valid",
            contact: account.contacts(),
            orders: account.orders_url.clone(),
            terms_of_service_agreed: account.terms_of_service_agreed,
            kid: account.location.clone(),
            created_at: account.created_at,
        }
    }
}

#[derive(Debug)]
pub struct NewOrderOutcome {
    pub response: OrderResponse,
    pub location: String,
}

#[derive(Debug)]
pub struct OrderLookupOutcome {
    pub response: OrderResponse,
    pub location: String,
}

#[derive(Debug)]
pub struct FinalizeOrderOutcome {
    pub response: OrderResponse,
    pub location: String,
}

#[derive(Debug)]
pub struct ChallengeOutcome {
    pub response: ChallengeResponse,
    pub authorization_url: String,
}

#[derive(Debug, Serialize)]
pub struct AuthorizationResponse {
    identifier: OrderIdentifierBody,
    status: &'static str,
    #[serde(with = "time::serde::rfc3339")]
    expires: OffsetDateTime,
    challenges: Vec<ChallengeResponse>,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    wildcard: bool,
}

#[derive(Debug, Serialize)]
pub struct ChallengeResponse {
    #[serde(rename = "type")]
    ty: &'static str,
    url: String,
    status: &'static str,
    token: String,
    #[serde(
        skip_serializing_if = "Option::is_none",
        with = "time::serde::rfc3339::option"
    )]
    validated: Option<OffsetDateTime>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<ProblemBody>,
}

#[derive(Debug)]
pub struct RevokeCertOutcome {
    pub revoked_at: OffsetDateTime,
    pub reason: Option<u8>,
}

#[derive(Debug, Serialize)]
pub struct OrderResponse {
    status: &'static str,
    identifiers: Vec<OrderIdentifierBody>,
    authorizations: Vec<String>,
    finalize: String,
    #[serde(with = "time::serde::rfc3339")]
    expires: OffsetDateTime,
    #[serde(
        rename = "notBefore",
        skip_serializing_if = "Option::is_none",
        with = "time::serde::rfc3339::option"
    )]
    not_before: Option<OffsetDateTime>,
    #[serde(
        rename = "notAfter",
        skip_serializing_if = "Option::is_none",
        with = "time::serde::rfc3339::option"
    )]
    not_after: Option<OffsetDateTime>,
    #[serde(skip_serializing_if = "Option::is_none")]
    certificate: Option<String>,
}

#[derive(Debug, Serialize)]
struct OrderIdentifierBody {
    #[serde(rename = "type")]
    ty: &'static str,
    value: String,
}

impl OrderIdentifierBody {
    fn from_identifier(identifier: &OrderIdentifier) -> Self {
        let ty = match identifier.kind() {
            IdentifierKind::Dns => "dns",
            IdentifierKind::Ip => "ip",
        };
        Self {
            ty,
            value: identifier.value().into_owned(),
        }
    }
}

#[derive(Debug)]
pub struct AcmeProblem {
    status: StatusCode,
    problem_type: &'static str,
    detail: String,
}

impl AcmeProblem {
    fn new(status: StatusCode, problem_type: &'static str, detail: impl Into<String>) -> Self {
        Self {
            status,
            problem_type,
            detail: detail.into(),
        }
    }

    #[must_use]
    pub const fn status(&self) -> StatusCode {
        self.status
    }

    #[must_use]
    pub fn body(&self) -> ProblemBody {
        ProblemBody {
            problem_type: self.problem_type,
            detail: self.detail.clone(),
            status: self.status.as_u16(),
        }
    }

    pub fn bad_nonce() -> Self {
        Self::new(
            StatusCode::BAD_REQUEST,
            "urn:ietf:params:acme:error:badNonce",
            "Replay-Nonce değeri geçersiz veya daha önce kullanıldı",
        )
    }

    fn bad_signature(detail: impl Into<String>) -> Self {
        Self::new(
            StatusCode::BAD_REQUEST,
            "urn:ietf:params:acme:error:badSignature",
            detail,
        )
    }

    fn bad_signature_algorithm(detail: impl Into<String>) -> Self {
        Self::new(
            StatusCode::BAD_REQUEST,
            "urn:ietf:params:acme:error:badSignatureAlgorithm",
            detail,
        )
    }

    pub(crate) fn malformed(detail: impl Into<String>) -> Self {
        Self::new(
            StatusCode::BAD_REQUEST,
            "urn:ietf:params:acme:error:malformed",
            detail,
        )
    }

    fn invalid_contact(detail: impl Into<String>) -> Self {
        Self::new(
            StatusCode::BAD_REQUEST,
            "urn:ietf:params:acme:error:invalidContact",
            detail,
        )
    }

    fn account_does_not_exist() -> Self {
        Self::new(
            StatusCode::BAD_REQUEST,
            "urn:ietf:params:acme:error:accountDoesNotExist",
            "Belirtilen hesap mevcut değil",
        )
    }

    fn unauthorized(detail: impl Into<String>) -> Self {
        Self::new(
            StatusCode::UNAUTHORIZED,
            "urn:ietf:params:acme:error:unauthorized",
            detail,
        )
    }

    fn order_not_ready(detail: impl Into<String>) -> Self {
        Self::new(
            StatusCode::NOT_FOUND,
            "urn:ietf:params:acme:error:orderNotReady",
            detail,
        )
    }

    /// Doğrulaması tamamlanmamış order'ın finalize isteği (RFC 8555 §7.4).
    fn order_not_validated(detail: impl Into<String>) -> Self {
        Self::new(
            StatusCode::FORBIDDEN,
            "urn:ietf:params:acme:error:orderNotReady",
            detail,
        )
    }

    fn rate_limited(detail: impl Into<String>) -> Self {
        Self::new(
            StatusCode::TOO_MANY_REQUESTS,
            "urn:ietf:params:acme:error:rateLimited",
            detail,
        )
    }

    fn ca_unavailable() -> Self {
        Self::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "urn:ietf:params:acme:error:serverInternal",
            "Bu sunucuda kalıcı CA kurulu değil (AUNSORM_ACME_CA_DIR); sertifika verilmiyor",
        )
    }

    fn caa_forbids(name: &str) -> Self {
        Self::new(
            StatusCode::FORBIDDEN,
            "urn:ietf:params:acme:error:caa",
            format!("{name} için CAA kayıtları bu CA'ya izin vermiyor"),
        )
    }

    fn caa_unknown(name: &str, error: DnsLookupError) -> Self {
        Self::new(
            StatusCode::FORBIDDEN,
            "urn:ietf:params:acme:error:caa",
            format!("{name} için CAA kayıtları okunamadı: {error}"),
        )
    }

    fn validation_failed(error: &ChallengeError) -> Self {
        let problem_type = match error {
            ChallengeError::Http01(Http01FetchError::Refused(_)) => {
                "urn:ietf:params:acme:error:rejectedIdentifier"
            }
            ChallengeError::Http01(Http01FetchError::Unreachable) => {
                "urn:ietf:params:acme:error:connection"
            }
            ChallengeError::Http01(Http01FetchError::UnexpectedContent)
            | ChallengeError::DnsRecordMissing => "urn:ietf:params:acme:error:incorrectResponse",
            ChallengeError::DnsUnavailable => "urn:ietf:params:acme:error:dns",
        };
        Self::new(StatusCode::FORBIDDEN, problem_type, error.to_string())
    }

    fn already_revoked(detail: impl Into<String>) -> Self {
        Self::new(
            StatusCode::OK,
            "urn:ietf:params:acme:error:alreadyRevoked",
            detail,
        )
    }

    pub(crate) fn server_internal(detail: impl Into<String>) -> Self {
        Self::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "urn:ietf:params:acme:error:serverInternal",
            detail,
        )
    }
}

#[derive(Debug, Serialize)]
pub struct ProblemBody {
    #[serde(rename = "type")]
    problem_type: &'static str,
    detail: String,
    status: u16,
}

#[derive(Debug, Deserialize)]
struct ProtectedHeader {
    alg: String,
    nonce: String,
    url: String,
    #[serde(default)]
    kid: Option<String>,
    #[serde(default)]
    jwk: Option<Value>,
}

#[derive(Debug, Deserialize)]
struct IncomingNewAccountPayload {
    #[serde(default)]
    contact: Vec<String>,
    #[serde(rename = "termsOfServiceAgreed", default)]
    terms_of_service_agreed: bool,
    #[serde(rename = "onlyReturnExisting", default)]
    only_return_existing: bool,
    #[serde(rename = "externalAccountBinding")]
    external_account_binding: Option<Value>,
}

#[derive(Debug, Deserialize)]
struct IncomingNewOrderPayload {
    identifiers: Vec<IdentifierPayload>,
    #[serde(rename = "notBefore", default, with = "time::serde::rfc3339::option")]
    not_before: Option<OffsetDateTime>,
    #[serde(rename = "notAfter", default, with = "time::serde::rfc3339::option")]
    not_after: Option<OffsetDateTime>,
}

#[derive(Debug, Deserialize)]
struct IdentifierPayload {
    #[serde(rename = "type")]
    ty: String,
    value: String,
}

#[derive(Debug, Deserialize)]
struct IncomingFinalizePayload {
    csr: String,
}

#[derive(Debug, Deserialize)]
struct IncomingRevokePayload {
    certificate: String,
    #[serde(default)]
    reason: Option<u8>,
}

#[derive(Debug, Deserialize)]
struct OkpJwk {
    kty: String,
    crv: String,
    x: String,
}

#[derive(Debug, Deserialize)]
struct EcJwk {
    kty: String,
    crv: String,
    x: String,
    y: String,
}

#[derive(Debug, Deserialize)]
struct RsaJwk {
    kty: String,
    n: String,
    e: String,
}

fn parse_protected_header(encoded: &str) -> Result<ProtectedHeader, AcmeProblem> {
    let bytes = decode_base64(encoded)
        .map_err(|_| AcmeProblem::malformed("protected header base64 olarak çözülemedi"))?;
    serde_json::from_slice(&bytes).map_err(|err| {
        AcmeProblem::malformed(format!("protected header JSON ayrıştırılamadı: {err}"))
    })
}

fn parse_new_account_payload(encoded: &str) -> Result<IncomingNewAccountPayload, AcmeProblem> {
    let bytes =
        decode_base64(encoded).map_err(|_| AcmeProblem::malformed("payload base64 çözülemedi"))?;
    serde_json::from_slice(&bytes).map_err(|err| {
        AcmeProblem::malformed(format!("newAccount payload JSON ayrıştırılamadı: {err}"))
    })
}

fn parse_new_order_payload(encoded: &str) -> Result<IncomingNewOrderPayload, AcmeProblem> {
    let bytes =
        decode_base64(encoded).map_err(|_| AcmeProblem::malformed("payload base64 çözülemedi"))?;
    serde_json::from_slice(&bytes).map_err(|err| {
        AcmeProblem::malformed(format!("newOrder payload JSON ayrıştırılamadı: {err}"))
    })
}

fn parse_finalize_payload(encoded: &str) -> Result<IncomingFinalizePayload, AcmeProblem> {
    let bytes =
        decode_base64(encoded).map_err(|_| AcmeProblem::malformed("payload base64 çözülemedi"))?;
    serde_json::from_slice(&bytes).map_err(|err| {
        AcmeProblem::malformed(format!("finalize payload JSON ayrıştırılamadı: {err}"))
    })
}

fn parse_revoke_payload(encoded: &str) -> Result<IncomingRevokePayload, AcmeProblem> {
    let bytes =
        decode_base64(encoded).map_err(|_| AcmeProblem::malformed("payload base64 çözülemedi"))?;
    serde_json::from_slice(&bytes).map_err(|err| {
        AcmeProblem::malformed(format!("revokeCert payload JSON ayrıştırılamadı: {err}"))
    })
}

fn ensure_post_as_get_payload(payload: &str) -> Result<(), AcmeProblem> {
    if payload.is_empty() {
        return Ok(());
    }

    let decoded = decode_base64(payload).map_err(|_| {
        AcmeProblem::malformed("POST-as-GET isteği payload base64 olarak çözülemedi")
    })?;
    if decoded.is_empty() {
        return Ok(());
    }
    let trimmed: Vec<u8> = decoded
        .into_iter()
        .filter(|byte| !byte.is_ascii_whitespace())
        .collect();
    if trimmed.is_empty() || trimmed == b"{}" {
        return Ok(());
    }

    Err(AcmeProblem::malformed(
        "POST-as-GET isteği boş payload içermelidir",
    ))
}

fn validate_revocation_reason(reason: u8) -> Result<(), AcmeProblem> {
    if reason <= 10 {
        Ok(())
    } else {
        Err(AcmeProblem::malformed(
            "revokeCert reason değeri 0 ile 10 arasında olmalıdır",
        ))
    }
}

fn normalize_contacts(values: &[String]) -> Result<Vec<String>, AcmeProblem> {
    values
        .iter()
        .map(|value| {
            AccountContact::from_uri(value)
                .map(|contact| contact.uri().to_owned())
                .map_err(|err| {
                    AcmeProblem::invalid_contact(format!("Geçersiz iletişim girdisi: {err}"))
                })
        })
        .collect()
}

fn convert_identifiers(payload: &[IdentifierPayload]) -> Result<Vec<OrderIdentifier>, AcmeProblem> {
    if payload.is_empty() {
        return Err(AcmeProblem::malformed(
            "newOrder isteği en az bir identifier içermelidir",
        ));
    }
    if payload.len() > MAX_ORDER_IDENTIFIERS {
        return Err(AcmeProblem::malformed(format!(
            "newOrder isteği en fazla {MAX_ORDER_IDENTIFIERS} identifier içerebilir"
        )));
    }

    payload
        .iter()
        .map(|identifier| match identifier.ty.as_str() {
            "dns" => OrderIdentifier::dns(&identifier.value).map_err(|err| match err {
                OrderIdentifierError::EmptyDns => {
                    AcmeProblem::malformed("DNS identifier değeri boş olamaz")
                }
                OrderIdentifierError::InvalidDns { value } => {
                    AcmeProblem::malformed(format!("DNS identifier değeri geçersiz: {value}"))
                }
                OrderIdentifierError::InvalidIp { .. } => {
                    AcmeProblem::malformed("DNS identifier IP adresi olamaz")
                }
            }),
            "ip" => OrderIdentifier::ip(&identifier.value).map_err(|err| {
                AcmeProblem::malformed(format!("IP identifier değeri ayrıştırılamadı: {err}"))
            }),
            other => Err(AcmeProblem::malformed(format!(
                "Desteklenmeyen identifier türü: {other}"
            ))),
        })
        .collect()
}

#[derive(Default)]
struct CsrIdentifiers {
    dns: HashSet<String>,
    ips: HashSet<IpAddr>,
}

fn collect_csr_identifiers(
    csr: &X509CertificationRequest<'_>,
) -> Result<CsrIdentifiers, AcmeProblem> {
    let mut identifiers = CsrIdentifiers::default();
    let mut saw_san = false;
    if let Some(extensions) = csr.requested_extensions() {
        for extension in extensions {
            if let ParsedExtension::SubjectAlternativeName(san) = extension {
                saw_san = true;
                for general in &san.general_names {
                    match general {
                        GeneralName::DNSName(value) => {
                            identifiers.dns.insert(normalize_dns_name(value));
                        }
                        GeneralName::IPAddress(raw) => {
                            let ip = parse_csr_ip_address(raw)?;
                            identifiers.ips.insert(ip);
                        }
                        _ => {
                            return Err(AcmeProblem::malformed(
                                "CSR SubjectAltName yalnız DNS ve IP girdileri içerebilir",
                            ));
                        }
                    }
                }
            }
        }
    }

    if !saw_san {
        return Err(AcmeProblem::malformed(
            "CSR SubjectAltName uzantısı içermeli",
        ));
    }

    Ok(identifiers)
}

fn ensure_identifiers_covered(
    csr_identifiers: &CsrIdentifiers,
    order_identifiers: &[OrderIdentifier],
) -> Result<(), AcmeProblem> {
    for identifier in order_identifiers {
        match identifier {
            OrderIdentifier::Dns(value) => {
                if !csr_identifiers.dns.contains(value.as_str()) {
                    return Err(AcmeProblem::malformed(format!(
                        "CSR SubjectAltName {value} değerini içermiyor"
                    )));
                }
            }
            OrderIdentifier::Ip(addr) => {
                if !csr_identifiers.ips.contains(addr) {
                    return Err(AcmeProblem::malformed(format!(
                        "CSR SubjectAltName IP {addr} değerini içermiyor"
                    )));
                }
            }
        }
    }

    // RFC 8555 §7.4: CSR, order ile birebir aynı identifier kümesini taşımalıdır.
    let extra_dns = csr_identifiers.dns.iter().find(|name| {
        !order_identifiers
            .iter()
            .any(|identifier| matches!(identifier, OrderIdentifier::Dns(value) if value == *name))
    });
    if let Some(name) = extra_dns {
        return Err(AcmeProblem::malformed(format!(
            "CSR, order kapsamında olmayan {name} adını içeriyor"
        )));
    }
    let extra_ip = csr_identifiers.ips.iter().find(|address| {
        !order_identifiers
            .iter()
            .any(|identifier| matches!(identifier, OrderIdentifier::Ip(value) if value == *address))
    });
    if let Some(address) = extra_ip {
        return Err(AcmeProblem::malformed(format!(
            "CSR, order kapsamında olmayan {address} adresini içeriyor"
        )));
    }

    Ok(())
}

/// X.520 `ub-common-name`: commonName en fazla 64 karakter olabilir.
const MAX_COMMON_NAME_BYTES: usize = 64;
/// Verilen sertifikaların en uzun ömrü.
const MAX_CERTIFICATE_LIFETIME: Duration = Duration::days(90);
/// Saat kaymasını karşılamak için izin verilen geriye tarihleme.
const MAX_CERTIFICATE_BACKDATE: Duration = Duration::hours(1);

/// İstenen geçerlilik aralığını politika sınırlarına oturtur.
///
/// İstemci `notBefore`/`notAfter` değerlerini kendisi seçer; sınır olmadan onlarca
/// yıllık ya da geçmişe tarihli sertifika isteyebilirdi.
fn effective_validity(
    now: OffsetDateTime,
    not_before: Option<OffsetDateTime>,
    not_after: Option<OffsetDateTime>,
) -> Result<(OffsetDateTime, OffsetDateTime), AcmeProblem> {
    let earliest = now - MAX_CERTIFICATE_BACKDATE;
    let latest = now + MAX_CERTIFICATE_LIFETIME;
    let start = not_before.map_or(earliest, |value| value.max(earliest));
    let end = not_after.map_or(latest, |value| value.min(latest));
    if end <= start {
        return Err(AcmeProblem::malformed(
            "İstenen geçerlilik aralığı izin verilen sınırların dışında",
        ));
    }
    Ok((start, end))
}

fn normalize_dns_name(value: &str) -> String {
    let trimmed = value.trim().trim_end_matches('.');
    trimmed.to_ascii_lowercase()
}

fn parse_csr_ip_address(bytes: &[u8]) -> Result<IpAddr, AcmeProblem> {
    match bytes.len() {
        4 => Ok(IpAddr::V4(Ipv4Addr::new(
            bytes[0], bytes[1], bytes[2], bytes[3],
        ))),
        16 => {
            let mut raw = [0_u8; 16];
            raw.copy_from_slice(bytes);
            Ok(IpAddr::V6(Ipv6Addr::from(raw)))
        }
        _ => Err(AcmeProblem::malformed(
            "CSR SubjectAltName IPAddress alanı 4 veya 16 bayt olmalıdır",
        )),
    }
}

fn parse_account_key(alg: &str, jwk: Value) -> Result<(AccountKey, String), AcmeProblem> {
    match alg {
        "EdDSA" => {
            let jwk: OkpJwk = serde_json::from_value(jwk).map_err(|err| {
                AcmeProblem::bad_signature_algorithm(format!("Ed25519 JWK ayrıştırılamadı: {err}"))
            })?;
            if jwk.kty != "OKP" || jwk.crv != "Ed25519" {
                return Err(AcmeProblem::bad_signature_algorithm(
                    "Ed25519 JWK bekleniyordu",
                ));
            }
            let key_bytes = decode_base64(&jwk.x).map_err(|_| {
                AcmeProblem::bad_signature_algorithm(
                    "Ed25519 JWK x alanı base64url olarak çözülemedi",
                )
            })?;
            let bytes: [u8; 32] = key_bytes.as_slice().try_into().map_err(|_| {
                AcmeProblem::bad_signature_algorithm("Ed25519 anahtar uzunluğu 32 bayt olmalı")
            })?;
            let verifying = Ed25519VerifyingKey::from_bytes(&bytes)
                .map_err(|_| AcmeProblem::bad_signature_algorithm("Ed25519 anahtarı geçersiz"))?;
            let thumbprint = compute_thumbprint(&[
                ("crv", jwk.crv.as_str()),
                ("kty", jwk.kty.as_str()),
                ("x", jwk.x.as_str()),
            ]);
            Ok((AccountKey::Ed25519(verifying), thumbprint))
        }
        "ES256" => {
            let jwk: EcJwk = serde_json::from_value(jwk).map_err(|err| {
                AcmeProblem::bad_signature_algorithm(format!("ES256 JWK ayrıştırılamadı: {err}"))
            })?;
            if jwk.kty != "EC" || jwk.crv != "P-256" {
                return Err(AcmeProblem::bad_signature_algorithm(
                    "ES256 JWK bekleniyordu",
                ));
            }
            let x = decode_base64(&jwk.x).map_err(|_| {
                AcmeProblem::bad_signature_algorithm("ES256 JWK x alanı çözülemedi")
            })?;
            let y = decode_base64(&jwk.y).map_err(|_| {
                AcmeProblem::bad_signature_algorithm("ES256 JWK y alanı çözülemedi")
            })?;
            if x.len() != 32 || y.len() != 32 {
                return Err(AcmeProblem::bad_signature_algorithm(
                    "ES256 koordinat uzunluğu 32 bayt olmalı",
                ));
            }
            let mut sec1 = Vec::with_capacity(1 + x.len() + y.len());
            sec1.push(0x04);
            sec1.extend_from_slice(&x);
            sec1.extend_from_slice(&y);
            let verifying = P256VerifyingKey::from_sec1_bytes(&sec1).map_err(|_| {
                AcmeProblem::bad_signature_algorithm("ES256 anahtarı doğrulanamadı")
            })?;
            let thumbprint = compute_thumbprint(&[
                ("crv", jwk.crv.as_str()),
                ("kty", jwk.kty.as_str()),
                ("x", jwk.x.as_str()),
                ("y", jwk.y.as_str()),
            ]);
            Ok((AccountKey::Es256(verifying), thumbprint))
        }
        "RS256" => {
            let jwk: RsaJwk = serde_json::from_value(jwk).map_err(|err| {
                AcmeProblem::bad_signature_algorithm(format!("RS256 JWK ayrıştırılamadı: {err}"))
            })?;
            if jwk.kty != "RSA" {
                return Err(AcmeProblem::bad_signature_algorithm("RSA JWK bekleniyordu"));
            }
            let n = decode_base64(&jwk.n).map_err(|_| {
                AcmeProblem::bad_signature_algorithm("RSA modülü base64 çözülemedi")
            })?;
            let e = decode_base64(&jwk.e)
                .map_err(|_| AcmeProblem::bad_signature_algorithm("RSA üssü base64 çözülemedi"))?;
            let modulus = BigUint::from_bytes_be(&n);
            let exponent = BigUint::from_bytes_be(&e);
            let public = RsaPublicKey::new(modulus, exponent).map_err(|err| {
                AcmeProblem::bad_signature_algorithm(format!("RSA anahtarı geçersiz: {err}"))
            })?;
            let verifying = RsaVerifyingKey::<Sha256>::new(public);
            let thumbprint = compute_thumbprint(&[
                ("e", jwk.e.as_str()),
                ("kty", jwk.kty.as_str()),
                ("n", jwk.n.as_str()),
            ]);
            Ok((AccountKey::Rs256(verifying), thumbprint))
        }
        other => Err(AcmeProblem::bad_signature_algorithm(format!(
            "Desteklenmeyen imza algoritması: {other}"
        ))),
    }
}

fn verify_signature(key: &AccountKey, jws: &AcmeJws) -> Result<(), AcmeProblem> {
    let signing_input = format!("{}.{}", jws.protected, jws.payload);
    key.verify(signing_input.as_bytes(), &jws.signature)
}

fn compute_thumbprint(entries: &[(&str, &str)]) -> String {
    let mut sorted = entries.to_vec();
    sorted.sort_unstable_by(|lhs, rhs| lhs.0.cmp(rhs.0));
    let mut serialized = String::from("{");
    for (index, (name, value)) in sorted.iter().enumerate() {
        if index > 0 {
            serialized.push(',');
        }
        serialized.push('"');
        serialized.push_str(name);
        serialized.push_str("\":\"");
        serialized.push_str(value);
        serialized.push('"');
    }
    serialized.push('}');
    let digest = Sha256::digest(serialized.as_bytes());
    URL_SAFE_NO_PAD.encode(digest)
}

fn decode_base64(value: &str) -> Result<Vec<u8>, base64::DecodeError> {
    URL_SAFE_NO_PAD.decode(value)
}

#[cfg(test)]
mod tests {
    use super::{
        effective_validity, store_publication, NonceState, MAX_CHALLENGE_PUBLICATIONS,
        MAX_OUTSTANDING_NONCES,
    };
    use aunsorm_acme::ReplayNonce;
    use std::collections::HashMap;
    use time::{Duration, OffsetDateTime};

    #[test]
    fn stored_challenge_publications_are_bounded() {
        let mut store = HashMap::new();
        for index in 0..=MAX_CHALLENGE_PUBLICATIONS {
            store_publication(&mut store, &format!("token-{index}"), index);
        }
        assert_eq!(store.len(), MAX_CHALLENGE_PUBLICATIONS);
        // The newest one is always kept, and updating it evicts nothing.
        let newest = format!("token-{MAX_CHALLENGE_PUBLICATIONS}");
        store_publication(&mut store, &newest, 0);
        assert_eq!(store.len(), MAX_CHALLENGE_PUBLICATIONS);
        assert_eq!(store[&newest], 0);
    }

    #[test]
    fn outstanding_nonces_are_bounded_and_the_oldest_expire_first() {
        let mut state = NonceState::default();
        let first = state.issue();
        let second = state.issue();
        for _ in 2..MAX_OUTSTANDING_NONCES {
            state.issue();
        }
        assert_eq!(state.minted.len(), MAX_OUTSTANDING_NONCES);

        let newest = state.issue();
        assert_eq!(state.minted.len(), MAX_OUTSTANDING_NONCES);
        assert_eq!(state.issued_order.len(), MAX_OUTSTANDING_NONCES);
        assert!(!state.consume(&ReplayNonce::parse(first).expect("nonce")));
        assert!(state.consume(&ReplayNonce::parse(second.clone()).expect("nonce")));
        assert!(!state.consume(&ReplayNonce::parse(second).expect("nonce")));
        assert!(state.consume(&ReplayNonce::parse(newest).expect("nonce")));
    }

    #[test]
    fn validity_is_clamped_to_policy() {
        let now = OffsetDateTime::now_utc();
        let (start, end) = effective_validity(now, None, None).expect("defaults");
        assert_eq!(start, now - Duration::hours(1));
        assert_eq!(end, now + Duration::days(90));

        let (start, end) = effective_validity(
            now,
            Some(now - Duration::days(3650)),
            Some(now + Duration::days(3650)),
        )
        .expect("clamped");
        assert_eq!(start, now - Duration::hours(1));
        assert_eq!(end, now + Duration::days(90));

        let (start, end) = effective_validity(
            now,
            Some(now + Duration::days(1)),
            Some(now + Duration::days(30)),
        )
        .expect("inside policy");
        assert_eq!(start, now + Duration::days(1));
        assert_eq!(end, now + Duration::days(30));

        assert!(effective_validity(now, None, Some(now - Duration::days(1))).is_err());
        assert!(effective_validity(now, Some(now + Duration::days(91)), None).is_err());
    }
}
