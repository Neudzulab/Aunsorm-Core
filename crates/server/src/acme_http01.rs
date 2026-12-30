//! ACME HTTP-01 doğrulamasında alan adının sunucusundan sayfa okuma (RFC 8555 §8.3).
//!
//! Adresi istemci seçer; bu yüzden istek `egress` denetiminden geçer: yalnız genel
//! adreslere bağlanılır, her yönlendirme yeniden denetlenir ve okunan içerik istemciye
//! geri verilmez.

use std::fmt;
use std::time::Duration;

use aunsorm_acme::OrderIdentifier;
use url::Url;

use crate::egress::{resolve_public_target, EgressError};

/// Yönlendirmeler dahil tüm doğrulamanın süresi.
const TIMEOUT: Duration = Duration::from_secs(10);
const MAX_REDIRECTS: usize = 5;
/// Beklenen gövde yaklaşık 90 bayttır; fazlası zaten eşleşmez.
const MAX_BODY_BYTES: usize = 1024;

/// Özel ağdaki adresleri doğrulamaya açan ortam değişkeni.
const ALLOW_PRIVATE_ENV: &str = "AUNSORM_ACME_ALLOW_PRIVATE_TARGETS";

/// Sayfanın okunamama veya kabul edilmeme nedeni.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Http01FetchError {
    /// Hedef adres politikaya uymuyor.
    Refused(EgressError),
    /// Sunucuya ulaşılamadı ya da süre doldu.
    Unreachable,
    /// Yanıt beklenen key-authorization değerini taşımıyor.
    UnexpectedContent,
}

impl fmt::Display for Http01FetchError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            // Çözümlenen adres istemciye söylenmez; iç ağın haritasını çıkarmaya yarardı.
            Self::Refused(EgressError::ForbiddenAddress(_)) => {
                f.write_str("alan adı genel olmayan bir adrese çözümleniyor")
            }
            Self::Refused(error) => write!(f, "hedef kabul edilmedi: {error}"),
            Self::Unreachable => {
                f.write_str("alan adının sunucusuna 80 numaralı porttan ulaşılamadı")
            }
            Self::UnexpectedContent => {
                f.write_str("sunulan içerik beklenen key-authorization değeri değil")
            }
        }
    }
}

/// Özel ağ adreslerine izin verilip verilmediğini ortamdan okur; varsayılan hayır.
pub fn private_targets_allowed() -> bool {
    std::env::var(ALLOW_PRIVATE_ENV)
        .is_ok_and(|value| matches!(value.trim().to_ascii_lowercase().as_str(), "1" | "true"))
}

/// Challenge sayfasının adresi. Port her zaman 80'dir.
pub fn challenge_page_url(identifier: &OrderIdentifier, resource_path: &str) -> String {
    match identifier {
        OrderIdentifier::Ip(std::net::IpAddr::V6(address)) => {
            format!("http://[{address}]{resource_path}")
        }
        other => format!("http://{}{resource_path}", other.value()),
    }
}

/// Sayfayı okur; en çok [`MAX_REDIRECTS`] yönlendirme izler.
#[cfg_attr(test, allow(dead_code))]
pub async fn fetch(url: &str, allow_private: bool) -> Result<String, Http01FetchError> {
    tokio::time::timeout(TIMEOUT, follow(url, allow_private))
        .await
        .map_err(|_| Http01FetchError::Unreachable)?
}

async fn follow(url: &str, allow_private: bool) -> Result<String, Http01FetchError> {
    let mut next = url.to_owned();
    for _ in 0..=MAX_REDIRECTS {
        let mut response = request(&next, allow_private).await?;
        if response.status().is_redirection() {
            next = redirect_target(&response, allow_private)?;
            continue;
        }
        if response.status() != reqwest::StatusCode::OK {
            return Err(Http01FetchError::UnexpectedContent);
        }
        let mut body = Vec::new();
        while let Some(chunk) = response
            .chunk()
            .await
            .map_err(|_| Http01FetchError::Unreachable)?
        {
            if body.len() + chunk.len() > MAX_BODY_BYTES {
                return Err(Http01FetchError::UnexpectedContent);
            }
            body.extend_from_slice(&chunk);
        }
        return String::from_utf8(body).map_err(|_| Http01FetchError::UnexpectedContent);
    }
    Err(Http01FetchError::UnexpectedContent)
}

async fn request(url: &str, allow_private: bool) -> Result<reqwest::Response, Http01FetchError> {
    // Ortamdaki vekil kullanılmaz: vekil adı kendisi çözümler ve denetimi atlatırdı.
    let mut builder = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none());
    let target = if allow_private {
        Url::parse(url).map_err(|_| Http01FetchError::Refused(EgressError::InvalidUrl))?
    } else {
        let target = resolve_public_target(url)
            .await
            .map_err(|error| match error {
                EgressError::UnresolvedHost => Http01FetchError::Unreachable,
                other => Http01FetchError::Refused(other),
            })?;
        if let Some((domain, addresses)) = &target.pinned {
            builder = builder.resolve_to_addrs(domain, addresses);
        }
        target.url
    };
    builder
        .build()
        .map_err(|_| Http01FetchError::Unreachable)?
        .get(target)
        .send()
        .await
        .map_err(|_| Http01FetchError::Unreachable)
}

/// Yönlendirme yalnız `http`/`https` ve standart portlara izlenir; adresi bir sonraki
/// istekte yeniden denetlenir.
fn redirect_target(
    response: &reqwest::Response,
    allow_any_port: bool,
) -> Result<String, Http01FetchError> {
    let target = response
        .headers()
        .get(reqwest::header::LOCATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| response.url().join(value).ok())
        .ok_or(Http01FetchError::UnexpectedContent)?;
    if !matches!(target.scheme(), "http" | "https") {
        return Err(Http01FetchError::Refused(EgressError::UnsupportedScheme));
    }
    if !allow_any_port && !matches!(target.port_or_known_default(), Some(80 | 443)) {
        return Err(Http01FetchError::Refused(EgressError::InvalidUrl));
    }
    Ok(target.into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::{header, StatusCode};
    use axum::routing::get;
    use axum::Router;

    async fn serve() -> String {
        let app = Router::new()
            .route("/ok", get(|| async { "token.thumbprint\n" }))
            .route("/big", get(|| async { "x".repeat(MAX_BODY_BYTES + 1) }))
            .route(
                "/moved",
                get(|| async { (StatusCode::FOUND, [(header::LOCATION, "/ok")]) }),
            )
            .route(
                "/loop",
                get(|| async { (StatusCode::FOUND, [(header::LOCATION, "/loop")]) }),
            )
            .route(
                "/file",
                get(|| async {
                    (
                        StatusCode::FOUND,
                        [(header::LOCATION, "file:///etc/passwd")],
                    )
                }),
            );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let address = listener.local_addr().expect("address");
        tokio::spawn(async move { axum::serve(listener, app).await });
        format!("http://{address}")
    }

    #[tokio::test]
    async fn reads_the_page_and_follows_bounded_redirects() {
        let base = serve().await;
        for path in ["/ok", "/moved"] {
            assert_eq!(
                fetch(&format!("{base}{path}"), true).await.expect(path),
                "token.thumbprint\n"
            );
        }
        for path in ["/big", "/loop", "/missing"] {
            assert_eq!(
                fetch(&format!("{base}{path}"), true).await,
                Err(Http01FetchError::UnexpectedContent),
                "{path}"
            );
        }
        assert_eq!(
            fetch(&format!("{base}/file"), true).await,
            Err(Http01FetchError::Refused(EgressError::UnsupportedScheme))
        );
    }

    #[tokio::test]
    async fn private_addresses_are_refused_unless_allowed() {
        let base = serve().await;
        let error = fetch(&format!("{base}/ok"), false)
            .await
            .expect_err("loopback");
        assert!(
            matches!(
                error,
                Http01FetchError::Refused(EgressError::ForbiddenAddress(_))
            ),
            "{error:?}"
        );
        // Adres istemciye giden metinde geçmez.
        assert!(!error.to_string().contains("127.0.0.1"), "{error}");
        assert!(!private_targets_allowed());
    }

    #[test]
    fn the_page_is_always_read_from_port_80() {
        let path = "/.well-known/acme-challenge/t";
        for (identifier, expected) in [
            (
                OrderIdentifier::dns("Example.com").expect("dns"),
                "http://example.com",
            ),
            (
                OrderIdentifier::ip("8.8.8.8").expect("v4"),
                "http://8.8.8.8",
            ),
            (
                OrderIdentifier::ip("2606:4700::1111").expect("v6"),
                "http://[2606:4700::1111]",
            ),
        ] {
            assert_eq!(
                challenge_page_url(&identifier, path),
                format!("{expected}{path}")
            );
        }
    }
}
