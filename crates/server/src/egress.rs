//! Çağıranın verdiği URL'lere giden isteklerde hedef denetimi.
//!
//! Sunucu, çağıranın seçtiği bir adrese bağlanıp yanıtı geri veriyorsa iç ağdaki
//! servislere ve bulut metadata uçlarına açılan bir vekile dönüşür (SSRF). Buradaki
//! denetim yalnız genel (public) adreslere izin verir ve alan adını denetlenen
//! adreslere sabitler; böylece DNS yanıtı denetimden sonra değiştirilemez.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use url::{Host, Url};

/// Hedefin reddedilme nedeni.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EgressError {
    /// URL ayrıştırılamadı.
    InvalidUrl,
    /// Yalnız `http` ve `https` desteklenir.
    UnsupportedScheme,
    /// URL kullanıcı adı veya parola içeriyor.
    Credentials,
    /// Ana makine adı yok ya da çözümlenemedi.
    UnresolvedHost,
    /// Hedef genel olmayan bir adrese çözümleniyor.
    ForbiddenAddress(IpAddr),
}

impl fmt::Display for EgressError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidUrl => f.write_str("URL geçersiz"),
            Self::UnsupportedScheme => f.write_str("yalnız http ve https desteklenir"),
            Self::Credentials => f.write_str("URL kimlik bilgisi içeremez"),
            Self::UnresolvedHost => f.write_str("ana makine çözümlenemedi"),
            Self::ForbiddenAddress(address) => {
                write!(f, "genel olmayan adrese izin verilmez: {address}")
            }
        }
    }
}

impl std::error::Error for EgressError {}

/// Denetimden geçmiş hedef.
#[derive(Debug, Clone)]
pub struct EgressTarget {
    /// Ayrıştırılmış hedef URL.
    pub url: Url,
    /// Alan adı hedeflerinde bağlantının sabitleneceği, denetlenmiş adresler.
    pub pinned: Option<(String, Vec<SocketAddr>)>,
}

const fn is_public_ipv4(ip: Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    !(a == 0
        || a == 10
        || (a == 100 && b >= 64 && b <= 127)
        || a == 127
        // Bağlantı-yerel aralık; bulut metadata uçları (169.254.169.254) buradadır.
        || (a == 169 && b == 254)
        || (a == 172 && b >= 16 && b <= 31)
        || (a == 192 && b == 0 && (c == 0 || c == 2))
        || (a == 192 && b == 88 && c == 99)
        || (a == 192 && b == 168)
        || (a == 198 && (b == 18 || b == 19))
        || (a == 198 && b == 51 && c == 100)
        || (a == 203 && b == 0 && c == 113)
        || a >= 224)
}

fn is_public_ipv6(ip: Ipv6Addr) -> bool {
    if let Some(mapped) = ip.to_ipv4_mapped() {
        return is_public_ipv4(mapped);
    }
    let segments = ip.segments();
    // Yalnız 2000::/3 genel tekil yayın aralığıdır; ::1, fc00::/7, fe80::/10,
    // ff00::/8 ve IPv4 gömülü eski biçimler bunun dışında kalır.
    if segments[0] & 0xe000 != 0x2000 {
        return false;
    }
    let ietf_special = segments[0] == 0x2001 && segments[1] < 0x0200;
    let documentation = (segments[0] == 0x2001 && segments[1] == 0x0db8)
        || (segments[0] == 0x3fff && segments[1] < 0x1000);
    // 6to4 adresleri bir IPv4 adresi gömer.
    let six_to_four = segments[0] == 0x2002;
    !(ietf_special || documentation || six_to_four)
}

/// Adresin genel İnternet'te yönlendirilebilir olup olmadığını döndürür.
#[must_use]
pub fn is_public_address(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_public_ipv4(v4),
        IpAddr::V6(v6) => is_public_ipv6(v6),
    }
}

fn ensure_public(ip: IpAddr) -> Result<(), EgressError> {
    if is_public_address(ip) {
        Ok(())
    } else {
        Err(EgressError::ForbiddenAddress(ip))
    }
}

/// Çağıranın verdiği URL'yi ayrıştırır ve yalnız genel adreslere çözümlendiğini doğrular.
///
/// # Errors
///
/// URL geçersizse, şeması `http`/`https` değilse, kimlik bilgisi içeriyorsa ya da
/// çözümlenen adreslerden herhangi biri genel değilse `EgressError` döner.
pub async fn resolve_public_target(raw: &str) -> Result<EgressTarget, EgressError> {
    let url = Url::parse(raw.trim()).map_err(|_| EgressError::InvalidUrl)?;
    if !matches!(url.scheme(), "http" | "https") {
        return Err(EgressError::UnsupportedScheme);
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(EgressError::Credentials);
    }
    let port = url.port_or_known_default().ok_or(EgressError::InvalidUrl)?;
    let domain = match url.host() {
        Some(Host::Ipv4(ip)) => {
            ensure_public(IpAddr::V4(ip))?;
            None
        }
        Some(Host::Ipv6(ip)) => {
            ensure_public(IpAddr::V6(ip))?;
            None
        }
        Some(Host::Domain(domain)) => Some(domain.to_owned()),
        None => return Err(EgressError::UnresolvedHost),
    };
    let Some(domain) = domain else {
        return Ok(EgressTarget { url, pinned: None });
    };
    let addresses: Vec<SocketAddr> = tokio::net::lookup_host((domain.as_str(), port))
        .await
        .map_err(|_| EgressError::UnresolvedHost)?
        .collect();
    if addresses.is_empty() {
        return Err(EgressError::UnresolvedHost);
    }
    // Tek bir özel adres bile isteği reddeder: istemcinin hangi kaydı seçeceği
    // denetlenemez.
    for address in &addresses {
        ensure_public(address.ip())?;
    }
    Ok(EgressTarget {
        url,
        pinned: Some((domain, addresses)),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v4(text: &str) -> IpAddr {
        IpAddr::V4(text.parse().expect("ipv4"))
    }

    fn v6(text: &str) -> IpAddr {
        IpAddr::V6(text.parse().expect("ipv6"))
    }

    #[test]
    fn private_and_special_ipv4_ranges_are_not_public() {
        for address in [
            "0.0.0.0",
            "10.1.2.3",
            "100.64.0.1",
            "100.127.255.254",
            "127.0.0.1",
            "127.255.255.254",
            "169.254.169.254",
            "172.16.0.1",
            "172.31.255.255",
            "192.0.0.8",
            "192.0.2.1",
            "192.88.99.1",
            "192.168.1.1",
            "198.18.0.1",
            "198.19.255.255",
            "198.51.100.7",
            "203.0.113.9",
            "224.0.0.1",
            "240.0.0.1",
            "255.255.255.255",
        ] {
            assert!(!is_public_address(v4(address)), "{address}");
        }
        for address in [
            "1.1.1.1",
            "8.8.8.8",
            "100.63.255.255",
            "100.128.0.1",
            "172.15.255.255",
            "172.32.0.1",
            "192.0.1.1",
            "198.17.255.255",
            "198.20.0.1",
            "223.255.255.254",
        ] {
            assert!(is_public_address(v4(address)), "{address}");
        }
    }

    #[test]
    fn private_and_special_ipv6_ranges_are_not_public() {
        for address in [
            "::",
            "::1",
            "::ffff:127.0.0.1",
            "::ffff:10.0.0.1",
            "::ffff:169.254.169.254",
            "::7f00:1",
            "64:ff9b::7f00:1",
            "fc00::1",
            "fd12:3456:789a::1",
            "fe80::1",
            "fec0::1",
            "ff02::1",
            "2001::1",
            "2001:2::1",
            "2001:db8::1",
            "2002:7f00:1::1",
            "3fff:0:1::1",
        ] {
            assert!(!is_public_address(v6(address)), "{address}");
        }
        for address in [
            "2606:4700:4700::1111",
            "2001:4860:4860::8888",
            "2a00:1450:4001::1",
            "::ffff:8.8.8.8",
        ] {
            assert!(is_public_address(v6(address)), "{address}");
        }
    }

    #[tokio::test]
    async fn literal_targets_are_checked_without_resolution() {
        for (url, expected) in [
            ("ftp://example.com/", EgressError::UnsupportedScheme),
            ("file:///etc/passwd", EgressError::UnsupportedScheme),
            ("not a url", EgressError::InvalidUrl),
            ("http://user:secret@8.8.8.8/", EgressError::Credentials),
            (
                "http://127.0.0.1:50011/oauth/token",
                EgressError::ForbiddenAddress(v4("127.0.0.1")),
            ),
            (
                "http://169.254.169.254/latest/meta-data/",
                EgressError::ForbiddenAddress(v4("169.254.169.254")),
            ),
            // Ondalık ve onaltılık yazımlar aynı adrese ayrıştırılır.
            (
                "http://2130706433/",
                EgressError::ForbiddenAddress(v4("127.0.0.1")),
            ),
            (
                "http://0x7f.0.0.1/",
                EgressError::ForbiddenAddress(v4("127.0.0.1")),
            ),
            (
                "http://[::1]:8080/",
                EgressError::ForbiddenAddress(v6("::1")),
            ),
            (
                "https://[::ffff:10.0.0.5]/",
                EgressError::ForbiddenAddress(v6("::ffff:10.0.0.5")),
            ),
        ] {
            assert_eq!(
                resolve_public_target(url).await.expect_err(url),
                expected,
                "{url}"
            );
        }

        let target = resolve_public_target(" https://8.8.8.8/dns-query ")
            .await
            .expect("public literal");
        assert_eq!(target.url.as_str(), "https://8.8.8.8/dns-query");
        assert!(target.pinned.is_none());
    }

    #[tokio::test]
    async fn names_resolving_to_loopback_are_refused() {
        let error = resolve_public_target("http://localhost:50011/health")
            .await
            .expect_err("loopback name");
        assert!(
            matches!(error, EgressError::ForbiddenAddress(address) if address.is_loopback()),
            "{error:?}"
        );
    }
}
