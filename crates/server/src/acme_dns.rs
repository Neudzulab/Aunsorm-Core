//! ACME'nin DNS sorguları: dns-01 kanıtı (RFC 8555 §8.4) ve CAA politikası (RFC 8659).
//!
//! Sorgular sunucunun kendi çözümleyicisine gider ve önbelleğe alınmaz; istemci bir kaydı
//! düzelttiğinde eski yanıt karar vermez.

use std::collections::HashMap;
use std::fmt;

/// Tek bir sorgunun yanıtlanamaması. Kaydın olmaması hata değil, boş yanıttır.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DnsLookupError;

impl fmt::Display for DnsLookupError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("DNS sorgusu yanıtlanamadı")
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CaaRecord {
    pub critical: bool,
    pub tag: String,
    pub value: String,
}

/// Sertifika isteğinin CAA açısından önemli yanları.
#[derive(Debug, Clone, Copy)]
pub struct CaaRequest<'a> {
    pub identity: &'a str,
    pub wildcard: bool,
    pub method: &'a str,
    pub account_uri: &'a str,
}

#[derive(Debug, Default)]
pub struct DnsClient {
    /// Testlerde ağ yerine geçer; `Err` yanıtsız sunucudur.
    #[cfg(test)]
    pub(crate) txt_records: std::sync::Mutex<HashMap<String, Vec<String>>>,
    #[cfg(test)]
    pub(crate) caa_records:
        std::sync::Mutex<HashMap<String, Result<Vec<CaaRecord>, DnsLookupError>>>,
}

#[cfg(test)]
#[allow(clippy::unused_async)]
impl DnsClient {
    pub async fn txt(&self, name: &str) -> Result<Vec<String>, DnsLookupError> {
        let records = self.txt_records.lock().expect("txt records");
        Ok(records.get(name).cloned().unwrap_or_default())
    }

    async fn caa(&self, name: &str) -> Result<Vec<CaaRecord>, DnsLookupError> {
        let records = self.caa_records.lock().expect("caa records");
        records.get(name).cloned().unwrap_or_else(|| Ok(Vec::new()))
    }
}

#[cfg(not(test))]
impl DnsClient {
    pub async fn txt(&self, name: &str) -> Result<Vec<String>, DnsLookupError> {
        use hickory_resolver::proto::rr::{RData, RecordType};
        let answers = query(name, RecordType::TXT).await?;
        Ok(answers
            .iter()
            .filter_map(|data| match data {
                RData::TXT(txt) => String::from_utf8(txt.txt_data.concat()).ok(),
                _ => None,
            })
            .collect())
    }

    async fn caa(&self, name: &str) -> Result<Vec<CaaRecord>, DnsLookupError> {
        use hickory_resolver::proto::rr::{RData, RecordType};
        let answers = query(name, RecordType::CAA).await?;
        Ok(answers
            .iter()
            .filter_map(|data| match data {
                RData::CAA(caa) => Some(CaaRecord {
                    critical: caa.issuer_critical,
                    tag: caa.tag.to_ascii_lowercase(),
                    value: String::from_utf8_lossy(&caa.value).into_owned(),
                }),
                _ => None,
            })
            .collect())
    }
}

#[cfg(not(test))]
async fn query(
    name: &str,
    record_type: hickory_resolver::proto::rr::RecordType,
) -> Result<Vec<hickory_resolver::proto::rr::RData>, DnsLookupError> {
    // `/etc/resolv.conf` her sorguda okunur; kapsayıcının ağı değişince servis
    // yeniden başlatılmadan doğru sunucuya sorulur.
    let mut builder = hickory_resolver::Resolver::builder_tokio().map_err(|_| DnsLookupError)?;
    let options = builder.options_mut();
    options.cache_size = 0;
    options.timeout = std::time::Duration::from_secs(3);
    options.attempts = 2;
    let resolver = builder.build().map_err(|_| DnsLookupError)?;
    // Sondaki nokta arama alanlarının (search) eklenmesini önler.
    match resolver.lookup(format!("{name}."), record_type).await {
        Ok(lookup) => Ok(lookup
            .answers()
            .iter()
            .filter(|record| record.record_type() == record_type)
            .map(|record| record.data.clone())
            .collect()),
        Err(error) if error.is_no_records_found() => Ok(Vec::new()),
        Err(error) => {
            tracing::warn!(name, %record_type, %error, "ACME DNS sorgusu yanıtlanamadı");
            Err(DnsLookupError)
        }
    }
}

/// Bir order'daki adların CAA kayıtlarını denetler. Ortak üst alanlar bir kez sorulur.
pub struct CaaCheck<'a> {
    dns: &'a DnsClient,
    seen: HashMap<String, Vec<CaaRecord>>,
    /// Kapalı ağda yanıtsız kalan sorgu kayıt yokmuş gibi sayılır.
    tolerate_failures: bool,
}

impl<'a> CaaCheck<'a> {
    pub fn new(dns: &'a DnsClient, tolerate_failures: bool) -> Self {
        Self {
            dns,
            seen: HashMap::new(),
            tolerate_failures,
        }
    }

    /// Adın kendisinden başlayıp üst alanlara çıkar; ilk dolu kayıt kümesi karar verir.
    pub async fn permits(
        &mut self,
        domain: &str,
        request: CaaRequest<'_>,
    ) -> Result<bool, DnsLookupError> {
        let mut name = domain;
        loop {
            if !self.seen.contains_key(name) {
                let records = match self.dns.caa(name).await {
                    Err(_) if self.tolerate_failures => Vec::new(),
                    result => result?,
                };
                self.seen.insert(name.to_owned(), records);
            }
            let records = &self.seen[name];
            if !records.is_empty() {
                return Ok(records_permit(records, request));
            }
            match name.split_once('.') {
                Some((_, parent)) => name = parent,
                None => return Ok(true),
            }
        }
    }
}

const KNOWN_TAGS: [&str; 7] = [
    "issue",
    "issuewild",
    "iodef",
    "issuemail",
    "issuevmc",
    "contactemail",
    "contactphone",
];

fn records_permit(records: &[CaaRecord], request: CaaRequest<'_>) -> bool {
    if records
        .iter()
        .any(|record| record.critical && !KNOWN_TAGS.contains(&record.tag.as_str()))
    {
        return false;
    }
    let with_tag = |tag: &str| -> Vec<&CaaRecord> {
        records.iter().filter(|record| record.tag == tag).collect()
    };
    let mut relevant = if request.wildcard {
        with_tag("issuewild")
    } else {
        Vec::new()
    };
    if relevant.is_empty() {
        relevant = with_tag("issue");
    }
    relevant.is_empty()
        || relevant
            .iter()
            .any(|record| issuer_value_permits(&record.value, request))
}

/// `issuer; key=value; ...` değerini okur. RFC 8657 parametreleri kısıtlar.
fn issuer_value_permits(value: &str, request: CaaRequest<'_>) -> bool {
    let mut parts = value.split(';').map(str::trim);
    let issuer = parts.next().unwrap_or_default().trim_end_matches('.');
    if issuer.is_empty() || !issuer.eq_ignore_ascii_case(request.identity) {
        return false;
    }
    parts.filter(|part| !part.is_empty()).all(|part| {
        let Some((key, value)) = part.split_once('=') else {
            return false;
        };
        let value = value.trim();
        match key.trim().to_ascii_lowercase().as_str() {
            "validationmethods" => value
                .split(',')
                .any(|method| method.trim() == request.method),
            "accounturi" => value == request.account_uri,
            _ => true,
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const REQUEST: CaaRequest<'static> = CaaRequest {
        identity: "ca.example",
        wildcard: false,
        method: "http-01",
        account_uri: "https://ca.example/acme/account/1",
    };

    fn record(tag: &str, value: &str) -> CaaRecord {
        CaaRecord {
            critical: false,
            tag: tag.to_owned(),
            value: value.to_owned(),
        }
    }

    #[test]
    fn an_issue_record_names_who_may_issue() {
        for (value, expected) in [
            ("ca.example", true),
            ("CA.Example.", true),
            ("other.example", false),
            (";", false),
            ("", false),
            ("ca.example; validationmethods=dns-01,http-01", true),
            ("ca.example; validationmethods=dns-01", false),
            (
                "ca.example; accounturi=https://ca.example/acme/account/1",
                true,
            ),
            (
                "ca.example; accounturi=https://ca.example/acme/account/2",
                false,
            ),
            ("ca.example; broken", false),
        ] {
            assert_eq!(
                records_permit(&[record("issue", value)], REQUEST),
                expected,
                "{value}"
            );
        }
        let two = [
            record("issue", "other.example"),
            record("issue", "ca.example"),
        ];
        assert!(records_permit(&two, REQUEST));
        assert!(records_permit(
            &[record("iodef", "mailto:a@b.example")],
            REQUEST
        ));
    }

    #[test]
    fn wildcards_follow_issuewild_and_unknown_critical_tags_refuse() {
        let wildcard = CaaRequest {
            wildcard: true,
            ..REQUEST
        };
        let records = [record("issue", "ca.example"), record("issuewild", ";")];
        assert!(records_permit(&records, REQUEST));
        assert!(!records_permit(&records, wildcard));
        assert!(records_permit(&records[..1], wildcard));
        let mut unknown = record("future", "x");
        assert!(records_permit(&[unknown.clone()], REQUEST));
        unknown.critical = true;
        assert!(!records_permit(
            &[unknown, record("issue", "ca.example")],
            REQUEST
        ));
    }

    #[tokio::test]
    async fn the_closest_parent_with_records_decides() {
        let dns = DnsClient::default();
        dns.caa_records.lock().unwrap().extend([
            (
                "example.com".to_owned(),
                Ok(vec![record("issue", "other.example")]),
            ),
            (
                "open.example.com".to_owned(),
                Ok(vec![record("issue", "ca.example")]),
            ),
            ("down.example".to_owned(), Err(DnsLookupError)),
        ]);
        let mut check = CaaCheck::new(&dns, false);
        assert_eq!(check.permits("a.b.example.com", REQUEST).await, Ok(false));
        assert_eq!(check.permits("a.open.example.com", REQUEST).await, Ok(true));
        assert_eq!(check.permits("free.test", REQUEST).await, Ok(true));
        assert_eq!(
            check.permits("a.down.example", REQUEST).await,
            Err(DnsLookupError)
        );
        let mut closed = CaaCheck::new(&dns, true);
        assert_eq!(closed.permits("a.down.example", REQUEST).await, Ok(true));
    }
}
