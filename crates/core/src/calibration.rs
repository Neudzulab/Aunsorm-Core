use std::fmt;

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use hkdf::Hkdf;
use sha2::{Digest, Sha256, Sha512};
use unicode_normalization::UnicodeNormalization;

use crate::{error::CoreError, salts::Salts};

const MIN_ORG_SALT_LEN: usize = 8;
const MAX_NOTE_LEN: usize = 2048;
const CALIBRATION_ID_BYTES: usize = 18;
const CALIBRATION_ID_ENCODED_LEN: usize = 24;
const LONG_START: u16 = 1024;
const LONG_COUNT: u16 = 4096;
const SHORT_START: u16 = 512;
const SHORT_COUNT: u16 = 2048;
const TAU_START: u16 = 256;
const TAU_COUNT: u16 = 2048;
const RANGE_START: u16 = 128;
const RANGE_START_COUNT: u16 = 4096;
const RANGE_LENGTH_START: u16 = 256;
const RANGE_LENGTH_COUNT: u16 = 2048;
const RANGE_MAX_STEP: u16 = 257;

fn normalize_note_text(note_text: &str) -> String {
    let nfc = note_text.nfc().collect::<String>();
    let mut normalized = String::with_capacity(nfc.len());
    let mut parts = nfc.split_whitespace();
    if let Some(first) = parts.next() {
        normalized.push_str(first);
        for part in parts {
            normalized.push(' ');
            normalized.push_str(part);
        }
    }
    normalized
}

fn find_invisible_format_char(text: &str) -> Option<char> {
    text.chars().find(|&ch| {
        matches!(
            ch,
            // Zero-width spacing and joiner characters (Cf)
            '\u{200B}'..='\u{200F}'
                | '\u{202A}'..='\u{202E}'
                | '\u{2060}'..='\u{2064}'
                | '\u{2066}'..='\u{206F}'
                | '\u{FEFF}'
                | '\u{180E}'
                | '\u{061C}'
                | '\u{00AD}'
                | '\u{034F}'
                | '\u{1BCA0}'..='\u{1BCA3}'
                | '\u{1D173}'..='\u{1D17A}'
                | '\u{E0001}'
                | '\u{E0020}'..='\u{E007F}'
                // Variation selectors (emoji/text modifiers)
                | '\u{FE00}'..='\u{FE0F}'
                | '\u{E0100}'..='\u{E01EF}'
        )
    })
}

fn find_private_use_or_noncharacter(text: &str) -> Option<char> {
    text.chars()
        .find(|&ch| is_private_use(ch) || is_noncharacter(ch))
}

fn find_line_or_paragraph_separator(text: &str) -> Option<char> {
    text.chars()
        .find(|&ch| matches!(ch, '\u{2028}' | '\u{2029}'))
}

const fn is_private_use(ch: char) -> bool {
    let code = ch as u32;
    (code >= 0xE000 && code <= 0xF8FF)
        || (code >= 0x0F_0000 && code <= 0x0F_FFFD)
        || (code >= 0x10_0000 && code <= 0x10_FFFD)
}

const fn is_noncharacter(ch: char) -> bool {
    let code = ch as u32;
    (code >= 0xFDD0 && code <= 0xFDEF) || (code & 0xFFFF == 0xFFFE) || (code & 0xFFFF == 0xFFFF)
}

/// Kalibrasyon aralığı.
///
/// `start` ve `end` değerleri uç noktalar dahil olacak şekilde kapsayıcıdır ve
/// `step` aralığın hangi adımlarla örnekleneceğini belirtir. Yardımcı
/// fonksiyonlar, değerlerin aralık içinde kalmasını ve adım ızgarasına bağlı
/// kalmasını sağlar.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(try_from = "CalibrationRangeWire")]
pub struct CalibrationRange {
    pub start: u16,
    pub end: u16,
    pub step: u16,
}

#[derive(serde::Deserialize)]
#[serde(rename = "CalibrationRange")]
struct CalibrationRangeWire {
    start: u16,
    end: u16,
    step: u16,
}

impl TryFrom<CalibrationRangeWire> for CalibrationRange {
    type Error = CoreError;

    fn try_from(wire: CalibrationRangeWire) -> Result<Self, Self::Error> {
        if wire.start > wire.end || wire.step == 0 {
            return Err(CoreError::invalid_input("invalid calibration range"));
        }

        Ok(Self {
            start: wire.start,
            end: wire.end,
            step: wire.step,
        })
    }
}

impl CalibrationRange {
    fn new(start: u16, length: u16, step: u16) -> Self {
        let step = step.max(1);
        let mut end = start.saturating_add(length.max(1));
        if end > start {
            let span = end - start;
            let remainder = span % step;
            if remainder != 0 {
                end = end.saturating_sub(remainder);
                if end < start {
                    end = start;
                }
            }
        }
        Self { start, end, step }
    }

    fn is_generated_v1_range(self) -> bool {
        if !(RANGE_START..RANGE_START + RANGE_START_COUNT).contains(&self.start)
            || !(1..=RANGE_MAX_STEP).contains(&self.step)
        {
            return false;
        }

        let Some(span) = self.end.checked_sub(self.start) else {
            return false;
        };

        // V1 rounds the inclusive end down to the generated step grid.
        let v1_max_raw_length = RANGE_LENGTH_START + RANGE_LENGTH_COUNT - 1;
        span.is_multiple_of(self.step)
            && (RANGE_LENGTH_START / self.step..=v1_max_raw_length / self.step)
                .contains(&(span / self.step))
    }

    /// Verilen değerin aralık içerisinde kalıp kalmadığını kontrol eder.
    ///
    /// ```
    /// use aunsorm_core::CalibrationRange;
    ///
    /// let range = CalibrationRange { start: 100, end: 120, step: 5 };
    /// assert!(range.contains(115));
    /// assert!(!range.contains(200));
    /// ```
    #[must_use]
    pub const fn contains(&self, value: u16) -> bool {
        value >= self.start && value <= self.end
    }

    /// Değeri aralık sınırları ve adım ızgarası ile uyumlu olacak şekilde
    /// sıkıştırır.
    ///
    /// Aralığın dışındaki değerler en yakın uç noktaya projekte edilir; aralık
    /// dahilinde olan değerler ise en yakın adım noktasına yuvarlanır. Eşit
    /// uzaklıktaki iki adım bulunduğunda üst adım tercih edilir.
    ///
    /// ```
    /// use aunsorm_core::CalibrationRange;
    ///
    /// let range = CalibrationRange { start: 128, end: 160, step: 4 };
    /// assert_eq!(range.clamp(123), 128); // alt sınır
    /// assert_eq!(range.clamp(166), 160); // üst sınır
    /// assert_eq!(range.clamp(137), 136); // adım ızgarası
    /// assert_eq!(range.clamp(142), 144); // eşit uzaklıkta üst adım
    /// ```
    #[must_use]
    pub fn clamp(&self, value: u16) -> u16 {
        if value <= self.start {
            return self.start;
        }
        if value >= self.end {
            return self.end;
        }

        let step = self.step.max(1);
        let offset = value - self.start;
        let remainder = offset % step;
        if remainder == 0 {
            return value;
        }

        let lower = value - remainder;
        let upper_candidate = lower.saturating_add(step);
        let upper = if upper_candidate > self.end {
            None
        } else {
            Some(upper_candidate)
        };

        if let Some(upper_value) = upper {
            let distance_to_lower = remainder;
            let distance_to_upper = step - remainder;
            if distance_to_upper < distance_to_lower {
                return upper_value;
            }
            if distance_to_upper == distance_to_lower {
                return upper_value;
            }
        }

        lower
    }

    /// Verilen değerin aralığın adım ızgarası ile hizalı olup olmadığını
    /// kontrol eder.
    ///
    /// Aralık dışındaki değerler `false` döndürür. Adım ızgarası, aralık
    /// başlangıcından itibaren `step` büyüklüğünde ilerleyerek hesaplanır.
    ///
    /// ```
    /// use aunsorm_core::CalibrationRange;
    ///
    /// let range = CalibrationRange { start: 100, end: 120, step: 4 };
    /// assert!(range.is_step_aligned(100));
    /// assert!(range.is_step_aligned(108));
    /// assert!(!range.is_step_aligned(110));
    /// assert!(!range.is_step_aligned(200));
    /// ```
    #[must_use]
    pub const fn is_step_aligned(&self, value: u16) -> bool {
        if value < self.start || value > self.end {
            return false;
        }

        let step = if self.step == 0 { 1 } else { self.step };
        (value - self.start).is_multiple_of(step)
    }
}

/// Kalibrasyon kimliğini temsil eden tür.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(try_from = "CalibrationIdWire")]
pub struct CalibrationId(String);

#[derive(serde::Deserialize)]
#[serde(rename = "CalibrationId")]
struct CalibrationIdWire(String);

impl TryFrom<CalibrationIdWire> for CalibrationId {
    type Error = CoreError;

    fn try_from(wire: CalibrationIdWire) -> Result<Self, Self::Error> {
        let id = wire.0;
        // All 24 characters carry data for an 18-byte ID; no padding or
        // trailing partial bits are permitted.
        if id.len() != CALIBRATION_ID_ENCODED_LEN
            || !id
                .bytes()
                .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, b'-' | b'_'))
        {
            return Err(CoreError::invalid_input("invalid calibration identifier"));
        }

        Ok(Self(id))
    }
}

impl CalibrationId {
    /// Kimliği string olarak döndürür.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for CalibrationId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Kalibrasyon çıktısı.
///
/// Deserialization checks the structure and shape of the generated V1 record,
/// not its provenance. Bind decoded data to the expected organization salt
/// and note with [`Self::verify_against`] before treating it as derived data.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(try_from = "CalibrationWire")]
pub struct Calibration {
    pub id: CalibrationId,
    pub alpha_long: u16,
    pub alpha_short: u16,
    pub beta_long: u16,
    pub beta_short: u16,
    pub tau: u16,
    pub ranges: [CalibrationRange; 5],
    note_text: String,
    fingerprint: [u8; 32],
}

/// V1 calibration that matches independently supplied local inputs.
///
/// This type cannot be deserialized and only exposes immutable access to the
/// checked record. The caller must obtain the expected inputs from trusted
/// configuration. It does not authenticate an identity, a transport, or V2.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContextCheckedCalibrationV1(Calibration);

impl ContextCheckedCalibrationV1 {
    /// Computes a V1 calibration from the caller's expected inputs.
    ///
    /// # Errors
    /// Returns a validation error when the salt or text is not valid.
    pub fn from_expected_inputs(org_salt: &[u8], note_text: &str) -> Result<Self, CoreError> {
        let (record, _) = calib_from_text(org_salt, note_text)?;
        Ok(Self(record))
    }

    /// Accepts a record only when all fields match the expected V1 derivation.
    ///
    /// # Errors
    /// Returns a validation error for wrong expected inputs or mismatching data.
    pub fn check_record(
        record: Calibration,
        org_salt: &[u8],
        expected_note: &str,
    ) -> Result<Self, CoreError> {
        record.verify_against(org_salt, expected_note)?;
        Ok(Self(record))
    }

    /// Provides read-only access to the checked V1 record.
    #[must_use]
    pub const fn calibration(&self) -> &Calibration {
        &self.0
    }

    /// Derives the legacy V1 coordinate, preserving its existing encoding.
    ///
    /// # Errors
    /// Returns an error if the seed length is wrong or key derivation fails.
    pub fn derive_coordinate(
        &self,
        seed64: &[u8],
        salts: &Salts,
    ) -> Result<(String, [u8; 32]), CoreError> {
        coord32_derive(seed64, self.calibration(), salts)
    }
}

#[derive(serde::Deserialize)]
#[serde(rename = "Calibration")]
struct CalibrationWire {
    id: CalibrationId,
    alpha_long: u16,
    alpha_short: u16,
    beta_long: u16,
    beta_short: u16,
    tau: u16,
    ranges: [CalibrationRange; 5],
    note_text: String,
    fingerprint: [u8; 32],
}

impl TryFrom<CalibrationWire> for Calibration {
    type Error = CoreError;

    fn try_from(wire: CalibrationWire) -> Result<Self, Self::Error> {
        for value in [wire.alpha_long, wire.beta_long] {
            if !(LONG_START..LONG_START + LONG_COUNT).contains(&value) {
                return Err(CoreError::invalid_input(
                    "invalid calibration long parameter",
                ));
            }
        }
        for value in [wire.alpha_short, wire.beta_short] {
            if !(SHORT_START..SHORT_START + SHORT_COUNT).contains(&value) {
                return Err(CoreError::invalid_input(
                    "invalid calibration short parameter",
                ));
            }
        }
        if !(TAU_START..TAU_START + TAU_COUNT).contains(&wire.tau) {
            return Err(CoreError::invalid_input("invalid calibration tau"));
        }
        if !wire
            .ranges
            .into_iter()
            .all(CalibrationRange::is_generated_v1_range)
        {
            return Err(CoreError::invalid_input(
                "invalid generated calibration range",
            ));
        }
        if wire.note_text.len() > MAX_NOTE_LEN
            || normalize_calibration_text(&wire.note_text)? != wire.note_text
        {
            return Err(CoreError::invalid_input(
                "calibration note is not canonical",
            ));
        }

        Ok(Self {
            id: wire.id,
            alpha_long: wire.alpha_long,
            alpha_short: wire.alpha_short,
            beta_long: wire.beta_long,
            beta_short: wire.beta_short,
            tau: wire.tau,
            ranges: wire.ranges,
            note_text: wire.note_text,
            fingerprint: wire.fingerprint,
        })
    }
}

impl Calibration {
    fn new(org_salt: &[u8], note_text: &str) -> Self {
        let mut hasher = Sha512::new();
        hasher.update(b"Aunsorm/1.01/calibration");
        hasher.update(org_salt);
        hasher.update(note_text.as_bytes());
        let digest = hasher.finalize();

        let mut id_bytes = [0_u8; CALIBRATION_ID_BYTES];
        id_bytes.copy_from_slice(&digest[..CALIBRATION_ID_BYTES]);
        let id = CalibrationId(URL_SAFE_NO_PAD.encode(id_bytes));

        let alpha_long = LONG_START + u16::from_be_bytes([digest[18], digest[19]]) % LONG_COUNT;
        let alpha_short = SHORT_START + u16::from_be_bytes([digest[20], digest[21]]) % SHORT_COUNT;
        let beta_long = LONG_START + u16::from_be_bytes([digest[22], digest[23]]) % LONG_COUNT;
        let beta_short = SHORT_START + u16::from_be_bytes([digest[24], digest[25]]) % SHORT_COUNT;
        let tau = TAU_START + u16::from_be_bytes([digest[26], digest[27]]) % TAU_COUNT;

        let ranges = std::array::from_fn(|idx| {
            let base = 28 + idx * 6;
            let start = RANGE_START
                + u16::from_be_bytes([digest[base], digest[base + 1]]) % RANGE_START_COUNT;
            let length = RANGE_LENGTH_START
                + u16::from_be_bytes([digest[base + 2], digest[base + 3]]) % RANGE_LENGTH_COUNT;
            let step = 1
                + (u16::from(digest[base + 4]) + (u16::from(digest[base + 5]) << 8))
                    % RANGE_MAX_STEP;
            CalibrationRange::new(start, length, step)
        });

        let mut fp_hasher = Sha256::new();
        fp_hasher.update(b"Aunsorm/1.01/calibration-fingerprint");
        fp_hasher.update(digest);
        let fingerprint: [u8; 32] = fp_hasher.finalize().into();

        Self {
            id,
            alpha_long,
            alpha_short,
            beta_long,
            beta_short,
            tau,
            ranges,
            note_text: note_text.to_owned(),
            fingerprint,
        }
    }

    /// Verifies this record against independently supplied V1 inputs.
    ///
    /// Use an organization salt and expected note from the caller's trusted
    /// context, not values taken from the record being checked. This only checks
    /// deterministic derivation and is not a signature or authorization check.
    ///
    /// # Errors
    /// Returns [`CoreError`] if the expected inputs are invalid or if any
    /// field differs from the derived calibration.
    pub fn verify_against(&self, org_salt: &[u8], expected_note: &str) -> Result<(), CoreError> {
        let (expected, _) = calib_from_text(org_salt, expected_note)?;
        if *self != expected {
            return Err(CoreError::invalid_input(
                "calibration does not match expected inputs",
            ));
        }
        Ok(())
    }

    /// Kalibrasyon parmak izini döndürür.
    #[must_use]
    pub const fn fingerprint(&self) -> &[u8; 32] {
        &self.fingerprint
    }

    /// Kalibrasyon parmak izini URL-safe Base64 (padding'siz) olarak döndürür.
    #[must_use]
    pub fn fingerprint_b64(&self) -> String {
        URL_SAFE_NO_PAD.encode(self.fingerprint)
    }

    /// Kalibrasyon parmak izini hex (küçük harf) olarak döndürür.
    #[must_use]
    pub fn fingerprint_hex(&self) -> String {
        hex::encode(self.fingerprint)
    }

    /// Normalize edilmiş kalibrasyon metnini döndürür.
    #[must_use]
    pub fn note_text(&self) -> &str {
        &self.note_text
    }
}

/// Organizasyon tuzu ve kalibrasyon metninden kalibrasyon bilgisi üretir.
///
/// # Errors
/// Girdi boyutları bekleneni sağlamazsa veya HKDF işlemi başarısız olursa `CoreError`
/// döndürülür.
/// Kalibrasyon metni otomatik olarak NFC normalize edilir ve boşluk dizileri tek
/// boşluğa indirgenir; böylece aynı anlamlı içerik aynı kimliği üretir.
///
/// # Örnek
/// ```
/// use aunsorm_core::calibration::calib_from_text;
///
/// # fn main() -> Result<(), aunsorm_core::CoreError> {
/// let (calibration, id) = calib_from_text(b"org-salt", "Example calibration note")?;
/// assert_eq!(calibration.id.as_str(), id);
/// # Ok(())
/// # }
/// ```
pub fn calib_from_text(
    org_salt: &[u8],
    note_text: &str,
) -> Result<(Calibration, String), CoreError> {
    validate_org_salt(org_salt)?;
    let normalized_note = normalize_calibration_text(note_text)?;
    let calibration = Calibration::new(org_salt, &normalized_note);
    let id = calibration.id.as_str().to_owned();
    Ok((calibration, id))
}

/// Kalibrasyon metnini normalize ederek doğrular.
///
/// Girdi metni NFC formuna dönüştürülür, fazladan boşluklar tek boşluğa indirgenir,
/// kontrol karakterleri ve görünmez biçimlendirme işaretleri reddedilir.
///
/// # Errors
/// Metin boş, çok uzun veya yasaklı kontrol karakterleri içeriyorsa `CoreError`
/// döner.
#[allow(clippy::missing_panics_doc)]
pub fn normalize_calibration_text(note_text: &str) -> Result<String, CoreError> {
    let normalized_note = normalize_note_text(note_text);
    validate_note_text(note_text, &normalized_note)?;
    Ok(normalized_note)
}

/// Kalibrasyon ve salt girdilerinden deterministik koordinat üretir.
///
/// # Errors
/// HKDF işlemi başarısız olursa veya `seed64` beklenen uzunlukta değilse `CoreError`
/// döner.
///
/// # Örnek
/// ```
/// use aunsorm_core::{
///     calibration::{calib_from_text, coord32_derive},
///     kdf::{derive_seed64_and_pdk, KdfProfile, KdfPreset},
///     salts::Salts,
/// };
///
/// # fn main() -> Result<(), aunsorm_core::CoreError> {
/// let profile = KdfProfile::preset(KdfPreset::Low);
/// let (seed, _, _) = derive_seed64_and_pdk(
///     "password",
///     b"salt-pwd-123",
///     b"salt-calib-456",
///     b"salt-chain-789",
///     profile,
/// )?;
/// let (calib, _) = calib_from_text(b"org-salt", "note")?;
/// let salts = Salts::new(
///     b"salt-calib-456".to_vec(),
///     b"salt-chain-789".to_vec(),
///     b"coord-salt".to_vec(),
/// )?;
/// let (coord_id, coord_bytes) = coord32_derive(seed.as_ref(), &calib, &salts)?;
/// assert_eq!(coord_bytes.len(), 32);
/// assert!(!coord_id.is_empty());
/// # Ok(())
/// # }
/// ```
pub fn coord32_derive(
    seed64: &[u8],
    calibration: &Calibration,
    salts: &Salts,
) -> Result<(String, [u8; 32]), CoreError> {
    if seed64.len() != 64 {
        return Err(CoreError::invalid_input("seed64 must be exactly 64 bytes"));
    }

    let hkdf_salt = salts.digest_for_coord(calibration.id.as_str());
    let hk = Hkdf::<Sha256>::new(Some(&hkdf_salt), seed64);

    let mut coord = [0_u8; 32];
    let mut info = b"Aunsorm/1.01/coord32".to_vec();
    info.extend_from_slice(calibration.fingerprint());
    hk.expand(&info, &mut coord)
        .map_err(|_| CoreError::hkdf_length())?;

    let mut digest_hasher = Sha256::new();
    digest_hasher.update(b"Aunsorm/1.01/coord-digest");
    digest_hasher.update(coord);
    let coord_digest = digest_hasher.finalize();
    let coord_id = URL_SAFE_NO_PAD.encode(coord_digest);

    Ok((coord_id, coord))
}

const fn validate_org_salt(org_salt: &[u8]) -> Result<(), CoreError> {
    if org_salt.len() < MIN_ORG_SALT_LEN {
        return Err(CoreError::salt_too_short("org salt must be >= 8 bytes"));
    }

    Ok(())
}

fn validate_note_text(raw_note_text: &str, normalized_note_text: &str) -> Result<(), CoreError> {
    if normalized_note_text.len() > MAX_NOTE_LEN {
        return Err(CoreError::invalid_input(
            "calibration text must be <= 2048 bytes",
        ));
    }

    if normalized_note_text.is_empty() {
        return Err(CoreError::invalid_input(
            "calibration text must not be empty",
        ));
    }

    if raw_note_text
        .chars()
        .any(|ch| ch.is_control() && !matches!(ch, '\n' | '\r' | '\t'))
    {
        return Err(CoreError::invalid_input(
            "calibration text contains disallowed control characters",
        ));
    }

    if find_invisible_format_char(raw_note_text)
        .or_else(|| find_invisible_format_char(normalized_note_text))
        .is_some()
    {
        return Err(CoreError::invalid_input(
            "calibration text contains invisible formatting characters",
        ));
    }

    if find_private_use_or_noncharacter(raw_note_text)
        .or_else(|| find_private_use_or_noncharacter(normalized_note_text))
        .is_some()
    {
        return Err(CoreError::invalid_input(
            "calibration text contains private-use or noncharacter code points",
        ));
    }

    if find_line_or_paragraph_separator(raw_note_text)
        .or_else(|| find_line_or_paragraph_separator(normalized_note_text))
        .is_some()
    {
        return Err(CoreError::invalid_input(
            "calibration text contains Unicode line or paragraph separators",
        ));
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{KdfPreset, KdfProfile};

    const V1_CALIBRATION_JSON: &str = r#"{
        "id": "xMBLGc3Gl0_zVwW7gfis_aHb",
        "alpha_long": 1194,
        "alpha_short": 1837,
        "beta_long": 2549,
        "beta_short": 1897,
        "tau": 590,
        "ranges": [
            {"start": 3404, "end": 5420, "step": 252},
            {"start": 3909, "end": 5909, "step": 20},
            {"start": 3201, "end": 4281, "step": 120},
            {"start": 3011, "end": 3177, "step": 166},
            {"start": 2028, "end": 3553, "step": 61}
        ],
        "note_text": "note",
        "fingerprint": [133, 181, 144, 32, 55, 46, 73, 66, 148, 106, 174, 94,
            183, 64, 165, 130, 103, 236, 229, 83, 47, 177, 148, 63, 180, 213,
            14, 34, 215, 130, 72, 244]
    }"#;

    #[test]
    fn calibration_serde_preserves_generated_v1_fixture() {
        let fixture: serde_json::Value =
            serde_json::from_str(V1_CALIBRATION_JSON).expect("V1 fixture value");
        let decoded: Calibration =
            serde_json::from_value(fixture.clone()).expect("valid V1 calibration");
        let (generated, _) = calib_from_text(b"org-salt", "  note  ").expect("calibration");

        assert_eq!(decoded, generated);
        assert_eq!(
            serde_json::to_value(generated).expect("serialized V1"),
            fixture
        );
    }

    #[test]
    fn calibration_identifier_and_range_have_checked_deserializers() {
        let id = serde_json::from_str::<CalibrationId>(r#""xMBLGc3Gl0_zVwW7gfis_aHb""#)
            .expect("valid calibration identifier");
        assert_eq!(id.as_str(), "xMBLGc3Gl0_zVwW7gfis_aHb");
        assert!(serde_json::from_str::<CalibrationId>(r#""not-an-id""#).is_err());

        // Standalone ranges do not need to come from the V1 generator.
        let range = serde_json::from_str::<CalibrationRange>(r#"{"start":100,"end":137,"step":8}"#)
            .expect("valid standalone range");
        assert_eq!(range.clamp(135), 132);
        for value in [
            r#"{"start":100,"end":137,"step":0}"#,
            r#"{"start":137,"end":100,"step":8}"#,
        ] {
            assert!(serde_json::from_str::<CalibrationRange>(value).is_err());
        }
    }

    #[test]
    fn calibration_serde_checks_v1_metadata_shape() {
        let valid: serde_json::Value =
            serde_json::from_str(V1_CALIBRATION_JSON).expect("V1 fixture value");
        for (field, invalid) in [
            ("alpha_long", serde_json::json!(1023)),
            ("beta_long", serde_json::json!(5120)),
            ("alpha_short", serde_json::json!(511)),
            ("beta_short", serde_json::json!(2560)),
            ("tau", serde_json::json!(2304)),
            ("note_text", serde_json::json!(" two   words ")),
        ] {
            let mut record = valid.clone();
            record[field] = invalid;
            assert!(
                serde_json::from_value::<Calibration>(record).is_err(),
                "{field}"
            );
        }

        let mut record = valid.clone();
        record["ranges"][0]["end"] = serde_json::json!(5421);
        assert!(serde_json::from_value::<Calibration>(record).is_err());

        // A step of 257 can round the minimum V1 span down to zero.
        let mut record = valid;
        record["ranges"][0] = serde_json::json!({"start": 128, "end": 128, "step": 257});
        assert!(serde_json::from_value::<Calibration>(record).is_ok());
    }

    #[test]
    fn calibration_verification_checks_trusted_context_and_derived_fields() {
        let decoded: Calibration =
            serde_json::from_str(V1_CALIBRATION_JSON).expect("valid V1 calibration");
        decoded
            .verify_against(b"org-salt", " note ")
            .expect("expected context");
        assert!(decoded.verify_against(b"other-org", "note").is_err());
        assert!(decoded.verify_against(b"org-salt", "other note").is_err());

        let mut record = serde_json::to_value(decoded).expect("V1 fixture value");
        record["fingerprint"][0] = serde_json::json!(0);
        let structural_only: Calibration =
            serde_json::from_value(record).expect("fingerprint shape is structurally valid");
        assert!(structural_only.verify_against(b"org-salt", "note").is_err());
    }

    #[test]
    fn calibration_range_new_aligns_to_step_grid() {
        let range = CalibrationRange::new(100, 17, 6);
        assert_eq!(range.start, 100);
        assert_eq!(range.step, 6);
        assert_eq!(range.end, 112);
        assert!(range.is_step_aligned(range.end));
    }

    #[test]
    fn calibration_range_new_saturating_additions_collapse_to_start() {
        let start = u16::MAX - 5;
        let range = CalibrationRange::new(start, 1024, 50);
        assert_eq!(range.start, start);
        assert_eq!(range.end, start);
    }

    #[test]
    fn calibration_is_deterministic() {
        let (cal_a, id_a) = calib_from_text(b"org-salt", "note").expect("calibration");
        let (cal_b, id_b) = calib_from_text(b"org-salt", "note").expect("calibration");
        assert_eq!(cal_a, cal_b);
        assert_eq!(id_a, id_b);
        assert_eq!(cal_a.note_text(), cal_b.note_text());
    }

    #[test]
    fn coord_is_deterministic() {
        let (seed, _, _) = crate::kdf::derive_seed64_and_pdk(
            "password",
            b"password-salt",
            b"calib-salt",
            b"chain-salt",
            KdfProfile::preset(KdfPreset::Low),
        )
        .unwrap();
        let (calibration, _) = calib_from_text(b"org-salt", "note").expect("calibration");
        let salts = Salts::new(
            b"calib-salt".to_vec(),
            b"chain-salt".to_vec(),
            b"coord-salt".to_vec(),
        )
        .unwrap();
        let (coord_id_a, coord_a) = coord32_derive(seed.as_ref(), &calibration, &salts).unwrap();
        let (coord_id_b, coord_b) = coord32_derive(seed.as_ref(), &calibration, &salts).unwrap();
        assert_eq!(coord_id_a, coord_id_b);
        assert_eq!(coord_a, coord_b);
    }

    #[test]
    fn rejects_wrong_seed_length() {
        let (calibration, _) = calib_from_text(b"org-salt", "note").expect("calibration");
        let salts = Salts::new(
            b"calib-salt".to_vec(),
            b"chain-salt".to_vec(),
            b"coord-salt".to_vec(),
        )
        .unwrap();
        let result = coord32_derive(&[0_u8; 32], &calibration, &salts);
        assert!(matches!(result, Err(CoreError::InvalidInput(_))));
    }

    #[test]
    fn rejects_short_org_salt() {
        let err = calib_from_text(b"short", "note").unwrap_err();
        assert!(matches!(err, CoreError::SaltTooShort(_)));
    }

    #[test]
    fn rejects_empty_note() {
        let err = calib_from_text(b"org-salt", "   \t\n").unwrap_err();
        assert!(matches!(err, CoreError::InvalidInput(_)));
    }

    #[test]
    fn rejects_control_characters() {
        let err = calib_from_text(b"org-salt", "ok\u{07}bad").unwrap_err();
        assert!(matches!(err, CoreError::InvalidInput(_)));
    }

    #[test]
    fn rejects_invisible_format_characters() {
        let err = calib_from_text(b"org-salt", "Prod\u{200B}2025").unwrap_err();
        assert!(matches!(err, CoreError::InvalidInput(_)));

        let err = normalize_calibration_text("Prod\u{202E}2025").unwrap_err();
        assert!(matches!(err, CoreError::InvalidInput(_)));
    }

    #[test]
    fn rejects_variation_selectors() {
        let err = calib_from_text(b"org-salt", "Prod\u{FE0F}2025").unwrap_err();
        assert!(matches!(err, CoreError::InvalidInput(_)));

        let err = normalize_calibration_text("Prod\u{E0100}2025").unwrap_err();
        assert!(matches!(err, CoreError::InvalidInput(_)));
    }

    #[test]
    fn rejects_line_and_paragraph_separators() {
        let err = calib_from_text(b"org-salt", "Prod\u{2028}2025").unwrap_err();
        assert!(matches!(err, CoreError::InvalidInput(_)));

        let err = normalize_calibration_text("Prod\u{2029}2025").unwrap_err();
        assert!(matches!(err, CoreError::InvalidInput(_)));
    }

    #[test]
    fn rejects_private_use_and_noncharacters() {
        let err = calib_from_text(b"org-salt", "Prod\u{E000}2025").unwrap_err();
        assert!(matches!(err, CoreError::InvalidInput(_)));

        let err = normalize_calibration_text("Prod\u{FDD0}2025").unwrap_err();
        assert!(matches!(err, CoreError::InvalidInput(_)));

        let err = calib_from_text(b"org-salt", "Prod\u{10FFFF}2025").unwrap_err();
        assert!(matches!(err, CoreError::InvalidInput(_)));
    }

    #[test]
    fn rejects_overlong_note() {
        let long = "a".repeat(MAX_NOTE_LEN + 1);
        let err = calib_from_text(b"org-salt", &long).unwrap_err();
        assert!(matches!(err, CoreError::InvalidInput(_)));
    }

    #[test]
    fn normalizes_unicode_and_whitespace() {
        let baseline = "Neudzulab Prod 2025";
        let variant_spacing = "  Neudzulab\nProd\t2025  ";
        let composed = "\u{00C5}rhus | Kanal";
        let decomposed = "A\u{030A}rhus | Kanal";

        let (cal_a, id_a) = calib_from_text(b"org-salt", baseline).expect("calibration");
        let (cal_b, id_b) = calib_from_text(b"org-salt", variant_spacing).expect("calibration");
        let (_, id_c) = calib_from_text(b"org-salt", composed).expect("calibration");
        let (_, id_d) = calib_from_text(b"org-salt", decomposed).expect("calibration");

        assert_eq!(cal_a, cal_b);
        assert_eq!(id_a, id_b);
        assert_eq!(id_c, id_d);
        let normalized = normalize_calibration_text(baseline).expect("normalize");
        assert_eq!(cal_a.note_text(), normalized);
        assert_eq!(cal_b.note_text(), normalized);
    }

    #[test]
    fn fingerprint_b64_is_url_safe() {
        let (calibration, _) = calib_from_text(b"org-salt", "note").expect("calibration");
        let expected = URL_SAFE_NO_PAD.encode(calibration.fingerprint());
        assert_eq!(calibration.fingerprint_b64(), expected);
        assert!(!calibration.fingerprint_b64().contains(['+', '/', '=']));
    }

    #[test]
    fn fingerprint_hex_matches_bytes() {
        let (calibration, _) = calib_from_text(b"org-salt", "note").expect("calibration");
        let expected = hex::encode(calibration.fingerprint());
        assert_eq!(calibration.fingerprint_hex(), expected);
        assert!(calibration
            .fingerprint_hex()
            .chars()
            .all(|ch| ch.is_ascii_hexdigit() && !ch.is_ascii_uppercase()));
    }

    #[test]
    fn normalize_calibration_text_collapses_whitespace() {
        let normalized = normalize_calibration_text("  Aunsorm\nProd\t2025  ").expect("normalize");
        assert_eq!(normalized, "Aunsorm Prod 2025");
    }

    #[test]
    fn normalize_calibration_text_rejects_invalid_chars() {
        let err = normalize_calibration_text("Valid\u{07}Invalid").unwrap_err();
        assert!(matches!(err, CoreError::InvalidInput(_)));
    }

    #[test]
    fn calibration_range_contains_and_clamp_behaviour() {
        let range = CalibrationRange {
            start: 128,
            end: 160,
            step: 4,
        };

        assert!(range.contains(140));
        assert!(!range.contains(200));
        assert_eq!(range.clamp(100), 128);
        assert_eq!(range.clamp(166), 160);
        assert_eq!(range.clamp(137), 136);
    }

    #[test]
    fn calibration_range_clamp_prefers_upper_on_ties() {
        let range = CalibrationRange {
            start: 100,
            end: 137,
            step: 8,
        };

        // 112 -> mesafe 4 aşağı, 4 yukarı -> üst adımı tercih eder.
        assert_eq!(range.clamp(112), 116);

        // Üst adım aralığı aştığında alt adım seçilir.
        assert_eq!(range.clamp(135), 132);
    }

    #[test]
    fn calibration_range_reports_step_alignment() {
        let range = CalibrationRange {
            start: 100,
            end: 120,
            step: 4,
        };

        assert!(range.is_step_aligned(100));
        assert!(range.is_step_aligned(108));
        assert!(range.is_step_aligned(120));
        assert!(!range.is_step_aligned(102));
        assert!(!range.is_step_aligned(130));

        let zero_step = CalibrationRange {
            start: 50,
            end: 55,
            step: 0,
        };
        assert!(zero_step.is_step_aligned(50));
        assert!(zero_step.is_step_aligned(51));
        assert!(!zero_step.is_step_aligned(60));
    }
}
