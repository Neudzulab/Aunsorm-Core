use std::fmt;
use std::str::FromStr;

use base64::{engine::general_purpose::STANDARD_NO_PAD, Engine as _};
use sha3::{Digest, Sha3_256};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

#[cfg(any(feature = "kem-mlkem-768", feature = "kem-mlkem-1024"))]
use pqcrypto_traits::kem::{Ciphertext as _, PublicKey as _, SecretKey as _, SharedSecret as _};

use crate::error::{PqcError, Result};
use crate::strict::StrictMode;

/// Desteklenen KEM algoritmaları.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KemAlgorithm {
    /// KEM kullanılmıyor; klasik fallback.
    None,
    /// ML-KEM-768 (Kyber768).
    MlKem768,
    /// ML-KEM-1024 (Kyber1024).
    MlKem1024,
}

impl KemAlgorithm {
    /// Algoritmanın kısa adını döndürür.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::MlKem768 => "ml-kem-768",
            Self::MlKem1024 => "ml-kem-1024",
        }
    }

    /// Algoritmanın bu derlemede mevcut olup olmadığını belirtir.
    #[must_use]
    pub const fn is_available(self) -> bool {
        match self {
            Self::None => true,
            Self::MlKem768 => cfg!(feature = "kem-mlkem-768"),
            Self::MlKem1024 => cfg!(feature = "kem-mlkem-1024"),
        }
    }
}

fn normalize_algorithm_label(input: &str) -> Option<String> {
    let mut normalized = String::new();
    for ch in input.trim().chars() {
        if ch.is_ascii_whitespace() {
            continue;
        }
        if matches!(ch, '-' | '_') {
            if normalized.ends_with('-') {
                continue;
            }
            normalized.push('-');
        } else {
            normalized.push(ch.to_ascii_lowercase());
        }
    }
    if normalized.is_empty() {
        None
    } else {
        Some(normalized)
    }
}

impl FromStr for KemAlgorithm {
    type Err = PqcError;

    fn from_str(input: &str) -> Result<Self> {
        let trimmed = input.trim();
        let Some(normalized) = normalize_algorithm_label(trimmed) else {
            return Err(PqcError::invalid(
                "kem algorithm",
                "value must not be empty",
            ));
        };

        let algorithm = match normalized.as_str() {
            "none" => Self::None,
            "ml-kem-768" | "mlkem768" | "kyber-768" | "kyber768" => Self::MlKem768,
            "ml-kem-1024" | "mlkem1024" | "kyber-1024" | "kyber1024" => Self::MlKem1024,
            _ => {
                return Err(PqcError::invalid(
                    "kem algorithm",
                    format!("unsupported algorithm `{trimmed}`"),
                ));
            }
        };

        if algorithm == Self::None || algorithm.is_available() {
            Ok(algorithm)
        } else {
            Err(PqcError::unavailable(algorithm.name()))
        }
    }
}

/// Negotiation çıktısı.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KemSelection {
    pub algorithm: KemAlgorithm,
    pub strict: StrictMode,
}

impl KemSelection {
    /// Fallback'e izin verilip verilmediğini döndürür.
    #[must_use]
    pub const fn allows_fallback(self) -> bool {
        !self.strict.is_strict()
    }
}

/// PQC anahtar çifti.
#[derive(Debug, Clone)]
pub struct KemKeyPair {
    algorithm: KemAlgorithm,
    public_key: KemPublicKey,
    secret_key: KemSecretKey,
}

impl KemKeyPair {
    /// Anahtar çiftini üretir.
    ///
    /// # Errors
    /// Desteklenmeyen bir algoritma seçilirse veya özellik kapalıysa `PqcError` döner.
    pub fn generate(algorithm: KemAlgorithm) -> Result<Self> {
        ensure_available(algorithm)?;
        match algorithm {
            KemAlgorithm::None => Err(PqcError::invalid(
                algorithm.name(),
                "kem::generate called with KemAlgorithm::None",
            )),
            KemAlgorithm::MlKem768 => {
                #[cfg(feature = "kem-mlkem-768")]
                {
                    let (pk, sk) = pqcrypto_mlkem::mlkem768::keypair();
                    Ok(Self {
                        algorithm,
                        public_key: KemPublicKey::new(algorithm, pk.as_bytes().to_vec()),
                        secret_key: KemSecretKey::new(algorithm, sk.as_bytes().to_vec()),
                    })
                }
                #[cfg(not(feature = "kem-mlkem-768"))]
                {
                    unreachable!("feature gate should have prevented this branch")
                }
            }
            KemAlgorithm::MlKem1024 => {
                #[cfg(feature = "kem-mlkem-1024")]
                {
                    let (pk, sk) = pqcrypto_mlkem::mlkem1024::keypair();
                    Ok(Self {
                        algorithm,
                        public_key: KemPublicKey::new(algorithm, pk.as_bytes().to_vec()),
                        secret_key: KemSecretKey::new(algorithm, sk.as_bytes().to_vec()),
                    })
                }
                #[cfg(not(feature = "kem-mlkem-1024"))]
                {
                    unreachable!("feature gate should have prevented this branch")
                }
            }
        }
    }

    /// Açık anahtarı döndürür.
    #[must_use]
    pub const fn public_key(&self) -> &KemPublicKey {
        &self.public_key
    }

    /// Gizli anahtarı döndürür.
    #[must_use]
    pub const fn secret_key(&self) -> &KemSecretKey {
        &self.secret_key
    }

    /// Algoritmayı döndürür.
    #[must_use]
    pub const fn algorithm(&self) -> KemAlgorithm {
        self.algorithm
    }
}

// FIPS 203 section 7.2: each 12-bit encoded coefficient must be < q.
// The final 32 bytes of the encapsulation key are rho, not coefficients.
fn validate_encapsulation_key(algorithm: KemAlgorithm, bytes: &[u8]) -> Result<()> {
    let encoded_len = match algorithm {
        KemAlgorithm::MlKem768 => 1_152,
        KemAlgorithm::MlKem1024 => 1_536,
        KemAlgorithm::None => {
            return Err(PqcError::invalid(algorithm.name(), "missing KEM algorithm"));
        }
    };
    if bytes.len() != encoded_len + 32 {
        return Err(PqcError::invalid(
            algorithm.name(),
            "invalid ML-KEM encapsulation key length",
        ));
    }
    for chunk in bytes[..encoded_len].as_chunks::<3>().0 {
        let first = u16::from(chunk[0]) | (u16::from(chunk[1] & 0x0f) << 8);
        let second = u16::from(chunk[1] >> 4) | (u16::from(chunk[2]) << 4);
        if first >= 3329 || second >= 3329 {
            return Err(PqcError::invalid(
                algorithm.name(),
                "noncanonical ML-KEM encapsulation key",
            ));
        }
    }
    Ok(())
}

// FIPS 203 section 7.3: dk = dk_PKE || ek || H(ek) || z.
fn validate_decapsulation_key(algorithm: KemAlgorithm, bytes: &[u8]) -> Result<()> {
    let (ek_start, ek_len) = match algorithm {
        KemAlgorithm::MlKem768 => (1_152, 1_184),
        KemAlgorithm::MlKem1024 => (1_536, 1_568),
        KemAlgorithm::None => {
            return Err(PqcError::invalid(algorithm.name(), "missing KEM algorithm"));
        }
    };
    let ek_end = ek_start + ek_len;
    if bytes.len() != ek_end + 64 {
        return Err(PqcError::invalid(
            algorithm.name(),
            "invalid ML-KEM decapsulation key length",
        ));
    }
    let expected = Sha3_256::digest(&bytes[ek_start..ek_end]);
    if !bool::from(expected[..].ct_eq(&bytes[ek_end..ek_end + 32])) {
        return Err(PqcError::invalid(
            algorithm.name(),
            "invalid ML-KEM decapsulation key hash",
        ));
    }
    Ok(())
}

fn validate_ciphertext_length(algorithm: KemAlgorithm, ciphertext: &[u8]) -> Result<()> {
    let expected = match algorithm {
        KemAlgorithm::MlKem768 => 1_088,
        KemAlgorithm::MlKem1024 => 1_568,
        KemAlgorithm::None => {
            return Err(PqcError::invalid(algorithm.name(), "missing KEM algorithm"));
        }
    };
    if ciphertext.len() != expected {
        return Err(PqcError::invalid(
            algorithm.name(),
            "invalid ML-KEM ciphertext length",
        ));
    }
    Ok(())
}

/// KEM açık anahtarı.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KemPublicKey {
    algorithm: KemAlgorithm,
    bytes: Vec<u8>,
}

impl KemPublicKey {
    #[cfg(any(test, feature = "kem-mlkem-768", feature = "kem-mlkem-1024"))]
    #[allow(clippy::missing_const_for_fn)]
    fn new(algorithm: KemAlgorithm, bytes: Vec<u8>) -> Self {
        Self { algorithm, bytes }
    }

    /// Byte dizisinden açık anahtar oluşturur.
    ///
    /// # Errors
    /// Girdi anahtarı geçersizse veya algoritma bu derlemede mevcut değilse `PqcError` döner.
    pub fn from_bytes(algorithm: KemAlgorithm, bytes: &[u8]) -> Result<Self> {
        ensure_available(algorithm)?;
        validate_encapsulation_key(algorithm, bytes)?;
        match algorithm {
            KemAlgorithm::None => Err(PqcError::invalid(
                algorithm.name(),
                "KemAlgorithm::None cannot build a public key",
            )),
            KemAlgorithm::MlKem768 => {
                #[cfg(feature = "kem-mlkem-768")]
                {
                    pqcrypto_mlkem::mlkem768::PublicKey::from_bytes(bytes).map_err(|_| {
                        PqcError::invalid(algorithm.name(), "invalid ML-KEM-768 public key")
                    })?;
                    Ok(Self::new(algorithm, bytes.to_vec()))
                }
                #[cfg(not(feature = "kem-mlkem-768"))]
                {
                    unreachable!("feature gate should have prevented this branch")
                }
            }
            KemAlgorithm::MlKem1024 => {
                #[cfg(feature = "kem-mlkem-1024")]
                {
                    pqcrypto_mlkem::mlkem1024::PublicKey::from_bytes(bytes).map_err(|_| {
                        PqcError::invalid(algorithm.name(), "invalid ML-KEM-1024 public key")
                    })?;
                    Ok(Self::new(algorithm, bytes.to_vec()))
                }
                #[cfg(not(feature = "kem-mlkem-1024"))]
                {
                    unreachable!("feature gate should have prevented this branch")
                }
            }
        }
    }

    /// Import a standardized ML-KEM public key for the explicit candidate.
    ///
    /// This does not enable the legacy provider or change negotiation policy.
    ///
    /// # Errors
    /// Rejects missing algorithms, incorrect lengths and noncanonical keys.
    #[cfg(feature = "kem-rustcrypto")]
    pub fn from_bytes_rustcrypto(algorithm: KemAlgorithm, bytes: &[u8]) -> Result<Self> {
        validate_encapsulation_key(algorithm, bytes)?;
        Ok(Self {
            algorithm,
            bytes: bytes.to_vec(),
        })
    }

    /// Anahtar baytlarını döndürür.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Algoritmayı döndürür.
    #[must_use]
    pub const fn algorithm(&self) -> KemAlgorithm {
        self.algorithm
    }
}

/// KEM gizli anahtarı.
#[derive(Clone)]
pub struct KemSecretKey {
    algorithm: KemAlgorithm,
    bytes: Zeroizing<Vec<u8>>,
}

impl fmt::Debug for KemSecretKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KemSecretKey")
            .field("algorithm", &self.algorithm)
            .field("bytes", &"[REDACTED]")
            .finish()
    }
}

impl KemSecretKey {
    #[cfg(any(test, feature = "kem-mlkem-768", feature = "kem-mlkem-1024"))]
    #[allow(clippy::missing_const_for_fn)]
    fn new(algorithm: KemAlgorithm, bytes: Vec<u8>) -> Self {
        Self {
            algorithm,
            bytes: Zeroizing::new(bytes),
        }
    }

    /// Byte dizisinden gizli anahtar oluşturur.
    ///
    /// # Errors
    /// Anahtar kodu geçersizse veya algoritma desteklenmiyorsa `PqcError` döner.
    pub fn from_bytes(algorithm: KemAlgorithm, bytes: &[u8]) -> Result<Self> {
        ensure_available(algorithm)?;
        validate_decapsulation_key(algorithm, bytes)?;
        match algorithm {
            KemAlgorithm::None => Err(PqcError::invalid(
                algorithm.name(),
                "KemAlgorithm::None cannot build a secret key",
            )),
            KemAlgorithm::MlKem768 => {
                #[cfg(feature = "kem-mlkem-768")]
                {
                    pqcrypto_mlkem::mlkem768::SecretKey::from_bytes(bytes).map_err(|_| {
                        PqcError::invalid(algorithm.name(), "invalid ML-KEM-768 secret key")
                    })?;
                    Ok(Self::new(algorithm, bytes.to_vec()))
                }
                #[cfg(not(feature = "kem-mlkem-768"))]
                {
                    unreachable!("feature gate should have prevented this branch")
                }
            }
            KemAlgorithm::MlKem1024 => {
                #[cfg(feature = "kem-mlkem-1024")]
                {
                    pqcrypto_mlkem::mlkem1024::SecretKey::from_bytes(bytes).map_err(|_| {
                        PqcError::invalid(algorithm.name(), "invalid ML-KEM-1024 secret key")
                    })?;
                    Ok(Self::new(algorithm, bytes.to_vec()))
                }
                #[cfg(not(feature = "kem-mlkem-1024"))]
                {
                    unreachable!("feature gate should have prevented this branch")
                }
            }
        }
    }

    /// Returns the validated public encapsulation key embedded in this expanded
    /// ML-KEM secret key. Does not establish full private-key consistency.
    ///
    /// # Errors
    /// Returns an error for an unavailable algorithm or invalid key encoding.
    pub fn encapsulation_key(&self) -> Result<KemPublicKey> {
        ensure_available(self.algorithm)?;
        validate_decapsulation_key(self.algorithm, self.as_bytes())?;
        let (start, end) = match self.algorithm {
            KemAlgorithm::MlKem768 => (1_152, 2_336),
            KemAlgorithm::MlKem1024 => (1_536, 3_104),
            KemAlgorithm::None => {
                return Err(PqcError::invalid(
                    self.algorithm.name(),
                    "missing KEM algorithm",
                ));
            }
        };
        KemPublicKey::from_bytes(self.algorithm, &self.as_bytes()[start..end])
    }

    /// Bayt dilimini döndürür.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Algoritmayı döndürür.
    #[must_use]
    pub const fn algorithm(&self) -> KemAlgorithm {
        self.algorithm
    }
}

/// Kapsülleme çıktısı.
#[derive(Clone)]
pub struct KemEncapsulation {
    algorithm: KemAlgorithm,
    ciphertext: Vec<u8>,
    shared_secret: Zeroizing<Vec<u8>>,
}

impl fmt::Debug for KemEncapsulation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KemEncapsulation")
            .field("algorithm", &self.algorithm)
            .field("ciphertext", &self.ciphertext)
            .field("shared_secret", &"[REDACTED]")
            .finish()
    }
}

impl KemEncapsulation {
    #[cfg(any(feature = "kem-mlkem-768", feature = "kem-mlkem-1024"))]
    fn new(algorithm: KemAlgorithm, ciphertext: Vec<u8>, shared_secret: Vec<u8>) -> Self {
        Self {
            algorithm,
            ciphertext,
            shared_secret: Zeroizing::new(shared_secret),
        }
    }

    /// Paket için yalnızca açık KEM alanlarını döndürür; ortak sır yerel kalır.
    #[must_use]
    pub fn packet_payload<'a>(&'a self, public_key: &'a KemPublicKey) -> PacketKemPayload<'a> {
        PacketKemPayload {
            kem: self.algorithm.name(),
            public_key: Some(public_key.as_bytes()),
            ciphertext: Some(self.ciphertext.as_slice()),
            responder_key: None,
            shared_secret: None,
        }
    }

    /// Şifreli kapsülü döndürür.
    #[must_use]
    pub fn ciphertext(&self) -> &[u8] {
        &self.ciphertext
    }

    /// Paylaşılan sırrı döndürür.
    #[must_use]
    pub fn shared_secret(&self) -> &[u8] {
        &self.shared_secret
    }

    /// Algoritmayı döndürür.
    #[must_use]
    pub const fn algorithm(&self) -> KemAlgorithm {
        self.algorithm
    }
}

/// Paket başlığına dönüştürülebilir KEM alanları.
#[derive(Clone, Copy)]
pub struct PacketKemPayload<'a> {
    pub kem: &'a str,
    pub public_key: Option<&'a [u8]>,
    pub ciphertext: Option<&'a [u8]>,
    pub responder_key: Option<&'a [u8]>,
    /// Legacy source-compatibility field; never encoded by `to_base64`.
    pub shared_secret: Option<&'a [u8]>,
}

impl fmt::Debug for PacketKemPayload<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PacketKemPayload")
            .field("kem", &self.kem)
            .field("public_key", &self.public_key)
            .field("ciphertext", &self.ciphertext)
            .field("responder_key", &self.responder_key)
            .field("shared_secret", &"[REDACTED]")
            .finish()
    }
}

impl PacketKemPayload<'_> {
    /// Encodes public fields only; a caller-supplied legacy secret is omitted.
    #[must_use]
    pub fn to_base64(self) -> PacketKemFields {
        PacketKemFields {
            kem: self.kem.to_owned(),
            pk: self.public_key.map(encode_b64),
            ctkem: self.ciphertext.map(encode_b64),
            rbkem: self.responder_key.map(encode_b64),
            ss: None,
        }
    }
}

/// JSON başlığı için base64 alanları.
#[derive(Clone, PartialEq, Eq)]
pub struct PacketKemFields {
    pub kem: String,
    pub pk: Option<String>,
    pub ctkem: Option<String>,
    pub rbkem: Option<String>,
    /// Reserved legacy field; `to_base64` always returns `None` here.
    pub ss: Option<String>,
}

impl fmt::Debug for PacketKemFields {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PacketKemFields")
            .field("kem", &self.kem)
            .field("pk", &self.pk)
            .field("ctkem", &self.ctkem)
            .field("rbkem", &self.rbkem)
            .field("ss", &"[REDACTED]")
            .finish()
    }
}

impl PacketKemFields {
    /// Başlığı string gösterimine çevirir.
    #[must_use]
    pub fn kem_name(&self) -> &str {
        &self.kem
    }
}

fn encode_b64(bytes: &[u8]) -> String {
    STANDARD_NO_PAD.encode(bytes)
}

fn ensure_available(algorithm: KemAlgorithm) -> Result<()> {
    if algorithm.is_available() {
        Ok(())
    } else {
        Err(PqcError::unavailable(algorithm.name()))
    }
}

/// İstenen algoritmalar arasında seçim yapar.
///
/// # Errors
/// Strict kipte `None` adayları atlanır; kullanılabilir bir PQC algoritması
/// bulunamazsa `PqcError::StrictRequired` döner.
pub fn negotiate_kem(preferred: &[KemAlgorithm], strict: StrictMode) -> Result<KemSelection> {
    for &algorithm in preferred {
        if strict.is_strict() && algorithm == KemAlgorithm::None {
            continue;
        }
        if algorithm.is_available() {
            return Ok(KemSelection { algorithm, strict });
        }
    }

    if strict.is_strict() {
        Err(PqcError::StrictRequired)
    } else {
        Ok(KemSelection {
            algorithm: KemAlgorithm::None,
            strict,
        })
    }
}

/// Açık anahtarla kapsülleme yapar.
///
/// # Errors
/// Algoritma desteklenmiyorsa veya açık anahtar geçersiz ise `PqcError` döner.
pub fn encapsulate(algorithm: KemAlgorithm, public_key: &KemPublicKey) -> Result<KemEncapsulation> {
    ensure_available(algorithm)?;
    if public_key.algorithm() != algorithm {
        return Err(PqcError::invalid(
            algorithm.name(),
            "KEM key algorithm mismatch",
        ));
    }
    validate_encapsulation_key(algorithm, public_key.as_bytes())?;
    match algorithm {
        KemAlgorithm::None => Err(PqcError::invalid(
            algorithm.name(),
            "KemAlgorithm::None cannot encapsulate",
        )),
        KemAlgorithm::MlKem768 => {
            #[cfg(feature = "kem-mlkem-768")]
            {
                let pk = pqcrypto_mlkem::mlkem768::PublicKey::from_bytes(public_key.as_bytes())
                    .map_err(|_| {
                        PqcError::invalid(algorithm.name(), "invalid ML-KEM-768 public key")
                    })?;
                let (shared, ciphertext) = pqcrypto_mlkem::mlkem768::encapsulate(&pk);
                Ok(KemEncapsulation::new(
                    algorithm,
                    ciphertext.as_bytes().to_vec(),
                    shared.as_bytes().to_vec(),
                ))
            }
            #[cfg(not(feature = "kem-mlkem-768"))]
            {
                unreachable!("feature gate should have prevented this branch")
            }
        }
        KemAlgorithm::MlKem1024 => {
            #[cfg(feature = "kem-mlkem-1024")]
            {
                let pk = pqcrypto_mlkem::mlkem1024::PublicKey::from_bytes(public_key.as_bytes())
                    .map_err(|_| {
                        PqcError::invalid(algorithm.name(), "invalid ML-KEM-1024 public key")
                    })?;
                let (shared, ciphertext) = pqcrypto_mlkem::mlkem1024::encapsulate(&pk);
                Ok(KemEncapsulation::new(
                    algorithm,
                    ciphertext.as_bytes().to_vec(),
                    shared.as_bytes().to_vec(),
                ))
            }
            #[cfg(not(feature = "kem-mlkem-1024"))]
            {
                unreachable!("feature gate should have prevented this branch")
            }
        }
    }
}

/// Explicitly encapsulate with the experimental `RustCrypto` provider.
///
/// Existing legacy routing and negotiation are not changed. The caller must
/// authenticate the recipient public key and select the suite independently.
/// No automatic fallback is attempted, including on entropy failure.
///
/// # Errors
/// Rejects mismatched suites, invalid public keys and native entropy failure.
#[cfg(feature = "kem-rustcrypto")]
pub fn encapsulate_rustcrypto(
    algorithm: KemAlgorithm,
    public_key: &KemPublicKey,
    rng: &mut crate::experimental_mlkem::NativeRngBridge,
) -> Result<KemEncapsulation> {
    use crate::experimental_mlkem::{try_encapsulate_1024, try_encapsulate_768};
    use ml_kem::{ml_kem_1024, ml_kem_768, Key};

    if public_key.algorithm() != algorithm {
        return Err(PqcError::invalid(
            algorithm.name(),
            "KEM key algorithm mismatch",
        ));
    }
    validate_encapsulation_key(algorithm, public_key.as_bytes())?;
    let invalid = |_| PqcError::invalid(algorithm.name(), "invalid ML-KEM public key");
    let entropy = |_| PqcError::CryptoFailure {
        algorithm: algorithm.name().to_owned(),
        reason: "native RNG encapsulation failed".to_owned(),
    };
    let (ciphertext, shared) = match algorithm {
        KemAlgorithm::None => {
            return Err(PqcError::invalid(
                algorithm.name(),
                "KemAlgorithm::None cannot encapsulate",
            ));
        }
        KemAlgorithm::MlKem768 => {
            let encoded = Key::<ml_kem_768::EncapsulationKey>::try_from(public_key.as_bytes())
                .map_err(|_| PqcError::invalid(algorithm.name(), "invalid ML-KEM key length"))?;
            let key = ml_kem_768::EncapsulationKey::new(&encoded).map_err(invalid)?;
            let (ct, shared) = try_encapsulate_768(&key, rng).map_err(entropy)?;
            (ct.to_vec(), shared)
        }
        KemAlgorithm::MlKem1024 => {
            let encoded = Key::<ml_kem_1024::EncapsulationKey>::try_from(public_key.as_bytes())
                .map_err(|_| PqcError::invalid(algorithm.name(), "invalid ML-KEM key length"))?;
            let key = ml_kem_1024::EncapsulationKey::new(&encoded).map_err(invalid)?;
            let (ct, shared) = try_encapsulate_1024(&key, rng).map_err(entropy)?;
            (ct.to_vec(), shared)
        }
    };
    Ok(KemEncapsulation {
        algorithm,
        ciphertext,
        shared_secret: Zeroizing::new(shared.to_vec()),
    })
}

/// Kapsülü çözer.
///
/// # Errors
/// Algoritma desteklenmiyorsa veya girişler geçersizse `PqcError` döner.
pub fn decapsulate(
    algorithm: KemAlgorithm,
    secret_key: &KemSecretKey,
    ciphertext: &[u8],
) -> Result<Zeroizing<Vec<u8>>> {
    ensure_available(algorithm)?;
    if secret_key.algorithm() != algorithm {
        return Err(PqcError::invalid(
            algorithm.name(),
            "KEM key algorithm mismatch",
        ));
    }
    validate_ciphertext_length(algorithm, ciphertext)?;
    validate_decapsulation_key(algorithm, secret_key.as_bytes())?;
    match algorithm {
        KemAlgorithm::None => Err(PqcError::invalid(
            algorithm.name(),
            "KemAlgorithm::None cannot decapsulate",
        )),
        KemAlgorithm::MlKem768 => {
            #[cfg(feature = "kem-mlkem-768")]
            {
                let sk = pqcrypto_mlkem::mlkem768::SecretKey::from_bytes(secret_key.as_bytes())
                    .map_err(|_| {
                        PqcError::invalid(algorithm.name(), "invalid ML-KEM-768 secret key")
                    })?;
                let ct =
                    pqcrypto_mlkem::mlkem768::Ciphertext::from_bytes(ciphertext).map_err(|_| {
                        PqcError::invalid(algorithm.name(), "invalid ML-KEM-768 ciphertext")
                    })?;
                let shared = pqcrypto_mlkem::mlkem768::decapsulate(&ct, &sk);
                Ok(Zeroizing::new(shared.as_bytes().to_vec()))
            }
            #[cfg(not(feature = "kem-mlkem-768"))]
            {
                unreachable!("feature gate should have prevented this branch")
            }
        }
        KemAlgorithm::MlKem1024 => {
            #[cfg(feature = "kem-mlkem-1024")]
            {
                let sk = pqcrypto_mlkem::mlkem1024::SecretKey::from_bytes(secret_key.as_bytes())
                    .map_err(|_| {
                        PqcError::invalid(algorithm.name(), "invalid ML-KEM-1024 secret key")
                    })?;
                let ct = pqcrypto_mlkem::mlkem1024::Ciphertext::from_bytes(ciphertext).map_err(
                    |_| PqcError::invalid(algorithm.name(), "invalid ML-KEM-1024 ciphertext"),
                )?;
                let shared = pqcrypto_mlkem::mlkem1024::decapsulate(&ct, &sk);
                Ok(Zeroizing::new(shared.as_bytes().to_vec()))
            }
            #[cfg(not(feature = "kem-mlkem-1024"))]
            {
                unreachable!("feature gate should have prevented this branch")
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::str::FromStr;

    #[test]
    fn debug_redacts_kem_secret_material() {
        let secret = [91_u8, 92, 93];
        let key = KemSecretKey::new(KemAlgorithm::MlKem768, secret.to_vec());
        assert_eq!(
            format!("{key:?}"),
            "KemSecretKey { algorithm: MlKem768, bytes: \"[REDACTED]\" }"
        );
        let pair = KemKeyPair {
            algorithm: KemAlgorithm::MlKem768,
            public_key: KemPublicKey::new(KemAlgorithm::MlKem768, vec![1]),
            secret_key: key,
        };
        let encapsulation = KemEncapsulation {
            algorithm: KemAlgorithm::MlKem768,
            ciphertext: vec![2],
            shared_secret: Zeroizing::new(secret.to_vec()),
        };
        let mut payload = encapsulation.packet_payload(pair.public_key());
        payload.shared_secret = Some(&secret);
        let mut fields = payload.to_base64();
        fields.ss = Some("synthetic-secret-marker".to_owned());

        for rendered in [
            format!("{pair:?}"),
            format!("{pair:#?}"),
            format!("{encapsulation:?}"),
            format!("{encapsulation:#?}"),
            format!("{payload:?}"),
            format!("{payload:#?}"),
            format!("{fields:?}"),
            format!("{fields:#?}"),
        ] {
            assert!(rendered.contains("[REDACTED]"));
            assert!(!rendered.contains("91"));
            assert!(!rendered.contains("92"));
            assert!(!rendered.contains("93"));
            assert!(!rendered.contains("synthetic-secret-marker"));
        }
        assert_eq!(pair.secret_key().as_bytes(), &secret);
        assert_eq!(encapsulation.shared_secret(), &secret);
    }

    #[test]
    fn negotiation_falls_back_when_relaxed() {
        let selection = negotiate_kem(&[KemAlgorithm::MlKem1024], StrictMode::Relaxed).unwrap();
        if selection.algorithm == KemAlgorithm::MlKem1024 {
            assert!(selection.algorithm.is_available());
        } else {
            assert_eq!(selection.algorithm, KemAlgorithm::None);
        }
    }

    #[test]
    fn strict_negotiation_rejects_explicit_classical_fallback() {
        for preferred in [&[][..], &[KemAlgorithm::None][..]] {
            assert!(matches!(
                negotiate_kem(preferred, StrictMode::Strict),
                Err(PqcError::StrictRequired)
            ));
        }
    }

    #[test]
    fn strict_negotiation_skips_classical_fallback_before_or_after_pqc() {
        for algorithm in [KemAlgorithm::MlKem768, KemAlgorithm::MlKem1024] {
            for preferred in [
                [KemAlgorithm::None, algorithm],
                [algorithm, KemAlgorithm::None],
            ] {
                let result = negotiate_kem(&preferred, StrictMode::Strict);
                if algorithm.is_available() {
                    let selection = result.expect("available PQC algorithm");
                    assert_eq!(selection.algorithm, algorithm);
                    assert!(!selection.allows_fallback());
                } else {
                    assert!(matches!(result, Err(PqcError::StrictRequired)));
                }
            }
        }
    }

    #[test]
    fn relaxed_negotiation_preserves_explicit_fallback_preference() {
        let selection = negotiate_kem(
            &[KemAlgorithm::None, KemAlgorithm::MlKem768],
            StrictMode::Relaxed,
        )
        .expect("explicit relaxed fallback");
        assert_eq!(selection.algorithm, KemAlgorithm::None);
        assert!(selection.allows_fallback());
    }

    #[test]
    fn negotiation_errors_when_strict() {
        let result = negotiate_kem(&[KemAlgorithm::MlKem1024], StrictMode::Strict);
        if KemAlgorithm::MlKem1024.is_available() {
            let selection = result.expect("mlkem-1024 must negotiate successfully");
            assert_eq!(selection.algorithm, KemAlgorithm::MlKem1024);
        } else {
            let err = result.expect_err("strict negotiation should fail without PQC");
            assert!(matches!(err, PqcError::StrictRequired));
        }
    }

    #[test]
    fn modulus_check_covers_both_coefficients_and_last_polynomial() {
        for (algorithm, encoded_len) in [
            (KemAlgorithm::MlKem768, 1_152),
            (KemAlgorithm::MlKem1024, 1_536),
        ] {
            let mut key = vec![0_u8; encoded_len + 32];
            // rho may contain any byte; it is not a polynomial.
            key[encoded_len..].fill(0xff);
            for offset in [0, encoded_len - 3] {
                // Both coefficients equal q-1 (3328): valid.
                key[offset..offset + 3].copy_from_slice(&[0, 0x0d, 0xd0]);
                assert!(validate_encapsulation_key(algorithm, &key).is_ok());
                // First coefficient equals q (3329): invalid.
                key[offset] = 1;
                assert!(validate_encapsulation_key(algorithm, &key).is_err());
                // Second coefficient equals q (3329): invalid.
                key[offset..offset + 3].copy_from_slice(&[0, 0x1d, 0xd0]);
                assert!(validate_encapsulation_key(algorithm, &key).is_err());
                key[offset..offset + 3].fill(0);
            }
            assert!(validate_encapsulation_key(algorithm, &key[..key.len() - 1]).is_err());
            key.push(0);
            assert!(validate_encapsulation_key(algorithm, &key).is_err());
        }
    }

    #[test]
    fn imported_mlkem_decapsulation_keys_enforce_hash_and_length() {
        for (algorithm, ek_start, ek_end) in [
            (KemAlgorithm::MlKem768, 1_152, 2_336),
            (KemAlgorithm::MlKem1024, 1_536, 3_104),
        ] {
            if !algorithm.is_available() {
                continue;
            }
            let pair = KemKeyPair::generate(algorithm).expect("key generation");
            let original = pair.secret_key().as_bytes();
            assert_eq!(&original[ek_start..ek_end], pair.public_key().as_bytes());
            let imported = KemSecretKey::from_bytes(algorithm, original).expect("valid key");
            let bundle = encapsulate(algorithm, pair.public_key()).expect("encapsulation");
            let secret = decapsulate(algorithm, &imported, bundle.ciphertext())
                .expect("valid decapsulation");
            assert_eq!(secret.as_slice(), bundle.shared_secret());

            for offset in [ek_start, ek_end - 1, ek_end, ek_end + 31] {
                let mut invalid = Zeroizing::new(original.to_vec());
                invalid[offset] ^= 1;
                assert!(matches!(
                    KemSecretKey::from_bytes(algorithm, invalid.as_slice()),
                    Err(PqcError::InvalidInput { .. })
                ));
                // Internal construction cannot bypass the operation boundary.
                let invalid = KemSecretKey::new(algorithm, invalid.to_vec());
                assert!(matches!(
                    decapsulate(algorithm, &invalid, bundle.ciphertext()),
                    Err(PqcError::InvalidInput { .. })
                ));
            }
            assert!(KemSecretKey::from_bytes(algorithm, &original[..original.len() - 1]).is_err());
            let mut oversized = Zeroizing::new(original.to_vec());
            oversized.push(0);
            assert!(KemSecretKey::from_bytes(algorithm, oversized.as_slice()).is_err());

            let ciphertext = bundle.ciphertext();
            assert!(
                decapsulate(algorithm, &imported, &ciphertext[..ciphertext.len() - 1]).is_err()
            );
            let mut altered = ciphertext.to_vec();
            altered.push(0);
            assert!(decapsulate(algorithm, &imported, &altered).is_err());
            altered.pop();
            altered[0] ^= 1;
            // Correctly sized corrupted ciphertexts retain ML-KEM implicit rejection.
            let rejected = decapsulate(algorithm, &imported, &altered)
                .expect("implicit rejection returns a pseudorandom secret");
            assert_ne!(rejected.as_slice(), bundle.shared_secret());
        }
    }

    #[test]
    fn imported_mlkem_keys_enforce_canonical_encoding() {
        for algorithm in [KemAlgorithm::MlKem768, KemAlgorithm::MlKem1024] {
            if !algorithm.is_available() {
                continue;
            }
            let pair = KemKeyPair::generate(algorithm).expect("key generation");
            let key = KemPublicKey::from_bytes(algorithm, pair.public_key().as_bytes())
                .expect("valid imported public key");
            let encapsulation = encapsulate(algorithm, &key).expect("encapsulate");
            let shared = decapsulate(algorithm, pair.secret_key(), encapsulation.ciphertext())
                .expect("decapsulate");
            assert_eq!(shared.as_slice(), encapsulation.shared_secret());

            let mut invalid = key.as_bytes().to_vec();
            invalid[..3].copy_from_slice(&[0xff; 3]);
            assert!(matches!(
                KemPublicKey::from_bytes(algorithm, &invalid),
                Err(PqcError::InvalidInput { .. })
            ));
            // Internal construction cannot bypass the operation boundary.
            let invalid = KemPublicKey::new(algorithm, invalid);
            assert!(matches!(
                encapsulate(algorithm, &invalid),
                Err(PqcError::InvalidInput { .. })
            ));
        }
    }

    #[cfg(feature = "kem-mlkem-768")]
    #[test]
    fn keygen_encapsulation_roundtrip() {
        if !KemAlgorithm::MlKem768.is_available() {
            return;
        }
        let kp = KemKeyPair::generate(KemAlgorithm::MlKem768).unwrap();
        let encapsulation = encapsulate(KemAlgorithm::MlKem768, kp.public_key()).unwrap();
        let expected_len = pqcrypto_mlkem::mlkem768::ciphertext_bytes();
        assert_eq!(encapsulation.ciphertext().len(), expected_len);
        pqcrypto_mlkem::mlkem768::Ciphertext::from_bytes(encapsulation.ciphertext())
            .expect("ciphertext roundtrip");
        let secret = decapsulate(
            KemAlgorithm::MlKem768,
            kp.secret_key(),
            encapsulation.ciphertext(),
        )
        .unwrap();
        assert_eq!(secret.as_slice(), encapsulation.shared_secret());

        let mut payload = encapsulation.packet_payload(kp.public_key());
        assert!(payload.shared_secret.is_none());
        let fields = payload.to_base64();
        assert_eq!(fields.pk, Some(encode_b64(kp.public_key().as_bytes())));
        assert_eq!(fields.ctkem, Some(encode_b64(encapsulation.ciphertext())));
        assert!(fields.ss.is_none());

        // Even manually supplied legacy values must not become wire metadata.
        payload.shared_secret = Some(encapsulation.shared_secret());
        assert!(payload.to_base64().ss.is_none());
    }

    #[test]
    fn parse_kem_algorithm_from_str() {
        assert_eq!(
            KemAlgorithm::from_str(" none ").unwrap(),
            KemAlgorithm::None
        );

        let parsed = KemAlgorithm::from_str("ML_KEM_768");
        if KemAlgorithm::MlKem768.is_available() {
            assert_eq!(parsed.unwrap(), KemAlgorithm::MlKem768);
        } else {
            assert!(matches!(parsed, Err(PqcError::Unavailable { .. })));
        }

        let parsed = KemAlgorithm::from_str("kyber1024");
        if KemAlgorithm::MlKem1024.is_available() {
            assert_eq!(parsed.unwrap(), KemAlgorithm::MlKem1024);
        } else {
            assert!(matches!(parsed, Err(PqcError::Unavailable { .. })));
        }

        let err = KemAlgorithm::from_str("unknown-alg").expect_err("unknown algorithm must error");
        assert!(matches!(err, PqcError::InvalidInput { .. }));
    }
}

#[cfg(all(test, feature = "kem-rustcrypto"))]
mod rustcrypto_boundary_tests {
    use super::*;
    use crate::experimental_mlkem::{NativeRngBridge, SeedAlgorithm, SeedKey};

    fn exercise(algorithm: KemAlgorithm, suite: SeedAlgorithm, other: KemAlgorithm) {
        let mut rng = NativeRngBridge::try_new().unwrap();
        let recipient = SeedKey::generate(suite, &mut rng).unwrap();
        let bytes = recipient.public_key();
        let public = KemPublicKey::from_bytes_rustcrypto(algorithm, &bytes).unwrap();
        assert_eq!(public.algorithm(), algorithm);
        assert_eq!(public.as_bytes(), bytes.as_slice());

        let result = encapsulate_rustcrypto(algorithm, &public, &mut rng).unwrap();
        assert_eq!(result.algorithm(), algorithm);
        let shared = recipient.decapsulate(result.ciphertext()).unwrap();
        assert!(&shared[..] == result.shared_secret());
        let payload = result.packet_payload(&public);
        assert_eq!(payload.kem, algorithm.name());
        assert_eq!(payload.public_key, Some(public.as_bytes()));
        assert_eq!(payload.ciphertext, Some(result.ciphertext()));
        assert!(payload.shared_secret.is_none());
        assert!(payload.to_base64().ss.is_none());

        assert!(encapsulate_rustcrypto(other, &public, &mut rng).is_err());
        assert!(encapsulate_rustcrypto(KemAlgorithm::None, &public, &mut rng).is_err());
        assert!(KemPublicKey::from_bytes_rustcrypto(other, &bytes).is_err());
        assert!(KemPublicKey::from_bytes_rustcrypto(KemAlgorithm::None, &bytes).is_err());
        assert!(KemPublicKey::from_bytes_rustcrypto(algorithm, &bytes[..1]).is_err());
        let mut malformed = bytes;
        malformed[0] = 0xff;
        malformed[1] |= 0x0f;
        assert!(KemPublicKey::from_bytes_rustcrypto(algorithm, &malformed).is_err());
    }

    #[test]
    fn explicit_rustcrypto_768_boundary() {
        exercise(
            KemAlgorithm::MlKem768,
            SeedAlgorithm::MlKem768,
            KemAlgorithm::MlKem1024,
        );
    }

    #[test]
    fn explicit_rustcrypto_1024_boundary() {
        exercise(
            KemAlgorithm::MlKem1024,
            SeedAlgorithm::MlKem1024,
            KemAlgorithm::MlKem768,
        );
    }
}
