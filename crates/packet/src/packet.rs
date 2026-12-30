use std::fmt;

use serde::{Deserialize, Serialize};

use aunsorm_core::{
    calibration::Calibration, derive_seed64_and_pdk, kdf::KdfProfile, salts::Salts,
};

use crate::crypto::{
    aad_digest, base64_decode, base64_encode, coord_digest, derive_keys, encrypt_aead,
    verify_body_pmac, verify_header_mac, KeyMaterial, VERSION,
};
use crate::error::PacketError;
use crate::header::{
    AeadAlgorithm, Header, HeaderAead, HeaderKem, HeaderProfile, HeaderSalts, HeaderSizes,
};
use crate::session::SessionMetadata;
use crate::transcript::{compute_transcript, TranscriptHash};
use hex::encode as hex_encode;
use hkdf::Hkdf;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

#[cfg(feature = "pqc-bound-rustcrypto-only")]
use aunsorm_pqc::experimental_mlkem::{NativeRngBridge, SeedAlgorithm, SeedKey};
#[cfg(feature = "pqc-bound")]
use aunsorm_pqc::kem::KemSecretKey;
#[cfg(any(feature = "pqc-bound", feature = "pqc-bound-rustcrypto-only"))]
use aunsorm_pqc::kem::{self, KemAlgorithm, KemEncapsulation, KemPublicKey};

pub const BOUND_VERSION: &str = "1.02-pqc-experimental";

/// Tek-atım şifreleme parametreleri.
pub struct EncryptParams<'a> {
    pub password: &'a str,
    pub password_salt: &'a [u8],
    pub calibration: &'a Calibration,
    pub salts: &'a Salts,
    pub plaintext: &'a [u8],
    pub aad: &'a [u8],
    pub profile: KdfProfile,
    pub algorithm: AeadAlgorithm,
    pub strict: bool,
    pub kem: Option<KemPayload<'a>>,
}

/// KEM malzemesi.
pub struct KemPayload<'a> {
    pub kem: &'a str,
    pub pk: Option<&'a [u8]>,
    pub ctkem: Option<&'a [u8]>,
    pub rbkem: Option<&'a [u8]>,
    /// Reserved legacy field; encryption rejects any supplied value.
    pub ss: Option<&'a [u8]>,
}

/// Tek-atım deşifre parametreleri.
pub struct DecryptParams<'a> {
    pub password: &'a str,
    pub password_salt: &'a [u8],
    pub calibration: &'a Calibration,
    pub salts: &'a Salts,
    pub profile: KdfProfile,
    pub aad: &'a [u8],
    pub strict: bool,
    pub packet: &'a str,
}

/// Deşifre çıktısı.
pub struct DecryptOk {
    pub plaintext: Vec<u8>,
    pub header: Header,
    pub coord_id: String,
    pub coord: [u8; 32],
    pub metadata: SessionMetadata,
    pub transcript: TranscriptHash,
    pub packet_id: PacketId,
}

/// The recovered plaintext and the secret coordinate never reach a formatter.
impl fmt::Debug for DecryptOk {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DecryptOk")
            .field("plaintext_len", &self.plaintext.len())
            .field("header", &self.header)
            .field("coord_id", &self.coord_id)
            .field("coord", &"[redacted]")
            .field("metadata", &self.metadata)
            .field("transcript", &self.transcript)
            .field("packet_id", &self.packet_id)
            .finish()
    }
}

/// Deterministik paket tanımlayıcısı.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct PacketId([u8; 32]);

impl PacketId {
    /// Paket kimliğinin byte uzunluğu.
    pub const LENGTH: usize = 32;

    #[must_use]
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    #[must_use]
    pub fn to_hex(self) -> String {
        hex_encode(self.0)
    }
}

impl fmt::Display for PacketId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex())
    }
}

#[derive(Serialize, Deserialize)]
struct WirePacket {
    header: Header,
    body: WireBody,
}

#[derive(Serialize, Deserialize)]
struct WireBody {
    ciphertext: String,
    pmac: String,
}

/// Şifrelenmiş paketi temsil eder.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Packet {
    pub header: Header,
    pub ciphertext: Vec<u8>,
    pub body_pmac: [u8; 16],
}

impl Packet {
    fn wire_json(&self) -> Result<Vec<u8>, PacketError> {
        let wire = WirePacket {
            header: self.header.clone(),
            body: WireBody {
                ciphertext: base64_encode(&self.ciphertext),
                pmac: base64_encode(&self.body_pmac),
            },
        };
        Ok(serde_json::to_vec(&wire)?)
    }

    /// Paket verisini Base64 olarak serileştirir.
    ///
    /// # Errors
    /// Serileştirme sırasında JSON üretimi başarısız olursa `PacketError::Serialization` döner.
    pub fn to_base64(&self) -> Result<String, PacketError> {
        let json = self.wire_json()?;
        Ok(base64_encode(&json))
    }

    /// Base64 kodlu paket verisinden `Packet` örneği oluşturur.
    ///
    /// # Errors
    /// Veriler geçersiz Base64 içeriyorsa veya JSON ayrıştırma başarısız olursa `PacketError`
    /// döner.
    pub fn from_base64(encoded: &str) -> Result<Self, PacketError> {
        let data = base64_decode(encoded)?;
        let wire: WirePacket = serde_json::from_slice(&data)?;
        let ciphertext = base64_decode(&wire.body.ciphertext)?;
        let pmac_bytes = base64_decode(&wire.body.pmac)?;
        let mut pmac = [0_u8; 16];
        if pmac_bytes.len() != 16 {
            return Err(PacketError::Invalid("pmac must be 16 bytes"));
        }
        if wire.header.sizes.ciphertext != ciphertext.len() {
            return Err(PacketError::Integrity("ciphertext size mismatch"));
        }
        pmac.copy_from_slice(&pmac_bytes);
        Ok(Self {
            header: wire.header,
            ciphertext,
            body_pmac: pmac,
        })
    }

    /// Transcript karmasını hesaplar.
    ///
    /// # Errors
    /// JSON serileştirmesi başarısız olursa `PacketError::Serialization` döner.
    pub fn transcript_hash(&self, aad: &[u8]) -> Result<TranscriptHash, PacketError> {
        compute_transcript(&self.header, aad, &self.ciphertext, &self.body_pmac)
    }

    /// Paketin deterministik kimliğini hesaplar.
    ///
    /// # Errors
    /// Serileştirme hatası durumunda `PacketError::Serialization` döner.
    pub fn packet_id(&self) -> Result<PacketId, PacketError> {
        let json = self.wire_json()?;
        let mut hasher = Sha256::new();
        hasher.update(json);
        let digest = hasher.finalize();
        let mut bytes = [0_u8; PacketId::LENGTH];
        bytes.copy_from_slice(&digest);
        Ok(PacketId::from_bytes(bytes))
    }
}

fn build_kem(payload: Option<KemPayload<'_>>) -> Result<HeaderKem, PacketError> {
    let Some(kem) = payload else {
        return Ok(HeaderKem::none());
    };
    if kem.ss.is_some() {
        return Err(PacketError::Invalid(
            "KEM secret is forbidden in packet metadata",
        ));
    }
    Ok(HeaderKem {
        kem: kem.kem.to_owned(),
        pk: kem.pk.map(base64_encode),
        ctkem: kem.ctkem.map(base64_encode),
        rbkem: kem.rbkem.map(base64_encode),
        ss: None,
    })
}

fn derive_material(
    password: &str,
    password_salt: &[u8],
    salts: &Salts,
    profile: KdfProfile,
    calibration: &Calibration,
    binding: Option<(&HeaderKem, &[u8], AeadAlgorithm)>,
) -> Result<(String, [u8; 32], KeyMaterial), PacketError> {
    let (seed, pdk, _) = derive_seed64_and_pdk(
        password,
        password_salt,
        salts.calibration(),
        salts.chain(),
        profile,
    )?;
    let (coord_id, coord) = aunsorm_core::coord32_derive(seed.as_ref(), calibration, salts)?;
    let keys = if let Some((kem, secret, algorithm)) = binding {
        derive_bound_keys(
            pdk.as_ref(),
            secret,
            calibration.id.as_str(),
            kem,
            algorithm,
        )?
    } else {
        derive_keys(pdk.as_ref(), calibration.id.as_str())?
    };
    Ok((coord_id, coord, keys))
}

// Fixed-length input components; the public context binds suite, recipient key
// and ciphertext. This is an experimental Aunsorm construction, not TLS/HPKE.
fn derive_bound_keys(
    pdk: &[u8],
    secret: &[u8],
    calibration_id: &str,
    kem: &HeaderKem,
    algorithm: AeadAlgorithm,
) -> Result<KeyMaterial, PacketError> {
    if pdk.len() != 32 || secret.len() != 32 {
        return Err(PacketError::Invalid("invalid KEM binding secret length"));
    }
    let mut ikm = Zeroizing::new([0_u8; 64]);
    ikm[..32].copy_from_slice(pdk);
    ikm[32..].copy_from_slice(secret);
    let context = serde_json::to_vec(&(BOUND_VERSION, calibration_id, kem, algorithm))?;
    let salt = Sha256::digest(&context);
    let hk = Hkdf::<Sha256>::new(Some(&salt), &ikm[..]);
    let mut aead = [0_u8; 32];
    let mut header_mac = [0_u8; 32];
    let mut body_mac = [0_u8; 32];
    hk.expand(b"Aunsorm/1.02-pqc/aead-key", &mut aead)
        .map_err(|_| PacketError::Aead("hkdf expand failed"))?;
    hk.expand(b"Aunsorm/1.02-pqc/header-mac", &mut header_mac)
        .map_err(|_| PacketError::Aead("hkdf expand failed"))?;
    hk.expand(b"Aunsorm/1.02-pqc/body-mac", &mut body_mac)
        .map_err(|_| PacketError::Aead("hkdf expand failed"))?;
    Ok(KeyMaterial {
        aead,
        header_mac,
        body_mac,
    })
}

fn ensure_strict(kem: &HeaderKem, strict: bool) -> Result<(), PacketError> {
    if !strict {
        return Ok(());
    }
    if kem.kem == "none" {
        return Err(PacketError::Strict("kem material required in strict mode"));
    }
    // This legacy one-shot KDF has no KEM secret input. Even a real public
    // encapsulation cannot establish that its secret contributed to the keys.
    Err(PacketError::Strict(
        "one-shot strict mode requires cryptographic KEM key binding",
    ))
}

/// Verilen bağlamla tek seferlik şifreli paket üretir.
///
/// # Errors
/// Salt doğrulaması, strict politikalar veya kriptografik işlemler başarısız olursa `PacketError`
/// döner.
pub fn encrypt_one_shot(mut params: EncryptParams<'_>) -> Result<Packet, PacketError> {
    let kem = build_kem(params.kem.take())?;
    ensure_strict(&kem, params.strict)?;
    encrypt_packet(&params, kem, VERSION, None)
}

/// Experimental, explicitly selected password + ML-KEM one-shot encryption.
///
/// The recipient public key must be authenticated out of band. Legacy KEM
/// metadata is not accepted and the shared secret is never serialized.
///
/// # Errors
/// Returns an error on legacy metadata, unavailable KEM or cryptographic failure.
#[cfg(feature = "pqc-bound")]
pub fn encrypt_pqc_one_shot(
    params: &EncryptParams<'_>,
    recipient: &KemPublicKey,
) -> Result<Packet, PacketError> {
    if params.kem.is_some() {
        return Err(PacketError::Invalid("legacy KEM metadata is not accepted"));
    }
    let capsule = kem::encapsulate(recipient.algorithm(), recipient)
        .map_err(|_| PacketError::Invalid("KEM encapsulation failed"))?;
    encrypt_bound_capsule(params, recipient, &capsule)
}

/// Experimental one-shot encryption using the explicitly selected `RustCrypto`
/// provider. Authenticate the recipient key out of band; no fallback occurs.
///
/// # Errors
/// Rejects legacy metadata, invalid keys and native entropy or packet failures.
#[cfg(feature = "pqc-bound-rustcrypto-only")]
pub fn encrypt_pqc_one_shot_rustcrypto(
    params: &EncryptParams<'_>,
    recipient: &KemPublicKey,
) -> Result<Packet, PacketError> {
    if params.kem.is_some() {
        return Err(PacketError::Invalid("legacy KEM metadata is not accepted"));
    }
    let mut rng = NativeRngBridge::try_new()
        .map_err(|_| PacketError::Invalid("native RNG initialization failed"))?;
    let capsule = kem::encapsulate_rustcrypto(recipient.algorithm(), recipient, &mut rng)
        .map_err(|_| PacketError::Invalid("KEM encapsulation failed"))?;
    encrypt_bound_capsule(params, recipient, &capsule)
}

#[cfg(any(feature = "pqc-bound", feature = "pqc-bound-rustcrypto-only"))]
fn encrypt_bound_capsule(
    params: &EncryptParams<'_>,
    recipient: &KemPublicKey,
    capsule: &KemEncapsulation,
) -> Result<Packet, PacketError> {
    let header = HeaderKem {
        kem: recipient.algorithm().name().to_owned(),
        pk: Some(base64_encode(recipient.as_bytes())),
        ctkem: Some(base64_encode(capsule.ciphertext())),
        rbkem: None,
        ss: None,
    };
    encrypt_packet(params, header, BOUND_VERSION, Some(capsule.shared_secret()))
}

fn encrypt_packet(
    params: &EncryptParams<'_>,
    kem: HeaderKem,
    version: &str,
    secret: Option<&[u8]>,
) -> Result<Packet, PacketError> {
    let (_coord_id, coord, keys) = derive_material(
        params.password,
        params.password_salt,
        params.salts,
        params.profile,
        params.calibration,
        secret.map(|value| (&kem, value, params.algorithm)),
    )?;
    let nonce = crate::crypto::generate_nonce(params.algorithm)?;
    let aad_digest_value = aad_digest(params.aad);

    let mut header = Header {
        version: version.to_owned(),
        profile: HeaderProfile::from(params.profile),
        calib_id: params.calibration.id.as_str().to_owned(),
        coord_digest: coord_digest(&coord),
        salts: HeaderSalts::from_bytes(params.password_salt, params.salts),
        kem,
        aead: HeaderAead {
            alg: params.algorithm,
            nonce: base64_encode(&nonce),
            aad_digest: aad_digest_value,
        },
        session: None,
        sizes: HeaderSizes {
            plaintext: params.plaintext.len(),
            ciphertext: 0,
        },
        hdrmac: String::new(),
    };

    let ciphertext = encrypt_aead(
        params.algorithm,
        &keys.aead,
        &nonce,
        params.plaintext,
        params.aad,
    )?;

    header.sizes.ciphertext = ciphertext.len();
    header.hdrmac = crate::crypto::compute_header_mac(&header, &keys.header_mac)?;
    let body_pmac = crate::crypto::compute_body_pmac(&keys.body_mac, &ciphertext)?;

    Ok(Packet {
        header,
        ciphertext,
        body_pmac,
    })
}

/// Tek-atım paketi çözer ve kalibrasyon bağlamını doğrular.
///
/// # Errors
/// Strict politika ihlalleri, bütünlük kontrolleri veya AEAD çözme hataları durumunda `PacketError`
/// döner.
pub fn decrypt_one_shot(params: &DecryptParams<'_>) -> Result<DecryptOk, PacketError> {
    let packet = Packet::from_base64(params.packet)?;
    decrypt_packet(params, packet, VERSION, None)
}

/// Experimental counterpart to `encrypt_pqc_one_shot`. Never falls back to
/// the legacy password-only format, irrespective of the legacy strict flag.
///
/// # Errors
/// Returns an error on version, recipient, KEM, context or integrity mismatch.
#[cfg(feature = "pqc-bound")]
pub fn decrypt_pqc_one_shot(
    params: &DecryptParams<'_>,
    recipient: &KemSecretKey,
) -> Result<DecryptOk, PacketError> {
    let packet = Packet::from_base64(params.packet)?;
    let algorithm = recipient.algorithm();
    let public_key = recipient
        .encapsulation_key()
        .map_err(|_| PacketError::Invalid("invalid recipient KEM key"))?;
    let ciphertext = bound_ciphertext(&packet, algorithm, public_key.as_bytes())?;
    let secret = kem::decapsulate(algorithm, recipient, &ciphertext)
        .map_err(|_| PacketError::Integrity("KEM decapsulation failed"))?;
    decrypt_packet(params, packet, BOUND_VERSION, Some(secret.as_slice()))
}

/// Experimental one-shot decryption with an explicitly supplied prepared seed
/// key. The caller must authenticate and authorize the recipient record.
///
/// Same-length invalid KEM ciphertexts retain implicit rejection; packet
/// authentication must succeed before plaintext is returned. No fallback.
///
/// # Errors
/// Rejects version, suite, recipient, context and integrity mismatches.
#[cfg(feature = "pqc-bound-rustcrypto-only")]
pub fn decrypt_pqc_one_shot_seed(
    params: &DecryptParams<'_>,
    recipient: &SeedKey,
) -> Result<DecryptOk, PacketError> {
    let packet = Packet::from_base64(params.packet)?;
    let algorithm = match recipient.algorithm() {
        SeedAlgorithm::MlKem768 => KemAlgorithm::MlKem768,
        SeedAlgorithm::MlKem1024 => KemAlgorithm::MlKem1024,
    };
    let ciphertext = bound_ciphertext(&packet, algorithm, &recipient.public_key())?;
    let secret = recipient
        .decapsulate(&ciphertext)
        .map_err(|_| PacketError::Integrity("KEM decapsulation failed"))?;
    decrypt_packet(params, packet, BOUND_VERSION, Some(&secret[..]))
}

#[cfg(any(feature = "pqc-bound", feature = "pqc-bound-rustcrypto-only"))]
fn bound_ciphertext(
    packet: &Packet,
    algorithm: KemAlgorithm,
    public_key: &[u8],
) -> Result<Vec<u8>, PacketError> {
    if packet.header.version != BOUND_VERSION || packet.header.session.is_some() {
        return Err(PacketError::Invalid("unsupported KEM-bound packet"));
    }
    let header = &packet.header.kem;
    if header.kem != algorithm.name() || header.rbkem.is_some() || header.ss.is_some() {
        return Err(PacketError::Invalid("KEM metadata mismatch"));
    }
    if header.pk.as_deref() != Some(base64_encode(public_key).as_str()) {
        return Err(PacketError::Invalid("recipient KEM key mismatch"));
    }
    let encoded = header
        .ctkem
        .as_deref()
        .ok_or(PacketError::Invalid("missing KEM ciphertext"))?;
    let expected = match algorithm {
        KemAlgorithm::MlKem768 => 1451,
        KemAlgorithm::MlKem1024 => 2091,
        KemAlgorithm::None => return Err(PacketError::Invalid("missing KEM algorithm")),
    };
    if encoded.len() != expected {
        return Err(PacketError::Invalid(
            "invalid KEM ciphertext encoding length",
        ));
    }
    base64_decode(encoded)
}

fn decrypt_packet(
    params: &DecryptParams<'_>,
    packet: Packet,
    version: &str,
    secret: Option<&[u8]>,
) -> Result<DecryptOk, PacketError> {
    if packet.header.version != version {
        return Err(PacketError::Invalid("unsupported packet version"));
    }
    if packet.header.session.is_some() {
        return Err(PacketError::Invalid(
            "session field present in one-shot packet",
        ));
    }
    if !packet
        .header
        .salts
        .matches(params.password_salt, params.salts)
    {
        return Err(PacketError::Invalid("salt mismatch"));
    }
    if !packet.header.profile.matches_profile(&params.profile) {
        return Err(PacketError::Invalid("profile mismatch"));
    }
    if secret.is_none() {
        ensure_strict(&packet.header.kem, params.strict)?;
    }

    let (coord_id, coord, keys) = derive_material(
        params.password,
        params.password_salt,
        params.salts,
        params.profile,
        params.calibration,
        secret.map(|value| (&packet.header.kem, value, packet.header.aead.alg)),
    )?;

    if packet.header.calib_id != params.calibration.id.as_str() {
        return Err(PacketError::Integrity("calibration id mismatch"));
    }
    if packet.header.coord_digest != coord_digest(&coord) {
        return Err(PacketError::Integrity("coord digest mismatch"));
    }

    let aad_digest_value = aad_digest(params.aad);
    if packet.header.aead.aad_digest != aad_digest_value {
        return Err(PacketError::Invalid("aad mismatch"));
    }

    verify_header_mac(&packet.header, &keys.header_mac)?;
    verify_body_pmac(&keys.body_mac, &packet.ciphertext, &packet.body_pmac)?;

    let nonce_bytes = base64_decode(&packet.header.aead.nonce)?;
    let expected_len = crate::crypto::nonce_length(packet.header.aead.alg);
    if nonce_bytes.len() != expected_len {
        return Err(PacketError::Invalid("nonce length invalid"));
    }

    let plaintext = crate::crypto::decrypt_aead(
        packet.header.aead.alg,
        &keys.aead,
        &nonce_bytes,
        &packet.ciphertext,
        params.aad,
    )?;

    if plaintext.len() != packet.header.sizes.plaintext {
        return Err(PacketError::Integrity("plaintext size mismatch"));
    }

    let metadata = SessionMetadata::from_header(&packet.header).with_coord(coord_id.clone(), coord);
    let transcript = packet.transcript_hash(params.aad)?;
    let packet_id = packet.packet_id()?;

    Ok(DecryptOk {
        plaintext,
        header: packet.header,
        coord_id,
        coord,
        metadata,
        transcript,
        packet_id,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use aunsorm_core::session::SessionRatchet;
    use aunsorm_core::{calibration::calib_from_text, salts::Salts, KdfPreset, KdfProfile};

    use crate::crypto::{compute_header_mac, derive_keys};
    use crate::header::HeaderSalts;
    use crate::{
        decrypt_session, encrypt_session, peek_header, SessionDecryptParams, SessionEncryptParams,
        SessionStore,
    };

    const PASSWORD: &str = "correct horse battery staple";

    fn test_salts() -> Salts {
        Salts::new(
            b"calib-salt-12345".to_vec(),
            b"chain-salt-54321".to_vec(),
            b"coord-salt-11111".to_vec(),
        )
        .expect("salts")
    }

    #[cfg(feature = "pqc-bound")]
    #[test]
    fn bound_one_shot_requires_recipient_and_password() {
        use aunsorm_pqc::kem::KemKeyPair;

        let profile = KdfProfile::preset(KdfPreset::Low);
        let salts = test_salts();
        let (calibration, _) = calib_from_text(b"org-salt", "bound-note").expect("calibration");
        for algorithm in [KemAlgorithm::MlKem768, KemAlgorithm::MlKem1024] {
            let pair = KemKeyPair::generate(algorithm).expect("recipient keypair");
            let other = KemKeyPair::generate(algorithm).expect("different recipient");
            for aead in [AeadAlgorithm::AesGcm, AeadAlgorithm::Chacha20Poly1305] {
                let params = EncryptParams {
                    password: PASSWORD,
                    password_salt: b"password-salt-888",
                    calibration: &calibration,
                    salts: &salts,
                    plaintext: b"bound plaintext",
                    aad: b"bound aad",
                    profile,
                    algorithm: aead,
                    strict: true,
                    kem: None,
                };
                let packet = encrypt_pqc_one_shot(&params, pair.public_key()).expect("encrypt");
                assert_eq!(packet.header.version, BOUND_VERSION);
                assert!(packet.header.kem.ss.is_none());
                let encoded = packet.to_base64().expect("encode");
                let mut open = DecryptParams {
                    password: PASSWORD,
                    password_salt: params.password_salt,
                    calibration: &calibration,
                    salts: &salts,
                    profile,
                    aad: params.aad,
                    strict: true,
                    packet: &encoded,
                };
                let decrypted = decrypt_pqc_one_shot(&open, pair.secret_key()).expect("decrypt");
                assert_eq!(decrypted.plaintext, params.plaintext);
                assert!(decrypt_one_shot(&open).is_err());
                assert!(decrypt_pqc_one_shot(&open, other.secret_key()).is_err());
                open.password = "wrong password";
                assert!(decrypt_pqc_one_shot(&open, pair.secret_key()).is_err());
                open.password = PASSWORD;
                let mut tampered = packet.clone();
                let mut ct = base64_decode(packet.header.kem.ctkem.as_deref().unwrap()).unwrap();
                ct[0] ^= 1;
                tampered.header.kem.ctkem = Some(base64_encode(&ct));
                let invalid = tampered.to_base64().unwrap();
                open.packet = &invalid;
                assert!(decrypt_pqc_one_shot(&open, pair.secret_key()).is_err());
            }
        }
    }

    #[cfg(feature = "pqc-bound-rustcrypto-only")]
    fn exercise_seed_packet(algorithm: KemAlgorithm, seed_algorithm: SeedAlgorithm) {
        let profile = KdfProfile::preset(KdfPreset::Low);
        let salts = test_salts();
        let (calibration, _) = calib_from_text(b"org-salt", "seed-note").unwrap();
        let mut rng = NativeRngBridge::try_new().unwrap();
        let seed = SeedKey::generate(seed_algorithm, &mut rng).unwrap();
        let other = SeedKey::generate(seed_algorithm, &mut rng).unwrap();
        let public = KemPublicKey::from_bytes_rustcrypto(algorithm, &seed.public_key()).unwrap();
        #[cfg(feature = "pqc-bound")]
        let legacy = kem::KemKeyPair::generate(algorithm).unwrap();
        for aead in [AeadAlgorithm::AesGcm, AeadAlgorithm::Chacha20Poly1305] {
            let params = EncryptParams {
                password: PASSWORD,
                password_salt: b"password-salt-888",
                calibration: &calibration,
                salts: &salts,
                plaintext: b"seed packet plaintext",
                aad: b"seed packet aad",
                profile,
                algorithm: aead,
                strict: true,
                kem: None,
            };
            let packet = encrypt_pqc_one_shot_rustcrypto(&params, &public).unwrap();
            assert_eq!(packet.header.version, BOUND_VERSION);
            assert!(packet.header.kem.ss.is_none());
            assert!(packet.header.kem.rbkem.is_none());
            let encoded = packet.to_base64().unwrap();
            let mut open = DecryptParams {
                password: PASSWORD,
                password_salt: params.password_salt,
                calibration: &calibration,
                salts: &salts,
                profile,
                aad: params.aad,
                strict: true,
                packet: &encoded,
            };
            assert_eq!(
                decrypt_pqc_one_shot_seed(&open, &seed).unwrap().plaintext,
                params.plaintext
            );
            assert!(decrypt_one_shot(&open).is_err());
            assert!(decrypt_pqc_one_shot_seed(&open, &other).is_err());
            open.strict = false;
            assert!(decrypt_one_shot(&open).is_err());
            assert!(decrypt_pqc_one_shot_seed(&open, &other).is_err());
            open.strict = true;
            open.password = "wrong password";
            assert!(decrypt_pqc_one_shot_seed(&open, &seed).is_err());
            open.password = PASSWORD;
            open.aad = b"wrong aad";
            assert!(decrypt_pqc_one_shot_seed(&open, &seed).is_err());
            open.aad = params.aad;
            assert_seed_packet_tampering(&open, &packet, &seed);

            #[cfg(feature = "pqc-bound")]
            {
                let legacy_public =
                    KemPublicKey::from_bytes_rustcrypto(algorithm, legacy.public_key().as_bytes())
                        .unwrap();
                let to_legacy = encrypt_pqc_one_shot_rustcrypto(&params, &legacy_public)
                    .unwrap()
                    .to_base64()
                    .unwrap();
                open.packet = &to_legacy;
                assert_eq!(
                    decrypt_pqc_one_shot(&open, legacy.secret_key())
                        .unwrap()
                        .plaintext,
                    params.plaintext
                );
                let to_seed = encrypt_pqc_one_shot(&params, &public)
                    .unwrap()
                    .to_base64()
                    .unwrap();
                open.packet = &to_seed;
                assert_eq!(
                    decrypt_pqc_one_shot_seed(&open, &seed).unwrap().plaintext,
                    params.plaintext
                );
            }
        }
    }

    #[cfg(feature = "pqc-bound-rustcrypto-only")]
    fn assert_seed_packet_tampering(open: &DecryptParams<'_>, packet: &Packet, seed: &SeedKey) {
        let mut wrong_suite = packet.clone();
        wrong_suite.header.kem.kem = "none".to_owned();
        let mut wrong_public = packet.clone();
        wrong_public.header.kem.pk = Some("wrong-recipient".to_owned());
        let mut wrong_version = packet.clone();
        wrong_version.header.version = VERSION.to_owned();
        let mut wrong_header = packet.clone();
        wrong_header.header.hdrmac = "wrong-tag".to_owned();
        let mut wrong_body = packet.clone();
        wrong_body.ciphertext[0] ^= 1;
        let mut wrong_kem = packet.clone();
        let mut ct = base64_decode(packet.header.kem.ctkem.as_deref().unwrap()).unwrap();
        ct[0] ^= 1;
        wrong_kem.header.kem.ctkem = Some(base64_encode(&ct));
        let mut short_kem = packet.clone();
        short_kem.header.kem.ctkem = Some(base64_encode(&ct[..1]));
        for altered in [
            wrong_suite,
            wrong_public,
            wrong_version,
            wrong_header,
            wrong_body,
            wrong_kem,
            short_kem,
        ] {
            let encoded = altered.to_base64().unwrap();
            let rejected = DecryptParams {
                packet: &encoded,
                ..*open
            };
            assert!(decrypt_pqc_one_shot_seed(&rejected, seed).is_err());
        }
    }

    #[cfg(feature = "pqc-bound-rustcrypto-only")]
    #[test]
    fn rustcrypto_bound_packet_768() {
        exercise_seed_packet(KemAlgorithm::MlKem768, SeedAlgorithm::MlKem768);
    }

    #[cfg(feature = "pqc-bound-rustcrypto-only")]
    #[test]
    fn rustcrypto_bound_packet_1024() {
        exercise_seed_packet(KemAlgorithm::MlKem1024, SeedAlgorithm::MlKem1024);
    }

    #[test]
    fn bound_kdf_changes_all_keys_when_kem_secret_changes() {
        let kem = HeaderKem {
            kem: "ml-kem-768".to_owned(),
            pk: Some("test-public-context".to_owned()),
            ctkem: Some("test-ciphertext-context".to_owned()),
            rbkem: None,
            ss: None,
        };
        let algorithm = AeadAlgorithm::AesGcm;
        let first = derive_bound_keys(&[1; 32], &[2; 32], "calib", &kem, algorithm).unwrap();
        let second = derive_bound_keys(&[1; 32], &[3; 32], "calib", &kem, algorithm).unwrap();
        assert_ne!(first.aead, second.aead);
        assert_ne!(first.header_mac, second.header_mac);
        assert_ne!(first.body_mac, second.body_mac);
        let changed = derive_bound_keys(
            &[1; 32],
            &[2; 32],
            "calib",
            &kem,
            AeadAlgorithm::Chacha20Poly1305,
        )
        .unwrap();
        assert_ne!(first.aead, changed.aead);
        assert!(derive_bound_keys(&[1; 32], &[2; 31], "calib", &kem, algorithm).is_err());
    }

    #[test]
    fn one_shot_roundtrip() {
        let profile = KdfProfile::preset(KdfPreset::Low);
        let salts = test_salts();
        let (calibration, _) = calib_from_text(b"org-salt", "note").expect("calibration");
        let password_salt = b"password-salt-888";
        let packet = encrypt_one_shot(EncryptParams {
            password: PASSWORD,
            password_salt,
            calibration: &calibration,
            salts: &salts,
            plaintext: b"super secret",
            aad: b"meta",
            profile,
            algorithm: AeadAlgorithm::AesGcm,
            strict: false,
            kem: None,
        })
        .expect("encrypt");

        let encoded = packet.to_base64().expect("encode");
        let expected_id = packet.packet_id().expect("packet id");
        let decrypt_params = DecryptParams {
            password: PASSWORD,
            password_salt,
            calibration: &calibration,
            salts: &salts,
            profile,
            aad: b"meta",
            strict: false,
            packet: &encoded,
        };
        let decrypted = decrypt_one_shot(&decrypt_params).expect("decrypt");

        assert_eq!(decrypted.plaintext, b"super secret");
        assert!(decrypted.metadata.coord_id.is_some());
        assert!(decrypted.metadata.coord.is_some());
        assert_eq!(decrypted.packet_id, expected_id);

        let header = peek_header(&encoded).expect("peek");
        assert_eq!(header.calib_id, decrypted.header.calib_id);

        // Formatting the result must not reveal the plaintext or coordinate.
        let rendered = format!("{decrypted:?}");
        let secret_bytes = |bytes: &[u8]| format!("{bytes:?}");
        assert!(rendered.contains("plaintext_len: 12"));
        assert!(!rendered.contains(&secret_bytes(b"super secret")));
        assert!(!rendered.contains(&secret_bytes(&decrypted.coord)));
        assert!(!format!("{:?}", decrypted.metadata).contains(&secret_bytes(&decrypted.coord)));
    }

    #[test]
    fn packet_id_stable_across_serialization() {
        let profile = KdfProfile::preset(KdfPreset::Low);
        let salts = test_salts();
        let (calibration, _) = calib_from_text(b"org-salt", "note").expect("calibration");
        let packet = encrypt_one_shot(EncryptParams {
            password: PASSWORD,
            password_salt: b"password-salt-777",
            calibration: &calibration,
            salts: &salts,
            plaintext: b"deterministic",
            aad: b"aad",
            profile,
            algorithm: AeadAlgorithm::Chacha20Poly1305,
            strict: false,
            kem: None,
        })
        .expect("encrypt");

        let first = packet.packet_id().expect("packet id");
        let encoded = packet.to_base64().expect("encode");
        let decoded = Packet::from_base64(&encoded).expect("decode");
        let second = decoded.packet_id().expect("packet id");

        assert_eq!(first, second);
        assert_eq!(first.to_hex().len(), PacketId::LENGTH * 2);
        assert_eq!(first.as_bytes().len(), PacketId::LENGTH);
    }

    #[test]
    fn strict_one_shot_never_accepts_public_labels_as_key_binding() {
        let mut kem = HeaderKem::none();
        assert!(matches!(
            ensure_strict(&kem, true),
            Err(PacketError::Strict("kem material required in strict mode"))
        ));
        for label in ["ml-kem-768", "ml-kem-1024", "unknown", ""] {
            kem.kem = label.to_owned();
            assert!(matches!(
                ensure_strict(&kem, true),
                Err(PacketError::Strict(
                    "one-shot strict mode requires cryptographic KEM key binding"
                ))
            ));
            assert!(ensure_strict(&kem, false).is_ok());
        }
    }

    #[test]
    fn rejects_explicit_kem_secret_before_packet_construction() {
        let payload = KemPayload {
            kem: "ml-kem-768",
            pk: None,
            ctkem: None,
            rbkem: None,
            ss: Some(b"synthetic-secret"),
        };
        assert!(matches!(
            build_kem(Some(payload)),
            Err(PacketError::Invalid(_))
        ));
    }

    #[test]
    fn kem_header_rejects_secret_in_direct_json() {
        let mut kem = HeaderKem::none();
        kem.ss = Some("synthetic-secret".to_owned());
        assert!(serde_json::to_string(&kem).is_err());
        for json in [
            r#"{"kem":"none","ss":"synthetic-secret"}"#,
            r#"{"kem":"none","ss":""}"#,
            r#"{"kem":"none","ss":[]}"#,
        ] {
            assert!(serde_json::from_str::<HeaderKem>(json).is_err());
        }
        let clean: HeaderKem =
            serde_json::from_str(r#"{"kem":"none","ss":null}"#).expect("legacy null");
        assert!(clean.ss.is_none());
        assert_eq!(
            serde_json::to_string(&clean).expect("clean header"),
            r#"{"kem":"none"}"#
        );
    }

    #[cfg(feature = "pqc-bound")]
    #[test]
    fn legacy_one_shot_rejects_strict_mode_even_with_real_kem_metadata() {
        let profile = KdfProfile::preset(KdfPreset::Low);
        let salts = test_salts();
        let (calibration, _) = calib_from_text(b"org-salt", "strict-note").expect("calibration");
        let password_salt = b"password-salt-999";

        let kem_keys =
            aunsorm_pqc::kem::KemKeyPair::generate(aunsorm_pqc::kem::KemAlgorithm::MlKem768)
                .expect("kem keypair");
        let kem_bundle = aunsorm_pqc::kem::encapsulate(
            aunsorm_pqc::kem::KemAlgorithm::MlKem768,
            kem_keys.public_key(),
        )
        .expect("encapsulate");
        let kem_payload = kem_bundle.packet_payload(kem_keys.public_key());
        let make_params = |strict| EncryptParams {
            password: PASSWORD,
            password_salt,
            calibration: &calibration,
            salts: &salts,
            plaintext: b"legacy secret",
            aad: b"meta",
            profile,
            algorithm: AeadAlgorithm::AesGcm,
            strict,
            kem: Some(KemPayload {
                kem: kem_payload.kem,
                pk: kem_payload.public_key,
                ctkem: kem_payload.ciphertext,
                rbkem: kem_payload.responder_key,
                ss: kem_payload.shared_secret,
            }),
        };
        assert!(matches!(
            encrypt_one_shot(make_params(true)),
            Err(PacketError::Strict(
                "one-shot strict mode requires cryptographic KEM key binding"
            ))
        ));
        let packet = encrypt_one_shot(make_params(false)).expect("legacy encrypt");

        assert!(packet.header.kem.ss.is_none());
        let encoded = packet.to_base64().expect("encode");
        let mut wire: serde_json::Value =
            serde_json::from_slice(&base64_decode(&encoded).expect("base64")).expect("JSON");
        assert!(wire["header"]["kem"].get("ss").is_none());
        assert_eq!(
            wire["header"]["kem"]["ctkem"].as_str(),
            packet.header.kem.ctkem.as_deref()
        );

        // Legacy secret-bearing wire packets must fail even in metadata-only readers.
        wire["header"]["kem"]["ss"] = serde_json::json!("synthetic-legacy-value");
        let legacy = base64_encode(&serde_json::to_vec(&wire).expect("legacy JSON"));
        assert!(matches!(
            Packet::from_base64(&legacy),
            Err(PacketError::Serialization(_))
        ));
        assert!(matches!(
            peek_header(&legacy),
            Err(PacketError::Serialization(_))
        ));

        let mut invalid_packet = packet;
        invalid_packet.header.kem.ss = Some("synthetic-legacy-value".to_owned());
        assert!(invalid_packet.to_base64().is_err());
        assert!(invalid_packet.packet_id().is_err());
        let mut decrypt_params = DecryptParams {
            password: PASSWORD,
            password_salt,
            calibration: &calibration,
            salts: &salts,
            profile,
            aad: b"meta",
            strict: true,
            packet: &encoded,
        };
        assert!(matches!(
            decrypt_one_shot(&decrypt_params),
            Err(PacketError::Strict(
                "one-shot strict mode requires cryptographic KEM key binding"
            ))
        ));
        decrypt_params.strict = false;
        let decrypted = decrypt_one_shot(&decrypt_params).expect("legacy decrypt");
        assert_eq!(decrypted.plaintext, b"legacy secret");
    }

    #[test]
    fn decrypt_rejects_wrong_calibration() {
        let profile = KdfProfile::preset(KdfPreset::Low);
        let salts = test_salts();
        let (calibration, _) = calib_from_text(b"org-salt", "note").expect("calibration");
        let password_salt = b"password-salt-888";
        let packet = encrypt_one_shot(EncryptParams {
            password: PASSWORD,
            password_salt,
            calibration: &calibration,
            salts: &salts,
            plaintext: b"super secret",
            aad: b"meta",
            profile,
            algorithm: AeadAlgorithm::AesGcm,
            strict: false,
            kem: None,
        })
        .expect("encrypt");
        let encoded = packet.to_base64().expect("encode");

        let (wrong_calibration, _) =
            calib_from_text(b"org-salt", "wrong-note").expect("calibration");
        let wrong_params = DecryptParams {
            password: PASSWORD,
            password_salt,
            calibration: &wrong_calibration,
            salts: &salts,
            profile,
            aad: b"meta",
            strict: false,
            packet: &encoded,
        };
        let err = decrypt_one_shot(&wrong_params).expect_err("should fail");

        assert!(matches!(
            err,
            PacketError::Integrity(message) if message == "calibration id mismatch"
        ));
    }

    #[test]
    fn salt_digest_tampering_triggers_mismatch() {
        let profile = KdfProfile::preset(KdfPreset::Low);
        let salts = test_salts();
        let (calibration, _) = calib_from_text(b"org-salt", "note").expect("calibration");
        let password_salt = b"password-salt-888";
        let packet = encrypt_one_shot(EncryptParams {
            password: PASSWORD,
            password_salt,
            calibration: &calibration,
            salts: &salts,
            plaintext: b"super secret",
            aad: b"meta",
            profile,
            algorithm: AeadAlgorithm::AesGcm,
            strict: false,
            kem: None,
        })
        .expect("encrypt");
        let encoded = packet.to_base64().expect("encode");

        let mut tampered = Packet::from_base64(&encoded).expect("decode");
        let fake_password_salt = b"rogue-password-salt";
        let fake_salts = Salts::new(
            b"rogue-calib-salt-1".to_vec(),
            b"rogue-chain-salt-2".to_vec(),
            b"rogue-coord-salt-3".to_vec(),
        )
        .expect("fake salts");
        tampered.header.salts = HeaderSalts::from_bytes(fake_password_salt, &fake_salts);

        let (_seed, pdk, _) = derive_seed64_and_pdk(
            PASSWORD,
            password_salt,
            salts.calibration(),
            salts.chain(),
            profile,
        )
        .expect("derive seed and keys");
        let keys = derive_keys(pdk.as_ref(), calibration.id.as_str()).expect("derive keys");
        tampered.header.hdrmac =
            compute_header_mac(&tampered.header, &keys.header_mac).expect("recompute header mac");

        let tampered_encoded = tampered.to_base64().expect("encode tampered");
        let params = DecryptParams {
            password: PASSWORD,
            password_salt,
            calibration: &calibration,
            salts: &salts,
            profile,
            aad: b"meta",
            strict: false,
            packet: &tampered_encoded,
        };
        let err = decrypt_one_shot(&params).expect_err("salt tampering should fail");

        assert!(matches!(
            err,
            PacketError::Invalid(message) if message == "salt mismatch"
        ));
    }

    #[cfg(feature = "aes-siv")]
    #[test]
    fn aes_siv_roundtrip() {
        let profile = KdfProfile::preset(KdfPreset::Low);
        let salts = test_salts();
        let (calibration, _) = calib_from_text(b"org-salt", "siv-note").expect("calibration");
        let password_salt = b"password-salt-siv";
        let packet = encrypt_one_shot(EncryptParams {
            password: PASSWORD,
            password_salt,
            calibration: &calibration,
            salts: &salts,
            plaintext: b"aes-siv secret",
            aad: b"meta",
            profile,
            algorithm: AeadAlgorithm::AesSiv,
            strict: false,
            kem: None,
        })
        .expect("encrypt");

        let encoded = packet.to_base64().expect("encode");
        let decrypt_params = DecryptParams {
            password: PASSWORD,
            password_salt,
            calibration: &calibration,
            salts: &salts,
            profile,
            aad: b"meta",
            strict: false,
            packet: &encoded,
        };
        let decrypted = decrypt_one_shot(&decrypt_params).expect("decrypt");

        assert_eq!(decrypted.plaintext, b"aes-siv secret");
        assert_eq!(decrypted.header.aead.alg, AeadAlgorithm::AesSiv);
    }

    #[test]
    fn session_roundtrip() {
        let profile = KdfProfile::preset(KdfPreset::Low);
        let salts = test_salts();
        let (calibration, _) = calib_from_text(b"org-salt", "session-note").expect("calibration");
        let password_salt = b"password-salt-888";
        let bootstrap = encrypt_one_shot(EncryptParams {
            password: PASSWORD,
            password_salt,
            calibration: &calibration,
            salts: &salts,
            plaintext: b"bootstrap",
            aad: b"meta",
            profile,
            algorithm: AeadAlgorithm::Chacha20Poly1305,
            strict: false,
            kem: None,
        })
        .expect("encrypt");
        let encoded = bootstrap.to_base64().expect("encode");
        let bootstrap_params = DecryptParams {
            password: PASSWORD,
            password_salt,
            calibration: &calibration,
            salts: &salts,
            profile,
            aad: b"meta",
            strict: false,
            packet: &encoded,
        };
        let bootstrap_ok = decrypt_one_shot(&bootstrap_params).expect("decrypt");

        let metadata = bootstrap_ok.metadata;
        let sender_root = [7_u8; 32];
        let receiver_root = [7_u8; 32];
        let session_id = [9_u8; 16];
        let mut sender = SessionRatchet::new(sender_root, session_id, false);
        let mut receiver = SessionRatchet::new(receiver_root, session_id, false);

        let encrypt_params = SessionEncryptParams {
            ratchet: &mut sender,
            metadata: &metadata,
            plaintext: b"session secret",
            aad: b"session aad",
        };
        let (packet, outcome) = encrypt_session(encrypt_params).expect("session encrypt");
        assert_eq!(outcome.message_no, 0);

        let encoded_session = packet.to_base64().expect("session encode");
        let mut store = SessionStore::new();
        let decrypt_params = SessionDecryptParams {
            ratchet: &mut receiver,
            metadata: &metadata,
            store: &mut store,
            aad: b"session aad",
            packet: &encoded_session,
        };
        let (decrypted, recv_outcome) = decrypt_session(decrypt_params).expect("session decrypt");

        assert_eq!(decrypted.plaintext, b"session secret");
        assert_eq!(recv_outcome.message_no, 0);
        assert_eq!(receiver.message_no(), 1);
        assert!(!store.register(session_id, recv_outcome.message_no));

        let replay_params = SessionDecryptParams {
            ratchet: &mut receiver,
            metadata: &metadata,
            store: &mut store,
            aad: b"session aad",
            packet: &encoded_session,
        };
        let replay = decrypt_session(replay_params);
        assert!(matches!(
            replay,
            Err(PacketError::Replay | PacketError::Invalid(_))
        ));
    }
}
