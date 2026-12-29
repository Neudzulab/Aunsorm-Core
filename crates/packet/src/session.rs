use std::collections::{HashSet, VecDeque};
use std::convert::TryInto;

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use aunsorm_core::session::{SessionRatchet, StepSecret};

use crate::crypto::{
    aad_digest, base64_decode, base64_encode, compute_body_pmac, compute_header_mac,
    constant_time_eq, coord_digest_bytes, decrypt_aead, derive_keys, nonce_length,
    verify_body_pmac, verify_header_mac,
};
use crate::error::PacketError;
use crate::header::{
    AeadAlgorithm, Header, HeaderAead, HeaderKem, HeaderProfile, HeaderSalts, HeaderSession,
    HeaderSizes,
};
use crate::packet::{DecryptOk, Packet};

#[cfg(feature = "aes-siv")]
use hkdf::Hkdf;
#[cfg(feature = "aes-siv")]
use sha2::Sha256;

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionMetadata {
    pub version: String,
    pub profile: HeaderProfile,
    pub calib_id: String,
    pub coord_digest: String,
    pub coord_id: Option<String>,
    pub coord: Option<[u8; 32]>,
    pub salts: HeaderSalts,
    pub kem: HeaderKem,
    pub algorithm: AeadAlgorithm,
}

/// The secret coordinate is reported only as present or absent.
impl std::fmt::Debug for SessionMetadata {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SessionMetadata")
            .field("version", &self.version)
            .field("profile", &self.profile)
            .field("calib_id", &self.calib_id)
            .field("coord_digest", &self.coord_digest)
            .field("coord_id", &self.coord_id)
            .field("coord", &self.coord.map(|_| "[redacted]"))
            .field("salts", &self.salts)
            .field("kem", &self.kem)
            .field("algorithm", &self.algorithm)
            .finish()
    }
}

impl SessionMetadata {
    #[must_use]
    pub fn from_header(header: &Header) -> Self {
        Self {
            version: header.version.clone(),
            profile: header.profile,
            calib_id: header.calib_id.clone(),
            coord_digest: header.coord_digest.clone(),
            coord_id: None,
            coord: None,
            salts: header.salts.clone(),
            kem: header.kem.clone(),
            algorithm: header.aead.alg,
        }
    }

    #[must_use]
    pub fn with_coord(mut self, coord_id: String, coord: [u8; 32]) -> Self {
        self.coord_id = Some(coord_id);
        self.coord = Some(coord);
        self
    }

    /// Verilen başlığın oturum meta verisiyle uyumlu olduğunu doğrular.
    ///
    /// # Errors
    /// Başlık meta veriyle uyuşmazsa `PacketError::Invalid` döner.
    pub fn ensure_matches(&self, header: &Header) -> Result<(), PacketError> {
        if self.version != header.version
            || self.profile != header.profile
            || self.calib_id != header.calib_id
            || self.coord_digest != header.coord_digest
            || self.salts != header.salts
            || self.kem != header.kem
            || self.algorithm != header.aead.alg
        {
            return Err(PacketError::Invalid("session metadata mismatch"));
        }
        Ok(())
    }

    // Caller has established that this commitment matches the authenticated header.
    fn verified_coordinate(&self) -> Result<(String, [u8; 32]), PacketError> {
        let coord_id = self
            .coord_id
            .as_deref()
            .ok_or(PacketError::Invalid("coord id unavailable"))?;
        let coord = self
            .coord
            .ok_or(PacketError::Invalid("coord unavailable"))?;
        let digest = coord_digest_bytes(&coord);

        // V1 stores the same digest in two different encodings.
        if base64_encode(&digest) != self.coord_digest {
            return Err(PacketError::Integrity("coord digest mismatch"));
        }
        if URL_SAFE_NO_PAD.encode(digest) != coord_id {
            return Err(PacketError::Integrity("coord id mismatch"));
        }
        Ok((coord_id.to_owned(), coord))
    }

    /// Checks the legacy session metadata policy, not the origin of the ratchet root.
    ///
    /// Successful validation does not prove that a KEM secret was used to
    /// establish the session. KEM-bound one-shot packets cannot bootstrap this
    /// session protocol. Callers that require verified PQ bootstrap must not
    /// select this protocol.
    ///
    /// # Errors
    /// Gizli KEM alanı varsa `PacketError::Invalid`, strict kip etkin ve KEM bilgisi
    /// boş ise `PacketError::Strict` döner.
    pub fn ensure_strict(&self, strict: bool) -> Result<(), PacketError> {
        if self.version == crate::packet::BOUND_VERSION {
            return Err(PacketError::Strict(
                "KEM-bound session bootstrap is not implemented",
            ));
        }
        if self.kem.ss.is_some() {
            return Err(PacketError::Invalid(
                "KEM secret is forbidden in packet metadata",
            ));
        }
        if strict && self.kem.kem == "none" {
            Err(PacketError::Strict("kem material required in strict mode"))
        } else {
            Ok(())
        }
    }
}

pub struct SessionEncryptParams<'a> {
    pub ratchet: &'a mut SessionRatchet,
    pub metadata: &'a SessionMetadata,
    pub plaintext: &'a [u8],
    pub aad: &'a [u8],
}

pub struct SessionDecryptParams<'a> {
    pub ratchet: &'a mut SessionRatchet,
    pub metadata: &'a SessionMetadata,
    pub store: &'a mut SessionStore,
    pub aad: &'a [u8],
    pub packet: &'a str,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SessionStepOutcome {
    pub session_id: [u8; 16],
    pub message_no: u64,
}

const DEFAULT_SESSION_STORE_CAPACITY: usize = 1024;

#[derive(Debug)]
pub struct SessionStore {
    seen: HashSet<([u8; 16], u64)>,
    order: VecDeque<([u8; 16], u64)>,
    capacity: usize,
}

impl Default for SessionStore {
    fn default() -> Self {
        Self::with_capacity(DEFAULT_SESSION_STORE_CAPACITY)
    }
}

impl SessionStore {
    /// Creates a new session store with the default bounded capacity.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates a new session store with the provided bounded capacity.
    #[must_use]
    pub fn with_capacity(capacity: usize) -> Self {
        let bounded = capacity.max(1);
        Self {
            seen: HashSet::with_capacity(bounded),
            order: VecDeque::with_capacity(bounded),
            capacity: bounded,
        }
    }

    fn is_registered(&self, session_id: [u8; 16], message_no: u64) -> bool {
        self.seen.contains(&(session_id, message_no))
    }

    /// Registers the `(session_id, message_no)` pair, evicting the oldest
    /// entry when the store reaches its capacity. Returns `true` when the
    /// pair was not present and is recorded, `false` when it was already seen.
    pub fn register(&mut self, session_id: [u8; 16], message_no: u64) -> bool {
        let key = (session_id, message_no);
        if self.seen.contains(&key) {
            return false;
        }

        if self.seen.len() == self.capacity {
            if let Some(oldest) = self.order.pop_front() {
                self.seen.remove(&oldest);
            }
        }

        self.order.push_back(key);
        self.seen.insert(key);
        true
    }
}

fn session_nonce_for_algorithm(
    algorithm: AeadAlgorithm,
    base_nonce: &[u8; 12],
    step_secret: &[u8],
) -> Result<Vec<u8>, PacketError> {
    const STEP_SECRET_LEN: usize = 32;

    if step_secret.len() != STEP_SECRET_LEN {
        return Err(PacketError::Aead("step secret must be 32 bytes"));
    }

    match algorithm {
        AeadAlgorithm::AesGcm | AeadAlgorithm::Chacha20Poly1305 => Ok(base_nonce.to_vec()),
        #[cfg(feature = "aes-siv")]
        AeadAlgorithm::AesSiv => {
            let mut nonce = vec![0_u8; nonce_length(algorithm)];
            let hk = Hkdf::<Sha256>::new(Some(step_secret), base_nonce);
            hk.expand(b"Aunsorm/1.01/session-siv-nonce", &mut nonce)
                .map_err(|_| PacketError::Aead("hkdf expand failed"))?;
            Ok(nonce)
        }
    }
}

/// Oturum ratchet'ı kullanarak şifreli paket üretir.
///
/// Ratchet yalnızca paket tamamen oluşturulduğunda ilerler. Sonraki dosya veya
/// ağ işlemleri bunun dışındadır.
///
/// # Errors
/// Strict politika ihlali veya kriptografik işlemler başarısız olduğunda `PacketError` döner.
#[allow(clippy::needless_pass_by_value)]
pub fn encrypt_session(
    params: SessionEncryptParams<'_>,
) -> Result<(Packet, SessionStepOutcome), PacketError> {
    let SessionEncryptParams {
        ratchet,
        metadata,
        plaintext,
        aad,
    } = params;
    metadata.ensure_strict(ratchet.is_strict())?;
    with_prepared_send(ratchet, |session_id, step| {
        build_session_packet(metadata, plaintext, aad, session_id, step)
    })
}

fn with_prepared_send<T>(
    ratchet: &mut SessionRatchet,
    build: impl FnOnce([u8; 16], &StepSecret) -> Result<T, PacketError>,
) -> Result<(T, SessionStepOutcome), PacketError> {
    let session_id = ratchet.session_id();
    let prepared = ratchet.prepare_step()?;
    let step = prepared.step();
    let output = build(session_id, step)?;
    let outcome = SessionStepOutcome {
        session_id,
        message_no: step.message_no(),
    };

    // Keep fallible construction above the in-memory commit.
    drop(prepared.commit());
    Ok((output, outcome))
}

fn build_session_packet(
    metadata: &SessionMetadata,
    plaintext: &[u8],
    aad: &[u8],
    session_id: [u8; 16],
    step: &StepSecret,
) -> Result<Packet, PacketError> {
    let step_secret = Zeroizing::new(*step.step_secret());
    let message_secret = Zeroizing::new(*step.message_secret());
    let nonce_bytes =
        session_nonce_for_algorithm(metadata.algorithm, step.nonce(), step_secret.as_ref())?;
    let label = format!("{}:{}", metadata.calib_id, step.message_no());
    let step_key: &[u8; 32] = step_secret
        .as_ref()
        .try_into()
        .map_err(|_| PacketError::Aead("step secret length invalid"))?;
    let message_key: &[u8; 32] = message_secret
        .as_ref()
        .try_into()
        .map_err(|_| PacketError::Aead("message secret length invalid"))?;
    let keys = derive_keys(step_key, &label)?;
    let aad_digest_value = aad_digest(aad);

    let mut header = Header {
        version: metadata.version.clone(),
        profile: metadata.profile,
        calib_id: metadata.calib_id.clone(),
        coord_digest: metadata.coord_digest.clone(),
        salts: metadata.salts.clone(),
        kem: metadata.kem.clone(),
        aead: HeaderAead {
            alg: metadata.algorithm,
            nonce: base64_encode(&nonce_bytes),
            aad_digest: aad_digest_value,
        },
        session: Some(HeaderSession {
            id: base64_encode(&session_id),
            message_no: step.message_no(),
            new: step.message_no() == 0,
        }),
        sizes: HeaderSizes {
            plaintext: plaintext.len(),
            ciphertext: 0,
        },
        hdrmac: String::new(),
    };

    let ciphertext = crate::crypto::encrypt_aead(
        metadata.algorithm,
        message_key,
        &nonce_bytes,
        plaintext,
        aad,
    )?;

    header.sizes.ciphertext = ciphertext.len();
    header.hdrmac = compute_header_mac(&header, &keys.header_mac)?;
    let body_pmac = compute_body_pmac(&keys.body_mac, &ciphertext)?;

    Ok(Packet {
        header,
        ciphertext,
        body_pmac,
    })
}

/// Şifreli oturum paketini çözer ve ratchet durumunu ilerletir.
///
/// # Errors
/// Başlık doğrulamaları, bütünlük kontrolleri veya ratchet politikaları başarısız olursa
/// `PacketError` döner.
#[allow(clippy::needless_pass_by_value)]
pub fn decrypt_session(
    params: SessionDecryptParams<'_>,
) -> Result<(DecryptOk, SessionStepOutcome), PacketError> {
    params.metadata.ensure_strict(params.ratchet.is_strict())?;
    let packet = Packet::from_base64(params.packet)?;
    let session_header = packet
        .header
        .session
        .as_ref()
        .ok_or(PacketError::Invalid("missing session header"))?;
    params.metadata.ensure_matches(&packet.header)?;

    let session_id = params.ratchet.session_id();
    let expected_session = base64_encode(&session_id);
    if session_header.id != expected_session {
        return Err(PacketError::Invalid("session id mismatch"));
    }
    if session_header.message_no != params.ratchet.message_no() {
        return Err(PacketError::Invalid("unexpected message number"));
    }
    if params
        .store
        .is_registered(session_id, session_header.message_no)
    {
        return Err(PacketError::Replay);
    }

    let aad_digest_value = aad_digest(params.aad);
    if packet.header.aead.aad_digest != aad_digest_value {
        return Err(PacketError::Invalid("aad mismatch"));
    }

    let prepared = params.ratchet.prepare_step()?;
    let step = prepared.step();
    let stored_nonce = base64_decode(&packet.header.aead.nonce)?;
    if stored_nonce.len() != nonce_length(params.metadata.algorithm) {
        return Err(PacketError::Invalid("nonce length invalid"));
    }
    let step_secret = Zeroizing::new(*step.step_secret());
    let message_secret = Zeroizing::new(*step.message_secret());
    let expected_nonce = session_nonce_for_algorithm(
        params.metadata.algorithm,
        step.nonce(),
        step_secret.as_ref(),
    )?;
    if !constant_time_eq(&stored_nonce, &expected_nonce) {
        return Err(PacketError::Integrity("nonce mismatch"));
    }
    let label = format!("{}:{}", params.metadata.calib_id, step.message_no());
    let step_key: &[u8; 32] = step_secret
        .as_ref()
        .try_into()
        .map_err(|_| PacketError::Aead("step secret length invalid"))?;
    let message_key: &[u8; 32] = message_secret
        .as_ref()
        .try_into()
        .map_err(|_| PacketError::Aead("message secret length invalid"))?;
    let keys = derive_keys(step_key, &label)?;

    verify_header_mac(&packet.header, &keys.header_mac)?;
    verify_body_pmac(&keys.body_mac, &packet.ciphertext, &packet.body_pmac)?;
    let (coord_id, coord) = params.metadata.verified_coordinate()?;

    let plaintext = decrypt_aead(
        params.metadata.algorithm,
        message_key,
        &expected_nonce,
        &packet.ciphertext,
        params.aad,
    )?;

    if plaintext.len() != packet.header.sizes.plaintext {
        return Err(PacketError::Integrity("plaintext size mismatch"));
    }

    let metadata = params.metadata.clone();
    let transcript = packet.transcript_hash(params.aad)?;
    let packet_id = packet.packet_id()?;
    let message_no = step.message_no();

    // Both handles are exclusively borrowed. Publish state only once all
    // fallible verification and output preparation have completed.
    if !params.store.register(session_id, message_no) {
        return Err(PacketError::Replay);
    }
    drop(prepared.commit());

    Ok((
        DecryptOk {
            plaintext,
            header: packet.header,
            coord_id,
            coord,
            metadata,
            transcript,
            packet_id,
        },
        SessionStepOutcome {
            session_id,
            message_no,
        },
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::header::{
        AeadAlgorithm, Header, HeaderAead, HeaderKem, HeaderProfile, HeaderSalts, HeaderSizes,
    };

    fn sample_header() -> Header {
        Header {
            version: "Aunsorm v1.01".to_string(),
            profile: HeaderProfile {
                t: 3,
                m_kib: 32,
                p: 1,
            },
            calib_id: "calib-id".to_string(),
            coord_digest: "coord-digest".to_string(),
            salts: HeaderSalts {
                password: "pw-digest".to_string(),
                calibration: "calib-digest".to_string(),
                chain: "chain-digest".to_string(),
                coord: "coord-digest".to_string(),
            },
            kem: HeaderKem {
                kem: "ml-kem-768".to_string(),
                pk: Some("pk".to_string()),
                ctkem: None,
                rbkem: None,
                ss: None,
            },
            aead: HeaderAead {
                alg: AeadAlgorithm::AesGcm,
                nonce: "nonce".to_string(),
                aad_digest: "aad".to_string(),
            },
            session: None,
            sizes: HeaderSizes {
                plaintext: 128,
                ciphertext: 256,
            },
            hdrmac: "hdrmac".to_string(),
        }
    }

    #[test]
    fn outbound_construction_error_preserves_ratchet_state() {
        let mut ratchet = SessionRatchet::new([1_u8; 32], [2_u8; 16], false);
        let before = ratchet.export_state();
        let result: Result<(Packet, _), _> =
            with_prepared_send(&mut ratchet, |session_id, step| {
                assert_eq!(session_id, before.session_id);
                assert_eq!(step.message_no(), before.message_no);
                Err(PacketError::Invalid("synthetic packet construction error"))
            });
        assert!(matches!(
            result,
            Err(PacketError::Invalid("synthetic packet construction error"))
        ));
        assert_eq!(ratchet.export_state(), before);
    }

    #[test]
    fn outbound_success_advances_ratchet_once() {
        let mut ratchet = SessionRatchet::new([1_u8; 32], [2_u8; 16], false);
        let mut expected = SessionRatchet::from_state(ratchet.export_state());
        let expected_step = expected.next_step().expect("one ratchet step");
        let metadata = SessionMetadata::from_header(&sample_header());

        let (packet, outcome) = encrypt_session(SessionEncryptParams {
            ratchet: &mut ratchet,
            metadata: &metadata,
            plaintext: b"sample",
            aad: b"test context",
        })
        .expect("encrypt session packet");

        assert_eq!(outcome.message_no, expected_step.message_no());
        assert_eq!(
            packet.header.session.expect("session header").message_no,
            outcome.message_no
        );
        assert_eq!(ratchet.export_state(), expected.export_state());
    }

    #[test]
    fn metadata_matches_header_exactly() {
        let header = sample_header();
        let metadata = SessionMetadata::from_header(&header);
        assert!(metadata.ensure_matches(&header).is_ok());
    }

    #[test]
    fn coordinate_metadata_pins_each_v1_encoding() {
        let coord = [1_u8; 32];
        let mut header = sample_header();
        header.coord_digest = "LTxQ06UWeB9oYKoFP/VbkLxS6YprEchCKbHEkPVcYqM".to_owned();
        let id = "LTxQ06UWeB9oYKoFP_VbkLxS6YprEchCKbHEkPVcYqM".to_owned();
        let metadata = SessionMetadata::from_header(&header).with_coord(id.clone(), coord);
        assert_eq!(metadata.verified_coordinate().unwrap(), (id, coord));

        let mut metadata = metadata.with_coord(header.coord_digest, coord);
        assert!(matches!(
            metadata.verified_coordinate(),
            Err(PacketError::Integrity("coord id mismatch"))
        ));

        metadata.coord = Some([8_u8; 32]);
        assert!(matches!(
            metadata.verified_coordinate(),
            Err(PacketError::Integrity("coord digest mismatch"))
        ));
    }

    #[test]
    fn metadata_detects_mismatch() {
        let mut header = sample_header();
        let metadata = SessionMetadata::from_header(&header);
        header.coord_digest = "different".to_string();
        let err = metadata.ensure_matches(&header).unwrap_err();
        assert!(matches!(err, PacketError::Invalid(_)));
    }

    #[test]
    fn strict_policy_requires_public_kem_metadata() {
        let header = sample_header();
        let mut metadata = SessionMetadata::from_header(&header);
        assert!(metadata.ensure_strict(true).is_ok());
        metadata.kem = HeaderKem::none();
        let err = metadata.ensure_strict(true).unwrap_err();
        assert!(matches!(err, PacketError::Strict(_)));
        assert!(metadata.ensure_strict(false).is_ok());
        metadata.kem.ss = Some("synthetic-secret".to_owned());
        assert!(matches!(
            metadata.ensure_strict(false),
            Err(PacketError::Invalid(_))
        ));
        assert!(matches!(
            metadata.ensure_strict(true),
            Err(PacketError::Invalid(_))
        ));
    }

    #[test]
    fn experimental_bound_metadata_cannot_bootstrap_legacy_sessions() {
        let mut header = sample_header();
        header.version = crate::packet::BOUND_VERSION.to_owned();
        let metadata = SessionMetadata::from_header(&header);
        assert!(metadata.ensure_strict(false).is_err());
        assert!(metadata.ensure_strict(true).is_err());
    }

    #[test]
    fn session_store_detects_replay() {
        let mut store = SessionStore::new();
        let session_id = [7_u8; 16];
        assert!(store.register(session_id, 1));
        assert!(!store.register(session_id, 1));
        assert!(store.register(session_id, 2));
    }

    #[test]
    fn session_store_evicts_oldest_when_capacity_reached() {
        let mut store = SessionStore::with_capacity(2);
        let session_a = [1_u8; 16];
        let session_b = [2_u8; 16];
        let session_c = [3_u8; 16];

        assert!(store.register(session_a, 1));
        assert!(store.register(session_b, 1));
        assert!(!store.register(session_a, 1));

        assert!(store.register(session_c, 1));

        assert!(store.register(session_a, 1));
        assert!(!store.register(session_c, 1));
    }

    #[test]
    fn session_store_capacity_minimum_is_enforced() {
        let mut store = SessionStore::with_capacity(0);
        let session = [9_u8; 16];
        assert!(store.register(session, 1));
        assert!(!store.register(session, 1));
    }

    #[test]
    fn nonce_generation_is_identity_for_stream_aeads() {
        let base_nonce = [0xAB_u8; 12];
        let step_secret = [0x11_u8; 32];

        let gcm = session_nonce_for_algorithm(AeadAlgorithm::AesGcm, &base_nonce, &step_secret)
            .expect("gcm nonce");
        assert_eq!(gcm, base_nonce);

        let chacha =
            session_nonce_for_algorithm(AeadAlgorithm::Chacha20Poly1305, &base_nonce, &step_secret)
                .expect("chacha nonce");
        assert_eq!(chacha, base_nonce);
    }

    #[test]
    fn nonce_generation_enforces_step_secret_length() {
        let base_nonce = [0xAB_u8; 12];
        let short_secret = [0x11_u8; 16];
        let long_secret = [0x22_u8; 64];

        let err = session_nonce_for_algorithm(AeadAlgorithm::AesGcm, &base_nonce, &short_secret)
            .expect_err("short secret must be rejected");
        assert!(matches!(err, PacketError::Aead(_)));

        let err =
            session_nonce_for_algorithm(AeadAlgorithm::Chacha20Poly1305, &base_nonce, &long_secret)
                .expect_err("long secret must be rejected");
        assert!(matches!(err, PacketError::Aead(_)));
    }

    #[cfg(feature = "aes-siv")]
    #[test]
    fn aes_siv_nonce_derivation_uses_step_secret() {
        use crate::crypto::nonce_length;

        let base_nonce = [0x42_u8; 12];
        let step_secret = [0x99_u8; 32];

        let derived = session_nonce_for_algorithm(AeadAlgorithm::AesSiv, &base_nonce, &step_secret)
            .expect("siv nonce");

        assert_eq!(derived.len(), nonce_length(AeadAlgorithm::AesSiv));
        assert_ne!(derived, base_nonce);
    }
}
