use std::fmt;

use hkdf::Hkdf;
use sha2::Sha256;
use zeroize::{Zeroize, Zeroizing};

use crate::error::CoreError;

/// Serileştirilebilir oturum ratchet durumu.
#[derive(Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct SessionRatchetState {
    pub root_key: [u8; 32],
    pub session_id: [u8; 16],
    pub message_no: u64,
    pub strict: bool,
}

impl fmt::Debug for SessionRatchetState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SessionRatchetState")
            .field("message_no", &self.message_no)
            .field("strict", &self.strict)
            .finish_non_exhaustive()
    }
}

impl SessionRatchetState {
    /// Yeni bir ratchet durumu oluşturur.
    #[must_use]
    pub const fn new(
        root_key: [u8; 32],
        session_id: [u8; 16],
        message_no: u64,
        strict: bool,
    ) -> Self {
        Self {
            root_key,
            session_id,
            message_no,
            strict,
        }
    }
}

/// Ratchet adımı çıktısı.
#[derive(Clone, PartialEq, Eq)]
pub struct StepSecret {
    message_no: u64,
    step_key: [u8; 32],
    message_key: [u8; 32],
    root_key_value: [u8; 32],
    nonce_value: [u8; 12],
}

impl fmt::Debug for StepSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StepSecret")
            .field("message_no", &self.message_no)
            .finish_non_exhaustive()
    }
}

impl StepSecret {
    /// Döngüdeki mesaj numarasını döndürür.
    #[must_use]
    pub const fn message_no(&self) -> u64 {
        self.message_no
    }

    /// Bir sonraki adımın gizini döndürür.
    #[must_use]
    pub const fn step_secret(&self) -> &[u8; 32] {
        &self.step_key
    }

    /// Mesaj için kullanılacak gizli anahtarı döndürür.
    #[must_use]
    pub const fn message_secret(&self) -> &[u8; 32] {
        &self.message_key
    }

    /// Güncellenmiş kök anahtarı döndürür.
    #[must_use]
    pub const fn root_key(&self) -> &[u8; 32] {
        &self.root_key_value
    }

    /// AEAD nonce değerini döndürür.
    #[must_use]
    pub const fn nonce(&self) -> &[u8; 12] {
        &self.nonce_value
    }
}

impl Drop for StepSecret {
    fn drop(&mut self) {
        self.step_key.zeroize();
        self.message_key.zeroize();
        self.root_key_value.zeroize();
        self.nonce_value.zeroize();
    }
}

/// Oturum anahtarı ratchet'i; deterministik fakat ileri gizlilik sağlar.
///
/// A ratchet is a one-way chain with exactly one sender. Its keys and nonces
/// depend only on the root key, the session identifier and the message
/// number, so two parties sealing with the same chain, or one party resuming
/// from an older exported state, reuse a key and nonce pair. Use
/// [`DuplexRatchet`] for traffic in both directions, and never roll a sending
/// chain back to an earlier [`SessionRatchetState`].
pub struct SessionRatchet {
    root_key: Zeroizing<[u8; 32]>,
    session_id: [u8; 16],
    message_no: u64,
    strict: bool,
}

impl fmt::Debug for SessionRatchet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SessionRatchet")
            .field("message_no", &self.message_no)
            .field("strict", &self.strict)
            .finish_non_exhaustive()
    }
}

/// A derived step that leaves the borrowed ratchet unchanged until committed.
#[must_use = "dropping a prepared step leaves the ratchet unchanged"]
pub struct PreparedRatchetStep<'a> {
    ratchet: &'a mut SessionRatchet,
    step: StepSecret,
    next_message_no: u64,
}

impl PreparedRatchetStep<'_> {
    /// Returns the secrets for the current step without advancing the ratchet.
    #[must_use]
    pub const fn step(&self) -> &StepSecret {
        &self.step
    }

    /// Commits the derived step, advancing the ratchet exactly once.
    #[must_use]
    pub fn commit(self) -> StepSecret {
        self.ratchet
            .root_key
            .as_mut()
            .copy_from_slice(self.step.root_key());
        self.ratchet.message_no = self.next_message_no;
        self.step
    }
}

impl SessionRatchet {
    /// Yeni bir ratchet örneği oluşturur.
    #[must_use]
    pub fn new(root_key: [u8; 32], session_id: [u8; 16], strict: bool) -> Self {
        Self {
            root_key: Zeroizing::new(root_key),
            session_id,
            message_no: 0,
            strict,
        }
    }

    /// Oturum tanımlayıcısını döndürür.
    #[must_use]
    pub const fn session_id(&self) -> [u8; 16] {
        self.session_id
    }

    /// Strict kipinin etkin olup olmadığını belirtir.
    #[must_use]
    pub const fn is_strict(&self) -> bool {
        self.strict
    }

    /// Ratchet durumunu dışa aktarır.
    #[must_use]
    pub fn export_state(&self) -> SessionRatchetState {
        let mut root_key = [0_u8; 32];
        root_key.copy_from_slice(self.root_key.as_ref());
        SessionRatchetState {
            root_key,
            session_id: self.session_id,
            message_no: self.message_no,
            strict: self.strict,
        }
    }

    /// Dışa aktarılan durumdan ratchet oluşturur.
    #[must_use]
    pub fn from_state(state: SessionRatchetState) -> Self {
        Self {
            root_key: Zeroizing::new(state.root_key),
            session_id: state.session_id,
            message_no: state.message_no,
            strict: state.strict,
        }
    }

    /// Bir sonraki mesaj numarasını döndürür.
    #[must_use]
    pub const fn message_no(&self) -> u64 {
        self.message_no
    }

    fn hkdf(&self) -> Hkdf<Sha256> {
        Hkdf::<Sha256>::new(Some(&self.session_id), self.root_key.as_ref())
    }

    /// Bir sonraki mesaj için sıradaki gizleri türetir ve ratchet'i ilerletir.
    ///
    /// # Errors
    /// HKDF çıkışı üretilemezse veya mesaj sayacı taşarsa `CoreError` döner.
    pub fn next_step(&mut self) -> Result<StepSecret, CoreError> {
        self.prepare_step().map(PreparedRatchetStep::commit)
    }

    /// Derives the next step without updating the key or counter.
    ///
    /// # Errors
    /// Returns an error if the counter cannot advance or derivation fails.
    pub fn prepare_step(&mut self) -> Result<PreparedRatchetStep<'_>, CoreError> {
        let next_message_no = self
            .message_no
            .checked_add(1)
            .ok_or_else(|| CoreError::invalid_input("message counter overflow"))?;
        let step = self.derive_step()?;
        Ok(PreparedRatchetStep {
            ratchet: self,
            step,
            next_message_no,
        })
    }

    fn derive_step(&self) -> Result<StepSecret, CoreError> {
        let msg_no = self.message_no;
        let hk = self.hkdf();

        let mut step_secret = [0_u8; 32];
        let mut msg_secret = [0_u8; 32];
        let mut next_root = [0_u8; 32];
        let mut nonce = [0_u8; 12];

        let mut info_step = b"Aunsorm/1.01/step".to_vec();
        info_step.extend_from_slice(&msg_no.to_be_bytes());
        hk.expand(&info_step, &mut step_secret)
            .map_err(|_| CoreError::hkdf_length())?;

        let mut info_msg = b"Aunsorm/1.01/message".to_vec();
        info_msg.extend_from_slice(&msg_no.to_be_bytes());
        hk.expand(&info_msg, &mut msg_secret)
            .map_err(|_| CoreError::hkdf_length())?;

        let mut info_root = b"Aunsorm/1.01/root".to_vec();
        info_root.extend_from_slice(&msg_no.to_be_bytes());
        hk.expand(&info_root, &mut next_root)
            .map_err(|_| CoreError::hkdf_length())?;

        // The nonce is fully deterministic in both modes. Strict mode only
        // selects a separate derivation label; it adds no randomness, so
        // uniqueness rests on never repeating (root key, message number).
        let mut info_nonce = b"Aunsorm/1.01/nonce".to_vec();
        info_nonce.extend_from_slice(&msg_no.to_be_bytes());
        if self.strict {
            info_nonce.extend_from_slice(b"/strict");
        }
        hk.expand(&info_nonce, &mut nonce)
            .map_err(|_| CoreError::hkdf_length())?;

        Ok(StepSecret {
            message_no: msg_no,
            step_key: step_secret,
            message_key: msg_secret,
            root_key_value: next_root,
            nonce_value: nonce,
        })
    }
}

const DIRECTION_INITIATOR_TO_RESPONDER: &[u8] = b"Aunsorm/1.01/direction/initiator-to-responder";
const DIRECTION_RESPONDER_TO_INITIATOR: &[u8] = b"Aunsorm/1.01/direction/responder-to-initiator";

/// Which end of a two-party session a [`DuplexRatchet`] belongs to.
///
/// The peers must take opposite roles. By convention the party that opens
/// the session is the initiator.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionRole {
    /// The party that opens the session.
    Initiator,
    /// The party that accepts the session.
    Responder,
}

/// Independent sending and receiving chains for one party of a session.
///
/// Both chains are derived from the shared root key with a label naming the
/// direction, so every chain has a single sender and a message sealed by one
/// peer can never share its key and nonce with a message sealed by the other.
/// A packet reflected back to its sender fails authentication for the same
/// reason. Each chain is an ordinary [`SessionRatchet`] and keeps the session
/// identifier, so it works unchanged with the packet session functions.
pub struct DuplexRatchet {
    send: SessionRatchet,
    recv: SessionRatchet,
}

impl fmt::Debug for DuplexRatchet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DuplexRatchet")
            .field("send", &self.send)
            .field("recv", &self.recv)
            .finish()
    }
}

impl DuplexRatchet {
    /// Derives the two directional chains of `role` from a shared root key.
    ///
    /// # Errors
    /// Returns an error if a chain root cannot be derived.
    pub fn new(
        root_key: [u8; 32],
        session_id: [u8; 16],
        strict: bool,
        role: SessionRole,
    ) -> Result<Self, CoreError> {
        let root_key = Zeroizing::new(root_key);
        let hk = Hkdf::<Sha256>::new(Some(&session_id), root_key.as_ref());
        let chain = |label: &[u8]| -> Result<SessionRatchet, CoreError> {
            let mut root = Zeroizing::new([0_u8; 32]);
            hk.expand(label, root.as_mut())
                .map_err(|_| CoreError::hkdf_length())?;
            Ok(SessionRatchet::new(*root, session_id, strict))
        };
        let outbound = chain(DIRECTION_INITIATOR_TO_RESPONDER)?;
        let inbound = chain(DIRECTION_RESPONDER_TO_INITIATOR)?;
        Ok(match role {
            SessionRole::Initiator => Self {
                send: outbound,
                recv: inbound,
            },
            SessionRole::Responder => Self {
                send: inbound,
                recv: outbound,
            },
        })
    }

    /// Rebuilds a duplex ratchet from its two separately persisted chains.
    #[must_use]
    pub const fn from_parts(send: SessionRatchet, recv: SessionRatchet) -> Self {
        Self { send, recv }
    }

    /// Splits the ratchet into its `(send, receive)` chains.
    #[must_use]
    pub fn into_parts(self) -> (SessionRatchet, SessionRatchet) {
        (self.send, self.recv)
    }

    /// Chain that seals this party's outgoing messages.
    pub const fn sender(&mut self) -> &mut SessionRatchet {
        &mut self.send
    }

    /// Chain that opens the peer's incoming messages.
    pub const fn receiver(&mut self) -> &mut SessionRatchet {
        &mut self.recv
    }

    /// Oturum tanımlayıcısını döndürür.
    #[must_use]
    pub const fn session_id(&self) -> [u8; 16] {
        self.send.session_id()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn duplex_ratchet_separates_directions() {
        let root = [9_u8; 32];
        let session = [4_u8; 16];
        for strict in [false, true] {
            let mut initiator =
                DuplexRatchet::new(root, session, strict, SessionRole::Initiator).expect("duplex");
            let mut responder =
                DuplexRatchet::new(root, session, strict, SessionRole::Responder).expect("duplex");
            let mut shared = SessionRatchet::new(root, session, strict);
            assert_eq!(initiator.session_id(), session);

            for _ in 0..3 {
                // Both peers send the message with the same number at once.
                let from_initiator = initiator.sender().next_step().expect("step");
                let from_responder = responder.sender().next_step().expect("step");
                assert_eq!(from_initiator.message_no(), from_responder.message_no());
                assert_ne!(
                    from_initiator.message_secret(),
                    from_responder.message_secret()
                );
                assert_ne!(from_initiator.nonce(), from_responder.nonce());

                // Each receiving chain follows only the peer's sending chain.
                assert_eq!(
                    responder.receiver().next_step().expect("step"),
                    from_initiator
                );
                assert_eq!(
                    initiator.receiver().next_step().expect("step"),
                    from_responder
                );

                // Neither direction coincides with the undirected chain.
                let undirected = shared.next_step().expect("step");
                assert_ne!(undirected.message_secret(), from_initiator.message_secret());
                assert_ne!(undirected.message_secret(), from_responder.message_secret());
            }
        }
    }

    #[test]
    fn duplex_ratchet_roundtrips_through_parts() {
        let mut duplex = DuplexRatchet::new([1_u8; 32], [2_u8; 16], true, SessionRole::Responder)
            .expect("duplex");
        let _ = duplex.sender().next_step().expect("step");
        let (send, recv) = duplex.into_parts();
        let (send_state, recv_state) = (send.export_state(), recv.export_state());
        assert_ne!(send_state.root_key, recv_state.root_key);
        let mut restored = DuplexRatchet::from_parts(
            SessionRatchet::from_state(send_state),
            SessionRatchet::from_state(recv_state),
        );
        assert_eq!(restored.sender().message_no(), 1);
        assert_eq!(restored.receiver().message_no(), 0);
        assert_eq!(
            format!("{restored:?}"),
            "DuplexRatchet { send: SessionRatchet { message_no: 1, strict: true, .. }, \
             recv: SessionRatchet { message_no: 0, strict: true, .. } }"
        );
    }

    #[test]
    fn session_debug_reports_only_non_secret_metadata() {
        let mut ratchet = SessionRatchet::new([7_u8; 32], [3_u8; 16], true);
        let state = ratchet.export_state();
        assert_eq!(
            format!("{state:?}"),
            "SessionRatchetState { message_no: 0, strict: true, .. }"
        );
        assert_eq!(
            format!("{ratchet:?}"),
            "SessionRatchet { message_no: 0, strict: true, .. }"
        );

        let step = ratchet.next_step().expect("derive session step");
        assert_eq!(format!("{step:?}"), "StepSecret { message_no: 0, .. }");
        // Pretty formatting uses the same field list.
        let pretty = format!("{step:#?}");
        assert_eq!(pretty, "StepSecret {\n    message_no: 0,\n    ..\n}");
    }

    #[test]
    fn ratchet_is_deterministic_without_strict() {
        let mut ratchet_a = SessionRatchet::new([1_u8; 32], [2_u8; 16], false);
        let mut ratchet_b = SessionRatchet::new([1_u8; 32], [2_u8; 16], false);
        let step_a = ratchet_a.next_step().unwrap();
        let step_b = ratchet_b.next_step().unwrap();
        assert_eq!(step_a, step_b);
    }

    #[test]
    fn ratchet_nonce_varies_in_strict_mode() {
        let mut strict = SessionRatchet::new([1_u8; 32], [2_u8; 16], true);
        let mut relaxed = SessionRatchet::new([1_u8; 32], [2_u8; 16], false);
        let strict_step = strict.next_step().unwrap();
        let relaxed_step = relaxed.next_step().unwrap();
        assert_ne!(strict_step.nonce(), relaxed_step.nonce());
    }

    #[test]
    fn overflow_is_caught() {
        let mut ratchet = SessionRatchet::new([1_u8; 32], [2_u8; 16], false);
        ratchet.message_no = u64::MAX;
        let before = ratchet.export_state();
        let err = ratchet.next_step().unwrap_err();
        assert!(matches!(err, CoreError::InvalidInput(_)));
        assert_eq!(ratchet.export_state(), before);
    }

    #[test]
    fn prepared_step_is_discardable_and_commits_once() {
        let mut ratchet = SessionRatchet::new([1_u8; 32], [2_u8; 16], false);
        let before = ratchet.export_state();
        let mut direct = SessionRatchet::from_state(before);
        let expected = direct.next_step().expect("direct step");

        let prepared = ratchet.prepare_step().expect("prepare");
        assert_eq!(prepared.step(), &expected);
        drop(prepared);
        assert_eq!(ratchet.export_state(), before);

        let prepared = ratchet.prepare_step().expect("prepare again");
        assert_eq!(prepared.commit(), expected);
        assert_eq!(ratchet.export_state(), direct.export_state());
    }

    #[test]
    fn state_roundtrip() {
        let mut ratchet = SessionRatchet::new([5_u8; 32], [7_u8; 16], true);
        let _ = ratchet.next_step().expect("step");
        let snapshot = ratchet.export_state();
        let mut restored = SessionRatchet::from_state(snapshot);
        assert_eq!(restored.session_id(), ratchet.session_id());
        assert_eq!(restored.message_no(), ratchet.message_no());
        assert_eq!(restored.is_strict(), ratchet.is_strict());
        let next_from_restored = restored.next_step().expect("next");
        let next_from_original = ratchet.next_step().expect("next");
        assert_eq!(
            next_from_restored.step_secret(),
            next_from_original.step_secret()
        );
    }

    #[test]
    fn state_serializes_with_serde() {
        let state = SessionRatchetState::new([1_u8; 32], [2_u8; 16], 42, true);
        let serialized = serde_json::to_string(&state).expect("serialize");
        let restored: SessionRatchetState = serde_json::from_str(&serialized).expect("deserialize");
        assert_eq!(restored.root_key, state.root_key);
        assert_eq!(restored.session_id, state.session_id);
        assert_eq!(restored.message_no, state.message_no);
        assert_eq!(restored.strict, state.strict);
    }
}
