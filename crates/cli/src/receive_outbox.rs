//! Authenticated envelope for a future local receiver outbox.
//!
//! This is not wired to a CLI command. It does not establish freshness,
//! implement durable writes, or manage delivery acknowledgements.

use aes_siv::{
    aead::{AeadInPlace as _, KeyInit as _},
    Aes256SivAead, Nonce,
};
use aunsorm_core::AunsormNativeRng;
use hkdf::Hkdf;
use rand_core::RngCore as _;
use sha2::Sha256;
use thiserror::Error;
use zeroize::Zeroizing;

const MAGIC: &[u8; 5] = b"ARDO\x01";
const KEY_INFO: &[u8] = b"Aunsorm/cli/receive-outbox/aes-siv/v1";
const AAD_DOMAIN: &[u8] = b"Aunsorm/cli/receive-outbox/record/v1\0";
const NONCE_BYTES: usize = 16;
const TAG_BYTES: usize = 16;
const HEADER_BYTES: usize = MAGIC.len() + NONCE_BYTES;

/// Maximum size of the entire unencrypted application record.
pub const MAX_RECORD_BYTES: usize = 1024 * 1024;
/// Upper bound for a serialized envelope, including header and tag.
pub const MAX_ENVELOPE_BYTES: usize = HEADER_BYTES + TAG_BYTES + MAX_RECORD_BYTES;

/// Expected context from independently trusted session setup, never from
/// the untrusted envelope. The digest identifies the trusted bootstrap metadata.
#[derive(Clone, Copy)]
pub struct OutboxContext {
    session_id: [u8; 16],
    metadata_digest: [u8; 32],
    strict: bool,
}

impl OutboxContext {
    /// Construct the context for this receive-only format.
    #[must_use]
    pub const fn new(session_id: [u8; 16], metadata_digest: [u8; 32], strict: bool) -> Self {
        Self {
            session_id,
            metadata_digest,
            strict,
        }
    }

    fn associated_data(self) -> Vec<u8> {
        let mut aad = Vec::with_capacity(
            AAD_DOMAIN.len() + MAGIC.len() + self.session_id.len() + self.metadata_digest.len() + 1,
        );
        aad.extend_from_slice(AAD_DOMAIN);
        aad.extend_from_slice(MAGIC);
        aad.extend_from_slice(&self.session_id);
        aad.extend_from_slice(&self.metadata_digest);
        aad.push(u8::from(self.strict));
        aad
    }
}

/// An outbox-only key. The input must be a separate high-entropy storage
/// secret, not the ratchet root, packet key, password, or an envelope field.
pub struct OutboxKey(Zeroizing<[u8; 64]>);

impl OutboxKey {
    /// Expand a separately provisioned storage key for AES-256-SIV.
    ///
    /// # Errors
    /// Returns an error if key derivation fails.
    pub fn from_storage_key(storage_key: &[u8; 32]) -> Result<Self, OutboxError> {
        let mut output = Zeroizing::new([0_u8; 64]);
        Hkdf::<Sha256>::new(None, storage_key)
            .expand(KEY_INFO, &mut output[..])
            .map_err(|_| OutboxError::Key)?;
        Ok(Self(output))
    }

    fn cipher(&self) -> Result<Aes256SivAead, OutboxError> {
        Aes256SivAead::new_from_slice(&self.0[..]).map_err(|_| OutboxError::Key)
    }
}

/// Error values contain no envelope, plaintext, or secret key material.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum OutboxError {
    /// The record exceeds the explicit limit.
    #[error("receive outbox record exceeds the size limit")]
    RecordSize,
    /// The configured key could not be expanded or initialized.
    #[error("receive outbox key setup failed")]
    Key,
    /// Nonce generation did not complete.
    #[error("receive outbox randomness unavailable")]
    Random,
    /// Encryption did not complete.
    #[error("receive outbox sealing failed")]
    Seal,
    /// Refuse malformed, unsupported-version or unauthenticated input.
    #[error("receive outbox record is invalid or does not authenticate")]
    InvalidEnvelope,
}

/// Seal the bounded record with RFC 5297 AES-256-SIV and the expected context.
///
/// # Errors
/// May fail on oversize input, key setup, randomness, or encryption.
pub fn seal(
    key: &OutboxKey,
    context: OutboxContext,
    record: &[u8],
) -> Result<Vec<u8>, OutboxError> {
    if record.len() > MAX_RECORD_BYTES {
        return Err(OutboxError::RecordSize);
    }

    let mut nonce = [0_u8; NONCE_BYTES];
    AunsormNativeRng::new()
        .try_fill_bytes(&mut nonce)
        .map_err(|_| OutboxError::Random)?;
    seal_with_nonce(key, context, record, nonce)
}

fn seal_with_nonce(
    key: &OutboxKey,
    context: OutboxContext,
    record: &[u8],
    nonce: [u8; NONCE_BYTES],
) -> Result<Vec<u8>, OutboxError> {
    let mut body = Zeroizing::new(Vec::with_capacity(record.len() + TAG_BYTES));
    body.extend_from_slice(record);
    key.cipher()?
        .encrypt_in_place(&Nonce::from(nonce), &context.associated_data(), &mut *body)
        .map_err(|_| OutboxError::Seal)?;

    let mut envelope = Vec::with_capacity(HEADER_BYTES + body.len());
    envelope.extend_from_slice(MAGIC);
    envelope.extend_from_slice(&nonce);
    envelope.extend_from_slice(&body);
    Ok(envelope)
}

/// Authenticate and open an envelope using independently supplied context.
/// An authentic older record is still authentic; this API cannot detect rollback.
///
/// # Errors
/// Rejects invalid lengths, unknown formats, and failed authentication without
/// returning any record bytes.
pub fn open(
    key: &OutboxKey,
    context: OutboxContext,
    envelope: &[u8],
) -> Result<Zeroizing<Vec<u8>>, OutboxError> {
    if !(HEADER_BYTES + TAG_BYTES..=MAX_ENVELOPE_BYTES).contains(&envelope.len())
        || !envelope.starts_with(MAGIC)
    {
        return Err(OutboxError::InvalidEnvelope);
    }
    let nonce: [u8; NONCE_BYTES] = envelope[MAGIC.len()..HEADER_BYTES]
        .try_into()
        .map_err(|_| OutboxError::InvalidEnvelope)?;
    let mut body = Zeroizing::new(envelope[HEADER_BYTES..].to_vec());
    key.cipher()?
        .decrypt_in_place(&Nonce::from(nonce), &context.associated_data(), &mut *body)
        .map_err(|_| OutboxError::InvalidEnvelope)?;
    Ok(body)
}

#[cfg(test)]
mod tests {
    use super::*;

    const CONTEXT: OutboxContext = OutboxContext::new([0x43_u8; 16], [0xa7_u8; 32], true);
    const FIXTURE: &[u8] = b"synthetic receiver checkpoint";

    #[test]
    fn receive_outbox_matches_independent_aes_siv_vector() {
        let key = OutboxKey::from_storage_key(&std::array::from_fn(|i| {
            u8::try_from(i).expect("synthetic key index")
        }))
        .expect("key");
        let nonce = std::array::from_fn(|i| u8::try_from(i).expect("synthetic nonce index"));
        let expected = hex::decode(concat!(
            "4152444f01000102030405060708090a0b0c0d0e0f",
            "92d4a4dcc2402c2bbb2341ad95d2bc2e17a6e8404125c0079d46b168952ba1c4",
            "ab93fd6bc5bd5440cd894972ba"
        ))
        .expect("Python cryptography 50.0.0 AESSIV vector");
        assert_eq!(
            seal_with_nonce(&key, CONTEXT, FIXTURE, nonce).expect("seal fixed fixture"),
            expected
        );
        assert_eq!(
            open(&key, CONTEXT, &expected)
                .expect("open independent envelope")
                .as_slice(),
            FIXTURE
        );
    }

    #[test]
    fn receive_outbox_roundtrips_only_for_expected_context_and_storage_key() {
        let key = OutboxKey::from_storage_key(&[2; 32]).expect("key");
        let envelope = seal(&key, CONTEXT, FIXTURE).expect("seal");
        assert_eq!(
            open(&key, CONTEXT, &envelope).expect("open").as_slice(),
            FIXTURE
        );
        for context in [
            OutboxContext::new([0x44; 16], [0xa7; 32], true),
            OutboxContext::new([0x43; 16], [0xa8; 32], true),
            OutboxContext::new([0x43; 16], [0xa7; 32], false),
        ] {
            assert_eq!(
                open(&key, context, &envelope).expect_err("different expected context"),
                OutboxError::InvalidEnvelope
            );
        }
        let other_key = OutboxKey::from_storage_key(&[3; 32]).expect("other key");
        assert_eq!(
            open(&other_key, CONTEXT, &envelope).expect_err("different key"),
            OutboxError::InvalidEnvelope
        );
    }

    #[test]
    fn receive_outbox_enforces_envelope_bounds_and_version() {
        let key = OutboxKey::from_storage_key(&[4; 32]).expect("key");
        let record = vec![0_u8; MAX_RECORD_BYTES + 1];
        assert_eq!(
            seal(&key, CONTEXT, &record).expect_err("oversize record"),
            OutboxError::RecordSize
        );
        let envelope = seal(&key, CONTEXT, &record[..MAX_RECORD_BYTES]).expect("largest record");
        assert_eq!(envelope.len(), MAX_ENVELOPE_BYTES);
        assert_eq!(
            open(&key, CONTEXT, &envelope)
                .expect("open max envelope")
                .as_slice(),
            &record[..MAX_RECORD_BYTES]
        );
        let mut bad_format = envelope;
        bad_format[MAGIC.len() - 1] = 2;
        assert_eq!(
            open(&key, CONTEXT, &bad_format).expect_err("unsupported format"),
            OutboxError::InvalidEnvelope
        );
        assert_eq!(
            open(&key, CONTEXT, &bad_format[..HEADER_BYTES]).expect_err("short document"),
            OutboxError::InvalidEnvelope
        );
    }
}
