//! Explicit, versioned context commitments for future coordinate consumers.
//!
//! This module does not select a packet or storage version. Callers must
//! choose V2 explicitly and authenticate that choice and the context. It does
//! not change legacy calibration or coordinate derivation, and a public
//! context commitment provides neither confidentiality nor authentication.

use hkdf::Hkdf;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::{normalize_calibration_text, CoreError, Salts};

const VERSION: u8 = 2;
const CONTEXT_DOMAIN: &[u8] = b"Aunsorm/calibration/context\0";
const COORD_SALT_DOMAIN: &[u8] = b"Aunsorm/calibration/coordinate-salt\0";
const COORD_INFO: &[u8] = b"Aunsorm/calibration/coordinate-output\0\x02";

const MAX_TENANT_ID: usize = 256;
const MIN_SALT: usize = 8;
const MAX_SALT: usize = 4096;
const MAX_RAW_NOTE: usize = 8192;

/// A V2 commitment derived from canonical tenant identity, organization salt,
/// and normalized calibration text.
///
/// This type cannot be constructed from an untrusted digest or deserialized.
/// Authenticating the tenant identity and the surrounding protocol is the
/// caller's responsibility.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CalibrationContextV2 {
    commitment: [u8; 32],
}

impl CalibrationContextV2 {
    /// Constructs a V2 context from an opaque, byte-exact tenant identity.
    ///
    /// Supply the protocol's canonical identity bytes from authenticated state.
    /// The identity is not normalized. The calibration text follows the
    /// existing NFC and whitespace normalization policy.
    ///
    /// # Errors
    ///
    /// Returns an error outside 1–256 identity bytes, 8–4096 organization-salt
    /// bytes, or a raw text limit of 8192 UTF-8 bytes. The normalized text must
    /// also satisfy the existing length and character rules.
    pub fn new(
        tenant_id: &[u8],
        organization_salt: &[u8],
        note_text: &str,
    ) -> Result<Self, CoreError> {
        if tenant_id.is_empty() || tenant_id.len() > MAX_TENANT_ID {
            return Err(CoreError::invalid_input(
                "V2 tenant identity must be 1..=256 bytes",
            ));
        }
        validate_salt(organization_salt)?;
        if note_text.len() > MAX_RAW_NOTE {
            return Err(CoreError::invalid_input(
                "V2 raw calibration text must be <= 8192 bytes",
            ));
        }
        let normalized_note = normalize_calibration_text(note_text)?;

        let mut transcript = start_transcript(CONTEXT_DOMAIN);
        append_field(&mut transcript, 1, tenant_id)?;
        append_field(&mut transcript, 2, organization_salt)?;
        append_field(&mut transcript, 3, normalized_note.as_bytes())?;
        Ok(Self {
            commitment: transcript.finalize().into(),
        })
    }

    /// Returns the public context commitment. It is not an authenticator.
    #[must_use]
    pub const fn commitment(&self) -> &[u8; 32] {
        &self.commitment
    }

    /// Derives a V2 coordinate using a secret 64-byte seed and the three
    /// independently framed salts.
    ///
    /// The coordinate is returned in a zeroizing buffer. This API makes no
    /// claim of new entropy from the context or its salts. Do not retry with
    /// the legacy derivation if V2 fails.
    ///
    /// # Errors
    ///
    /// Returns an error for any salt outside 8–4096 bytes or if HKDF expansion
    /// fails.
    pub fn derive_coordinate(
        &self,
        seed64: &[u8; 64],
        salts: &Salts,
    ) -> Result<Zeroizing<[u8; 32]>, CoreError> {
        let mut transcript = start_transcript(COORD_SALT_DOMAIN);
        append_field(&mut transcript, 1, self.commitment())?;
        for (tag, salt) in [
            (2, salts.calibration()),
            (3, salts.chain()),
            (4, salts.coord()),
        ] {
            validate_salt(salt)?;
            append_field(&mut transcript, tag, salt)?;
        }

        let salt = transcript.finalize();
        let hkdf = Hkdf::<Sha256>::new(Some(&salt), seed64);
        let mut coordinate = Zeroizing::new([0_u8; 32]);
        hkdf.expand(COORD_INFO, &mut coordinate[..])
            .map_err(|_| CoreError::hkdf_length())?;
        Ok(coordinate)
    }
}

fn start_transcript(domain: &[u8]) -> Sha256 {
    let mut transcript = Sha256::new();
    transcript.update(domain);
    transcript.update([VERSION]);
    transcript
}

fn append_field(transcript: &mut Sha256, tag: u8, value: &[u8]) -> Result<(), CoreError> {
    let len = u32::try_from(value.len())
        .map_err(|_| CoreError::invalid_input("V2 field length exceeds u32"))?;
    transcript.update([tag]);
    transcript.update(len.to_be_bytes());
    transcript.update(value);
    Ok(())
}

const fn validate_salt(salt: &[u8]) -> Result<(), CoreError> {
    if salt.len() < MIN_SALT {
        return Err(CoreError::salt_too_short("V2 salt must be >= 8 bytes"));
    }
    if salt.len() > MAX_SALT {
        return Err(CoreError::invalid_input("V2 salt must be <= 4096 bytes"));
    }
    Ok(())
}
