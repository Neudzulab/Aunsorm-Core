//! Explicit `RustCrypto` verification with a preconfigured ML-DSA-65 key.
//!
//! This API verifies a signature, not an identity enrollment or session. It
//! does not select a key or a signature scheme from the received message.

use ml_dsa::{EncodedVerifyingKey, MlDsa65, Signature, VerifyingKey};

use crate::error::{PqcError, Result};
use crate::signature::mldsa;

const ALGORITHM: &str = "ml-dsa-65";

/// A verifier built from an independently trusted raw ML-DSA-65 public key.
///
/// No signing key is required. Key distribution, peer identity and protocol
/// context are the caller's responsibility.
pub struct PinnedMlDsa65Verifier(VerifyingKey<MlDsa65>);

impl PinnedMlDsa65Verifier {
    /// Load the public key pinned by trusted configuration.
    ///
    /// Do not pass keys supplied by the peer in the message being verified.
    ///
    /// # Errors
    ///
    /// Returns an error if the public key fails the existing ML-DSA input policy.
    pub fn from_trusted_public_key(public_key: &[u8]) -> Result<Self> {
        mldsa::validate_public_key(public_key)?;
        let encoded = EncodedVerifyingKey::<MlDsa65>::try_from(public_key)
            .map_err(|_| PqcError::invalid(ALGORITHM, "invalid public key encoding"))?;
        Ok(Self(VerifyingKey::decode(&encoded)))
    }

    /// Verify a pure FIPS 204 signature over the supplied message and context.
    ///
    /// The caller must supply the context required by its protocol. A failure
    /// here does not trigger another provider or signature scheme.
    ///
    /// # Errors
    ///
    /// Returns an error for oversized context, malformed signature, or a
    /// signature that does not authenticate the message under the pinned key.
    pub fn verify(&self, message: &[u8], context: &[u8], signature: &[u8]) -> Result<()> {
        if context.len() > usize::from(u8::MAX) {
            return Err(PqcError::invalid(ALGORITHM, "context exceeds 255 bytes"));
        }
        mldsa::validate_signature(signature)?;
        let signature = Signature::<MlDsa65>::try_from(signature)
            .map_err(|_| PqcError::invalid(ALGORITHM, "invalid signature encoding"))?;
        if !self.0.verify_with_context(message, context, &signature) {
            return Err(PqcError::crypto(ALGORITHM, "signature verification failed"));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use ml_dsa::ExpandedSigningKey;

    use super::*;

    const INPUT: &[u8] = b"isolated verifier test";
    const CONTEXT: &[u8] = b"isolated-verifier-context";

    #[test]
    fn rustcrypto_verifies_only_the_pinned_key_and_context() {
        let signing = ExpandedSigningKey::<MlDsa65>::from_seed(&[1; 32].into());
        let other = ExpandedSigningKey::<MlDsa65>::from_seed(&[2; 32].into());
        let public = signing.verifying_key().encode();
        let verifier = PinnedMlDsa65Verifier::from_trusted_public_key(&public).unwrap();
        let signature = signing.sign_deterministic(INPUT, CONTEXT).unwrap().encode();
        verifier.verify(INPUT, CONTEXT, &signature).unwrap();
        assert!(verifier.verify(INPUT, b"", &signature).is_err());
        assert!(verifier.verify(b"different", CONTEXT, &signature).is_err());
        let other_signature = other.sign_deterministic(INPUT, CONTEXT).unwrap().encode();
        assert!(verifier.verify(INPUT, CONTEXT, &other_signature).is_err());
    }

    #[cfg(feature = "sig-mldsa-65")]
    #[test]
    fn rustcrypto_accepts_the_existing_provider_signature_for_empty_context() {
        use crate::signature::{self, SignatureAlgorithm, SignatureKeyPair};

        let algorithm = SignatureAlgorithm::MlDsa65;
        let pair = SignatureKeyPair::generate(algorithm).unwrap();
        let signature = signature::sign(algorithm, pair.secret_key(), INPUT).unwrap();
        let verifier =
            PinnedMlDsa65Verifier::from_trusted_public_key(pair.public_key().as_bytes()).unwrap();
        verifier.verify(INPUT, b"", &signature).unwrap();
        assert!(verifier.verify(INPUT, CONTEXT, &signature).is_err());
    }

    #[test]
    fn rustcrypto_rejects_invalid_input_lengths() {
        assert!(PinnedMlDsa65Verifier::from_trusted_public_key(&[0; 1]).is_err());
        assert!(
            PinnedMlDsa65Verifier::from_trusted_public_key(&[0; mldsa::PUBLIC_KEY_BYTES]).is_err()
        );
        let signing = ExpandedSigningKey::<MlDsa65>::from_seed(&[1; 32].into());
        let verifier =
            PinnedMlDsa65Verifier::from_trusted_public_key(&signing.verifying_key().encode())
                .unwrap();
        let signature = signing.sign_deterministic(INPUT, CONTEXT).unwrap().encode();
        assert!(verifier.verify(INPUT, &[0; 256], &signature).is_err());
        assert!(verifier
            .verify(INPUT, CONTEXT, &signature[..signature.len() - 1])
            .is_err());
    }
}
