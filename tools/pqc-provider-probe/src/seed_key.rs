//! Cross-provider lifecycle regressions for the workspace seed API.

#[cfg(test)]
mod tests {
    use crate::{NativeRngBridge, SeedAlgorithm, SeedKey, SeedKeyError, SEED_FORMAT};
    use zeroize::Zeroizing;
    use aunsorm_pqc::kem::{self, KemAlgorithm, KemKeyPair, KemPublicKey};
    use ml_kem::{ml_kem_1024, ml_kem_768, Key};
    use crate::{try_encapsulate_1024, try_encapsulate_768};

    macro_rules! lifecycle {
        ($test:ident, $suite:expr, $other:expr, $legacy:expr, $ek:path, $encap:path) => {
            #[test]
            fn $test() {
                let mut rng = NativeRngBridge::try_new().unwrap();
                let key = SeedKey::generate($suite, &mut rng).unwrap();
                let public = key.public_key();
                let seed = key.export_seed();
                assert_eq!(seed.len(), 64);
                assert_eq!(key.algorithm(), $suite);
                assert_eq!(
                    format!("{key:?}"),
                    format!(
                        "SeedKey {{ algorithm: {:?}, format: {:?}, inner: \"[REDACTED]\" }}",
                        $suite, SEED_FORMAT
                    )
                );
                let restored =
                    SeedKey::import(SEED_FORMAT, $suite, &seed[..], &public).unwrap();
                assert_eq!(restored.public_key(), public);
                assert!(matches!(
                    SeedKey::import("unknown", $suite, &seed[..], &public),
                    Err(SeedKeyError::UnsupportedFormat)
                ));
                assert!(matches!(
                    SeedKey::import(SEED_FORMAT, $other, &seed[..], &public),
                    Err(SeedKeyError::InvalidPublicKeyLength)
                ));
                assert!(matches!(
                    SeedKey::import(SEED_FORMAT, $suite, &seed[..63], &public),
                    Err(SeedKeyError::InvalidSeedLength)
                ));
                let mut altered = Zeroizing::new(*seed);
                altered[0] ^= 1;
                assert!(matches!(
                    SeedKey::import(SEED_FORMAT, $suite, &altered[..], &public),
                    Err(SeedKeyError::PublicKeyMismatch)
                ));
                let mut wrong_public = public.clone();
                wrong_public[0] ^= 1;
                assert!(matches!(
                    SeedKey::import(SEED_FORMAT, $suite, &seed[..], &wrong_public),
                    Err(SeedKeyError::PublicKeyMismatch)
                ));

                // Real existing expanded-format recipient. No conversion,
                // relabelling, truncation or fallback into the seed parser.
                let old = KemKeyPair::generate($legacy).unwrap();
                assert!(matches!(
                    SeedKey::import(
                        SEED_FORMAT,
                        $suite,
                        old.secret_key().as_bytes(),
                        old.public_key().as_bytes()
                    ),
                    Err(SeedKeyError::InvalidSeedLength)
                ));
                let old_capsule = kem::encapsulate_rustcrypto(
                    $legacy, old.public_key(), &mut rng,
                ).unwrap();
                let old_result = kem::decapsulate(
                    $legacy,
                    old.secret_key(),
                    old_capsule.ciphertext(),
                )
                .unwrap();
                assert!(&old_result[..] == old_capsule.shared_secret());

                // Old sender to restored seed recipient.
                let new_public = KemPublicKey::from_bytes($legacy, &public).unwrap();
                let capsule = kem::encapsulate($legacy, &new_public).unwrap();
                let received = restored.decapsulate(capsule.ciphertext()).unwrap();
                assert!(&received[..] == capsule.shared_secret());
                assert!(matches!(
                    restored.decapsulate(&capsule.ciphertext()[..1]),
                    Err(SeedKeyError::InvalidCiphertextLength)
                ));
                let mut corrupted = capsule.ciphertext().to_vec();
                corrupted[0] ^= 1;
                let rejected = restored.decapsulate(&corrupted).unwrap();
                assert!(&rejected[..] != &received[..]);

                // New sender to restored seed recipient.
                let encoded = Key::<$ek>::try_from(public.as_slice()).unwrap();
                let recipient = <$ek>::new(&encoded).unwrap();
                let (ct, shared) = $encap(&recipient, &mut rng).unwrap();
                let received = restored.decapsulate(&ct).unwrap();
                assert!(&received[..] == &shared[..]);
                let candidate_public =
                    KemPublicKey::from_bytes_rustcrypto($legacy, &public).unwrap();
                let candidate_capsule =
                    kem::encapsulate_rustcrypto($legacy, &candidate_public, &mut rng).unwrap();
                let received = restored.decapsulate(candidate_capsule.ciphertext()).unwrap();
                assert!(&received[..] == candidate_capsule.shared_secret());
            }
        };
    }

    lifecycle!(
        seed_lifecycle_768,
        SeedAlgorithm::MlKem768,
        SeedAlgorithm::MlKem1024,
        KemAlgorithm::MlKem768,
        ml_kem_768::EncapsulationKey,
        try_encapsulate_768
    );
    lifecycle!(
        seed_lifecycle_1024,
        SeedAlgorithm::MlKem1024,
        SeedAlgorithm::MlKem768,
        KemAlgorithm::MlKem1024,
        ml_kem_1024::EncapsulationKey,
        try_encapsulate_1024
    );
}
