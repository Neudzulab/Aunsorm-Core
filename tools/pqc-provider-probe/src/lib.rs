//! Isolated RustCrypto ML-KEM evaluation; not a production provider.
#![forbid(unsafe_code)]
#![deny(warnings)]

pub use aunsorm_pqc::experimental_mlkem::{
    try_encapsulate_1024, try_encapsulate_768, NativeRngBridge, SeedAlgorithm, SeedKey,
    SeedKeyError, SEED_FORMAT,
};
#[cfg(test)]
use zeroize::Zeroizing;

#[cfg(test)]
mod seed_key;

mod protected_seed;
pub use protected_seed::{open_seed, ProtectedSeed, RecordContext, RecordError};

mod seed_ledger;
pub use seed_ledger::{LedgerError, SeedLedger};

#[cfg(test)]
mod tests {
    use super::*;
    use aunsorm_pqc::kem::{self, KemAlgorithm, KemKeyPair, KemPublicKey};
    use ml_kem::{Decapsulate, Generate, Key, KeyExport};

    // Both directions exercise the existing Aunsorm wrapper as an interop
    // oracle, not a substitute for independent NIST conformance vectors.
    macro_rules! probe {
        ($test:ident, $algorithm:expr, $dk:path, $ek:path, $ct:path, $pk_len:expr, $ct_len:expr, $encapsulate:path) => {
            #[test]
            fn $test() {
                let algorithm = $algorithm;
                let mut rng = NativeRngBridge::try_new().expect("native RNG");
                let private = <$dk>::try_generate_from_rng(&mut rng).expect("key generation");
                let seed = Zeroizing::new(private.to_bytes());
                assert_eq!(seed.len(), 64);
                let restored = <$dk>::from_seed((*seed).clone());
                let public = private.encapsulation_key().to_bytes();
                assert_eq!(public.len(), $pk_len);
                assert_eq!(public, restored.encapsulation_key().to_bytes());

                let imported = <$ek>::new(&public).expect("RustCrypto public import");
                let (ciphertext, shared) =
                    $encapsulate(&imported, &mut rng).expect("candidate encapsulation");
                assert_eq!(ciphertext.len(), $ct_len);
                let received = Zeroizing::new(restored.decapsulate(&ciphertext));
                assert!(&shared[..] == &received[..]);

                let mut corrupted = ciphertext.clone();
                corrupted[0] ^= 1;
                let rejected = Zeroizing::new(restored.decapsulate(&corrupted));
                assert!(&shared[..] != &rejected[..]);

                // Existing expanded-key provider encapsulates to a new seed key.
                let legacy_public =
                    KemPublicKey::from_bytes(algorithm, &public).expect("legacy public import");
                let legacy_capsule =
                    kem::encapsulate(algorithm, &legacy_public).expect("legacy encapsulation");
                let legacy_ct =
                    <$ct>::try_from(legacy_capsule.ciphertext()).expect("ciphertext length");
                let received = Zeroizing::new(restored.decapsulate(&legacy_ct));
                assert!(&received[..] == legacy_capsule.shared_secret());

                // New provider encapsulates to an existing expanded-format key.
                let legacy_pair = KemKeyPair::generate(algorithm).expect("legacy test key");
                let encoded = Key::<$ek>::try_from(legacy_pair.public_key().as_bytes())
                    .expect("public key length");
                let recipient = <$ek>::new(&encoded).expect("RustCrypto import");
                let (ciphertext, shared) =
                    $encapsulate(&recipient, &mut rng).expect("candidate encapsulation");
                let received = kem::decapsulate(algorithm, legacy_pair.secret_key(), &ciphertext)
                    .expect("legacy decapsulation");
                assert!(&shared[..] == received.as_slice());
            }
        };
    }

    probe!(
        mlkem768_native_rng_and_interop,
        KemAlgorithm::MlKem768,
        ml_kem::ml_kem_768::DecapsulationKey,
        ml_kem::ml_kem_768::EncapsulationKey,
        ml_kem::ml_kem_768::Ciphertext,
        1184,
        1088,
        try_encapsulate_768
    );
    probe!(
        mlkem1024_native_rng_and_interop,
        KemAlgorithm::MlKem1024,
        ml_kem::ml_kem_1024::DecapsulationKey,
        ml_kem::ml_kem_1024::EncapsulationKey,
        ml_kem::ml_kem_1024::Ciphertext,
        1568,
        1568,
        try_encapsulate_1024
    );
}
