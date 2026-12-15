#![no_main]

use aunsorm_pqc::kem::{KemAlgorithm, KemPublicKey, KemSecretKey};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    for algorithm in [KemAlgorithm::MlKem768, KemAlgorithm::MlKem1024] {
        if let Ok(key) = KemPublicKey::from_bytes(algorithm, data) {
            assert_eq!(key.as_bytes(), data);
        }
        if let Ok(key) = KemSecretKey::from_bytes(algorithm, data) {
            assert!(key.as_bytes() == data);
        }
    }
});
