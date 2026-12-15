//! Opt-in `RustCrypto` ML-KEM provider boundary, not a supported production API.
//! Existing KEM feature routing and expanded-key APIs are unchanged.

use aunsorm_core::AunsormNativeRng;
use ml_kem::{ml_kem_1024, ml_kem_768, SharedKey, B32};
use rand_core_06::RngCore;
use rand_core_10::{TryCryptoRng, TryRng};
use zeroize::Zeroizing;

mod seed_key;
pub use seed_key::{SeedAlgorithm, SeedKey, SeedKeyError, SEED_FORMAT};

/// Bridge the provider's `rand_core` 0.10 traits to the sealed native RNG.
/// No new entropy source or native RNG implementation is introduced.
pub struct NativeRngBridge(AunsormNativeRng);

impl NativeRngBridge {
    /// Seed the native RNG and propagate entropy initialization failure.
    ///
    /// # Errors
    /// Returns the native RNG error when entropy initialization fails.
    pub fn try_new() -> Result<Self, rand_core_06::Error> {
        AunsormNativeRng::try_new().map(Self)
    }
}

impl TryRng for NativeRngBridge {
    type Error = rand_core_06::Error;

    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        let mut bytes = Zeroizing::new([0_u8; 4]);
        self.0.try_fill_bytes(&mut bytes[..])?;
        Ok(u32::from_le_bytes(*bytes))
    }

    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        let mut bytes = Zeroizing::new([0_u8; 8]);
        self.0.try_fill_bytes(&mut bytes[..])?;
        Ok(u64::from_le_bytes(*bytes))
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
        self.0.try_fill_bytes(dst)
    }
}

impl TryCryptoRng for NativeRngBridge {}

// Only the private implementation accepts a generic source so that the error
// path can be exercised. Public callers must use the sealed Native RNG bridge.
// The upstream primitive consumes a fresh uniformly random 32-byte message.
// Never derive this message from public data, keys, calibration or a counter.
macro_rules! fallible_encapsulation {
    ($public:ident, $inner:ident, $module:ident) => {
        /// Encapsulate using fresh Native RNG bytes, propagating entropy errors.
        ///
        /// # Errors
        /// Returns the entropy error without invoking encapsulation if the
        /// full 32-byte random message could not be obtained.
        pub fn $public(
            key: &$module::EncapsulationKey,
            rng: &mut NativeRngBridge,
        ) -> Result<($module::Ciphertext, Zeroizing<SharedKey>), rand_core_06::Error> {
            $inner(key, rng)
        }

        fn $inner<R: TryCryptoRng + ?Sized>(
            key: &$module::EncapsulationKey,
            rng: &mut R,
        ) -> Result<($module::Ciphertext, Zeroizing<SharedKey>), R::Error> {
            let mut message = Zeroizing::new(B32::default());
            rng.try_fill_bytes(&mut message[..])?;
            let (ciphertext, shared) = key.encapsulate_deterministic(&message);
            Ok((ciphertext, Zeroizing::new(shared)))
        }
    };
}

fallible_encapsulation!(try_encapsulate_768, encapsulate_768_with_rng, ml_kem_768);
fallible_encapsulation!(try_encapsulate_1024, encapsulate_1024_with_rng, ml_kem_1024);

#[cfg(test)]
mod tests {
    use super::*;
    use ml_kem::{Decapsulate, Generate};

    // Error injection only: deliberately write a partial message then fail.
    // No mock replaces the successful cryptographic operation.
    #[derive(Default)]
    struct FailingEntropy {
        calls: usize,
    }

    impl TryRng for FailingEntropy {
        type Error = rand_core_06::Error;

        fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
            panic!("unexpected integer entropy request")
        }

        fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
            panic!("unexpected integer entropy request")
        }

        fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
            self.calls += 1;
            assert_eq!(dst.len(), 32);
            dst[..16].fill(0xa5);
            Err(rand_core_06::Error::new(std::io::Error::other(
                "injected entropy failure",
            )))
        }
    }

    impl TryCryptoRng for FailingEntropy {}

    macro_rules! failure_test {
        ($test:ident, $module:ident, $inner:ident, $public:ident) => {
            #[test]
            fn $test() {
                let mut native = NativeRngBridge::try_new().expect("native RNG");
                let key = $module::DecapsulationKey::try_generate_from_rng(&mut native)
                    .expect("key generation");
                let mut failing = FailingEntropy::default();
                let result = $inner(key.encapsulation_key(), &mut failing);
                assert!(result.is_err());
                assert_eq!(failing.calls, 1);

                // A separate actual Native RNG operation still succeeds.
                // This does not simulate recovery of a failed OS RNG.
                let (ct, shared) =
                    $public(key.encapsulation_key(), &mut native).expect("encapsulation");
                let received = Zeroizing::new(key.decapsulate(&ct));
                assert!(shared[..] == received[..]);
            }
        };
    }

    failure_test!(
        mlkem768_entropy_error,
        ml_kem_768,
        encapsulate_768_with_rng,
        try_encapsulate_768
    );
    failure_test!(
        mlkem1024_entropy_error,
        ml_kem_1024,
        encapsulate_1024_with_rng,
        try_encapsulate_1024
    );
}
