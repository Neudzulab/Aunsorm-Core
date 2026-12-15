//! Selected public NIST ACVP sample vectors; no production randomness path.
#![forbid(unsafe_code)]
#![deny(warnings)]

use aunsorm_pqc::kem::{self, KemAlgorithm, KemPublicKey, KemSecretKey};
use aunsorm_pqc_provider_probe::{SeedAlgorithm, SeedKey, SEED_FORMAT};
use ml_kem::{Key, B32};
use zeroize::Zeroizing;

// Fixtures are immutable, public hex from the pinned NIST source.
// This parser is test-only, not an import API.
fn decode(hex: &str) -> Vec<u8> {
    assert_eq!(hex.len() % 2, 0);
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).expect("public fixture hex"))
        .collect()
}

fn rows<const N: usize>(text: &str) -> impl Iterator<Item = [&str; N]> {
    text.lines().map(|line| {
        line.split('\t')
            .collect::<Vec<_>>()
            .try_into()
            .expect("fixture field count")
    })
}

macro_rules! acvp_suite {
    ($module:ident, $bits:literal, $suite:expr, $legacy:expr, $ek:path) => {
        mod $module {
            use super::*;

            const SUITE: SeedAlgorithm = $suite;
            const LEGACY: KemAlgorithm = $legacy;

            #[test]
            fn keygen_public_known_answer() {
                for [id, seed, ek, dk] in rows::<4>(include_str!(concat!(
                    "vectors/", $bits, "-keygen.tsv"
                ))) {
                    let seed = Zeroizing::new(decode(seed));
                    let expected_public = decode(ek);
                    let expanded = Zeroizing::new(decode(dk));
                    let restored = SeedKey::import(
                        SEED_FORMAT, SUITE, &seed, &expected_public,
                    )
                    .unwrap_or_else(|_| panic!("NIST keygen tcId {id}: public key mismatch"));
                    assert_eq!(restored.public_key(), expected_public, "tcId {id}");
                    assert!(&restored.export_seed()[..] == seed.as_slice(), "tcId {id}");

                    // The NIST expected expanded key is independently supplied.
                    // Verify a cross-provider operation, NOT expanded byte equality.
                    let old = KemSecretKey::from_bytes(LEGACY, &expanded).unwrap();
                    let encoded = Key::<$ek>::try_from(expected_public.as_slice()).unwrap();
                    let recipient = <$ek>::new(&encoded).unwrap();
                    // Public test fixture only; no live caller accepts this randomness.
                    let mut m = Zeroizing::new(B32::default());
                    m.copy_from_slice(&seed[..32]);
                    let (ct, shared) = recipient.encapsulate_deterministic(&m);
                    let shared = Zeroizing::new(shared);
                    let candidate = restored.decapsulate(&ct).unwrap();
                    let legacy = kem::decapsulate(LEGACY, &old, &ct).unwrap();
                    assert!(&candidate[..] == &shared[..], "tcId {id}");
                    assert!(&legacy[..] == &shared[..], "tcId {id}");
                }
            }

            #[test]
            fn encapsulation_known_answer() {
                for [id, ek, m, c, k] in rows::<5>(include_str!(concat!(
                    "vectors/", $bits, "-encapsulation.tsv"
                ))) {
                    let public = decode(ek);
                    let encoded = Key::<$ek>::try_from(public.as_slice()).unwrap();
                    let key = <$ek>::new(&encoded).unwrap();
                    let message = Zeroizing::new(B32::try_from(decode(m).as_slice()).unwrap());
                    let (ct, shared) = key.encapsulate_deterministic(&message);
                    let shared = Zeroizing::new(shared);
                    assert!(&ct[..] == decode(c).as_slice(), "tcId {id}: ciphertext");
                    assert!(&shared[..] == decode(k).as_slice(), "tcId {id}: shared key");
                }
            }

            #[test]
            fn seed_decapsulation_known_answer_tr1() {
                let mut count = 0;
                for [id, seed, ek, c, k] in rows::<5>(include_str!(concat!(
                    "vectors/", $bits, "-seed-decapsulation-tr1.tsv"
                ))) {
                    let seed = Zeroizing::new(decode(seed));
                    let expected_public = decode(ek);
                    let key = SeedKey::import(SEED_FORMAT, SUITE, &seed, &expected_public)
                        .unwrap_or_else(|_| panic!("NIST tr1 tcId {id}: seed import"));
                    assert_eq!(key.public_key(), expected_public, "tr1 tcId {id}");
                    let result = key
                        .decapsulate(&decode(c))
                        .unwrap_or_else(|_| panic!("NIST tr1 tcId {id}: decapsulation"));
                    // Includes negative cases with exact implicit-rejection keys.
                    // No legacy-provider oracle or deprecated expanded-key import.
                    assert!(&result[..] == decode(k).as_slice(), "tr1 tcId {id}: shared key");
                    count += 1;
                }
                assert_eq!(count, 15, "complete selected seed group");
            }

            #[test]
            fn legacy_decapsulation_known_answer() {
                for [id, dk, c, k] in rows::<4>(include_str!(concat!(
                    "vectors/", $bits, "-decapsulation.tsv"
                ))) {
                    let expanded = Zeroizing::new(decode(dk));
                    let key = KemSecretKey::from_bytes(LEGACY, &expanded).unwrap();
                    let result = kem::decapsulate(LEGACY, &key, &decode(c)).unwrap();
                    // Modified ciphertext still yields the expected rejection key.
                    assert!(&result[..] == decode(k).as_slice(), "tcId {id}");
                }
            }

            #[test]
            fn encapsulation_key_checks() {
                for [id, ek, passed] in rows::<3>(include_str!(concat!(
                    "vectors/", $bits, "-encapsulationKeyCheck.tsv"
                ))) {
                    let bytes = decode(ek);
                    let expected = passed.parse::<bool>().unwrap();
                    let encoded = Key::<$ek>::try_from(bytes.as_slice()).unwrap();
                    assert_eq!(<$ek>::new(&encoded).is_ok(), expected, "candidate tcId {id}");
                    assert_eq!(
                        KemPublicKey::from_bytes(LEGACY, &bytes).is_ok(),
                        expected,
                        "legacy tcId {id}"
                    );
                }
            }

            #[test]
            fn legacy_decapsulation_key_checks() {
                for [id, dk, passed] in rows::<3>(include_str!(concat!(
                    "vectors/", $bits, "-decapsulationKeyCheck.tsv"
                ))) {
                    let expanded = Zeroizing::new(decode(dk));
                    assert_eq!(
                        KemSecretKey::from_bytes(LEGACY, &expanded).is_ok(),
                        passed.parse::<bool>().unwrap(),
                        "tcId {id}"
                    );
                }
            }
        }
    };
}

acvp_suite!(
    mlkem768,
    "768",
    SeedAlgorithm::MlKem768,
    KemAlgorithm::MlKem768,
    ml_kem::ml_kem_768::EncapsulationKey
);
acvp_suite!(
    mlkem1024,
    "1024",
    SeedAlgorithm::MlKem1024,
    KemAlgorithm::MlKem1024,
    ml_kem::ml_kem_1024::EncapsulationKey
);
