//! Same-host comparison of existing wrapper and experimental provider APIs.
//! No production key material; no claim of equivalent implementation overhead.
#![forbid(unsafe_code)]
#![deny(warnings)]

use std::{hint::black_box, time::Duration};

use aunsorm_pqc::kem::{self, KemAlgorithm, KemKeyPair, KemPublicKey};
use aunsorm_pqc_provider_probe::{try_encapsulate_1024, try_encapsulate_768, NativeRngBridge};
use criterion::{criterion_group, criterion_main, BenchmarkId, Criterion};
use ml_kem::{Decapsulate, Generate, KeyExport};
use rand_core::TryRng;
use zeroize::Zeroizing;

fn native_rng(c: &mut Criterion) {
    let mut group = c.benchmark_group("native_rng");
    group.bench_function("initialize", |b| {
        b.iter(|| black_box(NativeRngBridge::try_new().expect("native RNG")));
    });
    let mut rng = NativeRngBridge::try_new().expect("native RNG");
    for size in [32_usize, 64] {
        group.bench_with_input(BenchmarkId::new("fill", size), &size, |b, &size| {
            let mut bytes = Zeroizing::new([0_u8; 64]);
            b.iter(|| {
                rng.try_fill_bytes(&mut bytes[..size]).expect("native RNG");
                black_box(&bytes[..size]);
            });
        });
    }
    group.finish();
}

macro_rules! provider_bench {
    ($function:ident, $name:literal, $algorithm:expr, $dk:path, $ek:path, $encapsulate:path) => {
        fn $function(c: &mut Criterion) {
            let algorithm = $algorithm;
            let legacy = KemKeyPair::generate(algorithm).expect("legacy fixture");
            let capsule = kem::encapsulate(algorithm, legacy.public_key()).unwrap();
            let shared =
                kem::decapsulate(algorithm, legacy.secret_key(), capsule.ciphertext()).unwrap();
            assert!(&shared[..] == capsule.shared_secret());

            let mut rng = NativeRngBridge::try_new().expect("native RNG");
            let private = <$dk>::try_generate_from_rng(&mut rng).expect("candidate fixture");
            let public_bytes = private.encapsulation_key().to_bytes();
            let seed = Zeroizing::new(private.to_bytes());
            let public = <$ek>::new(&public_bytes).expect("public key import");
            let (ct, expected) = $encapsulate(&public, &mut rng).unwrap();
            let restored = <$dk>::from_seed((*seed).clone());
            let recovered = Zeroizing::new(restored.decapsulate(&ct));
            assert!(&expected[..] == &recovered[..]);

            let mut group = c.benchmark_group($name);

            // Both exported-key measurements include generation and allocation/
            // disposal where applicable. Storage formats deliberately differ.
            group.bench_function("legacy/keygen_export", |b| {
                b.iter(|| {
                    let pair = KemKeyPair::generate(black_box(algorithm)).unwrap();
                    black_box(pair.public_key().as_bytes());
                    black_box(pair.secret_key().as_bytes());
                    black_box(pair)
                });
            });
            group.bench_function("rustcrypto/keygen_export", |b| {
                b.iter(|| {
                    let key = <$dk>::try_generate_from_rng(&mut rng).unwrap();
                    let seed = Zeroizing::new(key.to_bytes());
                    let pk = key.encapsulation_key().to_bytes();
                    black_box((seed, pk))
                });
            });

            group.bench_function("legacy/encapsulate", |b| {
                b.iter(|| {
                    black_box(kem::encapsulate(algorithm, black_box(legacy.public_key())).unwrap())
                });
            });
            group.bench_function("rustcrypto/encapsulate_prepared", |b| {
                b.iter(|| {
                    black_box($encapsulate(black_box(&public), &mut rng).unwrap())
                });
            });
            group.bench_function("rustcrypto/import_and_encapsulate", |b| {
                b.iter(|| {
                    let key = <$ek>::new(black_box(&public_bytes)).unwrap();
                    black_box($encapsulate(&key, &mut rng).unwrap())
                });
            });

            group.bench_function("legacy/decapsulate", |b| {
                b.iter(|| {
                    black_box(
                        kem::decapsulate(
                            algorithm,
                            black_box(legacy.secret_key()),
                            black_box(capsule.ciphertext()),
                        )
                        .unwrap(),
                    )
                });
            });
            group.bench_function("rustcrypto/decapsulate_prepared", |b| {
                b.iter(|| Zeroizing::new(black_box(&private).decapsulate(black_box(&ct))));
            });
            group.bench_function("rustcrypto/restore_seed_and_decapsulate", |b| {
                b.iter(|| {
                    let key = <$dk>::from_seed(black_box(&*seed).clone());
                    black_box(Zeroizing::new(key.decapsulate(black_box(&ct))))
                });
            });

            group.bench_function("legacy/import_public", |b| {
                b.iter(|| {
                    black_box(
                        KemPublicKey::from_bytes(algorithm, black_box(legacy.public_key().as_bytes()))
                            .unwrap(),
                    )
                });
            });
            group.bench_function("rustcrypto/import_public", |b| {
                b.iter(|| black_box(<$ek>::new(black_box(&public_bytes)).unwrap()));
            });

            // This is three local KEM operations, NOT a TLS/QUIC handshake.
            group.bench_function("legacy/kem_roundtrip", |b| {
                b.iter(|| {
                    let pair = KemKeyPair::generate(algorithm).unwrap();
                    let cap = kem::encapsulate(algorithm, pair.public_key()).unwrap();
                    let result =
                        kem::decapsulate(algorithm, pair.secret_key(), cap.ciphertext()).unwrap();
                    assert!(&result[..] == cap.shared_secret());
                    black_box(result)
                });
            });
            group.bench_function("rustcrypto/kem_roundtrip", |b| {
                b.iter(|| {
                    let key = <$dk>::try_generate_from_rng(&mut rng).unwrap();
                    let (ct, ss) = $encapsulate(key.encapsulation_key(), &mut rng).unwrap();
                    let result = Zeroizing::new(key.decapsulate(&ct));
                    assert!(&result[..] == &ss[..]);
                    black_box(result)
                });
            });
            group.finish();
        }
    };
}

provider_bench!(
    mlkem768,
    "mlkem768",
    KemAlgorithm::MlKem768,
    ml_kem::ml_kem_768::DecapsulationKey,
    ml_kem::ml_kem_768::EncapsulationKey,
    try_encapsulate_768
);
provider_bench!(
    mlkem1024,
    "mlkem1024",
    KemAlgorithm::MlKem1024,
    ml_kem::ml_kem_1024::DecapsulationKey,
    ml_kem::ml_kem_1024::EncapsulationKey,
    try_encapsulate_1024
);

criterion_group! {
    name = comparison;
    config = Criterion::default()
        .sample_size(30)
        .warm_up_time(Duration::from_secs(1))
        .measurement_time(Duration::from_secs(2))
        .without_plots();
    targets = native_rng, mlkem768, mlkem1024
}
criterion_main!(comparison);
