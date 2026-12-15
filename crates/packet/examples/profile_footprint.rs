//! Release-artifact footprint probe. Local synthetic data only.
use aunsorm_core::{calibration::calib_from_text, salts::Salts, KdfPreset, KdfProfile};
use aunsorm_packet::{
    decrypt_one_shot, encrypt_one_shot, AeadAlgorithm, DecryptParams, EncryptParams,
};

#[cfg(feature = "pqc-bound")]
fn legacy(params: &EncryptParams<'_>, open: &DecryptParams<'_>) -> usize {
    use aunsorm_packet::{decrypt_pqc_one_shot, encrypt_pqc_one_shot};
    use aunsorm_pqc::kem::{KemAlgorithm, KemKeyPair};

    [KemAlgorithm::MlKem768, KemAlgorithm::MlKem1024]
        .into_iter()
        .map(|suite| {
            let pair = KemKeyPair::generate(suite).unwrap();
            let packet = encrypt_pqc_one_shot(params, pair.public_key())
                .unwrap()
                .to_base64()
                .unwrap();
            let decrypt = DecryptParams {
                packet: &packet,
                ..*open
            };
            let result = decrypt_pqc_one_shot(&decrypt, pair.secret_key()).unwrap();
            assert_eq!(result.plaintext, params.plaintext);
            packet.len()
        })
        .sum()
}

#[cfg(feature = "pqc-bound-rustcrypto-only")]
fn rustcrypto(params: &EncryptParams<'_>, open: &DecryptParams<'_>) -> usize {
    use aunsorm_packet::{decrypt_pqc_one_shot_seed, encrypt_pqc_one_shot_rustcrypto};
    use aunsorm_pqc::{
        experimental_mlkem::{NativeRngBridge, SeedAlgorithm, SeedKey},
        kem::{KemAlgorithm, KemPublicKey},
    };

    let mut rng = NativeRngBridge::try_new().unwrap();
    [
        (KemAlgorithm::MlKem768, SeedAlgorithm::MlKem768),
        (KemAlgorithm::MlKem1024, SeedAlgorithm::MlKem1024),
    ]
    .into_iter()
    .map(|(suite, seed_suite)| {
        let seed = SeedKey::generate(seed_suite, &mut rng).unwrap();
        let public = KemPublicKey::from_bytes_rustcrypto(suite, &seed.public_key()).unwrap();
        let packet = encrypt_pqc_one_shot_rustcrypto(params, &public)
            .unwrap()
            .to_base64()
            .unwrap();
        let decrypt = DecryptParams {
            packet: &packet,
            ..*open
        };
        let result = decrypt_pqc_one_shot_seed(&decrypt, &seed).unwrap();
        assert_eq!(result.plaintext, params.plaintext);
        packet.len()
    })
    .sum()
}

fn main() {
    let (calibration, _) = calib_from_text(b"fixture-organisation", "footprint note").unwrap();
    let salts = Salts::new(vec![1; 16], vec![2; 16], vec![3; 16]).unwrap();
    let profile = KdfProfile::preset(KdfPreset::Low);
    let seal = EncryptParams {
        password: "synthetic test fixture",
        password_salt: b"fixture-password-salt",
        calibration: &calibration,
        salts: &salts,
        plaintext: b"synthetic packet footprint",
        aad: b"footprint-test-context",
        profile,
        algorithm: AeadAlgorithm::AesGcm,
        strict: false,
        kem: None,
    };
    let packet = encrypt_one_shot(EncryptParams { kem: None, ..seal })
        .unwrap()
        .to_base64()
        .unwrap();
    let open = DecryptParams {
        password: seal.password,
        password_salt: seal.password_salt,
        calibration: &calibration,
        salts: &salts,
        profile,
        aad: seal.aad,
        strict: false,
        packet: &packet,
    };
    assert_eq!(decrypt_one_shot(&open).unwrap().plaintext, seal.plaintext);
    println!("classical fixture encoded bytes: {}", packet.len());
    #[cfg(feature = "pqc-bound")]
    println!(
        "legacy ML-KEM fixtures encoded bytes: {}",
        legacy(&seal, &open)
    );
    #[cfg(feature = "pqc-bound-rustcrypto-only")]
    println!(
        "RustCrypto ML-KEM fixtures encoded bytes: {}",
        rustcrypto(&seal, &open)
    );
}
