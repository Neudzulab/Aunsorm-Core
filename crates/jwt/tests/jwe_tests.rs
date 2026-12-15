use aunsorm_core::{calibration::calib_from_text, salts::Salts};
use aunsorm_jwt::{CalibrationDescriptor, Ed25519KeyPair, HybridJwe, JwtError};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use rand::{rngs::StdRng, SeedableRng};

fn assert_retired<T>(result: Result<T, JwtError>) {
    assert!(matches!(
        result,
        Err(JwtError::UnsupportedAlgorithm(algorithm)) if algorithm == "Ed25519-XC20P"
    ));
}

#[test]
fn all_legacy_jwe_operations_are_unavailable() {
    let org_salt = b"test-org-salt";
    let note = "Test calibration";
    let (calibration, _) = calib_from_text(org_salt, note).expect("calibration");
    let salts = Salts::from_slices(
        b"test-calibration-salt",
        b"test-chain-salt",
        b"test-coordinate-salt",
    )
    .expect("salts");
    let key_pair = Ed25519KeyPair::from_seed("test-key", [7_u8; 32]).expect("seeded key");
    let public_key = key_pair.public_key();
    let mut rng = StdRng::from_seed([0_u8; 32]);
    let payload = b"synthetic fixture";

    assert_retired(HybridJwe::encrypt_with_calibration_text(
        payload, &key_pair, org_salt, note, &salts,
    ));
    assert_retired(HybridJwe::encrypt(payload, &key_pair, &calibration, &salts));
    assert_retired(HybridJwe::encrypt_with_rng(
        payload,
        &key_pair,
        &calibration,
        &salts,
        &mut rng,
    ));

    // A dummy untrusted envelope suffices: no key, header or payload is processed.
    let envelope = HybridJwe {
        protected: String::new(),
        nonce: String::new(),
        ciphertext: String::new(),
        tag: String::new(),
        signature: String::new(),
    };
    assert_retired(envelope.decrypt(&public_key, &calibration, &salts));
    assert_retired(envelope.decrypt_with_calibration_text(&public_key, org_salt, note, &salts));
}

#[test]
fn header_descriptor_encodes_calibration() {
    let (calibration, _) =
        calib_from_text(b"org-salt-123", "Aunsorm Prod 2025").expect("calibration");
    let salts = Salts::from_slices(
        b"calibration-salt-1234",
        b"chain-salt-123456",
        b"coord-salt-abcdef",
    )
    .expect("salts");

    let descriptor = CalibrationDescriptor::from_parts(&calibration, &salts);
    assert_eq!(descriptor.calibration_id, calibration.id.as_str());
    assert_eq!(
        descriptor.calibration_fingerprint,
        calibration.fingerprint_b64()
    );
    assert_eq!(
        URL_SAFE_NO_PAD.decode(&descriptor.salt_coord).expect("b64"),
        salts.coord()
    );
}
