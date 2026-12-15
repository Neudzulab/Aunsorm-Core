//! Conformance checks for the opt-in V2 core API using public fixture data.

use aunsorm_core::{calibration_v2::CalibrationContextV2, CoreError, Salts};

fn salts() -> Salts {
    Salts::from_slices(b"calib-salt", b"chain-salt", b"coord-salt").unwrap()
}

#[test]
fn context_and_coordinate_match_independent_vectors() {
    // Generated independently with Python hashlib/hmac on public test inputs.
    let context = CalibrationContextV2::new(b"tenant-test-01", b"org-salt-v2", "İstanbul Ops")
        .expect("valid V2 inputs");
    assert_eq!(
        hex::encode(context.commitment()),
        "c523701d9042d850fd82be8907bf8101fc1d7a98a4f505b6f7bc21567de9c1f9"
    );

    let seed = std::array::from_fn(|i| u8::try_from(i).expect("64-byte fixture"));
    let coordinate = context.derive_coordinate(&seed, &salts()).unwrap();
    assert_eq!(
        hex::encode(&coordinate[..]),
        "6f81d45186a3d87ae48a1411cce472808795d525072a18913ca31aeef6ac6a66"
    );
}

#[test]
fn canonical_text_and_byte_exact_tenant_identity() {
    let org = b"organization";
    let first = CalibrationContextV2::new(b"Tenant-01", org, "équipe ops").unwrap();
    let normalized = CalibrationContextV2::new(b"Tenant-01", org, "  e\u{301}quipe\tops ").unwrap();
    let other_tenant = CalibrationContextV2::new(b"tenant-01", org, "équipe ops").unwrap();

    assert_eq!(first, normalized);
    assert_ne!(first.commitment(), other_tenant.commitment());
}

#[test]
fn coordinate_binds_context_salt_roles_and_seed() {
    let context = CalibrationContextV2::new(b"tenant-test-01", b"org-salt-v2", "Example").unwrap();
    let other_context =
        CalibrationContextV2::new(b"tenant-test-01", b"org-salt-v2", "Second example").unwrap();
    let swapped = Salts::from_slices(b"chain-salt", b"calib-salt", b"coord-salt").unwrap();
    let seed = [1; 64];
    let original = context.derive_coordinate(&seed, &salts()).unwrap();

    assert!(*original != *context.derive_coordinate(&seed, &swapped).unwrap());
    assert!(*original != *other_context.derive_coordinate(&seed, &salts()).unwrap());
    assert!(*original != *context.derive_coordinate(&[2; 64], &salts()).unwrap());
}

#[test]
fn inputs_respect_byte_limits_before_derivation() {
    let tenant = b"tenant-test-01";
    let org = b"org-salt-v2";
    let context = CalibrationContextV2::new(tenant, org, "Example").unwrap();

    assert!(CalibrationContextV2::new(&[1; 256], &[2; 4096], &"a".repeat(2048)).is_ok());
    assert!(matches!(
        CalibrationContextV2::new(b"", org, "Example"),
        Err(CoreError::InvalidInput(_))
    ));
    assert!(matches!(
        CalibrationContextV2::new(&[1; 257], org, "Example"),
        Err(CoreError::InvalidInput(_))
    ));
    assert!(matches!(
        CalibrationContextV2::new(tenant, &[2; 7], "Example"),
        Err(CoreError::SaltTooShort(_))
    ));
    assert!(matches!(
        CalibrationContextV2::new(tenant, &[2; 4097], "Example"),
        Err(CoreError::InvalidInput(_))
    ));
    assert!(matches!(
        CalibrationContextV2::new(tenant, org, &"a".repeat(2049)),
        Err(CoreError::InvalidInput(_))
    ));
    assert!(matches!(
        CalibrationContextV2::new(tenant, org, &format!("{}a", " ".repeat(8192))),
        Err(CoreError::InvalidInput(_))
    ));

    let oversized = vec![3; 4097];
    for salt_set in [
        Salts::from_slices(&oversized, b"chain-salt", b"coord-salt").unwrap(),
        Salts::from_slices(b"calib-salt", &oversized, b"coord-salt").unwrap(),
        Salts::from_slices(b"calib-salt", b"chain-salt", &oversized).unwrap(),
    ] {
        assert!(matches!(
            context.derive_coordinate(&[1; 64], &salt_set),
            Err(CoreError::InvalidInput(_))
        ));
    }
}
