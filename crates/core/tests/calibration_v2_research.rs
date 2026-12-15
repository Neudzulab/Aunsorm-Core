//! Research-only compatibility and boundary-encoding tests.
//! No change to the sealed RNG or production calibration API.
#![forbid(unsafe_code)]
#![deny(warnings)]

use aunsorm_core::{calib_from_text, coord32_derive, normalize_calibration_text, Salts};
use hkdf::Hkdf;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

// Each field is encoded with its own unsigned 32-bit big-endian length.
// Only bounded public context inputs are used in this research fixture.
fn field(hasher: &mut Sha256, value: &[u8]) {
    hasher.update(
        u32::try_from(value.len())
            .expect("bounded fixture")
            .to_be_bytes(),
    );
    hasher.update(value);
}

fn context(org_salt: &[u8], text: &str) -> [u8; 32] {
    let note = normalize_calibration_text(text).expect("valid fixture");
    let mut hasher = Sha256::new();
    hasher.update(b"Aunsorm/calibration/v2/research");
    field(&mut hasher, org_salt);
    field(&mut hasher, note.as_bytes());
    hasher.finalize().into()
}

fn coordinate(seed: &[u8; 64], context_id: &[u8; 32], salts: &Salts) -> Zeroizing<[u8; 32]> {
    let mut hasher = Sha256::new();
    hasher.update(b"Aunsorm/calibration/v2/research/coord");
    field(&mut hasher, context_id);
    field(&mut hasher, salts.calibration());
    field(&mut hasher, salts.chain());
    field(&mut hasher, salts.coord());
    let salt = hasher.finalize();
    let hk = Hkdf::<Sha256>::new(Some(&salt), seed);
    let mut result = Zeroizing::new([0_u8; 32]);
    hk.expand(b"Aunsorm/calibration/v2/research/coord32", &mut result[..])
        .expect("valid HKDF output length");
    result
}

#[test]
fn legacy_calibration_boundary_alias_is_separated_in_v2() {
    // Both V1 preimages end in the same byte sequence, 12345678ab.
    // This is an encoding alias, not a SHA-512 collision attack.
    let (first, _) = calib_from_text(b"12345678", "ab").expect("legacy calibration");
    let (second, _) = calib_from_text(b"12345678a", "b").expect("legacy calibration");
    assert_eq!(first.id, second.id);
    assert_eq!(first.fingerprint(), second.fingerprint());
    assert_ne!(context(b"12345678", "ab"), context(b"12345678a", "b"));
}

#[test]
fn legacy_coordinate_salt_boundary_alias_is_separated_in_v2() {
    let seed = [0x42; 64]; // Public, synthetic test seed only.
    let (calibration, _) = calib_from_text(b"org-salt", "fixture").unwrap();
    let first = Salts::from_slices(b"12345678", b"abcdefghX", b"coord-salt").unwrap();
    let second = Salts::from_slices(b"12345678a", b"bcdefghX", b"coord-salt").unwrap();
    let old_first = coord32_derive(&seed, &calibration, &first).unwrap();
    let old_second = coord32_derive(&seed, &calibration, &second).unwrap();
    assert_eq!(old_first, old_second);
    let id = context(b"org-salt", "fixture");
    assert!(*coordinate(&seed, &id, &first) != *coordinate(&seed, &id, &second));
}

#[test]
fn framed_context_and_coordinate_match_independent_vectors() {
    // Cross-language vector generated with Python hashlib/hmac.
    let id = context(b"12345678", "ab");
    assert_eq!(
        hex::encode(id),
        "61a03c2df9ec71b88aef23b6562875bcc7eea7006696638f2895e44e0d15b6b2"
    );
    let seed = std::array::from_fn(|i| u8::try_from(i).unwrap());
    let salts = Salts::from_slices(b"calib-salt", b"chain-salt", b"coord-salt").unwrap();
    assert_eq!(
        hex::encode(&coordinate(&seed, &id, &salts)[..]),
        "78bd83e8272197789493d748dd6ed2c1b1545f91ed581ed5e0d451d583f52a2a"
    );
    assert_eq!(context(b"org-salt", "a  b"), context(b"org-salt", "a b"));
    assert_eq!(
        context(b"org-salt", "e\u{301}"),
        context(b"org-salt", "\u{e9}")
    );
    assert!(*coordinate(&seed, &id, &salts) != *coordinate(&[0; 64], &id, &salts));
}

#[test]
fn decoded_v1_calibration_rebinds_to_its_context() {
    let salt = b"serde fixture salt";
    let note = "Calibration decode smoke test";
    let (original, _) = aunsorm_core::calib_from_text(salt, note).unwrap();
    let serialized = serde_json::to_vec(&original).unwrap();
    let decoded: aunsorm_core::Calibration = serde_json::from_slice(&serialized).unwrap();
    assert_eq!(decoded, original);
    decoded.verify_against(salt, note).unwrap();
}
