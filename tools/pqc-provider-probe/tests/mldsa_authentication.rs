//! ML-DSA-65 provider compatibility with disposable keys only.

use aunsorm_pqc::signature::{
    self as legacy, SignatureAlgorithm, SignatureKeyPair, SignaturePublicKey,
};
use ml_dsa::{
    EncodedVerifyingKey, Keypair, MlDsa65, Signature, Signer, SigningKey, Verifier, VerifyingKey,
};

const ALG: SignatureAlgorithm = SignatureAlgorithm::MlDsa65;
const INPUT: &[u8] = b"isolated Aunsorm authentication provider fixture";

#[test]
fn rustcrypto_mldsa65_signatures_verify_with_the_existing_format() {
    let signing = SigningKey::<MlDsa65>::from_seed(&[1; 32].into());
    let signature: Signature<MlDsa65> = signing.sign(INPUT);
    let public = SignaturePublicKey::from_bytes(ALG, signing.verifying_key().encode().as_slice())
        .expect("import RustCrypto public key");
    legacy::verify(ALG, &public, INPUT, signature.encode().as_slice())
        .expect("verify RustCrypto signature");
}

#[test]
fn existing_mldsa65_signatures_verify_with_rustcrypto() {
    let keypair = SignatureKeyPair::generate(ALG).expect("generate disposable key pair");
    let signature =
        legacy::sign(ALG, keypair.secret_key(), INPUT).expect("sign with existing provider");
    let encoded = EncodedVerifyingKey::<MlDsa65>::try_from(keypair.public_key().as_bytes())
        .expect("encode existing public key");
    let verifying = VerifyingKey::decode(&encoded);
    let signature = Signature::<MlDsa65>::try_from(signature.as_slice()).expect("decode signature");
    verifying
        .verify(INPUT, &signature)
        .expect("verify existing signature");
}

#[test]
fn wrong_mldsa65_signer_or_input_does_not_verify() {
    let signing = SigningKey::<MlDsa65>::from_seed(&[1; 32].into());
    let unrelated = SigningKey::<MlDsa65>::from_seed(&[2; 32].into());
    let signature: Signature<MlDsa65> = signing.sign(INPUT);
    assert!(unrelated.verifying_key().verify(INPUT, &signature).is_err());
    assert!(signing
        .verifying_key()
        .verify(b"unrelated synthetic fixture", &signature)
        .is_err());
}
