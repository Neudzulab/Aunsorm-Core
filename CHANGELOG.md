# Changelog

Aunsorm Core starts from the public Aunsorm Security Platform source snapshot
`96b514cb72c7c698c3ac330101e68524165ca9de`. This repository's initial commit
is not a release. See the [earlier changelog](https://github.com/Neudzulab/Aunsorm-Security-Platform/blob/96b514cb72c7c698c3ac330101e68524165ca9de/CHANGELOG.md)
for existing changes and attributions.

## Unreleased

### Added
- `aunsorm-kms`: opt-in `kms-mlkem-seed-provision` feature with
  `KmsClient::provision_mlkem_seed`. It generates a new ML-KEM seed in process,
  wraps it with the local `mlkem-seed-wrap` key into the existing 92-byte record
  and returns only the record, public key and `sha256:` key reference
  (`mlkem_public_key_ref`). The raw seed is never returned. Existing read APIs
  are unchanged.
- `aunsorm-jwt`: ML-DSA-65 (FIPS 204) JWS signing and verification
  (`MlDsa65KeyPair`, `JwtSigner::new_ml_dsa_65`, `VerificationKey`, `AKP` JWKs).
  Verifiers accept Ed25519 and ML-DSA-65 keys together and bind each key to its
  own `alg`. Existing EdDSA behaviour is unchanged.
- `aunsorm-server`: optional ML-DSA-65 JWT key. `AUNSORM_JWT_MLDSA_SEED_B64`
  (32 bytes, base64) publishes it in `/.well-known/jwks.json` and lets
  `/security/jwt-verify` and the other verifiers accept it;
  `AUNSORM_JWT_SIGNING_ALG=ML-DSA-65` signs new tokens with it (always
  requires the seed, which every Aunsorm service must share);
  `AUNSORM_JWT_MLDSA_KID` names it (default `<kid>-mldsa65`). Both keys are
  recorded in key transparency. Without these variables nothing changes.

### Changed
- `aunsorm-jwt`: `JwtSigner::key_pair` returns `Option<&Ed25519KeyPair>`; `Jwk`
  gains `pub_key` (serialized as `pub`, omitted when empty); `crv` and `x` are
  omitted when empty.
