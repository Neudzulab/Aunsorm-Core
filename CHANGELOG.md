# Changelog

Aunsorm Core starts from the public Aunsorm Security Platform source snapshot
`96b514cb72c7c698c3ac330101e68524165ca9de`. This repository's initial commit
is not a release. See the [earlier changelog](https://github.com/Neudzulab/Aunsorm-Security-Platform/blob/96b514cb72c7c698c3ac330101e68524165ca9de/CHANGELOG.md)
for existing changes and attributions.

## Unreleased

### Added
- `aunsorm-jwt`: ML-DSA-65 (FIPS 204) JWS signing and verification
  (`MlDsa65KeyPair`, `JwtSigner::new_ml_dsa_65`, `VerificationKey`, `AKP` JWKs).
  Verifiers accept Ed25519 and ML-DSA-65 keys together and bind each key to its
  own `alg`. Existing EdDSA behaviour is unchanged.

### Changed
- `aunsorm-jwt`: `JwtSigner::key_pair` returns `Option<&Ed25519KeyPair>`; `Jwk`
  gains `pub_key` (serialized as `pub`, omitted when empty); `crv` and `x` are
  omitted when empty.
