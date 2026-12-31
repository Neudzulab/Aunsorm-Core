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
- `aunsorm-server`: `AUNSORM_MEDIA_TOKEN_SIGNING_ALG` chooses the algorithm of media
  tokens apart from the other tokens. `ML-DSA-65` there needs the same seed; unset
  follows `AUNSORM_JWT_SIGNING_ALG`.
- `aunsorm-core`: `DuplexRatchet` and `SessionRole`. A duplex ratchet derives
  one chain per direction from the shared root, so two peers never seal the
  same message number under one key and nonce. `SessionRatchet` is unchanged
  and remains a one-way chain with a single sender.
- `aunsorm-jwt`: `JwtVerifier::with_required_expiration` rejects tokens that
  carry no `exp`. Verifiers that do not opt in behave as before.
- `aunsorm-server`: ACME offers `dns-01` next to `http-01` and issues wildcard
  names through `dns-01`. `GET /acme/crl` serves a signed revocation list and
  issued certificates carry its address. CAA records (RFC 8659, with the
  `accounturi` and `validationmethods` parameters) are checked before every
  certificate; `AUNSORM_ACME_CAA_IDENTITY` names this CA and defaults to the
  issuer host.
- `aunsorm-server`: `AUNSORM_ACME_CA_DIR` keeps the ACME CA key, its certificate
  and the record of issued certificates, so a restart keeps the same CA and an
  account can still revoke what it was issued before. The bundled compose files
  set it for `acme-service`. Without it the CA is temporary, and with
  `AUNSORM_STRICT=1` the server then refuses new certificate orders.

### Changed
- Docker builds use the stable `rust:1.100.1-bookworm` image instead of the
  moving nightly tag, and every base image is pinned by digest. Dependabot
  proposes updates. The Zasian stack's gateway moves from nginx 1.27 to 1.30.
- Compose files publish their ports on `AUNSORM_PUBLISH_ADDR` (default
  `0.0.0.0`, as before).
- `config/kubernetes`: the services run in strict mode, without root, with a
  read-only file system and a persistent ledger for `auth-service`, which no
  longer scales beyond one replica because its ledger is a local file. The
  manifest lists the secrets the services really read.
- `aunsorm-jwt`: `JwtSigner::key_pair` returns `Option<&Ed25519KeyPair>`; `Jwk`
  gains `pub_key` (serialized as `pub`, omitted when empty); `crv` and `x` are
  omitted when empty.

### Security
- **Behaviour change** — `aunsorm-server`: every `SERVICE_MODE` now has its own
  router. `crypto-service` serves the calibration, random-number and stateless
  `/security` helpers, `pqc-service` serves `/pqc/capabilities`, `cli-gateway`
  serves `/cli/jwt/verify`, and `x509-service`, `kms-service` and
  `metrics-service` serve only `/health`, `/metrics` and the public keys. A
  client that called another endpoint on one of these ports has to call the
  service that owns it.
- `aunsorm-kms`: a local store entry whose `public_key` (active or retained
  version) is not the key derived from its seed is now a configuration error.
  It was accepted before and the stated key was published in place of the one
  the seed signs with.
- `aunsorm-jwt`: tokens with a `crit` header are rejected (RFC 7515 §4.1.11);
  Ed25519 signatures are checked with strict verification and small-order
  keys are refused on JWK import; `InMemoryJtiStore` no longer scans every
  live identifier on each insert.
- **Behaviour change** — `aunsorm-x509`: an intermediate CA is issued with
  `pathLenConstraint = 0` and cannot sign another CA; issuing one from such a CA
  is an error. `verify_certificate_chain` refuses chains that carry name
  constraints or another critical extension it does not evaluate, and an issuer
  with a restricted extended key usage must cover the usages of the leaf.
- `aunsorm-kms`: an Azure key whose `public_key` does not belong to its
  `local_private_key` is now a configuration error.
- `aunsorm-kms`: `Debug` output of the configuration types no longer contains
  access tokens, the Azure `local_private_key` or the local store key.
- `aunsorm-cli`: `--metadata-out` and `--coord-raw-out` files, which carry the
  raw coordinate, are created owner-only (`0600`).
- `aunsorm-server`: a 500 response carries a fixed description; the cause is
  written to the server log only.
- `aunsorm-server`: strict mode no longer registers the proof-of-concept
  Fabric DID, whose key is derived from a constant in the source.
- `aunsorm-server` ACME: at most 1 024 challenge publications of each type are
  kept in memory.
- `scripts/strict_preflight.py` reads `AUNSORM_STRICT` the way the server does
  and reports a value that would stop it from starting.
- `apps/web`: `AunsormOAuthClient.handleCallback` throws when there is neither
  a stored state nor an override to compare the callback with.
- `aunsorm-packet`: derived packet keys are erased on drop; `Debug` output of
  `DecryptOk` and `SessionMetadata` no longer contains the plaintext or the
  secret coordinate.
- `ed25519-dalek` is built with `zeroize` in every crate that declares it, so
  signing keys are erased on drop in standalone builds of `aunsorm-jwt`,
  `aunsorm-acme`, `aunsorm-x509` and `aunsorm-cli` as well.
- `examples/webtransport_adapter.rs` used one ratchet for both directions,
  which repeats a key and nonce when both peers send. It now uses
  `DuplexRatchet`.
- **Breaking for public clients** — `aunsorm-server`: `client_credentials` is
  only served to clients that hold a secret (RFC 6749 §4.4). A client without
  one could ask for a signed token for any subject and any of its roles;
  `takemdm-auth` is such a client while `AUNSORM_TAKEMDM_CLIENT_SECRET` is
  unset, and its `admin` role needs no second factor. Set that variable (and
  the matching secret in TakeMDM) before upgrading, otherwise TakeMDM's
  service login is refused.
- **Breaking** — `aunsorm-server`: `POST /oauth/begin-auth` requires a service
  caller (`X-Aunsorm-Internal-Secret`, or the bearer token of a confidential
  client). The server that signed the user in vouches for `subject`. The
  internal secret and `service-client` may start a sign-in for every client,
  any other confidential client only for itself.
- **Breaking for clients with a secret** — `aunsorm-server`: `POST /oauth/token`
  asks a client that holds a secret for `client_secret` in the
  `authorization_code` and `refresh_token` grants too (RFC 6749 §3.2.1). It is
  checked before the code or the refresh token is used up.
- **Breaking** — `aunsorm-server`: `GET /oauth/transparency` requires a service
  caller. Its entries tell when a token was issued to which subject.
- `aunsorm-server`: access tokens issued by the server must carry `exp` to be
  accepted by its own verifiers.
- `aunsorm-server`: `POST /oauth/revoke` failed for every refresh token on the
  SQLite ledger because of a malformed query, so revoked refresh tokens stayed
  usable. Expired refresh tokens are now removed as new ones are stored;
  before, they were kept until used.
- `aunsorm-server`: `POST /validate/endpoint` (gateway mode) fetched any URL
  for unauthenticated callers and returned the response. It now requires a
  service caller, connects only to public addresses that are pinned for the
  request, follows no redirects and caps the returned body at 1 MiB.
- `aunsorm-server`: a second factor is single use and limited to five failed
  attempts per subject, followed by a lockout that doubles from one minute to
  one hour (`429`). Pending authorization requests are capped, and `state`,
  `subject`, `token_type_hint` and the verification contract values are
  length- and character-checked.
- `aunsorm-server`: a service token revoked on an instance is refused by that
  instance's service authentication. It was accepted until it expired.
- `aunsorm-server` ACME: a certificate carries the names of its order and a
  fixed server-authentication profile. The subject, key usage, extended key
  usage and any extra name were copied from the request before, and the
  validity was whatever the order asked for; it is now at most 90 days with
  one hour of backdating. The request must list exactly the order's names.
  Request bodies are capped at 64 KiB and outstanding nonces at 16 384.
  Identifier ownership is still not validated: do not trust this CA outside a
  closed deployment.
- **Breaking for ACME clients** — `aunsorm-server`: orders now follow RFC 8555
  through authorizations. `POST /acme/authz/:id` and `POST /acme/challenge/:id`
  serve one `http-01` challenge per identifier, an order becomes `ready` when
  all of them are valid, and `finalize` answers `orderNotReady` until then. The
  challenge page is read from port 80 of public addresses only, with redirects
  checked again at each step; set `AUNSORM_ACME_ALLOW_PRIVATE_TARGETS=true` to
  issue for names on a private network. A failed challenge ends its order.
  Wildcard names need `dns-01`, which is not offered, and are refused; an order
  holds at most 100 identifiers.
- `aunsorm-server`: concurrent appends to the SQLite transparency log could
  compute the same index, which failed one of them. The read and the insert
  now share one transaction.
- `AUNSORM_STRICT` is read the same way everywhere: `1`, `true`, `yes`, `on`
  enable it; unset, empty, `0`, `false`, `no`, `off` disable it. Any other
  value stops `aunsorm-server` and `aunsorm-kms` with a configuration error
  and counts as strict in `aunsorm-pqc`, the CLI and `aunsorm-wasm`. Before,
  `aunsorm-server` treated every unknown value as off, and the crates
  disagreed on `yes` and on surrounding whitespace.
- `aunsorm-server`: in strict mode an unrecognised `SERVICE_MODE` is a
  configuration error. It selected the router that serves every endpoint.
- `docker/compose.zasian-stack.yaml`: the unused PostgreSQL service no longer
  starts by default, has no default password and publishes its port on
  `127.0.0.1` only. A database created earlier keeps the old password
  `aunsorm_secret`; change it or remove the volume.
- `aunsorm-server`: `GET /transparency/tree` returned a fixed tree head
  (`abc123def456`) and one made-up record, whatever keys the server had
  published. It now serves the server's key-transparency log.
- `aunsorm-server`: outside strict mode the server still accepts the
  development service-client secret and the development TOTP secret of the
  default admin subject, both of which are part of the public source. It now
  logs a warning for each at startup; `.env.example` states that production
  must set `AUNSORM_STRICT=1`.
- **Behaviour change** — `aunsorm-x509`: every certificate issued with one
  calibration text carried the same serial number, also under one issuer
  (RFC 5280 §4.1.2.2 requires them to be unique per issuer). The serial is now
  derived from the calibration and the certificate's public key.
  `deterministic_serial_hex` and `deterministic_serial_bytes` are kept but no
  longer give the serial of a certificate; `certificate_serial_hex` reads it
  from the certificate, and the CLI's `x509 ca` summaries report that value.
- `aunsorm-x509`: `verify_certificate_chain` accepted any certificate as an
  issuer when the signature and names matched, so the holder of an ordinary
  server certificate could sign a chain for any name. Issuers must now be CAs
  (`basicConstraints` with `CA:TRUE`, `keyCertSign` when a key usage is
  present, path length respected). Server certificates state `CA:FALSE`
  explicitly. Revocation, name constraints and extended key usage are still
  not evaluated.
- `aunsorm-cli`, `aunsorm-acme`: private keys, JWT seeds and ACME account
  keys were written with the default file mode (usually world readable) and
  through an existing symlink. On Unix they are now written to a new
  owner-only (`0600`) file that replaces the destination. `-`, `/dev/stdout`
  and `/dev/fd/N` are written in place.
- `aunsorm-cli`: two `session encrypt` runs on one state file could seal
  different messages under the same key and nonce, and a packet was published
  before the advanced state was saved, so a failed save had the same effect on
  the next run. Session commands now hold an exclusive lock on
  `<state>.lock`, and the packet is published only after the state is on
  disk. Restoring or copying a state file still repeats message numbers.
- **Behaviour change** — `aunsorm-kms` (GCP, Azure): `base_url` must be
  `https`; `http` is accepted only for a loopback host outside strict mode.
  Redirects are not followed. A public key or `kid` that is configured, or
  was learned on first use, is no longer replaced by what a response claims:
  a response that disagrees is an error, and a returned signature is verified
  against the known key before it is handed on. Strict mode requires
  `public_key` for every GCP key, as it already did for Azure and PKCS#11.
  An endpoint whose `kid` is not the hex SHA-256 of the key needs that `kid`
  in the configuration.
- **Behaviour change** — `aunsorm-kms`: a backup or restore of the local
  store was approved by the highest threshold out of the union of all keys'
  signers, so the signers of one key could approve an export that also
  contained keys whose policies do not list them. Every key's own policy must
  now be met by the same bundle, for the legacy and the bound operations.
- `aunsorm-kms` (PKCS#11): the rotation approval was checked against a
  message built from the bundle's own operation label, so an approval signed
  for any other operation authorised a rotation. It is now checked against
  `kms.rotate-ed25519`, as for the local backend. A key whose rotation policy
  has `auto_rotate: false` is no longer replaced on the first signature after
  its expiry.
- `aunsorm-kms`, `aunsorm-mdm`: a rotation period or a timestamp that cannot
  be represented is a configuration or parse error; it was a panic.
