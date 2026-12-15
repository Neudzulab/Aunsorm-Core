# aunsorm-packet

`aunsorm-packet`, Aunsorm çekirdek kütüphanesinin ürettiği kalibrasyon ve oturum sırlarına dayalı
paket formatını uygular. Başlık alanları HMAC-SHA256 ile, gövde ise AES tabanlı P-MAC ile korunur.
Hem tek-atım (bootstrap) akışını hem de `SessionRatchet` tabanlı ileri gizlilik oturumlarını
sağlar.

## Özellikler
- AES-GCM ve ChaCha20-Poly1305 AEAD desteği
- EXTERNAL kalibrasyon metni olmadan deşifre başarısızlığı
- Oturum bazlı ratchet şifreleme/çözme API'ları
- Replay engelleme için `SessionStore`
- JSON başlık + Base64 kabı ile taşınabilir paket formatı
- Paket başlık/AAD/gövde P-MAC birleşiminden `TranscriptHash` üretimi
  ile denetlenebilir kayıt zinciri

## Kullanım
```
use aunsorm_core::{calib_from_text, salts::Salts, KdfPreset, KdfProfile};
use aunsorm_packet::{encrypt_one_shot, decrypt_one_shot, EncryptParams, DecryptParams, AeadAlgorithm};

let profile = KdfProfile::preset(KdfPreset::Low);
let password_salt = b"password-salt";
let salts = Salts::new(b"calib-salt".to_vec(), b"chain-salt".to_vec(), b"coord-salt".to_vec())?;
let (calibration, _) = calib_from_text(b"org-salt", "note")?;
let packet = encrypt_one_shot(EncryptParams {
    password: "correct horse battery staple",
    password_salt,
    calibration: &calibration,
    salts: &salts,
    plaintext: b"secret",
    aad: b"header",
    profile,
    algorithm: AeadAlgorithm::AesGcm,
    strict: false,
    kem: None,
})?;
let decrypted = decrypt_one_shot(DecryptParams {
    password: "correct horse battery staple",
    password_salt,
    calibration: &calibration,
    salts: &salts,
    profile,
    aad: b"header",
    strict: false,
    packet: packet.to_base64(),
})?;
assert_eq!(decrypted.plaintext, b"secret");
# Ok::<_, Box<dyn std::error::Error>>(())
```

## KEM metadata boundary

Packet headers carry public KEM metadata only. The reserved legacy `ss` field
must not be populated; non-null legacy wire values and explicit encryption
inputs are rejected. Old packets containing the field require a separately
reviewed migration, not automatic rewriting of authenticated headers. Packets
without the field retain their existing wire representation. The current packet
KDF and strict-mode metadata checks do not establish hybrid PQC confidentiality;
cryptographic KEM binding and strict-mode enforcement remain separate work.

### Legacy one-shot strict policy

`encrypt_one_shot` and `decrypt_one_shot` now reject strict requests even if
real public KEM metadata is present: the legacy password-based KDF does not
consume a KEM shared secret. Relaxed-mode packet encoding and decryption are
unchanged, and historical public KEM metadata is not evidence of PQC secrecy.
CLI and WASM callers using strict one-shot operations will receive a policy
error; do not automatically retry in relaxed mode. A separately reviewed,
versioned, KEM-bound API is required before strict one-shot can be enabled.
### Legacy session policy

The legacy session API uses a separately supplied ratchet root. Session
`--strict` checks public metadata; it does not verify that a post-quantum KEM
established the root. Set `--require-pq-bootstrap` when verified KEM-based
session establishment is a hard requirement. Both legacy session commands
and the experimental Linux checkpoint receivers reject this requirement
before reading or writing session files. Pass it before the durable
receiver action (for example, before `status`). Do not remove the flag to
retry. This does not enable KEM-based sessions. Supported one-shot APIs and existing legacy invocation behavior
are unchanged.

### Experimental KEM-bound one-shot (opt-in)

Enable the `pqc-bound` feature for `encrypt_pqc_one_shot` and
`decrypt_pqc_one_shot`. They encapsulate/decapsulate ML-KEM-768 or ML-KEM-1024
using typed recipient keys, not caller-supplied legacy KEM metadata. The
recipient public key must be authenticated independently. The new wire version
`1.02-pqc-experimental` is separate from legacy 1.01; neither API falls back.
The experimental KDF uses HKDF-SHA256 over fixed 32-byte PDK || 32-byte KEM
secret, with salt SHA256 of compact serde JSON tuple (version, calibration ID,
HeaderKem, AEAD algorithm), and separate Aunsorm/1.02-pqc/{aead-key,header-mac,body-mac} labels.
Header and payload integrity verification is unchanged. Session bootstrap from
this version is rejected until ratchet integration is designed. The legacy
strict flag does not permit bypass in the new API. This is not a standardized
hybrid protocol or FIPS certification; the old PQC provider, independent
protocol/combiner review, test vectors, fuzzing, recipient trust, Native RNG
and CLI/WASM integration are still open. Do not deploy the experimental format
for production until these are resolved.

### Explicit RustCrypto sender and seed receiver (opt-in)

Enable `pqc-bound-rustcrypto` and use `encrypt_pqc_one_shot_rustcrypto`
with a public key authenticated out of band and imported via
`KemPublicKey::from_bytes_rustcrypto`. Use `decrypt_pqc_one_shot_seed`
with the authorized prepared `SeedKey`. Both reuse the existing
`1.02-pqc-experimental` wire format, KDF and integrity checks. The wire
recipient identity is the exact public key and suite, not a separate
tenant/recipient ID. A trusted external record must bind those identities.
There is no automatic provider or password-only fallback. One-shot AEAD
nonce generation now propagates native entropy errors rather than panicking.
The combined feature retains the legacy dependency and explicit legacy APIs
for interoperability. To build only the RustCrypto one-shot APIs, select
`--no-default-features --features pqc-bound-rustcrypto-only`. In that isolated
profile neither legacy bound API is exposed nor is `pqcrypto-mlkem` included.
Cargo features are additive: other crates or features in a consumer graph can
still enable the legacy provider. This does not change the default, packet
format, key types or production support. Neither
authenticated seed storage nor production authorization is implemented here.
Packet-level real entropy failure injection and independent protocol review
remain open.

See the [native profile footprint measurements](https://github.com/Neudzulab/Aunsorm-Security-Platform/blob/96b514cb72c7c698c3ac330101e68524165ca9de/docs/research/packet-profile-footprint.md)
for the same example built with neither, one, or both providers. These
measure a native executable, not a server or container image.
