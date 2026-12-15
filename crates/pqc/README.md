# aunsorm-pqc

## Servisin Görevi
PQC servisi, ML-KEM anahtar kapsülleme ve SLH-DSA / ML-DSA imzalama/verifikasyon işlemlerini sağlar. Algoritmalar `ml-kem-*`, `slh-dsa-*`, `ml-dsa-*` biçiminde isimlendirilir ve strict kipte desteklenmeyen seçenekler reddedilir.

## Portlar
- **50018** — PQC HTTP API

## Örnek İstek/Response
```bash
curl -X POST http://${HOST:-localhost}:50018/pqc/encapsulate \
  -H "Content-Type: application/json" \
  -d '{"algorithm":"ml-kem-768","publicKey":"BASE64_PUBLIC_KEY"}'
```

```json
{
  "algorithm": "ml-kem-768",
  "ciphertext": "BASE64_CIPHERTEXT",
  "sharedSecret": "BASE64_SECRET"
}
```

## Güvenlik Notları
- Paylaşılan sırlar `Zeroizing` yapılarıyla tutulur; düz metin bırakılmaz.
- Strict kip etkinse fallback kabul edilmez ve `StrictRequired` hatası döner.
- Tüm rastgelelik `AunsormNativeRng` ile üretilir; HTTP veya stdlib RNG'leri yasaktır.
- Pozitif ve negatif senaryolar için kapsamlı testler zorunludur.

`KemEncapsulation::packet_payload()` exposes only public metadata. The legacy
secret fields are retained for source compatibility but the helper never fills
or encodes them. Obtain the shared secret locally for a separately reviewed
key derivation protocol; do not place it in packet metadata.

Strict KEM negotiation skips the explicit `None` fallback candidate even when
it appears before an available PQC algorithm. If no available PQC candidate
remains, negotiation returns `StrictRequired`. Relaxed ordering is unchanged.
This is a negotiation policy only: authenticated negotiation, actual KEM use,
and packet/session key binding still require protocol-level enforcement.

ML-DSA-65 metadata uses the FIPS 204 expanded-key sizes (1952-byte public
key, 4032-byte secret key, 3309-byte signature) and NIST category 3. Falcon-512
is category 1. The misleading `dilithium5` / `dilithium-5` labels are rejected;
clients must use the actual algorithm name (`ml-dsa-65` or `mldsa65`) and must
not relabel existing Dilithium keys. These metadata corrections do not establish
provider conformance or FIPS certification.

### Interim ML-KEM provider hardening

The wrapper checks the FIPS 203 section 7.2 encapsulation-key length and
canonical 12-bit polynomial coefficient encoding at import and encapsulation.
The wrapper also checks the section 7.3 expanded decapsulation-key length
and SHA3-256 hash of its embedded public key at import and before use.
Ciphertext length is validated before calling the provider. Correctly sized
invalid ciphertexts retain implicit rejection; the wrapper does not turn
ciphertext validity into an explicit error oracle.

These checks mitigate the input-validation gap in RUSTSEC-2026-0585 at the
Aunsorm boundary only. The provider is unmaintained and still reported by
dependency audit; replacement, Native RNG integration and independent
conformance tests remain open. The hash is not authentication of the entire
private key or proof of keypair correspondence.

Migration candidates: RustCrypto `ml-kem` 0.3.x, `ml-dsa` and `slh-dsa`, subject
to reviewed key serialization, randomness and lockfile/CI validation. The
workspace now declares Rust 1.89 as the approved minimum; verify the exact
provider version and full dependency graph against this baseline. Do not
downgrade to an older provider merely to preserve the declared minimum without
reviewing its security.

### Provider migration validation

The dedicated `PQC validation` workflow checks locked tests and Clippy across
six feature profiles, formatting, the fuzz target build and the Rust 1.89.0
PQC baseline. The upstream RustCrypto `ml-kem` 0.3.8 changelog raises its MSRV
to 1.89. The approved workspace policy now matches that minimum, with an
additional locked workspace compile check. This does not replace a provider
or establish compatibility with new dependency versions. A maintained-provider
migration must validate key format, Native RNG and dependency resolution before
release.

### Secret-bearing diagnostics

PQC secret-key and encapsulation Debug implementations redact private key bytes
and shared secrets, including nested keypairs and legacy packet KEM helper fields.
Explicit byte accessors remain available to cryptographic callers and must not
be logged. Zeroization alone does not provide log redaction. Signature sign and
verify reject a key tagged with a different algorithm before invoking a provider.
This does not audit third-party provider diagnostics or all platform log paths.

### ML-DSA key binding checks

The ML-DSA-65 expanded keypair validator checks the public rho and the 64-byte
SHAKE256 public-key hash stored in tr, with constant-time equality checks.
Uniform-buffer error messages no longer include the repeated byte value.
These are structural binding checks, not proof that all secret polynomials
correspond to the public key or that an imported private key is authentic.
Full key consistency validation and provider migration remain separate tasks.

### RustCrypto ML-KEM provider probe

The isolated `tools/pqc-provider-probe` workspace evaluates `ml-kem = 0.3.8`
with the native RNG bridge, seed-format keys and bidirectional interop tests.
The production provider and both existing locked graphs are unchanged. Review
and commit the isolated dependency lock, address entropy-error behavior and
expanded-key migration, and validate independent vectors before integration.

### Opt-in workspace candidate

The experimental `kem-rustcrypto` feature exposes the tested Native RNG
bridge and fallible ML-KEM-768/1024 encapsulation in
`aunsorm_pqc::experimental_mlkem`. It is disabled by default, does not route
existing `kem` functions to the candidate, and must not be treated as a supported
production profile. The isolated probe now re-exports this implementation so
its interop, seed lifecycle, storage and benchmarks exercise the actual
workspace boundary rather than a duplicate. Existing legacy key generation,
expanded-key decapsulation, packet/API compatibility and provider selection
remain unchanged. Candidate seed generation and prepared decapsulation are
still evaluated in the probe. Both root and probe graphs require locked CI;
review transitive version/feature differences, fuzz graph and advisories
before migration. No security certification is implied.

### Experimental workspace seed API

The default-off `kem-rustcrypto` feature now exposes `SeedKey`,
`SeedAlgorithm`, `SeedKeyError` and `SEED_FORMAT` from
`aunsorm_pqc::experimental_mlkem`. Both suites generate through the fallible
Native RNG bridge, import exactly 64-byte seeds with an explicit format and
suite plus an independently trusted public key, and decapsulate using a
prepared key. Secret export is explicit and zeroizing; Debug redacts the
inner key. Public-key matching does not authenticate z. Authenticate all
private record bytes separately before import.

The probe re-exports the workspace seed API, so existing independent NIST
vectors, cross-provider lifecycle, protected records and ledger tests now
exercise the shared implementation. Candidate-only tests cover actual
roundtrips and the z-binding limitation without the legacy KEM dependency.
No dependency, lock, existing KEM routing, wire format, or deployed storage
changes. The candidate remains experimental, with production authorization,
rollback-resistant authority, migration and security review still required.

### Explicit shared KEM sender boundary

With `kem-rustcrypto` enabled, `KemPublicKey::from_bytes_rustcrypto`
validates the standardized public key without requiring a legacy suite feature.
`kem::encapsulate_rustcrypto` explicitly selects the candidate with a
NativeRngBridge, validates the suite and key again and returns the existing
KemEncapsulation type. Packet metadata remains public-only. The recipient
public key must be authenticated by the caller; no provider fallback occurs.
Legacy `encapsulate`, `decapsulate`, `KemAlgorithm::is_available` and
negotiation remain unchanged. The candidate's SeedKey is still a distinct
private-key type. These are integration building blocks, not a production
packet route or release approval.
