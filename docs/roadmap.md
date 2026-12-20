# Aunsorm Core roadmap

**Current stage: development preview.** Snapshot checked on **19 December 2026 (UTC)** against [Core source commit `19aa939`](https://github.com/Neudzulab/Aunsorm-Core/commit/19aa9390d830960efefc38476df341d79b08a09e). There is no Aunsorm Core 1.0 release or production security certification.

```text
NOW    Development preview
NEXT   Maintained default provider + old-data compatibility
THEN   Signed release candidate + operational pilot
GATE   Independent review + scoped 1.0 release decision
```

These are release stages, not a percentage or a delivery forecast. An
experimental implementation or a limited pilot can exist before its release
gate is complete.

## What exists today

| Area | Status | Scope |
| --- | --- | --- |
| Core toolkit | **Available in source** | CLI and Rust components for packet encryption, key management, and authentication. [Start with the Core README](../README.md) and see [CI evidence](https://github.com/Neudzulab/Aunsorm-Core/actions). This is not a supported 1.0 release. |
| Post-quantum packets | **Experimental, opt-in** | Explicit ML-KEM-768/1024 one-shot packet API. The RustCrypto candidate does not replace the default ML-KEM provider. See the [PQC build profiles](../crates/pqc/README.md) and [features manifest](../crates/pqc/Cargo.toml). |
| Authenticated post-quantum sessions | **Not available in the current Core session commands** | The commands reject a requirement for authenticated PQ bootstrap rather than treating a classic session as post-quantum. Packet support is not session or user-to-user end-to-end protection. |
| Case managed profile | **Limited pilot** | Case is a separate service for deployment-scoped authorization and key lifecycle. A restricted integration pilot exercised encrypted message storage and readback; it does not establish approval for general deployment, full application coverage, automatic renewal, or cross-version recovery. |
| General production release | **Not released** | No general 1.0 availability or independent production assurance is claimed. Follow [GitHub Releases](https://github.com/Neudzulab/Aunsorm-Core/releases) and the [engineering release gates](v1-pq-release-gates.md). |

## What moves the roadmap forward

1. **Provider transition:** validate the intended maintained default in the exact
   release build. Read historical keys and packets across the migration, verify
   cold restore, and verify rollback or explicitly prevent incompatible writes.
2. **Release candidate:** publish a versioned artifact set with image digests,
   a signed manifest, dependency inventory, build provenance, and install and
   rollback instructions.
3. **Operational proof:** using those artifacts, exercise time-source and DNS
   loss, Case unavailability, verified expiry, renewal, rotation, and restore.
   Show that old records remain readable with retained keys and that failures
   do not silently change the protection profile.
4. **Independent review and release decision:** record the assessed build,
   review scope, findings and unresolved limitations. Review is not
   certification. Only announce the capabilities supported by the release
   evidence; authenticated PQ sessions are a separate capability, not
   implied by packet or storage tests.

## Standards and profile roadmap

The tracks below are **proposed targets**, not release commitments or claims
of current support. The 1.0 plan stays focused while later releases expand
the choice of interoperable profiles.

| Track | Target | What must be shown before support is announced |
| --- | --- | --- |
| **1.0 candidate: baseline** | ML-KEM-768 (FIPS 203) and ML-DSA-65 (FIPS 204) with maintained providers and a documented application scope | Official test vectors and interoperability for the exact shipped build; old records remain readable; reproducible install, restore, and rollback. |
| **After baseline: higher-assurance options** | Evaluate a separately selectable ML-KEM-1024 profile and additional standardized ML-DSA parameter sets where deployments need them | Evidence for each profile, including latency, memory and packet costs, format compatibility, and explicit operator selection. Existing installs do not switch silently. |
| **Parallel track: authenticated PQ sessions** | Evaluate a standards-based, interoperable authenticated PQ session profile separately from one-shot packets and storage | A separately documented trust model and scope, interop tests, version transitions, and rejection of unsupported negotiation. Until verified, the current session status stays unchanged. |
| **Algorithm diversity track** | Evaluate standardized SLH-DSA (FIPS 205) for a hash-based signature option. Track NIST's FN-DSA (Falcon family) and HQC work for future evaluation | Confirm the exact standard revision, maintained implementations, vectors and interoperability before claiming support. Existing optional Falcon/SPHINCS+ features are not proof of FN-DSA/SLH-DSA conformance. |

Follow the [NIST standardization program](https://csrc.nist.gov/projects/post-quantum-cryptography/post-quantum-cryptography-standardization)
and reassess profiles when a relevant standard is finalized, a provider
changes maintenance status, or a concrete interoperability requirement
appears. Prefer the newest **verified and suitable** profile for a given
use case, not the newest version by number. Document compatibility,
performance, and rollback before changing any default. A standards-based
profile is not the same as cryptographic module validation.

## Keeping this page current

Update this page and the [release-gate checklist](v1-pq-release-gates.md) in
the same PR whenever a public status changes. Each completed gate needs a
dated record with the exact commit or release and feature profile, artifact
digest where applicable, reproducible test or report link, and review scope.
Distinguish **merged**, **tested**, **deployed to pilot**, and **released**.
If evidence is missing or no longer applies, leave the gate open or mark it
unverified. Publish only shareable evidence: do not include customer data,
secrets, or private deployment details.

**Türkçe özet:** Core şu anda geliştirme önizlemesinde. Deneysel PQ paket
desteği var; mevcut Core oturum komutları kimliği doğrulanmış PQ oturumu
kurmuyor. Case’in sınırlı depolama pilotu genel üretim, uçtan uca şifreleme
veya sürümler arası geri yükleme kanıtı değil. Bir sonraki adım bakımı süren
varsayılan sağlayıcıya geçişi eski veriyi koruyarak doğrulamak. 1.0 durumu
yalnızca sürümü ve kapsamı belli kanıtla güncellenir. Önerilen 1.0 odağı
ML-KEM-768 ve ML-DSA-65. Sonraki hedefler ayrı ML-KEM-1024 profili,
kimliği doğrulanmış PQ oturumları ve standart imza seçenekleri. Yeni bir
standart veya sağlayıcı otomatik olarak varsayılan yapılmaz.
