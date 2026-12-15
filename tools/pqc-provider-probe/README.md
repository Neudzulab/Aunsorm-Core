# RustCrypto ML-KEM provider evaluation

This isolated, non-publishable Cargo workspace evaluates the exact ml-kem 0.3.8
release with the sealed Aunsorm native RNG. It does not change the production
provider, package graph, or wire representation. No OS RNG is introduced by the
bridge. The existing pqcrypto provider is used only as a test dependency for
bidirectional interoperability (its existing internal randomness is unchanged).

The probe covers both supported parameter sets, 64-byte seed export/reimport,
public-key and ciphertext lengths, real encapsulation/decapsulation, implicit
rejection, and cross-provider interoperability. Do not infer FIPS certification
or full independent conformance from these tests. The candidate now tests a fallible encapsulation boundary, described below.
It is still isolated and requires review before production integration.

The isolated Cargo.lock is now committed from the successful #533 CI graph.
Its SHA-256 matches the independent performance run's recorded digest.
Both workflows require the lock and use --locked; graph changes must be
explicitly reviewed. This pins a reproducible evaluation baseline, not an
advisory-clean or production-approved dependency graph. The legacy provider
remains a test dependency. Do not use the candidate before independent security review.

Migration must explicitly distinguish new seed-form keys (64 bytes) from old
expanded keys (2400/3168 bytes). Existing expanded keys cannot generally be
converted to their original seed; review rotation and recovery separately.
The production packet/API/CLI formats and old recipient keys remain unchanged.

## Same-host ML-KEM performance comparison

Run the isolated Criterion 0.5.1 benchmark using Rust 1.100.1:

```sh
cd tools/pqc-provider-probe
cargo +1.100.1 test --locked
cargo +1.100.1 bench --locked --bench mlkem_comparison -- --noplot
```

The separate ML-KEM performance workflow runs on relevant provider/core/build
PRs and manual dispatch, not unrelated research/docs PRs. It captures the
commit, compiler, CPU, dependency feature graph, flags, exact candidate lock,
Criterion log and estimates. Use the committed candidate lock and record its digest for longitudinal
comparisons; review advisories and any future lock updates separately. Shared hosted runner timings are
exploratory; repeat on a controlled host for regression thresholds.

For 768 and 1024, compare the actual legacy Aunsorm wrapper against the
experimental RustCrypto candidate on the same machine: exported keygen,
encapsulation, decapsulation, public import and a local KEM roundtrip.
Separately measure candidate public import plus encapsulation, and seed restore
plus decapsulation, as well as native RNG initialization and 32/64-byte fills.
The legacy wrapper performs per-call validation and returns serialized keys;
the prepared candidate uses parsed keys and the native RNG bridge. The legacy
provider uses its own randomness. Thus differences include validation,
allocation, representation, zeroization and RNG behavior, not just primitive
speed. The candidate reuses its RNG after initialization; benchmarks now
exercise the fallible candidate boundary and abort on measurement failure. All keys are synthetic
benchmark-session keys; no key bytes are emitted in reports. The roundtrip
includes a shared-secret equality check on both paths and is NOT a network or
TLS/QUIC handshake. Benchmark correctness is not security certification.

Never weaken validation or select a provider solely on timing. Production
provider, root and fuzz lockfiles remain unchanged.

## Fallible encapsulation candidate

The pinned upstream 0.3.8 interface provides a deterministic encapsulation
primitive that takes a 32-byte random message. This is a hazardous
low-level API: reuse, biased bytes or public deterministic inputs would
break security. Enable the upstream hazmat feature explicitly for this
evaluation only. The two candidate functions accept only a NativeRngBridge,
request exactly 32 fresh bytes in zeroizing storage, return any entropy
error before invoking the primitive, and wrap the returned shared secret
in Zeroizing. The generic helper is private for error injection. No
caller-supplied randomness, fallback, catch_unwind or new RNG algorithm is
introduced. Key generation already uses the upstream fallible API.

Both parameter sets have real roundtrip and bidirectional legacy interop
tests; new negative tests inject a partial entropy write followed by an
error. They exercise propagation, not actual OS failure or a proof of all
upstream zeroization. The sealed RNG already has its own error tests.
The upstream deterministic primitive and exact released implementation
require independent review before production. The API was inspected in
the upstream repository; compilation against the locked release is a CI
gate. Previously recorded performance-baseline.md numbers are for the
earlier infallible benchmark path and must not be relabelled as these new
measurements. No production provider or key-format change is made.

## Seed-key migration candidate

See [SEED_MIGRATION.md](https://github.com/Neudzulab/Aunsorm-Security-Platform/blob/96b514cb72c7c698c3ac330101e68524165ca9de/tools/pqc-provider-probe/SEED_MIGRATION.md) for the explicit format/suite,
protected-record requirements, public-key binding, real interoperability
regressions and proposed rotation policy. The seed parser is isolated and
never attempts legacy conversion or fallback. No storage or wire format
migration is performed by the probe.

## Workspace boundary reuse

The Native RNG bridge and fallible encapsulation now live behind
`aunsorm-pqc/kem-rustcrypto` (default off). The probe re-exports that same
implementation; the historical performance baseline predates this move.
The seed lifecycle and protected-record code remain isolated. Fault injection
for partial entropy failure now runs in the workspace candidate module;
probe tests and benchmarks continue testing actual candidate operations.
The legacy provider remains enabled in probe dev-dependencies for interop.

## Workspace seed lifecycle reuse

SeedKey, SeedAlgorithm, SeedKeyError and SEED_FORMAT are re-exported from
`aunsorm-pqc/kem-rustcrypto`; there is no second implementation in the probe.
The cross-provider lifecycle regressions remain here, and the existing NIST
vectors, AES-GCM and SQLite tests exercise the shared seed implementation.
The workspace also tests both suites without legacy KEM features. The
protected storage and ledger stay isolated; no legacy or production routing
changes are made.
