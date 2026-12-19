# Aunsorm 1.0 post-quantum release gates

This is an engineering checklist, not a release announcement or a production
security assurance. Record the exact commit, feature set, artifact digest, test
result and reviewer for each completed gate. A merged change is not a deployed
or verified capability.

## 1. Move the default ML-KEM provider without losing old data

A standalone RustCrypto profile exists; the default `aunsorm-pqc` KEM routing
and legacy expanded-key storage are separate. Do not simply swap Cargo features
and assume stored keys remain compatible.

- [ ] Freeze reproducible fixtures from the last shipping build, separately for
  ML-KEM-768 and ML-KEM-1024. Preserve legacy persisted keys and packets, and
  include historical key IDs and both provider directions where supported.
- [ ] Run existing locked PQC provider, packet, KMS and MSRV checks on both the
  baseline and candidate using [PQC validation](../.github/workflows/pqc-validation.yml).
  Add a release consumer test that opens old packets using retained keys and
  verifies cold restore. Test that unsupported formats fail explicitly.
- [ ] Decide the migration policy before changing defaults: if an old format
  cannot be read by the candidate, retain an explicit, isolated read path or
  a verified migration plan. Do not silently reissue or replace old keys.
- [ ] Verify rollback can still read relevant records, or fence new writes
  before using a format a rollback cannot read. Keep immutable backups and
  verify restore before cutover. Do not delete historical keys at cutover.
- [ ] Audit the actual release dependency graph. Update optional PKCS#11/cryptoki
  or explicitly exclude that feature from the candidate release and state the
  scope. Verify the profile build rather than assuming feature isolation.

## 2. Show what gets deployed and what survives an outage

- [ ] Publish a versioned artifact set with digest-pinned images, signed release
  manifests, SBOM, build provenance and installation/rollback instructions.
- [ ] In a production-shaped pilot: measure single time-source loss, warm and
  cold DNS loss, source exhaustion, Case disconnect and verified expiry
  separately. Verify no implicit protection downgrade and no access loss for
  historical records with retained keys. A different IP for the same clock
  service is not an independent clock authority.
- [ ] Demonstrate early Case renewal and safe staged rotation with on-call
  alerts. Verify older generations can still be read. Check independent
  recovery evidence and a restored backup before enabling general managed
  writes. A sandbox signed by test-only roles is not production recovery proof.
- [ ] Record independent review of identity, signing, key custody and recovery
  changes. Publish scope and unresolved items; do not imply certification.

## 3. Site wording follows evidence

Until each rollout gate passes, distinguish an available algorithm, an
isolated integration test, a restricted live pilot, and production-wide
availability. Never turn a managed storage test into an application-wide
end-to-end post-quantum claim.

Suggested wording after matching the deployment evidence:

> Aunsorm Core includes standard post-quantum primitives. Aunsorm Case enables
> a managed post-quantum profile for compatible integrations. Availability
> and coverage depend on the integration and deployed version.

Keep the security and verification page tied to release versions and specific
test scope, in both supported languages.
