# Candidate license for a future Aunsorm Core release

**Review draft; this does not change the license of this branch or any distributed version.** The root [LICENSE](../LICENSE) continues to apply to the current version. The [unmodified PolyForm Shield 1.0.0 text](PolyForm-Shield-1.0.0.candidate.txt) is included only as a release candidate. Source availability must not be described as OSI-approved open source for a Shield version.

Official source: <https://polyformproject.org/licenses/shield/1.0.0.txt>  
Exact SHA-256: `67530f8e9adfcc5d2e9d72b804500cebb7472ff84c34a6729a80a2a9be901ee6`

## Release checklist (do not cut over before approval)

- [ ] Record the authorized licensor, a file-level rights/provenance map, authorized contributor terms and any third-party exceptions. Names on commits are not proof of authority. Confirm that the scope covers only the intended future distribution.
- [ ] Retain upstream terms, attributions and any applicable Apache notices. Identify the affected release and retain the Apache terms wherever Apache-covered material remains. Do not rewrite published versions or describe prior Apache grants as revoked.
- [ ] Move the official candidate text to the release's licensing boundary only after approval. Change first-party notices/headers only where ownership and scope are verified. Keep third-party notices and identifiers intact. Document the resulting file-level exceptions.
- [ ] For eligible Rust packages, use Cargo's [license-file](https://doc.rust-lang.org/cargo/reference/manifest.html#the-license-and-license-file-fields), not an unverified SPDX value. Set `license-file = "LICENSE"` in `[workspace.package]` and `license-file.workspace = true` where applicable; remove both explicit and inherited Apache `license` metadata only for packages in the approved scope. Do not change `publish = false`. Verify how metadata and both license layers are actually included in the packaged artifacts.
- [ ] Inventory Cargo/npm/native/image and generated assets by the distributed artifact, separating first-party policy from third-party dependency terms. Preserve applicable notices and document the per-artifact license files. Keep the dependency allowlist separate and validate the package registry and SBOM tools before release.
- [ ] Verify package file lists and archives, release notes, the download page and contribution policy against the exact tagged commit. Review the licensor/affiliate competition scope and any separately approved permissions before the coordinated website and release switch.

The draft does not offer an additional license, change any source header or introduce a contribution agreement.

Local packaging proof: a disposable unpublished Rust workspace produced a `.crate` containing the exact candidate license and normalized `license-file = "LICENSE"` metadata. Real Core packages and registry behavior remain release gates.
