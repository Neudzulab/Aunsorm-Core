# Aunsorm Core release licensing

The first-party Core code distributed from this change forward uses the
unmodified [PolyForm Shield 1.0.0](../LICENSE) text. It is source-available,
not OSI-approved open source. Earlier distributions retain the permissions
under which they were made. [NOTICE](../NOTICE) and the individual upstream
notices identify terms that remain separate.

Official license: <https://polyformproject.org/licenses/shield/1.0.0.txt>
SHA-256: `67530f8e9adfcc5d2e9d72b804500cebb7472ff84c34a6729a80a2a9be901ee6`

Rust manifests use Cargo's `license-file` metadata. The checkout's NIST
fixtures remain under their upstream notice; the dependency allowlist,
dependency locks, publish exemptions, runtime, and existing tags are
unchanged.

The four Linux service preview images include the first-party terms and
notices under `/usr/share/doc/aunsorm/`. The preview workflow compares
those files byte-for-byte by SHA-256 against the source revision before
saving each image.

## Release gates

- Verify package manifests and matching legal files in actual Cargo/npm and
  container artifacts. A local package listing is not a registry approval.
- Inventory dependencies in shipped artifacts, including linked/native
  libraries and runtime OS packages; preserve required upstream notices.
- Update the public download page and release notes only when the exact
  version is distributed under the new terms. No release is implied by
  this repository change.
- Confirm any future contribution permission covers how material will be
  used. A contribution does not transfer copyright by itself.
