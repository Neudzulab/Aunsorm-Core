# Verify pinned Core registry candidates

This is a Core-only verification tool, not an installer or a published release. It verifies signed digest references for the currently buildable Core auth, e2ee, id, rng and clock images. It does not provision services, certificates or license access, and does not claim that signed images are published today.

Use a trusted local Cosign executable and an independently obtained local release public key. Obtain the exact release version, full Git source revision and GHCR repository prefix from a trusted release channel, not from the candidate manifest. The expected image paths are the GHCR prefix plus a hyphen and the service name.

The local JSON manifest has fields `schema` (integer 1), `version`, `revision` (40 lowercase hex digits), `platform` (`linux/amd64`) and `images`: an object with exactly `auth`, `e2ee`, `id`, `rng`, and `clock`. Image values are lowercase 64-character digest hex without the algorithm prefix. Each image must have a [Cosign signature](https://docs.sigstore.dev/cosign/verifying/verify/) from the pinned public key with the exact annotations `version`, `revision`, `platform` and `service`. No tags or partial output.

Run:

```sh
python3 docker/verify-core-registry.py --manifest core-release.json \
  --registry-prefix ghcr.io/OWNER/aunsorm-core --expected-version VERSION \
  --expected-revision FULL_COMMIT --public-key-file /trusted/release.pub
```

Use lowercase actual GHCR names; placeholders are not pins. On success, the command emits a JSON service-to-digest reference map for later Compose use. It does not pull images, create a Compose deployment, inspect the signed image's architecture, or issue credentials. The signed platform annotation is the publisher assertion. The pinned publication pipeline must verify actual platform/artifacts before signing. Trusted policy must supply the current version/revision; the tool does not maintain a rollback ledger.

## Release CI manifest rendering

`docker/render-core-registry-manifest.py` renders schema 1 deterministically from an explicit registry prefix, version, revision, platform and five `--image SERVICE=REGISTRY_IMAGE@sha256:DIGEST` arguments. Supply exact OCI manifest/image-index digest references obtained from a validated registry publication step. Docker's local image ID and tarball SHA-256 are different identities and must not be used. The renderer does not contact the registry, sign or verify images; its output is an untrusted candidate until checked by the verifier above. It never deploys or publishes.
