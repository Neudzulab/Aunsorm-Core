# Aunsorm Core

**A Rust toolkit for encrypted packets, key management, and authentication, with opt-in post-quantum cryptography.** Start with the command-line tool to try packet encryption on your own machine, use the Rust crates in an application, or run the HTTP components if you need services rather than a library.

> **Development status:** The public main branch builds and is tested in CI. There is no Aunsorm 1.0 release or production security certification. Experimental features are off by default. See the [public roadmap and release evidence](docs/roadmap.md) for the current stage, limitations, and requirements for 1.0.

## What you can use

| If you need to… | Start here |
| --- | --- |
| Encrypt or decrypt a file locally, inspect available PQ algorithms, or work with JWTs | [Command-line tool](crates/cli/README.md) |
| Add authenticated packet encryption to a Rust application | [Packet library](crates/packet/README.md) and [cryptographic core](crates/core/README.md) |
| Sign and verify JWTs, publish verification keys, or issue certificates | [JWT](crates/jwt/README.md), [X.509](crates/x509/README.md), and [ACME](crates/acme/README.md) |
| Evaluate key storage and wrapping, or integrate over HTTP | [Key management](crates/kms/README.md), [server](crates/server/README.md), and [OpenAPI contracts](openapi/README.md) |

## Try it locally

You need Git, Rust 1.89 or newer, and a native build toolchain. These commands run from the repository root and don't start a server:

```sh
git clone https://github.com/Neudzulab/Aunsorm-Core.git
cd Aunsorm-Core
cargo run --locked -p aunsorm-cli -- --help
cargo run --locked -p aunsorm-cli -- pq status
cargo test --locked -p aunsorm-packet --lib
```

Follow the [CLI encryption and decryption example](crates/cli/README.md#kullan%C4%B1m) to try a file round-trip. Use disposable data first and keep passwords out of command arguments. `pq status` reports what this build provides; it does not show that a connection or application is post-quantum protected. To compile all workspace packages, run `cargo build --workspace --locked`.

## Security boundaries

- **Packet encryption:** The packet library supports AES-GCM and ChaCha20-Poly1305. Signed JWTs authenticate claims; they do not encrypt them. The old JWE path was retired.
- **Post-quantum:** An explicit, experimental Rust API uses ML-KEM-768 or ML-KEM-1024 in one-shot packet encryption. ML-KEM is a key-establishment mechanism. Existing session commands do not negotiate an authenticated PQ session; they reject `--require-pq-bootstrap` rather than falling back. See the [packet](crates/packet/README.md) and [PQC](crates/pqc/README.md) crates for build profiles.
- **Session storage:** The opt-in Linux encrypted receive outbox supports recoverable delivery and a separate acknowledgment. Run the receiver under the account that owns the private outbox directory and state file. Keep that directory and its parent path stable while a receiver is running. This does not encrypt legacy state files or establish that a restored backup is current. A deliver-to-file destination contains plaintext and requires its own protection. If interrupted after publication, run `session-receive-durable … verify-delivery --receipt ID --output PATH` with the original receiver options. Success is silent and verifies the existing file against the authenticated pending payload without rewriting it or acknowledging delivery. Use only an owner-controlled directory outside the checkpoint, with no concurrent changes to the output. Acknowledge separately after consumer processing.
- **Signed Calibration V2:** The opt-in CLI command `calib verify-v2-context` accepts `--org-salt-file` instead of `--org-salt`. Use a private file containing standard Base64 to keep the salt out of the command line. To pin the issuer independently of the JWK file, pass `--issuer-key-sha256` with the 64-digit hex SHA-256 digest of the raw 32 Ed25519 public-key bytes (decoded JWK `x`), obtained through trusted configuration. Verification does not activate V2 for existing sessions or packets.
- **Local KMS recovery:** `KmsClient::from_config_for_pinned_local_restore` can require a separately provisioned SHA-256 digest of the exact encrypted backup in addition to scoped multi-party approval. Keep the digest in trusted recovery configuration outside the backup and request. This does not discover the latest backup or prevent reusing an approved restore.
- **Integration:** This is a toolkit, not an end-to-end messaging service. An application must independently establish peer identity, key custody and the protocol it uses before making any end-to-end or PQ security claim.

See [GitHub Actions](https://github.com/Neudzulab/Aunsorm-Core/actions) for build and test evidence and [SECURITY.md](SECURITY.md) for private security reporting.

## Repository and license

Aunsorm Core is the new public source repository. [Aunsorm Security Platform](https://github.com/Neudzulab/Aunsorm-Security-Platform) keeps the earlier Git history and [previous releases](https://github.com/Neudzulab/Aunsorm-Security-Platform/releases). Existing installation and dependency URLs have not been redirected by this change. This version of Aunsorm Core is source-available under the [PolyForm Shield License 1.0.0](LICENSE), not OSI-approved open source. Noncompeting business use is permitted under the license terms. Copies previously distributed under Apache 2.0 retain those terms. See [NOTICE](NOTICE) for material with separate upstream terms.

**Türkçe özet:** Aunsorm Core, dosya ve veri paketlerini şifrelemek, anahtarları yönetmek ve JWT/sertifika işlemleri yapmak için kullanılan Rust araç takımıdır. Yukarıdaki komutlarla sunucu kurmadan başlayabilirsin. ML-KEM desteği deneysel ve isteğe bağlıdır; mevcut oturumları kendiliğinden post-kuantum korumalı yapmaz.

### Verify a signed service preview inventory

If a publisher provides a detached Ed25519 signature for the four service archives,
verify it before loading the images. Obtain the expected source commit, Git tree,
and DER public-key SHA-256 from a trusted channel independent of the download.
Keep the extracted archives in a dedicated directory writable only by you.
The key and signature go outside that directory.

```sh
python3 docker/verify-service-preview-bundle.py ./previews \
  --commit "$EXPECTED_COMMIT" --tree "$EXPECTED_TREE" \
  --signature inventory.sig --signer-der signer.der \
  --signer-sha256 "$TRUSTED_SIGNER_DER_SHA256"
```

The signature is over the exact UTF-8 inventory bytes emitted by the unsigned
command (compact sorted JSON with a final LF). Verification requires OpenSSL
with Ed25519 support. Without the three signature options the tool checks
bundle consistency only; it does not authenticate a publisher. Ordinary CI
previews are unsigned. A valid signature authenticates the inventory under
the pinned key; it does not by itself establish builder identity, freshness,
or release status.
