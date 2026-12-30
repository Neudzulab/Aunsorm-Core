# Modular Docker Compose Stacks

Aunsorm servislerini kullanım amacına göre ayrı ayrı başlatmak için aşağıdaki compose dosyalarını kullanın.

## Stack Seçenekleri

- `docker/compose.auth-stack.yaml`
  - Yalnızca kimlik doğrulama akışı: `auth-service`
  - Zorunlu temel servis: `rng-service`
- `docker/compose.identity-stack.yaml`
  - Kimlik ve sertifika yaşam döngüsü: `auth-service`, `x509-service`, `kms-service`, `mdm-service`, `id-service`, `acme-service`
  - Zorunlu temel servis: `rng-service`
- `docker/compose.crypto-stack.yaml`
  - Kripto + PQC işlemleri: `crypto-service`, `pqc-service`
  - Zorunlu temel servis: `rng-service`

## Çalıştırma

```bash
# Sadece auth + zorunlu RNG
HOST=<HOST> docker compose -f docker/compose.auth-stack.yaml up --build

# Identity odaklı kurulum
HOST=<HOST> docker compose -f docker/compose.identity-stack.yaml up --build

# Crypto/PQC odaklı kurulum
HOST=<HOST> docker compose -f docker/compose.crypto-stack.yaml up --build
```

## Portları hangi adres açar

Portlar varsayılan olarak sunucunun bütün adreslerinde açılır. Yalnız bu makineden ve
kapsayıcılardan erişilsin istiyorsanız Docker köprü adresini yazın:

```bash
docker network inspect bridge --format '{{(index .IPAM.Config 0).Gateway}}'   # çoğunlukla 172.17.0.1
echo 'AUNSORM_PUBLISH_ADDR=172.17.0.1' >> docker/.env
docker compose -f docker/compose.zasian-stack.yaml up -d --no-build
```

Başka compose projelerindeki kapsayıcılar `host.docker.internal` ile ulaşmayı sürdürür.
Kökteki `compose.yaml` aynı değişkeni kökteki `.env` dosyasından okur. Başka bir makineden
bağlanan bir istemci varsa o makinenin ulaştığı adresi yazın ve güvenlik duvarında yalnız ona
izin verin.

Tam platform kurulumu için kökteki `compose.yaml` dosyasını kullanmaya devam edin.

## Prebuilt preview images

The **Service image preview** GitHub Actions workflow builds the Auth, E2EE,
ID and RNG images for Linux amd64. Each image starts in a network-disabled
test container with synthetic configuration before it is exported. A preview
contains a Docker image archive, `source.txt` (source commit, Git tree, image
ID and platform), and `SHA256SUMS`. The image ID is local Docker metadata, not
a registry digest. PR artifacts are built from GitHub's test merge; use a
manual workflow run on the desired main-branch commit for a main-based preview.

Verify an extracted archive before loading it into an isolated test host:

```bash
sha256sum -c SHA256SUMS
docker image load -i auth-image.tar.gz # use the service's actual archive name
```

To check the image itself without loading it, use Python 3.11+:

```bash
python3 docker/verify-service-preview.py auth-image.tar.gz \
  --service auth --commit "$EXPECTED_COMMIT" --image-id "$EXPECTED_IMAGE_ID" \
  --archive-sha256 "$EXPECTED_ARCHIVE_SHA256"
```

Obtain expected values from the `Preview pins:` line in the matching trusted
CI job or a separately verified delivery manifest, not solely from the
downloaded archive. The printed archive SHA-256 is for the inner
`*-image.tar.gz`, not the GitHub artifact ZIP. The
checker verifies the archive checksum when supplied, image configuration
digest, tag, platform and revision. It does not authorize deployment or
verify a registry signature.

These short-lived workflow artifacts are not a release, a signed provenance
attestation or a registry package. The workflow does not push to a registry,
publish a release or modify a deployment. It tests startup, not production
attestation, persisted-state migration, or post-quantum session negotiation.

## Building on the production VPS

Building on the production VPS: one image at a time, `CARGO_BUILD_JOBS=2` (the Dockerfile default); prefer building elsewhere and pulling.
Parallel Rust release builds next to running containers exhausted RAM and hung the host (2026-12-16). Use
`COMPOSE_PARALLEL_LIMIT=1 docker compose build <service>` per service; raise `--build-arg CARGO_BUILD_JOBS=N` only on a dedicated build machine.

CI service previews use a temporary copy from the exact Git commit and pin
the Dockerfile frontend, builder and runtime to previously verified manifest
digests on the public Docker Hub cache. The normal Dockerfiles and local build
defaults are unchanged. An input change fails closed until the pins are
reviewed. Container startup, health and archive verification still run.
