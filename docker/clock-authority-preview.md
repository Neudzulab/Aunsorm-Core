# Clock authority preview

The clock authority v1 issuer is a separate service. It signs observations of
the locally disciplined system clock; the signer does not claim authenticated
upstream NTP, trusted hardware or independent wall-clock accuracy. It does
not change the signing algorithms of other services.

## Local timing source

The Linux host collector targets systemd-timesyncd. The supplied systemd
service and timer are operator-installable templates; install the Python
collector at the path specified in the service file. The service writes
only timing evidence into its managed runtime directory. The signer receives
that directory as a read-only mount, with no host system bus, privileged
container or writable host path.

A synchronized host flag, normal leap status, a bounded observation age,
and a recent successful time synchronization marker are required.
The preview uses a maximum sample age of 40 seconds, maximum evidence age
of 15 seconds and a conservative local holdover allowance of 500 ppm.
Review the source polling interval and the resulting timing quality before
enabling the issuer. A poll interval of at most 32 seconds is the suggested
starting point for this local policy, subject to the upstream service's
usage policy. When observations do not meet the timing policy, the
preview is not ready.

## Isolated service

Provision a dedicated 32-byte Ed25519 seed as a read-only secret file
readable only by the issuer process (container UID 10117). Do not use a JWT
seed or share private material with verifier services. No sample private key
is provided. The operator can derive the public key using the issuer binary's
`--public-key` mode without exporting the seed.

Use the independently verified clock image with
`docker/compose.clock-preview.yaml`. The template has an isolated network
and does not publish any port. The file mount must point to the designated
key file; the evidence directory must exist before starting the container.
The service provides `GET /health` and `GET /attestation` on port 50117.
The health endpoint is ready only while the issuer can produce a current
snapshot. No request-supplied timestamp or payload is accepted.

Test the signed profile with synthetic inputs first. The CI clock preview
image is pinned and verified separately with `docker/verify-service-preview.py`
using the clock service's archive and image pins. The existing four-image
consumer bundle format is unchanged.

## Integration gate

Production HTTPS routing, independently provisioned public-key trust,
initial signed snapshot provisioning, monitoring, key lifecycle, and
rollback are operator decisions. Keep the issuer accessible only to
intended consumers. The preview does not modify an existing Compose
project or reverse proxy and does not enable production refresh.
Review the clock authority and deployment environment independently
before promotion.
