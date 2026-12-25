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

## Opt-in local holdover

By default the signer needs a synchronization within the last 40 seconds. With
`AUNSORM_CLOCK_HOLDOVER_HOURS` (1 to 24) it instead keeps signing the host's
own clock for that long after the last good synchronization, so the time
service can poll at its normal interval and a network outage does not stop
consumers. Run the timesyncd collector with `--holdover` for this mode: it
records the boot id and uptime of each sample, keeps the last sample when a
later one is missing or poor, and never re-anchors a recorded sample. Evidence
without those fields still gets the default policy.

The signed dispersion grows by 500 ppm of the time since the sample (1.8 s per
hour, 43.2 s in 24 hours) plus any small step of the wall clock. Consumers with
the standard 25 ms limit refuse it within a minute unless they opt in as well.
A reboot, or a wall clock more than one second away from the uptime clock, ends
the holdover until the next good synchronization. After an outage long enough
for the clock to drift by more than a second, the correcting step does the same,
usually for under a minute.

Known limits: a source that moves the clock and is then sampled again is
accepted as before. A paused or restored virtual machine stops both clocks, so
its time is behind until the next synchronization; do not enable holdover on a
host that is suspended or restored from memory snapshots. The Chrony collector
does not support this mode.

Enable it while the time service still polls every 16 seconds, in this order:
consumer binaries, then their opt-in, then the signer with the variable set,
then the collector flag, and only then the normal polling interval. Undo it in
the reverse order. Recreating the signer causes a short gap; restart consumers
that resolve its address only once, such as the MyEoffice bridge.

## Opt-in Chrony collector

For a Linux host already disciplined by Chrony, the optional
`scripts/clock-chrony-evidence.py` can publish the same evidence v1 document.
It is not selected by the supplied timesyncd service or timer. Do not run
both collectors against the same file or enable two clock discipline daemons.
The collector queries only a single local Unix command socket, without
reverse DNS or fallback to the command protocol over UDP. Configure upstream
NTP/NTS, network and DNS resilience in Chrony and the deployment environment,
not in the signer or in `chronyc`.

The adapter targets the CSV layouts of `chronyc -n -c tracking`, `sources`
and `ntpdata <selected-ip>` in Chrony 4.6. It rejects unexpected layouts.
It reads the processed reference timestamp and the selected source's last
good sample age, uses the older conservative time, and never substitutes
collector runtime for a successful reference sample. It requires normal leap
status, an external source, stable tracking across the capture, and at least
two distinct fresh selected/combined upstream addresses throughout. This is
a collection floor, **not** proof that the addresses represent independent
operators or that their time is accurate. Configure at least four diverse and
independently operated sources where feasible, following
[RFC 8633](https://www.rfc-editor.org/rfc/rfc8633.html#section-3.2). If
authentication is required, configure and verify it for all eligible upstreams
with the [Chrony operational controls](https://chrony-project.org/doc/4.6/chronyc.html).
A signed authority response does not, by itself, attest upstream NTS use.

The selected peer delay is kept separate from the full root delay. The latter
contributes half its value plus root dispersion to the root-distance budget;
system-time correction is reported separately. Numeric evidence is rounded
conservatively. The existing issuer's age, stratum, error and peer-delay limits
still apply. A failed read or unsafe sample removes the last evidence file;
no holdover mode, alternate signer, trust change, or licence extension is
introduced.

Try it against a **scratch** file before wiring any timer. The account
running the collector must be allowed to read Chrony's local command socket.
Avoid relaxing socket permissions or mounting it into the signer.

```sh
python3 -B -m unittest discover -s scripts -p 'test_clock_*_evidence.py'
python3 -B scripts/clock-chrony-evidence.py \
  --socket /run/chrony/chronyd.sock \
  --output /path/to/operator-owned-scratch/evidence.json
```

Before promotion, check actual reports on the deployed version: remove an
upstream in an isolated environment while independent healthy sources remain;
then test loss of sufficient sources, stale evidence, a daemon restart, DNS
loss during resolution, and signer readiness throughout. Document which
routes actually survived and how quickly the original time quality was
restored. Fixture tests do not establish those host/network properties.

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
