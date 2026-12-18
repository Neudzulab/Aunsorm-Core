#!/usr/bin/env bash
# This script only creates a CI preview artifact; it never pushes an image.
set -euo pipefail
umask 077

if [ "$#" -ne 2 ]; then
  echo 'Usage: bash docker/preview-service-image.sh SERVICE NEW_OUTPUT_DIRECTORY' >&2
  exit 2
fi
service=$1
case "$service" in
  auth) port=50011 ;;
  e2ee) port=50021 ;;
  id) port=50016 ;;
  rng) port=50019 ;;
  clock) port=50117 ;;
  *) echo 'Unsupported preview service' >&2; exit 2 ;;
esac
output=$2
case "$output" in
  /*) ;;
  *) echo 'Use an absolute output directory outside the repository' >&2; exit 2 ;;
esac

cd "$(git rev-parse --show-toplevel)"
root=$PWD
canonical_output=$(realpath -m -- "$output")
case "$canonical_output" in
  "$root"|"$root"/*) echo 'Output must be outside the repository' >&2; exit 2 ;;
esac
mkdir -- "$canonical_output"
commit=$(git rev-parse HEAD)
tree=$(git rev-parse 'HEAD^{tree}')
if [ -n "${GITHUB_SHA:-}" ] && [ "$commit" != "$GITHUB_SHA" ]; then
  echo 'Checked-out commit does not match the workflow event' >&2
  exit 1
fi

config=$(mktemp)
context=
fixture=
cid=
cleanup() {
  if [ -n "$cid" ]; then
    docker stop --time 10 "$cid" >/dev/null 2>&1 || true
  fi
  rm -f -- "$config"
  if [ -n "$fixture" ]; then
    rm -rf -- "$fixture"
  fi
  if [ -n "$context" ]; then
    rm -rf -- "$context"
  fi
}
trap cleanup EXIT
if [ "$service" != clock ]; then
  clock=$(git show HEAD:.env.example | grep '^AUNSORM_CLOCK_ATTESTATION=')
  seed=$(openssl rand -base64 32)
  fingerprint=$(openssl rand -hex 32)
  internal=$(openssl rand -hex 32)
  printf '%s\n' 'AUNSORM_STRICT=0' 'AUNSORM_ISSUER=https://preview.invalid' \
    'AUNSORM_AUDIENCE=aunsorm-preview' 'AUNSORM_JWT_KID=preview-only' \
    "AUNSORM_JWT_SEED_B64=$seed" "AUNSORM_CALIBRATION_FINGERPRINT=$fingerprint" \
    "AUNSORM_INTERNAL_SECRET=$internal" "$clock" > "$config"
fi

image="aunsorm-$service-preview:$commit"
if [ "${AUNSORM_PREVIEW_PINNED_MIRROR:-0}" = "1" ]; then
  context=$(mktemp -d)
  git archive --format=tar "$commit" | tar -xf - -C "$context"
  python3 "$context/docker/pin-preview-build-inputs.py" "$context/docker/Dockerfile.$service"
  echo 'Preview build inputs pinned to verified mirror digests'
  docker build --platform linux/amd64 --file "$context/docker/Dockerfile.$service" \
    --label "org.opencontainers.image.revision=$commit" --tag "$image" "$context"
else
  git archive --format=tar "$commit" |
    docker build --platform linux/amd64 --file "docker/Dockerfile.$service" \
      --label "org.opencontainers.image.revision=$commit" --tag "$image" -
fi
test "$(docker image inspect --format '{{.Os}}/{{.Architecture}} {{index .Config.Labels "org.opencontainers.image.revision"}}' "$image")" = \
  "linux/amd64 $commit"
if [ "$service" = clock ]; then
  # Ephemeral synthetic fixture for isolated CI; not authority provisioning.
  fixture=$(mktemp -d)
  chmod 0755 "$fixture"
  openssl rand -out "$fixture/key" 32
  python3 - "$fixture" <<'PY'
import json
import sys
import time
from pathlib import Path

now = time.time_ns() // 1_000_000
Path(sys.argv[1], "evidence.json").write_text(json.dumps({
    "observed_unix_ms": now,
    "sample_unix_ms": now,
    "stratum": 2,
    "round_trip_ms": 8,
    "root_distance_ms": 4,
    "estimated_offset_ms": 1,
}), encoding="utf-8")
PY
  chmod 0444 "$fixture/key" "$fixture/evidence.json"
  cid=$(docker run --detach --rm --pull=never --network none \
    --mount "type=bind,src=$fixture,dst=/fixture,readonly" \
    -e AUNSORM_CLOCK_AUTHORITY_ID=preview-fixture \
    -e AUNSORM_CLOCK_SIGNING_KEY_FILE=/fixture/key \
    -e AUNSORM_CLOCK_EVIDENCE_FILE=/fixture/evidence.json "$image")
else
  cid=$(docker run --detach --rm --pull=never --network none --env-file "$config" "$image")
fi
ready=false
for _ in {1..40}; do
  if docker exec "$cid" curl --fail --silent --max-time 2 \
      "http://127.0.0.1:$port/health" >/dev/null 2>&1; then
    ready=true
    break
  fi
  sleep 2
done
if [ "$ready" != true ]; then
  echo "Preview $service did not pass its internal health check" >&2
  exit 1
fi
if [ "$service" = clock ] && ! docker exec "$cid" sh -ec '
  test "$(id -u)" = 10117
  test "$(stat -c %a /usr/share/doc/aunsorm)" = 755
  for notice in LICENSE NOTICE Apache-2.0.txt; do
    test "$(stat -c %a "/usr/share/doc/aunsorm/$notice")" = 644
  done
'; then
  echo 'Clock preview must read its notices as UID 10117 with public document modes' >&2
  exit 1
fi
# License and attribution are distribution payload, not only checkout metadata.
for notice in LICENSE NOTICE licenses/Apache-2.0.txt; do
  expected_notice=$(git show "$commit:$notice" | sha256sum)
  bundled_notice=$(docker exec "$cid" sha256sum "/usr/share/doc/aunsorm/${notice##*/}")
  if [ "${bundled_notice%% *}" != "${expected_notice%% *}" ]; then
    echo "Preview notice did not match the source commit: $notice" >&2
    exit 1
  fi
done
echo "Preview license and notices verified: $service"
docker stop --time 10 "$cid" >/dev/null
cid=
echo "Preview health passed: $service"

archive="$service-image.tar.gz"
image_id=$(docker image inspect --format '{{.Id}}' "$image")
cd "$canonical_output"
docker image save "$image" | gzip -1 > "$archive"
gzip -t "$archive"
printf 'service=%s\ncommit=%s\ntree=%s\nplatform=linux/amd64\nimage=%s\nimage_id=%s\n' \
  "$service" "$commit" "$tree" "$image" "$image_id" > source.txt
sha256sum "$archive" source.txt > SHA256SUMS
sha256sum -c SHA256SUMS
read -r archive_sha _ < SHA256SUMS
python3 "$root/docker/verify-service-preview.py" "$archive" \
  --service "$service" --commit "$commit" --image-id "$image_id" \
  --archive-sha256 "$archive_sha" --print-pins
