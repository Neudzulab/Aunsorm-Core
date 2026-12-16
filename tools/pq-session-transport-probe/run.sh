#!/usr/bin/env bash
# Isolated loopback tests; disposable key material only.
set -euo pipefail
umask 077
here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
case $(openssl version) in
  'OpenSSL '*) ;;
  *) printf '%s\n' 'OpenSSL with ML-DSA-65 support is required.' >&2; exit 1 ;;
esac
fixture=$(mktemp -d)
trap 'rm -rf -- "$fixture"' EXIT
cd "$fixture"
openssl req -x509 -newkey ML-DSA-65 -noenc -days 2 -keyout ca.pem -out ca.crt -subj /CN=Test-Root
openssl x509 -in ca.crt -outform DER -out ca.der
for name in server client other-client other-server ed-client ed-server; do
  role=${name##*-}
  algorithm=ML-DSA-65
  if [[ $name == ed-* ]]; then algorithm=ed25519; fi
  openssl req -new -newkey "$algorithm" -noenc -keyout "$name.pem" -out "$name.csr" -subj "/CN=$role.example"
  printf 'subjectAltName=DNS:%s.example\nextendedKeyUsage=%sAuth\n' "$role" "$role" > "$name.ext"
  openssl x509 -req -in "$name.csr" -CA ca.crt -CAkey ca.pem -CAcreateserial -days 2 -extfile "$name.ext" -outform DER -out "$name.der"
  openssl pkcs8 -topk8 -nocrypt -in "$name.pem" -outform DER -out "$name.key.der"
done
AUNSORM_PQ_FIXTURE_DIR="$fixture" cargo test --locked --features calibration-v2 --manifest-path "$here/Cargo.toml" -- --nocapture
