#!/usr/bin/env bash
# Reference experiment. No sockets, service configuration, or production keys.
set -euo pipefail
umask 077
here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
pkg-config --atleast-version=3.5 openssl || {
  echo 'OpenSSL 3.5+ development files required; no fallback attempted.' >&2
  exit 1
}
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
cd "$work"
key_algorithm=ed25519
names=(server client other-client other-server)
defines=()
if [[ ${1-} == --ml-dsa-65 && $# == 1 ]]; then
  key_algorithm=ML-DSA-65
  names+=(ed-client ed-server)
  defines=(-DREQUIRE_MLDSA)
elif (( $# != 0 )); then
  printf '%s\n' 'Usage: run.sh [--ml-dsa-65]' >&2
  exit 2
fi
openssl version
openssl req -x509 -newkey "$key_algorithm" -noenc -days 2 -keyout ca.key -out ca.crt \
  -subj /CN=Aunsorm-Reference-CA
for name in "${names[@]}"; do
  role=${name##*-}
  leaf_algorithm=$key_algorithm
  if [[ $name == ed-* ]]; then leaf_algorithm=ed25519; fi
  openssl req -new -newkey "$leaf_algorithm" -noenc -keyout "$name.key" -out "$name.csr" \
    -subj "/CN=$role.example"
  printf 'subjectAltName=DNS:%s.example\nextendedKeyUsage=%sAuth\n' "$role" "$role" > "$name.ext"
  openssl x509 -req -in "$name.csr" -CA ca.crt -CAkey ca.key -CAcreateserial \
    -days 2 -out "$name.crt" -extfile "$name.ext"
done
read -r -a cflags <<< "$(pkg-config --cflags openssl)"
read -r -a libs <<< "$(pkg-config --libs openssl)"
"${CC:-cc}" -std=c11 -Wall -Wextra -Wpedantic -Werror "${cflags[@]}" "${defines[@]}" \
  "$here/probe.c" "${libs[@]}" -o "$work/probe"
args=(ca.crt server.crt server.key client.crt client.key
      other-client.crt other-client.key other-server.crt other-server.key)
if [[ $key_algorithm == ML-DSA-65 ]]; then
  args+=(ed-client.crt ed-client.key ed-server.crt ed-server.key)
fi
"$work/probe" "${args[@]}"
