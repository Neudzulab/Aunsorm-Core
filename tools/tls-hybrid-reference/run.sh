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
openssl version
openssl req -x509 -newkey ed25519 -noenc -days 2 -keyout ca.key -out ca.crt \
  -subj /CN=Aunsorm-Reference-CA
for name in server client other-client other-server; do
  role=${name#other-}
  openssl req -new -newkey ed25519 -noenc -keyout "$name.key" -out "$name.csr" \
    -subj "/CN=$role.example"
  printf 'subjectAltName=DNS:%s.example\nextendedKeyUsage=%sAuth\n' "$role" "$role" > "$name.ext"
  openssl x509 -req -in "$name.csr" -CA ca.crt -CAkey ca.key -CAcreateserial \
    -days 2 -out "$name.crt" -extfile "$name.ext"
done
read -r -a cflags <<< "$(pkg-config --cflags openssl)"
read -r -a libs <<< "$(pkg-config --libs openssl)"
"${CC:-cc}" -std=c11 -Wall -Wextra -Wpedantic -Werror "${cflags[@]}" \
  "$here/probe.c" "${libs[@]}" -o "$work/probe"
"$work/probe" ca.crt server.crt server.key client.crt client.key \
  other-client.crt other-client.key other-server.crt other-server.key
