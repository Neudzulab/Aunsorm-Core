# Rustls authenticated hybrid transport probe

Run on Linux with Rust 1.89+, an OpenSSL 3.5+ command, and the AWS-LC native
build prerequisites (C compiler and CMake):

```sh
bash tools/pq-session-transport-probe/run.sh
```

This test uses the pinned Rustls AWS-LC provider in an isolated, nonpublished
Cargo workspace. Positive handshakes use an ephemeral IPv4 loopback socket;
negative cases use in-memory TLS. Both use disposable credentials from a
temporary private CA. Both peers use TLS 1.3, ML-DSA-65 authentication and
X25519MLKEM768 key exchange. The test restricts the provider and checks peer
certificates against independent fixture pins before calling the standard TLS
exporter. There are no secret or key bytes in the output.

The resulting material is used by the existing Aunsorm Core ratchet in both
directions, with distinct roots and session identifiers. The adapter consumes
the authorized TLS connection rather than allowing reuse of a root. The test
checks matching derived steps for each direction, incompatible
application contexts, fresh handshakes and rejection of missing or unpinned
credentials, classical credentials or key exchange, and incompatible ALPN.

This is not an enabled Core session profile. The test does not change the
production TLS provider, defaults, packet format, or detection of legacy
sessions. It does not cover production key custody, configuration, persistent
replay handling, or application-to-application deployment.
