# Rustls authenticated hybrid transport probe

Run on Linux with Rust 1.89+, an OpenSSL 3.5+ command, and the AWS-LC native
build prerequisites (C compiler and CMake):

```sh
bash tools/pq-session-transport-probe/run.sh
```

This test uses the pinned Rustls AWS-LC provider in an isolated, nonpublished
Cargo workspace. The bidirectional and context-confirmation tests use ephemeral
IPv4 loopback sockets; the remaining policy tests run in memory. Both use
disposable credentials from a temporary private CA. Both peers use TLS 1.3, ML-DSA-65 authentication and
X25519MLKEM768 key exchange. The test restricts the provider and checks peer
certificates against independent fixture pins. The peers exchange their
fixed-size configured application context over TLS before calling the standard
TLS exporter. Both sides abort without a ratchet if their configured contexts
differ. No secret or key bytes are printed.

The resulting material is used by the existing Aunsorm Core ratchet in both
directions, with distinct roots and session identifiers. The adapter consumes
the authorized TLS connection rather than allowing reuse of a root. The
strict constructors create the TLS connection internally; the raw test peers
cannot be used to create an authorized channel. After confirmation the owned
channel also exchanges application bytes in both directions over TLS. This
checks transport I/O, not a new ratchet-encrypted packet format. The test
checks matching derived steps for each direction, rejection of mismatched
application contexts, fresh handshakes and rejection of missing or unpinned
credentials, classical credentials or key exchange, and incompatible ALPN.

This is not an enabled Core session profile. The test does not change the
production TLS provider, defaults, packet format, or detection of legacy
sessions. It does not cover production key custody, configuration, persistent
replay handling, or application-to-application deployment.

A separate loopback session also sends bounded AES-256-GCM fixture records
using directional Core ratchet steps, and rejects an unauthenticated fixture
record without delivering plaintext. The ordered stream uses an implicit
sequence, while associated data binds that sequence, the directional session
identifier, and the record length. This is not a deployed service, a stable
packet format, or a persistent replay/recovery guarantee.

The opt-in library interface accepts a caller-owned blocking stream, private
trust roots, a leaf certificate and private key, a separate expected peer
certificate, and an agreed 32-byte application context. The client also
validates the configured server name. Callers must enforce connection and I/O
deadlines. There is no automatic listener, system trust fallback, key export,
or ratchet packet support in this interface; it returns authenticated TLS I/O.
The fixture record codec above is compiled only in tests.

The optional `calibration-v2` feature accepts a typed Core V2 context from
each endpoint's trusted configuration. Over TLS it confirms only the context
commitment, not the note or salts. A different tenant, organization salt or
normalized note stops the connection before application I/O. This does not
verify an issuer assertion or provision tenant permissions; those remain
the caller's responsibility. It does not derive or transmit a coordinate.

For a static deployment allowlist, `ClientTenantPolicy` and
`ServerTenantPolicy` bind exact approved peer leaves to a locally configured
context before accepting a connection. Only that API returns
`AuthorizedTransport`. The same CA and matching context alone are insufficient.
These policies are not issuer assertions, dynamic revocation or role claims:
rotate the approved leaf via trusted deployment configuration and enforce
application permissions separately.

The optional `calibrated::tcp` entry point provides a monotonic absolute
deadline for short-lived connections instead of resetting one timeout per read.
`connect` dials a numeric address, validates the configured TLS name and
tenant policy, then returns authorized application I/O. On the other side,
`authorize_accepted` consumes a socket accepted by the caller and enforces the
same kind of deadline from authorization through application I/O. The deadline
does not configure a listener or replace application-level authorization.

The harness also runs the loopback exchange in two separate processes through
`calibrated::tcp`. With matching fixture tenant configuration, the server
handles a fixed request and the client receives a response. With the same
certificates but mismatched tenant configuration, both processes exit without
application I/O. The fixture binary does not support non-loopback addresses.
