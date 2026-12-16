# Hybrid mTLS reference probe

Run `bash tools/tls-hybrid-reference/run.sh` on Linux with OpenSSL 3.5+
(command and development headers), pkg-config, and a C compiler. The runner
creates only disposable test certificates and keys in a private temporary
directory. It uses OpenSSL memory BIOs, opens no socket, and does not print
exported secrets. An unsupported toolchain fails explicitly.

The reference uses [X25519MLKEM768 (RFC 10024)](https://www.rfc-editor.org/rfc/rfc10024.html)
as the only allowed group on both peers. It requires TLS 1.3, verifies the
fixture server hostname and certificates on both sides, and disables early
data and resumption. The fixture uses [OpenSSL's ALPN API](https://docs.openssl.org/3.5/man3/SSL_CTX_set_alpn_select_cb/)
to select exactly `aunsorm-reference/1`. The ordinary
[TLS exporter (RFC 8446 §7.5)](https://www.rfc-editor.org/rfc/rfc8446.html#section-7.5)
is only called after checking the negotiated profile and a provisioned
role-specific SHA-256 leaf certificate pins for both the peer and the local
credential. A second client and server from
the same test CA have the same DNS names and valid certificates, but cannot
pass their peer's configured pin. Missing ALPN blocks export even on a
completed handshake; an incompatible offered profile, missing client
certificate, or incompatible group prevents the handshake from completing.

With both peers authorized, the exporter context includes the selected
profile, provisioned client and server pins in role order, and a fixed-size
application context. Both sides obtain matching bytes, with different bytes
for a different application context or a new full handshake. Only success
or failure is printed. This single-pair fixture does not implement tenant
mapping, certificate rotation, agreement on application context, or a
production exporter protocol.

The default fixture authenticates with Ed25519. To check mutual post-quantum
authentication as well as hybrid key exchange, run:

```sh
bash tools/tls-hybrid-reference/run.sh --ml-dsa-65
```

This separate profile uses a disposable ML-DSA-65 private CA and ML-DSA-65
client and server credentials. It restricts TLS handshake signatures in both
directions to ML-DSA-65, checks the negotiated peer signature on each side
before export, and uses a distinct ALPN value. An Ed25519 client or server
credential issued by the same test CA cannot complete this handshake. The
fixture also retains the independent peer-pin, missing credential, classical
key exchange and ALPN checks. See the
[IETF ML-DSA TLS specification](https://datatracker.ietf.org/doc/draft-ietf-tls-mldsa/)
for the signature-scheme mapping and its current status.

Both modes were locally verified with OpenSSL 3.5.10 on Linux x86-64. This is a reference
experiment, not an Aunsorm dependency, server profile, or packet format. It is not evidence that post-quantum
identity signatures or session bootstrap are live in Aunsorm. It uses OpenSSL's own RNG
for synthetic fixtures only; Aunsorm's Native RNG and production defaults
are untouched.

Before a production integration, validate the provider and RNG policy,
map authenticated peers to tenant/application authorization, bind
negotiated version and context, and review replay and ratchet handling.
The existing HTTP/3 listener is not this mTLS profile. GitHub's workspace
CI does not execute this probe; its OpenSSL 3.5+ run is a separate check.
