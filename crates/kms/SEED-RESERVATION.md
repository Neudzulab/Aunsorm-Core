# Durable seed reservation rehearsal

The Unix-only `kms-seed-reservation` feature exposes local reservation bookkeeping.
Nothing calls it by default. It is not a provisioning API and handles no wrapping
key, seed, encryption or decryption.

Within one intact, OS-protected SQLite authority, an ordinal is committed before
it can be consumed. Failed downstream operations must never refund ordinals.
The trusted caller would bind each opaque namespace once to one unique dedicated
key material identity, across all writers. The test cannot establish that binding.

Restored or cloned databases can replay ordinals. The authority ID checks
misconfiguration, not freshness. A production integration must prove continuity
with an independent nonrollbackable authority or forbid sealing with the old
wrapping key after recovery and independently provision a fresh, unique wrapping
namespace. Directory ownership and all ancestors, filesystem and SQLite crash
durability, sidecars, secure key custody, and alias prevention must be enforced
at the serving boundary. Production catalog authorization is separate. Never
interpret a signed Case key reference as proof of key generation or rotation.

Run on Unix: `cargo test --locked -p aunsorm-kms --no-default-features --features kms-seed-reservation seed_reservation::tests`.
The example preserves the license of the original reservation prototype; see
`LICENSE.seed-reservation` and source attribution.
