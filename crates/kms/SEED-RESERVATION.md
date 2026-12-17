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
namespace. The caller supplies an independently pinned directory identity (service UID,
device, inode); the only filename is `seed-reservations.sqlite`. The directory
and existing file must have modes 0700/0600 respectively. SQLite uses NOFOLLOW.
This is not a directory-FD-based opener: ancestors, the mount namespace, and
SQLite sidecars must be protected for the connection's entire lifetime. Secure
key custody, filesystem crash durability, and alias prevention remain external. Production catalog authorization is separate. Never
interpret a signed Case key reference as proof of key generation or rotation.

Run on Unix: `cargo test --locked -p aunsorm-kms --no-default-features --features kms-seed-reservation seed_reservation::tests`.
The example preserves the license of the original reservation prototype; see
`LICENSE.seed-reservation` and source attribution.
