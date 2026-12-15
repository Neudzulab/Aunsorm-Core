# Aunsorm Core

Aunsorm's Rust security and communication workspace. This repository starts
from a reviewed source snapshot with a fresh Git history. The public
[Aunsorm Security Platform repository](https://github.com/Neudzulab/Aunsorm-Security-Platform)
retains the development history and earlier releases. No legacy release or
package identifier is reassigned here.

## Build and test

Use Rust 1.89 or newer:

```sh
cargo build --workspace --locked
cargo test --workspace --locked
```

Package-specific command and configuration details are in the crate READMEs,
including the [CLI](crates/cli/README.md), [packet library](crates/packet/README.md)
and [server](crates/server/README.md).

Experimental post-quantum packet and receiver profiles are opt-in. They do
not establish production readiness, independent backup freshness, or
post-quantum protection for every session. This snapshot is not a 1.0 release.

## License and security

[Apache License 2.0](LICENSE) applies as specified by the project. Existing
copyright and third-party notices are retained. See [SECURITY.md](SECURITY.md)
for private reporting and the [earlier release history](https://github.com/Neudzulab/Aunsorm-Security-Platform/releases).
