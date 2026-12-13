# Gensye Network

**Author: L.P.A.** · Original software: MIT license · Native asset: GEN

Gensye Network is an independent proof-of-work monetary network with a UTXO ledger, quantum-ready transaction authorization, and a deterministic maximum authorized supply of one billion GEN. Full nodes independently validate the chain. This repository provides the Rust implementation, mining software, configuration templates, tests, and documentation.

## Download and operate

Choose the ordinary or cumulative distribution for Windows x64, Linux x64, macOS Apple silicon, or macOS Intel from this repository's Releases after publication. Both distributions enforce the same MAINNET consensus. The cumulative distribution adds QUANTA compression, archive and witness libraries, MULTIPLEX wallet batching, and optional AEGIS transport. Archive and witness library interfaces are not a complete end-user command suite.

- [Installation and mining](docs/network-installation.md)
- [Wallet and payment workflow](docs/wallet-payment-workflow.md)
- [Network discovery](docs/network-discovery.md) and [seeder operations](docs/seeder-operations.md)
- [Release integrity](docs/release-integrity.md) and [AEGIS authentication](docs/aegis-release-authentication.md)

A new default installation uses a replaceable bootstrap inventory. A reachable compatible peer is necessary for synchronization; neither bundled contacts nor discovery results establish consensus validity. Keep RPC on loopback. Independent public discovery and founder-independent operation require real reachable operators.

## Consensus

The MAINNET identity is `gensye-mainnet-janus-ii-v1`, magic `GJAN`. The frozen genesis hash is:

```
000000087bfa6db2de961cecb63e0c3059ba47b2ac517bac6fb156f94b1f8d5a
```

See [current consensus profile and historical specification](docs/consensus-spec-v1.md), [GROUP authorization](docs/GROUP.md), [difficulty recovery](docs/chronos-ii-activation.txt), [monetary amendment](docs/gips/GIP-0002.md), and [proposal process](docs/gips/GIP-0001.md). TITAN raises the aggregate verification budget to 360 at height 227; GROUP is permitted from height 229. The 18-unit transaction budget and 2,000,000-byte block ceiling remain in force.

## Build and test

Use the Rust toolchain pinned by `rust-toolchain.toml` and locked dependencies. Run commands from the repository root.

```sh
cargo build --locked --release --no-default-features --bin gensye-node --bin gensye-cli
cargo build --locked --release --features archive,witness,multiplex,aegis-transport
cargo build --locked --release --manifest-path miner/Cargo.toml
cargo test --locked --no-default-features
cargo test --locked --features archive,witness,multiplex,aegis-transport
```

See the [miner guide](miner/README.md), [0.6.7 release notes](docs/release-0.6.7.md), and [test vectors](test-vectors/). Build requirements vary by platform. The release matrix must be qualified for its exact commit and archive hashes; cross-compilation alone does not establish native runtime qualification. A clean Git snapshot does not by itself establish reproducibility or security.

## Documentation index

- [CONTINUUM and optional tools](docs/continuum.md)
- [Consensus and monetary policy](docs/consensus-spec-v1.md) and [GIP-0002](docs/gips/GIP-0002.md)
- [Change history](CHANGELOG.md)
- [Contributing](CONTRIBUTING.md)

## Licensing and contributions

Original software copyright (c) 2026 L.P.A. See [MIT license](LICENSE) and [license scope](LICENSE-SCOPE.md). Upstream dependencies and third-party material retain their own notices and licenses. Propose changes through the [GIP process](docs/gips/GIP-0001.md). Preserve actual contributor credit and provide tests for proposed changes. No maintainer has a consensus override.

## Historical test-vector provenance

The public test-vector export omits private development revision identifiers and local development-environment details. The historical inputs, expected results, cryptographic values and consensus parameters are preserved. Historical vectors remain historical; they are not evidence that tests were executed against the current public commit. Re-run the applicable tests for the actual release revision.
