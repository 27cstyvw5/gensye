# CONTINUUM and distribution capabilities

**Author: L.P.A.**

Both distributions independently validate the same Gensye Network MAINNET. Ordinary is sufficient for normal node, wallet and mining operation. Cumulative adds explicitly selected facilities; installing it does not change consensus or authorize a new asset.

| Capability | Availability | Implementation / access |
| --- | --- | --- |
| Native validation, authenticated state and receipt infrastructure | Both | `src/utxo.rs`, `src/membership.rs`, `src/utxo/authorization_jobs/receipts.rs` |
| TITAN / GROUP | Both | Source-fixed consensus rules, heights 227 / 229; [specification](consensus-spec-v1.md) and [GROUP](GROUP.md) |
| Discovery | Both | Native discovery, replaceable bootstrap inventory, seeder; [guide](network-discovery.md) |
| RANK64 | Both | Optional checkpoint controls; `src/storage/checkpoint/rank64.rs` |
| QUANTA | Cumulative | `gensye-quanta`; offline canonical transaction/block envelopes |
| Archive | Cumulative | `archive` library; historical storage and recovery interfaces |
| WITNESS FRONTIER | Cumulative | `witness` library; authenticated state proof and transition interfaces |
| MULTIPLEX | Cumulative | Wallet batching subcommands; `src/multiplex.rs` |
| AEGIS transport | Cumulative | `gensye-pq-tunnel`; [separate transport guide](aegis-transport.md) |
| AEGIS publisher authentication | Both | [Release authentication](aegis-release-authentication.md) |

## Optional operations

QUANTA is a reversible local format; canonical bytes, hashes and consensus validation remain unchanged. Use distinct input and output paths. The optional digest is the SHA-256 of the original file, not its block hash. A successful round trip does not establish that a transaction or block is valid in chain context.

```text
gensye-quanta pack block canonical.bin envelope.bin fast
gensye-quanta unpack block envelope.bin restored.bin EXPECTED_SHA256
```

Other policy choices are `compact`, `reference`, `literal`, `lz4` and `zstd`. See `gensye-quanta --help`.

RANK64 exposes `--rank64-checkpoint`, `--rank64-checkpoint-shadow` and `--rebuild-rank64-checkpoint`. These are local checkpoint controls, not a requirement for other peers. Consult the node help and preserve the existing chain data and recovery plan before maintenance.

MULTIPLEX exposes `gensye-cli wallet --mainnet multiplex` with funding, funding-status, review, sign, verify and submit operations. Review the generated plan and the exact approval before signing; submission requires an explicit operation. Native transactions remain individually subject to normal consensus. See the command usage and `src/bin/gensye-cli/multiplex.rs`; no claim of atomic cross-transaction settlement is made.

Archive and WITNESS are implemented cumulative Rust library interfaces, not complete standalone end-user command suites. Consult `src/archive/mod.rs`, `src/archive/recovery.rs`, `src/witness.rs` and its proof and transition modules. Do not treat a library feature as a fully qualified public service.

The AEGIS companion tunnel is separate from ordinary native P2P. It requires its own authenticated endpoint configuration. It provides neither anonymity nor a consensus privilege.

## Build profile

The cumulative Cargo features are `archive,witness,multiplex,aegis-transport`; `archive` depends on `quanta`. `r42-shadow` and `kani-harness` are separate development features, not normal public distribution features. The exact release package manifest is authoritative for the selected profile.

## Limits of claims

No throughput guarantee follows from a verification-unit ceiling or a compression result. Actual capacity depends on authorization suites, byte limits, state updates and observed block intervals. No research-only extension is represented here as active consensus. Release-specific test results, native platform qualification and independent public connectivity must be reported for the exact candidate.
