# Gensye Network — change history

**Author: L.P.A.**

This history records protocol boundaries and the existing software baseline. It is not a signed release manifest.

## 0.6.7

First public source release under L.P.A. Includes reconciled documentation and omits private development identifiers from the historical test vectors. The publication revision preserves MAINNET consensus, monetary policy, activation heights and wallet compatibility. See the [0.6.7 release notes](docs/release-0.6.7.md).

## 0.6.6 baseline

See [release notes](docs/release-0.6.6.md) for package verification, wallet first-write and backup correctness, reviewed-tip checks, terminal mining, State D reporting and retained-branch synchronization corrections. The ordinary and cumulative profiles share MAINNET consensus.

## Source-fixed protocol boundaries

- Height 1: post-quantum ownership and mandatory-spending rules.
- Height 20: linear-decay issuance and ASERT.
- Height 100: historical founder migration rule.
- Height 137: SLH-DSA suites, parent-state commitments and ASERT recovery.
- Height 171: validated-history difficulty recovery.
- Height 227: TITAN aggregate weighted verification budget of 360.
- Height 229: native GROUP authorization.
- Height 3,519,981: future terminal zero-subsidy boundary.

See the [current consensus reference](docs/consensus-spec-v1.md). Release authentication and native hardware qualification remain separate from activation.
