# GIP-XXXX: Title

Template author: L.P.A. (future proposals retain their actual authors).

- GIP number: XXXX
- Title: Title
- Author(s): Name or handle
- Status: Draft
- Type/category: CONSENSUS | NETWORKING / POLICY | WALLET | INFORMATIONAL
- Created: YYYY-MM-DD
- Updated: YYYY-MM-DD
- Target network(s): MAINNET | TESTNET | DEVNET | all | other
- Requires/depends-on GIPs: None or GIP-XXXX
- Replaces/supersedes: None or GIP-XXXX

## Summary

Briefly describe the proposal.

## Motivation

Explain why the change is needed.

## Category and Compatibility

Declared category:

Compatibility class:

Justification:

Use one of these compatibility classes where applicable:

- no consensus effect;
- backwards-compatible consensus tightening / soft-fork-like change;
- backwards-incompatible / hard-fork-like change;
- local-policy-only change;
- wallet/UI-only change.

Classification is based on effect. If this proposal changes which blocks,
chains, or transactions nodes accept, it is CONSENSUS.

## Current Behavior

Describe the current behavior. For CONSENSUS GIPs, reference the relevant
Consensus Specification sections, code paths, and existing regression/vector
names.

## Normative Specification

State the exact behavior required by this proposal.

For non-consensus GIPs, mark consensus-only requirements as "Not applicable" and
explain why they are not applicable.

## Backwards Compatibility

Describe compatibility with existing software, data, wallets, nodes, operators,
and users.

## Consensus Compatibility

Required for CONSENSUS GIPs. For non-consensus GIPs, state "No consensus effect"
and justify that classification.

## Security Analysis

Describe the security impact and any known risks.

## Monetary Effects

For monetary changes, include:

- current issuance;
- already-issued amount at the relevant activation reference;
- maximum remaining issuance;
- terminal issuance or supply;
- exact integer arithmetic;
- rounding behavior;
- fees-vs-new-issuance distinction;
- whether maximum supply changes;
- whether already-issued coins are affected;
- whether historical blocks are reinterpreted;
- new issuance formula;
- activation behavior;
- validation and mining paths affected;
- tests proving final authorized issuance.

For non-monetary changes, state "No monetary effect" and justify it.

## State-Transition Effects

Describe effects on UTXO state, spent-state tracking, chain reconstruction,
reorg behavior, persistence reconstruction, and validation mutation boundaries.

## Networking Implications

Describe relay, peer, mempool, mining-selection, resource-limit, or wire-protocol
effects where relevant.

## Activation Mechanism

Required for CONSENSUS GIPs.

State the activation mechanism and why it is deterministic. A consensus change
must not activate merely because code was merged, binaries were released,
maintainers approved it, or an administrator enabled a setting.

If using block-height activation, specify:

- exact activation height;
- activation block rule;
- pre-activation behavior;
- activation-height behavior;
- post-activation behavior;
- release and upgrade lead time;
- test vectors at H-1, H, and H+1;
- reorg behavior crossing activation in both directions.

## Activation Parameters

List all activation parameters. Do not leave consensus activation parameters
implicit.

## Deployment Plan

Describe how implementations and operators receive the change.

## Node-Upgrade Requirements

State which nodes must upgrade, what old nodes will do, and whether non-upgraded
nodes may diverge.

## Rollback Consequences

Explain whether rollback after activation is possible, whether rollback requires
another consensus change, what happens to blocks produced under the new rules,
and any chain-split implications.

## Failure and Divergence Consequences

Describe expected failure modes and divergence consequences.

## Reference Implementation

Identify the reference implementation commit, branch, or pull request when
available.

## Consensus Specification Changes

List required changes to `docs/consensus-spec-v1.md` or its successor.

## Assurance Matrix Changes

List required changes to `tests/consensus_assurance_matrix.md` or its successor.

## Test Vectors and Regression Evidence

Name exact regressions or machine-readable vectors where possible.

For high-risk CONSENSUS changes, map:

```text
Threat -> invariant -> code path -> regression/vector -> status
```

## Release Evidence

For CONSENSUS GIPs reaching Released status, include:

- clean source commit;
- locked dependencies;
- pinned toolchain;
- reproducible or deterministic build process;
- binary hashes;
- provenance manifest;
- network and genesis identity;
- release verification instructions;
- signed release/provenance artifact according to the official signing process
  once one exists.

## Activation Readiness Evidence

For CONSENSUS GIPs reaching Activated status, include:

- release artifacts;
- operator/node upgrade opportunity;
- required vector results;
- finalized activation parameter;
- source commit;
- binary hashes;
- old-node consequences.

## Revision History

Record meaningful changes to this GIP. After activation, do not rewrite
normative meaning silently; use a new superseding or amending GIP for
substantive consensus changes.
