# Contributing to Gensye Network

**Author: L.P.A.**

Use the public repository's issue and review facilities when available. Read the [protocol change process](docs/gips/GIP-0001.md) before proposing changes to consensus. That historical governance proposal remains Draft; this guide does not retroactively adopt it.

1. Describe the issue or proposed change, affected component, expected behavior and a minimal reproducible example using isolated fixtures. Do not publish wallet material, private keys, credentials, private addresses or personal logs.
2. Work from the intended public revision. Separate consensus changes from local policy, tooling and documentation changes. Preserve historical block and transaction identities unless an explicit new protocol proposal specifies otherwise.
3. Include tests for changed behavior, identify the ordinary or cumulative profile and record passed, failed and ignored tests. Use the pinned toolchain and locked dependencies.
4. Explain compatibility, resource costs, recovery implications and activation requirements. Do not claim deployment, reproducibility or independent review merely from compilation.
5. Use your own approved contributor identity. Preserve original and third-party licensing and attribution. L.P.A. is the original software and documentation author, not a replacement identity for future independent contributors.

For sensitive security findings, use an authenticated project contact rather than publishing sensitive operational material in a public issue. No maintainer can override a node's consensus validation. Users independently choose their software.
