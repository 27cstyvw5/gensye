# Release integrity

**Author: L.P.A.**

The current distribution procedure uses the AEGIS hybrid publisher authentication workflow. The old ECDSA-only publication procedure is historical and is not the current release policy. Use independently authenticated publisher public keys and an approved sequence floor, not keys supplied solely by an untrusted download.

## Clean builds

The source commit recorded by the binaries is build provenance, not blockchain consensus. Build from the exact clean public commit with the pinned toolchain and locked dependencies. The package builder records the source identity, build commands, target, feature profile, and file digests. Public compiler metadata identifies toolchain versions and commits without recording the build-host operating system, host triple, or compilation-job count. Use the source archive and manifest from the same release.

```sh
python scripts/build-release-candidate.py --output-dir OUTPUT --target-dir BUILD --profile ordinary --offline --release-id RELEASE_ID
python scripts/build-release-candidate.py --output-dir OUTPUT --target-dir BUILD --profile cumulative --offline --release-id RELEASE_ID
python scripts/public_release_source.py OUTPUT
```

For platform-specific build inputs consult the release build-reproduction and cross-build notes. Check `gensye-node --version`, `gensye-cli --version` and `gensye-node release-info` against the trusted inventory after authenticating the software. Do not claim byte-for-byte reproducibility without fresh independent build evidence for the exact release.

## Authenticate before execution

1. Obtain the trusted ML-DSA-65 and SLH-DSA public keys, revocation policy, and minimum sequence through independently authenticated channels.
2. Use a previously trusted release verifier and the publisher signing procedure accompanying the release to verify both detached signatures over the platform's canonical AEGIS manifest.
3. Compare the selected archive's SHA-256 to the authenticated inventory. Authenticate the standalone verifier before running it.
4. Run `python scripts/verify-release-package.py ARCHIVE` (or the authenticated standalone copy). Extract into a new directory only after verification. Keep the verified package immutable until use.

See [AEGIS release authentication](aegis-release-authentication.md) and [installation](network-installation.md). Checksums alone do not authenticate the publisher. Unsigned candidates are not official signed releases. Private signing keys must never be committed or distributed.

## Upgrade and qualification

Preserve the existing chain and wallet directories. Verify the intended network, genesis, consensus profile and executable identity; use a planned backup, isolated rehearsal, controlled service change and post-upgrade checks. Keep RPC on loopback. Native execution on matching hardware and cross-build inspection are distinct qualifications. Do not reuse prior candidate receipts as evidence of a newly built source commit.
