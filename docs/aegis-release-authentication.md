# AEGIS offline release authentication

**Author: L.P.A.**

`gensye-aegis` authenticates a software distribution. It never grants anyone
permission to validate or mine blocks. Nodes remain independently compilable,
and no release signature is a consensus input.

## Signing workflow

The operator explicitly generates separate release keys on an offline host.
These examples use new local paths; they never refer to any GEN ownership
wallet. The CLI asks for passphrases through a hidden terminal prompt, not
command arguments or environment variables. No authoritative key is generated
by building or testing AEGIS.

```text
gensye-aegis keygen ml-dsa-65 release-ml.key release-ml.pub
gensye-aegis keygen slh-dsa-sha2-128s release-slh.key release-slh.pub
gensye-aegis manifest PACKAGE-ROOT 0.3.0-aegis.1 x86_64-pc-windows-msvc 1 SOURCE-COMMIT SOURCE-TREE release.aegis bin/gensye-node.exe bin/gensye-cli.exe node.zip
gensye-aegis sign release-ml.key release.aegis release-ml.sig
gensye-aegis sign release-slh.key release.aegis release-slh.sig
gensye-aegis verify PACKAGE-ROOT release.aegis 1 x86_64-pc-windows-msvc release-ml.pub release-ml.sig release-slh.pub release-slh.sig
```

Commit and tree arguments are exact lowercase 40-hex Git object IDs. Generate
the manifest only after freezing a clean source revision; verify its source
tree against `git rev-parse COMMIT^{tree}` independently. The canonical signed
manifest binds JANUS network/genesis/consensus profile, release sequence, version, platform,
source commit, source tree, and sorted artifact paths, lengths and SHA-256
hashes. Include the binaries, source archive, binary archive and existing
build metadata manifest. An outer signature of the canonical manifest avoids
self-reference; do not list the canonical manifest or its signatures as
artifacts inside itself.

The manifest uses exact LF text and rejects alternative ordering, CRLF,
duplicate or case-aliased paths, traversal, absolute paths, noncanonical
numbers and hash encodings. Artifact verification streams listed files and
checks canonicalized paths remain below the supplied package root. It does
not execute files, authorize unlisted files or establish reproducibility by
itself. Verify into an isolated directory and keep it immutable until use;
an attacker able to change local files after verification remains a separate
host-integrity threat.

The public command requires ML-DSA-65. Supplying the optional SLH public key
and signature requires both families. Stripping the SLH half then fails the
hybrid verification policy; the signature never chooses its own trusted key.
No package-provided key is automatically trusted. SHA-256 artifact hashing
does not imply the software is safe to execute or quantum-proof.

## Trust distribution, rotation, revocation and rollback

Distribute public key files and their suite-bound key IDs through independently
authenticated operator channels, for example the project's reviewed source
tree plus out-of-band publication and a second independent maintainer channel.
An HTTPS download alone must not silently replace the user's trust anchor.
Keep release keys separate from transport, miner and founder keys. Offline
private-key custody, backup passphrases and production authority are operator
decisions, not a generated repository key.

The library `ReleaseTrust` requires an externally supplied sequence floor and
platform, and accepts an externally supplied revoked-key-ID list. The public
CLI supplies the sequence floor explicitly; it has no automatic key registry
or remote revocation fetcher. A successful verify prints the accepted
sequence. Persist it in protected operator state and refuse a lower sequence
on subsequent downloads. Equal sequence permits replay of the same candidate;
for strict equivocation detection also pin the accepted manifest digest at
each sequence. A fresh installation without trusted recent state cannot
cryptographically detect a frozen old release using signatures alone.

For planned rotation, publish an exact new-key trust statement bound to its
suite, key ID, sequence and predecessor; authenticate it under both currently
trusted families and the incoming keys; independently communicate fingerprints;
then update local trust policy after verification. Retain old public keys for
historical artifact verification. This trust-update ceremony is a design;
there is no automatic trust-statement activation command in this candidate.
For compromise, distribute a separately authenticated revocation notice and
replacement keys through the independent recovery channels, add the old key
ID to local `revoked_key_ids`, and raise the minimum sequence. A signature made
by a compromised key cannot by itself revoke that same key with trustworthy
freshness. Stop accepting updates under compromised trust until the recovery
policy is independently established.

## Capability class and limits

The cryptographic wrappers, key backups, manifest generation and detached
verification are backward-compatible local software capabilities. The
distribution policy, operator key custody, independent rebuilds and actual
production signatures are not supplied automatically. No release produced
solely by this operation should be called an authoritatively signed production
release. Hosted verification, independent audit, platform memory profiling and
full-suite NIST vector certification remain separate evidence requirements.
