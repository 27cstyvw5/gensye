# Gensye Network 0.6.6

**Author: L.P.A.**

The package verifier now applies the same portable path rules in the standalone and embedded copies. It checks paths and resource limits before creating package files. Native release identity capture checks the archive against the supplied SHA-256 before running its executables.

Classical wallet creation installs the validated encrypted wallet after the first write succeeds. An interrupted first write leaves the wallet path available for retry. The classical and suite wallet encoders reserve the full plaintext buffer before adding private key material.

The solo miner accepts PQ-DEVNET classical reward addresses whose first hash byte matches the suite tag. MAINNET mining still requires a PQ-only or hybrid reward address.

MAINNET consensus, activation heights, and wallet formats carry forward from 0.6.5. Both ordinary and cumulative packages enforce the same MAINNET rules.

Use the installation guide (`docs/network-installation.md` in source, `README.md` in the binary distribution) to authenticate, verify, and install the download.

## Final correctness corrections

- The reviewed PQ send and migration workflows recheck the chain tip hash before submission, including when the height is unchanged.
- The standalone miner accepts the node's terminal zero-reward MAINNET template, checks the commitment format and preserves the node's bytes.
- PQ wallet backup upgrades preserve an existing backup at the destination. A successful upgrade authenticates the bytes read back from the file it creates.
- The classical wallet shows mature funds restricted by State D separately from immature funds. Its detailed output uses the same spending classification as the balance.
- A node syncing a longer branch continues requesting blocks after it fills a window with retained branch blocks.
