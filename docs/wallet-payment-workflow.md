# Gensye wallet payment workflow

**Author: L.P.A.**

This workflow uses the existing v1 transaction encoding, network signing magic,
secp256k1 compact low-S signatures, and node RPC. It never stores private keys
in a payment file. Work on DEVNET with disposable wallets until the custody and
operational limits below have been independently reviewed.

## Create, receive, and inspect

Start a DEVNET node with a fresh data directory and loopback RPC. Use a
different directory for each wallet:

```text
gensye-cli wallet --dev --datadir sender create
gensye-cli wallet --dev --datadir receiver create
gensye-cli wallet --dev --datadir receiver addresses
gensye-cli wallet --dev --datadir sender --rpc-port PORT balance
gensye-cli wallet --dev --datadir sender --rpc-port PORT utxos
```

The CLI prompts for a passphrase when it needs to authenticate a wallet.
`addresses` decrypts the wallet and verifies that the public address metadata
matches the keys. `status` reports only an unverified address count. Each
process holds keys only for its command and exits locked. There is no persistent
unlock service. A coinbase output is shown as immature until it may be spent
at the next block height; confirmed balance includes immature outputs, while
spendable balance excludes them. When mandatory PQ spending is active at
the next height, `restricted_by_state_d` reports mature classical value
and `utxos` labels those outputs `restricted-by-state-d`. Amounts use exact
integer base units and decimal GEN strings with at most eight places.

## Prepare online, sign offline, broadcast online

The online preparer needs the public address metadata and a node with a
validated active chain. It does not decrypt keys. Put the unsigned file on a
transfer medium, then move it to the offline signer:

```text
gensye-cli wallet --dev --datadir sender --rpc-port PORT prepare DESTINATION 1 0.00001 unsigned.payment
gensye-cli wallet --dev --datadir sender sign unsigned.payment DESTINATION 1 0.00001 signed.payment
gensye-cli wallet --dev verify signed.payment
gensye-cli wallet --dev --rpc-port PORT broadcast signed.payment
gensye-cli wallet --dev --rpc-port PORT confirm TXID
```

The signer requires the destination, exact amount, and maximum fee separately
from the file. It checks network identity, transaction shape, unique inputs,
input ownership, coinbase maturity claims, output values, change ownership,
fee conservation, and complete referenced outputs. It signs with the
network-specific digest, then verifies every signature independently.
The signed file contains the exact consensus transaction and its referenced
output claims. It is not a new network transaction format.

The offline signer cannot independently prove that the preparer's referenced
outputs exist on the active chain. Review the source of the unsigned file and
the displayed destination, amount, fee, and change. The online broadcaster
rebuilds and validates the current chain through existing RPC, checks that
each referenced output is still present and unchanged, runs consensus
transaction validation, and compares the node's returned transaction ID to
the locally computed ID. Submission means mempool admission; use `confirm`
to check actual block inclusion. A reorganization can remove a confirmation.
The `send` shortcut remains available but requires an explicit `YES` before
broadcast and is less suitable for offline signing.

The payment file is capped at 512 KiB and refuses unsupported or malformed
data. Output files are created exclusively with owner-only mode on Unix and a
protected current-user-only DACL on Windows. Creation fails closed if Windows
cannot apply and verify the DACL. The file contains addresses, amounts, and
UTXO history, so handle it as private financial metadata even though it has no
secret keys. Residual change below the wallet dust threshold is added to the
actual fee; the signer bounds that actual fee.

## Backup and recovery

```text
gensye-cli wallet --dev --datadir sender backup /safe/place/sender.redb
gensye-cli wallet --dev --datadir restored restore /safe/place/sender.redb
gensye-cli wallet --dev --datadir restored addresses
```

Backup asks for the passphrase, decrypts the source, creates a new encrypted
file without overwriting an existing path, and decrypts the copy to verify
the address identity. Restore copies to a uniquely named private temporary
file and authenticates the copied payload before atomically replacing the
destination on the same filesystem. Restoring over an existing wallet requires
`--force`; keep a separate verified copy first. New wallet, backup, restore,
and payment files use owner-only protection on Unix and Windows. Removable
filesystems without Windows ACL support are refused; physical-media recovery
still needs separate qualification.

Use the interactive passphrase prompt. The
`GENSYE_WALLET_PASSPHRASE` environment override exists for isolated test
automation, but process environments may be visible to local administrators.
Never put a passphrase on the command line or in shell history.

## Post-quantum custody and migration

Classical funds must move to PQ ownership before mandatory PQ spending (State D)
activates. The PQ wallet is a second encrypted custody file, `pq-wallet.dat`, in
the same data directory. New backups use the wallet library's encrypted V3
payload. See the backup and recovery section above for storage and atomic-install guidance.

```text
gensye-cli wallet --pq-dev --datadir pqdev --rpc-port 29444 pq create
gensye-cli wallet --pq-dev --datadir pqdev pq status
gensye-cli wallet --pq-dev --datadir pqdev pq addresses
gensye-cli wallet --pq-dev --datadir pqdev pq backup /safe/place/pq-wallet.dat
gensye-cli wallet --pq-dev --datadir pqdev pq restore /safe/place/pq-wallet.dat
gensye-cli wallet --pq-dev --datadir pqdev --rpc-port 29444 pq balance
```

On the local isolated PQ development network, `--pq-dev` follows the node's
`--pq-dev` selector; `--pq-activation-height`,
`--pq-new-output-activation-height`, and
`--pq-mandatory-spending-activation-height` mirror the node activation overrides
when the node was started with custom heights. For MAINNET, use `--mainnet`.
States B, C and D are active from height 1. The historical founder output
was governed by the historical founder migration rule at height 100 (`src/founder_migration.rs`). `--dev` is the classical DEVNET and has no PQ schedule.

Back up and restore-test the PQ wallet before funding its address. `backup`
requires the PQ passphrase and verifies the encrypted copy decrypts to the same
addresses. `restore` validates the copied payload before atomically replacing
`pq-wallet.dat`; without `--force` it refuses to overwrite an existing wallet.

For an isolated PQ DEVNET with an activation schedule that permits
migration, create a PQ wallet before migrating classical funds.

```text
gensye-cli wallet --pq-dev --datadir pqdev --rpc-port 29444 pq migrate
gensye-cli wallet --pq-dev --datadir pqdev --rpc-port 29444 pq migrate 1.5 --fee 0.00001
gensye-cli wallet --pq-dev --datadir pqdev --rpc-port 29444 pq migrate --to PQADDRESS --broadcast
```

The command opens both wallets with their passphrases (prompted locally; the
`GENSYE_WALLET_PASSPHRASE` environment override supplies the same passphrase to
both for isolated automation), loads the validated chain over loopback RPC,
uses the next spend height, prints the complete read-only preflight including
every blocker, re-assesses and executes the migration, prints the transaction
id and serialized transaction, and optionally broadcasts after an explicit
`YES`. With no amount it sweeps the classical spendable balance minus the fee.
Partial migrations keep material change in the PQ wallet at and after State C;
before State C the CLI warns that partial change is classical and cannot be
spent after State D.

State rules for migration, evaluated at the actual candidate height:

* pre-State-B migration is rejected (PQ ownership is not active);
* State B to State C migration is accepted, but change is classical for partial
  migrations, so a full sweep is preferable;
* State C to State D migration requires PQ-owned new outputs, including change;
  the CLI uses the opened PQ wallet for change;
* at and after State D classical spending is disabled, so classical funds can no
  longer be migrated; the CLI names the State D height and refuses.

Spend PQ-owned funds with:

```text
gensye-cli wallet --mainnet --datadir data --rpc-port 8337 pq send PQADDRESS 1
gensye-cli wallet --mainnet --datadir data --rpc-port 8337 pq send PQADDRESS 1 --broadcast
```

`pq send` uses the production PQ transaction constructor, which re-validates
every input and output through the production UTXO validation engine, and keeps
change in the sender's PQ wallet. It supports PQ-only outputs and hybrid
ECDSA and ML-DSA-65 outputs whose matching classical key is available in
the classical wallet in the same data directory. Both keys sign the hybrid
input. The general migration command creates PQ-only outputs.

Both PQ wallet files and their backups are passphrase-encrypted key material.
There is no hardware wallet, HSM, multi-signature, seed phrase, HD derivation,
key rotation, or remote signing support, and no independent custody audit. A
weak passphrase is offline-guessable if the file is stolen; a lost passphrase or
lost file means lost funds. Do not place passphrases in command lines, shell
history, scripts, or logs.

## Security and custody limits

The classical wallet format uses Argon2id with 19,456 KiB, two iterations, and
one lane, followed by XChaCha20-Poly1305 with a random 16-byte salt and
24-byte nonce. Authenticated decryption rejects an incorrect passphrase or
altered ciphertext. Cleartext public address metadata is checked against the
decrypted keys on authenticated opening. These parameters and the one-key-per-
address wallet model have not had an independent custody or password-cracking
review. There is no recovery phrase, HD derivation, hardware signer, or
multi-signature support. Losing both the encrypted wallet and passphrase
loses the keys. Reorganizations, stale UTXOs, and pending conflicts require
the user to re-check status before any retry. This workflow is a DEVNET
engineering foundation, not a production custody approval.
