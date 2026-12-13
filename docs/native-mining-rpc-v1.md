# Gensye native mining RPC v1

**Author: L.P.A.**

This is a Gensye-specific solo-miner interface. It uses the existing
line-oriented loopback control socket, one ASCII command and one UTF-8 reply
per TCP connection. It is not JSON-RPC, BIP 22, Stratum V1, or Stratum V2.
The endpoint binds only to a loopback address. A remote miner needs an
operator-controlled, authenticated and encrypted tunnel to that loopback
socket; the node does not provide network authentication or public RPC binding.
Treat access to this socket as node-control authority because it also exposes
other development commands.

## `getblocktemplate <recipient-address>`

Supply an owned Base58Check address for the selected network and active height.
On ordinary MAINNET blocks from height 1, use an eligible PQ-only or hybrid
receiver. Classical DEVNET supports a 20-byte public-key hash receiver. The node
decodes the address into its ownership condition before constructing the reward.
The miner needs only the public receiver.
The method works when internal mining is disabled.

Successful response: `OK ` followed by space-separated `key=value` fields and
one newline. Values contain no literal spaces. Integers are unsigned decimal
base units unless specified otherwise; hashes, targets and encoded bytes are
lowercase hexadecimal without `0x`. The response fields are:

| Field | Meaning |
| --- | --- |
| `api` | Literal `gensye-mining-v1`; reject other major versions. |
| `network`, `network_id`, `network_magic` | Active network name, exact P2P network identity and four raw magic bytes in hex. |
| `template_id`, `revision` | Advisory job identity and exact node-state revision used to build it. |
| `parent`, `height` | Active parent hash and required successor height. |
| `header_version`, `header_bytes`, `target` | Header version, literal length 124, required full 256-bit big-endian target. |
| `parent_timestamp`, `median_time_past`, `min_timestamp`, `max_timestamp`, `timestamp`, `target_spacing_secs`, `max_future_drift_secs` | Parent time, consensus MTP, minimum acceptable successor time, maximum acceptable time at template creation, candidate time, target spacing and future drift allowance. |
| `coinbase_height`, `maximum_subsidy`, `subsidy`, `fees`, `coinbase_value`, `coinbase_maturity` | Height commitment, nominal scheduled subsidy, supply-capped available subsidy, exact selected fees, constructed output value, and maturity in blocks. |
| `max_block_bytes`, `max_block_transactions`, `selected_transactions` | Active size/count limits and number of selected non-coinbase transactions. |
| `transaction_fees` | Comma-separated `txid:fee` pairs in block order; empty for no selected transactions. |
| `merkle_rule`, `nonce_min`, `nonce_max` | Literal `sha256d-duplicate-last`, 0, and 18446744073709551615. |
| `refresh_after_seconds` | Advisory client refresh interval, currently 60; no stored job expires at this time. |
| `block_hex` | Exact full canonical candidate block with nonce zero. It contains the coinbase and all selected transactions in their chosen order. |

`template_id` is SHA-256d of `block_hex` bytes followed by `revision` as u64
little-endian and the active four-byte network magic. It is a stateless
identifier, not an acceptance token. A tip change invalidates the template as
*current work*, even if its parent remains a known branch. A mempool change may
change `revision` and the next template, but it does not itself invalidate an
earlier consensus-valid candidate. The node does not retain template history.
Template construction can return `ERR code=capacity` when its single bounded
construction slot is occupied, `ERR code=stale_retry_exhausted` after repeated
state changes, `ERR code=shutdown`, or `ERR code=internal_failure`. A malformed
or wrong-network address returns `ERR invalid RPC request: ...`.

The node selects transactions from the current mempool in its fee-priority
order, staying within the active block byte and transaction count limits. It
uses `Blockchain::prepare_mining_block` for transaction validation, fee
accounting, supply cap, coinbase construction, target and timestamp. The
coinbase input begins with the height as u64 little-endian; this version's
default DEVNET message is the literal UTF-8 `Gensye Chain DEVNET mined block`.
The reward uses the decoded receiver and the available subsidy and selected fees.
At the active zero-subsidy boundary a template without fees may have no reward output.
With MAINNET parent-state commitments active, the zero-output coinbase input
contains the eight-byte little-endian height, the marker `GAEGIS01`, and the
32-byte parent-state digest. Preserve these bytes when using the node's template.
The consensus validator permits a lower
coinbase claim, but never an excessive one. Maturity and monetary schedule are
the active network's rules, not values chosen by the miner.

## Canonical bytes and proof of work

The 124-byte header is `version:u32-le || height:u64-le || parent:32 raw bytes
|| merkle:32 raw bytes || timestamp:u64-le || target:32 big-endian bytes ||
nonce:u64-le`. Its SHA-256d digest is compared as a big-endian 256-bit integer
with the target, inclusive. The block is the header, a u32 little-endian
transaction count, and for each transaction a u32 little-endian length followed
by its exact consensus encoding. Transaction fields and variable byte-array
lengths are little-endian as defined in `src/transaction.rs`. There is no
Bitcoin 80-byte header or compact `nBits` target.

For Merkle construction, hash each transaction's exact bytes with SHA-256d.
At each level duplicate the last hash when the count is odd, concatenate each
pair in raw digest-byte order, and SHA-256d the 64-byte pair. The one-transaction
root is that transaction's ID. The miner may search the full u64 nonce range.
It may reconstruct a different valid coinbase or change the timestamp within
consensus constraints, then must recompute the root, header and proof. It must
not change or omit a selected non-coinbase transaction without recalculating
fees and validating the resulting block. `block_hex` is a complete starting
candidate, so a nonce-only miner need not implement transaction selection.

The timestamp must be at least the parent timestamp and strictly greater than
MTP. At validation, it must also be at most the node's then-current time plus
the network's future drift allowance. DEVNET sets that allowance to u64::MAX
and has no ASERT activation; its height-20 block is an ordinary DEVNET block.
MAINNET candidate parameters activate ASERT and linear subsidy decay at 20,
but this interface has not been qualified against live MAINNET operation.

## `submitblock <block-hex>`

The argument is one complete canonical serialized block as lowercase or
uppercase hex. No work ID is required: the node validates the actual block,
including a miner-adjusted coinbase, timestamp and Merkle root. The RPC line
limit is 8,500,000 bytes; DEVNET's consensus block limit is 4,000,000 bytes.
Requests with malformed hex or non-canonical/trailing block bytes get `ERR
invalid RPC request: ...`. The node applies its ordinary block validation
capacity and durable commit protections. It never reports `canonical` until
validation, durable commit and authoritative installation complete.

For a decoded block, the reply is `OK api=gensye-mining-v1 status=<code>
hash=<header-hash>` and, for processed outcomes, `active_tip=<hash>
stale_tip=<0|1>`. `stale_tip=1` means the valid submitted block was accepted
on a competing branch. Status codes:

| Code | Meaning |
| --- | --- |
| `canonical` | Block is on the authoritative active chain when the result is observed after installation. |
| `side` | Valid block was durably accepted on a competing branch. |
| `deferred` | A deep competing candidate passed header checks and is retained only in the bounded deferred tier. Its transactions and contextual rules have not been fully validated; it is not durable side-block acceptance. |
| `duplicate` | Block was already known; this call did not install it. |
| `orphan` | Structurally valid block with an unavailable parent was retained in the bounded orphan pool; contextual validity is not yet established. |
| `capacity` | Validation capacity was unavailable or an orphan could not be retained within local limits. Retry after refreshing state. |
| `invalid_pow`, `invalid_target`, `invalid_timestamp`, `invalid_merkle_root` | The corresponding consensus check rejected the block. |
| `invalid_transaction_or_coinbase`, `invalid_block` | Transaction/reward or another consensus check rejected the block. |
| `stale_retry_exhausted` | A bounded revision retry could not finish against a stable state. Requery before retrying. |
| `durable_failure`, `internal_failure`, `shutdown` | Processing did not produce a confirmed installed result. Query state after recovery; never treat these as acceptance. |

A standalone miner must treat `deferred` as neither acceptance nor failure. The
candidate is not durable, not fully validated, not canonical and not guaranteed
to be served or relayed. The miner must not count it as an accepted block and
must not resubmit it in a loop; it should keep or refresh work from the current
active tip. The bundled `gensye-solo-miner` recognizes the outcome, records no
pending acceptance, and continues with fresh work.

The result describes processing of the submitted block, not mere receipt. A
previously accepted block may be overtaken after the response by a later
reorganization. A dropped connection or process failure cannot attest to the
outcome; query `getblock <hash>`, `getbestblockhash`, `getblockhash <height>` and
`status` before deciding whether to retry. The bounded orphan pool can evict
an orphan later. `getblock` serves active and retained side blocks, not
unvalidated orphans. A known stale sibling can be accepted as `side`; a truly
unknown parent is `orphan`, and neither is canonical acceptance.

The independent standard-library Python client in
`scripts/mining_interop_probe.py --rpc-miner-node-binary <path> --expected-commit <40-hex-commit>`
exercises this contract using a disposable loopback DEVNET node, constructs
block bytes and SHA-256d itself, checks negative responses and side work, then
verifies height, bytes, cumulative work and restart persistence. Live runs fail
closed unless the node binary declares exactly the supplied source commit. No
private wallet or MAINNET database is used.
