# Gensye Network consensus reference

**Author: L.P.A.**

## Current MAINNET profile

This section describes the deployed protocol configuration. Source code is authoritative. The historical v1 specification below is retained for background and wire-format reference, not as a complete specification of the current post-quantum rules.

| Parameter | Value |
| --- | --- |
| Network ID | `gensye-mainnet-janus-ii-v1` |
| Network magic | `GJAN` (`474a414e`) |
| Genesis hash | `000000087bfa6db2de961cecb63e0c3059ba47b2ac517bac6fb156f94b1f8d5a` |
| Consensus profile | `fd8901a184ab0f235bbdd7e0efcf8761ec4e9905a86f60d9c7e6fc72bb215c9c` |
| Proof of work | SHA-256d, greatest valid cumulative work |
| Target interval | 600 seconds |
| Coinbase maturity | 100 blocks |
| Maximum authorized supply | 1,000,000,000 GEN |
| Genesis / mineable allocation | 120,000,000 / 880,000,000 GEN |
| Canonical block / transaction ceiling | 2,000,000 / 100,000 bytes |
| Input / output count ceiling per transaction | 1,024 each |
| Current weighted verification budget | 18 per transaction; 360 per block |

### Activation schedule

| Height | Rule |
| ---: | --- |
| 1 | JANUS post-quantum activation, new-output and mandatory-spending rules |
| 20 | Linear-decay emission and ASERT (21,600-second half-life) |
| 100 | Historical founder migration rule |
| 137 | SLH-DSA suites, state commitments and ASERT recovery |
| 171 | Validated-history difficulty recovery |
| 227 | TITAN: block verification budget 360 |
| 229 | GROUP: native shared authorization |
| 3,519,981 | Terminal zero-subsidy rule (future boundary) |

Current supported suite descriptors are classical ECDSA, ML-DSA-65, ECDSA AND ML-DSA-65, SLH-DSA-SHA2-128s, ECDSA AND SLH-DSA, and ML-DSA AND SLH-DSA. Historical classical rules do not imply unrestricted current classical-only spending. Hybrid conditions require both signatures. Refer to `src/params.rs`, `src/post_quantum.rs`, `src/utxo.rs`, `src/consensus.rs` and `src/aegis_state_commitment.rs` for exact encoding, activation, verification and commitment rules. GROUP adds a 256-byte virtual resource charge per grouped input within the two-million-byte block resource ceiling; see [GROUP](GROUP.md) for the native witness and work accounting specification. See [monetary policy](gips/GIP-0002.md) and [difficulty recovery](chronos-ii-activation.txt) for exact arithmetic. Optional storage, compression, batching and transport do not change consensus.

### Current rule reference

The following is the current implementation map, not a replacement consensus engine. The historical appendix below is retained for context. In any inconsistency, the source and independently validated chain determine the rule.

**Canonical objects and chain selection.** A version-1 block header is 124 bytes: version (4 bytes), height (8), parent hash (32), Merkle root (32), timestamp (8), target (32), nonce (8), in that order. Integers are little-endian; hashes and the target are encoded as their 32 native bytes. SHA-256d of the header must be numerically at most the target. Per-block work is `max(1, floor(2^256 / (target + 1)))`; the implementation sums it in a 320-bit work score and compares strictly greater work for a candidate history. Height alone is not the fork-choice rule. See `src/block.rs` and `src/consensus.rs`.

Transactions encode version, input count, each optional previous-output reference (presence byte, transaction hash and output index if present), length-prefixed unlocking data, input sequence, output count, each output's integer value and length-prefixed recipient, and lock time. Counts and byte-field lengths are u32 little-endian. Transaction IDs hash the complete canonical signed transaction with SHA-256d. See `src/transaction.rs` for exact serialization and signing domains; the historical classical signing description does not cover every modern witness format.

**State transition.** Native block validation checks structure, parent and difficulty context, timestamps, proof of work, ordered transactions, ownership, spent status, amount arithmetic, maturity, resource budgets, and the allowed coinbase reward. The canonical chain is advanced only after successful validation and durable state installation. See `src/consensus.rs`, `src/utxo.rs`, `src/chain.rs` and `src/storage.rs`. A local storage representation or optional proof does not substitute for canonical validation.

**Money.** 100,000,000 base units equal one GEN. Subsidy is 500 GEN at heights 1 through 20, then follows the integer cumulative linear-decay rule specified in [GIP-0002](gips/GIP-0002.md). Last positive scheduled subsidy is at 3,519,980; fees transfer existing units and are not issuance. The one-billion limit is authorized supply, not a promise that all subsidy is claimed. Underclaims are possible. At the terminal activation an empty-output coinbase is permitted only when the allowable subsidy plus fees is zero; a fee-bearing block still follows the native reward rules. See `src/consensus.rs::block_subsidy` and `src/utxo.rs`.

**Ownership suites.** The current suite descriptors in `src/post_quantum.rs` assign the following weights. Classical-only authorization is subject to the historical and mandatory-spending restrictions; its descriptor weight does not imply that historical classical verification consumes the weighted PQ budget.

| Suite | ID | Descriptor weight |
| --- | ---: | ---: |
| Classical ECDSA | 1 | 1 |
| ML-DSA-65 | 2 | 1 |
| ECDSA AND ML-DSA-65 | 3 | 2 |
| SLH-DSA-SHA2-128s | 4 | 8 |
| ECDSA AND SLH-DSA | 5 | 9 |
| ML-DSA AND SLH-DSA | 6 | 9 |

The two-signature conditions are conjunctions, not alternatives. Eligibility and unlocking-data encodings depend on the height and native ownership condition. From GROUP activation eligible inputs can share a complete authorization bundle; both native forms must pass the same ownership and maturity checks. A GROUP block is subject to `canonical bytes + 256 * grouped inputs <= 2,000,000` as well as the weighted verification budget. See [GROUP](GROUP.md). TITAN expands block work units from 18 to 360, not the byte ceiling or per-transaction budget.

**Authenticated state.** At the state-commitment boundary, a child coinbase authenticates its parent state: network and consensus context, parent block hash and height, live UTXO root, spent root, seen root and issued subsidy. The domain-separated SHA-256d commitment is included in the coinbase input and therefore its transaction Merkle commitment. The one-block delay avoids self-reference. See `src/aegis_state_commitment.rs` for exact bytes and `src/consensus_state_proof.rs` for the proof interface. Proof verification is not a claim of proof-only consensus.

**Difficulty and time.** The target interval is 600 seconds. The historical retarget window is 60 blocks and the historical adjustment factor is four; ASERT supersedes the historical schedule at height 20 with its source-defined 21,600-second half-life and the two subsequent recovery boundaries. Timestamp validation includes the 11-block median-time-past rule and the contextual 7,200-second future limit. See [difficulty recovery](chronos-ii-activation.txt), `src/asert.rs`, `src/asert_recovery.rs`, `src/history_recovery.rs`, `src/timestamp_policy.rs` and `src/consensus.rs` for exact arithmetic and exceptions.

**Local policy and optional facilities.** Peer admission, mempool policy, RPC, encryption of wallet files, release authentication, compression and local indexes are distinct from block validity. See [CONTINUUM and distribution capabilities](continuum.md), [discovery](network-discovery.md), and [wallet operation](wallet-payment-workflow.md). Both public distribution profiles implement the same MAINNET rules.

## Historical v1 reference (superseded where inconsistent)

The following retained text describes earlier classical and transitional rules, including historical terminology and test names. Do not use its classical-only authorization, network identifiers, budget descriptions, or activation readiness statements as the current MAINNET specification. Use the current profile above and the implementation.

## 1. Consensus Scope

Consensus includes:

- deterministic genesis identity for activated networks;
- block header and transaction serialization;
- transaction IDs, Merkle roots, block hashes, and signature digests;
- transaction validity, UTXO ownership, value conservation, fees, and maturity;
- coinbase position, uniqueness, subsidy, fee collection, and issuance limits;
- proof-of-work target representation and validation;
- difficulty retargeting;
- timestamp validity;
- cumulative chainwork, fork choice, and reorg validation;
- activation behavior for implemented optional monetary schedules;
- maximum consensus block and transaction structure sizes.

Consensus does not include:

- mempool admission policy or local minimum relay fee;
- peer selection, peer discouragement, orphan-cache limits, request budgets, or
  other P2P resource limits that do not change block validity;
- RPC commands, local deployment settings, systemd, firewall, or public-node
  configuration;
- wallet creation, encryption, address rotation, key storage, or signing UI;
- mining transaction-selection policy, provided the mined block is valid;
- redb database encoding as a wire format. Persistence MUST reproduce the same
  consensus state, but the local database layout is an implementation detail.

## 2. Network Identifiers

The historical v1 MAINNET definition was:

- network: `mainnet`
- network id: `gensye-mainnet-v1`
- network magic: `47 4d 41 4e` (`GMAN`)
- address version byte: `0x27`
- P2P port: `8336`
- RPC port: `8337`
- coinbase maturity: `100`
- target block interval: `600` seconds
- difficulty adjustment window: `60` blocks
- maximum difficulty adjustment factor: `4`
- median-time-past window: `11` blocks
- maximum future time drift: `7200` seconds
- PoW limit:
  `0000000d1e41343ab9c4f3fdb24878d6ce397cff86be3acca7b880f1ac1700c9`
- genesis timestamp: `1791357640`
- genesis message: `Gensye Chain — Genesis — 06 October 2026`
- genesis founder address: `GkpU85CT1yVECnGdQSdQtJnQzBBeZL7eiC`
- genesis nonce: `407553766`
- genesis Merkle root:
  `e75ad055a27b60a8eac993c1e72edcca8dea2e99650af7a8f95aab1c4493861f`
- permanent genesis hash:
  `000000087bfa6db2de961cecb63e0c3059ba47b2ac517bac6fb156f94b1f8d5a`
- historical MAINNET block 1 hash:
  `0000000c1dad9e6eda4f3d7e84a34d392a71daf04d86bbd907262821e8eb119f`

The network magic is consensus relevant for signature digests. The network id is
used by storage and wallet containers and by networking identity; it is not a
serialized field inside transactions or block headers. The address version is
consensus relevant when decoding configured genesis founder addresses and when
wallet/RPC code constructs 20-byte public-key-hash recipients, but ordinary
transaction outputs commit only to a 20-byte recipient hash.

Deterministic genesis construction is:

1. If `genesis_allocation > 0`, decode the configured founder address using the
   network address prefix and use its 20-byte public-key hash as the sole
   coinbase recipient.
2. If `genesis_allocation == 0`, use the byte string
   `UNSPENDABLE-GENESIS` as the zero-value recipient.
3. Create height-0 coinbase with reward equal to `genesis_allocation`, unlocking
   data equal to little-endian height `0` followed by the genesis message, one
   output, and lock time `0`.
4. Create a block at height `0` with previous block hash all zero bytes,
   timestamp `genesis_timestamp`, target `pow_limit`, and the genesis coinbase.
5. Use the configured nonce if present. If that nonce does not satisfy PoW, mine
   upward from it; otherwise keep it.

Evidence: `genesis_is_deterministic_and_valid`,
`mainnet_genesis_is_frozen`, `mainnet_is_activated_with_frozen_genesis`,
`real_mainnet_block_1_fixture_validates_from_permanent_genesis`.

## 3. Primitive Types and Encoding

All integer encodings in transactions, block headers, and decoded consensus
objects are unsigned little-endian unless explicitly stated otherwise:

- `u8`: one byte.
- `u32`: four little-endian bytes.
- `u64`: eight little-endian bytes.
- `Amount`: unsigned `u64` base-unit count.
- `Hash256`: exactly 32 bytes in digest order, compared and displayed as a
  big-endian 256-bit integer.
- Boolean optional outpoint flags: `0` means absent coinbase outpoint, `1` means
  present normal outpoint. Other values are invalid in decoded objects.
- Variable counts and byte arrays: `u32` little-endian length/count followed by
  the items or bytes. Decoders reject truncation and trailing bytes.

Collection order is vector order and is consensus critical. No compiler memory
layout, serde format, or JSON encoding is consensus.

Evidence: `canonical_objects_round_trip_without_changing_hashes`,
`consensus_decoding_rejects_trailing_and_truncated_data`,
`transaction_decoder_rejects_malformed_counts_lengths_and_flags`,
`block_decoder_rejects_malformed_counts_lengths_and_oversize`.

## 4. Hashing

`Hash256` values are SHA-256d: `SHA256(SHA256(bytes))`.

Uses:

- transaction ID: double SHA-256 of transaction consensus bytes;
- block header hash: double SHA-256 of the 124-byte header encoding;
- Merkle leaves: transaction IDs;
- Merkle internal nodes: double SHA-256 of left hash bytes followed by right
  hash bytes;
- signature digest: double SHA-256 of the Gensye sighash preimage;
- address checksum: first four bytes of double SHA-256 of address payload.

Address public-key hashing is HASH160:
`RIPEMD160(SHA256(compressed_sec1_public_key))`.

Evidence: `double_hash_is_stable`, `coinbase_encoding_and_txid_are_deterministic`,
`txid_commits_to_every_consensus_transaction_field`,
`block_hash_commits_to_every_header_field`.

## 5. Transaction Format and Txid

A transaction consensus serialization is:

| Field | Encoding |
| --- | --- |
| version | `u32` LE |
| input count | `u32` LE |
| each input outpoint flag | `u8`, `0` absent or `1` present |
| present outpoint txid | 32 digest-order bytes |
| present outpoint output index | `u32` LE |
| unlocking-data length | `u32` LE |
| unlocking data | raw bytes |
| sequence | `u32` LE |
| output count | `u32` LE |
| each output value | `u64` LE base units |
| each output recipient length | `u32` LE |
| each output recipient | raw bytes |
| lock time | `u64` LE |

Inputs and outputs MUST be serialized in transaction order. The transaction ID
is double SHA-256 of exactly these bytes. Unlocking data is part of the txid.

A non-coinbase transaction MUST have at least one input and at least one output,
MUST NOT contain a coinbase input, and MUST pass the maximum sizes in section 18.
Each ordinary output recipient MUST be exactly 20 bytes and each ordinary output
value MUST be nonzero.

Evidence: `txid_commits_to_every_consensus_transaction_field`,
`signature_bytes_are_part_of_txid_but_invalid_mutations_do_not_spend`,
`zero_value_and_oversized_transactions_are_rejected`,
`duplicate_input_survives_decode_then_fails_normal_consensus`.

## 6. Signature Validation

The only supported spend authorization is versioned public-key-hash ECDSA:

- curve: secp256k1;
- public key: compressed SEC1, exactly 33 bytes;
- signature: compact 64-byte `r || s`;
- unlocking data: `0x01 || signature[64] || compressed_public_key[33]`;
- high-S signatures MUST be rejected;
- uncompressed or malformed public keys MUST be rejected;
- malformed compact signatures MUST be rejected.

Signing uses deterministic RFC6979 in the wallet implementation, but consensus
validation only requires a valid low-S ECDSA signature for the digest.

For input index `i`, the sighash preimage is:

```text
ASCII "GENSYE-SIGHASH-ALL-V1"
network magic (4 bytes)
transaction version (u32 LE)
input count (u32 LE)
for every input, in order:
  previous txid (32 bytes)
  previous output index (u32 LE)
  referenced output value (u64 LE)
  referenced recipient length (u32 LE)
  referenced recipient bytes
  sequence (u32 LE)
output count (u32 LE)
for every output, in order:
  output value (u64 LE)
  recipient length (u32 LE)
  recipient bytes
lock time (u64 LE)
signing input index (u32 LE)
sighash mode 1 (u32 LE)
```

The signature digest is double SHA-256 of this preimage. The current sighash
binds network magic, not genesis hash. Implementations MUST NOT claim
genesis-bound replay protection from this signature mode.

Ownership validation hashes the compressed public key with HASH160 and requires
the result to equal the referenced output recipient bytes.

Evidence: `signing_preimage_has_fixed_digest_vector` with digest
`786c59e4967fa99abc38bed80bacbd7a82d575fea0f46ce420aa5d817b4a8862`,
`signature_digest_commits_to_spend_and_payment_fields`,
`signature_digest_commits_to_outpoints_amounts_ordering_and_network_magic`,
`signing_preimage_uses_domain_tag_and_excludes_signature_bytes`,
`modified_amount_and_destination_invalidate_signature`,
`wrong_key_and_malformed_signature_are_rejected`,
`high_s_signature_variant_is_rejected`.

## 7. UTXO Validity

For a regular transaction:

- every referenced outpoint MUST exist in the current UTXO set;
- already-spent outpoints MUST be rejected;
- duplicate inputs within the same transaction MUST be rejected;
- duplicate transaction IDs already seen in the active branch MUST be rejected;
- coinbase outputs MUST NOT be spent before `block_height + coinbase_maturity`;
- input values are summed with checked unsigned arithmetic;
- output values are summed with checked unsigned arithmetic;
- total output value MUST be less than or equal to total input value;
- the fee is exactly `sum(inputs) - sum(outputs)`;
- total input/output sums MUST NOT exceed `max_money`;
- all signatures and public-key-hash ownership checks MUST pass before mutation.

State mutation occurs only after full validation. Spent inputs are removed from
the UTXO map and recorded as spent; nonzero outputs are inserted by
`txid:index`. Zero-value outputs are not inserted into the UTXO set. Outputs
created earlier in a block may be spent later in the same block because block
transactions are applied in order.

Evidence: `valid_signature_and_fee_are_accepted`,
`missing_duplicate_and_excessive_inputs_are_rejected`,
`already_spent_and_pending_double_spends_are_rejected`,
`intra_block_double_spend_rejects_entire_block_atomically`,
`value_conservation_zero_fee_and_overflow_rules`,
`outputs_created_earlier_in_same_block_can_be_spent`,
`coinbase_maturity_is_enforced_by_consensus`.

## 8. Coinbase Rules

Every block MUST contain at least one transaction. The first transaction MUST be
coinbase. No transaction after index 0 may be coinbase.

A coinbase transaction is exactly one input whose previous output is absent.
Coinbase unlocking data is height as `u64` LE followed by an arbitrary message.
Consensus enforces coinbase unlocking-data length `<= 100` bytes. Coinbase
outputs obey ordinary output rules except for height 0 special handling below.

Genesis special handling:

- height 0 coinbase may create up to `genesis_allocation`;
- if height 0 creates value, outputs must still be valid ordinary outputs;
- zero-value genesis outputs are permitted and are never inserted as UTXOs.

For height greater than 0:

- allowed coinbase value is `allowed_subsidy + validated_fees`;
- `allowed_subsidy` is `min(block_subsidy(height), remaining_unissued_supply)`;
- overclaim MUST be rejected;
- underclaim is valid;
- fees are transfers of existing GEN and are not new issuance;
- issued subsidy accounting increases by `coinbase_value - fees`, or zero if
  fees exceed coinbase value.

Terminal zero-reward representation (MAINNET at height `3,519,981` and later):

- when the scheduled subsidy and the block's validated aggregate fees are both
  zero, the coinbase MAY omit all outputs instead of claiming a zero-value
  output; zero-valued ordinary outputs remain invalid;
- such an outputless coinbase MUST be the first and only coinbase, MUST commit
  exactly its block height as `u64` LE unlocking data with no additional message
  bytes, and creates no UTXO and no issuance;
- an outputless coinbase MUST be rejected at every earlier height, on every
  network without the activation, and whenever the available subsidy or the
  aggregate fees are nonzero (`EmptyCoinbaseHasAvailableReward`);
- otherwise ordinary coinbase rules are unchanged: a non-genesis coinbase for a
  positive allowed value requires at least one valid nonzero-valued output.

The activation height is the source-bound MAINNET constant
`MAINNET_TERMINAL_ZERO_REWARD_COINBASE_ACTIVATION_HEIGHT`. It changes no
subsidy, supply, maturity, or non-coinbase rule. See
`docs/phase13-terminal-subsidy-decision.md`.

Evidence: `coinbase_must_be_first_and_unique`,
`rejects_excessive_coinbase_reward`,
`block_reward_cannot_cross_supply_cap`,
`transaction_fees_are_not_counted_as_new_issuance`,
`linear_decay_accepts_underclaim_without_changing_later_subsidy`,
`linear_decay_rejects_one_base_unit_overclaim`,
`mainnet_terminal_activation_is_the_first_zero_subsidy_boundary`,
`activated_zero_reward_template_and_submission_create_no_utxo_or_subsidy`,
`empty_coinbase_cannot_discard_positive_subsidy_or_fees`,
`terminal_fee_reward_limit_and_utxo_accounting_are_atomic`,
`phase17e_r1_canonical_terminal_policy`.

## 9. Monetary Policy

### 9.1 Base Unit and Maximums

- `100,000,000` base units = `1 GEN`.
- Maximum authorized issuance is `1,000,000,000 GEN` =
  `100,000,000,000,000,000` base units.
- Amounts are unsigned `u64` base-unit values.
- Consensus arithmetic uses checked addition/subtraction; overflow and
  underflow fail validation.
- Fees do not create GEN and are not counted as issued subsidy.

### 9.2 Current Active MAINNET Rule

MAINNET parameters are currently:

```text
emission_schedule = FixedThenLinearDecay { activation_height: Some(20) }
initial_subsidy = 500 GEN
genesis_allocation = 120,000,000 GEN
mineable_supply = 880,000,000 GEN
```

`block_subsidy` preserves the historical fixed rule before activation and uses
the linear schedule from height 20:

- height `0`: subsidy `0`;
- heights `1..=19`: subsidy `500 GEN`;
- height `20`: subsidy `500 GEN`;
- height `21`: subsidy `49,999,985,795` base units;
- height `3,519,980`: final positive subsidy;
- height `3,519,981` and later: subsidy `0`.

Validation also caps ordinary block subsidy by remaining unissued supply, so no
block can exceed terminal supply even if a schedule branch would otherwise
return a nonzero value.

Evidence: `monetary_constants_are_exact`,
`legacy_fixed_subsidy_reaches_exact_cap`,
`mainnet_monetary_policy_matches_activated_rules`,
`mainnet_lifetime_issuance_boundary_is_exact`,
`final_subsidy_is_limited_to_remaining_supply_then_zero`,
`zero_subsidy_height_rejects_coinbase_inflation`.

### 9.3 Active MAINNET Linear Decay

This rule is active in the release candidate at MAINNET height `A = 20`.

If `FixedThenLinearDecay { activation_height: Some(A) }` and `height >= A`, the
linear rule applies. Let:

- `H0 = A`;
- `historical_slots = H0 - 1`; if this underflows, fail closed to zero subsidy;
- `N_remaining = MAINNET_LINEAR_DECAY_REFERENCE_SLOTS - 2 * historical_slots`;
- `slot = height - H0 + 1`; if this overflows, fail closed to zero subsidy.

If `slot > N_remaining` or `N_remaining <= 1`, subsidy is zero. Otherwise the
cumulative authorized amount after `slot` linear slots is:

```text
floor(initial_subsidy_base_units * slot * (2 * N_remaining - slot - 1)
      / (2 * (N_remaining - 1)))
```

The block subsidy is:

```text
cumulative_authorized(slot) - cumulative_authorized(slot - 1)
```

implemented with checked integer arithmetic. Invalid activation values and
arithmetic overflow fail closed to zero subsidy. The tested endpoint preserves:

- genesis allocation: `120,000,000 GEN`;
- intended PoW issuance: `880,000,000 GEN`;
- terminal supply: `1,000,000,000 GEN`;
- initial subsidy at activation: `500 GEN`;
- final zero subsidy after the schedule is exhausted.

Evidence: `linear_decay_schedule_matches_endpoint_arithmetic`,
`linear_decay_schedule_is_monotonic_and_sums_exactly`,
`linear_decay_boundary_inputs_fail_closed`,
`linear_decay_mining_construction_and_validation_agree`,
`linear_decay_fees_do_not_create_new_gen`,
`linear_decay_reorg_rebuilds_across_activation_boundary`,
and CAM-036's pinned production activation parameters in the Consensus
Assurance Matrix.

## 10. Block Format and Block Hash

A block header is exactly 124 bytes:

| Field | Encoding |
| --- | --- |
| version | `u32` LE |
| height | `u64` LE |
| previous block hash | 32 digest-order bytes |
| Merkle root | 32 digest-order bytes |
| timestamp | `u64` LE Unix seconds |
| target | 32-byte big-endian target bytes |
| nonce | `u64` LE |

The block hash is double SHA-256 of the 124-byte header. A block object on the
network/storage object path is:

```text
header[124]
transaction count (u32 LE)
for each transaction:
  transaction byte length (u32 LE)
  transaction consensus bytes
```

Evidence: `header_encoding_has_stable_size_and_hash`,
`block_hash_commits_to_every_header_field`,
`full_target_encoding_round_trips_without_compact_bits`.

## 11. Merkle Root

Merkle leaves are transaction IDs in transaction order. If there are no
transactions, the Merkle root function returns double SHA-256 of the empty byte
string, but a valid block MUST NOT be empty. If a level has an odd number of
hashes, the final hash is duplicated. Each parent hash is double SHA-256 of
`left[32] || right[32]`. A single transaction block has Merkle root equal to
that transaction's txid.

Evidence: `odd_merkle_level_duplicates_last_hash`,
`invalid_transaction_and_merkle_root_invalidate_block`,
`merkle_root_commits_to_actual_signed_transaction_id`,
`merkle_root_commits_to_transaction_order_and_count`.

## 12. Proof of Work

Targets are full 256-bit `Hash256` values encoded in big-endian digest order.
There is no compact `nBits` format. A block satisfies PoW if:

```text
block_header_hash <= block_header_target
```

Equality is valid. The header target MUST also equal the target required by
network difficulty rules for that height and history. Target zero is a valid
mathematical target but only a hash of zero satisfies it. During retargeting,
computed targets are capped at `pow_limit` and raised to at least one if scaling
would produce zero.

Evidence: `rejects_invalid_pow`,
`tampered_merkle_root_is_rejected_even_with_valid_pow`,
`target_work_vectors_cover_zero_minimum_and_maximum_targets`.

## 13. Difficulty Retarget

Two target rules exist. ASERT (section 13.1) computes the target when a network
configures an activation height and the candidate height is at or above it; the
legacy window retarget below is the fallback for every other case. MAINNET uses
ASERT from height `20`, and every MAINNET height below that has too little
history for the legacy branch to scale a target, so the legacy branch only ever
returns `pow_limit` on MAINNET.

For networks with `difficulty_adjustment_window == 0`, or while
`previous_blocks.len() <= difficulty_adjustment_window`, the required target is
`pow_limit`.

Otherwise:

1. `window = difficulty_adjustment_window`.
2. `end_mtp = median_time_past(previous_blocks, median_time_past_blocks)`.
3. `previous_target = previous_blocks.last().header.target`.
4. `start_index = previous_blocks.len() - 1 - window`.
5. `start_mtp = median_time_past(previous_blocks[..=start_index],
   median_time_past_blocks)`.
6. `actual_timespan = saturating_sub(end_mtp, start_mtp)`.
7. `target_timespan = max(window * target_block_interval_secs, 1)`.
8. `factor = max(max_difficulty_adjustment_factor, 1)`.
9. Clamp actual timespan to:
   `max(target_timespan / factor, 1)..=(target_timespan * factor)`.
10. Scale `previous_target` by `adjusted_timespan / target_timespan`, preserving
    integer quotient and remainder contribution as implemented by `scale_target`.
11. If multiplication/addition overflows, return `pow_limit`.
12. If scaled target is zero, set it to one.
13. Required target is `min(scaled_target, pow_limit)`.

This is not Bitcoin retargeting and does not use compact target bits.

### 13.1 MAINNET ASERT activation and the historical 60-block configuration

MAINNET activates ASERT at height `20` with a `21,600`-second half-life, so
ASERT supersedes the legacy 60-block retarget for every non-trivial MAINNET
height:

- candidate heights below `20` have fewer than
  `difficulty_adjustment_window + 1` blocks of history, so the legacy branch
  returns `pow_limit` and never scales a target on MAINNET;
- candidate height `20` and every later height are computed by ASERT anchored
  at the block at height `19`;
- therefore no MAINNET height uses the legacy timespan-scaling path above.
  The `difficulty_adjustment_window = 60` and
  `max_difficulty_adjustment_factor = 4` values are retained as
  historical/pre-activation configuration and for networks that do not
  activate ASERT. DEVNET disables retargeting entirely with
  `difficulty_adjustment_window = 0` and has no ASERT activation.

The legacy implementation is deliberately retained in code, not deleted: it is
still the rule for networks and fixtures without ASERT, and removing it would
not change MAINNET acceptance. An implementation that applies only the legacy
60-block rule on MAINNET diverges from height `20`; ASERT activation is a
consensus boundary, not a rollout of the legacy schedule.

Evidence: `nonzero_activation_uses_final_legacy_block_and_continuous_first_target`,
`none_and_future_guard_preserve_legacy_targets_before_activation`,
`old_nodes_reject_future_asert_blocks_and_require_coordinated_upgrade`,
`combined_asert_and_linear_decay_activation_orders_validate_together`,
`difficulty_adjusts_with_block_timing_and_caps_at_pow_limit`,
`difficulty_retarget_boundary_vectors_are_deterministic`,
`difficulty_target_extreme_and_rounding_vectors_are_deterministic`,
`wrong_difficulty_target_is_rejected`,
`mtp_retarget_handles_minimal_and_alternating_timestamps`.

## 14. Timestamp Rules

For non-genesis successors:

- height MUST be parent height + 1;
- previous hash MUST equal the parent block hash;
- timestamp MUST NOT be earlier than parent timestamp;
- timestamp MUST be strictly greater than median time past over the configured
  recent chain window;
- contextual validation MUST reject timestamps greater than
  `validation_now + max_future_time_drift_secs`.

The parent/MTP checks are deterministic chain-relative consensus rules. The
future-drift check depends on the validator's contextual wall-clock
`validation_now` at validation time.

Evidence: `timestamp_attack_hits_contextual_future_limit`,
`timestamp_rules_reject_mtp_equal_and_future_blocks`,
`timestamp_boundary_vectors_match_current_mtp_rules`,
`valid_reorg_can_cross_difficulty_adjustment_boundary`.

## 15. Chainwork and Fork Choice

Per-block work is:

```text
floor(2^256 / (target + 1))
```

with a minimum work score of one. For the all-`0xff` target, work is one. The
implementation represents cumulative work as five little-endian `u64` limbs
(`WorkScore`, 320 bits) so comparison does not saturate at `u128`.

The valid chain with greatest cumulative work wins. Fork choice MUST NOT use
tallest height, most blocks, earliest-seen chain, or peer-reported height as the
selection rule. Replacement is strict: equal cumulative work does not replace
the current active chain.

Evidence: `chainwork_preserves_order_above_u128_saturation`,
`workscore_order_compares_high_limbs`,
`higher_work_branch_beats_longer_lower_work_branch`,
`fork_choice_vectors_use_work_not_height`,
`shorter_valid_branch_with_more_work_replaces_longer_branch`,
`equal_work_candidate_does_not_replace_active_chain`.

## 16. Reorg and State Transition

A candidate chain MUST be fully validated from deterministic genesis before it
can replace the active chain. Validation reconstructs UTXO state by applying
every block in order. Candidate branches maintain branch-local spent state,
transaction ID state, subsidy accounting, fees, and coinbase maturity at the new
active heights.

State replacement occurs only after full validation and only if candidate
cumulative work is strictly greater than the active chain's cumulative work.
Failed validation MUST NOT partially mutate active blocks or UTXO state.

Evidence: `invalid_higher_work_reorg_cannot_alter_active_state`,
`reorg_rebuilds_utxos_and_spend_state_from_final_branch`,
`conflicting_spends_are_branch_local_across_reorg`,
`coinbase_maturity_and_fee_accounting_are_recomputed_after_reorg`,
`reorganizations_rebuild_supply_cap_accounting_from_candidate_chain`,
`valid_reorg_can_cross_difficulty_adjustment_boundary`.

## 17. Persistence Distinction

The redb database schema is not a consensus wire format. A conforming
implementation may store blocks and UTXOs differently. The current
implementation, however, commits active metadata atomically, stores network id,
genesis hash, active tip, active height, and cumulative work, and reconstructs
the active chain through consensus validation on restart. Missing, inconsistent,
or corrupt active metadata fails closed.

Evidence: `blocks_tip_and_balance_survive_restart`,
`legacy_u128_work_metadata_still_loads`,
`incompatible_network_or_genesis_is_rejected`,
`existing_database_without_metadata_fails_closed`,
`existing_database_with_incomplete_metadata_fails_closed`,
`reorg_active_tip_survives_restart_without_deleting_side_blocks`,
`repeated_restart_preserves_tip_mapping_work_and_rebuilt_utxos`,
`restart_after_reorg_ignores_stale_side_branch_blocks_and_height_entries`,
`restart_after_reorg_across_difficulty_boundary_preserves_exact_state`,
`corrupt_active_tip_height_work_or_block_references_fail_closed`.

## 18. Maximum Consensus Sizes

MAINNET consensus structural maximums:

- serialized block bytes: `2,000,000`;
- block transaction count: `20,000`;
- serialized transaction bytes: `100,000`;
- transaction inputs: `1,024`;
- transaction outputs: `1,024`;
- ordinary output recipient bytes: exactly `20`;
- coinbase unlocking data: at most `100` bytes.

DEVNET differs for local testing:

- serialized block bytes: `4,000,000`;
- block transaction count: `4,096`;
- coinbase maturity: `2`;
- difficulty adjustment disabled by `difficulty_adjustment_window = 0`;
- trivial local PoW limit.

When post-quantum ownership is active (MAINNET from height `144` in this source),
consensus also enforces weighted post-quantum authorization-verification
budgets: at most `8` weighted units per transaction and `16` weighted units per
block. The weighted counter is `p + 2h`, where `p` is the number of PQ-only
inputs and `h` the number of hybrid inputs. It counts verification units, not
inputs, signatures, bytes, or CPU time. Classical inputs before mandatory-PQ
spending add `0` units to this counter; their ECDSA and structural work is
bounded by the ordinary limits above. The historical parameter names
`max_post_quantum_inputs` and `max_post_quantum_inputs_per_block` denote these
weighted-unit limits.

P2P inventory limits, message budgets, connection limits, mempool capacity, and
orphan storage bounds are not block-validity rules unless they overlap the
decoded object limits above.

Evidence: `production_block_size_limit_is_enforced`,
`zero_value_and_oversized_transactions_are_rejected`,
`wire_rejects_absurd_inventory_counts_before_allocation`.

## 19. Activation Semantics

Optional activation is represented as `Option<u64>` in
`FixedThenLinearDecay { activation_height }`.

- `None`: the linear-decay rule is disabled for a network configuration.
- `Some(A)`, height `< A`: fixed-until-cap subsidy remains in effect.
- `Some(A)`, height `>= A`: the implemented linear-decay rule is used.

MAINNET uses `Some(20)`: heights 1 through 19 retain the historical fixed
subsidy; height 20 begins linear decay. Invalid activation values or arithmetic
failures in the linear rule fail closed to zero subsidy.

Evidence: `monetary_constants_are_exact`,
`legacy_fixed_subsidy_reaches_exact_cap`,
`linear_decay_boundary_inputs_fail_closed`,
`linear_activation_reorg_survives_restart_with_exact_accounting`,
and the activated MAINNET conformance transcript in the Consensus Assurance
Matrix.

## 20. Consensus Evidence Map

The Consensus Assurance Matrix lists 36/36 covered invariants and maps each to
production paths and regression names. Major anchors include:

- genesis: `genesis_is_deterministic_and_valid`, `mainnet_genesis_is_frozen`,
  `real_mainnet_block_1_fixture_validates_from_permanent_genesis`;
- subsidy/cap: `monetary_constants_are_exact`,
  `legacy_fixed_subsidy_reaches_exact_cap`,
  `block_reward_cannot_cross_supply_cap`;
- linear subsidy: `linear_decay_schedule_matches_endpoint_arithmetic`,
  `linear_decay_schedule_is_monotonic_and_sums_exactly`,
  `linear_decay_boundary_inputs_fail_closed`;
- overclaim/underclaim: `rejects_excessive_coinbase_reward`,
  `linear_decay_accepts_underclaim_without_changing_later_subsidy`,
  `linear_decay_rejects_one_base_unit_overclaim`;
- signatures: `signing_preimage_has_fixed_digest_vector`,
  `high_s_signature_variant_is_rejected`,
  `wrong_key_and_malformed_signature_are_rejected`;
- duplicate input/spend: `missing_duplicate_and_excessive_inputs_are_rejected`,
  `already_spent_and_pending_double_spends_are_rejected`;
- maturity: `coinbase_maturity_is_enforced_by_consensus`,
  `coinbase_maturity_and_fee_accounting_are_recomputed_after_reorg`;
- difficulty: `difficulty_adjusts_with_block_timing_and_caps_at_pow_limit`,
  `difficulty_retarget_boundary_vectors_are_deterministic`,
  `wrong_difficulty_target_is_rejected`;
- timestamp: `timestamp_attack_hits_contextual_future_limit`,
  `timestamp_rules_reject_mtp_equal_and_future_blocks`;
- chainwork: `chainwork_preserves_order_above_u128_saturation`,
  `target_work_vectors_cover_zero_minimum_and_maximum_targets`;
- fork choice/equal work: `fork_choice_vectors_use_work_not_height`,
  `equal_work_candidate_does_not_replace_active_chain`;
- reorg: `reorg_rebuilds_utxos_and_spend_state_from_final_branch`,
  `valid_reorg_can_cross_difficulty_adjustment_boundary`;
- restart/persistence corruption: `repeated_restart_preserves_tip_mapping_work_and_rebuilt_utxos`,
  `corrupt_active_tip_height_work_or_block_references_fail_closed`.

## 21. Documentation Contradiction Inventory: Current Status

An earlier revision of this section recorded material contradictions between
this specification and older versions of `docs/consensus.md` and
`docs/mainnet-candidate.md`. All three `docs/consensus.md` items have since
been resolved in the current repository, and the inventory below is kept as
history rather than deleted.

Resolved `docs/consensus.md` items (historical reconciliation, before the current public release; private revision identifiers omitted):

- retargeting: the current text states the header target "must match the target
  required by the network difficulty rules for that height and validated
  history." The older claim that the header target must equal the DEVNET
  parameter target, and that a future version must replace fixed policy with
  reviewed retargeting rules, no longer appears. MAINNET target selection is
  ASERT from height 20 (sections 13 and 13.1); the legacy 60-block rule is
  retained only as historical/pre-activation configuration and for networks
  without ASERT.
- genesis: the current text states "Height 0 contains the founder genesis
  allocation." The older statement that validation enforces a zero-value
  genesis coinbase no longer appears; section 2 and section 8 define the
  120,000,000 GEN founder allocation.
- target variability: the current text no longer claims that every v0.1 DEVNET
  block has the same target. Section 13 defines the current target rule; DEVNET
  disables retargeting with `difficulty_adjustment_window = 0`, while MAINNET
  uses ASERT from height 20.

Resolved `docs/mainnet-candidate.md` item (same commits): the file is now
explicitly "retained as historical/prelaunch context." It lists the permanent
genesis hash of section 2 and says the obsolete prelaunch hash "is not the
implemented frozen MAINNET genesis and must not be used by operators or
independent implementations." The older note that the obsolete genesis "must be
replaced before public MAINNET launch" no longer appears. The current-consensus
value list now describes ASERT from height 20 and labels the legacy 60-block
adjustment limits historical/pre-activation (section 13.1).

Still accurate: `docs/monetary-policy.md` describes the current active MAINNET
linear-decay schedule (activation at height 20, 3,519,962 remaining slots,
block 21 = 49,999,985,795 base units, zero subsidy from height 3,519,981) and
`docs/transaction-format.md` matches sections 5 and 6. The active subsidy is
the linear-decay schedule, not a fixed subsidy. Any historical documents that
still describe the pre-activation fixed schedule are records of their source
commits, not descriptions of current consensus.

No code-level consensus contradiction was found during this documentation pass.
