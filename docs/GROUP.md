# Native GROUP authorization

**Author: L.P.A.**

GROUP allows inputs spending outputs owned by one exact supported key tuple to share a complete signature bundle. It supports ML-DSA-65, ECDSA AND ML-DSA-65, SLH-DSA-SHA2-128s, ECDSA AND SLH-DSA-SHA2-128s, and ML-DSA-65 AND SLH-DSA-SHA2-128s. Every signature in a hybrid bundle must verify. Classical-only spends use ordinary authorization.

## Native encoding

The existing version-1 native transaction and block envelopes carry GROUP. A regular transaction selects GROUP when the first input's unlocking data begins with the four ASCII bytes **GRP1**. Every subsequent input has empty unlocking data. The first witness then contains the following fields:

| Field | Width and interpretation |
| --- | --- |
| Marker | 4 bytes, ASCII GRP1 |
| Group count | Little-endian u16, between 1 and 18 |
| Group descriptors | Suite ID as u8, member count as u16, member input indices as u16, and fixed-width full public keys in suite order |
| Signature bundles | Fixed-width complete signature bundle for each descriptor, in descriptor order |

An index is zero-based. The members of each group strictly increase and the first member of each descriptor strictly increases. Every input is covered exactly once and each complete suite and key tuple occurs in exactly one descriptor. Provider key and signature widths are determined by the native authorization suite. Each of the five suites uses its existing identifier, ownership commitment and weighted verification cost. A sender creates outputs with their existing native recipient format. The native transaction identifier remains SHA-256d of the complete signed transaction, including the first witness. The marker is disjoint from the six ordinary unlocking-data versions.

## Signature transcript and reorganizations

Let [D] be the complete witness descriptor prefix starting with the marker and ending with the last descriptor's public keys. Let [P] be the prefix produced by the ordinary transaction signature-preimage procedure before its per-input index and SIGHASH suffix. It includes its fixed domain, network magic, transaction version, all outpoints paired with their resolved previous outputs, sequences, new outputs and lock time. The previous and new outputs encode amount as u64 LE and recipient as a u32 LE length followed by its bytes.

The GROUP signing transcript is the ASCII bytes GENSYE-NATIVE-GROUP-SIGHASH-ALL followed by zero and one, the network ID encoded as length (u64 LE) and bytes, the genesis configuration, [P], [D], and the group's zero-based ordinal (u16 LE). The genesis fields are the timestamp (u64 LE), PoW limit (32 native hash bytes), allocation (u64 LE), configured nonce presence (u8) and value (u64 LE, zero when absent), followed by the genesis message and founder address. Each of the two text values has a u64 LE length followed by its bytes. The absent founder address uses the empty string.

The group digest is SHA-256d of that transcript. Providers consume that digest as a compact low-S ECDSA prehash or as the 33-byte native PQ algorithm ID followed by the digest, under the pure-provider context GENSYE-NATIVE-GROUP-V1. One streaming SHA-256 prefix is shared across all ordinals. Ownership checks compare each resolved recipient with the canonical condition derived from its descriptor's full tuple.

Binding relies on hash and commitment security and the relevant provider's signature unforgeability. The transcript commits to the exact funding outpoint. Its funding transaction ID commits to the transaction and its input form, including coinbase status, and the resolved output binds its actual value and recipient. The funding confirmation height is supplied by the active state to chronological resolution and coinbase maturity checks. Relocating an identical funding transaction preserves authorization when the new active state still makes it spendable. Full nodes enforce activation and maturity again for each candidate chain.

## Consensus and node accounting

The native hard limits remain 100,000 transaction bytes and 2,000,000 block bytes. Existing input, output and block transaction counts still apply. At and after GROUP activation, a block also satisfies

    canonical block bytes + 256 × total GROUP inputs ≤ 2,000,000.

The canonical size already counts output bytes, all membership indices, key and signature bundles, transaction framing and headers. The surcharge applies per grouped input even when one bundle covers the entire transaction. A minimum grouped spending input accounts for 303 combined bytes including its 45-byte body and 2-byte member index. Across a physically valid block the surcharge bounds grouped inputs to fewer than 6,601, with still lower exact limits after transaction, output and bundle sizes. The 256 bytes are a deterministic consensus weight. Node measurements quantify the resulting process cost separately.

GROUP charges one native suite weight per descriptor. The existing 18-unit transaction budget and TITAN 360-unit block budget cover GROUP and ordinary authorization jointly. The native overlay still resolves each input, looks up spent status, sums amounts with checked arithmetic, checks transaction identity against the seen index, removes live entries, creates outputs, updates each authenticated domain, and records undo. A grouped input can create one spent entry and remove one live entry. Each output can create one live entry and each transaction one seen entry. The inherited tree depth and fixed maximum recipient width bound path and value operations per entry. The full signed body bounds decoding, signature and key storage. A linear signing prefix adds at most 80 bytes of previous amount and recipient per input, with at most 18 ordinal finalizations. Database work also depends on index size, tree sharing and cache state.

The same virtual-byte surcharge applies to mempool capacity and fee ordering. The physical transaction size is still available. Peer admission charges the complete wire size, the ordinary per-input work charge, the GROUP surcharge and weighted provider work. Mining templates enforce both aggregate block limits. State proofs, archive storage, RANK64 and WITNESS FRONTIER use the ordinary native representation and validation entry points. GROUP signatures use the native verifier scheduling infrastructure. The existing receipt cache retains its ordinary provider identity and GROUP verification invokes the separate native provider context. Existing MULTIPLEX package signing produces its ordinary format and can coexist in a block with GROUP.

## Activation and wallets

This release schedules MAINNET GROUP at height 229. Operators must coordinate the upgrade before producing or relaying that block. Its PQ handshake profile includes that height and the GROUP rules version. Peers on unequal profiles fail the compatibility check. Historical checkpoint provenance omits GROUP before the boundary, and the consensus parent commitments retain their existing format.

The suite wallet and existing PQ wallet automatically group a payment when its selected inputs share one exact authorized tuple and the candidate spend height is active. One input and wallets using several different tuples keep their ordinary signing behavior. The CLI supports an explicit --ordinary-auth override on suite and PQ file signing and on PQ send. GROUP makes the shared tuple explicit in the witness. The override keeps the ordinary transaction format. Wallet keys, backup formats and ownership commitments are unchanged.
