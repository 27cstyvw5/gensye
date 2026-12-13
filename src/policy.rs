use std::time::Duration;

use crate::NetworkParams;

/// Centralized local network and mempool policy. None of these limits change
/// transaction or block consensus validity, with one exception:
/// `max_block_transactions` is also the decoder ceiling for the number of
/// transactions a wire or stored block may carry
/// (`src/network/objects.rs::decode_block`), so it must never be below the
/// consensus limit in [`NetworkParams`]. Use [`DevnetPolicy::for_network`] to
/// build a policy that keeps that relation for a specific network.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DevnetPolicy {
    pub max_wire_payload: usize,
    pub max_inventory_items: usize,
    pub max_block_transactions: usize,
    pub max_inbound_peers: usize,
    pub max_outbound_peers: usize,
    /// Number of outbound sessions the manager tries to maintain. It is always
    /// capped by `max_outbound_peers`, so an operator can set a target without
    /// raising the hard admission ceiling.
    pub outbound_peer_target: usize,
    /// Maximum simultaneous TCP connect attempts.
    pub max_outbound_dials: usize,
    pub connect_timeout: Duration,
    /// DNS seed lookups are deliberately independent from operator bootstrap
    /// names. These bounds limit both the work a first-run node can create and
    /// the influence of any one configured discovery source.
    pub max_dns_seed_sources: usize,
    pub max_dns_seed_candidates_per_source: usize,
    pub max_concurrent_dns_resolutions: usize,
    pub dns_seed_resolution_timeout: Duration,
    /// Connections allowed from one IP while handshaking. MAINNET also uses
    /// this as its baseline established allowance and permits limited sharing
    /// when capacity is available. Other networks retain the combined limit.
    /// Loopback is exempt in a private-address DEVNET.
    pub max_inbound_peers_per_ip: usize,
    pub max_pending_inbound_handshakes: usize,
    /// Bounded learned-peer address book. Operator-configured peers are never
    /// stored here.
    pub max_known_peer_addresses: usize,
    pub max_known_peer_addresses_per_group: usize,
    pub peer_address_ttl: Duration,
    pub peer_book_flush_interval: Duration,
    /// Whether learned loopback/private/unroutable addresses are accepted and
    /// advertised. DEVNET needs this; MAINNET must not accept them.
    pub allow_private_peer_addresses: bool,
    pub max_addr_message_entries: usize,
    /// Maximum addresses returned for one negotiated peer-exchange request.
    /// This is deliberately smaller than a general relay frame: two diverse
    /// samples cover the ordinary outbound target without allowing a request
    /// to create a peer-book-sized burst.
    pub max_addr_exchange_entries: usize,
    /// Minimum spacing between address-sample requests from one connection.
    pub addr_exchange_request_interval: Duration,
    pub addr_relay_interval: Duration,
    pub addr_timestamp_tolerance: Duration,
    /// Repeated protocol faults from one IP are required before the whole IP is
    /// discouraged, so one hostile process cannot exclude honest peers sharing
    /// a NAT address with a single malformed frame.
    pub max_ip_protocol_violations: u32,
    pub ip_violation_window: Duration,
    /// Retry unknown inventory through a different connected peer when the
    /// original source does not answer.
    pub object_request_retry_interval: Duration,
    pub max_pending_object_requests: usize,
    pub max_object_request_attempts: u8,
    /// Periodic mempool reconciliation after reconnects and partitions.
    pub mempool_announce_interval: Duration,
    pub max_mempool_announcements: usize,
    /// Maximum CPU-bound candidate-chain validations running at once. There is
    /// no waiting validation queue; excess inbound blocks are refused.
    pub max_block_validation_jobs: usize,
    pub writer_queue_capacity: usize,
    /// Exact framed bytes retained for one established peer, including a frame
    /// currently being written.
    pub max_outbound_peer_bytes: usize,
    /// Exact framed bytes retained by all established peers, including frames
    /// currently being written.
    pub max_outbound_total_bytes: usize,
    pub handshake_timeout: Duration,
    pub idle_timeout: Duration,
    pub message_progress_timeout: Duration,
    pub ping_interval: Duration,
    pub max_orphan_blocks: usize,
    /// Maximum encoded bytes retained across the orphan pool. Orphan retention
    /// is relay policy only: a larger consensus-valid block is still accepted
    /// when its parent is known, but is not cached while disconnected.
    pub max_orphan_bytes: usize,
    /// Maximum encoded size of one retained orphan. This does not change the
    /// network's consensus block-size limit.
    pub max_orphan_block_bytes: usize,
    /// Maximum connected orphan candidates contextually validated as a result
    /// of one submitted block. Further descendants remain retained and can be
    /// resumed by a later parent or duplicate-parent announcement.
    pub max_orphan_resolution_blocks: usize,
    /// Maximum header-valid but not-yet-contextually-validated deep-side blocks
    /// retained while their branch is behind the active chain's work. This is a
    /// bounded admission tier, never canonical or served state.
    pub max_deferred_branch_blocks: usize,
    /// Maximum encoded bytes retained across the deferred-candidate tier.
    pub max_deferred_branch_bytes: usize,
    /// Maximum encoded size of one deferred candidate. This does not change the
    /// network's consensus block-size limit.
    pub max_deferred_branch_block_bytes: usize,
    /// Bounded decoded-body cache for durable non-active blocks. Eviction can
    /// only force an exact-hash storage re-read; it never changes validity.
    pub max_side_body_cache_bytes: usize,
    /// Bounded transaction-to-side-block lookup retained alongside cached side
    /// bodies. Older side-block transactions can still be fetched by body.
    pub max_side_transaction_index_entries: usize,
    /// Maximum concurrent blocking reads of archived side bodies.
    pub max_side_read_jobs: usize,
    pub max_recent_inventory: usize,
    pub max_getdata_items_per_peer_burst: usize,
    pub getdata_items_per_peer_refill_per_second: usize,
    /// Aggregate GetData item budget shared by all peers. This prevents a
    /// rotating set of otherwise individually compliant connections from
    /// multiplying archival reads and response serialization work.
    pub max_getdata_items_total_burst: usize,
    pub getdata_items_total_refill_per_second: usize,
    /// Exact encoded GetData response bytes granted to one peer. Item tokens
    /// bound lookup work; this separate budget prevents a peer from turning
    /// that allowance into a sustained stream of maximum-size block bodies.
    pub max_getdata_response_bytes_per_peer_burst: usize,
    pub getdata_response_bytes_per_peer_refill_per_second: usize,
    /// Aggregate exact encoded GetData response bytes shared by every peer.
    pub max_getdata_response_bytes_total_burst: usize,
    pub getdata_response_bytes_total_refill_per_second: usize,
    /// GetBlocks work tokens granted to one peer as a burst. Each request
    /// costs its locator length (at least one) plus `max_inventory_items`,
    /// approximating the worst-case served response.
    pub max_getblocks_work_per_peer_burst: usize,
    pub getblocks_work_per_peer_refill_per_second: usize,
    /// Aggregate GetBlocks work tokens shared by all peers so a group of
    /// peers cannot bypass the per-peer work budget.
    pub max_getblocks_work_total_burst: usize,
    pub getblocks_work_total_refill_per_second: usize,
    pub max_protocol_violations: u32,
    pub max_discouraged_peers: usize,
    pub discourage_duration: Duration,
    pub max_remote_log_suppression_entries: usize,
    pub remote_log_suppression_window: Duration,
    pub max_mempool_transactions: usize,
    pub max_mempool_bytes: usize,
    /// Validation work charged for one transaction input, in the same unit as
    /// the transaction-submission budgets below. Signature verification
    /// dominates transaction validation cost, so inputs are charged well above
    /// their raw byte length.
    pub transaction_input_work_units: usize,
    /// Additional local relay work charged for each fixed-size ML-DSA
    /// verification indicated by a transaction witness. A PQ-only witness
    /// indicates one verification and a hybrid witness indicates two. This is
    /// deliberately a relay-policy charge, not consensus accounting: it is
    /// applied before UTXO lookup and remains conservative for malformed,
    /// fixed-size PQ-shaped witnesses.
    pub post_quantum_verification_work_units: usize,
    /// Transaction-submission work tokens (serialized bytes plus per-input work)
    /// granted to one peer as a burst.
    pub max_transaction_submit_work_per_peer_burst: usize,
    pub transaction_submit_work_per_peer_refill_per_second: usize,
    /// Aggregate transaction-submission work tokens shared by every peer, so a
    /// group of peers cannot bypass the per-peer budget.
    pub max_transaction_submit_work_total_burst: usize,
    pub transaction_submit_work_total_refill_per_second: usize,
    /// Block-submission work tokens (encoded bytes) granted to one peer. This
    /// bounds repeated orphan and candidate validation without changing block
    /// validity or disconnecting an otherwise honest peer when throttled.
    pub max_block_submit_work_per_peer_burst: usize,
    pub block_submit_work_per_peer_refill_per_second: usize,
    /// Aggregate block-submission work shared by all peers.
    pub max_block_submit_work_total_burst: usize,
    pub block_submit_work_total_refill_per_second: usize,
    /// Publish a persistent chainstate checkpoint every this many active
    /// blocks. Zero disables checkpoint publication, in which case every
    /// restart uses the full historical replay. The interval trades restart
    /// replay length against periodic full-state serialization; it is a local
    /// maintenance knob and never affects consensus.
    pub checkpoint_interval: u64,
}

impl Default for DevnetPolicy {
    fn default() -> Self {
        Self {
            max_wire_payload: 4 * 1024 * 1024,
            max_inventory_items: 500,
            max_block_transactions: 4_096,
            max_inbound_peers: 16,
            max_outbound_peers: 8,
            outbound_peer_target: 8,
            max_outbound_dials: 4,
            connect_timeout: Duration::from_secs(10),
            max_dns_seed_sources: 8,
            max_dns_seed_candidates_per_source: 8,
            max_concurrent_dns_resolutions: 2,
            dns_seed_resolution_timeout: Duration::from_secs(5),
            max_inbound_peers_per_ip: 2,
            max_pending_inbound_handshakes: 16,
            max_known_peer_addresses: 1_024,
            max_known_peer_addresses_per_group: 32,
            peer_address_ttl: Duration::from_secs(7 * 24 * 60 * 60),
            peer_book_flush_interval: Duration::from_secs(5),
            allow_private_peer_addresses: true,
            max_addr_message_entries: 256,
            max_addr_exchange_entries: 16,
            addr_exchange_request_interval: Duration::from_secs(30),
            addr_relay_interval: Duration::from_secs(30),
            addr_timestamp_tolerance: Duration::from_secs(10 * 60),
            max_ip_protocol_violations: 3,
            ip_violation_window: Duration::from_secs(10 * 60),
            object_request_retry_interval: Duration::from_secs(5),
            max_pending_object_requests: 256,
            max_object_request_attempts: 3,
            mempool_announce_interval: Duration::from_secs(30),
            max_mempool_announcements: 256,
            max_block_validation_jobs: 2,
            writer_queue_capacity: 128,
            max_outbound_peer_bytes: 8 * 1024 * 1024,
            max_outbound_total_bytes: 64 * 1024 * 1024,
            handshake_timeout: Duration::from_secs(5),
            idle_timeout: Duration::from_secs(60),
            message_progress_timeout: Duration::from_secs(15),
            ping_interval: Duration::from_secs(10),
            max_orphan_blocks: 128,
            max_orphan_bytes: 32 * 1024 * 1024,
            max_orphan_block_bytes: 4 * 1024 * 1024,
            max_orphan_resolution_blocks: 64,
            max_deferred_branch_blocks: 4_096,
            max_deferred_branch_bytes: 64 * 1024 * 1024,
            max_deferred_branch_block_bytes: 4 * 1024 * 1024,
            max_side_body_cache_bytes: 32 * 1024 * 1024,
            max_side_transaction_index_entries: 65_536,
            max_side_read_jobs: 4,
            max_recent_inventory: 4_096,
            max_getdata_items_per_peer_burst: 1_000,
            getdata_items_per_peer_refill_per_second: 250,
            max_getdata_items_total_burst: 4_000,
            getdata_items_total_refill_per_second: 1_000,
            max_getdata_response_bytes_per_peer_burst: 8 * 1024 * 1024,
            getdata_response_bytes_per_peer_refill_per_second: 1024 * 1024,
            max_getdata_response_bytes_total_burst: 64 * 1024 * 1024,
            getdata_response_bytes_total_refill_per_second: 8 * 1024 * 1024,
            max_getblocks_work_per_peer_burst: 262_144,
            getblocks_work_per_peer_refill_per_second: 131_072,
            max_getblocks_work_total_burst: 1_048_576,
            getblocks_work_total_refill_per_second: 262_144,
            max_protocol_violations: 3,
            max_discouraged_peers: 1_024,
            discourage_duration: Duration::from_secs(10 * 60),
            max_remote_log_suppression_entries: 1_024,
            remote_log_suppression_window: Duration::from_secs(60),
            max_mempool_transactions: 1_000,
            max_mempool_bytes: 16 * 1024 * 1024,
            transaction_input_work_units: 512,
            // One PQ verification is charged as 32 ordinary input units. The
            // number is a local, deterministic relay weight rather than a
            // host-timing or consensus claim; it makes the existing byte and
            // input charge reflect the separate FIPS-204 verification work.
            post_quantum_verification_work_units: 16 * 1024,
            max_transaction_submit_work_per_peer_burst: 4 * 1024 * 1024,
            transaction_submit_work_per_peer_refill_per_second: 128 * 1024,
            max_transaction_submit_work_total_burst: 16 * 1024 * 1024,
            transaction_submit_work_total_refill_per_second: 512 * 1024,
            max_block_submit_work_per_peer_burst: 16 * 1024 * 1024,
            block_submit_work_per_peer_refill_per_second: 1024 * 1024,
            max_block_submit_work_total_burst: 64 * 1024 * 1024,
            block_submit_work_total_refill_per_second: 4 * 1024 * 1024,
            checkpoint_interval: 10_000,
        }
    }
}

impl DevnetPolicy {
    /// Local policy for a specific network.
    ///
    /// Only the fields that must follow consensus are derived from the network
    /// parameters; every other budget is a local relay choice and keeps the
    /// DEVNET default. Deriving the transaction ceiling matters because
    /// `decode_block` refuses a block whose transaction count exceeds
    /// `min(params.max_block_transactions, policy.max_block_transactions)`: with
    /// the DEVNET default of 4 096 on MAINNET, a consensus-valid MAINNET block
    /// carrying between 4 097 and 20 000 transactions could not be decoded,
    /// relayed, served, or loaded from the chain store.
    pub fn for_network(params: &NetworkParams) -> Self {
        Self {
            max_block_transactions: params.max_block_transactions,
            // Private and loopback peer addresses are meaningful only inside a
            // disposable DEVNET. MAINNET and TESTNET require globally routable
            // learned addresses; explicit operator peers remain possible.
            allow_private_peer_addresses: params.network == crate::Network::Devnet,
            ..Self::default()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn network_policy_follows_the_consensus_transaction_ceiling() {
        let mainnet = NetworkParams::mainnet_candidate();
        let policy = DevnetPolicy::for_network(&mainnet);
        assert_eq!(
            policy.max_block_transactions,
            mainnet.max_block_transactions
        );
        assert!(
            policy.max_block_transactions > DevnetPolicy::default().max_block_transactions,
            "the MAINNET ceiling must exceed the DEVNET default"
        );
        assert_eq!(
            DevnetPolicy::for_network(&mainnet),
            DevnetPolicy {
                max_block_transactions: mainnet.max_block_transactions,
                allow_private_peer_addresses: false,
                ..DevnetPolicy::default()
            },
            "only the consensus ceiling and the local peer-address policy may be derived from the network"
        );
        let devnet = NetworkParams::devnet();
        assert_eq!(
            DevnetPolicy::for_network(&devnet),
            DevnetPolicy::default(),
            "the DEVNET policy must be unchanged"
        );
        let testnet = NetworkParams::testnet_candidate();
        assert_eq!(
            DevnetPolicy::for_network(&testnet).max_block_transactions,
            testnet.max_block_transactions
        );
    }

    #[test]
    fn default_policy_is_bounded() {
        let policy = DevnetPolicy::default();
        assert_eq!(policy.max_wire_payload, 4 * 1024 * 1024);
        assert_eq!(policy.max_inventory_items, 500);
        assert!(policy.max_mempool_transactions > 0);
        assert!(policy.max_orphan_blocks > 0);
        assert!(policy.max_orphan_bytes >= policy.max_orphan_block_bytes);
        assert!(policy.max_orphan_block_bytes > 0);
        assert!(policy.max_orphan_resolution_blocks > 0);
        assert!(policy.max_deferred_branch_blocks > 0);
        assert!(
            policy.max_deferred_branch_bytes >= policy.max_deferred_branch_block_bytes,
            "the deferred tier must be able to hold at least one maximum-size candidate"
        );
        assert!(policy.max_deferred_branch_block_bytes > 0);
        assert!(policy.max_side_body_cache_bytes > 0);
        assert!(policy.max_side_transaction_index_entries > 0);
        assert!(policy.max_side_read_jobs > 0);
        assert!(policy.writer_queue_capacity > 0);
        assert!(policy.max_outbound_peer_bytes >= policy.max_wire_payload);
        assert!(policy.max_outbound_total_bytes >= policy.max_outbound_peer_bytes);
        assert!(policy.max_pending_inbound_handshakes > 0);
        assert!(policy.max_outbound_dials > 0);
        assert!(policy.max_dns_seed_sources > 0);
        assert!(policy.max_dns_seed_candidates_per_source > 0);
        assert!(policy.max_concurrent_dns_resolutions > 0);
        assert!(policy.dns_seed_resolution_timeout > Duration::ZERO);
        assert!(policy.outbound_peer_target <= policy.max_outbound_peers);
        assert!(policy.max_inbound_peers_per_ip > 0);
        assert!(policy.max_known_peer_addresses > 0);
        assert!(policy.max_known_peer_addresses_per_group > 0);
        assert!(policy.peer_address_ttl > Duration::ZERO);
        assert!(policy.peer_book_flush_interval > Duration::ZERO);
        assert!(policy.max_addr_message_entries > 0);
        assert!(policy.max_addr_exchange_entries > 0);
        assert!(policy.max_addr_exchange_entries <= policy.max_addr_message_entries);
        assert!(policy.addr_exchange_request_interval > Duration::ZERO);
        assert!(policy.max_ip_protocol_violations > 0);
        assert!(policy.object_request_retry_interval > Duration::ZERO);
        assert!(policy.max_pending_object_requests > 0);
        assert!(policy.max_object_request_attempts > 0);
        assert!(policy.max_block_validation_jobs > 0);
        assert!(policy.max_getdata_items_per_peer_burst >= policy.max_inventory_items);
        assert!(policy.getdata_items_per_peer_refill_per_second > 0);
        assert!(policy.max_getdata_items_total_burst >= policy.max_getdata_items_per_peer_burst);
        assert!(policy.getdata_items_total_refill_per_second > 0);
        assert!(policy.max_getdata_response_bytes_per_peer_burst >= policy.max_wire_payload);
        assert!(policy.getdata_response_bytes_per_peer_refill_per_second > 0);
        assert!(
            policy.max_getdata_response_bytes_total_burst
                >= policy.max_getdata_response_bytes_per_peer_burst
        );
        assert!(policy.getdata_response_bytes_total_refill_per_second > 0);
        assert!(policy.max_getblocks_work_per_peer_burst >= policy.max_inventory_items);
        assert!(policy.getblocks_work_per_peer_refill_per_second > 0);
        assert!(policy.max_getblocks_work_total_burst >= policy.max_getblocks_work_per_peer_burst);
        assert!(policy.getblocks_work_total_refill_per_second > 0);
        assert!(policy.max_protocol_violations > 0);
        assert!(policy.max_discouraged_peers > 0);
        assert!(policy.max_remote_log_suppression_entries > 0);
        assert!(policy.transaction_input_work_units > 0);
        assert!(policy.post_quantum_verification_work_units > 0);
        assert!(
            policy.max_transaction_submit_work_per_peer_burst > policy.transaction_input_work_units
        );
        assert!(policy.transaction_submit_work_per_peer_refill_per_second > 0);
        assert!(
            policy.max_transaction_submit_work_total_burst
                >= policy.max_transaction_submit_work_per_peer_burst
        );
        assert!(policy.transaction_submit_work_total_refill_per_second > 0);
        assert!(policy.max_block_submit_work_per_peer_burst >= policy.max_orphan_block_bytes);
        assert!(policy.block_submit_work_per_peer_refill_per_second > 0);
        assert!(
            policy.max_block_submit_work_total_burst >= policy.max_block_submit_work_per_peer_burst
        );
        assert!(policy.block_submit_work_total_refill_per_second > 0);
    }
}
