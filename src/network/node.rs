use core::fmt;
use std::{
    borrow::Cow,
    collections::{BTreeMap, BTreeSet, VecDeque},
    fs, io,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicU8, AtomicU64, AtomicUsize, Ordering},
    },
    time::{Duration, SystemTime},
};

use tokio::{
    net::{TcpListener, TcpStream},
    sync::OwnedSemaphorePermit,
    sync::{Mutex, OwnedRwLockWriteGuard, RwLock, Semaphore, mpsc, watch},
    time::{Instant, timeout},
};

#[cfg(test)]
use super::codec::encode_frame;
#[cfg(test)]
use super::peer::QueuedFrame;

use crate::{
    Address, Amount, Block, BlockHeader, Blockchain, ChainStore, ConsensusError, DevnetPolicy,
    Hash256, KeyPair, Mempool, MempoolError, NetworkParams, PublicKeyHash, StoreError, Transaction,
    Wallet,
    chain::MAX_INCREMENTAL_REORG_DEPTH,
    consensus::{
        AsertAnchorFacts, WorkRequiredFacts, WorkScore, median_time_past_for_next_block,
        target_work_score, try_next_work_required_from_facts, validate_block_structure,
        validate_contextual_block_time, validate_successor_with_history,
        validate_successor_with_history_parts,
    },
    hash::double_sha256,
    post_quantum::{
        ECDSA_AND_ML_DSA_65_SUITE, ECDSA_AND_SLH_DSA_SUITE, HYBRID_UNLOCKING_DATA_LENGTH,
        HYBRID_UNLOCKING_DATA_VERSION, MIXED_UNLOCKING_DATA_VERSION, ML_DSA_65_SUITE,
        ML_DSA_AND_SLH_DSA_SUITE, PQ_RECIPIENT_TAG, PQ_UNLOCKING_DATA_LENGTH,
        PQ_UNLOCKING_DATA_VERSION, PqOutputCondition, SLH_DSA_SHA2_128S_SUITE,
        SLH_HYBRID_UNLOCKING_DATA_LENGTH, SLH_HYBRID_UNLOCKING_DATA_VERSION,
        SLH_UNLOCKING_DATA_LENGTH, SLH_UNLOCKING_DATA_VERSION,
    },
    storage::checkpoint::CheckpointClaim,
    utxo::{UtxoDelta, UtxoOverlay, UtxoSet, UtxoUndo},
};

use crate::Network;

mod admission;
mod atlas;
mod dht_lookup_budget;
pub use admission::InboundAdmissionRejections;
use admission::{HandshakeAdmission, Rejection, RejectionCounters, SourceGuard};
pub use atlas::{DiscoveryStatus, DiscoverySourceStatus};
use atlas::Atlas;
use super::config::DiscoveryConfig;
use super::dht::SERVICE_DHT_V1;

use super::{
    codec::{FrameError, read_message, read_message_after_first_byte, write_frame, write_message},
    discovery::{
        AddressBook, AddressSource, DnsSeedError, DnsSeedResolver, InsertOutcome, KnownPeer,
        NetworkGroup, PEER_BOOK_FILE, SERVICE_ADDR_EXCHANGE_V2, SERVICE_ADDR_RELAY_V1,
        SERVICE_NETWORK, acceptable_learned_address, address_group, current_unix_seconds,
        is_self_address, select_diverse, shuffle,
    },
    message::{
        InventoryItem, InventoryKind, Message, NETWORK_PROTOCOL_VERSION, PeerAddress,
        VersionMessage,
    },
    objects::{encode_block, encoded_block_len},
    peer::{
        DiscouragedPeer, OutboundQueueError, OutboundSender, PeerConnection, PeerRecord,
        PreparedFrame, RemoteLogDecision, RemoteLogLimiter, TokenBucket,
    },
};

/// Phase 9B acceptance-cost harness. It is opt-in, `#[ignore]`d, and never
/// compiled into either node binary.
#[cfg(test)]
mod phase9b_harness;

/// Phase 11D resource-assurance harness. Opt-in, `#[ignore]`d, and never
/// compiled into either node binary.
#[cfg(test)]
mod phase11d_harness;

/// Phase 11D.1 side-branch retention harness. Opt-in, `#[ignore]`d, and never
/// compiled into either node binary.
#[cfg(test)]
mod phase11d1_harness;

/// Phase 11D.2 deep-fork validation-amplification harness. Opt-in, `#[ignore]`d,
/// and never compiled into either node binary.
#[cfg(test)]
mod phase11d2_harness;

/// Phase 11F historical-state scalability, memory-growth and production-scale
/// resource-modeling harness. Opt-in, `#[ignore]`d, and never compiled into
/// either node binary.
#[cfg(test)]
mod phase11f_harness;

/// Phase 11I reorganization-scaling harness. Opt-in, `#[ignore]`d, and never
/// compiled into either node binary.
#[cfg(test)]
mod phase11i_harness;

/// Phase 11J deep-fork containment harness. Opt-in, `#[ignore]`d, and never
/// compiled into either node binary.
#[cfg(test)]
mod phase11j_harness;

/// Phase 11K side-history ownership and archival-serving harness. Opt-in,
/// `#[ignore]`d, and never compiled into either node binary.
#[cfg(test)]
mod phase11k_harness;

/// R3 durable-persistence contention harness. Opt-in, `#[ignore]`d, and never
/// compiled into either node binary.
#[cfg(test)]
mod r3_harness;

/// R4.2 Stage 2B opt-in paired node-level performance qualification. It is
/// ignored by default and exists only to measure disposable DEVNET histories.
#[cfg(test)]
mod r42_shadow_bench;

#[derive(Clone, Debug)]
pub struct NodeConfig {
    pub p2p_listen: SocketAddr,
    /// Explicit operator peers. These are never evicted from the address book
    /// and are eligible even when learned-address discovery is disabled.
    pub peers: Vec<SocketAddr>,
    /// Unresolved `HOST:PORT` bootstrap endpoints. Resolution failures are
    /// non-fatal and are retried with bounded backoff.
    pub bootstrap_peers: Vec<String>,
    /// Opt-in DNS seed hostnames (`HOST:PORT`). A DNS answer only contributes
    /// untrusted, bounded candidates to the normal peer book; it never grants
    /// a connection or bypasses the P2P identity handshake. MAINNET has no
    /// configured default seeds in this source tree.
    pub dns_seeds: Vec<String>,
    /// Address this node voluntarily announces to capable peers. When absent,
    /// a concrete non-wildcard `p2p_listen` address is announced.
    pub announce_address: Option<SocketAddr>,
    /// Enables learned-address exchange and outbound discovery. Operator peers
    /// and inbound service remain available when this is false.
    pub discovery_enabled: bool,
    pub params: NetworkParams,
    pub policy: DevnetPolicy,
    pub node_id: Option<u64>,
    pub data_dir: Option<PathBuf>,
    /// Whether this node may create proof-of-work blocks through its local API.
    pub mining_enabled: bool,
    /// Test-only, per-config authorization for the DEVNET shadow observer.
    /// Keeping this off the process environment prevents a feature test from
    /// changing concurrent ordinary-node fixtures.
    #[cfg(all(test, feature = "r42-shadow"))]
    pub(crate) shadow_test_activation: bool,
}
impl Default for NodeConfig {
    fn default() -> Self {
        Self {
            p2p_listen: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 18_444),
            peers: Vec::new(),
            bootstrap_peers: Vec::new(),
            dns_seeds: Vec::new(),
            announce_address: None,
            discovery_enabled: true,
            params: NetworkParams::devnet(),
            policy: DevnetPolicy::default(),
            node_id: None,
            data_dir: None,
            mining_enabled: false,
            #[cfg(all(test, feature = "r42-shadow"))]
            shadow_test_activation: false,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PeerInfo {
    pub address: SocketAddr,
    pub inbound: bool,
    pub node_id: u64,
    pub services: u64,
    pub protocol_version: u16,
    pub reported_height: u64,
    pub reported_best_hash: Hash256,
    pub validated_header: Option<(u64, Hash256)>,
    pub validated_block: Option<(u64, Hash256)>,
    pub validated_block_is_canonical: Option<bool>,
    pub connected_seconds: u64,
    pub last_activity_seconds: u64,
}

/// Operator-facing view of the peer-discovery layer.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NetworkInfo {
    pub inbound_peers: usize,
    pub outbound_peers: usize,
    pub known_peer_addresses: usize,
    pub eligible_peer_addresses: usize,
    pub outbound_connecting: usize,
    pub outbound_target: usize,
    pub pending_object_requests: usize,
    pub retried_object_requests: u64,
    pub discovery_enabled: bool,
    pub network_isolated: bool,
    pub peer_book_path: Option<PathBuf>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NodeSnapshot {
    pub height: u64,
    pub best_hash: Hash256,
    pub genesis_hash: Hash256,
    pub cumulative_work: WorkScore,
    pub current_target: Hash256,
    pub current_work: WorkScore,
    pub peer_count: usize,
    pub inbound_peers: usize,
    pub outbound_peers: usize,
    pub pending_inbound_handshakes: usize,
    pub inbound_per_ip_rejections: u64,
    pub inbound_admission_rejections: InboundAdmissionRejections,
    pub best_advertised_peer_height: Option<u64>,
    pub known_peer_addresses: usize,
    pub eligible_peer_addresses: usize,
    pub outbound_connecting: usize,
    pub discovery_enabled: bool,
    pub network_isolated: bool,
    pub best_known_peer_height: Option<u64>,
    pub sync_status: SyncStatus,
    pub mining_enabled: bool,
    /// The durable-write state is operational evidence only. It never changes
    /// consensus behavior and a healthy state is not an integrity audit.
    pub db_write_state: DbWriteState,
    /// Reorganizations installed by this process since startup. This resets on
    /// restart; operators use it as a live event counter, not chain history.
    pub reorganizations_since_start: u64,
    pub mempool_count: usize,
    pub mempool_bytes: usize,
    pub mempool_transaction_limit: usize,
    pub mempool_byte_limit: usize,
    pub orphan_block_count: usize,
    pub orphan_bytes: usize,
    pub orphan_byte_limit: usize,
    pub uptime_seconds: u64,
    pub db_path: Option<PathBuf>,
    pub db_bytes: Option<u64>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SyncStatus {
    NoPeers,
    Synchronizing,
    Connected,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DbWriteState {
    Healthy,
    CommitInProgress,
    RestartRequired,
}

impl fmt::Display for DbWriteState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Healthy => f.write_str("healthy"),
            Self::CommitInProgress => f.write_str("commit_in_progress"),
            Self::RestartRequired => f.write_str("restart_required"),
        }
    }
}

impl fmt::Display for SyncStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoPeers => f.write_str("no_peers"),
            Self::Synchronizing => f.write_str("synchronizing"),
            Self::Connected => f.write_str("connected"),
        }
    }
}

#[derive(Debug)]
pub enum NodeError {
    Launch(crate::LaunchConfigError),
    Io(io::Error),
    Frame(FrameError),
    IncompatiblePeer(&'static str),
    Consensus(ConsensusError),
    Mempool(MempoolError),
    Wallet(crate::WalletError),
    Address(crate::AddressError),
    Store(StoreError),
    #[cfg(feature = "r42-shadow")]
    Shadow(crate::shadow_membership::ShadowError),
    Random(getrandom::Error),
    OutboundBackpressure,
    OutboundProgressTimeout,
    BlockValidationBusy,
    StaleBlockValidation,
    BlockValidationWorkerStopped,
    Shutdown,
    NotFound,
    StaleMiningCandidate,
    MiningBusy,
    MiningDisabled,
    NotSynchronized,
    Discovery(String),
    DemoTransferUnavailable,
    StorageUnreconciled,
}

impl fmt::Display for NodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Launch(error) => write!(f, "launch configuration failed: {error}"),
            Self::Io(error) => write!(f, "node I/O failed: {error}"),
            Self::Frame(error) => write!(f, "wire protocol failed: {error}"),
            Self::IncompatiblePeer(reason) => write!(f, "incompatible peer: {reason}"),
            Self::Consensus(error) => write!(f, "block rejected: {error}"),
            Self::Mempool(error) => write!(f, "transaction rejected: {error}"),
            Self::Wallet(error) => write!(f, "wallet failed: {error}"),
            Self::Address(error) => write!(f, "address failed: {error}"),
            Self::Store(error) => write!(f, "storage failed: {error}"),
            #[cfg(feature = "r42-shadow")]
            Self::Shadow(error) => write!(f, "R4.2 shadow verifier failed: {error}"),
            Self::Random(error) => write!(f, "session identifier generation failed: {error}"),
            Self::OutboundBackpressure => f.write_str("outbound peer byte budget exhausted"),
            Self::OutboundProgressTimeout => f.write_str("outbound message progress timeout"),
            Self::BlockValidationBusy => f.write_str("block validation capacity exhausted"),
            Self::StaleBlockValidation => f.write_str("block validation became stale"),
            Self::BlockValidationWorkerStopped => f.write_str("block validation worker stopped"),
            Self::Shutdown => f.write_str("node is shutting down"),
            Self::NotFound => f.write_str("object not found"),
            Self::StaleMiningCandidate => f.write_str("mining template became stale"),
            Self::MiningBusy => f.write_str("a mining operation is already in progress"),
            Self::MiningDisabled => f.write_str("mining is disabled for this node"),
            Self::NotSynchronized => f.write_str("public-network mining requires connected, synchronized validated history"),
            Self::Discovery(error) => write!(f, "discovery failed: {error}"),
            Self::DemoTransferUnavailable => {
                f.write_str("demo transfer is restricted to development networks")
            }
            Self::StorageUnreconciled => f.write_str(
                "durable state may be ahead of authoritative memory; restart is required",
            ),
        }
    }
}

impl std::error::Error for NodeError {}

impl From<crate::LaunchConfigError> for NodeError {
    fn from(error: crate::LaunchConfigError) -> Self {
        Self::Launch(error)
    }
}

impl From<io::Error> for NodeError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}
impl From<FrameError> for NodeError {
    fn from(error: FrameError) -> Self {
        Self::Frame(error)
    }
}
impl From<ConsensusError> for NodeError {
    fn from(error: ConsensusError) -> Self {
        Self::Consensus(error)
    }
}
impl From<MempoolError> for NodeError {
    fn from(error: MempoolError) -> Self {
        Self::Mempool(error)
    }
}
impl From<crate::WalletError> for NodeError {
    fn from(error: crate::WalletError) -> Self {
        Self::Wallet(error)
    }
}
impl From<crate::AddressError> for NodeError {
    fn from(error: crate::AddressError) -> Self {
        Self::Address(error)
    }
}
impl From<StoreError> for NodeError {
    fn from(error: StoreError) -> Self {
        Self::Store(error)
    }
}

#[cfg(feature = "r42-shadow")]
impl From<crate::shadow_membership::ShadowError> for NodeError {
    fn from(error: crate::shadow_membership::ShadowError) -> Self {
        Self::Shadow(error)
    }
}

#[derive(Clone)]
pub struct NodeHandle {
    inner: Arc<NodeInner>,
    p2p_address: SocketAddr,
}

/// A stateless native mining job. The candidate block uses the same builder as
/// local mining; its identity is advisory and never authorizes acceptance.
pub(crate) struct MiningTemplate {
    pub block: Block,
    pub id: Hash256,
    pub revision: u64,
    pub parent_timestamp: u64,
    pub median_time_past: u64,
    pub min_timestamp: u64,
    pub max_timestamp: u64,
    pub fees: Amount,
    pub transaction_fees: Vec<(Hash256, Amount)>,
    pub subsidy: Amount,
    pub maximum_subsidy: Amount,
}

pub(crate) struct MiningSubmission {
    pub hash: Hash256,
    pub status: &'static str,
    pub active_tip: Hash256,
    pub stale_tip: bool,
}

const WRITE_HEALTHY: u8 = 0;
const WRITE_COMMIT_STARTED: u8 = 1;
const WRITE_DURABLE_UNINSTALLED: u8 = 2;
const WRITE_POISONED: u8 = 3;

fn db_write_state(value: u8) -> DbWriteState {
    match value {
        WRITE_HEALTHY => DbWriteState::Healthy,
        WRITE_COMMIT_STARTED => DbWriteState::CommitInProgress,
        WRITE_DURABLE_UNINSTALLED | WRITE_POISONED => DbWriteState::RestartRequired,
        _ => DbWriteState::RestartRequired,
    }
}

#[cfg(test)]
const PANIC_BEFORE_COMMIT: u8 = 1;
#[cfg(test)]
const PANIC_DURING_UNCOMMITTED: u8 = 2;
#[cfg(test)]
const PANIC_AFTER_COMMIT: u8 = 3;
#[cfg(test)]
const PANIC_DURING_CHECKPOINT: u8 = 4;
#[cfg(test)]
const PANIC_BEFORE_INSTALL: u8 = 5;

fn ensure_writable(inner: &NodeInner) -> Result<(), NodeError> {
    if inner.write_safety.load(Ordering::Acquire) == WRITE_POISONED {
        Err(NodeError::StorageUnreconciled)
    } else if *inner.shutdown.borrow() {
        Err(NodeError::Shutdown)
    } else {
        Ok(())
    }
}

async fn acquire_write_ownership(
    inner: &Arc<NodeInner>,
) -> Result<OwnedRwLockWriteGuard<()>, NodeError> {
    let ownership = inner.state_ownership.clone().write_owned().await;
    // A writer may have passed the pre-wait health check just before a commit
    // worker poisoned the node. Re-check while the ownership permit makes this
    // writer the only possible authority, before it observes or mutates state.
    ensure_writable(inner)?;
    Ok(ownership)
}

fn poison_writes(inner: &NodeInner) {
    inner.write_safety.store(WRITE_POISONED, Ordering::Release);
    inner.shutdown.send_replace(true);
}

#[cfg(test)]
fn test_commit_panic(inner: &NodeInner, boundary: u8) {
    if inner
        .commit_panic_boundary
        .compare_exchange(boundary, 0, Ordering::SeqCst, Ordering::SeqCst)
        .is_ok()
    {
        panic!("test-injected commit worker panic at boundary {boundary}");
    }
}

/// Counts node-owned background tasks so shutdown can be awaited instead of
/// inferred from elapsed time.
///
/// Every long-lived task spawned by [`start_node`] or by [`NodeHandle::connect`]
/// registers here before it starts and deregisters when it completes. Tests
/// (and any in-process reopen of the same data directory) can therefore wait
/// for genuine task completion â€” including the drop of the `Arc<NodeInner>`
/// that owns the durable store â€” rather than sleeping and hoping.
#[derive(Default)]
struct TaskTracker {
    live: AtomicUsize,
    idle: tokio::sync::Notify,
}

impl TaskTracker {
    /// Registers one task. The returned guard must be held for the task's
    /// whole lifetime; dropping it marks the task complete.
    fn register(self: &Arc<Self>) -> TaskGuard {
        self.live.fetch_add(1, Ordering::SeqCst);
        TaskGuard {
            tracker: Arc::clone(self),
        }
    }
}

struct TaskGuard {
    tracker: Arc<TaskTracker>,
}

impl Drop for TaskGuard {
    fn drop(&mut self) {
        if self.tracker.live.fetch_sub(1, Ordering::SeqCst) == 1 {
            self.tracker.idle.notify_waiters();
        }
    }
}

/// Spawns one node-owned background task and registers it with the shutdown
/// tracker. `future` must run to completion on its own after the shutdown
/// signal; cancellation is not used as a shutdown mechanism.
fn spawn_node_task<F>(inner: &Arc<NodeInner>, future: F) -> tokio::task::JoinHandle<()>
where
    F: std::future::Future<Output = ()> + Send + 'static,
{
    let guard = inner.tasks.register();
    tokio::spawn(async move {
        let _guard = guard;
        future.await;
    })
}

/// Maximum encoded block bytes retained by the single validated-branch cache
/// entry. The entry is an accelerator, never authoritative state: it is built
/// from a completed Genesis-to-tip validation and is discarded whenever the
/// bound would be exceeded.
const MAX_VALIDATED_BRANCH_BYTES: usize = 32 * 1024 * 1024;

/// One fully validated losing deep branch.
///
/// The chain is derived exclusively from the block bodies it contains and
/// starts at the deterministic Genesis block, so it depends on neither the
/// active chain, the current UTXO snapshot, nor any unvalidated input. Reusing
/// it can only skip validation the same [`Blockchain`] already performed; it
/// can never accept a block that [`Blockchain::add_block`] would reject.
struct CachedValidatedBranch {
    chain: Blockchain,
    block_bytes: usize,
}

/// A single-entry cache of the most recently validated losing deep branch.
///
/// The entry is taken only when an incoming block names its exact tip hash as
/// its parent, which binds reuse to one hash and one ancestry. It is never
/// persisted, so a restart simply replays from Genesis. One entry and
/// [`MAX_VALIDATED_BRANCH_BYTES`] bound the retained work; a longer branch is
/// validated normally and not cached.
#[derive(Default)]
struct ValidatedBranchCache {
    entry: std::sync::Mutex<Option<CachedValidatedBranch>>,
}

impl ValidatedBranchCache {
    /// Removes the cached chain only when it ends exactly at `parent`.
    fn take_extending(&self, parent: &Hash256) -> Option<CachedValidatedBranch> {
        let mut entry = self.entry.lock().expect("validated branch cache poisoned");
        if entry
            .as_ref()
            .is_some_and(|cached| cached.chain.tip().hash() == *parent)
        {
            entry.take()
        } else {
            None
        }
    }

    fn retain(&self, branch: CachedValidatedBranch) {
        if branch.block_bytes > MAX_VALIDATED_BRANCH_BYTES {
            return;
        }
        *self.entry.lock().expect("validated branch cache poisoned") = Some(branch);
    }
}

#[derive(Clone, Copy, Debug)]
struct IpFaultEntry {
    count: u32,
    first_at: Instant,
}

#[derive(Clone, Debug)]
struct BootstrapName {
    host: String,
    port: u16,
    resolved: Vec<SocketAddr>,
    next_resolve: Instant,
    last_error: Option<&'static str>,
}

#[derive(Clone, Debug)]
struct DnsSeed {
    host: String,
    port: u16,
    next_resolve: Instant,
    last_error: Option<&'static str>,
}

#[derive(Clone, Copy, Debug)]
struct OperatorPeer {
    failures: u32,
    next_attempt: Option<Instant>,
    permanent: bool,
}

impl OperatorPeer {
    fn ready(&self, now: Instant) -> bool {
        self.next_attempt.is_none_or(|next| now >= next)
    }

    fn backoff(&self) -> Duration {
        Duration::from_secs(
            1_u64
                .checked_shl(self.failures.min(8))
                .unwrap_or(256)
                .min(300),
        )
    }

    fn retry_delay(&self, random: u64) -> Duration {
        let seconds = self.backoff().as_secs();
        // Whole-second jitter also breaks phase locking at the minimum retry
        // interval when both ends complete and drop simultaneous connections.
        let jitter = random % (seconds.saturating_div(4).max(1) + 1);
        Duration::from_secs(seconds.saturating_add(jitter).min(300))
    }
}

#[derive(Default)]
struct OutboundManagerState {
    operator: BTreeMap<SocketAddr, OperatorPeer>,
    connecting: BTreeSet<SocketAddr>,
    relaxed_groups: BTreeSet<SocketAddr>,
    bootstrap: Vec<BootstrapName>,
    dns_seeds: Vec<DnsSeed>,
}

/// Bounded relay bookkeeping for objects this node has requested but not yet
/// received. Retries may use a different connected peer; this never changes
/// validation, and a missing object simply stops being tracked.
#[derive(Default)]
struct PendingObjectRequests {
    entries: BTreeMap<(InventoryKind, Hash256), PendingObjectRequest>,
    order: VecDeque<(InventoryKind, Hash256)>,
    retries_sent: u64,
}

struct PendingObjectRequest {
    requested_from: BTreeSet<SocketAddr>,
    attempts: u8,
    next_retry: Instant,
}

#[derive(Default)]
struct InventoryRecovery {
    source: Option<SocketAddr>,
    last_locator: Option<(Hash256, SocketAddr, Instant)>,
}

impl PendingObjectRequests {
    fn record(
        &mut self,
        kind: InventoryKind,
        hash: Hash256,
        source: SocketAddr,
        now: Instant,
        maximum: usize,
        retry_interval: Duration,
    ) {
        if maximum == 0 {
            return;
        }
        if let Some(entry) = self.entries.get_mut(&(kind, hash)) {
            if entry.requested_from.insert(source) {
                // A fresh session just received a request. Give it a complete
                // response window without resetting the existing attempt cap.
                entry.next_retry = now + retry_interval;
            }
            return;
        }
        while self.entries.len() >= maximum {
            let Some(oldest) = self.order.pop_front() else {
                break;
            };
            self.entries.remove(&oldest);
        }
        self.entries.insert(
            (kind, hash),
            PendingObjectRequest {
                requested_from: BTreeSet::from([source]),
                attempts: 1,
                next_retry: now + retry_interval,
            },
        );
        self.order.push_back((kind, hash));
    }

    fn satisfy(&mut self, kind: InventoryKind, hash: Hash256) {
        self.remove(kind, hash);
    }

    fn mark_requested(
        &mut self,
        kind: InventoryKind,
        hash: Hash256,
        source: SocketAddr,
        now: Instant,
        retry_interval: Duration,
    ) {
        if let Some(entry) = self.entries.get_mut(&(kind, hash)) {
            entry.requested_from.insert(source);
            entry.attempts = entry.attempts.saturating_add(1);
            entry.next_retry = now + retry_interval;
            self.retries_sent = self.retries_sent.saturating_add(1);
        }
    }

    fn due(
        &self,
        kind: InventoryKind,
        hash: Hash256,
        now: Instant,
    ) -> Option<&PendingObjectRequest> {
        self.entries
            .get(&(kind, hash))
            .filter(|entry| now >= entry.next_retry)
    }

    #[cfg(test)]
    fn requested_from(&self, kind: InventoryKind, hash: Hash256) -> Option<&BTreeSet<SocketAddr>> {
        self.entries
            .get(&(kind, hash))
            .map(|entry| &entry.requested_from)
    }

    /// A disconnected session can no longer answer any request attributed to
    /// it. Forget it so a reconnect at the same address is eligible again;
    /// entries themselves remain bounded and retain their retry deadline.
    fn clear_source(&mut self, source: SocketAddr) {
        for entry in self.entries.values_mut() {
            entry.requested_from.remove(&source);
        }
    }

    fn remove(&mut self, kind: InventoryKind, hash: Hash256) {
        let key = (kind, hash);
        if self.entries.remove(&key).is_some() {
            // The queue is normally bounded by `entries`, but successful
            // responses and explicit drops can occur before it reaches its
            // capacity. Retaining stale queue keys on that path would turn a
            // bounded pending-request table into an unbounded relay-memory
            // sink under repeated inventory/response churn.
            self.order.retain(|candidate| *candidate != key);
        }
    }

    fn len(&self) -> usize {
        self.entries.len()
    }

    fn has_blocks(&self) -> bool {
        self.order.iter().any(|(kind, _)| *kind == InventoryKind::Block)
    }

    fn block_requests_from(&self, peer: SocketAddr) -> usize {
        self.entries.iter().filter(|&((kind, _), entry)| {
            *kind == InventoryKind::Block && entry.requested_from.contains(&peer)
        }).count()
    }
}

/// Initially request no more large bodies per peer than the response burst
/// can contain. Locator replies can advertise a longer ordered suffix.
fn block_request_window(params: &NetworkParams, policy: &DevnetPolicy) -> usize {
    let frame = params.max_block_bytes.min(policy.max_wire_payload)
        .saturating_add(super::codec::FRAME_HEADER_LENGTH);
    (policy.max_getdata_response_bytes_per_peer_burst / frame).max(1)
}

/// Picks a retry destination while preserving both availability and diversity.
/// A not-yet-asked peer wins, with outbound peers preferred. If every live peer
/// has already been asked, the bounded retry counter permits revisiting an
/// outbound peer (or the sole inbound peer) instead of stranding IBD.
fn select_retry_peer<'a, T>(
    peers: &'a [(SocketAddr, T, bool)],
    requested_from: &BTreeSet<SocketAddr>,
) -> Option<&'a (SocketAddr, T, bool)> {
    peers
        .iter()
        .filter(|(address, _, _)| !requested_from.contains(address))
        .find(|(_, _, inbound)| !*inbound)
        .or_else(|| {
            peers
                .iter()
                .find(|(address, _, _)| !requested_from.contains(address))
        })
        .or_else(|| peers.iter().find(|(_, _, inbound)| !*inbound))
        .or_else(|| peers.first())
}

struct NodeInner {
    node_id: u64,
    local_listen: SocketAddr,
    params: NetworkParams,
    policy: DevnetPolicy,
    store: Option<Arc<ChainStore>>,
    /// Recoverable proof index, never an input to canonical validation.
    live_index: std::sync::Mutex<Option<crate::authenticated_utxo::AuthenticatedUtxoIndex>>,
    history_index: std::sync::Mutex<Option<crate::authenticated_history::DomainMembershipIndex>>,
    #[cfg(feature = "r42-shadow")]
    shadow: std::sync::Mutex<Option<crate::shadow_membership::ShadowMembership>>,
    db_path: Option<PathBuf>,
    started_at: Instant,
    /// Live node-owned background tasks, awaited by `shutdown_and_wait`.
    tasks: Arc<TaskTracker>,
    /// Snapshot-ownership barrier. Validators and bounded serving snapshots
    /// hold a read permit; every authoritative mutation holds the write permit.
    /// This preserves one mutable `NodeState` and makes uniqueness explicit
    /// instead of asking `Arc::make_mut` to deep-clone it under overlap.
    state_ownership: Arc<RwLock<()>>,
    state: Mutex<Arc<NodeState>>,
    /// Bounded best-effort inventory deduplication. This is relay bookkeeping,
    /// never an input to block acceptance and never part of authoritative
    /// state, so it has its own synchronization boundary and cannot defer a
    /// validation snapshot installation.
    inventory_requests: Mutex<RecentInventoryRequests>,
    mining_enabled: bool,
    mining_jobs: Arc<Semaphore>,
    /// Derived proof reads can outlive cancelled RPC joiners. Their own
    /// worker-held budget prevents successive timeouts queuing unbounded I/O.
    proof_jobs: Arc<Semaphore>,
    block_validation_jobs: Arc<Semaphore>,
    /// Upper bound on general validation workers that side candidates may
    /// occupy at once. It is `max(1, max_block_validation_jobs - 1)`, so a
    /// deep-side-branch flood can never take the last worker a canonical tip
    /// extension needs.
    side_branch_validation_jobs: Arc<Semaphore>,
    /// Single-entry accelerator for a losing deep branch's validated chain.
    validated_branches: Arc<ValidatedBranchCache>,
    /// Bounded decoded-body cache for durable side history. It is never an
    /// authority and eviction only forces an exact-hash storage re-read.
    side_body_cache: Arc<SideBodyCache>,
    /// Bounds concurrent blocking reads of archived side bodies.
    side_read_jobs: Arc<Semaphore>,
    outbound_bytes: Arc<Semaphore>,
    /// Aggregate GetData serving work budget shared by every peer.
    getdata_total_budget: Mutex<TokenBucket>,
    /// Aggregate exact encoded response-byte budget for GetData. The bounded
    /// outbound queue limits retained bytes, while this bucket limits the rate
    /// at which cooperative readers can consume serving bandwidth and encode
    /// large objects.
    getdata_response_bytes_total_budget: Mutex<TokenBucket>,
    /// Aggregate GetBlocks work budget shared by every peer connection.
    getblocks_total_budget: Mutex<TokenBucket>,
    /// Aggregate transaction-submission work budget shared by every peer.
    transaction_total_budget: Mutex<TokenBucket>,
    /// Aggregate block-submission byte budget shared by every peer.
    block_total_budget: Mutex<TokenBucket>,
    peers: Mutex<BTreeMap<SocketAddr, PeerConnection>>,
    inbound_handshakes: Arc<Semaphore>,
    inbound_rejections: RejectionCounters,
    /// MAINNET holds this allowance through handshake and insertion. Other
    /// networks retain their original combined per-IP lifetime limit.
    inbound_sources: Arc<std::sync::Mutex<BTreeMap<IpAddr, usize>>>,
    discouraged: Mutex<BTreeMap<IpAddr, DiscouragedPeer>>,
    /// IP-level handshake-failure counters. A single failed or stalled
    /// handshake from one connection must not exclude every honest peer behind
    /// a shared NAT address. Malformed established frames remain a direct
    /// discouragement, as before.
    handshake_failures: Mutex<BTreeMap<IpAddr, IpFaultEntry>>,
    remote_logs: Mutex<RemoteLogLimiter>,
    /// Learned, non-authoritative peer addresses. Never consulted by consensus.
    peer_book: Mutex<AddressBook>,
    peer_book_path: Option<PathBuf>,
    discovery_enabled: bool,
    dht_enabled: bool,
    peer_exchange_enabled: bool,
    outbound_only: bool,
    connection_diversity: bool,
    require_sync_for_mining: bool,
    atlas: Mutex<Atlas>,
    dht_jobs: Arc<Semaphore>,
    dht_lookup_jobs: Arc<Semaphore>,
    dht_lookup_requests: Arc<Semaphore>,
    discovery_wake: tokio::sync::Notify,
    dht_wake: tokio::sync::Notify,
    dns_seed_resolver: DnsSeedResolver,
    local_announce: Option<SocketAddr>,
    outbound: Mutex<OutboundManagerState>,
    /// Outbound addresses whose handshake identified an already-connected
    /// node. While that node_id remains live, redialing the address would only
    /// create a duplicate session and churn.
    duplicate_routes: Mutex<BTreeMap<SocketAddr, u64>>,
    dial_wake: Arc<tokio::sync::Notify>,
    /// Addresses queued for bounded gossip to capable peers.
    gossip_addresses: Mutex<Vec<PeerAddress>>,
    network_isolated: AtomicU8,
    /// Incremented whenever the set of peers that should be disconnected may
    /// have changed. Connections re-check their own address rather than being
    /// aborted from another task.
    disconnect_epoch: watch::Sender<u64>,
    /// One-shot disconnect requests by exact connected address.
    manual_disconnects: Mutex<BTreeSet<SocketAddr>>,
    pending_requests: Mutex<PendingObjectRequests>,
    shutdown: watch::Sender<bool>,
    /// Fail-stop boundary for a panic or error after a durable commit may have
    /// started but before authoritative memory is known to be installed.
    write_safety: AtomicU8,
    reorganization_count: AtomicU64,
    #[cfg(test)]
    block_validation_delay_millis: AtomicU64,
    /// Test-only delay after the mining template takes its immutable snapshot,
    /// proving that template construction is covered by the ownership barrier.
    #[cfg(test)]
    mining_template_delay_millis: AtomicU64,
    #[cfg(test)]
    mining_template_gate: std::sync::Mutex<Option<tokio::sync::oneshot::Receiver<()>>>,
    #[cfg(test)]
    mining_template_gates_entered: AtomicU64,
    /// Test-only one-shot rendezvous: when armed, the next block-validation
    /// worker parks before validating until the paired sender fires or drops.
    #[cfg(test)]
    block_validation_gate: std::sync::Mutex<Option<tokio::sync::oneshot::Receiver<()>>>,
    #[cfg(test)]
    block_validation_gates_entered: AtomicU64,
    /// Test-only count of peer blocks deferred because validation capacity or
    /// the candidate revision was temporarily unavailable.
    #[cfg(test)]
    block_validation_deferrals: AtomicU64,
    /// Test-only count of locally mined candidates that reached the
    /// validation-capacity acquisition.
    #[cfg(test)]
    mining_capacity_waits: AtomicU64,
    /// Test-only controlled slow-storage delay applied inside the durable
    /// commit worker. It runs with the state mutex released, exactly where a
    /// slow redb transaction would.
    #[cfg(test)]
    persist_delay_millis: AtomicU64,
    /// Test-only one-shot rendezvous consumed after a successful durable
    /// commit and before authoritative installation.
    #[cfg(test)]
    commit_gate: std::sync::Mutex<Option<tokio::sync::oneshot::Receiver<()>>>,
    #[cfg(test)]
    commit_gates_entered: AtomicU64,
    /// Test-only one-shot rendezvous consumed immediately before a checkpoint
    /// publication attempt inside the commit worker.
    #[cfg(test)]
    checkpoint_gate: std::sync::Mutex<Option<tokio::sync::oneshot::Receiver<()>>>,
    #[cfg(test)]
    checkpoint_gates_entered: AtomicU64,
    /// Test-only deterministic panic boundary inside the commit worker.
    #[cfg(test)]
    commit_panic_boundary: AtomicU8,
    /// Test-only count of entries into the controlled slow-storage delay.
    #[cfg(test)]
    persist_delays_entered: AtomicU64,
    /// Test-only Phase 9B acceptance-cost counters. They are never compiled
    /// into either node binary and never influence validation.
    #[cfg(test)]
    validation_cost: ValidationCostCounters,
}

/// Test-only Phase 9B acceptance-cost instrumentation.
///
/// The counters split an incoming-block acceptance into its acquisition,
/// worker-setup, validation, and installation phases, and count how many
/// historical blocks, UTXO entries, and block-index entries the worker had to
/// duplicate. The snapshot-scaling brief requires direct counters rather than
/// inferred timings, because repeated deep copies and repeated set traversals
/// are otherwise hard to separate.
#[cfg(test)]
#[derive(Default)]
struct ValidationCostCounters {
    invocations: AtomicU64,
    snapshot_nanos: AtomicU64,
    worker_setup_nanos: AtomicU64,
    validation_nanos: AtomicU64,
    install_nanos: AtomicU64,
    copied_history_blocks: AtomicU64,
    copied_utxo_entries: AtomicU64,
    copied_index_blocks: AtomicU64,
    /// Time the authoritative state mutex was actually held on the acceptance
    /// path, and how many times it was acquired there.
    state_lock_nanos: AtomicU64,
    state_lock_wait_nanos: AtomicU64,
    ownership_wait_nanos: AtomicU64,
    /// Time the snapshot-ownership write permit is actually held by the
    /// installation worker, which now spans the durable commit.
    ownership_hold_nanos: AtomicU64,
    ownership_hold_max_nanos: AtomicU64,
    state_lock_acquisitions: AtomicU64,
    /// Durable database transaction time. R3 runs it outside the state mutex.
    persist_nanos: AtomicU64,
    /// Durable write transactions issued. An acceptance that changes nothing
    /// must not increase this.
    persist_transactions: AtomicU64,
    /// Deep `NodeState::clone` operations observed by the baseline while
    /// another owner retained an immutable snapshot. The corrected ownership
    /// boundary keeps these at zero.
    whole_state_clones: AtomicU64,
    whole_state_history_blocks: AtomicU64,
    whole_state_utxo_entries: AtomicU64,
    whole_state_index_blocks: AtomicU64,
    whole_state_orphan_bytes: AtomicU64,
    whole_state_mempool_entries: AtomicU64,
    state_mutations: AtomicU64,
    state_mutation_max_owners: AtomicU64,
    /// Orphan bytes materialized by the worker's candidate-local state.
    worker_orphan_bytes: AtomicU64,
    snapshot_lifetime_nanos: AtomicU64,
    snapshot_lifetime_max_nanos: AtomicU64,
    stale_revision_retries: AtomicU64,
    install_attempts: AtomicU64,
}

/// Immutable reading of [`ValidationCostCounters`].
#[cfg(test)]
#[derive(Clone, Copy, Debug, Default)]
struct ValidationCostReport {
    invocations: u64,
    snapshot_nanos: u64,
    worker_setup_nanos: u64,
    validation_nanos: u64,
    install_nanos: u64,
    copied_history_blocks: u64,
    copied_utxo_entries: u64,
    copied_index_blocks: u64,
    state_lock_nanos: u64,
    state_lock_wait_nanos: u64,
    ownership_wait_nanos: u64,
    ownership_hold_nanos: u64,
    ownership_hold_max_nanos: u64,
    state_lock_acquisitions: u64,
    persist_nanos: u64,
    persist_transactions: u64,
    whole_state_clones: u64,
    whole_state_history_blocks: u64,
    whole_state_utxo_entries: u64,
    whole_state_index_blocks: u64,
    whole_state_orphan_bytes: u64,
    whole_state_mempool_entries: u64,
    state_mutations: u64,
    state_mutation_max_owners: u64,
    worker_orphan_bytes: u64,
    snapshot_lifetime_nanos: u64,
    snapshot_lifetime_max_nanos: u64,
    stale_revision_retries: u64,
    install_attempts: u64,
}

#[cfg(test)]
impl ValidationCostCounters {
    fn reset(&self) {
        for counter in [
            &self.invocations,
            &self.snapshot_nanos,
            &self.worker_setup_nanos,
            &self.validation_nanos,
            &self.install_nanos,
            &self.copied_history_blocks,
            &self.copied_utxo_entries,
            &self.copied_index_blocks,
            &self.state_lock_nanos,
            &self.state_lock_wait_nanos,
            &self.ownership_wait_nanos,
            &self.ownership_hold_nanos,
            &self.ownership_hold_max_nanos,
            &self.state_lock_acquisitions,
            &self.persist_nanos,
            &self.persist_transactions,
            &self.whole_state_clones,
            &self.whole_state_history_blocks,
            &self.whole_state_utxo_entries,
            &self.whole_state_index_blocks,
            &self.whole_state_orphan_bytes,
            &self.whole_state_mempool_entries,
            &self.state_mutations,
            &self.state_mutation_max_owners,
            &self.worker_orphan_bytes,
            &self.snapshot_lifetime_nanos,
            &self.snapshot_lifetime_max_nanos,
            &self.stale_revision_retries,
            &self.install_attempts,
        ] {
            counter.store(0, Ordering::Relaxed);
        }
    }

    fn add(counter: &AtomicU64, nanos: Duration) {
        let nanos = u64::try_from(nanos.as_nanos()).unwrap_or(u64::MAX);
        counter.fetch_add(nanos, Ordering::Relaxed);
    }

    fn record_setup(&self, elapsed: Duration) {
        Self::add(&self.worker_setup_nanos, elapsed);
    }

    /// Records how much a completed validation had to *materialize in its own
    /// storage* rather than borrow from the snapshot: historical blocks it
    /// cloned, chainstate entries it held locally, and served-index entries it
    /// added. Every field is read from the candidate's real structures, so a
    /// design that stopped eliminating copies would show up here.
    fn record_materialized(
        &self,
        history_blocks: u64,
        utxo_entries: u64,
        index_blocks: u64,
        orphan_bytes: u64,
    ) {
        self.copied_history_blocks
            .fetch_add(history_blocks, Ordering::Relaxed);
        self.copied_utxo_entries
            .fetch_add(utxo_entries, Ordering::Relaxed);
        self.copied_index_blocks
            .fetch_add(index_blocks, Ordering::Relaxed);
        self.worker_orphan_bytes
            .fetch_add(orphan_bytes, Ordering::Relaxed);
    }

    fn record_whole_state_clone(&self, state: &NodeState) {
        self.whole_state_clones.fetch_add(1, Ordering::Relaxed);
        self.whole_state_history_blocks
            .fetch_add(state.chain.blocks().len() as u64, Ordering::Relaxed);
        self.whole_state_utxo_entries
            .fetch_add(state.chain.utxos().len() as u64, Ordering::Relaxed);
        self.whole_state_index_blocks
            .fetch_add(state.block_index.len() as u64, Ordering::Relaxed);
        self.whole_state_orphan_bytes
            .fetch_add(state.orphans.total_bytes() as u64, Ordering::Relaxed);
        self.whole_state_mempool_entries
            .fetch_add(state.mempool.len() as u64, Ordering::Relaxed);
    }

    fn record_snapshot_lifetime(&self, elapsed: Duration) {
        let nanos = u64::try_from(elapsed.as_nanos()).unwrap_or(u64::MAX);
        self.snapshot_lifetime_nanos
            .fetch_add(nanos, Ordering::Relaxed);
        self.snapshot_lifetime_max_nanos
            .fetch_max(nanos, Ordering::Relaxed);
    }

    /// Records one acquisition of the authoritative state mutex and how long it
    /// was held. Durable persistence and authoritative installation both happen
    /// inside that window, so this is the node's real lock-contention cost for
    /// one incoming block.
    fn record_lock_hold(&self, elapsed: Duration) {
        Self::add(&self.state_lock_nanos, elapsed);
        self.state_lock_acquisitions.fetch_add(1, Ordering::Relaxed);
    }

    fn record_lock_wait(&self, elapsed: Duration) {
        Self::add(&self.state_lock_wait_nanos, elapsed);
    }

    fn record_ownership_wait(&self, elapsed: Duration) {
        Self::add(&self.ownership_wait_nanos, elapsed);
    }

    fn record_ownership_hold(&self, elapsed: Duration) {
        Self::add(&self.ownership_hold_nanos, elapsed);
        let nanos = u64::try_from(elapsed.as_nanos()).unwrap_or(u64::MAX);
        self.ownership_hold_max_nanos
            .fetch_max(nanos, Ordering::Relaxed);
    }

    /// Records the durable transaction that makes an accepted block restartable.
    fn record_persist(&self, elapsed: Duration) {
        Self::add(&self.persist_nanos, elapsed);
        self.persist_transactions.fetch_add(1, Ordering::Relaxed);
    }

    fn report(&self) -> ValidationCostReport {
        ValidationCostReport {
            invocations: self.invocations.load(Ordering::Relaxed),
            snapshot_nanos: self.snapshot_nanos.load(Ordering::Relaxed),
            worker_setup_nanos: self.worker_setup_nanos.load(Ordering::Relaxed),
            validation_nanos: self.validation_nanos.load(Ordering::Relaxed),
            install_nanos: self.install_nanos.load(Ordering::Relaxed),
            copied_history_blocks: self.copied_history_blocks.load(Ordering::Relaxed),
            copied_utxo_entries: self.copied_utxo_entries.load(Ordering::Relaxed),
            copied_index_blocks: self.copied_index_blocks.load(Ordering::Relaxed),
            state_lock_nanos: self.state_lock_nanos.load(Ordering::Relaxed),
            state_lock_wait_nanos: self.state_lock_wait_nanos.load(Ordering::Relaxed),
            ownership_wait_nanos: self.ownership_wait_nanos.load(Ordering::Relaxed),
            ownership_hold_nanos: self.ownership_hold_nanos.load(Ordering::Relaxed),
            ownership_hold_max_nanos: self.ownership_hold_max_nanos.load(Ordering::Relaxed),
            state_lock_acquisitions: self.state_lock_acquisitions.load(Ordering::Relaxed),
            persist_nanos: self.persist_nanos.load(Ordering::Relaxed),
            persist_transactions: self.persist_transactions.load(Ordering::Relaxed),
            whole_state_clones: self.whole_state_clones.load(Ordering::Relaxed),
            whole_state_history_blocks: self.whole_state_history_blocks.load(Ordering::Relaxed),
            whole_state_utxo_entries: self.whole_state_utxo_entries.load(Ordering::Relaxed),
            whole_state_index_blocks: self.whole_state_index_blocks.load(Ordering::Relaxed),
            whole_state_orphan_bytes: self.whole_state_orphan_bytes.load(Ordering::Relaxed),
            whole_state_mempool_entries: self.whole_state_mempool_entries.load(Ordering::Relaxed),
            state_mutations: self.state_mutations.load(Ordering::Relaxed),
            state_mutation_max_owners: self.state_mutation_max_owners.load(Ordering::Relaxed),
            worker_orphan_bytes: self.worker_orphan_bytes.load(Ordering::Relaxed),
            snapshot_lifetime_nanos: self.snapshot_lifetime_nanos.load(Ordering::Relaxed),
            snapshot_lifetime_max_nanos: self.snapshot_lifetime_max_nanos.load(Ordering::Relaxed),
            stale_revision_retries: self.stale_revision_retries.load(Ordering::Relaxed),
            install_attempts: self.install_attempts.load(Ordering::Relaxed),
        }
    }
}

/// Test-instrumented authoritative mutation boundary. The ownership write
/// permit must make the `Arc` unique; unlike `Arc::make_mut`, failure is loud
/// and can never silently turn overlap into a deep `NodeState` clone.
#[cfg_attr(not(test), allow(unused_variables))]
fn state_for_write<'a>(inner: &NodeInner, state: &'a mut Arc<NodeState>) -> &'a mut NodeState {
    #[cfg(test)]
    {
        let owners = Arc::strong_count(state) as u64;
        inner
            .validation_cost
            .state_mutations
            .fetch_add(1, Ordering::Relaxed);
        inner
            .validation_cost
            .state_mutation_max_owners
            .fetch_max(owners, Ordering::Relaxed);
        if owners > 1 {
            inner.validation_cost.record_whole_state_clone(state);
        }
    }
    Arc::get_mut(state).expect("state ownership write permit excludes immutable snapshots")
}

/// Phase 9B acceptance-cost instrumentation accessors. They exist only for the
/// acceptance-cost harness and the regressions that assert copy elimination.
#[cfg(test)]
impl NodeHandle {
    fn reset_validation_cost(&self) {
        self.inner.validation_cost.reset();
    }

    fn validation_cost(&self) -> ValidationCostReport {
        self.inner.validation_cost.report()
    }
}

impl From<OutboundQueueError> for NodeError {
    fn from(error: OutboundQueueError) -> Self {
        match error {
            OutboundQueueError::Frame(error) => Self::Frame(error),
            OutboundQueueError::PeerBudget
            | OutboundQueueError::TotalBudget
            | OutboundQueueError::QueueClosedOrFull => Self::OutboundBackpressure,
            OutboundQueueError::ProgressTimeout => Self::OutboundProgressTimeout,
        }
    }
}

/// Compact membership for retained non-active blocks.
///
/// Bodies stay authoritative in the durable block table. In a storeless node
/// there is no other durable owner, so the same index retains the bodies as the
/// supported in-memory fallback. The set itself is one 32-byte key per accepted
/// side block; startup reconstructs it from the database key set without
/// decoding any body.
#[derive(Clone)]
struct SideBlockIndex {
    hashes: BTreeSet<Hash256>,
    resident_bodies: Option<BTreeMap<Hash256, Block>>,
}

impl Default for SideBlockIndex {
    fn default() -> Self {
        Self::new(false)
    }
}

impl SideBlockIndex {
    fn new(retain_bodies: bool) -> Self {
        Self {
            hashes: BTreeSet::new(),
            resident_bodies: retain_bodies.then(BTreeMap::new),
        }
    }

    fn from_hashes(hashes: impl IntoIterator<Item = Hash256>, retain_bodies: bool) -> Self {
        let mut index = Self::new(retain_bodies);
        index.hashes.extend(hashes);
        index
    }

    fn insert_block(&mut self, block: &Block) {
        let hash = block.hash();
        self.hashes.insert(hash);
        if let Some(bodies) = self.resident_bodies.as_mut() {
            bodies.insert(hash, block.clone());
        }
    }

    fn contains_key(&self, hash: &Hash256) -> bool {
        self.hashes.contains(hash)
    }

    fn resident_block(&self, hash: &Hash256) -> Option<&Block> {
        self.resident_bodies.as_ref()?.get(hash)
    }

    fn remove(&mut self, hash: &Hash256) {
        self.hashes.remove(hash);
        if let Some(bodies) = self.resident_bodies.as_mut() {
            bodies.remove(hash);
        }
    }

    fn len(&self) -> usize {
        self.hashes.len()
    }

    #[cfg(test)]
    fn is_empty(&self) -> bool {
        self.hashes.is_empty()
    }

    #[cfg(test)]
    fn keys(&self) -> impl Iterator<Item = &Hash256> {
        self.hashes.iter()
    }

    fn resident_transaction(&self, id: Hash256) -> Option<Transaction> {
        self.resident_bodies
            .as_ref()?
            .values()
            .flat_map(|block| &block.transactions)
            .find(|transaction| transaction.txid() == id)
            .cloned()
    }
}

/// One authenticated side-body copy retained for reuse.
struct CachedSideBody {
    block: Arc<Block>,
    encoded_size: usize,
}

#[derive(Default)]
struct SideBodyCacheInner {
    entries: BTreeMap<Hash256, CachedSideBody>,
    order: VecDeque<Hash256>,
    bytes: usize,
    transactions: BTreeMap<Hash256, Hash256>,
    transaction_order: VecDeque<Hash256>,
}

/// Bounded, non-authoritative cache for decoded side bodies.
///
/// Admission is by exact authenticated hash. Eviction is FIFO and changes only
/// how quickly a body can be re-read from durable storage; it never changes
/// consensus validity or branch availability.
struct SideBodyCache {
    max_bytes: usize,
    max_transactions: usize,
    inner: std::sync::Mutex<SideBodyCacheInner>,
}

impl SideBodyCache {
    fn new(max_bytes: usize, max_transactions: usize) -> Self {
        Self {
            max_bytes,
            max_transactions,
            inner: std::sync::Mutex::new(SideBodyCacheInner::default()),
        }
    }

    fn get(&self, hash: &Hash256) -> Option<Arc<Block>> {
        let inner = self.inner.lock().expect("side body cache mutex poisoned");
        inner
            .entries
            .get(hash)
            .map(|entry| Arc::clone(&entry.block))
    }

    fn transaction_block(&self, id: &Hash256) -> Option<Hash256> {
        let inner = self.inner.lock().expect("side body cache mutex poisoned");
        inner.transactions.get(id).copied()
    }

    fn insert(&self, hash: Hash256, block: Block, encoded_size: usize) {
        if encoded_size > self.max_bytes {
            return;
        }
        let block = Arc::new(block);
        let mut inner = self.inner.lock().expect("side body cache mutex poisoned");
        if let Some(previous) = inner.entries.remove(&hash) {
            inner.bytes = inner.bytes.saturating_sub(previous.encoded_size);
            inner.order.retain(|candidate| candidate != &hash);
        }
        while inner.bytes.saturating_add(encoded_size).gt(&self.max_bytes) {
            let Some(oldest) = inner.order.pop_front() else {
                break;
            };
            if let Some(evicted) = inner.entries.remove(&oldest) {
                inner.bytes = inner.bytes.saturating_sub(evicted.encoded_size);
                Self::forget_transactions(&mut inner, &oldest, &evicted.block);
            }
        }
        for transaction in &block.transactions {
            let id = transaction.txid();
            inner.transactions.insert(id, hash);
            inner.transaction_order.push_back(id);
        }
        while inner.transactions.len() > self.max_transactions {
            let Some(oldest) = inner.transaction_order.pop_front() else {
                break;
            };
            inner.transactions.remove(&oldest);
        }
        // `forget_transactions` and repeated transaction ids can leave stale
        // order entries. Cap the order deque independently so it cannot grow
        // without bound while the lookup map stays at its own limit.
        let max_order_entries = self.max_transactions.saturating_mul(2).max(1);
        while inner.transaction_order.len() > max_order_entries {
            let Some(oldest) = inner.transaction_order.pop_front() else {
                break;
            };
            inner.transactions.remove(&oldest);
        }
        inner.bytes = inner.bytes.saturating_add(encoded_size);
        inner.order.push_back(hash);
        inner.entries.insert(
            hash,
            CachedSideBody {
                block,
                encoded_size,
            },
        );
    }

    fn forget_transactions(inner: &mut SideBodyCacheInner, hash: &Hash256, block: &Block) {
        for transaction in &block.transactions {
            let id = transaction.txid();
            if inner.transactions.get(&id) == Some(hash) {
                inner.transactions.remove(&id);
            }
        }
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.inner
            .lock()
            .expect("side body cache mutex poisoned")
            .entries
            .len()
    }

    #[cfg(test)]
    fn bytes(&self) -> usize {
        self.inner
            .lock()
            .expect("side body cache mutex poisoned")
            .bytes
    }
}

#[derive(Clone)]
struct NodeState {
    revision: u64,
    chain: Blockchain,
    mempool: Mempool,
    /// Served blocks that are not on the active chain. In a store-backed node
    /// this is compact hash membership only; bodies remain in `ChainStore` and
    /// are decoded on demand. A storeless node retains the bodies here because
    /// it has no other owner.
    block_index: SideBlockIndex,
    active_index: ActiveChainIndex,
    orphans: OrphanPool,
    /// Header-validated deep-side candidates whose branch is still behind the
    /// active chain's cumulative work. They are neither canonical nor served
    /// and are never persisted; this tier exists only so that a candidate that
    /// later overtakes the active chain can still be validated and installed.
    deferred_branches: DeferredBranches,
    recent_transactions: RecentHashes,
    recent_blocks: RecentHashes,
}

#[derive(Clone)]
struct OrphanEntry {
    block: Block,
    encoded_size: usize,
    source: Option<SocketAddr>,
}

/// Count-, byte-, and insertion-order-bounded disconnected block retention.
///
/// The hash map provides exact lookup while `order` makes eviction deterministic
/// and independent of attacker-chosen hash ordering. Encoded sizes are computed
/// once on admission and updated through this single owner, preventing separate
/// counters from drifting when an orphan is accepted, rejected, or evicted.
#[derive(Clone, Default)]
struct OrphanPool {
    entries: BTreeMap<Hash256, OrphanEntry>,
    order: VecDeque<Hash256>,
    total_bytes: usize,
}

impl OrphanPool {
    fn len(&self) -> usize {
        self.entries.len()
    }

    fn total_bytes(&self) -> usize {
        self.total_bytes
    }

    fn contains_key(&self, hash: &Hash256) -> bool {
        self.entries.contains_key(hash)
    }

    fn insert(
        &mut self,
        hash: Hash256,
        block: Block,
        encoded_size: usize,
        source: Option<SocketAddr>,
        policy: &DevnetPolicy,
    ) -> bool {
        if self.contains_key(&hash)
            || policy.max_orphan_blocks == 0
            || encoded_size > policy.max_orphan_block_bytes
            || encoded_size > policy.max_orphan_bytes
        {
            return false;
        }
        while self.len() >= policy.max_orphan_blocks
            || self.total_bytes.saturating_add(encoded_size) > policy.max_orphan_bytes
        {
            let Some(oldest) = self.order.pop_front() else {
                break;
            };
            if let Some(evicted) = self.entries.remove(&oldest) {
                self.total_bytes = self.total_bytes.saturating_sub(evicted.encoded_size);
            }
        }
        self.entries.insert(
            hash,
            OrphanEntry {
                block,
                encoded_size,
                source,
            },
        );
        self.order.push_back(hash);
        self.total_bytes = self.total_bytes.saturating_add(encoded_size);
        true
    }

    fn remove(&mut self, hash: &Hash256) -> Option<OrphanEntry> {
        let removed = self.entries.remove(hash)?;
        self.total_bytes = self.total_bytes.saturating_sub(removed.encoded_size);
        self.order.retain(|candidate| candidate != hash);
        Some(removed)
    }

    fn children_of(&self, parent: Hash256) -> Vec<(Hash256, OrphanEntry)> {
        self.order
            .iter()
            .filter_map(|hash| {
                let entry = self.entries.get(hash)?;
                (entry.block.header.previous_block_hash == parent).then(|| (*hash, entry.clone()))
            })
            .collect()
    }

    fn ready_parents(
        &self,
        active_index: &ActiveChainIndex,
        block_index: &SideBlockIndex,
        deferred: &DeferredBranches,
    ) -> Vec<Hash256> {
        let mut seen = BTreeSet::new();
        self.order
            .iter()
            .filter_map(|hash| {
                let parent = self.entries.get(hash)?.block.header.previous_block_hash;
                let known = active_index.positions.contains_key(&parent)
                    || block_index.contains_key(&parent)
                    || deferred.contains_key(&parent);
                (known && seen.insert(parent)).then_some(parent)
            })
            .collect()
    }

    fn clear_source(&mut self, source: SocketAddr) -> bool {
        let mut changed = false;
        for entry in self.entries.values_mut() {
            if entry.source == Some(source) {
                entry.source = None;
                changed = true;
            }
        }
        changed
    }
}

/// One header-validated block retained in the bounded deep-candidate tier.
///
/// The entry proves the block's own header chain, proof of work, expected
/// target, timestamp window and body structure. It does **not** prove the UTXO
/// transition or signatures of the branch; those are checked by the ordinary
/// full replay before any candidate can become canonical.
#[derive(Clone)]
struct DeferredBranchEntry {
    block: Block,
    encoded_size: usize,
    /// Total candidate-chain work through this block. Every contributing
    /// header was validated against its own parent, so this is the exact work
    /// fork choice would compare, not a peer-supplied claim.
    branch_work: WorkScore,
    /// ASERT anchor facts inherited from the branch root. `None` on legacy
    /// difficulty networks. A branch that forked below the activation anchor
    /// is never admitted here; it keeps the conservative replay path.
    anchor: Option<AsertAnchorFacts>,
    /// First deferred block of this lineage. Eviction removes the whole
    /// lineage, so a retained candidate never has a hole in its ancestry.
    root: Hash256,
}

/// Bounded, non-authoritative retention for header-validated deep candidates.
///
/// The tier is peer-controlled, so it is bounded by both candidate count and
/// encoded bytes. Eviction removes one whole lineage in first-admission order,
/// which is deterministic and can never create a candidate whose parent is
/// missing. Nothing here is persisted or served: restart deterministically
/// starts empty, and canonical installation still requires a complete
/// contextual and UTXO validation of the whole branch.
#[derive(Clone, Default)]
struct DeferredBranches {
    entries: BTreeMap<Hash256, DeferredBranchEntry>,
    /// Lineage roots in first-admission order.
    branch_order: VecDeque<Hash256>,
    /// Every retained hash belonging to each lineage root.
    branches: BTreeMap<Hash256, Vec<Hash256>>,
    total_bytes: usize,
}

impl DeferredBranches {
    fn get(&self, hash: &Hash256) -> Option<&DeferredBranchEntry> {
        self.entries.get(hash)
    }

    fn contains_key(&self, hash: &Hash256) -> bool {
        self.entries.contains_key(hash)
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.entries.len()
    }

    #[cfg(test)]
    fn total_bytes(&self) -> usize {
        self.total_bytes
    }

    /// Retains one candidate, evicting whole older lineages when necessary.
    /// Returns `false` when the entry itself is too large or the only lineage
    /// that could be evicted is the one being extended.
    fn insert(&mut self, hash: Hash256, entry: DeferredBranchEntry, policy: &DevnetPolicy) -> bool {
        if self.entries.contains_key(&hash)
            || policy.max_deferred_branch_blocks == 0
            || entry.encoded_size > policy.max_deferred_branch_block_bytes
            || entry.encoded_size > policy.max_deferred_branch_bytes
        {
            return false;
        }
        let root = entry.root;
        loop {
            let over_count = self.entries.len() >= policy.max_deferred_branch_blocks;
            let over_bytes = self.total_bytes.saturating_add(entry.encoded_size)
                > policy.max_deferred_branch_bytes;
            if !over_count && !over_bytes {
                break;
            }
            // Never evict the lineage being extended: that would leave the new
            // block without its validated ancestry.
            let Some(victim) = self
                .branch_order
                .iter()
                .copied()
                .find(|candidate| *candidate != root)
            else {
                return false;
            };
            self.evict_branch(victim);
        }
        if !self.branches.contains_key(&root) {
            self.branch_order.push_back(root);
        }
        self.branches.entry(root).or_default().push(hash);
        self.total_bytes = self.total_bytes.saturating_add(entry.encoded_size);
        self.entries.insert(hash, entry);
        true
    }

    /// Removes one retained hash. Callers removing a whole promoted lineage
    /// pass every hash; this method never leaves an empty branch bookkeeping
    /// row behind.
    fn remove(&mut self, hash: &Hash256) -> bool {
        let Some(entry) = self.entries.remove(hash) else {
            return false;
        };
        self.total_bytes = self.total_bytes.saturating_sub(entry.encoded_size);
        if let Some(hashes) = self.branches.get_mut(&entry.root) {
            hashes.retain(|candidate| candidate != hash);
            if hashes.is_empty() {
                self.branches.remove(&entry.root);
                self.branch_order.retain(|root| *root != entry.root);
            }
        }
        true
    }

    fn evict_branch(&mut self, root: Hash256) {
        if let Some(hashes) = self.branches.remove(&root) {
            for hash in hashes {
                if let Some(entry) = self.entries.remove(&hash) {
                    self.total_bytes = self.total_bytes.saturating_sub(entry.encoded_size);
                }
            }
        }
        self.branch_order.retain(|candidate| *candidate != root);
    }
}

/// The exact, already-validated effect of accepting one incoming block.
///
/// It is produced by [`BlockValidationState`] on a bounded blocking worker,
/// written durably as one store transaction, and only then applied to
/// `NodeState`. An ordinary tip extension is described by the accepted suffix
/// plus the block-scoped chainstate delta that validation computed against the
/// snapshot, so nothing proportional to the historical chain, the confirmed
/// UTXO set, or the served block index crosses that boundary. The rebuilt
/// variant exists solely for the conservative reorganization fallback, which
/// still reconstructs and re-validates a candidate branch from genesis.
struct BlockAcceptance {
    /// Accepted active-chain suffix, in order. Empty when nothing extended the
    /// active chain: a duplicate, a stored side branch, or an orphan.
    extension: Vec<Block>,
    /// Chainstate transition produced by `extension` against the snapshot's
    /// UTXO set. Unused when `rebuilt` is set, because the rebuilt chain
    /// carries its own fully re-derived chainstate.
    delta: UtxoDelta,
    /// One bounded reversible journal entry per connected block.
    undos: Vec<UtxoUndo>,
    /// Cumulative work of the resulting active chain.
    cumulative_work: WorkScore,
    /// Rebuilt active chain, when a heavier candidate replaced the active tip.
    rebuilt: Option<Blockchain>,
    /// A journal-covered branch replacement. Its prefix is already present in
    /// the authoritative chain; only this suffix and its net delta are carried.
    incremental_reorg: Option<IncrementalReorg>,
    /// Blocks to add to the served block index: every accepted block, whether
    /// or not it became part of the active chain.
    index_additions: BTreeMap<Hash256, Block>,
    /// Exact orphan pool after this acceptance, only when it changed.
    orphans: Option<OrphanPool>,
    orphan_pool_changed: bool,
    /// One header-validated candidate retained in the bounded deferred tier.
    deferred: Option<DeferredInsertion>,
    deferred_changed: bool,
    accepted: Vec<Hash256>,
}

struct DeferredInsertion {
    hash: Hash256,
    entry: DeferredBranchEntry,
}

/// Immutable parent facts copied out of a deferred entry before mutating the
/// candidate-local view.
struct DeferredParent {
    header: BlockHeader,
    root: Hash256,
    branch_work: WorkScore,
}

/// Result of the bounded header/work preflight for a deep candidate.
enum DeepPreflight {
    /// The candidate cannot yet exceed active work and was retained.
    Deferred(DeferredInsertion),
    /// The full replay must decide: either the candidate can already win or
    /// the bounded facts are unavailable.
    Replay(Block),
}

struct IncrementalReorg {
    ancestor_height: u64,
    suffix: Vec<Block>,
}

impl BlockAcceptance {
    /// Whether this acceptance changes anything that must be persisted,
    /// installed, or reported. A duplicate block changes nothing at all.
    fn changed(&self) -> bool {
        !self.accepted.is_empty() || self.orphan_pool_changed || self.deferred_changed
    }

    fn durable_changed(&self) -> bool {
        !self.accepted.is_empty()
    }

    /// Accepted blocks exactly as the block store must receive them.
    fn persisted_blocks(&self) -> Vec<Block> {
        self.accepted
            .iter()
            .filter_map(|hash| self.index_additions.get(hash))
            .cloned()
            .collect()
    }

    /// Test-only: chainstate entries this acceptance carries in its own storage
    /// instead of referencing the snapshot. A rebuilt branch carries a whole
    /// set; an ordinary extension carries only what its blocks touched.
    #[cfg(test)]
    fn utxo_footprint(&self) -> u64 {
        match &self.rebuilt {
            Some(chain) => chain.utxos().len() as u64,
            None => (self.delta.inserted_len() + self.delta.removed_len()) as u64,
        }
    }
}

/// Candidate-local validation state over one immutable node-state snapshot.
///
/// Acquiring it is an `Arc` clone of the snapshot; the view then borrows that
/// snapshot's chain, UTXO set, block index, and params. It therefore copies
/// nothing proportional to chain height, UTXO count, or index size: an ordinary
/// tip extension accumulates only the accepted suffix and the block-scoped
/// [`UtxoDelta`] its validation produced. Every mutation is recorded locally, so
/// a rejected candidate cannot reach authoritative state, and the view converts
/// into a [`BlockAcceptance`] only after validation completes, retaining the
/// revision it was taken from.
struct BlockValidationState<'a> {
    snapshot: &'a NodeState,
    /// Only the optional authorization shadow observes this signal.
    shadow_shutdown: Option<watch::Receiver<bool>>,
    /// Authenticated durable source for retained side bodies. `None` in a
    /// storeless node, whose side bodies are resident in `block_index`.
    store: Option<&'a ChainStore>,
    /// Bounded accelerator shared by serving and validation. It is never an
    /// authority; a miss falls through to the exact-hash store read.
    side_body_cache: Option<&'a SideBodyCache>,
    /// Chainstate effects of the accepted suffix, read through the snapshot.
    overlay: UtxoOverlay<'a>,
    /// Active-chain suffix accepted on top of the snapshot's chain.
    extension: Vec<Block>,
    extension_undos: Vec<UtxoUndo>,
    /// Cumulative work of the snapshot's tip plus `extension`, or of `rebuilt`.
    cumulative_work: WorkScore,
    /// Blocks accepted by this validation, active or not.
    index_additions: BTreeMap<Hash256, Block>,
    /// Borrowed orphan pool. Ordinary valid blocks do not mutate it and copy
    /// zero orphan bytes; orphan insertion/removal takes an owned copy only for
    /// the candidate-local transition.
    orphans: Cow<'a, OrphanPool>,
    orphan_pool_changed: bool,
    /// Set when a heavier candidate replaced the active chain wholesale.
    rebuilt: Option<Blockchain>,
    /// Shared accelerator holding a losing deep branch's already-validated
    /// chain. It is consulted only for an exact parent-hash match and never
    /// becomes authoritative state.
    validated_branches: Option<&'a ValidatedBranchCache>,
    incremental_reorg_ancestor: Option<u64>,
    /// Header-validated deep candidate retained by this validation instead of
    /// replaying history. It is applied only at the authoritative install
    /// boundary and is never part of the active or served index.
    deferred_addition: Option<DeferredInsertion>,
    accepted: Vec<Hash256>,
    missing_parents: Vec<Hash256>,
    reorganized: bool,
    /// Test-only Phase 9B measurement: historical blocks this candidate cloned
    /// into its own storage. It stays zero for an ordinary tip extension.
    #[cfg(test)]
    materialized_history_blocks: std::cell::Cell<usize>,
}

#[derive(Clone)]
struct RecentHashes {
    maximum: usize,
    order: VecDeque<Hash256>,
    values: BTreeSet<Hash256>,
}

impl RecentHashes {
    fn new(maximum: usize) -> Self {
        Self {
            maximum,
            order: VecDeque::new(),
            values: BTreeSet::new(),
        }
    }

    fn insert(&mut self, hash: Hash256) -> bool {
        if !self.values.insert(hash) {
            return false;
        }
        self.order.push_back(hash);
        while self.order.len() > self.maximum {
            if let Some(oldest) = self.order.pop_front() {
                self.values.remove(&oldest);
            }
        }
        true
    }
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
struct InventoryRequestKey {
    kind: InventoryKind,
    hash: Hash256,
    source: SocketAddr,
}

#[derive(Clone)]
struct RecentInventoryRequests {
    maximum: usize,
    order: VecDeque<InventoryRequestKey>,
    values: BTreeSet<InventoryRequestKey>,
}

impl RecentInventoryRequests {
    fn new(maximum: usize) -> Self {
        Self {
            maximum,
            order: VecDeque::new(),
            values: BTreeSet::new(),
        }
    }

    fn insert(&mut self, kind: InventoryKind, hash: Hash256, source: SocketAddr) -> bool {
        if self.maximum == 0 {
            return true;
        }
        let key = InventoryRequestKey { kind, hash, source };
        if !self.values.insert(key) {
            return false;
        }
        self.order.push_back(key);
        while self.order.len() > self.maximum {
            if let Some(oldest) = self.order.pop_front() {
                self.values.remove(&oldest);
            }
        }
        true
    }

    /// Drops every recorded request that belongs to one peer connection. The
    /// records describe request frames that were in flight on that connection;
    /// once the connection ends they can never be answered, so keeping them
    /// would permanently suppress re-requesting the same inventory after a
    /// reconnect.
    fn retain_source(&mut self, source: SocketAddr) {
        self.order.retain(|key| key.source != source);
        self.values.retain(|key| key.source != source);
    }

    fn forget_blocks(&mut self, hashes: &BTreeSet<Hash256>) {
        let keep = |key: &InventoryRequestKey| {
            key.kind != InventoryKind::Block || !hashes.contains(&key.hash)
        };
        self.order.retain(keep);
        self.values.retain(keep);
    }

    #[cfg(test)]
    fn contains(&self, kind: InventoryKind, hash: Hash256, source: SocketAddr) -> bool {
        self.values
            .contains(&InventoryRequestKey { kind, hash, source })
    }

    /// Test-only bound visibility for Phase 11E.3-Q cache measurements. Never
    /// compiled into a production build.
    #[cfg(test)]
    fn len(&self) -> usize {
        self.values.len()
    }
}

pub async fn start_node(config: NodeConfig) -> Result<NodeHandle, NodeError> {
    start_node_with_dns_seed_resolver(config, DnsSeedResolver::system()).await
}

/// Starts a node with an explicit DNS resolver. Production callers should use
/// [`start_node`]; this boundary exists so discovery qualification can use
/// deterministic responses without contacting public infrastructure.
pub async fn start_node_with_dns_seed_resolver(
    config: NodeConfig,
    dns_seed_resolver: DnsSeedResolver,
) -> Result<NodeHandle, NodeError> {
    let mut discovery = DiscoveryConfig::default();
    discovery.enabled = config.discovery_enabled;
    discovery.connection_target = config.policy.outbound_peer_target;
    discovery.peerbook_capacity = config.policy.max_known_peer_addresses.max(1);
    discovery.connect_timeout_secs = config.policy.connect_timeout.as_secs().max(1);
    // Existing library configurations retain their explicit standalone mining behavior.
    discovery.require_sync_for_mining = false;
    start_node_with_discovery_and_resolver(config, discovery, dns_seed_resolver).await
}

pub async fn start_node_with_discovery(config: NodeConfig, discovery: DiscoveryConfig) -> Result<NodeHandle, NodeError> {
    start_node_with_discovery_and_resolver(config, discovery, DnsSeedResolver::system()).await
}

/// Starts the node with an explicit layout for newly published checkpoints.
pub async fn start_node_with_checkpoint_storage(
    config: NodeConfig,
    discovery: DiscoveryConfig,
    storage: crate::storage::CheckpointStorage,
) -> Result<NodeHandle, NodeError> {
    start_configured_node(config, discovery, DnsSeedResolver::system(), storage).await
}

pub async fn start_node_with_discovery_and_resolver(config: NodeConfig, discovery: DiscoveryConfig, dns_seed_resolver: DnsSeedResolver) -> Result<NodeHandle, NodeError> {
    start_configured_node(config, discovery, dns_seed_resolver, crate::storage::CheckpointStorage::Ordinary).await
}

async fn start_configured_node(
    mut config: NodeConfig,
    discovery: DiscoveryConfig,
    dns_seed_resolver: DnsSeedResolver,
    storage: crate::storage::CheckpointStorage,
) -> Result<NodeHandle, NodeError> {
    discovery.validate().map_err(|e| NodeError::Discovery(e.to_string()))?;
    config.discovery_enabled &= discovery.enabled;
    config.policy.outbound_peer_target = discovery.connection_target.min(config.policy.max_outbound_peers);
    config.policy.max_known_peer_addresses = discovery.peerbook_capacity;
    config.policy.connect_timeout = Duration::from_secs(discovery.connect_timeout_secs);
    config.bootstrap_peers.extend(discovery.bootstrap_endpoints.clone());
    if discovery.dns_enabled { config.dns_seeds.extend(discovery.dns_seeds.clone()); } else { config.dns_seeds.clear(); }
    config.announce_address = discovery.public_endpoint.or(config.announce_address);
    // This preflight runs before storage, P2P, discovery, mining or wallet-
    // dependent services. The library boundary therefore cannot bypass the
    // MAINNET durable-storage requirement enforced by the CLI.
    crate::validate_node_config(&config)?;
    #[cfg(feature = "r42-shadow")]
    let shadow_requested = shadow_runtime_requested(&config);
    #[cfg(feature = "r42-shadow")]
    if shadow_requested {
        if config.params.network != Network::Devnet {
            return Err(NodeError::Shadow(
                crate::shadow_membership::ShadowError::InvalidActivation(
                    "MAINNET and TESTNET activation are rejected",
                ),
            ));
        }
        if config.data_dir.is_none() {
            return Err(NodeError::Shadow(
                crate::shadow_membership::ShadowError::InvalidActivation(
                    "an explicit disposable DEVNET data directory is required",
                ),
            ));
        }
    }
    let db_path = config
        .data_dir
        .as_ref()
        .map(|path| path.join("gensye.redb"));
    let store_started = crate::storage::startup_clock();
    let (store, chain, stored_side_hashes) = match &config.data_dir {
        Some(data_dir) => {
            let (store, chain, side_hashes) = ChainStore::open_for_node_indexed(
                data_dir,
                config.params.clone(),
                config.policy.clone(),
                storage,
            )?;
            (Some(Arc::new(store)), chain, side_hashes)
        }
        None => (None, Blockchain::new(config.params.clone()), Vec::new()),
    };
    crate::storage::record_startup_phase("indexed_store_total", store_started);
    let retain_side_bodies = store.is_none();
    let history_started = crate::storage::startup_clock();
    // This recoverable cache never participates in authoritative validation.
    let history_index = config
        .data_dir
        .as_ref()
        .and_then(|directory| recover_history_index(directory, &config.params, &chain));
    crate::storage::record_startup_phase("derived_history_index", history_started);
    let live_started = crate::storage::startup_clock();
    let live_index = if config.params.network == Network::Mainnet {
        let directory = config
            .data_dir
            .as_ref()
            .expect("MAINNET storage preflighted");
        let opened = crate::derived_recovery::recover_live(directory, &chain);
        match opened {
            Ok(index) => Some(index),
            Err(error) => {
                eprintln!("JANUS live UTXO proofs unavailable during recovery: {error}");
                None
            }
        }
    } else {
        None
    };
    #[cfg(feature = "r42-shadow")]
    let shadow = if shadow_requested {
        let data_dir = config
            .data_dir
            .as_ref()
            .expect("shadow activation was preflighted with a DEVNET data directory");
        match crate::shadow_membership::ShadowMembership::open_or_rebuild(
            data_dir.join("experimental-r42-shadow"),
            config.params.clone(),
            chain.utxos(),
            chain.genesis_hash(),
            chain.height(),
            chain.tip().hash(),
            0,
        ) {
            Ok(shadow) => Some(shadow),
            Err(error) => {
                eprintln!("R4.2 DEVNET shadow verifier disabled during recovery: {error}");
                None
            }
        }
    } else {
        None
    };
    crate::storage::record_startup_phase("other_derived_indexes", live_started);
    let peer_started = crate::storage::startup_clock();
    let listener = TcpListener::bind(config.p2p_listen).await?;
    let p2p_address = listener.local_addr()?;
    let peer_book_path = config
        .data_dir
        .as_ref()
        .map(|path| path.join(PEER_BOOK_FILE));
    let mut peer_book = match &peer_book_path {
        Some(path) if path.exists() => {
            match AddressBook::load(
                path,
                config.policy.max_known_peer_addresses,
                config.policy.max_known_peer_addresses_per_group,
                config.policy.peer_address_ttl,
                current_unix_seconds(),
            ) {
                Ok(book) => {
                    println!("peer database loaded: {} known address(es)", book.len());
                    book
                }
                Err(error) => {
                    // Peer hints are never authoritative. A damaged peer file
                    // must not prevent the node from opening chain storage.
                    eprintln!("peer database ignored: {error}");
                    AddressBook::new(
                        config.policy.max_known_peer_addresses,
                        config.policy.max_known_peer_addresses_per_group,
                        config.policy.peer_address_ttl,
                    )
                }
            }
        }
        _ => AddressBook::new(
            config.policy.max_known_peer_addresses,
            config.policy.max_known_peer_addresses_per_group,
            config.policy.peer_address_ttl,
        ),
    };
    // A peer database is only a cache of untrusted learned hints. Its
    // structural checksum and bounds protect loading, but the active network
    // policy remains authoritative at every admission boundary. In
    // particular, a DEVNET-era/private record must never become a MAINNET
    // dial or advertisement merely because an operator reused a data path.
    peer_book.retain(|entry| {
        acceptable_learned_address(entry.address, config.policy.allow_private_peer_addresses)
    });
    let local_announce = config
        .announce_address
        .map(crate::network::discovery::normalize_socket_addr)
        .or_else(|| (!p2p_address.ip().is_unspecified()).then_some(p2p_address))
        .filter(|address| {
            config.policy.allow_private_peer_addresses
                || crate::network::discovery::publicly_routable(address.ip())
        });
    peer_book.retain(|entry| !is_local_endpoint(entry.address, p2p_address, local_announce));
    let mut atlas = Atlas::new(discovery.clone(), &config.params, chain.genesis_hash(), config.data_dir.as_deref(), config.policy.allow_private_peer_addresses, local_announce)?;
    for peer in peer_book.records() {
        atlas.registry.admit(peer.address, "saved", peer.last_seen_unix, config.policy.peer_address_ttl.as_secs());
        if let Some(record) = atlas.registry.records.get_mut(&peer.address) {
            record.last_success = record.last_success.max(peer.last_success_unix);
            record.failures = peer.failures; record.last_attempt = peer.last_attempt_unix;
        }
    }
    if !discovery.use_saved_peers {
        atlas.registry.suppress_saved_dials();
    }
    let node_id = match config.node_id {
        Some(value) => value,
        None => {
            let mut bytes = [0_u8; 8];
            getrandom::fill(&mut bytes).map_err(NodeError::Random)?;
            u64::from_le_bytes(bytes)
        }
    };
    let active_hashes: BTreeSet<Hash256> = chain.blocks().iter().map(Block::hash).collect();
    let block_index = SideBlockIndex::from_hashes(
        stored_side_hashes
            .into_iter()
            .filter(|hash| !active_hashes.contains(hash)),
        retain_side_bodies,
    );
    let active_index = ActiveChainIndex::rebuild(chain.blocks());
    let (shutdown, _) = watch::channel(false);
    let inner = Arc::new(NodeInner {
        node_id,
        local_listen: p2p_address,
        params: config.params,
        policy: config.policy.clone(),
        store,
        live_index: std::sync::Mutex::new(live_index),
        history_index: std::sync::Mutex::new(history_index),
        #[cfg(feature = "r42-shadow")]
        shadow: std::sync::Mutex::new(shadow),
        db_path,
        started_at: Instant::now(),
        tasks: Arc::new(TaskTracker::default()),
        state_ownership: Arc::new(RwLock::new(())),
        state: Mutex::new(Arc::new(NodeState {
            revision: 0,
            chain,
            mempool: Mempool::new(),
            block_index,
            active_index,
            orphans: OrphanPool::default(),
            deferred_branches: DeferredBranches::default(),
            recent_transactions: RecentHashes::new(config.policy.max_recent_inventory),
            recent_blocks: RecentHashes::new(config.policy.max_recent_inventory),
        })),
        inventory_requests: Mutex::new(RecentInventoryRequests::new(
            config.policy.max_recent_inventory,
        )),
        mining_enabled: config.mining_enabled,
        mining_jobs: Arc::new(Semaphore::new(1)),
        proof_jobs: Arc::new(Semaphore::new(2)),
        block_validation_jobs: Arc::new(Semaphore::new(config.policy.max_block_validation_jobs)),
        side_branch_validation_jobs: Arc::new(Semaphore::new(
            config
                .policy
                .max_block_validation_jobs
                .saturating_sub(1)
                .max(1),
        )),
        validated_branches: Arc::new(ValidatedBranchCache::default()),
        side_body_cache: Arc::new(SideBodyCache::new(
            config.policy.max_side_body_cache_bytes,
            config.policy.max_side_transaction_index_entries,
        )),
        side_read_jobs: Arc::new(Semaphore::new(config.policy.max_side_read_jobs)),
        outbound_bytes: Arc::new(Semaphore::new(config.policy.max_outbound_total_bytes)),
        getdata_total_budget: Mutex::new(TokenBucket::full(
            config.policy.max_getdata_items_total_burst,
            Instant::now(),
        )),
        getdata_response_bytes_total_budget: Mutex::new(TokenBucket::full(
            config.policy.max_getdata_response_bytes_total_burst,
            Instant::now(),
        )),
        getblocks_total_budget: Mutex::new(TokenBucket::full(
            config.policy.max_getblocks_work_total_burst,
            Instant::now(),
        )),
        transaction_total_budget: Mutex::new(TokenBucket::full(
            config.policy.max_transaction_submit_work_total_burst,
            Instant::now(),
        )),
        block_total_budget: Mutex::new(TokenBucket::full(
            config.policy.max_block_submit_work_total_burst,
            Instant::now(),
        )),
        peers: Mutex::new(BTreeMap::new()),
        inbound_handshakes: Arc::new(Semaphore::new(config.policy.max_pending_inbound_handshakes)),
        inbound_sources: Arc::new(std::sync::Mutex::new(BTreeMap::new())),
        inbound_rejections: RejectionCounters::default(),
        discouraged: Mutex::new(BTreeMap::new()),
        handshake_failures: Mutex::new(BTreeMap::new()),
        remote_logs: Mutex::new(RemoteLogLimiter::new()),
        peer_book: Mutex::new(peer_book),
        peer_book_path,
        discovery_enabled: config.discovery_enabled,
        dht_enabled: discovery.enabled && discovery.dht_enabled && discovery.dht_mode != super::config::DhtMode::Disabled,
        peer_exchange_enabled: discovery.peer_exchange_enabled,
        outbound_only: discovery.outbound_only,
        connection_diversity: discovery.connection_diversity,
        require_sync_for_mining: discovery.require_sync_for_mining,
        atlas: Mutex::new(atlas),
        dht_jobs: Arc::new(Semaphore::new(discovery.dht_alpha.min(3))),
        dht_lookup_jobs: Arc::new(Semaphore::new(1)),
        dht_lookup_requests: Arc::new(Semaphore::new(dht_lookup_budget::MAX_LOOKUP_REQUESTS)),
        discovery_wake: tokio::sync::Notify::new(),
        dht_wake: tokio::sync::Notify::new(),
        dns_seed_resolver,
        local_announce,
        outbound: Mutex::new(OutboundManagerState::default()),
        duplicate_routes: Mutex::new(BTreeMap::new()),
        dial_wake: Arc::new(tokio::sync::Notify::new()),
        gossip_addresses: Mutex::new(Vec::new()),
        network_isolated: AtomicU8::new(0),
        disconnect_epoch: watch::channel(0_u64).0,
        manual_disconnects: Mutex::new(BTreeSet::new()),
        pending_requests: Mutex::new(PendingObjectRequests::default()),
        shutdown,
        write_safety: AtomicU8::new(WRITE_HEALTHY),
        reorganization_count: AtomicU64::new(0),
        #[cfg(test)]
        block_validation_delay_millis: AtomicU64::new(0),
        #[cfg(test)]
        mining_template_delay_millis: AtomicU64::new(0),
        #[cfg(test)]
        mining_template_gate: std::sync::Mutex::new(None),
        #[cfg(test)]
        mining_template_gates_entered: AtomicU64::new(0),
        #[cfg(test)]
        block_validation_gate: std::sync::Mutex::new(None),
        #[cfg(test)]
        block_validation_gates_entered: AtomicU64::new(0),
        #[cfg(test)]
        block_validation_deferrals: AtomicU64::new(0),
        #[cfg(test)]
        mining_capacity_waits: AtomicU64::new(0),
        #[cfg(test)]
        persist_delay_millis: AtomicU64::new(0),
        #[cfg(test)]
        commit_gate: std::sync::Mutex::new(None),
        #[cfg(test)]
        commit_gates_entered: AtomicU64::new(0),
        #[cfg(test)]
        checkpoint_gate: std::sync::Mutex::new(None),
        #[cfg(test)]
        checkpoint_gates_entered: AtomicU64::new(0),
        #[cfg(test)]
        commit_panic_boundary: AtomicU8::new(0),
        #[cfg(test)]
        persist_delays_entered: AtomicU64::new(0),
        #[cfg(test)]
        validation_cost: ValidationCostCounters::default(),
    });
    let handle = NodeHandle {
        inner: inner.clone(),
        p2p_address,
    };
    seed_outbound_manager(
        &inner,
        config.peers,
        config.bootstrap_peers,
        config.dns_seeds,
    )
    .await;

    let listener_inner = inner.clone();
    spawn_node_task(&inner, async move {
        listener_loop(listener, listener_inner).await
    });
    let manager_inner = inner.clone();
    spawn_node_task(
        &inner,
        async move { outbound_manager_loop(manager_inner).await },
    );
    let sources_inner = inner.clone();
    spawn_node_task(&inner, async move { atlas::sources_loop(sources_inner).await; });
    let dht_inner = inner.clone();
    spawn_node_task(&inner, async move { atlas::dht_loop(dht_inner).await; });
    crate::storage::record_startup_phase("peer_initialization", peer_started);
    Ok(handle)
}

impl NodeHandle {
    pub fn p2p_address(&self) -> SocketAddr {
        self.p2p_address
    }
    pub fn node_id(&self) -> u64 {
        self.inner.node_id
    }

    pub fn mining_enabled(&self) -> bool {
        self.inner.mining_enabled
    }

    #[cfg(test)]
    fn set_test_block_validation_delay(&self, delay: Duration) {
        self.inner.block_validation_delay_millis.store(
            delay.as_millis().try_into().unwrap_or(u64::MAX),
            Ordering::Relaxed,
        );
    }

    #[cfg(test)]
    pub(crate) fn set_test_mining_template_delay(&self, delay: Duration) {
        self.inner.mining_template_delay_millis.store(
            delay.as_millis().try_into().unwrap_or(u64::MAX),
            Ordering::Relaxed,
        );
    }

    /// Arms a one-shot rendezvous that parks the next block-validation worker
    /// before it validates until the returned sender fires or drops, letting
    /// tests hold validation deterministically in flight.
    #[cfg(test)]
    fn install_test_block_validation_gate(&self) -> tokio::sync::oneshot::Sender<()> {
        let (sender, receiver) = tokio::sync::oneshot::channel();
        self.inner
            .block_validation_gate
            .lock()
            .expect("validation gate lock poisoned")
            .replace(receiver);
        sender
    }

    #[cfg(test)]
    fn test_block_validation_gates_entered(&self) -> u64 {
        self.inner
            .block_validation_gates_entered
            .load(Ordering::Relaxed)
    }

    #[cfg(test)]
    fn test_block_validation_deferrals(&self) -> u64 {
        self.inner
            .block_validation_deferrals
            .load(Ordering::Relaxed)
    }

    #[cfg(test)]
    fn test_mining_capacity_waits(&self) -> u64 {
        self.inner.mining_capacity_waits.load(Ordering::Relaxed)
    }

    /// Test-only: delays the durable commit worker before it starts its redb
    /// transaction, modelling slow storage without touching the schema.
    #[cfg(test)]
    fn set_test_persist_delay(&self, delay: Duration) {
        self.inner.persist_delay_millis.store(
            delay.as_millis().try_into().unwrap_or(u64::MAX),
            Ordering::Relaxed,
        );
    }

    /// Arms a one-shot rendezvous that parks the durable commit worker after a
    /// successful commit and before installation until the returned sender
    /// fires or drops. Tests can therefore probe the exact window in which a
    /// cancellation must not abandon a committed block.
    #[cfg(test)]
    fn install_test_commit_gate(&self) -> tokio::sync::oneshot::Sender<()> {
        let (sender, receiver) = tokio::sync::oneshot::channel();
        self.inner
            .commit_gate
            .lock()
            .expect("commit gate lock poisoned")
            .replace(receiver);
        sender
    }

    #[cfg(test)]
    fn test_commit_gates_entered(&self) -> u64 {
        self.inner.commit_gates_entered.load(Ordering::Relaxed)
    }

    /// Arms a one-shot rendezvous that parks the durable commit worker
    /// immediately before it attempts checkpoint publication until the
    /// returned sender fires or drops.
    #[cfg(test)]
    fn install_test_checkpoint_gate(&self) -> tokio::sync::oneshot::Sender<()> {
        let (sender, receiver) = tokio::sync::oneshot::channel();
        self.inner
            .checkpoint_gate
            .lock()
            .expect("checkpoint gate lock poisoned")
            .replace(receiver);
        sender
    }

    #[cfg(test)]
    fn test_checkpoint_gates_entered(&self) -> u64 {
        self.inner.checkpoint_gates_entered.load(Ordering::Relaxed)
    }

    #[cfg(test)]
    fn inject_test_commit_panic(&self, boundary: u8) {
        self.inner
            .commit_panic_boundary
            .store(boundary, Ordering::SeqCst);
    }

    #[cfg(test)]
    fn test_persist_delays_entered(&self) -> u64 {
        self.inner.persist_delays_entered.load(Ordering::Relaxed)
    }

    pub fn params(&self) -> &NetworkParams {
        &self.inner.params
    }

    pub(crate) fn policy(&self) -> &DevnetPolicy {
        &self.inner.policy
    }

    pub async fn connect(&self, address: SocketAddr) {
        self.add_peer(address).await;
    }

    /// Adds an explicit operator peer and wakes the outbound manager. The
    /// address is not subject to address-book expiry. Invalid/self addresses
    /// are ignored.
    pub async fn add_peer(&self, address: SocketAddr) {
        let address = crate::network::discovery::normalize_socket_addr(address);
        if address.port() == 0
            || address.ip().is_unspecified()
            || address.ip().is_multicast()
            || self.inner.is_local_endpoint(address)
        {
            return;
        }
        {
            let mut state = self.inner.outbound.lock().await;
            match state.operator.get_mut(&address) {
                Some(peer) => {
                    peer.permanent = true;
                    peer.next_attempt = None;
                }
                None => {
                    state.operator.insert(
                        address,
                        OperatorPeer {
                            failures: 0,
                            next_attempt: None,
                            permanent: true,
                        },
                    );
                }
            }
        }
        self.inner.atlas.lock().await.registry.pin(address, current_unix_seconds());
        request_dial_wake(&self.inner);
    }

    /// One-shot disconnect of an existing connection. Operator peers may be
    /// redialed by the manager; use [`Self::set_network_isolated`] for a
    /// qualification partition.
    pub async fn disconnect_peer(&self, address: SocketAddr) {
        self.inner.manual_disconnects.lock().await.insert(address);
        let next = self.inner.disconnect_epoch.borrow().wrapping_add(1);
        self.inner.disconnect_epoch.send_replace(next);
        request_dial_wake(&self.inner);
    }

    /// Qualification/operator network partition control. While isolated, the
    /// node keeps explicitly configured operator connections but refuses new
    /// inbound sessions and drops learned-address connections. Consensus is
    /// untouched.
    pub async fn set_network_isolated(&self, isolated: bool) {
        self.inner
            .network_isolated
            .store(u8::from(isolated), Ordering::Release);
        if isolated {
            // Cut every current session. The outbound manager will redial only
            // explicit operator edges, which rebuild intra-group connectivity
            // without permitting a learned or bootstrap-derived cross link.
            let addresses = self
                .inner
                .peers
                .lock()
                .await
                .keys()
                .copied()
                .collect::<Vec<_>>();
            self.inner.manual_disconnects.lock().await.extend(addresses);
        }
        let next = self.inner.disconnect_epoch.borrow().wrapping_add(1);
        self.inner.disconnect_epoch.send_replace(next);
        request_dial_wake(&self.inner);
        println!(
            "network isolation {}",
            if isolated { "enabled" } else { "disabled" }
        );
    }

    pub fn discovery_enabled(&self) -> bool {
        self.inner.discovery_enabled
    }

    pub async fn known_peers(&self) -> Vec<KnownPeer> {
        self.inner.peer_book.lock().await.records()
    }

    pub async fn network_info(&self) -> NetworkInfo {
        let now_unix = current_unix_seconds();
        let (known, eligible) = {
            let book = self.inner.peer_book.lock().await;
            (book.len(), book.eligible(now_unix).len())
        };
        let peers = {
            let peers = self.inner.peers.lock().await;
            peers.values().map(|peer| peer.info.inbound).fold(
                (0, 0),
                |(inbound, outbound), is_inbound| {
                    if is_inbound {
                        (inbound + 1, outbound)
                    } else {
                        (inbound, outbound + 1)
                    }
                },
            )
        };
        let outbound_connecting = self.inner.outbound.lock().await.connecting.len();
        let (pending_object_requests, retried_object_requests) = {
            let pending = self.inner.pending_requests.lock().await;
            (pending.len(), pending.retries_sent)
        };
        NetworkInfo {
            inbound_peers: peers.0,
            outbound_peers: peers.1,
            known_peer_addresses: known,
            eligible_peer_addresses: eligible,
            outbound_connecting,
            outbound_target: self
                .inner
                .policy
                .outbound_peer_target
                .min(self.inner.policy.max_outbound_peers),
            pending_object_requests,
            retried_object_requests,
            discovery_enabled: self.inner.discovery_enabled,
            network_isolated: self.inner.network_isolated.load(Ordering::Acquire) != 0,
            peer_book_path: self.inner.peer_book_path.clone(),
        }
    }

    /// Latest derived root, bound to the installed canonical tip. The caller
    /// must trust this full node: current headers do not commit this root.
    pub async fn live_utxo_commitment(
        &self,
    ) -> Result<crate::authenticated_utxo::StateCommitment, String> {
        let inner = self.inner.clone();
        let permit = inner
            .proof_jobs
            .clone()
            .try_acquire_owned()
            .map_err(|_| "proof read capacity exhausted".to_owned())?;
        let ownership = inner.state_ownership.clone().read_owned().await;
        let worker_guard = inner.tasks.register();
        tokio::task::spawn_blocking(move || {
            let _worker_guard = worker_guard;
            let _permit = permit;
            let _ownership = ownership;
            #[allow(clippy::redundant_locals)] // explicit drop order before worker registration
            let inner = inner;
            let tip = inner.state.blocking_lock().chain.tip().hash();
            let index = inner
                .live_index
                .lock()
                .map_err(|_| "live index lock poisoned".to_owned())?;
            let anchor = index
                .as_ref()
                .and_then(|index| index.current())
                .ok_or_else(|| "live UTXO proof index unavailable".to_owned())?;
            if anchor.tip != tip {
                return Err("live UTXO proof index stale".to_owned());
            }
            Ok(anchor)
        })
        .await
        .map_err(|error| error.to_string())?
    }

    /// Exact-value inclusion/absence proof for the currently installed tip.
    /// Serialized with canonical installations; stale roots are never served.
    pub async fn live_utxo_proof(
        &self,
        outpoint: crate::OutPoint,
    ) -> Result<crate::authenticated_utxo::UtxoProof, String> {
        let inner = self.inner.clone();
        let permit = inner
            .proof_jobs
            .clone()
            .try_acquire_owned()
            .map_err(|_| "proof read capacity exhausted".to_owned())?;
        let ownership = inner.state_ownership.clone().read_owned().await;
        let worker_guard = inner.tasks.register();
        tokio::task::spawn_blocking(move || {
            let _worker_guard = worker_guard;
            let _permit = permit;
            let _ownership = ownership;
            #[allow(clippy::redundant_locals)]
            let inner = inner;
            let tip = inner.state.blocking_lock().chain.tip().hash();
            let index = inner
                .live_index
                .lock()
                .map_err(|_| "live index lock poisoned".to_owned())?;
            index
                .as_ref()
                .ok_or_else(|| "live UTXO proof index unavailable".to_owned())?
                .prove(tip, &outpoint)
                .map_err(|error| error.to_string())
        })
        .await
        .map_err(|error| error.to_string())?
    }

    /// Full-node assertion of paired history roots at the installed tip.
    /// Existing headers do not authenticate these roots.
    pub async fn history_commitment(
        &self,
    ) -> Result<crate::authenticated_history::HistoryCommitment, String> {
        let inner = self.inner.clone();
        let permit = inner
            .proof_jobs
            .clone()
            .try_acquire_owned()
            .map_err(|_| "proof read capacity exhausted".to_owned())?;
        let ownership = inner.state_ownership.clone().read_owned().await;
        let worker_guard = inner.tasks.register();
        tokio::task::spawn_blocking(move || {
            let _worker_guard = worker_guard;
            let _permit = permit;
            let _ownership = ownership;
            #[allow(clippy::redundant_locals)]
            let inner = inner;
            let tip = inner.state.blocking_lock().chain.tip().hash();
            let slot = inner
                .history_index
                .lock()
                .map_err(|_| "history cache lock poisoned".to_owned())?;
            let anchor = slot
                .as_ref()
                .and_then(|index| index.current())
                .ok_or_else(|| "history cache unavailable".to_owned())?;
            if anchor.tip != tip {
                return Err("history cache stale".to_owned());
            }
            Ok(anchor)
        })
        .await
        .map_err(|error| error.to_string())?
    }

    /// Exact spent/seen membership or non-membership proof. The caller supplies
    /// the complete query; unavailable/stale caches never imply non-membership.
    pub async fn history_proof(
        &self,
        key: crate::membership::MembershipKey,
    ) -> Result<crate::authenticated_history::HistoryProof, String> {
        let inner = self.inner.clone();
        let permit = inner
            .proof_jobs
            .clone()
            .try_acquire_owned()
            .map_err(|_| "proof read capacity exhausted".to_owned())?;
        let ownership = inner.state_ownership.clone().read_owned().await;
        let worker_guard = inner.tasks.register();
        tokio::task::spawn_blocking(move || {
            let _worker_guard = worker_guard;
            let _permit = permit;
            let _ownership = ownership;
            #[allow(clippy::redundant_locals)]
            let inner = inner;
            let tip = inner.state.blocking_lock().chain.tip().hash();
            let slot = inner
                .history_index
                .lock()
                .map_err(|_| "history cache lock poisoned".to_owned())?;
            let index = slot
                .as_ref()
                .ok_or_else(|| "history cache unavailable".to_owned())?;
            if index.current().is_none_or(|anchor| anchor.tip != tip) {
                return Err("history cache stale".to_owned());
            }
            index.prove(tip, key).map_err(|error| error.to_string())
        })
        .await
        .map_err(|error| error.to_string())?
    }

    /// Proof of the last block's parent state, authenticated by its coinbase.
    pub async fn consensus_state_proof(
        &self,
        key: crate::membership::MembershipKey,
    ) -> Result<crate::consensus_state_proof::ConsensusStateProof, String> {
        let inner = self.inner.clone();
        let permit = inner
            .proof_jobs
            .clone()
            .try_acquire_owned()
            .map_err(|_| "proof read capacity exhausted".to_owned())?;
        let ownership = inner.state_ownership.clone().read_owned().await;
        let worker_guard = inner.tasks.register();
        tokio::task::spawn_blocking(move || {
            let _worker_guard = worker_guard;
            let _permit = permit;
            let _ownership = ownership;
            let state = inner.state.blocking_lock();
            let child = state.chain.tip();
            if !inner.params.state_commitment_active_at(child.header.height) {
                return Err("no active child commitment is confirmed".to_owned());
            }
            let parent = child.header.previous_block_hash;
            let undos = state
                .chain
                .undos_to_ancestor(child.header.height - 1)
                .ok_or("parent journal unavailable; reconstruct canonical chainstate")?;
            let undo = undos.first().ok_or("missing parent journal")?;
            let mut view = crate::utxo::UtxoOverlay::new(state.chain.utxos());
            view.apply_undo(undo);
            let context = crate::authenticated_utxo::IndexContext {
                network: crate::hash::double_sha256(inner.params.network_id.as_bytes()),
                consensus_profile: inner.params.commitment_profile_for_child(child.header.height),
            };
            let commitment = view
                .state_commitment(context, parent, child.header.height - 1)
                .map_err(|e| e.to_string())?;
            let (membership, value) = view.state_proof(key).map_err(|e| e.to_string())?;
            let proof = crate::consensus_state_proof::ConsensusStateProof::new(
                commitment, child, membership, value,
            )
            .map_err(str::to_owned)?;
            proof
                .verify(child.hash(), parent, key, &inner.params)
                .map_err(str::to_owned)?;
            Ok(proof)
        })
        .await
        .map_err(|e| e.to_string())?
    }

    pub async fn snapshot(&self) -> NodeSnapshot {
        let (
            height,
            best_hash,
            genesis_hash,
            cumulative_work,
            current_target,
            mempool_count,
            mempool_bytes,
            orphan_block_count,
            orphan_bytes,
        ) = {
            let state = self.inner.state.lock().await;
            (
                state.chain.height(),
                state.chain.tip().hash(),
                state.chain.genesis_hash(),
                state.chain.cumulative_work(),
                state.chain.tip().header.target,
                state.mempool.len(),
                state.mempool.total_bytes(),
                state.orphans.len(),
                state.orphans.total_bytes(),
            )
        };
        let peers = self.inner.peers.lock().await;
        let peer_count = peers.len();
        let inbound_peers = peers.values().filter(|peer| peer.info.inbound).count();
        let outbound_peers = peer_count.saturating_sub(inbound_peers);
        let full_peers = peers.values().filter(|peer| peer.info.services & SERVICE_NETWORK != 0);
        let full_peer_count = full_peers.clone().count();
        let best_advertised_peer_height = full_peers.clone().map(|peer| peer.info.reported_height).max();
        let best_known_peer_height = full_peers.filter_map(|peer| peer.info.validated_header.map(|(height, _)| height)).max();
        drop(peers);
        let fetching_blocks = self.inner.pending_requests.lock().await.has_blocks();
        let sync_status = sync_status(full_peer_count, fetching_blocks);
        let db_bytes = self
            .inner
            .db_path
            .as_ref()
            .and_then(|path| fs::metadata(path).ok())
            .map(|metadata| metadata.len());
        // Take each auxiliary lock in its own statement. Holding a temporary
        // guard inside the struct literal would keep the peer-book lock live
        // until the whole expression finishes, deadlocking the second read.
        let known_peer_addresses = {
            let book = self.inner.peer_book.lock().await;
            book.len()
        };
        let eligible_peer_addresses = {
            let book = self.inner.peer_book.lock().await;
            book.eligible(current_unix_seconds()).len()
        };
        let outbound_connecting = {
            let outbound = self.inner.outbound.lock().await;
            outbound.connecting.len()
        };
        let inbound_admission_rejections = self.inner.inbound_rejections.snapshot();
        NodeSnapshot {
            height,
            best_hash,
            genesis_hash,
            cumulative_work,
            current_target,
            current_work: target_work_score(current_target),
            peer_count,
            inbound_peers,
            outbound_peers,
            pending_inbound_handshakes: self
                .inner
                .policy
                .max_pending_inbound_handshakes
                .saturating_sub(self.inner.inbound_handshakes.available_permits()),
            known_peer_addresses,
            eligible_peer_addresses,
            outbound_connecting,
            discovery_enabled: self.inner.discovery_enabled,
            network_isolated: self.inner.network_isolated.load(Ordering::Acquire) != 0,
            inbound_per_ip_rejections: inbound_admission_rejections.source_pending
                .saturating_add(inbound_admission_rejections.source_established),
            inbound_admission_rejections,
            best_advertised_peer_height,
            best_known_peer_height,
            sync_status,
            mining_enabled: self.inner.mining_enabled,
            db_write_state: db_write_state(self.inner.write_safety.load(Ordering::Acquire)),
            reorganizations_since_start: self.inner.reorganization_count.load(Ordering::Relaxed),
            mempool_count,
            mempool_bytes,
            mempool_transaction_limit: self.inner.policy.max_mempool_transactions,
            mempool_byte_limit: self.inner.policy.max_mempool_bytes,
            orphan_block_count,
            orphan_bytes,
            orphan_byte_limit: self.inner.policy.max_orphan_bytes,
            uptime_seconds: Instant::now()
                .saturating_duration_since(self.inner.started_at)
                .as_secs(),
            db_path: self.inner.db_path.clone(),
            db_bytes,
        }
    }

    pub async fn peer_info(&self) -> Vec<PeerInfo> {
        let now = Instant::now();
        let mut peers: Vec<_> = self.inner
            .peers
            .lock()
            .await
            .iter()
            .map(|(address, peer)| PeerInfo {
                address: *address,
                inbound: peer.info.inbound,
                node_id: peer.info.node_id,
                services: peer.info.services,
                protocol_version: peer.info.protocol_version,
                reported_height: peer.info.reported_height,
                reported_best_hash: peer.info.reported_best_hash,
                validated_header: peer.info.validated_header,
                validated_block: peer.info.validated_block,
                validated_block_is_canonical: None,
                connected_seconds: now.duration_since(peer.info.connected_at).as_secs(),
                last_activity_seconds: now.duration_since(peer.info.last_activity).as_secs(),
            })
            .collect();
        let state = self.inner.state.lock().await;
        for peer in &mut peers {
            peer.validated_block_is_canonical = peer.validated_block.map(|(height, hash)| {
                state.active_index.positions.get(&hash).is_some_and(|position| {
                    u64::try_from(*position).ok() == Some(height)
                })
            });
        }
        peers
    }

    pub async fn mempool_ids(&self) -> Vec<Hash256> {
        self.inner.state.lock().await.mempool.transaction_ids()
    }

    pub async fn get_block(&self, hash: Hash256) -> Option<Block> {
        let (resident, retained) = {
            let state = self.inner.state.lock().await;
            (
                state.known_block(&hash).cloned(),
                state.block_index.contains_key(&hash),
            )
        };
        if resident.is_some() {
            return resident;
        }
        if !retained {
            return None;
        }
        read_side_block(&self.inner, hash).await.ok().flatten()
    }

    pub async fn block_hash_at_height(&self, height: u64) -> Option<Hash256> {
        self.inner
            .state
            .lock()
            .await
            .chain
            .blocks()
            .iter()
            .find(|block| block.header.height == height)
            .map(Block::hash)
    }

    pub async fn get_transaction(&self, id: Hash256) -> Option<Transaction> {
        let (resident, cached_block) = {
            let state = self.inner.state.lock().await;
            if let Some(transaction) = state.mempool.get(&id) {
                return Some(transaction.clone());
            }
            if let Some(transaction) = state.get_confirmed_transaction(id) {
                return Some(transaction.clone());
            }
            (
                state.block_index.resident_transaction(id),
                self.inner.side_body_cache.transaction_block(&id),
            )
        };
        if resident.is_some() {
            return resident;
        }
        let owner = match cached_block {
            Some(block) => block,
            None => {
                // Historically this lookup covered every retained side body.
                // The body is no longer resident, but its exact owning block
                // remains in the durable location index.
                let store = self.inner.store.clone()?;
                let permit = self
                    .inner
                    .side_read_jobs
                    .clone()
                    .acquire_owned()
                    .await
                    .ok()?;
                tokio::task::spawn_blocking(move || {
                    let _permit = permit;
                    store.transaction_block(id)
                })
                .await
                .ok()?
                .ok()??
            }
        };
        let block = read_side_block(&self.inner, owner).await.ok()??;
        block
            .transactions
            .into_iter()
            .find(|transaction| transaction.txid() == id)
    }

    pub async fn submit_transaction(&self, transaction: Transaction) -> Result<Hash256, NodeError> {
        ensure_writable(&self.inner)?;
        let id = {
            let _ownership = acquire_write_ownership(&self.inner).await?;
            let mut state = self.inner.state.lock().await;
            let state = state_for_write(&self.inner, &mut state);
            let policy = self.inner.policy.clone();
            let id = {
                let NodeState {
                    chain,
                    mempool,
                    recent_transactions,
                    ..
                } = state;
                let id = mempool.admit(transaction, chain, &policy)?;
                recent_transactions.insert(id);
                id
            };
            state.revision = state.revision.saturating_add(1);
            id
        };
        broadcast(
            &self.inner,
            Message::Inv(vec![InventoryItem {
                kind: InventoryKind::Transaction,
                hash: id,
            }]),
            None,
        )
        .await;
        println!("transaction accepted: {id}");
        Ok(id)
    }

    /// Constructs current work without retaining a job or holding the state
    /// mutex during transaction selection and consensus candidate creation.
    pub(crate) async fn mining_template(
        &self,
        recipient: Vec<u8>,
    ) -> Result<MiningTemplate, NodeError> {
        ensure_writable(&self.inner)?;
        self.ensure_discovery_mining_ready().await?;
        let job = Arc::new(
            self.inner
                .mining_jobs
                .clone()
                .try_acquire_owned()
                .map_err(|_| NodeError::MiningBusy)?,
        );
        for _ in 0..MAX_STALE_BLOCK_VALIDATION_RETRIES {
            // The immutable snapshot below is retained across template
            // construction on a blocking worker. Cover it with the same
            // snapshot-ownership read permit every other retained snapshot
            // uses; otherwise a concurrent install could take the ownership
            // write permit while this `Arc` is alive and the authoritative
            // mutation boundary would fail closed with a panic.
            let snapshot_ownership = self.inner.state_ownership.clone().read_owned().await;
            let (snapshot, revision) = {
                let state = self.inner.state.lock().await;
                (Arc::clone(&state), state.revision)
            };
            #[cfg(test)]
            let delay = self
                .inner
                .mining_template_delay_millis
                .load(Ordering::Relaxed);
            #[cfg(test)]
            let gate = self
                .inner
                .mining_template_gate
                .lock()
                .expect("template gate")
                .take();
            #[cfg(test)]
            let test_inner = self.inner.clone();
            let params = self.inner.params.clone();
            let policy = self.inner.policy.clone();
            let recipient = recipient.clone();
            let worker_job = Arc::clone(&job);
            let worker_guard = self.inner.tasks.register();
            let template = tokio::task::spawn_blocking(move || {
                // A cancelled joiner cannot stop spawn_blocking. Keep all
                // resource and ownership guards in the worker until its
                // snapshot is released, including on errors and unwinding.
                let _worker_guard = worker_guard;
                let _job = worker_job;
                let _snapshot_ownership = snapshot_ownership;
                #[allow(clippy::redundant_locals)] // snapshot must drop before its ownership guard
                let snapshot = snapshot;
                #[cfg(test)]
                #[allow(clippy::redundant_locals)]
                let test_inner = test_inner;
                #[cfg(test)]
                if let Some(gate) = gate {
                    test_inner
                        .mining_template_gates_entered
                        .fetch_add(1, Ordering::SeqCst);
                    let _ = gate.blocking_recv();
                }
                #[cfg(test)]
                if delay > 0 {
                    std::thread::sleep(Duration::from_millis(delay));
                }
                if snapshot
                    .chain
                    .tip()
                    .header
                    .timestamp
                    .checked_add(params.target_block_interval_secs)
                    .is_none()
                {
                    return Err(NodeError::IncompatiblePeer("mining timestamp overflow"));
                }
                let empty = snapshot
                    .chain
                    .prepare_mining_sizing_block(recipient.clone())
                    .map_err(|_| {
                        NodeError::IncompatiblePeer("mining template construction failed")
                    })?;
                let mut size = encoded_block_len(&empty);
                // A terminal template has no coinbase output. Reserve the
                // exact largest transition to the normal fee-claiming
                // coinbase so transaction selection cannot manufacture an
                // oversized block when a selected transaction contributes a
                // fee. The reservation is released for a truly zero-reward
                // template below.
                let terminal_coinbase_growth = if empty.transactions[0].outputs.is_empty() {
                    Transaction::coinbase(
                        empty.header.height,
                        Amount::from_base_units(1),
                        recipient.clone(),
                        b"Gensye Chain DEVNET mined block",
                    )
                    .encoded_len()
                    // The normal coinbase built above is only a sizing object.
                    // Its real counterpart also appends the 40-byte commitment.
                    .saturating_add(if params.state_commitment_active_at(empty.header.height) {
                        40
                    } else {
                        0
                    })
                    .saturating_sub(empty.transactions[0].encoded_len())
                } else {
                    0
                };
                size = size.saturating_add(terminal_coinbase_growth);
                let mut transactions = Vec::new();
                let mut transaction_fees = Vec::new();
                let mut fees = Amount::ZERO;
                // Mempool policy admits only confirmed-input transactions, so
                // the canonical UTXO set is sufficient to account for every
                // selected authorization before proof-of-work starts.  Keep
                // this aggregate bound in lockstep with UTXO block validation:
                // an individually valid ML-DSA/hybrid transaction must not
                // let a fee-ordered template exceed the consensus block
                // verification budget.
                let block_work_limit = params.max_post_quantum_inputs_per_block_at(empty.header.height);
                let mut post_quantum_verification_cost = 0_usize;
                let mut group_surcharge = 0_usize;
                for transaction in snapshot.mempool.ordered_transactions() {
                    if transactions.len() + 1
                        >= params
                            .max_block_transactions
                            .min(policy.max_block_transactions)
                    {
                        break;
                    }
                    let encoded_size = transaction.encoded_len();
                    let Some(next_size) = size
                        .checked_add(4)
                        .and_then(|value| value.checked_add(encoded_size))
                    else {
                        break;
                    };
                    let next_surcharge = group_surcharge
                        .saturating_add(crate::group::resource_surcharge(&transaction));
                    if next_size.saturating_add(next_surcharge) > params.max_block_bytes {
                        continue;
                    }
                    let transaction_post_quantum_cost = if crate::group::is_grouped(&transaction) {
                        let Ok(witness) = crate::group::Witness::decode(&transaction) else {
                            continue;
                        };
                        if witness.check_height(empty.header.height, &params).is_err() {
                            continue;
                        }
                        witness.work()
                    } else {
                        let mut transaction_post_quantum_cost = 0_usize;
                        for input in &transaction.inputs {
                            let Some(outpoint) = input.previous_output.as_ref() else {
                                continue;
                            };
                            let entry = snapshot.chain.utxos().get(outpoint).ok_or(
                                NodeError::IncompatiblePeer(
                                    "mempool transaction input is absent from canonical UTXOs",
                                ),
                            )?;
                            if entry.output.recipient.first() == Some(&PQ_RECIPIENT_TAG) {
                                let condition = PqOutputCondition::decode(&entry.output.recipient)
                                    .map_err(|_| {
                                        NodeError::IncompatiblePeer(
                                            "canonical PQ output has an invalid condition",
                                        )
                                    })?;
                                transaction_post_quantum_cost = transaction_post_quantum_cost
                                    .checked_add(condition.verification_cost())
                                    .ok_or(NodeError::IncompatiblePeer(
                                        "mining PQ verification cost overflow",
                                    ))?;
                            }
                        }
                        transaction_post_quantum_cost
                    };
                    let Some(next_post_quantum_verification_cost) =
                        post_quantum_verification_cost.checked_add(transaction_post_quantum_cost)
                    else {
                        continue;
                    };
                    if next_post_quantum_verification_cost > block_work_limit {
                        continue;
                    }
                    let id = transaction.txid();
                    let fee = snapshot
                        .mempool
                        .entry(&id)
                        .expect("ordered mempool transaction has an entry")
                        .fee;
                    fees = fees
                        .checked_add(fee)
                        .ok_or(NodeError::IncompatiblePeer("mining fee total overflow"))?;
                    size = next_size;
                    group_surcharge = next_surcharge;
                    post_quantum_verification_cost = next_post_quantum_verification_cost;
                    transaction_fees.push((id, fee));
                    transactions.push(transaction);
                }
                let block = snapshot
                    .chain
                    .prepare_mining_block_for_recipient(recipient, transactions)
                    .map_err(|_| {
                        NodeError::IncompatiblePeer("mining template construction failed")
                    })?;
                if let Some(migration) = &params.founder_migration {
                    migration.validate_block(&block).map_err(|_| {
                        NodeError::IncompatiblePeer(
                            "height 100 requires the owner-signed founder migration in the mempool",
                        )
                    })?;
                }
                let block_size = encoded_block_len(&block);
                if block_size > params.max_block_bytes {
                    return Err(NodeError::IncompatiblePeer(
                        "mining template exceeds block limit",
                    ));
                }
                debug_assert_eq!(
                    block_size
                        + if block.transactions[0].outputs.is_empty() {
                            terminal_coinbase_growth
                        } else {
                            0
                        },
                    size
                );
                let parent = snapshot.chain.tip();
                let median_time_past =
                    median_time_past_for_next_block(snapshot.chain.blocks(), &params);
                let min_timestamp = crate::consensus::minimum_successor_timestamp(
                    block.header.height,
                    parent.header.timestamp,
                    median_time_past,
                    &params,
                )?;
                let max_timestamp =
                    current_unix_time_secs().saturating_add(params.max_future_time_drift_secs);
                if block.header.timestamp < min_timestamp || block.header.timestamp > max_timestamp
                {
                    return Err(NodeError::IncompatiblePeer(
                        "mining template timestamp is not currently valid",
                    ));
                }
                let maximum_subsidy = crate::block_subsidy(&params, block.header.height);
                let reward = block.transactions[0].total_output_value().ok_or(
                    NodeError::IncompatiblePeer("mining coinbase output overflow"),
                )?;
                let subsidy = reward.checked_sub(fees).ok_or(NodeError::IncompatiblePeer(
                    "mining coinbase fee accounting failed",
                ))?;
                let mut identity = encode_block(&block);
                identity.extend_from_slice(&revision.to_le_bytes());
                identity.extend_from_slice(&params.magic);
                Ok::<MiningTemplate, NodeError>(MiningTemplate {
                    block,
                    id: double_sha256(&identity),
                    revision,
                    parent_timestamp: parent.header.timestamp,
                    median_time_past,
                    min_timestamp,
                    max_timestamp,
                    fees,
                    transaction_fees,
                    subsidy,
                    maximum_subsidy,
                })
            })
            .await
            .map_err(|_| NodeError::BlockValidationWorkerStopped)??;
            let state = self.inner.state.lock().await;
            if state.revision == revision
                && state.chain.tip().hash() == template.block.header.previous_block_hash
            {
                ensure_writable(&self.inner)?;
                return Ok(template);
            }
        }
        Err(NodeError::StaleBlockValidation)
    }

    /// Returns only after the existing validation, durable write, and install
    /// boundary has completed. The returned status describes the first block;
    /// connected orphans may also have been resolved by that same call.
    pub(crate) async fn submit_external_block(
        &self,
        block: Block,
    ) -> Result<MiningSubmission, NodeError> {
        ensure_writable(&self.inner)?;
        let hash = block.hash();
        let was_known = self.inner.state.lock().await.contains_block(&hash);
        let outcome = match process_incoming_block_from(
            &self.inner,
            block,
            Some(current_unix_time_secs()),
            None,
        )
        .await
        {
            Ok(outcome) => outcome,
            Err(error) => {
                // Connected orphan resolution can fail after this submitted
                // block has already committed and installed. Inspect the
                // authority before returning an error for the first block.
                let state = self.inner.state.lock().await;
                if !state.contains_block(&hash) {
                    return Err(error);
                }
                let active_tip = state.chain.tip().hash();
                let status = if state.deferred_branches.contains_key(&hash) {
                    "deferred"
                } else if was_known {
                    "duplicate"
                } else if state.active_index.positions.contains_key(&hash) {
                    "canonical"
                } else {
                    "side"
                };
                drop(state);
                if status == "canonical" || status == "side" {
                    broadcast(
                        &self.inner,
                        Message::Inv(vec![InventoryItem {
                            kind: InventoryKind::Block,
                            hash,
                        }]),
                        None,
                    )
                    .await;
                }
                return Ok(MiningSubmission {
                    hash,
                    status,
                    active_tip,
                    stale_tip: status == "side",
                });
            }
        };
        let (status, active_tip, stale_tip) = {
            let state = self.inner.state.lock().await;
            let active_tip = state.chain.tip().hash();
            let status = if outcome.accepted.contains(&hash) {
                if state.active_index.positions.contains_key(&hash) {
                    "canonical"
                } else {
                    "side"
                }
            } else if state.deferred_branches.contains_key(&hash) {
                "deferred"
            } else if state.orphans.contains_key(&hash) {
                "orphan"
            } else if state.contains_block(&hash) {
                "duplicate"
            } else {
                "capacity"
            };
            (status, active_tip, status == "side")
        };
        for accepted in outcome.accepted {
            broadcast(
                &self.inner,
                Message::Inv(vec![InventoryItem {
                    kind: InventoryKind::Block,
                    hash: accepted,
                }]),
                None,
            )
            .await;
        }
        Ok(MiningSubmission {
            hash,
            status,
            active_tip,
            stale_tip,
        })
    }

    pub async fn mine(
        &self,
        count: u64,
        recipient: PublicKeyHash,
    ) -> Result<Vec<Hash256>, NodeError> {
        ensure_writable(&self.inner)?;
        self.mine_with_search_delay(count, recipient, None).await
    }

    async fn mine_with_search_delay(
        &self,
        count: u64,
        recipient: PublicKeyHash,
        #[cfg_attr(not(test), allow(unused_variables))] search_delay: Option<Duration>,
    ) -> Result<Vec<Hash256>, NodeError> {
        // This guard is intentionally before state access, permit acquisition,
        // candidate construction, and worker creation. A non-mining node never
        // begins proof-of-work as the result of a local request.
        if !self.inner.mining_enabled { return Err(NodeError::MiningDisabled); }
        self.ensure_discovery_mining_ready().await?;
        let mut hashes = Vec::new();
        for _ in 0..count {
            let shutdown = self.inner.shutdown.subscribe();
            if *shutdown.borrow() {
                return Err(NodeError::Shutdown);
            }
            // Local development mining must use the same bounded, fee-ordered
            // selection path exposed to the standalone miner.  Passing the
            // entire mempool straight to `prepare_mining_block` can construct
            // an oversized candidate when the pool is larger than one
            // consensus block, wasting proof-of-work on a block that ordinary
            // validation will reject.
            let candidate = self
                .mining_template(recipient.as_bytes().to_vec())
                .await?
                .block;
            let mining_permit = self
                .inner
                .mining_jobs
                .clone()
                .try_acquire_owned()
                .map_err(|_| NodeError::MiningBusy)?;
            let (block, _mining_permit) = tokio::task::spawn_blocking(move || {
                #[cfg(test)]
                qualification_hooks::search_started();
                #[cfg(test)]
                if let Some(delay) = search_delay {
                    std::thread::sleep(delay);
                }
                let mut candidate = candidate;
                candidate
                    .mine()
                    .map_err(|_| NodeError::IncompatiblePeer("development mining failed"))?;
                // Return the permit so it is held until the block is installed:
                // completed proof-of-work can never accumulate waiting for
                // validation capacity.
                Ok::<(Block, OwnedSemaphorePermit), NodeError>((candidate, mining_permit))
            })
            .await
            .map_err(|_| NodeError::IncompatiblePeer("mining worker stopped"))??;
            let hash = block.hash();
            // Validation, the durable commit and installation all happen at the
            // shared acceptance boundary. The mined block must still extend the
            // active tip when that boundary installs it; otherwise a competing
            // installation is rejected as a stale mining candidate.
            let outcome = process_mined_block(&self.inner, block).await?;
            debug_assert!(
                outcome.accepted.contains(&hash),
                "an accepted mined block must be reported as accepted"
            );
            println!("block accepted: {hash}");
            broadcast(
                &self.inner,
                Message::Inv(vec![InventoryItem {
                    kind: InventoryKind::Block,
                    hash,
                }]),
                None,
            )
            .await;
            hashes.push(hash);
        }
        Ok(hashes)
    }

    #[cfg(test)]
    async fn mine_with_test_search_delay(
        &self,
        recipient: PublicKeyHash,
        delay: Duration,
    ) -> Result<Vec<Hash256>, NodeError> {
        self.mine_with_search_delay(1, recipient, Some(delay)).await
    }

    pub async fn balance(&self, address: &Address) -> Result<Amount, NodeError> {
        let state = self.inner.state.lock().await;
        state
            .chain
            .utxos()
            .iter()
            .filter(|(_, entry)| {
                entry.output.recipient.as_slice() == address.public_key_hash().as_bytes()
            })
            .try_fold(Amount::ZERO, |sum, (_, entry)| {
                sum.checked_add(entry.output.value)
            })
            .ok_or(NodeError::IncompatiblePeer("balance overflow"))
    }

    pub async fn demo_transfer(
        &self,
        destination: &Address,
        amount: Amount,
    ) -> Result<Hash256, NodeError> {
        if self.inner.params.network != crate::Network::Devnet
            || !matches!(
                self.inner.params.network_id,
                "gensye-devnet-v0.1" | "gensye-pq-devnet-v1"
            )
        {
            return Err(NodeError::DemoTransferUnavailable);
        }
        let key = KeyPair::from_secret_bytes({
            let mut bytes = [0_u8; 32];
            bytes[31] = 1;
            bytes
        })
        .map_err(crate::WalletError::Crypto)?;
        let wallet = Wallet::from_key_pair(&self.inner.params, key);
        let transaction = {
            let state = self.inner.state.lock().await;
            wallet
                .create_transaction(
                    destination,
                    amount,
                    crate::DEFAULT_DEVNET_FEE,
                    state.chain.utxos(),
                    state
                        .chain
                        .height()
                        .checked_add(1)
                        .ok_or(NodeError::IncompatiblePeer("height overflow"))?,
                    &self.inner.params,
                )?
                .transaction
        };
        self.submit_transaction(transaction).await
    }

    pub async fn block_count(&self) -> usize {
        let state = self.inner.state.lock().await;
        state.active_index.len() + state.block_index.len()
    }

    /// Signals shutdown to every task that is watching, and makes the flag
    /// sticky for tasks that have not subscribed yet.
    ///
    /// `watch::Sender::send` fails without updating the value when no receiver
    /// exists, which would let a task spawned before its first poll miss a
    /// shutdown that happened earlier. `send_replace` always stores the value.
    pub fn shutdown(&self) {
        self.inner.shutdown.send_replace(true);
    }

    /// Signals shutdown and waits until every registered node-owned background
    /// task has completed.
    ///
    /// Unlike [`Self::wait_for_shutdown`], which only waits for the signal,
    /// this waits for genuine task completion. When it returns, no background
    /// task still holds `Arc<NodeInner>`, so dropping the last [`NodeHandle`]
    /// releases the durable `ChainStore` and its database lock
    /// deterministically instead of after an arbitrary delay.
    pub async fn shutdown_and_wait(&self) {
        self.shutdown();
        loop {
            // Create the notification future before checking the count so a
            // completion between the check and the await cannot be lost.
            let idle = self.inner.tasks.idle.notified();
            if self.inner.tasks.live.load(Ordering::SeqCst) == 0 {
                break;
            }
            idle.await;
        }
    }

    pub async fn wait_for_shutdown(&self) {
        let mut receiver = self.inner.shutdown.subscribe();
        if !*receiver.borrow() {
            let _ = receiver.changed().await;
        }
    }

    /// Publishes a chainstate checkpoint at the current active tip,
    /// independent of the configured interval. Intended for tests and
    /// controlled offline maintenance. Returns `false` when the node has no
    /// durable store.
    ///
    /// The ownership write permit is held for the whole serialization so the
    /// checkpoint describes one exact installed chainstate; writers wait for
    /// it exactly as they wait for a durable block commit. The state mutex is
    /// held only long enough to take the immutable snapshot handle, and the
    /// blocking worker owns the permit, so cancellation cannot abandon a
    /// publication in progress.
    pub async fn force_checkpoint(&self) -> Result<bool, NodeError> {
        ensure_writable(&self.inner)?;
        let Some(store) = self.inner.store.clone() else {
            return Ok(false);
        };
        let ownership = acquire_write_ownership(&self.inner).await?;
        let inner = self.inner.clone();
        tokio::task::spawn_blocking(move || {
            let _ownership = ownership;
            let state = inner.state.blocking_lock();
            let snapshot = Arc::clone(&state);
            drop(state);
            let result = store.write_checkpoint_for_chain(&snapshot.chain);
            drop(snapshot);
            result
        })
        .await
        .map_err(|_| NodeError::BlockValidationWorkerStopped)?
        .map_err(NodeError::Store)?;
        Ok(true)
    }

    pub(crate) fn shutdown_receiver(&self) -> watch::Receiver<bool> {
        self.inner.shutdown.subscribe()
    }

    /// Spawns a task whose lifetime owns node state and must therefore be
    /// observed by [`Self::shutdown_and_wait`].
    ///
    /// The loopback RPC server is outside the P2P module, but its listener and
    /// per-connection tasks retain a [`NodeHandle`].  Registering them here
    /// prevents a stalled local control connection from keeping a durable
    /// database lock alive after callers have awaited shutdown.
    pub(crate) fn spawn_lifecycle_task<F>(&self, future: F)
    where
        F: std::future::Future<Output = ()> + Send + 'static,
    {
        spawn_node_task(&self.inner, future);
    }
}

fn sync_status(peer_count: usize, fetching_blocks: bool) -> SyncStatus {
    if peer_count == 0 {
        SyncStatus::NoPeers
    } else if fetching_blocks {
        SyncStatus::Synchronizing
    } else {
        SyncStatus::Connected
    }
}

fn check_inbound_established(
    inner: &NodeInner,
    address: SocketAddr,
    peers: &BTreeMap<SocketAddr, PeerConnection>,
) -> Result<(), Rejection> {
    admission::check_established(
        &inner.policy,
        inner.params.network == Network::Mainnet,
        address,
        peers.iter().filter(|(_, peer)| peer.info.inbound).map(|(&address, _)| address),
    )
}

async fn listener_loop(listener: TcpListener, inner: Arc<NodeInner>) {
    let mut shutdown = inner.shutdown.subscribe();
    loop {
        if *shutdown.borrow() {
            break;
        }
        let accepted = tokio::select! {
            changed = shutdown.changed() => {
                // Either the node is stopping or its sender was dropped.
                let _ = changed;
                break;
            }
            accepted = timeout(Duration::from_millis(100), listener.accept()) => accepted,
        };
        match accepted {
            Ok(Ok((stream, address))) => {
                if inner.outbound_only { continue; }
                let address = crate::network::discovery::normalize_socket_addr(address);
                if is_discouraged(&inner, address.ip()).await {
                    inner.inbound_rejections.record(Rejection::Discouraged);
                    continue;
                }
                let established = {
                    let peers = inner.peers.lock().await;
                    check_inbound_established(&inner, address, &peers)
                };
                if let Err(reason) = established {
                    inner.inbound_rejections.record(reason);
                    continue;
                }
                let Ok(permit) = inner.inbound_handshakes.clone().try_acquire_owned() else {
                    inner.inbound_rejections.record(Rejection::GlobalPending);
                    continue;
                };
                let loopback_exempt =
                    address.ip().is_loopback() && inner.policy.allow_private_peer_addresses;
                let source = if loopback_exempt {
                    None
                } else {
                    let Some(source) = SourceGuard::acquire(
                        &inner.inbound_sources,
                        address.ip(),
                        inner.policy.max_inbound_peers_per_ip,
                    ) else {
                        inner.inbound_rejections.record(Rejection::SourcePending);
                        continue;
                    };
                    Some(source)
                };
                let admission = HandshakeAdmission { _permit: permit, source };
                let peer_inner = inner.clone();
                spawn_node_task(&inner, async move {
                    let _ = run_peer(stream, address, true, peer_inner, Some(admission)).await;
                });
            }
            Ok(Err(error)) => eprintln!("P2P accept failed: {error}"),
            Err(_) => {}
        }
    }
}

fn is_local_endpoint(candidate: SocketAddr, listen: SocketAddr, announce: Option<SocketAddr>) -> bool {
    is_self_address(candidate, listen)
        || announce.is_some_and(|address| is_self_address(candidate, address))
}

impl NodeInner {
    fn is_local_endpoint(&self, address: SocketAddr) -> bool {
        is_local_endpoint(address, self.local_listen, self.local_announce)
    }
}

/// Seeds explicit operator peers and unresolved bootstrap names. Addresses that
/// identify this node are dropped immediately; the handshake session-ID check
/// remains the final authority for aliased interfaces.
async fn seed_outbound_manager(
    inner: &Arc<NodeInner>,
    peers: Vec<SocketAddr>,
    bootstrap_peers: Vec<String>,
    dns_seeds: Vec<String>,
) {
    let mut state = inner.outbound.lock().await;
    for address in &peers {
        let address = crate::network::discovery::normalize_socket_addr(*address);
        if address.port() == 0
            || address.ip().is_unspecified()
            || address.ip().is_multicast()
            || inner.is_local_endpoint(address)
        {
            continue;
        }
        state.operator.insert(
            address,
            OperatorPeer {
                failures: 0,
                next_attempt: None,
                permanent: true,
            },
        );
    }
    drop(state);
    { let mut a = inner.atlas.lock().await; for ep in peers.into_iter().filter(|ep| !inner.is_local_endpoint(*ep)) { a.registry.pin(ep, current_unix_seconds()); } }
    let mut state = inner.outbound.lock().await;
    let now = Instant::now();
    for endpoint in bootstrap_peers {
        let Some((host, port)) = parse_host_port(&endpoint) else {
            eprintln!("ignoring invalid bootstrap peer '{endpoint}'");
            continue;
        };
        state.bootstrap.push(BootstrapName {
            host,
            port,
            resolved: Vec::new(),
            next_resolve: now,
            last_error: None,
        });
    }
    for endpoint in dns_seeds
        .into_iter()
        .take(inner.policy.max_dns_seed_sources)
    {
        let Some((host, port)) = parse_dns_seed(&endpoint) else {
            eprintln!("ignoring invalid DNS seed '{endpoint}'");
            continue;
        };
        if state
            .dns_seeds
            .iter()
            .any(|seed| seed.host == host && seed.port == port)
        {
            continue;
        }
        state.dns_seeds.push(DnsSeed {
            host,
            port,
            next_resolve: now,
            last_error: None,
        });
    }
}

fn parse_host_port(endpoint: &str) -> Option<(String, u16)> {
    let endpoint = endpoint.trim();
    if let Some(rest) = endpoint.strip_prefix('[') {
        let (host, rest) = rest.split_once(']')?;
        let port = rest.strip_prefix(':')?.parse().ok()?;
        return Some((host.to_owned(), port));
    }
    let (host, port) = endpoint.rsplit_once(':')?;
    if host.is_empty() || host.contains(':') {
        return None;
    }
    Some((host.to_owned(), port.parse().ok()?))
}

/// DNS seeds are names, not a backdoor spelling for an explicit IP peer.
/// Restricting the spelling also prevents whitespace/control input from
/// reaching the platform resolver or logs.
pub(crate) fn parse_dns_seed(endpoint: &str) -> Option<(String, u16)> {
    let (host, port) = parse_host_port(endpoint)?;
    if port == 0
        || host.parse::<IpAddr>().is_ok()
        || host.len() > 253
        || host.split('.').any(|label| {
            label.is_empty()
                || label.len() > 63
                || label.starts_with('-')
                || label.ends_with('-')
                || !label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        })
    {
        return None;
    }
    Some((host.to_ascii_lowercase(), port))
}

fn request_dial_wake(inner: &NodeInner) {
    inner.dial_wake.notify_one();
}

async fn outbound_manager_loop(inner: Arc<NodeInner>) {
    let mut shutdown = inner.shutdown.subscribe();
    let mut last_flush = Instant::now();
    let mut last_mempool_announce = Instant::now();
    let mut inventory_recovery = InventoryRecovery::default();
    loop {
        if *shutdown.borrow() {
            break;
        }
        let now = Instant::now();
        schedule_outbound_dials(&inner, now).await;
        retry_pending_requests(&inner, now, &mut inventory_recovery).await;
        relay_pending_addresses(&inner).await;
        if now.duration_since(last_mempool_announce) >= inner.policy.mempool_announce_interval {
            announce_mempool(&inner).await;
            last_mempool_announce = now;
        }
        {
            let mut book = inner.peer_book.lock().await;
            book.prune(current_unix_seconds());
        }
        if now.duration_since(last_flush) >= inner.policy.peer_book_flush_interval {
            flush_peer_book(&inner).await;
            last_flush = now;
        }
        tokio::select! {
            changed = shutdown.changed() => {
                let _ = changed;
                break;
            }
            _ = inner.dial_wake.notified() => {}
            _ = tokio::time::sleep(Duration::from_millis(500)) => {}
        }
    }
    flush_peer_book(&inner).await;
}

async fn flush_peer_book(inner: &NodeInner) {
    let Some(path) = &inner.peer_book_path else {
        return;
    };
    let mut book = inner.peer_book.lock().await;
    if !book.is_dirty() {
        return;
    }
    let result = book.persist(path);
    match result {
        Ok(()) => println!("peer database saved: {} address(es)", book.len()),
        Err(error) => eprintln!("peer database save failed: {error}"),
    }
}

async fn resolve_bootstrap_names(inner: &NodeInner, now: Instant) {
    let mut shutdown = inner.shutdown.subscribe();
    if *shutdown.borrow() { return; }
    let due = {
        let state = inner.outbound.lock().await;
        state
            .bootstrap
            .iter()
            .enumerate()
            .filter(|(_, name)| now >= name.next_resolve)
            .map(|(index, name)| (index, name.host.clone(), name.port))
            .take(4)
            .collect::<Vec<_>>()
    };
    for (index, host, port) in due {
        let resolution = tokio::select! {
            _ = shutdown.changed() => return,
            result = inner.dns_seed_resolver.resolve(&host, port, 8, inner.policy.connect_timeout,
                inner.policy.allow_private_peer_addresses, inner.local_listen) => result,
        };
        let (resolved, error) = match resolution {
            Ok(addresses) => (addresses, None),
            Err(DnsSeedError::Unavailable) => (Vec::new(), Some("dns resolution failed")),
            Err(DnsSeedError::TimedOut) => (Vec::new(), Some("dns resolution timed out")),
        };
        let mut state = inner.outbound.lock().await;
        if resolved.is_empty() {
            if let Some(name) = state.bootstrap.get_mut(index) {
                name.last_error = error;
                name.next_resolve = now + Duration::from_secs(60);
                if let Some(detail) = error {
                    eprintln!("bootstrap {}:{} {detail}", name.host, name.port);
                }
            }
            // Previous resolved endpoints remain in the operator set; a
            // transient DNS failure must not tear down working connectivity.
        } else {
            if let Some(name) = state.bootstrap.get_mut(index) {
                name.resolved = resolved.clone();
                name.last_error = None;
                name.next_resolve = now + Duration::from_secs(120);
            }
        }
        drop(state);
        let resolved: Vec<_> = resolved.into_iter().filter(|ep| !inner.is_local_endpoint(*ep)).collect();
        let count = resolved.len();
        for address in resolved { if atlas::admit(inner, address, &format!("bootstrap:{index}")).await {
            inner.peer_book.lock().await.insert(address, current_unix_seconds(), AddressSource::Relay);
        } }
        inner.atlas.lock().await.health(format!("bootstrap:{index}"), if let Some(error) = error { Err(error.to_owned()) } else { Ok(count) });
        request_dial_wake(inner);
    }
}

/// Resolves a bounded number of configured seed *names*. Results are admitted
/// through the ordinary learned-address book, so they inherit its size/group
/// limits and later dial/handshake policy. A lookup is canceled immediately on
/// shutdown; no resolver task is detached or retained after a timeout.
async fn resolve_dns_seeds(
    inner: &NodeInner,
    now: Instant,
    shutdown: &mut watch::Receiver<bool>,
) -> bool {
    if !inner.discovery_enabled || inner.network_isolated.load(Ordering::Acquire) != 0 {
        return true;
    }
    let due = {
        let state = inner.outbound.lock().await;
        state
            .dns_seeds
            .iter()
            .enumerate()
            .filter(|(_, seed)| now >= seed.next_resolve)
            .map(|(index, seed)| (index, seed.host.clone(), seed.port))
            .take(inner.policy.max_concurrent_dns_resolutions)
            .collect::<Vec<_>>()
    };
    for (index, host, port) in due {
        let resolution = tokio::select! {
            changed = shutdown.changed() => {
                let _ = changed;
                return false;
            }
            result = inner.dns_seed_resolver.resolve(
                &host,
                port,
                inner.policy.max_dns_seed_candidates_per_source,
                inner.policy.dns_seed_resolution_timeout,
                inner.policy.allow_private_peer_addresses,
                inner.local_listen,
            ) => result,
        };
        let now_unix = current_unix_seconds();
        let (count, error) = match resolution {
            Ok(candidates) => {
                let mut book = inner.peer_book.lock().await;
                let mut accepted = 0_usize;
                for address in candidates {
                    if !atlas::admit(inner, address, &format!("dns:{index}")).await { continue; }
                    if matches!(
                        book.insert(address, now_unix, AddressSource::DnsSeed),
                        InsertOutcome::Added | InsertOutcome::Updated
                    ) {
                        accepted += 1;
                    }
                }
                (accepted, None)
            }
            Err(DnsSeedError::Unavailable) => (0, Some("dns resolution failed")),
            Err(DnsSeedError::TimedOut) => (0, Some("dns resolution timed out")),
        };
        inner.atlas.lock().await.health(format!("dns:{index}"), if let Some(error) = error { Err(error.to_owned()) } else { Ok(count) });
        let cache_ttl = inner.atlas.lock().await.config.dns_cache_ttl_secs;
        let mut state = inner.outbound.lock().await;
        if let Some(seed) = state.dns_seeds.get_mut(index) {
            seed.last_error = error;
            // Seeds are discovery aids, not a high-rate retry channel. Both
            // successful and failed lookups have a bounded retry cadence.
            seed.next_resolve = now
                + if error.is_some() {
                    Duration::from_secs(60)
                } else {
                    Duration::from_secs(cache_ttl)
                };
            if let Some(detail) = error {
                eprintln!("DNS seed {}:{} {detail}", seed.host, seed.port);
            } else if count == 0 {
                eprintln!(
                    "DNS seed {}:{} returned no usable addresses",
                    seed.host, seed.port
                );
            }
        }
    }
    true
}

async fn schedule_outbound_dials(inner: &Arc<NodeInner>, now: Instant) {
    if *inner.shutdown.borrow() {
        return;
    }
    let isolated = inner.network_isolated.load(Ordering::Acquire) != 0;
    let connected = inner
        .peers
        .lock()
        .await
        .keys()
        .copied()
        .collect::<BTreeSet<_>>();
    let (outbound_addresses, live_node_ids) = {
        let peers = inner.peers.lock().await;
        (
            peers.iter().filter(|(_, peer)| !peer.info.inbound).map(|(ep, _)| *ep).collect::<Vec<_>>(),
            peers
                .values()
                .map(|peer| peer.info.node_id)
                .collect::<BTreeSet<_>>(),
        )
    };
    let outbound_connected = outbound_addresses.len();
    let connecting = inner.outbound.lock().await.connecting.clone();

    let blocked_duplicates = {
        let mut routes = inner.duplicate_routes.lock().await;
        routes.retain(|_, node_id| live_node_ids.contains(node_id));
        routes.keys().copied().collect::<BTreeSet<_>>()
    };
    let discouraged_ips = {
        let now = Instant::now();
        let mut discouraged = inner.discouraged.lock().await;
        discouraged.retain(|_, peer| peer.expires_at > now);
        discouraged.keys().copied().collect::<BTreeSet<_>>()
    };
    let target = inner
        .policy
        .outbound_peer_target
        .min(inner.policy.max_outbound_peers);
    let seed = random_u64().unwrap_or_else(|_| {
        current_unix_seconds()
            .wrapping_mul(0x9e37_79b9_7f4a_7c15)
            .wrapping_add(u64::from(std::process::id()))
    });
    // Read the address book before the outbound-outside lock. The manager's
    // lock order is always peer-book then outbound state so a concurrent
    // snapshot can never deadlock against it.
    let (learned_pool, provenance, exploration, learned_newcomers, returning_pins) = if inner.discovery_enabled && !isolated {
        let mut atlas = inner.atlas.lock().await;
        let candidates = atlas.registry.eligible(current_unix_seconds(), seed)
            .into_iter()
            .filter(|entry| {
                !connected.contains(entry)
                    && !blocked_duplicates.contains(&*entry)
                    && !discouraged_ips.contains(&entry.ip())
                    && !inner.is_local_endpoint(*entry)
                    && (inner.policy.allow_private_peer_addresses
                        || crate::network::discovery::publicly_routable(entry.ip()))
                    // Keep the diversity preference for public addresses. A
                    // loopback DEVNET needs several distinct ports on one host.

            }).collect::<Vec<_>>();
        let exploration = if outbound_connected >= target && connecting.is_empty() {
            let dial_window = inner.policy.connect_timeout.as_secs()
                .saturating_add(inner.policy.handshake_timeout.as_secs())
                .saturating_add(2);
            atlas.plan_exploration(&outbound_addresses, &connecting, &candidates, current_unix_seconds(), seed, dial_window)
        } else { None };
        let learned_newcomers = candidates.iter().filter(|ep| {
            atlas.registry.records.get(*ep).is_some_and(|record| record.last_attempt == 0)
        }).copied().collect::<BTreeSet<_>>();
        let returning_pins = candidates.iter().copied().filter(|ep| {
            atlas.registry.records.get(ep).is_some_and(|record| record.pinned && record.last_success > 0)
        }).collect::<BTreeSet<_>>();
        let provenance = candidates.iter().chain(outbound_addresses.iter()).chain(connecting.iter()).map(|ep| {
            (*ep, atlas.registry.source(*ep).unwrap_or("manual").to_owned())
        }).collect::<BTreeMap<_, _>>();
        (candidates, provenance, exploration, learned_newcomers, returning_pins)
    } else {
        (Vec::new(), BTreeMap::new(), None, BTreeSet::new(), BTreeSet::new())
    };
    match exploration {
        Some(atlas::Exploration::RefreshOver(address)) => {
            let route = inner.peers.lock().await.get(&address)
                .map(|peer| (peer.sender.clone(), peer.info.services));
            if let Some((sender, services)) = route {
                request_address_sample(inner, &sender, services).await;
            }
            inner.discovery_wake.notify_one();
            return;
        }
        Some(atlas::Exploration::Rotate(address)) => {
            inner.manual_disconnects.lock().await.insert(address);
            let next = inner.disconnect_epoch.borrow().wrapping_add(1);
            inner.disconnect_epoch.send_replace(next);
            request_dial_wake(inner);
            return;
        }
        None => {}
    }
    let mut chosen = Vec::new();
    {
        let mut state = inner.outbound.lock().await;
        let available_slots = target
            .saturating_sub(outbound_connected)
            .saturating_sub(state.connecting.len());
        let dial_slots = inner
            .policy
            .max_outbound_dials
            .saturating_sub(state.connecting.len())
            .min(available_slots);
        if dial_slots == 0 {
            return;
        }

        let mut operator_candidates = state
            .operator
            .iter()
            .filter(|(address, peer)| {
                !connected.contains(*address)
                    && !state.connecting.contains(*address)
                    && peer.ready(now)
                    // During a controlled partition only explicit operator
                    // edges are dialed. Bootstrap-derived and learned
                    // addresses stay dormant until healing.
                    && (!isolated || peer.permanent)
                    && !blocked_duplicates.contains(*address)
                    && !discouraged_ips.contains(&address.ip())
                    && !inner.is_local_endpoint(**address)
            })
            .map(|(address, _)| *address)
            .collect::<Vec<_>>();
        shuffle(&mut operator_candidates, seed);
        // With one vacancy, an eligible proven pin gets an opportunity before
        // another first dial. The normal operator and registry backoffs apply.
        if dial_slots == 1 {
            operator_candidates.sort_by_key(|ep| !returning_pins.contains(ep));
        }
        // Explicit operator peers retain the historical deduplication rule:
        // at most one outbound session per IP, and one per public /16. A
        // loopback DEVNET may still learn and dial several local ports.
        let mut operator_ips = BTreeSet::new();
        let mut operator_groups = BTreeSet::new();
        operator_candidates.retain(|address| {
            operator_ips.insert(address.ip())
                && (address.ip().is_loopback() || operator_groups.insert(address_group(*address)))
        });

        let mut learned_candidates = learned_pool
            .into_iter()
            .filter(|address| {
                !state.connecting.contains(address)
                    // The registry can also contain an explicit/bootstrap
                    // contact. Its learned route must honor the same backoff.
                    && state.operator.get(address).is_none_or(|peer| peer.ready(now))
            })
            .collect::<Vec<_>>();
        // A failed permanent operator contact must not consume every dial slot
        // while a newly discovered route has never received its first attempt.
        // Reserve one slot in that case; the next scheduling pass can retry the
        // operator after the newcomer has been attempted. Existing successful
        // operator contacts are never disconnected by this selection rule.
        let newcomer_available = learned_candidates.iter().any(|address| learned_newcomers.contains(address));
        let returning_pin_ready = dial_slots == 1 && operator_candidates.first().is_some_and(|ep| returning_pins.contains(ep));
        let operator_slots = if newcomer_available && !returning_pin_ready { dial_slots.saturating_sub(1) } else { dial_slots };
        chosen.extend(operator_candidates.into_iter().take(operator_slots));
        let occupied = outbound_addresses.iter().chain(state.connecting.iter()).chain(chosen.iter()).copied().collect::<BTreeSet<_>>();
        let mut selected_groups = occupied.iter().map(|ep| address_group(*ep)).collect::<BTreeSet<_>>();
        let mut selected_ips = occupied.iter().map(|ep| ep.ip()).collect::<BTreeSet<_>>();
        let mut source_counts = BTreeMap::<String, usize>::new();
        let mut class_counts = BTreeMap::<String, usize>::new();
        for ep in &occupied {
            let source = provenance.get(ep).map(String::as_str).unwrap_or("manual");
            *source_counts.entry(source.to_owned()).or_default() += 1;
            *class_counts.entry(super::peerbook::source_class(source).to_owned()).or_default() += 1;
        }
        let sources = provenance.values().filter(|s| s.as_str() != "manual").cloned().collect::<BTreeSet<_>>();
        let classes = sources.iter().map(|s| super::peerbook::source_class(s).to_owned()).collect::<BTreeSet<_>>();
        let provider_limit = if sources.len() > 1 { target.div_ceil(2).max(1) } else { target };
        let class_limit = if classes.len() > 1 { target.saturating_mul(3).div_ceil(4).max(1) } else { target };
        learned_candidates.sort_by_key(|ep| {
            let source = provenance.get(ep).map(String::as_str).unwrap_or("saved");
            (!learned_newcomers.contains(ep), source_counts.get(source).copied().unwrap_or(0), class_counts.get(super::peerbook::source_class(source)).copied().unwrap_or(0))
        });
        let mut fallback = Vec::new();
        for address in learned_candidates {
            if chosen.len() >= dial_slots { break; }
            if chosen.contains(&address) { continue; }
            let source = provenance.get(&address).map(String::as_str).unwrap_or("saved");
            let class = super::peerbook::source_class(source);
            if source != "manual" && (source_counts.get(source).copied().unwrap_or(0) >= provider_limit
                || class_counts.get(class).copied().unwrap_or(0) >= class_limit) { continue; }
            if address.ip().is_loopback() || !inner.connection_diversity
                || (!selected_ips.contains(&address.ip()) && !selected_groups.contains(&address_group(address))) {
                selected_ips.insert(address.ip()); selected_groups.insert(address_group(address));
                *source_counts.entry(source.to_owned()).or_default() += 1;
                *class_counts.entry(class.to_owned()).or_default() += 1;
                chosen.push(address);
            } else { fallback.push(address); }
        }
        // A small network can share a prefix. Permit one extra endpoint from
        // that group when no diverse eligible route exists, retaining distinct IPs.
        if chosen.is_empty() {
            if let Some(address) = fallback.into_iter().find(|ep| !selected_ips.contains(&ep.ip())
                && occupied.iter().filter(|other| address_group(**other) == address_group(*ep)).count() < 2) {
                state.relaxed_groups.insert(address); chosen.push(address);
            }
        }
        for address in &chosen {
            state.connecting.insert(*address);
            if let Some(peer) = state.operator.get_mut(address) {
                peer.next_attempt = Some(now + peer.retry_delay(random_u64().unwrap_or(seed)));
            }
        }
    }
    if chosen.is_empty() {
        return;
    }
    {
        let mut book = inner.peer_book.lock().await;
        let now_unix = current_unix_seconds();
        for address in &chosen { book.note_attempt(*address, now_unix); }
    }
    { let mut a = inner.atlas.lock().await; let max_retry = a.config.max_retry_interval_secs;
      for address in &chosen { a.registry.attempt(*address, current_unix_seconds(), max_retry, seed); } }
    for address in chosen {
        let dial_inner = inner.clone();
        spawn_node_task(inner, async move {
            dial_peer_task(address, dial_inner).await;
        });
    }
}

async fn dial_peer_task(address: SocketAddr, inner: Arc<NodeInner>) {
    let mut shutdown = inner.shutdown.subscribe();
    let connect = TcpStream::connect(address);
    let result = tokio::select! {
        biased;
        changed = shutdown.changed() => {
            let _ = changed;
            None
        }
        result = timeout(inner.policy.connect_timeout, connect) => Some(result),
    };
    let (established, stable) = match result {
        None => (false, false),
        Some(Ok(Ok(stream))) => {
            let isolated = inner.network_isolated.load(Ordering::Acquire) != 0;
            let explicit = {
                let state = inner.outbound.lock().await;
                state
                    .operator
                    .get(&address)
                    .is_some_and(|peer| peer.permanent)
            };
            if isolated && !explicit {
                // The dial raced the isolation toggle. It must not create a
                // cross-group session just because it was already connecting.
                drop(stream);
                (false, false)
            } else {
                let report = run_peer(stream, address, false, inner.clone(), None).await;
                (
                    report.established,
                    // A handshake that drops immediately is a churn signal,
                    // not a healthy peer, even though it succeeded.
                    report.established && report.connected_for >= Duration::from_secs(10),
                )
            }
        }
        Some(Ok(Err(error))) => {
            log_remote_error(&inner, address.ip(), "connect failed", &error.to_string()).await;
            (false, false)
        }
        Some(Err(_)) => {
            log_remote_error(&inner, address.ip(), "connect timed out", "timeout").await;
            (false, false)
        }
    };
    let now_unix = current_unix_seconds();
    { let mut a = inner.atlas.lock().await; let max_retry = a.config.max_retry_interval_secs;
        // A completed handshake followed by a short session is still churn.
        // Apply retry backoff to it without penalising graceful node shutdown.
        if !stable && !*inner.shutdown.borrow() { a.registry.failure(address, now_unix, max_retry, inner.node_id ^ now_unix); } }
    {
        let mut book = inner.peer_book.lock().await;
        if established {
            book.note_success(address, now_unix);
        } else {
            book.note_failure(address, now_unix);
        }
    }
    {
        let mut state = inner.outbound.lock().await;
        state.connecting.remove(&address);
        state.relaxed_groups.remove(&address);
        if let Some(peer) = state.operator.get_mut(&address) {
            if stable {
                peer.failures = 0;
                peer.next_attempt = None;
            } else {
                if !established {
                    peer.failures = peer.failures.saturating_add(1);
                }
                peer.next_attempt = Some(Instant::now() + peer.retry_delay(random_u64().unwrap_or(inner.node_id ^ now_unix)));
            }
        }
    }
    request_dial_wake(&inner);
}

async fn relay_pending_addresses(inner: &NodeInner) {
    let pending = {
        let mut gossip = inner.gossip_addresses.lock().await;
        if gossip.is_empty() {
            return;
        }
        std::mem::take(&mut *gossip)
    };
    broadcast_addresses(inner, pending, None).await;
}

async fn announce_mempool(inner: &NodeInner) {
    let ids = {
        let state = inner.state.lock().await;
        state
            .mempool
            .transaction_ids()
            .into_iter()
            .take(inner.policy.max_mempool_announcements)
            .collect::<Vec<_>>()
    };
    if ids.is_empty() {
        return;
    }
    let items = ids
        .into_iter()
        .map(|hash| InventoryItem {
            kind: InventoryKind::Transaction,
            hash,
        })
        .collect::<Vec<_>>();
    for chunk in items.chunks(inner.policy.max_inventory_items.max(1)) {
        broadcast(inner, Message::Inv(chunk.to_vec()), None).await;
    }
}

async fn retry_pending_requests(
    inner: &NodeInner,
    now: Instant,
    recovery: &mut InventoryRecovery,
) {
    let due = {
        let pending = inner.pending_requests.lock().await;
        pending
            .order
            .iter()
            // Inventory announces block bodies in chain order. Retrying
            // older requests first gives missing parents priority over
            // their descendants when the responder has a tight byte budget.
            .copied()
            .filter(|&(kind, hash)| pending.due(kind, hash, now).is_some())
            .collect::<Vec<_>>()
    };
    let mut exhausted_blocks = BTreeSet::new();
    let mut exhausted_sources = BTreeSet::new();
    for (kind, hash) in due {
        let known = {
            let state = inner.state.lock().await;
            match kind {
                InventoryKind::Transaction => {
                    state.mempool.contains(&hash) || state.get_confirmed_transaction(hash).is_some()
                }
                InventoryKind::Block => {
                    state.contains_block(&hash) || state.orphans.contains_key(&hash)
                }
            }
        };
        if known {
            inner.pending_requests.lock().await.satisfy(kind, hash);
            continue;
        }
        let requested_from = {
            let mut pending = inner.pending_requests.lock().await;
            let Some(entry) = pending.due(kind, hash, now) else {
                continue;
            };
            if entry.attempts >= inner.policy.max_object_request_attempts {
                if kind == InventoryKind::Block {
                    exhausted_blocks.insert(hash);
                    exhausted_sources.extend(entry.requested_from.iter().copied());
                }
                pending.remove(kind, hash);
                continue;
            }
            entry.requested_from.clone()
        };
        let peers = {
            let peers = inner.peers.lock().await;
            peers
                .iter()
                .map(|(address, peer)| (*address, peer.sender.clone(), peer.info.inbound))
                .collect::<Vec<_>>()
        };
        // Prefer a peer that has not yet been asked, but do not strand
        // single-peer synchronization after a response is lost. The existing
        // per-object attempt cap bounds repeated requests to that original
        // peer, and another peer still wins whenever one is available.
        let eligible = if kind == InventoryKind::Block {
            let window = block_request_window(&inner.params, &inner.policy);
            let pending = inner.pending_requests.lock().await;
            peers.into_iter().filter(|(address, _, _)| {
                requested_from.contains(address) || pending.block_requests_from(*address) < window
            }).collect::<Vec<_>>()
        } else {
            peers
        };
        let Some((source, sender, _)) = select_retry_peer(&eligible, &requested_from).cloned() else {
            // No peer is available right now. Keep the record bounded; the
            // next maintenance pass retries or drops it at the attempt cap.
            continue;
        };
        let request = Message::GetData(vec![InventoryItem { kind, hash }]);
        // An inventory handler can register a replacement connection while
        // this task is selecting a peer. Recheck before the synchronous send.
        let mut pending = inner.pending_requests.lock().await;
        if pending.due(kind, hash, now).is_none() {
            continue;
        }
        if sender
            .try_send(request, &inner.params, &inner.policy)
            .is_ok()
        {
            pending.mark_requested(
                kind,
                hash,
                source,
                now,
                inner.policy.object_request_retry_interval,
            );
        }
        // Queue pressure consumes neither the request nor an attempt.
    }

    if !exhausted_blocks.is_empty() {
        // A bandwidth-limited peer can leave advertised bodies unanswered.
        // Allow those entries to be announced again once their retries expire.
        inner.inventory_requests.lock().await.forget_blocks(&exhausted_blocks);
        let peers = inner.peers.lock().await;
        if !recovery.source.is_some_and(|source| peers.contains_key(&source)) {
            recovery.source = exhausted_sources
                .into_iter()
                .find(|source| peers.contains_key(source));
        }
    }
    let Some(source) = recovery.source else {
        return;
    };
    // Wait for the whole block request set to drain. A locator issued while
    // the next ancestor is still pending can skip it through inventory dedup.
    if inner.pending_requests.lock().await.has_blocks() {
        return;
    }
    let route = {
        let peers = inner.peers.lock().await;
        peers.get(&source).map(|peer| (peer.sender.clone(), peer.info.connected_at))
    };
    let Some((sender, connected_at)) = route else {
        recovery.source = None;
        return;
    };
    let (key, locator) = {
        let state = inner.state.lock().await;
        let key = (state.chain.tip().hash(), source, connected_at);
        if recovery.last_locator == Some(key) {
            recovery.source = None;
            return;
        }
        (key, block_locator(&state.chain, inner.policy.max_inventory_items))
    };
    // Allow a replacement session to recover at the same tip. Saturation
    // leaves the locator pending without changing send or request budgets.
    if sender
        .try_send(
            Message::GetBlocks { locator, stop: Hash256::ZERO },
            &inner.params,
            &inner.policy,
        )
        .is_ok()
    {
        recovery.last_locator = Some(key);
        recovery.source = None;
    }
}

async fn broadcast_addresses(
    inner: &NodeInner,
    addresses: Vec<PeerAddress>,
    excluded: Option<SocketAddr>,
) {
    if addresses.is_empty() || !inner.discovery_enabled || !inner.peer_exchange_enabled {
        return;
    }
    let senders = {
        let peers = inner.peers.lock().await;
        peers
            .iter()
            .filter(|(address, peer)| {
                Some(**address) != excluded && peer.info.services & SERVICE_ADDR_RELAY_V1 != 0
            })
            .map(|(_, peer)| peer.sender.clone())
            .collect::<Vec<_>>()
    };
    for chunk in addresses.chunks(inner.policy.max_addr_message_entries.max(1)) {
        let message = Message::Addr(chunk.to_vec());
        for sender in &senders {
            let _ = sender.try_send(message.clone(), &inner.params, &inner.policy);
        }
    }
}

/// Sends a bounded snapshot of the local address book to a peer that
/// advertised the address-relay capability. Old protocol-version-1 peers never
/// receive this message type.
async fn send_initial_addresses(
    inner: &NodeInner,
    _peer_address: SocketAddr,
    sender: &OutboundSender,
    remote_services: u64,
) {
    if !inner.discovery_enabled || !inner.peer_exchange_enabled || remote_services & SERVICE_ADDR_RELAY_V1 == 0 {
        return;
    }
    let maximum = inner.policy.max_addr_message_entries.max(1);
    let now = current_unix_seconds();
    let mut entries = Vec::new();
    if let Some(local) = inner.local_announce {
        entries.push(PeerAddress::new(local, now));
    }
    {
        let book = inner.peer_book.lock().await;
        for entry in book.records() {
            if entries.len() >= maximum {
                break;
            }
            if !entries.iter().any(|known| known.address == entry.address) {
                entries.push(PeerAddress::new(entry.address, now));
            }
        }
    }
    if entries.is_empty() {
        return;
    }
    let _ = sender.try_send(Message::Addr(entries), &inner.params, &inner.policy);
}

/// Requests one pull-based address sample after an outbound compatible
/// connection is established. The request is optional: peers that only know
/// the earlier address-relay extension are left on that compatible path.
async fn request_address_sample(inner: &NodeInner, sender: &OutboundSender, remote_services: u64) {
    if inner.discovery_enabled && inner.peer_exchange_enabled && remote_services & SERVICE_ADDR_EXCHANGE_V2 != 0 {
        let _ = sender.try_send(Message::GetAddr, &inner.params, &inner.policy);
    }
}

/// Returns an already policy-filtered, network-diverse peer-book sample.
/// Explicit operator peers are intentionally absent: peer exchange never
/// exposes operator-only configuration or observed remote socket addresses.
async fn address_sample(inner: &NodeInner, requester: SocketAddr) -> Vec<PeerAddress> {
    let maximum = inner
        .policy
        .max_addr_exchange_entries
        .min(inner.policy.max_addr_message_entries)
        .max(1);
    let now = current_unix_seconds();
    let mut candidates = Vec::new();
    if let Some(local) = inner.local_announce
        && acceptable_learned_address(local, inner.policy.allow_private_peer_addresses)
    {
        candidates.push(local);
    }
    {
        let book = inner.peer_book.lock().await;
        for entry in book.records() {
            if !inner.is_local_endpoint(entry.address)
                && acceptable_learned_address(
                    entry.address,
                    inner.policy.allow_private_peer_addresses,
                )
            {
                candidates.push(entry.address);
            }
        }
    }
    candidates.sort();
    candidates.dedup();
    let seed = inner.node_id ^ u64::from(requester.port());
    select_diverse(
        candidates,
        maximum,
        seed,
        inner.policy.allow_private_peer_addresses,
    )
    .into_iter()
    .map(|address| PeerAddress::new(address, now))
    .collect()
}

async fn handle_get_addr(
    inner: &NodeInner,
    source: SocketAddr,
    sender: &OutboundSender,
) -> Result<(), NodeError> {
    if !inner.discovery_enabled || !inner.peer_exchange_enabled { return Ok(()); }
    let now = Instant::now();
    let allowed = {
        let mut peers = inner.peers.lock().await;
        let Some(peer) = peers.get_mut(&source) else {
            return Ok(());
        };
        if peer.info.services & SERVICE_ADDR_EXCHANGE_V2 == 0 {
            false
        } else if peer.info.last_addr_exchange_request.is_some_and(|last| {
            now.duration_since(last) < inner.policy.addr_exchange_request_interval
        }) {
            // A valid but eager request costs no response work and is not a
            // protocol violation; silently ignoring it avoids turning rate
            // limiting into a disconnect/amplification primitive.
            return Ok(());
        } else {
            peer.info.last_addr_exchange_request = Some(now);
            true
        }
    };
    if !allowed {
        return note_protocol_violation(inner, source).await;
    }
    let sample = address_sample(inner, source).await;
    if !sample.is_empty() {
        let _ = sender.try_send(Message::Addr(sample), &inner.params, &inner.policy);
    }
    Ok(())
}

async fn handle_addr(
    inner: &NodeInner,
    source: SocketAddr,
    mut addresses: Vec<PeerAddress>,
) -> Result<(), NodeError> {
    if !inner.discovery_enabled || !inner.peer_exchange_enabled { return Ok(()); }
    let services = inner
        .peers
        .lock()
        .await
        .get(&source)
        .map(|peer| peer.info.services)
        .unwrap_or(0);
    if services & SERVICE_ADDR_RELAY_V1 == 0 {
        // A peer that did not negotiate the extension must not use it.
        return note_protocol_violation(inner, source).await;
    }
    // An address frame may be as large as the legacy relay ceiling, but one
    // source is allowed to influence only two request-sized samples over one
    // connection. Retaining the first deterministic slice keeps old relay
    // peers interoperable while preventing a single session from filling the
    // learned book simply by choosing many distinct address groups.
    let sample_limit = inner
        .policy
        .max_addr_exchange_entries
        .min(inner.policy.max_addr_message_entries)
        .max(1);
    addresses.truncate(sample_limit);
    let session_limit = sample_limit.saturating_mul(2);
    let allowed = {
        let mut peers = inner.peers.lock().await;
        peers.get_mut(&source).is_some_and(|peer| {
            peer.info.addr_budget.try_spend(
                addresses.len().max(1),
                Instant::now(),
                session_limit,
                1,
            )
        })
    };
    if !allowed {
        log_remote_error(
            inner,
            source.ip(),
            "addr throttled",
            "peer exceeded address announcement budget",
        )
        .await;
        return Ok(());
    }
    let now = current_unix_seconds();
    let tolerance = inner.policy.addr_timestamp_tolerance.as_secs();
    let mut accepted = Vec::new();
    {
        let mut book = inner.peer_book.lock().await;
        for entry in addresses {
            if entry.timestamp != 0 && now.abs_diff(entry.timestamp) > tolerance {
                continue;
            }
            if inner.is_local_endpoint(entry.address)
                || !acceptable_learned_address(
                    entry.address,
                    inner.policy.allow_private_peer_addresses,
                )
            {
                continue;
            }
            if !atlas::admit(inner, entry.address, &format!("peer:{}", source.ip())).await { continue; }
            match book.insert(entry.address, now, AddressSource::Relay) {
                InsertOutcome::Added | InsertOutcome::Updated => {
                    if matches!(
                        book.get(&entry.address).map(|known| known.source),
                        Some(AddressSource::Relay)
                    ) && accepted.len() < inner.policy.max_addr_message_entries
                    {
                        accepted.push(PeerAddress::new(entry.address, now));
                    }
                }
                InsertOutcome::RejectedDuplicateGroup
                | InsertOutcome::RejectedFull
                | InsertOutcome::RejectedInvalid => {}
            }
        }
    }
    if !accepted.is_empty() {
        let mut gossip = inner.gossip_addresses.lock().await;
        let capacity = inner.policy.max_known_peer_addresses.max(1);
        for entry in accepted {
            if gossip.len() >= capacity {
                break;
            }
            if !gossip.iter().any(|known| known.address == entry.address) {
                gossip.push(entry);
            }
        }
    }
    Ok(())
}

async fn note_ip_fault(
    faults: &Mutex<BTreeMap<IpAddr, IpFaultEntry>>,
    ip: IpAddr,
    window: Duration,
    threshold: u32,
    maximum_entries: usize,
) -> bool {
    let now = Instant::now();
    let mut faults = faults.lock().await;
    faults.retain(|_, entry| now.duration_since(entry.first_at) <= window);
    // Reuse the configured IP-discouragement history budget. Rotating source
    // addresses must not grow this map or its pruning work without a bound.
    // A zero discouragement budget disables bans, not the tracking bound.
    let maximum_entries = maximum_entries.max(1);
    if !faults.contains_key(&ip) {
        while faults.len() >= maximum_entries {
            let Some(oldest) = faults
                .iter()
                .min_by_key(|(_, entry)| entry.first_at)
                .map(|(address, _)| *address)
            else {
                break;
            };
            faults.remove(&oldest);
        }
    }
    let entry = faults.entry(ip).or_insert(IpFaultEntry {
        count: 0,
        first_at: now,
    });
    entry.count = entry.count.saturating_add(1);
    entry.count >= threshold
}

async fn note_handshake_failure(inner: &NodeInner, ip: IpAddr) {
    if ip.is_loopback() && inner.policy.allow_private_peer_addresses {
        return;
    }
    let threshold = inner
        .policy
        .max_ip_protocol_violations
        .saturating_mul(2)
        .max(1);
    if inner.policy.max_ip_protocol_violations > 0
        && note_ip_fault(
            &inner.handshake_failures,
            ip,
            inner.policy.ip_violation_window,
            threshold,
            inner.policy.max_discouraged_peers,
        )
        .await
    {
        discourage_peer(inner, ip).await;
    }
}

async fn should_disconnect_peer(inner: &NodeInner, address: SocketAddr) -> bool {
    // Isolation blocks *new learned dials*; an operator explicitly cuts an
    // existing cross-group link with `disconnectpeer`. Connections are never
    // torn down implicitly, which keeps intra-group links stable during a
    // controlled partition.
    inner.manual_disconnects.lock().await.remove(&address)
}

#[cfg(test)]
fn select_outbound_candidates(
    peers: Vec<SocketAddr>,
    local_address: SocketAddr,
    maximum: usize,
    seed: u64,
) -> Vec<SocketAddr> {
    if maximum == 0 {
        return Vec::new();
    }
    let mut shuffled = peers;
    shuffle_addresses(&mut shuffled, seed);
    let mut selected = Vec::new();
    let mut seen_addresses = BTreeSet::new();
    let mut seen_ips = BTreeSet::new();
    let mut seen_groups = BTreeSet::new();
    for address in shuffled {
        if address == local_address
            || !seen_addresses.insert(address)
            || !seen_ips.insert(address.ip())
            || !seen_groups.insert(network_group(address.ip()))
        {
            continue;
        }
        selected.push(address);
        if selected.len() >= maximum {
            break;
        }
    }
    selected
}

#[cfg(test)]
fn shuffle_addresses(addresses: &mut [SocketAddr], mut seed: u64) {
    if addresses.len() < 2 {
        return;
    }
    for index in (1..addresses.len()).rev() {
        seed = splitmix64(seed);
        let swap_with = (seed as usize) % (index + 1);
        addresses.swap(index, swap_with);
    }
}

#[cfg(test)]
fn splitmix64(mut value: u64) -> u64 {
    value = value.wrapping_add(0x9e37_79b9_7f4a_7c15);
    let mut mixed = value;
    mixed = (mixed ^ (mixed >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    mixed = (mixed ^ (mixed >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    mixed ^ (mixed >> 31)
}

fn random_u64() -> Result<u64, NodeError> {
    let mut bytes = [0_u8; 8];
    getrandom::fill(&mut bytes).map_err(NodeError::Random)?;
    Ok(u64::from_le_bytes(bytes))
}

fn network_group(address: IpAddr) -> NetworkGroup {
    address_group(SocketAddr::new(address, 0))
}

fn overlaps_outbound_group(left: SocketAddr, right: SocketAddr) -> bool {
    if left.ip().is_loopback() && right.ip().is_loopback() {
        return false;
    }
    left.ip() == right.ip() || network_group(left.ip()) == network_group(right.ip())
}

struct PeerSessionReport {
    established: bool,
    connected_for: Duration,
}

impl PeerSessionReport {
    fn rejected() -> Self {
        Self {
            established: false,
            connected_for: Duration::ZERO,
        }
    }
}

async fn run_peer(
    mut stream: TcpStream,
    address: SocketAddr,
    inbound: bool,
    inner: Arc<NodeInner>,
    inbound_handshake: Option<HandshakeAdmission>,
) -> PeerSessionReport {
    let session_started = Instant::now();
    let handshake = timeout(
        inner.policy.handshake_timeout,
        perform_handshake(&mut stream, &inner),
    )
    .await;
    let remote = match handshake {
        Ok(Ok(remote)) => remote,
        Ok(Err(error)) => {
            log_remote_error(
                &inner,
                address.ip(),
                "handshake rejected",
                &error.to_string(),
            )
            .await;
            if inbound {
                inner.inbound_rejections.record(Rejection::HandshakeFailed);
                note_handshake_failure(&inner, address.ip()).await;
            }
            return PeerSessionReport::rejected();
        }
        Err(_) => {
            log_remote_error(&inner, address.ip(), "handshake timed out", "timeout").await;
            if inbound {
                inner.inbound_rejections.record(Rejection::HandshakeFailed);
                note_handshake_failure(&inner, address.ip()).await;
            }
            return PeerSessionReport::rejected();
        }
    };
    // Crawl and DHT callback clients can connect inbound, but are not
    // full-node synchronization routes and must not occupy outbound slots.
    if !inbound && remote.services & SERVICE_NETWORK == 0 {
        return PeerSessionReport::rejected();
    }
    let (mut reader, mut writer) = stream.into_split();
    let (writer_sender, mut receiver) = mpsc::channel(inner.policy.writer_queue_capacity);
    let sender = OutboundSender::new(
        writer_sender,
        Arc::new(Semaphore::new(inner.policy.max_outbound_peer_bytes)),
        inner.outbound_bytes.clone(),
        inner.policy.message_progress_timeout,
    );
    let relaxed_group = !inbound && inner.outbound.lock().await.relaxed_groups.contains(&address);
    {
        let mut peers = inner.peers.lock().await;
        if peers.contains_key(&address) {
            if inbound {
                inner.inbound_rejections.record(Rejection::Duplicate);
            }
            return PeerSessionReport::rejected();
        }
        if peers
            .values()
            .any(|peer| peer.info.node_id == remote.node_id)
        {
            drop(peers);
            if inbound {
                inner.inbound_rejections.record(Rejection::Duplicate);
            } else {
                inner
                    .duplicate_routes
                    .lock()
                    .await
                    .insert(address, remote.node_id);
            }
            request_dial_wake(&inner);
            return PeerSessionReport::rejected();
        }
        if !inbound
            && !address.ip().is_loopback()
            && inner.connection_diversity
            && peers.iter().any(|(peer_address, peer)| {
                !peer.info.inbound && overlaps_outbound_group(*peer_address, address)
            })
            && !(relaxed_group
                && !peers.iter().any(|(peer_address, peer)| !peer.info.inbound && peer_address.ip() == address.ip())
                && peers.iter().filter(|(peer_address, peer)| !peer.info.inbound && address_group(**peer_address) == address_group(address)).count() < 2)
        {
            return PeerSessionReport::rejected();
        }
        if !inbound && peers.values().filter(|peer| !peer.info.inbound).count() >= inner.policy.max_outbound_peers {
            return PeerSessionReport::rejected();
        }
        if inbound
            && let Err(reason) = check_inbound_established(&inner, address, &peers)
        {
            inner.inbound_rejections.record(reason);
            return PeerSessionReport::rejected();
        }
        peers.insert(
            address,
            PeerConnection {
                info: PeerRecord {
                    node_id: remote.node_id,
                    services: remote.services,
                    inbound,
                    protocol_version: remote.protocol_version,
                    reported_height: remote.height,
                    reported_best_hash: remote.best_hash,
                    validated_header: None,
                    validated_block: None,
                    connected_at: Instant::now(),
                    last_activity: Instant::now(),
                    protocol_violations: 0,
                    getdata_budget: TokenBucket::full(
                        inner.policy.max_getdata_items_per_peer_burst,
                        Instant::now(),
                    ),
                    getdata_response_bytes_budget: TokenBucket::full(
                        inner.policy.max_getdata_response_bytes_per_peer_burst,
                        Instant::now(),
                    ),
                    addr_budget: TokenBucket::full(
                        inner
                            .policy
                            .max_addr_exchange_entries
                            .min(inner.policy.max_addr_message_entries)
                            .max(1)
                            .saturating_mul(2),
                        Instant::now(),
                    ),
                    last_addr_exchange_request: None,
                    getblocks_budget: TokenBucket::full(
                        inner.policy.max_getblocks_work_per_peer_burst,
                        Instant::now(),
                    ),
                    transaction_budget: TokenBucket::full(
                        inner.policy.max_transaction_submit_work_per_peer_burst,
                        Instant::now(),
                    ),
                    block_budget: TokenBucket::full(
                        inner.policy.max_block_submit_work_per_peer_burst,
                        Instant::now(),
                    ),
                },
                sender: sender.clone(),
            },
        );
    }
    // Authenticating a peer does not release its pending reservation before
    // the established slot is checked and inserted under the peer-map lock.
    // Preserve the combined per-IP lifetime guard outside MAINNET.
    let _legacy_source_guard = inbound_handshake.and_then(|admission| {
        if inner.params.network == Network::Mainnet {
            None
        } else {
            admission.source
        }
    });
    if !inbound {
        let mut outbound = inner.outbound.lock().await;
        outbound.connecting.remove(&address);
        outbound.relaxed_groups.remove(&address);
    }
    inner.duplicate_routes.lock().await.remove(&address);
    // A fresh session for this address supersedes any stale one-shot
    // disconnect request left from a previous generation.
    inner.manual_disconnects.lock().await.remove(&address);
    println!(
        "handshake complete: {address} ({})",
        if inbound { "inbound" } else { "outbound" }
    );
    atlas::on_connected(&inner, address, inbound, &sender, remote.services).await;
    send_initial_addresses(&inner, address, &sender, remote.services).await;
    if !inbound {
        request_address_sample(&inner, &sender, remote.services).await;
    }
    let locator = {
        let state = inner.state.lock().await;
        block_locator(&state.chain, inner.policy.max_inventory_items)
    };
    let _ = sender.try_send(
        Message::GetBlocks {
            locator,
            stop: Hash256::ZERO,
        },
        &inner.params,
        &inner.policy,
    );

    enum WriterExit {
        QueueClosed,
        Failed(FrameError),
        TimedOut,
    }

    let writer_progress_timeout = inner.policy.message_progress_timeout;
    let writer_progress = sender.clone();
    let (writer_exit, mut writer_exited) = tokio::sync::oneshot::channel();
    let writer_task = spawn_node_task(&inner, async move {
        let exit = loop {
            let Some(frame) = receiver.recv().await else {
                break WriterExit::QueueClosed;
            };
            match timeout(
                writer_progress_timeout,
                write_frame(&mut writer, &frame.bytes),
            )
            .await
            {
                Ok(Ok(())) => writer_progress.record_written_frame(),
                Ok(Err(error)) => break WriterExit::Failed(error),
                Err(_) => {
                    writer_progress.record_writer_progress_timeout();
                    break WriterExit::TimedOut;
                }
            }
        };
        let _ = writer_exit.send(exit);
    });
    let mut shutdown = inner.shutdown.subscribe();
    let mut disconnect_epoch = inner.disconnect_epoch.subscribe();
    let mut next_ping = Instant::now() + inner.policy.ping_interval;
    let mut idle_deadline = Instant::now() + inner.policy.idle_timeout;
    // At most one deferred block per connection: bounded, no queue.
    let mut deferred_block: Option<DeferredBlockRetry> = None;
    let result: Result<(), NodeError> = loop {
        if *shutdown.borrow() {
            break Ok(());
        }
        let now = Instant::now();
        if now >= idle_deadline {
            break Err(NodeError::IncompatiblePeer("idle timeout"));
        }
        if now >= next_ping {
            let nonce = monotonic_nonce();
            let deadline = now + inner.policy.message_progress_timeout;
            match send_response_frame(&inner, &sender, Message::Ping(nonce), deadline).await {
                Ok(true) => {}
                Ok(false) => break Ok(()),
                Err(error) => break Err(error),
            }
            next_ping = now + inner.policy.ping_interval;
        }
        // Re-request a block that local saturation deferred, through the
        // existing GetData path, while the hash is still unknown. Bounded
        // attempts and exponential backoff; no queue and no scheduler.
        if let Some(retry) = deferred_block
            && now >= retry.retry_at
        {
            let still_unknown = {
                let state = inner.state.lock().await;
                !state.contains_block(&retry.hash) && !state.orphans.contains_key(&retry.hash)
            };
            if !still_unknown || retry.attempts >= MAX_DEFERRED_BLOCK_RETRIES {
                deferred_block = None;
            } else {
                let deadline = now + inner.policy.message_progress_timeout;
                let request = Message::GetData(vec![InventoryItem {
                    kind: InventoryKind::Block,
                    hash: retry.hash,
                }]);
                match send_response_frame(&inner, &sender, request, deadline).await {
                    Ok(true) => {}
                    Ok(false) => break Ok(()),
                    Err(error) => break Err(error),
                }
                deferred_block = Some(DeferredBlockRetry {
                    hash: retry.hash,
                    attempts: retry.attempts + 1,
                    retry_at: now + deferred_block_backoff(retry.attempts + 1),
                });
            }
        }
        let mut wait_timeout = min_duration(idle_deadline - now, next_ping - now);
        if let Some(retry) = &deferred_block {
            wait_timeout =
                min_duration(wait_timeout, retry.retry_at.saturating_duration_since(now));
        }
        let readable = tokio::select! {
            biased;
            changed = shutdown.changed() => {
                // Shutdown must end the connection loop promptly instead of
                // waiting out the idle/ping deadline.
                let _ = changed;
                break Ok(());
            }
            changed = disconnect_epoch.changed() => {
                let _ = changed;
                if should_disconnect_peer(&inner, address).await {
                    break Ok(());
                }
                continue;
            }
            exit = &mut writer_exited => {
                // The writer owns the only proof that this connection can make
                // outbound progress. Once it stops, remove the peer immediately
                // instead of retaining a peer-table entry until the idle timeout.
                break Err(match exit {
                    Ok(WriterExit::TimedOut) => NodeError::OutboundProgressTimeout,
                    Ok(WriterExit::Failed(error)) => NodeError::Frame(error),
                    Ok(WriterExit::QueueClosed) | Err(_) => {
                        NodeError::IncompatiblePeer("outbound writer stopped")
                    }
                });
            }
            readable = timeout(wait_timeout, reader.readable()) => readable,
        };
        if readable.is_err() {
            continue;
        }
        let mut first = [0_u8; 1];
        match reader.try_read(&mut first) {
            Ok(0) => break Ok(()),
            Ok(1) => {}
            Ok(_) => unreachable!("single-byte buffer accepted more than one byte"),
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => continue,
            Err(error) => {
                // A reset at a frame boundary is a transport close (for
                // example, a crashed peer), not evidence of malformed
                // protocol data.
                break Err(NodeError::Frame(FrameError::Io(error)));
            }
        }
        match timeout(
            inner.policy.message_progress_timeout,
            read_message_after_first_byte(&mut reader, first[0], &inner.params, &inner.policy),
        )
        .await
        {
            Ok(Ok(message)) => {
                let active_at = Instant::now();
                idle_deadline = active_at + inner.policy.idle_timeout;
                if let Some(peer) = inner.peers.lock().await.get_mut(&address) {
                    peer.info.last_activity = active_at;
                }
                match handle_message(&inner, address, &sender, message).await {
                    Ok(Some(hash)) => {
                        // Arm or keep the bounded retry for the deferred hash.
                        match deferred_block {
                            Some(retry) if retry.hash == hash => {}
                            _ => {
                                deferred_block = Some(DeferredBlockRetry {
                                    hash,
                                    attempts: 0,
                                    retry_at: Instant::now() + deferred_block_backoff(1),
                                });
                            }
                        }
                    }
                    Ok(None) => {}
                    Err(error) => break Err(error),
                }
            }
            Ok(Err(FrameError::ConnectionClosed)) => break Ok(()),
            // A reset or EOF mid-frame can be a timed-out writer or a restart.
            // Discouragement applies to malformed frames, not transport loss.
            Ok(Err(error @ FrameError::Io(_))) => break Err(NodeError::Frame(error)),
            Ok(Err(error)) => {
                if inbound {
                    // Malformed established traffic remains a direct,
                    // time-bounded discouragement. It is not a consensus
                    // input and never affects chain storage.
                    discourage_peer(&inner, address.ip()).await;
                }
                break Err(NodeError::Frame(error));
            }
            Err(_) => break Err(NodeError::IncompatiblePeer("message progress timeout")),
        }
    };
    // Close both halves before waiting for canonical state ownership. A
    // surviving writer can leave the remote waiting on an abandoned session.
    writer_task.abort();
    drop(reader);
    let _ = writer_task.await;
    {
        // A new session at this address must not inherit old request records.
        let mut peers = inner.peers.lock().await;
        inner.inventory_requests.lock().await.retain_source(address);
        inner.pending_requests.lock().await.clear_source(address);
        inner.manual_disconnects.lock().await.remove(&address);
        peers.remove(&address);
    }
    if let Ok(_ownership) = acquire_write_ownership(&inner).await {
        let mut state = inner.state.lock().await;
        let state = state_for_write(&inner, &mut state);
        if state.orphans.clear_source(address) {
            state.revision = state.revision.saturating_add(1);
        }
    }

    if let Err(error) = result {
        log_remote_error(&inner, address.ip(), "disconnected", &error.to_string()).await;
    }
    PeerSessionReport {
        established: true,
        connected_for: session_started.elapsed(),
    }
}

async fn perform_handshake(
    stream: &mut TcpStream,
    inner: &NodeInner,
) -> Result<VersionMessage, NodeError> {
    perform_handshake_with_session(stream, inner, inner.node_id).await
}

// A bounded discovery-only callback is a separate short-lived session. Its session nonce
// cannot alias the existing long-lived connection and does not change network identity.
async fn perform_handshake_with_session(stream: &mut TcpStream, inner: &NodeInner, session_id: u64) -> Result<VersionMessage, NodeError> {
    let local = {
        let state = inner.state.lock().await;
        VersionMessage {
            protocol_version: NETWORK_PROTOCOL_VERSION,
            network_id: inner.params.network_id.to_owned(),
            genesis_hash: state.chain.genesis_hash(),
            height: state.chain.height(),
            best_hash: state.chain.tip().hash(),
            node_id: session_id,
            services: if session_id == inner.node_id { SERVICE_NETWORK } else { 0 }
                | if inner.discovery_enabled && inner.peer_exchange_enabled { SERVICE_ADDR_RELAY_V1 | SERVICE_ADDR_EXCHANGE_V2 } else { 0 }
                | if inner.dht_enabled { SERVICE_DHT_V1 } else { 0 },
            pq_consensus_profile: inner.params.post_quantum_consensus_profile(),
        }
    };
    write_message(
        stream,
        &Message::Version(local.clone()),
        &inner.params,
        &inner.policy,
    )
    .await?;
    let remote = match read_message(stream, &inner.params, &inner.policy).await? {
        Message::Version(version) => version,
        _ => return Err(NodeError::IncompatiblePeer("version must be first")),
    };
    if remote.protocol_version != NETWORK_PROTOCOL_VERSION {
        return Err(NodeError::IncompatiblePeer("protocol version"));
    }
    if remote.network_id != inner.params.network_id {
        return Err(NodeError::IncompatiblePeer("network identity"));
    }
    if remote.genesis_hash != local.genesis_hash {
        return Err(NodeError::IncompatiblePeer("genesis hash"));
    }
    if remote.pq_consensus_profile != local.pq_consensus_profile {
        return Err(NodeError::IncompatiblePeer("PQ consensus profile"));
    }
    if remote.node_id == session_id {
        return Err(NodeError::IncompatiblePeer("self connection"));
    }
    write_message(stream, &Message::VerAck, &inner.params, &inner.policy).await?;
    if read_message(stream, &inner.params, &inner.policy).await? != Message::VerAck {
        return Err(NodeError::IncompatiblePeer("verack required"));
    }
    Ok(remote)
}

/// Awaits bounded outbound capacity for one prepared response frame while
/// staying responsive to node shutdown.
///
/// Returns `false` when shutdown was observed first: serving stops immediately
/// instead of holding node shutdown for the progress deadline, and the sticky
/// shutdown flag ends the connection on its next loop pass.
async fn place_outbound_frame(
    inner: &NodeInner,
    sender: &OutboundSender,
    frame: PreparedFrame,
    deadline: Instant,
) -> Result<bool, NodeError> {
    let mut shutdown = inner.shutdown.subscribe();
    tokio::select! {
        biased;
        _ = async {
            if *shutdown.borrow() {
                return;
            }
            let _ = shutdown.changed().await;
        } => Ok(false),
        placed = sender.send_before(frame, deadline) => {
            placed.map_err(NodeError::from)?;
            Ok(true)
        }
    }
}

/// Bounded placement for one frame that answers the connected peer's own
/// traffic (ping replies, inventory and block requests). Encoding happens
/// exactly once; a saturated writer queue or byte budget is retried through
/// the bounded awaited placement instead of being treated as a peer fault.
/// Only a deadline expiry (no progress) or an ended connection fails.
async fn send_response_frame(
    inner: &NodeInner,
    sender: &OutboundSender,
    message: Message,
    deadline: Instant,
) -> Result<bool, NodeError> {
    let frame =
        OutboundSender::prepare(message, &inner.params, &inner.policy).map_err(NodeError::from)?;
    match sender.try_place(frame) {
        Ok(()) => Ok(true),
        Err((frame, _retryable)) => place_outbound_frame(inner, sender, frame, deadline).await,
    }
}

/// Loads one non-active body from its authenticated archival location.
///
/// The state lock is never held across the blocking read. A cache hit is an
/// exact-hash copy that was inserted only after a successful hash check. Missing
/// or corrupt storage returns an error to the caller; serving converts that into
/// `NotFound` rather than exposing unverified bytes.
async fn read_side_block(
    inner: &Arc<NodeInner>,
    hash: Hash256,
) -> Result<Option<Block>, NodeError> {
    {
        let state = inner.state.lock().await;
        if let Some(block) = state.block_index.resident_block(&hash) {
            return Ok(Some(block.clone()));
        }
    }
    if let Some(block) = inner.side_body_cache.get(&hash) {
        return Ok(Some((*block).clone()));
    }
    let Some(store) = inner.store.clone() else {
        return Ok(None);
    };
    let permit = inner
        .side_read_jobs
        .clone()
        .acquire_owned()
        .await
        .map_err(|_| NodeError::BlockValidationWorkerStopped)?;
    let cache = Arc::clone(&inner.side_body_cache);
    let (block, encoded_size) = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        let (block, encoded_size) = store
            .read_block_with_size(hash)?
            .ok_or(StoreError::MissingBlock(hash))?;
        Ok::<(Block, usize), StoreError>((block, encoded_size))
    })
    .await
    .map_err(|_| NodeError::BlockValidationWorkerStopped)??;
    cache.insert(hash, block.clone(), encoded_size);
    Ok(Some(block))
}

/// Resolves one GetData item without retaining a state lock across archival I/O.
async fn getdata_message(
    inner: &Arc<NodeInner>,
    item: &InventoryItem,
) -> Result<Option<Message>, NodeError> {
    enum Deferred {
        Block(Hash256),
        Transaction { block: Hash256, id: Hash256 },
    }

    let requested_transaction = match item.kind {
        InventoryKind::Transaction => Some(item.hash),
        InventoryKind::Block => None,
    };
    let (immediate, deferred) = {
        let state = inner.state.lock().await;
        match item.kind {
            InventoryKind::Block => match state.active_block(&item.hash) {
                Some(block) => (Some(Message::Block(block.clone())), None),
                None if state.block_index.contains_key(&item.hash) => {
                    (None, Some(Deferred::Block(item.hash)))
                }
                None => (None, None),
            },
            InventoryKind::Transaction => {
                if let Some(transaction) = state.mempool.get(&item.hash) {
                    (Some(Message::Transaction(transaction.clone())), None)
                } else if let Some(transaction) = state.get_confirmed_transaction(item.hash) {
                    (Some(Message::Transaction(transaction.clone())), None)
                } else if let Some(transaction) = state.block_index.resident_transaction(item.hash)
                {
                    (Some(Message::Transaction(transaction)), None)
                } else if let Some(block) = inner.side_body_cache.transaction_block(&item.hash) {
                    (
                        None,
                        Some(Deferred::Transaction {
                            block,
                            id: item.hash,
                        }),
                    )
                } else {
                    (None, None)
                }
            }
        }
    };
    if let Some(message) = immediate {
        return Ok(Some(message));
    }
    match deferred {
        Some(Deferred::Block(hash)) => Ok(read_side_block(inner, hash).await?.map(Message::Block)),
        Some(Deferred::Transaction { block, id }) => {
            let Some(block) = read_side_block(inner, block).await? else {
                return Ok(None);
            };
            Ok(block
                .transactions
                .into_iter()
                .find(|transaction| transaction.txid() == id)
                .map(Message::Transaction))
        }
        None => {
            let Some(id) = requested_transaction else {
                return Ok(None);
            };
            let Some(store) = inner.store.clone() else {
                return Ok(None);
            };
            let permit = inner
                .side_read_jobs
                .clone()
                .acquire_owned()
                .await
                .map_err(|_| NodeError::BlockValidationWorkerStopped)?;
            let Some(block) = tokio::task::spawn_blocking(move || {
                let _permit = permit;
                store.transaction_block(id)
            })
            .await
            .map_err(|_| NodeError::BlockValidationWorkerStopped)??
            else {
                return Ok(None);
            };
            let Some(block) = read_side_block(inner, block).await? else {
                return Ok(None);
            };
            Ok(block
                .transactions
                .into_iter()
                .find(|transaction| transaction.txid() == id)
                .map(Message::Transaction))
        }
    }
}

async fn handle_message(
    inner: &Arc<NodeInner>,
    source: SocketAddr,
    sender: &OutboundSender,
    message: Message,
) -> Result<Option<Hash256>, NodeError> {
    // Set when a block could not be installed because validation capacity or
    // the candidate revision was temporarily unavailable; the connection
    // re-requests exactly this hash after a bounded backoff.
    let mut deferred: Option<Hash256> = None;
    match message {
        Message::Version(_) | Message::VerAck => {
            return Err(NodeError::IncompatiblePeer("duplicate handshake message"));
        }
        Message::Ping(nonce) => {
            let deadline = Instant::now() + inner.policy.message_progress_timeout;
            if !send_response_frame(inner, sender, Message::Pong(nonce), deadline).await? {
                return Ok(None);
            }
        }
        Message::Pong(_) => {}
        Message::Inv(items) => {
            // Inventory deduplication is a bounded, best-effort relay cache:
            // it is not an input to block acceptance and is not part of the
            // authoritative chainstate, so it needs no state revision. Take one
            // immutable snapshot under a shared ownership permit and filter
            // outside the state mutex. The shared permit excludes the
            // installation writer for exactly this bounded filter, so the
            // snapshot cannot be deep-cloned by `Arc::make_mut`, while other
            // readers and validation workers proceed concurrently.
            let snapshot_ownership = inner.state_ownership.clone().read_owned().await;
            let state = {
                let guard = inner.state.lock().await;
                Arc::clone(&guard)
            };
            let unknown = items
                .into_iter()
                .filter(|item| match item.kind {
                    InventoryKind::Transaction => {
                        !state.mempool.contains(&item.hash)
                            && state.get_confirmed_transaction(item.hash).is_none()
                    }
                    InventoryKind::Block => {
                        !state.contains_block(&item.hash) && !state.orphans.contains_key(&item.hash)
                    }
                })
                .collect::<Vec<_>>();
            drop(state);
            drop(snapshot_ownership);
            let missing = if unknown.is_empty() {
                unknown
            } else {
                let mut requests = inner.inventory_requests.lock().await;
                let mut pending = inner.pending_requests.lock().await;
                let now = Instant::now();
                let mut slots = block_request_window(&inner.params, &inner.policy)
                    .saturating_sub(pending.block_requests_from(source));
                let mut missing = Vec::new();
                for item in unknown {
                    let block = item.kind == InventoryKind::Block;
                    if block && slots == 0 {
                        continue;
                    }
                    if !requests.insert(item.kind, item.hash, source) {
                        continue;
                    }
                    slots = slots.saturating_sub(usize::from(block));
                    pending.record(
                        item.kind, item.hash, source, now,
                        inner.policy.max_pending_object_requests,
                        inner.policy.object_request_retry_interval,
                    );
                    missing.push(item);
                }
                missing
            };
            if !missing.is_empty() {
                let deadline = Instant::now() + inner.policy.message_progress_timeout;
                if !send_response_frame(inner, sender, Message::GetData(missing), deadline).await? {
                    return Ok(None);
                }
            }
        }
        Message::GetData(items) => {
            if !spend_getdata_budget(inner, source, items.len()).await? {
                return Ok(None);
            }
            // Resolve one item at a time. Active bodies are cloned from the
            // immutable snapshot; a retained side body is loaded only after the
            // short metadata lookup released the state lock. Item tokens bound
            // those lookups, and the exact encoded frame is byte-charged before
            // it can consume queue capacity or outbound bandwidth.
            for item in items {
                let message = match getdata_message(inner, &item).await {
                    Ok(Some(message)) => message,
                    Ok(None) => Message::NotFound(vec![item]),
                    Err(error) => {
                        eprintln!(
                            "archival block serving failed for {}: {error}; responding NotFound",
                            item.hash
                        );
                        Message::NotFound(vec![item])
                    }
                };
                let frame = OutboundSender::prepare(message, &inner.params, &inner.policy)
                    .map_err(NodeError::from)?;
                if !spend_getdata_response_bytes_budget(inner, source, frame.bytes.len()).await? {
                    return Ok(None);
                }
                let deadline = Instant::now() + inner.policy.message_progress_timeout;
                if !place_outbound_frame(inner, sender, frame, deadline).await? {
                    return Ok(None);
                }
            }
        }
        Message::Transaction(transaction) => {
            // Remote submissions are charged against a bounded work budget
            // before any signature verification is attempted.
            let submitted_hash = transaction.txid();
            let work = transaction_work_units(&transaction, &inner.policy);
            if !spend_transaction_budget(inner, source, work).await? {
                return Ok(None);
            }
            let (id, rejected) = {
                let _ownership = acquire_write_ownership(inner).await?;
                let mut state = inner.state.lock().await;
                let state = state_for_write(inner, &mut state);
                let policy = inner.policy.clone();
                let admitted: Result<Option<Hash256>, MempoolError> = {
                    let NodeState {
                        chain,
                        mempool,
                        recent_transactions,
                        ..
                    } = state;
                    match mempool.admit(transaction, chain, &policy) {
                        Ok(id) => {
                            recent_transactions.insert(id);
                            Ok(Some(id))
                        }
                        Err(MempoolError::Duplicate(_)) => Ok(None),
                        Err(error) => Err(error),
                    }
                };
                match admitted {
                    Ok(id) => {
                        if id.is_some() {
                            state.revision = state.revision.saturating_add(1);
                        }
                        (id, None)
                    }
                    Err(error) => (None, Some(error)),
                }
            };
            if rejected.is_none() {
                inner
                    .pending_requests
                    .lock()
                    .await
                    .satisfy(InventoryKind::Transaction, submitted_hash);
            }
            if let Some(error) = rejected {
                log_remote_error(
                    inner,
                    source.ip(),
                    "transaction rejected",
                    &error.to_string(),
                )
                .await;
                // A submission this node cannot validate against consensus stays
                // a peer fault, exactly as before this phase. Relay-policy
                // rejections (capacity, priority, conflict, size) are not: a
                // consensus-valid transaction is not malicious merely because
                // local policy would not admit it right now, and the submission
                // has already consumed a bounded share of the peer's budget.
                if matches!(error, MempoolError::Consensus(_)) {
                    note_protocol_violation(inner, source).await?;
                }
            }
            if let Some(id) = id {
                println!("transaction accepted from {source}: {id}");
                broadcast(
                    inner,
                    Message::Inv(vec![InventoryItem {
                        kind: InventoryKind::Transaction,
                        hash: id,
                    }]),
                    Some(source),
                )
                .await;
            }
        }
        Message::Block(block) => {
            let height = block.header.height;
            let work = encoded_block_len(&block).max(1);
            if !spend_block_budget(inner, source, work).await? {
                return Ok(None);
            }
            let block_hash = block.hash();
            let outcome = process_incoming_block_from(
                inner,
                block,
                Some(current_unix_time_secs()),
                Some(source),
            )
            .await;
            match outcome {
                Ok(outcome) => {
                    let full = outcome.accepted.contains(&block_hash);
                    let header_only = outcome.deferred.contains(&block_hash);
                    let retained = header_only
                        && inner.state.lock().await.deferred_branches.contains_key(&block_hash);
                    if (full || retained)
                        && let Some(connection) = inner.peers.lock().await.get_mut(&source)
                    {
                        let peer = &mut connection.info;
                        if peer.validated_header.is_none_or(|(previous, _)| height >= previous) {
                            peer.validated_header = Some((height, block_hash));
                        }
                        if full && peer.validated_block.is_none_or(|(previous, _)| height >= previous) {
                            peer.validated_block = Some((height, block_hash));
                        }
                    }
                    let mut drained_request = false;
                    if !header_only || retained {
                        let mut pending = inner.pending_requests.lock().await;
                        let requested = pending.entries.contains_key(&(InventoryKind::Block, block_hash));
                        pending.satisfy(InventoryKind::Block, block_hash);
                        drained_request = requested && pending.block_requests_from(source) == 0;
                    }
                    for hash in &outcome.deferred {
                        println!("block deferred from {source}: {hash}");
                    }
                    let accepted = !outcome.accepted.is_empty();
                    for hash in outcome.accepted {
                        println!("block accepted from {source}: {hash}");
                        broadcast(
                            inner,
                            Message::Inv(vec![InventoryItem {
                                kind: InventoryKind::Block,
                                hash,
                            }]),
                            Some(source),
                        )
                        .await;
                    }
                    let deadline = Instant::now() + inner.policy.message_progress_timeout;
                    for parent in outcome.missing_parents {
                        let request = Message::GetData(vec![InventoryItem {
                            kind: InventoryKind::Block,
                            hash: parent,
                        }]);
                        if !send_response_frame(inner, sender, request, deadline).await? {
                            return Ok(None);
                        }
                    }
                    if outcome.reorganized {
                        println!("chain reorganization completed");
                    }
                    // A bounded pull window deliberately leaves later
                    // inventory unrequested. Refill after the last reply,
                    // including when that reply is an accepted side body or
                    // a retained deep candidate. A retained hash is a download
                    // position only; replay still decides whether it can win.
                    if drained_request || (accepted && !inner.pending_requests.lock().await.has_blocks()) {
                        let locator = {
                            let state = inner.state.lock().await;
                            let limit = inner.policy.max_inventory_items;
                            let continuation = (retained
                                && limit > 0
                                && state.deferred_branches.contains_key(&block_hash))
                                .then_some(block_hash);
                            let mut locator =
                                block_locator(&state.chain, limit - usize::from(continuation.is_some()));
                            if let Some(hash) = continuation {
                                locator.insert(0, hash);
                            }
                            locator
                        };
                        let deadline = Instant::now() + inner.policy.message_progress_timeout;
                        let request = Message::GetBlocks { locator, stop: Hash256::ZERO };
                        if !send_response_frame(inner, sender, request, deadline).await? {
                            return Ok(None);
                        }
                    }
                    for rejected in outcome.rejected_orphans {
                        eprintln!(
                            "orphan block rejected after parent resolution: {}: {}",
                            rejected.hash, rejected.error
                        );
                        if let Some(origin) = rejected.source {
                            if origin == source {
                                note_protocol_violation(inner, origin).await?;
                            } else {
                                note_deferred_protocol_violation(inner, origin).await;
                            }
                        }
                    }
                }
                Err(NodeError::BlockValidationBusy | NodeError::StaleBlockValidation) => {
                    #[cfg(test)]
                    inner
                        .block_validation_deferrals
                        .fetch_add(1, Ordering::Relaxed);
                    eprintln!(
                        "block processing deferred for {source}: validation capacity changed"
                    );
                    // Report the deferred hash so the connection can re-request
                    // it through the existing GetData path after a bounded
                    // backoff. Temporary local saturation is not a peer fault.
                    deferred = Some(block_hash);
                }
                Err(error) => {
                    inner
                        .pending_requests
                        .lock()
                        .await
                        .satisfy(InventoryKind::Block, block_hash);
                    let local_storage_fault = matches!(&error, NodeError::Store(_));
                    // Block submissions are remotely controlled. Route this
                    // high-volume diagnostic through the same bounded
                    // per-source suppression used by other remote errors so
                    // repeated invalid blocks cannot amplify the log stream.
                    log_remote_error(inner, source.ip(), "block rejected", &error.to_string())
                        .await;
                    if !local_storage_fault {
                        note_protocol_violation(inner, source).await?;
                    }
                }
            }
        }
        Message::GetBlocks { locator, stop } => {
            if !spend_getblocks_budget(inner, source, locator.len()).await {
                return Ok(None);
            }
            // Resolve the locator and build the response from an immutable
            // state snapshot so the shared state mutex is never held across
            // request work.
            let snapshot_ownership = inner.state_ownership.clone().read_owned().await;
            let state = {
                let guard = inner.state.lock().await;
                Arc::clone(&guard)
            };
            let items = inventory_after_locator(
                &state.active_index,
                &locator,
                stop,
                inner.policy.max_inventory_items,
            );
            drop(state);
            drop(snapshot_ownership);
            let deadline = Instant::now() + inner.policy.message_progress_timeout;
            if !send_response_frame(inner, sender, Message::Inv(items), deadline).await? {
                return Ok(None);
            }
        }
        Message::NotFound(_) => {}
        Message::Dht(packet) => { atlas::handle_packet(inner, source, sender, packet).await?; }
        Message::Addr(addresses) => {
            handle_addr(inner, source, addresses).await?;
        }
        Message::GetAddr => {
            handle_get_addr(inner, source, sender).await?;
        }
    }
    Ok(deferred)
}

/// One bounded, per-connection retry of a block that could not be installed
/// because validation capacity or the candidate revision was temporarily
/// unavailable. There is no queue and no scheduler: the connection re-requests
/// exactly this hash through the existing GetData path, at most
/// [`MAX_DEFERRED_BLOCK_RETRIES`] times with exponential backoff, and stops as
/// soon as the block becomes known. Temporary local saturation is never a peer
/// fault.
#[derive(Debug, Clone, Copy)]
struct DeferredBlockRetry {
    hash: Hash256,
    attempts: u8,
    retry_at: Instant,
}

/// Maximum re-requests for one deferred block on one connection.
const MAX_DEFERRED_BLOCK_RETRIES: u8 = 3;
/// First retry delay; each further retry doubles it (250 ms, 500 ms, 1 s).
const DEFERRED_BLOCK_RETRY_BASE: Duration = Duration::from_millis(250);

fn deferred_block_backoff(next_attempt: u8) -> Duration {
    let shift = next_attempt.saturating_sub(1).min(4);
    DEFERRED_BLOCK_RETRY_BASE.saturating_mul(1_u32 << shift)
}

#[derive(Debug, Default)]
struct BlockOutcome {
    accepted: Vec<Hash256>,
    /// Header-validated deep candidates retained for a branch that is still
    /// behind the active chain's work. They are not canonical and not served.
    deferred: Vec<Hash256>,
    missing_parents: Vec<Hash256>,
    reorganized: bool,
    rejected_orphans: Vec<RejectedOrphan>,
    orphan_validation_attempts: usize,
}

#[derive(Debug)]
struct RejectedOrphan {
    hash: Hash256,
    source: Option<SocketAddr>,
    error: String,
}

const MAX_STALE_BLOCK_VALIDATION_RETRIES: usize = 3;

#[cfg(test)]
async fn process_incoming_block(
    inner: &Arc<NodeInner>,
    first: Block,
    validation_now: Option<u64>,
) -> Result<BlockOutcome, NodeError> {
    process_incoming_block_from(inner, first, validation_now, None).await
}

/// Accepts a submitted peer block first, then resolves connected orphans as
/// independent revision-checked transitions. The explicit transition boundary
/// is the availability fix: a descendant failure can remove only that orphan,
/// never the already durable parent or an accepted sibling.
async fn process_incoming_block_from(
    inner: &Arc<NodeInner>,
    first: Block,
    validation_now: Option<u64>,
    source: Option<SocketAddr>,
) -> Result<BlockOutcome, NodeError> {
    // Classify against authoritative state, never against a peer's claim. A
    // candidate that names the current active tip as its parent may use the
    // general workers; everything else must also fit inside the side-candidate
    // sub-limit, which reserves one worker for canonical progress.
    let capacity = {
        let state = inner.state.lock().await;
        if state.chain.tip().hash() == first.header.previous_block_hash {
            ValidationCapacity::TryCanonical
        } else {
            ValidationCapacity::TrySideBranch
        }
    };
    process_incoming_block_with(
        inner,
        first,
        validation_now,
        source,
        InstallPrecondition::SnapshotRevision,
        capacity,
    )
    .await
}

/// Accepts a locally mined block. It must still be a direct extension of the
/// active tip when the durable boundary installs it, so a competing
/// installation is rejected as [`NodeError::StaleMiningCandidate`] instead of
/// being stored as a side branch. It waits for a bounded validation worker
/// instead of discarding completed proof-of-work. Orphan resolution after
/// acceptance matches the peer path.
async fn process_mined_block(
    inner: &Arc<NodeInner>,
    block: Block,
) -> Result<BlockOutcome, NodeError> {
    let precondition = InstallPrecondition::direct_tip_extension(&block);
    process_incoming_block_with(
        inner,
        block,
        None,
        None,
        precondition,
        ValidationCapacity::WaitForSlot,
    )
    .await
}

async fn process_incoming_block_with(
    inner: &Arc<NodeInner>,
    first: Block,
    validation_now: Option<u64>,
    source: Option<SocketAddr>,
    precondition: InstallPrecondition,
    capacity: ValidationCapacity,
) -> Result<BlockOutcome, NodeError> {
    let first_hash = first.hash();
    let mut combined =
        process_single_block(inner, first, validation_now, source, precondition, capacity).await?;
    let mut resolved_parents = {
        let state = inner.state.lock().await;
        let mut parents = VecDeque::from([first_hash]);
        for parent in state.orphans.ready_parents(
            &state.active_index,
            &state.block_index,
            &state.deferred_branches,
        ) {
            if parent != first_hash {
                parents.push_back(parent);
            }
        }
        parents
    };
    let mut attempts = 0_usize;

    while attempts < inner.policy.max_orphan_resolution_blocks {
        let Some(parent) = resolved_parents.pop_front() else {
            break;
        };
        let children = {
            let state = inner.state.lock().await;
            if !state.contains_block(&parent) {
                Vec::new()
            } else {
                state.orphans.children_of(parent)
            }
        };
        for (hash, orphan) in children {
            if attempts >= inner.policy.max_orphan_resolution_blocks {
                break;
            }
            attempts = attempts.saturating_add(1);
            match process_single_block(
                inner,
                orphan.block,
                validation_now,
                orphan.source,
                InstallPrecondition::SnapshotRevision,
                ValidationCapacity::TrySideBranch,
            )
            .await
            {
                Ok(outcome) => {
                    let connected = {
                        let state = inner.state.lock().await;
                        state.contains_block(&hash)
                    };
                    combined.accepted.extend(outcome.accepted);
                    combined.deferred.extend(outcome.deferred);
                    combined.missing_parents.extend(outcome.missing_parents);
                    combined.reorganized |= outcome.reorganized;
                    combined.rejected_orphans.extend(outcome.rejected_orphans);
                    if connected {
                        resolved_parents.push_back(hash);
                    }
                }
                Err(NodeError::Consensus(error)) => {
                    let removed = {
                        let _ownership = acquire_write_ownership(inner).await?;
                        let mut state = inner.state.lock().await;
                        let state = state_for_write(inner, &mut state);
                        let removed = state.orphans.remove(&hash);
                        if removed.is_some() {
                            state.revision = state.revision.saturating_add(1);
                        }
                        removed
                    };
                    if let Some(removed) = removed {
                        if matches!(error, ConsensusError::InvalidMerkleRoot) {
                            let digest = double_sha256(&encode_block(&removed.block));
                            eprintln!("orphan Merkle rejection: height={} hash={hash} body_sha256d={digest}", removed.block.header.height);
                        }
                        combined.rejected_orphans.push(RejectedOrphan {
                            hash,
                            source: removed.source,
                            error: error.to_string(),
                        });
                    }
                }
                Err(error) => return Err(error),
            }
        }
    }
    combined.orphan_validation_attempts = attempts;
    Ok(combined)
}

/// Validates a block against an immutable point-in-time snapshot on a bounded
/// blocking worker.
///
/// Snapshot acquisition is an `Arc` clone while the mutex is held, and the
/// worker then borrows that snapshot: it copies no chain history, no UTXO set,
/// and no block index. Validation therefore runs entirely off the global state
/// mutex while the authoritative state stays immutable for its whole duration,
/// and it produces a candidate-local [`BlockAcceptance`] rather than a mutated
/// chain. Only an acceptance whose source revision is still current is
/// persisted and installed, so a stale candidate cannot overwrite a newer chain
/// or mempool state, and a rejected candidate never reaches authoritative state.
async fn process_single_block(
    inner: &Arc<NodeInner>,
    first: Block,
    validation_now: Option<u64>,
    source: Option<SocketAddr>,
    precondition: InstallPrecondition,
    capacity: ValidationCapacity,
) -> Result<BlockOutcome, NodeError> {
    ensure_writable(inner)?;
    for _ in 0..MAX_STALE_BLOCK_VALIDATION_RETRIES {
        // Acquire a bounded validation worker before taking any snapshot, so a
        // capacity wait never holds the state mutex, the ownership write
        // permit, or an immutable snapshot.
        // A side candidate must also hold one of the bounded side-candidate
        // slots. Acquiring it first means a rejected side candidate never
        // briefly consumes the general worker a canonical tip extension needs.
        let side_permit = match capacity {
            ValidationCapacity::TrySideBranch => Some(
                inner
                    .side_branch_validation_jobs
                    .clone()
                    .try_acquire_owned()
                    .map_err(|_| NodeError::BlockValidationBusy)?,
            ),
            ValidationCapacity::TryCanonical | ValidationCapacity::WaitForSlot => None,
        };
        let permit = match capacity {
            ValidationCapacity::TryCanonical | ValidationCapacity::TrySideBranch => inner
                .block_validation_jobs
                .clone()
                .try_acquire_owned()
                .map_err(|_| NodeError::BlockValidationBusy)?,
            ValidationCapacity::WaitForSlot => {
                #[cfg(test)]
                inner.mining_capacity_waits.fetch_add(1, Ordering::Relaxed);
                let mut shutdown = inner.shutdown.subscribe();
                if *shutdown.borrow() {
                    return Err(NodeError::Shutdown);
                }
                tokio::select! {
                    permit = inner.block_validation_jobs.clone().acquire_owned() => {
                        permit.map_err(|_| NodeError::BlockValidationWorkerStopped)?
                    }
                    _ = shutdown.changed() => return Err(NodeError::Shutdown),
                }
            }
        };
        #[cfg(test)]
        let snapshot_started = Instant::now();
        #[cfg(test)]
        let ownership_wait_started = Instant::now();
        let snapshot_ownership = inner.state_ownership.clone().read_owned().await;
        #[cfg(test)]
        inner
            .validation_cost
            .record_ownership_wait(ownership_wait_started.elapsed());
        #[cfg(test)]
        let state_wait_started = Instant::now();
        let (revision, snapshot) = {
            let state = inner.state.lock().await;
            #[cfg(test)]
            {
                inner
                    .validation_cost
                    .record_lock_wait(state_wait_started.elapsed());
                let held_started = Instant::now();
                let result = (state.revision, Arc::clone(&state));
                inner
                    .validation_cost
                    .record_lock_hold(held_started.elapsed());
                result
            }
            #[cfg(not(test))]
            (state.revision, Arc::clone(&state))
        };
        #[cfg(test)]
        let snapshot_lifetime_started = Instant::now();
        #[cfg(test)]
        let snapshot_elapsed = snapshot_started.elapsed();
        // A locally mined candidate must still extend the active tip at the
        // moment it acquires a worker; reject genuinely stale work before
        // spending validation (and possible replay) work on it. Peer
        // candidates satisfy this unconditionally.
        if !precondition.holds(&snapshot) {
            return Err(NodeError::StaleMiningCandidate);
        }
        #[cfg(test)]
        let cost = Arc::clone(inner);
        let validated_branches = Arc::clone(&inner.validated_branches);
        let validation_store = inner.store.clone();
        let side_body_cache = Arc::clone(&inner.side_body_cache);
        let params = inner.params.clone();
        let policy = inner.policy.clone();
        #[cfg(test)]
        let delay =
            Duration::from_millis(inner.block_validation_delay_millis.load(Ordering::Relaxed));
        #[cfg(test)]
        let gate = inner
            .block_validation_gate
            .lock()
            .expect("validation gate lock poisoned")
            .take();
        let candidate = first.clone();
        let shadow_shutdown =
            UtxoOverlay::authorization_shadow_enabled().then(|| inner.shutdown.subscribe());
        // Blocking workers are node-owned work: register them so shutdown
        // waits for in-flight validation and commit workers too.
        let worker_guard = inner.tasks.register();
        let (acceptance, outcome) = tokio::task::spawn_blocking(move || {
            let _worker_guard = worker_guard;
            // Keep this permit in the worker rather than the async joiner. If
            // the connection task is cancelled, the worker remains counted
            // until it actually stops.
            let _permit = permit;
            let _side_permit = side_permit;
            #[cfg(test)]
            if let Some(gate) = gate {
                // Park the worker until the test releases it so liveness
                // probes run with validation deterministically in flight.
                cost.block_validation_gates_entered
                    .fetch_add(1, Ordering::Relaxed);
                let _ = gate.blocking_recv();
            }
            #[cfg(test)]
            if !delay.is_zero() {
                std::thread::sleep(delay);
            }
            #[cfg(test)]
            let setup_started = Instant::now();
            let mut working = BlockValidationState::new(
                &snapshot,
                validation_store.as_deref(),
                Some(&side_body_cache),
                Some(&validated_branches),
            );
            working.shadow_shutdown = shadow_shutdown;
            #[cfg(test)]
            cost.validation_cost.record_setup(setup_started.elapsed());
            #[cfg(test)]
            let validation_started = Instant::now();
            working.process_block_in_memory(candidate, &params, &policy, validation_now, source)?;
            #[cfg(test)]
            {
                ValidationCostCounters::add(
                    &cost.validation_cost.validation_nanos,
                    validation_started.elapsed(),
                );
                ValidationCostCounters::add(&cost.validation_cost.snapshot_nanos, snapshot_elapsed);
                cost.validation_cost
                    .invocations
                    .fetch_add(1, Ordering::Relaxed);
            }
            #[cfg(test)]
            let history_materialized = working.materialized_history_blocks();
            #[cfg(test)]
            let orphan_bytes_materialized = working.materialized_orphan_bytes();
            let outcome = working.outcome();
            let acceptance = working.into_acceptance();
            #[cfg(test)]
            cost.validation_cost.record_materialized(
                history_materialized,
                acceptance.utxo_footprint(),
                acceptance.index_additions.len() as u64,
                orphan_bytes_materialized,
            );
            #[cfg(test)]
            cost.validation_cost
                .record_snapshot_lifetime(snapshot_lifetime_started.elapsed());
            drop(snapshot);
            drop(snapshot_ownership);
            // The node handle is released before the worker's registration
            // guard, so a completed worker never keeps the database locked.
            #[cfg(test)]
            drop(cost);
            Ok::<_, NodeError>((acceptance, outcome))
        })
        .await
        .map_err(|_| NodeError::BlockValidationWorkerStopped)??;

        #[cfg(test)]
        inner
            .validation_cost
            .install_attempts
            .fetch_add(1, Ordering::Relaxed);
        #[cfg(test)]
        let ownership_wait_started = Instant::now();
        let ownership = acquire_write_ownership(inner).await?;
        #[cfg(test)]
        inner
            .validation_cost
            .record_ownership_wait(ownership_wait_started.elapsed());
        #[cfg(test)]
        let ownership_held_started = Instant::now();
        // Commit and install on a blocking worker that owns the ownership write
        // permit. The state mutex is released for the durable transaction and
        // the worker completes even if this async task is cancelled, so a
        // successful commit can never be abandoned before installation.
        let worker_inner = Arc::clone(inner);
        let commit_guard = inner.tasks.register();
        let attempt = tokio::task::spawn_blocking(move || {
            let _commit_guard = commit_guard;
            let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                commit_acceptance(&worker_inner, revision, precondition, acceptance, ownership)
            }));
            let result = match result {
                Ok(result) => result,
                Err(payload) => {
                    if worker_inner.write_safety.load(Ordering::Acquire) != WRITE_HEALTHY {
                        poison_writes(&worker_inner);
                    }
                    std::panic::resume_unwind(payload)
                }
            };
            drop(worker_inner);
            result
        })
        .await
        .map_err(|_| NodeError::BlockValidationWorkerStopped)??;
        #[cfg(test)]
        inner
            .validation_cost
            .record_ownership_hold(ownership_held_started.elapsed());
        match attempt {
            InstallAttempt::Installed => return Ok(outcome),
            InstallAttempt::StaleRevision => {
                #[cfg(test)]
                inner
                    .validation_cost
                    .stale_revision_retries
                    .fetch_add(1, Ordering::Relaxed);
                continue;
            }
            InstallAttempt::PreconditionFailed => {
                return Err(NodeError::StaleMiningCandidate);
            }
        }
    }
    Err(NodeError::StaleBlockValidation)
}

impl NodeState {
    /// Active-chain block at `hash`, resolved through the derived index. The
    /// active chain owns the body; the served side index never retains a
    /// second copy of it.
    fn active_block(&self, hash: &Hash256) -> Option<&Block> {
        let position = self.active_index.positions.get(hash)?;
        self.chain.blocks().get(*position)
    }

    /// Resident block lookup. Active bodies and storeless side bodies are
    /// resident; a store-backed side body is deliberately absent and must be
    /// loaded through the authenticated archival path.
    fn known_block(&self, hash: &Hash256) -> Option<&Block> {
        self.active_block(hash)
            .or_else(|| self.block_index.resident_block(hash))
    }

    fn contains_block(&self, hash: &Hash256) -> bool {
        self.active_index.positions.contains_key(hash)
            || self.block_index.contains_key(hash)
            || self.deferred_branches.contains_key(hash)
    }

    /// A deferred candidate is known only by its validated header lineage; it
    /// is never returned by [`NodeState::known_block`] and never treated as a
    /// fully contextual block.
    fn deferred_block(&self, hash: &Hash256) -> Option<&Block> {
        self.deferred_branches.get(hash).map(|entry| &entry.block)
    }

    /// Confirmed-transaction lookup through the derived active-chain index.
    ///
    /// Both callers are remotely driven (inventory filtering and GetData
    /// serving), so this must resolve one transaction in `O(log transactions)`
    /// rather than re-encoding and rehashing the whole active chain once per
    /// requested item.
    fn get_confirmed_transaction(&self, id: Hash256) -> Option<&Transaction> {
        let (position, index) = self.active_index.transaction(&id)?;
        let transaction = self.chain.blocks().get(position)?.transactions.get(index)?;
        debug_assert_eq!(
            transaction.txid(),
            id,
            "the active-chain transaction index must agree with the chain"
        );
        Some(transaction)
    }

    /// Installs an acceptance whose revision has been checked and whose durable
    /// commit has succeeded. Policy and serving state are updated here, at the
    /// single authoritative mutation boundary for incoming blocks.
    ///
    /// An ordinary extension publishes the accepted suffix through the same
    /// chainstate delta validation computed, so installation costs what the
    /// block touched rather than what the chain contains.
    fn install_acceptance(&mut self, acceptance: BlockAcceptance, policy: &DevnetPolicy) {
        let previous_len = self.chain.blocks().len();
        // Previously active blocks that this acceptance removes from the
        // active chain must remain served as side-branch blocks.
        let mut detached_blocks: Vec<Block> = Vec::new();
        // Only blocks that this acceptance makes active can need removal from
        // the side index, so this stays proportional to the accepted suffix
        // rather than scanning the whole index on every extension.
        let mut new_active_hashes: Vec<Hash256> = Vec::new();
        match &acceptance.rebuilt {
            Some(chain) => {
                let ancestor = chain.common_ancestor_height(&self.chain);
                new_active_hashes.extend(
                    chain.blocks()[ancestor as usize + 1..]
                        .iter()
                        .map(Block::hash),
                );
            }
            None => match &acceptance.incremental_reorg {
                Some(reorg) => new_active_hashes.extend(reorg.suffix.iter().map(Block::hash)),
                None => new_active_hashes.extend(acceptance.extension.iter().map(Block::hash)),
            },
        }
        match acceptance.rebuilt {
            Some(chain) => {
                // The conservative fallback: a rebuilt branch replaces the
                // active chain and the mempool transition is recomputed from
                // the two chains, exactly as before Phase 9B.
                let ancestor = chain.common_ancestor_height(&self.chain);
                let attached_start = ancestor as usize + 1;
                detached_blocks.extend_from_slice(&self.chain.blocks()[attached_start..]);
                self.mempool
                    .apply_chain_transition(&self.chain, &chain, policy);
                self.chain = chain;
                // The rebuilt chain shares the whole prefix through `ancestor`,
                // so only its divergent suffix changes the serving index.
                if self.active_index.len() == previous_len {
                    self.active_index.apply_reorganization(
                        ancestor as usize,
                        &detached_blocks,
                        &self.chain.blocks()[attached_start..],
                    );
                } else {
                    self.active_index = ActiveChainIndex::rebuild(self.chain.blocks());
                }
            }
            None => {
                if let Some(reorg) = acceptance.incremental_reorg {
                    let ancestor_height = reorg.ancestor_height;
                    detached_blocks
                        .extend_from_slice(&self.chain.blocks()[ancestor_height as usize + 1..]);
                    let disconnected = self.chain.blocks()[ancestor_height as usize + 1..]
                        .iter()
                        .flat_map(|block| block.transactions.iter().skip(1))
                        .cloned()
                        .collect();
                    self.chain.commit_reorganization(
                        ancestor_height,
                        reorg.suffix,
                        acceptance.delta,
                        acceptance.cumulative_work,
                        acceptance.undos,
                    );
                    self.mempool.apply_incremental_reorganization(
                        &self.chain,
                        &self.chain.blocks()[ancestor_height as usize + 1..],
                        disconnected,
                        policy,
                    );
                    if self.active_index.len() == previous_len {
                        self.active_index.apply_reorganization(
                            ancestor_height as usize,
                            &detached_blocks,
                            &self.chain.blocks()[ancestor_height as usize + 1..],
                        );
                    } else {
                        self.active_index = ActiveChainIndex::rebuild(self.chain.blocks());
                    }
                } else if !acceptance.extension.is_empty() {
                    self.chain.commit_extension(
                        acceptance.extension,
                        acceptance.delta,
                        acceptance.cumulative_work,
                        acceptance.undos,
                    );
                    // Ordinary extensions only remove confirmations and
                    // conflicts. A State-C boundary is stricter for the next
                    // candidate height, so maintenance revalidates the
                    // surviving pool after the authoritative chain is
                    // installed.
                    self.mempool.apply_tip_extension(
                        &self.chain.blocks()[previous_len..],
                        &self.chain,
                        policy,
                    );
                    if self.active_index.len() == previous_len {
                        self.active_index
                            .extend_from(&self.chain.blocks()[previous_len..]);
                    } else {
                        self.active_index = ActiveChainIndex::rebuild(self.chain.blocks());
                    }
                }
            }
        }
        // The served index holds exactly the known blocks that are not active.
        // Active bodies stay owned by `chain` alone; a detached suffix and any
        // genuine side branch remain served by the index.
        for block in detached_blocks {
            let hash = block.hash();
            if !self.active_index.positions.contains_key(&hash) {
                self.block_index.insert_block(&block);
            }
        }
        for hash in new_active_hashes {
            self.block_index.remove(&hash);
        }
        for (hash, block) in acceptance.index_additions {
            if !self.active_index.positions.contains_key(&hash) {
                debug_assert_eq!(hash, block.hash());
                self.block_index.insert_block(&block);
            }
        }
        // A promoted lineage is now fully validated and persisted, so its
        // unvalidated-tier copies must not survive beside the authoritative
        // bodies.
        for hash in &acceptance.accepted {
            self.deferred_branches.remove(hash);
            self.recent_blocks.insert(*hash);
        }
        if let Some(deferred) = acceptance.deferred {
            self.deferred_branches
                .insert(deferred.hash, deferred.entry, policy);
        }
        if let Some(orphans) = acceptance.orphans {
            self.orphans = orphans;
        }
    }

    /// Validates a block and every orphan it connects, then persists and
    /// installs the result while the caller holds the state mutex.
    ///
    /// Test-only since R3: production mining and peer blocks both go through
    /// the shared acceptance boundary ([`process_mined_block`] /
    /// [`process_incoming_block_from`]), which runs the same validation on a
    /// blocking worker and commits with the state mutex released. Tests that
    /// exercise in-memory transitions against a caller-held guard still use
    /// this entry point, which shares [`BlockValidationState`] and
    /// [`NodeState::install_acceptance`] with the production boundary.
    #[cfg(test)]
    fn process_block(
        &mut self,
        first: Block,
        params: &NetworkParams,
        policy: &DevnetPolicy,
        store: Option<&ChainStore>,
        validation_now: Option<u64>,
    ) -> Result<BlockOutcome, NodeError> {
        let mut pending = VecDeque::from([(first, false)]);
        let mut combined = BlockOutcome::default();
        let mut attempts = 0_usize;
        while let Some((block, is_orphan)) = pending.pop_front() {
            if is_orphan {
                if attempts >= policy.max_orphan_resolution_blocks {
                    break;
                }
                attempts = attempts.saturating_add(1);
            }
            let hash = block.hash();
            let mut working = BlockValidationState::new(self, store, None, None);
            if let Err(error) =
                working.process_block_in_memory(block, params, policy, validation_now, None)
            {
                if is_orphan && matches!(&error, NodeError::Consensus(_)) {
                    if let Some(removed) = self.orphans.remove(&hash) {
                        self.revision = self.revision.saturating_add(1);
                        combined.rejected_orphans.push(RejectedOrphan {
                            hash,
                            source: removed.source,
                            error: error.to_string(),
                        });
                    }
                    continue;
                }
                return Err(error);
            }
            let outcome = working.outcome();
            let acceptance = working.into_acceptance();
            if acceptance.changed() {
                if acceptance.durable_changed()
                    && let Some(store) = store
                {
                    persist_acceptance(store, self, &acceptance)?;
                }
                self.install_acceptance(acceptance, policy);
                self.revision = self.revision.saturating_add(1);
            }
            combined.accepted.extend(outcome.accepted);
            combined.deferred.extend(outcome.deferred);
            combined.missing_parents.extend(outcome.missing_parents);
            combined.reorganized |= outcome.reorganized;
            if !is_orphan {
                let mut seen = BTreeSet::new();
                for parent in self.orphans.ready_parents(
                    &self.active_index,
                    &self.block_index,
                    &self.deferred_branches,
                ) {
                    for (_, orphan) in self.orphans.children_of(parent) {
                        if seen.insert(orphan.block.hash()) {
                            pending.push_back((orphan.block, true));
                        }
                    }
                }
            } else if self.contains_block(&hash) {
                pending.extend(
                    self.orphans
                        .children_of(hash)
                        .into_iter()
                        .map(|(_, orphan)| (orphan.block, true)),
                );
            }
        }
        combined.orphan_validation_attempts = attempts;
        Ok(combined)
    }
}

/// Writes an acceptance's blocks and the active-chain metadata they produce in
/// one store transaction.
///
/// It runs before installation, so durable persistence always precedes
/// authoritative state, and a store failure leaves the node exactly as it was.
/// A tip extension is described as the shared prefix plus its accepted suffix,
/// so persistence does not require a materialized chain either.
fn persist_acceptance(
    store: &ChainStore,
    state: &NodeState,
    acceptance: &BlockAcceptance,
) -> Result<(), NodeError> {
    let persisted = acceptance.persisted_blocks();
    match (&acceptance.rebuilt, &acceptance.incremental_reorg) {
        (Some(chain), _) => {
            store.commit_chain_with_retired(chain, &persisted, state.chain.blocks())?
        }
        (None, Some(reorg)) => store.commit_reorganization(
            &state.chain,
            reorg.ancestor_height,
            &reorg.suffix,
            acceptance.cumulative_work,
            &persisted,
        )?,
        (None, None) => store.commit_extension(
            &state.chain,
            &acceptance.extension,
            acceptance.cumulative_work,
            &persisted,
        )?,
    }
    Ok(())
}

/// Installation conditions that must still hold when the state mutex is
/// reacquired at the authoritative boundary, beyond the candidate's snapshot
/// revision.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum InstallPrecondition {
    /// The candidate's snapshot revision is the only installation condition
    /// (peer-delivered blocks).
    SnapshotRevision,
    /// The candidate must still be a direct extension of the active tip
    /// (locally mined blocks), so a competing installation is rejected instead
    /// of silently stored as a side branch.
    DirectTipExtension {
        previous_block_hash: Hash256,
        height: u64,
    },
}

impl InstallPrecondition {
    fn direct_tip_extension(block: &Block) -> Self {
        Self::DirectTipExtension {
            previous_block_hash: block.header.previous_block_hash,
            height: block.header.height,
        }
    }

    fn holds(self, state: &NodeState) -> bool {
        match self {
            Self::SnapshotRevision => true,
            Self::DirectTipExtension {
                previous_block_hash,
                height,
            } => {
                state.chain.tip().hash() == previous_block_hash
                    && state.chain.height().checked_add(1) == Some(height)
            }
        }
    }
}

/// How a candidate acquires one of the bounded validation workers.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ValidationCapacity {
    /// A peer candidate that directly extends the active tip. It may use any
    /// general worker but never occupies a side-candidate slot, so expensive
    /// deep-side-branch validation cannot defer canonical progress.
    TryCanonical,
    /// A peer candidate that does not directly extend the active tip. It must
    /// also hold one of the bounded side-candidate slots, which keeps at least
    /// one general worker available to a canonical tip extension.
    TrySideBranch,
    /// Locally mined blocks wait (bounded by in-flight validation and
    /// interruptible by shutdown) so completed proof-of-work is not discarded
    /// merely because capacity was temporarily occupied.
    WaitForSlot,
}

/// Result of one attempt to install a validated candidate at the authoritative
/// boundary.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum InstallAttempt {
    /// The candidate was durable-committed (when it changed durable state) and
    /// installed; the revision advanced.
    Installed,
    /// The snapshot revision was stale; nothing was committed or installed.
    StaleRevision,
    /// A non-revision precondition failed; nothing was committed or installed.
    PreconditionFailed,
}

/// Durably commits and installs one validated candidate while owning the
/// snapshot-ownership write permit for the whole transition.
///
/// This always runs on a blocking worker, so cancelling the async task that
/// initiated the acceptance can never abandon a successful durable commit
/// before installation: the worker reacquires the state mutex and installs
/// regardless. The state mutex itself is held only to verify the installation
/// preconditions and to install; the redb transaction runs with the mutex
/// released, so read-only state users keep observing the previously installed
/// chainstate for its entire duration.
///
/// The ownership write permit makes the authoritative `Arc<NodeState>` unique
/// at the install boundary: the immutable view taken for persistence is dropped
/// before [`state_for_write`] runs, and no other writer can interleave between
/// the commit and the installation.
fn commit_acceptance(
    inner: &Arc<NodeInner>,
    revision: u64,
    precondition: InstallPrecondition,
    acceptance: BlockAcceptance,
    _ownership: OwnedRwLockWriteGuard<()>,
) -> Result<InstallAttempt, NodeError> {
    let reorganized = acceptance.rebuilt.is_some() || acceptance.incremental_reorg.is_some();
    if !acceptance.changed() {
        // Nothing changed: a duplicate delivery issues no store transaction and
        // does not advance the revision.
        let state = inner.state.blocking_lock();
        if *inner.shutdown.borrow() {
            return Err(NodeError::Shutdown);
        }
        if state.revision != revision {
            return Ok(InstallAttempt::StaleRevision);
        }
        if !precondition.holds(&state) {
            return Ok(InstallAttempt::PreconditionFailed);
        }
        return Ok(InstallAttempt::Installed);
    }

    if acceptance.durable_changed()
        && let Some(store) = inner.store.as_deref()
    {
        // Verify the preconditions under the mutex, then take an immutable view
        // and release the mutex for the durable transaction.
        let view = {
            #[cfg(test)]
            let state_wait_started = Instant::now();
            let state = inner.state.blocking_lock();
            #[cfg(test)]
            inner
                .validation_cost
                .record_lock_wait(state_wait_started.elapsed());
            #[cfg(test)]
            let state_held_started = Instant::now();
            let checked = if *inner.shutdown.borrow() {
                Err(NodeError::Shutdown)
            } else if state.revision != revision {
                Ok(InstallAttempt::StaleRevision)
            } else if !precondition.holds(&state) {
                Ok(InstallAttempt::PreconditionFailed)
            } else {
                Ok(InstallAttempt::Installed)
            };
            #[cfg(test)]
            inner
                .validation_cost
                .record_lock_hold(state_held_started.elapsed());
            match checked {
                Ok(InstallAttempt::Installed) => Arc::clone(&state),
                other => return other,
            }
        };
        #[cfg(test)]
        let persist_started = Instant::now();
        #[cfg(test)]
        if let Some(delay) = test_persist_delay(inner) {
            // Controlled slow-storage fixture: a slow durable transaction runs
            // here, with the state mutex released.
            inner.persist_delays_entered.fetch_add(1, Ordering::Relaxed);
            std::thread::sleep(delay);
        }
        #[cfg(test)]
        test_commit_panic(inner, PANIC_BEFORE_COMMIT);
        // From this point until installation, an unexpected unwind is treated
        // as an uncertain durable transition. The worker-level unwind guard
        // poisons the node independently of whether its async initiator still
        // exists to observe the JoinHandle.
        inner
            .write_safety
            .store(WRITE_COMMIT_STARTED, Ordering::Release);
        #[cfg(test)]
        if inner.commit_panic_boundary.load(Ordering::SeqCst) == PANIC_DURING_UNCOMMITTED {
            // This seam is before redb commit and models a transaction whose
            // unwind is known to roll back. It is safe to remain operational.
            inner.write_safety.store(WRITE_HEALTHY, Ordering::Release);
            test_commit_panic(inner, PANIC_DURING_UNCOMMITTED);
        }
        let persisted = persist_acceptance(store, &view, &acceptance);
        #[cfg(test)]
        if persisted.is_ok() {
            inner
                .validation_cost
                .record_persist(persist_started.elapsed());
        }
        if let Err(error) = persisted {
            poison_writes(inner);
            drop(view);
            return Err(error);
        }
        inner
            .write_safety
            .store(WRITE_DURABLE_UNINSTALLED, Ordering::Release);
        #[cfg(test)]
        test_commit_panic(inner, PANIC_AFTER_COMMIT);
        // Optional checkpoint publication from the same committed state, still
        // under the ownership write permit so no reorganization can interleave.
        // A failure here is a logged maintenance error: the durable block commit
        // and the installation below are unaffected.
        publish_checkpoint_after_commit(store, inner, &view, &acceptance);
        drop(view);
        #[cfg(test)]
        if let Some(gate) = inner
            .commit_gate
            .lock()
            .expect("commit gate lock poisoned")
            .take()
        {
            // Deterministic pause after a successful durable commit and before
            // installation: the exact window this design must survive.
            inner.commit_gates_entered.fetch_add(1, Ordering::Relaxed);
            let _ = gate.blocking_recv();
        }
    } else {
        // An availability-only change (orphan pool) has no durable transaction
        // but still requires the same precondition check.
        let state = inner.state.blocking_lock();
        if *inner.shutdown.borrow() {
            return Err(NodeError::Shutdown);
        }
        if state.revision != revision {
            return Ok(InstallAttempt::StaleRevision);
        }
        if !precondition.holds(&state) {
            return Ok(InstallAttempt::PreconditionFailed);
        }
        drop(state);
    }

    // Reacquire the state mutex and install. No writer can have interleaved
    // because this worker still owns the ownership write permit, so the
    // preconditions verified above remain valid; they are re-checked anyway.
    #[cfg(test)]
    test_commit_panic(inner, PANIC_BEFORE_INSTALL);
    let mut state_guard = inner.state.blocking_lock();
    if state_guard.revision != revision || !precondition.holds(&state_guard) {
        // Unreachable while the ownership permit is held; report a stale
        // attempt so the caller revalidates rather than installing against an
        // unexpected state.
        return Ok(InstallAttempt::StaleRevision);
    }
    #[cfg(test)]
    let install_state_started = Instant::now();
    let state = state_for_write(inner, &mut state_guard);
    let previous_tip = state.chain.tip().hash();
    #[cfg(feature = "r42-shadow")]
    let shadow_delta = acceptance.delta.clone();
    #[cfg(feature = "r42-shadow")]
    let shadow_requires_rebuild = acceptance.rebuilt.is_some();
    let live_update = (inner.params.network == Network::Mainnet || inner.store.is_some())
        .then(|| (acceptance.delta.clone(), acceptance.rebuilt.is_some()));
    state.install_acceptance(acceptance, &inner.policy);
    state.revision = state.revision.saturating_add(1);
    if reorganized {
        inner.reorganization_count.fetch_add(1, Ordering::Relaxed);
    }
    #[cfg(feature = "r42-shadow")]
    if state.chain.tip().hash() != previous_tip {
        observe_shadow_after_install(inner, state, &shadow_delta, shadow_requires_rebuild);
    }
    inner.write_safety.store(WRITE_HEALTHY, Ordering::Release);
    #[cfg(test)]
    ValidationCostCounters::add(
        &inner.validation_cost.install_nanos,
        install_state_started.elapsed(),
    );
    let installed_tip = state.chain.tip().hash();
    let installed_height = state.chain.height();
    drop(state_guard);
    if installed_tip != previous_tip {
        if let Some((delta, requires_rebuild)) = live_update {
            observe_live_index_after_install(
                inner,
                previous_tip,
                installed_tip,
                installed_height,
                &delta,
                requires_rebuild,
            );
            observe_history_index_after_install(
                inner,
                previous_tip,
                installed_tip,
                installed_height,
                &delta,
                requires_rebuild,
            );
        }
    }
    Ok(InstallAttempt::Installed)
}

/// Open/reconcile only the dedicated derived history file. A damaged cache is
/// preserved under a unique sibling name before fresh canonical reconstruction.
/// Failure of either operation leaves the node available without history proofs.
fn recover_history_index(
    directory: &std::path::Path,
    params: &NetworkParams,
    chain: &Blockchain,
) -> Option<crate::authenticated_history::DomainMembershipIndex> {
    use crate::{
        authenticated_history::DomainMembershipIndex, authenticated_utxo::RetentionPolicy,
    };
    let path = directory.join("janus-history.redb");
    if let Ok(metadata) = std::fs::symlink_metadata(&path) {
        if !metadata.file_type().is_file() || metadata.file_type().is_symlink() {
            eprintln!("AEGIS history cache unavailable: dedicated path is not a regular file");
            return None;
        }
    }
    let context = live_index_context(params, chain.genesis_hash());
    let open = || DomainMembershipIndex::open(&path, context, RetentionPolicy::default());
    let mut index = match open() {
        Ok(index) => index,
        Err(error) => {
            eprintln!("AEGIS history cache open failed; preserving and reconstructing: {error}");
            if path.exists() {
                let stamp = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_nanos();
                let quarantine = directory.join(format!(
                    "janus-history.redb.corrupt-{}-{stamp}",
                    std::process::id()
                ));
                if let Err(error) = std::fs::rename(&path, &quarantine) {
                    eprintln!("AEGIS history cache unavailable; quarantine failed: {error}");
                    return None;
                }
            }
            match open() {
                Ok(index) => index,
                Err(error) => {
                    eprintln!("AEGIS history cache unavailable after quarantine: {error}");
                    return None;
                }
            }
        }
    };
    let checked = index.matches_canonical(chain.tip().hash(), chain.height(), chain.utxos());
    if !matches!(checked, Ok(true)) {
        if let Err(error) =
            index.rebuild_from_canonical(chain.tip().hash(), chain.height(), chain.utxos())
        {
            eprintln!("AEGIS history cache reconstruction unavailable: {error}");
            return None;
        }
    }
    Some(index)
}

fn observe_history_index_after_install(
    inner: &NodeInner,
    previous_tip: Hash256,
    tip: Hash256,
    height: u64,
    delta: &UtxoDelta,
    requires_rebuild: bool,
) {
    let Ok(mut slot) = inner.history_index.lock() else {
        eprintln!("AEGIS history cache lock poisoned; proofs unavailable");
        return;
    };
    let Some(index) = slot.as_mut() else {
        return;
    };
    let result = if requires_rebuild {
        let state = inner.state.blocking_lock();
        index.rebuild_from_canonical(tip, height, state.chain.utxos())
    } else {
        index.apply_committed_delta(previous_tip, tip, height, delta)
    };
    if let Err(error) = result {
        eprintln!("AEGIS history proofs disabled after derived update failure: {error}");
        *slot = None;
    }
}

fn live_index_context(
    params: &NetworkParams,
    genesis: Hash256,
) -> crate::authenticated_utxo::IndexContext {
    crate::derived_recovery::index_context(params, genesis)
}

/// Observe only committed and installed state. The ownership write permit is
/// still held; routine updates and collection run without the state mutex.
/// Failure disables proof service, leaving the accepted chain authoritative.
fn observe_live_index_after_install(
    inner: &NodeInner,
    previous_tip: Hash256,
    tip: Hash256,
    height: u64,
    delta: &UtxoDelta,
    requires_rebuild: bool,
) {
    let Ok(mut slot) = inner.live_index.lock() else {
        eprintln!("JANUS live UTXO proof index lock poisoned; proofs unavailable");
        return;
    };
    let Some(index) = slot.as_mut() else {
        return;
    };
    let observed = if requires_rebuild {
        let state = inner.state.blocking_lock();
        index.rebuild_from_canonical(tip, height, state.chain.utxos())
    } else {
        index.apply_committed_delta(previous_tip, tip, height, delta)
    };
    if let Err(error) = observed {
        eprintln!("JANUS live UTXO proof index disabled after update failure: {error}");
        *slot = None;
    }
}

/// Runs after the canonical durable commit and authoritative installation.
/// The existing ownership permit serializes this bounded synchronous observer;
/// no queued work or stale worker can overwrite a newer experimental root.
/// Failure disables only the derived DEVNET verifier and never changes the
/// already-installed canonical state.
#[cfg(feature = "r42-shadow")]
fn observe_shadow_after_install(
    inner: &NodeInner,
    state: &NodeState,
    delta: &UtxoDelta,
    requires_rebuild: bool,
) {
    let mut shadow = inner.shadow.lock().expect("shadow state lock poisoned");
    let Some(verifier) = shadow.as_mut() else {
        return;
    };
    let observed = if requires_rebuild {
        verifier.rebuild_from_installed_authority(
            state.chain.utxos(),
            state.chain.genesis_hash(),
            state.chain.height(),
            state.chain.tip().hash(),
            state.revision,
        )
    } else {
        verifier.observe_installed(
            delta,
            state.chain.utxos(),
            state.chain.genesis_hash(),
            state.chain.height(),
            state.chain.tip().hash(),
            state.revision,
        )
    };
    if let Err(error) = observed {
        eprintln!("R4.2 DEVNET shadow verifier disabled after diagnostic failure: {error}");
        *shadow = None;
    }
}

#[cfg(feature = "r42-shadow")]
#[allow(unused_variables)] // `config` is only read under `#[cfg(test)]; non-test builds intentionally ignore it.
fn shadow_runtime_requested(config: &NodeConfig) -> bool {
    std::env::var("GENSY_ENABLE_R42_SHADOW").ok().as_deref() == Some("1") || {
        #[cfg(test)]
        {
            config.shadow_test_activation
        }
        #[cfg(not(test))]
        {
            false
        }
    }
}

/// One planned checkpoint publication for a committed acceptance.
struct CheckpointPlan<'a> {
    claim: CheckpointClaim,
    base_utxos: &'a UtxoSet,
    delta: UtxoDelta,
    journal: VecDeque<(Hash256, UtxoUndo)>,
}

/// Publishes an optional chainstate checkpoint when the committed acceptance
/// lands exactly on the configured checkpoint interval.
///
/// It runs inside the commit worker while the ownership write permit is held,
/// so no writer can reorganize the state underneath it, and it uses the same
/// pre-state view plus acceptance delta the durable commit just used. The
/// checkpoint transaction is separate from the block commit, so a checkpoint
/// failure is a logged maintenance error and never invalidates the accepted
/// block. Serialization streams row by row; no state mutex and no whole-state
/// temporary buffer are involved.
fn publish_checkpoint_after_commit(
    store: &ChainStore,
    inner: &NodeInner,
    view: &NodeState,
    acceptance: &BlockAcceptance,
) {
    let interval = inner.policy.checkpoint_interval;
    if interval == 0 {
        return;
    }
    let Some(plan) = checkpoint_plan(view, acceptance, interval) else {
        return;
    };
    #[cfg(test)]
    if let Some(gate) = inner
        .checkpoint_gate
        .lock()
        .expect("checkpoint gate lock poisoned")
        .take()
    {
        inner
            .checkpoint_gates_entered
            .fetch_add(1, Ordering::Relaxed);
        let _ = gate.blocking_recv();
    }
    #[cfg(test)]
    test_commit_panic(inner, PANIC_DURING_CHECKPOINT);
    if let Err(error) =
        store.publish_checkpoint(plan.claim, plan.base_utxos, &plan.delta, &plan.journal)
    {
        eprintln!("chainstate checkpoint publication failed: {error}");
    }
}

/// Decides whether this acceptance advances the active chain onto a checkpoint
/// height, and describes the exact post-acceptance state. `None` means no
/// checkpoint is due.
fn checkpoint_plan<'a>(
    view: &'a NodeState,
    acceptance: &'a BlockAcceptance,
    interval: u64,
) -> Option<CheckpointPlan<'a>> {
    if let Some(rebuilt) = &acceptance.rebuilt {
        let height = rebuilt.height();
        if height == 0 || height % interval != 0 {
            return None;
        }
        return Some(CheckpointPlan {
            claim: CheckpointClaim {
                height,
                block_hash: rebuilt.tip().hash(),
                cumulative_work: acceptance.cumulative_work,
                issued_subsidy: rebuilt.utxos().issued_subsidy(),
            },
            base_utxos: rebuilt.utxos(),
            delta: UtxoDelta::default(),
            journal: rebuilt.journal().clone(),
        });
    }
    let (height, block_hash, blocks): (u64, Hash256, &[Block]) =
        if let Some(reorg) = &acceptance.incremental_reorg {
            let height = reorg
                .ancestor_height
                .checked_add(u64::try_from(reorg.suffix.len()).ok()?)?;
            (height, reorg.suffix.last()?.hash(), &reorg.suffix)
        } else if !acceptance.extension.is_empty() {
            let height = view
                .chain
                .height()
                .checked_add(u64::try_from(acceptance.extension.len()).ok()?)?;
            (
                height,
                acceptance.extension.last()?.hash(),
                &acceptance.extension,
            )
        } else {
            return None;
        };
    if height == 0 || height % interval != 0 {
        return None;
    }
    let mut journal = view.chain.journal().clone();
    if let Some(reorg) = &acceptance.incremental_reorg {
        // Publication must describe the post-reorganization active ancestry,
        // not the pre-state journal. Remove every detached record before
        // appending the replacement branch undos below.
        let active_prefix: BTreeSet<Hash256> = view.chain.blocks()
            [..=reorg.ancestor_height as usize]
            .iter()
            .map(Block::hash)
            .collect();
        journal.retain(|(hash, _)| active_prefix.contains(hash));
    }
    for (block, undo) in blocks.iter().zip(acceptance.undos.iter()) {
        journal.push_back((block.hash(), undo.clone()));
        while journal.len() > MAX_INCREMENTAL_REORG_DEPTH {
            journal.pop_front();
        }
    }
    Some(CheckpointPlan {
        claim: CheckpointClaim {
            height,
            block_hash,
            cumulative_work: acceptance.cumulative_work,
            issued_subsidy: acceptance.delta.issued_subsidy(),
        },
        base_utxos: view.chain.utxos(),
        delta: acceptance.delta.clone(),
        journal,
    })
}

/// Test-only controlled slow-storage delay.
#[cfg(test)]
fn test_persist_delay(inner: &NodeInner) -> Option<Duration> {
    let millis = inner.persist_delay_millis.load(Ordering::Relaxed);
    (millis != 0).then(|| Duration::from_millis(millis))
}

impl<'a> BlockValidationState<'a> {
    /// Borrows one immutable snapshot. Nothing proportional to chain height,
    /// UTXO count, or index size is duplicated here.
    fn new(
        snapshot: &'a NodeState,
        store: Option<&'a ChainStore>,
        side_body_cache: Option<&'a SideBodyCache>,
        validated_branches: Option<&'a ValidatedBranchCache>,
    ) -> Self {
        Self {
            snapshot,
            shadow_shutdown: None,
            store,
            side_body_cache,
            overlay: UtxoOverlay::new(snapshot.chain.utxos()),
            extension: Vec::new(),
            extension_undos: Vec::new(),
            cumulative_work: snapshot.chain.cumulative_work(),
            index_additions: BTreeMap::new(),
            orphans: Cow::Borrowed(&snapshot.orphans),
            orphan_pool_changed: false,
            rebuilt: None,
            validated_branches,
            incremental_reorg_ancestor: None,
            deferred_addition: None,
            accepted: Vec::new(),
            missing_parents: Vec::new(),
            reorganized: false,
            #[cfg(test)]
            materialized_history_blocks: std::cell::Cell::new(0),
        }
    }

    fn contains_block(&self, hash: &Hash256) -> bool {
        self.index_additions.contains_key(hash) || self.snapshot.contains_block(hash)
    }

    /// Resolves one known body for validation.
    ///
    /// Candidate-local additions and active bodies are resident. A retained
    /// side body is loaded from its exact authenticated storage key only when
    /// this validation actually needs it; there is no ancestry preload and no
    /// unbounded temporary map. Cache admission is bounded and non-authoritative.
    fn indexed_block(&self, hash: &Hash256) -> Result<Block, NodeError> {
        if let Some(block) = self.index_additions.get(hash) {
            return Ok(block.clone());
        }
        if let Some(block) = self.snapshot.active_block(hash) {
            return Ok(block.clone());
        }
        if let Some(block) = self.snapshot.deferred_block(hash) {
            return Ok(block.clone());
        }
        if !self.snapshot.block_index.contains_key(hash) {
            return Err(ConsensusError::InvalidPreviousBlockHash.into());
        }
        if let Some(block) = self.snapshot.block_index.resident_block(hash) {
            return Ok(block.clone());
        }
        if let Some(block) = self.side_body_cache.and_then(|cache| cache.get(hash)) {
            return Ok((*block).clone());
        }
        let store = self.store.ok_or(ConsensusError::InvalidPreviousBlockHash)?;
        let (block, encoded_size) = store
            .read_block_with_size(*hash)?
            .ok_or(StoreError::MissingBlock(*hash))?;
        if let Some(cache) = self.side_body_cache {
            cache.insert(*hash, block.clone(), encoded_size);
        }
        Ok(block)
    }

    /// Header lookup for the bounded work/target preflight. Unlike
    /// [`Self::indexed_block`], this also sees deferred candidates, whose
    /// headers have already been validated link-by-link but whose bodies have
    /// not yet passed the UTXO transition.
    fn header_block(&self, hash: &Hash256) -> Option<&Block> {
        self.index_additions
            .get(hash)
            .or_else(|| self.snapshot.known_block(hash))
            .or_else(|| self.snapshot.deferred_block(hash))
    }

    /// Tip of the active chain this validation has built so far.
    fn active_tip(&self) -> &Block {
        match &self.rebuilt {
            Some(chain) => chain.tip(),
            None => self
                .extension
                .last()
                .unwrap_or_else(|| self.snapshot.chain.tip()),
        }
    }

    fn active_tip_hash(&self) -> Hash256 {
        self.active_tip().hash()
    }

    /// Contextual history for validating the next block.
    ///
    /// The shared, already-validated prefix is borrowed straight from the
    /// snapshot, so an ordinary one-block tip extension materializes no history
    /// at all. A batch or a reconnected orphan chain concatenates its accepted
    /// suffix onto that prefix; that concatenation is the only remaining
    /// O(chain) work on this path.
    fn successor_history(&self) -> Cow<'_, [Block]> {
        match &self.rebuilt {
            Some(chain) => Cow::Borrowed(chain.blocks()),
            None if self.extension.is_empty() => Cow::Borrowed(self.snapshot.chain.blocks()),
            None => {
                let history: Vec<Block> = self
                    .snapshot
                    .chain
                    .blocks()
                    .iter()
                    .chain(self.extension.iter())
                    .cloned()
                    .collect();
                #[cfg(test)]
                self.materialized_history_blocks
                    .set(self.materialized_history_blocks.get() + history.len());
                Cow::Owned(history)
            }
        }
    }

    /// Walks the offered block index from `hash` back to genesis. Only the
    /// conservative fallback needs a materialized branch, so only it pays for
    /// one.
    fn path_to_genesis(&self, hash: Hash256) -> Result<Vec<Block>, NodeError> {
        let genesis = self.snapshot.chain.genesis_hash();
        let mut reversed = Vec::new();
        let mut seen = BTreeSet::new();
        let mut current = hash;
        loop {
            if !seen.insert(current) {
                return Err(ConsensusError::InvalidPreviousBlockHash.into());
            }
            let block = self.indexed_block(&current)?;
            reversed.push(block.clone());
            if current == genesis {
                break;
            }
            current = block.header.previous_block_hash;
        }
        reversed.reverse();
        Ok(reversed)
    }

    /// Returns the offered branch from the first block after its active-chain
    /// ancestor through `hash`. Only the divergent suffix is cloned.
    fn branch_suffix_to_active(&self, hash: Hash256) -> Result<(u64, Vec<Block>), NodeError> {
        let mut reversed = Vec::new();
        let mut seen = BTreeSet::new();
        let mut current = hash;
        loop {
            if !seen.insert(current) {
                return Err(ConsensusError::InvalidPreviousBlockHash.into());
            }
            let block = self.indexed_block(&current)?;
            let height =
                usize::try_from(block.header.height).map_err(|_| ConsensusError::HeightOverflow)?;
            if self
                .snapshot
                .chain
                .blocks()
                .get(height)
                .is_some_and(|active| active.hash() == current)
            {
                reversed.reverse();
                return Ok((block.header.height, reversed));
            }
            reversed.push(block.clone());
            current = block.header.previous_block_hash;
        }
    }

    /// Accepts a block that extends the active tip.
    fn accept_active_extension(
        &mut self,
        block: Block,
        hash: Hash256,
        params: &NetworkParams,
    ) -> Result<(), NodeError> {
        match &mut self.rebuilt {
            Some(chain) => {
                // The rebuilt chain re-checks this block against its own
                // history and chainstate. That repeats contextual work the
                // candidate already passed against the snapshot, and is kept
                // deliberately: this path is the conservative fallback.
                chain.add_block(block.clone())?;
                self.cumulative_work = chain.cumulative_work();
            }
            None => {
                if let Some(ancestor_height) = self.incremental_reorg_ancestor {
                    validate_successor_with_history_parts(
                        &block,
                        &self.snapshot.chain.blocks()[..=ancestor_height as usize],
                        &self.extension,
                        params,
                    )?;
                } else {
                    let history = self.successor_history();
                    validate_successor_with_history(&block, history.as_ref(), params)?;
                }
                let undo = self.overlay.undo_for_block(&block);
                self.overlay
                    .apply_block_with_shadow_stop(&block, params, &|| {
                        self.shadow_shutdown
                            .as_ref()
                            .is_some_and(|stop| *stop.borrow())
                    })
                    .map_err(ConsensusError::from)?;
                self.cumulative_work = self
                    .cumulative_work
                    .checked_add(target_work_score(block.header.target))
                    .expect("u320 work score cannot overflow for an in-memory block vector");
                self.extension.push(block.clone());
                self.extension_undos.push(undo);
            }
        }
        self.index_additions.insert(hash, block);
        self.accepted.push(hash);
        Ok(())
    }

    /// Considers a block whose parent is not the active tip.
    ///
    /// Journal-covered shallow branches are validated from their fork point
    /// with a reversible UTXO overlay. A deep branch first passes a bounded
    /// header/target/work preflight. If it cannot yet exceed the active chain's
    /// work it is retained in the bounded deferred tier without replaying
    /// history; only a candidate that can actually win falls through to the
    /// conservative Genesis replay that performs full contextual and UTXO
    /// validation before installation.
    fn consider_branch_block(
        &mut self,
        mut block: Block,
        hash: Hash256,
        parent: Hash256,
        params: &NetworkParams,
    ) -> Result<(), NodeError> {
        // A deferred parent has a validated header lineage but no contextual
        // body validation yet. Use only the bounded header facts to decide
        // whether this extension can win.
        if let Some(entry) = self.snapshot.deferred_branches.get(&parent) {
            let deferred_parent = DeferredParent {
                header: entry.block.header.clone(),
                root: entry.root,
                branch_work: entry.branch_work,
            };
            return self.consider_extending_deferred(block, hash, parent, deferred_parent, params);
        }
        // An exact parent-hash cache hit reuses only work this node already
        // validated for this precise ancestry. A miss, or any refusal by the
        // cached chain, falls through to the conservative paths below, so a
        // stale or defective entry can neither accept nor reject a block.
        if let Some(cached) = self
            .validated_branches
            .and_then(|cache| cache.take_extending(&parent))
        {
            let encoded_bytes = encoded_block_len(&block);
            let CachedValidatedBranch {
                mut chain,
                block_bytes,
            } = cached;
            if chain.add_block(block.clone()).is_ok() {
                self.index_additions.insert(hash, block);
                self.accepted.push(hash);
                if chain.cumulative_work() > self.cumulative_work {
                    let replaced_tip = self.active_tip_hash();
                    self.cumulative_work = chain.cumulative_work();
                    self.reorganized |= replaced_tip != parent;
                    self.rebuilt = Some(chain);
                } else if let Some(cache) = self.validated_branches {
                    cache.retain(CachedValidatedBranch {
                        chain,
                        block_bytes: block_bytes.saturating_add(encoded_bytes),
                    });
                }
                return Ok(());
            }
        }
        if self.rebuilt.is_none() && self.extension.is_empty() {
            let (ancestor_height, mut suffix) = self.branch_suffix_to_active(parent)?;
            if let Some(undos) = self.snapshot.chain.undos_to_ancestor(ancestor_height) {
                let mut overlay = UtxoOverlay::new(self.snapshot.chain.utxos());
                for undo in undos {
                    overlay.apply_undo(undo);
                }
                suffix.push(block.clone());
                let mut suffix_undos = Vec::with_capacity(suffix.len());
                let mut work = self.snapshot.chain.cumulative_work();
                for active in &self.snapshot.chain.blocks()[ancestor_height as usize + 1..] {
                    work = work
                        .checked_sub(target_work_score(active.header.target))
                        .expect("active suffix work is part of cumulative work");
                }
                for index in 0..suffix.len() {
                    validate_successor_with_history_parts(
                        &suffix[index],
                        &self.snapshot.chain.blocks()[..=ancestor_height as usize],
                        &suffix[..index],
                        params,
                    )?;
                    let undo = overlay.undo_for_block(&suffix[index]);
                    overlay
                        .apply_block_with_shadow_stop(&suffix[index], params, &|| {
                            self.shadow_shutdown
                                .as_ref()
                                .is_some_and(|stop| *stop.borrow())
                        })
                        .map_err(ConsensusError::from)?;
                    suffix_undos.push(undo);
                    work = work
                        .checked_add(target_work_score(suffix[index].header.target))
                        .expect("u320 work score cannot overflow for an in-memory block vector");
                }
                self.index_additions.insert(hash, block);
                self.accepted.push(hash);
                if work > self.cumulative_work {
                    self.overlay = overlay;
                    self.extension = suffix;
                    self.extension_undos = suffix_undos;
                    self.cumulative_work = work;
                    self.incremental_reorg_ancestor = Some(ancestor_height);
                    self.reorganized = true;
                }
                return Ok(());
            }
            // The fork point is outside the undo journal. When the candidate is
            // a direct child of an active block its header work can be checked
            // without materializing history. A side suffix still uses the
            // conservative replay below.
            if suffix.is_empty() {
                match self.preflight_deep_candidate(block, hash, parent, ancestor_height, params)? {
                    DeepPreflight::Deferred(entry) => {
                        self.deferred_addition = Some(entry);
                        return Ok(());
                    }
                    DeepPreflight::Replay(returned) => block = returned,
                }
            }
        }
        let mut candidate = self.path_to_genesis(parent)?;
        candidate.push(block.clone());
        let candidate_chain = Blockchain::validated_from_blocks(params.clone(), candidate)?;
        #[cfg(test)]
        self.materialized_history_blocks
            .set(self.materialized_history_blocks.get() + candidate_chain.blocks().len());
        self.index_additions.insert(hash, block);
        self.accepted.push(hash);
        if candidate_chain.cumulative_work() > self.cumulative_work {
            let replaced_tip = self.active_tip_hash();
            self.cumulative_work = candidate_chain.cumulative_work();
            self.rebuilt = Some(candidate_chain);
            self.reorganized |= replaced_tip != parent;
        } else if let Some(cache) = self.validated_branches {
            // This losing branch has now been fully validated from Genesis.
            // Retaining its exact chain means extending the same branch costs
            // one block instead of another whole-history replay. The entry is
            // bounded and non-authoritative; if the budget is exceeded it is
            // simply not retained.
            let block_bytes = candidate_chain
                .blocks()
                .iter()
                .map(encoded_block_len)
                .sum();
            cache.retain(CachedValidatedBranch {
                chain: candidate_chain,
                block_bytes,
            });
        }
        Ok(())
    }

    /// Bounded header/target/work preflight for a deep direct child of an
    /// active block.
    ///
    /// `Replay` means the candidate can already exceed the active work (so the
    /// caller must run the full replay) or that the bounded facts are not
    /// available and the conservative path must decide. `Deferred` means the
    /// candidate was proven unable to win from validated headers alone and was
    /// retained without touching historical chainstate.
    fn preflight_deep_candidate(
        &self,
        block: Block,
        hash: Hash256,
        parent: Hash256,
        parent_height: u64,
        params: &NetworkParams,
    ) -> Result<DeepPreflight, NodeError> {
        let Some(parent_header) = self
            .header_block(&parent)
            .map(|header| header.header.clone())
        else {
            return Ok(DeepPreflight::Replay(block));
        };
        if parent_header.height != parent_height
            || block.header.previous_block_hash != parent
            || block.header.height != parent_height.saturating_add(1)
        {
            return Err(ConsensusError::InvalidPreviousBlockHash.into());
        }
        let Some(facts) = self.work_required_facts(parent, params) else {
            return Ok(DeepPreflight::Replay(block));
        };
        let expected_target = try_next_work_required_from_facts(facts, params)?;
        if block.header.target != expected_target {
            return Err(ConsensusError::UnexpectedTarget.into());
        }
        crate::consensus::validate_successor_timestamp(
            block.header.height,
            block.header.timestamp,
            parent_header.timestamp,
            self.raw_median_time_past_ending_at(parent, parent_header.height, params)
                .ok_or(ConsensusError::AsertAnchorUnavailable)?,
            params,
        )?;
        let Some(parent_work) = self.branch_work_at(&parent) else {
            return Ok(DeepPreflight::Replay(block));
        };
        let branch_work = parent_work
            .checked_add(target_work_score(block.header.target))
            .expect("u320 work score cannot overflow for an in-memory block vector");
        if branch_work > self.cumulative_work {
            return Ok(DeepPreflight::Replay(block));
        }
        let encoded_size = encoded_block_len(&block);
        Ok(DeepPreflight::Deferred(DeferredInsertion {
            hash,
            entry: DeferredBranchEntry {
                block,
                encoded_size,
                branch_work,
                anchor: facts.asert_anchor,
                root: hash,
            },
        }))
    }

    /// Bounded preflight for a child of an already-deferred candidate.
    fn consider_extending_deferred(
        &mut self,
        block: Block,
        hash: Hash256,
        parent: Hash256,
        deferred_parent: DeferredParent,
        params: &NetworkParams,
    ) -> Result<(), NodeError> {
        let parent_header = deferred_parent.header;
        let expected_height = parent_header
            .height
            .checked_add(1)
            .ok_or(ConsensusError::HeightOverflow)?;
        if block.header.height != expected_height {
            return Err(ConsensusError::InvalidHeight {
                expected: expected_height,
                actual: block.header.height,
            }
            .into());
        }
        if block.header.previous_block_hash != parent {
            return Err(ConsensusError::InvalidPreviousBlockHash.into());
        }
        let Some(facts) = self.work_required_facts(parent, params) else {
            // The bounded facts are unavailable (for example a lineage rooted
            // below the ASERT anchor). The conservative replay still validates
            // the whole branch or rejects it safely.
            return self.validate_deferred_branch(block, hash, parent, params);
        };
        let expected_target = try_next_work_required_from_facts(facts, params)?;
        if block.header.target != expected_target {
            return Err(ConsensusError::UnexpectedTarget.into());
        }
        crate::consensus::validate_successor_timestamp(
            block.header.height,
            block.header.timestamp,
            parent_header.timestamp,
            self.raw_median_time_past_ending_at(parent, parent_header.height, params)
                .ok_or(ConsensusError::AsertAnchorUnavailable)?,
            params,
        )?;
        let branch_work = deferred_parent
            .branch_work
            .checked_add(target_work_score(block.header.target))
            .expect("u320 work score cannot overflow for an in-memory block vector");
        if branch_work > self.cumulative_work {
            return self.validate_deferred_branch(block, hash, parent, params);
        }
        let encoded_size = encoded_block_len(&block);
        self.deferred_addition = Some(DeferredInsertion {
            hash,
            entry: DeferredBranchEntry {
                block,
                encoded_size,
                branch_work,
                anchor: facts.asert_anchor,
                root: deferred_parent.root,
            },
        });
        Ok(())
    }

    /// Full contextual and UTXO validation of a deferred lineage that is now
    /// entitled to compete on work. This is the only path that may promote a
    /// deferred candidate, and it validates the complete branch from Genesis
    /// before installation. Every promoted block is added to the durable
    /// persistence set because the deferred tier itself is never persisted.
    fn validate_deferred_branch(
        &mut self,
        block: Block,
        hash: Hash256,
        parent: Hash256,
        params: &NetworkParams,
    ) -> Result<(), NodeError> {
        let mut reversed = Vec::new();
        let mut seen = BTreeSet::new();
        let mut current = parent;
        loop {
            if !seen.insert(current) {
                return Err(ConsensusError::InvalidPreviousBlockHash.into());
            }
            let Some(entry) = self.snapshot.deferred_branches.get(&current) else {
                break;
            };
            reversed.push((current, entry.block.clone()));
            current = entry.block.header.previous_block_hash;
        }
        let mut candidate = self.path_to_genesis(current)?;
        for (_, ancestor) in reversed.iter().rev() {
            candidate.push(ancestor.clone());
        }
        candidate.push(block.clone());
        let expected_work = self
            .branch_work_at(&parent)
            .and_then(|work| work.checked_add(target_work_score(block.header.target)));
        let candidate_chain = Blockchain::validated_from_blocks(params.clone(), candidate)?;
        // Header work and full replay must agree exactly. A mismatch means the
        // bounded preflight and the consensus replay disagree, so fail closed
        // rather than compare fork choice against inconsistent work.
        if expected_work.is_some_and(|work| work != candidate_chain.cumulative_work()) {
            return Err(ConsensusError::UtxoStateMismatch.into());
        }
        #[cfg(test)]
        self.materialized_history_blocks
            .set(self.materialized_history_blocks.get() + candidate_chain.blocks().len());
        // The deferred tier never wrote these bodies durably, so the promoted
        // lineage must be persisted together with the winning block.
        for (ancestor_hash, ancestor) in reversed.into_iter().rev() {
            self.index_additions.insert(ancestor_hash, ancestor);
            self.accepted.push(ancestor_hash);
        }
        self.index_additions.insert(hash, block);
        self.accepted.push(hash);
        if candidate_chain.cumulative_work() > self.cumulative_work {
            let replaced_tip = self.active_tip_hash();
            self.cumulative_work = candidate_chain.cumulative_work();
            self.rebuilt = Some(candidate_chain);
            self.reorganized |= replaced_tip != parent;
        }
        Ok(())
    }

    /// Returns the active or deferred cumulative work through `parent`.
    fn branch_work_at(&self, parent: &Hash256) -> Option<WorkScore> {
        if let Some(entry) = self.snapshot.deferred_branches.get(parent) {
            return Some(entry.branch_work);
        }
        let position = *self.snapshot.active_index.positions.get(parent)?;
        self.snapshot
            .chain
            .cumulative_work_at(u64::try_from(position).ok()?)
    }

    /// Builds the exact bounded facts that determine the next target. `None`
    /// means the facts are not available from retained headers and the caller
    /// must use the conservative replay path.
    fn work_required_facts(
        &self,
        parent: Hash256,
        params: &NetworkParams,
    ) -> Option<WorkRequiredFacts> {
        let parent_header = self.header_block(&parent)?.header.clone();
        let parent_height = parent_header.height;
        if let Some(plan) = params.asert_history_recovery.filter(|p| parent_height >= p.activation_height) {
            // Deferred lineages inherit their own first-block reference.
            let anchor = if let Some(anchor) = self.snapshot.deferred_branches.get(&parent)
                .and_then(|e| e.anchor).filter(|a| a.height == plan.activation_height) {
                anchor
            } else {
                let first_hash = if self.snapshot.active_index.positions.contains_key(&parent) {
                    self.snapshot.chain.blocks().get(usize::try_from(plan.activation_height).ok()?)?.hash()
                } else { self.ancestor_hash_at_height(parent, plan.activation_height)? };
                let first = &self.header_block(&first_hash)?.header;
                AsertAnchorFacts { height: first.height, target: first.target,
                    median_time_past: first.timestamp }
            };
            let mut relative = Vec::with_capacity(params.median_time_past_blocks);
            let mut current = parent;
            let mut expected = parent_height;
            for _ in 0..params.median_time_past_blocks {
                let header = &self.header_block(&current)?.header;
                if header.height != expected { return None; }
                relative.push(plan.relative_timestamp(expected, header.timestamp, anchor.median_time_past, params.target_block_interval_secs));
                current = header.previous_block_hash;
                expected = expected.checked_sub(1)?;
            }
            relative.sort_unstable();
            return Some(WorkRequiredFacts { parent_height, parent_target: parent_header.target,
                parent_median_time_past: 0, legacy_start_median_time_past: None,
                asert_anchor: Some(anchor), history_recovery: Some(crate::history_recovery::HistoryRecoveryFacts {
                    anchor_target: anchor.target, median_relative_secs: relative[relative.len()/2],
                }) });
        }
        let parent_median_time_past =
            self.median_time_past_ending_at(parent, parent_height, params)?;
        let next_height = parent_height.checked_add(1)?;
        let asert_active_for_next = matches!(
            (params.asert_activation_height, params.asert_half_life_secs),
            (Some(activation), Some(_)) if activation > 0 && next_height >= activation
        );
        let window = params.difficulty_adjustment_window;
        let legacy_start_median_time_past =
            if !asert_active_for_next && window != 0 && parent_height >= window {
                let start_height = parent_height - window;
                let start_hash = self.ancestor_hash_at_height(parent, start_height)?;
                Some(self.median_time_past_ending_at(start_hash, start_height, params)?)
            } else {
                None
            };
        let recovery = params
            .asert_recovery
            .filter(|p| next_height >= p.activation_height);
        let asert_anchor = match (params.asert_activation_height, params.asert_half_life_secs) {
            (Some(activation), Some(_)) if activation > 0 && next_height >= activation => {
                let anchor_height = recovery.map_or(activation, |p| p.activation_height) - 1;
                let anchor = if let Some(plan) = recovery {
                    if let Some(anchor) = self
                        .snapshot
                        .deferred_branches
                        .get(&parent)
                        .and_then(|entry| entry.anchor)
                        .filter(|a| a.height == anchor_height)
                    {
                        anchor
                    } else {
                        // A branch crossing H computes T_H from the OLD rule on
                        // its own ancestry. Never inherit an anchor from another fork.
                        let boundary_hash =
                            if self.snapshot.active_index.positions.contains_key(&parent) {
                                // Active ancestry has a validated height index. Do
                                // not walk from a remote tip back to H for every
                                // deep-candidate preflight on a long-lived chain.
                                self.snapshot
                                    .chain
                                    .blocks()
                                    .get(usize::try_from(anchor_height).ok()?)?
                                    .hash()
                            } else {
                                // A deferred lineage inherits its recovery anchor;
                                // this walk is needed only while crossing H itself.
                                self.ancestor_hash_at_height(parent, anchor_height)?
                            };
                        let mut old = params.clone();
                        old.asert_recovery = None;
                        let old_facts = self.work_required_facts(boundary_hash, &old)?;
                        let target = try_next_work_required_from_facts(old_facts, &old).ok()?;
                        let anchor = plan.anchor(old_facts.parent_median_time_past, target)?;
                        AsertAnchorFacts {
                            height: anchor.height,
                            target: anchor.target,
                            median_time_past: anchor.median_time_past,
                        }
                    }
                } else if let Some(entry) = self.snapshot.deferred_branches.get(&parent) {
                    entry.anchor?
                } else {
                    self.snapshot.active_index.positions.get(&parent)?;
                    let anchor_block = self
                        .snapshot
                        .chain
                        .blocks()
                        .get(usize::try_from(anchor_height).ok()?)?;
                    AsertAnchorFacts {
                        height: anchor_height,
                        target: anchor_block.header.target,
                        median_time_past: self.median_time_past_ending_at(
                            anchor_block.hash(),
                            anchor_height,
                            params,
                        )?,
                    }
                };
                if anchor.height != anchor_height {
                    return None;
                }
                Some(anchor)
            }
            _ => None,
        };
        Some(WorkRequiredFacts {
            parent_height,
            parent_target: parent_header.target,
            parent_median_time_past,
            legacy_start_median_time_past,
            asert_anchor,
            history_recovery: None,
        })
    }

    fn raw_median_time_past_ending_at(
        &self,
        hash: Hash256,
        height: u64,
        params: &NetworkParams,
    ) -> Option<u64> {
        let mut raw = params.clone();
        raw.asert_recovery = None;
        self.median_time_past_ending_at(hash, height, &raw)
    }

    /// Median timestamp of the up to `median_time_past_blocks` headers ending
    /// at `height`, following parent hashes through active, side and deferred
    /// headers. Cost is bounded by the consensus median window.
    fn median_time_past_ending_at(
        &self,
        hash: Hash256,
        height: u64,
        params: &NetworkParams,
    ) -> Option<u64> {
        let end = usize::try_from(height).ok()?.checked_add(1)?;
        let count = params.median_time_past_blocks.max(1).min(end);
        let mut timestamps = Vec::with_capacity(count);
        let mut current = hash;
        let mut expected_height = height;
        for _ in 0..count {
            let block = self.header_block(&current)?;
            if block.header.height != expected_height {
                return None;
            }
            let timestamp = match params.asert_recovery.filter(|p| {
                height
                    .checked_add(1)
                    .is_some_and(|h| h >= p.activation_height)
            }) {
                Some(plan) => plan.effective_timestamp(expected_height, block.header.timestamp)?,
                None => block.header.timestamp,
            };
            timestamps.push(timestamp);
            if expected_height == 0 {
                break;
            }
            current = block.header.previous_block_hash;
            expected_height -= 1;
        }
        if timestamps.len() != count {
            return None;
        }
        timestamps.sort_unstable();
        Some(timestamps[timestamps.len() / 2])
    }

    /// Returns the hash at `target_height` on the lineage ending at `hash`.
    /// The walk is bounded by the caller's difficulty window.
    fn ancestor_hash_at_height(&self, hash: Hash256, target_height: u64) -> Option<Hash256> {
        let mut current = hash;
        let mut height = self.header_block(&current)?.header.height;
        if height < target_height {
            return None;
        }
        let steps = height - target_height;
        for _ in 0..=steps {
            let block = self.header_block(&current)?;
            if block.header.height != height {
                return None;
            }
            if height == target_height {
                return Some(current);
            }
            current = block.header.previous_block_hash;
            height -= 1;
        }
        None
    }

    /// Validates one incoming block, mutating only this candidate-local view.
    /// Connected orphans are deliberately handled as later durable transitions
    /// so a bad descendant cannot roll back this block or an independent sibling.
    fn process_block_in_memory(
        &mut self,
        block: Block,
        params: &NetworkParams,
        policy: &DevnetPolicy,
        validation_now: Option<u64>,
        source: Option<SocketAddr>,
    ) -> Result<(), NodeError> {
        let hash = block.hash();
        if self.contains_block(&hash) {
            return Ok(());
        }
        if let Some(now) = validation_now {
            validate_contextual_block_time(&block, params, now)?;
        }
        validate_block_structure(&block, params)?;
        let parent = block.header.previous_block_hash;
        if !self.contains_block(&parent) {
            if !self.orphans.contains_key(&hash) {
                let encoded_size = encoded_block_len(&block);
                self.orphan_pool_changed =
                    self.orphans
                        .to_mut()
                        .insert(hash, block, encoded_size, source, policy);
                self.missing_parents.push(parent);
            }
            return Ok(());
        }
        if self.orphans.contains_key(&hash) && self.orphans.to_mut().remove(&hash).is_some() {
            self.orphan_pool_changed = true;
        }
        if parent == self.active_tip_hash() {
            self.accept_active_extension(block, hash, params)?;
        } else {
            self.consider_branch_block(block, hash, parent, params)?;
        }
        Ok(())
    }

    fn outcome(&self) -> BlockOutcome {
        BlockOutcome {
            accepted: self.accepted.clone(),
            deferred: self
                .deferred_addition
                .as_ref()
                .map(|addition| vec![addition.hash])
                .unwrap_or_default(),
            missing_parents: self.missing_parents.clone(),
            reorganized: self.reorganized,
            rejected_orphans: Vec::new(),
            orphan_validation_attempts: 0,
        }
    }

    /// Test-only: historical blocks this validation cloned into its own storage.
    #[cfg(test)]
    fn materialized_history_blocks(&self) -> u64 {
        self.materialized_history_blocks.get() as u64
    }

    #[cfg(test)]
    fn materialized_orphan_bytes(&self) -> u64 {
        match &self.orphans {
            Cow::Borrowed(_) => 0,
            Cow::Owned(pool) => pool.total_bytes() as u64,
        }
    }

    /// Converts the validated view into the acceptance that is persisted and
    /// installed. The snapshot borrow ends here, so no part of this view can
    /// outlive the revision it was taken at.
    fn into_acceptance(self) -> BlockAcceptance {
        let Self {
            overlay,
            extension,
            extension_undos,
            cumulative_work,
            index_additions,
            orphans,
            orphan_pool_changed,
            rebuilt,
            incremental_reorg_ancestor,
            deferred_addition,
            accepted,
            ..
        } = self;
        let delta = if rebuilt.is_some() {
            UtxoDelta::default()
        } else {
            overlay.into_delta()
        };
        let orphans = orphan_pool_changed.then(|| orphans.into_owned());
        let deferred_changed = deferred_addition.is_some();
        BlockAcceptance {
            incremental_reorg: incremental_reorg_ancestor.map(|ancestor_height| IncrementalReorg {
                ancestor_height,
                suffix: extension.clone(),
            }),
            extension,
            delta,
            undos: extension_undos,
            cumulative_work,
            rebuilt,
            index_additions,
            orphans,
            orphan_pool_changed,
            deferred: deferred_addition,
            deferred_changed,
            accepted,
        }
    }
}

/// Hash and position index over the active chain, maintained alongside
/// [`NodeState::chain`] so GetBlocks servicing resolves locator hashes and
/// emits response hashes without rehashing or linearly scanning the active
/// history per request.
///
/// `hashes` is the active block hash list (genesis at position 0) and
/// `positions` maps each active-chain block hash to its position in that
/// list. The index is rebuilt in `O(active height)` whenever the active chain
/// shape changes wholesale (startup, reorganization) and extended in
/// `O(new blocks)` for a pure tip extension; serving never hashes a block.
#[derive(Clone)]
struct ActiveChainIndex {
    hashes: Vec<Hash256>,
    positions: BTreeMap<Hash256, usize>,
    /// Active-chain transaction locations as `(block position, transaction
    /// index)`. Remotely driven inventory filtering and serving resolve one
    /// transaction per requested item, so that work must not be proportional
    /// to the number of transactions the chain already contains.
    transactions: BTreeMap<Hash256, (usize, usize)>,
    #[cfg(test)]
    lookups: Arc<AtomicUsize>,
    #[cfg(test)]
    transaction_probes: Arc<AtomicUsize>,
}

impl ActiveChainIndex {
    fn rebuild(blocks: &[Block]) -> Self {
        let hashes: Vec<Hash256> = blocks.iter().map(Block::hash).collect();
        let transactions = blocks
            .iter()
            .enumerate()
            .flat_map(|(position, block)| {
                block
                    .transactions
                    .iter()
                    .enumerate()
                    .map(move |(index, transaction)| (transaction.txid(), (position, index)))
            })
            .collect();
        Self {
            positions: hashes
                .iter()
                .enumerate()
                .map(|(position, hash)| (*hash, position))
                .collect(),
            transactions,
            hashes,
            #[cfg(test)]
            lookups: Arc::new(AtomicUsize::new(0)),
            #[cfg(test)]
            transaction_probes: Arc::new(AtomicUsize::new(0)),
        }
    }

    /// Appends blocks as the active-chain suffix, leaving existing entries
    /// untouched. The caller must only append blocks that directly extend the
    /// indexed chain; NodeState re-checks that invariant through
    /// [`ActiveChainIndex::len`] and falls back to a full rebuild when it does
    /// not hold.
    fn extend_from(&mut self, blocks: &[Block]) {
        for block in blocks {
            let position = self.hashes.len();
            let hash = block.hash();
            for (index, transaction) in block.transactions.iter().enumerate() {
                self.transactions
                    .insert(transaction.txid(), (position, index));
            }
            self.positions.insert(hash, position);
            self.hashes.push(hash);
        }
    }

    /// Replaces the indexed suffix after a reorganization whose shared prefix
    /// ends at `ancestor_height`.
    ///
    /// `detached` is the old active suffix in ascending height order and
    /// `attached` is the new active suffix. The shared prefix is unchanged, so
    /// this patches only the blocks and transactions that actually changed
    /// instead of rehashing and re-indexing the entire active history. A
    /// transaction that appears in both a detached and an attached block is
    /// removed with the detached position and then reinserted at its new one;
    /// transaction ids are unique within a validated active chain, so no
    /// shared-prefix entry can be displaced.
    fn apply_reorganization(
        &mut self,
        ancestor_height: usize,
        detached: &[Block],
        attached: &[Block],
    ) {
        debug_assert_eq!(
            self.hashes.len(),
            ancestor_height + 1 + detached.len(),
            "the index must describe exactly the pre-reorganization chain"
        );
        for (offset, block) in detached.iter().enumerate() {
            let position = ancestor_height + 1 + offset;
            let hash = block.hash();
            debug_assert_eq!(self.hashes.get(position), Some(&hash));
            for (index, transaction) in block.transactions.iter().enumerate() {
                let transaction_id = transaction.txid();
                // Only the mapping owned by this exact block position may be
                // removed. Defensive equality keeps a malformed duplicate
                // transaction id from deleting a shared-prefix mapping.
                if self.transactions.get(&transaction_id) == Some(&(position, index)) {
                    self.transactions.remove(&transaction_id);
                }
            }
            self.positions.remove(&hash);
        }
        self.hashes.truncate(ancestor_height + 1);
        for block in attached {
            let position = self.hashes.len();
            let hash = block.hash();
            for (index, transaction) in block.transactions.iter().enumerate() {
                self.transactions
                    .insert(transaction.txid(), (position, index));
            }
            self.positions.insert(hash, position);
            self.hashes.push(hash);
        }
    }

    /// Exact active-chain location of a confirmed transaction. One probe,
    /// independent of chain height: the caller then reads the block and the
    /// transaction at that position.
    fn transaction(&self, id: &Hash256) -> Option<(usize, usize)> {
        #[cfg(test)]
        self.transaction_probes.fetch_add(1, Ordering::Relaxed);
        self.transactions.get(id).copied()
    }

    fn position(&self, hash: &Hash256) -> Option<usize> {
        #[cfg(test)]
        self.lookups.fetch_add(1, Ordering::Relaxed);
        self.positions.get(hash).copied()
    }

    fn len(&self) -> usize {
        self.hashes.len()
    }

    #[cfg(test)]
    fn lookup_count(&self) -> usize {
        self.lookups.load(Ordering::Relaxed)
    }

    #[cfg(test)]
    fn reset_lookup_count(&self) {
        self.lookups.store(0, Ordering::Relaxed);
    }

    #[cfg(test)]
    fn reset_transaction_probe_count(&self) {
        self.transaction_probes.store(0, Ordering::Relaxed);
    }

    #[cfg(test)]
    fn transaction_probe_count(&self) -> usize {
        self.transaction_probes.load(Ordering::Relaxed)
    }
}

fn block_locator(chain: &Blockchain, maximum: usize) -> Vec<Hash256> {
    let blocks = chain.blocks();
    let mut result = Vec::new();
    let mut index = blocks.len() - 1;
    let mut step = 1_usize;
    loop {
        result.push(blocks[index].hash());
        if index == 0 {
            break;
        }
        if result.len() >= 10 {
            step = step.saturating_mul(2);
        }
        index = index.saturating_sub(step);
    }
    let genesis = blocks[0].hash();
    if result.last().copied() != Some(genesis) {
        result.push(genesis);
    }
    if result.len() > maximum {
        result.truncate(maximum);
        if let Some(last) = result.last_mut() {
            *last = genesis;
        }
    }
    result
}

/// Serves up to `maximum` active-chain hashes strictly after the first
/// locator hash that matches the active chain, stopping before `stop` when
/// `stop` is non-zero. A locator with no match serves from the block after
/// genesis, preserving the legacy request semantics.
///
/// The response is copied from the precomputed active hash list, so serving
/// costs `O(locator.len() Â· log height + maximum)` lookups and hash copies;
/// the full active history is never rehashed or linearly scanned per request.
fn inventory_after_locator(
    index: &ActiveChainIndex,
    locator: &[Hash256],
    stop: Hash256,
    maximum: usize,
) -> Vec<InventoryItem> {
    let start = locator
        .iter()
        .find_map(|candidate| index.position(candidate))
        .map_or(1, |position| position + 1);
    index
        .hashes
        .get(start..)
        .unwrap_or(&[])
        .iter()
        .take(maximum)
        .take_while(|hash| stop == Hash256::ZERO || **hash != stop)
        .map(|hash| InventoryItem {
            kind: InventoryKind::Block,
            hash: *hash,
        })
        .collect()
}

/// Charges the aggregate then per-peer GetBlocks work budgets. Each request
/// costs its locator length (at least one) plus `max_inventory_items`, the
/// worst-case served response. Over-budget requests are dropped without a
/// protocol violation: a syncing peer legitimately issues one GetBlocks per
/// received block, so request volume is a resource signal rather than a
/// protocol fault, and dropping is safe because the syncing peer re-requests
/// after every block it receives.
async fn spend_getblocks_budget(
    inner: &NodeInner,
    address: SocketAddr,
    locator_items: usize,
) -> bool {
    let cost = locator_items.max(1) + inner.policy.max_inventory_items;
    let now = Instant::now();
    // Never let a peer that has already exhausted its allocation consume the
    // shared IBD-serving budget. Both token buckets are tentative until both
    // admit the request.
    let (total_allowed, peer_allowed) = {
        let mut budget = inner.getblocks_total_budget.lock().await;
        let mut peers = inner.peers.lock().await;
        let Some(peer) = peers.get_mut(&address) else {
            return false;
        };
        let mut total_candidate = budget.clone();
        let mut peer_candidate = peer.info.getblocks_budget.clone();
        let total_allowed = total_candidate.try_spend(
            cost,
            now,
            inner.policy.max_getblocks_work_total_burst,
            inner.policy.getblocks_work_total_refill_per_second,
        );
        let peer_allowed = peer_candidate.try_spend(
            cost,
            now,
            inner.policy.max_getblocks_work_per_peer_burst,
            inner.policy.getblocks_work_per_peer_refill_per_second,
        );
        if total_allowed && peer_allowed {
            *budget = total_candidate;
            peer.info.getblocks_budget = peer_candidate;
        }
        (total_allowed, peer_allowed)
    };
    if !total_allowed {
        log_remote_error(
            inner,
            address.ip(),
            "getblocks throttled",
            "aggregate getblocks work budget exhausted",
        )
        .await;
        return false;
    }
    if !peer_allowed {
        log_remote_error(
            inner,
            address.ip(),
            "getblocks throttled",
            "peer getblocks work budget exhausted",
        )
        .await;
    }
    peer_allowed
}

async fn note_protocol_violation(inner: &NodeInner, address: SocketAddr) -> Result<(), NodeError> {
    let should_disconnect = {
        let mut peers = inner.peers.lock().await;
        if let Some(peer) = peers.get_mut(&address) {
            peer.info.protocol_violations = peer.info.protocol_violations.saturating_add(1);
            peer.info.protocol_violations >= inner.policy.max_protocol_violations
        } else {
            false
        }
    };
    if should_disconnect {
        discourage_peer(inner, address.ip()).await;
        return Err(NodeError::IncompatiblePeer("too many protocol violations"));
    }
    Ok(())
}

/// Attributes a contextually invalid orphan to the peer that originally sent
/// it, without returning an error through the honest peer whose parent happened
/// to trigger resolution.
async fn note_deferred_protocol_violation(inner: &NodeInner, address: SocketAddr) {
    let should_discourage = {
        let mut peers = inner.peers.lock().await;
        let Some(peer) = peers.get_mut(&address) else {
            return;
        };
        peer.info.protocol_violations = peer.info.protocol_violations.saturating_add(1);
        peer.info.protocol_violations >= inner.policy.max_protocol_violations
    };
    if should_discourage {
        discourage_peer(inner, address.ip()).await;
    }
}

async fn spend_getdata_budget(
    inner: &NodeInner,
    address: SocketAddr,
    requested_items: usize,
) -> Result<bool, NodeError> {
    let now = Instant::now();
    // Aggregate and peer budgets must commit together. Otherwise a peer that
    // has already exhausted its own share can repeatedly debit the shared
    // budget and deny archival/object service to every other peer.
    let (total_allowed, peer_allowed) = {
        let mut total = inner.getdata_total_budget.lock().await;
        let mut peers = inner.peers.lock().await;
        let Some(peer) = peers.get_mut(&address) else {
            return Ok(false);
        };
        let mut total_candidate = total.clone();
        let mut peer_candidate = peer.info.getdata_budget.clone();
        let total_allowed = total_candidate.try_spend(
            requested_items,
            now,
            inner.policy.max_getdata_items_total_burst,
            inner.policy.getdata_items_total_refill_per_second,
        );
        let peer_allowed = peer_candidate.try_spend(
            requested_items,
            now,
            inner.policy.max_getdata_items_per_peer_burst,
            inner.policy.getdata_items_per_peer_refill_per_second,
        );
        if total_allowed && peer_allowed {
            *total = total_candidate;
            peer.info.getdata_budget = peer_candidate;
        }
        (total_allowed, peer_allowed)
    };
    if !total_allowed {
        log_remote_error(
            inner,
            address.ip(),
            "getdata throttled",
            "aggregate getdata item budget exhausted",
        )
        .await;
        return Ok(false);
    }
    if !peer_allowed {
        log_remote_error(
            inner,
            address.ip(),
            "getdata throttled",
            "peer exceeded getdata item budget",
        )
        .await;
        note_protocol_violation(inner, address).await?;
        return Ok(false);
    }
    Ok(true)
}

/// Charges the exact framed size of one GetData reply after its bounded item
/// admission and resolution. This is deliberately separate from the item
/// budget: a tiny `NotFound` and a maximum-size block both perform one lookup,
/// but they do not impose comparable encoding or bandwidth cost. Both the
/// peer and aggregate buckets commit atomically, so a peer rejected locally
/// cannot consume global response capacity.
async fn spend_getdata_response_bytes_budget(
    inner: &NodeInner,
    address: SocketAddr,
    response_bytes: usize,
) -> Result<bool, NodeError> {
    let now = Instant::now();
    let (total_allowed, peer_allowed) = {
        let mut total = inner.getdata_response_bytes_total_budget.lock().await;
        let mut peers = inner.peers.lock().await;
        let Some(peer) = peers.get_mut(&address) else {
            return Ok(false);
        };
        let mut total_candidate = total.clone();
        let mut peer_candidate = peer.info.getdata_response_bytes_budget.clone();
        let total_allowed = total_candidate.try_spend(
            response_bytes,
            now,
            inner.policy.max_getdata_response_bytes_total_burst,
            inner.policy.getdata_response_bytes_total_refill_per_second,
        );
        let peer_allowed = peer_candidate.try_spend(
            response_bytes,
            now,
            inner.policy.max_getdata_response_bytes_per_peer_burst,
            inner
                .policy
                .getdata_response_bytes_per_peer_refill_per_second,
        );
        if total_allowed && peer_allowed {
            *total = total_candidate;
            peer.info.getdata_response_bytes_budget = peer_candidate;
        }
        (total_allowed, peer_allowed)
    };
    if !total_allowed {
        log_remote_error(
            inner,
            address.ip(),
            "getdata response throttled",
            "aggregate getdata response-byte budget exhausted",
        )
        .await;
        return Ok(false);
    }
    if !peer_allowed {
        log_remote_error(
            inner,
            address.ip(),
            "getdata response throttled",
            "peer getdata response-byte budget exhausted",
        )
        .await;
        return Ok(false);
    }
    Ok(true)
}

/// (Authorization suite ID, outer witness version, encoded length, local weight).
/// Preserve the historical ML relay weights. Charge SLH eight units as a
/// conservative local allowance, with one more for each conjunctive component.
/// Tuple weights are local policy and never enter block or transaction validity.
const PQ_RELAY_WITNESSES: [(u8, u8, usize, usize); 5] = [
    (
        ML_DSA_65_SUITE.identifier,
        PQ_UNLOCKING_DATA_VERSION,
        PQ_UNLOCKING_DATA_LENGTH,
        1,
    ),
    (
        ECDSA_AND_ML_DSA_65_SUITE.identifier,
        HYBRID_UNLOCKING_DATA_VERSION,
        HYBRID_UNLOCKING_DATA_LENGTH,
        2,
    ),
    (
        SLH_DSA_SHA2_128S_SUITE.identifier,
        SLH_UNLOCKING_DATA_VERSION,
        SLH_UNLOCKING_DATA_LENGTH,
        8,
    ),
    (
        ECDSA_AND_SLH_DSA_SUITE.identifier,
        SLH_HYBRID_UNLOCKING_DATA_VERSION,
        SLH_HYBRID_UNLOCKING_DATA_LENGTH,
        9,
    ),
    (
        ML_DSA_AND_SLH_DSA_SUITE.identifier,
        MIXED_UNLOCKING_DATA_VERSION,
        1 + PQ_UNLOCKING_DATA_LENGTH + SLH_UNLOCKING_DATA_LENGTH,
        9,
    ),
];

/// Charge the outer framing without decoding keys or looking up spent outputs.
/// Exact-shape invalid witnesses are charged too. Consensus still checks the
/// referenced ownership, actual witness encoding and every required signature.
fn transaction_work_units(transaction: &Transaction, policy: &DevnetPolicy) -> usize {
    let bytes = transaction.encoded_len();
    let input_work = policy
        .transaction_input_work_units
        .saturating_mul(transaction.inputs.len());
    let pq_work = if crate::group::is_grouped(transaction) {
        crate::group::Witness::decode(transaction)
            .map_or(crate::group::MAX_GROUPS, |witness| witness.work())
    } else {
        transaction
            .inputs
            .iter()
            .filter_map(|input| {
                let witness = &input.unlocking_data;
                let version = *witness.first()?;
                PQ_RELAY_WITNESSES
                    .iter()
                    .find(|&&(_, tag, size, _)| tag == version && size == witness.len())
                    .map(|&(_, _, _, weight)| weight)
            })
            .fold(0_usize, usize::saturating_add)
    };
    bytes
        .saturating_add(crate::group::resource_surcharge(transaction))
        .saturating_add(input_work)
        .saturating_add(
            policy
                .post_quantum_verification_work_units
                .saturating_mul(pq_work),
        )
        .max(1)
}

/// Charges one remote transaction submission against the submitting peer's
/// budget and the shared aggregate budget before any signature verification is
/// attempted. A peer that exhausts its budget is throttled rather than
/// disconnected, and the throttle is not recorded as a protocol violation.
async fn spend_transaction_budget(
    inner: &NodeInner,
    address: SocketAddr,
    work: usize,
) -> Result<bool, NodeError> {
    let now = Instant::now();
    // Both buckets must admit the same transaction, or neither may be
    // debited. Previously the aggregate bucket was debited before the peer
    // bucket was checked, allowing a peer that had already exhausted its own
    // allocation to drain shared capacity with further submissions.
    let (total_allowed, peer_allowed) = {
        let mut budget = inner.transaction_total_budget.lock().await;
        let mut peers = inner.peers.lock().await;
        let Some(peer) = peers.get_mut(&address) else {
            return Ok(false);
        };
        let mut total_candidate = budget.clone();
        let mut peer_candidate = peer.info.transaction_budget.clone();
        let total_allowed = total_candidate.try_spend(
            work,
            now,
            inner.policy.max_transaction_submit_work_total_burst,
            inner.policy.transaction_submit_work_total_refill_per_second,
        );
        let peer_allowed = peer_candidate.try_spend(
            work,
            now,
            inner.policy.max_transaction_submit_work_per_peer_burst,
            inner
                .policy
                .transaction_submit_work_per_peer_refill_per_second,
        );
        if total_allowed && peer_allowed {
            *budget = total_candidate;
            peer.info.transaction_budget = peer_candidate;
        }
        (total_allowed, peer_allowed)
    };
    if !total_allowed {
        log_remote_error(
            inner,
            address.ip(),
            "transaction throttled",
            "aggregate transaction submission work budget exhausted",
        )
        .await;
        return Ok(false);
    }
    if !peer_allowed {
        log_remote_error(
            inner,
            address.ip(),
            "transaction throttled",
            "peer transaction submission work budget exhausted",
        )
        .await;
        return Ok(false);
    }
    Ok(true)
}

/// Charges encoded block bytes before candidate or orphan validation. Exhausted
/// submission budgets throttle without changing consensus validity or assigning
/// a protocol fault; the peer may retry after refill.
async fn spend_block_budget(
    inner: &NodeInner,
    address: SocketAddr,
    work: usize,
) -> Result<bool, NodeError> {
    let now = Instant::now();
    // Commit the aggregate and peer byte charges atomically so a throttled
    // identity cannot burn global block-validation capacity by reconnecting.
    let (total_allowed, peer_allowed) = {
        let mut budget = inner.block_total_budget.lock().await;
        let mut peers = inner.peers.lock().await;
        let Some(peer) = peers.get_mut(&address) else {
            return Ok(false);
        };
        let mut total_candidate = budget.clone();
        let mut peer_candidate = peer.info.block_budget.clone();
        let total_allowed = total_candidate.try_spend(
            work,
            now,
            inner.policy.max_block_submit_work_total_burst,
            inner.policy.block_submit_work_total_refill_per_second,
        );
        let peer_allowed = peer_candidate.try_spend(
            work,
            now,
            inner.policy.max_block_submit_work_per_peer_burst,
            inner.policy.block_submit_work_per_peer_refill_per_second,
        );
        if total_allowed && peer_allowed {
            *budget = total_candidate;
            peer.info.block_budget = peer_candidate;
        }
        (total_allowed, peer_allowed)
    };
    if !total_allowed {
        log_remote_error(
            inner,
            address.ip(),
            "block throttled",
            "aggregate block submission work budget exhausted",
        )
        .await;
        return Ok(false);
    }
    if !peer_allowed {
        log_remote_error(
            inner,
            address.ip(),
            "block throttled",
            "peer block submission work budget exhausted",
        )
        .await;
        return Ok(false);
    }
    Ok(true)
}

async fn log_remote_error(inner: &NodeInner, address: IpAddr, event: &'static str, detail: &str) {
    let decision =
        inner
            .remote_logs
            .lock()
            .await
            .note(address, event, detail, Instant::now(), &inner.policy);
    match decision {
        RemoteLogDecision::Log { suppressed } => {
            if suppressed > 0 {
                eprintln!(
                    "peer {address} {event}: {detail} (suppressed {suppressed} similar events)"
                );
            } else {
                eprintln!("peer {address} {event}: {detail}");
            }
        }
        RemoteLogDecision::Suppress => {}
    }
}

async fn is_discouraged(inner: &NodeInner, address: IpAddr) -> bool {
    let now = Instant::now();
    let mut discouraged = inner.discouraged.lock().await;
    discouraged.retain(|_, peer| peer.expires_at > now);
    discouraged.contains_key(&address)
}

async fn discourage_peer(inner: &NodeInner, address: IpAddr) {
    if inner.policy.max_discouraged_peers == 0 {
        return;
    }
    let now = Instant::now();
    let mut discouraged = inner.discouraged.lock().await;
    discouraged.retain(|_, peer| peer.expires_at > now);
    while discouraged.len() >= inner.policy.max_discouraged_peers {
        let Some(oldest) = discouraged
            .iter()
            .min_by_key(|(_, peer)| peer.expires_at)
            .map(|(address, _)| *address)
        else {
            break;
        };
        discouraged.remove(&oldest);
    }
    discouraged.insert(
        address,
        DiscouragedPeer {
            expires_at: now + inner.policy.discourage_duration,
        },
    );
}

async fn broadcast(inner: &NodeInner, message: Message, excluded: Option<SocketAddr>) {
    let senders: Vec<OutboundSender> = inner
        .peers
        .lock()
        .await
        .iter()
        .filter(|(address, _)| Some(**address) != excluded)
        .map(|(_, peer)| peer.sender.clone())
        .collect();
    for sender in senders {
        let _ = sender.try_send(message.clone(), &inner.params, &inner.policy);
    }
}

fn min_duration(left: Duration, right: Duration) -> Duration {
    if left <= right { left } else { right }
}

fn monotonic_nonce() -> u64 {
    SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos() as u64
}

fn current_unix_time_secs() -> u64 {
    SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

#[cfg(test)]
mod tests {
    include!("node/phase17g_r2_durable.rs");
    include!("node/r2_t2d_closure.rs");
    include!("node/r2_t3_reorg.rs");
    include!("node/r2_t3b1_reorg.rs");
    include!("node/r2_t3b2_reorg.rs");
    include!("node/r2_t4_terminal.rs");
    use super::*;
    #[cfg(feature = "r42-shadow")]
    use std::path::Path;
    use std::{fs, future::pending};

    use tokio::{
        io::AsyncReadExt,
        net::{TcpSocket, TcpStream, tcp::OwnedReadHalf},
        sync::oneshot,
    };

    use crate::{chain::MAX_INCREMENTAL_REORG_DEPTH, rpc_call, start_rpc};

    #[test]
    fn db_write_state_preserves_health_commit_and_restart_mapping() {
        assert_eq!(db_write_state(WRITE_HEALTHY), DbWriteState::Healthy);
        assert_eq!(
            db_write_state(WRITE_COMMIT_STARTED),
            DbWriteState::CommitInProgress
        );
        for value in [WRITE_DURABLE_UNINSTALLED, WRITE_POISONED, 4, u8::MAX] {
            assert_eq!(
                db_write_state(value),
                DbWriteState::RestartRequired,
                "write-safety state {value} must require restart"
            );
        }
    }

    fn runtime() -> tokio::runtime::Runtime {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap()
    }

    #[test]
    fn handshake_fault_history_stays_bounded_for_rotating_ipv6_sources() {
        runtime().block_on(async {
            let faults = Mutex::new(BTreeMap::new());
            let budget = 8;
            let window = Duration::from_secs(600);
            let started = std::time::Instant::now();
            let mut peak = 0;
            for index in 0..256_u16 {
                let ip = IpAddr::V6(std::net::Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, index));
                assert!(!note_ip_fault(&faults, ip, window, 3, budget).await);
                let count = faults.lock().await.len();
                peak = peak.max(count);
                assert!(count <= budget, "rotating IPs exceeded the configured history budget");
            }
            assert_eq!(peak, budget);
            let retained = IpAddr::V6(std::net::Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 255));
            assert!(!note_ip_fault(&faults, retained, window, 3, budget).await);
            assert!(note_ip_fault(&faults, retained, window, 3, budget).await);
            assert_eq!(faults.lock().await.len(), budget);
            println!(
                "phase12_handshake_fault_history distinct_ipv6=256 budget={budget} peak={peak} retained_threshold=3 elapsed_us={}",
                started.elapsed().as_micros()
            );
        });
    }

    #[test]
    fn handshake_fault_history_expires_evicts_oldest_and_bounds_zero_budget() {
        runtime().block_on(async {
            let window = Duration::from_secs(600);
            let old = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
            let recent = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2));
            let incoming = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 3));
            let faults = Mutex::new(BTreeMap::from([
                (old, IpFaultEntry { count: 2, first_at: Instant::now() - Duration::from_secs(2) }),
                (recent, IpFaultEntry { count: 2, first_at: Instant::now() }),
            ]));
            assert!(!note_ip_fault(&faults, incoming, window, 3, 2).await);
            assert!(!faults.lock().await.contains_key(&old));
            assert!(note_ip_fault(&faults, recent, window, 3, 2).await);
            faults.lock().await.get_mut(&recent).unwrap().first_at =
                Instant::now() - window - Duration::from_secs(1);
            assert!(!note_ip_fault(&faults, recent, window, 3, 2).await);
            assert_eq!(faults.lock().await[&recent].count, 1);

            let zero = Mutex::new(BTreeMap::new());
            let mut peak = 0;
            for index in 0..64_u16 {
                let ip = IpAddr::V6(std::net::Ipv6Addr::new(0x2001, 0xdb8, 1, 0, 0, 0, 0, index));
                assert!(!note_ip_fault(&zero, ip, window, 3, 0).await);
                peak = peak.max(zero.lock().await.len());
                assert!(peak <= 1, "zero configuration must not mean unlimited fault history");
            }
            assert_eq!(peak, 1);
            println!("phase12_handshake_fault_history zero_budget=0 distinct_ipv6=64 peak={peak} stale_reset=1 oldest_evicted=1");
        });
    }

    #[test]
    fn fresh_peer_session_rebases_retry_without_resetting_attempts() {
        let mut pending = PendingObjectRequests::default();
        let kind = InventoryKind::Block;
        let hash = Hash256::ZERO;
        let source = SocketAddr::from(([127, 0, 0, 1], 8336));
        let interval = Duration::from_secs(5);
        let now = Instant::now();
        pending.record(kind, hash, source, now, 4, interval);
        pending.mark_requested(kind, hash, source, now + interval, interval);
        pending.clear_source(source);
        let reconnect = now + interval * 2;
        assert!(pending.due(kind, hash, reconnect).is_some());
        pending.record(kind, hash, source, reconnect, 4, interval);
        assert!(pending.due(kind, hash, reconnect).is_none());
        let next = pending.due(kind, hash, reconnect + interval).unwrap();
        assert_eq!(next.attempts, 2);
        assert_eq!(next.requested_from, BTreeSet::from([source]));
    }

    #[test]
    fn pending_object_request_order_stays_bounded_after_response_churn() {
        let mut pending = PendingObjectRequests::default();
        let now = Instant::now();
        let source = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 18_444);
        for index in 0..1_024_u64 {
            let mut bytes = [0_u8; 32];
            bytes[..8].copy_from_slice(&index.to_le_bytes());
            let hash = Hash256::from_bytes(bytes);
            pending.record(
                InventoryKind::Block,
                hash,
                source,
                now,
                4,
                Duration::from_secs(1),
            );
            pending.satisfy(InventoryKind::Block, hash);
            assert!(pending.entries.is_empty());
            assert!(pending.order.is_empty());
        }
    }

    #[test]
    fn pending_object_request_retry_prefers_alternates_and_falls_back() {
        let first: SocketAddr = "127.0.0.1:18444".parse().unwrap();
        let second: SocketAddr = "127.0.0.1:18445".parse().unwrap();
        let requested = BTreeSet::from([first]);
        assert_eq!(
            select_retry_peer(&[(first, 1_u8, true)], &requested).map(|entry| entry.0),
            Some(first),
            "the only connected peer must be eligible for the bounded retry"
        );
        assert_eq!(
            select_retry_peer(&[(first, 1_u8, false), (second, 2_u8, true)], &requested)
                .map(|entry| entry.0),
            Some(second),
            "an unasked peer must be preferred over the original outbound peer"
        );
        assert_eq!(
            select_retry_peer(&[(first, 1_u8, true), (second, 2_u8, false)], &requested)
                .map(|entry| entry.0),
            Some(second),
            "an unasked outbound peer must win"
        );
    }

    #[test]
    fn pending_object_requests_forget_disconnected_source() {
        let mut pending = PendingObjectRequests::default();
        let source: SocketAddr = "127.0.0.1:18444".parse().unwrap();
        let hash = Hash256::from_bytes([0x92; 32]);
        pending.record(
            InventoryKind::Transaction,
            hash,
            source,
            Instant::now(),
            4,
            Duration::from_secs(1),
        );
        pending.clear_source(source);
        assert!(
            pending
                .requested_from(InventoryKind::Transaction, hash)
                .is_some_and(BTreeSet::is_empty)
        );
        assert_eq!(
            pending.len(),
            1,
            "disconnect cleanup must not leak or drop the request"
        );
    }

    #[test]
    fn aggregate_getdata_budget_limits_peers_without_failed_peer_debit() {
        runtime().block_on(async {
            let policy = DevnetPolicy {
                max_getdata_items_per_peer_burst: 1,
                getdata_items_per_peer_refill_per_second: 0,
                max_getdata_items_total_burst: 1,
                getdata_items_total_refill_per_second: 0,
                ping_interval: Duration::from_secs(60),
                ..DevnetPolicy::default()
            };
            let node = start_fast_validation_node(policy.clone(), None, 18_451).await;
            let first = complete_test_handshake(&node, &policy, 18_452).await;
            let second = complete_test_handshake(&node, &policy, 18_453).await;
            let sources = node
                .inner
                .peers
                .lock()
                .await
                .keys()
                .copied()
                .collect::<Vec<_>>();
            assert_eq!(sources.len(), 2);
            {
                let mut peers = node.inner.peers.lock().await;
                peers.get_mut(&sources[0]).unwrap().info.getdata_budget =
                    TokenBucket::full(0, Instant::now());
            }
            assert!(
                !spend_getdata_budget(&node.inner, sources[0], 1)
                    .await
                    .unwrap(),
                "a peer-local denial must not reserve the aggregate item"
            );
            assert!(
                spend_getdata_budget(&node.inner, sources[1], 1)
                    .await
                    .unwrap(),
                "the aggregate budget must remain available after a failed peer admission"
            );
            assert!(
                !spend_getdata_budget(&node.inner, sources[1], 1)
                    .await
                    .unwrap(),
                "a second peer cannot bypass the consumed aggregate item budget"
            );
            drop(first);
            drop(second);
            node.shutdown_and_wait().await;
        });
    }

    #[test]
    fn aggregate_getdata_response_byte_budget_limits_large_object_identity_churn() {
        runtime().block_on(async {
            let policy = DevnetPolicy {
                max_getdata_response_bytes_per_peer_burst: 64,
                getdata_response_bytes_per_peer_refill_per_second: 0,
                max_getdata_response_bytes_total_burst: 64,
                getdata_response_bytes_total_refill_per_second: 0,
                ping_interval: Duration::from_secs(60),
                ..DevnetPolicy::default()
            };
            let node = start_fast_validation_node(policy.clone(), None, 18_454).await;
            let first = complete_test_handshake(&node, &policy, 18_455).await;
            let second = complete_test_handshake(&node, &policy, 18_456).await;
            let sources = node
                .inner
                .peers
                .lock()
                .await
                .keys()
                .copied()
                .collect::<Vec<_>>();
            assert_eq!(sources.len(), 2);
            {
                let mut peers = node.inner.peers.lock().await;
                peers
                    .get_mut(&sources[0])
                    .unwrap()
                    .info
                    .getdata_response_bytes_budget = TokenBucket::full(0, Instant::now());
            }
            assert!(
                !spend_getdata_response_bytes_budget(&node.inner, sources[0], 64)
                    .await
                    .unwrap(),
                "a peer-local byte denial must not reserve aggregate serving capacity"
            );
            assert!(
                spend_getdata_response_bytes_budget(&node.inner, sources[1], 64)
                    .await
                    .unwrap(),
                "one peer may consume exactly the shared response-byte burst"
            );
            assert!(
                !spend_getdata_response_bytes_budget(&node.inner, sources[1], 1)
                    .await
                    .unwrap(),
                "a peer cannot turn cheap GetData item tokens into unbounded response bytes"
            );
            drop(first);
            drop(second);
            node.shutdown_and_wait().await;
        });
    }

    #[test]
    fn aggregate_getblocks_and_block_budgets_reject_identity_churn() {
        runtime().block_on(async {
            let policy = DevnetPolicy {
                max_inventory_items: 1,
                max_getblocks_work_per_peer_burst: 2,
                getblocks_work_per_peer_refill_per_second: 0,
                max_getblocks_work_total_burst: 2,
                getblocks_work_total_refill_per_second: 0,
                max_block_submit_work_per_peer_burst: 1,
                block_submit_work_per_peer_refill_per_second: 0,
                max_block_submit_work_total_burst: 1,
                block_submit_work_total_refill_per_second: 0,
                ping_interval: Duration::from_secs(60),
                ..DevnetPolicy::default()
            };
            let node = start_fast_validation_node(policy.clone(), None, 18_461).await;
            let first = complete_test_handshake(&node, &policy, 18_462).await;
            let second = complete_test_handshake(&node, &policy, 18_463).await;
            let sources = node
                .inner
                .peers
                .lock()
                .await
                .keys()
                .copied()
                .collect::<Vec<_>>();
            assert_eq!(sources.len(), 2);
            {
                let mut peers = node.inner.peers.lock().await;
                let first_peer = peers.get_mut(&sources[0]).unwrap();
                first_peer.info.getblocks_budget = TokenBucket::full(0, Instant::now());
                first_peer.info.block_budget = TokenBucket::full(0, Instant::now());
            }
            assert!(!spend_getblocks_budget(&node.inner, sources[0], 0).await);
            assert!(spend_getblocks_budget(&node.inner, sources[1], 0).await);
            assert!(!spend_getblocks_budget(&node.inner, sources[1], 0).await);
            assert!(
                !spend_block_budget(&node.inner, sources[0], 1)
                    .await
                    .unwrap()
            );
            assert!(
                spend_block_budget(&node.inner, sources[1], 1)
                    .await
                    .unwrap()
            );
            assert!(
                !spend_block_budget(&node.inner, sources[1], 1)
                    .await
                    .unwrap()
            );
            drop(first);
            drop(second);
            node.shutdown_and_wait().await;
        });
    }

    async fn start_fast_validation_node(
        policy: DevnetPolicy,
        data_dir: Option<PathBuf>,
        node_id: u64,
    ) -> NodeHandle {
        let mut params = NetworkParams::devnet();
        params.pow_limit = Hash256::from_bytes([0xff; 32]);
        start_fast_validation_node_with_params(params, policy, data_dir, node_id).await
    }

    async fn start_fast_validation_node_with_params(
        params: NetworkParams,
        policy: DevnetPolicy,
        data_dir: Option<PathBuf>,
        node_id: u64,
    ) -> NodeHandle {
        start_node(shadow_test_config(NodeConfig {
            p2p_listen: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            peers: Vec::new(),
            params,
            policy,
            node_id: Some(node_id),
            data_dir,
            mining_enabled: true,
            ..NodeConfig::default()
        }))
        .await
        .unwrap()
    }

    #[cfg(feature = "r42-shadow")]
    static R42_SHADOW_TEST_SERIALIZATION: std::sync::OnceLock<std::sync::Mutex<()>> =
        std::sync::OnceLock::new();

    #[cfg(feature = "r42-shadow")]
    std::thread_local! {
        static R42_SHADOW_TEST_AUTHORIZED: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    }

    #[cfg(feature = "r42-shadow")]
    struct ShadowRuntimeAuthorization {
        previous: bool,
    }

    #[cfg(feature = "r42-shadow")]
    impl ShadowRuntimeAuthorization {
        fn enable() -> Self {
            let previous = R42_SHADOW_TEST_AUTHORIZED.with(|authorized| authorized.replace(true));
            assert!(!previous, "shadow test authorization must not be nested");
            Self { previous }
        }
    }

    #[cfg(feature = "r42-shadow")]
    impl Drop for ShadowRuntimeAuthorization {
        fn drop(&mut self) {
            R42_SHADOW_TEST_AUTHORIZED.with(|authorized| authorized.set(self.previous));
        }
    }

    #[cfg(feature = "r42-shadow")]
    fn shadow_test_config(mut config: NodeConfig) -> NodeConfig {
        config.shadow_test_activation =
            R42_SHADOW_TEST_AUTHORIZED.with(|authorized| authorized.get());
        config
    }

    #[cfg(not(feature = "r42-shadow"))]
    fn shadow_test_config(config: NodeConfig) -> NodeConfig {
        config
    }

    #[cfg(feature = "r42-shadow")]
    fn shadow_environment_guard() -> std::sync::MutexGuard<'static, ()> {
        // A failed assertion in one test must not hide later independent
        // diagnostics by poisoning this process-wide test serialization.
        R42_SHADOW_TEST_SERIALIZATION
            .get_or_init(|| std::sync::Mutex::new(()))
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    #[cfg(feature = "r42-shadow")]
    async fn assert_shadow_matches_authority(node: &NodeHandle) {
        let state = node.inner.state.lock().await;
        let mut shadow = node.inner.shadow.lock().expect("shadow state lock");
        shadow
            .as_mut()
            .expect("DEVNET shadow must remain enabled")
            .audit_installed_authority(state.chain.utxos())
            .expect("shadow roots must match installed authority");
    }

    #[cfg(feature = "r42-shadow")]
    fn assert_shadow_enabled(node: &NodeHandle) {
        assert!(
            node.inner.shadow.lock().unwrap().is_some(),
            "DEVNET shadow verifier unexpectedly disabled"
        );
    }

    /// Reopen the exact same durable DEVNET state and independently compare the
    /// shadow roots with both complete authoritative BTreeSets.  `full_audit`
    /// rebuilds the two roots from those sets and verifies the retained redb
    /// graph, so this is deliberately stronger than comparing tip hashes.
    #[cfg(feature = "r42-shadow")]
    async fn restart_and_assert_shadow(
        node: NodeHandle,
        policy: DevnetPolicy,
        directory: &Path,
        node_id: u64,
    ) -> NodeHandle {
        let expected = node.snapshot().await;
        node.shutdown_and_wait().await;
        drop(node);
        let reopened =
            start_fast_validation_node(policy, Some(directory.to_path_buf()), node_id).await;
        let restored = reopened.snapshot().await;
        assert_eq!(
            restored.height, expected.height,
            "restart changed active height"
        );
        assert_eq!(
            restored.best_hash, expected.best_hash,
            "restart changed active tip"
        );
        assert_shadow_enabled(&reopened);
        assert_shadow_matches_authority(&reopened).await;
        reopened
    }

    async fn next_valid_block(node: &NodeHandle, recipient: u8) -> Block {
        let mut block = {
            let state = node.inner.state.lock().await;
            state
                .chain
                .prepare_mining_block(PublicKeyHash::from_bytes([recipient; 20]), Vec::new())
                .unwrap()
        };
        block.mine().unwrap();
        block
    }

    fn large_wire_block_message(payload_bytes: usize) -> Message {
        // This is structurally valid on the wire. Consensus validation is not
        // involved in outbound framing, and is intentionally outside these
        // transport-accounting tests.
        Message::Block(Block::new(
            1,
            Hash256::ZERO,
            1,
            Hash256::from_bytes([0xff; 32]),
            vec![Transaction::coinbase(
                1,
                Amount::from_base_units(1),
                b"test-miner".to_vec(),
                &vec![0x5a; payload_bytes],
            )],
        ))
    }

    fn test_outbound_sender(
        queue_capacity: usize,
        peer_bytes: usize,
        total_bytes: Arc<Semaphore>,
    ) -> (OutboundSender, mpsc::Receiver<QueuedFrame>) {
        let (sender, receiver) = mpsc::channel(queue_capacity);
        (
            OutboundSender::new(
                sender,
                Arc::new(Semaphore::new(peer_bytes)),
                total_bytes,
                Duration::from_secs(15),
            ),
            receiver,
        )
    }

    /// Builds a linked chain of `height` blocks for serving-cost tests where
    /// only the block sequence and hashes matter. The fixture bypasses
    /// `Blockchain` validation and mines against the all-ones target so block
    /// construction is trivial; block hashes stay unique because height,
    /// parent hash, and timestamp all advance.
    fn fabricated_chain(height: u64) -> Vec<Block> {
        let params = NetworkParams::devnet();
        let trivial_target = Hash256::from_bytes([0xff; 32]);
        let mut blocks = vec![Blockchain::new(params.clone()).blocks()[0].clone()];
        for _ in 0..height {
            let previous = blocks.last().unwrap();
            let next_height = previous.header.height + 1;
            let coinbase = Transaction::coinbase(
                next_height,
                Amount::from_base_units(1),
                vec![0x5d; 20],
                b"getblocks serving-cost fixture",
            );
            let mut block = Block::new(
                next_height,
                previous.hash(),
                previous.header.timestamp + 1,
                trivial_target,
                vec![coinbase],
            );
            block.mine().unwrap();
            blocks.push(block);
        }
        blocks
    }

    fn unmatched_locator(items: usize, seed: u8) -> Vec<Hash256> {
        (0..items)
            .map(|index| {
                let mut bytes = [seed; 32];
                bytes[0..8].copy_from_slice(&(index as u64).to_le_bytes());
                Hash256::from_bytes(bytes)
            })
            .collect()
    }

    /// Reference implementation of the pre-Phase-2 serving rule.
    /// Serving must stay semantically identical to it; only
    /// the cost may change.
    fn legacy_inventory_after_locator(
        blocks: &[Block],
        locator: &[Hash256],
        stop: Hash256,
        maximum: usize,
    ) -> Vec<InventoryItem> {
        let hashes: Vec<Hash256> = blocks.iter().map(Block::hash).collect();
        let ancestor = locator
            .iter()
            .find_map(|candidate| hashes.iter().position(|hash| hash == candidate))
            .unwrap_or(0);
        hashes
            .into_iter()
            .skip(ancestor + 1)
            .take(maximum)
            .take_while(|hash| stop == Hash256::ZERO || *hash != stop)
            .map(|hash| InventoryItem {
                kind: InventoryKind::Block,
                hash,
            })
            .collect()
    }

    #[test]
    fn getblocks_inventory_matches_legacy_reference_across_boundary_cases() {
        let blocks = fabricated_chain(32);
        let index = ActiveChainIndex::rebuild(&blocks);
        let hashes: Vec<Hash256> = blocks.iter().map(Block::hash).collect();
        let unmatched = unmatched_locator(4, 0x33);
        let locators: Vec<Vec<Hash256>> = vec![
            Vec::new(),
            unmatched.clone(),
            vec![hashes[32]],
            vec![hashes[0]],
            vec![unmatched[0], hashes[17], hashes[3]],
            vec![hashes[17], unmatched[1]],
            vec![hashes[3], hashes[3]],
            (0..500)
                .map(|position| hashes[position % hashes.len()])
                .collect(),
        ];
        let stops = [Hash256::ZERO, hashes[20], hashes[0], hashes[32]];
        let maximums = [0_usize, 1, 5, 500];
        let mut non_empty = 0;
        for locator in &locators {
            for stop in stops {
                for maximum in maximums {
                    let expected = legacy_inventory_after_locator(&blocks, locator, stop, maximum);
                    non_empty += usize::from(!expected.is_empty());
                    let expected_probes = locator
                        .iter()
                        .position(|candidate| hashes.contains(candidate))
                        .map_or(locator.len(), |position| position + 1);
                    index.reset_lookup_count();
                    let actual = inventory_after_locator(&index, locator, stop, maximum);
                    assert_eq!(
                        actual, expected,
                        "locator={locator:?} stop={stop} maximum={maximum}"
                    );
                    assert_eq!(
                        index.lookup_count(),
                        expected_probes,
                        "locator resolution must probe exactly the matching prefix",
                    );
                }
            }
        }
        assert!(
            non_empty > 0,
            "the vector matrix must exercise non-empty responses"
        );
    }

    #[test]
    fn getblocks_serving_work_is_independent_of_chain_height() {
        let small = fabricated_chain(1_000);
        let large = fabricated_chain(100_000);
        let small_index = ActiveChainIndex::rebuild(&small);
        let large_index = ActiveChainIndex::rebuild(&large);
        let unmatched = unmatched_locator(500, 0x77);

        for (blocks, index) in [(&small, &small_index), (&large, &large_index)] {
            // A fully unmatched locator probes exactly once per locator entry
            // and serves the bounded window after genesis.
            index.reset_lookup_count();
            let items = inventory_after_locator(index, &unmatched, Hash256::ZERO, 500);
            assert_eq!(
                index.lookup_count(),
                unmatched.len(),
                "one probe per unmatched locator entry"
            );
            let expected: Vec<Hash256> = blocks[1..501].iter().map(Block::hash).collect();
            let actual: Vec<Hash256> = items.iter().map(|item| item.hash).collect();
            assert_eq!(actual, expected);

            // A locator whose first entry matches deep in history resolves
            // with a single probe and serves the bounded suffix.
            let anchor = blocks.len() - 502;
            let locator = vec![blocks[anchor].hash(), unmatched[0], unmatched[1]];
            index.reset_lookup_count();
            let items = inventory_after_locator(index, &locator, Hash256::ZERO, 500);
            assert_eq!(
                index.lookup_count(),
                1,
                "the first matching locator entry resolves the request"
            );
            let expected: Vec<Hash256> = blocks[anchor + 1..anchor + 501]
                .iter()
                .map(Block::hash)
                .collect();
            let actual: Vec<Hash256> = items.iter().map(|item| item.hash).collect();
            assert_eq!(actual, expected);
        }

        // Identical per-request index work at 100x the chain height. The
        // pre-Phase-2 implementation rehashed the full active chain per
        // request and scanned it once per locator entry, which would make the
        // probe counter zero (no index probes) and scale with chain height.
        assert_eq!(small_index.lookup_count(), 1);
        assert_eq!(large_index.lookup_count(), 1);
        assert_eq!(small_index.positions.len(), small.len());
        assert_eq!(large_index.positions.len(), large.len());
        assert_eq!(small_index.len(), small.len());
        assert_eq!(large_index.len(), large.len());
    }

    async fn push_block(node: &NodeHandle, recipient: u8) {
        let block = next_valid_block(node, recipient).await;
        process_incoming_block(&node.inner, block, Some(current_unix_time_secs()))
            .await
            .unwrap();
    }

    async fn expect_inventory(
        stream: &mut TcpStream,
        policy: &DevnetPolicy,
        locator: Vec<Hash256>,
        stop: Hash256,
        expected: Vec<Hash256>,
    ) {
        let params = NetworkParams::devnet();
        write_message(
            stream,
            &Message::GetBlocks { locator, stop },
            &params,
            policy,
        )
        .await
        .unwrap();
        read_inventory(stream, policy, &expected).await;
    }

    async fn read_inventory(stream: &mut TcpStream, policy: &DevnetPolicy, expected: &[Hash256]) {
        let params = NetworkParams::devnet();
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            let message = timeout(remaining, read_message(stream, &params, policy))
                .await
                .expect("inventory reply timed out")
                .expect("peer disconnected while awaiting inventory");
            match message {
                Message::Inv(items) => {
                    let actual: Vec<Hash256> = items.iter().map(|item| item.hash).collect();
                    assert_eq!(actual, expected);
                    return;
                }
                Message::Ping(value) => {
                    write_message(stream, &Message::Pong(value), &params, policy)
                        .await
                        .unwrap();
                }
                other => panic!("unexpected message while awaiting inventory: {other:?}"),
            }
        }
    }

    /// Asserts a Ping/Pong round trip completes while treating any inventory
    /// reply as a failure: callers only use this after the GetBlocks work
    /// budget is deterministically exhausted with refill disabled.
    async fn assert_ping_round_trip_without_inventory(
        stream: &mut TcpStream,
        policy: &DevnetPolicy,
        nonce: u64,
    ) {
        let params = NetworkParams::devnet();
        write_message(stream, &Message::Ping(nonce), &params, policy)
            .await
            .unwrap();
        let deadline = Instant::now() + Duration::from_secs(2);
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            let message = timeout(remaining, read_message(stream, &params, policy))
                .await
                .expect("Ping/Pong timed out under bounded GetBlocks load")
                .expect("peer disconnected under bounded GetBlocks load");
            match message {
                Message::Pong(value) if value == nonce => return,
                Message::Ping(value) => {
                    write_message(stream, &Message::Pong(value), &params, policy)
                        .await
                        .unwrap();
                }
                Message::Inv(items) => {
                    panic!("unexpected inventory reply under exhausted GetBlocks budget: {items:?}")
                }
                _ => {}
            }
        }
    }

    async fn active_hashes_after_genesis(node: &NodeHandle) -> Vec<Hash256> {
        node.inner.state.lock().await.chain.blocks()[1..]
            .iter()
            .map(Block::hash)
            .collect()
    }

    #[test]
    fn getblocks_over_the_wire_matches_locators_and_serves_bounded_suffixes() {
        runtime().block_on(async {
            let policy = DevnetPolicy::default();
            let node = start_fast_validation_node(policy.clone(), None, 8_301).await;
            for recipient in [0x91, 0x92, 0x93, 0x94] {
                push_block(&node, recipient).await;
            }
            let blocks = node.inner.state.lock().await.chain.blocks().to_vec();
            let hashes: Vec<Hash256> = blocks.iter().map(Block::hash).collect();
            let mut peer = complete_test_handshake(&node, &policy, 8_302).await;

            expect_inventory(
                &mut peer,
                &policy,
                vec![hashes[4]],
                Hash256::ZERO,
                Vec::new(),
            )
            .await;
            expect_inventory(
                &mut peer,
                &policy,
                vec![hashes[0]],
                Hash256::ZERO,
                hashes[1..].to_vec(),
            )
            .await;
            expect_inventory(
                &mut peer,
                &policy,
                vec![hashes[2], hashes[3]],
                Hash256::ZERO,
                hashes[3..].to_vec(),
            )
            .await;
            expect_inventory(
                &mut peer,
                &policy,
                vec![hashes[0]],
                hashes[3],
                hashes[1..3].to_vec(),
            )
            .await;
            expect_inventory(
                &mut peer,
                &policy,
                unmatched_locator(500, 0x44),
                Hash256::ZERO,
                hashes[1..].to_vec(),
            )
            .await;
            node.shutdown();
        });
    }

    #[test]
    fn getblocks_requests_are_bounded_per_peer_without_disconnect() {
        runtime().block_on(async {
            let policy = DevnetPolicy {
                max_getblocks_work_per_peer_burst: 2_048,
                getblocks_work_per_peer_refill_per_second: 0,
                max_getblocks_work_total_burst: 1_048_576,
                getblocks_work_total_refill_per_second: 0,
                ..DevnetPolicy::default()
            };
            let node = start_fast_validation_node(policy.clone(), None, 8_311).await;
            for recipient in [0x95, 0x96, 0x97] {
                push_block(&node, recipient).await;
            }
            let expected = active_hashes_after_genesis(&node).await;
            let params = NetworkParams::devnet();
            let request = Message::GetBlocks {
                locator: unmatched_locator(1, 0x55),
                stop: Hash256::ZERO,
            };
            let mut peer = complete_test_handshake(&node, &policy, 8_312).await;

            // Each request costs 1 + max_inventory_items = 501 work tokens, so
            // a 2048-token burst serves exactly four requests.
            for _ in 0..4 {
                write_message(&mut peer, &request, &params, &policy)
                    .await
                    .unwrap();
            }
            for _ in 0..4 {
                read_inventory(&mut peer, &policy, &expected).await;
            }

            // Further requests are dropped while the budget is exhausted...
            for _ in 0..8 {
                write_message(&mut peer, &request, &params, &policy)
                    .await
                    .unwrap();
            }
            assert_ping_round_trip_without_inventory(&mut peer, &policy, 8_313).await;

            // ...and the peer stays connected without a protocol violation.
            assert_eq!(node.snapshot().await.peer_count, 1);
            node.shutdown();
        });
    }

    #[test]
    fn getblocks_aggregate_budget_bounds_peer_groups() {
        runtime().block_on(async {
            let policy = DevnetPolicy {
                getblocks_work_per_peer_refill_per_second: 0,
                max_getblocks_work_total_burst: 1_002,
                getblocks_work_total_refill_per_second: 0,
                ..DevnetPolicy::default()
            };
            let node = start_fast_validation_node(policy.clone(), None, 8_321).await;
            push_block(&node, 0x98).await;
            push_block(&node, 0x99).await;
            let expected = active_hashes_after_genesis(&node).await;
            let params = NetworkParams::devnet();
            let request = Message::GetBlocks {
                locator: unmatched_locator(1, 0x56),
                stop: Hash256::ZERO,
            };
            let mut first = complete_test_handshake(&node, &policy, 8_322).await;
            let mut second = complete_test_handshake(&node, &policy, 8_323).await;

            // Two requests of 501 tokens each exhaust the shared 1002-token
            // burst even though each peer keeps a large private budget.
            write_message(&mut first, &request, &params, &policy)
                .await
                .unwrap();
            read_inventory(&mut first, &policy, &expected).await;
            write_message(&mut second, &request, &params, &policy)
                .await
                .unwrap();
            read_inventory(&mut second, &policy, &expected).await;

            // Both peers are then throttled by the shared budget and neither
            // is disconnected for it.
            write_message(&mut first, &request, &params, &policy)
                .await
                .unwrap();
            assert_ping_round_trip_without_inventory(&mut first, &policy, 8_324).await;
            write_message(&mut second, &request, &params, &policy)
                .await
                .unwrap();
            assert_ping_round_trip_without_inventory(&mut second, &policy, 8_325).await;
            assert_eq!(node.snapshot().await.peer_count, 2);
            node.shutdown();
        });
    }

    #[test]
    fn getblocks_peer_budget_isolates_peers_and_releases_on_disconnect() {
        runtime().block_on(async {
            let policy = DevnetPolicy {
                max_getblocks_work_per_peer_burst: 2_048,
                getblocks_work_per_peer_refill_per_second: 0,
                max_getblocks_work_total_burst: 1_048_576,
                getblocks_work_total_refill_per_second: 0,
                ..DevnetPolicy::default()
            };
            let node = start_fast_validation_node(policy.clone(), None, 8_331).await;
            push_block(&node, 0x9a).await;
            push_block(&node, 0x9b).await;
            let expected = active_hashes_after_genesis(&node).await;
            let params = NetworkParams::devnet();
            let request = Message::GetBlocks {
                locator: unmatched_locator(1, 0x57),
                stop: Hash256::ZERO,
            };
            let mut flooder = complete_test_handshake(&node, &policy, 8_332).await;
            let mut healthy = complete_test_handshake(&node, &policy, 8_333).await;

            // The flooder exhausts its own 2048-token burst after four served
            // requests and is dropped afterwards.
            for _ in 0..4 {
                write_message(&mut flooder, &request, &params, &policy)
                    .await
                    .unwrap();
            }
            for _ in 0..4 {
                read_inventory(&mut flooder, &policy, &expected).await;
            }
            write_message(&mut flooder, &request, &params, &policy)
                .await
                .unwrap();
            assert_ping_round_trip_without_inventory(&mut flooder, &policy, 8_334).await;

            // A second peer is unaffected: per-peer budgets do not share state.
            write_message(&mut healthy, &request, &params, &policy)
                .await
                .unwrap();
            read_inventory(&mut healthy, &policy, &expected).await;

            // Disconnecting the flooder releases its budget state; a fresh
            // connection starts with a full burst.
            drop(flooder);
            timeout(Duration::from_secs(2), async {
                while node.snapshot().await.peer_count != 1 {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            })
            .await
            .expect("disconnected peer was not released");
            let mut reconnected = complete_test_handshake(&node, &policy, 8_335).await;
            write_message(&mut reconnected, &request, &params, &policy)
                .await
                .unwrap();
            read_inventory(&mut reconnected, &policy, &expected).await;
            assert_eq!(node.snapshot().await.peer_count, 2);
            node.shutdown();
        });
    }

    #[test]
    fn getblocks_index_tracks_reorganization() {
        runtime().block_on(async {
            let policy = DevnetPolicy::default();
            let node = start_fast_validation_node(policy.clone(), None, 8_341).await;
            for recipient in [0xa1, 0xa2, 0xa3] {
                push_block(&node, recipient).await;
            }
            let active = node.inner.state.lock().await.chain.blocks().to_vec();
            let genesis = active[0].clone();

            // A competing branch with more work (four blocks versus three).
            let params = node.params().clone();
            let mut side = vec![genesis.clone()];
            for recipient in [0xb1, 0xb2, 0xb3, 0xb4] {
                let previous = side.last().unwrap();
                let next_height = previous.header.height + 1;
                let coinbase = Transaction::coinbase(
                    next_height,
                    crate::consensus::block_subsidy(&params, next_height),
                    vec![recipient; 20],
                    b"competing side branch",
                );
                let target = crate::consensus::try_next_work_required(&side, &params).unwrap();
                let mut block = Block::new(
                    next_height,
                    previous.hash(),
                    previous.header.timestamp + params.target_block_interval_secs,
                    target,
                    vec![coinbase],
                );
                block.mine().unwrap();
                side.push(block);
            }
            for block in side.iter().skip(1) {
                process_incoming_block(&node.inner, block.clone(), Some(current_unix_time_secs()))
                    .await
                    .unwrap();
            }
            let snapshot = node.snapshot().await;
            assert_eq!(snapshot.height, 4);
            assert_eq!(snapshot.best_hash, side[4].hash());
            assert_eq!(snapshot.reorganizations_since_start, 1);

            let mut peer = complete_test_handshake(&node, &policy, 8_342).await;
            let side_hashes: Vec<Hash256> = side.iter().map(Block::hash).collect();
            // The fork-point locator resolves onto the new branch.
            expect_inventory(
                &mut peer,
                &policy,
                vec![genesis.hash()],
                Hash256::ZERO,
                side_hashes[1..].to_vec(),
            )
            .await;
            // The disconnected branch tip is no longer in the active index:
            // it resolves as unknown and serving falls back to the block after
            // genesis.
            expect_inventory(
                &mut peer,
                &policy,
                vec![active[3].hash()],
                Hash256::ZERO,
                side_hashes[1..].to_vec(),
            )
            .await;
            // The current tip serves nothing beyond it.
            expect_inventory(
                &mut peer,
                &policy,
                vec![snapshot.best_hash],
                Hash256::ZERO,
                Vec::new(),
            )
            .await;
            node.shutdown();
        });
    }

    #[test]
    fn getblocks_index_is_rebuilt_after_restart() {
        runtime().block_on(async {
            let directory = std::env::temp_dir().join(format!(
                "gensye-node-getblocks-restart-{}",
                monotonic_nonce()
            ));
            let policy = DevnetPolicy::default();
            let node =
                start_fast_validation_node(policy.clone(), Some(directory.clone()), 8_351).await;
            for recipient in [0xc1, 0xc2, 0xc3] {
                push_block(&node, recipient).await;
            }
            let hashes: Vec<Hash256> = node
                .inner
                .state
                .lock()
                .await
                .chain
                .blocks()
                .iter()
                .map(Block::hash)
                .collect();
            node.shutdown_and_wait().await;
            drop(node);

            let reopened =
                start_fast_validation_node(policy.clone(), Some(directory.clone()), 8_352).await;
            assert_eq!(reopened.snapshot().await.height, 3);
            let mut peer = complete_test_handshake(&reopened, &policy, 8_353).await;
            expect_inventory(
                &mut peer,
                &policy,
                vec![hashes[0]],
                Hash256::ZERO,
                hashes[1..].to_vec(),
            )
            .await;
            expect_inventory(
                &mut peer,
                &policy,
                vec![hashes[3]],
                Hash256::ZERO,
                Vec::new(),
            )
            .await;
            reopened.shutdown_and_wait().await;
            drop(reopened);
            fs::remove_dir_all(directory).unwrap();
        });
    }

    /// The independent R2 review reproduced an intermittent restart failure:
    /// the Phase 9C helper slept ~100 ms and then reopened a redb directory,
    /// but under load a background node task could still hold the database
    /// lock. Shutdown now reports genuine task completion, so reopening the
    /// same directory is deterministic and no sleep is treated as proof.
    #[test]
    fn shutdown_and_wait_releases_the_database_lock_for_reopen() {
        runtime().block_on(async {
            let directory =
                std::env::temp_dir().join(format!("gensye-shutdown-lock-{}", monotonic_nonce()));
            let policy = DevnetPolicy::default();
            let node =
                start_fast_validation_node(policy.clone(), Some(directory.clone()), 9_701).await;
            // A live loopback connection makes the listener's spawned run_peer
            // task and its writer task part of what shutdown must drain.
            let peer = start_fast_validation_node(policy.clone(), None, 9_702).await;
            peer.connect(node.p2p_address()).await;
            timeout(Duration::from_secs(10), async {
                loop {
                    if node.snapshot().await.peer_count == 1 {
                        break;
                    }
                    tokio::task::yield_now().await;
                }
            })
            .await
            .expect("the loopback peer connection did not establish");

            node.shutdown_and_wait().await;
            drop(node);
            // No sleep and no retry: the lock must be free the moment every
            // node-owned task has actually completed.
            let mut params = NetworkParams::devnet();
            params.pow_limit = Hash256::from_bytes([0xff; 32]);
            let (reopened, chain, _) = ChainStore::open(&directory, params, policy)
                .expect("the database lock must be released after shutdown_and_wait");
            assert_eq!(chain.height(), 0, "the reopened chain must load");
            drop(reopened);
            peer.shutdown_and_wait().await;
            drop(peer);
            fs::remove_dir_all(directory).unwrap();
        });
    }

    /// Shutdown closes the authority boundary before draining background work:
    /// no caller may begin a fresh durable checkpoint after that point.
    #[test]
    fn checkpoint_is_rejected_after_shutdown_begins() {
        runtime().block_on(async {
            let directory = std::env::temp_dir()
                .join(format!("gensye-shutdown-checkpoint-{}", monotonic_nonce()));
            let node =
                start_fast_validation_node(DevnetPolicy::default(), Some(directory.clone()), 9_706)
                    .await;

            node.shutdown();
            assert!(matches!(
                node.force_checkpoint().await,
                Err(NodeError::Shutdown)
            ));
            node.shutdown_and_wait().await;
            drop(node);
            fs::remove_dir_all(directory).unwrap();
        });
    }

    /// `watch::Sender::send` silently does nothing when no receiver exists, so
    /// a shutdown requested before the listener task first polls must still be
    /// sticky. A current-thread runtime makes the race deterministic: the
    /// listener is spawned by `start_node` but cannot be polled until this task
    /// yields, so it has not subscribed when `shutdown` is called.
    #[test]
    fn shutdown_is_sticky_before_any_task_subscribes() {
        let current_thread = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("current-thread runtime");
        current_thread.block_on(async {
            let policy = DevnetPolicy::default();
            let node = start_fast_validation_node(policy, None, 9_711).await;
            assert_eq!(
                node.inner.shutdown.receiver_count(),
                0,
                "the listener must not have polled yet for this regression to be deterministic"
            );
            node.shutdown();
            assert!(
                *node.inner.shutdown.borrow(),
                "shutdown must be stored even when no task has subscribed yet"
            );
            node.shutdown_and_wait().await;
            assert!(
                *node.inner.shutdown.borrow(),
                "the sticky flag must survive the listener start"
            );
        });
    }

    #[test]
    fn hostile_getblocks_flood_is_bounded_and_keeps_rpc_and_ping_responsive() {
        runtime().block_on(async {
            let policy = DevnetPolicy {
                max_getblocks_work_per_peer_burst: 2_048,
                getblocks_work_per_peer_refill_per_second: 0,
                max_getblocks_work_total_burst: 1_048_576,
                getblocks_work_total_refill_per_second: 0,
                ping_interval: Duration::from_secs(60),
                ..DevnetPolicy::default()
            };
            let node = start_fast_validation_node(policy.clone(), None, 8_361).await;
            push_block(&node, 0xd1).await;
            push_block(&node, 0xd2).await;
            let expected = active_hashes_after_genesis(&node).await;
            let params = NetworkParams::devnet();
            let request = Message::GetBlocks {
                locator: unmatched_locator(1, 0x66),
                stop: Hash256::ZERO,
            };
            let mut flooder = complete_test_handshake(&node, &policy, 8_362).await;
            let mut healthy = complete_test_handshake(&node, &policy, 8_363).await;

            // Flood far past the burst budget: 64 requests, 4 served.
            for _ in 0..64 {
                write_message(&mut flooder, &request, &params, &policy)
                    .await
                    .unwrap();
            }
            // RPC and Ping/Pong stay responsive while the flood is processed.
            let rpc = start_rpc(
                node.clone(),
                SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            )
            .await
            .unwrap();
            assert_eq!(rpc_call(rpc, "getblockcount").await.unwrap(), "2");
            assert_ping_round_trip(&mut healthy, &policy, 8_364).await;

            // Exactly the burst is served; the remainder is dropped while the
            // flooder stays connected.
            for _ in 0..4 {
                read_inventory(&mut flooder, &policy, &expected).await;
            }
            assert_ping_round_trip_without_inventory(&mut flooder, &policy, 8_365).await;
            assert_eq!(node.snapshot().await.peer_count, 2);
            node.shutdown();
        });
    }

    #[test]
    fn normal_block_synchronization_between_nodes_still_works() {
        runtime().block_on(async {
            let policy = DevnetPolicy::default();
            let server = start_fast_validation_node(policy.clone(), None, 8_371).await;
            for recipient in [0xf1, 0xf2, 0xf3] {
                push_block(&server, recipient).await;
            }
            let expected_tip = server.snapshot().await.best_hash;

            let mut params = NetworkParams::devnet();
            params.pow_limit = Hash256::from_bytes([0xff; 32]);
            let client = start_node(NodeConfig {
                p2p_listen: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
                peers: vec![server.p2p_address()],
                params,
                policy: policy.clone(),
                node_id: Some(8_372),
                data_dir: None,
                mining_enabled: true,
                ..NodeConfig::default()
            })
            .await
            .unwrap();
            timeout(Duration::from_secs(10), async {
                loop {
                    let snapshot = client.snapshot().await;
                    if snapshot.height == 3 && snapshot.best_hash == expected_tip {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            })
            .await
            .expect("the client node did not synchronize");
            client.shutdown();
            server.shutdown();
        });
    }

    /// Phase 11E.3-R regression: one fully legal GetData batch may exceed both
    /// the writer queue depth (`writer_queue_capacity`) and the request-budget
    /// burst. The earlier serving path treated the first saturated enqueue as
    /// a requester fault, aborted the writer and dropped every queued response
    /// frame, so every backlog larger than 128 blocks failed to propagate.
    /// Serving must now apply bounded backpressure and deliver the whole batch
    /// exactly once, in request order, without disconnecting the requester.
    #[test]
    fn getdata_batches_larger_than_the_writer_queue_are_served_without_disconnect() {
        runtime().block_on(async {
            let policy = DevnetPolicy {
                ping_interval: Duration::from_secs(60),
                ..DevnetPolicy::default()
            };
            let server = start_fast_validation_node(policy.clone(), None, 8_841).await;
            for index in 0..300_u32 {
                push_block(&server, (index % 200) as u8).await;
            }
            let expected = active_hashes_after_genesis(&server).await;
            assert_eq!(expected.len(), 300);
            let mut client = complete_test_handshake(&server, &policy, 8_842).await;
            let params = NetworkParams::devnet();
            let request = Message::GetData(
                expected
                    .iter()
                    .map(|hash| InventoryItem {
                        kind: InventoryKind::Block,
                        hash: *hash,
                    })
                    .collect(),
            );
            write_message(&mut client, &request, &params, &policy)
                .await
                .unwrap();

            let deadline = Instant::now() + Duration::from_secs(15);
            let mut served = Vec::with_capacity(expected.len());
            while served.len() < expected.len() {
                let remaining = deadline.saturating_duration_since(Instant::now());
                let message = timeout(remaining, read_message(&mut client, &params, &policy))
                    .await
                    .expect("the large GetData response timed out")
                    .expect("the requester must not be disconnected while a legal batch is served");
                match message {
                    Message::Block(block) => served.push(block.hash()),
                    Message::Ping(nonce) => {
                        write_message(&mut client, &Message::Pong(nonce), &params, &policy)
                            .await
                            .unwrap();
                    }
                    other => panic!("unexpected message during a bulk GetData response: {other:?}"),
                }
            }
            assert_eq!(
                served, expected,
                "every requested block must be delivered exactly once and in request order"
            );
            assert_ping_round_trip(&mut client, &policy, 8_843).await;
            assert_eq!(server.snapshot().await.peer_count, 1);
            drop(client);
            server.shutdown();
        });
    }

    /// Bounded placement is backpressure, not failure: a saturated writer
    /// queue must hold the frame until the writer drains, without consuming
    /// unbounded memory (exactly one prepared frame is retained) or dropping
    /// the peer.
    #[test]
    fn bounded_outbound_placement_waits_for_writer_capacity_instead_of_failing() {
        runtime().block_on(async {
            let params = NetworkParams::devnet();
            let policy = DevnetPolicy {
                message_progress_timeout: Duration::from_secs(5),
                ..DevnetPolicy::default()
            };
            let total = Arc::new(Semaphore::new(policy.max_outbound_total_bytes));
            let (sender, mut receiver) =
                test_outbound_sender(1, policy.max_outbound_peer_bytes, total.clone());

            let first = OutboundSender::prepare(Message::Ping(1), &params, &policy).unwrap();
            sender
                .try_place(first)
                .map_err(|(_, error)| error)
                .expect("the first frame must fit an empty queue");
            let second = OutboundSender::prepare(Message::Ping(2), &params, &policy).unwrap();
            let (pending, retryable) = sender
                .try_place(second)
                .expect_err("a full queue must report a retryable placement");
            assert!(matches!(retryable, OutboundQueueError::QueueClosedOrFull));

            // The writer drains exactly one frame; the awaited placement must
            // then succeed instead of disconnecting the peer.
            let drain = tokio::spawn(async move {
                let _ = receiver.recv().await.expect("a queued frame");
                receiver
            });
            let deadline = Instant::now() + policy.message_progress_timeout;
            sender
                .send_before(pending, deadline)
                .await
                .expect("awaited writer capacity must place the frame");
            let mut receiver = drain.await.unwrap();
            let queued = receiver
                .recv()
                .await
                .expect("the awaited frame must be queued");
            assert_eq!(
                queued.bytes,
                encode_frame(&Message::Ping(2), &params, &policy).unwrap()
            );
            drop(queued);
            assert_eq!(total.available_permits(), policy.max_outbound_total_bytes);
        });
    }

    /// The awaited placement must also resolve byte-budget backpressure: when
    /// the peer byte budget is exhausted by an in-flight frame, releasing that
    /// frame's permits unblocks the next placement.
    #[test]
    fn bounded_outbound_placement_waits_for_released_byte_budget() {
        runtime().block_on(async {
            let params = NetworkParams::devnet();
            let policy = DevnetPolicy {
                message_progress_timeout: Duration::from_secs(5),
                ..DevnetPolicy::default()
            };
            let frame_size = encode_frame(&Message::Ping(1), &params, &policy)
                .unwrap()
                .len();
            let total = Arc::new(Semaphore::new(frame_size * 2));
            let (sender, mut receiver) = test_outbound_sender(8, frame_size, total.clone());

            let first = OutboundSender::prepare(Message::Ping(1), &params, &policy).unwrap();
            sender
                .try_place(first)
                .map_err(|(_, error)| error)
                .expect("the first frame must fit the byte budget");
            let second = OutboundSender::prepare(Message::Ping(2), &params, &policy).unwrap();
            let (pending, retryable) = sender
                .try_place(second)
                .expect_err("an exhausted peer byte budget must report a retryable placement");
            assert!(matches!(retryable, OutboundQueueError::PeerBudget));

            let drain = tokio::spawn(async move {
                let frame = receiver.recv().await.expect("a queued frame");
                drop(frame); // The writer releases the frame's byte permits.
                receiver
            });
            let deadline = Instant::now() + policy.message_progress_timeout;
            sender
                .send_before(pending, deadline)
                .await
                .expect("released byte budget must unblock placement");
            let mut receiver = drain.await.unwrap();
            let queued = receiver
                .recv()
                .await
                .expect("the awaited frame must be queued");
            drop(queued);
            assert_eq!(total.available_permits(), frame_size * 2);
        });
    }

    /// Resource-limit preservation: the awaited placement is bounded by the
    /// progress deadline, so a peer that stops accepting bytes cannot pin a
    /// connection, a queue slot or byte permits indefinitely.
    #[test]
    fn bounded_outbound_placement_times_out_when_the_peer_stops_accepting_bytes() {
        runtime().block_on(async {
            let params = NetworkParams::devnet();
            let policy = DevnetPolicy {
                message_progress_timeout: Duration::from_millis(150),
                ..DevnetPolicy::default()
            };
            let total = Arc::new(Semaphore::new(policy.max_outbound_total_bytes));
            let (sender, mut receiver) =
                test_outbound_sender(1, policy.max_outbound_peer_bytes, total.clone());

            let first = OutboundSender::prepare(Message::Ping(1), &params, &policy).unwrap();
            sender
                .try_place(first)
                .map_err(|(_, error)| error)
                .expect("the first frame must fit an empty queue");
            let second = OutboundSender::prepare(Message::Ping(2), &params, &policy).unwrap();
            let (pending, _) = sender
                .try_place(second)
                .expect_err("a full queue must report a retryable placement");

            let started = Instant::now();
            let deadline = started + policy.message_progress_timeout;
            let error = sender
                .send_before(pending, deadline)
                .await
                .expect_err("an undrained queue must expire the bounded wait");
            assert!(matches!(error, OutboundQueueError::ProgressTimeout));
            assert!(started.elapsed() >= policy.message_progress_timeout);

            // The stalled frame consumed no budget and left the queue intact.
            let queued = receiver.recv().await.expect("the queued frame is intact");
            drop(queued);
            assert_eq!(total.available_permits(), policy.max_outbound_total_bytes);
        });
    }

    /// The writer timeout and a caller's capacity timeout can race. Closing the
    /// receiver after the caller's progress window expired must retain the
    /// timeout cause instead of reporting ordinary byte backpressure.
    #[test]
    fn closed_queue_preserves_an_expired_progress_window_as_a_timeout() {
        let current_thread = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("current-thread runtime");
        current_thread.block_on(async {
            let params = NetworkParams::devnet();
            let policy = DevnetPolicy {
                message_progress_timeout: Duration::from_millis(100),
                ..DevnetPolicy::default()
            };
            let total = Arc::new(Semaphore::new(policy.max_outbound_total_bytes));
            let (queue_sender, receiver) = mpsc::channel(1);
            let sender = OutboundSender::new(
                queue_sender,
                Arc::new(Semaphore::new(policy.max_outbound_peer_bytes)),
                total.clone(),
                policy.message_progress_timeout,
            );

            let first = OutboundSender::prepare(Message::Ping(1), &params, &policy).unwrap();
            let frame_bytes = first.bytes.len();
            sender
                .try_place(first)
                .map_err(|(_, error)| error)
                .expect("the first frame must fill the only queue slot");
            let (pending, error) = sender
                .try_place(OutboundSender::prepare(Message::Ping(2), &params, &policy).unwrap())
                .expect_err("the full queue must wait for writer capacity");
            assert!(matches!(error, OutboundQueueError::QueueClosedOrFull));

            let waiter_sender = sender.clone();
            let waiter = tokio::spawn(async move {
                waiter_sender
                    .send_before(pending, Instant::now() + Duration::from_secs(30))
                    .await
            });
            for _ in 0..100 {
                if total.available_permits()
                    == policy.max_outbound_total_bytes - 2 * frame_bytes
                {
                    break;
                }
                tokio::task::yield_now().await;
            }
            assert!(!waiter.is_finished(), "the placement must be waiting");
            assert_eq!(
                total.available_permits(),
                policy.max_outbound_total_bytes - 2 * frame_bytes,
                "the waiter must have begun its capacity wait before time advances"
            );

            // Block the only runtime thread past the progress deadline so the
            // closed queue, rather than the outer timeout, resolves the wait.
            std::thread::sleep(policy.message_progress_timeout + Duration::from_millis(50));
            drop(receiver);

            let error = waiter
                .await
                .expect("the waiter must not panic")
                .expect_err("a closed writer queue must reject the placement");
            assert!(
                matches!(error, OutboundQueueError::ProgressTimeout),
                "a closed queue after the progress deadline must preserve the timeout cause: {error:?}"
            );
            assert_eq!(total.available_permits(), policy.max_outbound_total_bytes);

            let (closed_sender, closed_receiver) = mpsc::channel(1);
            let closed = OutboundSender::new(
                closed_sender,
                Arc::new(Semaphore::new(policy.max_outbound_peer_bytes)),
                total,
                policy.message_progress_timeout,
            );
            drop(closed_receiver);
            let (_, error) = closed
                .try_place(OutboundSender::prepare(Message::Ping(3), &params, &policy).unwrap())
                .expect_err("an ordinary closed queue still fails placement");
            assert!(
                matches!(error, OutboundQueueError::QueueClosedOrFull),
                "normal closure must remain distinguishable from a progress timeout"
            );
        });
    }

    /// A peer that has no successful frame write is stalled for one progress
    /// window, not once per capacity wait. Another peer releasing shared bytes
    /// may let the blocked placement finish, but must not make a later
    /// non-blocking placement look like fresh progress.
    #[test]
    fn released_shared_budget_does_not_renew_a_stalled_progress_window() {
        runtime().block_on(async {
            let params = NetworkParams::devnet();
            let policy = DevnetPolicy {
                message_progress_timeout: Duration::from_millis(150),
                ..DevnetPolicy::default()
            };
            let frame_bytes = encode_frame(&Message::Ping(1), &params, &policy)
                .unwrap()
                .len();
            let total = Arc::new(Semaphore::new(frame_bytes));
            let (stalled_sender, mut stalled_receiver) = mpsc::channel(8);
            let stalled = OutboundSender::new(
                stalled_sender,
                Arc::new(Semaphore::new(frame_bytes * 4)),
                total.clone(),
                policy.message_progress_timeout,
            );
            let (holder_sender, mut holder_receiver) = mpsc::channel(1);
            let holder = OutboundSender::new(
                holder_sender,
                Arc::new(Semaphore::new(frame_bytes)),
                total.clone(),
                policy.message_progress_timeout,
            );

            holder
                .try_place(OutboundSender::prepare(Message::Ping(2), &params, &policy).unwrap())
                .map_err(|(_, error)| error)
                .expect("the holder must exhaust the shared byte budget");
            let (pending, error) = stalled
                .try_place(OutboundSender::prepare(Message::Ping(3), &params, &policy).unwrap())
                .expect_err("the shared byte budget is exhausted");
            assert!(matches!(error, OutboundQueueError::TotalBudget));
            let stalled_since = Instant::now();

            let waiter_sender = stalled.clone();
            let waiter = tokio::spawn(async move {
                waiter_sender
                    .send_before(pending, Instant::now() + Duration::from_secs(10))
                    .await
            });
            tokio::time::sleep(Duration::from_millis(50)).await;
            assert!(!waiter.is_finished(), "the placement must be waiting");

            drop(holder_receiver.recv().await.expect("the holder frame"));
            waiter
                .await
                .expect("the waiter must not panic")
                .expect("the released shared budget must unblock placement");
            drop(
                stalled_receiver
                    .recv()
                    .await
                    .expect("the unblocked frame must be queued"),
            );
            assert_eq!(total.available_permits(), frame_bytes);

            tokio::time::sleep_until(stalled_since + Duration::from_millis(200)).await;
            let (_, error) = stalled
                .try_place(OutboundSender::prepare(Message::Ping(4), &params, &policy).unwrap())
                .expect_err("a released budget must not renew a window with no written frame");
            assert!(matches!(error, OutboundQueueError::ProgressTimeout));
            assert_eq!(
                total.available_permits(),
                frame_bytes,
                "the rejected frame must not retain byte budget"
            );
            drop(holder);
        });
    }

    /// A best-effort non-blocking send may fail and be ignored. That failure
    /// alone must not leave a progress clock running for an otherwise healthy
    /// peer that simply has nothing to send until its next ping.
    #[test]
    fn ignored_nonblocking_backpressure_does_not_start_a_progress_window() {
        runtime().block_on(async {
            let params = NetworkParams::devnet();
            let policy = DevnetPolicy {
                message_progress_timeout: Duration::from_millis(150),
                ..DevnetPolicy::default()
            };
            let frame_bytes = encode_frame(&Message::Ping(1), &params, &policy)
                .unwrap()
                .len();
            let total = Arc::new(Semaphore::new(frame_bytes));
            let (sender, mut receiver) = mpsc::channel(8);
            let idle = OutboundSender::new(
                sender,
                Arc::new(Semaphore::new(frame_bytes * 4)),
                total.clone(),
                policy.message_progress_timeout,
            );
            let (holder_sender, mut holder_receiver) = mpsc::channel(1);
            let holder = OutboundSender::new(
                holder_sender,
                Arc::new(Semaphore::new(frame_bytes)),
                total.clone(),
                policy.message_progress_timeout,
            );

            holder
                .try_place(OutboundSender::prepare(Message::Ping(2), &params, &policy).unwrap())
                .map_err(|(_, error)| error)
                .expect("the holder must exhaust the shared byte budget");
            let (_, error) = idle
                .try_place(OutboundSender::prepare(Message::Ping(3), &params, &policy).unwrap())
                .expect_err("the shared byte budget is exhausted");
            assert!(matches!(error, OutboundQueueError::TotalBudget));
            drop(holder_receiver.recv().await.expect("the holder frame"));

            tokio::time::sleep(Duration::from_millis(200)).await;
            idle.try_place(OutboundSender::prepare(Message::Ping(4), &params, &policy).unwrap())
                .map_err(|(_, error)| error)
                .expect("an ignored failed send must not poison a later healthy placement");
            drop(
                receiver
                    .recv()
                    .await
                    .expect("the later frame must be queued"),
            );
            assert_eq!(total.available_permits(), frame_bytes);
            drop(holder);
        });
    }

    /// Phase 11E.3-R regression: every response that answers the connected
    /// peer's own traffic must treat a saturated writer queue as bounded
    /// backpressure. The bulk serving path was corrected first; inventory
    /// replies still failed on the first saturated enqueue and tore the
    /// connection down while a legal batch was draining, which is exactly what
    /// stalled a real 500-block catch-up.
    #[test]
    fn saturated_writer_queue_holds_response_frames_instead_of_disconnecting() {
        runtime().block_on(async {
            let policy = DevnetPolicy {
                message_progress_timeout: Duration::from_secs(5),
                ..DevnetPolicy::default()
            };
            let node = start_fast_validation_node(policy.clone(), None, 8_861).await;
            for index in 0..8_u32 {
                push_block(&node, index as u8).await;
            }
            let expected = active_hashes_after_genesis(&node).await;
            assert_eq!(expected.len(), 8);
            let params = NetworkParams::devnet();
            let _client = complete_test_handshake(&node, &policy, 8_862).await;
            let source = {
                let peers = node.inner.peers.lock().await;
                *peers
                    .keys()
                    .next()
                    .expect("the raw client must be a registered peer")
            };
            let total = Arc::new(Semaphore::new(policy.max_outbound_total_bytes));
            let (sender, mut receiver) =
                test_outbound_sender(1, policy.max_outbound_peer_bytes, total.clone());

            // Phase one: an inventory reply (the response that disconnected the
            // 500-block catch-up) must wait for writer capacity, not fail.
            sender
                .try_send(Message::Ping(7), &params, &policy)
                .expect("the single queue slot must accept the saturating frame");
            let locator = vec![{
                let state = node.inner.state.lock().await;
                state.chain.genesis_hash()
            }];
            let inner = node.inner.clone();
            let responder = sender.clone();
            let response = tokio::spawn(async move {
                handle_message(
                    &inner,
                    source,
                    &responder,
                    Message::GetBlocks {
                        locator,
                        stop: Hash256::ZERO,
                    },
                )
                .await
            });
            tokio::time::sleep(Duration::from_millis(100)).await;
            assert!(
                !response.is_finished(),
                "a saturated writer queue must hold the inventory reply, not fail"
            );
            drop(receiver.recv().await.expect("the saturating frame"));
            let result = timeout(Duration::from_secs(5), response)
                .await
                .expect("the held inventory reply must complete once capacity frees")
                .expect("the responder task must not panic");
            assert!(
                result.is_ok(),
                "a saturated writer queue must not disconnect the peer: {result:?}"
            );
            let expected_items = expected
                .iter()
                .map(|hash| InventoryItem {
                    kind: InventoryKind::Block,
                    hash: *hash,
                })
                .collect::<Vec<_>>();
            let queued = receiver
                .recv()
                .await
                .expect("the awaited inventory reply must be queued");
            assert_eq!(
                queued.bytes,
                encode_frame(&Message::Inv(expected_items), &params, &policy).unwrap()
            );
            drop(queued);

            // Phase two: the same rule governs control replies.
            sender
                .try_send(Message::Ping(8), &params, &policy)
                .expect("the single queue slot must accept the saturating frame");
            let inner = node.inner.clone();
            let responder = sender.clone();
            let reply = tokio::spawn(async move {
                handle_message(&inner, source, &responder, Message::Ping(0xabc)).await
            });
            tokio::time::sleep(Duration::from_millis(100)).await;
            assert!(
                !reply.is_finished(),
                "a saturated writer queue must hold the ping reply, not fail"
            );
            drop(receiver.recv().await.expect("the saturating frame"));
            let result = timeout(Duration::from_secs(5), reply)
                .await
                .expect("the held ping reply must complete once capacity frees")
                .expect("the responder task must not panic");
            assert!(
                result.is_ok(),
                "a saturated writer queue must not disconnect the peer: {result:?}"
            );
            let queued = receiver
                .recv()
                .await
                .expect("the awaited pong must be queued");
            assert_eq!(
                queued.bytes,
                encode_frame(&Message::Pong(0xabc), &params, &policy).unwrap()
            );
            drop(queued);
            node.shutdown_and_wait().await;
        });
    }

    /// Request records are scoped to one connection: ending a connection
    /// releases exactly its own records, so the same inventory can be
    /// re-requested on a replacement connection.
    #[test]
    fn inventory_request_records_are_released_per_connection() {
        let source = SocketAddr::from(([127, 0, 0, 1], 41_000));
        let other = SocketAddr::from(([127, 0, 0, 1], 41_001));
        let hash = Hash256::from_bytes([0x44; 32]);
        let mut requests = RecentInventoryRequests::new(8);
        assert!(requests.insert(InventoryKind::Block, hash, source));
        assert!(!requests.insert(InventoryKind::Block, hash, source));
        assert!(requests.insert(InventoryKind::Block, hash, other));
        requests.retain_source(source);
        assert!(!requests.contains(InventoryKind::Block, hash, source));
        assert!(requests.contains(InventoryKind::Block, hash, other));
        assert!(requests.insert(InventoryKind::Block, hash, source));
    }

    /// Starts an ordinary DEVNET node that dials one fixed raw listener, so a
    /// test can observe exactly what the node re-sends after a lost
    /// connection.
    async fn start_dialing_test_node(
        policy: DevnetPolicy,
        peer: SocketAddr,
        node_id: u64,
    ) -> NodeHandle {
        let mut params = NetworkParams::devnet();
        params.pow_limit = Hash256::from_bytes([0xff; 32]);
        start_node(NodeConfig {
            p2p_listen: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            peers: vec![peer],
            params,
            policy,
            node_id: Some(node_id),
            data_dir: None,
            mining_enabled: true,
            ..NodeConfig::default()
        })
        .await
        .unwrap()
    }

    /// Answers the dialing node's handshake from the listening side and
    /// consumes its initial GetBlocks, mirroring `complete_test_handshake` in
    /// the opposite direction.
    async fn answer_dial_handshake(
        stream: &mut TcpStream,
        params: &NetworkParams,
        policy: &DevnetPolicy,
        node_id: u64,
    ) {
        let Message::Version(remote) = read_message(stream, params, policy).await.unwrap() else {
            panic!("the dialer did not start the handshake with Version");
        };
        let local = VersionMessage {
            protocol_version: NETWORK_PROTOCOL_VERSION,
            network_id: params.network_id.to_owned(),
            genesis_hash: remote.genesis_hash,
            height: 0,
            best_hash: remote.genesis_hash,
            node_id,
            services: 1,
            pq_consensus_profile: params.post_quantum_consensus_profile(),
        };
        write_message(stream, &Message::Version(local), params, policy)
            .await
            .unwrap();
        assert_eq!(
            read_message(stream, params, policy).await.unwrap(),
            Message::VerAck
        );
        write_message(stream, &Message::VerAck, params, policy)
            .await
            .unwrap();
        assert!(matches!(
            read_message(stream, params, policy).await.unwrap(),
            Message::GetBlocks { .. }
        ));
    }

    /// A dialer that loses a connection must re-request inventory that was
    /// suppressed as already in flight on the lost connection. Before the
    /// correction the request records outlived the connection, so a
    /// reconnected peer answered the same inventory with silence and
    /// synchronization stalled permanently. Only wire behavior is observed,
    /// so the identical body also runs against the pre-correction tree.
    #[test]
    fn reconnecting_dialer_reissues_inventory_suppressed_by_the_lost_connection() {
        runtime().block_on(async {
            let params = NetworkParams::devnet();
            let policy = DevnetPolicy::default();
            let listener = TcpListener::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
                .await
                .unwrap();
            let listener_address = listener.local_addr().unwrap();
            let node = start_dialing_test_node(policy.clone(), listener_address, 8_871).await;
            let item = InventoryItem {
                kind: InventoryKind::Block,
                hash: Hash256::from_bytes([0x5a; 32]),
            };
            for attempt in 0..2_u32 {
                let mut stream = timeout(Duration::from_secs(15), listener.accept())
                    .await
                    .unwrap_or_else(|_| panic!("dialer connection {attempt} timed out"))
                    .unwrap()
                    .0;
                answer_dial_handshake(&mut stream, &params, &policy, 0x5eed).await;
                write_message(
                    &mut stream,
                    &Message::Inv(vec![item.clone()]),
                    &params,
                    &policy,
                )
                .await
                .unwrap();
                let deadline = Instant::now() + Duration::from_secs(5);
                let mut requested = false;
                while Instant::now() < deadline {
                    let remaining = deadline.saturating_duration_since(Instant::now());
                    let message = timeout(remaining, read_message(&mut stream, &params, &policy))
                        .await
                        .expect("the dialer must answer an announced inventory item")
                        .unwrap();
                    match message {
                        Message::GetData(items)
                            if items.iter().any(|entry| entry.hash == item.hash) =>
                        {
                            requested = true;
                            break;
                        }
                        Message::Ping(nonce) => {
                            write_message(&mut stream, &Message::Pong(nonce), &params, &policy)
                                .await
                                .unwrap();
                        }
                        _ => {}
                    }
                }
                assert!(
                    requested,
                    "connection {attempt}: the dialer must request the announced item"
                );
                // The dialer only retries after its outbound loop observed the
                // close and ran the teardown, so the replacement connection
                // observes exactly the post-disconnect state of the node: with
                // the lost connection's request records still in place the
                // same announcement is answered with silence and the next
                // attempt fails; released records are re-requested.
                drop(stream);
            }
            node.shutdown_and_wait().await;
        });
    }

    #[test]
    fn outbound_byte_budget_bounds_large_block_frames_and_recovers_after_disconnect() {
        runtime().block_on(async {
            let policy = DevnetPolicy {
                max_wire_payload: 2 * 1024 * 1024,
                ..DevnetPolicy::default()
            };
            let params = NetworkParams::devnet();
            let message = large_wire_block_message(1_000_000);
            let frame_size = encode_frame(&message, &params, &policy).unwrap().len();
            let total = Arc::new(Semaphore::new(frame_size));
            let (sender, receiver) = test_outbound_sender(8, frame_size, total.clone());

            sender
                .try_send(message.clone(), &params, &policy)
                .expect("first large frame fits exactly");
            assert_eq!(total.available_permits(), 0);
            assert!(matches!(
                sender.try_send(message, &params, &policy),
                Err(OutboundQueueError::TotalBudget)
            ));

            // A non-reading peer retains its queued frame only up to this
            // byte budget. Closing it drops the queue and releases the bytes.
            drop(receiver);
            assert_eq!(total.available_permits(), frame_size);
            let (replacement, _replacement_receiver) =
                test_outbound_sender(8, frame_size, total.clone());
            replacement
                .try_send(large_wire_block_message(1_000_000), &params, &policy)
                .expect("budget recovers after disconnect");
        });
    }

    #[test]
    fn outbound_budget_is_global_and_healthy_peer_remains_serviceable() {
        runtime().block_on(async {
            let policy = DevnetPolicy {
                max_wire_payload: 2 * 1024 * 1024,
                ..DevnetPolicy::default()
            };
            let params = NetworkParams::devnet();
            let large = large_wire_block_message(1_000_000);
            let large_frame = encode_frame(&large, &params, &policy).unwrap().len();
            let ping_frame = encode_frame(&Message::Ping(7), &params, &policy)
                .unwrap()
                .len();
            let total = Arc::new(Semaphore::new(large_frame + ping_frame));
            let (slow_peer, _slow_receiver) = test_outbound_sender(8, large_frame, total.clone());
            let (healthy_peer, mut healthy_receiver) =
                test_outbound_sender(8, large_frame, total.clone());

            slow_peer.try_send(large, &params, &policy).unwrap();
            assert!(matches!(
                healthy_peer.try_send(large_wire_block_message(1_000_000), &params, &policy),
                Err(OutboundQueueError::TotalBudget)
            ));
            healthy_peer
                .try_send(Message::Ping(7), &params, &policy)
                .expect("a healthy peer can still receive a small control frame");
            let frame = healthy_receiver.recv().await.unwrap();
            assert_eq!(frame.bytes.len(), ping_frame);
            drop(frame);
            assert_eq!(total.available_permits(), ping_frame);
        });
    }

    #[test]
    fn outbound_inflight_frame_releases_bytes_when_writer_is_cancelled() {
        runtime().block_on(async {
            let policy = DevnetPolicy::default();
            let params = NetworkParams::devnet();
            let frame_size = encode_frame(&Message::Ping(9), &params, &policy)
                .unwrap()
                .len();
            let total = Arc::new(Semaphore::new(frame_size));
            let (sender, mut receiver) = test_outbound_sender(1, frame_size, total.clone());
            sender.try_send(Message::Ping(9), &params, &policy).unwrap();
            let (started_tx, started_rx) = oneshot::channel();
            let writer = tokio::spawn(async move {
                let _frame = receiver.recv().await.unwrap();
                let _ = started_tx.send(());
                pending::<()>().await;
            });
            started_rx.await.unwrap();
            assert_eq!(
                total.available_permits(),
                0,
                "in-flight bytes stay reserved"
            );
            writer.abort();
            assert!(writer.await.unwrap_err().is_cancelled());
            assert_eq!(total.available_permits(), frame_size);
            let (replacement, _replacement_receiver) =
                test_outbound_sender(1, frame_size, total.clone());
            replacement
                .try_send(Message::Ping(10), &params, &policy)
                .expect("cancelled writer released the peer and global budgets");
        });
    }

    // ---------------------------------------------------------------------
    // Phase 11E.3-Q: post-remediation concurrency, fairness, cancellation and
    // teardown qualification. Everything below is test-only: the production
    // paths it exercises are the committed Phase 11E.3-R correction.
    // ---------------------------------------------------------------------

    /// `(VmRSS KiB, utime + stime clock ticks)` for the whole test process;
    /// zeros on platforms without `/proc`. Behavioral assertions never depend
    /// on these values.
    fn process_metrics() -> (u64, u64) {
        #[cfg(target_os = "linux")]
        {
            let rss = fs::read_to_string("/proc/self/status")
                .ok()
                .and_then(|status| {
                    status
                        .lines()
                        .find_map(|line| line.strip_prefix("VmRSS:"))
                        .and_then(|value| value.split_whitespace().next())
                        .and_then(|value| value.parse().ok())
                })
                .unwrap_or(0);
            let cpu = fs::read_to_string("/proc/self/stat")
                .ok()
                .and_then(|stat| stat.split_once(") ").map(|(_, rest)| rest.to_owned()))
                .map(|rest| {
                    let fields = rest.split_whitespace().collect::<Vec<_>>();
                    let utime: u64 = fields
                        .get(11)
                        .and_then(|value| value.parse().ok())
                        .unwrap_or(0);
                    let stime: u64 = fields
                        .get(12)
                        .and_then(|value| value.parse().ok())
                        .unwrap_or(0);
                    utime + stime
                })
                .unwrap_or(0);
            (rss, cpu)
        }
        #[cfg(not(target_os = "linux"))]
        {
            (0, 0)
        }
    }

    /// Per-peer `(queued frames, available per-peer byte permits)` snapshot.
    async fn peer_outbound_state(node: &NodeHandle) -> Vec<(usize, usize)> {
        let peers = node.inner.peers.lock().await;
        peers
            .values()
            .map(|peer| {
                (
                    peer.sender.queued_frames(),
                    peer.sender.available_peer_bytes(),
                )
            })
            .collect()
    }

    /// Answers the node's handshake on an already-connected stream, consuming
    /// the node's initial GetBlocks. Returns `Err(())` when the node rejects or
    /// closes the connection (for example a replacement connection that raced
    /// the previous connection's teardown).
    async fn try_answer_node_handshake(
        stream: &mut TcpStream,
        policy: &DevnetPolicy,
        node_id: u64,
    ) -> Result<(), ()> {
        let params = NetworkParams::devnet();
        let handshake = async {
            let Message::Version(version) = read_message(stream, &params, policy)
                .await
                .map_err(|_| ())?
            else {
                return Err(());
            };
            write_message(
                stream,
                &Message::Version(VersionMessage {
                    protocol_version: NETWORK_PROTOCOL_VERSION,
                    network_id: params.network_id.to_owned(),
                    genesis_hash: version.genesis_hash,
                    height: 0,
                    best_hash: version.genesis_hash,
                    node_id,
                    services: 1,
                    pq_consensus_profile: params.post_quantum_consensus_profile(),
                }),
                &params,
                policy,
            )
            .await
            .map_err(|_| ())?;
            if read_message(stream, &params, policy)
                .await
                .map_err(|_| ())?
                != Message::VerAck
            {
                return Err(());
            }
            write_message(stream, &Message::VerAck, &params, policy)
                .await
                .map_err(|_| ())?;
            if !matches!(
                read_message(stream, &params, policy)
                    .await
                    .map_err(|_| ())?,
                Message::GetBlocks { .. }
            ) {
                return Err(());
            }
            Ok(())
        };
        timeout(Duration::from_secs(5), handshake)
            .await
            .unwrap_or(Err(()))
    }

    /// How a stalled raw client's request feed ended. `terminal` reports the
    /// error that stopped the feed before every request was written.
    #[derive(Debug)]
    struct StalledFeedOutcome {
        written: usize,
        terminal: Option<FrameError>,
    }

    /// A raw client that completes the handshake and then pours `requests`
    /// identical legal `GetData` batches for `blocks` into the connection
    /// without ever reading a response. Total demand exceeds every socket
    /// buffer in the path many times over, so the writer provably stalls.
    ///
    /// The feed runs in its own task on the write half: platform send buffers
    /// differ by an order of magnitude (a native Windows socket defaults to a
    /// 64 KiB send buffer), so a synchronous feed on the test task would block
    /// on the very backpressure being measured and could surface the node's
    /// policy teardown as a panic. The feed ends either after writing every
    /// request or with the connection error produced by that teardown, and
    /// `finish` classifies the error instead of discarding it.
    struct StalledReader {
        reader: OwnedReadHalf,
        feeder: Option<tokio::task::JoinHandle<StalledFeedOutcome>>,
        cancel: Option<oneshot::Sender<()>>,
        requests: usize,
    }

    impl StalledReader {
        fn reader(&mut self) -> &mut OwnedReadHalf {
            &mut self.reader
        }

        /// Waits for the feed to end by itself and validates how it ended.
        /// Only call this after the node was independently observed to drop
        /// the connection at its own policy deadline: a terminal connection
        /// error is then the expected consequence of that teardown, while a
        /// short feed with no error, or any other error kind, still fails.
        async fn finish(mut self, budget: Duration) -> StalledFeedOutcome {
            let feeder = self.feeder.take().expect("the request feeder is armed");
            let outcome = timeout(budget, feeder)
                .await
                .expect("the request feeder must end after the observed teardown")
                .expect("the request feeder must not panic");
            assert_eq!(
                outcome.terminal.is_some(),
                outcome.written < self.requests,
                "a partially written feed must report the terminal socket error"
            );
            if let Some(error) = &outcome.terminal {
                assert!(
                    is_connection_closed(error),
                    "the feed may only end from the teardown close, got {error:?}"
                );
            }
            outcome
        }
    }

    impl Drop for StalledReader {
        fn drop(&mut self) {
            if let Some(cancel) = self.cancel.take() {
                let _ = cancel.send(());
            }
            if let Some(feeder) = self.feeder.take() {
                feeder.abort();
            }
        }
    }

    /// A terminal feed error is only acceptable when it is the peer's close.
    fn is_connection_closed(error: &FrameError) -> bool {
        match error {
            FrameError::ConnectionClosed => true,
            FrameError::Io(error) => matches!(
                error.kind(),
                io::ErrorKind::ConnectionReset
                    | io::ErrorKind::ConnectionAborted
                    | io::ErrorKind::BrokenPipe
                    | io::ErrorKind::NotConnected
                    | io::ErrorKind::UnexpectedEof
            ),
            _ => false,
        }
    }

    async fn stalled_getdata_client(
        node: &NodeHandle,
        policy: &DevnetPolicy,
        node_id: u64,
        blocks: &[Hash256],
        requests: usize,
    ) -> StalledReader {
        let stream = complete_test_handshake(node, policy, node_id).await;
        let params = NetworkParams::devnet();
        let policy = policy.clone();
        let request = Message::GetData(
            blocks
                .iter()
                .map(|hash| InventoryItem {
                    kind: InventoryKind::Block,
                    hash: *hash,
                })
                .collect(),
        );
        let (reader, mut writer) = stream.into_split();
        let (cancel, mut cancelled) = oneshot::channel::<()>();
        let feeder = tokio::spawn(async move {
            let mut written = 0usize;
            loop {
                let result = tokio::select! {
                    biased;
                    _ = &mut cancelled => break StalledFeedOutcome { written, terminal: None },
                    result = write_message(&mut writer, &request, &params, &policy) => result,
                };
                match result {
                    Ok(()) => {
                        written += 1;
                        if written >= requests {
                            break StalledFeedOutcome {
                                written,
                                terminal: None,
                            };
                        }
                    }
                    Err(error) => {
                        break StalledFeedOutcome {
                            written,
                            terminal: Some(error),
                        };
                    }
                }
            }
        });
        StalledReader {
            reader,
            feeder: Some(feeder),
            cancel: Some(cancel),
            requests,
        }
    }

    async fn wait_for_height(node: &NodeHandle, height: u64, budget: Duration) {
        let deadline = Instant::now() + budget;
        loop {
            if node.snapshot().await.height == height {
                return;
            }
            assert!(
                Instant::now() < deadline,
                "the node did not reach height {height} within {budget:?}"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    /// Polls until `node` reports exactly `expected` peers and returns the time
    /// elapsed since `start`, or `None` after `budget`.
    async fn wait_for_peer_count(
        node: &NodeHandle,
        expected: usize,
        budget: Duration,
        start: Instant,
    ) -> Option<Duration> {
        let deadline = Instant::now() + budget;
        loop {
            if node.snapshot().await.peer_count == expected {
                return Some(start.elapsed());
            }
            if Instant::now() >= deadline {
                return None;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    /// Polls until the node's shared outbound byte budget is fully released.
    async fn wait_for_full_total_budget(node: &NodeHandle, budget: Duration) -> bool {
        let deadline = Instant::now() + budget;
        loop {
            if node.inner.outbound_bytes.available_permits()
                == node.inner.policy.max_outbound_total_bytes
            {
                return true;
            }
            if Instant::now() >= deadline {
                return false;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    /// Polls until some peer's writer queue is full and *stays* full 100 ms
    /// later, which can only happen while that writer is blocked waiting for
    /// socket capacity; returns the observed occupancy.
    async fn wait_for_stalled_queue(
        node: &NodeHandle,
        capacity: usize,
        budget: Duration,
    ) -> Option<usize> {
        let deadline = Instant::now() + budget;
        loop {
            let states = peer_outbound_state(node).await;
            if let Some((queued, _)) = states.iter().find(|(queued, _)| *queued + 1 >= capacity) {
                let observed = *queued;
                tokio::time::sleep(Duration::from_millis(100)).await;
                let states = peer_outbound_state(node).await;
                if states.iter().any(|(queued, _)| *queued + 1 >= capacity) {
                    return Some(observed);
                }
            }
            if Instant::now() >= deadline {
                return None;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    /// Slow-reader fairness: one peer requests a large legal batch and stops
    /// reading entirely. While it stalls, an honest node must still catch up
    /// over real TCP and relay a transaction; the stalled connection must end
    /// close to the progress deadline with every queue slot and byte permit
    /// released.
    #[test]
    fn stalled_reader_cannot_delay_an_honest_peer_and_is_disconnected_at_the_deadline() {
        runtime().block_on(async {
            let policy = DevnetPolicy {
                message_progress_timeout: Duration::from_secs(5),
                idle_timeout: Duration::from_secs(60),
                ping_interval: Duration::from_secs(60),
                // This fixture isolates queue/byte-permit backpressure. Rate
                // limiting has separate tests and must not end this feed first.
                max_getdata_items_per_peer_burst: 1_000_000,
                getdata_items_per_peer_refill_per_second: 0,
                max_getdata_items_total_burst: 8_000_000,
                getdata_items_total_refill_per_second: 0,
                max_getdata_response_bytes_per_peer_burst: 64 * 1024 * 1024,
                getdata_response_bytes_per_peer_refill_per_second: 0,
                max_getdata_response_bytes_total_burst: 1024 * 1024 * 1024,
                getdata_response_bytes_total_refill_per_second: 0,
                ..DevnetPolicy::default()
            };
            let server = start_fast_validation_node(policy.clone(), None, 8_821).await;
            let demo_key = KeyPair::from_secret_bytes({
                let mut bytes = [0_u8; 32];
                bytes[31] = 1;
                bytes
            })
            .unwrap();
            let demo = PublicKeyHash::from_compressed_public_key(&demo_key.public_key_bytes());
            server.mine(300, demo).await.unwrap();
            let tip = server.snapshot().await.best_hash;
            let hashes = active_hashes_after_genesis(&server).await;

            // Baseline: the same backlog synchronizes with no other traffic.
            let baseline = {
                let client =
                    start_dialing_test_node(policy.clone(), server.p2p_address(), 8_822).await;
                let started = Instant::now();
                wait_for_height(&client, 300, Duration::from_secs(20)).await;
                let elapsed = started.elapsed();
                assert_eq!(client.snapshot().await.best_hash, tip);
                client.shutdown_and_wait().await;
                // Separate the raw client's handshake from baseline teardown.
                wait_for_peer_count(&server, 0, Duration::from_secs(5), Instant::now())
                    .await
                    .expect("baseline peer must be removed before opening the stalled reader");
                elapsed
            };
            let (rss_before, cpu_before) = process_metrics();

            // The stalled reader: legal demand far beyond every socket buffer,
            // then silence.
            let stall_started = Instant::now();
            let mut stalled =
                stalled_getdata_client(&server, &policy, 8_823, &hashes, 150).await;
            // The deterministic stalled state: the queue is full and stays
            // full because the writer is blocked on socket capacity.
            let queued = wait_for_stalled_queue(
                &server,
                policy.writer_queue_capacity,
                Duration::from_secs(15),
            )
            .await
            .expect("the stalled reader must pin the writer queue");
            let onset = Instant::now();
            let states = peer_outbound_state(&server).await;
            assert_eq!(states.len(), 1, "the stalled reader is the only peer");
            let available_peer_bytes = states[0].1;
            let capacity = policy.writer_queue_capacity;
            let held_total =
                policy.max_outbound_total_bytes - server.inner.outbound_bytes.available_permits();
            let (rss_stalled, cpu_stalled) = process_metrics();
            println!(
                "phase11e3q stall: queued_frames={queued}/{capacity} onset_at={:?} \
                 peer_bytes_available={available_peer_bytes} total_bytes_held={held_total} \
                 rss_kib={rss_stalled} cpu_ticks={cpu_stalled}",
                stall_started.elapsed()
            );
            assert!(available_peer_bytes <= policy.max_outbound_peer_bytes);

            // While the stall persists, an honest node catches up and relays a
            // transaction over its own connection.
            let honest =
                start_dialing_test_node(policy.clone(), server.p2p_address(), 8_824).await;
            let honest_started = Instant::now();
            wait_for_height(&honest, 300, Duration::from_secs(15)).await;
            let honest_sync = honest_started.elapsed();
            assert_eq!(honest.snapshot().await.best_hash, tip);
            let destination = Address::from_public_key(
                NetworkParams::devnet().address_prefix,
                &KeyPair::from_secret_bytes({
                    let mut bytes = [0_u8; 32];
                    bytes[31] = 2;
                    bytes
                })
                .unwrap()
                .public_key(),
            );
            let transferred = honest
                .demo_transfer(&destination, Amount::from_base_units(1_000_000))
                .await
                .unwrap();
            let mempool_deadline = Instant::now() + Duration::from_secs(10);
            loop {
                if server.mempool_ids().await.contains(&transferred) {
                    break;
                }
                assert!(
                    Instant::now() < mempool_deadline,
                    "the relayed transaction never reached the serving node's mempool"
                );
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            assert_eq!(
                server.snapshot().await.peer_count,
                2,
                "the honest exchange must complete while the stalled reader is still connected"
            );

            // The stalled connection ends close to the 5-second progress
            // deadline, measured from the moment the writer's capacity wait
            // provably began.
            let drop_elapsed = wait_for_peer_count(&server, 1, Duration::from_secs(12), onset)
                .await
                .expect("the stalled reader must be disconnected by the progress deadline");
            assert!(
                drop_elapsed >= Duration::from_millis(4_250)
                    && drop_elapsed <= Duration::from_secs(10),
                "the stall drop must track the 5s progress deadline from onset, observed \
                 {drop_elapsed:?}"
            );

            // Every resource returns: the shared budget, the stalled peer's
            // queue, and the peer table entry.
            assert!(
                wait_for_full_total_budget(&server, Duration::from_secs(5)).await,
                "the stalled connection's byte permits must be released at teardown"
            );
            assert_eq!(server.snapshot().await.peer_count, 1);
            let states = peer_outbound_state(&server).await;
            assert_eq!(
                states,
                vec![(0, policy.max_outbound_peer_bytes)],
                "the replacement peer state must be an idle, fully released connection"
            );

            // The stalled raw client observes the close once it drains, and
            // its feed reports how it ended instead of discarding the error.
            let mut drained = 0usize;
            let closed = timeout(Duration::from_secs(10), async {
                loop {
                    let mut buffer = [0_u8; 64 * 1024];
                    match stalled.reader().read(&mut buffer).await {
                        Ok(0) => return true,
                        Ok(bytes) => {
                            drained += bytes;
                            if drained > 128 * 1024 * 1024 {
                                return false;
                            }
                        }
                        Err(_) => return true,
                    }
                }
            })
            .await
            .expect("draining the stalled connection must reach its close");
            assert!(closed, "the stalled reader must observe EOF or a reset");
            let feed = stalled.finish(Duration::from_secs(5)).await;
            println!(
                "phase11e3q stall drained {drained} bytes before the close; feed written={} \
                 terminal={:?}",
                feed.written, feed.terminal
            );

            let (rss_after, cpu_after) = process_metrics();
            println!(
                "phase11e3q fair: baseline_sync={baseline:?} honest_sync_under_stall={honest_sync:?} \
                 stall_onset_at={:?} stall_drop_from_onset={drop_elapsed:?} \
                 stall_total={:?} rss_kib {rss_before}->{rss_after} \
                 cpu_ticks {cpu_before}->{cpu_after}",
                onset.saturating_duration_since(stall_started),
                stall_started.elapsed()
            );
            if rss_before > 0 {
                assert!(
                    rss_after < rss_before + 256 * 1024,
                    "process RSS must stay bounded: {rss_before} -> {rss_after} KiB"
                );
            }
            honest.shutdown_and_wait().await;
            server.shutdown_and_wait().await;
        });
    }

    /// A slow-but-reading peer must be served indefinitely as bounded
    /// backpressure, with queue occupancy and byte holds capped; once it
    /// stops reading entirely, the very next capacity wait still expires at
    /// its own deadline: prior progress can extend the session, never the
    /// individual wait.
    #[test]
    fn slow_reader_is_served_with_bounded_resources_and_a_later_stall_hits_the_deadline() {
        runtime().block_on(async {
            let policy = DevnetPolicy {
                message_progress_timeout: Duration::from_secs(5),
                idle_timeout: Duration::from_secs(60),
                ping_interval: Duration::from_secs(60),
                // This fixture isolates queue/byte-permit backpressure. Rate
                // limiting has separate tests and must not end this feed first.
                max_getdata_items_per_peer_burst: 1_000_000,
                getdata_items_per_peer_refill_per_second: 0,
                max_getdata_items_total_burst: 8_000_000,
                getdata_items_total_refill_per_second: 0,
                max_getdata_response_bytes_per_peer_burst: 64 * 1024 * 1024,
                getdata_response_bytes_per_peer_refill_per_second: 0,
                max_getdata_response_bytes_total_burst: 1024 * 1024 * 1024,
                getdata_response_bytes_total_refill_per_second: 0,
                ..DevnetPolicy::default()
            };
            let server = start_fast_validation_node(policy.clone(), None, 8_831).await;
            server
                .mine(200, PublicKeyHash::from_bytes([0x31; 20]))
                .await
                .unwrap();
            let hashes = active_hashes_after_genesis(&server).await;
            assert_eq!(hashes.len(), 200);
            let tip = server.snapshot().await.best_hash;
            let params = NetworkParams::devnet();
            let (min_frame_bytes, max_frame_bytes) = {
                let state = server.inner.state.lock().await;
                let mut minimum = usize::MAX;
                let mut maximum = 0usize;
                for hash in &hashes {
                    let block = state
                        .known_block(hash)
                        .expect("the mined block is known")
                        .clone();
                    let bytes = encode_frame(&Message::Block(block), &params, &policy)
                        .unwrap()
                        .len();
                    minimum = minimum.min(bytes);
                    maximum = maximum.max(bytes);
                }
                (minimum, maximum)
            };

            // A small receive buffer forces the node's writer into the bounded
            // capacity wait instead of streaming into default buffers.
            let socket = TcpSocket::new_v4().unwrap();
            socket.set_recv_buffer_size(16 * 1024).unwrap();
            socket
                .bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
                .unwrap();
            let mut stream = timeout(Duration::from_secs(5), socket.connect(server.p2p_address()))
                .await
                .expect("slow-reader connect timed out")
                .unwrap();
            try_answer_node_handshake(&mut stream, &policy, 8_833)
                .await
                .expect("the slow reader must complete the handshake");

            let honest = start_dialing_test_node(policy.clone(), server.p2p_address(), 8_832).await;
            let mut max_held = 0usize;
            let mut max_queued = 0usize;
            let mut worst_sample = (0usize, 0usize);
            let request = Message::GetData(
                hashes
                    .iter()
                    .map(|hash| InventoryItem {
                        kind: InventoryKind::Block,
                        hash: *hash,
                    })
                    .collect(),
            );
            for round in 0..12_u32 {
                write_message(&mut stream, &request, &params, &policy)
                    .await
                    .unwrap();
                for (index, expected_hash) in hashes.iter().enumerate() {
                    let message = timeout(
                        Duration::from_secs(10),
                        read_message(&mut stream, &params, &policy),
                    )
                    .await
                    .unwrap_or_else(|_| {
                        panic!("round {round}: a slow-but-reading client must not stall")
                    })
                    .unwrap_or_else(|error| {
                        panic!("round {round}: the slow reader was disconnected: {error:?}")
                    });
                    match message {
                        Message::Block(block) => {
                            assert_eq!(
                                block.hash(),
                                *expected_hash,
                                "round {round}: blocks must stream in request order"
                            );
                        }
                        Message::Ping(nonce) => {
                            write_message(&mut stream, &Message::Pong(nonce), &params, &policy)
                                .await
                                .unwrap();
                        }
                        other => panic!("round {round}: unexpected message {other:?}"),
                    }
                    if index % 20 == 19 {
                        tokio::time::sleep(Duration::from_millis(20)).await;
                        for (queued, available) in peer_outbound_state(&server).await {
                            max_queued = max_queued.max(queued);
                            let held = policy.max_outbound_peer_bytes - available;
                            if held > max_held {
                                max_held = held;
                                worst_sample = (queued, held);
                            }
                        }
                    }
                }
            }
            println!(
                "phase11e3q slow reader: rounds=12 frames={} max_queued={max_queued}/{} \
                 max_peer_bytes_held={max_held} worst_sample(queued,held)={worst_sample:?} \
                 block_frame_bytes={min_frame_bytes}..{max_frame_bytes} \
                 peer_byte_budget={}",
                12 * hashes.len(),
                policy.writer_queue_capacity,
                policy.max_outbound_peer_bytes
            );
            assert!(
                max_queued <= policy.writer_queue_capacity,
                "queue occupancy must stay within the queue capacity"
            );
            assert!(
                max_held <= policy.max_outbound_peer_bytes,
                "retained bytes per peer must stay within the per-peer byte budget: {max_held}"
            );
            wait_for_height(&honest, 200, Duration::from_secs(15)).await;
            assert_eq!(honest.snapshot().await.best_hash, tip);
            assert_ping_round_trip_within(&mut stream, &policy, 0x71, Duration::from_secs(5)).await;

            // Stop reading entirely and keep feeding legal demand from a
            // separate task: the reader is now silent, while the writer is
            // still offered far more than every socket buffer can absorb. The
            // next capacity wait must expire at its own deadline even though
            // this session made ample progress earlier.
            let stall_started = Instant::now();
            let feeder_policy = policy.clone();
            let feeder = tokio::spawn(async move {
                loop {
                    if write_message(&mut stream, &request, &params, &feeder_policy)
                        .await
                        .is_err()
                    {
                        break;
                    }
                }
            });
            wait_for_stalled_queue(
                &server,
                policy.writer_queue_capacity,
                Duration::from_secs(15),
            )
            .await
            .expect("a reader that stops entirely must pin the writer queue");
            let onset = Instant::now();
            let dropped = wait_for_peer_count(&server, 1, Duration::from_secs(12), onset)
                .await
                .expect("a reader that stops entirely must be disconnected");
            assert!(
                dropped >= Duration::from_millis(4_250) && dropped <= Duration::from_secs(10),
                "the wait after the last progress must expire at its own 5s deadline from \
                 onset, observed {dropped:?}"
            );
            println!(
                "phase11e3q slow reader stall: onset_at={:?} drop_from_onset={dropped:?}",
                onset.saturating_duration_since(stall_started)
            );
            feeder.abort();
            assert!(wait_for_full_total_budget(&server, Duration::from_secs(5)).await);
            honest.shutdown_and_wait().await;
            server.shutdown_and_wait().await;
        });
    }

    /// Repeated monopolization and shared-budget exhaustion: three stalled
    /// readers pin the entire shared 96 KiB total byte budget while an honest
    /// node still synchronizes; afterwards every permit is released, and two
    /// further stall rounds show identical bounded, deadline-tracked behavior.
    #[test]
    fn repeated_stalled_readers_and_shared_budget_exhaustion_stay_bounded_and_recover() {
        runtime().block_on(async {
            let policy = DevnetPolicy {
                message_progress_timeout: Duration::from_secs(5),
                idle_timeout: Duration::from_secs(60),
                ping_interval: Duration::from_secs(60),
                writer_queue_capacity: 1024,
                max_outbound_peer_bytes: 32 * 1024,
                max_outbound_total_bytes: 96 * 1024,
                // This fixture isolates queue/byte-permit backpressure. Rate
                // limiting has separate tests and must not end this feed first.
                max_getdata_items_per_peer_burst: 1_000_000,
                getdata_items_per_peer_refill_per_second: 0,
                max_getdata_items_total_burst: 8_000_000,
                getdata_items_total_refill_per_second: 0,
                max_getdata_response_bytes_per_peer_burst: 64 * 1024 * 1024,
                getdata_response_bytes_per_peer_refill_per_second: 0,
                max_getdata_response_bytes_total_burst: 1024 * 1024 * 1024,
                getdata_response_bytes_total_refill_per_second: 0,
                ..DevnetPolicy::default()
            };
            let server = start_fast_validation_node(policy.clone(), None, 8_841).await;
            server
                .mine(300, PublicKeyHash::from_bytes([0x41; 20]))
                .await
                .unwrap();
            let hashes = active_hashes_after_genesis(&server).await;
            let tip = server.snapshot().await.best_hash;

            // Three simultaneous stalled readers, staggered so their deadlines
            // release the shared budget sequentially.
            let mut stalls = Vec::new();
            for node_id in [8_842_u64, 8_843, 8_844] {
                stalls.push(stalled_getdata_client(&server, &policy, node_id, &hashes, 150).await);
                tokio::time::sleep(Duration::from_millis(150)).await;
            }
            // A shared CI host can delay the writer tasks that acquire the
            // byte budget. This bound is deliberately wider than the
            // production deadline; the assertion still requires full
            // exhaustion, not a partial one.
            let exhausted = timeout(Duration::from_secs(10), async {
                loop {
                    let held = policy.max_outbound_total_bytes
                        - server.inner.outbound_bytes.available_permits();
                    if held >= policy.max_outbound_total_bytes - 2 * 1024 {
                        return held;
                    }
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            })
            .await
            .expect("three 32 KiB stalled readers must exhaust the 96 KiB shared budget");
            let states = peer_outbound_state(&server).await;
            println!(
                "phase11e3q exhaustion: held_total_bytes={exhausted}/{} peer_states={states:?}",
                policy.max_outbound_total_bytes
            );
            for (queued, _) in &states {
                assert!(
                    *queued <= policy.writer_queue_capacity,
                    "per-peer queue occupancy stays bounded"
                );
            }

            // An honest node must still complete a full catch-up while the
            // shared budget is exhausted by stalled peers.
            let honest = start_dialing_test_node(policy.clone(), server.p2p_address(), 8_845).await;
            let honest_started = Instant::now();
            wait_for_height(&honest, 300, Duration::from_secs(30)).await;
            let honest_elapsed = honest_started.elapsed();
            assert_eq!(honest.snapshot().await.best_hash, tip);
            println!(
                "phase11e3q honest sync under exhaustion: {honest_elapsed:?} \
                 (three stalled readers, 96 KiB shared budget)"
            );

            // Recovery: the whole budget and the peer table return to rest.
            assert!(
                wait_for_full_total_budget(&server, Duration::from_secs(20)).await,
                "every stalled reader's permits must be released at its deadline"
            );

            // Repeatability: further stall rounds behave identically and never
            // disturb the connected honest peer.
            for (round, node_id) in [(0_u32, 8_846_u64), (1, 8_847)] {
                let _stall = stalled_getdata_client(&server, &policy, node_id, &hashes, 150).await;
                let started = Instant::now();
                let dropped = wait_for_peer_count(&server, 1, Duration::from_secs(30), started)
                    .await
                    .unwrap_or_else(|| panic!("round {round}: the stalled reader was not dropped"));
                assert!(
                    dropped >= Duration::from_secs(4) && dropped <= Duration::from_secs(20),
                    "round {round}: drop must track the 5s deadline, observed {dropped:?}"
                );
                assert!(wait_for_full_total_budget(&server, Duration::from_secs(15)).await);
                assert_eq!(
                    honest.snapshot().await.height,
                    300,
                    "round {round}: the honest peer must remain fully synchronized"
                );
            }
            honest.shutdown_and_wait().await;
            server.shutdown_and_wait().await;
        });
    }

    /// Cancellation safety: closing the connection while the node provably
    /// waits for writer capacity must end the connection and release every
    /// permit promptly, not at the progress deadline.
    #[test]
    fn disconnect_during_the_capacity_wait_releases_every_resource_promptly() {
        runtime().block_on(async {
            let policy = DevnetPolicy {
                message_progress_timeout: Duration::from_secs(5),
                idle_timeout: Duration::from_secs(60),
                ping_interval: Duration::from_secs(60),
                // This fixture isolates queue/byte-permit backpressure. Rate
                // limiting has separate tests and must not end this feed first.
                max_getdata_items_per_peer_burst: 1_000_000,
                getdata_items_per_peer_refill_per_second: 0,
                max_getdata_items_total_burst: 8_000_000,
                getdata_items_total_refill_per_second: 0,
                max_getdata_response_bytes_per_peer_burst: 64 * 1024 * 1024,
                getdata_response_bytes_per_peer_refill_per_second: 0,
                max_getdata_response_bytes_total_burst: 1024 * 1024 * 1024,
                getdata_response_bytes_total_refill_per_second: 0,
                ..DevnetPolicy::default()
            };
            let server = start_fast_validation_node(policy.clone(), None, 8_851).await;
            server
                .mine(300, PublicKeyHash::from_bytes([0x61; 20]))
                .await
                .unwrap();
            let hashes = active_hashes_after_genesis(&server).await;
            let tip = server.snapshot().await.best_hash;

            let stalled = stalled_getdata_client(&server, &policy, 8_852, &hashes, 150).await;
            wait_for_stalled_queue(
                &server,
                policy.writer_queue_capacity,
                Duration::from_secs(15),
            )
            .await
            .expect("the client must be closed while the capacity wait is provably active");

            let started = Instant::now();
            drop(stalled);
            assert!(
                wait_for_full_total_budget(&server, Duration::from_secs(3)).await,
                "closing a connection during the capacity wait must release all byte permits"
            );
            let released = started.elapsed();
            assert!(
                released < Duration::from_secs(3),
                "the close must resolve the wait promptly, not at the 5s deadline: {released:?}"
            );
            let dropped = wait_for_peer_count(&server, 0, Duration::from_secs(2), started).await;
            assert!(
                dropped.is_some(),
                "the closed connection must leave the peer table promptly"
            );
            println!("phase11e3q close-during-wait: released={released:?}");

            // A fresh honest node immediately synchronizes on the recovered
            // budgets, proving nothing was stranded.
            let honest = start_dialing_test_node(policy.clone(), server.p2p_address(), 8_853).await;
            wait_for_height(&honest, 300, Duration::from_secs(15)).await;
            assert_eq!(honest.snapshot().await.best_hash, tip);
            honest.shutdown_and_wait().await;
            server.shutdown_and_wait().await;
        });
    }

    /// Shutdown must not wait out a stalled peer's progress deadline, and must
    /// not leave any permit behind.
    #[test]
    fn shutdown_during_a_stall_completes_promptly_and_releases_every_permit() {
        runtime().block_on(async {
            let policy = DevnetPolicy {
                message_progress_timeout: Duration::from_secs(5),
                idle_timeout: Duration::from_secs(60),
                ping_interval: Duration::from_secs(60),
                // This fixture isolates queue/byte-permit backpressure. Rate
                // limiting has separate tests and must not end this feed first.
                max_getdata_items_per_peer_burst: 1_000_000,
                getdata_items_per_peer_refill_per_second: 0,
                max_getdata_items_total_burst: 8_000_000,
                getdata_items_total_refill_per_second: 0,
                max_getdata_response_bytes_per_peer_burst: 64 * 1024 * 1024,
                getdata_response_bytes_per_peer_refill_per_second: 0,
                max_getdata_response_bytes_total_burst: 1024 * 1024 * 1024,
                getdata_response_bytes_total_refill_per_second: 0,
                ..DevnetPolicy::default()
            };
            let server = start_fast_validation_node(policy.clone(), None, 8_861).await;
            server
                .mine(300, PublicKeyHash::from_bytes([0x71; 20]))
                .await
                .unwrap();
            let hashes = active_hashes_after_genesis(&server).await;
            let _stalled = stalled_getdata_client(&server, &policy, 8_862, &hashes, 150).await;
            wait_for_stalled_queue(
                &server,
                policy.writer_queue_capacity,
                Duration::from_secs(15),
            )
            .await
            .expect("shutdown must be requested while the capacity wait is provably active");

            let started = Instant::now();
            server.shutdown_and_wait().await;
            let elapsed = started.elapsed();
            assert!(
                elapsed < Duration::from_secs(3),
                "shutdown must not wait out the 5s progress deadline: {elapsed:?}"
            );
            assert_eq!(server.snapshot().await.peer_count, 0);
            assert_eq!(
                server.inner.outbound_bytes.available_permits(),
                policy.max_outbound_total_bytes,
                "shutdown must release every byte permit held by a stalled writer"
            );
            println!("phase11e3q shutdown-during-stall: elapsed={elapsed:?}");
        });
    }

    /// Cancellation safety at the unit level: aborting a task that waits for
    /// bounded placement strands neither byte permits nor a queue slot, and
    /// the wait retains only its own single frame while blocked.
    #[test]
    fn cancelled_bounded_placement_strands_no_permits_or_queue_slots() {
        runtime().block_on(async {
            let params = NetworkParams::devnet();
            let policy = DevnetPolicy {
                message_progress_timeout: Duration::from_secs(30),
                ..DevnetPolicy::default()
            };
            let total = Arc::new(Semaphore::new(policy.max_outbound_total_bytes));
            let (sender, mut receiver) =
                test_outbound_sender(1, policy.max_outbound_peer_bytes, total.clone());

            let first = OutboundSender::prepare(Message::Ping(1), &params, &policy).unwrap();
            let first_len = first.bytes.len();
            sender
                .try_place(first)
                .map_err(|(_, error)| error)
                .expect("the first frame must fill the only queue slot");
            let second = OutboundSender::prepare(Message::Ping(2), &params, &policy).unwrap();
            let second_len = second.bytes.len();
            let (pending, retryable) = sender
                .try_place(second)
                .expect_err("a full queue must report a retryable placement");
            assert!(matches!(retryable, OutboundQueueError::QueueClosedOrFull));

            let waiter_sender = sender.clone();
            let deadline = Instant::now() + policy.message_progress_timeout;
            let waiter =
                tokio::spawn(async move { waiter_sender.send_before(pending, deadline).await });
            tokio::time::sleep(Duration::from_millis(150)).await;
            assert!(
                !waiter.is_finished(),
                "the waiter must be blocked on a full queue"
            );
            assert_eq!(
                total.available_permits(),
                policy.max_outbound_total_bytes - first_len - second_len,
                "a blocked placement holds exactly its own frame's permits"
            );
            waiter.abort();
            assert!(waiter.await.unwrap_err().is_cancelled());
            assert_eq!(
                total.available_permits(),
                policy.max_outbound_total_bytes - first_len,
                "a cancelled waiter must release every permit it acquired"
            );

            let queued = receiver.recv().await.expect("the queued frame is intact");
            assert_eq!(queued.bytes.len(), first_len);
            drop(queued);
            assert_eq!(
                total.available_permits(),
                policy.max_outbound_total_bytes,
                "draining the queue restores the whole budget"
            );
            sender
                .try_send(Message::Ping(3), &params, &policy)
                .expect("the queue slot and both budgets remain usable after cancellation");
        });
    }

    /// Inventory teardown with the same remote address and port: a client that
    /// reconnects from one fixed source port must be able to re-request the
    /// same item on every replacement connection, while duplicate
    /// announcements on one connection stay deduplicated. Each connection is
    /// closed with a zero-linger RST so the fixed source port is immediately
    /// reusable on Windows, where TIME_WAIT would otherwise refuse the
    /// replacement connection for minutes.
    #[test]
    fn same_source_port_reconnects_re_request_inventory_and_duplicates_stay_deduplicated() {
        runtime().block_on(async {
            let policy = DevnetPolicy {
                message_progress_timeout: Duration::from_secs(5),
                idle_timeout: Duration::from_secs(60),
                ping_interval: Duration::from_secs(60),
                ..DevnetPolicy::default()
            };
            let server = start_fast_validation_node(policy.clone(), None, 8_871).await;
            let item = InventoryItem {
                kind: InventoryKind::Block,
                hash: Hash256::from_bytes([0x6a; 32]),
            };
            let params = NetworkParams::devnet();
            let local_port = {
                let probe = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
                probe.local_addr().unwrap().port()
            };
            let mut cycles = 0usize;
            let mut attempts = 0usize;
            let mut refused_attempts = 0usize;
            let mut refused_bind = 0usize;
            let mut refused_connect = 0usize;
            let mut refused_handshake = 0usize;
            let mut last_refusal = String::new();
            while cycles < 12 && attempts < 60 {
                attempts += 1;
                let attempt = (attempts - 1) as u32;
                let socket = TcpSocket::new_v4().unwrap();
                socket.set_reuseaddr(true).unwrap();
                if let Err(error) =
                    socket.bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), local_port))
                {
                    refused_attempts += 1;
                    refused_bind += 1;
                    last_refusal = format!("bind {local_port}: {error}");
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    continue;
                }
                let mut stream =
                    match timeout(Duration::from_secs(2), socket.connect(server.p2p_address()))
                        .await
                    {
                        Ok(Ok(stream)) => stream,
                        Ok(Err(error)) => {
                            refused_attempts += 1;
                            refused_connect += 1;
                            last_refusal = format!("connect from {local_port}: {error}");
                            tokio::time::sleep(Duration::from_millis(50)).await;
                            continue;
                        }
                        Err(_) => {
                            refused_attempts += 1;
                            refused_connect += 1;
                            last_refusal = format!("connect from {local_port}: timed out");
                            tokio::time::sleep(Duration::from_millis(50)).await;
                            continue;
                        }
                    };
                // The client always closes first, so a normal close would
                // leave its fixed local port in TIME_WAIT: on Windows a new
                // connection from that 4-tuple then fails with WSAEADDRINUSE
                // for minutes even when the bind reuses the address. A zero
                // linger turns the close into an RST, destroying the socket
                // state immediately so the same source port is reusable,
                // while every replacement connection still races the node's
                // own teardown exactly as before. socket2 is used directly
                // because tokio deprecated its own set_linger helper; a zero
                // linger closes abortively and never blocks on drop.
                socket2::SockRef::from(&stream)
                    .set_linger(Some(Duration::ZERO))
                    .expect("the raw client must be able to close with an RST");
                if try_answer_node_handshake(&mut stream, &policy, 0x9000 + u64::from(attempt))
                    .await
                    .is_err()
                {
                    // The replacement connection raced the previous teardown
                    // and was refused as a duplicate; retry like a real client.
                    refused_attempts += 1;
                    refused_handshake += 1;
                    last_refusal = format!("handshake on attempt {attempt}");
                    drop(stream);
                    tokio::time::sleep(Duration::from_millis(25)).await;
                    continue;
                }
                write_message(
                    &mut stream,
                    &Message::Inv(vec![item.clone()]),
                    &params,
                    &policy,
                )
                .await
                .unwrap();
                let deadline = Instant::now() + Duration::from_secs(3);
                let mut requested = 0usize;
                let mut duplicate_requested = false;
                while Instant::now() < deadline && !duplicate_requested {
                    let remaining = deadline.saturating_duration_since(Instant::now());
                    let message =
                        match timeout(remaining, read_message(&mut stream, &params, &policy)).await
                        {
                            Ok(Ok(message)) => message,
                            _ => break,
                        };
                    match message {
                        Message::GetData(items)
                            if items.iter().any(|entry| entry.hash == item.hash) =>
                        {
                            requested += 1;
                            if requested == 1 {
                                // A duplicate announcement on this same
                                // connection must stay deduplicated while the
                                // in-flight request record exists.
                                write_message(
                                    &mut stream,
                                    &Message::Inv(vec![item.clone()]),
                                    &params,
                                    &policy,
                                )
                                .await
                                .unwrap();
                                let drain_until = Instant::now() + Duration::from_millis(400);
                                while Instant::now() < drain_until {
                                    match timeout(
                                        drain_until.saturating_duration_since(Instant::now()),
                                        read_message(&mut stream, &params, &policy),
                                    )
                                    .await
                                    {
                                        Ok(Ok(Message::GetData(items)))
                                            if items
                                                .iter()
                                                .any(|entry| entry.hash == item.hash) =>
                                        {
                                            duplicate_requested = true;
                                            break;
                                        }
                                        Ok(Ok(Message::Ping(nonce))) => {
                                            write_message(
                                                &mut stream,
                                                &Message::Pong(nonce),
                                                &params,
                                                &policy,
                                            )
                                            .await
                                            .unwrap();
                                        }
                                        Ok(Ok(_)) => {}
                                        _ => break,
                                    }
                                }
                                break;
                            }
                        }
                        Message::Ping(nonce) => {
                            write_message(&mut stream, &Message::Pong(nonce), &params, &policy)
                                .await
                                .unwrap();
                        }
                        _ => {}
                    }
                }
                assert_eq!(
                    requested, 1,
                    "attempt {attempt}: the replacement connection must request the announced item"
                );
                assert!(
                    !duplicate_requested,
                    "attempt {attempt}: a duplicate announcement on one connection must stay \
                     deduplicated"
                );
                cycles += 1;
                // Teardown runs before the next cycle; the next connection
                // reuses the same source address and port. The short pause
                // keeps the refusal rate representative of a normal retrying
                // client instead of maximally racing the node's own teardown.
                drop(stream);
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            assert!(
                cycles >= 12,
                "enough replacement connections must succeed: {cycles} served, \
                 {refused_attempts} refused of {attempts} attempts \
                 (bind={refused_bind} connect={refused_connect} \
                 handshake={refused_handshake} last=\"{last_refusal}\")"
            );
            println!(
                "phase11e3q same-port cycles: {cycles} served, {refused_attempts} refused \
                 of {attempts} attempts (bind={refused_bind} connect={refused_connect} \
                 handshake={refused_handshake} last=\"{last_refusal}\")"
            );
            server.shutdown_and_wait().await;
        });
    }

    /// The request cache stays bounded under heavy distinct-address pressure,
    /// and a pair that was evicted is re-requestable instead of permanently
    /// suppressed.
    #[test]
    fn inventory_request_cache_remains_bounded_under_address_pressure() {
        let mut requests = RecentInventoryRequests::new(8);
        for index in 0..64_u32 {
            let source = SocketAddr::from(([127, 0, 0, 1], 40_000 + index as u16));
            let hash = Hash256::from_bytes([index as u8; 32]);
            requests.insert(InventoryKind::Block, hash, source);
        }
        assert_eq!(
            requests.len(),
            8,
            "the request cache must stay at its configured maximum"
        );
        let source = SocketAddr::from(([127, 0, 0, 1], 40_000));
        let hash = Hash256::from_bytes([0_u8; 32]);
        assert!(
            requests.insert(InventoryKind::Block, hash, source),
            "an evicted request must be re-requestable"
        );
        assert!(!requests.insert(InventoryKind::Block, hash, source));
    }

    /// The shipped 15-second progress deadline is applied to a fully stalled
    /// reader, with every permit released afterwards.
    #[test]
    fn stalled_reader_is_disconnected_close_to_the_shipped_default_deadline() {
        runtime().block_on(async {
            let policy = DevnetPolicy {
                // This fixture isolates queue/byte-permit backpressure. Rate
                // limiting has separate tests and must not end this feed first.
                max_getdata_items_per_peer_burst: 1_000_000,
                getdata_items_per_peer_refill_per_second: 0,
                max_getdata_items_total_burst: 8_000_000,
                getdata_items_total_refill_per_second: 0,
                max_getdata_response_bytes_per_peer_burst: 64 * 1024 * 1024,
                getdata_response_bytes_per_peer_refill_per_second: 0,
                max_getdata_response_bytes_total_burst: 1024 * 1024 * 1024,
                getdata_response_bytes_total_refill_per_second: 0,
                ..DevnetPolicy::default()
            };
            assert_eq!(policy.message_progress_timeout, Duration::from_secs(15));
            let server = start_fast_validation_node(policy.clone(), None, 8_881).await;
            server
                .mine(300, PublicKeyHash::from_bytes([0x81; 20]))
                .await
                .unwrap();
            let hashes = active_hashes_after_genesis(&server).await;
            let started = Instant::now();
            let stalled = stalled_getdata_client(&server, &policy, 8_882, &hashes, 150).await;
            let dropped = wait_for_peer_count(&server, 0, Duration::from_secs(30), started)
                .await
                .expect("the stalled reader must be disconnected at the shipped deadline");
            assert!(
                dropped >= Duration::from_secs(12) && dropped <= Duration::from_secs(25),
                "the drop must track the shipped 15s deadline, observed {dropped:?}"
            );
            assert!(wait_for_full_total_budget(&server, Duration::from_secs(5)).await);
            let feed = stalled.finish(Duration::from_secs(5)).await;
            println!(
                "phase11e3q shipped-deadline drop: {dropped:?}; feed written={} terminal={:?}",
                feed.written, feed.terminal
            );
            server.shutdown_and_wait().await;
        });
    }

    #[test]
    fn incoming_validation_runs_off_state_lock_while_ping_handshake_and_rpc_progress() {
        runtime().block_on(async {
            // Node-side tolerances are deliberately generous: the ordering
            // guarantees below come from the validation rendezvous, not from
            // wall-clock races, so peer policy timeouts must not add an
            // independent failure mode under load.
            let policy = DevnetPolicy {
                handshake_timeout: Duration::from_secs(2),
                idle_timeout: Duration::from_secs(5),
                message_progress_timeout: Duration::from_secs(2),
                ping_interval: Duration::from_millis(50),
                max_block_validation_jobs: 1,
                ..DevnetPolicy::default()
            };
            let node = start_fast_validation_node(policy.clone(), None, 8_101).await;
            let release = node.install_test_block_validation_gate();
            let block = next_valid_block(&node, 0x71).await;
            let validation_inner = node.inner.clone();
            let validation = tokio::spawn(async move {
                process_incoming_block(&validation_inner, block, Some(current_unix_time_secs()))
                    .await
            });

            // Deterministic rendezvous: the validation worker holds its only
            // permit and is parked until `release` fires, so every probe
            // below provably runs while a validation job is active. A probe
            // that waited for the worker (for example on the shared state
            // lock) would block until its timeout instead of racing a clock.
            timeout(Duration::from_secs(5), async {
                while node.inner.block_validation_jobs.available_permits() != 0 {
                    tokio::time::sleep(Duration::from_millis(1)).await;
                }
            })
            .await
            .expect("validation job did not start");

            let started = Instant::now();
            timeout(Duration::from_secs(5), node.snapshot())
                .await
                .expect("snapshot waited for off-lock validation");
            let rpc = start_rpc(
                node.clone(),
                SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            )
            .await
            .unwrap();
            assert_eq!(
                timeout(Duration::from_secs(5), rpc_call(rpc, "getblockcount"))
                    .await
                    .expect("RPC waited for off-lock validation")
                    .unwrap(),
                "0"
            );
            let mut peer = timeout(
                Duration::from_secs(5),
                complete_test_handshake(&node, &policy, 8_102),
            )
            .await
            .expect("handshake waited for off-lock validation");
            assert_ping_round_trip_within(&mut peer, &policy, 8_103, Duration::from_secs(5)).await;

            // The worker is still parked: every probe above made progress
            // while the validation job was in flight.
            assert_eq!(
                node.inner.block_validation_jobs.available_permits(),
                0,
                "probes only completed after validation finished"
            );
            assert!(started.elapsed() < Duration::from_secs(2));

            release
                .send(())
                .expect("validation worker was still parked");
            assert!(validation.await.unwrap().unwrap().accepted.len() == 1);
            node.shutdown();
        });
    }

    #[test]
    fn validation_work_is_bounded_and_cancelled_workers_keep_their_permit() {
        runtime().block_on(async {
            let policy = DevnetPolicy {
                max_block_validation_jobs: 1,
                ..DevnetPolicy::default()
            };
            let node = start_fast_validation_node(policy, None, 8_111).await;
            node.set_test_block_validation_delay(Duration::from_millis(250));
            let release = node.install_test_block_validation_gate();
            let first = next_valid_block(&node, 0x72).await;
            let first_inner = node.inner.clone();
            let first = tokio::spawn(async move {
                process_incoming_block(&first_inner, first, Some(current_unix_time_secs())).await
            });

            // The parked worker holds the node's only validation permit, so
            // the inline attempts below fail deterministically while the job
            // is in flight; the ordering comes from the rendezvous, not from
            // wall-clock sleeps.
            timeout(Duration::from_secs(5), async {
                while node.inner.block_validation_jobs.available_permits() != 0 {
                    tokio::time::sleep(Duration::from_millis(1)).await;
                }
            })
            .await
            .expect("validation worker did not take its permit");

            let second = next_valid_block(&node, 0x73).await;
            assert!(matches!(
                process_incoming_block(&node.inner, second.clone(), Some(current_unix_time_secs()))
                    .await,
                Err(NodeError::BlockValidationBusy)
            ));
            first.abort();
            assert!(first.await.unwrap_err().is_cancelled());
            assert!(matches!(
                process_incoming_block(&node.inner, second.clone(), Some(current_unix_time_secs()))
                    .await,
                Err(NodeError::BlockValidationBusy)
            ));

            // Releasing the rendezvous lets the still-permitted worker
            // finish; the permit must come back so later validation can
            // proceed.
            release
                .send(())
                .expect("validation worker was still parked");
            timeout(Duration::from_secs(10), async {
                while node.inner.block_validation_jobs.available_permits() == 0 {
                    tokio::time::sleep(Duration::from_millis(1)).await;
                }
            })
            .await
            .expect("cancelled worker never released its permit");

            assert!(
                process_incoming_block(&node.inner, second, Some(current_unix_time_secs()))
                    .await
                    .is_ok()
            );
            assert_eq!(node.snapshot().await.height, 1);
            node.shutdown();
        });
    }

    /// Parks one validation worker on a structurally valid but contextually
    /// invalid candidate (wrong height) that fails after the rendezvous, so a
    /// permit is occupied deterministically without ever installing or
    /// committing anything.
    async fn park_invalid_validation_worker(
        node: &NodeHandle,
        recipient: u8,
    ) -> (
        tokio::task::JoinHandle<Result<BlockOutcome, NodeError>>,
        tokio::sync::oneshot::Sender<()>,
    ) {
        let gates_before = node.test_block_validation_gates_entered();
        let release = node.install_test_block_validation_gate();
        let mut invalid = next_valid_block(node, recipient).await;
        invalid.header.height += 1;
        let inner = node.inner.clone();
        let task = tokio::spawn(async move {
            process_incoming_block(&inner, invalid, Some(current_unix_time_secs())).await
        });
        timeout(Duration::from_secs(5), async {
            while node.test_block_validation_gates_entered() == gates_before {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("validation worker did not park");
        (task, release)
    }

    #[test]
    fn finalis_cancelled_template_keeps_guards_and_shutdown_tracks_worker() {
        runtime().block_on(async {
            let node = start_fast_validation_node(DevnetPolicy::default(), None, 9_831).await;
            let (release, parked) = tokio::sync::oneshot::channel();
            *node.inner.mining_template_gate.lock().unwrap() = Some(parked);
            let request_node = node.clone();
            let request =
                tokio::spawn(async move { request_node.mining_template(vec![0x51; 20]).await });
            timeout(Duration::from_secs(5), async {
                while node
                    .inner
                    .mining_template_gates_entered
                    .load(Ordering::SeqCst)
                    == 0
                {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .expect("template worker must start");
            request.abort();
            assert!(matches!(request.await, Err(error) if error.is_cancelled()));
            assert_eq!(node.inner.mining_jobs.available_permits(), 0);
            assert!(node.inner.state_ownership.try_write().is_err());
            assert!(matches!(
                node.mining_template(vec![0x52; 20]).await,
                Err(NodeError::MiningBusy)
            ));
            timeout(Duration::from_secs(1), node.snapshot())
                .await
                .expect("status remains responsive");
            let shutdown_node = node.clone();
            let shutdown = tokio::spawn(async move { shutdown_node.shutdown_and_wait().await });
            // Poll the completion future while its blocking worker is parked.
            assert!(
                timeout(Duration::from_millis(30), async {
                    while !shutdown.is_finished() {
                        tokio::task::yield_now().await;
                    }
                })
                .await
                .is_err(),
                "shutdown must retain the worker registration"
            );
            release.send(()).unwrap();
            timeout(Duration::from_secs(5), shutdown)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(node.inner.mining_jobs.available_permits(), 1);
            assert!(node.inner.state_ownership.try_write().is_ok());
            assert_eq!(Arc::strong_count(&*node.inner.state.lock().await), 1);
        });
    }

    /// Completed proof-of-work must not be discarded because both validation
    /// workers are temporarily occupied. Mining waits for capacity without
    /// holding the state mutex or the ownership write permit, then installs
    /// the candidate once a worker frees.
    #[test]
    fn mining_waits_for_validation_capacity_and_installs() {
        runtime().block_on(async {
            let directory =
                std::env::temp_dir().join(format!("gensye-mining-capacity-{}", monotonic_nonce()));
            let policy = DevnetPolicy {
                max_block_validation_jobs: 2,
                ..DevnetPolicy::default()
            };
            let node =
                start_fast_validation_node(policy.clone(), Some(directory.clone()), 9_821).await;

            let (first, release_first) = park_invalid_validation_worker(&node, 0xe1).await;
            let (second, release_second) = park_invalid_validation_worker(&node, 0xe2).await;
            assert_eq!(node.inner.block_validation_jobs.available_permits(), 0);

            let mining = {
                let node = node.clone();
                tokio::spawn(
                    async move { node.mine(1, PublicKeyHash::from_bytes([0x5a; 20])).await },
                )
            };
            timeout(Duration::from_secs(5), async {
                while !mining.is_finished() && node.test_mining_capacity_waits() == 0 {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .expect("mining never reached the capacity acquisition");
            assert!(
                !mining.is_finished(),
                "mining must wait for capacity instead of discarding completed proof-of-work"
            );

            // Waiting must not hold the authoritative state mutex or the
            // ownership write permit (the parked validators hold read permits,
            // so a successful read probe proves no write permit is held).
            let ownership_probe = node.inner.state_ownership.try_read();
            assert!(
                ownership_probe.is_ok(),
                "mining held the ownership write permit while waiting"
            );
            drop(ownership_probe);
            // At most one completed candidate can wait for capacity: a second
            // local mining request is refused by the existing mining permit.
            assert!(matches!(
                node.mine(1, PublicKeyHash::from_bytes([0x5e; 20])).await,
                Err(NodeError::MiningBusy)
            ));
            let state_guard = timeout(Duration::from_secs(2), node.inner.state.lock())
                .await
                .expect("mining held the state mutex while waiting");
            drop(state_guard);

            release_first.send(()).expect("first worker released");
            release_second.send(()).expect("second worker released");
            first.await.unwrap().unwrap_err();
            second.await.unwrap().unwrap_err();
            let hashes = timeout(Duration::from_secs(5), mining)
                .await
                .expect("mining did not finish after capacity freed")
                .unwrap()
                .unwrap();
            assert_eq!(hashes.len(), 1);
            let tip = hashes[0];
            assert_eq!(node.snapshot().await.height, 1);
            assert_eq!(node.snapshot().await.best_hash, tip);
            assert_eq!(
                node.validation_cost().persist_transactions,
                1,
                "exactly one durable commit"
            );

            node.shutdown_and_wait().await;
            drop(node);

            let mut params = NetworkParams::devnet();
            params.pow_limit = Hash256::from_bytes([0xff; 32]);
            let (store, chain, _) = ChainStore::open(&directory, params, policy)
                .expect("reopen after a capacity-delayed mined block");
            assert_eq!(chain.height(), 1);
            assert_eq!(chain.tip().hash(), tip);
            drop(store);
            fs::remove_dir_all(directory).unwrap();
        });
    }

    /// Aborting a mining task while it waits for validation capacity must not
    /// leak or consume a permit, and the node must keep mining normally.
    #[test]
    fn mining_capacity_wait_is_cancellation_safe() {
        runtime().block_on(async {
            let policy = DevnetPolicy {
                max_block_validation_jobs: 2,
                ..DevnetPolicy::default()
            };
            let node = start_fast_validation_node(policy, None, 9_822).await;
            let (first, release_first) = park_invalid_validation_worker(&node, 0xe3).await;
            let (second, release_second) = park_invalid_validation_worker(&node, 0xe4).await;

            let mining = {
                let node = node.clone();
                tokio::spawn(
                    async move { node.mine(1, PublicKeyHash::from_bytes([0x5b; 20])).await },
                )
            };
            timeout(Duration::from_secs(5), async {
                while !mining.is_finished() && node.test_mining_capacity_waits() == 0 {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .expect("mining never reached the capacity acquisition");
            assert!(!mining.is_finished());

            mining.abort();
            assert!(mining.await.unwrap_err().is_cancelled());
            release_first.send(()).expect("first worker released");
            release_second.send(()).expect("second worker released");
            first.await.unwrap().unwrap_err();
            second.await.unwrap().unwrap_err();
            assert_eq!(
                node.inner.block_validation_jobs.available_permits(),
                2,
                "a cancelled capacity wait must not leak or consume a permit"
            );
            assert_eq!(node.snapshot().await.height, 0);

            let hashes = node
                .mine(1, PublicKeyHash::from_bytes([0x5c; 20]))
                .await
                .unwrap();
            assert_eq!(hashes.len(), 1);
            assert_eq!(node.snapshot().await.height, 1);
            node.shutdown_and_wait().await;
        });
    }

    /// Shutdown must interrupt a mining task that is waiting for validation
    /// capacity instead of leaving it parked.
    #[test]
    fn mining_capacity_wait_returns_on_shutdown() {
        runtime().block_on(async {
            let policy = DevnetPolicy {
                max_block_validation_jobs: 2,
                ..DevnetPolicy::default()
            };
            let node = start_fast_validation_node(policy, None, 9_823).await;
            let (first, release_first) = park_invalid_validation_worker(&node, 0xe5).await;
            let (second, release_second) = park_invalid_validation_worker(&node, 0xe6).await;

            let mining = {
                let node = node.clone();
                tokio::spawn(
                    async move { node.mine(1, PublicKeyHash::from_bytes([0x5d; 20])).await },
                )
            };
            timeout(Duration::from_secs(5), async {
                while !mining.is_finished() && node.test_mining_capacity_waits() == 0 {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .expect("mining never reached the capacity acquisition");
            assert!(!mining.is_finished());

            node.shutdown();
            let result = timeout(Duration::from_secs(5), mining)
                .await
                .expect("shutdown did not interrupt the capacity wait")
                .unwrap();
            assert!(matches!(result, Err(NodeError::Shutdown)));

            release_first.send(()).expect("first worker released");
            release_second.send(()).expect("second worker released");
            first.await.unwrap().unwrap_err();
            second.await.unwrap().unwrap_err();
            node.shutdown_and_wait().await;
        });
    }

    /// A peer block that arrives while validation capacity is exhausted must
    /// not be lost: the connection re-requests it through the existing GetData
    /// path after a bounded backoff, and installs it once capacity frees.
    #[test]
    fn deferred_remote_block_is_retried_and_installed() {
        runtime().block_on(async {
            let directory =
                std::env::temp_dir().join(format!("gensye-deferred-block-{}", monotonic_nonce()));
            let policy = DevnetPolicy {
                max_block_validation_jobs: 1,
                ..DevnetPolicy::default()
            };
            let node =
                start_fast_validation_node(policy.clone(), Some(directory.clone()), 9_824).await;
            let (parked, release) = park_invalid_validation_worker(&node, 0xe7).await;
            assert_eq!(node.inner.block_validation_jobs.available_permits(), 0);

            let block = next_valid_block(&node, 0xe8).await;
            let block_hash = block.hash();
            let mut peer = complete_test_handshake(&node, &policy, 9_825).await;
            let params = NetworkParams::devnet();
            write_message(&mut peer, &Message::Block(block.clone()), &params, &policy)
                .await
                .unwrap();
            // Serial connection task: the block is handled before the Pong, so
            // receiving it proves the deferral already happened.
            write_message(&mut peer, &Message::Ping(0xe9), &params, &policy)
                .await
                .unwrap();
            timeout(Duration::from_secs(5), async {
                loop {
                    let message = read_message(&mut peer, &params, &policy).await.unwrap();
                    match message {
                        Message::Pong(0xe9) => break,
                        Message::Ping(value) => {
                            write_message(&mut peer, &Message::Pong(value), &params, &policy)
                                .await
                                .unwrap();
                        }
                        _ => {}
                    }
                }
            })
            .await
            .expect("deferral barrier timed out");
            assert_eq!(node.snapshot().await.height, 0);
            assert!(!node.inner.state.lock().await.contains_block(&block_hash));
            assert_eq!(node.test_block_validation_deferrals(), 1);

            // Capacity frees: the deferred block must be re-requested and then
            // installed.
            release.send(()).expect("parked worker released");
            parked.await.unwrap().unwrap_err();
            timeout(Duration::from_secs(5), async {
                loop {
                    let message = read_message(&mut peer, &params, &policy).await.unwrap();
                    match message {
                        Message::GetData(items)
                            if items.iter().any(|item| {
                                item.kind == InventoryKind::Block && item.hash == block_hash
                            }) =>
                        {
                            break;
                        }
                        Message::Ping(value) => {
                            write_message(&mut peer, &Message::Pong(value), &params, &policy)
                                .await
                                .unwrap();
                        }
                        _ => {}
                    }
                }
            })
            .await
            .expect("the deferred block was never re-requested");
            write_message(&mut peer, &Message::Block(block), &params, &policy)
                .await
                .unwrap();
            timeout(Duration::from_secs(5), async {
                loop {
                    if node.snapshot().await.height == 1 {
                        break;
                    }
                    tokio::task::yield_now().await;
                }
            })
            .await
            .expect("the retried block was not installed");
            assert_eq!(node.snapshot().await.best_hash, block_hash);
            assert_eq!(node.validation_cost().persist_transactions, 1);
            assert_eq!(node.test_block_validation_deferrals(), 1);

            // Temporary local saturation must not disconnect or punish the
            // peer: the connection still answers pings.
            write_message(&mut peer, &Message::Ping(0xea), &params, &policy)
                .await
                .unwrap();
            timeout(Duration::from_secs(5), async {
                loop {
                    let message = read_message(&mut peer, &params, &policy).await.unwrap();
                    match message {
                        Message::Pong(0xea) => break,
                        Message::Ping(value) => {
                            write_message(&mut peer, &Message::Pong(value), &params, &policy)
                                .await
                                .unwrap();
                        }
                        _ => {}
                    }
                }
            })
            .await
            .expect("the peer was disconnected after local saturation");

            node.shutdown_and_wait().await;
            drop(node);
            let mut params = NetworkParams::devnet();
            params.pow_limit = Hash256::from_bytes([0xff; 32]);
            let (store, chain, _) = ChainStore::open(&directory, params, policy)
                .expect("reopen after a retried deferred block");
            assert_eq!(chain.height(), 1);
            assert_eq!(chain.tip().hash(), block_hash);
            drop(store);
            fs::remove_dir_all(directory).unwrap();
        });
    }

    /// A deferred body belongs to its original connection and is intentionally
    /// discarded when that peer disconnects.  A later inventory announcement
    /// from another peer must still make the body retrievable once validation
    /// capacity is available; otherwise a transient saturated/disconnected
    /// peer could leave the node permanently behind its reachable tip.
    #[test]
    fn disconnected_deferred_peer_recovers_from_later_inventory() {
        runtime().block_on(async {
            let directory = std::env::temp_dir()
                .join(format!("gensye-deferred-disconnect-{}", monotonic_nonce()));
            let policy = DevnetPolicy {
                max_block_validation_jobs: 1,
                ..DevnetPolicy::default()
            };
            let node =
                start_fast_validation_node(policy.clone(), Some(directory.clone()), 9_828).await;
            let (parked, release) = park_invalid_validation_worker(&node, 0xed).await;
            let block = next_valid_block(&node, 0xee).await;
            let block_hash = block.hash();
            let params = NetworkParams::devnet();

            // The first peer supplies the body while capacity is exhausted,
            // then disconnects before its bounded same-connection retry can
            // occur.  This must not install the block or retain a retry task.
            let mut first_peer = complete_test_handshake(&node, &policy, 9_829).await;
            write_message(
                &mut first_peer,
                &Message::Block(block.clone()),
                &params,
                &policy,
            )
            .await
            .unwrap();
            write_message(&mut first_peer, &Message::Ping(0xef), &params, &policy)
                .await
                .unwrap();
            timeout(Duration::from_secs(5), async {
                loop {
                    match read_message(&mut first_peer, &params, &policy)
                        .await
                        .unwrap()
                    {
                        Message::Pong(0xef) => break,
                        Message::Ping(value) => {
                            write_message(&mut first_peer, &Message::Pong(value), &params, &policy)
                                .await
                                .unwrap();
                        }
                        _ => {}
                    }
                }
            })
            .await
            .expect("the initial deferral barrier timed out");
            assert_eq!(node.test_block_validation_deferrals(), 1);
            assert_eq!(node.snapshot().await.height, 0);
            drop(first_peer);

            release.send(()).expect("parked worker released");
            parked.await.unwrap().unwrap_err();

            // A different peer advertises the same still-unknown body.  The
            // normal inventory path must request and install it, proving that
            // disconnecting the deferred peer cannot strand the block.
            let mut second_peer = complete_test_handshake(&node, &policy, 9_830).await;
            write_message(
                &mut second_peer,
                &Message::Inv(vec![InventoryItem {
                    kind: InventoryKind::Block,
                    hash: block_hash,
                }]),
                &params,
                &policy,
            )
            .await
            .unwrap();
            timeout(Duration::from_secs(5), async {
                loop {
                    match read_message(&mut second_peer, &params, &policy)
                        .await
                        .unwrap()
                    {
                        Message::GetData(items)
                            if items.iter().any(|item| {
                                item.kind == InventoryKind::Block && item.hash == block_hash
                            }) =>
                        {
                            break;
                        }
                        Message::Ping(value) => {
                            write_message(
                                &mut second_peer,
                                &Message::Pong(value),
                                &params,
                                &policy,
                            )
                            .await
                            .unwrap();
                        }
                        _ => {}
                    }
                }
            })
            .await
            .expect("the later peer inventory was not requested");
            write_message(&mut second_peer, &Message::Block(block), &params, &policy)
                .await
                .unwrap();
            timeout(Duration::from_secs(5), async {
                while node.snapshot().await.height != 1 {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .expect("the later peer block was not installed");
            assert_eq!(node.snapshot().await.best_hash, block_hash);
            assert_eq!(node.validation_cost().persist_transactions, 1);

            node.shutdown_and_wait().await;
            drop(node);
            let mut reopened_params = NetworkParams::devnet();
            reopened_params.pow_limit = Hash256::from_bytes([0xff; 32]);
            let (store, chain, _) = ChainStore::open(&directory, reopened_params, policy)
                .expect("reopen after later-peer recovery");
            assert_eq!(chain.height(), 1);
            assert_eq!(chain.tip().hash(), block_hash);
            drop(store);
            fs::remove_dir_all(directory).unwrap();
        });
    }

    /// The per-connection retry of a deferred block is finite: at most
    /// [`MAX_DEFERRED_BLOCK_RETRIES`] re-requests with backoff, then the
    /// connection stops. There is no queue and no unbounded retry loop.
    #[test]
    fn deferred_block_retries_are_bounded() {
        runtime().block_on(async {
            let policy = DevnetPolicy {
                max_block_validation_jobs: 1,
                ..DevnetPolicy::default()
            };
            let node = start_fast_validation_node(policy.clone(), None, 9_826).await;
            let (parked, release) = park_invalid_validation_worker(&node, 0xeb).await;

            let block = next_valid_block(&node, 0xec).await;
            let block_hash = block.hash();
            let mut peer = complete_test_handshake(&node, &policy, 9_827).await;
            let params = NetworkParams::devnet();
            write_message(&mut peer, &Message::Block(block.clone()), &params, &policy)
                .await
                .unwrap();

            // Answer every re-request with the block so it is deferred again;
            // the schedule must still terminate.
            let mut retries = 0_u32;
            let deadline = Instant::now() + Duration::from_secs(8);
            loop {
                let remaining = deadline.saturating_duration_since(Instant::now());
                let message =
                    match timeout(remaining, read_message(&mut peer, &params, &policy)).await {
                        Ok(Ok(message)) => message,
                        Ok(Err(_)) => panic!("peer disconnected during bounded retries"),
                        Err(_) => break,
                    };
                match message {
                    Message::GetData(items)
                        if items.iter().any(|item| {
                            item.kind == InventoryKind::Block && item.hash == block_hash
                        }) =>
                    {
                        retries += 1;
                        assert!(
                            retries <= u32::from(MAX_DEFERRED_BLOCK_RETRIES),
                            "deferred block retries must be bounded"
                        );
                        write_message(&mut peer, &Message::Block(block.clone()), &params, &policy)
                            .await
                            .unwrap();
                    }
                    Message::Ping(value) => {
                        write_message(&mut peer, &Message::Pong(value), &params, &policy)
                            .await
                            .unwrap();
                    }
                    _ => {}
                }
            }
            assert_eq!(
                retries,
                u32::from(MAX_DEFERRED_BLOCK_RETRIES),
                "the retry schedule must stop after its bound"
            );
            assert_eq!(
                node.test_block_validation_deferrals(),
                u64::from(MAX_DEFERRED_BLOCK_RETRIES) + 1,
                "initial deferral plus one per answered retry"
            );
            assert_eq!(node.snapshot().await.height, 0);

            release.send(()).expect("parked worker released");
            parked.await.unwrap().unwrap_err();
            node.shutdown_and_wait().await;
        });
    }

    #[test]
    fn competing_validation_retries_then_reorgs_and_persists_atomically() {
        runtime().block_on(async {
            let directory =
                std::env::temp_dir().join(format!("gensye-node-validation-{}", monotonic_nonce()));
            let policy = DevnetPolicy::default();
            let node =
                start_fast_validation_node(policy.clone(), Some(directory.clone()), 8_121).await;
            node.set_test_block_validation_delay(Duration::from_millis(80));
            let first = next_valid_block(&node, 0x74).await;
            let second = next_valid_block(&node, 0x75).await;
            let left_inner = node.inner.clone();
            let left_block = first.clone();
            let left = tokio::spawn(async move {
                process_incoming_block(&left_inner, left_block, Some(current_unix_time_secs()))
                    .await
            });
            let right_inner = node.inner.clone();
            let right_block = second.clone();
            let right = tokio::spawn(async move {
                process_incoming_block(&right_inner, right_block, Some(current_unix_time_secs()))
                    .await
            });
            let left = left.await.unwrap();
            let right = right.await.unwrap();
            assert!(left.is_ok());
            assert!(right.is_ok());
            {
                let state = node.inner.state.lock().await;
                assert!(state.contains_block(&first.hash()));
                assert!(state.contains_block(&second.hash()));
            }
            let tip = node.snapshot().await.best_hash;
            let side = if tip == first.hash() {
                second.clone()
            } else {
                first.clone()
            };
            let branch = Blockchain::validated_from_blocks(
                node.params().clone(),
                vec![
                    node.inner.state.lock().await.chain.blocks()[0].clone(),
                    side,
                ],
            )
            .unwrap();
            let mut extension = branch
                .prepare_mining_block(PublicKeyHash::from_bytes([0x76; 20]), Vec::new())
                .unwrap();
            extension.mine().unwrap();
            node.reset_validation_cost();
            let outcome = process_incoming_block(
                &node.inner,
                extension.clone(),
                Some(current_unix_time_secs()),
            )
            .await
            .unwrap();
            assert!(outcome.reorganized);
            assert_eq!(node.snapshot().await.best_hash, extension.hash());
            let cost = node.validation_cost();
            assert_eq!(
                cost.copied_history_blocks, 0,
                "a journal-covered reorg must not materialize the shared Genesis-to-tip prefix"
            );
            assert_eq!(
                cost.persist_transactions, 1,
                "the shallow reorg is one durable transaction before installation"
            );

            node.shutdown_and_wait().await;
            drop(node);
            let reopened = start_fast_validation_node(policy, Some(directory.clone()), 8_122).await;
            assert_eq!(reopened.snapshot().await.height, 2);
            assert_eq!(reopened.snapshot().await.best_hash, extension.hash());
            reopened.shutdown_and_wait().await;
            drop(reopened);
            fs::remove_dir_all(directory).unwrap();
        });
    }

    #[test]
    fn concurrent_installer_waits_for_snapshot_without_copy_on_write() {
        runtime().block_on(async {
            let policy = DevnetPolicy {
                max_block_validation_jobs: 2,
                ..DevnetPolicy::default()
            };
            let node = start_fast_validation_node(policy, None, 8_121).await;
            let slow = next_valid_block(&node, 0x84).await;
            let fast = next_valid_block(&node, 0x85).await;
            let gates_before = node.test_block_validation_gates_entered();
            let release = node.install_test_block_validation_gate();
            node.reset_validation_cost();
            let slow_task = {
                let inner = node.inner.clone();
                tokio::spawn(async move {
                    process_incoming_block(&inner, slow, Some(current_unix_time_secs())).await
                })
            };
            timeout(Duration::from_secs(5), async {
                while node.test_block_validation_gates_entered() == gates_before {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .expect("slow validation did not park with its snapshot");
            let fast_task = {
                let inner = node.inner.clone();
                tokio::spawn(async move {
                    process_incoming_block(&inner, fast, Some(current_unix_time_secs())).await
                })
            };
            timeout(Duration::from_secs(5), async {
                while node.validation_cost().install_attempts == 0 {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .expect("fast validation did not reach installation");
            let waiting = node.validation_cost();
            assert_eq!(waiting.state_mutations, 0);
            assert_eq!(waiting.whole_state_clones, 0);

            release.send(()).expect("slow validation remained parked");
            slow_task.await.unwrap().unwrap();
            fast_task.await.unwrap().unwrap();
            let cost = node.validation_cost();
            assert_eq!(cost.whole_state_clones, 0);
            assert_eq!(cost.state_mutation_max_owners, 1);
            assert_eq!(cost.worker_orphan_bytes, 0);
            assert_eq!(cost.stale_revision_retries, 1);
            node.shutdown();
        });
    }

    /// R3: the durable commit runs with the authoritative state mutex released.
    /// A committed acceptance parked before installation must therefore leave
    /// read-only state access fully responsive; the R2 architecture held the
    /// mutex for the whole redb transaction.
    #[test]
    fn read_only_state_access_stays_responsive_while_a_commit_is_parked() {
        runtime().block_on(async {
            let directory =
                std::env::temp_dir().join(format!("gensye-r3-responsive-{}", monotonic_nonce()));
            let policy = DevnetPolicy::default();
            let node =
                start_fast_validation_node(policy.clone(), Some(directory.clone()), 8_811).await;
            let block = next_valid_block(&node, 0x91).await;
            let committed_tip = block.hash();
            let gates_before = node.test_commit_gates_entered();
            let release = node.install_test_commit_gate();
            let task = {
                let inner = node.inner.clone();
                tokio::spawn(async move {
                    process_incoming_block(&inner, block, Some(current_unix_time_secs())).await
                })
            };
            timeout(Duration::from_secs(5), async {
                while node.test_commit_gates_entered() == gates_before {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .expect("the durable commit did not park before installation");

            // The durable commit is complete but not installed yet. Read-only
            // state access must not wait for it, and the state mutex must be
            // immediately acquirable.
            for _ in 0..16 {
                let snapshot = timeout(Duration::from_secs(2), node.snapshot())
                    .await
                    .expect("read-only state access blocked on a parked commit");
                assert_eq!(
                    snapshot.height, 0,
                    "installation must not have happened yet"
                );
            }
            let state = timeout(Duration::from_secs(2), node.inner.state.lock())
                .await
                .expect("the state mutex stayed locked across the durable commit");
            assert_eq!(state.chain.height(), 0);
            assert_eq!(state.revision, 0);
            drop(state);

            release.send(()).expect("the commit gate was still parked");
            task.await.unwrap().unwrap();
            assert_eq!(node.snapshot().await.height, 1);
            assert_eq!(node.snapshot().await.best_hash, committed_tip);
            assert_eq!(node.validation_cost().persist_transactions, 1);
            node.shutdown_and_wait().await;
            drop(node);
            fs::remove_dir_all(directory).unwrap();
        });
    }

    /// R3: cancelling the initiating task after the durable commit but before
    /// installation must not abandon the committed block. The commit worker
    /// owns the transition, so memory always catches up with storage.
    #[test]
    fn cancellation_after_durable_commit_still_installs_the_committed_block() {
        runtime().block_on(async {
            let directory =
                std::env::temp_dir().join(format!("gensye-r3-cancel-commit-{}", monotonic_nonce()));
            let policy = DevnetPolicy::default();
            let node =
                start_fast_validation_node(policy.clone(), Some(directory.clone()), 8_821).await;
            let block = next_valid_block(&node, 0x92).await;
            let expected_tip = block.hash();
            let gates_before = node.test_commit_gates_entered();
            let release = node.install_test_commit_gate();
            let task = {
                let inner = node.inner.clone();
                tokio::spawn(async move {
                    process_incoming_block(&inner, block, Some(current_unix_time_secs())).await
                })
            };
            timeout(Duration::from_secs(5), async {
                while node.test_commit_gates_entered() == gates_before {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .expect("the durable commit did not park before installation");

            task.abort();
            assert!(task.await.unwrap_err().is_cancelled());
            release.send(()).expect("the commit gate was still parked");
            timeout(Duration::from_secs(10), async {
                while node.snapshot().await.height != 1 {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .expect("the committed block was abandoned after cancellation");
            assert_eq!(node.snapshot().await.best_hash, expected_tip);

            node.shutdown_and_wait().await;
            drop(node);
            let mut params = NetworkParams::devnet();
            params.pow_limit = Hash256::from_bytes([0xff; 32]);
            let (store, chain, _) = ChainStore::open(&directory, params, policy)
                .expect("the committed block must be reopenable after cancellation");
            assert_eq!(chain.tip().hash(), expected_tip);
            drop(store);
            fs::remove_dir_all(directory).unwrap();
        });
    }

    #[test]
    fn commit_worker_panics_before_commit_do_not_poison_safe_state() {
        runtime().block_on(async {
            for (offset, boundary) in [PANIC_BEFORE_COMMIT, PANIC_DURING_UNCOMMITTED]
                .into_iter()
                .enumerate()
            {
                let directory = std::env::temp_dir().join(format!(
                    "gensye-r41-precommit-panic-{offset}-{}",
                    monotonic_nonce()
                ));
                let node = start_fast_validation_node(
                    DevnetPolicy::default(),
                    Some(directory.clone()),
                    8_840 + offset as u64,
                )
                .await;
                node.inject_test_commit_panic(boundary);
                let block = next_valid_block(&node, 0xa0 + offset as u8).await;
                let result =
                    process_incoming_block(&node.inner, block, Some(current_unix_time_secs()))
                        .await;
                assert!(matches!(
                    result,
                    Err(NodeError::BlockValidationWorkerStopped)
                ));
                assert_eq!(
                    node.inner.write_safety.load(Ordering::Acquire),
                    WRITE_HEALTHY
                );

                let retry = next_valid_block(&node, 0xb0 + offset as u8).await;
                process_incoming_block(&node.inner, retry, Some(current_unix_time_secs()))
                    .await
                    .expect("a known pre-commit rollback remains writable");
                assert_eq!(node.snapshot().await.height, 1);
                node.shutdown_and_wait().await;
                drop(node);
                fs::remove_dir_all(directory).unwrap();
            }
        });
    }

    #[test]
    fn post_commit_panics_fail_stop_until_restart_recovers_durable_history() {
        runtime().block_on(async {
            for (offset, boundary) in [
                PANIC_AFTER_COMMIT,
                PANIC_DURING_CHECKPOINT,
                PANIC_BEFORE_INSTALL,
            ]
            .into_iter()
            .enumerate()
            {
                let directory = std::env::temp_dir().join(format!(
                    "gensye-r41-postcommit-panic-{offset}-{}",
                    monotonic_nonce()
                ));
                let policy = DevnetPolicy {
                    checkpoint_interval: 1,
                    ..DevnetPolicy::default()
                };
                let node = start_fast_validation_node(
                    policy.clone(),
                    Some(directory.clone()),
                    8_850 + offset as u64,
                )
                .await;
                let block = next_valid_block(&node, 0xc0 + offset as u8).await;
                let expected = block.hash();
                node.inject_test_commit_panic(boundary);
                let result =
                    process_incoming_block(&node.inner, block, Some(current_unix_time_secs()))
                        .await;
                assert!(matches!(
                    result,
                    Err(NodeError::BlockValidationWorkerStopped)
                ));
                assert_eq!(
                    node.inner.write_safety.load(Ordering::Acquire),
                    WRITE_POISONED
                );
                assert_eq!(node.snapshot().await.height, 0);

                let retry = next_valid_block(&node, 0xd0 + offset as u8).await;
                assert!(matches!(
                    process_incoming_block(&node.inner, retry, Some(current_unix_time_secs()))
                        .await,
                    Err(NodeError::StorageUnreconciled)
                ));
                node.shutdown_and_wait().await;
                drop(node);

                let reopened = start_fast_validation_node(
                    policy,
                    Some(directory.clone()),
                    8_860 + offset as u64,
                )
                .await;
                assert_eq!(reopened.snapshot().await.height, 1);
                assert_eq!(reopened.snapshot().await.best_hash, expected);
                reopened.shutdown_and_wait().await;
                drop(reopened);
                fs::remove_dir_all(directory).unwrap();
            }
        });
    }

    #[test]
    fn writers_waiting_before_poison_recheck_after_ownership() {
        runtime().block_on(async {
            let node = start_fast_validation_node(DevnetPolicy::default(), None, 8_870).await;
            let held = node.inner.state_ownership.clone().write_owned().await;
            let mut waiter = Box::pin(acquire_write_ownership(&node.inner));
            assert!(
                timeout(Duration::from_millis(25), &mut waiter)
                    .await
                    .is_err(),
                "the waiter must queue behind the held ownership permit"
            );

            poison_writes(&node.inner);
            drop(held);
            assert!(matches!(waiter.await, Err(NodeError::StorageUnreconciled)));
            node.shutdown_and_wait().await;
        });
    }

    /// R3: cancelling the initiator while its worker is still parked before any
    /// durable write must leave storage and memory consistent â€” either the
    /// transition completed entirely or it did not happen at all. A cancelled
    /// initiator must never leave a committed block uninstalled.
    #[test]
    fn cancelled_initiator_leaves_storage_and_memory_consistent() {
        runtime().block_on(async {
            let directory = std::env::temp_dir()
                .join(format!("gensye-r3-cancel-validation-{}", monotonic_nonce()));
            let policy = DevnetPolicy::default();
            let node =
                start_fast_validation_node(policy.clone(), Some(directory.clone()), 8_831).await;
            let block = next_valid_block(&node, 0x93).await;
            let gates_before = node.test_block_validation_gates_entered();
            let release = node.install_test_block_validation_gate();
            let task = {
                let inner = node.inner.clone();
                tokio::spawn(async move {
                    process_incoming_block(&inner, block, Some(current_unix_time_secs())).await
                })
            };
            timeout(Duration::from_secs(5), async {
                while node.test_block_validation_gates_entered() == gates_before {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .expect("the validation worker did not park");

            task.abort();
            assert!(task.await.unwrap_err().is_cancelled());
            release.send(()).expect("the validation worker was still parked");
            timeout(Duration::from_secs(5), async {
                while node.inner.block_validation_jobs.available_permits() == 0 {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .expect("the orphaned validation worker never finished");

            let height = node.snapshot().await.height;
            let persists = node.validation_cost().persist_transactions;
            assert!(
                matches!((height, persists), (1, 1) | (0, 0)),
                "cancelled initiator left storage and memory divergent: height={height} persists={persists}"
            );

            node.shutdown_and_wait().await;
            drop(node);
            let mut params = NetworkParams::devnet();
            params.pow_limit = Hash256::from_bytes([0xff; 32]);
            let (store, chain, _) = ChainStore::open(&directory, params, policy)
                .expect("the database must reopen after a cancelled initiator");
            assert_eq!(
                chain.height(),
                height,
                "restart-visible state must match the installed state"
            );
            drop(store);
            fs::remove_dir_all(directory).unwrap();
        });
    }

    /// R3: a slow durable write must not block read-only state access. The
    /// commit worker signals entry into the controlled slow-storage delay while
    /// holding exclusive snapshot ownership and no state mutex; snapshots taken
    /// inside that window must still complete promptly.
    #[test]
    fn slow_storage_does_not_block_read_only_state_access() {
        runtime().block_on(async {
            let directory =
                std::env::temp_dir().join(format!("gensye-r3-slow-storage-{}", monotonic_nonce()));
            let policy = DevnetPolicy::default();
            let node =
                start_fast_validation_node(policy.clone(), Some(directory.clone()), 8_841).await;
            node.set_test_persist_delay(Duration::from_millis(1_000));
            let block = next_valid_block(&node, 0x94).await;
            let task = {
                let inner = node.inner.clone();
                tokio::spawn(async move {
                    process_incoming_block(&inner, block, Some(current_unix_time_secs())).await
                })
            };
            timeout(Duration::from_secs(5), async {
                while node.test_persist_delays_entered() == 0 {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .expect("the commit worker never entered the slow durable section");

            // The slow durable write is now in flight. Read-only state access
            // must complete while the block is still not installed.
            for _ in 0..8 {
                let snapshot = timeout(Duration::from_millis(300), node.snapshot())
                    .await
                    .expect("read-only state access blocked on slow storage");
                assert_eq!(snapshot.height, 0, "installation must wait for the commit");
            }

            // Cancelling the initiator while the slow durable write is in
            // flight must not abandon it: the commit worker owns the
            // transition and completes both the commit and the installation.
            task.abort();
            assert!(task.await.unwrap_err().is_cancelled());
            timeout(Duration::from_secs(10), async {
                while node.snapshot().await.height != 1 {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .expect("the durable commit was abandoned by cancellation");
            assert_eq!(node.validation_cost().persist_transactions, 1);
            let expected_tip = node.snapshot().await.best_hash;

            node.shutdown_and_wait().await;
            drop(node);
            let mut params = NetworkParams::devnet();
            params.pow_limit = Hash256::from_bytes([0xff; 32]);
            let (store, chain, _) = ChainStore::open(&directory, params, policy)
                .expect("the database must reopen after the cancelled slow write");
            assert_eq!(chain.tip().hash(), expected_tip);
            drop(store);
            fs::remove_dir_all(directory).unwrap();
        });
    }

    /// Compares every consensus-owned and serving-state component that a
    /// shallow reorganization publishes with an independent full replay.
    fn assert_reorganization_matches_full_replay(state: &NodeState, replay: &Blockchain) {
        assert_eq!(
            state.chain.blocks(),
            replay.blocks(),
            "active history differs"
        );
        assert_eq!(
            state.chain.tip().hash(),
            replay.tip().hash(),
            "active tip differs"
        );
        assert_eq!(
            state.chain.cumulative_work(),
            replay.cumulative_work(),
            "cumulative work differs"
        );
        for height in 0..=replay.height() {
            assert_eq!(
                state.chain.cumulative_work_at(height),
                replay.cumulative_work_at(height),
                "derived work prefix differs at height {height}"
            );
        }
        // UtxoSet equality includes the complete unspent set, spent-outpoint
        // history, seen transaction-id history, and issued subsidy. Entries
        // retain coinbase heights, so maturity state is covered too.
        assert_eq!(state.chain.utxos(), replay.utxos(), "chainstate differs");
        assert_eq!(
            state.active_index.hashes,
            replay.blocks().iter().map(Block::hash).collect::<Vec<_>>(),
            "active serving index differs"
        );
        let expected_positions: BTreeMap<Hash256, usize> = replay
            .blocks()
            .iter()
            .enumerate()
            .map(|(position, block)| (block.hash(), position))
            .collect();
        assert_eq!(
            state.active_index.positions, expected_positions,
            "active serving positions differ"
        );
        let expected_transactions: BTreeMap<Hash256, (usize, usize)> = replay
            .blocks()
            .iter()
            .enumerate()
            .flat_map(|(position, block)| {
                block
                    .transactions
                    .iter()
                    .enumerate()
                    .map(move |(index, transaction)| (transaction.txid(), (position, index)))
            })
            .collect();
        assert_eq!(
            state.active_index.transactions, expected_transactions,
            "confirmed-transaction index differs"
        );
        assert_eq!(
            state.chain.reorg_journal_hashes(),
            replay.reorg_journal_hashes(),
            "bounded reorganization journal differs"
        );
        assert!(
            state.mempool.check_invariants(),
            "mempool invariants failed"
        );
    }

    /// Builds a heavier branch that detaches exactly `detach` active blocks.
    /// The final offered block is deliberately kept separate so its counters
    /// describe the selected reorganization path, not side-branch storage.
    async fn exact_depth_reorganization(detach: usize, restart_before_branch: bool, node_id: u64) {
        let directory = std::env::temp_dir().join(format!(
            "gensye-phase9c-depth-{detach}-{}",
            monotonic_nonce()
        ));
        let policy = DevnetPolicy {
            // The replacement branch ends at height 71. This exercises the
            // automatic publication path on the exact reorganization commit.
            checkpoint_interval: 71,
            ..DevnetPolicy::default()
        };
        let node =
            start_fast_validation_node(policy.clone(), Some(directory.clone()), node_id).await;
        node.mine(70, key1_public_key_hash()).await.unwrap();
        let active = {
            let state = node.inner.state.lock().await;
            state.chain.clone()
        };
        let ancestor_height = active.height() - detach as u64;
        let mut replay = Blockchain::validated_from_blocks(
            node.params().clone(),
            active.blocks()[..=ancestor_height as usize].to_vec(),
        )
        .unwrap();
        while replay.height() <= active.height() {
            replay
                .mine_to(PublicKeyHash::from_bytes([0x91; 20]))
                .unwrap();
        }
        let suffix = replay.blocks()[ancestor_height as usize + 1..].to_vec();

        // A restart rebuilds the bounded in-memory journal from active history.
        // The 65-block case therefore demonstrates the conservative fallback
        // after restart when the journal cannot cover the detached suffix.
        let node = if restart_before_branch {
            node.shutdown_and_wait().await;
            drop(node);
            start_fast_validation_node(policy.clone(), Some(directory.clone()), node_id + 1).await
        } else {
            node
        };
        {
            let state = node.inner.state.lock().await;
            assert_eq!(
                state.chain.undos_to_ancestor(ancestor_height).is_some(),
                detach <= MAX_INCREMENTAL_REORG_DEPTH,
                "journal availability must match the exact detached depth"
            );
        }
        let mut first_copied = 0_u64;
        for (index, block) in suffix.into_iter().enumerate() {
            if index == 0 {
                node.reset_validation_cost();
            }
            let outcome =
                process_incoming_block(&node.inner, block, Some(current_unix_time_secs()))
                    .await
                    .unwrap();
            if index == 0 {
                first_copied = node.validation_cost().copied_history_blocks;
            }
            if index + 1 == detach + 1 {
                assert!(outcome.reorganized, "final block must make branch heavier");
            }
        }
        let cost = node.validation_cost();
        if detach <= MAX_INCREMENTAL_REORG_DEPTH {
            assert_eq!(
                first_copied, 0,
                "{detach}-block reorg must take the reversible journal path"
            );
        } else {
            assert_eq!(
                first_copied, 0,
                "{detach}-block losing branch must be deferred without replay"
            );
            assert!(
                cost.copied_history_blocks > 0,
                "{detach}-block winning candidate must still receive full replay"
            );
        }
        {
            let state = node.inner.state.lock().await;
            assert_reorganization_matches_full_replay(&state, &replay);
            assert_eq!(state.mempool.len(), 0, "empty fixture pool changed");
        }
        let store = node.inner.store.clone().expect("durable checkpoint store");
        assert_eq!(store.checkpoint_height().unwrap(), Some(71));
        let checkpoint = store.read_checkpoint().unwrap().unwrap();
        let expected_journal = replay.reorg_journal_hashes();
        assert_eq!(
            checkpoint
                .journal
                .iter()
                .map(|(hash, _)| *hash)
                .collect::<Vec<_>>(),
            expected_journal,
            "automatic checkpoint retained detached ancestry"
        );
        drop(store);

        // The durable view must independently reproduce the same full replay.
        node.shutdown_and_wait().await;
        drop(node);
        let reopened =
            start_fast_validation_node(policy, Some(directory.clone()), node_id + 2).await;
        {
            let state = reopened.inner.state.lock().await;
            assert_reorganization_matches_full_replay(&state, &replay);
            assert_eq!(
                state.mempool.len(),
                0,
                "mempool is intentionally not durable"
            );
        }
        reopened.shutdown_and_wait().await;
        drop(reopened);
        fs::remove_dir_all(directory).unwrap();
    }

    const PHASE11J_ACTIVE_HEIGHT: u64 = 80;
    const PHASE11J_ANCESTOR: u64 = 5;

    /// Builds a validated competing branch from `ancestor` up to exactly
    /// `target_height`, returning the branch chain and its blocks.
    fn phase11j_branch(
        base: &Blockchain,
        target_height: u64,
        seed: u8,
    ) -> (Blockchain, Vec<Block>) {
        let mut branch = base.clone();
        let mut blocks = Vec::new();
        while branch.height() < target_height {
            blocks.push(
                branch
                    .mine_to(PublicKeyHash::from_bytes([seed; 20]))
                    .unwrap()
                    .clone(),
            );
        }
        (branch, blocks)
    }

    async fn phase11j_node(tag: &str, policy: DevnetPolicy, node_id: u64) -> (NodeHandle, PathBuf) {
        let directory =
            std::env::temp_dir().join(format!("gensye-phase11j-{tag}-{}", monotonic_nonce()));
        let node = start_fast_validation_node(policy, Some(directory.clone()), node_id).await;
        node.mine(PHASE11J_ACTIVE_HEIGHT, key1_public_key_hash())
            .await
            .unwrap();
        (node, directory)
    }

    async fn phase11j_active(node: &NodeHandle) -> Blockchain {
        let state = node.inner.state.lock().await;
        assert_eq!(state.chain.height(), PHASE11J_ACTIVE_HEIGHT);
        state.chain.clone()
    }

    fn phase11j_base(active: &Blockchain, params: &NetworkParams) -> Blockchain {
        Blockchain::validated_from_blocks(
            params.clone(),
            active.blocks()[..=PHASE11J_ANCESTOR as usize].to_vec(),
        )
        .expect("the active prefix must validate")
    }

    #[test]
    fn phase11j_sync_refills_the_download_window_of_a_retained_branch() {
        runtime().block_on(async {
            let policy = DevnetPolicy::default();
            let (local, directory) = phase11j_node("pull-window", policy.clone(), 11_071).await;
            let peer = start_fast_validation_node(policy, None, 11_072).await;
            let height = PHASE11J_ACTIVE_HEIGHT + 1;
            peer.mine(height, PublicKeyHash::from_bytes([0xa9; 20]))
                .await
                .unwrap();
            let previous = local.snapshot().await.best_hash;
            let expected = peer.snapshot().await.best_hash;
            assert_ne!(previous, expected);

            local.add_peer(peer.p2p_address()).await;
            wait_for_height(&local, height, Duration::from_secs(20)).await;
            assert_eq!(local.snapshot().await.best_hash, expected);
            local.shutdown_and_wait().await;
            peer.shutdown_and_wait().await;
            drop(local);
            fs::remove_dir_all(directory).unwrap();
        });
    }

    /// A losing deep branch with a signed competing spend must not replay or
    /// verify history. When it later exceeds active work, the whole branch must
    /// be fully validated and installed exactly.
    #[test]
    fn phase11j_deferred_deep_branch_does_not_replay_and_can_later_win() {
        runtime().block_on(async {
            let (node, directory) =
                phase11j_node("deferred", DevnetPolicy::default(), 11_001).await;
            let active = phase11j_active(&node).await;
            let base = phase11j_base(&active, node.params());
            // A signed spend of the shared height-1 coinbase makes the branch
            // transaction-bearing without spending on the active chain.
            let transaction = coinbase_spend(&node, 1, 10).await;
            let mut branch = base.clone();
            branch
                .submit_transaction(transaction)
                .expect("the shared coinbase spend must be valid on the branch");
            let first = branch
                .mine_to(PublicKeyHash::from_bytes([0x91; 20]))
                .unwrap()
                .clone();
            let mut blocks = vec![first];
            while branch.height() < active.height() {
                blocks.push(
                    branch
                        .mine_to(PublicKeyHash::from_bytes([0x91; 20]))
                        .unwrap()
                        .clone(),
                );
            }
            assert_eq!(branch.height(), active.height());
            assert_eq!(
                branch.cumulative_work(),
                active.cumulative_work(),
                "the fixture must reach exactly equal work before the final block"
            );
            let losing_count = blocks.len();

            node.reset_validation_cost();
            crate::crypto::reset_signature_verifications();
            for block in &blocks {
                let outcome = process_incoming_block(
                    &node.inner,
                    block.clone(),
                    Some(current_unix_time_secs()),
                )
                .await
                .expect("a header-valid losing block must be retained");
                assert!(outcome.accepted.is_empty());
                assert_eq!(outcome.deferred, vec![block.hash()]);
                assert!(!outcome.reorganized);
                assert_eq!(
                    node.validation_cost().copied_history_blocks,
                    0,
                    "a losing deep candidate must not replay history"
                );
                assert_eq!(
                    crate::crypto::signature_verifications(),
                    0,
                    "a losing deep candidate must not verify historical signatures"
                );
            }
            {
                let state = node.inner.state.lock().await;
                assert_eq!(state.chain.tip().hash(), active.tip().hash());
                assert_eq!(state.chain.height(), PHASE11J_ACTIVE_HEIGHT);
                assert_eq!(state.chain.cumulative_work(), active.cumulative_work());
                assert_eq!(state.deferred_branches.len(), losing_count);
                assert!(state.deferred_branches.total_bytes() > 0);
                assert!(
                    state.block_index.is_empty(),
                    "deferred candidates must not enter the served side index"
                );
            }

            let winning = branch
                .mine_to(PublicKeyHash::from_bytes([0x92; 20]))
                .unwrap()
                .clone();
            let outcome = process_incoming_block(
                &node.inner,
                winning.clone(),
                Some(current_unix_time_secs()),
            )
            .await
            .expect("a heavier fully valid branch must install");
            assert!(outcome.reorganized);
            assert_eq!(outcome.deferred.len(), 0);
            assert_eq!(
                outcome.accepted.len(),
                losing_count + 1,
                "the promoted lineage must be persisted as a whole"
            );
            assert!(
                node.validation_cost().copied_history_blocks > 0,
                "the winning candidate must receive full replay"
            );
            assert!(
                crate::crypto::signature_verifications() > 0,
                "the winning replay must verify the branch's signed spend"
            );
            {
                let state = node.inner.state.lock().await;
                assert_eq!(state.chain.blocks(), branch.blocks());
                assert_eq!(state.chain.utxos(), branch.utxos());
                assert_eq!(state.chain.cumulative_work(), branch.cumulative_work());
                assert_eq!(state.chain.tip().hash(), winning.hash());
                assert_eq!(state.deferred_branches.len(), 0);
            }

            node.shutdown_and_wait().await;
            drop(node);
            let reopened = start_fast_validation_node(
                DevnetPolicy::default(),
                Some(directory.clone()),
                11_002,
            )
            .await;
            let snapshot = reopened.snapshot().await;
            assert_eq!(snapshot.height, PHASE11J_ACTIVE_HEIGHT + 1);
            assert_eq!(snapshot.best_hash, winning.hash());
            assert_eq!(reopened.inner.state.lock().await.deferred_branches.len(), 0);
            reopened.shutdown_and_wait().await;
            drop(reopened);
            fs::remove_dir_all(directory).unwrap();
        });
    }

    /// Restart deterministically drops the non-durable deferred tier without
    /// changing canonical state, and the same branch can be reassembled and
    /// still overtake after restart.
    #[test]
    fn phase11j_restart_drops_deferred_state_and_branch_can_resume() {
        runtime().block_on(async {
            let (node, directory) = phase11j_node("restart", DevnetPolicy::default(), 11_011).await;
            let active = phase11j_active(&node).await;
            let base = phase11j_base(&active, node.params());
            let (branch, blocks) = phase11j_branch(&base, active.height(), 0x93);
            let winning = {
                let mut branch = branch.clone();
                branch
                    .mine_to(PublicKeyHash::from_bytes([0x94; 20]))
                    .unwrap()
                    .clone()
            };
            for block in blocks.iter().take(40) {
                let outcome = process_incoming_block(
                    &node.inner,
                    block.clone(),
                    Some(current_unix_time_secs()),
                )
                .await
                .unwrap();
                assert_eq!(outcome.deferred, vec![block.hash()]);
            }
            assert_eq!(node.inner.state.lock().await.deferred_branches.len(), 40);

            node.shutdown_and_wait().await;
            drop(node);
            let reopened = start_fast_validation_node(
                DevnetPolicy::default(),
                Some(directory.clone()),
                11_012,
            )
            .await;
            let snapshot = reopened.snapshot().await;
            assert_eq!(snapshot.height, PHASE11J_ACTIVE_HEIGHT);
            assert_eq!(snapshot.best_hash, active.tip().hash());
            assert_eq!(
                reopened.inner.state.lock().await.deferred_branches.len(),
                0,
                "restart must deterministically drop unvalidated deferred state"
            );

            let mut reorganized = false;
            for block in blocks.iter().chain(std::iter::once(&winning)) {
                let outcome = process_incoming_block(
                    &reopened.inner,
                    block.clone(),
                    Some(current_unix_time_secs()),
                )
                .await
                .unwrap();
                reorganized |= outcome.reorganized;
            }
            assert!(reorganized, "the reassembled deeper branch must win");
            let snapshot = reopened.snapshot().await;
            assert_eq!(snapshot.height, PHASE11J_ACTIVE_HEIGHT + 1);
            assert_eq!(snapshot.best_hash, winning.hash());
            reopened.shutdown_and_wait().await;
            drop(reopened);
            fs::remove_dir_all(directory).unwrap();
        });
    }

    /// The ASERT header-fact path must reproduce the full target rule at a
    /// deep fork: the shared activation anchor is derived from the active
    /// chain, losing extensions are contained, and the winning block installs.
    #[test]
    fn phase11j_asert_deep_branch_is_contained_and_can_win() {
        runtime().block_on(async {
            let mut params = NetworkParams::devnet();
            params.pow_limit = Hash256::from_bytes([0xff; 32]);
            params.asert_activation_height = Some(5);
            params.asert_half_life_secs = Some(600);
            params.difficulty_adjustment_window = 5;
            params.median_time_past_blocks = 3;
            let directory =
                std::env::temp_dir().join(format!("gensye-phase11j-asert-{}", monotonic_nonce()));
            let node = start_fast_validation_node_with_params(
                params,
                DevnetPolicy::default(),
                Some(directory.clone()),
                11_051,
            )
            .await;
            node.mine(PHASE11J_ACTIVE_HEIGHT, key1_public_key_hash())
                .await
                .unwrap();
            let active = phase11j_active(&node).await;
            let base = phase11j_base(&active, node.params());
            let (branch, blocks) = phase11j_branch(&base, active.height(), 0x9a);
            assert_eq!(branch.cumulative_work(), active.cumulative_work());

            node.reset_validation_cost();
            for block in &blocks {
                let outcome = process_incoming_block(
                    &node.inner,
                    block.clone(),
                    Some(current_unix_time_secs()),
                )
                .await
                .expect("the ASERT header facts must match the full target rule");
                assert_eq!(outcome.deferred, vec![block.hash()]);
                assert!(!outcome.reorganized);
            }
            assert_eq!(node.validation_cost().copied_history_blocks, 0);
            assert_eq!(node.snapshot().await.height, PHASE11J_ACTIVE_HEIGHT);

            let mut expected = branch.clone();
            let winning = expected
                .mine_to(PublicKeyHash::from_bytes([0x9b; 20]))
                .unwrap()
                .clone();
            let outcome = process_incoming_block(
                &node.inner,
                winning.clone(),
                Some(current_unix_time_secs()),
            )
            .await
            .unwrap();
            assert!(outcome.reorganized);
            let state = node.inner.state.lock().await;
            assert_eq!(state.chain.blocks(), expected.blocks());
            assert_eq!(state.chain.utxos(), expected.utxos());
            assert_eq!(state.chain.tip().hash(), winning.hash());
            drop(state);
            node.shutdown_and_wait().await;
            drop(node);
            fs::remove_dir_all(directory).unwrap();
        });
    }

    #[test]
    fn chronos_deferred_headers_cross_recovery_and_promote_on_branch_work() {
        runtime().block_on(async {
            let mut params = NetworkParams::devnet();
            params.pow_limit = Hash256::from_bytes([0x7f; 32]);
            params.asert_activation_height = Some(4);
            params.asert_half_life_secs = Some(21_600);
            params.median_time_past_blocks = 11;
            params.genesis_timestamp = current_unix_time_secs() - 1_000_000 - 32 * 600;
            params.genesis_nonce = None;
            params.asert_recovery = Some(crate::asert_recovery::RecoveryPlan {
                activation_height: 32,
                historical_time_offset_secs: 1_000_000,
                historical_time_ceiling_secs: None,
            });
            let directory =
                std::env::temp_dir().join(format!("gensye-chronos-headers-{}", monotonic_nonce()));
            let node = start_fast_validation_node_with_params(
                params.clone(),
                DevnetPolicy::default(),
                Some(directory.clone()),
                11_151,
            )
            .await;
            node.mine(PHASE11J_ACTIVE_HEIGHT, key1_public_key_hash())
                .await
                .unwrap();
            let active = phase11j_active(&node).await;
            let base = phase11j_base(&active, &params);
            let (mut branch, blocks) = phase11j_branch(&base, 45, 0xa6);
            node.reset_validation_cost();
            for block in blocks {
                let outcome = process_incoming_block(
                    &node.inner,
                    block.clone(),
                    Some(current_unix_time_secs()),
                )
                .await
                .unwrap();
                assert_eq!(outcome.deferred, vec![block.hash()]);
                assert!(!outcome.reorganized);
            }
            assert_eq!(node.validation_cost().copied_history_blocks, 0);
            while branch.cumulative_work() <= active.cumulative_work() {
                let block = branch
                    .mine_to(PublicKeyHash::from_bytes([0xa6; 20]))
                    .unwrap()
                    .clone();
                process_incoming_block(&node.inner, block, Some(current_unix_time_secs()))
                    .await
                    .unwrap();
                assert!(branch.height() < 150);
            }
            {
                let state = node.inner.state.lock().await;
                assert_eq!(state.chain.blocks(), branch.blocks());
                assert_eq!(state.chain.utxos(), branch.utxos());
                assert_eq!(state.chain.cumulative_work(), branch.cumulative_work());
            }
            node.shutdown_and_wait().await;
            drop(node);
            let reopened = start_fast_validation_node_with_params(
                params,
                DevnetPolicy::default(),
                Some(directory.clone()),
                11_152,
            )
            .await;
            assert_eq!(reopened.snapshot().await.best_hash, branch.tip().hash());
            reopened.shutdown_and_wait().await;
            drop(reopened);
            fs::remove_dir_all(directory).unwrap();
        });
    }

    #[test]
    fn chronos_ii_deferred_headers_cross_both_boundaries_and_promote_on_branch_work() {
        runtime().block_on(async {
            let mut params = NetworkParams::devnet();
            params.pow_limit = Hash256::from_bytes([0x7f; 32]);
            params.asert_activation_height = Some(4);
            params.asert_half_life_secs = Some(21_600);
            params.median_time_past_blocks = 11;
            params.genesis_timestamp = current_unix_time_secs() - 1_000_000 - 32 * 600;
            params.genesis_nonce = None;
            params.asert_recovery = Some(crate::asert_recovery::RecoveryPlan {
                activation_height: 32,
                historical_time_offset_secs: 1_000_000,
                historical_time_ceiling_secs: None,
            });
            params.asert_history_recovery = Some(crate::history_recovery::HistoryRecoveryPlan { activation_height: 48 });
            let directory =
                std::env::temp_dir().join(format!("gensye-chronos-ii-headers-{}", monotonic_nonce()));
            let node = start_fast_validation_node_with_params(
                params.clone(),
                DevnetPolicy::default(),
                Some(directory.clone()),
                11_251,
            )
            .await;
            node.mine(PHASE11J_ACTIVE_HEIGHT, key1_public_key_hash())
                .await
                .unwrap();
            let active = phase11j_active(&node).await;
            let base = phase11j_base(&active, &params);
            let (mut branch, blocks) = phase11j_branch(&base, 45, 0xa6);
            node.reset_validation_cost();
            for block in blocks {
                let outcome = process_incoming_block(
                    &node.inner,
                    block.clone(),
                    Some(current_unix_time_secs()),
                )
                .await
                .unwrap();
                assert_eq!(outcome.deferred, vec![block.hash()]);
                assert!(!outcome.reorganized);
            }
            assert_eq!(node.validation_cost().copied_history_blocks, 0);
            while branch.cumulative_work() <= active.cumulative_work() {
                let block = branch
                    .mine_to(PublicKeyHash::from_bytes([0xa6; 20]))
                    .unwrap()
                    .clone();
                process_incoming_block(&node.inner, block, Some(current_unix_time_secs()))
                    .await
                    .unwrap();
                assert!(branch.height() < 150);
            }
            {
                let state = node.inner.state.lock().await;
                assert_eq!(state.chain.blocks(), branch.blocks());
                assert_eq!(state.chain.utxos(), branch.utxos());
                assert_eq!(state.chain.cumulative_work(), branch.cumulative_work());
            }
            node.shutdown_and_wait().await;
            drop(node);
            let reopened = start_fast_validation_node_with_params(
                params,
                DevnetPolicy::default(),
                Some(directory.clone()),
                11_252,
            )
            .await;
            assert_eq!(reopened.snapshot().await.best_hash, branch.tip().hash());
            reopened.shutdown_and_wait().await;
            drop(reopened);
            fs::remove_dir_all(directory).unwrap();
        });
    }

    /// Invalid targets and invalid bodies can be retained only as bounded
    /// candidates; neither can become canonical, and a later valid block on
    /// the same lineage still can.
    #[test]
    fn phase11j_invalid_header_or_body_cannot_gain_canonical_authority() {
        runtime().block_on(async {
            let (node, directory) = phase11j_node("invalid", DevnetPolicy::default(), 11_021).await;
            let active = phase11j_active(&node).await;
            let parent = active.blocks()[PHASE11J_ANCESTOR as usize].clone();
            let coinbase = Transaction::coinbase(
                PHASE11J_ANCESTOR + 1,
                Amount::from_base_units(1),
                b"phase11j-invalid-target".to_vec(),
                b"",
            );
            let mut wrong_target = Block::new(
                PHASE11J_ANCESTOR + 1,
                parent.hash(),
                parent.header.timestamp + 1,
                Hash256::from_bytes([0x7f; 32]),
                vec![coinbase],
            );
            wrong_target.mine().unwrap();
            let error =
                process_incoming_block(&node.inner, wrong_target, Some(current_unix_time_secs()))
                    .await
                    .unwrap_err();
            assert!(matches!(
                error,
                NodeError::Consensus(ConsensusError::UnexpectedTarget)
            ));
            assert_eq!(node.snapshot().await.height, PHASE11J_ACTIVE_HEIGHT);
            assert_eq!(node.inner.state.lock().await.deferred_branches.len(), 0);

            let base = phase11j_base(&active, node.params());
            let (branch, blocks) = phase11j_branch(&base, active.height(), 0x95);
            for block in &blocks {
                process_incoming_block(&node.inner, block.clone(), Some(current_unix_time_secs()))
                    .await
                    .unwrap();
            }
            let valid_winning = {
                let mut branch = branch.clone();
                branch
                    .mine_to(PublicKeyHash::from_bytes([0x96; 20]))
                    .unwrap()
                    .clone()
            };
            let mut tampered = valid_winning.clone();
            tampered.transactions[0].outputs[0].value = Amount::from_base_units(u64::MAX);
            tampered.header.merkle_root = crate::merkle_root(&tampered.transactions);
            tampered.header.nonce = 0;
            tampered.mine().unwrap();
            let error =
                process_incoming_block(&node.inner, tampered, Some(current_unix_time_secs()))
                    .await
                    .unwrap_err();
            assert!(matches!(error, NodeError::Consensus(_)));
            {
                let state = node.inner.state.lock().await;
                assert_eq!(state.chain.height(), PHASE11J_ACTIVE_HEIGHT);
                assert_eq!(state.chain.tip().hash(), active.tip().hash());
                assert_eq!(state.deferred_branches.len(), blocks.len());
            }

            let outcome = process_incoming_block(
                &node.inner,
                valid_winning.clone(),
                Some(current_unix_time_secs()),
            )
            .await
            .unwrap();
            assert!(outcome.reorganized);
            assert_eq!(node.snapshot().await.best_hash, valid_winning.hash());
            node.shutdown_and_wait().await;
            drop(node);
            fs::remove_dir_all(directory).unwrap();
        });
    }

    /// Mining RPC must not describe a header-only deep candidate as a fully
    /// validated and durable side block.
    #[test]
    fn external_submission_reports_deferred_candidate_truthfully() {
        runtime().block_on(async {
            let (node, directory) =
                phase11j_node("external-deferred", DevnetPolicy::default(), 11_061).await;
            let active = phase11j_active(&node).await;
            let base = phase11j_base(&active, node.params());
            let (_, blocks) = phase11j_branch(&base, active.height(), 0xa1);
            let candidate = blocks[0].clone();

            let result = node.submit_external_block(candidate.clone()).await.unwrap();
            assert_eq!(result.status, "deferred");
            assert_eq!(result.hash, candidate.hash());
            assert_eq!(result.active_tip, active.tip().hash());
            assert!(!result.stale_tip);
            assert!(node.get_block(candidate.hash()).await.is_none());
            assert!(node.inner.state.lock().await.block_index.is_empty());

            node.shutdown_and_wait().await;
            drop(node);
            fs::remove_dir_all(directory).unwrap();
        });
    }

    /// A child that arrives before a deferred parent must be resolved through
    /// the same deferred tier once the parent is retained, not rejected.
    #[test]
    fn phase11j_orphan_child_of_deferred_parent_is_resolved() {
        runtime().block_on(async {
            let (node, directory) = phase11j_node("orphan", DevnetPolicy::default(), 11_041).await;
            let active = phase11j_active(&node).await;
            let base = phase11j_base(&active, node.params());
            let (_, blocks) = phase11j_branch(&base, active.height(), 0x99);

            let child = process_incoming_block(
                &node.inner,
                blocks[1].clone(),
                Some(current_unix_time_secs()),
            )
            .await
            .unwrap();
            assert_eq!(child.missing_parents, vec![blocks[0].hash()]);
            assert!(child.deferred.is_empty());

            let parent = process_incoming_block(
                &node.inner,
                blocks[0].clone(),
                Some(current_unix_time_secs()),
            )
            .await
            .unwrap();
            assert_eq!(parent.deferred, vec![blocks[0].hash(), blocks[1].hash()]);
            assert_eq!(node.inner.state.lock().await.deferred_branches.len(), 2);
            assert!(
                !node
                    .inner
                    .state
                    .lock()
                    .await
                    .orphans
                    .contains_key(&blocks[1].hash())
            );

            node.shutdown_and_wait().await;
            drop(node);
            fs::remove_dir_all(directory).unwrap();
        });
    }

    async fn phase11k_side_blocks(
        node: &NodeHandle,
        ancestor: u64,
        count: u64,
        seed: u8,
    ) -> Vec<Block> {
        let active = phase11j_active(node).await;
        let base = Blockchain::validated_from_blocks(
            node.params().clone(),
            active.blocks()[..=ancestor as usize].to_vec(),
        )
        .expect("the active prefix must validate");
        phase11j_branch(&base, ancestor + count, seed).1
    }

    /// A store-backed node keeps only side membership in memory. The body must
    /// be retrievable from authenticated storage after the cache is cold.
    #[test]
    fn phase11k_store_backed_side_body_is_archived_not_resident() {
        runtime().block_on(async {
            let (node, directory) =
                phase11j_node("phase11k-archive", DevnetPolicy::default(), 11_101).await;
            let blocks = phase11k_side_blocks(&node, 75, 1, 0xd1).await;
            let side = blocks[0].clone();
            let outcome =
                process_incoming_block(&node.inner, side.clone(), Some(current_unix_time_secs()))
                    .await
                    .unwrap();
            assert_eq!(outcome.accepted, vec![side.hash()]);
            {
                let state = node.inner.state.lock().await;
                assert!(state.block_index.contains_key(&side.hash()));
                assert!(state.block_index.resident_block(&side.hash()).is_none());
                assert!(state.known_block(&side.hash()).is_none());
            }
            let stored = node
                .inner
                .store
                .as_ref()
                .expect("a store-backed node")
                .read_block(side.hash())
                .unwrap()
                .expect("the side body must be durable");
            assert_eq!(stored, side);
            assert_eq!(node.get_block(side.hash()).await, Some(side));
            let message = getdata_message(
                &node.inner,
                &InventoryItem {
                    kind: InventoryKind::Block,
                    hash: blocks[0].hash(),
                },
            )
            .await
            .unwrap()
            .expect("archived side block must be served");
            assert!(matches!(message, Message::Block(block) if block == blocks[0]));
            node.shutdown_and_wait().await;
            drop(node);
            fs::remove_dir_all(directory).unwrap();
        });
    }

    /// Cache eviction changes only where the next copy comes from, never the
    /// served body.
    #[test]
    fn phase11k_side_body_cache_is_bounded_and_eviction_is_transparent() {
        runtime().block_on(async {
            let policy = DevnetPolicy {
                max_side_body_cache_bytes: 300,
                ..DevnetPolicy::default()
            };
            let (node, directory) = phase11j_node("phase11k-cache", policy.clone(), 11_102).await;
            let first = phase11k_side_blocks(&node, 74, 1, 0xd2).await.remove(0);
            let second = phase11k_side_blocks(&node, 75, 1, 0xd3).await.remove(0);
            for block in [&first, &second] {
                process_incoming_block(&node.inner, block.clone(), Some(current_unix_time_secs()))
                    .await
                    .unwrap();
            }
            assert_eq!(node.get_block(first.hash()).await, Some(first.clone()));
            assert_eq!(node.get_block(second.hash()).await, Some(second.clone()));
            {
                let cache = &node.inner.side_body_cache;
                assert!(cache.bytes() <= policy.max_side_body_cache_bytes);
                assert_eq!(cache.len(), 1, "the cache must evict to its byte bound");
            }
            assert_eq!(node.get_block(first.hash()).await, Some(first));
            assert_eq!(node.get_block(second.hash()).await, Some(second));
            node.shutdown_and_wait().await;
            drop(node);
            fs::remove_dir_all(directory).unwrap();
        });
    }

    /// The historical public transaction lookup covered every retained side
    /// body. Phase 11K removed permanent decoded-body ownership, so the lookup
    /// must use the durable location index when the bounded cache is cold.
    #[test]
    fn phase11k_side_transaction_lookup_survives_cache_miss_and_restart() {
        runtime().block_on(async {
            // A one-byte body bound guarantees the body is never cached, so
            // every lookup below takes the cold archival path.
            let policy = DevnetPolicy {
                max_side_body_cache_bytes: 1,
                ..DevnetPolicy::default()
            };
            let (node, directory) =
                phase11j_node("phase11k-tx-lookup", policy.clone(), 11_107).await;
            let active = phase11j_active(&node).await;
            // Fork five blocks below the tip: the branch is shallow enough for
            // full contextual validation and is retained as a durable side
            // block, unlike a deep deferred candidate.
            let base = Blockchain::validated_from_blocks(
                node.params().clone(),
                active.blocks()[..=75].to_vec(),
            )
            .expect("the active prefix must validate");
            let transaction = coinbase_spend(&node, 1, 10).await;
            let mut branch = base.clone();
            branch
                .submit_transaction(transaction.clone())
                .expect("the shared coinbase spend must be valid on the branch");
            let side = branch
                .mine_to(PublicKeyHash::from_bytes([0x98; 20]))
                .unwrap()
                .clone();
            assert!(
                side.transactions
                    .iter()
                    .any(|candidate| candidate.txid() == transaction.txid())
            );
            assert!(node.get_transaction(transaction.txid()).await.is_none());
            process_incoming_block(&node.inner, side.clone(), Some(current_unix_time_secs()))
                .await
                .unwrap();
            assert!(
                node.inner
                    .side_body_cache
                    .transaction_block(&transaction.txid())
                    .is_none(),
                "the fixture must exercise the durable index, not the hot cache"
            );
            assert_eq!(
                node.get_transaction(transaction.txid()).await,
                Some(transaction.clone())
            );
            let message = getdata_message(
                &node.inner,
                &InventoryItem {
                    kind: InventoryKind::Transaction,
                    hash: transaction.txid(),
                },
            )
            .await
            .unwrap()
            .expect("a retained side transaction must be served");
            assert!(matches!(message, Message::Transaction(served) if served == transaction));

            node.shutdown_and_wait().await;
            drop(node);
            let reopened =
                start_fast_validation_node(policy, Some(directory.clone()), 11_108).await;
            assert_eq!(
                reopened.get_transaction(transaction.txid()).await,
                Some(transaction)
            );
            reopened.shutdown_and_wait().await;
            drop(reopened);
            fs::remove_dir_all(directory).unwrap();
        });
    }

    /// Restart rebuilds side membership from durable keys and leaves bodies on
    /// disk until a request needs one.
    #[test]
    fn phase11k_restart_reconstructs_side_membership_without_bodies() {
        runtime().block_on(async {
            let policy = DevnetPolicy::default();
            let (node, directory) = phase11j_node("phase11k-restart", policy.clone(), 11_103).await;
            let side = phase11k_side_blocks(&node, 75, 1, 0xd4).await.remove(0);
            process_incoming_block(&node.inner, side.clone(), Some(current_unix_time_secs()))
                .await
                .unwrap();
            node.shutdown_and_wait().await;
            drop(node);
            let reopened =
                start_fast_validation_node(policy, Some(directory.clone()), 11_104).await;
            {
                let state = reopened.inner.state.lock().await;
                assert!(state.block_index.contains_key(&side.hash()));
                assert!(state.block_index.resident_block(&side.hash()).is_none());
            }
            assert_eq!(reopened.get_block(side.hash()).await, Some(side));
            reopened.shutdown_and_wait().await;
            drop(reopened);
            fs::remove_dir_all(directory).unwrap();
        });
    }

    /// A corrupt archived body is never served or trusted as a parent.
    #[test]
    fn phase11k_corrupt_archived_side_body_fails_safely() {
        runtime().block_on(async {
            let policy = DevnetPolicy::default();
            let (node, directory) = phase11j_node("phase11k-corrupt", policy.clone(), 11_105).await;
            let mut blocks = phase11k_side_blocks(&node, 75, 2, 0xd5).await;
            let child = blocks.pop().expect("two-block side branch");
            let parent = blocks.pop().expect("two-block side branch");
            process_incoming_block(&node.inner, parent.clone(), Some(current_unix_time_secs()))
                .await
                .unwrap();
            node.shutdown_and_wait().await;
            drop(node);

            let db = redb::Database::open(directory.join("gensye.redb")).unwrap();
            let write = db.begin_write().unwrap();
            {
                let mut table = write
                    .open_table(redb::TableDefinition::<&str, &[u8]>::new("blocks"))
                    .unwrap();
                let wrong = encode_block(&child);
                table
                    .insert(parent.hash().to_hex().as_str(), wrong.as_slice())
                    .unwrap();
            }
            write.commit().unwrap();
            drop(db);

            let reopened =
                start_fast_validation_node(policy, Some(directory.clone()), 11_106).await;
            assert_eq!(reopened.get_block(parent.hash()).await, None);
            let before = reopened.snapshot().await;
            let error =
                process_incoming_block(&reopened.inner, child, Some(current_unix_time_secs()))
                    .await
                    .unwrap_err();
            assert!(matches!(
                error,
                NodeError::Store(_) | NodeError::Consensus(_)
            ));
            let after = reopened.snapshot().await;
            assert_eq!(after.height, before.height);
            assert_eq!(after.best_hash, before.best_hash);
            reopened.shutdown_and_wait().await;
            drop(reopened);
            fs::remove_dir_all(directory).unwrap();
        });
    }

    /// A missing archived body is a local archival fault, not a peer fault, and
    /// cannot be used as a trusted parent.
    #[test]
    fn phase11k_missing_archived_side_body_fails_safely() {
        runtime().block_on(async {
            let policy = DevnetPolicy::default();
            let (node, directory) = phase11j_node("phase11k-missing", policy.clone(), 11_108).await;
            let mut blocks = phase11k_side_blocks(&node, 75, 2, 0xd7).await;
            let child = blocks.pop().expect("two-block side branch");
            let parent = blocks.pop().expect("two-block side branch");
            process_incoming_block(&node.inner, parent.clone(), Some(current_unix_time_secs()))
                .await
                .unwrap();
            node.shutdown_and_wait().await;
            drop(node);

            let db = redb::Database::open(directory.join("gensye.redb")).unwrap();
            let write = db.begin_write().unwrap();
            {
                let mut table = write
                    .open_table(redb::TableDefinition::<&str, &[u8]>::new("blocks"))
                    .unwrap();
                table.remove(parent.hash().to_hex().as_str()).unwrap();
            }
            write.commit().unwrap();
            drop(db);

            let reopened =
                start_fast_validation_node(policy, Some(directory.clone()), 11_109).await;
            assert_eq!(reopened.get_block(parent.hash()).await, None);
            let before = reopened.snapshot().await;
            let outcome =
                process_incoming_block(&reopened.inner, child, Some(current_unix_time_secs()))
                    .await
                    .unwrap();
            assert_eq!(outcome.missing_parents, vec![parent.hash()]);
            assert!(outcome.accepted.is_empty());
            assert!(!outcome.reorganized);
            let after = reopened.snapshot().await;
            assert_eq!(after.height, before.height);
            assert_eq!(after.best_hash, before.best_hash);
            reopened.shutdown_and_wait().await;
            drop(reopened);
            fs::remove_dir_all(directory).unwrap();
        });
    }

    /// A supported storeless node has no durable owner and must retain bodies.
    #[test]
    fn phase11k_storeless_side_bodies_remain_resident() {
        runtime().block_on(async {
            let node = start_fast_validation_node(DevnetPolicy::default(), None, 11_107).await;
            node.mine(PHASE11J_ACTIVE_HEIGHT, key1_public_key_hash())
                .await
                .unwrap();
            let side = phase11k_side_blocks(&node, 75, 1, 0xd6).await.remove(0);
            process_incoming_block(&node.inner, side.clone(), Some(current_unix_time_secs()))
                .await
                .unwrap();
            {
                let state = node.inner.state.lock().await;
                assert!(state.block_index.contains_key(&side.hash()));
                assert!(state.block_index.resident_block(&side.hash()).is_some());
                assert!(state.known_block(&side.hash()).is_some());
            }
            assert_eq!(node.get_block(side.hash()).await, Some(side));
            node.shutdown_and_wait().await;
            drop(node);
        });
    }

    /// The deferred tier is bounded by whole lineages, so eviction can never
    /// leave a retained candidate with a missing parent.
    #[test]
    fn phase11j_deferred_tier_is_bounded_and_evicts_whole_lineages() {
        runtime().block_on(async {
            let policy = DevnetPolicy {
                max_deferred_branch_blocks: 4,
                ..DevnetPolicy::default()
            };
            let (node, directory) = phase11j_node("bounded", policy, 11_031).await;
            let active = phase11j_active(&node).await;
            let base = phase11j_base(&active, node.params());
            let (_, lineage_a) = phase11j_branch(&base, PHASE11J_ANCESTOR + 5, 0x97);
            for block in lineage_a.iter().take(4) {
                process_incoming_block(&node.inner, block.clone(), Some(current_unix_time_secs()))
                    .await
                    .unwrap();
            }
            {
                let state = node.inner.state.lock().await;
                assert_eq!(state.deferred_branches.len(), 4);
                assert!(state.deferred_branches.total_bytes() > 0);
            }
            // A fifth block on the only lineage cannot be retained: evicting
            // that lineage would destroy the new block's ancestry.
            process_incoming_block(
                &node.inner,
                lineage_a[4].clone(),
                Some(current_unix_time_secs()),
            )
            .await
            .unwrap();
            {
                let state = node.inner.state.lock().await;
                assert_eq!(state.deferred_branches.len(), 4);
                assert!(!state.deferred_branches.contains_key(&lineage_a[4].hash()));
            }
            // A different lineage evicts the whole older one.
            let (_, lineage_b) = phase11j_branch(&base, PHASE11J_ANCESTOR + 1, 0x98);
            process_incoming_block(
                &node.inner,
                lineage_b[0].clone(),
                Some(current_unix_time_secs()),
            )
            .await
            .unwrap();
            {
                let state = node.inner.state.lock().await;
                assert_eq!(state.deferred_branches.len(), 1);
                assert!(state.deferred_branches.contains_key(&lineage_b[0].hash()));
                for block in &lineage_a {
                    assert!(!state.deferred_branches.contains_key(&block.hash()));
                }
            }
            node.shutdown_and_wait().await;
            drop(node);
            fs::remove_dir_all(directory).unwrap();
        });
    }

    #[cfg(feature = "r42-shadow")]
    #[test]
    #[allow(clippy::await_holding_lock)] // Process-wide environment authorization must span startup.
    fn r42_shadow_activation_rejects_mainnet_preflight_and_isolates_recovery_failure() {
        runtime().block_on(async {
            let _environment = shadow_environment_guard();
            let _authorization = ShadowRuntimeAuthorization::enable();

            let mainnet_directory = std::env::temp_dir()
                .join(format!("gensye-r42-mainnet-rejected-{}", monotonic_nonce()));
            let mainnet_params = NetworkParams::mainnet_candidate();
            let rejected = start_node(shadow_test_config(NodeConfig {
                p2p_listen: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
                peers: Vec::new(),
                params: mainnet_params.clone(),
                policy: DevnetPolicy {
                    max_block_transactions: mainnet_params.max_block_transactions,
                    allow_private_peer_addresses: false,
                    ..DevnetPolicy::default()
                },
                node_id: Some(42_001),
                data_dir: Some(mainnet_directory.clone()),
                mining_enabled: false,
                ..NodeConfig::default()
            }))
            .await;
            assert!(matches!(rejected, Err(NodeError::Shadow(_))));
            assert!(
                !mainnet_directory.exists(),
                "rejected MAINNET activation must not open canonical or shadow storage"
            );

            let failed_shadow_directory = std::env::temp_dir().join(format!(
                "gensye-r42-shadow-recovery-failure-{}",
                monotonic_nonce()
            ));
            fs::create_dir_all(&failed_shadow_directory).unwrap();
            fs::write(
                failed_shadow_directory.join("experimental-r42-shadow"),
                b"not a directory",
            )
            .unwrap();
            let node = start_fast_validation_node(
                DevnetPolicy::default(),
                Some(failed_shadow_directory.clone()),
                42_002,
            )
            .await;
            assert!(
                node.inner.shadow.lock().unwrap().is_none(),
                "shadow recovery failure must leave canonical node available"
            );
            node.mine(1, key1_public_key_hash()).await.unwrap();
            assert_eq!(node.snapshot().await.height, 1);
            node.shutdown_and_wait().await;
            drop(node);
            fs::remove_dir_all(failed_shadow_directory).unwrap();
        });
    }

    #[cfg(feature = "r42-shadow")]
    #[test]
    #[allow(clippy::await_holding_lock)] // Process-wide environment authorization must span startup.
    fn r42_shadow_rebuilds_after_a_depth_65_full_replay_reorganization() {
        runtime().block_on(async {
            let _environment = shadow_environment_guard();
            let _authorization = ShadowRuntimeAuthorization::enable();
            let directory = std::env::temp_dir().join(format!(
                "gensye-r42-shadow-full-replay-{}",
                monotonic_nonce()
            ));
            let node = start_fast_validation_node(
                DevnetPolicy::default(),
                Some(directory.clone()),
                42_010,
            )
            .await;
            node.mine(70, key1_public_key_hash()).await.unwrap();
            assert_shadow_matches_authority(&node).await;
            let active = {
                let state = node.inner.state.lock().await;
                state.chain.clone()
            };
            let ancestor = 5_usize;
            let mut replacement = Blockchain::validated_from_blocks(
                node.params().clone(),
                active.blocks()[..=ancestor].to_vec(),
            )
            .unwrap();
            while replacement.height() <= active.height() {
                replacement
                    .mine_to(PublicKeyHash::from_bytes([0x53; 20]))
                    .unwrap();
            }
            for block in replacement.blocks()[ancestor + 1..].iter().cloned() {
                process_incoming_block(&node.inner, block, Some(current_unix_time_secs()))
                    .await
                    .unwrap();
            }
            assert_shadow_matches_authority(&node).await;
            assert!(
                node.inner
                    .shadow
                    .lock()
                    .unwrap()
                    .as_ref()
                    .unwrap()
                    .metrics()
                    .rebuilds
                    >= 2,
                "startup and full-replay reorganization must each reconstruct"
            );
            node.shutdown_and_wait().await;
            drop(node);
            fs::remove_dir_all(directory).unwrap();
        });
    }

    /// Stage 2B integration matrix: every journal boundary is observed through
    /// the real post-install hook, audited against the complete authoritative
    /// spent and seen sets, and then audited again after a durable restart.
    #[cfg(feature = "r42-shadow")]
    #[test]
    #[allow(clippy::await_holding_lock)] // Process-wide runtime authorization spans all restarts.
    fn r42_shadow_reorganization_matrix_survives_restart_and_checkpoint_boundaries() {
        runtime().block_on(async {
            let _environment = shadow_environment_guard();
            let _authorization = ShadowRuntimeAuthorization::enable();

            for (offset, detach) in [2_usize, 6, 63, 64, 65].into_iter().enumerate() {
                let directory = std::env::temp_dir().join(format!(
                    "gensye-r42-shadow-matrix-{detach}-{}",
                    monotonic_nonce()
                ));
                let policy = DevnetPolicy {
                    // The deep cases replace history across the height-64
                    // checkpoint, exercising independent checkpoint and
                    // shadow recovery without making either authoritative.
                    checkpoint_interval: 32,
                    ..DevnetPolicy::default()
                };
                let node_id = 42_100 + offset as u64 * 10;
                let node =
                    start_fast_validation_node(policy.clone(), Some(directory.clone()), node_id)
                        .await;
                node.mine(70, key1_public_key_hash()).await.unwrap();
                assert_shadow_matches_authority(&node).await;

                let active = {
                    let state = node.inner.state.lock().await;
                    state.chain.clone()
                };
                // An equal-work side branch must be diagnostic-no-op: it is
                // retained as a candidate, but cannot publish a shadow root.
                let mut equal = Blockchain::validated_from_blocks(
                    node.params().clone(),
                    active.blocks()[..active.blocks().len() - 1].to_vec(),
                )
                .unwrap();
                equal
                    .mine_to(PublicKeyHash::from_bytes([0x41; 20]))
                    .unwrap();
                let equal_tip = equal.tip().hash();
                let outcome = process_incoming_block(
                    &node.inner,
                    equal.tip().clone(),
                    Some(current_unix_time_secs()),
                )
                .await
                .unwrap();
                assert!(
                    !outcome.reorganized,
                    "equal-work side branch selected unexpectedly"
                );
                assert_ne!(node.snapshot().await.best_hash, equal_tip);
                assert_shadow_matches_authority(&node).await;

                let ancestor = active.height() - detach as u64;
                let mut replacement = Blockchain::validated_from_blocks(
                    node.params().clone(),
                    active.blocks()[..=ancestor as usize].to_vec(),
                )
                .unwrap();
                while replacement.height() <= active.height() {
                    replacement
                        .mine_to(PublicKeyHash::from_bytes([0x50 + offset as u8; 20]))
                        .unwrap();
                }
                for block in replacement.blocks()[ancestor as usize + 1..]
                    .iter()
                    .cloned()
                {
                    process_incoming_block(&node.inner, block, Some(current_unix_time_secs()))
                        .await
                        .unwrap();
                }
                {
                    let state = node.inner.state.lock().await;
                    assert_reorganization_matches_full_replay(&state, &replacement);
                }
                assert_shadow_matches_authority(&node).await;
                let shadow = node.inner.shadow.lock().unwrap();
                let metrics = shadow.as_ref().unwrap().metrics();
                if detach == 65 {
                    assert!(
                        metrics.rebuilds >= 2,
                        "depth 65 must use installed-authority rebuild"
                    );
                } else {
                    assert!(
                        metrics.transitions > 0,
                        "journal-covered reorg must publish observations"
                    );
                }
                drop(shadow);
                let node = restart_and_assert_shadow(node, policy, &directory, node_id + 1).await;
                node.shutdown_and_wait().await;
                drop(node);
                fs::remove_dir_all(directory).unwrap();
            }
        });
    }

    /// A transaction-bearing detached branch must remove its spent-outpoint
    /// and transaction-id memberships; reattaching that formerly disconnected
    /// branch must restore both answers.  Each transition is independently
    /// audited and restart-checked by the actual node observer.
    #[cfg(feature = "r42-shadow")]
    #[test]
    #[allow(clippy::await_holding_lock)]
    fn r42_shadow_transaction_membership_tracks_detach_and_reattach() {
        runtime().block_on(async {
            let _environment = shadow_environment_guard();
            let _authorization = ShadowRuntimeAuthorization::enable();
            let directory = std::env::temp_dir().join(format!(
                "gensye-r42-shadow-transaction-membership-{}",
                monotonic_nonce()
            ));
            let policy = DevnetPolicy::default();
            let node =
                start_fast_validation_node(policy.clone(), Some(directory.clone()), 42_160).await;
            node.mine(4, key1_public_key_hash()).await.unwrap();
            let spend = coinbase_spend(&node, 1, 1_000).await;
            let transaction_id = spend.txid();
            node.submit_transaction(spend).await.unwrap();
            node.mine(1, key1_public_key_hash()).await.unwrap();
            let confirmed = {
                let state = node.inner.state.lock().await;
                state.chain.clone()
            };
            assert_shadow_matches_authority(&node).await;

            let mut replacement = Blockchain::validated_from_blocks(
                node.params().clone(),
                confirmed.blocks()[..=3].to_vec(),
            )
            .unwrap();
            while replacement.height() <= confirmed.height() {
                replacement
                    .mine_to(PublicKeyHash::from_bytes([0x61; 20]))
                    .unwrap();
            }
            for block in replacement.blocks()[4..].iter().cloned() {
                process_incoming_block(&node.inner, block, Some(current_unix_time_secs()))
                    .await
                    .unwrap();
            }
            {
                let state = node.inner.state.lock().await;
                assert!(!state.chain.utxos().has_seen_transaction(&transaction_id));
                assert_reorganization_matches_full_replay(&state, &replacement);
            }
            assert_shadow_matches_authority(&node).await;

            let mut reattached = confirmed.clone();
            while reattached.height() <= replacement.height() {
                reattached
                    .mine_to(PublicKeyHash::from_bytes([0x62; 20]))
                    .unwrap();
            }
            for block in reattached.blocks()[4..].iter().cloned() {
                process_incoming_block(&node.inner, block, Some(current_unix_time_secs()))
                    .await
                    .unwrap();
            }
            {
                let state = node.inner.state.lock().await;
                assert!(state.chain.utxos().has_seen_transaction(&transaction_id));
                assert_reorganization_matches_full_replay(&state, &reattached);
            }
            assert_shadow_matches_authority(&node).await;
            let node = restart_and_assert_shadow(node, policy, &directory, 42_161).await;
            node.shutdown_and_wait().await;
            drop(node);
            fs::remove_dir_all(directory).unwrap();
        });
    }

    /// Observer failure is an explicitly non-atomic boundary: canonical
    /// storage was committed first, the diagnostic state disables itself, and
    /// the next startup reconstructs from canonical authority.
    #[cfg(feature = "r42-shadow")]
    #[test]
    #[allow(clippy::await_holding_lock)]
    fn r42_shadow_observer_failure_isolates_committed_canonical_acceptance() {
        runtime().block_on(async {
            use crate::shadow_membership::{TestFailurePoint, inject_test_failure};

            let _environment = shadow_environment_guard();
            let _authorization = ShadowRuntimeAuthorization::enable();
            for (offset, point) in [
                TestFailurePoint::BeforePublication,
                TestFailurePoint::DuringExperimentalWrites,
                TestFailurePoint::BeforeExperimentalRootCommit,
                TestFailurePoint::AfterExperimentalCommit,
            ]
            .into_iter()
            .enumerate()
            {
                let directory = std::env::temp_dir().join(format!(
                    "gensye-r42-shadow-observer-failure-{offset}-{}",
                    monotonic_nonce()
                ));
                let policy = DevnetPolicy::default();
                let node = start_fast_validation_node(
                    policy.clone(),
                    Some(directory.clone()),
                    42_180 + offset as u64 * 10,
                )
                .await;
                inject_test_failure(point);
                node.mine(1, key1_public_key_hash()).await.unwrap();
                timeout(Duration::from_secs(5), async {
                    while node.inner.shadow.lock().unwrap().is_some() {
                        tokio::task::yield_now().await;
                    }
                })
                .await
                .expect("failed observer was not disabled");
                assert_eq!(
                    node.snapshot().await.height,
                    1,
                    "shadow failure rolled back canonical tip"
                );
                assert!(
                    node.inner.shadow.lock().unwrap().is_none(),
                    "failed verifier was not disabled"
                );
                node.mine(1, key1_public_key_hash()).await.unwrap();
                assert_eq!(
                    node.snapshot().await.height,
                    2,
                    "disabled verifier blocked canonical acceptance"
                );
                let node = restart_and_assert_shadow(
                    node,
                    policy,
                    &directory,
                    42_181 + offset as u64 * 10,
                )
                .await;
                node.shutdown_and_wait().await;
                drop(node);
                fs::remove_dir_all(directory).unwrap();
            }
        });
    }

    /// Recovery treats the experimental store as untrusted derived data.  A
    /// missing, stale, foreign, or malformed lineage rebuilds it; a corrupt
    /// redb file disables only observation and leaves the canonical node able
    /// to accept blocks until a clean experimental rebuild is possible.
    #[cfg(feature = "r42-shadow")]
    #[test]
    #[allow(clippy::await_holding_lock)]
    fn r42_shadow_recovery_detects_untrusted_experimental_state() {
        runtime().block_on(async {
            use crate::shadow_membership::{TestFailurePoint, inject_test_failure};

            let _environment = shadow_environment_guard();
            let _authorization = ShadowRuntimeAuthorization::enable();

            // A rebuild interrupted during startup leaves a normal canonical
            // node; the following startup reconstructs from its chainstate.
            let interrupted = std::env::temp_dir().join(format!(
                "gensye-r42-shadow-rebuild-interrupted-{}",
                monotonic_nonce()
            ));
            let policy = DevnetPolicy::default();
            inject_test_failure(TestFailurePoint::DuringRebuild);
            let node =
                start_fast_validation_node(policy.clone(), Some(interrupted.clone()), 42_220).await;
            assert!(node.inner.shadow.lock().unwrap().is_none());
            node.mine(1, key1_public_key_hash()).await.unwrap();
            let node = restart_and_assert_shadow(node, policy.clone(), &interrupted, 42_221).await;
            node.shutdown_and_wait().await;
            drop(node);
            fs::remove_dir_all(interrupted).unwrap();

            for (offset, mode) in [
                "missing-db",
                "stale-lineage",
                "foreign-lineage",
                "corrupt-lineage",
            ]
            .into_iter()
            .enumerate()
            {
                let directory = std::env::temp_dir().join(format!(
                    "gensye-r42-shadow-recovery-{mode}-{}",
                    monotonic_nonce()
                ));
                let node = start_fast_validation_node(
                    policy.clone(),
                    Some(directory.clone()),
                    42_230 + offset as u64 * 10,
                )
                .await;
                node.mine(2, key1_public_key_hash()).await.unwrap();
                node.shutdown_and_wait().await;
                drop(node);
                let experimental = directory.join("experimental-r42-shadow");
                let lineage = experimental.join("shadow-lineage-v1");
                match mode {
                    "missing-db" => fs::remove_file(experimental.join("membership.redb")).unwrap(),
                    "stale-lineage" => {
                        let text = fs::read_to_string(&lineage).unwrap();
                        fs::write(&lineage, text.replacen("height=2", "height=999", 1)).unwrap();
                    }
                    "foreign-lineage" => {
                        let text = fs::read_to_string(&lineage).unwrap();
                        fs::write(
                            &lineage,
                            text.replacen("network=devnet", "network=mainnet", 1),
                        )
                        .unwrap();
                    }
                    "corrupt-lineage" => fs::write(&lineage, "not=lineage=metadata\n").unwrap(),
                    _ => unreachable!(),
                }
                let node = start_fast_validation_node(
                    policy.clone(),
                    Some(directory.clone()),
                    42_231 + offset as u64 * 10,
                )
                .await;
                assert_shadow_enabled(&node);
                assert_shadow_matches_authority(&node).await;
                node.shutdown_and_wait().await;
                drop(node);
                fs::remove_dir_all(directory).unwrap();
            }

            let directory = std::env::temp_dir().join(format!(
                "gensye-r42-shadow-corrupt-store-{}",
                monotonic_nonce()
            ));
            let node =
                start_fast_validation_node(policy.clone(), Some(directory.clone()), 42_280).await;
            node.mine(2, key1_public_key_hash()).await.unwrap();
            node.shutdown_and_wait().await;
            drop(node);
            let experimental = directory.join("experimental-r42-shadow");
            fs::write(experimental.join("membership.redb"), b"not a redb database").unwrap();
            let node =
                start_fast_validation_node(policy.clone(), Some(directory.clone()), 42_281).await;
            assert!(node.inner.shadow.lock().unwrap().is_none());
            node.mine(1, key1_public_key_hash()).await.unwrap();
            assert_eq!(node.snapshot().await.height, 3);
            node.shutdown_and_wait().await;
            drop(node);
            fs::remove_file(experimental.join("membership.redb")).unwrap();
            let node = start_fast_validation_node(policy, Some(directory.clone()), 42_282).await;
            assert_shadow_enabled(&node);
            assert_shadow_matches_authority(&node).await;
            node.shutdown_and_wait().await;
            drop(node);
            fs::remove_dir_all(directory).unwrap();
        });
    }

    /// Two validation workers may race, but only the ownership holder may
    /// install and observe a generation.  Cancellation of the initiator is
    /// safe because the durable worker completes the canonical transition; the
    /// shadow hook runs only after that owned installation.
    #[cfg(feature = "r42-shadow")]
    #[test]
    #[allow(clippy::await_holding_lock)]
    fn r42_shadow_concurrent_validation_and_cancelled_initiator_remain_bounded() {
        runtime().block_on(async {
            let _environment = shadow_environment_guard();
            let _authorization = ShadowRuntimeAuthorization::enable();
            let directory = std::env::temp_dir().join(format!(
                "gensye-r42-shadow-concurrency-{}",
                monotonic_nonce()
            ));
            let policy = DevnetPolicy {
                max_block_validation_jobs: 2,
                ..DevnetPolicy::default()
            };
            let node =
                start_fast_validation_node(policy.clone(), Some(directory.clone()), 42_300).await;

            let left = next_valid_block(&node, 0x71).await;
            let right = next_valid_block(&node, 0x72).await;
            let left_task = {
                let inner = node.inner.clone();
                tokio::spawn(async move {
                    process_incoming_block(&inner, left, Some(current_unix_time_secs())).await
                })
            };
            let right_task = {
                let inner = node.inner.clone();
                tokio::spawn(async move {
                    process_incoming_block(&inner, right, Some(current_unix_time_secs())).await
                })
            };
            timeout(Duration::from_secs(10), async {
                left_task.await.unwrap().unwrap();
                right_task.await.unwrap().unwrap();
            })
            .await
            .expect("concurrent shadow validation deadlocked");
            assert_eq!(node.inner.block_validation_jobs.available_permits(), 2);
            assert_eq!(node.validation_cost().whole_state_clones, 0);
            assert_shadow_matches_authority(&node).await;

            node.set_test_persist_delay(Duration::from_millis(100));
            let candidate = next_valid_block(&node, 0x73).await;
            let pending = {
                let inner = node.inner.clone();
                tokio::spawn(async move {
                    process_incoming_block(&inner, candidate, Some(current_unix_time_secs())).await
                })
            };
            timeout(Duration::from_secs(5), async {
                while node.test_persist_delays_entered() == 0 {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .expect("durable worker did not reach the controlled delay");
            pending.abort();
            assert!(pending.await.unwrap_err().is_cancelled());
            timeout(Duration::from_secs(10), async {
                while node.inner.block_validation_jobs.available_permits() != 2 {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .expect("cancelled initiator stranded a validation permit");
            timeout(Duration::from_secs(10), async {
                while node.snapshot().await.height != 2 {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .expect("cancelled initiator abandoned the canonical transition");
            assert_shadow_matches_authority(&node).await;
            let node = restart_and_assert_shadow(node, policy, &directory, 42_301).await;
            node.shutdown_and_wait().await;
            drop(node);
            fs::remove_dir_all(directory).unwrap();
        });
    }

    /// R4.1 automatic-checkpoint regression: shallow and exact 63/64/65 journal
    /// boundaries publish only post-reorganization ancestry, then restart
    /// equivalent to independent full replay.
    #[test]
    fn phase9c_reorganization_journal_boundary_matches_full_replay() {
        runtime().block_on(async {
            exact_depth_reorganization(2, false, 9_621).await;
            exact_depth_reorganization(6, false, 9_626).await;
            exact_depth_reorganization(63, false, 9_631).await;
            exact_depth_reorganization(64, false, 9_641).await;
            exact_depth_reorganization(65, true, 9_651).await;
        });
    }

    /// Opposing reorganizations must discard detached undo records. This moves
    /// from a 64-block journal-covered replacement to an opposing 65-block
    /// replay fallback and proves the rebuilt journal names only the now-active
    /// suffix.
    #[test]
    fn phase9c_opposing_boundary_reorganizations_discard_stale_journal_records() {
        runtime().block_on(async {
            let directory = checkpoint_directory("opposing-reorganizations");
            let policy = DevnetPolicy {
                checkpoint_interval: 72,
                ..DevnetPolicy::default()
            };
            let node =
                start_fast_validation_node(policy.clone(), Some(directory.clone()), 9_660).await;
            node.mine(70, key1_public_key_hash()).await.unwrap();
            let original = {
                let state = node.inner.state.lock().await;
                state.chain.clone()
            };
            let ancestor = 6_u64;
            let mut replacement = Blockchain::validated_from_blocks(
                node.params().clone(),
                original.blocks()[..=ancestor as usize].to_vec(),
            )
            .unwrap();
            while replacement.height() <= original.height() {
                replacement
                    .mine_to(PublicKeyHash::from_bytes([0x92; 20]))
                    .unwrap();
            }
            for (index, block) in replacement.blocks()[ancestor as usize + 1..]
                .iter()
                .cloned()
                .enumerate()
            {
                if index == MAX_INCREMENTAL_REORG_DEPTH {
                    node.reset_validation_cost();
                }
                process_incoming_block(&node.inner, block, Some(current_unix_time_secs()))
                    .await
                    .unwrap();
            }
            assert_eq!(node.validation_cost().copied_history_blocks, 0);
            {
                let state = node.inner.state.lock().await;
                assert_reorganization_matches_full_replay(&state, &replacement);
            }

            let mut opposing = original.clone();
            while opposing.height() < replacement.height() + 1 {
                opposing
                    .mine_to(PublicKeyHash::from_bytes([0x93; 20]))
                    .unwrap();
            }
            let opposing_suffix = opposing.blocks()[original.blocks().len()..].to_vec();
            let mut opposing_first_copied = 0_u64;
            for (index, block) in opposing_suffix.into_iter().enumerate() {
                if index == 0 {
                    node.reset_validation_cost();
                }
                let outcome =
                    process_incoming_block(&node.inner, block, Some(current_unix_time_secs()))
                        .await
                        .unwrap();
                if index == 0 {
                    opposing_first_copied = node.validation_cost().copied_history_blocks;
                }
                if index + 1 == 2 {
                    assert!(outcome.reorganized);
                }
            }
            assert!(
                opposing_first_copied > 0,
                "opposing depth-65 branch must fall back to full replay"
            );
            assert_eq!(
                node.validation_cost().copied_history_blocks,
                opposing_first_copied,
                "the second block of the same branch must reuse its validated chain"
            );
            {
                let state = node.inner.state.lock().await;
                assert_reorganization_matches_full_replay(&state, &opposing);
                let expected_journal: Vec<Hash256> = opposing.blocks()
                    [opposing.blocks().len() - MAX_INCREMENTAL_REORG_DEPTH..]
                    .iter()
                    .map(Block::hash)
                    .collect();
                assert_eq!(state.chain.reorg_journal_hashes(), expected_journal);
            }
            let store = node.inner.store.clone().unwrap();
            assert_eq!(store.checkpoint_height().unwrap(), Some(72));
            let checkpoint = store.read_checkpoint().unwrap().unwrap();
            assert_eq!(
                checkpoint
                    .journal
                    .iter()
                    .map(|(hash, _)| *hash)
                    .collect::<Vec<_>>(),
                opposing.reorg_journal_hashes()
            );
            drop(store);
            node.shutdown_and_wait().await;
            drop(node);
            let reopened = start_fast_validation_node(policy, Some(directory.clone()), 9_661).await;
            {
                let state = reopened.inner.state.lock().await;
                assert_reorganization_matches_full_replay(&state, &opposing);
            }
            reopened.shutdown_and_wait().await;
            drop(reopened);
            fs::remove_dir_all(directory).unwrap();
        });
    }

    /// Phase 9C persistence atomicity regression. The injected error is at the
    /// actual redb pre-commit boundary after the replacement metadata and block
    /// records have been staged, so dropping the transaction must leave both
    /// the durable and authoritative views untouched. It is not a power-loss
    /// simulation.
    #[test]
    fn phase9c_shallow_reorganization_commit_failure_is_atomic() {
        runtime().block_on(async {
            let directory = std::env::temp_dir().join(format!(
                "gensye-phase9c-persist-failure-{}",
                monotonic_nonce()
            ));
            let policy = DevnetPolicy::default();
            let node =
                start_fast_validation_node(policy.clone(), Some(directory.clone()), 9_670).await;
            node.mine(10, key1_public_key_hash()).await.unwrap();
            let active = {
                let state = node.inner.state.lock().await;
                state.chain.clone()
            };
            let ancestor = 8_usize;
            let mut replacement = Blockchain::validated_from_blocks(
                node.params().clone(),
                active.blocks()[..=ancestor].to_vec(),
            )
            .unwrap();
            while replacement.height() <= active.height() {
                replacement
                    .mine_to(PublicKeyHash::from_bytes([0x94; 20]))
                    .unwrap();
            }
            let suffix = replacement.blocks()[ancestor + 1..].to_vec();
            for block in suffix[..suffix.len() - 1].iter().cloned() {
                process_incoming_block(&node.inner, block, Some(current_unix_time_secs()))
                    .await
                    .unwrap();
            }
            let before = {
                let state = node.inner.state.lock().await;
                (
                    state.chain.blocks().to_vec(),
                    state.chain.utxos().clone(),
                    state.chain.reorg_journal_hashes(),
                    pool_fingerprint(&state),
                    state.active_index.hashes.clone(),
                    state.block_index.keys().copied().collect::<Vec<_>>(),
                    state.revision,
                )
            };
            node.inner
                .store
                .as_deref()
                .expect("persistent node has a chain store")
                .fail_next_reorganization_commit();
            let final_block = suffix.last().cloned().unwrap();
            let error = process_incoming_block(
                &node.inner,
                final_block.clone(),
                Some(current_unix_time_secs()),
            )
            .await;
            assert!(
                error.is_err(),
                "injected persistence error must reach caller"
            );
            {
                let state = node.inner.state.lock().await;
                let after = (
                    state.chain.blocks().to_vec(),
                    state.chain.utxos().clone(),
                    state.chain.reorg_journal_hashes(),
                    pool_fingerprint(&state),
                    state.active_index.hashes.clone(),
                    state.block_index.keys().copied().collect::<Vec<_>>(),
                    state.revision,
                );
                assert_eq!(after, before, "failed reorganization changed live state");
                assert!(!state.contains_block(&final_block.hash()));
            }
            node.shutdown_and_wait().await;
            drop(node);
            let reopened = start_fast_validation_node(policy, Some(directory.clone()), 9_671).await;
            {
                let state = reopened.inner.state.lock().await;
                assert_eq!(state.chain.blocks(), before.0.as_slice());
                assert_eq!(state.chain.utxos(), &before.1);
                assert_eq!(state.active_index.hashes, before.4);
                assert_eq!(
                    state.revision, 0,
                    "restart begins from persisted chain state"
                );
                assert!(!state.contains_block(&final_block.hash()));
            }
            reopened.shutdown_and_wait().await;
            drop(reopened);
            fs::remove_dir_all(directory).unwrap();
        });
    }

    /// Opt-in Phase 9C before/after reorganization measurement. The final
    /// offered block alone is timed: preceding side-branch blocks are already
    /// indexed, making this an actual heavier-reorganization acceptance rather
    /// than branch construction. Small fixtures are repeated three times; the
    /// 1,000-block fixtures are deliberately single-sample to keep the serial
    /// qualification bounded on the development machine.
    #[test]
    #[ignore = "Phase 9C opt-in DEVNET reorganization performance measurement"]
    fn phase9c_reorganization_costs() {
        runtime().block_on(async {
            for (height, repeats) in [(200_usize, 3_usize), (1_000, 1)] {
                for detach in [2_usize, 6, 63, 64, 65] {
                    assert!(detach < height);
                    for sample in 0..repeats {
                        let directory = std::env::temp_dir().join(format!(
                            "gensye-phase9c-cost-current-{height}-{detach}-{sample}-{}",
                            monotonic_nonce()
                        ));
                        let policy = DevnetPolicy::default();
                        let node = start_fast_validation_node(
                            policy,
                            Some(directory.clone()),
                            9_700 + height as u64 + detach as u64 + sample as u64,
                        )
                        .await;
                        node.mine(height as u64, key1_public_key_hash()).await.unwrap();
                        let active = {
                            let state = node.inner.state.lock().await;
                            state.chain.clone()
                        };
                        let ancestor = active.height() - detach as u64;
                        let journal_records = {
                            let state = node.inner.state.lock().await;
                            state
                                .chain
                                .undos_to_ancestor(ancestor)
                                .map(|undos| undos.len())
                                .unwrap_or(0)
                        };
                        let mut branch = Blockchain::validated_from_blocks(
                            node.params().clone(),
                            active.blocks()[..=ancestor as usize].to_vec(),
                        )
                        .unwrap();
                        while branch.height() <= active.height() {
                            branch
                                .mine_to(PublicKeyHash::from_bytes([0x95; 20]))
                                .unwrap();
                        }
                        let suffix = branch.blocks()[ancestor as usize + 1..].to_vec();
                        for block in suffix[..suffix.len() - 1].iter().cloned() {
                            process_incoming_block(
                                &node.inner,
                                block,
                                Some(current_unix_time_secs()),
                            )
                            .await
                            .unwrap();
                        }
                        node.reset_validation_cost();
                        let started = Instant::now();
                        let outcome = process_incoming_block(
                            &node.inner,
                            suffix.last().cloned().unwrap(),
                            Some(current_unix_time_secs()),
                        )
                        .await
                        .unwrap();
                        let elapsed = started.elapsed();
                        assert!(outcome.reorganized);
                        let cost = node.validation_cost();
                        let state = node.inner.state.lock().await;
                        assert_reorganization_matches_full_replay(&state, &branch);
                        println!(
                            "phase9c_reorg version=current height={height} detach={detach} sample={sample} end_to_end_us={} validation_us={} install_us={} persist_us={} lock_us={} copied_history={} copied_utxo={} copied_index={} journal_records={} persist_transactions={}",
                            elapsed.as_micros(),
                            cost.validation_nanos / 1_000,
                            cost.install_nanos / 1_000,
                            cost.persist_nanos / 1_000,
                            cost.state_lock_nanos / 1_000,
                            cost.copied_history_blocks,
                            cost.copied_utxo_entries,
                            cost.copied_index_blocks,
                            journal_records,
                            cost.persist_transactions,
                        );
                        drop(state);
                        node.shutdown_and_wait().await;
                        drop(node);
                        fs::remove_dir_all(directory).unwrap();
                    }
                }
            }
        });
    }

    /// Mempool fingerprint for the Phase 9A acceptance tests: every entry's id,
    /// fee and encoded size, plus byte accounting and invariant status.
    fn pool_fingerprint(state: &NodeState) -> (Vec<(Hash256, u64, usize)>, usize, bool) {
        (
            state
                .mempool
                .transaction_ids()
                .iter()
                .map(|id| {
                    let entry = state.mempool.entry(id).expect("listed id present");
                    (*id, entry.fee.as_base_units(), entry.encoded_size)
                })
                .collect(),
            state.mempool.total_bytes(),
            state.mempool.check_invariants(),
        )
    }

    /// Mines a relaxed-target block paying the key-1 address, optionally
    /// including `transactions`, without submitting it to the node.
    async fn key1_block(node: &NodeHandle, transactions: Vec<Transaction>) -> Block {
        let mut block = {
            let state = node.inner.state.lock().await;
            state
                .chain
                .prepare_mining_block(key1_public_key_hash(), transactions)
                .expect("a valid mining template")
        };
        block.mine().expect("the relaxed target must succeed");
        block
    }

    async fn mine_template_to_reward(node: &NodeHandle, recipient: Vec<u8>) -> Block {
        let mut block = node.mining_template(recipient).await.unwrap().block;
        block.mine().expect("the relaxed target must succeed");
        let outcome =
            process_incoming_block(&node.inner, block.clone(), Some(current_unix_time_secs()))
                .await
                .expect("a current-source mining template must be accepted");
        assert!(outcome.accepted.contains(&block.hash()));
        block
    }

    /// Re-builds `base` with a coinbase reward one base unit too high. The
    /// result is structurally valid and mined, but consensus-invalid.
    fn overpaying_block(base: Block) -> Block {
        let mut coinbase = base.transactions[0].clone();
        coinbase.outputs[0].value = coinbase.outputs[0]
            .value
            .checked_add(Amount::from_base_units(1))
            .expect("reward must not overflow");
        let mut block = Block::new(
            base.header.height,
            base.header.previous_block_hash,
            base.header.timestamp,
            base.header.target,
            std::iter::once(coinbase)
                .chain(base.transactions[1..].iter().cloned())
                .collect(),
        );
        block.mine().expect("the relaxed target must succeed");
        block
    }

    /// Phase 9A: an ordinary tip extension must never re-admit (and therefore
    /// never re-validate) a mempool entry it cannot affect.
    #[test]
    fn node_tip_extensions_never_revalidate_unaffected_mempool_entries() {
        runtime().block_on(async {
            let policy = DevnetPolicy::default();
            let node = start_fast_validation_node(policy.clone(), None, 8_601).await;
            node.mine(4, key1_public_key_hash()).await.unwrap();
            let first = coinbase_spend(&node, 1, 1_000).await;
            let second = coinbase_spend(&node, 2, 1_000).await;
            let third = coinbase_spend(&node, 3, 1_000).await;
            node.submit_transaction(first.clone()).await.unwrap();
            node.submit_transaction(second.clone()).await.unwrap();
            node.submit_transaction(third.clone()).await.unwrap();
            let (admissions, ids) = {
                let state = node.inner.state.lock().await;
                (state.mempool.admissions(), state.mempool.transaction_ids())
            };

            // Five ordinary extensions leave the pool byte-for-byte intact.
            for _ in 0..5 {
                let block = key1_block(&node, Vec::new()).await;
                process_incoming_block(&node.inner, block, Some(current_unix_time_secs()))
                    .await
                    .unwrap();
            }
            {
                let state = node.inner.state.lock().await;
                assert_eq!(state.mempool.transaction_ids(), ids);
                assert_eq!(
                    state.mempool.admissions(),
                    admissions,
                    "an extension must not re-validate a single entry"
                );
                assert!(state.mempool.check_invariants());
            }

            // A block that confirms one pending transaction removes exactly it.
            let confirming = key1_block(&node, vec![first.clone()]).await;
            process_incoming_block(&node.inner, confirming, Some(current_unix_time_secs()))
                .await
                .unwrap();
            {
                let state = node.inner.state.lock().await;
                assert!(!state.mempool.contains(&first.txid()));
                assert!(state.mempool.contains(&second.txid()));
                assert!(state.mempool.contains(&third.txid()));
                assert_eq!(state.mempool.admissions(), admissions);
                assert!(state.mempool.check_invariants());
            }

            // A block spending the same outpoint evicts only that entry.
            let conflicting = coinbase_spend(&node, 2, 4_000).await;
            let conflicting_block = key1_block(&node, vec![conflicting]).await;
            process_incoming_block(
                &node.inner,
                conflicting_block,
                Some(current_unix_time_secs()),
            )
            .await
            .unwrap();
            {
                let state = node.inner.state.lock().await;
                assert!(!state.mempool.contains(&second.txid()));
                assert!(state.mempool.contains(&third.txid()));
                assert_eq!(state.mempool.admissions(), admissions);
                assert!(state.mempool.check_invariants());
            }
            node.shutdown();
        });
    }

    /// Phase 9A: two concurrent equal-work candidates keep the mempool
    /// consistent with whichever branch becomes active, and the heavier
    /// reorganization afterwards readmits the disconnected transaction.
    #[test]
    fn competing_candidates_keep_the_mempool_consistent_with_the_active_chain() {
        runtime().block_on(async {
            let policy = DevnetPolicy::default();
            let node = start_fast_validation_node(policy.clone(), None, 8_611).await;
            node.set_test_block_validation_delay(Duration::from_millis(60));
            node.mine(4, key1_public_key_hash()).await.unwrap();
            let left_entry = coinbase_spend(&node, 1, 1_000).await;
            let right_entry = coinbase_spend(&node, 2, 1_000).await;
            let survivor = coinbase_spend(&node, 3, 1_000).await;
            node.submit_transaction(left_entry.clone()).await.unwrap();
            node.submit_transaction(right_entry.clone()).await.unwrap();
            node.submit_transaction(survivor.clone()).await.unwrap();
            let submitted = {
                let state = node.inner.state.lock().await;
                state.mempool.admissions()
            };

            let left = key1_block(&node, vec![left_entry.clone()]).await;
            let right = key1_block(&node, vec![right_entry.clone()]).await;
            let left_inner = node.inner.clone();
            let left_block = left.clone();
            let left_task = tokio::spawn(async move {
                process_incoming_block(&left_inner, left_block, Some(current_unix_time_secs()))
                    .await
            });
            let right_inner = node.inner.clone();
            let right_block = right.clone();
            let right_task = tokio::spawn(async move {
                process_incoming_block(&right_inner, right_block, Some(current_unix_time_secs()))
                    .await
            });
            let left_outcome = left_task.await.unwrap().unwrap();
            let right_outcome = right_task.await.unwrap().unwrap();
            assert!(!left_outcome.reorganized);
            assert!(!right_outcome.reorganized);

            // Exactly one of the equal-work candidates becomes the tip; the
            // loser is a stored side branch that must not touch the mempool.
            let tip = node.snapshot().await.best_hash;
            assert!(tip == left.hash() || tip == right.hash());
            let (winner_entry, loser_block, loser_entry) = if tip == left.hash() {
                (left_entry.clone(), right.clone(), right_entry.clone())
            } else {
                (right_entry.clone(), left.clone(), left_entry.clone())
            };
            {
                let state = node.inner.state.lock().await;
                assert!(state.contains_block(&left.hash()));
                assert!(state.contains_block(&right.hash()));
                assert!(state.mempool.contains(&survivor.txid()));
                assert!(state.mempool.contains(&loser_entry.txid()));
                assert!(!state.mempool.contains(&winner_entry.txid()));
                assert_eq!(
                    state.mempool.admissions(),
                    submitted,
                    "accepting a side branch must not re-validate the pool"
                );
                assert!(state.mempool.check_invariants());
            }

            // A heavier extension of the losing branch reorganizes, drops the
            // newly confirmed entry and readmits the disconnected one.
            let mut losing_branch_blocks = {
                let state = node.inner.state.lock().await;
                state.chain.blocks()[..5].to_vec()
            };
            losing_branch_blocks.push(loser_block);
            let losing_branch =
                Blockchain::validated_from_blocks(node.params().clone(), losing_branch_blocks)
                    .unwrap();
            let mut extension = losing_branch
                .prepare_mining_block(PublicKeyHash::from_bytes([0x76; 20]), Vec::new())
                .unwrap();
            extension.mine().unwrap();
            let outcome = process_incoming_block(
                &node.inner,
                extension.clone(),
                Some(current_unix_time_secs()),
            )
            .await
            .unwrap();
            assert!(outcome.reorganized);
            assert_eq!(node.snapshot().await.best_hash, extension.hash());
            {
                let state = node.inner.state.lock().await;
                assert!(!state.mempool.contains(&loser_entry.txid()));
                assert!(state.mempool.contains(&winner_entry.txid()));
                assert!(state.mempool.contains(&survivor.txid()));
                assert_eq!(
                    state.mempool.admissions(),
                    submitted + 2,
                    "the reorganization revalidated the survivor and the readmitted transaction"
                );
                assert!(state.mempool.check_invariants());
            }
            node.shutdown();
        });
    }

    /// Phase 15Z: a durable reorganization must reconsider only transactions
    /// that remain valid under the new canonical UTXO set.  The common mining
    /// selector must then prefer the surviving higher-fee entry, and a clean
    /// restart must retain canonical state without reconstructing the
    /// intentionally nonpersistent mempool.
    #[test]
    fn durable_reorganization_revalidates_mempool_and_preserves_template_state() {
        runtime().block_on(async {
            let directory = std::env::temp_dir().join(format!(
                "gensye-phase15z-reorg-{}",
                monotonic_nonce()
            ));
            // A coinbase plus one regular transaction makes the fee-ordering
            // assertion unambiguous and exercises the same bound used by both
            // the external-template and local-mining interfaces.
            let mut params = NetworkParams::devnet();
            params.pow_limit = Hash256::from_bytes([0xff; 32]);
            params.max_block_transactions = 2;
            let restart_params = params.clone();
            let policy = DevnetPolicy {
                max_block_transactions: 2,
                ..DevnetPolicy::default()
            };
            let node = start_fast_validation_node_with_params(
                params,
                policy.clone(),
                Some(directory.clone()),
                15_260,
            )
            .await;
            node.mine(4, key1_public_key_hash()).await.unwrap();

            // The old branch confirms two independent transactions.  The
            // competing branch spends the first one's input differently, so
            // it is a valid historical transaction that must *not* return to
            // the pool after the reorganization.  The second disconnected
            // transaction remains eligible; the third was never confirmed.
            let disconnected_conflict = coinbase_spend(&node, 1, 1_000).await;
            let disconnected_eligible = coinbase_spend(&node, 2, 1_000).await;
            let canonical_conflict = coinbase_spend(&node, 1, 2_000).await;
            let independent = coinbase_spend(&node, 3, 3_000).await;
            node.submit_transaction(disconnected_conflict.clone())
                .await
                .unwrap();
            node.submit_transaction(disconnected_eligible.clone())
                .await
                .unwrap();
            node.submit_transaction(independent.clone()).await.unwrap();

            for transaction in [
                disconnected_conflict.clone(),
                disconnected_eligible.clone(),
            ] {
                let block = key1_block(&node, vec![transaction]).await;
                process_incoming_block(&node.inner, block, Some(current_unix_time_secs()))
                    .await
                    .unwrap();
            }
            assert_eq!(node.snapshot().await.height, 6);

            let base = {
                let state = node.inner.state.lock().await;
                state.chain.blocks()[..5].to_vec()
            };
            let mut competing = Blockchain::validated_from_blocks(node.params().clone(), base).unwrap();
            let mut competing_blocks = Vec::new();
            for transactions in [vec![canonical_conflict.clone()], Vec::new(), Vec::new()] {
                let mut block = competing
                    .prepare_mining_block(PublicKeyHash::from_bytes([0x7a; 20]), transactions)
                    .unwrap();
                block.mine().unwrap();
                competing.add_block(block.clone()).unwrap();
                competing_blocks.push(block);
            }
            for (index, block) in competing_blocks.into_iter().enumerate() {
                let outcome = process_incoming_block(
                    &node.inner,
                    block,
                    Some(current_unix_time_secs()),
                )
                .await
                .unwrap();
                assert_eq!(outcome.reorganized, index == 2);
            }
            let canonical_tip = node.snapshot().await;
            assert_eq!(canonical_tip.height, 7);

            {
                let state = node.inner.state.lock().await;
                assert!(
                    !state.mempool.contains(&disconnected_conflict.txid()),
                    "a disconnected transaction spending an input consumed by the new chain must fail ordinary revalidation"
                );
                assert!(state.mempool.contains(&disconnected_eligible.txid()));
                assert!(state.mempool.contains(&independent.txid()));
                assert_eq!(state.mempool.len(), 2);
                assert!(state.mempool.check_invariants());
                assert!(state
                    .chain
                    .utxos()
                    .get(&crate::OutPoint {
                        txid: canonical_conflict.txid(),
                        output_index: 0,
                    })
                    .is_some());
                assert!(state
                    .chain
                    .utxos()
                    .get(&crate::OutPoint {
                        txid: disconnected_conflict.txid(),
                        output_index: 0,
                    })
                    .is_none());
            }

            let template = node
                .mining_template(key1_public_key_hash().as_bytes().to_vec())
                .await
                .unwrap();
            assert_eq!(template.block.transactions.len(), 2);
            assert_eq!(template.block.transactions[1].txid(), independent.txid());
            assert_eq!(template.fees.as_base_units(), 3_000);
            assert_eq!(
                template.block.transactions[0].outputs[0]
                    .value
                    .as_base_units(),
                5_000_003_000
            );

            // Local mining calls the same bounded selector, so it confirms the
            // selected higher-fee entry and retains the lower-fee one.
            node.mine(1, key1_public_key_hash()).await.unwrap();
            let expected = node.snapshot().await;
            {
                let state = node.inner.state.lock().await;
                assert!(state.mempool.contains(&disconnected_eligible.txid()));
                assert_eq!(state.mempool.len(), 1);
                assert!(state.mempool.check_invariants());
                assert_eq!(
                    state.chain.tip().transactions[0].outputs[0]
                        .value
                        .as_base_units(),
                    5_000_003_000
                );
            }

            // The chain store persists blocks, chainwork and canonical UTXOs;
            // mempool entries are deliberate in-memory policy state and are
            // therefore not reconstructed across a clean restart.
            node.shutdown_and_wait().await;
            drop(node);
            let reopened = start_fast_validation_node_with_params(
                restart_params,
                policy,
                Some(directory.clone()),
                15_261,
            )
            .await;
            let restored = reopened.snapshot().await;
            assert_eq!(restored.height, expected.height);
            assert_eq!(restored.best_hash, expected.best_hash);
            assert_eq!(restored.cumulative_work, expected.cumulative_work);
            assert_eq!(restored.mempool_count, 0);
            assert!(reopened.get_transaction(independent.txid()).await.is_some());
            {
                let state = reopened.inner.state.lock().await;
                assert!(state.mempool.check_invariants());
                assert!(state
                    .chain
                    .utxos()
                    .get(&crate::OutPoint {
                        txid: independent.txid(),
                        output_index: 0,
                    })
                    .is_some());
            }
            let post_restart_template = reopened
                .mining_template(key1_public_key_hash().as_bytes().to_vec())
                .await
                .unwrap();
            assert_eq!(post_restart_template.block.transactions.len(), 1);
            assert_eq!(post_restart_template.fees, Amount::ZERO);
            reopened.mine(1, key1_public_key_hash()).await.unwrap();
            reopened.shutdown_and_wait().await;
            drop(reopened);
            fs::remove_dir_all(directory).unwrap();
        });
    }

    /// Phase 9A (scenario 14): a rejected candidate must leave the active
    /// chain, the mempool and the state revision untouched.
    #[test]
    fn rejected_candidate_leaves_chain_and_mempool_untouched() {
        runtime().block_on(async {
            let policy = DevnetPolicy::default();
            let node = start_fast_validation_node(policy.clone(), None, 8_621).await;
            node.mine(4, key1_public_key_hash()).await.unwrap();
            let pending = coinbase_spend(&node, 2, 1_000).await;
            node.submit_transaction(pending.clone()).await.unwrap();

            let template = key1_block(&node, Vec::new()).await;
            let bad_block = overpaying_block(template);
            let before = {
                let state = node.inner.state.lock().await;
                (
                    state.chain.height(),
                    state.chain.tip().hash(),
                    pool_fingerprint(&state),
                    state.revision,
                )
            };
            let result = process_incoming_block(
                &node.inner,
                bad_block.clone(),
                Some(current_unix_time_secs()),
            )
            .await;
            assert!(result.is_err(), "an overpaying coinbase must be rejected");
            let after = {
                let state = node.inner.state.lock().await;
                (
                    state.chain.height(),
                    state.chain.tip().hash(),
                    pool_fingerprint(&state),
                    state.revision,
                )
            };
            assert_eq!(
                before, after,
                "a rejected block must not partially mutate chain, mempool or revision"
            );
            {
                let state = node.inner.state.lock().await;
                assert!(!state.contains_block(&bad_block.hash()));
            }
            node.shutdown();
        });
    }

    /// Phase 9B: re-delivering an already-accepted block is a true no-op.
    ///
    /// The chain, the served index, the mempool and the state revision must all
    /// be identical afterwards, and the delivery must not issue a durable store
    /// transaction. The pre-9B node committed the store on every delivery even
    /// when nothing changed; the acceptance is now gated on an actual change.
    #[test]
    fn duplicate_block_delivery_is_a_true_no_op() {
        runtime().block_on(async {
            let directory = std::env::temp_dir().join(format!(
                "gensye-node-phase9b-duplicate-{}",
                monotonic_nonce()
            ));
            let policy = DevnetPolicy::default();
            let node =
                start_fast_validation_node(policy.clone(), Some(directory.clone()), 8_651).await;
            node.mine(4, key1_public_key_hash()).await.unwrap();
            let block = key1_block(&node, Vec::new()).await;

            node.reset_validation_cost();
            let first =
                process_incoming_block(&node.inner, block.clone(), Some(current_unix_time_secs()))
                    .await
                    .unwrap();
            assert_eq!(first.accepted, vec![block.hash()]);
            let after_first = {
                let state = node.inner.state.lock().await;
                (
                    state.chain.height(),
                    state.chain.tip().hash(),
                    state.block_index.len(),
                    state.orphans.len(),
                    pool_fingerprint(&state),
                    state.revision,
                )
            };
            let transactions_after_first = node.validation_cost().persist_transactions;
            assert_eq!(
                transactions_after_first, 1,
                "accepting a new block commits exactly one store transaction"
            );

            let duplicate =
                process_incoming_block(&node.inner, block.clone(), Some(current_unix_time_secs()))
                    .await
                    .unwrap();
            assert!(duplicate.accepted.is_empty());
            assert!(duplicate.missing_parents.is_empty());
            assert!(!duplicate.reorganized);
            let after_duplicate = {
                let state = node.inner.state.lock().await;
                (
                    state.chain.height(),
                    state.chain.tip().hash(),
                    state.block_index.len(),
                    state.orphans.len(),
                    pool_fingerprint(&state),
                    state.revision,
                )
            };
            assert_eq!(
                after_first, after_duplicate,
                "a duplicate delivery must not change chain, index, mempool or revision"
            );
            assert_eq!(
                node.validation_cost().persist_transactions,
                transactions_after_first,
                "a duplicate delivery must not issue a store transaction"
            );
            node.shutdown_and_wait().await;
            drop(node);
            fs::remove_dir_all(&directory).unwrap();
        });
    }

    /// High-severity orphan-availability regression: an invalid orphan is an
    /// independent transition and cannot suppress or roll back its valid parent.
    #[test]
    fn valid_parent_survives_invalid_orphan_and_restart() {
        runtime().block_on(async {
            let directory = std::env::temp_dir().join(format!(
                "gensye-node-orphan-parent-survives-{}",
                monotonic_nonce()
            ));
            let policy = DevnetPolicy::default();
            let node =
                start_fast_validation_node(policy.clone(), Some(directory.clone()), 8_631).await;
            node.mine(4, key1_public_key_hash()).await.unwrap();
            let pending = coinbase_spend(&node, 2, 1_000).await;
            node.submit_transaction(pending.clone()).await.unwrap();

            let parent_block = key1_block(&node, Vec::new()).await;
            let child_template_chain = {
                let state = node.inner.state.lock().await;
                let mut blocks = state.chain.blocks().to_vec();
                blocks.push(parent_block.clone());
                Blockchain::validated_from_blocks(node.params().clone(), blocks).unwrap()
            };
            let child_template = {
                let mut block = child_template_chain
                    .prepare_mining_block(key1_public_key_hash(), Vec::new())
                    .unwrap();
                block.mine().unwrap();
                block
            };
            let bad_child = overpaying_block(child_template);
            let attacker = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 41_001);
            let honest_parent_peer = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 41_002);

            // The child arrives first and is retained as an orphan.
            let orphan_outcome = process_incoming_block_from(
                &node.inner,
                bad_child.clone(),
                Some(current_unix_time_secs()),
                Some(attacker),
            )
            .await
            .unwrap();
            assert!(orphan_outcome.accepted.is_empty());
            assert_eq!(orphan_outcome.missing_parents, vec![parent_block.hash()]);

            let (before_height, before_tip, before_pool) = {
                let state = node.inner.state.lock().await;
                (
                    state.chain.height(),
                    state.chain.tip().hash(),
                    pool_fingerprint(&state),
                )
            };
            node.reset_validation_cost();
            let outcome = process_incoming_block_from(
                &node.inner,
                parent_block.clone(),
                Some(current_unix_time_secs()),
                Some(honest_parent_peer),
            )
            .await
            .unwrap();
            assert_eq!(outcome.accepted, vec![parent_block.hash()]);
            assert_eq!(outcome.orphan_validation_attempts, 1);
            assert_eq!(outcome.rejected_orphans.len(), 1);
            assert_eq!(outcome.rejected_orphans[0].hash, bad_child.hash());
            assert_eq!(outcome.rejected_orphans[0].source, Some(attacker));
            {
                let state = node.inner.state.lock().await;
                assert_eq!(state.chain.height(), before_height + 1);
                assert_ne!(state.chain.tip().hash(), before_tip);
                assert_eq!(state.chain.tip().hash(), parent_block.hash());
                assert_eq!(pool_fingerprint(&state), before_pool);
                assert!(state.contains_block(&parent_block.hash()));
                assert!(!state.contains_block(&bad_child.hash()));
                assert!(!state.orphans.contains_key(&bad_child.hash()));
            }
            assert_eq!(node.validation_cost().persist_transactions, 1);

            let duplicate = process_incoming_block(
                &node.inner,
                parent_block.clone(),
                Some(current_unix_time_secs()),
            )
            .await
            .unwrap();
            assert!(duplicate.accepted.is_empty());
            assert_eq!(duplicate.orphan_validation_attempts, 0);
            assert_eq!(node.validation_cost().persist_transactions, 1);

            node.shutdown_and_wait().await;
            drop(node);
            let reopened = start_fast_validation_node(policy, Some(directory.clone()), 8_632).await;
            assert_eq!(reopened.snapshot().await.height, before_height + 1);
            assert_eq!(reopened.snapshot().await.best_hash, parent_block.hash());
            reopened.shutdown_and_wait().await;
            drop(reopened);
            fs::remove_dir_all(directory).unwrap();
        });
    }

    #[test]
    fn invalid_orphan_sibling_does_not_block_valid_chain() {
        runtime().block_on(async {
            let policy = DevnetPolicy::default();
            let node = start_fast_validation_node(policy, None, 8_633).await;
            node.mine(4, key1_public_key_hash()).await.unwrap();
            let parent = key1_block(&node, Vec::new()).await;
            let mut branch = {
                let state = node.inner.state.lock().await;
                let mut blocks = state.chain.blocks().to_vec();
                blocks.push(parent.clone());
                Blockchain::validated_from_blocks(node.params().clone(), blocks).unwrap()
            };
            let mut valid_child = branch
                .prepare_mining_block(key1_public_key_hash(), Vec::new())
                .unwrap();
            valid_child.mine().unwrap();
            let invalid_sibling = overpaying_block(valid_child.clone());
            let mut invalid_timestamp = Block::new(
                valid_child.header.height,
                valid_child.header.previous_block_hash,
                0,
                valid_child.header.target,
                valid_child.transactions.clone(),
            );
            invalid_timestamp.mine().unwrap();
            branch.add_block(valid_child.clone()).unwrap();
            let mut grandchild = branch
                .prepare_mining_block(key1_public_key_hash(), Vec::new())
                .unwrap();
            grandchild.mine().unwrap();

            for orphan in [
                invalid_sibling.clone(),
                invalid_timestamp.clone(),
                grandchild.clone(),
                valid_child.clone(),
            ] {
                let outcome =
                    process_incoming_block(&node.inner, orphan, Some(current_unix_time_secs()))
                        .await
                        .unwrap();
                assert!(outcome.accepted.is_empty());
            }
            let outcome =
                process_incoming_block(&node.inner, parent.clone(), Some(current_unix_time_secs()))
                    .await
                    .unwrap();
            assert_eq!(
                outcome.accepted,
                vec![parent.hash(), valid_child.hash(), grandchild.hash()]
            );
            let rejected: BTreeSet<Hash256> = outcome
                .rejected_orphans
                .iter()
                .map(|orphan| orphan.hash)
                .collect();
            assert_eq!(
                rejected,
                BTreeSet::from([invalid_sibling.hash(), invalid_timestamp.hash(),])
            );
            assert_eq!(outcome.orphan_validation_attempts, 4);
            let state = node.inner.state.lock().await;
            assert_eq!(state.chain.tip().hash(), grandchild.hash());
            assert!(state.orphans.entries.is_empty());
            assert_eq!(state.orphans.total_bytes(), 0);
            drop(state);
            node.shutdown();
        });
    }

    #[test]
    fn orphan_resolution_work_is_bounded_and_resumable() {
        runtime().block_on(async {
            let policy = DevnetPolicy {
                max_orphan_blocks: 5,
                max_orphan_resolution_blocks: 2,
                ..DevnetPolicy::default()
            };
            let node = start_fast_validation_node(policy, None, 8_634).await;
            node.mine(4, key1_public_key_hash()).await.unwrap();
            let parent = key1_block(&node, Vec::new()).await;
            let template = {
                let state = node.inner.state.lock().await;
                let mut blocks = state.chain.blocks().to_vec();
                blocks.push(parent.clone());
                let chain =
                    Blockchain::validated_from_blocks(node.params().clone(), blocks).unwrap();
                chain
                    .prepare_mining_block(key1_public_key_hash(), Vec::new())
                    .unwrap()
            };
            let mut children = Vec::new();
            for offset in 0..5_u64 {
                let mut child = Block::new(
                    template.header.height,
                    template.header.previous_block_hash,
                    template.header.timestamp + offset,
                    template.header.target,
                    template.transactions.clone(),
                );
                child.mine().unwrap();
                process_incoming_block(&node.inner, child.clone(), Some(current_unix_time_secs()))
                    .await
                    .unwrap();
                children.push(child);
            }
            let retained_bytes = node.snapshot().await.orphan_bytes;
            assert!(retained_bytes > 0);
            assert!(retained_bytes <= node.snapshot().await.orphan_byte_limit);

            let first =
                process_incoming_block(&node.inner, parent.clone(), Some(current_unix_time_secs()))
                    .await
                    .unwrap();
            assert_eq!(first.orphan_validation_attempts, 2);
            assert_eq!(node.snapshot().await.orphan_block_count, 3);
            let second =
                process_incoming_block(&node.inner, parent.clone(), Some(current_unix_time_secs()))
                    .await
                    .unwrap();
            assert_eq!(second.orphan_validation_attempts, 2);
            assert_eq!(node.snapshot().await.orphan_block_count, 1);
            let third = process_incoming_block(&node.inner, parent, Some(current_unix_time_secs()))
                .await
                .unwrap();
            assert_eq!(third.orphan_validation_attempts, 1);
            assert_eq!(node.snapshot().await.orphan_block_count, 0);
            let state = node.inner.state.lock().await;
            for child in children {
                assert!(state.contains_block(&child.hash()));
            }
            drop(state);
            node.shutdown();
        });
    }

    #[test]
    fn orphan_chain_on_competing_branch_reorganizes_from_branch_state() {
        runtime().block_on(async {
            let policy = DevnetPolicy::default();
            let node = start_fast_validation_node(policy, None, 8_635).await;
            node.mine(4, key1_public_key_hash()).await.unwrap();
            let (active_tip, mut side) = {
                let state = node.inner.state.lock().await;
                (
                    state.chain.tip().hash(),
                    Blockchain::validated_from_blocks(
                        node.params().clone(),
                        state.chain.blocks()[..=2].to_vec(),
                    )
                    .unwrap(),
                )
            };
            let template = side
                .prepare_mining_block(key1_public_key_hash(), Vec::new())
                .unwrap();
            let mut side_three = Block::new(
                template.header.height,
                template.header.previous_block_hash,
                template.header.timestamp + 10,
                template.header.target,
                template.transactions,
            );
            side_three.mine().unwrap();
            side.add_block(side_three.clone()).unwrap();
            let mut side_four = side
                .prepare_mining_block(key1_public_key_hash(), Vec::new())
                .unwrap();
            side_four.mine().unwrap();
            side.add_block(side_four.clone()).unwrap();
            let mut side_five = side
                .prepare_mining_block(key1_public_key_hash(), Vec::new())
                .unwrap();
            side_five.mine().unwrap();

            for orphan in [side_five.clone(), side_four.clone()] {
                process_incoming_block(&node.inner, orphan, Some(current_unix_time_secs()))
                    .await
                    .unwrap();
            }
            let outcome = process_incoming_block(
                &node.inner,
                side_three.clone(),
                Some(current_unix_time_secs()),
            )
            .await
            .unwrap();
            assert_eq!(
                outcome.accepted,
                vec![side_three.hash(), side_four.hash(), side_five.hash()]
            );
            assert!(outcome.reorganized);
            assert_eq!(outcome.orphan_validation_attempts, 2);
            let state = node.inner.state.lock().await;
            assert_ne!(state.chain.tip().hash(), active_tip);
            assert_eq!(state.chain.tip().hash(), side_five.hash());
            assert_eq!(state.chain.height(), 5);
            assert_eq!(state.orphans.len(), 0);
            drop(state);
            node.shutdown();
        });
    }

    #[test]
    fn orphan_pool_evicts_oldest_with_exact_byte_accounting() {
        let mut pool = OrphanPool::default();
        let policy = DevnetPolicy {
            max_orphan_blocks: 2,
            max_orphan_bytes: 300,
            max_orphan_block_bytes: 200,
            ..DevnetPolicy::default()
        };
        let params = NetworkParams::devnet();
        let chain = Blockchain::new(params);
        let template = chain
            .prepare_mining_block(key1_public_key_hash(), Vec::new())
            .unwrap();
        let mut hashes = Vec::new();
        for index in 0..3_u8 {
            let mut block = Block::new(
                template.header.height,
                Hash256::from_bytes([index.saturating_add(1); 32]),
                template.header.timestamp + u64::from(index),
                template.header.target,
                template.transactions.clone(),
            );
            block.mine().unwrap();
            let hash = block.hash();
            assert!(pool.insert(hash, block, 100, None, &policy));
            hashes.push(hash);
        }
        assert_eq!(pool.len(), 2);
        assert_eq!(pool.total_bytes(), 200);
        assert!(!pool.contains_key(&hashes[0]));
        assert!(pool.contains_key(&hashes[1]));
        assert!(pool.contains_key(&hashes[2]));
        let oversized = template.clone();
        assert!(!pool.insert(oversized.hash(), oversized, 201, None, &policy));
        assert_eq!(pool.len(), 2);
        assert_eq!(pool.total_bytes(), 200);
        assert_eq!(pool.remove(&hashes[1]).unwrap().encoded_size, 100);
        assert_eq!(pool.total_bytes(), 100);
    }

    /// Phase 9A (scenario 15): a restart restores the chain and keeps
    /// incremental maintenance correct afterwards.
    #[test]
    fn restart_restores_the_chain_and_keeps_incremental_maintenance() {
        runtime().block_on(async {
            let directory = std::env::temp_dir()
                .join(format!("gensye-node-phase9a-restart-{}", monotonic_nonce()));
            let policy = DevnetPolicy::default();
            let node =
                start_fast_validation_node(policy.clone(), Some(directory.clone()), 8_641).await;
            node.mine(4, key1_public_key_hash()).await.unwrap();
            let pending = coinbase_spend(&node, 2, 1_000).await;
            node.submit_transaction(pending.clone()).await.unwrap();
            let tip = node.snapshot().await.best_hash;

            node.shutdown_and_wait().await;
            drop(node);

            let reopened =
                start_fast_validation_node(policy.clone(), Some(directory.clone()), 8_642).await;
            assert_eq!(reopened.snapshot().await.height, 4);
            assert_eq!(reopened.snapshot().await.best_hash, tip);
            assert_eq!(
                reopened.snapshot().await.mempool_count,
                0,
                "the mempool is not persisted across restarts"
            );
            let base = {
                let state = reopened.inner.state.lock().await;
                state.mempool.admissions()
            };
            reopened.submit_transaction(pending.clone()).await.unwrap();
            let confirming = key1_block(&reopened, vec![pending.clone()]).await;
            process_incoming_block(&reopened.inner, confirming, Some(current_unix_time_secs()))
                .await
                .unwrap();
            {
                let state = reopened.inner.state.lock().await;
                assert!(!state.mempool.contains(&pending.txid()));
                assert_eq!(
                    state.mempool.admissions(),
                    base + 1,
                    "the acceptance must not revalidate the surviving pool"
                );
                assert!(state.mempool.check_invariants());
            }
            reopened.shutdown_and_wait().await;
            drop(reopened);
            fs::remove_dir_all(directory).unwrap();
        });
    }

    /// The native mining template retains an immutable chainstate snapshot
    /// while it is constructed on a blocking worker. Phase 9B's authoritative
    /// mutation boundary requires every retained snapshot to hold the ownership
    /// read permit; otherwise a concurrent install takes the write permit,
    /// `Arc::get_mut` fails and the node panics.
    #[test]
    fn mining_template_snapshot_cannot_overlap_an_authoritative_install() {
        runtime().block_on(async {
            let (node, directory) =
                phase11j_node("template-ownership", DevnetPolicy::default(), 11_109).await;
            node.set_test_mining_template_delay(Duration::from_millis(500));
            let template_node = node.clone();
            let template = tokio::spawn(async move {
                template_node
                    .mining_template(key1_public_key_hash().as_bytes().to_vec())
                    .await
            });
            // Let the template take its snapshot and enter the controlled
            // construction delay while it still owns the read permit.
            tokio::time::sleep(Duration::from_millis(100)).await;
            let active = phase11j_active(&node).await;
            let old_tip = active.tip().hash();
            let mut candidate = active
                .prepare_mining_block(key1_public_key_hash(), Vec::new())
                .unwrap();
            candidate.mine().unwrap();
            let outcome = process_incoming_block(
                &node.inner,
                candidate.clone(),
                Some(current_unix_time_secs()),
            )
            .await
            .expect("a concurrent install must wait for the template snapshot, not panic");
            assert_eq!(outcome.accepted, vec![candidate.hash()]);
            let template = template
                .await
                .unwrap()
                .expect("the template must still be produced");
            let snapshot = node.snapshot().await;
            assert_eq!(snapshot.height, PHASE11J_ACTIVE_HEIGHT + 1);
            assert!(
                template.block.header.previous_block_hash == old_tip
                    || template.block.header.previous_block_hash == candidate.hash(),
                "the template must describe one of the two observed revisions"
            );
            assert_eq!(
                node.validation_cost().state_mutation_max_owners,
                1,
                "the authoritative mutation boundary must observe a unique snapshot"
            );
            node.shutdown_and_wait().await;
            drop(node);
            fs::remove_dir_all(directory).unwrap();
        });
    }

    /// Phase 9A (scenario 17): the local mining path builds its template from
    /// the maintained pool and stays consensus-valid across acceptances.
    #[test]
    fn mining_templates_stay_consensus_valid_across_acceptance_paths() {
        runtime().block_on(async {
            let policy = DevnetPolicy::default();
            let node = start_fast_validation_node(policy.clone(), None, 8_651).await;
            node.mine(4, key1_public_key_hash()).await.unwrap();
            let first = coinbase_spend(&node, 2, 1_000).await;
            let second = coinbase_spend(&node, 3, 1_000).await;
            node.submit_transaction(first.clone()).await.unwrap();
            node.submit_transaction(second.clone()).await.unwrap();

            let external = node
                .mining_template(key1_public_key_hash().as_bytes().to_vec())
                .await
                .unwrap();
            assert_eq!(external.block.transactions.len(), 3);
            assert_eq!(external.transaction_fees.len(), 2);
            assert_eq!(external.fees.as_base_units(), 2_000);
            assert_eq!(external.subsidy.as_base_units(), 5_000_000_000);
            assert_eq!(external.maximum_subsidy.as_base_units(), 5_000_000_000);
            assert_eq!(
                external.block.transactions[0].outputs[0]
                    .value
                    .as_base_units(),
                5_000_002_000
            );
            assert!(
                external.block.transactions[1..]
                    .iter()
                    .any(|transaction| transaction.txid() == first.txid())
            );
            assert!(
                external.block.transactions[1..]
                    .iter()
                    .any(|transaction| transaction.txid() == second.txid())
            );

            // The mining template must confirm both entries and leave no
            // stale member behind.
            node.mine(1, key1_public_key_hash()).await.unwrap();
            {
                let state = node.inner.state.lock().await;
                assert!(state.mempool.is_empty());
                assert!(state.mempool.check_invariants());
            }
            assert!(node.get_transaction(first.txid()).await.is_some());
            assert!(node.get_transaction(second.txid()).await.is_some());

            // A template built from an empty pool is still valid.
            node.mine(1, key1_public_key_hash()).await.unwrap();
            assert_eq!(node.snapshot().await.height, 6);
            node.shutdown();
        });
    }

    #[test]
    fn local_mining_uses_the_bounded_fee_ordered_template_selection() {
        runtime().block_on(async {
            // A two-transaction consensus block budget permits a coinbase and
            // exactly one regular transaction.  The mempool itself can retain
            // both independently valid spends.  Before local mining shared
            // the template selector, it assembled all pool members here and
            // mined a three-transaction candidate which block validation then
            // rejected as oversized by count.
            let mut params = NetworkParams::devnet();
            params.pow_limit = Hash256::from_bytes([0xff; 32]);
            params.max_block_transactions = 2;
            let policy = DevnetPolicy {
                max_block_transactions: 2,
                ..DevnetPolicy::default()
            };
            let node = start_fast_validation_node_with_params(params, policy, None, 8_652).await;
            node.mine(4, key1_public_key_hash()).await.unwrap();

            let low_fee = coinbase_spend(&node, 2, 1_000).await;
            let high_fee = coinbase_spend(&node, 3, 2_000).await;
            node.submit_transaction(low_fee.clone()).await.unwrap();
            node.submit_transaction(high_fee.clone()).await.unwrap();

            let external = node
                .mining_template(key1_public_key_hash().as_bytes().to_vec())
                .await
                .unwrap();
            assert_eq!(external.block.transactions.len(), 2);
            assert_eq!(external.block.transactions[1].txid(), high_fee.txid());
            assert_eq!(external.fees.as_base_units(), 2_000);
            assert_eq!(
                external.block.transactions[0].outputs[0]
                    .value
                    .as_base_units(),
                5_000_002_000
            );

            // The local API now mines that same valid bounded template rather
            // than an overfull raw-mempool candidate.
            node.mine(1, key1_public_key_hash()).await.unwrap();
            assert_eq!(node.snapshot().await.height, 5);
            assert!(node.get_transaction(high_fee.txid()).await.is_some());
            {
                let state = node.inner.state.lock().await;
                assert_eq!(state.mempool.len(), 1);
                assert!(state.mempool.contains(&low_fee.txid()));
                assert!(state.mempool.check_invariants());
            }

            node.mine(1, key1_public_key_hash()).await.unwrap();
            assert_eq!(node.snapshot().await.height, 6);
            assert!(node.get_transaction(low_fee.txid()).await.is_some());
            assert_eq!(node.snapshot().await.mempool_count, 0);
            node.shutdown();
        });
    }

    #[test]
    fn phase17c_templates_and_admission_use_canonical_eight_sixteen_units() {
        runtime().block_on(async {
            // Exercise the production selector on isolated PQ-DEVNET, with the
            // exact MAINNET budgets. This is NOT a MAINNET process qualification.
            let main = NetworkParams::mainnet_candidate();
            let mut params = NetworkParams::post_quantum_devnet();
            params.pow_limit = Hash256::from_bytes([0xff; 32]);
            params.max_post_quantum_inputs = main.max_post_quantum_inputs;
            params.max_post_quantum_inputs_per_block = main.max_post_quantum_inputs_per_block;
            let node = start_fast_validation_node_with_params(
                params.clone(),
                DevnetPolicy::for_network(&params),
                None,
                15_271,
            )
            .await;
            let a = crate::PqWallet::create(&params).unwrap();
            let b_key = crate::PqKeyPair::generate().unwrap();
            let classical = KeyPair::from_secret_bytes([0x39; 32]).unwrap();
            let hybrid = PqOutputCondition::Hybrid {
                algorithm: crate::PqAlgorithm::MlDsa65,
                public_key_commitment: b_key.public_key_commitment(),
                classical_public_key_hash: *PublicKeyHash::from_compressed_public_key(
                    &classical.public_key_bytes(),
                )
                .as_bytes(),
            }
            .recipient();
            let b = crate::PqWallet::from_key_pair(&params, b_key);
            let c = crate::PqWallet::create(&params).unwrap();
            let a_recipient = a.primary_address().unwrap().condition().recipient();
            let c_recipient = c.primary_address().unwrap().condition().recipient();
            for _ in 0..9 {
                mine_template_to_reward(&node, a_recipient.clone()).await;
            }
            for _ in 0..4 {
                mine_template_to_reward(&node, hybrid.clone()).await;
            }
            mine_template_to_reward(&node, c_recipient.clone()).await;
            node.mine(2, key1_public_key_hash()).await.unwrap();
            let chain = node.inner.state.lock().await.chain.clone();
            let make = |wallet: &crate::PqWallet,
                        recipient: &[u8],
                        count: usize,
                        fee: u64,
                        keys: &[KeyPair]| {
                let entries: Vec<_> = chain
                    .utxos()
                    .iter()
                    .filter(|(_, e)| e.output.recipient == recipient)
                    .take(count)
                    .collect();
                assert_eq!(entries.len(), count);
                let previous: Vec<_> = entries.iter().map(|(_, e)| e.output.clone()).collect();
                let value: u64 = previous.iter().map(|o| o.value.as_base_units()).sum();
                let mut tx = crate::Transaction {
                    version: crate::PROTOCOL_VERSION,
                    inputs: entries
                        .iter()
                        .map(|(point, _)| crate::TxInput {
                            previous_output: Some((*point).clone()),
                            unlocking_data: vec![],
                            sequence: u32::MAX,
                        })
                        .collect(),
                    outputs: vec![crate::TxOutput {
                        value: Amount::from_base_units(value - fee),
                        recipient: a_recipient.clone(),
                    }],
                    lock_time: 0,
                };
                wallet
                    .sign_transaction_with_classical_keys(&mut tx, &previous, keys, &params)
                    .unwrap();
                tx
            };
            let over = make(&a, &a_recipient, 9, 100_000, &[]);
            assert!(node.submit_transaction(over).await.is_err());
            assert!(node.inner.state.lock().await.mempool.is_empty());
            let pq = make(&a, &a_recipient, 8, 100_000, &[]);
            let and = make(&b, &hybrid, 4, 90_000, &[classical]);
            let low = make(&c, &c_recipient, 1, 1, &[]);
            for tx in [&pq, &and, &low] {
                node.submit_transaction(tx.clone()).await.unwrap();
            }
            let mut template = node
                .mining_template(a_recipient.clone())
                .await
                .unwrap()
                .block;
            assert_eq!(template.transactions.len(), 3);
            assert!(template.transactions.iter().any(|t| t.txid() == pq.txid()));
            assert!(template.transactions.iter().any(|t| t.txid() == and.txid()));
            assert!(!template.transactions.iter().any(|t| t.txid() == low.txid()));
            let mut excessive = template.clone();
            excessive.transactions.push(low.clone());
            assert!(matches!(
                chain.utxos().compute_block_delta(&excessive, &params),
                Err(crate::TransactionError::PostQuantumBlockInputLimit)
            ));
            template.mine().unwrap();
            node.submit_external_block(template).await.unwrap();
            assert!(node.inner.state.lock().await.mempool.contains(&low.txid()));
            let next = node.mining_template(a_recipient).await.unwrap().block;
            assert_eq!(next.transactions.len(), 2);
            assert_eq!(next.transactions[1].txid(), low.txid());
            node.shutdown_and_wait().await;
        });
    }

    #[test]
    fn aggregate_pq_budget_bounds_external_and_local_mining_templates() {
        runtime().block_on(async {
            // The consensus profile names one unit for PQ-only authorization
            // and two for hybrid ECDSA AND ML-DSA.  The three-unit bound also
            // makes a transaction that combines both authorization forms
            // individually valid at the exact aggregate limit.
            let mut params = NetworkParams::post_quantum_devnet();
            params.pow_limit = Hash256::from_bytes([0xff; 32]);
            params.max_post_quantum_inputs = 3;
            params.max_post_quantum_inputs_per_block = 3;
            params.max_block_transactions = 8;
            let policy = DevnetPolicy {
                max_block_transactions: 8,
                ..DevnetPolicy::default()
            };
            let node =
                start_fast_validation_node_with_params(params.clone(), policy, None, 15_250).await;

            let receiver = crate::PqWallet::create(&params).unwrap();
            let pq_a = crate::PqWallet::create(&params).unwrap();
            let pq_c = crate::PqWallet::create(&params).unwrap();
            let pq_d = crate::PqWallet::create(&params).unwrap();
            let classical_b = KeyPair::from_secret_bytes([0x77; 32]).unwrap();
            let pq_b_key = crate::PqKeyPair::generate().unwrap();
            let pq_b = crate::PqWallet::from_key_pair(&params, pq_b_key.clone());
            let hybrid_b = PqOutputCondition::Hybrid {
                algorithm: crate::PqAlgorithm::MlDsa65,
                public_key_commitment: pq_b_key.public_key_commitment(),
                classical_public_key_hash: *PublicKeyHash::from_compressed_public_key(
                    &classical_b.public_key_bytes(),
                )
                .as_bytes(),
            };

            // Establish one independently mature coinbase output for each
            // authorization case.  These blocks are created by the same
            // external template boundary used by the standalone miner.
            let _pq_a_funding = mine_template_to_reward(
                &node,
                pq_a.primary_address().unwrap().condition().recipient(),
            )
            .await;
            let hybrid_b_funding = mine_template_to_reward(&node, hybrid_b.recipient()).await;
            let pq_b_funding = mine_template_to_reward(
                &node,
                pq_b.primary_address().unwrap().condition().recipient(),
            )
            .await;
            let _pq_c_funding = mine_template_to_reward(
                &node,
                pq_c.primary_address().unwrap().condition().recipient(),
            )
            .await;
            let _pq_d_funding = mine_template_to_reward(
                &node,
                pq_d.primary_address().unwrap().condition().recipient(),
            )
            .await;
            node.mine(2, key1_public_key_hash()).await.unwrap();

            let spend_height = node.snapshot().await.height + 1;
            let utxos = {
                let state = node.inner.state.lock().await;
                state.chain.utxos().clone()
            };
            let destination = receiver.primary_address().unwrap();
            let pq_spend = |wallet: &crate::PqWallet, fee: u64| {
                let funding = wallet
                    .owned_utxos(&utxos)
                    .into_iter()
                    .next()
                    .expect("each PQ wallet has one matured funding output");
                wallet
                    .create_transaction(
                        destination,
                        funding
                            .entry
                            .output
                            .value
                            .checked_sub(Amount::from_base_units(fee))
                            .unwrap(),
                        Amount::from_base_units(fee),
                        &utxos,
                        spend_height,
                        &params,
                    )
                    .unwrap()
                    .transaction
            };
            let high_pq = pq_spend(&pq_a, 10_000);
            let middle_pq = pq_spend(&pq_c, 4_000);
            let low_pq = pq_spend(&pq_d, 1_000);

            let hybrid_output = hybrid_b_funding.transactions[0].outputs[0].clone();
            let pq_b_output = pq_b_funding.transactions[0].outputs[0].clone();
            let mut high_hybrid = Transaction {
                version: crate::PROTOCOL_VERSION,
                inputs: vec![
                    crate::TxInput {
                        previous_output: Some(crate::OutPoint {
                            txid: hybrid_b_funding.transactions[0].txid(),
                            output_index: 0,
                        }),
                        unlocking_data: Vec::new(),
                        sequence: u32::MAX,
                    },
                    crate::TxInput {
                        previous_output: Some(crate::OutPoint {
                            txid: pq_b_funding.transactions[0].txid(),
                            output_index: 0,
                        }),
                        unlocking_data: Vec::new(),
                        sequence: u32::MAX,
                    },
                ],
                outputs: vec![crate::TxOutput {
                    value: hybrid_output
                        .value
                        .checked_add(pq_b_output.value)
                        .unwrap()
                        .checked_sub(Amount::from_base_units(20_000))
                        .unwrap(),
                    recipient: destination.condition().recipient(),
                }],
                lock_time: 0,
            };
            pq_b.sign_transaction_with_classical_keys(
                &mut high_hybrid,
                &[hybrid_output, pq_b_output],
                std::slice::from_ref(&classical_b),
                &params,
            )
            .unwrap();

            // Every entry is independently consensus-valid.  The fee-rate
            // order is deliberately PQ(1), mixed(2+1=3), PQ(1), PQ(1): after
            // the first candidate, the three-input mixed transaction cannot fit
            // the remaining two units, and selection must continue to enough
            // lower-fee PQ candidates to reach the exact three-unit limit.
            for transaction in [
                high_pq.clone(),
                high_hybrid.clone(),
                middle_pq.clone(),
                low_pq.clone(),
            ] {
                node.submit_transaction(transaction).await.unwrap();
            }
            let ordered = {
                let state = node.inner.state.lock().await;
                state
                    .mempool
                    .ordered_transactions()
                    .iter()
                    .map(Transaction::txid)
                    .collect::<Vec<_>>()
            };
            assert_eq!(
                ordered,
                vec![
                    high_pq.txid(),
                    high_hybrid.txid(),
                    middle_pq.txid(),
                    low_pq.txid(),
                ]
            );

            // Reproduce the interrupted pre-correction selector's candidate
            // shape: each ordered mempool transaction is individually valid
            // and fits the count/byte limits, so the legacy builder exposes a
            // block containing all four entries.  Independent block validation
            // rejects their six-unit aggregate against the three-unit budget.
            let unbounded_legacy_shape = {
                let state = node.inner.state.lock().await;
                let all_pool_transactions = state.mempool.ordered_transactions();
                let candidate = state
                    .chain
                    .prepare_mining_block_for_recipient(
                        key1_public_key_hash().as_bytes().to_vec(),
                        all_pool_transactions,
                    )
                    .unwrap();
                assert!(matches!(
                    state.chain.utxos().compute_block_delta(&candidate, &params),
                    Err(crate::TransactionError::PostQuantumBlockInputLimit)
                ));
                candidate
            };
            assert_eq!(unbounded_legacy_shape.transactions.len(), 5);

            let template = node
                .mining_template(key1_public_key_hash().as_bytes().to_vec())
                .await
                .unwrap();
            assert_eq!(template.block.transactions.len(), 4);
            assert_eq!(template.block.transactions[1].txid(), high_pq.txid());
            assert_eq!(template.block.transactions[2].txid(), middle_pq.txid());
            assert_eq!(template.block.transactions[3].txid(), low_pq.txid());
            assert_eq!(template.fees.as_base_units(), 15_000);
            assert!(
                !template
                    .block
                    .transactions
                    .iter()
                    .any(|transaction| transaction.txid() == high_hybrid.txid())
            );

            // The exact selected cost is the active consensus budget.  Adding
            // the next PQ candidate would be one unit above it.
            let selected_cost = template.block.transactions[1..]
                .iter()
                .flat_map(|transaction| &transaction.inputs)
                .filter_map(|input| input.previous_output.as_ref())
                .filter_map(|outpoint| utxos.get(outpoint))
                .filter_map(|entry| PqOutputCondition::decode(&entry.output.recipient).ok())
                .map(|condition| condition.verification_cost())
                .sum::<usize>();
            assert_eq!(selected_cost, params.max_post_quantum_inputs_per_block);
            assert!(
                selected_cost
                    .checked_add(PqOutputCondition::pq_only(&pq_b_key).verification_cost())
                    .is_some_and(|cost| cost > params.max_post_quantum_inputs_per_block)
            );

            // Validate the unspent candidate through the existing block
            // verifier before proof of work.
            {
                let state = node.inner.state.lock().await;
                state
                    .chain
                    .utxos()
                    .compute_block_delta(&template.block, &params)
                    .expect("the selected template must satisfy block validation");
            }

            // Local mining invokes the same selector.  It confirms exactly the
            // candidates chosen by the external template and retains the
            // individually valid over-budget alternatives in the mempool.
            node.mine(1, key1_public_key_hash()).await.unwrap();
            {
                let state = node.inner.state.lock().await;
                let confirmed = state
                    .chain
                    .tip()
                    .transactions
                    .iter()
                    .map(Transaction::txid)
                    .collect::<BTreeSet<_>>();
                assert!(confirmed.contains(&high_pq.txid()));
                assert!(confirmed.contains(&middle_pq.txid()));
                assert!(confirmed.contains(&low_pq.txid()));
                assert!(!confirmed.contains(&high_hybrid.txid()));
                assert_eq!(state.mempool.len(), 1);
                assert!(state.mempool.contains(&high_hybrid.txid()));
                assert!(state.mempool.check_invariants());
                assert_eq!(
                    state.chain.tip().transactions[0].outputs[0]
                        .value
                        .as_base_units(),
                    5_000_015_000
                );
            }

            // The remaining multi-input transaction exactly consumes the next
            // block's three-unit budget, proving a mixed-input transaction at
            // the boundary after the first local block.
            let next_template = node
                .mining_template(key1_public_key_hash().as_bytes().to_vec())
                .await
                .unwrap();
            assert_eq!(next_template.block.transactions.len(), 2);
            assert_eq!(
                next_template.block.transactions[1].txid(),
                high_hybrid.txid()
            );
            node.shutdown_and_wait().await;
            drop(node);
        });
    }

    #[test]
    fn non_mining_node_refuses_rpc_without_work_and_still_relays_valid_blocks() {
        runtime().block_on(async {
            let mut params = NetworkParams::devnet();
            params.pow_limit = Hash256::from_bytes([0xff; 32]);
            let policy = DevnetPolicy::default();
            let node = start_node(NodeConfig {
                p2p_listen: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
                peers: Vec::new(),
                params,
                policy: policy.clone(),
                node_id: Some(8_201),
                data_dir: None,
                mining_enabled: false,
                ..NodeConfig::default()
            })
            .await
            .unwrap();
            let recipient = PublicKeyHash::from_bytes([0x81; 20]);
            let address = Address::new(node.params().address_prefix, recipient);
            let before = node.snapshot().await;
            let balance_before = node.balance(&address).await.unwrap();
            let rpc = start_rpc(
                node.clone(),
                SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            )
            .await
            .unwrap();

            let error = rpc_call(rpc, &format!("mine 1 {address}"))
                .await
                .unwrap_err();
            assert!(error.to_string().contains("mining is disabled"));
            assert_eq!(node.inner.mining_jobs.available_permits(), 1);
            let after = node.snapshot().await;
            assert_eq!(after.height, before.height);
            assert_eq!(after.best_hash, before.best_hash);
            assert_eq!(after.mempool_count, before.mempool_count);
            assert_eq!(node.balance(&address).await.unwrap(), balance_before);

            let mut source = complete_test_handshake(&node, &policy, 8_202).await;
            let mut healthy_peer = complete_test_handshake(&node, &policy, 8_203).await;
            let block = next_valid_block(&node, 0x82).await;
            let hash = block.hash();
            write_message(&mut source, &Message::Block(block), node.params(), &policy)
                .await
                .unwrap();
            let relayed = timeout(Duration::from_secs(1), async {
                loop {
                    match read_message(&mut healthy_peer, node.params(), &policy)
                        .await
                        .unwrap()
                    {
                        Message::Inv(items)
                            if items.iter().any(|item| {
                                item.kind == InventoryKind::Block && item.hash == hash
                            }) =>
                        {
                            break;
                        }
                        Message::Ping(nonce) => {
                            write_message(
                                &mut healthy_peer,
                                &Message::Pong(nonce),
                                node.params(),
                                &policy,
                            )
                            .await
                            .unwrap();
                        }
                        _ => {}
                    }
                }
            })
            .await;
            assert!(relayed.is_ok());
            assert_eq!(node.snapshot().await.height, 1);
            node.shutdown();
        });
    }

    #[test]
    fn mining_enabled_node_retains_mining_behavior() {
        runtime().block_on(async {
            let node = start_fast_validation_node(DevnetPolicy::default(), None, 8_211).await;
            assert!(node.mining_enabled());
            node.mine(1, PublicKeyHash::from_bytes([0x83; 20]))
                .await
                .unwrap();
            assert_eq!(node.snapshot().await.height, 1);
            node.shutdown();
        });
    }

    #[test]
    fn node3_service_explicitly_disables_mining_and_keeps_loopback_rpc() {
        assert!(!NodeConfig::default().mining_enabled);
        let service = include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/deploy/gensye-node.service"
        ));
        let command = service
            .lines()
            .find(|line| line.starts_with("ExecStart="))
            .expect("Node 3 systemd service must have an ExecStart");
        assert!(command.contains("--non-mining"));
        assert!(command.contains("--rpc-bind 127.0.0.1:8337"));
    }

    async fn complete_test_handshake(
        node: &NodeHandle,
        policy: &DevnetPolicy,
        node_id: u64,
    ) -> TcpStream {
        let mut stream = TcpStream::connect(node.p2p_address()).await.unwrap();
        let params = NetworkParams::devnet();
        let local = read_message(&mut stream, &params, policy).await.unwrap();
        let Message::Version(version) = local else {
            panic!("node did not start the handshake with Version");
        };
        write_message(
            &mut stream,
            &Message::Version(VersionMessage {
                protocol_version: NETWORK_PROTOCOL_VERSION,
                network_id: params.network_id.to_owned(),
                genesis_hash: version.genesis_hash,
                height: 0,
                best_hash: version.genesis_hash,
                node_id,
                services: 1,
                pq_consensus_profile: params.post_quantum_consensus_profile(),
            }),
            &params,
            policy,
        )
        .await
        .unwrap();
        assert_eq!(
            read_message(&mut stream, &params, policy).await.unwrap(),
            Message::VerAck
        );
        write_message(&mut stream, &Message::VerAck, &params, policy)
            .await
            .unwrap();
        assert!(matches!(
            read_message(&mut stream, &params, policy).await.unwrap(),
            Message::GetBlocks { .. }
        ));
        stream
    }

    async fn assert_ping_round_trip(stream: &mut TcpStream, policy: &DevnetPolicy, nonce: u64) {
        assert_ping_round_trip_within(stream, policy, nonce, Duration::from_millis(200)).await;
    }

    /// [`assert_ping_round_trip`] with a caller-chosen budget. Tests that hold
    /// a deterministic in-flight rendezvous pass a generous budget because the
    /// ordering guarantee comes from the rendezvous, not the clock.
    async fn assert_ping_round_trip_within(
        stream: &mut TcpStream,
        policy: &DevnetPolicy,
        nonce: u64,
        budget: Duration,
    ) {
        let params = NetworkParams::devnet();
        write_message(stream, &Message::Ping(nonce), &params, policy)
            .await
            .unwrap();
        let deadline = Instant::now() + budget;
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            let message = timeout(remaining, read_message(stream, &params, policy))
                .await
                .expect("Ping/Pong timed out")
                .expect("peer disconnected during Ping/Pong");
            match message {
                Message::Pong(value) if value == nonce => return,
                Message::Ping(value) => {
                    write_message(stream, &Message::Pong(value), &params, policy)
                        .await
                        .unwrap();
                }
                _ => {}
            }
        }
    }

    async fn wait_for_search_start(baseline: usize) {
        timeout(Duration::from_secs(5), async {
            while super::qualification_hooks::search_start_count() <= baseline {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("mining search did not commence");
    }

    async fn wait_for_mining_permits(node: &NodeHandle, permits: usize) {
        timeout(Duration::from_secs(1), async {
            while node.inner.mining_jobs.available_permits() != permits {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("mining permit did not reach the expected state");
    }

    #[test]
    fn cancelled_mining_request_keeps_worker_permit_until_search_ends() {
        runtime().block_on(async {
            let mut params = NetworkParams::devnet();
            params.pow_limit = Hash256::from_bytes([0xff; 32]);
            let node = start_node(NodeConfig {
                p2p_listen: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
                peers: Vec::new(),
                params,
                policy: DevnetPolicy::default(),
                node_id: Some(7_010),
                data_dir: None,
                mining_enabled: true,
                ..NodeConfig::default()
            })
            .await
            .unwrap();
            let recipient = PublicKeyHash::from_bytes([0x5b; 20]);
            let search_baseline = super::qualification_hooks::search_start_count();
            let mining_node = node.clone();
            let cancelled = tokio::spawn(async move {
                mining_node
                    .mine_with_test_search_delay(recipient, Duration::from_millis(300))
                    .await
            });

            wait_for_mining_permits(&node, 0).await;
            // Synchronize on the blocking search actually starting; the original
            // test raced ``spawn_blocking`` submission and aborted before it began.
            wait_for_search_start(search_baseline).await;
            cancelled.abort();
            assert!(cancelled.await.unwrap_err().is_cancelled());
            assert!(matches!(
                node.mine(1, recipient).await,
                Err(NodeError::MiningBusy)
            ));

            wait_for_mining_permits(&node, 1).await;
            node.mine(1, recipient).await.unwrap();
            node.shutdown();
        });
    }

    #[test]
    fn mining_search_keeps_state_and_peers_responsive_and_rejects_stale_work() {
        runtime().block_on(async {
            let policy = DevnetPolicy {
                handshake_timeout: Duration::from_millis(250),
                idle_timeout: Duration::from_millis(300),
                message_progress_timeout: Duration::from_millis(250),
                ping_interval: Duration::from_millis(50),
                ..DevnetPolicy::default()
            };
            // The controlled delay below is the mining workload under test;
            // keep its proof search deterministic and fast.
            let mut params = NetworkParams::devnet();
            params.pow_limit = Hash256::from_bytes([0xff; 32]);
            let node = start_node(NodeConfig {
                p2p_listen: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
                peers: Vec::new(),
                params,
                policy: policy.clone(),
                node_id: Some(7_001),
                data_dir: None,
                mining_enabled: true,
                ..NodeConfig::default()
            })
            .await
            .unwrap();
            let recipient = PublicKeyHash::from_bytes([0x5a; 20]);
            let mut established = complete_test_handshake(&node, &policy, 7_002).await;

            let mining_node = node.clone();
            let mining = tokio::spawn(async move {
                mining_node
                    .mine_with_test_search_delay(recipient, Duration::from_millis(900))
                    .await
            });
            tokio::time::sleep(Duration::from_millis(40)).await;
            assert!(matches!(
                node.mine(1, recipient).await,
                Err(NodeError::MiningBusy)
            ));

            timeout(Duration::from_millis(100), node.snapshot())
                .await
                .expect("mining search monopolized shared chain state");
            assert_ping_round_trip(&mut established, &policy, 1).await;

            let mut newcomer = complete_test_handshake(&node, &policy, 7_003).await;
            assert_ping_round_trip(&mut newcomer, &policy, 2).await;
            for nonce in 3..7 {
                tokio::time::sleep(Duration::from_millis(75)).await;
                assert_ping_round_trip(&mut established, &policy, nonce).await;
                assert_ping_round_trip(&mut newcomer, &policy, nonce + 10).await;
            }
            assert_eq!(node.snapshot().await.peer_count, 2);
            mining.await.unwrap().unwrap();
            drop(established);
            drop(newcomer);

            let stale_node = node.clone();
            let stale_mining = tokio::spawn(async move {
                stale_node
                    .mine_with_test_search_delay(recipient, Duration::from_millis(900))
                    .await
            });
            tokio::time::sleep(Duration::from_millis(40)).await;
            let mut competing = {
                let state = node.inner.state.lock().await;
                state
                    .chain
                    .prepare_mining_block(recipient, Vec::new())
                    .unwrap()
            };
            competing.mine().unwrap();
            let mut state = node.inner.state.lock().await;
            Arc::get_mut(&mut state)
                .expect("the test holds the only state owner")
                .process_block(
                    competing,
                    &node.inner.params,
                    &node.inner.policy,
                    node.inner.store.as_deref(),
                    None,
                )
                .unwrap();
            drop(state);
            assert!(matches!(
                stale_mining.await.unwrap(),
                Err(NodeError::StaleMiningCandidate)
            ));
            let snapshot = node.snapshot().await;
            assert_eq!(
                snapshot.height, 2,
                "stale candidate changed the active chain"
            );

            let shutdown_node = node.clone();
            let shutdown_mining = tokio::spawn(async move {
                shutdown_node
                    .mine_with_test_search_delay(recipient, Duration::from_millis(900))
                    .await
            });
            tokio::time::sleep(Duration::from_millis(40)).await;
            node.shutdown();
            assert!(matches!(
                shutdown_mining.await.unwrap(),
                Err(NodeError::Shutdown)
            ));
            assert_eq!(node.snapshot().await.height, 2);
        });
    }

    #[test]
    fn getdata_token_bucket_allows_burst_and_refill() {
        let start = Instant::now();
        let mut bucket = TokenBucket::full(4, start);
        assert!(bucket.try_spend(4, start, 4, 2));
        assert!(!bucket.try_spend(1, start, 4, 2));
        assert!(bucket.try_spend(2, start + Duration::from_secs(1), 4, 2));
        assert!(!bucket.try_spend(3, start + Duration::from_secs(1), 4, 2));
    }

    #[test]
    fn remote_log_limiter_suppresses_and_bounds_state() {
        let policy = DevnetPolicy {
            max_remote_log_suppression_entries: 2,
            remote_log_suppression_window: Duration::from_secs(60),
            ..DevnetPolicy::default()
        };
        let start = Instant::now();
        let address = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let mut limiter = RemoteLogLimiter::new();
        assert!(matches!(
            limiter.note(
                address,
                "handshake rejected",
                "network identity",
                start,
                &policy
            ),
            RemoteLogDecision::Log { suppressed: 0 }
        ));
        assert!(matches!(
            limiter.note(
                address,
                "handshake rejected",
                "network identity",
                start + Duration::from_secs(1),
                &policy
            ),
            RemoteLogDecision::Suppress
        ));
        assert!(matches!(
            limiter.note(
                address,
                "handshake rejected",
                "network identity",
                start + Duration::from_secs(61),
                &policy
            ),
            RemoteLogDecision::Log { suppressed: 1 }
        ));
        assert!(matches!(
            limiter.note(address, "handshake timed out", "timeout", start, &policy),
            RemoteLogDecision::Log { .. }
        ));
        assert!(matches!(
            limiter.note(
                IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2)),
                "disconnected",
                "wire protocol failed",
                start,
                &policy
            ),
            RemoteLogDecision::Log { .. }
        ));
        assert!(limiter.len() <= policy.max_remote_log_suppression_entries);
    }

    #[test]
    fn outbound_candidate_selection_deduplicates_ip_group_and_self() {
        let local = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 18444);
        let selected = select_outbound_candidates(
            vec![
                local,
                SocketAddr::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1)), 18444),
                SocketAddr::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1)), 18445),
                SocketAddr::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 200)), 18444),
                SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7)), 18444),
            ],
            local,
            8,
            7,
        );

        assert_eq!(selected.len(), 2);
        assert!(!selected.contains(&local));
        let groups = selected
            .iter()
            .map(|address| network_group(address.ip()))
            .collect::<BTreeSet<_>>();
        assert_eq!(groups.len(), selected.len());
    }

    #[test]
    fn outbound_candidate_selection_is_seed_controlled() {
        let local = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 18444);
        let peers = vec![
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)), 18444),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1)), 18444),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)), 18444),
        ];

        assert_eq!(
            select_outbound_candidates(peers.clone(), local, 3, 11),
            select_outbound_candidates(peers, local, 3, 11)
        );
    }

    #[test]
    fn sync_status_distinguishes_block_requests_from_established_peers() {
        assert_eq!(sync_status(0, true), SyncStatus::NoPeers);
        assert_eq!(sync_status(1, true), SyncStatus::Synchronizing);
        assert_eq!(sync_status(1, false), SyncStatus::Connected);
    }
    fn key1_public_key_hash() -> PublicKeyHash {
        let mut bytes = [0_u8; 32];
        bytes[31] = 1;
        let key = KeyPair::from_secret_bytes(bytes).unwrap();
        Address::from_public_key(NetworkParams::devnet().address_prefix, &key.public_key())
            .public_key_hash()
    }

    /// Signed devnet transaction spending the coinbase mined at `block_height`
    /// to the key-1 address and paying `fee` base units.
    async fn coinbase_spend(node: &NodeHandle, block_height: usize, fee: u64) -> Transaction {
        let (params, coinbase_id, previous) = {
            let state = node.inner.state.lock().await;
            let coinbase = &state.chain.blocks()[block_height].transactions[0];
            (
                state.chain.params().clone(),
                coinbase.txid(),
                coinbase.outputs[0].clone(),
            )
        };
        let mut transaction = Transaction {
            version: crate::PROTOCOL_VERSION,
            inputs: vec![crate::TxInput {
                previous_output: Some(crate::OutPoint {
                    txid: coinbase_id,
                    output_index: 0,
                }),
                unlocking_data: Vec::new(),
                sequence: u32::MAX,
            }],
            outputs: vec![crate::TxOutput {
                value: previous
                    .value
                    .checked_sub(Amount::from_base_units(fee))
                    .unwrap(),
                recipient: PublicKeyHash::from_bytes([0x5a; 20]).as_bytes().to_vec(),
            }],
            lock_time: 0,
        };
        let mut key_bytes = [0_u8; 32];
        key_bytes[31] = 1;
        let key = KeyPair::from_secret_bytes(key_bytes).unwrap();
        Wallet::from_key_pair(&params, key)
            .sign_transaction(&mut transaction, &[previous], &params)
            .unwrap();
        transaction
    }

    #[test]
    fn hostile_transaction_flood_is_throttled_and_does_not_disconnect() {
        runtime().block_on(async {
            // One submission costs at least `transaction_input_work_units` plus
            // its encoded size, so this burst admits exactly one submission per
            // peer for the lifetime of the test.
            let policy = DevnetPolicy {
                max_transaction_submit_work_per_peer_burst: 1_000,
                transaction_submit_work_per_peer_refill_per_second: 0,
                ping_interval: Duration::from_secs(60),
                ..DevnetPolicy::default()
            };
            let node = start_fast_validation_node(policy.clone(), None, 8_401).await;
            node.mine(4, key1_public_key_hash()).await.unwrap();
            let first = coinbase_spend(&node, 1, 1_000).await;
            let second = coinbase_spend(&node, 2, 1_000).await;
            let third = coinbase_spend(&node, 3, 1_000).await;
            let params = node.params().clone();

            let mut flooder = complete_test_handshake(&node, &policy, 8_402).await;
            let mut healthy = complete_test_handshake(&node, &policy, 8_403).await;

            // Flood far past the per-peer budget with repeats of one valid
            // transaction: the first is admitted and the rest are refused well
            // before signature verification.
            for _ in 0..32 {
                write_message(
                    &mut flooder,
                    &Message::Transaction(first.clone()),
                    &params,
                    &policy,
                )
                .await
                .unwrap();
            }
            // A ping round trip proves the flood was fully processed, that the
            // flooder is still connected, and that its budget is exhausted.
            assert_ping_round_trip(&mut flooder, &policy, 8_404).await;
            assert_eq!(node.snapshot().await.mempool_count, 1);
            assert_eq!(node.snapshot().await.peer_count, 2);

            // A healthy peer's submission is admitted even though the flooder
            // is throttled: per-peer accounting isolates peers.
            write_message(
                &mut healthy,
                &Message::Transaction(second.clone()),
                &params,
                &policy,
            )
            .await
            .unwrap();
            assert_ping_round_trip(&mut healthy, &policy, 8_405).await;
            assert_eq!(node.snapshot().await.mempool_count, 2);
            assert!(node.get_transaction(second.txid()).await.is_some());

            // The flooder's own later submission is dropped by its spent budget
            // instead of being admitted, disconnected or counted as a protocol
            // violation.
            write_message(
                &mut flooder,
                &Message::Transaction(third.clone()),
                &params,
                &policy,
            )
            .await
            .unwrap();
            assert_ping_round_trip(&mut flooder, &policy, 8_406).await;
            assert_eq!(node.snapshot().await.mempool_count, 2);
            assert!(node.get_transaction(third.txid()).await.is_none());
            assert_eq!(node.snapshot().await.peer_count, 2);

            let rpc = start_rpc(
                node.clone(),
                SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            )
            .await
            .unwrap();
            assert_eq!(rpc_call(rpc, "getblockcount").await.unwrap(), "4");
            node.shutdown();
        });
    }

    #[test]
    fn aggregate_submission_budget_bounds_multiple_peers() {
        runtime().block_on(async {
            // The shared budget admits exactly one submission while per-peer
            // budgets stay generous, so extra peers cannot bypass the limit.
            let policy = DevnetPolicy {
                max_transaction_submit_work_total_burst: 1_000,
                transaction_submit_work_total_refill_per_second: 0,
                ping_interval: Duration::from_secs(60),
                ..DevnetPolicy::default()
            };
            let node = start_fast_validation_node(policy.clone(), None, 8_411).await;
            node.mine(4, key1_public_key_hash()).await.unwrap();
            let first = coinbase_spend(&node, 1, 1_000).await;
            let second = coinbase_spend(&node, 2, 1_000).await;
            let params = node.params().clone();

            let mut first_peer = complete_test_handshake(&node, &policy, 8_412).await;
            let mut second_peer = complete_test_handshake(&node, &policy, 8_413).await;

            write_message(
                &mut first_peer,
                &Message::Transaction(first.clone()),
                &params,
                &policy,
            )
            .await
            .unwrap();
            assert_ping_round_trip(&mut first_peer, &policy, 8_414).await;
            assert_eq!(node.snapshot().await.mempool_count, 1);

            // The second peer's valid transaction is dropped because the shared
            // budget is exhausted, even though its own budget is untouched.
            write_message(
                &mut second_peer,
                &Message::Transaction(second.clone()),
                &params,
                &policy,
            )
            .await
            .unwrap();
            assert_ping_round_trip(&mut second_peer, &policy, 8_415).await;
            assert_eq!(node.snapshot().await.mempool_count, 1);
            assert!(node.get_transaction(second.txid()).await.is_none());
            assert_eq!(node.snapshot().await.peer_count, 2);

            // The same transaction is admissible locally, proving that only the
            // aggregate relay budget blocked it.
            node.submit_transaction(second.clone()).await.unwrap();
            assert_eq!(node.snapshot().await.mempool_count, 2);
            node.shutdown();
        });
    }

    #[test]
    fn exhausted_peer_cannot_drain_shared_transaction_budget() {
        runtime().block_on(async {
            // A classical one-input transaction costs less than 1,000 work
            // units. The first peer can submit one, but its duplicate exhausts
            // only its own allocation. Before the atomic reservation fix that
            // duplicate also consumed the shared budget and starved peer two.
            let policy = DevnetPolicy {
                max_transaction_submit_work_per_peer_burst: 1_000,
                transaction_submit_work_per_peer_refill_per_second: 0,
                max_transaction_submit_work_total_burst: 2_000,
                transaction_submit_work_total_refill_per_second: 0,
                ping_interval: Duration::from_secs(60),
                ..DevnetPolicy::default()
            };
            let node = start_fast_validation_node(policy.clone(), None, 8_416).await;
            node.mine(4, key1_public_key_hash()).await.unwrap();
            let first = coinbase_spend(&node, 1, 1_000).await;
            let second = coinbase_spend(&node, 2, 1_000).await;
            let params = node.params().clone();
            let mut exhausted = complete_test_handshake(&node, &policy, 8_417).await;
            let mut healthy = complete_test_handshake(&node, &policy, 8_418).await;

            for _ in 0..2 {
                write_message(
                    &mut exhausted,
                    &Message::Transaction(first.clone()),
                    &params,
                    &policy,
                )
                .await
                .unwrap();
            }
            assert_ping_round_trip(&mut exhausted, &policy, 8_419).await;
            assert_eq!(node.snapshot().await.mempool_count, 1);

            write_message(
                &mut healthy,
                &Message::Transaction(second.clone()),
                &params,
                &policy,
            )
            .await
            .unwrap();
            assert_ping_round_trip(&mut healthy, &policy, 8_420).await;
            assert_eq!(node.snapshot().await.mempool_count, 2);
            assert!(node.get_transaction(second.txid()).await.is_some());
            node.shutdown();
        });
    }

    #[test]
    fn pq_witnesses_receive_their_exact_relay_verification_charge() {
        use crate::post_quantum::SUPPORTED_AUTHORIZATION_SUITES_V1;
        use crate::transaction::{UNLOCKING_DATA_LENGTH, UNLOCKING_DATA_VERSION};

        let policy = DevnetPolicy {
            transaction_input_work_units: 10,
            post_quantum_verification_work_units: 100,
            ..DevnetPolicy::default()
        };
        let expected = [
            (1, UNLOCKING_DATA_VERSION, UNLOCKING_DATA_LENGTH, 0),
            (2, PQ_UNLOCKING_DATA_VERSION, PQ_UNLOCKING_DATA_LENGTH, 1),
            (3, HYBRID_UNLOCKING_DATA_VERSION, HYBRID_UNLOCKING_DATA_LENGTH, 2),
            (4, SLH_UNLOCKING_DATA_VERSION, SLH_UNLOCKING_DATA_LENGTH, 8),
            (5, SLH_HYBRID_UNLOCKING_DATA_VERSION, SLH_HYBRID_UNLOCKING_DATA_LENGTH, 9),
            (6, MIXED_UNLOCKING_DATA_VERSION, 1 + PQ_UNLOCKING_DATA_LENGTH + SLH_UNLOCKING_DATA_LENGTH, 9),
        ];
        assert_eq!(
            SUPPORTED_AUTHORIZATION_SUITES_V1.map(|suite| suite.identifier),
            expected.map(|(suite, _, _, _)| suite),
        );
        assert_eq!(PQ_RELAY_WITNESSES, expected[1..]);
        let charge = |shapes: &[(u8, usize)]| {
            let tx = Transaction {
                version: crate::PROTOCOL_VERSION,
                inputs: shapes
                    .iter()
                    .map(|&(tag, length)| crate::TxInput {
                        previous_output: None,
                        unlocking_data: vec![tag; length],
                        sequence: u32::MAX,
                    })
                    .collect(),
                outputs: Vec::new(),
                lock_time: 0,
            };
            transaction_work_units(&tx, &policy) - tx.consensus_encode().len()
        };
        for (suite, tag, length, weight) in expected {
            assert_eq!(charge(&[(tag, length)]), 10 + 100 * weight, "suite {suite}");
            assert_eq!(charge(&[(tag, length - 1)]), 10, "short witness {suite}");
            assert_eq!(charge(&[(tag, length + 1)]), 10, "long witness {suite}");
            assert_eq!(charge(&[(255, length)]), 10, "unknown version {suite}");
        }
        assert_eq!(charge(&[(0, 0)]), 10);
        assert_eq!(
            charge(&[
                (PQ_UNLOCKING_DATA_VERSION, PQ_UNLOCKING_DATA_LENGTH),
                (SLH_HYBRID_UNLOCKING_DATA_VERSION, SLH_HYBRID_UNLOCKING_DATA_LENGTH),
            ]),
            1020,
        );
    }

    #[test]
    fn capacity_rejection_is_not_a_protocol_violation() {
        runtime().block_on(async {
            let policy = DevnetPolicy {
                max_mempool_transactions: 1,
                ping_interval: Duration::from_secs(60),
                ..DevnetPolicy::default()
            };
            let node = start_fast_validation_node(policy.clone(), None, 8_421).await;
            node.mine(4, key1_public_key_hash()).await.unwrap();
            let expensive = coinbase_spend(&node, 1, 10_000).await;
            let cheap = coinbase_spend(&node, 2, 1_000).await;
            let params = node.params().clone();
            node.submit_transaction(expensive).await.unwrap();
            assert_eq!(node.snapshot().await.mempool_count, 1);

            let mut peer = complete_test_handshake(&node, &policy, 8_422).await;
            for _ in 0..8 {
                write_message(
                    &mut peer,
                    &Message::Transaction(cheap.clone()),
                    &params,
                    &policy,
                )
                .await
                .unwrap();
            }
            assert_ping_round_trip(&mut peer, &policy, 8_423).await;
            // Every submission was refused by capacity policy, none displaced
            // the higher fee rate entry already in the pool, and the peer is
            // still connected and serving: relay policy is not a protocol
            // fault.
            assert_eq!(node.snapshot().await.mempool_count, 1);
            assert_eq!(node.snapshot().await.peer_count, 1);
            assert!(node.get_transaction(cheap.txid()).await.is_none());
            node.shutdown();
        });
    }

    static CHECKPOINT_TEMP_SEQUENCE: AtomicU64 = AtomicU64::new(0);

    /// A disposable, exclusively reserved store-backed node directory for
    /// checkpoint tests. A path that already exists is never reused: stale
    /// fixture state from an interrupted or concurrent run must not be able to
    /// masquerade as this test's store.
    fn checkpoint_directory(name: &str) -> PathBuf {
        let root = std::env::temp_dir();
        for _ in 0..100 {
            let nonce = SystemTime::now()
                .duration_since(SystemTime::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos();
            let sequence = CHECKPOINT_TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed);
            let path = root.join(format!(
                "gensye-checkpoint-{name}-{}-{nonce}-{sequence}",
                std::process::id()
            ));
            match fs::create_dir(&path) {
                Ok(()) => return path,
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(error) => {
                    panic!("failed to reserve checkpoint test temp dir {path:?}: {error}")
                }
            }
        }
        panic!("failed to reserve a unique checkpoint test temp dir for {name}");
    }

    #[test]
    fn checkpoint_test_temp_directories_are_unique_and_reserved() {
        let first = checkpoint_directory("reserved");
        let second = checkpoint_directory("reserved");
        assert_ne!(first, second);
        assert!(first.is_dir());
        assert!(second.is_dir());
        let _ = fs::remove_dir_all(first);
        let _ = fs::remove_dir_all(second);
    }

    async fn chain_height(node: &NodeHandle) -> u64 {
        node.snapshot().await.height
    }

    #[test]
    fn checkpoint_interval_publishes_at_each_active_boundary() {
        runtime().block_on(async {
            let directory = checkpoint_directory("interval");
            let policy = DevnetPolicy {
                checkpoint_interval: 2,
                ..DevnetPolicy::default()
            };
            let node =
                start_fast_validation_node(policy.clone(), Some(directory.clone()), 9_700).await;
            let store = node.inner.store.clone().expect("durable store");
            assert_eq!(store.checkpoint_height().unwrap(), None);

            node.mine(3, key1_public_key_hash()).await.unwrap();
            assert_eq!(store.checkpoint_height().unwrap(), Some(2));

            node.mine(1, key1_public_key_hash()).await.unwrap();
            assert_eq!(store.checkpoint_height().unwrap(), Some(4));
            drop(store);

            // A disabled interval never publishes at all.
            node.shutdown_and_wait().await;
            drop(node);

            let disabled_directory = checkpoint_directory("interval-disabled");
            let disabled_policy = DevnetPolicy {
                checkpoint_interval: 0,
                ..DevnetPolicy::default()
            };
            let disabled = start_fast_validation_node(
                disabled_policy.clone(),
                Some(disabled_directory.clone()),
                9_701,
            )
            .await;
            disabled.mine(4, key1_public_key_hash()).await.unwrap();
            let disabled_store = disabled.inner.store.clone().expect("durable store");
            assert_eq!(disabled_store.checkpoint_height().unwrap(), None);
            drop(disabled_store);
            disabled.shutdown_and_wait().await;
            drop(disabled);

            fs::remove_dir_all(directory).unwrap();
            fs::remove_dir_all(disabled_directory).unwrap();
        });
    }

    #[test]
    #[ignore = "R4.1 checkpoint ownership-wait measurement harness"]
    fn r41_checkpoint_ownership_measurement() {
        runtime().block_on(async {
            for (offset, height) in [100_u64, 1_000, 5_000].into_iter().enumerate() {
                let directory = checkpoint_directory(&format!("ownership-{height}"));
                let policy = DevnetPolicy {
                    checkpoint_interval: height,
                    ..DevnetPolicy::default()
                };
                let mut params = NetworkParams::devnet();
                params.pow_limit = Hash256::from_bytes([0xff; 32]);
                let (store, mut chain, _) =
                    ChainStore::open(&directory, params, policy.clone()).unwrap();
                for _ in 0..height - 1 {
                    let block = chain.mine_to(key1_public_key_hash()).unwrap().clone();
                    store
                        .commit_chain(&chain, std::slice::from_ref(&block))
                        .unwrap();
                }
                drop(store);
                let node = start_fast_validation_node(
                    policy,
                    Some(directory.clone()),
                    9_900 + offset as u64,
                )
                .await;
                node.reset_validation_cost();
                node.mine(1, key1_public_key_hash()).await.unwrap();
                let cost = node.validation_cost();
                let store = node.inner.store.clone().unwrap();
                println!(
                    "R41 ownership: height={height} ownership_wait_us={} ownership_hold_us={} checkpoint_image_bytes={} db_bytes={}",
                    cost.ownership_wait_nanos / 1_000,
                    cost.ownership_hold_max_nanos / 1_000,
                    store.checkpoint_image_bytes().unwrap(),
                    fs::metadata(directory.join("gensye.redb")).unwrap().len()
                );
                drop(store);
                node.shutdown_and_wait().await;
                drop(node);
                fs::remove_dir_all(directory).unwrap();
            }
        });
    }

    /// The strongest restart evidence: a checkpoint-backed restart re-verifies
    /// exactly the uncheckpointed suffix signatures, while a full replay of the
    /// same history verifies every historical signature.
    #[test]
    fn checkpoint_restart_skips_historical_signature_verification() {
        runtime().block_on(async {
            let directory = checkpoint_directory("signatures");
            let policy = DevnetPolicy {
                checkpoint_interval: 2,
                ..DevnetPolicy::default()
            };
            let node =
                start_fast_validation_node(policy.clone(), Some(directory.clone()), 9_710).await;
            node.mine(3, key1_public_key_hash()).await.unwrap();
            let first = coinbase_spend(&node, 1, 1_000).await;
            node.submit_transaction(first).await.unwrap();
            node.mine(1, key1_public_key_hash()).await.unwrap();
            let second = coinbase_spend(&node, 2, 1_000).await;
            node.submit_transaction(second).await.unwrap();
            node.mine(1, key1_public_key_hash()).await.unwrap();

            let store = node.inner.store.clone().expect("durable store");
            assert_eq!(store.checkpoint_height().unwrap(), Some(4));
            let (blocks, work, utxos) = {
                let state = node.inner.state.lock().await;
                (
                    state.chain.blocks().to_vec(),
                    state.chain.cumulative_work(),
                    state.chain.utxos().clone(),
                )
            };
            drop(store);
            node.shutdown_and_wait().await;
            drop(node);

            let signature_observation = crate::crypto::SignatureVerificationObservation::new();
            let observed = signature_observation.clone();
            let observed_directory = directory.clone();
            let (reopened, verified, replayed_signatures) = signature_observation
                .scope(async move {
                    let reopened = start_fast_validation_node(
                        policy.clone(),
                        Some(observed_directory.clone()),
                        9_711,
                    )
                    .await;
                    let verified = observed.count();
                    {
                        let state = reopened.inner.state.lock().await;
                        let replay = Blockchain::validated_from_blocks(
                            state.chain.params().clone(),
                            blocks.clone(),
                        )
                        .unwrap();
                        assert_reorganization_matches_full_replay(&state, &replay);
                        assert_eq!(state.chain.cumulative_work(), work);
                        assert_eq!(state.chain.utxos(), &utxos);
                        assert_eq!(state.mempool.len(), 0);
                    }
                    let replayed_signatures = observed.count() - verified;
                    (reopened, verified, replayed_signatures)
                })
                .await;
            assert_eq!(
                verified, 1,
                "a checkpoint at height four must re-verify only block five's signature"
            );
            assert_eq!(
                replayed_signatures, 2,
                "full replay of the same history must verify every historical signature"
            );
            reopened.shutdown_and_wait().await;
            drop(reopened);
            fs::remove_dir_all(directory).unwrap();
        });
    }

    #[test]
    fn checkpoint_publication_failure_does_not_fail_block_commit() {
        runtime().block_on(async {
            let directory = checkpoint_directory("failure");
            let policy = DevnetPolicy {
                checkpoint_interval: 2,
                ..DevnetPolicy::default()
            };
            let node =
                start_fast_validation_node(policy.clone(), Some(directory.clone()), 9_720).await;
            let store = node.inner.store.clone().expect("durable store");
            store.fail_next_checkpoint();

            node.mine(2, key1_public_key_hash()).await.unwrap();
            assert_eq!(chain_height(&node).await, 2);
            assert_eq!(store.checkpoint_height().unwrap(), None);
            drop(store);

            // The durable block commit is intact: a restart reproduces the tip
            // through full replay, and the next boundary publishes normally.
            node.shutdown_and_wait().await;
            drop(node);
            let reopened =
                start_fast_validation_node(policy.clone(), Some(directory.clone()), 9_721).await;
            assert_eq!(chain_height(&reopened).await, 2);
            let reopened_store = reopened.inner.store.clone().expect("durable store");
            assert_eq!(reopened_store.checkpoint_height().unwrap(), None);
            reopened.mine(2, key1_public_key_hash()).await.unwrap();
            assert_eq!(reopened_store.checkpoint_height().unwrap(), Some(4));
            drop(reopened_store);
            reopened.shutdown_and_wait().await;
            drop(reopened);
            fs::remove_dir_all(directory).unwrap();
        });
    }

    #[test]
    fn checkpoint_generation_survives_cancellation_and_shutdown() {
        runtime().block_on(async {
            let directory = checkpoint_directory("cancel");
            let policy = DevnetPolicy {
                checkpoint_interval: 2,
                ..DevnetPolicy::default()
            };
            let node =
                start_fast_validation_node(policy.clone(), Some(directory.clone()), 9_730).await;
            node.mine(1, key1_public_key_hash()).await.unwrap();

            let gates_before = node.test_checkpoint_gates_entered();
            let release = node.install_test_checkpoint_gate();
            let mining = tokio::spawn({
                let node = node.clone();
                async move { node.mine(1, key1_public_key_hash()).await }
            });
            timeout(Duration::from_secs(5), async {
                while node.test_checkpoint_gates_entered() == gates_before {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .expect("the commit worker never reached the checkpoint boundary");

            // Cancel the async initiator and request shutdown while the durable
            // worker is parked at the checkpoint boundary.
            mining.abort();
            node.shutdown();
            release
                .send(())
                .expect("the checkpoint gate was still parked");
            node.shutdown_and_wait().await;

            // R3 guarantees: the worker owns completion, so both the block and
            // the checkpoint committed.
            let store = node.inner.store.clone().expect("durable store");
            assert_eq!(store.checkpoint_height().unwrap(), Some(2));
            drop(store);
            drop(node);

            let reopened =
                start_fast_validation_node(policy.clone(), Some(directory.clone()), 9_731).await;
            assert_eq!(chain_height(&reopened).await, 2);
            {
                let state = reopened.inner.state.lock().await;
                let replay = Blockchain::validated_from_blocks(
                    state.chain.params().clone(),
                    state.chain.blocks().to_vec(),
                )
                .unwrap();
                assert_reorganization_matches_full_replay(&state, &replay);
            }
            reopened.shutdown_and_wait().await;
            drop(reopened);
            fs::remove_dir_all(directory).unwrap();
        });
    }

    #[test]
    fn forced_checkpoint_publishes_at_tip() {
        runtime().block_on(async {
            let directory = checkpoint_directory("forced");
            let policy = DevnetPolicy {
                checkpoint_interval: 0,
                ..DevnetPolicy::default()
            };
            let node =
                start_fast_validation_node(policy.clone(), Some(directory.clone()), 9_740).await;
            node.mine(3, key1_public_key_hash()).await.unwrap();
            let first = coinbase_spend(&node, 1, 1_000).await;
            node.submit_transaction(first).await.unwrap();
            node.mine(1, key1_public_key_hash()).await.unwrap();

            let store = node.inner.store.clone().expect("durable store");
            assert_eq!(store.checkpoint_height().unwrap(), None);
            assert!(node.force_checkpoint().await.unwrap());
            assert_eq!(store.checkpoint_height().unwrap(), Some(4));
            drop(store);

            let blocks = {
                let state = node.inner.state.lock().await;
                state.chain.blocks().to_vec()
            };
            node.shutdown_and_wait().await;
            drop(node);

            crate::crypto::reset_signature_verifications();
            let reopened =
                start_fast_validation_node(policy.clone(), Some(directory.clone()), 9_741).await;
            // Capture the startup cost before the in-test full replay below.
            let verified = crate::crypto::signature_verifications();
            assert_eq!(chain_height(&reopened).await, 4);
            {
                let state = reopened.inner.state.lock().await;
                let replay =
                    Blockchain::validated_from_blocks(state.chain.params().clone(), blocks)
                        .unwrap();
                assert_reorganization_matches_full_replay(&state, &replay);
            }
            assert_eq!(
                verified, 0,
                "a forced checkpoint at the tip must eliminate all historical signature checks"
            );
            assert_eq!(
                crate::crypto::signature_verifications() - verified,
                1,
                "full replay of the same history must verify the confirmed spend"
            );
            reopened.shutdown_and_wait().await;
            drop(reopened);
            fs::remove_dir_all(directory).unwrap();
        });
    }

    #[test]
    fn checkpoint_restart_after_reorganization_matches_full_replay() {
        runtime().block_on(async {
            // Shallow reorganization that keeps the checkpoint block active.
            let directory = checkpoint_directory("reorg-shallow");
            let policy = DevnetPolicy {
                checkpoint_interval: 4,
                ..DevnetPolicy::default()
            };
            let node =
                start_fast_validation_node(policy.clone(), Some(directory.clone()), 9_750).await;
            node.mine(6, key1_public_key_hash()).await.unwrap();
            let store = node.inner.store.clone().expect("durable store");
            assert_eq!(store.checkpoint_height().unwrap(), Some(4));
            drop(store);

            let active = {
                let state = node.inner.state.lock().await;
                state.chain.clone()
            };
            let mut branch = Blockchain::validated_from_blocks(
                node.params().clone(),
                active.blocks()[..=4].to_vec(),
            )
            .unwrap();
            while branch.height() <= active.height() {
                branch
                    .mine_to(PublicKeyHash::from_bytes([0x92; 20]))
                    .unwrap();
            }
            for block in branch.blocks()[5..].iter().cloned() {
                process_incoming_block(&node.inner, block, Some(current_unix_time_secs()))
                    .await
                    .unwrap();
            }
            let expected = {
                let state = node.inner.state.lock().await;
                state.chain.clone()
            };
            assert_ne!(expected.tip().hash(), active.tip().hash());
            node.shutdown_and_wait().await;
            drop(node);

            let reopened =
                start_fast_validation_node(policy.clone(), Some(directory.clone()), 9_751).await;
            {
                let state = reopened.inner.state.lock().await;
                assert_reorganization_matches_full_replay(&state, &expected);
            }
            let reopened_store = reopened.inner.store.clone().expect("durable store");
            assert_eq!(reopened_store.checkpoint_height().unwrap(), Some(4));
            drop(reopened_store);
            reopened.shutdown_and_wait().await;
            drop(reopened);
            fs::remove_dir_all(directory).unwrap();

            // Deep reorganization below the checkpoint: the checkpoint is stale
            // and must be rejected in favour of full replay.
            let directory = checkpoint_directory("reorg-deep");
            let policy = DevnetPolicy {
                checkpoint_interval: 4,
                ..DevnetPolicy::default()
            };
            let node =
                start_fast_validation_node(policy.clone(), Some(directory.clone()), 9_752).await;
            node.mine(6, key1_public_key_hash()).await.unwrap();
            let active = {
                let state = node.inner.state.lock().await;
                state.chain.clone()
            };
            let mut branch = Blockchain::validated_from_blocks(
                node.params().clone(),
                active.blocks()[..=2].to_vec(),
            )
            .unwrap();
            while branch.height() <= active.height() {
                branch
                    .mine_to(PublicKeyHash::from_bytes([0x93; 20]))
                    .unwrap();
            }
            for block in branch.blocks()[3..].iter().cloned() {
                process_incoming_block(&node.inner, block, Some(current_unix_time_secs()))
                    .await
                    .unwrap();
            }
            let expected = {
                let state = node.inner.state.lock().await;
                state.chain.clone()
            };
            assert_ne!(expected.blocks()[4].hash(), active.blocks()[4].hash());
            node.shutdown_and_wait().await;
            drop(node);

            let reopened = start_fast_validation_node(policy, Some(directory.clone()), 9_753).await;
            {
                let state = reopened.inner.state.lock().await;
                assert_reorganization_matches_full_replay(&state, &expected);
            }
            reopened.shutdown_and_wait().await;
            drop(reopened);
            fs::remove_dir_all(directory).unwrap();
        });
    }

    #[test]
    fn checkpoint_restart_rejects_duplicate_and_double_spend() {
        runtime().block_on(async {
            let directory = checkpoint_directory("membership");
            let policy = DevnetPolicy {
                checkpoint_interval: 2,
                ..DevnetPolicy::default()
            };
            let node =
                start_fast_validation_node(policy.clone(), Some(directory.clone()), 9_760).await;
            node.mine(3, key1_public_key_hash()).await.unwrap();
            let first = coinbase_spend(&node, 1, 1_000).await;
            node.submit_transaction(first.clone()).await.unwrap();
            node.mine(1, key1_public_key_hash()).await.unwrap();
            let store = node.inner.store.clone().expect("durable store");
            assert_eq!(store.checkpoint_height().unwrap(), Some(4));
            drop(store);
            node.shutdown_and_wait().await;
            drop(node);

            let reopened =
                start_fast_validation_node(policy.clone(), Some(directory.clone()), 9_761).await;
            assert_eq!(chain_height(&reopened).await, 4);
            // The exact confirmed transaction is a duplicate.
            assert!(reopened.submit_transaction(first).await.is_err());
            // A fresh signature spending the same confirmed outpoint is a
            // double spend.
            let double = coinbase_spend(&reopened, 1, 2_000).await;
            assert!(reopened.submit_transaction(double).await.is_err());
            // Coinbase maturity is restored exactly: the tip coinbase is not
            // spendable at the next height.
            let immature = coinbase_spend(&reopened, 4, 1_000).await;
            assert!(reopened.submit_transaction(immature).await.is_err());
            // A mature coinbase is still spendable.
            let mature = coinbase_spend(&reopened, 2, 1_000).await;
            assert!(reopened.submit_transaction(mature).await.is_ok());
            reopened.shutdown_and_wait().await;
            drop(reopened);
            fs::remove_dir_all(directory).unwrap();
        });
    }

    /// Reads the next GetData reply, answering keepalive pings so the
    /// regression measures node work rather than timing out on keepalives.
    async fn read_getdata(stream: &mut TcpStream, policy: &DevnetPolicy) -> Vec<InventoryItem> {
        let params = NetworkParams::devnet();
        let deadline = Instant::now() + Duration::from_secs(120);
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            let message = timeout(remaining, read_message(stream, &params, policy))
                .await
                .expect("GetData reply timed out")
                .expect("peer disconnected while awaiting GetData");
            match message {
                Message::GetData(items) => return items,
                Message::Ping(value) => {
                    write_message(stream, &Message::Pong(value), &params, policy)
                        .await
                        .unwrap();
                }
                other => panic!("unexpected message while awaiting GetData: {other:?}"),
            }
        }
    }

    /// Asserts that no GetData reply arrives within `budget`, answering
    /// keepalives. Used to prove that an announced, already-confirmed
    /// transaction is not requested again.
    async fn expect_no_getdata(stream: &mut TcpStream, policy: &DevnetPolicy, budget: Duration) {
        let params = NetworkParams::devnet();
        let deadline = Instant::now() + budget;
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return;
            }
            match timeout(remaining, read_message(stream, &params, policy)).await {
                Err(_) => return,
                Ok(Err(_)) => panic!("peer disconnected while awaiting inventory silence"),
                Ok(Ok(Message::Ping(value))) => {
                    write_message(stream, &Message::Pong(value), &params, policy)
                        .await
                        .unwrap();
                }
                Ok(Ok(Message::GetData(items))) => {
                    panic!("a confirmed transaction must not be re-requested: {items:?}")
                }
                Ok(Ok(other)) => panic!("unexpected message while awaiting silence: {other:?}"),
            }
        }
    }

    /// Fabricates `height` blocks carrying `per_block` distinct transactions.
    ///
    /// The derived-index tests only need unique identifiers and block
    /// positions; these blocks are deliberately not submitted to consensus.
    fn fabricated_chain_with_transactions(height: u64, per_block: usize) -> Vec<Block> {
        let params = NetworkParams::devnet();
        let trivial_target = Hash256::from_bytes([0xff; 32]);
        let mut blocks = vec![Blockchain::new(params).blocks()[0].clone()];
        for _ in 0..height {
            let previous = blocks.last().unwrap();
            let next_height = previous.header.height + 1;
            let mut transactions = Vec::with_capacity(per_block);
            for slot in 0..per_block {
                let memo = format!("transaction index fixture {next_height}/{slot}");
                transactions.push(Transaction::coinbase(
                    next_height,
                    Amount::from_base_units(1 + slot as u64),
                    vec![slot as u8; 20],
                    memo.as_bytes(),
                ));
            }
            let mut block = Block::new(
                next_height,
                previous.hash(),
                previous.header.timestamp + 1,
                trivial_target,
                transactions,
            );
            block.mine().unwrap();
            blocks.push(block);
        }
        blocks
    }

    /// The index is derived state, so it must agree exactly with the
    /// authoritative history scan it replaces, after both `rebuild` and the
    /// incremental `extend_from` path used by ordinary tip extensions.
    #[test]
    fn confirmed_transaction_index_matches_active_history_scan() {
        let blocks = fabricated_chain_with_transactions(12, 3);
        let mut checked = 0;
        let rebuilt = ActiveChainIndex::rebuild(&blocks);
        for (position, block) in blocks.iter().enumerate() {
            for (slot, transaction) in block.transactions.iter().enumerate() {
                let id = transaction.txid();
                assert_eq!(rebuilt.transaction(&id), Some((position, slot)));
                let (found_position, found_slot) = rebuilt.transaction(&id).unwrap();
                assert_eq!(blocks[found_position].transactions[found_slot].txid(), id);
                checked += 1;
            }
        }
        assert_eq!(
            checked,
            blocks
                .iter()
                .map(|block| block.transactions.len())
                .sum::<usize>()
        );
        assert_eq!(rebuilt.transaction(&Hash256::from_bytes([0x6b; 32])), None);

        let split = 6;
        let mut extended = ActiveChainIndex::rebuild(&blocks[..split]);
        extended.extend_from(&blocks[split..]);
        for (position, block) in blocks.iter().enumerate() {
            for (slot, transaction) in block.transactions.iter().enumerate() {
                assert_eq!(
                    extended.transaction(&transaction.txid()),
                    Some((position, slot))
                );
            }
        }
        assert_eq!(extended.transactions, rebuilt.transactions);
        assert_eq!(extended.positions, rebuilt.positions);
        assert_eq!(extended.hashes, rebuilt.hashes);
    }

    /// One lookup must cost one index probe at any chain height. Before the
    /// index, the same call re-encoded every active transaction up to the
    /// match, so its work grew with the chain and with the miss distance.
    #[test]
    fn confirmed_transaction_lookup_work_is_independent_of_chain_height() {
        let small = fabricated_chain(2_000);
        let large = fabricated_chain(50_000);
        let small_index = ActiveChainIndex::rebuild(&small);
        let large_index = ActiveChainIndex::rebuild(&large);
        for (blocks, index) in [(&small, &small_index), (&large, &large_index)] {
            let position = blocks.len() / 2;
            let target = blocks[position].transactions[0].txid();
            index.reset_transaction_probe_count();
            assert_eq!(index.transaction(&target), Some((position, 0)));
            assert_eq!(
                index.transaction_probe_count(),
                1,
                "one probe per lookup at height {}",
                blocks.len()
            );
            index.reset_transaction_probe_count();
            assert_eq!(index.transaction(&Hash256::from_bytes([0x7c; 32])), None);
            assert_eq!(index.transaction_probe_count(), 1);
        }
        assert_eq!(small_index.transactions.len(), small.len());
        assert_eq!(large_index.transactions.len(), large.len());
    }

    /// Regression for Phase 11C's confirmed-transaction lookup finding.
    ///
    /// Before the active-chain transaction index, every unknown transaction
    /// item in one `inv` re-encoded and rehashed the whole active chain: 500
    /// identical unknown hashes against 5,001 active transactions cost 47.8 s
    /// of work under the exclusive state-ownership permit, so a single
    /// 16.5 KiB message stalled block validation and commit installation.
    /// The budget is deliberately generous; it only asserts that per-item
    /// work is no longer proportional to chain history.
    #[test]
    fn inventory_announcements_are_bounded_by_message_size_not_chain_history() {
        const BUDGET: Duration = Duration::from_secs(5);
        runtime().block_on(async {
            let directory = checkpoint_directory("phase11c-inventory");
            fs::create_dir_all(&directory).unwrap();
            let mut params = NetworkParams::devnet();
            params.pow_limit = Hash256::from_bytes([0xff; 32]);
            let policy = DevnetPolicy::default();
            {
                let (store, mut chain, _) =
                    ChainStore::open(&directory, params.clone(), policy.clone()).unwrap();
                let recipient = key1_public_key_hash();
                for _ in 0..5_000 {
                    let block = chain.mine_to(recipient).unwrap().clone();
                    store
                        .commit_chain(&chain, std::slice::from_ref(&block))
                        .unwrap();
                }
            }
            let node =
                start_fast_validation_node(policy.clone(), Some(directory.clone()), 9_780).await;
            assert_eq!(chain_height(&node).await, 5_000);
            let transactions: usize = {
                let state = node.inner.state.lock().await;
                state
                    .chain
                    .blocks()
                    .iter()
                    .map(|block| block.transactions.len())
                    .sum()
            };
            let mut peer = complete_test_handshake(&node, &policy, 9_781).await;

            let duplicate = InventoryItem {
                kind: InventoryKind::Transaction,
                hash: Hash256::from_bytes([0x5a; 32]),
            };
            let started = Instant::now();
            write_message(
                &mut peer,
                &Message::Inv(vec![duplicate; 500]),
                &params,
                &policy,
            )
            .await
            .unwrap();
            let items = read_getdata(&mut peer, &policy).await;
            let duplicate_elapsed = started.elapsed();
            println!(
                "{transactions} active transactions; 500 duplicate unknown tx hashes: \
                 {duplicate_elapsed:?} ({} requested)",
                items.len(),
            );
            assert!(
                duplicate_elapsed < BUDGET,
                "one inv message must not scan history per item: {duplicate_elapsed:?}"
            );
            assert_eq!(
                items.len(),
                1,
                "duplicate inventory entries collapse to one request"
            );

            let distinct: Vec<InventoryItem> = (0_u64..500)
                .map(|index| {
                    let mut bytes = [0_u8; 32];
                    bytes[..8].copy_from_slice(&index.to_le_bytes());
                    InventoryItem {
                        kind: InventoryKind::Transaction,
                        hash: Hash256::from_bytes(bytes),
                    }
                })
                .collect();
            let started = Instant::now();
            write_message(&mut peer, &Message::Inv(distinct), &params, &policy)
                .await
                .unwrap();
            let items = read_getdata(&mut peer, &policy).await;
            let distinct_elapsed = started.elapsed();
            println!(
                "500 distinct unknown tx hashes: {distinct_elapsed:?} ({} requested)",
                items.len(),
            );
            assert!(
                distinct_elapsed < BUDGET,
                "one inv message must not scan history per item: {distinct_elapsed:?}"
            );
            assert_eq!(items.len(), 500);

            // Filtering must stay semantically identical: a transaction that
            // is already confirmed in an active block is not re-requested.
            let confirmed = {
                let state = node.inner.state.lock().await;
                state.chain.blocks()[3_000].transactions[0].txid()
            };
            write_message(
                &mut peer,
                &Message::Inv(vec![InventoryItem {
                    kind: InventoryKind::Transaction,
                    hash: confirmed,
                }]),
                &params,
                &policy,
            )
            .await
            .unwrap();
            expect_no_getdata(&mut peer, &policy, Duration::from_millis(500)).await;

            node.shutdown_and_wait().await;
            drop(node);
            fs::remove_dir_all(directory).unwrap();
        });
    }

    /// The derived transaction index must equal a fresh scan of the active
    /// chain after extension, reorganization and restart.
    async fn assert_transaction_index_matches_chain(node: &NodeHandle) {
        let state = node.inner.state.lock().await;
        let expected: BTreeMap<Hash256, (usize, usize)> = state
            .chain
            .blocks()
            .iter()
            .enumerate()
            .flat_map(|(position, block)| {
                block
                    .transactions
                    .iter()
                    .enumerate()
                    .map(move |(index, transaction)| (transaction.txid(), (position, index)))
            })
            .collect();
        assert_eq!(
            state.active_index.transactions, expected,
            "the confirmed-transaction index must match the active chain exactly"
        );
    }

    /// A transaction confirmed by both the detached and the attached branch
    /// must leave the mempool exactly once, and the patched serving index must
    /// still equal a full rebuild.
    #[test]
    fn reorganization_with_a_transaction_shared_by_both_branches_is_exact() {
        runtime().block_on(async {
            let directory = checkpoint_directory("reorg-shared-transaction");
            let policy = DevnetPolicy {
                // The second reorganization ends exactly on a checkpoint
                // boundary, so the checkpoint publication path consumes the
                // same replacement delta this test validates.
                checkpoint_interval: 7,
                ..DevnetPolicy::default()
            };
            let node =
                start_fast_validation_node(policy.clone(), Some(directory.clone()), 8_612).await;
            node.mine(5, key1_public_key_hash()).await.unwrap();
            let shared = coinbase_spend(&node, 1, 1_000).await;
            let survivor = coinbase_spend(&node, 2, 1_000).await;

            let prefix = {
                let state = node.inner.state.lock().await;
                state.chain.blocks()[..=2].to_vec()
            };
            let params = node.params().clone();
            let recipient = PublicKeyHash::from_bytes([0x96; 20]);

            // First branch: the shared transaction is confirmed at height 4.
            let mut old_branch = Blockchain::validated_from_blocks(params.clone(), prefix.clone())
                .expect("the shared prefix is valid");
            let mut old_blocks = Vec::new();
            for height in 3..=6_u64 {
                let transactions = if height == 4 {
                    vec![shared.clone()]
                } else {
                    Vec::new()
                };
                let mut block = old_branch
                    .prepare_mining_block(recipient, transactions)
                    .expect("an old-branch template");
                block.mine().expect("the relaxed target must succeed");
                old_branch
                    .add_block(block.clone())
                    .expect("old branch block");
                old_blocks.push(block);
            }
            let mut first_reorganized = false;
            for block in old_blocks {
                first_reorganized |=
                    process_incoming_block(&node.inner, block, Some(current_unix_time_secs()))
                        .await
                        .expect("the old branch must be accepted")
                        .reorganized;
            }
            assert!(first_reorganized, "the four-block branch must win");
            {
                let state = node.inner.state.lock().await;
                assert_eq!(state.chain.height(), 6);
                assert!(
                    state.chain.blocks()[4]
                        .transactions
                        .iter()
                        .any(|transaction| transaction.txid() == shared.txid()),
                    "the shared transaction must be confirmed at height four"
                );
            }
            node.submit_transaction(survivor.clone()).await.unwrap();

            // Second branch: the same transaction is confirmed at height 5.
            let mut new_branch = Blockchain::validated_from_blocks(params, prefix)
                .expect("the shared prefix is valid");
            let mut new_blocks = Vec::new();
            for height in 3..=7_u64 {
                let transactions = if height == 5 {
                    vec![shared.clone()]
                } else {
                    Vec::new()
                };
                let mut block = new_branch
                    .prepare_mining_block(recipient, transactions)
                    .expect("a new-branch template");
                block.mine().expect("the relaxed target must succeed");
                new_branch
                    .add_block(block.clone())
                    .expect("new branch block");
                new_blocks.push(block);
            }
            let mut second_reorganized = false;
            for block in new_blocks {
                second_reorganized |=
                    process_incoming_block(&node.inner, block, Some(current_unix_time_secs()))
                        .await
                        .expect("the new branch must be accepted")
                        .reorganized;
            }
            assert!(second_reorganized, "the five-block branch must win");

            let state = node.inner.state.lock().await;
            assert_eq!(state.chain.tip().hash(), new_branch.tip().hash());
            assert!(
                state.chain.blocks()[5]
                    .transactions
                    .iter()
                    .any(|transaction| transaction.txid() == shared.txid()),
                "the shared transaction must be confirmed at its new height"
            );
            assert!(
                !state.mempool.contains(&shared.txid()),
                "a transaction confirmed by the attached branch must not return to the mempool"
            );
            assert!(
                state.mempool.contains(&survivor.txid()),
                "an unaffected pending transaction must survive the reorganization"
            );
            assert!(state.mempool.check_invariants());
            drop(state);
            let guard = node.inner.state.lock().await;
            assert_reorganization_matches_full_replay(&guard, &new_branch);
            drop(guard);
            let store = node.inner.store.clone().expect("durable store");
            assert_eq!(
                store.checkpoint_height().unwrap(),
                Some(7),
                "the reorganization must publish the boundary checkpoint"
            );
            drop(store);
            node.shutdown_and_wait().await;
            drop(node);

            crate::crypto::reset_signature_verifications();
            let reopened = start_fast_validation_node(policy, Some(directory.clone()), 8_613).await;
            assert_eq!(
                crate::crypto::signature_verifications(),
                0,
                "the boundary checkpoint must be accepted, not rejected into a full replay"
            );
            {
                let guard = reopened.inner.state.lock().await;
                assert_reorganization_matches_full_replay(&guard, &new_branch);
            }
            reopened.shutdown_and_wait().await;
            drop(reopened);
            fs::remove_dir_all(directory).unwrap();
        });
    }

    /// A structurally invalid block that would have carried more cumulative
    /// work must never enter the served index or change fork choice.
    #[test]
    fn higher_work_invalid_branch_cannot_enter_fork_choice() {
        runtime().block_on(async {
            let node = start_fast_validation_node(DevnetPolicy::default(), None, 8_614).await;
            node.mine(3, key1_public_key_hash()).await.unwrap();
            let active_tip = node.snapshot().await.best_hash;
            let active_work = {
                let state = node.inner.state.lock().await;
                state.chain.cumulative_work()
            };
            let prefix = {
                let state = node.inner.state.lock().await;
                state.chain.blocks()[..=2].to_vec()
            };
            let params = node.params().clone();
            let recipient = PublicKeyHash::from_bytes([0x97; 20]);
            let mut branch =
                Blockchain::validated_from_blocks(params, prefix).expect("a validated prefix");
            let mut blocks = Vec::new();
            for _ in 0..2 {
                let mut block = branch
                    .prepare_mining_block(recipient, Vec::new())
                    .expect("a branch template");
                block.mine().expect("the relaxed target must succeed");
                branch.add_block(block.clone()).expect("branch block");
                blocks.push(block);
            }

            // Offer the valid first block: it is retained as a side branch but
            // has equal work, so it must not replace the active chain.
            let first = blocks.remove(0);
            let outcome =
                process_incoming_block(&node.inner, first, Some(current_unix_time_secs()))
                    .await
                    .expect("the valid side block must be accepted");
            assert!(!outcome.reorganized);
            assert_eq!(node.snapshot().await.best_hash, active_tip);

            // Corrupt the merkle root of the block that would have made the
            // branch heavier, then re-mine it so proof of work is not the
            // rejection reason.
            let mut invalid = blocks.pop().expect("the second branch block");
            invalid.header.merkle_root = Hash256::from_bytes([0x5a; 32]);
            invalid.mine().expect("re-mine the corrupted block");
            let invalid_hash = invalid.hash();
            let rejected =
                process_incoming_block(&node.inner, invalid, Some(current_unix_time_secs())).await;
            assert!(
                rejected.is_err(),
                "an invalid higher-work block must be rejected"
            );

            let state = node.inner.state.lock().await;
            assert_eq!(state.chain.tip().hash(), active_tip);
            assert_eq!(state.chain.height(), 3);
            assert_eq!(state.chain.cumulative_work(), active_work);
            assert!(
                !state.contains_block(&invalid_hash),
                "a rejected block must not enter the known-block index"
            );
            assert!(state.mempool.check_invariants());
            drop(state);
            node.shutdown_and_wait().await;
        });
    }

    /// The incremental reorganization patch must produce exactly the index a
    /// full rebuild would, including when a transaction is confirmed by both
    /// the detached and the attached branch.
    #[test]
    fn active_chain_index_reorganization_patch_matches_full_rebuild() {
        let params = NetworkParams::devnet();
        let recipient = PublicKeyHash::from_bytes([0x7a; 20]);

        let make_block = |height: u64, previous: Hash256, transactions: Vec<Transaction>| {
            Block::new(
                height,
                previous,
                params.genesis_timestamp + height,
                params.pow_limit,
                transactions,
            )
        };
        let coinbase = |height: u64| {
            Transaction::coinbase(
                height,
                Amount::ZERO,
                recipient.as_bytes().to_vec(),
                b"index-patch",
            )
        };

        let mut chain = vec![make_block(0, Hash256::ZERO, vec![coinbase(0)])];
        for height in 1..=2_u64 {
            let previous = chain.last().unwrap().hash();
            chain.push(make_block(height, previous, vec![coinbase(height)]));
        }
        let shared_prefix_transaction = coinbase(1);

        // A regular transaction that both branches confirm, at different
        // heights, plus a second one unique to the detached branch.
        let shared_transaction = Transaction {
            version: crate::PROTOCOL_VERSION,
            inputs: vec![crate::TxInput {
                previous_output: Some(crate::OutPoint {
                    txid: shared_prefix_transaction.txid(),
                    output_index: 0,
                }),
                unlocking_data: vec![1, 2, 3],
                sequence: 0,
            }],
            outputs: vec![crate::TxOutput {
                value: Amount::ZERO,
                recipient: recipient.as_bytes().to_vec(),
            }],
            lock_time: 0,
        };
        let detached_only = Transaction {
            lock_time: 1,
            ..shared_transaction.clone()
        };

        let mut old_chain = chain.clone();
        for height in 3..=5_u64 {
            let previous = old_chain.last().unwrap().hash();
            let mut transactions = vec![coinbase(height)];
            if height == 3 {
                transactions.push(shared_transaction.clone());
            }
            if height == 4 {
                transactions.push(detached_only.clone());
            }
            old_chain.push(make_block(height, previous, transactions));
        }
        let mut new_chain = chain.clone();
        for height in 3..=6_u64 {
            let previous = new_chain.last().unwrap().hash();
            let mut transactions = vec![coinbase(height)];
            if height == 5 {
                transactions.push(shared_transaction.clone());
            }
            new_chain.push(make_block(height, previous, transactions));
        }

        let mut index = ActiveChainIndex::rebuild(&old_chain);
        index.apply_reorganization(2, &old_chain[3..], &new_chain[3..]);
        let rebuilt = ActiveChainIndex::rebuild(&new_chain);

        assert_eq!(index.hashes, rebuilt.hashes);
        assert_eq!(index.positions, rebuilt.positions);
        assert_eq!(index.transactions, rebuilt.transactions);
        assert_eq!(
            index.transactions.get(&shared_transaction.txid()),
            Some(&(5, 1)),
            "a transaction confirmed by the attached branch must move to its new position"
        );
        assert!(
            !index.transactions.contains_key(&detached_only.txid()),
            "a detached-only transaction must leave the index"
        );
        assert_eq!(
            index.transactions.get(&shared_prefix_transaction.txid()),
            Some(&(1, 0)),
            "the shared prefix must retain its transaction mapping"
        );
    }

    #[test]
    fn active_chain_blocks_are_not_retained_in_the_served_side_index() {
        runtime().block_on(async {
            let node = start_fast_validation_node(DevnetPolicy::default(), None, 9_681).await;
            node.mine(4, key1_public_key_hash()).await.unwrap();
            {
                let state = node.inner.state.lock().await;
                assert!(
                    state.block_index.is_empty(),
                    "no active block body may be retained twice"
                );
                for block in state.chain.blocks() {
                    assert!(state.known_block(&block.hash()).is_some());
                }
            }
            let hash = node
                .block_hash_at_height(2)
                .await
                .expect("the fixture covers height two");
            assert!(
                node.get_block(hash).await.is_some(),
                "active blocks remain served"
            );
            assert_eq!(
                node.block_count().await,
                5,
                "every active block is counted exactly once"
            );
            node.shutdown_and_wait().await;
        });
    }

    #[test]
    fn getdata_batch_serves_active_items_and_not_found_in_request_order() {
        runtime().block_on(async {
            let policy = DevnetPolicy::default();
            let node = start_fast_validation_node(policy.clone(), None, 9_685).await;
            node.mine(3, key1_public_key_hash()).await.unwrap();
            let (block_hash, transaction_id) = {
                let state = node.inner.state.lock().await;
                (
                    state.chain.blocks()[2].hash(),
                    state.chain.blocks()[1].transactions[0].txid(),
                )
            };
            let unknown = Hash256::from_bytes([0xad; 32]);
            let mut peer = complete_test_handshake(&node, &policy, 9_686).await;
            let params = NetworkParams::devnet();
            write_message(
                &mut peer,
                &Message::GetData(vec![
                    InventoryItem {
                        kind: InventoryKind::Block,
                        hash: block_hash,
                    },
                    InventoryItem {
                        kind: InventoryKind::Transaction,
                        hash: transaction_id,
                    },
                    InventoryItem {
                        kind: InventoryKind::Transaction,
                        hash: unknown,
                    },
                ]),
                &params,
                &policy,
            )
            .await
            .unwrap();

            let mut responses = Vec::new();
            timeout(Duration::from_secs(5), async {
                while responses.len() < 3 {
                    match read_message(&mut peer, &params, &policy).await.unwrap() {
                        Message::Block(block) => responses.push(("block", block.hash().to_hex())),
                        Message::Transaction(transaction) => {
                            responses.push(("transaction", transaction.txid().to_hex()))
                        }
                        Message::NotFound(items) => {
                            responses.push(("not_found", items[0].hash.to_hex()))
                        }
                        Message::Ping(value) => {
                            write_message(&mut peer, &Message::Pong(value), &params, &policy)
                                .await
                                .unwrap();
                        }
                        _ => {}
                    }
                }
            })
            .await
            .expect("GetData replies timed out");
            assert_eq!(
                responses,
                vec![
                    ("block", block_hash.to_hex()),
                    ("transaction", transaction_id.to_hex()),
                    ("not_found", unknown.to_hex()),
                ]
            );
            node.shutdown_and_wait().await;
        });
    }

    #[test]
    fn inventory_filtering_does_not_wait_for_a_validation_snapshot() {
        runtime().block_on(async {
            let node = start_fast_validation_node(DevnetPolicy::default(), None, 9_682).await;
            node.mine(3, key1_public_key_hash()).await.unwrap();
            let block = key1_block(&node, Vec::new()).await;
            let gates_before = node.test_block_validation_gates_entered();
            let release = node.install_test_block_validation_gate();
            let parked = {
                let node = node.clone();
                tokio::spawn(async move {
                    process_incoming_block(&node.inner, block, Some(current_unix_time_secs())).await
                })
            };
            timeout(Duration::from_secs(10), async {
                while node.test_block_validation_gates_entered() == gates_before {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .expect("the validation worker must park");

            let (sender, _receiver) =
                test_outbound_sender(4_096, 1 << 20, Arc::new(Semaphore::new(1 << 20)));
            let items = (0..64_u8)
                .map(|index| InventoryItem {
                    kind: InventoryKind::Transaction,
                    hash: Hash256::from_bytes([index; 32]),
                })
                .collect();
            timeout(
                Duration::from_secs(5),
                handle_message(
                    &node.inner,
                    SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 45_001),
                    &sender,
                    Message::Inv(items),
                ),
            )
            .await
            .expect("inventory filtering must not wait for block validation")
            .expect("the inventory announcement is accepted");

            release
                .send(())
                .expect("the parked worker is still waiting");
            parked
                .await
                .expect("the parked acceptance task")
                .expect("the valid block is accepted after release");
            node.shutdown_and_wait().await;
        });
    }

    #[test]
    fn side_index_serves_detached_blocks_and_survives_restart() {
        runtime().block_on(async {
            let directory =
                std::env::temp_dir().join(format!("gensye-phase11d-reorg-{}", monotonic_nonce()));
            let policy = DevnetPolicy::default();
            let node =
                start_fast_validation_node(policy.clone(), Some(directory.clone()), 9_683).await;
            node.mine(4, key1_public_key_hash()).await.unwrap();
            let detached_tip = node.snapshot().await.best_hash;
            let (params, prefix) = {
                let state = node.inner.state.lock().await;
                (
                    state.chain.params().clone(),
                    state.chain.blocks()[..=1].to_vec(),
                )
            };
            let mut branch =
                Blockchain::validated_from_blocks(params, prefix).expect("a validated branch");
            let mut branch_blocks = Vec::new();
            for _ in 0..4 {
                branch_blocks.push(
                    branch
                        .mine_to(PublicKeyHash::from_bytes([0x92; 20]))
                        .expect("the branch block must mine")
                        .clone(),
                );
            }
            let mut reorganized = false;
            for block in branch_blocks {
                let outcome =
                    process_incoming_block(&node.inner, block, Some(current_unix_time_secs()))
                        .await
                        .expect("a valid branch block must be accepted");
                reorganized |= outcome.reorganized;
            }
            assert!(reorganized, "the longer branch must reorganize");
            assert!(
                node.get_block(detached_tip).await.is_some(),
                "detached active blocks remain served"
            );
            {
                let state = node.inner.state.lock().await;
                assert!(
                    state.block_index.contains_key(&detached_tip),
                    "the detached suffix is a side branch"
                );
                for block in state.chain.blocks() {
                    assert!(
                        !state.block_index.contains_key(&block.hash()),
                        "no active body is duplicated in the side index"
                    );
                }
            }
            assert_transaction_index_matches_chain(&node).await;

            let final_tip = node.snapshot().await.best_hash;
            node.shutdown_and_wait().await;
            drop(node);
            let reopened = start_fast_validation_node(policy, Some(directory.clone()), 9_684).await;
            assert_eq!(reopened.snapshot().await.best_hash, final_tip);
            assert!(
                reopened.get_block(detached_tip).await.is_some(),
                "restart preserves detached side blocks"
            );
            assert_transaction_index_matches_chain(&reopened).await;
            reopened.shutdown_and_wait().await;
            drop(reopened);
            fs::remove_dir_all(directory).unwrap();
        });
    }
}

// Phase 18F test-only synchronization hook. Compiled only under cfg(test);
// it changes no production behavior and records when the blocking mining
// search actually begins so tests can synchronize on search commencement
// instead of racing the `spawn_blocking` submission.
#[cfg(test)]
pub(crate) mod qualification_hooks {
    use std::sync::atomic::{AtomicUsize, Ordering};

    static SEARCH_STARTS: AtomicUsize = AtomicUsize::new(0);

    pub fn search_started() {
        SEARCH_STARTS.fetch_add(1, Ordering::SeqCst);
    }

    pub fn search_start_count() -> usize {
        SEARCH_STARTS.load(Ordering::SeqCst)
    }
}
