//! Redb storage for derived authenticated membership indexes.
//!
//! The node's derived indexes use these tables to retain proof roots. The
//! authoritative chain database and its recovery ordering remain owned by
//! [`crate::storage`].
//!
//! The storage contract is deliberately narrow:
//!
//! * nodes are addressed by their Stage 1 canonical hash and stored as their
//!   canonical encoding, with no second trie implementation here;
//! * every read is fallible - a missing or hash-mismatched node is an error,
//!   never "absent";
//! * full-tree publication audits every reachable node before publishing;
//! * incremental publication opens affected paths from a previously
//!   published root and reuses unchanged content-addressed subtrees;
//! * publication inserts only nodes reachable from the new root, so the Stage
//!   1 hand-off's historical orphans are not written as part of the new root;
//! * root publication is one redb write transaction, so the previous root is
//!   intact if anything fails;
//! * a root that must survive collection is published and pinned in one
//!   transaction, closing the publish-then-pin race;
//! * reclamation marks from every pinned root inside the same write
//!   transaction that deletes nodes and prunes obsolete root records, so a
//!   reachable node cannot be swept and a root record cannot outlive its nodes.
//!
//! Reads never trust the cache as truth. Cache entries are only created after
//! the row has been decoded and re-hashed against the requested identity.
//! [`MembershipStore::with_batch_reader`] scopes a read transaction to one
//! synchronous closure; the older long-lived reader remains only as the
//! pessimistic comparison implementation.

use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    fmt, fs,
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, Instant},
};

use redb::{Database, ReadableTable, ReadableTableMetadata, TableDefinition};

use crate::Hash256;
use crate::membership::{
    DeltaUpdate, Domain, MAX_KEY_BITS, MAX_NODE_BYTES, MembershipChange, MembershipError,
    MembershipKey, MembershipTree, Node, apply_membership_delta, apply_state_delta,
    empty_root_hash,
};

/// Immutable node rows: canonical node hash -> canonical node encoding.
pub const NODES_TABLE: TableDefinition<&[u8], &[u8]> = TableDefinition::new("r42a_nodes_v1");
/// Published roots: domain tag || root hash -> root record.
pub const ROOTS_TABLE: TableDefinition<&[u8], &[u8]> = TableDefinition::new("r42a_roots_v1");
/// Root retention: domain tag || root hash -> pin count.
pub const PINS_TABLE: TableDefinition<&[u8], u64> = TableDefinition::new("r42a_root_pins_v1");

const ROOT_RECORD_VERSION: u8 = 1;
const ROOT_RECORD_LEN: usize = 18;
const ROOT_KEY_LEN: usize = 33;

/// Why a membership storage operation could not produce an answer.
#[derive(Debug)]
pub enum MembershipStoreError {
    Io(std::io::Error),
    Database(String),
    MissingNode(Hash256),
    NodeHashMismatch { requested: Hash256, actual: Hash256 },
    MissingRoot(Hash256),
    Corrupt(&'static str),
    CorruptOwned(String),
    KeyCountMismatch { expected: usize, actual: usize },
    PinUnderflow(Hash256),
    NoRetainedRoots,
    DepthExceeded { depth: usize },
    NodeTooLarge { length: usize },
    Membership(MembershipError),
}

impl From<MembershipError> for MembershipStoreError {
    fn from(error: MembershipError) -> Self {
        Self::Membership(error)
    }
}

impl fmt::Display for MembershipStoreError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(error) => write!(formatter, "membership store io error: {error}"),
            Self::Database(error) => write!(formatter, "membership store database error: {error}"),
            Self::MissingNode(hash) => write!(formatter, "membership node {hash} is missing"),
            Self::NodeHashMismatch { requested, actual } => write!(
                formatter,
                "membership node is stored as {requested} but hashes to {actual}"
            ),
            Self::MissingRoot(root) => write!(formatter, "membership root {root} is not published"),
            Self::Corrupt(reason) => write!(formatter, "corrupt membership store: {reason}"),
            Self::CorruptOwned(reason) => write!(formatter, "corrupt membership store: {reason}"),
            Self::KeyCountMismatch { expected, actual } => write!(
                formatter,
                "published key count {expected} differs from the authenticated count {actual}"
            ),
            Self::PinUnderflow(root) => {
                write!(formatter, "membership root {root} has no pin to release")
            }
            Self::NoRetainedRoots => {
                write!(
                    formatter,
                    "membership collection refused: no root is retained"
                )
            }
            Self::DepthExceeded { depth } => {
                write!(
                    formatter,
                    "membership store traversal exceeded depth {depth}"
                )
            }
            Self::NodeTooLarge { length } => write!(
                formatter,
                "membership node row is {length} bytes, above the {MAX_NODE_BYTES}-byte bound"
            ),
            Self::Membership(error) => write!(formatter, "membership engine error: {error}"),
        }
    }
}

impl std::error::Error for MembershipStoreError {}

fn database(error: impl std::error::Error) -> MembershipStoreError {
    MembershipStoreError::Database(error.to_string())
}

/// Authenticated metadata committed with one root.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RootRecord {
    pub domain: Domain,
    pub root: Hash256,
    pub key_count: usize,
    pub node_count: usize,
}

impl RootRecord {
    /// Canonical record encoding: version, domain, key count, node count.
    pub fn encode(&self) -> [u8; ROOT_RECORD_LEN] {
        let mut output = [0_u8; ROOT_RECORD_LEN];
        output[0] = ROOT_RECORD_VERSION;
        output[1] = self.domain.tag();
        output[2..10].copy_from_slice(&(self.key_count as u64).to_be_bytes());
        output[10..18].copy_from_slice(&(self.node_count as u64).to_be_bytes());
        output
    }

    /// Strictly decode one root record for `root`.
    pub fn decode(root: Hash256, bytes: &[u8]) -> Result<Self, MembershipStoreError> {
        if bytes.len() != ROOT_RECORD_LEN {
            return Err(MembershipStoreError::Corrupt(
                "root record has the wrong length",
            ));
        }
        if bytes[0] != ROOT_RECORD_VERSION {
            return Err(MembershipStoreError::Corrupt(
                "unsupported root record version",
            ));
        }
        let domain = Domain::from_tag(bytes[1])?;
        let key_count = read_usize(&bytes[2..10])?;
        let node_count = read_usize(&bytes[10..18])?;
        let empty = empty_root_hash(domain);
        if root == empty {
            if key_count != 0 || node_count != 0 {
                return Err(MembershipStoreError::Corrupt(
                    "empty root carries a non-empty record",
                ));
            }
        } else if node_count == 0 || key_count == 0 {
            return Err(MembershipStoreError::Corrupt(
                "non-empty root carries an empty record",
            ));
        }
        Ok(Self {
            domain,
            root,
            key_count,
            node_count,
        })
    }
}

fn read_usize(bytes: &[u8]) -> Result<usize, MembershipStoreError> {
    let mut array = [0_u8; 8];
    array.copy_from_slice(bytes);
    usize::try_from(u64::from_be_bytes(array))
        .map_err(|_| MembershipStoreError::Corrupt("record count does not fit usize"))
}

/// Domain-tagged root key: `domain tag || root hash`.
pub fn root_key(domain: Domain, root: Hash256) -> [u8; ROOT_KEY_LEN] {
    let mut key = [0_u8; ROOT_KEY_LEN];
    key[0] = domain.tag();
    key[1..].copy_from_slice(root.as_bytes());
    key
}

fn parse_root_key(bytes: &[u8]) -> Result<(Domain, Hash256), MembershipStoreError> {
    if bytes.len() != ROOT_KEY_LEN {
        return Err(MembershipStoreError::Corrupt(
            "root key has the wrong length",
        ));
    }
    let domain = Domain::from_tag(bytes[0])?;
    let mut hash = [0_u8; 32];
    hash.copy_from_slice(&bytes[1..]);
    Ok((domain, Hash256::from_bytes(hash)))
}

fn hash_from_row(bytes: &[u8]) -> Result<Hash256, MembershipStoreError> {
    if bytes.len() != 32 {
        return Err(MembershipStoreError::Corrupt("node key is not 32 bytes"));
    }
    let mut hash = [0_u8; 32];
    hash.copy_from_slice(bytes);
    Ok(Hash256::from_bytes(hash))
}

/// How one reader obtains database transactions.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReadMode {
    /// One read transaction for the whole reader, with a bounded node cache.
    Batched,
    /// A fresh read transaction for every node read, with no cache. This is
    /// the pessimistic comparison point, not a production option.
    PerNodeTransaction,
}

/// Cumulative work counters for one reader.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ReadStats {
    pub node_requests: u64,
    pub database_reads: u64,
    pub cache_hits: u64,
    pub cache_misses: u64,
    pub cache_evictions: u64,
    pub hash_verifications: u64,
    pub read_transactions: u64,
    pub bytes_read: u64,
    pub max_depth: u64,
    pub peak_cache_bytes: u64,
}

/// Result of one closure-scoped batch read.
#[derive(Debug)]
pub struct BatchReadOutcome<T> {
    pub value: T,
    pub stats: ReadStats,
    pub elapsed: Duration,
}

/// Storage work performed by one incremental publication.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct DeltaStoreStats {
    /// Node rows requested from the base trie.
    pub node_database_reads: u64,
    /// Encoded bytes returned by those node reads.
    pub node_read_bytes: u64,
    /// Nodes constructed on replacement paths and reachable from the new root.
    pub staged_nodes: u64,
    /// Encoded bytes of those reachable replacement nodes.
    pub staged_bytes: u64,
    /// Rows actually inserted; a reused content-addressed node is not counted.
    pub inserted_node_rows: u64,
    /// Encoded bytes of rows actually inserted.
    pub inserted_node_bytes: u64,
    /// Complete redb write transaction duration, including commit.
    pub write_transaction_nanos: u64,
}

/// Atomic incremental publication result.
#[derive(Debug)]
pub struct DeltaPublication {
    pub update: DeltaUpdate,
    pub record: RootRecord,
    pub pins: u64,
    pub storage: DeltaStoreStats,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum DeltaAbortPoint {
    BeforeStaging,
    DuringNodeWrites,
    BeforeRootPublication,
    AfterMetadataPreparation,
    BeforeCommit,
    AfterCommit,
}

impl ReadStats {
    pub fn reset(&mut self) {
        *self = Self::default();
    }
}

struct CacheEntry {
    node: Arc<Node>,
    bytes: usize,
    tick: u64,
}

/// A bounded least-recently-used cache of authenticated nodes.
///
/// Entries are inserted only after decoding and hash verification, so a cache
/// hit is a previously authenticated node, never an unchecked row.
struct NodeCache {
    entries: HashMap<Hash256, CacheEntry>,
    order: BTreeMap<u64, Hash256>,
    bytes: usize,
    limit_bytes: usize,
    tick: u64,
    evictions: u64,
    peak_bytes: usize,
}

impl NodeCache {
    fn new(limit_bytes: usize) -> Self {
        Self {
            entries: HashMap::new(),
            order: BTreeMap::new(),
            bytes: 0,
            limit_bytes,
            tick: 0,
            evictions: 0,
            peak_bytes: 0,
        }
    }

    fn get(&mut self, hash: &Hash256) -> Option<Arc<Node>> {
        let entry = self.entries.get(hash)?;
        let node = Arc::clone(&entry.node);
        let previous = entry.tick;
        self.order.remove(&previous);
        self.tick = self.tick.wrapping_add(1);
        if let Some(entry) = self.entries.get_mut(hash) {
            entry.tick = self.tick;
        }
        self.order.insert(self.tick, *hash);
        Some(node)
    }

    fn insert(&mut self, hash: Hash256, node: Arc<Node>, bytes: usize) {
        if self.limit_bytes == 0 {
            return;
        }
        if let Some(existing) = self.entries.remove(&hash) {
            self.order.remove(&existing.tick);
            self.bytes = self.bytes.saturating_sub(existing.bytes);
        }
        while self.bytes.saturating_add(bytes) > self.limit_bytes && !self.order.is_empty() {
            let Some((tick, evicted)) = self.order.pop_first() else {
                break;
            };
            if let Some(entry) = self.entries.remove(&evicted) {
                debug_assert_eq!(entry.tick, tick);
                self.bytes = self.bytes.saturating_sub(entry.bytes);
                self.evictions = self.evictions.saturating_add(1);
            }
        }
        if bytes > self.limit_bytes {
            return;
        }
        self.tick = self.tick.wrapping_add(1);
        self.entries.insert(
            hash,
            CacheEntry {
                node,
                bytes,
                tick: self.tick,
            },
        );
        self.order.insert(self.tick, hash);
        self.bytes = self.bytes.saturating_add(bytes);
        self.peak_bytes = self.peak_bytes.max(self.bytes);
    }
}
fn read_node_from<T>(table: &T, hash: Hash256) -> Result<(Arc<Node>, usize), MembershipStoreError>
where
    T: ReadableTable<&'static [u8], &'static [u8]>,
{
    let Some(value) = table.get(hash.as_bytes().as_slice()).map_err(database)? else {
        return Err(MembershipStoreError::MissingNode(hash));
    };
    let bytes = value.value();
    if bytes.len() > MAX_NODE_BYTES {
        return Err(MembershipStoreError::NodeTooLarge {
            length: bytes.len(),
        });
    }
    let node = Node::decode_any(bytes)?;
    if node.hash() != hash {
        return Err(MembershipStoreError::NodeHashMismatch {
            requested: hash,
            actual: node.hash(),
        });
    }
    Ok((Arc::new(node), bytes.len()))
}

/// A reader over one database snapshot.
///
/// In [`ReadMode::Batched`] the reader holds one redb read transaction for its
/// whole lifetime and a bounded LRU node cache. In
/// [`ReadMode::PerNodeTransaction`] every node read opens and closes its own
/// read transaction and nothing is cached; it exists only to quantify the cost
/// of naive access.
pub struct StoreReader<'a> {
    store: &'a MembershipStore,
    txn: Option<redb::ReadTransaction>,
    cache: NodeCache,
    mode: ReadMode,
    stats: ReadStats,
}

impl<'a> StoreReader<'a> {
    fn new(
        store: &'a MembershipStore,
        mode: ReadMode,
        cache_bytes: usize,
    ) -> Result<Self, MembershipStoreError> {
        let mut stats = ReadStats::default();
        let txn = match mode {
            ReadMode::Batched => {
                stats.read_transactions = 1;
                Some(store.db.begin_read().map_err(database)?)
            }
            ReadMode::PerNodeTransaction => None,
        };
        Ok(Self {
            store,
            txn,
            cache: NodeCache::new(match mode {
                ReadMode::Batched => cache_bytes,
                ReadMode::PerNodeTransaction => 0,
            }),
            mode,
            stats,
        })
    }

    /// Reader mode.
    pub const fn mode(&self) -> ReadMode {
        self.mode
    }

    /// Cumulative work counters.
    pub fn stats(&self) -> ReadStats {
        ReadStats {
            cache_evictions: self.cache.evictions,
            peak_cache_bytes: self.cache.peak_bytes as u64,
            ..self.stats
        }
    }

    /// Reset cumulative work counters without dropping cached nodes.
    pub fn reset_stats(&mut self) {
        self.stats.reset();
        self.cache.evictions = 0;
        self.cache.peak_bytes = self.cache.bytes;
    }

    /// Cached node bytes.
    pub fn cached_bytes(&self) -> usize {
        self.cache.bytes
    }

    fn read_node(&mut self, hash: Hash256) -> Result<Arc<Node>, MembershipStoreError> {
        self.stats.node_requests = self.stats.node_requests.saturating_add(1);
        if let Some(node) = self.cache.get(&hash) {
            self.stats.cache_hits = self.stats.cache_hits.saturating_add(1);
            return Ok(node);
        }
        self.stats.cache_misses = self.stats.cache_misses.saturating_add(1);
        let (node, bytes) = match self.mode {
            ReadMode::Batched => {
                let txn = self.txn.as_ref().ok_or(MembershipStoreError::Corrupt(
                    "batched reader has no transaction",
                ))?;
                let table = txn.open_table(NODES_TABLE).map_err(database)?;
                read_node_from(&table, hash)?
            }
            ReadMode::PerNodeTransaction => {
                let txn = self.store.db.begin_read().map_err(database)?;
                self.stats.read_transactions = self.stats.read_transactions.saturating_add(1);
                let table = txn.open_table(NODES_TABLE).map_err(database)?;
                read_node_from(&table, hash)?
            }
        };
        self.stats.database_reads = self.stats.database_reads.saturating_add(1);
        self.stats.hash_verifications = self.stats.hash_verifications.saturating_add(1);
        self.stats.bytes_read = self.stats.bytes_read.saturating_add(bytes as u64);
        self.cache.insert(hash, Arc::clone(&node), bytes);
        Ok(node)
    }

    /// Exact membership of `key` under a published root.
    ///
    /// The walk is authenticating: every node is decoded and re-hashed against
    /// the identity its parent committed. A missing or corrupted node fails
    /// the whole lookup; it is never answered as absence.
    pub fn contains(
        &mut self,
        root: Hash256,
        key: &MembershipKey,
    ) -> Result<bool, MembershipStoreError> {
        if root == empty_root_hash(key.domain()) {
            return Ok(false);
        }
        let mut expected = root;
        for depth in 0..=MAX_KEY_BITS {
            let node = self.read_node(expected)?;
            self.stats.max_depth = self.stats.max_depth.max((depth + 1) as u64);
            if let Some(leaf) = node.leaf_key() {
                return Ok(leaf == *key);
            }
            let prefix_len = node
                .prefix_len()
                .ok_or(MembershipStoreError::Corrupt("branch node has no prefix"))?;
            let (left, right) = node
                .children()
                .ok_or(MembershipStoreError::Corrupt("branch node has no children"))?;
            let bit = key.bit(prefix_len).ok_or(MembershipStoreError::Corrupt(
                "split bit is outside the key width",
            ))?;
            expected = if bit { right } else { left };
        }
        Err(MembershipStoreError::DepthExceeded {
            depth: MAX_KEY_BITS,
        })
    }

    /// Exact membership for a batch of keys under one snapshot.
    ///
    /// Any storage failure fails the entire batch; partial answers are never
    /// returned.
    pub fn contains_many(
        &mut self,
        root: Hash256,
        keys: &[MembershipKey],
    ) -> Result<Vec<bool>, MembershipStoreError> {
        let mut answers = Vec::with_capacity(keys.len());
        for key in keys {
            answers.push(self.contains(root, key)?);
        }
        Ok(answers)
    }
}

/// A batch reader whose read transaction cannot escape this wrapper.
///
/// Values are constructed only by [`MembershipStore::with_batch_reader`].
/// The underlying redb read transaction is dropped before that method returns,
/// including on an early `Err` return or panic from the caller's closure.
pub struct ScopedBatchReader<'a> {
    inner: StoreReader<'a>,
    cache_limit_bytes: usize,
}

impl ScopedBatchReader<'_> {
    /// Bounded cache capacity selected for this batch.
    pub const fn cache_limit_bytes(&self) -> usize {
        self.cache_limit_bytes
    }

    /// Current cache occupancy.
    pub fn cached_bytes(&self) -> usize {
        self.inner.cached_bytes()
    }

    /// Cumulative counters for this scoped batch.
    pub fn stats(&self) -> ReadStats {
        self.inner.stats()
    }

    /// Exact, verified membership under `root`.
    pub fn contains(
        &mut self,
        root: Hash256,
        key: &MembershipKey,
    ) -> Result<bool, MembershipStoreError> {
        self.inner.contains(root, key)
    }

    /// Exact, verified membership for a batch of keys under one snapshot.
    pub fn contains_many(
        &mut self,
        root: Hash256,
        keys: &[MembershipKey],
    ) -> Result<Vec<bool>, MembershipStoreError> {
        self.inner.contains_many(root, keys)
    }
}

/// One root retained by at least one pin.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RetainedRoot {
    pub domain: Domain,
    pub root: Hash256,
    pub pins: u64,
}

/// Outcome of one mark-and-sweep collection.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct CollectReport {
    pub retained_roots: usize,
    pub stored_nodes: usize,
    pub reachable_nodes: usize,
    pub deleted_nodes: usize,
    pub deleted_roots: usize,
    pub deleted_bytes: u64,
    pub retained_bytes: u64,
}

/// An isolated redb-backed store for authenticated membership nodes.
#[derive(Debug)]
pub struct MembershipStore {
    pub(crate) db: Database,
    path: PathBuf,
}

impl MembershipStore {
    /// Creates a new store file. Fails if the file already exists.
    pub fn create_new(path: impl AsRef<Path>) -> Result<Self, MembershipStoreError> {
        let path = path.as_ref().to_path_buf();
        if path.exists() {
            return Err(MembershipStoreError::Corrupt(
                "membership store path already exists",
            ));
        }
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent).map_err(MembershipStoreError::Io)?;
        }
        let db = Database::create(&path).map_err(database)?;
        let store = Self { db, path };
        store.ensure_tables()?;
        Ok(store)
    }

    /// Opens an existing store, creating it when the file is absent.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, MembershipStoreError> {
        let path = path.as_ref().to_path_buf();
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent).map_err(MembershipStoreError::Io)?;
        }
        let db = match Database::open(&path) {
            Ok(db) => db,
            Err(_) if !path.exists() => Database::create(&path).map_err(database)?,
            Err(error) => return Err(database(error)),
        };
        let store = Self { db, path };
        store.ensure_tables()?;
        Ok(store)
    }

    fn ensure_tables(&self) -> Result<(), MembershipStoreError> {
        let write = self.db.begin_write().map_err(database)?;
        {
            write.open_table(NODES_TABLE).map_err(database)?;
            write.open_table(ROOTS_TABLE).map_err(database)?;
            write.open_table(PINS_TABLE).map_err(database)?;
        }
        write.commit().map_err(database)
    }

    /// Store file path.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Opens a reader over the current snapshot.
    ///
    /// This is the Stage 2A comparison API. A [`ReadMode::Batched`] reader owns
    /// its redb read transaction for the reader's whole lifetime. New code
    /// should use [`Self::with_batch_reader`], which scopes the transaction to
    /// one synchronous closure and cannot return the reader to the caller.
    pub fn reader(
        &self,
        mode: ReadMode,
        cache_bytes: usize,
    ) -> Result<StoreReader<'_>, MembershipStoreError> {
        StoreReader::new(self, mode, cache_bytes)
    }

    /// Runs one synchronous batch with a read transaction scoped to `operation`.
    ///
    /// The reader cannot be returned from the closure. The transaction is
    /// closed before this method returns whether the closure succeeds, returns
    /// early with an error, or unwinds. Cache capacity is bounded by
    /// `cache_bytes`, and verified-read counters are returned with the result.
    pub fn with_batch_reader<T>(
        &self,
        cache_bytes: usize,
        operation: impl FnOnce(&mut ScopedBatchReader<'_>) -> Result<T, MembershipStoreError>,
    ) -> Result<BatchReadOutcome<T>, MembershipStoreError> {
        let started = Instant::now();
        let mut reader = ScopedBatchReader {
            inner: StoreReader::new(self, ReadMode::Batched, cache_bytes)?,
            cache_limit_bytes: cache_bytes,
        };
        let result = operation(&mut reader);
        let stats = reader.stats();
        let elapsed = started.elapsed();
        drop(reader);
        result.map(|value| BatchReadOutcome {
            value,
            stats,
            elapsed,
        })
    }

    /// Inserts immutable nodes in one write transaction.
    ///
    /// Existing rows must decode to exactly the same node; any mismatch is
    /// reported instead of overwritten.
    pub fn insert_nodes(&self, nodes: &[Node]) -> Result<usize, MembershipStoreError> {
        let write = self.db.begin_write().map_err(database)?;
        let inserted = {
            let mut table = write.open_table(NODES_TABLE).map_err(database)?;
            insert_nodes_into(&mut table, nodes)?
        };
        write.commit().map_err(database)?;
        Ok(inserted)
    }

    /// Inserts nodes and publishes `root` atomically, without retaining it.
    ///
    /// An unretained root is collectable: a later collection removes its root
    /// record and every node reachable only from it. Use [`Self::apply_and_pin`]
    /// for an active root that must survive a concurrent collection.
    pub fn apply(
        &self,
        domain: Domain,
        root: Hash256,
        expected_keys: usize,
        nodes: &[Node],
    ) -> Result<RootRecord, MembershipStoreError> {
        self.apply_internal(domain, root, expected_keys, nodes, false)
            .map(|(record, _)| record)
    }

    /// Inserts nodes, publishes `root`, and pins it in one write transaction.
    ///
    /// This is the publication path for a root that must remain retained. The
    /// root record, its nodes, and its first pin become visible together, so a
    /// concurrent [`Self::collect_unreachable`] cannot observe the new root
    /// while its pin is still absent.
    pub fn apply_and_pin(
        &self,
        domain: Domain,
        root: Hash256,
        expected_keys: usize,
        nodes: &[Node],
    ) -> Result<(RootRecord, u64), MembershipStoreError> {
        self.apply_internal(domain, root, expected_keys, nodes, true)
    }

    /// Applies a bounded delta to a published root and pins the result.
    ///
    /// This path never exports or traverses the whole trie. It resolves the
    /// base record, reads only the replacement paths through the verified node
    /// reader, stages only nodes reachable from the new root, publishes the
    /// root record, and adds its first pin in one redb write transaction.
    ///
    /// The resulting `node_count` is derived from the exact reachable-node
    /// delta of the replacement paths. Use [`Self::verify_root`] for an
    /// explicit full offline audit.
    pub fn apply_delta_and_pin(
        &self,
        domain: Domain,
        base_root: Hash256,
        changes: &[MembershipChange],
    ) -> Result<DeltaPublication, MembershipStoreError> {
        self.apply_delta_and_pin_internal(domain, base_root, changes, None)
    }

    fn apply_delta_and_pin_internal(
        &self,
        domain: Domain,
        base_root: Hash256,
        changes: &[MembershipChange],
        abort: Option<&mut dyn FnMut(DeltaAbortPoint)>,
    ) -> Result<DeltaPublication, MembershipStoreError> {
        self.apply_delta_transaction(domain, base_root, changes, false, abort, |_, _| Ok(()))
    }

    #[cfg(feature = "r42-shadow")]
    pub(crate) fn apply_state_delta_and_pin(
        &self,
        domain: Domain,
        base_root: Hash256,
        changes: &[MembershipChange],
    ) -> Result<DeltaPublication, MembershipStoreError> {
        self.apply_delta_transaction(domain, base_root, changes, true, None, |_, _| Ok(()))
    }

    pub(crate) fn apply_derived_delta(
        &self,
        base: Hash256,
        changes: &[MembershipChange],
        finish: impl FnOnce(&redb::WriteTransaction, &RootRecord) -> Result<(), MembershipStoreError>,
    ) -> Result<DeltaPublication, MembershipStoreError> {
        self.apply_delta_transaction(Domain::LiveUtxo, base, changes, true, None, finish)
    }

    /// Publish the two historical exact-membership domains and their derived
    /// metadata in one transaction using validated changes from the chainstate.
    pub(crate) fn apply_history_delta(
        &self,
        spent_base: Hash256,
        spent_changes: &[MembershipChange],
        seen_base: Hash256,
        seen_changes: &[MembershipChange],
        finish: impl FnOnce(
            &redb::WriteTransaction,
            &[RootRecord; 2],
        ) -> Result<(), MembershipStoreError>,
    ) -> Result<[RootRecord; 2], MembershipStoreError> {
        let write = self.db.begin_write().map_err(database)?;
        let mut records = Vec::with_capacity(2);
        for (domain, base_root, changes) in [
            (Domain::SpentOutPoint, spent_base, spent_changes),
            (Domain::SeenTransactionId, seen_base, seen_changes),
        ] {
            let base = self.require_root(&write, domain, base_root)?;
            let canonical_nodes = |keys: usize| -> Result<usize, MembershipStoreError> {
                if keys == 0 {
                    return Ok(0);
                }
                keys.checked_mul(2)
                    .and_then(|nodes| nodes.checked_sub(1))
                    .ok_or(MembershipStoreError::Corrupt(
                        "history reachable-node count overflow",
                    ))
            };
            if base.node_count != canonical_nodes(base.key_count)? {
                return Err(MembershipStoreError::Corrupt(
                    "history base root count mismatch",
                ));
            }
            let update = {
                let nodes = write.open_table(NODES_TABLE).map_err(database)?;
                apply_state_delta(domain, base_root, base.key_count, changes, |hash| {
                    read_node_from(&nodes, hash).map(|(node, _)| node)
                })?
            };
            let node_count = base
                .node_count
                .checked_add_signed(update.node_count_delta)
                .ok_or(MembershipStoreError::Corrupt(
                    "history node count underflow",
                ))?;
            if node_count != canonical_nodes(update.key_count)? {
                return Err(MembershipStoreError::Corrupt(
                    "history delta root count mismatch",
                ));
            }
            let record = RootRecord {
                domain,
                root: update.root,
                key_count: update.key_count,
                node_count,
            };
            RootRecord::decode(record.root, &record.encode())?;
            {
                let mut nodes = write.open_table(NODES_TABLE).map_err(database)?;
                insert_nodes_into(&mut nodes, &update.new_nodes)?;
            }
            {
                let mut roots = write.open_table(ROOTS_TABLE).map_err(database)?;
                roots
                    .insert(
                        root_key(domain, record.root).as_slice(),
                        record.encode().as_slice(),
                    )
                    .map_err(database)?;
            }
            bump_pin_in(&write, domain, record.root)?;
            records.push(record);
        }
        let records = [records[0], records[1]];
        finish(&write, &records)?;
        write.commit().map_err(database)?;
        Ok(records)
    }

    /// Atomically commit derived metadata with immutable nodes and the new pin.
    /// Callers must never use this derived transaction to modify canonical state.
    fn apply_delta_transaction(
        &self,
        domain: Domain,
        base_root: Hash256,
        changes: &[MembershipChange],
        validated_state: bool,
        mut abort: Option<&mut dyn FnMut(DeltaAbortPoint)>,
        finish: impl FnOnce(&redb::WriteTransaction, &RootRecord) -> Result<(), MembershipStoreError>,
    ) -> Result<DeltaPublication, MembershipStoreError> {
        let started = Instant::now();
        let write = self.db.begin_write().map_err(database)?;
        let base = self.require_root(&write, domain, base_root)?;
        let expected_base_nodes = base
            .key_count
            .checked_mul(2)
            .and_then(|count| count.checked_sub(1))
            .unwrap_or(0);
        if base.key_count > 0 && base.node_count != expected_base_nodes {
            return Err(MembershipStoreError::Corrupt(
                "base root record has a non-canonical reachable-node count",
            ));
        }
        let mut node_database_reads = 0_u64;
        let mut node_read_bytes = 0_u64;
        let update = {
            let table = write.open_table(NODES_TABLE).map_err(database)?;
            let load = |hash| {
                node_database_reads = node_database_reads.saturating_add(1);
                let (node, bytes) = read_node_from(&table, hash)?;
                node_read_bytes = node_read_bytes.saturating_add(bytes as u64);
                Ok::<Arc<Node>, MembershipStoreError>(node)
            };
            if validated_state {
                apply_state_delta(domain, base_root, base.key_count, changes, load)?
            } else {
                apply_membership_delta(domain, base_root, base.key_count, changes, load)?
            }
        };

        let node_count_signed = base
            .node_count
            .checked_add_signed(update.node_count_delta)
            .ok_or(MembershipStoreError::Corrupt(
                "incremental reachable-node count underflow",
            ))?;
        let node_count = if update.root == empty_root_hash(domain) {
            if node_count_signed != 0 || update.key_count != 0 {
                return Err(MembershipStoreError::Corrupt(
                    "incremental empty root carries non-empty counts",
                ));
            }
            0
        } else {
            if node_count_signed == 0 || update.key_count == 0 {
                return Err(MembershipStoreError::Corrupt(
                    "incremental non-empty root carries empty counts",
                ));
            }
            node_count_signed
        };
        let record = RootRecord {
            domain,
            root: update.root,
            key_count: update.key_count,
            node_count,
        };
        RootRecord::decode(record.root, &record.encode())?;
        let expected_nodes = record
            .key_count
            .checked_mul(2)
            .and_then(|count| count.checked_sub(1))
            .unwrap_or(0);
        if record.key_count > 0 && record.node_count != expected_nodes {
            return Err(MembershipStoreError::Corrupt(
                "incremental root count is not a canonical reachable-node count",
            ));
        }

        if let Some(hook) = abort.as_mut() {
            hook(DeltaAbortPoint::BeforeStaging);
        }
        let staged_bytes = update
            .new_nodes
            .iter()
            .map(|node| node.encoded_len() as u64)
            .sum::<u64>();
        let staged_nodes = update.new_nodes.len() as u64;
        let (inserted_node_rows, inserted_node_bytes) = {
            let mut table = write.open_table(NODES_TABLE).map_err(database)?;
            if let Some(hook) = abort.as_mut() {
                let midpoint = update.new_nodes.len() / 2;
                let mut inserted = 0_usize;
                let mut inserted_bytes = 0_u64;
                for (index, node) in update.new_nodes.iter().enumerate() {
                    if index == midpoint {
                        hook(DeltaAbortPoint::DuringNodeWrites);
                    }
                    let (rows, bytes) =
                        insert_nodes_into_measured(&mut table, std::slice::from_ref(node))?;
                    inserted += rows;
                    inserted_bytes = inserted_bytes.saturating_add(bytes);
                }
                (inserted, inserted_bytes)
            } else {
                insert_nodes_into_measured(&mut table, &update.new_nodes)?
            }
        };
        if let Some(hook) = abort.as_mut() {
            hook(DeltaAbortPoint::BeforeRootPublication);
        }
        {
            let mut roots = write.open_table(ROOTS_TABLE).map_err(database)?;
            roots
                .insert(
                    root_key(domain, update.root).as_slice(),
                    record.encode().as_slice(),
                )
                .map_err(database)?;
        }
        let pins = bump_pin_in(&write, domain, update.root)?;
        finish(&write, &record)?;
        if let Some(hook) = abort.as_mut() {
            hook(DeltaAbortPoint::AfterMetadataPreparation);
            hook(DeltaAbortPoint::BeforeCommit);
        }
        write.commit().map_err(database)?;
        if let Some(hook) = abort.as_mut() {
            hook(DeltaAbortPoint::AfterCommit);
        }
        let write_transaction_nanos =
            u64::try_from(started.elapsed().as_nanos()).unwrap_or(u64::MAX);
        Ok(DeltaPublication {
            update,
            record,
            pins,
            storage: DeltaStoreStats {
                node_database_reads,
                node_read_bytes,
                staged_nodes,
                staged_bytes,
                inserted_node_rows: inserted_node_rows as u64,
                inserted_node_bytes,
                write_transaction_nanos,
            },
        })
    }

    fn apply_internal(
        &self,
        domain: Domain,
        root: Hash256,
        expected_keys: usize,
        nodes: &[Node],
        pin: bool,
    ) -> Result<(RootRecord, u64), MembershipStoreError> {
        if root == empty_root_hash(domain) && !nodes.is_empty() {
            return Err(MembershipStoreError::Corrupt(
                "an empty root must not carry staged nodes",
            ));
        }
        let candidates = candidate_map(domain, nodes)?;
        let write = self.db.begin_write().map_err(database)?;
        {
            // The Stage 1 hand-off includes historical orphans. Insert only
            // candidates reachable from the new root, so publishing a root
            // never writes or re-reads obsolete history.
            let reachable = {
                let table = write.open_table(NODES_TABLE).map_err(database)?;
                reachable_candidate_hashes(&table, &candidates, root)?
            };
            let staged = candidates
                .iter()
                .filter(|(hash, _)| reachable.contains(*hash))
                .map(|(_, node)| node.clone())
                .collect::<Vec<_>>();
            let mut table = write.open_table(NODES_TABLE).map_err(database)?;
            insert_nodes_into(&mut table, &staged)?;
        }
        let record = {
            let table = write.open_table(NODES_TABLE).map_err(database)?;
            verify_root_in(&table, domain, root, expected_keys)?
        };
        {
            let mut roots = write.open_table(ROOTS_TABLE).map_err(database)?;
            roots
                .insert(
                    root_key(domain, root).as_slice(),
                    record.encode().as_slice(),
                )
                .map_err(database)?;
        }
        let pins = if pin {
            bump_pin_in(&write, domain, root)?
        } else {
            0
        };
        write.commit().map_err(database)?;
        Ok((record, pins))
    }

    /// Publishes a root whose nodes were inserted earlier, without retaining it.
    pub fn publish_root(
        &self,
        domain: Domain,
        root: Hash256,
        expected_keys: usize,
    ) -> Result<RootRecord, MembershipStoreError> {
        self.publish_root_internal(domain, root, expected_keys, false)
            .map(|(record, _)| record)
    }

    /// Publishes and pins a root whose nodes were inserted earlier.
    pub fn publish_root_and_pin(
        &self,
        domain: Domain,
        root: Hash256,
        expected_keys: usize,
    ) -> Result<(RootRecord, u64), MembershipStoreError> {
        self.publish_root_internal(domain, root, expected_keys, true)
    }

    fn publish_root_internal(
        &self,
        domain: Domain,
        root: Hash256,
        expected_keys: usize,
        pin: bool,
    ) -> Result<(RootRecord, u64), MembershipStoreError> {
        let write = self.db.begin_write().map_err(database)?;
        let record = {
            let table = write.open_table(NODES_TABLE).map_err(database)?;
            verify_root_in(&table, domain, root, expected_keys)?
        };
        {
            let mut roots = write.open_table(ROOTS_TABLE).map_err(database)?;
            roots
                .insert(
                    root_key(domain, root).as_slice(),
                    record.encode().as_slice(),
                )
                .map_err(database)?;
        }
        let pins = if pin {
            bump_pin_in(&write, domain, root)?
        } else {
            0
        };
        write.commit().map_err(database)?;
        Ok((record, pins))
    }

    /// Re-verifies one published root without writing anything.
    pub fn verify_root(
        &self,
        domain: Domain,
        root: Hash256,
        expected_keys: usize,
    ) -> Result<RootRecord, MembershipStoreError> {
        let read = self.db.begin_read().map_err(database)?;
        let table = read.open_table(NODES_TABLE).map_err(database)?;
        verify_root_in(&table, domain, root, expected_keys)
    }

    /// The stored record for `root`, if published.
    pub fn root_record(
        &self,
        domain: Domain,
        root: Hash256,
    ) -> Result<Option<RootRecord>, MembershipStoreError> {
        let read = self.db.begin_read().map_err(database)?;
        let roots = read.open_table(ROOTS_TABLE).map_err(database)?;
        let Some(value) = roots
            .get(root_key(domain, root).as_slice())
            .map_err(database)?
        else {
            return Ok(None);
        };
        let record = RootRecord::decode(root, value.value())?;
        if record.domain != domain {
            return Err(MembershipStoreError::Corrupt(
                "root record domain does not match its key",
            ));
        }
        Ok(Some(record))
    }

    /// Generate a verified path in one read snapshot, bounded by key depth.
    pub fn proof(
        &self,
        domain: Domain,
        root: Hash256,
        key: MembershipKey,
    ) -> Result<crate::membership::MembershipProof, MembershipStoreError> {
        let read = self.db.begin_read().map_err(database)?;
        let roots = read.open_table(ROOTS_TABLE).map_err(database)?;
        let row = roots
            .get(root_key(domain, root).as_slice())
            .map_err(database)?
            .ok_or(MembershipStoreError::MissingRoot(root))?;
        let record = RootRecord::decode(root, row.value())?;
        if record.domain != domain {
            return Err(MembershipStoreError::Corrupt("proof root domain mismatch"));
        }
        let nodes = read.open_table(NODES_TABLE).map_err(database)?;
        crate::membership::MembershipProof::from_loader(domain, root, key, |hash| {
            read_node_from(&nodes, hash).map(|(node, _)| node)
        })
    }

    /// Loads one root into the Stage 1 engine.
    ///
    /// This is the authoritative reconstruction path used by proofs and tests;
    /// it reads every reachable node and re-validates the whole trie.
    pub fn load_tree(
        &self,
        domain: Domain,
        root: Hash256,
    ) -> Result<MembershipTree, MembershipStoreError> {
        let read = self.db.begin_read().map_err(database)?;
        let table = read.open_table(NODES_TABLE).map_err(database)?;
        let nodes = collect_root_nodes(&table, root)?;
        MembershipTree::load(domain, Some(root), nodes).map_err(MembershipStoreError::from)
    }

    /// Hashes reachable from `root`, in canonical order.
    pub fn reachable_nodes(
        &self,
        root: Hash256,
    ) -> Result<BTreeSet<Hash256>, MembershipStoreError> {
        let read = self.db.begin_read().map_err(database)?;
        let table = read.open_table(NODES_TABLE).map_err(database)?;
        let mut reachable = BTreeSet::new();
        collect_reachable_into(&table, root, &mut reachable)?;
        Ok(reachable)
    }

    /// Encoded bytes reachable from `root`.
    pub fn reachable_bytes(&self, root: Hash256) -> Result<u64, MembershipStoreError> {
        let read = self.db.begin_read().map_err(database)?;
        let table = read.open_table(NODES_TABLE).map_err(database)?;
        let mut reachable = BTreeSet::new();
        collect_reachable_into(&table, root, &mut reachable)?;
        let mut total = 0_u64;
        for hash in reachable {
            let (_, bytes) = read_node_from(&table, hash)?;
            total = total.saturating_add(bytes as u64);
        }
        Ok(total)
    }

    /// Reclaim redb free pages after logical collection. Requires exclusive ownership;
    /// no reader or writer can exist while this mutable borrow is held.
    pub fn compact(&mut self) -> Result<bool, MembershipStoreError> {
        self.db.compact().map_err(database)
    }

    /// Number of stored node rows.
    pub fn stored_nodes(&self) -> Result<usize, MembershipStoreError> {
        let read = self.db.begin_read().map_err(database)?;
        let table = read.open_table(NODES_TABLE).map_err(database)?;
        table.len().map(|len| len as usize).map_err(database)
    }

    /// Sum of stored node row lengths.
    pub fn logical_bytes(&self) -> Result<u64, MembershipStoreError> {
        let read = self.db.begin_read().map_err(database)?;
        let table = read.open_table(NODES_TABLE).map_err(database)?;
        let mut total = 0_u64;
        for entry in table.iter().map_err(database)? {
            let (_, value) = entry.map_err(database)?;
            total = total.saturating_add(value.value().len() as u64);
        }
        Ok(total)
    }

    /// Physical database file size.
    pub fn database_bytes(&self) -> Result<u64, MembershipStoreError> {
        fs::metadata(&self.path)
            .map(|metadata| metadata.len())
            .map_err(MembershipStoreError::Io)
    }

    /// Pin one published root. Returns the new pin count.
    pub fn pin_root(&self, domain: Domain, root: Hash256) -> Result<u64, MembershipStoreError> {
        let write = self.db.begin_write().map_err(database)?;
        self.require_root(&write, domain, root)?;
        let count = bump_pin_in(&write, domain, root)?;
        write.commit().map_err(database)?;
        Ok(count)
    }

    /// Release one pin. Returns the remaining pin count.
    pub fn unpin_root(&self, domain: Domain, root: Hash256) -> Result<u64, MembershipStoreError> {
        let write = self.db.begin_write().map_err(database)?;
        let remaining = {
            let mut pins = write.open_table(PINS_TABLE).map_err(database)?;
            let current = pins
                .get(root_key(domain, root).as_slice())
                .map_err(database)?
                .map_or(0, |value| value.value());
            let Some(next) = current.checked_sub(1) else {
                return Err(MembershipStoreError::PinUnderflow(root));
            };
            if next == 0 {
                pins.remove(root_key(domain, root).as_slice())
                    .map_err(database)?;
            } else {
                pins.insert(root_key(domain, root).as_slice(), next)
                    .map_err(database)?;
            }
            next
        };
        write.commit().map_err(database)?;
        Ok(remaining)
    }

    /// Current pin count for `root`.
    pub fn pin_count(&self, domain: Domain, root: Hash256) -> Result<u64, MembershipStoreError> {
        let read = self.db.begin_read().map_err(database)?;
        let pins = read.open_table(PINS_TABLE).map_err(database)?;
        Ok(pins
            .get(root_key(domain, root).as_slice())
            .map_err(database)?
            .map_or(0, |value| value.value()))
    }

    /// Every root with at least one pin.
    pub fn retained_roots(&self) -> Result<Vec<RetainedRoot>, MembershipStoreError> {
        let read = self.db.begin_read().map_err(database)?;
        let pins = read.open_table(PINS_TABLE).map_err(database)?;
        let mut roots = Vec::new();
        for entry in pins.iter().map_err(database)? {
            let (key, value) = entry.map_err(database)?;
            let (domain, root) = parse_root_key(key.value())?;
            if value.value() > 0 {
                roots.push(RetainedRoot {
                    domain,
                    root,
                    pins: value.value(),
                });
            }
        }
        Ok(roots)
    }

    fn require_root(
        &self,
        write: &redb::WriteTransaction,
        domain: Domain,
        root: Hash256,
    ) -> Result<RootRecord, MembershipStoreError> {
        let roots = write.open_table(ROOTS_TABLE).map_err(database)?;
        let Some(value) = roots
            .get(root_key(domain, root).as_slice())
            .map_err(database)?
        else {
            return Err(MembershipStoreError::MissingRoot(root));
        };
        let record = RootRecord::decode(root, value.value())?;
        if record.domain != domain {
            return Err(MembershipStoreError::Corrupt(
                "root record domain does not match its key",
            ));
        }
        Ok(record)
    }

    /// Deletes every node and root record unreachable from a pinned root.
    ///
    /// Marking and sweeping run inside one write transaction over one
    /// snapshot, so a concurrent publication (serialized by redb) cannot add a
    /// root between the mark and the sweep. A missing or corrupt node reachable
    /// from a pinned root aborts the collection before anything is deleted.
    /// Root records are pruned in the same transaction as their nodes, so a
    /// committed root record never survives without its reachable node set.
    ///
    /// A non-empty store with no retained root is refused: returning an empty
    /// report for an accidental missing pin would silently discard the whole
    /// experimental state.
    pub fn collect_unreachable(&self) -> Result<CollectReport, MembershipStoreError> {
        self.collect_unreachable_with(|_| Ok(()))
    }

    /// Derived tables may authenticate/prune their values in the very same
    /// transaction. Any callback failure rolls back nodes, roots and values.
    pub(crate) fn collect_unreachable_with(
        &self,
        finish: impl FnOnce(&redb::WriteTransaction) -> Result<(), MembershipStoreError>,
    ) -> Result<CollectReport, MembershipStoreError> {
        let write = self.db.begin_write().map_err(database)?;
        let mut retained = Vec::new();
        {
            let pins = write.open_table(PINS_TABLE).map_err(database)?;
            for entry in pins.iter().map_err(database)? {
                let (key, value) = entry.map_err(database)?;
                if value.value() == 0 {
                    continue;
                }
                let (domain, root) = parse_root_key(key.value())?;
                self.require_root(&write, domain, root)?;
                retained.push((domain, root));
            }
        }
        let mut reachable = HashMap::new();
        let (stored_nodes, obsolete_nodes) = {
            let nodes = write.open_table(NODES_TABLE).map_err(database)?;
            let stored_nodes = nodes.len().map_err(database)? as usize;
            if retained.is_empty() && stored_nodes != 0 {
                return Err(MembershipStoreError::NoRetainedRoots);
            }
            for (domain, root) in &retained {
                let expected = self.require_root(&write, *domain, *root)?;
                let (keys, count) = if *root == empty_root_hash(*domain) {
                    (0, 0)
                } else {
                    let summary = verify_retained_subtree(
                        &nodes, *domain, *root, None, &mut reachable,
                    )?;
                    (summary.keys, summary.nodes)
                };
                if keys != expected.key_count || count != expected.node_count {
                    return Err(MembershipStoreError::Corrupt(
                        "retained root metadata differs from authenticated graph",
                    ));
                }
            }
            let mut obsolete = Vec::new();
            for entry in nodes.iter().map_err(database)? {
                let (key, value) = entry.map_err(database)?;
                let hash = hash_from_row(key.value())?;
                if !reachable.contains_key(&hash) {
                    obsolete.push((hash, value.value().len() as u64));
                }
            }
            (stored_nodes, obsolete)
        };
        let retained_keys = retained
            .iter()
            .map(|(domain, root)| root_key(*domain, *root))
            .collect::<BTreeSet<_>>();
        let mut obsolete_roots = Vec::new();
        {
            let roots = write.open_table(ROOTS_TABLE).map_err(database)?;
            for entry in roots.iter().map_err(database)? {
                let (key, _) = entry.map_err(database)?;
                let (domain, root) = parse_root_key(key.value())?;
                let canonical = root_key(domain, root);
                if !retained_keys.contains(&canonical) {
                    obsolete_roots.push(canonical);
                }
            }
        }
        let deleted_nodes = obsolete_nodes.len();
        let mut deleted_bytes = 0_u64;
        {
            let mut nodes = write.open_table(NODES_TABLE).map_err(database)?;
            for (hash, bytes) in obsolete_nodes {
                nodes.remove(hash.as_bytes().as_slice()).map_err(database)?;
                deleted_bytes = deleted_bytes.saturating_add(bytes);
            }
        }
        let deleted_roots = obsolete_roots.len();
        {
            let mut roots = write.open_table(ROOTS_TABLE).map_err(database)?;
            for key in &obsolete_roots {
                roots.remove(key.as_slice()).map_err(database)?;
            }
        }
        let retained_bytes = reachable.values().map(|entry| entry.bytes as u64).sum();
        let reachable_nodes = reachable.len();
        drop(reachable);
        finish(&write)?;
        write.commit().map_err(database)?;
        Ok(CollectReport {
            retained_roots: retained.len(),
            stored_nodes,
            reachable_nodes,
            deleted_nodes,
            deleted_roots,
            deleted_bytes,
            retained_bytes,
        })
    }
}
fn insert_nodes_into(
    table: &mut redb::Table<'_, &'static [u8], &'static [u8]>,
    nodes: &[Node],
) -> Result<usize, MembershipStoreError> {
    insert_nodes_into_measured(table, nodes).map(|(inserted, _)| inserted)
}

fn insert_nodes_into_measured(
    table: &mut redb::Table<'_, &'static [u8], &'static [u8]>,
    nodes: &[Node],
) -> Result<(usize, u64), MembershipStoreError> {
    let mut inserted = 0_usize;
    let mut inserted_bytes = 0_u64;
    for node in nodes {
        let hash = node.hash();
        if let Some(existing) = table.get(hash.as_bytes().as_slice()).map_err(database)? {
            let stored = Node::decode_any(existing.value())?;
            if stored.hash() != hash {
                return Err(MembershipStoreError::NodeHashMismatch {
                    requested: hash,
                    actual: stored.hash(),
                });
            }
            if stored != *node {
                return Err(MembershipStoreError::Corrupt(
                    "content-addressed node row differs from the inserted node",
                ));
            }
            continue;
        }
        let encoded = node.encode();
        table
            .insert(hash.as_bytes().as_slice(), encoded.as_slice())
            .map_err(database)?;
        inserted += 1;
        inserted_bytes = inserted_bytes.saturating_add(encoded.len() as u64);
    }
    Ok((inserted, inserted_bytes))
}

/// Indexes a staged node set and rejects domain or content mismatches.
///
/// Duplicate hashes are allowed only when they encode the same node. The map
/// is a view of the caller's hand-off, not a second trie implementation: all
/// reachability and canonical-structure checks still use the Stage 1 engine.
fn candidate_map(
    domain: Domain,
    nodes: &[Node],
) -> Result<BTreeMap<Hash256, Node>, MembershipStoreError> {
    let mut candidates = BTreeMap::new();
    for node in nodes {
        if node.domain() != domain {
            return Err(MembershipStoreError::Corrupt(
                "staged node belongs to another domain",
            ));
        }
        let hash = node.hash();
        if let Some(existing) = candidates.get(&hash) {
            if existing != node {
                return Err(MembershipStoreError::Corrupt(
                    "staged node set contains conflicting content for one hash",
                ));
            }
            continue;
        }
        candidates.insert(hash, node.clone());
    }
    Ok(candidates)
}

/// Hashes reachable from `root`, preferring staged candidates over stored rows.
///
/// This is the pre-insert filter used by publication. A reachable node that is
/// neither staged nor stored is reported as missing; an unreachable candidate
/// is simply omitted.
fn reachable_candidate_hashes<T>(
    table: &T,
    candidates: &BTreeMap<Hash256, Node>,
    root: Hash256,
) -> Result<BTreeSet<Hash256>, MembershipStoreError>
where
    T: ReadableTable<&'static [u8], &'static [u8]>,
{
    let mut reachable = BTreeSet::new();
    if is_empty_commitment(root) {
        return Ok(reachable);
    }
    let mut stack = vec![(root, 0_usize)];
    while let Some((hash, depth)) = stack.pop() {
        if depth > MAX_KEY_BITS {
            return Err(MembershipStoreError::DepthExceeded { depth });
        }
        if !reachable.insert(hash) {
            continue;
        }
        let children = match candidates.get(&hash) {
            Some(node) => node.children(),
            None => read_node_from(table, hash)?.0.children(),
        };
        if let Some((left, right)) = children {
            stack.push((left, depth + 1));
            stack.push((right, depth + 1));
        }
    }
    Ok(reachable)
}

/// Adds one retention pin inside an existing write transaction.
///
/// Sharing this helper between explicit pinning and atomic publication keeps
/// the overflow check and the key encoding identical on both paths.
fn bump_pin_in(
    write: &redb::WriteTransaction,
    domain: Domain,
    root: Hash256,
) -> Result<u64, MembershipStoreError> {
    let key = root_key(domain, root);
    let mut pins = write.open_table(PINS_TABLE).map_err(database)?;
    let current = pins
        .get(key.as_slice())
        .map_err(database)?
        .map_or(0, |value| value.value());
    let next = current
        .checked_add(1)
        .ok_or(MembershipStoreError::Corrupt("pin count overflow"))?;
    pins.insert(key.as_slice(), next).map_err(database)?;
    Ok(next)
}

/// Authenticated traversal of one root inside an existing table view.
#[derive(Clone, Copy)]
struct RetainedSubtree {
    domain: Domain,
    path: ([u8; crate::membership::MAX_KEY_BYTES], usize),
    keys: usize,
    nodes: usize,
    bytes: usize,
}

/// Audit content once per collection transaction. Every parent edge still
/// checks its child's committed path, including cache hits. Strictly longer
/// paths bound recursion, and opposite branch bits make sharing two routes
/// to one node within a root impossible.
fn verify_retained_subtree<T>(
    table: &T,
    domain: Domain,
    hash: Hash256,
    parent: Option<(([u8; crate::membership::MAX_KEY_BYTES], usize), bool)>,
    verified: &mut HashMap<Hash256, RetainedSubtree>,
) -> Result<RetainedSubtree, MembershipStoreError>
where
    T: ReadableTable<&'static [u8], &'static [u8]>,
{
    let check_edge = |child: RetainedSubtree| {
        if child.domain != domain {
            return Err(MembershipError::DomainMismatch { expected: domain, actual: child.domain });
        }
        if let Some(((prefix, bits), right)) = parent {
            let (path, length) = child.path;
            if length <= bits {
                return Err(MembershipError::InvalidPathCompression);
            }
            let common = bits / 8;
            let branch_bit = 0x80 >> (bits % 8);
            let higher_bits = !(branch_bit | (branch_bit - 1));
            if path[..common] != prefix[..common]
                || (path[common] ^ prefix[common]) & higher_bits != 0
                || (path[common] & branch_bit != 0) != right
            {
                return Err(MembershipError::InvalidChildPath);
            }
        }
        Ok(())
    };

    if let Some(&entry) = verified.get(&hash) {
        check_edge(entry)?;
        return Ok(entry);
    }
    let (node, bytes) = read_node_from(table, hash)?;
    let mut entry = RetainedSubtree { domain: node.domain(), path: node.bounds_prefix(), keys: 1, nodes: 1, bytes };
    check_edge(entry)?;
    if let Some((left, right)) = node.children() {
        let left = verify_retained_subtree(table, domain, left, Some((entry.path, false)), verified)?;
        let right = verify_retained_subtree(table, domain, right, Some((entry.path, true)), verified)?;
        entry.keys = left.keys + right.keys;
        entry.nodes += left.nodes + right.nodes;
    }
    verified.insert(hash, entry);
    Ok(entry)
}

fn verify_root_in<T>(
    table: &T,
    domain: Domain,
    root: Hash256,
    expected_keys: usize,
) -> Result<RootRecord, MembershipStoreError>
where
    T: ReadableTable<&'static [u8], &'static [u8]>,
{
    if root == empty_root_hash(domain) {
        if expected_keys != 0 {
            return Err(MembershipStoreError::KeyCountMismatch {
                expected: expected_keys,
                actual: 0,
            });
        }
        return Ok(RootRecord {
            domain,
            root,
            key_count: 0,
            node_count: 0,
        });
    }
    let nodes = collect_root_nodes(table, root)?;
    let node_count = nodes.len();
    let tree = MembershipTree::load(domain, Some(root), nodes)?;
    if tree.len() != expected_keys {
        return Err(MembershipStoreError::KeyCountMismatch {
            expected: expected_keys,
            actual: tree.len(),
        });
    }
    Ok(RootRecord {
        domain,
        root,
        key_count: tree.len(),
        node_count,
    })
}

/// Collects every node reachable from one root.
///
/// Revisiting a node is an error here: a canonical single-root trie never
/// shares nodes. Depth is bounded independently of the database contents.
fn collect_root_nodes<T>(table: &T, root: Hash256) -> Result<Vec<Node>, MembershipStoreError>
where
    T: ReadableTable<&'static [u8], &'static [u8]>,
{
    let mut nodes = Vec::new();
    let mut seen = BTreeSet::new();
    if is_empty_commitment(root) {
        return Ok(nodes);
    }
    let mut stack = vec![(root, 0_usize)];
    while let Some((hash, depth)) = stack.pop() {
        if depth > MAX_KEY_BITS {
            return Err(MembershipStoreError::DepthExceeded { depth });
        }
        if !seen.insert(hash) {
            return Err(MembershipStoreError::Corrupt(
                "root traversal revisits a node (cycle or shared child)",
            ));
        }
        let (node, _) = read_node_from(table, hash)?;
        if let Some((left, right)) = node.children() {
            stack.push((left, depth + 1));
            stack.push((right, depth + 1));
        }
        nodes.push(node.as_ref().clone());
    }
    Ok(nodes)
}

/// True when `root` is either domain's empty-set commitment.
fn is_empty_commitment(root: Hash256) -> bool {
    root == empty_root_hash(Domain::SpentOutPoint)
        || root == empty_root_hash(Domain::SeenTransactionId)
        || root == empty_root_hash(Domain::LiveUtxo)
}

/// Marks every node reachable from `root` without deleting anything.
///
/// Nodes already marked by another retained root are simply skipped, because
/// sharing between roots is legitimate.
fn collect_reachable_into<T>(
    table: &T,
    root: Hash256,
    reachable: &mut BTreeSet<Hash256>,
) -> Result<(), MembershipStoreError>
where
    T: ReadableTable<&'static [u8], &'static [u8]>,
{
    if is_empty_commitment(root) {
        return Ok(());
    }
    let mut stack = vec![(root, 0_usize)];
    while let Some((hash, depth)) = stack.pop() {
        if depth > MAX_KEY_BITS {
            return Err(MembershipStoreError::DepthExceeded { depth });
        }
        if !reachable.insert(hash) {
            continue;
        }
        let (node, _) = read_node_from(table, hash)?;
        if let Some((left, right)) = node.children() {
            stack.push((left, depth + 1));
            stack.push((right, depth + 1));
        }
    }
    Ok(())
}
#[cfg(test)]
mod tests {
    use std::time::{SystemTime, UNIX_EPOCH};

    use super::*;
    use crate::membership::ProofOutcome;

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(tag: &str) -> Self {
            let stamp = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("the clock is after the epoch")
                .as_nanos();
            let path = std::env::temp_dir()
                .join(format!("gensye-r42a-{tag}-{}-{stamp}", std::process::id()));
            std::fs::create_dir_all(&path).expect("a temporary directory");
            Self(path)
        }

        fn database(&self) -> PathBuf {
            self.0.join("membership.redb")
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn splitmix64(value: u64) -> u64 {
        let mut state = value.wrapping_add(0x9E37_79B9_7F4A_7C15);
        state = (state ^ (state >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        state = (state ^ (state >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        state ^ (state >> 31)
    }

    fn key_for(domain: Domain, index: u64) -> MembershipKey {
        let mut bytes = vec![0_u8; domain.key_bytes()];
        for (chunk, slot) in bytes.chunks_mut(8).enumerate() {
            let word = splitmix64(index ^ (chunk as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15));
            slot.copy_from_slice(&word.to_le_bytes()[..slot.len()]);
        }
        MembershipKey::from_parts(domain, &bytes).expect("test key")
    }

    fn tree_with(domain: Domain, count: u64) -> MembershipTree {
        MembershipTree::from_keys(domain, (0..count).map(|index| key_for(domain, index)))
            .expect("test tree")
    }

    fn nodes_of(tree: &MembershipTree) -> Vec<Node> {
        tree.export_nodes()
            .iter()
            .map(|bytes| Node::decode_any(bytes).expect("canonical node"))
            .collect()
    }

    fn publish(store: &MembershipStore, tree: &MembershipTree) -> RootRecord {
        store
            .apply(tree.domain(), tree.root_hash(), tree.len(), &nodes_of(tree))
            .expect("publish")
    }

    fn open_reader<'a>(
        store: &'a MembershipStore,
        mode: ReadMode,
        cache: usize,
    ) -> StoreReader<'a> {
        store.reader(mode, cache).expect("reader")
    }

    #[test]
    fn published_roots_answer_exactly_in_both_domains() {
        let dir = TempDir::new("roundtrip");
        let store = MembershipStore::create_new(dir.database()).expect("store");
        for domain in [Domain::SpentOutPoint, Domain::SeenTransactionId] {
            let tree = tree_with(domain, 64);
            let record = publish(&store, &tree);
            assert_eq!(record.key_count, 64);
            assert_eq!(record.root, tree.root_hash());

            let mut reader = open_reader(&store, ReadMode::Batched, 64 * 1024);
            for index in 0..64 {
                let key = key_for(domain, index);
                assert!(reader.contains(tree.root_hash(), &key).expect("present"));
                let absent = key_for(domain, index + 1_000);
                assert!(!reader.contains(tree.root_hash(), &absent).expect("absent"));
            }

            let restored = store
                .load_tree(domain, tree.root_hash())
                .expect("restored tree");
            assert_eq!(restored.root_hash(), tree.root_hash());
            assert_eq!(restored.len(), tree.len());
            let proof = restored
                .proof(key_for(domain, 3))
                .expect("proof from stored tree");
            assert_eq!(
                proof.verify(tree.root_hash()).expect("verified"),
                ProofOutcome::Included
            );
        }
    }

    #[test]
    fn missing_and_corrupt_rows_fail_closed() {
        let dir = TempDir::new("corrupt");
        let store = MembershipStore::create_new(dir.database()).expect("store");
        let domain = Domain::SeenTransactionId;
        let tree = tree_with(domain, 8);
        let root = tree.root_hash();
        publish(&store, &tree);

        let leaf = nodes_of(&tree)
            .into_iter()
            .find(|node| node.is_leaf())
            .expect("leaf");
        let mut reader = open_reader(&store, ReadMode::Batched, 64 * 1024);
        let key = leaf.leaf_key().expect("leaf key");
        assert!(
            reader
                .contains(root, &key)
                .expect("present before corruption")
        );

        // A missing row is an error for the whole lookup, never `false`.
        let write = store.db.begin_write().expect("write");
        {
            let mut table = write.open_table(NODES_TABLE).expect("nodes");
            table
                .remove(leaf.hash().as_bytes().as_slice())
                .expect("remove row");
        }
        write.commit().expect("commit removal");
        let mut reader = open_reader(&store, ReadMode::Batched, 64 * 1024);
        assert!(matches!(
            reader.contains(root, &key),
            Err(MembershipStoreError::MissingNode(hash)) if hash == leaf.hash()
        ));

        // A row that decodes but hashes differently is rejected too.
        let write = store.db.begin_write().expect("write");
        {
            let replacement = nodes_of(&tree_with(domain, 1))
                .into_iter()
                .next()
                .expect("replacement");
            let mut table = write.open_table(NODES_TABLE).expect("nodes");
            table
                .insert(
                    leaf.hash().as_bytes().as_slice(),
                    replacement.encode().as_slice(),
                )
                .expect("tamper");
        }
        write.commit().expect("commit tamper");
        let mut reader = open_reader(&store, ReadMode::Batched, 64 * 1024);
        assert!(matches!(
            reader.contains(root, &key),
            Err(MembershipStoreError::NodeHashMismatch { .. })
        ));

        // A truncated row is a decoder error, still not absence.
        let write = store.db.begin_write().expect("write");
        {
            let mut table = write.open_table(NODES_TABLE).expect("nodes");
            table
                .insert(leaf.hash().as_bytes().as_slice(), [1_u8].as_slice())
                .expect("truncate");
        }
        write.commit().expect("commit truncation");
        let mut reader = open_reader(&store, ReadMode::Batched, 64 * 1024);
        assert!(matches!(
            reader.contains(root, &key),
            Err(MembershipStoreError::Membership(_))
        ));
    }

    #[test]
    fn batched_and_naive_readers_agree_with_the_reference_set() {
        let dir = TempDir::new("modes");
        let store = MembershipStore::create_new(dir.database()).expect("store");
        for domain in [Domain::SpentOutPoint, Domain::SeenTransactionId] {
            let tree = tree_with(domain, 200);
            publish(&store, &tree);
            let reference = (0..200)
                .map(|index| key_for(domain, index))
                .collect::<BTreeSet<_>>();
            let probes = (0..260)
                .map(|index| key_for(domain, index))
                .collect::<Vec<_>>();

            let mut batched = open_reader(&store, ReadMode::Batched, 8 * 1024);
            let mut naive = open_reader(&store, ReadMode::PerNodeTransaction, 0);
            let batched_answers = batched
                .contains_many(tree.root_hash(), &probes)
                .expect("batched");
            let naive_answers = naive
                .contains_many(tree.root_hash(), &probes)
                .expect("naive");
            assert_eq!(batched_answers, naive_answers);
            for (index, key) in probes.iter().enumerate() {
                assert_eq!(batched_answers[index], reference.contains(key));
            }
            assert!(batched.stats().cache_hits > 0, "batching must reuse nodes");
            assert_eq!(naive.stats().cache_hits, 0);
            assert!(naive.stats().read_transactions > batched.stats().read_transactions);
        }
    }

    #[test]
    fn the_cache_is_bounded_and_holds_only_verified_nodes() {
        let dir = TempDir::new("cache");
        let store = MembershipStore::create_new(dir.database()).expect("store");
        let domain = Domain::SeenTransactionId;
        let tree = tree_with(domain, 300);
        publish(&store, &tree);
        let mut reader = open_reader(&store, ReadMode::Batched, 4 * 1024);
        for index in 0..300 {
            reader
                .contains(tree.root_hash(), &key_for(domain, index))
                .expect("lookup");
        }
        let stats = reader.stats();
        assert!(stats.peak_cache_bytes <= 4 * 1024);
        assert!(stats.cache_evictions > 0, "a small cache must evict");
        assert!(reader.cached_bytes() <= 4 * 1024);
    }

    #[test]
    fn pins_count_duplicates_and_reject_underflow() {
        let dir = TempDir::new("pins");
        let store = MembershipStore::create_new(dir.database()).expect("store");
        let domain = Domain::SpentOutPoint;
        let tree = tree_with(domain, 16);
        let root = tree.root_hash();
        publish(&store, &tree);

        assert_eq!(store.pin_root(domain, root).expect("pin"), 1);
        assert_eq!(store.pin_root(domain, root).expect("duplicate pin"), 2);
        assert_eq!(store.pin_count(domain, root).expect("count"), 2);
        assert_eq!(store.retained_roots().expect("retained").len(), 1);
        assert_eq!(store.unpin_root(domain, root).expect("release"), 1);
        assert_eq!(store.unpin_root(domain, root).expect("release"), 0);
        assert!(matches!(
            store.unpin_root(domain, root),
            Err(MembershipStoreError::PinUnderflow(_))
        ));
        assert!(store.retained_roots().expect("retained").is_empty());
        assert!(matches!(
            store.pin_root(domain, Hash256::from_bytes([9; 32])),
            Err(MembershipStoreError::MissingRoot(_))
        ));
    }

    #[test]
    fn collection_keeps_every_node_reachable_from_a_pinned_root() {
        let dir = TempDir::new("collect");
        let store = MembershipStore::create_new(dir.database()).expect("store");
        let domain = Domain::SeenTransactionId;

        let mut tree = tree_with(domain, 120);
        let root_a = tree.root_hash();
        publish(&store, &tree);
        store.pin_root(domain, root_a).expect("pin a");

        for index in 120..200 {
            tree.insert(key_for(domain, index)).expect("extend");
        }
        let root_b = tree.root_hash();
        publish(&store, &tree);
        store.pin_root(domain, root_b).expect("pin b");

        for index in 120..160 {
            tree.remove(key_for(domain, index)).expect("trim");
        }
        let root_c = tree.root_hash();
        publish(&store, &tree);
        // root_c is deliberately left unpinned: its exclusive nodes are
        // garbage once nothing retains them.

        let reachable_a = store.reachable_nodes(root_a).expect("reachable a");
        let reachable_b = store.reachable_nodes(root_b).expect("reachable b");
        let mut oracle = reachable_a.clone();
        oracle.extend(reachable_b.iter().copied());
        let stored_before = store.stored_nodes().expect("stored");

        let report = store.collect_unreachable().expect("collect");
        assert_eq!(report.retained_roots, 2);
        assert_eq!(report.deleted_nodes, stored_before - oracle.len());
        assert_eq!(report.reachable_nodes, oracle.len());
        assert_eq!(
            store.reachable_nodes(root_a).expect("a survives"),
            reachable_a
        );
        assert_eq!(
            store.reachable_nodes(root_b).expect("b survives"),
            reachable_b
        );
        assert_eq!(store.stored_nodes().expect("stored"), oracle.len());

        // The unreachable root is gone, and asking for it fails closed.
        assert!(matches!(
            store.reachable_nodes(root_c),
            Err(MembershipStoreError::MissingNode(_))
        ));
        let mut reader = open_reader(&store, ReadMode::Batched, 64 * 1024);
        assert!(matches!(
            reader.contains(root_c, &key_for(domain, 5)),
            Err(MembershipStoreError::MissingNode(_))
        ));
        assert!(
            reader
                .contains(root_a, &key_for(domain, 5))
                .expect("old root still answers")
        );
    }

    #[test]
    fn collection_retains_the_retained_tip_in_both_domains() {
        let dir = TempDir::new("collect-both-domains");
        let store = MembershipStore::create_new(dir.database()).expect("store");

        let spent = tree_with(Domain::SpentOutPoint, 40);
        let seen = tree_with(Domain::SeenTransactionId, 55);
        let spent_root = spent.root_hash();
        let seen_root = seen.root_hash();
        publish(&store, &spent);
        publish(&store, &seen);
        store
            .pin_root(Domain::SpentOutPoint, spent_root)
            .expect("pin spent");
        store
            .pin_root(Domain::SeenTransactionId, seen_root)
            .expect("pin seen");

        let mut spent_garbage = spent.clone();
        for index in 100..110 {
            spent_garbage
                .insert(key_for(Domain::SpentOutPoint, index))
                .expect("extend spent");
        }
        let mut seen_garbage = seen.clone();
        for index in 100..110 {
            seen_garbage
                .insert(key_for(Domain::SeenTransactionId, index))
                .expect("extend seen");
        }
        let spent_garbage_root = spent_garbage.root_hash();
        let seen_garbage_root = seen_garbage.root_hash();
        publish(&store, &spent_garbage);
        publish(&store, &seen_garbage);

        let spent_reachable = store.reachable_nodes(spent_root).expect("spent").len();
        let seen_reachable = store.reachable_nodes(seen_root).expect("seen").len();
        let report = store.collect_unreachable().expect("collect");

        assert_eq!(report.retained_roots, 2);
        assert_eq!(report.reachable_nodes, spent_reachable + seen_reachable);
        assert_eq!(
            store.stored_nodes().expect("stored"),
            spent_reachable + seen_reachable
        );
        assert!(report.deleted_nodes > 0);
        assert!(report.deleted_roots >= 2);
        for (domain, root, expected) in [
            (Domain::SpentOutPoint, spent_root, spent.len()),
            (Domain::SeenTransactionId, seen_root, seen.len()),
        ] {
            let restored = store.load_tree(domain, root).expect("retained tree");
            assert_eq!(restored.len(), expected);
            assert_eq!(restored.root_hash(), root);
            assert!(store.root_record(domain, root).expect("record").is_some());
        }
        for (domain, root) in [
            (Domain::SpentOutPoint, spent_garbage_root),
            (Domain::SeenTransactionId, seen_garbage_root),
        ] {
            assert!(store.root_record(domain, root).expect("record").is_none());
            assert!(store.reachable_nodes(root).is_err());
        }
    }

    #[test]
    fn collection_refuses_an_inconsistent_pin_set() {
        let dir = TempDir::new("collect-inconsistent");
        let store = MembershipStore::create_new(dir.database()).expect("store");
        let domain = Domain::SeenTransactionId;
        let tree = tree_with(domain, 32);
        publish(&store, &tree);
        let stored = store.stored_nodes().expect("stored");

        // A pin row for a root that was never published is inconsistent
        // state; collection must abort without deleting anything.
        let phantom = Hash256::from_bytes([0x55; 32]);
        let write = store.db.begin_write().expect("write");
        {
            let mut pins = write.open_table(PINS_TABLE).expect("pins");
            pins.insert(root_key(domain, phantom).as_slice(), 1)
                .expect("phantom pin");
        }
        write.commit().expect("commit phantom pin");
        assert!(matches!(
            store.collect_unreachable(),
            Err(MembershipStoreError::MissingRoot(_))
        ));
        assert_eq!(store.stored_nodes().expect("stored"), stored);
    }

    #[test]
    fn collection_prunes_unretained_root_records_in_the_same_transaction() {
        let dir = TempDir::new("collect-roots");
        let store = MembershipStore::create_new(dir.database()).expect("store");
        let domain = Domain::SeenTransactionId;

        let first = tree_with(domain, 40);
        let first_root = first.root_hash();
        publish(&store, &first);
        store.pin_root(domain, first_root).expect("pin retained");

        let mut second = first.clone();
        for index in 40..80 {
            second.insert(key_for(domain, index)).expect("extend");
        }
        let second_root = second.root_hash();
        publish(&store, &second);
        assert!(
            store
                .root_record(domain, second_root)
                .expect("record")
                .is_some()
        );

        let retained = store.reachable_nodes(first_root).expect("retained nodes");
        let report = store.collect_unreachable().expect("collect");
        assert_eq!(report.retained_roots, 1);
        assert_eq!(report.deleted_roots, 1);
        assert_eq!(report.reachable_nodes, retained.len());
        assert_eq!(store.stored_nodes().expect("stored"), retained.len());
        assert!(
            store
                .root_record(domain, second_root)
                .expect("record")
                .is_none(),
            "a root record must not outlive its unretained nodes"
        );
        assert_eq!(
            store
                .verify_root(domain, first_root, first.len())
                .expect("retained root verifies")
                .key_count,
            first.len()
        );
        assert!(matches!(
            store.reachable_nodes(second_root),
            Err(MembershipStoreError::MissingNode(_))
        ));
    }

    #[test]
    fn collection_refuses_to_discard_a_nonempty_store_without_a_pin() {
        let dir = TempDir::new("collect-unpinned");
        let store = MembershipStore::create_new(dir.database()).expect("store");
        let domain = Domain::SpentOutPoint;
        let tree = tree_with(domain, 32);
        let root = tree.root_hash();
        publish(&store, &tree);
        let stored = store.stored_nodes().expect("stored");

        assert!(matches!(
            store.collect_unreachable(),
            Err(MembershipStoreError::NoRetainedRoots)
        ));
        assert_eq!(store.stored_nodes().expect("stored after refusal"), stored);
        assert!(store.root_record(domain, root).expect("record").is_some());

        store.pin_root(domain, root).expect("pin");
        let report = store.collect_unreachable().expect("collect after pin");
        assert_eq!(report.deleted_nodes, 0);
        assert_eq!(report.deleted_roots, 0);
    }

    #[test]
    fn an_empty_root_must_not_carry_staged_nodes() {
        let dir = TempDir::new("empty-staged");
        let store = MembershipStore::create_new(dir.database()).expect("store");
        let domain = Domain::SeenTransactionId;
        let nodes = nodes_of(&tree_with(domain, 4));
        assert!(matches!(
            store.apply(domain, empty_root_hash(domain), 0, &nodes),
            Err(MembershipStoreError::Corrupt(
                "an empty root must not carry staged nodes"
            ))
        ));
        assert_eq!(store.stored_nodes().expect("stored"), 0);
    }

    #[test]
    fn publication_ignores_historical_orphans_from_the_stage_one_handoff() {
        let dir = TempDir::new("orphans");
        let store = MembershipStore::create_new(dir.database()).expect("store");
        let domain = Domain::SeenTransactionId;
        let mut tree = tree_with(domain, 40);
        for index in 40..80 {
            tree.insert(key_for(domain, index)).expect("extend");
        }
        for index in 40..60 {
            tree.remove(key_for(domain, index)).expect("trim");
        }
        let all_nodes = nodes_of(&tree);
        let reachable = tree.reachable_nodes(tree.root_hash()).expect("reachable");
        assert!(
            all_nodes.len() > reachable.len(),
            "the Stage 1 hand-off must contain orphans for this test"
        );

        store
            .apply(domain, tree.root_hash(), tree.len(), &all_nodes)
            .expect("publish");
        assert_eq!(store.stored_nodes().expect("stored"), reachable.len());
        assert_eq!(store.logical_bytes().expect("logical"), {
            nodes_of(&tree)
                .iter()
                .filter(|node| reachable.contains(&node.hash()))
                .map(|node| node.encoded_len() as u64)
                .sum()
        });
    }

    #[test]
    fn publication_requires_every_reachable_node() {
        let dir = TempDir::new("partial");
        let store = MembershipStore::create_new(dir.database()).expect("store");
        let domain = Domain::SpentOutPoint;

        let first = tree_with(domain, 40);
        publish(&store, &first);

        let mut second = first.clone();
        for index in 40..80 {
            second.insert(key_for(domain, index)).expect("extend");
        }
        let nodes = nodes_of(&second);
        // Insert everything except one leaf, then try to publish.
        let missing = nodes
            .iter()
            .find(|node| node.is_leaf())
            .expect("leaf")
            .hash();
        let partial = nodes
            .iter()
            .filter(|node| node.hash() != missing)
            .cloned()
            .collect::<Vec<_>>();
        store.insert_nodes(&partial).expect("partial insert");
        assert!(matches!(
            store.publish_root(domain, second.root_hash(), second.len()),
            Err(MembershipStoreError::MissingNode(hash)) if hash == missing
        ));
        assert!(
            store
                .root_record(domain, second.root_hash())
                .expect("record")
                .is_none(),
            "a failed publication must not leave a root record"
        );
        let mut reader = open_reader(&store, ReadMode::Batched, 64 * 1024);
        assert!(
            reader
                .contains(first.root_hash(), &key_for(domain, 7))
                .expect("previous root stays usable")
        );
    }

    #[test]
    fn publication_rejects_a_key_count_mismatch() {
        let dir = TempDir::new("count");
        let store = MembershipStore::create_new(dir.database()).expect("store");
        let domain = Domain::SeenTransactionId;
        let tree = tree_with(domain, 20);
        let nodes = nodes_of(&tree);
        assert!(matches!(
            store.apply(domain, tree.root_hash(), tree.len() + 1, &nodes),
            Err(MembershipStoreError::KeyCountMismatch { .. })
        ));
        assert!(
            store
                .root_record(domain, tree.root_hash())
                .expect("record")
                .is_none()
        );
        // The same call with the exact count succeeds and is idempotent.
        let record = store
            .apply(domain, tree.root_hash(), tree.len(), &nodes)
            .expect("publish");
        assert_eq!(record.key_count, 20);
        let reachable = tree.reachable_nodes(tree.root_hash()).expect("reachable");
        let reachable_nodes = nodes
            .iter()
            .filter(|node| reachable.contains(&node.hash()))
            .cloned()
            .collect::<Vec<_>>();
        assert_eq!(store.insert_nodes(&reachable_nodes).expect("dedupe"), 0);
    }

    #[test]
    fn reopen_preserves_roots_and_answers() {
        let dir = TempDir::new("reopen");
        let domain = Domain::SeenTransactionId;
        let tree = tree_with(domain, 150);
        let root = tree.root_hash();
        {
            let store = MembershipStore::create_new(dir.database()).expect("store");
            publish(&store, &tree);
            store.pin_root(domain, root).expect("pin");
        }
        for _ in 0..4 {
            let store = MembershipStore::open(dir.database()).expect("reopen");
            let record = store
                .root_record(domain, root)
                .expect("record")
                .expect("published root survives reopen");
            assert_eq!(record.key_count, 150);
            assert_eq!(store.pin_count(domain, root).expect("pins"), 1);
            let mut reader = open_reader(&store, ReadMode::Batched, 32 * 1024);
            assert!(
                reader
                    .contains(root, &key_for(domain, 11))
                    .expect("present")
            );
            assert!(
                !reader
                    .contains(root, &key_for(domain, 999))
                    .expect("absent")
            );
        }
    }

    #[test]
    fn a_reader_keeps_its_snapshot_while_collection_runs() {
        let dir = TempDir::new("reader-snapshot");
        let store = MembershipStore::create_new(dir.database()).expect("store");
        let domain = Domain::SeenTransactionId;

        let first = tree_with(domain, 60);
        let root_a = first.root_hash();
        publish(&store, &first);
        store.pin_root(domain, root_a).expect("pin a");

        // A reader opens on the old root before the branch moves.
        let mut old_reader = open_reader(&store, ReadMode::Batched, 64 * 1024);
        assert!(
            old_reader
                .contains(root_a, &key_for(domain, 3))
                .expect("old snapshot")
        );

        let mut second = first.clone();
        for index in 60..100 {
            second.insert(key_for(domain, index)).expect("extend");
        }
        publish(&store, &second);
        store.pin_root(domain, second.root_hash()).expect("pin b");
        store.unpin_root(domain, root_a).expect("release a");
        let report = store.collect_unreachable().expect("collect");
        assert!(report.deleted_nodes > 0);

        // The already-open reader still sees its snapshot.
        assert!(
            old_reader
                .contains(root_a, &key_for(domain, 3))
                .expect("snapshot remains readable")
        );
        // A new reader on the same, now unreachable root fails closed.
        let mut new_reader = open_reader(&store, ReadMode::Batched, 64 * 1024);
        assert!(matches!(
            new_reader.contains(root_a, &key_for(domain, 3)),
            Err(MembershipStoreError::MissingNode(_))
        ));
    }

    #[test]
    fn empty_roots_are_publishable_and_answer_absent() {
        let dir = TempDir::new("empty");
        let store = MembershipStore::create_new(dir.database()).expect("store");
        for domain in [Domain::SpentOutPoint, Domain::SeenTransactionId] {
            let empty = empty_root_hash(domain);
            let record = store.apply(domain, empty, 0, &[]).expect("publish empty");
            assert_eq!(record.node_count, 0);
            let mut reader = open_reader(&store, ReadMode::Batched, 1024);
            assert!(!reader.contains(empty, &key_for(domain, 1)).expect("absent"));
            assert!(matches!(
                store.apply(domain, empty, 1, &[]),
                Err(MembershipStoreError::KeyCountMismatch { .. })
            ));
        }
    }

    #[test]
    fn incremental_abort_points_roll_back_or_commit_exactly() {
        use std::panic::{AssertUnwindSafe, catch_unwind};

        let points = [
            DeltaAbortPoint::BeforeStaging,
            DeltaAbortPoint::DuringNodeWrites,
            DeltaAbortPoint::BeforeRootPublication,
            DeltaAbortPoint::AfterMetadataPreparation,
            DeltaAbortPoint::BeforeCommit,
            DeltaAbortPoint::AfterCommit,
        ];
        for (index, target) in points.into_iter().enumerate() {
            let dir = TempDir::new(&format!("abort-{index}"));
            let domain = Domain::SeenTransactionId;
            let base = tree_with(domain, 40);
            let base_root = base.root_hash();
            let change = MembershipChange::Insert(key_for(domain, 600));
            let expected = base.clone().apply_delta(&[change]).expect("expected delta");
            {
                let store = MembershipStore::create_new(dir.database()).expect("store");
                publish(&store, &base);
                store.pin_root(domain, base_root).expect("pin base");
                let mut hook = |point: DeltaAbortPoint| {
                    if point == target {
                        panic!("synthetic publication abort");
                    }
                };
                let result = catch_unwind(AssertUnwindSafe(|| {
                    store.apply_delta_and_pin_internal(
                        domain,
                        base_root,
                        &[change],
                        Some(&mut hook),
                    )
                }));
                assert!(result.is_err(), "the synthetic abort must unwind");
            }

            let store = MembershipStore::open(dir.database()).expect("reopen");
            assert!(
                store
                    .root_record(domain, base_root)
                    .expect("old record")
                    .is_some()
            );
            store
                .verify_root(domain, base_root, base.len())
                .expect("old root remains valid");
            let new_record = store
                .root_record(domain, expected.root)
                .expect("new record");
            if target == DeltaAbortPoint::AfterCommit {
                let record = new_record.expect("post-commit abort retains the new root");
                assert_eq!(record.key_count, base.len() + 1);
                assert_eq!(record.node_count, 2 * (base.len() + 1) - 1);
                assert_eq!(store.pin_count(domain, expected.root).expect("pins"), 1);
            } else {
                assert!(new_record.is_none(), "abort point {target:?} leaked a root");
                assert_eq!(store.pin_count(domain, expected.root).expect("pins"), 0);
                assert_eq!(store.pin_count(domain, base_root).expect("base pins"), 1);
            }
        }
    }

    const INCREMENTAL_CHILD_DIR: &str = "GENSYE_R42A1_CHILD_DIR";
    const INCREMENTAL_CHILD_ROOT: &str = "GENSYE_R42A1_CHILD_ROOT";
    const INCREMENTAL_CHILD_POINT: &str = "GENSYE_R42A1_CHILD_POINT";
    const INCREMENTAL_CHILD_TEST: &str = "membership_store::tests::incremental_abort_child";
    const INCREMENTAL_CHILD_BATCH: &str = "GENSYE_C03_CHILD_BATCH";

    fn interrupted_changes(domain: Domain, batched: bool) -> Vec<MembershipChange> {
        let count = if batched { 16 } else { 1 };
        (900..900 + count)
            .map(|index| MembershipChange::Insert(key_for(domain, index)))
            .collect()
    }

    /// Child process used by the real process-interruption qualification.
    #[test]
    fn incremental_abort_child() {
        let Ok(dir) = std::env::var(INCREMENTAL_CHILD_DIR) else {
            return;
        };
        let point = std::env::var(INCREMENTAL_CHILD_POINT).expect("child abort point");
        let base_root =
            Hash256::from_hex(&std::env::var(INCREMENTAL_CHILD_ROOT).expect("child base root"))
                .expect("root hex");
        let point = match point.as_str() {
            "before_staging" => DeltaAbortPoint::BeforeStaging,
            "during_node_writes" => DeltaAbortPoint::DuringNodeWrites,
            "before_root_publication" => DeltaAbortPoint::BeforeRootPublication,
            "after_metadata_preparation" => DeltaAbortPoint::AfterMetadataPreparation,
            "before_commit" => DeltaAbortPoint::BeforeCommit,
            "after_commit" => DeltaAbortPoint::AfterCommit,
            other => panic!("unknown child abort point {other}"),
        };
        let store = MembershipStore::open(Path::new(&dir).join("membership.redb"))
            .expect("child opens store");
        let domain = Domain::SeenTransactionId;
        let batched = std::env::var(INCREMENTAL_CHILD_BATCH).is_ok_and(|value| value == "1");
        let changes = interrupted_changes(domain, batched);
        let exit_code = if point == DeltaAbortPoint::AfterCommit {
            0
        } else {
            73
        };
        let mut hook = |current: DeltaAbortPoint| {
            if current == point {
                std::process::exit(exit_code);
            }
        };
        let _ = store.apply_delta_transaction(
            domain,
            base_root,
            &changes,
            batched,
            Some(&mut hook),
            |_, _| Ok(()),
        );
        std::process::exit(74);
    }

    #[test]
    fn incremental_process_abort_points_are_atomic() {
        let points = [
            ("before_staging", 73, false),
            ("during_node_writes", 73, false),
            ("before_root_publication", 73, false),
            ("after_metadata_preparation", 73, false),
            ("before_commit", 73, false),
            ("after_commit", 0, true),
        ];
        let executable = std::env::current_exe().expect("current test executable");
        for (batched, (point, expected_code, committed)) in [false, true]
            .into_iter()
            .flat_map(|batched| points.map(|point| (batched, point)))
        {
            let dir = TempDir::new(&format!("process-abort-{point}"));
            let domain = Domain::SeenTransactionId;
            let base = tree_with(domain, 30);
            let base_root = base.root_hash();
            let changes = interrupted_changes(domain, batched);
            let expected = base.clone().apply_delta(&changes).expect("expected delta");
            {
                let store = MembershipStore::create_new(dir.database()).expect("store");
                publish(&store, &base);
                store.pin_root(domain, base_root).expect("pin base");
            }

            let status = std::process::Command::new(&executable)
                .arg("--exact")
                .arg(INCREMENTAL_CHILD_TEST)
                .arg("--nocapture")
                .arg("--test-threads=1")
                .env(INCREMENTAL_CHILD_DIR, &dir.0)
                .env(INCREMENTAL_CHILD_ROOT, base_root.to_hex())
                .env(INCREMENTAL_CHILD_POINT, point)
                .env(INCREMENTAL_CHILD_BATCH, if batched { "1" } else { "0" })
                .env("GENSYE_FRONTIER_MODE", "batch")
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .status()
                .expect("spawn child");
            assert_eq!(status.code(), Some(expected_code), "abort point {point}");

            let store = MembershipStore::open(dir.database()).expect("reopen");
            assert!(store.root_record(domain, base_root).expect("old").is_some());
            store
                .verify_root(domain, base_root, base.len())
                .expect("old root verifies");
            if committed {
                assert!(
                    store
                        .root_record(domain, expected.root)
                        .expect("new")
                        .is_some()
                );
                assert_eq!(store.pin_count(domain, expected.root).expect("pins"), 1);
                store
                    .verify_root(domain, expected.root, expected.key_count)
                    .expect("committed root verifies");
            } else {
                assert!(
                    store
                        .root_record(domain, expected.root)
                        .expect("new")
                        .is_none()
                );
                assert_eq!(store.pin_count(domain, expected.root).expect("pins"), 0);
            }
        }
    }
}
