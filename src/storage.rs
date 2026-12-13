use core::fmt;
use std::{fs, path::Path};

#[cfg(test)]
use std::sync::atomic::{AtomicBool, Ordering};

use redb::{Database, ReadableTable, TableDefinition};

use crate::{
    Block, Blockchain, DevnetPolicy, Hash256, NetworkParams,
    consensus::WorkScore,
    network::{decode_block, encode_block},
};

pub(crate) mod checkpoint;
#[cfg(feature = "archive")]
pub(crate) mod history_archive;

#[cfg(test)]
mod checkpoint_harness;

// Read-only logical database observation; absent from production builds.
#[cfg(test)]
impl ChainStore {
    pub(crate) fn phase17g_authoritative_rows(&self) -> Vec<(String, Vec<u8>, Vec<u8>)> {
        let read = self.db.begin_read().unwrap();
        let mut rows = Vec::new();
        for name in ["meta", "blocks", "transaction_locations", "checkpoint_meta"] {
            let table = match read.open_table(TableDefinition::<&str, &[u8]>::new(name)) {
                Ok(table) => table,
                Err(redb::TableError::TableDoesNotExist(_)) => continue,
                Err(error) => panic!("{name}: {error}"),
            };
            for row in table.iter().unwrap() {
                let (key, value) = row.unwrap();
                rows.push((
                    name.to_owned(),
                    key.value().as_bytes().to_vec(),
                    value.value().to_vec(),
                ));
            }
        }
        for name in [
            "active_chain",
            "checkpoint_utxos",
            "checkpoint_spent",
            "checkpoint_seen",
            "checkpoint_journal",
        ] {
            let table = match read.open_table(TableDefinition::<u64, &[u8]>::new(name)) {
                Ok(table) => table,
                Err(redb::TableError::TableDoesNotExist(_)) => continue,
                Err(error) => panic!("{name}: {error}"),
            };
            for row in table.iter().unwrap() {
                let (key, value) = row.unwrap();
                rows.push((
                    name.to_owned(),
                    key.value().to_le_bytes().to_vec(),
                    value.value().to_vec(),
                ));
            }
        }
        rows
    }
}

const META: TableDefinition<&str, &[u8]> = TableDefinition::new("meta");
const BLOCKS: TableDefinition<&str, &[u8]> = TableDefinition::new("blocks");
const ACTIVE: TableDefinition<u64, &[u8]> = TableDefinition::new("active_chain");
/// Durable transaction location index: transaction ID hex to owning block hash.
///
/// This table is additive. A database written by an earlier release simply does
/// not contain it, and is backfilled once with [`ChainStore::ensure_transaction_index`];
/// no existing table, key or encoded block changes. It restores the historical
/// side-branch transaction lookup that Phase 11K's bounded body cache reduced to
/// a cache-only path, without retaining decoded bodies in memory.
const TRANSACTION_LOCATIONS: TableDefinition<&str, &[u8]> =
    TableDefinition::new("transaction_locations");

const KEY_NETWORK_ID: &str = "network_id";
const KEY_GENESIS: &str = "genesis_hash";
const KEY_TIP: &str = "active_tip";
const KEY_HEIGHT: &str = "active_height";
const KEY_WORK: &str = "cumulative_work";
const KEY_TRANSACTION_INDEX: &str = "transaction_index_complete";

/// Controls the physical layout of newly published native checkpoints.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum CheckpointStorage {
    #[default]
    Ordinary,
    /// Exercise the RANK64 codec against native state before publishing ordinary rows.
    Rank64Shadow,
    /// Persist adaptive RANK64 rows as an authenticated version-4 checkpoint.
    Rank64,
}

pub struct ChainStore {
    db: Database,
    params: NetworkParams,
    policy: DevnetPolicy,
    checkpoint_storage: CheckpointStorage,
    /// Node-local checkpoint authentication material. The backing file is
    /// deliberately outside `data_dir`; see `checkpoint::load_checkpoint_key`.
    checkpoint_key: Option<zeroize::Zeroizing<[u8; 32]>>,
    /// A per-store test seam at the real redb transaction boundary. It is not
    /// present in production builds and is consumed before `write.commit()`.
    #[cfg(test)]
    fail_next_reorganization_commit: AtomicBool,
    /// A per-store test seam at the checkpoint publication boundary. It is
    /// consumed immediately before `write.commit()`, so the transaction rolls
    /// back exactly as a process interruption would.
    #[cfg(test)]
    fail_next_checkpoint: AtomicBool,
}

/// A deterministic summary emitted after an offline verification succeeds.
/// The values are reconstructed from and checked against the durable
/// chainstate; they are not caller-provided metadata.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ChainStoreVerification {
    pub height: u64,
    pub best_hash: Hash256,
    pub cumulative_work: WorkScore,
}

impl ChainStore {
    /// Offline cache repair: hold a read-only, writer-excluding source handle,
    /// validate a disposable PUBLIC ledger copy, then reconstruct only derived
    /// proof files. Never open the original ledger for write or read any key.
    pub fn recover_derived_indexes(data_dir: impl AsRef<Path>, params: NetworkParams,
        policy: DevnetPolicy) -> Result<ChainStoreVerification, StoreError> {
        use std::{fs::OpenOptions, io::{self, Write}, time::{SystemTime, UNIX_EPOCH}};
        let directory = data_dir.as_ref();
        let path = directory.join("gensye.redb");
        let metadata = fs::symlink_metadata(&path).map_err(StoreError::Io)?;
        if !metadata.file_type().is_file() || metadata.file_type().is_symlink() {
            return Err(StoreError::Corrupt("canonical database must be a regular file"));
        }
        let mut options = OpenOptions::new(); options.read(true);
        #[cfg(windows)] { use std::os::windows::fs::OpenOptionsExt; options.share_mode(1); }
        let mut source = options.open(&path).map_err(StoreError::Io)?;
        // Linux uses the same advisory file-lock family as redb. Windows also
        // denies write sharing above, preventing a live node/hot snapshot.
        source.try_lock().map_err(|e| StoreError::Database(format!("stop the node before derived recovery: {e}")))?;
        let stamp=SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_nanos();
        let scratch=directory.join(format!(".derived-recovery-{}-{stamp}",std::process::id()));
        fs::create_dir(&scratch).map_err(StoreError::Io)?;
        let result=(|| {
            let mut copy=OpenOptions::new().write(true).create_new(true).open(scratch.join("gensye.redb")).map_err(StoreError::Io)?;
            io::copy(&mut source,&mut copy).map_err(StoreError::Io)?;
            copy.flush().map_err(StoreError::Io)?;copy.sync_all().map_err(StoreError::Io)?;drop(copy);
            let (_store,chain,_)=Self::open_existing_for_maintenance(&scratch,params,policy)?;
            let live=crate::derived_recovery::recover_live(directory,&chain).map_err(redb_error)?;
            let history=crate::derived_recovery::recover_history(directory,&chain).map_err(redb_error)?;
            drop(live);drop(history);
            Ok(ChainStoreVerification {height:chain.height(),best_hash:chain.tip().hash(),cumulative_work:chain.cumulative_work()})
        })();
        // Only these exact scratch objects are ever removed. Source and
        // rejected caches are preserved; an interrupted scratch is harmless.
        let _=fs::remove_file(scratch.join("gensye.redb"));let _=fs::remove_dir(&scratch);
        result
    }

    /// Reopens and validates an existing durable chainstate without starting a
    /// node listener or performing startup migrations. It does not create a
    /// checkpoint key or backfill the transaction index; operators needing
    /// either migration must start a node normally after this check.
    pub fn verify_existing(
        data_dir: impl AsRef<Path>,
        params: NetworkParams,
        policy: DevnetPolicy,
    ) -> Result<ChainStoreVerification, StoreError> {
        let (_store, chain, _side_hashes) =
            Self::open_existing_for_maintenance(data_dir, params, policy)?;
        Ok(ChainStoreVerification {
            height: chain.height(),
            best_hash: chain.tip().hash(),
            cumulative_work: chain.cumulative_work(),
        })
    }

    /// Rebuilds an adaptive checkpoint from a full native replay of a closed
    /// database. Use a disposable copy when evaluating or moving a database.
    /// The canonical block, active-chain and transaction tables are retained.
    pub fn rebuild_rank64_checkpoint(
        data_dir: impl AsRef<Path>,
        params: NetworkParams,
        policy: DevnetPolicy,
    ) -> Result<ChainStoreVerification, StoreError> {
        let directory = data_dir.as_ref();
        let (mut store, chain, _) = Self::open_existing_for_maintenance(directory, params, policy)?;
        store.checkpoint_key = match checkpoint::load_existing_checkpoint_key(directory)? {
            Some(key) => Some(key),
            None => checkpoint::create_checkpoint_key(directory)?,
        };
        store.checkpoint_storage = CheckpointStorage::Rank64;
        store.write_verified_rank64_checkpoint(&chain)?;
        Ok(ChainStoreVerification {
            height: chain.height(),
            best_hash: chain.tip().hash(),
            cumulative_work: chain.cumulative_work(),
        })
    }

    /// Revalidates an existing durable chainstate and then compacts its
    /// database while holding the database's exclusive process lock.
    ///
    /// This is intentionally an offline maintenance operation. It never
    /// creates a new chainstate, and callers must stop every node using this
    /// data directory before invoking it. Reopening through the indexed node
    /// path verifies the persisted canonical state before redb is permitted to
    /// rewrite its free pages.
    pub fn compact_existing(
        data_dir: impl AsRef<Path>,
        params: NetworkParams,
        policy: DevnetPolicy,
    ) -> Result<bool, StoreError> {
        // Maintenance must not be a disguised node start. In particular, it
        // must not backfill the optional transaction index or create local
        // checkpoint trust material merely because an operator requested a
        // physical database rewrite. Keep validation and compaction on one
        // existing-database handle so the state being compacted is the state
        // that was validated.
        let (mut store, _chain, _side_hashes) =
            Self::open_existing_for_maintenance(data_dir, params, policy)?;
        store.compact_database()
    }

    /// Opens an already-existing chainstate for an offline maintenance action.
    /// Unlike the node startup path this never creates files, backfills
    /// additive indexes, or enrolls checkpoint authentication material.
    fn open_existing_for_maintenance(
        data_dir: impl AsRef<Path>,
        params: NetworkParams,
        policy: DevnetPolicy,
    ) -> Result<(Self, Blockchain, Vec<Hash256>), StoreError> {
        let database_path = data_dir.as_ref().join("gensye.redb");
        if !database_path.is_file() {
            return Err(StoreError::NoDatabaseForMaintenance);
        }
        let store = Self {
            db: Database::open(database_path).map_err(redb_error)?,
            params,
            policy,
            checkpoint_key: None,
            checkpoint_storage: CheckpointStorage::Ordinary,
            #[cfg(test)]
            fail_next_reorganization_commit: AtomicBool::new(false),
            #[cfg(test)]
            fail_next_checkpoint: AtomicBool::new(false),
        };
        let (chain, side_hashes) = store.load_existing()?;
        Ok((store, chain, side_hashes))
    }

    /// Compacts this already-open store. The mutable receiver prevents callers
    /// from retaining store borrows across the maintenance operation, matching
    /// redb's requirement that no transaction is live during compaction.
    pub fn compact_database(&mut self) -> Result<bool, StoreError> {
        self.db.compact().map_err(redb_error)
    }

    pub fn open(
        data_dir: impl AsRef<Path>,
        params: NetworkParams,
        policy: DevnetPolicy,
    ) -> Result<(Self, Blockchain, Vec<Block>), StoreError> {
        Self::open_with_checkpoint_storage(data_dir, params, policy, CheckpointStorage::Ordinary)
    }

    /// Opens the native store with an explicit checkpoint writer configuration.
    pub fn open_with_checkpoint_storage(
        data_dir: impl AsRef<Path>,
        params: NetworkParams,
        policy: DevnetPolicy,
        storage: CheckpointStorage,
    ) -> Result<(Self, Blockchain, Vec<Block>), StoreError> {
        let (store, chain, side_hashes) = Self::open_for_node_indexed(data_dir, params, policy, storage)?;
        // Preserve the historical contract: this convenience opener returns
        // every stored block, active first. The node uses the indexed opener so
        // it never materializes a decoded copy of side history at startup.
        let mut all_blocks = chain.blocks().to_vec();
        for hash in side_hashes {
            all_blocks.push(store.read_block(hash)?.ok_or(StoreError::MissingBlock(hash))?);
        }
        Ok((store, chain, all_blocks))
    }

    /// Opens the store for a node and returns compact membership hashes for
    /// non-active blocks. Bodies remain authoritative in `BLOCKS` and are
    /// decoded only when a serving or validation operation needs one.
    pub(crate) fn open_for_node_indexed(
        data_dir: impl AsRef<Path>,
        params: NetworkParams,
        policy: DevnetPolicy,
        checkpoint_storage: CheckpointStorage,
    ) -> Result<(Self, Blockchain, Vec<Hash256>), StoreError> {
        fs::create_dir_all(data_dir.as_ref()).map_err(StoreError::Io)?;
        let path = data_dir.as_ref().join("gensye.redb");
        let database_existed = path.exists();
        let opening = startup_clock();
        let db = Database::create(&path).map_err(redb_error)?;
        record_startup_phase("authoritative_database_open", opening);
        let checkpoint_key = match checkpoint::load_existing_checkpoint_key(data_dir.as_ref()) {
            Ok(key) => key,
            Err(error) => {
                eprintln!(
                    "local checkpoint authentication unavailable ({error}); using full historical replay"
                );
                None
            }
        };
        let mut store = Self {
            db,
            params,
            policy,
            checkpoint_key,
            checkpoint_storage,
            #[cfg(test)]
            fail_next_reorganization_commit: AtomicBool::new(false),
            #[cfg(test)]
            fail_next_checkpoint: AtomicBool::new(false),
        };
        let (chain, side_hashes) = store.load_or_initialize(database_existed)?;
        // Restore the durable transaction-location index for databases written
        // before it existed. This is a one-time, body-at-a-time scan; the
        // completion marker makes later starts independent of side history.
        let index_started = startup_clock();
        store.ensure_transaction_index(&side_hashes)?;
        record_startup_phase("transaction_locations", index_started);
        // A missing key never enrolls an existing checkpoint. `load_or_initialize`
        // has just completed an independent full replay (or constructed and
        // committed genesis), so only now may fresh local trust material exist.
        if store.checkpoint_key.is_none()
            && !checkpoint::checkpoint_key_file_exists(data_dir.as_ref())?
        {
            match checkpoint::create_checkpoint_key(data_dir.as_ref()) {
                Ok(key) => store.checkpoint_key = key,
                Err(error) => eprintln!(
                    "local checkpoint authentication could not be initialized ({error}); checkpoints remain disabled"
                ),
            }
        }
        Ok((store, chain, side_hashes))
    }

    /// Compatibility opener used by tests and offline tools: materialises the
    /// complete non-active side history. The node does not use this path.
    #[cfg(test)]
    pub(crate) fn open_for_node(
        data_dir: impl AsRef<Path>,
        params: NetworkParams,
        policy: DevnetPolicy,
    ) -> Result<(Self, Blockchain, Vec<Block>), StoreError> {
        let (store, chain, side_hashes) = Self::open_for_node_indexed(data_dir, params, policy, CheckpointStorage::Ordinary)?;
        let mut side_blocks = Vec::with_capacity(side_hashes.len());
        for hash in side_hashes {
            side_blocks.push(
                store
                    .read_block(hash)?
                    .ok_or(StoreError::MissingBlock(hash))?,
            );
        }
        Ok((store, chain, side_blocks))
    }

    /// Loads one persisted block by its exact hash. The database key and the
    /// decoded body must agree; a missing or corrupt body is never returned as
    /// usable chain data.
    pub(crate) fn read_block(&self, hash: Hash256) -> Result<Option<Block>, StoreError> {
        Ok(self.read_block_with_size(hash)?.map(|(block, _)| block))
    }

    /// Exact-hash body load plus the encoded size used for cache accounting.
    pub(crate) fn read_block_with_size(
        &self,
        hash: Hash256,
    ) -> Result<Option<(Block, usize)>, StoreError> {
        let read = self.db.begin_read().map_err(redb_error)?;
        let blocks = read.open_table(BLOCKS).map_err(redb_error)?;
        let Some(encoded) = blocks.get(hash.to_hex().as_str()).map_err(redb_error)? else {
            return Ok(None);
        };
        let block = decode_block(encoded.value(), &self.params, &self.policy)?;
        if block.hash() != hash {
            return Err(StoreError::Corrupt(
                "stored block body does not match its hash key",
            ));
        }
        Ok(Some((block, encoded.value().len())))
    }

    pub fn commit_chain(&self, chain: &Blockchain, new_blocks: &[Block]) -> Result<(), StoreError> {
        self.commit_chain_with_retired(chain, new_blocks, &[])
    }

    /// Commits a rebuilt active chain while also indexing bodies that left the
    /// active chain during that replacement. `retired` is the previous active
    /// chain; its bodies stay durable and become side history.
    pub(crate) fn commit_chain_with_retired(
        &self,
        chain: &Blockchain,
        new_blocks: &[Block],
        retired: &[Block],
    ) -> Result<(), StoreError> {
        let write = self.db.begin_write().map_err(redb_error)?;
        {
            let mut meta = write.open_table(META).map_err(redb_error)?;
            let mut blocks = write.open_table(BLOCKS).map_err(redb_error)?;
            let mut active = write.open_table(ACTIVE).map_err(redb_error)?;
            let mut locations = write
                .open_table(TRANSACTION_LOCATIONS)
                .map_err(redb_error)?;
            for block in new_blocks {
                let hash = block.hash().to_hex();
                let encoded = encode_block(block);
                blocks
                    .insert(hash.as_str(), encoded.as_slice())
                    .map_err(redb_error)?;
            }
            for block in retired.iter().chain(new_blocks) {
                Self::write_transaction_locations(&mut locations, block)?;
            }
            write_active_metadata(
                &ActiveChainView::Materialized(chain),
                chain.cumulative_work(),
                &mut meta,
                &mut active,
            )?;
        }
        write.commit().map_err(redb_error)
    }

    /// Records every transaction of one stored block against its owning block
    /// hash. Overwrites are idempotent: a transaction ID is globally unique, so
    /// re-indexing the same body can never move it to a different owner.
    fn write_transaction_locations(
        locations: &mut redb::Table<'_, &str, &[u8]>,
        block: &Block,
    ) -> Result<(), StoreError> {
        let block_hash = block.hash();
        for transaction in &block.transactions {
            locations
                .insert(
                    transaction.txid().to_hex().as_str(),
                    &block_hash.as_bytes()[..],
                )
                .map_err(redb_error)?;
        }
        Ok(())
    }

    /// Returns the durable block that contains `id`, if the index knows one.
    /// This is a single key lookup; it never scans the block store.
    pub(crate) fn transaction_block(&self, id: Hash256) -> Result<Option<Hash256>, StoreError> {
        let read = self.db.begin_read().map_err(redb_error)?;
        let locations = match read.open_table(TRANSACTION_LOCATIONS) {
            Ok(table) => table,
            Err(redb::TableError::TableDoesNotExist(_)) => return Ok(None),
            Err(error) => return Err(redb_error(error)),
        };
        let Some(value) = locations.get(id.to_hex().as_str()).map_err(redb_error)? else {
            return Ok(None);
        };
        let bytes: [u8; 32] = value
            .value()
            .try_into()
            .map_err(|_| StoreError::Corrupt("transaction location hash length"))?;
        Ok(Some(Hash256::from_bytes(bytes)))
    }

    /// Ensures the durable transaction-location index covers every retained
    /// side block.
    ///
    /// A database created by this release records the completion marker as part
    /// of its normal commit path. An older database is scanned exactly once,
    /// one decoded body at a time, so the backfill never materializes side
    /// history in memory. A corrupt or missing side body is skipped: it cannot
    /// be served or used as a parent either, and must not prevent node startup.
    fn ensure_transaction_index(&mut self, side_hashes: &[Hash256]) -> Result<(), StoreError> {
        {
            let read = self.db.begin_read().map_err(redb_error)?;
            match read.open_table(META) {
                Ok(meta) => {
                    if meta
                        .get(KEY_TRANSACTION_INDEX)
                        .map_err(redb_error)?
                        .is_some()
                    {
                        return Ok(());
                    }
                }
                Err(redb::TableError::TableDoesNotExist(_)) => {}
                Err(error) => return Err(redb_error(error)),
            }
        }
        let write = self.db.begin_write().map_err(redb_error)?;
        {
            let mut meta = write.open_table(META).map_err(redb_error)?;
            let mut locations = write
                .open_table(TRANSACTION_LOCATIONS)
                .map_err(redb_error)?;
            for hash in side_hashes {
                let block = {
                    let read = self.db.begin_read().map_err(redb_error)?;
                    let blocks = read.open_table(BLOCKS).map_err(redb_error)?;
                    let encoded = blocks.get(hash.to_hex().as_str()).map_err(redb_error)?;
                    let Some(encoded) = encoded else {
                        eprintln!("transaction index backfill skipped missing side body {hash}");
                        continue;
                    };
                    match decode_block(encoded.value(), &self.params, &self.policy) {
                        Ok(block) if block.hash() == *hash => block,
                        Ok(_) => {
                            eprintln!(
                                "transaction index backfill skipped mismatched side body {hash}"
                            );
                            continue;
                        }
                        Err(error) => {
                            eprintln!(
                                "transaction index backfill skipped corrupt side body {hash}: {error}"
                            );
                            continue;
                        }
                    }
                };
                Self::write_transaction_locations(&mut locations, &block)?;
            }
            meta.insert(KEY_TRANSACTION_INDEX, &[1_u8][..])
                .map_err(redb_error)?;
        }
        write.commit().map_err(redb_error)
    }

    /// Commits an accepted active-chain extension without materializing the
    /// full active chain.
    ///
    /// `chain` is the active chain *before* the extension, `extension` the
    /// already-validated blocks that extend it in order, and `cumulative_work`
    /// the total work of the resulting chain.  `new_blocks` is every block the
    /// block store must receive, which may include accepted side-branch blocks
    /// in addition to the active suffix.  The active-chain table is written
    /// exactly as a full commit writes it, so only the changed mappings are
    /// touched and persistence stays proportional to the accepted suffix rather
    /// than to chain height.
    pub fn commit_extension(
        &self,
        chain: &Blockchain,
        extension: &[Block],
        cumulative_work: WorkScore,
        new_blocks: &[Block],
    ) -> Result<(), StoreError> {
        let write = self.db.begin_write().map_err(redb_error)?;
        {
            let mut meta = write.open_table(META).map_err(redb_error)?;
            let mut blocks = write.open_table(BLOCKS).map_err(redb_error)?;
            let mut active = write.open_table(ACTIVE).map_err(redb_error)?;
            let mut locations = write
                .open_table(TRANSACTION_LOCATIONS)
                .map_err(redb_error)?;
            for block in new_blocks {
                let hash = block.hash().to_hex();
                let encoded = encode_block(block);
                blocks
                    .insert(hash.as_str(), encoded.as_slice())
                    .map_err(redb_error)?;
                Self::write_transaction_locations(&mut locations, block)?;
            }
            write_active_metadata(
                &ActiveChainView::Extension { chain, extension },
                cumulative_work,
                &mut meta,
                &mut active,
            )?;
        }
        write.commit().map_err(redb_error)
    }

    /// Commits a shallow reorganization using the existing active prefix plus
    /// its already-validated replacement suffix. No schema change is needed.
    pub fn commit_reorganization(
        &self,
        chain: &Blockchain,
        ancestor_height: u64,
        suffix: &[Block],
        cumulative_work: WorkScore,
        new_blocks: &[Block],
    ) -> Result<(), StoreError> {
        let write = self.db.begin_write().map_err(redb_error)?;
        {
            let mut meta = write.open_table(META).map_err(redb_error)?;
            let mut blocks = write.open_table(BLOCKS).map_err(redb_error)?;
            let mut active = write.open_table(ACTIVE).map_err(redb_error)?;
            let mut locations = write
                .open_table(TRANSACTION_LOCATIONS)
                .map_err(redb_error)?;
            for block in new_blocks {
                let hash = block.hash().to_hex();
                let encoded = encode_block(block);
                blocks
                    .insert(hash.as_str(), encoded.as_slice())
                    .map_err(redb_error)?;
                Self::write_transaction_locations(&mut locations, block)?;
            }
            // Blocks that leave the active chain stay durable side history and
            // must keep answering the historical transaction lookup even if
            // they were accepted before this index existed.
            let detached_start = (ancestor_height as usize).saturating_add(1);
            if let Some(detached) = chain.blocks().get(detached_start..) {
                for block in detached {
                    Self::write_transaction_locations(&mut locations, block)?;
                }
            }
            write_active_metadata(
                &ActiveChainView::Reorganization {
                    chain,
                    ancestor_height,
                    suffix,
                },
                cumulative_work,
                &mut meta,
                &mut active,
            )?;
        }
        #[cfg(test)]
        if self
            .fail_next_reorganization_commit
            .swap(false, Ordering::SeqCst)
        {
            // Dropping the uncommitted transaction is the same database
            // boundary the caller observes when a commit fails: none of the
            // candidate blocks or active metadata may become visible.
            return Err(StoreError::Database(
                "test-injected reorganization commit failure".to_owned(),
            ));
        }
        write.commit().map_err(redb_error)
    }

    /// Arms one controlled failure immediately before a shallow-reorganization
    /// transaction would commit. This exists only for the node atomicity
    /// regression; production code has no fault-injection path.
    #[cfg(test)]
    pub(crate) fn fail_next_reorganization_commit(&self) {
        self.fail_next_reorganization_commit
            .store(true, Ordering::SeqCst);
    }

    /// Arms one controlled failure immediately before a checkpoint transaction
    /// would commit. This exists only for the checkpoint failure regression;
    /// production code has no fault-injection path.
    #[cfg(test)]
    pub(crate) fn fail_next_checkpoint(&self) {
        self.fail_next_checkpoint.store(true, Ordering::SeqCst);
    }

    fn load_or_initialize(
        &self,
        database_existed: bool,
    ) -> Result<(Blockchain, Vec<Hash256>), StoreError> {
        let read = self.db.begin_read().map_err(redb_error)?;
        let has_meta = match read.open_table(META) {
            Ok(table) => table.get(KEY_GENESIS).map_err(redb_error)?.is_some(),
            Err(error) if database_existed => return Err(redb_error(error)),
            Err(_) => false,
        };
        drop(read);

        if has_meta {
            self.load_existing()
        } else if database_existed {
            Err(StoreError::MissingMeta(KEY_GENESIS))
        } else {
            let chain = Blockchain::new(self.params.clone());
            self.commit_chain(&chain, chain.blocks())?;
            // The active chain owns its blocks; the node's served index holds
            // only blocks that are not on the active chain.
            Ok((chain, Vec::new()))
        }
    }

    fn load_existing(&self) -> Result<(Blockchain, Vec<Hash256>), StoreError> {
        let read = self.db.begin_read().map_err(redb_error)?;
        let meta = read.open_table(META).map_err(redb_error)?;
        let blocks_table = read.open_table(BLOCKS).map_err(redb_error)?;
        let active = read.open_table(ACTIVE).map_err(redb_error)?;

        let stored_network = meta_bytes(&meta, KEY_NETWORK_ID)?;
        if stored_network != self.params.network_id.as_bytes() {
            return Err(StoreError::NetworkMismatch);
        }
        let expected_genesis = Blockchain::new(self.params.clone()).genesis_hash();
        let stored_genesis = hash_meta(&meta, KEY_GENESIS)?;
        if stored_genesis != expected_genesis {
            return Err(StoreError::GenesisMismatch {
                expected: expected_genesis,
                actual: stored_genesis,
            });
        }
        let height = u64_meta(&meta, KEY_HEIGHT)?;
        let tip = hash_meta(&meta, KEY_TIP)?;
        let stored_work = work_meta(&meta, KEY_WORK)?;

        let bodies_started = startup_clock();
        let mut active_blocks = Vec::new();
        for height_index in 0..=height {
            let hash_bytes = active
                .get(height_index)
                .map_err(redb_error)?
                .ok_or(StoreError::MissingActiveHeight(height_index))?;
            let hash = Hash256::from_bytes(
                hash_bytes
                    .value()
                    .try_into()
                    .map_err(|_| StoreError::Corrupt("active hash length"))?,
            );
            let encoded = blocks_table
                .get(hash.to_hex().as_str())
                .map_err(redb_error)?
                .ok_or(StoreError::MissingBlock(hash))?;
            let block = decode_block(encoded.value(), &self.params, &self.policy)?;
            if block.hash() != hash {
                return Err(StoreError::Corrupt(
                    "active block body does not match its stored hash key",
                ));
            }
            active_blocks.push(block);
        }
        let active_hashes: std::collections::BTreeSet<Hash256> =
            active_blocks.iter().map(Block::hash).collect();
        record_startup_phase("authoritative_active_bodies", bodies_started);
        // Prefer a locally authenticated checkpoint: it supplies the exact
        // UTXO and historical membership state, and only the remaining active
        // suffix is re-validated in full. Every checkpoint-specific failure
        // falls back to the trusted full historical replay below; a failure of
        // the authoritative block data itself is an error and fails closed.
        let checkpoint_started = startup_clock();
        let checkpoint = self.read_checkpoint_in(&read);
        record_startup_phase("checkpoint_decode_and_authentication", checkpoint_started);
        let restore_started = startup_clock();
        let chain = match checkpoint {
            Ok(Some(checkpoint)) => {
                match self.chain_from_checkpoint(checkpoint, active_blocks, height)? {
                    checkpoint::CheckpointLoad::Loaded(chain) => *chain,
                    checkpoint::CheckpointLoad::Rejected(reason, blocks) => {
                        eprintln!(
                            "chainstate checkpoint rejected ({reason}); falling back to full historical replay"
                        );
                        Blockchain::validated_from_blocks(self.params.clone(), blocks)?
                    }
                }
            }
            Ok(None) => Blockchain::validated_from_blocks(self.params.clone(), active_blocks)?,
            Err(error) => {
                eprintln!(
                    "chainstate checkpoint rejected ({error}); falling back to full historical replay"
                );
                Blockchain::validated_from_blocks(self.params.clone(), active_blocks)?
            }
        };
        record_startup_phase("canonical_state_restore", restore_started);
        if chain.tip().hash() != tip {
            return Err(StoreError::Corrupt("active tip metadata mismatch"));
        }
        if chain.cumulative_work() != stored_work {
            return Err(StoreError::Corrupt("cumulative work metadata mismatch"));
        }

        // Only non-active blocks belong in the node's served side index. Their
        // bodies remain authoritative in BLOCKS; startup retains only the exact
        // hash membership. Bodies are decoded on demand and re-checked against
        // this key before they can serve a response or validate a descendant.
        let mut side_hashes = Vec::new();
        for entry in blocks_table.iter().map_err(redb_error)? {
            let (key, _) = entry.map_err(redb_error)?;
            let key_hash = Hash256::from_hex(key.value())
                .map_err(|_| StoreError::Corrupt("stored block hash key is invalid"))?;
            if active_hashes.contains(&key_hash) {
                continue;
            }
            side_hashes.push(key_hash);
        }
        Ok((chain, side_hashes))
    }
}

pub(crate) fn startup_clock() -> Option<std::time::Instant> {
    static ENABLED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    ENABLED
        .get_or_init(|| std::env::var_os("GENSYE_STARTUP_TIMINGS").is_some())
        .then(std::time::Instant::now)
}

pub(crate) fn record_startup_phase(phase: &str, started: Option<std::time::Instant>) {
    if let Some(started) = started {
        eprintln!("startup phase={phase} elapsed_ms={}", started.elapsed().as_millis());
    }
}

/// A read-only description of the active chain being persisted.
///
/// It lets the active-chain metadata writer run identically for a materialized
/// [`Blockchain`] and for an ordinary tip extension described as the current
/// chain plus an accepted suffix. Persisting an extension therefore never
/// materializes the full active chain, which keeps the durable commit
/// proportional to the accepted suffix rather than to chain height.
enum ActiveChainView<'a> {
    /// The whole active chain is available as a [`Blockchain`].
    Materialized(&'a Blockchain),
    /// The active chain is `chain` followed by `extension`, in order.
    Extension {
        chain: &'a Blockchain,
        extension: &'a [Block],
    },
    /// The active chain through `ancestor_height`, followed by `suffix`.
    Reorganization {
        chain: &'a Blockchain,
        ancestor_height: u64,
        suffix: &'a [Block],
    },
}

impl ActiveChainView<'_> {
    fn params(&self) -> &NetworkParams {
        match self {
            Self::Materialized(chain) => chain.params(),
            Self::Extension { chain, .. } => chain.params(),
            Self::Reorganization { chain, .. } => chain.params(),
        }
    }

    fn genesis_hash(&self) -> Hash256 {
        match self {
            Self::Materialized(chain) => chain.genesis_hash(),
            Self::Extension { chain, .. } => chain.genesis_hash(),
            Self::Reorganization { chain, .. } => chain.genesis_hash(),
        }
    }

    /// Height of the last active block.
    fn height(&self) -> u64 {
        match self {
            Self::Materialized(chain) => chain.height(),
            Self::Extension { chain, extension } => extension
                .last()
                .map_or_else(|| chain.height(), |block| block.header.height),
            Self::Reorganization {
                chain: _,
                ancestor_height,
                suffix,
            } => suffix
                .last()
                .map_or(*ancestor_height, |block| block.header.height),
        }
    }

    fn tip_hash(&self) -> Hash256 {
        match self {
            Self::Materialized(chain) => chain.tip().hash(),
            Self::Extension { chain, extension } => extension
                .last()
                .map_or_else(|| chain.tip().hash(), Block::hash),
            Self::Reorganization {
                chain,
                ancestor_height,
                suffix,
            } => suffix.last().map_or_else(
                || chain.blocks()[*ancestor_height as usize].hash(),
                Block::hash,
            ),
        }
    }

    /// Active-chain hash at `height`, or `None` when that height is off the
    /// chain. Only the probed heights are hashed, so the prefix walk below
    /// stays proportional to the changed suffix.
    fn hash_at(&self, height: u64) -> Option<Hash256> {
        match self {
            Self::Materialized(chain) => chain.blocks().get(height as usize).map(Block::hash),
            Self::Extension { chain, extension } => {
                let height = height as usize;
                match height.checked_sub(chain.blocks().len()) {
                    Some(offset) => extension.get(offset).map(Block::hash),
                    None => chain.blocks().get(height).map(Block::hash),
                }
            }
            Self::Reorganization {
                chain,
                ancestor_height,
                suffix,
            } => {
                if height <= *ancestor_height {
                    chain.blocks().get(height as usize).map(Block::hash)
                } else {
                    suffix
                        .get((height - *ancestor_height - 1) as usize)
                        .map(Block::hash)
                }
            }
        }
    }

    /// `(height, hash)` for every active height from `first_changed` to the
    /// tip: exactly the suffix the active-chain table must (re)write.
    fn suffix(&self, first_changed: u64) -> Vec<(u64, Hash256)> {
        let mut suffix = Vec::new();
        for height in first_changed..=self.height() {
            if let Some(hash) = self.hash_at(height) {
                suffix.push((height, hash));
            }
        }
        suffix
    }
}

fn write_active_metadata(
    view: &ActiveChainView<'_>,
    cumulative_work: WorkScore,
    meta: &mut redb::Table<'_, &str, &[u8]>,
    active: &mut redb::Table<'_, u64, &[u8]>,
) -> Result<(), StoreError> {
    let old_height = match meta.get(KEY_HEIGHT).map_err(redb_error)? {
        Some(value) => Some(u64::from_le_bytes(
            value
                .value()
                .try_into()
                .map_err(|_| StoreError::Corrupt("u64 metadata length"))?,
        )),
        None => None,
    };
    meta.insert(KEY_NETWORK_ID, view.params().network_id.as_bytes())
        .map_err(redb_error)?;
    let genesis = view.genesis_hash();
    meta.insert(KEY_GENESIS, &genesis.as_bytes()[..])
        .map_err(redb_error)?;
    let tip = view.tip_hash();
    meta.insert(KEY_TIP, &tip.as_bytes()[..])
        .map_err(redb_error)?;
    let height = view.height().to_le_bytes();
    meta.insert(KEY_HEIGHT, &height[..]).map_err(redb_error)?;
    let work = match cumulative_work.try_to_u128() {
        Some(legacy) => legacy.to_le_bytes().to_vec(),
        None => cumulative_work.to_le_bytes().to_vec(),
    };
    meta.insert(KEY_WORK, work.as_slice()).map_err(redb_error)?;

    // A normal extension proves its full existing prefix with the persisted
    // tip, so it writes only the new suffix.  On a reorganization, walking
    // backward from the two tips finds the fork point using only detached and
    // attached heights; unchanged genesis-era mappings are not rewritten.
    let unchanged_prefix_end = match old_height {
        None => None,
        Some(old_height) => {
            let common_limit = old_height.min(view.height());
            let stored_tip = match active.get(old_height).map_err(redb_error)? {
                Some(value) => Some(Hash256::from_bytes(
                    value
                        .value()
                        .try_into()
                        .map_err(|_| StoreError::Corrupt("active hash length"))?,
                )),
                None => None,
            };
            let stored_tip_matches = stored_tip == view.hash_at(old_height);
            if old_height <= view.height() && stored_tip_matches {
                Some(old_height)
            } else {
                let mut height = common_limit;
                loop {
                    let stored = active
                        .get(height)
                        .map_err(redb_error)?
                        .ok_or(StoreError::MissingActiveHeight(height))?;
                    let stored_hash = Hash256::from_bytes(
                        stored
                            .value()
                            .try_into()
                            .map_err(|_| StoreError::Corrupt("active hash length"))?,
                    );
                    if view.hash_at(height) == Some(stored_hash) {
                        break Some(height);
                    }
                    if height == 0 {
                        break None;
                    }
                    height -= 1;
                }
            }
        }
    };
    let first_changed = unchanged_prefix_end.map_or(0, |height| height.saturating_add(1));
    if let Some(old_height) = old_height
        && old_height >= first_changed
    {
        for height in first_changed..=old_height {
            active.remove(height).map_err(redb_error)?;
        }
    }
    for (height, hash) in view.suffix(first_changed) {
        active
            .insert(height, &hash.as_bytes()[..])
            .map_err(redb_error)?;
    }
    Ok(())
}

fn meta_bytes(
    table: &redb::ReadOnlyTable<&str, &[u8]>,
    key: &'static str,
) -> Result<Vec<u8>, StoreError> {
    table
        .get(key)
        .map_err(redb_error)?
        .map(|value| value.value().to_vec())
        .ok_or(StoreError::MissingMeta(key))
}

fn hash_meta(
    table: &redb::ReadOnlyTable<&str, &[u8]>,
    key: &'static str,
) -> Result<Hash256, StoreError> {
    let bytes = meta_bytes(table, key)?;
    Ok(Hash256::from_bytes(bytes.as_slice().try_into().map_err(
        |_| StoreError::Corrupt("hash metadata length"),
    )?))
}

fn u64_meta(
    table: &redb::ReadOnlyTable<&str, &[u8]>,
    key: &'static str,
) -> Result<u64, StoreError> {
    let bytes = meta_bytes(table, key)?;
    Ok(u64::from_le_bytes(
        bytes
            .as_slice()
            .try_into()
            .map_err(|_| StoreError::Corrupt("u64 metadata length"))?,
    ))
}

fn work_meta(
    table: &redb::ReadOnlyTable<&str, &[u8]>,
    key: &'static str,
) -> Result<WorkScore, StoreError> {
    let bytes = meta_bytes(table, key)?;
    match bytes.len() {
        16 => Ok(WorkScore::from_u128(u128::from_le_bytes(
            bytes
                .as_slice()
                .try_into()
                .map_err(|_| StoreError::Corrupt("legacy work metadata length"))?,
        ))),
        40 => Ok(WorkScore::from_le_bytes(
            bytes
                .as_slice()
                .try_into()
                .map_err(|_| StoreError::Corrupt("work metadata length"))?,
        )),
        _ => Err(StoreError::Corrupt("work metadata length")),
    }
}

fn redb_error(error: impl std::error::Error) -> StoreError {
    StoreError::Database(error.to_string())
}

#[derive(Debug)]
pub enum StoreError {
    Io(std::io::Error),
    Database(String),
    NoDatabaseForMaintenance,
    NetworkMismatch,
    GenesisMismatch { expected: Hash256, actual: Hash256 },
    MissingMeta(&'static str),
    MissingActiveHeight(u64),
    MissingBlock(Hash256),
    Corrupt(&'static str),
    Checkpoint(String),
    Decode(crate::network::ObjectDecodeError),
    Consensus(crate::ConsensusError),
}

impl fmt::Display for StoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(error) => write!(f, "storage I/O failed: {error}"),
            Self::Database(error) => write!(f, "database failed: {error}"),
            Self::NoDatabaseForMaintenance => f.write_str(
                "offline database maintenance requires an existing gensye.redb chainstate",
            ),
            Self::NetworkMismatch => f.write_str("database belongs to another network"),
            Self::GenesisMismatch { expected, actual } => {
                write!(f, "database genesis {actual} does not match {expected}")
            }
            Self::MissingMeta(key) => write!(f, "database metadata missing key {key}"),
            Self::MissingActiveHeight(height) => {
                write!(f, "active chain height {height} is missing")
            }
            Self::MissingBlock(hash) => write!(f, "active chain points to missing block {hash}"),
            Self::Corrupt(reason) => write!(f, "database is corrupt: {reason}"),
            Self::Checkpoint(reason) => write!(f, "chainstate checkpoint is invalid: {reason}"),
            Self::Decode(error) => write!(f, "stored block decode failed: {error}"),
            Self::Consensus(error) => write!(f, "stored chain validation failed: {error}"),
        }
    }
}

impl std::error::Error for StoreError {}

impl From<crate::network::ObjectDecodeError> for StoreError {
    fn from(error: crate::network::ObjectDecodeError) -> Self {
        Self::Decode(error)
    }
}

impl From<crate::ConsensusError> for StoreError {
    fn from(error: crate::ConsensusError) -> Self {
        Self::Consensus(error)
    }
}

#[cfg(test)]
mod tests {
    use std::{
        fs,
        path::PathBuf,
        time::{SystemTime, UNIX_EPOCH},
    };

    use super::*;
    use crate::{Amount, EmissionSchedule, PublicKeyHash, Transaction, block_subsidy};

    fn temp_dir(name: &str) -> PathBuf {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir().join(format!(
            "gensye-storage-test-{name}-{}-{nonce}",
            std::process::id()
        ))
    }

    fn open(path: &Path) -> (ChainStore, Blockchain, Vec<Block>) {
        ChainStore::open(path, NetworkParams::devnet(), DevnetPolicy::default()).unwrap()
    }

    fn open_for_node(path: &Path) -> (ChainStore, Blockchain, Vec<Block>) {
        ChainStore::open_for_node(path, NetworkParams::devnet(), DevnetPolicy::default()).unwrap()
    }

    fn open_with_params(
        path: &Path,
        params: NetworkParams,
    ) -> (ChainStore, Blockchain, Vec<Block>) {
        ChainStore::open(path, params, DevnetPolicy::default()).unwrap()
    }

    #[test]
    fn offline_compaction_revalidates_and_preserves_the_durable_chain() {
        let path = temp_dir("offline-compaction");
        let params = NetworkParams::devnet();
        let policy = DevnetPolicy::default();
        let (store, mut chain, _) =
            ChainStore::open(&path, params.clone(), policy.clone()).unwrap();
        mine_blocks(&mut chain, 6, 0x63);
        store.commit_chain(&chain, &chain.blocks()[1..]).unwrap();
        let expected_hashes = block_hashes(&chain);
        let expected_work = chain.cumulative_work();
        drop(store);

        // A compaction may find no relocatable pages, but it must first reopen
        // and validate this exact durable state and may not alter it.
        let _compacted = ChainStore::compact_existing(&path, params.clone(), policy.clone())
            .expect("offline compaction accepts a valid durable chainstate");

        let (_store, reopened, _) = ChainStore::open(&path, params, policy).unwrap();
        assert_eq!(block_hashes(&reopened), expected_hashes);
        assert_eq!(reopened.cumulative_work(), expected_work);
        reopened.validate().unwrap();
        let _ = fs::remove_dir_all(path);
    }

    #[test]
    fn offline_compaction_does_not_run_startup_index_migrations() {
        let path = temp_dir("offline-compaction-no-migration");
        let params = NetworkParams::devnet();
        let policy = DevnetPolicy::default();
        let (store, chain, _) = open(&path);
        let genesis = chain.tip().clone();
        let transaction =
            Transaction::coinbase(1, Amount::from_base_units(1), vec![0x55; 20], b"side");
        let mut side = Block::new(
            1,
            genesis.hash(),
            genesis.header.timestamp + 1,
            params.pow_limit,
            vec![transaction],
        );
        side.mine().unwrap();
        store
            .commit_chain(&chain, std::slice::from_ref(&side))
            .unwrap();
        drop(store);

        // Simulate a valid database from immediately before the additive
        // transaction-location index existed. Offline compaction may validate
        // and rewrite free pages, but must not turn into a node-startup
        // migration that writes this table or its completion marker.
        let database_path = path.join("gensye.redb");
        let db = redb::Database::open(&database_path).unwrap();
        let write = db.begin_write().unwrap();
        {
            let mut meta = write.open_table(META).unwrap();
            meta.remove(KEY_TRANSACTION_INDEX).unwrap();
        }
        assert!(write.delete_table(TRANSACTION_LOCATIONS).unwrap());
        write.commit().unwrap();
        drop(db);

        ChainStore::compact_existing(&path, params, policy).unwrap();

        let db = redb::Database::open(&database_path).unwrap();
        let read = db.begin_read().unwrap();
        let meta = read.open_table(META).unwrap();
        assert!(meta.get(KEY_TRANSACTION_INDEX).unwrap().is_none());
        assert!(read.open_table(TRANSACTION_LOCATIONS).is_err());
        drop(read);
        drop(db);
        let _ = fs::remove_dir_all(path);
    }

    #[test]
    fn offline_compaction_refuses_to_create_a_new_chainstate() {
        let path = temp_dir("missing-compaction-store");
        fs::create_dir_all(&path).unwrap();
        assert!(matches!(
            ChainStore::compact_existing(&path, NetworkParams::devnet(), DevnetPolicy::default()),
            Err(StoreError::NoDatabaseForMaintenance)
        ));
        assert!(!path.join("gensye.redb").exists());
        let _ = fs::remove_dir_all(path);
    }

    #[test]
    fn offline_verification_refuses_to_create_a_new_chainstate() {
        let path = temp_dir("missing-verification-store");
        fs::create_dir_all(&path).unwrap();
        assert!(matches!(
            ChainStore::verify_existing(&path, NetworkParams::devnet(), DevnetPolicy::default()),
            Err(StoreError::NoDatabaseForMaintenance)
        ));
        assert!(!path.join("gensye.redb").exists());
        let _ = fs::remove_dir_all(path);
    }

    #[test]
    fn offline_verification_reconstructs_the_durable_chain_summary() {
        let path = temp_dir("offline-verification");
        let params = NetworkParams::devnet();
        let policy = DevnetPolicy::default();
        let (store, mut chain, _) =
            ChainStore::open(&path, params.clone(), policy.clone()).unwrap();
        mine_blocks(&mut chain, 4, 0x64);
        store.commit_chain(&chain, &chain.blocks()[1..]).unwrap();
        let expected = ChainStoreVerification {
            height: chain.height(),
            best_hash: chain.tip().hash(),
            cumulative_work: chain.cumulative_work(),
        };
        drop(store);
        let before = fs::read(path.join("gensye.redb")).unwrap();

        assert_eq!(
            ChainStore::verify_existing(&path, params, policy).unwrap(),
            expected
        );
        assert_eq!(fs::read(path.join("gensye.redb")).unwrap(), before);
        let _ = fs::remove_dir_all(path);
    }

    fn linear_mainnet_params(activation_height: u64) -> NetworkParams {
        let mut params = NetworkParams::for_historical_mainnet_replay();
        params.pow_limit = NetworkParams::devnet().pow_limit;
        params.difficulty_adjustment_window = 0;
        params.emission_schedule = EmissionSchedule::FixedThenLinearDecay {
            activation_height: Some(activation_height),
        };
        params
    }

    fn candidate_at(params: &NetworkParams, previous: &Block, reward: Amount) -> Block {
        let height = previous.header.height + 1;
        let coinbase = Transaction::coinbase(height, reward, vec![1; 20], b"storage-test");
        let mut block = Block::new(
            height,
            previous.hash(),
            previous.header.timestamp + 1,
            params.pow_limit,
            vec![coinbase],
        );
        block.mine().unwrap();
        block
    }

    fn block_hashes(chain: &Blockchain) -> Vec<Hash256> {
        chain.blocks().iter().map(Block::hash).collect()
    }

    fn mine_blocks(chain: &mut Blockchain, count: usize, recipient: u8) {
        for _ in 0..count {
            chain
                .mine_to(PublicKeyHash::from_bytes([recipient; 20]))
                .unwrap();
        }
    }

    fn mined_block_with_timestamp(
        params: &NetworkParams,
        history: &[Block],
        timestamp: u64,
        recipient: u8,
    ) -> Block {
        let previous = history.last().unwrap();
        let height = previous.header.height + 1;
        let coinbase = Transaction::coinbase(
            height,
            block_subsidy(params, height),
            vec![recipient; 20],
            b"storage-retarget",
        );
        let mut block = Block::new(
            height,
            previous.hash(),
            timestamp,
            crate::consensus::next_work_required(history, params),
            vec![coinbase],
        );
        block.mine().unwrap();
        block
    }

    /// Every row of the on-disk state, so two persistence paths can be compared
    /// byte for byte rather than only through what reloads into memory.
    type ActiveRows = Vec<(u64, Vec<u8>)>;
    type RawRows = Vec<(String, Vec<u8>)>;

    fn raw_store_state(store: &ChainStore) -> (ActiveRows, RawRows, RawRows) {
        let read = store.db.begin_read().unwrap();
        let active = read.open_table(ACTIVE).unwrap();
        let meta = read.open_table(META).unwrap();
        let blocks = read.open_table(BLOCKS).unwrap();
        let active_rows = active
            .iter()
            .unwrap()
            .map(|entry| {
                let (key, value) = entry.unwrap();
                (key.value(), value.value().to_vec())
            })
            .collect();
        let meta_rows = meta
            .iter()
            .unwrap()
            .map(|entry| {
                let (key, value) = entry.unwrap();
                (key.value().to_string(), value.value().to_vec())
            })
            .collect();
        let block_rows = blocks
            .iter()
            .unwrap()
            .map(|entry| {
                let (key, value) = entry.unwrap();
                (key.value().to_string(), value.value().to_vec())
            })
            .collect();
        (active_rows, meta_rows, block_rows)
    }

    /// Phase 9B: the incremental extension commit must be byte-identical to the
    /// full-chain commit it replaces. The same chain is persisted two ways -- one
    /// `commit_chain` per block versus one `commit_extension` per block -- and
    /// the whole on-disk state is compared after every step.
    #[test]
    fn incremental_extension_commit_matches_full_chain_commit() {
        let params = NetworkParams::devnet();
        let policy = DevnetPolicy::default();
        let recipient = PublicKeyHash::from_bytes([0x31; 20]);

        let full_path = temp_dir("extension-full");
        let (full_store, mut full_chain, _) =
            ChainStore::open(&full_path, params.clone(), policy.clone()).unwrap();
        let incremental_path = temp_dir("extension-incremental");
        let (incremental_store, mut incremental_chain, _) =
            ChainStore::open(&incremental_path, params.clone(), policy.clone()).unwrap();

        for height in 1..=8 {
            let mut next = full_chain.clone();
            let block = next.mine_to(recipient).unwrap().clone();
            full_store
                .commit_chain(&next, std::slice::from_ref(&block))
                .unwrap();
            full_chain = next;

            let mut next = incremental_chain.clone();
            let block = next.mine_to(recipient).unwrap().clone();
            incremental_store
                .commit_extension(
                    &incremental_chain,
                    std::slice::from_ref(&block),
                    next.cumulative_work(),
                    std::slice::from_ref(&block),
                )
                .unwrap();
            incremental_chain = next;

            assert_eq!(
                raw_store_state(&full_store),
                raw_store_state(&incremental_store),
                "an extension commit diverged from a full commit at height {height}"
            );
        }
        assert_eq!(full_chain.tip().hash(), incremental_chain.tip().hash());
        assert_eq!(
            full_chain.cumulative_work(),
            incremental_chain.cumulative_work()
        );
        fs::remove_dir_all(&full_path).unwrap();
        fs::remove_dir_all(&incremental_path).unwrap();
    }

    /// Phase 9B: accepting a block that does not extend the active chain stores
    /// the block but must leave the active chain, its metadata and its hash
    /// mapping untouched.
    #[test]
    fn extension_commit_without_an_extension_preserves_the_active_chain() {
        let path = temp_dir("extension-side");
        let (store, mut chain, _) = open(&path);
        mine_blocks(&mut chain, 3, 0x42);
        let active = chain.blocks()[1..].to_vec();
        store.commit_chain(&chain, &active).unwrap();
        let before = raw_store_state(&store);

        // A sibling of the current tip: a valid block that is not on the chain.
        let params = NetworkParams::devnet();
        let sibling = candidate_at(&params, &chain.blocks()[1], block_subsidy(&params, 2));
        assert_ne!(sibling.hash(), chain.tip().hash());
        store
            .commit_extension(
                &chain,
                &[],
                chain.cumulative_work(),
                std::slice::from_ref(&sibling),
            )
            .unwrap();

        let after = raw_store_state(&store);
        assert_eq!(before.0, after.0, "the active hash mapping must not move");
        assert_eq!(before.1, after.1, "the active metadata must not move");
        assert_eq!(
            after.2.len(),
            before.2.len() + 1,
            "the side block must still be stored"
        );
        assert!(
            after
                .2
                .iter()
                .any(|(key, _)| *key == sibling.hash().to_hex()),
            "the side block is present in the block store"
        );
        fs::remove_dir_all(&path).unwrap();
    }

    #[test]
    fn empty_database_initializes_devnet_genesis() {
        let path = temp_dir("genesis");
        let (_store, chain, blocks) = open(&path);
        assert_eq!(chain.height(), 0);
        assert_eq!(
            chain.genesis_hash().to_hex(),
            "000e97cfd8f91b1ea9f9410004191a262ab7c025d51c0370cec497c21f8fbb7b"
        );
        assert_eq!(
            blocks.len(),
            1,
            "the public opener returns every stored block"
        );
        let _ = fs::remove_dir_all(path);
    }

    #[test]
    fn blocks_tip_and_balance_survive_restart() {
        let path = temp_dir("restart");
        let (store, mut chain, _) = open(&path);
        let recipient = PublicKeyHash::from_bytes([7; 20]);
        chain.mine_to(recipient).unwrap();
        chain.mine_to(recipient).unwrap();
        let before_tip = chain.tip().hash();
        let before_work = chain.cumulative_work();
        let before_balance = chain
            .utxos()
            .iter()
            .filter(|(_, entry)| entry.output.recipient == recipient.as_bytes())
            .fold(Amount::ZERO, |sum, (_, entry)| {
                sum.checked_add(entry.output.value).unwrap()
            });
        store.commit_chain(&chain, chain.blocks()).unwrap();
        drop(store);

        let (_store, reopened, _) = open(&path);
        assert_eq!(reopened.height(), 2);
        assert_eq!(reopened.tip().hash(), before_tip);
        assert_eq!(reopened.cumulative_work(), before_work);
        let after_balance = reopened
            .utxos()
            .iter()
            .filter(|(_, entry)| entry.output.recipient == recipient.as_bytes())
            .fold(Amount::ZERO, |sum, (_, entry)| {
                sum.checked_add(entry.output.value).unwrap()
            });
        assert_eq!(after_balance, before_balance);
        let _ = fs::remove_dir_all(path);
    }

    #[test]
    fn committed_candidate_recovers_when_caller_does_not_install_memory() {
        let path = temp_dir("durable-before-memory-install");
        let (store, chain, _) = open(&path);
        let mut candidate = chain.clone();
        candidate
            .mine_to(PublicKeyHash::from_bytes([0x63; 20]))
            .unwrap();
        let expected_tip = candidate.tip().hash();
        let expected_work = candidate.cumulative_work();

        // Model a process stop after the durable transaction but before the
        // caller swaps `candidate` into its live in-memory state.
        store.commit_chain(&candidate, candidate.blocks()).unwrap();
        assert_eq!(chain.height(), 0);
        drop(store);

        let (_store, reopened, _) = open(&path);
        assert_eq!(reopened.height(), candidate.height());
        assert_eq!(reopened.tip().hash(), expected_tip);
        assert_eq!(reopened.cumulative_work(), expected_work);
        let _ = fs::remove_dir_all(path);
    }

    #[test]
    fn legacy_u128_work_metadata_still_loads() {
        let path = temp_dir("legacy-work");
        let (store, chain, _) = open(&path);
        let legacy_work = chain
            .cumulative_work()
            .try_to_u128()
            .expect("devnet genesis work fits legacy metadata")
            .to_le_bytes();
        drop(store);

        let db = redb::Database::open(path.join("gensye.redb")).unwrap();
        let write = db.begin_write().unwrap();
        {
            let mut meta = write.open_table(META).unwrap();
            meta.insert(KEY_WORK, &legacy_work[..]).unwrap();
        }
        write.commit().unwrap();
        drop(db);

        let (_store, reopened, _) = open(&path);
        assert_eq!(reopened.cumulative_work(), chain.cumulative_work());
        let _ = fs::remove_dir_all(path);
    }

    #[test]
    fn mainnet_block1_exact_work_metadata_survives_restart() {
        let path = temp_dir("mainnet-block1-exact-work");
        let params = NetworkParams::for_historical_mainnet_replay();
        let policy = DevnetPolicy::default();
        let (store, _genesis_only, _) =
            ChainStore::open(&path, params.clone(), policy.clone()).unwrap();
        drop(store);
        let genesis = Blockchain::new(params.clone()).blocks()[0].clone();
        let block1 = decode_block(
            include_bytes!("../tests/fixtures/mainnet-block-1.bin"),
            &params,
            &policy,
        )
        .unwrap();
        let expected_genesis = genesis.hash();
        let expected_block1 = block1.hash();
        let chain =
            Blockchain::validated_from_blocks(params.clone(), vec![genesis, block1]).unwrap();
        let expected_work = chain.cumulative_work();
        assert_eq!(expected_work.to_string(), "654811338");
        let (store, _current, _) = ChainStore::open(&path, params.clone(), policy.clone()).unwrap();
        store.commit_chain(&chain, chain.blocks()).unwrap();
        drop(store);

        let db = redb::Database::open(path.join("gensye.redb")).unwrap();
        let read = db.begin_read().unwrap();
        {
            let meta = read.open_table(META).unwrap();
            let stored_work = meta.get(KEY_WORK).unwrap().unwrap();
            let expected_work_bytes = expected_work
                .try_to_u128()
                .expect("mainnet height 1 work remains compact")
                .to_le_bytes();
            assert_eq!(stored_work.value().len(), 16);
            assert_eq!(stored_work.value(), expected_work_bytes.as_slice());
            assert_eq!(work_meta(&meta, KEY_WORK).unwrap(), expected_work);
        }
        drop(read);
        drop(db);

        let (_store, reopened, _) = ChainStore::open(&path, params, policy).unwrap();
        assert_eq!(reopened.genesis_hash(), expected_genesis);
        assert_eq!(reopened.height(), 1);
        assert_eq!(reopened.tip().hash(), expected_block1);
        assert_eq!(reopened.cumulative_work(), expected_work);
        reopened.validate().unwrap();
        let _ = fs::remove_dir_all(path);
    }

    #[test]
    fn work_metadata_40_byte_high_value_decodes_exactly() {
        let path = temp_dir("high-work-metadata");
        let (store, _chain, _) = open(&path);
        drop(store);

        let mut high_work_bytes = [0_u8; 40];
        high_work_bytes[16] = 1;
        let high_work = WorkScore::from_le_bytes(high_work_bytes);
        assert!(high_work.try_to_u128().is_none());
        assert_eq!(
            high_work.to_string(),
            "340282366920938463463374607431768211456"
        );

        let db = redb::Database::open(path.join("gensye.redb")).unwrap();
        let write = db.begin_write().unwrap();
        {
            let mut meta = write.open_table(META).unwrap();
            meta.insert(KEY_WORK, &high_work_bytes[..]).unwrap();
        }
        write.commit().unwrap();

        let read = db.begin_read().unwrap();
        {
            let meta = read.open_table(META).unwrap();
            assert_eq!(work_meta(&meta, KEY_WORK).unwrap(), high_work);
        }
        drop(read);
        drop(db);
        let _ = fs::remove_dir_all(path);
    }

    #[test]
    fn mainnet_block1_legacy_u128_work_metadata_still_loads() {
        let path = temp_dir("mainnet-block1-legacy-work");
        let params = NetworkParams::for_historical_mainnet_replay();
        let policy = DevnetPolicy::default();
        let (store, _genesis_only, _) =
            ChainStore::open(&path, params.clone(), policy.clone()).unwrap();
        let genesis = Blockchain::new(params.clone()).blocks()[0].clone();
        let block1 = decode_block(
            include_bytes!("../tests/fixtures/mainnet-block-1.bin"),
            &params,
            &policy,
        )
        .unwrap();
        let chain =
            Blockchain::validated_from_blocks(params.clone(), vec![genesis, block1]).unwrap();
        let legacy_work = chain
            .cumulative_work()
            .try_to_u128()
            .expect("mainnet height 1 work fits legacy metadata")
            .to_le_bytes();
        store.commit_chain(&chain, chain.blocks()).unwrap();
        drop(store);

        let db = redb::Database::open(path.join("gensye.redb")).unwrap();
        let write = db.begin_write().unwrap();
        {
            let mut meta = write.open_table(META).unwrap();
            meta.insert(KEY_WORK, &legacy_work[..]).unwrap();
        }
        write.commit().unwrap();
        drop(db);

        let (_store, reopened, _) = ChainStore::open(&path, params, policy).unwrap();
        assert_eq!(reopened.height(), 1);
        assert_eq!(reopened.cumulative_work(), chain.cumulative_work());
        reopened.validate().unwrap();
        let _ = fs::remove_dir_all(path);
    }

    #[test]
    fn incompatible_network_or_genesis_is_rejected() {
        let network_path = temp_dir("network");
        let (store, _chain, _) = open(&network_path);
        drop(store);
        let mut wrong_network = NetworkParams::devnet();
        wrong_network.network_id = "gensye-other-devnet";
        assert!(matches!(
            ChainStore::open(&network_path, wrong_network, DevnetPolicy::default()),
            Err(StoreError::NetworkMismatch)
        ));
        let _ = fs::remove_dir_all(network_path);

        let genesis_path = temp_dir("genesis-mismatch");
        let (store, _chain, _) = open(&genesis_path);
        drop(store);
        let mut wrong_genesis = NetworkParams::devnet();
        wrong_genesis.genesis_timestamp += 1;
        assert!(matches!(
            ChainStore::open(&genesis_path, wrong_genesis, DevnetPolicy::default()),
            Err(StoreError::GenesisMismatch { .. })
        ));
        let _ = fs::remove_dir_all(genesis_path);
    }

    #[test]
    fn existing_database_without_metadata_fails_closed() {
        let path = temp_dir("missing-meta");
        fs::create_dir_all(&path).unwrap();
        let db_path = path.join("gensye.redb");
        drop(redb::Database::create(&db_path).unwrap());

        let result = ChainStore::open(&path, NetworkParams::devnet(), DevnetPolicy::default());
        assert!(matches!(result, Err(StoreError::Database(_))));
        let _ = fs::remove_dir_all(path);
    }

    #[test]
    fn existing_database_with_incomplete_metadata_fails_closed() {
        let path = temp_dir("incomplete-meta");
        fs::create_dir_all(&path).unwrap();
        let db = redb::Database::create(path.join("gensye.redb")).unwrap();
        let write = db.begin_write().unwrap();
        {
            let mut meta = write.open_table(META).unwrap();
            meta.insert(
                KEY_NETWORK_ID,
                NetworkParams::devnet().network_id.as_bytes(),
            )
            .unwrap();
        }
        write.commit().unwrap();
        drop(db);

        let result = ChainStore::open(&path, NetworkParams::devnet(), DevnetPolicy::default());
        assert!(matches!(result, Err(StoreError::MissingMeta(KEY_GENESIS))));
        let _ = fs::remove_dir_all(path);
    }

    #[test]
    fn stored_block_bodies_must_match_active_and_side_branch_hash_keys() {
        let active_path = temp_dir("active-body-key-mismatch");
        let (store, mut chain, _) = open(&active_path);
        mine_blocks(&mut chain, 1, 0x71);
        store.commit_chain(&chain, chain.blocks()).unwrap();
        let active_hash = chain.tip().hash();
        let wrong_body = encode_block(&chain.blocks()[0]);
        drop(store);
        let db = redb::Database::open(active_path.join("gensye.redb")).unwrap();
        let write = db.begin_write().unwrap();
        {
            let mut blocks = write.open_table(BLOCKS).unwrap();
            blocks
                .insert(active_hash.to_hex().as_str(), wrong_body.as_slice())
                .unwrap();
        }
        write.commit().unwrap();
        drop(db);
        assert!(matches!(
            ChainStore::open(
                &active_path,
                NetworkParams::devnet(),
                DevnetPolicy::default()
            ),
            Err(StoreError::Corrupt(
                "active block body does not match its stored hash key"
            ))
        ));
        let _ = fs::remove_dir_all(active_path);

        let side_path = temp_dir("side-body-key-mismatch");
        let (store, chain, _) = open(&side_path);
        let wrong_body = encode_block(&chain.blocks()[0]);
        drop(store);
        let db = redb::Database::open(side_path.join("gensye.redb")).unwrap();
        let write = db.begin_write().unwrap();
        {
            let mut blocks = write.open_table(BLOCKS).unwrap();
            blocks
                .insert(Hash256::ZERO.to_hex().as_str(), wrong_body.as_slice())
                .unwrap();
        }
        write.commit().unwrap();
        drop(db);
        assert!(matches!(
            ChainStore::open(&side_path, NetworkParams::devnet(), DevnetPolicy::default()),
            Err(StoreError::Corrupt(
                "stored block body does not match its hash key"
            ))
        ));
        let _ = fs::remove_dir_all(side_path);
    }

    #[test]
    fn reorg_active_tip_survives_restart_without_deleting_side_blocks() {
        let path = temp_dir("reorg");
        let (store, mut side, _) = open(&path);
        side.mine_to(PublicKeyHash::from_bytes([1; 20])).unwrap();
        let side_hash = side.tip().hash();
        store.commit_chain(&side, side.blocks()).unwrap();

        let mut stronger = Blockchain::new(NetworkParams::devnet());
        stronger
            .mine_to(PublicKeyHash::from_bytes([2; 20]))
            .unwrap();
        stronger
            .mine_to(PublicKeyHash::from_bytes([2; 20]))
            .unwrap();
        let stronger_tip = stronger.tip().hash();
        store.commit_chain(&stronger, stronger.blocks()).unwrap();
        drop(store);

        let (_store, reopened, blocks) = open(&path);
        assert_eq!(reopened.height(), 2);
        assert_eq!(reopened.tip().hash(), stronger_tip);
        assert!(blocks.iter().any(|block| block.hash() == side_hash));
        let _ = fs::remove_dir_all(path);
    }

    #[test]
    fn linear_activation_reorg_survives_restart_with_exact_accounting() {
        let path = temp_dir("linear-reorg");
        let params = linear_mainnet_params(3);
        let (store, mut current, _) = open_with_params(&path, params.clone());
        current
            .add_block(candidate_at(
                &params,
                current.tip(),
                block_subsidy(&params, 1),
            ))
            .unwrap();
        current
            .add_block(candidate_at(
                &params,
                current.tip(),
                block_subsidy(&params, 2),
            ))
            .unwrap();
        store.commit_chain(&current, current.blocks()).unwrap();

        let genesis = current.blocks()[0].clone();
        let side_1 = candidate_at(&params, &genesis, block_subsidy(&params, 1));
        let side_2 = candidate_at(&params, &side_1, Amount::from_base_units(1));
        let side_3 = candidate_at(&params, &side_2, block_subsidy(&params, 3));
        let side_4 = candidate_at(&params, &side_3, block_subsidy(&params, 4));
        let side_blocks = vec![genesis, side_1, side_2, side_3, side_4];
        assert!(current.replace_if_more_work(side_blocks.clone()).unwrap());
        let expected_tip = current.tip().hash();
        let expected_work = current.cumulative_work();
        let expected_issued = current.utxos().issued_subsidy();
        store.commit_chain(&current, &side_blocks).unwrap();
        drop(store);

        let (_store, reopened, _) = open_with_params(&path, params);
        assert_eq!(reopened.tip().hash(), expected_tip);
        assert_eq!(reopened.cumulative_work(), expected_work);
        assert_eq!(reopened.utxos().issued_subsidy(), expected_issued);
        reopened.validate().unwrap();
        let _ = fs::remove_dir_all(path);
    }

    #[test]
    fn repeated_restart_preserves_tip_mapping_work_and_rebuilt_utxos() {
        let path = temp_dir("repeated-restart");
        let (store, mut chain, _) = open(&path);
        mine_blocks(&mut chain, 4, 9);
        let expected_hashes = block_hashes(&chain);
        let expected_tip = chain.tip().hash();
        let expected_work = chain.cumulative_work();
        let expected_utxos = chain.utxos().clone();
        let expected_issued = chain.utxos().issued_subsidy();
        store.commit_chain(&chain, chain.blocks()).unwrap();
        drop(store);

        let (store, reopened, blocks) = open(&path);
        assert_eq!(reopened.tip().hash(), expected_tip);
        assert_eq!(reopened.cumulative_work(), expected_work);
        assert_eq!(reopened.utxos(), &expected_utxos);
        assert_eq!(reopened.utxos().issued_subsidy(), expected_issued);
        assert_eq!(block_hashes(&reopened), expected_hashes);
        assert_eq!(blocks.len(), expected_hashes.len());
        drop(store);

        let (_store, reopened_again, _) = open(&path);
        assert_eq!(reopened_again.tip().hash(), expected_tip);
        assert_eq!(reopened_again.cumulative_work(), expected_work);
        assert_eq!(reopened_again.utxos(), &expected_utxos);
        assert_eq!(block_hashes(&reopened_again), expected_hashes);
        let _ = fs::remove_dir_all(path);
    }

    #[test]
    fn node_opener_returns_only_blocks_outside_the_active_chain() {
        let path = temp_dir("node-opener-side-only");
        let (store, mut chain, _) = open(&path);
        mine_blocks(&mut chain, 3, 0x42);
        store.commit_chain(&chain, chain.blocks()).unwrap();

        let params = NetworkParams::devnet();
        let side = candidate_at(&params, &chain.blocks()[1], block_subsidy(&params, 2));
        let side_hash = side.hash();
        store
            .commit_extension(
                &chain,
                &[],
                chain.cumulative_work(),
                std::slice::from_ref(&side),
            )
            .unwrap();
        drop(store);

        let (_store, reopened, side_blocks) = open_for_node(&path);
        assert_eq!(reopened.height(), 3);
        assert_eq!(side_blocks.len(), 1);
        assert_eq!(side_blocks[0].hash(), side_hash);
        assert!(side_blocks.iter().all(|block| {
            !reopened
                .blocks()
                .iter()
                .any(|active| active.hash() == block.hash())
        }));
        let _ = fs::remove_dir_all(path);
    }

    #[test]
    fn dropped_write_transaction_preserves_prior_active_chain() {
        let path = temp_dir("dropped-write");
        let (store, mut chain, _) = open(&path);
        mine_blocks(&mut chain, 2, 3);
        store.commit_chain(&chain, chain.blocks()).unwrap();
        let expected_tip = chain.tip().hash();
        let expected_height = chain.height();
        let expected_work = chain.cumulative_work();
        let expected_hashes = block_hashes(&chain);
        drop(store);

        let db = redb::Database::open(path.join("gensye.redb")).unwrap();
        let write = db.begin_write().unwrap();
        {
            let mut meta = write.open_table(META).unwrap();
            let mut active = write.open_table(ACTIVE).unwrap();
            let bogus_tip = Hash256::from_bytes([0xee; 32]);
            let bogus_height = 99_u64.to_le_bytes();
            let bogus_work = WorkScore::from_u128(123).to_le_bytes();
            meta.insert(KEY_TIP, &bogus_tip.as_bytes()[..]).unwrap();
            meta.insert(KEY_HEIGHT, &bogus_height[..]).unwrap();
            meta.insert(KEY_WORK, &bogus_work[..]).unwrap();
            active.insert(99, &bogus_tip.as_bytes()[..]).unwrap();
        }
        drop(write);
        drop(db);

        let (_store, reopened, _) = open(&path);
        assert_eq!(reopened.height(), expected_height);
        assert_eq!(reopened.tip().hash(), expected_tip);
        assert_eq!(reopened.cumulative_work(), expected_work);
        assert_eq!(block_hashes(&reopened), expected_hashes);
        let _ = fs::remove_dir_all(path);
    }

    #[test]
    fn restart_after_reorg_ignores_stale_side_branch_blocks_and_height_entries() {
        let path = temp_dir("stale-side-branch");
        let (store, mut longer_side, _) = open(&path);
        mine_blocks(&mut longer_side, 4, 4);
        let stale_tip = longer_side.tip().hash();
        store
            .commit_chain(&longer_side, longer_side.blocks())
            .unwrap();

        let mut shorter_active = Blockchain::new(NetworkParams::devnet());
        mine_blocks(&mut shorter_active, 1, 5);
        let expected_tip = shorter_active.tip().hash();
        let expected_hashes = block_hashes(&shorter_active);
        store
            .commit_chain(&shorter_active, shorter_active.blocks())
            .unwrap();
        drop(store);

        let (_store, reopened, blocks) = open(&path);
        assert_eq!(reopened.height(), 1);
        assert_eq!(reopened.tip().hash(), expected_tip);
        assert_eq!(block_hashes(&reopened), expected_hashes);
        assert!(blocks.iter().any(|block| block.hash() == stale_tip));
        assert_ne!(reopened.tip().hash(), stale_tip);
        reopened.validate().unwrap();
        let _ = fs::remove_dir_all(path);
    }

    #[test]
    fn restart_after_reorg_across_difficulty_boundary_preserves_exact_state() {
        let path = temp_dir("difficulty-reorg-restart");
        let mut params = NetworkParams::devnet();
        params.pow_limit = Hash256::from_bytes([0x7f; 32]);
        params.difficulty_adjustment_window = 2;
        params.max_difficulty_adjustment_factor = 4;
        params.median_time_past_blocks = 1;
        params.target_block_interval_secs = 4;

        let (store, mut current, _) = open_with_params(&path, params.clone());
        mine_blocks(&mut current, 3, 7);
        store.commit_chain(&current, current.blocks()).unwrap();

        let mut candidate = vec![current.blocks()[0].clone()];
        for timestamp in [1, 2, 3, 4] {
            let next_timestamp = candidate.last().unwrap().header.timestamp + timestamp;
            let block = mined_block_with_timestamp(&params, &candidate, next_timestamp, 8);
            candidate.push(block);
        }
        assert!(current.replace_if_more_work(candidate.clone()).unwrap());
        let expected_tip = current.tip().hash();
        let expected_work = current.cumulative_work();
        let expected_utxos = current.utxos().clone();
        let expected_issued = current.utxos().issued_subsidy();
        let expected_hashes = block_hashes(&current);
        store.commit_chain(&current, &candidate).unwrap();
        drop(store);

        let (_store, reopened, _) = open_with_params(&path, params);
        assert_eq!(reopened.tip().hash(), expected_tip);
        assert_eq!(reopened.cumulative_work(), expected_work);
        assert_eq!(reopened.utxos(), &expected_utxos);
        assert_eq!(reopened.utxos().issued_subsidy(), expected_issued);
        assert_eq!(block_hashes(&reopened), expected_hashes);
        reopened.validate().unwrap();
        let _ = fs::remove_dir_all(path);
    }

    /// The additive transaction-location index must survive reopen, answer
    /// historical side lookups, and backfill a database written before it
    /// existed without changing any existing table.
    #[test]
    fn transaction_location_index_is_additive_and_backfills_side_history() {
        let path = temp_dir("transaction-locations");
        let params = NetworkParams::devnet();
        let (store, chain, _) = open(&path);
        let genesis = chain.tip().clone();
        let first =
            Transaction::coinbase(1, Amount::from_base_units(1), vec![9; 20], b"side-owner");
        let second =
            Transaction::coinbase(1, Amount::from_base_units(2), vec![10; 20], b"side-extra");
        let mut side = Block::new(
            1,
            genesis.hash(),
            genesis.header.timestamp + 1,
            params.pow_limit,
            vec![first.clone(), second.clone()],
        );
        side.mine().unwrap();
        store
            .commit_chain(&chain, std::slice::from_ref(&side))
            .unwrap();
        assert_eq!(
            store.transaction_block(second.txid()).unwrap(),
            Some(side.hash())
        );
        drop(store);

        // Simulate a database written before this additive table existed.
        let db = redb::Database::open(path.join("gensye.redb")).unwrap();
        let write = db.begin_write().unwrap();
        {
            let mut meta = write.open_table(META).unwrap();
            meta.remove(KEY_TRANSACTION_INDEX).unwrap();
        }
        assert!(write.delete_table(TRANSACTION_LOCATIONS).unwrap());
        write.commit().unwrap();
        drop(db);

        let (reopened, _chain, side_blocks) = open_for_node(&path);
        assert_eq!(
            side_blocks.len(),
            1,
            "side={:?}",
            side_blocks.iter().map(Block::hash).collect::<Vec<_>>()
        );
        assert_eq!(
            reopened.transaction_block(first.txid()).unwrap(),
            Some(side.hash())
        );
        assert_eq!(
            reopened.transaction_block(second.txid()).unwrap(),
            Some(side.hash())
        );
        assert!(
            reopened
                .transaction_block(Hash256::from_bytes([0xab; 32]))
                .unwrap()
                .is_none()
        );
        drop(reopened);
        let _ = fs::remove_dir_all(path);
    }

    #[test]
    fn corrupt_active_tip_height_work_or_block_references_fail_closed() {
        let cases = ["tip", "work", "active", "block"];
        for case in cases {
            let path = temp_dir(case);
            let (store, mut chain, _) = open(&path);
            mine_blocks(&mut chain, 2, 6);
            store.commit_chain(&chain, chain.blocks()).unwrap();
            let active_hash = chain.blocks()[1].hash();
            drop(store);

            let db = redb::Database::open(path.join("gensye.redb")).unwrap();
            let write = db.begin_write().unwrap();
            {
                match case {
                    "tip" => {
                        let mut meta = write.open_table(META).unwrap();
                        let wrong_tip = chain.blocks()[1].hash();
                        meta.insert(KEY_TIP, &wrong_tip.as_bytes()[..]).unwrap();
                    }
                    "work" => {
                        let mut meta = write.open_table(META).unwrap();
                        let wrong_work = WorkScore::from_u128(1).to_le_bytes();
                        meta.insert(KEY_WORK, &wrong_work[..]).unwrap();
                    }
                    "active" => {
                        let mut active = write.open_table(ACTIVE).unwrap();
                        active.remove(1).unwrap();
                    }
                    "block" => {
                        let mut blocks = write.open_table(BLOCKS).unwrap();
                        blocks.remove(active_hash.to_hex().as_str()).unwrap();
                    }
                    _ => unreachable!(),
                }
            }
            write.commit().unwrap();
            drop(db);

            // Offline maintenance is diagnostic/reclaim-only: invalid durable
            // metadata must fail before compaction, and neither maintenance
            // entry point may alter the database while reporting that fault.
            let database_path = path.join("gensye.redb");
            let durable_before_maintenance = fs::read(&database_path).unwrap();
            assert!(
                ChainStore::verify_existing(
                    &path,
                    NetworkParams::devnet(),
                    DevnetPolicy::default()
                )
                .is_err()
            );
            assert!(
                ChainStore::compact_existing(
                    &path,
                    NetworkParams::devnet(),
                    DevnetPolicy::default()
                )
                .is_err()
            );
            assert_eq!(
                fs::read(&database_path).unwrap(),
                durable_before_maintenance,
                "offline maintenance changed corrupt case {case}"
            );

            let result = ChainStore::open(&path, NetworkParams::devnet(), DevnetPolicy::default());
            match case {
                "tip" => assert!(matches!(
                    result,
                    Err(StoreError::Corrupt("active tip metadata mismatch"))
                )),
                "work" => assert!(matches!(
                    result,
                    Err(StoreError::Corrupt("cumulative work metadata mismatch"))
                )),
                "active" => assert!(matches!(result, Err(StoreError::MissingActiveHeight(1)))),
                "block" => assert!(matches!(result, Err(StoreError::MissingBlock(_)))),
                _ => unreachable!(),
            }
            let _ = fs::remove_dir_all(path);
        }
    }
}
