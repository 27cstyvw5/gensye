//! R4.2 Stage 2B DEVNET-only shadow verification.
//!
//! This module is intentionally derived state.  It is compiled only with the
//! `r42-shadow` feature and is activated only by the explicit
//! `GENSY_ENABLE_R42_SHADOW=1` runtime authorization in the node.  Its redb
//! file and lineage record are separate from canonical chain storage, so they
//! are never assumed to commit atomically with the chain.  A stale, corrupt, or
//! foreign lineage is rebuilt from the already-installed authoritative UTXO
//! membership sets.

use std::{
    fs,
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

#[cfg(test)]
use std::sync::atomic::{AtomicU8, Ordering};

use crate::{
    Hash256, Network, NetworkParams, OutPoint,
    membership::{Domain, MembershipChange, MembershipKey, MembershipTree},
    membership_store::{DeltaStoreStats, MembershipStore, MembershipStoreError},
    utxo::{UtxoDelta, UtxoSet},
};

const SCHEMA_VERSION: u32 = 1;
const STATE_FILE: &str = "shadow-lineage-v1";
const STORE_FILE: &str = "membership.redb";
const FULL_AUDIT_INTERVAL: u64 = 64;
const READ_CACHE_BYTES: usize = 256 * 1024;

#[derive(Debug)]
pub enum ShadowError {
    Io(std::io::Error),
    Store(MembershipStoreError),
    InvalidActivation(&'static str),
    Divergence(String),
    CorruptLineage(&'static str),
    #[cfg(test)]
    InjectedFailure(&'static str),
}

impl std::fmt::Display for ShadowError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(error) => write!(formatter, "shadow I/O failed: {error}"),
            Self::Store(error) => write!(formatter, "shadow membership store failed: {error}"),
            Self::InvalidActivation(reason) => {
                write!(formatter, "shadow activation rejected: {reason}")
            }
            Self::Divergence(reason) => write!(formatter, "shadow membership divergence: {reason}"),
            Self::CorruptLineage(reason) => {
                write!(formatter, "shadow lineage is corrupt: {reason}")
            }
            #[cfg(test)]
            Self::InjectedFailure(point) => write!(formatter, "injected shadow failure: {point}"),
        }
    }
}

/// Deterministic, test-only observer seams.  They intentionally live entirely
/// outside production builds: the integration tests use them to demonstrate
/// that a failed derived publication can never roll back canonical acceptance.
#[cfg(test)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum TestFailurePoint {
    BeforePublication = 1,
    DuringExperimentalWrites = 2,
    BeforeExperimentalRootCommit = 3,
    AfterExperimentalCommit = 4,
    DuringRebuild = 5,
}

#[cfg(test)]
static TEST_FAILURE_POINT: AtomicU8 = AtomicU8::new(0);

#[cfg(test)]
pub(crate) fn inject_test_failure(point: TestFailurePoint) {
    TEST_FAILURE_POINT.store(point as u8, Ordering::Release);
}

#[cfg(test)]
fn fail_if_injected(point: TestFailurePoint) -> Result<(), ShadowError> {
    if TEST_FAILURE_POINT
        .compare_exchange(point as u8, 0, Ordering::AcqRel, Ordering::Acquire)
        .is_ok()
    {
        let name = match point {
            TestFailurePoint::BeforePublication => "before publication",
            TestFailurePoint::DuringExperimentalWrites => "during experimental node writes",
            TestFailurePoint::BeforeExperimentalRootCommit => "before experimental root commit",
            TestFailurePoint::AfterExperimentalCommit => "after experimental commit",
            TestFailurePoint::DuringRebuild => "during experimental rebuild",
        };
        return Err(ShadowError::InjectedFailure(name));
    }
    Ok(())
}

impl std::error::Error for ShadowError {}

impl From<std::io::Error> for ShadowError {
    fn from(error: std::io::Error) -> Self {
        Self::Io(error)
    }
}

impl From<MembershipStoreError> for ShadowError {
    fn from(error: MembershipStoreError) -> Self {
        Self::Store(error)
    }
}

/// Stable identity for the disposable derived database.  The file is not a
/// consensus commitment: it lets restart detect that this separate database is
/// behind, ahead, foreign, or otherwise not the currently selected chain.
#[derive(Clone, Debug, Eq, PartialEq)]
struct Lineage {
    network: Network,
    genesis: Hash256,
    height: u64,
    tip: Hash256,
    revision: u64,
    spent_root: Hash256,
    spent_count: usize,
    seen_root: Hash256,
    seen_count: usize,
}

impl Lineage {
    fn from_authority(
        params: &NetworkParams,
        chain_tip: Hash256,
        height: u64,
        revision: u64,
        roots: Roots,
    ) -> Self {
        Self {
            network: params.network,
            genesis: roots.genesis,
            height,
            tip: chain_tip,
            revision,
            spent_root: roots.spent_root,
            spent_count: roots.spent_count,
            seen_root: roots.seen_root,
            seen_count: roots.seen_count,
        }
    }

    fn encode(&self) -> String {
        format!(
            "schema={SCHEMA_VERSION}\nnetwork={}\ngenesis={}\nheight={}\ntip={}\nrevision={}\nspent_root={}\nspent_count={}\nseen_root={}\nseen_count={}\n",
            self.network,
            self.genesis,
            self.height,
            self.tip,
            self.revision,
            self.spent_root,
            self.spent_count,
            self.seen_root,
            self.seen_count,
        )
    }

    fn decode(input: &str) -> Result<Self, ShadowError> {
        let mut fields = std::collections::BTreeMap::new();
        for line in input.lines() {
            let (key, value) = line
                .split_once('=')
                .ok_or(ShadowError::CorruptLineage("malformed row"))?;
            if fields.insert(key, value).is_some() {
                return Err(ShadowError::CorruptLineage("duplicate row"));
            }
        }
        if fields.get("schema") != Some(&SCHEMA_VERSION.to_string().as_str()) {
            return Err(ShadowError::CorruptLineage("unsupported schema"));
        }
        let network = match *fields
            .get("network")
            .ok_or(ShadowError::CorruptLineage("network missing"))?
        {
            "devnet" => Network::Devnet,
            "mainnet" => Network::Mainnet,
            "testnet" => Network::Testnet,
            _ => return Err(ShadowError::CorruptLineage("unknown network")),
        };
        let hash = |name| {
            fields
                .get(name)
                .ok_or(ShadowError::CorruptLineage("hash missing"))
                .and_then(|value| {
                    Hash256::from_hex(value)
                        .map_err(|_| ShadowError::CorruptLineage("invalid hash"))
                })
        };
        let number = |name| {
            fields
                .get(name)
                .ok_or(ShadowError::CorruptLineage("number missing"))
                .and_then(|value| {
                    value
                        .parse()
                        .map_err(|_| ShadowError::CorruptLineage("invalid number"))
                })
        };
        let count = |name| {
            fields
                .get(name)
                .ok_or(ShadowError::CorruptLineage("count missing"))
                .and_then(|value| {
                    value
                        .parse()
                        .map_err(|_| ShadowError::CorruptLineage("invalid count"))
                })
        };
        Ok(Self {
            network,
            genesis: hash("genesis")?,
            height: number("height")?,
            tip: hash("tip")?,
            revision: number("revision")?,
            spent_root: hash("spent_root")?,
            spent_count: count("spent_count")?,
            seen_root: hash("seen_root")?,
            seen_count: count("seen_count")?,
        })
    }
}

#[derive(Clone, Copy, Debug)]
struct Roots {
    genesis: Hash256,
    spent_root: Hash256,
    spent_count: usize,
    seen_root: Hash256,
    seen_count: usize,
}

#[derive(Clone, Copy, Debug, Default)]
pub struct ShadowMetrics {
    pub transitions: u64,
    pub rebuilds: u64,
    pub full_audits: u64,
    pub shadow_update: Duration,
    pub shadow_transactions: Duration,
    /// Time spent checking only membership keys changed by an installed delta.
    pub touched_verification: Duration,
    /// Time spent rebuilding complete authoritative membership and verifying
    /// both retained roots. This is periodic diagnostic work, never a block
    /// acceptance input.
    pub full_audit_duration: Duration,
    pub node_reads: u64,
    pub node_writes: u64,
    pub staged_bytes: u64,
    pub changed_keys: u64,
}

/// Test-only view of experimental storage.  It is deliberately observational:
/// production integration has no collection or retention policy hidden behind
/// these counters.
#[cfg(test)]
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct ShadowStorageReport {
    pub spent_reachable_nodes: usize,
    pub seen_reachable_nodes: usize,
    pub stored_nodes: usize,
    pub logical_bytes: u64,
    pub database_bytes: u64,
    pub retained_roots: usize,
}

/// One single-writer shadow state.  Node installation serializes calls under
/// the existing active-chain ownership permit; no async work is queued and no
/// stale worker can publish over a newer root.
pub struct ShadowMembership {
    directory: PathBuf,
    params: NetworkParams,
    store: MembershipStore,
    lineage: Lineage,
    metrics: ShadowMetrics,
}

impl ShadowMembership {
    pub fn open_or_rebuild(
        directory: impl AsRef<Path>,
        params: NetworkParams,
        utxos: &UtxoSet,
        genesis: Hash256,
        height: u64,
        tip: Hash256,
        revision: u64,
    ) -> Result<Self, ShadowError> {
        if params.network != Network::Devnet {
            return Err(ShadowError::InvalidActivation(
                "only DEVNET may use R4.2 shadow membership",
            ));
        }
        let directory = directory.as_ref().to_path_buf();
        fs::create_dir_all(&directory)?;
        let store = MembershipStore::open(directory.join(STORE_FILE))?;
        let expected_identity = (params.network, genesis, height, tip, revision);
        let previous = fs::read_to_string(directory.join(STATE_FILE))
            .ok()
            .and_then(|text| Lineage::decode(&text).ok());
        let reusable = previous.as_ref().is_some_and(|lineage| {
            (
                lineage.network,
                lineage.genesis,
                lineage.height,
                lineage.tip,
                lineage.revision,
            ) == expected_identity
                && store
                    .root_record(Domain::SpentOutPoint, lineage.spent_root)
                    .ok()
                    .flatten()
                    .is_some_and(|record| record.key_count == lineage.spent_count)
                && store
                    .root_record(Domain::SeenTransactionId, lineage.seen_root)
                    .ok()
                    .flatten()
                    .is_some_and(|record| record.key_count == lineage.seen_count)
        });
        let mut shadow = Self {
            directory,
            params,
            store,
            lineage: previous.unwrap_or_else(|| Lineage {
                network: Network::Devnet,
                genesis,
                height: 0,
                tip: Hash256::ZERO,
                revision: 0,
                spent_root: crate::membership::empty_root_hash(Domain::SpentOutPoint),
                spent_count: 0,
                seen_root: crate::membership::empty_root_hash(Domain::SeenTransactionId),
                seen_count: 0,
            }),
            metrics: ShadowMetrics::default(),
        };
        if reusable {
            // A matching separate lineage still receives a complete independent
            // reconstruction on startup.  This makes silently corrupt roots
            // fail closed and keeps restart recovery independent of the old DB.
            shadow.full_audit(utxos)?;
        } else {
            shadow.rebuild(utxos, genesis, height, tip, revision)?;
        }
        Ok(shadow)
    }

    pub fn metrics(&self) -> ShadowMetrics {
        self.metrics
    }

    #[cfg(test)]
    pub(crate) fn storage_report(&self) -> Result<ShadowStorageReport, ShadowError> {
        Ok(ShadowStorageReport {
            spent_reachable_nodes: self.store.reachable_nodes(self.lineage.spent_root)?.len(),
            seen_reachable_nodes: self.store.reachable_nodes(self.lineage.seen_root)?.len(),
            stored_nodes: self.store.stored_nodes()?,
            logical_bytes: self.store.logical_bytes()?,
            database_bytes: self.store.database_bytes()?,
            retained_roots: self.store.retained_roots()?.len(),
        })
    }

    /// Applies only the already committed membership delta, then compares the
    /// changed answers with canonical BTreeSet authority.  The caller invokes
    /// this after durable commit and authoritative install, never on a
    /// speculative candidate.
    pub fn observe_installed(
        &mut self,
        delta: &UtxoDelta,
        utxos: &UtxoSet,
        genesis: Hash256,
        height: u64,
        tip: Hash256,
        revision: u64,
    ) -> Result<(), ShadowError> {
        let started = Instant::now();
        #[cfg(test)]
        fail_if_injected(TestFailurePoint::BeforePublication)?;
        let spent_changes = spent_changes(delta);
        let seen_changes = seen_changes(delta);
        let spent = self.store.apply_state_delta_and_pin(
            Domain::SpentOutPoint,
            self.lineage.spent_root,
            &spent_changes,
        )?;
        #[cfg(test)]
        fail_if_injected(TestFailurePoint::DuringExperimentalWrites)?;
        let seen = self.store.apply_state_delta_and_pin(
            Domain::SeenTransactionId,
            self.lineage.seen_root,
            &seen_changes,
        )?;
        // The new roots were made durable before lineage.  If a later operation
        // fails, next startup sees a lineage mismatch and rebuilds from the
        // canonical active chain instead of assuming cross-database atomicity.
        self.verify_touched(utxos, spent.record.root, seen.record.root, delta)?;
        self.store
            .unpin_root(Domain::SpentOutPoint, self.lineage.spent_root)?;
        self.store
            .unpin_root(Domain::SeenTransactionId, self.lineage.seen_root)?;
        #[cfg(test)]
        fail_if_injected(TestFailurePoint::BeforeExperimentalRootCommit)?;
        let roots = Roots {
            genesis,
            spent_root: spent.record.root,
            spent_count: spent.record.key_count,
            seen_root: seen.record.root,
            seen_count: seen.record.key_count,
        };
        self.lineage = Lineage::from_authority(&self.params, tip, height, revision, roots);
        self.write_lineage()?;
        #[cfg(test)]
        fail_if_injected(TestFailurePoint::AfterExperimentalCommit)?;
        self.metrics.transitions = self.metrics.transitions.saturating_add(1);
        self.metrics.changed_keys = self
            .metrics
            .changed_keys
            .saturating_add((spent_changes.len() + seen_changes.len()) as u64);
        self.record_storage(spent.storage);
        self.record_storage(seen.storage);
        self.metrics.shadow_update = self.metrics.shadow_update.saturating_add(started.elapsed());
        if height.is_multiple_of(FULL_AUDIT_INTERVAL) {
            self.full_audit(utxos)?;
        }
        Ok(())
    }

    /// Reconstructs derived roots from an already-installed authoritative
    /// chainstate. This is reserved for the full-replay reorganization path,
    /// whose acceptance deliberately carries no incremental delta.
    pub(crate) fn rebuild_from_installed_authority(
        &mut self,
        utxos: &UtxoSet,
        genesis: Hash256,
        height: u64,
        tip: Hash256,
        revision: u64,
    ) -> Result<(), ShadowError> {
        self.rebuild(utxos, genesis, height, tip, revision)
    }

    /// Independently verifies the published roots against canonical state.
    /// This is a DEVNET diagnostic interface, not a consensus decision path.
    #[cfg(test)]
    pub(crate) fn audit_installed_authority(&mut self, utxos: &UtxoSet) -> Result<(), ShadowError> {
        self.full_audit(utxos)
    }

    fn rebuild(
        &mut self,
        utxos: &UtxoSet,
        genesis: Hash256,
        height: u64,
        tip: Hash256,
        revision: u64,
    ) -> Result<(), ShadowError> {
        let started = Instant::now();
        #[cfg(test)]
        fail_if_injected(TestFailurePoint::DuringRebuild)?;
        let previous_spent_root = self.lineage.spent_root;
        let previous_seen_root = self.lineage.seen_root;
        // The synthetic lineage used for a first open names empty roots that
        // are not necessarily pinned yet.  Record ownership before publishing
        // replacements so an empty initial root is retained rather than
        // immediately unpinned as if it were an old committed generation.
        let previous_spent_pins = self
            .store
            .pin_count(Domain::SpentOutPoint, previous_spent_root)?;
        let previous_seen_pins = self
            .store
            .pin_count(Domain::SeenTransactionId, previous_seen_root)?;
        let spent_tree = MembershipTree::from_keys(
            Domain::SpentOutPoint,
            utxos.spent_iter().map(MembershipKey::spent_outpoint),
        )?;
        let seen_tree = MembershipTree::from_keys(
            Domain::SeenTransactionId,
            utxos
                .seen_iter()
                .copied()
                .map(MembershipKey::seen_transaction),
        )?;
        let spent_nodes = decode_nodes(&spent_tree)?;
        let seen_nodes = decode_nodes(&seen_tree)?;
        let (spent_record, _) = self.store.apply_and_pin(
            Domain::SpentOutPoint,
            spent_tree.root_hash(),
            spent_tree.len(),
            &spent_nodes,
        )?;
        let (seen_record, _) = self.store.apply_and_pin(
            Domain::SeenTransactionId,
            seen_tree.root_hash(),
            seen_tree.len(),
            &seen_nodes,
        )?;
        let roots = Roots {
            genesis,
            spent_root: spent_record.root,
            spent_count: spent_record.key_count,
            seen_root: seen_record.root,
            seen_count: seen_record.key_count,
        };
        self.lineage = Lineage::from_authority(&self.params, tip, height, revision, roots);
        self.write_lineage()?;
        // Retire old roots only after the replacement and its lineage are
        // durable, so recovery always has at least one retained root.
        if previous_spent_pins != 0 {
            self.release_if_pinned(Domain::SpentOutPoint, previous_spent_root)?;
        }
        if previous_seen_pins != 0 {
            self.release_if_pinned(Domain::SeenTransactionId, previous_seen_root)?;
        }
        self.metrics.rebuilds = self.metrics.rebuilds.saturating_add(1);
        self.metrics.shadow_update = self.metrics.shadow_update.saturating_add(started.elapsed());
        self.full_audit(utxos)
    }

    fn full_audit(&mut self, utxos: &UtxoSet) -> Result<(), ShadowError> {
        let started = Instant::now();
        let spent = MembershipTree::from_keys(
            Domain::SpentOutPoint,
            utxos.spent_iter().map(MembershipKey::spent_outpoint),
        )?;
        let seen = MembershipTree::from_keys(
            Domain::SeenTransactionId,
            utxos
                .seen_iter()
                .copied()
                .map(MembershipKey::seen_transaction),
        )?;
        if spent.root_hash() != self.lineage.spent_root
            || spent.len() != self.lineage.spent_count
            || seen.root_hash() != self.lineage.seen_root
            || seen.len() != self.lineage.seen_count
        {
            return Err(ShadowError::Divergence(
                "independent canonical reconstruction disagrees with published root".to_owned(),
            ));
        }
        self.store.verify_root(
            Domain::SpentOutPoint,
            self.lineage.spent_root,
            self.lineage.spent_count,
        )?;
        self.store.verify_root(
            Domain::SeenTransactionId,
            self.lineage.seen_root,
            self.lineage.seen_count,
        )?;
        self.metrics.full_audits = self.metrics.full_audits.saturating_add(1);
        self.metrics.full_audit_duration = self
            .metrics
            .full_audit_duration
            .saturating_add(started.elapsed());
        self.metrics.shadow_update = self.metrics.shadow_update.saturating_add(started.elapsed());
        Ok(())
    }

    fn verify_touched(
        &mut self,
        utxos: &UtxoSet,
        spent_root: Hash256,
        seen_root: Hash256,
        delta: &UtxoDelta,
    ) -> Result<(), ShadowError> {
        let started = Instant::now();
        let outpoints: Vec<&OutPoint> = delta
            .spent_outpoints()
            .iter()
            .chain(delta.unspent_outpoints())
            .collect();
        let ids: Vec<Hash256> = delta
            .seen_ids()
            .iter()
            .chain(delta.unseen_ids())
            .copied()
            .collect();
        let spent_read = self.store.with_batch_reader(READ_CACHE_BYTES, |reader| {
            for outpoint in &outpoints {
                let observed =
                    reader.contains(spent_root, &MembershipKey::spent_outpoint(outpoint))?;
                let expected = matches!(utxos.status(outpoint), crate::OutPointStatus::Spent);
                if observed != expected {
                    return Err(MembershipStoreError::Corrupt(
                        "shadow spent answer disagrees with authority",
                    ));
                }
            }
            Ok(())
        })?;
        let seen_read = self.store.with_batch_reader(READ_CACHE_BYTES, |reader| {
            for id in &ids {
                let observed = reader.contains(seen_root, &MembershipKey::seen_transaction(*id))?;
                if observed != utxos.has_seen_transaction(id) {
                    return Err(MembershipStoreError::Corrupt(
                        "shadow seen answer disagrees with authority",
                    ));
                }
            }
            Ok(())
        })?;
        self.metrics.node_reads = self
            .metrics
            .node_reads
            .saturating_add(spent_read.stats.database_reads + seen_read.stats.database_reads);
        self.metrics.touched_verification = self
            .metrics
            .touched_verification
            .saturating_add(started.elapsed());
        Ok(())
    }

    fn write_lineage(&self) -> Result<(), ShadowError> {
        let temporary = self.directory.join("shadow-lineage-v1.tmp");
        fs::write(&temporary, self.lineage.encode())?;
        fs::rename(temporary, self.directory.join(STATE_FILE))?;
        Ok(())
    }

    fn record_storage(&mut self, stats: DeltaStoreStats) {
        self.metrics.shadow_transactions = self
            .metrics
            .shadow_transactions
            .saturating_add(Duration::from_nanos(stats.write_transaction_nanos));
        self.metrics.node_reads = self
            .metrics
            .node_reads
            .saturating_add(stats.node_database_reads);
        self.metrics.node_writes = self
            .metrics
            .node_writes
            .saturating_add(stats.inserted_node_rows);
        self.metrics.staged_bytes = self.metrics.staged_bytes.saturating_add(stats.staged_bytes);
    }

    fn release_if_pinned(&self, domain: Domain, root: Hash256) -> Result<(), ShadowError> {
        if self.store.pin_count(domain, root)? != 0 {
            self.store.unpin_root(domain, root)?;
        }
        Ok(())
    }
}

fn decode_nodes(tree: &MembershipTree) -> Result<Vec<crate::membership::Node>, ShadowError> {
    tree.export_nodes()
        .into_iter()
        .map(|bytes| crate::membership::Node::decode_any(&bytes).map_err(ShadowError::from))
        .collect()
}

fn spent_changes(delta: &UtxoDelta) -> Vec<MembershipChange> {
    delta
        .spent_outpoints()
        .iter()
        .map(|outpoint| MembershipChange::Insert(MembershipKey::spent_outpoint(outpoint)))
        .chain(
            delta
                .unspent_outpoints()
                .iter()
                .map(|outpoint| MembershipChange::Remove(MembershipKey::spent_outpoint(outpoint))),
        )
        .collect()
}

fn seen_changes(delta: &UtxoDelta) -> Vec<MembershipChange> {
    delta
        .seen_ids()
        .iter()
        .map(|id| MembershipChange::Insert(MembershipKey::seen_transaction(*id)))
        .chain(
            delta
                .unseen_ids()
                .iter()
                .map(|id| MembershipChange::Remove(MembershipKey::seen_transaction(*id))),
        )
        .collect()
}

impl From<crate::membership::MembershipError> for ShadowError {
    fn from(error: crate::membership::MembershipError) -> Self {
        Self::Divergence(error.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Blockchain, PublicKeyHash};

    fn temporary(name: &str) -> PathBuf {
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("system clock")
            .as_nanos();
        std::env::temp_dir().join(format!(
            "gensye-r42-shadow-{name}-{}-{nonce}",
            std::process::id()
        ))
    }

    #[test]
    fn mainnet_is_rejected_and_stale_lineage_rebuilds_from_authority() {
        let directory = temporary("rebuild");
        let mainnet = NetworkParams::mainnet_candidate();
        assert!(matches!(
            ShadowMembership::open_or_rebuild(
                &directory,
                mainnet,
                &UtxoSet::new(),
                Hash256::ZERO,
                0,
                Hash256::ZERO,
                0
            ),
            Err(ShadowError::InvalidActivation(_))
        ));
        let params = NetworkParams::devnet();
        let chain = Blockchain::new(params.clone());
        let shadow = ShadowMembership::open_or_rebuild(
            &directory,
            params,
            chain.utxos(),
            chain.genesis_hash(),
            chain.height(),
            chain.tip().hash(),
            4,
        )
        .unwrap();
        assert_eq!(shadow.metrics().rebuilds, 1);
        drop(shadow);
        fs::write(directory.join(STATE_FILE), "bad").unwrap();
        let recovered = ShadowMembership::open_or_rebuild(
            &directory,
            NetworkParams::devnet(),
            chain.utxos(),
            chain.genesis_hash(),
            chain.height(),
            chain.tip().hash(),
            4,
        )
        .unwrap();
        assert_eq!(recovered.metrics().rebuilds, 1);
        let _ = fs::remove_dir_all(directory);
    }

    #[test]
    fn installed_deltas_match_authority_and_survive_restart() {
        let directory = temporary("delta");
        let mut params = NetworkParams::devnet();
        params.pow_limit = Hash256::from_bytes([0xff; 32]);
        let mut chain = Blockchain::new(params.clone());
        let mut shadow = ShadowMembership::open_or_rebuild(
            &directory,
            params.clone(),
            chain.utxos(),
            chain.genesis_hash(),
            chain.height(),
            chain.tip().hash(),
            0,
        )
        .unwrap();
        let mut block = chain
            .prepare_mining_block(PublicKeyHash::from_bytes([8; 20]), Vec::new())
            .unwrap();
        block.mine().unwrap();
        let delta = chain
            .utxos()
            .compute_block_transition(&block, &params)
            .unwrap()
            .0;
        chain.add_block(block).unwrap();
        shadow
            .observe_installed(
                &delta,
                chain.utxos(),
                chain.genesis_hash(),
                chain.height(),
                chain.tip().hash(),
                1,
            )
            .unwrap();
        assert_eq!(shadow.metrics().transitions, 1);
        drop(shadow);
        let reopened = ShadowMembership::open_or_rebuild(
            &directory,
            params,
            chain.utxos(),
            chain.genesis_hash(),
            chain.height(),
            chain.tip().hash(),
            1,
        )
        .unwrap();
        assert_eq!(
            reopened.metrics().rebuilds,
            0,
            "matching lineage is audited, not rebuilt"
        );
        let _ = fs::remove_dir_all(directory);
    }

    #[test]
    fn full_replay_reorganization_rebuilds_from_installed_authority() {
        let directory = temporary("full-replay");
        let mut params = NetworkParams::devnet();
        params.pow_limit = Hash256::from_bytes([0xff; 32]);
        let mut canonical = Blockchain::new(params.clone());
        for _ in 0..70 {
            canonical
                .mine_to(PublicKeyHash::from_bytes([0x51; 20]))
                .unwrap();
        }
        let mut shadow = ShadowMembership::open_or_rebuild(
            &directory,
            params.clone(),
            canonical.utxos(),
            canonical.genesis_hash(),
            canonical.height(),
            canonical.tip().hash(),
            70,
        )
        .unwrap();

        // A 65-block detach is deliberately beyond the reversible journal
        // boundary and models the node's conservative full-replay acceptance.
        let ancestor = 5_usize;
        let mut replacement = Blockchain::validated_from_blocks(
            params.clone(),
            canonical.blocks()[..=ancestor].to_vec(),
        )
        .unwrap();
        while replacement.height() <= canonical.height() {
            replacement
                .mine_to(PublicKeyHash::from_bytes([0x52; 20]))
                .unwrap();
        }
        assert!(
            canonical
                .replace_if_more_work(replacement.blocks().to_vec())
                .unwrap()
        );
        shadow
            .rebuild_from_installed_authority(
                canonical.utxos(),
                canonical.genesis_hash(),
                canonical.height(),
                canonical.tip().hash(),
                71,
            )
            .unwrap();
        shadow.audit_installed_authority(canonical.utxos()).unwrap();
        assert_eq!(shadow.metrics().rebuilds, 2);
        drop(shadow);

        let reopened = ShadowMembership::open_or_rebuild(
            &directory,
            params,
            canonical.utxos(),
            canonical.genesis_hash(),
            canonical.height(),
            canonical.tip().hash(),
            71,
        )
        .unwrap();
        assert_eq!(reopened.metrics().rebuilds, 0);
        let _ = fs::remove_dir_all(directory);
    }
}
