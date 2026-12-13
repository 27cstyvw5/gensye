//! Phase 11F historical-state scalability, memory-growth and production-scale
//! resource-modeling harness.
//!
//! Everything in this module is opt-in (`#[ignore]`d), test-only, and never
//! compiled into either node binary. Fixtures are disposable DEVNET databases
//! created below `GENSYE_PHASE11F_DATA_ROOT` (falling back to the platform
//! temporary directory). Every block is mined and validated under the
//! unmodified DEVNET consensus rules: unlike the Phase 11D.1/11D.2 fixtures,
//! the proof-of-work target is *not* relaxed, so each fixture block went
//! through the same validation character as a production DEVNET block.
//!
//! Measurement layers, from the inside out:
//!
//! * in-process resident set (`/proc/self/status VmRSS`) and process I/O
//!   (`/proc/self/io`), sampled by a helper thread during long operations;
//! * an accurate live/peak heap counter placed behind the process global
//!   allocator (test-only) so heap-container overhead can be separated from
//!   encoded payload size;
//! * explicit structural counts (live UTXOs, spent outpoints, historical
//!   transaction ids, journal rows, side blocks);
//! * redb logical table accounting (rows, key bytes, value bytes) versus
//!   physical file bytes;
//! * the production node acceptance path (`process_incoming_block`,
//!   `NodeHandle::mine`, `NodeHandle::submit_transaction`) for CPU and
//!   contention numbers.
//!
//! Run one case at a time, for example:
//!
//! ```text
//! GENSYE_PHASE11F_DATA_ROOT=test-data/phase11f \
//!   cargo test --release --locked --lib -- --ignored --test-threads=1 \
//!   --nocapture phase11f_scale_low_density
//! ```

use super::*;
use std::{
    alloc::{GlobalAlloc, Layout, System},
    path::Path,
    sync::atomic::AtomicBool,
};

use redb::{Database, ReadableTable, TableDefinition};

use crate::{
    OutPoint, TxInput, TxOutput,
    crypto::{reset_signature_verifications, signature_verifications},
    storage::checkpoint::{JOURNAL_TABLE, META_TABLE, SEEN_TABLE, SPENT_TABLE, UTXO_TABLE},
};

const DB_FILE: &str = "gensye.redb";
const TEST_FEE_BASE_UNITS: u64 = 1_000;
/// Constant carry output kept live by the moderate-density workload. The head
/// decays by fee plus carry (2,000 base units) per block, so a single coinbase
/// funds the whole 50,000-block fixture with a wide margin.
const MODERATE_CARRY_BASE_UNITS: u64 = 1_000;
/// Transactions per block for the high-churn workload.
const CHURN_TRANSACTIONS_PER_BLOCK: usize = 4;
/// Blocks of coinbase bootstrap accumulated before the churn pipeline starts.
const CHURN_BOOTSTRAP_BLOCKS: u64 = 8;

/// Store tables owned by `ChainStore` (declared here because the originals are
/// private to `src/storage.rs`).
const STORE_BLOCKS_TABLE: TableDefinition<&str, &[u8]> = TableDefinition::new("blocks");
const STORE_META_TABLE: TableDefinition<&str, &[u8]> = TableDefinition::new("meta");
const STORE_ACTIVE_TABLE: TableDefinition<u64, &[u8]> = TableDefinition::new("active_chain");

// ---------------------------------------------------------------------------
// Global heap accounting (test-only).
//
// The counters stay enabled: two relaxed atomic operations per allocation are
// negligible against the block-validation work measured here, and an exact
// live-bytes counter is the only way to separate heap-container overhead from
// encoded payload size. Integration-test and binary targets of this crate
// never link this module.
// ---------------------------------------------------------------------------

static HEAP_LIVE: AtomicUsize = AtomicUsize::new(0);
static HEAP_PEAK: AtomicUsize = AtomicUsize::new(0);

struct Phase11fAllocator;

// SAFETY: the implementation forwards every operation to `System` unchanged
// and only records sizes around the forward call.
unsafe impl GlobalAlloc for Phase11fAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let pointer = unsafe { System.alloc(layout) };
        if !pointer.is_null() {
            let live = HEAP_LIVE.fetch_add(layout.size(), Ordering::Relaxed) + layout.size();
            HEAP_PEAK.fetch_max(live, Ordering::Relaxed);
        }
        pointer
    }

    unsafe fn dealloc(&self, pointer: *mut u8, layout: Layout) {
        HEAP_LIVE.fetch_sub(layout.size(), Ordering::Relaxed);
        unsafe { System.dealloc(pointer, layout) };
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        let pointer = unsafe { System.alloc_zeroed(layout) };
        if !pointer.is_null() {
            let live = HEAP_LIVE.fetch_add(layout.size(), Ordering::Relaxed) + layout.size();
            HEAP_PEAK.fetch_max(live, Ordering::Relaxed);
        }
        pointer
    }

    unsafe fn realloc(&self, pointer: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        let new_pointer = unsafe { System.realloc(pointer, layout, new_size) };
        if !new_pointer.is_null() {
            if new_size >= layout.size() {
                let delta = new_size - layout.size();
                let live = HEAP_LIVE.fetch_add(delta, Ordering::Relaxed) + delta;
                HEAP_PEAK.fetch_max(live, Ordering::Relaxed);
            } else {
                HEAP_LIVE.fetch_sub(layout.size() - new_size, Ordering::Relaxed);
            }
        }
        new_pointer
    }
}

#[global_allocator]
static PHASE11F_GLOBAL_ALLOCATOR: Phase11fAllocator = Phase11fAllocator;

fn heap_live_bytes() -> u64 {
    HEAP_LIVE.load(Ordering::Relaxed) as u64
}

fn heap_peak_bytes() -> u64 {
    HEAP_PEAK.load(Ordering::Relaxed) as u64
}

// ---------------------------------------------------------------------------
// Environment, resident memory, process I/O and sampling.
// ---------------------------------------------------------------------------

fn data_root() -> PathBuf {
    match std::env::var_os("GENSYE_PHASE11F_DATA_ROOT") {
        Some(root) => PathBuf::from(root),
        None => std::env::temp_dir(),
    }
}

fn scratch_dir(tag: &str) -> PathBuf {
    let root = data_root();
    fs::create_dir_all(&root).expect("phase 11F data root");
    let stamp = SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("the clock is after the epoch")
        .as_nanos();
    let directory = root.join(format!(
        "gensye-phase11f-{tag}-{}-{stamp}",
        std::process::id()
    ));
    fs::create_dir_all(&directory).expect("a disposable benchmark directory");
    directory
}

fn scale_list(default: &[u64]) -> Vec<u64> {
    match std::env::var("GENSYE_PHASE11F_SCALES") {
        Ok(value) => value
            .split(',')
            .filter_map(|part| part.trim().parse().ok())
            .collect(),
        Err(_) => default.to_vec(),
    }
}

/// `VmRSS` in KiB, zero on platforms without procfs.
fn resident_kib() -> u64 {
    #[cfg(target_os = "linux")]
    {
        let status = fs::read_to_string("/proc/self/status").unwrap_or_default();
        status
            .lines()
            .find_map(|line| line.strip_prefix("VmRSS:"))
            .and_then(|value| value.split_whitespace().next())
            .and_then(|value| value.parse().ok())
            .unwrap_or(0)
    }
    #[cfg(not(target_os = "linux"))]
    {
        0
    }
}

/// `VmHWM` (high-water resident set) in KiB, zero without procfs.
fn rss_high_water_kib() -> u64 {
    #[cfg(target_os = "linux")]
    {
        let status = fs::read_to_string("/proc/self/status").unwrap_or_default();
        status
            .lines()
            .find_map(|line| line.strip_prefix("VmHWM:"))
            .and_then(|value| value.split_whitespace().next())
            .and_then(|value| value.parse().ok())
            .unwrap_or(0)
    }
    #[cfg(not(target_os = "linux"))]
    {
        0
    }
}

/// Bytes actually fetched from the storage device by this process.
fn process_read_bytes() -> u64 {
    #[cfg(target_os = "linux")]
    {
        let io = fs::read_to_string("/proc/self/io").unwrap_or_default();
        io.lines()
            .find_map(|line| line.strip_prefix("read_bytes:"))
            .and_then(|value| value.trim().parse().ok())
            .unwrap_or(0)
    }
    #[cfg(not(target_os = "linux"))]
    {
        0
    }
}

fn db_bytes(directory: &Path) -> u64 {
    fs::metadata(directory.join(DB_FILE))
        .map(|metadata| metadata.len())
        .unwrap_or(0)
}

/// Background resident-set sampler for operations long enough to have an
/// interior peak a single before/after read would miss.
struct RssSampler {
    stop: Arc<AtomicBool>,
    peak: Arc<AtomicU64>,
    handle: Option<std::thread::JoinHandle<()>>,
}

impl RssSampler {
    fn start(_interval_ms: u64) -> Self {
        let stop = Arc::new(AtomicBool::new(false));
        let peak = Arc::new(AtomicU64::new(resident_kib()));
        #[cfg(target_os = "linux")]
        let handle = {
            let stop = Arc::clone(&stop);
            let peak = Arc::clone(&peak);
            Some(std::thread::spawn(move || {
                while !stop.load(Ordering::Relaxed) {
                    peak.fetch_max(resident_kib(), Ordering::Relaxed);
                    std::thread::sleep(Duration::from_millis(_interval_ms));
                }
            }))
        };
        #[cfg(not(target_os = "linux"))]
        let handle = None;
        Self { stop, peak, handle }
    }

    fn finish(self) -> u64 {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(handle) = self.handle {
            let _ = handle.join();
        }
        self.peak.load(Ordering::Relaxed)
    }
}

// ---------------------------------------------------------------------------
// Statistics printing.
// ---------------------------------------------------------------------------

fn percentile_of(sorted: &[u128], fraction: f64) -> u128 {
    if sorted.is_empty() {
        return 0;
    }
    let index = ((sorted.len() - 1) as f64 * fraction).round() as usize;
    sorted[index]
}

fn print_latency(scope: &str, label: &str, samples: &[u128]) {
    let mut sorted = samples.to_vec();
    sorted.sort_unstable();
    let total: u128 = sorted.iter().sum();
    println!(
        "phase11f_latency scope={scope} label={label} n={} total_ms={:.3} min_us={} p50_us={} p90_us={} p95_us={} max_us={}",
        sorted.len(),
        total as f64 / 1_000.0,
        sorted.first().copied().unwrap_or(0),
        percentile_of(&sorted, 0.50),
        percentile_of(&sorted, 0.90),
        percentile_of(&sorted, 0.95),
        sorted.last().copied().unwrap_or(0),
    );
}

// ---------------------------------------------------------------------------
// Store table accounting (logical payload versus physical file).
// ---------------------------------------------------------------------------

#[derive(Debug, Default)]
struct TableRow {
    name: String,
    rows: u64,
    key_bytes: u64,
    value_bytes: u64,
}

fn account_str_table(
    read: &redb::ReadTransaction,
    name: &str,
    definition: TableDefinition<&str, &[u8]>,
) -> Option<TableRow> {
    match read.open_table(definition) {
        Ok(table) => {
            let mut row = TableRow {
                name: name.to_owned(),
                ..TableRow::default()
            };
            for entry in table.iter().expect("table iteration") {
                let (key, value) = entry.expect("table row");
                row.rows += 1;
                row.key_bytes += key.value().len() as u64;
                row.value_bytes += value.value().len() as u64;
            }
            Some(row)
        }
        Err(redb::TableError::TableDoesNotExist(_)) => None,
        Err(error) => panic!("table {name}: {error}"),
    }
}

fn account_u64_table(
    read: &redb::ReadTransaction,
    name: &str,
    definition: TableDefinition<u64, &[u8]>,
) -> Option<TableRow> {
    match read.open_table(definition) {
        Ok(table) => {
            let mut row = TableRow {
                name: name.to_owned(),
                ..TableRow::default()
            };
            for entry in table.iter().expect("table iteration") {
                let (key, value) = entry.expect("table row");
                let _ = key.value();
                row.rows += 1;
                row.key_bytes += 8;
                row.value_bytes += value.value().len() as u64;
            }
            Some(row)
        }
        Err(redb::TableError::TableDoesNotExist(_)) => None,
        Err(error) => panic!("table {name}: {error}"),
    }
}

fn print_table_accounting(directory: &Path, scope: &str) {
    let file_bytes = db_bytes(directory);
    let db = Database::open(directory.join(DB_FILE)).expect("accounting database open");
    let read = db.begin_read().expect("accounting read transaction");
    let mut rows = Vec::new();
    rows.extend(account_str_table(&read, "blocks", STORE_BLOCKS_TABLE));
    rows.extend(account_str_table(&read, "meta", STORE_META_TABLE));
    rows.extend(account_u64_table(&read, "active_chain", STORE_ACTIVE_TABLE));
    rows.extend(account_str_table(&read, "checkpoint_meta", META_TABLE));
    rows.extend(account_u64_table(&read, "checkpoint_utxos", UTXO_TABLE));
    rows.extend(account_u64_table(&read, "checkpoint_spent", SPENT_TABLE));
    rows.extend(account_u64_table(&read, "checkpoint_seen", SEEN_TABLE));
    rows.extend(account_u64_table(
        &read,
        "checkpoint_journal",
        JOURNAL_TABLE,
    ));
    drop(read);
    drop(db);
    let mut logical = 0_u64;
    for row in &rows {
        logical += row.key_bytes + row.value_bytes;
        println!(
            "phase11f_table scope={scope} table={} rows={} key_bytes={} value_bytes={}",
            row.name, row.rows, row.key_bytes, row.value_bytes
        );
    }
    println!(
        "phase11f_table scope={scope} logical_bytes={logical} file_bytes={file_bytes} file_minus_logical_bytes={}",
        file_bytes.saturating_sub(logical)
    );
}

// ---------------------------------------------------------------------------
// Workload drivers.
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Density {
    Low,
    Moderate,
    Churn,
}

impl Density {
    fn name(self) -> &'static str {
        match self {
            Self::Low => "low",
            Self::Moderate => "moderate",
            Self::Churn => "churn",
        }
    }
}

fn fixture_miner(index: u64) -> PublicKeyHash {
    let mut bytes = [0_u8; 20];
    bytes[..8].copy_from_slice(&index.to_le_bytes());
    bytes[8] = 0x5a;
    PublicKeyHash::from_bytes(bytes)
}

fn fixture_wallet(seed: u8, params: &NetworkParams) -> (Wallet, PublicKeyHash) {
    let mut bytes = [0_u8; 32];
    bytes[31] = seed;
    let key = KeyPair::from_secret_bytes(bytes).expect("the fixture key");
    let recipient =
        Address::from_public_key(params.address_prefix, &key.public_key()).public_key_hash();
    (Wallet::from_key_pair(params, key), recipient)
}

fn split_after_fee(total: u64, fee: u64) -> (u64, u64) {
    let available = total.checked_sub(fee).expect("the fee fits the inputs");
    (available / 2, available - available / 2)
}

/// One tracked spendable output.
#[derive(Clone, Debug)]
struct TrackedOutput {
    outpoint: OutPoint,
    output: TxOutput,
}

impl TrackedOutput {
    fn value(&self) -> u64 {
        self.output.value.as_base_units()
    }
}

/// Deterministic workload generator.
///
/// * Low: coinbase-only blocks.
/// * Moderate: one signed spend per block after the maturity window. Each
///   spend recycles a single "head" output and leaves a constant carry output
///   live, so live UTXOs, spent outpoints, and historical transaction ids all
///   grow by fixed amounts per block.
/// * Churn: four signed spends per block, each consuming two outputs created
///   by the previous block's pipeline and creating two replacements. The live
///   churn set stays constant while `spent_outpoints` grows by eight and
///   `seen_transaction_ids` by five per block.
struct WorkloadDriver {
    density: Density,
    params: NetworkParams,
    wallet: Wallet,
    recipient: PublicKeyHash,
    /// Moderate-density recycled head, primed from the height-1 coinbase.
    head: Option<TrackedOutput>,
    /// Churn pipeline: the outputs created by the previous block.
    pipeline: Vec<TrackedOutput>,
}

impl WorkloadDriver {
    fn new(density: Density, params: NetworkParams, seed: u8) -> Self {
        let (wallet, recipient) = fixture_wallet(seed, &params);
        Self {
            density,
            params,
            wallet,
            recipient,
            head: None,
            pipeline: Vec::new(),
        }
    }

    /// Captures the height-1 coinbase as the moderate head the first time the
    /// context is available.
    fn prime(&mut self, chain: &Blockchain) {
        if self.density == Density::Moderate && self.head.is_none() {
            let coinbase = &chain.blocks()[1].transactions[0];
            self.head = Some(TrackedOutput {
                outpoint: OutPoint {
                    txid: coinbase.txid(),
                    output_index: 0,
                },
                output: coinbase.outputs[0].clone(),
            });
        }
    }

    fn signed_transaction(&self, inputs: &[TrackedOutput], values: (u64, u64)) -> Transaction {
        let mut transaction = Transaction {
            version: crate::PROTOCOL_VERSION,
            inputs: inputs
                .iter()
                .map(|input| TxInput {
                    previous_output: Some(input.outpoint.clone()),
                    unlocking_data: Vec::new(),
                    sequence: u32::MAX,
                })
                .collect(),
            outputs: vec![
                TxOutput {
                    value: Amount::from_base_units(values.0),
                    recipient: self.recipient.as_bytes().to_vec(),
                },
                TxOutput {
                    value: Amount::from_base_units(values.1),
                    recipient: self.recipient.as_bytes().to_vec(),
                },
            ],
            lock_time: 0,
        };
        let previous_outputs: Vec<TxOutput> =
            inputs.iter().map(|input| input.output.clone()).collect();
        self.wallet
            .sign_transaction(&mut transaction, &previous_outputs, &self.params)
            .expect("the fixture wallet signs its own outputs");
        transaction
    }

    fn track_new_outputs(transaction: &Transaction) -> Vec<TrackedOutput> {
        let transaction_id = transaction.txid();
        transaction
            .outputs
            .iter()
            .enumerate()
            .map(|(index, output)| TrackedOutput {
                outpoint: OutPoint {
                    txid: transaction_id,
                    output_index: index as u32,
                },
                output: output.clone(),
            })
            .collect()
    }

    /// Transactions the next block should carry at `height`.
    fn next_transactions(&mut self, chain: &Blockchain, height: u64) -> Vec<Transaction> {
        match self.density {
            Density::Low => Vec::new(),
            Density::Moderate => self.next_moderate(height),
            Density::Churn => self.next_churn(chain, height),
        }
    }

    fn next_moderate(&mut self, height: u64) -> Vec<Transaction> {
        if height < 3 {
            return Vec::new();
        }
        let head = self.head.clone().expect("the moderate head is primed");
        let kept = head
            .value()
            .checked_sub(TEST_FEE_BASE_UNITS + MODERATE_CARRY_BASE_UNITS)
            .expect("the moderate head covers the fee and carry at every scale");
        let transaction = self.signed_transaction(
            std::slice::from_ref(&head),
            (kept, MODERATE_CARRY_BASE_UNITS),
        );
        let mut outputs = Self::track_new_outputs(&transaction);
        let _carry = outputs.pop().expect("two outputs");
        let next_head = outputs.pop().expect("two outputs");
        self.head = Some(next_head);
        vec![transaction]
    }

    fn next_churn(&mut self, chain: &Blockchain, height: u64) -> Vec<Transaction> {
        // One empty block past the bootstrap so every spent coinbase is inside
        // the maturity window at the bootstrap height.
        if height <= CHURN_BOOTSTRAP_BLOCKS + 1 {
            return Vec::new();
        }
        if self.pipeline.is_empty() {
            assert_eq!(
                height,
                CHURN_BOOTSTRAP_BLOCKS + 2,
                "the churn pipeline bootstraps exactly once"
            );
            let mut transactions = Vec::new();
            for pair in 0..CHURN_TRANSACTIONS_PER_BLOCK {
                let first_height = (pair * 2 + 1) as u64;
                let second_height = first_height + 1;
                let inputs: Vec<TrackedOutput> = [first_height, second_height]
                    .iter()
                    .map(|source| {
                        let coinbase = &chain.blocks()[*source as usize].transactions[0];
                        TrackedOutput {
                            outpoint: OutPoint {
                                txid: coinbase.txid(),
                                output_index: 0,
                            },
                            output: coinbase.outputs[0].clone(),
                        }
                    })
                    .collect();
                let total: u64 = inputs.iter().map(TrackedOutput::value).sum();
                let transaction =
                    self.signed_transaction(&inputs, split_after_fee(total, TEST_FEE_BASE_UNITS));
                self.pipeline.extend(Self::track_new_outputs(&transaction));
                transactions.push(transaction);
            }
            return transactions;
        }
        let previous = std::mem::take(&mut self.pipeline);
        assert_eq!(
            previous.len(),
            CHURN_TRANSACTIONS_PER_BLOCK * 2,
            "the churn pipeline is a fixed-width ring"
        );
        let mut transactions = Vec::new();
        for pair in 0..CHURN_TRANSACTIONS_PER_BLOCK {
            let inputs = vec![previous[pair * 2].clone(), previous[pair * 2 + 1].clone()];
            let total: u64 = inputs.iter().map(TrackedOutput::value).sum();
            let transaction =
                self.signed_transaction(&inputs, split_after_fee(total, TEST_FEE_BASE_UNITS));
            self.pipeline.extend(Self::track_new_outputs(&transaction));
            transactions.push(transaction);
        }
        transactions
    }
}

// ---------------------------------------------------------------------------
// Fixture construction and scale reporting.
// ---------------------------------------------------------------------------

fn devnet() -> NetworkParams {
    NetworkParams::devnet()
}

#[derive(Debug, Default)]
struct BuildStats {
    blocks: u64,
    coinbase_transactions: u64,
    regular_transactions: u64,
    inputs: u64,
    outputs: u64,
    encoded_bytes: u64,
    live_utxos: u64,
    spent_outpoints: u64,
    seen_transaction_ids: u64,
}

fn collect_stats(chain: &Blockchain) -> BuildStats {
    let mut stats = BuildStats {
        live_utxos: chain.utxos().len() as u64,
        spent_outpoints: chain.utxos().spent_outpoints().count() as u64,
        seen_transaction_ids: chain.utxos().seen_transaction_ids().count() as u64,
        ..BuildStats::default()
    };
    for block in chain.blocks() {
        stats.blocks += 1;
        stats.encoded_bytes += encode_block(block).len() as u64;
        for (index, transaction) in block.transactions.iter().enumerate() {
            if index == 0 {
                stats.coinbase_transactions += 1;
            } else {
                stats.regular_transactions += 1;
            }
            stats.inputs += transaction.inputs.len() as u64;
            stats.outputs += transaction.outputs.len() as u64;
        }
    }
    stats
}

/// Builds `blocks` DEVNET blocks of `density` into a fresh directory and
/// commits them through the production persistence path.
///
/// The commit stride batches durable commits during fixture construction; the
/// final database content is identical to committing every block, and the
/// per-block commit cost is measured separately by the post-scale samples.
fn build_workload(
    directory: &Path,
    density: Density,
    blocks: u64,
    commit_stride: u64,
) -> (ChainStore, Blockchain, BuildStats, u128, u64) {
    assert!(
        commit_stride >= 1,
        "the commit stride is at least one block"
    );
    let (store, mut chain, _side) =
        ChainStore::open_for_node(directory, devnet(), DevnetPolicy::default())
            .expect("a fresh disposable store");
    let mut driver = WorkloadDriver::new(density, devnet(), 1);
    let mut pending: Vec<Block> = Vec::new();
    reset_signature_verifications();
    let started = Instant::now();
    for height in 1..=blocks {
        let transactions = driver.next_transactions(&chain, height);
        let block = chain
            .mine_transactions_to(driver.recipient, transactions)
            .expect("a DEVNET fixture block must mine")
            .clone();
        if height == 1 {
            driver.prime(&chain);
        }
        pending.push(block);
        if pending.len() as u64 >= commit_stride {
            store
                .commit_chain(&chain, &pending)
                .expect("the durable commit must succeed");
            pending.clear();
        }
    }
    if !pending.is_empty() {
        store
            .commit_chain(&chain, &pending)
            .expect("the durable tail commit must succeed");
    }
    let build_ms = started.elapsed().as_millis();
    let signatures = signature_verifications();
    let stats = collect_stats(&chain);
    (store, chain, stats, build_ms, signatures)
}

fn print_scale_footprint(
    scope: &str,
    workload: &str,
    directory: &Path,
    chain: &Blockchain,
    stats: &BuildStats,
    build_ms: u128,
    build_sigs: u64,
) {
    println!(
        "phase11f_scale scope={scope} workload={workload} blocks={} height={} build_ms={build_ms} build_sigs={build_sigs} coinbase_txs={} regular_txs={} inputs={} outputs={} live_utxos={} spent_outpoints={} seen_transaction_ids={} chain_encoded_bytes={} db_bytes={} rss_kib={} hwm_kib={} heap_live_kib={} heap_peak_kib={}",
        stats.blocks,
        chain.height(),
        stats.coinbase_transactions,
        stats.regular_transactions,
        stats.inputs,
        stats.outputs,
        stats.live_utxos,
        stats.spent_outpoints,
        stats.seen_transaction_ids,
        stats.encoded_bytes,
        db_bytes(directory),
        resident_kib(),
        rss_high_water_kib(),
        heap_live_bytes() / 1024,
        heap_peak_bytes() / 1024,
    );
}

struct OpenReport {
    store: ChainStore,
    chain: Blockchain,
    side_blocks: Vec<Block>,
    elapsed_ms: u128,
    signatures: u64,
    peak_rss_kib: u64,
    read_bytes: u64,
}

/// Reopens the store through the node-open path with RSS and I/O sampling.
/// With no checkpoint rows present this is the full historical replay path;
/// with a checkpoint present this is the checkpoint-backed path.
fn timed_open_for_node(directory: &Path) -> OpenReport {
    reset_signature_verifications();
    let read_before = process_read_bytes();
    let sampler = RssSampler::start(2);
    let started = Instant::now();
    let (store, chain, side_blocks) =
        ChainStore::open_for_node(directory, devnet(), DevnetPolicy::default())
            .expect("the benchmark store must reopen");
    let elapsed = started.elapsed();
    let peak_rss_kib = sampler.finish().max(resident_kib());
    let signatures = signature_verifications();
    let read_bytes = process_read_bytes().saturating_sub(read_before);
    OpenReport {
        store,
        chain,
        side_blocks,
        elapsed_ms: elapsed.as_millis(),
        signatures,
        peak_rss_kib,
        read_bytes,
    }
}

fn print_restart(scope: &str, workload: &str, blocks: u64, arm: &str, report: &OpenReport) {
    println!(
        "phase11f_restart scope={scope} workload={workload} blocks={blocks} arm={arm} restart_ms={} signatures={} peak_rss_kib={} rss_after_kib={} read_bytes={} side_blocks={} heap_live_kib={}",
        report.elapsed_ms,
        report.signatures,
        report.peak_rss_kib,
        resident_kib(),
        report.read_bytes,
        report.side_blocks.len(),
        heap_live_bytes() / 1024,
    );
}

fn delete_checkpoint_tables(directory: &Path) {
    let db = Database::open(directory.join(DB_FILE)).expect("checkpoint deletion open");
    let write = db.begin_write().expect("checkpoint deletion write");
    write.delete_table(META_TABLE).expect("checkpoint meta");
    write.delete_table(UTXO_TABLE).expect("checkpoint utxos");
    write.delete_table(SPENT_TABLE).expect("checkpoint spent");
    write.delete_table(SEEN_TABLE).expect("checkpoint seen");
    write
        .delete_table(JOURNAL_TABLE)
        .expect("checkpoint journal");
    write.commit().expect("checkpoint deletion commit");
}

// ---------------------------------------------------------------------------
// Node-level helpers.
// ---------------------------------------------------------------------------

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .enable_all()
        .build()
        .expect("multi-thread runtime")
}

async fn start_on(directory: &Path, mining: bool, checkpoint_interval: u64) -> NodeHandle {
    let policy = DevnetPolicy {
        checkpoint_interval,
        ..DevnetPolicy::default()
    };
    start_node(NodeConfig {
        p2p_listen: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        peers: Vec::new(),
        params: devnet(),
        policy,
        node_id: Some(11_611),
        data_dir: Some(directory.to_path_buf()),
        mining_enabled: mining,
        ..NodeConfig::default()
    })
    .await
    .expect("a disposable DEVNET node must start")
}

async fn accept(node: &NodeHandle, block: Block) -> BlockOutcome {
    process_incoming_block(&node.inner, block, Some(current_unix_time_secs()))
        .await
        .expect("a valid DEVNET block must be accepted")
}

async fn node_tip_candidate(
    node: &NodeHandle,
    recipient: PublicKeyHash,
    transactions: Vec<Transaction>,
) -> Block {
    let state = node.inner.state.lock().await;
    let mut block = state
        .chain
        .prepare_mining_block(recipient, transactions)
        .expect("candidate construction");
    drop(state);
    block.mine().expect("DEVNET target search");
    block
}

async fn branch_base(node: &NodeHandle, ancestor_height: u64) -> Blockchain {
    let (params, prefix) = {
        let state = node.inner.state.lock().await;
        assert!(ancestor_height <= state.chain.height());
        (
            state.chain.params().clone(),
            state.chain.blocks()[..=ancestor_height as usize].to_vec(),
        )
    };
    Blockchain::validated_from_blocks(params, prefix).expect("the active prefix must validate")
}

fn mine_tip(chain: &mut Blockchain, recipient: PublicKeyHash) -> Block {
    chain
        .mine_pending_to(recipient)
        .expect("a DEVNET block must mine")
        .clone()
}

fn mine_branch(base: &Blockchain, count: usize, seed: u64) -> Vec<Block> {
    let mut chain = base.clone();
    let mut blocks = Vec::with_capacity(count);
    for _ in 0..count {
        blocks.push(mine_tip(&mut chain, fixture_miner(seed)));
    }
    blocks
}

/// A block whose parent is unknown to any fixture: used for orphan-retention
/// bounds. Mined so the node's structural and proof-of-work checks pass.
fn disconnected_block(template: &Block, index: u64) -> Block {
    let mut block = template.clone();
    let mut parent = [0_u8; 32];
    parent[..8].copy_from_slice(&index.to_le_bytes());
    parent[8..16].copy_from_slice(b"orphan!!");
    block.header.previous_block_hash = Hash256::from_bytes(parent);
    block.header.nonce = 0;
    block.mine().expect("orphan search");
    block
}

/// The oldest matured unspent coinbase outputs owned by `owner`.
fn spendable_coinbases(
    chain: &Blockchain,
    owner: PublicKeyHash,
    count: usize,
) -> Vec<TrackedOutput> {
    let mut found = Vec::new();
    let mut height = chain.height().saturating_sub(2);
    while height >= 1 && found.len() < count {
        let coinbase = &chain.blocks()[height as usize].transactions[0];
        let outpoint = OutPoint {
            txid: coinbase.txid(),
            output_index: 0,
        };
        if let Some(entry) = chain.utxos().get(&outpoint)
            && entry.output.recipient.as_slice() == owner.as_bytes()
        {
            found.push(TrackedOutput {
                outpoint,
                output: entry.output.clone(),
            });
        }
        height -= 1;
    }
    found
}

fn spend_tracked(
    wallet: &Wallet,
    tracked: &TrackedOutput,
    fee: u64,
    params: &NetworkParams,
) -> Transaction {
    let mut transaction = Transaction {
        version: crate::PROTOCOL_VERSION,
        inputs: vec![TxInput {
            previous_output: Some(tracked.outpoint.clone()),
            unlocking_data: Vec::new(),
            sequence: u32::MAX,
        }],
        outputs: vec![TxOutput {
            value: tracked
                .output
                .value
                .checked_sub(Amount::from_base_units(fee))
                .expect("the fixture fee fits the coinbase"),
            recipient: tracked.output.recipient.clone(),
        }],
        lock_time: 0,
    };
    wallet
        .sign_transaction(
            &mut transaction,
            std::slice::from_ref(&tracked.output),
            params,
        )
        .expect("the fixture wallet signs its own output");
    transaction
}

#[derive(Clone, Copy, Debug, Default)]
struct NodeFootprint {
    rss_kib: u64,
    db_bytes: u64,
    height: u64,
    chain_blocks: usize,
    chain_encoded_bytes: usize,
    side_blocks: usize,
    side_encoded_bytes: usize,
    orphan_blocks: usize,
    orphan_bytes: usize,
    utxo_entries: usize,
    spent_entries: usize,
    seen_entries: usize,
    mempool_count: usize,
}

async fn node_footprint(node: &NodeHandle, directory: &Path) -> NodeFootprint {
    let state = node.inner.state.lock().await;
    let mut footprint = NodeFootprint {
        rss_kib: resident_kib(),
        db_bytes: db_bytes(directory),
        height: state.chain.height(),
        chain_blocks: state.chain.blocks().len(),
        side_blocks: state.block_index.len(),
        orphan_blocks: state.orphans.len(),
        orphan_bytes: state.orphans.total_bytes(),
        utxo_entries: state.chain.utxos().len(),
        spent_entries: state.chain.utxos().spent_outpoints().count(),
        seen_entries: state.chain.utxos().seen_transaction_ids().count(),
        mempool_count: state.mempool.len(),
        ..NodeFootprint::default()
    };
    for block in state.chain.blocks() {
        footprint.chain_encoded_bytes += encode_block(block).len();
    }
    // Side bodies are durable in a store-backed fixture; the footprint reports
    // their membership count and the database size separately.
    footprint.side_encoded_bytes = 0;
    footprint
}

async fn print_node_footprint(scope: &str, tag: &str, node: &NodeHandle, directory: &Path) {
    let footprint = node_footprint(node, directory).await;
    println!(
        "phase11f_node_footprint scope={scope} tag={tag} rss_kib={} db_bytes={} height={} chain_blocks={} chain_encoded_bytes={} side_blocks={} side_encoded_bytes={} orphan_blocks={} orphan_bytes={} utxo_entries={} spent_entries={} seen_entries={} mempool_count={} heap_live_kib={}",
        footprint.rss_kib,
        footprint.db_bytes,
        footprint.height,
        footprint.chain_blocks,
        footprint.chain_encoded_bytes,
        footprint.side_blocks,
        footprint.side_encoded_bytes,
        footprint.orphan_blocks,
        footprint.orphan_bytes,
        footprint.utxo_entries,
        footprint.spent_entries,
        footprint.seen_entries,
        footprint.mempool_count,
        heap_live_bytes() / 1024,
    );
}

// ---------------------------------------------------------------------------
// Microbenchmarks: container and owner-structure costs.
// ---------------------------------------------------------------------------

fn splitmix64(state: &mut u64) -> u64 {
    *state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
    let mut value = *state;
    value = (value ^ (value >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    value = (value ^ (value >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    value ^ (value >> 31)
}

fn pseudo_hash(seed: u64) -> Hash256 {
    let mut state = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ 0xD1B5_4A32_D192_ED03;
    let mut bytes = [0_u8; 32];
    for chunk in bytes.chunks_mut(8) {
        chunk.copy_from_slice(&splitmix64(&mut state).to_le_bytes());
    }
    Hash256::from_bytes(bytes)
}

/// A block whose parent is altered without a proof-of-work search: used only
/// for the retention-structure microbenchmark, which never validates.
fn altered_block(template: &Block, index: u64) -> Block {
    let mut block = template.clone();
    let mut parent = [0_u8; 32];
    parent[..8].copy_from_slice(&index.to_le_bytes());
    parent[8..16].copy_from_slice(b"orphan!!");
    block.header.previous_block_hash = Hash256::from_bytes(parent);
    block
}

#[test]
#[ignore = "Phase 11F opt-in structure-cost microbenchmark; run explicitly"]
fn phase11f_structure_costs() {
    println!(
        "phase11f_structure_start rss_kib={} heap_live_bytes={}",
        resident_kib(),
        heap_live_bytes()
    );

    // (0) Static structure sizes: struct layout, not heap ownership. These
    // matter for embedded-value maps (BTreeMap nodes store keys and values
    // inline), so they are reported separately from allocator-visible bytes.
    println!(
        "phase11f_sizeof Block={} BlockHeader={} Transaction={} TxInput={} TxOutput={} OutPoint={} UtxoEntry={} Hash256={} Amount={}",
        std::mem::size_of::<Block>(),
        std::mem::size_of::<crate::block::BlockHeader>(),
        std::mem::size_of::<Transaction>(),
        std::mem::size_of::<TxInput>(),
        std::mem::size_of::<TxOutput>(),
        std::mem::size_of::<OutPoint>(),
        std::mem::size_of::<crate::utxo::UtxoEntry>(),
        std::mem::size_of::<Hash256>(),
        std::mem::size_of::<Amount>(),
    );

    // (1) BTreeSet<Hash256>: the historical transaction-id membership set.
    for entries in [50_000_usize, 250_000] {
        let before = heap_live_bytes();
        let mut set = BTreeSet::new();
        for index in 0..entries {
            set.insert(pseudo_hash(index as u64));
        }
        assert_eq!(set.len(), entries);
        let bytes = heap_live_bytes() - before;
        println!(
            "phase11f_structure kind=btreeset_hash256 entries={entries} heap_bytes={bytes} bytes_per_entry={:.2}",
            bytes as f64 / entries as f64
        );
        drop(set);
    }

    // (2) BTreeSet<OutPoint>: the spent-outpoint membership set.
    for entries in [50_000_usize, 250_000] {
        let before = heap_live_bytes();
        let mut set = BTreeSet::new();
        for index in 0..entries {
            set.insert(OutPoint {
                txid: pseudo_hash(index as u64),
                output_index: (index % 4) as u32,
            });
        }
        assert_eq!(set.len(), entries);
        let bytes = heap_live_bytes() - before;
        println!(
            "phase11f_structure kind=btreeset_outpoint entries={entries} heap_bytes={bytes} bytes_per_entry={:.2}",
            bytes as f64 / entries as f64
        );
        drop(set);
    }

    // (3) BTreeMap<OutPoint, UtxoEntry>: the live UTXO set.
    for entries in [25_000_usize, 150_000] {
        let before = heap_live_bytes();
        let mut map = BTreeMap::new();
        for index in 0..entries {
            map.insert(
                OutPoint {
                    txid: pseudo_hash(index as u64),
                    output_index: 0,
                },
                crate::utxo::UtxoEntry {
                    output: TxOutput {
                        value: Amount::from_base_units(5_000_000_000),
                        recipient: vec![(index % 251) as u8; 20],
                    },
                    is_coinbase: true,
                    block_height: index as u64,
                },
            );
        }
        assert_eq!(map.len(), entries);
        let bytes = heap_live_bytes() - before;
        println!(
            "phase11f_structure kind=btreemap_utxo entries={entries} heap_bytes={bytes} bytes_per_entry={:.2}",
            bytes as f64 / entries as f64
        );
        drop(map);
    }

    // (4) Retained active blocks in a real moderate chain.
    let params = devnet();
    let before_chain = heap_live_bytes();
    let mut chain = Blockchain::new(params.clone());
    let mut driver = WorkloadDriver::new(Density::Moderate, params.clone(), 1);
    for height in 1..=2_000_u64 {
        let transactions = driver.next_transactions(&chain, height);
        chain
            .mine_transactions_to(driver.recipient, transactions)
            .expect("an in-memory fixture block must mine");
        if height == 1 {
            driver.prime(&chain);
        }
    }
    let chain_bytes = heap_live_bytes() - before_chain;
    let stats = collect_stats(&chain);
    println!(
        "phase11f_structure kind=retained_chain blocks={} heap_bytes={chain_bytes} encoded_bytes={} heap_per_block={:.2} encoded_per_block={:.2} encoded_over_heap={:.3}",
        stats.blocks,
        stats.encoded_bytes,
        chain_bytes as f64 / stats.blocks as f64,
        stats.encoded_bytes as f64 / stats.blocks as f64,
        stats.encoded_bytes as f64 / chain_bytes as f64,
    );

    // (5) Active-chain index (per-hash and per-transaction locations).
    let before_index = heap_live_bytes();
    let index = ActiveChainIndex::rebuild(chain.blocks());
    let index_bytes = heap_live_bytes() - before_index;
    let transactions: usize = chain
        .blocks()
        .iter()
        .map(|block| block.transactions.len())
        .sum();
    println!(
        "phase11f_structure kind=active_chain_index blocks={} transactions={transactions} heap_bytes={index_bytes} bytes_per_block={:.2} bytes_per_transaction={:.2}",
        chain.blocks().len(),
        index_bytes as f64 / chain.blocks().len() as f64,
        index_bytes as f64 / transactions as f64,
    );
    drop(index);

    // (6) Mempool entries: distinct matured coinbase spends evaluated at the
    // next block height (2,001), so coinbases up to height 1,999 qualify. The
    // fixture fills the pool exactly to its entry capacity, whose limit rejects
    // same-priority candidates rather than displacing them.
    let policy = DevnetPolicy::default();
    let capacity = policy.max_mempool_transactions;
    let (wallet, owner) = fixture_wallet(1, &params);
    let mut spends = Vec::new();
    for height in 2..2 + capacity as u64 {
        let coinbase = &chain.blocks()[height as usize].transactions[0];
        assert_eq!(
            coinbase.outputs[0].recipient.as_slice(),
            owner.as_bytes(),
            "the fixture mines every coinbase to the owner"
        );
        let tracked = TrackedOutput {
            outpoint: OutPoint {
                txid: coinbase.txid(),
                output_index: 0,
            },
            output: coinbase.outputs[0].clone(),
        };
        spends.push(spend_tracked(
            &wallet,
            &tracked,
            TEST_FEE_BASE_UNITS,
            &params,
        ));
    }
    let mut mempool = Mempool::new();
    let before_mempool = heap_live_bytes();
    for transaction in spends.drain(..) {
        mempool
            .admit(transaction, &chain, &policy)
            .expect("the mempool admits the fixture spends");
    }
    assert_eq!(
        mempool.len(),
        capacity,
        "the pool fills to its entry capacity"
    );
    let mempool_bytes = heap_live_bytes() - before_mempool;
    println!(
        "phase11f_structure kind=mempool entries={} heap_bytes={mempool_bytes} bytes_per_entry={:.2} reported_total_bytes={}",
        mempool.len(),
        mempool_bytes as f64 / mempool.len() as f64,
        mempool.total_bytes(),
    );
    drop(mempool);

    // (7) Orphan retention structure at its bounded capacity.
    let mut pool = OrphanPool::default();
    let template = chain.blocks()[1].clone();
    let before_pool = heap_live_bytes();
    for index in 0..500_u64 {
        let block = altered_block(&template, index);
        let encoded = encode_block(&block).len();
        let hash = block.hash();
        pool.insert(hash, block, encoded, None, &policy);
    }
    let pool_bytes = heap_live_bytes() - before_pool;
    println!(
        "phase11f_structure kind=orphan_pool retained={} bound_blocks={} heap_bytes={pool_bytes} bytes_per_retained={:.2} reported_total_bytes={}",
        pool.len(),
        policy.max_orphan_blocks,
        pool_bytes as f64 / pool.len().max(1) as f64,
        pool.total_bytes(),
    );
    drop(pool);

    println!(
        "phase11f_structure_end rss_kib={} hwm_kib={} heap_live_bytes={} heap_peak_bytes={}",
        resident_kib(),
        rss_high_water_kib(),
        heap_live_bytes(),
        heap_peak_bytes()
    );
}

// ---------------------------------------------------------------------------
// Scale cases: build, footprint, acceptance samples, restart arms, accounting.
// ---------------------------------------------------------------------------

fn run_scale(density: Density, blocks: u64) {
    let scope = format!("{}-{blocks}", density.name());
    let directory = scratch_dir(&format!("scale-{scope}"));
    let stride = if blocks >= 10_000 { 50 } else { 25 };
    println!(
        "phase11f_case scope={scope} workload={} blocks={blocks} commit_stride={stride}",
        density.name()
    );
    let (store, mut chain, stats, build_ms, build_sigs) =
        build_workload(&directory, density, blocks, stride);
    print_scale_footprint(
        "scale",
        density.name(),
        &directory,
        &chain,
        &stats,
        build_ms,
        build_sigs,
    );

    // Post-scale per-block samples on the live store: proof-of-work search,
    // in-memory validation plus application, and the durable commit step are
    // timed separately so none of them hides the others.
    let mut mine = Vec::new();
    let mut accept = Vec::new();
    let mut commit = Vec::new();
    for index in 0..20_u64 {
        let recipient = fixture_miner(0xa0 + index);
        let mut candidate = chain
            .prepare_mining_block(recipient, Vec::new())
            .expect("candidate construction");
        let started = Instant::now();
        candidate.mine().expect("DEVNET target search");
        mine.push(started.elapsed().as_micros());
        let started = Instant::now();
        chain
            .add_block(candidate.clone())
            .expect("the extension must validate");
        accept.push(started.elapsed().as_micros());
        let started = Instant::now();
        store
            .commit_chain(&chain, std::slice::from_ref(&candidate))
            .expect("the durable commit must succeed");
        commit.push(started.elapsed().as_micros());
    }
    print_latency(&scope, "mine_single_block", &mine);
    print_latency(&scope, "in_memory_accept_single_block", &accept);
    print_latency(&scope, "durable_commit_single_block", &commit);

    let expected_height = chain.height();
    let expected_tip = chain.tip().hash();
    let expected_utxos = chain.utxos().len() as u64;
    let expected_spent = chain.utxos().spent_outpoints().count() as u64;
    let expected_seen = chain.utxos().seen_transaction_ids().count() as u64;
    drop(store);
    drop(chain);

    // Arm 1: no checkpoint yet, so this is the full historical replay.
    let full = timed_open_for_node(&directory);
    assert_eq!(full.chain.height(), expected_height);
    assert_eq!(full.chain.tip().hash(), expected_tip);
    assert_eq!(full.chain.utxos().len() as u64, expected_utxos);
    assert_eq!(
        full.chain.utxos().spent_outpoints().count() as u64,
        expected_spent
    );
    assert_eq!(
        full.chain.utxos().seen_transaction_ids().count() as u64,
        expected_seen
    );
    print_restart("scale", density.name(), blocks, "full_replay", &full);

    // Publish one checkpoint image at the live tip.
    let started = Instant::now();
    full.store
        .write_checkpoint_for_chain(&full.chain)
        .expect("checkpoint publication");
    let publish_ms = started.elapsed().as_millis();
    let image_bytes = full
        .store
        .checkpoint_image_bytes()
        .expect("checkpoint image size");
    println!(
        "phase11f_checkpoint scope={scope} workload={} height={} publish_ms={publish_ms} image_bytes={image_bytes} db_bytes={} rss_kib={}",
        density.name(),
        full.chain.height(),
        db_bytes(&directory),
        resident_kib(),
    );
    drop(full);

    // Arm 2: checkpoint-backed restart of the same directory.
    let checkpoint = timed_open_for_node(&directory);
    assert_eq!(checkpoint.chain.height(), expected_height);
    assert_eq!(checkpoint.chain.tip().hash(), expected_tip);
    assert_eq!(checkpoint.chain.utxos().len() as u64, expected_utxos);
    assert_eq!(
        checkpoint.chain.utxos().spent_outpoints().count() as u64,
        expected_spent
    );
    assert_eq!(
        checkpoint.chain.utxos().seen_transaction_ids().count() as u64,
        expected_seen
    );
    print_restart("scale", density.name(), blocks, "checkpoint", &checkpoint);
    drop(checkpoint);

    print_table_accounting(&directory, &scope);
    fs::remove_dir_all(&directory).expect("disposable database cleanup");
    println!("phase11f_case_end scope={scope} status=ok");
}

#[test]
#[ignore = "Phase 11F opt-in DEVNET resource-scaling fixture; run explicitly"]
fn phase11f_scale_low_density() {
    for blocks in scale_list(&[1_000, 5_000, 10_000, 25_000, 50_000]) {
        run_scale(Density::Low, blocks);
    }
}

#[test]
#[ignore = "Phase 11F opt-in DEVNET resource-scaling fixture; run explicitly"]
fn phase11f_scale_moderate_density() {
    for blocks in scale_list(&[1_000, 5_000, 10_000, 25_000]) {
        run_scale(Density::Moderate, blocks);
    }
}

#[test]
#[ignore = "Phase 11F opt-in DEVNET resource-scaling fixture; run explicitly"]
fn phase11f_scale_high_churn() {
    for blocks in scale_list(&[1_000, 5_000, 10_000, 25_000]) {
        run_scale(Density::Churn, blocks);
    }
}

// ---------------------------------------------------------------------------
// Restart matrix: replay, checkpoint, node startup, and fallback paths.
// ---------------------------------------------------------------------------

fn run_restart_case(density: Density, blocks: u64) {
    let scope = format!("restart-{}-{blocks}", density.name());
    let directory = scratch_dir(&scope);
    let (store, chain, stats, build_ms, build_sigs) =
        build_workload(&directory, density, blocks, 50);
    print_scale_footprint(
        "restart_matrix",
        density.name(),
        &directory,
        &chain,
        &stats,
        build_ms,
        build_sigs,
    );
    let expected_height = chain.height();
    let expected_tip = chain.tip().hash();
    let expected_utxos = chain.utxos().len() as u64;
    let expected_spent = chain.utxos().spent_outpoints().count() as u64;
    let expected_seen = chain.utxos().seen_transaction_ids().count() as u64;
    drop(store);
    drop(chain);

    // Arm 1: plain full replay (no checkpoint rows yet).
    let full = timed_open_for_node(&directory);
    assert_eq!(full.chain.tip().hash(), expected_tip);
    print_restart(
        "restart_matrix",
        density.name(),
        blocks,
        "full_replay",
        &full,
    );
    drop(full);

    // Arm 2: full node startup on the replay path, including the active index
    // rebuild, measured with a resident-set sampler.
    let sampler = RssSampler::start(2);
    let started = Instant::now();
    let runtime = runtime();
    let node = runtime.block_on(start_on(&directory, false, 0));
    let node_replay_ms = started.elapsed().as_millis();
    let node_peak = sampler.finish();
    let snapshot = runtime.block_on(node.snapshot());
    assert_eq!(snapshot.height, expected_height);
    assert_eq!(snapshot.best_hash, expected_tip);
    println!(
        "phase11f_restart scope={scope} workload={} blocks={blocks} arm=node_full_replay restart_ms={node_replay_ms} peak_rss_kib={node_peak} rss_after_kib={} heap_live_kib={}",
        density.name(),
        resident_kib(),
        heap_live_bytes() / 1024,
    );
    runtime.block_on(print_node_footprint(
        &scope,
        "node_full_replay",
        &node,
        &directory,
    ));
    runtime.block_on(node.shutdown_and_wait());
    drop(node);

    // Publish the tip checkpoint through the production publication path.
    let publisher = timed_open_for_node(&directory);
    let started = Instant::now();
    publisher
        .store
        .write_checkpoint_for_chain(&publisher.chain)
        .expect("checkpoint publication");
    let publish_ms = started.elapsed().as_millis();
    let image_bytes = publisher
        .store
        .checkpoint_image_bytes()
        .expect("checkpoint image size");
    println!(
        "phase11f_checkpoint scope={scope} workload={} height={} publish_ms={publish_ms} image_bytes={image_bytes} db_bytes={}",
        density.name(),
        expected_height,
        db_bytes(&directory),
    );
    drop(publisher);

    // Arm 3: checkpoint-backed restart.
    let checkpoint = timed_open_for_node(&directory);
    assert_eq!(checkpoint.chain.tip().hash(), expected_tip);
    assert_eq!(checkpoint.chain.utxos().len() as u64, expected_utxos);
    assert_eq!(
        checkpoint.chain.utxos().spent_outpoints().count() as u64,
        expected_spent
    );
    assert_eq!(
        checkpoint.chain.utxos().seen_transaction_ids().count() as u64,
        expected_seen
    );
    print_restart(
        "restart_matrix",
        density.name(),
        blocks,
        "checkpoint",
        &checkpoint,
    );

    // Checkpoint decode in isolation (no chain assembly, no index rebuild).
    let started = Instant::now();
    let decoded = checkpoint
        .store
        .read_checkpoint()
        .expect("the checkpoint must decode");
    let decode_ms = started.elapsed().as_millis();
    assert!(decoded.is_some(), "the checkpoint exists after publication");
    println!(
        "phase11f_checkpoint_decode scope={scope} workload={} blocks={blocks} decode_ms={decode_ms} image_bytes={}",
        density.name(),
        checkpoint
            .store
            .checkpoint_image_bytes()
            .expect("checkpoint image size"),
    );
    drop(decoded);
    drop(checkpoint);

    // Arm 4: node startup on the checkpoint path.
    let sampler = RssSampler::start(2);
    let started = Instant::now();
    let node = runtime.block_on(start_on(&directory, false, 0));
    let node_checkpoint_ms = started.elapsed().as_millis();
    let node_peak = sampler.finish();
    let snapshot = runtime.block_on(node.snapshot());
    assert_eq!(snapshot.height, expected_height);
    assert_eq!(snapshot.best_hash, expected_tip);
    println!(
        "phase11f_restart scope={scope} workload={} blocks={blocks} arm=node_checkpoint restart_ms={node_checkpoint_ms} peak_rss_kib={node_peak} rss_after_kib={} heap_live_kib={}",
        density.name(),
        resident_kib(),
        heap_live_bytes() / 1024,
    );
    runtime.block_on(print_node_footprint(
        &scope,
        "node_checkpoint",
        &node,
        &directory,
    ));
    runtime.block_on(node.shutdown_and_wait());
    drop(node);

    // Arm 5: the fallback contract. Deleting the checkpoint rows must return
    // the same state through the proven full-replay path.
    delete_checkpoint_tables(&directory);
    let fallback = timed_open_for_node(&directory);
    assert_eq!(fallback.chain.tip().hash(), expected_tip);
    assert_eq!(fallback.chain.utxos().len() as u64, expected_utxos);
    print_restart(
        "restart_matrix",
        density.name(),
        blocks,
        "fallback_after_delete",
        &fallback,
    );
    drop(fallback);

    print_table_accounting(&directory, &scope);
    fs::remove_dir_all(&directory).expect("disposable database cleanup");
    println!("phase11f_case_end scope={scope} status=ok");
}

#[test]
#[ignore = "Phase 11F opt-in DEVNET restart matrix; run explicitly"]
fn phase11f_restart_moderate() {
    for blocks in scale_list(&[10_000, 25_000]) {
        run_restart_case(Density::Moderate, blocks);
    }
}

#[test]
#[ignore = "Phase 11F opt-in DEVNET restart matrix; run explicitly"]
fn phase11f_restart_churn() {
    for blocks in scale_list(&[25_000]) {
        run_restart_case(Density::Churn, blocks);
    }
}

// ---------------------------------------------------------------------------
// Acceptance CPU: production node paths at scale.
// ---------------------------------------------------------------------------

fn run_acceptance_case(blocks: u64) {
    let scope = format!("acceptance-{blocks}");
    let directory = scratch_dir(&scope);
    let (store, chain, stats, build_ms, build_sigs) =
        build_workload(&directory, Density::Moderate, blocks, 50);
    print_scale_footprint(
        "acceptance",
        "moderate",
        &directory,
        &chain,
        &stats,
        build_ms,
        build_sigs,
    );
    drop(store);
    drop(chain);

    let runtime = runtime();
    runtime.block_on(async {
        let node = start_on(&directory, true, 0).await;
        assert_eq!(node.snapshot().await.height, blocks);

        // (1) Ordinary peer tip extensions: candidate construction, proof of
        // work search, and the acceptance call are separated.
        let mut prepare = Vec::new();
        let mut mine = Vec::new();
        let mut extension = Vec::new();
        for index in 0..100_u64 {
            let state = node.inner.state.lock().await;
            let started = Instant::now();
            let mut candidate = state
                .chain
                .prepare_mining_block(fixture_miner(0xb0 + index), Vec::new())
                .expect("candidate construction");
            prepare.push(started.elapsed().as_micros());
            drop(state);
            let started = Instant::now();
            candidate.mine().expect("DEVNET target search");
            mine.push(started.elapsed().as_micros());
            let started = Instant::now();
            let outcome = accept(&node, candidate).await;
            extension.push(started.elapsed().as_micros());
            assert_eq!(outcome.accepted.len(), 1);
        }
        print_latency(&scope, "tip_candidate_prepare", &prepare);
        print_latency(&scope, "tip_candidate_mine", &mine);
        print_latency(&scope, "peer_tip_extension", &extension);

        // (2) Transaction-bearing blocks: local submission through the
        // production mempool path, then local mining and installation.
        let params = devnet();
        let (wallet, owner) = fixture_wallet(1, &params);
        let mut submit = Vec::new();
        let mut mined = Vec::new();
        for _ in 0..20_u64 {
            let sources = {
                let state = node.inner.state.lock().await;
                spendable_coinbases(&state.chain, owner, 4)
            };
            assert_eq!(sources.len(), 4, "four matured coinbases stay available");
            for tracked in sources {
                let transaction = spend_tracked(&wallet, &tracked, TEST_FEE_BASE_UNITS, &params);
                let started = Instant::now();
                node.submit_transaction(transaction)
                    .await
                    .expect("the mempool admits the fixture spend");
                submit.push(started.elapsed().as_micros());
            }
            let started = Instant::now();
            node.mine(1, owner)
                .await
                .expect("local mining installs the block");
            mined.push(started.elapsed().as_micros());
        }
        print_latency(&scope, "submit_transaction", &submit);
        print_latency(&scope, "local_mine_with_transactions", &mined);
        let snapshot = node.snapshot().await;
        println!(
            "phase11f_acceptance scope={scope} blocks={blocks} height={} mempool_count={} mempool_bytes={}",
            snapshot.height, snapshot.mempool_count, snapshot.mempool_bytes,
        );

        // (3) Shallow reorganizations: detach three, attach four.
        let mut cycles = Vec::new();
        for cycle in 0..10_u64 {
            let current = node.snapshot().await.height;
            let base = branch_base(&node, current - 3).await;
            let blocks = mine_branch(&base, 4, 0xc0 + cycle);
            let started = Instant::now();
            let mut reorganized = false;
            for block in blocks {
                let outcome = accept(&node, block).await;
                reorganized |= outcome.reorganized;
            }
            cycles.push(started.elapsed().as_micros());
            assert!(reorganized, "four blocks must beat three");
        }
        print_latency(&scope, "shallow_reorg_cycle", &cycles);
        print_node_footprint(&scope, "final", &node, &directory).await;
        node.shutdown_and_wait().await;
    });

    print_table_accounting(&directory, &scope);
    fs::remove_dir_all(&directory).expect("disposable database cleanup");
    println!("phase11f_case_end scope={scope} status=ok");
}

#[test]
#[ignore = "Phase 11F opt-in DEVNET acceptance-cost fixture; run explicitly"]
fn phase11f_acceptance_cpu() {
    for blocks in scale_list(&[10_000, 25_000]) {
        run_acceptance_case(blocks);
    }
}

// ---------------------------------------------------------------------------
// Side-branch economics and retention.
// ---------------------------------------------------------------------------

fn run_side_branch_case(blocks: u64) {
    let scope = format!("side-branch-{blocks}");
    let directory = scratch_dir(&scope);
    let (store, chain, stats, build_ms, build_sigs) =
        build_workload(&directory, Density::Moderate, blocks, 50);
    print_scale_footprint(
        "side_branch",
        "moderate",
        &directory,
        &chain,
        &stats,
        build_ms,
        build_sigs,
    );
    drop(store);
    drop(chain);

    let runtime = runtime();
    runtime.block_on(async {
        let node = start_on(&directory, false, 0).await;
        assert_eq!(node.snapshot().await.height, blocks);
        print_node_footprint("side_branch", "startup", &node, &directory).await;

        // (1) Repeated five-block losing forks off a fixed ancestor: the
        // retention cost of many small side branches.
        let ancestor = blocks - 8;
        let base = branch_base(&node, ancestor).await;
        assert_eq!(base.height(), ancestor);
        let mut admitted = 0_usize;
        let mut retention = Vec::new();
        for target in [100_usize, 1_000, 2_000] {
            while admitted < target {
                let fork = mine_branch(&base, 5, 0x1000 + admitted as u64);
                for block in fork {
                    let started = Instant::now();
                    let outcome = accept(&node, block).await;
                    retention.push(started.elapsed().as_micros());
                    assert_eq!(outcome.accepted.len(), 1);
                    assert!(!outcome.reorganized, "a short fork must never win");
                    admitted += 1;
                }
            }
            print_latency(&scope, &format!("retention_cumulative_{target}"), &retention);
            print_node_footprint(&scope, &format!("retained_{target}"), &node, &directory).await;
        }

        // (2) The journal boundary: a three-block fork inside the reversible
        // journal versus one whose fork point is 65 blocks deep.
        for (label, offset) in [("journal_covered_60", 60_u64), ("beyond_journal_65", 65_u64)] {
            let current = node.snapshot().await.height;
            let base = branch_base(&node, current - offset).await;
            let fork = mine_branch(&base, 3, 0xd0 + offset);
            node.reset_validation_cost();
            let mut admission = Vec::new();
            for block in fork {
                let started = Instant::now();
                let outcome = accept(&node, block).await;
                admission.push(started.elapsed().as_micros());
                assert_eq!(outcome.accepted.len(), 1);
                assert!(!outcome.reorganized);
            }
            let cost = node.validation_cost();
            println!(
                "phase11f_side_branch_boundary scope={scope} label={label} offset={offset} first_us={} total_us={} copied_history_blocks={} copied_utxo_entries={} validation_ms={} install_ms={}",
                admission[0],
                admission.iter().sum::<u128>(),
                cost.copied_history_blocks,
                cost.copied_utxo_entries,
                cost.validation_nanos / 1_000_000,
                cost.install_nanos / 1_000_000,
            );
            print_latency(&scope, label, &admission);
        }

        // (3) Restart with the retained side blocks.
        let tip = node.snapshot().await.best_hash;
        let tip_height = node.snapshot().await.height;
        let before_restart = node_footprint(&node, &directory).await;
        let retained = before_restart.side_blocks;
        node.shutdown_and_wait().await;
        drop(node);

        let sampler = RssSampler::start(2);
        let started = Instant::now();
        let reopened = start_on(&directory, false, 0).await;
        let restart_ms = started.elapsed().as_millis();
        let restart_peak = sampler.finish();
        let snapshot = reopened.snapshot().await;
        assert_eq!(snapshot.height, tip_height);
        assert_eq!(snapshot.best_hash, tip);
        let after_restart = node_footprint(&reopened, &directory).await;
        assert_eq!(after_restart.side_blocks, retained);
        println!(
            "phase11f_side_branch_restart scope={scope} retained_side_blocks={retained} restart_ms={restart_ms} peak_rss_kib={restart_peak} rss_after_kib={} side_encoded_bytes={}",
            resident_kib(),
            after_restart.side_encoded_bytes,
        );
        print_node_footprint(&scope, "restart", &reopened, &directory).await;
        reopened.shutdown_and_wait().await;
        drop(reopened);

        // (4) Deep reorganization inside the journal (detach 60, attach 61),
        // then across the boundary (detach 65, attach 66).
        let node = start_on(&directory, false, 0).await;
        let current = node.snapshot().await.height;
        let base = branch_base(&node, current - 60).await;
        let fork = mine_branch(&base, 61, 0xe0);
        node.reset_validation_cost();
        let mut admission = Vec::new();
        let mut reorganized = false;
        for block in fork {
            let started = Instant::now();
            let outcome = accept(&node, block).await;
            admission.push(started.elapsed().as_micros());
            reorganized |= outcome.reorganized;
        }
        assert!(reorganized, "61 blocks must beat 60");
        let cost = node.validation_cost();
        println!(
            "phase11f_deep_reorg scope={scope} arm=journal_60 first_us={} total_us={} copied_history_blocks={} copied_utxo_entries={} validation_ms={} install_ms={}",
            admission[0],
            admission.iter().sum::<u128>(),
            cost.copied_history_blocks,
            cost.copied_utxo_entries,
            cost.validation_nanos / 1_000_000,
            cost.install_nanos / 1_000_000,
        );

        let current = node.snapshot().await.height;
        let base = branch_base(&node, current - 65).await;
        let fork = mine_branch(&base, 66, 0xe5);
        node.reset_validation_cost();
        let mut admission = Vec::new();
        let mut reorganized = false;
        for block in fork {
            let started = Instant::now();
            let outcome = accept(&node, block).await;
            admission.push(started.elapsed().as_micros());
            reorganized |= outcome.reorganized;
        }
        assert!(reorganized, "66 blocks must beat 65");
        let cost = node.validation_cost();
        println!(
            "phase11f_deep_reorg scope={scope} arm=beyond_journal_65 first_us={} total_us={} last_us={} copied_history_blocks={} copied_utxo_entries={} validation_ms={} install_ms={}",
            admission[0],
            admission.iter().sum::<u128>(),
            admission.last().copied().unwrap_or(0),
            cost.copied_history_blocks,
            cost.copied_utxo_entries,
            cost.validation_nanos / 1_000_000,
            cost.install_nanos / 1_000_000,
        );
        print_node_footprint(&scope, "after_deep_reorg", &node, &directory).await;

        // (5) Contention: two deep losing-branch blocks offered concurrently
        // while an ordinary tip extension arrives through the same entry point.
        let current = node.snapshot().await.height;
        let base = branch_base(&node, current - 65).await;
        let mut tasks = Vec::new();
        for seed in 0..2_u64 {
            let mut fork = mine_branch(&base, 1, 0xf0 + seed);
            let block = fork.remove(0);
            let inner = Arc::clone(&node.inner);
            tasks.push(tokio::spawn(async move {
                process_incoming_block(&inner, block, Some(current_unix_time_secs())).await
            }));
        }
        tokio::time::sleep(Duration::from_millis(30)).await;
        let tip_candidate = node_tip_candidate(&node, fixture_miner(0xfe), Vec::new()).await;
        let started = Instant::now();
        let loaded = process_incoming_block(
            &node.inner,
            tip_candidate.clone(),
            Some(current_unix_time_secs()),
        )
        .await;
        let loaded_us = started.elapsed().as_micros();
        let loaded_deferred = matches!(loaded, Err(NodeError::BlockValidationBusy));
        let loaded_accepted = match loaded {
            Ok(outcome) => {
                assert_eq!(
                    outcome.accepted.len(),
                    1,
                    "a tip extension admitted under the side-branch sub-limit must be accepted"
                );
                true
            }
            Err(NodeError::BlockValidationBusy) => false,
            Err(error) => panic!("unexpected loaded tip error: {error}"),
        };
        let mut accepted_siblings = 0_usize;
        let mut refused_siblings = 0_usize;
        for task in tasks {
            match task.await.expect("validation task") {
                Ok(outcome) => {
                    assert_eq!(outcome.accepted.len(), 1);
                    accepted_siblings += 1;
                }
                Err(NodeError::BlockValidationBusy) => refused_siblings += 1,
                Err(error) => panic!("unexpected sibling error: {error}"),
            }
        }
        assert_eq!(
            accepted_siblings, 1,
            "one side slot admits one sibling (refused={refused_siblings})"
        );
        assert_eq!(
            refused_siblings, 1,
            "the other sibling must be refused (accepted={accepted_siblings})"
        );
        let mut retry_us = 0_u128;
        if !loaded_accepted {
            let retry_started = Instant::now();
            let retried = loop {
                match process_incoming_block(
                    &node.inner,
                    tip_candidate.clone(),
                    Some(current_unix_time_secs()),
                )
                .await
                {
                    Ok(outcome) => break outcome,
                    Err(NodeError::BlockValidationBusy) => {
                        tokio::time::sleep(Duration::from_millis(10)).await;
                    }
                    Err(error) => panic!("unexpected retry error: {error}"),
                }
            };
            assert_eq!(retried.accepted.len(), 1);
            retry_us = retry_started.elapsed().as_micros();
        }
        println!(
            "phase11f_contention scope={scope} deep_siblings_accepted={accepted_siblings} deep_siblings_refused={refused_siblings} tip_deferred={loaded_deferred} tip_us={loaded_us} retry_us={retry_us}"
        );

        // (6) Orphan retention remains bounded at scale.
        let template = {
            let state = node.inner.state.lock().await;
            state.chain.blocks()[1].clone()
        };
        for index in 0..200_u64 {
            let block = disconnected_block(&template, index);
            let outcome = accept(&node, block).await;
            assert!(outcome.accepted.is_empty());
        }
        let snapshot = node.snapshot().await;
        let policy = DevnetPolicy::default();
        println!(
            "phase11f_orphans scope={scope} submitted=200 retained={} bytes={} bound_blocks={} bound_bytes={}",
            snapshot.orphan_block_count,
            snapshot.orphan_bytes,
            policy.max_orphan_blocks,
            policy.max_orphan_bytes,
        );
        assert!(snapshot.orphan_block_count <= policy.max_orphan_blocks);
        assert!(snapshot.orphan_bytes <= policy.max_orphan_bytes);

        print_node_footprint(&scope, "final", &node, &directory).await;
        node.shutdown_and_wait().await;
    });

    print_table_accounting(&directory, &scope);
    fs::remove_dir_all(&directory).expect("disposable database cleanup");
    println!("phase11f_case_end scope={scope} status=ok");
}

#[test]
#[ignore = "Phase 11F opt-in DEVNET side-branch economics; run explicitly"]
fn phase11f_side_branch_economics() {
    for blocks in scale_list(&[25_000]) {
        run_side_branch_case(blocks);
    }
}
