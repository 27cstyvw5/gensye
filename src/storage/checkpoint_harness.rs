//! R4.1 checkpoint qualification harness.
//!
//! Opt-in, `#[ignore]`d, and never compiled into a node binary. It builds
//! disposable DEVNET histories with one signed spend per block, then measures
//! the difference between a full historical replay and a checkpoint-backed
//! restart on the same directory, including the direct signature-verification
//! count that proves which historical work was eliminated.
//!
//! Run explicitly, for example:
//!
//! ```text
//! CARGO_INCREMENTAL=0 cargo test --release --locked --lib -- --ignored --test-threads=1 r41_checkpoint_harness --nocapture
//! ```

use std::{
    fs,
    path::Path,
    time::{Duration, Instant},
};

use redb::Database;

use super::checkpoint::{JOURNAL_TABLE, META_TABLE, SEEN_TABLE, SPENT_TABLE, UTXO_TABLE};
use crate::{
    Address, Amount, Blockchain, ChainStore, DevnetPolicy, KeyPair, NetworkParams, OutPoint,
    PROTOCOL_VERSION, PublicKeyHash, Transaction, TxInput, TxOutput, Wallet,
    crypto::{reset_signature_verifications, signature_verifications},
};

const DB_FILE: &str = "gensye.redb";
const SUFFIX_BLOCKS: u64 = 10;

fn fixture_key() -> KeyPair {
    let mut bytes = [0_u8; 32];
    bytes[31] = 1;
    KeyPair::from_secret_bytes(bytes).expect("fixture key")
}

fn fixture_recipient(key: &KeyPair) -> PublicKeyHash {
    Address::from_public_key(NetworkParams::devnet().address_prefix, &key.public_key())
        .public_key_hash()
}

fn db_bytes(dir: &Path) -> u64 {
    fs::metadata(dir.join(DB_FILE))
        .map(|meta| meta.len())
        .unwrap_or(0)
}

/// Peak resident set size in KiB, when the platform exposes it.
#[cfg(target_os = "linux")]
fn peak_rss_kib() -> Option<u64> {
    let status = fs::read_to_string("/proc/self/status").ok()?;
    status.lines().find_map(|line| {
        let value = line.strip_prefix("VmHWM:")?;
        value.trim().trim_end_matches(" kB").trim().parse().ok()
    })
}

#[cfg(windows)]
fn peak_rss_kib() -> Option<u64> {
    use windows_sys::Win32::System::{
        ProcessStatus::{GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS},
        Threading::GetCurrentProcess,
    };
    let mut counters = PROCESS_MEMORY_COUNTERS {
        cb: std::mem::size_of::<PROCESS_MEMORY_COUNTERS>() as u32,
        ..PROCESS_MEMORY_COUNTERS::default()
    };
    // SAFETY: `counters` is a correctly sized writable structure and the
    // pseudo-handle returned for the current process needs no closing.
    let ok = unsafe { GetProcessMemoryInfo(GetCurrentProcess(), &mut counters, counters.cb) };
    (ok != 0).then_some((counters.PeakWorkingSetSize as u64) / 1024)
}

#[cfg(target_os = "macos")]
fn peak_rss_kib() -> Option<u64> {
    let mut usage = std::mem::MaybeUninit::<libc::rusage>::uninit();
    // SAFETY: getrusage writes a complete rusage on success.
    if unsafe { libc::getrusage(libc::RUSAGE_SELF, usage.as_mut_ptr()) } != 0 {
        return None;
    }
    // Darwin reports ru_maxrss in bytes.
    u64::try_from(unsafe { usage.assume_init() }.ru_maxrss)
        .ok()
        .map(|bytes| bytes / 1024)
}

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
fn peak_rss_kib() -> Option<u64> {
    None
}

/// Builds a DEVNET chain whose blocks each spend one mature coinbase output.
/// Signs a transaction spending output zero of `source_height`'s coinbase.
fn signed_spend(
    chain: &Blockchain,
    source_height: u64,
    recipient: PublicKeyHash,
    wallet: &Wallet,
    params: &NetworkParams,
) -> Transaction {
    let coinbase = &chain.blocks()[source_height as usize].transactions[0];
    let previous = coinbase.outputs[0].clone();
    let mut transaction = Transaction {
        version: PROTOCOL_VERSION,
        inputs: vec![TxInput {
            previous_output: Some(OutPoint {
                txid: coinbase.txid(),
                output_index: 0,
            }),
            unlocking_data: Vec::new(),
            sequence: u32::MAX,
        }],
        outputs: vec![TxOutput {
            value: previous
                .value
                .checked_sub(Amount::from_base_units(1_000))
                .expect("fixture fee fits"),
            recipient: recipient.as_bytes().to_vec(),
        }],
        lock_time: 0,
    };
    wallet
        .sign_transaction(&mut transaction, std::slice::from_ref(&previous), params)
        .expect("fixture spend signs");
    transaction
}

fn build_fixture(dir: &Path, blocks: u64, params: &NetworkParams) -> (ChainStore, Blockchain) {
    let (store, mut chain, _) =
        ChainStore::open(dir, params.clone(), DevnetPolicy::default()).expect("fixture store");
    let key = fixture_key();
    let recipient = fixture_recipient(&key);
    let wallet = Wallet::from_key_pair(params, key);
    for height in 1..=blocks {
        let mut transactions = Vec::new();
        if height >= 3 {
            transactions.push(signed_spend(&chain, height - 2, recipient, &wallet, params));
        }
        let block = chain
            .mine_transactions_to(recipient, transactions)
            .expect("fixture block mines")
            .clone();
        store
            .commit_chain(&chain, std::slice::from_ref(&block))
            .expect("fixture block commits");
    }
    (store, chain)
}

fn open(dir: &Path, params: &NetworkParams) -> (ChainStore, Blockchain) {
    let (store, chain, _) =
        ChainStore::open(dir, params.clone(), DevnetPolicy::default()).expect("reopen");
    (store, chain)
}

fn timed_reopen(dir: &Path, params: &NetworkParams) -> (ChainStore, Blockchain, Duration, u64) {
    reset_signature_verifications();
    let started = Instant::now();
    let (store, chain) = open(dir, params);
    let elapsed = started.elapsed();
    (store, chain, elapsed, signature_verifications())
}

fn millis(duration: Duration) -> f64 {
    duration.as_secs_f64() * 1_000.0
}

#[derive(Debug)]
struct Row {
    blocks: u64,
    build_millis: f64,
    full_replay_below_millis: f64,
    full_replay_below_signatures: u64,
    checkpoint_restart_below_millis: f64,
    checkpoint_restart_below_signatures: u64,
    suffix_replay_millis: f64,
    suffix_replay_signatures: u64,
    checkpoint_restart_tip_millis: f64,
    checkpoint_restart_tip_signatures: u64,
    full_replay_tip_millis: f64,
    full_replay_tip_signatures: u64,
    checkpoint_below_millis: f64,
    checkpoint_tip_millis: f64,
    db_base_bytes: u64,
    db_checkpoint_below_bytes: u64,
    db_checkpoint_bytes: u64,
    repeated_db_bytes: Vec<u64>,
    checkpoint_image_bytes: u64,
    utxo_rows: u64,
    spent_rows: u64,
    seen_rows: u64,
    journal_rows: u64,
    peak_rss_kib: Option<u64>,
}

fn run_size(blocks: u64, params: &NetworkParams) -> Row {
    let below = blocks - SUFFIX_BLOCKS;
    let dir = std::env::temp_dir().join(format!(
        "gensye-r41-harness-{blocks}-{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);

    let started = Instant::now();
    let (store, chain) = build_fixture(&dir, below, params);
    let build_millis = millis(started.elapsed());
    let db_base_bytes = db_bytes(&dir);
    drop(store);

    // Full replay at the lower height, before any checkpoint exists.
    let (store, replayed, full_replay_below_millis, full_replay_below_signatures) =
        timed_reopen(&dir, params);
    assert_eq!(replayed.utxos(), chain.utxos());
    drop(store);

    // Checkpoint creation at the lower height.
    let (store, chain, _, _) = timed_reopen(&dir, params);
    let started = Instant::now();
    store
        .write_checkpoint_for_chain(&chain)
        .expect("checkpoint publishes");
    let checkpoint_below_millis = millis(started.elapsed());
    let db_checkpoint_below_bytes = db_bytes(&dir);
    drop(store);

    // Checkpoint-backed restart at the lower height.
    let (store, restored, checkpoint_restart_below_millis, checkpoint_restart_below_signatures) =
        timed_reopen(&dir, params);
    assert_eq!(restored.utxos(), chain.utxos());
    assert_eq!(restored.cumulative_work(), chain.cumulative_work());
    drop(store);

    // Extend by the suffix, then measure suffix replay and the tip checkpoint.
    let (store, mut chain, _, _) = timed_reopen(&dir, params);
    let key = fixture_key();
    let recipient = fixture_recipient(&key);
    let wallet = Wallet::from_key_pair(params, key);
    for offset in 0..SUFFIX_BLOCKS {
        let height = below + 1 + offset;
        let transactions = vec![signed_spend(&chain, height - 2, recipient, &wallet, params)];
        let block = chain
            .mine_transactions_to(recipient, transactions)
            .expect("suffix block mines")
            .clone();
        store
            .commit_chain(&chain, std::slice::from_ref(&block))
            .expect("suffix block commits");
    }
    drop(store);

    let (store, replayed_tip, suffix_replay_millis, suffix_replay_signatures) =
        timed_reopen(&dir, params);
    assert_eq!(replayed_tip.utxos(), chain.utxos());
    drop(store);

    let (store, chain, _, _) = timed_reopen(&dir, params);
    let started = Instant::now();
    store
        .write_checkpoint_for_chain(&chain)
        .expect("tip checkpoint publishes");
    let checkpoint_tip_millis = millis(started.elapsed());
    let db_checkpoint_bytes = db_bytes(&dir);
    let checkpoint_image_bytes = store
        .checkpoint_image_bytes()
        .expect("checkpoint image bytes");
    let meta = store
        .read_checkpoint()
        .expect("checkpoint reads")
        .expect("checkpoint present")
        .meta;
    // Replacement churn under a deliberately retained reader, followed by
    // publications after reader release. This distinguishes deferred page
    // reclamation from stable reuse; it does not claim a production envelope.
    let mut repeated_db_bytes = Vec::new();
    let retained_reader = store.db.begin_read().expect("retained reader");
    for _ in 0..8 {
        store
            .write_checkpoint_for_chain(&chain)
            .expect("replacement publishes");
        repeated_db_bytes.push(db_bytes(&dir));
    }
    drop(retained_reader);
    for _ in 0..4 {
        store
            .write_checkpoint_for_chain(&chain)
            .expect("post-reader replacement publishes");
        repeated_db_bytes.push(db_bytes(&dir));
    }
    drop(store);

    let (store, restored_tip, checkpoint_restart_tip_millis, checkpoint_restart_tip_signatures) =
        timed_reopen(&dir, params);
    assert_eq!(restored_tip.utxos(), chain.utxos());
    assert_eq!(restored_tip.cumulative_work(), chain.cumulative_work());
    drop(store);

    // The headline comparison: full replay at the exact same tip, produced by
    // removing the checkpoint tables from the same directory.
    {
        let db = Database::open(dir.join(DB_FILE)).expect("direct database access");
        let write = db.begin_write().expect("write transaction");
        write.delete_table(META_TABLE).expect("meta table delete");
        write.delete_table(UTXO_TABLE).expect("utxo table delete");
        write.delete_table(SPENT_TABLE).expect("spent table delete");
        write.delete_table(SEEN_TABLE).expect("seen table delete");
        write
            .delete_table(JOURNAL_TABLE)
            .expect("journal table delete");
        write.commit().expect("table deletion commits");
    }
    let (store, replayed_full, full_replay_tip_millis, full_replay_tip_signatures) =
        timed_reopen(&dir, params);
    assert_eq!(replayed_full.utxos(), chain.utxos());
    assert_eq!(replayed_full.cumulative_work(), chain.cumulative_work());
    drop(store);

    let row = Row {
        blocks,
        build_millis,
        full_replay_below_millis: millis(full_replay_below_millis),
        full_replay_below_signatures,
        checkpoint_restart_below_millis: millis(checkpoint_restart_below_millis),
        checkpoint_restart_below_signatures,
        suffix_replay_millis: millis(suffix_replay_millis),
        suffix_replay_signatures,
        checkpoint_restart_tip_millis: millis(checkpoint_restart_tip_millis),
        checkpoint_restart_tip_signatures,
        full_replay_tip_millis: millis(full_replay_tip_millis),
        full_replay_tip_signatures,
        checkpoint_below_millis,
        checkpoint_tip_millis,
        db_base_bytes,
        db_checkpoint_below_bytes,
        db_checkpoint_bytes,
        repeated_db_bytes,
        checkpoint_image_bytes,
        utxo_rows: meta.utxo_count,
        spent_rows: meta.spent_count,
        seen_rows: meta.seen_count,
        journal_rows: meta.journal_count,
        peak_rss_kib: peak_rss_kib(),
    };
    fs::remove_dir_all(dir).unwrap();
    row
}

#[test]
#[ignore = "R4.1 checkpoint qualification harness; run explicitly"]
fn r41_checkpoint_harness() {
    let params = NetworkParams::devnet();
    let mut rows = Vec::new();
    for blocks in [100_u64, 1_000, 5_000] {
        let row = run_size(blocks, &params);
        println!(
            "R41 harness: blocks={} build_ms={:.1} full_replay_below_ms={:.1} (sigs={}) \
             checkpoint_restart_below_ms={:.1} (sigs={}) suffix_replay_ms={:.1} (sigs={}) \
             checkpoint_restart_tip_ms={:.1} (sigs={}) full_replay_tip_ms={:.1} (sigs={}) \
             checkpoint_create_below_ms={:.1} checkpoint_create_tip_ms={:.1} db_base_bytes={} \
             db_checkpoint_below_bytes={} db_checkpoint_bytes={} checkpoint_image_bytes={} \
             repeated_db_bytes={:?} rows(utxo/spent/seen/journal)={}/{}/{}/{} peak_rss_kib={:?}",
            row.blocks,
            row.build_millis,
            row.full_replay_below_millis,
            row.full_replay_below_signatures,
            row.checkpoint_restart_below_millis,
            row.checkpoint_restart_below_signatures,
            row.suffix_replay_millis,
            row.suffix_replay_signatures,
            row.checkpoint_restart_tip_millis,
            row.checkpoint_restart_tip_signatures,
            row.full_replay_tip_millis,
            row.full_replay_tip_signatures,
            row.checkpoint_below_millis,
            row.checkpoint_tip_millis,
            row.db_base_bytes,
            row.db_checkpoint_below_bytes,
            row.db_checkpoint_bytes,
            row.checkpoint_image_bytes,
            row.repeated_db_bytes,
            row.utxo_rows,
            row.spent_rows,
            row.seen_rows,
            row.journal_rows,
            row.peak_rss_kib,
        );
        rows.push(row);
    }
    for row in &rows {
        let speedup = if row.checkpoint_restart_tip_millis > 0.0 {
            row.full_replay_tip_millis / row.checkpoint_restart_tip_millis
        } else {
            f64::INFINITY
        };
        println!(
            "R41 summary: blocks={} full_replay_tip_ms={:.1} checkpoint_restart_tip_ms={:.1} \
             speedup={:.1}x eliminated_signatures={} suffix_signatures={}",
            row.blocks,
            row.full_replay_tip_millis,
            row.checkpoint_restart_tip_millis,
            speedup,
            row.full_replay_tip_signatures
                .saturating_sub(row.checkpoint_restart_tip_signatures),
            row.suffix_replay_signatures,
        );
    }
}
