//! Opt-in R4.2 Stage 2B node-level performance qualification.
//!
//! The fixture constructs one deterministic signed DEVNET history, then replays
//! those exact blocks through fresh shadow-disabled and shadow-enabled nodes.
//! It measures the real incoming-block acceptance path and never touches a
//! wallet, MAINNET, or a non-disposable database.

use super::*;
use std::path::Path;

use crate::OutPoint;

const PRIMARY: [(usize, usize); 4] = [(100, 1), (100, 8), (1_000, 1), (1_000, 8)];
const SUPPLEMENTAL: [(usize, usize); 1] = [(100, 32)];

#[derive(Clone)]
struct Fixture {
    seed: Vec<Block>,
    workload: Vec<Block>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Identity {
    height: u64,
    tip: Hash256,
    issued: Amount,
    unspent: usize,
    spent: usize,
    seen: usize,
}

fn relaxed_params() -> NetworkParams {
    let mut params = NetworkParams::devnet();
    params.pow_limit = Hash256::from_bytes([0xff; 32]);
    params
}

fn fixture_key() -> KeyPair {
    let mut bytes = [0_u8; 32];
    bytes[31] = 1;
    KeyPair::from_secret_bytes(bytes).expect("fixture key")
}

fn fixture_recipient() -> PublicKeyHash {
    Address::from_public_key(
        NetworkParams::devnet().address_prefix,
        &fixture_key().public_key(),
    )
    .public_key_hash()
}

fn percentile(samples: &mut [u128], fraction: f64) -> u128 {
    if samples.is_empty() {
        return 0;
    }
    samples.sort_unstable();
    samples[((samples.len() - 1) as f64 * fraction).round() as usize]
}

fn resident_kib() -> u64 {
    #[cfg(target_os = "linux")]
    {
        let statm = std::fs::read_to_string("/proc/self/statm").expect("linux procfs");
        let pages = statm
            .split_whitespace()
            .nth(1)
            .expect("resident pages")
            .parse::<u64>()
            .expect("numeric resident pages");
        pages * 4
    }
    #[cfg(not(target_os = "linux"))]
    {
        0
    }
}

fn directory(label: &str) -> PathBuf {
    let nonce = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .expect("system clock")
        .as_nanos();
    std::env::temp_dir().join(format!(
        "gensye-r42-shadow-perf-{label}-{}-{nonce}",
        std::process::id()
    ))
}

fn signed_spend(
    params: &NetworkParams,
    previous_output: OutPoint,
    previous: crate::TxOutput,
) -> Transaction {
    let mut transaction = Transaction {
        version: crate::PROTOCOL_VERSION,
        inputs: vec![crate::TxInput {
            previous_output: Some(previous_output),
            unlocking_data: Vec::new(),
            sequence: u32::MAX,
        }],
        outputs: vec![crate::TxOutput {
            value: previous
                .value
                .checked_sub(Amount::from_base_units(1))
                .expect("fixture output remains positive"),
            recipient: fixture_recipient().as_bytes().to_vec(),
        }],
        lock_time: 0,
    };
    Wallet::from_key_pair(params, fixture_key())
        .sign_transaction(&mut transaction, std::slice::from_ref(&previous), params)
        .expect("fixture transaction signs");
    transaction
}

fn fixture(blocks: usize, transactions_per_block: usize) -> Fixture {
    let params = relaxed_params();
    let recipient = fixture_recipient();
    // Mature one independent coinbase for every transaction stream before the
    // timed history. Thereafter each stream spends its own previous output.
    let seed_count = transactions_per_block + 2;
    let mut chain = Blockchain::new(params.clone());
    for _ in 0..seed_count {
        chain.mine_to(recipient).expect("seed block mines");
    }
    let seed = chain.blocks()[1..].to_vec();
    let mut spendables = (1..=transactions_per_block)
        .map(|height| {
            let coinbase = &chain.blocks()[height].transactions[0];
            (
                OutPoint {
                    txid: coinbase.txid(),
                    output_index: 0,
                },
                coinbase.outputs[0].clone(),
            )
        })
        .collect::<Vec<_>>();
    let mut workload = Vec::with_capacity(blocks);
    for _ in 0..blocks {
        let transactions = spendables
            .iter()
            .cloned()
            .map(|(outpoint, output)| signed_spend(&params, outpoint, output))
            .collect::<Vec<_>>();
        let mut block = chain
            .prepare_mining_block(recipient, transactions.clone())
            .expect("fixture template");
        block.mine().expect("fixture block mines");
        chain
            .add_block(block.clone())
            .expect("fixture block validates");
        spendables = transactions
            .into_iter()
            .map(|transaction| {
                (
                    OutPoint {
                        txid: transaction.txid(),
                        output_index: 0,
                    },
                    transaction.outputs[0].clone(),
                )
            })
            .collect();
        workload.push(block);
    }
    Fixture { seed, workload }
}

async fn identity(node: &NodeHandle) -> Identity {
    let state = node.inner.state.lock().await;
    let utxos = state.chain.utxos();
    Identity {
        height: state.chain.height(),
        tip: state.chain.tip().hash(),
        issued: utxos.issued_subsidy(),
        unspent: utxos.len(),
        spent: utxos.spent_iter().count(),
        seen: utxos.seen_iter().count(),
    }
}

#[cfg(feature = "r42-shadow")]
fn shadow_snapshot(
    node: &NodeHandle,
) -> (
    crate::shadow_membership::ShadowMetrics,
    crate::shadow_membership::ShadowStorageReport,
) {
    let shadow = node.inner.shadow.lock().expect("shadow lock");
    let shadow = shadow.as_ref().expect("enabled shadow");
    (
        shadow.metrics(),
        shadow.storage_report().expect("shadow storage report"),
    )
}

fn delta_duration(after: Duration, before: Duration) -> Duration {
    after.checked_sub(before).unwrap_or(Duration::ZERO)
}

async fn start(directory: &Path) -> NodeHandle {
    start_node(NodeConfig {
        p2p_listen: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        peers: Vec::new(),
        params: relaxed_params(),
        policy: DevnetPolicy::default(),
        node_id: Some(42_420),
        data_dir: Some(directory.to_path_buf()),
        mining_enabled: true,
        ..NodeConfig::default()
    })
    .await
    .expect("disposable DEVNET node")
}

#[cfg(feature = "r42-shadow")]
async fn run_case(label: &str, fixture: &Fixture, enabled: bool) -> Identity {
    let directory = directory(label);
    std::fs::create_dir_all(&directory).expect("disposable directory");
    if enabled {
        unsafe { std::env::set_var("GENSY_ENABLE_R42_SHADOW", "1") };
    } else {
        unsafe { std::env::remove_var("GENSY_ENABLE_R42_SHADOW") };
    }
    let node = start(&directory).await;
    for block in &fixture.seed {
        process_incoming_block(&node.inner, block.clone(), Some(current_unix_time_secs()))
            .await
            .expect("seed block accepts");
    }
    let baseline_rss = resident_kib();
    node.reset_validation_cost();
    let shadow_before = enabled.then(|| shadow_snapshot(&node));
    let mut acceptance = Vec::with_capacity(fixture.workload.len());
    let mut peak_rss = baseline_rss;
    for block in &fixture.workload {
        let started = Instant::now();
        process_incoming_block(&node.inner, block.clone(), Some(current_unix_time_secs()))
            .await
            .expect("workload block accepts");
        acceptance.push(started.elapsed().as_micros());
        peak_rss = peak_rss.max(resident_kib());
    }
    let result = identity(&node).await;
    let costs = node.validation_cost();
    let invocations = costs.invocations.max(1);
    let mut p50_samples = acceptance.clone();
    let mut p95_samples = acceptance;
    let canonical_bytes = std::fs::metadata(directory.join("gensye.redb"))
        .expect("canonical database metadata")
        .len();
    if let Some((metrics_before, _)) = shadow_before {
        let (metrics, storage) = shadow_snapshot(&node);
        let transitions = metrics
            .transitions
            .saturating_sub(metrics_before.transitions)
            .max(1);
        let audits = metrics
            .full_audits
            .saturating_sub(metrics_before.full_audits);
        println!(
            "r42_shadow_perf mode=enabled blocks={} tx_per_block={} acceptance_p50_us={} acceptance_p95_us={} validation_avg_us={} canonical_commit_avg_us={} shadow_observer_avg_us={} shadow_incremental_avg_us={} touched_verify_avg_us={} full_audits={} full_audit_avg_us={} shadow_redb_tx_avg_us={} node_reads={} node_writes={} changed_keys={} staged_bytes={} rss_baseline_kib={} rss_peak_kib={} canonical_db_bytes={} experimental_db_bytes={} reachable_nodes={} stored_nodes={} unreachable_nodes={} logical_bytes={} retained_roots={}",
            fixture.workload.len(),
            fixture.workload[0].transactions.len() - 1,
            percentile(&mut p50_samples, 0.5),
            percentile(&mut p95_samples, 0.95),
            costs.validation_nanos / invocations / 1_000,
            costs.persist_nanos / invocations / 1_000,
            delta_duration(metrics.shadow_update, metrics_before.shadow_update).as_micros()
                / u128::from(transitions),
            delta_duration(metrics.shadow_update, metrics_before.shadow_update)
                .saturating_sub(delta_duration(
                    metrics.full_audit_duration,
                    metrics_before.full_audit_duration
                ))
                .as_micros()
                / u128::from(transitions),
            delta_duration(
                metrics.touched_verification,
                metrics_before.touched_verification
            )
            .as_micros()
                / u128::from(transitions),
            audits,
            if audits == 0 {
                0
            } else {
                delta_duration(
                    metrics.full_audit_duration,
                    metrics_before.full_audit_duration,
                )
                .as_micros()
                    / u128::from(audits)
            },
            delta_duration(
                metrics.shadow_transactions,
                metrics_before.shadow_transactions
            )
            .as_micros()
                / u128::from(transitions),
            metrics.node_reads.saturating_sub(metrics_before.node_reads),
            metrics
                .node_writes
                .saturating_sub(metrics_before.node_writes),
            metrics
                .changed_keys
                .saturating_sub(metrics_before.changed_keys),
            metrics
                .staged_bytes
                .saturating_sub(metrics_before.staged_bytes),
            baseline_rss,
            peak_rss,
            canonical_bytes,
            storage.database_bytes,
            storage.spent_reachable_nodes + storage.seen_reachable_nodes,
            storage.stored_nodes,
            storage
                .stored_nodes
                .saturating_sub(storage.spent_reachable_nodes + storage.seen_reachable_nodes),
            storage.logical_bytes,
            storage.retained_roots,
        );
    } else {
        println!(
            "r42_shadow_perf mode=disabled blocks={} tx_per_block={} acceptance_p50_us={} acceptance_p95_us={} validation_avg_us={} canonical_commit_avg_us={} rss_baseline_kib={} rss_peak_kib={} canonical_db_bytes={}",
            fixture.workload.len(),
            fixture.workload[0].transactions.len() - 1,
            percentile(&mut p50_samples, 0.5),
            percentile(&mut p95_samples, 0.95),
            costs.validation_nanos / invocations / 1_000,
            costs.persist_nanos / invocations / 1_000,
            baseline_rss,
            peak_rss,
            canonical_bytes,
        );
    }
    let restart_started = Instant::now();
    node.shutdown_and_wait().await;
    drop(node);
    let restarted = start(&directory).await;
    assert_eq!(
        identity(&restarted).await,
        result,
        "restart changed fixture state"
    );
    println!(
        "r42_shadow_restart mode={} blocks={} tx_per_block={} restart_us={}",
        if enabled { "enabled" } else { "disabled" },
        fixture.workload.len(),
        fixture.workload[0].transactions.len() - 1,
        restart_started.elapsed().as_micros(),
    );
    restarted.shutdown_and_wait().await;
    drop(restarted);
    unsafe { std::env::remove_var("GENSY_ENABLE_R42_SHADOW") };
    std::fs::remove_dir_all(directory).expect("disposable cleanup");
    result
}

#[cfg(feature = "r42-shadow")]
#[test]
#[ignore = "R4.2 Stage 2B opt-in node-level performance qualification"]
#[allow(clippy::await_holding_lock)] // Process-global DEVNET test authorization spans each paired replay.
fn r42_shadow_node_performance_qualification() {
    let environment = std::sync::Mutex::new(());
    let _environment = environment.lock().expect("environment lock");
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("runtime");
    runtime.block_on(async {
        for (blocks, transactions) in PRIMARY.into_iter().chain(SUPPLEMENTAL) {
            let fixture = fixture(blocks, transactions);
            let disabled = run_case(
                &format!("disabled-{blocks}-{transactions}"),
                &fixture,
                false,
            )
            .await;
            let enabled =
                run_case(&format!("enabled-{blocks}-{transactions}"), &fixture, true).await;
            assert_eq!(enabled, disabled, "paired modes changed canonical result");
        }
    });
}
