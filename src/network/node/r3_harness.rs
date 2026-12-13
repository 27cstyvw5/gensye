//! Opt-in R3 durable-persistence contention harness.
//!
//! Every case runs on a disposable DEVNET node whose chain lives in a fresh
//! `redb` database inside the platform temporary directory, binds only to an
//! ephemeral loopback port, and mines only relaxed-target DEVNET blocks.
//! Nothing here touches MAINNET, an operator data directory, or a public
//! network.
//!
//! The harness measures the transition R3 changed: one validated acceptance
//! commits durably while a controlled slow-storage delay stands in for a slow
//! `redb` transaction. While the commit is in flight the harness samples
//! read-only state access (`snapshot`, `mempool_ids`), which models the RPC
//! read path. The same file is used to re-measure the pre-R3 tree through
//! `evidence/r3/baseline-instrumentation.patch`, so before/after numbers come
//! from identical fixtures and code paths.

use super::*;

/// Disposable chain heights measured, per the R3 brief.
const SCALES: [u64; 3] = [100, 1_000, 5_000];
/// Read-only samples taken while one slow durable commit is in flight.
const READ_SAMPLES: usize = 64;
/// Controlled slow-storage delay. It is long enough that the sampling window
/// is entirely inside the commit, and identical in both measurements.
const PERSIST_DELAY: Duration = Duration::from_millis(200);

fn relaxed_devnet() -> NetworkParams {
    let mut params = NetworkParams::devnet();
    params.pow_limit = Hash256::from_bytes([0xff; 32]);
    params
}

fn miner(seed: u8) -> PublicKeyHash {
    PublicKeyHash::from_bytes([seed; 20])
}

fn key1() -> (KeyPair, PublicKeyHash) {
    let mut bytes = [0_u8; 32];
    bytes[31] = 1;
    let key = KeyPair::from_secret_bytes(bytes).expect("the fixture key");
    let recipient =
        Address::from_public_key(NetworkParams::devnet().address_prefix, &key.public_key())
            .public_key_hash();
    (key, recipient)
}

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .enable_all()
        .build()
        .expect("multi-thread runtime")
}

fn disposable_directory(tag: &str) -> PathBuf {
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("the clock is after the epoch")
        .as_nanos();
    let directory =
        std::env::temp_dir().join(format!("gensye-r3-{tag}-{}-{stamp}", std::process::id()));
    std::fs::create_dir_all(&directory).expect("a disposable directory");
    directory
}

/// Resident set size of this process in kibibytes, or zero where the platform
/// does not expose `/proc`.
fn resident_kib() -> u64 {
    #[cfg(target_os = "linux")]
    {
        let statm = std::fs::read_to_string("/proc/self/statm").expect("linux procfs");
        let pages = statm
            .split_whitespace()
            .nth(1)
            .expect("resident page count")
            .parse::<u64>()
            .expect("numeric resident pages");
        pages * 4
    }
    #[cfg(not(target_os = "linux"))]
    {
        0
    }
}

fn percentile(sorted: &[u128], fraction: f64) -> u128 {
    if sorted.is_empty() {
        return 0;
    }
    let index = ((sorted.len() - 1) as f64 * fraction).round() as usize;
    sorted[index]
}

/// Builds `height` relaxed-target DEVNET blocks into a fresh disposable
/// database. Chain construction never goes through the node, so it cannot
/// contaminate the measured acceptance path.
fn build_chain(directory: &std::path::Path, height: u64) {
    let params = relaxed_devnet();
    let policy = DevnetPolicy::default();
    let (store, mut chain, _) =
        ChainStore::open(directory, params, policy).expect("a fresh disposable store");
    let (_, recipient) = key1();
    for _ in 0..height {
        let block = chain
            .mine_to(recipient)
            .expect("relaxed-target DEVNET block must mine")
            .clone();
        store
            .commit_chain(&chain, std::slice::from_ref(&block))
            .expect("durable extension");
    }
}

async fn start_on(directory: &std::path::Path) -> NodeHandle {
    start_node(NodeConfig {
        p2p_listen: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        peers: Vec::new(),
        params: relaxed_devnet(),
        policy: DevnetPolicy::default(),
        node_id: Some(9_910),
        data_dir: Some(directory.to_path_buf()),
        mining_enabled: true,
        ..NodeConfig::default()
    })
    .await
    .expect("a disposable DEVNET node must start")
}

/// Builds the next valid tip extension paying `recipient`, without installing
/// it.
async fn next_candidate(node: &NodeHandle, recipient: PublicKeyHash) -> Block {
    let mut block = {
        let state = node.inner.state.lock().await;
        state
            .chain
            .prepare_mining_block(recipient, Vec::new())
            .expect("candidate construction must succeed")
    };
    block.mine().expect("relaxed-target DEVNET search");
    block
}

async fn accept(node: &NodeHandle, block: Block) -> BlockOutcome {
    process_incoming_block(&node.inner, block, Some(current_unix_time_secs()))
        .await
        .expect("a valid tip extension must be accepted")
}

/// Samples read-only state access while a durable commit is in flight and
/// returns the sorted per-sample microsecond latencies.
async fn sample_read_only_latency(node: &NodeHandle, expected_height: u64) -> Vec<u128> {
    let mut samples = Vec::with_capacity(READ_SAMPLES);
    for index in 0..READ_SAMPLES {
        let started = Instant::now();
        if index % 2 == 0 {
            let snapshot = node.snapshot().await;
            assert_eq!(
                snapshot.height, expected_height,
                "the block must not be installed while the commit is parked"
            );
        } else {
            let _ = node.mempool_ids().await;
        }
        samples.push(started.elapsed().as_micros());
    }
    samples.sort_unstable();
    samples
}

#[allow(clippy::too_many_arguments)]
fn print_report(
    mode: &str,
    height: u64,
    elapsed: Duration,
    fixture_kib: u64,
    peak_kib: u64,
    samples: &[u128],
    read_burst: Duration,
    node: &NodeHandle,
) {
    let report = node.validation_cost();
    let invocations = report.invocations.max(1);
    println!(
        "r3_persistence mode={mode} height={height} elapsed_us={} invocations={} persist_us={} persist_transactions={} ownership_wait_us={} ownership_hold_us={} ownership_hold_max_us={} state_lock_wait_us={} state_lock_hold_us={} state_lock_acquisitions={} stale_retries={} whole_state_clones={} state_mutation_max_owners={} read_samples={} read_burst_us={} read_p50_us={} read_p95_us={} read_max_us={} rss_fixture_kib={fixture_kib} rss_peak_kib={peak_kib}",
        elapsed.as_micros(),
        report.invocations,
        report.persist_nanos / invocations / 1_000,
        report.persist_transactions,
        report.ownership_wait_nanos / invocations / 1_000,
        report.ownership_hold_nanos / invocations / 1_000,
        report.ownership_hold_max_nanos / 1_000,
        report.state_lock_wait_nanos / invocations / 1_000,
        report.state_lock_nanos / invocations / 1_000,
        report.state_lock_acquisitions,
        report.stale_revision_retries,
        report.whole_state_clones,
        report.state_mutation_max_owners,
        samples.len(),
        read_burst.as_micros(),
        percentile(samples, 0.5),
        percentile(samples, 0.95),
        samples.last().copied().unwrap_or(0),
    );
}

#[test]
#[ignore = "R3 opt-in DEVNET durable-persistence contention harness; run explicitly"]
fn r3_persistence_contention_costs() {
    runtime().block_on(async {
        for height in SCALES {
            let directory = disposable_directory(&format!("persist-{height}"));
            build_chain(&directory, height);
            let node = start_on(&directory).await;
            assert_eq!(node.snapshot().await.height, height);
            let fixture_kib = resident_kib();

            // Single acceptance with slow storage: the durable transaction runs
            // outside the state mutex, and the harness records the phases.
            node.set_test_persist_delay(PERSIST_DELAY);
            node.reset_validation_cost();
            let single = next_candidate(&node, miner(0x81)).await;
            let single_started = Instant::now();
            let outcome = accept(&node, single).await;
            assert_eq!(outcome.accepted.len(), 1);
            let single_elapsed = single_started.elapsed();
            print_report(
                "single",
                height,
                single_elapsed,
                fixture_kib,
                resident_kib(),
                &[],
                Duration::ZERO,
                &node,
            );

            // Overlap: one acceptance parks inside the slow durable section and
            // read-only state access is sampled while the commit is in flight.
            let pre_overlap_height = node.snapshot().await.height;
            let delays_before = node.test_persist_delays_entered();
            node.reset_validation_cost();
            let overlap_started = Instant::now();
            let task = {
                let node = node.clone();
                let block = next_candidate(&node, miner(0x82)).await;
                tokio::spawn(async move { accept(&node, block).await })
            };
            timeout(Duration::from_secs(30), async {
                while node.test_persist_delays_entered() == delays_before {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .expect("the slow durable section was never entered");
            let read_burst_started = Instant::now();
            let samples = sample_read_only_latency(&node, pre_overlap_height).await;
            let read_burst = read_burst_started.elapsed();
            let outcome = task.await.expect("overlap task");
            assert_eq!(outcome.accepted.len(), 1);
            let overlap_elapsed = overlap_started.elapsed();
            print_report(
                "overlap",
                height,
                overlap_elapsed,
                fixture_kib,
                resident_kib(),
                &samples,
                read_burst,
                &node,
            );

            node.shutdown_and_wait().await;
            drop(node);
            std::fs::remove_dir_all(&directory).expect("disposable database cleanup");
        }
    });
}
