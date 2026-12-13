//! Opt-in Phase 9B incoming-block acceptance-cost harness.
//!
//! Every case runs on a disposable DEVNET node whose chain either lives in
//! memory or in a `redb` database created inside the platform temporary
//! directory, binds only to an ephemeral loopback port, and mines only
//! relaxed-target DEVNET blocks. Nothing here touches MAINNET, an operator data
//! directory, or a public network.
//!
//! The harness drives `process_incoming_block` directly, so the measured phases
//! are exactly the ones the scaling brief names, and reads the test-only cost
//! counters instead of inferring work from wall-clock noise.

use super::*;

/// Disposable chain heights measured, per the Phase 9B brief.
const SCALES: [u64; 3] = [100, 1_000, 5_000];
/// Accepted tip extensions sampled at each scale.
const SAMPLES: usize = 24;
/// Concurrent-validation rounds at the largest scale.
const CONCURRENT_ROUNDS: usize = 8;
/// R2 uses a substantial but still ordinary pending pool, and fills the orphan
/// pool to one entry below its count limit.
const R2_MEMPOOL_ENTRIES: usize = 64;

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
    let directory = std::env::temp_dir().join(format!(
        "gensye-phase9b-{tag}-{}-{stamp}",
        std::process::id()
    ));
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

async fn populate_r2_fixture(node: &NodeHandle) {
    let (key, _) = key1();
    for block_height in 1..=R2_MEMPOOL_ENTRIES {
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
                    .checked_sub(Amount::from_base_units(1_000 + block_height as u64))
                    .expect("the fixture fee fits"),
                recipient: miner(0x6c).as_bytes().to_vec(),
            }],
            lock_time: 0,
        };
        Wallet::from_key_pair(&params, key.clone())
            .sign_transaction(&mut transaction, &[previous], &params)
            .expect("fixture spend signs");
        node.submit_transaction(transaction)
            .await
            .expect("fixture transaction is admitted");
    }

    let _ownership = node.inner.state_ownership.write().await;
    let mut state = node.inner.state.lock().await;
    let state = state_for_write(&node.inner, &mut state);
    let template = state
        .chain
        .prepare_mining_block(miner(0x7d), Vec::new())
        .expect("orphan template");
    for index in 0..node.inner.policy.max_orphan_blocks.saturating_sub(1) {
        let mut parent = [0_u8; 32];
        parent[..8].copy_from_slice(&(index as u64 + 1).to_le_bytes());
        let mut orphan = Block::new(
            template.header.height,
            Hash256::from_bytes(parent),
            template.header.timestamp.saturating_add(index as u64),
            template.header.target,
            template.transactions.clone(),
        );
        orphan.mine().expect("relaxed orphan search");
        let hash = orphan.hash();
        let encoded_size = encode_block(&orphan).len();
        assert!(
            state
                .orphans
                .insert(hash, orphan, encoded_size, None, &node.inner.policy,)
        );
    }
    state.revision = state.revision.saturating_add(1);
}

fn print_r2_report(
    mode: &str,
    height: u64,
    elapsed_us: u128,
    rss_fixture_kib: u64,
    rss_peak_kib: u64,
    node: &NodeHandle,
) {
    let report = node.validation_cost();
    let invocations = report.invocations.max(1);
    println!(
        "r2_state_ownership mode={mode} height={height} invocations={} elapsed_us={elapsed_us} validation_us={} install_us={} ownership_wait_us={} ownership_hold_us={} ownership_hold_max_us={} state_lock_wait_us={} state_lock_hold_us={} state_lock_acquisitions={} snapshot_lifetime_avg_us={} snapshot_lifetime_max_us={} stale_retries={} state_mutations={} state_mutation_max_owners={} whole_state_clones={} whole_history_blocks_copied={} whole_utxo_entries_copied={} whole_index_blocks_copied={} whole_orphan_bytes_copied={} whole_mempool_entries_copied={} worker_orphan_bytes_copied={} candidate_history_blocks_copied={} candidate_utxo_entries_copied={} rss_fixture_kib={rss_fixture_kib} rss_peak_kib={rss_peak_kib}",
        report.invocations,
        report.validation_nanos / invocations / 1_000,
        report.install_nanos / invocations / 1_000,
        report.ownership_wait_nanos / invocations / 1_000,
        report.ownership_hold_nanos / invocations / 1_000,
        report.ownership_hold_max_nanos / 1_000,
        report.state_lock_wait_nanos / invocations / 1_000,
        report.state_lock_nanos / invocations / 1_000,
        report.state_lock_acquisitions,
        report.snapshot_lifetime_nanos / invocations / 1_000,
        report.snapshot_lifetime_max_nanos / 1_000,
        report.stale_revision_retries,
        report.state_mutations,
        report.state_mutation_max_owners,
        report.whole_state_clones,
        report.whole_state_history_blocks,
        report.whole_state_utxo_entries,
        report.whole_state_index_blocks,
        report.whole_state_orphan_bytes,
        report.whole_state_mempool_entries,
        report.worker_orphan_bytes,
        report.copied_history_blocks,
        report.copied_utxo_entries,
    );
}

async fn start_on(directory: &std::path::Path) -> NodeHandle {
    start_node(NodeConfig {
        p2p_listen: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        peers: Vec::new(),
        params: relaxed_devnet(),
        policy: DevnetPolicy::default(),
        node_id: Some(9_900),
        data_dir: Some(directory.to_path_buf()),
        mining_enabled: true,
        ..NodeConfig::default()
    })
    .await
    .expect("a disposable DEVNET node must start")
}

/// Builds the next valid tip extension paying `recipient`, without installing
/// it: candidate construction mirrors the node's own mining template.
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

#[test]
#[ignore = "Phase 9B opt-in DEVNET acceptance-cost harness; run explicitly"]
fn phase9b_incoming_block_acceptance_costs() {
    runtime().block_on(async {
        for height in SCALES {
            let directory = disposable_directory(&format!("{height}"));
            let built = Instant::now();
            build_chain(&directory, height);
            let build_ms = built.elapsed().as_millis();

            let node = start_on(&directory).await;
            let loaded = node.snapshot().await;
            assert_eq!(loaded.height, height, "the chain must load at its height");
            let rss_loaded_kib = resident_kib();
            node.reset_validation_cost();

            let mut totals = Vec::new();
            let mut peak_rss_kib = rss_loaded_kib;
            for _ in 0..SAMPLES {
                let candidate = next_candidate(&node, miner(0x5b)).await;
                let started = Instant::now();
                let outcome = accept(&node, candidate).await;
                assert_eq!(outcome.accepted.len(), 1, "exactly one block is accepted");
                totals.push(started.elapsed().as_micros());
                peak_rss_kib = peak_rss_kib.max(resident_kib());
            }
            totals.sort_unstable();
            let report = node.validation_cost();
            let invocations = report.invocations.max(1);
            println!(
                "phase9b_incoming height={height} build_ms={build_ms} samples={SAMPLES} invocations={} total_p50_us={} total_p90_us={} total_max_us={} snapshot_us={} worker_setup_us={} validation_us={} install_us={} history_blocks_copied={} utxo_entries_copied={} index_blocks_copied={} state_lock_hold_us={} state_lock_acquisitions={} persist_us={} persist_transactions={} rss_loaded_kib={rss_loaded_kib} rss_peak_kib={peak_rss_kib}",
                report.invocations,
                percentile(&totals, 0.5),
                percentile(&totals, 0.9),
                totals.last().copied().unwrap_or(0),
                report.snapshot_nanos / invocations / 1_000,
                report.worker_setup_nanos / invocations / 1_000,
                report.validation_nanos / invocations / 1_000,
                report.install_nanos / invocations / 1_000,
                report.copied_history_blocks / invocations,
                report.copied_utxo_entries / invocations,
                report.copied_index_blocks / invocations,
                report.state_lock_nanos / invocations / 1_000,
                report.state_lock_acquisitions / invocations,
                report.persist_nanos / invocations / 1_000,
                report.persist_transactions,
            );

            node.shutdown();
            drop(node);
            tokio::time::sleep(Duration::from_millis(100)).await;
            std::fs::remove_dir_all(&directory).expect("disposable database cleanup");
        }
    });
}

#[test]
#[ignore = "Phase 9B opt-in DEVNET acceptance-cost harness; run explicitly"]
fn phase9b_concurrent_acceptance_costs() {
    runtime().block_on(async {
        let height = SCALES[1];
        let directory = disposable_directory("concurrent");
        build_chain(&directory, height);
        let node = start_on(&directory).await;
        let loaded = node.snapshot().await;
        assert_eq!(loaded.height, height);

        let mut totals = Vec::new();
        let mut accepted = 0_usize;
        let mut separate = 0_usize;
        // Reset once so the reported counters cover every round, not just the
        // last one; the per-round timings are still pushed separately.
        node.reset_validation_cost();
        for _ in 0..CONCURRENT_ROUNDS {
            // Two distinct valid extensions of the same parent. Both are
            // admissible; the first install wins and the other observes a
            // stale revision, exactly as two peers racing a tip extension do.
            let left = next_candidate(&node, miner(0x41)).await;
            let right = next_candidate(&node, miner(0x42)).await;
            assert_ne!(left.hash(), right.hash(), "candidates must differ");
            let started = Instant::now();
            // Drive both validations concurrently on separate tasks so the two
            // workers really race for the same revision.
            let left_task = {
                let node = node.clone();
                tokio::spawn(async move { accept(&node, left).await })
            };
            let right_task = {
                let node = node.clone();
                tokio::spawn(async move { accept(&node, right).await })
            };
            let left_outcome = left_task.await.expect("left worker");
            let right_outcome = right_task.await.expect("right worker");
            totals.push(started.elapsed().as_micros());
            accepted += left_outcome.accepted.len() + right_outcome.accepted.len();
            separate += left_outcome.accepted.len().max(right_outcome.accepted.len());
        }
        totals.sort_unstable();
        let report = node.validation_cost();
        let invocations = report.invocations.max(1);
        println!(
            "phase9b_concurrent height={height} rounds={CONCURRENT_ROUNDS} invocations={} accepted_total={accepted} distinct_heights={separate} round_p50_us={} round_p90_us={} snapshot_us={} worker_setup_us={} validation_us={} install_us={} history_blocks_copied_per_invocation={} utxo_entries_copied_per_invocation={} index_blocks_copied_per_invocation={} state_lock_hold_us={} state_lock_acquisitions={} persist_us={} persist_transactions={}",
            report.invocations,
            percentile(&totals, 0.5),
            percentile(&totals, 0.9),
            report.snapshot_nanos / invocations / 1_000,
            report.worker_setup_nanos / invocations / 1_000,
            report.validation_nanos / invocations / 1_000,
            report.install_nanos / invocations / 1_000,
            report.copied_history_blocks / invocations,
            report.copied_utxo_entries / invocations,
            report.copied_index_blocks / invocations,
            report.state_lock_nanos / invocations / 1_000,
            report.state_lock_acquisitions / invocations,
            report.persist_nanos / invocations / 1_000,
            report.persist_transactions,
        );
        assert!(accepted >= CONCURRENT_ROUNDS, "every round accepts a block");

        node.shutdown();
        drop(node);
        tokio::time::sleep(Duration::from_millis(100)).await;
        std::fs::remove_dir_all(&directory).expect("disposable database cleanup");
    });
}

#[test]
#[ignore = "R2 opt-in DEVNET concurrent state-ownership harness; run explicitly"]
fn r2_concurrent_state_ownership_costs() {
    runtime().block_on(async {
        for height in SCALES {
            let directory = disposable_directory(&format!("r2-{height}"));
            build_chain(&directory, height);
            let node = start_on(&directory).await;
            assert_eq!(node.snapshot().await.height, height);
            populate_r2_fixture(&node).await;
            let fixture = node.snapshot().await;
            assert_eq!(fixture.mempool_count, R2_MEMPOOL_ENTRIES);
            assert_eq!(
                fixture.orphan_block_count,
                node.inner.policy.max_orphan_blocks - 1
            );
            let rss_fixture_kib = resident_kib();

            node.reset_validation_cost();
            let single = next_candidate(&node, miner(0x81)).await;
            let single_started = Instant::now();
            let outcome = accept(&node, single).await;
            assert_eq!(outcome.accepted.len(), 1);
            let single_elapsed_us = single_started.elapsed().as_micros();
            print_r2_report(
                "single",
                height,
                single_elapsed_us,
                rss_fixture_kib,
                resident_kib(),
                &node,
            );

            let slow = next_candidate(&node, miner(0x82)).await;
            let fast = next_candidate(&node, miner(0x83)).await;
            assert_ne!(slow.hash(), fast.hash());
            let gates_before = node.test_block_validation_gates_entered();
            let release = node.install_test_block_validation_gate();
            node.reset_validation_cost();
            let overlap_started = Instant::now();
            let slow_task = {
                let node = node.clone();
                tokio::spawn(async move { accept(&node, slow).await })
            };
            timeout(Duration::from_secs(30), async {
                while node.test_block_validation_gates_entered() == gates_before {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .expect("slow validation did not park");
            let fast_task = {
                let node = node.clone();
                tokio::spawn(async move { accept(&node, fast).await })
            };
            timeout(Duration::from_secs(30), async {
                while node.inner.block_validation_jobs.available_permits() != 0 {
                    tokio::task::yield_now().await;
                }
                while node.inner.block_validation_jobs.available_permits() != 1 {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .expect("fast validation did not finish its worker phase");
            timeout(Duration::from_secs(30), async {
                while node.validation_cost().install_attempts == 0 {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .expect("fast validation did not reach installation");
            assert_eq!(
                node.validation_cost().state_mutations,
                0,
                "authoritative mutation must wait for the parked snapshot"
            );
            let rss_overlap_kib = resident_kib();
            release.send(()).expect("slow validation remained parked");
            let slow_outcome = slow_task.await.expect("slow task");
            let fast_outcome = fast_task.await.expect("fast task");
            assert!(slow_outcome.accepted.len() + fast_outcome.accepted.len() >= 1);
            let overlap_elapsed_us = overlap_started.elapsed().as_micros();
            print_r2_report(
                "overlap",
                height,
                overlap_elapsed_us,
                rss_fixture_kib,
                rss_overlap_kib.max(resident_kib()),
                &node,
            );

            node.shutdown();
            drop(node);
            tokio::time::sleep(Duration::from_millis(100)).await;
            std::fs::remove_dir_all(&directory).expect("disposable database cleanup");
        }
    });
}
