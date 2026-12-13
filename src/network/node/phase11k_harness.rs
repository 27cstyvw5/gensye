//! Opt-in Phase 11K side-history ownership and archival-serving harness.
//!
//! The workload retains a controlled number of large-body side blocks while the
//! active chain stays canonical. It measures the resident-cost change, archived
//! serving, tip progress and restart. The fixture uses only the common node
//! entry points so the same workload can be compiled against the Phase 11J
//! baseline for a source-matched before/after comparison.
//!
//! Run with:
//!
//! ```text
//! cargo test -j 1 --locked --release --lib \
//!   network::node::phase11k_harness::phase11k_side_history_ownership \
//!   -- --ignored --exact --test-threads=1 --nocapture
//! ```

use super::*;

const ACTIVE_HEIGHT: u64 = 2_000;
const SIDE_BLOCKS: usize = 200;
const SIDE_OUTPUTS: usize = 1_024;
const SIDE_FORK_START: u64 = 1_936;

fn relaxed_devnet() -> NetworkParams {
    let mut params = NetworkParams::devnet();
    params.pow_limit = Hash256::from_bytes([0xff; 32]);
    params
}

fn fixture_miner(index: u64) -> PublicKeyHash {
    let mut bytes = [0_u8; 20];
    bytes[..8].copy_from_slice(&index.to_le_bytes());
    bytes[8] = 0x5a;
    PublicKeyHash::from_bytes(bytes)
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
        "gensye-phase11k-{tag}-{}-{stamp}",
        std::process::id()
    ));
    std::fs::create_dir_all(&directory).expect("a disposable directory");
    directory
}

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

fn print_latency(label: &str, samples: &[u128]) {
    let mut sorted = samples.to_vec();
    sorted.sort_unstable();
    let total: u128 = sorted.iter().sum();
    println!(
        "phase11k_latency label={label} count={} total_ms={} p50_us={} p95_us={} max_us={}",
        sorted.len(),
        total / 1_000,
        percentile(&sorted, 0.5),
        percentile(&sorted, 0.95),
        sorted.last().copied().unwrap_or(0),
    );
}

fn build_active_chain(directory: &std::path::Path, height: u64, recipient: PublicKeyHash) {
    let params = relaxed_devnet();
    let policy = DevnetPolicy::default();
    let (store, mut chain, _) =
        ChainStore::open(directory, params, policy).expect("a fresh disposable store");
    for _ in 0..height {
        let block = {
            let mut block = chain
                .prepare_mining_block(recipient, Vec::new())
                .expect("a valid mining template");
            block.mine().expect("relaxed-target DEVNET block must mine");
            chain.add_block(block.clone()).expect("valid active block");
            block
        };
        store
            .commit_chain(&chain, std::slice::from_ref(&block))
            .expect("durable extension");
    }
}

/// One signed transaction spending `funding_height` and creating a large,
/// valid output set. The body size is realistic consensus data, not padding.
fn large_spend(chain: &Blockchain, wallet: &Wallet, funding_height: u64) -> Transaction {
    let coinbase = &chain.blocks()[funding_height as usize].transactions[0];
    let previous = coinbase.outputs[0].clone();
    let total = previous.value.as_base_units();
    let remainder = total.saturating_sub((SIDE_OUTPUTS as u64).saturating_sub(1));
    let mut outputs = Vec::with_capacity(SIDE_OUTPUTS);
    outputs.push(crate::TxOutput {
        value: Amount::from_base_units(remainder),
        recipient: fixture_miner(0x5a).as_bytes().to_vec(),
    });
    for _ in 1..SIDE_OUTPUTS {
        outputs.push(crate::TxOutput {
            value: Amount::from_base_units(1),
            recipient: fixture_miner(0x5a).as_bytes().to_vec(),
        });
    }
    let mut transaction = Transaction {
        version: crate::PROTOCOL_VERSION,
        inputs: vec![crate::TxInput {
            previous_output: Some(crate::OutPoint {
                txid: coinbase.txid(),
                output_index: 0,
            }),
            unlocking_data: Vec::new(),
            sequence: u32::MAX,
        }],
        outputs,
        lock_time: 0,
    };
    wallet
        .sign_transaction(
            &mut transaction,
            std::slice::from_ref(&previous),
            chain.params(),
        )
        .expect("the coinbase owner must sign");
    transaction
}

fn build_side_block(
    active: &Blockchain,
    transactions: &[Transaction],
    fork: u64,
    seed: u8,
) -> Block {
    let mut branch = Blockchain::validated_from_blocks(
        active.params().clone(),
        active.blocks()[..=fork as usize].to_vec(),
    )
    .expect("the active prefix must validate");
    for transaction in transactions {
        branch
            .submit_transaction(transaction.clone())
            .expect("the shared funding spend must be valid on every branch");
    }
    branch
        .mine_pending_to(fixture_miner(seed as u64))
        .expect("relaxed-target DEVNET block must mine")
        .clone()
}

async fn start_on(directory: &std::path::Path) -> NodeHandle {
    let policy = DevnetPolicy {
        max_block_validation_jobs: 2,
        ..DevnetPolicy::default()
    };
    start_node(NodeConfig {
        p2p_listen: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        peers: Vec::new(),
        params: relaxed_devnet(),
        policy,
        node_id: Some(9_960),
        data_dir: Some(directory.to_path_buf()),
        mining_enabled: true,
        ..NodeConfig::default()
    })
    .await
    .expect("a disposable DEVNET node must start")
}

async fn accept(node: &NodeHandle, block: Block) -> BlockOutcome {
    process_incoming_block(&node.inner, block, Some(current_unix_time_secs()))
        .await
        .expect("a valid relaxed-target DEVNET block must be accepted")
}

#[test]
#[ignore = "Phase 11K opt-in DEVNET side-history ownership campaign; run explicitly"]
fn phase11k_side_history_ownership() {
    runtime().block_on(async {
        let directory = disposable_directory("ownership");
        let params = relaxed_devnet();
        let (key, recipient) = key1();
        let wallet = Wallet::from_key_pair(&params, key);
        build_active_chain(&directory, ACTIVE_HEIGHT, recipient);
        let node = start_on(&directory).await;
        let active = {
            let state = node.inner.state.lock().await;
            state.chain.clone()
        };
        assert_eq!(active.height(), ACTIVE_HEIGHT);
        let transactions: Vec<Transaction> = [1_u64, 2, 3]
            .into_iter()
            .map(|height| large_spend(&active, &wallet, height))
            .collect();
        let body_bytes = transactions
            .iter()
            .map(|transaction| transaction.consensus_encode().len())
            .sum::<usize>();
        let rss_before = resident_kib();
        let mut peak_rss = rss_before;
        let db_before = node.snapshot().await.db_bytes.unwrap_or(0);

        let mut side_hashes = Vec::new();
        let mut samples = Vec::new();
        for index in 0..SIDE_BLOCKS {
            let fork = SIDE_FORK_START + (index as u64 % 64);
            let seed = (index % 251) as u8;
            let block = build_side_block(&active, &transactions, fork, seed);
            side_hashes.push(block.hash());
            let started = Instant::now();
            let outcome = accept(&node, block).await;
            samples.push(started.elapsed().as_micros());
            assert_eq!(outcome.accepted.len(), 1);
            assert!(!outcome.reorganized);
            peak_rss = peak_rss.max(resident_kib());
        }
        print_latency("side_admission_large_body", &samples);
        let rss_after = resident_kib();
        let db_after = node.snapshot().await.db_bytes.unwrap_or(0);
        let index_entries = node.inner.state.lock().await.block_index.len();
        let cache_entries = node.inner.side_body_cache.len();
        let cache_bytes = node.inner.side_body_cache.bytes();
        println!(
            "phase11k_ownership height={ACTIVE_HEIGHT} side_blocks={} tx_per_side_block={} tx_bytes_per_block={body_bytes} index_entries={index_entries} cache_entries={cache_entries} cache_bytes={cache_bytes} rss_before_kib={rss_before} rss_after_kib={rss_after} peak_rss_kib={peak_rss} db_before_bytes={db_before} db_after_bytes={db_after}",
            side_hashes.len(),
            transactions.len(),
        );

        let sample_hash = side_hashes[0];
        let cold_started = Instant::now();
        let cold = node.get_block(sample_hash).await.expect("archived body");
        let cold_us = cold_started.elapsed().as_micros();
        let hot_started = Instant::now();
        let hot = node.get_block(sample_hash).await.expect("cached body");
        let hot_us = hot_started.elapsed().as_micros();
        assert_eq!(cold, hot);
        println!(
            "phase11k_serving cold_us={cold_us} hot_us={hot_us} cache_entries={} cache_bytes={}",
            node.inner.side_body_cache.len(),
            node.inner.side_body_cache.bytes()
        );

        let tip_started = Instant::now();
        node.mine(1, fixture_miner(0x5f)).await.unwrap();
        let tip_us = tip_started.elapsed().as_micros();
        println!("phase11k_tip tip_us={tip_us}");

        let tip = node.snapshot().await.best_hash;
        node.shutdown_and_wait().await;
        drop(node);
        let restart_started = Instant::now();
        let reopened = start_on(&directory).await;
        let restart_ms = restart_started.elapsed().as_millis();
        let snapshot = reopened.snapshot().await;
        assert_eq!(snapshot.best_hash, tip);
        let restart_index_entries = reopened.inner.state.lock().await.block_index.len();
        assert_eq!(restart_index_entries, side_hashes.len());
        assert!(reopened.get_block(sample_hash).await.is_some());
        println!(
            "phase11k_restart restart_ms={restart_ms} restart_rss_kib={} restart_index_entries={restart_index_entries}",
            resident_kib()
        );
        reopened.shutdown_and_wait().await;
        drop(reopened);
        std::fs::remove_dir_all(directory).expect("disposable database cleanup");
    });
}
