//! Phase 11I reorganization-scaling harness.
//!
//! Everything here is opt-in, `#[ignore]`d, test-only production-path
//! measurement. It exists to quantify the cost of a journal-covered
//! reorganization as the active chain grows, without changing any consensus or
//! persistence behaviour.
//!
//! Fixtures are disposable DEVNET databases below the platform temporary
//! directory. They use the production node entry point
//! ([`process_incoming_block`]) and a relaxed DEVNET target so fixture
//! construction measures the node's bookkeeping rather than the host's mining
//! throughput.
//!
//! Run one case at a time:
//!
//! ```text
//! cargo test -j 1 --locked --lib \
//!   network::node::phase11i_harness::phase11i_reorg_scaling \
//!   -- --ignored --exact --test-threads=1 --nocapture
//! ```

use super::*;

const REORG_SCALES: [u64; 3] = [1_000, 10_000, 25_000];
const SHALLOW_CYCLES: usize = 10;
const FIXTURE_COMMIT_STRIDE: u64 = 50;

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
        "gensye-phase11i-{tag}-{}-{stamp}",
        std::process::id()
    ));
    std::fs::create_dir_all(&directory).expect("a disposable directory");
    directory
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
        "phase11i_latency label={label} count={} total_ms={} p50_us={} p95_us={} max_us={}",
        sorted.len(),
        total / 1_000,
        percentile(&sorted, 0.5),
        percentile(&sorted, 0.95),
        sorted.last().copied().unwrap_or(0),
    );
}

fn mine_tip(chain: &mut Blockchain, recipient: PublicKeyHash) -> Block {
    chain
        .mine_pending_to(recipient)
        .expect("relaxed-target DEVNET block must mine")
        .clone()
}

/// A signed spend of the coinbase at `funding_height`, paying `fee` base units.
fn signed_spend(chain: &Blockchain, wallet: &Wallet, funding_height: u64, fee: u64) -> Transaction {
    let coinbase = &chain.blocks()[funding_height as usize].transactions[0];
    let previous = coinbase.outputs[0].clone();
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
        outputs: vec![crate::TxOutput {
            value: previous
                .value
                .checked_sub(Amount::from_base_units(fee))
                .expect("the fixture fee fits the coinbase"),
            recipient: fixture_miner(0x5a).as_bytes().to_vec(),
        }],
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

/// Builds a transaction-bearing active chain with one signed spend per block
/// after the initial maturity window. Blocks are committed in bounded batches,
/// which reduces fixture fsyncs without changing the final database content.
fn build_transaction_chain(directory: &std::path::Path, height: u64) {
    let params = relaxed_devnet();
    let policy = DevnetPolicy::default();
    let (store, mut chain, _) =
        ChainStore::open(directory, params.clone(), policy).expect("a fresh disposable store");
    let (key, recipient) = key1();
    let wallet = Wallet::from_key_pair(&params, key);
    let mut pending = Vec::new();
    for index in 0..height {
        if index >= 3 {
            let spend = signed_spend(&chain, &wallet, index - 2, 1_000);
            chain
                .submit_transaction(spend)
                .expect("a matured coinbase spend must be admitted");
        }
        pending.push(mine_tip(&mut chain, recipient));
        if pending.len() as u64 >= FIXTURE_COMMIT_STRIDE || index + 1 == height {
            store
                .commit_chain(&chain, &pending)
                .expect("durable extension");
            pending.clear();
        }
    }
}

async fn start_on(directory: &std::path::Path) -> NodeHandle {
    start_node(NodeConfig {
        p2p_listen: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        peers: Vec::new(),
        params: relaxed_devnet(),
        policy: DevnetPolicy {
            max_block_validation_jobs: 2,
            ..DevnetPolicy::default()
        },
        node_id: Some(9_950),
        data_dir: Some(directory.to_path_buf()),
        mining_enabled: false,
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

fn mine_branch(base: &Blockchain, count: usize, seed: u64) -> Vec<Block> {
    let mut chain = base.clone();
    let mut blocks = Vec::with_capacity(count);
    for _ in 0..count {
        blocks.push(mine_tip(&mut chain, fixture_miner(seed)));
    }
    blocks
}

fn run_scale(height: u64) {
    let scope = format!("reorg-{height}");
    let directory = disposable_directory(&scope);
    let build_started = Instant::now();
    build_transaction_chain(&directory, height);
    println!(
        "phase11i_build scope={scope} height={height} build_ms={}",
        build_started.elapsed().as_millis()
    );

    let runtime = runtime();
    runtime.block_on(async {
        let node = start_on(&directory).await;
        assert_eq!(node.snapshot().await.height, height);

        // Journal-covered shallow reorganization: detach three, attach four.
        // The final attached block is the one that installs the new active
        // chain, so its install counter isolates the bookkeeping corrected by
        // this campaign.
        let mut totals = Vec::new();
        let mut installs = Vec::new();
        let mut persists = Vec::new();
        for cycle in 0..SHALLOW_CYCLES as u64 {
            let current = node.snapshot().await.height;
            let base = branch_base(&node, current - 3).await;
            // Reuse the active branch's transaction mix by re-signing only
            // after the maturity window; the branch itself is coinbase-only so
            // the measurement is not dominated by fixture signature work.
            let blocks = mine_branch(&base, 4, 0x11_000 + cycle);
            node.reset_validation_cost();
            let started = Instant::now();
            let mut reorganized = false;
            for block in blocks {
                let outcome = accept(&node, block).await;
                reorganized |= outcome.reorganized;
            }
            totals.push(started.elapsed().as_micros());
            assert!(reorganized, "four blocks must win over three");
            let cost = node.validation_cost();
            installs.push(u128::from(cost.install_nanos / 1_000));
            persists.push(u128::from(cost.persist_nanos / 1_000));
        }
        print_latency(&format!("{scope}_cycle_total"), &totals);
        print_latency(&format!("{scope}_install"), &installs);
        print_latency(&format!("{scope}_persist"), &persists);

        // One journal-boundary reorganization (detach 60, attach 61) to show
        // that the corrected path scales with the changed suffix rather than
        // with the active height.
        let current = node.snapshot().await.height;
        let base = branch_base(&node, current - 60).await;
        let blocks = mine_branch(&base, 61, 0x12_000);
        node.reset_validation_cost();
        let started = Instant::now();
        let mut reorganized = false;
        for block in blocks {
            let outcome = accept(&node, block).await;
            reorganized |= outcome.reorganized;
        }
        let elapsed = started.elapsed().as_micros();
        assert!(reorganized, "61 blocks must win over 60");
        let cost = node.validation_cost();
        println!(
            "phase11i_boundary scope={scope} detach=60 attach=61 total_us={elapsed} install_us={} persist_us={} validation_us={}",
            cost.install_nanos / 1_000,
            cost.persist_nanos / 1_000,
            cost.validation_nanos / 1_000,
        );

        node.shutdown_and_wait().await;
        drop(node);
    });

    std::fs::remove_dir_all(&directory).expect("disposable database cleanup");
}

#[test]
#[ignore = "Phase 11I opt-in DEVNET reorganization-scaling measurement; run explicitly"]
fn phase11i_reorg_scaling() {
    for height in REORG_SCALES {
        run_scale(height);
    }
}
