//! Opt-in Phase 11J deep-fork containment harness.
//!
//! These cases drive the production incoming-block path against disposable
//! DEVNET databases. They measure the work a valid but currently losing deep
//! branch requires, and the work its eventual winning promotion still requires.
//! Every fixture uses a relaxed DEVNET target so fixture construction measures
//! validation bookkeeping rather than mining throughput.
//!
//! Run one case at a time:
//!
//! ```text
//! cargo test -j 1 --locked --release --lib \
//!   network::node::phase11j_harness::phase11j_deep_losing_branch_containment \
//!   -- --ignored --exact --test-threads=1 --nocapture
//! ```

use super::*;

/// Active height for the empty-chain containment case.
const ACTIVE_HEIGHT: u64 = 2_000;
/// Fork point one block past the reversible 64-block journal.
const ANCESTOR_OFFSET: u64 = 65;
/// A 60-block branch at a 65-deep fork cannot yet win; 66 blocks are required.
const LOSING_BRANCH: usize = 60;
/// Active height for the transaction-bearing containment case.
const SIGNED_ACTIVE_HEIGHT: u64 = 1_000;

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
        "gensye-phase11j-{tag}-{}-{stamp}",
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
        "phase11j_latency label={label} count={} total_ms={} p50_us={} p95_us={} max_us={}",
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

fn build_empty_chain(directory: &std::path::Path, height: u64) {
    let params = relaxed_devnet();
    let policy = DevnetPolicy::default();
    let (store, mut chain, _) =
        ChainStore::open(directory, params, policy).expect("a fresh disposable store");
    for _ in 0..height {
        let block = mine_tip(&mut chain, fixture_miner(0x77));
        store
            .commit_chain(&chain, std::slice::from_ref(&block))
            .expect("durable extension");
    }
}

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
/// after the initial maturity window.
fn build_transaction_chain(directory: &std::path::Path, height: u64) {
    let params = relaxed_devnet();
    let policy = DevnetPolicy::default();
    let (store, mut chain, _) =
        ChainStore::open(directory, params.clone(), policy).expect("a fresh disposable store");
    let (key, recipient) = key1();
    let wallet = Wallet::from_key_pair(&params, key);
    for index in 0..height {
        if index >= 3 {
            let spend = signed_spend(&chain, &wallet, index - 2, 1_000);
            chain
                .submit_transaction(spend)
                .expect("a matured coinbase spend must be admitted");
        }
        let block = mine_tip(&mut chain, recipient);
        store
            .commit_chain(&chain, std::slice::from_ref(&block))
            .expect("durable extension");
    }
}

async fn start_on(directory: &std::path::Path, max_jobs: usize) -> NodeHandle {
    start_on_with_mining(directory, max_jobs, false).await
}

async fn start_on_with_mining(
    directory: &std::path::Path,
    max_jobs: usize,
    mining_enabled: bool,
) -> NodeHandle {
    let policy = DevnetPolicy {
        max_block_validation_jobs: max_jobs,
        ..DevnetPolicy::default()
    };
    start_node(NodeConfig {
        p2p_listen: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        peers: Vec::new(),
        params: relaxed_devnet(),
        policy,
        node_id: Some(9_950),
        data_dir: Some(directory.to_path_buf()),
        mining_enabled,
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

fn mine_branch(base: &Blockchain, count: usize, seed: u64) -> (Blockchain, Vec<Block>) {
    let mut chain = base.clone();
    let mut blocks = Vec::with_capacity(count);
    for _ in 0..count {
        blocks.push(mine_tip(&mut chain, fixture_miner(seed)));
    }
    (chain, blocks)
}

/// Empty-chain containment: a 60-block branch 65 blocks deep is retained
/// entirely without replay; its eventual winning block triggers exactly one
/// full replay and an exact canonical switch.
#[test]
#[ignore = "Phase 11J opt-in DEVNET deep-fork containment campaign; run explicitly"]
fn phase11j_deep_losing_branch_containment() {
    runtime().block_on(async {
        let directory = disposable_directory("containment");
        build_empty_chain(&directory, ACTIVE_HEIGHT);
        let node = start_on(&directory, 2).await;
        assert_eq!(node.snapshot().await.height, ACTIVE_HEIGHT);
        let ancestor = ACTIVE_HEIGHT - ANCESTOR_OFFSET;
        let base = branch_base(&node, ancestor).await;
        let (mut branch, blocks) = mine_branch(&base, LOSING_BRANCH, 0xa1);
        assert!(branch.height() < ACTIVE_HEIGHT);

        let rss_before = resident_kib();
        node.reset_validation_cost();
        crate::crypto::reset_signature_verifications();
        let mut samples = Vec::with_capacity(blocks.len());
        for block in &blocks {
            let started = Instant::now();
            let outcome = accept(&node, block.clone()).await;
            samples.push(started.elapsed().as_micros());
            assert_eq!(outcome.deferred, vec![block.hash()]);
            assert!(outcome.accepted.is_empty());
            assert!(!outcome.reorganized);
        }
        let cost = node.validation_cost();
        let verifications = crate::crypto::signature_verifications();
        let rss_after = resident_kib();
        let deferred = node.inner.state.lock().await.deferred_branches.len();
        print_latency("losing_deep_branch", &samples);
        println!(
            "phase11j_containment height={ACTIVE_HEIGHT} ancestor={ancestor} branch={LOSING_BRANCH} deferred={deferred} copied_history_blocks={} signature_verifications={} validation_ms={} rss_before_kib={rss_before} rss_after_kib={rss_after}",
            cost.copied_history_blocks,
            verifications,
            cost.validation_nanos / 1_000_000,
        );
        assert_eq!(cost.copied_history_blocks, 0);
        assert_eq!(verifications, 0);
        assert_eq!(deferred, LOSING_BRANCH);

        // Extend to the first block that strictly exceeds active work.
        node.reset_validation_cost();
        crate::crypto::reset_signature_verifications();
        let mut promotion_blocks = 0_u128;
        let mut reorganized = false;
        let mut promotion_samples = Vec::new();
        for _ in 0..(ANCESTOR_OFFSET as usize - LOSING_BRANCH + 1) {
            let block = mine_tip(&mut branch, fixture_miner(0xa2));
            let started = Instant::now();
            let outcome = accept(&node, block).await;
            promotion_samples.push(started.elapsed().as_micros());
            promotion_blocks += 1;
            reorganized |= outcome.reorganized;
        }
        let promotion = node.validation_cost();
        let promotion_verifications = crate::crypto::signature_verifications();
        print_latency("winning_promotion", &promotion_samples);
        println!(
            "phase11j_promotion height={ACTIVE_HEIGHT} extension_blocks={promotion_blocks} copied_history_blocks={} signature_verifications={} validation_ms={}",
            promotion.copied_history_blocks,
            promotion_verifications,
            promotion.validation_nanos / 1_000_000,
        );
        assert!(reorganized, "the branch must win on strictly greater work");
        assert!(
            promotion.copied_history_blocks > 0,
            "the winning candidate must receive full replay"
        );
        let snapshot = node.snapshot().await;
        assert_eq!(snapshot.height, ACTIVE_HEIGHT + 1);
        {
            let state = node.inner.state.lock().await;
            assert_eq!(state.chain.blocks(), branch.blocks());
            assert_eq!(state.chain.utxos(), branch.utxos());
            assert_eq!(state.chain.cumulative_work(), branch.cumulative_work());
            assert_eq!(state.deferred_branches.len(), 0);
        }

        node.shutdown_and_wait().await;
        drop(node);
        let reopened = start_on(&directory, 2).await;
        let snapshot = reopened.snapshot().await;
        assert_eq!(snapshot.height, ACTIVE_HEIGHT + 1);
        assert_eq!(snapshot.best_hash, branch.tip().hash());
        reopened.shutdown_and_wait().await;
        drop(reopened);
        std::fs::remove_dir_all(directory).expect("disposable database cleanup");
    });
}

/// Honest tip progress while a deep losing branch is retained, followed by the
/// branch overtaking after the active tip advances.
#[test]
#[ignore = "Phase 11J opt-in DEVNET honest-progress campaign; run explicitly"]
fn phase11j_honest_tip_progress_during_deferred_branch() {
    runtime().block_on(async {
        let directory = disposable_directory("progress");
        build_empty_chain(&directory, ACTIVE_HEIGHT);
        let node = start_on_with_mining(&directory, 2, true).await;
        let ancestor = ACTIVE_HEIGHT - ANCESTOR_OFFSET;
        let base = branch_base(&node, ancestor).await;
        let (mut branch, blocks) = mine_branch(&base, LOSING_BRANCH, 0xc1);
        for block in &blocks {
            let outcome = accept(&node, block.clone()).await;
            assert_eq!(outcome.deferred, vec![block.hash()]);
        }
        assert_eq!(node.inner.state.lock().await.deferred_branches.len(), 60);

        let started = Instant::now();
        let mined = node
            .mine(1, fixture_miner(0xc2))
            .await
            .expect("honest mining must progress");
        let tip_us = started.elapsed().as_micros();
        let snapshot = node.snapshot().await;
        assert_eq!(snapshot.height, ACTIVE_HEIGHT + 1);
        assert_eq!(snapshot.best_hash, mined[0]);
        println!(
            "phase11j_tip_progress height={} tip_us={tip_us} deferred={}",
            snapshot.height,
            node.inner.state.lock().await.deferred_branches.len(),
        );

        // The branch is still behind the advanced tip and must overtake only
        // when it strictly exceeds its work.
        let mut reorganized = false;
        for _ in 0..(ANCESTOR_OFFSET as usize - LOSING_BRANCH + 2) {
            let block = mine_tip(&mut branch, fixture_miner(0xc3));
            let outcome = accept(&node, block).await;
            reorganized |= outcome.reorganized;
        }
        assert!(reorganized, "the retained branch must still overtake");
        let snapshot = node.snapshot().await;
        assert_eq!(snapshot.height, ACTIVE_HEIGHT + 2);
        assert_eq!(snapshot.best_hash, branch.tip().hash());
        {
            let state = node.inner.state.lock().await;
            assert_eq!(state.chain.blocks(), branch.blocks());
            assert_eq!(state.chain.utxos(), branch.utxos());
        }
        node.shutdown_and_wait().await;
        drop(node);
        std::fs::remove_dir_all(directory).expect("disposable database cleanup");
    });
}

/// Transaction-bearing containment: admitting the losing branch verifies no
/// historical signatures; only the eventual winning replay does.
#[test]
#[ignore = "Phase 11J opt-in DEVNET signed deep-fork campaign; run explicitly"]
fn phase11j_signed_losing_branch_skips_historical_signatures() {
    runtime().block_on(async {
        let directory = disposable_directory("signed");
        build_transaction_chain(&directory, SIGNED_ACTIVE_HEIGHT);
        let node = start_on(&directory, 2).await;
        assert_eq!(node.snapshot().await.height, SIGNED_ACTIVE_HEIGHT);
        let ancestor = SIGNED_ACTIVE_HEIGHT - ANCESTOR_OFFSET;
        let base = branch_base(&node, ancestor).await;
        let (mut branch, blocks) = mine_branch(&base, LOSING_BRANCH, 0xb1);

        node.reset_validation_cost();
        crate::crypto::reset_signature_verifications();
        let mut samples = Vec::new();
        for block in &blocks {
            let started = Instant::now();
            let outcome = accept(&node, block.clone()).await;
            samples.push(started.elapsed().as_micros());
            assert_eq!(outcome.deferred, vec![block.hash()]);
            assert!(!outcome.reorganized);
        }
        let cost = node.validation_cost();
        let verifications = crate::crypto::signature_verifications();
        print_latency("signed_losing_branch", &samples);
        println!(
            "phase11j_signed_containment height={SIGNED_ACTIVE_HEIGHT} ancestor={ancestor} branch={LOSING_BRANCH} copied_history_blocks={} signature_verifications={} validation_ms={}",
            cost.copied_history_blocks,
            verifications,
            cost.validation_nanos / 1_000_000,
        );
        assert_eq!(cost.copied_history_blocks, 0);
        assert_eq!(verifications, 0);

        node.reset_validation_cost();
        crate::crypto::reset_signature_verifications();
        let mut reorganized = false;
        for _ in 0..(ANCESTOR_OFFSET as usize - LOSING_BRANCH + 1) {
            let block = mine_tip(&mut branch, fixture_miner(0xb2));
            let outcome = accept(&node, block).await;
            reorganized |= outcome.reorganized;
        }
        let promotion = node.validation_cost();
        let promotion_verifications = crate::crypto::signature_verifications();
        println!(
            "phase11j_signed_promotion height={SIGNED_ACTIVE_HEIGHT} copied_history_blocks={} signature_verifications={} validation_ms={}",
            promotion.copied_history_blocks,
            promotion_verifications,
            promotion.validation_nanos / 1_000_000,
        );
        assert!(reorganized);
        assert!(
            promotion_verifications > 900,
            "the winning replay must verify the historical signed spends"
        );
        {
            let state = node.inner.state.lock().await;
            assert_eq!(state.chain.blocks(), branch.blocks());
            assert_eq!(state.chain.utxos(), branch.utxos());
        }
        node.shutdown_and_wait().await;
        drop(node);
        std::fs::remove_dir_all(directory).expect("disposable database cleanup");
    });
}
