//! Opt-in Phase 11D.1 side-branch retention and resource-exhaustion harness.
//!
//! Every fixture is a disposable DEVNET database in the platform temporary
//! directory. The node binds only to an ephemeral loopback port, all blocks are
//! mined against a relaxed DEVNET target, and no fixture reads or writes an
//! operator data directory. The harness drives the ordinary incoming-block
//! acceptance path, so side branches are admitted exactly as a remote peer
//! would admit them.
//!
//! The measurements separate three quantities that are often conflated:
//! retained side-block bytes, persistent database bytes, and the validation
//! work required to admit each new side block. A side block can be small while
//! its admission cost is proportional to the entire ancestry it extends.

use super::*;

/// Active-chain heights measured for the baseline.
const ACTIVE_SCALES: [u64; 3] = [100, 1_000, 5_000];
/// Numbers of retained side blocks measured by the repeated short-fork case.
const SIDE_SCALES: [usize; 3] = [100, 1_000, 5_000];
/// Deep admission is quadratic in branch depth; 1,000 is the feasible ceiling
/// for one bounded run. The 5,000-block retention scale is measured separately
/// by the flat-cost repeated-fork case.
const DEEP_SCALES: [usize; 2] = [100, 1_000];
/// Active height for the deep-branch measurements: large enough that a
/// 1,000-block branch never overtakes it.
const DEEP_ACTIVE_HEIGHT: u64 = 2_000;
/// Fork point just beyond the reversible journal's 64-block coverage.
const DEEP_ANCESTOR: u64 = 935;
/// Branch length used to expose the journal-boundary cost cliff.
const CLIFF_BRANCH: usize = 60;
/// Active height for the bounded history-scale replay comparison.
const HISTORY_SCALE_HEIGHT: u64 = 5_000;
/// Branch length for that comparison: short enough to stay feasible while the
/// deep arm still pays one whole-history replay per admitted block.
const HISTORY_SCALE_BRANCH: usize = 10;

fn relaxed_devnet() -> NetworkParams {
    let mut params = NetworkParams::devnet();
    // Every hash satisfies the target, so fixture construction measures the
    // node's validation work rather than the host's mining throughput.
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
        "gensye-phase11d1-{tag}-{}-{stamp}",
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

fn print_admission(label: &str, samples: &[u128]) {
    let mut sorted = samples.to_vec();
    sorted.sort_unstable();
    let total: u128 = sorted.iter().sum();
    println!(
        "phase11d1_admission label={label} count={} total_ms={} p50_us={} p95_us={} max_us={}",
        sorted.len(),
        total / 1_000,
        percentile(&sorted, 0.5),
        percentile(&sorted, 0.95),
        sorted.last().copied().unwrap_or(0),
    );
}

fn print_deciles(label: &str, samples: &[u128]) {
    let mut sorted = samples.to_vec();
    sorted.sort_unstable();
    for fraction in [0.0, 0.1, 0.25, 0.5, 0.75, 0.9, 0.99] {
        println!(
            "phase11d1_decile label={label} fraction={fraction:.2} us={}",
            percentile(&sorted, fraction)
        );
    }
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
    let policy = DevnetPolicy {
        max_block_validation_jobs: max_jobs,
        ..DevnetPolicy::default()
    };
    start_node(NodeConfig {
        p2p_listen: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        peers: Vec::new(),
        params: relaxed_devnet(),
        policy,
        node_id: Some(9_940),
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

#[derive(Clone, Copy, Debug, Default)]
struct Footprint {
    rss_kib: u64,
    db_bytes: u64,
    chain_blocks: usize,
    chain_encoded_bytes: usize,
    side_blocks: usize,
    side_encoded_bytes: usize,
    orphan_blocks: usize,
    orphan_bytes: usize,
    utxo_entries: usize,
    spent_entries: usize,
    seen_entries: usize,
}

async fn footprint(node: &NodeHandle) -> Footprint {
    let snapshot = node.snapshot().await;
    let state = node.inner.state.lock().await;
    let mut footprint = Footprint {
        rss_kib: resident_kib(),
        db_bytes: snapshot.db_bytes.unwrap_or(0),
        chain_blocks: state.chain.blocks().len(),
        side_blocks: state.block_index.len(),
        orphan_blocks: state.orphans.len(),
        orphan_bytes: state.orphans.total_bytes(),
        utxo_entries: state.chain.utxos().len(),
        spent_entries: state.chain.utxos().spent_outpoints().count(),
        seen_entries: state.chain.utxos().seen_transaction_ids().count(),
        ..Footprint::default()
    };
    for block in state.chain.blocks() {
        footprint.chain_encoded_bytes += encode_block(block).len();
    }
    // Side bodies are durable in a store-backed fixture; the footprint reports
    // their membership count and the database size separately.
    footprint.side_encoded_bytes = 0;
    footprint
}

async fn print_footprint(scenario: &str, tag: &str, node: &NodeHandle) {
    let footprint = footprint(node).await;
    println!(
        "phase11d1_footprint scenario={scenario} tag={tag} rss_kib={} db_bytes={} chain_blocks={} chain_encoded_bytes={} side_blocks={} side_encoded_bytes={} orphan_blocks={} orphan_bytes={} utxo_entries={} spent_entries={} seen_entries={}",
        footprint.rss_kib,
        footprint.db_bytes,
        footprint.chain_blocks,
        footprint.chain_encoded_bytes,
        footprint.side_blocks,
        footprint.side_encoded_bytes,
        footprint.orphan_blocks,
        footprint.orphan_bytes,
        footprint.utxo_entries,
        footprint.spent_entries,
        footprint.seen_entries,
    );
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

fn mine_signed_branch(
    base: &Blockchain,
    count: usize,
    key: KeyPair,
    recipient: PublicKeyHash,
) -> Vec<Block> {
    let params = base.params().clone();
    let wallet = Wallet::from_key_pair(&params, key);
    let mut chain = base.clone();
    let start_height = chain.height();
    let mut blocks = Vec::with_capacity(count);
    for _ in 0..count {
        let next_height = chain.height() + 1;
        if next_height >= start_height + 3 {
            let spend = signed_spend(&chain, &wallet, next_height - 2, 1_000);
            chain
                .submit_transaction(spend)
                .expect("a matured branch coinbase spend must be admitted");
        }
        blocks.push(mine_tip(&mut chain, recipient));
    }
    blocks
}

fn disconnected_block(template: &Block, index: u64) -> Block {
    let mut block = template.clone();
    let mut parent = [0_u8; 32];
    parent[..8].copy_from_slice(&index.to_le_bytes());
    parent[8..16].copy_from_slice(b"orphan!!");
    block.header.previous_block_hash = Hash256::from_bytes(parent);
    block.header.nonce = 0;
    block.mine().expect("relaxed-target orphan search");
    block
}

#[test]
#[ignore = "Phase 11D.1 opt-in DEVNET active-chain baseline; run explicitly"]
fn phase11d1_active_chain_baseline() {
    runtime().block_on(async {
        for height in ACTIVE_SCALES {
            let directory = disposable_directory(&format!("active-{height}"));
            let build_started = Instant::now();
            build_empty_chain(&directory, height);
            println!(
                "phase11d1_build scenario=active height={height} build_ms={}",
                build_started.elapsed().as_millis()
            );
            let node = start_on(&directory, 2).await;
            assert_eq!(node.snapshot().await.height, height);
            print_footprint("active", "startup", &node).await;

            let mut samples = Vec::new();
            for index in 0..6 {
                let mut block = {
                    let state = node.inner.state.lock().await;
                    state
                        .chain
                        .prepare_mining_block(fixture_miner(0xa0 + index), Vec::new())
                        .expect("candidate construction")
                };
                block.mine().expect("relaxed-target search");
                let started = Instant::now();
                let outcome = accept(&node, block).await;
                samples.push(started.elapsed().as_micros());
                assert_eq!(outcome.accepted.len(), 1);
            }
            print_admission("active_tip", &samples);
            let tip = node.snapshot().await.best_hash;
            let tip_height = node.snapshot().await.height;
            print_footprint("active", "post-extension", &node).await;

            node.shutdown_and_wait().await;
            drop(node);
            let restart_started = Instant::now();
            let reopened = start_on(&directory, 2).await;
            println!(
                "phase11d1_restart scenario=active height={height} restart_ms={}",
                restart_started.elapsed().as_millis()
            );
            let snapshot = reopened.snapshot().await;
            assert_eq!(snapshot.height, tip_height);
            assert_eq!(snapshot.best_hash, tip);
            print_footprint("active", "restart", &reopened).await;
            reopened.shutdown_and_wait().await;
            drop(reopened);
            std::fs::remove_dir_all(&directory).expect("disposable database cleanup");
        }
    });
}

#[test]
#[ignore = "Phase 11D.1 opt-in DEVNET repeated-short-fork retention; run explicitly"]
fn phase11d1_repeated_short_forks() {
    runtime().block_on(async {
        let height = 1_000;
        let directory = disposable_directory("short-forks");
        build_empty_chain(&directory, height);
        let node = start_on(&directory, 2).await;
        assert_eq!(node.snapshot().await.height, height);

        // A five-block fork off an ancestor eight blocks below the tip can
        // never overtake the active chain, so every accepted block remains a
        // side block.
        let ancestor = height - 8;
        let base = branch_base(&node, ancestor).await;
        let mut fork = 0_u64;
        let mut admitted = 0_usize;
        for target in SIDE_SCALES {
            let mut samples = Vec::new();
            while admitted < target {
                // Offset the fork miner from the active-chain miner so a
                // generated fork can never reproduce an active block body.
                let blocks = mine_branch(&base, 5, 0x1000 + fork);
                fork += 1;
                for block in blocks {
                    let started = Instant::now();
                    let outcome = accept(&node, block).await;
                    samples.push(started.elapsed().as_micros());
                    assert_eq!(outcome.accepted.len(), 1);
                    assert!(!outcome.reorganized, "a short fork must never win");
                    admitted += 1;
                }
            }
            print_admission(&format!("short_forks_target_{target}"), &samples);
            print_footprint("short_forks", &format!("target_{target}"), &node).await;
        }

        let tip = node.snapshot().await.best_hash;
        node.shutdown_and_wait().await;
        drop(node);
        let restart_started = Instant::now();
        let reopened = start_on(&directory, 2).await;
        println!(
            "phase11d1_restart scenario=short_forks side_blocks={admitted} restart_ms={}",
            restart_started.elapsed().as_millis()
        );
        let snapshot = reopened.snapshot().await;
        assert_eq!(snapshot.height, height, "no fork may change the active tip");
        assert_eq!(snapshot.best_hash, tip);
        print_footprint("short_forks", "restart", &reopened).await;
        let footprint = footprint(&reopened).await;
        assert_eq!(footprint.side_blocks, admitted);
        reopened.shutdown_and_wait().await;
        drop(reopened);
        std::fs::remove_dir_all(&directory).expect("disposable database cleanup");
    });
}

#[test]
#[ignore = "Phase 11D.1 opt-in DEVNET journal-boundary cost cliff; run explicitly"]
fn phase11d1_near_tip_depth_cliff() {
    runtime().block_on(async {
        let height = 1_000_u64;
        for (label, ancestor) in [
            ("journal_covered_64", height - 64),
            ("fallback_65", height - 65),
        ] {
            let directory = disposable_directory(label);
            build_empty_chain(&directory, height);
            let node = start_on(&directory, 2).await;
            let base = branch_base(&node, ancestor).await;
            let blocks = mine_branch(&base, CLIFF_BRANCH, 0x92);
            node.reset_validation_cost();
            let mut samples = Vec::new();
            for block in blocks {
                let started = Instant::now();
                let outcome = accept(&node, block).await;
                samples.push(started.elapsed().as_micros());
                assert_eq!(outcome.accepted.len(), 1);
                assert!(!outcome.reorganized);
            }
            print_admission(label, &samples);
            print_deciles(label, &samples);
            let cost = node.validation_cost();
            println!(
                "phase11d1_validation scenario={label} ancestor={ancestor} invocations={} validation_ms={} install_ms={} persist_transactions={}",
                cost.invocations,
                cost.validation_nanos / 1_000_000,
                cost.install_nanos / 1_000_000,
                cost.persist_transactions,
            );
            print_footprint("cliff", label, &node).await;
            node.shutdown_and_wait().await;
            drop(node);
            std::fs::remove_dir_all(&directory).expect("disposable database cleanup");
        }
    });
}

#[test]
#[ignore = "Phase 11D.1 opt-in DEVNET opposing-reorganization retention; run explicitly"]
fn phase11d1_opposing_reorganizations() {
    runtime().block_on(async {
        let height = 1_000_u64;
        let directory = disposable_directory("opposing-reorgs");
        build_empty_chain(&directory, height);
        let node = start_on(&directory, 2).await;
        let mut reorgs = Vec::new();
        for cycle in 0..20_u64 {
            let current_height = node.snapshot().await.height;
            let base = branch_base(&node, current_height - 3).await;
            let blocks = mine_branch(&base, 4, 0xa0 + cycle);
            let mut cycle_time = 0_u128;
            let mut reorganized = false;
            for block in blocks {
                let started = Instant::now();
                let outcome = accept(&node, block).await;
                cycle_time += started.elapsed().as_micros();
                reorganized |= outcome.reorganized;
            }
            assert!(reorganized, "the four-block branch must win over three");
            reorgs.push(cycle_time);
            if (cycle + 1) % 5 == 0 {
                print_footprint("opposing_reorgs", &format!("cycle_{}", cycle + 1), &node).await;
            }
        }
        print_admission("opposing_reorg_cycles", &reorgs);
        let tip = node.snapshot().await.best_hash;
        let tip_height = node.snapshot().await.height;
        let before_restart = footprint(&node).await;
        assert_eq!(before_restart.side_blocks, 60);

        node.shutdown_and_wait().await;
        drop(node);
        let restart_started = Instant::now();
        let reopened = start_on(&directory, 2).await;
        println!(
            "phase11d1_restart scenario=opposing_reorgs side_blocks={} restart_ms={}",
            before_restart.side_blocks,
            restart_started.elapsed().as_millis()
        );
        let snapshot = reopened.snapshot().await;
        assert_eq!(snapshot.height, tip_height);
        assert_eq!(snapshot.best_hash, tip);
        print_footprint("opposing_reorgs", "restart", &reopened).await;
        assert_eq!(footprint(&reopened).await.side_blocks, 60);
        reopened.shutdown_and_wait().await;
        drop(reopened);
        std::fs::remove_dir_all(&directory).expect("disposable database cleanup");
    });
}

#[test]
#[ignore = "Phase 11D.1 opt-in DEVNET orphan-pool bound control; run explicitly"]
fn phase11d1_orphan_retention_bound() {
    runtime().block_on(async {
        let directory = disposable_directory("orphan-bound");
        build_empty_chain(&directory, 100);
        let node = start_on(&directory, 2).await;
        let template = {
            let state = node.inner.state.lock().await;
            state.chain.blocks()[1].clone()
        };
        let policy = DevnetPolicy::default();
        for index in 0..500_u64 {
            let block = disconnected_block(&template, index);
            let outcome = accept(&node, block).await;
            assert!(outcome.accepted.is_empty());
            if (index + 1) % 100 == 0 {
                let snapshot = node.snapshot().await;
                println!(
                    "phase11d1_orphans submitted={} orphan_blocks={} orphan_bytes={}",
                    index + 1,
                    snapshot.orphan_block_count,
                    snapshot.orphan_bytes,
                );
                assert!(snapshot.orphan_block_count <= policy.max_orphan_blocks);
                assert!(snapshot.orphan_bytes <= policy.max_orphan_bytes);
            }
        }
        print_footprint("orphan_bound", "final", &node).await;
        node.shutdown_and_wait().await;
        drop(node);
        std::fs::remove_dir_all(&directory).expect("disposable database cleanup");
    });
}

#[test]
#[ignore = "Phase 11D.1 opt-in DEVNET signed deep-branch replay; run explicitly"]
fn phase11d1_signed_deep_branch_cost() {
    runtime().block_on(async {
        let height = 500_u64;
        let directory = disposable_directory("signed-deep");
        build_transaction_chain(&directory, height);
        let node = start_on(&directory, 2).await;
        assert_eq!(node.snapshot().await.height, height);
        print_footprint("signed_deep", "startup", &node).await;

        let (key, recipient) = key1();
        let wallet = Wallet::from_key_pair(&relaxed_devnet(), key.clone());
        let mut active_samples = Vec::new();
        crate::crypto::reset_signature_verifications();
        for _ in 0..50 {
            let mut block = {
                let state = node.inner.state.lock().await;
                let next_height = state.chain.height() + 1;
                let spend = signed_spend(&state.chain, &wallet, next_height - 2, 1_000);
                state
                    .chain
                    .prepare_mining_block(recipient, vec![spend])
                    .expect("active transaction candidate")
            };
            block.mine().expect("relaxed-target search");
            let started = Instant::now();
            let outcome = accept(&node, block).await;
            active_samples.push(started.elapsed().as_micros());
            assert_eq!(outcome.accepted.len(), 1);
        }
        let active_verifications = crate::crypto::signature_verifications();
        print_admission("signed_active_tip", &active_samples);
        println!(
            "phase11d1_signatures scenario=active_tip blocks=50 verifications={active_verifications}"
        );
        print_footprint("signed_deep", "after_active", &node).await;

        let current_height = node.snapshot().await.height;
        let base = branch_base(&node, current_height - 65).await;
        let blocks = mine_signed_branch(&base, 50, key, recipient);
        crate::crypto::reset_signature_verifications();
        let mut side_samples = Vec::new();
        for block in blocks {
            let started = Instant::now();
            let outcome = accept(&node, block).await;
            side_samples.push(started.elapsed().as_micros());
            assert_eq!(outcome.accepted.len(), 1);
            assert!(!outcome.reorganized);
        }
        let side_verifications = crate::crypto::signature_verifications();
        print_admission("signed_deep_branch", &side_samples);
        println!(
            "phase11d1_signatures scenario=deep_side_branch blocks=50 verifications={side_verifications} active_verifications={active_verifications}"
        );
        print_footprint("signed_deep", "after_side", &node).await;
        node.shutdown_and_wait().await;
        drop(node);
        std::fs::remove_dir_all(&directory).expect("disposable database cleanup");
    });
}

#[test]
#[ignore = "Phase 11D.1 opt-in DEVNET deep-side-branch retention; run explicitly"]
fn phase11d1_deep_side_branch() {
    runtime().block_on(async {
        let directory = disposable_directory("deep-branch");
        build_empty_chain(&directory, DEEP_ACTIVE_HEIGHT);
        let node = start_on(&directory, 2).await;
        assert_eq!(node.snapshot().await.height, DEEP_ACTIVE_HEIGHT);
        print_footprint("deep_branch", "startup", &node).await;

        let base = branch_base(&node, DEEP_ANCESTOR).await;
        let blocks = mine_branch(&base, 1_000, 0x91);
        node.reset_validation_cost();
        let mut samples = Vec::new();
        let mut checkpoint = 0_usize;
        for block in blocks {
            let started = Instant::now();
            let outcome = accept(&node, block).await;
            samples.push(started.elapsed().as_micros());
            assert_eq!(outcome.accepted.len(), 1);
            assert!(
                !outcome.reorganized,
                "the side branch stays below the active work"
            );
            checkpoint += 1;
            if DEEP_SCALES.contains(&checkpoint) {
                print_admission(&format!("deep_branch_{checkpoint}"), &samples);
                print_footprint("deep_branch", &format!("side_{checkpoint}"), &node).await;
            }
        }
        let cost = node.validation_cost();
        println!(
            "phase11d1_validation scenario=deep_branch invocations={} validation_ms={} install_ms={} persist_transactions={} copied_history_blocks={} copied_utxo_entries={}",
            cost.invocations,
            cost.validation_nanos / 1_000_000,
            cost.install_nanos / 1_000_000,
            cost.persist_transactions,
            cost.copied_history_blocks,
            cost.copied_utxo_entries,
        );
        print_deciles("deep_branch_admission", &samples);

        let tip = node.snapshot().await.best_hash;
        let active_height = node.snapshot().await.height;
        node.shutdown_and_wait().await;
        drop(node);
        let restart_started = Instant::now();
        let reopened = start_on(&directory, 2).await;
        println!(
            "phase11d1_restart scenario=deep_branch side_blocks=1000 restart_ms={}",
            restart_started.elapsed().as_millis()
        );
        let snapshot = reopened.snapshot().await;
        assert_eq!(snapshot.height, active_height);
        assert_eq!(snapshot.best_hash, tip);
        let footprint = footprint(&reopened).await;
        assert_eq!(footprint.side_blocks, 1_000);
        assert_eq!(footprint.chain_blocks as u64, active_height + 1);
        print_footprint("deep_branch", "restart", &reopened).await;
        reopened.shutdown_and_wait().await;
        drop(reopened);
        std::fs::remove_dir_all(&directory).expect("disposable database cleanup");
    });
}

/// Compares the per-block admission cost of a journal-covered side branch with
/// a branch one block past the journal at the 5,000-block retention scale. The
/// branch stays short; the deep arm's cost comes from replaying history, not
/// from the size of the branch.
#[test]
#[ignore = "Phase 11D.1 opt-in DEVNET history-scale replay cost; run explicitly"]
fn phase11d1_history_scale_replay() {
    runtime().block_on(async {
        for (label, ancestor_offset) in [
            ("history_scale_journal_40", 40_u64),
            ("history_scale_fallback_65", 65_u64),
        ] {
            let directory = disposable_directory(label);
            build_empty_chain(&directory, HISTORY_SCALE_HEIGHT);
            let node = start_on(&directory, 2).await;
            assert_eq!(node.snapshot().await.height, HISTORY_SCALE_HEIGHT);
            let ancestor = HISTORY_SCALE_HEIGHT - ancestor_offset;
            let base = branch_base(&node, ancestor).await;
            let blocks = mine_branch(&base, HISTORY_SCALE_BRANCH, 0x93);
            node.reset_validation_cost();
            let mut samples = Vec::new();
            for block in blocks {
                let started = Instant::now();
                let outcome = accept(&node, block).await;
                samples.push(started.elapsed().as_micros());
                assert_eq!(outcome.accepted.len(), 1);
                assert!(!outcome.reorganized);
            }
            print_admission(label, &samples);
            print_deciles(label, &samples);
            let cost = node.validation_cost();
            println!(
                "phase11d1_validation scenario={label} ancestor={ancestor} branch={HISTORY_SCALE_BRANCH} invocations={} validation_ms={} install_ms={} persist_transactions={} copied_history_blocks={} copied_utxo_entries={}",
                cost.invocations,
                cost.validation_nanos / 1_000_000,
                cost.install_nanos / 1_000_000,
                cost.persist_transactions,
                cost.copied_history_blocks,
                cost.copied_utxo_entries,
            );
            print_footprint("history_scale", label, &node).await;
            node.shutdown_and_wait().await;
            drop(node);
            std::fs::remove_dir_all(&directory).expect("disposable database cleanup");
        }
    });
}

/// Shows how deep side-branch work competes with ordinary peer block delivery.
/// Two expensive losing-branch blocks are offered, then a valid tip extension
/// through the same peer entry point. Since Phase 11D.2 the side-candidate
/// sub-limit admits only one of them at a time, so the tip always has a worker:
/// the pre-fix run deferred it with `BlockValidationBusy`, and this case now
/// records the corrected scheduling alongside the refused sibling.
#[test]
#[ignore = "Phase 11D.1 opt-in DEVNET validation-capacity contention; run explicitly"]
fn phase11d1_validation_capacity_contention() {
    runtime().block_on(async {
        let height = 1_000_u64;
        let directory = disposable_directory("contention");
        build_empty_chain(&directory, height);
        let node = std::sync::Arc::new(start_on(&directory, 2).await);
        let recipient = fixture_miner(0x77);

        let idle_block = {
            let state = node.inner.state.lock().await;
            let mut block = state
                .chain
                .prepare_mining_block(recipient, Vec::new())
                .expect("idle tip candidate");
            block.mine().expect("relaxed-target search");
            block
        };
        let idle_started = Instant::now();
        let idle_outcome =
            process_incoming_block(&node.inner, idle_block, Some(current_unix_time_secs()))
                .await
                .expect("an uncontended tip extension must be accepted");
        assert_eq!(idle_outcome.accepted.len(), 1);
        let idle_us = idle_started.elapsed().as_micros();

        let base = branch_base(&node, height - 65).await;
        let mut tasks = Vec::new();
        for seed in 0..2_u64 {
            let mut blocks = mine_branch(&base, 1, 0xA0 + seed);
            let block = blocks.remove(0);
            let inner = std::sync::Arc::clone(&node.inner);
            tasks.push(tokio::spawn(async move {
                process_incoming_block(&inner, block, Some(current_unix_time_secs())).await
            }));
        }
        tokio::time::sleep(std::time::Duration::from_millis(30)).await;

        let tip_block = {
            let state = node.inner.state.lock().await;
            let mut block = state
                .chain
                .prepare_mining_block(recipient, Vec::new())
                .expect("loaded tip candidate");
            block.mine().expect("relaxed-target search");
            block
        };
        let loaded_started = Instant::now();
        let loaded =
            process_incoming_block(&node.inner, tip_block.clone(), Some(current_unix_time_secs()))
                .await;
        let deferred = matches!(loaded, Err(NodeError::BlockValidationBusy));
        let deferral_us = loaded_started.elapsed().as_micros();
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
                Err(error) => panic!(
                    "unexpected sibling error: {error} (accepted={accepted_siblings}, refused={refused_siblings})"
                ),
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

        let retry_started = Instant::now();
        if !loaded_accepted {
            let retried = loop {
                match process_incoming_block(
                    &node.inner,
                    tip_block.clone(),
                    Some(current_unix_time_secs()),
                )
                .await
                {
                    Ok(outcome) => break outcome,
                    Err(NodeError::BlockValidationBusy) => {
                        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
                    }
                    Err(error) => panic!("unexpected retry error: {error}"),
                }
            };
            assert_eq!(retried.accepted.len(), 1);
        }
        println!(
            "phase11d1_contention idle_us={idle_us} loaded_deferred={deferred} loaded_us={deferral_us} retry_wait_ms={}",
            retry_started.elapsed().as_millis()
        );
        node.shutdown_and_wait().await;
        std::fs::remove_dir_all(&directory).expect("disposable database cleanup");
    });
}
