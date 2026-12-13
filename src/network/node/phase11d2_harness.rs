//! Opt-in Phase 11D.2 deep-branch validation-amplification harness.
//!
//! Every fixture is a disposable DEVNET database in the platform temporary
//! directory. Each case drives the ordinary incoming-block acceptance path, so
//! side branches are admitted exactly as a remote peer admits them.
//!
//! The cases separate three properties:
//!
//! 1. repeated validation of the same losing deep branch is not repeated once
//!    its exact ancestry has been validated here;
//! 2. a deep-side-branch flood cannot consume the last worker a canonical tip
//!    extension needs;
//! 3. replay cost tracks historical transaction density, not only block count.

use super::*;

const ACTIVE_HEIGHT: u64 = 2_000;
const REUSE_ANCESTOR: u64 = 1_900;
const REUSE_BRANCH: usize = 100;
const REORG_ACTIVE_HEIGHT: u64 = 1_000;
const REORG_ANCESTOR: u64 = 900;
const REORG_BRANCH: usize = 110;
const DENSITY_HEIGHT: u64 = 1_000;
const DENSITY_ANCESTOR: u64 = 935;

fn relaxed_devnet() -> NetworkParams {
    let mut params = NetworkParams::devnet();
    // Every hash satisfies the target, so fixtures measure the node's
    // validation work rather than the host's mining throughput.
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
        "gensye-phase11d2-{tag}-{}-{stamp}",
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

fn print_admission(label: &str, samples: &[u128]) {
    let mut sorted = samples.to_vec();
    sorted.sort_unstable();
    let total: u128 = sorted.iter().sum();
    println!(
        "phase11d2_admission label={label} count={} total_ms={} p50_us={} p95_us={} max_us={}",
        sorted.len(),
        total / 1_000,
        percentile(&sorted, 0.5),
        percentile(&sorted, 0.95),
        sorted.last().copied().unwrap_or(0),
    );
}

/// The Phase 11D.1 headline campaign at the same 5,000-block scale: 100 deep
/// side blocks. Only the first admits work proportional to history; every
/// extension is one block. RSS brackets the retained entry.
#[test]
#[ignore = "Phase 11D.2 opt-in DEVNET 5,000-block amplification campaign; run explicitly"]
fn phase11d2_deep_branch_amplification_5000() {
    runtime().block_on(async {
        let height = 5_000_u64;
        // A 100-block branch from exactly 100 below the tip ends in an
        // equal-work tie, so it can never reorganize: the campaign measures
        // amplification, not fork choice.
        let ancestor = height - 100;
        let branch = 100_usize;
        let directory = disposable_directory("amplification");
        build_empty_chain(&directory, height);
        let node = start_on(&directory, 2).await;
        let base = branch_base(&node, ancestor).await;
        let blocks = mine_branch(&base, branch, 0x91);

        let rss_before = resident_kib();
        node.reset_validation_cost();
        let first_started = Instant::now();
        let outcome = accept(&node, blocks[0].clone()).await;
        let cold_us = first_started.elapsed().as_micros();
        assert_eq!(outcome.accepted.len(), 1);
        let cold = node.validation_cost();
        assert!(cold.copied_history_blocks > 0);
        let rss_after_cold = resident_kib();

        node.reset_validation_cost();
        let mut samples = Vec::new();
        for block in blocks.iter().skip(1) {
            let started = Instant::now();
            let outcome = accept(&node, block.clone()).await;
            samples.push(started.elapsed().as_micros());
            assert_eq!(outcome.accepted.len(), 1);
            assert!(!outcome.reorganized);
        }
        let warm = node.validation_cost();
        let rss_after_warm = resident_kib();
        assert_eq!(warm.copied_history_blocks, 0);
        assert_eq!(warm.invocations, (branch - 1) as u64);
        print_admission("amplification_5000_warm", &samples);
        println!(
            "phase11d2_amplification height={height} ancestor={ancestor} branch={branch} cold_us={cold_us} cold_history_blocks={} warm_blocks={} warm_validation_ms={} warm_history_blocks={} rss_before_kib={rss_before} rss_after_cold_kib={rss_after_cold} rss_after_warm_kib={rss_after_warm}",
            cold.copied_history_blocks,
            warm.invocations,
            warm.validation_nanos / 1_000_000,
            warm.copied_history_blocks,
        );

        let tip = node.snapshot().await.best_hash;
        let active_height = node.snapshot().await.height;
        node.shutdown_and_wait().await;
        drop(node);
        let reopened = start_on(&directory, 2).await;
        assert_eq!(reopened.snapshot().await.height, active_height);
        assert_eq!(reopened.snapshot().await.best_hash, tip);
        reopened.shutdown_and_wait().await;
        drop(reopened);
        std::fs::remove_dir_all(&directory).expect("disposable database cleanup");
    });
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

/// Deterministic regression for repeated deep-branch validation.
///
/// Before the correction every one of the 100 accepted side blocks replayed
/// the entire 1,901-block ancestry. After it, only the first block (the cold
/// cache miss) materializes history; each extension validates the single new
/// block against the exact chain the previous block produced.
#[test]
#[ignore = "Phase 11D.2 opt-in DEVNET deep-branch replay reuse; run explicitly"]
fn phase11d2_deep_branch_replay_reuse() {
    runtime().block_on(async {
        let directory = disposable_directory("reuse");
        build_empty_chain(&directory, ACTIVE_HEIGHT);
        let node = start_on(&directory, 2).await;
        assert_eq!(node.snapshot().await.height, ACTIVE_HEIGHT);

        let base = branch_base(&node, REUSE_ANCESTOR).await;
        let blocks = mine_branch(&base, REUSE_BRANCH, 0x91);

        node.reset_validation_cost();
        let first_started = Instant::now();
        let outcome = accept(&node, blocks[0].clone()).await;
        let first_us = first_started.elapsed().as_micros();
        assert_eq!(outcome.accepted.len(), 1);
        assert!(!outcome.reorganized);
        let cold = node.validation_cost();
        assert!(
            cold.copied_history_blocks > 0,
            "the first deep block must materialize its ancestry"
        );

        node.reset_validation_cost();
        let mut samples = Vec::new();
        for block in blocks.iter().skip(1).cloned() {
            let started = Instant::now();
            let outcome = accept(&node, block).await;
            samples.push(started.elapsed().as_micros());
            assert_eq!(outcome.accepted.len(), 1);
            assert!(!outcome.reorganized);
        }
        let warm = node.validation_cost();
        assert_eq!(
            warm.copied_history_blocks, 0,
            "an exact-lineage extension must not replay history"
        );
        assert_eq!(warm.invocations, (REUSE_BRANCH - 1) as u64);
        print_admission("deep_branch_reuse", &samples);
        println!(
            "phase11d2_reuse first_us={first_us} cold_history_blocks={} warm_history_blocks={} warm_validation_ms={} warm_invocations={}",
            cold.copied_history_blocks,
            warm.copied_history_blocks,
            warm.validation_nanos / 1_000_000,
            warm.invocations,
        );

        // A different branch from the same height must not reuse the entry:
        // reuse is bound to the exact tip hash, not to a height or a shape.
        let sibling = mine_branch(&base, 1, 0xb2);
        node.reset_validation_cost();
        let outcome = accept(&node, sibling[0].clone()).await;
        assert_eq!(outcome.accepted.len(), 1);
        assert!(
            node.validation_cost().copied_history_blocks > 0,
            "a sibling branch must not reuse another branch's validated chain"
        );

        let tip = node.snapshot().await.best_hash;
        let height = node.snapshot().await.height;
        node.shutdown_and_wait().await;
        drop(node);
        let reopened = start_on(&directory, 2).await;
        let snapshot = reopened.snapshot().await;
        assert_eq!(snapshot.height, height);
        assert_eq!(snapshot.best_hash, tip);
        reopened.shutdown_and_wait().await;
        drop(reopened);
        std::fs::remove_dir_all(&directory).expect("disposable database cleanup");
    });
}

/// Deterministic regression for canonical-progress fairness.
///
/// One deep side validation occupies the only side-candidate slot. A second
/// deep side block must then be refused without touching the general workers,
/// and a valid tip extension must still be accepted without any deferral.
#[test]
#[ignore = "Phase 11D.2 opt-in DEVNET canonical validation priority; run explicitly"]
fn phase11d2_canonical_priority_under_side_flood() {
    runtime().block_on(async {
        let directory = disposable_directory("priority");
        let height = 1_000_u64;
        build_empty_chain(&directory, height);
        let node = std::sync::Arc::new(start_on(&directory, 2).await);
        assert_eq!(
            node.inner.side_branch_validation_jobs.available_permits(),
            1
        );

        let base = branch_base(&node, height - 65).await;
        let blocks = mine_branch(&base, 2, 0xa0);
        let first = blocks[0].clone();
        let second = blocks[1].clone();
        // A bounded delay holds the side worker in flight deterministically
        // without the indefinite park used by older harnesses: a parked worker
        // owns the snapshot-ownership read guard, so nothing (not even a tip
        // install) could complete while it waits.
        node.set_test_block_validation_delay(Duration::from_millis(250));
        let first_inner = std::sync::Arc::clone(&node.inner);
        let parked = tokio::spawn(async move {
            process_incoming_block(&first_inner, first, Some(current_unix_time_secs())).await
        });
        timeout(Duration::from_secs(5), async {
            while node.inner.side_branch_validation_jobs.available_permits() != 0
                || node.inner.block_validation_jobs.available_permits() != 1
            {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("the deep side validation did not take its side-candidate slot");

        assert_eq!(
            node.inner.side_branch_validation_jobs.available_permits(),
            0
        );
        // The general pool still has one worker free for canonical progress.
        assert_eq!(node.inner.block_validation_jobs.available_permits(), 1);
        assert!(matches!(
            process_incoming_block(&node.inner, second.clone(), Some(current_unix_time_secs()))
                .await,
            Err(NodeError::BlockValidationBusy)
        ));

        let tip_block = {
            let state = node.inner.state.lock().await;
            let mut block = state
                .chain
                .prepare_mining_block(fixture_miner(0x77), Vec::new())
                .expect("tip candidate");
            block.mine().expect("relaxed-target search");
            block
        };
        let started = Instant::now();
        let accepted = process_incoming_block(
            &node.inner,
            tip_block.clone(),
            Some(current_unix_time_secs()),
        )
        .await;
        let tip_us = started.elapsed().as_micros();
        let outcome = accepted.expect("a canonical tip extension must not be deferred");
        assert_eq!(outcome.accepted.len(), 1);
        assert_eq!(node.snapshot().await.best_hash, tip_block.hash());

        assert_eq!(
            parked
                .await
                .unwrap()
                .expect("valid side block")
                .accepted
                .len(),
            1
        );
        timeout(Duration::from_secs(10), async {
            while node.inner.side_branch_validation_jobs.available_permits() == 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("the side-candidate slot was not released");
        assert_eq!(
            process_incoming_block(&node.inner, second, Some(current_unix_time_secs()))
                .await
                .expect("capacity is available again")
                .accepted
                .len(),
            1
        );
        println!("phase11d2_priority tip_us={tip_us} deferrals=0 side_permits=1");
        node.shutdown_and_wait().await;
        std::fs::remove_dir_all(&directory).expect("disposable database cleanup");
    });
}

/// Measures one cold deep-admission replay against identical block counts with
/// and without historical transactions, so the cost can be attributed to
/// signature verification rather than to height alone.
#[test]
#[ignore = "Phase 11D.2 opt-in DEVNET transaction-density replay cost; run explicitly"]
fn phase11d2_transaction_density_replay() {
    runtime().block_on(async {
        for (label, dense) in [("empty_history", false), ("transaction_history", true)] {
            let directory = disposable_directory(label);
            if dense {
                build_transaction_chain(&directory, DENSITY_HEIGHT);
            } else {
                build_empty_chain(&directory, DENSITY_HEIGHT);
            }
            let node = start_on(&directory, 2).await;
            let base = branch_base(&node, DENSITY_ANCESTOR).await;
            let blocks = mine_branch(&base, 1, 0x93);
            node.reset_validation_cost();
            crate::crypto::reset_signature_verifications();
            let started = Instant::now();
            let outcome = accept(&node, blocks[0].clone()).await;
            let elapsed_us = started.elapsed().as_micros();
            assert_eq!(outcome.accepted.len(), 1);
            let cost = node.validation_cost();
            println!(
                "phase11d2_density label={label} history_blocks={} history_transactions={} admission_us={elapsed_us} validation_ms={} copied_history_blocks={} signature_verifications={}",
                DENSITY_HEIGHT + 1,
                if dense { DENSITY_HEIGHT - 2 } else { 0 },
                cost.validation_nanos / 1_000_000,
                cost.copied_history_blocks,
                crate::crypto::signature_verifications(),
            );
            node.shutdown_and_wait().await;
            drop(node);
            std::fs::remove_dir_all(&directory).expect("disposable database cleanup");
        }
    });
}

/// A deep losing branch must remain capable of becoming the canonical chain.
/// The branch is extended past the active height through the cached chain; the
/// resulting reorganization is compared with an independent full replay.
#[test]
#[ignore = "Phase 11D.2 opt-in DEVNET deep-branch eventual progress; run explicitly"]
fn phase11d2_deep_branch_eventually_overtakes() {
    runtime().block_on(async {
        let directory = disposable_directory("overtake");
        build_empty_chain(&directory, REORG_ACTIVE_HEIGHT);
        let node = start_on(&directory, 2).await;
        let base = branch_base(&node, REORG_ANCESTOR).await;
        let blocks = mine_branch(&base, REORG_BRANCH, 0xb7);
        node.reset_validation_cost();
        let mut sample = Vec::new();
        let mut reorganized_at = None;
        let first_started = Instant::now();
        let first = accept(&node, blocks[0].clone()).await;
        sample.push(first_started.elapsed().as_micros());
        assert_eq!(first.accepted.len(), 1);
        let cold = node.validation_cost();
        assert!(
            cold.copied_history_blocks > 0,
            "the first branch block is a cold replay"
        );
        node.reset_validation_cost();
        for (index, block) in blocks.iter().enumerate().skip(1) {
            let started = Instant::now();
            let outcome = accept(&node, block.clone()).await;
            sample.push(started.elapsed().as_micros());
            assert_eq!(outcome.accepted.len(), 1);
            if outcome.reorganized {
                reorganized_at.get_or_insert(index);
            }
        }
        let warm = node.validation_cost();
        assert_eq!(
            warm.copied_history_blocks, 0,
            "the extended branch must be validated from the retained chain"
        );
        let expected_height = (REORG_ANCESTOR as usize + REORG_BRANCH) as u64;
        assert!(expected_height > REORG_ACTIVE_HEIGHT);
        let reorganized_at = reorganized_at.expect("the deeper branch must eventually win");
        assert_eq!(
            reorganized_at,
            (REORG_ACTIVE_HEIGHT - REORG_ANCESTOR) as usize,
            "the branch must win on the first block that exceeds active work"
        );
        print_admission("deep_branch_overtake", &sample);

        let snapshot = node.snapshot().await;
        let expected_tip = blocks.last().expect("a non-empty branch").hash();
        assert_eq!(snapshot.height, expected_height);
        assert_eq!(snapshot.best_hash, expected_tip);
        {
            let state = node.inner.state.lock().await;
            let params = state.chain.params().clone();
            let branch_chain = Blockchain::validated_from_blocks(
                params,
                state.chain.blocks()[..=REORG_ANCESTOR as usize]
                    .iter()
                    .cloned()
                    .chain(blocks.iter().cloned())
                    .collect(),
            )
            .expect("the branch must be independently valid");
            assert_eq!(state.chain.utxos(), branch_chain.utxos());
            assert_eq!(
                state.chain.cumulative_work(),
                branch_chain.cumulative_work()
            );
            assert_eq!(
                state.chain.blocks().last().map(Block::hash),
                Some(expected_tip)
            );
        }

        node.shutdown_and_wait().await;
        drop(node);
        let reopened = start_on(&directory, 2).await;
        let snapshot = reopened.snapshot().await;
        assert_eq!(snapshot.height, expected_height);
        assert_eq!(snapshot.best_hash, expected_tip);
        reopened.shutdown_and_wait().await;
        drop(reopened);
        std::fs::remove_dir_all(&directory).expect("disposable database cleanup");
    });
}

/// Mirrors Phase 11D.1's history-scale comparison so pre/post release-mode
/// measurements are directly comparable: a ten-block branch one block past the
/// journal boundary at a 5,000-block active height.
#[test]
#[ignore = "Phase 11D.2 opt-in DEVNET history-scale replay cost; run explicitly"]
fn phase11d2_history_scale_replay() {
    runtime().block_on(async {
        for (label, ancestor_offset) in [
            ("history_scale_journal_40", 40_u64),
            ("history_scale_fallback_65", 65_u64),
        ] {
            let directory = disposable_directory(label);
            let height = 5_000_u64;
            build_empty_chain(&directory, height);
            let node = start_on(&directory, 2).await;
            assert_eq!(node.snapshot().await.height, height);
            let base = branch_base(&node, height - ancestor_offset).await;
            let blocks = mine_branch(&base, 10, 0x93);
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
            let cost = node.validation_cost();
            println!(
                "phase11d2_validation scenario={label} ancestor={} branch=10 invocations={} validation_ms={} copied_history_blocks={}",
                height - ancestor_offset,
                cost.invocations,
                cost.validation_nanos / 1_000_000,
                cost.copied_history_blocks,
            );
            node.shutdown_and_wait().await;
            drop(node);
            std::fs::remove_dir_all(&directory).expect("disposable database cleanup");
        }
    });
}

/// Completes the ordinary wire handshake as an unprivileged peer.
async fn tcp_handshake(address: SocketAddr, node_id: u64, policy: &DevnetPolicy) -> TcpStream {
    let params = relaxed_devnet();
    let mut stream = TcpStream::connect(address)
        .await
        .expect("a loopback connection");
    let Message::Version(version) = read_message(&mut stream, &params, policy)
        .await
        .expect("the node opens with Version")
    else {
        panic!("node did not start the handshake with Version");
    };
    write_message(
        &mut stream,
        &Message::Version(VersionMessage {
            protocol_version: NETWORK_PROTOCOL_VERSION,
            network_id: params.network_id.to_owned(),
            genesis_hash: version.genesis_hash,
            height: 0,
            best_hash: version.genesis_hash,
            node_id,
            services: 1,
            pq_consensus_profile: params.post_quantum_consensus_profile(),
        }),
        &params,
        policy,
    )
    .await
    .expect("a Version write");
    assert_eq!(
        read_message(&mut stream, &params, policy)
            .await
            .expect("a handshake read"),
        Message::VerAck
    );
    write_message(&mut stream, &Message::VerAck, &params, policy)
        .await
        .expect("a VerAck write");
    assert!(matches!(
        read_message(&mut stream, &params, policy)
            .await
            .expect("the initial inventory read"),
        Message::GetBlocks { .. }
    ));
    stream
}

/// Owns one client connection: writes queued messages and answers node pings so
/// the node's own outbound queue never backpressures the experiment.
fn spawn_tcp_peer(stream: TcpStream, policy: DevnetPolicy) -> mpsc::Sender<Message> {
    let (sender, mut receiver) = mpsc::channel::<Message>(1_024);
    tokio::spawn(async move {
        let params = relaxed_devnet();
        let (mut reader, mut writer) = stream.into_split();
        loop {
            tokio::select! {
                outgoing = receiver.recv() => {
                    let Some(message) = outgoing else { break };
                    if write_message(&mut writer, &message, &params, &policy)
                        .await
                        .is_err()
                    {
                        break;
                    }
                }
                incoming = read_message(&mut reader, &params, &policy) => {
                    match incoming {
                        Ok(Message::Ping(nonce)) => {
                            if write_message(
                                &mut writer,
                                &Message::Pong(nonce),
                                &params,
                                &policy,
                            )
                            .await
                            .is_err()
                            {
                                break;
                            }
                        }
                        Ok(_) => {}
                        Err(_) => break,
                    }
                }
            }
        }
    });
    sender
}

async fn wait_for_height(node: &NodeHandle, height: u64) {
    timeout(Duration::from_secs(120), async {
        while node.snapshot().await.height < height {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the node did not reach the expected height");
}

/// Submits one block until the accepting node actually holds it. A bounded
/// validation-capacity deferral is a request for the peer to retry, so this
/// mirrors the connection's GetData retry instead of silently dropping a block
/// and orphaning everything that follows it.
async fn submit_until_known(node: &NodeHandle, sender: &mpsc::Sender<Message>, block: &Block) {
    let hash = block.hash();
    for _ in 0..60 {
        sender
            .send(Message::Block(block.clone()))
            .await
            .expect("the peer queue");
        let deadline = Instant::now() + Duration::from_millis(500);
        while Instant::now() < deadline {
            if node.inner.state.lock().await.contains_block(&hash) {
                return;
            }
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
    }
    panic!("block {hash} was not accepted after bounded retries");
}

/// A real-TCP, three-node DEVNET: honest active-tip blocks propagate over
/// genuine peer connections and budgets while an unprivileged peer submits a
/// deep side branch, a second peer submits a competing deep block, and a third
/// submits an honest tip extension. The losing branch is then extended until it
/// overtakes the active chain, and every node must converge on it.
#[test]
#[ignore = "Phase 11D.2 opt-in three-node real-TCP DEVNET; run explicitly"]
fn phase11d2_real_tcp_three_node_deep_fork() {
    runtime().block_on(async {
        let policy = DevnetPolicy::default();
        let directories: Vec<PathBuf> = (0..3)
            .map(|index| disposable_directory(&format!("tcp-{index}")))
            .collect();
        let start = |index: usize, node_id: u64, peers: Vec<SocketAddr>| {
            let directory = directories[index].clone();
            let policy = policy.clone();
            async move {
                start_node(NodeConfig {
                    p2p_listen: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
                    peers,
                    params: relaxed_devnet(),
                    policy,
                    node_id: Some(node_id),
                    data_dir: Some(directory),
                    mining_enabled: false,
                    ..NodeConfig::default()
                })
                .await
                .expect("a disposable DEVNET node must start")
            }
        };

        // C <- B <- A: an unprivileged client submits to A, and the chain must
        // relay through B to C over ordinary peer connections.
        let c = start(2, 9_962, Vec::new()).await;
        let b = start(1, 9_961, vec![c.p2p_address()]).await;
        let a = start(0, 9_960, vec![b.p2p_address()]).await;
        timeout(Duration::from_secs(30), async {
            loop {
                let linked = !a.inner.peers.lock().await.is_empty()
                    && b.inner.peers.lock().await.len() >= 2
                    && !c.inner.peers.lock().await.is_empty();
                if linked {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("the three-node peer mesh did not converge");

        let active_height = 1_000_u64;
        let params = relaxed_devnet();
        let mut honest = Blockchain::new(params.clone());
        let mut honest_blocks = Vec::with_capacity(active_height as usize);
        for _ in 0..active_height {
            honest_blocks.push(mine_tip(&mut honest, fixture_miner(0x77)));
        }

        let a_peer = spawn_tcp_peer(tcp_handshake(a.p2p_address(), 20_001, &policy).await, policy.clone());
        let propagation_started = Instant::now();
        for block in &honest_blocks {
            submit_until_known(&a, &a_peer, block).await;
        }
        wait_for_height(&c, active_height).await;
        let propagation_ms = propagation_started.elapsed().as_millis();
        assert_eq!(a.snapshot().await.best_hash, honest.tip().hash());
        assert_eq!(b.snapshot().await.best_hash, honest.tip().hash());
        assert_eq!(c.snapshot().await.best_hash, honest.tip().hash());

        let ancestor = active_height - 100;
        let base = Blockchain::validated_from_blocks(
            params.clone(),
            honest.blocks()[..=ancestor as usize].to_vec(),
        )
        .expect("the honest prefix must validate");
        let mut fork = base.clone();
        let mut fork_blocks = Vec::new();
        for _ in 0..102 {
            fork_blocks.push(mine_tip(&mut fork, fixture_miner(0xb7)));
        }
        assert_eq!(
            fork.height(),
            active_height + 2,
            "the fork must exceed the active chain after the honest tip extension"
        );

        let left = spawn_tcp_peer(tcp_handshake(a.p2p_address(), 20_002, &policy).await, policy.clone());
        let right = spawn_tcp_peer(tcp_handshake(a.p2p_address(), 20_003, &policy).await, policy.clone());
        let competitor = mine_branch(&base, 1, 0xb8);
        let deferrals_before = a.test_block_validation_deferrals();
        let flood_started = Instant::now();
        left.send(Message::Block(fork_blocks[0].clone()))
            .await
            .expect("the left deep peer queue");
        right.send(Message::Block(competitor[0].clone()))
            .await
            .expect("the right deep peer queue");
        tokio::time::sleep(Duration::from_millis(20)).await;

        let tip_block = {
            let state = a.inner.state.lock().await;
            let mut block = state
                .chain
                .prepare_mining_block(fixture_miner(0x77), Vec::new())
                .expect("a tip candidate");
            block.mine().expect("relaxed-target search");
            block
        };
        let deferrals_before_tip = a.test_block_validation_deferrals();
        let tip_started = Instant::now();
        submit_until_known(&a, &a_peer, &tip_block).await;
        timeout(Duration::from_secs(60), async {
            while a.snapshot().await.best_hash != tip_block.hash() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("a canonical tip block was not accepted under deep-fork load");
        let tip_latency_ms = tip_started.elapsed().as_millis();
        let tip_deferrals = a.test_block_validation_deferrals() - deferrals_before_tip;
        assert_eq!(
            tip_deferrals, 0,
            "the canonical tip must never be deferred by a deep-side-branch flood"
        );
        // The total also records the competing deep sibling that lost the
        // single side-candidate slot.
        let deferrals = a.test_block_validation_deferrals() - deferrals_before;
        assert_eq!(a.snapshot().await.best_hash, tip_block.hash());

        // Extend the losing branch until it exceeds the active work, then the
        // three nodes must all converge on it.
        let rest = &fork_blocks[1..];
        // The competing deep block may have won the single side-candidate slot
        // during the flood; re-submitting is a duplicate no-op if it was
        // already accepted and the real submission otherwise.
        submit_until_known(&a, &a_peer, &fork_blocks[0]).await;
        for block in rest {
            submit_until_known(&a, &a_peer, block).await;
        }
        let deepest = fork_blocks.last().expect("a non-empty fork").hash();
        timeout(Duration::from_secs(240), async {
            loop {
                let converged = a.snapshot().await.best_hash == deepest
                    && b.snapshot().await.best_hash == deepest
                    && c.snapshot().await.best_hash == deepest;
                if converged {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("the nodes did not converge on the deep branch");
        assert_eq!(a.snapshot().await.height, active_height + 2);

        let cost = a.validation_cost();
        let side_blocks = a.inner.state.lock().await.block_index.len();
        println!(
            "phase11d2_tcp active_blocks={active_height} propagation_ms={propagation_ms} tip_latency_ms={tip_latency_ms} deferrals={deferrals} flood_ms={} validation_invocations={} validation_ms={} side_blocks={} best_height={} best_hash={deepest}",
            flood_started.elapsed().as_millis(),
            cost.invocations,
            cost.validation_nanos / 1_000_000,
            side_blocks,
            a.snapshot().await.height,
        );

        for node in [&a, &b, &c] {
            node.shutdown_and_wait().await;
        }
        drop(a_peer);
        drop(left);
        drop(right);
        drop((a, b, c));
        for directory in directories {
            std::fs::remove_dir_all(directory).expect("disposable database cleanup");
        }
    });
}
