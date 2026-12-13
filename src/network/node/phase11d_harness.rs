//! Opt-in Phase 11D memory-efficiency and adversarial-concurrency harness.
//!
//! Every case runs on a disposable DEVNET node whose chain lives in a fresh
//! `redb` database inside the platform temporary directory, binds only to an
//! ephemeral loopback port, and mines only relaxed-target DEVNET blocks.
//! Nothing here touches MAINNET, an operator data directory, or a public
//! network.
//!
//! The harness reports retained ownership directly: it sums the exact encoded
//! size of every block owned by `Blockchain` and by the served block index, so
//! duplicate retention is counted rather than inferred from RSS noise. It also
//! drives the production `handle_message` path with bounded inventory traffic
//! while block acceptance runs, and parks one validation worker to show
//! whether inventory filtering waits on a validation snapshot.

use super::*;

/// Disposable chain heights measured, per the Phase 11D brief.
const SCALES: [u64; 3] = [100, 1_000, 5_000];
/// Accepted tip extensions sampled at each scale.
const ACCEPT_SAMPLES: usize = 6;
/// Inventory messages sent per simulated peer.
const INVENTORY_ROUNDS: usize = 100;
/// Concurrent simulated peers issuing inventory announcements.
const INVENTORY_PEERS: usize = 4;
/// Per-message inventory bound taken from the default policy.
const INVENTORY_ITEMS: usize = 500;
/// How long an inventory request may wait for a parked validation snapshot.
const PARKED_PROBE_TIMEOUT: Duration = Duration::from_millis(250);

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
        "gensye-phase11d-{tag}-{}-{stamp}",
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

/// A signed spend of the coinbase mined at `funding_height`, paying `fee` base
/// units. DEVNET coinbase maturity is two blocks, so callers use `height >= 2`.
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
            recipient: miner(0x5a).as_bytes().to_vec(),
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

/// Builds a transaction-bearing chain: each block after the first two contains
/// its coinbase plus one signed spend of a matured coinbase. Transaction
/// history, UTXO growth, and block bodies therefore all scale with height.
fn build_transaction_chain(directory: &std::path::Path, height: u64) {
    let params = relaxed_devnet();
    let policy = DevnetPolicy::default();
    let (store, mut chain, _) =
        ChainStore::open(directory, params.clone(), policy).expect("a fresh disposable store");
    let (key, recipient) = key1();
    let wallet = Wallet::from_key_pair(&params, key);
    for index in 0..height {
        // Genesis pays an unspendable recipient and block 1 is the first
        // coinbase owned by the fixture key. DEVNET maturity is two blocks.
        if index >= 3 {
            let spend = signed_spend(&chain, &wallet, index - 2, 1_000);
            chain
                .submit_transaction(spend)
                .expect("a matured coinbase spend must be admitted");
        }
        let block = chain
            .mine_pending_to(recipient)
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
        node_id: Some(9_930),
        data_dir: Some(directory.to_path_buf()),
        mining_enabled: true,
        ..NodeConfig::default()
    })
    .await
    .expect("a disposable DEVNET node must start")
}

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
        .expect("a valid relaxed-target DEVNET block must be accepted")
}

async fn accept_samples(node: &NodeHandle, rounds: usize) -> Vec<u128> {
    let mut samples = Vec::with_capacity(rounds);
    for index in 0..rounds {
        let block = next_candidate(node, miner(0x80 + index as u8)).await;
        let started = Instant::now();
        let outcome = accept(node, block).await;
        assert_eq!(outcome.accepted.len(), 1, "every sample extends the tip");
        samples.push(started.elapsed().as_micros());
    }
    samples.sort_unstable();
    samples
}

#[derive(Clone, Copy, Debug, Default)]
struct Footprint {
    rss_kib: u64,
    chain_blocks: usize,
    chain_encoded_bytes: usize,
    chain_transactions: usize,
    index_blocks: usize,
    index_encoded_bytes: usize,
    duplicate_blocks: usize,
    duplicate_encoded_bytes: usize,
    side_blocks: usize,
    side_encoded_bytes: usize,
    active_transaction_entries: usize,
    active_tx_index_payload_bytes: usize,
    utxo_entries: usize,
    utxo_spent_entries: usize,
    utxo_seen_entries: usize,
    orphan_blocks: usize,
}

async fn footprint(node: &NodeHandle) -> Footprint {
    let state = node.inner.state.lock().await;
    let mut footprint = Footprint {
        rss_kib: resident_kib(),
        chain_blocks: state.chain.blocks().len(),
        active_transaction_entries: state.active_index.transactions.len(),
        active_tx_index_payload_bytes: state.active_index.transactions.len()
            * (std::mem::size_of::<Hash256>() + std::mem::size_of::<(usize, usize)>()),
        utxo_entries: state.chain.utxos().len(),
        utxo_spent_entries: state.chain.utxos().spent_outpoints().count(),
        utxo_seen_entries: state.chain.utxos().seen_transaction_ids().count(),
        orphan_blocks: state.orphans.len(),
        index_blocks: state.block_index.len(),
        ..Footprint::default()
    };
    for block in state.chain.blocks() {
        footprint.chain_encoded_bytes += encode_block(block).len();
        footprint.chain_transactions += block.transactions.len();
    }
    for hash in state.block_index.keys() {
        if state.active_index.positions.contains_key(hash) {
            footprint.duplicate_blocks += 1;
        } else {
            footprint.side_blocks += 1;
        }
    }
    footprint
}

async fn print_footprint(tag: &str, height: u64, elapsed_ms: u128, node: &NodeHandle) {
    let footprint = footprint(node).await;
    println!(
        "phase11d_footprint tag={tag} height={height} elapsed_ms={elapsed_ms} rss_kib={} chain_blocks={} chain_encoded_bytes={} chain_transactions={} active_tx_index_entries={} active_tx_index_payload_bytes={} index_blocks={} index_encoded_bytes={} duplicate_blocks={} duplicate_encoded_bytes={} side_blocks={} side_encoded_bytes={} utxo_entries={} utxo_spent_entries={} utxo_seen_entries={} orphan_blocks={}",
        footprint.rss_kib,
        footprint.chain_blocks,
        footprint.chain_encoded_bytes,
        footprint.chain_transactions,
        footprint.active_transaction_entries,
        footprint.active_tx_index_payload_bytes,
        footprint.index_blocks,
        footprint.index_encoded_bytes,
        footprint.duplicate_blocks,
        footprint.duplicate_encoded_bytes,
        footprint.side_blocks,
        footprint.side_encoded_bytes,
        footprint.utxo_entries,
        footprint.utxo_spent_entries,
        footprint.utxo_seen_entries,
        footprint.orphan_blocks,
    );
}

/// Mines a branch that is one block longer than the active suffix it replaces,
/// then feeds every branch block through the ordinary peer acceptance path.
/// The first blocks are stored as side branches; the final one must reorganize.
async fn measure_incremental_reorg(node: &NodeHandle, depth: u64, branch: u64) -> u128 {
    assert!(branch > depth, "the branch must carry more work");
    let (params, prefix) = {
        let state = node.inner.state.lock().await;
        let ancestor = state.chain.height().saturating_sub(depth);
        (
            state.chain.params().clone(),
            state.chain.blocks()[..=ancestor as usize].to_vec(),
        )
    };
    let mut branch_chain =
        Blockchain::validated_from_blocks(params, prefix).expect("a validated branch prefix");
    let mut blocks = Vec::with_capacity(branch as usize);
    for _ in 0..branch {
        blocks.push(
            branch_chain
                .mine_to(miner(0x91))
                .expect("relaxed-target branch block must mine")
                .clone(),
        );
    }
    let started = Instant::now();
    let mut reorganized = false;
    for block in blocks {
        let outcome = accept(node, block).await;
        reorganized |= outcome.reorganized;
    }
    assert!(
        reorganized,
        "the longer branch must reorganize the active tip"
    );
    started.elapsed().as_micros()
}

#[test]
#[ignore = "Phase 11D opt-in DEVNET memory-ownership harness; run explicitly"]
fn phase11d_memory_ownership_costs() {
    runtime().block_on(async {
        for height in SCALES {
            let directory = disposable_directory(&format!("memory-{height}"));
            let build_started = Instant::now();
            build_transaction_chain(&directory, height);
            let build_ms = build_started.elapsed().as_millis();

            let node = start_on(&directory).await;
            let snapshot = node.snapshot().await;
            assert_eq!(snapshot.height, height);
            println!("phase11d_build height={height} build_ms={build_ms}");
            print_footprint("startup", height, 0, &node).await;

            node.reset_validation_cost();
            let samples = accept_samples(&node, ACCEPT_SAMPLES).await;
            println!(
                "phase11d_accept height={height} samples={} p50_us={} p95_us={} max_us={}",
                samples.len(),
                percentile(&samples, 0.5),
                percentile(&samples, 0.95),
                samples.last().copied().unwrap_or(0),
            );
            let cost = node.validation_cost();
            println!(
                "phase11d_accept_cost height={height} invocations={} whole_state_clones={} copied_history_blocks={} copied_utxo_entries={} copied_index_blocks={} state_lock_acquisitions={} persist_transactions={} ownership_wait_us={} ownership_hold_max_us={}",
                cost.invocations,
                cost.whole_state_clones,
                cost.copied_history_blocks,
                cost.copied_utxo_entries,
                cost.copied_index_blocks,
                cost.state_lock_acquisitions,
                cost.persist_transactions,
                cost.ownership_wait_nanos / 1_000,
                cost.ownership_hold_max_nanos / 1_000,
            );

            if height == 100 {
                let reorg_us = measure_incremental_reorg(&node, 3, 4).await;
                println!("phase11d_reorg height={height} depth=3 branch=4 elapsed_us={reorg_us}");
                print_footprint("post-reorg", height, reorg_us / 1_000, &node).await;
                let tip = node.snapshot().await.best_hash;
                assert!(
                    node.get_block(tip).await.is_some(),
                    "the active tip is served"
                );
            }

            let tip = node.snapshot().await.best_hash;
            let final_height = node.snapshot().await.height;
            node.shutdown_and_wait().await;
            drop(node);

            let restart_started = Instant::now();
            let reopened = start_on(&directory).await;
            let restart_ms = restart_started.elapsed().as_millis();
            let reopened_snapshot = reopened.snapshot().await;
            assert_eq!(reopened_snapshot.height, final_height);
            assert_eq!(reopened_snapshot.best_hash, tip);
            print_footprint("restart", final_height, restart_ms, &reopened).await;

            reopened.shutdown_and_wait().await;
            drop(reopened);
            std::fs::remove_dir_all(&directory).expect("disposable database cleanup");
        }
    });
}

fn unknown_hash(peer: usize, round: usize, index: usize) -> Hash256 {
    let mut bytes = [0_u8; 32];
    bytes[0] = peer as u8;
    bytes[1..9].copy_from_slice(&(round as u64).to_le_bytes());
    bytes[9..17].copy_from_slice(&(index as u64).to_le_bytes());
    Hash256::from_bytes(bytes)
}

/// A full-size announcement mixing confirmed transactions, confirmed blocks,
/// fresh unknown identifiers, and duplicate identifiers.
fn inventory_batch(state: &NodeState, peer: usize, round: usize) -> Vec<InventoryItem> {
    let mut items = Vec::with_capacity(INVENTORY_ITEMS);
    for transaction in state.active_index.transactions.keys().take(120) {
        items.push(InventoryItem {
            kind: InventoryKind::Transaction,
            hash: *transaction,
        });
    }
    for hash in state.active_index.hashes.iter().take(120) {
        items.push(InventoryItem {
            kind: InventoryKind::Block,
            hash: *hash,
        });
    }
    for index in 0..130 {
        items.push(InventoryItem {
            kind: InventoryKind::Transaction,
            hash: unknown_hash(peer, round, index),
        });
    }
    for index in 0..130 {
        items.push(InventoryItem {
            kind: InventoryKind::Transaction,
            hash: unknown_hash(peer, round, index),
        });
    }
    debug_assert_eq!(items.len(), INVENTORY_ITEMS);
    items
}

fn test_outbound_sender() -> (OutboundSender, mpsc::Receiver<QueuedFrame>) {
    let (sender, receiver) = mpsc::channel(1_000_000);
    (
        OutboundSender::new(
            sender,
            Arc::new(Semaphore::new(1 << 30)),
            Arc::new(Semaphore::new(1 << 30)),
            Duration::from_secs(15),
        ),
        receiver,
    )
}

async fn inventory_traffic(
    inner: Arc<NodeInner>,
    source: SocketAddr,
    batches: Vec<Vec<InventoryItem>>,
    sender: OutboundSender,
) -> Vec<u128> {
    let mut samples = Vec::with_capacity(batches.len());
    for items in batches {
        let started = Instant::now();
        handle_message(&inner, source, &sender, Message::Inv(items))
            .await
            .expect("a bounded inventory announcement must be processed");
        samples.push(started.elapsed().as_micros());
    }
    samples.sort_unstable();
    samples
}

#[test]
#[ignore = "Phase 11D opt-in DEVNET inventory-contention harness; run explicitly"]
fn phase11d_inventory_contention_costs() {
    runtime().block_on(async {
        let height = 1_000;
        let directory = disposable_directory(&format!("inventory-{height}"));
        build_transaction_chain(&directory, height);
        let node = start_on(&directory).await;
        assert_eq!(node.snapshot().await.height, height);
        print_footprint("inventory-fixture", height, 0, &node).await;

        let idle = accept_samples(&node, ACCEPT_SAMPLES).await;
        println!(
            "phase11d_inventory_accept mode=idle p50_us={} p95_us={} max_us={}",
            percentile(&idle, 0.5),
            percentile(&idle, 0.95),
            idle.last().copied().unwrap_or(0),
        );

        let batches: Vec<Vec<Vec<InventoryItem>>> = {
            let state = node.inner.state.lock().await;
            (0..INVENTORY_PEERS)
                .map(|peer| {
                    (0..INVENTORY_ROUNDS)
                        .map(|round| inventory_batch(&state, peer, round))
                        .collect()
                })
                .collect()
        };

        let traffic_started = Instant::now();
        let mut traffic = Vec::new();
        for peer in 0..INVENTORY_PEERS {
            let (sender, mut receiver) = test_outbound_sender();
            tokio::spawn(async move { while receiver.recv().await.is_some() {} });
            let source = SocketAddr::new(
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                40_000 + u16::try_from(peer).expect("bounded peer index"),
            );
            let inner = Arc::clone(&node.inner);
            let batches = batches[peer].clone();
            traffic.push(tokio::spawn(async move {
                inventory_traffic(inner, source, batches, sender).await
            }));
        }
        tokio::task::yield_now().await;

        let loaded = accept_samples(&node, ACCEPT_SAMPLES).await;
        let mut inventory = Vec::new();
        for task in traffic {
            inventory.extend(task.await.expect("traffic task"));
        }
        let traffic_elapsed_ms = traffic_started.elapsed().as_millis().max(1);
        let messages = INVENTORY_PEERS * INVENTORY_ROUNDS;
        let items = messages * INVENTORY_ITEMS;
        println!(
            "phase11d_inventory_accept mode=loaded p50_us={} p95_us={} max_us={}",
            percentile(&loaded, 0.5),
            percentile(&loaded, 0.95),
            loaded.last().copied().unwrap_or(0),
        );
        println!(
            "phase11d_inventory_message peers={INVENTORY_PEERS} rounds={INVENTORY_ROUNDS} items={INVENTORY_ITEMS} p50_us={} p95_us={} max_us={}",
            percentile(&inventory, 0.5),
            percentile(&inventory, 0.95),
            inventory.last().copied().unwrap_or(0),
        );
        println!(
            "phase11d_inventory_throughput messages={messages} items={items} elapsed_ms={traffic_elapsed_ms} messages_per_sec={} items_per_sec={}",
            (messages as u128) * 1_000 / traffic_elapsed_ms,
            (items as u128) * 1_000 / traffic_elapsed_ms,
        );

        // Park one validation worker while it holds the snapshot permit, then
        // require an inventory announcement to make progress. A relay cache
        // must not wait for block validation to finish.
        let gates_before = node.test_block_validation_gates_entered();
        let release = node.install_test_block_validation_gate();
        let parked = {
            let node = node.clone();
            let block = next_candidate(&node, miner(0x8f)).await;
            tokio::spawn(async move { accept(&node, block).await })
        };
        timeout(Duration::from_secs(30), async {
            while node.test_block_validation_gates_entered() == gates_before {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("the validation worker was never parked");

        let (sender, _receiver) = test_outbound_sender();
        let state = node.inner.state.lock().await;
        let probe_items = (0..INVENTORY_ITEMS)
            .map(|index| InventoryItem {
                kind: InventoryKind::Transaction,
                hash: unknown_hash(INVENTORY_PEERS + 1, 0, index),
            })
            .collect::<Vec<_>>();
        drop(state);
        let probe_started = Instant::now();
        let probe = timeout(
            PARKED_PROBE_TIMEOUT,
            handle_message(
                &node.inner,
                SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 40_999),
                &sender,
                Message::Inv(probe_items),
            ),
        )
        .await;
        println!(
            "phase11d_inventory_parked_validation completed={} elapsed_us={}",
            probe.is_ok(),
            probe_started.elapsed().as_micros(),
        );
        release.send(()).expect("the parked worker remained parked");
        parked
            .await
            .expect("parked acceptance task");

        node.shutdown_and_wait().await;
        drop(node);
        std::fs::remove_dir_all(&directory).expect("disposable database cleanup");
    });
}
