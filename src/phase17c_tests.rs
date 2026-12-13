//! Phase 17C delta regressions. Direct UTXO fixtures use disposable keys/state;
//! chain/reorg fixtures alter ONLY PoW to all-ones, hence have synthetic genesis.
//! Neither fixture is evidence of exact-production MAINNET operation.
use crate::*;
use std::{
    collections::{BTreeMap, BTreeSet},
    path::PathBuf,
    time::{SystemTime, UNIX_EPOCH},
};

fn directory(label: &str) -> PathBuf {
    std::env::temp_dir().join(format!(
        "gensye-phase17c-{label}-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ))
}

fn inactive(mut p: NetworkParams) -> NetworkParams {
    p.founder_migration = None;
    p.post_quantum_activation_height = None;
    p.post_quantum_new_output_activation_height = None;
    p.post_quantum_mandatory_spending_activation_height = None;
    p.max_post_quantum_inputs = 0;
    p.max_post_quantum_inputs_per_block = 0;
    p
}

struct Keys {
    classical: KeyPair,
    wallet: Wallet,
    pq: PqWallet,
    plain: Vec<u8>,
    protected: Vec<u8>,
    hybrid: Vec<u8>,
}
impl Keys {
    fn new(p: &NetworkParams) -> Self {
        let classical = KeyPair::from_secret_bytes([0x31; 32]).unwrap();
        let wallet = Wallet::from_key_pair(p, classical.clone());
        let key = PqKeyPair::generate().unwrap();
        let plain = wallet
            .primary_address()
            .unwrap()
            .public_key_hash()
            .as_bytes()
            .to_vec();
        let hybrid = PqOutputCondition::Hybrid {
            algorithm: PqAlgorithm::MlDsa65,
            public_key_commitment: key.public_key_commitment(),
            classical_public_key_hash: plain.as_slice().try_into().unwrap(),
        }
        .recipient();
        let pq = PqWallet::from_key_pair(p, key);
        let protected = pq.primary_address().unwrap().condition().recipient();
        Self {
            classical,
            wallet,
            pq,
            plain,
            protected,
            hybrid,
        }
    }
}

fn state(recipients: &[Vec<u8>], value: u64, coinbase: bool) -> UtxoSet {
    let entries = recipients
        .iter()
        .enumerate()
        .map(|(i, r)| {
            (
                OutPoint {
                    txid: Hash256::from_bytes([0x91; 32]),
                    output_index: i as u32,
                },
                UtxoEntry {
                    output: TxOutput {
                        value: Amount::from_base_units(value),
                        recipient: r.clone(),
                    },
                    is_coinbase: coinbase,
                    block_height: 0,
                },
            )
        })
        .collect();
    UtxoSet::from_parts(
        entries,
        BTreeSet::new(),
        BTreeSet::new(),
        Amount::from_base_units(value * recipients.len() as u64),
    )
}

fn spend(
    p: &NetworkParams,
    k: &Keys,
    s: &UtxoSet,
    indices: &[usize],
    recipient: Vec<u8>,
) -> Transaction {
    let entries: Vec<_> = s.iter().collect();
    let previous: Vec<_> = indices
        .iter()
        .map(|&i| entries[i].1.output.clone())
        .collect();
    let total: u64 = previous.iter().map(|o| o.value.as_base_units()).sum();
    let mut tx = Transaction {
        version: PROTOCOL_VERSION,
        inputs: indices
            .iter()
            .map(|&i| TxInput {
                previous_output: Some(entries[i].0.clone()),
                unlocking_data: vec![],
                sequence: u32::MAX,
            })
            .collect(),
        outputs: vec![TxOutput {
            value: Amount::from_base_units(total - 1),
            recipient,
        }],
        lock_time: 0,
    };
    if previous.iter().all(|o| o.recipient.len() == 20) {
        k.wallet.sign_transaction(&mut tx, &previous, p).unwrap();
    } else {
        k.pq.sign_transaction_with_classical_keys(
            &mut tx,
            &previous,
            std::slice::from_ref(&k.classical),
            p,
        )
        .unwrap();
    }
    tx
}

fn reject(s: &UtxoSet, tx: &Transaction, h: u64, p: &NetworkParams, expected: TransactionError) {
    let mut trial = s.clone();
    assert_eq!(trial.apply_transaction(tx, h, p), Err(expected));
    assert_eq!(&trial, s, "rejection must preserve every ledger field");
}

#[test]
fn phase17c_canonical_profile_and_fail_closed_startup() {
    let p = NetworkParams::mainnet_candidate();
    assert_eq!(
        (
            p.post_quantum_activation_height,
            p.post_quantum_new_output_activation_height,
            p.post_quantum_mandatory_spending_activation_height
        ),
        (Some(1), Some(1), Some(1))
    );
    assert_eq!(
        (
            p.max_post_quantum_inputs,
            p.max_post_quantum_inputs_per_block
        ),
        (8, 16)
    );
    let cfg = |params: NetworkParams| NodeConfig {
        policy: DevnetPolicy::for_network(&params),
        params,
        data_dir: Some(directory("not-opened")),
        discovery_enabled: false,
        ..NodeConfig::default()
    };
    validate_node_config(&cfg(p.clone())).unwrap();
    for (b, c, d, tx, block) in [
        (None, None, None, 0, 0),
        (None, Some(1), Some(1), 8, 16),
        (Some(1), None, Some(1), 8, 16),
        (Some(1), Some(1), None, 8, 16),
        (Some(2), Some(1), Some(1), 8, 16),
        (Some(1), Some(2), Some(1), 8, 16),
        (Some(1), Some(1), Some(2), 8, 16),
        (Some(0), Some(1), Some(1), 8, 16),
        (Some(1), Some(0), Some(1), 8, 16),
        (Some(1), Some(1), Some(1), 1, 16),
        (Some(1), Some(1), Some(1), 8, 7),
        (Some(1), Some(1), Some(1), 9, 16),
        (Some(1), Some(1), Some(1), 8, 17),
        // The entire superseded staged profile also remains incompatible.
        (Some(144), Some(2016), Some(10080), 8, 16),
    ] {
        let mut altered = p.clone();
        altered.post_quantum_activation_height = b;
        altered.post_quantum_new_output_activation_height = c;
        altered.post_quantum_mandatory_spending_activation_height = d;
        altered.max_post_quantum_inputs = tx;
        altered.max_post_quantum_inputs_per_block = block;
        assert!(matches!(
            validate_node_config(&cfg(altered)),
            Err(LaunchConfigError::InvalidConsensusActivation)
        ));
    }
    for h in [0, 1, 2, 99, 100, 101, 143, 144, 2015, 2016, 10079, 10080] {
        assert_eq!(p.post_quantum_active_at(h), h >= 1);
        assert_eq!(p.post_quantum_new_outputs_required_at(h), h >= 1);
        assert_eq!(p.post_quantum_mandatory_spending_active_at(h), h >= 1);
        println!(
            "PHASE17C_BOUNDARY|{h}|{}|{}|{}",
            p.post_quantum_active_at(h),
            p.post_quantum_new_outputs_required_at(h),
            p.post_quantum_mandatory_spending_active_at(h)
        );
    }
    for q in [NetworkParams::devnet(), NetworkParams::testnet_candidate()] {
        assert!(!q.post_quantum_active_at(u64::MAX));
    }
    assert!(NetworkParams::for_network(Network::Testnet).is_err());
    let old = inactive(p.clone());
    assert_ne!(
        old.checkpoint_consensus_profile(),
        p.checkpoint_consensus_profile()
    );
    assert!(old.post_quantum_consensus_profile().is_none());
    println!(
        "PHASE17C_PROFILE|1|1|1|8|16|{}|{}|{}",
        p.post_quantum_consensus_profile().unwrap(),
        old.checkpoint_consensus_profile(),
        p.checkpoint_consensus_profile()
    );
    assert_eq!(
        chain::deterministic_genesis(&p),
        chain::deterministic_genesis(&old)
    );
}

#[test]
fn phase17c_authorization_boundaries_signatures_and_atomicity() {
    let p = NetworkParams::for_historical_mainnet_replay();
    let k = Keys::new(&p);
    // Synthetic UTXOs isolate the actual-height rule; a positive PQ spend at B
    // is not reachable on an honest chain until a real PQ output exists.
    for recipient in [&k.protected, &k.hybrid] {
        let s = state(std::slice::from_ref(recipient), 100_000, false);
        let tx = spend(&p, &k, &s, &[0], k.protected.clone());
        reject(&s, &tx, 143, &p, TransactionError::InvalidRecipient(0));
        for h in [144, 145, 2015, 2016, 10079, 10080, 10081] {
            assert_eq!(s.transaction_fee(&tx, h, &p).unwrap().as_base_units(), 1);
        }
        let mut bad = tx.clone();
        let n = bad.inputs[0].unlocking_data.len();
        bad.inputs[0].unlocking_data[n - 1] ^= 1;
        reject(&s, &bad, 10080, &p, TransactionError::InvalidSignature(0));
        bad = tx.clone();
        bad.inputs[0].unlocking_data.clear();
        reject(
            &s,
            &bad,
            10080,
            &p,
            TransactionError::MalformedUnlockingData(0),
        );
        if recipient == &k.hybrid {
            bad = tx.clone();
            bad.inputs[0].unlocking_data[2] ^= 1;
            reject(&s, &bad, 10080, &p, TransactionError::InvalidSignature(0));
            bad = tx.clone();
            bad.inputs[0].unlocking_data = k.pq.primary_address().unwrap().condition().recipient();
            reject(
                &s,
                &bad,
                10080,
                &p,
                TransactionError::MalformedUnlockingData(0),
            );
        }
        let mut wrong = p.clone();
        wrong.magic = *b"GPQ1";
        assert!(s.transaction_fee(&tx, 10080, &wrong).is_err());
        let mut changed = tx.clone();
        changed.outputs[0].value = Amount::from_base_units(99_998);
        reject(
            &s,
            &changed,
            10080,
            &p,
            TransactionError::InvalidSignature(0),
        );
        let mut committed = s.clone();
        committed.apply_transaction(&tx, 10080, &p).unwrap();
        assert!(committed.apply_transaction(&tx, 10080, &p).is_err());
    }
    let s = state(std::slice::from_ref(&k.plain), 100_000, false);
    let classical = spend(&p, &k, &s, &[0], k.plain.clone());
    assert!(s.transaction_fee(&classical, 2015, &p).is_ok());
    reject(
        &s,
        &classical,
        2016,
        &p,
        TransactionError::PostQuantumOutputRequired(0),
    );
    let migration = spend(&p, &k, &s, &[0], k.protected.clone());
    assert!(s.transaction_fee(&migration, 10079, &p).is_ok());
    reject(
        &s,
        &migration,
        10080,
        &p,
        TransactionError::PostQuantumInputRequired(0),
    );
    // Actual historical founder ownership gets no State-D exception, even
    // before decoding an invalid witness. No real founder key is available.
    let genesis = Blockchain::new(p.clone());
    let s = genesis.utxos();
    let mut legacy = classical;
    legacy.inputs[0].previous_output = Some(s.iter().next().unwrap().0.clone());
    legacy.outputs[0].recipient = k.protected.clone();
    reject(
        s,
        &legacy,
        10080,
        &p,
        TransactionError::PostQuantumInputRequired(0),
    );
}

#[test]
fn phase17c_exact_and_excess_weighted_budgets() {
    let p = NetworkParams::for_historical_mainnet_replay();
    let k = Keys::new(&p);
    for (condition, limit) in [(&k.protected, 8), (&k.hybrid, 4)] {
        let s = state(&vec![condition.clone(); limit + 1], 100_000, false);
        let tx = spend(
            &p,
            &k,
            &s,
            &(0..limit).collect::<Vec<_>>(),
            k.protected.clone(),
        );
        assert!(s.transaction_fee(&tx, 10080, &p).is_ok());
        let over = spend(
            &p,
            &k,
            &s,
            &(0..=limit).collect::<Vec<_>>(),
            k.protected.clone(),
        );
        reject(
            &s,
            &over,
            10080,
            &p,
            TransactionError::PostQuantumInputLimit,
        );
    }
    // Mixed transaction: two ML-DSA plus three AND inputs = eight units.
    let mut conditions = vec![k.protected.clone(); 2];
    conditions.extend(vec![k.hybrid.clone(); 3]);
    let mixed = state(&conditions, 100_000, false);
    let tx = spend(&p, &k, &mixed, &[0, 1, 2, 3, 4], k.protected.clone());
    assert!(mixed.transaction_fee(&tx, 10080, &p).is_ok());
    for (condition, inputs) in [(&k.protected, 8), (&k.hybrid, 4)] {
        let s = state(&vec![condition.clone(); inputs * 2 + 1], 100_000, false);
        let a = spend(
            &p,
            &k,
            &s,
            &(0..inputs).collect::<Vec<_>>(),
            k.protected.clone(),
        );
        let b = spend(
            &p,
            &k,
            &s,
            &(inputs..2 * inputs).collect::<Vec<_>>(),
            k.protected.clone(),
        );
        let extra = spend(&p, &k, &s, &[2 * inputs], k.protected.clone());
        let coinbase = Transaction::coinbase(
            10080,
            block_subsidy(&p, 10080)
                .checked_add(Amount::from_base_units(2))
                .unwrap(),
            k.protected.clone(),
            b"17C budget",
        );
        let block = Block::new(
            10080,
            Hash256::ZERO,
            p.genesis_timestamp + 10080 * 600,
            p.pow_limit,
            vec![coinbase, a, b],
        );
        assert!(s.transitioned_for_block(&block, &p).is_ok());
        let mut over = block.clone();
        over.transactions.push(extra);
        let before = s.clone();
        assert!(matches!(
            s.transitioned_for_block(&over, &p),
            Err(TransactionError::PostQuantumBlockInputLimit)
        ));
        assert_eq!(s, before);
    }
}

#[test]
fn phase17c_founder_sized_synthetic_migration_and_controlled_change() {
    let p = NetworkParams::for_historical_mainnet_replay();
    let k = Keys::new(&p);
    let s = state(
        std::slice::from_ref(&k.plain),
        p.genesis_allocation.as_base_units(),
        true,
    );
    let full = p
        .genesis_allocation
        .checked_sub(Amount::from_base_units(1000))
        .unwrap();
    let destination = k.pq.primary_address().unwrap();
    assert!(
        k.wallet
            .create_post_quantum_migration(
                destination,
                full,
                Amount::from_base_units(1000),
                &s,
                143,
                &p
            )
            .is_err()
    );
    for h in [144, 2016, 10079] {
        let tx = k
            .wallet
            .create_post_quantum_migration(
                destination,
                full,
                Amount::from_base_units(1000),
                &s,
                h,
                &p,
            )
            .unwrap()
            .transaction;
        assert_eq!(tx.inputs.len(), 1);
        assert_eq!(tx.outputs.len(), 1);
        assert_eq!(tx.outputs[0].recipient, k.protected);
        assert!(s.transaction_fee(&tx, h, &p).is_ok());
    }
    assert!(
        k.wallet
            .create_post_quantum_migration(
                destination,
                full,
                Amount::from_base_units(1000),
                &s,
                10080,
                &p
            )
            .is_err()
    );
    let partial = Amount::from_base_units(100_000);
    assert!(matches!(
        k.wallet.create_post_quantum_migration(
            destination,
            partial,
            Amount::from_base_units(1000),
            &s,
            2016,
            &p
        ),
        Err(WalletError::PqChangeDestinationRequired)
    ));
    let other = PqWallet::create(&p).unwrap();
    let tx = k
        .wallet
        .create_post_quantum_migration_with_change_wallet(
            other.primary_address().unwrap(),
            Some(&k.pq),
            partial,
            Amount::from_base_units(1000),
            &s,
            2016,
            &p,
        )
        .unwrap()
        .transaction;
    assert_eq!(tx.outputs[1].recipient, k.protected);
    assert_ne!(tx.outputs[0].recipient, tx.outputs[1].recipient);
    assert!(s.transaction_fee(&tx, 2016, &p).is_ok());
    // Maturity is independent of PQ availability: classical-to-classical
    // spending of this synthetic height-zero coinbase fails at 99, passes 100.
    let classical = spend(&p, &k, &s, &[0], k.plain.clone());
    assert!(matches!(
        s.transaction_fee(&classical, 99, &p),
        Err(TransactionError::ImmatureCoinbase { .. })
    ));
    assert!(s.transaction_fee(&classical, 100, &p).is_ok());
}

fn mine(chain: &mut Blockchain, recipient: Vec<u8>, txs: Vec<Transaction>) -> Block {
    let mut b = chain
        .prepare_mining_block_for_recipient(recipient, txs)
        .unwrap();
    b.mine().unwrap();
    chain.add_block(b.clone()).unwrap();
    b
}

#[test]
fn phase17c_actual_heights_synthetic_pow_reorg_mempool_and_checkpoint_restart() {
    let mut p = NetworkParams::for_historical_mainnet_replay();
    p.pow_limit = Hash256::from_bytes([0xff; 32]);
    let k = Keys::new(&p);
    let other = Keys::new(&p);
    let policy = DevnetPolicy::for_network(&p);
    let mut chain = Blockchain::new(p.clone());
    for h in [144_u64, 2016, 10080] {
        while chain.height() < h - 2 {
            let reward = if chain.height() + 1 >= 2016 {
                k.protected.clone()
            } else if chain.height() + 1 >= 144 {
                k.hybrid.clone()
            } else {
                k.plain.clone()
            };
            mine(&mut chain, reward, vec![]);
        }
        let fork = chain.clone();
        let legacy = k.wallet.create_post_quantum_migration_with_change_wallet(
            k.pq.primary_address().unwrap(),
            Some(&k.pq),
            Amount::from_base_units(100_000),
            Amount::from_base_units(1000),
            chain.utxos(),
            h - 1,
            &p,
        );
        let mut pool = Mempool::new();
        let before_boundary = if h == 2016 {
            Some(
                k.wallet
                    .create_transaction(
                        k.wallet.primary_address().unwrap(),
                        Amount::from_base_units(100_000),
                        Amount::from_base_units(1000),
                        chain.utxos(),
                        h - 1,
                        &p,
                    )
                    .unwrap()
                    .transaction,
            )
        } else if h == 10080 {
            Some(legacy.unwrap().transaction)
        } else {
            None
        };
        if let Some(tx) = &before_boundary {
            pool.admit(tx.clone(), &chain, &policy).unwrap();
        }
        let reward = if h >= 2016 {
            k.protected.clone()
        } else {
            k.plain.clone()
        };
        let last = mine(&mut chain, reward, vec![]);
        pool.apply_tip_extension(&[last], &chain, &policy);
        if let Some(tx) = &before_boundary {
            assert!(!pool.contains(&tx.txid()), "evict for next candidate {h}");
        }
        let path = directory(&format!("boundary-{h}"));
        let (store, _, _) = ChainStore::open(&path, p.clone(), policy.clone()).unwrap();
        store.commit_chain(&chain, chain.blocks()).unwrap();
        store.write_checkpoint_for_chain(&chain).unwrap();
        let tx = if h == 144 {
            k.wallet
                .create_post_quantum_migration(
                    k.pq.primary_address().unwrap(),
                    Amount::from_base_units(100_000),
                    Amount::from_base_units(1000),
                    chain.utxos(),
                    h,
                    &p,
                )
                .unwrap()
                .transaction
        } else {
            // The first genuine synthetic-chain hybrid funding at 144 is
            // mature by 244. Spend both required keys through the wallet.
            let owned = chain
                .utxos()
                .iter()
                .find(|(_, e)| e.output.recipient == k.hybrid && e.block_height + 100 <= h)
                .unwrap();
            let single = UtxoSet::from_parts(
                BTreeMap::from([(owned.0.clone(), owned.1.clone())]),
                BTreeSet::new(),
                BTreeSet::new(),
                owned.1.output.value,
            );
            spend(&p, &k, &single, &[0], k.protected.clone())
        };
        pool.admit(tx.clone(), &chain, &policy).unwrap();
        let activated = mine(&mut chain, k.protected.clone(), vec![tx.clone()]);
        pool.apply_tip_extension(&[activated], &chain, &policy);
        assert!(!pool.contains(&tx.txid()));
        store.commit_chain(&chain, chain.blocks()).unwrap();
        drop(store);
        let (store, recovered, _) = ChainStore::open(&path, p.clone(), policy.clone()).unwrap();
        assert_eq!(recovered.utxos(), chain.utxos());
        assert_eq!(recovered.tip(), chain.tip());
        drop(store);
        let old = chain.clone();
        let mut winner = fork.clone();
        while winner.height() < h + 1 {
            let reward = if winner.height() + 1 >= 144 {
                other.protected.clone()
            } else {
                other.plain.clone()
            };
            mine(&mut winner, reward, vec![]);
        }
        assert!(
            chain
                .replace_if_more_work(winner.blocks().to_vec())
                .unwrap()
        );
        pool.apply_chain_transition(&old, &chain, &policy);
        assert!(pool.contains(&tx.txid()));
        if let Some(tx) = &before_boundary {
            assert!(!pool.contains(&tx.txid()));
        }
        assert_eq!(
            chain.utxos(),
            Blockchain::validated_from_blocks(p.clone(), chain.blocks().to_vec())
                .unwrap()
                .utxos()
        );
        let (store, _, _) = ChainStore::open(&path, p.clone(), policy.clone()).unwrap();
        store.commit_chain(&chain, chain.blocks()).unwrap();
        store.write_checkpoint_for_chain(&chain).unwrap();
        drop(store);
        let (store, recovered, _) = ChainStore::open(&path, p.clone(), policy.clone()).unwrap();
        assert_eq!(recovered.utxos(), chain.utxos());
        assert_eq!(recovered.cumulative_work(), chain.cumulative_work());
        drop(store);
        println!(
            "PHASE17C_REORG|{h}|synthetic-pow|rollback-replay|mempool|checkpoint-restart|PASS"
        );
    }
}

#[test]
fn phase17c_actual_genesis_old_checkpoint_requires_new_profile_replay() {
    let p = NetworkParams::for_historical_mainnet_replay();
    let old = inactive(p.clone());
    let path = directory("old-checkpoint");
    let policy = DevnetPolicy::for_network(&p);
    let (store, chain, _) = ChainStore::open(&path, old.clone(), policy.clone()).unwrap();
    assert_eq!(
        chain.genesis_hash().to_hex(),
        "000000087bfa6db2de961cecb63e0c3059ba47b2ac517bac6fb156f94b1f8d5a"
    );
    store.write_checkpoint_for_chain(&chain).unwrap();
    assert_eq!(
        store
            .read_checkpoint_meta()
            .unwrap()
            .unwrap()
            .consensus_profile,
        Some(old.checkpoint_consensus_profile())
    );
    drop(store);
    let (store, recovered, _) = ChainStore::open(&path, p.clone(), policy.clone()).unwrap();
    assert!(
        matches!(store.read_checkpoint(),Err(StoreError::Checkpoint(ref e)) if e.contains("profile mismatch"))
    );
    let replay = Blockchain::validated_from_blocks(p.clone(), chain.blocks().to_vec()).unwrap();
    assert_eq!(recovered.utxos(), replay.utxos());
    assert_eq!(recovered.cumulative_work(), replay.cumulative_work());
    store.write_checkpoint_for_chain(&recovered).unwrap();
    assert_eq!(
        store
            .read_checkpoint()
            .unwrap()
            .unwrap()
            .meta
            .consensus_profile,
        Some(p.checkpoint_consensus_profile())
    );
    drop(store);
    let (store, reopened, _) = ChainStore::open(&path, p, policy).unwrap();
    assert_eq!(reopened.utxos(), replay.utxos());
    drop(store);
}
