// Scoped admission/restart evidence, compiled only inside node::tests.
mod phase17g_r2 {
    use super::*;
    use crate::{EmissionSchedule, OutPoint, TransactionError, TxInput, TxOutput};
    use fips204::traits::{KeyGen, SerDes};

    fn params() -> NetworkParams {
        let mut p = NetworkParams::for_historical_mainnet_replay();
        // An explicitly isolated node identity carries these historical test
        // rules; production MAINNET startup still rejects this mutated profile.
        p.network = crate::Network::Devnet;
        p.network_id = "gensye-pq-devnet-v1";
        p.magic = *b"GPQ1";
        // Explicit synthetic-history profile. No production parameter changes:
        // all-ones PoW, 90-day future drift, fixed subsidy through 10,081,
        // cap=genesis+10,081 initial subsidies, outputless activation=10,082.
        // Historical B/C/D=144/2,016/10,080 and maturity=100 are retained.
        p.pow_limit = Hash256::from_bytes([0xff; 32]);
        p.max_future_time_drift_secs = 90 * 86400;
        p.emission_schedule = EmissionSchedule::FixedUntilCap;
        p.max_money = Amount::from_base_units(
            p.genesis_allocation.as_base_units() + 10_081 * p.initial_subsidy.as_base_units(),
        );
        p.terminal_zero_reward_coinbase_activation_height = Some(10_082);
        assert!(p.post_quantum_configuration_is_valid());
        assert_eq!(p.network, crate::Network::Devnet);
        assert_eq!(crate::block_subsidy(&p, 10_081), p.initial_subsidy);
        assert_eq!(crate::block_subsidy(&p, 10_082), Amount::ZERO);
        p
    }

    async fn start(dir: &std::path::Path, p: &NetworkParams) -> NodeHandle {
        start_node(NodeConfig {
            params: p.clone(),
            policy: DevnetPolicy {
                checkpoint_interval: 0,
                ..DevnetPolicy::for_network(p)
            },
            data_dir: Some(dir.to_owned()),
            p2p_listen: "127.0.0.1:0".parse().unwrap(),
            discovery_enabled: false,
            ..NodeConfig::default()
        })
        .await
        .unwrap()
    }

    fn seal(block: &mut Block) {
        block.header.merkle_root = crate::merkle_root(&block.transactions);
        block.header.nonce = 0;
        for _ in 0..4096 {
            if block.header.satisfies_pow() {
                return;
            }
            block.header.nonce += 1;
        }
        panic!("bounded synthetic PoW exhausted");
    }

    fn spend(
        p: &NetworkParams,
        key: &KeyPair,
        pq: &crate::PqKeyPair,
        block: &Block,
        index: u32,
        destination: Vec<u8>,
    ) -> Transaction {
        let previous = block.transactions[0].outputs[index as usize].clone();
        let mut tx = Transaction {
            version: crate::PROTOCOL_VERSION,
            inputs: vec![TxInput {
                previous_output: Some(OutPoint {
                    txid: block.transactions[0].txid(),
                    output_index: index,
                }),
                unlocking_data: vec![],
                sequence: u32::MAX,
            }],
            outputs: vec![TxOutput {
                value: Amount::from_base_units(previous.value.as_base_units() - 1),
                recipient: destination,
            }],
            lock_time: 0,
        };
        let digest = tx
            .signing_digest(0, std::slice::from_ref(&previous), p.magic)
            .unwrap();
        tx.inputs[0].unlocking_data = if previous.recipient.len() == 20 {
            crate::UnlockingData {
                signature: key.sign_digest(digest).unwrap(),
                public_key: key.public_key_bytes(),
            }
            .encode()
        } else {
            crate::PqUnlockingData {
                algorithm: crate::PqAlgorithm::MlDsa65,
                public_key: pq.public_key_bytes(),
                signature: pq.sign_transaction_digest(p.magic, 0, digest).unwrap(),
            }
            .encode()
        };
        tx
    }

    fn same(actual: &Blockchain, expected: &Blockchain) {
        assert_eq!(actual.height(), expected.height());
        assert_eq!(actual.tip().hash(), expected.tip().hash());
        assert_eq!(actual.cumulative_work(), expected.cumulative_work());
        // Includes issued subsidy, spent membership and seen transaction IDs.
        assert_eq!(actual.utxos(), expected.utxos());
        assert_eq!(
            actual.blocks().iter().map(Block::hash).collect::<Vec<_>>(),
            expected
                .blocks()
                .iter()
                .map(Block::hash)
                .collect::<Vec<_>>()
        );
    }

    async fn accepted(node: &NodeHandle, chain: &mut Blockchain, mut block: Block) {
        seal(&mut block);
        let before = node
            .inner
            .store
            .as_ref()
            .unwrap()
            .phase17g_authoritative_rows();
        node.reset_validation_cost();
        chain.add_block(block.clone()).unwrap();
        let result = node.submit_external_block(block.clone()).await.unwrap();
        assert_eq!(result.status, "canonical");
        assert_eq!(node.validation_cost().persist_transactions, 1);
        assert_ne!(
            node.inner
                .store
                .as_ref()
                .unwrap()
                .phase17g_authoritative_rows(),
            before
        );
        assert_eq!(
            node.inner
                .store
                .as_ref()
                .unwrap()
                .read_block(block.hash())
                .unwrap()
                .unwrap()
                .hash(),
            block.hash()
        );
        same(&node.inner.state.lock().await.chain, chain);
    }

    fn record(
        label: &str,
        stage: &str,
        chain: &Blockchain,
        rows: &[(String, Vec<u8>, Vec<u8>)],
        mempool: usize,
        checkpoint: Option<u64>,
    ) {
        println!(
            "PHASE17G_R2_STATE|case={label}|stage={stage}|height={}|tip={}|work={}|issued={}|utxos={}|utxo_state={}|durable_rows={}|durable_state={}|mempool={mempool}|checkpoint={checkpoint:?}",
            chain.height(),
            chain.tip().hash(),
            chain.cumulative_work(),
            chain.utxos().issued_subsidy().as_base_units(),
            chain.utxos().len(),
            crate::hash::double_sha256(format!("{:?}", chain.utxos()).as_bytes()),
            rows.len(),
            crate::hash::double_sha256(format!("{rows:?}").as_bytes())
        );
    }

    /// Rejects a bad block on restart and verifies the node recovers cleanly.
    /// Nine explicit arguments are intentional for test clarity: each
    /// represents a distinct fixture input. Combining them would not improve
    /// safety.
    #[allow(clippy::too_many_arguments)]
    async fn rejected_restart(
        mut node: NodeHandle,
        dir: &std::path::Path,
        p: &NetworkParams,
        expected: &Blockchain,
        mut bad: Block,
        error: TransactionError,
        pending: &Transaction,
        checkpoint: bool,
        label: &str,
    ) -> NodeHandle {
        seal(&mut bad);
        // Wire round-trip and context checks precede the exact admission error.
        let policy = DevnetPolicy::for_network(p);
        let wire = crate::network::encode_block(&bad);
        let bad = crate::network::decode_block(&wire, p, &policy).unwrap();
        crate::consensus::validate_successor_with_history(&bad, expected.blocks(), p).unwrap();
        node.submit_transaction(pending.clone()).await.unwrap();
        if checkpoint {
            assert!(node.force_checkpoint().await.unwrap());
        }
        let before = node.inner.state.lock().await.clone();
        let store = node.inner.store.as_ref().unwrap();
        let rows = store.phase17g_authoritative_rows();
        let cp = store.checkpoint_height().unwrap();
        record(label, "before", expected, &rows, before.mempool.len(), cp);
        node.reset_validation_cost();
        let result = match node.submit_external_block(bad.clone()).await {
            Err(error) => error,
            Ok(_) => panic!("{label}: invalid candidate accepted"),
        };
        assert!(
            matches!(&result, NodeError::Consensus(actual) if actual == &ConsensusError::from(error.clone())),
            "{label}: expected {error:?}, got {result:?}"
        );
        let after = node.inner.state.lock().await.clone();
        same(&after.chain, expected);
        assert_eq!(after.revision, before.revision);
        assert_eq!(
            after.mempool.transaction_ids(),
            before.mempool.transaction_ids()
        );
        for id in before.mempool.transaction_ids() {
            assert_eq!(after.mempool.get(&id), before.mempool.get(&id));
        }
        assert!(!after.contains_block(&bad.hash()));
        assert!(!after.orphans.contains_key(&bad.hash()));
        assert!(store.read_block(bad.hash()).unwrap().is_none());
        assert_eq!(store.phase17g_authoritative_rows(), rows);
        assert_eq!(store.checkpoint_height().unwrap(), cp);
        assert_eq!(node.validation_cost().persist_transactions, 0);
        record(
            label,
            "rejected",
            &after.chain,
            &rows,
            after.mempool.len(),
            cp,
        );
        // Publishing after rejection must still authenticate only the valid tip.
        if checkpoint {
            assert!(node.force_checkpoint().await.unwrap());
            let image = store.read_checkpoint().unwrap().unwrap();
            assert_eq!(image.meta.height, expected.height());
            assert_eq!(image.meta.block_hash, expected.tip().hash());
            assert_eq!(image.utxos, *expected.utxos());
        } else {
            assert!(store.read_checkpoint().unwrap().is_none());
        }
        let restart_rows = store.phase17g_authoritative_rows();
        drop(before);
        drop(after);
        node.shutdown_and_wait().await;
        drop(node);
        // A second live redb handle could not open this same database. This
        // succeeds only after all old node/store handles and tasks are gone.
        let observation = crate::crypto::SignatureVerificationObservation::new();
        node = observation.scope(start(dir, p)).await;
        if checkpoint {
            assert_eq!(observation.count(), 0);
        } else {
            assert!(
                observation.count() >= 1,
                "full replay must verify prefix ECDSA spend"
            );
        }
        let state = node.inner.state.lock().await;
        same(&state.chain, expected);
        assert!(state.mempool.is_empty()); // operational mempool is not persisted
        assert!(!state.contains_block(&bad.hash()));
        let reopened = node.inner.store.as_ref().unwrap();
        assert_eq!(reopened.phase17g_authoritative_rows(), restart_rows);
        assert!(reopened.read_block(bad.hash()).unwrap().is_none());
        record(
            label,
            "restarted",
            &state.chain,
            &restart_rows,
            0,
            reopened.checkpoint_height().unwrap(),
        );
        println!(
            "PHASE17G_R2_REJECT|case={label}|error={error:?}|recovery={}|prefix_ecdsa_checks={}|durable_transactions=0|PASS",
            if checkpoint {
                "checkpoint-v3"
            } else {
                "full-replay"
            },
            observation.count()
        );
        drop(state);
        node
    }

    #[test]
    fn phase17g_r2_durable_terminal_rejection() {
        runtime().block_on(async {
            let p = params();
            let key = KeyPair::from_secret_bytes([0x43; 32]).unwrap();
            let (_, secret) = fips204::ml_dsa_65::KG::keygen_from_seed(&[0x42; 32]);
            let pq = crate::PqKeyPair::from_secret_bytes(secret.into_bytes()).unwrap();
            let plain = PublicKeyHash::from_compressed_public_key(&key.public_key_bytes())
                .as_bytes()
                .to_vec();
            let protected = crate::PqOutputCondition::pq_only(&pq).recipient();
            for checkpoint in [false, true] {
                let parent = checkpoint_directory("phase17g-r2");
                let dir = parent.join("chain"); // external checkpoint key stays in disposable parent
                let mut chain = Blockchain::new(p.clone());
                for h in 1..=10_080 {
                    let txs = if h == 145 {
                        vec![spend(
                            &p,
                            &key,
                            &pq,
                            &chain.blocks()[1],
                            0,
                            protected.clone(),
                        )]
                    } else {
                        vec![]
                    };
                    let mut b = chain
                        .prepare_mining_block_for_recipient(
                            if h < 144 {
                                plain.clone()
                            } else {
                                protected.clone()
                            },
                            txs,
                        )
                        .unwrap();
                    if h == 1 {
                        let half = b.transactions[0].outputs[0].value.as_base_units() / 2;
                        b.transactions[0].outputs[0].value = Amount::from_base_units(half);
                        b.transactions[0].outputs.push(TxOutput {
                            value: Amount::from_base_units(half),
                            recipient: plain.clone(),
                        });
                    }
                    seal(&mut b);
                    chain.add_block(b).unwrap();
                }
                // Same valid-prefix bulk persistence used by Phase17D's deep
                // process fixtures; rejection/controls below use node admission.
                {
                    let (store, _, _) =
                        ChainStore::open(&dir, p.clone(), DevnetPolicy::for_network(&p)).unwrap();
                    store.commit_chain(&chain, chain.blocks()).unwrap();
                }
                let mut node = start(&dir, &p).await;
                same(&node.inner.state.lock().await.chain, &chain);
                let pending = spend(&p, &key, &pq, &chain.blocks()[144], 0, protected.clone());
                let valid = chain
                    .prepare_mining_block_for_recipient(protected.clone(), vec![pending.clone()])
                    .unwrap();
                let mut bad = valid.clone();
                let allowed = p.initial_subsidy.as_base_units() + 1;
                bad.transactions[0].outputs[0].value = Amount::from_base_units(allowed + 1);
                node = rejected_restart(
                    node,
                    &dir,
                    &p,
                    &chain,
                    bad,
                    TransactionError::ExcessiveCoinbase {
                        allowed: Amount::from_base_units(allowed),
                        actual: Amount::from_base_units(allowed + 1),
                    },
                    &pending,
                    checkpoint,
                    "last-positive-overclaim",
                )
                .await;
                let b = chain
                    .prepare_mining_block_for_recipient(protected.clone(), vec![])
                    .unwrap();
                accepted(&node, &mut chain, b).await;
                let valid = chain
                    .prepare_mining_block_for_recipient(protected.clone(), vec![pending.clone()])
                    .unwrap();
                assert_eq!(
                    valid.transactions[0].outputs[0].value,
                    Amount::from_base_units(1)
                );
                let mut cases = Vec::new();
                let mut bad = valid.clone();
                bad.transactions[0].outputs[0].recipient = plain.clone();
                cases.push((
                    "terminal-classical-output",
                    bad,
                    TransactionError::PostQuantumOutputRequired(0),
                ));
                let mut bad = valid.clone();
                bad.transactions[1] =
                    spend(&p, &key, &pq, &chain.blocks()[1], 1, protected.clone());
                cases.push((
                    "terminal-classical-spend",
                    bad,
                    TransactionError::PostQuantumInputRequired(0),
                ));
                let mut bad = valid.clone();
                bad.transactions[0].outputs[0].value = Amount::from_base_units(2);
                cases.push((
                    "terminal-fee-overclaim",
                    bad,
                    TransactionError::ExcessiveCoinbase {
                        allowed: Amount::from_base_units(1),
                        actual: Amount::from_base_units(2),
                    },
                ));
                let mut bad = valid.clone();
                bad.transactions.truncate(1);
                cases.push((
                    "terminal-no-fee-mint",
                    bad,
                    TransactionError::ExcessiveCoinbase {
                        allowed: Amount::ZERO,
                        actual: Amount::from_base_units(1),
                    },
                ));
                for (label, bad, error) in cases {
                    node = rejected_restart(
                        node, &dir, &p, &chain, bad, error, &pending, checkpoint, label,
                    )
                    .await;
                }
                // Same-parent valid control actually spends a PQ UTXO, removes
                // the mempool entry, persists, and survives another node reopen.
                node.submit_transaction(pending.clone()).await.unwrap();
                accepted(&node, &mut chain, valid).await;
                assert!(node.mempool_ids().await.is_empty());
                assert_eq!(chain.utxos().issued_subsidy(), p.max_money);
                let point = pending.inputs[0].previous_output.as_ref().unwrap();
                assert!(matches!(
                    chain.utxos().status(point),
                    crate::OutPointStatus::Spent
                ));
                let empty = chain
                    .prepare_mining_block_for_recipient(protected.clone(), vec![])
                    .unwrap();
                assert!(empty.transactions[0].outputs.is_empty());
                accepted(&node, &mut chain, empty).await;
                if checkpoint {
                    node.force_checkpoint().await.unwrap();
                }
                let rows = node
                    .inner
                    .store
                    .as_ref()
                    .unwrap()
                    .phase17g_authoritative_rows();
                node.shutdown_and_wait().await;
                drop(node);
                let node = start(&dir, &p).await;
                same(&node.inner.state.lock().await.chain, &chain);
                assert_eq!(
                    node.inner
                        .store
                        .as_ref()
                        .unwrap()
                        .phase17g_authoritative_rows(),
                    rows
                );
                record(
                    "valid-controls",
                    "restarted",
                    &chain,
                    &rows,
                    0,
                    node.inner
                        .store
                        .as_ref()
                        .unwrap()
                        .checkpoint_height()
                        .unwrap(),
                );
                node.shutdown_and_wait().await;
                drop(node);
                fs::remove_dir_all(parent).unwrap();
            }
            println!(
                "PHASE17G_R2|synthetic-history|cases=10|valid-fee-and-outputless-controls=PASS|PASS"
            );
        });
    }
}
