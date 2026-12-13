// Descendant of the existing cfg(test) B2 component module. No runtime seam.
mod r2_x4 {
    use super::*;
    use r2_t3a_accounting::commitment;

    const B: u64 = 101;
    const C: u64 = 103;
    const D: u64 = 104;

    struct MainnetFixture {
        p: NetworkParams,
        branches: Vec<(String, Vec<Block>)>,
        material: BTreeMap<String, String>,
        proofs: String,
    }

    fn params() -> NetworkParams {
        let production = NetworkParams::for_historical_mainnet_replay();
        let mut p = production.clone();
        p.post_quantum_activation_height = Some(B);
        p.post_quantum_new_output_activation_height = Some(C);
        p.post_quantum_mandatory_spending_activation_height = Some(D);
        p.max_post_quantum_inputs = 8;
        p.max_post_quantum_inputs_per_block = 16;
        // Explicitly authorized R2-X4 scope revision: synthetic test PoW.
        // This also changes the genesis HEADER/hash; allocation/owner stay real.
        p.pow_limit = Hash256::from_bytes([0xff; 32]);
        assert!(p.post_quantum_configuration_is_valid());
        let mut restored = p.clone();
        restored.post_quantum_activation_height = production.post_quantum_activation_height;
        restored.post_quantum_new_output_activation_height =
            production.post_quantum_new_output_activation_height;
        restored.post_quantum_mandatory_spending_activation_height =
            production.post_quantum_mandatory_spending_activation_height;
        restored.max_post_quantum_inputs = production.max_post_quantum_inputs;
        restored.max_post_quantum_inputs_per_block = production.max_post_quantum_inputs_per_block;
        restored.pow_limit = production.pow_limit;
        assert_eq!(restored, production);
        assert!(matches!(
            crate::validate_node_config(&NodeConfig {
                params: p.clone(),
                ..NodeConfig::default()
            }),
            Err(crate::LaunchConfigError::InvalidConsensusActivation)
        ));
        p
    }

    /// Authorizes a hybrid transaction with eight explicit security-relevant
    /// inputs. Combining them into a parameter object would not improve
    /// safety or clarity for this test helper.
    #[allow(clippy::too_many_arguments)]
    fn authorize(
        label: &str,
        tx: &mut Transaction,
        previous: &TxOutput,
        suite: u8,
        key: &KeyPair,
        pq: &PqKeyPair,
        sk: &ml_dsa_65::PrivateKey,
        p: &NetworkParams,
        material: &mut BTreeMap<String, String>,
        proofs: &mut String,
    ) {
        let digest = tx
            .signing_digest(0, std::slice::from_ref(previous), p.magic)
            .unwrap();
        let preimage = tx
            .signing_preimage(0, std::slice::from_ref(previous), p.magic)
            .unwrap();
        let message = crate::post_quantum::pq_signing_message(p.magic, 0, digest).unwrap();
        let classical_signature = key.sign_digest(digest).unwrap();
        if suite != 2 {
            material.insert(
                format!("{label}ClassicalSignature"),
                hex(&classical_signature),
            );
        }
        tx.inputs[0].unlocking_data = if suite == 1 {
            UnlockingData {
                signature: classical_signature,
                public_key: key.public_key_bytes(),
            }
            .encode()
        } else {
            let signature = sk
                .try_sign_with_rng(&mut R2FixedRng, &message, b"GENSYE-PQ-TX-V1")
                .unwrap();
            material.insert(format!("{label}PqSignature"), hex(&signature));
            // Separately maintained RustCrypto provider, exact MAINNET message.
            let verifier = VerifyingKey::<MlDsa65>::decode(
                &EncodedVerifyingKey::<MlDsa65>::try_from(pq.public_key_bytes().as_slice())
                    .unwrap(),
            );
            let decoded = Signature::<MlDsa65>::decode(
                &EncodedSignature::<MlDsa65>::try_from(signature.as_slice()).unwrap(),
            )
            .unwrap();
            assert!(verifier.verify_with_context(&message, b"GENSYE-PQ-TX-V1", &decoded));
            for foreign in [
                NetworkParams::post_quantum_devnet().magic,
                NetworkParams::devnet().magic,
            ] {
                let foreign_digest = tx
                    .signing_digest(0, std::slice::from_ref(previous), foreign)
                    .unwrap();
                let foreign_message =
                    crate::post_quantum::pq_signing_message(foreign, 0, foreign_digest).unwrap();
                assert!(!verifier.verify_with_context(
                    &foreign_message,
                    b"GENSYE-PQ-TX-V1",
                    &decoded
                ));
            }
            let mut changed = message.clone();
            *changed.last_mut().unwrap() ^= 1;
            assert!(!verifier.verify_with_context(&changed, b"GENSYE-PQ-TX-V1", &decoded));
            if suite == 2 {
                PqUnlockingData {
                    algorithm: PqAlgorithm::MlDsa65,
                    public_key: pq.public_key_bytes(),
                    signature,
                }
                .encode()
            } else {
                HybridUnlockingData {
                    algorithm: PqAlgorithm::MlDsa65,
                    classical_signature,
                    classical_public_key: key.public_key_bytes(),
                    pq_public_key: pq.public_key_bytes(),
                    pq_signature: signature,
                }
                .encode()
            }
        };
        let suite_name =
            ["", "classical-ecdsa", "mldsa65", "ecdsa-and-mldsa65"][usize::from(suite)];
        proofs.push_str(&format!(
            "{label}|{suite_name}|{}|{}|{}|{}\n",
            digest.to_hex(),
            hex(&preimage),
            if suite == 1 {
                String::new()
            } else {
                hex(&message)
            },
            tx.txid().to_hex()
        ));
    }

    fn draft(
        history: &[Block],
        u: &mut crate::UtxoSet,
        p: &NetworkParams,
        recipient: Vec<u8>,
        txs: Vec<Transaction>,
    ) -> Block {
        let height = history.len() as u64;
        let fees = txs
            .iter()
            .map(|tx| u.transaction_fee(tx, height, p).unwrap().as_base_units())
            .sum::<u64>();
        let cb = Transaction::coinbase(
            height,
            crate::block_subsidy(p, height)
                .checked_add(Amount::from_base_units(fees))
                .unwrap(),
            recipient,
            b"Gensye Chain DEVNET mined block",
        );
        let block = Block::new(
            height,
            history.last().unwrap().hash(),
            p.genesis_timestamp + height * 600,
            crate::consensus::try_next_work_required(history, p).unwrap(),
            std::iter::once(cb).chain(txs).collect(),
        );
        assert!(block.header.satisfies_pow());
        crate::consensus::validate_successor_with_history(&block, history, p).unwrap();
        *u = u.transitioned_for_block(&block, p).unwrap().0;
        block
    }

    impl MainnetFixture {
        fn new() -> Self {
            let p = params();
            let key = KeyPair::from_secret_bytes([0x41; 32]).unwrap();
            let classical = PublicKeyHash::from_compressed_public_key(&key.public_key_bytes())
                .as_bytes()
                .to_vec();
            let (pk, sk) = ml_dsa_65::KG::keygen_from_seed(&[7; 32]);
            let pq = PqKeyPair::from_secret_bytes(sk.clone().into_bytes()).unwrap();
            assert_eq!(pk.into_bytes(), pq.public_key_bytes());
            let (_, other_sk) = ml_dsa_65::KG::keygen_from_seed(&[8; 32]);
            let other = PqKeyPair::from_secret_bytes(other_sk.into_bytes()).unwrap();
            let protected = PqOutputCondition::pq_only(&pq).recipient();
            let alternate = PqOutputCondition::pq_only(&other).recipient();
            let hybrid = PqOutputCondition::Hybrid {
                algorithm: PqAlgorithm::MlDsa65,
                public_key_commitment: pq.public_key_commitment(),
                classical_public_key_hash: classical.clone().try_into().unwrap(),
            }
            .recipient();
            let genesis = Blockchain::new(p.clone());
            let actual_mainnet = Blockchain::new(NetworkParams::mainnet_candidate());
            assert_eq!(
                genesis.blocks()[0].transactions,
                actual_mainnet.blocks()[0].transactions
            );
            assert_ne!(genesis.genesis_hash(), actual_mainnet.genesis_hash());
            let mut history = genesis.blocks().to_vec();
            let mut u = genesis.utxos().clone();
            for _ in 1..=100 {
                let block = draft(&history, &mut u, &p, classical.clone(), vec![]);
                history.push(block);
            }
            let funding = &history[1].transactions[0];
            let mut migration = spend(
                OutPoint {
                    txid: funding.txid(),
                    output_index: 0,
                },
                20_000_000_000,
                protected.clone(),
            );
            migration.outputs.push(TxOutput {
                value: Amount::from_base_units(29_999_999_999),
                recipient: hybrid.clone(),
            });
            let mut material = BTreeMap::from([
                ("publicKey".into(), hex(&pq.public_key_bytes())),
                ("alternatePublicKey".into(), hex(&other.public_key_bytes())),
                ("classicalPublicKey".into(), hex(&key.public_key_bytes())),
            ]);
            let mut proofs = String::new();
            authorize(
                "P101",
                &mut migration,
                &funding.outputs[0],
                1,
                &key,
                &pq,
                &sk,
                &p,
                &mut material,
                &mut proofs,
            );
            assert!(matches!(
                u.transaction_fee(&migration, 100, &p),
                Err(crate::TransactionError::ImmatureCoinbase { .. })
            ));
            assert_eq!(
                u.transaction_fee(&migration, 101, &p)
                    .unwrap()
                    .as_base_units(),
                1
            );
            let block = draft(
                &history,
                &mut u,
                &p,
                classical.clone(),
                vec![migration.clone()],
            );
            history.push(block);
            let mut state_b = spend(
                OutPoint {
                    txid: migration.txid(),
                    output_index: 0,
                },
                19_999_999_900,
                protected.clone(),
            );
            authorize(
                "P102",
                &mut state_b,
                &migration.outputs[0],
                2,
                &key,
                &pq,
                &sk,
                &p,
                &mut material,
                &mut proofs,
            );
            let block = draft(&history, &mut u, &p, classical, vec![state_b.clone()]);
            history.push(block);
            let mut branches = vec![("P".into(), history.clone())];
            for (branch, fee, recipient) in [
                ("A", 1_000, alternate.clone()),
                ("B", 2_000, protected.clone()),
            ] {
                let mut blocks = history.clone();
                let mut state = u.clone();
                for (height, source, index, suite, owner) in [
                    (103, &state_b, 0, 2, recipient.clone()),
                    (
                        104,
                        &migration,
                        1,
                        3,
                        if branch == "B" {
                            hybrid.clone()
                        } else {
                            alternate.clone()
                        },
                    ),
                ] {
                    let previous = &source.outputs[index];
                    let mut tx = spend(
                        OutPoint {
                            txid: source.txid(),
                            output_index: index as u32,
                        },
                        previous.value.as_base_units() - fee,
                        owner,
                    );
                    authorize(
                        &format!("{branch}{height}"),
                        &mut tx,
                        previous,
                        suite,
                        &key,
                        &pq,
                        &sk,
                        &p,
                        &mut material,
                        &mut proofs,
                    );
                    let block = draft(&blocks, &mut state, &p, recipient.clone(), vec![tx]);
                    blocks.push(block);
                }
                if branch == "B" {
                    let block = draft(&blocks, &mut state, &p, recipient, vec![]);
                    blocks.push(block);
                }
                branches.push((branch.into(), blocks));
            }
            Self {
                p,
                branches,
                material,
                proofs,
            }
        }
    }

    fn ledger_row(label: &str, block: &Block, u: &crate::UtxoSet, fee: u64) -> String {
        format!(
            "ledger|{label}|{}|{fee}|{}|{}|{}|{}|{}|{}|{}\n",
            block.header.height,
            block
                .transactions
                .iter()
                .map(|t| t.txid().to_hex())
                .collect::<Vec<_>>()
                .join(","),
            u.iter().count(),
            u.issued_subsidy().as_base_units(),
            commitment(&view(u)),
            u.spent_outpoints().count(),
            u.seen_transaction_ids().count(),
            full_commitment(u)
        )
    }

    // Same complete-state diagnostic encoding as the independent Python model.
    // Not a production consensus commitment or a storage format.
    fn full_commitment(u: &crate::UtxoSet) -> String {
        use sha2::{Digest, Sha256};
        let mut rows = Vec::new();
        for (o, e) in u.iter() {
            rows.push(format!(
                "utxo|{}|{}|{}|{}|{}|{}",
                o.txid,
                o.output_index,
                e.output.value.as_base_units(),
                hex(&e.output.recipient),
                u8::from(e.is_coinbase),
                e.block_height
            ));
        }
        for o in u.spent_outpoints() {
            rows.push(format!("spent|{}|{}", o.txid, o.output_index));
        }
        for id in u.seen_transaction_ids() {
            rows.push(format!("seen|{id}"));
        }
        rows.push(format!("issued|{}", u.issued_subsidy().as_base_units()));
        hex(&Sha256::digest(
            format!("GENSYE-ORACLE-UTXO-V1\n{}\n", rows.join("\n")).as_bytes(),
        ))
    }

    #[test]
    #[ignore = "export disposable public cryptographic inputs; no expected state"]
    fn r2_x4_export_public_inputs() {
        println!();
        let f = MainnetFixture::new();
        for (k, v) in f.material {
            println!("R2X4_CRYPTO|{k}|{v}");
        }
        // Preimages are diagnostic; expected authorizations are derived in Python.
        for row in f.proofs.lines() {
            println!("R2X4_PROOF|{row}");
        }
    }

    #[test]
    fn r2_x4_mainnet_ledger_and_authorization_golden() {
        println!();
        let f = MainnetFixture::new();
        let fixture = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
        assert_eq!(
            fs::read_to_string(fixture.join("r2-x4-crypto.tsv")).unwrap(),
            f.material
                .iter()
                .map(|(k, v)| format!("{k}|{v}\n"))
                .collect::<String>()
        );
        assert_eq!(
            fs::read_to_string(fixture.join("r2-x4-authorizations.tsv")).unwrap(),
            f.proofs
        );
        let mut out = String::new();
        let mut prefix = crate::UtxoSet::new();
        for (branch, blocks) in &f.branches {
            let mut state = if branch == "P" {
                crate::UtxoSet::new()
            } else {
                prefix.clone()
            };
            for block in &blocks[if branch == "P" { 0 } else { 103 }..] {
                let (next, fees) = state.transitioned_for_block(block, &f.p).unwrap();
                state = next;
                let label = format!("{branch}{}", block.header.height);
                out.push_str(&ledger_row(&label, block, &state, fees.as_base_units()));
                println!(
                    "R2X4_HEADER|{label}|{}|{}|{}",
                    block.hash(),
                    hex(&block.header.consensus_encode()),
                    crate::consensus::target_work_score(block.header.target)
                );
                for (i, tx) in block.transactions.iter().enumerate() {
                    println!(
                        "R2X4_TX|{label}|{i}|{}|{}",
                        tx.txid(),
                        hex(&tx.consensus_encode())
                    );
                }
            }
            if branch == "P" {
                prefix = state;
            }
        }
        for row in out.lines() {
            println!("R2X4_LEDGER|{row}");
        }
        assert_eq!(
            out,
            fs::read_to_string(fixture.join("r2-x4-ledger-golden.tsv")).unwrap()
        );
        println!("R2X4_SCOPE|mainnet-rules-with-synthetic-pow-and-genesis-hash");
    }

    fn component_row(kind: &str, label: &str, chain: &Blockchain) -> String {
        format!(
            "{kind}|{label}|{}|{}|{}|{}|{}|{}\n",
            chain.tip().hash(),
            chain.height(),
            chain.cumulative_work(),
            chain.utxos().issued_subsidy().as_base_units(),
            commitment(&view(chain.utxos())),
            full_commitment(chain.utxos())
        )
    }

    #[test]
    fn r2_x4_mainnet_rules_rejections_are_atomic() {
        use crate::TransactionError;
        let f = MainnetFixture::new();
        let a = &f.branches[1].1;
        let base = Blockchain::validated_from_blocks(f.p.clone(), a[..101].to_vec()).unwrap();
        let migration = &a[101].transactions[1];
        let mut u = base.utxos().clone();
        let before = u.clone();
        assert!(matches!(
            u.apply_transaction(migration, 100, &f.p),
            Err(TransactionError::ImmatureCoinbase { .. })
        ));
        let mut pre_b = f.p.clone();
        pre_b.post_quantum_activation_height = Some(102);
        assert!(matches!(
            u.apply_transaction(migration, 101, &pre_b),
            Err(TransactionError::InvalidRecipient(0))
        ));
        assert!(matches!(
            u.apply_transaction(migration, 104, &f.p),
            Err(TransactionError::PostQuantumInputRequired(0))
        ));
        assert_eq!(u, before);
        for height in [102usize, 103, 104] {
            let base =
                Blockchain::validated_from_blocks(f.p.clone(), a[..height].to_vec()).unwrap();
            let tx = &a[height].transactions[1];
            let mut u = base.utxos().clone();
            let before = u.clone();
            for magic in [
                NetworkParams::post_quantum_devnet().magic,
                NetworkParams::devnet().magic,
            ] {
                let mut foreign = f.p.clone();
                foreign.magic = magic;
                assert!(matches!(
                    u.apply_transaction(tx, height as u64, &foreign),
                    Err(TransactionError::InvalidSignature(0))
                ));
                assert_eq!(u, before);
            }
            let mut corrupted = tx.clone();
            *corrupted.inputs[0].unlocking_data.last_mut().unwrap() ^= 1;
            assert!(matches!(
                u.apply_transaction(&corrupted, height as u64, &f.p),
                Err(TransactionError::InvalidSignature(0))
            ));
            assert_eq!(u, before);
            if height == 103 {
                let mut classical_output = tx.clone();
                classical_output.outputs[0].recipient =
                    a[1].transactions[0].outputs[0].recipient.clone();
                assert!(matches!(
                    u.apply_transaction(&classical_output, 103, &f.p),
                    Err(TransactionError::PostQuantumOutputRequired(0))
                ));
                assert_eq!(u, before);
            }
            if height == 104 {
                let mut missing_classical = tx.clone();
                let w = HybridUnlockingData::decode(&tx.inputs[0].unlocking_data).unwrap();
                missing_classical.inputs[0].unlocking_data = PqUnlockingData {
                    algorithm: w.algorithm,
                    public_key: w.pq_public_key,
                    signature: w.pq_signature,
                }
                .encode();
                assert!(u.apply_transaction(&missing_classical, 104, &f.p).is_err());
                let mut bad_classical = tx.clone();
                bad_classical.inputs[0].unlocking_data[2..66].fill(0);
                assert!(matches!(
                    u.apply_transaction(&bad_classical, 104, &f.p),
                    Err(TransactionError::InvalidSignature(0))
                ));
                assert_eq!(u, before);
            }
        }
        println!(
            "R2X4_REJECTIONS|immature|pre-B|state-C|state-D|wrong-network|corrupt-PQ|hybrid-AND|atomic"
        );
    }

    #[test]
    fn r2_x4_mainnet_rules_admission_reorganization_and_reopen() {
        let f = MainnetFixture::new();
        let prefix =
            Blockchain::validated_from_blocks(f.p.clone(), f.branches[0].1.clone()).unwrap();
        let a = Blockchain::validated_from_blocks(f.p.clone(), f.branches[1].1.clone()).unwrap();
        let b = Blockchain::validated_from_blocks(f.p.clone(), f.branches[2].1.clone()).unwrap();
        assert_eq!(&a.blocks()[..103], &b.blocks()[..103]);
        let mut records = String::new();
        let directory = checkpoint_directory("r2-x4-mainnet-components");
        println!("R2X4_STORAGE|{}", directory.display());
        let mut component = R2X1aComponents::open(directory, f.p.clone());
        for block in &a.blocks()[1..] {
            let outcome = component
                .state
                .process_block(
                    block.clone(),
                    &f.p,
                    &component.policy,
                    Some(&component.store),
                    Some(current_unix_time_secs()),
                )
                .unwrap();
            assert!(!outcome.reorganized);
            records.push_str(&component_row(
                "admission",
                &format!(
                    "{}{}",
                    if block.header.height <= 102 { "P" } else { "A" },
                    block.header.height
                ),
                &component.state.chain,
            ));
        }
        for block in &b.blocks()[103..105] {
            let outcome = component
                .state
                .process_block(
                    block.clone(),
                    &f.p,
                    &component.policy,
                    Some(&component.store),
                    Some(current_unix_time_secs()),
                )
                .unwrap();
            assert!(!outcome.reorganized);
            assert_eq!(component.state.chain.blocks(), a.blocks());
            records.push_str(&component_row(
                "admission",
                &format!("B{}", block.header.height),
                &component.state.chain,
            ));
        }
        component = reopen(component, &a);
        for block in &b.blocks()[103..105] {
            assert!(component.state.block_index.contains_key(&block.hash()));
            assert_eq!(
                component.store.read_block(block.hash()).unwrap().as_ref(),
                Some(block)
            );
        }
        records.push_str(&component_row(
            "reopen",
            "before-adoption",
            &component.state.chain,
        ));
        // Exercise the exact production undo journal against the reopened chain.
        let mut restored = component.state.chain.utxos().clone();
        let mut overlay = crate::utxo::UtxoOverlay::new(&restored);
        for undo in component.state.chain.undos_to_ancestor(102).unwrap() {
            overlay.apply_undo(undo);
        }
        let delta = overlay.into_delta();
        restored.commit_delta(delta);
        assert_eq!(restored, *prefix.utxos());
        records.push_str(&format!(
            "rollback|A104-to-P102|{}|{}|{}\n",
            restored.issued_subsidy().as_base_units(),
            commitment(&view(&restored)),
            full_commitment(&restored)
        ));
        let outcome = component
            .state
            .process_block(
                b.blocks()[105].clone(),
                &f.p,
                &component.policy,
                Some(&component.store),
                Some(current_unix_time_secs()),
            )
            .unwrap();
        assert!(outcome.reorganized);
        records.push_str(&component_row("admission", "B105", &component.state.chain));
        component = reopen(component, &b);
        assert_eq!(component.state.chain.utxos(), b.utxos());
        records.push_str(&component_row(
            "reopen",
            "after-adoption",
            &component.state.chain,
        ));
        for block in &a.blocks()[103..] {
            assert!(component.state.block_index.contains_key(&block.hash()));
            assert_eq!(
                component.store.read_block(block.hash()).unwrap().as_ref(),
                Some(block)
            );
            let tx = &block.transactions[1];
            assert!(!component.state.mempool.contains(&tx.txid()));
            assert!(matches!(
                component.state.chain.utxos().transaction_fee(tx, 106, &f.p),
                Err(crate::TransactionError::AlreadySpent(_))
            ));
            assert!(
                component
                    .state
                    .chain
                    .utxos()
                    .get(&OutPoint {
                        txid: tx.txid(),
                        output_index: 0
                    })
                    .is_none()
            );
        }
        for row in records.lines() {
            println!("R2X4_COMPONENT|{row}");
        }
        assert_eq!(
            records,
            fs::read_to_string(
                PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                    .join("tests/fixtures/r2-x4-components-golden.tsv")
            )
            .unwrap()
        );
    }

    fn reopen(component: R2X1aComponents, expected: &Blockchain) -> R2X1aComponents {
        let directory = component.directory.clone();
        let p = component.params.clone();
        drop(component);
        let reopened = R2X1aComponents::open(directory, p.clone());
        assert_eq!(reopened.state.chain.blocks(), expected.blocks());
        // UtxoSet equality includes entries, spent, seen and issued subsidy.
        assert_eq!(reopened.state.chain.utxos(), expected.utxos());
        assert_eq!(
            reopened.state.chain.cumulative_work(),
            expected.cumulative_work()
        );
        assert_eq!(reopened.state.chain.params(), &p);
        assert_eq!(reopened.state.block_index.len(), 2);
        assert!(reopened.state.block_index.resident_bodies.is_none());
        reopened
    }
}
