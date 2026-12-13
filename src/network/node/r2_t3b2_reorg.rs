// PQ extension of the existing T3-A test fixture, helpers and golden format.

fn assert_reorg_golden(actual: &str, frozen: &str) {
    const LEGACY_PROFILE: &str =
        "7c44421a077cc7f1951c3908589d2dc5ed49798bfa132f6543ca6a7448019efc";
    const TITAN_AWARE_PROFILE: &str =
        "36f27e5718ea06a76423d396f1e6529d5b6dd2d1a39993acbc7aa7f81c9eb6c1";
    let (profile, records) = actual.split_once('\n').unwrap();
    let (frozen_profile, frozen_records) = frozen.split_once('\n').unwrap();
    assert_eq!(profile, frozen_profile.replacen(LEGACY_PROFILE, TITAN_AWARE_PROFILE, 1));
    assert_eq!(records, frozen_records);
}
mod r2_t3b2 {
    // This entire module is included only by node::tests (cfg(test)).
    include!("r2_x1a_isolation.rs");
    include!("r2_x4_mainnet.rs");
    use super::*;
    use crate::{
        HybridUnlockingData, OutPoint, PqAlgorithm, PqKeyPair, PqUnlockingData, TxInput, TxOutput,
        UnlockingData,
    };
    use fips204::{
        ml_dsa_65,
        traits::{KeyGen, SerDes, Signer},
    };
    use ml_dsa::{EncodedSignature, EncodedVerifyingKey, MlDsa65, Signature, VerifyingKey};
    use r2_t3a_accounting::{hex, view};

    struct Fixture {
        p: NetworkParams,
        prefix: Blockchain,
        a: Blockchain,
        b: Blockchain,
        migration: Transaction,
        spends: Vec<Transaction>,
        material: BTreeMap<String, String>,
    }

    fn spend(point: OutPoint, value: u64, recipient: Vec<u8>) -> Transaction {
        Transaction {
            version: crate::PROTOCOL_VERSION,
            inputs: vec![TxInput {
                previous_output: Some(point),
                unlocking_data: vec![],
                sequence: u32::MAX,
            }],
            outputs: vec![TxOutput {
                value: Amount::from_base_units(value),
                recipient,
            }],
            lock_time: 0,
        }
    }

    fn append(chain: &mut Blockchain, recipient: Vec<u8>, txs: Vec<Transaction>) {
        let mut block = chain
            .prepare_mining_block_for_recipient(recipient, txs)
            .unwrap();
        block.mine().unwrap();
        chain.add_block(block).unwrap();
    }

    impl Fixture {
        fn new() -> Self {
            // The controlled MAINNET T2 profile cannot pass actual node startup.
            let mut controlled = NetworkParams::for_historical_mainnet_replay();
            controlled.coinbase_maturity = 0;
            controlled.post_quantum_activation_height = Some(2);
            controlled.post_quantum_new_output_activation_height = Some(3);
            controlled.post_quantum_mandatory_spending_activation_height = Some(4);
            controlled.max_post_quantum_inputs = 2;
            controlled.max_post_quantum_inputs_per_block = 2;
            assert!(controlled.post_quantum_configuration_is_valid());
            assert!(matches!(
                crate::validate_node_config(&NodeConfig {
                    params: controlled,
                    ..NodeConfig::default()
                }),
                Err(crate::LaunchConfigError::InvalidConsensusActivation)
            ));
            let mut p = NetworkParams::post_quantum_devnet();
            p.pow_limit = Hash256::from_bytes([0xff; 32]);
            p.post_quantum_new_output_activation_height = Some(4);
            p.post_quantum_mandatory_spending_activation_height = Some(5);
            assert!(p.post_quantum_configuration_is_valid());
            let key = KeyPair::from_secret_bytes([0x41; 32]).unwrap();
            let classical = PublicKeyHash::from_compressed_public_key(&key.public_key_bytes());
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
                classical_public_key_hash: *classical.as_bytes(),
            }
            .recipient();
            let mut prefix = Blockchain::new(p.clone());
            append(&mut prefix, classical.as_bytes().to_vec(), vec![]);
            append(&mut prefix, classical.as_bytes().to_vec(), vec![]);
            let funding = &prefix.blocks()[1].transactions[0];
            let mut migration = spend(
                OutPoint {
                    txid: funding.txid(),
                    output_index: 0,
                },
                2_000_000_000,
                protected.clone(),
            );
            migration.outputs.push(TxOutput {
                value: Amount::from_base_units(2_999_999_999),
                recipient: hybrid.clone(),
            });
            let digest = migration
                .signing_digest(0, &funding.outputs, p.magic)
                .unwrap();
            let migration_signature = key.sign_digest(digest).unwrap();
            migration.inputs[0].unlocking_data = UnlockingData {
                signature: migration_signature,
                public_key: key.public_key_bytes(),
            }
            .encode();
            append(
                &mut prefix,
                classical.as_bytes().to_vec(),
                vec![migration.clone()],
            );
            let mut material = BTreeMap::from([
                ("publicKey".into(), hex(&pq.public_key_bytes())),
                ("alternatePublicKey".into(), hex(&other.public_key_bytes())),
                ("classicalPublicKey".into(), hex(&key.public_key_bytes())),
                (
                    "migrationClassicalSignature".into(),
                    hex(&migration_signature),
                ),
            ]);
            let mut spends = Vec::new();
            for (label, index, fee, recipient) in [
                ("A4", 0, 1_000, alternate.clone()),
                ("A5", 1, 1_000, alternate.clone()),
                ("B4", 0, 2_000, protected.clone()),
                ("B5", 1, 2_000, hybrid.clone()),
            ] {
                let previous = &migration.outputs[index];
                let mut tx = spend(
                    OutPoint {
                        txid: migration.txid(),
                        output_index: index as u32,
                    },
                    previous.value.as_base_units() - fee,
                    recipient,
                );
                let digest = tx
                    .signing_digest(0, std::slice::from_ref(previous), p.magic)
                    .unwrap();
                let message = crate::post_quantum::pq_signing_message(p.magic, 0, digest).unwrap();
                let signature = sk
                    .try_sign_with_rng(&mut R2FixedRng, &message, b"GENSYE-PQ-TX-V1")
                    .unwrap();
                material.insert(format!("{label}PqSignature"), hex(&signature));
                tx.inputs[0].unlocking_data = if index == 0 {
                    PqUnlockingData {
                        algorithm: PqAlgorithm::MlDsa65,
                        public_key: pq.public_key_bytes(),
                        signature,
                    }
                    .encode()
                } else {
                    let classical_signature = key.sign_digest(digest).unwrap();
                    material.insert(
                        format!("{label}ClassicalSignature"),
                        hex(&classical_signature),
                    );
                    HybridUnlockingData {
                        algorithm: PqAlgorithm::MlDsa65,
                        classical_signature,
                        classical_public_key: key.public_key_bytes(),
                        pq_public_key: pq.public_key_bytes(),
                        pq_signature: signature,
                    }
                    .encode()
                };
                spends.push(tx);
            }
            let mut a = prefix.clone();
            append(&mut a, protected.clone(), vec![spends[0].clone()]);
            append(&mut a, protected, vec![spends[1].clone()]);
            let mut b = prefix.clone();
            append(&mut b, alternate.clone(), vec![spends[2].clone()]);
            append(&mut b, alternate.clone(), vec![spends[3].clone()]);
            append(&mut b, alternate, vec![]);
            Self {
                p,
                prefix,
                a,
                b,
                migration,
                spends,
                material,
            }
        }
    }

    // Public cryptographic INPUTS only: no IDs, serialization, state or work.
    #[test]
    #[ignore = "one-time deterministic public cryptographic fixture inputs"]
    fn r2_t3b2_export_public_crypto_material() {
        for (name, value) in Fixture::new().material {
            println!("R2T3B2_CRYPTO|{name}|{value}");
        }
    }

    fn cross_check(f: &Fixture, out: &mut String) {
        let directory = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
        let material = fs::read_to_string(directory.join("r2-t3b2-crypto.tsv")).unwrap();
        assert_eq!(
            material,
            f.material
                .iter()
                .map(|(k, v)| format!("{k}|{v}\n"))
                .collect::<String>()
        );
        let proofs = fs::read_to_string(directory.join("r2-t3b2-authorizations.tsv")).unwrap();
        let proof_rows = proofs
            .lines()
            .map(|l| l.split('|').collect::<Vec<_>>())
            .collect::<Vec<_>>();
        assert_eq!(proof_rows.len(), 5);
        let verifier = VerifyingKey::<MlDsa65>::decode(
            &EncodedVerifyingKey::<MlDsa65>::try_from(
                crate::rpc::hex_decode(f.material.get("publicKey").unwrap())
                    .unwrap()
                    .as_slice(),
            )
            .unwrap(),
        );
        for (i, (label, tx)) in std::iter::once(("P3", &f.migration))
            .chain(["A4", "A5", "B4", "B5"].into_iter().zip(f.spends.iter()))
            .enumerate()
        {
            let previous = if i == 0 {
                &f.prefix.blocks()[1].transactions[0].outputs[0]
            } else {
                &f.migration.outputs[(i - 1) % 2]
            };
            let digest = tx
                .signing_digest(0, std::slice::from_ref(previous), f.p.magic)
                .unwrap();
            let preimage = tx
                .signing_preimage(0, std::slice::from_ref(previous), f.p.magic)
                .unwrap();
            let message = crate::post_quantum::pq_signing_message(f.p.magic, 0, digest).unwrap();
            let suite = if i == 0 {
                "classical-ecdsa"
            } else if i % 2 == 1 {
                "mldsa65"
            } else {
                "ecdsa-and-mldsa65"
            };
            let proof = &proof_rows[i];
            assert_eq!(proof.len(), 6);
            assert_eq!(
                &proof[..4],
                &[label, suite, &digest.to_hex(), &hex(&preimage)]
            );
            assert_eq!(proof[4], if i == 0 { String::new() } else { hex(&message) });
            assert_eq!(proof[5], tx.txid().to_hex());
            // RustCrypto verifies the independently reconstructed message bytes.
            if i != 0 {
                let witness = &tx.inputs[0].unlocking_data;
                let signature = if suite == "mldsa65" {
                    PqUnlockingData::decode(witness).unwrap().signature
                } else {
                    HybridUnlockingData::decode(witness).unwrap().pq_signature
                };
                let signature = Signature::<MlDsa65>::decode(
                    &EncodedSignature::<MlDsa65>::try_from(signature.as_slice()).unwrap(),
                )
                .unwrap();
                let independent_message = crate::rpc::hex_decode(proof[4]).unwrap();
                assert!(verifier.verify_with_context(
                    &independent_message,
                    b"GENSYE-PQ-TX-V1",
                    &signature
                ));
                let mut foreign = independent_message.clone();
                foreign[b"GENSYE-PQ-SIGNING-MESSAGE-V1".len()] ^= 1;
                assert!(!verifier.verify_with_context(&foreign, b"GENSYE-PQ-TX-V1", &signature));
                let other = &f.spends[if i <= 2 { i + 1 } else { i - 3 }];
                let other_digest = other
                    .signing_digest(0, std::slice::from_ref(previous), f.p.magic)
                    .unwrap();
                let other_message =
                    crate::post_quantum::pq_signing_message(f.p.magic, 0, other_digest).unwrap();
                assert!(!verifier.verify_with_context(
                    &other_message,
                    b"GENSYE-PQ-TX-V1",
                    &signature
                ));
            }
            if suite != "mldsa65" {
                let (pk, sig) = if i == 0 {
                    let w = UnlockingData::decode(&tx.inputs[0].unlocking_data).unwrap();
                    (w.public_key, w.signature)
                } else {
                    let w = HybridUnlockingData::decode(&tx.inputs[0].unlocking_data).unwrap();
                    (w.classical_public_key, w.classical_signature)
                };
                crate::crypto::verify_signature(&pk, &sig, digest).unwrap();
                let mut foreign = f.p.magic;
                foreign[0] ^= 1;
                assert!(
                    crate::crypto::verify_signature(
                        &pk,
                        &sig,
                        tx.signing_digest(0, std::slice::from_ref(previous), foreign)
                            .unwrap()
                    )
                    .is_err()
                );
                let mut changed = tx.clone();
                changed.lock_time = 1;
                assert!(
                    crate::crypto::verify_signature(
                        &pk,
                        &sig,
                        changed
                            .signing_digest(0, std::slice::from_ref(previous), f.p.magic)
                            .unwrap()
                    )
                    .is_err()
                );
            }
            out.push_str(&format!("authorization|{label}|{}|{suite}|0|{}|valid|{}|wrong-network-rejected|wrong-transaction-rejected\n",
                tx.txid().to_hex(),digest.to_hex(),if i==0 {"not-pq"} else {"rustcrypto-mldsa65"}));
        }
    }

    #[test]
    fn r2_t3b2_pq_conflicting_reorganization_matches_fixed_golden() {
        runtime().block_on(async {
            let f = Fixture::new();
            let node = start_fast_validation_node_with_params(
                f.p.clone(),
                DevnetPolicy::for_network(&f.p),
                None,
                15321,
            )
            .await;
            let mut out = String::new();
            out.push_str(&format!(
                "profile|pq-devnet|{}|47505131|1|4|5|8|16|{}|mainnet-controlled-launch-rejected\n",
                f.p.network_id,
                f.p.post_quantum_consensus_profile().unwrap().to_hex()
            ));
            cross_check(&f, &mut out);
            let pe = r2_t3a_accounting::history(
                "P",
                f.prefix.blocks(),
                crate::UtxoSet::new(),
                &f.p,
                &mut out,
            );
            let ae = r2_t3a_accounting::history(
                "A",
                &f.a.blocks()[4..],
                f.prefix.utxos().clone(),
                &f.p,
                &mut out,
            );
            let be = r2_t3a_accounting::history(
                "B",
                &f.b.blocks()[4..],
                f.prefix.utxos().clone(),
                &f.p,
                &mut out,
            );
            for (branch, blocks, start) in [
                ("P", f.prefix.blocks(), crate::WorkScore::ZERO),
                ("A", &f.a.blocks()[4..], f.prefix.cumulative_work()),
                ("B", &f.b.blocks()[4..], f.prefix.cumulative_work()),
            ] {
                let mut total = start;
                for block in blocks {
                    let work = crate::consensus::target_work_score(block.header.target);
                    total = total.checked_add(work).unwrap();
                    out.push_str(&format!(
                        "work|{branch}|{}|{}|{work}|{total}\n",
                        block.header.height,
                        block.hash().to_hex()
                    ));
                }
            }
            for (branch, chain, effects, start) in [
                ("P", &f.prefix, &pe, 1usize),
                ("A", &f.a, &ae, 4usize),
                ("B", &f.b, &be, 4usize),
            ] {
                for (i, block) in chain.blocks()[start..].iter().enumerate() {
                    let previous = node.inner.state.lock().await.chain.clone();
                    let outcome = process_incoming_block(
                        &node.inner,
                        block.clone(),
                        Some(current_unix_time_secs()),
                    )
                    .await
                    .unwrap();
                    let actual = node.inner.state.lock().await.chain.clone();
                    let candidate = Blockchain::validated_from_blocks(
                        f.p.clone(),
                        chain.blocks()[..=start + i].to_vec(),
                    )
                    .unwrap();
                    let is_reorg = branch == "B" && i == 2;
                    assert_eq!(outcome.reorganized, is_reorg);
                    let disconnected = if is_reorg {
                        vec![ae[1].clone(), ae[0].clone()]
                    } else {
                        vec![]
                    };
                    let connected = if is_reorg {
                        be.clone()
                    } else if branch != "B" {
                        vec![effects[if branch == "P" { i + 1 } else { i }].clone()]
                    } else {
                        vec![]
                    };
                    r2_t3a_accounting::event(
                        &format!("{branch}{}", start + i),
                        &previous,
                        &candidate,
                        &actual,
                        &disconnected,
                        &connected,
                        &mut out,
                    );
                }
            }
            let state = node.inner.state.lock().await;
            assert_eq!(state.chain.blocks(), f.b.blocks());
            assert_eq!(state.chain.utxos(), f.b.utxos());
            assert_eq!(state.chain.cumulative_work(), f.b.cumulative_work());
            assert_eq!(f.a.cumulative_work().try_to_u128(), Some(6));
            assert_eq!(f.b.cumulative_work().try_to_u128(), Some(7));
            for (index, tx) in f.spends.iter().enumerate() {
                let output = OutPoint {
                    txid: tx.txid(),
                    output_index: 0,
                };
                assert_eq!(state.chain.utxos().get(&output).is_some(), index >= 2);
                assert!(!state.mempool.contains(&tx.txid()));
                if index < 2 {
                    assert!(matches!(
                        state.chain.utxos().transaction_fee(tx, 7, &f.p),
                        Err(crate::TransactionError::AlreadySpent(_))
                    ));
                }
            }
            for index in 0..2 {
                assert!(
                    state
                        .chain
                        .utxos()
                        .get(&OutPoint {
                            txid: f.migration.txid(),
                            output_index: index
                        })
                        .is_none()
                );
            }
            for (branch, blocks) in [
                ("P", f.prefix.blocks()),
                ("A", &f.a.blocks()[4..]),
                ("B", &f.b.blocks()[4..]),
            ] {
                r2_t3a_accounting::status(branch, blocks, &state.chain, &state.mempool, &mut out);
            }
            assert_eq!(view(state.chain.utxos()), view(f.b.utxos()));
            drop(state);
            node.shutdown_and_wait().await;
            for line in out.lines() {
                println!("R2T3B2_RECORD|{line}");
            }
            let golden = fs::read_to_string(
                PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                    .join("tests/fixtures/r2-t3b2-reorg-golden.tsv"),
            )
            .unwrap();
            assert_reorg_golden(&out, &golden);
        });
    }
}
