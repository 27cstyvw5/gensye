// Test-only extension of the established T3-A fixture and record format.
mod r2_t4 {
    use super::*;
    use r2_t3a_accounting::{commitment, hex, view};

    fn append(chain: &mut Blockchain, miner: PublicKeyHash, txs: Vec<Transaction>) -> Block {
        let mut b = chain.prepare_mining_block(miner, txs).unwrap();
        b.mine().unwrap();
        chain.add_block(b.clone()).unwrap();
        b
    }

    // This historical monetary fixture predates MAINNET PQ activation.
    // Only this test profile disables PQ; all monetary and domain fields remain MAINNET.
    fn legacy_mainnet_monetary_profile() -> NetworkParams {
        let mut p = NetworkParams::for_historical_mainnet_replay();
        p.post_quantum_activation_height = None;
        p.post_quantum_new_output_activation_height = None;
        p.post_quantum_mandatory_spending_activation_height = None;
        p.max_post_quantum_inputs = 0;
        p.max_post_quantum_inputs_per_block = 0;
        assert!(p.post_quantum_configuration_is_valid());
        p
    }

    #[test]
    fn r2_t4_mainnet_terminal_transition_golden() {
        use crate::{OutPoint, TxInput, TxOutput, UtxoEntry, UtxoSet};
        let p = legacy_mainnet_monetary_profile();
        // Derive the first zero from production arithmetic, independently of its activation constant.
        let mut high = 1;
        while crate::block_subsidy(&p, high) != Amount::ZERO {
            high *= 2;
        }
        let mut low = high / 2;
        while low + 1 < high {
            let mid = (low + high) / 2;
            if crate::block_subsidy(&p, mid) == Amount::ZERO {
                high = mid;
            } else {
                low = mid;
            }
        }
        let first = high;
        assert_eq!(
            p.terminal_zero_reward_coinbase_activation_height,
            Some(first)
        );
        let reward = crate::block_subsidy(&p, first - 1).as_base_units();
        let issued = p.max_money.as_base_units() - reward;
        let mut out = format!(
            "schedule|{}|{}|{}|20|1|{}|{first}|{reward}|{issued}|{}\n",
            p.max_money.as_base_units(),
            p.genesis_allocation.as_base_units(),
            p.initial_subsidy.as_base_units(),
            first - 1,
            p.max_money.as_base_units()
        );
        let point = OutPoint {
            txid: Hash256::from_bytes([0x11; 32]),
            output_index: 0,
        };
        let previous = TxOutput {
            value: Amount::from_base_units(issued),
            recipient: key1_public_key_hash().as_bytes().to_vec(),
        };
        let seed = UtxoSet::from_parts(
            BTreeMap::from([(
                point.clone(),
                UtxoEntry {
                    output: previous.clone(),
                    is_coinbase: false,
                    block_height: 0,
                },
            )]),
            Default::default(),
            Default::default(),
            Amount::from_base_units(issued),
        );
        let mut spend = Transaction {
            version: crate::PROTOCOL_VERSION,
            inputs: vec![TxInput {
                previous_output: Some(point),
                unlocking_data: vec![],
                sequence: u32::MAX,
            }],
            outputs: vec![TxOutput {
                value: Amount::from_base_units(issued - 1),
                recipient: vec![0x5a; 20],
            }],
            lock_time: 0,
        };
        let mut secret = [0; 32];
        secret[31] = 1;
        Wallet::from_key_pair(&p, KeyPair::from_secret_bytes(secret).unwrap())
            .sign_transaction(&mut spend, &[previous], &p)
            .unwrap();
        let cb = |h, value| {
            Transaction::coinbase(h, Amount::from_base_units(value), vec![0x7a; 20], b"R2-T4")
        };
        let block =
            |h, parent, txs| Block::new(h, parent, p.genesis_timestamp + h * 600, p.pow_limit, txs);
        let last = block(
            first - 1,
            Hash256::from_bytes([0x22; 32]),
            vec![cb(first - 1, reward)],
        );
        let last_state = ledger("T1", &last, &seed, &p, None, &mut out);
        let fee_block = block(first, last.hash(), vec![cb(first, 1), spend.clone()]);
        let fee_state = ledger("T3", &fee_block, &last_state, &p, None, &mut out);
        ledger(
            "T4",
            &block(first, last.hash(), vec![cb(first, 2), spend.clone()]),
            &last_state,
            &p,
            Some("ExcessiveCoinbase"),
            &mut out,
        );
        let zero = block(
            first,
            last.hash(),
            vec![Transaction::terminal_coinbase(first)],
        );
        ledger("T5-mainnet", &zero, &last_state, &p, None, &mut out);
        let mut inactive = p.clone();
        inactive.terminal_zero_reward_coinbase_activation_height = None;
        ledger(
            "T5-inactive",
            &zero,
            &last_state,
            &inactive,
            Some("NoOutputs"),
            &mut out,
        );
        ledger(
            "T6-zero-value",
            &block(first, last.hash(), vec![cb(first, 0)]),
            &last_state,
            &p,
            Some("ZeroValueOutput"),
            &mut out,
        );
        ledger(
            "T6-height",
            &block(
                first,
                last.hash(),
                vec![Transaction::terminal_coinbase(first + 1)],
            ),
            &last_state,
            &p,
            Some("InvalidTerminalCoinbaseHeight"),
            &mut out,
        );
        ledger(
            "T6-fees",
            &block(
                first,
                last.hash(),
                vec![Transaction::terminal_coinbase(first), spend],
            ),
            &last_state,
            &p,
            Some("EmptyCoinbaseHasAvailableReward"),
            &mut out,
        );
        let mut early = p.clone();
        early.terminal_zero_reward_coinbase_activation_height = Some(1);
        ledger(
            "T6-positive",
            &block(
                first - 1,
                Hash256::from_bytes([0x22; 32]),
                vec![Transaction::terminal_coinbase(first - 1)],
            ),
            &seed,
            &early,
            Some("EmptyCoinbaseHasAvailableReward"),
            &mut out,
        );
        ledger(
            "T8",
            &block(
                first + 1,
                fee_block.hash(),
                vec![Transaction::terminal_coinbase(first + 1)],
            ),
            &fee_state,
            &p,
            None,
            &mut out,
        );
        for line in out.lines() {
            println!("R2T4_TERMINAL|{line}");
        }
        assert_eq!(
            out,
            include_str!("../../../tests/fixtures/r2-t4-terminal-golden.tsv")
        );
    }

    fn ledger(
        label: &str,
        b: &Block,
        before: &crate::UtxoSet,
        p: &NetworkParams,
        category: Option<&str>,
        out: &mut String,
    ) -> crate::UtxoSet {
        out.push_str(&format!(
            "header|{label}|{}|{}|{}\n",
            b.hash().to_hex(),
            hex(&b.header.consensus_encode()),
            crate::consensus::target_work_score(b.header.target)
        ));
        let snapshot = before.clone();
        let after = if let Some(category) = category {
            let error = before.transitioned_for_block(b, p).unwrap_err();
            assert!(
                format!("{error:?}").contains(category),
                "{label}: {error:?}"
            );
            for index in (1..b.transactions.len()).chain(std::iter::once(0)) {
                let tx = &b.transactions[index];
                let inputs = tx
                    .inputs
                    .iter()
                    .map(|i| match &i.previous_output {
                        Some(o) => format!(
                            "{}:{}:{}",
                            o.txid.to_hex(),
                            o.output_index,
                            before.get(o).unwrap().output.value.as_base_units()
                        ),
                        None => "coinbase".into(),
                    })
                    .collect::<Vec<_>>()
                    .join(",");
                let outputs = tx
                    .outputs
                    .iter()
                    .map(|o| o.value.as_base_units().to_string())
                    .collect::<Vec<_>>()
                    .join(",");
                out.push_str(&format!("history|{index}|{}|{category}|{inputs}|{outputs}|||0|0|0|0|0|{}|{label}|{}|{}|{}|reject\n",tx.txid().to_hex(),commitment(&view(before)),b.hash().to_hex(),b.header.height,hex(&tx.consensus_encode())));
            }
            before.clone()
        } else {
            r2_t3a_accounting::history(label, std::slice::from_ref(b), before.clone(), p, out);
            before.transitioned_for_block(b, p).unwrap().0
        };
        assert_eq!(before, &snapshot, "immutable ledger seed");
        let sum: u64 = after
            .iter()
            .map(|(_, e)| e.output.value.as_base_units())
            .sum();
        assert_eq!(sum, after.issued_subsidy().as_base_units());
        out.push_str(&format!(
            "snapshot|{label}|{}|{sum}|{}|{}\n",
            after.issued_subsidy().as_base_units(),
            after.len(),
            commitment(&view(&after))
        ));
        after
    }

    #[test]
    fn r2_t4_terminal_boundary_reorganization_golden() {
        runtime().block_on(async {
            let mut p = NetworkParams::devnet();
            p.pow_limit = Hash256::from_bytes([0xff; 32]);
            p.max_money = Amount::from_base_units(30);
            p.initial_subsidy = Amount::from_base_units(10);
            p.emission_schedule = crate::EmissionSchedule::FixedUntilCap;
            p.coinbase_maturity = 2;
            p.terminal_zero_reward_coinbase_activation_height = Some(4);
            let node = start_fast_validation_node_with_params(
                p.clone(),
                DevnetPolicy::for_network(&p),
                None,
                15401,
            )
            .await;
            node.mine(2, key1_public_key_hash()).await.unwrap();
            let prefix = node.inner.state.lock().await.chain.clone();
            let t1 = coinbase_spend(&node, 1, 1).await;
            let t2 = coinbase_spend(&node, 2, 1).await;
            let winning_spend = coinbase_spend(&node, 1, 2).await;
            for (label, tx) in [("A3", &t1), ("A4", &t2)] {
                println!(
                    "R2T4_SIGNATURE|{label}|{}",
                    hex(&tx.inputs[0].unlocking_data[1..65])
                );
            }
            let mut a = prefix.clone();
            let ab = vec![
                append(&mut a, key1_public_key_hash(), vec![t1.clone()]),
                append(&mut a, key1_public_key_hash(), vec![t2.clone()]),
            ];
            let mut b = prefix.clone();
            let alternate = PublicKeyHash::from_bytes([0x7a; 20]);
            let bb = vec![
                append(&mut b, alternate, vec![]),
                append(&mut b, alternate, vec![winning_spend.clone()]),
                append(&mut b, alternate, vec![]),
            ];
            let mut xchain = a.clone();
            let xb = [append(&mut xchain, alternate, vec![])];
            let mut out = String::new();
            let pe = r2_t3a_accounting::history(
                "P",
                prefix.blocks(),
                crate::UtxoSet::new(),
                &p,
                &mut out,
            );
            let ae = r2_t3a_accounting::history("A", &ab, prefix.utxos().clone(), &p, &mut out);
            let be = r2_t3a_accounting::history("B", &bb, prefix.utxos().clone(), &p, &mut out);
            let _xe = r2_t3a_accounting::history("X", &xb, a.utxos().clone(), &p, &mut out);
            // Invalid X6 has more valid header work than the winning B5, but no fees/subsidy.
            let mut x = Block::new(
                6,
                xchain.tip().hash(),
                xchain.tip().header.timestamp + 600,
                p.pow_limit,
                vec![Transaction::coinbase(
                    6,
                    Amount::from_base_units(1),
                    alternate.as_bytes().to_vec(),
                    b"Gensye Chain DEVNET mined block",
                )],
            );
            x.mine().unwrap();
            println!(
                "R2T3A_HEADER|X|6|{}|{}",
                x.hash().to_hex(),
                hex(&x.header.consensus_encode())
            );
            let tx = &x.transactions[0];
            println!(
                "R2T3A_TX|X|6|0|{}|{}",
                tx.txid().to_hex(),
                hex(&tx.consensus_encode())
            );
            out.push_str(&format!(
                "history|0|{}|ExcessiveCoinbase|coinbase|1|||0|0|0|0|0|{}|X|{}|6|{}|reject\n",
                tx.txid().to_hex(),
                commitment(&view(xchain.utxos())),
                x.hash().to_hex(),
                hex(&tx.consensus_encode())
            ));
            for (branch, chain, suffix) in [
                ("P", &prefix, prefix.blocks()),
                ("A", &a, ab.as_slice()),
                ("B", &b, bb.as_slice()),
            ] {
                let mut work = if branch == "P" {
                    crate::WorkScore::ZERO
                } else {
                    prefix.cumulative_work()
                };
                for block in suffix {
                    let per = crate::consensus::target_work_score(block.header.target);
                    work = work.checked_add(per).unwrap();
                    out.push_str(&format!(
                        "work|{branch}|{}|{}|{per}|{work}\n",
                        block.header.height,
                        block.hash().to_hex()
                    ));
                }
                assert_eq!(work, chain.cumulative_work());
            }
            out.push_str(&format!(
                "work|X|5|{}|1|{}\n",
                xb[0].hash().to_hex(),
                xchain.cumulative_work()
            ));
            let xwork = xchain
                .cumulative_work()
                .checked_add(crate::consensus::target_work_score(x.header.target))
                .unwrap();
            out.push_str(&format!("work|X|6|{}|1|{xwork}\n", x.hash().to_hex()));
            // Prefix was admitted by the real node; reproduce those exact snapshots.
            for h in 1..=2 {
                let previous =
                    Blockchain::validated_from_blocks(p.clone(), prefix.blocks()[..h].to_vec())
                        .unwrap();
                let actual =
                    Blockchain::validated_from_blocks(p.clone(), prefix.blocks()[..=h].to_vec())
                        .unwrap();
                r2_t3a_accounting::event(
                    &format!("P{h}"),
                    &previous,
                    &actual,
                    &actual,
                    &[],
                    &pe[h..h + 1],
                    &mut out,
                );
            }
            for (i, block) in ab.iter().enumerate() {
                let previous = node.inner.state.lock().await.chain.clone();
                process_incoming_block(&node.inner, block.clone(), Some(current_unix_time_secs()))
                    .await
                    .unwrap();
                let actual = node.inner.state.lock().await.chain.clone();
                r2_t3a_accounting::event(
                    &format!("A{}", i + 3),
                    &previous,
                    &actual,
                    &actual,
                    &[],
                    &ae[i..i + 1],
                    &mut out,
                );
            }
            for (i, block) in bb.iter().enumerate() {
                let previous = node.inner.state.lock().await.chain.clone();
                let candidate =
                    Blockchain::validated_from_blocks(p.clone(), b.blocks()[..=i + 3].to_vec())
                        .unwrap();
                let result = process_incoming_block(
                    &node.inner,
                    block.clone(),
                    Some(current_unix_time_secs()),
                )
                .await
                .unwrap();
                let actual = node.inner.state.lock().await.chain.clone();
                assert_eq!(result.reorganized, i == 2);
                let disconnected = if i == 2 {
                    vec![ae[1].clone(), ae[0].clone()]
                } else {
                    vec![]
                };
                let connected = if i == 2 { be.clone() } else { vec![] };
                r2_t3a_accounting::event(
                    &format!("B{}", i + 3),
                    &previous,
                    &candidate,
                    &actual,
                    &disconnected,
                    &connected,
                    &mut out,
                );
            }
            let previous = node.inner.state.lock().await.chain.clone();
            let result =
                process_incoming_block(&node.inner, xb[0].clone(), Some(current_unix_time_secs()))
                    .await
                    .unwrap();
            assert!(!result.reorganized);
            let actual = node.inner.state.lock().await.chain.clone();
            r2_t3a_accounting::event("X5", &previous, &xchain, &actual, &[], &[], &mut out);
            let before = node.inner.state.lock().await.chain.clone();
            assert!(xwork > before.cumulative_work());
            let error =
                process_incoming_block(&node.inner, x.clone(), Some(current_unix_time_secs()))
                    .await
                    .unwrap_err();
            assert!(
                format!("{error:?}").contains("ExcessiveCoinbase"),
                "{error:?}"
            );
            let actual = node.inner.state.lock().await.chain.clone();
            assert_eq!(before.blocks(), actual.blocks());
            assert_eq!(before.utxos(), actual.utxos());
            assert_eq!(before.cumulative_work(), actual.cumulative_work());
            out.push_str(&format!(
                "event|X6|{}|{}|{}|{}|{xwork}|reject-ExcessiveCoinbase|||||||{}|{}\n",
                prefix.tip().hash().to_hex(),
                before.tip().hash().to_hex(),
                x.hash().to_hex(),
                before.cumulative_work(),
                actual.tip().hash().to_hex(),
                commitment(&view(actual.utxos()))
            ));
            assert_eq!(actual.utxos(), b.utxos());
            assert_eq!(actual.utxos().issued_subsidy().as_base_units(), 30);
            assert!(
                actual
                    .utxos()
                    .get(t1.inputs[0].previous_output.as_ref().unwrap())
                    .is_none()
            );
            assert!(
                actual
                    .utxos()
                    .get(t2.inputs[0].previous_output.as_ref().unwrap())
                    .is_some()
            );
            assert!(
                actual
                    .utxos()
                    .get(&crate::OutPoint {
                        txid: winning_spend.txid(),
                        output_index: 0
                    })
                    .is_some()
            );
            for tx in [&t1, &t2] {
                assert!(
                    actual
                        .utxos()
                        .get(&crate::OutPoint {
                            txid: tx.txid(),
                            output_index: 0
                        })
                        .is_none()
                );
            }
            for (branch, blocks) in [
                ("P", prefix.blocks()),
                ("A", ab.as_slice()),
                ("B", bb.as_slice()),
                ("X", xb.as_slice()),
            ] {
                r2_t3a_accounting::status(
                    branch,
                    blocks,
                    &actual,
                    &node.inner.state.lock().await.mempool,
                    &mut out,
                );
            }
            for line in out.lines() {
                println!("R2T4_RECORD|{line}");
            }
            node.shutdown_and_wait().await;
            assert_eq!(
                out,
                include_str!("../../../tests/fixtures/r2-t4-competing-golden.tsv")
            );
        });
    }
}
