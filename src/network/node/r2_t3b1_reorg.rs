// Extends the T3-A fixture and accounting helpers; compiled only inside tests.
mod r2_t3b1 {
    use super::*;
    use r2_t3a_accounting::{commitment, hex, view};

    fn invalid_block(parent: &Blockchain, tx: Transaction) -> Block {
        let mut block = parent
            .prepare_mining_block(PublicKeyHash::from_bytes([0x7a; 20]), vec![])
            .unwrap();
        block.transactions[0].outputs[0].value = Amount::from_base_units(5_000_001_000);
        block.transactions.push(tx);
        block.header.merkle_root = crate::block::merkle_root(&block.transactions);
        block.mine().unwrap();
        assert!(block.header.satisfies_pow());
        block
    }

    fn rejected_history(
        branch: &str,
        block: &Block,
        parent: &Blockchain,
        category: &str,
        out: &mut String,
    ) {
        let before = parent.utxos().clone();
        let error = before
            .transitioned_for_block(block, parent.params())
            .unwrap_err();
        assert!(format!("{error:?}").contains(category), "{error:?}");
        assert_eq!(before, *parent.utxos());
        println!(
            "R2T3A_HEADER|{branch}|{}|{}|{}",
            block.header.height,
            block.hash().to_hex(),
            hex(&block.header.consensus_encode())
        );
        for index in [1, 0] {
            let tx = &block.transactions[index];
            println!(
                "R2T3A_TX|{branch}|{}|{index}|{}|{}",
                block.header.height,
                tx.txid().to_hex(),
                hex(&tx.consensus_encode())
            );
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
            out.push_str(&format!(
                "history|{index}|{}|{}|{inputs}|{outputs}|||0|0|0|0|0|{}|{branch}|{}|{}|{}|reject\n",
                tx.txid().to_hex(),
                if index == 0 { "rejected-block-not-applied" } else { category },
                commitment(&view(&before)), block.hash().to_hex(), block.header.height,
                hex(&tx.consensus_encode())
            ));
        }
    }

    async fn reject(
        node: &NodeHandle,
        label: &str,
        parent: &Blockchain,
        block: &Block,
        category: &str,
        out: &mut String,
    ) {
        let previous = node.inner.state.lock().await.chain.clone();
        let error =
            process_incoming_block(&node.inner, block.clone(), Some(current_unix_time_secs()))
                .await
                .unwrap_err();
        assert!(format!("{error:?}").contains(category), "{error:?}");
        let actual = node.inner.state.lock().await.chain.clone();
        assert_eq!(previous.blocks(), actual.blocks());
        assert_eq!(previous.utxos(), actual.utxos());
        assert_eq!(previous.cumulative_work(), actual.cumulative_work());
        for tx in &block.transactions {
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
        let work = parent
            .cumulative_work()
            .checked_add(crate::consensus::target_work_score(block.header.target))
            .unwrap();
        if category == "DuplicateInput" {
            assert!(work > previous.cumulative_work());
        }
        let ancestor = previous
            .blocks()
            .iter()
            .zip(parent.blocks())
            .take_while(|(a, b)| a.hash() == b.hash())
            .last()
            .unwrap()
            .0
            .hash();
        out.push_str(&format!(
            "event|{label}|{}|{}|{}|{}|{work}|reject-{category}|||||||{}|{}\n",
            ancestor.to_hex(),
            previous.tip().hash().to_hex(),
            block.hash().to_hex(),
            previous.cumulative_work(),
            actual.tip().hash().to_hex(),
            commitment(&view(actual.utxos()))
        ));
    }

    fn boundary(
        chain: &Blockchain,
        tx: &Transaction,
        height: u64,
        category: &str,
        out: &mut String,
    ) {
        let before = chain.utxos().clone();
        let result = before.transaction_fee(tx, height, chain.params());
        if category == "ok" {
            assert_eq!(result.unwrap().as_base_units(), 1_000);
        } else {
            assert!(matches!(
                result,
                Err(crate::TransactionError::ImmatureCoinbase {
                    mature_height: 101,
                    spend_height: 100,
                    ..
                })
            ));
        }
        assert_eq!(before, *chain.utxos());
        out.push_str(&format!(
            "maturity|{}|1|{height}|101|{category}|{}\n",
            tx.txid().to_hex(),
            commitment(&view(&before))
        ));
    }

    fn snapshot(
        name: &str,
        chain: &Blockchain,
        p1: &Transaction,
        p2: &Transaction,
        b100: &Block,
        out: &mut String,
    ) {
        let point = |tx: &Transaction| crate::OutPoint {
            txid: tx.txid(),
            output_index: 0,
        };
        assert!(
            chain
                .utxos()
                .get(p1.inputs[0].previous_output.as_ref().unwrap())
                .is_some()
        );
        assert!(chain.utxos().get(&point(p1)).is_none());
        assert!(
            chain
                .utxos()
                .get(p2.inputs[0].previous_output.as_ref().unwrap())
                .is_none()
        );
        assert!(chain.utxos().get(&point(p2)).is_some());
        assert_eq!(
            chain
                .utxos()
                .transaction_fee(p1, 103, chain.params())
                .unwrap()
                .as_base_units(),
            1_000
        );
        assert!(matches!(
            chain.utxos().transaction_fee(p2, 103, chain.params()),
            Err(crate::TransactionError::DuplicateTransactionId(id)) if id == p2.txid()
        ));
        let fresh = chain.utxos().get(&point(&b100.transactions[0])).unwrap();
        assert!(fresh.is_coinbase);
        assert_eq!(fresh.block_height, 100);
        let mut immature = p1.clone();
        immature.inputs[0].previous_output = Some(point(&b100.transactions[0]));
        assert!(matches!(
            chain
                .utxos()
                .transaction_fee(&immature, 103, chain.params()),
            Err(crate::TransactionError::ImmatureCoinbase {
                mature_height: 200,
                spend_height: 103,
                ..
            })
        ));
        out.push_str(&format!(
            "snapshot|{name}|{}|{}|{}|{}|{}|P1-restored-mature|P2-spent|P2-payment-confirmed|B100-height100-matures200|next103\n",
            chain.tip().hash().to_hex(), chain.cumulative_work(), chain.height(),
            commitment(&view(chain.utxos())), chain.utxos().issued_subsidy().as_base_units()
        ));
    }

    async fn run(scenario: &str) {
        let mut params = NetworkParams::devnet();
        params.pow_limit = Hash256::from_bytes([0xff; 32]);
        params.coinbase_maturity = 100;
        assert_eq!(
            params.coinbase_maturity,
            NetworkParams::mainnet_candidate().coinbase_maturity
        );
        let policy = DevnetPolicy::for_network(&params);
        let directory = (scenario == "restart").then(|| checkpoint_directory("r2-t3b1-normal"));
        if let Some(path) = &directory {
            println!("R2T3B1_STORAGE|{}", path.display());
        }
        let node = start_fast_validation_node_with_params(
            params.clone(),
            policy.clone(),
            directory.clone(),
            15310,
        )
        .await;
        let mut prefix_events = Vec::new();
        for _ in 0..99 {
            let previous = node.inner.state.lock().await.chain.clone();
            node.mine(1, key1_public_key_hash()).await.unwrap();
            prefix_events.push((previous, node.inner.state.lock().await.chain.clone()));
        }
        let prefix = node.inner.state.lock().await.chain.clone();
        let p1 = coinbase_spend(&node, 1, 1_000).await;
        let p2 = coinbase_spend(&node, 2, 1_000).await;
        let mut a = prefix.clone();
        let mut ab = Vec::new();
        for txs in [vec![], vec![p1.clone()]] {
            let mut block = a.prepare_mining_block(key1_public_key_hash(), txs).unwrap();
            block.mine().unwrap();
            a.add_block(block.clone()).unwrap();
            ab.push(block);
        }
        let mut b = prefix.clone();
        let mut bb = Vec::new();
        for txs in [vec![], vec![], vec![p2.clone()]] {
            let mut block = b
                .prepare_mining_block(PublicKeyHash::from_bytes([0x7a; 20]), txs)
                .unwrap();
            block.mine().unwrap();
            b.add_block(block.clone()).unwrap();
            bb.push(block);
        }
        let b101 =
            Blockchain::validated_from_blocks(params.clone(), b.blocks()[..=101].to_vec()).unwrap();
        let rejected = if scenario == "invalid" {
            let mut duplicate = p1.clone();
            duplicate.inputs.push(duplicate.inputs[0].clone());
            Some((
                "X",
                "X102",
                invalid_block(&b101, duplicate),
                &b101,
                "DuplicateInput",
            ))
        } else if scenario == "maturity" {
            Some((
                "N",
                "N100",
                invalid_block(&prefix, p1.clone()),
                &prefix,
                "ImmatureCoinbase",
            ))
        } else {
            None
        };
        let mut out = String::new();
        let pe = r2_t3a_accounting::history(
            "P",
            prefix.blocks(),
            crate::UtxoSet::new(),
            &params,
            &mut out,
        );
        // History order is fixed by the semantic recipe, independently of admission order.
        if scenario == "maturity" {
            let (branch, _, block, parent, category) = rejected.as_ref().unwrap();
            rejected_history(branch, block, parent, category, &mut out);
        }
        let ae = r2_t3a_accounting::history("A", &ab, prefix.utxos().clone(), &params, &mut out);
        let be = r2_t3a_accounting::history(
            "B",
            &bb[..if scenario == "invalid" { 2 } else { 3 }],
            prefix.utxos().clone(),
            &params,
            &mut out,
        );
        if scenario == "invalid" {
            let (branch, _, block, parent, category) = rejected.as_ref().unwrap();
            rejected_history(branch, block, parent, category, &mut out);
        }
        let mut all = prefix.blocks().iter().map(|b| ("P", b)).collect::<Vec<_>>();
        if scenario == "maturity" {
            all.push(("N", &rejected.as_ref().unwrap().2));
        }
        all.extend(ab.iter().map(|b| ("A", b)));
        all.extend(
            bb[..if scenario == "invalid" { 2 } else { 3 }]
                .iter()
                .map(|b| ("B", b)),
        );
        if scenario == "invalid" {
            all.push(("X", &rejected.as_ref().unwrap().2));
        }
        let mut totals = BTreeMap::new();
        for (branch, block) in all {
            let per = crate::consensus::target_work_score(block.header.target);
            let parent_work = if block.header.height == 0 {
                crate::WorkScore::ZERO
            } else {
                *totals.get(&block.header.previous_block_hash).unwrap()
            };
            let total = parent_work.checked_add(per).unwrap();
            totals.insert(block.hash(), total);
            out.push_str(&format!(
                "work|{branch}|{}|{}|{per}|{total}\n",
                block.header.height,
                block.hash().to_hex()
            ));
        }
        for (i, (prev, actual)) in prefix_events.iter().enumerate() {
            r2_t3a_accounting::event(
                &format!("P{}", i + 1),
                prev,
                actual,
                actual,
                &[],
                &pe[i + 1..i + 2],
                &mut out,
            );
        }
        if scenario == "maturity" {
            boundary(&prefix, &p1, 100, "ImmatureCoinbase", &mut out);
            boundary(&prefix, &p1, 101, "ok", &mut out);
            let (_, label, block, parent, category) = rejected.as_ref().unwrap();
            reject(&node, label, parent, block, category, &mut out).await;
        }
        for (i, block) in ab.iter().enumerate() {
            let prev = node.inner.state.lock().await.chain.clone();
            process_incoming_block(&node.inner, block.clone(), Some(current_unix_time_secs()))
                .await
                .unwrap();
            let actual = node.inner.state.lock().await.chain.clone();
            r2_t3a_accounting::event(
                &format!("A{}", 100 + i),
                &prev,
                &actual,
                &actual,
                &[],
                &ae[i..i + 1],
                &mut out,
            );
        }
        for (i, block) in bb[..if scenario == "invalid" { 2 } else { 3 }]
            .iter()
            .enumerate()
        {
            let prev = node.inner.state.lock().await.chain.clone();
            let candidate =
                Blockchain::validated_from_blocks(params.clone(), b.blocks()[..=100 + i].to_vec())
                    .unwrap();
            let result =
                process_incoming_block(&node.inner, block.clone(), Some(current_unix_time_secs()))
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
                &format!("B{}", 100 + i),
                &prev,
                &candidate,
                &actual,
                &disconnected,
                &connected,
                &mut out,
            );
        }
        if scenario == "invalid" {
            let (_, label, block, parent, category) = rejected.as_ref().unwrap();
            reject(&node, label, parent, block, category, &mut out).await;
        } else {
            let expected = node.inner.state.lock().await.chain.clone();
            assert_eq!(expected.blocks(), b.blocks());
            assert_eq!(expected.utxos(), b.utxos());
            snapshot("before", &expected, &p1, &p2, &bb[0], &mut out);
            if scenario == "restart" {
                assert!(node.inner.store.is_some());
                node.shutdown_and_wait().await;
                drop(node);
                let reopened =
                    start_fast_validation_node_with_params(params, policy, directory, 15311).await;
                let recovered = reopened.inner.state.lock().await.chain.clone();
                assert_eq!(recovered.blocks(), expected.blocks());
                assert_eq!(recovered.utxos(), expected.utxos());
                assert_eq!(recovered.cumulative_work(), expected.cumulative_work());
                snapshot("after", &recovered, &p1, &p2, &bb[0], &mut out);
                reopened.shutdown_and_wait().await;
                drop(reopened);
                // Preserve the disposable database; this task explicitly forbids cleanup.
                finish(scenario, &out);
                return;
            }
        }
        node.shutdown_and_wait().await;
        drop(node);
        finish(scenario, &out);
    }

    fn finish(scenario: &str, out: &str) {
        for line in out.lines() {
            println!("R2T3B1_RECORD|{line}");
        }
        let expected = match scenario {
            "invalid" => include_str!("../../../tests/fixtures/r2-t3b1-invalid-golden.tsv"),
            "maturity" => include_str!("../../../tests/fixtures/r2-t3b1-maturity-golden.tsv"),
            "restart" => include_str!("../../../tests/fixtures/r2-t3b1-restart-golden.tsv"),
            _ => unreachable!(),
        };
        assert_eq!(out, expected);
    }

    #[test]
    fn r2_t3b1_invalid_greater_work_golden() {
        runtime().block_on(run("invalid"));
    }
    #[test]
    fn r2_t3b1_coinbase_maturity_golden() {
        runtime().block_on(run("maturity"));
    }
    #[test]
    fn r2_t3b1_normal_restart_golden() {
        runtime().block_on(run("restart"));
    }
}
