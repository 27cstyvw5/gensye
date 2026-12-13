#[path = "r2_t3a_accounting.rs"]
mod r2_t3a_accounting;
// Test-only deterministic fork using normal block admission with a relaxed PoW limit.
#[test]
fn r2_t3_conflicting_and_restored_transactions() {
    runtime().block_on(async {
        let mut params = NetworkParams::devnet();
        params.pow_limit = Hash256::from_bytes([0xff; 32]);
        let node = start_fast_validation_node_with_params(
            params.clone(),
            DevnetPolicy::for_network(&params),
            None,
            15271,
        )
        .await;
        let mut prefix_events = Vec::new();
        for _ in 0..4 {
            let previous = node.inner.state.lock().await.chain.clone();
            node.mine(1, key1_public_key_hash()).await.unwrap();
            let actual = node.inner.state.lock().await.chain.clone();
            prefix_events.push((previous, actual));
        }
        let conflict_a = coinbase_spend(&node, 1, 1_000).await;
        let restored = coinbase_spend(&node, 2, 1_000).await;
        let conflict_b = coinbase_spend(&node, 1, 2_000).await;
        assert_eq!(conflict_a.outputs[0].value.as_base_units(), 4_999_999_000);
        assert_eq!(restored.outputs[0].value.as_base_units(), 4_999_999_000);
        assert_eq!(conflict_b.outputs[0].value.as_base_units(), 4_999_998_000);
        let prefix = { node.inner.state.lock().await.chain.blocks().to_vec() };
        let mut a = Blockchain::validated_from_blocks(params.clone(), prefix.clone()).unwrap();
        let mut b = Blockchain::validated_from_blocks(params.clone(), prefix.clone()).unwrap();
        let mut normalized = String::new();
        let mut a_events = Vec::new();
        let mut a_blocks = Vec::new();
        for tx in [conflict_a.clone(), restored.clone()] {
            let mut block = a
                .prepare_mining_block(key1_public_key_hash(), vec![tx])
                .unwrap();
            block.mine().unwrap();
            a.add_block(block.clone()).unwrap();
            let previous = node.inner.state.lock().await.chain.clone();
            process_incoming_block(&node.inner, block.clone(), Some(current_unix_time_secs()))
                .await
                .unwrap();
            a_events.push((previous, node.inner.state.lock().await.chain.clone()));
            a_blocks.push(block);
        }
        let before = { node.inner.state.lock().await.chain.utxos().clone() };
        let mut b_blocks = Vec::new();
        for transactions in [vec![conflict_b.clone()], vec![], vec![]] {
            let mut block = b
                .prepare_mining_block(PublicKeyHash::from_bytes([0x7a; 20]), transactions)
                .unwrap();
            block.mine().unwrap();
            b.add_block(block.clone()).unwrap();
            b_blocks.push(block);
        }
        let pe = r2_t3a_accounting::history(
            "P",
            &prefix,
            crate::UtxoSet::new(),
            &params,
            &mut normalized,
        );
        let prefix_chain =
            Blockchain::validated_from_blocks(params.clone(), prefix.clone()).unwrap();
        let ae = r2_t3a_accounting::history(
            "A",
            &a_blocks,
            prefix_chain.utxos().clone(),
            &params,
            &mut normalized,
        );
        let be = r2_t3a_accounting::history(
            "B",
            &b_blocks,
            prefix_chain.utxos().clone(),
            &params,
            &mut normalized,
        );
        for (branch, blocks) in [
            ("P", prefix.as_slice()),
            ("A", a_blocks.as_slice()),
            ("B", b_blocks.as_slice()),
        ] {
            let mut work = if branch == "P" {
                crate::WorkScore::ZERO
            } else {
                prefix_chain.cumulative_work()
            };
            for block in blocks {
                let per = crate::consensus::target_work_score(block.header.target);
                work = work.checked_add(per).unwrap();
                normalized.push_str(&format!(
                    "work|{branch}|{}|{}|{per}|{work}\n",
                    block.header.height,
                    block.hash().to_hex()
                ));
            }
        }
        for (i, (previous, actual)) in prefix_events.iter().enumerate() {
            r2_t3a_accounting::event(
                &format!("P{}", i + 1),
                previous,
                actual,
                actual,
                &[],
                &pe[i + 1..i + 2],
                &mut normalized,
            );
        }
        for (i, (previous, actual)) in a_events.iter().enumerate() {
            r2_t3a_accounting::event(
                &format!("A{}", i + 5),
                previous,
                actual,
                actual,
                &[],
                &ae[i..i + 1],
                &mut normalized,
            );
        }
        for (i, block) in b_blocks.iter().enumerate() {
            let previous = node.inner.state.lock().await.chain.clone();
            let mut candidate_blocks = prefix.clone();
            candidate_blocks.extend_from_slice(&b_blocks[..=i]);
            let candidate =
                Blockchain::validated_from_blocks(params.clone(), candidate_blocks).unwrap();
            let outcome =
                process_incoming_block(&node.inner, block.clone(), Some(current_unix_time_secs()))
                    .await
                    .unwrap();
            let actual = node.inner.state.lock().await.chain.clone();
            let disconnected = if i == 2 {
                vec![ae[1].clone(), ae[0].clone()]
            } else {
                vec![]
            };
            let connected = if i == 2 { be.clone() } else { vec![] };
            r2_t3a_accounting::event(
                &format!("B{}", i + 5),
                &previous,
                &candidate,
                &actual,
                &disconnected,
                &connected,
                &mut normalized,
            );
            assert_eq!(outcome.reorganized, i == 2);
            if i < 2 {
                assert_eq!(node.snapshot().await.best_hash, a.tip().hash());
            }
        }
        let state = node.inner.state.lock().await;
        assert_eq!(state.chain.tip().hash(), b.tip().hash());
        assert_eq!(state.chain.utxos(), b.utxos());
        assert_eq!(state.chain.cumulative_work(), b.cumulative_work());
        assert_eq!(a.cumulative_work().try_to_u128(), Some(7));
        assert_eq!(b.cumulative_work().try_to_u128(), Some(8));
        let output = |tx: &Transaction| crate::OutPoint {
            txid: tx.txid(),
            output_index: 0,
        };
        assert!(before.get(&output(&conflict_a)).is_some());
        assert!(before.get(&output(&restored)).is_some());
        assert!(state.chain.utxos().get(&output(&conflict_a)).is_none());
        assert!(state.chain.utxos().get(&output(&restored)).is_none());
        assert!(state.chain.utxos().get(&output(&conflict_b)).is_some());
        assert!(
            state
                .chain
                .utxos()
                .get(restored.inputs[0].previous_output.as_ref().unwrap())
                .is_some()
        );
        assert!(!state.mempool.contains(&conflict_a.txid()));
        assert!(state.mempool.contains(&restored.txid()));
        let view = |u: &crate::UtxoSet| -> BTreeMap<crate::OutPoint, (u64, Vec<u8>, bool, u64)> {
            u.iter()
                .map(|(o, e)| {
                    (
                        o.clone(),
                        (
                            e.output.value.as_base_units(),
                            e.output.recipient.clone(),
                            e.is_coinbase,
                            e.block_height,
                        ),
                    )
                })
                .collect()
        };
        let rows = format!(
            "A|{}|{}|{}|{}|{}\nB|{}|{}|{}|{}|{}\n",
            a_blocks
                .iter()
                .map(|v| v.hash().to_hex())
                .collect::<Vec<_>>()
                .join(","),
            conflict_a.txid().to_hex(),
            restored.txid().to_hex(),
            a.cumulative_work().try_to_u128().unwrap(),
            r2_template_accounting::utxo_commitment(&view(&before)),
            b_blocks
                .iter()
                .map(|v| v.hash().to_hex())
                .collect::<Vec<_>>()
                .join(","),
            conflict_b.txid().to_hex(),
            b.cumulative_work().try_to_u128().unwrap(),
            state.chain.tip().hash().to_hex(),
            r2_template_accounting::utxo_commitment(&view(state.chain.utxos()))
        );
        print!("{rows}");
        assert_eq!(
            rows,
            include_str!("../../../tests/fixtures/r2-t3-reorg-golden.tsv")
        );
        for (branch, blocks) in [
            ("P", prefix.as_slice()),
            ("A", a_blocks.as_slice()),
            ("B", b_blocks.as_slice()),
        ] {
            r2_t3a_accounting::status(
                branch,
                blocks,
                &state.chain,
                &state.mempool,
                &mut normalized,
            );
        }
        for line in normalized.lines() {
            println!("R2T3A_RECORD|{line}");
        }
        assert_eq!(
            normalized,
            include_str!("../../../tests/fixtures/r2-t3a-reorg-golden.tsv")
        );
        drop(state);
        node.shutdown_and_wait().await;
    });
}
