// Included only inside node::tests::r2_t3b2 (cfg(test)).
// Uses the existing NodeState::process_block test seam. No operational entry
// point, runtime flag, exported API, consensus exception or new golden.
struct R2X1aComponents {
    directory: PathBuf,
    params: NetworkParams,
    policy: DevnetPolicy,
    store: ChainStore,
    state: NodeState,
}

impl R2X1aComponents {
    fn open(directory: PathBuf, params: NetworkParams) -> Self {
        let policy = DevnetPolicy::for_network(&params);
        let (store, chain, side_hashes) =
            ChainStore::open_for_node_indexed(&directory, params.clone(), policy.clone(), crate::storage::CheckpointStorage::Ordinary).unwrap();
        let state = NodeState {
            revision: 0,
            active_index: ActiveChainIndex::rebuild(chain.blocks()),
            chain,
            mempool: Mempool::new(),
            block_index: SideBlockIndex::from_hashes(side_hashes, false),
            orphans: OrphanPool::default(),
            deferred_branches: DeferredBranches::default(),
            recent_transactions: RecentHashes::new(policy.max_recent_inventory),
            recent_blocks: RecentHashes::new(policy.max_recent_inventory),
        };
        Self {
            directory,
            params,
            policy,
            store,
            state,
        }
    }

    fn reopen(self, label: &str, expected: &Blockchain) -> Self {
        let directory = self.directory.clone();
        let params = self.params.clone();
        // Release ALL persistence and volatile consensus components before open.
        drop(self);
        let reopened = Self::open(directory, params);
        assert_eq!(reopened.state.block_index.len(), 2);
        assert!(reopened.state.block_index.resident_bodies.is_none());
        assert_eq!(reopened.state.chain.blocks(), expected.blocks());
        assert_eq!(reopened.state.chain.utxos(), expected.utxos());
        assert_eq!(
            reopened.state.chain.cumulative_work(),
            expected.cumulative_work()
        );
        println!(
            "R2X1A_REOPEN|{label}|{}|{}|{}",
            expected.tip().hash(),
            expected.cumulative_work(),
            r2_t3a_accounting::commitment(&view(expected.utxos()))
        );
        reopened
    }
}

#[test]
fn r2_x1a_b2_production_components_persist_reorganize_and_reopen() {
    let f = Fixture::new();
    let directory = checkpoint_directory("r2-x1a-b2-components");
    println!("R2X1A_STORAGE|{}", directory.display());
    let mut component = R2X1aComponents::open(directory, f.p.clone());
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
            if branch == "B" && i == 2 {
                component = component.reopen("before-adoption", &f.a);
            }
            let previous = component.state.chain.clone();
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
            let actual = component.state.chain.clone();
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
    component = component.reopen("after-adoption", &f.b);
    let state = &component.state;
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

    for line in out.lines() {
        println!("R2T3B2_RECORD|{line}");
    }
    let golden = fs::read_to_string(
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/r2-t3b2-reorg-golden.tsv"),
    )
    .unwrap();
    assert_reorg_golden(&out, &golden);
}

#[test]
fn r2_x1a_frozen_b2_cannot_be_relabelled_as_mainnet() {
    let f = Fixture::new();
    let production = NetworkParams::mainnet_candidate();
    let mut p = production.clone();
    // Only prospective activation parameters change. Genesis, identity,
    // monetary schedule, maturity, difficulty and all other rules stay exact.
    p.post_quantum_activation_height = Some(1);
    p.post_quantum_new_output_activation_height = Some(4);
    p.post_quantum_mandatory_spending_activation_height = Some(5);
    p.max_post_quantum_inputs = 8;
    p.max_post_quantum_inputs_per_block = 16;
    assert!(p.post_quantum_configuration_is_valid());
    assert!(!p.mainnet_post_quantum_schedule_is_source_bound());
    assert_eq!(
        Blockchain::new(p.clone()).blocks(),
        Blockchain::new(production).blocks()
    );
    let error = Blockchain::validated_from_blocks(p.clone(), f.b.blocks().to_vec()).unwrap_err();
    println!("R2X1A_INCOMPATIBLE|whole-frozen-b2|{error:?}");
    for (label, tx, height) in [("pq-only", &f.spends[0], 4), ("hybrid", &f.spends[1], 5)] {
        let before = f.prefix.utxos().clone();
        let error = before.transaction_fee(tx, height, &p).unwrap_err();
        assert!(matches!(
            error,
            crate::TransactionError::InvalidSignature(0)
        ));
        assert_eq!(before, *f.prefix.utxos());
        println!("R2X1A_INCOMPATIBLE|{label}-mainnet-authorization|{error:?}");
    }
    let before_migration =
        Blockchain::validated_from_blocks(f.p.clone(), f.prefix.blocks()[..3].to_vec()).unwrap();
    let error = before_migration
        .utxos()
        .transaction_fee(&f.migration, 3, &p)
        .unwrap_err();
    assert!(matches!(
        error,
        crate::TransactionError::ImmatureCoinbase { .. }
    ));
    println!("R2X1A_INCOMPATIBLE|migration-mainnet-maturity|{error:?}");
}
