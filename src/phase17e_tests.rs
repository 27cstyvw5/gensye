//! Focused journal equivalence across application, rollback and recovery.
//! Synthetic PoW only; the exact MAINNET PQ schedule and maturity are retained.
use crate::utxo::{UtxoOverlay, UtxoUndo};
use crate::*;
use fips204::traits::{KeyGen, SerDes};
use std::collections::BTreeMap;

fn old_undo(base: &UtxoSet, block: &Block) -> UtxoUndo {
    // Preserve the pre-optimization computation, including repeated txid calls.
    let mut entries = BTreeMap::new();
    let mut spent = BTreeMap::new();
    let mut seen = BTreeMap::new();
    for t in &block.transactions {
        seen.entry(t.txid()).or_insert_with(|| {
            let id = t.txid();
            base.seen_transaction_ids().any(|seen| seen == &id)
        });
        for (i, output) in t.outputs.iter().enumerate() {
            if output.value == Amount::ZERO {
                continue;
            }
            let point = OutPoint {
                txid: t.txid(),
                output_index: i as u32,
            };
            entries
                .entry(point.clone())
                .or_insert_with(|| base.get(&point).cloned());
            spent
                .entry(point.clone())
                .or_insert_with(|| matches!(base.status(&point), OutPointStatus::Spent));
        }
    }
    for t in block.transactions.iter().skip(1) {
        for input in &t.inputs {
            if let Some(point) = &input.previous_output {
                entries
                    .entry(point.clone())
                    .or_insert_with(|| base.get(point).cloned());
                spent
                    .entry(point.clone())
                    .or_insert_with(|| matches!(base.status(point), OutPointStatus::Spent));
            }
        }
    }
    UtxoUndo::from_parts(
        entries.into_iter().collect(),
        spent.into_iter().collect(),
        seen.into_iter().collect(),
        base.issued_subsidy(),
    )
}
fn same_undo(a: &UtxoUndo, b: &UtxoUndo) {
    assert_eq!(a.entries(), b.entries());
    assert_eq!(a.spent(), b.spent());
    assert_eq!(a.seen(), b.seen());
    assert_eq!(a.issued_subsidy(), b.issued_subsidy());
}
fn fingerprint(s: &UtxoSet) -> Hash256 {
    // Test-only fingerprint of complete ordered logical state, not a protocol
    // commitment or a new persistent encoding. Full equality is also required.
    crate::hash::double_sha256(format!("{s:?}").as_bytes())
}
fn apply_pair(
    old: &mut UtxoSet,
    new: &mut UtxoSet,
    b: &Block,
    p: &NetworkParams,
) -> (UtxoUndo, UtxoUndo) {
    assert_eq!(old, new);
    let previous = old_undo(old, b);
    let mut overlay = UtxoOverlay::new(old);
    let old_fee = overlay.apply_block(b, p).unwrap();
    let delta = overlay.into_delta();
    let (next_delta, next_undo, next_fee) = new.compute_block_transition(b, p).unwrap();
    same_undo(&previous, &next_undo);
    assert_eq!(old_fee, next_fee);
    old.commit_delta(delta);
    new.commit_delta(next_delta);
    assert_eq!(old, new);
    assert_eq!(fingerprint(old), fingerprint(new));
    (previous, next_undo)
}
fn restore(s: &mut UtxoSet, undo: &UtxoUndo) {
    let mut overlay = UtxoOverlay::new(s);
    overlay.apply_undo(undo);
    let delta = overlay.into_delta();
    s.commit_delta(delta);
}
fn mined(c: &mut Blockchain, r: Vec<u8>, txs: Vec<Transaction>) -> Block {
    let mut b = c.prepare_mining_block_for_recipient(r, txs).unwrap();
    for _ in 0..4096 {
        if b.header.satisfies_pow() {
            c.add_block(b.clone()).unwrap();
            return b;
        }
        b.header.nonce += 1;
    }
    panic!("bounded synthetic PoW exhausted");
}
fn signed(
    p: &NetworkParams,
    key: &KeyPair,
    pq: &PqKeyPair,
    point: OutPoint,
    output: TxOutput,
    outputs: Vec<TxOutput>,
) -> Transaction {
    let mut t = Transaction {
        version: PROTOCOL_VERSION,
        inputs: vec![TxInput {
            previous_output: Some(point),
            unlocking_data: vec![],
            sequence: u32::MAX,
        }],
        outputs,
        lock_time: 0,
    };
    let digest = t
        .signing_digest(0, std::slice::from_ref(&output), p.magic)
        .unwrap();
    t.inputs[0].unlocking_data = match classify_output_ownership(&output.recipient).unwrap() {
        OutputOwnership::Classical => UnlockingData {
            signature: key.sign_digest(digest).unwrap(),
            public_key: key.public_key_bytes(),
        }
        .encode(),
        OutputOwnership::PqOnly => PqUnlockingData {
            algorithm: PqAlgorithm::MlDsa65,
            public_key: pq.public_key_bytes(),
            signature: pq.sign_transaction_digest(p.magic, 0, digest).unwrap(),
        }
        .encode(),
        OutputOwnership::Hybrid => HybridUnlockingData {
            algorithm: PqAlgorithm::MlDsa65,
            classical_public_key: key.public_key_bytes(),
            classical_signature: key.sign_digest(digest).unwrap(),
            pq_public_key: pq.public_key_bytes(),
            pq_signature: pq.sign_transaction_digest(p.magic, 0, digest).unwrap(),
        }
        .encode(),
    };
    t
}

#[test]
fn phase17e_old_new_undo_lifecycle_equivalence() {
    let mut p = NetworkParams::for_historical_mainnet_replay();
    p.pow_limit = Hash256::from_bytes([0xff; 32]);
    let key = KeyPair::from_secret_bytes([0x43; 32]).unwrap();
    let (_, secret) = fips204::ml_dsa_65::KG::keygen_from_seed(&[0x42; 32]);
    let pq = PqKeyPair::from_secret_bytes(secret.into_bytes()).unwrap();
    let plain = PublicKeyHash::from_compressed_public_key(&key.public_key_bytes())
        .as_bytes()
        .to_vec();
    let protected = PqOutputCondition::pq_only(&pq).recipient();
    let hybrid = PqOutputCondition::Hybrid {
        algorithm: PqAlgorithm::MlDsa65,
        public_key_commitment: pq.public_key_commitment(),
        classical_public_key_hash: plain.as_slice().try_into().unwrap(),
    }
    .recipient();
    let mut chain = Blockchain::new(p.clone());
    while chain.height() < 142 {
        mined(&mut chain, plain.clone(), vec![]);
    }
    let prefix = chain.clone();
    let (point, entry) = chain
        .utxos()
        .iter()
        .find(|(_, e)| e.block_height == 1)
        .map(|(o, e)| (o.clone(), e.clone()))
        .unwrap();
    let mut outputs = vec![
        TxOutput {
            value: Amount::from_base_units(1000),
            recipient: plain.clone()
        };
        1024
    ];
    outputs[0].value = entry
        .output
        .value
        .checked_sub(Amount::from_base_units(1_023_000))
        .unwrap();
    let fanout = signed(&p, &key, &pq, point, entry.output, outputs);
    let first = mined(&mut chain, plain.clone(), vec![fanout.clone()]);
    let migration = signed(
        &p,
        &key,
        &pq,
        OutPoint {
            txid: fanout.txid(),
            output_index: 0,
        },
        fanout.outputs[0].clone(),
        vec![TxOutput {
            value: fanout.outputs[0].value,
            recipient: protected.clone(),
        }],
    );
    let second = mined(&mut chain, protected.clone(), vec![migration.clone()]);
    let payment = signed(
        &p,
        &key,
        &pq,
        OutPoint {
            txid: migration.txid(),
            output_index: 0,
        },
        migration.outputs[0].clone(),
        vec![TxOutput {
            value: migration.outputs[0].value,
            recipient: hybrid.clone(),
        }],
    );
    let third = mined(&mut chain, protected.clone(), vec![payment.clone()]);
    let child = signed(
        &p,
        &key,
        &pq,
        OutPoint {
            txid: payment.txid(),
            output_index: 0,
        },
        payment.outputs[0].clone(),
        vec![TxOutput {
            value: payment.outputs[0].value,
            recipient: protected.clone(),
        }],
    );
    let grandchild = signed(
        &p,
        &key,
        &pq,
        OutPoint {
            txid: child.txid(),
            output_index: 0,
        },
        child.outputs[0].clone(),
        vec![TxOutput {
            value: child.outputs[0].value,
            recipient: protected.clone(),
        }],
    );
    let fourth = mined(&mut chain, protected.clone(), vec![child, grandchild]);
    let blocks = vec![first, second, third, fourth];
    let mut old = prefix.utxos().clone();
    let mut new = old.clone();
    let mut journals = vec![];
    let mut canonical = prefix.clone();
    let mut independent_work = prefix.cumulative_work();
    for block in &blocks {
        let mut bad = block.clone();
        bad.transactions.push(block.transactions[1].clone());
        bad.header.merkle_root = merkle_root(&bad.transactions);
        let before_old = old.clone();
        let before_new = new.clone();
        let mut overlay = UtxoOverlay::new(&old);
        let a = overlay.apply_block(&bad, &p).unwrap_err();
        let b = new.compute_block_transition(&bad, &p).unwrap_err();
        assert_eq!(a, b);
        let mut rejected = canonical.clone();
        assert!(rejected.add_block(bad).is_err());
        assert_eq!(old, before_old);
        assert_eq!(new, before_new);
        assert_eq!(rejected.utxos(), canonical.utxos());
        journals.push(apply_pair(&mut old, &mut new, block, &p));
        canonical.add_block(block.clone()).unwrap();
        independent_work = independent_work
            .checked_add(crate::consensus::target_work_score(block.header.target))
            .unwrap();
        assert_eq!(canonical.cumulative_work(), independent_work);
        assert_eq!(&new, canonical.utxos());
        assert_eq!(block.header.merkle_root, merkle_root(&block.transactions));
        for t in &block.transactions {
            assert_eq!(t.txid(), crate::hash::double_sha256(&t.consensus_encode()));
        }
    }
    for (a, b) in journals.iter().rev() {
        restore(&mut old, a);
        restore(&mut new, b);
        assert_eq!(old, new);
    }
    assert_eq!(&old, prefix.utxos());
    for (block, (a, b)) in blocks.iter().zip(&journals) {
        let (x, y) = apply_pair(&mut old, &mut new, block, &p);
        same_undo(a, &x);
        same_undo(b, &y);
    }
    let root = std::env::temp_dir().join(format!(
        "gensye-phase17e-undo-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let policy = DevnetPolicy::for_network(&p);
    {
        let (store, _, _) = ChainStore::open(&root, p.clone(), policy.clone()).unwrap();
        store.commit_chain(&canonical, canonical.blocks()).unwrap();
    }
    let (store, replay, _) = ChainStore::open(&root, p.clone(), policy.clone()).unwrap();
    assert_eq!(&old, replay.utxos());
    assert_eq!(replay.cumulative_work(), independent_work);
    store.write_checkpoint_for_chain(&replay).unwrap();
    drop(store);
    let (store, mut recovered, _) = ChainStore::open(&root, p.clone(), policy.clone()).unwrap();
    assert_eq!(&new, recovered.utxos());
    for (a, b) in journals.iter().rev() {
        restore(&mut old, a);
        restore(&mut new, b);
    }
    let mut winner = prefix.clone();
    let mut suffix = vec![];
    for _ in 0..5 {
        let reward = if winner.height() + 1 < 144 {
            plain.clone()
        } else {
            hybrid.clone()
        };
        suffix.push(mined(&mut winner, reward, vec![]));
    }
    for b in &suffix {
        apply_pair(&mut old, &mut new, b, &p);
    }
    store
        .commit_reorganization(&recovered, 142, &suffix, winner.cumulative_work(), &suffix)
        .unwrap();
    assert!(
        recovered
            .replace_if_more_work(winner.blocks().to_vec())
            .unwrap()
    );
    assert_eq!(&new, recovered.utxos());
    store.write_checkpoint_for_chain(&recovered).unwrap();
    drop(store);
    let (_, durable, _) = ChainStore::open(&root, p.clone(), policy).unwrap();
    assert_eq!(&old, durable.utxos());
    assert_eq!(&new, durable.utxos());
    assert_eq!(durable.cumulative_work(), winner.cumulative_work());
    println!(
        "PHASE17E_UNDO|accepted=4|rejected=4|outputs=1024|same_block_dependency=PASS|pq_and_hybrid=PASS|undo_fields=IDENTICAL|rollback_reapply=IDENTICAL|state_fingerprint=IDENTICAL|work_money=IDENTICAL|replay_checkpoint_reorg_restart=IDENTICAL|scope=synthetic-pow"
    );
}

#[test]
fn phase17e_r1_canonical_terminal_policy() {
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
    let h = 3_519_980;
    assert_eq!(block_subsidy(&p, h).as_base_units(), 14205);
    assert_eq!(block_subsidy(&p, h + 1), Amount::ZERO);
    assert_eq!(
        p.terminal_zero_reward_coinbase_activation_height,
        Some(h + 1)
    );
    let key = KeyPair::from_secret_bytes([0x43; 32]).unwrap();
    let (_, secret) = fips204::ml_dsa_65::KG::keygen_from_seed(&[0x42; 32]);
    let pq = PqKeyPair::from_secret_bytes(secret.into_bytes()).unwrap();
    let plain = PublicKeyHash::from_compressed_public_key(&key.public_key_bytes())
        .as_bytes()
        .to_vec();
    let protected = PqOutputCondition::pq_only(&pq).recipient();
    let point = OutPoint {
        txid: Hash256::from_bytes([0x55; 32]),
        output_index: 0,
    };
    let entry = |recipient: Vec<u8>| UtxoEntry {
        output: TxOutput {
            value: Amount::from_base_units(100),
            recipient,
        },
        is_coinbase: false,
        block_height: 0,
    };
    let seed = |e: UtxoEntry, issued: Amount| {
        UtxoSet::from_parts(
            BTreeMap::from([(point.clone(), e)]),
            Default::default(),
            Default::default(),
            issued,
        )
    };
    let issued = Amount::from_base_units(p.max_money.as_base_units() - 14205);
    let state = seed(entry(protected.clone()), issued);
    let block = |parent_state: &UtxoSet, height, mut txs: Vec<Transaction>| {
        let parent = Hash256::from_bytes([0x22; 32]);
        let context = authenticated_utxo::IndexContext {
            network: hash::double_sha256(p.network_id.as_bytes()),
            consensus_profile: p.commitment_profile_for_child(height),
        };
        parent_state
            .parent_state_commitment(&context, parent, height - 1)
            .attach_to_coinbase(&mut txs[0])
            .unwrap();
        Block::new(
            height,
            parent,
            p.genesis_timestamp + height * 600,
            p.pow_limit,
            txs,
        )
    };
    let cb = |height, value, recipient| {
        Transaction::coinbase(height, Amount::from_base_units(value), recipient, b"17G-R1")
    };
    let reject = |s: &UtxoSet, b: &Block, expected: TransactionError| {
        let snapshot = s.clone();
        assert_eq!(s.transitioned_for_block(b, &p).unwrap_err(), expected);
        assert_eq!(*s, snapshot);
        assert!(
            s.get(&OutPoint {
                txid: b.transactions[0].txid(),
                output_index: 0
            })
            .is_none()
        );
    };
    reject(
        &state,
        &block(&state, h, vec![cb(h, 14205, plain.clone())]),
        TransactionError::PostQuantumOutputRequired(0),
    );
    let classical_state = seed(entry(plain), issued);
    let classical = signed(
        &p,
        &key,
        &pq,
        point.clone(),
        classical_state.get(&point).unwrap().output.clone(),
        vec![TxOutput {
            value: Amount::from_base_units(99),
            recipient: protected.clone(),
        }],
    );
    reject(
        &classical_state,
        &block(&classical_state, h, vec![cb(h, 14206, protected.clone()), classical]),
        TransactionError::PostQuantumInputRequired(0),
    );
    let last = block(&state, h, vec![cb(h, 14205, protected.clone())]);
    let (after_last, _) = state.transitioned_for_block(&last, &p).unwrap();
    assert_eq!(after_last.issued_subsidy(), p.max_money);
    let pq_spend = signed(
        &p,
        &key,
        &pq,
        point.clone(),
        after_last.get(&point).unwrap().output.clone(),
        vec![TxOutput {
            value: Amount::from_base_units(99),
            recipient: protected.clone(),
        }],
    );
    let fee_block = block(
        &after_last,
        h + 1,
        vec![cb(h + 1, 1, protected.clone()), pq_spend.clone()],
    );
    let (after_fee, fees) = after_last.transitioned_for_block(&fee_block, &p).unwrap();
    assert_eq!(fees, Amount::from_base_units(1));
    assert_eq!(after_fee.issued_subsidy(), p.max_money);
    assert!(after_fee.get(&point).is_none());
    assert!(
        after_fee
            .get(&OutPoint {
                txid: pq_spend.txid(),
                output_index: 0
            })
            .is_some()
    );
    reject(
        &after_last,
        &block(&after_last, h + 1, vec![cb(h + 1, 2, protected), pq_spend]),
        TransactionError::ExcessiveCoinbase {
            allowed: Amount::from_base_units(1),
            actual: Amount::from_base_units(2),
        },
    );
    let empty = block(&after_last, h + 1, vec![Transaction::terminal_coinbase(h + 1)]);
    let (after_empty, fees) = after_last.transitioned_for_block(&empty, &p).unwrap();
    assert_eq!(fees, Amount::ZERO);
    assert_eq!(after_empty.issued_subsidy(), p.max_money);
    assert!(empty.transactions[0].outputs.is_empty());
    println!("PHASE17G_R1_TERMINAL|canonical-policy|synthetic-utxo|PASS");
}
