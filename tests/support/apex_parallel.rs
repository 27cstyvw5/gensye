use super::*;
use crate::{Blockchain, DevnetPolicy, network::decode_block};

fn params() -> NetworkParams {
    let mut params = NetworkParams::post_quantum_devnet();
    params.coinbase_maturity = 1;
    params.post_quantum_new_output_activation_height = Some(1);
    params.post_quantum_mandatory_spending_activation_height = Some(1);
    params.post_quantum_slh_dsa_activation_height = Some(1);
    params.state_commitment_activation_height = Some(1);
    params
}

fn read(directory: &str, name: &str, params: &NetworkParams) -> Block {
    let verified = std::path::PathBuf::from(std::env::var_os("GENSYE_APEX_HANDOFF").unwrap());
    let bytes = std::fs::read(verified.join("prototypes").join(directory).join(name)).unwrap();
    decode_block(&bytes, params, &DevnetPolicy::for_network(params)).unwrap()
}

fn run_serial<'a>(
    base: &'a UtxoOverlay<'a>,
    block: &Block,
    params: &NetworkParams,
) -> Result<(UtxoOverlay<'a>, Amount), TransactionError> {
    let mut serial = base.clone();
    let fees = serial.apply_block_with_jobs(block, params, &mut JobSink::Inline)?;
    Ok((serial, fees))
}

fn check_ok(base: &UtxoOverlay<'_>, block: &Block, params: &NetworkParams) {
    for workers in [1, 2, 4] {
        let (serial, expected_fee) = run_serial(base, block, params).unwrap();
        let (deferred, fee, _batch) = base
            .try_deferred_block(block, params, workers)
            .expect("deferred jobs passed");
        assert_eq!(expected_fee, fee);
        let point = block.hash();
        let (original_undo, candidate_undo) =
            (serial.undo_for_block(block), deferred.undo_for_block(block));
        assert_eq!(
            original_undo, candidate_undo,
            "logical undo snapshot at {point}"
        );
        let expected = serial.into_delta();
        let got = deferred.into_delta();
        assert_eq!(expected, got);
        let mut left = base.base.clone();
        let mut right = base.base.clone();
        left.commit_delta(expected);
        right.commit_delta(got);
        assert_eq!(left, right);
        assert_eq!(
            (left.utxo_root(), left.spent_root(), left.seen_root()),
            (right.utxo_root(), right.spent_root(), right.seen_root())
        );
    }
}

#[test]
#[ignore = "requires signed fixtures from the verified handoff"]
fn parallel_matches_serial_candidates() {
    let params = params();
    for (directory, names) in [
        ("fixtures", &["mix_a.bin", "mix_b.bin", "ml_18.bin"][..]),
        ("dependent-fixtures", &["chain.bin", "fork2.bin"][..]),
    ] {
        let mut chain = Blockchain::new(params.clone());
        chain
            .add_block(read(directory, "funding.bin", &params))
            .unwrap();
        let overlay = UtxoOverlay::new(chain.utxos());
        for name in names {
            let block = read(directory, name, &params);
            check_ok(&overlay, &block, &params);
            let mut committed = chain.clone();
            committed.add_block(block.clone()).unwrap();
            let state = committed.utxos();
            println!(
                "parallel,{name},{},{},{},{}",
                state.utxo_root(),
                state.spent_root(),
                state.seen_root(),
                state.issued_subsidy().as_base_units()
            );
        }

        if directory == "fixtures" {
            let mut competing = read(directory, "ml_18.bin", &params);
            *competing.transactions[1].inputs[0]
                .unlocking_data
                .last_mut()
                .unwrap() ^= 1;
            competing.transactions[2].inputs[0]
                .previous_output
                .as_mut()
                .unwrap()
                .txid = Hash256::ZERO;
            competing.header.merkle_root = crate::merkle_root(&competing.transactions);
            assert!(overlay.try_deferred_block(&competing, &params, 4).is_none());
            assert!(matches!(
                run_serial(&overlay, &competing, &params),
                Err(TransactionError::InvalidSignature(0))
            ));
            assert!(overlay.into_delta().is_empty());
        } else {
            // Validate more than one child in the same private overlay, as a suffix sync does.
            let (after, _, batch) = overlay
                .try_deferred_block(&read(directory, "fork2.bin", &params), &params, 4)
                .unwrap();
            drop(batch);
            check_ok(&after, &read(directory, "fork3.bin", &params), &params);
            let mut bad = read(directory, "chain.bin", &params);
            bad.transactions.swap(1, 2);
            assert!(overlay.try_deferred_block(&bad, &params, 4).is_none());
            assert!(matches!(
                run_serial(&overlay, &bad, &params),
                Err(TransactionError::MissingUtxo(_))
            ));
        }
    }
}

#[test]
#[ignore = "release microbenchmark; requires verified signed fixtures"]
fn apex_native_timing() {
    use std::{hint::black_box, time::Instant};
    let params = params();
    let mut base = Blockchain::new(params.clone());
    base.add_block(read("fixtures", "funding.bin", &params))
        .unwrap();
    let overlay = UtxoOverlay::new(base.utxos());
    for name in ["ml_18.bin", "mix_a.bin", "mix_b.bin"] {
        let block = read("fixtures", name, &params);
        for workers in [0, 1, 2, 4] {
            for sample in 0..41 {
                let t = Instant::now();
                if workers == 0 {
                    let (serial, _) = run_serial(&overlay, &block, &params).unwrap();
                    black_box(serial.into_delta());
                } else {
                    let (deferred, _, _batch) = overlay
                        .try_deferred_block(&block, &params, workers)
                        .unwrap();
                    black_box(deferred.into_delta());
                }
                println!(
                    "timing,{name},{workers},{sample},{},{}",
                    block.transactions.len() - 1,
                    t.elapsed().as_nanos()
                );
            }
        }
    }
}

#[test]
fn shadow_parent_bounds_accumulated_overlay() {
    let base = UtxoSet::default();
    let mut overlay = UtxoOverlay::new(&base);
    for index in 0..SHADOW_PARENT_RECORD_LIMIT as u32 {
        let mut bytes = [0; 32];
        bytes[..4].copy_from_slice(&index.to_le_bytes());
        overlay.mark_seen(Hash256::from_bytes(bytes));
    }
    assert!(overlay.shadow_parent_within_limits());
    let point = OutPoint {
        txid: Hash256::ZERO,
        output_index: 0,
    };
    overlay.spent.insert(point.clone(), true);
    assert!(!overlay.shadow_parent_within_limits());

    overlay.seen.clear();
    let mut entry = UtxoEntry {
        output: TxOutput {
            value: Amount::from_base_units(1),
            recipient: vec![0; SHADOW_PARENT_RECIPIENT_BYTE_LIMIT],
        },
        block_height: 1,
        is_coinbase: false,
    };
    overlay.entries.insert(point.clone(), Some(entry.clone()));
    assert!(overlay.shadow_parent_within_limits());
    entry.output.recipient.push(0);
    overlay.entries.insert(point, Some(entry));
    assert!(!overlay.shadow_parent_within_limits());
}

#[test]
#[ignore = "short SHA-256d contention screen, not network mining qualification"]
fn apex_sha256d_contention() {
    use std::sync::{
        Arc, Barrier,
        atomic::{AtomicBool, Ordering},
    };
    use std::{
        hint::black_box,
        time::{Duration, Instant},
    };
    let p = params();
    let mut parent = Blockchain::new(p.clone());
    parent
        .add_block(read("fixtures", "funding.bin", &p))
        .unwrap();
    let block = read("fixtures", "ml_18.bin", &p);
    for workers in [0, 1, 2, 4] {
        let start = Arc::new(Barrier::new(2));
        let stopped = AtomicBool::new(false);
        let mut blocks = 0;
        let time = Instant::now();
        let (hashes, wall) = std::thread::scope(|scope| {
            let mine = scope.spawn(|| {
                let mut header = block.header.clone();
                let mut hashes = 0_u64;
                start.wait();
                while !stopped.load(Ordering::Relaxed) {
                    for _ in 0..256 {
                        black_box(header.hash());
                        header.nonce = header.nonce.wrapping_add(1);
                        hashes += 1;
                    }
                }
                (hashes, time.elapsed().as_nanos())
            });
            start.wait();
            let stop = Instant::now() + Duration::from_secs(2);
            let overlay = UtxoOverlay::new(parent.utxos());
            while Instant::now() < stop {
                match workers {
                    0 => std::thread::sleep(Duration::from_millis(5)),
                    1 => {
                        black_box(run_serial(&overlay, &block, &p).unwrap());
                        blocks += 1;
                    }
                    _ => {
                        black_box(overlay.try_deferred_block(&block, &p, workers).unwrap());
                        blocks += 1;
                    }
                }
            }
            stopped.store(true, Ordering::Relaxed);
            mine.join().unwrap()
        });
        println!(
            "sha256d-contention,{workers},{hashes},{wall},{blocks},{}",
            block.transactions.len() - 1
        );
    }
}

#[test]
#[ignore = "release screen using the frozen disposable fixture and local SHA-256d miner loop"]
fn c05_shadow_mining_screen() {
    use std::{
        hint::black_box,
        sync::{
            Barrier,
            atomic::{AtomicBool, Ordering},
        },
        time::{Duration, Instant},
    };
    let p = params();
    let mut parent = Blockchain::new(p.clone());
    parent
        .add_block(read("fixtures", "funding.bin", &p))
        .unwrap();
    let block = read("fixtures", "ml_18.bin", &p);
    let mining_only = std::env::var("GENSYE_C05_MINING_ONLY").as_deref() == Ok("1");
    for sample in 0..3 {
        let start = Barrier::new(2);
        let stopped = AtomicBool::new(false);
        let mut blocks = 0;
        let prep = UtxoOverlay::new(parent.utxos());
        let (hashes, wall) = std::thread::scope(|scope| {
            let mine = scope.spawn(|| {
                let mut header = block.header.clone();
                let mut hashes = 0_u64;
                start.wait();
                let began = Instant::now();
                // Bound the miner even if the validation lane unwinds before
                // setting the stop flag and the scope must join the thread.
                while !stopped.load(Ordering::Acquire) && began.elapsed() < Duration::from_secs(2) {
                    for _ in 0..256 {
                        black_box(header.hash());
                        header.nonce = header.nonce.wrapping_add(1);
                        hashes += 1;
                    }
                }
                (hashes, began.elapsed())
            });
            start.wait();
            let deadline = Instant::now() + Duration::from_secs(2);
            while Instant::now() < deadline {
                if mining_only {
                    std::thread::sleep(Duration::from_millis(5));
                } else {
                    let mut candidate = prep.clone();
                    black_box(candidate.apply_block(&block, &p).unwrap());
                    blocks += 1;
                }
            }
            stopped.store(true, Ordering::Release);
            mine.join().unwrap()
        });
        println!(
            "c05-mining,{sample},{hashes},{},{blocks},{}",
            wall.as_nanos(),
            block.transactions.len() - 1
        );
    }
}

#[test]
#[ignore = "requires signed dependency fixtures"]
fn inline_provider_preflight_and_sighash_binding() {
    let params = params();
    let mut parent = Blockchain::new(params.clone());
    parent
        .add_block(read("dependent-fixtures", "funding.bin", &params))
        .unwrap();
    let block = read("dependent-fixtures", "chain.bin", &params);
    let valid = &block.transactions[2];
    let mut funded = parent.utxos().clone();
    funded
        .apply_transaction(&block.transactions[1], 2, &params)
        .unwrap();
    let mut malformed = valid.clone();
    malformed.inputs[1].unlocking_data.pop();
    let before = authorization_jobs::verification_count();
    assert_eq!(
        funded.clone().apply_transaction(&malformed, 2, &params),
        Err(TransactionError::MalformedUnlockingData(1))
    );
    assert_eq!(authorization_jobs::verification_count(), before);
    let mut wrong_magic = params.clone();
    wrong_magic.magic[0] ^= 1;
    assert_eq!(
        funded.clone().apply_transaction(valid, 2, &wrong_magic),
        Err(TransactionError::InvalidSignature(0))
    );
    let mut wrong_value = funded.clone();
    let point = valid.inputs[0].previous_output.as_ref().unwrap();
    let entry = wrong_value.entries.get_mut(point).unwrap();
    entry.output.value = entry
        .output
        .value
        .checked_add(Amount::from_base_units(1))
        .unwrap();
    assert_eq!(
        wrong_value.apply_transaction(valid, 2, &params),
        Err(TransactionError::InvalidSignature(0))
    );
    let mut wrong_index = valid.clone();
    wrong_index.inputs.swap(0, 1);
    assert_eq!(
        funded.clone().apply_transaction(&wrong_index, 2, &params),
        Err(TransactionError::InvalidSignature(0))
    );
    assert!(matches!(
        parent
            .utxos()
            .clone()
            .apply_transaction(&block.transactions[1], 1, &params),
        Err(TransactionError::ImmatureCoinbase { .. })
    ));
    println!("inline binding,amount,magic,index,maturity,zero providers for later malformed input");
}
