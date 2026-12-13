use std::{
    cell::Cell,
    panic::{AssertUnwindSafe, catch_unwind},
    sync::Barrier,
    thread,
};

use super::*;
use crate::{
    KeyPair, PqAlgorithm, PqKeyPair, SlhKeyPair, UnlockingData,
    post_quantum::{
        HybridUnlockingData, MixedUnlockingData, PqUnlockingData, SlhHybridUnlockingData,
        SlhUnlockingData,
    },
};

const MAGIC: [u8; 4] = *b"C04!";
const DIGEST: Hash256 = Hash256::from_bytes([7; 32]);

#[path = "../../../../tests/support/receipt_pipeline.rs"]
mod pipeline;

#[test]
#[ignore = "requires the pinned C03-signed performance fixtures"]
fn provider_counts_for_frozen_workload() {
    use crate::{
        Amount, Blockchain, DevnetPolicy, Transaction,
        network::{decode_block, decode_transaction},
        post_quantum::{ml_public_imports, pq_signature_verifications},
    };

    fn records(bytes: &[u8]) -> impl Iterator<Item = &[u8]> {
        let mut tail = bytes;
        std::iter::from_fn(move || {
            if tail.is_empty() {
                return None;
            }
            let len = u32::from_le_bytes(tail[..4].try_into().unwrap()) as usize;
            let (record, rest) = tail[4..].split_at(len);
            tail = rest;
            Some(record)
        })
    }

    let params = pipeline::params();
    let policy = DevnetPolicy::for_network(&params);
    let dir = std::env::var_os("GENSYE_C04_TESTDATA").unwrap();
    let dir = std::path::Path::new(&dir);
    let case = std::env::var("GENSYE_C04_PROVIDER_CASE").unwrap();
    let kind = if case == "distinct" {
        "distinct"
    } else {
        "repeated"
    };
    let corpus = std::fs::read(dir.join(format!("native-c03-{kind}.bin"))).unwrap();
    let mut records_in_corpus = records(&corpus);
    let fund = decode_block(records_in_corpus.next().unwrap(), &params, &policy).unwrap();
    let mut chain = Blockchain::new(params.clone());
    chain.add_block(fund).unwrap();
    let measure = |label, work: &mut dyn FnMut()| {
        let start = (pq_signature_verifications(), ml_public_imports());
        work();
        let verifications = pq_signature_verifications() - start.0;
        let imports = ml_public_imports() - start.1;
        println!("provider_count,{label},{verifications},{imports}");
        (verifications, imports)
    };
    let reuse = std::env::var("GENSYE_APEX_RECEIPTS").as_deref() == Ok("reuse");
    if case == "unseen" {
        let candidate = std::fs::read(dir.join("native-c03-unseen-block.bin")).unwrap();
        let block = decode_block(records(&candidate).next().unwrap(), &params, &policy).unwrap();
        let mut receiver = chain.clone();
        assert_eq!(
            measure("same_block_cold_process", &mut || receiver
                .add_block(block.clone())
                .unwrap())
            .0,
            4
        );
        assert_eq!(
            measure("same_block_warm_process", &mut || chain
                .add_block(block.clone())
                .unwrap())
            .0,
            if reuse { 0 } else { 4 }
        );
        return;
    }

    let transactions: Vec<Transaction> = records_in_corpus
        .map(|wire| decode_transaction(wire, &params).unwrap())
        .collect();
    let validate = |tx| {
        assert_eq!(
            chain.utxos().transaction_fee(tx, 2, &params),
            Ok(Amount::from_base_units(20_000))
        );
    };
    assert_eq!(measure("seed", &mut || validate(&transactions[0])).0, 1);
    let percent = if case == "distinct" {
        0
    } else {
        case.parse::<usize>().unwrap()
    };
    let mut unique = 1;
    let (verifications, imports) = measure("timed_schedule", &mut || {
        for i in 0..192 {
            if i * percent / 100 < (i + 1) * percent / 100 {
                validate(&transactions[0]);
            } else {
                validate(&transactions[unique]);
                unique += 1;
            }
        }
    });
    println!(
        "provider_schedule,{percent},{},{verifications},{imports}",
        unique - 1
    );
    assert!(imports <= verifications);
    if !reuse || percent == 0 {
        assert_eq!(verifications, 192);
    } else if percent == 100 {
        assert_eq!(verifications, 0);
    } else {
        assert!(verifications >= (unique - 1) as u64 && verifications <= 192);
    }
}

#[test]
#[ignore = "run in separate processes to measure each receipt configuration"]
fn native_pipeline_and_warm_state_controls() {
    use crate::{
        Amount, Blockchain,
        post_quantum::{ml_public_imports, pq_signature_verifications},
    };

    let params = pipeline::params();
    let (fund, payments) = pipeline::fresh_payments(&params, 4, false);
    let mut parent = Blockchain::new(params.clone());
    parent.add_block(fund.clone()).unwrap();
    let dir = std::env::temp_dir().join(format!("c04-pipeline-{}", std::process::id()));
    std::fs::create_dir(&dir).unwrap();

    let start = std::time::Instant::now();
    let mut previous = (0, 0, start);
    let mut verification_counts = Vec::new();
    let block = pipeline::pipeline(&params, &dir, &fund, &payments, |stage| {
        let next = (
            pq_signature_verifications(),
            ml_public_imports(),
            std::time::Instant::now(),
        );
        verification_counts.push(next.0 - previous.0);
        println!(
            "pipeline,{stage},{},{},{}",
            next.0 - previous.0,
            next.1 - previous.1,
            next.2.duration_since(previous.2).as_nanos()
        );
        previous = next;
    });
    assert_eq!(
        verification_counts[1], 4,
        "all fresh transactions must verify in this process"
    );
    if std::env::var("GENSYE_APEX_RECEIPTS").as_deref() == Ok("reuse") {
        assert_eq!(verification_counts[2], 0);
        if super::super::shadow_workers().is_none() {
            assert!(verification_counts[3..].iter().all(|count| *count == 0));
        } else {
            // Contended deferred cache lookups can rerun native verification.
            assert!(verification_counts[3] <= 4 && verification_counts[4] <= 4);
        }
    } else {
        assert_eq!(verification_counts[2], 4);
        assert!(verification_counts[3] >= 8);
        assert!(verification_counts[4] >= 4);
    }

    let tx = &payments[0];
    let point = tx.inputs[0].previous_output.as_ref().unwrap();
    let amount = parent.utxos().get(point).unwrap().output.value;
    let verified = Amount::from_base_units(20_000);
    assert_eq!(parent.utxos().transaction_fee(tx, 2, &params), Ok(verified));
    let check = |name, actual: Result<Amount, TransactionError>, expected, verifications| {
        println!("state,{name},{actual:?},{verifications}");
        assert_eq!(actual, Err(expected));
    };
    let rejects_before_crypto = |name, base: &crate::UtxoSet, tx, height, rules, expected| {
        let before = pq_signature_verifications();
        let actual = base.transaction_fee(tx, height, rules);
        let calls = pq_signature_verifications() - before;
        check(name, actual, expected, calls);
        assert_eq!(calls, 0);
    };

    let mut previous_amount = parent.utxos().clone();
    previous_amount.entries.get_mut(point).unwrap().output.value =
        Amount::from_base_units(amount.as_base_units() + 1);
    let before = pq_signature_verifications();
    let actual = previous_amount.transaction_fee(tx, 2, &params);
    let calls = pq_signature_verifications() - before;
    check(
        "recreated_outpoint_new_amount",
        actual,
        TransactionError::InvalidSignature(0),
        calls,
    );
    assert_eq!(
        calls, 1,
        "the altered digest must reach the native verifier"
    );

    let mut previous_owner = previous_amount;
    previous_owner
        .entries
        .get_mut(point)
        .unwrap()
        .output
        .recipient = crate::PqOutputCondition::pq_only(&PqKeyPair::generate().unwrap()).recipient();
    rejects_before_crypto(
        "recreated_outpoint_new_owner",
        &previous_owner,
        tx,
        2,
        &params,
        TransactionError::PublicKeyHashMismatch(0),
    );
    rejects_before_crypto(
        "immature",
        parent.utxos(),
        tx,
        1,
        &params,
        TransactionError::ImmatureCoinbase {
            outpoint: point.clone(),
            mature_height: 2,
            spend_height: 1,
        },
    );
    let mut duplicate_input = tx.clone();
    duplicate_input.inputs.push(tx.inputs[0].clone());
    rejects_before_crypto(
        "duplicate_input",
        parent.utxos(),
        &duplicate_input,
        2,
        &params,
        TransactionError::DuplicateInput(point.clone()),
    );
    let mut overspend = tx.clone();
    overspend.outputs[0].value = Amount::from_base_units(amount.as_base_units() + 1);
    rejects_before_crypto(
        "value_conservation",
        parent.utxos(),
        &overspend,
        2,
        &params,
        TransactionError::OutputsExceedInputs {
            inputs: amount,
            outputs: overspend.outputs[0].value,
        },
    );
    let mut zero = tx.clone();
    zero.outputs[0].value = Amount::ZERO;
    rejects_before_crypto(
        "zero_output",
        parent.utxos(),
        &zero,
        2,
        &params,
        TransactionError::ZeroValueOutput(0),
    );
    let mut capped = params.clone();
    capped.post_quantum_slh_dsa_activation_height = None;
    capped.max_post_quantum_inputs = 2;
    capped.max_post_quantum_inputs_per_block = 3;
    assert!(capped.post_quantum_configuration_is_valid());
    let before = pq_signature_verifications();
    let result = parent
        .utxos()
        .transitioned_for_block(&block, &capped)
        .map(|(_, fee)| fee);
    let calls = pq_signature_verifications() - before;
    check(
        "authenticated_profile_changed",
        result,
        TransactionError::InvalidParentStateCommitment,
        calls,
    );
    assert_eq!(calls, 0);

    let active_limit = params.max_post_quantum_inputs_per_block_at(2);
    assert_eq!(active_limit, 18);
    let (budget_fund, budget_payments) = pipeline::fresh_payments(&params, active_limit + 1, false);
    let mut budget_parent = Blockchain::new(params.clone());
    budget_parent.add_block(budget_fund.clone()).unwrap();
    let reward = budget_fund.transactions[0].outputs[0].recipient.clone();
    let over_budget = budget_parent
        .prepare_mining_block_for_recipient(reward, budget_payments)
        .unwrap();
    // Template construction has executed all 19 valid signatures. Block
    // validation still charges all 19 units against the active limit.
    let before = pq_signature_verifications();
    let result = budget_parent
        .utxos()
        .transitioned_for_block(&over_budget, &params)
        .map(|(_, fee)| fee);
    let calls = pq_signature_verifications() - before;
    check(
        "work_charged_on_hit",
        result,
        TransactionError::PostQuantumBlockInputLimit,
        calls,
    );
    assert_eq!(calls, 0);

    let mut overpaid = block.clone();
    let reward = &mut overpaid.transactions[0].outputs[0].value;
    let allowed = *reward;
    let actual = allowed.checked_add(Amount::from_base_units(1)).unwrap();
    *reward = actual;
    overpaid.header.merkle_root = crate::merkle_root(&overpaid.transactions);
    let before = pq_signature_verifications();
    let result = parent
        .utxos()
        .transitioned_for_block(&overpaid, &params)
        .map(|(_, fee)| fee);
    let calls = pq_signature_verifications() - before;
    check(
        "coinbase_fee_ceiling",
        result,
        TransactionError::ExcessiveCoinbase { allowed, actual },
        calls,
    );
    if std::env::var("GENSYE_APEX_RECEIPTS").as_deref() == Ok("reuse") {
        assert_eq!(calls, 0);
    }

    assert!(matches!(
        parent.utxos().transitioned_for_block(&block, &params),
        Ok(_)
    ));
    parent.add_block(block).unwrap();
    rejects_before_crypto(
        "seen_transaction",
        parent.utxos(),
        tx,
        3,
        &params,
        TransactionError::DuplicateTransactionId(tx.txid()),
    );
    let mut spent = parent.utxos().clone();
    spent.seen_transaction_ids.remove(&tx.txid());
    rejects_before_crypto(
        "spent_outpoint",
        &spent,
        tx,
        3,
        &params,
        TransactionError::AlreadySpent(point.clone()),
    );
    let reorganized_away = Blockchain::new(params.clone());
    rejects_before_crypto(
        "funding_branch_absent",
        reorganized_away.utxos(),
        tx,
        2,
        &params,
        TransactionError::MissingUtxo(point.clone()),
    );
}

fn job(authorization: PreparedAuthorization) -> PreparedJob {
    PreparedJob {
        authorization,
        digest: DIGEST,
        magic: MAGIC,
        input_index: 0,
        transaction_index: 1,
    }
}

fn signed_jobs() -> [PreparedJob; 6] {
    use PreparedAuthorization::*;
    let e = KeyPair::from_secret_bytes([89; 32]).unwrap();
    let e = UnlockingData {
        public_key: e.public_key_bytes(),
        signature: e.sign_digest(DIGEST).unwrap(),
    };
    let ml = PqKeyPair::generate().unwrap();
    let ml = PqUnlockingData {
        algorithm: PqAlgorithm::MlDsa65,
        public_key: ml.public_key_bytes(),
        signature: ml.sign_transaction_digest(MAGIC, 0, DIGEST).unwrap(),
    };
    let slh = SlhKeyPair::generate().unwrap();
    let slh = SlhUnlockingData {
        algorithm: PqAlgorithm::SlhDsaSha2_128s,
        public_key: slh.public_key_bytes(),
        signature: slh.sign_transaction_digest(MAGIC, 0, DIGEST).unwrap(),
    };
    [
        job(Legacy(e.clone())),
        job(PqOnlyMlDsa {
            unlocking: ml.clone(),
        }),
        job(SlhOnly {
            unlocking: slh.clone(),
        }),
        job(HybridMlDsa {
            unlocking: HybridUnlockingData {
                algorithm: ml.algorithm,
                classical_public_key: e.public_key,
                classical_signature: e.signature,
                pq_public_key: ml.public_key,
                pq_signature: ml.signature,
            },
        }),
        job(SlhHybrid {
            unlocking: SlhHybridUnlockingData {
                algorithm: slh.algorithm,
                classical_public_key: e.public_key,
                classical_signature: e.signature,
                pq_public_key: slh.public_key,
                pq_signature: slh.signature,
            },
        }),
        job(Mixed {
            unlocking: MixedUnlockingData { ml, slh },
        }),
    ]
}

#[test]
fn all_native_suites_cold_warm_comparison_and_independent_constituents() {
    fn signature_byte(job: &mut PreparedJob, component: usize) -> Option<&mut u8> {
        use PreparedAuthorization::*;
        Some(match (&mut job.authorization, component) {
            (Legacy(u), 0) => &mut u.signature[0],
            (PqOnlyMlDsa { unlocking: u }, 0) => &mut u.signature[0],
            (SlhOnly { unlocking: u }, 0) => &mut u.signature[0],
            (HybridMlDsa { unlocking: u }, 0) => &mut u.classical_signature[0],
            (HybridMlDsa { unlocking: u }, 1) => &mut u.pq_signature[0],
            (SlhHybrid { unlocking: u }, 0) => &mut u.classical_signature[0],
            (SlhHybrid { unlocking: u }, 1) => &mut u.pq_signature[0],
            (Mixed { unlocking: u }, 0) => &mut u.ml.signature[0],
            (Mixed { unlocking: u }, 1) => &mut u.slh.signature[0],
            _ => return None,
        })
    }
    for mut job in signed_jobs() {
        let cold = Cache::new();
        let id = Identity::from_job(&job);
        let verify = |cache: &Cache, mode| {
            cache.verify(mode, &Identity::from_job(&job), None, || {
                job.verify_native(false)
            })
        };
        assert_eq!(verify(&cold, Mode::Compare), Ok(()));
        assert_eq!(verify(&cold, Mode::Compare), Ok(()));
        assert_eq!(
            cold.verify(Mode::Reuse, &id, None, || panic!(
                "a hot exact match must hit"
            )),
            Ok(())
        );
        assert_eq!(job.verify_native(true), Ok(()));
        job.transaction_index += 1;
        assert_eq!(
            cold.verify(Mode::Reuse, &Identity::from_job(&job), None, || panic!(
                "scheduler order is not a provider argument"
            )),
            Ok(())
        );

        fn reject(job: &PreparedJob, warm: &Cache) {
            assert_eq!(
                job.verify_native(false),
                Err(TransactionError::InvalidSignature(0))
            );
            assert_eq!(
                job.verify_native(true),
                Err(TransactionError::InvalidSignature(0))
            );
            for cache in [warm, &Cache::new()] {
                for _ in 0..2 {
                    assert_eq!(
                        cache.verify(Mode::Reuse, &Identity::from_job(job), None, || job
                            .verify_native(false)),
                        Err(TransactionError::InvalidSignature(0))
                    );
                }
            }
        }

        // Change each required signature independently.
        for component in 0..2 {
            let Some(signature) = signature_byte(&mut job, component) else {
                continue;
            };
            *signature ^= 0x80;
            reject(&job, &cold);
            *signature_byte(&mut job, component).unwrap() ^= 0x80;
        }
    }
}

#[test]
fn identity_fields_and_malformed_parts_cannot_hit() {
    let [_, mut job, ..] = signed_jobs();
    let cache = Cache::new();
    let identity = Identity::from_job(&job);
    assert!(
        cache
            .verify(Mode::Reuse, &identity, None, || job.verify_native(false))
            .is_ok()
    );
    let same_bucket = cache.index.hash_one(identity.header.index) % BUCKETS as u64;
    let bucket = cache.buckets[same_bucket as usize].try_lock().unwrap();
    let receipt = bucket.entries[0].as_ref().unwrap();
    assert!(receipt.matches(&identity));

    // Test equality directly against the same indexed entry for every field.
    let spec = identity.header.components[0].unwrap();
    for changed in [
        Semantics {
            context: b"other",
            ..spec
        },
        Semantics {
            domain: b"other",
            ..spec
        },
        Semantics {
            parameters: ParameterSet::SlhDsaSha2_128s,
            ..spec
        },
        Semantics {
            rules: "v2",
            ..spec
        },
        Semantics {
            provider: "other",
            ..spec
        },
    ] {
        let mut candidate = Identity::from_job(&job);
        candidate.header.components[0] = Some(changed);
        assert!(!receipt.matches(&candidate));
    }
    for candidate in [
        IndexKey {
            suite: Suite::ClassicalMl,
            ..identity.header.index
        },
        IndexKey {
            digest: Hash256::ZERO,
            ..identity.header.index
        },
        IndexKey {
            network_magic: [0; 4],
            ..identity.header.index
        },
        IndexKey {
            input_index: 1,
            ..identity.header.index
        },
    ] {
        let mut id = Identity::from_job(&job);
        id.header.index = candidate;
        assert!(!receipt.matches(&id));
    }
    let mut malformed = Identity::from_job(&job);
    malformed.parts[1] = &[];
    assert!(!receipt.matches(&malformed));
    drop(bucket);

    let invalid = |job: &PreparedJob| {
        assert_eq!(
            cache.verify(Mode::Reuse, &Identity::from_job(job), None, || job
                .verify_native(false)),
            Err(TransactionError::InvalidSignature(job.input_index))
        );
    };
    job.digest = Hash256::ZERO;
    invalid(&job);
    job.digest = DIGEST;
    job.magic[0] ^= 1;
    invalid(&job);
    job.magic = MAGIC;
    job.input_index = 1;
    invalid(&job);
    job.input_index = 0;
    let PreparedAuthorization::PqOnlyMlDsa { unlocking } = &mut job.authorization else {
        unreachable!()
    };
    unlocking.public_key[ML_DSA_65_PUBLIC_KEY_LENGTH - 1] ^= 1;
    assert_eq!(
        cache.index.hash_one(Identity::from_job(&job).header.index) % BUCKETS as u64,
        same_bucket
    );
    invalid(&job);

    let [mut classical, ..] = signed_jobs();
    assert!(
        cache
            .verify(Mode::Reuse, &Identity::from_job(&classical), None, || {
                classical.verify_native(false)
            })
            .is_ok()
    );
    let PreparedAuthorization::Legacy(unlocking) = &mut classical.authorization else {
        unreachable!()
    };
    unlocking.public_key[0] = 0;
    invalid(&classical);
    let PreparedAuthorization::Legacy(unlocking) = &mut classical.authorization else {
        unreachable!()
    };
    unlocking.public_key = KeyPair::from_secret_bytes([89; 32])
        .unwrap()
        .public_key_bytes();
    unlocking.signature.fill(0);
    invalid(&classical);
}

fn synthetic(bytes: &[u8], index: IndexKey) -> Identity<'_> {
    Identity {
        header: Header {
            index,
            components: [Some(ML), Some(SLH)],
            lengths: [bytes.len(), 0, 0, 0],
        },
        parts: [bytes, &[], &[], &[]],
    }
}

#[test]
fn interrupted_cancelled_and_failed_do_not_publish_and_compare_latches() {
    let [job, ..] = signed_jobs();
    let identity = Identity::from_job(&job);
    let cache = Cache::new();
    let stop = AtomicBool::new(false);
    assert!(
        catch_unwind(AssertUnwindSafe(|| cache.verify(
            Mode::Reuse,
            &identity,
            None,
            || panic!("interrupted verifier")
        )))
        .is_err()
    );
    assert_eq!(
        cache.verify(Mode::Reuse, &identity, Some(&stop), || {
            stop.store(true, Ordering::Release);
            job.verify_native(false)
        }),
        Ok(())
    );
    let failed = Err(TransactionError::InvalidSignature(0));
    for _ in 0..2 {
        assert_eq!(
            cache.verify(Mode::Reuse, &identity, None, || failed.clone()),
            failed
        );
    }
    assert_eq!(
        cache.verify(Mode::Compare, &identity, None, || job.verify_native(false)),
        Ok(())
    );
    let native_ran = Cell::new(false);
    assert_eq!(
        cache.verify(Mode::Compare, &identity, None, || {
            native_ran.set(true);
            job.verify_native(false)
        }),
        Ok(())
    );
    assert!(native_ran.get());
    let divergence = Err(TransactionError::ReceiptVerificationDivergence(0));
    assert_eq!(
        cache.verify(Mode::Compare, &identity, None, || failed),
        divergence
    );
    assert_eq!(
        cache.verify(Mode::Reuse, &identity, None, || panic!(
            "fault must remain latched"
        )),
        divergence
    );
    assert!(
        Cache::new()
            .verify(Mode::Reuse, &identity, None, || Err(
                TransactionError::InvalidSignature(0)
            ))
            .is_err()
    );
}

#[test]
fn scheduled_comparison_disagreement_survives_join_and_serial_retry() {
    use super::super::{
        executor::{self, JobResult},
        policy::Suite as CostSuite,
    };

    let [job, ..] = signed_jobs();
    let identity = Identity::from_job(&job);
    let cache = Cache::new();
    let stop = AtomicBool::new(false);
    cache
        .verify(Mode::Compare, &identity, None, || job.verify_native(false))
        .unwrap();
    let outcome = executor::execute(2, 1, &stop, |_| {
        let verdict = cache.verify(Mode::Compare, &identity, Some(&stop), || {
            stop.store(true, Ordering::Release);
            Err(TransactionError::InvalidSignature(job.input_index))
        });
        JobResult {
            suite: CostSuite::Ml,
            elapsed: std::time::Duration::from_micros(1),
            reused: false,
            verdict,
        }
    });
    let failure = TransactionError::ReceiptVerificationDivergence(job.input_index);
    assert_eq!(outcome.outcome, Ok(Err(failure.clone())));
    assert_eq!(outcome.completed, 1);
    assert_eq!(
        cache.verify(Mode::Compare, &identity, None, || job.verify_native(false)),
        Err(failure)
    );
}

#[test]
fn collisions_eviction_bounds_and_concurrent_publication() {
    let cache = Cache::new();
    let index = IndexKey {
        suite: Suite::MlSlh,
        digest: DIGEST,
        network_magic: MAGIC,
        input_index: 0,
    };
    let bytes = |n: u8| vec![n; MAX_PAYLOAD_BYTES];
    for value in 0..=WAYS as u8 {
        let bytes = bytes(value);
        let id = synthetic(&bytes, index);
        let ran = Cell::new(false);
        assert!(
            cache
                .verify(Mode::Reuse, &id, None, || {
                    ran.set(true);
                    Ok(())
                })
                .is_ok()
        );
        assert!(ran.get());
    }
    let first = bytes(0);
    assert!(
        cache
            .verify(Mode::Reuse, &synthetic(&first, index), None, || Err(
                TransactionError::InvalidSignature(0)
            ))
            .is_err()
    );

    let duplicate = bytes(111);
    let start = Barrier::new(4);
    thread::scope(|scope| {
        for thread_id in 0..4 {
            let (cache, duplicate, start) = (&cache, &duplicate, &start);
            scope.spawn(move || {
                assert!(
                    cache
                        .verify(Mode::Reuse, &synthetic(duplicate, index), None, || {
                            start.wait();
                            Ok(())
                        })
                        .is_ok()
                );
                for iteration in 0..1024 {
                    let idx = IndexKey {
                        input_index: iteration % 128,
                        ..index
                    };
                    let bytes = bytes(thread_id * 32 + (iteration % 32) as u8);
                    assert!(
                        cache
                            .verify(Mode::Reuse, &synthetic(&bytes, idx), None, || Ok(()))
                            .is_ok()
                    );
                }
            });
        }
    });
    let (entries, payload): (usize, usize) = cache
        .buckets
        .iter()
        .map(|bucket| {
            let bucket = bucket.try_lock().unwrap();
            let entries = bucket.entries.iter().flatten();
            (
                entries.clone().count(),
                entries.map(|r| r.bytes.len()).sum::<usize>(),
            )
        })
        .fold((0, 0), |(n, b), (count, bytes)| (n + count, b + bytes));
    println!(
        "receipt_capacity,{entries},{payload},{}",
        size_of::<Cache>()
    );
    assert!(entries <= BUCKETS * WAYS);
    assert!(size_of::<Cache>() + payload <= BYTE_BUDGET);
}
