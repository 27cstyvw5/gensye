use std::sync::{Mutex, MutexGuard, OnceLock, atomic::AtomicBool};

use super::{
    JobSink, PreparedAuthorization, PreparedJob, TransactionError,
    executor::{self, OperationalFailure},
    policy::{Config, MAX_JOBS, MAX_WORKERS, Observations, Plan, Policy, STACK_BYTES, Suite},
    receipts, resources,
};
use crate::{Block, post_quantum, transaction};

// The canonical validator and mining-template builder retain their existing
// admission lanes. A busy speculative lane has no waiters or queued blocks.
static PENDING: Mutex<()> = Mutex::new(());
static CONTROLLER: Mutex<Option<Policy>> = Mutex::new(None);

#[derive(Debug)]
pub(in crate::utxo) enum ShadowFailure {
    Operational(OperationalFailure),
    Validation(TransactionError),
}

pub(in crate::utxo) fn config() -> Option<Config> {
    static CONFIG: OnceLock<Option<Config>> = OnceLock::new();
    *CONFIG.get_or_init(Config::from_env)
}

#[cfg(test)]
pub(in crate::utxo) fn shadow_workers() -> Option<usize> {
    config().map(|settings| match settings.mode {
        super::policy::Mode::Fixed(workers) => workers,
        super::policy::Mode::Adaptive => 0,
    })
}

pub(in crate::utxo) fn plan(
    config: Config,
    block: &Block,
    input_count: usize,
    state_bytes: usize,
) -> Plan {
    if input_count > config.max_jobs || input_count == 0 {
        return Plan::default();
    }
    let Some(bytes) = base_bytes(input_count, state_bytes) else {
        return Plan::default();
    };
    let Ok(mut controller) = CONTROLLER.try_lock() else {
        return Plan::default();
    };
    let policy = controller.get_or_insert_with(Policy::default);
    // Only the reservation holder plans a shadow. Recheck system headroom
    // for this batch before allocating the private overlay or worker stacks.
    let limit = config.worker_limit(resources::snapshot(), input_count, bytes);
    let suites = block.transactions.iter().skip(1).flat_map(|tx| {
        tx.inputs
            .iter()
            .map(|input| suite_hint(input.unlocking_data.len()))
    });
    policy.select(
        config.mode,
        limit,
        suites,
        receipts::reuse_enabled(),
        config.mining_reserve > 0,
    )
}

// Witness length supplies a cost hint before shadow allocations. Verification
// always uses the ownership-bound typed job produced by the native preflight.
fn suite_hint(bytes: usize) -> Suite {
    const MIXED: usize =
        1 + post_quantum::PQ_UNLOCKING_DATA_LENGTH + post_quantum::SLH_UNLOCKING_DATA_LENGTH;
    match bytes {
        transaction::UNLOCKING_DATA_LENGTH => Suite::Classical,
        post_quantum::PQ_UNLOCKING_DATA_LENGTH => Suite::Ml,
        post_quantum::HYBRID_UNLOCKING_DATA_LENGTH => Suite::ClassicalMl,
        post_quantum::SLH_UNLOCKING_DATA_LENGTH => Suite::Slh,
        post_quantum::SLH_HYBRID_UNLOCKING_DATA_LENGTH => Suite::ClassicalSlh,
        MIXED => Suite::MlSlh,
        _ => Suite::Classical,
    }
}

fn base_bytes(input_count: usize, state_bytes: usize) -> Option<usize> {
    // Both job and per-transaction preflight vectors use inline witnesses.
    // The block and base are borrowed. Count their new shadow allocations,
    // including the result slots and queue control, separately from stacks.
    const ENTRY_BYTES: usize = size_of::<PreparedJob>()
        + size_of::<PreparedAuthorization>()
        + executor::RESULT_BYTES
        + 4 * size_of::<usize>();
    input_count
        .checked_mul(ENTRY_BYTES)?
        .checked_add(state_bytes)?
        .checked_add(receipts::reserved_bytes())?
        .checked_add(8_192)
}

pub(in crate::utxo) struct Batch {
    pub sink: JobSink<'static>,
    bytes: usize,
    workers: usize,
    // Dropped after the shadow overlay, the result slots and all scoped workers.
    _reservation: ShadowReservation,
}

pub(in crate::utxo) struct ShadowReservation {
    _guard: MutexGuard<'static, ()>,
}

impl ShadowReservation {
    pub fn try_acquire() -> Result<Self, OperationalFailure> {
        PENDING
            .try_lock()
            .map(|guard| Self { _guard: guard })
            .map_err(|_| OperationalFailure::QueueBusy)
    }

    pub fn prepare(
        self,
        input_count: usize,
        state_bytes: usize,
        workers: usize,
        budget: usize,
    ) -> Result<Batch, OperationalFailure> {
        if !(1..=MAX_WORKERS).contains(&workers) {
            return Err(OperationalFailure::InvalidWorkerCount);
        }
        if input_count > MAX_JOBS {
            return Err(OperationalFailure::ResourceLimit);
        }
        let bytes = base_bytes(input_count, state_bytes)
            .and_then(|bytes| bytes.checked_add(workers.checked_mul(STACK_BYTES)?))
            .filter(|&bytes| bytes <= budget)
            .ok_or(OperationalFailure::ResourceLimit)?;
        let mut jobs = Vec::new();
        jobs.try_reserve_exact(input_count)
            .map_err(|_| OperationalFailure::Allocation)?;
        Ok(Batch {
            sink: JobSink::Deferred {
                jobs,
                limit: input_count,
            },
            bytes,
            workers,
            _reservation: self,
        })
    }
}

impl Batch {
    pub fn verify(
        &self,
        plan: Plan,
        stop: &(dyn Fn() -> bool + Sync),
        metrics: bool,
    ) -> Result<(), ShadowFailure> {
        let JobSink::Deferred { jobs, .. } = &self.sink else {
            unreachable!()
        };
        debug_assert!(jobs.windows(2).all(|pair| {
            (pair[0].transaction_index, pair[0].input_index)
                < (pair[1].transaction_index, pair[1].input_index)
        }));
        if jobs.is_empty() {
            return Ok(());
        }
        let workers = self.workers.min(jobs.len());
        let cancelled = AtomicBool::new(false);
        let run = executor::execute_until(jobs.len(), workers, &cancelled, stop, |index| {
            jobs[index].verify_timed(Some(&cancelled))
        });
        if metrics {
            let hits: u64 = run
                .observations
                .suites
                .iter()
                .map(|sample| sample.hits)
                .sum();
            let misses: u64 = run
                .observations
                .suites
                .iter()
                .map(|sample| sample.misses)
                .sum();
            eprintln!(
                "apex_scheduler,shadow,workers={workers},admitted={},completed={},bytes={},serial_us={},predicted_us={},worker_us={},longest_busy_us={},longest_wait_us={},receipt_hits={hits},timed_native={misses}",
                jobs.len(),
                run.completed,
                self.bytes,
                plan.serial_us,
                plan.predicted_us,
                run.elapsed.as_micros(),
                run.longest_busy.as_micros(),
                run.longest_queue_wait.as_micros(),
            );
        }
        if matches!(run.outcome, Ok(Ok(())))
            && let Ok(mut controller) = CONTROLLER.try_lock()
            && let Some(policy) = controller.as_mut()
        {
            policy.observe(run.observations);
            policy.observe_overhead(workers, run.elapsed, run.longest_busy);
        }
        run.outcome
            .map_err(ShadowFailure::Operational)?
            .map_err(ShadowFailure::Validation)
    }
}

pub(in crate::utxo) fn record_serial(observations: Observations) {
    if let Ok(mut controller) = CONTROLLER.try_lock()
        && let Some(policy) = controller.as_mut()
    {
        policy.observe(observations);
    }
}

pub(in crate::utxo) fn record_shadow(block: &Block, outcome: &str) {
    static LOG: OnceLock<bool> = OnceLock::new();
    if outcome == "divergence"
        || *LOG
            .get_or_init(|| std::env::var("GENSYE_APEX_SHADOW_LOG").is_ok_and(|value| value == "1"))
    {
        eprintln!(
            "apex_shadow,{},{},{},{outcome}",
            block.header.height,
            block.header.previous_block_hash,
            block.hash()
        );
    }
}

#[cfg(test)]
static RESERVATION_TEST: Mutex<()> = Mutex::new(());

#[cfg(test)]
#[test]
fn process_reservation_bound_and_serial_retry() {
    const BUDGET: usize = 16 * super::policy::MIB;
    let _test = RESERVATION_TEST.lock().unwrap();
    let prepare = |count, state_bytes, workers| {
        ShadowReservation::try_acquire()?.prepare(count, state_bytes, workers, BUDGET)
    };
    assert!(matches!(
        prepare(usize::MAX, 0, 1),
        Err(OperationalFailure::ResourceLimit)
    ));
    assert!(matches!(
        prepare(1, BUDGET, 1),
        Err(OperationalFailure::ResourceLimit)
    ));
    assert!(matches!(
        prepare(1, usize::MAX, 1),
        Err(OperationalFailure::ResourceLimit)
    ));
    for workers in [0, MAX_WORKERS + 1] {
        assert!(matches!(
            prepare(1, 0, workers),
            Err(OperationalFailure::InvalidWorkerCount)
        ));
    }
    let first = prepare(2, 0, 1).unwrap();
    assert!(
        std::thread::spawn(|| matches!(
            ShadowReservation::try_acquire(),
            Err(OperationalFailure::QueueBusy)
        ))
        .join()
        .unwrap()
    );
    drop(first);
    assert!(prepare(2, 0, 1).is_ok());
}

#[cfg(test)]
#[test]
fn reservation_covers_a_cancelled_running_provider_until_join() {
    use std::{
        sync::{Barrier, atomic::Ordering},
        thread,
        time::Duration,
    };

    const BUDGET: usize = 16 * super::policy::MIB;
    let _test = RESERVATION_TEST.lock().unwrap();
    let batch = ShadowReservation::try_acquire()
        .unwrap()
        .prepare(1, 0, 1, BUDGET)
        .unwrap();
    let gate = Barrier::new(2);
    let cancelled = AtomicBool::new(false);
    thread::scope(|scope| {
        let competitor = scope.spawn(|| {
            gate.wait();
            cancelled.store(true, Ordering::Release);
            let blocked = matches!(
                ShadowReservation::try_acquire(),
                Err(OperationalFailure::QueueBusy)
            );
            gate.wait();
            assert!(blocked);
        });
        let run = executor::execute(1, 1, &cancelled, |_| {
            gate.wait();
            gate.wait();
            executor::JobResult {
                suite: Suite::Ml,
                elapsed: Duration::from_micros(1),
                reused: false,
                verdict: Ok(()),
            }
        });
        competitor.join().unwrap();
        assert_eq!(run.outcome, Err(OperationalFailure::Cancelled));
    });
    drop(batch);
    assert!(ShadowReservation::try_acquire().is_ok());
}
