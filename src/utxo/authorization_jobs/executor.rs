use std::{
    io,
    panic::{AssertUnwindSafe, catch_unwind},
    sync::{
        OnceLock,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    thread::{self, Scope, ScopedJoinHandle},
    time::{Duration, Instant},
};

use super::{
    TransactionError,
    policy::{MAX_WORKERS, Observations, STACK_BYTES, Suite},
};

#[derive(Debug, Eq, PartialEq)]
pub(in crate::utxo) enum OperationalFailure {
    QueueBusy,
    ResourceLimit,
    InvalidWorkerCount,
    Allocation,
    Spawn,
    WorkerPanic,
    Cancelled,
    Incomplete,
}

pub(super) struct JobResult {
    pub suite: Suite,
    pub elapsed: Duration,
    pub reused: bool,
    pub verdict: Result<(), TransactionError>,
}

pub(super) struct Run {
    pub outcome: Result<Result<(), TransactionError>, OperationalFailure>,
    pub observations: Observations,
    pub completed: usize,
    pub elapsed: Duration,
    pub longest_busy: Duration,
    pub longest_queue_wait: Duration,
}

#[cfg(test)]
pub(super) fn execute(
    count: usize,
    workers: usize,
    cancelled: &AtomicBool,
    verify: impl Fn(usize) -> JobResult + Sync,
) -> Run {
    execute_until(count, workers, cancelled, &|| false, verify)
}

pub(super) fn execute_until(
    count: usize,
    workers: usize,
    cancelled: &AtomicBool,
    stop: &(dyn Fn() -> bool + Sync),
    verify: impl Fn(usize) -> JobResult + Sync,
) -> Run {
    execute_with(count, workers, cancelled, stop, verify, |_| Ok(()))
}

fn spawn<'scope>(
    scope: &'scope Scope<'scope, '_>,
    work: impl FnOnce() -> Option<Lane> + Send + 'scope,
) -> io::Result<ScopedJoinHandle<'scope, Option<Lane>>> {
    thread::Builder::new()
        .name("gensye-apex-authorization".into())
        .stack_size(STACK_BYTES)
        .spawn_scoped(scope, work)
}

#[derive(Default)]
struct Lane {
    busy: Duration,
    queue_wait: Duration,
}

fn execute_with(
    count: usize,
    workers: usize,
    cancelled: &AtomicBool,
    stop: &(dyn Fn() -> bool + Sync),
    verify: impl Fn(usize) -> JobResult + Sync,
    before_spawn: impl Fn(usize) -> io::Result<()>,
) -> Run {
    let started = Instant::now();
    let mut run = Run {
        outcome: Ok(Ok(())),
        observations: Observations::default(),
        completed: 0,
        elapsed: Duration::ZERO,
        longest_busy: Duration::ZERO,
        longest_queue_wait: Duration::ZERO,
    };
    let cancelled_now = || {
        if stop() {
            cancelled.store(true, Ordering::Release);
        }
        cancelled.load(Ordering::Acquire)
    };
    if cancelled_now() {
        run.outcome = Err(OperationalFailure::Cancelled);
        return run;
    }
    if count == 0 {
        return run;
    }
    if !(1..=MAX_WORKERS).contains(&workers) {
        run.outcome = Err(OperationalFailure::InvalidWorkerCount);
        return run;
    }
    let mut slots = Vec::new();
    if slots.try_reserve_exact(count).is_err() {
        run.outcome = Err(OperationalFailure::Allocation);
        return run;
    }
    slots.resize_with(count, OnceLock::new);

    let next = AtomicUsize::new(0);
    let verify = &verify;
    let lane = || {
        let completed = catch_unwind(AssertUnwindSafe(|| {
            let mut lane = Lane::default();
            while !cancelled_now() {
                let ordinal = next.fetch_add(1, Ordering::Relaxed);
                let Some(slot) = slots.get(ordinal) else {
                    break;
                };
                if cancelled_now() {
                    break;
                }
                lane.queue_wait = lane.queue_wait.max(started.elapsed());
                let result = verify(ordinal);
                lane.busy += result.elapsed;
                // Each ordinal has exactly one owner. Retain the result even
                // after cancellation so a receipt disagreement cannot vanish.
                let _ = slot.set(result);
            }
            lane
        }));
        completed.map_or_else(
            |_| {
                cancelled.store(true, Ordering::Release);
                None
            },
            Some,
        )
    };

    thread::scope(|scope| {
        let mut handles = [const { None }; MAX_WORKERS];
        for (index, handle) in handles.iter_mut().take(workers).enumerate() {
            match before_spawn(index).and_then(|()| spawn(scope, &lane)) {
                Ok(worker) => *handle = Some(worker),
                Err(_) => {
                    run.outcome = Err(OperationalFailure::Spawn);
                    cancelled.store(true, Ordering::Release);
                    break;
                }
            }
        }
        for worker in handles.into_iter().flatten() {
            if let Ok(Some(stats)) = worker.join() {
                run.longest_busy = run.longest_busy.max(stats.busy);
                run.longest_queue_wait = run.longest_queue_wait.max(stats.queue_wait);
            } else if run.outcome.is_ok() {
                run.outcome = Err(OperationalFailure::WorkerPanic);
            }
        }
    });

    run.elapsed = started.elapsed();
    if run.outcome.is_ok() && cancelled_now() {
        run.outcome = Err(OperationalFailure::Cancelled);
    }
    let mut first_error = None;
    let mut divergence = None;
    for result in slots.into_iter().filter_map(OnceLock::into_inner) {
        run.completed += 1;
        if result.verdict.is_ok() {
            run.observations
                .record(result.suite, result.elapsed, result.reused);
        }
        if let Err(error) = result.verdict {
            if matches!(error, TransactionError::ReceiptVerificationDivergence(_)) {
                divergence.get_or_insert_with(|| error.clone());
            }
            first_error.get_or_insert(error);
        }
    }
    if let Some(error) = divergence {
        run.outcome = Ok(Err(error));
    } else if run.outcome.is_ok() {
        run.outcome = if run.completed == count {
            Ok(first_error.map_or(Ok(()), Err))
        } else {
            Err(OperationalFailure::Incomplete)
        };
    }
    run
}

pub(super) const RESULT_BYTES: usize = size_of::<OnceLock<JobResult>>();

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Barrier;

    fn result(verdict: Result<(), TransactionError>) -> JobResult {
        JobResult {
            suite: Suite::Ml,
            elapsed: Duration::from_micros(100),
            reused: false,
            verdict,
        }
    }

    #[test]
    fn completion_order_cannot_change_first_error() {
        let later_completed = Barrier::new(2);
        let run = execute(3, 2, &AtomicBool::new(false), |index| {
            if index == 0 {
                later_completed.wait();
                return result(Err(TransactionError::InvalidSignature(7)));
            }
            if index == 2 {
                // The worker has already published ordinal 1 into its slot.
                later_completed.wait();
            }
            result(Err(TransactionError::InvalidSignature(index)))
        });
        assert_eq!(run.completed, 3);
        assert_eq!(run.outcome, Ok(Err(TransactionError::InvalidSignature(7))));
    }

    #[test]
    fn worker_creation_failure_and_panic_are_operational() {
        let run = execute_with(
            4,
            2,
            &AtomicBool::new(false),
            &|| false,
            |_| result(Ok(())),
            |index| {
                if index == 1 {
                    Err(io::Error::other("injected"))
                } else {
                    Ok(())
                }
            },
        );
        assert_eq!(run.outcome, Err(OperationalFailure::Spawn));
        let run = execute(2, 2, &AtomicBool::new(false), |_| {
            panic!("injected worker panic")
        });
        assert_eq!(run.outcome, Err(OperationalFailure::WorkerPanic));
    }

    #[test]
    fn impossible_result_capacity_fails_before_dispatch() {
        let run = execute(usize::MAX, 1, &AtomicBool::new(false), |_| {
            panic!("failed allocation must stop admission")
        });
        assert_eq!(run.outcome, Err(OperationalFailure::Allocation));
        assert_eq!(run.completed, 0);
    }

    #[test]
    fn nonempty_work_requires_a_valid_worker_count() {
        for workers in [0, MAX_WORKERS + 1] {
            let run = execute(1, workers, &AtomicBool::new(false), |_| {
                panic!("invalid worker count must stop dispatch")
            });
            assert_eq!(run.completed, 0);
            assert_eq!(run.outcome, Err(OperationalFailure::InvalidWorkerCount));
        }
        let empty = execute(0, 0, &AtomicBool::new(false), |_| {
            panic!("empty work must not dispatch")
        });
        assert_eq!(empty.outcome, Ok(Ok(())));
    }

    #[test]
    fn cancellation_before_during_and_after_provider_work() {
        let stop = AtomicBool::new(true);
        let run = execute(1, 1, &stop, |_| panic!("no dispatch after cancellation"));
        assert_eq!(run.outcome, Err(OperationalFailure::Cancelled));
        assert_eq!(run.completed, 0);

        stop.store(false, Ordering::Release);
        let provider = Barrier::new(2);
        let run = thread::scope(|scope| {
            let joiner = scope.spawn(|| {
                provider.wait();
                stop.store(true, Ordering::Release);
                provider.wait();
            });
            let run = execute(2, 1, &stop, |index| {
                assert_eq!(index, 0);
                provider.wait();
                provider.wait();
                result(Ok(()))
            });
            joiner.join().unwrap();
            run
        });
        assert_eq!(run.completed, 1);
        assert_eq!(run.outcome, Err(OperationalFailure::Cancelled));

        stop.store(false, Ordering::Release);
        let run = execute(3, 1, &stop, |index| {
            if index == 1 {
                // This lane already published ordinal zero to its slot.
                stop.store(true, Ordering::Release);
            }
            result(Ok(()))
        });
        assert_eq!(run.completed, 2);
        assert_eq!(run.outcome, Err(OperationalFailure::Cancelled));
    }

    #[test]
    fn cancellation_cannot_hide_receipt_divergence() {
        let stop = AtomicBool::new(false);
        let run = execute(2, 1, &stop, |_| {
            stop.store(true, Ordering::Release);
            result(Err(TransactionError::ReceiptVerificationDivergence(3)))
        });
        assert_eq!(run.completed, 1);
        assert_eq!(
            run.outcome,
            Ok(Err(TransactionError::ReceiptVerificationDivergence(3)))
        );
    }
}
