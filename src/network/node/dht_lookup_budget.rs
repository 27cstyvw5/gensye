//! One deadline and explicit admission for locally requested DHT lookups.
use std::{future::Future, sync::Arc};
use tokio::{
    sync::{Semaphore, watch},
    time::{Instant, timeout_at},
};

// Includes the executing API request. The periodic refresh uses the same
// single execution slot but does not occupy an API admission slot.
pub(super) const MAX_LOOKUP_REQUESTS: usize = 32;

#[derive(Debug, PartialEq, Eq)]
pub(super) enum LookupFailure {
    Capacity,
    Closed,
    Deadline,
    Shutdown,
}

// spawn_blocking cannot cancel a running verification. Keep its resource
// charge in the worker, even if the async caller times out or is dropped.
pub(super) async fn bounded_verification<T: Send + 'static>(
    jobs: Arc<Semaphore>,
    work: impl FnOnce() -> T + Send + 'static,
) -> Option<T> {
    let permit = jobs.acquire_owned().await.ok()?;
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        work()
    })
    .await
    .ok()
}

pub(super) async fn bounded_lookup<T>(
    requests: &Arc<Semaphore>,
    active: &Arc<Semaphore>,
    mut shutdown: watch::Receiver<bool>,
    deadline: Instant,
    work: impl Future<Output = T>,
) -> Result<T, LookupFailure> {
    if *shutdown.borrow() {
        return Err(LookupFailure::Shutdown);
    }
    let _request = requests
        .clone()
        .try_acquire_owned()
        .map_err(|_| LookupFailure::Capacity)?;
    tokio::select! {
        biased;
        _ = shutdown.changed() => Err(LookupFailure::Shutdown),
        result = timeout_at(deadline, async {
            let _active = active.clone().acquire_owned().await
                .map_err(|_| LookupFailure::Closed)?;
            Ok(work.await)
        }) => result.map_err(|_| LookupFailure::Deadline)?,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;
    use tokio::{
        sync::Notify,
        time::{sleep, timeout},
    };

    fn runtime() -> tokio::runtime::Runtime {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
    }
    fn deadline() -> Instant {
        Instant::now() + Duration::from_secs(2)
    }
    fn budget() -> (
        Arc<Semaphore>,
        Arc<Semaphore>,
        watch::Sender<bool>,
        watch::Receiver<bool>,
    ) {
        let (tx, rx) = watch::channel(false);
        (
            Arc::new(Semaphore::new(MAX_LOOKUP_REQUESTS)),
            Arc::new(Semaphore::new(1)),
            tx,
            rx,
        )
    }

    #[test]
    fn full_occupancy_bounds_waiters_and_cancellation_releases_admission() {
        runtime().block_on(async {
            let (requests, active, _tx, rx) = budget();
            let held = active.clone().acquire_owned().await.unwrap();
            let mut tasks = Vec::new();
            for _ in 0..MAX_LOOKUP_REQUESTS {
                let (r, a, s) = (requests.clone(), active.clone(), rx.clone());
                tasks.push(tokio::spawn(async move {
                    bounded_lookup(&r, &a, s, deadline(), async { 1 }).await
                }));
            }
            tokio::task::yield_now().await;
            assert_eq!(requests.available_permits(), 0);
            for _ in 0..100 {
                assert_eq!(
                    bounded_lookup(&requests, &active, rx.clone(), deadline(), async { 2 }).await,
                    Err(LookupFailure::Capacity)
                );
            }
            tasks.remove(0).abort();
            tokio::task::yield_now().await;
            assert_eq!(requests.available_permits(), 1);
            drop(held);
            for task in tasks {
                assert_eq!(task.await.unwrap(), Ok(1));
            }
            assert_eq!(requests.available_permits(), MAX_LOOKUP_REQUESTS);
            assert_eq!(active.available_permits(), 1);
        });
    }

    #[test]
    fn waiting_and_processing_share_the_same_absolute_deadline() {
        runtime().block_on(async {
            let (requests, active, _tx, rx) = budget();
            let held = active.clone().acquire_owned().await.unwrap();
            let limit = Instant::now() + Duration::from_millis(120);
            let release = tokio::spawn(async move {
                sleep(Duration::from_millis(70)).await;
                drop(held);
            });
            let result = bounded_lookup(&requests, &active, rx, limit, async {
                sleep(Duration::from_millis(90)).await;
                1
            })
            .await;
            assert_eq!(result, Err(LookupFailure::Deadline));
            release.await.unwrap();
            assert_eq!(requests.available_permits(), MAX_LOOKUP_REQUESTS);
            assert_eq!(active.available_permits(), 1);
        });
    }

    #[test]
    fn timeout_while_waiting_never_starts_work() {
        runtime().block_on(async {
            let (requests, active, _tx, rx) = budget();
            let held = active.clone().acquire_owned().await.unwrap();
            let result = bounded_lookup(
                &requests,
                &active,
                rx,
                Instant::now() + Duration::from_millis(20),
                async { panic!("queued work ran") },
            )
            .await;
            assert_eq!(result, Err(LookupFailure::Deadline));
            drop(held);
            assert_eq!(active.available_permits(), 1);
            assert_eq!(requests.available_permits(), MAX_LOOKUP_REQUESTS);
        });
    }

    #[test]
    fn cancellation_after_acquisition_releases_both_budgets() {
        runtime().block_on(async {
            let (requests, active, _tx, rx) = budget();
            let started = Arc::new(Notify::new());
            let notify = started.clone();
            let (r, a) = (requests.clone(), active.clone());
            let task = tokio::spawn(async move {
                bounded_lookup(&r, &a, rx, deadline(), async {
                    notify.notify_one();
                    std::future::pending::<()>().await
                })
                .await
            });
            started.notified().await;
            assert_eq!(active.available_permits(), 0);
            task.abort();
            assert!(task.await.unwrap_err().is_cancelled());
            assert_eq!(active.available_permits(), 1);
            assert_eq!(requests.available_permits(), MAX_LOOKUP_REQUESTS);
        });
    }

    #[test]
    fn errors_and_panics_release_permits_and_allow_honest_progress() {
        runtime().block_on(async {
            let (requests, active, _tx, rx) = budget();
            assert_eq!(
                bounded_lookup(&requests, &active, rx.clone(), deadline(), async {
                    Err::<(), _>("peer failure")
                })
                .await,
                Ok(Err("peer failure"))
            );
            let (r, a, s) = (requests.clone(), active.clone(), rx.clone());
            let task = tokio::spawn(async move {
                bounded_lookup(&r, &a, s, deadline(), async {
                    panic!("injected lookup task failure")
                })
                .await
            });
            assert!(task.await.unwrap_err().is_panic());
            assert_eq!(active.available_permits(), 1);
            assert_eq!(requests.available_permits(), MAX_LOOKUP_REQUESTS);
            assert_eq!(
                bounded_lookup(&requests, &active, rx, deadline(), async { 42 }).await,
                Ok(42)
            );
        });
    }

    #[test]
    fn shutdown_cancels_waiting_and_executing_work_without_deadlock() {
        runtime().block_on(async {
            let (requests, active, tx, rx) = budget();
            let mut tasks = Vec::new();
            for _ in 0..4 {
                let (r, a, s) = (requests.clone(), active.clone(), rx.clone());
                tasks.push(tokio::spawn(async move {
                    bounded_lookup(&r, &a, s, deadline(), std::future::pending::<()>()).await
                }));
            }
            tokio::task::yield_now().await;
            assert_eq!(active.available_permits(), 0);
            tx.send(true).unwrap();
            for task in tasks {
                assert_eq!(
                    timeout(Duration::from_secs(1), task)
                        .await
                        .unwrap()
                        .unwrap(),
                    Err(LookupFailure::Shutdown)
                );
            }
            assert_eq!(requests.available_permits(), MAX_LOOKUP_REQUESTS);
            assert_eq!(active.available_permits(), 1);
            assert_eq!(
                bounded_lookup(&requests, &active, rx, deadline(), async { 1 }).await,
                Err(LookupFailure::Shutdown)
            );
        });
    }

    #[test]
    fn closed_execution_budget_does_not_run_unpermitted_work() {
        runtime().block_on(async {
            let (requests, active, _tx, rx) = budget();
            active.close();
            assert_eq!(
                bounded_lookup(&requests, &active, rx, deadline(), async {
                    panic!("unpermitted work ran")
                })
                .await,
                Err(LookupFailure::Closed)
            );
            assert_eq!(requests.available_permits(), MAX_LOOKUP_REQUESTS);
        });
    }

    #[test]
    fn cancelled_verifier_remains_charged_until_its_worker_finishes() {
        runtime().block_on(async {
            let jobs = Arc::new(Semaphore::new(1));
            let started = Arc::new(Notify::new());
            let notify = started.clone();
            let budget = jobs.clone();
            let (release, wait) = std::sync::mpsc::channel();
            let task = tokio::spawn(async move {
                bounded_verification(budget, move || {
                    notify.notify_one();
                    wait.recv_timeout(Duration::from_secs(2)).unwrap();
                    42
                })
                .await
            });
            started.notified().await;
            task.abort();
            assert!(task.await.unwrap_err().is_cancelled());
            assert_eq!(
                jobs.available_permits(),
                0,
                "detached verification lost its resource charge"
            );
            release.send(()).unwrap();
            timeout(Duration::from_secs(1), async {
                while jobs.available_permits() == 0 {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .unwrap();
            assert_eq!(bounded_verification(jobs.clone(), || 42).await, Some(42));
            assert_eq!(
                bounded_verification(jobs.clone(), || panic!("injected verifier failure")).await,
                None::<()>
            );
            assert_eq!(jobs.available_permits(), 1);
        });
    }
}
