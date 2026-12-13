use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
        mpsc::{self, Receiver},
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

use crate::{
    config::Config,
    protocol::{self, Outcome, Rpc, Submission, Template},
};

const CANCEL_CHECK: u64 = 4096;
const RECONCILIATION_BUDGET: Duration = Duration::from_secs(60);

// Poll the node normally, but don't tear down GPU initialization just because
// its wall-clock timestamp advanced. Keep hashing for at most 30 seconds on
// otherwise identical, still-valid work. Parent/body/target changes preempt it.
fn retain_gpu_work(active: &Template, fresh: &Template) -> bool {
    let old_time = u64::from_le_bytes(active.header[76..84].try_into().unwrap());
    let new_time = u64::from_le_bytes(fresh.header[76..84].try_into().unwrap());
    active.wall_clock
        && fresh.wall_clock
        && active.parent == fresh.parent
        && active.target == fresh.target
        && active.height == fresh.height
        && (fresh.min_timestamp..=fresh.max_timestamp).contains(&old_time)
        && new_time.checked_sub(old_time).is_some_and(|age| age <= 30)
        && active.block.len() >= 124
        && fresh.block.len() >= 124
        && active.block[..76] == fresh.block[..76]
        && active.block[84..] == fresh.block[84..]
}

#[derive(Debug)]
enum WorkerMessage {
    Found {
        generation: u64,
        worker: usize,
        nonce: u64,
        hash: [u8; 32],
    },
    Exhausted,
}

struct Job {
    generation: u64,
    template: Template,
    receiver: Receiver<WorkerMessage>,
    threads: Vec<JoinHandle<()>>,
    cancelled: Arc<AtomicBool>,
    hashes: Arc<AtomicU64>,
    exhausted: usize,
}

struct Pending {
    candidate: Vec<u8>,
    height: u64,
    hash: [u8; 32],
    since: Instant,
}

impl Job {
    fn start_accelerated(
        template: Template,
        config: &Config,
        generation: &Arc<AtomicU64>,
    ) -> Result<Self, String> {
        if !(1..=65536).contains(&config.gpu_batch) {
            return Err("GPU batch must be 1..65536".into());
        }
        if config.backend == crate::config::Backend::Cpu {
            return Self::start_partition(
                template,
                config.workers,
                generation,
                config.process_index,
                config.process_count,
            );
        }
        let (mut nonce, stride) =
            crate::pow::nonce_lane(config.process_index, config.process_count, 0, 1)
                .ok_or("invalid GPU process partition")?;
        let number = generation.fetch_add(1, Ordering::AcqRel).wrapping_add(1);
        let cancelled = Arc::new(AtomicBool::new(false));
        let hashes = Arc::new(AtomicU64::new(0));
        let (sender, receiver) = mpsc::channel();
        let worker_cancelled = cancelled.clone();
        let worker_hashes = hashes.clone();
        let worker_generation = generation.clone();
        let header = template.header;
        let target = template.target;
        let device = config.device;
        let batch = config.gpu_batch;
        let thread = thread::Builder::new().name("gensye-opencl".into()).spawn(move || {
            let mut gpu = match crate::opencl::OpenCl::new(device) {
                Ok(gpu) => { eprintln!("OpenCL device {device} self-test passed; mining with CPU solution verification"); Some(gpu) }
                Err(error) => { eprintln!("OpenCL unavailable: {error}; falling back to one CPU worker in the same process lane"); None }
            };
            let mut prepared = crate::pow::PreparedHeader::new(&header);
            while !worker_cancelled.load(Ordering::Acquire) && worker_generation.load(Ordering::Acquire) == number {
                let count = ((u64::MAX - nonce) / stride).min(batch as u64 - 1) as usize + 1;
                let (found, processed) = if let Some(engine) = gpu.as_mut() {
                    match engine.scan(&header, &target, nonce, stride, count) {
                        Ok(found) => (found, count),
                        Err(error) => {
                            eprintln!("OpenCL search failed: {error}; CPU fallback rechecks the failed batch");
                            gpu = None;
                            continue;
                        }
                    }
                } else {
                    let mut found = None;
                    let mut processed = 0;
                    for i in 0..count {
                        if i.is_multiple_of(CANCEL_CHECK as usize) && (worker_cancelled.load(Ordering::Acquire)
                            || worker_generation.load(Ordering::Acquire) != number) { break; }
                        let candidate = nonce + i as u64 * stride;
                        let hash = prepared.hash(candidate);
                        processed += 1;
                        if hash <= target { found = Some((candidate, hash)); break; }
                    }
                    (found, processed)
                };
                worker_hashes.fetch_add(processed as u64, Ordering::Relaxed);
                if worker_cancelled.load(Ordering::Acquire) || worker_generation.load(Ordering::Acquire) != number { break; }
                if let Some((nonce, hash)) = found {
                    let _ = sender.send(WorkerMessage::Found { generation: number, worker: 0, nonce, hash });
                    return;
                }
                let last = nonce + (count - 1) as u64 * stride;
                match last.checked_add(stride) {
                    Some(next) => nonce = next,
                    None => { let _ = sender.send(WorkerMessage::Exhausted); return; }
                }
            }
        }).map_err(|error| format!("could not start GPU worker: {error}"))?;
        Ok(Self {
            generation: number,
            template,
            receiver,
            threads: vec![thread],
            cancelled,
            hashes,
            exhausted: 0,
        })
    }

    #[cfg(test)]
    fn start(
        template: Template,
        workers: usize,
        generation: &Arc<AtomicU64>,
    ) -> Result<Self, String> {
        Self::start_partition(template, workers, generation, 0, 1)
    }

    fn start_partition(
        template: Template,
        workers: usize,
        generation: &Arc<AtomicU64>,
        process: u64,
        processes: u64,
    ) -> Result<Self, String> {
        if crate::pow::nonce_lane(process, processes, 0, workers as u64).is_none() {
            return Err("invalid mining process partition".into());
        }
        let number = generation.fetch_add(1, Ordering::AcqRel).wrapping_add(1);
        let cancelled = Arc::new(AtomicBool::new(false));
        let hashes = Arc::new(AtomicU64::new(0));
        let winner = Arc::new(AtomicBool::new(false));
        let (sender, receiver) = mpsc::channel();
        let mut threads = Vec::with_capacity(workers);
        for worker in 0..workers {
            let mut prepared = crate::pow::PreparedHeader::new(&template.header);
            let target = template.target;
            let cancelled_worker = Arc::clone(&cancelled);
            let hashes_worker = Arc::clone(&hashes);
            let winner_worker = Arc::clone(&winner);
            let generation_worker = Arc::clone(generation);
            let sender_worker = sender.clone();
            let thread = thread::Builder::new()
                .name(format!("gensye-pow-{worker}"))
                .spawn(move || {
                    let (mut nonce, stride) =
                        crate::pow::nonce_lane(process, processes, worker as u64, workers as u64)
                            .expect("validated partition");
                    let mut batch = 0_u64;
                    loop {
                        if batch == 0
                            && (cancelled_worker.load(Ordering::Acquire)
                                || generation_worker.load(Ordering::Acquire) != number)
                        {
                            break;
                        }
                        let hash = prepared.hash(nonce);
                        batch += 1;
                        if hash <= target {
                            hashes_worker.fetch_add(batch, Ordering::Relaxed);
                            batch = 0;
                            if !cancelled_worker.load(Ordering::Acquire)
                                && generation_worker.load(Ordering::Acquire) == number
                                && winner_worker
                                    .compare_exchange(
                                        false,
                                        true,
                                        Ordering::AcqRel,
                                        Ordering::Acquire,
                                    )
                                    .is_ok()
                            {
                                let _ = sender_worker.send(WorkerMessage::Found {
                                    generation: number,
                                    worker,
                                    nonce,
                                    hash,
                                });
                            }
                            break;
                        }
                        if batch == CANCEL_CHECK {
                            hashes_worker.fetch_add(batch, Ordering::Relaxed);
                            batch = 0;
                        }
                        match next_nonce(nonce, stride) {
                            Some(next) => nonce = next,
                            None => {
                                hashes_worker.fetch_add(batch, Ordering::Relaxed);
                                batch = 0;
                                let _ = sender_worker.send(WorkerMessage::Exhausted);
                                break;
                            }
                        }
                    }
                    if batch > 0 && batch < CANCEL_CHECK {
                        hashes_worker.fetch_add(batch, Ordering::Relaxed);
                    }
                });
            match thread {
                Ok(handle) => threads.push(handle),
                Err(error) => {
                    cancelled.store(true, Ordering::Release);
                    for handle in threads {
                        let _ = handle.join();
                    }
                    return Err(format!("could not start CPU worker {worker}: {error}"));
                }
            }
        }
        drop(sender);
        Ok(Self {
            generation: number,
            template,
            receiver,
            threads,
            cancelled,
            hashes,
            exhausted: 0,
        })
    }

    fn stop(mut self, generation: &AtomicU64) -> Result<u64, String> {
        self.cancelled.store(true, Ordering::Release);
        generation.fetch_add(1, Ordering::AcqRel);
        let mut panic_count = 0;
        for handle in self.threads.drain(..) {
            if handle.join().is_err() {
                panic_count += 1;
            }
        }
        if panic_count > 0 {
            return Err(format!("{panic_count} mining worker(s) panicked"));
        }
        Ok(self.hashes.load(Ordering::Relaxed))
    }
}

pub struct Miner {
    config: Config,
    rpc: Rpc,
    shutdown: Arc<AtomicBool>,
    generation: Arc<AtomicU64>,
    submitted: u64,
    accepted: u64,
    hash_total: u64,
    pending: Option<Pending>,
}

impl Miner {
    pub fn new(config: Config, shutdown: Arc<AtomicBool>) -> Self {
        let rpc = Rpc::new(config.endpoint, config.timeout);
        Self {
            config,
            rpc,
            shutdown,
            generation: Arc::new(AtomicU64::new(0)),
            submitted: 0,
            accepted: 0,
            hash_total: 0,
            pending: None,
        }
    }

    pub fn run(&mut self) -> Result<(), String> {
        println!(
            "startup api=gensye-mining-v1 network={} network_id={} rpc={} workers={} refresh_seconds={} address={} ",
            self.config.network.name(),
            self.config.network.id(),
            self.config.endpoint,
            self.config.workers,
            self.config.refresh.as_secs(),
            self.config.address
        );
        let mut backoff = Duration::from_secs(1);
        let mut job: Option<Job> = None;
        let mut next_refresh = Instant::now();
        let mut next_report = Instant::now() + self.config.report;
        let mut last_report = Instant::now();
        let mut last_hashes = 0_u64;
        while !self.shutdown.load(Ordering::Acquire) {
            if self
                .config
                .max_blocks
                .is_some_and(|limit| self.accepted >= limit)
            {
                break;
            }
            if self.pending.is_some() {
                if self.reconcile_pending()? {
                    backoff = Duration::from_secs(1);
                    next_refresh = Instant::now();
                } else {
                    sleep_interruptible(&self.shutdown, backoff);
                    backoff = (backoff * 2).min(Duration::from_secs(30));
                    continue;
                }
            }
            let now = Instant::now();
            if now >= next_refresh {
                match self.refresh(job.as_ref()) {
                    Ok(Some(template)) => {
                        if let Some(old) = job.take() {
                            self.hash_total =
                                self.hash_total.saturating_add(old.stop(&self.generation)?);
                        }
                        println!(
                            "new_work height={} parent={} template={} target={} workers={}",
                            template.height,
                            protocol::hex(&template.parent),
                            protocol::hex(&template.id),
                            protocol::hex(&template.target),
                            self.config.workers
                        );
                        job = Some(Job::start_accelerated(
                            template,
                            &self.config,
                            &self.generation,
                        )?);
                        backoff = Duration::from_secs(1);
                        next_refresh = Instant::now() + self.config.refresh;
                    }
                    Ok(None) => {
                        backoff = Duration::from_secs(1);
                        next_refresh = Instant::now() + self.config.refresh;
                    }
                    Err(error) => {
                        if let Some(old) = job.take() {
                            self.hash_total =
                                self.hash_total.saturating_add(old.stop(&self.generation)?);
                        }
                        if error.contains("identity") || error.contains("mismatch") {
                            return Err(error);
                        }
                        eprintln!(
                            "RPC/template unavailable: {error}; retrying in {}s",
                            backoff.as_secs()
                        );
                        next_refresh = Instant::now() + backoff;
                        backoff = (backoff * 2).min(Duration::from_secs(30));
                    }
                }
            }
            if let Some(active) = job.as_mut() {
                let wait = next_refresh
                    .saturating_duration_since(Instant::now())
                    .min(next_report.saturating_duration_since(Instant::now()))
                    .min(Duration::from_millis(200));
                match active.receiver.recv_timeout(wait) {
                    Ok(WorkerMessage::Found {
                        generation,
                        worker,
                        nonce,
                        hash,
                    }) => {
                        if generation != active.generation {
                            continue;
                        }
                        let finished = job.take().expect("active job");
                        let mut candidate = finished.template.block.clone();
                        candidate[116..124].copy_from_slice(&nonce.to_le_bytes());
                        let height = finished.template.height;
                        let parent = finished.template.parent;
                        self.hash_total = self
                            .hash_total
                            .saturating_add(finished.stop(&self.generation)?);
                        println!(
                            "solution height={height} worker={worker} nonce={nonce} hash={}",
                            protocol::hex(&hash)
                        );
                        self.submit_candidate(&candidate, height, parent, hash)?;
                        if self
                            .config
                            .max_blocks
                            .is_some_and(|limit| self.accepted >= limit)
                        {
                            break;
                        }
                        next_refresh = Instant::now();
                    }
                    Ok(WorkerMessage::Exhausted) => {
                        active.exhausted += 1;
                        if active.exhausted == active.threads.len() {
                            let finished = job.take().expect("active job");
                            self.hash_total = self
                                .hash_total
                                .saturating_add(finished.stop(&self.generation)?);
                            eprintln!("nonce range exhausted; requesting fresh node work");
                            next_refresh = Instant::now();
                        }
                    }
                    Err(mpsc::RecvTimeoutError::Disconnected) => {
                        return Err("all mining workers exited unexpectedly".into());
                    }
                    Err(mpsc::RecvTimeoutError::Timeout) => {}
                }
            } else {
                sleep_interruptible(&self.shutdown, Duration::from_millis(200));
            }
            if Instant::now() >= next_report {
                let active_hashes = job
                    .as_ref()
                    .map(|j| j.hashes.load(Ordering::Relaxed))
                    .unwrap_or(0);
                let total = self.hash_total.saturating_add(active_hashes);
                let elapsed = last_report.elapsed().as_secs_f64();
                println!(
                    "speed_hps={:.0} hashes={} submitted={} accepted={}",
                    (total.saturating_sub(last_hashes)) as f64 / elapsed.max(0.001),
                    total,
                    self.submitted,
                    self.accepted
                );
                last_hashes = total;
                last_report = Instant::now();
                next_report = Instant::now() + self.config.report;
            }
        }
        if let Some(old) = job {
            self.hash_total = self.hash_total.saturating_add(old.stop(&self.generation)?);
        }
        println!(
            "shutdown hashes={} submitted={} accepted={} unresolved_submission={}",
            self.hash_total,
            self.submitted,
            self.accepted,
            self.pending.is_some()
        );
        Ok(())
    }

    fn refresh(&self, active: Option<&Job>) -> Result<Option<Template>, String> {
        let status = self.rpc.status(self.config.network)?;
        let template = self
            .rpc
            .template(&self.config.address, self.config.network)?;
        let template = match self.config.clock_offset_secs {
            Some(offset) => template.with_clock_offset(
                offset,
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map_err(|_| "wall clock precedes epoch")?
                    .as_secs(),
            )?,
            None => template,
        };
        if template.height != status.height.checked_add(1).ok_or("node height overflow")?
            || template.parent != status.tip
        {
            return Err("template is stale against current node tip".into());
        }
        if active.is_some_and(|job| {
            (job.template.id == template.id && job.template.block == template.block)
                || (self.config.backend == crate::config::Backend::OpenCl
                    && retain_gpu_work(&job.template, &template))
        }) {
            return Ok(None);
        }
        Ok(Some(template))
    }

    fn submit_candidate(
        &mut self,
        candidate: &[u8],
        height: u64,
        parent: [u8; 32],
        hash: [u8; 32],
    ) -> Result<(), String> {
        if protocol::sha256d(&candidate[..124]) != hash {
            return Err("worker solution hash mismatch".into());
        }
        let before = match self.rpc.status(self.config.network) {
            Ok(status) => status,
            Err(error) => {
                eprintln!("solution held: status unavailable before submission: {error}");
                return Ok(());
            }
        };
        if before.tip != parent || before.height.checked_add(1) != Some(height) {
            eprintln!("stale solution discarded at height {height}; node tip changed");
            return Ok(());
        }
        self.submitted = self.submitted.saturating_add(1);
        match self.rpc.submit(candidate) {
            Ok(reply) => self.handle_reply(reply, candidate, height, hash),
            Err(error) if error.starts_with("submission protocol violation:") => Err(error),
            Err(error) => {
                eprintln!("submission outcome unknown: {error}; reconciling node state");
                self.set_pending(candidate, height, hash)
            }
        }
    }

    fn handle_reply(
        &mut self,
        reply: Submission,
        candidate: &[u8],
        height: u64,
        hash: [u8; 32],
    ) -> Result<(), String> {
        if reply.hash != hash {
            return Err("submission hash does not match candidate".into());
        }
        println!(
            "submission height={height} hash={} status={:?} stale_tip={:?}",
            protocol::hex(&hash),
            reply.outcome,
            reply.stale_tip
        );
        match reply.outcome {
            Outcome::Canonical => {
                if reply.active_tip != Some(hash) || reply.stale_tip != Some(false) {
                    return Err("canonical reply has inconsistent tip context".into());
                }
                self.set_pending(candidate, height, hash)?;
            }
            Outcome::Side
            | Outcome::Deferred
            | Outcome::Duplicate
            | Outcome::Orphan
            | Outcome::Capacity
            | Outcome::StaleRetryExhausted
            | Outcome::DurableFailure
            | Outcome::InternalFailure
            | Outcome::Shutdown => {
                if reply.outcome == Outcome::Side
                    && (reply.stale_tip != Some(true) || reply.active_tip == Some(hash))
                {
                    return Err("side reply has inconsistent tip context".into());
                }
                if matches!(
                    reply.outcome,
                    Outcome::DurableFailure | Outcome::InternalFailure | Outcome::Shutdown
                ) {
                    self.set_pending(candidate, height, hash)?;
                }
            }
            Outcome::InvalidPow
            | Outcome::InvalidTarget
            | Outcome::InvalidTimestamp
            | Outcome::InvalidMerkleRoot
            | Outcome::InvalidTransactionOrCoinbase
            | Outcome::InvalidBlock => {
                return Err(format!(
                    "node rejected locally checked block: {:?}",
                    reply.outcome
                ));
            }
        }
        Ok(())
    }

    fn set_pending(&mut self, candidate: &[u8], height: u64, hash: [u8; 32]) -> Result<(), String> {
        self.pending = Some(Pending {
            candidate: candidate.to_vec(),
            height,
            hash,
            since: Instant::now(),
        });
        self.reconcile_pending()?;
        Ok(())
    }

    /// Returns true only when the ambiguous submission has been resolved.
    fn reconcile_pending(&mut self) -> Result<bool, String> {
        let pending = self.pending.as_ref().expect("pending candidate exists");
        // Bound the whole reconciliation, including repeated connection,
        // capacity and status errors. Previously only a successful "not
        // found" response checked this budget, so RPC failure could suspend
        // hashing forever after one ambiguous submission.
        if pending.since.elapsed() >= RECONCILIATION_BUDGET {
            eprintln!(
                "submission reconciliation budget exhausted; unresolved height={} hash={}; requesting fresh work without claiming acceptance",
                pending.height,
                protocol::hex(&pending.hash)
            );
            self.pending = None;
            return Ok(true);
        }
        let observed = match self.rpc.block(&pending.hash) {
            Ok(value) => value,
            Err(error) => {
                eprintln!("submission still unconfirmed: {error}");
                return Ok(false);
            }
        };
        let Some(bytes) = observed else {
            eprintln!("submission not yet found at node; retrying reconciliation");
            return Ok(false);
        };
        if bytes != pending.candidate {
            return Err("node returned different bytes for solution hash".into());
        }
        let status = match self.rpc.status(self.config.network) {
            Ok(status) => status,
            Err(error) if error.contains("mismatch") => return Err(error),
            Err(error) => {
                eprintln!("submission known but active chain unavailable: {error}");
                return Ok(false);
            }
        };
        if status.height < pending.height {
            return Ok(false);
        }
        let chain_hash = match self.rpc.blockhash(pending.height) {
            Ok(value) => value,
            Err(error) => {
                eprintln!("submission known but active height unavailable: {error}");
                return Ok(false);
            }
        };
        if chain_hash == pending.hash {
            self.accepted = self.accepted.saturating_add(1);
            println!(
                "accepted height={} hash={} submitted={} accepted={}",
                pending.height,
                protocol::hex(&pending.hash),
                self.submitted,
                self.accepted
            );
        } else {
            eprintln!("solution is retained as a side block; canonical count unchanged");
        }
        self.pending = None;
        Ok(true)
    }
}

fn sleep_interruptible(shutdown: &AtomicBool, duration: Duration) {
    let deadline = Instant::now() + duration;
    while !shutdown.load(Ordering::Acquire) && Instant::now() < deadline {
        thread::sleep(
            deadline
                .saturating_duration_since(Instant::now())
                .min(Duration::from_millis(100)),
        );
    }
}

#[cfg(test)]
pub fn partition(workers: u64, worker: u64, count: usize) -> Vec<u64> {
    let mut nonce = worker;
    let mut result = Vec::new();
    for _ in 0..count {
        result.push(nonce);
        match next_nonce(nonce, workers) {
            Some(next) => nonce = next,
            None => break,
        }
    }
    result
}

fn next_nonce(current: u64, workers: u64) -> Option<u64> {
    current.checked_add(workers)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Network;
    use std::{
        collections::HashSet,
        io::{Read, Write},
        net::TcpListener,
    };

    fn fake_template(target: [u8; 32]) -> Template {
        Template {
            id: [1; 32],
            block: vec![0; 128],
            header: [0; 124],
            target,
            parent: [0; 32],
            height: 1,
            min_timestamp: 1,
            max_timestamp: u64::MAX,
            wall_clock: false,
        }
    }

    #[test]
    fn gpu_timestamp_refresh_preserves_hashing_and_preempts_changed_or_expired_work() {
        let make = |time: u64| {
            let mut t = fake_template([255; 32]);
            t.wall_clock = true;
            t.header[76..84].copy_from_slice(&time.to_le_bytes());
            t.block[..124].copy_from_slice(&t.header);
            t
        };
        let active = make(100);
        assert!(retain_gpu_work(&active, &make(129)));
        assert!(!retain_gpu_work(&active, &make(131)));
        assert!(!retain_gpu_work(&active, &make(99)));
        let mut changed = make(110);
        changed.block[127] ^= 1;
        assert!(!retain_gpu_work(&active, &changed));
        let mut changed = make(110);
        changed.parent[0] ^= 1;
        assert!(!retain_gpu_work(&active, &changed));
        let mut changed = make(110);
        changed.target[0] ^= 1;
        assert!(!retain_gpu_work(&active, &changed));
        let mut changed = make(110);
        changed.min_timestamp = 101;
        assert!(!retain_gpu_work(&active, &changed));
        let mut changed = make(110);
        changed.max_timestamp = 99;
        assert!(!retain_gpu_work(&active, &changed));
        let mut changed = make(110);
        changed.wall_clock = false;
        assert!(!retain_gpu_work(&active, &changed));
    }

    #[test]
    fn workers_partition_nonce_space_without_overlap_or_wrap() {
        let lanes: Vec<_> = (0..7).map(|worker| partition(7, worker, 100)).collect();
        let all: HashSet<_> = lanes.iter().flatten().copied().collect();
        assert_eq!(all.len(), 700);
        assert_eq!(all.iter().copied().min(), Some(0));
        assert_eq!(all.iter().copied().max(), Some(699));
        assert_eq!(next_nonce(u64::MAX - 1, 1), Some(u64::MAX));
        assert_eq!(next_nonce(u64::MAX, 1), None);
        assert_eq!(next_nonce(u64::MAX - 6, 7), None);
    }

    #[test]
    fn one_worker_reports_independently_checked_solution() {
        let generation = Arc::new(AtomicU64::new(0));
        let job = Job::start(fake_template([0xff; 32]), 1, &generation).unwrap();
        let message = job.receiver.recv_timeout(Duration::from_secs(2)).unwrap();
        match message {
            WorkerMessage::Found {
                worker,
                nonce,
                hash,
                ..
            } => {
                assert_eq!((worker, nonce), (0, 0));
                let mut header = [0; 124];
                header[116..].copy_from_slice(&nonce.to_le_bytes());
                assert_eq!(hash, protocol::sha256d(&header));
            }
            WorkerMessage::Exhausted => panic!("easy target cannot exhaust"),
        }
        assert!(job.stop(&generation).unwrap() >= 1);
    }

    #[test]
    fn active_workers_cancel_and_replacement_has_new_generation() {
        let generation = Arc::new(AtomicU64::new(0));
        let old = Job::start(fake_template([0; 32]), 4, &generation).unwrap();
        let first = old.generation;
        let progress_deadline = Instant::now() + Duration::from_secs(2);
        while old.hashes.load(Ordering::Relaxed) == 0 {
            assert!(
                Instant::now() < progress_deadline,
                "workers did not perform any hashing before cancellation"
            );
            thread::yield_now();
        }
        assert!(old.stop(&generation).unwrap() > 0);
        let new = Job::start(fake_template([0xff; 32]), 4, &generation).unwrap();
        assert_ne!(new.generation, first);
        assert!(
            matches!(new.receiver.recv_timeout(Duration::from_secs(2)), Ok(WorkerMessage::Found { generation: value, .. }) if value == new.generation)
        );
        new.stop(&generation).unwrap();
    }

    #[test]
    fn lost_submission_reply_is_reconciled_after_node_reconnect() {
        reconcile_after_ambiguous_reply(None);
    }

    #[test]
    fn finalis_server_execution_timeout_reconciles_a_committed_submission() {
        reconcile_after_ambiguous_reply(Some("ERR RPC request timed out\n".into()));
    }

    fn reconcile_after_ambiguous_reply(failure_reply: Option<String>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let endpoint = listener.local_addr().unwrap();
        let candidate = vec![0_u8; 128];
        let hash = protocol::sha256d(&candidate[..124]);
        let hash_hex = protocol::hex(&hash);
        let status_zero = format!(
            "OK network=devnet network_id=gensye-devnet-v0.1 genesis=000e97cfd8f91b1ea9f9410004191a262ab7c025d51c0370cec497c21f8fbb7b bestblockhash={} height=0\n",
            "00".repeat(32)
        );
        let status_one = format!(
            "OK network=devnet network_id=gensye-devnet-v0.1 genesis=000e97cfd8f91b1ea9f9410004191a262ab7c025d51c0370cec497c21f8fbb7b bestblockhash={hash_hex} height=1\n"
        );
        let block_reply = format!("OK {}\n", protocol::hex(&candidate));
        let hash_reply = format!("OK {hash_hex}\n");
        let server = thread::spawn(move || {
            let replies = [
                Some(status_zero),
                failure_reply,
                Some("ERR not found\n".into()),
                Some(block_reply),
                Some(status_one),
                Some(hash_reply),
            ];
            for (index, reply) in replies.into_iter().enumerate() {
                let (mut stream, _) = listener.accept().unwrap();
                let mut request = Vec::new();
                while !request.ends_with(b"\n") {
                    let mut chunk = [0; 1024];
                    let count = stream.read(&mut chunk).unwrap();
                    assert!(count > 0);
                    request.extend_from_slice(&chunk[..count]);
                }
                if index == 1 {
                    assert!(request.starts_with(b"submitblock "));
                }
                if let Some(reply) = reply {
                    stream.write_all(reply.as_bytes()).unwrap();
                }
            }
        });
        let config = Config {
            endpoint,
            network: Network::Devnet,
            address: "GPtGPXnwXffqeuEF8umUb6HUZbRTzB1VGc".into(),
            workers: 1,
            refresh: Duration::from_secs(30),
            report: Duration::from_secs(10),
            timeout: Duration::from_secs(2),
            max_blocks: Some(1),
            process_index: 0,
            process_count: 1,
            clock_offset_secs: None,
            backend: crate::config::Backend::Cpu,
            device: 0,
            gpu_batch: 4096,
        };
        let mut miner = Miner::new(config, Arc::new(AtomicBool::new(false)));
        miner
            .submit_candidate(&candidate, 1, [0; 32], hash)
            .unwrap();
        assert_eq!(miner.submitted, 1);
        assert_eq!(miner.accepted, 0);
        assert!(miner.pending.is_some());
        assert!(miner.reconcile_pending().unwrap());
        assert!(miner.pending.is_none());
        assert_eq!(miner.accepted, 1);
        server.join().unwrap();
    }

    #[test]
    fn finalis_repeated_rpc_failures_cannot_suspend_hashing_forever() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let endpoint = listener.local_addr().unwrap();
        drop(listener); // connection refusal reproduces the incident without a crash
        let config = Config {
            endpoint,
            network: crate::config::Network::Devnet,
            address: "GPtGPXnwXffqeuEF8umUb6HUZbRTzB1VGc".into(),
            workers: 1,
            refresh: Duration::from_secs(2),
            report: Duration::from_secs(1),
            timeout: Duration::from_secs(1),
            max_blocks: None,
            process_index: 0,
            process_count: 1,
            clock_offset_secs: None,
            backend: crate::config::Backend::Cpu,
            device: 0,
            gpu_batch: 4096,
        };
        let mut miner = Miner::new(config, Arc::new(AtomicBool::new(false)));
        miner.pending = Some(Pending {
            candidate: vec![0; 128],
            height: 1,
            hash: [0; 32],
            since: Instant::now(),
        });
        assert!(!miner.reconcile_pending().unwrap());
        assert!(!miner.reconcile_pending().unwrap());
        miner.pending.as_mut().unwrap().since = Instant::now() - RECONCILIATION_BUDGET;
        assert!(miner.reconcile_pending().unwrap());
        assert!(miner.pending.is_none());
        assert_eq!(miner.accepted, 0);
    }

    #[test]
    fn duplicate_is_not_counted_and_rejection_stops_mining() {
        let config = Config {
            endpoint: "127.0.0.1:19444".parse().unwrap(),
            network: Network::Devnet,
            address: "GPtGPXnwXffqeuEF8umUb6HUZbRTzB1VGc".into(),
            workers: 1,
            refresh: Duration::from_secs(30),
            report: Duration::from_secs(10),
            timeout: Duration::from_secs(1),
            max_blocks: None,
            process_index: 0,
            process_count: 1,
            clock_offset_secs: None,
            backend: crate::config::Backend::Cpu,
            device: 0,
            gpu_batch: 4096,
        };
        let mut miner = Miner::new(config, Arc::new(AtomicBool::new(false)));
        let candidate = vec![0; 128];
        let hash = protocol::sha256d(&candidate[..124]);
        let duplicate = Submission {
            outcome: Outcome::Duplicate,
            hash,
            active_tip: Some(hash),
            stale_tip: Some(false),
        };
        miner.handle_reply(duplicate, &candidate, 1, hash).unwrap();
        assert_eq!(miner.accepted, 0);
        let rejected = Submission {
            outcome: Outcome::InvalidPow,
            hash,
            active_tip: None,
            stale_tip: None,
        };
        assert!(
            miner
                .handle_reply(rejected, &candidate, 1, hash)
                .unwrap_err()
                .contains("rejected")
        );
        let malformed_side = Submission {
            outcome: Outcome::Side,
            hash,
            active_tip: Some(hash),
            stale_tip: Some(false),
        };
        assert!(
            miner
                .handle_reply(malformed_side, &candidate, 1, hash)
                .unwrap_err()
                .contains("inconsistent")
        );
    }

    #[test]
    #[ignore = "run explicitly in release mode to measure host SHA-256d throughput"]
    fn benchmark_cpu_workers() {
        for workers in [1, 2, 4] {
            let generation = Arc::new(AtomicU64::new(0));
            let start = Instant::now();
            let job = Job::start(fake_template([0; 32]), workers, &generation).unwrap();
            thread::sleep(Duration::from_secs(3));
            let hashes = job.stop(&generation).unwrap();
            let seconds = start.elapsed().as_secs_f64();
            eprintln!(
                "bench workers={workers} hashes={hashes} seconds={seconds:.3} hps={:.0}",
                hashes as f64 / seconds
            );
        }
    }
}
