use std::time::Duration;

pub(super) const MAX_WORKERS: usize = 4;
pub(super) const MAX_JOBS: usize = 512;
pub(super) const MIB: usize = 1024 * 1024;
pub(super) const STACK_BYTES: usize = MIB;
const HEADROOM: usize = 128 * MIB;
const MAX_SAMPLE_US: u64 = 100_000;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(in crate::utxo) enum Mode {
    Fixed(usize),
    Adaptive,
}

#[derive(Clone, Copy)]
pub(in crate::utxo) struct Config {
    pub mode: Mode,
    pub max_workers: usize,
    pub max_jobs: usize,
    pub memory_bytes: usize,
    pub cpu_reserve: usize,
    pub mining_reserve: usize,
    pub metrics: bool,
}

impl Config {
    pub(super) fn from_env() -> Option<Self> {
        Self::from_settings(|key| std::env::var(key).ok())
    }

    fn from_settings(read: impl Fn(&str) -> Option<String>) -> Option<Self> {
        let fixed = match read("GENSYE_APEX_SHADOW_WORKERS").as_deref() {
            Some("1") => Some(1),
            Some("2") => Some(2),
            Some("4") => Some(4),
            _ => None,
        };
        let enabled = |key| read(key).as_deref() == Some("1");
        let mode = match fixed {
            Some(count) => Mode::Fixed(count),
            None if enabled("GENSYE_APEX_ADAPTIVE_SHADOW") => Mode::Adaptive,
            None => return None,
        };
        let limit = |key, default, min, max| {
            read(key)
                .and_then(|value| value.parse::<usize>().ok())
                .map_or(default, |value| value.clamp(min, max))
        };
        let low = enabled("GENSYE_APEX_LOW_RESOURCE");
        let mut config = Self {
            mode,
            max_workers: limit("GENSYE_APEX_MAX_WORKERS", MAX_WORKERS, 0, MAX_WORKERS),
            max_jobs: limit("GENSYE_APEX_MAX_QUEUED_JOBS", MAX_JOBS, 0, MAX_JOBS),
            memory_bytes: limit("GENSYE_APEX_MEMORY_MIB", 16, 0, 64) * MIB,
            cpu_reserve: limit("GENSYE_APEX_CPU_RESERVE", 0, 0, 256),
            mining_reserve: limit("GENSYE_APEX_MINING_RESERVE", 0, 0, 256),
            metrics: enabled("GENSYE_APEX_SCHEDULER_METRICS"),
        };
        if low {
            config.max_workers = config.max_workers.min(1);
            config.max_jobs = config.max_jobs.min(32);
            config.memory_bytes = config.memory_bytes.min(4 * MIB);
        }
        Some(config)
    }

    pub(super) fn worker_limit(self, resources: Resources, jobs: usize, bytes: usize) -> usize {
        if jobs == 0 || jobs > self.max_jobs {
            return 0;
        }
        let logical = resources.logical_cpus.unwrap_or(1);
        let cores = resources.cores.unwrap_or_else(|| logical.div_ceil(2));
        let cpu_limit = match self.mode {
            Mode::Adaptive => logical.min(cores),
            Mode::Fixed(_) => logical,
        }
        .saturating_sub(self.cpu_reserve.saturating_add(self.mining_reserve));
        let memory = match resources.available_bytes {
            Some(available) => self.memory_bytes.min(available.saturating_sub(HEADROOM)),
            None if matches!(self.mode, Mode::Adaptive) => return 0,
            None => self.memory_bytes,
        };
        cpu_limit
            .min(self.max_workers)
            .min(memory.saturating_sub(bytes) / STACK_BYTES)
            .min(jobs)
    }
}

#[derive(Clone, Copy, Default)]
pub(super) struct Resources {
    pub logical_cpus: Option<usize>,
    pub cores: Option<usize>,
    pub available_bytes: Option<usize>,
}

#[derive(Clone, Copy)]
pub(super) enum Suite {
    Classical,
    Ml,
    Slh,
    ClassicalMl,
    ClassicalSlh,
    MlSlh,
}

// Microseconds. ML and SLH use C04 thread CPU observations (0.469 s and
// 2.203 s over 512 operations). Classical is an initial estimate. Hybrids
// start with the sum of their constituents and learn independently.
const FRESH_US: [u64; 6] = [350, 916, 4303, 1266, 4653, 5219];
const RECEIPT_US: u64 = 3;

#[derive(Clone, Copy, Default)]
pub(super) struct Samples {
    pub hits: u64,
    pub misses: u64,
    pub hit_us: u64,
    pub miss_us: u64,
}

#[derive(Default)]
pub(in crate::utxo) struct Observations {
    pub(super) suites: [Samples; 6],
}

impl Observations {
    pub(super) fn record(&mut self, suite: Suite, time: Duration, reused: bool) {
        let Ok(us) = u64::try_from(time.as_micros()) else {
            return;
        };
        // Zero-resolution readings and excessive stalls are not training data.
        if !(1..=MAX_SAMPLE_US).contains(&us) {
            return;
        }
        let sample = &mut self.suites[suite as usize];
        if reused {
            sample.hits += 1;
            sample.hit_us += us;
        } else {
            sample.misses += 1;
            sample.miss_us += us;
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(in crate::utxo) struct Plan {
    pub workers: usize,
    pub serial_us: u64,
    pub predicted_us: u64,
}

pub(super) struct Policy {
    fresh_us: [u64; 6],
    hit_us: [u64; 6],
    hit_permille: [u64; 6],
    samples: [u64; 6],
    overhead_us: [u64; MAX_WORKERS],
    last_workers: usize,
    cooldown: u8,
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            fresh_us: FRESH_US,
            hit_us: [RECEIPT_US; 6],
            hit_permille: [0; 6],
            samples: [0; 6],
            overhead_us: [200, 400, 600, 800],
            last_workers: 0,
            cooldown: 0,
        }
    }
}

impl Policy {
    pub fn observe(&mut self, observations: Observations) {
        for (index, s) in observations.suites.into_iter().enumerate() {
            if s.misses != 0 {
                self.fresh_us[index] = ewma(self.fresh_us[index], s.miss_us / s.misses);
            }
            if s.hits != 0 {
                self.hit_us[index] = ewma(self.hit_us[index], s.hit_us / s.hits);
            }
            let count = s.hits + s.misses;
            if count != 0 {
                self.samples[index] = (self.samples[index] + count).min(8);
                self.hit_permille[index] = ewma(self.hit_permille[index], s.hits * 1_000 / count);
            }
        }
    }

    pub fn observe_overhead(&mut self, workers: usize, elapsed: Duration, busy_max: Duration) {
        let estimate = elapsed
            .saturating_sub(busy_max)
            .as_micros()
            .clamp(50, 5_000) as u64;
        let previous = &mut self.overhead_us[workers - 1];
        *previous = ewma(*previous, estimate);
    }

    fn cost(&self, suite: Suite, reuse: bool) -> u64 {
        let i = suite as usize;
        let hits = if reuse && self.samples[i] >= 8 {
            self.hit_permille[i]
        } else {
            0
        };
        (self.hit_us[i] * hits + self.fresh_us[i] * (1_000 - hits)).div_ceil(1_000)
    }

    pub fn select(
        &mut self,
        mode: Mode,
        limit: usize,
        suites: impl Iterator<Item = Suite> + Clone,
        reuse: bool,
        mining: bool,
    ) -> Plan {
        let serial = suites
            .clone()
            .map(|suite| self.cost(suite, reuse))
            .sum::<u64>();
        let estimate = |workers: usize| {
            let mut lanes = [0; MAX_WORKERS];
            let lanes = &mut lanes[..workers];
            let mut jobs = 0;
            for suite in suites.clone() {
                // Simulate the executor's ordered work claims.
                *lanes.iter_mut().min().expect("at least one worker") += self.cost(suite, reuse);
                jobs += 1;
            }
            let makespan = lanes.iter().copied().max().unwrap_or(0);
            let queue_and_collection = jobs * 2;
            let contention = makespan * (workers as u64 - 1) / if mining { 8 } else { 16 };
            self.overhead_us[workers - 1] + queue_and_collection + makespan + contention
        };
        let serial_plan = Plan {
            workers: 0,
            serial_us: serial,
            predicted_us: serial,
        };
        if let Mode::Fixed(requested) = mode {
            if serial == 0 {
                return serial_plan;
            }
            let workers = [4, 2, 1]
                .into_iter()
                .find(|&count| count <= requested.min(limit))
                .unwrap_or(0);
            return if workers == 0 {
                serial_plan
            } else {
                Plan {
                    workers,
                    serial_us: serial,
                    predicted_us: estimate(workers),
                }
            };
        }

        let mut best = serial_plan;
        for workers in [2, 4].into_iter().filter(|&count| count <= limit) {
            let predicted = estimate(workers);
            // A shadow pass repeats preflight and never removes canonical
            // work. Spend additional resources only for a clear crypto-stage win.
            if predicted + (best.predicted_us / 8).max(150) < best.predicted_us {
                best = Plan {
                    workers,
                    serial_us: serial,
                    predicted_us: predicted,
                };
            }
        }
        let last = self.last_workers;
        if best.workers > last && self.cooldown != 0 {
            let previous = (last != 0 && last <= limit).then(|| estimate(last));
            self.cooldown -= 1;
            if last == 0 {
                return serial_plan;
            }
            if let Some(predicted) = previous
                && predicted + 150 < serial
            {
                return Plan {
                    workers: last,
                    serial_us: serial,
                    predicted_us: predicted,
                };
            }
        }
        if best.workers != last {
            self.last_workers = best.workers;
            self.cooldown = 3;
        } else {
            self.cooldown = self.cooldown.saturating_sub(1);
        }
        best
    }
}

// Round the one-eighth step toward the observation so repeated lower
// samples can converge all the way down, including to a zero hit rate.
fn ewma(old: u64, new: u64) -> u64 {
    let step = old.abs_diff(new).div_ceil(8);
    if new < old { old - step } else { old + step }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config(values: &[(&str, &str)]) -> Option<Config> {
        Config::from_settings(|key| {
            values
                .iter()
                .find(|(name, _)| *name == key)
                .map(|(_, value)| (*value).to_owned())
        })
    }

    #[test]
    fn explicit_configuration_and_resource_admission() {
        assert!(config(&[]).is_none());
        let yes = ("GENSYE_APEX_ADAPTIVE_SHADOW", "1");
        let config = config(&[yes, ("GENSYE_APEX_MINING_RESERVE", "1")]).unwrap();
        let mut resources = Resources {
            logical_cpus: Some(8),
            cores: Some(4),
            available_bytes: Some(1024 * MIB),
        };
        assert_eq!(config.worker_limit(resources, 18, MIB), 3);
        assert_eq!(config.worker_limit(resources, 513, MIB), 0);
        resources.available_bytes = Some(HEADROOM + 2 * MIB);
        assert_eq!(config.worker_limit(resources, 18, MIB), 1);
        resources.available_bytes = None;
        assert_eq!(config.worker_limit(resources, 18, MIB), 0);
        resources.available_bytes = Some(2 * 1024 * MIB);
        for (logical, expected) in [(1, 0), (2, 0), (4, 1), (8, 3)] {
            resources.logical_cpus = Some(logical);
            resources.cores = None;
            assert_eq!(config.worker_limit(resources, 18, MIB), expected);
        }
    }

    #[test]
    fn fixed_precedence_low_resource_and_cap() {
        let config = config(&[
            ("GENSYE_APEX_ADAPTIVE_SHADOW", "1"),
            ("GENSYE_APEX_SHADOW_WORKERS", "4"),
            ("GENSYE_APEX_MAX_WORKERS", "2"),
            ("GENSYE_APEX_LOW_RESOURCE", "1"),
        ])
        .unwrap();
        assert_eq!(config.mode, Mode::Fixed(4));
        assert_eq!(
            (config.max_workers, config.max_jobs, config.memory_bytes),
            (1, 32, 4 * MIB)
        );
        let limit = config.worker_limit(Resources::default(), 18, MIB);
        let jobs = std::iter::repeat_n(Suite::Ml, 18);
        let fixed = Policy::default().select(config.mode, limit, jobs, false, false);
        assert_eq!(fixed.workers, 1);
    }

    #[test]
    fn cold_start_heterogeneity_bounds_and_hysteresis() {
        let mut policy = Policy::default();
        let mode = Mode::Adaptive;
        let small = [Suite::Classical].into_iter();
        let expensive = [Suite::MlSlh; 8].into_iter();
        let mixed = [
            Suite::Classical,
            Suite::Ml,
            Suite::Slh,
            Suite::ClassicalMl,
            Suite::ClassicalSlh,
            Suite::MlSlh,
        ]
        .into_iter();
        assert_eq!(policy.select(mode, 4, small, false, false).workers, 0);
        assert_eq!(
            policy
                .select(mode, 4, expensive.clone(), false, false)
                .workers,
            4
        );
        let plan = policy.select(mode, 2, mixed, false, true);
        assert_eq!(plan.workers, 2);
        assert!(plan.predicted_us >= plan.serial_us.div_ceil(2));
        for _ in 0..3 {
            assert_eq!(
                policy
                    .select(mode, 4, expensive.clone(), false, false)
                    .workers,
                2
            );
        }
        assert_eq!(
            policy
                .select(mode, 4, expensive.clone(), false, false)
                .workers,
            4
        );
        assert_eq!(
            policy
                .select(mode, 1, expensive.clone(), false, false)
                .workers,
            0
        );
        assert_eq!(policy.select(mode, 4, expensive, false, false).workers, 0);
    }

    #[test]
    fn measurements_discount_only_observed_reuse_and_recover_after_a_change() {
        let mut policy = Policy::default();
        let mut invalid = Observations::default();
        invalid.record(Suite::Ml, Duration::ZERO, true);
        invalid.record(Suite::Ml, Duration::MAX, false);
        policy.observe(invalid);
        assert_eq!(policy.cost(Suite::Ml, true), FRESH_US[Suite::Ml as usize]);
        for _ in 0..45 {
            let mut observed = Observations::default();
            for _ in 0..4 {
                observed.record(Suite::Ml, Duration::from_micros(4), true);
            }
            policy.observe(observed);
        }
        let jobs = [Suite::Ml; 4].into_iter();
        assert_eq!(
            policy
                .select(Mode::Adaptive, 4, jobs.clone(), true, false)
                .workers,
            0
        );
        assert!(
            policy
                .select(Mode::Adaptive, 4, jobs.clone(), false, false)
                .workers
                >= 2
        );
        for _ in 0..20 {
            let mut observed = Observations::default();
            for _ in 0..4 {
                observed.record(Suite::Ml, Duration::from_micros(1_200), false);
            }
            policy.observe(observed);
        }
        assert!(policy.select(Mode::Adaptive, 4, jobs, true, false).workers >= 2);
    }

    #[test]
    fn estimates_converge_down_and_clear_the_hit_rate_after_eviction() {
        assert_eq!(ewma(916, 915), 915);
        assert_eq!(ewma(914, 915), 915);
        assert_eq!(ewma(u64::MAX, u64::MAX - 1), u64::MAX - 1);
        let mut policy = Policy::default();
        for _ in 0..80 {
            let mut observed = Observations::default();
            observed.record(Suite::Ml, Duration::from_micros(4), true);
            policy.observe(observed);
        }
        assert_eq!(policy.hit_permille[Suite::Ml as usize], 1_000);
        for _ in 0..80 {
            let mut observed = Observations::default();
            observed.record(Suite::Ml, Duration::from_micros(915), false);
            policy.observe(observed);
        }
        assert_eq!(policy.hit_permille[Suite::Ml as usize], 0);
        assert_eq!(policy.cost(Suite::Ml, true), 915);
        assert_eq!(
            policy.select(Mode::Fixed(4), 4, std::iter::empty(), false, false),
            Plan::default()
        );
    }
}
