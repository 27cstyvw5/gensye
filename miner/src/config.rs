use std::{env, net::SocketAddr, time::Duration};

use crate::protocol::validate_address;

#[derive(Clone, Debug)]
pub struct Config {
    pub endpoint: SocketAddr,
    pub network: Network,
    pub address: String,
    pub workers: usize,
    pub refresh: Duration,
    pub report: Duration,
    pub timeout: Duration,
    pub max_blocks: Option<u64>,
    pub process_index: u64,
    pub process_count: u64,
    pub clock_offset_secs: Option<u64>,
    pub backend: Backend,
    pub device: usize,
    pub gpu_batch: usize,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Backend {
    #[default]
    Cpu,
    OpenCl,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Network {
    Devnet,
    PqDevnet,
    Mainnet,
}

impl Network {
    pub fn parse(value: &str) -> Result<Self, String> {
        match value {
            "devnet" => Ok(Self::Devnet),
            "pq-devnet" => Ok(Self::PqDevnet),
            "mainnet" => Ok(Self::Mainnet),
            _ => Err("network must be devnet, pq-devnet, or mainnet".into()),
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::Devnet => "devnet",
            Self::PqDevnet => "devnet",
            Self::Mainnet => "mainnet",
        }
    }

    pub fn id(self) -> &'static str {
        match self {
            Self::Devnet => "gensye-devnet-v0.1",
            Self::PqDevnet => "gensye-pq-devnet-v1",
            Self::Mainnet => "gensye-mainnet-janus-ii-v1",
        }
    }

    pub fn magic(self) -> [u8; 4] {
        match self {
            Self::Devnet => *b"GDEV",
            Self::PqDevnet => *b"GPQ1",
            Self::Mainnet => *b"GJAN",
        }
    }

    pub fn address_prefix(self) -> u8 {
        match self {
            Self::Devnet => 0x26,
            Self::PqDevnet => 0x76,
            Self::Mainnet => 0x27,
        }
    }

    pub const fn default_rpc_port(self) -> u16 {
        match self {
            Self::Mainnet => 8_337,
            Self::Devnet => 19_444,
            Self::PqDevnet => 29_444,
        }
    }
}

pub enum ParseResult {
    Run(Config),
    Help,
    Version,
}

impl Config {
    pub fn parse(args: &[String]) -> Result<ParseResult, String> {
        if args.len() == 1 && matches!(args[0].as_str(), "--help" | "-h") {
            return Ok(ParseResult::Help);
        }
        if args.len() == 1 && args[0] == "--version" {
            return Ok(ParseResult::Version);
        }
        let mut endpoint = env::var("GENSYE_MINER_RPC").ok();
        let mut network = env::var("GENSYE_MINER_NETWORK").ok();
        let mut address = env::var("GENSYE_MINER_ADDRESS").ok();
        let mut workers = env::var("GENSYE_MINER_WORKERS").ok();
        let mut refresh = env::var("GENSYE_MINER_REFRESH_SECONDS").ok();
        let mut report = env::var("GENSYE_MINER_REPORT_SECONDS").ok();
        let mut timeout = env::var("GENSYE_MINER_TIMEOUT_SECONDS").ok();
        let mut max_blocks = env::var("GENSYE_MINER_MAX_BLOCKS").ok();
        let mut process_index = env::var("GENSYE_MINER_PROCESS_INDEX").ok();
        let mut process_count = env::var("GENSYE_MINER_PROCESS_COUNT").ok();
        let mut clock_offset = env::var("GENSYE_MINER_CLOCK_OFFSET_SECONDS").ok();
        let mut backend = env::var("GENSYE_MINER_BACKEND").ok();
        let mut device = env::var("GENSYE_MINER_DEVICE").ok();
        let mut gpu_batch = env::var("GENSYE_MINER_GPU_BATCH").ok();
        let mut index = 0;
        while index < args.len() {
            let option = args[index].as_str();
            index += 1;
            let value = args
                .get(index)
                .ok_or_else(|| format!("missing value for {option}"))?;
            match option {
                "--rpc" => endpoint = Some(value.clone()),
                "--network" => network = Some(value.clone()),
                "--address" => address = Some(value.clone()),
                "--workers" => workers = Some(value.clone()),
                "--refresh-seconds" => refresh = Some(value.clone()),
                "--report-seconds" => report = Some(value.clone()),
                "--timeout-seconds" => timeout = Some(value.clone()),
                "--max-blocks" => max_blocks = Some(value.clone()),
                "--process-index" => process_index = Some(value.clone()),
                "--process-count" => process_count = Some(value.clone()),
                "--clock-offset-seconds" => clock_offset = Some(value.clone()),
                "--backend" => backend = Some(value.clone()),
                "--device" => device = Some(value.clone()),
                "--gpu-batch" => gpu_batch = Some(value.clone()),
                _ => return Err(format!("unknown option {option}")),
            }
            index += 1;
        }
        let network = Network::parse(
            &network.ok_or("--network is required (devnet, pq-devnet, or mainnet)")?,
        )?;
        let endpoint: SocketAddr = endpoint
            .unwrap_or_else(|| format!("127.0.0.1:{}", network.default_rpc_port()))
            .parse()
            .map_err(|_| "--rpc must be a numeric IP:port; URLs and credentials are unsupported")?;
        if !endpoint.ip().is_loopback() || endpoint.port() == 0 {
            return Err(
                "--rpc must be a nonzero loopback IP:port; tunnel remote nodes locally".into(),
            );
        }
        let address = address.ok_or("--address is required")?;
        validate_address(&address, network)?;
        let max_workers = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(1)
            .min(256);
        let workers =
            bounded_number(workers.as_deref(), max_workers as u64, 1, 256, "workers")? as usize;
        let refresh = Duration::from_secs(bounded_number(
            refresh.as_deref(),
            30,
            2,
            3600,
            "refresh-seconds",
        )?);
        let report = Duration::from_secs(bounded_number(
            report.as_deref(),
            10,
            1,
            3600,
            "report-seconds",
        )?);
        let timeout = Duration::from_secs(bounded_number(
            timeout.as_deref(),
            10,
            1,
            60,
            "timeout-seconds",
        )?);
        let max_blocks = max_blocks
            .map(|value| bounded_number(Some(&value), 0, 1, u64::MAX, "max-blocks"))
            .transpose()?;
        let process_count = bounded_number(process_count.as_deref(), 1, 1, 65536, "process-count")?;
        let process_index = bounded_number(
            process_index.as_deref(),
            0,
            0,
            process_count - 1,
            "process-index",
        )?;
        let clock_offset_secs = clock_offset
            .map(|value| bounded_number(Some(&value), 0, 0, u64::MAX, "clock-offset-seconds"))
            .transpose()?;
        let backend = match backend.as_deref().unwrap_or("cpu") {
            "cpu" => Backend::Cpu,
            "opencl" => Backend::OpenCl,
            _ => {
                return Err(
                    "backend must be cpu or opencl; CUDA devices may use their OpenCL driver"
                        .into(),
                );
            }
        };
        let device = bounded_number(device.as_deref(), 0, 0, 1023, "device")? as usize;
        let gpu_batch = bounded_number(gpu_batch.as_deref(), 4096, 1, 65536, "gpu-batch")? as usize;
        Ok(ParseResult::Run(Self {
            endpoint,
            network,
            address,
            workers,
            refresh,
            report,
            timeout,
            max_blocks,
            process_index,
            process_count,
            clock_offset_secs,
            backend,
            device,
            gpu_batch,
        }))
    }
}

fn bounded_number(
    value: Option<&str>,
    default: u64,
    min: u64,
    max: u64,
    name: &str,
) -> Result<u64, String> {
    let number = match value {
        Some(value) => value
            .parse::<u64>()
            .map_err(|_| format!("invalid {name}"))?,
        None => default,
    };
    if !(min..=max).contains(&number) {
        return Err(format!("{name} must be in {min}..={max}"));
    }
    Ok(number)
}

pub const HELP: &str = "Gensye Network Mainnet — gensye-solo-miner\n\
Usage: gensye-solo-miner --network devnet|pq-devnet|mainnet --address GENSYE_ADDRESS [options]\n\
Options:\n\
  --rpc IP:PORT           Loopback RPC (MAINNET 127.0.0.1:8337; DEVNET 127.0.0.1:19444)\n\
  --network NETWORK       Required exact network identity\n\
  --address ADDRESS       Required PQ-only or hybrid MAINNET reward address; no private key\n\
  --workers N             CPU threads (default available parallelism, max 256)\n\
  --refresh-seconds N     Template poll interval (default 30, min 2)\n\
  --report-seconds N      Hash-rate report interval (default 10)\n\
  --timeout-seconds N     RPC connect/read/write timeout (default 10)\n\
  --max-blocks N          Stop after N canonical acceptances\n\
  --process-index N       Distinct process/machine lane (default 0)\n\
  --process-count N       Same partition count on all cooperating miners (default 1)\n\
  --clock-offset-seconds N  Fixed wall-clock offset; explicit mining policy opt-in\n\
  --backend cpu|opencl    Search backend (default cpu; OpenCL errors fall back to CPU)\n\
  --device N             GPU index from --list-devices (default 0)\n\
  --gpu-batch N          OpenCL work items per cancellation check (1..65536; default 4096)\n\
  --list-devices         Discover OpenCL GPUs without starting mining\n\
  --gpu-self-test N      Differential SHA-256d test on GPU N; no network access\n\
  --help, -h              Show help\n\
  --version               Show version\n\
Environment: GENSYE_MINER_RPC, GENSYE_MINER_NETWORK, GENSYE_MINER_ADDRESS,\n\
  GENSYE_MINER_WORKERS, GENSYE_MINER_REFRESH_SECONDS, GENSYE_MINER_REPORT_SECONDS,\n\
  GENSYE_MINER_TIMEOUT_SECONDS, GENSYE_MINER_MAX_BLOCKS. CLI values override environment.\n";
