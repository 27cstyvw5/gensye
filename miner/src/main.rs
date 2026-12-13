use std::{
    process::ExitCode,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};

use gensye_solo_miner::{
    config::{self, Config, ParseResult},
    mining::Miner,
};

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args == ["--list-devices"] {
        return match gensye_solo_miner::opencl::discover() {
            Ok(devices) => {
                if devices.is_empty() {
                    println!("No OpenCL GPUs discovered; CPU backend remains available");
                }
                for device in devices {
                    println!(
                        "device={} name={:?} vendor={:?} driver={:?}",
                        device.index, device.name, device.vendor, device.driver
                    );
                }
                ExitCode::SUCCESS
            }
            Err(error) => {
                eprintln!("{error}");
                ExitCode::FAILURE
            }
        };
    }
    if args.len() == 2 && args[0] == "--gpu-self-test" {
        return match args[1]
            .parse::<usize>()
            .map_err(|_| "invalid device index".to_owned())
            .and_then(gensye_solo_miner::opencl::OpenCl::new)
        {
            Ok(_) => {
                println!(
                    "PASS: device SHA-256d differential self-test (144 hashes); no network access"
                );
                ExitCode::SUCCESS
            }
            Err(error) => {
                eprintln!("GPU self-test failed: {error}");
                ExitCode::FAILURE
            }
        };
    }
    if args.as_slice() == ["release-info"] {
        println!(concat!("{{\"binary\":\"gensye-solo-miner\",\"version\":\"{}\",",
            "\"release_id\":\"{}\",\"source_commit\":\"{}\",\"source_tree\":\"{}\",\"build_target\":\"{}\"}}"),
            env!("CARGO_PKG_VERSION"),env!("GENSYE_RELEASE_ID"),env!("GENSYE_BUILD_COMMIT"),
            env!("GENSYE_BUILD_DIRTY"),env!("GENSYE_BUILD_TARGET"));
        return ExitCode::SUCCESS;
    }
    match Config::parse(&args) {
        Ok(ParseResult::Help) => {
            print!("{}", config::HELP);
            ExitCode::SUCCESS
        }
        Ok(ParseResult::Version) => {
            println!("gensye-solo-miner {} release={} commit={} tree={} target={}",
                env!("CARGO_PKG_VERSION"),env!("GENSYE_RELEASE_ID"),env!("GENSYE_BUILD_COMMIT"),
                env!("GENSYE_BUILD_DIRTY"),env!("GENSYE_BUILD_TARGET"));
            ExitCode::SUCCESS
        }
        Ok(ParseResult::Run(config)) => {
            let shutdown = Arc::new(AtomicBool::new(false));
            let signal_flag = Arc::clone(&shutdown);
            if let Err(error) = ctrlc::set_handler(move || {
                signal_flag.store(true, Ordering::Release);
            }) {
                eprintln!("error: could not install Ctrl-C handler: {error}");
                return ExitCode::FAILURE;
            }
            match Miner::new(config, shutdown).run() {
                Ok(()) => ExitCode::SUCCESS,
                Err(error) => {
                    eprintln!("error: {error}");
                    ExitCode::FAILURE
                }
            }
        }
        Err(error) => {
            eprintln!("error: {error}\nRun --help for usage.");
            ExitCode::FAILURE
        }
    }
}
