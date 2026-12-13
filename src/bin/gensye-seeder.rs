use std::{env, net::SocketAddr, path::PathBuf, process::ExitCode, time::Duration};

use gensye_chain::network::{
    json::JsonValue,
    seeder::{SeederConfig, export_saved, probe_endpoint, saved_status, start_seeder},
};

fn main() -> ExitCode {
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(error) => {
            eprintln!("error: cannot start seeder runtime: {error}");
            return ExitCode::FAILURE;
        }
    };
    match runtime.block_on(run(env::args().skip(1).collect())) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("error: {error}");
            ExitCode::FAILURE
        }
    }
}

const USAGE: &str = "Gensye Network standalone seeder\n\
usage: gensye-seeder <run|status|probe|export|validate-config> --config FILE\n\
  --isolated-test       Permit devnet-isolated with loopback-only contacts\n\
  --endpoint IP:PORT    Endpoint for probe\n\
  --output FILE.json    Export destination (also writes FILE.txt)\n\
  --run-for-secs N      Optional bounded run duration\n\
DNS is optional. Public operation uses MAINNET and public endpoints only.\n\
No wallet, balance, RPC listener, founder credential or runtime repository access is required.";

async fn run(args: Vec<String>) -> Result<(), Box<dyn std::error::Error>> {
    match args.first().map(String::as_str) {
        Some("--version") => {
            println!("{}", gensye_chain::release::version_line("gensye-seeder"));
            return Ok(());
        }
        Some("release-info") => {
            print!(
                "{}",
                gensye_chain::release::mainnet_release_info_json("gensye-seeder")
            );
            return Ok(());
        }
        None | Some("--help" | "help" | "-h") => {
            println!("{USAGE}");
            return Ok(());
        }
        _ => {}
    }
    let command = args[0].as_str();
    if !["run", "status", "probe", "export", "validate-config"].contains(&command) {
        return Err(USAGE.into());
    }
    let mut config_path = None;
    let mut endpoint: Option<SocketAddr> = None;
    let mut output = None;
    let mut isolated = false;
    let mut duration = None;
    let mut index = 1;
    while index < args.len() {
        let flag = args[index].as_str();
        if flag == "--isolated-test" {
            if isolated {
                return Err("duplicate --isolated-test".into());
            }
            isolated = true;
            index += 1;
            continue;
        }
        index += 1;
        let value = args.get(index).ok_or("missing option value")?;
        match flag {
            "--config" if config_path.is_none() => config_path = Some(PathBuf::from(value)),
            "--endpoint" if endpoint.is_none() => endpoint = Some(value.parse()?),
            "--output" if output.is_none() => output = Some(PathBuf::from(value)),
            "--run-for-secs" if duration.is_none() => {
                let seconds: u64 = value.parse()?;
                if seconds == 0 || seconds > 86_400 {
                    return Err("run duration must be in 1..=86400 seconds".into());
                }
                duration = Some(Duration::from_secs(seconds));
            }
            _ => {
                return Err(
                    format!("unknown, duplicate or incomplete option {flag}\n{USAGE}").into(),
                );
            }
        }
        index += 1;
    }
    if endpoint.is_some() && command != "probe" {
        return Err("--endpoint is supported only by probe".into());
    }
    if output.is_some() && command != "export" {
        return Err("--output is supported only by export".into());
    }
    if duration.is_some() && command != "run" {
        return Err("--run-for-secs is supported only by run".into());
    }
    let config = SeederConfig::load(&config_path.ok_or("--config FILE is required")?, isolated)?;
    match command {
        "validate-config" => {
            println!(
                "{{\"valid\":true,\"network_id\":\"{}\",\"contacts\":{},\"dns_enabled\":{},\"p2p_port\":{}}}",
                config.params().network_id,
                config.contacts.len(),
                config.dns.is_some(),
                config.p2p_port
            );
        }
        "status" => print!("{}", saved_status(&config)?),
        "probe" => {
            let observation = probe_endpoint(
                &config,
                endpoint.ok_or("probe requires --endpoint IP:PORT")?,
            )
            .await?;
            let output = JsonValue::Object(std::collections::BTreeMap::from([
                ("compatible".into(), JsonValue::Bool(true)),
                (
                    "endpoint".into(),
                    JsonValue::String(observation.endpoint.to_string()),
                ),
                ("services".into(), JsonValue::Unsigned(observation.services)),
                (
                    "advertised_candidates".into(),
                    JsonValue::Unsigned(observation.advertised.len() as u64),
                ),
                (
                    "rejected_advertisements".into(),
                    JsonValue::Unsigned(observation.rejected_advertisements as u64),
                ),
            ]));
            print!("{}", output.to_pretty_string());
        }
        "export" => {
            let destination = output.ok_or("export requires --output FILE.json")?;
            if destination.extension().and_then(|value| value.to_str()) != Some("json") {
                return Err("export destination must end with .json".into());
            }
            export_saved(&config, &destination)?;
            println!("{{\"exported\":true}}");
        }
        "run" => {
            let handle = start_seeder(config).await?;
            println!(
                "{{\"started\":true,\"dns_enabled\":{}}}",
                handle.dns_address.is_some()
            );
            let stop = async {
                if let Some(duration) = duration {
                    tokio::time::sleep(duration).await;
                } else {
                    std::future::pending::<()>().await;
                }
            };
            tokio::pin!(stop);
            let signal = stop_signal();
            tokio::pin!(signal);
            let mut heartbeat = tokio::time::interval(Duration::from_secs(1));
            loop {
                tokio::select! {
                    result = &mut signal => { result?; break; },
                    _ = &mut stop => break,
                    _ = heartbeat.tick() => if handle.is_finished() { break; },
                }
            }
            handle.shutdown().await?;
        }
        _ => unreachable!(),
    }
    Ok(())
}

async fn stop_signal() -> std::io::Result<()> {
    #[cfg(unix)]
    {
        let mut terminate =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
        tokio::select! { result = tokio::signal::ctrl_c() => result, _ = terminate.recv() => Ok(()) }
    }
    #[cfg(not(unix))]
    {
        tokio::signal::ctrl_c().await
    }
}
