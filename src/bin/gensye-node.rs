use std::{
    env,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    path::PathBuf,
    process::ExitCode,
};

use gensye_chain::storage::CheckpointStorage;
use gensye_chain::launch::validate_startup_config_with_discovery;
use gensye_chain::network::{config::{DhtMode, NodeConfigFile}, start_node_with_checkpoint_storage};
use gensye_chain::{
    Address, Blockchain, ChainStore, DevnetPolicy, Network, NetworkParams, NodeConfig,
    probe_data_directory, start_rpc,
};

fn main() -> ExitCode {
    match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime.block_on(async_main()),
        Err(error) => {
            eprintln!("error: failed to start async runtime: {error}");
            ExitCode::FAILURE
        }
    }
}

async fn async_main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    match run(&args).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("error: {error}");
            ExitCode::FAILURE
        }
    }
}

async fn run(args: &[String]) -> Result<(), Box<dyn std::error::Error>> {
    if args.first().map(String::as_str) == Some("--version") {
        println!("{}", gensye_chain::release::version_line("gensye-node"));
        return Ok(());
    }
    if args.first().map(String::as_str) == Some("release-info") {
        print!(
            "{}",
            gensye_chain::release::mainnet_release_info_json("gensye-node")
        );
        return Ok(());
    }
    if args.first().map(String::as_str) == Some("--testnet") {
        return Err("Gensye TESTNET is not activated in this build.".into());
    }
    if args.first().map(String::as_str) == Some("dev") {
        return run_legacy(args);
    }
    let usage = "usage: gensye-node <--mainnet|--dev|--pq-dev> [--pq-activation-height HEIGHT] [--pq-new-output-activation-height HEIGHT] [--pq-mandatory-spending-activation-height HEIGHT] [--validate-config|--verify-database|--compact-database|--recover-derived-indexes|--rebuild-rank64-checkpoint] [--rank64-checkpoint|--rank64-checkpoint-shadow] [--datadir PATH] [--p2p-bind IP:PORT] [--p2p-port PORT] [--rpc-bind 127.0.0.1:PORT] [--rpc-port PORT] [--peer HOST:PORT] [--bootstrap HOST:PORT] [--dns-seed HOST:PORT] [--announce-address IP:PORT] [--bootstrap-file PATH] [--no-default-bootstrap] [--no-discovery] [--max-peers N] [--max-inbound N] [--peer-ttl-seconds N] [--isolated] [--enable-mining|--non-mining]";
    if matches!(args.first().map(String::as_str), Some("--help" | "-h")) {
        println!("{usage}");
        return Ok(());
    }
    let Some(network_arg) = args.first().map(String::as_str) else {
        return Err(usage.into());
    };
    let mut params = match network_arg {
        "--mainnet" => NetworkParams::for_network(Network::Mainnet)?,
        "--dev" => NetworkParams::for_network(Network::Devnet)?,
        // This explicit opt-in is confined to the separately identified
        // experimental PQ DEVNET. It does not alter the ordinary DEVNET or
        // MAINNET selectors, parameters, or activation policy.
        "--pq-dev" => NetworkParams::post_quantum_devnet(),
        _ => return Err(usage.into()),
    };
    let mut file_config = None;
    for pair in args.windows(2) {
        if pair[0] == "--config" { if file_config.is_some() { return Err("specify only one --config file".into()); }
            file_config = Some(NodeConfigFile::load(std::path::Path::new(&pair[1]))?); }
    }
    if let Some(selected) = file_config.as_ref().and_then(|f| f.network.as_deref()) {
        if selected.trim_start_matches('-').to_ascii_lowercase() != network_arg.trim_start_matches('-').to_ascii_lowercase()
            && selected.to_ascii_lowercase() != params.network.to_string().to_ascii_lowercase() { return Err("configuration network conflicts with command-line network".into()); }
    }
    let mut discovery = file_config.as_ref().map(|f| f.discovery.clone()).unwrap_or_default();
    let loopback = IpAddr::V4(Ipv4Addr::LOCALHOST);
    let mut policy = DevnetPolicy::for_network(&params);
    let mut p2p_bind = file_config.as_ref().and_then(|f| f.p2p_bind).unwrap_or(SocketAddr::new(loopback, params.default_port));
    let mut rpc_bind = file_config.as_ref().and_then(|f| f.rpc_bind).unwrap_or(SocketAddr::new(loopback, params.default_rpc_port));
    let mut data_dir = file_config.as_ref().and_then(|f| f.datadir.clone());
    let mut peers = file_config.as_ref().map(|f| f.manual_peers.clone()).unwrap_or_default();
    let mut bootstrap_peers = Vec::new();
    let mut dns_seeds = Vec::new();
    let mut announce_address = None;
    let mut discovery_enabled = discovery.enabled;
    let mut isolated = false;
    let mut default_bootstrap = true;
    let mut validate_only = false;
    let mut verify_database = false;
    let mut checkpoint_storage = CheckpointStorage::Ordinary;
    let mut rebuild_rank64 = false;
    let mut compact_database = false;
    let mut recover_derived = false;
    // Command-line nodes are non-mining unless the operator explicitly opts
    // in. This keeps a missing Node 3 role flag fail-closed.
    let mut mining_role = None;
    let mut index = 1;
    while index < args.len() {
        match args[index].as_str() {
            "--config" => { index += 1; args.get(index).ok_or("missing configuration file")?; }
            "--no-default-bootstrap" => default_bootstrap = false,
            "--no-dht" => discovery.dht_enabled = false,
            "--dht-mode" => { index += 1; discovery.dht_mode = DhtMode::parse(args.get(index).ok_or("missing DHT mode")?)?; }
            "--no-dns" => discovery.dns_enabled = false,
            "--no-peer-exchange" => discovery.peer_exchange_enabled = false,
            "--outbound-only" => discovery.outbound_only = true,
            "--public-node" => discovery.public_node = true,
            "--standalone" => discovery.require_sync_for_mining = false,
            "--public-endpoint" => { index += 1; discovery.public_endpoint = Some(args.get(index).ok_or("missing public endpoint")?.parse()?); }
            "--peer-directory" | "--import-peers" => { index += 1; discovery.directory_providers.push(args.get(index).ok_or("missing peer directory")?.clone()); }
            "--bootstrap-file" => { index += 1; discovery.bootstrap_files.push(PathBuf::from(args.get(index).ok_or("missing bootstrap file")?)); }
            "--identity-path" => { index += 1; discovery.identity_path = Some(PathBuf::from(args.get(index).ok_or("missing identity path")?)); }
            "--peerbook-path" => { index += 1; discovery.peerbook_path = Some(PathBuf::from(args.get(index).ok_or("missing peerbook path")?)); }
            "--peerbook-capacity" => { index += 1; discovery.peerbook_capacity = args.get(index).ok_or("missing peerbook capacity")?.parse()?; }
            "--discovery-refresh-seconds" => { index += 1; discovery.refresh_interval_secs = args.get(index).ok_or("missing discovery refresh interval")?.parse()?; }
            "--dht-refresh-seconds" => { index += 1; discovery.dht_refresh_interval_secs = args.get(index).ok_or("missing DHT refresh interval")?.parse()?; }

            // State B is explicit for lifecycle rehearsal. The default PQ
            // DEVNET remains height 1, while a later compact transition can
            // establish and mature classical funds before PQ authorization
            // becomes available.
            "--pq-activation-height" => {
                if network_arg != "--pq-dev" {
                    return Err("--pq-activation-height is restricted to --pq-dev".into());
                }
                index += 1;
                params.post_quantum_activation_height = Some(
                    args.get(index)
                        .ok_or("missing PQ activation height")?
                        .parse()?,
                );
            }
            // State C remains an explicit test-only PQ-DEVNET setting.  It is
            // rejected for every historical network selector before a node
            // can persist or relay under altered rules.
            "--pq-new-output-activation-height" => {
                if network_arg != "--pq-dev" {
                    return Err(
                        "--pq-new-output-activation-height is restricted to --pq-dev".into(),
                    );
                }
                index += 1;
                params.post_quantum_new_output_activation_height = Some(
                    args.get(index)
                        .ok_or("missing PQ new-output activation height")?
                        .parse()?,
                );
            }
            "--pq-mandatory-spending-activation-height" => {
                if network_arg != "--pq-dev" {
                    return Err(
                        "--pq-mandatory-spending-activation-height is restricted to --pq-dev"
                            .into(),
                    );
                }
                index += 1;
                params.post_quantum_mandatory_spending_activation_height = Some(
                    args.get(index)
                        .ok_or("missing PQ mandatory-spending activation height")?
                        .parse()?,
                );
            }
            "--p2p-bind" => {
                index += 1;
                p2p_bind = args.get(index).ok_or("missing P2P bind address")?.parse()?;
            }
            "--p2p-port" => {
                index += 1;
                p2p_bind.set_port(args.get(index).ok_or("missing P2P port")?.parse()?);
            }
            "--rpc-bind" => {
                index += 1;
                rpc_bind = args.get(index).ok_or("missing RPC bind address")?.parse()?;
            }
            "--rpc-port" => {
                index += 1;
                rpc_bind.set_port(args.get(index).ok_or("missing RPC port")?.parse()?);
            }
            "--peer" => {
                index += 1;
                let peer = args.get(index).ok_or("missing peer address")?;
                match peer.parse::<SocketAddr>() {
                    Ok(address) => peers.push(address),
                    // A hostname is resolved asynchronously and re-resolved
                    // periodically by the node's bootstrap manager.
                    Err(_) => bootstrap_peers.push(peer.clone()),
                }
            }
            "--bootstrap" => {
                index += 1;
                bootstrap_peers.push(args.get(index).ok_or("missing bootstrap address")?.clone());
            }
            "--dns-seed" => {
                index += 1;
                dns_seeds.push(args.get(index).ok_or("missing DNS seed address")?.clone());
            }
            "--announce-address" => {
                index += 1;
                announce_address =
                    Some(args.get(index).ok_or("missing announce address")?.parse()?);
            }
            "--no-discovery" => { discovery_enabled = false; discovery.enabled = false; },
            "--max-peers" => {
                index += 1;
                let maximum = args.get(index).ok_or("missing peer limit")?.parse()?;
                policy.max_outbound_peers = maximum;
                policy.outbound_peer_target = maximum;
                discovery.connection_target = maximum;
            }
            "--max-inbound" => {
                index += 1;
                policy.max_inbound_peers =
                    args.get(index).ok_or("missing inbound limit")?.parse()?;
            }
            "--peer-ttl-seconds" => {
                index += 1;
                let seconds = args.get(index).ok_or("missing peer TTL")?.parse()?;
                policy.peer_address_ttl = std::time::Duration::from_secs(seconds);
            }
            "--isolated" => isolated = true,
            "--validate-config" => validate_only = true,
            "--rebuild-rank64-checkpoint" => rebuild_rank64 = true,
            "--rank64-checkpoint" | "--rank64-checkpoint-shadow" => {
                if checkpoint_storage != CheckpointStorage::Ordinary {
                    return Err("select one checkpoint layout option".into());
                }
                checkpoint_storage = if args[index] == "--rank64-checkpoint" {
                    CheckpointStorage::Rank64
                } else {
                    CheckpointStorage::Rank64Shadow
                };
            }
            "--verify-database" => verify_database = true,
            "--recover-derived-indexes" => recover_derived = true,
            "--compact-database" => compact_database = true,
            "--datadir" => {
                index += 1;
                data_dir = Some(PathBuf::from(
                    args.get(index).ok_or("missing data directory")?,
                ));
            }
            "--enable-mining" => set_mining_role(&mut mining_role, true)?,
            "--non-mining" => set_mining_role(&mut mining_role, false)?,
            other => return Err(format!("unknown argument '{other}'").into()),
        }
        index += 1;
    }
    let offline = recover_derived || verify_database || compact_database || rebuild_rank64;
    discovery_enabled &= !isolated;
    if params.network == Network::Mainnet
        && default_bootstrap
        && discovery_enabled
        && !offline
        && file_config.is_none()
        && peers.is_empty()
        && bootstrap_peers.is_empty()
        && dns_seeds.is_empty()
        && discovery.bootstrap_files.is_empty()
        && discovery.directory_providers.is_empty()
        && let Ok(executable) = env::current_exe()
        && let Some(bin) = executable.parent()
    {
        let legacy = bin.join("mainnet-bootstrap.txt");
        let inventory = if legacy.is_file() {
            legacy
        } else {
            bin.join("../config/mainnet-bootstrap.txt")
        };
        // Register the expected path even if it is absent. Discovery can
        // report the error and retry after an operator installs the file.
        discovery.bootstrap_files.push(inventory);
    }
    // Relay and mempool policy follows the selected network so that the wire
    // and store decoder ceiling can never be stricter than this network's
    // consensus transaction limit.
    let config = NodeConfig {
        p2p_listen: p2p_bind,
        peers,
        bootstrap_peers,
        dns_seeds,
        announce_address,
        discovery_enabled,
        params: params.clone(),
        policy,
        data_dir: data_dir.clone(),
        mining_enabled: mining_role.or_else(|| file_config.as_ref().and_then(|f| f.mining_enabled)).unwrap_or(false),
        node_id: None,
    };
    if checkpoint_storage != CheckpointStorage::Ordinary && config.data_dir.is_none() {
        return Err("checkpoint layout options require a durable data directory".into());
    }
    discovery.enabled &= discovery_enabled;
    discovery.validate()?;
    let validation = validate_startup_config_with_discovery(&config, rpc_bind, &discovery)?;
    if offline {
        if validate_only || checkpoint_storage != CheckpointStorage::Ordinary
            || u8::from(verify_database) + u8::from(compact_database) + u8::from(recover_derived) + u8::from(rebuild_rank64) != 1
        {
            return Err(
                "select one offline database operation without a runtime checkpoint layout option"
                    .into(),
            );
        }
        let data_dir = config
            .data_dir
            .as_ref()
            .ok_or("offline database maintenance requires an explicit --datadir")?;
        if rebuild_rank64 {
            let report = ChainStore::rebuild_rank64_checkpoint(data_dir, params.clone(), config.policy.clone())?;
            println!("RANK64 checkpoint rebuilt from native replay");
            println!("Height: {}\nBest hash: {}\nCumulative work: {}", report.height, report.best_hash, report.cumulative_work);
            return Ok(());
        }
        if recover_derived {
            let report=ChainStore::recover_derived_indexes(data_dir,params.clone(),config.policy.clone())?;
            println!("Derived proof indexes: reconstructed and verified");
            println!("Height: {}\nBest hash: {}\nCumulative work: {}",report.height,report.best_hash,report.cumulative_work);
            println!("Canonical database opened read-only; disposable public copy replayed. No P2P, RPC or mining started.");
            return Ok(());
        }
        if verify_database {
            let verification =
                ChainStore::verify_existing(data_dir, params.clone(), config.policy.clone())?;
            let database_bytes = std::fs::metadata(data_dir.join("gensye.redb"))?.len();
            println!("Database verification: valid");
            println!("Database bytes: {database_bytes}");
            println!("Validated network: {}", params.network);
            println!("Height: {}", verification.height);
            println!("Best hash: {}", verification.best_hash);
            println!("Cumulative work: {}", verification.cumulative_work);
            println!(
                "The operation used the exclusive database lock and did not start P2P or RPC."
            );
            return Ok(());
        }
        let database_path = data_dir.join("gensye.redb");
        let before_bytes = std::fs::metadata(&database_path)?.len();
        let compacted =
            ChainStore::compact_existing(data_dir, params.clone(), config.policy.clone())?;
        let after_bytes = std::fs::metadata(&database_path)?.len();
        println!(
            "Database compaction: {}",
            if compacted { "performed" } else { "not needed" }
        );
        println!("Database bytes: {before_bytes} -> {after_bytes}");
        println!("Validated network: {}", params.network);
        println!("The operation used the exclusive database lock and did not start P2P or RPC.");
        return Ok(());
    }
    if validate_only {
        if let Some(path) = &config.data_dir {
            probe_data_directory(path)?;
        }
        println!("Configuration: VALID (non-networking preflight)");
        println!("Network: {}", params.network);
        println!("Network ID: {}", params.network_id);
        println!("Durable storage: {}", config.data_dir.is_some());
        println!(
            "Storage write/sync probe: {}",
            if config.data_dir.is_some() {
                "passed"
            } else {
                "not requested"
            }
        );
        println!("Database ownership lock: verified only during authoritative node startup");
        println!("RPC isolation: loopback-only");
        println!("P2P listener configured: {p2p_bind}");
        println!("Configured operator peers: {}", config.peers.len());
        println!(
            "Configured bootstrap sources: {}",
            config.bootstrap_peers.len() + discovery.bootstrap_endpoints.len()
        );
        let dns_count = if discovery.dns_enabled {
            config.dns_seeds.len() + discovery.dns_seeds.len()
        } else { 0 };
        println!("Configured DNS seeds: {dns_count}");
        println!("Configured bootstrap files: {}", discovery.bootstrap_files.len());
        println!("Configured peer directories: {}", discovery.directory_providers.len());
        println!("Discovery enabled: {}", config.discovery_enabled);
        println!("Mining enabled: {}", config.mining_enabled);
        println!(
            "Wallet path separation: node stores no wallet; wallet CLI storage requires separate review"
        );
        println!(
            "Release source commit: {}",
            gensye_chain::release::source_commit()
        );
        println!(
            "Release source tree: {}",
            gensye_chain::release::source_tree()
        );
        for warning in &validation.warnings {
            println!("WARNING: {warning}");
        }
        for approval in &validation.approvals {
            println!("REQUIRES FOUNDER APPROVAL: {approval}");
        }
        println!(
            "Static configuration validation does not prove peer reachability, handshake success, synchronization, or public MAINNET readiness."
        );
        return Ok(());
    }
    for warning in &validation.warnings {
        eprintln!("warning: {warning}");
    }
    let node = start_node_with_checkpoint_storage(config, discovery, checkpoint_storage).await?;
    if isolated {
        node.set_network_isolated(true).await;
    }
    let rpc = match start_rpc(node.clone(), rpc_bind).await {
        Ok(address) => address,
        Err(error) => {
            node.shutdown_and_wait().await;
            return Err(error.into());
        }
    };
    let snapshot = node.snapshot().await;
    println!("Gensye Network {}", params.network);
    println!("Network: {}", params.network);
    println!("Protocol: 1");
    println!("Genesis: {}", snapshot.genesis_hash);
    println!("P2P bind: {}", node.p2p_address());
    println!("RPC bind: {rpc}");
    println!(
        "Data directory: {}",
        data_dir
            .as_ref()
            .map(|path| path.display().to_string())
            .unwrap_or_else(|| "(ephemeral)".to_owned())
    );
    println!("Height: {}", snapshot.height);
    println!("Best hash: {}", snapshot.best_hash);
    println!("Cumulative work: {}", snapshot.cumulative_work);
    println!("Peers: {}", snapshot.peer_count);
    let discovery = node.discovery_status().await;
    println!("Discovery: {}", discovery.state);
    println!("DHT: {} (public reachability requires independent callbacks)", discovery.dht_mode);
    println!("Mining ready: {}", discovery.mining_ready);
    println!("Node services started; synchronisation status: {}", snapshot.sync_status);
    let (signal_sender, mut signal_receiver) = tokio::sync::mpsc::channel(1);
    let ctrl_c_sender = signal_sender.clone();
    tokio::spawn(async move {
        let _ = tokio::signal::ctrl_c().await;
        let _ = ctrl_c_sender.try_send(());
    });
    let shutdown_waiter = node.clone();
    tokio::spawn(async move {
        shutdown_waiter.wait_for_shutdown().await;
        let _ = signal_sender.try_send(());
    });
    let _ = signal_receiver.recv().await;
    // Wait for peer-book persistence, connection teardown and the durable
    // store lock to be released before the process exits.
    node.shutdown_and_wait().await;
    Ok(())
}

fn set_mining_role(role: &mut Option<bool>, enabled: bool) -> Result<(), &'static str> {
    if role.replace(enabled).is_some() {
        return Err("mining role may be specified only once");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{run, set_mining_role};
    use gensye_chain::{ChainStore, DevnetPolicy, NetworkParams};

    #[test]
    fn command_line_mining_is_opt_in_and_conflicting_role_fails() {
        let mut role = None;
        assert!(!role.unwrap_or(false));
        set_mining_role(&mut role, true).unwrap();
        assert_eq!(role, Some(true));
        assert!(set_mining_role(&mut role, false).is_err());
    }

    #[tokio::test]
    async fn database_maintenance_requires_an_explicit_data_directory() {
        let args = vec!["--dev".to_owned(), "--compact-database".to_owned()];
        let error = run(&args).await.unwrap_err();
        assert!(
            error
                .to_string()
                .contains("offline database maintenance requires an explicit --datadir")
        );
    }

    #[tokio::test]
    async fn explicit_cli_mining_role_overrides_file_default_but_duplicate_cli_roles_fail() {
        let path = std::env::temp_dir().join(format!("gensye-atlas-config-role-{}.json",std::process::id()));
        std::fs::write(&path, br#"{"network":"devnet","mining_enabled":false}"#).unwrap();
        let args = vec!["--dev".to_owned(),"--config".to_owned(),path.display().to_string(),"--enable-mining".to_owned(),"--validate-config".to_owned()];
        let overridden = run(&args).await;
        let mut duplicated = args;
        duplicated.push("--non-mining".to_owned());
        let rejected = run(&duplicated).await.unwrap_err();
        let _=std::fs::remove_file(path);
        overridden.unwrap();
        assert!(rejected.to_string().contains("mining role may be specified only once"));
    }

    #[tokio::test]
    async fn database_maintenance_modes_are_exclusive() {
        let args = vec![
            "--dev".to_owned(),
            "--verify-database".to_owned(),
            "--compact-database".to_owned(),
        ];
        let error = run(&args).await.unwrap_err();
        assert!(error.to_string().contains("select only one"));
    }

    #[tokio::test]
    async fn database_compaction_command_uses_offline_maintenance_path() {
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "gensye-node-compact-command-{}-{nonce}",
            std::process::id()
        ));
        let params = NetworkParams::devnet();
        let policy = DevnetPolicy::default();
        let (store, chain, _) = ChainStore::open(&path, params.clone(), policy.clone()).unwrap();
        let expected_tip = chain.tip().hash();
        drop(store);

        let args = vec![
            "--dev".to_owned(),
            "--datadir".to_owned(),
            path.display().to_string(),
            "--compact-database".to_owned(),
        ];
        run(&args).await.unwrap();

        let (_store, reopened, _) = ChainStore::open(&path, params, policy).unwrap();
        assert_eq!(reopened.tip().hash(), expected_tip);
        let _ = std::fs::remove_dir_all(path);
    }

    #[tokio::test]
    async fn database_verification_command_uses_non_migrating_offline_path() {
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "gensye-node-verify-command-{}-{nonce}",
            std::process::id()
        ));
        let params = NetworkParams::devnet();
        let policy = DevnetPolicy::default();
        let (store, chain, _) = ChainStore::open(&path, params.clone(), policy.clone()).unwrap();
        let expected_tip = chain.tip().hash();
        drop(store);

        let args = vec![
            "--dev".to_owned(),
            "--datadir".to_owned(),
            path.display().to_string(),
            "--verify-database".to_owned(),
        ];
        run(&args).await.unwrap();

        let (_store, reopened, _) = ChainStore::open(&path, params, policy).unwrap();
        assert_eq!(reopened.tip().hash(), expected_tip);
        let _ = std::fs::remove_dir_all(path);
    }
}

fn run_legacy(args: &[String]) -> Result<(), Box<dyn std::error::Error>> {
    let mut chain = Blockchain::new(NetworkParams::devnet());
    println!("Gensye Chain DEVNET");
    println!("Network: {}", chain.params().network);
    println!("Network ID: {}", chain.params().network_id);
    println!("Height: {}", chain.height());
    println!("Genesis: {}", chain.genesis_hash());
    println!("Genesis nonce: {}", chain.blocks()[0].header.nonce);
    match args.get(1).map(String::as_str) {
        None => Ok(()),
        Some("mine") => {
            let blocks = args
                .get(2)
                .map(String::as_str)
                .unwrap_or("1")
                .parse::<u64>()?;
            let recipient = args
                .get(3)
                .map(|value| Address::decode(value, chain.params().address_prefix))
                .transpose()?;
            for _ in 0..blocks {
                let block = match &recipient {
                    Some(address) => chain.mine_to(address.public_key_hash())?,
                    None => chain.mine_next_block()?,
                };
                println!(
                    "Mined height {}: {} (nonce {})",
                    block.header.height,
                    block.hash(),
                    block.header.nonce
                );
            }
            println!("Height: {}", chain.height());
            println!("Tip: {}", chain.tip().hash());
            Ok(())
        }
        Some(command) => Err(format!("unknown command '{command}'").into()),
    }
}
