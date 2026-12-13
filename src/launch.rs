//! Fail-closed, non-networking validation for node launch configuration.

use core::fmt;
use std::{
    env, fs,
    fs::OpenOptions,
    io::{self, Write},
    net::SocketAddr,
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

use crate::{Network, NodeConfig, network::config::DiscoveryConfig};

#[derive(Debug)]
pub enum LaunchConfigError {
    MainnetDataDirectoryRequired,
    DataDirectoryIsFile(PathBuf),
    DataDirectoryUnavailable(io::Error),
    PublicRpcBind(SocketAddr),
    InvalidP2pBind(SocketAddr),
    InvalidPeer(SocketAddr),
    InvalidBootstrap(String),
    InvalidDnsSeed(String),
    InvalidAnnounceAddress(SocketAddr),
    InvalidPeerLimits,
    UnsafeMainnetPeerPolicy,
    InvalidConsensusActivation,
}

impl fmt::Display for LaunchConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MainnetDataDirectoryRequired => f.write_str(
                "MAINNET requires an explicit durable --datadir; ephemeral chainstate is refused",
            ),
            Self::DataDirectoryIsFile(_) => {
                f.write_str("data directory is a regular file, not a directory")
            }
            Self::DataDirectoryUnavailable(error) => {
                write!(f, "data directory is not durably writable: {error}")
            }
            Self::PublicRpcBind(address) => {
                write!(f, "administrative RPC must bind to loopback, not {address}")
            }
            Self::InvalidP2pBind(address) => {
                write!(f, "public P2P listener has an invalid zero port: {address}")
            }
            Self::InvalidPeer(address) => write!(f, "invalid operator peer address: {address}"),
            Self::InvalidBootstrap(_) => f.write_str("invalid bootstrap endpoint syntax"),
            Self::InvalidDnsSeed(_) => f.write_str("invalid DNS seed endpoint syntax"),
            Self::InvalidAnnounceAddress(address) => {
                write!(f, "invalid announced peer address: {address}")
            }
            Self::InvalidPeerLimits => f.write_str(
                "peer limits are inconsistent with their configured targets and admission bounds",
            ),
            Self::UnsafeMainnetPeerPolicy => f.write_str(
                "MAINNET learned-address policy must reject private and unroutable addresses",
            ),
            Self::InvalidConsensusActivation => f.write_str(
                "post-quantum activation heights or resource limits are incoherent for this network",
            ),
        }
    }
}

impl std::error::Error for LaunchConfigError {}

/// Warnings and approval boundaries emitted by non-networking validation.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct LaunchValidation {
    pub warnings: Vec<String>,
    pub approvals: Vec<String>,
}

/// Validates every node-owned setting without opening storage or sockets.
///
/// This function is also called by `start_node`, keeping the durable MAINNET
/// requirement below the CLI boundary for embedders and future binaries.
pub fn validate_node_config(config: &NodeConfig) -> Result<LaunchValidation, LaunchConfigError> {
    validate_node_config_with_discovery(config, None)
}

fn validate_node_config_with_discovery(
    config: &NodeConfig,
    discovery: Option<&DiscoveryConfig>,
) -> Result<LaunchValidation, LaunchConfigError> {
    if !config.params.post_quantum_configuration_is_valid()
        || !config
            .params
            .mainnet_post_quantum_schedule_is_source_bound()
    {
        return Err(LaunchConfigError::InvalidConsensusActivation);
    }
    if config.params.network == Network::Mainnet && config.data_dir.is_none() {
        return Err(LaunchConfigError::MainnetDataDirectoryRequired);
    }
    if let Some(path) = &config.data_dir
        && path.exists()
        && !path.is_dir()
    {
        return Err(LaunchConfigError::DataDirectoryIsFile(path.clone()));
    }
    for peer in &config.peers {
        if peer.port() == 0 || peer.ip().is_unspecified() || peer.ip().is_multicast() {
            return Err(LaunchConfigError::InvalidPeer(*peer));
        }
    }
    for endpoint in &config.bootstrap_peers {
        if parse_host_port(endpoint).is_none() {
            return Err(LaunchConfigError::InvalidBootstrap(endpoint.clone()));
        }
    }
    for endpoint in &config.dns_seeds {
        if crate::network::node::parse_dns_seed(endpoint).is_none() {
            return Err(LaunchConfigError::InvalidDnsSeed(endpoint.clone()));
        }
    }
    if let Some(address) = config.announce_address
        && (address.port() == 0 || address.ip().is_unspecified() || address.ip().is_multicast())
    {
        return Err(LaunchConfigError::InvalidAnnounceAddress(address));
    }
    if config.policy.outbound_peer_target > config.policy.max_outbound_peers
        || (config.policy.outbound_peer_target > 0 && config.policy.max_outbound_dials == 0)
        || (config.policy.max_inbound_peers > 0 && config.policy.max_inbound_peers_per_ip == 0)
        || config.policy.max_dns_seed_sources == 0
        || config.policy.max_dns_seed_candidates_per_source == 0
        || config.policy.max_concurrent_dns_resolutions == 0
        || config.policy.dns_seed_resolution_timeout.is_zero()
    {
        return Err(LaunchConfigError::InvalidPeerLimits);
    }
    if config.params.network == Network::Mainnet && config.policy.allow_private_peer_addresses {
        return Err(LaunchConfigError::UnsafeMainnetPeerPolicy);
    }

    let mut result = LaunchValidation::default();
    if let Some(path) = &config.data_dir
        && configured_sync_root_contains(path)
    {
        result.warnings.push(
            "the data directory is inside a configured synchronization-managed folder; live blockchain and wallet stores should use a local non-synchronized path"
                .to_owned(),
        );
    }
    if config.params.network == Network::Mainnet {
        let source_commit = crate::release::source_commit();
        let source_tree = crate::release::source_tree();
        if source_commit.len() != 40
            || !source_commit.bytes().all(|byte| byte.is_ascii_hexdigit())
            || source_tree != "clean"
        {
            result.warnings.push(
                "the binary does not report a clean, full source commit identity; it is not eligible for release or public launch"
                    .to_owned(),
            );
        }
        let dns_enabled = discovery.is_none_or(|d| d.dns_enabled);
        let has_dns = dns_enabled
            && (!config.dns_seeds.is_empty() || discovery.is_some_and(|d| !d.dns_seeds.is_empty()));
        let has_inventory = discovery.is_some_and(|d| {
            !d.bootstrap_endpoints.is_empty() || !d.bootstrap_files.is_empty()
                || !d.directory_providers.is_empty()
        });
        if config.discovery_enabled && config.peers.is_empty()
            && config.bootstrap_peers.is_empty() && !has_dns && !has_inventory
        {
            result.warnings.push(
                "no MAINNET bootstrap, DNS seed, or operator peer is configured; a listener alone does not establish connectivity or synchronization"
                    .to_owned(),
            );
        }
        if config.discovery_enabled && !has_dns && discovery.is_some() && dns_enabled && !has_inventory {
            result.warnings.push(
                "MAINNET DNS seed discovery has no configured seed names"
                    .to_owned(),
            );
        }
        if config.announce_address.is_none() && config.p2p_listen.ip().is_unspecified() {
            result.warnings.push(
                "the wildcard P2P listener has no explicit announcement address; inbound reachability is not established"
                    .to_owned(),
            );
        }
        result.approvals.push(
            "actual founder transfer and irreversible public MAINNET deployment require explicit founder approval"
                .to_owned(),
        );
    }
    Ok(result)
}

/// Adds RPC isolation validation without opening a listener.
pub fn validate_startup_config(
    config: &NodeConfig,
    rpc_bind: SocketAddr,
) -> Result<LaunchValidation, LaunchConfigError> {
    validate_startup_rpc(config, rpc_bind)?;
    validate_node_config(config)
}

/// Validates the CLI startup configuration and accounts for file-based sources
/// in its diagnostics without resolving names or importing any contacts.
pub fn validate_startup_config_with_discovery(
    config: &NodeConfig,
    rpc_bind: SocketAddr,
    discovery: &DiscoveryConfig,
) -> Result<LaunchValidation, LaunchConfigError> {
    validate_startup_rpc(config, rpc_bind)?;
    validate_node_config_with_discovery(config, Some(discovery))
}

fn validate_startup_rpc(config: &NodeConfig, rpc_bind: SocketAddr) -> Result<(), LaunchConfigError> {
    if config.p2p_listen.port() == 0 && !config.p2p_listen.ip().is_loopback() {
        return Err(LaunchConfigError::InvalidP2pBind(config.p2p_listen));
    }
    if !rpc_bind.ip().is_loopback() {
        return Err(LaunchConfigError::PublicRpcBind(rpc_bind));
    }
    Ok(())
}

/// Verifies directory creation and a create/write/sync/delete cycle without
/// opening or modifying the chain database. Database ownership remains an
/// authoritative startup-time check performed by redb.
pub fn probe_data_directory(path: &Path) -> Result<(), LaunchConfigError> {
    if path.exists() && !path.is_dir() {
        return Err(LaunchConfigError::DataDirectoryIsFile(path.to_path_buf()));
    }
    fs::create_dir_all(path).map_err(LaunchConfigError::DataDirectoryUnavailable)?;
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let probe = path.join(format!(
        ".gensye-storage-probe-{}-{nonce}",
        std::process::id()
    ));
    let result = (|| {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&probe)?;
        file.write_all(b"gensye durable storage probe\n")?;
        file.sync_all()?;
        drop(file);
        fs::remove_file(&probe)?;
        Ok::<(), io::Error>(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&probe);
    }
    result.map_err(LaunchConfigError::DataDirectoryUnavailable)
}

fn parse_host_port(endpoint: &str) -> Option<(&str, u16)> {
    let endpoint = endpoint.trim();
    if let Some(rest) = endpoint.strip_prefix('[') {
        let (host, rest) = rest.split_once(']')?;
        let port = rest.strip_prefix(':')?.parse().ok()?;
        return (!host.is_empty() && port != 0).then_some((host, port));
    }
    let (host, port) = endpoint.rsplit_once(':')?;
    let port = port.parse().ok()?;
    (!host.is_empty() && !host.contains(':') && port != 0).then_some((host, port))
}

fn configured_sync_root_contains(path: &Path) -> bool {
    let absolute = path
        .canonicalize()
        .unwrap_or_else(|_| absolute_without_io(path));
    ["OneDrive", "OneDriveCommercial", "OneDriveConsumer"]
        .into_iter()
        .filter_map(env::var_os)
        .map(PathBuf::from)
        .map(|root| root.canonicalize().unwrap_or(root))
        .any(|root| absolute.starts_with(root))
}

fn absolute_without_io(path: &Path) -> PathBuf {
    if path.is_absolute() {
        path.to_path_buf()
    } else {
        env::current_dir()
            .unwrap_or_else(|_| PathBuf::from("."))
            .join(path)
    }
}
