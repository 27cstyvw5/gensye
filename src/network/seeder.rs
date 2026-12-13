//! Standalone, bounded Gensye Network crawler and authoritative DNS publisher.
//!
//! An address is a candidate until this process has completed its own outbound
//! namespace/profile handshake and a fresh ping challenge. Advertisements and
//! saved state never grant current-run verification. No wallet is opened.

use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    net::{IpAddr, SocketAddr},
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream, UdpSocket, lookup_host},
    sync::{RwLock, mpsc, oneshot, watch},
    task::{Id, JoinHandle, JoinSet},
    time::{MissedTickBehavior, timeout},
};

#[cfg(test)]
use crate::Hash256;
use crate::{DevnetPolicy, Network, NetworkParams, chain::deterministic_genesis};

use super::{
    FrameError, Message, NETWORK_PROTOCOL_VERSION, VersionMessage,
    discovery::{
        NetworkGroup, SERVICE_ADDR_EXCHANGE_V2, SERVICE_ADDR_RELAY_V1, acceptable_learned_address,
        address_group, current_unix_seconds, normalize_socket_addr, publicly_routable, splitmix64,
    },
    json::{JsonLimits, JsonValue, parse_json_bounded},
    peer_directory::{PEER_DIRECTORY_FORMAT_VERSION, PortablePeerDirectory, PortablePeerEntry},
    read_message, write_message,
};

const CONFIG_LIMIT: usize = 64 * 1024;
const STATE_LIMIT: usize = 16 * 1024 * 1024;
const STATE_VERSION: u64 = 1;
const MAX_PROBE_MESSAGES: usize = 32;
const MAX_PROBE_PAYLOAD: usize = 64 * 1024;
const MAX_TCP_DNS_BYTES: usize = 4_096;

#[derive(Debug)]
pub enum SeederError {
    Io(io::Error),
    Config(String),
    State(&'static str),
    Frame(FrameError),
    Incompatible(&'static str),
    Timeout,
    Task(String),
}

impl std::fmt::Display for SeederError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(e) => write!(f, "seeder I/O: {e}"),
            Self::Config(e) => write!(f, "seeder configuration: {e}"),
            Self::State(e) => write!(f, "seeder state: {e}"),
            Self::Frame(e) => write!(f, "seeder protocol: {e}"),
            Self::Incompatible(e) => write!(f, "incompatible peer: {e}"),
            Self::Timeout => f.write_str("seeder connection deadline exceeded"),
            Self::Task(e) => write!(f, "seeder worker: {e}"),
        }
    }
}
impl std::error::Error for SeederError {}
impl From<io::Error> for SeederError {
    fn from(value: io::Error) -> Self {
        Self::Io(value)
    }
}
impl From<FrameError> for SeederError {
    fn from(value: FrameError) -> Self {
        Self::Frame(value)
    }
}

#[derive(Clone, Debug)]
pub struct SeederDnsConfig {
    pub listen: SocketAddr,
    pub zone: String,
    pub nameserver: String,
    pub hostmaster: String,
    pub ttl_secs: u32,
    pub max_answers: usize,
    pub max_response_bytes: usize,
    pub queries_per_second: u32,
    pub queries_per_ip_per_second: u32,
    pub max_rate_clients: usize,
    pub tcp_max_connections: usize,
    pub tcp_max_connections_per_group: usize,
    pub tcp_total_timeout_secs: u64,
    pub tcp_idle_timeout_secs: u64,
    pub tcp_max_queries: usize,
}

impl SeederDnsConfig {
    pub fn new(listen: SocketAddr, zone: String, nameserver: String) -> Self {
        Self {
            listen,
            hostmaster: format!("hostmaster.{zone}"),
            zone,
            nameserver,
            ttl_secs: 300,
            max_answers: 16,
            max_response_bytes: 512,
            queries_per_second: 100,
            queries_per_ip_per_second: 5,
            max_rate_clients: 2_048,
            tcp_max_connections: 16,
            tcp_max_connections_per_group: 2,
            tcp_total_timeout_secs: 10,
            tcp_idle_timeout_secs: 3,
            tcp_max_queries: 8,
        }
    }

    fn validate(&self, isolated_test: bool) -> Result<(), SeederError> {
        for value in [&self.zone, &self.nameserver, &self.hostmaster] {
            if !valid_dns_name(value) {
                return config_error("DNS names must be ordinary ASCII hostnames");
            }
        }
        if self.listen.port() == 0 && !isolated_test {
            return config_error("DNS listen port must be nonzero");
        }
        if isolated_test && !self.listen.ip().is_loopback() {
            return config_error("isolated-test DNS must bind loopback");
        }
        if !isolated_test
            && (self.nameserver.eq_ignore_ascii_case(&self.zone)
                || self
                    .nameserver
                    .to_ascii_lowercase()
                    .ends_with(&format!(".{}", self.zone.to_ascii_lowercase())))
        {
            return config_error(
                "nameserver must resolve outside the seeded zone; manage its address records separately",
            );
        }
        if !(1..=3_600).contains(&self.ttl_secs)
            || !(1..=32).contains(&self.max_answers)
            || !(128..=1_232).contains(&self.max_response_bytes)
            || !(1..=10_000).contains(&self.queries_per_second)
            || !(1..=1_000).contains(&self.queries_per_ip_per_second)
            || !(1..=65_536).contains(&self.max_rate_clients)
            || !(1..=128).contains(&self.tcp_max_connections)
            || self.tcp_max_connections_per_group == 0
            || self.tcp_max_connections_per_group > self.tcp_max_connections
            || !(1..=60).contains(&self.tcp_total_timeout_secs)
            || !(1..=10).contains(&self.tcp_idle_timeout_secs)
            || self.tcp_idle_timeout_secs > self.tcp_total_timeout_secs
            || !(1..=32).contains(&self.tcp_max_queries)
        {
            return config_error("DNS limits exceed supported bounds");
        }
        Ok(())
    }
}

/// MAINNET is the only public namespace. Private-address crawling is confined
/// to the explicit, loopback-only DEVNET test mode.
#[derive(Clone, Debug)]
pub struct SeederConfig {
    pub state_dir: PathBuf,
    pub contacts: Vec<String>,
    pub isolated_test: bool,
    /// A/AAAA cannot carry a port. Only verified endpoints at this port enter DNS.
    pub p2p_port: u16,
    pub max_peers: usize,
    pub max_peers_per_group: usize,
    pub max_candidates_per_source: usize,
    pub concurrency: usize,
    pub concurrency_per_group: usize,
    pub max_addresses_per_probe: usize,
    pub required_successes: u32,
    pub probe_timeout_secs: u64,
    pub refresh_secs: u64,
    pub verification_ttl_secs: u64,
    pub candidate_ttl_secs: u64,
    pub max_retry_secs: u64,
    pub contact_refresh_secs: u64,
    pub publish_interval_secs: u64,
    pub max_published_peers: usize,
    pub max_published_per_group: usize,
    pub log_max_bytes: u64,
    pub dns: Option<SeederDnsConfig>,
}

impl Default for SeederConfig {
    fn default() -> Self {
        Self {
            state_dir: PathBuf::from("seeder-data"),
            contacts: Vec::new(),
            isolated_test: false,
            p2p_port: crate::params::MAINNET_P2P_PORT,
            max_peers: 4_096,
            max_peers_per_group: 32,
            max_candidates_per_source: 64,
            concurrency: 8,
            concurrency_per_group: 1,
            max_addresses_per_probe: 32,
            required_successes: 2,
            probe_timeout_secs: 8,
            refresh_secs: 600,
            verification_ttl_secs: 1_800,
            candidate_ttl_secs: 86_400,
            max_retry_secs: 1_800,
            contact_refresh_secs: 300,
            publish_interval_secs: 5,
            max_published_peers: 2_048,
            max_published_per_group: 4,
            log_max_bytes: 1_048_576,
            dns: None,
        }
    }
}

impl SeederConfig {
    pub fn params(&self) -> NetworkParams {
        if self.isolated_test {
            NetworkParams::devnet()
        } else {
            NetworkParams::for_network(Network::Mainnet).expect("MAINNET is implemented")
        }
    }

    pub fn validate(&self) -> Result<(), SeederError> {
        if self.state_dir.as_os_str().is_empty() {
            return config_error("state_dir is empty");
        }
        if self.contacts.len() > 64 {
            return config_error("at most 64 contacts are supported");
        }
        for contact in &self.contacts {
            validate_contact(contact, self.isolated_test)?;
        }
        if self.p2p_port == 0
            || !(1..=16_384).contains(&self.max_peers)
            || !(1..=256).contains(&self.max_peers_per_group)
            || !(1..=256).contains(&self.max_candidates_per_source)
            || !(1..=64).contains(&self.concurrency)
            || self.concurrency_per_group == 0
            || self.concurrency_per_group > self.concurrency
            || !(1..=256).contains(&self.max_addresses_per_probe)
            || !(1..=8).contains(&self.required_successes)
            || !(1..=60).contains(&self.probe_timeout_secs)
            || self.refresh_secs == 0
            || self.refresh_secs > 86_400
            || self.verification_ttl_secs < self.refresh_secs
            || self.verification_ttl_secs > 86_400
            || self.candidate_ttl_secs < self.verification_ttl_secs
            || self.candidate_ttl_secs > 30 * 86_400
            || !(1..=1_800).contains(&self.max_retry_secs)
            || !(1..=86_400).contains(&self.contact_refresh_secs)
            || !(1..=3_600).contains(&self.publish_interval_secs)
            || self.max_published_peers == 0
            || self.max_published_peers > 2_048
            || self.max_published_per_group == 0
            || self.max_published_per_group > 32
            || !(4_096..=16 * 1_048_576).contains(&self.log_max_bytes)
        {
            return config_error(
                "crawler limits exceed supported bounds or TTL is shorter than refresh",
            );
        }
        if !self.isolated_test
            && (self.refresh_secs < 30
                || self.contact_refresh_secs < 30
                || self.publish_interval_secs < 5)
        {
            return config_error(
                "public refresh/contact intervals must be >=30s and publication >=5s",
            );
        }
        if let Some(dns) = &self.dns {
            dns.validate(self.isolated_test)?;
        }
        Ok(())
    }

    pub fn load(path: &Path, allow_isolated_test: bool) -> Result<Self, SeederError> {
        let bytes = read_bounded(path, CONFIG_LIMIT)?;
        let mut config = Self::from_json(&bytes, allow_isolated_test)?;
        if config.state_dir.is_relative() {
            config.state_dir = path
                .parent()
                .unwrap_or_else(|| Path::new("."))
                .join(&config.state_dir);
        }
        config.validate()?;
        Ok(config)
    }

    pub fn from_json(bytes: &[u8], allow_isolated_test: bool) -> Result<Self, SeederError> {
        let root = parse_json_bounded(
            bytes,
            JsonLimits {
                max_bytes: CONFIG_LIMIT,
                max_depth: 4,
                max_string_bytes: 1_024,
                max_collection_items: 128,
            },
        )
        .map_err(|e| SeederError::Config(e.to_string()))?;
        let object = object(&root)?;
        reject_unknown(
            object,
            &[
                "network",
                "state_dir",
                "contacts",
                "p2p_port",
                "max_peers",
                "max_peers_per_group",
                "max_candidates_per_source",
                "concurrency",
                "concurrency_per_group",
                "max_addresses_per_probe",
                "required_successes",
                "probe_timeout_secs",
                "refresh_secs",
                "verification_ttl_secs",
                "candidate_ttl_secs",
                "max_retry_secs",
                "contact_refresh_secs",
                "publish_interval_secs",
                "max_published_peers",
                "max_published_per_group",
                "log_max_bytes",
                "dns",
            ],
        )?;
        let mut config = Self::default();
        match optional_string(object, "network")?.unwrap_or("mainnet") {
            "mainnet" => {}
            "devnet-isolated" if allow_isolated_test => {
                config.isolated_test = true;
                config.p2p_port = crate::params::DEVNET_P2P_PORT;
            }
            "devnet-isolated" => return config_error("devnet-isolated requires --isolated-test"),
            _ => {
                return config_error(
                    "network must be mainnet or explicitly authorised devnet-isolated",
                );
            }
        }
        if allow_isolated_test && !config.isolated_test {
            return config_error("--isolated-test requires network devnet-isolated");
        }
        if let Some(value) = optional_string(object, "state_dir")? {
            config.state_dir = PathBuf::from(value);
        }
        if let Some(value) = object.get("contacts") {
            config.contacts = value
                .as_array()
                .ok_or_else(|| SeederError::Config("contacts must be an array".into()))?
                .iter()
                .map(|value| {
                    value
                        .as_str()
                        .map(str::to_owned)
                        .ok_or_else(|| SeederError::Config("contacts must contain strings".into()))
                })
                .collect::<Result<_, _>>()?;
        }
        macro_rules! field {
            ($name:ident) => {
                if let Some(value) = optional_number(object, stringify!($name))? {
                    config.$name = value.try_into().map_err(|_| {
                        SeederError::Config(concat!(stringify!($name), " out of range").into())
                    })?;
                }
            };
        }
        field!(p2p_port);
        field!(max_peers);
        field!(max_peers_per_group);
        field!(max_candidates_per_source);
        field!(concurrency);
        field!(concurrency_per_group);
        field!(max_addresses_per_probe);
        field!(required_successes);
        field!(probe_timeout_secs);
        field!(refresh_secs);
        field!(verification_ttl_secs);
        field!(candidate_ttl_secs);
        field!(max_retry_secs);
        field!(contact_refresh_secs);
        field!(publish_interval_secs);
        field!(max_published_peers);
        field!(max_published_per_group);
        field!(log_max_bytes);
        if let Some(value) = object.get("dns")
            && value != &JsonValue::Null
        {
            let dns = object_value(value)?;
            reject_unknown(
                dns,
                &[
                    "listen",
                    "zone",
                    "nameserver",
                    "hostmaster",
                    "ttl_secs",
                    "max_answers",
                    "max_response_bytes",
                    "queries_per_second",
                    "queries_per_ip_per_second",
                    "max_rate_clients",
                    "tcp_max_connections",
                    "tcp_max_connections_per_group",
                    "tcp_total_timeout_secs",
                    "tcp_idle_timeout_secs",
                    "tcp_max_queries",
                ],
            )?;
            let listen = required_string(dns, "listen")?
                .parse()
                .map_err(|_| SeederError::Config("invalid DNS listen socket".into()))?;
            let mut cfg = SeederDnsConfig::new(
                listen,
                required_string(dns, "zone")?
                    .to_ascii_lowercase()
                    .trim_end_matches('.')
                    .into(),
                required_string(dns, "nameserver")?
                    .to_ascii_lowercase()
                    .trim_end_matches('.')
                    .into(),
            );
            if let Some(value) = optional_string(dns, "hostmaster")? {
                cfg.hostmaster = value.to_ascii_lowercase().trim_end_matches('.').into();
            }
            macro_rules! dns_field {
                ($name:ident) => {
                    if let Some(value) = optional_number(dns, stringify!($name))? {
                        cfg.$name = value.try_into().map_err(|_| {
                            SeederError::Config(
                                concat!("dns.", stringify!($name), " out of range").into(),
                            )
                        })?;
                    }
                };
            }
            dns_field!(ttl_secs);
            dns_field!(max_answers);
            dns_field!(max_response_bytes);
            dns_field!(queries_per_second);
            dns_field!(queries_per_ip_per_second);
            dns_field!(max_rate_clients);
            dns_field!(tcp_max_connections);
            dns_field!(tcp_max_connections_per_group);
            dns_field!(tcp_total_timeout_secs);
            dns_field!(tcp_idle_timeout_secs);
            dns_field!(tcp_max_queries);
            config.dns = Some(cfg);
        }
        config.validate()?;
        Ok(config)
    }
}

fn config_error<T>(message: &str) -> Result<T, SeederError> {
    Err(SeederError::Config(message.into()))
}
fn object(value: &JsonValue) -> Result<&BTreeMap<String, JsonValue>, SeederError> {
    object_value(value)
}
fn object_value(value: &JsonValue) -> Result<&BTreeMap<String, JsonValue>, SeederError> {
    value
        .as_object()
        .ok_or_else(|| SeederError::Config("expected JSON object".into()))
}
fn reject_unknown(map: &BTreeMap<String, JsonValue>, allowed: &[&str]) -> Result<(), SeederError> {
    if let Some(key) = map.keys().find(|key| !allowed.contains(&key.as_str())) {
        return config_error(&format!("unrecognised key {key}"));
    }
    Ok(())
}
fn optional_string<'a>(
    map: &'a BTreeMap<String, JsonValue>,
    key: &str,
) -> Result<Option<&'a str>, SeederError> {
    map.get(key)
        .map(|value| {
            value
                .as_str()
                .ok_or_else(|| SeederError::Config(format!("{key} must be a string")))
        })
        .transpose()
}
fn required_string<'a>(
    map: &'a BTreeMap<String, JsonValue>,
    key: &str,
) -> Result<&'a str, SeederError> {
    optional_string(map, key)?.ok_or_else(|| SeederError::Config(format!("missing {key}")))
}
fn optional_number(
    map: &BTreeMap<String, JsonValue>,
    key: &str,
) -> Result<Option<u64>, SeederError> {
    map.get(key)
        .map(|value| {
            value
                .as_u64()
                .ok_or_else(|| SeederError::Config(format!("{key} must be a nonnegative integer")))
        })
        .transpose()
}

fn validate_contact(contact: &str, isolated_test: bool) -> Result<(), SeederError> {
    if contact.len() > 320 || contact.contains(['/', '\\', '@', '#', '?']) {
        return config_error("contact must be IP:PORT or HOST:PORT");
    }
    if let Ok(socket) = contact.parse::<SocketAddr>() {
        if !allowed_endpoint(socket, isolated_test) {
            return config_error("contact is not an allowed public P2P endpoint");
        }
        return Ok(());
    }
    if isolated_test {
        return config_error("isolated-test contacts must be literal loopback sockets");
    }
    let (host, port) = contact
        .rsplit_once(':')
        .ok_or_else(|| SeederError::Config("contact requires an explicit port".into()))?;
    if !valid_dns_name(host)
        || host.contains(':')
        || port.parse::<u16>().ok().filter(|port| *port != 0).is_none()
    {
        return config_error("invalid contact hostname or port");
    }
    let lower = host.to_ascii_lowercase();
    if !lower.contains('.')
        || [
            "localhost",
            ".localhost",
            ".local",
            ".internal",
            ".invalid",
            ".test",
            ".example",
        ]
        .iter()
        .any(|suffix| lower.ends_with(suffix))
    {
        return config_error("contact hostname is reserved or local");
    }
    Ok(())
}

fn allowed_endpoint(endpoint: SocketAddr, isolated_test: bool) -> bool {
    let endpoint = normalize_socket_addr(endpoint);
    acceptable_learned_address(endpoint, isolated_test)
        && (!isolated_test || endpoint.ip().is_loopback())
        && match endpoint {
            SocketAddr::V6(v6) => v6.scope_id() == 0,
            _ => true,
        }
}

/// A completed independent outbound observation. Advertised endpoints remain
/// untrusted candidates, irrespective of the advertising peer's claims.
#[derive(Clone, Debug)]
pub struct ProbeObservation {
    pub endpoint: SocketAddr,
    pub services: u64,
    pub advertised: Vec<SocketAddr>,
    pub rejected_advertisements: usize,
}

pub async fn probe_endpoint(
    config: &SeederConfig,
    endpoint: SocketAddr,
) -> Result<ProbeObservation, SeederError> {
    config.validate()?;
    if !allowed_endpoint(endpoint, config.isolated_test) {
        return config_error("probe endpoint is not allowed");
    }
    let params = config.params();
    let node_id = random_u64()?;
    probe_with_context(config, &params, node_id, normalize_socket_addr(endpoint)).await
}

async fn probe_with_context(
    config: &SeederConfig,
    params: &NetworkParams,
    node_id: u64,
    endpoint: SocketAddr,
) -> Result<ProbeObservation, SeederError> {
    let mut policy = DevnetPolicy::for_network(params);
    policy.max_wire_payload = MAX_PROBE_PAYLOAD;
    policy.max_inventory_items = 500;
    policy.max_addr_message_entries = config.max_addresses_per_probe;
    let genesis = deterministic_genesis(params).hash();
    let nonce = random_u64()?;
    let session = async {
        let mut stream = TcpStream::connect(endpoint).await?;
        stream.set_nodelay(true)?;
        let local = VersionMessage {
            protocol_version: NETWORK_PROTOCOL_VERSION,
            network_id: params.network_id.into(),
            genesis_hash: genesis,
            height: 0,
            best_hash: genesis,
            node_id,
            // A crawler does not serve blocks and must not advertise SERVICE_NETWORK.
            services: SERVICE_ADDR_RELAY_V1 | SERVICE_ADDR_EXCHANGE_V2,
            pq_consensus_profile: params.post_quantum_consensus_profile(),
        };
        write_message(
            &mut stream,
            &Message::Version(local.clone()),
            params,
            &policy,
        )
        .await?;
        let remote = match read_message(&mut stream, params, &policy).await? {
            Message::Version(version) => version,
            _ => return Err(SeederError::Incompatible("version must be first")),
        };
        if remote.protocol_version != NETWORK_PROTOCOL_VERSION {
            return Err(SeederError::Incompatible("protocol version"));
        }
        if remote.network_id != local.network_id {
            return Err(SeederError::Incompatible("network identity"));
        }
        if remote.genesis_hash != genesis {
            return Err(SeederError::Incompatible("genesis"));
        }
        if remote.pq_consensus_profile != local.pq_consensus_profile {
            return Err(SeederError::Incompatible("consensus profile"));
        }
        if remote.services & super::discovery::SERVICE_NETWORK == 0 {
            return Err(SeederError::Incompatible("full-node service required"));
        }
        if remote.node_id == node_id {
            return Err(SeederError::Incompatible("self connection"));
        }
        write_message(&mut stream, &Message::VerAck, params, &policy).await?;
        if read_message(&mut stream, params, &policy).await? != Message::VerAck {
            return Err(SeederError::Incompatible("verack required"));
        }
        let exchange = remote.services & SERVICE_ADDR_EXCHANGE_V2 != 0;
        if exchange {
            write_message(&mut stream, &Message::GetAddr, params, &policy).await?;
        }
        write_message(&mut stream, &Message::Ping(nonce), params, &policy).await?;
        let mut pong = false;
        let mut received_addresses = !exchange;
        let mut advertised = BTreeSet::new();
        let mut rejected = 0;
        for _ in 0..MAX_PROBE_MESSAGES {
            match read_message(&mut stream, params, &policy).await? {
                Message::Pong(value) if value == nonce => pong = true,
                Message::Ping(value) => {
                    write_message(&mut stream, &Message::Pong(value), params, &policy).await?;
                }
                Message::Addr(entries) if remote.services & SERVICE_ADDR_RELAY_V1 != 0 => {
                    received_addresses = true;
                    // A legacy unsolicited announcement can precede the
                    // requested sample. Keep the aggregate bounded while
                    // accepting both before the ordered ping reply arrives.
                    for entry in entries.into_iter().take(
                        config
                            .max_addresses_per_probe
                            .saturating_sub(advertised.len()),
                    ) {
                        let address = normalize_socket_addr(entry.address);
                        if allowed_endpoint(address, config.isolated_test) {
                            advertised.insert(address);
                        } else {
                            rejected += 1;
                        }
                    }
                }
                Message::Version(_) | Message::VerAck => {
                    return Err(SeederError::Incompatible("repeated handshake"));
                }
                // Only bounded framing work is done for unrelated traffic.
                _ => {}
            }
            if pong && received_addresses {
                return Ok(ProbeObservation {
                    endpoint,
                    services: remote.services,
                    advertised: advertised.into_iter().collect(),
                    rejected_advertisements: rejected,
                });
            }
        }
        Err(SeederError::Incompatible("probe message budget exhausted"))
    };
    timeout(Duration::from_secs(config.probe_timeout_secs), session)
        .await
        .map_err(|_| SeederError::Timeout)?
}

fn random_u64() -> Result<u64, SeederError> {
    let mut bytes = [0; 8];
    getrandom::fill(&mut bytes)
        .map_err(|_| SeederError::State("operating-system randomness unavailable"))?;
    Ok(u64::from_le_bytes(bytes))
}

#[derive(Clone, Debug)]
struct PeerRecord {
    endpoint: SocketAddr,
    source: Option<SocketAddr>,
    contact: bool,
    first_seen: u64,
    last_seen: u64,
    last_attempt: u64,
    last_success: u64,
    next_attempt: u64,
    failures: u32,
    successes: u32,
    services: u64,
    rejected: bool,
    /// Deliberately never serialized: saved assertions are re-probed after restart.
    verified_this_run: bool,
}

impl PeerRecord {
    fn verified(&self, config: &SeederConfig, now: u64) -> bool {
        self.verified_this_run
            && !self.rejected
            && self.failures == 0
            && self.successes >= config.required_successes
            && self.last_success != 0
            && now >= self.last_success
            && now - self.last_success < config.verification_ttl_secs
    }
    fn expired(&self, config: &SeederConfig, now: u64) -> bool {
        now.saturating_sub(self.last_success.max(self.first_seen)) >= config.candidate_ttl_secs
    }
}

struct SeederState {
    records: BTreeMap<SocketAddr, PeerRecord>,
    recovered: bool,
    attempts: u64,
    compatible_observations: u64,
    rejected_observations: u64,
    rejected_advertisements: u64,
}

impl SeederState {
    fn empty() -> Self {
        Self {
            records: BTreeMap::new(),
            recovered: false,
            attempts: 0,
            compatible_observations: 0,
            rejected_observations: 0,
            rejected_advertisements: 0,
        }
    }

    fn load(config: &SeederConfig) -> Result<Self, SeederError> {
        let current = config.state_dir.join("state.json");
        let previous = config.state_dir.join("state.previous.json");
        if !current.exists() && !previous.exists() {
            return Ok(Self::empty());
        }
        let now = current_unix_seconds();
        for path in [&current, &previous] {
            let parsed =
                read_bounded(path, STATE_LIMIT).and_then(|bytes| Self::decode(config, &bytes, now));
            if matches!(
                parsed,
                Err(SeederError::State("network namespace mismatch"))
            ) {
                return Err(SeederError::State(
                    "network namespace mismatch; use a separate state directory",
                ));
            }
            if let Ok(mut state) = parsed {
                state.recovered = path == &previous;
                return Ok(state);
            }
        }
        // Keep one bounded failed input for diagnosis. Existing corrupt evidence
        // is replaced so repeated restarts cannot accumulate unbounded files.
        if current.exists() {
            let metadata = fs::metadata(&current)?;
            if !metadata.is_file() {
                return Err(SeederError::State("state path is not a regular file"));
            }
            if metadata.len() <= STATE_LIMIT as u64 {
                crate::platform_fs::replace_file(
                    &current,
                    &config.state_dir.join("state.corrupt.json"),
                )?;
            }
        }
        let mut state = Self::empty();
        state.recovered = true;
        Ok(state)
    }

    fn decode(config: &SeederConfig, bytes: &[u8], now: u64) -> Result<Self, SeederError> {
        let root = parse_json_bounded(
            bytes,
            JsonLimits {
                max_bytes: STATE_LIMIT,
                max_depth: 5,
                max_string_bytes: 256,
                max_collection_items: 16_384,
            },
        )
        .map_err(|_| SeederError::State("invalid JSON"))?;
        let root = object(&root)?;
        if optional_number(root, "format_version")? != Some(STATE_VERSION) {
            return Err(SeederError::State("unsupported format version"));
        }
        let body = root.get("body").ok_or(SeederError::State("missing body"))?;
        let checksum = crate::hash::double_sha256(body.to_compact_string().as_bytes()).to_hex();
        if required_string(root, "checksum")? != checksum {
            return Err(SeederError::State("checksum mismatch"));
        }
        let body = object(body)?;
        let params = config.params();
        if required_string(body, "network_id")? != params.network_id
            || required_string(body, "genesis_hash")?
                != deterministic_genesis(&params).hash().to_hex()
            || required_string(body, "consensus_profile")? != profile_text(&params)
        {
            return Err(SeederError::State("network namespace mismatch"));
        }
        let peers = body
            .get("peers")
            .and_then(JsonValue::as_array)
            .ok_or(SeederError::State("missing peers"))?;
        if peers.len() > config.max_peers {
            return Err(SeederError::State("peer count exceeds configured limit"));
        }
        let mut state = Self::empty();
        let mut groups = BTreeMap::<NetworkGroup, usize>::new();
        let mut sources = BTreeMap::<SocketAddr, usize>::new();
        for peer in peers {
            let value = object(peer)?;
            let endpoint = normalize_socket_addr(
                required_string(value, "endpoint")?
                    .parse()
                    .map_err(|_| SeederError::State("invalid endpoint"))?,
            );
            if !allowed_endpoint(endpoint, config.isolated_test) {
                continue;
            }
            let number = |name| -> Result<u64, SeederError> {
                optional_number(value, name)?.ok_or(SeederError::State("missing record field"))
            };
            let time = |name| -> Result<u64, SeederError> { Ok(number(name)?.min(now)) };
            let source = optional_string(value, "source")?
                .map(str::parse::<SocketAddr>)
                .transpose()
                .map_err(|_| SeederError::State("invalid source"))?
                .map(normalize_socket_addr);
            if source.is_some_and(|source| !allowed_endpoint(source, config.isolated_test)) {
                continue;
            }
            let record = PeerRecord {
                endpoint,
                source,
                // Contact pinning comes only from the current configuration.
                contact: false,
                first_seen: time("first_seen")?,
                last_seen: time("last_seen")?,
                last_attempt: time("last_attempt")?,
                last_success: time("last_success")?,
                next_attempt: now,
                failures: number("failures")?.min(32) as u32,
                successes: {
                    let _historical_successes = number("successes")?;
                    0
                },
                services: number("services")?,
                rejected: false,
                verified_this_run: false,
            };
            if record.expired(config, now) || state.records.contains_key(&endpoint) {
                continue;
            }
            let group_count = groups.entry(address_group(endpoint)).or_default();
            if *group_count >= config.max_peers_per_group {
                continue;
            }
            if let Some(source) = source {
                let source_count = sources.entry(source).or_default();
                if *source_count >= config.max_candidates_per_source {
                    continue;
                }
                *source_count += 1;
            }
            *group_count += 1;
            state.records.insert(endpoint, record);
        }
        Ok(state)
    }

    fn encode(&self, config: &SeederConfig) -> Vec<u8> {
        let params = config.params();
        let peers = self
            .records
            .values()
            .map(|record| {
                let mut value = BTreeMap::from([
                    (
                        "endpoint".into(),
                        JsonValue::String(record.endpoint.to_string()),
                    ),
                    ("first_seen".into(), JsonValue::Unsigned(record.first_seen)),
                    ("last_seen".into(), JsonValue::Unsigned(record.last_seen)),
                    (
                        "last_attempt".into(),
                        JsonValue::Unsigned(record.last_attempt),
                    ),
                    (
                        "last_success".into(),
                        JsonValue::Unsigned(record.last_success),
                    ),
                    (
                        "failures".into(),
                        JsonValue::Unsigned(record.failures.into()),
                    ),
                    (
                        "successes".into(),
                        JsonValue::Unsigned(record.successes.into()),
                    ),
                    ("services".into(), JsonValue::Unsigned(record.services)),
                ]);
                if let Some(source) = record.source {
                    value.insert("source".into(), JsonValue::String(source.to_string()));
                }
                JsonValue::Object(value)
            })
            .collect();
        let body = JsonValue::Object(BTreeMap::from([
            (
                "network_id".into(),
                JsonValue::String(params.network_id.into()),
            ),
            (
                "genesis_hash".into(),
                JsonValue::String(deterministic_genesis(&params).hash().to_hex()),
            ),
            (
                "consensus_profile".into(),
                JsonValue::String(profile_text(&params)),
            ),
            ("peers".into(), JsonValue::Array(peers)),
        ]));
        let checksum = crate::hash::double_sha256(body.to_compact_string().as_bytes()).to_hex();
        JsonValue::Object(BTreeMap::from([
            ("format_version".into(), JsonValue::Unsigned(STATE_VERSION)),
            ("checksum".into(), JsonValue::String(checksum)),
            ("body".into(), body),
        ]))
        .to_pretty_string()
        .into_bytes()
    }

    fn persist(&self, config: &SeederConfig) -> Result<(), SeederError> {
        let current = config.state_dir.join("state.json");
        // Preserve the last valid generation, rather than copying a damaged
        // interrupted generation over the recovery point.
        if let Ok(bytes) = read_bounded(&current, STATE_LIMIT)
            && Self::decode(config, &bytes, current_unix_seconds()).is_ok()
        {
            atomic_write(&config.state_dir.join("state.previous.json"), &bytes)?;
        }
        let encoded = self.encode(config);
        if encoded.len() > STATE_LIMIT {
            return Err(SeederError::State("encoded state exceeds limit"));
        }
        atomic_write(&current, &encoded)?;
        Ok(())
    }

    fn admit(
        &mut self,
        config: &SeederConfig,
        endpoint: SocketAddr,
        source: Option<SocketAddr>,
        contact: bool,
        now: u64,
    ) -> bool {
        let endpoint = normalize_socket_addr(endpoint);
        if !allowed_endpoint(endpoint, config.isolated_test) {
            self.rejected_advertisements = self.rejected_advertisements.saturating_add(1);
            return false;
        }
        if let Some(existing) = self.records.get_mut(&endpoint) {
            existing.last_seen = now;
            existing.contact |= contact;
            return false;
        }
        self.records
            .retain(|_, record| !record.expired(config, now));
        let group = address_group(endpoint);
        let group_full = self
            .records
            .values()
            .filter(|record| address_group(record.endpoint) == group)
            .count()
            >= config.max_peers_per_group;
        if contact && (group_full || self.records.len() >= config.max_peers) {
            // Unverified exchange data cannot permanently crowd an operator's
            // independent recovery contact out of the bounded candidate pool.
            let replace = self
                .records
                .values()
                .filter(|record| {
                    !record.contact
                        && !record.verified(config, now)
                        && (!group_full || address_group(record.endpoint) == group)
                })
                .min_by_key(|record| {
                    (
                        record.failures == 0,
                        record.last_success != 0,
                        record.last_seen,
                    )
                })
                .map(|record| record.endpoint);
            if let Some(replace) = replace {
                self.records.remove(&replace);
            }
        }
        if self.records.len() >= config.max_peers
            || self
                .records
                .values()
                .filter(|record| address_group(record.endpoint) == address_group(endpoint))
                .count()
                >= config.max_peers_per_group
            || source.is_some_and(|source| {
                self.records
                    .values()
                    .filter(|record| record.source == Some(source) && !record.contact)
                    .count()
                    >= config.max_candidates_per_source
            })
        {
            self.rejected_advertisements = self.rejected_advertisements.saturating_add(1);
            return false;
        }
        self.records.insert(
            endpoint,
            PeerRecord {
                endpoint,
                source,
                contact,
                first_seen: now,
                last_seen: now,
                last_attempt: 0,
                last_success: 0,
                next_attempt: now,
                failures: 0,
                successes: 0,
                services: 0,
                rejected: false,
                verified_this_run: false,
            },
        );
        true
    }

    fn observe(
        &mut self,
        config: &SeederConfig,
        endpoint: SocketAddr,
        result: Result<ProbeObservation, SeederError>,
        now: u64,
    ) {
        self.attempts = self.attempts.saturating_add(1);
        let Some(record) = self.records.get_mut(&endpoint) else {
            return;
        };
        match result {
            Ok(observation) => {
                self.compatible_observations = self.compatible_observations.saturating_add(1);
                self.rejected_advertisements = self
                    .rejected_advertisements
                    .saturating_add(observation.rejected_advertisements as u64);
                record.last_success = now;
                record.last_seen = now;
                record.failures = 0;
                record.successes = record
                    .successes
                    .saturating_add(1)
                    .min(config.required_successes);
                record.verified_this_run = true;
                record.rejected = false;
                record.services = observation.services;
                let delay = if record.successes < config.required_successes {
                    config.refresh_secs.min(30)
                } else {
                    config.refresh_secs
                };
                record.next_attempt = now.saturating_add(delay);
                for address in observation.advertised {
                    self.admit(config, address, Some(endpoint), false, now);
                }
            }
            Err(error) => {
                self.rejected_observations = self.rejected_observations.saturating_add(1);
                record.failures = record.failures.saturating_add(1).min(32);
                record.successes = 0;
                record.verified_this_run = false;
                record.rejected =
                    matches!(error, SeederError::Incompatible(_) | SeederError::Frame(_));
                let delay = if record.rejected {
                    config.max_retry_secs
                } else {
                    retry_delay(config, endpoint, record.failures, now)
                };
                record.next_attempt = now.saturating_add(delay);
            }
        }
    }

    fn publishable(&self, config: &SeederConfig, now: u64) -> Vec<PublishedPeer> {
        let mut groups = BTreeMap::<NetworkGroup, usize>::new();
        // Prefer most recently checked peers within each network group.
        let mut eligible: Vec<_> = self
            .records
            .values()
            .filter(|record| {
                record.verified(config, now)
                    && publicly_routable(record.endpoint.ip())
                    && record.services & super::discovery::SERVICE_NETWORK != 0
            })
            .collect();
        eligible.sort_by_key(|record| (std::cmp::Reverse(record.last_success), record.endpoint));
        eligible
            .into_iter()
            .filter_map(|record| {
                let count = groups.entry(address_group(record.endpoint)).or_default();
                if *count >= config.max_published_per_group {
                    return None;
                }
                *count += 1;
                Some(PublishedPeer {
                    endpoint: record.endpoint,
                    last_verified: record.last_success,
                    expires_at: record
                        .last_success
                        .saturating_add(config.verification_ttl_secs),
                })
            })
            .take(config.max_published_peers)
            .collect()
    }
}

fn profile_text(params: &NetworkParams) -> String {
    params
        .post_quantum_consensus_profile()
        .map(|profile| profile.to_hex())
        .unwrap_or_default()
}

fn retry_delay(config: &SeederConfig, endpoint: SocketAddr, failures: u32, now: u64) -> u64 {
    let base = 5u64
        .saturating_mul(1u64 << failures.saturating_sub(1).min(10))
        .min(config.max_retry_secs);
    let jitter =
        splitmix64(now ^ u64::from(endpoint.port()) ^ u64::from(failures)) % (base / 4 + 1);
    base.saturating_add(jitter).min(config.max_retry_secs)
}

fn read_bounded(path: &Path, limit: usize) -> Result<Vec<u8>, SeederError> {
    let mut file = File::open(path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() {
        return Err(SeederError::State("input is not a regular file"));
    }
    if metadata.len() > limit as u64 {
        return Err(SeederError::State("file exceeds byte limit"));
    }
    let mut bytes = Vec::new();
    Read::by_ref(&mut file)
        .take(limit as u64 + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() > limit {
        return Err(SeederError::State("file exceeds byte limit"));
    }
    Ok(bytes)
}

fn cleanup_uncommitted_outputs(directory: &Path) -> Result<(), SeederError> {
    // The dedicated store has only a handful of committed files. Bound even
    // startup enumeration, and remove only our exact temporary-file grammar.
    for entry in fs::read_dir(directory)?.take(128) {
        let entry = entry?;
        let filename = entry.file_name();
        let Some(filename) = filename.to_str() else {
            continue;
        };
        let Some((base, suffix)) = filename.rsplit_once(".tmp-") else {
            continue;
        };
        if !["state", "state.previous", "peers", "health"].contains(&base) {
            continue;
        }
        let Some((pid, nonce)) = suffix.split_once('-') else {
            continue;
        };
        if pid.parse::<u32>().is_err()
            || nonce.len() != 16
            || !nonce.bytes().all(|byte| byte.is_ascii_hexdigit())
        {
            continue;
        }
        let kind = entry.file_type()?;
        if kind.is_file() || kind.is_symlink() {
            fs::remove_file(entry.path())?;
        }
    }
    Ok(())
}

/// Same-directory create/sync/atomic replacement. Unfinished temporary writes
/// are never interpreted as a committed generation.
fn atomic_write(path: &Path, bytes: &[u8]) -> Result<(), SeederError> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    let temporary =
        path.with_extension(format!("tmp-{}-{:016x}", std::process::id(), random_u64()?));
    let result = (|| {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&temporary)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        crate::platform_fs::replace_file(&temporary, path)?;
        #[cfg(unix)]
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            File::open(parent)?.sync_all()?;
        }
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(temporary);
    }
    result
}

#[derive(Clone, Debug)]
pub struct PublishedPeer {
    pub endpoint: SocketAddr,
    pub last_verified: u64,
    pub expires_at: u64,
}

#[derive(Clone, Debug, Default)]
pub struct SeederStatus {
    pub running: bool,
    pub network_id: String,
    pub updated_at: u64,
    pub state: String,
    pub stored_peers: usize,
    pub verified_peers: usize,
    pub quarantined_peers: usize,
    pub failed_peers: usize,
    pub verified_groups: usize,
    pub published_peers: usize,
    pub active_workers: usize,
    pub probe_attempts: u64,
    pub compatible_observations: u64,
    pub rejected_observations: u64,
    pub rejected_advertisements: u64,
    pub dns_enabled: bool,
    pub dns_queries: u64,
    pub dns_rate_limited: u64,
    pub dns_malformed: u64,
    pub dns_tcp_active: usize,
    pub dns_tcp_accepted: u64,
    pub dns_tcp_rejected: u64,
    pub recovered_state: bool,
}

impl SeederStatus {
    /// Aggregate health contains no endpoint, personal path, or credential.
    pub fn to_json(&self) -> String {
        let mut value = BTreeMap::from([
            ("format_version".into(), JsonValue::Unsigned(1)),
            ("running".into(), JsonValue::Bool(self.running)),
            (
                "network_id".into(),
                JsonValue::String(self.network_id.clone()),
            ),
            ("state".into(), JsonValue::String(self.state.clone())),
            ("dns_enabled".into(), JsonValue::Bool(self.dns_enabled)),
            (
                "recovered_state".into(),
                JsonValue::Bool(self.recovered_state),
            ),
        ]);
        macro_rules! field {
            ($name:ident) => {
                value.insert(
                    stringify!($name).into(),
                    JsonValue::Unsigned(self.$name as u64),
                );
            };
        }
        field!(updated_at);
        field!(stored_peers);
        field!(verified_peers);
        field!(quarantined_peers);
        field!(failed_peers);
        field!(verified_groups);
        field!(published_peers);
        field!(active_workers);
        field!(probe_attempts);
        field!(compatible_observations);
        field!(rejected_observations);
        field!(rejected_advertisements);
        field!(dns_queries);
        field!(dns_rate_limited);
        field!(dns_malformed);
        field!(dns_tcp_active);
        field!(dns_tcp_accepted);
        field!(dns_tcp_rejected);
        JsonValue::Object(value).to_pretty_string()
    }
}

pub struct SeederHandle {
    shutdown: watch::Sender<bool>,
    status: Arc<RwLock<SeederStatus>>,
    task: JoinHandle<Result<(), SeederError>>,
    pub dns_address: Option<SocketAddr>,
}

impl SeederHandle {
    pub async fn status(&self) -> SeederStatus {
        self.status.read().await.clone()
    }
    pub async fn shutdown(self) -> Result<(), SeederError> {
        let _ = self.shutdown.send(true);
        self.task
            .await
            .map_err(|e| SeederError::Task(e.to_string()))?
    }
    pub fn is_finished(&self) -> bool {
        self.task.is_finished()
    }
}

#[derive(Clone)]
enum WorkKey {
    Resolve(String),
    Probe(SocketAddr),
}
enum WorkResult {
    Resolve(String, Result<Vec<SocketAddr>, SeederError>),
    Probe(SocketAddr, Result<ProbeObservation, SeederError>),
}

struct TcpDnsRequest {
    packet: Vec<u8>,
    source: IpAddr,
    response: oneshot::Sender<Option<Vec<u8>>>,
}

/// Starts autonomous operation with no RPC or administrative listener. The
/// optional authoritative DNS service binds UDP and TCP on the same address
/// and port. Startup fails if either transport cannot bind.
pub async fn start_seeder(config: SeederConfig) -> Result<SeederHandle, SeederError> {
    config.validate()?;
    fs::create_dir_all(&config.state_dir)?;
    // The operating system releases this lease even after abnormal exit.
    // The presence of an old lock file never prevents crash recovery.
    let lease = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(config.state_dir.join("seeder.lock"))?;
    lease
        .try_lock()
        .map_err(|_| SeederError::State("state directory already in use or locking unavailable"))?;
    cleanup_uncommitted_outputs(&config.state_dir)?;
    let state = SeederState::load(&config)?;
    let socket = match &config.dns {
        Some(dns) => Some(UdpSocket::bind(dns.listen).await?),
        None => None,
    };
    let dns_address = socket.as_ref().map(UdpSocket::local_addr).transpose()?;
    let tcp_listener = match dns_address {
        Some(address) => Some(TcpListener::bind(address).await?),
        None => None,
    };
    let status = Arc::new(RwLock::new(SeederStatus::default()));
    let (shutdown, shutdown_rx) = watch::channel(false);
    let worker_status = status.clone();
    let node_id = random_u64()?;
    let task = tokio::spawn(async move {
        let _lease = lease;
        run_seeder(
            config,
            state,
            socket,
            tcp_listener,
            worker_status,
            shutdown_rx,
            node_id,
        )
        .await
    });
    Ok(SeederHandle {
        shutdown,
        status,
        task,
        dns_address,
    })
}

async fn run_seeder(
    config: SeederConfig,
    mut state: SeederState,
    socket: Option<UdpSocket>,
    tcp_listener: Option<TcpListener>,
    status: Arc<RwLock<SeederStatus>>,
    mut shutdown: watch::Receiver<bool>,
    node_id: u64,
) -> Result<(), SeederError> {
    let params = config.params();
    let mut jobs = JoinSet::new();
    let mut active = HashMap::<Id, WorkKey>::new();
    let mut contact_due: BTreeMap<_, _> = config
        .contacts
        .iter()
        .cloned()
        .map(|contact| (contact, 0u64))
        .collect();
    let mut dns = config.dns.clone().map(DnsResponder::new).transpose()?;
    let mut tcp_jobs = JoinSet::new();
    let mut tcp_groups = HashMap::<Id, NetworkGroup>::new();
    // Each connection has at most one request pending. Neither pipelining nor
    // a slow reader can create an unbounded application queue.
    let (tcp_requests, mut tcp_pending) = mpsc::channel::<TcpDnsRequest>(
        config.dns.as_ref().map_or(1, |dns| dns.tcp_max_connections),
    );
    let mut publication = Vec::new();
    let mut next_publish = 0;
    let mut next_log = 0;
    let mut interval = tokio::time::interval(Duration::from_millis(200));
    interval.set_missed_tick_behavior(MissedTickBehavior::Skip);
    let mut packet = [0u8; 1_233];
    let mut fatal = None;
    loop {
        tokio::select! {
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() { break; }
            },
            result = jobs.join_next_with_id(), if !jobs.is_empty() => {
                match result {
                    Some(Ok((id, work))) => {
                        active.remove(&id);
                        match work {
                            WorkResult::Resolve(_contact, Ok(endpoints)) => {
                                let now = current_unix_seconds();
                                for endpoint in endpoints { state.admit(&config, endpoint, None, true, now); }
                            },
                            WorkResult::Resolve(_, Err(_)) => {},
                            WorkResult::Probe(endpoint, result) => {
                                let now = current_unix_seconds();
                                state.observe(&config, endpoint, result, now);
                                publication.retain(|peer: &PublishedPeer| state.records.get(&peer.endpoint).is_some_and(|record| record.verified(&config, now)));
                            },
                        }
                    },
                    Some(Err(error)) => {
                        if let Some(WorkKey::Probe(endpoint)) = active.remove(&error.id()) {
                            state.observe(&config, endpoint, Err(SeederError::Task("probe task ended unexpectedly".into())), current_unix_seconds());
                        }
                    },
                    None => {},
                }
            },
            received = receive_dns(&socket, &mut packet), if socket.is_some() && dns.as_ref().is_some_and(|responder| responder.receive_budget(current_unix_seconds())) => {
                match received {
                    Ok((length, sender)) => {
                        if let Some(responder) = &mut dns
                            && let Some(response) = responder.respond(&packet[..length], sender.ip(), current_unix_seconds(), config.p2p_port, &publication)
                            && let Some(socket) = &socket
                        { let _ = socket.try_send_to(&response, sender); }
                    },
                    Err(error) => { fatal = Some(SeederError::Io(error)); break; },
                }
            },
            accepted = accept_tcp_dns(&tcp_listener), if dns.as_ref().is_some_and(|responder| responder.tcp_accept_budget(current_unix_seconds())) => {
                match accepted {
                    Ok((stream, source)) => {
                        let responder = dns.as_mut().expect("a listener has a responder");
                        responder.record_tcp_accept(current_unix_seconds());
                        // A just-closed session must not keep a group occupied
                        // merely because accept won the next select turn.
                        while let Some(result) = tcp_jobs.try_join_next_with_id() {
                            let id = match result {
                                Ok((id, ())) => id,
                                Err(error) => error.id(),
                            };
                            tcp_groups.remove(&id);
                            responder.tcp_active = responder.tcp_active.saturating_sub(1);
                        }
                        let group = address_group(source);
                        if tcp_jobs.len() >= responder.config.tcp_max_connections
                            || tcp_groups.values().filter(|value| **value == group).count()
                                >= responder.config.tcp_max_connections_per_group
                        {
                            responder.tcp_rejected = responder.tcp_rejected.saturating_add(1);
                            drop(stream);
                        } else {
                            responder.tcp_accepted = responder.tcp_accepted.saturating_add(1);
                            responder.tcp_active += 1;
                            let limits = responder.config.clone();
                            let requests = tcp_requests.clone();
                            let task = tcp_jobs.spawn(serve_tcp_dns_connection(stream, source.ip(), limits, requests));
                            tcp_groups.insert(task.id(), group);
                        }
                    },
                    Err(error) => { fatal = Some(SeederError::Io(error)); break; },
                }
            },
            request = tcp_pending.recv(), if dns.is_some() => {
                if let Some(request) = request {
                    // Cancelled/expired sessions do not spend a response budget
                    // or keep stale publication snapshots alive.
                    if !request.response.is_closed() {
                        let response = dns.as_mut().and_then(|responder| responder.respond_tcp(
                            &request.packet, request.source, current_unix_seconds(), config.p2p_port, &publication,
                        ));
                        let _ = request.response.send(response);
                    }
                }
            },
            result = tcp_jobs.join_next_with_id(), if !tcp_jobs.is_empty() => {
                let id = match result {
                    Some(Ok((id, ()))) => Some(id),
                    Some(Err(error)) => Some(error.id()),
                    None => None,
                };
                if let Some(id) = id {
                    tcp_groups.remove(&id);
                    if let Some(responder) = &mut dns {
                        responder.tcp_active = responder.tcp_active.saturating_sub(1);
                    }
                }
            },
            _ = interval.tick() => {
                let now = current_unix_seconds();
                state.records.retain(|_, record| !record.expired(&config, now));
                schedule_work(&config, &params, &mut state, &mut contact_due, &mut jobs, &mut active, now, node_id);
                if now >= next_publish {
                    publication = state.publishable(&config, now);
                    let health = make_status(&config, &state, &publication, &dns, active.len(), now, true);
                    if let Err(error) = publish_outputs(&config, &publication, &health).and_then(|_| state.persist(&config)) {
                        fatal = Some(error); break;
                    }
                    *status.write().await = health;
                    next_publish = now.saturating_add(config.publish_interval_secs);
                }
                if now >= next_log {
                    if let Err(error) = append_bounded_log(&config, &format!("{} peers={} verified={} active={}\n", now, state.records.len(),
                        state.records.values().filter(|peer| peer.verified(&config, now)).count(), active.len())) {
                        fatal = Some(error); break;
                    }
                    next_log = now.saturating_add(60);
                }
            },
        }
    }
    jobs.abort_all();
    while jobs.join_next().await.is_some() {}
    tcp_jobs.abort_all();
    while tcp_jobs.join_next().await.is_some() {}
    if let Some(responder) = &mut dns {
        responder.tcp_active = 0;
    }
    let now = current_unix_seconds();
    publication = state.publishable(&config, now);
    let mut health = make_status(&config, &state, &publication, &dns, 0, now, false);
    if fatal.is_some() {
        health.state = "FAILED".into();
    }
    *status.write().await = health.clone();
    // On orderly stop saved verification is still rechecked on next startup.
    let saved = state
        .persist(&config)
        .and_then(|_| publish_outputs(&config, &publication, &health));
    if let Some(error) = fatal {
        return Err(error);
    }
    saved
}

fn schedule_work(
    config: &SeederConfig,
    params: &NetworkParams,
    state: &mut SeederState,
    contact_due: &mut BTreeMap<String, u64>,
    jobs: &mut JoinSet<WorkResult>,
    active: &mut HashMap<Id, WorkKey>,
    now: u64,
    node_id: u64,
) {
    // Contact resolution is independently retried. Failed sources cannot stop
    // saved peers and previously learned candidates from being dialled.
    for (contact, due) in contact_due.iter_mut() {
        if jobs.len() >= config.concurrency {
            break;
        }
        if *due > now
            || active
                .values()
                .any(|key| matches!(key, WorkKey::Resolve(value) if value == contact))
        {
            continue;
        }
        if let Ok(endpoint) = contact.parse::<SocketAddr>() {
            state.admit(config, endpoint, None, true, now);
            *due = now.saturating_add(config.contact_refresh_secs);
            continue;
        }
        if active
            .values()
            .filter(|key| matches!(key, WorkKey::Resolve(_)))
            .count()
            >= (config.concurrency / 4).max(1)
        {
            continue;
        }
        // A single-worker configuration gives due peer probes precedence over
        // further hostname lookups after one useful route has been resolved.
        if config.concurrency == 1
            && state
                .records
                .values()
                .any(|record| record.next_attempt <= now)
        {
            continue;
        }
        let contact = contact.clone();
        let request = contact.clone();
        let isolated = config.isolated_test;
        let deadline = config.probe_timeout_secs;
        let task = jobs.spawn(async move {
            let resolved = timeout(Duration::from_secs(deadline), async {
                let addresses = lookup_host(request.as_str()).await?;
                Ok::<_, SeederError>(
                    addresses
                        .take(32)
                        .map(normalize_socket_addr)
                        .filter(|endpoint| allowed_endpoint(*endpoint, isolated))
                        .collect(),
                )
            })
            .await
            .unwrap_or(Err(SeederError::Timeout));
            WorkResult::Resolve(request, resolved)
        });
        active.insert(task.id(), WorkKey::Resolve(contact));
        *due = now.saturating_add(config.contact_refresh_secs);
    }
    let mut groups = BTreeMap::<NetworkGroup, usize>::new();
    let mut endpoints = BTreeSet::new();
    for key in active.values() {
        if let WorkKey::Probe(endpoint) = key {
            *groups.entry(address_group(*endpoint)).or_default() += 1;
            endpoints.insert(*endpoint);
        }
    }
    let mut candidates: Vec<_> = state
        .records
        .values()
        .filter(|record| record.next_attempt <= now && !endpoints.contains(&record.endpoint))
        .map(|record| (record.next_attempt, record.last_attempt, record.endpoint))
        .collect();
    candidates.sort();
    for (_, _, endpoint) in candidates {
        if jobs.len() >= config.concurrency {
            break;
        }
        let count = groups.entry(address_group(endpoint)).or_default();
        if *count >= config.concurrency_per_group {
            continue;
        }
        *count += 1;
        if let Some(record) = state.records.get_mut(&endpoint) {
            record.last_attempt = now;
        }
        let config = config.clone();
        let params = params.clone();
        let task = jobs.spawn(async move {
            let result = probe_with_context(&config, &params, node_id, endpoint).await;
            WorkResult::Probe(endpoint, result)
        });
        active.insert(task.id(), WorkKey::Probe(endpoint));
    }
}

async fn receive_dns(
    socket: &Option<UdpSocket>,
    buffer: &mut [u8],
) -> io::Result<(usize, SocketAddr)> {
    if let Some(socket) = socket {
        socket.recv_from(buffer).await
    } else {
        std::future::pending().await
    }
}

async fn accept_tcp_dns(listener: &Option<TcpListener>) -> io::Result<(TcpStream, SocketAddr)> {
    if let Some(listener) = listener {
        listener.accept().await
    } else {
        std::future::pending().await
    }
}

async fn serve_tcp_dns_connection(
    mut stream: TcpStream,
    source: IpAddr,
    limits: SeederDnsConfig,
    requests: mpsc::Sender<TcpDnsRequest>,
) {
    let _ = stream.set_nodelay(true);
    let session = async {
        for _ in 0..limits.tcp_max_queries {
            // One deadline covers the complete length/body/request/write cycle.
            // Sending individual bytes cannot extend it indefinitely.
            let exchange = async {
                let length = usize::from(stream.read_u16().await?);
                if !(12..=MAX_TCP_DNS_BYTES).contains(&length) {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "DNS TCP frame length out of bounds",
                    ));
                }
                let mut packet = vec![0; length];
                stream.read_exact(&mut packet).await?;
                let (response, reply) = oneshot::channel();
                requests
                    .send(TcpDnsRequest {
                        packet,
                        source,
                        response,
                    })
                    .await
                    .map_err(|_| {
                        io::Error::new(io::ErrorKind::BrokenPipe, "DNS responder stopped")
                    })?;
                let Some(response) = reply.await.map_err(|_| {
                    io::Error::new(io::ErrorKind::BrokenPipe, "DNS responder stopped")
                })?
                else {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "DNS query refused by parser or rate limit",
                    ));
                };
                let mut frame = Vec::with_capacity(response.len() + 2);
                frame.extend_from_slice(&(response.len() as u16).to_be_bytes());
                frame.extend_from_slice(&response);
                stream.write_all(&frame).await
            };
            if !matches!(
                timeout(Duration::from_secs(limits.tcp_idle_timeout_secs), exchange).await,
                Ok(Ok(()))
            ) {
                break;
            }
        }
    };
    let _ = timeout(Duration::from_secs(limits.tcp_total_timeout_secs), session).await;
}

fn make_status(
    config: &SeederConfig,
    state: &SeederState,
    published: &[PublishedPeer],
    dns: &Option<DnsResponder>,
    active: usize,
    now: u64,
    running: bool,
) -> SeederStatus {
    let verified: Vec<_> = state
        .records
        .values()
        .filter(|record| record.verified(config, now))
        .collect();
    let groups: BTreeSet<_> = verified
        .iter()
        .map(|record| address_group(record.endpoint))
        .collect();
    SeederStatus {
        running,
        network_id: config.params().network_id.into(),
        updated_at: now,
        state: if !running {
            "STOPPED"
        } else if verified.is_empty() {
            "NO_REACHABLE_PEERS"
        } else if groups.len() < 2 {
            "INSUFFICIENT_DIVERSITY"
        } else {
            "OPERATIONAL"
        }
        .into(),
        stored_peers: state.records.len(),
        verified_peers: verified.len(),
        quarantined_peers: state
            .records
            .values()
            .filter(|record| !record.verified(config, now) && record.failures == 0)
            .count(),
        failed_peers: state
            .records
            .values()
            .filter(|record| record.failures != 0)
            .count(),
        verified_groups: groups.len(),
        published_peers: published.len(),
        active_workers: active,
        probe_attempts: state.attempts,
        compatible_observations: state.compatible_observations,
        rejected_observations: state.rejected_observations,
        rejected_advertisements: state.rejected_advertisements,
        dns_enabled: config.dns.is_some(),
        dns_queries: dns.as_ref().map_or(0, |dns| dns.queries),
        dns_rate_limited: dns.as_ref().map_or(0, |dns| dns.limited),
        dns_malformed: dns.as_ref().map_or(0, |dns| dns.malformed),
        dns_tcp_active: dns.as_ref().map_or(0, |dns| dns.tcp_active),
        dns_tcp_accepted: dns.as_ref().map_or(0, |dns| dns.tcp_accepted),
        dns_tcp_rejected: dns.as_ref().map_or(0, |dns| dns.tcp_rejected),
        recovered_state: state.recovered,
    }
}

fn publish_outputs(
    config: &SeederConfig,
    published: &[PublishedPeer],
    health: &SeederStatus,
) -> Result<(), SeederError> {
    let params = config.params();
    let now = health.updated_at;
    let directory = PortablePeerDirectory {
        format_version: PEER_DIRECTORY_FORMAT_VERSION,
        network_id: params.network_id.into(),
        genesis_hash: Some(deterministic_genesis(&params).hash()),
        generated_at_unix: now,
        // A directory is a bounded candidate snapshot. Its addresses still
        // require the importing node's independent compatibility handshake.
        expires_at_unix: published
            .iter()
            .map(|peer| peer.expires_at)
            .min()
            .unwrap_or(now.saturating_add(config.verification_ttl_secs)),
        peers: published
            .iter()
            .filter(|peer| peer.expires_at > now && publicly_routable(peer.endpoint.ip()))
            .map(|peer| PortablePeerEntry {
                endpoint: peer.endpoint,
                last_verified_unix: peer.last_verified,
                capabilities: vec!["p2p".into(), "independently-probed".into()],
                identity: None,
            })
            .collect(),
        provider_identity: None,
        provider_signature: None,
    };
    atomic_write(
        &config.state_dir.join("peers.json"),
        directory.to_json_string().as_bytes(),
    )?;
    let mut text = format!(
        "# Gensye Network reachable P2P endpoints\n# network={} generated={} expires={}\n# Independently probed candidates; validate received chain history.\n",
        params.network_id, now, directory.expires_at_unix
    );
    for peer in &directory.peers {
        text.push_str(&format!("{}\n", peer.endpoint));
    }
    atomic_write(&config.state_dir.join("peers.txt"), text.as_bytes())?;
    atomic_write(
        &config.state_dir.join("health.json"),
        health.to_json().as_bytes(),
    )?;
    Ok(())
}

/// Copies only a fresh, namespace-validated public snapshot. Saved internal
/// records are never promoted to verified endpoints by this command.
pub fn export_saved(config: &SeederConfig, destination: &Path) -> Result<(), SeederError> {
    config.validate()?;
    if destination
        .extension()
        .and_then(|extension| extension.to_str())
        != Some("json")
    {
        return config_error("export destination must end with .json");
    }
    let bytes = read_bounded(&config.state_dir.join("peers.json"), 1_048_576)?;
    let params = config.params();
    let genesis = deterministic_genesis(&params).hash();
    let profile = params.post_quantum_consensus_profile();
    let policy = super::peer_directory::DirectoryValidationPolicy {
        expected_network_id: params.network_id,
        expected_genesis_hash: Some(&genesis),
        expected_pq_profile: profile.as_ref(),
        max_bytes: 1_048_576,
        max_peers: config.max_published_peers,
        now_unix: current_unix_seconds(),
        allow_private: false,
        local_listener: "0.0.0.0:0".parse().expect("literal socket"),
    };
    let directory = PortablePeerDirectory::parse_and_validate(&bytes, policy).map_err(|_| {
        SeederError::State("public export is invalid, expired or belongs to a different namespace")
    })?;
    atomic_write(destination, directory.to_json_string().as_bytes())?;
    let mut text = format!(
        "# Gensye Network reachable P2P endpoints\n# network={} generated={} expires={}\n",
        directory.network_id, directory.generated_at_unix, directory.expires_at_unix
    );
    for peer in directory.peers {
        text.push_str(&format!("{}\n", peer.endpoint));
    }
    atomic_write(&destination.with_extension("txt"), text.as_bytes())
}

pub fn saved_status(config: &SeederConfig) -> Result<String, SeederError> {
    config.validate()?;
    let bytes = read_bounded(&config.state_dir.join("health.json"), CONFIG_LIMIT)?;
    let value = parse_json_bounded(
        &bytes,
        JsonLimits {
            max_bytes: CONFIG_LIMIT,
            ..JsonLimits::default()
        },
    )
    .map_err(|_| SeederError::State("invalid health snapshot"))?;
    let mut health = object(&value)?.clone();
    if required_string(&health, "network_id")? != config.params().network_id {
        return Err(SeederError::State("health namespace mismatch"));
    }
    let updated = optional_number(&health, "updated_at")?.unwrap_or(0);
    health.insert(
        "snapshot_stale".into(),
        JsonValue::Bool(
            current_unix_seconds().saturating_sub(updated)
                > config.publish_interval_secs.saturating_mul(3).max(15),
        ),
    );
    Ok(JsonValue::Object(health).to_pretty_string())
}

fn append_bounded_log(config: &SeederConfig, message: &str) -> Result<(), SeederError> {
    let path = config.state_dir.join("seeder.log");
    if fs::metadata(&path)
        .map_or(0, |metadata| metadata.len())
        .saturating_add(message.len() as u64)
        > config.log_max_bytes
    {
        crate::platform_fs::replace_file(&path, &config.state_dir.join("seeder.log.1"))?;
    }
    let mut file = OpenOptions::new().append(true).create(true).open(path)?;
    file.write_all(message.as_bytes())?;
    Ok(())
}

fn valid_dns_name(name: &str) -> bool {
    let name = name.trim_end_matches('.');
    !name.is_empty()
        && name.len() <= 253
        && name.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        })
}

#[derive(Debug)]
struct DnsQuestion {
    id: u16,
    rd: bool,
    name: String,
    kind: u16,
    class: u16,
    udp_payload_bytes: usize,
}

/// Parses an encoded name with explicit packet, expansion and jump bounds.
/// Backward-only compression pointers exclude both cycles and forward loops.
fn dns_name(packet: &[u8], start: usize) -> Result<(String, usize), ()> {
    let mut position = start;
    let mut consumed = None;
    let mut jumps = 0;
    let mut labels = Vec::new();
    let mut expanded = 0usize;
    loop {
        let length = *packet.get(position).ok_or(())?;
        if length == 0 {
            if consumed.is_none() {
                consumed = Some(position + 1);
            }
            break;
        }
        if length & 0xc0 == 0xc0 {
            let second = *packet.get(position + 1).ok_or(())?;
            let target = (usize::from(length & 0x3f) << 8) | usize::from(second);
            if target < 12 || target >= position || jumps >= 16 {
                return Err(());
            }
            if consumed.is_none() {
                consumed = Some(position + 2);
            }
            position = target;
            jumps += 1;
            continue;
        }
        if length & 0xc0 != 0 || length > 63 || labels.len() >= 127 {
            return Err(());
        }
        let length = usize::from(length);
        let label = packet.get(position + 1..position + 1 + length).ok_or(())?;
        if !label
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || *byte == b'-' || *byte == b'_')
        {
            return Err(());
        }
        expanded = expanded.saturating_add(length + 1);
        if expanded > 254 {
            return Err(());
        }
        labels.push(
            std::str::from_utf8(label)
                .map_err(|_| ())?
                .to_ascii_lowercase(),
        );
        position += 1 + length;
    }
    Ok((labels.join("."), consumed.ok_or(())?))
}

fn u16_be(packet: &[u8], at: usize) -> Result<u16, ()> {
    Ok(u16::from_be_bytes(
        packet
            .get(at..at + 2)
            .ok_or(())?
            .try_into()
            .map_err(|_| ())?,
    ))
}

fn parse_dns_question(packet: &[u8]) -> Result<DnsQuestion, ()> {
    if packet.len() < 12 || packet.len() > MAX_TCP_DNS_BYTES {
        return Err(());
    }
    let flags = u16_be(packet, 2)?;
    if flags & 0xf870 != 0
        || u16_be(packet, 4)? != 1
        || u16_be(packet, 6)? != 0
        || u16_be(packet, 8)? != 0
        || u16_be(packet, 10)? > 1
    {
        return Err(());
    }
    let (name, end) = dns_name(packet, 12)?;
    let kind = u16_be(packet, end)?;
    let class = u16_be(packet, end + 2)?;
    let mut position = end + 4;
    let mut udp_payload_bytes = 512;
    if u16_be(packet, 10)? == 1 {
        // A single bounded EDNS OPT is accepted without negotiating a larger
        // amplification limit. It does not enable recursion or DNSSEC work.
        let (owner, next) = dns_name(packet, position)?;
        if !owner.is_empty() || u16_be(packet, next)? != 41 {
            return Err(());
        }
        udp_payload_bytes = usize::from(u16_be(packet, next + 2)?).max(512);
        let length = usize::from(u16_be(packet, next + 8)?);
        position = next
            .checked_add(10)
            .and_then(|next| next.checked_add(length))
            .ok_or(())?;
    }
    if position != packet.len() {
        return Err(());
    }
    Ok(DnsQuestion {
        id: u16_be(packet, 0)?,
        rd: flags & 0x100 != 0,
        name,
        kind,
        class,
        udp_payload_bytes,
    })
}

fn put_dns_name(output: &mut Vec<u8>, name: &str) {
    for label in name.trim_end_matches('.').split('.') {
        if !label.is_empty() {
            output.push(label.len() as u8);
            output.extend_from_slice(label.as_bytes());
        }
    }
    output.push(0);
}

/// An authoritative, non-recursive DNS responder. State is bounded independently
/// of the crawler. UDP and TCP share the same bounded rate-accounting ledger.
pub struct DnsResponder {
    config: SeederDnsConfig,
    second: u64,
    global_count: u32,
    rates: BTreeMap<IpAddr, (u64, u32)>,
    group_rates: BTreeMap<NetworkGroup, (u64, u32)>,
    pub queries: u64,
    pub limited: u64,
    pub malformed: u64,
    tcp_accept_second: u64,
    tcp_accept_count: u32,
    pub tcp_active: usize,
    pub tcp_accepted: u64,
    pub tcp_rejected: u64,
}

impl DnsResponder {
    pub fn new(mut config: SeederDnsConfig) -> Result<Self, SeederError> {
        // The socket validator enforces test-mode binding separately.
        config.validate(config.listen.port() == 0 || config.listen.ip().is_loopback())?;
        config.zone = config.zone.trim_end_matches('.').to_ascii_lowercase();
        config.nameserver = config.nameserver.trim_end_matches('.').to_ascii_lowercase();
        config.hostmaster = config.hostmaster.trim_end_matches('.').to_ascii_lowercase();
        Ok(Self {
            config,
            second: 0,
            global_count: 0,
            rates: BTreeMap::new(),
            group_rates: BTreeMap::new(),
            queries: 0,
            limited: 0,
            malformed: 0,
            tcp_accept_second: 0,
            tcp_accept_count: 0,
            tcp_active: 0,
            tcp_accepted: 0,
            tcp_rejected: 0,
        })
    }

    fn admit(&mut self, source: IpAddr, now: u64) -> bool {
        if self.second != now {
            self.second = now;
            self.global_count = 0;
            self.rates
                .retain(|_, (second, _)| *second >= now.saturating_sub(1));
            self.group_rates
                .retain(|_, (second, _)| *second >= now.saturating_sub(1));
        }
        if self.global_count >= self.config.queries_per_second {
            return false;
        }
        self.global_count += 1;
        let source = normalize_socket_addr(SocketAddr::new(source, 1));
        let ip = source.ip();
        let group = address_group(source);
        if !self.rates.contains_key(&ip) && self.rates.len() >= self.config.max_rate_clients {
            return false;
        }
        if !self.group_rates.contains_key(&group)
            && self.group_rates.len() >= self.config.max_rate_clients
        {
            return false;
        }
        let (second, count) = self.rates.entry(ip).or_default();
        if *second != now {
            *second = now;
            *count = 0;
        }
        if *count >= self.config.queries_per_ip_per_second {
            return false;
        }
        *count += 1;
        let (second, count) = self.group_rates.entry(group).or_default();
        if *second != now {
            *second = now;
            *count = 0;
        }
        if *count >= self.config.queries_per_ip_per_second.saturating_mul(4) {
            return false;
        }
        *count += 1;
        true
    }

    fn receive_budget(&self, now: u64) -> bool {
        self.second != now || self.global_count < self.config.queries_per_second
    }

    fn tcp_accept_budget(&self, now: u64) -> bool {
        self.tcp_accept_second != now || self.tcp_accept_count < self.config.queries_per_second
    }

    fn record_tcp_accept(&mut self, now: u64) {
        if self.tcp_accept_second != now {
            self.tcp_accept_second = now;
            self.tcp_accept_count = 0;
        }
        self.tcp_accept_count = self.tcp_accept_count.saturating_add(1);
    }

    /// Returns at most one bounded authoritative reply. Malformed queries and
    /// exhausted rate budgets are silently dropped. The caller supplies only
    /// locally verified snapshots; the responder still rechecks address/port/TTL.
    pub fn respond(
        &mut self,
        packet: &[u8],
        source: IpAddr,
        now: u64,
        p2p_port: u16,
        peers: &[PublishedPeer],
    ) -> Option<Vec<u8>> {
        self.respond_transport(packet, source, now, p2p_port, peers, false)
    }

    /// TCP uses the same authoritative data and rate ledger, with a fixed
    /// 4096-byte frame/response ceiling so a truncated UDP answer can be retried.
    pub fn respond_tcp(
        &mut self,
        packet: &[u8],
        source: IpAddr,
        now: u64,
        p2p_port: u16,
        peers: &[PublishedPeer],
    ) -> Option<Vec<u8>> {
        self.respond_transport(packet, source, now, p2p_port, peers, true)
    }

    fn respond_transport(
        &mut self,
        packet: &[u8],
        source: IpAddr,
        now: u64,
        p2p_port: u16,
        peers: &[PublishedPeer],
        tcp: bool,
    ) -> Option<Vec<u8>> {
        self.queries = self.queries.saturating_add(1);
        if !self.admit(source, now) {
            self.limited = self.limited.saturating_add(1);
            return None;
        }
        if !tcp && packet.len() > 1_232 {
            self.malformed = self.malformed.saturating_add(1);
            return None;
        }
        let question = match parse_dns_question(packet) {
            Ok(question) => question,
            Err(_) => {
                self.malformed = self.malformed.saturating_add(1);
                return None;
            }
        };
        let response_limit = if tcp {
            MAX_TCP_DNS_BYTES
        } else {
            self.config
                .max_response_bytes
                .min(question.udp_payload_bytes)
        };
        let in_zone = question.name == self.config.zone
            || question.name.ends_with(&format!(".{}", self.config.zone));
        let apex = question.name == self.config.zone;
        let refused = !in_zone || question.class != 1;
        let mut flags: u16 = 0x8000 | if question.rd { 0x0100 } else { 0 };
        if !refused {
            flags |= 0x0400;
        }
        flags |= if refused {
            5
        } else if !apex {
            3
        } else {
            0
        };
        let mut output = vec![0u8; 12];
        output[..2].copy_from_slice(&question.id.to_be_bytes());
        put_dns_name(&mut output, &question.name);
        output.extend_from_slice(&question.kind.to_be_bytes());
        output.extend_from_slice(&question.class.to_be_bytes());
        output[4..6].copy_from_slice(&1u16.to_be_bytes());
        // Long, legal questions still cannot exceed the configured response cap.
        if output.len() > response_limit {
            return None;
        }
        let mut answers = 0u16;
        let mut authorities = 0u16;
        if !refused && apex && matches!(question.kind, 1 | 28) {
            let mut seen = BTreeSet::new();
            let mut groups = BTreeSet::new();
            let offset = if peers.is_empty() {
                0
            } else {
                splitmix64(now ^ u64::from(question.id)) as usize % peers.len()
            };
            // Traverse only the bounded publication snapshot. One answer per
            // network group avoids a concentrated source filling a DNS sample.
            for index in 0..peers.len().min(2_048) {
                let peer = &peers[(offset + index) % peers.len()];
                let endpoint = normalize_socket_addr(peer.endpoint);
                if endpoint.port() != p2p_port
                    || !publicly_routable(endpoint.ip())
                    || peer.last_verified > now
                    || peer.expires_at <= now
                    || (question.kind == 1) != endpoint.is_ipv4()
                    || seen.contains(&endpoint.ip())
                    || groups.contains(&address_group(endpoint))
                {
                    continue;
                }
                let ttl = self
                    .config
                    .ttl_secs
                    .min(peer.expires_at.saturating_sub(now).min(u64::from(u32::MAX)) as u32);
                let data = match endpoint.ip() {
                    IpAddr::V4(ip) => ip.octets().to_vec(),
                    IpAddr::V6(ip) => ip.octets().to_vec(),
                };
                if !append_dns_record(&mut output, question.kind, ttl, &data, response_limit) {
                    flags |= 0x0200;
                    break;
                }
                seen.insert(endpoint.ip());
                groups.insert(address_group(endpoint));
                answers += 1;
                if usize::from(answers) >= self.config.max_answers {
                    break;
                }
            }
        } else if !refused && apex && question.kind == 2 {
            let mut data = Vec::new();
            put_dns_name(&mut data, &self.config.nameserver);
            if append_dns_record(&mut output, 2, self.config.ttl_secs, &data, response_limit) {
                answers = 1;
            } else {
                flags |= 0x0200;
            }
        } else if !refused && apex && question.kind == 6 {
            let data = self.soa(now);
            if append_dns_record(&mut output, 6, self.config.ttl_secs, &data, response_limit) {
                answers = 1;
            } else {
                flags |= 0x0200;
            }
        }
        if !refused && answers == 0 {
            let data = self.soa(now);
            // Owner is always the apex for negative authority, not a queried
            // absent subdomain. A full name avoids copying untrusted pointers.
            if append_dns_named_record(
                &mut output,
                &self.config.zone,
                6,
                self.config.ttl_secs,
                &data,
                response_limit,
            ) {
                authorities = 1;
            } else {
                flags |= 0x0200;
            }
        }
        output[2..4].copy_from_slice(&flags.to_be_bytes());
        output[6..8].copy_from_slice(&answers.to_be_bytes());
        output[8..10].copy_from_slice(&authorities.to_be_bytes());
        Some(output)
    }

    fn soa(&self, now: u64) -> Vec<u8> {
        let mut data = Vec::new();
        put_dns_name(&mut data, &self.config.nameserver);
        put_dns_name(&mut data, &self.config.hostmaster);
        for value in [now as u32, 3_600, 600, 86_400, self.config.ttl_secs] {
            data.extend_from_slice(&value.to_be_bytes());
        }
        data
    }
}

fn append_dns_record(output: &mut Vec<u8>, kind: u16, ttl: u32, data: &[u8], limit: usize) -> bool {
    if output.len().saturating_add(12).saturating_add(data.len()) > limit {
        return false;
    }
    output.extend_from_slice(&[0xc0, 0x0c]);
    put_dns_record_tail(output, kind, ttl, data);
    true
}
fn append_dns_named_record(
    output: &mut Vec<u8>,
    name: &str,
    kind: u16,
    ttl: u32,
    data: &[u8],
    limit: usize,
) -> bool {
    let mut owner = Vec::new();
    put_dns_name(&mut owner, name);
    if output
        .len()
        .saturating_add(owner.len())
        .saturating_add(10)
        .saturating_add(data.len())
        > limit
    {
        return false;
    }
    output.extend_from_slice(&owner);
    put_dns_record_tail(output, kind, ttl, data);
    true
}
fn put_dns_record_tail(output: &mut Vec<u8>, kind: u16, ttl: u32, data: &[u8]) {
    output.extend_from_slice(&kind.to_be_bytes());
    output.extend_from_slice(&1u16.to_be_bytes());
    output.extend_from_slice(&ttl.to_be_bytes());
    output.extend_from_slice(&(data.len() as u16).to_be_bytes());
    output.extend_from_slice(data);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn observation(endpoint: SocketAddr) -> ProbeObservation {
        ProbeObservation {
            endpoint,
            services: super::super::discovery::SERVICE_NETWORK,
            advertised: Vec::new(),
            rejected_advertisements: 0,
        }
    }

    #[test]
    fn advertised_claims_saved_successes_expiry_and_failure_do_not_grant_publication() {
        let config = SeederConfig {
            refresh_secs: 30,
            verification_ttl_secs: 60,
            candidate_ttl_secs: 120,
            ..SeederConfig::default()
        };
        let endpoint = "11.1.1.1:8336".parse().unwrap();
        let mut state = SeederState::empty();
        assert!(state.admit(&config, endpoint, None, false, 1_000));
        assert!(state.publishable(&config, 1_000).is_empty());
        state.observe(&config, endpoint, Ok(observation(endpoint)), 1_001);
        assert!(
            state.publishable(&config, 1_001).is_empty(),
            "one handshake is quarantined with the default two-observation policy"
        );
        state.observe(&config, endpoint, Ok(observation(endpoint)), 1_031);
        assert_eq!(state.publishable(&config, 1_031).len(), 1);
        let bytes = state.encode(&config);
        let loaded = SeederState::decode(&config, &bytes, 1_032).unwrap();
        assert_eq!(loaded.records.len(), 1);
        assert!(
            loaded.publishable(&config, 1_032).is_empty(),
            "restart assertions must be independently rechecked"
        );
        assert!(
            state.publishable(&config, 1_091).is_empty(),
            "verification expires exactly at its TTL boundary"
        );
        state.observe(&config, endpoint, Err(SeederError::Timeout), 1_040);
        assert!(
            state.publishable(&config, 1_040).is_empty(),
            "failed endpoints are withdrawn immediately"
        );
        assert!(state.records[&endpoint].next_attempt > 1_040);
        assert!(state.records[&endpoint].expired(&config, 1_151));
    }

    #[test]
    fn storage_group_source_caps_and_private_poisoning_are_bounded() {
        let config = SeederConfig {
            max_peers: 3,
            max_peers_per_group: 2,
            max_candidates_per_source: 1,
            ..SeederConfig::default()
        };
        let mut state = SeederState::empty();
        let source = Some("8.8.8.8:8336".parse().unwrap());
        assert!(state.admit(
            &config,
            "11.1.1.1:8336".parse().unwrap(),
            source,
            false,
            1_000
        ));
        assert!(!state.admit(
            &config,
            "12.1.1.1:8336".parse().unwrap(),
            source,
            false,
            1_000
        ));
        assert!(state.admit(
            &config,
            "11.1.1.2:8336".parse().unwrap(),
            None,
            false,
            1_000
        ));
        assert!(!state.admit(
            &config,
            "11.1.1.3:8336".parse().unwrap(),
            None,
            false,
            1_000
        ));
        assert!(state.admit(
            &config,
            "12.1.1.1:8336".parse().unwrap(),
            None,
            false,
            1_000
        ));
        assert!(!state.admit(
            &config,
            "13.1.1.1:8336".parse().unwrap(),
            None,
            false,
            1_000
        ));
        for endpoint in [
            "127.0.0.1:8336",
            "10.0.0.1:8336",
            "192.0.2.1:8336",
            "100.64.0.1:8336",
            "[::ffff:10.0.0.1]:8336",
            "[fe80::1%1]:8336",
        ] {
            assert!(!state.admit(&config, endpoint.parse().unwrap(), None, false, 1_000));
        }
        assert_eq!(state.records.len(), 3);
        assert!(state.rejected_advertisements >= 9);
        let recovery = "14.1.1.1:8336".parse().unwrap();
        assert!(state.admit(&config, recovery, None, true, 1_001));
        assert!(state.records.contains_key(&recovery));
        assert_eq!(state.records.len(), 3);
    }

    #[test]
    fn checksummed_state_rejects_corruption_and_wrong_network() {
        let config = SeederConfig::default();
        let state = SeederState::empty();
        let bytes = state.encode(&config);
        assert!(SeederState::decode(&config, &bytes, 1_000).is_ok());
        let mut value = parse_json_bounded(&bytes, JsonLimits::default()).unwrap();
        if let JsonValue::Object(root) = &mut value {
            root.insert("checksum".into(), JsonValue::String("invalid".into()));
        }
        assert!(SeederState::decode(&config, value.to_compact_string().as_bytes(), 1_000).is_err());
        let other = SeederConfig {
            isolated_test: true,
            ..config.clone()
        };
        assert!(matches!(
            SeederState::decode(&other, &bytes, 1_000),
            Err(SeederError::State("network namespace mismatch"))
        ));
    }

    #[tokio::test]
    async fn mainnet_current_consensus_profile_mismatch_is_rejected_on_isolated_socket() {
        let params = NetworkParams::for_network(Network::Mainnet).unwrap();
        assert!(params.post_quantum_consensus_profile().is_some());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = listener.local_addr().unwrap();
        let remote_params = params.clone();
        let remote = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let policy = DevnetPolicy::for_network(&remote_params);
            let Message::Version(mut version) = read_message(&mut socket, &remote_params, &policy)
                .await
                .unwrap()
            else {
                panic!("expected version");
            };
            version.node_id = version.node_id.wrapping_add(1);
            version.pq_consensus_profile = Some(Hash256::ZERO);
            write_message(
                &mut socket,
                &Message::Version(version),
                &remote_params,
                &policy,
            )
            .await
            .unwrap();
        });
        let config = SeederConfig {
            isolated_test: true,
            probe_timeout_secs: 2,
            ..SeederConfig::default()
        };
        // The private helper lets qualification exercise MAINNET framing on an
        // isolated socket. Public APIs forbid MAINNET private-address crawling.
        assert!(matches!(
            probe_with_context(&config, &params, 123, endpoint).await,
            Err(SeederError::Incompatible("consensus profile"))
        ));
        remote.await.unwrap();
    }
}
