//! Unified discovery and networking configuration for ATLAS.
//!
//! Extends the existing `NodeConfig` / `DevnetPolicy` model without breaking
//! backwards compatibility and supports structured configuration files using
//! the `discovery.*` namespace.

use core::fmt;
use std::{
    fs, io,
    net::SocketAddr,
    path::{Path, PathBuf},
};

use crate::network::{
    identity::IdentityAlgorithm,
    json::{JsonLimits, JsonValue, parse_json_bounded},
};

pub const DEFAULT_TARGET_OUTBOUND: usize = 8;
pub const DEFAULT_DHT_BUCKET_SIZE: usize = 20;
pub const DEFAULT_DHT_ALPHA: usize = 3;
pub const DEFAULT_PEERBOOK_CAPACITY: usize = 10_000;
pub const DEFAULT_MAX_DIRECTORY_BYTES: usize = 1024 * 1024;
pub const DEFAULT_MAX_DIRECTORY_PEERS: usize = 2_048;
pub const DEFAULT_CONNECT_TIMEOUT_SECS: u64 = 8;
pub const DEFAULT_MAX_RETRY_INTERVAL_SECS: u64 = 1_800;
pub const DEFAULT_DHT_RECORD_LIFETIME_SECS: u64 = 24 * 60 * 60;
pub const DEFAULT_DHT_REFRESH_INTERVAL_SECS: u64 = 6 * 60 * 60;
pub const DEFAULT_DNS_TTL_SECS: u64 = 300;
pub const DEFAULT_REFRESH_INTERVAL_SECS: u64 = 300;
pub const DEFAULT_PEER_EXCHANGE_INTERVAL_SECS: u64 = 120;
const MAX_CONFIG_FILE_BYTES: usize = 256 * 1024;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum DhtMode {
    /// Selects `Client` when outbound-only or not confirmed publicly reachable,
    /// and permits serving only after independent callbacks confirm the configured endpoint.
    #[default]
    Auto,
    Client,
    Server,
    Disabled,
}

impl DhtMode {
    pub fn parse(value: &str) -> Result<Self, DiscoveryConfigError> {
        match value.trim().to_ascii_lowercase().as_str() {
            "auto" => Ok(Self::Auto),
            "client" => Ok(Self::Client),
            "server" => Ok(Self::Server),
            "disabled" | "off" | "none" => Ok(Self::Disabled),
            _ => Err(DiscoveryConfigError::InvalidValue {
                key: "discovery.dht.mode".to_owned(),
                detail: format!("unsupported DHT mode '{value}'"),
            }),
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Client => "client",
            Self::Server => "server",
            Self::Disabled => "disabled",
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DiscoveryConfig {
    pub enabled: bool,
    pub require_sync_for_mining: bool,
    pub peer_exchange_enabled: bool,
    pub peer_exchange_interval_secs: u64,
    pub dns_enabled: bool,
    pub dns_seeds: Vec<String>,
    pub dns_cache_ttl_secs: u64,
    pub dht_enabled: bool,
    pub dht_mode: DhtMode,
    pub dht_bucket_size: usize,
    pub dht_alpha: usize,
    pub dht_record_ttl_secs: u64,
    pub dht_refresh_interval_secs: u64,
    pub bootstrap_endpoints: Vec<String>,
    pub bootstrap_files: Vec<PathBuf>,
    pub directory_providers: Vec<String>,
    pub directory_max_bytes: usize,
    pub directory_max_peers: usize,
    pub peerbook_path: Option<PathBuf>,
    pub use_saved_peers: bool,
    pub peerbook_capacity: usize,
    pub connection_target: usize,
    pub connection_diversity: bool,
    pub connect_timeout_secs: u64,
    pub max_retry_interval_secs: u64,
    pub refresh_interval_secs: u64,
    pub public_endpoint: Option<SocketAddr>,
    pub outbound_only: bool,
    pub public_node: bool,
    pub identity_path: Option<PathBuf>,
    pub identity_algorithm: IdentityAlgorithm,
}

impl Default for DiscoveryConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            require_sync_for_mining: true,
            peer_exchange_enabled: true,
            peer_exchange_interval_secs: DEFAULT_PEER_EXCHANGE_INTERVAL_SECS,
            dns_enabled: true,
            dns_seeds: Vec::new(),
            dns_cache_ttl_secs: DEFAULT_DNS_TTL_SECS,
            dht_enabled: true,
            dht_mode: DhtMode::Auto,
            dht_bucket_size: DEFAULT_DHT_BUCKET_SIZE,
            dht_alpha: DEFAULT_DHT_ALPHA,
            dht_record_ttl_secs: DEFAULT_DHT_RECORD_LIFETIME_SECS,
            dht_refresh_interval_secs: DEFAULT_DHT_REFRESH_INTERVAL_SECS,
            bootstrap_endpoints: Vec::new(),
            bootstrap_files: Vec::new(),
            directory_providers: Vec::new(),
            directory_max_bytes: DEFAULT_MAX_DIRECTORY_BYTES,
            directory_max_peers: DEFAULT_MAX_DIRECTORY_PEERS,
            peerbook_path: None,
            use_saved_peers: true,
            peerbook_capacity: DEFAULT_PEERBOOK_CAPACITY,
            connection_target: DEFAULT_TARGET_OUTBOUND,
            connection_diversity: true,
            connect_timeout_secs: DEFAULT_CONNECT_TIMEOUT_SECS,
            max_retry_interval_secs: DEFAULT_MAX_RETRY_INTERVAL_SECS,
            refresh_interval_secs: DEFAULT_REFRESH_INTERVAL_SECS,
            public_endpoint: None,
            outbound_only: false,
            public_node: false,
            identity_path: None,
            identity_algorithm: IdentityAlgorithm::Secp256k1,
        }
    }
}

impl DiscoveryConfig {
    pub fn validate(&self) -> Result<(), DiscoveryConfigError> {
        if self.bootstrap_endpoints.len() > 64 || self.bootstrap_files.len() > 16 || self.dns_seeds.len() > 32 || self.directory_providers.len() > 16 {
            return Err(DiscoveryConfigError::InvalidValue { key: "discovery.sources".to_owned(), detail: "source count limit exceeded".to_owned() });
        }

        if self.dht_bucket_size == 0 || self.dht_bucket_size > 64 {
            return Err(DiscoveryConfigError::InvalidValue {
                key: "discovery.dht.bucket_size".to_owned(),
                detail: "must be in 1..=64".to_owned(),
            });
        }
        if self.dht_alpha == 0 || self.dht_alpha > 16 {
            return Err(DiscoveryConfigError::InvalidValue {
                key: "discovery.dht.alpha".to_owned(),
                detail: "must be in 1..=16".to_owned(),
            });
        }
        if !(1..=86_400).contains(&self.dns_cache_ttl_secs) {
            return Err(DiscoveryConfigError::InvalidValue { key: "discovery.dns.cache_ttl_secs".to_owned(), detail: "must be in 1..=86400".to_owned() });
        }
        if !(60..=crate::network::dht::MAX_DHT_RECORD_TTL_SECS).contains(&self.dht_record_ttl_secs) {
            return Err(DiscoveryConfigError::InvalidValue {
                key: "discovery.dht.record_ttl_secs".to_owned(),
                detail: "must be in 60..=604800 seconds".to_owned(),
            });
        }
        if self.dht_refresh_interval_secs < 10 {
            return Err(DiscoveryConfigError::InvalidValue {
                key: "discovery.dht.refresh_interval_secs".to_owned(),
                detail: "must be at least 10 seconds".to_owned(),
            });
        }
        if self.directory_max_bytes == 0 || self.directory_max_bytes > 16 * 1024 * 1024 {
            return Err(DiscoveryConfigError::InvalidValue {
                key: "discovery.directories.max_bytes".to_owned(),
                detail: "must be in 1..=16777216".to_owned(),
            });
        }
        if self.directory_max_peers == 0 || self.directory_max_peers > 50_000 {
            return Err(DiscoveryConfigError::InvalidValue {
                key: "discovery.directories.max_peers".to_owned(),
                detail: "must be in 1..=50000".to_owned(),
            });
        }
        if self.peerbook_capacity == 0 || self.peerbook_capacity > 100_000 {
            return Err(DiscoveryConfigError::InvalidValue {
                key: "discovery.peerbook.capacity".to_owned(),
                detail: "must be in1..=100000".to_owned(),
            });
        }
        if self.connect_timeout_secs == 0 || self.connect_timeout_secs > 120 {
            return Err(DiscoveryConfigError::InvalidValue {
                key: "discovery.connection.connect_timeout_secs".to_owned(),
                detail: "must be in 1..=120".to_owned(),
            });
        }
        if self.max_retry_interval_secs < 10 {
            return Err(DiscoveryConfigError::InvalidValue {
                key: "discovery.connection.max_retry_interval_secs".to_owned(),
                detail: "must be at least 10 seconds".to_owned(),
            });
        }
        if self.outbound_only && self.public_node {
            return Err(DiscoveryConfigError::InvalidValue {
                key: "discovery.outbound_only".to_owned(),
                detail: "outbound_only and public_node cannot both be true".to_owned(),
            });
        }
        if self.outbound_only && self.dht_mode == DhtMode::Server {
            return Err(DiscoveryConfigError::InvalidValue {
                key: "discovery.dht.mode".to_owned(),
                detail: "outbound_only node cannot run DHT in server mode".to_owned(),
            });
        }
        if let Some(endpoint) = self.public_endpoint
            && (endpoint.port() == 0
                || endpoint.ip().is_unspecified()
                || endpoint.ip().is_multicast())
        {
            return Err(DiscoveryConfigError::InvalidValue {
                key: "discovery.public_endpoint".to_owned(),
                detail: format!("invalid public endpoint {endpoint}"),
            });
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Default)]
pub struct NodeConfigFile {
    pub network: Option<String>,
    pub datadir: Option<PathBuf>,
    pub p2p_bind: Option<SocketAddr>,
    pub rpc_bind: Option<SocketAddr>,
    pub mining_enabled: Option<bool>,
    pub manual_peers: Vec<SocketAddr>,
    pub discovery: DiscoveryConfig,
}

impl NodeConfigFile {
    pub fn load(path: &Path) -> Result<Self, DiscoveryConfigError> {
        use std::io::Read;
        let file = fs::File::open(path)?;
        if file.metadata()?.len() > MAX_CONFIG_FILE_BYTES as u64 { return Err(DiscoveryConfigError::FileTooLarge); }
        let mut bytes = Vec::new();
        file.take(MAX_CONFIG_FILE_BYTES as u64 + 1).read_to_end(&mut bytes)?;
        if bytes.len() > MAX_CONFIG_FILE_BYTES { return Err(DiscoveryConfigError::FileTooLarge); }
        if bytes.len() > MAX_CONFIG_FILE_BYTES {
            return Err(DiscoveryConfigError::FileTooLarge);
        }
        let trimmed = bytes
            .iter()
            .copied()
            .find(|b| !b.is_ascii_whitespace());
        if trimmed == Some(b'{') {
            Self::parse_json(&bytes)
        } else {
            let text =
                std::str::from_utf8(&bytes).map_err(|_| DiscoveryConfigError::MalformedSyntax {
                    line: 1,
                    detail: "configuration file is not valid UTF-8".to_owned(),
                })?;
            Self::parse_ini_toml(text)
        }
    }

    pub fn parse_json(bytes: &[u8]) -> Result<Self, DiscoveryConfigError> {
        let value = parse_json_bounded(
            bytes,
            JsonLimits {
                max_bytes: MAX_CONFIG_FILE_BYTES,
                ..JsonLimits::default()
            },
        )
        .map_err(|e| DiscoveryConfigError::MalformedSyntax {
            line: 0,
            detail: e.to_string(),
        })?;
        let obj = value
            .as_object()
            .ok_or_else(|| DiscoveryConfigError::MalformedSyntax {
                line: 0,
                detail: "root config JSON must be an object".to_owned(),
            })?;
        let mut cfg = Self::default();
        for (k, v) in obj {
            match k.as_str() {
                "network" => cfg.network = Some(json_str(k, v)?),
                "datadir" => cfg.datadir = Some(PathBuf::from(json_str(k, v)?)),
                "p2p_bind" => cfg.p2p_bind = Some(parse_sock(k, &json_str(k, v)?)?),
                "rpc_bind" => cfg.rpc_bind = Some(parse_sock(k, &json_str(k, v)?)?),
                "mining_enabled" => cfg.mining_enabled = Some(json_bool(k, v)?),
                "peers" => {
                    for s in json_string_list(k, v)? {
                        cfg.manual_peers.push(parse_sock(k, &s)?);
                    }
                }
                "discovery" => parse_discovery_json_obj("discovery", v, &mut cfg.discovery)?,
                other if other.starts_with("discovery.") => {
                    apply_flat_json_key(other, v, &mut cfg.discovery)?;
                }
                unknown => {
                    return Err(DiscoveryConfigError::UnknownKey(unknown.to_owned()));
                }
            }
        }
        cfg.discovery.validate()?;
        Ok(cfg)
    }

    pub fn parse_ini_toml(text: &str) -> Result<Self, DiscoveryConfigError> {
        let mut cfg = Self::default();
        let mut section = String::new();
        let lines: Vec<&str> = text.lines().collect();
        let mut idx = 0;
        while idx < lines.len() {
            let line_no = idx + 1;
            let raw = strip_comment(lines[idx]).trim();
            idx += 1;
            if raw.is_empty() {
                continue;
            }
            if raw.starts_with('[') && raw.ends_with(']') {
                section = raw[1..raw.len() - 1].trim().to_owned();
                continue;
            }
            let Some((key_part, mut val_part)) = raw.split_once('=') else {
                return Err(DiscoveryConfigError::MalformedSyntax {
                    line: line_no,
                    detail: "expected key = value".to_owned(),
                });
            };
            let mut val_buf = val_part.trim().to_owned();
            // Support multi-line array values `[ ... ]`.
            if val_buf.starts_with('[') && !val_buf.ends_with(']') {
                while idx < lines.len() && !val_buf.trim_end().ends_with(']') {
                    let cont = strip_comment(lines[idx]).trim();
                    idx += 1;
                    if !cont.is_empty() {
                        val_buf.push(' ');
                        val_buf.push_str(cont);
                    }
                }
            }
            val_part = val_buf.trim();
            let key = key_part.trim();
            let full_key = if section.is_empty() {
                key.to_owned()
            } else {
                format!("{section}.{key}")
            };
            apply_text_kv(&full_key, val_part, &mut cfg, line_no)?;
        }
        cfg.discovery.validate()?;
        Ok(cfg)
    }
}

fn strip_comment(line: &str) -> &str {
    let mut in_quotes = false;
    let mut escaped = false;
    for (idx, ch) in line.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        match ch {
            '\\' if in_quotes => escaped = true,
            '"' => in_quotes = !in_quotes,
            '#' if !in_quotes => return &line[..idx],
            _ => {}
        }
    }
    line
}

fn apply_text_kv(
    key: &str,
    raw_val: &str,
    cfg: &mut NodeConfigFile,
    line: usize,
) -> Result<(), DiscoveryConfigError> {
    match key {
        "network" => cfg.network = Some(parse_text_string(key, raw_val, line)?),
        "datadir" => cfg.datadir = Some(PathBuf::from(parse_text_string(key, raw_val, line)?)),
        "p2p_bind" | "p2p.bind" => {
            cfg.p2p_bind = Some(parse_sock(key, &parse_text_string(key, raw_val, line)?)?)
        }
        "rpc_bind" | "rpc.bind" => {
            cfg.rpc_bind = Some(parse_sock(key, &parse_text_string(key, raw_val, line)?)?)
        }
        "mining_enabled" | "mining.enabled" => {
            cfg.mining_enabled = Some(parse_text_bool(key, raw_val)?)
        }
        "peers" => {
            for item in parse_text_list(key, raw_val, line)? {
                cfg.manual_peers.push(parse_sock(key, &item)?);
            }
        }
        "discovery.enabled" => cfg.discovery.enabled = parse_text_bool(key, raw_val)?,
        "discovery.require_sync_for_mining" => cfg.discovery.require_sync_for_mining = parse_text_bool(key, raw_val)?,
        "discovery.peer_exchange.enabled" => {
            cfg.discovery.peer_exchange_enabled = parse_text_bool(key, raw_val)?
        }
        "discovery.peer_exchange.interval_secs" => {
            cfg.discovery.peer_exchange_interval_secs = parse_text_u64(key, raw_val)?
        }
        "discovery.dns.enabled" => cfg.discovery.dns_enabled = parse_text_bool(key, raw_val)?,
        "discovery.dns.seeds" => {
            cfg.discovery.dns_seeds = parse_text_list(key, raw_val, line)?;
        }
        "discovery.dns.cache_ttl_secs" => {
            cfg.discovery.dns_cache_ttl_secs = parse_text_u64(key, raw_val)?
        }
        "discovery.dht.enabled" => cfg.discovery.dht_enabled = parse_text_bool(key, raw_val)?,
        "discovery.dht.mode" => {
            cfg.discovery.dht_mode = DhtMode::parse(&parse_text_string(key, raw_val, line)?)?
        }
        "discovery.dht.bucket_size" => {
            cfg.discovery.dht_bucket_size = parse_text_u64(key, raw_val)? as usize
        }
        "discovery.dht.alpha" => cfg.discovery.dht_alpha = parse_text_u64(key, raw_val)? as usize,
        "discovery.dht.record_ttl_secs" => {
            cfg.discovery.dht_record_ttl_secs = parse_text_u64(key, raw_val)?
        }
        "discovery.dht.refresh_interval_secs" => {
            cfg.discovery.dht_refresh_interval_secs = parse_text_u64(key, raw_val)?
        }
        "discovery.bootstrap.endpoints" => {
            cfg.discovery.bootstrap_endpoints = parse_text_list(key, raw_val, line)?;
        }
        "discovery.bootstrap.files" => {
            cfg.discovery.bootstrap_files = parse_text_list(key, raw_val, line)?
                .into_iter()
                .map(PathBuf::from)
                .collect();
        }
        "discovery.directories.providers" => {
            cfg.discovery.directory_providers = parse_text_list(key, raw_val, line)?;
        }
        "discovery.directories.max_bytes" => {
            cfg.discovery.directory_max_bytes = parse_text_u64(key, raw_val)? as usize
        }
        "discovery.directories.max_peers" => {
            cfg.discovery.directory_max_peers = parse_text_u64(key, raw_val)? as usize
        }
        "discovery.peerbook.path" => {
            cfg.discovery.peerbook_path = Some(PathBuf::from(parse_text_string(key, raw_val, line)?))
        }
        "discovery.peerbook.use_saved" => cfg.discovery.use_saved_peers = parse_text_bool(key, raw_val)?,
        "discovery.peerbook.capacity" => {
            cfg.discovery.peerbook_capacity = parse_text_u64(key, raw_val)? as usize
        }
        "discovery.connection.target" => {
            cfg.discovery.connection_target = parse_text_u64(key, raw_val)? as usize
        }
        "discovery.connection.diversity" => {
            cfg.discovery.connection_diversity = parse_text_bool(key, raw_val)?
        }
        "discovery.connection.connect_timeout_secs" => {
            cfg.discovery.connect_timeout_secs = parse_text_u64(key, raw_val)?
        }
        "discovery.connection.max_retry_interval_secs" => {
            cfg.discovery.max_retry_interval_secs = parse_text_u64(key, raw_val)?
        }
        "discovery.refresh.interval" | "discovery.refresh.interval_secs" => {
            cfg.discovery.refresh_interval_secs = parse_text_u64(key, raw_val)?
        }
        "discovery.public_endpoint" => {
            let s = parse_text_string(key, raw_val, line)?;
            cfg.discovery.public_endpoint = if s.is_empty() {
                None
            } else {
                Some(parse_sock(key, &s)?)
            };
        }
        "discovery.outbound_only" => cfg.discovery.outbound_only = parse_text_bool(key, raw_val)?,
        "discovery.public_node" => cfg.discovery.public_node = parse_text_bool(key, raw_val)?,
        "discovery.identity.path" => {
            cfg.discovery.identity_path = Some(PathBuf::from(parse_text_string(key, raw_val, line)?))
        }
        "discovery.identity.algorithm" => {
            let s = parse_text_string(key, raw_val, line)?;
            cfg.discovery.identity_algorithm = match s.as_str() {
                "secp256k1" => IdentityAlgorithm::Secp256k1,
                "ml-dsa-65" => IdentityAlgorithm::MlDsa65,
                _ => {
                    return Err(DiscoveryConfigError::InvalidValue {
                        key: key.to_owned(),
                        detail: format!("unknown identity algorithm '{s}'"),
                    });
                }
            };
        }
        unknown => return Err(DiscoveryConfigError::UnknownKey(unknown.to_owned())),
    }
    Ok(())
}

fn parse_discovery_json_obj(
    prefix: &str,
    value: &JsonValue,
    out: &mut DiscoveryConfig,
) -> Result<(), DiscoveryConfigError> {
    let map = value
        .as_object()
        .ok_or_else(|| DiscoveryConfigError::InvalidValue {
            key: prefix.to_owned(),
            detail: "expected JSON object".to_owned(),
        })?;
    for (k, v) in map {
        let full = format!("{prefix}.{k}");
        if v.as_object().is_some() {
            parse_discovery_json_obj(&full, v, out)?;
        } else {
            apply_flat_json_key(&full, v, out)?;
        }
    }
    Ok(())
}

fn apply_flat_json_key(
    key: &str,
    v: &JsonValue,
    out: &mut DiscoveryConfig,
) -> Result<(), DiscoveryConfigError> {
    match key {
        "discovery.enabled" => out.enabled = json_bool(key, v)?,
        "discovery.require_sync_for_mining" => out.require_sync_for_mining = json_bool(key, v)?,
        "discovery.peer_exchange.enabled" => out.peer_exchange_enabled = json_bool(key, v)?,
        "discovery.peer_exchange.interval_secs" => {
            out.peer_exchange_interval_secs = json_u64(key, v)?
        }
        "discovery.dns.enabled" => out.dns_enabled = json_bool(key, v)?,
        "discovery.dns.seeds" => out.dns_seeds = json_string_list(key, v)?,
        "discovery.dns.cache_ttl_secs" => out.dns_cache_ttl_secs = json_u64(key, v)?,
        "discovery.dht.enabled" => out.dht_enabled = json_bool(key, v)?,
        "discovery.dht.mode" => out.dht_mode = DhtMode::parse(&json_str(key, v)?)?,
        "discovery.dht.bucket_size" => out.dht_bucket_size = json_u64(key, v)? as usize,
        "discovery.dht.alpha" => out.dht_alpha = json_u64(key, v)? as usize,
        "discovery.dht.record_ttl_secs" => out.dht_record_ttl_secs = json_u64(key, v)?,
        "discovery.dht.refresh_interval_secs" => out.dht_refresh_interval_secs = json_u64(key, v)?,
        "discovery.bootstrap.endpoints" => out.bootstrap_endpoints = json_string_list(key, v)?,
        "discovery.bootstrap.files" => {
            out.bootstrap_files = json_string_list(key, v)?
                .into_iter()
                .map(PathBuf::from)
                .collect();
        }
        "discovery.directories.providers" => out.directory_providers = json_string_list(key, v)?,
        "discovery.directories.max_bytes" => out.directory_max_bytes = json_u64(key, v)? as usize,
        "discovery.directories.max_peers" => out.directory_max_peers = json_u64(key, v)? as usize,
        "discovery.peerbook.path" => out.peerbook_path = Some(PathBuf::from(json_str(key, v)?)),
        "discovery.peerbook.use_saved" => out.use_saved_peers = json_bool(key, v)?,
        "discovery.peerbook.capacity" => out.peerbook_capacity = json_u64(key, v)? as usize,
        "discovery.connection.target" => out.connection_target = json_u64(key, v)? as usize,
        "discovery.connection.diversity" => out.connection_diversity = json_bool(key, v)?,
        "discovery.connection.connect_timeout_secs" => {
            out.connect_timeout_secs = json_u64(key, v)?
        }
        "discovery.connection.max_retry_interval_secs" => {
            out.max_retry_interval_secs = json_u64(key, v)?
        }
        "discovery.refresh.interval" | "discovery.refresh.interval_secs" => {
            out.refresh_interval_secs = json_u64(key, v)?
        }
        "discovery.public_endpoint" => {
            out.public_endpoint = match v {
                JsonValue::Null => None,
                _ => Some(parse_sock(key, &json_str(key, v)?)?),
            };
        }
        "discovery.outbound_only" => out.outbound_only = json_bool(key, v)?,
        "discovery.public_node" => out.public_node = json_bool(key, v)?,
        "discovery.identity.path" => out.identity_path = Some(PathBuf::from(json_str(key, v)?)),
        "discovery.identity.algorithm" => {
            let s = json_str(key, v)?;
            out.identity_algorithm = match s.as_str() {
                "secp256k1" => IdentityAlgorithm::Secp256k1,
                "ml-dsa-65" => IdentityAlgorithm::MlDsa65,
                _ => {
                    return Err(DiscoveryConfigError::InvalidValue {
                        key: key.to_owned(),
                        detail: format!("unknown identity algorithm '{s}'"),
                    });
                }
            };
        }
        unknown => return Err(DiscoveryConfigError::UnknownKey(unknown.to_owned())),
    }
    Ok(())
}

fn json_str(key: &str, v: &JsonValue) -> Result<String, DiscoveryConfigError> {
    v.as_str()
        .map(str::to_owned)
        .ok_or_else(|| DiscoveryConfigError::InvalidValue {
            key: key.to_owned(),
            detail: "expected string".to_owned(),
        })
}

fn json_bool(key: &str, v: &JsonValue) -> Result<bool, DiscoveryConfigError> {
    v.as_bool()
        .ok_or_else(|| DiscoveryConfigError::InvalidValue {
            key: key.to_owned(),
            detail: "expected boolean".to_owned(),
        })
}

fn json_u64(key: &str, v: &JsonValue) -> Result<u64, DiscoveryConfigError> {
    v.as_u64()
        .ok_or_else(|| DiscoveryConfigError::InvalidValue {
            key: key.to_owned(),
            detail: "expected unsigned integer".to_owned(),
        })
}

fn json_string_list(key: &str, v: &JsonValue) -> Result<Vec<String>, DiscoveryConfigError> {
    let arr = v
        .as_array()
        .ok_or_else(|| DiscoveryConfigError::InvalidValue {
            key: key.to_owned(),
            detail: "expected array of strings".to_owned(),
        })?;
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        out.push(json_str(key, item)?);
    }
    Ok(out)
}

fn parse_text_string(
    key: &str,
    raw: &str,
    line: usize,
) -> Result<String, DiscoveryConfigError> {
    let raw = raw.trim();
    if raw.starts_with('"') {
        let parsed = parse_json_bounded(raw.as_bytes(), JsonLimits::default()).map_err(|e| {
            DiscoveryConfigError::MalformedSyntax {
                line,
                detail: format!("{key}: {e}"),
            }
        })?;
        parsed
            .as_str()
            .map(str::to_owned)
            .ok_or_else(|| DiscoveryConfigError::InvalidValue {
                key: key.to_owned(),
                detail: "expected string".to_owned(),
            })
    } else if raw.starts_with('\'') && raw.ends_with('\'') && raw.len() >= 2 {
        Ok(raw[1..raw.len() - 1].to_owned())
    } else {
        Ok(raw.to_owned())
    }
}

fn parse_text_bool(key: &str, raw: &str) -> Result<bool, DiscoveryConfigError> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "true" | "1" | "yes" | "on" => Ok(true),
        "false" | "0" | "no" | "off" => Ok(false),
        _ => Err(DiscoveryConfigError::InvalidValue {
            key: key.to_owned(),
            detail: format!("invalid boolean '{raw}'"),
        }),
    }
}

fn parse_text_u64(key: &str, raw: &str) -> Result<u64, DiscoveryConfigError> {
    raw.trim()
        .replace('_', "")
        .parse::<u64>()
        .map_err(|_| DiscoveryConfigError::InvalidValue {
            key: key.to_owned(),
            detail: format!("invalid integer '{raw}'"),
        })
}

fn parse_text_list(
    key: &str,
    raw: &str,
    line: usize,
) -> Result<Vec<String>, DiscoveryConfigError> {
    let raw = raw.trim();
    if raw.starts_with('[') {
        let parsed = parse_json_bounded(raw.as_bytes(), JsonLimits::default()).map_err(|e| {
            DiscoveryConfigError::MalformedSyntax {
                line,
                detail: format!("{key}: {e}"),
            }
        })?;
        return json_string_list(key, &parsed);
    }
    if raw.is_empty() {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    for item in raw.split(',') {
        let s = parse_text_string(key, item, line)?;
        if !s.is_empty() {
            out.push(s);
        }
    }
    Ok(out)
}

fn parse_sock(key: &str, s: &str) -> Result<SocketAddr, DiscoveryConfigError> {
    s.trim()
        .parse::<SocketAddr>()
        .map_err(|_| DiscoveryConfigError::InvalidValue {
            key: key.to_owned(),
            detail: format!("invalid SocketAddr '{s}'"),
        })
}

#[derive(Debug)]
pub enum DiscoveryConfigError {
    Io(io::Error),
    FileTooLarge,
    MalformedSyntax { line: usize, detail: String },
    UnknownKey(String),
    InvalidValue { key: String, detail: String },
}

impl fmt::Display for DiscoveryConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(e) => write!(f, "config I/O error: {e}"),
            Self::FileTooLarge => f.write_str("configuration file exceeds size limit"),
            Self::MalformedSyntax { line, detail } => {
                write!(f, "malformed config syntax at line {line}: {detail}")
            }
            Self::UnknownKey(k) => write!(f, "unknown configuration key '{k}'"),
            Self::InvalidValue { key, detail } => {
                write!(f, "invalid value for '{key}': {detail}")
            }
        }
    }
}

impl std::error::Error for DiscoveryConfigError {}

impl From<io::Error> for DiscoveryConfigError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_ini_and_json_discovery_configuration() {
        let ini = r#"
network = "mainnet"
p2p_bind = "0.0.0.0:8336"

[discovery]
enabled = true
public_endpoint = "203.0.113.42:8336"
public_node = true

[discovery.dht]
enabled = true
mode = "server"
bucket_size = 20
alpha = 3

[discovery.dns]
enabled = false
seeds = []

[discovery.bootstrap]
endpoints = ["203.0.113.10:8336", "[2001:db8::1]:8336"]
"#;
        let parsed = NodeConfigFile::parse_ini_toml(ini).unwrap();
        assert_eq!(parsed.network.as_deref(), Some("mainnet"));
        assert!(parsed.discovery.public_node);
        assert_eq!(parsed.discovery.dht_mode, DhtMode::Server);
        assert!(!parsed.discovery.dns_enabled);
        assert_eq!(parsed.discovery.bootstrap_endpoints.len(), 2);

        let json = br#"{
          "discovery": {
            "enabled": true,
            "dht": { "enabled": true, "mode": "client" },
            "connection": { "target": 8, "diversity": true },
            "peerbook": { "capacity": 10000 }
          }
        }"#;
        let parsed_json = NodeConfigFile::parse_json(json).unwrap();
        assert_eq!(parsed_json.discovery.dht_mode, DhtMode::Client);
        assert_eq!(parsed_json.discovery.peerbook_capacity, 10_000);
    }

    #[test]
    fn rejects_unknown_key_and_conflicting_outbound_server_mode() {
        assert!(matches!(
            NodeConfigFile::parse_ini_toml("discovery.unknown_field = true"),
            Err(DiscoveryConfigError::UnknownKey(_))
        ));
        let conflict = NodeConfigFile::parse_ini_toml(
            "discovery.outbound_only = true\ndiscovery.dht.mode = \"server\"",
        );
        assert!(matches!(
            conflict,
            Err(DiscoveryConfigError::InvalidValue { .. })
        ));
    }
}
