//! Versioned portable peer directories (ATLAS-08) and bounded remote retrieval.
//!
//! Portable peer directories complement the persistent peer book without
//! overwriting verified peers or introducing any centralized trust anchor.

use core::fmt;
use std::{
    collections::{BTreeMap, BTreeSet},
    fs, io,
    net::{IpAddr, SocketAddr},
    path::Path,
    time::Duration,
};

use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    time::timeout,
};

use crate::{
    Hash256,
    network::{
        discovery::{
            DnsSeedResolver, acceptable_learned_address, is_self_address, normalize_socket_addr,
            publicly_routable,
        },
        identity::{IdentityAlgorithm, NetworkPublicKey},
        json::{JsonError, JsonLimits, JsonValue, parse_json_bounded},
    },
    platform_fs::replace_file,
};

pub const PEER_DIRECTORY_FORMAT_VERSION: u32 = 1;
pub const MAX_DIRECTORY_FUTURE_SKEW_SECS: u64 = 300;
const MAX_REDIRECTS: usize = 3;
const MAX_HTTP_HEADER_BYTES: usize = 16 * 1024;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PortablePeerEntry {
    pub endpoint: SocketAddr,
    pub last_verified_unix: u64,
    pub capabilities: Vec<String>,
    pub identity: Option<NetworkPublicKey>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PortablePeerDirectory {
    pub format_version: u32,
    pub network_id: String,
    pub genesis_hash: Option<Hash256>,
    pub generated_at_unix: u64,
    pub expires_at_unix: u64,
    pub peers: Vec<PortablePeerEntry>,
    pub provider_identity: Option<NetworkPublicKey>,
    pub provider_signature: Option<Vec<u8>>,
}

#[derive(Clone, Copy, Debug)]
pub struct DirectoryValidationPolicy<'a> {
    pub expected_network_id: &'a str,
    pub expected_genesis_hash: Option<&'a Hash256>,
    pub expected_pq_profile: Option<&'a Hash256>,
    pub max_bytes: usize,
    pub max_peers: usize,
    pub now_unix: u64,
    pub allow_private: bool,
    pub local_listener: SocketAddr,
}

#[derive(Debug)]
pub enum DirectoryError {
    Io(io::Error),
    TooLarge,
    Json(JsonError),
    InvalidSchema(String),
    WrongFormatVersion(u32),
    WrongNetwork { expected: String, found: String },
    WrongGenesis,
    Expired,
    InvalidTimestamps,
    TooManyPeers(usize),
    InvalidSignature,
    RemoteRejected(String),
}

impl fmt::Display for DirectoryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(e) => write!(f, "directory I/O error: {e}"),
            Self::TooLarge => f.write_str("peer directory exceeds configured maximum byte limit"),
            Self::Json(e) => write!(f, "peer directory JSON error: {e}"),
            Self::InvalidSchema(msg) => write!(f, "invalid peer directory schema: {msg}"),
            Self::WrongFormatVersion(v) => {
                write!(f, "unsupported peer directory format_version {v}")
            }
            Self::WrongNetwork { expected, found } => write!(
                f,
                "peer directory network mismatch: expected '{expected}', found '{found}'"
            ),
            Self::WrongGenesis => f.write_str("peer directory genesis hash mismatch"),
            Self::Expired => f.write_str("peer directory is expired"),
            Self::InvalidTimestamps => f.write_str("peer directory timestamps are invalid"),
            Self::TooManyPeers(n) => write!(f, "peer directory exceeds maximum peer count ({n})"),
            Self::InvalidSignature => f.write_str("peer directory provider signature is invalid"),
            Self::RemoteRejected(reason) => {
                write!(f, "remote directory request rejected: {reason}")
            }
        }
    }
}

impl std::error::Error for DirectoryError {}

impl From<io::Error> for DirectoryError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

impl From<JsonError> for DirectoryError {
    fn from(error: JsonError) -> Self {
        match error {
            JsonError::InputTooLarge => Self::TooLarge,
            other => Self::Json(other),
        }
    }
}

impl PortablePeerDirectory {
    pub fn encode_canonical_signing_payload(&self) -> Vec<u8> {
        let mut root = BTreeMap::new();
        root.insert(
            "format_version".to_owned(),
            JsonValue::Unsigned(u64::from(self.format_version)),
        );
        root.insert(
            "network_id".to_owned(),
            JsonValue::String(self.network_id.clone()),
        );
        if let Some(genesis) = &self.genesis_hash {
            root.insert(
                "genesis_hash".to_owned(),
                JsonValue::String(genesis.to_hex()),
            );
        }
        root.insert(
            "generated_at".to_owned(),
            JsonValue::String(format_rfc3339_utc(self.generated_at_unix)),
        );
        root.insert(
            "expires_at".to_owned(),
            JsonValue::String(format_rfc3339_utc(self.expires_at_unix)),
        );
        let peer_vals = self
            .peers
            .iter()
            .map(|p| {
                let mut m = BTreeMap::new();
                m.insert(
                    "endpoint".to_owned(),
                    JsonValue::String(p.endpoint.to_string()),
                );
                m.insert(
                    "last_verified".to_owned(),
                    JsonValue::String(format_rfc3339_utc(p.last_verified_unix)),
                );
                m.insert(
                    "capabilities".to_owned(),
                    JsonValue::Array(
                        p.capabilities
                            .iter()
                            .map(|c| JsonValue::String(c.clone()))
                            .collect(),
                    ),
                );
                if let Some(id) = &p.identity {
                    m.insert(
                        "identity_alg".to_owned(),
                        JsonValue::String(id.algorithm.as_str().to_owned()),
                    );
                    m.insert(
                        "identity_key".to_owned(),
                        JsonValue::String(crate::rpc::hex_encode(&id.bytes)),
                    );
                }
                JsonValue::Object(m)
            })
            .collect();
        root.insert("peers".to_owned(), JsonValue::Array(peer_vals));
        JsonValue::Object(root)
            .to_compact_string()
            .into_bytes()
    }

    pub fn to_json_string(&self) -> String {
        let mut root = BTreeMap::new();
        root.insert(
            "format_version".to_owned(),
            JsonValue::Unsigned(u64::from(self.format_version)),
        );
        root.insert(
            "network_id".to_owned(),
            JsonValue::String(self.network_id.clone()),
        );
        if let Some(genesis) = &self.genesis_hash {
            root.insert(
                "genesis_hash".to_owned(),
                JsonValue::String(genesis.to_hex()),
            );
        }
        root.insert(
            "generated_at".to_owned(),
            JsonValue::String(format_rfc3339_utc(self.generated_at_unix)),
        );
        root.insert(
            "expires_at".to_owned(),
            JsonValue::String(format_rfc3339_utc(self.expires_at_unix)),
        );
        let peer_vals = self
            .peers
            .iter()
            .map(|p| {
                let mut m = BTreeMap::new();
                m.insert(
                    "endpoint".to_owned(),
                    JsonValue::String(p.endpoint.to_string()),
                );
                m.insert(
                    "last_verified".to_owned(),
                    JsonValue::String(format_rfc3339_utc(p.last_verified_unix)),
                );
                m.insert(
                    "capabilities".to_owned(),
                    JsonValue::Array(
                        p.capabilities
                            .iter()
                            .map(|c| JsonValue::String(c.clone()))
                            .collect(),
                    ),
                );
                if let Some(id) = &p.identity {
                    m.insert(
                        "identity_alg".to_owned(),
                        JsonValue::String(id.algorithm.as_str().to_owned()),
                    );
                    m.insert(
                        "identity_key".to_owned(),
                        JsonValue::String(crate::rpc::hex_encode(&id.bytes)),
                    );
                }
                JsonValue::Object(m)
            })
            .collect();
        root.insert("peers".to_owned(), JsonValue::Array(peer_vals));
        if let (Some(pk), Some(sig)) = (&self.provider_identity, &self.provider_signature) {
            root.insert(
                "provider_alg".to_owned(),
                JsonValue::String(pk.algorithm.as_str().to_owned()),
            );
            root.insert(
                "provider_key".to_owned(),
                JsonValue::String(crate::rpc::hex_encode(&pk.bytes)),
            );
            root.insert(
                "provider_signature".to_owned(),
                JsonValue::String(crate::rpc::hex_encode(sig)),
            );
        }
        JsonValue::Object(root).to_pretty_string()
    }

    pub fn write_atomic(&self, path: &Path) -> Result<(), DirectoryError> {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }
        let body = self.to_json_string();
        let tmp = path.with_extension(format!("tmp-{}", std::process::id()));
        {
            let mut file = fs::File::create(&tmp)?;
            io::Write::write_all(&mut file, body.as_bytes())?;
            file.sync_all()?;
        }
        replace_file(&tmp, path)?;
        Ok(())
    }

    pub fn load_file(
        path: &Path,
        policy: DirectoryValidationPolicy<'_>,
    ) -> Result<Self, DirectoryError> {
        use std::io::Read;
        let file = fs::File::open(path)?;
        if file.metadata()?.len() > policy.max_bytes as u64 { return Err(DirectoryError::TooLarge); }
        let mut bytes = Vec::new();
        file.take(policy.max_bytes as u64 + 1).read_to_end(&mut bytes)?;
        if bytes.len() > policy.max_bytes { return Err(DirectoryError::TooLarge); }
        Self::parse_and_validate(&bytes, policy)
    }

    pub fn parse_and_validate(
        bytes: &[u8],
        policy: DirectoryValidationPolicy<'_>,
    ) -> Result<Self, DirectoryError> {
        if bytes.len() > policy.max_bytes {
            return Err(DirectoryError::TooLarge);
        }
        let val = parse_json_bounded(
            bytes,
            JsonLimits {
                max_bytes: policy.max_bytes,
                max_depth: 12,
                max_string_bytes: 8192,
                max_collection_items: policy.max_peers.saturating_mul(4).max(64),
            },
        )?;
        let obj = val
            .as_object()
            .ok_or_else(|| DirectoryError::InvalidSchema("root must be JSON object".to_owned()))?;

        let format_version = obj
            .get("format_version")
            .and_then(JsonValue::as_u64)
            .and_then(|v| u32::try_from(v).ok())
            .ok_or_else(|| {
                DirectoryError::InvalidSchema("missing or invalid format_version".to_owned())
            })?;
        if format_version != PEER_DIRECTORY_FORMAT_VERSION {
            return Err(DirectoryError::WrongFormatVersion(format_version));
        }

        let network_id = obj
            .get("network_id")
            .and_then(JsonValue::as_str)
            .ok_or_else(|| DirectoryError::InvalidSchema("missing network_id".to_owned()))?
            .to_owned();
        if network_id != policy.expected_network_id {
            return Err(DirectoryError::WrongNetwork {
                expected: policy.expected_network_id.to_owned(),
                found: network_id,
            });
        }

        let genesis_hash = match obj.get("genesis_hash") {
            None | Some(JsonValue::Null) => None,
            Some(v) => {
                let hex = v.as_str().ok_or_else(|| {
                    DirectoryError::InvalidSchema("genesis_hash must be hex string".to_owned())
                })?;
                let parsed = Hash256::from_hex(hex).map_err(|_| DirectoryError::WrongGenesis)?;
                if let Some(expected) = policy.expected_genesis_hash
                    && &parsed != expected
                {
                    return Err(DirectoryError::WrongGenesis);
                }
                Some(parsed)
            }
        };

        if policy.expected_genesis_hash.is_some() && genesis_hash.is_none() {
            return Err(DirectoryError::WrongGenesis);
        }

        let generated_at_unix = obj
            .get("generated_at")
            .and_then(JsonValue::as_str)
            .ok_or_else(|| DirectoryError::InvalidSchema("missing generated_at".to_owned()))
            .and_then(parse_rfc3339_utc)?;
        let expires_at_unix = obj
            .get("expires_at")
            .and_then(JsonValue::as_str)
            .ok_or_else(|| DirectoryError::InvalidSchema("missing expires_at".to_owned()))
            .and_then(parse_rfc3339_utc)?;

        if expires_at_unix <= generated_at_unix
            || generated_at_unix > policy.now_unix.saturating_add(MAX_DIRECTORY_FUTURE_SKEW_SECS)
        {
            return Err(DirectoryError::InvalidTimestamps);
        }
        if expires_at_unix <= policy.now_unix {
            return Err(DirectoryError::Expired);
        }

        let raw_peers = obj
            .get("peers")
            .and_then(JsonValue::as_array)
            .ok_or_else(|| DirectoryError::InvalidSchema("missing peers array".to_owned()))?;
        if raw_peers.len() > policy.max_peers {
            return Err(DirectoryError::TooManyPeers(raw_peers.len()));
        }

        let mut seen = BTreeSet::new();
        let mut peers = Vec::with_capacity(raw_peers.len());
        let mut raw_peers_preserved = Vec::with_capacity(raw_peers.len());
        for item in raw_peers {
            let entry = item.as_object().ok_or_else(|| {
                DirectoryError::InvalidSchema("peer element must be JSON object".to_owned())
            })?;
            let endpoint_str = entry
                .get("endpoint")
                .and_then(JsonValue::as_str)
                .ok_or_else(|| {
                    DirectoryError::InvalidSchema("peer missing endpoint".to_owned())
                })?;
            let parsed_endpoint = endpoint_str
                .parse::<SocketAddr>()
                .map(normalize_socket_addr)
                .map_err(|_| {
                    DirectoryError::InvalidSchema(format!("invalid peer endpoint '{endpoint_str}'"))
                })?;
            let last_verified_unix = match entry.get("last_verified") {
                Some(JsonValue::String(s)) => parse_rfc3339_utc(s)?,
                Some(_) => {
                    return Err(DirectoryError::InvalidSchema(
                        "last_verified must be UTC timestamp string".to_owned(),
                    ));
                }
                None => generated_at_unix,
            };
            let caps = match entry.get("capabilities") {
                Some(JsonValue::Array(arr)) => {
                    if arr.len() > 16 {
                        return Err(DirectoryError::InvalidSchema(
                            "too many capability strings".to_owned(),
                        ));
                    }
                    let mut out = Vec::with_capacity(arr.len());
                    for c in arr {
                        let s = c.as_str().ok_or_else(|| {
                            DirectoryError::InvalidSchema(
                                "capability must be string".to_owned(),
                            )
                        })?;
                        if s.len() > 64 {
                            return Err(DirectoryError::InvalidSchema(
                                "capability name too long".to_owned(),
                            ));
                        }
                        out.push(s.to_owned());
                    }
                    out
                }
                Some(_) => {
                    return Err(DirectoryError::InvalidSchema(
                        "capabilities must be an array".to_owned(),
                    ));
                }
                None => Vec::new(),
            };
            let identity = parse_optional_identity(entry)?;
            let parsed = PortablePeerEntry {
                endpoint: parsed_endpoint,
                last_verified_unix: last_verified_unix.min(policy.now_unix),
                capabilities: caps.clone(),
                identity: identity.clone(),
            };
            raw_peers_preserved.push(PortablePeerEntry {
                endpoint: parsed_endpoint,
                last_verified_unix,
                capabilities: caps,
                identity,
            });
            if acceptable_learned_address(parsed_endpoint, policy.allow_private)
                && !is_self_address(parsed_endpoint, policy.local_listener)
                && seen.insert(parsed_endpoint)
            {
                peers.push(parsed);
            }
        }

        let (provider_identity, provider_signature) =
            parse_and_verify_provider_signature(obj, &network_id, genesis_hash.as_ref(), generated_at_unix, expires_at_unix, &raw_peers_preserved, policy.expected_genesis_hash, policy.expected_pq_profile)?;

        Ok(Self {
            format_version,
            network_id,
            genesis_hash,
            generated_at_unix,
            expires_at_unix,
            peers,
            provider_identity,
            provider_signature,
        })
    }
}

fn parse_optional_identity(
    entry: &BTreeMap<String, JsonValue>,
) -> Result<Option<NetworkPublicKey>, DirectoryError> {
    match (entry.get("identity_alg"), entry.get("identity_key")) {
        (None, None) => Ok(None),
        (Some(alg), Some(key)) => {
            let alg = parse_alg_str(alg.as_str().ok_or_else(|| {
                DirectoryError::InvalidSchema("identity_alg must be string".to_owned())
            })?)?;
            let hex = key.as_str().ok_or_else(|| {
                DirectoryError::InvalidSchema("identity_key must be hex".to_owned())
            })?;
            let bytes = crate::rpc::hex_decode(hex)
                .map_err(|_| DirectoryError::InvalidSchema("invalid identity_key hex".to_owned()))?;
            let pk = NetworkPublicKey::from_bytes(alg, bytes)
                .map_err(|_| DirectoryError::InvalidSchema("invalid identity_key".to_owned()))?;
            Ok(Some(pk))
        }
        _ => Err(DirectoryError::InvalidSchema(
            "identity_alg and identity_key must appear together".to_owned(),
        )),
    }
}

fn parse_and_verify_provider_signature(
    obj: &BTreeMap<String, JsonValue>,
    network_id: &str,
    genesis_hash: Option<&Hash256>,
    generated_at_unix: u64,
    expires_at_unix: u64,
    raw_peers: &[PortablePeerEntry],
    expected_genesis_hash: Option<&Hash256>,
    expected_pq_profile: Option<&Hash256>,
) -> Result<(Option<NetworkPublicKey>, Option<Vec<u8>>), DirectoryError> {
    match (
        obj.get("provider_alg"),
        obj.get("provider_key"),
        obj.get("provider_signature"),
    ) {
        (None, None, None) => Ok((None, None)),
        (Some(alg_v), Some(key_v), Some(sig_v)) => {
            let alg = parse_alg_str(alg_v.as_str().ok_or(DirectoryError::InvalidSignature)?)?;
            let key_bytes = crate::rpc::hex_decode(
                key_v.as_str().ok_or(DirectoryError::InvalidSignature)?,
            )
            .map_err(|_| DirectoryError::InvalidSignature)?;
            let pk = NetworkPublicKey::from_bytes(alg, key_bytes)
                .map_err(|_| DirectoryError::InvalidSignature)?;
            let sig = crate::rpc::hex_decode(
                sig_v.as_str().ok_or(DirectoryError::InvalidSignature)?,
            )
            .map_err(|_| DirectoryError::InvalidSignature)?;
            let unsigned = PortablePeerDirectory {
                format_version: PEER_DIRECTORY_FORMAT_VERSION,
                network_id: network_id.to_owned(),
                genesis_hash: genesis_hash.cloned(),
                generated_at_unix,
                expires_at_unix,
                peers: raw_peers.to_vec(),
                provider_identity: None,
                provider_signature: None,
            };
            let signing_genesis = genesis_hash
                .or(expected_genesis_hash)
                .copied()
                .unwrap_or(Hash256::ZERO);
            pk.verify_discovery_payload(
                network_id,
                &signing_genesis,
                expected_pq_profile,
                &unsigned.encode_canonical_signing_payload(),
                &sig,
            )
            .map_err(|_| DirectoryError::InvalidSignature)?;
            Ok((Some(pk), Some(sig)))
        }
        _ => Err(DirectoryError::InvalidSignature),
    }
}

fn parse_alg_str(s: &str) -> Result<IdentityAlgorithm, DirectoryError> {
    match s {
        "secp256k1" => Ok(IdentityAlgorithm::Secp256k1),
        "ml-dsa-65" => Ok(IdentityAlgorithm::MlDsa65),
        _ => Err(DirectoryError::InvalidSchema(format!(
            "unsupported identity algorithm '{s}'"
        ))),
    }
}

/// Fetches a portable directory over HTTP/1.1 with strict SSRF, metadata-IP,
/// redirect, timeout, and response-size protections. Never executes fetched bytes.
pub async fn fetch_remote_directory(
    url: &str,
    resolver: &DnsSeedResolver,
    max_bytes: usize,
    request_timeout: Duration,
    allow_private_for_test: bool,
) -> Result<Vec<u8>, DirectoryError> {
    let mut current_url = url.to_owned();
    for _hop in 0..=MAX_REDIRECTS {
        let parsed = parse_http_url(&current_url)?;
        if parsed.is_https {
            return Err(DirectoryError::RemoteRejected(
                "https:// remote directory requires external TLS trust configuration; use http:// with optional provider signature or local directory import".to_owned(),
            ));
        }
        if !allow_private_for_test && is_blocked_hostname(&parsed.host) {
            return Err(DirectoryError::RemoteRejected(format!(
                "blocked internal/metadata host '{}'",
                parsed.host
            )));
        }
        let target_ip = resolve_safe_ip(
            &parsed.host,
            parsed.port,
            resolver,
            request_timeout,
            allow_private_for_test,
        )
        .await?;
        let sock = SocketAddr::new(target_ip, parsed.port);
        let response = fetch_http_once(sock, &parsed, max_bytes, request_timeout).await?;
        match response {
            HttpOutcome::Body(bytes) => return Ok(bytes),
            HttpOutcome::Redirect(location) => {
                if location.starts_with('/') {
                    current_url = format!("http://{}:{}{}", parsed.host, parsed.port, location);
                } else {
                    current_url = location;
                }
            }
        }
    }
    Err(DirectoryError::RemoteRejected(
        "exceeded maximum HTTP redirect count".to_owned(),
    ))
}

struct ParsedHttpUrl {
    is_https: bool,
    host: String,
    port: u16,
    path_and_query: String,
}

fn parse_http_url(raw: &str) -> Result<ParsedHttpUrl, DirectoryError> {
    let raw = raw.trim();
    if raw.len() > 2048 || raw.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(DirectoryError::RemoteRejected("invalid URL".to_owned()));
    }
    let (is_https, rest) = if let Some(r) = raw.strip_prefix("http://") {
        (false, r)
    } else if let Some(r) = raw.strip_prefix("https://") {
        (true, r)
    } else {
        return Err(DirectoryError::RemoteRejected(
            "only http:// (or explicit TLS https://) URLs are permitted".to_owned(),
        ));
    };
    let (authority, path_and_query) = match rest.split_once('/') {
        Some((a, p)) => (a, format!("/{p}")),
        None => (rest, "/".to_owned()),
    };
    let path_and_query = path_and_query
        .split('#')
        .next()
        .unwrap_or("/")
        .to_owned();
    if authority.is_empty() || authority.contains('@') {
        return Err(DirectoryError::RemoteRejected(
            "URL authority missing or contains forbidden credentials".to_owned(),
        ));
    }
    let default_port = if is_https { 443 } else { 80 };
    let (host, port) = if let Some(rest) = authority.strip_prefix('[') {
        let (h, after) = rest
            .split_once(']')
            .ok_or_else(|| DirectoryError::RemoteRejected("malformed IPv6 host".to_owned()))?;
        let p = if after.is_empty() {
            default_port
        } else {
            after
                .strip_prefix(':')
                .and_then(|s| s.parse::<u16>().ok())
                .ok_or_else(|| DirectoryError::RemoteRejected("malformed URL port".to_owned()))?
        };
        (h.to_owned(), p)
    } else if let Some((h, p_str)) = authority.rsplit_once(':') {
        let p = p_str
            .parse::<u16>()
            .map_err(|_| DirectoryError::RemoteRejected("malformed URL port".to_owned()))?;
        (h.to_owned(), p)
    } else {
        (authority.to_owned(), default_port)
    };
    if host.is_empty() || port == 0 {
        return Err(DirectoryError::RemoteRejected(
            "URL host or port invalid".to_owned(),
        ));
    }
    Ok(ParsedHttpUrl {
        is_https,
        host,
        port,
        path_and_query,
    })
}

fn is_blocked_hostname(host: &str) -> bool {
    let lower = host.trim_end_matches('.').to_ascii_lowercase();
    lower == "localhost"
        || lower.ends_with(".localhost")
        || lower.ends_with(".local")
        || lower.ends_with(".internal")
        || lower == "metadata"
        || lower == "metadata.google.internal"
}

fn is_safe_remote_ip(ip: IpAddr, allow_private_for_test: bool) -> bool {
    if allow_private_for_test {
        return !ip.is_unspecified() && !ip.is_multicast();
    }
    publicly_routable(ip)
}

async fn resolve_safe_ip(
    host: &str,
    port: u16,
    resolver: &DnsSeedResolver,
    lookup_timeout: Duration,
    allow_private_for_test: bool,
) -> Result<IpAddr, DirectoryError> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        if !is_safe_remote_ip(ip, allow_private_for_test) {
            return Err(DirectoryError::RemoteRejected(format!(
                "refused unsafe remote IP {ip}"
            )));
        }
        return Ok(ip);
    }
    // Use the injected resolver boundary so tests cannot accidentally touch external DNS.
    let addrs = resolver
        .resolve(
            host,
            port,
            8,
            lookup_timeout,
            allow_private_for_test,
            "0.0.0.0:0".parse().unwrap(),
        )
        .await
        .map_err(|_| DirectoryError::RemoteRejected("DNS lookup failed".to_owned()))?;
    for addr in addrs {
        if is_safe_remote_ip(addr.ip(), allow_private_for_test) {
            return Ok(addr.ip());
        }
    }
    Err(DirectoryError::RemoteRejected(
        "no safe globally routable IP resolved for remote provider".to_owned(),
    ))
}

enum HttpOutcome {
    Body(Vec<u8>),
    Redirect(String),
}

async fn fetch_http_once(
    addr: SocketAddr,
    url: &ParsedHttpUrl,
    max_bytes: usize,
    request_timeout: Duration,
) -> Result<HttpOutcome, DirectoryError> {
    let outcome = timeout(request_timeout, async move {
        let mut stream = TcpStream::connect(addr).await?;
        let host_header = if url.host.contains(':') {
            format!("[{}]:{}", url.host, url.port)
        } else if url.port == 80 {
            url.host.clone()
        } else {
            format!("{}:{}", url.host, url.port)
        };
        let req = format!(
            "GET {} HTTP/1.1\r\nHost: {host_header}\r\nUser-Agent: gensye-atlas/0.5\r\nAccept: application/json\r\nConnection: close\r\n\r\n",
            url.path_and_query
        );
        stream.write_all(req.as_bytes()).await?;
        stream.flush().await?;

        let mut buf = Vec::with_capacity(4096);
        let mut header_end = None;
        let mut chunk = [0_u8; 4096];
        while header_end.is_none() {
            let n = stream.read(&mut chunk).await?;
            if n == 0 {
                break;
            }
            buf.extend_from_slice(&chunk[..n]);
            if buf.len() > MAX_HTTP_HEADER_BYTES + max_bytes {
                return Err(DirectoryError::TooLarge);
            }
            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                header_end = Some(pos);
            } else if buf.len() > MAX_HTTP_HEADER_BYTES {
                return Err(DirectoryError::RemoteRejected(
                    "HTTP response headers too large".to_owned(),
                ));
            }
        }
        let header_pos = header_end.ok_or_else(|| {
            DirectoryError::RemoteRejected("incomplete HTTP response headers".to_owned())
        })?;
        if header_pos > MAX_HTTP_HEADER_BYTES { return Err(DirectoryError::RemoteRejected("HTTP response headers too large".to_owned())); }
        let header_text = std::str::from_utf8(&buf[..header_pos]).map_err(|_| {
            DirectoryError::RemoteRejected("HTTP headers not UTF-8".to_owned())
        })?;
        let mut lines = header_text.split("\r\n");
        let status_line = lines.next().unwrap_or("");
        let status_code = status_line
            .split_ascii_whitespace()
            .nth(1)
            .and_then(|s| s.parse::<u16>().ok())
            .ok_or_else(|| {
                DirectoryError::RemoteRejected("malformed HTTP status line".to_owned())
            })?;

        let mut content_length: Option<usize> = None;
        let mut chunked = false;
        let mut location: Option<String> = None;
        for line in lines {
            if let Some((name, val)) = line.split_once(':') {
                let name = name.trim().to_ascii_lowercase();
                let val = val.trim();
                match name.as_str() {
                    "content-length" => {
                        content_length = Some(val.parse::<usize>().map_err(|_| {
                            DirectoryError::RemoteRejected("invalid Content-Length".to_owned())
                        })?);
                    }
                    "transfer-encoding" if val.to_ascii_lowercase().contains("chunked") => {
                        chunked = true;
                    }
                    "location" => location = Some(val.to_owned()),
                    _ => {}
                }
            }
        }
        if matches!(status_code, 301 | 302 | 303 | 307 | 308) {
            let loc = location.ok_or_else(|| {
                DirectoryError::RemoteRejected("HTTP redirect missing Location".to_owned())
            })?;
            return Ok(HttpOutcome::Redirect(loc));
        }
        if status_code != 200 {
            return Err(DirectoryError::RemoteRejected(format!(
                "HTTP status {status_code}"
            )));
        }
        if let Some(len) = content_length
            && len > max_bytes
        {
            return Err(DirectoryError::TooLarge);
        }

        let mut body = buf[header_pos + 4..].to_vec();
        if body.len() > max_bytes.saturating_add(64) && !chunked {
            return Err(DirectoryError::TooLarge);
        }
        while body.len() <= max_bytes.saturating_add(if chunked { 65_536 } else { 0 }) {
            if let Some(len) = content_length
                && !chunked
                && body.len() >= len
            {
                body.truncate(len);
                break;
            }
            let n = stream.read(&mut chunk).await?;
            if n == 0 {
                break;
            }
            body.extend_from_slice(&chunk[..n]);
            if !chunked && body.len() > max_bytes {
                return Err(DirectoryError::TooLarge);
            }
        }
        if !chunked && content_length.is_some_and(|len| body.len() < len) { return Err(DirectoryError::RemoteRejected("HTTP response ended before Content-Length".to_owned())); }
        if chunked {
            body = decode_chunked_bounded(&body, max_bytes)?;
        }
        if body.len() > max_bytes {
            return Err(DirectoryError::TooLarge);
        }
        Ok(HttpOutcome::Body(body))
    })
    .await
    .map_err(|_| DirectoryError::RemoteRejected("HTTP request timed out".to_owned()))?;
    outcome
}

fn decode_chunked_bounded(raw: &[u8], max_bytes: usize) -> Result<Vec<u8>, DirectoryError> {
    let mut out = Vec::new();
    let mut pos = 0_usize;
    loop {
        let Some(rel_crlf) = raw[pos..].windows(2).position(|w| w == b"\r\n") else {
            return Err(DirectoryError::RemoteRejected("truncated HTTP chunk".to_owned()));
        };
        let size_line = std::str::from_utf8(&raw[pos..pos + rel_crlf])
            .map_err(|_| DirectoryError::RemoteRejected("invalid chunk header".to_owned()))?
            .split(';')
            .next()
            .unwrap_or("")
            .trim();
        let chunk_len = usize::from_str_radix(size_line, 16)
            .map_err(|_| DirectoryError::RemoteRejected("invalid chunk length".to_owned()))?;
        pos += rel_crlf + 2;
        if chunk_len == 0 {
            return Ok(out);
        }
        if out.len().saturating_add(chunk_len) > max_bytes {
            return Err(DirectoryError::TooLarge);
        }
        let end = pos
            .checked_add(chunk_len)
            .ok_or(DirectoryError::TooLarge)?;
        if end + 2 > raw.len() || &raw[end..end + 2] != b"\r\n" {
            return Err(DirectoryError::RemoteRejected(
                "malformed HTTP chunk terminator".to_owned(),
            ));
        }
        out.extend_from_slice(&raw[pos..end]);
        pos = end + 2;
    }
}

/// Formats Unix seconds as ISO-8601 / RFC-3339 UTC (`YYYY-MM-DDTHH:MM:SSZ`).
pub fn format_rfc3339_utc(unix_secs: u64) -> String {
    let days = (unix_secs / 86_400) as i64;
    let secs_of_day = unix_secs % 86_400;
    let hour = secs_of_day / 3_600;
    let minute = (secs_of_day % 3_600) / 60;
    let second = secs_of_day % 60;
    let (year, month, day) = civil_from_days(days);
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
}

/// Parses RFC-3339 UTC timestamp (`YYYY-MM-DDTHH:MM:SSZ` or `+00:00`).
pub fn parse_rfc3339_utc(text: &str) -> Result<u64, DirectoryError> {
    let body = text
        .strip_suffix('Z')
        .or_else(|| text.strip_suffix("+00:00"))
        .ok_or(DirectoryError::InvalidTimestamps)?;
    if body.len() != 19 || &body[4..5] != "-" || &body[7..8] != "-" || &body[10..11] != "T"
        || &body[13..14] != ":" || &body[16..17] != ":"
    {
        return Err(DirectoryError::InvalidTimestamps);
    }
    let year: i64 = body[0..4]
        .parse()
        .map_err(|_| DirectoryError::InvalidTimestamps)?;
    let month: u32 = body[5..7]
        .parse()
        .map_err(|_| DirectoryError::InvalidTimestamps)?;
    let day: u32 = body[8..10]
        .parse()
        .map_err(|_| DirectoryError::InvalidTimestamps)?;
    let hour: u64 = body[11..13]
        .parse()
        .map_err(|_| DirectoryError::InvalidTimestamps)?;
    let minute: u64 = body[14..16]
        .parse()
        .map_err(|_| DirectoryError::InvalidTimestamps)?;
    let second: u64 = body[17..19]
        .parse()
        .map_err(|_| DirectoryError::InvalidTimestamps)?;
    if year < 1970 || !(1..=12).contains(&month) || hour >= 24 || minute >= 60 || second >= 60 {
        return Err(DirectoryError::InvalidTimestamps);
    }
    let max_day = days_in_month(year, month);
    if day == 0 || day > max_day {
        return Err(DirectoryError::InvalidTimestamps);
    }
    let days = days_from_civil(year, month, day);
    if days < 0 {
        return Err(DirectoryError::InvalidTimestamps);
    }
    Ok((days as u64) * 86_400 + hour * 3_600 + minute * 60 + second)
}

fn is_leap_year(y: i64) -> bool {
    (y % 4 == 0 && y % 100 != 0) || (y % 400 == 0)
}

fn days_in_month(y: i64, m: u32) -> u32 {
    match m {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => if is_leap_year(y) { 29 } else { 28 },
        _ => 0,
    }
}

// Howard Hinnant's civil-date algorithms (public domain).
fn days_from_civil(mut y: i64, m: u32, d: u32) -> i64 {
    let m = m as i64;
    let d = d as i64;
    y -= if m <= 2 { 1 } else { 0 };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let mut y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = (mp + if mp < 10 { 3 } else { -9 }) as u32;
    if m <= 2 {
        y += 1;
    }
    (y, m, d)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{NetworkParams, network::identity::NetworkIdentityKey};

    #[test]
    fn timestamps_round_trip_and_reject_invalid_dates() {
        for ts in [0, 1_796_554_481, 1_767_225_600, 1_893_456_000] {
            let formatted = format_rfc3339_utc(ts);
            assert_eq!(parse_rfc3339_utc(&formatted).unwrap(), ts);
        }
        assert!(parse_rfc3339_utc("2026-02-29T00:00:00Z").is_err());
        assert!(parse_rfc3339_utc("2024-02-29T23:59:59Z").is_ok());
        assert!(parse_rfc3339_utc("2026-13-01T00:00:00Z").is_err());
    }

    #[test]
    fn directory_validates_network_size_expiry_and_optional_provider_signature() {
        let params = NetworkParams::mainnet_candidate();
        let genesis = crate::chain::deterministic_genesis(&params).hash();
        let prof = params.post_quantum_consensus_profile();
        let now = 1_796_554_481;
        let mut dir = PortablePeerDirectory {
            format_version: 1,
            network_id: params.network_id.to_owned(),
            genesis_hash: Some(genesis),
            generated_at_unix: now - 60,
            expires_at_unix: now + 3_600,
            peers: vec![
                PortablePeerEntry {
                    endpoint: "11.12.13.10:8336".parse().unwrap(),
                    last_verified_unix: now - 30,
                    capabilities: vec!["network".to_owned(), "dht-v1".to_owned()],
                    identity: None,
                },
                // Private IP must be filtered out for MAINNET without crashing valid public entries.
                PortablePeerEntry {
                    endpoint: "10.0.0.1:8336".parse().unwrap(),
                    last_verified_unix: now - 30,
                    capabilities: vec![],
                    identity: None,
                },
            ],
            provider_identity: None,
            provider_signature: None,
        };
        let key = NetworkIdentityKey::generate(IdentityAlgorithm::Secp256k1).unwrap();
        let payload = dir.encode_canonical_signing_payload();
        let sig = key
            .sign_discovery_payload(params.network_id, &genesis, prof.as_ref(), &payload)
            .unwrap();
        dir.provider_identity = Some(key.public_key());
        dir.provider_signature = Some(sig);

        let json = dir.to_json_string();
        let policy = DirectoryValidationPolicy {
            expected_network_id: params.network_id,
            expected_genesis_hash: Some(&genesis),
            expected_pq_profile: prof.as_ref(),
            max_bytes: 1024 * 1024,
            max_peers: 2048,
            now_unix: now,
            allow_private: false,
            local_listener: "0.0.0.0:8336".parse().unwrap(),
        };
        let loaded = PortablePeerDirectory::parse_and_validate(json.as_bytes(), policy).unwrap();
        assert_eq!(loaded.peers.len(), 1);
        assert_eq!(
            loaded.peers[0].endpoint,
            "11.12.13.10:8336".parse().unwrap()
        );

        let wrong_net = PortablePeerDirectory::parse_and_validate(
            json.as_bytes(),
            DirectoryValidationPolicy {
                expected_network_id: "gensye-devnet-v0.1",
                ..policy
            },
        );
        assert!(matches!(wrong_net, Err(DirectoryError::WrongNetwork { .. })));

        let expired = PortablePeerDirectory::parse_and_validate(
            json.as_bytes(),
            DirectoryValidationPolicy {
                now_unix: now + 4_000,
                ..policy
            },
        );
        assert!(matches!(expired, Err(DirectoryError::Expired)));
    }

    #[test]
    fn remote_url_rejects_metadata_and_private_ips() {
        assert!(parse_http_url("http://user:pass@example.com/peers.json").is_err());
        assert!(parse_http_url("file:///etc/passwd").is_err());
        assert!(is_blocked_hostname("metadata.google.internal"));
        assert!(!is_safe_remote_ip("169.254.169.254".parse().unwrap(), false));
        assert!(!is_safe_remote_ip("127.0.0.1".parse().unwrap(), false));
        assert!(!is_safe_remote_ip("10.1.2.3".parse().unwrap(), false));
        assert!(!is_safe_remote_ip("203.0.113.5".parse().unwrap(), false));
        assert!(is_safe_remote_ip("11.12.13.5".parse().unwrap(), false));
    }
}
