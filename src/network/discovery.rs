//! Bounded peer discovery and address-book state.
//!
//! This module is deliberately independent of consensus state. Nothing here is
//! hashed into a block, transaction, fork-choice score, or wallet format. A
//! corrupted or malicious peer database can at most change which network
//! addresses this node tries to dial; it can never make an invalid block valid.
//!
//! The address book contains only *learned* addresses. Operator-configured
//! peers live in the connection manager and are never evicted or expired by
//! remote input.

use core::fmt;
use std::{
    collections::BTreeMap,
    fs,
    future::Future,
    io::{self, Read, Write},
    net::{IpAddr, Ipv4Addr, SocketAddr},
    path::Path,
    pin::Pin,
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use crate::{Hash256, hash::double_sha256, platform_fs::replace_file};

/// Service bit for ordinary chain relay. Every existing node advertises it.
pub const SERVICE_NETWORK: u64 = 1;
/// Capability bit for the version-1 address-relay extension.
///
/// An old protocol-version-1 node advertises only [`SERVICE_NETWORK`], so this
/// implementation never sends `addr` frames to it. That keeps old nodes safe:
/// they never receive a message type they do not understand.
pub const SERVICE_ADDR_RELAY_V1: u64 = 1 << 1;
/// Capability bit for the request/response form of peer-address exchange.
///
/// This is deliberately separate from [`SERVICE_ADDR_RELAY_V1`]. Nodes that
/// only implement the earlier one-way relay extension therefore never receive
/// a `getaddr` frame they cannot decode.
pub const SERVICE_ADDR_EXCHANGE_V2: u64 = 1 << 2;

/// File name of the durable peer database inside an operator data directory.
pub const PEER_BOOK_FILE: &str = "peers.dat";
const PEER_BOOK_HEADER: &str = "gensye-peerbook-v1";
/// Hard ceiling on the file this process will read back. Corrupt or hostile
/// input cannot make startup allocate unbounded memory.
pub const MAX_PEER_BOOK_FILE_BYTES: usize = 4 * 1024 * 1024;

/// Injectable DNS lookup boundary. A seed is only an address hint: callers
/// still apply local address policy, outbound limits, and the ordinary P2P
/// handshake before accepting a peer.
pub trait DnsResolver: Send + Sync {
    fn lookup(
        &self,
        host: String,
    ) -> Pin<Box<dyn Future<Output = io::Result<Vec<IpAddr>>> + Send + '_>>;
}

/// The production resolver. Tests can replace this with a deterministic
/// resolver through `start_node_with_dns_seed_resolver`.
#[derive(Default)]
pub struct SystemDnsResolver;

impl DnsResolver for SystemDnsResolver {
    fn lookup(
        &self,
        host: String,
    ) -> Pin<Box<dyn Future<Output = io::Result<Vec<IpAddr>>> + Send + '_>> {
        Box::pin(async move {
            let addresses = tokio::net::lookup_host((host.as_str(), 0)).await?;
            Ok(addresses.map(|address| address.ip()).collect())
        })
    }
}

/// Shared DNS resolver handle used by the node runtime and deterministic
/// qualification tests.
#[derive(Clone)]
pub struct DnsSeedResolver(Arc<dyn DnsResolver>);

impl DnsSeedResolver {
    pub fn system() -> Self {
        Self(Arc::new(SystemDnsResolver))
    }

    pub fn new(resolver: Arc<dyn DnsResolver>) -> Self {
        Self(resolver)
    }

    pub async fn resolve(
        &self,
        host: &str,
        port: u16,
        maximum: usize,
        timeout: Duration,
        allow_private: bool,
        local_listener: SocketAddr,
    ) -> Result<Vec<SocketAddr>, DnsSeedError> {
        if maximum == 0 || port == 0 {
            return Ok(Vec::new());
        }
        let response = tokio::time::timeout(timeout, self.0.lookup(host.to_owned()))
            .await
            .map_err(|_| DnsSeedError::TimedOut)?
            .map_err(|_| DnsSeedError::Unavailable)?;
        let mut candidates = response
            .into_iter()
            // The configured seed port, rather than a resolver-supplied port,
            // defines this network's endpoint identity.
            .map(|ip| normalize_socket_addr(SocketAddr::new(ip, port)))
            .filter(|address| {
                acceptable_learned_address(*address, allow_private)
                    && !is_self_address(*address, local_listener)
            })
            .collect::<Vec<_>>();
        candidates.sort();
        candidates.dedup();
        // Keep a single poisoned source from filling every immediate dial slot
        // from one network group when other IPv4/IPv6 groups are available.
        // The deterministic seed makes resolver tests reproducible.
        let selection_seed = host.bytes().fold(u64::from(port), |seed, byte| {
            seed.wrapping_mul(0x100_0000_01b3)
                .wrapping_add(u64::from(byte))
        });
        Ok(select_diverse(
            candidates,
            maximum,
            selection_seed,
            allow_private,
        ))
    }
}

impl Default for DnsSeedResolver {
    fn default() -> Self {
        Self::system()
    }
}

impl fmt::Debug for DnsSeedResolver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("DnsSeedResolver(..)")
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DnsSeedError {
    Unavailable,
    TimedOut,
}

/// Source of one address-book record. Only relayed/persisted addresses are
/// subject to expiry and eviction; explicit operator peers are managed outside
/// the book.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AddressSource {
    Relay,
    /// Candidate returned by an operator-configured DNS seed. It remains an
    /// untrusted address hint and receives no different dial or handshake
    /// privileges from relayed/persisted candidates.
    DnsSeed,
    Persisted,
    /// A directly observed inbound listen address announced by a peer.
    SelfAnnounced,
}

impl AddressSource {
    fn as_str(self) -> &'static str {
        match self {
            Self::Relay => "relay",
            Self::DnsSeed => "dns",
            Self::Persisted => "persisted",
            Self::SelfAnnounced => "self",
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct KnownPeer {
    pub address: SocketAddr,
    pub last_seen_unix: u64,
    pub last_attempt_unix: u64,
    pub last_success_unix: u64,
    pub failures: u32,
    pub source: AddressSource,
}

impl KnownPeer {
    /// Consecutive failure backoff. The manager also shuffles candidates, so
    /// two nodes do not synchronize their retries.
    pub fn retry_delay(&self) -> Duration {
        let exponent = self.failures.min(8);
        let seconds = 1_u64.checked_shl(exponent).unwrap_or(256).min(300);
        Duration::from_secs(seconds)
    }

    pub fn retry_ready(&self, now_unix: u64) -> bool {
        now_unix
            >= self
                .last_attempt_unix
                .saturating_add(self.retry_delay().as_secs())
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum InsertOutcome {
    Added,
    Updated,
    RejectedDuplicateGroup,
    RejectedFull,
    RejectedInvalid,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PeerBookError {
    Io,
    MissingHeader,
    Corrupt(&'static str),
}

impl fmt::Display for PeerBookError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io => f.write_str("peer database I/O failed"),
            Self::MissingHeader => f.write_str("peer database header is missing"),
            Self::Corrupt(reason) => write!(f, "peer database is corrupt: {reason}"),
        }
    }
}

impl std::error::Error for PeerBookError {}

impl From<io::Error> for PeerBookError {
    fn from(_: io::Error) -> Self {
        Self::Io
    }
}

/// A bounded, network-specific address book.
#[derive(Clone, Debug)]
pub struct AddressBook {
    entries: BTreeMap<SocketAddr, KnownPeer>,
    maximum: usize,
    maximum_per_group: usize,
    ttl: Duration,
    dirty: bool,
}

impl AddressBook {
    pub fn new(maximum: usize, maximum_per_group: usize, ttl: Duration) -> Self {
        Self {
            entries: BTreeMap::new(),
            maximum,
            maximum_per_group: maximum_per_group.max(1),
            ttl,
            dirty: false,
        }
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn is_dirty(&self) -> bool {
        self.dirty
    }

    pub fn mark_clean(&mut self) {
        self.dirty = false;
    }

    pub fn get(&self, address: &SocketAddr) -> Option<&KnownPeer> {
        self.entries.get(&normalize_socket_addr(*address))
    }

    /// Inserts or refreshes one learned address.
    ///
    /// The caller is responsible for policy validation (loopback/private
    /// handling and self-address detection). This method enforces structural
    /// limits only: non-zero port, at most `maximum_per_group` records sharing
    /// a network prefix, and at most `maximum` records overall.
    pub fn insert(
        &mut self,
        address: SocketAddr,
        now_unix: u64,
        source: AddressSource,
    ) -> InsertOutcome {
        let address = normalize_socket_addr(address);
        if address.port() == 0 || address.ip().is_unspecified() || address.ip().is_multicast() {
            return InsertOutcome::RejectedInvalid;
        }
        if self.maximum == 0 {
            return InsertOutcome::RejectedFull;
        }
        if let Some(entry) = self.entries.get_mut(&address) {
            entry.last_seen_unix = entry.last_seen_unix.max(now_unix);
            if matches!(source, AddressSource::SelfAnnounced) {
                entry.source = AddressSource::SelfAnnounced;
            }
            self.dirty = true;
            return InsertOutcome::Updated;
        }
        if self
            .entries
            .keys()
            .filter(|candidate| address_group(**candidate) == address_group(address))
            .count()
            >= self.maximum_per_group
        {
            return InsertOutcome::RejectedDuplicateGroup;
        }
        if self.entries.len() >= self.maximum && !self.evict_one_impl(address_group(address)) {
            return InsertOutcome::RejectedFull;
        }
        self.entries.insert(
            address,
            KnownPeer {
                address,
                last_seen_unix: now_unix,
                last_attempt_unix: 0,
                last_success_unix: 0,
                failures: 0,
                source,
            },
        );
        self.dirty = true;
        InsertOutcome::Added
    }

    /// Removes the least valuable record, preferring a group other than the one
    /// asking to grow, then the oldest observation with the most failures.
    fn evict_one_impl(&mut self, protected_group: NetworkGroup) -> bool {
        let victim = self
            .entries
            .iter()
            .filter(|(address, entry)| entry.last_success_unix == 0 && address_group(**address) != protected_group)
            .min_by_key(|(_, entry)| {
                (
                    entry.last_success_unix,
                    entry.last_seen_unix,
                    u32::MAX - entry.failures,
                )
            })
            .or_else(|| {
                self.entries.iter().filter(|(_, entry)| entry.last_success_unix == 0).min_by_key(|(_, entry)| {
                    (
                        entry.last_success_unix,
                        entry.last_seen_unix,
                        u32::MAX - entry.failures,
                    )
                })
            })
            .map(|(address, _)| *address);
        if let Some(victim) = victim {
            self.entries.remove(&victim);
            self.dirty = true;
            true
        } else {
            false
        }
    }

    pub fn note_attempt(&mut self, address: SocketAddr, now_unix: u64) {
        let address = normalize_socket_addr(address);
        if let Some(entry) = self.entries.get_mut(&address) {
            entry.last_attempt_unix = now_unix;
            self.dirty = true;
        }
    }

    pub fn note_success(&mut self, address: SocketAddr, now_unix: u64) {
        let address = normalize_socket_addr(address);
        if let Some(entry) = self.entries.get_mut(&address) {
            entry.last_attempt_unix = now_unix;
            entry.last_success_unix = now_unix;
            entry.failures = 0;
            self.dirty = true;
        }
    }

    pub fn note_failure(&mut self, address: SocketAddr, now_unix: u64) {
        let address = normalize_socket_addr(address);
        if let Some(entry) = self.entries.get_mut(&address) {
            entry.last_attempt_unix = now_unix;
            entry.failures = entry.failures.saturating_add(1);
            self.dirty = true;
        }
    }

    /// Drops records not observed within the configured TTL.
    pub fn prune(&mut self, now_unix: u64) -> usize {
        let ttl = self.ttl.as_secs();
        if ttl == 0 {
            return 0;
        }
        let before = self.entries.len();
        self.entries
            .retain(|_, entry| entry.last_success_unix > 0 || now_unix.saturating_sub(entry.last_seen_unix) <= ttl);
        let removed = before - self.entries.len();
        if removed > 0 {
            self.dirty = true;
        }
        removed
    }

    pub fn retain(&mut self, mut keep: impl FnMut(&KnownPeer) -> bool) {
        let before = self.entries.len();
        self.entries.retain(|_, entry| keep(entry));
        if self.entries.len() != before {
            self.dirty = true;
        }
    }

    /// Candidates usable for a new dial, ordered deterministically by address.
    /// The connection manager applies randomized diverse selection.
    pub fn eligible(&self, now_unix: u64) -> Vec<KnownPeer> {
        let ttl = self.ttl.as_secs();
        self.entries
            .values()
            .filter(|entry| {
                (ttl == 0 || now_unix.saturating_sub(entry.last_seen_unix) <= ttl)
                    && entry.retry_ready(now_unix)
            })
            .cloned()
            .collect()
    }

    pub fn records(&self) -> Vec<KnownPeer> {
        let mut records = self.entries.values().cloned().collect::<Vec<_>>();
        records.sort_by_key(|entry| (entry.last_seen_unix, entry.address));
        records.reverse();
        records
    }

    /// Serializable learned addresses. Only relay/persisted/self-announced
    /// records live here, so nothing operator-controlled is lost.
    pub fn persist(&mut self, path: &Path) -> Result<(), PeerBookError> {
        let mut body = String::new();
        body.push_str(PEER_BOOK_HEADER);
        body.push('\n');
        for entry in self.entries.values() {
            body.push_str(&format!(
                "{} {} {} {} {}\n",
                entry.address,
                entry.last_seen_unix,
                entry.last_success_unix,
                entry.failures,
                entry.source.as_str()
            ));
        }
        let checksum = double_sha256(body.as_bytes());
        let mut serialized = body;
        serialized.push_str(&format!("checksum {checksum}\n"));

        let temporary = path.with_extension(format!("tmp-{}", std::process::id()));
        {
            let mut file = fs::File::create(&temporary)?;
            file.write_all(serialized.as_bytes())?;
            file.sync_all()?;
        }
        // Use the platform replacement primitive rather than deleting the
        // previous snapshot on Windows. The old peer book remains present
        // until the synced temporary file has been installed.
        replace_file(&temporary, path)?;
        self.dirty = false;
        Ok(())
    }

    pub fn load(
        path: &Path,
        maximum: usize,
        maximum_per_group: usize,
        ttl: Duration,
        now_unix: u64,
    ) -> Result<Self, PeerBookError> {
        let file = fs::File::open(path)?;
        let metadata = file.metadata()?;
        if metadata.len() > MAX_PEER_BOOK_FILE_BYTES as u64 {
            return Err(PeerBookError::Corrupt("file exceeds size limit"));
        }
        let mut bytes = Vec::new();
        file.take((MAX_PEER_BOOK_FILE_BYTES + 1) as u64)
            .read_to_end(&mut bytes)?;
        if bytes.len() > MAX_PEER_BOOK_FILE_BYTES {
            return Err(PeerBookError::Corrupt("file exceeds size limit"));
        }
        let text = std::str::from_utf8(&bytes).map_err(|_| PeerBookError::Corrupt("not UTF-8"))?;
        let checksum_start = text
            .rfind("checksum ")
            .ok_or(PeerBookError::Corrupt("checksum line missing"))?;
        let body = &text[..checksum_start];
        let checksum_line = text[checksum_start..].trim_end_matches(['\r', '\n']);
        let expected = checksum_line
            .strip_prefix("checksum ")
            .ok_or(PeerBookError::Corrupt("checksum line malformed"))?;
        let expected = Hash256::from_hex(expected.trim())
            .map_err(|_| PeerBookError::Corrupt("checksum is not a hash"))?;
        if double_sha256(body.as_bytes()) != expected {
            return Err(PeerBookError::Corrupt("checksum mismatch"));
        }
        let mut lines = body.lines();
        if lines.next() != Some(PEER_BOOK_HEADER) {
            return Err(PeerBookError::MissingHeader);
        }
        let mut book = Self::new(maximum, maximum_per_group, ttl);
        for line in lines {
            if line.trim().is_empty() {
                continue;
            }
            let fields = line.split_ascii_whitespace().collect::<Vec<_>>();
            if fields.len() != 5 {
                return Err(PeerBookError::Corrupt("record field count"));
            }
            let address = fields[0]
                .parse::<SocketAddr>()
                .map_err(|_| PeerBookError::Corrupt("record address"))?;
            let last_seen_unix = fields[1]
                .parse::<u64>()
                .map_err(|_| PeerBookError::Corrupt("record timestamp"))?;
            let last_success_unix = fields[2]
                .parse::<u64>()
                .map_err(|_| PeerBookError::Corrupt("record success timestamp"))?;
            let failures = fields[3]
                .parse::<u32>()
                .map_err(|_| PeerBookError::Corrupt("record failures"))?;
            let source = match fields[4] {
                "relay" | "dns" | "self" | "persisted" => AddressSource::Persisted,
                _ => return Err(PeerBookError::Corrupt("record source")),
            };
            if book.entries.len() >= maximum {
                return Err(PeerBookError::Corrupt("too many records"));
            }
            let address = normalize_socket_addr(address);
            if address.port() == 0
                || address.ip().is_unspecified()
                || address.ip().is_multicast()
                || book.entries.contains_key(&address)
            {
                return Err(PeerBookError::Corrupt(
                    "record address is invalid or duplicated",
                ));
            }
            if book
                .entries
                .keys()
                .filter(|candidate| address_group(**candidate) == address_group(address))
                .count()
                >= book.maximum_per_group
            {
                return Err(PeerBookError::Corrupt("records exceed network-group limit"));
            }
            book.entries.insert(
                address,
                KnownPeer {
                    address,
                    last_seen_unix,
                    last_attempt_unix: 0,
                    last_success_unix,
                    failures,
                    source,
                },
            );
            // Enforce freshness against the local clock. A future timestamp is
            // clamped so a poisoned file cannot make a record immortal.
            if let Some(entry) = book.entries.get_mut(&address) {
                entry.last_seen_unix = entry.last_seen_unix.min(now_unix);
                entry.last_success_unix = entry.last_success_unix.min(now_unix);
            }
        }
        book.prune(now_unix);
        book.dirty = false;
        Ok(book)
    }
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum NetworkGroup {
    V4([u8; 2]),
    V6([u8; 4]),
}

pub fn address_group(address: SocketAddr) -> NetworkGroup {
    match normalize_socket_addr(address).ip() {
        IpAddr::V4(address) => {
            let octets = address.octets();
            NetworkGroup::V4([octets[0], octets[1]])
        }
        IpAddr::V6(address) => {
            let octets = address.octets();
            NetworkGroup::V6([octets[0], octets[1], octets[2], octets[3]])
        }
    }
}

/// Normalizes IPv4-mapped IPv6 addresses to IPv4 so duplicate and group checks
/// see one representation.
pub fn normalize_socket_addr(address: SocketAddr) -> SocketAddr {
    match address.ip() {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => SocketAddr::new(IpAddr::V4(v4), address.port()),
            None => address,
        },
        IpAddr::V4(_) => address,
    }
}

/// Whether an address is acceptable as a *learned* peer under the active
/// network policy. Explicit operator peers are validated by the caller with
/// `explicit = true`.
pub fn acceptable_learned_address(address: SocketAddr, allow_private: bool) -> bool {
    let address = normalize_socket_addr(address);
    if address.port() == 0 {
        return false;
    }
    let ip = address.ip();
    if ip.is_unspecified() || ip.is_multicast() {
        return false;
    }
    if allow_private {
        return true;
    }
    publicly_routable(ip)
}

pub fn publicly_routable(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => publicly_routable_v4(v4),
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return publicly_routable_v4(v4);
            }
            let segments = v6.segments();
            (segments[0] & 0xe000) == 0x2000
                && segments[0] != 0x2002
                && !(segments[0] == 0x3fff && (segments[1] & 0xf000) == 0)
                && !(v6.is_unspecified()
                || v6.is_loopback()
                || v6.is_multicast()
                || v6.is_unique_local()
                || v6.is_unicast_link_local()
                // IPv4-compatible forms are not globally routable IPv6
                // endpoints. IPv4-mapped forms were normalized above and use
                // the IPv4 policy instead.
                || segments[..6].iter().all(|segment| *segment == 0)
                // Deprecated IPv6 site-local unicast (fec0::/10).
                || (segments[0] & 0xffc0) == 0xfec0
                // IETF special-purpose allocation (2001::/23), including
                // Teredo, benchmarking, ORCHID and documentation ranges.
                || (segments[0] == 0x2001 && segments[1] <= 0x01ff)
                || (segments[0] == 0x2001 && segments[1] == 0x0db8)
                // IPv6 discard-only and dummy prefixes.
                || (segments[0] == 0x0100
                    && segments[1] == 0
                    && segments[2] == 0
                    && (segments[3] == 0 || segments[3] == 1))
                // Well-known and local-use NAT64 prefixes identify a
                // translator rather than an ordinary independently reachable
                // peer endpoint.
                || (segments[0] == 0x0064
                    && segments[1] == 0xff9b
                    && (segments[2] == 0 || segments[2] == 1)
                    && segments[3] == 0
                    && segments[4] == 0
                    && segments[5] == 0))
        }
    }
}

fn publicly_routable_v4(ip: Ipv4Addr) -> bool {
    let octets = ip.octets();
    !(ip.is_unspecified()
        || ip.is_loopback()
        || ip.is_private()
        || ip.is_link_local()
        || ip.is_broadcast()
        || ip.is_multicast()
        || ip.is_documentation()
        || octets[0] == 0
        || (octets[0] == 100 && (64..=127).contains(&octets[1]))
        || (octets[0] == 192 && octets[1] == 0 && octets[2] == 0)
        || (octets[0] == 198 && (octets[1] == 18 || octets[1] == 19))
        || octets[0] >= 240)
}

/// True when `candidate` identifies this node's own listener.
pub fn is_self_address(candidate: SocketAddr, listener: SocketAddr) -> bool {
    let candidate = normalize_socket_addr(candidate);
    let listener = normalize_socket_addr(listener);
    if candidate == listener {
        return true;
    }
    // A wildcard listener has no single dialable address. Treat loopback on the
    // same port as self; the handshake session-ID check remains the final
    // authority for every other interface.
    listener.ip().is_unspecified()
        && candidate.port() == listener.port()
        && candidate.ip().is_loopback()
}

pub fn current_unix_seconds() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// Deterministic 64-bit mixer used for shuffle seeds and jitter.
pub fn splitmix64(mut value: u64) -> u64 {
    value = value.wrapping_add(0x9e37_79b9_7f4a_7c15);
    let mut mixed = value;
    mixed = (mixed ^ (mixed >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    mixed = (mixed ^ (mixed >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    mixed ^ (mixed >> 31)
}

/// Fisher-Yates shuffle with a caller-provided seed. No wall-clock or RNG
/// state is needed, which keeps qualification runs reproducible.
pub fn shuffle<T>(values: &mut [T], mut seed: u64) {
    if values.len() < 2 {
        return;
    }
    for index in (1..values.len()).rev() {
        seed = splitmix64(seed);
        let swap_with = (seed as usize) % (index + 1);
        values.swap(index, swap_with);
    }
}

/// Selects at most `maximum` candidates while preferring one address per
/// network group. The first pass enforces diversity; a second pass fills
/// remaining slots only when the eligible set is too small, so a small DEVNET
/// on one loopback address still connects.
pub fn select_diverse(
    mut candidates: Vec<SocketAddr>,
    maximum: usize,
    seed: u64,
    allow_loopback_duplicates: bool,
) -> Vec<SocketAddr> {
    if maximum == 0 {
        return Vec::new();
    }
    // All discovery sources should collapse IPv4-mapped IPv6 to the same
    // endpoint before diversity or duplicate accounting. Most callers already
    // normalize at their boundary; doing it here preserves that invariant for
    // direct callers as well.
    candidates = candidates
        .into_iter()
        .map(normalize_socket_addr)
        .collect::<Vec<_>>();
    candidates.sort();
    candidates.dedup();
    shuffle(&mut candidates, seed);
    let mut selected = Vec::new();
    let mut groups = std::collections::BTreeSet::new();
    let mut deferred = Vec::new();
    for address in candidates {
        if selected.contains(&address) {
            continue;
        }
        if (allow_loopback_duplicates && address.ip().is_loopback())
            || groups.insert(address_group(address))
        {
            selected.push(address);
        } else {
            deferred.push(address);
        }
        if selected.len() >= maximum {
            return selected;
        }
    }
    for address in deferred {
        if selected.len() >= maximum {
            break;
        }
        if !selected.contains(&address) {
            selected.push(address);
        }
    }
    selected
}

#[cfg(test)]
mod tests {
    use super::*;

    fn addr(text: &str) -> SocketAddr {
        text.parse().unwrap()
    }

    #[test]
    fn public_address_policy_separates_devnet_and_mainnet_rules() {
        assert!(acceptable_learned_address(addr("127.0.0.1:18444"), true));
        assert!(!acceptable_learned_address(addr("127.0.0.1:18444"), false));
        assert!(!acceptable_learned_address(addr("10.0.0.1:18444"), false));
        assert!(acceptable_learned_address(addr("8.8.8.8:18444"), false));
        assert!(!acceptable_learned_address(addr("0.0.0.0:18444"), true));
        assert!(!acceptable_learned_address(addr("[::]:18444"), true));
        assert!(!acceptable_learned_address(addr("224.0.0.1:18444"), true));
        assert!(!acceptable_learned_address(
            addr("[2001:db8::1]:18444"),
            false
        ));
    }

    #[test]
    fn address_book_bounds_groups_and_duplicates() {
        let mut book = AddressBook::new(8, 2, Duration::from_secs(100));
        assert_eq!(
            book.insert(addr("203.0.113.1:1"), 10, AddressSource::Relay),
            InsertOutcome::Added
        );
        assert_eq!(
            book.insert(addr("203.0.113.2:1"), 11, AddressSource::Relay),
            InsertOutcome::Added
        );
        assert_eq!(
            book.insert(addr("203.0.113.3:1"), 12, AddressSource::Relay),
            InsertOutcome::RejectedDuplicateGroup
        );
        assert_eq!(
            book.insert(addr("203.0.113.1:1"), 13, AddressSource::Relay),
            InsertOutcome::Updated
        );
        assert_eq!(book.len(), 2);
    }

    #[test]
    fn expiry_and_failure_backoff_are_bounded() {
        let mut book = AddressBook::new(4, 4, Duration::from_secs(10));
        book.insert(addr("198.51.100.1:1"), 100, AddressSource::Relay);
        book.note_failure(addr("198.51.100.1:1"), 100);
        assert!(book.eligible(100).is_empty());
        assert!(book.eligible(101).is_empty());
        assert_eq!(book.eligible(102).len(), 1);
        assert_eq!(book.prune(111), 1);
        assert!(book.is_empty());
    }

    #[test]
    fn persistence_round_trips_and_rejects_corruption() {
        let dir = std::env::temp_dir().join(format!(
            "gensye-peerbook-unit-{}-{}",
            std::process::id(),
            current_unix_seconds()
        ));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join(PEER_BOOK_FILE);
        let now = current_unix_seconds();
        let mut book = AddressBook::new(16, 8, Duration::from_secs(3_600));
        book.insert(addr("198.51.100.1:18444"), now, AddressSource::Relay);
        book.insert(addr("[2001:db8::1]:18444"), now, AddressSource::Relay);
        book.note_success(addr("198.51.100.1:18444"), now);
        book.persist(&path).unwrap();
        let loaded = AddressBook::load(&path, 16, 8, Duration::from_secs(3_600), now).unwrap();
        assert_eq!(loaded.len(), 2);
        assert_eq!(
            loaded
                .get(&addr("198.51.100.1:18444"))
                .unwrap()
                .last_success_unix,
            now
        );

        // Persistence must replace a prior valid snapshot rather than remove
        // it first. This exercises the Windows replace path as well as the
        // ordinary rename implementation.
        book.insert(addr("203.0.113.1:18444"), now, AddressSource::Relay);
        book.persist(&path).unwrap();
        assert_eq!(
            AddressBook::load(&path, 16, 8, Duration::from_secs(3_600), now)
                .unwrap()
                .len(),
            3
        );

        let mut corrupt = fs::read(&path).unwrap();
        let index = corrupt.len() / 2;
        corrupt[index] ^= 0x01;
        fs::write(&path, corrupt).unwrap();
        assert!(matches!(
            AddressBook::load(&path, 16, 8, Duration::from_secs(3_600), now),
            Err(PeerBookError::Corrupt(_))
        ));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn persisted_records_must_obey_current_structural_limits() {
        let dir = std::env::temp_dir().join(format!(
            "gensye-peerbook-limits-{}-{}",
            std::process::id(),
            current_unix_seconds()
        ));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join(PEER_BOOK_FILE);
        let now = current_unix_seconds();
        let body = format!(
            "{PEER_BOOK_HEADER}\n203.0.113.1:18444 {now} 0 0 relay\n203.0.113.2:18444 {now} 0 0 relay\n"
        );
        fs::write(
            &path,
            format!("{body}checksum {}\n", double_sha256(body.as_bytes())),
        )
        .unwrap();
        assert!(matches!(
            AddressBook::load(&path, 8, 1, Duration::from_secs(3_600), now),
            Err(PeerBookError::Corrupt("records exceed network-group limit"))
        ));

        let invalid_body = format!("{PEER_BOOK_HEADER}\n0.0.0.0:18444 {now} 0 0 relay\n");
        fs::write(
            &path,
            format!(
                "{invalid_body}checksum {}\n",
                double_sha256(invalid_body.as_bytes())
            ),
        )
        .unwrap();
        assert!(matches!(
            AddressBook::load(&path, 8, 1, Duration::from_secs(3_600), now),
            Err(PeerBookError::Corrupt(
                "record address is invalid or duplicated"
            ))
        ));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn ipv4_mapped_ipv6_and_self_detection_normalize() {
        let v4 = addr("203.0.113.9:18444");
        let mapped: SocketAddr = "[::ffff:203.0.113.9]:18444".parse().unwrap();
        assert_eq!(normalize_socket_addr(mapped), v4);
        assert!(is_self_address(v4, v4));
        assert!(is_self_address(
            addr("127.0.0.1:18444"),
            addr("0.0.0.0:18444")
        ));
        assert!(!is_self_address(v4, addr("203.0.113.10:18444")));
    }

    #[test]
    fn diversity_falls_back_only_when_necessary() {
        let candidates = vec![
            addr("203.0.113.1:1"),
            addr("203.0.113.2:1"),
            addr("198.51.100.1:1"),
        ];
        let selected = select_diverse(candidates, 3, 9, false);
        assert_eq!(selected.len(), 3);
        assert!(selected.contains(&addr("203.0.113.2:1")));
        let loopbacks = vec![addr("127.0.0.1:1"), addr("127.0.0.1:2")];
        // Diversity is a preference, never a reason to leave dial slots idle
        // when no other network group is available.
        assert_eq!(select_diverse(loopbacks.clone(), 2, 3, false).len(), 2);
        assert_eq!(select_diverse(loopbacks, 2, 3, true).len(), 2);
    }
}
