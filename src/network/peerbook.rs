//! Recoverable discovery metadata. This file is separate from all consensus and wallet data.
use std::{collections::{BTreeMap, BTreeSet}, fs, io::{self, Read, Write}, net::SocketAddr, path::Path};
use crate::{Hash256, hash::double_sha256, platform_fs::replace_file};
use super::discovery::{acceptable_learned_address, address_group, normalize_socket_addr};

const MAX_FILE_BYTES: usize = 8 * 1024 * 1024;
const MAX_SOURCES: usize = 8;
const MAX_SOURCE_PEERS: usize = 128;
const MAX_CLASS_PEERS: usize = 2048;
pub const METADATA_FILE: &str = "atlas-peers-v1.dat";

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PeerMetadata {
    pub endpoint: SocketAddr,
    pub first_seen: u64,
    pub last_seen: u64,
    pub last_attempt: u64,
    pub last_success: u64,
    pub last_negotiated: u64,
    pub failures: u32,
    pub expires_at: u64,
    pub retry_at: u64,
    pub pinned: bool,
    pub rejected: bool,
    pub identity: Option<String>,
    pub sources: BTreeSet<String>,
}

#[derive(Clone, Debug)]
pub struct PeerRegistry {
    pub records: BTreeMap<SocketAddr, PeerMetadata>,
    // Startup-only dialing policy. Never serialize it over saved operator decisions.
    dormant_saved: BTreeSet<SocketAddr>,
    network: String,
    genesis: Hash256,
    profile: Option<Hash256>,
    capacity: usize,
    allow_private: bool,
    dirty: bool,
}

pub fn source_class(source: &str) -> &str { source.split(':').next().unwrap_or("unknown") }
fn safe_source(source: &str) -> bool {
    !source.is_empty() && source.len() <= 96 && source.bytes().all(|b| b.is_ascii_graphic() && b != b',')
}

impl PeerRegistry {
    pub fn new(network: String, genesis: Hash256, profile: Option<Hash256>, capacity: usize, allow_private: bool) -> Self {
        Self { records: BTreeMap::new(), dormant_saved: BTreeSet::new(), network, genesis, profile, capacity: capacity.clamp(1, 100_000), allow_private, dirty: false }
    }
    pub(super) fn suppress_saved_dials(&mut self) {
        self.dormant_saved = self.records.keys().copied().collect();
    }
    pub fn admit(&mut self, endpoint: SocketAddr, source: &str, now: u64, ttl: u64) -> bool {
        let endpoint = normalize_socket_addr(endpoint);
        if !acceptable_learned_address(endpoint, self.allow_private) || !safe_source(source) { return false; }
        let source_has_room = self.records.values().filter(|r| r.sources.contains(source)).count() < MAX_SOURCE_PEERS;
        if let Some(record) = self.records.get_mut(&endpoint) {
            if record.rejected { return false; }
            self.dormant_saved.remove(&endpoint);
            record.last_seen = record.last_seen.max(now);
            record.expires_at = record.expires_at.max(now.saturating_add(ttl));
            if record.sources.len() < MAX_SOURCES && source_has_room { record.sources.insert(source.to_owned()); }
            self.dirty = true;
            return true;
        }
        // Remote hints never evict a previously verified contact, even during a partition.
        if self.records.len() >= self.capacity { return false; }
        if self.records.values().filter(|r| r.sources.contains(source)).count() >= MAX_SOURCE_PEERS { return false; }
        let class = source_class(source);
        if self.records.values().filter(|r| r.sources.iter().any(|s| source_class(s) == class)).count() >= MAX_CLASS_PEERS { return false; }
        if !(endpoint.ip().is_loopback() && self.allow_private)
            && self.records.keys().filter(|ep| address_group(**ep) == address_group(endpoint)).count() >= 64 { return false; }
        self.dormant_saved.remove(&endpoint);
        self.records.insert(endpoint, PeerMetadata { endpoint, first_seen: now, last_seen: now, last_attempt: 0,
            last_success: 0, last_negotiated: 0, failures: 0, expires_at: now.saturating_add(ttl), retry_at: 0,
            pinned: false, rejected: false, identity: None, sources: BTreeSet::from([source.to_owned()]) });
        self.dirty = true;
        true
    }
    /// Withdraw inventory provenance without revoking other sources, operator
    /// decisions, or a successfully negotiated session.
    pub(super) fn withdraw_source(&mut self, source: &str, keep: &BTreeSet<SocketAddr>) {
        self.records.retain(|endpoint, record| {
            if keep.contains(endpoint) || !record.sources.remove(source) {
                return true;
            }
            self.dirty = true;
            if !record.sources.is_empty() {
                return true;
            }
            if record.last_success > 0 || record.pinned || record.rejected {
                record.sources.insert("saved".to_owned());
                return true;
            }
            self.dormant_saved.remove(endpoint);
            false
        });
    }

    pub(super) fn forget(&mut self, endpoint: SocketAddr) {
        let endpoint = normalize_socket_addr(endpoint);
        self.dirty |= self.records.remove(&endpoint).is_some();
        self.dormant_saved.remove(&endpoint);
    }

    pub(super) fn clear_bootstrap_file_claims(&mut self) {
        // These indexed claims only apply to the process that read the files.
        // Reload the current inventory before dialing inventory-only contacts.
        let sources = self.records.values().flat_map(|r| r.sources.iter())
            .filter(|source| source.starts_with("bootstrap-file:")).cloned().collect::<BTreeSet<_>>();
        for source in sources {
            self.withdraw_source(&source, &BTreeSet::new());
        }
    }

    pub fn pin(&mut self, endpoint: SocketAddr, now: u64) {
        if let Some(r) = self.records.get_mut(&normalize_socket_addr(endpoint)) { r.rejected = false; }
        if self.admit(endpoint, "manual", now, 86400) {
            if let Some(r) = self.records.get_mut(&normalize_socket_addr(endpoint)) { r.pinned = true; r.retry_at = 0; }
        }
    }
    pub fn reject(&mut self, endpoint: SocketAddr) {
        if let Some(r) = self.records.get_mut(&normalize_socket_addr(endpoint)) { r.pinned = false; r.rejected = true; self.dirty = true; }
    }
    pub fn defer(&mut self, endpoint: SocketAddr, until: u64) {
        if let Some(r) = self.records.get_mut(&normalize_socket_addr(endpoint)) {
            r.retry_at = r.retry_at.max(until); self.dirty = true;
        }
    }
    pub fn attempt(&mut self, endpoint: SocketAddr, now: u64, max_retry: u64, jitter: u64) {
        if let Some(r) = self.records.get_mut(&endpoint) {
            r.last_attempt = now;
            let delay = 2_u64.saturating_pow(r.failures.min(11)).min(max_retry).max(1);
            r.retry_at = now.saturating_add(delay).saturating_add(jitter % (delay / 4 + 1));
            self.dirty = true;
        }
    }
    pub fn success(&mut self, endpoint: SocketAddr, now: u64) {
        if let Some(r) = self.records.get_mut(&endpoint) { r.last_success = now; r.last_negotiated = now; r.failures = 0; r.retry_at = now; self.dirty = true; }
    }
    pub fn failure(&mut self, endpoint: SocketAddr, now: u64, max_retry: u64, jitter: u64) {
        let previous_retry = self.records.get(&endpoint).map(|r| r.retry_at).unwrap_or(0);
        if let Some(r) = self.records.get_mut(&endpoint) { r.failures = r.failures.saturating_add(1); }
        self.attempt(endpoint, now, max_retry, jitter);
        // A failed probe must not shorten a deliberate exploration deferral.
        if let Some(r) = self.records.get_mut(&endpoint) { r.retry_at = r.retry_at.max(previous_retry); }
    }
    pub fn eligible(&self, now: u64, seed: u64) -> Vec<SocketAddr> {
        let mut classes: BTreeMap<String, Vec<&PeerMetadata>> = BTreeMap::new();
        for r in self.records.values().filter(|r| !r.rejected && !self.dormant_saved.contains(&r.endpoint) && r.retry_at <= now && (r.pinned || r.last_success > 0 || r.expires_at > now)) {
            let source = r.sources.iter().next().map(String::as_str).unwrap_or("saved");
            classes.entry(source.to_owned()).or_default().push(r);
        }
        for peers in classes.values_mut() {
            peers.sort_by_key(|r| (r.last_success == 0, r.failures, mix(seed ^ u64::from(r.endpoint.port()) ^ r.first_seen)));
        }
        let mut pools: Vec<_> = classes.into_values().map(|v| v.into_iter()).collect();
        if !pools.is_empty() { let n = pools.len(); pools.rotate_left(seed as usize % n); }
        let mut out = Vec::new();
        loop {
            let before = out.len();
            for pool in &mut pools { if let Some(r) = pool.next() { out.push(r.endpoint); } }
            if out.len() == before { break; }
        }
        out
    }
    pub fn source(&self, endpoint: SocketAddr) -> Option<&str> { self.records.get(&endpoint)?.sources.iter().next().map(String::as_str) }
    pub fn prune(&mut self, now: u64) {
        let before = self.records.len();
        self.records.retain(|_, r| r.pinned || r.last_success > 0 || r.expires_at > now || r.rejected);
        self.dirty |= before != self.records.len();
    }
    pub fn persist(&mut self, path: &Path) -> io::Result<()> {
        if !self.dirty && path.exists() { return Ok(()); }
        let mut body = format!("gensye-peer-metadata-v1\nnetwork {}\ngenesis {}\nprofile {}\n", self.network, self.genesis,
            self.profile.map(|h| h.to_hex()).unwrap_or_else(|| "-".to_owned()));
        for r in self.records.values() {
            body.push_str(&format!("{} {} {} {} {} {} {} {} {} {} {} {} {}\n", r.endpoint, r.first_seen, r.last_seen,
                r.last_attempt, r.last_success, r.last_negotiated, r.failures, r.expires_at, r.retry_at,
                u8::from(r.pinned), u8::from(r.rejected), r.identity.as_deref().unwrap_or("-"),
                r.sources.iter().cloned().collect::<Vec<_>>().join(",")));
        }
        body.push_str(&format!("checksum {}\n", double_sha256(body.as_bytes())));
        if body.len() > MAX_FILE_BYTES { return Err(io::Error::other("peer metadata exceeds storage budget")); }
        if let Some(p) = path.parent() { fs::create_dir_all(p)?; }
        let tmp = path.with_extension(format!("tmp-{}", std::process::id()));
        let mut file = fs::File::create(&tmp)?;
        file.write_all(body.as_bytes())?;
        file.sync_all()?;
        replace_file(&tmp, path)?;
        self.dirty = false;
        Ok(())
    }
    pub fn load_into(&mut self, path: &Path, now: u64) -> io::Result<usize> {
        let file = fs::File::open(path)?;
        if file.metadata()?.len() > MAX_FILE_BYTES as u64 { return Err(io::Error::other("peer metadata size limit")); }
        let mut bytes = Vec::new(); file.take(MAX_FILE_BYTES as u64 + 1).read_to_end(&mut bytes)?;
        if bytes.len() > MAX_FILE_BYTES { return Err(io::Error::other("peer metadata size limit")); }
        let text = std::str::from_utf8(&bytes).map_err(io::Error::other)?;
        let (body, checksum) = text.rsplit_once("checksum ").ok_or_else(|| io::Error::other("peer metadata checksum missing"))?;
        if double_sha256(body.as_bytes()).to_hex() != checksum.trim() { return Err(io::Error::other("peer metadata checksum mismatch")); }
        let mut lines = body.lines();
        if lines.next() != Some("gensye-peer-metadata-v1") || lines.next() != Some(format!("network {}", self.network).as_str())
            || lines.next() != Some(format!("genesis {}", self.genesis).as_str())
            || lines.next() != Some(format!("profile {}", self.profile.map(|h| h.to_hex()).unwrap_or_else(|| "-".to_owned())).as_str()) {
            return Err(io::Error::other("peer metadata namespace or version mismatch"));
        }
        let mut loaded = Self::new(self.network.clone(), self.genesis, self.profile, self.capacity, self.allow_private);
        for line in lines {
            let p: Vec<_> = line.split_ascii_whitespace().collect();
            if p.len() != 13 || loaded.records.len() >= self.capacity { return Err(io::Error::other("invalid peer metadata record")); }
            let ep: SocketAddr = p[0].parse().map_err(io::Error::other)?;
            let number = |i: usize| p[i].parse::<u64>().map_err(io::Error::other);
            let sources: BTreeSet<String> = p[12].split(',').map(str::to_owned).collect();
            if sources.is_empty() || sources.len() > MAX_SOURCES || sources.iter().any(|s| !safe_source(s)) || !acceptable_learned_address(ep, self.allow_private) { return Err(io::Error::other("invalid peer metadata source or endpoint")); }
            let r = PeerMetadata { endpoint: ep, first_seen: number(1)?, last_seen: number(2)?, last_attempt: number(3)?,
                last_success: number(4)?, last_negotiated: number(5)?, failures: u32::try_from(number(6)?).map_err(io::Error::other)?,
                expires_at: number(7)?, retry_at: number(8)?, pinned: number(9)? == 1, rejected: number(10)? == 1,
                identity: (p[11] != "-").then(|| p[11].to_owned()), sources };
            if r.identity.as_ref().is_some_and(|s| s.len() != 64 || !s.bytes().all(|b| b.is_ascii_hexdigit())) { return Err(io::Error::other("invalid networking identity")); }
            if loaded.records.insert(ep, r).is_some() { return Err(io::Error::other("duplicate peer metadata")); }
        }
        loaded.prune(now);
        let count = loaded.records.len(); *self = loaded;
        Ok(count)
    }
}
fn mix(mut x: u64) -> u64 { x ^= x >> 30; x = x.wrapping_mul(0xbf58476d1ce4e5b9); x ^ (x >> 27) }

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn poison_cannot_evict_verified_contacts_and_sources_are_bounded() {
        let mut r = PeerRegistry::new("dev".to_owned(), Hash256::ZERO, None, 2, true);
        let a = "127.0.0.1:2000".parse().unwrap();
        assert!(r.admit(a, "saved", 10, 5)); r.success(a, 10);
        assert!(r.admit("127.0.0.1:2001".parse().unwrap(), "peer:a", 10, 5));
        assert!(!r.admit("127.0.0.1:2002".parse().unwrap(), "peer:a", 10, 5));
        r.prune(100); assert!(r.records.contains_key(&a)); assert_eq!(r.records.len(), 1);
    }
}
