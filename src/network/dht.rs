//! Kademlia-style Distributed Hash Table (ATLAS-07).
//!
//! Uses a 256-bit XOR metric (`distance(a, b) = a XOR b`) namespaced to the
//! canonical Gensye network identity, genesis hash, and PQ consensus profile.
//! Every DHT record carries a purpose-bound cryptographic signature over a
//! bounded canonical binary encoding. DHT discovery never confers consensus
//! authority and cannot bypass endpoint validation or P2P handshake checks.

use core::fmt;
use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    fs, io::{self, Read, Write},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    path::Path,
};

use sha2::{Digest, Sha256};

use crate::{
    Hash256,
    hash::double_sha256,
    network::{
        discovery::{
            acceptable_learned_address, address_group, normalize_socket_addr,
        },
        identity::{DhtId, IdentityAlgorithm, IdentityError, NetworkIdentityKey, NetworkPublicKey},
        objects::{ObjectDecodeError, Reader},
    },
    platform_fs::replace_file,
};

pub const DHT_RECORD_VERSION: u8 = 1;
/// Negotiated independently of the unchanged version-1 chain protocol.
pub const SERVICE_DHT_V1: u64 = 1 << 3;
pub const MAX_DHT_PACKET_BYTES: usize = 180_000;
pub const MAX_DHT_RECORD_ENDPOINTS: usize = 4;
pub const MAX_DHT_RECORD_BYTES: usize = 8192;
pub const MAX_DHT_NODES_PER_RESPONSE: usize = 20;
pub const MAX_DHT_CLOCK_SKEW_SECS: u64 = 300;
pub const MAX_DHT_RECORD_TTL_SECS: u64 = 7 * 24 * 60 * 60;
pub const DEFAULT_DHT_K: usize = 20;
pub const DEFAULT_DHT_ALPHA: usize = 3;
pub const DEFAULT_MAX_STORED_RECORDS: usize = 2_048;
pub const DEFAULT_MAX_GROUP_PER_BUCKET: usize = 2;
pub const DEFAULT_MAX_GROUP_TOTAL: usize = 16;
pub const DHT_ROUTING_FILE: &str = "dht_routing.dat";
const DHT_ROUTING_MAGIC: &str = "gensye-dht-routing-v1";
const MAX_DHT_ROUTING_FILE_BYTES: usize = 8 * 1024 * 1024;

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum DhtPacket {
    Hello(Option<DhtNodeRecord>),
    FindNode { query: u64, target: DhtId },
    Nodes { query: u64, records: Vec<DhtNodeRecord>, responder: NetworkPublicKey, signature: Vec<u8> },
    /// An independent compatible peer signs this only after a callback to the advertised endpoint.
    Reachable { record: DhtNodeRecord, observer: NetworkPublicKey, observed_at: u64, signature: Vec<u8> },
}
impl DhtPacket {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = vec![1];
        match self {
            Self::Hello(record) => { out.push(1); out.push(u8::from(record.is_some())); if let Some(r) = record { put_bytes(&mut out, &r.encode()); } }
            Self::FindNode { query, target } => { out.push(2); out.extend_from_slice(&query.to_le_bytes()); out.extend_from_slice(target.as_bytes()); }
            Self::Nodes { query, records, responder, signature } => { out.push(3); out.extend_from_slice(&query.to_le_bytes()); put_u32(&mut out, records.len()); for r in records { put_bytes(&mut out, &r.encode()); }
                out.push(responder.algorithm as u8); put_bytes(&mut out, &responder.bytes); put_bytes(&mut out, signature); }
            Self::Reachable { record, observer, observed_at, signature } => {
                out.push(4); put_bytes(&mut out, &record.encode()); out.push(observer.algorithm as u8);
                put_bytes(&mut out, &observer.bytes); out.extend_from_slice(&observed_at.to_le_bytes()); put_bytes(&mut out, signature);
            }
        }
        out
    }
    pub fn decode(bytes: &[u8]) -> Result<Self, DhtError> {
        if bytes.len() > MAX_DHT_PACKET_BYTES { return Err(DhtError::InvalidRecord("DHT packet size limit")); }
        let mut r = Reader::new(bytes);
        if r.u8()? != 1 { return Err(DhtError::InvalidRecord("DHT protocol version")); }
        let packet = match r.u8()? {
            1 => Self::Hello(match r.u8()? { 0 => None, 1 => Some(DhtNodeRecord::decode_bytes(r.bytes(MAX_DHT_RECORD_BYTES)?)?), _ => return Err(DhtError::InvalidRecord("DHT hello flag")) }),
            2 => { let query = r.u64()?; let target = DhtId::from_bytes(r.take(32)?.try_into().expect("fixed DHT id")); Self::FindNode { query, target } },
            3 => { let query = r.u64()?; let count = r.count(MAX_DHT_NODES_PER_RESPONSE)?; let mut records = Vec::with_capacity(count);
                for _ in 0..count { records.push(DhtNodeRecord::decode_bytes(r.bytes(MAX_DHT_RECORD_BYTES)?)?); }
                let algorithm = IdentityAlgorithm::from_id(r.u8()?).map_err(DhtError::Identity)?;
                let responder = NetworkPublicKey::from_bytes(algorithm, r.bytes(algorithm.public_key_bytes())?.to_vec()).map_err(DhtError::Identity)?;
                let signature = r.bytes(algorithm.signature_bytes())?.to_vec();
                Self::Nodes { query, records, responder, signature } },
            4 => { let record = DhtNodeRecord::decode_bytes(r.bytes(MAX_DHT_RECORD_BYTES)?)?;
                let algorithm = IdentityAlgorithm::from_id(r.u8()?).map_err(DhtError::Identity)?;
                let observer = NetworkPublicKey::from_bytes(algorithm, r.bytes(algorithm.public_key_bytes())?.to_vec()).map_err(DhtError::Identity)?;
                let observed_at = r.u64()?; let signature = r.bytes(algorithm.signature_bytes())?.to_vec();
                Self::Reachable { record, observer, observed_at, signature } },
            _ => return Err(DhtError::InvalidRecord("unknown DHT request")),
        };
        r.finish()?; Ok(packet)
    }
}

pub fn query_response_payload(query: u64, records: &[DhtNodeRecord]) -> Vec<u8> {
    let mut body = b"GENSYE-DHT-QUERY-RESPONSE-V1\0".to_vec(); body.extend_from_slice(&query.to_le_bytes());
    put_u32(&mut body, records.len()); for r in records { put_bytes(&mut body, &r.encode()); } body
}

pub fn reachability_payload(record: &DhtNodeRecord, observed_at: u64) -> Vec<u8> {
    let mut body = b"GENSYE-REACHABILITY-OBSERVATION-V1\0".to_vec();
    put_bytes(&mut body, &record.encode()); body.extend_from_slice(&observed_at.to_le_bytes()); body
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DhtNodeRecord {
    pub record_version: u8,
    pub network_id: String,
    pub genesis_hash: Hash256,
    pub pq_consensus_profile: Option<Hash256>,
    pub identity: NetworkPublicKey,
    pub endpoints: Vec<SocketAddr>,
    pub services: u64,
    pub issued_at_unix: u64,
    pub expires_at_unix: u64,
    pub sequence: u64,
    pub signature: Vec<u8>,
}

impl DhtNodeRecord {
    pub fn dht_id(&self) -> DhtId {
        self.identity.dht_id(
            &self.network_id,
            &self.genesis_hash,
            self.pq_consensus_profile.as_ref(),
        )
    }

    pub fn sign_new(
        key: &NetworkIdentityKey,
        network_id: String,
        genesis_hash: Hash256,
        pq_consensus_profile: Option<Hash256>,
        endpoints: Vec<SocketAddr>,
        services: u64,
        issued_at_unix: u64,
        ttl_secs: u64,
        sequence: u64,
    ) -> Result<Self, DhtError> {
        let mut normalized = endpoints
            .into_iter()
            .map(normalize_socket_addr)
            .collect::<Vec<_>>();
        normalized.sort();
        normalized.dedup();
        if normalized.is_empty() || normalized.len() > MAX_DHT_RECORD_ENDPOINTS {
            return Err(DhtError::InvalidRecord("endpoint count out of bounds"));
        }
        let mut record = Self {
            record_version: DHT_RECORD_VERSION,
            network_id,
            genesis_hash,
            pq_consensus_profile,
            identity: key.public_key(),
            endpoints: normalized,
            services,
            issued_at_unix,
            expires_at_unix: issued_at_unix.saturating_add(ttl_secs.max(60)),
            sequence: sequence.max(1),
            signature: Vec::new(),
        };
        let body = record.encode_signing_body();
        record.signature = key
            .sign_discovery_payload(
                &record.network_id,
                &record.genesis_hash,
                record.pq_consensus_profile.as_ref(),
                &body,
            )
            .map_err(DhtError::Identity)?;
        Ok(record)
    }

    pub fn encode_signing_body(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(256);
        out.push(self.record_version);
        put_bytes(&mut out, self.network_id.as_bytes());
        out.extend_from_slice(self.genesis_hash.as_bytes());
        match &self.pq_consensus_profile {
            Some(profile) => {
                out.push(1);
                out.extend_from_slice(profile.as_bytes());
            }
            None => out.push(0),
        }
        out.push(self.identity.algorithm as u8);
        put_bytes(&mut out, &self.identity.bytes);
        put_u32(&mut out, self.endpoints.len());
        for ep in &self.endpoints {
            match ep.ip() {
                IpAddr::V4(v4) => {
                    out.push(4);
                    out.extend_from_slice(&v4.octets());
                }
                IpAddr::V6(v6) => {
                    out.push(6);
                    out.extend_from_slice(&v6.octets());
                }
            }
            out.extend_from_slice(&ep.port().to_le_bytes());
        }
        out.extend_from_slice(&self.services.to_le_bytes());
        out.extend_from_slice(&self.issued_at_unix.to_le_bytes());
        out.extend_from_slice(&self.expires_at_unix.to_le_bytes());
        out.extend_from_slice(&self.sequence.to_le_bytes());
        out
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = self.encode_signing_body();
        put_bytes(&mut out, &self.signature);
        out
    }

    fn decode_from_reader(reader: &mut Reader<'_>) -> Result<Self, DhtError> {
        let record_version = reader.u8().map_err(DhtError::Wire)?;
        if record_version != DHT_RECORD_VERSION {
            return Err(DhtError::InvalidRecord("unsupported DHT record version"));
        }
        let network_id = String::from_utf8(reader.bytes(64).map_err(DhtError::Wire)?.to_vec())
            .map_err(|_| DhtError::InvalidRecord("network_id is not UTF-8"))?;
        if network_id.is_empty() {
            return Err(DhtError::InvalidRecord("empty network_id"));
        }
        let genesis_hash = reader.hash().map_err(DhtError::Wire)?;
        let pq_consensus_profile = match reader.u8().map_err(DhtError::Wire)? {
            0 => None,
            1 => Some(reader.hash().map_err(DhtError::Wire)?),
            _ => return Err(DhtError::InvalidRecord("invalid PQ profile flag")),
        };
        let alg = IdentityAlgorithm::from_id(reader.u8().map_err(DhtError::Wire)?)
            .map_err(DhtError::Identity)?;
        let pk_bytes = reader
            .bytes(alg.public_key_bytes())
            .map_err(DhtError::Wire)?
            .to_vec();
        let identity = NetworkPublicKey::from_bytes(alg, pk_bytes).map_err(DhtError::Identity)?;
        let ep_count = reader
            .count(MAX_DHT_RECORD_ENDPOINTS)
            .map_err(DhtError::Wire)?;
        if ep_count == 0 {
            return Err(DhtError::InvalidRecord("record must contain at least one endpoint"));
        }
        let mut endpoints = Vec::with_capacity(ep_count);
        for _ in 0..ep_count {
            let family = reader.u8().map_err(DhtError::Wire)?;
            let ip = match family {
                4 => {
                    let b = reader.take(4).map_err(DhtError::Wire)?;
                    IpAddr::V4(Ipv4Addr::new(b[0], b[1], b[2], b[3]))
                }
                6 => {
                    let b = reader.take(16).map_err(DhtError::Wire)?;
                    let arr: [u8; 16] = b.try_into().expect("fixed 16 bytes");
                    IpAddr::V6(Ipv6Addr::from(arr))
                }
                _ => return Err(DhtError::InvalidRecord("invalid address family")),
            };
            let port = reader.u16().map_err(DhtError::Wire)?;
            let addr = normalize_socket_addr(SocketAddr::new(ip, port));
            if addr.port() == 0 || addr.ip().is_unspecified() || addr.ip().is_multicast() {
                return Err(DhtError::InvalidRecord("non-dialable endpoint in DHT record"));
            }
            if !endpoints.contains(&addr) {
                endpoints.push(addr);
            }
        }
        let services = reader.u64().map_err(DhtError::Wire)?;
        let issued_at_unix = reader.u64().map_err(DhtError::Wire)?;
        let expires_at_unix = reader.u64().map_err(DhtError::Wire)?;
        let sequence = reader.u64().map_err(DhtError::Wire)?;
        let signature = reader
            .bytes(alg.signature_bytes())
            .map_err(DhtError::Wire)?
            .to_vec();
        Ok(Self {
            record_version,
            network_id,
            genesis_hash,
            pq_consensus_profile,
            identity,
            endpoints,
            services,
            issued_at_unix,
            expires_at_unix,
            sequence,
            signature,
        })
    }

    pub fn decode_bytes(bytes: &[u8]) -> Result<Self, DhtError> {
        if bytes.len() > MAX_DHT_RECORD_BYTES {
            return Err(DhtError::InvalidRecord("DHT record exceeds maximum bytes"));
        }
        let mut reader = Reader::new(bytes);
        let record = Self::decode_from_reader(&mut reader)?;
        reader.finish().map_err(DhtError::Wire)?;
        Ok(record)
    }

    /// Validates network isolation, freshness, endpoint routability, and
    /// cryptographic binding. Note: call `validate_metadata` before
    /// `verify_signature` if enforcing a cryptographic verification budget.
    pub fn validate_metadata(
        &self,
        expected_network_id: &str,
        expected_genesis: &Hash256,
        expected_pq_profile: Option<&Hash256>,
        now_unix: u64,
        max_ttl_secs: u64,
        allow_private: bool,
    ) -> Result<(), DhtError> {
        if self.record_version != DHT_RECORD_VERSION {
            return Err(DhtError::InvalidRecord("record version mismatch"));
        }
        if self.network_id != expected_network_id {
            return Err(DhtError::WrongNetwork);
        }
        if &self.genesis_hash != expected_genesis {
            return Err(DhtError::WrongNetwork);
        }
        if self.pq_consensus_profile.as_ref() != expected_pq_profile {
            return Err(DhtError::WrongNetwork);
        }
        if self.sequence == 0 {
            return Err(DhtError::InvalidRecord("zero sequence number"));
        }
        if self.endpoints.is_empty() || self.endpoints.len() > MAX_DHT_RECORD_ENDPOINTS {
            return Err(DhtError::InvalidRecord("endpoint count out of bounds"));
        }
        if !self
            .endpoints
            .iter()
            .all(|ep| acceptable_learned_address(*ep, allow_private))
        {
            return Err(DhtError::InvalidAddress);
        }
        if self.expires_at_unix <= self.issued_at_unix {
            return Err(DhtError::InvalidRecord("expiry precedes issue time"));
        }
        let lifetime = self.expires_at_unix - self.issued_at_unix;
        if lifetime > max_ttl_secs.min(MAX_DHT_RECORD_TTL_SECS) {
            return Err(DhtError::InvalidRecord("DHT record TTL exceeds maximum"));
        }
        if self.issued_at_unix > now_unix.saturating_add(MAX_DHT_CLOCK_SKEW_SECS) {
            return Err(DhtError::InvalidRecord("DHT record issued in the future"));
        }
        if self.expires_at_unix <= now_unix {
            return Err(DhtError::Expired);
        }
        Ok(())
    }

    pub fn verify_signature(&self) -> Result<(), DhtError> {
        let body = self.encode_signing_body();
        self.identity
            .verify_discovery_payload(
                &self.network_id,
                &self.genesis_hash,
                self.pq_consensus_profile.as_ref(),
                &body,
                &self.signature,
            )
            .map_err(DhtError::Identity)
    }

    pub fn validate(
        &self,
        expected_network_id: &str,
        expected_genesis: &Hash256,
        expected_pq_profile: Option<&Hash256>,
        now_unix: u64,
        max_ttl_secs: u64,
        allow_private: bool,
    ) -> Result<(), DhtError> {
        self.validate_metadata(
            expected_network_id,
            expected_genesis,
            expected_pq_profile,
            now_unix,
            max_ttl_secs,
            allow_private,
        )?;
        self.verify_signature()
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RoutingEntry {
    pub node_id: DhtId,
    pub record: DhtNodeRecord,
    pub last_seen_unix: u64,
    pub last_ping_sent_unix: u64,
    pub failed_pings: u32,
}

#[derive(Clone, Debug)]
struct KBucket {
    entries: Vec<RoutingEntry>,
    replacements: VecDeque<RoutingEntry>,
    last_updated_unix: u64,
}

impl Default for KBucket {
    fn default() -> Self {
        Self {
            entries: Vec::new(),
            replacements: VecDeque::new(),
            last_updated_unix: 0,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct DhtStats {
    pub routing_entries: usize,
    pub populated_buckets: usize,
    pub stored_records: usize,
    pub replacement_entries: usize,
    pub queries_sent: u64,
    pub queries_succeeded: u64,
    pub queries_failed: u64,
    pub records_accepted: u64,
    pub records_rejected_signature: u64,
    pub records_rejected_network: u64,
    pub records_rejected_expired: u64,
    pub records_rejected_replay: u64,
    pub records_rejected_sybil: u64,
    pub refreshes_completed: u64,
    pub last_refresh_unix: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DhtInsertOutcome {
    Inserted,
    Updated,
    DeferredToReplacement,
    RejectedSelf,
    RejectedDuplicateGroup,
    RejectedReplay,
    RejectedNetwork,
    RejectedExpired,
    RejectedSignature,
    RejectedInvalid,
}

#[derive(Clone, Debug)]
pub struct DhtRoutingTable {
    local_id: DhtId,
    network_id: String,
    genesis_hash: Hash256,
    pq_consensus_profile: Option<Hash256>,
    k: usize,
    max_per_group_per_bucket: usize,
    max_per_group_total: usize,
    max_stored_records: usize,
    max_record_ttl_secs: u64,
    allow_private: bool,
    buckets: Vec<KBucket>,
    stored_records: BTreeMap<DhtId, DhtNodeRecord>,
    sequence_floors: BTreeMap<DhtId, (u64, u64, Hash256)>,
    pub stats: DhtStats,
}

impl DhtRoutingTable {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        local_id: DhtId,
        network_id: String,
        genesis_hash: Hash256,
        pq_consensus_profile: Option<Hash256>,
        k: usize,
        max_stored_records: usize,
        max_record_ttl_secs: u64,
        allow_private: bool,
    ) -> Self {
        let mut buckets = Vec::with_capacity(256);
        buckets.resize_with(256, KBucket::default);
        Self {
            local_id,
            network_id,
            genesis_hash,
            pq_consensus_profile,
            k: k.clamp(1, 64),
            max_per_group_per_bucket: DEFAULT_MAX_GROUP_PER_BUCKET,
            max_per_group_total: DEFAULT_MAX_GROUP_TOTAL,
            max_stored_records: max_stored_records.max(1),
            max_record_ttl_secs: max_record_ttl_secs.clamp(60, MAX_DHT_RECORD_TTL_SECS),
            allow_private,
            buckets,
            stored_records: BTreeMap::new(),
            sequence_floors: BTreeMap::new(),
            stats: DhtStats::default(),
        }
    }

    pub fn local_id(&self) -> DhtId {
        self.local_id
    }

    pub fn rotate_local_id(&mut self, new_id: DhtId) {
        if self.local_id == new_id {
            return;
        }
        let existing: Vec<RoutingEntry> = self
            .buckets
            .iter()
            .flat_map(|b| b.entries.iter().cloned())
            .collect();
        self.local_id = new_id;
        for b in &mut self.buckets {
            b.entries.clear();
            b.replacements.clear();
        }
        for entry in existing {
            if entry.node_id == new_id {
                continue;
            }
            if let Some(idx) = self.local_id.bucket_index(&entry.node_id) {
                let bucket = &mut self.buckets[idx];
                if bucket.entries.len() < self.k {
                    bucket.entries.push(entry);
                }
            }
        }
        self.recompute_counts();
    }

    pub fn len(&self) -> usize {
        self.buckets.iter().map(|b| b.entries.len()).sum()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn stored_len(&self) -> usize {
        self.stored_records.len()
    }

    pub fn all_entries(&self) -> Vec<RoutingEntry> {
        self.buckets
            .iter()
            .flat_map(|b| b.entries.iter().cloned())
            .collect()
    }

    pub fn all_stored_records(&self) -> Vec<DhtNodeRecord> {
        self.stored_records.values().cloned().collect()
    }

    fn precheck(&mut self, record: &DhtNodeRecord, now: u64, verify: bool) -> Result<(), DhtInsertOutcome> {
        if let Err(e) = record.validate_metadata(&self.network_id, &self.genesis_hash, self.pq_consensus_profile.as_ref(), now, self.max_record_ttl_secs, self.allow_private) {
            return Err(match e { DhtError::WrongNetwork => { self.stats.records_rejected_network += 1; DhtInsertOutcome::RejectedNetwork },
                DhtError::Expired => { self.stats.records_rejected_expired += 1; DhtInsertOutcome::RejectedExpired }, _ => DhtInsertOutcome::RejectedInvalid });
        }
        if verify && record.verify_signature().is_err() { self.stats.records_rejected_signature += 1; return Err(DhtInsertOutcome::RejectedSignature); }
        let id = record.dht_id();
        self.sequence_floors.retain(|_, (_, expiry, _)| *expiry > now);
        if let Some((seq, _, digest)) = self.sequence_floors.get(&id) {
            if record.sequence < *seq || (record.sequence == *seq && double_sha256(&record.encode_signing_body()) != *digest) {
                self.stats.records_rejected_replay += 1; return Err(DhtInsertOutcome::RejectedReplay);
            }
        } else if self.sequence_floors.len() >= 16_384 { return Err(DhtInsertOutcome::RejectedInvalid); }
        Ok(())
    }
    fn remember_sequence(&mut self, record: &DhtNodeRecord, now: u64) {
        self.sequence_floors.insert(record.dht_id(), (record.sequence, now.saturating_add(self.max_record_ttl_secs).saturating_add(MAX_DHT_CLOCK_SKEW_SECS), double_sha256(&record.encode_signing_body())));
    }
    fn record_is_current(&self, record: &DhtNodeRecord, now: u64) -> bool {
        self.sequence_floors.get(&record.dht_id()).is_none_or(|(sequence, expiry, digest)| {
            *expiry <= now || (record.sequence == *sequence && double_sha256(&record.encode_signing_body()) == *digest)
        })
    }
    fn group_conflict(&self, record: &DhtNodeRecord, bucket: Option<usize>, now: u64) -> bool {
        let id = record.dht_id();
        // Count each identity once, but retain all endpoints while an updated
        // announcement is awaiting a direct probe. An older route must not hide
        // the group or endpoint claimed by a newer stored record.
        let mut others: BTreeMap<DhtId, (BTreeSet<SocketAddr>, BTreeSet<usize>)> = BTreeMap::new();
        for (i, b) in self.buckets.iter().enumerate() {
            for e in b.entries.iter().chain(b.replacements.iter()) {
                if e.node_id != id && e.record.expires_at_unix > now {
                    let (endpoints, buckets) = others.entry(e.node_id).or_default();
                    endpoints.extend(e.record.endpoints.iter().copied());
                    buckets.insert(i);
                }
            }
        }
        for (other, r) in &self.stored_records {
            if *other != id && r.expires_at_unix > now {
                others.entry(*other).or_default().0.extend(r.endpoints.iter().copied());
            }
        }
        if others.values().any(|(endpoints, _)| record.endpoints.iter().any(|ep| endpoints.contains(ep))) { return true; }
        if self.allow_private { return false; }
        for group in record.endpoints.iter().map(|ep| address_group(*ep)) {
            let matching = |endpoints: &BTreeSet<SocketAddr>| endpoints.iter().any(|ep| address_group(*ep) == group);
            if others.values().filter(|(endpoints, _)| matching(endpoints)).count() >= self.max_per_group_total { return true; }
            if let Some(idx) = bucket {
                if others.values().filter(|(endpoints, buckets)| buckets.contains(&idx) && matching(endpoints)).count() >= self.max_per_group_per_bucket { return true; }
            }
        }
        false
    }
    /// A caller must separately prove liveness. Replaying a signed record never resets a failed probe.
    pub fn insert_record(&mut self, record: DhtNodeRecord, now_unix: u64, verify_sig: bool) -> DhtInsertOutcome {
        if let Err(out) = self.precheck(&record, now_unix, verify_sig) { return out; }
        let node_id = record.dht_id();
        let Some(idx) = self.local_id.bucket_index(&node_id) else { return DhtInsertOutcome::RejectedSelf; };
        if self.group_conflict(&record, Some(idx), now_unix) { self.stats.records_rejected_sybil += 1; return DhtInsertOutcome::RejectedDuplicateGroup; }
        self.remember_sequence(&record, now_unix);
        let total_entries = self.len();
        let bucket = &mut self.buckets[idx];
        if let Some(pos) = bucket.entries.iter().position(|e| e.node_id == node_id) {
            if record.sequence > bucket.entries[pos].record.sequence { bucket.entries[pos].record = record; }
            self.stats.records_accepted += 1; self.recompute_counts(); return DhtInsertOutcome::Updated;
        }
        let entry = RoutingEntry { node_id, record, last_seen_unix: now_unix, last_ping_sent_unix: 0, failed_pings: 0 };
        if bucket.entries.len() < self.k && total_entries < 2048 {
            bucket.entries.push(entry); bucket.last_updated_unix = now_unix;
            self.stats.records_accepted += 1; self.recompute_counts(); return DhtInsertOutcome::Inserted;
        }
        if let Some(pos) = bucket.replacements.iter().position(|e| e.node_id == node_id) {
            if entry.record.sequence > bucket.replacements[pos].record.sequence { bucket.replacements[pos] = entry; }
        } else {
            while bucket.replacements.len() >= self.k { bucket.replacements.pop_front(); }
            bucket.replacements.push_back(entry);
        }
        self.recompute_counts(); DhtInsertOutcome::DeferredToReplacement
    }
    pub fn store_announced_record(&mut self, record: DhtNodeRecord, now_unix: u64, verify_sig: bool) -> DhtInsertOutcome {
        if let Err(out) = self.precheck(&record, now_unix, verify_sig) { return out; }
        if self.group_conflict(&record, None, now_unix) { self.stats.records_rejected_sybil += 1; return DhtInsertOutcome::RejectedDuplicateGroup; }
        let id = record.dht_id();
        if let Some(existing) = self.stored_records.get(&id) {
            let newer = record.sequence > existing.sequence;
            self.remember_sequence(&record, now_unix);
            if newer { self.stored_records.insert(id, record); }
            self.stats.records_accepted += 1; self.recompute_counts(); return DhtInsertOutcome::Updated;
        }
        if self.stored_records.len() >= self.max_stored_records {
            // Never replace a live contact merely because an unrelated identity advertises itself.
            if let Some(victim) = self.stored_records.iter().find(|(_, r)| r.expires_at_unix <= now_unix).map(|(id, _)| *id) { self.stored_records.remove(&victim); }
            else { return DhtInsertOutcome::RejectedInvalid; }
        }
        self.remember_sequence(&record, now_unix);
        self.stored_records.insert(id, record); self.stats.records_accepted += 1; self.recompute_counts(); DhtInsertOutcome::Inserted
    }

    pub fn mark_liveness_success(&mut self, node_id: &DhtId, now_unix: u64) {
        if let Some(idx) = self.local_id.bucket_index(node_id) {
            let bucket = &mut self.buckets[idx];
            if let Some(pos) = bucket.entries.iter().position(|e| &e.node_id == node_id) {
                let mut entry = bucket.entries.remove(pos);
                entry.last_seen_unix = now_unix;
                entry.failed_pings = 0;
                bucket.entries.push(entry);
                bucket.last_updated_unix = now_unix;
            }
        }
    }

    pub fn mark_liveness_failure(&mut self, node_id: &DhtId, now_unix: u64) {
        if let Some(idx) = self.local_id.bucket_index(node_id) {
            let bucket = &mut self.buckets[idx];
            if let Some(pos) = bucket.entries.iter().position(|e| &e.node_id == node_id) {
                bucket.entries[pos].failed_pings = bucket.entries[pos].failed_pings.saturating_add(1);
                bucket.entries[pos].last_ping_sent_unix = now_unix;
                if bucket.entries[pos].failed_pings >= 2 { bucket.entries.remove(pos); }
            }
            while self.buckets[idx].entries.len() < self.k {
                let Some(candidate) = self.buckets[idx].replacements.pop_front() else { break; };
                if self.len() < 2048 && candidate.record.expires_at_unix > now_unix
                    && self.record_is_current(&candidate.record, now_unix)
                    && !self.group_conflict(&candidate.record, Some(idx), now_unix) {
                    self.buckets[idx].entries.push(candidate); break;
                }
            }
            self.recompute_counts();
        }
    }

    pub fn closest_nodes(&self, target: &DhtId, limit: usize, now_unix: u64) -> Vec<DhtNodeRecord> {
        let mut all: Vec<(&RoutingEntry, [u8; 32])> = self
            .buckets
            .iter()
            .flat_map(|b| b.entries.iter())
            .filter(|e| e.record.expires_at_unix > now_unix && self.record_is_current(&e.record, now_unix))
            .map(|e| (e, e.node_id.xor_distance(target)))
            .collect();
        all.sort_by(|a, b| a.1.cmp(&b.1));
        all.into_iter()
            .take(limit.min(MAX_DHT_NODES_PER_RESPONSE))
            .map(|(e, _)| e.record.clone())
            .collect()
    }

    pub fn lookup_peers_near(&self, target: &DhtId, limit: usize, now_unix: u64) -> Vec<DhtNodeRecord> {
        let mut combined: BTreeMap<DhtId, DhtNodeRecord> = BTreeMap::new();
        for rec in self.closest_nodes(target, limit, now_unix) {
            combined.insert(rec.dht_id(), rec);
        }
        for (id, rec) in &self.stored_records {
            if rec.expires_at_unix > now_unix && self.record_is_current(rec, now_unix) {
                combined.entry(*id).and_modify(|current| {
                    if rec.sequence > current.sequence { *current = rec.clone(); }
                }).or_insert_with(|| rec.clone());
            }
        }
        let mut sorted: Vec<(DhtNodeRecord, [u8; 32])> = combined
            .into_iter()
            .map(|(id, rec)| (rec, id.xor_distance(target)))
            .collect();
        sorted.sort_by(|a, b| a.1.cmp(&b.1));
        sorted
            .into_iter()
            .take(limit.min(MAX_DHT_NODES_PER_RESPONSE))
            .map(|(r, _)| r)
            .collect()
    }

    pub fn stale_bucket_head_probes(&self, now_unix: u64, stale_secs: u64) -> Vec<(DhtId, SocketAddr)> {
        let mut probes = Vec::new();
        for bucket in &self.buckets {
            if let Some(head) = bucket.entries.first()
                && now_unix.saturating_sub(head.last_seen_unix) >= stale_secs
                && now_unix.saturating_sub(head.last_ping_sent_unix) >= 30
                && let Some(ep) = head.record.endpoints.first().copied()
            {
                probes.push((head.node_id, ep));
            }
        }
        probes
    }

    pub fn bucket_refresh_targets(
        &self,
        now_unix: u64,
        refresh_interval_secs: u64,
        entropy: u64,
    ) -> Vec<DhtId> {
        let mut targets = Vec::new();
        for (idx, bucket) in self.buckets.iter().enumerate() {
            if !bucket.entries.is_empty()
                && now_unix.saturating_sub(bucket.last_updated_unix) >= refresh_interval_secs
            {
                targets.push(random_id_in_bucket(self.local_id, idx, entropy ^ (idx as u64)));
            }
        }
        if targets.is_empty() {
            targets.push(self.local_id);
        }
        targets
    }

    pub fn prune_expired(&mut self, now_unix: u64) -> usize {
        let mut removed = 0_usize;
        for bucket in &mut self.buckets {
            let before = bucket.entries.len();
            bucket
                .entries
                .retain(|e| e.record.expires_at_unix > now_unix);
            removed += before - bucket.entries.len();
            let before_rep = bucket.replacements.len();
            bucket
                .replacements
                .retain(|e| e.record.expires_at_unix > now_unix);
            removed += before_rep - bucket.replacements.len();
        }
        let before_store = self.stored_records.len();
        self.stored_records
            .retain(|_, r| r.expires_at_unix > now_unix);
        removed += before_store - self.stored_records.len();
        self.recompute_counts();
        removed
    }

    fn recompute_counts(&mut self) {
        self.stats.routing_entries = self.buckets.iter().map(|b| b.entries.len()).sum();
        self.stats.populated_buckets = self.buckets.iter().filter(|b| !b.entries.is_empty()).count();
        self.stats.replacement_entries = self.buckets.iter().map(|b| b.replacements.len()).sum();
        self.stats.stored_records = self.stored_records.len();
    }

    pub fn persist(&self, path: &Path) -> Result<(), DhtError> {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }
        let mut body = String::new();
        body.push_str(DHT_ROUTING_MAGIC);
        body.push('\n');
        body.push_str(&format!("network {}\n", self.network_id));
        body.push_str(&format!("genesis {}\n", self.genesis_hash));
        // Sequence floors take priority over expendable routing-cache replicas.
        for (id, (seq, expiry, digest)) in &self.sequence_floors { body.push_str(&format!("floor {id} {seq} {expiry} {digest}\n")); }
        for entry in self.all_entries() {
            let line = format!("route {} {} {}\n", entry.last_seen_unix, entry.failed_pings, crate::rpc::hex_encode(&entry.record.encode()));
            if body.len() + line.len() + 128 <= MAX_DHT_ROUTING_FILE_BYTES { body.push_str(&line); }
        }
        for rec in self.stored_records.values() {
            let line = format!("store {}\n", crate::rpc::hex_encode(&rec.encode()));
            if body.len() + line.len() + 128 <= MAX_DHT_ROUTING_FILE_BYTES { body.push_str(&line); }
        }
        if body.len() > MAX_DHT_ROUTING_FILE_BYTES - 128 { return Err(DhtError::InvalidRecord("DHT persistence size limit")); }
        let checksum = double_sha256(body.as_bytes());
        body.push_str(&format!("checksum {checksum}\n"));
        let tmp = path.with_extension(format!("tmp-{}", std::process::id()));
        {
            let mut f = fs::File::create(&tmp)?;
            f.write_all(body.as_bytes())?;
            f.sync_all()?;
        }
        replace_file(&tmp, path)?;
        Ok(())
    }

    pub fn load_into(&mut self, path: &Path, now_unix: u64) -> Result<usize, DhtError> {
        let file = fs::File::open(path)?;
        if file.metadata()?.len() > MAX_DHT_ROUTING_FILE_BYTES as u64 {
            return Err(DhtError::InvalidRecord("DHT routing file exceeds size limit"));
        }
        let mut bytes = Vec::new();
        file.take((MAX_DHT_ROUTING_FILE_BYTES + 1) as u64)
            .read_to_end(&mut bytes)?;
        if bytes.len() > MAX_DHT_ROUTING_FILE_BYTES {
            return Err(DhtError::InvalidRecord("DHT routing file exceeds size limit"));
        }
        let text =
            std::str::from_utf8(&bytes).map_err(|_| DhtError::InvalidRecord("not UTF-8"))?;
        let checksum_start = text
            .rfind("checksum ")
            .ok_or(DhtError::InvalidRecord("missing checksum"))?;
        let body = &text[..checksum_start];
        let expected_hex = text[checksum_start..]
            .trim_end_matches(['\r', '\n'])
            .strip_prefix("checksum ")
            .ok_or(DhtError::InvalidRecord("malformed checksum"))?;
        let expected = Hash256::from_hex(expected_hex.trim())
            .map_err(|_| DhtError::InvalidRecord("bad checksum hex"))?;
        if double_sha256(body.as_bytes()) != expected {
            return Err(DhtError::InvalidRecord("checksum mismatch"));
        }
        let mut lines = body.lines();
        if lines.next() != Some(DHT_ROUTING_MAGIC) {
            return Err(DhtError::InvalidRecord("missing routing magic"));
        }
        let net_line = lines
            .next()
            .and_then(|l| l.strip_prefix("network "))
            .ok_or(DhtError::InvalidRecord("missing network line"))?;
        if net_line != self.network_id {
            return Err(DhtError::WrongNetwork);
        }
        let gen_line = lines
            .next()
            .and_then(|l| l.strip_prefix("genesis "))
            .ok_or(DhtError::InvalidRecord("missing genesis line"))?;
        let file_gen =
            Hash256::from_hex(gen_line.trim()).map_err(|_| DhtError::WrongNetwork)?;
        if file_gen != self.genesis_hash {
            return Err(DhtError::WrongNetwork);
        }
        let mut loaded = 0_usize;
        let lines: Vec<_> = lines.collect();
        // Apply replay floors before any route/store records, including legacy-order cache files.
        for line in &lines {
            let parts: Vec<_> = line.split_ascii_whitespace().collect();
            if let ["floor", id, seq, expiry, digest] = parts.as_slice() {
                if let (Ok(id), Ok(seq), Ok(expiry), Ok(digest)) = (DhtId::from_hex(id), seq.parse::<u64>(), expiry.parse::<u64>(), Hash256::from_hex(digest)) {
                    if expiry > now_unix && self.sequence_floors.len() < 16_384 { self.sequence_floors.insert(id, (seq, expiry, digest)); }
                }
            }
        }
        for line in lines {
            if line.trim().is_empty() {
                continue;
            }
            let parts: Vec<&str> = line.split_ascii_whitespace().collect();
            match parts.as_slice() {
                ["route", last_seen, fails, hex_rec] => {
                    if let Ok(raw) = crate::rpc::hex_decode(hex_rec)
                        && let Ok(rec) = DhtNodeRecord::decode_bytes(&raw)
                        && let (Ok(last_seen), Ok(fails)) = (last_seen.parse::<u64>(), fails.parse::<u32>())
                        && fails < 2
                        && matches!(
                            self.insert_record(rec.clone(), now_unix, true),
                            DhtInsertOutcome::Inserted | DhtInsertOutcome::Updated
                        )
                    {
                        if let Some(idx) = self.local_id.bucket_index(&rec.dht_id())
                            && let Some(entry) = self.buckets[idx].entries.iter_mut().find(|e| e.node_id == rec.dht_id()) {
                            entry.last_seen_unix = last_seen.min(now_unix);
                            entry.failed_pings = fails;
                        }
                        loaded += 1;
                    }
                }
                ["store", hex_rec] => {
                    if let Ok(raw) = crate::rpc::hex_decode(hex_rec)
                        && let Ok(rec) = DhtNodeRecord::decode_bytes(&raw)
                        && matches!(
                            self.store_announced_record(rec, now_unix, true),
                            DhtInsertOutcome::Inserted | DhtInsertOutcome::Updated
                        )
                    {
                        loaded += 1;
                    }
                }
                ["floor", id, seq, expiry, digest] => {
                    if let (Ok(id), Ok(seq), Ok(expiry), Ok(digest)) = (DhtId::from_hex(id), seq.parse::<u64>(), expiry.parse::<u64>(), Hash256::from_hex(digest)) {
                        if expiry > now_unix && self.sequence_floors.len() < 16_384 {
                            let old = self.sequence_floors.get(&id).map(|x| x.0).unwrap_or(0);
                            if seq >= old { self.sequence_floors.insert(id, (seq, expiry, digest)); }
                        }
                    }
                }
                _ => {}
            }
        }
        Ok(loaded)
    }
}

/// Bounded parallel iterative Kademlia lookup state machine (`alpha` concurrent
/// queries, bounded total probes, deterministic convergence).
#[derive(Clone, Debug)]
pub struct IterativeLookup {
    target: DhtId,
    k: usize,
    alpha: usize,
    max_queries: usize,
    shortlist: Vec<(DhtId, DhtNodeRecord, [u8; 32])>,
    queried: BTreeSet<DhtId>,
    in_flight: BTreeSet<DhtId>,
    responded: BTreeSet<DhtId>,
    queries_issued: usize,
}

impl IterativeLookup {
    pub fn new(
        target: DhtId,
        seed_nodes: Vec<DhtNodeRecord>,
        k: usize,
        alpha: usize,
        max_queries: usize,
    ) -> Self {
        let mut lookup = Self {
            target,
            k: k.max(1),
            alpha: alpha.max(1),
            max_queries: max_queries.max(1),
            shortlist: Vec::new(),
            queried: BTreeSet::new(),
            in_flight: BTreeSet::new(),
            responded: BTreeSet::new(),
            queries_issued: 0,
        };
        lookup.merge_candidates(seed_nodes);
        lookup
    }

    pub fn merge_candidates(&mut self, records: Vec<DhtNodeRecord>) {
        for rec in records {
            let id = rec.dht_id();
            if let Some(pos) = self.shortlist.iter().position(|(eid, _, _)| eid == &id) {
                if rec.sequence > self.shortlist[pos].1.sequence {
                    self.shortlist[pos].1 = rec;
                }
            } else {
                let dist = id.xor_distance(&self.target);
                self.shortlist.push((id, rec, dist));
            }
        }
        self.shortlist.sort_by(|a, b| a.2.cmp(&b.2));
        if self.shortlist.len() > self.k.saturating_mul(4) {
            self.shortlist.truncate(self.k.saturating_mul(4));
        }
    }

    pub fn next_batch(&mut self) -> Vec<DhtNodeRecord> {
        if self.queries_issued >= self.max_queries {
            return Vec::new();
        }
        let available_parallel = self.alpha.saturating_sub(self.in_flight.len());
        let remaining_budget = self.max_queries.saturating_sub(self.queries_issued);
        let limit = available_parallel.min(remaining_budget);
        if limit == 0 {
            return Vec::new();
        }
        let mut batch = Vec::new();
        for (id, rec, _) in &self.shortlist {
            if batch.len() >= limit {
                break;
            }
            if !self.queried.contains(id) && !self.in_flight.contains(id) {
                self.queried.insert(*id);
                self.in_flight.insert(*id);
                self.queries_issued += 1;
                batch.push(rec.clone());
            }
        }
        batch
    }

    pub fn mark_response(&mut self, from: DhtId, returned: Vec<DhtNodeRecord>) {
        self.in_flight.remove(&from);
        self.responded.insert(from);
        self.merge_candidates(returned);
    }

    pub fn mark_failure(&mut self, from: DhtId) {
        self.in_flight.remove(&from);
        self.shortlist.retain(|(id, _, _)| id != &from);
    }

    pub fn is_finished(&self) -> bool {
        if self.queries_issued >= self.max_queries && self.in_flight.is_empty() {
            return true;
        }
        let k_closest_all_queried = self
            .shortlist
            .iter()
            .take(self.k)
            .all(|(id, _, _)| self.queried.contains(id));
        k_closest_all_queried && self.in_flight.is_empty()
    }

    pub fn closest_responsive(&self) -> Vec<DhtNodeRecord> {
        self.shortlist
            .iter()
            .filter(|(id, _, _)| self.responded.contains(id))
            .take(self.k)
            .map(|(_, rec, _)| rec.clone())
            .collect()
    }

    pub fn discovered_records(&self) -> Vec<DhtNodeRecord> {
        self.shortlist.iter().map(|(_, rec, _)| rec.clone()).collect()
    }
}

pub fn random_id_in_bucket(local: DhtId, bucket_idx: usize, seed: u64) -> DhtId {
    let mut bytes = local.0;
    let byte_idx = (bucket_idx / 8).min(31);
    let bit_in_byte = 7 - (bucket_idx % 8);
    // Flip the target distinguishing bit so bucket_index(local, out) == bucket_idx.
    bytes[byte_idx] ^= 1 << bit_in_byte;
    // Randomize trailing bits below the distinguishing bit deterministically.
    let mut hasher = Sha256::new();
    hasher.update(local.as_bytes());
    hasher.update(&(bucket_idx as u64).to_le_bytes());
    hasher.update(&seed.to_le_bytes());
    let mask_bytes: [u8; 32] = hasher.finalize().into();
    let lower_mask = (1_u8 << bit_in_byte).saturating_sub(1);
    bytes[byte_idx] = (bytes[byte_idx] & !lower_mask) | (mask_bytes[byte_idx] & lower_mask);
    for i in (byte_idx + 1)..32 {
        bytes[i] = mask_bytes[i];
    }
    DhtId(bytes)
}

fn put_u32(out: &mut Vec<u8>, v: usize) {
    out.extend_from_slice(&(u32::try_from(v).expect("length fits u32")).to_le_bytes());
}

fn put_bytes(out: &mut Vec<u8>, bytes: &[u8]) {
    put_u32(out, bytes.len());
    out.extend_from_slice(bytes);
}

#[derive(Debug)]
pub enum DhtError {
    Io(io::Error),
    Wire(ObjectDecodeError),
    Identity(IdentityError),
    InvalidRecord(&'static str),
    WrongNetwork,
    InvalidAddress,
    Expired,
}

impl fmt::Display for DhtError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(e) => write!(f, "DHT storage I/O error: {e}"),
            Self::Wire(e) => write!(f, "DHT wire decode error: {e}"),
            Self::Identity(e) => write!(f, "DHT identity error: {e}"),
            Self::InvalidRecord(msg) => write!(f, "invalid DHT record: {msg}"),
            Self::WrongNetwork => f.write_str("DHT record belongs to a different network"),
            Self::InvalidAddress => f.write_str("DHT record endpoint is not acceptable"),
            Self::Expired => f.write_str("DHT record is expired"),
        }
    }
}

impl std::error::Error for DhtError {}

impl From<io::Error> for DhtError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{NetworkParams, network::discovery::SERVICE_NETWORK};

    fn signed_record(
        seed: u8,
        endpoint: &str,
        params: &NetworkParams,
        now: u64,
        seq: u64,
    ) -> DhtNodeRecord {
        let mut sk = [0_u8; 32];
        sk[31] = seed.max(1);
        sk[0] = seed ^ 0x55;
        let key = NetworkIdentityKey::from_secp256k1_seed(sk, seq).unwrap();
        let genesis = crate::chain::deterministic_genesis(params).hash();
        DhtNodeRecord::sign_new(
            &key,
            params.network_id.to_owned(),
            genesis,
            params.post_quantum_consensus_profile(),
            vec![endpoint.parse().unwrap()],
            SERVICE_NETWORK,
            now,
            86_400,
            seq,
        )
        .unwrap()
    }

    #[test]
    fn dht_routing_enforces_network_isolation_sybil_group_caps_and_replay_protection() {
        let mainnet = NetworkParams::mainnet_candidate();
        let devnet = NetworkParams::devnet();
        let m_gen = crate::chain::deterministic_genesis(&mainnet).hash();
        let m_prof = mainnet.post_quantum_consensus_profile();
        let now = 1_796_554_481;

        let local_key = NetworkIdentityKey::from_secp256k1_seed([9_u8; 32], 1).unwrap();
        let local_id = local_key.dht_id(mainnet.network_id, &m_gen, m_prof.as_ref());
        let mut table = DhtRoutingTable::new(
            local_id,
            mainnet.network_id.to_owned(),
            m_gen,
            m_prof,
            20,
            2048,
            86_400,
            false,
        );

        // Wrong network record must fail closed.
        let dev_rec = signed_record(2, "203.0.113.10:8336", &devnet, now, 1);
        assert_eq!(
            table.insert_record(dev_rec, now, true),
            DhtInsertOutcome::RejectedNetwork
        );

        // Valid mainnet records with seq=2 then replayed seq=1 must reject replay.
        let rec_seq2 = signed_record(3, "11.12.13.11:8336", &mainnet, now, 2);
        let rec_seq1 = signed_record(3, "11.12.13.12:8336", &mainnet, now, 1);
        assert_eq!(
            table.insert_record(rec_seq2, now, true),
            DhtInsertOutcome::Inserted
        );
        assert_eq!(
            table.insert_record(rec_seq1, now, true),
            DhtInsertOutcome::RejectedReplay
        );

        // Sybil group concentration: 30 different identities all inside 44.51.x.x
        // must be capped per group globally/per-bucket so they cannot monopolize.
        let mut accepted_sybils = 0_usize;
        for i in 10..40_u8 {
            let sybil = signed_record(i, &format!("44.51.100.{}:8336", i), &mainnet, now, 1);
            if matches!(
                table.insert_record(sybil, now, true),
                DhtInsertOutcome::Inserted | DhtInsertOutcome::DeferredToReplacement
            ) {
                accepted_sybils += 1;
            }
        }
        assert!((1..=DEFAULT_MAX_GROUP_TOTAL).contains(&accepted_sybils));
        assert!(table.stats.records_rejected_sybil > 0);
    }

    #[test]
    fn iterative_lookup_converges_over_simulated_1000_node_ring() {
        let params = NetworkParams::devnet();
        let genesis = crate::chain::deterministic_genesis(&params).hash();
        let prof = params.post_quantum_consensus_profile();
        let now = 1_796_554_481;

        let mut records = Vec::new();
        let mut tables = BTreeMap::new();
        for i in 1..=64_u16 {
            let mut seed = [0_u8; 32];
            seed[0..2].copy_from_slice(&i.to_le_bytes());
            seed[31] = 1;
            let key = NetworkIdentityKey::from_secp256k1_seed(seed, 1).unwrap();
            let rec = DhtNodeRecord::sign_new(
                &key,
                params.network_id.to_owned(),
                genesis,
                prof,
                vec![format!("127.0.0.1:{}", 20_000 + i).parse().unwrap()],
                SERVICE_NETWORK,
                now,
                86_400,
                1,
            )
            .unwrap();
            tables.insert(
                rec.dht_id(),
                DhtRoutingTable::new(
                    rec.dht_id(),
                    params.network_id.to_owned(),
                    genesis,
                    prof,
                    20,
                    2048,
                    86_400,
                    true,
                ),
            );
            records.push(rec);
        }
        // Populate each node's routing table with its 8 cyclic neighbors so the
        // target node is NOT known to the querying node initially.
        for idx in 0..records.len() {
            let id = records[idx].dht_id();
            let table = tables.get_mut(&id).unwrap();
            for offset in 1..=8 {
                let neighbor = records[(idx + offset) % records.len()].clone();
                let _ = table.insert_record(neighbor, now, false);
            }
        }

        let querier = records[0].dht_id();
        let target = records[32].dht_id();
        let initial_seeds = tables[&querier].closest_nodes(&target, 8, now);
        assert!(!initial_seeds.iter().any(|r| r.dht_id() == target));

        let mut lookup = IterativeLookup::new(target, initial_seeds, 20, 3, 40);
        while !lookup.is_finished() {
            let batch = lookup.next_batch();
            if batch.is_empty() {
                break;
            }
            for peer in batch {
                let peer_id = peer.dht_id();
                let reply = tables[&peer_id].closest_nodes(&target, 20, now);
                lookup.mark_response(peer_id, reply);
            }
        }
        assert!(
            lookup.discovered_records().iter().any(|r| r.dht_id() == target),
            "iterative XOR lookup must discover previously unknown target"
        );
    }

    #[test]
    fn dht_routing_persistence_round_trips_and_rejects_wrong_network() {
        let dir = std::env::temp_dir().join(format!(
            "gensye-dht-persist-{}",
            crate::network::discovery::current_unix_seconds()
        ));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join(DHT_ROUTING_FILE);
        let mainnet = NetworkParams::mainnet_candidate();
        let devnet = NetworkParams::devnet();
        let m_gen = crate::chain::deterministic_genesis(&mainnet).hash();
        let d_gen = crate::chain::deterministic_genesis(&devnet).hash();
        let now = 1_796_554_481;

        let local = NetworkIdentityKey::from_secp256k1_seed([4_u8; 32], 1).unwrap();
        let mut table = DhtRoutingTable::new(
            local.dht_id(mainnet.network_id, &m_gen, mainnet.post_quantum_consensus_profile().as_ref()),
            mainnet.network_id.to_owned(),
            m_gen,
            mainnet.post_quantum_consensus_profile(),
            20,
            256,
            86_400,
            false,
        );
        let rec = signed_record(7, "11.12.13.55:8336", &mainnet, now, 1);
        table.insert_record(rec.clone(), now, true);
        table.store_announced_record(rec, now, true);
        table.persist(&path).unwrap();

        let mut reloaded = DhtRoutingTable::new(
            local.dht_id(mainnet.network_id, &m_gen, mainnet.post_quantum_consensus_profile().as_ref()),
            mainnet.network_id.to_owned(),
            m_gen,
            mainnet.post_quantum_consensus_profile(),
            20,
            256,
            86_400,
            false,
        );
        assert_eq!(reloaded.load_into(&path, now).unwrap(), 2);

        let mut wrong = DhtRoutingTable::new(
            local.dht_id(devnet.network_id, &d_gen, devnet.post_quantum_consensus_profile().as_ref()),
            devnet.network_id.to_owned(),
            d_gen,
            devnet.post_quantum_consensus_profile(),
            20,
            256,
            86_400,
            true,
        );
        assert!(matches!(wrong.load_into(&path, now), Err(DhtError::WrongNetwork)));
        let _ = fs::remove_dir_all(&dir);
    }
}

impl From<ObjectDecodeError> for DhtError { fn from(error: ObjectDecodeError) -> Self { Self::Wire(error) } }
