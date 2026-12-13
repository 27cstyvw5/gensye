//! Bounded discovery coordination and optional DHT transport on the existing P2P protocol.
use super::*;
use crate::network::{
    config::{DiscoveryConfig, DhtMode},
    dht::{DhtNodeRecord, DhtPacket, DhtRoutingTable, DhtStats, DhtInsertOutcome, IterativeLookup,
        SERVICE_DHT_V1, DHT_ROUTING_FILE, MAX_DHT_NODES_PER_RESPONSE, reachability_payload, query_response_payload},
    identity::{DhtId, NetworkIdentityKey, NetworkPublicKey, NETWORK_IDENTITY_FILE},
    peerbook::{PeerRegistry, PeerMetadata, METADATA_FILE},
    peer_directory::{PortablePeerDirectory, PortablePeerEntry, DirectoryValidationPolicy, PEER_DIRECTORY_FORMAT_VERSION},
    json::JsonValue,
};
use std::{path::Path, collections::BTreeMap};
use tokio::sync::oneshot;

const MAX_BOOTSTRAP_NAMES: usize = 128;
const MAX_BOOTSTRAP_FILE_BYTES: usize = 65_536;
const MAX_PENDING_DHT: usize = 32;
const DHT_LOOKUP_DEADLINE: Duration = Duration::from_secs(30);

#[derive(Clone, Debug, Default)]
pub struct DiscoverySourceStatus {
    pub source: String,
    pub attempts: u64,
    pub failures: u64,
    pub candidates: u64,
    pub last_success: u64,
    pub last_attempt: u64,
    pub error: Option<String>,
}
#[derive(Clone, Debug)]
pub struct DiscoveryStatus {
    pub state: String,
    pub candidates: usize,
    pub verified: usize,
    pub inbound: usize,
    pub outbound: usize,
    pub network_groups: usize,
    pub last_success: u64,
    pub dht_mode: String,
    pub dht_identity: DhtId,
    pub public_reachability_observations: usize,
    pub dht: DhtStats,
    pub outbound_explorations: u64,
    pub mining_ready: bool,
    pub sync_status: String,
    pub local_height: u64,
    pub best_known_peer_height: Option<u64>,
    pub best_advertised_peer_height: Option<u64>,
}
impl DiscoveryStatus {
    pub fn to_json(&self) -> String {
        let mut m = BTreeMap::new();
        for (k,v) in [("candidates",self.candidates as u64),("verified_peers",self.verified as u64),
            ("inbound",self.inbound as u64),("outbound",self.outbound as u64),("network_groups",self.network_groups as u64),
            ("last_success",self.last_success),("routing_entries",self.dht.routing_entries as u64),
            ("stored_records",self.dht.stored_records as u64),("replacement_entries",self.dht.replacement_entries as u64),
            ("queries_sent",self.dht.queries_sent),("queries_succeeded",self.dht.queries_succeeded),("queries_failed",self.dht.queries_failed),
            ("records_rejected_replay",self.dht.records_rejected_replay),("records_rejected_sybil",self.dht.records_rejected_sybil),
            ("reachability_observations",self.public_reachability_observations as u64),("last_dht_refresh",self.dht.last_refresh_unix)] {
            m.insert(k.to_owned(), JsonValue::Unsigned(v));
        }
        m.insert("state".to_owned(), JsonValue::String(self.state.clone()));
        m.insert("outbound_explorations".to_owned(), JsonValue::Unsigned(self.outbound_explorations));
        m.insert("dht_mode".to_owned(), JsonValue::String(self.dht_mode.clone()));
        m.insert("networking_identity".to_owned(), JsonValue::String(self.dht_identity.to_hex()));
        m.insert("mining_ready".to_owned(), JsonValue::Bool(self.mining_ready));
        m.insert("sync_status".to_owned(), JsonValue::String(self.sync_status.clone()));
        m.insert("local_height".to_owned(), JsonValue::Unsigned(self.local_height));
        m.insert("best_known_peer_height".to_owned(), self.best_known_peer_height.map(JsonValue::Unsigned).unwrap_or(JsonValue::Null));
        m.insert("best_advertised_peer_height".to_owned(), self.best_advertised_peer_height.map(JsonValue::Unsigned).unwrap_or(JsonValue::Null));
        JsonValue::Object(m).to_compact_string()
    }
}

pub(super) enum Exploration {
    RefreshOver(SocketAddr),
    Rotate(SocketAddr),
}

pub(super) struct Atlas {
    pub config: DiscoveryConfig,
    pub registry: PeerRegistry,
    pub dht: DhtRoutingTable,
    identity: NetworkIdentityKey,
    identity_path: Option<PathBuf>,
    metadata_path: Option<PathBuf>,
    routing_path: Option<PathBuf>,
    record: Option<DhtNodeRecord>,
    genesis: Hash256,
    pending: BTreeMap<u64, (SocketAddr, oneshot::Sender<(Vec<DhtNodeRecord>, NetworkPublicKey, Vec<u8>)>)>,
    sources: BTreeMap<String, DiscoverySourceStatus>,
    bootstrap_files: Vec<Vec<BootstrapName>>,
    rates: BTreeMap<SocketAddr, (TokenBucket, u64)>,
    global_rate: TokenBucket,
    callbacks: BTreeMap<DhtId, u64>,
    observations: BTreeMap<NetworkGroup, (DhtId, u64)>,
    last_exploration: u64,
    outbound_explorations: u64,
    pub last_success: u64,
}

impl Atlas {
    pub fn new(config: DiscoveryConfig, params: &NetworkParams, genesis: Hash256, data_dir: Option<&Path>, allow_private: bool, local_announce: Option<SocketAddr>) -> Result<Self, NodeError> {
        let identity_path = config.identity_path.clone().or_else(|| data_dir.map(|p| p.join(NETWORK_IDENTITY_FILE)));
        let identity = match &identity_path {
            Some(p) => NetworkIdentityKey::load_or_create(p, config.identity_algorithm),
            None => NetworkIdentityKey::generate(config.identity_algorithm),
        }.map_err(|e| NodeError::Discovery(e.to_string()))?;
        let local_id = identity.dht_id(params.network_id, &genesis, params.post_quantum_consensus_profile().as_ref());
        let mut registry = PeerRegistry::new(params.network_id.to_owned(), genesis, params.post_quantum_consensus_profile(), config.peerbook_capacity, allow_private);
        let metadata_path = config.peerbook_path.clone().or_else(|| data_dir.map(|p| p.join(METADATA_FILE)));
        if let Some(path) = &metadata_path {
            if path.exists() { if let Err(e) = registry.load_into(path, current_unix_seconds()) { eprintln!("discovery metadata ignored: {e}");
                let recovery = path.with_extension(format!("rejected-{}", current_unix_seconds()));
                let _ = fs::rename(path, recovery);
            } }
        }
        registry.clear_bootstrap_file_claims();
        let mut dht = DhtRoutingTable::new(local_id, params.network_id.to_owned(), genesis, params.post_quantum_consensus_profile(), config.dht_bucket_size,
            2048, config.dht_record_ttl_secs, allow_private);
        let routing_path = data_dir.map(|p| p.join(DHT_ROUTING_FILE));
        if let Some(p) = &routing_path { if p.exists() { if let Err(e) = dht.load_into(p, current_unix_seconds()) { eprintln!("DHT routing cache ignored: {e}"); } } }
        if let Some(local) = local_announce {
            registry.forget(local);
        }
        let bootstrap_files = vec![Vec::new(); config.bootstrap_files.len()];
        let mut atlas = Self { config, registry, dht, identity, identity_path, metadata_path, routing_path,
            record: None, genesis, pending: BTreeMap::new(), sources: BTreeMap::new(), bootstrap_files, rates: BTreeMap::new(),
            global_rate: TokenBucket::full(120, Instant::now()), callbacks: BTreeMap::new(), observations: BTreeMap::new(),
            last_exploration: 0, outbound_explorations: 0, last_success: 0 };
        atlas.renew_record(params, local_announce, allow_private)?;
        Ok(atlas)
    }
    fn renew_record(&mut self, params: &NetworkParams, local_announce: Option<SocketAddr>, allow_private: bool) -> Result<(), NodeError> {
        let endpoint = self.config.public_endpoint.or_else(|| self.config.public_node.then_some(local_announce).flatten());
        let willing = self.config.enabled && self.config.dht_enabled && !self.config.outbound_only
            && !matches!(self.config.dht_mode, DhtMode::Client | DhtMode::Disabled);
        if willing && let Some(endpoint) = endpoint.filter(|ep| acceptable_learned_address(*ep, allow_private)) {
            let seq = self.identity.bump_sequence();
            if let Some(p) = &self.identity_path { self.identity.save_atomic(p).map_err(|e| NodeError::Discovery(e.to_string()))?; }
            self.record = Some(DhtNodeRecord::sign_new(&self.identity, params.network_id.to_owned(), self.genesis,
                params.post_quantum_consensus_profile(), vec![endpoint], SERVICE_NETWORK | SERVICE_DHT_V1,
                current_unix_seconds(), self.config.dht_record_ttl_secs, seq).map_err(|e| NodeError::Discovery(e.to_string()))?);
        } else { self.record = None; }
        Ok(())
    }
    fn serving(&self, allow_private: bool, now: u64) -> bool {
        self.record.as_ref().is_some_and(|r| r.expires_at_unix > now) && self.observations.values().filter(|(_, at)| now.saturating_sub(*at) < 3600).count() >= if allow_private { 1 } else { 2 }
    }
    fn rate(&mut self, source: SocketAddr, cost: usize) -> bool {
        let now_unix = current_unix_seconds();
        self.rates.retain(|_, (_, at)| now_unix.saturating_sub(*at) <= 120);
        if !self.rates.contains_key(&source) && self.rates.len() >= 256 { return false; }
        let (rate, at) = self.rates.entry(source).or_insert_with(|| (TokenBucket::full(40, Instant::now()), now_unix)); *at = now_unix;
        rate.try_spend(cost.max(1), Instant::now(), 40, 1) && self.global_rate.try_spend(cost.max(1), Instant::now(), 120, 2)
    }
    pub fn health(&mut self, source: String, result: Result<usize, String>) {
        if self.sources.len() >= 128 && !self.sources.contains_key(&source) { return; }
        let status = self.sources.entry(source.clone()).or_insert_with(|| DiscoverySourceStatus { source, ..DiscoverySourceStatus::default() });
        status.attempts += 1; status.last_attempt = current_unix_seconds();
        match result { Ok(n) => { status.candidates += n as u64; status.last_success = current_unix_seconds(); status.error = None; },
            Err(error) => { status.failures += 1; status.error = Some(error.chars().take(200).collect()); } }
    }
    fn persist(&mut self) {
        if let Some(p) = &self.metadata_path { if let Err(e) = self.registry.persist(p) { eprintln!("discovery metadata save failed: {e}"); } }
        if let Some(p) = &self.routing_path { if let Err(e) = self.dht.persist(p) { eprintln!("DHT routing save failed: {e}"); } }
    }
    pub(super) fn plan_exploration(&mut self, connected: &[SocketAddr], connecting: &BTreeSet<SocketAddr>, candidates: &[SocketAddr], now: u64, seed: u64, dial_window_secs: u64) -> Option<Exploration> {
        let interval = self.config.refresh_interval_secs.clamp(10, 1800);
        if now.saturating_sub(self.last_exploration) < interval { return None; }
        let mut providers = BTreeMap::<String, usize>::new();
        let mut classes = BTreeMap::<String, usize>::new();
        for ep in connected.iter().chain(connecting.iter()) {
            let source = self.registry.source(*ep).unwrap_or("manual");
            *providers.entry(source.to_owned()).or_default() += 1;
            *classes.entry(crate::network::peerbook::source_class(source).to_owned()).or_default() += 1;
        }
        let alternative = candidates.iter().filter(|ep| !connecting.contains(*ep) && !connected.contains(*ep)).min_by_key(|ep| {
            let source = self.registry.source(**ep).unwrap_or("manual");
            (providers.get(source).copied().unwrap_or(0), classes.get(crate::network::peerbook::source_class(source)).copied().unwrap_or(0))
        }).copied()?;
        let alternative_source = self.registry.source(alternative).unwrap_or("manual");
        let alternative_count = providers.get(alternative_source).copied().unwrap_or(0);
        let mut victims = connected.iter().filter(|ep| self.registry.records.get(*ep).is_some_and(|r| !r.pinned && !r.rejected)).copied().collect::<Vec<_>>();
        shuffle(&mut victims, seed);
        let victim = victims.into_iter().max_by_key(|ep| {
            let source = self.registry.source(*ep).unwrap_or("manual");
            (providers.get(source).copied().unwrap_or(0), classes.get(crate::network::peerbook::source_class(source)).copied().unwrap_or(0))
        })?;
        let victim_source = self.registry.source(victim).unwrap_or("manual");
        // Prefer a less represented provider. Periodic exploration within a
        // source also stays possible when no independent hint is available.
        if alternative_count > providers.get(victim_source).copied().unwrap_or(0) { return None; }
        self.last_exploration = now;
        self.outbound_explorations = self.outbound_explorations.saturating_add(1);
        // Every admitted outbound session has negotiated full-node service.
        // Collect hints without retiring the last such synchronization route.
        if connected.len() == 1 {
            return Some(Exploration::RefreshOver(victim));
        }
        self.registry.defer(victim, now.saturating_add(interval.min(dial_window_secs.max(1))));
        Some(Exploration::Rotate(victim))
    }
}

pub(super) async fn admit(inner: &NodeInner, address: SocketAddr, source: &str) -> bool {
    if inner.is_local_endpoint(address) { return false; }
    let mut atlas = inner.atlas.lock().await;
    let ttl = inner.policy.peer_address_ttl.as_secs().max(60);
    atlas.registry.admit(address, source, current_unix_seconds(), ttl)
}

pub(super) async fn sources_loop(inner: Arc<NodeInner>) {
    let mut shutdown = inner.shutdown.subscribe();
    let mut file_shutdown = inner.shutdown.subscribe();
    loop {
        if *shutdown.borrow() { break; }
        if inner.discovery_enabled && inner.network_isolated.load(Ordering::Acquire) == 0 {
            let now = Instant::now();
            // These provider families run independently of connection scheduling and of each other.
            tokio::join!(
                resolve_bootstrap_names(&inner, now),
                resolve_dns_seeds(&inner, now, &mut shutdown),
                load_directories(&inner),
                refresh_bootstrap_files(&inner, &mut file_shutdown),
            );
            // The DNS resolver can consume this watch receiver's change
            // notification while canceling a pending lookup.
            if *shutdown.borrow() {
                break;
            }
        }
        tokio::select! { _ = shutdown.changed() => break, _ = inner.discovery_wake.notified() => {}, _ = tokio::time::sleep(Duration::from_secs(2)) => {} }
    }
}

fn parse_bootstrap_inventory(path: &Path) -> Result<Vec<(String, u16)>, String> {
    use std::io::Read;

    let metadata = fs::metadata(path).map_err(|e| e.to_string())?;
    if !metadata.is_file() || metadata.len() > MAX_BOOTSTRAP_FILE_BYTES as u64 {
        return Err("bootstrap inventory must be a bounded regular file".to_owned());
    }
    let mut file = fs::File::open(path).map_err(|e| e.to_string())?;
    let before = file.metadata().map_err(|e| e.to_string())?;
    let mut bytes = Vec::new();
    (&mut file).take(MAX_BOOTSTRAP_FILE_BYTES as u64 + 1).read_to_end(&mut bytes)
        .map_err(|e| e.to_string())?;
    let after = file.metadata().map_err(|e| e.to_string())?;
    if bytes.len() > MAX_BOOTSTRAP_FILE_BYTES || bytes.len() as u64 != before.len()
        || before.len() != after.len() || before.modified().ok() != after.modified().ok()
        || !bytes.ends_with(b"\n")
    {
        return Err("bootstrap inventory exceeded its limit or was incomplete during the read".to_owned());
    }
    let text = std::str::from_utf8(&bytes).map_err(|e| e.to_string())?.trim_start_matches('\u{feff}');
    const HEADER: &str = "# gensye-bootstrap-v1";
    const FOOTER: &str = "# end gensye-bootstrap-v1";
    let lines: Vec<_> = text.lines().collect();
    if lines.first().is_some_and(|line| line.trim() == HEADER)
        && !lines.last().is_some_and(|line| line.trim() == FOOTER)
    {
        return Err("bootstrap inventory is missing its closing line".to_owned());
    }
    let mut count = 0;
    let mut names = BTreeSet::new();
    for line in lines {
        let endpoint = line.split('#').next().unwrap_or_default().trim();
        if endpoint.is_empty() { continue; }
        count += 1;
        if count > 64 { return Err("bootstrap inventory endpoint count limit".to_owned()); }
        let name = parse_host_port(endpoint).filter(|(host, port)| *port != 0 && host.parse::<IpAddr>().is_ok())
            .or_else(|| parse_dns_seed(endpoint))
            .ok_or_else(|| "invalid bootstrap inventory endpoint".to_owned())?;
        names.insert(name);
    }
    Ok(names.into_iter().collect())
}

async fn refresh_bootstrap_files(inner: &NodeInner, shutdown: &mut watch::Receiver<bool>) {
    let (paths, interval) = {
        let a = inner.atlas.lock().await;
        (a.config.bootstrap_files.clone(), a.config.refresh_interval_secs)
    };
    let now = current_unix_seconds();
    for (i, path) in paths.into_iter().enumerate() {
        let source = format!("bootstrap-file:{i}");
        if inner.atlas.lock().await.sources.get(&source)
            .is_some_and(|s| now.saturating_sub(s.last_attempt) < interval.max(10))
        {
            continue;
        }
        let parsed = parse_bootstrap_inventory(&path);
        let mut a = inner.atlas.lock().await;
        let outcome = parsed.and_then(|entries| {
            let other_names: usize = a.bootstrap_files.iter().enumerate()
                .filter(|(index, _)| *index != i).map(|(_, names)| names.len()).sum();
            if entries.len() + other_names > MAX_BOOTSTRAP_NAMES {
                return Err("combined bootstrap inventory endpoint count limit".to_owned());
            }
            let mut previous = std::mem::take(&mut a.bootstrap_files[i]).into_iter()
                .map(|name| ((name.host.clone(), name.port), name)).collect::<BTreeMap<_, _>>();
            a.bootstrap_files[i] = entries.into_iter().map(|(host, port)| {
                previous.remove(&(host.clone(), port)).unwrap_or(BootstrapName {
                    host, port, resolved: Vec::new(), next_resolve: Instant::now(), last_error: None,
                })
            }).collect();
            let retained = a.bootstrap_files[i].iter().flat_map(|name| name.resolved.iter().copied()).collect();
            a.registry.withdraw_source(&source, &retained);
            Ok(a.bootstrap_files[i].len())
        });
        a.health(source, outcome);
    }

    // Only this loop replaces a file snapshot, so the indexes remain stable
    // across resolution. Schedule the oldest due name first across all files.
    let instant = Instant::now();
    let mut due = {
        let a = inner.atlas.lock().await;
        a.bootstrap_files.iter().enumerate().flat_map(|(file, names)| {
            names.iter().enumerate().filter(move |(_, name)| name.next_resolve <= instant)
                .map(move |(i, name)| (name.next_resolve, file, i, name.host.clone(), name.port))
        }).collect::<Vec<_>>()
    };
    due.sort_unstable();
    for (_, file, i, host, port) in due.into_iter().take(4) {
        let result = tokio::select! {
            _ = shutdown.changed() => return,
            result = inner.dns_seed_resolver.resolve(&host, port, 8, inner.policy.connect_timeout,
                inner.policy.allow_private_peer_addresses, inner.local_listen) => result,
        };
        let mut a = inner.atlas.lock().await;
        let name = &mut a.bootstrap_files[file][i];
        let outcome = match result {
            Ok(addresses) => {
                let addresses: Vec<_> = addresses.into_iter().filter(|ep| !inner.is_local_endpoint(*ep)).collect();
                if addresses.is_empty() {
                    Err("no admissible bootstrap inventory address")
                } else {
                    name.resolved = addresses.clone();
                    Ok(addresses)
                }
            }
            Err(DnsSeedError::TimedOut) => Err("bootstrap inventory name resolution timed out"),
            Err(DnsSeedError::Unavailable) => Err("bootstrap inventory name resolution failed"),
        };
        name.next_resolve = Instant::now() + Duration::from_secs(if outcome.is_ok() { 120 } else { 60 });
        name.last_error = outcome.as_ref().err().copied();
        let source = format!("bootstrap-file:{file}");
        let retained = a.bootstrap_files[file].iter().flat_map(|name| name.resolved.iter().copied()).collect();
        a.registry.withdraw_source(&source, &retained);
        if let Ok(addresses) = &outcome {
            let ttl = inner.policy.peer_address_ttl.as_secs().max(60);
            for ep in addresses {
                a.registry.admit(*ep, &source, now, ttl);
            }
            request_dial_wake(inner);
        }
        a.health(format!("bootstrap-file-resolution:{file}"), outcome.map(|v| v.len()).map_err(str::to_owned));
    }
}

async fn load_directories(inner: &NodeInner) {
    let (providers, max_bytes, max_peers, interval) = { let a = inner.atlas.lock().await;
        (a.config.directory_providers.clone(), a.config.directory_max_bytes, a.config.directory_max_peers, a.config.refresh_interval_secs) };
    for (i, provider) in providers.into_iter().take(16).enumerate() {
        let source = format!("directory:{i}");
        let now = current_unix_seconds();
        let due = { let a = inner.atlas.lock().await; a.sources.get(&source).is_none_or(|s| now.saturating_sub(s.last_attempt) >= interval.max(10)) };
        if !due { continue; }
        let genesis = inner.atlas.lock().await.genesis;
        let result = if provider.contains("://") { Err("remote directory retrieval disabled; use a bounded local directory file".to_owned()) }
            else { PortablePeerDirectory::load_file(Path::new(&provider), DirectoryValidationPolicy {
                expected_network_id: inner.params.network_id, expected_genesis_hash: Some(&genesis), expected_pq_profile: inner.params.post_quantum_consensus_profile().as_ref(),
                max_bytes, max_peers, now_unix: now, allow_private: inner.policy.allow_private_peer_addresses, local_listener: inner.local_listen,
            }).map_err(|e| e.to_string()) };
        let outcome = match result {
            Ok(directory) => { let mut n = 0; for p in directory.peers { if admit(inner, p.endpoint, &source).await {
                inner.peer_book.lock().await.insert(p.endpoint, now, AddressSource::Relay); n += 1; } } Ok(n) },
            Err(e) => Err(e),
        };
        let mut a = inner.atlas.lock().await; a.health(source, outcome);
    }
}

pub(super) async fn on_connected(inner: &Arc<NodeInner>, address: SocketAddr, inbound: bool, sender: &OutboundSender, services: u64) {
    if !inbound {
        let now = current_unix_seconds(); let mut a = inner.atlas.lock().await;
        if !a.registry.records.contains_key(&address) {
            a.registry.admit(address, "saved", now, 86400);
        }
        a.registry.success(address, now); a.last_success = now;
    }
    if inner.discovery_enabled && services & SERVICE_DHT_V1 != 0 {
        let a = inner.atlas.lock().await;
        if a.config.dht_enabled && a.config.dht_mode != DhtMode::Disabled {
            let _ = sender.try_send(Message::Dht(DhtPacket::Hello(a.record.clone())), &inner.params, &inner.policy);
            inner.dht_wake.notify_one();
        }
    }
}

pub(super) async fn handle_packet(inner: &Arc<NodeInner>, source: SocketAddr, sender: &OutboundSender, packet: DhtPacket) -> Result<(), NodeError> {
    let remote_services = inner.peers.lock().await.get(&source).map(|p| p.info.services).unwrap_or(0);
    if !inner.discovery_enabled || remote_services & SERVICE_DHT_V1 == 0 { return note_protocol_violation(inner, source).await; }
    { let mut a = inner.atlas.lock().await;
        if !a.config.dht_enabled || a.config.dht_mode == DhtMode::Disabled || !a.rate(source, 1) { return Ok(()); } }
    match packet {
        DhtPacket::Hello(Some(record)) => {
            let id = record.dht_id();
            let now = current_unix_seconds();
            let candidate = {
                let mut a = inner.atlas.lock().await;
                a.callbacks.retain(|_, at| now.saturating_sub(*at) < 600);
                if id == a.dht.local_id() || record.endpoints.first().is_none_or(|ep| inner.is_local_endpoint(*ep)) || a.callbacks.len() >= 256 || a.callbacks.get(&id).is_some_and(|at| now.saturating_sub(*at) < 60) { None }
                else if record.validate_metadata(inner.params.network_id, &a.genesis, inner.params.post_quantum_consensus_profile().as_ref(), now,
                    a.config.dht_record_ttl_secs, inner.policy.allow_private_peer_addresses).is_ok() {
                    a.callbacks.insert(id, now); record.endpoints.first().copied()
                } else { None }
            };
            if let Some(endpoint) = candidate {
                let Some(permit) = inner.dht_jobs.clone().try_acquire_owned().ok() else { return Ok(()); };
                let inner2 = inner.clone(); let sender2 = sender.clone();
                spawn_node_task(inner, async move {
                    let _permit = permit;
                    if record.verify_signature().is_err() { return; }
                    let response = query_endpoint(&inner2, endpoint, id, true).await;
                    if let Ok(reply) = response {
                        if reply.responder != id { return; }
                        if let Some(proved) = reply.records.into_iter().find(|r| r.dht_id() == id && r.endpoints.contains(&endpoint) && r.verify_signature().is_ok() && r.sequence >= record.sequence) {
                            let at = current_unix_seconds();
                            let packet = {
                                let mut a = inner2.atlas.lock().await;
                                match a.dht.insert_record(proved.clone(), at, false) {
                                    DhtInsertOutcome::Inserted | DhtInsertOutcome::Updated => a.dht.mark_liveness_success(&id, at),
                                    DhtInsertOutcome::DeferredToReplacement => {}
                                    _ => return,
                                }
                                let payload = reachability_payload(&proved, at);
                                a.identity.sign_discovery_payload(inner2.params.network_id, &a.genesis, inner2.params.post_quantum_consensus_profile().as_ref(), &payload).ok()
                                    .map(|signature| DhtPacket::Reachable { record: proved, observer: a.identity.public_key(), observed_at: at, signature })
                            };
                            if let Some(packet) = packet { let _ = sender2.try_send(Message::Dht(packet), &inner2.params, &inner2.policy); }
                            admit(&inner2, endpoint, &format!("dht:{}", source.ip())).await;
                        }
                    }
                });
            }
        }
        DhtPacket::Hello(None) => {}
        DhtPacket::FindNode { query, target } => {
            let now = current_unix_seconds(); let a = inner.atlas.lock().await;
            let mut records = Vec::new();
            // An unconfirmed server answers callback probes with its own signed proposal only.
            if let Some(r) = &a.record { records.push(r.clone()); }
            if a.serving(inner.policy.allow_private_peer_addresses, now) {
                records.extend(a.dht.lookup_peers_near(&target, MAX_DHT_NODES_PER_RESPONSE - records.len(), now));
            }
            records.truncate(MAX_DHT_NODES_PER_RESPONSE);
            let payload = query_response_payload(query, &records);
            if let Ok(signature) = a.identity.sign_discovery_payload(inner.params.network_id, &a.genesis, inner.params.post_quantum_consensus_profile().as_ref(), &payload) {
                let _ = sender.try_send(Message::Dht(DhtPacket::Nodes { query, records, responder: a.identity.public_key(), signature }), &inner.params, &inner.policy);
            }
        }
        DhtPacket::Nodes { query, records, responder, signature } => {
            let pending = { let mut a = inner.atlas.lock().await;
                if a.pending.get(&query).is_some_and(|(ep, _)| *ep == source) { a.pending.remove(&query) } else { None } };
            if let Some((_, tx)) = pending { let _ = tx.send((records, responder, signature)); }
        }
        DhtPacket::Reachable { record, observer, observed_at, signature } => {
            let now = current_unix_seconds();
            let mut a = inner.atlas.lock().await;
            if now.abs_diff(observed_at) > 600 || a.record.as_ref() != Some(&record) || observer.dht_id(inner.params.network_id, &a.genesis, inner.params.post_quantum_consensus_profile().as_ref()) == a.dht.local_id() { return Ok(()); }
            let payload = reachability_payload(&record, observed_at);
            if observer.verify_discovery_payload(inner.params.network_id, &a.genesis, inner.params.post_quantum_consensus_profile().as_ref(), &payload, &signature).is_ok() {
                let observer_id = observer.dht_id(inner.params.network_id, &a.genesis, inner.params.post_quantum_consensus_profile().as_ref());
                a.observations.retain(|_, (_, at)| now.saturating_sub(*at) < 3600);
                let group = address_group(source);
                let known_group = a.observations.iter()
                    .find_map(|(group, (id, _))| (*id == observer_id).then_some(*group));
                if known_group.is_none_or(|known| known == group)
                    && (a.observations.len() < 32 || a.observations.contains_key(&group))
                {
                    a.observations.insert(group, (observer_id, observed_at.min(now)));
                }
            }
        }
    }
    Ok(())
}

struct DhtReply { responder: DhtId, records: Vec<DhtNodeRecord> }
async fn query_endpoint(inner: &Arc<NodeInner>, address: SocketAddr, target: DhtId, require_new_connection: bool) -> Result<DhtReply, NodeError> {
    if *inner.shutdown.borrow() || inner.network_isolated.load(Ordering::Acquire) != 0
        || inner.is_local_endpoint(address) || !acceptable_learned_address(address, inner.policy.allow_private_peer_addresses) { return Err(NodeError::Discovery("invalid DHT destination".to_owned())); }
    let query = random_u64()?;
    let existing = if require_new_connection {
        None
    } else {
        inner.peers.lock().await.get(&address).filter(|p| p.info.services & SERVICE_DHT_V1 != 0)
            .map(|p| p.sender.clone())
    };
    let mut shutdown = inner.shutdown.subscribe();
    let deadline = inner.policy.connect_timeout.min(Duration::from_secs(8));
    let result = if let Some(sender) = existing {
        let (tx, rx) = oneshot::channel();
        { let mut a = inner.atlas.lock().await; a.pending.retain(|_, (_, tx)| !tx.is_closed()); if a.pending.len() >= MAX_PENDING_DHT { return Err(NodeError::Discovery("DHT pending query limit".to_owned())); } a.pending.insert(query, (address, tx)); }
        let sent = sender.try_send(Message::Dht(DhtPacket::FindNode { query, target }), &inner.params, &inner.policy).is_ok();
        let reply = if sent { tokio::select! { _ = shutdown.changed() => None, r = timeout(deadline, rx) => r.ok().and_then(Result::ok) } } else { None };
        inner.atlas.lock().await.pending.remove(&query);
        reply.ok_or_else(|| NodeError::Discovery("DHT query timed out or disconnected".to_owned()))
    } else {
        tokio::select! {
            _ = shutdown.changed() => Err(NodeError::Shutdown),
            r = timeout(deadline, async {
                let mut stream = TcpStream::connect(address).await?;
                let version = perform_handshake_with_session(&mut stream, inner, random_u64()?).await?;
                if version.services & SERVICE_DHT_V1 == 0 { return Err(NodeError::IncompatiblePeer("DHT capability absent")); }
                write_message(&mut stream, &Message::Dht(DhtPacket::FindNode { query, target }), &inner.params, &inner.policy).await?;
                // Other compatible chain frames may precede the optional DHT response.
                for _ in 0..64 {
                    match read_message(&mut stream, &inner.params, &inner.policy).await? {
                        Message::Dht(DhtPacket::Nodes { query: q, records, responder, signature }) if q == query => return Ok((records, responder, signature)),
                        Message::Ping(n) => write_message(&mut stream, &Message::Pong(n), &inner.params, &inner.policy).await?,
                        _ => {}
                    }
                }
                Err(NodeError::Discovery("DHT response frame limit".to_owned()))
            }) => r.unwrap_or_else(|_| Err(NodeError::Discovery("DHT query timed out".to_owned()))),
        }
    };
    let result = match result {
        Ok((records, responder, signature)) => {
            let genesis = inner.atlas.lock().await.genesis;
            let payload = query_response_payload(query, &records);
            let id = responder.dht_id(inner.params.network_id, &genesis, inner.params.post_quantum_consensus_profile().as_ref());
            if responder.verify_discovery_payload(inner.params.network_id, &genesis, inner.params.post_quantum_consensus_profile().as_ref(), &payload, &signature).is_ok() { Ok(DhtReply { responder: id, records }) }
            else { Err(NodeError::Discovery("invalid DHT response identity proof".to_owned())) }
        }, Err(error) => Err(error),
    };
    { let mut a = inner.atlas.lock().await; a.dht.stats.queries_sent += 1; if result.is_ok() { a.dht.stats.queries_succeeded += 1; } else { a.dht.stats.queries_failed += 1; } }
    result
}

async fn validate_returned(inner: &Arc<NodeInner>, source: SocketAddr, reply: DhtReply) -> Vec<DhtNodeRecord> {
    let now = current_unix_seconds();
    let metadata_valid = { let mut a = inner.atlas.lock().await; let mut valid = Vec::new();
        for r in reply.records.into_iter().take(8) {
            if r.dht_id() != a.dht.local_id()
                && !r.endpoints.iter().any(|ep| inner.is_local_endpoint(*ep))
                && r.services & SERVICE_DHT_V1 != 0 && r.validate_metadata(inner.params.network_id, &a.genesis, inner.params.post_quantum_consensus_profile().as_ref(), now,
                a.config.dht_record_ttl_secs, inner.policy.allow_private_peer_addresses).is_ok() && a.rate(source, 1) { valid.push(r); }
        }
        valid };
    // At most one bounded batch per lookup task; no unbounded worker queue.
    // A cancelled lookup must not leave an unaccounted blocking verifier.
    // Its worker owns the permit until the bounded signature batch finishes.
    let verified = super::dht_lookup_budget::bounded_verification(inner.dht_jobs.clone(), move || {
        metadata_valid.into_iter().filter(|r| r.verify_signature().is_ok()).collect::<Vec<_>>()
    }).await.unwrap_or_default();
    let mut accepted = Vec::new();
    for record in verified {
        let mut a = inner.atlas.lock().await;
        let outcome = a.dht.store_announced_record(record.clone(), now, false);
        if matches!(outcome, DhtInsertOutcome::Inserted | DhtInsertOutcome::Updated) {
            for ep in &record.endpoints { a.registry.admit(*ep, &format!("dht:{}", source.ip()), now, record.expires_at_unix.saturating_sub(now)); }
            if record.dht_id() == reply.responder && record.endpoints.contains(&source) { a.dht.insert_record(record.clone(), now, false); a.dht.mark_liveness_success(&record.dht_id(), now); }
            accepted.push(record);
        }
    }
    accepted
}

async fn iterative_lookup(inner: &Arc<NodeInner>, target: DhtId) -> Vec<DhtNodeRecord> {
    let (seeds, k, alpha) = { let a = inner.atlas.lock().await;
        (a.dht.lookup_peers_near(&target, 20, current_unix_seconds()), a.config.dht_bucket_size, a.config.dht_alpha.min(3)) };
    let mut lookup = IterativeLookup::new(target, seeds, k, alpha, k.saturating_mul(3).min(60));
    // Existing compatible peers are always usable initial contacts, including pure DHT clients.
    let peers = inner.peers.lock().await.iter().filter(|(_,p)| p.info.services & SERVICE_DHT_V1 != 0).map(|(ep,_)| *ep).take(8).collect::<Vec<_>>();
    for source in peers {
        if let Ok(records) = query_endpoint(inner, source, target, false).await { lookup.merge_candidates(validate_returned(inner, source, records).await); }
    }
    while !lookup.is_finished() && !*inner.shutdown.borrow() {
        let batch = lookup.next_batch(); if batch.is_empty() { break; }
        let mut queries = tokio::task::JoinSet::new();
        for record in batch {
            let Some(source) = record.endpoints.first().copied() else { lookup.mark_failure(record.dht_id()); continue; };
            let inner = inner.clone();
            queries.spawn(async move {
                let _permit = inner.dht_jobs.clone().acquire_owned().await.ok();
                let reply = query_endpoint(&inner, source, target, false).await;
                (record.dht_id(), source, reply)
            });
        }
        while let Some(joined) = queries.join_next().await {
            if let Ok((id, source, reply)) = joined {
                match reply {
                    Ok(reply) => { let same_identity = reply.responder == id; let accepted = validate_returned(inner, source, reply).await;
                        if same_identity { inner.atlas.lock().await.dht.mark_liveness_success(&id, current_unix_seconds()); lookup.mark_response(id, accepted); }
                        else { inner.atlas.lock().await.dht.mark_liveness_failure(&id, current_unix_seconds()); lookup.mark_failure(id); lookup.merge_candidates(accepted); } },
                    Err(_) => { inner.atlas.lock().await.dht.mark_liveness_failure(&id, current_unix_seconds()); lookup.mark_failure(id); },
                }
            }
        }
    }
    let records = lookup.discovered_records();
    let mut a = inner.atlas.lock().await; a.dht.stats.refreshes_completed += 1; a.dht.stats.last_refresh_unix = current_unix_seconds(); a.health("dht".to_owned(), Ok(records.len()));
    records
}

pub(super) async fn dht_loop(inner: Arc<NodeInner>) {
    let mut shutdown = inner.shutdown.subscribe();
    let mut last_refresh = 0_u64;
    let mut last_flush = current_unix_seconds();
    let mut last_exchange = 0_u64;
    let mut last_hello = 0_u64;
    loop {
        if *shutdown.borrow() { break; }
        let now = current_unix_seconds();
        let (enabled, interval, local_id, renew) = { let a = inner.atlas.lock().await;
            (a.config.enabled && a.config.dht_enabled && a.config.dht_mode != DhtMode::Disabled,
                a.config.dht_refresh_interval_secs, a.dht.local_id(), a.record.as_ref().is_some_and(|r| r.expires_at_unix.saturating_sub(now) < a.config.dht_record_ttl_secs / 2)) };
        if inner.discovery_enabled && inner.network_isolated.load(Ordering::Acquire) == 0 {
            let (exchange_interval, record) = { let a = inner.atlas.lock().await; (a.config.peer_exchange_interval_secs, a.record.clone()) };
            let senders = inner.peers.lock().await.values().map(|p| (p.info.services, p.sender.clone())).take(32).collect::<Vec<_>>();
            if inner.peer_exchange_enabled && now.saturating_sub(last_exchange) >= exchange_interval.max(10) {
                for (services, sender) in &senders { request_address_sample(&inner, sender, *services).await; }
                last_exchange = now;
            }
            if enabled && now.saturating_sub(last_hello) >= 300 {
                for (services, sender) in &senders { if services & SERVICE_DHT_V1 != 0 { let _ = sender.try_send(Message::Dht(DhtPacket::Hello(record.clone())), &inner.params, &inner.policy); } }
                last_hello = now;
            }
            if enabled && now.saturating_sub(last_refresh) >= if last_refresh == 0 { 0 } else { interval } {
                let _lookup = inner.dht_lookup_jobs.clone().try_acquire_owned().ok();
                if _lookup.is_some() {
                    let mut targets = inner.atlas.lock().await.dht.bucket_refresh_targets(now, interval, random_u64().unwrap_or(now));
                    if targets == vec![local_id] { let mut bytes = local_id.0; let _ = getrandom::fill(&mut bytes); targets = vec![DhtId::from_bytes(bytes)]; }
                    for target in targets.into_iter().take(3) {
                        tokio::select! { _ = shutdown.changed() => break, _ = timeout(DHT_LOOKUP_DEADLINE, iterative_lookup(&inner, target)) => {} }
                    }
                    let probes = inner.atlas.lock().await.dht.stale_bucket_head_probes(now, interval.max(30));
                    for (id, endpoint) in probes.into_iter().take(3) {
                        let reply = query_endpoint(&inner, endpoint, id, false).await;
                        let mut a = inner.atlas.lock().await;
                        if reply.as_ref().is_ok_and(|r| r.responder == id) { a.dht.mark_liveness_success(&id, now); } else { a.dht.mark_liveness_failure(&id, now); }
                    }
                    last_refresh = now;
                }
            }
        }
        { let mut a = inner.atlas.lock().await;
            a.registry.prune(now); a.dht.prune_expired(now);
            a.pending.retain(|_, (_, tx)| !tx.is_closed());
            a.observations.retain(|_, (_, at)| now.saturating_sub(*at) < 3600);
            if renew { let _ = a.renew_record(&inner.params, inner.local_announce, inner.policy.allow_private_peer_addresses); }
            if now.saturating_sub(last_flush) >= 30 { a.persist(); last_flush = now; }
        }
        tokio::select! { _ = shutdown.changed() => break, _ = inner.dht_wake.notified() => { last_refresh = 0; }, _ = tokio::time::sleep(Duration::from_secs(2)) => {} }
    }
    inner.atlas.lock().await.persist();
}

impl NodeHandle {
    pub(super) async fn ensure_discovery_mining_ready(&self) -> Result<(), NodeError> {
        if self.inner.params.network == Network::Mainnet && self.inner.require_sync_for_mining {
            let snapshot = self.snapshot().await;
            // Preserve the conservative mining gate for an unresolved higher
            // handshake claim without counting that claim as validated history.
            if snapshot.sync_status != SyncStatus::Connected
                || snapshot.best_advertised_peer_height.is_some_and(|height| height > snapshot.height)
                || self.inner.pending_requests.lock().await.len() > 0
            {
                return Err(NodeError::NotSynchronized);
            }
        }
        Ok(())
    }
    pub async fn peer_directory_records(&self) -> Vec<PeerMetadata> { self.inner.atlas.lock().await.registry.records.values().cloned().collect() }
    pub async fn discovery_sources(&self) -> Vec<DiscoverySourceStatus> { self.inner.atlas.lock().await.sources.values().filter(|s| !s.source.starts_with("directory-attempt:")).cloned().collect() }
    pub async fn discovery_status(&self) -> DiscoveryStatus {
        let snapshot = self.snapshot().await;
        let peers = self.peer_info().await;
        let groups: BTreeSet<_> = peers.iter().map(|p| address_group(p.address)).collect();
        let a = self.inner.atlas.lock().await;
        let pending = self.inner.pending_requests.lock().await.len();
        let advertised_ahead = snapshot.best_advertised_peer_height.is_some_and(|height| height > snapshot.height);
        let ready = snapshot.sync_status == SyncStatus::Connected && !advertised_ahead && pending == 0;
        let state = if !a.config.enabled { "DISCOVERY_DISABLED" } else if peers.is_empty() || snapshot.sync_status == SyncStatus::NoPeers {
            if snapshot.outbound_connecting > 0 { "CONNECTING" }
            else if a.last_success > 0 { "NETWORK_PARTITION_SUSPECTED" }
            else if a.registry.records.values().any(|r| r.last_attempt == 0 && !r.rejected) { "DISCOVERING" }
            else { "NO_REACHABLE_PEERS" }
        } else if snapshot.sync_status == SyncStatus::Synchronizing || pending > 0 { "SYNCHRONISING" }
        else if advertised_ahead { "PEER_TIP_UNVERIFIED" }
        else if groups.len() < 2 && peers.len() > 1 { "INSUFFICIENT_DIVERSITY" }
        else if a.sources.values().any(|s| s.error.is_some()) { "DISCOVERY_DEGRADED" } else { "NORMAL_OPERATION" };
        DiscoveryStatus { state: state.to_owned(), candidates: a.registry.records.len(), verified: a.registry.records.values().filter(|r| r.last_negotiated > 0).count(),
            inbound: snapshot.inbound_peers, outbound: snapshot.outbound_peers, network_groups: groups.len(), last_success: a.last_success,
            dht_mode: if !a.config.enabled || !a.config.dht_enabled || a.config.dht_mode == DhtMode::Disabled { "disabled" } else if a.serving(self.inner.policy.allow_private_peer_addresses, current_unix_seconds()) { "server" } else { "client" }.to_owned(),
            dht_identity: a.dht.local_id(), public_reachability_observations: a.observations.len(), dht: a.dht.stats,
            outbound_explorations: a.outbound_explorations,
            mining_ready: self.inner.mining_enabled && (self.inner.params.network != Network::Mainnet || !a.config.require_sync_for_mining || ready),
            sync_status: snapshot.sync_status.to_string(), local_height: snapshot.height, best_known_peer_height: snapshot.best_known_peer_height, best_advertised_peer_height: snapshot.best_advertised_peer_height }
    }
    pub async fn discovery_refresh(&self) {
        { let mut o = self.inner.outbound.lock().await; for s in &mut o.bootstrap { s.next_resolve = Instant::now(); } for s in &mut o.dns_seeds { s.next_resolve = Instant::now(); } }
        { let mut a = self.inner.atlas.lock().await; for s in a.sources.values_mut() {
                if s.source.starts_with("directory:") || s.source.starts_with("bootstrap-file:") { s.last_attempt = 0; }
            }
            for name in a.bootstrap_files.iter_mut().flatten() {
                name.next_resolve = Instant::now();
            }
        }
        self.inner.discovery_wake.notify_one(); self.inner.dht_wake.notify_one(); request_dial_wake(&self.inner);
    }
    pub async fn dht_lookup(&self, target: DhtId) -> Result<Vec<DhtNodeRecord>, NodeError> {
        if !self.inner.dht_enabled { return Err(NodeError::Discovery("DHT disabled".to_owned())); }
        let deadline = tokio::time::Instant::now() + DHT_LOOKUP_DEADLINE;
        super::dht_lookup_budget::bounded_lookup(
            &self.inner.dht_lookup_requests, &self.inner.dht_lookup_jobs,
            self.inner.shutdown.subscribe(), deadline, iterative_lookup(&self.inner, target),
        ).await.map_err(|error| NodeError::Discovery(match error {
            super::dht_lookup_budget::LookupFailure::Capacity => "DHT lookup request limit",
            super::dht_lookup_budget::LookupFailure::Closed => "DHT lookup slot closed",
            super::dht_lookup_budget::LookupFailure::Deadline => "DHT lookup deadline",
            super::dht_lookup_budget::LookupFailure::Shutdown => "DHT lookup shutdown",
        }.to_owned()))
    }
    pub async fn rotate_network_identity(&self) -> Result<DhtId, NodeError> {
        let mut a = self.inner.atlas.lock().await; let path = a.identity_path.clone();
        a.identity.rotate(path.as_deref()).map_err(|e| NodeError::Discovery(e.to_string()))?;
        let id = a.identity.dht_id(self.inner.params.network_id, &a.genesis, self.inner.params.post_quantum_consensus_profile().as_ref());
        a.dht.rotate_local_id(id); a.observations.clear();
        a.renew_record(&self.inner.params, self.inner.local_announce, self.inner.policy.allow_private_peer_addresses)?; a.persist();
        Ok(id)
    }
    pub async fn remove_peer(&self, address: SocketAddr) {
        self.inner.atlas.lock().await.registry.reject(address); self.inner.outbound.lock().await.operator.remove(&address);
        self.inner.peer_book.lock().await.retain(|p| p.address != address); self.disconnect_peer(address).await;
    }
    pub async fn import_peer_directory(&self, path: &Path) -> Result<usize, NodeError> {
        let (genesis, max_bytes, max_peers) = { let a = self.inner.atlas.lock().await; (a.genesis, a.config.directory_max_bytes, a.config.directory_max_peers) };
        let directory = PortablePeerDirectory::load_file(path, DirectoryValidationPolicy { expected_network_id: self.inner.params.network_id, expected_genesis_hash: Some(&genesis),
            expected_pq_profile: self.inner.params.post_quantum_consensus_profile().as_ref(), max_bytes, max_peers, now_unix: current_unix_seconds(), allow_private: self.inner.policy.allow_private_peer_addresses, local_listener: self.inner.local_listen })
            .map_err(|e| NodeError::Discovery(e.to_string()))?;
        let mut count = 0;
        let source = "directory:manual";
        for peer in directory.peers { if admit(&self.inner, peer.endpoint, source).await { self.inner.peer_book.lock().await.insert(peer.endpoint, current_unix_seconds(), AddressSource::Relay); count += 1; } }
        self.inner.atlas.lock().await.persist(); request_dial_wake(&self.inner); Ok(count)
    }
    pub async fn export_peer_directory(&self, path: &Path) -> Result<usize, NodeError> {
        let a = self.inner.atlas.lock().await; let now = current_unix_seconds();
        let peers: Vec<_> = a.registry.records.values().filter(|r| !r.rejected && r.last_negotiated > 0 && crate::network::discovery::publicly_routable(r.endpoint.ip()))
            .take(a.config.directory_max_peers).map(|r| PortablePeerEntry { endpoint: r.endpoint, last_verified_unix: r.last_negotiated, capabilities: vec!["p2p-v1".to_owned()], identity: None }).collect();
        let n = peers.len();
        PortablePeerDirectory { format_version: PEER_DIRECTORY_FORMAT_VERSION, network_id: self.inner.params.network_id.to_owned(), genesis_hash: Some(a.genesis), generated_at_unix: now,
            expires_at_unix: now + 86400, peers, provider_identity: None, provider_signature: None }.write_atomic(path).map_err(|e| NodeError::Discovery(e.to_string()))?;
        Ok(n)
    }
    pub async fn discovery_config_json(&self) -> String {
        let a = self.inner.atlas.lock().await;
        format!("{{\"enabled\":{},\"dht_enabled\":{},\"dht_mode\":\"{}\",\"connection_target\":{},\"peerbook_capacity\":{},\"use_saved_peers\":{},\"remote_directories_enabled\":false,\"require_sync_for_mining\":{}}}",
            a.config.enabled, a.config.dht_enabled, a.config.dht_mode.as_str(), a.config.connection_target, a.config.peerbook_capacity, a.config.use_saved_peers, a.config.require_sync_for_mining)
    }
}
