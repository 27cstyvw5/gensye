//! Minimal line-oriented, loopback-only development control protocol.

use core::fmt;
use std::{io, net::SocketAddr, sync::Arc, time::Duration};

use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::{OwnedSemaphorePermit, Semaphore},
};

use crate::{
    AUTHORIZATION_SUITE_PROFILE_VERSION, Address, Amount, ConsensusError, Hash256, NodeError,
    NodeHandle, authorization_suite_profile_description,
    network::{decode_block, decode_transaction, encode_block},
    release,
};

// A DEVNET block can be 4 MB. Hex plus bounded fee metadata must fit in a
// single response, while this ceiling still bounds each connection's memory.
const MAX_RPC_LINE: usize = 8_500_000;
/// Aggregate bytes retained while loopback clients are still constructing a
/// request. This prevents the connection limit from multiplying the maximum
/// line allocation under partial-request pressure.
const MAX_RPC_BUFFERED_REQUEST_BYTES: usize = MAX_RPC_LINE;
/// Loopback control is intentionally small and bounded: a local stalled
/// client must not create an unbounded number of tasks retaining node state.
const MAX_RPC_CONNECTIONS: usize = 32;
const RPC_REQUEST_TIMEOUT: Duration = Duration::from_secs(15);
const RPC_EXECUTION_TIMEOUT: Duration = Duration::from_secs(30);
/// A response must not indefinitely retain a lifecycle task after shutdown,
/// but a command that has already been accepted still needs a chance to
/// acknowledge its outcome (notably `stop`).
const RPC_RESPONSE_WRITE_TIMEOUT: Duration = Duration::from_secs(1);

#[derive(Debug)]
pub enum RpcError {
    Io(io::Error),
    PublicBindRefused,
    RequestTooLarge,
    RequestCapacityExceeded,
    RequestTimedOut,
    InvalidRequest(String),
    MiningCode(&'static str),
    Node(NodeError),
}

impl fmt::Display for RpcError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(error) => write!(f, "RPC I/O failed: {error}"),
            Self::PublicBindRefused => f.write_str("RPC must bind to a loopback address"),
            Self::RequestTooLarge => f.write_str("RPC request exceeds the local limit"),
            Self::RequestCapacityExceeded => {
                f.write_str("RPC request capacity is temporarily exhausted")
            }
            Self::RequestTimedOut => f.write_str("RPC request timed out"),
            Self::InvalidRequest(error) => write!(f, "invalid RPC request: {error}"),
            Self::MiningCode(code) => write!(f, "code={code}"),
            Self::Node(error) => write!(f, "{error}"),
        }
    }
}

impl std::error::Error for RpcError {}
impl From<io::Error> for RpcError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}
impl From<NodeError> for RpcError {
    fn from(error: NodeError) -> Self {
        Self::Node(error)
    }
}

pub async fn start_rpc(handle: NodeHandle, address: SocketAddr) -> Result<SocketAddr, RpcError> {
    if !address.ip().is_loopback() {
        return Err(RpcError::PublicBindRefused);
    }
    let listener = TcpListener::bind(address).await?;
    let actual = listener.local_addr()?;
    let listener_handle = handle.clone();
    let connections = Arc::new(Semaphore::new(MAX_RPC_CONNECTIONS));
    let request_bytes = Arc::new(Semaphore::new(MAX_RPC_BUFFERED_REQUEST_BYTES));
    handle.spawn_lifecycle_task(async move {
        let mut shutdown = listener_handle.shutdown_receiver();
        loop {
            if *shutdown.borrow() {
                break;
            }
            let accepted = tokio::select! {
                changed = shutdown.changed() => {
                    let _ = changed;
                    break;
                }
                accepted = tokio::time::timeout(Duration::from_millis(100), listener.accept()) => accepted,
            };
            match accepted {
                Ok(Ok((stream, remote))) if remote.ip().is_loopback() => {
                    let Ok(connection_permit) = connections.clone().try_acquire_owned() else {
                        // Dropping the stream immediately bounds the amount of
                        // control-plane work a local process can reserve.
                        continue;
                    };
                    let connection_handle = listener_handle.clone();
                    let task_handle = connection_handle.clone();
                    let task_request_bytes = request_bytes.clone();
                    connection_handle.spawn_lifecycle_task(async move {
                        let _connection_permit = connection_permit;
                        if let Err(error) =
                            serve_connection(stream, task_handle, task_request_bytes).await
                        {
                            eprintln!("RPC request failed: {error}");
                        }
                    });
                }
                Ok(Ok(_)) => {}
                Ok(Err(error)) => eprintln!("RPC accept failed: {error}"),
                Err(_) => {}
            }
        }
    });
    Ok(actual)
}

async fn serve_connection(
    mut stream: TcpStream,
    handle: NodeHandle,
    request_bytes: Arc<Semaphore>,
) -> Result<(), RpcError> {
    let mut shutdown = handle.shutdown_receiver();
    if *shutdown.borrow() {
        return Ok(());
    }
    let request = tokio::select! {
        changed = shutdown.changed() => {
            let _ = changed;
            return Ok(());
        }
        request = tokio::time::timeout(
            RPC_REQUEST_TIMEOUT,
            read_line_bounded(&mut stream, Some(&request_bytes)),
        ) => {
            request.map_err(|_| RpcError::RequestTimedOut)??
        }
    };
    // Receipt of a complete line does not grant an unlimited connection slot.
    // Blocking validation/commit workers retain their own guards and finish
    // safely if this joiner times out. A timed-out write has an unknown outcome
    // and clients must reconcile it before claiming acceptance.
    let response = match execute_bounded(&handle, request.trim(), RPC_EXECUTION_TIMEOUT).await {
        Ok(value) => format!("OK {value}\n"),
        Err(error) => format!("ERR {error}\n"),
    };
    tokio::time::timeout(
        RPC_RESPONSE_WRITE_TIMEOUT,
        stream.write_all(response.as_bytes()),
    )
    .await
    .map_err(|_| RpcError::RequestTimedOut)??;
    Ok(())
}

async fn execute_bounded(
    handle: &NodeHandle,
    request: &str,
    budget: Duration,
) -> Result<String, RpcError> {
    tokio::time::timeout(budget, execute(handle, request))
        .await
        .map_err(|_| RpcError::RequestTimedOut)?
}

async fn read_line_bounded(
    stream: &mut TcpStream,
    request_bytes: Option<&Arc<Semaphore>>,
) -> Result<String, RpcError> {
    let mut bytes = Vec::new();
    // Permits remain live for the full read, so partial requests from many
    // loopback clients cannot multiply the per-line allocation cap.
    let mut byte_permits = Vec::new();
    let mut raw_len = 0_usize;
    loop {
        let mut chunk = [0_u8; 8192];
        let count = stream.read(&mut chunk).await?;
        let end = chunk[..count]
            .iter()
            .position(|byte| *byte == b'\n')
            .unwrap_or(count);
        raw_len = raw_len.saturating_add(end);
        if raw_len >= MAX_RPC_LINE {
            return Err(RpcError::RequestTooLarge);
        }
        let retained = chunk[..end].iter().filter(|byte| **byte != b'\r').count();
        if retained != 0
            && let Some(request_bytes) = request_bytes
        {
            byte_permits.push(reserve_request_bytes(request_bytes.clone(), retained)?);
        }
        bytes.extend(chunk[..end].iter().copied().filter(|byte| *byte != b'\r'));
        if count == 0 || end != count {
            break;
        }
    }
    String::from_utf8(bytes)
        .map_err(|_| RpcError::InvalidRequest("request is not UTF-8".to_owned()))
}

fn reserve_request_bytes(
    request_bytes: Arc<Semaphore>,
    bytes: usize,
) -> Result<OwnedSemaphorePermit, RpcError> {
    let permits = u32::try_from(bytes).map_err(|_| RpcError::RequestTooLarge)?;
    request_bytes
        .try_acquire_many_owned(permits)
        .map_err(|_| RpcError::RequestCapacityExceeded)
}

async fn execute(handle: &NodeHandle, request: &str) -> Result<String, RpcError> {
    for (prefix, export) in [("peer import ", false), ("peer export ", true)] {
        if let Some(path) = request.trim().strip_prefix(prefix) {
            let path = path.trim().trim_matches('"');
            if path.is_empty() || path.len() > 4096 { return Err(RpcError::InvalidRequest("invalid local directory path".to_owned())); }
            let n = if export { handle.export_peer_directory(std::path::Path::new(path)).await? }
                else { handle.import_peer_directory(std::path::Path::new(path)).await? };
            return Ok(format!("{}={n}", if export { "exported" } else { "imported" }));
        }
    }
    let parts: Vec<&str> = request.split_ascii_whitespace().collect();
    match parts.as_slice() {
        ["discovery", "status"] | ["dht", "status"] => Ok(handle.discovery_status().await.to_json()),
        ["discovery", "refresh"] | ["dht", "refresh"] => { handle.discovery_refresh().await; Ok("refresh_requested".to_owned()) },
        ["discovery", "config"] => Ok(handle.discovery_config_json().await),
        ["identity", "rotate"] => Ok(format!("networking_identity={}", handle.rotate_network_identity().await?)),
        ["discovery", "sources"] => {
            use crate::network::json::JsonValue;
            let entries = handle.discovery_sources().await.into_iter().map(|source| {
                let mut m = std::collections::BTreeMap::new();
                m.insert("source".to_owned(), JsonValue::String(source.source));
                m.insert("attempts".to_owned(), JsonValue::Unsigned(source.attempts));
                m.insert("failures".to_owned(), JsonValue::Unsigned(source.failures));
                m.insert("candidates".to_owned(), JsonValue::Unsigned(source.candidates));
                m.insert("last_success".to_owned(), JsonValue::Unsigned(source.last_success));
                m.insert("error".to_owned(), source.error.map(JsonValue::String).unwrap_or(JsonValue::Null));
                JsonValue::Object(m)
            }).collect();
            Ok(JsonValue::Array(entries).to_compact_string())
        }
        ["peer", "list"] => {
            use crate::network::json::JsonValue;
            let entries = handle.peer_directory_records().await.into_iter().map(|peer| {
                let mut m = std::collections::BTreeMap::new();
                m.insert("endpoint".to_owned(), JsonValue::String(peer.endpoint.to_string()));
                m.insert("family".to_owned(), JsonValue::String(if peer.endpoint.is_ipv4() { "ipv4" } else { "ipv6" }.to_owned()));
                m.insert("first_seen".to_owned(), JsonValue::Unsigned(peer.first_seen));
                m.insert("last_seen".to_owned(), JsonValue::Unsigned(peer.last_seen));
                m.insert("last_attempt".to_owned(), JsonValue::Unsigned(peer.last_attempt));
                m.insert("last_success".to_owned(), JsonValue::Unsigned(peer.last_success));
                m.insert("last_negotiated".to_owned(), JsonValue::Unsigned(peer.last_negotiated));
                m.insert("failures".to_owned(), JsonValue::Unsigned(peer.failures as u64));
                m.insert("expires_at".to_owned(), JsonValue::Unsigned(peer.expires_at));
                m.insert("retry_at".to_owned(), JsonValue::Unsigned(peer.retry_at));
                m.insert("pinned".to_owned(), JsonValue::Bool(peer.pinned));
                m.insert("rejected".to_owned(), JsonValue::Bool(peer.rejected));
                m.insert("sources".to_owned(), JsonValue::Array(peer.sources.into_iter().map(JsonValue::String).collect()));
                JsonValue::Object(m)
            }).collect();
            Ok(JsonValue::Array(entries).to_compact_string())
        }
        ["peer", action, endpoint] if ["add", "connect", "remove", "disconnect"].contains(action) => {
            let address = endpoint.parse::<SocketAddr>().map_err(|e| RpcError::InvalidRequest(e.to_string()))?;
            if address.port() == 0 || address.ip().is_unspecified() || address.ip().is_multicast() { return Err(RpcError::InvalidRequest("endpoint must be dialable".to_owned())); }
            match *action {
                "add" | "connect" => handle.add_peer(address).await,
                "remove" => handle.remove_peer(address).await,
                "disconnect" => handle.disconnect_peer(address).await,
                _ => unreachable!(),
            }
            Ok(format!("{action} {address}"))
        }

        ["getstateproof", domain, txid, index] if *domain == "utxo" || *domain == "spent" => {
            let point = crate::OutPoint {
                txid: Hash256::from_hex(txid)
                    .map_err(|e| RpcError::InvalidRequest(e.to_string()))?,
                output_index: index
                    .parse()
                    .map_err(|_| RpcError::InvalidRequest("invalid output index".into()))?,
            };
            let key = if *domain == "utxo" {
                crate::membership::MembershipKey::live_utxo(&point)
            } else {
                crate::membership::MembershipKey::spent_outpoint(&point)
            };
            consensus_proof_response(handle, key).await
        }
        ["getstateproof", "seen", txid] => {
            let id =
                Hash256::from_hex(txid).map_err(|e| RpcError::InvalidRequest(e.to_string()))?;
            consensus_proof_response(
                handle,
                crate::membership::MembershipKey::seen_transaction(id),
            )
            .await
        }
        ["gethistorycommitment"] => {
            let anchor = handle
                .history_commitment()
                .await
                .map_err(RpcError::InvalidRequest)?;
            Ok(format!(
                "tip={} height={} spent_root={} seen_root={} commitment={} header_committed=false",
                anchor.tip,
                anchor.height,
                anchor.spent_root,
                anchor.seen_root,
                hex_encode(&anchor.encode())
            ))
        }
        ["getspentproof", txid, index] => {
            let point = crate::OutPoint {
                txid: Hash256::from_hex(txid)
                    .map_err(|_| RpcError::InvalidRequest("invalid txid".to_owned()))?,
                output_index: index
                    .parse()
                    .map_err(|_| RpcError::InvalidRequest("invalid output index".to_owned()))?,
            };
            history_proof_response(
                handle,
                crate::membership::MembershipKey::spent_outpoint(&point),
            )
            .await
        }
        ["getseenproof", txid] => {
            let txid = Hash256::from_hex(txid)
                .map_err(|_| RpcError::InvalidRequest("invalid txid".to_owned()))?;
            history_proof_response(
                handle,
                crate::membership::MembershipKey::seen_transaction(txid),
            )
            .await
        }
        ["getutxocommitment"] => {
            let anchor = handle
                .live_utxo_commitment()
                .await
                .map_err(RpcError::InvalidRequest)?;
            Ok(format!(
                "tip={} height={} root={} commitment={} header_committed=false",
                anchor.tip,
                anchor.height,
                anchor.utxo_root,
                hex_encode(&anchor.encode())
            ))
        }
        ["getutxoproof", txid, index] => {
            let outpoint = crate::OutPoint {
                txid: Hash256::from_hex(txid)
                    .map_err(|_| RpcError::InvalidRequest("invalid txid".to_owned()))?,
                output_index: index
                    .parse()
                    .map_err(|_| RpcError::InvalidRequest("invalid output index".to_owned()))?,
            };
            let proof = handle
                .live_utxo_proof(outpoint)
                .await
                .map_err(RpcError::InvalidRequest)?;
            Ok(format!(
                "tip={} height={} root={} included={} proof={} header_committed=false",
                proof.commitment.tip,
                proof.commitment.height,
                proof.commitment.utxo_root,
                proof.value.is_some(),
                hex_encode(
                    &proof
                        .encode()
                        .map_err(|error| RpcError::InvalidRequest(error.to_string()))?
                )
            ))
        }
        ["status"] | ["getinfo"] => {
            let info = handle.snapshot().await;
            let params = handle.params();
            Ok(format!(
                concat!(
                    "version={} release={} source_commit={} source_tree={} build_target={} ",
                    "network={} network_id={} network_magic={} pq_consensus_profile={} protocol=1 pq_activation_height={} pq_new_output_activation_height={} pq_mandatory_spending_activation_height={} pq_slh_activation_height={} state_commitment_activation_height={} asert_recovery_height={} titan_activation_height={} group_activation_height={} pq_budget_height={} pq_tx_verification_limit={} pq_block_verification_limit={} pq_authorization_suite_profile={} pq_authorization_suites={} genesis={} height={} bestblockhash={} ",
                    "cumulativework={} current_target={} current_work={} peers={} inbound_peers={} outbound_peers={} ",
                    "pending_inbound_handshakes={} inbound_per_ip_rejections={} best_advertised_peer_height={} best_known_peer_height={} sync_status={} ",
                    "inbound_global_established_rejections={} inbound_global_pending_rejections={} inbound_source_pending_rejections={} inbound_source_established_rejections={} inbound_diversity_reserve_rejections={} inbound_discouraged_rejections={} inbound_handshake_failures={} inbound_duplicate_rejections={} ",
                    "mining_enabled={} db_write_state={} reorganizations_since_start={} ",
                    "mempool_transactions={} mempool_bytes={} mempool_transaction_limit={} mempool_byte_limit={} ",
                    "orphan_blocks={} orphan_bytes={} orphan_byte_limit={} uptime_seconds={} db_path={} db_bytes={}"
                ),
                release::version(),
                release::release_id(),
                release::source_commit(),
                release::source_tree(),
                release::build_target(),
                params.network,
                params.network_id,
                hex_encode(&params.magic),
                params
                    .post_quantum_consensus_profile()
                    .map_or_else(|| "none".to_owned(), |profile| profile.to_string()),
                params
                    .post_quantum_activation_height
                    .map_or_else(|| "none".to_owned(), |height| height.to_string()),
                params
                    .post_quantum_new_output_activation_height
                    .map_or_else(|| "none".to_owned(), |height| height.to_string()),
                params
                    .post_quantum_mandatory_spending_activation_height
                    .map_or_else(|| "none".to_owned(), |height| height.to_string()),
                params
                    .post_quantum_slh_dsa_activation_height
                    .map_or_else(|| "none".to_owned(), |h| h.to_string()),
                params
                    .state_commitment_activation_height
                    .map_or_else(|| "none".to_owned(), |h| h.to_string()),
                params
                    .asert_recovery
                    .map_or_else(|| "none".to_owned(), |r| r.activation_height.to_string()),
                params.titan_activation_height
                    .map_or_else(|| "none".to_owned(), |height| height.to_string()),
                params.group_activation_height
                    .map_or_else(|| "none".to_owned(), |height| height.to_string()),
                info.height.saturating_add(1),
                params.max_post_quantum_inputs_at(info.height.saturating_add(1)),
                params.max_post_quantum_inputs_per_block_at(info.height.saturating_add(1)),
                AUTHORIZATION_SUITE_PROFILE_VERSION,
                authorization_suite_profile_description(),
                info.genesis_hash,
                info.height,
                info.best_hash,
                info.cumulative_work,
                info.current_target,
                info.current_work,
                info.peer_count,
                info.inbound_peers,
                info.outbound_peers,
                info.pending_inbound_handshakes,
                info.inbound_per_ip_rejections,
                info.best_advertised_peer_height.map_or_else(|| "unknown".to_owned(), |height| height.to_string()),
                info.best_known_peer_height
                    .map(|height| height.to_string())
                    .unwrap_or_else(|| "unknown".to_owned()),
                info.sync_status,
                info.inbound_admission_rejections.global_established,
                info.inbound_admission_rejections.global_pending,
                info.inbound_admission_rejections.source_pending,
                info.inbound_admission_rejections.source_established,
                info.inbound_admission_rejections.diversity_reserve,
                info.inbound_admission_rejections.discouraged,
                info.inbound_admission_rejections.handshake_failed,
                info.inbound_admission_rejections.duplicate,
                u8::from(info.mining_enabled),
                info.db_write_state,
                info.reorganizations_since_start,
                info.mempool_count,
                info.mempool_bytes,
                info.mempool_transaction_limit,
                info.mempool_byte_limit,
                info.orphan_block_count,
                info.orphan_bytes,
                info.orphan_byte_limit,
                info.uptime_seconds,
                info.db_path
                    .as_ref()
                    .map(|path| status_value(&path.display().to_string()))
                    .unwrap_or_else(|| "ephemeral".to_owned()),
                info.db_bytes
                    .map(|bytes| bytes.to_string())
                    .unwrap_or_else(|| "unknown".to_owned())
            ))
        }
        ["getblockchaininfo"] => {
            let info = handle.snapshot().await;
            let params = handle.params();
            Ok(format!(
                "network={} protocol=1 height={} bestblockhash={} genesis={} cumulativework={} current_target={} current_work={} peers={} mempool={}",
                params.network,
                info.height,
                info.best_hash,
                info.genesis_hash,
                info.cumulative_work,
                info.current_target,
                info.current_work,
                info.peer_count,
                info.mempool_count
            ))
        }
        ["getblockcount"] => Ok(handle.snapshot().await.height.to_string()),
        ["getbestblockhash"] => Ok(handle.snapshot().await.best_hash.to_string()),
        ["getblockhash", height] => {
            let height = height
                .parse::<u64>()
                .map_err(|_| RpcError::InvalidRequest("invalid block height".to_owned()))?;
            handle
                .block_hash_at_height(height)
                .await
                .map(|hash| hash.to_string())
                .ok_or(NodeError::NotFound)
                .map_err(RpcError::Node)
        }
        ["getpeerinfo"] => {
            let peers = handle.peer_info().await;
            Ok(peers
                .iter()
                .map(|peer| {
                    let (height, hash) = peer.validated_header
                        .unwrap_or((peer.reported_height, peer.reported_best_hash));
                    let source = if peer.validated_header.is_some() {
                        "validated_header"
                    } else {
                        "handshake"
                    };
                    let block = peer.validated_block.map_or_else(
                        || "unknown".to_owned(),
                        |(height, hash)| format!("{height}@{hash}"),
                    );
                    let canonical = peer.validated_block_is_canonical.map_or_else(
                        || "unknown".to_owned(),
                        |canonical| canonical.to_string(),
                    );
                    format!(
                        "{}:{}:height={height}:best={hash}:height_source={source}:advertised_height={}:advertised_best={}:validated_block={block}:canonical={canonical}",
                        peer.address,
                        if peer.inbound { "in" } else { "out" },
                        peer.reported_height,
                        peer.reported_best_hash,
                    )
                })
                .collect::<Vec<_>>()
                .join(","))
        }
        ["getnetworkinfo"] => {
            let info = handle.network_info().await;
            Ok(format!(
                concat!(
                    "inbound_peers={} outbound_peers={} outbound_connecting={} outbound_target={} ",
                    "known_peer_addresses={} eligible_peer_addresses={} pending_object_requests={} ",
                    "retried_object_requests={} discovery_enabled={} network_isolated={} peer_book_path={}"
                ),
                info.inbound_peers,
                info.outbound_peers,
                info.outbound_connecting,
                info.outbound_target,
                info.known_peer_addresses,
                info.eligible_peer_addresses,
                info.pending_object_requests,
                info.retried_object_requests,
                u8::from(info.discovery_enabled),
                u8::from(info.network_isolated),
                info.peer_book_path
                    .as_ref()
                    .map(|path| path.display().to_string())
                    .unwrap_or_else(|| "ephemeral".to_owned())
            ))
        }
        ["getaddressbook"] => {
            let peers = handle.known_peers().await;
            Ok(peers
                .iter()
                .map(|peer| {
                    format!(
                        "{}:last_seen={}:last_success={}:failures={}:source={:?}",
                        peer.address,
                        peer.last_seen_unix,
                        peer.last_success_unix,
                        peer.failures,
                        peer.source
                    )
                })
                .collect::<Vec<_>>()
                .join(","))
        }
        ["addpeer", address] => {
            let address = address
                .parse::<SocketAddr>()
                .map_err(|error| RpcError::InvalidRequest(error.to_string()))?;
            handle.add_peer(address).await;
            Ok(format!("added {address}"))
        }
        ["disconnectpeer", address] => {
            let address = address
                .parse::<SocketAddr>()
                .map_err(|error| RpcError::InvalidRequest(error.to_string()))?;
            handle.disconnect_peer(address).await;
            Ok(format!("disconnecting {address}"))
        }
        ["setnetworkisolated", value] => {
            let isolated = match *value {
                "0" | "false" | "off" => false,
                "1" | "true" | "on" => true,
                _ => {
                    return Err(RpcError::InvalidRequest(
                        "expected 0, 1, true, false, on, or off".to_owned(),
                    ));
                }
            };
            handle.set_network_isolated(isolated).await;
            Ok(format!("network_isolated={}", u8::from(isolated)))
        }
        ["getmempoolinfo"] => {
            let info = handle.snapshot().await;
            Ok(format!(
                "size={} bytes={} transaction_limit={} byte_limit={}",
                info.mempool_count,
                info.mempool_bytes,
                info.mempool_transaction_limit,
                info.mempool_byte_limit
            ))
        }
        ["getrawmempool"] => Ok(handle
            .mempool_ids()
            .await
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(",")),
        ["getblock", hash] => {
            let hash = Hash256::from_hex(hash)
                .map_err(|error| RpcError::InvalidRequest(error.to_string()))?;
            let block = handle.get_block(hash).await.ok_or(NodeError::NotFound)?;
            Ok(hex_encode(&encode_block(&block)))
        }
        ["gettransaction", id] => {
            let id = Hash256::from_hex(id)
                .map_err(|error| RpcError::InvalidRequest(error.to_string()))?;
            let transaction = handle
                .get_transaction(id)
                .await
                .ok_or(NodeError::NotFound)?;
            Ok(hex_encode(&transaction.consensus_encode()))
        }
        ["gettransactioninfo", id] => {
            let id = Hash256::from_hex(id)
                .map_err(|error| RpcError::InvalidRequest(error.to_string()))?;
            let transaction = handle.get_transaction(id).await.ok_or(NodeError::NotFound)?;
            let authorization = crate::group::authorization_summary(&transaction)
                .map_err(|error| RpcError::InvalidRequest(error.to_string()))?;
            let mode = authorization.map_or_else(
                || "authorization=ordinary".to_owned(),
                |(groups, work)| format!("authorization=GROUP groups={groups} verification_units={work}"),
            );
            Ok(format!(
                "txid={id} version={} inputs={} outputs={} bytes={} {mode}",
                transaction.version, transaction.inputs.len(), transaction.outputs.len(),
                transaction.encoded_len(),
            ))
        }
        ["submittransaction", encoded] => {
            let params = handle.params();
            let bytes = hex_decode(encoded)?;
            let transaction = decode_transaction(&bytes, params)
                .map_err(|error| RpcError::InvalidRequest(error.to_string()))?;
            Ok(handle.submit_transaction(transaction).await?.to_string())
        }
        ["getblocktemplate", address] => {
            let params = handle.params();
            let recipient = match Address::decode(address, params.address_prefix) {
                Ok(address) => address.public_key_hash().as_bytes().to_vec(),
                Err(_) => crate::post_quantum::decode_receiver(address, params.address_prefix)
                    .map_err(|error| RpcError::InvalidRequest(error.to_string()))?
                    .recipient(),
            };
            let template = handle
                .mining_template(recipient)
                .await
                .map_err(|error| RpcError::MiningCode(mining_submission_error_code(&error)))?;
            let block = &template.block;
            let transaction_fees = template
                .transaction_fees
                .iter()
                .map(|(id, fee)| format!("{id}:{}", fee.as_base_units()))
                .collect::<Vec<_>>()
                .join(",");
            let response = format!(
                concat!(
                    "api=gensye-mining-v1 network={} network_id={} network_magic={} template_id={} revision={} ",
                    "parent={} height={} header_version={} header_bytes=124 target={} ",
                    "parent_timestamp={} median_time_past={} min_timestamp={} max_timestamp={} ",
                    "timestamp={} target_spacing_secs={} max_future_drift_secs={} coinbase_height={} maximum_subsidy={} subsidy={} fees={} coinbase_value={} ",
                    "coinbase_maturity={} max_block_bytes={} max_block_transactions={} ",
                    "selected_transactions={} transaction_fees={} merkle_rule=sha256d-duplicate-last ",
                    "nonce_min=0 nonce_max=18446744073709551615 refresh_after_seconds=60 ",
                    "timestamp_policy={} block_hex={}"
                ),
                params.network,
                params.network_id,
                hex_encode(&params.magic),
                template.id,
                template.revision,
                block.header.previous_block_hash,
                block.header.height,
                block.header.version,
                block.header.target,
                template.parent_timestamp,
                template.median_time_past,
                template.min_timestamp,
                template.max_timestamp,
                block.header.timestamp,
                params.target_block_interval_secs,
                params.max_future_time_drift_secs,
                block.header.height,
                template.maximum_subsidy.as_base_units(),
                template.subsidy.as_base_units(),
                template.fees.as_base_units(),
                block.transactions[0]
                    .total_output_value()
                    .expect("validated coinbase output sum cannot overflow")
                    .as_base_units(),
                params.coinbase_maturity,
                params.max_block_bytes,
                params
                    .max_block_transactions
                    .min(handle.policy().max_block_transactions),
                block.transactions.len().saturating_sub(1),
                transaction_fees,
                if params
                    .asert_recovery
                    .is_some_and(|p| block.header.height >= p.activation_height)
                {
                    "wall-clock"
                } else {
                    "parent-plus-interval"
                },
                hex_encode(&encode_block(block))
            );
            if response.len().saturating_add(4) >= MAX_RPC_LINE {
                return Err(RpcError::RequestTooLarge);
            }
            Ok(response)
        }
        ["submitblock", encoded] => {
            let bytes = hex_decode(encoded)?;
            let block = decode_block(&bytes, handle.params(), handle.policy())
                .map_err(|error| RpcError::InvalidRequest(error.to_string()))?;
            let hash = block.hash();
            match handle.submit_external_block(block).await {
                Ok(outcome) => Ok(format!(
                    "api=gensye-mining-v1 status={} hash={} active_tip={} stale_tip={}",
                    outcome.status,
                    outcome.hash,
                    outcome.active_tip,
                    u8::from(outcome.stale_tip)
                )),
                Err(error) => Ok(format!(
                    "api=gensye-mining-v1 status={} hash={hash}",
                    mining_submission_error_code(&error)
                )),
            }
        }
        ["mine", count, address] => {
            let count = count
                .parse::<u64>()
                .map_err(|_| RpcError::InvalidRequest("invalid block count".to_owned()))?;
            if count > 1_000 {
                return Err(RpcError::InvalidRequest(
                    "block count exceeds RPC limit".to_owned(),
                ));
            }
            let params = handle.params();
            let address = Address::decode(address, params.address_prefix)
                .map_err(|error| RpcError::InvalidRequest(error.to_string()))?;
            let hashes = handle.mine(count, address.public_key_hash()).await?;
            Ok(hashes
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(","))
        }
        ["getbalance", address] => {
            let params = handle.params();
            let address = Address::decode(address, params.address_prefix)
                .map_err(|error| RpcError::InvalidRequest(error.to_string()))?;
            let amount = handle.balance(&address).await?;
            Ok(format!(
                "units={} gen={}",
                amount.as_base_units(),
                amount
                    .format_as_gen(params.base_units_per_gen)
                    .expect("GEN units")
            ))
        }
        ["demotransfer", destination, amount] => {
            let params = handle.params();
            let destination = Address::decode(destination, params.address_prefix)
                .map_err(|error| RpcError::InvalidRequest(error.to_string()))?;
            let amount = Amount::parse_gen(amount)
                .map_err(|error| RpcError::InvalidRequest(error.to_string()))?;
            Ok(handle
                .demo_transfer(&destination, amount)
                .await?
                .to_string())
        }
        ["stop"] => {
            handle.shutdown();
            Ok("stopping".to_owned())
        }
        _ => Err(RpcError::InvalidRequest(
            "unknown command or argument count".to_owned(),
        )),
    }
}

async fn history_proof_response(
    handle: &NodeHandle,
    key: crate::membership::MembershipKey,
) -> Result<String, RpcError> {
    let proof = handle
        .history_proof(key)
        .await
        .map_err(RpcError::InvalidRequest)?;
    let result = proof
        .verify_for(&proof.commitment, key.domain(), key)
        .map_err(|error| RpcError::InvalidRequest(error.to_string()))?;
    Ok(format!(
        "tip={} height={} included={} proof={} header_committed=false",
        proof.commitment.tip,
        proof.commitment.height,
        matches!(result, crate::membership::ProofOutcome::Included),
        hex_encode(
            &proof
                .encode()
                .map_err(|error| RpcError::InvalidRequest(error.to_string()))?
        )
    ))
}

pub async fn rpc_call(address: SocketAddr, command: &str) -> Result<String, RpcError> {
    if !address.ip().is_loopback() {
        return Err(RpcError::PublicBindRefused);
    }
    let mut stream = TcpStream::connect(address).await?;
    stream.write_all(command.as_bytes()).await?;
    stream.write_all(b"\n").await?;
    let response = read_line_bounded(&mut stream, None).await?;
    if let Some(value) = response.strip_prefix("OK ") {
        Ok(value.to_owned())
    } else if let Some(error) = response.strip_prefix("ERR ") {
        Err(RpcError::InvalidRequest(error.to_owned()))
    } else {
        Err(RpcError::InvalidRequest(
            "malformed RPC response".to_owned(),
        ))
    }
}

fn mining_submission_error_code(error: &NodeError) -> &'static str {
    match error {
        NodeError::Consensus(ConsensusError::InvalidProofOfWork) => "invalid_pow",
        NodeError::Consensus(ConsensusError::UnexpectedTarget) => "invalid_target",
        NodeError::Consensus(ConsensusError::InvalidMerkleRoot) => "invalid_merkle_root",
        NodeError::Consensus(
            ConsensusError::TimestampBeforeParent
            | ConsensusError::TimestampNotGreaterThanMedian
            | ConsensusError::TimestampTooFarAhead,
        ) => "invalid_timestamp",
        NodeError::Consensus(
            ConsensusError::MissingCoinbase
            | ConsensusError::MultipleCoinbase
            | ConsensusError::ExcessiveCoinbase { .. }
            | ConsensusError::Transaction(_)
            | ConsensusError::AmountOverflow,
        ) => "invalid_transaction_or_coinbase",
        NodeError::Consensus(_) => "invalid_block",
        NodeError::BlockValidationBusy | NodeError::MiningBusy => "capacity",
        NodeError::StaleMiningCandidate | NodeError::StaleBlockValidation => {
            "stale_retry_exhausted"
        }
        NodeError::Store(_) => "durable_failure",
        NodeError::Shutdown => "shutdown",
        _ => "internal_failure",
    }
}

pub fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        output.push(HEX[(byte >> 4) as usize] as char);
        output.push(HEX[(byte & 15) as usize] as char);
    }
    output
}

pub fn hex_decode(input: &str) -> Result<Vec<u8>, RpcError> {
    if !input.len().is_multiple_of(2) {
        return Err(RpcError::InvalidRequest(
            "hex length must be even".to_owned(),
        ));
    }
    input
        .as_bytes()
        .chunks_exact(2)
        .map(|pair| {
            let high = hex_digit(pair[0])
                .ok_or_else(|| RpcError::InvalidRequest("invalid hex".to_owned()))?;
            let low = hex_digit(pair[1])
                .ok_or_else(|| RpcError::InvalidRequest("invalid hex".to_owned()))?;
            Ok((high << 4) | low)
        })
        .collect()
}

fn hex_digit(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn status_value(value: &str) -> String {
    value
        .chars()
        .flat_map(|character| {
            if character.is_ascii_whitespace() {
                "%20".chars().collect::<Vec<_>>()
            } else {
                vec![character]
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use std::{
        fs,
        net::{IpAddr, Ipv4Addr, SocketAddr},
        path::PathBuf,
        sync::Arc,
        time::{SystemTime, UNIX_EPOCH},
    };

    use tokio::{
        io::AsyncWriteExt,
        net::TcpStream,
        sync::Semaphore,
        time::{Duration, sleep, timeout},
    };

    use super::{
        MAX_RPC_BUFFERED_REQUEST_BYTES, MAX_RPC_CONNECTIONS, RpcError, hex_encode,
        reserve_request_bytes, rpc_call, start_rpc, status_value,
    };
    use crate::{
        Address, ChainStore, DevnetPolicy, NetworkParams, NodeConfig, PublicKeyHash,
        network::{decode_block, encode_block},
        start_node,
    };

    fn temp_dir(name: &str) -> PathBuf {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("system time after Unix epoch")
            .as_nanos();
        std::env::temp_dir().join(format!(
            "gensye-rpc-test-{name}-{}-{nonce}",
            std::process::id()
        ))
    }

    async fn start_test_node(
        data_dir: Option<PathBuf>,
    ) -> (crate::NodeHandle, NetworkParams, DevnetPolicy) {
        let params = NetworkParams::devnet();
        let policy = DevnetPolicy::for_network(&params);
        let node = start_node(NodeConfig {
            p2p_listen: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            peers: Vec::new(),
            params: params.clone(),
            policy: policy.clone(),
            node_id: None,
            data_dir,
            mining_enabled: false,
            ..NodeConfig::default()
        })
        .await
        .expect("node starts");
        (node, params, policy)
    }

    #[tokio::test]
    async fn finalis_execution_deadline_frees_joiner_and_status_recovers() {
        let (node, params, _) = start_test_node(None).await;
        node.set_test_mining_template_delay(Duration::from_millis(200));
        let address = Address::new(params.address_prefix, PublicKeyHash::from_bytes([0x41; 20]));
        let request = format!("getblocktemplate {address}");
        let result = super::execute_bounded(&node, &request, Duration::from_millis(30)).await;
        assert!(matches!(result, Err(RpcError::RequestTimedOut)));
        let status = super::execute_bounded(&node, "getblockcount", Duration::from_secs(1))
            .await
            .unwrap();
        assert_eq!(status, "0");
        let busy = super::execute_bounded(&node, &request, Duration::from_secs(1)).await;
        assert!(matches!(
            busy,
            Err(RpcError::MiningCode("capacity"))
        ));
        node.shutdown_and_wait().await;
    }

    async fn open_stalled_connections(rpc: SocketAddr) -> Vec<TcpStream> {
        let mut connections = Vec::with_capacity(MAX_RPC_CONNECTIONS);
        for _ in 0..MAX_RPC_CONNECTIONS {
            let mut stream = TcpStream::connect(rpc).await.expect("RPC accepts client");
            stream
                .write_all(b"getblockcount")
                .await
                .expect("partial request is accepted");
            connections.push(stream);
        }
        // Let the listener accept each socket and give its handler ownership of
        // a permit before the admission probes begin.
        sleep(Duration::from_millis(100)).await;
        connections
    }

    #[test]
    fn status_value_escapes_whitespace_for_key_value_output() {
        assert_eq!(
            status_value(r"C:\Users\operator\Gensye Node\gensye.redb"),
            r"C:\Users\operator\Gensye%20Node\gensye.redb"
        );
    }

    #[test]
    fn request_byte_budget_bounds_partial_request_pressure_and_recovers() {
        let budget = Arc::new(Semaphore::new(MAX_RPC_BUFFERED_REQUEST_BYTES));
        let held = reserve_request_bytes(budget.clone(), MAX_RPC_BUFFERED_REQUEST_BYTES - 1)
            .expect("first partial request fits the aggregate budget");
        assert!(matches!(
            reserve_request_bytes(budget.clone(), 2),
            Err(RpcError::RequestCapacityExceeded)
        ));
        drop(held);
        let recovered = reserve_request_bytes(budget, MAX_RPC_BUFFERED_REQUEST_BYTES)
            .expect("released partial-request capacity must be reusable");
        drop(recovered);
    }

    #[tokio::test]
    async fn status_reports_operational_write_and_mining_state() {
        let (node, _, _) = start_test_node(None).await;
        let rpc = start_rpc(
            node.clone(),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        )
        .await
        .expect("RPC starts");
        let status = rpc_call(rpc, "status").await.expect("status returned");
        let fields = status
            .split_ascii_whitespace()
            .map(|field| field.split_once('=').expect("key=value field"))
            .collect::<std::collections::BTreeMap<_, _>>();
        assert_eq!(fields["mining_enabled"], "0");
        assert_eq!(fields["db_write_state"], "healthy");
        assert_eq!(fields["reorganizations_since_start"], "0");
        node.shutdown();
    }

    #[tokio::test]
    async fn native_mining_rpc_returns_valid_work_and_one_authoritative_duplicate() {
        let (node, params, policy) = start_test_node(None).await;
        let rpc = start_rpc(
            node.clone(),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        )
        .await
        .expect("RPC starts");
        let address = Address::new(params.address_prefix, PublicKeyHash::from_bytes([0x42; 20]));
        let response = rpc_call(rpc, &format!("getblocktemplate {address}"))
            .await
            .expect("template returned");
        let fields = response
            .split_ascii_whitespace()
            .map(|field| field.split_once('=').expect("key=value field"))
            .collect::<std::collections::BTreeMap<_, _>>();
        assert_eq!(fields["api"], "gensye-mining-v1");
        assert_eq!(fields["network"], "devnet");
        assert_eq!(fields["height"], "1");
        assert_eq!(fields["fees"], "0");
        assert_eq!(fields["coinbase_value"], "5000000000");
        assert_eq!(
            fields["parent"],
            node.snapshot().await.best_hash.to_string()
        );
        let encoded = super::hex_decode(fields["block_hex"]).expect("canonical hex");
        let mut candidate = decode_block(&encoded, &params, &policy).expect("valid block encoding");
        assert_eq!(candidate.header.consensus_encode().len(), 124);
        assert_eq!(candidate.transactions[0].outputs[0].recipient, [0x42; 20]);
        candidate.mine().expect("DEVNET work found");
        let hash = candidate.hash();
        let command = format!("submitblock {}", hex_encode(&encode_block(&candidate)));
        let (first, second) = tokio::join!(rpc_call(rpc, &command), rpc_call(rpc, &command));
        let outcomes = [
            first.expect("first response"),
            second.expect("second response"),
        ];
        assert!(
            outcomes
                .iter()
                .any(|value| value.contains("status=canonical"))
        );
        assert!(
            outcomes
                .iter()
                .any(|value| value.contains("status=duplicate"))
        );
        assert_eq!(node.snapshot().await.best_hash, hash);
        assert_eq!(node.snapshot().await.height, 1);
        node.shutdown();
    }

    #[tokio::test]
    async fn stalled_connection_releases_durable_store_on_shutdown() {
        let directory = temp_dir("stalled-connection");
        let (node, params, policy) = start_test_node(Some(directory.clone())).await;
        let rpc = start_rpc(
            node.clone(),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        )
        .await
        .expect("RPC starts");
        let mut stalled = TcpStream::connect(rpc).await.expect("RPC accepts client");
        stalled
            .write_all(b"getblockcount")
            .await
            .expect("partial request is accepted");
        // The server must own the connection before we shut down. No newline
        // follows, so the handler remains intentionally blocked in its bounded
        // read until the shutdown signal cancels it.
        sleep(Duration::from_millis(50)).await;

        node.shutdown_and_wait().await;
        drop(stalled);
        drop(node);

        match ChainStore::open(&directory, params, policy) {
            Ok(reopened) => drop(reopened),
            Err(error) => {
                panic!("a cancelled RPC connection must not retain the database lock: {error}")
            }
        }
        fs::remove_dir_all(directory).expect("temporary database removed");
    }

    #[tokio::test]
    async fn rpc_admission_stays_bounded_under_parallel_pressure_and_recovers() {
        let (node, _, _) = start_test_node(None).await;
        let rpc = start_rpc(
            node.clone(),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        )
        .await
        .expect("RPC starts");
        let mut stalled = open_stalled_connections(rpc).await;

        // Every concurrent probe reaches the listener while all 32 permits are
        // held. A successful request here would demonstrate an admission race
        // that escaped the accounting bound.
        let mut probes = Vec::new();
        for _ in 0..64 {
            probes.push(tokio::spawn(async move {
                timeout(Duration::from_secs(1), rpc_call(rpc, "getblockcount")).await
            }));
        }
        for probe in probes {
            let result = probe.await.expect("probe task completes");
            assert!(
                matches!(result, Ok(Err(_))),
                "a saturated RPC listener must close every extra connection, got {result:?}"
            );
        }

        drop(stalled.pop().expect("one stalled connection"));
        let recovered = timeout(Duration::from_secs(2), async {
            loop {
                match rpc_call(rpc, "getblockcount").await {
                    Ok(value) => break value,
                    Err(_) => sleep(Duration::from_millis(10)).await,
                }
            }
        })
        .await
        .expect("a freed permit must admit a later valid request");
        assert_eq!(recovered, "0");

        drop(stalled);
        node.shutdown_and_wait().await;
    }

    #[tokio::test]
    async fn saturated_rpc_shutdown_races_release_the_durable_store() {
        for round in 0..3 {
            let directory = temp_dir(&format!("saturated-shutdown-{round}"));
            let (node, params, policy) = start_test_node(Some(directory.clone())).await;
            let rpc = start_rpc(
                node.clone(),
                SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            )
            .await
            .expect("RPC starts");
            let stalled = open_stalled_connections(rpc).await;

            timeout(Duration::from_secs(2), node.shutdown_and_wait())
                .await
                .expect("shutdown must cancel every stalled RPC task");
            drop(stalled);
            drop(node);
            let reopened = ChainStore::open(&directory, params, policy)
                .expect("no saturated RPC connection may retain the database lock");
            drop(reopened);
            fs::remove_dir_all(directory).expect("temporary database removed");
        }
    }
}

async fn consensus_proof_response(
    handle: &NodeHandle,
    key: crate::membership::MembershipKey,
) -> Result<String, RpcError> {
    let proof = handle
        .consensus_state_proof(key)
        .await
        .map_err(RpcError::InvalidRequest)?;
    Ok(format!(
        "child={} parent={} parent_height={} header_committed=true proof={}",
        proof.header.hash(),
        proof.commitment.parent_hash,
        proof.commitment.parent_height,
        hex_encode(
            &proof
                .encode()
                .map_err(|e| RpcError::InvalidRequest(e.into()))?
        )
    ))
}
