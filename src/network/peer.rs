//! Private peer-transport state for the concrete node implementation.
//!
//! This module owns resources whose lifetime is tied to a peer or a bounded
//! peer-facing cache. It deliberately has no access to chain or RPC state.

use std::{
    collections::BTreeMap,
    net::IpAddr,
    sync::{Arc, Mutex},
    time::Duration,
};

use tokio::{
    sync::{OwnedSemaphorePermit, Semaphore, mpsc},
    time::{Instant, timeout_at},
};

use crate::{DevnetPolicy, Hash256, NetworkParams};

use super::{
    codec::{FrameError, encode_frame},
    message::Message,
};

pub(super) struct PeerConnection {
    pub(super) info: PeerRecord,
    pub(super) sender: OutboundSender,
}

#[derive(Clone)]
pub(super) struct OutboundSender {
    sender: mpsc::Sender<QueuedFrame>,
    peer_bytes: Arc<Semaphore>,
    total_bytes: Arc<Semaphore>,
    progress_timeout: Duration,
    // Wall-clock progress is owned by the writer task, not by whichever caller
    // happens to be waiting for capacity. This prevents another peer releasing
    // shared bytes from granting a stalled connection a fresh deadline.
    progress: Arc<Mutex<OutboundProgress>>,
}

#[derive(Default)]
struct OutboundProgress {
    stalled_since: Option<Instant>,
    // The writer can stop after its own write attempt times out. Cancellation
    // of the receiver then closes the queue, so a caller blocked on capacity
    // would otherwise lose the cause and report ordinary byte backpressure.
    writer_timed_out: bool,
}

pub(super) struct QueuedFrame {
    pub(super) bytes: Vec<u8>,
    // These permits are retained until the queued frame is written or dropped,
    // covering both queued and in-flight bytes on every exit path.
    _peer_permit: OwnedSemaphorePermit,
    _total_permit: OwnedSemaphorePermit,
}

/// One encoded wire frame that has not yet consumed byte budget or a queue
/// slot. Preparation is synchronous and a frame is bounded by
/// `max_wire_payload`, so a caller may hold exactly one prepared frame across
/// an awaited capacity wait without making retained serving memory
/// proportional to a requested batch size.
pub(super) struct PreparedFrame {
    pub(super) bytes: Vec<u8>,
}

#[derive(Debug)]
pub(super) enum OutboundQueueError {
    Frame(FrameError),
    PeerBudget,
    TotalBudget,
    QueueClosedOrFull,
    /// No pending outbound byte capacity became available before the caller's
    /// progress deadline: the peer stopped making progress, so waiting can no
    /// longer resolve the backpressure.
    ProgressTimeout,
}

impl OutboundSender {
    pub(super) fn new(
        sender: mpsc::Sender<QueuedFrame>,
        peer_bytes: Arc<Semaphore>,
        total_bytes: Arc<Semaphore>,
        progress_timeout: Duration,
    ) -> Self {
        Self {
            sender,
            peer_bytes,
            total_bytes,
            progress_timeout,
            progress: Arc::new(Mutex::new(OutboundProgress::default())),
        }
    }

    fn progress(&self) -> std::sync::MutexGuard<'_, OutboundProgress> {
        self.progress
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Starts the one progress window when a caller actually begins waiting for
    /// outbound capacity. A best-effort `try_send` that is allowed to fail and
    /// is not retried must not start a clock for an otherwise idle peer.
    /// Repeated awaited placements into the same stalled window must not extend
    /// it.
    fn note_backpressure(&self) {
        let mut progress = self.progress();
        progress.stalled_since.get_or_insert_with(Instant::now);
    }

    /// A completed frame write is the only event that proves the peer is still
    /// accepting outbound progress and may open a new timeout window.
    pub(super) fn record_written_frame(&self) {
        self.progress().stalled_since = None;
    }

    /// Records a terminal writer timeout before the writer drops its receiver.
    /// Every later closed-queue observation must preserve this cause.
    pub(super) fn record_writer_progress_timeout(&self) {
        self.progress().writer_timed_out = true;
    }

    fn progress_timeout_expired(&self) -> bool {
        let progress = self.progress();
        progress.writer_timed_out
            || progress
                .stalled_since
                .is_some_and(|stalled| stalled.elapsed() >= self.progress_timeout)
    }

    fn closed_queue_error(&self) -> OutboundQueueError {
        if self.progress_timeout_expired() {
            OutboundQueueError::ProgressTimeout
        } else {
            OutboundQueueError::QueueClosedOrFull
        }
    }

    fn stall_deadline(&self) -> Instant {
        self.progress()
            .stalled_since
            .unwrap_or_else(Instant::now)
            .checked_add(self.progress_timeout)
            .unwrap_or_else(Instant::now)
    }

    /// Encodes one message into a prepared frame without touching the queue or
    /// the byte budgets, so placement can be retried without re-encoding.
    pub(super) fn prepare(
        message: Message,
        params: &NetworkParams,
        policy: &DevnetPolicy,
    ) -> Result<PreparedFrame, OutboundQueueError> {
        let bytes = encode_frame(&message, params, policy).map_err(OutboundQueueError::Frame)?;
        Ok(PreparedFrame { bytes })
    }

    /// One non-blocking placement attempt. On `Err`, the prepared frame is
    /// handed back unchanged for an awaited retry.
    pub(super) fn try_place(
        &self,
        frame: PreparedFrame,
    ) -> Result<(), (PreparedFrame, OutboundQueueError)> {
        if self.progress_timeout_expired() {
            return Err((frame, OutboundQueueError::ProgressTimeout));
        }
        let byte_count =
            u32::try_from(frame.bytes.len()).expect("wire frame length is bounded by u32");
        let total_permit = match self.total_bytes.clone().try_acquire_many_owned(byte_count) {
            Ok(permit) => permit,
            Err(_) => return Err((frame, OutboundQueueError::TotalBudget)),
        };
        let peer_permit = match self.peer_bytes.clone().try_acquire_many_owned(byte_count) {
            Ok(permit) => permit,
            Err(_) => return Err((frame, OutboundQueueError::PeerBudget)),
        };
        match self.sender.try_send(QueuedFrame {
            bytes: frame.bytes,
            _peer_permit: peer_permit,
            _total_permit: total_permit,
        }) {
            Ok(()) => Ok(()),
            Err(mpsc::error::TrySendError::Full(queued)) => Err((
                PreparedFrame {
                    bytes: queued.bytes,
                },
                OutboundQueueError::QueueClosedOrFull,
            )),
            Err(mpsc::error::TrySendError::Closed(queued)) => Err((
                PreparedFrame {
                    bytes: queued.bytes,
                },
                self.closed_queue_error(),
            )),
        }
    }

    /// Awaits byte budget and queue capacity and then places `frame`.
    ///
    /// Waiting here is backpressure, not a peer fault: the node's own response
    /// stream may legally exceed both the writer queue depth and the byte
    /// burst, while the byte budgets and the queue keep retained memory
    /// exactly as bounded as the non-blocking path. Only the connection's
    /// writer releasing capacity can satisfy the wait, so `deadline` bounds
    /// it: a peer that stops accepting bytes entirely is disconnected instead
    /// of pinning a connection and its byte-budget share indefinitely.
    pub(super) async fn send_before(
        &self,
        frame: PreparedFrame,
        deadline: Instant,
    ) -> Result<(), OutboundQueueError> {
        if self.progress().writer_timed_out {
            return Err(OutboundQueueError::ProgressTimeout);
        }
        self.note_backpressure();
        let deadline = deadline.min(self.stall_deadline());
        let byte_count =
            u32::try_from(frame.bytes.len()).expect("wire frame length is bounded by u32");
        let place = async move {
            let total_permit = self
                .total_bytes
                .clone()
                .acquire_many_owned(byte_count)
                .await
                .map_err(|_| OutboundQueueError::TotalBudget)?;
            let peer_permit = self
                .peer_bytes
                .clone()
                .acquire_many_owned(byte_count)
                .await
                .map_err(|_| OutboundQueueError::PeerBudget)?;
            let reservation = self
                .sender
                .reserve()
                .await
                .map_err(|_| self.closed_queue_error())?;
            reservation.send(QueuedFrame {
                bytes: frame.bytes,
                _peer_permit: peer_permit,
                _total_permit: total_permit,
            });
            Ok(())
        };
        match timeout_at(deadline, place).await {
            Ok(result) => result,
            Err(_) => Err(OutboundQueueError::ProgressTimeout),
        }
    }

    pub(super) fn try_send(
        &self,
        message: Message,
        params: &NetworkParams,
        policy: &DevnetPolicy,
    ) -> Result<(), OutboundQueueError> {
        let frame = Self::prepare(message, params, policy)?;
        self.try_place(frame).map_err(|(_, error)| error)
    }

    /// Test-only visibility into retained queue occupancy for Phase 11E.3-Q
    /// resource measurements. Never compiled into a production build.
    #[cfg(test)]
    pub(super) fn queued_frames(&self) -> usize {
        self.sender.max_capacity() - self.sender.capacity()
    }

    /// Test-only visibility into the remaining per-peer byte budget for Phase
    /// 11E.3-Q resource measurements. Never compiled into a production build.
    #[cfg(test)]
    pub(super) fn available_peer_bytes(&self) -> usize {
        self.peer_bytes.available_permits()
    }
}

pub(super) struct PeerRecord {
    pub(super) node_id: u64,
    pub(super) services: u64,
    pub(super) inbound: bool,
    pub(super) protocol_version: u16,
    pub(super) reported_height: u64,
    pub(super) reported_best_hash: Hash256,
    pub(super) validated_header: Option<(u64, Hash256)>,
    pub(super) validated_block: Option<(u64, Hash256)>,
    pub(super) connected_at: Instant,
    pub(super) last_activity: Instant,
    pub(super) protocol_violations: u32,
    pub(super) getdata_budget: TokenBucket,
    pub(super) getdata_response_bytes_budget: TokenBucket,
    pub(super) addr_budget: TokenBucket,
    /// Last accepted `getaddr`; this rate-limits response generation even
    /// when a peer sends valid, empty request frames.
    pub(super) last_addr_exchange_request: Option<Instant>,
    pub(super) getblocks_budget: TokenBucket,
    pub(super) transaction_budget: TokenBucket,
    pub(super) block_budget: TokenBucket,
}

pub(super) struct DiscouragedPeer {
    pub(super) expires_at: Instant,
}

#[derive(Clone)]
pub(super) struct TokenBucket {
    tokens: usize,
    last_refill: Instant,
}

impl TokenBucket {
    pub(super) fn full(maximum: usize, now: Instant) -> Self {
        Self {
            tokens: maximum,
            last_refill: now,
        }
    }

    pub(super) fn try_spend(
        &mut self,
        cost: usize,
        now: Instant,
        maximum: usize,
        refill_per_second: usize,
    ) -> bool {
        if refill_per_second > 0 {
            let refill = now
                .saturating_duration_since(self.last_refill)
                .as_millis()
                .saturating_mul(refill_per_second as u128)
                / 1_000;
            if refill > 0 {
                self.tokens = self
                    .tokens
                    .saturating_add(refill.min(usize::MAX as u128) as usize)
                    .min(maximum);
                self.last_refill = now;
            }
        }
        if cost > self.tokens {
            return false;
        }
        self.tokens -= cost;
        true
    }
}

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
struct RemoteLogKey {
    address: IpAddr,
    event: &'static str,
    detail: String,
}

struct RemoteLogEntry {
    first_seen: Instant,
    last_seen: Instant,
    suppressed: u64,
}

pub(super) struct RemoteLogLimiter {
    entries: BTreeMap<RemoteLogKey, RemoteLogEntry>,
}

impl RemoteLogLimiter {
    pub(super) fn new() -> Self {
        Self {
            entries: BTreeMap::new(),
        }
    }

    pub(super) fn note(
        &mut self,
        address: IpAddr,
        event: &'static str,
        detail: &str,
        now: Instant,
        policy: &DevnetPolicy,
    ) -> RemoteLogDecision {
        if policy.max_remote_log_suppression_entries == 0 {
            return RemoteLogDecision::Log { suppressed: 0 };
        }
        let expiry = policy.remote_log_suppression_window;
        self.entries
            .retain(|_, entry| now.saturating_duration_since(entry.last_seen) <= expiry);
        let key = RemoteLogKey {
            address,
            event,
            detail: detail.chars().take(160).collect(),
        };
        if let Some(entry) = self.entries.get_mut(&key) {
            if now.saturating_duration_since(entry.first_seen) <= expiry {
                entry.last_seen = now;
                entry.suppressed = entry.suppressed.saturating_add(1);
                return RemoteLogDecision::Suppress;
            }
            let suppressed = entry.suppressed;
            entry.first_seen = now;
            entry.last_seen = now;
            entry.suppressed = 0;
            return RemoteLogDecision::Log { suppressed };
        }
        while self.entries.len() >= policy.max_remote_log_suppression_entries {
            let Some(oldest) = self
                .entries
                .iter()
                .min_by_key(|(_, entry)| entry.last_seen)
                .map(|(key, _)| key.clone())
            else {
                break;
            };
            self.entries.remove(&oldest);
        }
        self.entries.insert(
            key,
            RemoteLogEntry {
                first_seen: now,
                last_seen: now,
                suppressed: 0,
            },
        );
        RemoteLogDecision::Log { suppressed: 0 }
    }

    #[cfg(test)]
    pub(super) fn len(&self) -> usize {
        self.entries.len()
    }
}

pub(super) enum RemoteLogDecision {
    Log { suppressed: u64 },
    Suppress,
}
