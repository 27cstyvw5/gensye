use std::{
    collections::BTreeMap,
    net::{IpAddr, SocketAddr},
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
};

use tokio::sync::OwnedSemaphorePermit;

use crate::DevnetPolicy;
use crate::network::discovery::address_group;

const SHARED_IP_CEILING: usize = 4;
const DIVERSE_INBOUND_RESERVE: usize = 4;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Rejection {
    GlobalEstablished,
    GlobalPending,
    SourcePending,
    SourceEstablished,
    DiversityReserve,
    Discouraged,
    HandshakeFailed,
    Duplicate,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct InboundAdmissionRejections {
    pub global_established: u64,
    pub global_pending: u64,
    pub source_pending: u64,
    pub source_established: u64,
    pub diversity_reserve: u64,
    pub discouraged: u64,
    pub handshake_failed: u64,
    pub duplicate: u64,
}

#[derive(Default)]
pub(super) struct RejectionCounters([AtomicU64; 8]);

impl RejectionCounters {
    pub(super) fn record(&self, reason: Rejection) {
        let _ =
            self.0[reason as usize].fetch_update(Ordering::Relaxed, Ordering::Relaxed, |count| {
                Some(count.saturating_add(1))
            });
    }

    pub(super) fn snapshot(&self) -> InboundAdmissionRejections {
        let load = |reason: Rejection| self.0[reason as usize].load(Ordering::Relaxed);
        InboundAdmissionRejections {
            global_established: load(Rejection::GlobalEstablished),
            global_pending: load(Rejection::GlobalPending),
            source_pending: load(Rejection::SourcePending),
            source_established: load(Rejection::SourceEstablished),
            diversity_reserve: load(Rejection::DiversityReserve),
            discouraged: load(Rejection::Discouraged),
            handshake_failed: load(Rejection::HandshakeFailed),
            duplicate: load(Rejection::Duplicate),
        }
    }
}

pub(super) fn check_established(
    policy: &DevnetPolicy,
    shared_ip: bool,
    address: SocketAddr,
    inbound: impl Iterator<Item = SocketAddr>,
) -> Result<(), Rejection> {
    let group = address_group(address);
    let mut total = 0_usize;
    let mut same_ip = 0_usize;
    let mut known_group = false;
    for peer in inbound {
        total += 1;
        same_ip += usize::from(peer.ip() == address.ip());
        known_group |= shared_ip && address_group(peer) == group;
    }
    if total >= policy.max_inbound_peers {
        return Err(Rejection::GlobalEstablished);
    }
    // On other networks the original lifetime guard enforces the combined
    // pending and established per-IP ceiling.
    if !shared_ip {
        return Ok(());
    }
    let base = policy.max_inbound_peers_per_ip;
    let ceiling = if base == 2 { SHARED_IP_CEILING } else { base };
    if same_ip >= ceiling {
        return Err(Rejection::SourceEstablished);
    }
    // Small explicitly configured listeners keep up to their baseline per-IP
    // allowance. With the default capacity, preserve four places for groups
    // without an existing inbound session.
    let reserve = DIVERSE_INBOUND_RESERVE.min(policy.max_inbound_peers.saturating_sub(base));
    if known_group && total >= policy.max_inbound_peers - reserve {
        return Err(Rejection::DiversityReserve);
    }
    Ok(())
}

type SourceCounts = Arc<Mutex<BTreeMap<IpAddr, usize>>>;

pub(super) struct SourceGuard {
    counts: SourceCounts,
    ip: IpAddr,
}

impl SourceGuard {
    pub(super) fn acquire(counts: &SourceCounts, ip: IpAddr, limit: usize) -> Option<Self> {
        let mut current = counts
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let previous = current.get(&ip).copied().unwrap_or(0);
        if previous >= limit {
            return None;
        }
        current.insert(ip, previous + 1);
        Some(Self {
            counts: counts.clone(),
            ip,
        })
    }
}

impl Drop for SourceGuard {
    fn drop(&mut self) {
        let mut counts = self
            .counts
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(count) = counts.get_mut(&self.ip) {
            *count -= 1;
            if *count == 0 {
                counts.remove(&self.ip);
            }
        }
    }
}

pub(super) struct HandshakeAdmission {
    pub(super) _permit: OwnedSemaphorePermit,
    pub(super) source: Option<SourceGuard>,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn endpoint(group: u8, host: u8, port: u16) -> SocketAddr {
        SocketAddr::from(([198, group, 0, host], port))
    }

    #[test]
    fn mainnet_shared_ip_respects_ceiling_and_reserves_slots_for_new_groups() {
        let policy = DevnetPolicy::default();
        let candidate = endpoint(1, 1, 10);
        let shared = |count| (0..count).map(|port| endpoint(1, 1, port));
        assert_eq!(
            check_established(&policy, true, candidate, shared(2)),
            Ok(())
        );
        assert_eq!(
            check_established(&policy, true, candidate, shared(3)),
            Ok(())
        );
        assert_eq!(
            check_established(&policy, true, candidate, shared(4)),
            Err(Rejection::SourceEstablished)
        );
        let diverse = (2..12).map(|group| endpoint(group, 1, 1));
        let peers = shared(2).chain(diverse);
        assert_eq!(
            check_established(&policy, true, candidate, peers.clone()),
            Err(Rejection::DiversityReserve)
        );
        assert_eq!(
            check_established(&policy, true, endpoint(1, 2, 10), peers.clone()),
            Err(Rejection::DiversityReserve)
        );
        assert_eq!(
            check_established(&policy, true, endpoint(12, 1, 10), peers.clone()),
            Ok(())
        );
        assert_eq!(
            check_established(
                &policy,
                true,
                endpoint(17, 1, 10),
                peers.chain((12..16).map(|group| endpoint(group, 1, 1)))
            ),
            Err(Rejection::GlobalEstablished)
        );
    }

    #[test]
    fn explicit_small_limits_and_legacy_peer_count_are_preserved() {
        let policy = DevnetPolicy {
            max_inbound_peers: 2,
            max_inbound_peers_per_ip: 1,
            ..DevnetPolicy::default()
        };
        let peer = endpoint(1, 1, 1);
        assert_eq!(
            check_established(&policy, true, endpoint(1, 1, 2), [peer].into_iter()),
            Err(Rejection::SourceEstablished)
        );
        assert_eq!(
            check_established(&policy, false, endpoint(1, 1, 2), [peer].into_iter()),
            Ok(())
        );
    }

    #[test]
    fn canceled_pending_sessions_release_the_source_lease() {
        let counts = SourceCounts::default();
        let ip = endpoint(1, 1, 1).ip();
        let first = SourceGuard::acquire(&counts, ip, 2).unwrap();
        let second = SourceGuard::acquire(&counts, ip, 2).unwrap();
        assert!(SourceGuard::acquire(&counts, ip, 2).is_none());
        drop(first);
        let replacement = SourceGuard::acquire(&counts, ip, 2).unwrap();
        drop(second);
        drop(replacement);
        assert!(counts.lock().unwrap().is_empty());
    }
}
