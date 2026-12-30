//! Read-only ownership samples for the explicit-peer forwarding family.

use std::collections::HashMap;
use std::sync::Arc;

use tokio::sync::{Mutex, Semaphore};

use crate::{
    AnswerCache, Flight, FlightKey, ForwarderLimits, InvalidResponseCache,
    MAX_INVALID_RESPONSE_BYTES, MAX_INVALID_RESPONSE_ENTRIES, MultiFlights, PeerForwarder,
};

/// Observe one shared capacity/cache domain without retaining its socket pools.
/// Peer, transport and private-view clones share these same resources.
///
/// The monitor retains the accounting and cache owners it samples. Its lifetime
/// does not keep an encrypted connection pool alive or initiate upstream work.
#[derive(Clone)]
pub struct ForwarderResourceMonitor {
    active: Arc<Semaphore>,
    queued: Arc<Semaphore>,
    waiters: Arc<Semaphore>,
    cache: Arc<Mutex<AnswerCache>>,
    invalid_responses: Arc<Mutex<InvalidResponseCache>>,
    flights: Arc<Mutex<HashMap<FlightKey, Arc<Flight>>>>,
    multi_flights: MultiFlights,
    limits: ForwarderLimits,
    queued_capacity: usize,
    connections: Arc<tdns_transport::ConnectionBudget>,
    sockets: crate::native_sockets::Monitor,
    omitted_diagnostics: Arc<std::sync::atomic::AtomicU64>,
}

/// Best-effort ownership samples for the explicit-peer forwarding family.
///
/// A busy collection is `None`, never a measured zero. Charged cache bytes
/// describe the cache accounting model, not RSS. Native resolver ownership is
/// reported separately by [`ResourceSnapshot`](crate::ResourceSnapshot); its
/// counters describe different owners and must not be added to these fields as
/// if they represented the same pool.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ForwarderResourceSnapshot {
    /// Configured maximum number of active explicit-peer queries.
    pub active_limit: usize,
    /// Active explicit-peer query permits held at sample time.
    pub active_in_use: usize,
    /// Configured number of queued explicit-peer worker permits.
    pub queue_limit: usize,
    /// Queued explicit-peer worker permits held at sample time.
    pub queued_in_use: usize,
    /// Configured number of explicit-peer client-waiter permits.
    pub waiter_limit: usize,
    /// Explicit-peer client-waiter permits held at sample time.
    pub waiters_in_use: usize,
    /// Active single-peer flights, or `None` if the flight registry was unavailable.
    pub single_flights: Option<usize>,
    /// Active multi-peer route flights, or `None` if the registry was unavailable.
    pub multi_flights: Option<usize>,
    /// Configured maximum number of explicit-peer answer-cache entries.
    pub cache_entry_limit: usize,
    /// Resident explicit-peer answer-cache entries, or `None` if unavailable.
    pub cache_entries: Option<usize>,
    /// Configured maximum charged bytes for the explicit-peer answer cache.
    pub cache_byte_limit: usize,
    /// Charged explicit-peer answer-cache bytes, or `None` if unavailable.
    pub cache_reserved_bytes: Option<usize>,
    /// Configured maximum number of cached invalid-response entries.
    pub failure_entry_limit: usize,
    /// Resident cached invalid-response entries, or `None` if unavailable.
    pub failure_entries: Option<usize>,
    /// Expiry records retained for invalid responses, or `None` if unavailable.
    pub failure_expiry_records: Option<usize>,
    /// Configured charged-byte limit for cached invalid responses.
    pub failure_byte_limit: usize,
    /// Charged invalid-response cache bytes, or `None` if unavailable.
    pub failure_reserved_bytes: Option<usize>,
    /// Configured invalid-response suppression lifetime in seconds.
    pub failure_ttl_seconds: u64,
    /// Diagnostic items omitted because bounded response diagnostics were full.
    pub omitted_diagnostics: u64,
    /// Snapshot of upstream capacity owned by the shared transport manager.
    pub managed_connections: tdns_transport::ConnectionBudgetSnapshot,
    /// Direct UDP/TCP socket owners outside the managed encrypted pools.
    pub explicit_peer_sockets: crate::NativeSocketSnapshot,
    /// Registered managed DoQ UDP sockets, including draining endpoint drivers.
    pub quic_sockets: tdns_transport::QuicSocketSnapshot,
}

impl ForwarderResourceSnapshot {
    /// Whether sampled work and managed connections have drained and every
    /// sampled collection is available. Cached answers and failures may remain.
    ///
    /// A busy collection makes this false. This checks only explicit-peer
    /// forwarding owners; native resolver state is reported separately.
    /// Independently sampled fields do not establish a shutdown barrier or
    /// prevent a new caller from starting work.
    pub fn quiescent(&self) -> bool {
        self.active_in_use == 0
            && self.queued_in_use == 0
            && self.waiters_in_use == 0
            && self.single_flights == Some(0)
            && self.multi_flights == Some(0)
            && self.cache_entries.is_some()
            && self.cache_reserved_bytes.is_some()
            && self.failure_entries.is_some()
            && self.failure_expiry_records.is_some()
            && self.failure_reserved_bytes.is_some()
            && self.managed_connections.quiescent()
            && self.explicit_peer_sockets.quiescent()
            && self.quic_sockets.udp_sockets == 0
    }

    /// Write the versioned local resource report, preserving unavailable samples
    /// as `unavailable` and limiting connection counts to project-managed owners.
    pub fn write(&self, out: &mut impl std::io::Write) -> std::io::Result<()> {
        fn sampled(value: Option<usize>) -> String {
            value.map_or_else(|| "unavailable".to_owned(), |value| value.to_string())
        }

        writeln!(
            out,
            "forwarder_resource_budget version=3 sampling=best_effort socket_scope=project_managed quiescent={} active_limit={} active_in_use={} queue_limit={} queued_in_use={} waiter_limit={} waiters_in_use={} single_flights={} multi_flights={} cache_entry_limit={} cache_entries={} cache_byte_limit={} cache_reserved_bytes={} failure_entry_limit={} failure_entries={} failure_expiry_records={} failure_byte_limit={} failure_reserved_bytes={} failure_ttl_seconds={} response_diagnostics_omitted={} other_upstream_connections=unavailable {}",
            self.quiescent(),
            self.active_limit,
            self.active_in_use,
            self.queue_limit,
            self.queued_in_use,
            self.waiter_limit,
            self.waiters_in_use,
            sampled(self.single_flights),
            sampled(self.multi_flights),
            self.cache_entry_limit,
            sampled(self.cache_entries),
            self.cache_byte_limit,
            sampled(self.cache_reserved_bytes),
            self.failure_entry_limit,
            sampled(self.failure_entries),
            sampled(self.failure_expiry_records),
            self.failure_byte_limit,
            sampled(self.failure_reserved_bytes),
            self.failure_ttl_seconds,
            self.omitted_diagnostics,
            self.managed_connections,
        )?;
        self.explicit_peer_sockets.write_explicit_peer(out)
    }
}

impl ForwarderResourceMonitor {
    /// Monitor the shared managed DoQ domain without retaining transport pools.
    pub fn quic_socket_monitor(&self) -> tdns_transport::QuicSocketMonitor {
        self.connections.quic_socket_monitor()
    }

    /// Sampling never waits for a resolver lock or acquires a work permit.
    pub fn snapshot(&self) -> ForwarderResourceSnapshot {
        let cache = self
            .cache
            .try_lock()
            .ok()
            .map(|cache| (cache.len(), cache.bytes()));
        let failures = self
            .invalid_responses
            .try_lock()
            .ok()
            .map(|state| (state.entries.len(), state.bytes, state.order.len()));
        ForwarderResourceSnapshot {
            active_limit: self.limits.active.get(),
            active_in_use: self.limits.active.get() - self.active.available_permits(),
            queue_limit: self.queued_capacity,
            queued_in_use: self.queued_capacity - self.queued.available_permits(),
            waiter_limit: self.limits.waiters.get(),
            waiters_in_use: self.limits.waiters.get() - self.waiters.available_permits(),
            single_flights: self.flights.try_lock().ok().map(|flights| flights.len()),
            multi_flights: self
                .multi_flights
                .try_lock()
                .ok()
                .map(|flights| flights.len()),
            cache_entry_limit: self.limits.cache.entries.get(),
            cache_entries: cache.map(|value| value.0),
            cache_byte_limit: self.limits.cache.bytes.get(),
            cache_reserved_bytes: cache.map(|value| value.1),
            failure_entry_limit: self
                .limits
                .cache
                .entries
                .get()
                .min(MAX_INVALID_RESPONSE_ENTRIES),
            failure_entries: failures.map(|value| value.0),
            failure_expiry_records: failures.map(|value| value.2),
            failure_byte_limit: self
                .limits
                .cache
                .bytes
                .get()
                .min(MAX_INVALID_RESPONSE_BYTES),
            failure_reserved_bytes: failures.map(|value| value.1),
            failure_ttl_seconds: crate::INVALID_RESPONSE_TTL.as_secs(),
            omitted_diagnostics: self
                .omitted_diagnostics
                .load(std::sync::atomic::Ordering::Relaxed),
            managed_connections: self.connections.snapshot(),
            explicit_peer_sockets: self.sockets.snapshot(),
            quic_sockets: self.quic_socket_monitor().snapshot(),
        }
    }
}

impl PeerForwarder {
    /// Observe the shared forwarding domain without retaining its socket pools.
    /// Cloning the monitor observes the same owners rather than a new budget.
    pub fn resource_monitor(&self) -> ForwarderResourceMonitor {
        ForwarderResourceMonitor {
            active: self.active.clone(),
            queued: self.queued.clone(),
            waiters: self.waiters.clone(),
            cache: self.cache.clone(),
            invalid_responses: self.invalid_responses.clone(),
            flights: self.flights.clone(),
            multi_flights: self.multi_flights.clone(),
            limits: self.limits,
            queued_capacity: self.queued_capacity,
            connections: self.connections.clone(),
            sockets: self.sockets.clone(),
            omitted_diagnostics: self.omitted_diagnostics.clone(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::InvalidResponseKey;
    use std::num::NonZeroUsize;
    use tdns_cache::CacheLimits;
    use tdns_transport::OutboundSources;

    fn forwarder() -> PeerForwarder {
        PeerForwarder::new(
            "127.0.0.1:53001".parse().unwrap(),
            OutboundSources::default(),
            ForwarderLimits {
                cache: CacheLimits {
                    entries: NonZeroUsize::new(8).unwrap(),
                    bytes: NonZeroUsize::new(8192).unwrap(),
                },
                active: NonZeroUsize::new(2).unwrap(),
                waiters: NonZeroUsize::new(3).unwrap(),
                udp_payload: 1232,
                max_ecs_v4: 24,
                max_ecs_v6: 56,
            },
        )
        .unwrap()
    }

    #[test]
    fn s01_resource_001_peer_clones_share_sampled_ownership_and_recover() {
        let first = forwarder();
        let other = forwarder();
        let peer = first
            .for_peer("127.0.0.1:53002".parse().unwrap(), crate::PeerProtocol::Tcp)
            .unwrap();
        let monitor = first.resource_monitor();
        assert!(monitor.snapshot().quiescent());
        let active = peer.active.try_acquire().unwrap();
        let queued = peer.queued.try_acquire().unwrap();
        let waiter = peer.waiters.try_acquire().unwrap();
        let snapshot = monitor.snapshot();
        assert_eq!(
            (
                snapshot.active_limit,
                snapshot.queue_limit,
                snapshot.waiter_limit
            ),
            (2, 100, 3)
        );
        assert_eq!(
            (
                snapshot.active_in_use,
                snapshot.queued_in_use,
                snapshot.waiters_in_use
            ),
            (1, 1, 1)
        );
        assert!(!snapshot.quiescent());
        assert_eq!(snapshot.cache_entries, Some(0));
        assert_eq!(snapshot.cache_reserved_bytes, Some(0));
        assert_eq!(snapshot.omitted_diagnostics, 0);
        assert!(other.resource_monitor().snapshot().quiescent());
        drop((active, queued, waiter));
        assert!(monitor.snapshot().quiescent());
    }

    #[test]
    fn s01_resource_001_omitted_diagnostics_are_reported_without_payloads() {
        let forwarder = forwarder();
        forwarder
            .omitted_diagnostics
            .store(3, std::sync::atomic::Ordering::Relaxed);
        let mut report = Vec::new();
        forwarder
            .resource_monitor()
            .snapshot()
            .write(&mut report)
            .unwrap();
        let report = String::from_utf8(report).unwrap();
        assert!(report.contains("response_diagnostics_omitted=3"));
    }

    #[test]
    fn s01_resource_001_failure_expiry_records_and_charged_bytes_are_reported() {
        let forwarder = forwarder();
        let namespace = tdns_cache::Namespace {
            policy_view: 1,
            route: 1,
            route_generation: 1,
            validation_policy: 0,
            validation_generation: 1,
            policy_generation: 1,
        };
        let key = InvalidResponseKey::Single(FlightKey {
            namespace,
            peer: "127.0.0.1:53".parse().unwrap(),
            protocol: crate::PeerProtocol::Udp,
            tls: None,
            query: vec![1, 2, 3],
        });
        let now = tokio::time::Instant::now();
        forwarder
            .invalid_responses
            .try_lock()
            .unwrap()
            .remember(key.clone(), now, 8, 8192);

        let monitor = forwarder.resource_monitor();
        let snapshot = monitor.snapshot();
        assert_eq!(snapshot.failure_entry_limit, 8);
        assert_eq!(snapshot.failure_entries, Some(1));
        assert_eq!(snapshot.failure_expiry_records, Some(1));
        assert!(
            snapshot
                .failure_reserved_bytes
                .is_some_and(|bytes| bytes > 0)
        );
        assert_eq!(snapshot.failure_ttl_seconds, 10);
        let mut report = Vec::new();
        snapshot.write(&mut report).unwrap();
        let report = String::from_utf8(report).unwrap();
        assert!(report.contains("managed_connection_limit=256"));
        assert!(report.contains("managed_upstreams_registered=0"));
        assert!(report.contains("failure_expiry_records=1"));

        let expired = now + crate::INVALID_RESPONSE_TTL + std::time::Duration::from_secs(1);
        assert!(
            !forwarder
                .invalid_responses
                .try_lock()
                .unwrap()
                .contains(&key, expired)
        );
        let snapshot = monitor.snapshot();
        assert_eq!(snapshot.failure_entries, Some(0));
        assert_eq!(snapshot.failure_expiry_records, Some(1));
        assert_eq!(snapshot.failure_reserved_bytes, Some(0));
    }

    #[test]
    fn s01_resource_001_busy_collections_are_independently_unavailable_without_blocking() {
        macro_rules! sample_while_held {
            ($monitor:expr, $guard:expr, $label:literal) => {{
                let guard = $guard;
                let monitor = $monitor.clone();
                let (send, receive) = std::sync::mpsc::channel();
                let sampler = std::thread::spawn(move || {
                    send.send(monitor.snapshot()).unwrap();
                });
                let sampled = receive.recv_timeout(std::time::Duration::from_millis(100));
                drop(guard);
                sampler.join().unwrap();
                sampled.unwrap_or_else(|error| panic!("{} sample blocked: {error}", $label))
            }};
        }

        let forwarder = forwarder();
        let monitor = forwarder.resource_monitor();

        let snapshot = sample_while_held!(
            &monitor,
            forwarder.cache.try_lock().unwrap(),
            "answer cache"
        );
        assert_eq!(snapshot.cache_entries, None);
        assert_eq!(snapshot.cache_reserved_bytes, None);
        assert_eq!(snapshot.failure_entries, Some(0));
        assert_eq!(snapshot.single_flights, Some(0));
        assert_eq!(snapshot.multi_flights, Some(0));
        assert!(!snapshot.quiescent());

        let snapshot = sample_while_held!(
            &monitor,
            forwarder.invalid_responses.try_lock().unwrap(),
            "failure cache"
        );
        assert_eq!(snapshot.cache_entries, Some(0));
        assert_eq!(snapshot.cache_reserved_bytes, Some(0));
        assert_eq!(snapshot.failure_entries, None);
        assert_eq!(snapshot.failure_expiry_records, None);
        assert_eq!(snapshot.failure_reserved_bytes, None);
        assert_eq!(snapshot.single_flights, Some(0));
        assert_eq!(snapshot.multi_flights, Some(0));
        assert!(!snapshot.quiescent());

        let snapshot = sample_while_held!(
            &monitor,
            forwarder.flights.try_lock().unwrap(),
            "single-flight registry"
        );
        assert_eq!(snapshot.cache_entries, Some(0));
        assert_eq!(snapshot.failure_entries, Some(0));
        assert_eq!(snapshot.single_flights, None);
        assert_eq!(snapshot.multi_flights, Some(0));
        assert!(!snapshot.quiescent());

        let snapshot = sample_while_held!(
            &monitor,
            forwarder.multi_flights.try_lock().unwrap(),
            "multi-flight registry"
        );
        assert_eq!(snapshot.cache_entries, Some(0));
        assert_eq!(snapshot.failure_entries, Some(0));
        assert_eq!(snapshot.single_flights, Some(0));
        assert_eq!(snapshot.multi_flights, None);
        assert!(!snapshot.quiescent());

        assert!(monitor.snapshot().quiescent());
    }

    #[test]
    fn s01_resource_001_monitor_does_not_retain_encrypted_socket_pools() {
        let forwarder = forwarder();
        let dot = Arc::downgrade(&forwarder.dot);
        let doh = Arc::downgrade(&forwarder.doh);
        let doq = Arc::downgrade(&forwarder.doq);
        let monitor = forwarder.resource_monitor();
        drop(forwarder);
        assert!(dot.upgrade().is_none() && doh.upgrade().is_none() && doq.upgrade().is_none());
        assert!(monitor.snapshot().quiescent());
    }

    #[tokio::test]
    async fn s01_resource_001_monitor_observes_shared_upstream_ownership() {
        let forwarder = forwarder();
        let peer = forwarder
            .for_peer("127.0.0.1:53002".parse().unwrap(), crate::PeerProtocol::Tcp)
            .unwrap();
        let monitor = peer.resource_monitor();
        let upstream = forwarder
            .connections
            .upstream(
                tdns_transport::Transport::Dot,
                "127.0.0.1:853".parse().unwrap(),
                tdns_transport::ConnectionPoolSettings::default(),
            )
            .unwrap();
        let permit = upstream
            .acquire(tokio::time::Instant::now() + std::time::Duration::from_secs(1))
            .await
            .unwrap();
        let snapshot = monitor.snapshot();
        assert_eq!(snapshot.active_in_use, 0);
        assert_eq!(snapshot.managed_connections.reserved, 1);
        assert_eq!(
            snapshot.managed_connections.upstreams.unwrap().registered,
            1
        );
        assert!(!snapshot.quiescent());
        drop(permit);
        assert!(monitor.snapshot().quiescent());
    }
}
