//! Read-only capacity accounting; sampling never owns a connection pool.
use super::{ConnectionBudget, MAX_CONNECTIONS, MAX_UPSTREAMS, Ordering};
use std::fmt;

/// Independently sampled counters, including connection attempts, idle sockets
/// and background teardown. Reservations are capacity seats, not socket counts.
///
/// Global and upstream values describe overlapping ownership domains and must
/// not be added together. Sampling does not synchronize with connection work,
/// so fields can reflect different instants during acquisition or release.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ConnectionBudgetSnapshot {
    /// Configured aggregate connection reservation ceiling.
    pub connection_limit: usize,
    /// Aggregate semaphore seats currently unavailable, including in-progress
    /// acquisition and idle or active managed connections.
    pub reserved: usize,
    /// Aggregate seats promoted to owners. This can briefly lag `reserved`
    /// while a notified waiter resumes.
    pub claimed: usize,
    /// Callers waiting for an aggregate seat after obtaining endpoint capacity.
    pub global_waiters: usize,
    /// Aggregate reservations held while a QUIC connection is draining.
    pub retiring: usize,
    /// Maximum number of registered protocol/endpoint capacity domains.
    pub upstream_limit: usize,
    /// A busy or poisoned registry is unavailable, distinct from an empty one.
    pub upstreams: Option<UpstreamBudgetSnapshot>,
}

/// Sum of registered protocol/endpoint capacity domains. No peer, source, view
/// or trust identity is exported, and clones of a domain are counted once.
/// These fields overlap the aggregate fields in [`ConnectionBudgetSnapshot`]
/// and must not be added to them.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct UpstreamBudgetSnapshot {
    /// Number of registered protocol/endpoint domains, including idle domains.
    pub registered: usize,
    /// Sum of configured connection limits across registered domains.
    pub connection_limit: usize,
    /// Sum of endpoint semaphore seats currently unavailable. Includes
    /// in-progress acquisition and idle or active managed connections.
    pub reserved: usize,
    /// Sum of endpoint seats promoted to owners; this can briefly lag
    /// `reserved` while a notified waiter resumes.
    pub claimed: usize,
    /// Sum of callers waiting for capacity at an endpoint.
    pub waiters: usize,
    /// Sum of endpoint reservations held while QUIC connections are draining.
    pub retiring: usize,
}

impl ConnectionBudgetSnapshot {
    /// Returns true only when aggregate and per-endpoint reservations, claims,
    /// waiters, and draining counts are zero and the endpoint registry was
    /// sampled successfully. Idle connections and draining endpoints still
    /// own capacity. Registered idle domains and configured limits do not.
    ///
    /// This is a best-effort observation of this manager, not an admission
    /// barrier or proof of process-wide socket closure. Native and
    /// explicit-forwarder snapshots are reported separately and must remain
    /// scoped to their respective owners. Instrumented builds may emit this
    /// source method into separate physical blocks for those call paths; keep
    /// observations for each compiled copy separate and bound them to the
    /// executable that produced them.
    pub fn quiescent(&self) -> bool {
        self.reserved == 0
            && self.claimed == 0
            && self.global_waiters == 0
            && self.retiring == 0
            && self.upstreams.is_some_and(|upstreams| {
                upstreams.reserved == 0
                    && upstreams.claimed == 0
                    && upstreams.waiters == 0
                    && upstreams.retiring == 0
            })
    }
}

impl fmt::Display for ConnectionBudgetSnapshot {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            out,
            "managed_connection_limit={} managed_connections_reserved={} managed_connections_claimed={} managed_connection_waiters={} managed_quic_retiring_reservations={} managed_upstream_limit={}",
            self.connection_limit,
            self.reserved,
            self.claimed,
            self.global_waiters,
            self.retiring,
            self.upstream_limit,
        )?;
        if let Some(upstreams) = self.upstreams {
            write!(
                out,
                " managed_upstreams_registered={} managed_upstream_connection_limit={} managed_upstream_connections_reserved={} managed_upstream_connections_claimed={} managed_upstream_waiters={} managed_upstream_quic_retiring_reservations={}",
                upstreams.registered,
                upstreams.connection_limit,
                upstreams.reserved,
                upstreams.claimed,
                upstreams.waiters,
                upstreams.retiring,
            )
        } else {
            write!(
                out,
                " managed_upstreams_registered=unavailable managed_upstream_connection_limit=unavailable managed_upstream_connections_reserved=unavailable managed_upstream_connections_claimed=unavailable managed_upstream_waiters=unavailable managed_upstream_quic_retiring_reservations=unavailable"
            )
        }
    }
}

impl ConnectionBudget {
    /// Never waits for the registry lock, prunes entries or acquires capacity.
    /// Global and endpoint samples are separate observations, not a transaction.
    pub fn snapshot(&self) -> ConnectionBudgetSnapshot {
        let upstreams = self.upstreams.try_lock().ok().map(|entries| {
            let mut snapshot = UpstreamBudgetSnapshot::default();
            for entry in entries.iter() {
                snapshot.registered += 1;
                snapshot.connection_limit += entry.settings.max_connections();
                snapshot.reserved += entry.reserved();
                snapshot.claimed += entry.claimed.load(Ordering::Relaxed);
                snapshot.waiters += entry.waiting.load(Ordering::Relaxed);
                snapshot.retiring += entry.retiring.load(Ordering::Relaxed);
            }
            snapshot
        });
        ConnectionBudgetSnapshot {
            connection_limit: MAX_CONNECTIONS,
            reserved: MAX_CONNECTIONS - self.total.available_permits(),
            claimed: self.claimed.load(Ordering::Relaxed),
            global_waiters: self.waiting.load(Ordering::Relaxed),
            retiring: self.retiring.load(Ordering::Relaxed),
            upstream_limit: MAX_UPSTREAMS,
            upstreams,
        }
    }
}
