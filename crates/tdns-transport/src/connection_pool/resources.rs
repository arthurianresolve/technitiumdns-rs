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
    pub connection_limit: usize,
    pub reserved: usize,
    pub claimed: usize,
    pub global_waiters: usize,
    pub retiring: usize,
    pub upstream_limit: usize,
    /// A busy or poisoned registry is unavailable, distinct from an empty one.
    pub upstreams: Option<UpstreamBudgetSnapshot>,
}

/// Aggregate protocol/endpoint capacity domains. No peer, source, view or trust
/// identity is exported, and clones of a domain are counted once.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct UpstreamBudgetSnapshot {
    pub registered: usize,
    pub connection_limit: usize,
    pub reserved: usize,
    pub claimed: usize,
    pub waiters: usize,
    pub retiring: usize,
}

impl ConnectionBudgetSnapshot {
    /// Idle connections and draining endpoints still own capacity. A missing
    /// registry sample cannot establish that all owners have been released.
    ///
    /// Returns true only when every sampled ownership count is zero. Registered
    /// upstream domains may remain after their connections have drained. This
    /// observation neither prevents new work nor proves process-wide socket
    /// closure; shutdown must stop admission separately.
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
