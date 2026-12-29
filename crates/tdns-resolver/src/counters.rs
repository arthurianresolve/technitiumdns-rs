//! Fixed-cardinality, saturating counters owned by one resolver configuration.
//! A contended `try_update` may omit increments; these counters are operational
//! telemetry rather than an audit record.
use std::{
    io::{self, Write},
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
};

/// Fixed resolver event identities used by [`ResolverCounters`] and its report.
///
/// These count resolver events, not packets. Upstream attempts include DNSSEC
/// work and library retries; TCP fallback inside a transport is not another event.
/// Variant order is the backing-array index and must match [`Self::ALL`].
#[derive(Clone, Copy, Debug)]
#[repr(usize)]
pub enum ResolverEvent {
    /// A call to the native resolver lookup API.
    Requests,
    /// A lookup served from a fresh cache entry.
    CacheHits,
    /// A lookup that did not use a fresh cache entry, including stale service.
    CacheMisses,
    /// A lookup served from an eligible stale cache entry.
    StaleResponses,
    /// A non-prefetch request joined an already-running lookup.
    SharedLookups,
    /// A new foreground lookup was scheduled.
    ForegroundStarted,
    /// A new prefetch operation was scheduled.
    PrefetchStarted,
    /// A new stale refresh operation was scheduled.
    RefreshStarted,
    /// A foreground or background lookup worker returned an error.
    WorkerFailures,
    /// A non-foreground lookup returned an error or diagnostic.
    RefreshFailures,
    /// A flight-slot or worker-capacity check rejected work.
    WorkerQueueFull,
    /// A client waiter could not be admitted.
    WaiterLimit,
    /// Shared background-work capacity rejected a prefetch or refresh.
    BackgroundLimit,
    /// Prefetch-specific capacity rejected a prefetch.
    PrefetchLimit,
    /// Refresh-specific capacity rejected a refresh.
    RefreshLimit,
    /// An exchange was attempted through a configured upstream route.
    UpstreamExchangeAttempts,
}
impl ResolverEvent {
    /// All resolver events in stable report order.
    ///
    /// Keep this order aligned with the enum discriminants because both index
    /// the fixed-size counter array.
    pub const ALL: [Self; 16] = [
        Self::Requests,
        Self::CacheHits,
        Self::CacheMisses,
        Self::StaleResponses,
        Self::SharedLookups,
        Self::ForegroundStarted,
        Self::PrefetchStarted,
        Self::RefreshStarted,
        Self::WorkerFailures,
        Self::RefreshFailures,
        Self::WorkerQueueFull,
        Self::WaiterLimit,
        Self::BackgroundLimit,
        Self::PrefetchLimit,
        Self::RefreshLimit,
        Self::UpstreamExchangeAttempts,
    ];

    /// Return the stable lowercase name written in the resolver counter report.
    pub fn name(self) -> &'static str {
        match self {
            Self::Requests => "requests",
            Self::CacheHits => "cache_hits",
            Self::CacheMisses => "cache_misses",
            Self::StaleResponses => "stale_responses",
            Self::SharedLookups => "shared_lookups",
            Self::ForegroundStarted => "foreground_started",
            Self::PrefetchStarted => "prefetch_started",
            Self::RefreshStarted => "refresh_started",
            Self::WorkerFailures => "worker_failures",
            Self::RefreshFailures => "refresh_failures",
            Self::WorkerQueueFull => "worker_queue_full",
            Self::WaiterLimit => "waiter_limit",
            Self::BackgroundLimit => "background_limit",
            Self::PrefetchLimit => "prefetch_limit",
            Self::RefreshLimit => "refresh_limit",
            Self::UpstreamExchangeAttempts => "upstream_exchange_attempts",
        }
    }
}

/// Bounded, saturating event counters for one native resolver configuration.
///
/// Clones share the same counters. No names, addresses, view labels or
/// credentials are stored. Reconfiguration starts a new set. This report has
/// a different scope from process-wide transport counters; do not aggregate
/// the two reports as one event total.
#[derive(Clone, Default)]
pub struct ResolverCounters(
    Arc<[AtomicU64; ResolverEvent::ALL.len()]>,
    crate::native_sockets::Monitor,
);
impl ResolverCounters {
    pub(crate) fn native_sockets(&self) -> crate::native_sockets::Monitor {
        self.1.clone()
    }
    pub(crate) fn record(&self, event: ResolverEvent) {
        let _ = self.0[event as usize].try_update(Ordering::Relaxed, Ordering::Relaxed, |n| {
            Some(n.saturating_add(1))
        });
    }
    /// Read each event counter once and return the resulting snapshot.
    ///
    /// Reads are monotonic per field, but concurrent updates can make the
    /// returned fields reflect different instants.
    pub fn snapshot(&self) -> ResolverSnapshot {
        ResolverSnapshot(std::array::from_fn(|i| self.0[i].load(Ordering::Relaxed)))
    }
}

/// A point-in-time read of native resolver counters.
///
/// Values are monotonic per field. A snapshot is not a multi-field transaction,
/// so concurrent event recording can make fields reflect different instants.
pub struct ResolverSnapshot([u64; ResolverEvent::ALL.len()]);
impl ResolverSnapshot {
    /// Return the sampled value for one resolver event.
    pub fn get(&self, event: ResolverEvent) -> u64 {
        self.0[event as usize]
    }

    /// Write all counters in the versioned `resolver_counters` text format.
    ///
    /// The output contains one header and one line per [`ResolverEvent`].
    /// Returns an error if writing to `out` fails.
    pub fn write(&self, out: &mut impl Write) -> io::Result<()> {
        writeln!(out, "resolver_counters version=1 mode=native")?;
        for event in ResolverEvent::ALL {
            writeln!(out, "event={} count={}", event.name(), self.get(event))?;
        }
        Ok(())
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn s05_observability_001_bounded_isolated_and_saturating() {
        let first = ResolverCounters::default();
        let other = ResolverCounters::default();
        first.0[ResolverEvent::Requests as usize].store(u64::MAX - 1, Ordering::Relaxed);
        first.record(ResolverEvent::Requests);
        first.clone().record(ResolverEvent::Requests);
        assert_eq!(first.snapshot().get(ResolverEvent::Requests), u64::MAX);
        assert_eq!(other.snapshot().get(ResolverEvent::Requests), 0);
        let mut out = Vec::new();
        first.snapshot().write(&mut out).unwrap();
        assert_eq!(String::from_utf8(out).unwrap().lines().count(), 17);
        let names: std::collections::BTreeSet<_> = ResolverEvent::ALL
            .map(ResolverEvent::name)
            .into_iter()
            .collect();
        assert_eq!(names.len(), ResolverEvent::ALL.len());
    }
}
