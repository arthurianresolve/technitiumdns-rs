//! Fixed-cardinality, saturating counters owned by one resolver configuration.
use std::{
    io::{self, Write},
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
};

/// These count resolver events, not packets. Upstream attempts include DNSSEC
/// work and library retries; TCP fallback inside a transport is not another event.
#[derive(Clone, Copy, Debug)]
#[repr(usize)]
pub enum ResolverEvent {
    Requests,
    CacheHits,
    CacheMisses,
    StaleResponses,
    SharedLookups,
    ForegroundStarted,
    PrefetchStarted,
    RefreshStarted,
    WorkerFailures,
    RefreshFailures,
    WorkerQueueFull,
    WaiterLimit,
    BackgroundLimit,
    PrefetchLimit,
    RefreshLimit,
    UpstreamExchangeAttempts,
}
impl ResolverEvent {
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

/// Clones share a bounded configuration-lifetime counter set. No names,
/// addresses, view labels or credentials are stored. Reconfiguration starts a new set.
#[derive(Clone, Default)]
pub struct ResolverCounters(Arc<[AtomicU64; ResolverEvent::ALL.len()]>);
impl ResolverCounters {
    pub(crate) fn record(&self, event: ResolverEvent) {
        let _ = self.0[event as usize].try_update(Ordering::Relaxed, Ordering::Relaxed, |n| {
            Some(n.saturating_add(1))
        });
    }
    pub fn snapshot(&self) -> ResolverSnapshot {
        ResolverSnapshot(std::array::from_fn(|i| self.0[i].load(Ordering::Relaxed)))
    }
}

/// Monotonic per field; concurrent snapshots are not multi-field transactions.
pub struct ResolverSnapshot([u64; ResolverEvent::ALL.len()]);
impl ResolverSnapshot {
    pub fn get(&self, event: ResolverEvent) -> u64 {
        self.0[event as usize]
    }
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
