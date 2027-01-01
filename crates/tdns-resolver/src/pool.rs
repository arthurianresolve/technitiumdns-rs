//! Bound pending work before publishing it. A caller owns its waiter permit,
//! while a lookup owns the right to publish through its own absolute deadline.
use super::{
    Key,
    backend::Backend,
    config::Limits,
    reply::{Answer, Failure, Hit, persistent_query},
};
use crate::persistent_cache::{NativePersistentCache, SaveMode};
use crate::{
    MultiFlightKey, MultiTargetKey, QuestionKey, ResolverCounters, ResolverEvent as Event, TlsKey,
};
use ipnet::IpNet;
use std::{
    collections::{BTreeMap, HashMap, VecDeque},
    mem::size_of,
    ops::Bound,
    sync::{
        Arc, Mutex, Weak,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};
use tdns_cache::ecs_cache::{
    ScopeUse, ScopedEntry, UpstreamEcsScope, classify_stored_scope, select_scope_by,
};
use tdns_cache::{CacheKey, Namespace};
use tdns_wire::datagram::Datagram;
use tokio::{
    sync::{Semaphore, watch},
    task::AbortHandle,
    time::{Instant, timeout_at},
};

const MAX_FAILURE_CACHE_BYTES: usize = 1024 * 1024;

type ResultRow = Result<Arc<Answer>, Failure>;
type Receiver = watch::Receiver<Option<ResultRow>>;

#[derive(Clone, Copy, PartialEq, Eq)]
enum WorkKind {
    Foreground,
    Prefetch,
    Refresh,
}

struct Flight {
    result: Receiver,
    task: AbortHandle,
}

struct Cached {
    answer: Arc<Answer>,
    retry: Option<Instant>,
    charge: usize,
    sequence: u128,
}

struct Failed {
    reason: Failure,
    expires_at: Instant,
    charge: usize,
}

impl Cached {
    fn fresh(&self) -> bool {
        self.answer.received.elapsed().as_secs() < u64::from(self.answer.ttl)
    }
    fn eligible(&self, limits: Limits) -> bool {
        self.answer.live()
            && (self.fresh()
                || (self.answer.stale_allowed
                    && self.answer.received.elapsed().as_secs()
                        < u64::from(self.answer.ttl) + u64::from(limits.stale_secs)))
    }
    fn backoff(&self) -> Option<u32> {
        let left = self.retry?.checked_duration_since(Instant::now())?;
        Some(left.as_millis().div_ceil(1000).max(1) as u32)
    }
    fn hit(&self, limits: Limits) -> Hit {
        Hit {
            answer: self.answer.clone(),
            cached: true,
            stale_ttl: (!self.fresh()).then(|| {
                limits
                    .stale_reply_ttl
                    .unwrap_or_else(|| self.backoff().unwrap_or(30))
            }),
        }
    }

    fn prefetch_due(&self, limits: Limits) -> bool {
        limits.prefetch_trigger > 0
            && self
                .answer
                .ttl
                .saturating_sub(self.answer.received.elapsed().as_secs() as u32)
                <= limits.prefetch_trigger
            && self.answer.ttl >= limits.prefetch_eligibility
            && self.answer.diagnostic.is_none()
            && self.answer.positive()
            && self.backoff().is_none()
    }
}

#[derive(Default)]
struct State {
    flights: HashMap<Key, Flight>,
    cache: HashMap<Key, Cached>,
    scoped: HashMap<Key, Vec<ScopedEntry<Key>>>,
    order: BTreeMap<u128, (Key, Instant)>,
    // Deadlines from this insertion sequence onward are nondecreasing.
    // Once the head reaches it, expiry pressure needs only the FIFO head.
    ordered_from: u128,
    next_sequence: u128,
    failures: HashMap<Key, Failed>,
    failure_order: VecDeque<Key>,
    failure_bytes: usize,
    failure_fifo_evictions: u64,
    bytes: usize,
    cache_expiry_reclaims: u64,
    cache_fifo_evictions: u64,
    cache_plain_signature_misses: u64,
    cache_plain_ttl_misses: u64,
}

impl State {
    fn base(key: &Key) -> Key {
        let mut base = key.clone();
        base.ecs = None;
        base.client_source = None;
        base
    }

    fn scoped_entry(key: &Key, answer: &Answer, limits: Limits) -> Option<ScopedEntry<Key>> {
        let source = key.ecs?;
        let maximum = if source.addr().is_ipv4() {
            limits.max_ecs_v4
        } else {
            limits.max_ecs_v6
        };
        let bits = if source.addr().is_ipv4() { 32 } else { 128 };
        let scope = match answer.ecs_scope? {
            UpstreamEcsScope::Absent => 0,
            UpstreamEcsScope::Reported(scope) => scope,
        };
        let stored = classify_stored_scope(source.prefix_len(), scope, maximum, bits)?;
        let network = IpNet::new(source.addr(), stored.storage_prefix)
            .ok()?
            .trunc();
        Some(ScopedEntry {
            network,
            use_as: stored.use_as,
            expires_at: 0,
            value: key.clone(),
        })
    }

    fn selected_key(
        &self,
        key: &Key,
        address: Option<std::net::IpAddr>,
        limits: Limits,
        fresh_only: bool,
    ) -> Option<Key> {
        if !key.need_signatures {
            let mut complete = key.clone();
            complete.need_signatures = true;
            if let Some(selected) = self.selected_exact(&complete, address, limits, fresh_only) {
                return Some(selected);
            }
        }
        self.selected_exact(key, address, limits, fresh_only)
    }

    fn selected_exact(
        &self,
        key: &Key,
        address: Option<std::net::IpAddr>,
        limits: Limits,
        fresh_only: bool,
    ) -> Option<Key> {
        let Some(source) = key.ecs else {
            return self
                .cache
                .get(key)
                .filter(|entry| entry.eligible(limits) && (!fresh_only || entry.fresh()))
                .map(|_| key.clone());
        };
        let entries = self.scoped.get(&Self::base(key))?;
        select_scope_by(
            entries,
            address.unwrap_or(source.addr()),
            key.client_source,
            |entry| {
                self.cache.get(&entry.value).is_some_and(|cached| {
                    cached.eligible(limits) && (!fresh_only || cached.fresh())
                })
            },
        )
        .map(|entry| entry.value.clone())
    }

    /// Classify a DO=1 miss without promoting the plain retry to a usable hit.
    /// Only nonvalidating UDP routes without ECS can publish this sibling key.
    /// The caller has already ruled out an eligible complete answer and failure.
    fn observe_plain_miss(&mut self, key: &Key) {
        if self.cache.is_empty() {
            return;
        }
        let mut plain = key.clone();
        plain.need_signatures = false;
        let Some(entry) = self.cache.get(&plain) else {
            return;
        };
        let counter = if !entry.fresh() {
            &mut self.cache_plain_ttl_misses
        } else if entry.answer.live() {
            &mut self.cache_plain_signature_misses
        } else {
            return;
        };
        *counter = counter.saturating_add(1);
    }

    fn charge(key: &Key, answer: &Answer) -> usize {
        // Reserve space for both key copies (map and eviction order), the
        // parsed message, its record/query vectors and variable wire data.
        // This is an estimated cache reservation, not process RSS.
        size_of::<Cached>()
            .saturating_add(
                2 * size_of::<Key>()
                    + size_of::<Instant>()
                    + size_of::<u128>()
                    + 2 * size_of::<usize>(),
            )
            .saturating_add(2 * key.query.name().len())
            .saturating_add(answer.storage_reservation())
            .saturating_add(2 * size_of::<usize>()) // Arc allocation header
            .saturating_add(if key.ecs.is_some() {
                size_of::<ScopedEntry<Key>>() + size_of::<Key>() + key.query.name().len()
            } else {
                0
            })
    }

    fn remove_failure(&mut self, key: &Key) {
        if let Some(failed) = self.failures.remove(key) {
            self.failure_bytes -= failed.charge;
            self.failure_order.retain(|candidate| candidate != key);
        }
    }

    fn failure(&mut self, key: &Key, now: Instant) -> Option<Failure> {
        let failed = self.failures.get(key)?;
        if now < failed.expires_at {
            return Some(failed.reason);
        }
        self.remove_failure(key);
        None
    }

    fn remember_failure(&mut self, key: &Key, reason: Failure, limits: Limits) {
        self.remove_failure(key);
        // Failure traffic must not evict live answers or grow without bound.
        let capacity = limits.entries.clamp(1, 1024);
        let byte_limit = limits.cache_bytes.min(MAX_FAILURE_CACHE_BYTES);
        let charge = Self::failure_charge(key);
        if charge > byte_limit {
            return;
        }
        while self.failures.len() >= capacity
            || self.failure_bytes > byte_limit.saturating_sub(charge)
        {
            let Some(oldest) = self.failure_order.pop_front() else {
                debug_assert!(false, "native failure cache order lost an entry");
                return;
            };
            if let Some(failed) = self.failures.remove(&oldest) {
                self.failure_bytes -= failed.charge;
                self.failure_fifo_evictions = self.failure_fifo_evictions.saturating_add(1);
            }
        }
        self.failure_order.push_back(key.clone());
        self.failures.insert(
            key.clone(),
            Failed {
                reason,
                expires_at: Instant::now() + Duration::from_secs(u64::from(limits.failure_secs)),
                charge,
            },
        );
        self.failure_bytes += charge;
    }

    /// Estimate the two retained key copies (map and FIFO), failure metadata,
    /// and dynamic query-name bytes. Like answer-cache charging, this is a
    /// bounded admission estimate, not allocator or process RSS accounting.
    fn failure_charge(key: &Key) -> usize {
        size_of::<Failed>()
            .saturating_add(size_of::<Key>().saturating_mul(2))
            .saturating_add(key.query.name().len().saturating_mul(2))
    }

    /// Remove the answer, byte charge and scope. The caller owns removal
    /// from the FIFO index so eviction can pop the oldest entry just once.
    fn remove_cached(&mut self, key: &Key) -> Option<Cached> {
        let old = self.cache.remove(key)?;
        self.bytes -= old.charge;
        if key.ecs.is_some() {
            let base = Self::base(key);
            if let Some(entries) = self.scoped.get_mut(&base) {
                entries.retain(|entry| &entry.value != key);
                if entries.is_empty() {
                    self.scoped.remove(&base);
                }
            }
        }
        Some(old)
    }

    fn remove(&mut self, key: &Key) {
        if let Some(old) = self.remove_cached(key) {
            self.order.remove(&old.sequence);
        }
    }

    // Compact the scoped vector once per batch. Each FIFO index entry is
    // removed by its insertion sequence without scanning unrelated answers.
    fn remove_scopes(
        &mut self,
        key: &Key,
        mut remove: impl FnMut(&ScopedEntry<Key>, &HashMap<Key, Cached>) -> bool,
    ) -> u64 {
        let base = Self::base(key);
        let Some(entries) = self.scoped.get_mut(&base) else {
            return 0;
        };
        let removed: Vec<_> = entries
            .extract_if(.., |entry| remove(entry, &self.cache))
            .map(|entry| entry.value)
            .collect();
        if removed.is_empty() {
            return 0;
        }
        let mut reclaimed = 0;
        for victim in &removed {
            if let Some(old) = self.cache.remove(victim) {
                self.bytes -= old.charge;
                self.order.remove(&old.sequence);
                reclaimed += 1;
            }
        }
        if entries.is_empty() {
            self.scoped.remove(&base);
        }
        reclaimed
    }

    fn prune_expired_scope(&mut self, key: &Key, limits: Limits) {
        let count = self.remove_scopes(key, |entry, cache| {
            cache
                .get(&entry.value)
                .is_none_or(|cached| !cached.eligible(limits))
        });
        self.cache_expiry_reclaims = self.cache_expiry_reclaims.saturating_add(count);
    }

    fn remove_overlapping_covering(&mut self, key: &Key, network: IpNet) {
        self.remove_scopes(key, |entry, _| {
            entry.use_as == ScopeUse::Covering
                && (entry.network.contains(&network.network())
                    || network.contains(&entry.network.network()))
        });
    }

    fn make_room(&mut self, charge: usize, limits: Limits) {
        let mut candidates = 16;
        let mut next = Bound::Unbounded;
        while self.cache.len() >= limits.entries || self.bytes > limits.cache_bytes - charge {
            let Some((&first, _)) = self.order.first_key_value() else {
                break;
            };
            let mut victim = first;
            let now = Instant::now();
            if first < self.ordered_from && candidates > 0 {
                for (&sequence, (_, until)) in
                    self.order.range((next, Bound::Unbounded)).take(candidates)
                {
                    candidates -= 1;
                    next = Bound::Excluded(sequence);
                    if *until <= now {
                        victim = sequence;
                        break;
                    }
                }
            }
            let entry = if victim == first {
                self.order.pop_first().map(|(_, entry)| entry)
            } else {
                self.order.remove(&victim)
            };
            let Some((old, until)) = entry else {
                break;
            };
            let expired = until <= now;
            if self.remove_cached(&old).is_some() {
                if expired {
                    self.cache_expiry_reclaims = self.cache_expiry_reclaims.saturating_add(1);
                } else {
                    self.cache_fifo_evictions = self.cache_fifo_evictions.saturating_add(1);
                }
            }
        }
    }

    fn publish(&mut self, key: &Key, result: &ResultRow, limits: Limits) {
        match result {
            Ok(answer) => {
                let mut stored = key.clone();
                stored.need_signatures = answer.signatures_requested;
                if !answer.signatures_requested {
                    let mut complete = stored.clone();
                    complete.need_signatures = true;
                    if self
                        .cache
                        .get(&complete)
                        .is_some_and(|entry| entry.fresh() && entry.eligible(limits))
                    {
                        // A concurrent EDNS lookup already supplied the
                        // reusable answer. Retaining a late plain response
                        // would spend capacity and could evict that answer.
                        self.remove_failure(&stored);
                        self.remove(&stored);
                        return;
                    }
                }
                self.remove_failure(&stored);
                self.remove(&stored);
                // A response to an EDNS DO request can replace an older
                // plain answer. A plain response must never replace a
                // signature-capable entry used by DO=1 clients.
                if answer.signatures_requested {
                    let mut plain = stored.clone();
                    plain.need_signatures = false;
                    self.remove_failure(&plain);
                    self.remove(&plain);
                }
                // CD clients can inspect a fresh raw signature whose time
                // window fails local validation, but it must not occupy the
                // reusable cache or suppress a later peer fetch.
                if key.unchecked && !answer.live() {
                    return;
                }
                let charge = Self::charge(&stored, answer);
                let scope = if stored.ecs.is_some() {
                    Self::scoped_entry(&stored, answer, limits)
                } else {
                    None
                };
                if answer.ttl == 0 {
                    // A definitive zero-TTL answer contradicts older
                    // covering scopes, even though it cannot itself be cached.
                    if (answer.positive() || answer.negative_with_soa())
                        && answer.diagnostic.is_none()
                        && let Some(scope) = &scope
                        && scope.use_as == ScopeUse::Covering
                    {
                        self.remove_overlapping_covering(&stored, scope.network);
                    }
                    return;
                }
                if charge > limits.cache_bytes || (stored.ecs.is_some() && scope.is_none()) {
                    return;
                }
                let Some(sequence) = self.next_sequence.checked_add(1) else {
                    return;
                };
                // Keep scope selection bounded even when the global entry
                // limit is configured much higher. The cold answer is still
                // returned; excess distinct prefixes are simply not cached.
                if stored.ecs.is_some()
                    && self
                        .scoped
                        .get(&Self::base(&stored))
                        .is_some_and(|entries| entries.len() >= 64)
                {
                    self.prune_expired_scope(&stored, limits);
                    if self
                        .scoped
                        .get(&Self::base(&stored))
                        .is_some_and(|entries| entries.len() >= 64)
                    {
                        return;
                    }
                }
                self.make_room(charge, limits);
                self.bytes += charge;
                let stale = if answer.stale_allowed {
                    limits.stale_secs
                } else {
                    0
                };
                let retention = Duration::from_secs(u64::from(answer.ttl) + u64::from(stale));
                let until = answer.received + retention;
                if self
                    .order
                    .last_key_value()
                    .is_some_and(|(_, (_, last))| *last > until)
                {
                    self.ordered_from = sequence;
                }
                self.order.insert(sequence, (stored.clone(), until));
                self.next_sequence = sequence;
                if let Some(scope) = scope {
                    self.scoped
                        .entry(Self::base(&stored))
                        .or_default()
                        .push(scope);
                }
                self.cache.insert(
                    stored,
                    Cached {
                        answer: answer.clone(),
                        retry: None,
                        charge,
                        sequence,
                    },
                );
            }
            Err(Failure::Bogus) => {
                self.remove(key);
                self.remember_failure(key, Failure::Bogus, limits);
            }
            Err(
                reason @ (Failure::Upstream
                | Failure::DohBody
                | Failure::PeerServFail(_)
                | Failure::PeerTimeout),
            ) => {
                // A DO=0 caller can reuse an entry fetched with DO=1. Apply
                // retry state to that same exact entry, without widening a
                // failed ECS request to other prefixes covered by its answer.
                let mut complete = key.clone();
                complete.need_signatures = true;
                let fresh_requested = self
                    .cache
                    .get(key)
                    .is_some_and(|entry| entry.fresh() && entry.eligible(limits));
                let retry_key = if !key.need_signatures
                    && self.cache.get(&complete).is_some_and(|entry| {
                        entry.eligible(limits) && (entry.fresh() || !fresh_requested)
                    }) {
                    &complete
                } else {
                    key
                };
                if let Some(entry) = self
                    .cache
                    .get_mut(retry_key)
                    .filter(|entry| entry.eligible(limits))
                {
                    entry.retry = Some(
                        Instant::now() + Duration::from_secs(u64::from(limits.stale_retry_secs)),
                    );
                } else {
                    // Eligibility may expire while the refresh is in flight.
                    // A retry on an unusable answer would be lost on the next lookup.
                    self.remove(retry_key);
                    self.remember_failure(key, *reason, limits);
                }
            }
            Err(Failure::Busy | Failure::Deadline) => {}
        }
    }
}

struct Owner {
    key: Key,
    state: Arc<Mutex<State>>,
    sender: Option<watch::Sender<Option<ResultRow>>>,
    counters: ResolverCounters,
    kind: WorkKind,
    limits: Limits,
    persistence: Option<(Arc<NativePersistentCache>, CacheKey<QuestionKey>)>,
}

struct QueueWaiter(Arc<AtomicUsize>);

impl QueueWaiter {
    fn new(count: Arc<AtomicUsize>) -> Self {
        count.fetch_add(1, Ordering::AcqRel);
        Self(count)
    }
}

impl Drop for QueueWaiter {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

impl Owner {
    fn finish(&mut self, mut result: ResultRow) {
        if let (Some((persistence, cache_key)), Ok(answer)) = (&self.persistence, &result)
            && let Some((query, response, ttl, age_ms)) = answer.persistent_datagrams(&self.key)
        {
            persistence.insert(cache_key.clone(), query, response, ttl, age_ms);
        }
        if let Some(sender) = self.sender.take() {
            let mut state = self.state.lock().unwrap();
            // A rejected refresh cannot displace a still-authenticated stale
            // generation or return the rejected RRset to waiting clients. A
            // DO=0 refresh can reuse a checked entry stored under its DO=1 key.
            // Match lookup's fresh-first exact-key order without guessing an
            // ECS client address from the subnet stored in the work key.
            let mut complete_key = self.key.clone();
            complete_key.need_signatures = true;
            let cached_key = if !self.key.need_signatures
                && state
                    .cache
                    .get(&complete_key)
                    .is_some_and(|entry| entry.fresh() && entry.eligible(self.limits))
            {
                Some(complete_key.clone())
            } else if state
                .cache
                .get(&self.key)
                .is_some_and(|entry| entry.fresh() && entry.eligible(self.limits))
            {
                Some(self.key.clone())
            } else if !self.key.need_signatures
                && state
                    .cache
                    .get(&complete_key)
                    .is_some_and(|entry| entry.eligible(self.limits))
            {
                Some(complete_key)
            } else if state
                .cache
                .get(&self.key)
                .is_some_and(|entry| entry.eligible(self.limits))
            {
                Some(self.key.clone())
            } else {
                None
            };
            let has_authenticated_stale = cached_key
                .as_ref()
                .and_then(|key| state.cache.get(key))
                .is_some_and(|entry| {
                    entry.answer.validating
                        && entry.answer.stale_allowed
                        && entry.eligible(self.limits)
                });
            if has_authenticated_stale
                && (matches!(result, Err(Failure::Bogus))
                    || result.as_ref().is_ok_and(|a| a.diagnostic.is_some()))
            {
                result = Err(Failure::Upstream);
            }
            if result.is_err() {
                self.counters.record(Event::WorkerFailures);
            }
            if self.kind != WorkKind::Foreground
                && (result.is_err() || result.as_ref().is_ok_and(|a| a.diagnostic.is_some()))
            {
                self.counters.record(Event::RefreshFailures);
            }
            state.publish(&self.key, &result, self.limits);
            state.flights.remove(&self.key);
            sender.send_replace(Some(result));
        }
    }
}
impl Drop for Owner {
    fn drop(&mut self) {
        self.finish(Err(Failure::Upstream))
    }
}

/// A read-only resource monitor. Semaphore, connection and collection
/// observations are best-effort samples, not one transaction. Busy or poisoned
/// registries are unavailable rather than measured zeroes.
#[derive(Clone)]
pub struct ResourceMonitor {
    state: Arc<Mutex<State>>,
    workers: Arc<Semaphore>,
    queued: Arc<AtomicUsize>,
    waiters: Arc<Semaphore>,
    background: Arc<Semaphore>,
    prefetch: Arc<Semaphore>,
    refresh: Arc<Semaphore>,
    limits: Limits,
    persistence: Option<Arc<NativePersistentCache>>,
    connections: Arc<tdns_transport::ConnectionBudget>,
    validation_reuse: Vec<hickory_net::dnssec::AuthenticatedCacheMonitor>,
    backends: Vec<Weak<Backend>>,
    sockets: crate::native_sockets::Monitor,
}

/// Best-effort ownership samples for the native resolver pool.
///
/// `None` means unavailable, including lock contention; it is distinct from a
/// measured zero. Cache byte fields represent accounting charges rather than
/// process RSS. Explicit-peer forwarding has a separate
/// [`ForwarderResourceSnapshot`](crate::ForwarderResourceSnapshot); its counters
/// describe different owners and must not be added to these fields as if they
/// represented the same pool.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ResourceSnapshot {
    /// Native sockets outside managed encrypted pools; sampled independently.
    pub upstream_sockets: crate::NativeSocketSnapshot,
    /// Configured number of native worker permits.
    pub worker_limit: usize,
    /// Native worker permits held when this field was sampled.
    pub workers_in_use: usize,
    /// Additional foreground flights allowed beyond `worker_limit`.
    pub foreground_queue_allowance: usize,
    /// Foreground tasks waiting to acquire a worker permit at sample time.
    pub worker_acquisition_waiters: usize,
    /// Maximum number of foreground flights, including active workers.
    pub foreground_flight_limit: usize,
    /// Number of active native flights, or `None` if the flight registry was unavailable.
    pub flights: Option<usize>,
    /// Configured number of native client-waiter permits.
    pub waiter_limit: usize,
    /// Native client-waiter permits held at sample time.
    pub waiters_in_use: usize,
    /// Configured number of background-work permits.
    pub background_limit: usize,
    /// Background-work permits held at sample time.
    pub background_in_use: usize,
    /// Configured number of prefetch permits.
    pub prefetch_limit: usize,
    /// Prefetch permits held at sample time.
    pub prefetch_in_use: usize,
    /// Configured number of stale-refresh permits.
    pub refresh_limit: usize,
    /// Stale-refresh permits held at sample time.
    pub refresh_in_use: usize,
    /// Configured maximum number of native cache entries.
    pub cache_entry_limit: usize,
    /// Resident native cache entries, or `None` if the cache lock was unavailable.
    pub cache_entries: Option<usize>,
    /// Configured maximum charged bytes for the native answer cache.
    pub cache_byte_limit: usize,
    /// Charged bytes in the native answer cache, or `None` if unavailable.
    pub cache_reserved_bytes: Option<usize>,
    /// Expired native cache entries reclaimed during maintenance.
    pub cache_expiry_reclaims: Option<u64>,
    /// Native cache entries evicted by FIFO admission.
    pub cache_fifo_evictions: Option<u64>,
    /// DO=1 lookups that missed a fresh, otherwise reusable plain UDP retry.
    /// Each caller counts once, even when several share one upstream fetch.
    pub cache_plain_signature_misses: Option<u64>,
    /// DO=1 lookups that found the matching plain retry past its TTL instead.
    /// Entries already reclaimed before the lookup cannot be classified.
    pub cache_plain_ttl_misses: Option<u64>,
    /// Configured maximum number of cached upstream-failure entries.
    pub failure_entry_limit: usize,
    /// Resident cached upstream-failure entries, or `None` if unavailable.
    pub failure_entries: Option<usize>,
    /// Expiry records retained for cached upstream failures, or `None` if unavailable.
    pub failure_expiry_records: Option<usize>,
    /// Configured lifetime in seconds for cached upstream failures.
    pub failure_ttl_seconds: u64,
    /// Effective charged-byte limit for failures, capped at 1 MiB and the cache budget.
    pub failure_byte_limit: usize,
    /// Charged failure-cache bytes, or `None` if the resolver state was unavailable.
    pub failure_reserved_bytes: Option<usize>,
    /// Failure entries evicted by the FIFO entry or byte budget.
    pub failure_fifo_evictions: Option<u64>,
    /// Number of native routes with authenticated validation reuse enabled.
    pub validation_reuse_routes: usize,
    /// Configured maximum validation-reuse entries per route.
    pub validation_reuse_entry_limit: usize,
    /// Configured charged-byte limit per validation-reuse route.
    pub validation_reuse_byte_limit: usize,
    /// Resident authenticated validation-reuse entries, or `None` if unavailable.
    pub validation_reuse_entries: Option<usize>,
    /// Charged validation-reuse bytes, or `None` if unavailable.
    pub validation_reuse_reserved_bytes: Option<usize>,
    /// Snapshot of upstream capacity owned by the shared transport manager.
    pub managed_connections: tdns_transport::ConnectionBudgetSnapshot,
    /// Number of Hickory iterative resolver instances represented below.
    pub hickory_recursor_instances: usize,
    /// Approximate entries in Hickory's ordinary recursor response caches.
    pub hickory_response_cache_entries: Option<u64>,
    /// Sum of configured ordinary recursor response-cache capacities.
    pub hickory_response_cache_capacity: Option<u64>,
    /// Approximate entries in Hickory's DNSSEC-validated response caches.
    pub hickory_validated_cache_entries: Option<u64>,
    /// Sum of configured DNSSEC-validated response-cache capacities.
    pub hickory_validated_cache_capacity: Option<u64>,
    /// Retained Hickory RRset validation results, or `None` if any lock was busy.
    pub hickory_validation_cache_entries: Option<usize>,
    /// Sum of Hickory RRset validation-cache capacities.
    pub hickory_validation_cache_capacity: Option<usize>,
    /// Retained authenticated MTL ladders, or `None` if any cache lock was busy.
    pub hickory_mtl_ladder_cache_entries: Option<usize>,
    /// Bytes charged to retained authenticated MTL ladders.
    pub hickory_mtl_ladder_cache_bytes: Option<usize>,
    /// Sum of configured MTL ladder entry capacities.
    pub hickory_mtl_ladder_cache_entry_capacity: Option<usize>,
    /// Sum of configured MTL ladder byte capacities.
    pub hickory_mtl_ladder_cache_byte_capacity: Option<usize>,
    /// Retained name-server pools, or `None` if any contributing lock was busy.
    pub hickory_name_server_cache_entries: Option<usize>,
    /// Sum of configured name-server pool cache capacities.
    pub hickory_name_server_cache_capacity: Option<usize>,
    /// Retained connections, or `None` if any contributing lock was busy.
    pub hickory_connection_cache_entries: Option<usize>,
    /// Sum of configured connection cache capacities.
    pub hickory_connection_cache_capacity: Option<usize>,
    /// Number of ordinary Hickory Resolver owners, or `None` if an ECS registry was busy.
    pub hickory_resolver_instances: Option<usize>,
    /// Approximate ordinary Resolver response-cache entries.
    pub hickory_resolver_response_cache_entries: Option<u64>,
    /// Sum of ordinary Resolver response-cache capacities.
    pub hickory_resolver_response_cache_capacity: Option<u64>,
    /// Retained ordinary Resolver RRset validation results, or `None` if a cache lock was busy.
    pub hickory_resolver_validation_cache_entries: Option<usize>,
    /// Sum of ordinary Resolver RRset validation-cache capacities.
    pub hickory_resolver_validation_cache_capacity: Option<usize>,
    /// Retained ordinary Resolver authenticated MTL ladders, or `None` if a cache lock was busy.
    pub hickory_resolver_mtl_ladder_cache_entries: Option<usize>,
    /// Bytes charged to ordinary Resolver authenticated MTL ladders.
    pub hickory_resolver_mtl_ladder_cache_bytes: Option<usize>,
    /// Sum of ordinary Resolver MTL ladder entry capacities.
    pub hickory_resolver_mtl_ladder_cache_entry_capacity: Option<usize>,
    /// Sum of ordinary Resolver MTL ladder byte capacities.
    pub hickory_resolver_mtl_ladder_cache_byte_capacity: Option<usize>,
}

/// Best-effort ownership sample for the opt-in native persistent-answer cache.
///
/// The persisted-answer cache has an independent limit from the regular
/// resolver answer cache. `None` usage fields mean its lock was busy or
/// poisoned, never zero use.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct NativePersistentCacheSnapshot {
    /// Maximum resident entries configured for the persisted-answer cache.
    pub entry_limit: usize,
    /// Resident entries, or `None` when the cache could not be sampled.
    pub entries: Option<usize>,
    /// Maximum estimated retained bytes configured for this cache.
    pub byte_limit: usize,
    /// Estimated retained bytes, or `None` when the cache could not be sampled.
    pub reserved_bytes: Option<usize>,
}

impl ResourceSnapshot {
    /// Whether native-pool work and managed connections have drained and every
    /// required native cache sample is available. Retained cache entries may be
    /// nonzero.
    ///
    /// The fields are sampled independently. A true result neither stops
    /// admission nor proves that connections outside this pool's managed budget
    /// closed. Explicit-peer forwarding is reported separately.
    pub fn quiescent(&self) -> bool {
        self.flights == Some(0)
            && self.worker_acquisition_waiters == 0
            && self.workers_in_use == 0
            && self.waiters_in_use == 0
            && self.background_in_use == 0
            && self.prefetch_in_use == 0
            && self.refresh_in_use == 0
            && self.cache_entries.is_some()
            && self.cache_reserved_bytes.is_some()
            && self.cache_expiry_reclaims.is_some()
            && self.cache_fifo_evictions.is_some()
            && self.cache_plain_signature_misses.is_some()
            && self.cache_plain_ttl_misses.is_some()
            && self.failure_entries.is_some()
            && self.failure_expiry_records.is_some()
            && self.failure_reserved_bytes.is_some()
            && self.failure_fifo_evictions.is_some()
            && self.validation_reuse_entries.is_some()
            && self.validation_reuse_reserved_bytes.is_some()
            && self.hickory_response_cache_entries.is_some()
            && self.hickory_response_cache_capacity.is_some()
            && self.hickory_validated_cache_entries.is_some()
            && self.hickory_validated_cache_capacity.is_some()
            && self.hickory_validation_cache_entries.is_some()
            && self.hickory_validation_cache_capacity.is_some()
            && self.hickory_mtl_ladder_cache_entries.is_some()
            && self.hickory_mtl_ladder_cache_bytes.is_some()
            && self.hickory_mtl_ladder_cache_entry_capacity.is_some()
            && self.hickory_mtl_ladder_cache_byte_capacity.is_some()
            && self.hickory_name_server_cache_entries.is_some()
            && self.hickory_name_server_cache_capacity.is_some()
            && self.hickory_connection_cache_entries.is_some()
            && self.hickory_connection_cache_capacity.is_some()
            && self.hickory_resolver_instances.is_some()
            && self.hickory_resolver_response_cache_entries.is_some()
            && self.hickory_resolver_response_cache_capacity.is_some()
            && self.hickory_resolver_validation_cache_entries.is_some()
            && self.hickory_resolver_validation_cache_capacity.is_some()
            && self.hickory_resolver_mtl_ladder_cache_entries.is_some()
            && self.hickory_resolver_mtl_ladder_cache_bytes.is_some()
            && self
                .hickory_resolver_mtl_ladder_cache_entry_capacity
                .is_some()
            && self
                .hickory_resolver_mtl_ladder_cache_byte_capacity
                .is_some()
            && self.managed_connections.quiescent()
    }

    /// Write the versioned local resource report without treating unavailable
    /// samples or resources outside the monitor's scope as measured zeroes.
    pub fn write(&self, out: &mut impl std::io::Write) -> std::io::Result<()> {
        fn sampled(value: Option<impl ToString>) -> String {
            value.map_or_else(|| "unavailable".to_owned(), |value| value.to_string())
        }

        writeln!(
            out,
            "native_resource_budget version=7 sampling=best_effort socket_scope=project_managed quiescent={} worker_limit={} workers_in_use={} foreground_queue_allowance={} foreground_flight_limit={} worker_acquisition_waiters={} flights={} waiter_limit={} waiters_in_use={} background_limit={} background_in_use={} prefetch_limit={} prefetch_in_use={} refresh_limit={} refresh_in_use={} cache_entry_limit={} cache_entries={} cache_byte_limit={} cache_reserved_bytes={} cache_expiry_reclaims={} cache_fifo_evictions={} cache_plain_signature_misses={} cache_plain_ttl_misses={} failure_entry_limit={} failure_entries={} failure_expiry_records={} failure_ttl_seconds={} failure_byte_limit={} failure_reserved_bytes={} failure_fifo_evictions={} validation_reuse_routes={} validation_reuse_entry_limit={} validation_reuse_byte_limit={} validation_reuse_entries={} validation_reuse_reserved_bytes={} other_upstream_connections=unavailable {}",
            self.quiescent(),
            self.worker_limit,
            self.workers_in_use,
            self.foreground_queue_allowance,
            self.foreground_flight_limit,
            self.worker_acquisition_waiters,
            sampled(self.flights),
            self.waiter_limit,
            self.waiters_in_use,
            self.background_limit,
            self.background_in_use,
            self.prefetch_limit,
            self.prefetch_in_use,
            self.refresh_limit,
            self.refresh_in_use,
            self.cache_entry_limit,
            sampled(self.cache_entries),
            self.cache_byte_limit,
            sampled(self.cache_reserved_bytes),
            sampled(self.cache_expiry_reclaims),
            sampled(self.cache_fifo_evictions),
            sampled(self.cache_plain_signature_misses),
            sampled(self.cache_plain_ttl_misses),
            self.failure_entry_limit,
            sampled(self.failure_entries),
            sampled(self.failure_expiry_records),
            self.failure_ttl_seconds,
            self.failure_byte_limit,
            sampled(self.failure_reserved_bytes),
            sampled(self.failure_fifo_evictions),
            self.validation_reuse_routes,
            self.validation_reuse_entry_limit,
            self.validation_reuse_byte_limit,
            sampled(self.validation_reuse_entries),
            sampled(self.validation_reuse_reserved_bytes),
            self.managed_connections,
        )?;
        writeln!(
            out,
            "hickory_cache_ownership version=2 sampling=best_effort recursor_instances={} response_cache_entries={} response_cache_capacity={} validated_response_cache_entries={} validated_response_cache_capacity={} validation_cache_entries={} validation_cache_capacity={} mtl_ladder_cache_entries={} mtl_ladder_cache_bytes={} mtl_ladder_cache_entry_capacity={} mtl_ladder_cache_byte_capacity={} name_server_cache_entries={} name_server_cache_capacity={} connection_cache_entries={} connection_cache_capacity={} ordinary_resolver_instances={} ordinary_response_cache_entries={} ordinary_response_cache_capacity={} ordinary_validation_cache_entries={} ordinary_validation_cache_capacity={} ordinary_mtl_ladder_cache_entries={} ordinary_mtl_ladder_cache_bytes={} ordinary_mtl_ladder_cache_entry_capacity={} ordinary_mtl_ladder_cache_byte_capacity={}",
            self.hickory_recursor_instances,
            sampled(self.hickory_response_cache_entries),
            sampled(self.hickory_response_cache_capacity),
            sampled(self.hickory_validated_cache_entries),
            sampled(self.hickory_validated_cache_capacity),
            sampled(self.hickory_validation_cache_entries),
            sampled(self.hickory_validation_cache_capacity),
            sampled(self.hickory_mtl_ladder_cache_entries),
            sampled(self.hickory_mtl_ladder_cache_bytes),
            sampled(self.hickory_mtl_ladder_cache_entry_capacity),
            sampled(self.hickory_mtl_ladder_cache_byte_capacity),
            sampled(self.hickory_name_server_cache_entries),
            sampled(self.hickory_name_server_cache_capacity),
            sampled(self.hickory_connection_cache_entries),
            sampled(self.hickory_connection_cache_capacity),
            sampled(self.hickory_resolver_instances),
            sampled(self.hickory_resolver_response_cache_entries),
            sampled(self.hickory_resolver_response_cache_capacity),
            sampled(self.hickory_resolver_validation_cache_entries),
            sampled(self.hickory_resolver_validation_cache_capacity),
            sampled(self.hickory_resolver_mtl_ladder_cache_entries),
            sampled(self.hickory_resolver_mtl_ladder_cache_bytes),
            sampled(self.hickory_resolver_mtl_ladder_cache_entry_capacity),
            sampled(self.hickory_resolver_mtl_ladder_cache_byte_capacity),
        )
    }
}

impl ResourceMonitor {
    /// Observe the shared managed DoQ domain. Opaque native QUIC is outside it.
    pub fn quic_socket_monitor(&self) -> tdns_transport::QuicSocketMonitor {
        self.connections.quic_socket_monitor()
    }

    /// Sample the optional native persisted-answer cache without waiting for its lock.
    ///
    /// `None` means persistence is disabled. A returned sample with `None`
    /// usage fields means the cache lock was busy or poisoned.
    pub fn persistent_cache_snapshot(&self) -> Option<NativePersistentCacheSnapshot> {
        let cache = self.persistence.as_ref()?;
        let (entry_limit, byte_limit) = cache.limits();
        let usage = cache.try_usage();
        Some(NativePersistentCacheSnapshot {
            entry_limit,
            entries: usage.map(|(entries, _)| entries),
            byte_limit,
            reserved_bytes: usage.map(|(_, bytes)| bytes),
        })
    }

    /// Sample ownership without waiting for resolver or validation-cache locks.
    /// Lock contention produces unavailable collection samples; sampling does
    /// not acquire work permits or reclaim cache entries. Backend references
    /// are weak so the monitor cannot keep resolver owners alive after shutdown.
    pub fn snapshot(&self) -> ResourceSnapshot {
        fn sum_u64<T>(snapshots: &[T], value: impl Fn(&T) -> Option<u64>) -> Option<u64> {
            snapshots
                .iter()
                .try_fold(0_u64, |sum, snapshot| sum.checked_add(value(snapshot)?))
        }
        fn sum_usize<T>(snapshots: &[T], value: impl Fn(&T) -> Option<usize>) -> Option<usize> {
            snapshots
                .iter()
                .try_fold(0_usize, |sum, snapshot| sum.checked_add(value(snapshot)?))
        }

        let mut hickory_recursors = Vec::new();
        let mut hickory_resolvers = Vec::new();
        let mut hickory_resolvers_available = true;
        for backend in self.backends.iter().filter_map(Weak::upgrade) {
            backend.recursor_cache_snapshots(&mut hickory_recursors);
            hickory_resolvers_available &= backend.resolver_cache_snapshots(&mut hickory_resolvers);
        }
        // A busy registry invalidates all ordinary owner totals together.
        let resolvers = hickory_resolvers_available.then_some(hickory_resolvers.as_slice());
        let workers_in_use = self.limits.workers - self.workers.available_permits();
        let state = self.state.try_lock().ok();
        let flights = state.as_ref().map(|state| state.flights.len());
        let mut validation_reuse_entries = Some(0usize);
        let mut validation_reuse_reserved_bytes = Some(0usize);
        let mut validation_reuse_entry_limit = 0usize;
        let mut validation_reuse_byte_limit = 0usize;
        for cache in &self.validation_reuse {
            let (entry_limit, byte_limit) = cache.limits();
            validation_reuse_entry_limit = validation_reuse_entry_limit.saturating_add(entry_limit);
            validation_reuse_byte_limit = validation_reuse_byte_limit.saturating_add(byte_limit);
            if let Some((entries, bytes)) = cache.try_usage() {
                validation_reuse_entries =
                    validation_reuse_entries.and_then(|total| total.checked_add(entries));
                validation_reuse_reserved_bytes =
                    validation_reuse_reserved_bytes.and_then(|total| total.checked_add(bytes));
            } else {
                validation_reuse_entries = None;
                validation_reuse_reserved_bytes = None;
            }
        }
        ResourceSnapshot {
            upstream_sockets: self.sockets.snapshot(),
            worker_limit: self.limits.workers,
            workers_in_use,
            foreground_queue_allowance: self.limits.queue,
            worker_acquisition_waiters: self.queued.load(Ordering::Acquire),
            foreground_flight_limit: self.limits.workers.saturating_add(self.limits.queue),
            flights,
            waiter_limit: self.limits.waiters,
            waiters_in_use: self.limits.waiters - self.waiters.available_permits(),
            background_limit: self.limits.workers - self.limits.foreground_reserved,
            background_in_use: self.limits.workers
                - self.limits.foreground_reserved
                - self.background.available_permits(),
            prefetch_limit: self.limits.prefetch_workers.unwrap_or(self.limits.workers),
            prefetch_in_use: self.limits.prefetch_workers.unwrap_or(self.limits.workers)
                - self.prefetch.available_permits(),
            refresh_limit: self.limits.refresh_workers.unwrap_or(self.limits.workers),
            refresh_in_use: self.limits.refresh_workers.unwrap_or(self.limits.workers)
                - self.refresh.available_permits(),
            cache_entry_limit: self.limits.entries,
            cache_entries: state.as_ref().map(|state| state.cache.len()),
            cache_byte_limit: self.limits.cache_bytes,
            cache_reserved_bytes: state.as_ref().map(|state| state.bytes),
            cache_expiry_reclaims: state.as_ref().map(|state| state.cache_expiry_reclaims),
            cache_fifo_evictions: state.as_ref().map(|state| state.cache_fifo_evictions),
            cache_plain_signature_misses: state
                .as_ref()
                .map(|state| state.cache_plain_signature_misses),
            cache_plain_ttl_misses: state.as_ref().map(|state| state.cache_plain_ttl_misses),
            failure_entry_limit: self.limits.entries.clamp(1, 1024),
            failure_entries: state.as_ref().map(|state| state.failures.len()),
            failure_expiry_records: state.as_ref().map(|state| state.failure_order.len()),
            failure_ttl_seconds: u64::from(self.limits.failure_secs),
            failure_byte_limit: self.limits.cache_bytes.min(MAX_FAILURE_CACHE_BYTES),
            failure_reserved_bytes: state.as_ref().map(|state| state.failure_bytes),
            failure_fifo_evictions: state.as_ref().map(|state| state.failure_fifo_evictions),
            validation_reuse_routes: self.validation_reuse.len(),
            validation_reuse_entry_limit,
            validation_reuse_byte_limit,
            validation_reuse_entries,
            validation_reuse_reserved_bytes,
            managed_connections: self.connections.snapshot(),
            hickory_recursor_instances: hickory_recursors.len(),
            hickory_response_cache_entries: sum_u64(&hickory_recursors, |snapshot| {
                snapshot.response_entries
            }),
            hickory_response_cache_capacity: sum_u64(&hickory_recursors, |snapshot| {
                Some(snapshot.response_capacity)
            }),
            hickory_validated_cache_entries: sum_u64(&hickory_recursors, |snapshot| {
                snapshot.validated_response_entries
            }),
            hickory_validated_cache_capacity: sum_u64(&hickory_recursors, |snapshot| {
                Some(snapshot.validated_response_capacity)
            }),
            hickory_validation_cache_entries: sum_usize(&hickory_recursors, |snapshot| {
                snapshot.validation_cache_entries
            }),
            hickory_validation_cache_capacity: sum_usize(&hickory_recursors, |snapshot| {
                Some(snapshot.validation_cache_capacity)
            }),
            hickory_mtl_ladder_cache_entries: sum_usize(&hickory_recursors, |snapshot| {
                snapshot.mtl_ladder_cache_entries
            }),
            hickory_mtl_ladder_cache_bytes: sum_usize(&hickory_recursors, |snapshot| {
                snapshot.mtl_ladder_cache_bytes
            }),
            hickory_mtl_ladder_cache_entry_capacity: sum_usize(&hickory_recursors, |snapshot| {
                Some(snapshot.mtl_ladder_cache_entry_capacity)
            }),
            hickory_mtl_ladder_cache_byte_capacity: sum_usize(&hickory_recursors, |snapshot| {
                Some(snapshot.mtl_ladder_cache_byte_capacity)
            }),
            hickory_name_server_cache_entries: sum_usize(&hickory_recursors, |snapshot| {
                snapshot.name_server_entries
            }),
            hickory_name_server_cache_capacity: sum_usize(&hickory_recursors, |snapshot| {
                Some(snapshot.name_server_capacity)
            }),
            hickory_connection_cache_entries: sum_usize(&hickory_recursors, |snapshot| {
                snapshot.connection_entries
            }),
            hickory_connection_cache_capacity: sum_usize(&hickory_recursors, |snapshot| {
                Some(snapshot.connection_capacity)
            }),
            hickory_resolver_instances: resolvers.map(<[_]>::len),
            hickory_resolver_response_cache_entries: resolvers.and_then(|owners| {
                sum_u64(owners, |snapshot| Some(snapshot.response_cache_entries))
            }),
            hickory_resolver_response_cache_capacity: resolvers.and_then(|owners| {
                sum_u64(owners, |snapshot| Some(snapshot.response_cache_capacity))
            }),
            hickory_resolver_validation_cache_entries: resolvers
                .and_then(|owners| sum_usize(owners, |snapshot| snapshot.validation_cache_entries)),
            hickory_resolver_validation_cache_capacity: resolvers.and_then(|owners| {
                sum_usize(owners, |snapshot| Some(snapshot.validation_cache_capacity))
            }),
            hickory_resolver_mtl_ladder_cache_entries: resolvers
                .and_then(|owners| sum_usize(owners, |snapshot| snapshot.mtl_ladder_cache_entries)),
            hickory_resolver_mtl_ladder_cache_bytes: resolvers
                .and_then(|owners| sum_usize(owners, |snapshot| snapshot.mtl_ladder_cache_bytes)),
            hickory_resolver_mtl_ladder_cache_entry_capacity: resolvers.and_then(|owners| {
                sum_usize(owners, |snapshot| {
                    Some(snapshot.mtl_ladder_cache_entry_capacity)
                })
            }),
            hickory_resolver_mtl_ladder_cache_byte_capacity: resolvers.and_then(|owners| {
                sum_usize(owners, |snapshot| {
                    Some(snapshot.mtl_ladder_cache_byte_capacity)
                })
            }),
        }
    }
}

#[derive(Clone)]
pub(super) struct Pool {
    backends: Vec<Arc<Backend>>,
    state: Arc<Mutex<State>>,
    waiters: Arc<Semaphore>,
    workers: Arc<Semaphore>,
    queued: Arc<AtomicUsize>,
    background: Arc<Semaphore>,
    prefetch: Arc<Semaphore>,
    refresh: Arc<Semaphore>,
    pub counters: ResolverCounters,
    limits: Limits,
    persistence: Option<Arc<NativePersistentCache>>,
}

impl Drop for Pool {
    fn drop(&mut self) {
        // A prior unwind may poison the registry while flights still own
        // workers. Recover the map so shutdown can abort them without a
        // second panic from this destructor.
        let state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for flight in state.flights.values() {
            flight.task.abort();
        }
    }
}

impl Pool {
    pub fn resource_monitor(
        &self,
        connections: Arc<tdns_transport::ConnectionBudget>,
    ) -> ResourceMonitor {
        ResourceMonitor {
            sockets: self.counters.native_sockets(),
            state: Arc::clone(&self.state),
            workers: Arc::clone(&self.workers),
            queued: Arc::clone(&self.queued),
            waiters: Arc::clone(&self.waiters),
            background: Arc::clone(&self.background),
            prefetch: Arc::clone(&self.prefetch),
            refresh: Arc::clone(&self.refresh),
            limits: self.limits,
            persistence: self.persistence.clone(),
            connections,
            validation_reuse: self
                .backends
                .iter()
                .filter_map(|backend| backend.validation_reuse.clone())
                .collect(),
            backends: self.backends.iter().map(Arc::downgrade).collect(),
        }
    }
    pub fn new(backends: Vec<Backend>, limits: Limits) -> Self {
        let counters = backends
            .first()
            .map(|b| b.counters.clone())
            .unwrap_or_default();
        Self {
            counters,
            background: Arc::new(Semaphore::new(limits.workers - limits.foreground_reserved)),
            prefetch: Arc::new(Semaphore::new(
                limits.prefetch_workers.unwrap_or(limits.workers),
            )),
            refresh: Arc::new(Semaphore::new(
                limits.refresh_workers.unwrap_or(limits.workers),
            )),
            backends: backends.into_iter().map(Arc::new).collect(),
            state: Arc::default(),
            queued: Arc::default(),
            waiters: Arc::new(Semaphore::new(limits.waiters)),
            workers: Arc::new(Semaphore::new(limits.workers)),
            limits,
            persistence: None,
        }
    }

    pub fn enable_persistent_cache(
        &mut self,
        path: impl Into<std::path::PathBuf>,
        policy: [u8; 32],
    ) -> std::io::Result<crate::PersistentCacheRestore> {
        let limits = tdns_cache::CacheLimits {
            entries: std::num::NonZeroUsize::new(self.limits.entries)
                .expect("resolver limits are validated before pool construction"),
            bytes: std::num::NonZeroUsize::new(self.limits.cache_bytes)
                .expect("resolver limits are validated before pool construction"),
        };
        let (persistence, status) = NativePersistentCache::open(path, policy, limits)?;
        self.persistence = Some(Arc::new(persistence));
        Ok(status)
    }

    pub async fn persist_cache(&self, mode: SaveMode) -> std::io::Result<bool> {
        match &self.persistence {
            Some(persistence) => persistence.save(mode).await,
            None => Ok(false),
        }
    }

    pub fn has_persistent_cache(&self) -> bool {
        self.persistence.is_some()
    }

    fn persistent_key(&self, key: &Key) -> Option<CacheKey<QuestionKey>> {
        if key.unchecked || key.ecs.is_some() || key.client_source.is_some() {
            return None;
        }
        let (peer, protocol) = self.backends.get(key.route)?.persistent_identity?;
        let query = persistent_query(key)?;
        let namespace = Namespace {
            policy_view: 0,
            route: u64::try_from(key.route).ok()?,
            route_generation: key.generation,
            validation_policy: 0,
            validation_generation: 0,
            policy_generation: 0,
        };
        let route = Arc::new(MultiFlightKey {
            targets: vec![MultiTargetKey {
                namespace,
                peer,
                protocol,
                tls: None,
            }],
            query: query.encode_internal().ok()?,
        });
        Some(CacheKey {
            question: QuestionKey {
                name: key.query.name().to_lowercase().to_ascii(),
                class: u16::from(key.query.query_class()),
                kind: u16::from(key.query.query_type()),
                peer,
                protocol,
                tls: None::<TlsKey>,
                route: Some(route),
            },
            namespace,
        })
    }
    pub fn validates(&self, route: usize) -> Option<bool> {
        self.backends.get(route).map(|b| b.validate)
    }
    pub fn ecs_enabled(&self, route: usize) -> bool {
        self.backends.get(route).is_some_and(|b| b.ecs)
    }
    pub fn has_plain_fallback(&self, route: usize) -> bool {
        self.backends
            .get(route)
            .is_some_and(|b| b.has_plain_fallback())
    }
    /// Returns the configured ECS prefix-length limit for `address`'s IP family.
    ///
    /// This selects the IPv4 or IPv6 limit; it does not determine whether ECS is
    /// enabled for a route or whether a particular request may use ECS.
    pub fn ecs_maximum(&self, address: std::net::IpAddr) -> u8 {
        if address.is_ipv4() {
            self.limits.max_ecs_v4
        } else {
            self.limits.max_ecs_v6
        }
    }

    fn start(
        &self,
        state: &mut State,
        key: &Key,
        kind: WorkKind,
        request: Option<&Datagram>,
    ) -> Option<Receiver> {
        if let Some(existing) = state.flights.get(key) {
            if kind != WorkKind::Prefetch {
                self.counters.record(Event::SharedLookups);
            }
            return Some(existing.result.clone());
        }
        let limits = self.limits;
        let capacity = if kind == WorkKind::Foreground {
            limits.workers + limits.queue
        } else {
            limits.workers
        };
        if state.flights.len() >= capacity {
            self.counters.record(Event::WorkerQueueFull);
            return None;
        }
        let backend = self.backends.get(key.route)?.clone();
        // Background operations never queue for a worker or consume the
        // foreground reservation. Acquire all permits before spawning.
        let admission = if kind == WorkKind::Foreground {
            None
        } else {
            let (class, event) = if kind == WorkKind::Prefetch {
                (&self.prefetch, Event::PrefetchLimit)
            } else {
                (&self.refresh, Event::RefreshLimit)
            };
            let Ok(class) = class.clone().try_acquire_owned() else {
                self.counters.record(event);
                return None;
            };
            let Ok(background) = self.background.clone().try_acquire_owned() else {
                self.counters.record(Event::BackgroundLimit);
                return None;
            };
            let Ok(worker) = self.workers.clone().try_acquire_owned() else {
                self.counters.record(Event::WorkerQueueFull);
                return None;
            };
            Some((class, background, worker))
        };
        let workers = self.workers.clone();
        let queued = Arc::clone(&self.queued);
        let deadline = Instant::now() + Duration::from_millis(limits.worker_ms);
        let (sender, result) = watch::channel(None);
        let persistence = self.persistence.as_ref().and_then(|store| {
            let request = request?;
            if !request.eligible_unsigned_address_cache_query()
                || !request.request_ecs().is_ok_and(|ecs| ecs.is_none())
            {
                return None;
            }
            self.persistent_key(key)
                .map(|cache_key| (Arc::clone(store), cache_key))
        });
        let mut owner = Owner {
            key: key.clone(),
            state: self.state.clone(),
            sender: Some(sender),
            limits,
            counters: self.counters.clone(),
            kind,
            persistence,
        };
        self.counters.record(match kind {
            WorkKind::Foreground => Event::ForegroundStarted,
            WorkKind::Prefetch => Event::PrefetchStarted,
            WorkKind::Refresh => Event::RefreshStarted,
        });
        let task = tokio::spawn(async move {
            let outcome = timeout_at(deadline, async {
                let _foreground = if admission.is_none() {
                    match workers.clone().try_acquire_owned() {
                        Ok(permit) => Some(permit),
                        Err(_) => {
                            let queue_waiter = QueueWaiter::new(queued);
                            let permit = workers
                                .acquire_owned()
                                .await
                                .map_err(|_| Failure::Upstream)?;
                            drop(queue_waiter);
                            Some(permit)
                        }
                    }
                } else {
                    None
                };
                backend.lookup(&owner.key).await.map(Arc::new)
            })
            .await
            .unwrap_or(Err(Failure::Upstream));
            // Retain background permits through publication as well as lookup.
            owner.finish(outcome);
            drop(admission);
        });
        state.flights.insert(
            key.clone(),
            Flight {
                result: result.clone(),
                task: task.abort_handle(),
            },
        );
        Some(result)
    }

    #[cfg(test)]
    pub async fn lookup(&self, key: Key, ingress_deadline: Instant) -> Result<Hit, Failure> {
        self.lookup_with_address(key, None, ingress_deadline).await
    }

    #[cfg(test)]
    pub async fn lookup_with_address(
        &self,
        key: Key,
        address: Option<std::net::IpAddr>,
        ingress_deadline: Instant,
    ) -> Result<Hit, Failure> {
        self.lookup_inner(key, address, None, 1232, ingress_deadline)
            .await
    }

    pub async fn lookup_with_request(
        &self,
        key: Key,
        address: Option<std::net::IpAddr>,
        ingress_deadline: Instant,
        request: &Datagram,
        server_limit: u16,
    ) -> Result<Hit, Failure> {
        self.lookup_inner(key, address, Some(request), server_limit, ingress_deadline)
            .await
    }

    /// Reuse a parsed native answer or promote a fresh backing-cache reply.
    /// A miss falls through to normal failure, prefetch and upstream handling.
    fn persistent_hit(&self, key: &Key, request: &Datagram, server_limit: u16) -> Option<Hit> {
        let persistence = self.persistence.as_ref()?;
        if key.unchecked
            || key.ecs.is_some()
            || key.client_source.is_some()
            || self.backends.get(key.route)?.persistent_identity.is_none()
            || !request.eligible_unsigned_address_cache_query()
            || !request.request_ecs().is_ok_and(|ecs| ecs.is_none())
        {
            return None;
        }
        // A restored unsigned reply has no signature-request provenance. Keep
        // it in the plain namespace, including on TCP routes that normally
        // require the complete key even for a client without DO.
        let mut plain = key.clone();
        plain.need_signatures = false;
        {
            let state = self.state.lock().unwrap();
            if let Some(selected) = state.selected_key(&plain, None, self.limits, true) {
                let entry = &state.cache[&selected];
                // A backing-cache miss must still reach the ordinary prefetch
                // and failure paths when either could change the result.
                if !entry.prefetch_due(self.limits) && !state.failures.contains_key(key) {
                    return Some(entry.hit(self.limits));
                }
            }
        }
        let observed_at = Instant::now();
        let saved = persistence.lookup(&self.persistent_key(key)?, request, server_limit)?;
        let payload = saved.response.encode_public().ok()?;
        let message = hickory_resolver::proto::op::Message::from_vec(&payload).ok()?;
        let mut answer = Answer::new(key, message, false).ok()?;
        answer.received = observed_at.checked_sub(saved.age)?;
        let lifetime = saved.age.checked_add(saved.remaining)?.as_secs();
        answer.ttl = answer.ttl.min(u32::try_from(lifetime).unwrap_or(u32::MAX));
        answer.signatures_requested = false;
        // Disk snapshots retain fresh data only. Promotion must not start a
        // stale window that was absent from the restored cache.
        answer.stale_allowed = false;
        let answer = Arc::new(answer);
        let mut state = self.state.lock().unwrap();
        // A worker can finish while the persisted reply is being decoded.
        if let Some(selected) = state.selected_key(&plain, None, self.limits, true) {
            return Some(state.cache[&selected].hit(self.limits));
        }
        state.publish(&plain, &Ok(answer.clone()), self.limits);
        Some(Hit {
            answer,
            stale_ttl: None,
            cached: true,
        })
    }

    async fn lookup_inner(
        &self,
        key: Key,
        address: Option<std::net::IpAddr>,
        request: Option<&Datagram>,
        server_limit: u16,
        ingress_deadline: Instant,
    ) -> Result<Hit, Failure> {
        self.counters.record(Event::Requests);
        let result = self
            .lookup_native_inner(key, address, request, server_limit, ingress_deadline)
            .await;
        match &result {
            Ok(hit) if hit.cached && hit.stale_ttl.is_none() => {
                self.counters.record(Event::CacheHits)
            }
            _ => self.counters.record(Event::CacheMisses),
        }
        if result.as_ref().is_ok_and(|hit| hit.stale_ttl.is_some()) {
            self.counters.record(Event::StaleResponses);
        }
        result
    }

    async fn lookup_native_inner(
        &self,
        key: Key,
        address: Option<std::net::IpAddr>,
        request: Option<&Datagram>,
        server_limit: u16,
        ingress_deadline: Instant,
    ) -> Result<Hit, Failure> {
        let limits = self.limits;
        let now = Instant::now();
        if ingress_deadline <= now {
            return Err(Failure::Deadline);
        }
        let deadline = ingress_deadline.min(now + Duration::from_millis(limits.client_ms));
        if let Some(request) = request
            && let Some(hit) = self.persistent_hit(&key, request, server_limit)
        {
            return Ok(hit);
        }
        let (mut receiver, _permit, _client_waiter, stale) = {
            let mut state = self.state.lock().unwrap();
            // Scoped entries may be selected by a different client key than
            // the one that published them. Reclaim expired scopes on every
            // lookup in this bounded tuple so they cannot occupy cache bytes
            // or admission slots after their stale window has ended.
            state.prune_expired_scope(&key, limits);
            // CD may reuse a still-live checked entry, never the reverse.
            // A cold bypass continues to have its own worker and cache.
            if key.unchecked {
                let mut checked = key.clone();
                checked.unchecked = false;
                if let Some(selected) = state.selected_key(&checked, address, limits, true) {
                    return Ok(state.cache[&selected].hit(limits));
                }
                if let Some(selected) = state.selected_key(&checked, address, limits, false)
                    && let Some(entry) = state.cache.get(&selected)
                    && entry.backoff().is_some()
                {
                    return Ok(entry.hit(limits));
                }
            }
            if state
                .cache
                .get(&key)
                .is_some_and(|entry| !entry.eligible(limits))
            {
                state.remove(&key);
            }
            let failure = state.failure(&key, Instant::now());
            if matches!(failure, Some(Failure::Bogus)) {
                return Err(Failure::Bogus);
            }
            if let Some(selected) = state.selected_key(&key, address, limits, true) {
                let entry = &state.cache[&selected];
                let hit = entry.hit(limits);
                if entry.prefetch_due(limits) {
                    self.start(&mut state, &key, WorkKind::Prefetch, None);
                }
                return Ok(hit);
            }
            let stale_key = state.selected_key(&key, address, limits, false);
            let stale = stale_key
                .as_ref()
                .and_then(|selected| state.cache.get(selected));
            if let Some(entry) = stale
                && (entry.backoff().is_some() || failure.is_some())
            {
                return Ok(entry.hit(limits));
            }
            if let Some(reason) = failure {
                return Err(reason);
            }
            let stale = stale.map(|entry| entry.hit(limits));
            if stale.is_none() && key.need_signatures && self.has_plain_fallback(key.route) {
                state.observe_plain_miss(&key);
            }
            let client_waiter = match tdns_transport::acquire_client_waiter() {
                Ok(permit) => permit,
                Err(_) => {
                    self.counters.record(Event::WaiterLimit);
                    return stale.ok_or(Failure::Busy);
                }
            };
            let Ok(permit) = self.waiters.try_acquire() else {
                self.counters.record(Event::WaiterLimit);
                return stale.ok_or(Failure::Busy);
            };
            let kind = if stale.is_some() {
                WorkKind::Refresh
            } else {
                WorkKind::Foreground
            };
            let Some(rx) = self.start(&mut state, &key, kind, request) else {
                return stale.ok_or(Failure::Busy);
            };
            (rx, permit, client_waiter, stale_key.is_some())
        };
        let until = if stale {
            deadline.min(now + Duration::from_millis(limits.stale_wait_ms))
        } else {
            deadline
        };
        let received = timeout_at(until, receiver.changed()).await;
        let result = match received {
            Ok(Ok(())) => receiver.borrow().clone().unwrap_or(Err(Failure::Upstream)),
            Ok(Err(_)) => Err(Failure::Upstream),
            Err(_) => Err(Failure::Deadline),
        };
        match result {
            Ok(answer) => Ok(Hit {
                answer,
                stale_ttl: None,
                cached: false,
            }),
            Err(err) => {
                if stale && !matches!(err, Failure::Bogus) {
                    let state = self.state.lock().unwrap();
                    if let Some(selected) = state.selected_key(&key, address, limits, false)
                        && let Some(entry) = state.cache.get(&selected)
                    {
                        return Ok(entry.hit(limits));
                    }
                }
                Err(err)
            }
        }
    }
}

#[cfg(test)]
#[path = "pool/tests.rs"]
mod tests;
