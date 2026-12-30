//! Resolver-owned cache boundaries. Entries are partitioned by DNS question,
//! private policy view, route generation and validation generation.

pub mod ecs_cache;

use std::collections::{BTreeMap, HashMap};
use std::hash::Hash;
use std::net::IpAddr;
use std::num::NonZeroUsize;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use ecs_cache::{
    ScopeUse, ScopedEntry, UpstreamEcsScope, classify_stored_scope, public_response_scope,
    select_scope_by,
};
use ipnet::IpNet;

/// Maximum number of second chances per admission, shared by every live
/// eviction needed to fit the new answer. The cache is locked throughout.
const SIEVE_SKIP_LIMIT: usize = 256;
/// Keep linear lookup for small scope vectors; promote larger vectors to the
/// prefix-key search only after the measured 16-entry crossover.
const ECS_SCOPE_INDEX_THRESHOLD: usize = 16;

type EcsScopeKey = (u8, IpNet, Option<u8>);

fn ecs_scope_key<T>(entry: &ScopedEntry<T>) -> EcsScopeKey {
    let source = match entry.use_as {
        ScopeUse::Covering => None,
        ScopeUse::ExactSource(source) => Some(source),
    };
    (entry.network.prefix_len(), entry.network, source)
}

/// Retain append-only behavior for small vectors and sort once on promotion.
/// Indexed vectors then use binary insertion until they shrink below threshold.
fn insert_ecs_scope<T>(entries: &mut Vec<ScopedEntry<T>>, entry: ScopedEntry<T>) {
    if entries.len() + 1 < ECS_SCOPE_INDEX_THRESHOLD {
        entries.push(entry);
    } else if entries.len() + 1 == ECS_SCOPE_INDEX_THRESHOLD {
        entries.push(entry);
        entries.sort_unstable_by_key(ecs_scope_key);
    } else {
        let index = entries
            .binary_search_by_key(&ecs_scope_key(&entry), ecs_scope_key)
            .unwrap_or_else(|index| index);
        entries.insert(index, entry);
    }
}

/// Search one sorted ECS vector by retained prefix widths, most specific first.
/// Covering answers outrank every exact-source fallback, regardless of width.
fn select_indexed_ecs_scope_by<T>(
    entries: &[ScopedEntry<T>],
    client: IpAddr,
    source_prefix: Option<u8>,
    eligible: impl Fn(&ScopedEntry<T>) -> bool,
) -> Option<&ScopedEntry<T>> {
    let mut remaining = entries;
    let mut fallback = None;
    while let Some(last) = remaining.last() {
        let width = last.network.prefix_len();
        let Ok(network) = IpNet::new(client, width) else {
            let end = remaining.partition_point(|entry| entry.network.prefix_len() < width);
            remaining = &remaining[..end];
            continue;
        };
        let network = network.trunc();
        let find = |usage| {
            let key = (width, network, usage);
            let index = remaining.binary_search_by_key(&key, ecs_scope_key).ok()?;
            let entry = &remaining[index];
            if eligible(entry) {
                return Some(entry);
            }

            // Cache admission replaces equal scope keys, but keep selection
            // equivalent to the linear reference if a sorted vector contains
            // duplicate keys (for example, during an internal transition).
            let start =
                remaining[..index].partition_point(|candidate| ecs_scope_key(candidate) < key);
            let end = index
                + 1
                + remaining[index + 1..]
                    .partition_point(|candidate| ecs_scope_key(candidate) <= key);
            remaining[start..end]
                .iter()
                .find(|candidate| eligible(candidate))
        };
        if let Some(hit) = find(None) {
            return Some(hit);
        }
        if source_prefix == Some(width) {
            fallback = find(source_prefix);
        }
        let end = remaining.partition_point(|entry| entry.network.prefix_len() < width);
        remaining = &remaining[..end];
    }
    fallback
}

fn select_cache_ecs_scope_by<T>(
    entries: &[ScopedEntry<T>],
    client: IpAddr,
    source_prefix: Option<u8>,
    eligible: impl Fn(&ScopedEntry<T>) -> bool,
) -> Option<&ScopedEntry<T>> {
    if entries.len() >= ECS_SCOPE_INDEX_THRESHOLD {
        select_indexed_ecs_scope_by(entries, client, source_prefix, eligible)
    } else {
        select_scope_by(entries, client, source_prefix, eligible)
    }
}

/// A private cache namespace. None of these fields is a public ECS prefix.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct Namespace {
    pub policy_view: u64,
    pub route: u64,
    pub route_generation: u64,
    pub validation_policy: u64,
    pub validation_generation: u64,
    pub policy_generation: u64,
}

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct CacheKey<Q> {
    /// Canonical DNS question tuple, supplied by the resolver's wire adapter.
    pub question: Q,
    pub namespace: Namespace,
}

#[derive(Clone, Copy, Debug)]
pub struct CacheLimits {
    pub entries: NonZeroUsize,
    pub bytes: NonZeroUsize,
}

struct CacheValue<V> {
    answer: V,
    upstream_ecs: UpstreamEcsScope,
    source: u8,
    max_source: u8,
    bytes: usize,
    stale_until: u64,
    retry_at: u64,
    sequence: u128,
}

struct IndexedScope<Q> {
    key: Arc<CacheKey<Q>>,
    network: IpNet,
    use_as: ScopeUse,
}

impl<Q> Clone for IndexedScope<Q> {
    fn clone(&self) -> Self {
        Self {
            key: Arc::clone(&self.key),
            network: self.network,
            use_as: self.use_as,
        }
    }
}

pub struct CacheHit<'a, V> {
    pub answer: &'a V,
    pub public_scope: Option<u8>,
    /// Expiry minus now, in caller clock units; capped at `u32::MAX`.
    pub remaining_ttl: u32,
}

/// A live cache scope copied out for persistence or diagnostics. `expires_at`
/// uses the same caller-owned monotonic clock as [`ScopedCache`].
#[derive(Clone, Debug)]
pub struct CacheSnapshotEntry<Q, V> {
    pub key: CacheKey<Q>,
    pub network: IpNet,
    pub use_as: ScopeUse,
    pub source: u8,
    pub max_source: u8,
    pub upstream_ecs: UpstreamEcsScope,
    pub expires_at: u64,
    pub bytes: usize,
    pub answer: V,
}

pub struct StaleHit<'a, V> {
    pub answer: &'a V,
    pub public_scope: Option<u8>,
    pub retry_remaining: u64,
}

/// Estimated per-entry metadata charged by callers in addition to retained
/// answer bytes, the answer structure and the question key. Includes the
/// insertion and two deadline indexes, with room for their tree links.
pub const fn entry_overhead<V>() -> usize {
    std::mem::size_of::<ScopedEntry<CacheValue<V>>>() - std::mem::size_of::<V>()
        + (std::mem::size_of::<(IndexedScope<()>, AtomicBool)>()
            - std::mem::size_of::<IndexedScope<()>>())
        + 3 * (std::mem::size_of::<IndexedScope<()>>()
            + std::mem::size_of::<(u64, u128)>()
            + 2 * std::mem::size_of::<usize>())
}

/// Change token for the fresh entries in one [`ScopedCache`].
///
/// Compare tokens only within the same cache and monotonic clock. A removal
/// can change the token even if the removed entry had already expired.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SnapshotVersion {
    sequence: u128,
    entries: usize,
    next_expiry: Option<u64>,
}

/// Bounded resolver-answer storage. The caller owns positive or negative
/// admission rules; failure outcomes require separate handling.
/// All times share the caller's monotonic clock and unit.
pub struct ScopedCache<Q, V> {
    limits: CacheLimits,
    entries: HashMap<Arc<CacheKey<Q>>, Vec<ScopedEntry<CacheValue<V>>>>,
    oldest: BTreeMap<u128, (IndexedScope<Q>, AtomicBool)>,
    fresh_deadlines: BTreeMap<(u64, u128), IndexedScope<Q>>,
    stale_deadlines: BTreeMap<(u64, u128), IndexedScope<Q>>,
    // The next insertion sequence to inspect; None selects FIFO.
    sieve_hand: Option<u128>,
    next_sequence: u128,
    entry_count: usize,
    byte_count: usize,
}

impl<Q: Eq + Hash, V> ScopedCache<Q, V> {
    pub fn new(limits: CacheLimits) -> Self {
        Self {
            limits,
            entries: HashMap::new(),
            oldest: BTreeMap::new(),
            fresh_deadlines: BTreeMap::new(),
            stale_deadlines: BTreeMap::new(),
            sieve_hand: None,
            next_sequence: 0,
            entry_count: 0,
            byte_count: 0,
        }
    }

    /// Give fresh hits a second chance under live-entry pressure.
    ///
    /// One admission clears at most 256 visit marks, even when it needs
    /// multiple victims. At the limit, prefer an unvisited entry at the
    /// cursor or, if still unvisited, the newest arrival.
    /// Otherwise evict the first entry scanned and resume at the cursor
    /// next time. Further victims for this admission follow insertion order.
    /// The bound applies to second chances, not to expiry or victim removal.
    pub fn with_sieve(limits: CacheLimits) -> Self {
        Self {
            sieve_hand: Some(0),
            ..Self::new(limits)
        }
    }

    pub fn len(&self) -> usize {
        self.entry_count
    }

    pub fn is_empty(&self) -> bool {
        self.entry_count == 0
    }

    pub fn bytes(&self) -> usize {
        self.byte_count
    }

    /// Detect changes since a previous [`Self::snapshot`] without copying answers.
    ///
    /// Use the same `now` for the token and the snapshot it describes. The
    /// sequence detects replacements, the count detects removals, and the next
    /// fresh deadline detects expiry even when the cache has been idle.
    pub fn snapshot_version(&self, now: u64) -> SnapshotVersion {
        use std::ops::Bound::{Excluded, Unbounded};

        SnapshotVersion {
            sequence: self.next_sequence,
            entries: self.entry_count,
            next_expiry: self
                .fresh_deadlines
                .range((Excluded((now, u128::MAX)), Unbounded))
                .next()
                .map(|(&(expires_at, _), _)| expires_at),
        }
    }

    /// Copy only fresh scopes. Expired and stale data is intentionally
    /// excluded so a restart never extends a serve-stale window without
    /// revalidating its owner policy.
    pub fn snapshot(&self, now: u64) -> Vec<CacheSnapshotEntry<Q, V>>
    where
        Q: Clone,
        V: Clone,
    {
        self.entries
            .iter()
            .flat_map(|(key, scopes)| {
                scopes
                    .iter()
                    .filter(move |scope| now < scope.expires_at)
                    .map(move |scope| CacheSnapshotEntry {
                        key: (**key).clone(),
                        network: scope.network,
                        use_as: scope.use_as,
                        source: scope.value.source,
                        max_source: scope.value.max_source,
                        upstream_ecs: scope.value.upstream_ecs,
                        expires_at: scope.expires_at,
                        bytes: scope.value.bytes,
                        answer: scope.value.answer.clone(),
                    })
            })
            .collect()
    }

    fn forget_entry(&mut self, entry: ScopedEntry<CacheValue<V>>) {
        let sequence = entry.value.sequence;
        self.entry_count -= 1;
        self.byte_count -= entry.value.bytes;
        self.oldest.remove(&sequence);
        self.fresh_deadlines.remove(&(entry.expires_at, sequence));
        self.stale_deadlines
            .remove(&(entry.value.stale_until, sequence));
    }

    fn remove_scope(&mut self, key: &CacheKey<Q>, network: IpNet, use_as: ScopeUse) -> bool {
        let Some(entries) = self.entries.get_mut(key) else {
            return false;
        };
        let indexed = entries.len() >= ECS_SCOPE_INDEX_THRESHOLD;
        let scope_key = (
            network.prefix_len(),
            network,
            match use_as {
                ScopeUse::Covering => None,
                ScopeUse::ExactSource(source) => Some(source),
            },
        );
        let index = if indexed {
            entries.binary_search_by_key(&scope_key, ecs_scope_key).ok()
        } else {
            entries
                .iter()
                .position(|entry| entry.network == network && entry.use_as == use_as)
        };
        let Some(index) = index else {
            return false;
        };
        let entry = if indexed {
            entries.remove(index)
        } else {
            entries.swap_remove(index)
        };
        let empty = entries.is_empty();
        self.forget_entry(entry);
        if empty {
            self.entries.remove(key);
        }
        true
    }

    /// Walk insertion order once, starting at the first surviving sequence
    /// at or beyond the hand. Wrap before insertion so a newly admitted tail
    /// cannot monopolize the scan. A full lap evicts the starting entry.
    fn sieve_victim(&self, hand: u128, skips: &mut usize) -> Option<(IndexedScope<Q>, u128)> {
        let (&last, (newest, newest_visited)) = self.oldest.last_key_value()?;
        let after = |sequence| if sequence == last { 0 } else { sequence + 1 };
        let mut ring = self
            .oldest
            .range(hand..)
            .chain(self.oldest.range(..hand))
            .peekable();
        let (&start, (first, _)) = *ring.peek()?;
        for (&sequence, (scope, visited)) in ring {
            if !visited.load(Ordering::Relaxed) {
                return Some((scope.clone(), after(sequence)));
            }
            if *skips == 0 {
                // A long run of hot entries can hide a one-off arrival.
                // After wrap, the tail was already cleared on this lap.
                if sequence > start && !newest_visited.load(Ordering::Relaxed) {
                    return Some((newest.clone(), sequence));
                }
                return Some((first.clone(), sequence));
            }
            // Admission has exclusive access, so no lookup can race the clear.
            visited.store(false, Ordering::Relaxed);
            *skips -= 1;
        }
        Some((first.clone(), after(start)))
    }

    fn evict_live(&mut self, skips: &mut usize) -> bool {
        let scope = if let Some(hand) = self.sieve_hand
            && *skips > 0
        {
            let Some((victim, next)) = self.sieve_victim(hand, skips) else {
                return false;
            };
            self.sieve_hand = Some(next);
            victim
        } else {
            let Some((_, (scope, _))) = self.oldest.first_key_value() else {
                return false;
            };
            scope.clone()
        };
        self.remove_scope(&scope.key, scope.network, scope.use_as)
    }

    /// Discard every cached scope contradicted by a definitive answer for
    /// `network`. A broad old scope is removed when it overlaps the new
    /// answer, because keeping it would allow a stale fallback for clients
    /// inside the new scope. Disjoint scopes remain available.
    pub fn remove_overlapping(&mut self, key: &CacheKey<Q>, network: IpNet) {
        let Some(entries) = self.entries.get(key) else {
            return;
        };
        let overlapping: Vec<_> = entries
            .iter()
            .filter(|entry| {
                entry.network.contains(&network.network())
                    || network.contains(&entry.network.network())
            })
            .map(|entry| (entry.network, entry.use_as))
            .collect();
        for (network, use_as) in overlapping {
            self.remove_scope(key, network, use_as);
        }
    }

    /// A definitive response without an ECS scope applies to the whole key.
    pub fn remove_key(&mut self, key: &CacheKey<Q>) {
        if let Some(entries) = self.entries.remove(key) {
            for entry in entries {
                self.forget_entry(entry);
            }
        }
    }

    /// Prefer freeing stale entries when a new cacheable answer approaches
    /// the declared entry or byte limit. A response too large to admit does
    /// not displace useful stale data.
    pub fn reclaim_stale_for_admission(&mut self, now: u64, incoming_bytes: usize) {
        if incoming_bytes > self.limits.bytes.get()
            || (self.entry_count < self.limits.entries.get()
                && self.byte_count <= self.limits.bytes.get() - incoming_bytes)
        {
            return;
        }
        while self.entry_count >= self.limits.entries.get()
            || self.byte_count > self.limits.bytes.get() - incoming_bytes
        {
            let Some((&(expires_at, _), scope)) = self.fresh_deadlines.first_key_value() else {
                break;
            };
            if now < expires_at {
                break;
            }
            let scope = scope.clone();
            let removed = self.remove_scope(&scope.key, scope.network, scope.use_as);
            debug_assert!(removed, "cache deadline index lost its scope");
            if !removed {
                break;
            }
        }
    }

    /// Admit a validated upstream cacheable answer. `source` is the source
    /// prefix sent upstream; `address` is that ECS address, or the effective
    /// client address when upstream ECS was absent. The caller must validate
    /// the upstream ECS echo and ensure `bytes` includes retained metadata.
    /// Rejected insertion leaves any existing answer intact.
    #[allow(clippy::too_many_arguments)]
    pub fn insert(
        &mut self,
        key: CacheKey<Q>,
        address: IpAddr,
        source: u8,
        max_source: u8,
        upstream_ecs: UpstreamEcsScope,
        expires_at: u64,
        bytes: usize,
        answer: V,
    ) -> bool {
        self.insert_with_stale(
            key,
            address,
            source,
            max_source,
            upstream_ecs,
            expires_at,
            expires_at,
            bytes,
            answer,
        )
    }

    /// Retain a cacheable answer past its fresh expiry for a bounded stale
    /// window. The caller must enforce proof validity before serving it.
    #[allow(clippy::too_many_arguments)]
    pub fn insert_with_stale(
        &mut self,
        key: CacheKey<Q>,
        address: IpAddr,
        source: u8,
        max_source: u8,
        upstream_ecs: UpstreamEcsScope,
        expires_at: u64,
        stale_until: u64,
        bytes: usize,
        answer: V,
    ) -> bool {
        let family_bits = if address.is_ipv4() { 32 } else { 128 };
        if source > max_source || max_source > family_bits || bytes == 0 || stale_until < expires_at
        {
            return false;
        }
        let scope = match upstream_ecs {
            UpstreamEcsScope::Absent => ecs_cache::StoredScope {
                storage_prefix: 0,
                use_as: ScopeUse::Covering,
                reported_scope: 0,
            },
            UpstreamEcsScope::Reported(reported) => {
                let Some(scope) = classify_stored_scope(source, reported, max_source, family_bits)
                else {
                    return false;
                };
                scope
            }
        };
        let Ok(network) = IpNet::new(address, scope.storage_prefix) else {
            return false;
        };
        let network = network.trunc();
        if bytes > self.limits.bytes.get() || self.next_sequence == u128::MAX {
            return false;
        }
        let key = self
            .entries
            .get_key_value(&key)
            .map_or_else(|| Arc::new(key), |(stored, _)| Arc::clone(stored));
        self.remove_scope(&key, network, scope.use_as);
        let mut skips = SIEVE_SKIP_LIMIT;
        while self.entry_count >= self.limits.entries.get()
            || self.byte_count > self.limits.bytes.get() - bytes
        {
            if !self.evict_live(&mut skips) {
                return false;
            }
        }
        self.next_sequence += 1;
        let sequence = self.next_sequence;
        let new_entry = ScopedEntry {
            network,
            use_as: scope.use_as,
            expires_at,
            value: CacheValue {
                answer,
                upstream_ecs,
                source,
                max_source,
                bytes,
                stale_until,
                retry_at: 0,
                sequence,
            },
        };
        insert_ecs_scope(self.entries.entry(Arc::clone(&key)).or_default(), new_entry);
        let index = IndexedScope {
            key,
            network,
            use_as: scope.use_as,
        };
        self.oldest
            .insert(sequence, (index.clone(), AtomicBool::new(false)));
        self.fresh_deadlines
            .insert((expires_at, sequence), index.clone());
        self.stale_deadlines.insert((stale_until, sequence), index);
        self.entry_count += 1;
        self.byte_count += bytes;
        true
    }

    /// Select a fresh scope; `client_source` is ECS source length, or `None` without ECS.
    pub fn lookup(
        &self,
        key: &CacheKey<Q>,
        client: IpAddr,
        client_source: Option<u8>,
        now: u64,
    ) -> Option<CacheHit<'_, V>> {
        self.lookup_with_remaining(key, client, client_source, now)
            .map(|(hit, _)| hit)
    }

    /// Select the same fresh scope as [`Self::lookup`] and return its full
    /// remaining lifetime in caller clock units alongside the hit.
    ///
    /// Use the second value when transferring an entry to another cache.
    /// [`CacheHit::remaining_ttl`] saturates at [`u32::MAX`].
    pub fn lookup_with_remaining(
        &self,
        key: &CacheKey<Q>,
        client: IpAddr,
        client_source: Option<u8>,
        now: u64,
    ) -> Option<(CacheHit<'_, V>, u64)> {
        let family_bits = if client.is_ipv4() { 32 } else { 128 };
        if client_source.is_some_and(|source| source > family_bits) {
            return None;
        }
        let entry =
            select_cache_ecs_scope_by(self.entries.get(key)?, client, client_source, |entry| {
                now < entry.expires_at
            })?;
        if self.sieve_hand.is_some()
            && let Some((_, visited)) = self.oldest.get(&entry.value.sequence)
        {
            visited.store(true, Ordering::Relaxed);
        }
        let remaining = entry.expires_at - now;
        Some((
            CacheHit {
                answer: &entry.value.answer,
                public_scope: public_response_scope(client_source, entry.value.upstream_ecs),
                remaining_ttl: u32::try_from(remaining).unwrap_or(u32::MAX),
            },
            remaining,
        ))
    }

    /// Select an expired scope within its stale window, only if no fresh scope matches.
    /// Caller enforces stale policy and refresh backoff.
    pub fn lookup_stale(
        &self,
        key: &CacheKey<Q>,
        client: IpAddr,
        client_source: Option<u8>,
        now: u64,
    ) -> Option<StaleHit<'_, V>> {
        if self.lookup(key, client, client_source, now).is_some() {
            return None;
        }
        let family_bits = if client.is_ipv4() { 32 } else { 128 };
        if client_source.is_some_and(|source| source > family_bits) {
            return None;
        }
        let entry =
            select_cache_ecs_scope_by(self.entries.get(key)?, client, client_source, |entry| {
                now >= entry.expires_at && now < entry.value.stale_until
            })?;
        Some(StaleHit {
            answer: &entry.value.answer,
            public_scope: public_response_scope(client_source, entry.value.upstream_ecs),
            retry_remaining: entry.value.retry_at.saturating_sub(now),
        })
    }

    /// Delay another refresh only for the stale scope selected by this client.
    pub fn mark_refresh_failed(
        &mut self,
        key: &CacheKey<Q>,
        client: IpAddr,
        client_source: Option<u8>,
        now: u64,
        retry_at: u64,
    ) -> bool {
        let Some(entries) = self.entries.get_mut(key) else {
            return false;
        };
        let Some(selected) = select_cache_ecs_scope_by(entries, client, client_source, |entry| {
            now >= entry.expires_at && now < entry.value.stale_until
        }) else {
            return false;
        };
        let network = selected.network;
        let use_as = selected.use_as;
        let Some(entry) = entries
            .iter_mut()
            .find(|entry| entry.network == network && entry.use_as == use_as)
        else {
            return false;
        };
        entry.value.retry_at = retry_at;
        true
    }

    /// Release entries past their stale limit before new admission. Callers use a monotonic
    /// clock and never persist these process-local deadlines unchanged.
    pub fn purge_expired(&mut self, now: u64) {
        while let Some((&(stale_until, _), scope)) = self.stale_deadlines.first_key_value() {
            if now < stale_until {
                break;
            }
            let scope = scope.clone();
            let removed = self.remove_scope(&scope.key, scope.network, scope.use_as);
            debug_assert!(removed, "cache deadline index lost its scope");
            if !removed {
                break;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    mod sieve;

    fn key(view: u64) -> CacheKey<&'static str> {
        CacheKey {
            question: "answer.lab.example.com./A/IN",
            namespace: Namespace {
                policy_view: view,
                route: 1,
                route_generation: 1,
                validation_policy: 1,
                validation_generation: 1,
                policy_generation: 1,
            },
        }
    }

    fn cache() -> ScopedCache<&'static str, &'static str> {
        ScopedCache::new(CacheLimits {
            entries: NonZeroUsize::new(4).unwrap(),
            bytes: NonZeroUsize::new(40).unwrap(),
        })
    }

    #[test]
    fn full_remaining_lifetime_does_not_inherit_the_public_ttl_cap() {
        let mut cache = cache();
        let address = "192.0.2.1".parse().unwrap();
        let remaining = u64::from(u32::MAX) + 10_000;
        assert!(cache.insert(
            key(1),
            address,
            0,
            32,
            UpstreamEcsScope::Absent,
            remaining + 7,
            10,
            "fresh"
        ));
        let (hit, lifetime) = cache
            .lookup_with_remaining(&key(1), address, None, 7)
            .unwrap();
        assert_eq!(hit.remaining_ttl, u32::MAX);
        assert_eq!(lifetime, remaining);
        assert_eq!(*hit.answer, "fresh");
        assert!(
            cache
                .lookup_with_remaining(&key(1), address, None, remaining + 7)
                .is_none()
        );
    }

    // S05-ECS-001: threshold promotion preserves replacement and expiry state.
    #[test]
    fn ecs_scope_index_promotes_at_threshold_and_preserves_cache_lifecycle() {
        let limits = CacheLimits {
            entries: NonZeroUsize::new(32).unwrap(),
            bytes: NonZeroUsize::new(512).unwrap(),
        };
        let mut cache: ScopedCache<&'static str, usize> = ScopedCache::new(limits);
        for subnet in 0..ECS_SCOPE_INDEX_THRESHOLD {
            let address = format!("198.51.{subnet}.8").parse().unwrap();
            assert!(cache.insert_with_stale(
                key(1),
                address,
                24,
                32,
                UpstreamEcsScope::Reported(24),
                if subnet % 2 == 0 { 4 } else { 20 },
                if subnet % 2 == 0 { 8 } else { 30 },
                10,
                subnet,
            ));
        }

        let entries = cache.entries.get(&key(1)).unwrap();
        assert_eq!(entries.len(), ECS_SCOPE_INDEX_THRESHOLD);
        assert!(
            entries
                .windows(2)
                .all(|pair| ecs_scope_key(&pair[0]) <= ecs_scope_key(&pair[1]))
        );
        for subnet in 0..ECS_SCOPE_INDEX_THRESHOLD {
            let client = format!("198.51.{subnet}.9").parse().unwrap();
            assert_eq!(
                cache.lookup(&key(1), client, Some(24), 0).unwrap().answer,
                &subnet
            );
        }

        let replacement = "198.51.7.200".parse().unwrap();
        assert!(cache.insert_with_stale(
            key(1),
            replacement,
            24,
            32,
            UpstreamEcsScope::Reported(24),
            20,
            30,
            10,
            100,
        ));
        assert_eq!(cache.len(), ECS_SCOPE_INDEX_THRESHOLD);
        assert_eq!(
            *cache
                .lookup(&key(1), replacement, Some(24), 0)
                .unwrap()
                .answer,
            100
        );
        let entries = cache.entries.get(&key(1)).unwrap();
        assert!(
            entries
                .windows(2)
                .all(|pair| ecs_scope_key(&pair[0]) <= ecs_scope_key(&pair[1]))
        );
        cache.purge_expired(8);
        assert_eq!(cache.len(), ECS_SCOPE_INDEX_THRESHOLD / 2);
        assert_eq!(cache.bytes(), (ECS_SCOPE_INDEX_THRESHOLD / 2) * 10);
        for subnet in (1..ECS_SCOPE_INDEX_THRESHOLD).step_by(2) {
            let client = format!("198.51.{subnet}.9").parse().unwrap();
            let expected = if subnet == 7 { 100 } else { subnet };
            assert_eq!(
                cache.lookup(&key(1), client, Some(24), 8).unwrap().answer,
                &expected
            );
        }
    }

    // S05-ECS-001: indexed lookup matches the linear ECS precedence oracle.
    #[test]
    fn indexed_scope_selection_matches_linear_precedence_and_eligibility() {
        let mut entries = Vec::new();
        let mut insert = |network: &str, use_as, expires_at, value| {
            insert_ecs_scope(
                &mut entries,
                ScopedEntry {
                    network: network.parse().unwrap(),
                    use_as,
                    expires_at,
                    value,
                },
            );
        };
        for subnet in (0..13).rev() {
            insert(
                &format!("198.52.{subnet}.0/24"),
                ScopeUse::Covering,
                20,
                subnet,
            );
        }
        insert("198.51.0.0/16", ScopeUse::Covering, 20, 20);
        insert("198.51.100.0/24", ScopeUse::Covering, 2, 21);
        insert("203.0.113.0/24", ScopeUse::ExactSource(24), 20, 22);
        insert("198.51.100.0/24", ScopeUse::ExactSource(24), 30, 23);
        assert_eq!(entries.len(), ECS_SCOPE_INDEX_THRESHOLD + 1);
        assert!(
            entries
                .windows(2)
                .all(|pair| ecs_scope_key(&pair[0]) <= ecs_scope_key(&pair[1]))
        );

        let clients = [
            "198.51.100.8".parse().unwrap(),
            "198.51.101.8".parse().unwrap(),
            "198.52.7.8".parse().unwrap(),
            "203.0.113.8".parse().unwrap(),
            "192.0.2.8".parse().unwrap(),
            "2001:db8::8".parse().unwrap(),
        ];
        for client in clients {
            for source in [
                None,
                Some(0),
                Some(16),
                Some(24),
                Some(25),
                Some(32),
                Some(128),
            ] {
                for now in [0, 2, 20] {
                    let eligible = |entry: &ScopedEntry<usize>| now < entry.expires_at;
                    let linear = select_scope_by(&entries, client, source, eligible)
                        .map(|entry| entry.value);
                    let indexed = select_indexed_ecs_scope_by(&entries, client, source, eligible)
                        .map(|entry| entry.value);
                    assert_eq!(indexed, linear, "{client} source={source:?} now={now}");
                }
            }
        }
        assert_eq!(
            select_indexed_ecs_scope_by(
                &entries,
                "198.51.100.8".parse().unwrap(),
                Some(24),
                |entry| { 2 < entry.expires_at }
            )
            .map(|entry| entry.value),
            Some(20)
        );
        assert_eq!(
            select_indexed_ecs_scope_by(
                &entries,
                "198.51.100.8".parse().unwrap(),
                Some(24),
                |entry| 20 < entry.expires_at
            )
            .map(|entry| entry.value),
            Some(23)
        );
        assert_eq!(
            select_indexed_ecs_scope_by(
                &entries,
                "198.51.100.8".parse().unwrap(),
                Some(16),
                |entry| 20 < entry.expires_at
            )
            .map(|entry| entry.value),
            None
        );
        assert_eq!(
            select_indexed_ecs_scope_by(
                &entries,
                "203.0.113.8".parse().unwrap(),
                Some(24),
                |entry| { 0 < entry.expires_at }
            )
            .map(|entry| entry.value),
            Some(22)
        );
    }

    #[test]
    fn stale_scope_keeps_fresh_expiry_and_retry_deadlines_separate() {
        let mut cache = cache();
        let client = "198.51.100.8".parse().unwrap();
        assert!(cache.insert_with_stale(
            key(1),
            client,
            24,
            32,
            UpstreamEcsScope::Reported(24),
            2,
            12,
            10,
            "old",
        ));
        assert!(cache.lookup(&key(1), client, Some(24), 2).is_none());
        assert_eq!(
            cache
                .lookup_stale(&key(1), client, Some(24), 2)
                .unwrap()
                .retry_remaining,
            0
        );
        assert!(cache.mark_refresh_failed(&key(1), client, Some(24), 3, 8));
        assert_eq!(
            cache
                .lookup_stale(&key(1), client, Some(24), 4)
                .unwrap()
                .retry_remaining,
            4
        );
        cache.purge_expired(4);
        assert_eq!(cache.len(), 1);
        assert!(cache.insert_with_stale(
            key(1),
            client,
            24,
            32,
            UpstreamEcsScope::Reported(24),
            24,
            34,
            10,
            "new",
        ));
        assert_eq!(
            *cache.lookup(&key(1), client, Some(24), 5).unwrap().answer,
            "new"
        );
        assert!(cache.lookup_stale(&key(1), client, Some(24), 5).is_none());
        cache.purge_expired(34);
        assert!(cache.is_empty());
    }

    #[test]
    fn fresh_broad_scope_precedes_stale_narrow_scope() {
        let mut cache = cache();
        let client = "198.51.100.8".parse().unwrap();
        assert!(cache.insert_with_stale(
            key(1),
            client,
            24,
            32,
            UpstreamEcsScope::Reported(24),
            2,
            12,
            10,
            "stale narrow",
        ));
        assert!(cache.insert_with_stale(
            key(1),
            client,
            24,
            32,
            UpstreamEcsScope::Reported(16),
            20,
            30,
            10,
            "fresh broad",
        ));
        assert_eq!(
            *cache.lookup(&key(1), client, Some(24), 3).unwrap().answer,
            "fresh broad"
        );
        assert!(cache.lookup_stale(&key(1), client, Some(24), 3).is_none());
        assert_eq!(
            *cache
                .lookup_stale(&key(1), client, Some(24), 20)
                .unwrap()
                .answer,
            "fresh broad"
        );
    }

    #[test]
    fn new_answer_reclaims_stale_capacity_but_oversized_answer_does_not() {
        let client = "198.51.100.8".parse().unwrap();
        let mut cache: ScopedCache<&'static str, &'static str> = ScopedCache::new(CacheLimits {
            entries: NonZeroUsize::new(1).unwrap(),
            bytes: NonZeroUsize::new(20).unwrap(),
        });
        assert!(cache.insert_with_stale(
            key(1),
            client,
            0,
            32,
            UpstreamEcsScope::Absent,
            2,
            12,
            10,
            "old",
        ));
        cache.reclaim_stale_for_admission(3, 21);
        assert_eq!(cache.len(), 1, "oversized answer displaced stale data");
        cache.reclaim_stale_for_admission(3, 10);
        assert!(cache.is_empty());
        assert!(cache.insert_with_stale(
            key(2),
            client,
            0,
            32,
            UpstreamEcsScope::Absent,
            23,
            33,
            10,
            "new",
        ));
        assert_eq!(
            *cache.lookup(&key(2), client, None, 4).unwrap().answer,
            "new"
        );
    }

    #[test]
    fn changed_scoped_answer_invalidates_overlaps_without_erasing_disjoint_ecs() {
        let mut cache = cache();
        for (address, scope, answer) in [
            ("198.51.100.8", 24, "narrow"),
            ("198.51.101.8", 24, "disjoint"),
            ("198.51.100.8", 16, "broad"),
        ] {
            assert!(cache.insert_with_stale(
                key(1),
                address.parse().unwrap(),
                24,
                24,
                UpstreamEcsScope::Reported(scope),
                2,
                12,
                10,
                answer,
            ));
        }
        cache.remove_overlapping(&key(1), "198.51.100.0/24".parse().unwrap());
        assert_eq!(cache.len(), 1);
        assert_eq!(cache.bytes(), 10);
        assert!(
            cache
                .lookup_stale(&key(1), "198.51.100.8".parse().unwrap(), Some(24), 3)
                .is_none()
        );
        assert_eq!(
            *cache
                .lookup_stale(&key(1), "198.51.101.8".parse().unwrap(), Some(24), 3)
                .unwrap()
                .answer,
            "disjoint"
        );
    }

    #[test]
    fn live_scopes_and_private_views_keep_distinct_answers() {
        let mut cache = cache();
        let client = "198.51.100.8".parse().unwrap();
        assert!(cache.insert(
            key(1),
            client,
            24,
            32,
            UpstreamEcsScope::Reported(24),
            120,
            10,
            "narrow",
        ));
        assert!(cache.insert(
            key(1),
            client,
            24,
            32,
            UpstreamEcsScope::Reported(16),
            120,
            10,
            "broad",
        ));
        assert!(cache.insert(
            key(2),
            client,
            24,
            32,
            UpstreamEcsScope::Absent,
            120,
            10,
            "view two",
        ));
        let hit = cache.lookup(&key(1), client, Some(24), 0).unwrap();
        assert_eq!(
            (*hit.answer, hit.public_scope, hit.remaining_ttl),
            ("narrow", Some(24), 120)
        );
        let hit = cache.lookup(&key(2), client, Some(24), 1).unwrap();
        assert_eq!(
            (*hit.answer, hit.public_scope, hit.remaining_ttl),
            ("view two", Some(0), 119)
        );
        assert_eq!(
            cache.lookup(&key(2), client, None, 1).unwrap().public_scope,
            None
        );
        let mut changed = key(1);
        changed.namespace.route = 2;
        assert!(cache.lookup(&changed, client, Some(24), 1).is_none());
        changed = key(1);
        changed.namespace.route_generation = 2;
        assert!(cache.lookup(&changed, client, Some(24), 1).is_none());
        changed = key(1);
        changed.namespace.validation_policy = 2;
        assert!(cache.lookup(&changed, client, Some(24), 1).is_none());
        changed = key(1);
        changed.namespace.validation_generation = 2;
        assert!(cache.lookup(&changed, client, Some(24), 1).is_none());
        changed = key(1);
        changed.namespace.policy_generation = 2;
        assert!(cache.lookup(&changed, client, Some(24), 1).is_none());
    }

    #[test]
    fn exact_source_entry_misses_for_longer_source_and_preserves_reported_scope() {
        let mut cache = cache();
        let client = "198.51.100.8".parse().unwrap();
        assert!(cache.insert(
            key(1),
            client,
            24,
            32,
            UpstreamEcsScope::Reported(32),
            120,
            10,
            "special",
        ));
        assert!(cache.lookup(&key(1), client, Some(25), 0).is_none());
        let hit = cache.lookup(&key(1), client, Some(24), 0).unwrap();
        assert_eq!((*hit.answer, hit.public_scope), ("special", Some(32)));
        assert!(cache.insert(
            key(1),
            client,
            24,
            32,
            UpstreamEcsScope::Reported(16),
            120,
            10,
            "covering",
        ));
        assert_eq!(
            *cache.lookup(&key(1), client, Some(24), 0).unwrap().answer,
            "covering"
        );
    }

    #[test]
    fn s05_ecs_001_global_scope_and_zero_source_entry_remain_distinct() {
        for (address, ordinary_source, special_scope) in
            [("198.51.100.0", 24, 32), ("2001:db8:1:100::", 56, 128)]
        {
            let address = address.parse().unwrap();
            for special_first in [false, true] {
                let mut cache = cache();
                for special in [special_first, !special_first] {
                    let (source, scope, expiry, answer) = if special {
                        (0, special_scope, 20, "zero source")
                    } else {
                        (ordinary_source, 0, 10, "global")
                    };
                    assert!(cache.insert(
                        key(1),
                        address,
                        source,
                        ordinary_source,
                        UpstreamEcsScope::Reported(scope),
                        expiry,
                        10,
                        answer,
                    ));
                }
                assert_eq!(cache.len(), 2);
                for client_source in [None, Some(0), Some(ordinary_source)] {
                    let hit = cache.lookup(&key(1), address, client_source, 0).unwrap();
                    assert_eq!(
                        (*hit.answer, hit.public_scope),
                        ("global", client_source.map(|_| 0))
                    );
                }
                let hit = cache.lookup(&key(1), address, Some(0), 10).unwrap();
                assert_eq!(
                    (*hit.answer, hit.public_scope),
                    ("zero source", Some(special_scope))
                );
                assert!(
                    cache
                        .lookup(&key(1), address, Some(ordinary_source), 10)
                        .is_none()
                );
                assert!(cache.lookup(&key(1), address, None, 10).is_none());
            }
        }
    }

    #[test]
    fn s05_ecs_001_live_scopes_survive_insertion_in_both_orders() {
        for (address, inside, outside, source, broad_scope, narrow_scope) in [
            ("198.51.100.8", "198.51.100.9", "198.51.101.9", 24, 16, 24),
            (
                "2001:db8:1:100::8",
                "2001:db8:1:100::9",
                "2001:db8:1:200::9",
                56,
                48,
                56,
            ),
        ] {
            let address = address.parse().unwrap();
            let inside = inside.parse().unwrap();
            let outside = outside.parse().unwrap();
            for narrow_first in [false, true] {
                let mut cache = cache();
                let scopes = if narrow_first {
                    [narrow_scope, broad_scope]
                } else {
                    [broad_scope, narrow_scope]
                };
                for scope in scopes {
                    assert!(cache.insert(
                        key(1),
                        address,
                        source,
                        source,
                        UpstreamEcsScope::Reported(scope),
                        120,
                        10,
                        if scope == narrow_scope {
                            "narrow"
                        } else {
                            "broad"
                        },
                    ));
                }
                assert_eq!(cache.len(), 2);
                let hit = cache.lookup(&key(1), inside, Some(source), 1).unwrap();
                assert_eq!(
                    (*hit.answer, hit.public_scope),
                    ("narrow", Some(narrow_scope))
                );
                let hit = cache.lookup(&key(1), outside, Some(source), 1).unwrap();
                assert_eq!(
                    (*hit.answer, hit.public_scope),
                    ("broad", Some(broad_scope))
                );
            }
        }
    }

    #[test]
    fn expired_entries_do_not_mask_live_scopes_or_consume_capacity_after_purge() {
        let mut cache = cache();
        let client = "198.51.100.8".parse().unwrap();
        assert!(cache.insert(
            key(1),
            client,
            24,
            32,
            UpstreamEcsScope::Reported(16),
            1,
            10,
            "broad",
        ));
        assert!(cache.insert(
            key(1),
            client,
            24,
            32,
            UpstreamEcsScope::Reported(24),
            120,
            10,
            "narrow",
        ));
        assert_eq!(
            *cache.lookup(&key(1), client, Some(24), 1).unwrap().answer,
            "narrow"
        );
        cache.purge_expired(1);
        assert_eq!((cache.len(), cache.bytes()), (1, 10));
        assert_eq!(
            *cache.lookup(&key(1), client, Some(24), 1).unwrap().answer,
            "narrow"
        );
    }

    #[test]
    fn rejected_replacement_does_not_evict_existing_entry() {
        let mut cache = cache();
        let client = "198.51.100.8".parse().unwrap();
        assert!(cache.insert(
            key(1),
            client,
            24,
            32,
            UpstreamEcsScope::Reported(24),
            120,
            10,
            "old",
        ));
        assert!(!cache.insert(
            key(1),
            client,
            24,
            32,
            UpstreamEcsScope::Reported(24),
            120,
            41,
            "too large",
        ));
        assert_eq!(
            *cache.lookup(&key(1), client, Some(24), 0).unwrap().answer,
            "old"
        );
        assert_eq!((cache.len(), cache.bytes()), (1, 10));
        assert!(cache.insert(
            key(1),
            client,
            24,
            32,
            UpstreamEcsScope::Reported(24),
            120,
            11,
            "new",
        ));
        assert_eq!(
            *cache.lookup(&key(1), client, Some(24), 0).unwrap().answer,
            "new"
        );
        assert_eq!((cache.len(), cache.bytes()), (1, 11));
    }

    #[test]
    fn sieve_preserves_fresh_hits_under_entry_and_byte_pressure() {
        let limits = CacheLimits {
            entries: NonZeroUsize::new(4).unwrap(),
            bytes: NonZeroUsize::new(40).unwrap(),
        };
        let mut cache = ScopedCache::with_sieve(limits);
        let client = "192.0.2.1".parse().unwrap();
        for view in 1..=4 {
            assert!(cache.insert(
                key(view),
                client,
                0,
                0,
                UpstreamEcsScope::Absent,
                120,
                10,
                view
            ));
        }
        let hot = cache.lookup(&key(1), client, None, 1).unwrap();
        assert_eq!((*hot.answer, hot.remaining_ttl), (1, 119));
        assert!(cache.insert(key(5), client, 0, 0, UpstreamEcsScope::Absent, 120, 20, 5));
        assert_eq!((cache.len(), cache.bytes()), (3, 40));
        assert!(cache.lookup(&key(2), client, None, 2).is_none());
        assert!(cache.lookup(&key(3), client, None, 2).is_none());
        // Mark every survivor. A complete traversal must still make progress.
        for view in [1, 4, 5] {
            assert_eq!(
                cache
                    .lookup(&key(view), client, None, 2)
                    .unwrap()
                    .remaining_ttl,
                118
            );
        }
        assert!(cache.insert(key(6), client, 0, 0, UpstreamEcsScope::Absent, 120, 40, 6));
        assert_eq!((cache.len(), cache.bytes()), (1, 40));
        assert!(!cache.insert(key(7), client, 0, 0, UpstreamEcsScope::Absent, 120, 41, 7));
        assert!(cache.lookup(&key(6), client, None, 120).is_none());
        cache.purge_expired(120);
        assert!(cache.is_empty());
        assert_eq!(cache.bytes(), 0);
    }

    #[test]
    fn full_live_cache_admits_new_view_by_evicting_oldest_entry() {
        let mut cache = cache();
        let client = "198.51.100.8".parse().unwrap();
        for view in 1..=4 {
            assert!(cache.insert(
                key(view),
                client,
                24,
                32,
                UpstreamEcsScope::Absent,
                120,
                10,
                "answer",
            ));
        }
        assert!(cache.insert(
            key(5),
            client,
            24,
            32,
            UpstreamEcsScope::Absent,
            120,
            10,
            "new view",
        ));
        assert!(cache.lookup(&key(1), client, Some(24), 1).is_none());
        for view in 2..=4 {
            assert_eq!(
                cache
                    .lookup(&key(view), client, Some(24), 1)
                    .unwrap()
                    .answer,
                &"answer"
            );
        }
        assert_eq!(
            cache.lookup(&key(5), client, Some(24), 1).unwrap().answer,
            &"new view"
        );
        assert_eq!((cache.len(), cache.bytes()), (4, 40));
    }

    #[test]
    fn byte_pressure_evicts_only_enough_entries_and_oversize_preserves_cache() {
        let mut cache = cache();
        let client = "198.51.100.8".parse().unwrap();
        for view in 1..=4 {
            assert!(cache.insert(
                key(view),
                client,
                24,
                32,
                UpstreamEcsScope::Absent,
                120,
                10,
                "old",
            ));
        }
        assert!(!cache.insert(
            key(5),
            client,
            24,
            32,
            UpstreamEcsScope::Absent,
            120,
            41,
            "oversize",
        ));
        assert_eq!((cache.len(), cache.bytes()), (4, 40));
        assert!(cache.insert(
            key(5),
            client,
            24,
            32,
            UpstreamEcsScope::Absent,
            120,
            25,
            "new",
        ));
        for view in 1..=3 {
            assert!(cache.lookup(&key(view), client, Some(24), 1).is_none());
        }
        assert_eq!(
            *cache.lookup(&key(4), client, Some(24), 1).unwrap().answer,
            "old"
        );
        assert_eq!(
            *cache.lookup(&key(5), client, Some(24), 1).unwrap().answer,
            "new"
        );
        assert_eq!((cache.len(), cache.bytes()), (2, 35));
        cache.purge_expired(120);
        assert!(cache.is_empty());
        assert_eq!(cache.bytes(), 0);
    }

    #[test]
    fn replacement_and_overlap_removal_update_all_admission_indexes() {
        let mut cache = cache();
        let inside = "198.51.100.8".parse().unwrap();
        let outside = "198.51.101.8".parse().unwrap();
        assert!(cache.insert(
            key(1),
            inside,
            24,
            32,
            UpstreamEcsScope::Reported(16),
            120,
            10,
            "broad"
        ));
        assert!(cache.insert(
            key(1),
            inside,
            24,
            32,
            UpstreamEcsScope::Reported(24),
            120,
            10,
            "narrow"
        ));
        assert!(cache.insert(
            key(1),
            inside,
            24,
            32,
            UpstreamEcsScope::Reported(24),
            120,
            12,
            "replaced"
        ));
        assert_eq!((cache.len(), cache.bytes()), (2, 22));
        assert!(cache.insert(
            key(2),
            inside,
            24,
            32,
            UpstreamEcsScope::Absent,
            120,
            20,
            "other view"
        ));
        assert!(cache.lookup(&key(1), outside, Some(24), 1).is_none());
        assert_eq!(
            *cache.lookup(&key(1), inside, Some(24), 1).unwrap().answer,
            "replaced"
        );
        assert_eq!((cache.len(), cache.bytes()), (2, 32));
        cache.remove_overlapping(&key(1), "198.51.100.0/24".parse().unwrap());
        assert!(cache.lookup(&key(1), inside, Some(24), 1).is_none());
        assert_eq!((cache.len(), cache.bytes()), (1, 20));
        cache.reclaim_stale_for_admission(121, 30);
        assert!(cache.is_empty());
        assert_eq!(cache.bytes(), 0);
    }

    #[test]
    fn snapshot_version_tracks_replacements_removals_and_fresh_deadlines() {
        let mut cache = cache();
        let address = "192.0.2.1".parse().unwrap();
        let mut insert = |view, expires, answer| {
            assert!(cache.insert_with_stale(
                key(view),
                address,
                0,
                32,
                UpstreamEcsScope::Absent,
                expires,
                u64::MAX,
                10,
                answer,
            ));
        };
        insert(1, 25, "first");
        insert(2, 25, "second");
        insert(3, u64::MAX, "last");
        let initial = cache.snapshot_version(0);
        assert!(cache.lookup(&key(1), address, None, 1).is_some());
        assert_eq!(initial, cache.snapshot_version(24));
        let expired = cache.snapshot_version(25);
        assert_ne!(initial, expired);
        assert!(cache.mark_refresh_failed(&key(1), address, None, 25, 50));
        assert_eq!(expired, cache.snapshot_version(26));
        assert_ne!(expired, cache.snapshot_version(u64::MAX));
        assert!(cache.insert(
            key(3),
            address,
            0,
            32,
            UpstreamEcsScope::Absent,
            u64::MAX,
            10,
            "new"
        ));
        let replaced = cache.snapshot_version(26);
        assert_ne!(expired, replaced);
        cache.remove_key(&key(3));
        assert_ne!(replaced, cache.snapshot_version(26));
    }

    #[test]
    fn snapshot_copies_only_fresh_scopes_with_their_admission_identity() {
        let mut cache: ScopedCache<&'static str, &'static str> = ScopedCache::new(CacheLimits {
            entries: NonZeroUsize::new(4).unwrap(),
            bytes: NonZeroUsize::new(100).unwrap(),
        });
        let address = "198.51.100.8".parse().unwrap();
        assert!(cache.insert(
            key(1),
            address,
            24,
            32,
            UpstreamEcsScope::Reported(16),
            50,
            10,
            "live",
        ));
        assert!(cache.insert(
            key(2),
            address,
            24,
            32,
            UpstreamEcsScope::Absent,
            20,
            10,
            "expired",
        ));

        let snapshot = cache.snapshot(20);
        assert_eq!(snapshot.len(), 1);
        assert_eq!(snapshot[0].key, key(1));
        assert_eq!(snapshot[0].network, "198.51.0.0/16".parse().unwrap());
        assert_eq!(snapshot[0].use_as, ScopeUse::Covering);
        assert_eq!(snapshot[0].source, 24);
        assert_eq!(snapshot[0].max_source, 32);
        assert_eq!(snapshot[0].upstream_ecs, UpstreamEcsScope::Reported(16));
        assert_eq!(snapshot[0].expires_at, 50);
        assert_eq!(snapshot[0].answer, "live");
    }
}
