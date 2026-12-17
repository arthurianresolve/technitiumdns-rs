//! Resolver-owned cache boundaries. Entries are partitioned by DNS question,
//! private policy view, route generation and validation generation.

pub mod ecs_cache;

use std::collections::HashMap;
use std::hash::Hash;
use std::net::IpAddr;
use std::num::NonZeroUsize;

use ecs_cache::{
    ScopeUse, ScopedEntry, UpstreamEcsScope, classify_stored_scope, public_response_scope,
    select_scope, select_scope_by,
};
use ipnet::IpNet;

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
    bytes: usize,
    stale_until: u64,
    retry_at: u64,
}

pub struct CacheHit<'a, V> {
    pub answer: &'a V,
    pub public_scope: Option<u8>,
    pub remaining_ttl: u32,
}

pub struct StaleHit<'a, V> {
    pub answer: &'a V,
    pub public_scope: Option<u8>,
    pub retry_remaining: u64,
}

/// Fixed per-entry metadata charged by callers in addition to retained
/// answer bytes, the answer structure and the question key.
pub const fn entry_overhead<V>() -> usize {
    std::mem::size_of::<ScopedEntry<CacheValue<V>>>() - std::mem::size_of::<V>()
}

/// Bounded resolver-answer storage. The caller owns positive or negative
/// admission rules; failure outcomes require separate handling.
pub struct ScopedCache<Q, V> {
    limits: CacheLimits,
    entries: HashMap<CacheKey<Q>, Vec<ScopedEntry<CacheValue<V>>>>,
    entry_count: usize,
    byte_count: usize,
}

impl<Q: Eq + Hash, V> ScopedCache<Q, V> {
    pub fn new(limits: CacheLimits) -> Self {
        Self {
            limits,
            entries: HashMap::new(),
            entry_count: 0,
            byte_count: 0,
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

    /// Discard every cached scope contradicted by a definitive answer for
    /// `network`. A broad old scope is removed when it overlaps the new
    /// answer, because keeping it would allow a stale fallback for clients
    /// inside the new scope. Disjoint scopes remain available.
    pub fn remove_overlapping(&mut self, key: &CacheKey<Q>, network: IpNet) {
        let Some(entries) = self.entries.get_mut(key) else {
            return;
        };
        entries.retain(|entry| {
            let overlaps = entry.network.contains(&network.network())
                || network.contains(&entry.network.network());
            if overlaps {
                self.entry_count -= 1;
                self.byte_count -= entry.value.bytes;
            }
            !overlaps
        });
        if entries.is_empty() {
            self.entries.remove(key);
        }
    }

    /// A definitive response without an ECS scope applies to the whole key.
    pub fn remove_key(&mut self, key: &CacheKey<Q>) {
        if let Some(entries) = self.entries.remove(key) {
            self.entry_count -= entries.len();
            self.byte_count -= entries.iter().map(|entry| entry.value.bytes).sum::<usize>();
        }
    }

    /// Prefer freeing stale entries when a new cacheable answer approaches
    /// the declared entry or byte limit. A response too large to admit does
    /// not displace useful stale data.
    pub fn reclaim_stale_for_admission(&mut self, now: u64, incoming_bytes: usize) {
        if incoming_bytes > self.limits.bytes.get()
            || (self.entry_count < self.limits.entries.get()
                && self.byte_count.saturating_add(incoming_bytes) <= self.limits.bytes.get())
        {
            return;
        }
        self.entries.retain(|_, entries| {
            entries.retain(|entry| {
                if now < entry.expires_at {
                    true
                } else {
                    self.entry_count -= 1;
                    self.byte_count -= entry.value.bytes;
                    false
                }
            });
            !entries.is_empty()
        });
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
        let old = self.entries.get(&key).and_then(|entries| {
            entries
                .iter()
                .position(|entry| entry.network == network && entry.use_as == scope.use_as)
                .map(|index| (index, entries[index].value.bytes))
        });
        let Some(next_entries) = self.entry_count.checked_add(usize::from(old.is_none())) else {
            return false;
        };
        let Some(next_bytes) = self
            .byte_count
            .checked_sub(old.map_or(0, |(_, old_bytes)| old_bytes))
            .and_then(|total| total.checked_add(bytes))
        else {
            return false;
        };
        if next_entries > self.limits.entries.get() || next_bytes > self.limits.bytes.get() {
            return false;
        }
        let new_entry = ScopedEntry {
            network,
            use_as: scope.use_as,
            expires_at,
            value: CacheValue {
                answer,
                upstream_ecs,
                bytes,
                stale_until,
                retry_at: 0,
            },
        };
        let entries = self.entries.entry(key).or_default();
        if let Some((index, _)) = old {
            entries[index] = new_entry;
        } else {
            entries.push(new_entry);
        }
        self.entry_count = next_entries;
        self.byte_count = next_bytes;
        true
    }

    pub fn lookup(
        &self,
        key: &CacheKey<Q>,
        client: IpAddr,
        client_source: Option<u8>,
        now: u64,
    ) -> Option<CacheHit<'_, V>> {
        let family_bits = if client.is_ipv4() { 32 } else { 128 };
        if client_source.is_some_and(|source| source > family_bits) {
            return None;
        }
        let entry = select_scope(self.entries.get(key)?, client, client_source, now)?;
        Some(CacheHit {
            answer: &entry.value.answer,
            public_scope: public_response_scope(client_source, entry.value.upstream_ecs),
            remaining_ttl: u32::try_from(entry.expires_at - now).unwrap_or(u32::MAX),
        })
    }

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
        let entry = select_scope_by(self.entries.get(key)?, client, client_source, |entry| {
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
        let Some(selected) = select_scope_by(entries, client, client_source, |entry| {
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
        self.entries.retain(|_, entries| {
            entries.retain(|entry| {
                if now < entry.value.stale_until {
                    true
                } else {
                    self.entry_count -= 1;
                    self.byte_count -= entry.value.bytes;
                    false
                }
            });
            !entries.is_empty()
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
    fn entry_limit_rejects_new_view_until_expired_entry_is_purged() {
        let mut cache = cache();
        let client = "198.51.100.8".parse().unwrap();
        for view in 1..=4 {
            assert!(cache.insert(
                key(view),
                client,
                24,
                32,
                UpstreamEcsScope::Absent,
                if view == 1 { 1 } else { 120 },
                10,
                "answer",
            ));
        }
        assert!(!cache.insert(
            key(5),
            client,
            24,
            32,
            UpstreamEcsScope::Absent,
            120,
            10,
            "new view",
        ));
        cache.purge_expired(1);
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
        assert_eq!((cache.len(), cache.bytes()), (4, 40));
    }
}
