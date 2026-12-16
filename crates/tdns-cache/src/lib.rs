//! Resolver-owned cache boundaries. Entries are partitioned by DNS question,
//! private policy view, route generation and validation generation.

pub mod ecs_cache;

use std::collections::HashMap;
use std::hash::Hash;
use std::net::IpAddr;
use std::num::NonZeroUsize;

use ecs_cache::{
    ScopeUse, ScopedEntry, UpstreamEcsScope, classify_stored_scope, public_response_scope,
    select_scope,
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
}

pub struct CacheHit<'a, V> {
    pub answer: &'a V,
    pub public_scope: Option<u8>,
    pub remaining_ttl: u32,
}

/// Bounded positive-answer storage for the S05 resolver boundary. Negative,
/// failure and stale outcomes require separate admission rules and are not
/// accepted by this type.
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

    /// Admit a validated upstream positive answer. `source` is the source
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
        let family_bits = if address.is_ipv4() { 32 } else { 128 };
        if source > max_source || max_source > family_bits || bytes == 0 {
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

    /// Release expired entries before new admission. Callers use a monotonic
    /// clock and never persist these process-local deadlines unchanged.
    pub fn purge_expired(&mut self, now: u64) {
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
