//! MI-028, S05-ECS-001. Run unchanged against the scanner and prefix table.
//! All clients are synthetic. No resolver traffic or system clock drives TTLs.

use std::hint::black_box;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::num::NonZeroUsize;
use std::time::{Duration, Instant};

use tdns_cache::ecs_cache::UpstreamEcsScope::{Absent, Reported};
use tdns_cache::{CacheKey, CacheLimits, Namespace, ScopedCache};

type Cache = ScopedCache<u16, usize>;
const VIEWS: usize = 2;
const CHARGE: usize = 1024;
const LOOKUPS: usize = 60_000;
const MIN_WRITES: usize = 2_048;
const SAMPLES: usize = 7;

fn key(view: usize) -> CacheKey<u16> {
    CacheKey {
        question: 1,
        namespace: Namespace {
            policy_view: view as u64,
            route: 1,
            route_generation: 1,
            validation_policy: 1,
            validation_generation: 1,
            policy_generation: 1,
        },
    }
}

fn empty(count: usize) -> Cache {
    Cache::new(CacheLimits {
        entries: NonZeroUsize::new(count).unwrap(),
        bytes: NonZeroUsize::new(count * CHARGE).unwrap(),
    })
}

#[derive(Clone, Copy)]
struct Workload {
    family: u8,
    scopes: usize,
}

impl Workload {
    fn client(self, slot: usize) -> IpAddr {
        let i = u16::try_from(slot).unwrap();
        if self.family == 4 {
            IpAddr::V4(Ipv4Addr::new(100, 64 + (i >> 8) as u8, i as u8, 0))
        } else {
            IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, i << 8, 0, 0, 0, 0))
        }
    }

    fn width(self) -> u8 {
        if self.family == 4 { 24 } else { 56 }
    }

    // Mirror the native fixture's narrow-before-broad publication. Larger
    // sweeps deliberately use disjoint scopes to isolate cardinality.
    fn scope(self, slot: usize) -> u8 {
        if self.scopes == 2 && slot == 1 {
            self.width() - 8
        } else {
            self.width()
        }
    }

    fn admit(self, cache: &mut Cache, view: usize, slot: usize, value: usize) {
        assert!(cache.insert(
            key(view),
            self.client(slot),
            self.width(),
            self.width(),
            Reported(self.scope(slot)),
            100,
            CHARGE,
            value,
        ));
    }

    /// Check every retained answer, including its scope, TTL and private view.
    fn check(self, cache: &Cache, generation: usize) {
        assert_eq!(cache.len(), VIEWS * self.scopes);
        assert_eq!(cache.bytes(), cache.len() * CHARGE);
        for view in 0..VIEWS {
            for slot in 0..self.scopes {
                let hit = cache
                    .lookup(&key(view), self.client(slot), Some(self.width()), 1)
                    .unwrap();
                assert_eq!(*hit.answer, generation + view * self.scopes + slot);
                assert_eq!(hit.public_scope, Some(self.scope(slot)));
                assert_eq!(hit.remaining_ttl, 99);
            }
        }
    }

    fn sample(self) -> [u128; 5] {
        let count = VIEWS * self.scopes;
        let batches = MIN_WRITES.div_ceil(count);
        let mut admit = Duration::ZERO;
        let mut replace = Duration::ZERO;
        let mut expire = Duration::ZERO;
        let mut lookup = Duration::ZERO;
        let mut reserved = 0;
        for batch in 0..batches {
            let mut cache = empty(count);
            let start = Instant::now();
            for i in 0..count {
                self.admit(&mut cache, i / self.scopes, i % self.scopes, i);
            }
            admit += start.elapsed();
            if batch == 0 {
                self.check(&cache, 0);
                reserved = cache.scope_vector_bytes();
                // Each view hits the first, last and first publication again.
                let queries = [0, self.scopes - 1, 0].map(|slot| self.client(slot));
                let keys = [key(0), key(1)];
                let mut checksum = 0;
                let start = Instant::now();
                for i in 0..LOOKUPS {
                    let hit = cache
                        .lookup(
                            &keys[i % VIEWS],
                            black_box(queries[(i / VIEWS) % 3]),
                            Some(self.width()),
                            1,
                        )
                        .unwrap();
                    checksum += *hit.answer;
                }
                lookup = start.elapsed();
                assert_eq!(black_box(checksum), LOOKUPS / 6 * (5 * self.scopes - 2));
            }
            let start = Instant::now();
            for i in 0..count {
                self.admit(&mut cache, i / self.scopes, i % self.scopes, count + i);
            }
            replace += start.elapsed();
            self.check(&cache, count);
            let start = Instant::now();
            cache.purge_expired(100);
            expire += start.elapsed();
            assert!(cache.is_empty());
            assert_eq!(cache.bytes(), 0);
            assert_eq!(cache.scope_vector_bytes(), 0);
        }
        [
            lookup.as_nanos(),
            admit.as_nanos(),
            replace.as_nanos(),
            expire.as_nanos(),
            reserved as u128,
        ]
    }
}

/// Independent expected outcomes for precedence, exact-source reuse, zero,
/// stale retry, mixed address families, namespace isolation and eviction.
fn check_contract() {
    let v4 = "198.51.100.0".parse().unwrap();
    let v6 = "2001:db8::".parse().unwrap();
    let get = |cache: &Cache, address, source, now| {
        cache
            .lookup(&key(0), address, source, now)
            .map(|hit| (*hit.answer, hit.public_scope, hit.remaining_ttl))
    };
    for reverse in [false, true] {
        let mut cache = empty(5);
        let mut rows = [
            (v4, 24, 32, Reported(32), 30, 1),
            (v4, 24, 32, Reported(16), 20, 2),
            (v4, 24, 32, Reported(24), 10, 3),
            (v4, 0, 0, Reported(32), 40, 4),
            (v6, 128, 128, Absent, 50, 5),
        ];
        if reverse {
            rows.reverse();
        }
        for (address, source, cap, scope, until, id) in rows {
            assert!(cache.insert_with_stale(
                key(0),
                address,
                source,
                cap,
                scope,
                until,
                60,
                CHARGE,
                id
            ));
        }
        assert_eq!(get(&cache, v4, Some(16), 0), Some((3, Some(24), 10)));
        assert_eq!(get(&cache, v4, Some(24), 10), Some((2, Some(16), 10)));
        assert_eq!(get(&cache, v4, Some(24), 20), Some((1, Some(32), 10)));
        assert_eq!(get(&cache, v4, Some(25), 20), None);
        assert_eq!(get(&cache, v4, None, 20), None);
        assert_eq!(get(&cache, v4, Some(0), 30), Some((4, Some(32), 10)));
        assert_eq!(get(&cache, v6, Some(128), 0), Some((5, Some(0), 50)));
        assert_eq!(get(&cache, v6, None, 0), Some((5, None, 50)));
        assert!(cache.lookup(&key(1), v4, Some(24), 0).is_none());
        assert!(cache.lookup_stale(&key(0), v4, Some(24), 20).is_none());
        assert!(cache.mark_refresh_failed(&key(0), v4, Some(24), 40, 52));
        let stale = cache.lookup_stale(&key(0), v4, Some(24), 41).unwrap();
        assert_eq!((*stale.answer, stale.retry_remaining), (3, 11));
        assert!(!cache.insert(key(0), v4, 24, 32, Reported(24), 90, CHARGE * 6, 6));
        assert_eq!(cache.len(), 5);
        assert!(cache.insert(key(1), v4, 24, 32, Reported(24), 90, CHARGE, 6));
        assert_eq!(cache.len(), 5);
        assert_eq!(get(&cache, v6, None, 0).is_none(), reverse);
        assert_eq!(get(&cache, v4, Some(24), 20).is_none(), !reverse);
        cache.purge_expired(60);
        assert_eq!(cache.len(), 1);
        assert_eq!(*cache.lookup(&key(1), v4, None, 60).unwrap().answer, 6);
    }
}

fn main() {
    check_contract();
    println!(
        "family,scopes,sample,lookups,writes,lookup_ns,admit_ns,replace_ns,expire_ns,vector_bytes"
    );
    for family in [4, 6] {
        for scopes in [1, 2, 4, 16, 64] {
            let workload = Workload { family, scopes };
            for _ in 0..2 {
                black_box(workload.sample());
            }
            for sample in 0..SAMPLES {
                let [lookup, admit, replace, expire, bytes] = workload.sample();
                let writes = MIN_WRITES.div_ceil(VIEWS * scopes) * VIEWS * scopes;
                println!(
                    "{family},{scopes},{sample},{LOOKUPS},{writes},{lookup},{admit},{replace},{expire},{bytes}"
                );
            }
        }
    }
}
