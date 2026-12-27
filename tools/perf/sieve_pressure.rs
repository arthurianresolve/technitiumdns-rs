//! S05-CACHE-ADMISSION-001. Time only the work inside the cache lock.
//! Full-cache setup, visit marking and correctness checks are outside the timer.
use std::net::{IpAddr, Ipv4Addr};
use std::num::NonZeroUsize;
use std::sync::Mutex;
use std::time::Instant;

use tdns_cache::ecs_cache::UpstreamEcsScope;
use tdns_cache::{CacheKey, CacheLimits, Namespace, ScopedCache};

const CLIENT: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);
const CHARGE: usize = 512;
const NOW: u64 = 1;
const EXPIRY: u64 = 120;
const SAMPLES: usize = 101;
const WARMUP: usize = 5;
type Cache = ScopedCache<usize, usize>;

fn key(question: usize) -> CacheKey<usize> {
    CacheKey {
        question,
        namespace: Namespace {
            policy_view: 1,
            route: 2,
            route_generation: 3,
            validation_policy: 4,
            validation_generation: 5,
            policy_generation: 6,
        },
    }
}

fn new_cache(capacity: usize, sieve: bool) -> Cache {
    let limits = CacheLimits {
        entries: NonZeroUsize::new(capacity).unwrap(),
        bytes: NonZeroUsize::new(capacity * CHARGE).unwrap(),
    };
    if sieve {
        Cache::with_sieve(limits)
    } else {
        Cache::new(limits)
    }
}

fn insert(cache: &mut Cache, id: usize, charge: usize) {
    assert!(cache.insert(
        key(id),
        CLIENT,
        0,
        0,
        UpstreamEcsScope::Absent,
        EXPIRY,
        charge,
        id
    ));
}

fn hit(cache: &Cache, id: usize) -> bool {
    let Some(value) = cache.lookup(&key(id), CLIENT, None, NOW) else {
        return false;
    };
    assert_eq!(
        (*value.answer, value.remaining_ttl, value.public_scope),
        (id, 119, None)
    );
    true
}

fn pressure(capacity: usize, victims: usize, visited: bool) {
    let mut samples = Vec::with_capacity(SAMPLES);
    let incoming = CHARGE * victims;
    for iteration in 0..SAMPLES + WARMUP {
        let mut cache = new_cache(capacity, true);
        for id in 0..capacity {
            insert(&mut cache, id, CHARGE);
        }
        if visited {
            for id in 0..capacity {
                assert!(hit(&cache, id));
            }
        }
        let lock = Mutex::new(cache);
        let mut guard = lock.lock().unwrap();
        let start = Instant::now();
        guard.purge_expired(NOW);
        guard.reclaim_stale_for_admission(NOW, incoming);
        insert(&mut guard, capacity, incoming);
        let elapsed = start.elapsed().as_nanos();
        drop(guard);
        let mut cache = lock.into_inner().unwrap();
        assert_eq!(cache.len(), capacity + 1 - victims);
        assert_eq!(cache.bytes(), capacity * CHARGE);
        assert!(hit(&cache, capacity));
        assert_eq!(
            (0..capacity).filter(|&id| !hit(&cache, id)).count(),
            victims
        );
        cache.purge_expired(EXPIRY);
        assert!(cache.is_empty());
        assert_eq!(cache.bytes(), 0);
        if iteration >= WARMUP {
            samples.push(elapsed);
        }
    }
    let marks = if visited { "visited" } else { "cold" };
    println!("hold {marks} {capacity} {victims} {samples:?}");
}

fn hot_scan(capacity: usize, sieve: bool) {
    let hot = capacity / 2;
    let mut cache = new_cache(capacity, sieve);
    for id in 0..hot {
        insert(&mut cache, id, CHARGE);
    }
    let mut refetches = 0;
    let mut unique = 0;
    for i in 0..capacity * 64 {
        let id = if i % 4 == 3 {
            hot + i / 4
        } else {
            (i - i / 4) % hot
        };
        if !hit(&cache, id) {
            if id < hot {
                refetches += 1;
            } else {
                unique += 1;
            }
            insert(&mut cache, id, CHARGE);
        }
        assert!(cache.len() <= capacity);
        assert_eq!(cache.bytes(), cache.len() * CHARGE);
    }
    assert_eq!(unique, capacity * 16);
    assert_eq!(cache.len(), capacity);
    let policy = if sieve { "sieve" } else { "fifo" };
    println!("mix {policy} {capacity} {unique} {refetches}");
}

fn main() {
    for capacity in [64, 1024, 16384] {
        pressure(capacity, 1, true);
    }
    pressure(4096, 8, true);
    pressure(1024, 1, false);
    for capacity in [64, 1024, 4096, 16384] {
        hot_scan(capacity, false);
        hot_scan(capacity, true);
    }
}
