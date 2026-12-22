//! Development-only S05-ECS-001 and S05-CACHE-ADMISSION-001. No daemon input.
mod cache_recency;

use std::hint::black_box;
use std::net::IpAddr;
use std::num::NonZeroUsize;
use std::time::Instant;

use tdns_cache::ecs_cache::UpstreamEcsScope::Reported;
use tdns_cache::{CacheKey, CacheLimits, Namespace, ScopedCache};

const CONTEXT: Namespace = Namespace {
    policy_view: 1,
    route: 2,
    route_generation: 3,
    validation_policy: 4,
    validation_generation: 5,
    policy_generation: 6,
};

fn limits(bytes: usize) -> CacheLimits {
    CacheLimits {
        entries: NonZeroUsize::new(128).unwrap(),
        bytes: NonZeroUsize::new(bytes).unwrap(),
    }
}

fn profile(v6: bool, count: u8, reverse: bool) {
    let source = if v6 { 56 } else { 24 };
    let address = |i: u8| -> IpAddr {
        if v6 {
            format!("2001:db8:{i:x}::1").parse().unwrap()
        } else {
            format!("192.0.{i}.1").parse().unwrap()
        }
    };
    let key = CacheKey {
        namespace: CONTEXT,
        question: "fixture.example. IN A",
    };
    let mut cache = ScopedCache::new(limits(65536));
    for offset in 0..count {
        let i = if reverse { count - 1 - offset } else { offset };
        let scope = if i == 0 { 0 } else { source };
        let until = if i == 0 { 200 } else { 100 };
        assert!(cache.insert(
            key.clone(),
            address(i),
            source,
            source,
            Reported(scope),
            until,
            128,
            i
        ));
    }
    assert_eq!(cache.len(), usize::from(count));
    let client = address(count - 1);
    for now in [99, 100, 200] {
        let expected = match now {
            99 if count > 1 => Some((count - 1, Some(source))),
            99 | 100 => Some((0, Some(0))),
            _ => None,
        };
        let actual = cache.lookup(&key, client, Some(source), now);
        assert_eq!(actual.map(|h| (*h.answer, h.public_scope)), expected);
    }
    let start = Instant::now();
    for _ in 0..200_000 {
        black_box(cache.lookup(black_box(&key), black_box(client), Some(source), 99));
    }
    println!(
        "v6={v6} entries={count} reverse={reverse} ns/lookup={}",
        start.elapsed().as_nanos() / 200_000
    );
}

// Synthetic positive A record only. Fixed question, one view and no signed,
// negative, stale, ECS-specific or policy-generated records in this trial.
// A real restore needs durable policy identities, not process-local counters.
fn context(ns: Namespace) -> [u64; 6] {
    [
        ns.policy_view,
        ns.route,
        ns.route_generation,
        ns.validation_policy,
        ns.validation_generation,
        ns.policy_generation,
    ]
}

fn main() {
    let path = std::env::args_os().nth(1).unwrap();
    if path == "--recency" {
        cache_recency::run();
        return;
    }
    if std::env::args_os().nth(2).is_none() {
        for v6 in [false, true] {
            for n in [1, 8, 16, 32, 64] {
                for reverse in [false, true] {
                    profile(v6, n, reverse);
                }
            }
        }
        let mut bytes = Vec::from(*b"POSA");
        for value in context(CONTEXT).into_iter().chain([100, 160]) {
            bytes.extend(value.to_be_bytes());
        }
        bytes.extend([192, 0, 2, 1]);
        std::fs::write(path, bytes).unwrap();
        return;
    }
    let record: [u8; 72] = std::fs::read(path).unwrap().try_into().unwrap();
    assert_eq!(&record[..4], b"POSA");
    let field = |i: usize| u64::from_be_bytes(record[4 + i * 8..12 + i * 8].try_into().unwrap());
    let saved = std::array::from_fn::<_, 6, _>(field);
    let ip = "192.0.2.7".parse().unwrap();
    let key = CacheKey {
        namespace: CONTEXT,
        question: "fixture.example. IN A",
    };
    let restore = |current: [u64; 6], now, budget| {
        let mut cache = ScopedCache::new(limits(budget));
        if saved == current && field(6) <= now && now < field(7) {
            let answer: [u8; 4] = record[68..].try_into().unwrap();
            cache.insert(key.clone(), ip, 0, 0, Reported(0), field(7), 128, answer);
        }
        cache
    };
    let current = context(CONTEXT);
    let cache = restore(current, 120, 128);
    assert_eq!(cache.bytes(), 128);
    let hit = cache.lookup(&key, ip, None, 120).unwrap();
    assert_eq!(*hit.answer, [192, 0, 2, 1]);
    assert_eq!(hit.remaining_ttl, 40);
    for i in 0..6 {
        let mut changed = current;
        changed[i] += 1;
        assert!(restore(changed, 120, 128).is_empty());
    }
    assert!(restore(current, 99, 128).is_empty());
    assert!(restore(current, 160, 128).is_empty());
    assert!(restore(current, 120, 127).is_empty());
    println!("positive restart ttl=40 rejected_contexts=6 expiry=pass rollback=pass budget=pass");
}
