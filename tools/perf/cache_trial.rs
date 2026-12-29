//! Development-only S05-ECS-001 and S05-CACHE-ADMISSION-001. No daemon input.
mod cache_recency;
mod cache_restart;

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

fn main() -> std::io::Result<()> {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    match args.as_slice() {
        [flag] if flag == "--recency" => {
            cache_recency::run();
            Ok(())
        }
        [path] => {
            for v6 in [false, true] {
                for n in [1, 8, 16, 32, 64] {
                    for reverse in [false, true] {
                        profile(v6, n, reverse);
                    }
                }
            }
            cache_restart::save(path.as_ref())
        }
        [path, mode] if mode == "restore" => cache_restart::replay(path.as_ref()),
        _ => Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "usage: cache-trial <new-snapshot> | <snapshot> restore | --recency",
        )),
    }
}
