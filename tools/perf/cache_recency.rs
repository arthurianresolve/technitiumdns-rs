//! Development trial of promotion by reinsertion on a plain, positive cache hit.
use super::{CONTEXT, CacheKey, CacheLimits, NonZeroUsize, Reported, ScopedCache};
use std::net::{IpAddr, Ipv4Addr};
use std::time::Instant;

const CAPACITY: usize = 64;
const ACCESSES: usize = 32_768;
const BYTES: usize = 128;

fn replay(trace: &[usize], promote: bool) -> (usize, usize, u128) {
    let limits = CacheLimits {
        entries: NonZeroUsize::new(CAPACITY).unwrap(),
        bytes: NonZeroUsize::new(CAPACITY * BYTES).unwrap(),
    };
    let mut cache = ScopedCache::new(limits);
    let ip = IpAddr::V4(Ipv4Addr::LOCALHOST);
    let expires_at = 60;
    let mut misses = 0;
    let mut writes = 0;
    let start = Instant::now();
    for &question in trace {
        let key = CacheKey {
            namespace: CONTEXT,
            question,
        };
        match cache.lookup(&key, ip, None, 1) {
            Some(hit) => {
                assert_eq!(
                    (*hit.answer, hit.remaining_ttl, hit.public_scope),
                    (question, 59, None)
                );
                if !promote {
                    continue;
                }
            }
            None => misses += 1,
        }
        // Keep the original deadline. This trial never refreshes TTL on a hit.
        assert!(cache.insert(key, ip, 0, 0, Reported(0), expires_at, BYTES, question));
        writes += 1;
    }
    let elapsed = start.elapsed().as_nanos();
    assert!(cache.len() <= CAPACITY);
    assert_eq!(cache.bytes(), cache.len() * BYTES);
    for &question in trace {
        let key = CacheKey {
            namespace: CONTEXT,
            question,
        };
        assert!(cache.lookup(&key, ip, None, expires_at).is_none());
    }
    (misses, writes, elapsed)
}

pub fn run() {
    for name in ["resident", "scan", "hot_scan"] {
        let trace: Vec<_> = (0..ACCESSES)
            .map(|i| match name {
                "resident" => i % 32,
                "scan" => i + 32,
                _ if i % 4 == 3 => i / 4 + 32,
                _ => (i - i / 4) % 32,
            })
            .collect();
        for pair in 0..4 {
            for promote in [pair % 2 == 1, pair % 2 == 0] {
                let (misses, writes, elapsed) = replay(&trace, promote);
                let policy = if promote { "promote" } else { "fifo" };
                println!("{name} {pair} {policy} {ACCESSES} {misses} {writes} {elapsed}");
            }
        }
    }
}
