//! Reproducible profile for the current linear ECS scope selector.
//!
//! Each view owns an independent cache key. The benchmark varies the number
//! of views and the number of ECS scopes retained under each key so operators
//! can distinguish namespace cardinality from per-key selection cost.

use std::hint::black_box;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::num::NonZeroUsize;
use std::time::{Duration, Instant};
use tdns_cache::{CacheKey, CacheLimits, Namespace, ScopedCache, ecs_cache::UpstreamEcsScope};

const VIEW_COUNTS: [usize; 4] = [1, 4, 16, 64];
const SCOPE_COUNTS: [usize; 5] = [1, 2, 4, 16, 64];
const SAMPLES: usize = 7;
const ITERATIONS: usize = 500_000;

#[derive(Clone, Copy)]
enum Family {
    Ipv4,
    Ipv6,
}

impl Family {
    const ALL: [Self; 2] = [Self::Ipv4, Self::Ipv6];

    const fn label(self) -> &'static str {
        match self {
            Self::Ipv4 => "ipv4",
            Self::Ipv6 => "ipv6",
        }
    }

    const fn source_prefix(self) -> u8 {
        match self {
            Self::Ipv4 => 24,
            Self::Ipv6 => 64,
        }
    }

    fn subnet(self, index: usize) -> IpAddr {
        match self {
            Self::Ipv4 => {
                let base = u32::from(Ipv4Addr::new(100, 64, 0, 0));
                let address = base + (index as u32 * 256);
                IpAddr::V4(Ipv4Addr::from(address))
            }
            Self::Ipv6 => {
                let subnet = u16::try_from(index).expect("benchmark subnet index fits in u16");
                IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0x1000, subnet, 0, 0, 0, 0))
            }
        }
    }

    fn client_in(self, index: usize) -> IpAddr {
        match self {
            Self::Ipv4 => {
                let base = u32::from(Ipv4Addr::new(100, 64, 0, 0));
                IpAddr::V4(Ipv4Addr::from(base + (index as u32 * 256) + 31))
            }
            Self::Ipv6 => {
                let subnet = u16::try_from(index).expect("benchmark subnet index fits in u16");
                IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0x1000, subnet, 0, 0, 0, 1))
            }
        }
    }
}

fn key(view: usize) -> CacheKey<&'static str> {
    CacheKey {
        question: "answer.lab.example.com./A/IN",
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

fn cache(
    family: Family,
    views: usize,
    scopes: usize,
) -> (
    ScopedCache<&'static str, usize>,
    Vec<CacheKey<&'static str>>,
    Vec<IpAddr>,
) {
    let entries = views * scopes;
    let mut cache = ScopedCache::new(CacheLimits {
        entries: NonZeroUsize::new(entries + 1).unwrap(),
        bytes: NonZeroUsize::new(entries + 1).unwrap(),
    });
    let keys: Vec<_> = (0..views).map(key).collect();
    let mut clients = Vec::with_capacity(views);

    for (view, key) in keys.iter().enumerate() {
        for scope in 0..scopes {
            let index = view * scopes + scope;
            let address = family.subnet(index);
            assert!(cache.insert(
                key.clone(),
                address,
                family.source_prefix(),
                family.source_prefix(),
                UpstreamEcsScope::Reported(family.source_prefix()),
                u64::MAX,
                1,
                index,
            ));
            if scope == scopes - 1 {
                clients.push(family.client_in(index));
            }
        }
    }

    (cache, keys, clients)
}

fn measure(
    cache: &ScopedCache<&'static str, usize>,
    keys: &[CacheKey<&'static str>],
    clients: &[IpAddr],
    source_prefix: u8,
) -> (Duration, usize) {
    let start = Instant::now();
    let mut checksum = 0usize;
    for index in 0..ITERATIONS {
        let view = index % keys.len();
        let hit = cache
            .lookup(
                &keys[view],
                black_box(clients[view]),
                Some(source_prefix),
                0,
            )
            .expect("benchmark query must select its view's final ECS scope");
        checksum ^= *hit.answer;
    }
    (start.elapsed(), black_box(checksum))
}

fn main() {
    let args: Vec<_> = std::env::args().skip(1).collect();
    let reverse_families = match args.as_slice() {
        [] => false,
        [arg] if arg == "--reverse-families" => true,
        _ => {
            eprintln!("usage: ecs_lookup [--reverse-families]");
            std::process::exit(2);
        }
    };
    println!(
        "schema=2,tool=std::time::Instant,family,views,scopes_per_view,entries,iterations,samples,sample_ns_per_lookup,median_ns_per_lookup"
    );
    let families = if reverse_families {
        [Family::Ipv6, Family::Ipv4]
    } else {
        Family::ALL
    };
    for family in families {
        for views in VIEW_COUNTS {
            for scopes in SCOPE_COUNTS {
                let (cache, keys, clients) = cache(family, views, scopes);
                let expected_checksum = (0..ITERATIONS).fold(0usize, |checksum, index| {
                    checksum ^ (index % views * scopes + scopes - 1)
                });
                for _ in 0..2 {
                    let (_, checksum) = measure(&cache, &keys, &clients, family.source_prefix());
                    assert_eq!(checksum, expected_checksum);
                }
                let mut samples = Vec::with_capacity(SAMPLES);
                for _ in 0..SAMPLES {
                    let (elapsed, checksum) =
                        measure(&cache, &keys, &clients, family.source_prefix());
                    assert_eq!(checksum, expected_checksum);
                    samples.push(elapsed.as_nanos() as f64 / ITERATIONS as f64);
                }
                samples.sort_by(f64::total_cmp);
                let median = samples[SAMPLES / 2];
                println!(
                    "{}, {}, {}, {}, {}, {}, {}, {:.3}",
                    family.label(),
                    views,
                    scopes,
                    views * scopes,
                    ITERATIONS,
                    SAMPLES,
                    samples
                        .iter()
                        .map(|sample| format!("{sample:.3}"))
                        .collect::<Vec<_>>()
                        .join(";"),
                    median,
                );
            }
        }
    }
}
