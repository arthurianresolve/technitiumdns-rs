//! MI-039 restart experiment for two fixed, unsigned positive A answers.
//!
//! Only the synthetic trial reads this format. Its policy identity includes
//! every decision input of this fixture, even when generation numbers repeat.
//! An absolute save time ages TTLs across processes. Cache deadlines are then
//! relative to the new process's monotonic clock.

use std::fs::File;
use std::io::{self, Read, Write};
use std::path::Path;

use super::{CONTEXT, CacheKey, Namespace, ScopedCache, limits};
use tdns_cache::ecs_cache::UpstreamEcsScope;

type Cache = ScopedCache<&'static str, [u8; 4]>;
const QUESTIONS: [&str; 2] = ["fixture.example. IN A", "short.example. IN A"];
const VERSION: &[u8; 4] = b"PA02";
const CHARGE: usize = 128;
const HEADER: usize = VERSION.len() + 6 * 8 + 4 + 1;
const RECORD: usize = 1 + 4 + 4;
const SIZE: usize = HEADER + 8 + QUESTIONS.len() * RECORD;

#[derive(Clone, Copy)]
struct Policy {
    namespace: Namespace,
    upstream: [u8; 4],
    blocked: bool,
}

const POLICY: Policy = Policy {
    namespace: CONTEXT,
    upstream: [192, 0, 2, 53],
    blocked: false,
};

impl Policy {
    /// Compare the canonical fixture settings directly across restarts.
    fn header(self) -> Vec<u8> {
        let ns = self.namespace;
        let mut bytes = VERSION.to_vec();
        for field in [
            ns.policy_view,
            ns.route,
            ns.route_generation,
            ns.validation_policy,
            ns.validation_generation,
            ns.policy_generation,
        ] {
            bytes.extend(field.to_be_bytes());
        }
        bytes.extend(self.upstream);
        bytes.push(u8::from(self.blocked));
        bytes
    }
}

pub(super) fn save(path: &Path) -> io::Result<()> {
    let mut bytes = POLICY.header();
    bytes.extend(100_u64.to_be_bytes());
    for (id, ttl) in [(0, 60_u32), (1, 20)] {
        bytes.push(id);
        bytes.extend([192, 0, 2, id + 1]);
        bytes.extend(ttl.to_be_bytes());
    }
    let mut file = File::create_new(path)?;
    file.write_all(&bytes)?;
    file.sync_all()
}

/// Build an unpublished cache. Any malformed record discards the whole
/// candidate, while an expired record contributes neither an entry nor bytes.
fn restore(
    data: &[u8],
    enabled: Option<Policy>,
    wall: u64,
    monotonic: u64,
    budget: usize,
) -> Option<Cache> {
    let policy = enabled?;
    if budget == 0 || data.len() != SIZE || data[..HEADER] != policy.header() {
        return None;
    }
    let saved = u64::from_be_bytes(data[HEADER..HEADER + 8].try_into().ok()?);
    let elapsed = wall.checked_sub(saved)?;
    let mut cache = ScopedCache::new(limits(budget));
    for (id, row) in data[HEADER + 8..].chunks_exact(RECORD).enumerate() {
        let answer: [u8; 4] = row[1..5].try_into().ok()?;
        let ttl = u32::from_be_bytes(row[5..].try_into().ok()?);
        if usize::from(row[0]) != id
            || answer != [192, 0, 2, id as u8 + 1]
            || !(1..=[60, 20][id]).contains(&ttl)
        {
            return None;
        }
        let remaining = u64::from(ttl).saturating_sub(elapsed);
        if remaining == 0 {
            continue;
        }
        cache.insert(
            CacheKey {
                namespace: policy.namespace,
                question: QUESTIONS[id],
            },
            [192, 0, 2, 7].into(),
            0,
            0,
            UpstreamEcsScope::Absent,
            monotonic.checked_add(remaining)?,
            CHARGE,
            answer,
        );
    }
    Some(cache)
}

/// The second process must see one live entry at the short answer's deadline.
pub(super) fn replay(path: &Path) -> io::Result<()> {
    let mut data = Vec::new();
    File::open(path)?
        .take(SIZE as u64 + 1)
        .read_to_end(&mut data)?;
    let current = |wall, budget| restore(&data, Some(POLICY), wall, 7, budget);
    let at = |cache: &Cache, id: usize, now| {
        let key = CacheKey {
            namespace: CONTEXT,
            question: QUESTIONS[id],
        };
        cache
            .lookup(&key, [192, 0, 2, 7].into(), None, now)
            .map(|hit| (*hit.answer, hit.remaining_ttl))
    };
    let cache = current(120, 128).ok_or(io::ErrorKind::InvalidData)?;
    assert_eq!((cache.len(), cache.bytes()), (1, 128));
    assert_eq!(at(&cache, 0, 7), Some(([192, 0, 2, 1], 40)));
    assert_eq!(at(&cache, 0, 46), Some(([192, 0, 2, 1], 1)));
    assert_eq!(at(&cache, 0, 47), None);
    assert_eq!(at(&cache, 1, 7), None);
    let before = current(119, 256).unwrap();
    assert_eq!((before.len(), before.bytes()), (2, 256));
    assert_eq!(at(&before, 1, 7), Some(([192, 0, 2, 2], 1)));
    assert!(current(160, 128).unwrap().is_empty());
    assert!(current(120, 127).unwrap().is_empty());
    assert!(current(99, 128).is_none());
    assert!(restore(&data, Some(POLICY), 120, u64::MAX, 128).is_none());
    assert!(restore(&data, None, 120, 7, 128).is_none());

    let rejected = |policy| restore(&data, Some(policy), 120, 7, 128).is_none();
    for namespace in [
        Namespace {
            policy_view: 2,
            ..CONTEXT
        },
        Namespace {
            route: 3,
            ..CONTEXT
        },
        Namespace {
            route_generation: 4,
            ..CONTEXT
        },
        Namespace {
            validation_policy: 5,
            ..CONTEXT
        },
        Namespace {
            validation_generation: 6,
            ..CONTEXT
        },
        Namespace {
            policy_generation: 7,
            ..CONTEXT
        },
    ] {
        assert!(rejected(Policy {
            namespace,
            ..POLICY
        }));
    }
    assert!(rejected(Policy {
        upstream: [192, 0, 2, 54],
        ..POLICY
    }));
    assert!(rejected(Policy {
        blocked: true,
        ..POLICY
    }));

    // A bad second row must not publish the already parsed first answer.
    let invalid = |bytes: &[u8]| restore(bytes, Some(POLICY), 119, 7, 256).is_none();
    assert!(invalid(&data[..SIZE - 1]));
    for index in [0, SIZE - RECORD, SIZE - RECORD + 1, SIZE - 4] {
        let mut damaged = data.clone();
        damaged[index] ^= 1;
        assert!(invalid(&damaged));
    }
    data.push(0);
    assert!(invalid(&data));
    println!(
        "positive restart ttl=40 expired=1 rejected_contexts=6 rejected_policies=2 disabled=pass rollback=pass overflow=pass budget=pass malformed=6"
    );
    Ok(())
}
