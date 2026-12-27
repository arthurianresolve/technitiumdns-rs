//! S05-CACHE-ADMISSION-001. Check the visit budget independently of timing.

use super::*;
use std::net::Ipv4Addr;

const CLIENT: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);
const LIMIT: u64 = SIEVE_SKIP_LIMIT as u64;
type Cache = ScopedCache<&'static str, u64>;

fn admit(cache: &mut Cache, view: u64, charge: usize) {
    assert!(cache.insert(
        key(view),
        CLIENT,
        0,
        0,
        UpstreamEcsScope::Absent,
        120,
        charge,
        view
    ));
}

fn full(size: u64, marked: u64) -> Cache {
    let capacity = NonZeroUsize::new(size as usize).unwrap();
    let mut cache = Cache::with_sieve(CacheLimits {
        entries: capacity,
        bytes: capacity,
    });
    for view in 1..=size {
        admit(&mut cache, view, 1);
        if view <= marked {
            assert_eq!(
                *cache.lookup(&key(view), CLIENT, None, 1).unwrap().answer,
                view
            );
        }
    }
    cache
}

fn marked(cache: &Cache) -> Vec<u128> {
    cache
        .oldest
        .iter()
        .filter_map(|(&sequence, (_, visited))| visited.load(Ordering::Relaxed).then_some(sequence))
        .collect()
}

fn check_indexes(cache: &mut Cache, count: usize, bytes: usize) {
    assert_eq!((cache.len(), cache.bytes()), (count, bytes));
    assert_eq!(cache.entries.len(), count);
    assert_eq!(cache.fresh_deadlines.len(), count);
    assert_eq!(cache.stale_deadlines.len(), count);
    assert_eq!(cache.oldest.len(), count);
    for (&seq, (scope, _)) in &cache.oldest {
        let entry = &cache.entries[&scope.key][0];
        assert_eq!(seq, entry.value.sequence);
        assert_eq!(
            cache.fresh_deadlines[&(entry.expires_at, seq)].key,
            scope.key
        );
        assert_eq!(
            cache.stale_deadlines[&(entry.value.stale_until, seq)].key,
            scope.key
        );
    }
    cache.purge_expired(120);
    assert_eq!((cache.len(), cache.bytes()), (0, 0));
    assert!(
        cache.oldest.is_empty()
            && cache.fresh_deadlines.is_empty()
            && cache.stale_deadlines.is_empty()
    );
}

#[test]
fn all_visited_stops_at_one_lap_or_the_per_admission_limit() {
    for size in [1, LIMIT - 1, LIMIT, LIMIT + 1] {
        let mut cache = full(size, size);
        admit(&mut cache, size + 1, 1);
        assert!(!cache.entries.contains_key(&key(1)));
        assert_eq!(
            marked(&cache),
            (u128::from(LIMIT + 1)..=u128::from(size)).collect::<Vec<_>>()
        );
        let next = if size == 1 {
            0
        } else if size <= LIMIT {
            2
        } else {
            LIMIT + 1
        };
        assert_eq!(cache.sieve_hand, Some(next.into()));
        check_indexes(&mut cache, size as usize, size as usize);
    }
}

#[test]
fn prefer_cold_cursor_then_cold_tail_and_resume_at_skipped_hot_run() {
    let size = LIMIT + 3;
    for (hot, victim, next) in [(LIMIT, LIMIT + 1, LIMIT + 2), (LIMIT + 2, size, LIMIT + 1)] {
        let mut cache = full(size, hot);
        admit(&mut cache, size + 1, 1);
        assert!(!cache.entries.contains_key(&key(victim)));
        assert_eq!(cache.sieve_hand, Some(next.into()));
        admit(&mut cache, size + 2, 1);
        assert!(cache.entries.contains_key(&key(1)));
        assert!(marked(&cache).is_empty());
        assert!(
            !cache
                .entries
                .contains_key(&key(if hot == LIMIT { next } else { size + 1 }))
        );
        check_indexes(&mut cache, size as usize, size as usize);
    }
}

#[test]
fn wrapping_past_a_visited_tail_does_not_make_it_a_cold_arrival() {
    let size = LIMIT + 3;
    let mut cache = full(size, size);
    cache.sieve_hand = Some((size - 1).into());
    admit(&mut cache, size + 1, 1);
    assert!(!cache.entries.contains_key(&key(size - 1)));
    assert!(cache.entries.contains_key(&key(size)));
    assert_eq!(cache.sieve_hand, Some((LIMIT - 1).into()));
    assert_eq!(marked(&cache).len(), 3);
    check_indexes(&mut cache, size as usize, size as usize);
}

#[test]
fn byte_pressure_shares_one_budget_and_oversize_keeps_all_marks() {
    let size = LIMIT as usize + 8;
    let mut cache = full(size as u64, size as u64);
    assert!(!cache.insert(
        key(1),
        CLIENT,
        0,
        0,
        UpstreamEcsScope::Absent,
        120,
        size + 1,
        1
    ));
    assert_eq!(marked(&cache).len(), size);
    assert_eq!(cache.sieve_hand, Some(0));
    admit(&mut cache, 0, 8);
    assert_eq!(marked(&cache).len(), 8);
    for view in 1..=8 {
        assert!(!cache.entries.contains_key(&key(view)));
    }
    assert_eq!(cache.sieve_hand, Some((LIMIT + 1).into()));
    check_indexes(&mut cache, size - 7, size);
}

#[test]
fn a_cold_victim_does_not_restart_the_budget_for_the_next_victim() {
    let size = LIMIT + 4;
    let mut cache = full(size, LIMIT - 1);
    for view in (LIMIT + 1)..=size {
        assert!(cache.lookup(&key(view), CLIENT, None, 1).is_some());
    }
    admit(&mut cache, 0, 2);
    assert!(!cache.entries.contains_key(&key(LIMIT)));
    assert!(!cache.entries.contains_key(&key(LIMIT + 1)));
    assert_eq!(cache.sieve_hand, Some((LIMIT + 2).into()));
    assert_eq!(marked(&cache).len(), 3);
    check_indexes(&mut cache, size as usize - 1, size as usize);
}

#[test]
fn replacing_or_reclaiming_the_cursor_skips_the_gap_and_wraps_before_insertion() {
    let mut cache = full(4, 0);
    admit(&mut cache, 5, 1);
    assert_eq!(cache.sieve_hand, Some(2));
    admit(&mut cache, 2, 1);
    admit(&mut cache, 6, 1);
    assert!(!cache.entries.contains_key(&key(3)));
    assert_eq!(cache.sieve_hand, Some(4));
    assert!(cache.insert_with_stale(key(4), CLIENT, 0, 0, UpstreamEcsScope::Absent, 2, 12, 1, 4));
    assert!(cache.lookup_stale(&key(4), CLIENT, None, 2).is_some());
    assert!(marked(&cache).is_empty());
    cache.reclaim_stale_for_admission(2, 1);
    assert!(!cache.entries.contains_key(&key(4)));
    admit(&mut cache, 7, 1);
    for view in [5, 2, 6] {
        assert!(cache.lookup(&key(view), CLIENT, None, 3).is_some());
    }
    admit(&mut cache, 8, 1);
    assert!(!cache.entries.contains_key(&key(7)));
    assert_eq!(cache.sieve_hand, Some(0));
    admit(&mut cache, 9, 1);
    assert!(!cache.entries.contains_key(&key(5)));
    check_indexes(&mut cache, 4, 4);
}
