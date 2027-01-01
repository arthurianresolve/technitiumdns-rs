#[path = "tests/background.rs"]
mod background;
#[path = "tests/native_admission.rs"]
mod native_admission;
#[path = "tests/retry.rs"]
mod retry;

use super::super::reply::Diagnostic;
use super::*;
use crate::Setup;
use hickory_resolver::proto::{
    op::{Message, OpCode, Query, ResponseCode},
    rr::{
        Name, RData, Record, RecordType,
        rdata::{A, CNAME, SOA},
    },
};
use serde_json::json;
use tdns_cache::ecs_cache::UpstreamEcsScope;
use tokio::{net::UdpSocket, task::yield_now, time::timeout};

fn key(name: &str) -> Key {
    Key {
        route: 0,
        generation: 0,
        query: Query::query(Name::from_ascii(name).unwrap(), RecordType::A),
        unchecked: false,
        need_signatures: true,
        ecs: None,
        client_source: None,
    }
}

fn ecs_key(source: &str) -> Key {
    let mut key = key("scoped.example.");
    key.ecs = Some(source.parse().unwrap());
    key.client_source = key.ecs.map(|network| network.prefix_len());
    key
}

fn scoped_answer(key: &Key, address: [u8; 4], scope: u8, age: u64) -> Arc<Answer> {
    let mut message = Message::response(0, OpCode::Query);
    message.add_query(key.query.clone());
    message.add_answer(Record::from_rdata(
        key.query.name().clone(),
        60,
        RData::A(A(address.into())),
    ));
    let mut answer = Answer::new(key, message, false).unwrap();
    answer.ecs_scope = Some(UpstreamEcsScope::Reported(scope));
    answer.received = Instant::now() - Duration::from_secs(age);
    Arc::new(answer)
}

fn zero_scoped_answer(key: &Key, scope: u8, cname: bool) -> Arc<Answer> {
    let mut message = Message::response(0, OpCode::Query);
    message.add_query(key.query.clone());
    if cname {
        let target = Name::from_ascii("target.example.").unwrap();
        message.add_answer(Record::from_rdata(
            key.query.name().clone(),
            0,
            RData::CNAME(CNAME(target.clone())),
        ));
        message.add_answer(Record::from_rdata(
            target,
            0,
            RData::A(A([192, 0, 2, 24].into())),
        ));
    } else {
        message.add_answer(Record::from_rdata(
            key.query.name().clone(),
            0,
            RData::A(A([192, 0, 2, 3].into())),
        ));
    }
    let mut answer = Answer::new(key, message, false).unwrap();
    answer.ecs_scope = Some(UpstreamEcsScope::Reported(scope));
    assert_eq!(answer.ttl, 0);
    assert!(answer.positive());
    Arc::new(answer)
}

#[test]
fn s05_failure_001_late_plain_reply_preserves_fresh_signature_capable_cache() {
    let limits = Limits {
        entries: 1,
        ..Limits::default()
    };
    let complete = key("late-plain.example.");
    let mut plain = complete.clone();
    plain.need_signatures = false;
    let response = |key: &Key, address: [u8; 4], signatures_requested| {
        let mut message = Message::response(0, OpCode::Query);
        message.add_query(key.query.clone());
        message.add_answer(Record::from_rdata(
            key.query.name().clone(),
            60,
            RData::A(A(address.into())),
        ));
        let mut answer = Answer::new(key, message, false).unwrap();
        answer.signatures_requested = signatures_requested;
        Arc::new(answer)
    };
    let mut state = State::default();
    state.publish(
        &complete,
        &Ok(response(&complete, [192, 0, 2, 1], true)),
        limits,
    );
    state.publish(&plain, &Ok(response(&plain, [192, 0, 2, 2], false)), limits);
    assert_eq!(
        state.selected_key(&complete, None, limits, true),
        Some(complete.clone())
    );
    assert_eq!(
        state.selected_key(&plain, None, limits, true),
        Some(complete.clone())
    );
    assert!(!state.cache.contains_key(&plain));
    assert_eq!(state.cache.len(), 1);
    assert_eq!(state.order.len(), 1);
    assert_eq!(state.bytes, state.cache[&complete].charge);
}

#[test]
fn s05_stale_002_positive_zero_ttl_scope_invalidates_only_overlapping_covering_entries() {
    let limits = Limits {
        stale_secs: 120,
        ..Limits::default()
    };
    let broad = ecs_key("198.51.0.0/16");
    let narrow = ecs_key("198.51.100.0/24");
    let disjoint = ecs_key("198.51.101.0/24");
    // The /17 entry reports /24 and is usable only for a /17-source query.
    let exact_source = ecs_key("198.51.0.0/17");
    for cname in [false, true] {
        let mut state = State::default();
        state.publish(
            &broad,
            &Ok(scoped_answer(&broad, [192, 0, 2, 16], 16, 61)),
            limits,
        );
        state.publish(
            &disjoint,
            &Ok(scoped_answer(&disjoint, [192, 0, 2, 101], 24, 0)),
            limits,
        );
        state.publish(
            &exact_source,
            &Ok(scoped_answer(&exact_source, [192, 0, 2, 17], 24, 0)),
            limits,
        );
        state.publish(&narrow, &Ok(zero_scoped_answer(&narrow, 24, cname)), limits);
        assert!(
            !state.cache.contains_key(&broad),
            "old broad fallback survived cname={cname}"
        );
        assert!(!state.cache.contains_key(&narrow));
        assert!(state.cache.contains_key(&disjoint));
        assert!(state.cache.contains_key(&exact_source));
        assert_eq!(
            state.selected_key(
                &narrow,
                Some("198.51.100.77".parse().unwrap()),
                limits,
                false
            ),
            None
        );
        assert_eq!(
            state.selected_key(
                &disjoint,
                Some("198.51.101.77".parse().unwrap()),
                limits,
                true
            ),
            Some(disjoint.clone())
        );
        assert_eq!(
            state.bytes,
            state.cache[&disjoint].charge + state.cache[&exact_source].charge
        );
        assert_eq!(state.order.len(), 2);
    }

    let mut state = State::default();
    let outside = ecs_key("203.0.113.0/24");
    state.publish(
        &narrow,
        &Ok(scoped_answer(&narrow, [192, 0, 2, 1], 24, 0)),
        limits,
    );
    state.publish(
        &outside,
        &Ok(scoped_answer(&outside, [192, 0, 2, 101], 24, 0)),
        limits,
    );
    state.publish(&broad, &Ok(zero_scoped_answer(&broad, 16, false)), limits);
    assert!(!state.cache.contains_key(&narrow));
    assert!(state.cache.contains_key(&outside));

    let mut state = State::default();
    state.publish(
        &broad,
        &Ok(scoped_answer(&broad, [192, 0, 2, 16], 16, 0)),
        limits,
    );
    let mut empty = Message::response(0, OpCode::Query);
    empty.add_query(narrow.query.clone());
    let mut empty = Answer::new(&narrow, empty, false).unwrap();
    empty.ecs_scope = Some(UpstreamEcsScope::Reported(24));
    assert!(!empty.positive());
    state.publish(&narrow, &Ok(Arc::new(empty)), limits);
    state.publish(
        &exact_source,
        &Ok(zero_scoped_answer(&exact_source, 24, false)),
        limits,
    );
    assert!(state.cache.contains_key(&broad));

    let mut diagnostic = zero_scoped_answer(&narrow, 24, false);
    Arc::get_mut(&mut diagnostic).unwrap().diagnostic = Some(Diagnostic::Answer(2));
    state.publish(&narrow, &Ok(diagnostic), limits);
    assert!(state.cache.contains_key(&broad));

    let mut state = State::default();
    state.publish(
        &broad,
        &Ok(scoped_answer(&broad, [192, 0, 2, 16], 16, 0)),
        limits,
    );
    state.publish(
        &narrow,
        &Ok(scoped_answer(&narrow, [192, 0, 2, 24], 24, 0)),
        limits,
    );
    assert!(state.cache.contains_key(&broad));
    assert_eq!(
        state.selected_key(
            &narrow,
            Some("198.51.100.77".parse().unwrap()),
            limits,
            true,
        ),
        Some(narrow),
    );
}

#[test]
fn s05_stale_002_zero_ttl_denial_invalidates_overlapping_stale_scope() {
    let limits = Limits {
        stale_secs: 120,
        ..Limits::default()
    };
    let broad = ecs_key("198.51.0.0/16");
    let narrow = ecs_key("198.51.100.0/24");
    let disjoint = ecs_key("198.51.101.0/24");
    let exact_source = ecs_key("198.51.0.0/17");
    for (rcode, cname, broad_age) in [
        (ResponseCode::NXDomain, false, 61),
        (ResponseCode::NoError, false, 61),
        (ResponseCode::NXDomain, true, 61),
        (ResponseCode::NXDomain, false, 0),
        (ResponseCode::NoError, false, 0),
        (ResponseCode::NXDomain, true, 0),
    ] {
        let mut state = State::default();
        state.publish(
            &broad,
            &Ok(scoped_answer(&broad, [192, 0, 2, 16], 16, broad_age)),
            limits,
        );
        state.publish(
            &disjoint,
            &Ok(scoped_answer(&disjoint, [192, 0, 2, 101], 24, 0)),
            limits,
        );
        state.publish(
            &exact_source,
            &Ok(scoped_answer(&exact_source, [192, 0, 2, 17], 24, 0)),
            limits,
        );
        assert_eq!(
            state.selected_key(
                &narrow,
                Some("198.51.100.77".parse().unwrap()),
                limits,
                false,
            ),
            Some(broad.clone())
        );

        let mut no_soa = Message::response(0, OpCode::Query);
        no_soa.add_query(narrow.query.clone());
        let mut no_soa = Answer::new(&narrow, no_soa, false).unwrap();
        no_soa.ecs_scope = Some(UpstreamEcsScope::Reported(24));
        assert_eq!(no_soa.ttl, 0);
        state.publish(&narrow, &Ok(Arc::new(no_soa)), limits);
        assert!(state.cache.contains_key(&broad));

        let mut reply = Message::response(0, OpCode::Query);
        reply.metadata.response_code = rcode;
        reply.add_query(narrow.query.clone());
        let target = Name::from_ascii("target.example.").unwrap();
        if cname {
            reply.add_answer(Record::from_rdata(
                narrow.query.name().clone(),
                60,
                RData::CNAME(CNAME(target.clone())),
            ));
        }
        let zone = Name::from_ascii("example.").unwrap();
        reply.add_authority(Record::from_rdata(
            zone.clone(),
            60,
            RData::SOA(SOA::new(zone.clone(), zone, 1, 60, 60, 60, 0)),
        ));
        let terminal = cname.then(|| Query::query(target, RecordType::A));
        let mut denial =
            Answer::new_with_terminal(&narrow, reply, false, terminal.as_ref()).unwrap();
        denial.ecs_scope = Some(UpstreamEcsScope::Reported(24));
        assert_eq!(denial.ttl, 0);
        assert!(!denial.positive());
        state.publish(&narrow, &Ok(Arc::new(denial)), limits);

        assert!(!state.cache.contains_key(&broad), "{rcode:?} cname={cname}");
        assert!(!state.cache.contains_key(&narrow));
        assert!(state.cache.contains_key(&disjoint));
        assert!(state.cache.contains_key(&exact_source));
        assert_eq!(
            state.selected_key(
                &narrow,
                Some("198.51.100.77".parse().unwrap()),
                limits,
                false,
            ),
            None,
        );
    }
}

#[tokio::test]
async fn s05_stale_002_cd_checked_shortcut_prefers_fresh_broad_over_stale_narrow() {
    let limits = Limits {
        stale_secs: 120,
        ..Limits::default()
    };
    let pool = Pool::new(Vec::new(), limits);
    let broad = ecs_key("198.51.0.0/16");
    let narrow = ecs_key("198.51.100.0/24");
    let mut broad_answer = scoped_answer(&broad, [192, 0, 2, 16], 16, 0);
    Arc::get_mut(&mut broad_answer).unwrap().validating = true;
    let mut narrow_answer = scoped_answer(&narrow, [192, 0, 2, 24], 24, 61);
    let narrow_mut = Arc::get_mut(&mut narrow_answer).unwrap();
    narrow_mut.validating = true;
    narrow_mut.stale_allowed = true;
    {
        let mut state = pool.state.lock().unwrap();
        state.publish(&broad, &Ok(broad_answer.clone()), limits);
        state.publish(&narrow, &Ok(narrow_answer), limits);
        state.cache.get_mut(&narrow).unwrap().retry =
            Some(Instant::now() + Duration::from_secs(10));
    }
    let mut cd = narrow;
    cd.unchecked = true;
    let hit = pool
        .lookup_with_address(
            cd,
            Some("198.51.100.77".parse().unwrap()),
            Instant::now() + Duration::from_secs(1),
        )
        .await
        .unwrap();
    assert!(Arc::ptr_eq(&hit.answer, &broad_answer));
    assert_eq!(hit.stale_ttl, None);
}

#[test]
fn s05_ecs_001_native_cache_selects_longest_live_scope_in_both_arrival_orders() {
    let limits = Limits {
        stale_secs: 120,
        ..Limits::default()
    };
    let broad = ecs_key("198.51.0.0/16");
    let narrow = ecs_key("198.51.100.0/24");
    let upper = ecs_key("198.51.101.0/24");
    for reverse in [false, true] {
        let mut state = State::default();
        let entries = [
            (&broad, scoped_answer(&broad, [192, 0, 2, 1], 16, 0)),
            (&narrow, scoped_answer(&narrow, [192, 0, 2, 2], 24, 0)),
        ];
        for (key, answer) in if reverse {
            entries.into_iter().rev().collect::<Vec<_>>()
        } else {
            entries.into_iter().collect::<Vec<_>>()
        } {
            state.publish(key, &Ok(answer), limits);
        }
        assert_eq!(
            state.selected_key(
                &narrow,
                Some("198.51.100.77".parse().unwrap()),
                limits,
                true
            ),
            Some(narrow.clone())
        );
        assert_eq!(
            state.selected_key(&upper, Some("198.51.101.77".parse().unwrap()), limits, true),
            Some(broad.clone())
        );
        let mut other_view = narrow.clone();
        other_view.route = 1;
        assert_eq!(
            state.selected_key(
                &other_view,
                Some("198.51.100.77".parse().unwrap()),
                limits,
                true
            ),
            None
        );
    }
}

#[test]
fn s05_ecs_001_native_exact_source_fallback_and_stale_window() {
    let limits = Limits {
        stale_secs: 120,
        ..Limits::default()
    };
    let short = ecs_key("198.51.0.0/16");
    let narrow = ecs_key("198.51.100.0/24");
    let mut state = State::default();
    // Upstream scope /24 is longer than source /16, which is below the
    // configured maximum /24. It is an exact-source fallback only.
    state.publish(
        &short,
        &Ok(scoped_answer(&short, [192, 0, 2, 1], 24, 0)),
        limits,
    );
    assert_eq!(
        state.selected_key(&short, Some("198.51.100.77".parse().unwrap()), limits, true),
        Some(short.clone())
    );
    assert_eq!(
        state.selected_key(
            &narrow,
            Some("198.51.100.77".parse().unwrap()),
            limits,
            true
        ),
        None
    );

    // A fresh covering answer outranks that exact-source entry. Once the
    // narrow answer expires, only an eligible stale lookup can find it.
    state.publish(
        &narrow,
        &Ok(scoped_answer(&narrow, [192, 0, 2, 2], 24, 61)),
        limits,
    );
    assert_eq!(
        state.selected_key(&short, Some("198.51.100.77".parse().unwrap()), limits, true),
        Some(short.clone())
    );
    assert_eq!(
        state.selected_key(
            &narrow,
            Some("198.51.100.77".parse().unwrap()),
            limits,
            true
        ),
        None
    );
    assert_eq!(
        state.selected_key(
            &narrow,
            Some("198.51.100.77".parse().unwrap()),
            limits,
            false
        ),
        Some(narrow.clone())
    );
    state.remember_failure(&short, Failure::Upstream, limits);
    assert_eq!(
        state.failure(&short, Instant::now()),
        Some(Failure::Upstream)
    );
    assert_eq!(state.failure(&narrow, Instant::now()), None);
}

#[tokio::test]
async fn s05_ecs_001_native_failure_does_not_hide_later_fresh_broad_scope() {
    let limits = Limits::default();
    let pool = Pool::new(Vec::new(), limits);
    let broad = ecs_key("198.51.100.0/24");
    let failed = ecs_key("203.0.113.0/24");
    {
        let mut state = pool.state.lock().unwrap();
        state.remember_failure(&failed, Failure::Upstream, limits);
        let mut answer = scoped_answer(&broad, [192, 0, 2, 1], 0, 0);
        Arc::get_mut(&mut answer).unwrap().ecs_scope = Some(UpstreamEcsScope::Absent);
        state.publish(&broad, &Ok(answer), limits);
    }
    let hit = pool
        .lookup_with_address(
            failed.clone(),
            Some("203.0.113.77".parse().unwrap()),
            Instant::now() + Duration::from_secs(1),
        )
        .await
        .unwrap();
    assert!(hit.cached);
    assert!(hit.stale_ttl.is_none());

    // A DNSSEC bogus result cannot be replaced by an unrelated broad entry.
    pool.state
        .lock()
        .unwrap()
        .remember_failure(&failed, Failure::Bogus, limits);
    assert!(matches!(
        pool.lookup_with_address(
            failed,
            Some("203.0.113.77".parse().unwrap()),
            Instant::now() + Duration::from_secs(1),
        )
        .await,
        Err(Failure::Bogus)
    ));
}

#[tokio::test]
async fn s05_ecs_001_native_failed_refresh_keeps_eligible_broad_stale() {
    let limits = Limits {
        stale_secs: 120,
        ..Limits::default()
    };
    let pool = Pool::new(Vec::new(), limits);
    let broad = ecs_key("198.51.100.0/24");
    let failed = ecs_key("203.0.113.0/24");
    {
        let mut state = pool.state.lock().unwrap();
        let mut answer = scoped_answer(&broad, [192, 0, 2, 1], 0, 61);
        Arc::get_mut(&mut answer).unwrap().ecs_scope = Some(UpstreamEcsScope::Absent);
        state.publish(&broad, &Ok(answer), limits);
        // A refresh under the other prefix has no exact cached entry, so it
        // stores a prefix-local failure instead of retry state on the broad entry.
        state.publish(&failed, &Err(Failure::Upstream), limits);
    }
    let hit = pool
        .lookup_with_address(
            failed,
            Some("203.0.113.77".parse().unwrap()),
            Instant::now() + Duration::from_secs(1),
        )
        .await
        .unwrap();
    assert!(hit.cached);
    assert!(hit.stale_ttl.is_some());
}

#[test]
fn s05_ecs_001_native_scope_index_is_bounded_and_eviction_cleans_it() {
    let limits = Limits {
        entries: 128,
        max_ecs_v4: 32,
        ..Limits::default()
    };
    let mut state = State::default();
    for host in 1..=65 {
        let source = format!("198.51.100.{host}/32");
        let key = ecs_key(&source);
        state.publish(
            &key,
            &Ok(scoped_answer(&key, [192, 0, 2, host], 32, 0)),
            limits,
        );
    }
    let base = State::base(&ecs_key("198.51.100.1/32"));
    assert_eq!(state.scoped[&base].len(), 64);
    assert_eq!(state.cache.len(), 64);
    assert_eq!(state.order.len(), 64);
    assert!(!state.cache.contains_key(&ecs_key("198.51.100.65/32")));

    for cached in state.cache.values_mut() {
        cached.answer = {
            let key = ecs_key("198.51.100.1/32");
            scoped_answer(&key, [192, 0, 2, 1], 32, 61)
        };
    }
    let new = ecs_key("198.51.100.66/32");
    state.publish(
        &new,
        &Ok(scoped_answer(&new, [192, 0, 2, 66], 32, 0)),
        limits,
    );
    assert_eq!(state.scoped[&base].len(), 1);
    assert_eq!(state.cache.len(), 1);
    assert_eq!(state.order.len(), 1);
    assert!(state.cache.contains_key(&new));

    let small = Limits {
        entries: 2,
        max_ecs_v4: 32,
        ..Limits::default()
    };
    let mut state = State::default();
    for host in 1..=3 {
        let key = ecs_key(&format!("198.51.100.{host}/32"));
        state.publish(
            &key,
            &Ok(scoped_answer(&key, [192, 0, 2, host], 32, 0)),
            small,
        );
    }
    assert_eq!(state.cache.len(), 2);
    assert_eq!(state.order.len(), 2);
    assert_eq!(state.scoped[&base].len(), 2);
    assert!(!state.cache.contains_key(&ecs_key("198.51.100.1/32")));
    assert_eq!(
        state.bytes,
        state
            .cache
            .values()
            .map(|entry| entry.charge)
            .sum::<usize>()
    );
}

#[test]
fn s05_ecs_001_batch_expiry_preserves_live_scope_order_and_accounting() {
    let limits = Limits {
        entries: 128,
        max_ecs_v4: 32,
        stale_secs: 0,
        ..Limits::default()
    };
    let mut state = State::default();
    let mut live = Vec::new();
    for octet in 0..64 {
        let key = ecs_key(&format!("198.51.100.{octet}/32"));
        let age = if octet % 2 == 0 { 61 } else { 0 };
        let answer = scoped_answer(&key, [192, 0, 2, octet], 32, age);
        state.publish(&key, &Ok(answer), limits);
        if age == 0 {
            live.push(key);
        }
    }
    let base = State::base(&live[0]);
    assert_eq!(state.scoped[&base].len(), 64);
    state.prune_expired_scope(&base, limits);
    state.prune_expired_scope(&base, limits);
    assert_eq!(state.cache_expiry_reclaims, 32);
    assert_eq!(state.cache.len(), live.len());
    assert!(state.scoped[&base].iter().map(|e| &e.value).eq(&live));
    assert!(state.order.values().map(|(key, _)| key).eq(&live));
    assert_eq!(
        state.bytes,
        live.iter().map(|k| state.cache[k].charge).sum::<usize>()
    );
    state.remove_overlapping_covering(&base, "198.51.100.0/24".parse().unwrap());
    assert!(state.scoped.is_empty() && state.order.is_empty() && state.cache.is_empty());
    assert_eq!(state.bytes, 0);
    assert_eq!(state.cache_expiry_reclaims, 32);
}

#[tokio::test]
async fn s05_ecs_001_native_lookup_reclaims_expired_scoped_entries() {
    let limits = Limits {
        stale_secs: 120,
        max_ecs_v4: 32,
        ..Limits::default()
    };
    let pool = Pool::new(Vec::new(), limits);
    let narrow = ecs_key("198.51.100.8/32");
    let client = ecs_key("198.51.100.77/32");
    let broad = ecs_key("198.51.0.0/16");
    let mut expired = scoped_answer(&narrow, [192, 0, 2, 24], 24, 181);
    Arc::get_mut(&mut expired).unwrap().stale_allowed = true;
    let fresh = scoped_answer(&broad, [192, 0, 2, 16], 16, 0);
    {
        let mut state = pool.state.lock().unwrap();
        state.publish(&narrow, &Ok(expired), limits);
        state.publish(&broad, &Ok(fresh.clone()), limits);
        assert_eq!(state.cache.len(), 2);
        assert_eq!(state.scoped[&State::base(&narrow)].len(), 2);
    }

    let hit = pool
        .lookup_with_address(
            client,
            Some("198.51.100.77".parse().unwrap()),
            Instant::now() + Duration::from_secs(1),
        )
        .await
        .unwrap();
    assert!(Arc::ptr_eq(&hit.answer, &fresh));
    let remaining = {
        let state = pool.state.lock().unwrap();
        let base = State::base(&narrow);
        (
            state.cache.contains_key(&narrow),
            state.cache.len(),
            state.scoped[&base]
                .iter()
                .map(|entry| entry.value.clone())
                .collect::<Vec<_>>(),
            state.order.len(),
            state.bytes,
            state
                .cache
                .values()
                .map(|entry| entry.charge)
                .sum::<usize>(),
        )
    };
    assert!(!remaining.0);
    assert_eq!(remaining.1, 1);
    assert_eq!(remaining.2, [broad]);
    assert_eq!(remaining.3, 1);
    assert_eq!(remaining.4, remaining.5);
}

#[tokio::test]
async fn s05_ecs_001_native_unscoped_lookup_reclaims_expired_scoped_entries() {
    let limits = Limits {
        stale_secs: 120,
        max_ecs_v4: 32,
        ..Limits::default()
    };
    let pool = Pool::new(Vec::new(), limits);
    let narrow = ecs_key("198.51.100.8/32");
    let unscoped = key("scoped.example.");
    let mut expired = scoped_answer(&narrow, [192, 0, 2, 24], 24, 181);
    Arc::get_mut(&mut expired).unwrap().stale_allowed = true;
    let fresh = scoped_answer(&unscoped, [192, 0, 2, 99], 0, 0);
    {
        let mut state = pool.state.lock().unwrap();
        state.publish(&narrow, &Ok(expired), limits);
        state.publish(&unscoped, &Ok(fresh.clone()), limits);
        assert_eq!(state.cache.len(), 2);
    }

    let hit = pool
        .lookup_with_address(
            unscoped.clone(),
            None,
            Instant::now() + Duration::from_secs(1),
        )
        .await
        .unwrap();
    assert!(Arc::ptr_eq(&hit.answer, &fresh));
    let expired_remains = pool.state.lock().unwrap().cache.contains_key(&narrow);
    assert!(!expired_remains);
}

#[test]
fn stale_refresh_retry_is_independent_of_cold_failure_interval() {
    let cached_key = key("retry.example.");
    let mut message = Message::response(0, OpCode::Query);
    message.add_query(cached_key.query.clone());
    message.add_answer(Record::from_rdata(
        cached_key.query.name().clone(),
        60,
        RData::A(A([192, 0, 2, 1].into())),
    ));
    for secs in [10, 15, 300] {
        let limits = Limits {
            failure_secs: 1,
            stale_retry_secs: secs,
            ..Limits::default()
        };
        let mut state = State::default();
        let answer = Arc::new(Answer::new(&cached_key, message.clone(), false).unwrap());
        state.publish(&cached_key, &Ok(answer), limits);
        let before = Instant::now();
        state.publish(&cached_key, &Err(Failure::Upstream), limits);
        let retry = state.cache[&cached_key].retry.unwrap();
        assert!(retry >= before + Duration::from_secs(u64::from(secs)));
        assert!(retry <= Instant::now() + Duration::from_secs(u64::from(secs)));

        let cold = key("cold.example.");
        let before = Instant::now();
        state.publish(&cold, &Err(Failure::Upstream), limits);
        let expiry = state.failures[&cold].expires_at;
        assert!(expiry >= before + Duration::from_secs(1));
        assert!(expiry <= Instant::now() + Duration::from_secs(1));
    }
}

#[test]
fn s05_failure_001_failed_refresh_after_stale_expiry_caches_the_failure() {
    let limits = Limits {
        stale_secs: 1,
        failure_secs: 2,
        ..Limits::default()
    };
    let key = ecs_key("192.0.2.0/24");
    let mut state = State::default();
    // At publication the 60-second answer is already outside its stale window.
    state.publish(
        &key,
        &Ok(scoped_answer(&key, [192, 0, 2, 1], 24, 62)),
        limits,
    );
    state.publish(&key, &Err(Failure::PeerTimeout), limits);

    assert_eq!(
        state.failure(&key, Instant::now()),
        Some(Failure::PeerTimeout)
    );
    assert!(state.cache.is_empty());
    assert!(state.order.is_empty());
    assert!(state.scoped.is_empty());
    assert_eq!(state.bytes, 0);
}

#[tokio::test]
async fn s05_stale_002_plain_client_refresh_sets_retry_on_complete_cache_entry() {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let config = json!({"views":[{"clients":"127.0.0.1/32","default":{
        "mode":"udp","address":socket.local_addr().unwrap(),"validate":false}}],
        "limits":{"stale_secs":120,"stale_wait_ms":600,
                  "failure_secs":1,"stale_retry_secs":15}});
    let pool = Arc::new(
        Setup::read(config.to_string().as_bytes())
            .unwrap()
            .service
            .pool,
    );
    let complete = key("retry.example.");
    let mut plain = complete.clone();
    plain.need_signatures = false;
    let old = scoped_answer(&complete, [192, 0, 2, 1], 0, 61);
    pool.state
        .lock()
        .unwrap()
        .publish(&complete, &Ok(old.clone()), pool.limits);
    let request = {
        let pool = pool.clone();
        let plain = plain.clone();
        tokio::spawn(async move {
            pool.lookup(plain, Instant::now() + Duration::from_secs(2))
                .await
        })
    };
    let (query, peer) = held(&socket).await;
    assert!(query.edns.as_ref().unwrap().flags().dnssec_ok);
    let mut failure = Message::response(query.metadata.id, OpCode::Query);
    failure.add_queries(query.queries);
    failure.metadata.response_code = ResponseCode::ServFail;
    socket
        .send_to(&failure.to_vec().unwrap(), peer)
        .await
        .unwrap();
    let first = request.await.unwrap().unwrap();
    assert_eq!(first.stale_ttl, Some(15));
    assert!(Arc::ptr_eq(&first.answer, &old));
    for query in [&plain, &complete] {
        let warm = pool
            .lookup(query.clone(), Instant::now() + Duration::from_secs(1))
            .await
            .unwrap();
        assert_eq!(warm.stale_ttl, Some(15));
        assert!(Arc::ptr_eq(&warm.answer, &first.answer));
    }
    assert!(socket.try_recv_from(&mut [0; 512]).is_err());
    let state = pool.state.lock().unwrap();
    assert!(state.cache[&complete].retry.is_some());
    assert!(!state.cache.contains_key(&plain));
    assert!(!state.failures.contains_key(&plain));
}

#[tokio::test]
async fn s05_stale_002_bogus_plain_refresh_preserves_checked_stale_entry() {
    let limits = Limits {
        stale_secs: 120,
        stale_retry_secs: 15,
        ..Limits::default()
    };
    let pool = Pool::new(Vec::new(), limits);
    let complete = key("bogus-retry.example.");
    let mut plain = complete.clone();
    plain.need_signatures = false;
    let mut old = scoped_answer(&complete, [192, 0, 2, 1], 0, 61);
    let old_mut = Arc::get_mut(&mut old).unwrap();
    old_mut.validating = true;
    old_mut.stale_allowed = true;
    pool.state
        .lock()
        .unwrap()
        .publish(&complete, &Ok(old.clone()), limits);

    let (sender, mut receiver) = tokio::sync::watch::channel(None);
    Owner {
        key: plain.clone(),
        state: pool.state.clone(),
        sender: Some(sender),
        counters: pool.counters.clone(),
        kind: WorkKind::Refresh,
        limits,
        persistence: None,
    }
    .finish(Err(Failure::Bogus));

    assert!(matches!(
        receiver.borrow_and_update().as_ref(),
        Some(Err(Failure::Upstream))
    ));
    let hit = pool
        .lookup(plain, Instant::now() + Duration::from_secs(1))
        .await
        .unwrap();
    assert!(Arc::ptr_eq(&hit.answer, &old));
    assert_eq!(hit.stale_ttl, Some(15));
}

#[tokio::test]
async fn s05_stale_002_diagnostic_plain_refresh_preserves_checked_stale_entry() {
    let limits = Limits {
        stale_secs: 120,
        stale_retry_secs: 15,
        ..Limits::default()
    };
    let pool = Pool::new(Vec::new(), limits);
    let complete = key("diagnostic-retry.example.");
    let mut plain = complete.clone();
    plain.need_signatures = false;
    let mut old = scoped_answer(&complete, [192, 0, 2, 1], 0, 61);
    let old_mut = Arc::get_mut(&mut old).unwrap();
    old_mut.validating = true;
    old_mut.stale_allowed = true;
    pool.state
        .lock()
        .unwrap()
        .publish(&complete, &Ok(old.clone()), limits);
    let mut diagnostic = scoped_answer(&plain, [192, 0, 2, 2], 0, 0);
    Arc::get_mut(&mut diagnostic).unwrap().diagnostic = Some(Diagnostic::Answer(24));

    let (sender, mut receiver) = tokio::sync::watch::channel(None);
    Owner {
        key: plain.clone(),
        state: pool.state.clone(),
        sender: Some(sender),
        counters: pool.counters.clone(),
        kind: WorkKind::Refresh,
        limits,
        persistence: None,
    }
    .finish(Ok(diagnostic));

    assert!(matches!(
        receiver.borrow_and_update().as_ref(),
        Some(Err(Failure::Upstream))
    ));
    let hit = pool
        .lookup(plain, Instant::now() + Duration::from_secs(1))
        .await
        .unwrap();
    assert!(Arc::ptr_eq(&hit.answer, &old));
    assert_eq!(hit.stale_ttl, Some(15));
}

#[tokio::test]
async fn s05_stale_002_bogus_refresh_without_stale_entry_remains_bogus() {
    let limits = Limits::default();
    let pool = Pool::new(Vec::new(), limits);
    let request = key("cold-bogus.example.");
    let (sender, mut receiver) = tokio::sync::watch::channel(None);
    Owner {
        key: request.clone(),
        state: pool.state.clone(),
        sender: Some(sender),
        counters: pool.counters.clone(),
        kind: WorkKind::Refresh,
        limits,
        persistence: None,
    }
    .finish(Err(Failure::Bogus));

    assert!(matches!(
        receiver.borrow_and_update().as_ref(),
        Some(Err(Failure::Bogus))
    ));
    let mut state = pool.state.lock().unwrap();
    assert_eq!(
        state.failure(&request, Instant::now()),
        Some(Failure::Bogus)
    );
}

#[test]
fn s05_stale_002_failed_prefetch_preserves_fresh_plain_entry_priority() {
    let limits = Limits {
        stale_secs: 120,
        ..Limits::default()
    };
    let complete = key("retry.example.");
    let mut plain = complete.clone();
    plain.need_signatures = false;
    let mut state = State::default();
    state.publish(
        &complete,
        &Ok(scoped_answer(&complete, [192, 0, 2, 1], 0, 61)),
        limits,
    );
    let mut fresh = scoped_answer(&plain, [192, 0, 2, 2], 0, 0);
    Arc::get_mut(&mut fresh).unwrap().signatures_requested = false;
    state.publish(&plain, &Ok(fresh), limits);
    assert_eq!(
        state.selected_key(&plain, None, limits, true),
        Some(plain.clone())
    );
    state.publish(&plain, &Err(Failure::Upstream), limits);
    assert!(state.cache[&plain].retry.is_some());
    assert!(state.cache[&complete].retry.is_none());
}

fn test_pool(socket: &UdpSocket, queue: usize, waiters: usize, worker_ms: u64) -> Arc<Pool> {
    let conf = json!({"views":[{"clients":"127.0.0.1/32","default":{
        "address":socket.local_addr().unwrap(),"mode":"udp","validate":false}}],
        "limits":{"workers":1,"queue":queue,"waiters":waiters,"worker_ms":worker_ms,"entries":1}});
    Arc::new(
        Setup::read(conf.to_string().as_bytes())
            .unwrap()
            .service
            .pool,
    )
}

fn ask(pool: &Arc<Pool>, name: &str) -> tokio::task::JoinHandle<Result<Hit, Failure>> {
    let key = key(name);
    let pool = pool.clone();
    tokio::spawn(async move {
        pool.lookup(key, Instant::now() + Duration::from_secs(2))
            .await
    })
}

async fn held(socket: &UdpSocket) -> (Message, std::net::SocketAddr) {
    let mut buffer = [0; 2048];
    let (n, peer) = timeout(Duration::from_secs(2), socket.recv_from(&mut buffer))
        .await
        .unwrap()
        .unwrap();
    (Message::from_vec(&buffer[..n]).unwrap(), peer)
}

async fn release(socket: &UdpSocket, request: (Message, std::net::SocketAddr)) {
    let (msg, peer) = request;
    let q = &msg.queries[0];
    let mut reply = Message::response(msg.metadata.id, OpCode::Query);
    reply.metadata.recursion_desired = true;
    reply.metadata.recursion_available = true;
    reply.add_query(q.clone());
    reply.add_answer(Record::from_rdata(
        q.name().clone(),
        60,
        RData::A(A([192, 0, 2, 1].into())),
    ));
    socket
        .send_to(&reply.to_vec().unwrap(), peer)
        .await
        .unwrap();
}

async fn wait_for(pool: &Pool, workers: usize, waiters: usize) {
    timeout(Duration::from_secs(2), async {
        while pool.state.lock().unwrap().flights.len() != workers
            || pool.limits.waiters - pool.waiters.available_permits() != waiters
        {
            yield_now().await
        }
    })
    .await
    .unwrap()
}

#[tokio::test]
async fn s01_resource_001_native_monitor_reports_limits_cache_charge_and_failure_expiry() {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let pool = test_pool(&socket, 3, 2, 4000);
    let monitor = pool.resource_monitor(Arc::default());
    let cached = key("cached.resource.example.");
    let failed = key("failed.resource.example.");
    {
        let mut state = pool.state.lock().unwrap();
        state.publish(
            &cached,
            &Ok(scoped_answer(&cached, [192, 0, 2, 1], 0, 0)),
            pool.limits,
        );
        state.remember_failure(&failed, Failure::Upstream, pool.limits);
    }
    let prefetch = pool.prefetch.clone().try_acquire_owned().unwrap();
    let refresh = pool.refresh.clone().try_acquire_owned().unwrap();
    let background = pool.background.clone().try_acquire_owned().unwrap();
    let worker = pool.workers.clone().try_acquire_owned().unwrap();

    let snapshot = monitor.snapshot();
    assert_eq!(
        (
            snapshot.worker_limit,
            snapshot.workers_in_use,
            snapshot.foreground_queue_allowance,
            snapshot.worker_acquisition_waiters,
            snapshot.flights,
        ),
        (1, 1, 3, 0, Some(0))
    );
    assert_eq!((snapshot.waiter_limit, snapshot.waiters_in_use), (2, 0));
    assert_eq!(
        (snapshot.background_limit, snapshot.background_in_use),
        (1, 1)
    );
    assert_eq!((snapshot.prefetch_limit, snapshot.prefetch_in_use), (1, 1));
    assert_eq!((snapshot.refresh_limit, snapshot.refresh_in_use), (1, 1));
    assert_eq!(snapshot.cache_entries, Some(1));
    assert!(snapshot.cache_reserved_bytes.is_some_and(|bytes| bytes > 0));
    assert_eq!(snapshot.cache_expiry_reclaims, Some(0));
    assert_eq!(snapshot.cache_fifo_evictions, Some(0));
    assert_eq!(snapshot.failure_entry_limit, 1);
    assert_eq!(snapshot.failure_entries, Some(1));
    assert_eq!(snapshot.failure_expiry_records, Some(1));
    assert_eq!(snapshot.failure_ttl_seconds, 10);
    assert_eq!(snapshot.failure_byte_limit, MAX_FAILURE_CACHE_BYTES);
    assert!(
        snapshot
            .failure_reserved_bytes
            .is_some_and(|bytes| bytes > 0)
    );
    assert_eq!(snapshot.failure_fifo_evictions, Some(0));
    assert!(!snapshot.quiescent());

    let mut report = Vec::new();
    snapshot.write(&mut report).unwrap();
    let report = String::from_utf8(report).unwrap();
    assert!(report.contains("failure_expiry_records=1"));
    assert!(report.contains("cache_expiry_reclaims=0 cache_fifo_evictions=0"));
    assert!(report.contains(&format!(
        "failure_byte_limit={MAX_FAILURE_CACHE_BYTES} failure_reserved_bytes="
    )));
    assert!(report.contains("failure_fifo_evictions=0"));
    assert!(report.contains(
        "foreground_queue_allowance=3 foreground_flight_limit=4 worker_acquisition_waiters=0"
    ));
    assert!(report.contains("validation_reuse_routes=0 validation_reuse_entry_limit=0 validation_reuse_byte_limit=0 validation_reuse_entries=0 validation_reuse_reserved_bytes=0"));
    // The unsigned UDP route retains its normal and plain EDNS fallback resolvers.
    assert_eq!(snapshot.hickory_resolver_instances, Some(2), "{report}");
    assert!(
        report.contains("ordinary_resolver_instances=2"),
        "unexpected ordinary resolver sample: {report}"
    );
    assert!(report.contains("managed_connection_limit=256"));
    assert!(report.contains("managed_upstreams_registered=0"));
    assert!(report.contains("other_upstream_connections=unavailable"));
    drop((prefetch, refresh, background, worker));
    assert!(monitor.snapshot().quiescent());
}

#[tokio::test]
async fn s01_resource_001_native_busy_collection_is_unavailable_without_blocking() {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let pool = test_pool(&socket, 0, 2, 4000);
    let monitor = pool.resource_monitor(Arc::default());
    let state = pool.state.lock().unwrap();
    let (send, receive) = std::sync::mpsc::channel();
    let sampler = std::thread::spawn(move || send.send(monitor.snapshot()).unwrap());
    let sampled = receive.recv_timeout(Duration::from_millis(100));
    drop(state);
    sampler.join().unwrap();
    let snapshot = sampled.expect("resource sampling blocked on the resolver state lock");
    assert_eq!(snapshot.flights, None);
    assert_eq!(snapshot.worker_acquisition_waiters, 0);
    assert_eq!(snapshot.cache_entries, None);
    assert_eq!(snapshot.cache_reserved_bytes, None);
    assert_eq!(snapshot.cache_expiry_reclaims, None);
    assert_eq!(snapshot.cache_fifo_evictions, None);
    assert_eq!(snapshot.cache_plain_signature_misses, None);
    assert_eq!(snapshot.cache_plain_ttl_misses, None);
    let mut report = Vec::new();
    snapshot.write(&mut report).unwrap();
    assert!(
        String::from_utf8(report).unwrap().contains(
            "cache_plain_signature_misses=unavailable cache_plain_ttl_misses=unavailable"
        )
    );
    assert_eq!(snapshot.failure_entries, None);
    assert_eq!(snapshot.failure_expiry_records, None);
    assert_eq!(snapshot.failure_reserved_bytes, None);
    assert_eq!(snapshot.failure_fifo_evictions, None);
    assert!(!snapshot.quiescent());
}

#[tokio::test]
async fn s01_resource_001_native_monitor_counts_foreground_queue_waiters() {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let pool = test_pool(&socket, 1, 2, 4000);
    let monitor = pool.resource_monitor(Arc::default());
    let first = ask(&pool, "first.resource.example.");
    let first_request = held(&socket).await;
    let second = ask(&pool, "second.resource.example.");
    timeout(Duration::from_secs(2), async {
        while monitor.snapshot().worker_acquisition_waiters != 1 {
            yield_now().await;
        }
    })
    .await
    .unwrap();

    let snapshot = monitor.snapshot();
    assert_eq!(snapshot.workers_in_use, 1);
    assert_eq!(snapshot.foreground_queue_allowance, 1);
    assert_eq!(snapshot.foreground_flight_limit, 2);
    assert_eq!(snapshot.worker_acquisition_waiters, 1);
    assert_eq!(snapshot.flights, Some(2));
    assert!(!snapshot.quiescent());

    release(&socket, first_request).await;
    assert!(first.await.unwrap().is_ok());
    let second_request = held(&socket).await;
    assert_eq!(
        second_request.0.queries[0],
        key("second.resource.example.").query
    );
    let snapshot = monitor.snapshot();
    assert_eq!(snapshot.workers_in_use, 1);
    assert_eq!(snapshot.worker_acquisition_waiters, 0);
    release(&socket, second_request).await;
    assert!(second.await.unwrap().is_ok());
    wait_for(&pool, 0, 0).await;
    assert!(monitor.snapshot().quiescent());
}

#[tokio::test]
async fn cancelled_waiter_releases_only_its_slot_and_failed_reservations_leave_no_orphan() {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let pool = test_pool(&socket, 0, 2, 4000);
    let monitor = pool.resource_monitor(Arc::default());
    assert!(monitor.snapshot().quiescent());
    let first = ask(&pool, "a.example.");
    let request = held(&socket).await;
    let joined = ask(&pool, "a.example.");
    wait_for(&pool, 1, 2).await;
    let active = monitor.snapshot();
    assert_eq!(
        (active.flights, active.workers_in_use, active.waiters_in_use),
        (Some(1), 1, 2)
    );
    assert!(!active.quiescent());
    assert!(matches!(
        ask(&pool, "a.example.").await.unwrap(),
        Err(Failure::Busy)
    ));
    joined.abort();
    assert!(joined.await.is_err());
    wait_for(&pool, 1, 1).await;
    assert!(matches!(
        ask(&pool, "b.example.").await.unwrap(),
        Err(Failure::Busy)
    ));
    first.abort();
    assert!(first.await.is_err());
    wait_for(&pool, 1, 0).await;
    let abandoned = monitor.snapshot();
    assert_eq!(
        (
            abandoned.flights,
            abandoned.workers_in_use,
            abandoned.waiters_in_use
        ),
        (Some(1), 1, 0)
    );
    release(&socket, request).await;
    wait_for(&pool, 0, 0).await;
    assert!(monitor.snapshot().quiescent());
    assert!(ask(&pool, "a.example.").await.unwrap().is_ok());
    let retry = ask(&pool, "b.example.");
    let request = held(&socket).await;
    assert_eq!(request.0.queries[0], key("b.example.").query);
    release(&socket, request).await;
    assert!(retry.await.unwrap().is_ok());
    wait_for(&pool, 0, 0).await;
    let recovered = monitor.snapshot();
    assert!(recovered.quiescent());
    assert_eq!(recovered.cache_entries, Some(1));
    let state = pool.state.lock().unwrap();
    assert_eq!(state.cache.len(), 1);
    assert_eq!(state.order.len(), 1);
    assert!(!state.cache.contains_key(&key("a.example.")));
    assert_eq!(state.bytes, state.cache[&key("b.example.")].charge);
    assert_eq!(recovered.cache_reserved_bytes, Some(state.bytes));
}

#[test]
fn s01_resource_001_native_busy_or_poisoned_state_never_blocks_reporting() {
    let pool = Pool::new(Vec::new(), Limits::default());
    let monitor = pool.resource_monitor(Arc::default());
    drop(pool);
    let held = monitor.state.lock().unwrap();
    let busy = monitor.snapshot();
    assert_eq!(busy.flights, None);
    assert_eq!(busy.cache_entries, None);
    assert_eq!(busy.cache_reserved_bytes, None);
    assert_eq!(busy.failure_entries, None);
    assert_eq!(busy.failure_expiry_records, None);
    assert_eq!(busy.workers_in_use, 0);
    assert_eq!(busy.worker_acquisition_waiters, 0);
    assert!(busy.managed_connections.quiescent());
    assert!(!busy.quiescent());
    drop(held);
    let available = monitor.snapshot();
    assert_eq!(available.flights, Some(0));
    assert_eq!(available.cache_entries, Some(0));
    assert_eq!(available.cache_reserved_bytes, Some(0));
    assert_eq!(available.failure_entries, Some(0));
    assert_eq!(available.failure_expiry_records, Some(0));
    assert!(available.quiescent());
    let poisoned = std::panic::catch_unwind(|| {
        let _held = monitor.state.lock().unwrap();
        panic!("synthetic native state poison");
    });
    assert!(poisoned.is_err());
    let unavailable = monitor.snapshot();
    assert_eq!(unavailable.flights, None);
    assert!(!unavailable.quiescent());
}

#[tokio::test]
async fn q046_pool_drop_aborts_flights_after_state_poison() {
    let pool = Pool::new(Vec::new(), Limits::default());
    let state = Arc::clone(&pool.state);
    let task = tokio::spawn(std::future::pending::<()>());
    let (_sender, result) = tokio::sync::watch::channel(None);
    pool.state.lock().unwrap().flights.insert(
        key("poisoned-drop.example."),
        Flight {
            result,
            task: task.abort_handle(),
        },
    );

    let poisoned = std::thread::spawn(move || {
        let _state = state.lock().unwrap();
        panic!("synthetic flight-registry poison");
    })
    .join();
    assert!(poisoned.is_err());
    assert!(pool.state.is_poisoned());

    drop(pool);
    assert!(task.await.is_err());
}

#[test]
fn cache_byte_budget_includes_parsed_answer_and_key_storage() {
    let make_answer = |key: &Key, records: u8| {
        let mut message = Message::response(0, OpCode::Query);
        message.add_query(key.query.clone());
        for last in 1..=records {
            message.add_answer(Record::from_rdata(
                key.query.name().clone(),
                60,
                RData::A(A([192, 0, 2, last].into())),
            ));
        }
        Arc::new(Answer::new(key, message, false).unwrap())
    };
    let first = key("first.example.");
    let second = key("second.example.");
    let a = make_answer(&first, 1);
    let b = make_answer(&second, 1);
    let budget = State::charge(&first, &a).max(State::charge(&second, &b));
    assert!(
        a.bytes + b.bytes < budget,
        "wire-only accounting would retain both"
    );
    let limits = Limits {
        entries: 2,
        cache_bytes: budget,
        ..Limits::default()
    };
    let mut state = State::default();
    state.publish(&first, &Ok(a), limits);
    state.publish(&second, &Ok(b.clone()), limits);
    assert!(!state.cache.contains_key(&first));
    assert!(state.cache.contains_key(&second));
    assert_eq!(state.bytes, state.cache[&second].charge);
    assert!(state.bytes <= limits.cache_bytes);

    let third = key("third.example.");
    let c = make_answer(&third, 20);
    assert!(State::charge(&third, &c) > budget);
    state.publish(&third, &Ok(c), limits);
    assert!(!state.cache.contains_key(&third));
    assert!(state.cache.contains_key(&second));
}

#[test]
fn s05_cache_admission_002_uncacheable_success_invalidates_prior_answer() {
    let cached_key = key("retained.example.");
    let make_answer = |ttl: u32, records: u8| {
        let mut message = Message::response(0, OpCode::Query);
        message.add_query(cached_key.query.clone());
        for last in 1..=records {
            message.add_answer(Record::from_rdata(
                cached_key.query.name().clone(),
                ttl,
                RData::A(A([192, 0, 2, last].into())),
            ));
        }
        Arc::new(Answer::new(&cached_key, message, false).unwrap())
    };
    let retained = make_answer(60, 1);
    let limits = Limits {
        entries: 1,
        cache_bytes: State::charge(&cached_key, &retained),
        ..Limits::default()
    };
    let mut state = State::default();
    state.publish(&cached_key, &Ok(Arc::clone(&retained)), limits);
    assert!(Arc::ptr_eq(&state.cache[&cached_key].answer, &retained));

    let oversized = make_answer(60, 20);
    assert!(State::charge(&cached_key, &oversized) > limits.cache_bytes);
    state.publish(&cached_key, &Ok(oversized), limits);
    assert!(!state.cache.contains_key(&cached_key));
    assert!(state.order.is_empty());
    assert_eq!(state.bytes, 0);

    state.publish(&cached_key, &Ok(Arc::clone(&retained)), limits);
    state.publish(&cached_key, &Ok(make_answer(0, 1)), limits);
    assert!(!state.cache.contains_key(&cached_key));
    assert!(state.order.is_empty());
    assert_eq!(state.bytes, 0);
}

#[tokio::test]
async fn a_full_queue_allows_joining_but_rejects_an_independent_miss() {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let pool = test_pool(&socket, 1, 4, 4000);
    let a = ask(&pool, "held.example.");
    let held_a = held(&socket).await;
    let b = ask(&pool, "queued.example.");
    let c = ask(&pool, "queued.example.");
    wait_for(&pool, 2, 3).await;
    assert_eq!(pool.workers.available_permits(), 0);
    assert!(matches!(
        ask(&pool, "extra.example.").await.unwrap(),
        Err(Failure::Busy)
    ));
    release(&socket, held_a).await;
    assert!(a.await.unwrap().is_ok());
    release(&socket, held(&socket).await).await;
    assert!(b.await.unwrap().is_ok());
    assert!(c.await.unwrap().is_ok());
    wait_for(&pool, 0, 0).await;
    assert_eq!(pool.workers.available_permits(), 1);
}

#[tokio::test]
async fn peer_timeout_releases_capacity_and_a_late_answer_cannot_repopulate_the_cache() {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let pool = test_pool(&socket, 0, 1, 250);
    let a = ask(&pool, "expired.example.");
    let old = held(&socket).await;
    assert!(matches!(a.await.unwrap(), Err(Failure::PeerTimeout)));
    wait_for(&pool, 0, 0).await;
    release(&socket, old).await;
    assert!(matches!(
        ask(&pool, "expired.example.").await.unwrap(),
        Err(Failure::PeerTimeout)
    ));
    assert!(socket.try_recv_from(&mut [0; 512]).is_err());
    pool.state
        .lock()
        .unwrap()
        .failures
        .get_mut(&key("expired.example."))
        .unwrap()
        .expires_at = Instant::now();
    let b = ask(&pool, "expired.example.");
    release(&socket, held(&socket).await).await;
    assert!(b.await.unwrap().is_ok());
    wait_for(&pool, 0, 0).await;
    assert!(pool.state.lock().unwrap().failures.is_empty());
}

#[tokio::test]
async fn queued_worker_deadline_expires_without_a_peer_request() {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let pool = test_pool(&socket, 0, 1, 250);
    let held_permit = pool.workers.acquire().await.unwrap();
    let queued = ask(&pool, "queued-expiry.example.");
    assert!(matches!(queued.await.unwrap(), Err(Failure::Upstream)));
    assert!(
        timeout(Duration::from_millis(50), held(&socket))
            .await
            .is_err()
    );
    drop(held_permit);
    wait_for(&pool, 0, 0).await;

    let recovered = ask(&pool, "other.example.");
    release(&socket, held(&socket).await).await;
    assert!(recovered.await.unwrap().is_ok());
}

#[tokio::test]
async fn cold_failure_suppresses_repeat_peer_work_without_poisoning_another_name() {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let pool = test_pool(&socket, 0, 1, 250);
    let failed = ask(&pool, "failed.example.");
    let old = held(&socket).await;
    assert!(matches!(failed.await.unwrap(), Err(Failure::PeerTimeout)));
    wait_for(&pool, 0, 0).await;

    assert!(matches!(
        ask(&pool, "failed.example.").await.unwrap(),
        Err(Failure::PeerTimeout)
    ));
    assert!(
        timeout(Duration::from_millis(50), held(&socket))
            .await
            .is_err()
    );

    let other = ask(&pool, "other.example.");
    let request = held(&socket).await;
    assert_eq!(request.0.queries, [key("other.example.").query]);
    release(&socket, request).await;
    assert!(other.await.unwrap().is_ok());
    release(&socket, old).await;
}

#[test]
fn failure_cache_is_bounded_and_separates_checking_modes() {
    let mut state = State::default();
    let limits = Limits {
        entries: 2,
        ..Limits::default()
    };
    let checked = key("first.example.");
    let mut unchecked = checked.clone();
    unchecked.unchecked = true;
    state.publish(&checked, &Err(Failure::Bogus), limits);
    assert_eq!(
        state.failure(&checked, Instant::now()),
        Some(Failure::Bogus)
    );
    assert_eq!(state.failure(&unchecked, Instant::now()), None);

    let second = key("second.example.");
    let third = key("third.example.");
    state.publish(&second, &Err(Failure::Upstream), limits);
    state.publish(&third, &Err(Failure::Upstream), limits);
    assert_eq!(state.failures.len(), 2);
    assert_eq!(state.failure_order.len(), 2);
    assert_eq!(state.failure(&checked, Instant::now()), None);
    assert_eq!(
        state.failure(&second, Instant::now()),
        Some(Failure::Upstream)
    );
    assert_eq!(
        state.failure(&third, Instant::now()),
        Some(Failure::Upstream)
    );

    state.failures.get_mut(&second).unwrap().expires_at = Instant::now();
    assert_eq!(state.failure(&second, Instant::now()), None);
    assert_eq!(state.failure_order.len(), 1);

    let mut byte_state = State::default();
    let first = key("first.example.");
    let second = key("second.example.");
    let byte_limit = State::failure_charge(&second);
    let byte_limited = Limits {
        entries: 8,
        cache_bytes: byte_limit,
        ..Limits::default()
    };
    byte_state.remember_failure(&first, Failure::Upstream, byte_limited);
    byte_state.remember_failure(&second, Failure::Bogus, byte_limited);
    assert_eq!(byte_state.failure(&first, Instant::now()), None);
    assert_eq!(
        byte_state.failure(&second, Instant::now()),
        Some(Failure::Bogus)
    );
    assert_eq!(byte_state.failure_bytes, byte_limit);
    assert_eq!(byte_state.failure_fifo_evictions, 1);

    byte_state.remember_failure(&second, Failure::PeerTimeout, byte_limited);
    assert_eq!(byte_state.failure_bytes, byte_limit);
    assert_eq!(byte_state.failure_fifo_evictions, 1);
    assert_eq!(
        byte_state.failure(&second, Instant::now()),
        Some(Failure::PeerTimeout)
    );
    byte_state.failures.get_mut(&second).unwrap().expires_at = Instant::now();
    assert_eq!(byte_state.failure(&second, Instant::now()), None);
    assert_eq!(byte_state.failure_bytes, 0);
}

#[test]
fn rejects_empty_or_ambiguous_routes_and_invalid_limits() {
    let view = json!({"clients":"127.0.0.1/32","default":{"mode":"udp","address":"127.0.0.1:53","validate":false}});
    for invalid in [
        json!({"views":[]}),
        json!({"views":[view,view]}),
        json!({"views":[view],"limits":{"client_ms":30001}}),
        json!({"views":[view],"limits":{"workers":0}}),
        json!({"views":[view],"limits":{"waiters":0}}),
        json!({"views":[view],"limits":{"entries":0}}),
        json!({"views":[view],"limits":{"failure_secs":0}}),
        json!({"views":[view],"limits":{"failure_secs":301}}),
        json!({"views":[view],"limits":{"stale_retry_secs":9}}),
        json!({"views":[view],"limits":{"stale_retry_secs":301}}),
        json!({"views":[view],"limits":{"stale_retry_secs":900}}),
        json!({"views":[view],"limits":{"unknown":true}}),
        json!({"views":[{"clients":"127.0.0.1/32","default":{"mode":"tls","address":"127.0.0.1:853","validate":true}}]}),
    ] {
        assert!(Setup::read(invalid.to_string().as_bytes()).is_err());
    }
    let upper_bound = json!({"views":[view],"limits":{"client_ms":30000,"failure_secs":1,"stale_retry_secs":300}});
    assert!(Setup::read(upper_bound.to_string().as_bytes()).is_ok());
}

#[tokio::test]
async fn local_answers_bypass_a_saturated_service_and_other_views_cannot_join() {
    use tdns_engine::{Dispatcher, Lookup};
    use tdns_transport::{ClientRequest, Ingress, Transport};
    use tdns_wire::datagram::Datagram;

    struct Local;

    impl Lookup for Local {
        async fn lookup(&self, query: &Datagram, _: Ingress) -> Option<Datagram> {
            let msg = Message::from_vec(&query.encode_public().ok()?).ok()?;
            let q = msg.queries.first()?;
            if q != &key("local.example.").query {
                return None;
            }
            let mut answer = Message::response(msg.metadata.id, OpCode::Query);
            answer.add_query(q.clone());
            answer.add_answer(Record::from_rdata(
                q.name().clone(),
                60,
                RData::A(A([192, 0, 2, 42].into())),
            ));
            Datagram::decode(&answer.to_vec().ok()?).ok()
        }
    }

    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let target = json!({"address":socket.local_addr().unwrap(),"mode":"udp","validate":false});
    let config = json!({
        "views":[{"clients":"127.0.0.1/32","default":target},
                 {"clients":"127.0.0.2/32","default":target}],
        "limits":{"workers":1,"queue":0,"waiters":2}
    });
    let setup = Setup::read(config.to_string().as_bytes()).unwrap();
    let state = setup.service.pool.state.clone();
    let dispatcher = Arc::new(Dispatcher::new(Local, setup.service, |_| true, 1232).unwrap());
    let ask = |ip, name: &str| {
        let engine = dispatcher.clone();
        let ingress = Ingress {
            peer: ([127, 0, 0, ip], 53001).into(),
            proxy_peer: None,
            listener: ([127, 0, 0, 1], 53).into(),
            transport: Transport::Udp,
            deadline: Instant::now() + Duration::from_secs(2),
        };
        let mut query = Message::query();
        query.metadata.recursion_desired = true;
        query.add_query(key(name).query);
        let request = ClientRequest::new(ingress, query.to_vec().unwrap());
        tokio::spawn(async move { engine.dispatch(request).await })
    };
    let first = ask(1, "held.example.");
    let request = held(&socket).await;
    assert!(ask(2, "held.example.").await.unwrap().is_none());
    let bytes = ask(1, "local.example.").await.unwrap().unwrap();
    let local = Message::from_vec(&bytes).unwrap();
    assert_eq!(local.answers[0].data, RData::A(A([192, 0, 2, 42].into())));
    assert_eq!(state.lock().unwrap().flights.len(), 1);
    assert!(socket.try_recv_from(&mut [0; 512]).is_err());
    release(&socket, request).await;
    assert!(first.await.unwrap().is_some());
    assert!(state.lock().unwrap().flights.is_empty());
    let retry = ask(2, "held.example.");
    release(&socket, held(&socket).await).await;
    assert!(retry.await.unwrap().is_some());
    assert!(state.lock().unwrap().flights.is_empty());
}

#[test]
#[cfg(not(feature = "fixture-roots"))]
fn ordinary_build_rejects_fixture_trust_configuration() {
    let config = json!({"views":[{"clients":"127.0.0.1/32","default":{
        "mode":"udp","address":"127.0.0.1:53","validate":true,"fixture_key":vec![1u8;32]
    }}]});
    assert!(Setup::read(config.to_string().as_bytes()).is_err());
}

#[test]
fn s05_ecs_001_stale_002_covered_failure_is_local_to_request_prefix() {
    let limits = Limits {
        stale_secs: 120,
        failure_secs: 1,
        stale_retry_secs: 15,
        ..Limits::default()
    };
    for (a, b, c, prefix) in [
        ("198.51.100.0/24", "198.51.101.0/24", "198.51.102.0/24", 16),
        ("2001:db8:1::/56", "2001:db8:2::/56", "2001:db8:3::/56", 32),
    ] {
        let (a, b, c) = (ecs_key(a), ecs_key(b), ecs_key(c));
        for scope in [
            UpstreamEcsScope::Absent,
            UpstreamEcsScope::Reported(0),
            UpstreamEcsScope::Reported(prefix),
        ] {
            let mut state = State::default();
            let mut old = scoped_answer(&a, [192, 0, 2, 1], 0, 61);
            Arc::get_mut(&mut old).unwrap().ecs_scope = Some(scope);
            state.publish(&a, &Ok(old), limits);
            for key in [&a, &b, &c] {
                let selected = state.selected_key(key, None, limits, false);
                assert_eq!(selected.as_ref(), Some(&a));
                assert!(state.selected_key(key, None, limits, true).is_none());
            }
            let mut other = b.clone();
            other.route += 1;
            assert!(state.selected_key(&other, None, limits, false).is_none());
            let start = Instant::now();
            state.publish(&b, &Err(Failure::Upstream), limits);
            let expires = state.failures[&b].expires_at;
            assert!(expires >= start + Duration::from_secs(1));
            assert!(expires <= Instant::now() + Duration::from_secs(1));
            assert!(state.cache[&a].retry.is_none());
            assert!(state.failure(&c, start).is_none());
            assert!(state.failure(&other, start).is_none());
            let before = expires - Duration::from_nanos(1);
            assert!(state.failure(&b, before).is_some());
            assert!(state.failure(&b, expires).is_none());

            let start = Instant::now();
            state.publish(&a, &Err(Failure::Upstream), limits);
            let retry = state.cache[&a].retry.unwrap();
            assert!(retry >= start + Duration::from_secs(15));
            assert!(retry <= Instant::now() + Duration::from_secs(15));
            let exact = b.ecs.unwrap().prefix_len();
            let fresh = scoped_answer(&b, [192, 0, 2, 2], exact, 0);
            state.publish(&b, &Ok(fresh), limits);
            assert_eq!(state.selected_key(&b, None, limits, true), Some(b.clone()));
            assert_eq!(state.selected_key(&c, None, limits, false), Some(a.clone()));
        }
    }
}

#[test]
fn pressure_rechecks_refreshed_expiry_and_keeps_stale_eligible_entries_in_fifo_order() {
    let limits = Limits {
        entries: 4,
        stale_secs: 30,
        ..Limits::default()
    };
    let mut state = State::default();
    let live = key("live.example.");
    let refreshed = key("refreshed.example.");
    let stale = key("stale.example.");
    let expired = ecs_key("192.0.2.0/24");
    let new = key("new.example.");
    for (key, age) in [
        (&live, 0),
        (&refreshed, 100),
        (&stale, 61),
        (&expired, 91),
        (&refreshed, 0),
        (&new, 0),
    ] {
        state.publish(
            key,
            &Ok(scoped_answer(key, [192, 0, 2, 1], 24, age)),
            limits,
        );
    }
    assert!(state.scoped.is_empty());
    assert!(state.selected_key(&stale, None, limits, true).is_none());
    for key in [&live, &refreshed, &stale, &new] {
        assert_eq!(
            state.selected_key(key, None, limits, false).as_ref(),
            Some(key)
        );
    }
    assert_eq!(state.order.len(), 4);
    assert_eq!(
        state.bytes,
        state
            .cache
            .values()
            .map(|entry| entry.charge)
            .sum::<usize>()
    );
}

#[test]
fn byte_pressure_reclaims_two_expired_victims_within_one_bounded_search() {
    let mut limits = Limits {
        entries: 32,
        stale_secs: 0,
        ..Limits::default()
    };
    let mut state = State::default();
    let keys: Vec<_> = (0..19)
        .map(|i| key(&format!("n{i:02}.pressure.example.")))
        .collect();
    for (i, k) in keys[..18].iter().enumerate() {
        let age = if [6, 15, 16].contains(&i) { 90 } else { 0 };
        state.publish(k, &Ok(scoped_answer(k, [192, 0, 2, 1], 0, age)), limits);
    }
    let charge = state.bytes / 18;
    limits.cache_bytes = state.bytes - charge;
    state.publish(
        &keys[18],
        &Ok(scoped_answer(&keys[18], [192, 0, 2, 1], 0, 0)),
        limits,
    );
    assert_eq!(state.bytes, limits.cache_bytes);
    for (i, k) in keys.iter().enumerate() {
        assert_eq!(state.cache.contains_key(k), ![6, 15].contains(&i), "{i}");
    }
    assert_eq!(state.cache_expiry_reclaims, 2);
    assert_eq!(state.cache_fifo_evictions, 0);
}

/// S05-CACHE-MAINTENANCE-001: verify every expired-victim scan position and
/// the first FIFO fallback position without leaking entries or byte charges.
#[test]
fn s05_cache_maintenance_byte_pressure_scans_expired_entries_across_the_sixteen_entry_boundary() {
    for expired_position in 0..=16 {
        let mut state = State::default();
        let mut limits = Limits {
            entries: 32,
            stale_secs: 0,
            ..Limits::default()
        };
        let keys: Vec<_> = (0..18)
            .map(|i| key(&format!("n{i:02}.pressure.example.")))
            .collect();
        for (index, cache_key) in keys[..17].iter().enumerate() {
            let age = if index == expired_position { 90 } else { 0 };
            state.publish(
                cache_key,
                &Ok(scoped_answer(cache_key, [192, 0, 2, 1], 0, age)),
                limits,
            );
        }
        // The next equal-sized answer exceeds only the byte budget. Entry
        // count stays below its independent limit, isolating the scan path.
        limits.cache_bytes = state.bytes;

        state.publish(
            &keys[17],
            &Ok(scoped_answer(&keys[17], [192, 0, 2, 1], 0, 0)),
            limits,
        );

        let reclaimed_expired = expired_position < 16;
        let expected_victim = if reclaimed_expired {
            expired_position
        } else {
            0
        };
        assert_eq!(state.cache.len(), 17, "position {expired_position}");
        for (index, cache_key) in keys.iter().enumerate() {
            assert_eq!(
                state.cache.contains_key(cache_key),
                index != expected_victim,
                "position {expired_position}, key {index}"
            );
        }
        assert_eq!(
            state.cache_expiry_reclaims,
            if reclaimed_expired { 1 } else { 0 },
            "position {expired_position}"
        );
        assert_eq!(
            state.cache_fifo_evictions,
            if reclaimed_expired { 0 } else { 1 },
            "position {expired_position}"
        );
        assert_eq!(
            state.order.len(),
            state.cache.len(),
            "position {expired_position}"
        );
        assert_eq!(
            state.bytes, limits.cache_bytes,
            "position {expired_position}"
        );
        assert_eq!(
            state.bytes,
            state
                .cache
                .values()
                .map(|entry| entry.charge)
                .sum::<usize>(),
            "position {expired_position}"
        );
    }
}

#[test]
fn s05_cache_maintenance_001_replacement_keeps_only_the_new_fifo_position() {
    let limits = Limits {
        entries: 3,
        ..Limits::default()
    };
    let mut state = State::default();
    let keys: Vec<_> = (0..4)
        .map(|i| key(&format!("n{i}.replacement.example.")))
        .collect();
    for k in &keys[..3] {
        state.publish(k, &Ok(scoped_answer(k, [192, 0, 2, 1], 0, 0)), limits);
    }
    for _ in 0..1024 {
        state.publish(
            &keys[1],
            &Ok(scoped_answer(&keys[1], [192, 0, 2, 2], 0, 0)),
            limits,
        );
        assert_eq!(state.order.len(), state.cache.len());
    }
    state.publish(
        &keys[3],
        &Ok(scoped_answer(&keys[3], [192, 0, 2, 3], 0, 0)),
        limits,
    );
    assert!(!state.cache.contains_key(&keys[0]));
    assert!(
        state
            .order
            .values()
            .map(|(k, _)| k)
            .eq([&keys[2], &keys[1], &keys[3]])
    );
    assert_eq!(
        state.bytes,
        state
            .cache
            .values()
            .map(|entry| entry.charge)
            .sum::<usize>()
    );
}

fn persistent_setup(label: &str, protocol: &str, address: &str) -> Setup {
    let mut setup = Setup::read(
        json!({
            "views": [{"clients": "127.0.0.0/8", "default": {
            "mode": protocol, "address": address, "validate": false
            }}]
        })
        .to_string()
        .as_bytes(),
    )
    .unwrap();
    let path = std::env::temp_dir().join(format!("tdns-native-{label}-{}.bin", std::process::id()));
    assert_eq!(
        setup
            .service
            .enable_persistent_cache(path, [0x93; 32])
            .unwrap(),
        crate::PersistentCacheRestore::Missing
    );
    setup
}

/// S05-CACHE-PERSISTENCE-001: a warm native answer keeps its parsed allocation.
#[tokio::test]
async fn s05_cache_persistence_001_warm_native_hit_reuses_the_existing_answer() {
    let setup = persistent_setup("warm", "udp", "127.0.0.1:9");
    let pool = &setup.service.pool;
    let mut k = key("warm.persistent.example.");
    k.need_signatures = false;
    let answer = scoped_answer(&k, [192, 0, 2, 83], 0, 0);
    let (query, response, ttl, age) = answer.persistent_datagrams(&k).unwrap();
    pool.persistence.as_ref().unwrap().insert(
        pool.persistent_key(&k).unwrap(),
        query,
        response,
        ttl,
        age,
    );
    pool.state
        .lock()
        .unwrap()
        .publish(&k, &Ok(answer.clone()), pool.limits);
    let request = persistent_query(&k).unwrap();
    let hit = pool
        .lookup_with_request(
            k,
            None,
            Instant::now() + Duration::from_secs(1),
            &request,
            1232,
        )
        .await
        .unwrap();
    assert!(hit.cached);
    assert!(
        Arc::ptr_eq(&hit.answer, &answer),
        "warm persistence must not serialize and rebuild the native answer"
    );
}

/// S05-CACHE-PERSISTENCE-001: restored data is promoted without resetting its age.
#[tokio::test]
async fn s05_cache_persistence_001_restored_hit_keeps_age_and_is_promoted_once() {
    for protocol in ["udp", "tcp"] {
        let setup = persistent_setup(&format!("restore-{protocol}"), protocol, "127.0.0.1:9");
        let pool = &setup.service.pool;
        let mut k = key("restored.persistent.example.");
        k.need_signatures = protocol == "tcp";
        let mut answer = scoped_answer(&k, [192, 0, 2, 84], 0, 0);
        Arc::get_mut(&mut answer).unwrap().received -= Duration::from_millis(25_500);
        let (query, response, ttl, age) = answer.persistent_datagrams(&k).unwrap();
        pool.persistence.as_ref().unwrap().insert(
            pool.persistent_key(&k).unwrap(),
            query,
            response,
            ttl,
            age,
        );
        let request = persistent_query(&k).unwrap();
        let started = Instant::now();
        let first = pool
            .lookup_with_request(
                k.clone(),
                None,
                started + Duration::from_secs(1),
                &request,
                1232,
            )
            .await
            .unwrap();
        let second = pool
            .lookup_with_request(
                k,
                None,
                Instant::now() + Duration::from_secs(1),
                &request,
                1232,
            )
            .await
            .unwrap();
        assert!(first.cached && second.cached);
        assert!(Arc::ptr_eq(&first.answer, &second.answer));
        assert!(first.answer.received.elapsed() >= Duration::from_millis(25_500));
        assert!(
            first.answer.received + Duration::from_secs(u64::from(first.answer.ttl))
                <= started + Duration::from_millis(34_600)
        );
        assert!(
            !first.answer.signatures_requested,
            "restored unsigned data must not supply a DO=1 hit"
        );
        assert!(
            !first.answer.stale_allowed,
            "promotion must not create a restored stale window"
        );
    }
}

#[tokio::test]
async fn s05_cache_persistence_001_prefetch_depends_on_a_backing_cache_miss() {
    for retained in [false, true] {
        let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut setup = persistent_setup(
            &format!("prefetch-{retained}"),
            "udp",
            &peer.local_addr().unwrap().to_string(),
        );
        let pool = &mut setup.service.pool;
        pool.limits.prefetch_trigger = 30;
        pool.limits.prefetch_eligibility = 30;
        let mut k = key("prefetch.persistent.example.");
        k.need_signatures = false;
        let answer = scoped_answer(&k, [192, 0, 2, 85], 0, 40);
        if retained {
            let (query, response, ttl, age) = answer.persistent_datagrams(&k).unwrap();
            pool.persistence.as_ref().unwrap().insert(
                pool.persistent_key(&k).unwrap(),
                query,
                response,
                ttl,
                age,
            );
        }
        pool.state
            .lock()
            .unwrap()
            .publish(&k, &Ok(answer), pool.limits);
        let request = persistent_query(&k).unwrap();
        let hit = pool
            .lookup_with_request(
                k,
                None,
                Instant::now() + Duration::from_secs(1),
                &request,
                1232,
            )
            .await
            .unwrap();
        assert!(hit.cached);
        {
            let state = pool.state.lock().unwrap();
            assert_eq!(state.flights.is_empty(), retained);
            for flight in state.flights.values() {
                flight.task.abort();
            }
        }
        yield_now().await;
        let mut bytes = [0; 512];
        assert!(
            peer.try_recv_from(&mut bytes).is_err(),
            "cancelled test prefetch must not query another service"
        );
    }
}

#[tokio::test]
async fn s05_cache_persistence_001_backing_miss_preserves_failure_checks() {
    for bogus in [false, true] {
        let setup = persistent_setup(&format!("failure-{bogus}"), "udp", "127.0.0.1:9");
        let pool = &setup.service.pool;
        let mut k = key("failure.persistent.example.");
        k.need_signatures = false;
        let answer = scoped_answer(&k, [192, 0, 2, 86], 0, 0);
        {
            let mut state = pool.state.lock().unwrap();
            state.publish(&k, &Ok(answer.clone()), pool.limits);
            state.remember_failure(
                &k,
                if bogus {
                    Failure::Bogus
                } else {
                    Failure::Upstream
                },
                pool.limits,
            );
            if !bogus {
                state.failures.get_mut(&k).unwrap().expires_at =
                    Instant::now() - Duration::from_secs(1);
            }
        }
        let request = persistent_query(&k).unwrap();
        let result = pool
            .lookup_with_request(
                k,
                None,
                Instant::now() + Duration::from_secs(1),
                &request,
                1232,
            )
            .await;
        if bogus {
            assert!(matches!(result, Err(Failure::Bogus)));
        } else {
            assert!(Arc::ptr_eq(&result.unwrap().answer, &answer));
            assert!(pool.state.lock().unwrap().failures.is_empty());
        }
    }
}

#[test]
#[ignore = "release-profile S15-IO-001 cache admission timing"]
fn profile_native_cache_admission() {
    let limits = Limits {
        entries: 512,
        ..Limits::default()
    };
    let state = Mutex::new(State::default());
    let mut elapsed = Vec::new();
    for index in 0..8192 {
        let key = key(&format!("n{index}.pressure.example."));
        let answer = Ok(scoped_answer(&key, [192, 0, 2, 1], 0, 0));
        let mut locked = state.lock().unwrap();
        let start = std::time::Instant::now();
        locked.publish(&key, &answer, limits);
        let ns = start.elapsed().as_nanos();
        drop(locked);
        if index >= limits.entries {
            elapsed.push(ns);
        }
    }
    let state = state.lock().unwrap();
    assert_eq!(state.cache.len(), limits.entries);
    assert_eq!(state.order.len(), limits.entries);
    assert_eq!(
        state.bytes,
        state
            .cache
            .values()
            .map(|entry| entry.charge)
            .sum::<usize>()
    );
    elapsed.sort_unstable();
    println!(
        "full_cache_admissions={} p50_ns={} p99_ns={} retained_charge={}",
        elapsed.len(),
        elapsed[elapsed.len() / 2],
        elapsed[(elapsed.len() * 99).div_ceil(100) - 1],
        state.bytes
    );
}
