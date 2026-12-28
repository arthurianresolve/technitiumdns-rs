//! S05-FAILURE-001 and S05-STALE-001. A controlled UDP peer drives the
//! production lookup path while the tests inspect publication under its lock.
use super::*;
use hickory_resolver::proto::{
    op::{Edns, MessageType},
    rr::rdata::opt::{EdnsCode, EdnsOption},
};

fn aged_address(key: &Key, age: u64) -> Arc<Answer> {
    let mut message = Message::response(0, OpCode::Query);
    message.add_query(key.query.clone());
    message.add_answer(Record::from_rdata(
        key.query.name().clone(),
        60,
        RData::A(A::new(192, 0, 2, 29)),
    ));
    let mut answer = Answer::new(key, message, false).unwrap();
    answer.received = Instant::now() - Duration::from_secs(age);
    answer.signatures_requested = key.need_signatures;
    Arc::new(answer)
}

#[tokio::test]
async fn s05_failure_001_plain_retry_miss_separates_capability_from_expiry() {
    const NAME: &str = "fallback.lab.example.com.";
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let pool = test_pool(&socket, 0, 3, 2500);
    let monitor = pool.resource_monitor(Arc::default());
    let check = |signature: u64, expiry: u64| {
        let mut report = Vec::new();
        monitor.snapshot().write(&mut report).unwrap();
        let report = String::from_utf8(report).unwrap();
        for field in [
            format!("cache_plain_signature_misses={signature}"),
            format!("cache_plain_ttl_misses={expiry}"),
        ] {
            assert!(
                report.split_ascii_whitespace().any(|token| token == field),
                "missing {field}"
            );
        }
    };
    let complete = key(NAME);
    let mut plain = complete.clone();
    plain.need_signatures = false;

    // Drop the EDNS query, then return an ordinary answer to the plain retry.
    let first = ask(&pool, NAME);
    let (silent, _) = held(&socket).await;
    assert!(silent.edns.unwrap().flags().dnssec_ok);
    let fallback = held(&socket).await;
    assert!(fallback.0.edns.is_none());
    assert_eq!(fallback.0.queries, silent.queries);
    release(&socket, fallback).await;
    let cold = first.await.unwrap().unwrap();
    assert!(!cold.answer.signatures_requested);
    assert!(!cold.cached);
    let warm = pool
        .lookup(plain.clone(), Instant::now() + Duration::from_secs(1))
        .await
        .unwrap();
    assert!(warm.cached && Arc::ptr_eq(&warm.answer, &cold.answer));
    assert_eq!(
        pool.counters
            .snapshot()
            .get(Event::UpstreamExchangeAttempts),
        2
    );
    check(0, 0);

    // Both DO callers miss the same plain entry but share the complete fetch.
    let fetch = ask(&pool, NAME);
    let packet = held(&socket).await;
    assert!(packet.0.edns.as_ref().unwrap().flags().dnssec_ok);
    let joined = ask(&pool, NAME);
    wait_for(&pool, 1, 2).await;
    check(2, 0);
    release(&socket, packet).await;
    let fresh = fetch.await.unwrap().unwrap();
    let shared = joined.await.unwrap().unwrap();
    assert!(fresh.answer.signatures_requested && Arc::ptr_eq(&fresh.answer, &shared.answer));
    assert!(ask(&pool, NAME).await.unwrap().unwrap().cached);
    assert_eq!(
        pool.counters
            .snapshot()
            .get(Event::UpstreamExchangeAttempts),
        3
    );
    check(2, 0);

    // Replace the entry with an already aged plain result under the same key.
    let expired = aged_address(&plain, 60);
    {
        let mut state = pool.state.lock().unwrap();
        state.remove(&complete);
        state.publish(&plain, &Ok(expired), pool.limits);
        assert!(!state.cache[&plain].fresh());
    }
    let retry = ask(&pool, NAME);
    let packet = held(&socket).await;
    check(2, 1);
    release(&socket, packet).await;
    assert!(!retry.await.unwrap().unwrap().cached);
    assert_eq!(
        pool.counters
            .snapshot()
            .get(Event::UpstreamExchangeAttempts),
        4
    );
    assert_eq!(pool.counters.snapshot().get(Event::CacheHits), 2);
    assert_eq!(pool.counters.snapshot().get(Event::CacheMisses), 4);
    assert_eq!(pool.counters.snapshot().get(Event::SharedLookups), 1);
    check(2, 1);
}

#[tokio::test]
async fn s05_failure_001_plain_miss_respects_namespace_failure_and_counter_bounds() {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let pool = test_pool(&socket, 0, 3, 2500);
    let complete = key("isolated.lab.example.com.");
    let mut plain = complete.clone();
    plain.need_signatures = false;
    {
        let mut state = pool.state.lock().unwrap();
        state.publish(&plain, &Ok(aged_address(&plain, 0)), pool.limits);
        for other in [
            Key {
                route: 1,
                ..complete.clone()
            },
            Key {
                generation: 1,
                ..complete.clone()
            },
            key("other.lab.example.com."),
        ] {
            state.observe_plain_miss(&other);
        }
        state.remember_failure(&complete, Failure::PeerTimeout, pool.limits);
    }
    let result = pool
        .lookup(complete.clone(), Instant::now() + Duration::from_secs(1))
        .await;
    assert!(matches!(result, Err(Failure::PeerTimeout)));
    assert_eq!(
        pool.counters
            .snapshot()
            .get(Event::UpstreamExchangeAttempts),
        0
    );
    let mut state = pool.state.lock().unwrap();
    assert_eq!(state.cache_plain_signature_misses, 0);
    assert_eq!(state.cache_plain_ttl_misses, 0);
    state.remove_failure(&complete);
    state.cache_plain_signature_misses = u64::MAX;
    state.observe_plain_miss(&complete);
    state.publish(&plain, &Ok(aged_address(&plain, 60)), pool.limits);
    state.cache_plain_ttl_misses = u64::MAX;
    state.observe_plain_miss(&complete);
    assert_eq!(state.cache_plain_signature_misses, u64::MAX);
    assert_eq!(state.cache_plain_ttl_misses, u64::MAX);
}

async fn answer_denial(socket: &UdpSocket, question: &Key, owner: &str) {
    let (query, peer) = held(socket).await;
    assert_eq!(
        query.queries.as_slice(),
        std::slice::from_ref(&question.query)
    );
    assert!(query.edns.unwrap().flags().dnssec_ok);
    let mut denial = Message::response(query.metadata.id, OpCode::Query);
    denial.metadata.recursion_desired = true;
    denial.metadata.recursion_available = true;
    denial.metadata.response_code = ResponseCode::NXDomain;
    denial.add_queries(query.queries);
    denial.add_authority(Record::from_rdata(
        Name::from_ascii(owner).unwrap(),
        30,
        RData::SOA(SOA::new(
            Name::from_ascii(format!("ns.{owner}")).unwrap(),
            Name::from_ascii(format!("hostmaster.{owner}")).unwrap(),
            1,
            60,
            60,
            600,
            20,
        )),
    ));
    socket
        .send_to(&denial.to_vec().unwrap(), peer)
        .await
        .unwrap();
}

fn client_reply(key: &Key, hit: Hit) -> Message {
    let mut request = Message::new(42, MessageType::Query, OpCode::Query);
    request.metadata.recursion_desired = true;
    request.add_query(key.query.clone());
    let mut opt = Edns::new();
    opt.set_max_payload(1232).set_dnssec_ok(key.need_signatures);
    request.set_edns(opt);
    let reply = crate::native::reply::render(&request, Ok(hit), false).unwrap();
    let message = Message::from_vec(&reply.encode_public().unwrap()).unwrap();
    assert_eq!(message.metadata.id, 42);
    assert_eq!(message.queries, request.queries);
    message
}

#[tokio::test]
async fn s05_stale_001_unrelated_soa_preserves_stale_until_covering_denial() {
    const NAME: &str = "host.example.";
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let config = json!({"views":[{"clients":"127.0.0.1/32","default":{
        "mode":"udp","address":socket.local_addr().unwrap(),"validate":false}}],
        "limits":{"stale_secs":120,"stale_wait_ms":600,"stale_retry_secs":15}});
    let pool = Arc::new(
        Setup::read(config.to_string().as_bytes())
            .unwrap()
            .service
            .pool,
    );
    let question = key(NAME);
    let old = aged_address(&question, 61);
    pool.state
        .lock()
        .unwrap()
        .publish(&question, &Ok(old.clone()), pool.limits);

    let refresh = ask(&pool, NAME);
    answer_denial(&socket, &question, "unrelated.test.").await;
    let first = refresh.await.unwrap().unwrap();
    let retry = pool.state.lock().unwrap().cache[&question].retry.unwrap();
    let held = ask(&pool, NAME).await.unwrap().unwrap();
    for hit in [first, held] {
        assert!(hit.cached && Arc::ptr_eq(&hit.answer, &old));
        assert_eq!(hit.stale_ttl, Some(15));
        let reply = client_reply(&question, hit);
        assert_eq!(reply.metadata.response_code, ResponseCode::NoError);
        assert!(reply.authorities.is_empty());
        assert_eq!(reply.answers.len(), 1);
        assert_eq!(reply.answers[0].ttl, 15);
        assert_eq!(reply.answers[0].data, RData::A(A::new(192, 0, 2, 29)));
        assert_eq!(
            reply.edns.unwrap().options().get(EdnsCode::Unknown(15)),
            Some(&EdnsOption::Unknown(
                15,
                b"\x00\x03host.example A IN".to_vec()
            ))
        );
    }
    assert_eq!(
        pool.counters
            .snapshot()
            .get(Event::UpstreamExchangeAttempts),
        1
    );
    {
        let mut state = pool.state.lock().unwrap();
        assert!(state.failures.is_empty());
        let retained = state.cache.get_mut(&question).unwrap();
        assert_eq!(retained.retry, Some(retry));
        assert!(retry > Instant::now());
        // Move only the retry deadline. The retained answer stays stale and
        // eligible so a second refresh exercises replacement of that same entry.
        retained.retry = Some(Instant::now() - Duration::from_millis(1));
    }
    let refresh = ask(&pool, NAME);
    answer_denial(&socket, &question, "example.").await;
    let fresh = refresh.await.unwrap().unwrap();
    let warm = ask(&pool, NAME).await.unwrap().unwrap();
    assert!(!fresh.cached && warm.cached);
    assert!(!Arc::ptr_eq(&old, &fresh.answer));
    assert!(Arc::ptr_eq(&fresh.answer, &warm.answer));
    for hit in [fresh, warm] {
        assert!(hit.answer.negative_with_soa());
        assert_eq!(hit.answer.ttl, 20);
        assert_eq!(hit.stale_ttl, None);
        let reply = client_reply(&question, hit);
        assert_eq!(reply.metadata.response_code, ResponseCode::NXDomain);
        assert!(reply.answers.is_empty());
        assert_eq!(reply.authorities.len(), 1);
        let soa = reply.authorities[0].try_borrow::<SOA>().unwrap();
        assert_eq!(soa.name(), &Name::from_ascii("example.").unwrap());
        assert_eq!(soa.ttl(), 20);
        assert_eq!(soa.data().minimum, 20);
        assert!(
            reply
                .edns
                .unwrap()
                .options()
                .get(EdnsCode::Unknown(15))
                .is_none()
        );
    }
    let state = pool.state.lock().unwrap();
    assert!(state.failures.is_empty() && state.flights.is_empty());
    assert_eq!(state.cache.len(), 1);
    assert_eq!(state.order.len(), 1);
    assert_eq!(state.bytes, state.cache[&question].charge);
    assert!(state.cache[&question].retry.is_none());
    let counts = pool.counters.snapshot();
    for (event, expected) in [
        (Event::Requests, 4),
        (Event::CacheHits, 1),
        (Event::CacheMisses, 3),
        (Event::StaleResponses, 2),
        (Event::RefreshStarted, 2),
        (Event::RefreshFailures, 1),
        (Event::UpstreamExchangeAttempts, 2),
    ] {
        assert_eq!(counts.get(event), expected, "{event:?}");
    }
}
