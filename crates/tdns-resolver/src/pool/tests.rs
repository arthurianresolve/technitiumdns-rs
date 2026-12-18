#[path = "tests/native_admission.rs"]
mod native_admission;

use super::*;
use crate::Setup;
use hickory_resolver::proto::{
    op::{Message, OpCode, Query},
    rr::{Name, RData, Record, RecordType, rdata::A},
};
use serde_json::json;
use tokio::{net::UdpSocket, task::yield_now, time::timeout};

fn key(name: &str) -> Key {
    Key {
        route: 0,
        generation: 0,
        query: Query::query(Name::from_ascii(name).unwrap(), RecordType::A),
        unchecked: false,
    }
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
async fn cancelled_waiter_releases_only_its_slot_and_failed_reservations_leave_no_orphan() {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let pool = test_pool(&socket, 0, 2, 4000);
    let first = ask(&pool, "a.example.");
    let request = held(&socket).await;
    let joined = ask(&pool, "a.example.");
    wait_for(&pool, 1, 2).await;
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
    release(&socket, request).await;
    wait_for(&pool, 0, 0).await;
    assert!(ask(&pool, "a.example.").await.unwrap().is_ok());
    let retry = ask(&pool, "b.example.");
    let request = held(&socket).await;
    assert_eq!(request.0.queries[0], key("b.example.").query);
    release(&socket, request).await;
    assert!(retry.await.unwrap().is_ok());
    wait_for(&pool, 0, 0).await;
    let state = pool.state.lock().unwrap();
    assert_eq!(state.cache.len(), 1);
    assert_eq!(state.order.len(), 1);
    assert!(!state.cache.contains_key(&key("a.example.")));
    assert_eq!(state.bytes, state.cache[&key("b.example.")].charge);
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
}

#[test]
fn rejects_empty_or_ambiguous_routes_and_invalid_limits() {
    let view = json!({"clients":"127.0.0.1/32","default":{"mode":"udp","address":"127.0.0.1:53","validate":false}});
    for invalid in [
        json!({"views":[]}),
        json!({"views":[view,view]}),
        json!({"views":[view],"limits":{"client_ms":3000}}),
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
    let upper_bound = json!({"views":[view],"limits":{"failure_secs":1,"stale_retry_secs":300}});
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
