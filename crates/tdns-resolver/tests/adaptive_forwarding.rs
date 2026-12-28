//! S05-C: controlled physical peers, held recovery and explicit retry limits.
use hickory_proto::{
    op::{Message, OpCode, Query},
    rr::{
        Name, RData, Record, RecordType,
        rdata::{A, AAAA},
    },
};
use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    num::NonZeroUsize,
    time::Duration,
};
use tdns_cache::{CacheLimits, Namespace};
use tdns_resolver::{
    ForwarderLimits, HealthSettings, PeerProtocol, ResolveError, UdpForwarder,
    resolve_first_success,
};
use tdns_transport::OutboundSources;
use tdns_wire::datagram::Datagram;
use tokio::{
    net::UdpSocket,
    time::{Instant, timeout},
};
fn namespace(route: u64) -> Namespace {
    Namespace {
        policy_view: 1,
        route,
        route_generation: 1,
        validation_policy: 0,
        validation_generation: 1,
        policy_generation: 1,
    }
}
fn limits() -> ForwarderLimits {
    ForwarderLimits {
        cache: CacheLimits {
            entries: NonZeroUsize::new(16).unwrap(),
            bytes: NonZeroUsize::new(65536).unwrap(),
        },
        active: NonZeroUsize::new(4).unwrap(),
        waiters: NonZeroUsize::new(8).unwrap(),
        udp_payload: 1232,
        max_ecs_v4: 24,
        max_ecs_v6: 56,
    }
}
fn query(name: &str) -> Datagram {
    query_type(name, RecordType::A)
}
fn query_type(name: &str, record_type: RecordType) -> Datagram {
    let mut m = Message::query();
    m.metadata.recursion_desired = true;
    m.add_query(Query::query(Name::from_ascii(name).unwrap(), record_type));
    Datagram::decode(&m.to_vec().unwrap()).unwrap()
}
async fn held(peer: &UdpSocket) -> (Message, std::net::SocketAddr) {
    let mut buffer = [0; 2048];
    let (n, source) = timeout(Duration::from_secs(2), peer.recv_from(&mut buffer))
        .await
        .unwrap()
        .unwrap();
    (Message::from_vec(&buffer[..n]).unwrap(), source)
}
async fn answer(peer: &UdpSocket, held: (Message, std::net::SocketAddr)) {
    let (request, source) = held;
    let mut reply = Message::response(request.metadata.id, OpCode::Query);
    reply.add_query(request.queries[0].clone());
    let data = match request.queries[0].query_type() {
        RecordType::A => RData::A(A([192, 0, 2, 1].into())),
        RecordType::AAAA => RData::AAAA(AAAA(Ipv6Addr::LOCALHOST)),
        record_type => panic!("unsupported test answer type {record_type}"),
    };
    reply.add_answer(Record::from_rdata(
        request.queries[0].name().clone(),
        0,
        data,
    ));
    peer.send_to(&reply.to_vec().unwrap(), source)
        .await
        .unwrap();
}
fn ask(
    peer: UdpForwarder,
    name: &str,
    route: u64,
) -> tokio::task::JoinHandle<Result<Datagram, ResolveError>> {
    let query = query(name);
    ask_query(peer, query, route)
}
fn ask_query(
    peer: UdpForwarder,
    query: Datagram,
    route: u64,
) -> tokio::task::JoinHandle<Result<Datagram, ResolveError>> {
    tokio::spawn(async move {
        peer.resolve(
            &query,
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            namespace(route),
            Instant::now() + Duration::from_secs(1),
        )
        .await
    })
}
#[tokio::test]
async fn s05_failure_001_recovery_waits_for_due_time_and_limits_live_probes() {
    let endpoint = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let address = endpoint.local_addr().unwrap();
    drop(endpoint);
    let forwarder = UdpForwarder::new(address, OutboundSources::default(), limits())
        .unwrap()
        .with_adaptive_endpoint_health(HealthSettings {
            failure_threshold: 1,
            retry_min_ms: 100,
            retry_max_ms: 1000,
            max_recovery_probes: 1,
            ..HealthSettings::default()
        })
        .unwrap();
    // Connected loopback UDP supplies a local port-unreachable observation.
    assert!(
        ask(forwarder.clone(), "failed.example.", 1)
            .await
            .unwrap()
            .is_err()
    );
    let recovered = UdpSocket::bind(address).await.unwrap();
    assert!(matches!(
        ask(forwarder.clone(), "too-soon.example.", 1)
            .await
            .unwrap(),
        Err(ResolveError::Busy)
    ));
    let mut buffer = [0; 2048];
    assert!(
        timeout(Duration::from_millis(20), recovered.recv_from(&mut buffer))
            .await
            .is_err()
    );
    tokio::time::sleep(Duration::from_millis(110)).await;
    assert!(
        timeout(Duration::from_millis(20), recovered.recv_from(&mut buffer))
            .await
            .is_err(),
        "adaptive recovery must not send probes while the route is idle"
    );
    let first = ask(forwarder.clone(), "probe.example.", 1);
    let packet = held(&recovered).await;
    assert!(matches!(
        ask(forwarder.clone(), "second-probe.example.", 1)
            .await
            .unwrap(),
        Err(ResolveError::Busy)
    ));
    assert!(
        timeout(Duration::from_millis(20), recovered.recv_from(&mut buffer))
            .await
            .is_err()
    );
    answer(&recovered, packet).await;
    first.await.unwrap().unwrap();
    let healthy = ask(forwarder, "healthy.example.", 1);
    answer(&recovered, held(&recovered).await).await;
    healthy.await.unwrap().unwrap();
}

/// Cancellation must release a probe lease for an exchange owned by this caller.
/// AAAA avoids the shared unsigned-A worker, which intentionally outlives waiters.
#[tokio::test]
async fn s05_failure_001_cancelled_recovery_probe_releases_lease_and_keeps_spacing() {
    let endpoint = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let address = endpoint.local_addr().unwrap();
    drop(endpoint);
    let forwarder = UdpForwarder::new(address, OutboundSources::default(), limits())
        .unwrap()
        .with_adaptive_endpoint_health(HealthSettings {
            failure_threshold: 1,
            retry_min_ms: 200,
            retry_max_ms: 1000,
            max_recovery_probes: 1,
            ..HealthSettings::default()
        })
        .unwrap();

    assert!(
        ask(forwarder.clone(), "failed-before-cancel.example.", 1)
            .await
            .unwrap()
            .is_err()
    );
    let recovered = UdpSocket::bind(address).await.unwrap();
    tokio::time::sleep(Duration::from_millis(220)).await;

    let cancelled = ask_query(
        forwarder.clone(),
        query_type("cancelled-recovery.example.", RecordType::AAAA),
        1,
    );
    let _probe = held(&recovered).await;
    cancelled.abort();
    assert!(cancelled.await.unwrap_err().is_cancelled());

    assert!(matches!(
        ask_query(
            forwarder.clone(),
            query_type("too-soon-after-cancel.example.", RecordType::AAAA),
            1,
        )
        .await
        .unwrap(),
        Err(ResolveError::Busy)
    ));
    let mut buffer = [0; 2048];
    assert!(
        timeout(Duration::from_millis(20), recovered.recv_from(&mut buffer))
            .await
            .is_err(),
        "cancellation must not trigger an immediate replacement probe"
    );

    tokio::time::sleep(Duration::from_millis(220)).await;
    let retry = ask_query(
        forwarder,
        query_type("recovery-after-cancel.example.", RecordType::AAAA),
        1,
    );
    answer(&recovered, held(&recovered).await).await;
    retry.await.unwrap().unwrap();
}

#[tokio::test]
async fn s05_failure_001_success_between_failures_resets_recovery_state() {
    let endpoint = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let address = endpoint.local_addr().unwrap();
    drop(endpoint);
    let forwarder = UdpForwarder::new(address, OutboundSources::default(), limits())
        .unwrap()
        .with_adaptive_endpoint_health(HealthSettings {
            failure_threshold: 2,
            retry_min_ms: 250,
            retry_max_ms: 250,
            max_recovery_probes: 1,
            ..HealthSettings::default()
        })
        .unwrap();

    assert!(
        ask(forwarder.clone(), "before-success.example.", 1)
            .await
            .unwrap()
            .is_err()
    );
    let recovered = UdpSocket::bind(address).await.unwrap();
    let success = ask(forwarder.clone(), "success.example.", 1);
    answer(&recovered, held(&recovered).await).await;
    success.await.unwrap().unwrap();

    drop(recovered);
    assert!(
        ask(forwarder.clone(), "after-success.example.", 1)
            .await
            .unwrap()
            .is_err()
    );
    let available = UdpSocket::bind(address).await.unwrap();
    let next = ask(forwarder, "intermittent-recovery.example.", 1);
    answer(&available, held(&available).await).await;
    next.await.unwrap().unwrap();
}

#[tokio::test]
async fn s05_failure_001_all_impaired_routes_allow_only_one_recovery_probe() {
    let first_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let first_address = first_socket.local_addr().unwrap();
    drop(first_socket);
    let second_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let second_address = second_socket.local_addr().unwrap();
    drop(second_socket);

    let first = UdpForwarder::new(first_address, OutboundSources::default(), limits())
        .unwrap()
        .with_adaptive_endpoint_health(HealthSettings {
            failure_threshold: 1,
            retry_min_ms: 100,
            retry_max_ms: 1000,
            max_recovery_probes: 1,
            ..HealthSettings::default()
        })
        .unwrap();
    let second = first.for_peer(second_address, PeerProtocol::Udp).unwrap();
    assert!(
        ask(first.clone(), "first-failure.example.", 1)
            .await
            .unwrap()
            .is_err()
    );
    assert!(
        ask(second.clone(), "second-failure.example.", 2)
            .await
            .unwrap()
            .is_err()
    );

    let first_ready = UdpSocket::bind(first_address).await.unwrap();
    let second_ready = UdpSocket::bind(second_address).await.unwrap();
    tokio::time::sleep(Duration::from_millis(110)).await;
    let candidates = vec![(first, namespace(1)), (second, namespace(2))];
    let request = query("all-impaired.example.");
    let exchange = tokio::spawn(async move {
        resolve_first_success(
            candidates,
            &request,
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            Instant::now() + Duration::from_secs(1),
        )
        .await
    });

    tokio::select! {
        packet = held(&first_ready) => answer(&first_ready, packet).await,
        packet = held(&second_ready) => answer(&second_ready, packet).await,
    }
    exchange.await.unwrap().unwrap();

    let mut buffer = [0; 2048];
    assert!(
        timeout(
            Duration::from_millis(20),
            first_ready.recv_from(&mut buffer)
        )
        .await
        .is_err()
    );
    assert!(
        timeout(
            Duration::from_millis(20),
            second_ready.recv_from(&mut buffer)
        )
        .await
        .is_err()
    );
}

#[tokio::test]
async fn s05_forward_002_latency_preference_retains_delayed_failover() {
    let fast = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let slow = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let first = UdpForwarder::new(
        fast.local_addr().unwrap(),
        OutboundSources::default(),
        limits(),
    )
    .unwrap()
    .with_adaptive_endpoint_health(HealthSettings {
        hedge_min_ms: 60,
        hedge_max_ms: 120,
        hedge_initial_ms: 60,
        ..HealthSettings::default()
    })
    .unwrap();
    let second = first
        .for_peer(slow.local_addr().unwrap(), PeerProtocol::Udp)
        .unwrap();
    let a = ask(first.clone(), "seed-fast.example.", 1);
    let p = held(&fast).await;
    tokio::time::sleep(Duration::from_millis(5)).await;
    answer(&fast, p).await;
    a.await.unwrap().unwrap();
    let b = ask(second.clone(), "seed-slow.example.", 2);
    let p = held(&slow).await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    answer(&slow, p).await;
    b.await.unwrap().unwrap();
    let candidates = vec![(first, namespace(1)), (second, namespace(2))];
    let race = |name: &str| {
        let peers = candidates.clone();
        let request = query(name);
        tokio::spawn(async move {
            resolve_first_success(
                peers,
                &request,
                Ipv4Addr::LOCALHOST.into(),
                Instant::now() + Duration::from_secs(1),
            )
            .await
        })
    };
    let quick = race("quick.example.");
    answer(&fast, held(&fast).await).await;
    quick.await.unwrap().unwrap();
    let mut buffer = [0; 2048];
    assert!(
        timeout(Duration::from_millis(80), slow.recv_from(&mut buffer))
            .await
            .is_err()
    );
    let failover = race("failover.example.");
    let _silent = held(&fast).await;
    let backup = held(&slow).await;
    assert_eq!(
        backup.0.queries[0].name(),
        &Name::from_ascii("failover.example.").unwrap()
    );
    answer(&slow, backup).await;
    failover.await.unwrap().unwrap();
}
#[test]
fn s05_forward_002_settings_are_bounded_and_unknown_fields_rejected() {
    assert!(HealthSettings::read(b"{}".as_slice()).is_ok());
    for input in [
        "{\"retry_min_ms\":0}",
        "{\"max_recovery_probes\":65}",
        "{\"hedge_min_ms\":60}",
        "{\"unknown\":1}",
    ] {
        assert!(HealthSettings::read(input.as_bytes()).is_err());
    }
    assert!(HealthSettings::read(vec![b' '; 4097].as_slice()).is_err());
}
