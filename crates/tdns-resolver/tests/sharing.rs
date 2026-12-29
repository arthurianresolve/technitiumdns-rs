use std::net::{IpAddr, Ipv4Addr};
use std::num::NonZeroUsize;
use std::sync::Arc;
use std::time::Duration;

use hickory_proto::op::{Edns, Message, MessageType, OpCode, Query};
use hickory_proto::rr::rdata::A;
use hickory_proto::rr::rdata::opt::{ClientSubnet, EdnsOption};
use hickory_proto::rr::{Name, RData, Record, RecordType};
use tdns_cache::{CacheLimits, Namespace};
use tdns_resolver::{ForwarderLimits, PeerProtocol, ResolveError, UdpForwarder, WorkCounts};
use tdns_transport::OutboundSources;
use tdns_wire::datagram::{Datagram, WireError};
use tokio::net::UdpSocket;
use tokio::time::{Instant, sleep_until, timeout};

fn namespace(view: u64) -> Namespace {
    Namespace {
        policy_view: view,
        route: 1,
        route_generation: 1,
        validation_policy: 1,
        validation_generation: 1,
        policy_generation: 1,
    }
}

fn limits() -> ForwarderLimits {
    ForwarderLimits {
        cache: CacheLimits {
            entries: NonZeroUsize::new(8).unwrap(),
            bytes: NonZeroUsize::new(4096).unwrap(),
        },
        active: NonZeroUsize::new(1).unwrap(),
        waiters: NonZeroUsize::new(2).unwrap(),
        udp_payload: 1232,
        max_ecs_v4: 32,
        max_ecs_v6: 128,
    }
}

fn query(id: u16) -> Datagram {
    query_named(id, "shared.example.")
}

fn query_named(id: u16, name: &str) -> Datagram {
    let mut message = Message::new(id, MessageType::Query, OpCode::Query);
    message.metadata.recursion_desired = true;
    message.add_query(Query::query(Name::from_ascii(name).unwrap(), RecordType::A));
    Datagram::decode(&message.to_vec().unwrap()).unwrap()
}

fn ecs_query(id: u16, address: Ipv4Addr) -> Datagram {
    let mut message = Message::from_vec(&query(id).encode_internal().unwrap()).unwrap();
    let mut edns = Edns::new();
    edns.set_max_payload(1232);
    edns.options_mut()
        .insert(EdnsOption::Subnet(ClientSubnet::new(address.into(), 25, 0)));
    message.edns = Some(edns);
    Datagram::decode(&message.to_vec().unwrap()).unwrap()
}

fn reply(wire: &[u8]) -> Vec<u8> {
    reply_at(wire, Ipv4Addr::new(192, 0, 2, 2))
}

fn reply_at(wire: &[u8], address: Ipv4Addr) -> Vec<u8> {
    let request = Message::from_vec(wire).unwrap();
    let mut answer = Message::new(
        request.metadata.id,
        MessageType::Response,
        request.metadata.op_code,
    );
    answer.queries.clone_from(&request.queries);
    answer.add_answer(Record::from_rdata(
        request.queries[0].name.clone(),
        60,
        RData::A(A(address)),
    ));
    answer.to_vec().unwrap()
}

#[tokio::test]
async fn same_namespace_cannot_share_cache_or_work_across_distinct_peers() {
    let first_peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let second_peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let base = Arc::new(
        UdpForwarder::new(
            first_peer.local_addr().unwrap(),
            OutboundSources::default(),
            limits(),
        )
        .unwrap(),
    );
    let other = Arc::new(
        base.for_peer(second_peer.local_addr().unwrap(), PeerProtocol::Udp)
            .unwrap(),
    );
    let client_ip: IpAddr = "127.0.0.31".parse().unwrap();
    let mut buffer = [0; 4096];
    for (forwarder, peer, id, address) in [
        (&base, &first_peer, 801, Ipv4Addr::new(192, 0, 2, 1)),
        (&other, &second_peer, 802, Ipv4Addr::new(192, 0, 2, 2)),
    ] {
        let worker = Arc::clone(forwarder);
        let lookup = tokio::spawn(async move {
            worker
                .resolve(
                    &query(id),
                    client_ip,
                    namespace(1),
                    Instant::now() + Duration::from_secs(1),
                )
                .await
        });
        let (size, source) = timeout(Duration::from_secs(1), peer.recv_from(&mut buffer))
            .await
            .unwrap()
            .unwrap();
        peer.send_to(&reply_at(&buffer[..size], address), source)
            .await
            .unwrap();
        let answer = lookup.await.unwrap().unwrap();
        assert_eq!(answer.id(), id);
        assert_eq!(
            Message::from_vec(&answer.encode_public().unwrap())
                .unwrap()
                .answers[0]
                .data,
            RData::A(A(address))
        );
    }
    for (forwarder, peer, id, address) in [
        (&base, &first_peer, 803, Ipv4Addr::new(192, 0, 2, 1)),
        (&other, &second_peer, 804, Ipv4Addr::new(192, 0, 2, 2)),
    ] {
        let warm = forwarder
            .resolve(
                &query(id),
                client_ip,
                namespace(1),
                Instant::now() + Duration::from_secs(1),
            )
            .await
            .unwrap();
        assert_eq!(
            Message::from_vec(&warm.encode_public().unwrap())
                .unwrap()
                .answers[0]
                .data,
            RData::A(A(address))
        );
        assert!(
            timeout(Duration::from_millis(50), peer.recv_from(&mut buffer))
                .await
                .is_err()
        );
    }
}

#[tokio::test]
async fn s05_admission_002_distinct_peers_share_the_active_worker_limit() {
    let first_peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let second_peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let first = Arc::new(
        UdpForwarder::new(
            first_peer.local_addr().unwrap(),
            OutboundSources::default(),
            limits(),
        )
        .unwrap(),
    );
    let second = Arc::new(
        first
            .for_peer(second_peer.local_addr().unwrap(), PeerProtocol::Udp)
            .unwrap(),
    );
    let client_ip: IpAddr = "127.0.0.31".parse().unwrap();
    let first_forwarder = Arc::clone(&first);
    let first_lookup = tokio::spawn(async move {
        first_forwarder
            .resolve(
                &query(811),
                client_ip,
                namespace(1),
                Instant::now() + Duration::from_secs(2),
            )
            .await
    });
    let mut buffer = [0; 4096];
    let (size, first_source) = timeout(Duration::from_secs(1), first_peer.recv_from(&mut buffer))
        .await
        .unwrap()
        .unwrap();
    let first_wire = buffer[..size].to_vec();

    let second_forwarder = Arc::clone(&second);
    let second_lookup = tokio::spawn(async move {
        second_forwarder
            .resolve(
                &query(812),
                client_ip,
                namespace(1),
                Instant::now() + Duration::from_secs(2),
            )
            .await
    });
    assert!(
        timeout(
            Duration::from_millis(50),
            second_peer.recv_from(&mut buffer)
        )
        .await
        .is_err()
    );
    first_peer
        .send_to(
            &reply_at(&first_wire, Ipv4Addr::new(192, 0, 2, 1)),
            first_source,
        )
        .await
        .unwrap();
    assert_eq!(first_lookup.await.unwrap().unwrap().id(), 811);
    let (size, second_source) = timeout(Duration::from_secs(1), second_peer.recv_from(&mut buffer))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(Message::from_vec(&buffer[..size]).unwrap().metadata.id, 812);
    second_peer
        .send_to(
            &reply_at(&buffer[..size], Ipv4Addr::new(192, 0, 2, 2)),
            second_source,
        )
        .await
        .unwrap();
    assert_eq!(second_lookup.await.unwrap().unwrap().id(), 812);
    assert_eq!(first.cache_entries().await, 2);
    assert_eq!(second.cache_entries().await, 2);
}

#[tokio::test]
async fn s05_admission_001_fifty_queued_keys_bound_work_and_drain_after_release() {
    let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut bounds = limits();
    bounds.waiters = NonZeroUsize::new(53).unwrap();
    let resolver = Arc::new(
        UdpForwarder::new(
            peer.local_addr().unwrap(),
            OutboundSources::default(),
            bounds,
        )
        .unwrap(),
    );
    let client: IpAddr = "127.0.0.31".parse().unwrap();
    let spawn_lookup = |resolver: &Arc<UdpForwarder>, id, name: String| {
        let resolver = Arc::clone(resolver);
        tokio::spawn(async move {
            resolver
                .resolve(
                    &query_named(id, &name),
                    client,
                    namespace(1),
                    Instant::now() + Duration::from_secs(10),
                )
                .await
        })
    };
    let seed = spawn_lookup(&resolver, 900, "warm.example.".to_owned());
    let mut buffer = [0; 4096];
    let (size, source) = timeout(Duration::from_secs(1), peer.recv_from(&mut buffer))
        .await
        .unwrap()
        .unwrap();
    peer.send_to(&reply(&buffer[..size]), source).await.unwrap();
    assert_eq!(seed.await.unwrap().unwrap().id(), 900);

    let held = spawn_lookup(&resolver, 901, "held.example.".to_owned());
    let (size, held_source) = timeout(Duration::from_secs(1), peer.recv_from(&mut buffer))
        .await
        .unwrap()
        .unwrap();
    let held_wire = buffer[..size].to_vec();
    let mut queued = Vec::new();
    for index in 0..50u16 {
        queued.push((
            1000 + index,
            spawn_lookup(&resolver, 1000 + index, format!("queued{index}.example.")),
        ));
    }
    timeout(Duration::from_secs(2), async {
        while resolver.work_counts()
            != (WorkCounts {
                active: 1,
                queued: 50,
            })
        {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    assert!(
        timeout(Duration::from_millis(50), peer.recv_from(&mut buffer))
            .await
            .is_err()
    );

    let warm = resolver
        .resolve(
            &query_named(902, "warm.example."),
            client,
            namespace(1),
            Instant::now() + Duration::from_millis(100),
        )
        .await
        .unwrap();
    assert_eq!(warm.id(), 902);
    assert_eq!(
        resolver.work_counts(),
        WorkCounts {
            active: 1,
            queued: 50
        }
    );
    assert!(matches!(
        resolver
            .resolve(
                &query_named(905, "held.example."),
                client,
                namespace(1),
                Instant::now() + Duration::from_millis(100),
            )
            .await,
        Err(ResolveError::ClientWaitTimedOut)
    ));
    assert_eq!(
        resolver.work_counts(),
        WorkCounts {
            active: 1,
            queued: 50
        }
    );
    assert!(matches!(
        resolver
            .resolve(
                &query_named(903, "overflow.example."),
                client,
                namespace(2),
                Instant::now() + Duration::from_millis(100),
            )
            .await,
        Err(ResolveError::Busy)
    ));
    assert!(
        timeout(Duration::from_millis(50), peer.recv_from(&mut buffer))
            .await
            .is_err()
    );

    peer.send_to(&reply(&held_wire), held_source).await.unwrap();
    assert_eq!(held.await.unwrap().unwrap().id(), 901);
    for _ in 0..50 {
        let (size, source) = timeout(Duration::from_secs(2), peer.recv_from(&mut buffer))
            .await
            .unwrap()
            .unwrap();
        peer.send_to(&reply(&buffer[..size]), source).await.unwrap();
    }
    for (id, task) in queued {
        assert_eq!(task.await.unwrap().unwrap().id(), id);
    }
    assert_eq!(
        resolver.work_counts(),
        WorkCounts {
            active: 0,
            queued: 0
        }
    );
    let retry = spawn_lookup(&resolver, 904, "overflow.example.".to_owned());
    let (size, source) = timeout(Duration::from_secs(1), peer.recv_from(&mut buffer))
        .await
        .unwrap()
        .unwrap();
    peer.send_to(&reply(&buffer[..size]), source).await.unwrap();
    assert_eq!(retry.await.unwrap().unwrap().id(), 904);
}

#[tokio::test]
async fn s05_admission_001_queued_worker_starts_peer_budget_after_active_timeout() {
    let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let resolver = Arc::new(
        UdpForwarder::new(
            peer.local_addr().unwrap(),
            OutboundSources::default(),
            limits(),
        )
        .unwrap(),
    );
    let client: IpAddr = "127.0.0.31".parse().unwrap();
    let first = Arc::clone(&resolver);
    let held = tokio::spawn(async move {
        first
            .resolve(
                &query_named(910, "held-timeout.example."),
                client,
                namespace(1),
                Instant::now() + Duration::from_millis(150),
            )
            .await
    });
    let mut buffer = [0; 4096];
    let _ = timeout(Duration::from_secs(1), peer.recv_from(&mut buffer))
        .await
        .unwrap()
        .unwrap();
    let second = Arc::clone(&resolver);
    let queued = tokio::spawn(async move {
        second
            .resolve(
                &query_named(911, "queued-after-timeout.example."),
                client,
                namespace(1),
                Instant::now() + Duration::from_millis(200),
            )
            .await
    });
    timeout(Duration::from_secs(1), async {
        while resolver.work_counts()
            != (WorkCounts {
                active: 1,
                queued: 1,
            })
        {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    assert!(matches!(
        held.await.unwrap(),
        Err(ResolveError::ClientWaitTimedOut)
    ));
    assert!(matches!(
        queued.await.unwrap(),
        Err(ResolveError::ClientWaitTimedOut)
    ));
    assert_eq!(
        resolver.work_counts(),
        WorkCounts {
            active: 1,
            queued: 1
        }
    );

    let (size, source) = timeout(Duration::from_secs(5), peer.recv_from(&mut buffer))
        .await
        .unwrap()
        .unwrap();
    let request = Message::from_vec(&buffer[..size]).unwrap();
    assert_eq!(
        request.queries[0].name,
        Name::from_ascii("queued-after-timeout.example.").unwrap()
    );
    peer.send_to(&reply(&buffer[..size]), source).await.unwrap();
    timeout(Duration::from_secs(1), async {
        while resolver.work_counts()
            != (WorkCounts {
                active: 0,
                queued: 0,
            })
        {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    let warm = resolver
        .resolve(
            &query_named(912, "queued-after-timeout.example."),
            client,
            namespace(1),
            Instant::now() + Duration::from_secs(1),
        )
        .await
        .unwrap();
    assert_eq!(warm.id(), 912);
    assert!(
        timeout(Duration::from_millis(50), peer.recv_from(&mut buffer))
            .await
            .is_err()
    );
}

#[tokio::test]
async fn s05_admission_001_byte_limit_rejects_cache_without_losing_client_answer() {
    let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut bounds = limits();
    bounds.cache.bytes = NonZeroUsize::new(1).unwrap();
    let forwarder = Arc::new(
        UdpForwarder::new(
            peer.local_addr().unwrap(),
            OutboundSources::default(),
            bounds,
        )
        .unwrap(),
    );
    let client_ip: IpAddr = "127.0.0.31".parse().unwrap();
    let mut buffer = [0; 4096];
    for id in [901, 902] {
        let worker = Arc::clone(&forwarder);
        let lookup = tokio::spawn(async move {
            worker
                .resolve(
                    &query(id),
                    client_ip,
                    namespace(1),
                    Instant::now() + Duration::from_secs(1),
                )
                .await
        });
        let (size, source) = timeout(Duration::from_secs(1), peer.recv_from(&mut buffer))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(Message::from_vec(&buffer[..size]).unwrap().metadata.id, id);
        peer.send_to(&reply(&buffer[..size]), source).await.unwrap();
        let response = lookup.await.unwrap().unwrap();
        assert_eq!(response.id(), id);
        assert_eq!(forwarder.cache_entries().await, 0);
    }
}

#[tokio::test]
async fn s05_sharing_001_one_peer_reply_is_rebound_to_both_live_callers() {
    let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let forwarder = UdpForwarder::new(
        peer.local_addr().unwrap(),
        OutboundSources::default(),
        limits(),
    )
    .unwrap();
    let monitor = forwarder.resource_monitor();
    let deadline = Instant::now() + Duration::from_secs(3);
    let lookup = |id| {
        let worker = forwarder.clone();
        tokio::spawn(async move {
            let request = query(id);
            let answer = worker
                .resolve(&request, Ipv4Addr::LOCALHOST.into(), namespace(1), deadline)
                .await
                .unwrap();
            assert!(answer.is_answer_to(&request));
            answer.encode_public().unwrap()
        })
    };
    let first = lookup(101);
    let mut buffer = [0; 4096];
    let (size, source) = timeout(Duration::from_secs(1), peer.recv_from(&mut buffer))
        .await
        .unwrap()
        .unwrap();
    let second = lookup(202);
    timeout(Duration::from_secs(1), async {
        while monitor.snapshot().waiters_in_use != 2 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    assert_eq!(monitor.snapshot().single_flights, Some(1));
    peer.send_to(&reply(&buffer[..size]), source).await.unwrap();
    let a = first.await.unwrap();
    let b = second.await.unwrap();
    assert_eq!(&a[..2], &101u16.to_be_bytes());
    assert_eq!(&b[..2], &202u16.to_be_bytes());
    assert_eq!(&a[2..], &b[2..]);
    assert_eq!(
        peer.try_recv_from(&mut buffer).unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
}

#[tokio::test]
async fn s05_sharing_001_later_caller_gets_one_shared_answer_after_first_times_out() {
    let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let forwarder = Arc::new(
        UdpForwarder::new(
            peer.local_addr().unwrap(),
            OutboundSources::default(),
            limits(),
        )
        .unwrap(),
    );
    let client_ip: IpAddr = "127.0.0.31".parse().unwrap();
    let first_query = query(101);
    let first_forwarder = Arc::clone(&forwarder);
    let first = tokio::spawn(async move {
        first_forwarder
            .resolve(
                &first_query,
                client_ip,
                namespace(1),
                Instant::now() + Duration::from_millis(250),
            )
            .await
    });
    let mut buffer = [0; 4096];
    let (size, source) = timeout(Duration::from_secs(1), peer.recv_from(&mut buffer))
        .await
        .unwrap()
        .unwrap();
    let upstream_wire = buffer[..size].to_vec();
    let second_query = query(202);
    let second_forwarder = Arc::clone(&forwarder);
    let second = tokio::spawn(async move {
        second_forwarder
            .resolve(
                &second_query,
                client_ip,
                namespace(1),
                Instant::now() + Duration::from_secs(2),
            )
            .await
    });
    assert!(matches!(
        first.await.unwrap(),
        Err(ResolveError::ClientWaitTimedOut)
    ));
    // The retained worker must not retry before the controlled peer releases.
    assert!(
        timeout(Duration::from_millis(50), peer.recv_from(&mut buffer))
            .await
            .is_err()
    );
    peer.send_to(&reply(&upstream_wire), source).await.unwrap();
    let second_answer = second.await.unwrap().unwrap();
    assert_eq!(second_answer.id(), 202);
    assert!(second_answer.is_answer_to(&query(202)));
    assert_eq!(forwarder.cache_entries().await, 1);

    let warm = forwarder
        .resolve(
            &query(303),
            client_ip,
            namespace(1),
            Instant::now() + Duration::from_secs(1),
        )
        .await
        .unwrap();
    assert_eq!(warm.id(), 303);
    assert!(
        timeout(Duration::from_millis(50), peer.recv_from(&mut buffer))
            .await
            .is_err()
    );
}

#[tokio::test]
async fn s05_admission_001_warm_view_bypasses_a_full_waiter_limit() {
    let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut bounds = limits();
    bounds.waiters = NonZeroUsize::new(1).unwrap();
    let forwarder = Arc::new(
        UdpForwarder::new(
            peer.local_addr().unwrap(),
            OutboundSources::default(),
            bounds,
        )
        .unwrap(),
    );
    let client_ip: IpAddr = "127.0.0.31".parse().unwrap();
    let seed_forwarder = Arc::clone(&forwarder);
    let seed = tokio::spawn(async move {
        seed_forwarder
            .resolve(
                &query(10),
                client_ip,
                namespace(1),
                Instant::now() + Duration::from_secs(2),
            )
            .await
    });
    let mut buffer = [0; 4096];
    let (size, source) = peer.recv_from(&mut buffer).await.unwrap();
    peer.send_to(&reply(&buffer[..size]), source).await.unwrap();
    assert_eq!(seed.await.unwrap().unwrap().id(), 10);

    let held_forwarder = Arc::clone(&forwarder);
    let held = tokio::spawn(async move {
        held_forwarder
            .resolve(
                &query(20),
                client_ip,
                namespace(2),
                Instant::now() + Duration::from_secs(2),
            )
            .await
    });
    let (size, source) = timeout(Duration::from_secs(1), peer.recv_from(&mut buffer))
        .await
        .unwrap()
        .unwrap();
    let held_wire = buffer[..size].to_vec();
    let warm = forwarder
        .resolve(
            &query(30),
            client_ip,
            namespace(1),
            Instant::now() + Duration::from_millis(100),
        )
        .await
        .unwrap();
    assert_eq!(warm.id(), 30);
    let mut no_rd = Message::from_vec(&query(31).encode_internal().unwrap()).unwrap();
    no_rd.metadata.recursion_desired = false;
    let no_rd = Datagram::decode(&no_rd.to_vec().unwrap()).unwrap();
    assert!(matches!(
        forwarder
            .resolve(
                &no_rd,
                client_ip,
                namespace(1),
                Instant::now() + Duration::from_millis(100),
            )
            .await,
        Err(ResolveError::InvalidQuery)
    ));
    assert!(matches!(
        forwarder
            .resolve(
                &query(40),
                client_ip,
                namespace(3),
                Instant::now() + Duration::from_millis(100),
            )
            .await,
        Err(ResolveError::Busy)
    ));
    peer.send_to(&reply(&held_wire), source).await.unwrap();
    assert_eq!(held.await.unwrap().unwrap().id(), 20);
    assert!(
        timeout(Duration::from_millis(50), peer.recv_from(&mut buffer))
            .await
            .is_err()
    );
}

#[tokio::test]
async fn capped_ecs_inputs_that_share_upstream_prefix_keep_distinct_flights() {
    let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut bounds = limits();
    bounds.active = NonZeroUsize::new(2).unwrap();
    bounds.max_ecs_v4 = 24;
    let forwarder = Arc::new(
        UdpForwarder::new(
            peer.local_addr().unwrap(),
            OutboundSources::default(),
            bounds,
        )
        .unwrap(),
    );
    let client_ip: IpAddr = "127.0.0.31".parse().unwrap();
    let mut calls = Vec::new();
    for (id, address) in [
        (101, Ipv4Addr::new(192, 0, 2, 0)),
        (202, Ipv4Addr::new(192, 0, 2, 128)),
    ] {
        let worker = Arc::clone(&forwarder);
        calls.push(tokio::spawn(async move {
            worker
                .resolve(
                    &ecs_query(id, address),
                    client_ip,
                    namespace(1),
                    Instant::now() + Duration::from_secs(2),
                )
                .await
        }));
    }
    let mut buffer = [0; 4096];
    let mut held = Vec::new();
    for _ in 0..2 {
        let (size, source) = timeout(Duration::from_secs(1), peer.recv_from(&mut buffer))
            .await
            .unwrap()
            .unwrap();
        let query = Datagram::decode(&buffer[..size]).unwrap();
        let ecs = query.request_ecs().unwrap().unwrap();
        assert_eq!(ecs.source_prefix, 24);
        assert_eq!(ecs.address, IpAddr::V4(Ipv4Addr::new(192, 0, 2, 0)));
        held.push((buffer[..size].to_vec(), source));
    }
    for (wire, source) in held {
        peer.send_to(&reply(&wire), source).await.unwrap();
    }
    let first = calls.remove(0).await.unwrap().unwrap();
    let second = calls.remove(0).await.unwrap().unwrap();
    assert_eq!((first.id(), second.id()), (101, 202));
    assert_eq!(first.ecs_option().unwrap().unwrap().source_prefix, 25);
    assert_eq!(second.ecs_option().unwrap().unwrap().source_prefix, 25);
}

#[tokio::test]
async fn malformed_late_udp_transaction_does_not_end_current_lookup() {
    let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let forwarder = Arc::new(
        UdpForwarder::new(
            peer.local_addr().unwrap(),
            OutboundSources::default(),
            limits(),
        )
        .unwrap(),
    );
    let worker = Arc::clone(&forwarder);
    let mut lookup = tokio::spawn(async move {
        worker
            .resolve(
                &query(502),
                "127.0.0.31".parse().unwrap(),
                namespace(1),
                Instant::now() + Duration::from_secs(1),
            )
            .await
    });
    let mut buffer = [0; 4096];
    let (size, source) = timeout(Duration::from_secs(1), peer.recv_from(&mut buffer))
        .await
        .unwrap()
        .unwrap();
    let current = reply(&buffer[..size]);
    peer.send_to(&[0x01, 0xf5, 0xff], source).await.unwrap();
    peer.send_to(&[0x01], source).await.unwrap();
    assert!(
        timeout(Duration::from_millis(50), &mut lookup)
            .await
            .is_err()
    );
    peer.send_to(&current, source).await.unwrap();
    assert_eq!(lookup.await.unwrap().unwrap().id(), 502);
    assert_eq!(forwarder.cache_entries().await, 1);
}

#[tokio::test]
async fn malformed_current_udp_transaction_fails_without_cache_admission() {
    let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let forwarder = Arc::new(
        UdpForwarder::new(
            peer.local_addr().unwrap(),
            OutboundSources::default(),
            limits(),
        )
        .unwrap(),
    );
    let worker = Arc::clone(&forwarder);
    let lookup = tokio::spawn(async move {
        worker
            .resolve(
                &query(502),
                "127.0.0.31".parse().unwrap(),
                namespace(1),
                Instant::now() + Duration::from_secs(1),
            )
            .await
    });
    let mut buffer = [0; 4096];
    let (_, source) = timeout(Duration::from_secs(1), peer.recv_from(&mut buffer))
        .await
        .unwrap()
        .unwrap();
    peer.send_to(&[0x01, 0xf6, 0xff], source).await.unwrap();
    assert!(matches!(
        lookup.await.unwrap(),
        Err(ResolveError::Wire(WireError::InvalidMessage))
    ));
    assert_eq!(forwarder.cache_entries().await, 0);
}

#[tokio::test]
async fn stale_udp_transaction_is_ignored_until_the_fresh_answer_arrives() {
    let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let forwarder = Arc::new(
        UdpForwarder::new(
            peer.local_addr().unwrap(),
            OutboundSources::default(),
            limits(),
        )
        .unwrap(),
    );
    let worker = Arc::clone(&forwarder);
    let mut lookup = tokio::spawn(async move {
        worker
            .resolve(
                &query(502),
                "127.0.0.31".parse().unwrap(),
                namespace(1),
                Instant::now() + Duration::from_secs(1),
            )
            .await
    });
    let mut buffer = [0; 4096];
    let (size, source) = timeout(Duration::from_secs(1), peer.recv_from(&mut buffer))
        .await
        .unwrap()
        .unwrap();
    let current = reply(&buffer[..size]);
    let mut stale = Message::from_vec(&current).unwrap();
    stale.metadata.id = 501;
    peer.send_to(&stale.to_vec().unwrap(), source)
        .await
        .unwrap();
    assert!(
        timeout(Duration::from_millis(50), &mut lookup)
            .await
            .is_err()
    );
    peer.send_to(&current, source).await.unwrap();
    let response = lookup.await.unwrap().unwrap();
    assert_eq!(response.id(), 502);
    assert_eq!(forwarder.cache_entries().await, 1);
}

#[tokio::test]
async fn s05_sharing_002_expired_worker_releases_capacity_for_fresh_lookup() {
    let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let forwarder = Arc::new(
        UdpForwarder::new(
            peer.local_addr().unwrap(),
            OutboundSources::default(),
            limits(),
        )
        .unwrap(),
    );
    let client_ip: IpAddr = "127.0.0.31".parse().unwrap();
    let first_forwarder = Arc::clone(&forwarder);
    let first = tokio::spawn(async move {
        first_forwarder
            .resolve(
                &query(601),
                client_ip,
                namespace(1),
                Instant::now() + Duration::from_millis(150),
            )
            .await
    });
    let mut buffer = [0; 4096];
    let (size, old_source) = timeout(Duration::from_secs(1), peer.recv_from(&mut buffer))
        .await
        .unwrap()
        .unwrap();
    let old_wire = buffer[..size].to_vec();
    let old_started = Instant::now();
    assert!(matches!(
        first.await.unwrap(),
        Err(ResolveError::ClientWaitTimedOut)
    ));
    assert_eq!(forwarder.cache_entries().await, 0);

    // The worker has a four-second budget that starts no later than its
    // first upstream attempt. Give its registry cleanup a small margin.
    sleep_until(old_started + Duration::from_millis(4100)).await;
    let next_forwarder = Arc::clone(&forwarder);
    let mut next = tokio::spawn(async move {
        next_forwarder
            .resolve(
                &query(602),
                client_ip,
                namespace(1),
                Instant::now() + Duration::from_secs(1),
            )
            .await
    });
    let (size, new_source) = timeout(Duration::from_secs(1), peer.recv_from(&mut buffer))
        .await
        .unwrap()
        .unwrap();
    let new_wire = buffer[..size].to_vec();
    assert_eq!(Message::from_vec(&new_wire).unwrap().metadata.id, 602);
    peer.send_to(&reply(&old_wire), old_source).await.unwrap();
    assert!(timeout(Duration::from_millis(50), &mut next).await.is_err());
    peer.send_to(&reply(&new_wire), new_source).await.unwrap();
    assert_eq!(next.await.unwrap().unwrap().id(), 602);
    assert_eq!(forwarder.cache_entries().await, 1);
}
