use std::net::{IpAddr, Ipv4Addr};
use std::num::NonZeroUsize;
use std::time::Duration;

use hickory_proto::op::{Edns, Message, MessageType, OpCode, Query, ResponseCode};
use hickory_proto::rr::rdata::opt::{ClientSubnet, EdnsCode, EdnsOption};
use hickory_proto::rr::rdata::{A, SOA, TSIG, tsig::TsigAlgorithm};
use hickory_proto::rr::{Name, RData, Record, RecordType};
use tdns_cache::{CacheLimits, Namespace};
use tdns_resolver::{
    ForwarderLimits, MAX_MULTI_TARGETS, PeerProtocol, ResolveError, StalePolicy, UdpForwarder,
    resolve_first_success,
};
use tdns_transport::OutboundSources;
use tdns_wire::datagram::Datagram;
use tokio::net::{TcpListener, UdpSocket};
use tokio::time::{Instant, timeout};

#[tokio::test]
async fn s05_multi_cap_resolver_rejects_target_count_above_mask_width() {
    assert_eq!(MAX_MULTI_TARGETS, u64::BITS as usize);
    let peer = UdpForwarder::new(
        "127.0.0.1:9".parse().unwrap(),
        OutboundSources::default(),
        limits(),
    )
    .unwrap();
    let candidates = vec![(peer, namespace(1)); MAX_MULTI_TARGETS + 1];
    let result = resolve_first_success(
        candidates,
        &query(43_064),
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        Instant::now() + Duration::from_secs(1),
    )
    .await;
    assert!(matches!(result, Err(ResolveError::InvalidLimits)));
}

/// Prove the 65-target rejection leaves the shared resolver usable, then
/// exercise the last accepted mask indices with real UDP sends and replies.
#[tokio::test]
async fn s05_multi_cap_63_and_64_targets_dispatch_and_recover_after_65_rejection() {
    let peer_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut capacity = limits();
    capacity.active = NonZeroUsize::new(MAX_MULTI_TARGETS).unwrap();
    let peer = UdpForwarder::new(
        peer_socket.local_addr().unwrap(),
        OutboundSources::default(),
        capacity,
    )
    .unwrap();

    let invalid = resolve_first_success(
        vec![(peer.clone(), namespace(1)); MAX_MULTI_TARGETS + 1],
        &query_with_unknown_option(43_065, 65065),
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        Instant::now() + Duration::from_secs(2),
    )
    .await;
    assert!(matches!(invalid, Err(ResolveError::InvalidLimits)));
    let mut wire = [0; 4096];
    assert!(
        timeout(Duration::from_millis(30), peer_socket.recv_from(&mut wire))
            .await
            .is_err()
    );

    for (count, id, option, route_base) in [
        (MAX_MULTI_TARGETS - 1, 43_066, 65066, 100),
        (MAX_MULTI_TARGETS, 43_067, 65067, 1_000),
    ] {
        let query = query_with_unknown_option(id, option);
        let expected_questions = Message::from_vec(&query.encode_internal().unwrap())
            .unwrap()
            .queries;
        let task = tokio::spawn({
            let candidates = (0..count)
                .map(|index| (peer.clone(), namespace(index as u64 + route_base)))
                .collect();
            async move {
                resolve_first_success(
                    candidates,
                    &query,
                    IpAddr::V4(Ipv4Addr::LOCALHOST),
                    Instant::now() + Duration::from_secs(2),
                )
                .await
            }
        });

        let mut first = None;
        for observed in 0..count {
            let (size, source) = timeout(Duration::from_secs(1), peer_socket.recv_from(&mut wire))
                .await
                .unwrap_or_else(|_| {
                    panic!("received {observed} of {count} admitted target queries")
                })
                .unwrap();
            let request = Message::from_vec(&wire[..size]).unwrap();
            assert_eq!(request.metadata.id, id);
            assert_eq!(request.queries, expected_questions);
            assert_eq!(
                request
                    .edns
                    .as_ref()
                    .unwrap()
                    .options()
                    .get(EdnsCode::Unknown(option)),
                Some(&EdnsOption::Unknown(option, vec![option as u8]))
            );
            first.get_or_insert_with(|| (wire[..size].to_vec(), source));
        }

        let (request, source) = first.unwrap();
        peer_socket
            .send_to(&answer(&request, Ipv4Addr::new(192, 0, 2, 63)), source)
            .await
            .unwrap();
        let result = task.await.unwrap().unwrap();
        let response = Message::from_vec(&result.encode_public().unwrap()).unwrap();
        assert_eq!(response.metadata.id, id);
        assert_eq!(
            response.answers[0].data,
            RData::A(A(Ipv4Addr::new(192, 0, 2, 63)))
        );
    }
}

/// A saturated legal route must release bounded work so a competing route
/// can dispatch and complete without leaking active or queued permits.
#[tokio::test]
async fn s05_multi_cap_competing_route_recovers_after_saturated_fanout() {
    let saturated_peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let competing_peers = [
        UdpSocket::bind("127.0.0.1:0").await.unwrap(),
        UdpSocket::bind("127.0.0.1:0").await.unwrap(),
    ];
    let mut capacity = limits();
    capacity.active = NonZeroUsize::new(MAX_MULTI_TARGETS).unwrap();
    let first = UdpForwarder::new(
        saturated_peer.local_addr().unwrap(),
        OutboundSources::default(),
        capacity,
    )
    .unwrap();
    let saturated = (0..MAX_MULTI_TARGETS)
        .map(|index| (first.clone(), namespace(index as u64 + 2_000)))
        .collect();
    let saturated_query = query_with_unknown_option(43_070, 65070);
    let saturated_task = tokio::spawn({
        let query = saturated_query.clone();
        async move {
            resolve_first_success(
                saturated,
                &query,
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                Instant::now() + Duration::from_secs(3),
            )
            .await
        }
    });
    let mut wire = [0; 4096];
    let mut saturated_requests = Vec::with_capacity(MAX_MULTI_TARGETS);
    for _ in 0..MAX_MULTI_TARGETS {
        let (size, source) = timeout(Duration::from_secs(2), saturated_peer.recv_from(&mut wire))
            .await
            .unwrap()
            .unwrap();
        let request = Message::from_vec(&wire[..size]).unwrap();
        assert_eq!(request.metadata.id, 43_070);
        saturated_requests.push((wire[..size].to_vec(), source));
    }

    let second = first
        .for_peer(competing_peers[0].local_addr().unwrap(), PeerProtocol::Udp)
        .unwrap();
    let third = first
        .for_peer(competing_peers[1].local_addr().unwrap(), PeerProtocol::Udp)
        .unwrap();
    let competing = vec![(second, namespace(3_000)), (third, namespace(3_001))];
    let competing_query = query_with_unknown_option(43_071, 65071);
    let competing_task = tokio::spawn({
        let query = competing_query.clone();
        async move {
            resolve_first_success(
                competing,
                &query,
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                Instant::now() + Duration::from_secs(3),
            )
            .await
        }
    });
    timeout(Duration::from_secs(1), async {
        while first.work_counts().queued < 2 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    for peer in &competing_peers {
        assert!(
            timeout(Duration::from_millis(20), peer.recv_from(&mut wire))
                .await
                .is_err()
        );
    }

    let (release_packet, release_source) = &saturated_requests[0];
    saturated_peer
        .send_to(
            &answer(release_packet, Ipv4Addr::new(192, 0, 2, 70)),
            release_source,
        )
        .await
        .unwrap();
    let saturated_result = saturated_task.await.unwrap().unwrap();
    assert_eq!(saturated_result.id(), 43_070);

    let mut competing_requests = Vec::new();
    for peer in &competing_peers {
        let (size, source) = timeout(Duration::from_secs(2), peer.recv_from(&mut wire))
            .await
            .unwrap()
            .unwrap();
        let request = Message::from_vec(&wire[..size]).unwrap();
        assert_eq!(request.metadata.id, 43_071);
        competing_requests.push((wire[..size].to_vec(), source));
    }
    let (release_packet, release_source) = &competing_requests[0];
    competing_peers[0]
        .send_to(
            &answer(release_packet, Ipv4Addr::new(192, 0, 2, 71)),
            release_source,
        )
        .await
        .unwrap();
    let competing_result = competing_task.await.unwrap().unwrap();
    assert_eq!(competing_result.id(), 43_071);
    assert_eq!(first.work_counts().active, 0);
    assert_eq!(first.work_counts().queued, 0);

    let recovered_query = query_with_unknown_option(43_072, 65072);
    let recovered = tokio::spawn({
        let first = first.clone();
        let query = recovered_query.clone();
        async move {
            resolve_first_success(
                vec![(first, namespace(3_100))],
                &query,
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                Instant::now() + Duration::from_secs(2),
            )
            .await
        }
    });
    let (size, source) = timeout(Duration::from_secs(1), saturated_peer.recv_from(&mut wire))
        .await
        .unwrap()
        .unwrap();
    let recovered_packet = wire[..size].to_vec();
    assert_eq!(
        Message::from_vec(&recovered_packet).unwrap().metadata.id,
        43_072
    );
    saturated_peer
        .send_to(
            &answer(&recovered_packet, Ipv4Addr::new(192, 0, 2, 72)),
            source,
        )
        .await
        .unwrap();
    assert_eq!(recovered.await.unwrap().unwrap().id(), 43_072);
    assert_eq!(first.work_counts().active, 0);
    assert_eq!(first.work_counts().queued, 0);
}

#[tokio::test]
async fn identical_clients_share_a_route_worker_after_the_first_wait_expires() {
    let peers = [
        UdpSocket::bind("127.0.0.1:0").await.unwrap(),
        UdpSocket::bind("127.0.0.1:0").await.unwrap(),
    ];
    let first = UdpForwarder::new(
        peers[0].local_addr().unwrap(),
        OutboundSources::default(),
        limits(),
    )
    .unwrap();
    let second = first
        .for_peer(peers[1].local_addr().unwrap(), PeerProtocol::Udp)
        .unwrap();
    let selected = vec![(first.clone(), namespace(1)), (second, namespace(2))];
    let first_query = query(43000);
    let first_wait = tokio::spawn({
        let selected = selected.clone();
        async move {
            resolve_first_success(
                selected,
                &first_query,
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                Instant::now() + Duration::from_millis(220),
            )
            .await
        }
    });
    let mut buffer = [0; 4096];
    let mut upstream = Vec::new();
    for peer in &peers {
        let (size, source) = timeout(Duration::from_secs(1), peer.recv_from(&mut buffer))
            .await
            .unwrap()
            .unwrap();
        upstream.push((buffer[..size].to_vec(), source));
    }
    tokio::time::sleep(Duration::from_millis(50)).await;
    let second_query = query(43001);
    let second_wait = tokio::spawn({
        let selected = selected.clone();
        async move {
            resolve_first_success(
                selected,
                &second_query,
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                Instant::now() + Duration::from_secs(2),
            )
            .await
            .unwrap()
        }
    });
    assert!(matches!(
        first_wait.await.unwrap(),
        Err(ResolveError::ClientWaitTimedOut)
    ));
    for peer in &peers {
        assert!(
            timeout(Duration::from_millis(30), peer.recv_from(&mut buffer))
                .await
                .is_err()
        );
    }
    peers[1]
        .send_to(
            &answer(&upstream[1].0, Ipv4Addr::new(192, 0, 2, 12)),
            upstream[1].1,
        )
        .await
        .unwrap();
    let second_answer = second_wait.await.unwrap();
    assert_eq!(second_answer.id(), 43001);
    let decoded = Message::from_vec(&second_answer.encode_public().unwrap()).unwrap();
    assert_eq!(
        decoded.answers[0].data,
        RData::A(A(Ipv4Addr::new(192, 0, 2, 12)))
    );
    let warm = resolve_first_success(
        selected,
        &query(43002),
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        Instant::now() + Duration::from_secs(1),
    )
    .await
    .unwrap();
    assert_eq!(warm.id(), 43002);
    for peer in &peers {
        assert!(
            timeout(Duration::from_millis(30), peer.recv_from(&mut buffer))
                .await
                .is_err()
        );
    }
    assert_eq!(first.cache_entries().await, 1);
}

#[tokio::test]
async fn routes_with_one_common_peer_keep_separate_flights() {
    let peers = [
        UdpSocket::bind("127.0.0.1:0").await.unwrap(),
        UdpSocket::bind("127.0.0.1:0").await.unwrap(),
        UdpSocket::bind("127.0.0.1:0").await.unwrap(),
    ];
    let mut capacity = limits();
    capacity.active = NonZeroUsize::new(4).unwrap();
    let common = UdpForwarder::new(
        peers[0].local_addr().unwrap(),
        OutboundSources::default(),
        capacity,
    )
    .unwrap();
    let left = common
        .for_peer(peers[1].local_addr().unwrap(), PeerProtocol::Udp)
        .unwrap();
    let right = common
        .for_peer(peers[2].local_addr().unwrap(), PeerProtocol::Udp)
        .unwrap();
    let left_wait = tokio::spawn({
        let selected = vec![(common.clone(), namespace(1)), (left, namespace(2))];
        async move {
            resolve_first_success(
                selected,
                &query(44000),
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                Instant::now() + Duration::from_secs(2),
            )
            .await
            .unwrap()
        }
    });
    let right_wait = tokio::spawn({
        let selected = vec![(common, namespace(1)), (right, namespace(3))];
        async move {
            resolve_first_success(
                selected,
                &query(44001),
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                Instant::now() + Duration::from_secs(2),
            )
            .await
            .unwrap()
        }
    });
    let mut buffer = [0; 4096];
    for _ in 0..2 {
        timeout(Duration::from_secs(1), peers[0].recv_from(&mut buffer))
            .await
            .unwrap()
            .unwrap();
    }
    let mut responses = Vec::new();
    for (index, peer) in peers.iter().enumerate().skip(1) {
        let (size, source) = timeout(Duration::from_secs(1), peer.recv_from(&mut buffer))
            .await
            .unwrap()
            .unwrap();
        responses.push((
            index,
            answer(&buffer[..size], Ipv4Addr::new(192, 0, 2, 10 + index as u8)),
            source,
        ));
    }
    for (index, response, source) in responses {
        peers[index].send_to(&response, source).await.unwrap();
    }
    let left_answer =
        Message::from_vec(&left_wait.await.unwrap().encode_public().unwrap()).unwrap();
    let right_answer =
        Message::from_vec(&right_wait.await.unwrap().encode_public().unwrap()).unwrap();
    assert_eq!(left_answer.metadata.id, 44000);
    assert_eq!(right_answer.metadata.id, 44001);
    assert_eq!(
        left_answer.answers[0].data,
        RData::A(A(Ipv4Addr::new(192, 0, 2, 11)))
    );
    assert_eq!(
        right_answer.answers[0].data,
        RData::A(A(Ipv4Addr::new(192, 0, 2, 12)))
    );
}

#[tokio::test]
async fn sole_expired_caller_leaves_multi_target_worker_to_fill_cache() {
    let peers = [
        UdpSocket::bind("127.0.0.1:0").await.unwrap(),
        UdpSocket::bind("127.0.0.1:0").await.unwrap(),
    ];
    let first = UdpForwarder::new(
        peers[0].local_addr().unwrap(),
        OutboundSources::default(),
        limits(),
    )
    .unwrap();
    let second = first
        .for_peer(peers[1].local_addr().unwrap(), PeerProtocol::Udp)
        .unwrap();
    let selected = vec![(first.clone(), namespace(1)), (second, namespace(2))];
    let wait = tokio::spawn({
        let selected = selected.clone();
        async move {
            resolve_first_success(
                selected,
                &query(45000),
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                Instant::now() + Duration::from_millis(150),
            )
            .await
        }
    });
    let mut buffer = [0; 4096];
    let mut second_query = Vec::new();
    let mut second_source = None;
    for (index, peer) in peers.iter().enumerate() {
        let (size, source) = timeout(Duration::from_secs(1), peer.recv_from(&mut buffer))
            .await
            .unwrap()
            .unwrap();
        if index == 1 {
            second_query = buffer[..size].to_vec();
            second_source = Some(source);
        }
    }
    assert!(matches!(
        wait.await.unwrap(),
        Err(ResolveError::ClientWaitTimedOut)
    ));
    peers[1]
        .send_to(
            &answer(&second_query, Ipv4Addr::new(192, 0, 2, 12)),
            second_source.unwrap(),
        )
        .await
        .unwrap();
    timeout(Duration::from_secs(1), async {
        while first.cache_entries().await == 0 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    let warm = resolve_first_success(
        selected,
        &query(45001),
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        Instant::now() + Duration::from_secs(1),
    )
    .await
    .unwrap();
    assert_eq!(warm.id(), 45001);
    let decoded = Message::from_vec(&warm.encode_public().unwrap()).unwrap();
    assert_eq!(
        decoded.answers[0].data,
        RData::A(A(Ipv4Addr::new(192, 0, 2, 12)))
    );
    for peer in &peers {
        assert!(
            timeout(Duration::from_millis(30), peer.recv_from(&mut buffer))
                .await
                .is_err()
        );
    }
}

#[tokio::test]
async fn exhausted_multi_target_worker_reports_peer_timeout() {
    let peers = [
        UdpSocket::bind("127.0.0.1:0").await.unwrap(),
        UdpSocket::bind("127.0.0.1:0").await.unwrap(),
    ];
    let first = UdpForwarder::new(
        peers[0].local_addr().unwrap(),
        OutboundSources::default(),
        limits(),
    )
    .unwrap();
    let second = first
        .for_peer(peers[1].local_addr().unwrap(), PeerProtocol::Udp)
        .unwrap();
    let task = tokio::spawn(async move {
        resolve_first_success(
            vec![(first, namespace(1)), (second, namespace(2))],
            &query(46000),
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            Instant::now() + Duration::from_secs(6),
        )
        .await
    });
    let mut buffer = [0; 4096];
    for peer in &peers {
        timeout(Duration::from_secs(1), peer.recv_from(&mut buffer))
            .await
            .unwrap()
            .unwrap();
    }
    let result = timeout(Duration::from_secs(5), task)
        .await
        .unwrap()
        .unwrap();
    assert!(matches!(result, Err(ResolveError::TimedOut)));
}

#[tokio::test]
async fn invalid_udp_reply_cannot_mask_another_peers_io_failure() {
    mixed_invalid_and_io_failure(false).await;
    mixed_invalid_and_io_failure(true).await;
}

async fn mixed_invalid_and_io_failure(invalid_first: bool) {
    let udp_peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let tcp_peer = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let first = UdpForwarder::new(
        udp_peer.local_addr().unwrap(),
        OutboundSources::default(),
        limits(),
    )
    .unwrap();
    let second = first
        .for_peer(tcp_peer.local_addr().unwrap(), PeerProtocol::Tcp)
        .unwrap();
    let selected = vec![(first.clone(), namespace(1)), (second, namespace(2))];
    let first_call = tokio::spawn({
        let selected = selected.clone();
        async move {
            resolve_first_success(
                selected,
                &query(46010),
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                Instant::now() + Duration::from_secs(2),
            )
            .await
        }
    });
    let mut buffer = [0; 4096];
    let (size, source) = timeout(Duration::from_secs(1), udp_peer.recv_from(&mut buffer))
        .await
        .unwrap()
        .unwrap();
    let outbound = buffer[..size].to_vec();
    let outbound_query = Message::from_vec(&outbound).unwrap();
    assert!(
        outbound_query
            .edns
            .as_ref()
            .is_none_or(|edns| { edns.options().get(EdnsCode::Subnet).is_none() })
    );
    let (stream, _) = timeout(Duration::from_secs(1), tcp_peer.accept())
        .await
        .unwrap()
        .unwrap();
    let mut stream = Some(stream);
    if !invalid_first {
        drop(stream.take());
        timeout(Duration::from_secs(1), async {
            while first.work_counts().active != 1 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
    }
    let mut invalid = Message::from_vec(&answer(&outbound, Ipv4Addr::new(192, 0, 2, 10))).unwrap();
    let mut edns = Edns::new();
    edns.options_mut()
        .insert(EdnsOption::Subnet(ClientSubnet::new(
            Ipv4Addr::new(198, 51, 100, 0).into(),
            24,
            24,
        )));
    invalid.set_edns(edns);
    udp_peer
        .send_to(&invalid.to_vec().unwrap(), source)
        .await
        .unwrap();
    if invalid_first {
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(!first_call.is_finished());
        drop(stream.take());
    }
    let first_result = first_call.await.unwrap();
    assert!(
        matches!(&first_result, Err(ResolveError::Io(_))),
        "{first_result:?}"
    );

    let second_call = tokio::spawn(async move {
        resolve_first_success(
            selected,
            &query(46011),
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            Instant::now() + Duration::from_secs(2),
        )
        .await
    });
    let (size, source) = timeout(Duration::from_secs(1), udp_peer.recv_from(&mut buffer))
        .await
        .unwrap()
        .unwrap();
    let (stream, _) = timeout(Duration::from_secs(1), tcp_peer.accept())
        .await
        .unwrap()
        .unwrap();
    drop(stream);
    udp_peer
        .send_to(
            &answer(&buffer[..size], Ipv4Addr::new(192, 0, 2, 20)),
            source,
        )
        .await
        .unwrap();
    let result = second_call.await.unwrap().unwrap();
    let response = Message::from_vec(&result.encode_public().unwrap()).unwrap();
    assert_eq!(response.metadata.id, 46011);
    assert_eq!(
        response.answers[0].data,
        RData::A(A(Ipv4Addr::new(192, 0, 2, 20)))
    );
}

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
            entries: NonZeroUsize::new(8).unwrap(),
            bytes: NonZeroUsize::new(16 * 1024).unwrap(),
        },
        active: NonZeroUsize::new(2).unwrap(),
        waiters: NonZeroUsize::new(4).unwrap(),
        udp_payload: 1232,
        max_ecs_v4: 24,
        max_ecs_v6: 56,
    }
}

fn query(id: u16) -> Datagram {
    let mut message = Message::new(id, MessageType::Query, OpCode::Query);
    message.metadata.recursion_desired = true;
    message.add_query(Query::query(
        Name::from_ascii("simultaneous.lab.example.com.").unwrap(),
        RecordType::A,
    ));
    Datagram::decode(&message.to_vec().unwrap()).unwrap()
}

/// Builds an unsigned query with one opaque EDNS option for worker-key isolation.
fn query_with_unknown_option(id: u16, code: u16) -> Datagram {
    let mut message = Message::from_vec(&query(id).encode_internal().unwrap()).unwrap();
    let mut edns = Edns::new();
    edns.set_max_payload(1232);
    edns.options_mut()
        .insert(EdnsOption::Unknown(code, vec![code as u8]));
    message.set_edns(edns);
    Datagram::decode(&message.to_vec().unwrap()).unwrap()
}

/// Builds a TSIG-bearing query to verify signed requests never enter shared work.
fn signed_query(id: u16) -> Datagram {
    let mut message = Message::from_vec(&query(id).encode_internal().unwrap()).unwrap();
    let signature = TSIG::new(
        TsigAlgorithm::HmacSha256,
        1,
        300,
        vec![0; 32],
        id,
        None,
        Vec::new(),
    );
    let mut record = Record::from_rdata(
        Name::from_ascii("fixture-key.example.").unwrap(),
        0,
        RData::TSIG(signature),
    );
    record.dns_class = hickory_proto::rr::DNSClass::ANY;
    message.add_additional(record);
    Datagram::decode(&message.to_vec().unwrap()).unwrap()
}

#[tokio::test]
async fn s05_sharing_001_signed_multi_target_query_is_rejected_before_fanout() {
    let peers = [
        UdpSocket::bind("127.0.0.1:0").await.unwrap(),
        UdpSocket::bind("127.0.0.1:0").await.unwrap(),
    ];
    let first = UdpForwarder::new(
        peers[0].local_addr().unwrap(),
        OutboundSources::default(),
        limits(),
    )
    .unwrap();
    let second = first
        .for_peer(peers[1].local_addr().unwrap(), PeerProtocol::Udp)
        .unwrap();
    let route = vec![(first, namespace(1)), (second, namespace(2))];

    let result = resolve_first_success(
        route,
        &signed_query(51000),
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        Instant::now() + Duration::from_secs(1),
    )
    .await;
    assert!(matches!(result, Err(ResolveError::InvalidQuery)));

    for peer in &peers {
        let mut buffer = [0; 512];
        assert!(
            timeout(Duration::from_millis(30), peer.recv_from(&mut buffer))
                .await
                .is_err(),
            "a signed request must not enter the unsigned shared-worker path"
        );
    }
}

#[tokio::test]
async fn s05_sharing_001_distinct_edns_options_keep_separate_multi_target_workers() {
    let peers = [
        UdpSocket::bind("127.0.0.1:0").await.unwrap(),
        UdpSocket::bind("127.0.0.1:0").await.unwrap(),
    ];
    let mut forwarding_limits = limits();
    forwarding_limits.active = NonZeroUsize::new(4).unwrap();
    let first = UdpForwarder::new(
        peers[0].local_addr().unwrap(),
        OutboundSources::default(),
        forwarding_limits,
    )
    .unwrap();
    let second = first
        .for_peer(peers[1].local_addr().unwrap(), PeerProtocol::Udp)
        .unwrap();
    let route = vec![(first, namespace(1)), (second, namespace(1))];
    let client = IpAddr::V4(Ipv4Addr::LOCALHOST);
    let first_query = query_with_unknown_option(51001, 65001);
    let second_query = query_with_unknown_option(51002, 65002);
    let first_task = tokio::spawn({
        let route = route.clone();
        async move {
            resolve_first_success(
                route,
                &first_query,
                client,
                Instant::now() + Duration::from_secs(2),
            )
            .await
        }
    });
    let second_task = tokio::spawn({
        let route = route.clone();
        async move {
            resolve_first_success(
                route,
                &second_query,
                client,
                Instant::now() + Duration::from_secs(2),
            )
            .await
        }
    });

    let mut observed = [Vec::new(), Vec::new()];
    for (index, peer) in peers.iter().enumerate() {
        for _ in 0..2 {
            let mut buffer = [0; 4096];
            let (size, source) = timeout(Duration::from_secs(1), peer.recv_from(&mut buffer))
                .await
                .unwrap()
                .unwrap();
            observed[index].push((buffer[..size].to_vec(), source));
        }
    }

    let mut ids = Vec::new();
    let mut option_codes = Vec::new();
    for (wire, _) in &observed[0] {
        let upstream = Message::from_vec(wire).unwrap();
        ids.push(upstream.metadata.id);
        option_codes.push(
            upstream
                .edns
                .as_ref()
                .unwrap()
                .options()
                .as_ref()
                .iter()
                .find_map(|(code, _)| match code {
                    EdnsCode::Unknown(code) => Some(*code),
                    _ => None,
                })
                .unwrap(),
        );
    }
    ids.sort_unstable();
    option_codes.sort_unstable();
    assert_eq!(ids, [51001, 51002]);
    assert_eq!(option_codes, [65001, 65002]);

    for (wire, source) in &observed[0] {
        let address = match Message::from_vec(wire).unwrap().metadata.id {
            51001 => Ipv4Addr::new(192, 0, 2, 61),
            51002 => Ipv4Addr::new(192, 0, 2, 62),
            id => panic!("unexpected upstream transaction ID {id}"),
        };
        peers[0]
            .send_to(&answer(wire, address), *source)
            .await
            .unwrap();
    }

    let first_answer =
        Message::from_vec(&first_task.await.unwrap().unwrap().encode_public().unwrap()).unwrap();
    let second_answer =
        Message::from_vec(&second_task.await.unwrap().unwrap().encode_public().unwrap()).unwrap();
    assert_eq!(first_answer.metadata.id, 51001);
    assert_eq!(
        first_answer.answers[0].data,
        RData::A(A(Ipv4Addr::new(192, 0, 2, 61)))
    );
    assert_eq!(second_answer.metadata.id, 51002);
    assert_eq!(
        second_answer.answers[0].data,
        RData::A(A(Ipv4Addr::new(192, 0, 2, 62)))
    );
}

#[tokio::test]
async fn s05_sharing_001_distinct_policy_views_keep_separate_multi_target_workers() {
    let peers = [
        UdpSocket::bind("127.0.0.1:0").await.unwrap(),
        UdpSocket::bind("127.0.0.1:0").await.unwrap(),
    ];
    let mut forwarding_limits = limits();
    forwarding_limits.active = NonZeroUsize::new(4).unwrap();
    let first = UdpForwarder::new(
        peers[0].local_addr().unwrap(),
        OutboundSources::default(),
        forwarding_limits,
    )
    .unwrap();
    let second = first
        .for_peer(peers[1].local_addr().unwrap(), PeerProtocol::Udp)
        .unwrap();
    let view_one = namespace(1);
    let view_two = Namespace {
        policy_view: 2,
        ..view_one
    };
    let routes = [
        vec![(first.clone(), view_one), (second.clone(), view_one)],
        vec![(first, view_two), (second, view_two)],
    ];
    let client = IpAddr::V4(Ipv4Addr::LOCALHOST);
    let first_query = query(51101);
    let second_query = query(51102);
    let first_task = tokio::spawn({
        let route = routes[0].clone();
        async move {
            resolve_first_success(
                route,
                &first_query,
                client,
                Instant::now() + Duration::from_secs(2),
            )
            .await
        }
    });
    let second_task = tokio::spawn({
        let route = routes[1].clone();
        async move {
            resolve_first_success(
                route,
                &second_query,
                client,
                Instant::now() + Duration::from_secs(2),
            )
            .await
        }
    });

    let mut observed = [Vec::new(), Vec::new()];
    for (index, peer) in peers.iter().enumerate() {
        for _ in 0..2 {
            let mut buffer = [0; 4096];
            let (size, source) = timeout(Duration::from_secs(1), peer.recv_from(&mut buffer))
                .await
                .unwrap()
                .unwrap();
            observed[index].push((buffer[..size].to_vec(), source));
        }
    }

    let mut ids = observed[0]
        .iter()
        .map(|(wire, _)| Message::from_vec(wire).unwrap().metadata.id)
        .collect::<Vec<_>>();
    ids.sort_unstable();
    assert_eq!(ids, [51101, 51102]);
    for (wire, source) in &observed[0] {
        let address = match Message::from_vec(wire).unwrap().metadata.id {
            51101 => Ipv4Addr::new(192, 0, 2, 71),
            51102 => Ipv4Addr::new(192, 0, 2, 72),
            id => panic!("unexpected upstream transaction ID {id}"),
        };
        peers[0]
            .send_to(&answer(wire, address), *source)
            .await
            .unwrap();
    }

    let first_answer =
        Message::from_vec(&first_task.await.unwrap().unwrap().encode_public().unwrap()).unwrap();
    let second_answer =
        Message::from_vec(&second_task.await.unwrap().unwrap().encode_public().unwrap()).unwrap();
    assert_eq!(first_answer.metadata.id, 51101);
    assert_eq!(
        first_answer.answers[0].data,
        RData::A(A(Ipv4Addr::new(192, 0, 2, 71)))
    );
    assert_eq!(second_answer.metadata.id, 51102);
    assert_eq!(
        second_answer.answers[0].data,
        RData::A(A(Ipv4Addr::new(192, 0, 2, 72)))
    );
}

fn stale_query(id: u16) -> Datagram {
    let mut message = Message::from_vec(&query(id).encode_public().unwrap()).unwrap();
    message.set_edns(Edns::new());
    Datagram::decode(&message.to_vec().unwrap()).unwrap()
}

fn stale_ede_code(message: &Message) -> Option<u16> {
    let EdnsOption::Unknown(15, data) = message
        .edns
        .as_ref()?
        .options()
        .get(EdnsCode::Unknown(15))?
    else {
        panic!("unexpected stale EDE representation");
    };
    Some(u16::from_be_bytes([data[0], data[1]]))
}

fn negative_answer(packet: &[u8]) -> Vec<u8> {
    let request = Message::from_vec(packet).unwrap();
    let mut reply = Message::new(
        request.metadata.id,
        MessageType::Response,
        request.metadata.op_code,
    );
    reply.queries.clone_from(&request.queries);
    reply.metadata.response_code = ResponseCode::NXDomain;
    reply.add_authority(Record::from_rdata(
        Name::from_ascii("lab.example.com.").unwrap(),
        20,
        RData::SOA(SOA::new(
            Name::from_ascii("ns.lab.example.com.").unwrap(),
            Name::from_ascii("hostmaster.lab.example.com.").unwrap(),
            2,
            60,
            60,
            600,
            20,
        )),
    ));
    reply.to_vec().unwrap()
}

fn answer(packet: &[u8], address: Ipv4Addr) -> Vec<u8> {
    answer_ttl(packet, address, 60)
}

fn answer_ttl(packet: &[u8], address: Ipv4Addr, ttl: u32) -> Vec<u8> {
    let request = Message::from_vec(packet).unwrap();
    let mut reply = Message::new(
        request.metadata.id,
        MessageType::Response,
        request.metadata.op_code,
    );
    reply.queries.clone_from(&request.queries);
    reply.add_answer(Record::from_rdata(
        request.queries[0].name.clone(),
        ttl,
        RData::A(A(address)),
    ));
    reply.to_vec().unwrap()
}

#[tokio::test]
async fn stale_multi_target_refresh_publishes_only_the_selected_peer() {
    let peers = [
        UdpSocket::bind("127.0.0.1:0").await.unwrap(),
        UdpSocket::bind("127.0.0.1:0").await.unwrap(),
    ];
    let stale = StalePolicy {
        window: Duration::from_secs(20),
        wait: Duration::from_millis(150),
        reply_ttl: 30,
        retry_delay: Duration::from_secs(10),
    };
    let first = UdpForwarder::new(
        peers[0].local_addr().unwrap(),
        OutboundSources::default(),
        limits(),
    )
    .unwrap()
    .with_stale_policy(stale)
    .unwrap();
    let second = first
        .for_peer(peers[1].local_addr().unwrap(), PeerProtocol::Udp)
        .unwrap();
    let selected = vec![(first, namespace(1)), (second, namespace(2))];
    let client = IpAddr::V4(Ipv4Addr::LOCALHOST);
    let prime = tokio::spawn({
        let selected = selected.clone();
        async move {
            resolve_first_success(
                selected,
                &query(47000),
                client,
                Instant::now() + Duration::from_secs(2),
            )
            .await
        }
    });
    let mut buffer = [0; 4096];
    let mut prime_queries = Vec::new();
    for peer in &peers {
        let (size, source) = timeout(Duration::from_secs(1), peer.recv_from(&mut buffer))
            .await
            .unwrap()
            .unwrap();
        prime_queries.push((buffer[..size].to_vec(), source));
    }
    peers[0]
        .send_to(
            &answer_ttl(&prime_queries[0].0, Ipv4Addr::new(192, 0, 2, 11), 1),
            prime_queries[0].1,
        )
        .await
        .unwrap();
    let primed = prime.await.unwrap().unwrap();
    assert_eq!(
        Message::from_vec(&primed.encode_public().unwrap())
            .unwrap()
            .answers[0]
            .ttl,
        1
    );
    assert_eq!(selected[0].0.cache_entries().await, 1);
    tokio::time::sleep(Duration::from_millis(1200)).await;

    let refresh = tokio::spawn({
        let selected = selected.clone();
        async move {
            resolve_first_success(
                selected,
                &query(47001),
                client,
                Instant::now() + Duration::from_secs(2),
            )
            .await
        }
    });
    let mut refresh_queries = Vec::new();
    for peer in &peers {
        let (size, source) = timeout(Duration::from_secs(1), peer.recv_from(&mut buffer))
            .await
            .unwrap()
            .unwrap();
        refresh_queries.push((buffer[..size].to_vec(), source));
    }
    let stale_reply = timeout(Duration::from_secs(1), refresh)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    let stale_wire = Message::from_vec(&stale_reply.encode_public().unwrap()).unwrap();
    assert_eq!(
        stale_wire.answers[0].data,
        RData::A(A(Ipv4Addr::new(192, 0, 2, 11)))
    );
    assert_eq!(stale_wire.answers[0].ttl, 30);

    peers[1]
        .send_to(
            &answer_ttl(&refresh_queries[1].0, Ipv4Addr::new(192, 0, 2, 22), 20),
            refresh_queries[1].1,
        )
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(80)).await;
    let warm = resolve_first_success(
        selected.clone(),
        &query(47002),
        client,
        Instant::now() + Duration::from_secs(1),
    )
    .await
    .unwrap();
    let warm_wire = Message::from_vec(&warm.encode_public().unwrap()).unwrap();
    assert_eq!(
        warm_wire.answers[0].data,
        RData::A(A(Ipv4Addr::new(192, 0, 2, 22)))
    );
    assert_eq!(warm_wire.answers[0].ttl, 20);
    assert_eq!(selected[0].0.cache_entries().await, 1);
    for peer in &peers {
        assert!(
            timeout(Duration::from_millis(40), peer.recv_from(&mut buffer))
                .await
                .is_err()
        );
    }
}

#[tokio::test]
async fn stale_multi_target_failure_and_negative_replacement_follow_the_route() {
    for (case, base) in [("early-failure", 47100), ("late-negative", 47200)] {
        let peers = [
            UdpSocket::bind("127.0.0.1:0").await.unwrap(),
            UdpSocket::bind("127.0.0.1:0").await.unwrap(),
        ];
        let first = UdpForwarder::new(
            peers[0].local_addr().unwrap(),
            OutboundSources::default(),
            limits(),
        )
        .unwrap()
        .with_stale_policy(StalePolicy {
            window: Duration::from_secs(20),
            wait: Duration::from_millis(150),
            reply_ttl: 30,
            retry_delay: Duration::from_secs(10),
        })
        .unwrap();
        let second = first
            .for_peer(peers[1].local_addr().unwrap(), PeerProtocol::Udp)
            .unwrap();
        let selected = vec![(first, namespace(1)), (second, namespace(2))];
        let client = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let prime = tokio::spawn({
            let selected = selected.clone();
            async move {
                resolve_first_success(
                    selected,
                    &stale_query(base),
                    client,
                    Instant::now() + Duration::from_secs(2),
                )
                .await
                .unwrap()
            }
        });
        let mut buffer = [0; 4096];
        let mut prime_queries = Vec::new();
        for peer in &peers {
            let (size, source) = timeout(Duration::from_secs(1), peer.recv_from(&mut buffer))
                .await
                .unwrap()
                .unwrap();
            prime_queries.push((buffer[..size].to_vec(), source));
        }
        peers[0]
            .send_to(
                &answer_ttl(&prime_queries[0].0, Ipv4Addr::new(192, 0, 2, 11), 1),
                prime_queries[0].1,
            )
            .await
            .unwrap();
        prime.await.unwrap();
        assert_eq!(selected[0].0.cache_entries().await, 1);
        tokio::time::sleep(Duration::from_millis(1200)).await;

        let refresh = tokio::spawn({
            let selected = selected.clone();
            async move {
                resolve_first_success(
                    selected,
                    &stale_query(base + 1),
                    client,
                    Instant::now() + Duration::from_secs(2),
                )
                .await
                .unwrap()
            }
        });
        let mut refresh_queries = Vec::new();
        for peer in &peers {
            let (size, source) = timeout(Duration::from_secs(1), peer.recv_from(&mut buffer))
                .await
                .unwrap()
                .unwrap();
            refresh_queries.push((buffer[..size].to_vec(), source));
        }
        let stale_reply = if case == "early-failure" {
            for (peer, (packet, source)) in peers.iter().zip(&refresh_queries) {
                peer.send_to(&status(packet, ResponseCode::ServFail), source)
                    .await
                    .unwrap();
            }
            refresh.await.unwrap()
        } else {
            let stale = timeout(Duration::from_secs(1), refresh)
                .await
                .unwrap()
                .unwrap();
            peers[1]
                .send_to(
                    &negative_answer(&refresh_queries[1].0),
                    refresh_queries[1].1,
                )
                .await
                .unwrap();
            tokio::time::sleep(Duration::from_millis(80)).await;
            stale
        };
        let stale_wire = Message::from_vec(&stale_reply.encode_public().unwrap()).unwrap();
        assert_eq!(
            stale_wire.answers[0].data,
            RData::A(A(Ipv4Addr::new(192, 0, 2, 11)))
        );
        assert_eq!(
            stale_wire.answers[0].ttl,
            if case == "early-failure" { 10 } else { 30 }
        );
        assert_eq!(stale_ede_code(&stale_wire), Some(3));

        let warm = resolve_first_success(
            selected.clone(),
            &stale_query(base + 2),
            client,
            Instant::now() + Duration::from_secs(1),
        )
        .await
        .unwrap();
        let warm_wire = Message::from_vec(&warm.encode_public().unwrap()).unwrap();
        if case == "early-failure" {
            assert_eq!(warm_wire.answers[0].ttl, 10);
            assert_eq!(stale_ede_code(&warm_wire), Some(3));
        } else {
            assert_eq!(warm_wire.metadata.response_code, ResponseCode::NXDomain);
            assert_eq!(warm_wire.authorities[0].ttl, 20);
            assert_eq!(stale_ede_code(&warm_wire), None);
        }
        assert_eq!(selected[0].0.cache_entries().await, 1);
        for peer in &peers {
            assert!(
                timeout(Duration::from_millis(40), peer.recv_from(&mut buffer))
                    .await
                    .is_err(),
                "{case}: warm lookup contacted a peer"
            );
        }
    }
}

#[tokio::test]
async fn stale_multi_target_route_cache_keeps_private_views_separate() {
    let peers = [
        UdpSocket::bind("127.0.0.1:0").await.unwrap(),
        UdpSocket::bind("127.0.0.1:0").await.unwrap(),
    ];
    let first = UdpForwarder::new(
        peers[0].local_addr().unwrap(),
        OutboundSources::default(),
        limits(),
    )
    .unwrap()
    .with_stale_policy(StalePolicy {
        window: Duration::from_secs(20),
        wait: Duration::from_millis(150),
        reply_ttl: 30,
        retry_delay: Duration::from_secs(10),
    })
    .unwrap();
    let second = first
        .for_peer(peers[1].local_addr().unwrap(), PeerProtocol::Udp)
        .unwrap();
    let view_one = vec![
        (first.clone(), namespace(1)),
        (second.clone(), namespace(2)),
    ];
    let mut second_ns_one = namespace(1);
    second_ns_one.policy_view = 2;
    let mut second_ns_two = namespace(2);
    second_ns_two.policy_view = 2;
    let view_two = vec![(first.clone(), second_ns_one), (second, second_ns_two)];
    let client = IpAddr::V4(Ipv4Addr::LOCALHOST);
    for (view, id, winner, address) in [
        (view_one.clone(), 47300, 0, Ipv4Addr::new(192, 0, 2, 11)),
        (view_two.clone(), 47301, 1, Ipv4Addr::new(192, 0, 2, 22)),
    ] {
        let wait = tokio::spawn(async move {
            resolve_first_success(
                view,
                &stale_query(id),
                client,
                Instant::now() + Duration::from_secs(2),
            )
            .await
            .unwrap()
        });
        let mut queries = Vec::new();
        for peer in &peers {
            let mut buffer = [0; 4096];
            let (size, source) = timeout(Duration::from_secs(1), peer.recv_from(&mut buffer))
                .await
                .unwrap()
                .unwrap();
            queries.push((buffer[..size].to_vec(), source));
        }
        peers[winner]
            .send_to(
                &answer_ttl(&queries[winner].0, address, 60),
                queries[winner].1,
            )
            .await
            .unwrap();
        let answer = Message::from_vec(&wait.await.unwrap().encode_public().unwrap()).unwrap();
        assert_eq!(answer.answers[0].data, RData::A(A(address)));
    }
    assert_eq!(first.cache_entries().await, 2);
    for (view, id, address) in [
        (view_one, 47302, Ipv4Addr::new(192, 0, 2, 11)),
        (view_two, 47303, Ipv4Addr::new(192, 0, 2, 22)),
    ] {
        let warm = resolve_first_success(
            view,
            &stale_query(id),
            client,
            Instant::now() + Duration::from_secs(1),
        )
        .await
        .unwrap();
        let answer = Message::from_vec(&warm.encode_public().unwrap()).unwrap();
        assert_eq!(answer.answers[0].data, RData::A(A(address)));
    }
    for peer in &peers {
        let mut buffer = [0; 4096];
        assert!(
            timeout(Duration::from_millis(40), peer.recv_from(&mut buffer))
                .await
                .is_err()
        );
    }
}

#[tokio::test]
async fn stale_multi_target_route_and_peer_share_one_cache_entry_limit() {
    let peers = [
        UdpSocket::bind("127.0.0.1:0").await.unwrap(),
        UdpSocket::bind("127.0.0.1:0").await.unwrap(),
    ];
    let mut budget = limits();
    budget.cache.entries = NonZeroUsize::new(1).unwrap();
    let first = UdpForwarder::new(
        peers[0].local_addr().unwrap(),
        OutboundSources::default(),
        budget,
    )
    .unwrap()
    .with_stale_policy(StalePolicy {
        window: Duration::from_secs(20),
        wait: Duration::from_millis(150),
        reply_ttl: 30,
        retry_delay: Duration::from_secs(10),
    })
    .unwrap();
    let second = first
        .for_peer(peers[1].local_addr().unwrap(), PeerProtocol::Udp)
        .unwrap();
    let route = vec![(first.clone(), namespace(1)), (second, namespace(2))];
    let client = IpAddr::V4(Ipv4Addr::LOCALHOST);
    let prime = tokio::spawn({
        let route = route.clone();
        async move {
            resolve_first_success(
                route,
                &stale_query(47400),
                client,
                Instant::now() + Duration::from_secs(2),
            )
            .await
            .unwrap()
        }
    });
    let mut prime_queries = Vec::new();
    for peer in &peers {
        let mut buffer = [0; 4096];
        let (size, source) = timeout(Duration::from_secs(1), peer.recv_from(&mut buffer))
            .await
            .unwrap()
            .unwrap();
        prime_queries.push((buffer[..size].to_vec(), source));
    }
    peers[0]
        .send_to(
            &answer_ttl(&prime_queries[0].0, Ipv4Addr::new(192, 0, 2, 11), 60),
            prime_queries[0].1,
        )
        .await
        .unwrap();
    prime.await.unwrap();
    assert_eq!(first.cache_entries().await, 1);

    let direct = tokio::spawn({
        let first = first.clone();
        async move {
            first
                .resolve(
                    &stale_query(47401),
                    client,
                    namespace(1),
                    Instant::now() + Duration::from_secs(2),
                )
                .await
                .unwrap()
        }
    });
    let mut buffer = [0; 4096];
    let (size, source) = timeout(Duration::from_secs(1), peers[0].recv_from(&mut buffer))
        .await
        .unwrap()
        .unwrap();
    peers[0]
        .send_to(
            &answer_ttl(&buffer[..size], Ipv4Addr::new(192, 0, 2, 33), 60),
            source,
        )
        .await
        .unwrap();
    let direct_answer = Message::from_vec(&direct.await.unwrap().encode_public().unwrap()).unwrap();
    assert_eq!(
        direct_answer.answers[0].data,
        RData::A(A(Ipv4Addr::new(192, 0, 2, 33)))
    );
    assert_eq!(first.cache_entries().await, 1);

    let refill = tokio::spawn({
        let route = route.clone();
        async move {
            resolve_first_success(
                route,
                &stale_query(47402),
                client,
                Instant::now() + Duration::from_secs(2),
            )
            .await
            .unwrap()
        }
    });
    let mut refill_queries = Vec::new();
    for peer in &peers {
        let (size, source) = timeout(Duration::from_secs(1), peer.recv_from(&mut buffer))
            .await
            .unwrap()
            .unwrap();
        refill_queries.push((buffer[..size].to_vec(), source));
    }
    peers[0]
        .send_to(
            &answer_ttl(&refill_queries[0].0, Ipv4Addr::new(192, 0, 2, 44), 60),
            refill_queries[0].1,
        )
        .await
        .unwrap();
    let refilled = refill.await.unwrap();
    let refilled = Message::from_vec(&refilled.encode_public().unwrap()).unwrap();
    assert_eq!(
        refilled.answers[0].data,
        RData::A(A(Ipv4Addr::new(192, 0, 2, 44)))
    );
    assert_eq!(first.cache_entries().await, 1);
    let warm = resolve_first_success(
        route,
        &stale_query(47403),
        client,
        Instant::now() + Duration::from_secs(1),
    )
    .await
    .unwrap();
    let warm_answer = Message::from_vec(&warm.encode_public().unwrap()).unwrap();
    assert_eq!(
        warm_answer.answers[0].data,
        RData::A(A(Ipv4Addr::new(192, 0, 2, 44)))
    );
    for peer in &peers {
        assert!(
            timeout(Duration::from_millis(40), peer.recv_from(&mut buffer))
                .await
                .is_err()
        );
    }
}

fn status(packet: &[u8], code: ResponseCode) -> Vec<u8> {
    let request = Message::from_vec(packet).unwrap();
    let mut reply = Message::new(
        request.metadata.id,
        MessageType::Response,
        request.metadata.op_code,
    );
    reply.queries.clone_from(&request.queries);
    reply.metadata.response_code = code;
    reply.to_vec().unwrap()
}

#[tokio::test]
async fn nxdomain_and_yxdomain_win_after_a_held_servfail() {
    for (id, winning_code) in [
        (42000, ResponseCode::NXDomain),
        (42001, ResponseCode::YXDomain),
    ] {
        let peers = [
            UdpSocket::bind("127.0.0.1:0").await.unwrap(),
            UdpSocket::bind("127.0.0.1:0").await.unwrap(),
        ];
        let first = UdpForwarder::new(
            peers[0].local_addr().unwrap(),
            OutboundSources::default(),
            limits(),
        )
        .unwrap();
        let second = first
            .for_peer(peers[1].local_addr().unwrap(), PeerProtocol::Udp)
            .unwrap();
        let request = query(id);
        let task = tokio::spawn(async move {
            resolve_first_success(
                vec![(first, namespace(1)), (second, namespace(2))],
                &request,
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                Instant::now() + Duration::from_secs(2),
            )
            .await
            .unwrap()
        });
        let mut packets = [Vec::new(), Vec::new()];
        let mut sources = Vec::new();
        for (index, peer) in peers.iter().enumerate() {
            let mut buffer = [0; 4096];
            let (size, source) = timeout(Duration::from_secs(1), peer.recv_from(&mut buffer))
                .await
                .unwrap()
                .unwrap();
            packets[index] = buffer[..size].to_vec();
            sources.push(source);
        }
        peers[0]
            .send_to(&status(&packets[0], ResponseCode::ServFail), sources[0])
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert!(!task.is_finished());
        peers[1]
            .send_to(&status(&packets[1], winning_code), sources[1])
            .await
            .unwrap();
        assert_eq!(task.await.unwrap().response_code(), winning_code);
    }
}

#[tokio::test]
async fn simultaneous_successes_publish_only_the_selected_answer() {
    for id in 41000..41008 {
        let peers = [
            UdpSocket::bind("127.0.0.1:0").await.unwrap(),
            UdpSocket::bind("127.0.0.1:0").await.unwrap(),
        ];
        let mut capacity = limits();
        capacity.waiters = NonZeroUsize::new(1).unwrap();
        let first = UdpForwarder::new(
            peers[0].local_addr().unwrap(),
            OutboundSources::default(),
            capacity,
        )
        .unwrap();
        let second = first
            .for_peer(peers[1].local_addr().unwrap(), PeerProtocol::Udp)
            .unwrap();
        let selected = vec![
            (first.clone(), namespace(1)),
            (second.clone(), namespace(2)),
        ];
        let request = query(id);
        let task = tokio::spawn({
            let selected = selected.clone();
            let request = request.clone();
            async move {
                resolve_first_success(
                    selected,
                    &request,
                    IpAddr::V4(Ipv4Addr::LOCALHOST),
                    Instant::now() + Duration::from_secs(2),
                )
                .await
                .unwrap()
            }
        });
        let mut packets = [Vec::new(), Vec::new()];
        let mut sources = Vec::new();
        for (index, peer) in peers.iter().enumerate() {
            let mut buffer = [0; 4096];
            let (size, source) = timeout(Duration::from_secs(1), peer.recv_from(&mut buffer))
                .await
                .unwrap()
                .unwrap();
            packets[index] = buffer[..size].to_vec();
            sources.push(source);
        }
        let replies = [
            answer(&packets[0], Ipv4Addr::new(192, 0, 2, 11)),
            answer(&packets[1], Ipv4Addr::new(192, 0, 2, 12)),
        ];
        let (left, right) = tokio::join!(
            peers[0].send_to(&replies[0], sources[0]),
            peers[1].send_to(&replies[1], sources[1]),
        );
        left.unwrap();
        right.unwrap();
        let cold = task.await.unwrap();
        let cold_wire = Message::from_vec(&cold.encode_public().unwrap()).unwrap();
        let winner = cold_wire.answers[0].data.clone();
        assert!(matches!(winner, RData::A(A(_))));
        assert_eq!(
            first.cache_entries().await,
            1,
            "trial {id} published both peers"
        );

        let repeat = query(id + 100);
        let warm = resolve_first_success(
            selected,
            &repeat,
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            Instant::now() + Duration::from_secs(1),
        )
        .await
        .unwrap();
        let warm_wire = Message::from_vec(&warm.encode_public().unwrap()).unwrap();
        assert_eq!(warm_wire.answers[0].data, winner);
        for peer in &peers {
            let mut buffer = [0; 4096];
            assert!(
                timeout(Duration::from_millis(20), peer.recv_from(&mut buffer))
                    .await
                    .is_err()
            );
        }
    }
}

#[tokio::test]
async fn s01_resource_001_multi_peer_omissions_are_counted_once_in_route_report() {
    let peers = [
        UdpSocket::bind("127.0.0.1:0").await.unwrap(),
        UdpSocket::bind("127.0.0.1:0").await.unwrap(),
    ];
    let first = UdpForwarder::new(
        peers[0].local_addr().unwrap(),
        OutboundSources::default(),
        limits(),
    )
    .unwrap();
    let second = first
        .for_peer(peers[1].local_addr().unwrap(), PeerProtocol::Udp)
        .unwrap();
    let monitor = first.resource_monitor();
    let request = stale_query(48500);
    let task = tokio::spawn({
        let selected = vec![(first, namespace(1)), (second, namespace(2))];
        let request = request.clone();
        async move {
            resolve_first_success(
                selected,
                &request,
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                Instant::now() + Duration::from_secs(2),
            )
            .await
        }
    });

    let mut buffer = [0; 4096];
    let mut queries = Vec::new();
    for peer in &peers {
        let (size, source) = timeout(Duration::from_secs(1), peer.recv_from(&mut buffer))
            .await
            .unwrap()
            .unwrap();
        queries.push((buffer[..size].to_vec(), source));
    }
    for (index, peer) in peers.iter().enumerate() {
        let mut failure =
            Datagram::decode(&queries[index].0)
                .unwrap()
                .reply(ResponseCode::ServFail, true, 1232);
        let mut diagnostic = vec![b'a' + index as u8; 40_002];
        diagnostic[..2].copy_from_slice(&22u16.to_be_bytes());
        failure.append_response_ede(&diagnostic).unwrap();
        peer.send_to(&failure.encode_internal().unwrap(), queries[index].1)
            .await
            .unwrap();
    }

    let response = task.await.unwrap().unwrap();
    assert_eq!(response.response_code(), ResponseCode::ServFail);
    assert!(response.encode_internal().is_ok());
    let snapshot = monitor.snapshot();
    assert_eq!(snapshot.omitted_diagnostics, 2);
    let mut report = Vec::new();
    snapshot.write(&mut report).unwrap();
    assert!(
        String::from_utf8(report)
            .unwrap()
            .contains("response_diagnostics_omitted=2")
    );
}
