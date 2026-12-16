use std::net::{IpAddr, Ipv4Addr};
use std::num::NonZeroUsize;
use std::time::Duration;

use hickory_proto::op::{Message, MessageType, OpCode, Query, ResponseCode};
use hickory_proto::rr::rdata::A;
use hickory_proto::rr::{Name, RData, Record, RecordType};
use tdns_cache::{CacheLimits, Namespace};
use tdns_resolver::{
    ForwarderLimits, PeerProtocol, ResolveError, UdpForwarder, resolve_first_success,
};
use tdns_transport::OutboundSources;
use tdns_wire::datagram::Datagram;
use tokio::net::UdpSocket;
use tokio::time::{Instant, timeout};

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

fn answer(packet: &[u8], address: Ipv4Addr) -> Vec<u8> {
    let request = Message::from_vec(packet).unwrap();
    let mut reply = Message::new(
        request.metadata.id,
        MessageType::Response,
        request.metadata.op_code,
    );
    reply.queries.clone_from(&request.queries);
    reply.add_answer(Record::from_rdata(
        request.queries[0].name.clone(),
        60,
        RData::A(A(address)),
    ));
    reply.to_vec().unwrap()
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
