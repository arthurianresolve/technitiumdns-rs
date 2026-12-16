use std::net::{IpAddr, Ipv4Addr};
use std::num::NonZeroUsize;
use std::time::Duration;

use hickory_proto::op::{Message, MessageType, OpCode, Query, ResponseCode};
use hickory_proto::rr::rdata::A;
use hickory_proto::rr::{Name, RData, Record, RecordType};
use tdns_cache::{CacheLimits, Namespace};
use tdns_resolver::{ForwarderLimits, PeerProtocol, UdpForwarder, resolve_first_success};
use tdns_transport::OutboundSources;
use tdns_wire::datagram::Datagram;
use tokio::net::UdpSocket;
use tokio::time::{Instant, timeout};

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
        let first = UdpForwarder::new(
            peers[0].local_addr().unwrap(),
            OutboundSources::default(),
            limits(),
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
