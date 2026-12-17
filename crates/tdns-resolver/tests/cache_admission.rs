use std::net::{IpAddr, Ipv4Addr};
use std::num::NonZeroUsize;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use hickory_proto::op::{Message, MessageType, OpCode, Query};
use hickory_proto::rr::rdata::A;
use hickory_proto::rr::{Name, RData, Record, RecordType};
use tdns_cache::{CacheLimits, Namespace};
use tdns_resolver::{ForwarderLimits, UdpForwarder};
use tdns_transport::OutboundSources;
use tdns_wire::datagram::Datagram;
use tokio::net::UdpSocket;
use tokio::time::Instant;

fn query(id: u16, label: &str) -> Datagram {
    let mut message = Message::new(id, MessageType::Query, OpCode::Query);
    message.metadata.recursion_desired = true;
    message.add_query(Query::query(
        Name::from_ascii(format!("{label}.cache.example.")).unwrap(),
        RecordType::A,
    ));
    Datagram::decode(&message.to_vec().unwrap()).unwrap()
}

fn namespace() -> Namespace {
    Namespace {
        policy_view: 1,
        route: 1,
        route_generation: 1,
        validation_policy: 1,
        validation_generation: 1,
        policy_generation: 1,
    }
}

#[tokio::test]
async fn s05_cache_admission_001_new_live_answer_displaces_oldest_peer_entry() {
    let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let forwarder = UdpForwarder::new(
        peer.local_addr().unwrap(),
        OutboundSources::default(),
        ForwarderLimits {
            cache: CacheLimits {
                entries: NonZeroUsize::new(1).unwrap(),
                bytes: NonZeroUsize::new(4096).unwrap(),
            },
            active: NonZeroUsize::new(1).unwrap(),
            waiters: NonZeroUsize::new(2).unwrap(),
            udp_payload: 1232,
            max_ecs_v4: 24,
            max_ecs_v6: 56,
        },
    )
    .unwrap();
    let requests = Arc::new(AtomicUsize::new(0));
    let observed = Arc::clone(&requests);
    let worker = tokio::spawn(async move {
        let mut buffer = [0; 4096];
        loop {
            let (size, source) = peer.recv_from(&mut buffer).await.unwrap();
            let incoming = Message::from_vec(&buffer[..size]).unwrap();
            observed.fetch_add(1, Ordering::SeqCst);
            let mut answer = Message::new(
                incoming.metadata.id,
                MessageType::Response,
                incoming.metadata.op_code,
            );
            answer.queries.clone_from(&incoming.queries);
            let octet = if incoming.queries[0].name.to_ascii().starts_with("a.") {
                1
            } else {
                2
            };
            answer.add_answer(Record::from_rdata(
                incoming.queries[0].name.clone(),
                120,
                RData::A(A(Ipv4Addr::new(192, 0, 2, octet))),
            ));
            peer.send_to(&answer.to_vec().unwrap(), source)
                .await
                .unwrap();
        }
    });
    let client = IpAddr::V4(Ipv4Addr::LOCALHOST);
    for (id, label, expected_peer_requests, expected_octet) in [
        (100, "a", 1, 1),
        (101, "a", 1, 1),
        (102, "b", 2, 2),
        (103, "b", 2, 2),
        (104, "a", 3, 1),
    ] {
        let reply = forwarder
            .resolve(
                &query(id, label),
                client,
                namespace(),
                Instant::now() + Duration::from_secs(2),
            )
            .await
            .unwrap();
        let reply = Message::from_vec(&reply.encode_public().unwrap()).unwrap();
        assert_eq!(reply.metadata.id, id);
        assert_eq!(
            reply.answers[0].data,
            RData::A(A(Ipv4Addr::new(192, 0, 2, expected_octet)))
        );
        assert_eq!(requests.load(Ordering::SeqCst), expected_peer_requests);
        assert_eq!(forwarder.cache_entries().await, 1);
    }
    worker.abort();
}
