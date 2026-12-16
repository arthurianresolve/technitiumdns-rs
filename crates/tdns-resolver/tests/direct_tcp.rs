use std::net::IpAddr;
use std::num::NonZeroUsize;
use std::sync::Arc;
use std::time::Duration;

use hickory_proto::op::{Message, MessageType, OpCode, Query};
use hickory_proto::rr::rdata::A;
use hickory_proto::rr::{Name, RData, Record, RecordType};
use tdns_cache::{CacheLimits, Namespace};
use tdns_resolver::{ForwarderLimits, PeerForwarder, PeerProtocol};
use tdns_transport::OutboundSources;
use tdns_wire::datagram::Datagram;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::time::{Instant, timeout};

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

fn query(id: u16) -> Datagram {
    let mut message = Message::new(id, MessageType::Query, OpCode::Query);
    message.metadata.recursion_desired = true;
    message.add_query(Query::query(
        Name::from_ascii("direct-tcp.example.").unwrap(),
        RecordType::A,
    ));
    Datagram::decode(&message.to_vec().unwrap()).unwrap()
}

#[tokio::test]
async fn s05_forward_002_direct_tcp_frames_query_and_caches_new_id_reply() {
    let peer = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let forwarder = Arc::new(
        PeerForwarder::with_protocol(
            peer.local_addr().unwrap(),
            PeerProtocol::Tcp,
            OutboundSources::default(),
            ForwarderLimits {
                cache: CacheLimits {
                    entries: NonZeroUsize::new(8).unwrap(),
                    bytes: NonZeroUsize::new(4096).unwrap(),
                },
                active: NonZeroUsize::new(1).unwrap(),
                waiters: NonZeroUsize::new(2).unwrap(),
                udp_payload: 1232,
                max_ecs_v4: 24,
                max_ecs_v6: 56,
            },
        )
        .unwrap(),
    );
    let client_ip: IpAddr = "127.0.0.31".parse().unwrap();
    let first_forwarder = Arc::clone(&forwarder);
    let first = tokio::spawn(async move {
        first_forwarder
            .resolve(
                &query(701),
                client_ip,
                namespace(),
                Instant::now() + Duration::from_secs(2),
            )
            .await
    });
    let (mut stream, _) = timeout(Duration::from_secs(1), peer.accept())
        .await
        .unwrap()
        .unwrap();
    let mut prefix = [0; 2];
    stream.read_exact(&mut prefix).await.unwrap();
    let mut wire = vec![0; usize::from(u16::from_be_bytes(prefix))];
    stream.read_exact(&mut wire).await.unwrap();
    let upstream = Message::from_vec(&wire).unwrap();
    assert_eq!(upstream.metadata.id, 701);
    assert_eq!(
        upstream.queries,
        Message::from_vec(&query(701).encode_internal().unwrap())
            .unwrap()
            .queries
    );

    let mut answer = Message::new(
        upstream.metadata.id,
        MessageType::Response,
        upstream.metadata.op_code,
    );
    answer.queries.clone_from(&upstream.queries);
    answer.add_answer(Record::from_rdata(
        upstream.queries[0].name.clone(),
        60,
        RData::A(A("192.0.2.70".parse().unwrap())),
    ));
    let answer_wire = answer.to_vec().unwrap();
    stream
        .write_all(&u16::try_from(answer_wire.len()).unwrap().to_be_bytes())
        .await
        .unwrap();
    stream.write_all(&answer_wire).await.unwrap();
    assert_eq!(first.await.unwrap().unwrap().id(), 701);
    assert_eq!(forwarder.cache_entries().await, 1);

    let warm = forwarder
        .resolve(
            &query(702),
            client_ip,
            namespace(),
            Instant::now() + Duration::from_secs(1),
        )
        .await
        .unwrap();
    assert_eq!(warm.id(), 702);
    assert_eq!(
        Message::from_vec(&warm.encode_public().unwrap())
            .unwrap()
            .answers[0]
            .data,
        answer.answers[0].data
    );
    assert!(
        timeout(Duration::from_millis(50), peer.accept())
            .await
            .is_err()
    );
}
