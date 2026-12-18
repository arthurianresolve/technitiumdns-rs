//! S05-TC-INCOMPLETE: native UDP replies must pass full decoding and question
//! correlation before the resolver can return or cache them.

use std::{
    net::{Ipv4Addr, SocketAddr},
    sync::Arc,
    time::Duration,
};

use hickory_proto::{
    op::{Message, MessageType, OpCode, Query},
    rr::{Name, RData, Record, RecordType, rdata::A},
};
use tdns_engine::Resolve;
use tdns_resolver::Setup;
use tdns_transport::{Ingress, Transport};
use tdns_wire::datagram::Datagram;
use tokio::{
    net::UdpSocket,
    time::{Instant, timeout},
};

#[derive(Clone, Copy)]
enum UnusableResponse {
    MalformedNonTruncated,
    WrongQuestion,
}

fn query(id: u16) -> Datagram {
    let mut message = Message::new(id, MessageType::Query, OpCode::Query);
    message.metadata.recursion_desired = true;
    message.add_query(Query::query(
        Name::from_ascii("answer.native.test.").unwrap(),
        RecordType::A,
    ));
    Datagram::decode(&message.to_vec().unwrap()).unwrap()
}

fn ingress() -> Ingress {
    Ingress {
        peer: "127.0.0.31:53000".parse().unwrap(),
        proxy_peer: None,
        listener: "127.0.0.1:53001".parse().unwrap(),
        transport: Transport::Udp,
        deadline: Instant::now() + Duration::from_secs(2),
    }
}

fn response(request: &Message, name: Name, address: Ipv4Addr) -> Vec<u8> {
    let mut reply = Message::response(request.metadata.id, OpCode::Query);
    reply.metadata.recursion_available = true;
    reply.add_query(Query::query(name.clone(), RecordType::A));
    reply.add_answer(Record::from_rdata(name, 60, RData::A(A(address))));
    reply.to_vec().unwrap()
}

fn answer(reply: &Datagram) -> Ipv4Addr {
    let reply = Message::from_vec(&reply.encode_public().unwrap()).unwrap();
    let [record] = reply.answers.as_slice() else {
        panic!("one A answer expected")
    };
    record.try_borrow::<A>().unwrap().data().0
}

async fn run_control(unusable: UnusableResponse) {
    let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let address: SocketAddr = peer.local_addr().unwrap();
    let config = serde_json::json!({
        "views": [{"clients": "127.0.0.0/8", "default": {
            "mode": "udp", "address": address, "validate": false
        }}],
        "limits": {"worker_ms": 1500, "client_ms": 2000}
    });
    let service = Arc::new(Setup::read(config.to_string().as_bytes()).unwrap().service);
    let cold = query(1401);
    let resolver = Arc::clone(&service);
    let mut lookup = tokio::spawn(async move { resolver.resolve(&cold, ingress(), None).await });

    let mut packet = [0; 2048];
    let (size, source) = timeout(Duration::from_secs(1), peer.recv_from(&mut packet))
        .await
        .unwrap()
        .unwrap();
    let upstream = Message::from_vec(&packet[..size]).unwrap();
    let expected = upstream.queries[0].name().clone();
    let valid = response(&upstream, expected, Ipv4Addr::new(192, 0, 2, 42));
    let rejected = match unusable {
        UnusableResponse::MalformedNonTruncated => {
            let mut wire = valid.clone();
            wire.pop();
            assert_eq!(wire[2] & 0x02, 0, "malformed packet must have TC=0");
            assert!(Message::from_vec(&wire).is_err());
            wire
        }
        UnusableResponse::WrongQuestion => {
            let wire = response(
                &upstream,
                Name::from_ascii("poison.native.test.").unwrap(),
                Ipv4Addr::new(192, 0, 2, 99),
            );
            assert!(Message::from_vec(&wire).is_ok());
            wire
        }
    };
    peer.send_to(&rejected, source).await.unwrap();
    assert!(
        timeout(Duration::from_millis(75), &mut lookup)
            .await
            .is_err(),
        "an unusable upstream response completed the lookup"
    );
    peer.send_to(&valid, source).await.unwrap();
    let cold = timeout(Duration::from_secs(2), lookup)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(answer(&cold), Ipv4Addr::new(192, 0, 2, 42));

    let warm = service
        .resolve(&query(1402), ingress(), None)
        .await
        .unwrap();
    assert_eq!(warm.id(), 1402);
    assert_eq!(answer(&warm), Ipv4Addr::new(192, 0, 2, 42));
    assert!(
        timeout(Duration::from_millis(75), peer.recv_from(&mut packet))
            .await
            .is_err(),
        "a warm cache lookup unexpectedly contacted the peer"
    );
}

#[tokio::test]
async fn s05_native_udp_discards_correlated_malformed_non_tc_response() {
    run_control(UnusableResponse::MalformedNonTruncated).await;
}

#[tokio::test]
async fn s05_native_udp_discards_parseable_wrong_question_response() {
    run_control(UnusableResponse::WrongQuestion).await;
}
