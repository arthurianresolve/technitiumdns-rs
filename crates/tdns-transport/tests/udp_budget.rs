use std::collections::BTreeMap;
use std::net::Ipv4Addr;
use std::sync::Arc;
use std::time::Duration;

use hickory_proto::op::{Edns, Message, MessageType, OpCode, Query};
use hickory_proto::rr::rdata::{A, HTTPS, MX, SRV, SVCB, TXT};
use hickory_proto::rr::{Name, RData, Record, RecordType};
use tdns_transport::{ClientRequest, IngressLimits, Transport, serve_tcp, serve_udp};
use tdns_wire::datagram::Datagram;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::watch;
use tokio::time::timeout;

const SERVER_CAP: u16 = 1232;

fn request(id: u16, kind: RecordType, advertised: Option<u16>) -> Message {
    let mut request = Message::new(id, MessageType::Query, OpCode::Query);
    request.metadata.recursion_desired = true;
    request.add_query(Query::query(
        Name::from_ascii("fixture.example.").unwrap(),
        kind,
    ));
    if let Some(size) = advertised {
        let mut edns = Edns::new();
        edns.set_max_payload(size);
        request.edns = Some(edns);
    }
    request
}

fn reply_to(request: &Message) -> Message {
    let mut reply = Message::response(request.metadata.id, OpCode::Query);
    reply.metadata.authoritative = true;
    reply.metadata.recursion_desired = request.metadata.recursion_desired;
    reply.add_queries(request.queries.iter().cloned());
    if request.edns.is_some() {
        let mut edns = Edns::new();
        edns.set_max_payload(SERVER_CAP);
        reply.edns = Some(edns);
    }
    reply
}

fn request_bytes(request: &Message, advertised: Option<u16>) -> Vec<u8> {
    let mut bytes = request.to_vec().unwrap();
    if let Some(size) = advertised {
        // Set the actual OPT CLASS on the wire. The library normalizes values below 512.
        let class = bytes.len() - 8;
        bytes[class..class + 2].copy_from_slice(&size.to_be_bytes());
    }
    bytes
}

fn txt_reply(request: &Message, size: usize) -> Message {
    let mut message = reply_to(request);
    let name = request.queries[0].name.clone();
    message.add_answer(Record::from_rdata(
        name.clone(),
        60,
        RData::TXT(TXT::try_new(std::iter::once(Vec::<u8>::new())).unwrap()),
    ));
    let mut remaining = size - message.to_vec().unwrap().len() + 1;
    let mut strings = Vec::new();
    while remaining > 0 {
        let len = (remaining - 1).min(200);
        strings.push("x".repeat(len));
        remaining -= len + 1;
    }
    message.answers[0] = Record::from_rdata(
        name,
        60,
        RData::TXT(TXT::try_new(strings.into_iter().map(String::into_bytes)).unwrap()),
    );
    assert_eq!(message.to_vec().unwrap().len(), size);
    message
}

fn service(messages: Arc<BTreeMap<u16, Datagram>>) -> impl Fn(ClientRequest) -> Option<Vec<u8>> {
    move |incoming| {
        let independent = Message::from_vec(&incoming.payload).unwrap();
        let response = messages.get(&independent.metadata.id).unwrap();
        match incoming.ingress.transport {
            Transport::Udp => {
                let request = Datagram::decode(&incoming.payload).unwrap();
                response.encode_public_udp(&request, SERVER_CAP).ok()
            }
            Transport::Tcp => response.encode_public().ok(),
        }
    }
}

async fn udp_exchange(
    client: &UdpSocket,
    listener: std::net::SocketAddr,
    request: &[u8],
) -> Vec<u8> {
    client.send_to(request, listener).await.unwrap();
    let mut bytes = vec![0; usize::from(SERVER_CAP) + 1];
    let (size, peer) = client.recv_from(&mut bytes).await.unwrap();
    assert_eq!(peer, listener);
    bytes.truncate(size);
    bytes
}

async fn tcp_exchange(client: &mut TcpStream, request: &[u8]) -> Vec<u8> {
    let prefix = u16::try_from(request.len()).unwrap().to_be_bytes();
    client
        .write_all(&[prefix.as_slice(), request].concat())
        .await
        .unwrap();
    let size = client.read_u16().await.unwrap();
    let mut bytes = vec![0; usize::from(size)];
    client.read_exact(&mut bytes).await.unwrap();
    bytes
}

#[tokio::test]
async fn s03_udp_002_near_limit_responses_and_tcp_retry() {
    timeout(Duration::from_secs(3), async {
        let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let listener = udp.local_addr().unwrap();
        let tcp = TcpListener::bind(listener).await.unwrap();
        let mut expected = BTreeMap::new();
        let mut cases = Vec::new();
        for (advertised, limit) in [
            (None, 512),
            (Some(400), 512),
            (Some(512), 512),
            (Some(1024), 1024),
            (Some(SERVER_CAP), SERVER_CAP),
            (Some(4096), SERVER_CAP),
        ] {
            for size in [limit - 1, limit, limit + 1] {
                let id = u16::try_from(cases.len()).unwrap() + 1;
                let query = request(id, RecordType::TXT, advertised);
                let answer = txt_reply(&query, usize::from(size)).to_vec().unwrap();
                expected.insert(id, Datagram::decode(&answer).unwrap());
                cases.push((
                    id,
                    request_bytes(&query, advertised),
                    answer,
                    limit,
                    size,
                    advertised,
                ));
            }
        }
        let expected = Arc::new(expected);
        let udp_handler = service(Arc::clone(&expected));
        let tcp_handler = service(expected);
        let (stop, mut first) = watch::channel(false);
        let mut second = stop.subscribe();
        let udp = tokio::spawn(serve_udp(
            udp,
            IngressLimits::default(),
            move |r| std::future::ready(udp_handler(r)),
            async move {
                let _ = first.changed().await;
            },
        ));
        let tcp = tokio::spawn(serve_tcp(
            tcp,
            IngressLimits::default(),
            move |r| std::future::ready(tcp_handler(r)),
            async move {
                let _ = second.changed().await;
            },
        ));
        let udp_client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut tcp_client = TcpStream::connect(listener).await.unwrap();

        for (id, query, expected, limit, size, advertised) in cases {
            let bytes = udp_exchange(&udp_client, listener, &query).await;
            assert!(bytes.len() <= usize::from(limit));
            let got = Message::from_vec(&bytes).unwrap();
            assert_eq!(got.metadata.id, id);
            assert_eq!(got.metadata.truncation, size > limit);
            assert!(got.metadata.authoritative);
            assert!(got.metadata.recursion_desired);
            assert_eq!(got.metadata.response_code.low(), 0);
            assert_eq!(
                got.edns.as_ref().map(Edns::max_payload),
                advertised.map(|_| SERVER_CAP)
            );
            assert_eq!(got.queries, Message::from_vec(&query).unwrap().queries);
            if size > limit {
                assert!(got.answers.is_empty());
                assert!(got.additionals.is_empty());
                assert!(got.authorities.is_empty());
                // Independent negative control: the input was exactly one byte over.
                assert_eq!(expected.len(), usize::from(limit) + 1);
            } else {
                assert_eq!(bytes, expected);
            }
            assert_eq!(tcp_exchange(&mut tcp_client, &query).await, expected);
        }
        stop.send(true).unwrap();
        udp.await.unwrap().unwrap();
        tcp.await.unwrap().unwrap();
    })
    .await
    .unwrap();
}

fn service_data(kind: RecordType, index: u8) -> RData {
    let target = Name::from_ascii(format!("host{index}.fixture.example.")).unwrap();
    match kind {
        RecordType::MX => RData::MX(MX::new(1, target)),
        RecordType::SRV => RData::SRV(SRV::new(1, 0, 443, target)),
        RecordType::SVCB => RData::SVCB(SVCB::new(1, target, Vec::new())),
        RecordType::HTTPS => RData::HTTPS(HTTPS(SVCB::new(1, target, Vec::new()))),
        _ => unreachable!(),
    }
}

#[tokio::test]
async fn s03_udp_002_service_replies_drop_glue_before_truncating_answers() {
    timeout(Duration::from_secs(3), async {
        let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let listener = udp.local_addr().unwrap();
        let mut expected = BTreeMap::new();
        let mut cases = Vec::new();
        for kind in [
            RecordType::MX,
            RecordType::SRV,
            RecordType::SVCB,
            RecordType::HTTPS,
        ] {
            for large_answers in [false, true] {
                let id = u16::try_from(cases.len()).unwrap() + 1;
                let query = request(id, kind, Some(512));
                let mut answer = reply_to(&query);
                for n in 0..if large_answers { 40 } else { 1 } {
                    answer.add_answer(Record::from_rdata(
                        query.queries[0].name.clone(),
                        60,
                        service_data(kind, n),
                    ));
                }
                for n in 0..40 {
                    answer.add_additional(Record::from_rdata(
                        Name::from_ascii("host0.fixture.example.").unwrap(),
                        60,
                        RData::A(A(Ipv4Addr::new(192, 0, 2, n))),
                    ));
                }
                let encoded = answer.to_vec().unwrap();
                assert!(encoded.len() > 512);
                expected.insert(id, Datagram::decode(&encoded).unwrap());
                cases.push((request_bytes(&query, Some(512)), answer, large_answers));
            }
        }
        let (stop, mut wait) = watch::channel(false);
        let handler = service(Arc::new(expected));
        let udp = tokio::spawn(serve_udp(
            udp,
            IngressLimits::default(),
            move |r| std::future::ready(handler(r)),
            async move {
                let _ = wait.changed().await;
            },
        ));
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        for (query, expected, large_answers) in cases {
            let bytes = udp_exchange(&client, listener, &query).await;
            assert!(bytes.len() <= 512);
            let got = Message::from_vec(&bytes).unwrap();
            assert_eq!(got.metadata.id, expected.metadata.id);
            assert_eq!(got.metadata.truncation, large_answers);
            assert_eq!(got.edns.as_ref().map(Edns::max_payload), Some(SERVER_CAP));
            assert!(got.additionals.is_empty());
            if large_answers {
                assert!(got.answers.is_empty());
            } else {
                assert_eq!(got.answers, expected.answers);
            }
        }
        stop.send(true).unwrap();
        udp.await.unwrap().unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn s03_udp_001_soa_names_and_following_rr_agree_over_udp_and_tcp() {
    timeout(Duration::from_secs(3), async {
        let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let listener = udp.local_addr().unwrap();
        let tcp = TcpListener::bind(listener).await.unwrap();
        let mut responses = BTreeMap::new();
        let mut queries = Vec::new();
        for (index, (prefix, compressed, length)) in [
            ("probe", false, 52),
            ("probe", true, 38),
            ("longer-probe", true, 38),
        ]
        .into_iter()
        .enumerate()
        {
            let mut fixture = tdns_testkit::dns_fixtures::fixture_soa(prefix, compressed);
            let id = u16::try_from(index).unwrap() + 301;
            fixture.query[..2].copy_from_slice(&id.to_be_bytes());
            fixture.response[..2].copy_from_slice(&id.to_be_bytes());
            let start = fixture.rdlength;
            assert_eq!(
                u16::from_be_bytes(fixture.response[start..start + 2].try_into().unwrap()),
                length
            );
            let mut shifted = fixture.response.clone();
            shifted[start + 1] -= 1;
            assert!(Datagram::decode(&shifted).is_err());
            let expected = Message::from_vec(&fixture.response).unwrap();
            responses.insert(id, Datagram::decode(&fixture.response).unwrap());
            queries.push((fixture.query, expected));
        }
        let responses = Arc::new(responses);
        let udp_handler = service(Arc::clone(&responses));
        let tcp_handler = service(responses);
        let (stop, mut first) = watch::channel(false);
        let mut second = stop.subscribe();
        let udp = tokio::spawn(serve_udp(
            udp,
            IngressLimits::default(),
            move |r| std::future::ready(udp_handler(r)),
            async move {
                let _ = first.changed().await;
            },
        ));
        let tcp = tokio::spawn(serve_tcp(
            tcp,
            IngressLimits::default(),
            move |r| std::future::ready(tcp_handler(r)),
            async move {
                let _ = second.changed().await;
            },
        ));
        let udp_client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut tcp_client = TcpStream::connect(listener).await.unwrap();
        for (query, expected) in queries {
            let udp = udp_exchange(&udp_client, listener, &query).await;
            let tcp = tcp_exchange(&mut tcp_client, &query).await;
            assert_eq!(Message::from_vec(&udp).unwrap(), expected);
            assert_eq!(Message::from_vec(&tcp).unwrap(), expected);
            // Owner compression can change the layout. Validate the following RR
            // against an independent parse of the original fixture instead of
            // assuming that its absolute message offset is unchanged.
            assert_eq!(
                Datagram::decode(&udp).unwrap().encode_public().unwrap(),
                udp
            );
        }
        stop.send(true).unwrap();
        udp.await.unwrap().unwrap();
        tcp.await.unwrap().unwrap();
    })
    .await
    .unwrap();
}
