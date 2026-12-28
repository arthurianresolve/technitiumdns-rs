use std::collections::BTreeMap;
use std::fmt::Write;
use std::net::Ipv4Addr;
use std::sync::Arc;
use std::time::Duration;

use hickory_proto::op::{Edns, Message, MessageType, OpCode, Query};
use hickory_proto::rr::rdata::opt::EdnsCode;
use hickory_proto::rr::rdata::{A, HTTPS, MX, SRV, SVCB, TSIG, TXT, tsig::TsigAlgorithm};
use hickory_proto::rr::{DNSClass, Name, RData, Record, RecordType};
use tdns_transport::{ClientRequest, IngressLimits, Transport, bind_dns, serve_tcp, serve_udp};
use tdns_wire::datagram::Datagram;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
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
    service_with_cap(messages, SERVER_CAP)
}

fn service_with_cap(
    messages: Arc<BTreeMap<u16, Datagram>>,
    server_cap: u16,
) -> impl Fn(ClientRequest) -> Option<Vec<u8>> {
    move |incoming| {
        let independent = Message::from_vec(&incoming.payload).unwrap();
        let response = messages.get(&independent.metadata.id).unwrap();
        match incoming.ingress.transport {
            Transport::Udp => {
                let request = Datagram::decode(&incoming.payload).unwrap();
                response.encode_public_udp(&request, server_cap).ok()
            }
            _ => response.encode_public().ok(),
        }
    }
}

fn within_udp_budget(packet: &[u8], limit: u16) -> bool {
    packet.len() <= usize::from(limit)
}

fn wire_hex(packet: &[u8]) -> String {
    let mut hex = String::with_capacity(packet.len() * 2);
    for byte in packet {
        write!(hex, "{byte:02x}").unwrap();
    }
    hex
}

async fn udp_exchange(
    client: &UdpSocket,
    listener: std::net::SocketAddr,
    request: &[u8],
) -> Vec<u8> {
    client.send_to(request, listener).await.unwrap();
    let mut bytes = vec![0; usize::from(u16::MAX)];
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

#[test]
fn s03_udp_002_seeded_txt_responses_stay_within_the_effective_budget() {
    let mut random = 0x8e71_30b5u32;
    for id in 1..=512u16 {
        random ^= random << 13;
        random ^= random >> 17;
        random ^= random << 5;
        let advertised = u16::try_from(400 + random % 1250).unwrap();
        let limit = advertised.clamp(512, SERVER_CAP);
        let offset = i16::try_from((random >> 16) % 65).unwrap() - 32;
        let size = limit.checked_add_signed(offset).unwrap();
        let query = request(id, RecordType::TXT, Some(advertised));
        let request = Datagram::decode(&request_bytes(&query, Some(advertised))).unwrap();
        let full = txt_reply(&query, usize::from(size)).to_vec().unwrap();
        let response = Datagram::decode(&full).unwrap();
        let observed = response.encode_public_udp(&request, SERVER_CAP).unwrap();
        assert!(
            within_udp_budget(&observed, limit),
            "seed state {random:#x}"
        );
        let parsed = Message::from_vec(&observed).unwrap();
        assert_eq!(parsed.metadata.id, id, "seed state {random:#x}");
        assert_eq!(
            parsed.metadata.truncation,
            offset > 0,
            "seed state {random:#x}"
        );
        assert_eq!(
            parsed.answers.len(),
            usize::from(offset <= 0),
            "seed state {random:#x}"
        );
        assert_eq!(response.encode_public().unwrap(), full);
    }
}

#[tokio::test]
async fn s03_udp_002_near_limit_responses_and_tcp_retry() {
    timeout(Duration::from_secs(3), async {
        let (tcp, udp) = bind_dns((Ipv4Addr::LOCALHOST, 0).into()).await.unwrap();
        let listener = udp.local_addr().unwrap();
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
            assert!(within_udp_budget(&bytes, limit));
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
                assert!(!within_udp_budget(&expected, limit));
            } else {
                assert_eq!(bytes, expected);
            }
            let tcp_bytes = tcp_exchange(&mut tcp_client, &query).await;
            assert_eq!(tcp_bytes, expected);
            let advertised =
                advertised.map_or_else(|| "null".to_owned(), |value| value.to_string());
            let opt = got
                .edns
                .as_ref()
                .map_or_else(|| "null".to_owned(), |edns| edns.max_payload().to_string());
            let udp_size = bytes.len();
            let tcp_size = tcp_bytes.len();
            println!(
                concat!(
                    "{{\"id\":{},\"advertised\":{},\"limit\":{},\"wanted\":{},",
                    "\"udp_size\":{},\"udp_tc\":{},\"udp_id\":{},\"udp_answer\":{},",
                    "\"udp_rcode\":\"NoError\",\"udp_opt\":{},\"tcp_size\":{},\"tcp_id\":{},",
                    "\"udp_hex\":\"{}\",\"tcp_hex\":\"{}\"}}"
                ),
                id,
                advertised,
                limit,
                size,
                udp_size,
                got.metadata.truncation,
                got.metadata.id,
                got.answers.len(),
                opt,
                tcp_size,
                id,
                wire_hex(&bytes),
                wire_hex(&tcp_bytes),
            );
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

fn text_name(name: &Name) -> String {
    name.to_ascii().trim_end_matches('.').to_owned()
}

fn section_keys(records: &[Record]) -> Vec<String> {
    let mut keys: Vec<_> = records
        .iter()
        .map(|record| {
            let data = match &record.data {
                RData::A(A(ip)) => ip.to_string(),
                RData::MX(mx) => format!("{} {}", mx.preference, text_name(&mx.exchange)),
                RData::SRV(srv) => format!(
                    "{} {} {} {}",
                    srv.priority,
                    srv.weight,
                    srv.port,
                    text_name(&srv.target)
                ),
                RData::SVCB(svcb) | RData::HTTPS(HTTPS(svcb)) if svcb.svc_params.is_empty() => {
                    format!("{} {}", svcb.svc_priority, text_name(&svcb.target_name))
                }
                data => panic!("unexpected service fixture record {data:?}"),
            };
            let owner = text_name(&record.name);
            let ttl = record.ttl;
            let class = record.dns_class;
            if matches!(record.data, RData::A(_)) {
                format!("{owner} {ttl} {class} {data}")
            } else {
                format!("{owner} {ttl} {class} {} {data}", record.record_type())
            }
        })
        .collect();
    keys.sort();
    keys
}

fn add_glue(reply: &mut Message, count: u8) {
    let owner = Name::from_ascii("host0.fixture.example.").unwrap();
    for index in 0..count {
        reply.add_additional(Record::from_rdata(
            owner.clone(),
            60,
            RData::A(A(Ipv4Addr::new(192, 0, 2, index))),
        ));
    }
}

async fn inspect_glue_decision(
    id: u16,
    kind: RecordType,
    answer_count: u8,
    glue_count: u8,
    truncated: bool,
) {
    timeout(Duration::from_secs(3), async {
        let request = request(id, kind, Some(512));
        let owner = request.queries[0].name.clone();
        let mut answer = reply_to(&request);
        for index in 0..answer_count {
            let data = if kind == RecordType::TXT {
                RData::TXT(TXT::try_new(std::iter::once(b"fixture".to_vec())).unwrap())
            } else {
                service_data(kind, index)
            };
            answer.add_answer(Record::from_rdata(owner.clone(), 60, data));
        }
        add_glue(&mut answer, glue_count);
        let full = answer.to_vec().unwrap();
        assert!(full.len() > 512);
        let responses = BTreeMap::from([(id, Datagram::decode(&full).unwrap())]);
        let handler = service(Arc::new(responses));
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let listener = socket.local_addr().unwrap();
        let (stop, mut shutdown) = watch::channel(false);
        let server = tokio::spawn(serve_udp(
            socket,
            IngressLimits::default(),
            move |request| std::future::ready(handler(request)),
            async move {
                let _ = shutdown.changed().await;
            },
        ));
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let bytes = udp_exchange(&client, listener, &request_bytes(&request, Some(512))).await;
        stop.send(true).unwrap();
        server.await.unwrap().unwrap();

        assert!(within_udp_budget(&bytes, 512));
        let reply = Message::from_vec(&bytes).unwrap();
        assert_eq!(reply.metadata.id, id);
        assert_eq!(reply.metadata.response_code.low(), 0);
        assert_eq!(reply.metadata.truncation, truncated);
        assert_eq!(reply.queries, answer.queries);
        assert_eq!(reply.edns.as_ref().map(Edns::max_payload), Some(SERVER_CAP));
        assert!(reply.metadata.authoritative);
        assert!(reply.additionals.is_empty());
        assert_eq!(
            reply.answers,
            if truncated {
                Vec::new()
            } else {
                answer.answers
            }
        );

        println!(
            "glue-observation {} {} {} {} {} {} {}",
            reply.metadata.id,
            reply.queries[0].query_type,
            answer.additionals.len(),
            full.len(),
            bytes.len(),
            reply.metadata.truncation,
            reply.answers.len(),
        );
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn s03_udp_glue_mx_with_glue_and_oversized_answers() {
    inspect_glue_decision(401, RecordType::MX, 40, 40, true).await;
}

#[tokio::test]
async fn s03_udp_glue_mx_without_glue_and_oversized_answers() {
    inspect_glue_decision(402, RecordType::MX, 40, 0, true).await;
}

#[tokio::test]
async fn s03_udp_glue_txt_with_glue_truncates() {
    inspect_glue_decision(403, RecordType::TXT, 1, 40, true).await;
}

#[tokio::test]
async fn s03_udp_glue_mx_with_glue_and_fitting_answer() {
    inspect_glue_decision(404, RecordType::MX, 1, 40, false).await;
}

#[tokio::test]
async fn s03_udp_002_service_replies_drop_glue_before_truncating_answers() {
    timeout(Duration::from_secs(3), async {
        let (tcp, udp) = bind_dns((Ipv4Addr::LOCALHOST, 0).into()).await.unwrap();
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
                add_glue(&mut answer, 40);
                let encoded = answer.to_vec().unwrap();
                assert!(encoded.len() > 512);
                expected.insert(id, Datagram::decode(&encoded).unwrap());
                cases.push((request_bytes(&query, Some(512)), answer, large_answers));
            }
        }
        let (stop, mut wait) = watch::channel(false);
        let mut tcp_stop = stop.subscribe();
        let expected = Arc::new(expected);
        let handler = service(Arc::clone(&expected));
        let tcp_handler = service(expected);
        let tcp = tokio::spawn(serve_tcp(
            tcp,
            IngressLimits::default(),
            move |r| std::future::ready(tcp_handler(r)),
            async move {
                let _ = tcp_stop.changed().await;
            },
        ));
        let udp = tokio::spawn(serve_udp(
            udp,
            IngressLimits::default(),
            move |r| std::future::ready(handler(r)),
            async move {
                let _ = wait.changed().await;
            },
        ));
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut stream = TcpStream::connect(listener).await.unwrap();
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
            let full = tcp_exchange(&mut stream, &query).await;
            let tcp_reply = Message::from_vec(&full).unwrap();
            assert_eq!(tcp_reply, expected);
            let option_size = |reply: &Message| {
                reply
                    .edns
                    .as_ref()
                    .map_or_else(|| "null".to_owned(), |edns| edns.max_payload().to_string())
            };
            println!(
                concat!(
                    "{{\"service_id\":{},\"rr_type\":\"{}\",\"oversized\":{},",
                    "\"udp_size\":{},\"udp_tc\":{},\"udp_opt\":{},\"udp_authority\":{},",
                    "\"udp_service\":{:?},\"udp_glue\":{:?},",
                    "\"tcp_size\":{},\"tcp_tc\":{},\"tcp_opt\":{},\"tcp_authority\":{},",
                    "\"tcp_service\":{:?},\"tcp_glue\":{:?}}}"
                ),
                got.metadata.id,
                got.queries[0].query_type,
                large_answers,
                bytes.len(),
                got.metadata.truncation,
                option_size(&got),
                got.authorities.len(),
                section_keys(&got.answers),
                section_keys(&got.additionals),
                full.len(),
                tcp_reply.metadata.truncation,
                option_size(&tcp_reply),
                tcp_reply.authorities.len(),
                section_keys(&tcp_reply.answers),
                section_keys(&tcp_reply.additionals),
            );
        }
        stop.send(true).unwrap();
        udp.await.unwrap().unwrap();
        tcp.await.unwrap().unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn s03_udp_001_soa_names_and_following_rr_agree_over_udp_and_tcp() {
    timeout(Duration::from_secs(3), async {
        let (tcp, udp) = bind_dns((Ipv4Addr::LOCALHOST, 0).into()).await.unwrap();
        let listener = udp.local_addr().unwrap();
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
            queries.push((fixture.query, expected, length));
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
        for (query, expected, input_rdlength) in queries {
            let udp = udp_exchange(&udp_client, listener, &query).await;
            let tcp = tcp_exchange(&mut tcp_client, &query).await;
            let observed = Message::from_vec(&udp).unwrap();
            assert_eq!(observed, expected);
            assert_eq!(Message::from_vec(&tcp).unwrap(), expected);
            let records = &observed.answers;
            let (RData::SOA(soa), RData::A(A(ipv4))) = (&records[0].data, &records[1].data) else {
                panic!("unexpected SOA layout fixture response");
            };
            println!(
                concat!(
                    "{{\"soa_id\":{},\"input_rdlength\":{},\"question\":\"{}\",",
                    "\"mname\":\"{}\",\"rname\":\"{}\",\"serial\":{},\"refresh\":{},",
                    "\"retry\":{},\"expire\":{},\"minimum\":{},\"next_owner\":\"{}\",",
                    "\"next_ipv4\":\"{}\",\"shifted_boundary_rejected\":true}}"
                ),
                observed.metadata.id,
                input_rdlength,
                text_name(&observed.queries[0].name),
                text_name(&soa.mname),
                text_name(&soa.rname),
                soa.serial,
                soa.refresh,
                soa.retry,
                soa.expire,
                soa.minimum,
                text_name(&records[1].name),
                ipv4
            );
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

/// Replay the exact five-byte fuzzer prefix and unsigned response from every
/// frozen input. The Python packet builder supplies both byte oracles, so a
/// regression shared by UDP and TCP cannot make the comparison pass.
#[tokio::test]
async fn s03_udp_002_public_fuzz_corpus_over_both_sockets() {
    use base64::{Engine as _, engine::general_purpose::STANDARD};

    let mut cases = Vec::new();
    let mut responses = BTreeMap::new();
    for row in include_str!("../../../fuzz/udp-budget.tsv").lines() {
        let mut fields = row.split('\t');
        let name = fields.next().unwrap();
        let seed = STANDARD.decode(fields.next().unwrap()).unwrap();
        let (prefix, full) = seed.split_at(5);
        let udp = match fields.next().unwrap() {
            "=" => full.to_vec(),
            encoded => STANDARD.decode(encoded).unwrap(),
        };
        assert_eq!(fields.next(), None);
        let offered = (prefix[0] == 1).then(|| u16::from_be_bytes([prefix[1], prefix[2]]));
        let cap = u16::from_be_bytes([prefix[3], prefix[4]]);
        let limit = offered.unwrap_or(512).clamp(512, cap);
        let parsed = Message::from_vec(full).unwrap();
        let mut query = Message::new(
            parsed.metadata.id,
            MessageType::Query,
            parsed.metadata.op_code,
        );
        query.add_queries(parsed.queries);
        if let Some(size) = offered {
            let mut edns = Edns::new();
            edns.set_max_payload(size);
            query.set_edns(edns);
        }
        let query = request_bytes(&query, offered);
        let reply = Datagram::decode(full).unwrap();
        assert!(responses.insert(parsed.metadata.id, (cap, reply)).is_none());
        cases.push((name, query, limit, udp, full.to_vec()));
    }
    assert_eq!(cases.len(), 109);
    let responses = Arc::new(responses);
    let handler = move |request: ClientRequest| {
        let query = Datagram::decode(&request.payload).unwrap();
        let (cap, response) = &responses[&query.id()];
        let bytes = match request.ingress.transport {
            Transport::Udp => response.encode_public_udp(&query, *cap),
            Transport::Tcp => response.encode_public(),
            other => panic!("unexpected transport {other:?}"),
        };
        std::future::ready(Some(bytes.unwrap()))
    };
    timeout(Duration::from_secs(10), async {
        let (tcp, udp) = bind_dns((Ipv4Addr::LOCALHOST, 0).into()).await.unwrap();
        let listener = udp.local_addr().unwrap();
        let (stop, mut first) = watch::channel(false);
        let mut second = stop.subscribe();
        let udp = tokio::spawn(serve_udp(
            udp,
            IngressLimits::default(),
            handler.clone(),
            async move {
                let _ = first.changed().await;
            },
        ));
        let tcp = tokio::spawn(serve_tcp(
            tcp,
            IngressLimits::default(),
            handler,
            async move {
                let _ = second.changed().await;
            },
        ));
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut stream = TcpStream::connect(listener).await.unwrap();
        let mut buffer = vec![0; usize::from(u16::MAX)];
        for (name, query, limit, expected, full) in cases {
            client.send_to(&query, listener).await.unwrap();
            let (n, peer) = client.recv_from(&mut buffer).await.unwrap();
            assert_eq!(peer, listener);
            let wire = &buffer[..n];
            assert!(within_udp_budget(wire, limit), "{name}");
            assert_eq!(wire, expected, "UDP {name}");
            let parsed = Message::from_vec(wire).unwrap();
            if name.ends_with("-ede-513")
                || name.contains("-after-ede-")
                || name.contains("-after-both-")
            {
                let has_ede = parsed
                    .edns
                    .as_ref()
                    .is_some_and(|edns| !edns.options().get_all(EdnsCode::Unknown(15)).is_empty());
                assert!(!has_ede, "oversized supplemental EDE survived: {name}");
                assert!(parsed.metadata.truncation, "TC was not retained: {name}");
            }
            if name.starts_with("compressed-retry-")
                && (name.ends_with("-511") || name.ends_with("-512"))
            {
                assert!(
                    !parsed.metadata.truncation,
                    "complete retry was truncated: {name}"
                );
                assert!(parsed.edns.is_none(), "EDNS was invented for {name}");
                assert_eq!(parsed.answers.len(), 1, "service answer was lost: {name}");
                assert_eq!(
                    parsed.authorities.len(),
                    2,
                    "authority RRset was lost: {name}"
                );
                assert!(parsed.additionals.is_empty(), "glue was retained: {name}");
            }
            let retry = tcp_exchange(&mut stream, &query).await;
            assert_eq!(retry, full, "TCP {name}");
            Message::from_vec(&retry).unwrap();
            println!(
                "{{\"boundary\":\"{name}\",\"udp_hex\":\"{}\",\"tcp_hex\":\"{}\"}}",
                wire_hex(wire),
                wire_hex(&retry),
            );
        }
        stop.send(true).unwrap();
        udp.await.unwrap().unwrap();
        tcp.await.unwrap().unwrap();
    })
    .await
    .unwrap();
}

#[test]
fn s03_udp_002_retained_fuzzer_regressions_keep_compressible_service_glue() {
    use base64::{Engine as _, engine::general_purpose::STANDARD};

    for row in include_str!("../../../fuzz/udp-response-budget-regressions.tsv").lines() {
        let (name, encoded) = row.split_once('\t').unwrap();
        let seed = STANDARD.decode(encoded).unwrap();
        let (prefix, full) = seed.split_at(5);
        assert_eq!(prefix, [1, 2, 0, 4, 0xd0], "{name}");
        let offered = u16::from_be_bytes([prefix[1], prefix[2]]);
        let cap = u16::from_be_bytes([prefix[3], prefix[4]]);
        let answer_message = Message::from_vec(full).unwrap();
        assert_eq!(answer_message.queries.len(), 1, "{name}");
        assert_eq!(answer_message.answers.len(), 1, "{name}");
        assert_eq!(answer_message.authorities.len(), 0, "{name}");
        assert_eq!(answer_message.additionals.len(), 25, "{name}");
        assert!(matches!(
            answer_message.queries[0].query_type,
            RecordType::SVCB | RecordType::HTTPS
        ));

        let mut query = Message::new(
            answer_message.metadata.id,
            MessageType::Query,
            answer_message.metadata.op_code,
        );
        query.add_queries(answer_message.queries.iter().cloned());
        let mut edns = Edns::new();
        edns.set_max_payload(offered);
        query.set_edns(edns);
        let request = Datagram::decode(&request_bytes(&query, Some(offered))).unwrap();
        let response = Datagram::decode(full).unwrap();

        // These minimized fuzz inputs have a large uncompressed image, but
        // their repeated glue owners compress enough to fit the 512-byte cap.
        // Keep the entire response when the finished wire image fits.
        let expected_wire = response.encode_public().unwrap();
        assert!(within_udp_budget(&expected_wire, offered), "{name}");
        let actual = response.encode_public_udp(&request, cap).unwrap();
        assert!(within_udp_budget(&actual, offered), "{name}");
        assert_eq!(actual, expected_wire, "{name}");

        let parsed = Message::from_vec(&actual).unwrap();
        assert!(!parsed.metadata.truncation, "{name}");
        assert_eq!(parsed.answers, answer_message.answers, "{name}");
        assert_eq!(parsed.additionals, answer_message.additionals, "{name}");
        assert_eq!(
            parsed.edns.as_ref().map(Edns::max_payload),
            Some(SERVER_CAP)
        );
    }
}

#[test]
fn s03_udp_002_dnssec_rrsets_fit_or_truncate_as_complete_responses() {
    const DNSKEY: &[u8] = include_bytes!(
        "../../../vendor/hickory-proto/src/dnssec/testdata/mldsa44_bind_dnskey.wire"
    );
    const SIGNED_A: &[u8] =
        include_bytes!("../../../vendor/hickory-proto/src/dnssec/testdata/mldsa44_bind_a.wire");

    for (name, wire, budget) in [("DNSKEY", DNSKEY, 1232), ("A", SIGNED_A, 1232)] {
        let response = Datagram::decode(wire).unwrap();
        let original = Message::from_vec(wire).unwrap();
        assert!(
            original
                .answers
                .iter()
                .chain(&original.authorities)
                .chain(&original.additionals)
                .any(|record| record.record_type() == RecordType::RRSIG),
            "{name} fixture lost its DNSSEC signature records"
        );

        let mut query = Message::new(
            original.metadata.id,
            MessageType::Query,
            original.metadata.op_code,
        );
        query.add_queries(original.queries.iter().cloned());
        let mut edns = Edns::new();
        edns.set_dnssec_ok(true).set_max_payload(u16::MAX);
        query.set_edns(edns);
        let request = Datagram::decode(&query.to_vec().unwrap()).unwrap();

        let full = response.encode_public().unwrap();
        let full_len = u16::try_from(full.len()).unwrap();
        for server_limit in [budget, full_len - 1, full_len, u16::MAX] {
            let encoded = response.encode_public_udp(&request, server_limit).unwrap();
            let parsed = Message::from_vec(&encoded).unwrap();
            if server_limit < full_len {
                assert!(within_udp_budget(&encoded, server_limit), "{name}");
                assert!(parsed.metadata.truncation, "{name}");
                assert!(parsed.answers.is_empty(), "{name}");
                assert!(parsed.authorities.is_empty(), "{name}");
            } else {
                assert_eq!(encoded, full, "{name} exact and maximum budgets");
                assert_eq!(parsed.answers, original.answers, "{name}");
                assert_eq!(parsed.authorities, original.authorities, "{name}");
                assert_eq!(parsed.additionals, original.additionals, "{name}");
            }
        }

        let truncated = response.encode_public_udp(&request, budget).unwrap();
        assert!(within_udp_budget(&truncated, budget), "{name}");
        let truncated = Message::from_vec(&truncated).unwrap();
        assert!(truncated.metadata.truncation, "{name}");
        assert_eq!(truncated.queries, original.queries, "{name}");
        assert!(truncated.answers.is_empty(), "{name}");
        assert!(truncated.authorities.is_empty(), "{name}");
        assert!(truncated.additionals.is_empty(), "{name}");
    }
}

/// Send the signed public fixtures through the real UDP and TCP listeners.
/// The public encoder's unit-level byte checks do not exercise transport
/// framing or request-budget propagation.
#[tokio::test]
async fn s03_udp_002_signed_dnssec_fixtures_over_real_sockets() {
    const DNSKEY: &[u8] = include_bytes!(
        "../../../vendor/hickory-proto/src/dnssec/testdata/mldsa44_bind_dnskey.wire"
    );
    const SIGNED_A: &[u8] =
        include_bytes!("../../../vendor/hickory-proto/src/dnssec/testdata/mldsa44_bind_a.wire");

    timeout(Duration::from_secs(5), async {
        let fixtures = [("mldsa44-dnskey", DNSKEY), ("mldsa44-signed-a", SIGNED_A)];
        let mut responses = BTreeMap::new();
        let mut cases = Vec::new();
        for (name, wire) in fixtures {
            let original = Message::from_vec(wire).unwrap();
            let response = Datagram::decode(wire).unwrap();
            assert!(
                original
                    .answers
                    .iter()
                    .chain(&original.authorities)
                    .chain(&original.additionals)
                    .any(|record| record.record_type() == RecordType::RRSIG),
                "{name} fixture lost its DNSSEC signatures"
            );
            assert!(
                original.to_vec().unwrap().len() > usize::from(SERVER_CAP),
                "{name} fixture must exercise the UDP truncation path"
            );
            assert!(responses.insert(original.metadata.id, response).is_none());

            for budget in [SERVER_CAP, 4095, 4096] {
                let mut query = Message::new(
                    original.metadata.id,
                    MessageType::Query,
                    original.metadata.op_code,
                );
                query.add_queries(original.queries.iter().cloned());
                let mut edns = Edns::new();
                edns.set_dnssec_ok(true).set_max_payload(budget);
                query.set_edns(edns);
                cases.push((
                    name,
                    budget,
                    request_bytes(&query, Some(budget)),
                    original.clone(),
                ));
            }
        }

        let responses = Arc::new(responses);
        let udp_handler = service_with_cap(Arc::clone(&responses), 4096);
        let tcp_handler = service_with_cap(responses, 4096);
        let (tcp, udp) = bind_dns((Ipv4Addr::LOCALHOST, 0).into()).await.unwrap();
        let listener = udp.local_addr().unwrap();
        let (stop, mut first) = watch::channel(false);
        let mut second = stop.subscribe();
        let udp = tokio::spawn(serve_udp(
            udp,
            IngressLimits::default(),
            move |request| std::future::ready(udp_handler(request)),
            async move {
                let _ = first.changed().await;
            },
        ));
        let tcp = tokio::spawn(serve_tcp(
            tcp,
            IngressLimits::default(),
            move |request| std::future::ready(tcp_handler(request)),
            async move {
                let _ = second.changed().await;
            },
        ));

        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut stream = TcpStream::connect(listener).await.unwrap();
        for (name, budget, query, original) in cases {
            let udp_wire = udp_exchange(&client, listener, &query).await;
            assert!(within_udp_budget(&udp_wire, budget), "{name}/{budget}");
            let udp_reply = Message::from_vec(&udp_wire).unwrap();
            assert_eq!(
                udp_reply.metadata.id, original.metadata.id,
                "{name}/{budget}"
            );
            assert_eq!(udp_reply.queries, original.queries, "{name}/{budget}");
            if usize::from(budget) < original.to_vec().unwrap().len() {
                assert!(udp_reply.metadata.truncation, "{name}/{budget}");
                assert!(udp_reply.answers.is_empty(), "{name}/{budget}");
                assert!(udp_reply.authorities.is_empty(), "{name}/{budget}");
                assert_eq!(
                    udp_reply.edns.as_ref().map(Edns::max_payload),
                    Some(4096),
                    "{name}/{budget}"
                );
            } else {
                assert!(!udp_reply.metadata.truncation, "{name}/{budget}");
                assert_eq!(udp_wire, original.to_vec().unwrap(), "{name}/{budget}");
                assert_eq!(udp_reply.answers, original.answers, "{name}/{budget}");
                assert_eq!(
                    udp_reply.authorities, original.authorities,
                    "{name}/{budget}"
                );
                assert_eq!(
                    udp_reply.additionals, original.additionals,
                    "{name}/{budget}"
                );
            }

            let tcp_wire = tcp_exchange(&mut stream, &query).await;
            let tcp_reply = Message::from_vec(&tcp_wire).unwrap();
            assert_eq!(
                tcp_reply.metadata.id, original.metadata.id,
                "{name}/{budget}"
            );
            assert!(!tcp_reply.metadata.truncation, "{name}/{budget}");
            assert_eq!(tcp_reply.queries, original.queries, "{name}/{budget}");
            assert_eq!(tcp_reply.answers, original.answers, "{name}/{budget}");
            assert_eq!(
                tcp_reply.authorities, original.authorities,
                "{name}/{budget}"
            );
            assert_eq!(
                tcp_reply.additionals, original.additionals,
                "{name}/{budget}"
            );
            assert!(
                tcp_reply
                    .answers
                    .iter()
                    .chain(&tcp_reply.authorities)
                    .chain(&tcp_reply.additionals)
                    .any(|record| record.record_type() == RecordType::RRSIG),
                "{name}/{budget} TCP retry lost its signatures"
            );

            println!(
                "{{\"dnssec_boundary\":\"{name}@{budget}\",\"udp_hex\":\"{}\",\"tcp_hex\":\"{}\"}}",
                wire_hex(&udp_wire),
                wire_hex(&tcp_wire),
            );
        }

        stop.send(true).unwrap();
        udp.await.unwrap().unwrap();
        tcp.await.unwrap().unwrap();
    })
    .await
    .unwrap();
}

#[test]
fn s03_udp_002_transaction_signed_reply_is_not_rewritten() {
    let query = request(0x4567, RecordType::A, Some(1232));
    let mut reply = reply_to(&query);
    reply.add_additional({
        let signature = TSIG::new(
            TsigAlgorithm::HmacSha256,
            1,
            300,
            vec![0; 32],
            query.metadata.id,
            None,
            Vec::new(),
        );
        let mut record = Record::from_rdata(
            Name::from_ascii("fixture-key.example.").unwrap(),
            0,
            RData::TSIG(signature),
        );
        record.dns_class = DNSClass::ANY;
        record
    });

    let request = Datagram::decode(&request_bytes(&query, Some(1232))).unwrap();
    let response = Datagram::decode(&reply.to_vec().unwrap()).unwrap();
    assert!(response.is_signed());
    assert_eq!(
        response.encode_public_udp(&request, SERVER_CAP),
        Err(tdns_wire::datagram::WireError::SignedMessage)
    );
}
