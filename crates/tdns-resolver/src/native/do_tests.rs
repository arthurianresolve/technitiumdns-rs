use super::*;
use hickory_resolver::proto::{
    dnssec::{
        Algorithm, DigestType, PublicKeyBuf,
        rdata::{DNSKEY, DNSSECRData, DS, NSEC, RRSIG, sig::SigInput},
    },
    op::{Edns, MessageType, OpCode, ResponseCode},
    rr::{
        Name, RData, Record, RecordType, SerialNumber,
        rdata::{A, CNAME, NS, SOA},
    },
};
use serde_json::json;
use std::{
    net::Ipv4Addr,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tdns_transport::Transport;
use tokio::{net::UdpSocket, time::timeout};

const NAME: &str = "do.lab.example.";

fn request(id: u16, dnssec_ok: bool) -> (Datagram, Message) {
    request_type(id, dnssec_ok, RecordType::A)
}

fn request_type(id: u16, dnssec_ok: bool, kind: RecordType) -> (Datagram, Message) {
    let mut message = Message::new(id, MessageType::Query, OpCode::Query);
    message.metadata.recursion_desired = true;
    message.add_query(Query::query(Name::from_ascii(NAME).unwrap(), kind));
    let mut edns = Edns::new();
    edns.set_dnssec_ok(dnssec_ok);
    message.set_edns(edns);
    let datagram = Datagram::decode(&message.to_vec().unwrap()).unwrap();
    (datagram, message)
}

#[test]
fn generic_bogus_failure_uses_dnssec_bogus_ede() {
    let mut request = Message::query();
    request.add_query(Query::query(
        Name::from_ascii("child.example.").unwrap(),
        RecordType::DS,
    ));
    request.set_edns(Edns::new());

    let reply = reply::render(&request, Err(Failure::Bogus), true).unwrap();
    assert_eq!(reply.response_code(), ResponseCode::ServFail);
    let mut ede = reply.response_ede();
    assert_eq!(ede.next(), Some(&[0, 6][..]));
    assert!(ede.next().is_none());
}

fn signature(name: &Name, covered: RecordType) -> Record {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as u32;
    Record::from_rdata(
        name.clone(),
        60,
        RData::DNSSEC(DNSSECRData::RRSIG(RRSIG::from_sig(
            SigInput {
                type_covered: covered,
                algorithm: Algorithm::ED25519,
                num_labels: name.num_labels(),
                original_ttl: 60,
                sig_expiration: SerialNumber::new(now + 120),
                sig_inception: SerialNumber::new(now - 30),
                key_tag: 1,
                signer_name: Name::from_ascii("lab.example.").unwrap(),
            },
            vec![0x42; 64],
        ))),
    )
}

fn peer_answer(query: &Message) -> Message {
    let mut reply = Message::response(query.metadata.id, OpCode::Query);
    reply.metadata.recursion_available = true;
    reply.add_query(query.queries[0].clone());
    let name = query.queries[0].name().clone();
    reply.add_answer(Record::from_rdata(
        name.clone(),
        60,
        RData::A(A(Ipv4Addr::new(192, 0, 2, 77))),
    ));
    let dnssec_ok = query.edns.as_ref().unwrap().flags().dnssec_ok;
    if dnssec_ok {
        reply.add_answer(signature(&name, RecordType::A));
    }
    let mut edns = Edns::new();
    edns.set_dnssec_ok(dnssec_ok);
    reply.set_edns(edns);
    reply
}

fn peer_denial(query: &Message, rcode: ResponseCode) -> Message {
    let mut reply = Message::response(query.metadata.id, OpCode::Query);
    reply.metadata.response_code = rcode;
    reply.metadata.recursion_available = true;
    reply.add_query(query.queries[0].clone());
    let zone = Name::from_ascii("lab.example.").unwrap();
    reply.add_authority(Record::from_rdata(
        zone.clone(),
        60,
        RData::SOA(SOA::new(zone.clone(), zone.clone(), 1, 60, 60, 60, 60)),
    ));
    reply.add_authority(signature(&zone, RecordType::SOA));
    let owner = if rcode == ResponseCode::NXDomain {
        Name::from_ascii("a.lab.example.").unwrap()
    } else {
        query.queries[0].name().clone()
    };
    reply.add_authority(Record::from_rdata(
        owner.clone(),
        60,
        RData::DNSSEC(DNSSECRData::NSEC(NSEC::new_cover_self(
            Name::from_ascii("z.lab.example.").unwrap(),
            [RecordType::NS],
        ))),
    ));
    reply.add_authority(signature(&owner, RecordType::NSEC));
    let mut edns = Edns::new();
    edns.set_dnssec_ok(true);
    reply.set_edns(edns);
    reply
}

fn peer_alias(query: &Message) -> Message {
    let mut reply = Message::response(query.metadata.id, OpCode::Query);
    reply.metadata.recursion_available = true;
    reply.add_query(query.queries[0].clone());
    let alias = query.queries[0].name().clone();
    let target = Name::from_ascii("target.lab.example.").unwrap();
    reply.add_answer(Record::from_rdata(
        alias.clone(),
        60,
        RData::CNAME(CNAME(target.clone())),
    ));
    reply.add_answer(signature(&alias, RecordType::CNAME));
    reply.add_answer(Record::from_rdata(
        target.clone(),
        60,
        RData::A(A(Ipv4Addr::new(192, 0, 2, 77))),
    ));
    reply.add_answer(signature(&target, RecordType::A));
    reply
}

fn peer_answer_with_authority(query: &Message) -> Message {
    let mut reply = peer_answer(query);
    reply.add_authority(Record::from_rdata(
        Name::from_ascii("lab.example.").unwrap(),
        60,
        RData::NS(NS(Name::from_ascii("ns.lab.example.").unwrap())),
    ));
    reply
}

fn peer_alias_only(query: &Message) -> Message {
    let mut reply = Message::response(query.metadata.id, OpCode::Query);
    reply.metadata.recursion_available = true;
    reply.add_query(query.queries[0].clone());
    let alias = query.queries[0].name().clone();
    reply.add_answer(Record::from_rdata(
        alias.clone(),
        60,
        RData::CNAME(CNAME(Name::from_ascii("target.lab.example.").unwrap())),
    ));
    reply.add_answer(signature(&alias, RecordType::CNAME));
    reply
}

fn peer_dnssec_type(query: &Message) -> Message {
    let mut reply = Message::response(query.metadata.id, OpCode::Query);
    reply.metadata.recursion_available = true;
    reply.add_query(query.queries[0].clone());
    let name = query.queries[0].name().clone();
    let kind = query.queries[0].query_type();
    let data = match kind {
        RecordType::DNSKEY => RData::DNSSEC(DNSSECRData::DNSKEY(DNSKEY::new(
            true,
            true,
            false,
            PublicKeyBuf::new(vec![1; 32], Algorithm::ED25519),
        ))),
        RecordType::DS => RData::DNSSEC(DNSSECRData::DS(DS::new(
            1,
            Algorithm::ED25519,
            DigestType::SHA256,
            vec![1; 32],
        ))),
        RecordType::NSEC => RData::DNSSEC(DNSSECRData::NSEC(NSEC::new_cover_self(
            Name::from_ascii("z.lab.example.").unwrap(),
            [RecordType::A],
        ))),
        RecordType::RRSIG => {
            reply.add_answer(signature(&name, RecordType::A));
            return reply;
        }
        _ => unreachable!(),
    };
    reply.add_answer(Record::from_rdata(name.clone(), 60, data));
    reply.add_answer(signature(&name, kind));
    reply
}

fn service(socket: &UdpSocket) -> Arc<Service> {
    let config = json!({
        "views": [{"clients":"127.0.0.0/8", "default": {
            "mode":"udp", "address":socket.local_addr().unwrap(),
            "validate":false, "ecs":false
        }}]
    });
    Arc::new(Setup::read(config.to_string().as_bytes()).unwrap().service)
}

fn ingress() -> Ingress {
    Ingress {
        peer: "127.0.0.31:53000".parse().unwrap(),
        proxy_peer: None,
        listener: "127.0.0.1:53001".parse().unwrap(),
        transport: Transport::Udp,
        deadline: tokio::time::Instant::now() + Duration::from_secs(2),
    }
}

#[tokio::test]
async fn s05_failure_001_only_conditional_validation_exceptions_disclose_nta_on_cached_failure() {
    for default_validates in [false, true] {
        let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let address = peer.local_addr().unwrap();
        let config = json!({"views": [{
            "clients": "127.0.0.0/8",
            "default": {"mode": "udp", "address": address, "validate": default_validates},
            "forwarders": [{"name": "local", "target": {
                "mode": "udp", "address": address, "validate": false
            }}]
        }]});
        let service = Setup::read(config.to_string().as_bytes()).unwrap().service;
        let observe = async {
            for id in [901, 902] {
                let (query, _) = request(id, false);
                let route = service.zone_route(ingress(), "local").unwrap();
                let reply = service
                    .resolve(&query, ingress(), Some(route))
                    .await
                    .unwrap();
                assert_eq!(reply.response_code(), ResponseCode::ServFail);
                let codes: Vec<_> = reply
                    .response_ede()
                    .map(|data| u16::from_be_bytes([data[0], data[1]]))
                    .collect();
                let expected: &[u16] = if default_validates {
                    &[22, 13, 33]
                } else {
                    &[22, 13]
                };
                assert_eq!(codes, expected);
            }
        };
        let respond_once = async {
            let mut buf = [0; 2048];
            let (len, from) = peer.recv_from(&mut buf).await.unwrap();
            let query = Message::from_vec(&buf[..len]).unwrap();
            let mut failed = Message::response(query.metadata.id, OpCode::Query);
            failed.metadata.response_code = ResponseCode::ServFail;
            failed.add_query(query.queries[0].clone());
            peer.send_to(&failed.to_vec().unwrap(), from).await.unwrap();
        };
        timeout(Duration::from_secs(3), async {
            tokio::join!(observe, respond_once)
        })
        .await
        .unwrap();
        assert_eq!(
            peer.try_recv(&mut [0; 2048]).unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
    }
}

#[derive(Debug)]
struct Observation {
    client_do: bool,
    peer_do: Option<bool>,
    reply_do: bool,
    signatures: usize,
    ad: bool,
}

async fn observe(
    service: &Service,
    socket: Arc<UdpSocket>,
    id: u16,
    dnssec_ok: bool,
) -> Observation {
    let (query, _) = request(id, dnssec_ok);
    let peer = tokio::spawn(async move {
        let mut bytes = [0; 2048];
        let Ok(Ok((size, from))) =
            timeout(Duration::from_millis(500), socket.recv_from(&mut bytes)).await
        else {
            return None;
        };
        let outbound = Message::from_vec(&bytes[..size]).unwrap();
        let reply = peer_answer(&outbound);
        socket
            .send_to(&reply.to_vec().unwrap(), from)
            .await
            .unwrap();
        Some(outbound.edns.as_ref().unwrap().flags().dnssec_ok)
    });
    let answer = timeout(
        Duration::from_secs(3),
        service.lookup(&query, ingress(), 0, 0),
    )
    .await
    .unwrap()
    .unwrap()
    .expect("resolver dropped DO-only response");
    let peer_do = peer.await.unwrap();
    let wire = Message::from_vec(&answer.encode_public().unwrap()).unwrap();
    assert_eq!(wire.metadata.response_code, ResponseCode::NoError);
    assert_eq!(wire.metadata.id, id);
    assert!(
        wire.answers
            .iter()
            .any(|r| r.record_type() == RecordType::A)
    );
    Observation {
        client_do: dnssec_ok,
        peer_do,
        reply_do: wire.edns.as_ref().unwrap().flags().dnssec_ok,
        signatures: wire
            .answers
            .iter()
            .filter(|r| r.record_type() == RecordType::RRSIG)
            .count(),
        ad: wire.metadata.authentic_data,
    }
}

#[tokio::test]
async fn s05_validation_003_nonvalidating_forwarder_preserves_do_only_signatures_in_both_orders() {
    let mut rows = Vec::new();
    for (first, second) in [(false, true), (true, false)] {
        let socket = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let service = service(&socket);
        rows.push(observe(&service, Arc::clone(&socket), 900, first).await);
        rows.push(observe(&service, Arc::clone(&socket), 901, second).await);
    }
    println!("S05-VALIDATION-003 DO-only forwarder observations: {rows:?}");
    for row in &rows {
        assert_eq!(row.reply_do, row.client_do);
        assert!(!row.ad);
        assert_eq!(row.signatures, usize::from(row.client_do));
    }
    assert!(
        rows[0].peer_do.is_some(),
        "first cold control did not reach peer"
    );
    assert!(
        rows[2].peer_do.is_some(),
        "reverse cold control did not reach peer"
    );
    assert!(
        rows[1].peer_do.is_some() || rows[1].signatures == 1,
        "DO=0 cache entry hid the signed answer"
    );
}

#[tokio::test]
async fn s05_validation_003_no_edns_fallback_does_not_seed_shared_do_cache() {
    let socket = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let config = json!({
        "views": [{"clients":"127.0.0.0/8", "default": {
            "mode":"udp", "address":socket.local_addr().unwrap(),
            "validate":false, "ecs":false
        }}],
        "limits":{"client_ms":2900,"worker_ms":2500}
    });
    let service = Arc::new(Setup::read(config.to_string().as_bytes()).unwrap().service);
    let peer = {
        let socket = Arc::clone(&socket);
        tokio::spawn(async move {
            let mut saw_do = false;
            for _ in 0..3 {
                let mut bytes = [0; 2048];
                let (size, from) = timeout(Duration::from_secs(3), socket.recv_from(&mut bytes))
                    .await
                    .unwrap()
                    .unwrap();
                let query = Message::from_vec(&bytes[..size]).unwrap();
                if let Some(edns) = &query.edns {
                    assert!(edns.flags().dnssec_ok);
                    saw_do = true;
                    continue;
                }
                assert!(saw_do, "plain retry preceded the DO request");
                let mut reply = Message::response(query.metadata.id, OpCode::Query);
                reply.add_query(query.queries[0].clone());
                reply.add_answer(Record::from_rdata(
                    query.queries[0].name().clone(),
                    60,
                    RData::A(A(Ipv4Addr::new(192, 0, 2, 77))),
                ));
                socket
                    .send_to(&reply.to_vec().unwrap(), from)
                    .await
                    .unwrap();
                return;
            }
            panic!("no plain retry after a silent EDNS peer");
        })
    };
    let (query, _) = request(903, false);
    let mut ingress = ingress();
    ingress.deadline = tokio::time::Instant::now() + Duration::from_secs(4);
    let answer = timeout(
        Duration::from_secs(4),
        service.lookup(&query, ingress, 0, 0),
    )
    .await
    .unwrap()
    .unwrap()
    .unwrap();
    peer.await.unwrap();
    let wire = Message::from_vec(&answer.encode_public().unwrap()).unwrap();
    assert_eq!(wire.metadata.response_code, ResponseCode::NoError);
    assert_eq!(wire.answers.len(), 1);
    assert!(!wire.edns.as_ref().unwrap().flags().dnssec_ok);

    // A DO=0 client can reuse the plain answer without another peer query.
    // The same entry cannot prove a signed answer for a DO=1 client.
    let warm = observe(&service, Arc::clone(&socket), 904, false).await;
    assert_eq!(warm.peer_do, None);
    assert_eq!(warm.signatures, 0);
    assert!(!warm.ad);
    let second = observe(&service, Arc::clone(&socket), 905, true).await;
    assert_eq!(second.peer_do, Some(true));
    assert_eq!(second.signatures, 1);
    assert!(!second.ad);
    let reused = observe(&service, Arc::clone(&socket), 906, false).await;
    assert_eq!(reused.peer_do, None);
    assert_eq!(reused.signatures, 0);
}

#[tokio::test]
async fn s05_validation_003_signed_denials_survive_shared_do_cache() {
    for rcode in [ResponseCode::NoError, ResponseCode::NXDomain] {
        let socket = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let service = service(&socket);
        for (id, dnssec_ok) in [(905, false), (906, true)] {
            let (query, _) = request(id, dnssec_ok);
            let peer = {
                let socket = Arc::clone(&socket);
                tokio::spawn(async move {
                    let mut bytes = [0; 2048];
                    let Ok(Ok((size, from))) =
                        timeout(Duration::from_millis(500), socket.recv_from(&mut bytes)).await
                    else {
                        return None;
                    };
                    let outbound = Message::from_vec(&bytes[..size]).unwrap();
                    let reply = peer_denial(&outbound, rcode);
                    socket
                        .send_to(&reply.to_vec().unwrap(), from)
                        .await
                        .unwrap();
                    Some(outbound.edns.as_ref().unwrap().flags().dnssec_ok)
                })
            };
            let answer = timeout(
                Duration::from_secs(3),
                service.lookup(&query, ingress(), 0, 0),
            )
            .await
            .unwrap()
            .unwrap()
            .unwrap();
            let peer_do = peer.await.unwrap();
            let wire = Message::from_vec(&answer.encode_public().unwrap()).unwrap();
            assert_eq!(wire.metadata.response_code, rcode);
            assert_eq!(wire.edns.as_ref().unwrap().flags().dnssec_ok, dnssec_ok);
            assert!(!wire.metadata.authentic_data);
            assert_eq!(peer_do, if dnssec_ok { None } else { Some(true) });
            assert_eq!(
                wire.authorities
                    .iter()
                    .filter(|record| record.record_type() == RecordType::RRSIG)
                    .count(),
                if dnssec_ok { 2 } else { 0 },
                "signed denial RRSIGs for {rcode:?} and DO={dnssec_ok}"
            );
            assert_eq!(
                wire.authorities
                    .iter()
                    .filter(|record| record.record_type() == RecordType::NSEC)
                    .count(),
                usize::from(dnssec_ok)
            );
        }
    }
}

#[tokio::test]
async fn s05_validation_003_same_response_alias_keeps_both_rrset_signatures() {
    let socket = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let service = service(&socket);
    for (id, dnssec_ok) in [(907, false), (908, true)] {
        let (query, _) = request(id, dnssec_ok);
        let peer = {
            let socket = Arc::clone(&socket);
            tokio::spawn(async move {
                let mut bytes = [0; 2048];
                let Ok(Ok((size, from))) =
                    timeout(Duration::from_millis(500), socket.recv_from(&mut bytes)).await
                else {
                    return None;
                };
                let outbound = Message::from_vec(&bytes[..size]).unwrap();
                let reply = peer_alias(&outbound);
                socket
                    .send_to(&reply.to_vec().unwrap(), from)
                    .await
                    .unwrap();
                Some(outbound.edns.as_ref().unwrap().flags().dnssec_ok)
            })
        };
        let answer = timeout(
            Duration::from_secs(3),
            service.lookup(&query, ingress(), 0, 0),
        )
        .await
        .unwrap()
        .unwrap()
        .unwrap();
        let peer_do = peer.await.unwrap();
        let wire = Message::from_vec(&answer.encode_public().unwrap()).unwrap();
        assert_eq!(peer_do, if dnssec_ok { None } else { Some(true) });
        assert_eq!(wire.edns.as_ref().unwrap().flags().dnssec_ok, dnssec_ok);
        assert!(!wire.metadata.authentic_data);
        assert_eq!(
            wire.answers
                .iter()
                .filter(|record| record.record_type() == RecordType::RRSIG)
                .count(),
            if dnssec_ok { 2 } else { 0 }
        );
    }
}

#[tokio::test]
async fn s05_validation_003_positive_authority_does_not_hide_answer_signature() {
    let socket = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let service = service(&socket);
    for (id, dnssec_ok) in [(909, false), (910, true)] {
        let (query, _) = request(id, dnssec_ok);
        let peer = {
            let socket = Arc::clone(&socket);
            tokio::spawn(async move {
                let mut bytes = [0; 2048];
                let Ok(Ok((size, from))) =
                    timeout(Duration::from_millis(500), socket.recv_from(&mut bytes)).await
                else {
                    return None;
                };
                let outbound = Message::from_vec(&bytes[..size]).unwrap();
                let reply = peer_answer_with_authority(&outbound);
                socket
                    .send_to(&reply.to_vec().unwrap(), from)
                    .await
                    .unwrap();
                Some(outbound.edns.as_ref().unwrap().flags().dnssec_ok)
            })
        };
        let answer = timeout(
            Duration::from_secs(3),
            service.lookup(&query, ingress(), 0, 0),
        )
        .await
        .unwrap()
        .unwrap()
        .unwrap();
        let peer_do = peer.await.unwrap();
        let wire = Message::from_vec(&answer.encode_public().unwrap()).unwrap();
        assert_eq!(peer_do, if dnssec_ok { None } else { Some(true) });
        assert_eq!(wire.edns.as_ref().unwrap().flags().dnssec_ok, dnssec_ok);
        assert!(!wire.metadata.authentic_data);
        assert_eq!(
            wire.answers
                .iter()
                .filter(|record| record.record_type() == RecordType::RRSIG)
                .count(),
            usize::from(dnssec_ok)
        );
    }
}

#[tokio::test]
async fn s05_validation_003_two_response_alias_keeps_signatures_in_both_client_orders() {
    for (first, second) in [(false, true), (true, false)] {
        let socket = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let service = service(&socket);
        for (id, dnssec_ok) in [(911, first), (912, second)] {
            let (query, _) = request(id, dnssec_ok);
            let peer = {
                let socket = Arc::clone(&socket);
                tokio::spawn(async move {
                    let mut bytes = [0; 2048];
                    let Ok(Ok((size, from))) =
                        timeout(Duration::from_millis(500), socket.recv_from(&mut bytes)).await
                    else {
                        return None;
                    };
                    let outbound = Message::from_vec(&bytes[..size]).unwrap();
                    assert_eq!(outbound.queries[0].name().to_ascii(), NAME);
                    assert!(outbound.edns.as_ref().unwrap().flags().dnssec_ok);
                    let alias = peer_alias_only(&outbound);
                    socket
                        .send_to(&alias.to_vec().unwrap(), from)
                        .await
                        .unwrap();
                    let (size, from) =
                        timeout(Duration::from_millis(500), socket.recv_from(&mut bytes))
                            .await
                            .unwrap()
                            .unwrap();
                    let terminal = Message::from_vec(&bytes[..size]).unwrap();
                    assert_eq!(terminal.queries[0].name().to_ascii(), "target.lab.example.");
                    assert!(terminal.edns.as_ref().unwrap().flags().dnssec_ok);
                    let reply = peer_answer(&terminal);
                    socket
                        .send_to(&reply.to_vec().unwrap(), from)
                        .await
                        .unwrap();
                    Some(2)
                })
            };
            let answer = timeout(
                Duration::from_secs(3),
                service.lookup(&query, ingress(), 0, 0),
            )
            .await
            .unwrap()
            .unwrap()
            .unwrap();
            let peer_queries = peer.await.unwrap();
            let wire = Message::from_vec(&answer.encode_public().unwrap()).unwrap();
            assert_eq!(peer_queries, if id == 911 { Some(2) } else { None });
            assert_eq!(wire.edns.as_ref().unwrap().flags().dnssec_ok, dnssec_ok);
            assert!(!wire.metadata.authentic_data);
            assert_eq!(
                wire.answers
                    .iter()
                    .filter(|record| record.record_type() == RecordType::RRSIG)
                    .count(),
                if dnssec_ok { 2 } else { 0 },
                "two-response alias signatures for DO={dnssec_ok}"
            );
        }
    }
}

#[tokio::test]
async fn s05_validation_003_direct_dnssec_types_survive_shared_do_cache() {
    for kind in [
        RecordType::DNSKEY,
        RecordType::DS,
        RecordType::NSEC,
        RecordType::RRSIG,
    ] {
        let socket = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let service = service(&socket);
        for (id, dnssec_ok) in [(913, false), (914, true)] {
            let (query, _) = request_type(id, dnssec_ok, kind);
            let peer = {
                let socket = Arc::clone(&socket);
                tokio::spawn(async move {
                    let mut bytes = [0; 2048];
                    let Ok(Ok((size, from))) =
                        timeout(Duration::from_millis(500), socket.recv_from(&mut bytes)).await
                    else {
                        return None;
                    };
                    let outbound = Message::from_vec(&bytes[..size]).unwrap();
                    assert!(outbound.edns.as_ref().unwrap().flags().dnssec_ok);
                    let reply = peer_dnssec_type(&outbound);
                    socket
                        .send_to(&reply.to_vec().unwrap(), from)
                        .await
                        .unwrap();
                    Some(kind)
                })
            };
            let answer = timeout(
                Duration::from_secs(3),
                service.lookup(&query, ingress(), 0, 0),
            )
            .await
            .unwrap()
            .unwrap()
            .unwrap();
            let peer_kind = peer.await.unwrap();
            let wire = Message::from_vec(&answer.encode_public().unwrap()).unwrap();
            assert_eq!(peer_kind, if dnssec_ok { None } else { Some(kind) });
            assert_eq!(wire.edns.as_ref().unwrap().flags().dnssec_ok, dnssec_ok);
            assert!(!wire.metadata.authentic_data);
            assert_eq!(
                wire.answers
                    .iter()
                    .filter(|record| record.record_type() == kind)
                    .count(),
                1,
                "explicit {kind} should be returned even for DO=0"
            );
            assert_eq!(
                wire.answers
                    .iter()
                    .filter(|record| record.record_type() == RecordType::RRSIG)
                    .count(),
                usize::from(dnssec_ok || kind == RecordType::RRSIG),
                "covering signature for {kind} and DO={dnssec_ok}"
            );
        }
    }
}

#[test]
fn s05_validation_003_iterative_render_echoes_do_and_supplied_signature() {
    let (_, query) = request(902, true);
    let key = Key {
        route: 0,
        generation: 0,
        query: query.queries[0].clone(),
        unchecked: false,
        need_signatures: true,
        ecs: None,
        client_source: None,
    };
    let mut answer = reply::Answer::new(&key, peer_answer(&query), false).unwrap();
    answer.validating = false;
    let rendered = reply::render(
        &query,
        Ok(reply::Hit {
            answer: Arc::new(answer),
            stale_ttl: None,
            cached: false,
        }),
        false,
    )
    .expect("iterative-like answer dropped");
    let wire = Message::from_vec(&rendered.encode_public().unwrap()).unwrap();
    println!(
        "S05-VALIDATION-003 iterative-like render: reply_do={} signatures={}",
        wire.edns.as_ref().unwrap().flags().dnssec_ok,
        wire.answers
            .iter()
            .filter(|r| r.record_type() == RecordType::RRSIG)
            .count()
    );
    assert!(wire.edns.as_ref().unwrap().flags().dnssec_ok);
    assert_eq!(
        wire.answers
            .iter()
            .filter(|r| r.record_type() == RecordType::RRSIG)
            .count(),
        1
    );
}
