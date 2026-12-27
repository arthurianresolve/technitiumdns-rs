use super::*;
use hickory_resolver::proto::{
    dnssec::{
        Algorithm,
        rdata::{DNSSECRData, RRSIG, sig::SigInput},
    },
    op::{Edns, MessageType, OpCode, ResponseCode},
    rr::{
        DNSClass, RData, Record, RecordType, SerialNumber,
        rdata::{
            A, CNAME, SOA,
            opt::{ClientSubnet, EdnsCode, EdnsOption},
        },
    },
};
use serde_json::json;
use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr},
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tdns_transport::Transport;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, UdpSocket},
    time::{Instant, timeout},
};

fn query_with_ecs(id: u16, address: IpAddr, source: u8) -> Datagram {
    custom_query(
        id,
        Some(ClientSubnet::new(address, source, 0)),
        RecordType::A,
        DNSClass::IN,
    )
}

fn custom_query(id: u16, ecs: Option<ClientSubnet>, kind: RecordType, class: DNSClass) -> Datagram {
    let mut message = Message::new(id, MessageType::Query, OpCode::Query);
    message.metadata.recursion_desired = true;
    let mut question = Query::query(Name::from_ascii("ecs.lab.example.").unwrap(), kind);
    question.set_query_class(class);
    message.add_query(question);
    if let Some(ecs) = ecs {
        let mut edns = Edns::new();
        edns.options_mut().insert(EdnsOption::Subnet(ecs));
        message.set_edns(edns);
    }
    Datagram::decode(&message.to_vec().unwrap()).unwrap()
}

fn query(id: u16, address: Ipv4Addr) -> Datagram {
    query_with_ecs(id, IpAddr::V4(address), 32)
}

fn ingress() -> Ingress {
    ingress_with_peer("127.0.0.31:53000")
}

fn ingress_with_peer(peer: &str) -> Ingress {
    Ingress {
        peer: peer.parse().unwrap(),
        proxy_peer: None,
        listener: "127.0.0.1:53001".parse().unwrap(),
        transport: Transport::Udp,
        deadline: Instant::now() + Duration::from_secs(2),
    }
}

fn service(socket: &UdpSocket) -> Arc<Service> {
    service_at(socket.local_addr().unwrap(), "udp")
}

fn service_at(address: SocketAddr, mode: &str) -> Arc<Service> {
    service_at_max_ecs_v4(address, mode, 24)
}

fn service_at_max_ecs_v4(address: SocketAddr, mode: &str, max_ecs_v4: u8) -> Arc<Service> {
    let config = json!({
        "views":[{"clients":"127.0.0.0/8", "default":{
            "mode":mode, "address":address,
            "validate":false, "ecs":true
        }}],
        "limits":{"max_ecs_v4":max_ecs_v4,"failure_secs":1}
    });
    Arc::new(Setup::read(config.to_string().as_bytes()).unwrap().service)
}

async fn receive(socket: &UdpSocket) -> (Message, SocketAddr) {
    let mut bytes = [0; 2048];
    let (len, peer) = timeout(Duration::from_secs(2), socket.recv_from(&mut bytes))
        .await
        .unwrap()
        .unwrap();
    (Message::from_vec(&bytes[..len]).unwrap(), peer)
}

fn cd_query(id: u16, dnssec_ok: bool) -> Datagram {
    let datagram = query(id, Ipv4Addr::new(198, 51, 100, 77));
    let mut message = Message::from_vec(&datagram.encode_public().unwrap()).unwrap();
    message.metadata.checking_disabled = true;
    message.edns.as_mut().unwrap().set_dnssec_ok(dnssec_ok);
    Datagram::decode(&message.to_vec().unwrap()).unwrap()
}

#[derive(Clone, Copy, Debug)]
enum SignatureWindow {
    Current,
    Expired,
    Future,
}

fn signed_positive_reply(query: &Message, window: SignatureWindow) -> Message {
    let mut reply = positive_reply(query, Ipv4Addr::new(192, 0, 2, 77), Some(24));
    let name = query.queries[0].name().clone();
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as u32;
    let (inception, expiration) = match window {
        SignatureWindow::Current => (now - 30, now + 120),
        SignatureWindow::Expired => (now - 180, now - 60),
        SignatureWindow::Future => (now + 60, now + 120),
    };
    reply.add_answer(Record::from_rdata(
        name.clone(),
        60,
        RData::DNSSEC(DNSSECRData::RRSIG(RRSIG::from_sig(
            SigInput {
                type_covered: RecordType::A,
                algorithm: Algorithm::ED25519,
                num_labels: name.num_labels(),
                original_ttl: 60,
                sig_expiration: SerialNumber::new(expiration),
                sig_inception: SerialNumber::new(inception),
                key_tag: 1,
                signer_name: Name::from_ascii("lab.example.").unwrap(),
            },
            vec![0x42; 64],
        ))),
    ));
    reply
}

fn outbound_ecs(request: &Message) -> ClientSubnet {
    let options = request
        .edns
        .as_ref()
        .unwrap()
        .options()
        .get_all(EdnsCode::Subnet);
    let [EdnsOption::Subnet(ecs)] = options.as_slice() else {
        panic!("one ECS expected")
    };
    *ecs
}

async fn respond(
    socket: &UdpSocket,
    request: (Message, SocketAddr),
    address: Ipv4Addr,
    scope: Option<u8>,
) {
    let (query, peer) = request;
    let reply = positive_reply(&query, address, scope);
    socket
        .send_to(&reply.to_vec().unwrap(), peer)
        .await
        .unwrap();
}

fn positive_reply(query: &Message, address: Ipv4Addr, scope: Option<u8>) -> Message {
    let mut reply = Message::response(query.metadata.id, OpCode::Query);
    reply.metadata.recursion_available = true;
    reply.add_query(query.queries[0].clone());
    reply.add_answer(Record::from_rdata(
        query.queries[0].name().clone(),
        60,
        RData::A(A(address)),
    ));
    if let Some(scope) = scope {
        let sent = outbound_ecs(query);
        let mut edns = Edns::new();
        edns.options_mut()
            .insert(EdnsOption::Subnet(ClientSubnet::new(
                sent.addr(),
                sent.source_prefix(),
                scope,
            )));
        reply.set_edns(edns);
    }
    reply
}

async fn respond_negative(socket: &UdpSocket, request: (Message, SocketAddr)) {
    let (query, peer) = request;
    let sent = outbound_ecs(&query);
    let mut reply = Message::response(query.metadata.id, OpCode::Query);
    reply.metadata.response_code = ResponseCode::NXDomain;
    reply.metadata.recursion_available = true;
    reply.add_query(query.queries[0].clone());
    let zone = Name::from_ascii("lab.example.").unwrap();
    reply.add_authority(Record::from_rdata(
        zone.clone(),
        60,
        RData::SOA(SOA::new(zone.clone(), zone, 1, 60, 60, 60, 60)),
    ));
    let mut edns = Edns::new();
    edns.options_mut()
        .insert(EdnsOption::Subnet(ClientSubnet::new(
            sent.addr(),
            sent.source_prefix(),
            24,
        )));
    reply.set_edns(edns);
    socket
        .send_to(&reply.to_vec().unwrap(), peer)
        .await
        .unwrap();
}

async fn respond_nodata(socket: &UdpSocket, request: (Message, SocketAddr)) {
    let (query, peer) = request;
    let mut reply = Message::response(query.metadata.id, OpCode::Query);
    reply.metadata.recursion_available = true;
    reply.add_query(query.queries[0].clone());
    let zone = Name::from_ascii("lab.example.").unwrap();
    reply.add_authority(Record::from_rdata(
        zone.clone(),
        60,
        RData::SOA(SOA::new(zone.clone(), zone, 1, 60, 60, 60, 60)),
    ));
    socket
        .send_to(&reply.to_vec().unwrap(), peer)
        .await
        .unwrap();
}

fn answer(response: &Datagram) -> Ipv4Addr {
    let message = Message::from_vec(&response.encode_public().unwrap()).unwrap();
    message
        .answers
        .iter()
        .find_map(|record| record.try_borrow::<A>().map(|address| address.data().0))
        .unwrap()
}

#[tokio::test]
async fn s05_ecs_001_prefetch_keeps_two_view_routes_and_scopes_isolated() {
    async fn lookup(service: Arc<Service>, id: u16, peer: &str) -> Datagram {
        let request = query_with_ecs(id, IpAddr::V4(Ipv4Addr::new(198, 51, 100, 77)), 32);
        service
            .resolve_or_drop(&request, ingress_with_peer(peer), None)
            .await
            .unwrap()
            .unwrap()
    }

    async fn reply(socket: &UdpSocket, request: (Message, SocketAddr), address: Ipv4Addr) {
        let response = positive_reply(&request.0, address, Some(24));
        socket
            .send_to(&response.to_vec().unwrap(), request.1)
            .await
            .unwrap();
    }

    let left_peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let right_peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let config = json!({
        "views": [
            {"clients":"127.0.0.31/32", "default":{
                "mode":"udp", "address":left_peer.local_addr().unwrap(),
                "validate":false, "ecs":true
            }},
            {"clients":"127.0.0.32/32", "default":{
                "mode":"udp", "address":right_peer.local_addr().unwrap(),
                "validate":false, "ecs":true
            }}
        ],
        "limits":{"max_ecs_v4":24,"prefetch_eligibility":60,"prefetch_trigger":59}
    });
    let service = Arc::new(Setup::read(config.to_string().as_bytes()).unwrap().service);
    let left = "127.0.0.31:53000";
    let right = "127.0.0.32:53000";
    let cold_left = tokio::spawn(lookup(Arc::clone(&service), 700, left));
    let cold_right = tokio::spawn(lookup(Arc::clone(&service), 701, right));
    let left_query = receive(&left_peer).await;
    let right_query = receive(&right_peer).await;
    for query in [&left_query.0, &right_query.0] {
        let ecs = outbound_ecs(query);
        assert_eq!(ecs.addr(), IpAddr::V4(Ipv4Addr::new(198, 51, 100, 0)));
        assert_eq!((ecs.source_prefix(), ecs.scope_prefix()), (24, 0));
    }
    reply(&left_peer, left_query, Ipv4Addr::new(192, 0, 2, 1)).await;
    reply(&right_peer, right_query, Ipv4Addr::new(192, 0, 2, 2)).await;
    assert_eq!(
        answer(&cold_left.await.unwrap()),
        Ipv4Addr::new(192, 0, 2, 1)
    );
    assert_eq!(
        answer(&cold_right.await.unwrap()),
        Ipv4Addr::new(192, 0, 2, 2)
    );

    tokio::time::sleep(Duration::from_millis(1100)).await;
    assert_eq!(
        answer(&lookup(Arc::clone(&service), 702, left).await),
        Ipv4Addr::new(192, 0, 2, 1)
    );
    let left_refresh = receive(&left_peer).await;
    assert_eq!(outbound_ecs(&left_refresh.0).source_prefix(), 24);
    assert!(
        timeout(Duration::from_millis(50), receive(&right_peer))
            .await
            .is_err()
    );
    reply(&left_peer, left_refresh, Ipv4Addr::new(192, 0, 2, 3)).await;
    timeout(Duration::from_secs(1), async {
        while answer(&lookup(Arc::clone(&service), 703, left).await) != Ipv4Addr::new(192, 0, 2, 3)
        {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap();

    assert_eq!(
        answer(&lookup(Arc::clone(&service), 704, right).await),
        Ipv4Addr::new(192, 0, 2, 2)
    );
    let right_refresh = receive(&right_peer).await;
    assert_eq!(outbound_ecs(&right_refresh.0).source_prefix(), 24);
    reply(&right_peer, right_refresh, Ipv4Addr::new(192, 0, 2, 4)).await;
    timeout(Duration::from_secs(1), async {
        while answer(&lookup(Arc::clone(&service), 705, right).await) != Ipv4Addr::new(192, 0, 2, 4)
        {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap();
    assert_eq!(
        answer(&lookup(Arc::clone(&service), 706, left).await),
        Ipv4Addr::new(192, 0, 2, 3)
    );
    assert!(
        timeout(Duration::from_millis(50), receive(&left_peer))
            .await
            .is_err()
    );
    assert!(
        timeout(Duration::from_millis(50), receive(&right_peer))
            .await
            .is_err()
    );
}

#[tokio::test]
async fn s05_ecs_001_native_forwarding_caps_isolates_and_reuses_scoped_answers() {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let service = service(&socket);
    let first = query(101, Ipv4Addr::new(198, 51, 100, 77));
    let second = query(102, Ipv4Addr::new(198, 51, 101, 88));
    let s1 = Arc::clone(&service);
    let s2 = Arc::clone(&service);
    let f1 =
        tokio::spawn(async move { s1.lookup(&first, ingress(), 0, 0).await.unwrap().unwrap() });
    let f2 =
        tokio::spawn(async move { s2.lookup(&second, ingress(), 0, 0).await.unwrap().unwrap() });

    // Both must reach the peer before either response is released. This also
    // catches coalescing inside a Hickory client shared across ECS prefixes.
    let a = receive(&socket).await;
    let b = receive(&socket).await;
    let (lower, upper) = if outbound_ecs(&a.0).addr() == IpAddr::V4(Ipv4Addr::new(198, 51, 100, 0))
    {
        (a, b)
    } else {
        (b, a)
    };
    for (request, source) in [(&lower.0, 100), (&upper.0, 101)] {
        let ecs = outbound_ecs(request);
        assert_eq!(ecs.addr(), IpAddr::V4(Ipv4Addr::new(198, 51, source, 0)));
        assert_eq!(ecs.source_prefix(), 24);
        assert_eq!(ecs.scope_prefix(), 0);
    }
    respond(&socket, upper, Ipv4Addr::new(192, 0, 2, 2), Some(24)).await;
    respond(&socket, lower, Ipv4Addr::new(192, 0, 2, 1), Some(24)).await;
    let lower_reply = f1.await.unwrap();
    let upper_reply = f2.await.unwrap();
    assert_eq!(answer(&lower_reply), Ipv4Addr::new(192, 0, 2, 1));
    assert_eq!(answer(&upper_reply), Ipv4Addr::new(192, 0, 2, 2));
    assert_eq!(lower_reply.ecs_option().unwrap().unwrap().scope_prefix, 24);
    assert_eq!(upper_reply.ecs_option().unwrap().unwrap().scope_prefix, 24);

    let same_prefix = query(103, Ipv4Addr::new(198, 51, 100, 99));
    let warm = service
        .lookup(&same_prefix, ingress(), 0, 0)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(answer(&warm), Ipv4Addr::new(192, 0, 2, 1));
    assert_eq!(
        warm.ecs_option().unwrap().unwrap().address,
        IpAddr::V4(Ipv4Addr::new(198, 51, 100, 99))
    );
    assert!(
        timeout(Duration::from_millis(50), receive(&socket))
            .await
            .is_err()
    );
}

#[tokio::test]
async fn s05_ecs_001_validation_enabled_udp_route_isolates_cd_scopes() {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let config = json!({
        "views":[{"clients":"127.0.0.0/8", "default":{
            "mode":"udp", "address":socket.local_addr().unwrap(),
            "validate":true, "ecs":true
        }}],
        "limits":{"max_ecs_v4":24,"failure_secs":1}
    });
    let service = Arc::new(Setup::read(config.to_string().as_bytes()).unwrap().service);
    let cd_query = |id, source| {
        let query = query(id, source);
        let mut message = Message::from_vec(&query.encode_public().unwrap()).unwrap();
        message.metadata.checking_disabled = true;
        Datagram::decode(&message.to_vec().unwrap()).unwrap()
    };

    for (id, source, answer_ip) in [
        (
            801,
            Ipv4Addr::new(198, 51, 100, 77),
            Ipv4Addr::new(192, 0, 2, 1),
        ),
        (
            802,
            Ipv4Addr::new(198, 51, 101, 88),
            Ipv4Addr::new(192, 0, 2, 2),
        ),
    ] {
        let request = cd_query(id, source);
        let worker = {
            let service = Arc::clone(&service);
            tokio::spawn(async move {
                service
                    .lookup(&request, ingress(), 0, 0)
                    .await
                    .unwrap()
                    .unwrap()
            })
        };
        let outbound = receive(&socket).await;
        assert_eq!(outbound.0.queries[0].query_type(), RecordType::A);
        assert!(outbound.0.metadata.checking_disabled);
        let ecs = outbound_ecs(&outbound.0);
        assert_eq!(
            ecs.addr(),
            IpAddr::V4(Ipv4Addr::new(198, 51, source.octets()[2], 0))
        );
        assert_eq!(ecs.source_prefix(), 24);
        respond(&socket, outbound, answer_ip, Some(24)).await;
        let reply = worker.await.unwrap();
        assert_eq!(answer(&reply), answer_ip);
        let wire = Message::from_vec(&reply.encode_public().unwrap()).unwrap();
        assert!(wire.metadata.checking_disabled);
        assert!(!wire.metadata.authentic_data);
        assert_eq!(reply.ecs_option().unwrap().unwrap().scope_prefix, 24);
    }

    for (id, source, answer_ip) in [
        (
            803,
            Ipv4Addr::new(198, 51, 100, 99),
            Ipv4Addr::new(192, 0, 2, 1),
        ),
        (
            804,
            Ipv4Addr::new(198, 51, 101, 99),
            Ipv4Addr::new(192, 0, 2, 2),
        ),
    ] {
        let reply = service
            .lookup(&cd_query(id, source), ingress(), 0, 0)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(answer(&reply), answer_ip);
        assert_eq!(reply.ecs_option().unwrap().unwrap().scope_prefix, 24);
    }
    assert!(
        timeout(Duration::from_millis(50), receive(&socket))
            .await
            .is_err()
    );

    let checked = query(805, Ipv4Addr::new(198, 51, 100, 88));
    let checked_worker = {
        let service = Arc::clone(&service);
        tokio::spawn(async move { service.lookup(&checked, ingress(), 0, 0).await })
    };
    let outbound = receive(&socket).await;
    assert_eq!(outbound.0.queries[0].query_type(), RecordType::A);
    assert_eq!(
        outbound_ecs(&outbound.0).addr(),
        "198.51.100.0".parse::<IpAddr>().unwrap()
    );
    assert!(outbound.0.metadata.checking_disabled);
    let mut invalid = positive_reply(&outbound.0, Ipv4Addr::new(192, 0, 2, 99), Some(24));
    let options = invalid.edns.as_mut().unwrap().options_mut();
    options.remove(EdnsCode::Subnet);
    options.insert(EdnsOption::Subnet(ClientSubnet::new(
        "198.51.101.0".parse().unwrap(),
        24,
        24,
    )));
    assert_eq!(
        outbound_ecs(&invalid).addr(),
        "198.51.101.0".parse::<IpAddr>().unwrap()
    );
    socket
        .send_to(&invalid.to_vec().unwrap(), outbound.1)
        .await
        .unwrap();
    let rejected = checked_worker.await.unwrap().unwrap().unwrap();
    let wire = Message::from_vec(&rejected.encode_public().unwrap()).unwrap();
    assert_eq!(wire.metadata.response_code, ResponseCode::ServFail);
    assert!(!wire.metadata.authentic_data);
    assert!(wire.answers.is_empty());

    let unchecked = service
        .lookup(
            &cd_query(806, Ipv4Addr::new(198, 51, 100, 99)),
            ingress(),
            0,
            0,
        )
        .await
        .unwrap()
        .unwrap();
    assert_eq!(answer(&unchecked), Ipv4Addr::new(192, 0, 2, 1));
    assert!(
        timeout(Duration::from_millis(50), receive(&socket))
            .await
            .is_err()
    );
}

#[tokio::test]
async fn s05_ecs_001_cd_do_keeps_unchecked_leaf_signature() {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let config = json!({
        "views":[{"clients":"127.0.0.0/8", "default":{
            "mode":"udp", "address":socket.local_addr().unwrap(),
            "validate":true, "ecs":true
        }}],
        "limits":{"max_ecs_v4":24,"failure_secs":1}
    });
    let service = Arc::new(Setup::read(config.to_string().as_bytes()).unwrap().service);
    let request = cd_query(810, true);
    let worker = {
        let service = Arc::clone(&service);
        tokio::spawn(async move { service.lookup(&request, ingress(), 0, 0).await })
    };
    let outbound = receive(&socket).await;
    assert!(outbound.0.metadata.checking_disabled);
    assert!(outbound.0.edns.as_ref().unwrap().flags().dnssec_ok);
    assert_eq!(outbound_ecs(&outbound.0).source_prefix(), 24);
    let signed = signed_positive_reply(&outbound.0, SignatureWindow::Current);
    socket
        .send_to(&signed.to_vec().unwrap(), outbound.1)
        .await
        .unwrap();
    let cold = worker.await.unwrap().unwrap().unwrap();
    let cold = Message::from_vec(&cold.encode_public().unwrap()).unwrap();
    assert_eq!(cold.metadata.response_code, ResponseCode::NoError);
    assert!(cold.metadata.checking_disabled);
    assert!(!cold.metadata.authentic_data);
    assert!(cold.edns.as_ref().unwrap().flags().dnssec_ok);
    assert_eq!(cold.answers.len(), 2);
    assert_eq!(cold.answers[0].record_type(), RecordType::A);
    assert_eq!(cold.answers[1].record_type(), RecordType::RRSIG);

    let warm = service
        .lookup(&cd_query(811, true), ingress(), 0, 0)
        .await
        .unwrap()
        .unwrap();
    let warm = Message::from_vec(&warm.encode_public().unwrap()).unwrap();
    assert_eq!(warm.answers.len(), 2);
    assert_eq!(warm.answers[1].record_type(), RecordType::RRSIG);
    assert!(!warm.metadata.authentic_data);

    let no_do = service
        .lookup(&cd_query(812, false), ingress(), 0, 0)
        .await
        .unwrap()
        .unwrap();
    let no_do = Message::from_vec(&no_do.encode_public().unwrap()).unwrap();
    assert_eq!(no_do.answers.len(), 1);
    assert_eq!(no_do.answers[0].record_type(), RecordType::A);
    assert!(!no_do.edns.as_ref().unwrap().flags().dnssec_ok);
    assert!(!no_do.metadata.authentic_data);
    assert!(
        timeout(Duration::from_millis(50), receive(&socket))
            .await
            .is_err()
    );
}

#[tokio::test]
async fn s05_ecs_001_cd_do_expired_or_future_signature_is_raw_cold_and_refetched() {
    for window in [SignatureWindow::Expired, SignatureWindow::Future] {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let config = json!({
            "views":[{"clients":"127.0.0.0/8", "default":{
                "mode":"udp", "address":socket.local_addr().unwrap(),
                "validate":true, "ecs":true
            }}],
            "limits":{"max_ecs_v4":24,"failure_secs":1}
        });
        let service = Arc::new(Setup::read(config.to_string().as_bytes()).unwrap().service);
        for (id, expiry) in [(820, window), (821, SignatureWindow::Current)] {
            let request = cd_query(id, true);
            let worker = {
                let service = Arc::clone(&service);
                tokio::spawn(async move { service.lookup(&request, ingress(), 0, 0).await })
            };
            let outbound = timeout(Duration::from_secs(1), receive(&socket))
                .await
                .unwrap_or_else(|_| panic!("{window:?}: CD query {id} did not reach peer"));
            assert!(outbound.0.metadata.checking_disabled, "{window:?}");
            assert!(outbound.0.edns.as_ref().unwrap().flags().dnssec_ok);
            let signed = signed_positive_reply(&outbound.0, expiry);
            socket
                .send_to(&signed.to_vec().unwrap(), outbound.1)
                .await
                .unwrap();
            let answer = worker
                .await
                .unwrap()
                .unwrap()
                .expect("cold CD reply dropped");
            let wire = Message::from_vec(&answer.encode_public().unwrap()).unwrap();
            assert_eq!(wire.metadata.response_code, ResponseCode::NoError);
            assert!(wire.metadata.checking_disabled);
            assert!(!wire.metadata.authentic_data);
            assert!(wire.edns.as_ref().unwrap().flags().dnssec_ok);
            assert_eq!(wire.answers.len(), 2);
            assert_eq!(wire.answers[0].record_type(), RecordType::A);
            assert_eq!(wire.answers[1].record_type(), RecordType::RRSIG);
            if id == 820 {
                assert!(wire.answers.iter().all(|record| record.ttl == 0));
            } else {
                assert!(wire.answers.iter().all(|record| record.ttl > 0));
            }
        }
        let warm = service
            .lookup(&cd_query(822, true), ingress(), 0, 0)
            .await
            .unwrap()
            .unwrap();
        let warm = Message::from_vec(&warm.encode_public().unwrap()).unwrap();
        assert_eq!(warm.answers.len(), 2);
        assert_eq!(warm.answers[1].record_type(), RecordType::RRSIG);
        assert!(
            timeout(Duration::from_millis(50), receive(&socket))
                .await
                .is_err(),
            "valid replacement was not reused for {window:?}"
        );
    }
}

#[tokio::test]
async fn s05_ecs_001_native_absent_upstream_ecs_is_public_scope_zero() {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let service = service(&socket);
    let first = query(201, Ipv4Addr::new(198, 51, 100, 77));
    let worker = {
        let service = Arc::clone(&service);
        tokio::spawn(async move {
            service
                .lookup(&first, ingress(), 0, 0)
                .await
                .unwrap()
                .unwrap()
        })
    };
    respond(
        &socket,
        receive(&socket).await,
        Ipv4Addr::new(192, 0, 2, 3),
        None,
    )
    .await;
    let first = worker.await.unwrap();
    assert_eq!(first.ecs_option().unwrap().unwrap().scope_prefix, 0);
    let other = query(202, Ipv4Addr::new(203, 0, 113, 1));
    let warm = service
        .lookup(&other, ingress(), 0, 0)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(answer(&warm), Ipv4Addr::new(192, 0, 2, 3));
    assert_eq!(warm.ecs_option().unwrap().unwrap().scope_prefix, 0);
    assert!(
        timeout(Duration::from_millis(50), receive(&socket))
            .await
            .is_err()
    );
}

#[tokio::test]
async fn s05_ecs_001_native_negative_cache_remains_scoped() {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let service = service(&socket);
    let first = query(301, Ipv4Addr::new(198, 51, 100, 77));
    let worker = {
        let service = Arc::clone(&service);
        tokio::spawn(async move {
            service
                .lookup(&first, ingress(), 0, 0)
                .await
                .unwrap()
                .unwrap()
        })
    };
    respond_negative(&socket, receive(&socket).await).await;
    let first = worker.await.unwrap();
    let rcode = |response: &Datagram| {
        Message::from_vec(&response.encode_public().unwrap())
            .unwrap()
            .metadata
            .response_code
    };
    assert_eq!(rcode(&first), ResponseCode::NXDomain);
    assert_eq!(first.ecs_option().unwrap().unwrap().scope_prefix, 24);

    let same = query(302, Ipv4Addr::new(198, 51, 100, 88));
    let warm = service
        .lookup(&same, ingress(), 0, 0)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(rcode(&warm), ResponseCode::NXDomain);
    assert!(
        timeout(Duration::from_millis(50), receive(&socket))
            .await
            .is_err()
    );

    let other = query(303, Ipv4Addr::new(198, 51, 101, 88));
    let worker = {
        let service = Arc::clone(&service);
        tokio::spawn(async move {
            service
                .lookup(&other, ingress(), 0, 0)
                .await
                .unwrap()
                .unwrap()
        })
    };
    respond(
        &socket,
        receive(&socket).await,
        Ipv4Addr::new(192, 0, 2, 4),
        Some(24),
    )
    .await;
    assert_eq!(answer(&worker.await.unwrap()), Ipv4Addr::new(192, 0, 2, 4));
}

#[tokio::test]
async fn s05_ecs_001_native_ipv6_source_cap_and_warm_scope() {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let service = service(&socket);
    let address: IpAddr = "2001:db8:abcd:1234::42".parse().unwrap();
    let first = query_with_ecs(401, address, 128);
    let worker = {
        let service = Arc::clone(&service);
        tokio::spawn(async move {
            service
                .lookup(&first, ingress(), 0, 0)
                .await
                .unwrap()
                .unwrap()
        })
    };
    let outbound = receive(&socket).await;
    let ecs = outbound_ecs(&outbound.0);
    assert_eq!(
        ecs.addr(),
        "2001:db8:abcd:1200::".parse::<IpAddr>().unwrap()
    );
    assert_eq!(ecs.source_prefix(), 56);
    respond(&socket, outbound, Ipv4Addr::new(192, 0, 2, 5), Some(56)).await;
    let first = worker.await.unwrap();
    let echoed = first.ecs_option().unwrap().unwrap();
    assert_eq!(echoed.address, address);
    assert_eq!(echoed.source_prefix, 128);
    assert_eq!(echoed.scope_prefix, 56);

    let other = query_with_ecs(402, "2001:db8:abcd:12ff::1".parse().unwrap(), 128);
    let warm = service
        .lookup(&other, ingress(), 0, 0)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(answer(&warm), Ipv4Addr::new(192, 0, 2, 5));
    assert!(
        timeout(Duration::from_millis(50), receive(&socket))
            .await
            .is_err()
    );
}

#[tokio::test]
async fn s05_ecs_001_native_tcp_forwarder_preserves_ecs_and_warm_scope() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let service = service_at(listener.local_addr().unwrap(), "tcp");
    let first = query(501, Ipv4Addr::new(198, 51, 100, 77));
    let worker = {
        let service = Arc::clone(&service);
        tokio::spawn(async move {
            service
                .lookup(&first, ingress(), 0, 0)
                .await
                .unwrap()
                .unwrap()
        })
    };
    let (mut stream, _) = timeout(Duration::from_secs(2), listener.accept())
        .await
        .unwrap()
        .unwrap();
    let mut length = [0; 2];
    stream.read_exact(&mut length).await.unwrap();
    let mut bytes = vec![0; u16::from_be_bytes(length) as usize];
    stream.read_exact(&mut bytes).await.unwrap();
    let request = Message::from_vec(&bytes).unwrap();
    let ecs = outbound_ecs(&request);
    assert_eq!(ecs.addr(), "198.51.100.0".parse::<IpAddr>().unwrap());
    assert_eq!(ecs.source_prefix(), 24);
    let reply = positive_reply(&request, Ipv4Addr::new(192, 0, 2, 6), Some(24));
    let bytes = reply.to_vec().unwrap();
    stream
        .write_all(&(bytes.len() as u16).to_be_bytes())
        .await
        .unwrap();
    stream.write_all(&bytes).await.unwrap();
    let first = worker.await.unwrap();
    assert_eq!(answer(&first), Ipv4Addr::new(192, 0, 2, 6));
    assert_eq!(first.ecs_option().unwrap().unwrap().scope_prefix, 24);

    let same = query(502, Ipv4Addr::new(198, 51, 100, 88));
    let warm = service
        .lookup(&same, ingress(), 0, 0)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(answer(&warm), Ipv4Addr::new(192, 0, 2, 6));
    assert_eq!(
        warm.ecs_option().unwrap().unwrap().address,
        IpAddr::V4(Ipv4Addr::new(198, 51, 100, 88))
    );
    assert!(!matches!(
        timeout(Duration::from_millis(50), stream.read_u16()).await,
        Ok(Ok(_))
    ));
    assert!(
        timeout(Duration::from_millis(50), listener.accept())
            .await
            .is_err()
    );
}

#[tokio::test]
async fn s05_ecs_001_native_no_client_ecs_uses_capped_socket_and_no_public_option() {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let service = service(&socket);
    let first = custom_query(601, None, RecordType::A, DNSClass::IN);
    let worker = {
        let service = Arc::clone(&service);
        tokio::spawn(async move {
            service
                .lookup(&first, ingress_with_peer("8.8.8.31:53000"), 0, 0)
                .await
                .unwrap()
                .unwrap()
        })
    };
    let outbound = receive(&socket).await;
    assert_eq!(
        outbound_ecs(&outbound.0).addr(),
        "8.8.8.0".parse::<IpAddr>().unwrap()
    );
    assert_eq!(outbound_ecs(&outbound.0).source_prefix(), 24);
    respond(&socket, outbound, Ipv4Addr::new(192, 0, 2, 7), Some(24)).await;
    let first = worker.await.unwrap();
    assert_eq!(answer(&first), Ipv4Addr::new(192, 0, 2, 7));
    assert!(first.ecs_option().unwrap().is_none());

    let with_ecs = query(602, Ipv4Addr::new(8, 8, 8, 32));
    let warm = service
        .lookup(&with_ecs, ingress_with_peer("8.8.8.31:53000"), 0, 0)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(answer(&warm), Ipv4Addr::new(192, 0, 2, 7));
    assert_eq!(warm.ecs_option().unwrap().unwrap().scope_prefix, 24);
    assert!(
        timeout(Duration::from_millis(50), receive(&socket))
            .await
            .is_err()
    );
}

#[tokio::test]
async fn s05_ecs_001_native_zero_source_cap_sends_and_reuses_global_scope() {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let service = service_at_max_ecs_v4(socket.local_addr().unwrap(), "udp", 0);
    let first = query(603, Ipv4Addr::new(198, 51, 100, 77));
    let worker = {
        let service = Arc::clone(&service);
        tokio::spawn(async move {
            service
                .lookup(&first, ingress(), 0, 0)
                .await
                .unwrap()
                .unwrap()
        })
    };

    let upstream = receive(&socket).await;
    let sent = outbound_ecs(&upstream.0);
    assert_eq!(sent.addr(), IpAddr::V4(Ipv4Addr::UNSPECIFIED));
    assert_eq!(sent.source_prefix(), 0);
    assert_eq!(sent.scope_prefix(), 0);
    respond(&socket, upstream, Ipv4Addr::new(192, 0, 2, 8), Some(0)).await;
    let cold = worker.await.unwrap();
    assert_eq!(answer(&cold), Ipv4Addr::new(192, 0, 2, 8));
    let cold_ecs = cold.ecs_option().unwrap().unwrap();
    assert_eq!(
        cold_ecs.address,
        IpAddr::V4(Ipv4Addr::new(198, 51, 100, 77))
    );
    assert_eq!(cold_ecs.source_prefix, 32);
    assert_eq!(cold_ecs.scope_prefix, 0);

    let warm_query = query(604, Ipv4Addr::new(198, 51, 100, 88));
    let warm = service
        .lookup(&warm_query, ingress(), 0, 0)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(answer(&warm), Ipv4Addr::new(192, 0, 2, 8));
    let warm_ecs = warm.ecs_option().unwrap().unwrap();
    assert_eq!(
        warm_ecs.address,
        IpAddr::V4(Ipv4Addr::new(198, 51, 100, 88))
    );
    assert_eq!(warm_ecs.source_prefix, 32);
    assert_eq!(warm_ecs.scope_prefix, 0);
    assert!(
        timeout(Duration::from_millis(50), receive(&socket))
            .await
            .is_err()
    );
}

#[test]
fn s05_ecs_001_native_private_and_inferred_source_policy() {
    for address in [
        "0.1.2.3",
        "127.0.0.31",
        "10.1.2.3",
        "100.64.1.2",
        "169.254.1.2",
        "172.16.1.2",
        "192.168.1.2",
        "::1",
        "fe80::1",
        "fc00::1",
        "::",
    ] {
        let address: IpAddr = address.parse().unwrap();
        assert!(private_ecs_source(address), "{address}");
        assert!(!routable_ecs_source(address), "{address}");
    }
    for address in [
        "192.0.2.1",
        "198.18.0.31",
        "198.19.255.254",
        "198.51.100.1",
        "203.0.113.1",
        "2001:db8::1",
    ] {
        let address: IpAddr = address.parse().unwrap();
        assert!(!private_ecs_source(address), "{address}");
        assert!(!routable_ecs_source(address), "{address}");
    }
    for address in ["8.8.8.8", "2606:4700:4700::1111"] {
        let address: IpAddr = address.parse().unwrap();
        assert!(!private_ecs_source(address), "{address}");
        assert!(routable_ecs_source(address), "{address}");
    }
}

#[tokio::test]
async fn s05_ecs_001_native_admitted_view_separates_private_and_public_inferred_ecs() {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let config = json!({
        "views":[{"clients":"0.0.0.0/0", "default":{
            "mode":"udp", "address":socket.local_addr().unwrap(),
            "validate":false, "ecs":true
        }}],
        "limits":{"max_ecs_v4":24,"failure_secs":1}
    });
    let service = Arc::new(Setup::read(config.to_string().as_bytes()).unwrap().service);

    let private = custom_query(609, None, RecordType::A, DNSClass::IN);
    let worker = {
        let service = Arc::clone(&service);
        tokio::spawn(async move {
            service
                .resolve_or_drop(&private, ingress(), None)
                .await
                .unwrap()
                .unwrap()
        })
    };
    let outbound = receive(&socket).await;
    assert!(
        outbound
            .0
            .edns
            .as_ref()
            .is_none_or(|edns| { edns.options().get_all(EdnsCode::Subnet).is_empty() })
    );
    respond(&socket, outbound, Ipv4Addr::new(192, 0, 2, 13), None).await;
    assert_eq!(answer(&worker.await.unwrap()), Ipv4Addr::new(192, 0, 2, 13));

    let public = custom_query(610, None, RecordType::A, DNSClass::IN);
    let worker = {
        let service = Arc::clone(&service);
        tokio::spawn(async move {
            service
                .resolve_or_drop(&public, ingress_with_peer("8.8.8.31:53000"), None)
                .await
                .unwrap()
                .unwrap()
        })
    };
    let outbound = receive(&socket).await;
    assert_eq!(
        outbound_ecs(&outbound.0).addr(),
        "8.8.8.0".parse::<IpAddr>().unwrap()
    );
    respond(&socket, outbound, Ipv4Addr::new(192, 0, 2, 14), Some(24)).await;
    assert_eq!(answer(&worker.await.unwrap()), Ipv4Addr::new(192, 0, 2, 14));

    let private = custom_query(611, None, RecordType::A, DNSClass::IN);
    let warm = service
        .resolve_or_drop(&private, ingress(), None)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(answer(&warm), Ipv4Addr::new(192, 0, 2, 13));
    assert!(
        timeout(Duration::from_millis(50), receive(&socket))
            .await
            .is_err()
    );
}

#[tokio::test]
async fn s05_ecs_001_native_private_socket_omits_inferred_ecs_and_reuses_global_answer() {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let service = service(&socket);
    let first = custom_query(603, None, RecordType::A, DNSClass::IN);
    let worker = {
        let service = Arc::clone(&service);
        tokio::spawn(async move {
            service
                .lookup(&first, ingress(), 0, 0)
                .await
                .unwrap()
                .unwrap()
        })
    };
    let outbound = receive(&socket).await;
    assert!(
        outbound
            .0
            .edns
            .as_ref()
            .is_none_or(|edns| { edns.options().get_all(EdnsCode::Subnet).is_empty() })
    );
    respond(&socket, outbound, Ipv4Addr::new(192, 0, 2, 10), None).await;
    let response = worker.await.unwrap();
    assert_eq!(answer(&response), Ipv4Addr::new(192, 0, 2, 10));
    assert!(response.ecs_option().unwrap().is_none());

    let second = custom_query(604, None, RecordType::A, DNSClass::IN);
    let warm = service
        .lookup(&second, ingress_with_peer("10.1.2.3:53000"), 0, 0)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(answer(&warm), Ipv4Addr::new(192, 0, 2, 10));
    assert!(warm.ecs_option().unwrap().is_none());
    assert!(
        timeout(Duration::from_millis(50), receive(&socket))
            .await
            .is_err()
    );

    // A public ECS client must not inherit the plain answer's provenance.
    let public = query(607, Ipv4Addr::new(198, 51, 100, 77));
    let worker = {
        let service = Arc::clone(&service);
        tokio::spawn(async move {
            service
                .lookup(&public, ingress(), 0, 0)
                .await
                .unwrap()
                .unwrap()
        })
    };
    let outbound = receive(&socket).await;
    assert_eq!(outbound_ecs(&outbound.0).source_prefix(), 24);
    respond(&socket, outbound, Ipv4Addr::new(192, 0, 2, 12), Some(24)).await;
    let public = worker.await.unwrap();
    assert_eq!(answer(&public), Ipv4Addr::new(192, 0, 2, 12));

    let private = custom_query(608, None, RecordType::A, DNSClass::IN);
    let warm = service
        .lookup(&private, ingress(), 0, 0)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(answer(&warm), Ipv4Addr::new(192, 0, 2, 10));
    assert!(
        timeout(Duration::from_millis(50), receive(&socket))
            .await
            .is_err()
    );
}

#[tokio::test]
async fn s05_ecs_001_native_explicit_private_ecs_omitted_upstream_but_answered_scope_zero() {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let service = service(&socket);
    let first = query(605, Ipv4Addr::new(10, 1, 2, 77));
    let worker = {
        let service = Arc::clone(&service);
        tokio::spawn(async move {
            service
                .lookup(&first, ingress(), 0, 0)
                .await
                .unwrap()
                .unwrap()
        })
    };
    let outbound = receive(&socket).await;
    assert!(
        outbound
            .0
            .edns
            .as_ref()
            .is_none_or(|edns| { edns.options().get_all(EdnsCode::Subnet).is_empty() })
    );
    respond(&socket, outbound, Ipv4Addr::new(192, 0, 2, 11), None).await;
    let response = worker.await.unwrap();
    assert_eq!(answer(&response), Ipv4Addr::new(192, 0, 2, 11));
    let ecs = response.ecs_option().unwrap().unwrap();
    assert_eq!(ecs.address, IpAddr::V4(Ipv4Addr::new(10, 1, 2, 77)));
    assert_eq!(ecs.scope_prefix, 0);

    let second = query(606, Ipv4Addr::new(192, 168, 9, 88));
    let warm = service
        .lookup(&second, ingress(), 0, 0)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(answer(&warm), Ipv4Addr::new(192, 0, 2, 11));
    let ecs = warm.ecs_option().unwrap().unwrap();
    assert_eq!(ecs.address, IpAddr::V4(Ipv4Addr::new(192, 168, 9, 88)));
    assert_eq!(ecs.scope_prefix, 0);
    assert!(
        timeout(Duration::from_millis(50), receive(&socket))
            .await
            .is_err()
    );
}

#[tokio::test]
async fn s05_ecs_001_native_client_zero_source_never_discloses_socket_prefix() {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let service = service(&socket);
    let first = query_with_ecs(611, "0.0.0.0".parse().unwrap(), 0);
    let worker = {
        let service = Arc::clone(&service);
        tokio::spawn(async move {
            service
                .lookup(&first, ingress(), 0, 0)
                .await
                .unwrap()
                .unwrap()
        })
    };
    let outbound = receive(&socket).await;
    assert_eq!(
        outbound_ecs(&outbound.0).addr(),
        "0.0.0.0".parse::<IpAddr>().unwrap()
    );
    assert_eq!(outbound_ecs(&outbound.0).source_prefix(), 0);
    respond(&socket, outbound, Ipv4Addr::new(192, 0, 2, 8), Some(0)).await;
    let first = worker.await.unwrap();
    assert_eq!(answer(&first), Ipv4Addr::new(192, 0, 2, 8));
    assert_eq!(first.ecs_option().unwrap().unwrap().source_prefix, 0);
}

#[tokio::test]
async fn s05_ecs_001_native_refused_ecs_retries_plain_and_caches_public_zero() {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let service = service(&socket);
    let first = query(621, Ipv4Addr::new(198, 51, 100, 77));
    let worker = {
        let service = Arc::clone(&service);
        tokio::spawn(async move {
            service
                .lookup(&first, ingress(), 0, 0)
                .await
                .unwrap()
                .unwrap()
        })
    };
    let (outbound, peer) = receive(&socket).await;
    assert_eq!(outbound_ecs(&outbound).source_prefix(), 24);
    let mut refused = Message::response(outbound.metadata.id, OpCode::Query);
    refused.metadata.response_code = ResponseCode::Refused;
    refused.add_query(outbound.queries[0].clone());
    let sent = outbound_ecs(&outbound);
    let mut edns = Edns::new();
    edns.options_mut()
        .insert(EdnsOption::Subnet(ClientSubnet::new(
            sent.addr(),
            sent.source_prefix(),
            32,
        )));
    refused.set_edns(edns);
    socket
        .send_to(&refused.to_vec().unwrap(), peer)
        .await
        .unwrap();

    let fallback = receive(&socket).await;
    assert!(
        fallback
            .0
            .edns
            .as_ref()
            .is_none_or(|edns| edns.options().get_all(EdnsCode::Subnet).is_empty())
    );
    let reply = positive_reply(&fallback.0, Ipv4Addr::new(192, 0, 2, 9), None);
    socket
        .send_to(&reply.to_vec().unwrap(), fallback.1)
        .await
        .unwrap();
    let first = worker.await.unwrap();
    assert_eq!(answer(&first), Ipv4Addr::new(192, 0, 2, 9));
    assert_eq!(first.ecs_option().unwrap().unwrap().scope_prefix, 0);

    let other = query(622, Ipv4Addr::new(203, 0, 113, 77));
    let warm = service
        .lookup(&other, ingress(), 0, 0)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(answer(&warm), Ipv4Addr::new(192, 0, 2, 9));
    assert_eq!(warm.ecs_option().unwrap().unwrap().scope_prefix, 0);
    assert!(
        timeout(Duration::from_millis(50), receive(&socket))
            .await
            .is_err()
    );
}

#[tokio::test]
async fn s05_ecs_001_native_dnssec_meta_queries_do_not_send_ecs() {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let service = service(&socket);
    for (id, kind) in [(631, RecordType::DNSKEY), (632, RecordType::DS)] {
        let request = custom_query(
            id,
            Some(ClientSubnet::new("198.51.100.0".parse().unwrap(), 24, 0)),
            kind,
            DNSClass::IN,
        );
        let worker = {
            let service = Arc::clone(&service);
            tokio::spawn(async move {
                service
                    .lookup(&request, ingress(), 0, 0)
                    .await
                    .unwrap()
                    .unwrap()
            })
        };
        let inbound = receive(&socket).await;
        assert!(
            inbound
                .0
                .edns
                .as_ref()
                .is_none_or(|edns| edns.options().get_all(EdnsCode::Subnet).is_empty())
        );
        respond_nodata(&socket, inbound).await;
        let response = worker.await.unwrap();
        let message = Message::from_vec(&response.encode_public().unwrap()).unwrap();
        assert_eq!(message.metadata.response_code, ResponseCode::NoError);
        assert_eq!(response.ecs_option().unwrap().unwrap().scope_prefix, 0);
    }
}

#[tokio::test]
async fn s05_ecs_001_native_rejects_non_in_ecs_before_peer_work() {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let service = service(&socket);
    let request = custom_query(
        641,
        Some(ClientSubnet::new("198.51.100.0".parse().unwrap(), 24, 0)),
        RecordType::A,
        DNSClass::CH,
    );
    let response = service
        .lookup(&request, ingress(), 0, 0)
        .await
        .unwrap()
        .unwrap();
    let message = Message::from_vec(&response.encode_public().unwrap()).unwrap();
    assert_eq!(message.metadata.response_code, ResponseCode::FormErr);
    assert!(
        timeout(Duration::from_millis(50), receive(&socket))
            .await
            .is_err()
    );
}

#[tokio::test]
async fn s05_ecs_001_native_invalid_typed_client_scope_returns_formerr() {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let service = service(&socket);
    let valid = query(642, Ipv4Addr::new(198, 51, 100, 77));
    let mut message = Message::from_vec(&valid.encode_public().unwrap()).unwrap();
    let edns = message.edns.as_mut().unwrap();
    edns.options_mut().remove(EdnsCode::Subnet);
    edns.options_mut()
        .insert(EdnsOption::Subnet(ClientSubnet::new(
            "198.51.100.77".parse().unwrap(),
            32,
            24,
        )));
    let invalid = Datagram::decode(&message.to_vec().unwrap()).unwrap();
    let response = service
        .lookup(&invalid, ingress(), 0, 0)
        .await
        .unwrap()
        .unwrap();
    let message = Message::from_vec(&response.encode_public().unwrap()).unwrap();
    assert_eq!(message.metadata.response_code, ResponseCode::FormErr);
    assert!(response.ecs_option().unwrap().is_none());
    assert!(
        timeout(Duration::from_millis(50), receive(&socket))
            .await
            .is_err()
    );
}

#[tokio::test]
async fn s05_ecs_001_native_cname_chain_uses_narrowest_observed_scope() {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let service = service(&socket);
    let first = query(651, Ipv4Addr::new(198, 51, 100, 77));
    let worker = {
        let service = Arc::clone(&service);
        tokio::spawn(async move {
            service
                .lookup(&first, ingress(), 0, 0)
                .await
                .unwrap()
                .unwrap()
        })
    };
    let (initial, peer) = receive(&socket).await;
    let sent = outbound_ecs(&initial);
    let target = Name::from_ascii("target.lab.example.").unwrap();
    let mut alias = Message::response(initial.metadata.id, OpCode::Query);
    alias.metadata.recursion_available = true;
    alias.add_query(initial.queries[0].clone());
    alias.add_answer(Record::from_rdata(
        initial.queries[0].name().clone(),
        60,
        RData::CNAME(CNAME(target.clone())),
    ));
    let mut edns = Edns::new();
    edns.options_mut()
        .insert(EdnsOption::Subnet(ClientSubnet::new(
            sent.addr(),
            sent.source_prefix(),
            16,
        )));
    alias.set_edns(edns);
    socket
        .send_to(&alias.to_vec().unwrap(), peer)
        .await
        .unwrap();

    let final_query = receive(&socket).await;
    assert_eq!(final_query.0.queries[0].name(), &target);
    respond(&socket, final_query, Ipv4Addr::new(192, 0, 2, 10), Some(24)).await;
    let first = worker.await.unwrap();
    assert_eq!(answer(&first), Ipv4Addr::new(192, 0, 2, 10));
    let message = Message::from_vec(&first.encode_public().unwrap()).unwrap();
    assert!(message.answers.iter().any(|record| {
        record.name == Name::from_ascii("ecs.lab.example.").unwrap()
            && record.record_type() == RecordType::CNAME
    }));
    assert!(
        message
            .answers
            .iter()
            .any(|record| { record.name == target && record.record_type() == RecordType::A })
    );
    assert_eq!(first.ecs_option().unwrap().unwrap().scope_prefix, 24);

    let same = query(652, Ipv4Addr::new(198, 51, 100, 88));
    let warm = service
        .lookup(&same, ingress(), 0, 0)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(answer(&warm), Ipv4Addr::new(192, 0, 2, 10));
    assert_eq!(warm.ecs_option().unwrap().unwrap().scope_prefix, 24);
    assert!(
        timeout(Duration::from_millis(50), receive(&socket))
            .await
            .is_err()
    );

    let other = query(653, Ipv4Addr::new(198, 51, 101, 88));
    let worker = {
        let service = Arc::clone(&service);
        tokio::spawn(async move {
            service
                .lookup(&other, ingress(), 0, 0)
                .await
                .unwrap()
                .unwrap()
        })
    };
    respond(
        &socket,
        receive(&socket).await,
        Ipv4Addr::new(192, 0, 2, 11),
        Some(24),
    )
    .await;
    assert_eq!(answer(&worker.await.unwrap()), Ipv4Addr::new(192, 0, 2, 11));
}

async fn cname_negative_probe(rcode: ResponseCode) {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let service = service(&socket);
    let request = query(661, Ipv4Addr::new(198, 51, 100, 77));
    let worker = {
        let service = Arc::clone(&service);
        tokio::spawn(async move {
            service
                .lookup(&request, ingress(), 0, 0)
                .await
                .unwrap()
                .unwrap()
        })
    };
    let (initial, peer) = receive(&socket).await;
    let sent = outbound_ecs(&initial);
    let target = Name::from_ascii("missing.lab.example.").unwrap();
    let mut alias = Message::response(initial.metadata.id, OpCode::Query);
    alias.metadata.recursion_available = true;
    alias.add_query(initial.queries[0].clone());
    alias.add_answer(Record::from_rdata(
        initial.queries[0].name().clone(),
        60,
        RData::CNAME(CNAME(target.clone())),
    ));
    let mut opt = Edns::new();
    opt.options_mut()
        .insert(EdnsOption::Subnet(ClientSubnet::new(
            sent.addr(),
            sent.source_prefix(),
            16,
        )));
    alias.set_edns(opt);
    socket
        .send_to(&alias.to_vec().unwrap(), peer)
        .await
        .unwrap();

    let (terminal, peer) = receive(&socket).await;
    assert_eq!(terminal.queries[0].name(), &target);
    assert_eq!(outbound_ecs(&terminal).source_prefix(), 24);
    assert_eq!(outbound_ecs(&terminal).addr(), sent.addr());
    let mut denial = Message::response(terminal.metadata.id, OpCode::Query);
    denial.metadata.response_code = rcode;
    denial.metadata.recursion_available = true;
    denial.add_query(terminal.queries[0].clone());
    let zone = Name::from_ascii("lab.example.").unwrap();
    denial.add_authority(Record::from_rdata(
        zone.clone(),
        60,
        RData::SOA(SOA::new(zone.clone(), zone, 1, 60, 60, 60, 60)),
    ));
    let mut opt = Edns::new();
    opt.options_mut()
        .insert(EdnsOption::Subnet(ClientSubnet::new(
            sent.addr(),
            sent.source_prefix(),
            24,
        )));
    denial.set_edns(opt);
    socket
        .send_to(&denial.to_vec().unwrap(), peer)
        .await
        .unwrap();

    let (cname_query, peer) = receive(&socket).await;
    assert_eq!(cname_query.queries[0].name(), initial.queries[0].name());
    assert_eq!(cname_query.queries[0].query_type(), RecordType::CNAME);
    assert_eq!(outbound_ecs(&cname_query).source_prefix(), 24);
    assert_eq!(outbound_ecs(&cname_query).addr(), sent.addr());
    let mut verified_alias = Message::response(cname_query.metadata.id, OpCode::Query);
    verified_alias.metadata.recursion_available = true;
    verified_alias.add_query(cname_query.queries[0].clone());
    verified_alias.add_answer(Record::from_rdata(
        cname_query.queries[0].name().clone(),
        60,
        RData::CNAME(CNAME(target)),
    ));
    let mut opt = Edns::new();
    opt.options_mut()
        .insert(EdnsOption::Subnet(ClientSubnet::new(
            sent.addr(),
            sent.source_prefix(),
            16,
        )));
    verified_alias.set_edns(opt);
    socket
        .send_to(&verified_alias.to_vec().unwrap(), peer)
        .await
        .unwrap();

    let response = worker.await.unwrap();
    let message = Message::from_vec(&response.encode_public().unwrap()).unwrap();
    assert_eq!(message.metadata.response_code, rcode);
    let echoed = outbound_ecs(&message);
    assert_eq!(echoed.addr(), IpAddr::V4(Ipv4Addr::new(198, 51, 100, 77)));
    assert_eq!(echoed.source_prefix(), 32);
    assert_eq!(echoed.scope_prefix(), 24);
    assert!(message.answers.iter().any(|record| {
        record.name == Name::from_ascii("ecs.lab.example.").unwrap()
            && record.record_type() == RecordType::CNAME
    }));
    assert!(
        message
            .authorities
            .iter()
            .any(|record| record.record_type() == RecordType::SOA)
    );

    let warm = service
        .lookup(
            &query(662, Ipv4Addr::new(198, 51, 100, 78)),
            ingress(),
            0,
            0,
        )
        .await
        .unwrap()
        .unwrap();
    let warm = Message::from_vec(&warm.encode_public().unwrap()).unwrap();
    assert_eq!(warm.metadata.response_code, rcode);
    let echoed = outbound_ecs(&warm);
    assert_eq!(echoed.addr(), IpAddr::V4(Ipv4Addr::new(198, 51, 100, 78)));
    assert_eq!(echoed.source_prefix(), 32);
    assert_eq!(echoed.scope_prefix(), 24);
    assert!(
        warm.answers
            .iter()
            .any(|record| record.record_type() == RecordType::CNAME)
    );
    assert!(
        timeout(Duration::from_millis(50), receive(&socket))
            .await
            .is_err()
    );
}

#[tokio::test]
async fn s05_ecs_001_native_cname_terminal_nxdomain_probe() {
    cname_negative_probe(ResponseCode::NXDomain).await;
}

#[tokio::test]
async fn s05_ecs_001_native_cname_terminal_nodata_probe() {
    cname_negative_probe(ResponseCode::NoError).await;
}

#[tokio::test]
async fn s05_stale_002_new_prefix_refresh_replaces_broad_a_with_zero_ttl_alias() {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let config = json!({
        "views":[{"clients":"127.0.0.0/8", "default":{
            "mode":"udp", "address":socket.local_addr().unwrap(),
            "validate":false, "ecs":true
        }}],
        "limits":{"max_ecs_v4":24,"stale_secs":20,"stale_wait_ms":200}
    });
    let service = Arc::new(Setup::read(config.to_string().as_bytes()).unwrap().service);
    let lookup = |id, source: &str, prefix| {
        let service = service.clone();
        let request = query_with_ecs(id, source.parse().unwrap(), prefix);
        tokio::spawn(async move {
            service
                .lookup(&request, ingress(), 0, 0)
                .await
                .unwrap()
                .unwrap()
        })
    };
    let old = Ipv4Addr::new(192, 0, 2, 16);
    let prime = lookup(29300, "198.51.0.0", 16);
    let (request, peer) = receive(&socket).await;
    let mut reply = positive_reply(&request, old, Some(16));
    reply.answers[0].ttl = 1;
    socket
        .send_to(&reply.to_vec().unwrap(), peer)
        .await
        .unwrap();
    assert_eq!(answer(&prime.await.unwrap()), old);
    tokio::time::sleep(Duration::from_millis(1200)).await;

    let refresh = lookup(29301, "198.51.100.0", 24);
    let (request, peer) = receive(&socket).await;
    assert_eq!(outbound_ecs(&request).source_prefix(), 24);
    let target = Name::from_ascii("target.lab.example.").unwrap();
    let mut alias = positive_reply(&request, old, Some(24));
    alias.answers[0] = Record::from_rdata(
        request.queries[0].name().clone(),
        0,
        RData::CNAME(CNAME(target.clone())),
    );
    socket
        .send_to(&alias.to_vec().unwrap(), peer)
        .await
        .unwrap();
    let (request, peer) = receive(&socket).await;
    assert_eq!(request.queries[0].name(), &target);
    let address = Ipv4Addr::new(192, 0, 2, 24);
    let mut reply = positive_reply(&request, address, Some(24));
    reply.answers[0].ttl = 0;
    socket
        .send_to(&reply.to_vec().unwrap(), peer)
        .await
        .unwrap();
    let changed = refresh.await.unwrap();
    assert_eq!(answer(&changed), address);
    assert_eq!(changed.ecs_option().unwrap().unwrap().scope_prefix, 24);
    let message = Message::from_vec(&changed.encode_public().unwrap()).unwrap();
    assert_eq!(message.answers.len(), 2);
    assert!(matches!(message.answers[0].data, RData::CNAME(_)));
    assert!(message.answers.iter().all(|record| record.ttl == 0));

    let recovery = lookup(29302, "198.51.100.0", 24);
    let request = receive(&socket).await;
    tokio::time::sleep(Duration::from_millis(450)).await;
    assert!(!recovery.is_finished(), "superseded /16 supplied a stale A");
    let fresh = Ipv4Addr::new(192, 0, 2, 99);
    respond(&socket, request, fresh, Some(24)).await;
    assert_eq!(answer(&recovery.await.unwrap()), fresh);
}
