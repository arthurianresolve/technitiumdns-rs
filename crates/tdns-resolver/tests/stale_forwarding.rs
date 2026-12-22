use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::num::NonZeroUsize;
use std::time::Duration;

use hickory_proto::op::{Edns, Message, MessageType, OpCode, Query, ResponseCode};
use hickory_proto::rr::rdata::opt::{ClientSubnet, EdnsCode, EdnsOption};
use hickory_proto::rr::rdata::{A, CNAME, NS, SOA};
use hickory_proto::rr::{Name, RData, Record, RecordType};
use tdns_cache::{CacheLimits, Namespace};
use tdns_resolver::{ForwarderLimits, StalePolicy, UdpForwarder};
use tdns_transport::OutboundSources;
use tdns_wire::datagram::Datagram;
use tokio::net::UdpSocket;
use tokio::time::{Instant, sleep, timeout};

fn policy() -> StalePolicy {
    StalePolicy {
        window: Duration::from_secs(20),
        wait: Duration::from_millis(300),
        reply_ttl: 30,
        retry_delay: Duration::from_secs(10),
    }
}

fn namespace() -> Namespace {
    Namespace {
        policy_view: 1,
        route: 1,
        route_generation: 1,
        validation_policy: 0,
        validation_generation: 1,
        policy_generation: 1,
    }
}

fn resolver(peer: SocketAddr, stale: StalePolicy) -> UdpForwarder {
    resolver_with_max_ecs_v4(peer, stale, 24)
}

fn resolver_with_max_ecs_v4(peer: SocketAddr, stale: StalePolicy, max_ecs_v4: u8) -> UdpForwarder {
    UdpForwarder::new(
        peer,
        OutboundSources::default(),
        ForwarderLimits {
            cache: CacheLimits {
                entries: NonZeroUsize::new(8).unwrap(),
                bytes: NonZeroUsize::new(8192).unwrap(),
            },
            active: NonZeroUsize::new(2).unwrap(),
            waiters: NonZeroUsize::new(4).unwrap(),
            udp_payload: 1232,
            max_ecs_v4,
            max_ecs_v6: 56,
        },
    )
    .unwrap()
    .with_stale_policy(stale)
    .unwrap()
}

fn query(id: u16, name: &str) -> Datagram {
    let mut message = Message::new(id, MessageType::Query, OpCode::Query);
    message.metadata.recursion_desired = true;
    message.add_query(Query::query(Name::from_ascii(name).unwrap(), RecordType::A));
    message.set_edns(Edns::new());
    Datagram::decode(&message.to_vec().unwrap()).unwrap()
}

fn ecs_query(id: u16, name: &str, address: IpAddr) -> Datagram {
    ecs_query_with_source(id, name, address, 24)
}

fn ecs_query_with_source(id: u16, name: &str, address: IpAddr, source: u8) -> Datagram {
    let mut message = decoded(&query(id, name));
    message
        .edns
        .as_mut()
        .unwrap()
        .options_mut()
        .insert(EdnsOption::Subnet(ClientSubnet::new(address, source, 0)));
    Datagram::decode(&message.to_vec().unwrap()).unwrap()
}

fn scoped_response(mut response: Message, request: &Message) -> Vec<u8> {
    let EdnsOption::Subnet(subnet) = request
        .edns
        .as_ref()
        .unwrap()
        .options()
        .get(EdnsCode::Subnet)
        .unwrap()
    else {
        panic!("expected ECS query");
    };
    let mut edns = Edns::new();
    edns.options_mut()
        .insert(EdnsOption::Subnet(ClientSubnet::new(
            subnet.addr(),
            subnet.source_prefix(),
            24,
        )));
    response.edns = Some(edns);
    response.to_vec().unwrap()
}

fn ecs_lookup(resolver: &UdpForwarder, request: Datagram) -> tokio::task::JoinHandle<Datagram> {
    let resolver = resolver.clone();
    tokio::spawn(async move {
        resolver
            .resolve(
                &request,
                "127.0.0.30".parse().unwrap(),
                namespace(),
                Instant::now() + Duration::from_secs(3),
            )
            .await
            .unwrap()
    })
}

fn reply(
    wire: &[u8],
    code: ResponseCode,
    address: Option<Ipv4Addr>,
    serial: u32,
    ttl: u32,
) -> Vec<u8> {
    let request = Message::from_vec(wire).unwrap();
    let mut response = Message::new(
        request.metadata.id,
        MessageType::Response,
        request.metadata.op_code,
    );
    response.metadata.response_code = code;
    response.queries.clone_from(&request.queries);
    if let Some(address) = address {
        response.add_answer(Record::from_rdata(
            request.queries[0].name.clone(),
            ttl,
            RData::A(A(address)),
        ));
    } else if matches!(code, ResponseCode::NXDomain | ResponseCode::NoError) {
        response.add_authority(Record::from_rdata(
            Name::from_ascii("example.").unwrap(),
            ttl,
            RData::SOA(SOA::new(
                Name::from_ascii("ns.example.").unwrap(),
                Name::from_ascii("hostmaster.example.").unwrap(),
                serial,
                60,
                60,
                600,
                ttl,
            )),
        ));
    }
    response.to_vec().unwrap()
}

fn lookup(resolver: &UdpForwarder, id: u16, name: &str) -> tokio::task::JoinHandle<Datagram> {
    lookup_with_timeout(resolver, id, name, Duration::from_secs(3))
}

fn lookup_with_timeout(
    resolver: &UdpForwarder,
    id: u16,
    name: &str,
    client_timeout: Duration,
) -> tokio::task::JoinHandle<Datagram> {
    let resolver = resolver.clone();
    let request = query(id, name);
    tokio::spawn(async move {
        let client: IpAddr = "127.0.0.30".parse().unwrap();
        resolver
            .resolve(
                &request,
                client,
                namespace(),
                Instant::now() + client_timeout,
            )
            .await
            .unwrap()
    })
}

async fn peer_query(peer: &UdpSocket) -> (Vec<u8>, SocketAddr) {
    let mut buffer = [0; 4096];
    let (size, source) = timeout(Duration::from_secs(1), peer.recv_from(&mut buffer))
        .await
        .unwrap()
        .unwrap();
    (buffer[..size].to_vec(), source)
}

fn decoded(response: &Datagram) -> Message {
    Message::from_vec(&response.encode_public().unwrap()).unwrap()
}

async fn prime(
    resolver: &UdpForwarder,
    peer: &UdpSocket,
    id: u16,
    name: &str,
    code: ResponseCode,
    address: Option<Ipv4Addr>,
) {
    let task = lookup(resolver, id, name);
    let (wire, source) = peer_query(peer).await;
    peer.send_to(&reply(&wire, code, address, 1, 1), source)
        .await
        .unwrap();
    task.await.unwrap();
}

fn ede(message: &Message) -> Option<(u16, String)> {
    let EdnsOption::Unknown(15, bytes) = message
        .edns
        .as_ref()?
        .options()
        .get(EdnsCode::Unknown(15))?
    else {
        panic!("unexpected EDE representation");
    };
    Some((
        u16::from_be_bytes([bytes[0], bytes[1]]),
        String::from_utf8(bytes[2..].to_vec()).unwrap(),
    ))
}

#[test]
fn stale_policy_rejects_zero_or_unbounded_timers() {
    let peer = "127.0.0.1:55353".parse().unwrap();
    for bad in [
        StalePolicy {
            window: Duration::ZERO,
            ..policy()
        },
        StalePolicy {
            wait: Duration::ZERO,
            ..policy()
        },
        StalePolicy {
            reply_ttl: 0,
            ..policy()
        },
        StalePolicy {
            retry_delay: Duration::ZERO,
            ..policy()
        },
        StalePolicy {
            window: Duration::from_secs(8 * 24 * 60 * 60),
            ..policy()
        },
    ] {
        let base = UdpForwarder::new(
            peer,
            OutboundSources::default(),
            ForwarderLimits {
                cache: CacheLimits {
                    entries: NonZeroUsize::new(8).unwrap(),
                    bytes: NonZeroUsize::new(8192).unwrap(),
                },
                active: NonZeroUsize::new(2).unwrap(),
                waiters: NonZeroUsize::new(4).unwrap(),
                udp_payload: 1232,
                max_ecs_v4: 24,
                max_ecs_v6: 56,
            },
        )
        .unwrap();
        assert!(base.with_stale_policy(bad).is_err());
    }
}

#[tokio::test]
async fn s05_stale_001_late_positive_refresh_replaces_stale_generation_after_client_leaves() {
    let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let resolver = resolver(peer.local_addr().unwrap(), policy());
    let prime = lookup(&resolver, 7101, "age.example.");
    let (wire, source) = peer_query(&peer).await;
    peer.send_to(
        &reply(
            &wire,
            ResponseCode::NoError,
            Some(Ipv4Addr::new(192, 0, 2, 1)),
            0,
            1,
        ),
        source,
    )
    .await
    .unwrap();
    assert_eq!(
        decoded(&prime.await.unwrap()).answers[0].data,
        RData::A(A(Ipv4Addr::new(192, 0, 2, 1)))
    );
    sleep(Duration::from_millis(1100)).await;

    let refresh = lookup(&resolver, 7102, "age.example.");
    let (wire, source) = peer_query(&peer).await;
    let stale = decoded(&refresh.await.unwrap());
    assert_eq!(
        stale.answers[0].data,
        RData::A(A(Ipv4Addr::new(192, 0, 2, 1)))
    );
    assert_eq!(stale.answers[0].ttl, 30);
    assert_eq!(ede(&stale), Some((3, "age.example A IN".to_owned())));
    peer.send_to(
        &reply(
            &wire,
            ResponseCode::NoError,
            Some(Ipv4Addr::new(192, 0, 2, 2)),
            0,
            20,
        ),
        source,
    )
    .await
    .unwrap();
    sleep(Duration::from_millis(50)).await;
    let next = decoded(&lookup(&resolver, 7103, "age.example.").await.unwrap());
    assert_eq!(
        next.answers[0].data,
        RData::A(A(Ipv4Addr::new(192, 0, 2, 2)))
    );
    assert_eq!(ede(&next), None);
    let mut buffer = [0; 4096];
    assert!(
        timeout(Duration::from_millis(100), peer.recv_from(&mut buffer))
            .await
            .is_err()
    );
}

#[tokio::test]
async fn s05_sharing_001_short_caller_deadline_gets_stale_while_refresh_continues() {
    let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let resolver = resolver(peer.local_addr().unwrap(), policy());
    prime(
        &resolver,
        &peer,
        7151,
        "short.example.",
        ResponseCode::NoError,
        Some(Ipv4Addr::new(192, 0, 2, 1)),
    )
    .await;
    sleep(Duration::from_millis(1100)).await;
    let worker = resolver.clone();
    let short = tokio::spawn(async move {
        worker
            .resolve(
                &query(7152, "short.example."),
                "127.0.0.30".parse().unwrap(),
                namespace(),
                Instant::now() + Duration::from_millis(200),
            )
            .await
            .unwrap()
    });
    let (wire, source) = peer_query(&peer).await;
    let stale = decoded(&short.await.unwrap());
    assert_eq!(
        stale.answers[0].data,
        RData::A(A(Ipv4Addr::new(192, 0, 2, 1)))
    );
    assert_eq!(ede(&stale), Some((3, "short.example A IN".to_owned())));
    peer.send_to(
        &reply(
            &wire,
            ResponseCode::NoError,
            Some(Ipv4Addr::new(192, 0, 2, 2)),
            0,
            20,
        ),
        source,
    )
    .await
    .unwrap();
    sleep(Duration::from_millis(100)).await;
    let next = decoded(&lookup(&resolver, 7153, "short.example.").await.unwrap());
    assert_eq!(
        next.answers[0].data,
        RData::A(A(Ipv4Addr::new(192, 0, 2, 2)))
    );
}

#[tokio::test]
async fn s05_stale_002_early_servfail_keeps_old_answer_with_retry_backoff() {
    let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let resolver = resolver(peer.local_addr().unwrap(), policy());
    let prime = lookup(&resolver, 7201, "failure.example.");
    let (wire, source) = peer_query(&peer).await;
    peer.send_to(
        &reply(
            &wire,
            ResponseCode::NoError,
            Some(Ipv4Addr::new(192, 0, 2, 1)),
            0,
            1,
        ),
        source,
    )
    .await
    .unwrap();
    prime.await.unwrap();
    sleep(Duration::from_millis(1100)).await;

    let refresh = lookup(&resolver, 7202, "failure.example.");
    let (wire, source) = peer_query(&peer).await;
    peer.send_to(&reply(&wire, ResponseCode::ServFail, None, 0, 0), source)
        .await
        .unwrap();
    let stale = decoded(&refresh.await.unwrap());
    assert_eq!(
        stale.answers[0].data,
        RData::A(A(Ipv4Addr::new(192, 0, 2, 1)))
    );
    assert_eq!(stale.answers[0].ttl, 10);
    assert_eq!(ede(&stale), Some((3, "failure.example A IN".to_owned())));
    let next = decoded(&lookup(&resolver, 7203, "failure.example.").await.unwrap());
    assert_eq!(next.answers[0].ttl, 10);
    let mut buffer = [0; 4096];
    assert!(
        timeout(Duration::from_millis(100), peer.recv_from(&mut buffer))
            .await
            .is_err()
    );
}

#[tokio::test]
async fn s05_stale_002_late_nxdomain_uses_ede_19_then_publishes_new_a() {
    let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let resolver = resolver(peer.local_addr().unwrap(), policy());
    let prime = lookup(&resolver, 7301, "missing.example.");
    let (wire, source) = peer_query(&peer).await;
    peer.send_to(&reply(&wire, ResponseCode::NXDomain, None, 1, 1), source)
        .await
        .unwrap();
    prime.await.unwrap();
    sleep(Duration::from_millis(1100)).await;

    let refresh = lookup(&resolver, 7302, "missing.example.");
    let (wire, source) = peer_query(&peer).await;
    let stale = decoded(&refresh.await.unwrap());
    assert_eq!(stale.metadata.response_code, ResponseCode::NXDomain);
    assert_eq!(stale.authorities[0].ttl, 30);
    assert_eq!(ede(&stale), Some((19, "missing.example A IN".to_owned())));
    peer.send_to(
        &reply(
            &wire,
            ResponseCode::NoError,
            Some(Ipv4Addr::new(192, 0, 2, 3)),
            0,
            20,
        ),
        source,
    )
    .await
    .unwrap();
    sleep(Duration::from_millis(50)).await;
    let next = decoded(&lookup(&resolver, 7303, "missing.example.").await.unwrap());
    assert_eq!(
        next.answers[0].data,
        RData::A(A(Ipv4Addr::new(192, 0, 2, 3)))
    );
    let mut buffer = [0; 4096];
    assert!(
        timeout(Duration::from_millis(100), peer.recv_from(&mut buffer))
            .await
            .is_err()
    );
}

#[tokio::test]
async fn s05_stale_002_early_success_and_negative_replacement_preempt_stale_a() {
    let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let resolver = resolver(peer.local_addr().unwrap(), policy());
    prime(
        &resolver,
        &peer,
        7401,
        "early.example.",
        ResponseCode::NoError,
        Some(Ipv4Addr::new(192, 0, 2, 1)),
    )
    .await;
    sleep(Duration::from_millis(1100)).await;
    let fresh = lookup(&resolver, 7402, "early.example.");
    let (wire, source) = peer_query(&peer).await;
    peer.send_to(
        &reply(
            &wire,
            ResponseCode::NoError,
            Some(Ipv4Addr::new(192, 0, 2, 2)),
            0,
            20,
        ),
        source,
    )
    .await
    .unwrap();
    let fresh = decoded(&fresh.await.unwrap());
    assert_eq!(
        fresh.answers[0].data,
        RData::A(A(Ipv4Addr::new(192, 0, 2, 2)))
    );
    assert_eq!(ede(&fresh), None);

    prime(
        &resolver,
        &peer,
        7403,
        "changed.example.",
        ResponseCode::NoError,
        Some(Ipv4Addr::new(192, 0, 2, 3)),
    )
    .await;
    sleep(Duration::from_millis(1100)).await;
    let changed = lookup(&resolver, 7404, "changed.example.");
    let (wire, source) = peer_query(&peer).await;
    peer.send_to(&reply(&wire, ResponseCode::NXDomain, None, 2, 20), source)
        .await
        .unwrap();
    let changed = decoded(&changed.await.unwrap());
    assert_eq!(changed.metadata.response_code, ResponseCode::NXDomain);
    assert_eq!(changed.authorities[0].ttl, 20);
    assert_eq!(ede(&changed), None);
    let warm = decoded(&lookup(&resolver, 7405, "changed.example.").await.unwrap());
    assert_eq!(warm.metadata.response_code, ResponseCode::NXDomain);
    let mut buffer = [0; 4096];
    assert!(
        timeout(Duration::from_millis(100), peer.recv_from(&mut buffer))
            .await
            .is_err()
    );
}

#[tokio::test]
async fn s05_stale_002_missing_and_past_limit_entries_wait_for_fresh_peer() {
    let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut stale = policy();
    stale.window = Duration::from_secs(1);
    stale.retry_delay = Duration::from_secs(1);
    let resolver = resolver(peer.local_addr().unwrap(), stale);

    let missing = lookup(&resolver, 7501, "uncached.example.");
    let (wire, source) = peer_query(&peer).await;
    sleep(Duration::from_millis(350)).await;
    assert!(
        !missing.is_finished(),
        "missing entry returned at the stale wait"
    );
    peer.send_to(
        &reply(
            &wire,
            ResponseCode::NoError,
            Some(Ipv4Addr::new(192, 0, 2, 1)),
            0,
            20,
        ),
        source,
    )
    .await
    .unwrap();
    assert_eq!(
        decoded(&missing.await.unwrap()).answers[0].data,
        RData::A(A(Ipv4Addr::new(192, 0, 2, 1)))
    );

    prime(
        &resolver,
        &peer,
        7502,
        "expired.example.",
        ResponseCode::NoError,
        Some(Ipv4Addr::new(192, 0, 2, 2)),
    )
    .await;
    sleep(Duration::from_millis(2100)).await;
    let past = lookup(&resolver, 7503, "expired.example.");
    let (wire, source) = peer_query(&peer).await;
    sleep(Duration::from_millis(350)).await;
    assert!(!past.is_finished(), "past-limit entry was served stale");
    peer.send_to(
        &reply(
            &wire,
            ResponseCode::NoError,
            Some(Ipv4Addr::new(192, 0, 2, 3)),
            0,
            20,
        ),
        source,
    )
    .await
    .unwrap();
    assert_eq!(
        decoded(&past.await.unwrap()).answers[0].data,
        RData::A(A(Ipv4Addr::new(192, 0, 2, 3)))
    );
}

#[tokio::test]
async fn s05_stale_002_late_nodata_uses_ede_3() {
    let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let resolver = resolver(peer.local_addr().unwrap(), policy());
    prime(
        &resolver,
        &peer,
        7601,
        "nodata.example.",
        ResponseCode::NoError,
        None,
    )
    .await;
    sleep(Duration::from_millis(1100)).await;
    let refresh = lookup(&resolver, 7602, "nodata.example.");
    let (wire, source) = peer_query(&peer).await;
    let stale = decoded(&refresh.await.unwrap());
    assert_eq!(stale.metadata.response_code, ResponseCode::NoError);
    assert!(stale.answers.is_empty());
    assert_eq!(stale.authorities[0].ttl, 30);
    assert_eq!(ede(&stale), Some((3, "nodata.example A IN".to_owned())));
    peer.send_to(
        &reply(
            &wire,
            ResponseCode::NoError,
            Some(Ipv4Addr::new(192, 0, 2, 4)),
            0,
            20,
        ),
        source,
    )
    .await
    .unwrap();
    sleep(Duration::from_millis(50)).await;
    let next = decoded(&lookup(&resolver, 7603, "nodata.example.").await.unwrap());
    assert_eq!(
        next.answers[0].data,
        RData::A(A(Ipv4Addr::new(192, 0, 2, 4)))
    );
}

#[tokio::test]
async fn s05_stale_002_changed_cname_does_not_leave_old_a_eligible_for_stale() {
    let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let resolver = resolver(peer.local_addr().unwrap(), policy());
    prime(
        &resolver,
        &peer,
        7701,
        "alias.example.",
        ResponseCode::NoError,
        Some(Ipv4Addr::new(192, 0, 2, 1)),
    )
    .await;
    sleep(Duration::from_millis(1100)).await;
    let changed = lookup(&resolver, 7702, "alias.example.");
    let (wire, source) = peer_query(&peer).await;
    let request = Message::from_vec(&wire).unwrap();
    let mut cname = Message::new(
        request.metadata.id,
        MessageType::Response,
        request.metadata.op_code,
    );
    cname.queries.clone_from(&request.queries);
    cname.add_answer(Record::from_rdata(
        request.queries[0].name.clone(),
        20,
        RData::CNAME(CNAME(Name::from_ascii("target.example.").unwrap())),
    ));
    peer.send_to(&cname.to_vec().unwrap(), source)
        .await
        .unwrap();
    let changed = decoded(&changed.await.unwrap());
    assert!(matches!(changed.answers[0].data, RData::CNAME(_)));
    assert_eq!(resolver.cache_entries().await, 0);
    let next = lookup(&resolver, 7703, "alias.example.");
    let (wire, source) = peer_query(&peer).await;
    peer.send_to(
        &reply(
            &wire,
            ResponseCode::NoError,
            Some(Ipv4Addr::new(192, 0, 2, 2)),
            0,
            20,
        ),
        source,
    )
    .await
    .unwrap();
    assert_eq!(
        decoded(&next.await.unwrap()).answers[0].data,
        RData::A(A(Ipv4Addr::new(192, 0, 2, 2)))
    );
}

#[tokio::test]
async fn s05_ecs_001_stale_lookup_keeps_upper_client_out_of_lower_scope() {
    let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let resolver = resolver_with_max_ecs_v4(peer.local_addr().unwrap(), policy(), 32);
    let name = "covered-stale.lab.example.com.";
    let ecs: IpAddr = "198.51.100.0".parse().unwrap();
    let lower: IpAddr = "198.51.100.8".parse().unwrap();
    let upper: IpAddr = "198.51.100.200".parse().unwrap();
    let dispatch = |request: Datagram, client: IpAddr| {
        let resolver = resolver.clone();
        tokio::spawn(async move {
            resolver
                .resolve(
                    &request,
                    client,
                    namespace(),
                    Instant::now() + Duration::from_secs(3),
                )
                .await
                .unwrap()
        })
    };
    let scoped_reply = |wire: &[u8], address: Ipv4Addr, ttl: u32, scope: u8| {
        let request = Message::from_vec(wire).unwrap();
        let Some(EdnsOption::Subnet(subnet)) = request
            .edns
            .as_ref()
            .unwrap()
            .options()
            .get(EdnsCode::Subnet)
        else {
            panic!("expected ECS at controlled peer")
        };
        let mut response =
            Message::from_vec(&reply(wire, ResponseCode::NoError, Some(address), 0, ttl)).unwrap();
        let mut edns = Edns::new();
        edns.options_mut()
            .insert(EdnsOption::Subnet(ClientSubnet::new(
                subnet.addr(),
                subnet.source_prefix(),
                scope,
            )));
        response.set_edns(edns);
        response.to_vec().unwrap()
    };

    let prime = dispatch(ecs_query_with_source(8101, name, ecs, 25), lower);
    let (wire, source) = peer_query(&peer).await;
    peer.send_to(
        &scoped_reply(&wire, Ipv4Addr::new(192, 0, 2, 25), 1, 25),
        source,
    )
    .await
    .unwrap();
    assert_eq!(
        decoded(&prime.await.unwrap()).answers[0].data,
        RData::A(A(Ipv4Addr::new(192, 0, 2, 25)))
    );
    assert_eq!(resolver.cache_entries().await, 1);
    sleep(Duration::from_millis(1100)).await;

    let upper_query = dispatch(ecs_query_with_source(8102, name, ecs, 24), upper);
    let (wire, source) = peer_query(&peer).await;
    let request = Message::from_vec(&wire).unwrap();
    let Some(EdnsOption::Subnet(subnet)) = request
        .edns
        .as_ref()
        .unwrap()
        .options()
        .get(EdnsCode::Subnet)
    else {
        panic!("expected upper-client ECS at controlled peer")
    };
    assert_eq!((subnet.addr(), subnet.source_prefix()), (ecs, 24));
    sleep(Duration::from_millis(400)).await;
    assert!(
        !upper_query.is_finished(),
        "upper client received the lower-half stale answer"
    );
    peer.send_to(
        &scoped_reply(&wire, Ipv4Addr::new(192, 0, 2, 24), 20, 24),
        source,
    )
    .await
    .unwrap();
    let fresh = decoded(&upper_query.await.unwrap());
    assert_eq!(
        fresh.answers[0].data,
        RData::A(A(Ipv4Addr::new(192, 0, 2, 24)))
    );
    assert_eq!(resolver.cache_entries().await, 2);
}

#[tokio::test]
async fn s05_stale_002_scoped_cname_keeps_disjoint_stale_ecs_generation() {
    let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let resolver = resolver(peer.local_addr().unwrap(), policy());
    let name = "scoped.example.";
    let first: IpAddr = "198.51.100.8".parse().unwrap();
    let second: IpAddr = "198.51.101.8".parse().unwrap();
    for (id, address, answer) in [
        (7901, first, Ipv4Addr::new(192, 0, 2, 1)),
        (7902, second, Ipv4Addr::new(192, 0, 2, 2)),
    ] {
        let task = ecs_lookup(&resolver, ecs_query(id, name, address));
        let (wire, source) = peer_query(&peer).await;
        let request = Message::from_vec(&wire).unwrap();
        let response =
            Message::from_vec(&reply(&wire, ResponseCode::NoError, Some(answer), 0, 1)).unwrap();
        peer.send_to(&scoped_response(response, &request), source)
            .await
            .unwrap();
        assert_eq!(
            decoded(&task.await.unwrap()).answers[0].data,
            RData::A(A(answer))
        );
    }
    assert_eq!(resolver.cache_entries().await, 2);
    sleep(Duration::from_millis(1100)).await;

    let changed = ecs_lookup(&resolver, ecs_query(7903, name, first));
    let (wire, source) = peer_query(&peer).await;
    let request = Message::from_vec(&wire).unwrap();
    let mut cname = Message::new(
        request.metadata.id,
        MessageType::Response,
        request.metadata.op_code,
    );
    cname.queries.clone_from(&request.queries);
    cname.add_answer(Record::from_rdata(
        request.queries[0].name.clone(),
        20,
        RData::CNAME(CNAME(Name::from_ascii("target.example.").unwrap())),
    ));
    peer.send_to(&scoped_response(cname, &request), source)
        .await
        .unwrap();
    assert!(matches!(
        decoded(&changed.await.unwrap()).answers[0].data,
        RData::CNAME(_)
    ));
    assert_eq!(resolver.cache_entries().await, 1);

    let other = ecs_lookup(&resolver, ecs_query(7904, name, second));
    let (wire, source) = peer_query(&peer).await;
    let request = Message::from_vec(&wire).unwrap();
    let mut failure = Message::new(
        request.metadata.id,
        MessageType::Response,
        request.metadata.op_code,
    );
    failure.metadata.response_code = ResponseCode::ServFail;
    failure.queries.clone_from(&request.queries);
    peer.send_to(&scoped_response(failure, &request), source)
        .await
        .unwrap();
    let retained = decoded(&other.await.unwrap());
    assert_eq!(
        retained.answers[0].data,
        RData::A(A(Ipv4Addr::new(192, 0, 2, 2)))
    );
    assert_eq!(ede(&retained).unwrap().0, 3);

    let replaced = ecs_lookup(&resolver, ecs_query(7905, name, first));
    let (wire, source) = peer_query(&peer).await;
    let request = Message::from_vec(&wire).unwrap();
    let response = Message::from_vec(&reply(
        &wire,
        ResponseCode::NoError,
        Some(Ipv4Addr::new(192, 0, 2, 3)),
        0,
        20,
    ))
    .unwrap();
    peer.send_to(&scoped_response(response, &request), source)
        .await
        .unwrap();
    assert_eq!(
        decoded(&replaced.await.unwrap()).answers[0].data,
        RData::A(A(Ipv4Addr::new(192, 0, 2, 3)))
    );
}

#[tokio::test]
async fn s05_stale_002_referral_does_not_erase_old_stale_generation() {
    const NAME: &str = "referral.lab.example.com.";
    let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let resolver = resolver(
        peer.local_addr().unwrap(),
        StalePolicy {
            window: Duration::from_secs(20),
            wait: Duration::from_millis(600),
            reply_ttl: 30,
            retry_delay: Duration::from_secs(10),
        },
    );
    prime(
        &resolver,
        &peer,
        19700,
        NAME,
        ResponseCode::NoError,
        Some(Ipv4Addr::new(192, 0, 2, 1)),
    )
    .await;
    sleep(Duration::from_millis(1100)).await;
    let refresh = lookup_with_timeout(&resolver, 19701, NAME, Duration::from_millis(2500));
    let (wire, source) = peer_query(&peer).await;
    let request = Message::from_vec(&wire).unwrap();
    let mut referral = Message::new(
        request.metadata.id,
        MessageType::Response,
        request.metadata.op_code,
    );
    referral.queries.clone_from(&request.queries);
    referral.add_authority(Record::from_rdata(
        Name::from_ascii("lab.example.com.").unwrap(),
        20,
        RData::NS(NS(Name::from_ascii("ns.lab.example.com.").unwrap())),
    ));
    peer.send_to(&referral.to_vec().unwrap(), source)
        .await
        .unwrap();
    let stale = decoded(&refresh.await.unwrap());
    assert_eq!(
        stale.answers[0].data,
        RData::A(A(Ipv4Addr::new(192, 0, 2, 1)))
    );
    assert_eq!(stale.answers[0].ttl, 10);
    assert_eq!(ede(&stale).unwrap().0, 3);
    assert_eq!(resolver.cache_entries().await, 1);
    let warm = decoded(&lookup(&resolver, 19702, NAME).await.unwrap());
    assert_eq!(warm.answers[0].data, stale.answers[0].data);
    assert!((9..=10).contains(&warm.answers[0].ttl));
    assert_eq!(ede(&warm).unwrap().0, 3);
    assert_eq!(resolver.cache_entries().await, 1);
    let mut buffer = [0; 4096];
    assert!(
        timeout(Duration::from_millis(1500), peer.recv_from(&mut buffer))
            .await
            .is_err()
    );
    assert!(
        timeout(Duration::from_millis(50), peer.recv_from(&mut buffer))
            .await
            .is_err()
    );
}
