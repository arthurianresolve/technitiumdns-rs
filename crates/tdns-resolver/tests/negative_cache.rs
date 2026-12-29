use std::net::{IpAddr, Ipv4Addr};
use std::num::NonZeroUsize;
use std::time::Duration;

use hickory_proto::op::{Edns, Message, MessageType, OpCode, Query, ResponseCode};
use hickory_proto::rr::rdata::A;
use hickory_proto::rr::rdata::opt::{ClientSubnet, EdnsCode, EdnsOption};
use hickory_proto::rr::rdata::{NS, SOA};
use hickory_proto::rr::{Name, RData, Record, RecordType};
use serde_json::Value;
use tdns_cache::{CacheLimits, Namespace};
use tdns_resolver::{ForwarderLimits, UdpForwarder};
use tdns_transport::OutboundSources;
use tdns_wire::datagram::Datagram;
use tokio::net::UdpSocket;
use tokio::time::{Instant, sleep, timeout};

fn limits() -> ForwarderLimits {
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

fn query(id: u16, name: &str, ecs: Option<Ipv4Addr>) -> Datagram {
    let mut message = Message::new(id, MessageType::Query, OpCode::Query);
    message.metadata.recursion_desired = true;
    message.add_query(Query::query(Name::from_ascii(name).unwrap(), RecordType::A));
    let mut edns = Edns::new();
    edns.set_max_payload(1232);
    if let Some(address) = ecs {
        edns.options_mut()
            .insert(EdnsOption::Subnet(ClientSubnet::new(
                IpAddr::V4(address),
                25,
                0,
            )));
    }
    message.set_edns(edns);
    Datagram::decode(&message.to_vec().unwrap()).unwrap()
}

fn plain_query(id: u16, name: &str) -> Datagram {
    let mut message = Message::new(id, MessageType::Query, OpCode::Query);
    message.metadata.recursion_desired = true;
    message.add_query(Query::query(Name::from_ascii(name).unwrap(), RecordType::A));
    Datagram::decode(&message.to_vec().unwrap()).unwrap()
}

fn soa(ttl: u32, minimum: u32) -> Record {
    Record::from_rdata(
        Name::from_ascii("example.").unwrap(),
        ttl,
        RData::SOA(SOA::new(
            Name::from_ascii("ns.example.").unwrap(),
            Name::from_ascii("hostmaster.example.").unwrap(),
            1,
            60,
            60,
            600,
            minimum,
        )),
    )
}

fn answer(request: &[u8], code: ResponseCode, authority: Option<Record>, ede: bool) -> Vec<u8> {
    let query = Message::from_vec(request).unwrap();
    let mut response = Message::new(
        query.metadata.id,
        MessageType::Response,
        query.metadata.op_code,
    );
    response.metadata.response_code = code;
    response.queries.clone_from(&query.queries);
    if let Some(authority) = authority {
        response.add_authority(authority);
    }
    if ede {
        let mut edns = Edns::new();
        edns.options_mut()
            .insert(EdnsOption::Unknown(15, vec![0, 0]));
        response.set_edns(edns);
    }
    response.to_vec().unwrap()
}

fn malformed_ede_answer(wire: &[u8]) -> Vec<u8> {
    let mut reply = Message::from_vec(&answer(
        wire,
        ResponseCode::NXDomain,
        Some(soa(30, 20)),
        true,
    ))
    .unwrap();
    let edns = reply.edns.as_mut().unwrap();
    edns.options_mut().remove(EdnsCode::Unknown(15));
    edns.options_mut().insert(EdnsOption::Unknown(15, vec![0]));
    reply.to_vec().unwrap()
}

async fn exchange(
    resolver: &UdpForwarder,
    peer: &UdpSocket,
    request: Datagram,
    response: impl FnOnce(&[u8]) -> Vec<u8>,
) -> Datagram {
    let client: IpAddr = "127.0.0.30".parse().unwrap();
    let worker = resolver.clone();
    let lookup = tokio::spawn(async move {
        worker
            .resolve(
                &request,
                client,
                namespace(),
                Instant::now() + Duration::from_secs(2),
            )
            .await
    });
    let mut buffer = [0; 4096];
    let (size, source) = timeout(Duration::from_secs(1), peer.recv_from(&mut buffer))
        .await
        .unwrap()
        .unwrap();
    peer.send_to(&response(&buffer[..size]), source)
        .await
        .unwrap();
    lookup.await.unwrap().unwrap()
}

fn decode(reply: &Datagram) -> Message {
    Message::from_vec(&reply.encode_public().unwrap()).unwrap()
}

fn response_ecs(reply: &Datagram) -> (u8, u8) {
    let response = decode(reply);
    let Some(EdnsOption::Subnet(ecs)) = response
        .edns
        .as_ref()
        .and_then(|edns| edns.options().get(EdnsCode::Subnet))
    else {
        panic!("scoped test reply lost ECS");
    };
    (ecs.source_prefix(), ecs.scope_prefix())
}

fn large_negative(wire: &[u8]) -> Vec<u8> {
    let label = |letter: char| letter.to_string().repeat(60);
    let mname = Name::from_ascii(format!(
        "{}.{}.{}.example.",
        label('a'),
        label('b'),
        label('c')
    ))
    .unwrap();
    let rname = Name::from_ascii(format!(
        "{}.{}.{}.example.",
        label('d'),
        label('e'),
        label('f')
    ))
    .unwrap();
    let authority = Record::from_rdata(
        Name::from_ascii("example.").unwrap(),
        60,
        RData::SOA(SOA::new(mname, rname, 1, 60, 60, 600, 60)),
    );
    let mut reply = Message::from_vec(&answer(
        wire,
        ResponseCode::NXDomain,
        Some(authority),
        false,
    ))
    .unwrap();
    reply.metadata.authoritative = true;
    reply.to_vec().unwrap()
}

fn positive_answer(wire: &[u8], address: Ipv4Addr, ttl: u32) -> Vec<u8> {
    let incoming = Message::from_vec(wire).unwrap();
    let mut reply = Message::new(
        incoming.metadata.id,
        MessageType::Response,
        incoming.metadata.op_code,
    );
    reply.metadata.authoritative = true;
    reply.queries.clone_from(&incoming.queries);
    reply.add_answer(Record::from_rdata(
        incoming.queries[0].name.clone(),
        ttl,
        RData::A(A(address)),
    ));
    reply.to_vec().unwrap()
}

fn positive_ede_answer(wire: &[u8], ede: Vec<u8>) -> Vec<u8> {
    let mut reply =
        Message::from_vec(&positive_answer(wire, Ipv4Addr::new(192, 0, 2, 77), 30)).unwrap();
    let mut edns = Edns::new();
    edns.set_max_payload(1232);
    edns.options_mut().insert(EdnsOption::Unknown(15, ede));
    reply.set_edns(edns);
    reply.to_vec().unwrap()
}

async fn positive_ede_cache_case(name: &str, edns_client: bool, payload: Vec<u8>) {
    let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let resolver = UdpForwarder::new(
        peer.local_addr().unwrap(),
        OutboundSources::default(),
        limits(),
    )
    .unwrap();
    let request = |id| {
        if edns_client {
            query(id, name, None)
        } else {
            plain_query(id, name)
        }
    };
    let expected_cold_ede = edns_client && payload.len() >= 2;
    let cold = exchange(&resolver, &peer, request(6500), |wire| {
        positive_ede_answer(wire, payload.clone())
    })
    .await;
    assert_eq!(resolver.cache_entries().await, 1);
    let warm = resolver
        .resolve(
            &request(6501),
            "127.0.0.30".parse().unwrap(),
            namespace(),
            Instant::now() + Duration::from_secs(1),
        )
        .await
        .unwrap();
    for (id, reply) in [(6500, cold), (6501, warm)] {
        let response = decode(&reply);
        assert_eq!(response.metadata.id, id);
        assert_eq!(response.metadata.response_code, ResponseCode::NoError);
        assert_eq!(response.answers.len(), 1);
        assert_eq!(
            response.answers[0].data,
            RData::A(A(Ipv4Addr::new(192, 0, 2, 77)))
        );
        if id == 6500 {
            assert_eq!(response.answers[0].ttl, 30);
        } else {
            assert!((1..=30).contains(&response.answers[0].ttl));
        }
        if edns_client {
            let options = response.edns.as_ref().unwrap().options();
            let expected = if id == 6500 && expected_cold_ede {
                Some(&EdnsOption::Unknown(15, payload.clone()))
            } else {
                None
            };
            assert_eq!(options.get(EdnsCode::Unknown(15)), expected);
        } else {
            assert!(response.edns.is_none());
        }
    }
    let mut buffer = [0; 4096];
    assert!(
        timeout(Duration::from_millis(100), peer.recv_from(&mut buffer))
            .await
            .is_err()
    );
    assert_eq!(resolver.cache_entries().await, 1);
}

#[tokio::test]
async fn s05_pos_ede_admission_valid_ede_is_cached_without_warm_diagnostic() {
    positive_ede_cache_case("valid-ede-positive.example.", true, vec![0, 0]).await;
}

#[tokio::test]
async fn s05_pos_ede_admission_short_ede_is_cached_without_leakage() {
    positive_ede_cache_case("short-ede-positive.example.", true, vec![0]).await;
}

#[tokio::test]
async fn s05_pos_ede_admission_unsolicited_short_ede_is_cached_for_plain_client() {
    positive_ede_cache_case("plain-short-ede-positive.example.", false, vec![0]).await;
}

fn scoped_positive_answer(wire: &[u8], address: Ipv4Addr, ttl: u32) -> Vec<u8> {
    let request = Message::from_vec(wire).unwrap();
    let Some(EdnsOption::Subnet(source)) = request
        .edns
        .as_ref()
        .and_then(|edns| edns.options().get(EdnsCode::Subnet))
    else {
        panic!("scoped test response needs upstream ECS");
    };
    assert_eq!(source.source_prefix(), 24, "outgoing ECS must be capped");
    let mut reply = Message::from_vec(&positive_answer(wire, address, ttl)).unwrap();
    let mut edns = Edns::new();
    edns.set_max_payload(1232);
    edns.options_mut()
        .insert(EdnsOption::Subnet(ClientSubnet::new(
            source.addr(),
            source.source_prefix(),
            24,
        )));
    reply.set_edns(edns);
    reply.to_vec().unwrap()
}

#[tokio::test]
async fn s05_cache_admission_001_shared_reply_is_charged_once_at_the_byte_limit() {
    let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let name = "budget.example.";
    let prime = async |bounds| {
        let resolver = UdpForwarder::new(
            peer.local_addr().unwrap(),
            OutboundSources::default(),
            bounds,
        )
        .unwrap();
        let reply = exchange(&resolver, &peer, query(1, name, None), |wire| {
            answer(wire, ResponseCode::NXDomain, Some(soa(60, 60)), true)
        })
        .await;
        assert_eq!(
            decode(&reply).metadata.response_code,
            ResponseCode::NXDomain
        );
        resolver
    };
    let mut bounds = limits();
    let charge = prime(bounds)
        .await
        .resource_monitor()
        .snapshot()
        .cache_reserved_bytes
        .unwrap();
    bounds.cache.bytes = NonZeroUsize::new(charge).unwrap();
    let resolver = prime(bounds).await;
    let monitor = resolver.resource_monitor();
    for id in 2..=3 {
        let warm = resolver
            .resolve(
                &query(id, name, None),
                "127.0.0.30".parse().unwrap(),
                namespace(),
                Instant::now() + Duration::from_secs(1),
            )
            .await
            .unwrap();
        assert_eq!(warm.id(), id);
        assert_eq!(decode(&warm).metadata.response_code, ResponseCode::NXDomain);
        let snapshot = monitor.snapshot();
        assert_eq!(snapshot.cache_entries, Some(1));
        assert_eq!(snapshot.cache_reserved_bytes, Some(charge));
    }

    bounds.cache.bytes = NonZeroUsize::new(charge - 1).unwrap();
    let excluded = prime(bounds).await.resource_monitor().snapshot();
    assert_eq!(excluded.cache_entries, Some(0));
    assert_eq!(excluded.cache_reserved_bytes, Some(0));
}

#[tokio::test]
async fn s05_cache_admission_002_oversize_negative_refresh_invalidates_old_stale_a() {
    let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let large = UdpForwarder::new(
        peer.local_addr().unwrap(),
        OutboundSources::default(),
        limits(),
    )
    .unwrap();
    let name = "retained.example.";
    let control = exchange(&large, &peer, query(6600, name, None), |wire| {
        large_negative(wire)
    })
    .await;
    assert_eq!(
        decode(&control).metadata.response_code,
        ResponseCode::NXDomain
    );
    assert_eq!(
        large.cache_entries().await,
        1,
        "negative control must be cacheable"
    );

    let mut bounded = limits();
    bounded.cache.bytes = NonZeroUsize::new(1300).unwrap();
    let small = UdpForwarder::new(
        peer.local_addr().unwrap(),
        OutboundSources::default(),
        bounded,
    )
    .unwrap()
    .with_stale_policy(tdns_resolver::StalePolicy {
        window: Duration::from_secs(20),
        wait: Duration::from_millis(300),
        reply_ttl: 30,
        retry_delay: Duration::from_secs(10),
    })
    .unwrap();
    let prime = exchange(&small, &peer, query(6601, name, None), |wire| {
        positive_answer(wire, Ipv4Addr::new(192, 0, 2, 1), 1)
    })
    .await;
    assert_eq!(
        decode(&prime).answers[0].data,
        RData::A(A(Ipv4Addr::new(192, 0, 2, 1)))
    );
    assert_eq!(
        small.cache_entries().await,
        1,
        "small positive must fit budget"
    );

    sleep(Duration::from_millis(1100)).await;
    let refresh = exchange(&small, &peer, query(6602, name, None), |wire| {
        large_negative(wire)
    })
    .await;
    assert_eq!(
        decode(&refresh).metadata.response_code,
        ResponseCode::NXDomain
    );
    assert_eq!(
        small.cache_entries().await,
        0,
        "successful oversized refresh must invalidate stale A"
    );

    let next = exchange(&small, &peer, query(6603, name, None), |wire| {
        positive_answer(wire, Ipv4Addr::new(192, 0, 2, 3), 60)
    })
    .await;
    assert_eq!(
        decode(&next).answers[0].data,
        RData::A(A(Ipv4Addr::new(192, 0, 2, 3)))
    );
    assert_eq!(small.cache_entries().await, 1);
}

#[tokio::test]
async fn s05_cache_admission_002_zero_ttl_success_invalidates_stale_and_next_read_refetches() {
    let inputs: Value = serde_json::from_str(include_str!(
        "../../../evidence/s05/resolver-stale-zero-ttl-inputs.json"
    ))
    .unwrap();
    let original: Value = serde_json::from_str(include_str!(
        "../../../evidence/s05/resolver-stale-zero-ttl-reference.json"
    ))
    .unwrap();
    let address = |field: &str| inputs[field].as_str().unwrap().parse::<Ipv4Addr>().unwrap();
    let ttl = |field: &str| u32::try_from(inputs[field].as_u64().unwrap()).unwrap();
    let name = format!("{}.", inputs["name"].as_str().unwrap());
    let first_id = u16::try_from(inputs["first_id"].as_u64().unwrap()).unwrap();
    assert_eq!(inputs["udp_limit"], 1232);
    assert_eq!(original["trial"]["first"]["records"][0]["ttl"], 30);
    assert_eq!(
        original["trial"]["first"]["records"][0]["address"],
        inputs["new_address"]
    );
    assert_eq!(
        original["trial"]["stale_after_refresh"]["records"][0]["original_ttl"],
        0
    );
    assert_eq!(original["trial"]["next_peer_queries"], 1);

    let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let resolver = UdpForwarder::new(
        peer.local_addr().unwrap(),
        OutboundSources::default(),
        limits(),
    )
    .unwrap()
    .with_stale_policy(tdns_resolver::StalePolicy {
        window: Duration::from_secs(u64::from(ttl("stale_window"))),
        wait: Duration::from_millis(u64::from(ttl("refresh_wait_ms"))),
        reply_ttl: ttl("stale_answer_ttl"),
        retry_delay: Duration::from_secs(u64::from(ttl("expiry_reset_ttl"))),
    })
    .unwrap();
    let prime = exchange(&resolver, &peer, query(first_id, &name, None), |wire| {
        positive_answer(wire, address("old_address"), ttl("prime_ttl"))
    })
    .await;
    assert_eq!(decode(&prime).answers[0].ttl, ttl("prime_ttl"));
    assert_eq!(resolver.cache_entries().await, 1);

    sleep(Duration::from_millis(
        u64::from(ttl("prime_ttl")) * 1000 + 100,
    ))
    .await;
    let refresh = exchange(&resolver, &peer, query(first_id + 1, &name, None), |wire| {
        positive_answer(wire, address("new_address"), ttl("refresh_ttl"))
    })
    .await;
    let refresh = decode(&refresh);
    assert_eq!(refresh.answers[0].data, RData::A(A(address("new_address"))));
    assert_eq!(refresh.answers[0].ttl, ttl("refresh_ttl"));
    assert_eq!(resolver.cache_entries().await, 0);

    let next = exchange(&resolver, &peer, query(first_id + 2, &name, None), |wire| {
        positive_answer(wire, address("third_address"), ttl("next_ttl"))
    })
    .await;
    assert_eq!(
        decode(&next).answers[0].data,
        RData::A(A(address("third_address")))
    );
    assert_eq!(resolver.cache_entries().await, 1);
}

#[tokio::test]
async fn s05_cache_admission_002_zero_ttl_scoped_refresh_preserves_disjoint_live_answer() {
    let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let resolver = UdpForwarder::new(
        peer.local_addr().unwrap(),
        OutboundSources::default(),
        limits(),
    )
    .unwrap()
    .with_stale_policy(tdns_resolver::StalePolicy {
        window: Duration::from_secs(20),
        wait: Duration::from_millis(600),
        reply_ttl: 30,
        retry_delay: Duration::from_secs(10),
    })
    .unwrap();
    let name = "scoped-refresh.example.";
    let first = Ipv4Addr::new(198, 51, 100, 0);
    let second = Ipv4Addr::new(198, 51, 101, 0);

    let prime = exchange(&resolver, &peer, query(6610, name, Some(first)), |wire| {
        scoped_positive_answer(wire, Ipv4Addr::new(192, 0, 2, 1), 1)
    })
    .await;
    assert_eq!(decode(&prime).answers[0].ttl, 1);
    assert_eq!(response_ecs(&prime), (25, 24));
    let other = exchange(&resolver, &peer, query(6611, name, Some(second)), |wire| {
        scoped_positive_answer(wire, Ipv4Addr::new(192, 0, 2, 2), 60)
    })
    .await;
    assert_eq!(
        decode(&other).answers[0].data,
        RData::A(A(Ipv4Addr::new(192, 0, 2, 2)))
    );
    assert_eq!(response_ecs(&other), (25, 24));
    assert_eq!(resolver.cache_entries().await, 2);

    sleep(Duration::from_millis(1100)).await;
    let refresh = exchange(&resolver, &peer, query(6612, name, Some(first)), |wire| {
        scoped_positive_answer(wire, Ipv4Addr::new(192, 0, 2, 3), 0)
    })
    .await;
    assert_eq!(
        decode(&refresh).answers[0].data,
        RData::A(A(Ipv4Addr::new(192, 0, 2, 3)))
    );
    assert_eq!(decode(&refresh).answers[0].ttl, 0);
    assert_eq!(response_ecs(&refresh), (25, 24));
    assert_eq!(resolver.cache_entries().await, 1);

    let warm = resolver
        .resolve(
            &query(6613, name, Some(second)),
            "127.0.0.30".parse().unwrap(),
            namespace(),
            Instant::now() + Duration::from_secs(1),
        )
        .await
        .unwrap();
    assert_eq!(
        decode(&warm).answers[0].data,
        RData::A(A(Ipv4Addr::new(192, 0, 2, 2)))
    );
    assert_eq!(response_ecs(&warm), (25, 24));
    let mut buffer = [0; 4096];
    assert!(
        timeout(Duration::from_millis(100), peer.recv_from(&mut buffer))
            .await
            .is_err(),
        "disjoint live scope must remain warm"
    );

    let next = exchange(&resolver, &peer, query(6614, name, Some(first)), |wire| {
        scoped_positive_answer(wire, Ipv4Addr::new(192, 0, 2, 4), 60)
    })
    .await;
    assert_eq!(
        decode(&next).answers[0].data,
        RData::A(A(Ipv4Addr::new(192, 0, 2, 4)))
    );
    assert_eq!(response_ecs(&next), (25, 24));
    assert_eq!(resolver.cache_entries().await, 2);
}

#[tokio::test]
async fn s05_stale_001_soa_negative_cache_reuses_then_expires_without_persisting_failure() {
    let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let resolver = UdpForwarder::new(
        peer.local_addr().unwrap(),
        OutboundSources::default(),
        limits(),
    )
    .unwrap();
    let cold = exchange(
        &resolver,
        &peer,
        query(6201, "negative.example.", None),
        |wire| answer(wire, ResponseCode::NXDomain, Some(soa(4, 1)), true),
    )
    .await;
    assert_eq!(decode(&cold).metadata.response_code, ResponseCode::NXDomain);
    let warm = resolver
        .resolve(
            &query(6202, "negative.example.", None),
            "127.0.0.30".parse().unwrap(),
            namespace(),
            Instant::now() + Duration::from_secs(1),
        )
        .await
        .unwrap();
    let warm = decode(&warm);
    assert_eq!(warm.metadata.id, 6202);
    assert_eq!(warm.metadata.response_code, ResponseCode::NXDomain);
    assert_eq!(warm.authorities[0].ttl, 1);
    assert!(
        matches!(warm.edns.as_ref().and_then(|edns| edns.options().get(EdnsCode::Unknown(15))), Some(EdnsOption::Unknown(15, bytes)) if bytes == &[0, 0])
    );
    let mut plain = Message::new(6204, MessageType::Query, OpCode::Query);
    plain.metadata.recursion_desired = true;
    plain.add_query(Query::query(
        Name::from_ascii("negative.example.").unwrap(),
        RecordType::A,
    ));
    let plain = Datagram::decode(&plain.to_vec().unwrap()).unwrap();
    let plain = resolver
        .resolve(
            &plain,
            "127.0.0.30".parse().unwrap(),
            namespace(),
            Instant::now() + Duration::from_secs(1),
        )
        .await
        .unwrap();
    assert!(decode(&plain).edns.is_none());
    let mut buffer = [0; 4096];
    assert!(
        timeout(Duration::from_millis(100), peer.recv_from(&mut buffer))
            .await
            .is_err()
    );

    sleep(Duration::from_millis(1100)).await;
    let replacement = exchange(
        &resolver,
        &peer,
        query(6203, "negative.example.", None),
        |wire| {
            let query = Message::from_vec(wire).unwrap();
            let mut reply = Message::new(
                query.metadata.id,
                MessageType::Response,
                query.metadata.op_code,
            );
            reply.queries.clone_from(&query.queries);
            reply.add_answer(Record::from_rdata(
                query.queries[0].name.clone(),
                20,
                RData::A(A(Ipv4Addr::new(192, 0, 2, 55))),
            ));
            reply.to_vec().unwrap()
        },
    )
    .await;
    assert_eq!(
        decode(&replacement).answers[0].data,
        RData::A(A(Ipv4Addr::new(192, 0, 2, 55)))
    );
    assert_eq!(resolver.cache_entries().await, 1);
}

#[tokio::test]
async fn s05_stale_001_negative_cache_keeps_ecs_client_specific_and_rejects_bad_authority() {
    let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let resolver = UdpForwarder::new(
        peer.local_addr().unwrap(),
        OutboundSources::default(),
        limits(),
    )
    .unwrap();
    let first = query(
        6301,
        "ecs-negative.example.",
        Some(Ipv4Addr::new(198, 51, 100, 0)),
    );
    let cold = exchange(&resolver, &peer, first, |wire| {
        answer(wire, ResponseCode::NoError, Some(soa(30, 20)), false)
    })
    .await;
    assert_eq!(decode(&cold).metadata.response_code, ResponseCode::NoError);
    let next = query(
        6302,
        "ecs-negative.example.",
        Some(Ipv4Addr::new(203, 0, 113, 0)),
    );
    let warm = resolver
        .resolve(
            &next,
            "127.0.0.30".parse().unwrap(),
            namespace(),
            Instant::now() + Duration::from_secs(1),
        )
        .await
        .unwrap();
    let warm = decode(&warm);
    assert_eq!(warm.metadata.response_code, ResponseCode::NoError);
    let Some(EdnsOption::Subnet(ecs)) = warm.edns.as_ref().unwrap().options().get(EdnsCode::Subnet)
    else {
        panic!("warm negative reply lost ECS");
    };
    assert_eq!(ecs.addr(), IpAddr::V4(Ipv4Addr::new(203, 0, 113, 0)));
    assert_eq!(ecs.scope_prefix(), 0);
    let mut buffer = [0; 4096];
    assert!(
        timeout(Duration::from_millis(100), peer.recv_from(&mut buffer))
            .await
            .is_err()
    );

    let invalid = exchange(
        &resolver,
        &peer,
        query(6303, "bad-negative.example.", None),
        |wire| answer(wire, ResponseCode::NXDomain, None, false),
    )
    .await;
    assert_eq!(
        decode(&invalid).metadata.response_code,
        ResponseCode::NXDomain
    );
    let repeated = exchange(
        &resolver,
        &peer,
        query(6304, "bad-negative.example.", None),
        |wire| answer(wire, ResponseCode::NXDomain, None, false),
    )
    .await;
    assert_eq!(decode(&repeated).metadata.id, 6304);
    let mut unrelated = soa(30, 20);
    unrelated.name = Name::from_ascii("unrelated.").unwrap();
    for id in [6305, 6306] {
        exchange(
            &resolver,
            &peer,
            query(id, "unrelated-soa.example.", None),
            |wire| answer(wire, ResponseCode::NXDomain, Some(unrelated.clone()), false),
        )
        .await;
    }
    for id in [6307, 6308] {
        exchange(
            &resolver,
            &peer,
            query(id, "referral.example.", None),
            |wire| {
                answer(
                    wire,
                    ResponseCode::NoError,
                    Some(Record::from_rdata(
                        Name::from_ascii("example.").unwrap(),
                        30,
                        RData::NS(NS(Name::from_ascii("ns.example.").unwrap())),
                    )),
                    false,
                )
            },
        )
        .await;
    }
    exchange(
        &resolver,
        &peer,
        query(6309, "short-ede.example.", None),
        malformed_ede_answer,
    )
    .await;
    assert_eq!(resolver.cache_entries().await, 2);
}

#[tokio::test]
async fn malformed_ede_is_sanitized_without_disqualifying_negative_cache() {
    let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let resolver = UdpForwarder::new(
        peer.local_addr().unwrap(),
        OutboundSources::default(),
        limits(),
    )
    .unwrap();
    let name = "malformed-negative.example.";
    let cold = exchange(
        &resolver,
        &peer,
        query(6404, name, None),
        malformed_ede_answer,
    )
    .await;
    assert_eq!(resolver.cache_entries().await, 1);
    for (id, response) in [
        (6404, cold),
        (
            6405,
            resolver
                .resolve(
                    &query(6405, name, None),
                    "127.0.0.30".parse().unwrap(),
                    namespace(),
                    Instant::now() + Duration::from_secs(1),
                )
                .await
                .unwrap(),
        ),
    ] {
        let client_wire = decode(&response);
        assert_eq!(client_wire.metadata.id, id);
        assert_eq!(client_wire.metadata.response_code, ResponseCode::NXDomain);
        if id == 6404 {
            assert_eq!(client_wire.authorities[0].ttl, 30);
        } else {
            assert!((1..=20).contains(&client_wire.authorities[0].ttl));
        }
        assert!(
            client_wire
                .edns
                .as_ref()
                .unwrap()
                .options()
                .get_all(EdnsCode::Unknown(15))
                .is_empty(),
            "one-byte upstream EDE must not reach an EDNS client"
        );
    }
    let mut buffer = [0; 4096];
    assert!(
        timeout(Duration::from_millis(100), peer.recv_from(&mut buffer))
            .await
            .is_err()
    );
    assert_eq!(resolver.cache_entries().await, 1);
}

#[tokio::test]
async fn unsolicited_malformed_ede_is_sanitized_for_plain_client_cache() {
    let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let resolver = UdpForwarder::new(
        peer.local_addr().unwrap(),
        OutboundSources::default(),
        limits(),
    )
    .unwrap();
    let name = "plain-malformed-negative.example.";
    let cold = exchange(
        &resolver,
        &peer,
        plain_query(6410, name),
        malformed_ede_answer,
    )
    .await;
    assert_eq!(resolver.cache_entries().await, 1);
    for (id, response) in [
        (6410, cold),
        (
            6411,
            resolver
                .resolve(
                    &plain_query(6411, name),
                    "127.0.0.30".parse().unwrap(),
                    namespace(),
                    Instant::now() + Duration::from_secs(1),
                )
                .await
                .unwrap(),
        ),
    ] {
        let client_wire = decode(&response);
        assert_eq!(client_wire.metadata.id, id);
        assert_eq!(client_wire.metadata.response_code, ResponseCode::NXDomain);
        if id == 6410 {
            assert_eq!(client_wire.authorities[0].ttl, 30);
        } else {
            assert!((1..=20).contains(&client_wire.authorities[0].ttl));
        }
        assert!(client_wire.edns.is_none());
    }
    let mut buffer = [0; 4096];
    assert!(
        timeout(Duration::from_millis(100), peer.recv_from(&mut buffer))
            .await
            .is_err()
    );
    assert_eq!(resolver.cache_entries().await, 1);
}
