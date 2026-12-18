use std::net::{IpAddr, Ipv4Addr};
use std::num::NonZeroUsize;
use std::sync::Arc;
use std::time::Duration;

use hickory_proto::op::{Edns, Message, MessageType, OpCode, Query, ResponseCode};
use hickory_proto::rr::rdata::A;
use hickory_proto::rr::rdata::opt::{ClientSubnet, EdnsCode, EdnsOption};
use hickory_proto::rr::{Name, RData, Record, RecordType};
use serde_json::Value;
use tdns_cache::{CacheLimits, Namespace};
use tdns_engine::{Dispatcher, ForwardRoute, Lookup, Resolve};
use tdns_resolver::{ForwarderLimits, ResolveError, UdpForwarder};
use tdns_transport::{ClientRequest, Ingress, OutboundSources, Transport};
use tdns_wire::datagram::Datagram;
use tokio::net::UdpSocket;
use tokio::sync::mpsc;
use tokio::time::{Instant, timeout};

fn decode_hex(value: &str) -> Vec<u8> {
    (0..value.len())
        .step_by(2)
        .map(|index| u8::from_str_radix(&value[index..index + 2], 16).unwrap())
        .collect()
}

fn namespace(view: u64) -> Namespace {
    Namespace {
        policy_view: view,
        route: 1,
        route_generation: 1,
        validation_policy: 1,
        validation_generation: 1,
        policy_generation: 1,
    }
}

fn limits() -> ForwarderLimits {
    ForwarderLimits {
        cache: CacheLimits {
            entries: NonZeroUsize::new(8).unwrap(),
            bytes: NonZeroUsize::new(4096).unwrap(),
        },
        active: NonZeroUsize::new(1).unwrap(),
        waiters: NonZeroUsize::new(2).unwrap(),
        udp_payload: 1232,
        max_ecs_v4: 32,
        max_ecs_v6: 128,
    }
}

fn ecs_a_query(id: u16, name: &str, address: IpAddr, source: u8) -> Datagram {
    let mut message = Message::new(id, MessageType::Query, OpCode::Query);
    message.metadata.recursion_desired = true;
    message.add_query(Query::query(Name::from_ascii(name).unwrap(), RecordType::A));
    let mut edns = Edns::new();
    edns.set_max_payload(1232);
    edns.options_mut()
        .insert(EdnsOption::Subnet(ClientSubnet::new(address, source, 0)));
    message.edns = Some(edns);
    Datagram::decode(&message.to_vec().unwrap()).unwrap()
}

fn answer_a(response: &Datagram) -> (Ipv4Addr, u32) {
    let message = Message::from_vec(&response.encode_public().unwrap()).unwrap();
    let [answer] = message.answers.as_slice() else {
        panic!("expected one A answer")
    };
    let RData::A(A(address)) = answer.data else {
        panic!("expected A data")
    };
    (address, answer.ttl)
}

struct NoAuthority;

impl Lookup for NoAuthority {
    async fn lookup(&self, _: &Datagram, _: Ingress) -> Option<Datagram> {
        None
    }
}

struct ResolverAdapter(Arc<UdpForwarder>);

impl Resolve for ResolverAdapter {
    async fn resolve(
        &self,
        query: &Datagram,
        ingress: Ingress,
        _: Option<ForwardRoute<'_>>,
    ) -> Option<Datagram> {
        self.0
            .resolve(query, ingress.peer.ip(), namespace(1), ingress.deadline)
            .await
            .ok()
    }
}

#[tokio::test]
async fn s05_ecs_001_covering_client_uses_ingress_address_for_cache_selection() {
    covered_client_case(
        "ecs-covering-client.lab.example.com.",
        "198.51.100.8".parse().unwrap(),
        "198.51.100.200".parse().unwrap(),
        "127.0.1.1".parse().unwrap(),
        "198.51.100.0".parse().unwrap(),
        25,
        24,
    )
    .await;
}

#[tokio::test]
async fn s05_ecs_001_ipv6_covering_client_uses_ingress_address_for_cache_selection() {
    covered_client_case(
        "ecs-v6-covering-client.lab.example.com.",
        "2001:db8:1:100::8".parse().unwrap(),
        "2001:db8:1:180::8".parse().unwrap(),
        "2001:db8:2::1".parse().unwrap(),
        "2001:db8:1:100::".parse().unwrap(),
        64,
        56,
    )
    .await;
}

async fn covered_client_case(
    name: &str,
    narrow_client: IpAddr,
    broad_client: IpAddr,
    remote_client: IpAddr,
    ecs_address: IpAddr,
    narrow_prefix: u8,
    broad_prefix: u8,
) {
    let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let peer_addr = peer.local_addr().unwrap();
    let (observed, mut requests) = mpsc::channel(2);
    let worker = tokio::spawn(async move {
        let mut buffer = [0; 4096];
        for _ in 0..2 {
            let (size, source) = peer.recv_from(&mut buffer).await.unwrap();
            let query = Message::from_vec(&buffer[..size]).unwrap();
            let edns = query.edns.as_ref().unwrap();
            let Some(EdnsOption::Subnet(subnet)) = edns.options().get(EdnsCode::Subnet) else {
                panic!("expected ECS at controlled peer")
            };
            let prefix = subnet.source_prefix();
            observed.send(prefix).await.unwrap();
            let answer = if prefix == narrow_prefix {
                Ipv4Addr::new(192, 0, 2, 25)
            } else if prefix == broad_prefix {
                Ipv4Addr::new(192, 0, 2, 24)
            } else {
                panic!("unexpected ECS source {prefix}")
            };
            let mut reply = Message::new(
                query.metadata.id,
                MessageType::Response,
                query.metadata.op_code,
            );
            reply.queries.clone_from(&query.queries);
            reply.add_answer(Record::from_rdata(
                query.queries[0].name.clone(),
                120,
                RData::A(A(answer)),
            ));
            let mut reply_edns = edns.clone();
            reply_edns.options_mut().remove(EdnsCode::Subnet);
            reply_edns
                .options_mut()
                .insert(EdnsOption::Subnet(ClientSubnet::new(
                    subnet.addr(),
                    prefix,
                    prefix,
                )));
            reply.edns = Some(reply_edns);
            peer.send_to(&reply.to_vec().unwrap(), source)
                .await
                .unwrap();
        }
    });
    let mut forwarder_limits = limits();
    if ecs_address.is_ipv6() {
        forwarder_limits.max_ecs_v6 = 64;
    }
    let forwarder =
        UdpForwarder::new(peer_addr, OutboundSources::default(), forwarder_limits).unwrap();
    let narrow = ecs_a_query(29100, name, ecs_address, narrow_prefix);
    let broad = ecs_a_query(29101, name, ecs_address, broad_prefix);

    let first = forwarder
        .resolve(
            &narrow,
            narrow_client,
            namespace(1),
            Instant::now() + Duration::from_secs(1),
        )
        .await
        .unwrap();
    assert_eq!(answer_a(&first).0, Ipv4Addr::new(192, 0, 2, 25));
    assert_eq!(requests.recv().await, Some(narrow_prefix));

    // The covered client can reuse the narrower scope even when its query
    // supplies a shorter source prefix.
    let lower_shorter = ecs_a_query(29201, name, ecs_address, broad_prefix);
    let lower_before_broad = forwarder
        .resolve(
            &lower_shorter,
            narrow_client,
            namespace(1),
            Instant::now() + Duration::from_secs(1),
        )
        .await
        .unwrap();
    assert_eq!(
        answer_a(&lower_before_broad).0,
        Ipv4Addr::new(192, 0, 2, 25)
    );
    assert!(
        timeout(Duration::from_millis(50), requests.recv())
            .await
            .is_err()
    );

    // The broad ECS network covers this client, but its masked address is
    // inside the cached narrow scope while the actual client address is not.
    let second = forwarder
        .resolve(
            &broad,
            broad_client,
            namespace(1),
            Instant::now() + Duration::from_secs(1),
        )
        .await
        .unwrap();
    assert_eq!(answer_a(&second).0, Ipv4Addr::new(192, 0, 2, 24));
    assert_eq!(
        timeout(Duration::from_secs(1), requests.recv())
            .await
            .unwrap(),
        Some(broad_prefix)
    );
    assert_eq!(forwarder.cache_entries().await, 2);

    let third = forwarder
        .resolve(
            &broad,
            narrow_client,
            namespace(1),
            Instant::now() + Duration::from_secs(1),
        )
        .await
        .unwrap();
    assert_eq!(answer_a(&third).0, Ipv4Addr::new(192, 0, 2, 25));
    assert_eq!(forwarder.cache_entries().await, 2);

    // A client outside the supplied ECS prefix continues to use that prefix
    // under the explicit forwarding policy used by private-view routes.
    let remote = forwarder
        .resolve(
            &broad,
            remote_client,
            namespace(1),
            Instant::now() + Duration::from_secs(1),
        )
        .await
        .unwrap();
    assert_eq!(answer_a(&remote).0, Ipv4Addr::new(192, 0, 2, 25));
    assert_eq!(forwarder.cache_entries().await, 2);
    worker.await.unwrap();
}

#[tokio::test]
async fn s05_ecs_001_exact_source_wire_miss_reaches_peer_and_warm_hit_does_not() {
    let reference: Value = serde_json::from_str(include_str!(
        "../../../evidence/s05/resolver-ecs-special-wire-reference.json"
    ))
    .unwrap();
    let rows = reference["rows"].as_array().unwrap();
    let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let peer_addr = peer.local_addr().unwrap();
    let (observed, mut requests) = mpsc::channel(8);
    let worker = tokio::spawn(async move {
        let mut buffer = [0; 4096];
        loop {
            let (size, source) = peer.recv_from(&mut buffer).await.unwrap();
            let query = Message::from_vec(&buffer[..size]).unwrap();
            let edns = query.edns.as_ref().unwrap();
            let Some(EdnsOption::Subnet(subnet)) = edns.options().get(EdnsCode::Subnet) else {
                panic!("expected public ECS at controlled peer")
            };
            let prefix = subnet.source_prefix();
            observed
                .send((prefix, subnet.addr(), source))
                .await
                .unwrap();
            let (address, ttl, scope) = match prefix {
                24 => (Ipv4Addr::new(192, 0, 2, 24), 120, Some(32)),
                25 => (Ipv4Addr::new(192, 0, 2, 99), 90, None),
                _ => panic!("unexpected ECS source {prefix}"),
            };
            let mut reply = Message::new(
                query.metadata.id,
                MessageType::Response,
                query.metadata.op_code,
            );
            reply.queries.clone_from(&query.queries);
            reply.metadata.recursion_desired = query.metadata.recursion_desired;
            reply.add_answer(Record::from_rdata(
                query.queries[0].name.clone(),
                ttl,
                RData::A(A(address)),
            ));
            let mut response_edns = edns.clone();
            response_edns.options_mut().remove(EdnsCode::Subnet);
            if let Some(scope) = scope {
                response_edns
                    .options_mut()
                    .insert(EdnsOption::Subnet(ClientSubnet::new(
                        subnet.addr(),
                        prefix,
                        scope,
                    )));
            }
            reply.edns = Some(response_edns);
            peer.send_to(&reply.to_vec().unwrap(), source)
                .await
                .unwrap();
        }
    });
    let forwarder = UdpForwarder::new(peer_addr, OutboundSources::default(), limits()).unwrap();
    let client_ip: IpAddr = "127.0.0.31".parse().unwrap();
    let exact = Datagram::decode(&decode_hex(rows[0]["query_hex"].as_str().unwrap())).unwrap();
    let cold = forwarder
        .resolve(
            &exact,
            client_ip,
            namespace(1),
            Instant::now() + Duration::from_secs(1),
        )
        .await
        .unwrap();
    assert!(cold.is_answer_to(&exact));
    assert_eq!(cold.ecs_option().unwrap().unwrap().scope_prefix, 32);
    assert_eq!(forwarder.cache_entries().await, 1);
    let (source_prefix, ecs_address, source) = timeout(Duration::from_secs(1), requests.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(source_prefix, 24);
    assert_eq!(ecs_address, "198.51.100.0".parse::<IpAddr>().unwrap());
    assert!(source.ip().is_loopback() && source.port() > 0);

    let mut repeat =
        Message::from_vec(&decode_hex(rows[0]["query_hex"].as_str().unwrap())).unwrap();
    repeat.metadata.id = 30000;
    let repeat = Datagram::decode(&repeat.to_vec().unwrap()).unwrap();
    let warm = forwarder
        .resolve(
            &repeat,
            client_ip,
            namespace(1),
            Instant::now() + Duration::from_secs(1),
        )
        .await
        .unwrap();
    assert!(warm.is_answer_to(&repeat));
    assert_eq!(warm.ecs_option().unwrap().unwrap().scope_prefix, 32);
    let warm_message = Message::from_vec(&warm.encode_public().unwrap()).unwrap();
    assert_eq!(
        warm_message.answers[0].data,
        RData::A(A(Ipv4Addr::new(192, 0, 2, 24)))
    );
    assert!(warm_message.answers[0].ttl > 0);
    assert!(
        timeout(Duration::from_millis(50), requests.recv())
            .await
            .is_err()
    );

    let longer = Datagram::decode(&decode_hex(rows[1]["query_hex"].as_str().unwrap())).unwrap();
    let miss = forwarder
        .resolve(
            &longer,
            client_ip,
            namespace(1),
            Instant::now() + Duration::from_secs(1),
        )
        .await
        .unwrap();
    assert_eq!(miss.ecs_option().unwrap().unwrap().scope_prefix, 0);
    let miss_message = Message::from_vec(&miss.encode_public().unwrap()).unwrap();
    assert_eq!(
        miss_message.answers[0].data,
        RData::A(A(Ipv4Addr::new(192, 0, 2, 99)))
    );
    assert_eq!(miss_message.answers[0].ttl, 90);
    let (source_prefix, ecs_address, source) = timeout(Duration::from_secs(1), requests.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(source_prefix, 25);
    assert_eq!(ecs_address, "198.51.100.0".parse::<IpAddr>().unwrap());
    assert!(source.ip().is_loopback() && source.port() > 0);

    let other_view = forwarder
        .resolve(
            &exact,
            client_ip,
            namespace(2),
            Instant::now() + Duration::from_secs(1),
        )
        .await
        .unwrap();
    assert!(other_view.is_answer_to(&exact));
    assert_eq!(
        timeout(Duration::from_secs(1), requests.recv())
            .await
            .unwrap()
            .unwrap()
            .0,
        24
    );
    assert_eq!(forwarder.cache_entries().await, 3);
    worker.abort();
}

#[tokio::test]
async fn capped_outgoing_ecs_keeps_client_source_on_cold_and_warm_replies() {
    let reference: Value = serde_json::from_str(include_str!(
        "../../../evidence/s05/resolver-ecs-special-wire-reference.json"
    ))
    .unwrap();
    let wire = decode_hex(reference["rows"][1]["query_hex"].as_str().unwrap());
    let request = Datagram::decode(&wire).unwrap();
    assert_eq!(request.request_ecs().unwrap().unwrap().source_prefix, 25);
    let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let peer_addr = peer.local_addr().unwrap();
    let (observed, mut requests) = mpsc::channel(2);
    let worker = tokio::spawn(async move {
        let mut buffer = [0; 4096];
        loop {
            let (size, source) = peer.recv_from(&mut buffer).await.unwrap();
            let query = Message::from_vec(&buffer[..size]).unwrap();
            let edns = query.edns.as_ref().unwrap();
            let Some(EdnsOption::Subnet(subnet)) = edns.options().get(EdnsCode::Subnet) else {
                panic!("expected capped ECS at controlled peer")
            };
            observed
                .send((subnet.addr(), subnet.source_prefix(), subnet.scope_prefix()))
                .await
                .unwrap();
            let mut reply = Message::new(
                query.metadata.id,
                MessageType::Response,
                query.metadata.op_code,
            );
            reply.queries.clone_from(&query.queries);
            reply.add_answer(Record::from_rdata(
                query.queries[0].name.clone(),
                120,
                RData::A(A(Ipv4Addr::new(192, 0, 2, 24))),
            ));
            let mut reply_edns = edns.clone();
            reply_edns.options_mut().remove(EdnsCode::Subnet);
            reply_edns
                .options_mut()
                .insert(EdnsOption::Subnet(ClientSubnet::new(
                    subnet.addr(),
                    subnet.source_prefix(),
                    32,
                )));
            reply.edns = Some(reply_edns);
            peer.send_to(&reply.to_vec().unwrap(), source)
                .await
                .unwrap();
        }
    });
    let mut capped_limits = limits();
    capped_limits.max_ecs_v4 = 24;
    let forwarder =
        UdpForwarder::new(peer_addr, OutboundSources::default(), capped_limits).unwrap();
    let client_ip: IpAddr = "127.0.0.31".parse().unwrap();
    let cold = forwarder
        .resolve(
            &request,
            client_ip,
            namespace(1),
            Instant::now() + Duration::from_secs(1),
        )
        .await
        .unwrap();
    assert_eq!(
        timeout(Duration::from_secs(1), requests.recv())
            .await
            .unwrap(),
        Some(("198.51.100.0".parse().unwrap(), 24, 0))
    );
    assert_eq!(cold.id(), request.id());
    let cold_ecs = cold.ecs_option().unwrap().unwrap();
    assert_eq!((cold_ecs.source_prefix, cold_ecs.scope_prefix), (25, 32));
    assert_eq!(forwarder.cache_entries().await, 1);

    let mut repeat = Message::from_vec(&wire).unwrap();
    repeat.metadata.id = 30003;
    let repeat = Datagram::decode(&repeat.to_vec().unwrap()).unwrap();
    let warm = forwarder
        .resolve(
            &repeat,
            client_ip,
            namespace(1),
            Instant::now() + Duration::from_secs(1),
        )
        .await
        .unwrap();
    assert_eq!(warm.id(), 30003);
    let warm_ecs = warm.ecs_option().unwrap().unwrap();
    assert_eq!((warm_ecs.source_prefix, warm_ecs.scope_prefix), (25, 32));
    assert_eq!(
        Message::from_vec(&warm.encode_public().unwrap())
            .unwrap()
            .answers[0]
            .data,
        RData::A(A(Ipv4Addr::new(192, 0, 2, 24)))
    );
    assert!(
        timeout(Duration::from_millis(50), requests.recv())
            .await
            .is_err()
    );
    worker.abort();
}

#[tokio::test]
async fn s05_ecs_001_live_narrow_scope_wins_then_survives_broad_expiry_on_wire() {
    let frozen: Value = serde_json::from_str(include_str!(
        "../../../evidence/s05/resolver-ecs-inputs.json"
    ))
    .unwrap();
    let original: Value = serde_json::from_str(include_str!(
        "../../../evidence/s05/resolver-ecs-reference.json"
    ))
    .unwrap();
    assert_eq!(frozen["scenarios"][1]["id"], "ipv4-narrow-then-broad");
    assert_eq!(original["rows"][1]["selected_address"], "192.0.2.16");
    assert_eq!(original["comparisons"][1]["rfc_address"], "192.0.2.24");
    let name = frozen["name"].as_str().unwrap();
    let narrow: IpAddr = "198.51.100.0".parse().unwrap();
    let outside: IpAddr = "198.51.101.0".parse().unwrap();
    let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let peer_addr = peer.local_addr().unwrap();
    let (observed, mut requests) = mpsc::channel(4);
    let worker = tokio::spawn(async move {
        let mut buffer = [0; 4096];
        loop {
            let (size, source) = peer.recv_from(&mut buffer).await.unwrap();
            let query = Message::from_vec(&buffer[..size]).unwrap();
            let edns = query.edns.as_ref().unwrap();
            let Some(EdnsOption::Subnet(subnet)) = edns.options().get(EdnsCode::Subnet) else {
                panic!("expected ECS at controlled peer")
            };
            observed
                .send((subnet.addr(), subnet.source_prefix()))
                .await
                .unwrap();
            let (answer, ttl, scope) = if subnet.addr() == narrow {
                (Ipv4Addr::new(192, 0, 2, 24), 120, 24)
            } else if subnet.addr() == outside {
                (Ipv4Addr::new(192, 0, 2, 16), 1, 16)
            } else {
                panic!("unexpected ECS address")
            };
            let mut reply = Message::new(
                query.metadata.id,
                MessageType::Response,
                query.metadata.op_code,
            );
            reply.queries.clone_from(&query.queries);
            reply.add_answer(Record::from_rdata(
                query.queries[0].name.clone(),
                ttl,
                RData::A(A(answer)),
            ));
            let mut reply_edns = edns.clone();
            reply_edns.options_mut().remove(EdnsCode::Subnet);
            reply_edns
                .options_mut()
                .insert(EdnsOption::Subnet(ClientSubnet::new(
                    subnet.addr(),
                    subnet.source_prefix(),
                    scope,
                )));
            reply.edns = Some(reply_edns);
            peer.send_to(&reply.to_vec().unwrap(), source)
                .await
                .unwrap();
        }
    });
    let forwarder = UdpForwarder::new(peer_addr, OutboundSources::default(), limits()).unwrap();
    let client_ip: IpAddr = "127.0.0.31".parse().unwrap();
    for (id, ecs, expected_a, expected_scope) in [
        (31000, narrow, Ipv4Addr::new(192, 0, 2, 24), 24),
        (31001, outside, Ipv4Addr::new(192, 0, 2, 16), 16),
    ] {
        let query = ecs_a_query(id, name, ecs, 24);
        let reply = forwarder
            .resolve(
                &query,
                client_ip,
                namespace(1),
                Instant::now() + Duration::from_secs(2),
            )
            .await
            .unwrap();
        assert!(reply.is_answer_to(&query));
        assert_eq!(answer_a(&reply).0, expected_a);
        assert_eq!(
            reply.ecs_option().unwrap().unwrap().scope_prefix,
            expected_scope
        );
        assert_eq!(
            timeout(Duration::from_secs(1), requests.recv())
                .await
                .unwrap(),
            Some((ecs, 24))
        );
    }
    assert_eq!(forwarder.cache_entries().await, 2);

    for (id, after_expiry) in [(31002, false), (31003, true)] {
        if after_expiry {
            tokio::time::sleep(Duration::from_millis(1100)).await;
        }
        let query = ecs_a_query(id, name, narrow, 24);
        let reply = forwarder
            .resolve(
                &query,
                client_ip,
                namespace(1),
                Instant::now() + Duration::from_secs(2),
            )
            .await
            .unwrap();
        assert_eq!(reply.id(), id);
        assert_eq!(answer_a(&reply).0, Ipv4Addr::new(192, 0, 2, 24));
        assert_eq!(reply.ecs_option().unwrap().unwrap().scope_prefix, 24);
        assert!(
            timeout(Duration::from_millis(50), requests.recv())
                .await
                .is_err()
        );
    }
    let expired_broad = ecs_a_query(31004, name, outside, 24);
    let refreshed = forwarder
        .resolve(
            &expired_broad,
            client_ip,
            namespace(1),
            Instant::now() + Duration::from_secs(2),
        )
        .await
        .unwrap();
    assert_eq!(answer_a(&refreshed), (Ipv4Addr::new(192, 0, 2, 16), 1));
    assert_eq!(
        timeout(Duration::from_secs(1), requests.recv())
            .await
            .unwrap(),
        Some((outside, 24))
    );
    worker.abort();
}

#[tokio::test]
async fn mismatched_upstream_ecs_is_rejected_without_cache_admission() {
    let reference: Value = serde_json::from_str(include_str!(
        "../../../evidence/s05/resolver-ecs-special-wire-reference.json"
    ))
    .unwrap();
    let row = &reference["rows"][0];
    let response_wire = decode_hex(row["response_hex"].as_str().unwrap());
    let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let peer_addr = peer.local_addr().unwrap();
    let worker = tokio::spawn(async move {
        let mut buffer = [0; 4096];
        let (_, source) = peer.recv_from(&mut buffer).await.unwrap();
        let mut response = Message::from_vec(&response_wire).unwrap();
        response
            .edns
            .as_mut()
            .unwrap()
            .options_mut()
            .remove(EdnsCode::Subnet);
        response
            .edns
            .as_mut()
            .unwrap()
            .options_mut()
            .insert(EdnsOption::Subnet(ClientSubnet::new(
                "198.51.101.0".parse().unwrap(),
                24,
                32,
            )));
        peer.send_to(&response.to_vec().unwrap(), source)
            .await
            .unwrap();
    });
    let forwarder = UdpForwarder::new(peer_addr, OutboundSources::default(), limits()).unwrap();
    let query = Datagram::decode(&decode_hex(row["query_hex"].as_str().unwrap())).unwrap();
    let error = forwarder
        .resolve(
            &query,
            "127.0.0.31".parse().unwrap(),
            namespace(1),
            Instant::now() + Duration::from_secs(1),
        )
        .await
        .unwrap_err();
    assert!(matches!(error, ResolveError::InvalidResponse));
    assert_eq!(forwarder.cache_entries().await, 0);
    worker.await.unwrap();
}

#[tokio::test]
async fn s05_ecs_001_dispatcher_encodes_cold_and_warm_scope_from_peer_provenance() {
    let reference: Value = serde_json::from_str(include_str!(
        "../../../evidence/s05/resolver-ecs-special-wire-reference.json"
    ))
    .unwrap();
    let row = &reference["rows"][0];
    let query_wire = decode_hex(row["query_hex"].as_str().unwrap());
    let mut response =
        Message::from_vec(&decode_hex(row["response_hex"].as_str().unwrap())).unwrap();
    let response_edns = response.edns.as_mut().unwrap();
    assert!(response_edns.options().get(EdnsCode::Subnet).is_some());
    response_edns.options_mut().remove(EdnsCode::Subnet);
    response_edns
        .options_mut()
        .insert(EdnsOption::Subnet(ClientSubnet::new(
            "198.51.100.0".parse().unwrap(),
            24,
            32,
        )));
    let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let peer_addr = peer.local_addr().unwrap();
    let (observed, mut requests) = mpsc::channel(8);
    let worker = tokio::spawn(async move {
        let mut buffer = [0; 4096];
        loop {
            let (size, source) = peer.recv_from(&mut buffer).await.unwrap();
            let query = Message::from_vec(&buffer[..size]).unwrap();
            observed.send(query.metadata.id).await.unwrap();
            let mut answer = response.clone();
            answer.metadata.id = query.metadata.id;
            peer.send_to(&answer.to_vec().unwrap(), source)
                .await
                .unwrap();
        }
    });
    let forwarder =
        Arc::new(UdpForwarder::new(peer_addr, OutboundSources::default(), limits()).unwrap());
    let dispatcher = Dispatcher::new(
        NoAuthority,
        ResolverAdapter(Arc::clone(&forwarder)),
        |_| true,
        1232,
    )
    .unwrap();
    let ingress = Ingress {
        peer: "127.0.0.31:53000".parse().unwrap(),
        proxy_peer: None,
        listener: "127.0.0.1:53001".parse().unwrap(),
        transport: Transport::Udp,
        deadline: Instant::now() + Duration::from_secs(1),
    };
    let first = dispatcher
        .dispatch(ClientRequest::new(ingress, query_wire.clone()))
        .await
        .unwrap();
    let first = Datagram::decode(&first).unwrap();
    assert_eq!(first.ecs_option().unwrap().unwrap().scope_prefix, 32);
    assert_eq!(
        timeout(Duration::from_secs(1), requests.recv())
            .await
            .unwrap(),
        Some(28400)
    );
    let mut repeat = Message::from_vec(&query_wire).unwrap();
    repeat.metadata.id = 30001;
    let second = dispatcher
        .dispatch(ClientRequest::new(ingress, repeat.to_vec().unwrap()))
        .await
        .unwrap();
    let second = Datagram::decode(&second).unwrap();
    assert_eq!(second.id(), 30001);
    assert_eq!(second.ecs_option().unwrap().unwrap().scope_prefix, 32);
    assert!(
        timeout(Duration::from_millis(50), requests.recv())
            .await
            .is_err()
    );
    assert_eq!(forwarder.cache_entries().await, 1);
    worker.abort();
}

#[tokio::test]
async fn s05_ecs_001_joint_reference_retains_two_private_cache_entries() {
    let inputs: Value = serde_json::from_str(include_str!(
        "../../../evidence/s05/resolver-ecs-joint-inputs.json"
    ))
    .unwrap();
    let reference: Value = serde_json::from_str(include_str!(
        "../../../evidence/s05/resolver-ecs-joint-reference.json"
    ))
    .unwrap();
    let answers: [Ipv4Addr; 2] = inputs["answers"]
        .as_array()
        .unwrap()
        .iter()
        .map(|value| value.as_str().unwrap().parse().unwrap())
        .collect::<Vec<_>>()
        .try_into()
        .unwrap();
    for (trial, original) in inputs["trials"]
        .as_array()
        .unwrap()
        .iter()
        .zip(reference["trials"].as_array().unwrap())
    {
        assert_eq!(trial["id"], original["trial"]);
        assert_eq!(trial["order"], original["order"]);
        assert_eq!(original["cache_by_view"], inputs["answers"]);
        assert_eq!(original["entries"].as_array().unwrap().len(), 2);
        let order: Vec<usize> = trial["order"]
            .as_array()
            .unwrap()
            .iter()
            .map(|value| value.as_u64().unwrap() as usize)
            .collect();
        let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let peer_addr = peer.local_addr().unwrap();
        let (observed, mut requests) = mpsc::channel(8);
        let peer_order = order.clone();
        let name = Name::from_ascii(format!("{}.", inputs["name"].as_str().unwrap())).unwrap();
        let worker = tokio::spawn(async move {
            let mut buffer = [0; 4096];
            let mut received = 0;
            loop {
                let (size, source) = peer.recv_from(&mut buffer).await.unwrap();
                let query = Message::from_vec(&buffer[..size]).unwrap();
                assert_eq!(query.queries[0].name, name);
                let view = peer_order.get(received).copied();
                received += 1;
                let Some(EdnsOption::Subnet(subnet)) =
                    query.edns.as_ref().unwrap().options().get(EdnsCode::Subnet)
                else {
                    panic!("selected peer lost public ECS")
                };
                assert_eq!(subnet.addr(), "198.51.100.0".parse::<IpAddr>().unwrap());
                assert_eq!((subnet.source_prefix(), subnet.scope_prefix()), (24, 0));
                observed.send(view).await.unwrap();
                let mut answer = Message::new(
                    query.metadata.id,
                    MessageType::Response,
                    query.metadata.op_code,
                );
                answer.queries.clone_from(&query.queries);
                answer.metadata.recursion_desired = query.metadata.recursion_desired;
                answer.add_answer(Record::from_rdata(
                    query.queries[0].name.clone(),
                    60,
                    RData::A(A(answers[view.unwrap_or(0)])),
                ));
                let mut edns = query.edns.unwrap();
                edns.options_mut().remove(EdnsCode::Subnet);
                answer.edns = Some(edns);
                peer.send_to(&answer.to_vec().unwrap(), source)
                    .await
                    .unwrap();
            }
        });
        let forwarder = UdpForwarder::new(peer_addr, OutboundSources::default(), limits()).unwrap();
        for phase in ["cold", "warm"] {
            for (position, &view) in order.iter().enumerate() {
                let row = &original[phase][position];
                assert_eq!(row["view"].as_u64(), Some(view as u64));
                assert_eq!(
                    row["peer_requests"].as_u64(),
                    Some(if phase == "cold" { 1 } else { 0 })
                );
                assert_eq!(
                    row["ecs_scope"].as_u64(),
                    Some(if phase == "cold" { 0 } else { 32 })
                );
                let request =
                    Datagram::decode(&decode_hex(row["query_hex"].as_str().unwrap())).unwrap();
                let client_ip: IpAddr = inputs["clients"][view].as_str().unwrap().parse().unwrap();
                let reply = forwarder
                    .resolve(
                        &request,
                        client_ip,
                        namespace(view as u64 + 1),
                        Instant::now() + Duration::from_secs(1),
                    )
                    .await
                    .unwrap();
                assert!(reply.is_answer_to(&request));
                let (address, ttl) = answer_a(&reply);
                assert_eq!(
                    address,
                    row["address"]
                        .as_str()
                        .unwrap()
                        .parse::<Ipv4Addr>()
                        .unwrap()
                );
                if phase == "cold" {
                    assert_eq!(ttl, row["ttl"].as_u64().unwrap() as u32);
                    assert_eq!(
                        timeout(Duration::from_secs(1), requests.recv())
                            .await
                            .unwrap(),
                        Some(Some(view))
                    );
                } else {
                    assert!((1..=row["ttl"].as_u64().unwrap() as u32).contains(&ttl));
                }
                let ecs = reply.ecs_option().unwrap().unwrap();
                assert_eq!(ecs.address, "198.51.100.0".parse::<IpAddr>().unwrap());
                assert_eq!((ecs.source_prefix, ecs.scope_prefix), (24, 0));
                assert_eq!(
                    forwarder.cache_entries().await,
                    if phase == "cold" { position + 1 } else { 2 }
                );
            }
        }
        assert_eq!(forwarder.cache_entries().await, 2);
        assert!(
            timeout(Duration::from_millis(50), requests.recv())
                .await
                .is_err()
        );
        worker.abort();
    }
}

#[tokio::test]
async fn s05_ecs_001_global_scope_temporarily_precedes_zero_source_entry_on_wire() {
    let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let peer_addr = peer.local_addr().unwrap();
    let (observed, mut requests) = mpsc::channel(4);
    let worker = tokio::spawn(async move {
        let mut buffer = [0; 4096];
        loop {
            let (size, source) = peer.recv_from(&mut buffer).await.unwrap();
            let query = Message::from_vec(&buffer[..size]).unwrap();
            let edns = query.edns.as_ref().unwrap();
            let Some(EdnsOption::Subnet(subnet)) = edns.options().get(EdnsCode::Subnet) else {
                panic!("expected ECS at controlled peer")
            };
            let source_prefix = subnet.source_prefix();
            let (expected_address, answer, scope, ttl) = match source_prefix {
                0 => ("0.0.0.0", Ipv4Addr::new(192, 0, 2, 10), 32, 30),
                24 => ("198.51.100.0", Ipv4Addr::new(192, 0, 2, 20), 0, 1),
                _ => panic!("unexpected ECS source {source_prefix}"),
            };
            assert_eq!(subnet.addr(), expected_address.parse::<IpAddr>().unwrap());
            observed.send(source_prefix).await.unwrap();
            let mut reply = Message::new(
                query.metadata.id,
                MessageType::Response,
                query.metadata.op_code,
            );
            reply.queries.clone_from(&query.queries);
            reply.metadata.recursion_desired = query.metadata.recursion_desired;
            reply.add_answer(Record::from_rdata(
                query.queries[0].name.clone(),
                ttl,
                RData::A(A(answer)),
            ));
            let mut response_edns = edns.clone();
            response_edns.options_mut().remove(EdnsCode::Subnet);
            response_edns
                .options_mut()
                .insert(EdnsOption::Subnet(ClientSubnet::new(
                    subnet.addr(),
                    source_prefix,
                    scope,
                )));
            reply.edns = Some(response_edns);
            peer.send_to(&reply.to_vec().unwrap(), source)
                .await
                .unwrap();
        }
    });
    let forwarder = UdpForwarder::new(peer_addr, OutboundSources::default(), limits()).unwrap();
    let client_ip: IpAddr = "127.0.0.31".parse().unwrap();
    let name = "zero-scope-coexist.lab.example.com.";
    let zero = ecs_a_query(32000, name, "0.0.0.0".parse().unwrap(), 0);
    let ordinary = ecs_a_query(32001, name, "198.51.100.0".parse().unwrap(), 24);

    for (query, expected_source, expected_answer, expected_scope, expected_ttl) in [
        (&zero, 0, Ipv4Addr::new(192, 0, 2, 10), 32, 30),
        (&ordinary, 24, Ipv4Addr::new(192, 0, 2, 20), 0, 1),
    ] {
        let reply = forwarder
            .resolve(
                query,
                client_ip,
                namespace(1),
                Instant::now() + Duration::from_secs(2),
            )
            .await
            .unwrap();
        assert!(reply.is_answer_to(query));
        assert_eq!(answer_a(&reply), (expected_answer, expected_ttl));
        assert_eq!(
            reply.ecs_option().unwrap().unwrap().scope_prefix,
            expected_scope
        );
        assert_eq!(
            timeout(Duration::from_secs(1), requests.recv())
                .await
                .unwrap(),
            Some(expected_source)
        );
    }
    assert_eq!(forwarder.cache_entries().await, 2);

    let zero_warm = ecs_a_query(32002, name, "0.0.0.0".parse().unwrap(), 0);
    let global_hit = forwarder
        .resolve(
            &zero_warm,
            client_ip,
            namespace(1),
            Instant::now() + Duration::from_secs(2),
        )
        .await
        .unwrap();
    assert_eq!(answer_a(&global_hit).0, Ipv4Addr::new(192, 0, 2, 20));
    assert_eq!(global_hit.ecs_option().unwrap().unwrap().scope_prefix, 0);
    assert!(
        timeout(Duration::from_millis(50), requests.recv())
            .await
            .is_err()
    );

    tokio::time::sleep(Duration::from_millis(1100)).await;
    let zero_after_expiry = ecs_a_query(32003, name, "0.0.0.0".parse().unwrap(), 0);
    let special_hit = forwarder
        .resolve(
            &zero_after_expiry,
            client_ip,
            namespace(1),
            Instant::now() + Duration::from_secs(2),
        )
        .await
        .unwrap();
    assert_eq!(answer_a(&special_hit).0, Ipv4Addr::new(192, 0, 2, 10));
    assert_eq!(special_hit.ecs_option().unwrap().unwrap().scope_prefix, 32);
    assert!(
        timeout(Duration::from_millis(50), requests.recv())
            .await
            .is_err()
    );

    let ordinary_after_expiry = ecs_a_query(32004, name, "198.51.100.0".parse().unwrap(), 24);
    let refreshed_global = forwarder
        .resolve(
            &ordinary_after_expiry,
            client_ip,
            namespace(1),
            Instant::now() + Duration::from_secs(2),
        )
        .await
        .unwrap();
    assert_eq!(answer_a(&refreshed_global).0, Ipv4Addr::new(192, 0, 2, 20));
    assert_eq!(
        refreshed_global.ecs_option().unwrap().unwrap().scope_prefix,
        0
    );
    assert_eq!(
        timeout(Duration::from_secs(1), requests.recv())
            .await
            .unwrap(),
        Some(24)
    );
    worker.abort();
}

#[tokio::test]
async fn expired_caller_budget_sends_zero_upstream_packets_after_positive_control() {
    let reference: Value = serde_json::from_str(include_str!(
        "../../../evidence/s05/resolver-ecs-special-wire-reference.json"
    ))
    .unwrap();
    let query = Datagram::decode(&decode_hex(
        reference["rows"][0]["query_hex"].as_str().unwrap(),
    ))
    .unwrap();
    let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let peer_addr = peer.local_addr().unwrap();
    let marker = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    marker.send_to(b"observer-ready", peer_addr).await.unwrap();
    let mut buffer = [0; 4096];
    let (size, _) = timeout(Duration::from_secs(1), peer.recv_from(&mut buffer))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&buffer[..size], b"observer-ready");
    let forwarder = UdpForwarder::new(peer_addr, OutboundSources::default(), limits()).unwrap();
    let error = forwarder
        .resolve(
            &query,
            "127.0.0.31".parse().unwrap(),
            namespace(1),
            Instant::now() - Duration::from_millis(1),
        )
        .await
        .unwrap_err();
    assert!(matches!(error, ResolveError::TimedOut));
    assert!(
        timeout(Duration::from_millis(50), peer.recv_from(&mut buffer))
            .await
            .is_err()
    );
    assert_eq!(forwarder.cache_entries().await, 0);
}

#[tokio::test]
async fn s05_ecs_001_refused_ecs_retries_once_without_client_subnet() {
    let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let forwarder = UdpForwarder::new(
        peer.local_addr().unwrap(),
        OutboundSources::default(),
        limits(),
    )
    .unwrap();
    let query = ecs_a_query(
        500,
        "refused-ecs.example.",
        "198.51.100.0".parse().unwrap(),
        24,
    );
    let worker = tokio::spawn(async move {
        let mut buffer = [0; 4096];
        for expected_ecs in [true, false] {
            let (size, source) = timeout(Duration::from_secs(1), peer.recv_from(&mut buffer))
                .await
                .unwrap()
                .unwrap();
            let received = Message::from_vec(&buffer[..size]).unwrap();
            assert_eq!(
                received
                    .edns
                    .as_ref()
                    .and_then(|edns| edns.options().get(EdnsCode::Subnet))
                    .is_some(),
                expected_ecs
            );
            let mut answer = Message::new(
                received.metadata.id,
                MessageType::Response,
                received.metadata.op_code,
            );
            answer.queries.clone_from(&received.queries);
            answer.metadata.recursion_desired = received.metadata.recursion_desired;
            answer.edns = received.edns.clone();
            if expected_ecs {
                answer.metadata.response_code = ResponseCode::Refused;
                answer
                    .edns
                    .as_mut()
                    .unwrap()
                    .options_mut()
                    .remove(EdnsCode::Subnet);
            } else {
                answer.add_answer(Record::from_rdata(
                    received.queries[0].name.clone(),
                    60,
                    RData::A(A(Ipv4Addr::new(192, 0, 2, 55))),
                ));
            }
            peer.send_to(&answer.to_vec().unwrap(), source)
                .await
                .unwrap();
        }
        assert!(
            timeout(Duration::from_millis(50), peer.recv_from(&mut buffer))
                .await
                .is_err()
        );
    });
    let client_ip = "127.0.0.31".parse().unwrap();
    let cold = forwarder
        .resolve(
            &query,
            client_ip,
            namespace(1),
            Instant::now() + Duration::from_secs(2),
        )
        .await
        .unwrap();
    assert_eq!(answer_a(&cold).0, Ipv4Addr::new(192, 0, 2, 55));
    assert_eq!(cold.ecs_option().unwrap().unwrap().scope_prefix, 0);
    let warm = ecs_a_query(
        501,
        "refused-ecs.example.",
        "198.51.100.0".parse().unwrap(),
        24,
    );
    let cached = forwarder
        .resolve(
            &warm,
            client_ip,
            namespace(1),
            Instant::now() + Duration::from_secs(1),
        )
        .await
        .unwrap();
    assert_eq!(answer_a(&cached).0, Ipv4Addr::new(192, 0, 2, 55));
    assert_eq!(cached.ecs_option().unwrap().unwrap().scope_prefix, 0);
    worker.await.unwrap();
}

#[tokio::test]
async fn s05_ecs_001_mismatched_refusal_cannot_trigger_plain_retry() {
    let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let forwarder = UdpForwarder::new(
        peer.local_addr().unwrap(),
        OutboundSources::default(),
        limits(),
    )
    .unwrap();
    let query = ecs_a_query(
        600,
        "bad-ecs-refusal.example.",
        "198.51.100.0".parse().unwrap(),
        24,
    );
    let worker = tokio::spawn(async move {
        let mut buffer = [0; 4096];
        let (size, source) = timeout(Duration::from_secs(1), peer.recv_from(&mut buffer))
            .await
            .unwrap()
            .unwrap();
        let received = Message::from_vec(&buffer[..size]).unwrap();
        assert!(
            received
                .edns
                .as_ref()
                .unwrap()
                .options()
                .get(EdnsCode::Subnet)
                .is_some()
        );
        let mut refused = Message::new(
            received.metadata.id,
            MessageType::Response,
            received.metadata.op_code,
        );
        refused.queries.clone_from(&received.queries);
        refused.metadata.response_code = ResponseCode::Refused;
        refused.edns = received.edns;
        refused
            .edns
            .as_mut()
            .unwrap()
            .options_mut()
            .remove(EdnsCode::Subnet);
        refused
            .edns
            .as_mut()
            .unwrap()
            .options_mut()
            .insert(EdnsOption::Subnet(ClientSubnet::new(
                "198.51.101.0".parse().unwrap(),
                24,
                0,
            )));
        peer.send_to(&refused.to_vec().unwrap(), source)
            .await
            .unwrap();
        assert!(
            timeout(Duration::from_millis(50), peer.recv_from(&mut buffer))
                .await
                .is_err()
        );
    });
    let error = forwarder
        .resolve(
            &query,
            "127.0.0.31".parse().unwrap(),
            namespace(1),
            Instant::now() + Duration::from_secs(1),
        )
        .await
        .unwrap_err();
    assert!(matches!(error, ResolveError::InvalidResponse));
    assert_eq!(forwarder.cache_entries().await, 0);
    worker.await.unwrap();
}
