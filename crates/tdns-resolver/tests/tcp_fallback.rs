use std::net::{IpAddr, Ipv4Addr};
use std::num::NonZeroUsize;
use std::sync::Arc;
use std::time::Duration;

use hickory_proto::op::{Message, MessageType};
use hickory_proto::rr::rdata::A;
use hickory_proto::rr::rdata::opt::{ClientSubnet, EdnsCode, EdnsOption};
use hickory_proto::rr::{RData, Record};
use serde_json::Value;
use tdns_cache::{CacheLimits, Namespace};
use tdns_resolver::{ForwarderLimits, ResolveError, UdpForwarder};
use tdns_transport::OutboundSources;
use tdns_wire::datagram::Datagram;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};
use tokio::time::{Instant, timeout};

async fn local_udp_tcp_pair() -> (UdpSocket, TcpListener) {
    loop {
        // Reserve TCP first, then retry if an unrelated UDP bind won the same
        // ephemeral port between the two protocol-specific reservations.
        let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
        match UdpSocket::bind(tcp.local_addr().unwrap()).await {
            Ok(udp) => return (udp, tcp),
            Err(error) if error.kind() == std::io::ErrorKind::AddrInUse => drop(tcp),
            Err(error) => panic!("failed to bind local UDP fallback peer: {error}"),
        }
    }
}

fn decode_hex(value: &str) -> Vec<u8> {
    (0..value.len())
        .step_by(2)
        .map(|index| u8::from_str_radix(&value[index..index + 2], 16).unwrap())
        .collect()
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

#[tokio::test]
async fn incomplete_tc_with_wrong_id_cannot_start_tcp_retry() {
    let reference: Value = serde_json::from_str(include_str!(
        "../../../evidence/s05/resolver-ecs-special-wire-reference.json"
    ))
    .unwrap();
    let request = Datagram::decode(&decode_hex(
        reference["rows"][0]["query_hex"].as_str().unwrap(),
    ))
    .unwrap();
    let (udp, tcp) = local_udp_tcp_pair().await;
    let peer = udp.local_addr().unwrap();
    let forwarder = UdpForwarder::new(peer, OutboundSources::default(), limits()).unwrap();
    let lookup = tokio::spawn(async move {
        forwarder
            .resolve(
                &request,
                "127.0.0.31".parse().unwrap(),
                namespace(),
                Instant::now() + Duration::from_secs(2),
            )
            .await
    });
    let mut buffer = [0; 4096];
    let (size, source) = timeout(Duration::from_secs(1), udp.recv_from(&mut buffer))
        .await
        .unwrap()
        .unwrap();
    let upstream = Message::from_vec(&buffer[..size]).unwrap();
    let mut answer = Message::new(
        upstream.metadata.id,
        MessageType::Response,
        upstream.metadata.op_code,
    );
    answer.queries.clone_from(&upstream.queries);
    let mut wrong_id_tc = answer.clone();
    wrong_id_tc.metadata.id = upstream.metadata.id.wrapping_add(1);
    wrong_id_tc.metadata.truncation = true;
    let mut incomplete = wrong_id_tc.to_vec().unwrap();
    incomplete[6..8].copy_from_slice(&1_u16.to_be_bytes());
    udp.send_to(&incomplete, source).await.unwrap();
    assert!(
        timeout(Duration::from_millis(50), tcp.accept())
            .await
            .is_err()
    );
    answer.add_answer(Record::from_rdata(
        upstream.queries[0].name.clone(),
        60,
        RData::A(A(Ipv4Addr::new(192, 0, 2, 42))),
    ));
    udp.send_to(&answer.to_vec().unwrap(), source)
        .await
        .unwrap();
    assert!(!lookup.await.unwrap().unwrap().is_truncated());
}

#[tokio::test]
async fn incomplete_correlated_tc_reply_still_retries_over_tcp() {
    let reference: Value = serde_json::from_str(include_str!(
        "../../../evidence/s05/resolver-ecs-special-wire-reference.json"
    ))
    .unwrap();
    let request = Datagram::decode(&decode_hex(
        reference["rows"][0]["query_hex"].as_str().unwrap(),
    ))
    .unwrap();
    let (udp, tcp) = local_udp_tcp_pair().await;
    let peer = udp.local_addr().unwrap();
    let forwarder =
        Arc::new(UdpForwarder::new(peer, OutboundSources::default(), limits()).unwrap());
    let resources = forwarder.resource_monitor();
    let worker = Arc::clone(&forwarder);
    let lookup = tokio::spawn(async move {
        worker
            .resolve(
                &request,
                "127.0.0.31".parse().unwrap(),
                namespace(),
                Instant::now() + Duration::from_secs(2),
            )
            .await
    });
    let mut buffer = [0; 4096];
    let (size, source) = timeout(Duration::from_secs(1), udp.recv_from(&mut buffer))
        .await
        .unwrap()
        .unwrap();
    let upstream_wire = buffer[..size].to_vec();
    let upstream = Message::from_vec(&upstream_wire).unwrap();
    let mut truncated = Message::new(
        upstream.metadata.id,
        MessageType::Response,
        upstream.metadata.op_code,
    );
    truncated.queries.clone_from(&upstream.queries);
    truncated.metadata.truncation = true;
    let mut incomplete = truncated.to_vec().unwrap();
    incomplete[6..8].copy_from_slice(&1_u16.to_be_bytes());
    assert!(Datagram::decode(&incomplete).is_err());
    udp.send_to(&incomplete, source).await.unwrap();

    let (mut stream, _) = timeout(Duration::from_secs(1), tcp.accept())
        .await
        .unwrap()
        .unwrap();
    let mut prefix = [0; 2];
    stream.read_exact(&mut prefix).await.unwrap();
    let mut tcp_query = vec![0; usize::from(u16::from_be_bytes(prefix))];
    stream.read_exact(&mut tcp_query).await.unwrap();
    assert_eq!(tcp_query, upstream_wire);
    assert_eq!(
        resources.snapshot().explicit_peer_sockets,
        tdns_resolver::NativeSocketSnapshot {
            udp_sockets: 0,
            tcp_streams: 1,
            tcp_connecting: 0,
        }
    );
    let mut answer = truncated;
    answer.metadata.truncation = false;
    answer.add_answer(Record::from_rdata(
        upstream.queries[0].name.clone(),
        60,
        RData::A(A(Ipv4Addr::new(192, 0, 2, 42))),
    ));
    let answer_wire = answer.to_vec().unwrap();
    stream
        .write_all(&u16::try_from(answer_wire.len()).unwrap().to_be_bytes())
        .await
        .unwrap();
    stream.write_all(&answer_wire).await.unwrap();

    let response = lookup.await.unwrap().unwrap();
    assert!(!response.is_truncated());
    assert_eq!(forwarder.cache_entries().await, 1);
    assert_eq!(
        resources.snapshot().explicit_peer_sockets,
        Default::default()
    );
}

#[tokio::test]
async fn truncated_udp_answer_fetches_complete_tcp_answer_before_caching() {
    let reference: Value = serde_json::from_str(include_str!(
        "../../../evidence/s05/resolver-ecs-special-wire-reference.json"
    ))
    .unwrap();
    let wire = decode_hex(reference["rows"][0]["query_hex"].as_str().unwrap());
    let request = Datagram::decode(&wire).unwrap();
    let (udp, tcp) = local_udp_tcp_pair().await;
    let peer = udp.local_addr().unwrap();
    let forwarder =
        Arc::new(UdpForwarder::new(peer, OutboundSources::default(), limits()).unwrap());
    let client_ip: IpAddr = "127.0.0.31".parse().unwrap();
    let active = Arc::clone(&forwarder);
    let query = request.clone();
    let cold = tokio::spawn(async move {
        active
            .resolve(
                &query,
                client_ip,
                namespace(),
                Instant::now() + Duration::from_secs(2),
            )
            .await
    });

    let mut buffer = [0; 4096];
    let (size, source) = timeout(Duration::from_secs(1), udp.recv_from(&mut buffer))
        .await
        .unwrap()
        .unwrap();
    let upstream_wire = buffer[..size].to_vec();
    let upstream = Message::from_vec(&upstream_wire).unwrap();
    assert_eq!(upstream.metadata.id, request.id());
    let mut truncated = Message::new(
        upstream.metadata.id,
        MessageType::Response,
        upstream.metadata.op_code,
    );
    truncated.queries.clone_from(&upstream.queries);
    truncated.metadata.truncation = true;
    udp.send_to(&truncated.to_vec().unwrap(), source)
        .await
        .unwrap();

    let (mut stream, _) = timeout(Duration::from_secs(1), tcp.accept())
        .await
        .unwrap()
        .unwrap();
    let mut prefix = [0; 2];
    stream.read_exact(&mut prefix).await.unwrap();
    let mut tcp_query = vec![0; usize::from(u16::from_be_bytes(prefix))];
    stream.read_exact(&mut tcp_query).await.unwrap();
    assert_eq!(tcp_query, upstream_wire);
    let mut answer = Message::new(
        upstream.metadata.id,
        MessageType::Response,
        upstream.metadata.op_code,
    );
    answer.queries.clone_from(&upstream.queries);
    answer.add_answer(Record::from_rdata(
        upstream.queries[0].name.clone(),
        60,
        RData::A(A(Ipv4Addr::new(192, 0, 2, 42))),
    ));
    let mut edns = upstream.edns.as_ref().unwrap().clone();
    let Some(EdnsOption::Subnet(subnet)) = edns.options().get(EdnsCode::Subnet) else {
        panic!("expected ECS in upstream query")
    };
    let subnet = *subnet;
    edns.options_mut().remove(EdnsCode::Subnet);
    edns.options_mut()
        .insert(EdnsOption::Subnet(ClientSubnet::new(
            subnet.addr(),
            subnet.source_prefix(),
            32,
        )));
    answer.edns = Some(edns);
    let answer_wire = answer.to_vec().unwrap();
    stream
        .write_all(&u16::try_from(answer_wire.len()).unwrap().to_be_bytes())
        .await
        .unwrap();
    stream.write_all(&answer_wire).await.unwrap();

    let cold = cold.await.unwrap().unwrap();
    assert!(cold.is_answer_to(&request));
    assert!(!cold.is_truncated());
    assert_eq!(cold.ecs_option().unwrap().unwrap().scope_prefix, 32);
    assert_eq!(
        Message::from_vec(&cold.encode_public().unwrap())
            .unwrap()
            .answers[0]
            .data,
        RData::A(A(Ipv4Addr::new(192, 0, 2, 42)))
    );
    assert_eq!(forwarder.cache_entries().await, 1);

    let mut repeat = Message::from_vec(&wire).unwrap();
    repeat.metadata.id = 32010;
    let repeat = Datagram::decode(&repeat.to_vec().unwrap()).unwrap();
    let warm = forwarder
        .resolve(
            &repeat,
            client_ip,
            namespace(),
            Instant::now() + Duration::from_secs(1),
        )
        .await
        .unwrap();
    assert_eq!(warm.id(), 32010);
    assert!(!warm.is_truncated());
    assert_eq!(warm.ecs_option().unwrap().unwrap().scope_prefix, 32);
    assert_eq!(
        Message::from_vec(&warm.encode_public().unwrap())
            .unwrap()
            .answers[0]
            .data,
        RData::A(A(Ipv4Addr::new(192, 0, 2, 42)))
    );
    assert!(
        timeout(Duration::from_millis(50), udp.recv_from(&mut buffer))
            .await
            .is_err()
    );
    assert!(
        timeout(Duration::from_millis(50), tcp.accept())
            .await
            .is_err()
    );
}

#[tokio::test]
async fn malformed_tcp_fallback_cannot_be_returned_or_cached() {
    let reference: Value = serde_json::from_str(include_str!(
        "../../../evidence/s05/resolver-ecs-special-wire-reference.json"
    ))
    .unwrap();
    let wire = decode_hex(reference["rows"][0]["query_hex"].as_str().unwrap());
    let request = Datagram::decode(&wire).unwrap();
    for mode in ["wrong-id", "still-truncated", "short-frame"] {
        let (udp, tcp) = local_udp_tcp_pair().await;
        let peer = udp.local_addr().unwrap();
        let forwarder =
            Arc::new(UdpForwarder::new(peer, OutboundSources::default(), limits()).unwrap());
        let active = Arc::clone(&forwarder);
        let query = request.clone();
        let lookup = tokio::spawn(async move {
            active
                .resolve(
                    &query,
                    "127.0.0.31".parse().unwrap(),
                    namespace(),
                    Instant::now() + Duration::from_secs(2),
                )
                .await
        });
        let mut buffer = [0; 4096];
        let (size, source) = timeout(Duration::from_secs(1), udp.recv_from(&mut buffer))
            .await
            .unwrap()
            .unwrap();
        let upstream = Message::from_vec(&buffer[..size]).unwrap();
        let mut truncated = Message::new(
            upstream.metadata.id,
            MessageType::Response,
            upstream.metadata.op_code,
        );
        truncated.queries.clone_from(&upstream.queries);
        truncated.metadata.truncation = true;
        udp.send_to(&truncated.to_vec().unwrap(), source)
            .await
            .unwrap();
        let (mut stream, _) = timeout(Duration::from_secs(1), tcp.accept())
            .await
            .unwrap()
            .unwrap();
        let mut prefix = [0; 2];
        stream.read_exact(&mut prefix).await.unwrap();
        let mut tcp_query = vec![0; usize::from(u16::from_be_bytes(prefix))];
        stream.read_exact(&mut tcp_query).await.unwrap();
        assert_eq!(tcp_query, buffer[..size]);
        if mode == "short-frame" {
            stream.write_all(&11_u16.to_be_bytes()).await.unwrap();
        } else {
            let mut answer = truncated;
            if mode == "wrong-id" {
                answer.metadata.truncation = false;
                answer.metadata.id = answer.metadata.id.wrapping_add(1);
            }
            let answer = answer.to_vec().unwrap();
            stream
                .write_all(&u16::try_from(answer.len()).unwrap().to_be_bytes())
                .await
                .unwrap();
            stream.write_all(&answer).await.unwrap();
        }
        assert!(
            matches!(lookup.await.unwrap(), Err(ResolveError::InvalidResponse)),
            "{mode}"
        );
        assert_eq!(forwarder.cache_entries().await, 0, "{mode}");
    }
}

#[tokio::test]
async fn tcp_fallback_caller_deadline_does_not_cancel_shared_worker() {
    let reference: Value = serde_json::from_str(include_str!(
        "../../../evidence/s05/resolver-ecs-special-wire-reference.json"
    ))
    .unwrap();
    let wire = decode_hex(reference["rows"][0]["query_hex"].as_str().unwrap());
    let request = Datagram::decode(&wire).unwrap();
    let (udp, tcp) = local_udp_tcp_pair().await;
    let peer = udp.local_addr().unwrap();
    let forwarder =
        Arc::new(UdpForwarder::new(peer, OutboundSources::default(), limits()).unwrap());
    let active = Arc::clone(&forwarder);
    let deadline = Instant::now() + Duration::from_millis(750);
    let lookup = tokio::spawn(async move {
        active
            .resolve(
                &request,
                "127.0.0.31".parse().unwrap(),
                namespace(),
                deadline,
            )
            .await
    });
    let mut buffer = [0; 4096];
    let (size, source) = timeout(Duration::from_secs(1), udp.recv_from(&mut buffer))
        .await
        .unwrap()
        .unwrap();
    let upstream = Message::from_vec(&buffer[..size]).unwrap();
    let mut truncated = Message::new(
        upstream.metadata.id,
        MessageType::Response,
        upstream.metadata.op_code,
    );
    truncated.queries.clone_from(&upstream.queries);
    truncated.metadata.truncation = true;
    udp.send_to(&truncated.to_vec().unwrap(), source)
        .await
        .unwrap();
    let (mut stream, _) = timeout(Duration::from_secs(1), tcp.accept())
        .await
        .unwrap()
        .unwrap();
    let mut prefix = [0; 2];
    stream.read_exact(&mut prefix).await.unwrap();
    let mut tcp_query = vec![0; usize::from(u16::from_be_bytes(prefix))];
    stream.read_exact(&mut tcp_query).await.unwrap();
    assert_eq!(tcp_query, buffer[..size]);
    assert!(matches!(
        lookup.await.unwrap(),
        Err(ResolveError::ClientWaitTimedOut)
    ));
    assert_eq!(forwarder.cache_entries().await, 0);
    // The pinned server retains the resolver task after its only client
    // leaves. The worker has its own four-second budget and still releases
    // the socket when that budget ends.
    assert!(
        timeout(Duration::from_millis(100), stream.read(&mut prefix))
            .await
            .is_err()
    );
    assert_eq!(
        timeout(Duration::from_secs(4), stream.read(&mut prefix))
            .await
            .unwrap()
            .unwrap(),
        0
    );
}
