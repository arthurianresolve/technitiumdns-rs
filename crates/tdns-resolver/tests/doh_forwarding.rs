use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::num::NonZeroUsize;
use std::sync::Arc;
use std::time::Duration;

use base64::Engine as _;
use hickory_proto::op::{Edns, Message, MessageType, OpCode, Query};
use hickory_proto::rr::rdata::A;
use hickory_proto::rr::{Name, RData, Record, RecordType};
use rustls::pki_types::PrivateKeyDer;
use tdns_cache::{CacheLimits, Namespace};
use tdns_resolver::{ForwarderLimits, ResolveError, UdpForwarder};
use tdns_transport::{IngressLimits, OutboundSources, TlsIdentity, TlsTrust, serve_doh2};
use tdns_wire::datagram::Datagram;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::{mpsc, oneshot};
use tokio::time::{Instant, timeout};
use tokio_rustls::TlsAcceptor;

fn pem(der: &[u8]) -> Vec<u8> {
    format!(
        "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
        base64::engine::general_purpose::STANDARD.encode(der),
    )
    .into_bytes()
}

fn query(id: u16) -> Datagram {
    let mut message = Message::new(id, MessageType::Query, OpCode::Query);
    message.metadata.recursion_desired = true;
    message.add_query(Query::query(
        Name::from_ascii("doh-partition.example.").unwrap(),
        RecordType::A,
    ));
    Datagram::decode(&message.to_vec().unwrap()).unwrap()
}

fn age_query(id: u16, name: &str) -> Datagram {
    let mut message = Message::new(id, MessageType::Query, OpCode::Query);
    message.metadata.recursion_desired = true;
    message.add_query(Query::query(Name::from_ascii(name).unwrap(), RecordType::A));
    let mut edns = Edns::new();
    edns.set_max_payload(1232);
    message.set_edns(edns);
    Datagram::decode(&message.to_vec().unwrap()).unwrap()
}

fn age_answer(query_wire: &[u8]) -> Vec<u8> {
    let upstream = Message::from_vec(query_wire).unwrap();
    assert_eq!(upstream.metadata.id, 0);
    let mut answer = Message::new(0, MessageType::Response, upstream.metadata.op_code);
    answer.queries.clone_from(&upstream.queries);
    answer.add_answer(Record::from_rdata(
        upstream.queries[0].name.clone(),
        60,
        RData::A(A(Ipv4Addr::new(192, 0, 2, 45))),
    ));
    answer.to_vec().unwrap()
}

#[tokio::test]
async fn s05_forward_002_doh_age_reduces_ttl_before_cache_admission_across_http_versions() {
    let reference: serde_json::Value = serde_json::from_str(include_str!(
        "../../../evidence/s05/resolver-doh-forwarding-reference.json"
    ))
    .unwrap();
    let input: serde_json::Value = serde_json::from_str(include_str!(
        "../../../evidence/s05/resolver-doh-forwarding-inputs.json"
    ))
    .unwrap();
    let name = input["name"].as_str().unwrap();
    let rows = reference["trials"].as_array().unwrap();
    for (scenario, age, expected_ttl, expected_requests, http2) in [
        ("age-30", 30, 30u32, 1, false),
        ("age-30", 30, 30u32, 1, true),
        ("age-expired", 70, 0u32, 2, false),
        ("age-expired", 70, 0u32, 2, true),
    ] {
        let row = rows.iter().find(|row| row["scenario"] == scenario).unwrap();
        assert_eq!(row["age_header"], age);
        assert_eq!(row["peer_request_count"], 1);
        assert_eq!(row["replies"][0]["ttl"], 60);
        assert_eq!(row["replies"][1]["ttl"], 60);

        let pair = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
        let trusted = TlsTrust::from_doh_pem(&pem(pair.cert.der().as_ref())).unwrap();
        let mut config = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![pair.cert.der().clone()],
            PrivateKeyDer::try_from(pair.signing_key.serialize_der()).unwrap(),
        )
        .unwrap();
        if http2 {
            config.alpn_protocols = vec![b"h2".to_vec()];
        }
        let acceptor = TlsAcceptor::from(Arc::new(config));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let peer = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            for _ in 0..expected_requests {
                let (stream, _) = timeout(Duration::from_secs(2), listener.accept())
                    .await
                    .unwrap()
                    .unwrap();
                let mut stream = acceptor.accept(stream).await.unwrap();
                if http2 {
                    let mut connection = h2::server::handshake(stream).await.unwrap();
                    let (request, mut respond) = connection.accept().await.unwrap().unwrap();
                    assert_eq!(request.uri().path(), "/dns-query");
                    let mut body = request.into_body();
                    let mut query_wire = Vec::new();
                    while let Some(chunk) = body.data().await {
                        query_wire.extend_from_slice(&chunk.unwrap());
                    }
                    let response = http::Response::builder()
                        .status(http::StatusCode::OK)
                        .header(http::header::CONTENT_TYPE, "application/dns-message")
                        .header(http::header::AGE, age.to_string())
                        .body(())
                        .unwrap();
                    let mut send = respond.send_response(response, false).unwrap();
                    send.send_data(bytes::Bytes::from(age_answer(&query_wire)), true)
                        .unwrap();
                    while connection.accept().await.is_some() {}
                } else {
                    let mut request = Vec::new();
                    let mut chunk = [0; 1024];
                    let header_end = loop {
                        let size = stream.read(&mut chunk).await.unwrap();
                        assert_ne!(size, 0);
                        request.extend_from_slice(&chunk[..size]);
                        assert!(request.len() < 8192);
                        if let Some(position) =
                            request.windows(4).position(|bytes| bytes == b"\r\n\r\n")
                        {
                            break position + 4;
                        }
                    };
                    let headers =
                        String::from_utf8_lossy(&request[..header_end]).to_ascii_lowercase();
                    assert!(headers.starts_with("post /dns-query http/1.1\r\n"));
                    let length: usize = headers
                        .lines()
                        .find_map(|line| line.strip_prefix("content-length: "))
                        .unwrap()
                        .trim()
                        .parse()
                        .unwrap();
                    while request.len() < header_end + length {
                        let size = stream.read(&mut chunk).await.unwrap();
                        assert_ne!(size, 0);
                        request.extend_from_slice(&chunk[..size]);
                    }
                    let wire = age_answer(&request[header_end..header_end + length]);
                    let response = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nAge: {age}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        wire.len()
                    );
                    stream.write_all(response.as_bytes()).await.unwrap();
                    stream.write_all(&wire).await.unwrap();
                    stream.shutdown().await.unwrap();
                }
            }
        });
        let limits = ForwarderLimits {
            cache: CacheLimits {
                entries: NonZeroUsize::new(8).unwrap(),
                bytes: NonZeroUsize::new(4096).unwrap(),
            },
            active: NonZeroUsize::new(2).unwrap(),
            waiters: NonZeroUsize::new(2).unwrap(),
            udp_payload: 1232,
            max_ecs_v4: 24,
            max_ecs_v6: 56,
        };
        let forwarder = UdpForwarder::new(peer, OutboundSources::default(), limits)
            .unwrap()
            .for_https_peer(
                peer,
                "localhost",
                &format!("https://localhost:{}/dns-query", peer.port()),
                trusted,
            )
            .unwrap();
        let namespace = Namespace {
            policy_view: 1,
            route: 1,
            route_generation: 1,
            validation_policy: 0,
            validation_generation: 1,
            policy_generation: 1,
        };
        for phase in 0..2 {
            let id = row["replies"][phase]["id"].as_u64().unwrap() as u16;
            let response = forwarder
                .resolve(
                    &age_query(id, name),
                    IpAddr::V4(Ipv4Addr::LOCALHOST),
                    namespace,
                    Instant::now() + Duration::from_secs(2),
                )
                .await
                .unwrap();
            let decoded = Message::from_vec(&response.encode_public().unwrap()).unwrap();
            assert_eq!(
                decoded.metadata.id, id,
                "{scenario} HTTP/2 {http2} phase {phase}"
            );
            assert_eq!(
                decoded.answers[0].data,
                RData::A(A(Ipv4Addr::new(192, 0, 2, 45)))
            );
            let ttl_range = if phase == 0 {
                expected_ttl..=expected_ttl
            } else {
                expected_ttl.saturating_sub(1)..=expected_ttl
            };
            assert!(
                ttl_range.contains(&decoded.answers[0].ttl),
                "{scenario} HTTP/2 {http2} phase {phase}: {}",
                decoded.answers[0].ttl
            );
            assert_eq!(
                forwarder.cache_entries().await,
                usize::from(expected_ttl > 0),
                "{scenario} HTTP/2 {http2} phase {phase} cache admission"
            );
        }
        timeout(Duration::from_secs(2), server)
            .await
            .unwrap()
            .unwrap();
    }
}

#[tokio::test]
async fn s05_forward_002_doh_uri_and_trust_partition_one_shared_cache() {
    let pair = rcgen::generate_simple_self_signed(vec!["peer.lab.example.com".to_owned()]).unwrap();
    let trusted = TlsTrust::from_doh_pem(&pem(pair.cert.der().as_ref())).unwrap();
    let other =
        rcgen::generate_simple_self_signed(vec!["peer.lab.example.com".to_owned()]).unwrap();
    let untrusted = TlsTrust::from_doh_pem(&pem(other.cert.der().as_ref())).unwrap();
    let identity = TlsIdentity::from_der(
        vec![pair.cert.der().clone()],
        PrivateKeyDer::try_from(pair.signing_key.serialize_der()).unwrap(),
    )
    .unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let peer = listener.local_addr().unwrap();
    let (observed_tx, mut observed_rx) = mpsc::unbounded_channel();
    let (stop_tx, stop_rx) = oneshot::channel::<()>();
    let server = tokio::spawn(async move {
        serve_doh2(
            listener,
            &identity,
            IngressLimits::default(),
            move |request| {
                observed_tx.send(request.payload.clone()).unwrap();
                let query = Message::from_vec(&request.payload).unwrap();
                let mut answer = Message::new(
                    query.metadata.id,
                    MessageType::Response,
                    query.metadata.op_code,
                );
                answer.queries.clone_from(&query.queries);
                answer.add_answer(Record::from_rdata(
                    query.queries[0].name.clone(),
                    60,
                    RData::A(A(Ipv4Addr::new(192, 0, 2, 45))),
                ));
                std::future::ready(Some(answer.to_vec().unwrap()))
            },
            async {
                let _ = stop_rx.await;
            },
        )
        .await
        .unwrap();
    });
    let limits = ForwarderLimits {
        cache: CacheLimits {
            entries: NonZeroUsize::new(8).unwrap(),
            bytes: NonZeroUsize::new(4096).unwrap(),
        },
        active: NonZeroUsize::new(2).unwrap(),
        waiters: NonZeroUsize::new(2).unwrap(),
        udp_payload: 1232,
        max_ecs_v4: 24,
        max_ecs_v6: 56,
    };
    let base = UdpForwarder::new(peer, OutboundSources::default(), limits).unwrap();
    let ipv6_peer: SocketAddr = format!("[::1]:{}", peer.port()).parse().unwrap();
    base.for_https_peer(
        ipv6_peer,
        "::1",
        &format!("https://[::1]:{}/dns-query", peer.port()),
        trusted.clone(),
    )
    .unwrap();
    let first_uri = format!("https://peer.lab.example.com:{}/dns-query", peer.port());
    let second_uri = format!(
        "https://peer.lab.example.com:{}/dns-query?variant=other",
        peer.port()
    );
    let first = base
        .for_https_peer(peer, "peer.lab.example.com", &first_uri, trusted.clone())
        .unwrap();
    let second = base
        .for_https_peer(peer, "peer.lab.example.com", &second_uri, trusted)
        .unwrap();
    let bad = base
        .for_https_peer(peer, "peer.lab.example.com", &first_uri, untrusted)
        .unwrap();
    let namespace = Namespace {
        policy_view: 1,
        route: 1,
        route_generation: 1,
        validation_policy: 0,
        validation_generation: 1,
        policy_generation: 1,
    };
    let client: IpAddr = "127.0.0.30".parse().unwrap();
    for (forwarder, id) in [(&first, 6101), (&first, 6102), (&second, 6103)] {
        let response = forwarder
            .resolve(
                &query(id),
                client,
                namespace,
                Instant::now() + Duration::from_secs(2),
            )
            .await
            .unwrap();
        let decoded = Message::from_vec(&response.encode_public().unwrap()).unwrap();
        assert_eq!(decoded.metadata.id, id);
        assert_eq!(
            decoded.answers[0].data,
            RData::A(A(Ipv4Addr::new(192, 0, 2, 45)))
        );
    }
    for _ in 0..2 {
        assert!(
            timeout(Duration::from_secs(1), observed_rx.recv())
                .await
                .unwrap()
                .is_some()
        );
    }
    assert!(
        timeout(Duration::from_millis(100), observed_rx.recv())
            .await
            .is_err()
    );
    let error = bad
        .resolve(
            &query(6104),
            client,
            namespace,
            Instant::now() + Duration::from_secs(2),
        )
        .await
        .unwrap_err();
    assert!(matches!(error, ResolveError::Io(_)), "{error}");
    assert!(
        timeout(Duration::from_millis(100), observed_rx.recv())
            .await
            .is_err()
    );
    stop_tx.send(()).unwrap();
    server.await.unwrap();
}
