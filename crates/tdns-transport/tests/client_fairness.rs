//! S03-CLIENT-FAIRNESS-001: one client cannot bypass a shared owner with more sockets.
#[path = "support/client_io.rs"]
mod client_io;
use base64::Engine as _;
use client_io::H2Client;
use std::sync::Arc;
use std::time::Duration;
use tdns_transport::{
    ClientAdmission, ClientAdmissionLimits, ClientRequest, IngressLimits, ResourceLimits,
    TlsIdentity, TlsTrust, serve_doh2_with_admission, serve_dot_with_admission,
};
use tokio::net::TcpListener;
use tokio::sync::{Notify, mpsc, watch};
use tokio::time::{Instant, timeout};

const WINDOW: Duration = Duration::from_secs(5);
fn packet(marker: u8) -> Vec<u8> {
    let mut bytes = vec![0; 12];
    bytes[2] = marker;
    bytes
}
async fn until(owner: &ClientAdmission, connections: usize, streams: usize) {
    timeout(WINDOW, async {
        loop {
            let s = owner.snapshot();
            if s.connections.active == connections && s.streams.active == streams {
                break;
            }
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn s03_client_fairness_001_dot_and_http2_share_connection_and_stream_caps() {
    let pair = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let identity = TlsIdentity::from_der(
        vec![pair.cert.der().clone()],
        pair.signing_key.serialize_der().try_into().unwrap(),
    )
    .unwrap();
    let pem = format!(
        "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
        base64::engine::general_purpose::STANDARD.encode(pair.cert.der())
    );
    let dot_trust = TlsTrust::from_pem(pem.as_bytes()).unwrap();
    let doh_trust = TlsTrust::from_doh_pem(pem.as_bytes()).unwrap();
    let owner = ClientAdmission::new(ClientAdmissionLimits {
        connections: ResourceLimits::new(4, 2).unwrap(),
        streams: ResourceLimits::new(4, 2).unwrap(),
        resolver_waiters: ResourceLimits::new(4, 2).unwrap(),
    });
    let dot = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dot_addr = dot.local_addr().unwrap();
    let h2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let h2_addr = h2.local_addr().unwrap();
    let (seen, mut events) = mpsc::unbounded_channel();
    let release = Arc::new(Notify::new());
    let completion = release.clone();
    let handler = move |request: ClientRequest| {
        let release = completion.clone();
        let seen = seen.clone();
        async move {
            let notified = release.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            let marker = request.payload[2];
            seen.send((marker, request.ingress.peer.ip())).unwrap();
            if marker < 3 {
                notified.await;
            }
            Some(request.payload)
        }
    };
    let (stop, wait) = watch::channel(false);
    let mut tasks = tokio::task::JoinSet::new();
    let identity = Arc::new(identity);
    let limits = IngressLimits {
        request_timeout: Duration::from_secs(15),
        ..IngressLimits::default()
    };
    let policy = identity.clone();
    let clients = owner.clone();
    let reply = handler.clone();
    let mut stopped = wait.clone();
    tasks.spawn(async move {
        serve_dot_with_admission(dot, &policy, limits, clients, reply, async {
            let _ = stopped.changed().await;
        })
        .await
    });
    let policy = identity.clone();
    let clients = owner.clone();
    let mut stopped = wait;
    tasks.spawn(async move {
        serve_doh2_with_admission(h2, &policy, limits, clients, handler, async {
            let _ = stopped.changed().await;
        })
        .await
    });
    let mut dot = client_io::dot(&dot_trust, dot_addr, [127, 0, 0, 1].into()).await;
    client_io::send(&mut dot, &packet(1)).await;
    assert_eq!(timeout(WINDOW, events.recv()).await.unwrap().unwrap().0, 1);
    let h2 = H2Client::connect(&doh_trust, h2_addr, [127, 0, 0, 1].into()).await;
    let pending = h2.begin(&packet(2)).await;
    assert_eq!(timeout(WINDOW, events.recv()).await.unwrap().unwrap().0, 2);
    let refused = h2.begin(&packet(3)).await;
    assert_eq!(
        timeout(WINDOW, refused)
            .await
            .unwrap()
            .unwrap_err()
            .reason(),
        Some(h2::Reason::REFUSED_STREAM)
    );
    assert!(events.try_recv().is_err());
    let source = tdns_transport::OutboundSources::default();
    assert!(
        dot_trust
            .connect(source, dot_addr, "localhost", Instant::now() + WINDOW)
            .await
            .is_err()
    );
    let other = H2Client::connect(&doh_trust, h2_addr, [127, 0, 0, 2].into()).await;
    let (status, reply) = H2Client::response(other.begin(&packet(4)).await).await;
    assert_eq!(status, http::StatusCode::OK);
    assert_eq!(reply, packet(4));
    assert_eq!(
        timeout(WINDOW, events.recv()).await.unwrap().unwrap(),
        (4, "127.0.0.2".parse().unwrap())
    );
    let snapshot = owner.snapshot();
    assert_eq!(snapshot.connections.rejected_client, 1);
    assert_eq!(snapshot.streams.rejected_client, 1);
    release.notify_waiters();
    assert_eq!(client_io::receive(&mut dot).await, packet(1));
    let (status, reply) = H2Client::response(pending).await;
    assert_eq!(status, http::StatusCode::OK);
    assert_eq!(reply, packet(2));
    until(&owner, 3, 0).await;
    drop((h2, dot, other));
    stop.send_replace(true);
    while let Some(done) = tasks.join_next().await {
        done.unwrap().unwrap();
    }
    until(&owner, 0, 0).await;
    assert_eq!(owner.snapshot().registered_clients, 0);
}

#[tokio::test]
async fn s03_client_fairness_001_doq_and_http3_share_limits_and_preserve_another_client() {
    use bytes::{Buf, Bytes};
    use tdns_transport::{QuicListener, QuicProtocol};
    let pair = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let certificate = pair.cert.der().clone();
    let identity = TlsIdentity::from_der(
        vec![certificate.clone()],
        pair.signing_key.serialize_der().try_into().unwrap(),
    )
    .unwrap();
    let config = |alpn: &[u8]| {
        let mut roots = rustls::RootCertStore::empty();
        roots.add(certificate.clone()).unwrap();
        let mut tls = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
        tls.alpn_protocols = vec![alpn.to_vec()];
        quinn::ClientConfig::new(Arc::new(
            quinn::crypto::rustls::QuicClientConfig::try_from(tls).unwrap(),
        ))
    };
    let owner = ClientAdmission::new(ClientAdmissionLimits {
        connections: ResourceLimits::new(4, 2).unwrap(),
        streams: ResourceLimits::new(4, 1).unwrap(),
        resolver_waiters: ResourceLimits::new(4, 1).unwrap(),
    });
    let limits = IngressLimits {
        request_timeout: Duration::from_secs(15),
        ..IngressLimits::default()
    };
    let doq = QuicListener::bind(
        "127.0.0.1:0".parse().unwrap(),
        QuicProtocol::Doq,
        &identity,
        limits,
    )
    .unwrap();
    let doq_addr = doq.local_addr().unwrap();
    let h3 = QuicListener::bind(
        "127.0.0.1:0".parse().unwrap(),
        QuicProtocol::Doh3,
        &identity,
        limits,
    )
    .unwrap();
    let h3_addr = h3.local_addr().unwrap();
    let (observed, mut events) = mpsc::unbounded_channel();
    let release = Arc::new(Notify::new());
    let completion = release.clone();
    let handler = move |request: ClientRequest| {
        let completion = completion.clone();
        let observed = observed.clone();
        async move {
            let waiting = completion.notified();
            tokio::pin!(waiting);
            waiting.as_mut().enable();
            let marker = request.payload[2];
            observed.send((marker, request.ingress.peer.ip())).unwrap();
            if marker == 1 {
                waiting.await;
            }
            Some(request.payload)
        }
    };
    let (stop, wait) = watch::channel(false);
    let mut tasks = tokio::task::JoinSet::new();
    let clients = owner.clone();
    let reply = handler.clone();
    let mut stopped = wait.clone();
    tasks.spawn(doq.serve_with_admission(clients, reply, async move {
        let _ = stopped.changed().await;
    }));
    let mut stopped = wait;
    tasks.spawn(h3.serve_with_admission(owner.clone(), handler, async move {
        let _ = stopped.changed().await;
    }));
    let first = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    let second = quinn::Endpoint::client("127.0.0.2:0".parse().unwrap()).unwrap();
    let doq = first
        .connect_with(config(b"doq"), doq_addr, "localhost")
        .unwrap()
        .await
        .unwrap();
    let (mut send, mut receive) = doq.open_bi().await.unwrap();
    let mut frame = vec![0, 12];
    frame.extend_from_slice(&packet(1));
    send.write_all(&frame).await.unwrap();
    send.finish().unwrap();
    assert_eq!(timeout(WINDOW, events.recv()).await.unwrap().unwrap().0, 1);
    let h3 = first
        .connect_with(config(b"h3"), h3_addr, "localhost")
        .unwrap()
        .await
        .unwrap();
    let (mut driver, mut client) = h3::client::new(h3_quinn::Connection::new(h3.clone()))
        .await
        .unwrap();
    let mut drivers = tokio::task::JoinSet::new();
    drivers.spawn(async move { driver.wait_idle().await });
    let rejected = timeout(WINDOW, async {
        let request = http::Request::post("https://localhost/dns-query")
            .header("content-type", "application/dns-message")
            .body(())
            .unwrap();
        let mut stream = client.send_request(request).await?;
        stream.send_data(Bytes::from(packet(2))).await?;
        stream.finish().await?;
        stream.recv_response().await
    })
    .await
    .unwrap()
    .unwrap_err();
    assert!(
        matches!(rejected,h3::error::StreamError::RemoteTerminate {code,..} if code==h3::error::Code::H3_REQUEST_REJECTED)
    );
    assert!(events.try_recv().is_err());
    let refused = first
        .connect_with(config(b"doq"), doq_addr, "localhost")
        .unwrap()
        .await
        .unwrap_err();
    assert!(
        matches!(refused,quinn::ConnectionError::ConnectionClosed(close) if close.error_code==quinn::TransportErrorCode::CONNECTION_REFUSED)
    );
    let other = second
        .connect_with(config(b"h3"), h3_addr, "localhost")
        .unwrap()
        .await
        .unwrap();
    let (mut driver, mut other_client) = h3::client::new(h3_quinn::Connection::new(other.clone()))
        .await
        .unwrap();
    drivers.spawn(async move { driver.wait_idle().await });
    let request = http::Request::post("https://localhost/dns-query")
        .header("content-type", "application/dns-message")
        .body(())
        .unwrap();
    let mut stream = other_client.send_request(request).await.unwrap();
    stream.send_data(Bytes::from(packet(3))).await.unwrap();
    stream.finish().await.unwrap();
    assert_eq!(
        stream.recv_response().await.unwrap().status(),
        http::StatusCode::OK
    );
    let mut wire = Vec::new();
    while let Some(mut chunk) = stream.recv_data().await.unwrap() {
        while chunk.has_remaining() {
            let bytes = chunk.chunk();
            let length = bytes.len();
            wire.extend_from_slice(bytes);
            chunk.advance(length);
        }
    }
    assert_eq!(wire, packet(3));
    assert_eq!(
        timeout(WINDOW, events.recv()).await.unwrap().unwrap(),
        (3, "127.0.0.2".parse().unwrap())
    );
    let snapshot = owner.snapshot();
    assert_eq!(snapshot.connections.rejected_client, 1);
    assert_eq!(snapshot.streams.rejected_client, 1);
    release.notify_waiters();
    let response = timeout(WINDOW, receive.read_to_end(14))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(response, frame);
    for connection in [&doq, &h3, &other] {
        connection.close(0u32.into(), b"case finished");
    }
    until(&owner, 0, 0).await;
    assert_eq!(owner.snapshot().registered_clients, 0);
    stop.send_replace(true);
    while let Some(done) = tasks.join_next().await {
        done.unwrap().unwrap();
    }
    first.close(0u32.into(), b"case finished");
    second.close(0u32.into(), b"case finished");
    timeout(WINDOW, first.wait_idle()).await.unwrap();
    timeout(WINDOW, second.wait_idle()).await.unwrap();
    drivers.shutdown().await;
}

#[tokio::test]
async fn s03_client_fairness_001_stalled_handshake_is_bounded_across_listeners() {
    let pair = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let identity = Arc::new(
        TlsIdentity::from_der(
            vec![pair.cert.der().clone()],
            pair.signing_key.serialize_der().try_into().unwrap(),
        )
        .unwrap(),
    );
    let pem = format!(
        "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
        base64::engine::general_purpose::STANDARD.encode(pair.cert.der())
    );
    let trust = TlsTrust::from_doh_pem(pem.as_bytes()).unwrap();
    let owner = ClientAdmission::new(ClientAdmissionLimits {
        connections: ResourceLimits::new(4, 1).unwrap(),
        streams: ResourceLimits::new(4, 2).unwrap(),
        resolver_waiters: ResourceLimits::new(4, 1).unwrap(),
    });
    let dot = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dot_addr = dot.local_addr().unwrap();
    let h2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let h2_addr = h2.local_addr().unwrap();
    let limits = IngressLimits {
        frame_timeout: Duration::from_secs(2),
        ..IngressLimits::default()
    };
    let (stop, wait) = watch::channel(false);
    let mut tasks = tokio::task::JoinSet::new();
    let mut stopped = wait.clone();
    let clients = owner.clone();
    let policy = identity.clone();
    tasks.spawn(async move {
        serve_dot_with_admission(
            dot,
            &policy,
            limits,
            clients,
            |request| async { Some(request.payload) },
            async {
                let _ = stopped.changed().await;
            },
        )
        .await
    });
    let mut stopped = wait;
    let clients = owner.clone();
    tasks.spawn(async move {
        serve_doh2_with_admission(
            h2,
            &identity,
            limits,
            clients,
            |request| async { Some(request.payload) },
            async {
                let _ = stopped.changed().await;
            },
        )
        .await
    });
    let mut stalled = tokio::net::TcpStream::connect(dot_addr).await.unwrap();
    until(&owner, 1, 0).await;
    assert!(
        trust
            .connect_doh(
                tdns_transport::OutboundSources::default(),
                h2_addr,
                "localhost",
                Instant::now() + WINDOW,
            )
            .await
            .is_err()
    );
    assert_eq!(owner.snapshot().connections.rejected_client, 1);
    let other = H2Client::connect(&trust, h2_addr, [127, 0, 0, 2].into()).await;
    let (status, reply) = H2Client::response(other.begin(&packet(7)).await).await;
    assert_eq!(status, http::StatusCode::OK);
    assert_eq!(reply, packet(7));
    assert_eq!(owner.snapshot().connections.active, 2);
    // The client sends no TLS bytes and stays connected until the server deadline.
    let mut byte = [0];
    let ended = timeout(
        WINDOW,
        tokio::io::AsyncReadExt::read(&mut stalled, &mut byte),
    )
    .await
    .unwrap();
    assert!(
        matches!(ended, Ok(0))
            || matches!(ended, Err(ref e) if e.kind()==std::io::ErrorKind::ConnectionReset)
    );
    drop(other);
    until(&owner, 0, 0).await;
    let returned = H2Client::connect(&trust, h2_addr, [127, 0, 0, 1].into()).await;
    let (status, reply) = H2Client::response(returned.begin(&packet(8)).await).await;
    assert_eq!(status, http::StatusCode::OK);
    assert_eq!(reply, packet(8));
    drop((returned, stalled));
    stop.send_replace(true);
    while let Some(done) = tasks.join_next().await {
        done.unwrap().unwrap();
    }
    until(&owner, 0, 0).await;
    assert_eq!(owner.snapshot().registered_clients, 0);
}
