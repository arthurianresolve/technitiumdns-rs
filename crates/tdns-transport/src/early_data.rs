//! S03-EARLY-001. A ticket issuer and the production policy share an
//! ephemeral session store. No production listener issues early-data tickets.

use std::io::{Read, Write};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use bytes::Bytes;
use http::Request;
use quinn::crypto::rustls::QuicClientConfig;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::{ClientConfig, HandshakeKind, RootCertStore, ServerConfig};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, oneshot};
use tokio::time::timeout;
use tokio_rustls::{TlsAcceptor, TlsConnector};

use crate::ingress::serve_stream;
use crate::{ClientRequest, IngressLimits, QuicListener, QuicProtocol, TlsIdentity, Transport};

const WINDOW: Duration = Duration::from_secs(8);
const EARLY: &[u8] = b"\0\0\x01\0\0\x01\0\0\0\0\0\0\x01e\x07example\0\0\x01\0\x01";
const AFTER: &[u8] = b"\0\0\x01\0\0\x01\0\0\0\0\0\0\x01a\x07example\0\0\x01\0\x01";

fn loopback() -> SocketAddr {
    ([127, 0, 0, 1], 0).into()
}

fn certificate() -> (TlsIdentity, CertificateDer<'static>) {
    let pair = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
    let cert = pair.cert.der().clone();
    let key = PrivateKeyDer::try_from(pair.signing_key.serialize_der()).unwrap();
    (
        TlsIdentity::from_der(vec![cert.clone()], key).unwrap(),
        cert,
    )
}

fn client(alpn: &[u8], certs: &[CertificateDer<'static>]) -> ClientConfig {
    let mut store = RootCertStore::empty();
    for cert in certs {
        store.add(cert.clone()).unwrap();
    }
    let mut config = ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .unwrap()
    .with_root_certificates(store)
    .with_no_client_auth();
    config.enable_early_data = true;
    config.alpn_protocols = vec![alpn.to_vec()];
    config
}

fn frame(query: &[u8]) -> Vec<u8> {
    let len = u16::try_from(query.len()).unwrap().to_be_bytes();
    [len.as_slice(), query].concat()
}

fn get(query: &[u8]) -> Request<()> {
    Request::get(format!(
        "https://localhost/dns-query?dns={}",
        URL_SAFE_NO_PAD.encode(query)
    ))
    .body(())
    .unwrap()
}

fn answer(query: &[u8]) -> Vec<u8> {
    let mut response = query.to_vec();
    response[2] |= 0x80;
    response
}

fn observe(
    log: mpsc::UnboundedSender<Vec<u8>>,
) -> impl Fn(ClientRequest) -> std::future::Ready<Option<Vec<u8>>> {
    move |request| {
        let response = answer(&request.payload);
        log.send(request.payload).unwrap();
        std::future::ready(Some(response))
    }
}

// Encode a complete GET with the same HTTP/2 library as the normal client.
// Stop at END_HEADERS on the first request. No server reply is required.
async fn h2_offer() -> Vec<u8> {
    let (writer, mut reader) = tokio::io::duplex(4096);
    let (mut client, connection) = h2::client::handshake(writer).await.unwrap();
    let driver = tokio::spawn(connection);
    let _pending = client.send_request(get(EARLY), true).unwrap();
    let mut wire = vec![0; 24];
    reader.read_exact(&mut wire).await.unwrap();
    loop {
        let mut header = [0; 9];
        reader.read_exact(&mut header).await.unwrap();
        let size = u16::from_be_bytes([header[1], header[2]]) as usize;
        assert!(header[0] == 0 && wire.len() + 9 + size <= 4096);
        wire.extend_from_slice(&header);
        let start = wire.len();
        wire.resize(start + size, 0);
        reader.read_exact(&mut wire[start..]).await.unwrap();
        if header[3] == 1 && header[4] & 4 != 0 {
            driver.abort();
            return wire;
        }
    }
}

async fn tls_round(
    transport: Transport,
    policy: ServerConfig,
    connector: &TlsConnector,
    expected: HandshakeKind,
    offer: Option<&[u8]>,
    accepted: bool,
) {
    let server = TcpListener::bind(loopback()).await.unwrap();
    let local = server.local_addr().unwrap();
    let (log, mut observed) = mpsc::unbounded_channel();
    let early_limit = policy.max_early_data_size;
    let expected_bytes = offer.unwrap_or_default().to_vec();
    let listener = tokio::spawn(async move {
        let (tcp, peer) = server.accept().await.unwrap();
        let mut stream = TlsAcceptor::from(Arc::new(policy))
            .accept(tcp)
            .await
            .unwrap();
        let tls = stream.get_mut().1;
        assert!(!tls.is_handshaking());
        assert_eq!(tls.handshake_kind(), Some(expected));
        if accepted {
            let mut bytes = vec![0; expected_bytes.len()];
            tls.early_data().unwrap().read_exact(&mut bytes).unwrap();
            assert_eq!(bytes, expected_bytes);
        } else {
            assert!(tls.early_data().is_none());
        }
        let limits = IngressLimits::default();
        let handler = observe(log);
        match transport {
            Transport::Dot => {
                let _ = serve_stream(
                    stream,
                    crate::ingress::StreamContext::new(peer, local, None, transport),
                    limits,
                    &handler,
                )
                .await;
            }
            Transport::Doh2 => {
                let admission = crate::ClientAdmission::for_ingress(limits).unwrap();
                let connection = admission.connection(peer).unwrap();
                let _ = crate::doh::serve_h2(
                    stream,
                    peer,
                    local,
                    limits,
                    connection.scope(),
                    Arc::new(handler),
                )
                .await;
            }
            _ => unreachable!(),
        }
    });

    let tcp = TcpStream::connect(local).await.unwrap();
    let name = ServerName::try_from("localhost").unwrap();
    let mut stream = connector
        .connect_with(name, tcp, |session| {
            if let Some(offer) = offer {
                session.early_data().unwrap().write_all(offer).unwrap();
            } else {
                assert!(session.early_data().is_none());
            }
        })
        .await
        .unwrap();
    let tls = stream.get_ref().1;
    let kind = tls.handshake_kind().unwrap();
    let received = tls.is_early_data_accepted();
    assert_eq!(kind, expected);
    assert_eq!(received, accepted);
    let before = observed.len();
    assert!(matches!(
        observed.try_recv(),
        Err(mpsc::error::TryRecvError::Empty)
    ));
    match transport {
        Transport::Dot => {
            stream.write_all(&frame(AFTER)).await.unwrap();
            let mut bytes = vec![0; AFTER.len() + 2];
            stream.read_exact(&mut bytes).await.unwrap();
            assert_eq!(bytes, frame(&answer(AFTER)));
            drop(stream);
        }
        Transport::Doh2 => {
            let (mut client, connection) = h2::client::handshake(stream).await.unwrap();
            let driver = tokio::spawn(connection);
            let (reply, _) = client.send_request(get(AFTER), true).unwrap();
            let mut response = reply.await.unwrap();
            assert_eq!(response.status(), http::StatusCode::OK);
            let mut bytes = Vec::new();
            while let Some(data) = response.body_mut().data().await {
                bytes.extend_from_slice(&data.unwrap());
            }
            assert_eq!(bytes, answer(AFTER));
            driver.abort();
        }
        _ => unreachable!(),
    }
    listener.await.unwrap();
    let after = observed.len();
    assert_eq!(observed.recv().await.unwrap(), AFTER);
    assert!(observed.recv().await.is_none());
    println!(
        "S03-EARLY-001 {transport:?} kind={kind:?} limit={early_limit} offered={} accepted={received} before_followup={before} followup={after}",
        offer.is_some()
    );
}

#[tokio::test]
async fn tls_rejects_live_early_requests_and_dispatches_once_after_resumption() {
    timeout(WINDOW, async {
        for (transport, alpn, wire) in [
            (Transport::Dot, b"dot".as_slice(), frame(EARLY)),
            (Transport::Doh2, b"h2".as_slice(), h2_offer().await),
        ] {
            let (identity, cert) = certificate();
            let certs = [cert];
            let cached = TlsConnector::from(Arc::new(client(alpn, &certs)));
            let fresh = TlsConnector::from(Arc::new(client(alpn, &certs)));
            let mut normal = identity.server_config(alpn, false).unwrap();
            normal.send_tls13_tickets = 1;
            let mut control = normal.clone();
            control.max_early_data_size = 4096;
            let early = Some(wire.as_slice());
            use HandshakeKind::{Full, Resumed};
            for (policy, connector, kind, offer, accepted) in [
                (&control, &cached, Full, None, false),
                (&control, &cached, Resumed, early, true),
                (&normal, &cached, Resumed, early, false),
                (&normal, &cached, Resumed, None, false),
                (&normal, &fresh, Full, None, false),
            ] {
                tls_round(transport, policy.clone(), connector, kind, offer, accepted).await;
            }
        }
    })
    .await
    .unwrap();
}

fn quic_request(protocol: QuicProtocol, payload: &[u8]) -> Vec<u8> {
    use h3::proto::{coding::Encode, frame::Frame, headers::Header};
    if matches!(protocol, QuicProtocol::Doq) {
        return frame(payload);
    }
    // A standalone GET permits an explicit retry on a new stream. No client
    // driver can silently replay a rejected request.
    let (parts, _) = get(payload).into_parts();
    let header = Header::request(parts.method, parts.uri, parts.headers, parts.extensions).unwrap();
    let mut block = Vec::new();
    h3::qpack::encode_stateless(&mut block, header).unwrap();
    let mut wire = Vec::new();
    Frame::<Bytes>::Headers(Bytes::copy_from_slice(&block)).encode(&mut wire);
    wire.extend_from_slice(&block);
    wire
}

async fn quic_send(
    connection: &quinn::Connection,
    protocol: QuicProtocol,
    payload: &[u8],
) -> quinn::RecvStream {
    let (mut send, receive) = connection.open_bi().await.unwrap();
    send.write_all(&quic_request(protocol, payload))
        .await
        .unwrap();
    send.finish().unwrap();
    receive
}

async fn quic_reply(mut stream: quinn::RecvStream, protocol: QuicProtocol, payload: &[u8]) {
    use h3::proto::frame::Frame;

    let response = stream.read_to_end(4096).await.unwrap();
    let expected = answer(payload);
    match protocol {
        QuicProtocol::Doq => assert_eq!(response, frame(&expected)),
        QuicProtocol::Doh3 => {
            let mut wire = response.as_slice();
            let Frame::Headers(mut headers) = Frame::decode(&mut wire).unwrap() else {
                panic!("missing HTTP/3 headers")
            };
            let decoded = h3::qpack::decode_stateless(&mut headers, 4096).unwrap();
            assert!(
                decoded
                    .fields
                    .contains(&h3::qpack::HeaderField::new(":status", "200"))
            );
            let Frame::Data(size) = Frame::decode(&mut wire).unwrap() else {
                panic!("missing DNS reply")
            };
            // Only compare the DATA payload. GREASE may follow it.
            assert_eq!(usize::try_from(size.0).unwrap(), expected.len());
            assert_eq!(&wire[..expected.len()], expected);
        }
    }
}

fn quic_client(config: ClientConfig) -> quinn::Endpoint {
    let crypto = QuicClientConfig::try_from(config).unwrap();
    let mut endpoint = quinn::Endpoint::client(loopback()).unwrap();
    endpoint.set_default_client_config(quinn::ClientConfig::new(Arc::new(crypto)));
    endpoint
}

async fn quic_round(
    protocol: QuicProtocol,
    policy: ServerConfig,
    endpoint: &quinn::Endpoint,
    certificate: &CertificateDer<'static>,
    issuer: &CertificateDer<'static>,
    early: Option<bool>,
) {
    let early_limit = policy.max_early_data_size;
    let server =
        QuicListener::bind_tls(loopback(), protocol, policy, IngressLimits::default()).unwrap();
    let connecting = endpoint
        .connect(server.local_addr().unwrap(), "localhost")
        .unwrap();
    let (stop, wait) = oneshot::channel();
    let (log, mut observed) = mpsc::unbounded_channel();
    let start = || {
        tokio::spawn(server.serve(observe(log), async {
            let _ = wait.await;
        }))
    };
    let (connection, listener, received) = if let Some(accept) = early {
        let (connection, handshake) = connecting
            .into_0rtt()
            .unwrap_or_else(|_| panic!("missing early ticket"));
        let mut reply = quic_send(&connection, protocol, EARLY).await;
        assert!(reply.is_0rtt());
        // Delay server acceptance until Quinn actually transmits STREAM data.
        while connection.stats().frame_tx.stream == 0 {
            tokio::task::yield_now().await;
        }
        let listener = start();
        let received = handshake.await;
        assert_eq!(received, accept);
        if accept {
            quic_reply(reply, protocol, EARLY).await;
        } else {
            assert!(matches!(
                reply.read_to_end(4096).await,
                Err(quinn::ReadToEndError::Read(
                    quinn::ReadError::ZeroRttRejected
                ))
            ));
        }
        (connection, listener, received)
    } else {
        let connecting = connecting.into_0rtt().err().expect("unexpected early keys");
        let listener = start();
        (connecting.await.unwrap(), listener, false)
    };
    let chain = connection
        .peer_identity()
        .unwrap()
        .downcast::<Vec<CertificateDer<'static>>>()
        .unwrap();
    assert_eq!(chain.as_slice(), std::slice::from_ref(certificate));
    let original_identity = &chain[0] == issuer;
    let transport = match protocol {
        QuicProtocol::Doq => Transport::Doq,
        QuicProtocol::Doh3 => Transport::Doh3,
    };
    let before = observed.len();
    if received {
        assert_eq!(observed.recv().await.unwrap(), EARLY);
    }
    assert!(matches!(
        observed.try_recv(),
        Err(mpsc::error::TryRecvError::Empty)
    ));
    let reply = quic_send(&connection, protocol, AFTER).await;
    assert!(!reply.is_0rtt());
    quic_reply(reply, protocol, AFTER).await;
    stop.send(()).unwrap();
    listener.await.unwrap().unwrap();
    let after = observed.len();
    assert_eq!(observed.recv().await.unwrap(), AFTER);
    assert!(observed.recv().await.is_none());
    println!(
        "S03-EARLY-001 {transport:?} identity={} limit={early_limit} offered={} accepted={received} before_followup={before} followup={after}",
        if original_identity {
            "issuer"
        } else {
            "rotated"
        },
        early.is_some()
    );
}

#[tokio::test]
async fn quic_rejects_live_early_requests_and_dispatches_once_after_resumption() {
    timeout(WINDOW, async {
        for (protocol, alpn) in [
            (QuicProtocol::Doq, b"doq".as_slice()),
            (QuicProtocol::Doh3, b"h3".as_slice()),
        ] {
            // Quinn omits the TLS handshake kind. Rotate the test certificate
            // while retaining the ticket store. Only resumed sessions retain
            // the first peer identity. A fresh client sees the replacement.
            let (issuer, first) = certificate();
            let (identity, second) = certificate();
            let mut normal = identity.server_config(alpn, true).unwrap();
            normal.send_tls13_tickets = 1;
            let mut control = normal.clone();
            control.cert_resolver = issuer.server_config(alpn, true).unwrap().cert_resolver;
            control.max_early_data_size = u32::MAX;
            let certs = [first, second];
            let cached = quic_client(client(alpn, &certs));
            let fresh = quic_client(client(alpn, &certs));
            for (policy, endpoint, expected, early) in [
                (&control, &cached, &certs[0], None),
                (&control, &cached, &certs[0], Some(true)),
                (&normal, &cached, &certs[0], Some(false)),
                (&normal, &cached, &certs[0], None),
                (&normal, &fresh, &certs[1], None),
            ] {
                quic_round(
                    protocol,
                    policy.clone(),
                    endpoint,
                    expected,
                    &certs[0],
                    early,
                )
                .await;
            }
        }
    })
    .await
    .unwrap();
}

// S03-EARLY-002. Saturate all stream handlers on the only connection.
// Observe each task being dropped, then reconnect from the same endpoint.
#[tokio::test]
async fn quic_disconnect_and_shutdown_release_all_held_requests() {
    timeout(WINDOW, async {
        for (protocol, alpn) in [
            (QuicProtocol::Doq, b"doq".as_slice()),
            (QuicProtocol::Doh3, b"h3".as_slice()),
        ] {
            let (identity, cert) = certificate();
            let limits = IngressLimits {
                slots: std::num::NonZeroUsize::MIN,
                slots_per_peer: std::num::NonZeroUsize::MIN,
                request_timeout: Duration::from_secs(30),
                ..IngressLimits::default()
            };
            let server = QuicListener::bind(loopback(), protocol, &identity, limits).unwrap();
            let local = server.local_addr().unwrap();
            let (stop, wait) = oneshot::channel();
            let (started, mut entries) = mpsc::unbounded_channel();
            let handler = move |request: ClientRequest| {
                let started = started.clone();
                async move {
                    if request.payload == EARLY {
                        let (_held, released) = oneshot::channel::<()>();
                        started.send(released).unwrap();
                        std::future::pending::<()>().await;
                    }
                    Some(answer(&request.payload))
                }
            };
            let mut client_limits = crate::ClientAdmission::for_ingress(limits)
                .unwrap()
                .limits();
            // This schedule targets all stream handlers on one admitted
            // connection. Its stream budget is independent of its one-seat
            // connection budget.
            client_limits.streams = crate::ResourceLimits::new(
                crate::doh::MAX_STREAMS as usize,
                crate::doh::MAX_STREAMS as usize,
            )
            .unwrap();
            let admission = crate::ClientAdmission::new(client_limits);
            let listener = tokio::spawn(server.serve_with_admission(admission, handler, async {
                let _ = wait.await;
            }));
            let endpoint = quic_client(client(alpn, &[cert]));
            let mut stop = Some(stop);
            for pass in 0..3 {
                let connection = endpoint.connect(local, "localhost").unwrap().await.unwrap();
                let mut capacity = crate::doh::MAX_STREAMS;
                if pass == 2 {
                    let reply = quic_send(&connection, protocol, AFTER).await;
                    quic_reply(reply, protocol, AFTER).await;
                    // Quinn may batch grants of fresh stream credit.
                    capacity -= 1;
                }
                let mut held = Vec::new();
                for _ in 0..capacity {
                    let stream = quic_send(&connection, protocol, EARLY).await;
                    held.push((stream, entries.recv().await.unwrap()));
                }
                let refused = endpoint
                    .connect(local, "localhost")
                    .unwrap()
                    .await
                    .unwrap_err();
                assert!(
                    matches!(refused, quinn::ConnectionError::ConnectionClosed(close)
                    if close.error_code == quinn::TransportErrorCode::CONNECTION_REFUSED)
                );
                for (_, released) in &mut held {
                    assert!(matches!(
                        released.try_recv(),
                        Err(oneshot::error::TryRecvError::Empty)
                    ));
                }
                if pass == 2 {
                    stop.take().unwrap().send(()).unwrap();
                } else {
                    connection.close(0u8.into(), b"test close");
                }
                for (_stream, released) in held {
                    assert!(released.await.is_err());
                }
            }
            listener.await.unwrap().unwrap();
        }
    })
    .await
    .unwrap();
}
