use std::collections::HashMap;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use base64::{
    Engine as _,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use bytes::{Buf, Bytes};
use http::{HeaderMap, Request, Response, StatusCode, header};
use quinn::crypto::rustls::QuicClientConfig;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::{ClientConfig, RootCertStore, ServerConfig};
use sha2::Digest;
use tdns_transport::{
    ClientRequest, DoqTrust, Ingress, IngressLimits, ListenerName, OutboundSources, QuicListener,
    QuicProtocol, TlsIdentity, TlsTrust, Transport, exchange_doh, exchange_doq,
    is_tls_certificate_error, serve_doh2, serve_dot,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpSocket, TcpStream};
use tokio::sync::{mpsc, oneshot};
use tokio::time::timeout;
use tokio_rustls::{TlsAcceptor, TlsConnector};

const WINDOW: Duration = Duration::from_secs(8);
const DNS_TYPE: &str = "application/dns-message";

fn loopback() -> SocketAddr {
    (Ipv4Addr::LOCALHOST, 0).into()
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

fn client_config(cert: CertificateDer<'static>, alpn: &[u8]) -> ClientConfig {
    let mut store = RootCertStore::empty();
    store.add(cert).unwrap();
    let mut config = ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_root_certificates(store)
    .with_no_client_auth();
    config.alpn_protocols.push(alpn.to_vec());
    config
}

async fn tls_client(
    config: ClientConfig,
    address: SocketAddr,
) -> std::io::Result<tokio_rustls::client::TlsStream<TcpStream>> {
    let client = TcpStream::connect(address).await?;
    TlsConnector::from(Arc::new(config))
        .connect(ServerName::try_from("localhost").unwrap(), client)
        .await
}

async fn tls_client_from(
    config: ClientConfig,
    source: Ipv4Addr,
    address: SocketAddr,
) -> std::io::Result<tokio_rustls::client::TlsStream<TcpStream>> {
    let socket = TcpSocket::new_v4()?;
    socket.bind(SocketAddr::from((source, 0)))?;
    let client = socket.connect(address).await?;
    TlsConnector::from(Arc::new(config))
        .connect(ServerName::try_from("localhost").unwrap(), client)
        .await
}

fn quic_client(cert: CertificateDer<'static>, alpn: &[u8]) -> quinn::Endpoint {
    let crypto = QuicClientConfig::try_from(client_config(cert, alpn)).unwrap();
    let mut endpoint = quinn::Endpoint::client(loopback()).unwrap();
    endpoint.set_default_client_config(quinn::ClientConfig::new(Arc::new(crypto)));
    endpoint
}

#[tokio::test]
async fn s01_resource_quic_001_listener_monitor_survives_shutdown_without_retaining_io() {
    timeout(WINDOW, async {
        for (protocol, alpn) in [
            (QuicProtocol::Doq, b"doq".as_slice()),
            (QuicProtocol::Doh3, b"h3".as_slice()),
        ] {
            let (identity, cert) = certificate();
            let listener =
                QuicListener::bind(loopback(), protocol, &identity, IngressLimits::default())
                    .unwrap();
            let address = listener.local_addr().unwrap();
            let monitor = listener.socket_monitor();
            assert_eq!(listener.protocol(), protocol);
            assert_eq!(monitor.snapshot().udp_sockets, 1);
            let (stop, wait) = oneshot::channel();
            let task = tokio::spawn(listener.serve(|_| std::future::ready(None), async {
                let _ = wait.await;
            }));
            let endpoint = quic_client(cert, alpn);
            let connection = endpoint
                .connect(address, "localhost")
                .unwrap()
                .await
                .unwrap();
            assert_eq!(monitor.snapshot().udp_sockets, 1);
            stop.send(()).unwrap();
            task.await.unwrap().unwrap();
            connection.closed().await;
            drop(connection);
            drop(endpoint);
            while monitor.snapshot().udp_sockets != 0 {
                tokio::task::yield_now().await;
            }
            std::net::UdpSocket::bind(address).unwrap();
        }
    })
    .await
    .unwrap();
}

fn query(id: u16) -> Vec<u8> {
    [
        id.to_be_bytes().as_slice(),
        b"\x01\0\0\x01\0\0\0\0\0\0\x01x\x07example\0\0\x01\0\x01",
    ]
    .concat()
}

fn answer(mut query: Vec<u8>) -> Vec<u8> {
    query[2] |= 0x80;
    query
}

fn refused(mut query: Vec<u8>) -> Vec<u8> {
    query[2] |= 0x80;
    query[3] = (query[3] & 0xf0) | 5;
    query
}

fn dns_frame(packet: &[u8]) -> Vec<u8> {
    [
        u16::try_from(packet.len())
            .unwrap()
            .to_be_bytes()
            .as_slice(),
        packet,
    ]
    .concat()
}

fn echo(
    seen: mpsc::UnboundedSender<(Ingress, Option<ListenerName>)>,
) -> impl Fn(ClientRequest) -> std::future::Ready<Option<Vec<u8>>> {
    move |request| {
        seen.send((request.ingress, request.listener_name)).unwrap();
        std::future::ready(Some(answer(request.payload)))
    }
}

async fn assert_ingress(
    log: &mut mpsc::UnboundedReceiver<(Ingress, Option<ListenerName>)>,
    local: SocketAddr,
    peer: SocketAddr,
    protocol: Transport,
    count: usize,
) {
    for index in 0..count {
        let (ingress, name) = log.recv().await.unwrap();
        assert_eq!(
            (ingress.listener, ingress.peer, ingress.transport),
            (local, peer, protocol)
        );
        let expected = match protocol {
            Transport::Doh2 | Transport::Doh3 if index == 0 => ListenerName::Https {
                host: "localhost".into(),
                port: 443,
            },
            Transport::Doh2 | Transport::Doh3 => ListenerName::Https {
                host: "policy.example".into(),
                port: 8443,
            },
            _ => ListenerName::Tls("localhost".into()),
        };
        assert_eq!(name, Some(expected));
    }
}

async fn doh_get_from(
    certificate: CertificateDer<'static>,
    address: SocketAddr,
    source: Ipv4Addr,
    uri: &str,
) -> (StatusCode, HeaderMap, Vec<u8>) {
    let tls = tls_client_from(client_config(certificate, b"h2"), source, address)
        .await
        .unwrap();
    let (client, connection) = h2::client::handshake(tls).await.unwrap();
    let driver = tokio::spawn(connection);
    let request = Request::get(uri).body(()).unwrap();
    let (response, _) = client
        .ready()
        .await
        .unwrap()
        .send_request(request, true)
        .unwrap();
    let mut response = response.await.unwrap();
    let status = response.status();
    let headers = response.headers().clone();
    let mut body = Vec::new();
    while let Some(chunk) = response.body_mut().data().await {
        body.extend_from_slice(&chunk.unwrap());
    }
    driver.abort();
    (status, headers, body)
}

#[tokio::test]
async fn dot_checks_trust_and_reuses_authenticated_tcp() {
    timeout(WINDOW, async {
        let (identity, cert) = certificate();
        let server = TcpListener::bind(loopback()).await.unwrap();
        let local = server.local_addr().unwrap();
        let (stop, wait) = oneshot::channel();
        let (seen, mut log) = mpsc::unbounded_channel();
        let listener = tokio::spawn(async move {
            serve_dot(
                server,
                &identity,
                IngressLimits::default(),
                echo(seen),
                async {
                    let _ = wait.await;
                },
            )
            .await
            .unwrap();
        });

        let (_, other_cert) = certificate();
        assert!(
            tls_client(client_config(other_cert, b"dot"), local)
                .await
                .is_err()
        );
        assert!(
            tls_client(client_config(cert.clone(), b"h2"), local)
                .await
                .is_err()
        );
        let mut client = tls_client(client_config(cert, b"dot"), local)
            .await
            .unwrap();
        assert_eq!(client.get_ref().1.alpn_protocol(), Some(b"dot".as_slice()));
        let peer = client.get_ref().0.local_addr().unwrap();
        for id in [42, 43] {
            let packet = query(id);
            client.write_all(&dns_frame(&packet)).await.unwrap();
            let size = usize::from(client.read_u16().await.unwrap());
            let mut response = vec![0; size];
            client.read_exact(&mut response).await.unwrap();
            assert_eq!(response, answer(packet));
        }
        assert_ingress(&mut log, local, peer, Transport::Dot, 2).await;
        stop.send(()).unwrap();
        listener.await.unwrap();
        assert!(log.try_recv().is_err());
    })
    .await
    .unwrap();
}

struct HttpCase {
    request: Request<()>,
    data: Bytes,
    status: StatusCode,
    expected: Vec<u8>,
}

fn http_cases() -> Vec<HttpCase> {
    let first = query(101);
    let second = query(102);
    let get = format!(
        "https://localhost/dns-query?dns={}",
        URL_SAFE_NO_PAD.encode(&first)
    );
    let post = || Request::post("https://localhost/dns-query");
    [
        (
            Request::get(get),
            Bytes::new(),
            StatusCode::OK,
            answer(first),
        ),
        (
            Request::post("https://policy.example:8443/dns-query")
                .header(header::CONTENT_TYPE, DNS_TYPE)
                .header(header::CONTENT_LENGTH, second.len()),
            Bytes::from(second.clone()),
            StatusCode::OK,
            answer(second),
        ),
        (
            Request::get("https://localhost/dns-query?dns=AA%3D%3D"),
            Bytes::new(),
            StatusCode::BAD_REQUEST,
            vec![],
        ),
        (
            Request::get("https://localhost/dns-query?dns=AAAA&dns=AAAA"),
            Bytes::new(),
            StatusCode::BAD_REQUEST,
            vec![],
        ),
        (
            post().header(header::CONTENT_TYPE, "application/json"),
            Bytes::new(),
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            vec![],
        ),
        (
            post()
                .header(header::CONTENT_TYPE, DNS_TYPE)
                .header(header::CONTENT_LENGTH, 100),
            Bytes::new(),
            StatusCode::PAYLOAD_TOO_LARGE,
            vec![],
        ),
        (
            post().header(header::CONTENT_TYPE, DNS_TYPE),
            Bytes::from(vec![0; 65]),
            StatusCode::PAYLOAD_TOO_LARGE,
            vec![],
        ),
        (
            Request::get("https://localhost/healthz"),
            Bytes::new(),
            StatusCode::NOT_FOUND,
            vec![],
        ),
        (
            Request::delete("https://localhost/dns-query"),
            Bytes::new(),
            StatusCode::METHOD_NOT_ALLOWED,
            vec![],
        ),
    ]
    .into_iter()
    .map(|(request, data, status, expected)| HttpCase {
        request: request.body(()).unwrap(),
        data,
        status,
        expected,
    })
    .collect()
}

fn assert_http(response: &http::Response<impl Sized>, expected: StatusCode, length: usize) {
    assert_eq!(response.status(), expected);
    assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
    assert_eq!(
        response.headers()[header::CONTENT_LENGTH],
        length.to_string()
    );
    if expected == StatusCode::OK {
        assert_eq!(response.headers()[header::CONTENT_TYPE], DNS_TYPE);
    }
    if expected == StatusCode::METHOD_NOT_ALLOWED {
        assert_eq!(response.headers()[header::ALLOW], "GET, POST");
    }
}

#[tokio::test]
async fn doh2_serves_wire_get_and_post_and_rejects_bad_requests_before_dispatch() {
    timeout(WINDOW, async {
        let (identity, cert) = certificate();
        let server = TcpListener::bind(loopback()).await.unwrap();
        let local = server.local_addr().unwrap();
        let (stop, wait) = oneshot::channel();
        let (seen, mut log) = mpsc::unbounded_channel();
        let limits = IngressLimits {
            max_request_bytes: 64,
            ..IngressLimits::default()
        };
        let listener = tokio::spawn(async move {
            serve_doh2(server, &identity, limits, echo(seen), async {
                let _ = wait.await;
            })
            .await
            .unwrap();
        });

        let client = tls_client(client_config(cert, b"h2"), local).await.unwrap();
        assert_eq!(client.get_ref().1.alpn_protocol(), Some(b"h2".as_slice()));
        let peer = client.get_ref().0.local_addr().unwrap();
        let (mut client, connection) = h2::client::handshake(client).await.unwrap();
        let driver = tokio::spawn(connection);
        for HttpCase {
            request,
            data,
            status,
            expected,
        } in http_cases()
        {
            client = client.ready().await.unwrap();
            // The h2 client itself enforces Content-Length accounting. Supply the complete
            // rejected body when testing a declared length larger than the server's limit.
            let data = if request
                .headers()
                .get(header::CONTENT_LENGTH)
                .is_some_and(|len| len == "100")
            {
                Bytes::from(vec![0; 100])
            } else {
                data
            };
            let (response, mut body) = client.send_request(request, data.is_empty()).unwrap();
            if !data.is_empty() {
                body.send_data(data, true).unwrap();
            }
            let mut response = response.await.unwrap();
            assert_http(&response, status, expected.len());
            let mut bytes = Vec::new();
            while let Some(chunk) = response.body_mut().data().await {
                bytes.extend_from_slice(&chunk.unwrap());
            }
            assert_eq!(bytes, expected);
        }
        assert_ingress(&mut log, local, peer, Transport::Doh2, 2).await;
        stop.send(()).unwrap();
        listener.await.unwrap();
        driver.abort();
        assert!(log.try_recv().is_err());
    })
    .await
    .unwrap();
}

/// A URL-keyed shared cache must not reuse one client's DNS view for another.
#[tokio::test]
async fn s03_doh_no_store_prevents_shared_cache_reuse_across_client_views() {
    timeout(WINDOW, async {
        let (identity, certificate) = certificate();
        let server = TcpListener::bind(loopback()).await.unwrap();
        let local = server.local_addr().unwrap();
        let (stop, wait) = oneshot::channel();
        let (seen, mut log) = mpsc::unbounded_channel();
        let listener = tokio::spawn(async move {
            serve_doh2(
                server,
                &identity,
                IngressLimits::default(),
                move |request: ClientRequest| {
                    let peer = request.ingress.peer;
                    seen.send(peer).unwrap();
                    let response = if peer.ip() == Ipv4Addr::LOCALHOST {
                        answer(request.payload)
                    } else {
                        refused(request.payload)
                    };
                    std::future::ready(Some(response))
                },
                async {
                    let _ = wait.await;
                },
            )
            .await
            .unwrap();
        });

        let wire = query(4242);
        let uri = format!(
            "https://localhost:{}/dns-query?dns={}",
            local.port(),
            URL_SAFE_NO_PAD.encode(&wire)
        );
        let mut shared_cache = HashMap::<String, (StatusCode, Vec<u8>)>::new();
        let mut cache_hits = 0;
        let mut no_store_replies = 0;
        for (source, expected) in [
            (Ipv4Addr::LOCALHOST, answer(wire.clone())),
            (Ipv4Addr::new(127, 0, 0, 2), refused(wire.clone())),
        ] {
            let (result, reached_server) = if let Some(cached) = shared_cache.get(&uri) {
                cache_hits += 1;
                (cached.clone(), false)
            } else {
                let (status, headers, body) =
                    doh_get_from(certificate.clone(), local, source, &uri).await;
                assert_eq!(status, StatusCode::OK);
                let cache_control = headers.get(header::CACHE_CONTROL).unwrap();
                assert_eq!(headers[header::CONTENT_LENGTH], expected.len().to_string());
                assert_eq!(headers[header::CONTENT_TYPE], DNS_TYPE);
                if cache_control == "no-store" {
                    no_store_replies += 1;
                } else {
                    shared_cache.insert(uri.clone(), (status, body.clone()));
                }
                ((status, body), true)
            };
            assert_eq!(result, (StatusCode::OK, expected));
            if reached_server {
                assert_eq!(log.recv().await.unwrap().ip(), source);
            }
        }

        assert_eq!(no_store_replies, 2);
        assert_eq!(
            cache_hits, 0,
            "view-specific DNS responses must not be shared"
        );
        assert!(
            shared_cache.is_empty(),
            "no-store responses must not enter the cache"
        );
        assert!(log.try_recv().is_err());
        stop.send(()).unwrap();
        listener.await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn doh2_outbound_authenticates_and_bounds_one_wire_exchange() {
    timeout(WINDOW, async {
        let pair = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
        let identity = TlsIdentity::from_der(
            vec![pair.cert.der().clone()],
            PrivateKeyDer::try_from(pair.signing_key.serialize_der()).unwrap(),
        )
        .unwrap();
        let server = TcpListener::bind(loopback()).await.unwrap();
        let local = server.local_addr().unwrap();
        let (stop, wait) = oneshot::channel();
        let (seen, mut log) = mpsc::unbounded_channel();
        let listener = tokio::spawn(async move {
            serve_doh2(
                server,
                &identity,
                IngressLimits::default(),
                echo(seen),
                async {
                    let _ = wait.await;
                },
            )
            .await
            .unwrap();
        });
        let pem = format!(
            "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
            STANDARD.encode(pair.cert.der().as_ref())
        );
        let trusted = TlsTrust::from_doh_pem(pem.as_bytes()).unwrap();
        let uri = format!("https://localhost:{}/dns-query", local.port())
            .parse()
            .unwrap();
        let message = query(61000);
        let result = exchange_doh(
            &trusted,
            OutboundSources::default(),
            local,
            "localhost",
            &uri,
            &message,
            tokio::time::Instant::now() + WINDOW,
        )
        .await
        .unwrap();
        assert_eq!(result, (answer(message), 0));
        let (ingress, name) = log.recv().await.unwrap();
        assert_eq!(ingress.transport, Transport::Doh2);
        assert_eq!(
            name,
            Some(ListenerName::Https {
                host: "localhost".into(),
                port: local.port()
            })
        );
        assert!(log.try_recv().is_err());

        let wrong_uri = format!("https://other.invalid:{}/dns-query", local.port())
            .parse()
            .unwrap();
        let error = exchange_doh(
            &trusted,
            OutboundSources::default(),
            local,
            "other.invalid",
            &wrong_uri,
            &query(61001),
            tokio::time::Instant::now() + WINDOW,
        )
        .await
        .unwrap_err();
        assert_ne!(error.kind(), std::io::ErrorKind::TimedOut);
        assert!(is_tls_certificate_error(&error));
        assert!(!is_tls_certificate_error(
            &std::io::ErrorKind::ConnectionRefused.into()
        ));
        let error = exchange_doh(
            &trusted,
            OutboundSources::default(),
            local,
            "localhost",
            &uri,
            &vec![0; 65536],
            tokio::time::Instant::now() + WINDOW,
        )
        .await
        .unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
        assert!(log.try_recv().is_err());
        stop.send(()).unwrap();
        listener.await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn doh_outbound_uses_bounded_http1_when_h2_is_unavailable() {
    timeout(WINDOW, async {
        for advertise_http1 in [true, false] {
            let pair = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
            let mut config = ServerConfig::builder_with_provider(Arc::new(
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
            if advertise_http1 {
                config.alpn_protocols = vec![b"http/1.1".to_vec()];
            }
            let acceptor = TlsAcceptor::from(Arc::new(config));
            let server = TcpListener::bind(loopback()).await.unwrap();
            let local = server.local_addr().unwrap();
            let message = query(61010);
            let expected = message.clone();
            let task = tokio::spawn(async move {
                let (stream, _) = server.accept().await.unwrap();
                let mut stream = acceptor.accept(stream).await.unwrap();
                let mut request = Vec::new();
                let mut chunk = [0; 1024];
                let header_end = loop {
                    let size = stream.read(&mut chunk).await.unwrap();
                    assert_ne!(size, 0);
                    request.extend_from_slice(&chunk[..size]);
                    assert!(request.len() < 8192);
                    if let Some(position) = request.windows(4).position(|bytes| bytes == b"\r\n\r\n") {
                        break position + 4;
                    }
                };
                while request.len() < header_end + expected.len() {
                    let size = stream.read(&mut chunk).await.unwrap();
                    assert_ne!(size, 0);
                    request.extend_from_slice(&chunk[..size]);
                }
                let headers = String::from_utf8_lossy(&request[..header_end]).to_ascii_lowercase();
                assert!(headers.starts_with("post /dns-query http/1.1\r\n"));
                assert!(headers.contains(&format!("host: localhost:{}\r\n", local.port())));
                assert!(headers.contains("content-type: application/dns-message\r\n"));
                assert!(headers.contains(&format!("content-length: {}\r\n", expected.len())));
                assert_eq!(&request[header_end..header_end + expected.len()], expected);
                let reply = answer(expected);
                let split = reply.len() / 2;
                let mut response = b"HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nAge: 30\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n".to_vec();
                for part in [&reply[..split], &reply[split..]] {
                    response.extend_from_slice(format!("{:X}\r\n", part.len()).as_bytes());
                    response.extend_from_slice(part);
                    response.extend_from_slice(b"\r\n");
                }
                response.extend_from_slice(b"0\r\n\r\n");
                stream.write_all(&response).await.unwrap();
                stream.shutdown().await.unwrap();
            });
            let pem = format!(
                "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
                STANDARD.encode(pair.cert.der().as_ref())
            );
            let trusted = TlsTrust::from_doh_pem(pem.as_bytes()).unwrap();
            let uri = format!("https://localhost:{}/dns-query", local.port())
                .parse()
                .unwrap();
            let result = exchange_doh(
                &trusted,
                OutboundSources::default(),
                local,
                "localhost",
                &uri,
                &message,
                tokio::time::Instant::now() + WINDOW,
            )
            .await
            .unwrap();
            assert_eq!(result, (answer(message), 30));
            task.await.unwrap();
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn doh2_outbound_reports_age_header() {
    timeout(WINDOW, async {
        let pair = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
        let mut config = ServerConfig::builder_with_provider(Arc::new(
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
        config.alpn_protocols = vec![b"h2".to_vec()];
        let acceptor = TlsAcceptor::from(Arc::new(config));
        let listener = TcpListener::bind(loopback()).await.unwrap();
        let peer = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let tls = acceptor.accept(stream).await.unwrap();
            let mut connection = h2::server::handshake(tls).await.unwrap();
            let (request, mut respond) = connection.accept().await.unwrap().unwrap();
            assert_eq!(request.uri().path(), "/dns-query");
            let mut body = request.into_body();
            let mut wire = Vec::new();
            while let Some(chunk) = body.data().await {
                wire.extend_from_slice(&chunk.unwrap());
            }
            let response = Response::builder()
                .status(StatusCode::OK)
                .header(header::CONTENT_TYPE, DNS_TYPE)
                .header(header::AGE, "30")
                .body(())
                .unwrap();
            let mut body = respond.send_response(response, false).unwrap();
            body.send_data(Bytes::from(answer(wire)), true).unwrap();
            while connection.accept().await.is_some() {}
        });
        let trusted = TlsTrust::from_doh_pem(
            format!(
                "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
                STANDARD.encode(pair.cert.der().as_ref())
            )
            .as_bytes(),
        )
        .unwrap();
        let uri = format!("https://localhost:{}/dns-query", peer.port())
            .parse()
            .unwrap();
        let message = query(61011);
        let result = exchange_doh(
            &trusted,
            OutboundSources::default(),
            peer,
            "localhost",
            &uri,
            &message,
            tokio::time::Instant::now() + WINDOW,
        )
        .await
        .unwrap();
        assert_eq!(result, (answer(message), 30));
        server.abort();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn doh_http1_rejects_redirect_wrong_media_and_oversized_body() {
    timeout(WINDOW, async {
        for response in [
            "HTTP/1.1 302 Found\r\nLocation: https://untrusted.invalid/dns-query\r\nContent-Length: 0\r\n\r\n",
            "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 1\r\n\r\nx",
            "HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: 65536\r\n\r\n",
        ] {
            let pair = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
            let mut config = ServerConfig::builder_with_provider(Arc::new(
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
            config.alpn_protocols = vec![b"http/1.1".to_vec()];
            let acceptor = TlsAcceptor::from(Arc::new(config));
            let server = TcpListener::bind(loopback()).await.unwrap();
            let local = server.local_addr().unwrap();
            let task = tokio::spawn(async move {
                let (stream, _) = server.accept().await.unwrap();
                let mut stream = acceptor.accept(stream).await.unwrap();
                let mut request = Vec::new();
                let mut chunk = [0; 1024];
                while !request.windows(4).any(|bytes| bytes == b"\r\n\r\n") {
                    let size = stream.read(&mut chunk).await.unwrap();
                    assert_ne!(size, 0);
                    request.extend_from_slice(&chunk[..size]);
                    assert!(request.len() < 8192);
                }
                stream.write_all(response.as_bytes()).await.unwrap();
                stream.shutdown().await.unwrap();
            });
            let pem = format!(
                "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
                STANDARD.encode(pair.cert.der().as_ref())
            );
            let trusted = TlsTrust::from_doh_pem(pem.as_bytes()).unwrap();
            let uri = format!("https://localhost:{}/dns-query", local.port())
                .parse()
                .unwrap();
            let error = exchange_doh(
                &trusted,
                OutboundSources::default(),
                local,
                "localhost",
                &uri,
                &query(61020),
                tokio::time::Instant::now() + WINDOW,
            )
            .await
            .unwrap_err();
            assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
            task.await.unwrap();
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn doh3_serves_wire_get_and_post_and_rejects_bad_requests_before_dispatch() {
    timeout(WINDOW, async {
        let (identity, cert) = certificate();
        let limits = IngressLimits {
            max_request_bytes: 64,
            ..IngressLimits::default()
        };
        let server = QuicListener::bind(loopback(), QuicProtocol::Doh3, &identity, limits).unwrap();
        let local = server.local_addr().unwrap();
        let (stop, wait) = oneshot::channel();
        let (seen, mut log) = mpsc::unbounded_channel();
        let listener = tokio::spawn(server.serve(echo(seen), async {
            let _ = wait.await;
        }));

        let endpoint = quic_client(cert, b"h3");
        let quic = endpoint.connect(local, "localhost").unwrap().await.unwrap();
        let (mut driver, mut client) = h3::client::new(h3_quinn::Connection::new(quic))
            .await
            .unwrap();
        let driver = tokio::spawn(async move { driver.wait_idle().await });
        let mut incomplete = client
            .send_request(
                Request::post("https://localhost/dns-query")
                    .header(header::CONTENT_TYPE, DNS_TYPE)
                    .body(())
                    .unwrap(),
            )
            .await
            .unwrap();
        incomplete
            .send_data(Bytes::from_static(&[0, 0]))
            .await
            .unwrap();
        incomplete.stop_stream(h3::error::Code::H3_REQUEST_CANCELLED);
        incomplete.stop_sending(h3::error::Code::H3_REQUEST_CANCELLED);
        for HttpCase {
            request,
            data,
            status,
            expected,
        } in http_cases()
        {
            let mut stream = client.send_request(request).await.unwrap();
            if !data.is_empty() {
                stream.send_data(data).await.unwrap();
            }
            stream.finish().await.unwrap();
            let response = stream.recv_response().await.unwrap();
            assert_http(&response, status, expected.len());
            let mut bytes = Vec::new();
            while let Some(mut chunk) = stream.recv_data().await.unwrap() {
                bytes.extend_from_slice(&chunk.copy_to_bytes(chunk.remaining()));
            }
            assert_eq!(bytes, expected);
        }
        assert_ingress(
            &mut log,
            local,
            endpoint.local_addr().unwrap(),
            Transport::Doh3,
            2,
        )
        .await;
        stop.send(()).unwrap();
        listener.await.unwrap().unwrap();
        driver.abort();
        assert!(log.try_recv().is_err());
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn doq_fin_and_message_id_gate_dispatch_on_each_stream() {
    timeout(WINDOW, async {
        let (identity, cert) = certificate();
        let server = QuicListener::bind(loopback(), QuicProtocol::Doq, &identity, IngressLimits::default()).unwrap();
        let local = server.local_addr().unwrap();
        let (stop, wait) = oneshot::channel();
        let (seen, mut log) = mpsc::unbounded_channel();
        let listener = tokio::spawn(server.serve(echo(seen), async {
            let _ = wait.await;
        }));

        let wrong_protocol = quic_client(cert.clone(), b"h3");
        assert!(wrong_protocol.connect(local, "localhost").unwrap().await.is_err());
        let endpoint = quic_client(cert, b"doq");
        let client = endpoint.connect(local, "localhost").unwrap().await.unwrap();
        let (mut first, mut first_reply) = client.open_bi().await.unwrap();
        let (mut second, mut second_reply) = client.open_bi().await.unwrap();
        let mut other_query = query(0);
        other_query[13] = b'y';
        first.write_all(&dns_frame(&query(0))).await.unwrap();
        second.write_all(&dns_frame(&other_query)).await.unwrap();
        second.finish().unwrap();
        assert_eq!(second_reply.read_to_end(512).await.unwrap(), dns_frame(&answer(other_query)));
        assert_ingress(&mut log, local, endpoint.local_addr().unwrap(), Transport::Doq, 1).await;
        assert!(log.try_recv().is_err());
        first.finish().unwrap();
        assert_eq!(first_reply.read_to_end(512).await.unwrap(), dns_frame(&answer(query(0))));
        assert_ingress(&mut log, local, endpoint.local_addr().unwrap(), Transport::Doq, 1).await;
        drop(client);

        let bad_inputs = [
            dns_frame(&query(552)),
            [dns_frame(&query(0)), dns_frame(&query(0))].concat(),
            vec![0, 25, 0, 0],
        ];
        for invalid in bad_inputs {
            let client = endpoint.connect(local, "localhost").unwrap().await.unwrap();
            let (mut send, _) = client.open_bi().await.unwrap();
            send.write_all(&invalid).await.unwrap();
            send.finish().unwrap();
            assert!(matches!(client.closed().await, quinn::ConnectionError::ApplicationClosed(close) if close.error_code == 2u8.into()));
        }
        stop.send(()).unwrap();
        listener.await.unwrap().unwrap();
        assert!(log.try_recv().is_err());
    }).await.unwrap();
}

#[tokio::test]
async fn doq_wildcard_listener_reports_each_connection_destination() {
    timeout(WINDOW, async {
        let (identity, cert) = certificate();
        let server = QuicListener::bind(
            SocketAddr::new(Ipv4Addr::UNSPECIFIED.into(), 0),
            QuicProtocol::Doq,
            &identity,
            IngressLimits::default(),
        )
        .unwrap();
        let local = server.local_addr().unwrap();
        let (stop, wait) = oneshot::channel();
        let (seen, mut log) = mpsc::unbounded_channel();
        let listener = tokio::spawn(server.serve(echo(seen), async {
            let _ = wait.await;
        }));
        let endpoint = quic_client(cert, b"doq");

        for address in ["127.0.0.2", "127.0.0.3"] {
            let destination = SocketAddr::new(address.parse().unwrap(), local.port());
            let connection = endpoint
                .connect(destination, "localhost")
                .unwrap()
                .await
                .unwrap();
            let (mut send, mut receive) = connection.open_bi().await.unwrap();
            let query = query(0);
            send.write_all(&dns_frame(&query)).await.unwrap();
            send.finish().unwrap();
            assert_eq!(
                receive.read_to_end(512).await.unwrap(),
                dns_frame(&answer(query))
            );
            let (ingress, _) = log.recv().await.unwrap();
            assert_eq!(ingress.listener, destination);
        }

        stop.send(()).unwrap();
        listener.await.unwrap().unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn authenticated_doq_egress_frames_and_verifies_the_peer() {
    timeout(WINDOW, async {
        let (identity, cert) = certificate();
        let pem = format!(
            "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
            STANDARD.encode(cert.as_ref())
        );
        let trust = DoqTrust::from_pem(pem.as_bytes()).unwrap();
        let expected_digest: [u8; 32] = sha2::Sha256::digest(pem.as_bytes()).into();
        assert_eq!(trust.digest(), expected_digest);
        let server = QuicListener::bind(
            loopback(),
            QuicProtocol::Doq,
            &identity,
            IngressLimits::default(),
        )
        .unwrap();
        let local = server.local_addr().unwrap();
        let (stop, wait) = oneshot::channel();
        let (seen, mut log) = mpsc::unbounded_channel();
        let listener = tokio::spawn(server.serve(echo(seen), async {
            let _ = wait.await;
        }));
        let request = query(0);
        let result = exchange_doq(
            &trust,
            OutboundSources::default(),
            local,
            "localhost",
            &request,
            tokio::time::Instant::now() + WINDOW,
        )
        .await
        .unwrap();
        assert_eq!(result, answer(request.clone()));
        let (ingress, name) = log.recv().await.unwrap();
        assert_eq!(ingress.listener, local);
        assert_eq!(ingress.transport, Transport::Doq);
        assert_eq!(ingress.peer.ip(), local.ip());
        assert_eq!(name, Some(ListenerName::Tls("localhost".into())));
        assert!(
            exchange_doq(
                &trust,
                OutboundSources::default(),
                local,
                "other.localhost",
                &request,
                tokio::time::Instant::now() + WINDOW,
            )
            .await
            .is_err()
        );
        let (_, unrelated) = certificate();
        let unrelated_pem = format!(
            "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
            STANDARD.encode(unrelated.as_ref())
        );
        let wrong_trust = DoqTrust::from_pem(unrelated_pem.as_bytes()).unwrap();
        assert!(
            exchange_doq(
                &wrong_trust,
                OutboundSources::default(),
                local,
                "localhost",
                &request,
                tokio::time::Instant::now() + WINDOW,
            )
            .await
            .is_err()
        );
        let bad = query(1);
        assert_eq!(
            exchange_doq(
                &trust,
                OutboundSources::default(),
                local,
                "localhost",
                &bad,
                tokio::time::Instant::now() + WINDOW
            )
            .await
            .unwrap_err()
            .kind(),
            std::io::ErrorKind::InvalidData,
        );
        assert!(log.try_recv().is_err());
        stop.send(()).unwrap();
        listener.await.unwrap().unwrap();
    })
    .await
    .unwrap();
}

#[test]
fn rejects_mismatched_certificate_and_key_when_loading_identity() {
    let (_, certificate) = certificate();
    let unrelated = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
    let key = PrivateKeyDer::try_from(unrelated.signing_key.serialize_der()).unwrap();
    let result = TlsIdentity::from_der(vec![certificate], key);
    assert!(matches!(result, Err(error) if error.kind() == std::io::ErrorKind::InvalidInput));
}

#[derive(Default)]
struct PendingLookup {
    entered: tokio::sync::Notify,
    cancelled: tokio::sync::Notify,
}

impl PendingLookup {
    async fn dispatch(self: Arc<Self>, request: ClientRequest) -> Option<Vec<u8>> {
        struct ObserveDrop<'a>(&'a tokio::sync::Notify);

        impl Drop for ObserveDrop<'_> {
            fn drop(&mut self) {
                self.0.notify_one();
            }
        }

        if request.payload.get(13) == Some(&b'c') {
            let _observe = ObserveDrop(&self.cancelled);
            self.entered.notify_one();
            std::future::pending().await
        } else {
            Some(answer(request.payload))
        }
    }
}

fn pending_query() -> Vec<u8> {
    let mut query = query(0);
    query[13] = b'c';
    query
}

#[tokio::test]
async fn doh2_reset_cancels_an_active_lookup_and_connection_stays_usable() {
    timeout(WINDOW, async {
        let (identity, cert) = certificate();
        let server = TcpListener::bind(loopback()).await.unwrap();
        let local = server.local_addr().unwrap();
        let (stop, wait) = oneshot::channel();
        let observer = Arc::new(PendingLookup::default());
        let handler = observer.clone();
        let listener = tokio::spawn(async move {
            serve_doh2(
                server,
                &identity,
                IngressLimits::default(),
                move |request| handler.clone().dispatch(request),
                async {
                    let _ = wait.await;
                },
            )
            .await
            .unwrap();
        });
        let client = tls_client(client_config(cert, b"h2"), local).await.unwrap();
        let (client, connection) = h2::client::handshake(client).await.unwrap();
        let driver = tokio::spawn(connection);

        let pending = format!(
            "https://localhost/dns-query?dns={}",
            URL_SAFE_NO_PAD.encode(pending_query())
        );
        let mut client = client.ready().await.unwrap();
        let (response, mut send) = client
            .send_request(Request::get(pending).body(()).unwrap(), true)
            .unwrap();
        observer.entered.notified().await;
        send.send_reset(h2::Reason::CANCEL);
        assert!(response.await.unwrap_err().is_reset());
        let prompt_cancel = Duration::from_secs(1);
        timeout(prompt_cancel, observer.cancelled.notified())
            .await
            .unwrap();

        let next = format!(
            "https://localhost/dns-query?dns={}",
            URL_SAFE_NO_PAD.encode(query(701))
        );
        let (response, _) = client
            .ready()
            .await
            .unwrap()
            .send_request(Request::get(next).body(()).unwrap(), true)
            .unwrap();
        let mut response = response.await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let mut received = Vec::new();
        while let Some(chunk) = response.body_mut().data().await {
            received.extend_from_slice(&chunk.unwrap());
        }
        assert_eq!(received, answer(query(701)));
        stop.send(()).unwrap();
        listener.await.unwrap();
        driver.abort();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn doq_stop_sending_cancels_an_active_lookup_and_connection_stays_usable() {
    timeout(WINDOW, async {
        let (identity, cert) = certificate();
        let server = QuicListener::bind(
            loopback(),
            QuicProtocol::Doq,
            &identity,
            IngressLimits::default(),
        )
        .unwrap();
        let local = server.local_addr().unwrap();
        let (stop, wait) = oneshot::channel();
        let observer = Arc::new(PendingLookup::default());
        let handler = observer.clone();
        let listener = tokio::spawn(server.serve(
            move |request| handler.clone().dispatch(request),
            async {
                let _ = wait.await;
            },
        ));
        let endpoint = quic_client(cert, b"doq");
        let client = endpoint.connect(local, "localhost").unwrap().await.unwrap();

        let (mut send, mut receive) = client.open_bi().await.unwrap();
        send.write_all(&dns_frame(&pending_query())).await.unwrap();
        send.finish().unwrap();
        observer.entered.notified().await;
        receive.stop(3u8.into()).unwrap();
        timeout(Duration::from_secs(1), observer.cancelled.notified())
            .await
            .unwrap();

        let (mut send, mut receive) = client.open_bi().await.unwrap();
        send.write_all(&dns_frame(&query(0))).await.unwrap();
        send.finish().unwrap();
        assert_eq!(
            receive.read_to_end(512).await.unwrap(),
            dns_frame(&answer(query(0)))
        );
        stop.send(()).unwrap();
        listener.await.unwrap().unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn doh3_stop_sending_cancels_an_active_lookup_and_connection_stays_usable() {
    timeout(WINDOW, async {
        let (identity, cert) = certificate();
        let limits = IngressLimits {
            request_timeout: Duration::from_secs(30),
            ..IngressLimits::default()
        };
        let server = QuicListener::bind(loopback(), QuicProtocol::Doh3, &identity, limits).unwrap();
        let local = server.local_addr().unwrap();
        let (stop, wait) = oneshot::channel();
        let observer = Arc::new(PendingLookup::default());
        let handler = observer.clone();
        let listener = tokio::spawn(server.serve(
            move |request| handler.clone().dispatch(request),
            async {
                let _ = wait.await;
            },
        ));
        let endpoint = quic_client(cert, b"h3");
        let quic = endpoint.connect(local, "localhost").unwrap().await.unwrap();
        let (mut driver, mut client) = h3::client::new(h3_quinn::Connection::new(quic))
            .await
            .unwrap();
        let driver = tokio::spawn(async move { driver.wait_idle().await });

        let pending = format!(
            "https://localhost/dns-query?dns={}",
            URL_SAFE_NO_PAD.encode(pending_query())
        );
        let mut stream = client
            .send_request(Request::get(pending).body(()).unwrap())
            .await
            .unwrap();
        stream.finish().await.unwrap();
        observer.entered.notified().await;
        stream.stop_sending(h3::error::Code::H3_REQUEST_CANCELLED);
        timeout(Duration::from_secs(1), observer.cancelled.notified())
            .await
            .unwrap();

        let next = format!(
            "https://localhost/dns-query?dns={}",
            URL_SAFE_NO_PAD.encode(query(702))
        );
        let mut response = client
            .send_request(Request::get(next).body(()).unwrap())
            .await
            .unwrap();
        response.finish().await.unwrap();
        assert_eq!(
            response.recv_response().await.unwrap().status(),
            StatusCode::OK
        );
        let mut wire = Vec::new();
        while let Some(mut chunk) = response.recv_data().await.unwrap() {
            wire.extend_from_slice(&chunk.copy_to_bytes(chunk.remaining()));
        }
        assert_eq!(wire, answer(query(702)));
        stop.send(()).unwrap();
        listener.await.unwrap().unwrap();
        driver.abort();
    })
    .await
    .unwrap();
}

// S03-EARLY-002. The sole permit cannot be reused until the first task exits.
// Keep the first client open and the handler pending through the deadline.
#[tokio::test]
async fn dot_reclaims_the_last_permit_after_request_timeout() {
    timeout(WINDOW, async {
        let (identity, cert) = certificate();
        let server = TcpListener::bind(loopback()).await.unwrap();
        let local = server.local_addr().unwrap();
        let (stop, wait) = oneshot::channel();
        let observer = Arc::new(PendingLookup::default());
        let handler = observer.clone();
        let limits = IngressLimits {
            slots: std::num::NonZeroUsize::MIN,
            slots_per_peer: std::num::NonZeroUsize::MIN,
            request_timeout: Duration::from_millis(250),
            ..IngressLimits::default()
        };
        let listener = tokio::spawn(async move {
            serve_dot(
                server,
                &identity,
                limits,
                move |request| handler.clone().dispatch(request),
                async {
                    let _ = wait.await;
                },
            )
            .await
            .unwrap();
        });
        let config = client_config(cert, b"dot");
        let mut stalled = tls_client(config.clone(), local).await.unwrap();
        stalled
            .write_all(&dns_frame(&pending_query()))
            .await
            .unwrap();
        observer.entered.notified().await;
        observer.cancelled.notified().await;
        let mut fresh = tls_client(config, local).await.unwrap();
        fresh.write_all(&dns_frame(&query(2))).await.unwrap();
        let expected = dns_frame(&answer(query(2)));
        let mut result = vec![0; expected.len()];
        fresh.read_exact(&mut result).await.unwrap();
        assert_eq!(result, expected);
        stop.send(()).unwrap();
        listener.await.unwrap();
    })
    .await
    .unwrap();
}

#[cfg(target_os = "linux")]
#[path = "encrypted/pressure.rs"]
mod pressure;
