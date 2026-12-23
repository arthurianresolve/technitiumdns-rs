//! S03-PQ-TLS-005: enforce native TLS policy through daemon routing and real peers.
#![cfg(target_os = "linux")]

use std::io::{BufRead, BufReader};
use std::net::{Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, mpsc};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::{Engine as _, engine::general_purpose::STANDARD};
use hickory_proto::op::{Edns, Message, OpCode, Query, ResponseCode};
use hickory_proto::rr::rdata::A;
use hickory_proto::rr::rdata::opt::{ClientSubnet, EdnsCode, EdnsOption};
use hickory_proto::rr::{Name, RData, Record, RecordType};
use rustls::pki_types::PrivateKeyDer;
use serde_json::json;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::UdpSocket;
use tokio::sync::oneshot;
use tokio::time::timeout;

const WAIT: Duration = Duration::from_secs(5);
const NAME: &str = "a.hybrid.example.";
const ECS_NAME: &str = "ecs-dot.lab.example.";

struct Daemon(Child);

impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Self {
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let sequence = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "tdns-native-hybrid-{}-{stamp}-{sequence}",
            std::process::id()
        ));
        std::fs::create_dir(&path)
            .unwrap_or_else(|error| panic!("scratch directory {}: {error}", path.display()));
        Self(path)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[derive(Clone, Copy, Debug)]
enum Route {
    Default,
    Conditional,
    Named,
    Ecs,
}

#[derive(Clone, Copy, PartialEq, Debug)]
enum PeerPolicy {
    Hybrid,
    Classical,
    Tls12Only,
    WrongName,
    Untrusted,
}

#[derive(Debug)]
enum Observation {
    Rejected,
    Query {
        group: rustls::NamedGroup,
        version: rustls::ProtocolVersion,
    },
}

fn start(scratch: &Scratch, require_hybrid: bool, named: bool) -> (Daemon, SocketAddr) {
    let mut command = Command::new(env!("CARGO_BIN_EXE_tdnsd"));
    command
        .args([
            "--admin-listen",
            "127.0.0.1:0",
            "--dns-listen",
            "127.0.0.1:0",
        ])
        .arg("--resolver-config")
        .arg(scratch.0.join("resolver.json"))
        .env("SSL_CERT_FILE", scratch.0.join("ca.pem"))
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit());
    if require_hybrid {
        command.arg("--tls-require-hybrid");
    }
    if named {
        command
            .arg("--authority-config")
            .arg(scratch.0.join("authority.json"));
    }
    let mut daemon = Daemon(command.spawn().unwrap());
    let stdout = daemon.0.stdout.take().unwrap();
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        for line in BufReader::new(stdout).lines() {
            let line = line.unwrap();
            if let Some(address) = line.strip_prefix("DNS listening on ") {
                let _ = tx.send(address.parse().unwrap());
                break;
            }
        }
    });
    let address = rx
        .recv_timeout(WAIT)
        .expect("native hybrid daemon did not become ready");
    (daemon, address)
}

async fn query(client: &UdpSocket, server: SocketAddr, id: u16, ecs: Option<Ipv4Addr>) -> Message {
    let mut query = Message::query();
    query.metadata.id = id;
    query.metadata.recursion_desired = true;
    let name = if ecs.is_some() { ECS_NAME } else { NAME };
    query.add_query(Query::query(Name::from_ascii(name).unwrap(), RecordType::A));
    if let Some(address) = ecs {
        let mut edns = Edns::new();
        edns.set_max_payload(1232);
        edns.options_mut()
            .insert(EdnsOption::Subnet(ClientSubnet::new(address.into(), 32, 0)));
        query.set_edns(edns);
    }
    client
        .send_to(&query.to_vec().unwrap(), server)
        .await
        .unwrap();
    let mut bytes = [0; 4096];
    let (size, from) = timeout(WAIT, client.recv_from(&mut bytes))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(from, server);
    let reply = Message::from_vec(&bytes[..size]).unwrap();
    assert_eq!(reply.metadata.id, id);
    assert_eq!(reply.queries, query.queries);
    reply
}

fn answer(bytes: &[u8], ecs: bool) -> Vec<u8> {
    let query = Message::from_vec(bytes).unwrap();
    assert_eq!(
        query.queries[0].name().to_ascii(),
        if ecs { ECS_NAME } else { NAME }
    );
    assert_eq!(query.queries[0].query_type(), RecordType::A);
    let mut response = Message::response(query.metadata.id, OpCode::Query);
    response.queries.clone_from(&query.queries);
    response.metadata.recursion_available = true;
    response.add_answer(Record::from_rdata(
        query.queries[0].name().clone(),
        60,
        RData::A(A([192, 0, 2, if ecs { 41 } else { 55 }].into())),
    ));
    if ecs {
        let Some(EdnsOption::Subnet(subnet)) = query
            .edns
            .as_ref()
            .and_then(|e| e.options().get(EdnsCode::Subnet))
        else {
            panic!("native hybrid ECS variant omitted the prefix");
        };
        assert!(query.edns.as_ref().unwrap().flags().dnssec_ok);
        assert_eq!(subnet.addr().to_string(), "198.51.100.0");
        assert_eq!((subnet.source_prefix(), subnet.scope_prefix()), (24, 0));
        let mut edns = Edns::new();
        edns.options_mut()
            .insert(EdnsOption::Subnet(ClientSubnet::new(subnet.addr(), 24, 24)));
        response.set_edns(edns);
    }
    response.to_vec().unwrap()
}

async fn trial(mode: &str, route: Route, require_hybrid: bool, peer_policy: PeerPolicy) {
    for configured in [false, true] {
        trial_with_pool(mode, route, require_hybrid, peer_policy, configured).await;
    }
}

async fn trial_with_pool(
    mode: &str,
    route: Route,
    require_hybrid: bool,
    peer_policy: PeerPolicy,
    configured: bool,
) {
    let classical = matches!(peer_policy, PeerPolicy::Classical | PeerPolicy::Tls12Only);
    let bad_name = peer_policy == PeerPolicy::WrongName;
    let untrusted = peer_policy == PeerPolicy::Untrusted;
    let version = if peer_policy == PeerPolicy::Tls12Only {
        &rustls::version::TLS12
    } else {
        &rustls::version::TLS13
    };
    let scratch = Scratch::new();
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
    let trusted = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
    let ca = if untrusted {
        trusted.cert.der()
    } else {
        cert.cert.der()
    };
    std::fs::write(
        scratch.0.join("ca.pem"),
        format!(
            "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
            STANDARD.encode(ca)
        ),
    )
    .unwrap();

    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    provider.kx_groups = if classical {
        vec![rustls::crypto::aws_lc_rs::kx_group::X25519]
    } else {
        vec![rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768]
    };
    let mut config = rustls::ServerConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[version])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![cert.cert.der().clone()],
            PrivateKeyDer::try_from(cert.signing_key.serialize_der()).unwrap(),
        )
        .unwrap();
    config.alpn_protocols = vec![if mode == "https" {
        b"h2".to_vec()
    } else {
        b"dot".to_vec()
    }];
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
    let (listener, plain_guard) = tdns_transport::bind_dns("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    let listener = Arc::new(listener);
    let cold_listener = listener.clone();
    let address = listener.local_addr().unwrap();
    let ecs = matches!(route, Route::Ecs);
    let (observed, observation) = oneshot::channel();
    let https = mode == "https";
    let peer = tokio::spawn(async move {
        let (stream, from) = timeout(WAIT, cold_listener.accept())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(from.ip().to_string(), "127.0.0.22");
        let mut stream = match timeout(WAIT, acceptor.accept(stream)).await.unwrap() {
            Ok(stream) => stream,
            Err(_) => {
                observed.send(Observation::Rejected).unwrap();
                return;
            }
        };
        let tls = stream.get_ref().1;
        let group = tls.negotiated_key_exchange_group().unwrap().name();
        let version = tls.protocol_version().unwrap();
        assert_eq!(
            tls.server_name(),
            Some(if bad_name {
                "wrong.example"
            } else {
                "localhost"
            })
        );
        if https {
            assert_eq!(tls.alpn_protocol(), Some(b"h2".as_slice()));
            let mut connection = h2::server::handshake(stream).await.unwrap();
            let (request, mut respond) = connection.accept().await.unwrap().unwrap();
            assert_eq!(request.uri().path(), "/dns-query");
            assert_eq!(request.method(), http::Method::POST);
            assert_eq!(request.uri().host(), Some("localhost"));
            assert_eq!(request.headers()["content-type"], "application/dns-message");
            assert_eq!(request.headers()["accept"], "application/dns-message");
            let mut body = request.into_body();
            let mut bytes = Vec::new();
            while let Some(chunk) = body.data().await {
                bytes.extend_from_slice(&chunk.unwrap());
            }
            let reply = http::Response::builder()
                .header("content-type", "application/dns-message")
                .body(())
                .unwrap();
            respond
                .send_response(reply, false)
                .unwrap()
                .send_data(bytes::Bytes::from(answer(&bytes, ecs)), true)
                .unwrap();
            observed
                .send(Observation::Query { group, version })
                .unwrap();
            assert!(
                !matches!(connection.accept().await, Some(Ok(_))),
                "warm answer opened another HTTP/2 stream"
            );
        } else {
            let length = stream.read_u16().await.unwrap();
            let mut bytes = vec![0; usize::from(length)];
            stream.read_exact(&mut bytes).await.unwrap();
            let reply = answer(&bytes, ecs);
            stream
                .write_u16(u16::try_from(reply.len()).unwrap())
                .await
                .unwrap();
            stream.write_all(&reply).await.unwrap();
            stream.flush().await.unwrap();
            observed
                .send(Observation::Query { group, version })
                .unwrap();
            // A warm result must not need a second application query.
            let mut bytes = [0; 2];
            match stream.read(&mut bytes).await {
                Ok(0) => {}
                Err(error) if error.kind() == std::io::ErrorKind::UnexpectedEof => {}
                other => panic!("warm answer reopened upstream work: {other:?}"),
            }
        }
    });

    let mut target = json!({"mode":mode,"address":address,"source":"127.0.0.22","tls_name":if bad_name {"wrong.example"} else {"localhost"},"validate":false,"ecs":ecs});
    if configured {
        target["connection_pool"] = json!({"maxConnections":1,"maxIdle":1});
    }
    let unused_peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let unused = json!({"mode":"udp","address":unused_peer.local_addr().unwrap(),"validate":false});
    let view = match route {
        Route::Default | Route::Ecs => json!({"clients":"127.0.0.0/8","default":target}),
        Route::Conditional => {
            json!({"clients":"127.0.0.0/8","default":unused,"rules":[{"domains":["*.hybrid.example"],"target":target}]})
        }
        Route::Named => {
            json!({"clients":"127.0.0.0/8","default":unused,"forwarders":[{"name":"secure","target":target}]})
        }
    };
    std::fs::write(
        scratch.0.join("resolver.json"),
        json!({"views":[view]}).to_string(),
    )
    .unwrap();
    let named = matches!(route, Route::Named);
    if named {
        std::fs::write(scratch.0.join("authority.json"), json!({"generation":1,"zones":[{"origin":"hybrid.example.","serial":1,"forwarder":"secure","records":[]}]}).to_string()).unwrap();
    }
    let (daemon, dns) = start(&scratch, require_hybrid, named);
    let client = UdpSocket::bind("127.0.0.31:0").await.unwrap();
    let success = !(require_hybrid && classical || bad_name || untrusted);
    for (id, host) in [(0x5101, 77), (0x5102, 99)] {
        let client_ecs = ecs.then_some(Ipv4Addr::new(198, 51, 100, host));
        let reply = query(&client, dns, id, client_ecs).await;
        if success {
            assert_eq!(
                reply.metadata.response_code,
                ResponseCode::NoError,
                "{mode} {route:?}"
            );
            assert_eq!(
                reply.answers[0].data,
                RData::A(A([192, 0, 2, if ecs { 41 } else { 55 }].into()))
            );
            if let Some(address) = client_ecs {
                let options = reply
                    .edns
                    .as_ref()
                    .unwrap()
                    .options()
                    .get_all(EdnsCode::Subnet);
                assert_eq!(
                    options,
                    [&EdnsOption::Subnet(ClientSubnet::new(
                        address.into(),
                        32,
                        24
                    ))]
                );
                assert_eq!(reply.answers[0].ttl, 60);
            }
        } else {
            assert_eq!(
                reply.metadata.response_code,
                ResponseCode::ServFail,
                "{mode} {route:?}"
            );
            assert!(reply.answers.is_empty());
        }
    }
    let observed = timeout(WAIT, observation).await.unwrap().unwrap();
    match observed {
        Observation::Query { group, version } => {
            assert!(success, "rejected policy reached application DNS");
            assert_eq!(
                version,
                if peer_policy == PeerPolicy::Tls12Only {
                    rustls::ProtocolVersion::TLSv1_2
                } else {
                    rustls::ProtocolVersion::TLSv1_3
                }
            );
            assert_eq!(
                group,
                if classical {
                    rustls::NamedGroup::X25519
                } else {
                    rustls::NamedGroup::X25519MLKEM768
                }
            );
        }
        Observation::Rejected => assert!(!success, "valid peer handshake failed"),
    }
    if ecs && success {
        assert!(
            timeout(Duration::from_millis(100), listener.accept())
                .await
                .is_err(),
            "warm ECS read opened another encrypted connection"
        );
    }
    for socket in [&plain_guard, &unused_peer] {
        assert!(
            matches!(socket.try_recv_from(&mut [0; 4096]), Err(error) if error.kind() == std::io::ErrorKind::WouldBlock),
            "encrypted route fell back to plain DNS or another route"
        );
    }
    drop(daemon);
    if success {
        timeout(WAIT, peer).await.unwrap().unwrap();
    } else {
        peer.await.unwrap();
    }
}

#[tokio::test]
async fn s03_pq_tls_005_native_dot_enforces_hybrid_across_routes_and_ecs() {
    for route in [Route::Default, Route::Conditional, Route::Named, Route::Ecs] {
        trial("tls", route, true, PeerPolicy::Hybrid).await;
        trial("tls", route, true, PeerPolicy::Classical).await;
    }
    trial("tls", Route::Default, false, PeerPolicy::Classical).await;
    trial("tls", Route::Default, false, PeerPolicy::Tls12Only).await;
    trial("tls", Route::Default, true, PeerPolicy::Tls12Only).await;
    trial("tls", Route::Default, true, PeerPolicy::WrongName).await;
    trial("tls", Route::Default, true, PeerPolicy::Untrusted).await;
}

#[tokio::test]
async fn s03_pq_tls_005_native_doh_enforces_hybrid_across_routes() {
    for route in [Route::Default, Route::Conditional, Route::Named, Route::Ecs] {
        trial("https", route, true, PeerPolicy::Hybrid).await;
        trial("https", route, true, PeerPolicy::Classical).await;
    }
    trial("https", Route::Ecs, false, PeerPolicy::Classical).await;
    trial("https", Route::Ecs, true, PeerPolicy::WrongName).await;
    trial("https", Route::Ecs, true, PeerPolicy::Untrusted).await;
    trial("https", Route::Default, false, PeerPolicy::Classical).await;
    trial("https", Route::Default, false, PeerPolicy::Tls12Only).await;
    trial("https", Route::Default, true, PeerPolicy::Tls12Only).await;
    trial("https", Route::Default, true, PeerPolicy::WrongName).await;
    trial("https", Route::Default, true, PeerPolicy::Untrusted).await;
}

#[tokio::test]
async fn s03_pq_tls_005_native_udp_keeps_plain_route_with_hybrid_flag() {
    let scratch = Scratch::new();
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    std::fs::write(
        scratch.0.join("resolver.json"),
        json!({"views":[{"clients":"127.0.0.0/8","default":{
            "mode":"udp","address":socket.local_addr().unwrap(),"validate":false
        }}]})
        .to_string(),
    )
    .unwrap();
    let peer = tokio::spawn(async move {
        let mut bytes = [0; 4096];
        let (size, from) = timeout(WAIT, socket.recv_from(&mut bytes))
            .await
            .unwrap()
            .unwrap();
        socket
            .send_to(&answer(&bytes[..size], false), from)
            .await
            .unwrap();
    });
    let (daemon, dns) = start(&scratch, true, false);
    let client = UdpSocket::bind("127.0.0.31:0").await.unwrap();
    for id in [0x5520, 0x5521] {
        let reply = query(&client, dns, id, None).await;
        assert_eq!(reply.metadata.response_code, ResponseCode::NoError);
        assert_eq!(reply.answers[0].data, RData::A(A([192, 0, 2, 55].into())));
    }
    peer.await.unwrap();
    drop(daemon);
}
