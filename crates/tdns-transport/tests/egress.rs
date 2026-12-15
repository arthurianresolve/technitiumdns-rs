#![cfg(target_os = "linux")]

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6};
use std::process::Command;
use std::sync::Arc;
use std::time::Duration;

use rustls::pki_types::{CertificateDer, ServerName, pem::PemObject};
use rustls::{ClientConfig, RootCertStore};
use tdns_transport::{IngressLimits, OutboundSources, serve_udp};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::UdpSocket;
use tokio::sync::oneshot;
use tokio::time::{Instant, timeout};
use tokio_rustls::TlsConnector;

const WINDOW: Duration = Duration::from_secs(2);
const IP_QUERY_PORT: u16 = 54040;
const INGRESS_PORT: u16 = 54041;
const DOT_PORT: u16 = 54042;

fn deadline() -> Instant {
    Instant::now() + WINDOW
}

fn query(id: u16) -> Vec<u8> {
    let name = id.to_string();
    let mut packet = vec![0; 12];
    packet[..2].copy_from_slice(&id.to_be_bytes());
    packet[2] = 1;
    packet[5] = 1;
    packet.push(name.len() as u8);
    packet.extend_from_slice(name.as_bytes());
    packet.extend_from_slice(b"\x07example\0\0\x01\0\x01");
    packet
}

fn assert_reply(mut expected: Vec<u8>, received: &[u8]) {
    expected[2] |= 0x80;
    assert_eq!(received, expected);
}

async fn udp_query(socket: &UdpSocket, id: u16) {
    let packet = query(id);
    socket.send(&packet).await.unwrap();
    let mut response = [0; 512];
    let size = timeout(WINDOW, socket.recv(&mut response))
        .await
        .unwrap()
        .unwrap();
    assert_reply(packet, &response[..size]);
}

async fn stream_query(stream: &mut (impl AsyncRead + AsyncWrite + Unpin), id: u16) {
    let packet = query(id);
    stream
        .write_u16(u16::try_from(packet.len()).unwrap())
        .await
        .unwrap();
    stream.write_all(&packet).await.unwrap();
    let len = timeout(WINDOW, stream.read_u16()).await.unwrap().unwrap();
    assert_eq!(usize::from(len), packet.len());
    let mut response = vec![0; usize::from(len)];
    timeout(WINDOW, stream.read_exact(&mut response))
        .await
        .unwrap()
        .unwrap();
    assert_reply(packet, &response);
}

fn tls_connector() -> TlsConnector {
    let pem = std::fs::read(std::env::var_os("TDNS_EGRESS_CERT").unwrap()).unwrap();
    let cert = CertificateDer::from_pem_slice(&pem).unwrap();
    let mut roots = RootCertStore::empty();
    roots.add(cert).unwrap();
    let mut config = ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_root_certificates(roots)
    .with_no_client_auth();
    config.alpn_protocols.push(b"dot".to_vec());
    TlsConnector::from(Arc::new(config))
}

#[derive(Clone, Copy)]
struct Lab {
    base: u16,
    upstream: IpAddr,
    a: IpAddr,
    b: IpAddr,
}

impl Lab {
    fn addr(self, ip: IpAddr) -> OutboundSources {
        match ip {
            IpAddr::V4(ip) => OutboundSources::new(Some(ip), None).unwrap(),
            IpAddr::V6(ip) => {
                OutboundSources::new(None, Some(SocketAddrV6::new(ip, 0, 0, 0))).unwrap()
            }
        }
    }

    fn set_b(self, active: bool) {
        let verb = if active { "add" } else { "del" };
        let prefix = if self.b.is_ipv4() { 24 } else { 64 };
        let cidr = format!("{}/{prefix}", self.b);
        let mut cmd = Command::new("ip");
        cmd.args(["address", verb, &cidr, "dev", "tdns-node"]);
        if active && self.b.is_ipv6() {
            cmd.arg("nodad");
        }
        assert!(cmd.status().unwrap().success());
    }

    async fn run(self, tls: &TlsConnector, restart: bool) {
        let upstream = SocketAddr::new(self.upstream, IP_QUERY_PORT);
        let encrypted = SocketAddr::new(self.upstream, DOT_PORT);
        let name = ServerName::try_from("egress.example").unwrap();
        let base = self.base;
        let endpoint = SocketAddr::new(self.a, INGRESS_PORT);
        let ingress = UdpSocket::bind(endpoint).await.unwrap();
        let local = UdpSocket::bind(SocketAddr::new(self.a, 0)).await.unwrap();
        local.connect(endpoint).await.unwrap();
        let fixed_peer = local.local_addr().unwrap();
        let (stop, finished) = oneshot::channel();
        let inlet = tokio::spawn(serve_udp(
            ingress,
            IngressLimits::default(),
            move |request| async move {
                assert_eq!(request.ingress.peer, fixed_peer);
                assert_eq!(request.ingress.listener, endpoint);
                let mut answer = request.payload;
                answer[2] |= 0x80;
                Some(answer)
            },
            async {
                let _ = finished.await;
            },
        ));
        udp_query(&local, base).await;
        let a = self.addr(self.a);
        let b = self.addr(self.b);
        if !restart {
            let mut live_tcp = a.connect_tcp(upstream, deadline()).await.unwrap();
            let mut live_dot = a
                .connect_dot(encrypted, name.clone(), tls, deadline())
                .await
                .unwrap();
            stream_query(&mut live_tcp, base + 1).await;
            udp_query(
                &a.connect_udp(upstream, deadline()).await.unwrap(),
                base + 2,
            )
            .await;
            stream_query(&mut live_dot, base + 3).await;

            // Changing the selected snapshot affects new sockets. Existing sessions are reused.
            stream_query(&mut live_tcp, base + 4).await;
            stream_query(&mut live_dot, base + 5).await;
            exchange_all(b, upstream, encrypted, tls, base + 6).await;
            udp_query(&local, base).await;

            self.set_b(false);
            let unavailable = [
                (
                    "udp",
                    b.connect_udp(upstream, deadline()).await.unwrap_err(),
                ),
                (
                    "tcp",
                    b.connect_tcp(upstream, deadline()).await.unwrap_err(),
                ),
                (
                    "dot",
                    b.connect_dot(encrypted, name, tls, deadline())
                        .await
                        .unwrap_err(),
                ),
            ];
            for (offset, (protocol, error)) in unavailable.into_iter().enumerate() {
                let id = base + 18 + u16::try_from(offset).unwrap();
                assert_eq!(error.kind(), io::ErrorKind::AddrNotAvailable);
                println!(
                    r#"{{"query":{id},"protocol":"{protocol}","socket_error":"{:?}"}}"#,
                    error.kind(),
                );
            }
            exchange_all(
                OutboundSources::default(),
                upstream,
                encrypted,
                tls,
                base + 9,
            )
            .await;
            udp_query(&local, base).await;
            self.set_b(true);
        }
        exchange_all(
            b,
            upstream,
            encrypted,
            tls,
            base + if restart { 15 } else { 12 },
        )
        .await;
        udp_query(&local, base).await;
        stop.send(()).unwrap();
        inlet.await.unwrap().unwrap();
    }
}

async fn exchange_all(
    source: OutboundSources,
    upstream: SocketAddr,
    encrypted: SocketAddr,
    tls: &TlsConnector,
    id: u16,
) {
    let name = ServerName::try_from("egress.example").unwrap();
    udp_query(&source.connect_udp(upstream, deadline()).await.unwrap(), id).await;
    stream_query(
        &mut source.connect_tcp(upstream, deadline()).await.unwrap(),
        id + 1,
    )
    .await;
    stream_query(
        &mut source
            .connect_dot(encrypted, name, tls, deadline())
            .await
            .unwrap(),
        id + 2,
    )
    .await;
}

#[tokio::test]
#[ignore = "requires two network namespaces; run tools/transport/check_egress.sh"]
async fn source_rotation_against_controlled_peer() {
    let namespace = std::fs::read_link("/proc/self/ns/net").unwrap();
    assert_eq!(
        std::env::var_os("TDNS_EGRESS_NS").as_deref(),
        Some(namespace.as_os_str()),
    );
    let tls = tls_connector();
    let restart = std::env::var_os("TDNS_EGRESS_RESTART").is_some();
    let phase = if restart { "restart" } else { "rotate" };
    println!(r#"{{"process":{},"phase":"{phase}"}}"#, std::process::id());
    for (base, upstream, a, b) in [
        (1000, "192.0.2.200", "192.0.2.10", "192.0.2.11"),
        (
            2000,
            "2001:db8:31::200",
            "2001:db8:31::10",
            "2001:db8:31::11",
        ),
    ] {
        let lab = Lab {
            base,
            upstream: upstream.parse().unwrap(),
            a: a.parse().unwrap(),
            b: b.parse().unwrap(),
        };
        timeout(Duration::from_secs(30), lab.run(&tls, restart))
            .await
            .unwrap();
    }
}

#[tokio::test]
async fn unspecified_or_multicast_source_is_invalid_and_loopback_uses_kernel_routing() {
    assert!(OutboundSources::new(Some(Ipv4Addr::UNSPECIFIED), None).is_err());
    let multicast = SocketAddrV6::new("ff02::1".parse::<Ipv6Addr>().unwrap(), 0, 0, 0);
    assert!(OutboundSources::new(None, Some(multicast)).is_err());

    let source = OutboundSources::new(Some(Ipv4Addr::new(192, 0, 2, 1)), None).unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut mapped: SocketAddr = "[::ffff:127.0.0.1]:0".parse().unwrap();
    mapped.set_port(listener.local_addr().unwrap().port());
    let client = source.connect_tcp(mapped, deadline()).await.unwrap();
    let (_, peer) = listener.accept().await.unwrap();
    assert_eq!(peer, client.local_addr().unwrap());
    assert_eq!(peer.ip(), Ipv4Addr::LOCALHOST);
}

#[tokio::test]
async fn expired_egress_deadline_rejects_a_fresh_socket() {
    let source = OutboundSources::default();
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let deadline = Instant::now() - Duration::from_secs(1);
    let expired = source
        .connect_udp(socket.local_addr().unwrap(), deadline)
        .await;
    assert_eq!(expired.unwrap_err().kind(), io::ErrorKind::TimedOut);
}

#[tokio::test]
async fn expired_egress_deadline_does_not_open_a_tcp_connection() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let deadline = Instant::now() - Duration::from_secs(1);
    let expired = OutboundSources::default()
        .connect_tcp(listener.local_addr().unwrap(), deadline)
        .await;
    assert_eq!(expired.unwrap_err().kind(), io::ErrorKind::TimedOut);
    assert!(
        timeout(Duration::from_millis(100), listener.accept())
            .await
            .is_err()
    );
}
