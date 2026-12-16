//! S02-DECODE-001/002. Exercise the dispatcher through loopback sockets.

use std::{
    net::Ipv4Addr,
    sync::{Arc, Mutex},
    time::Duration,
};

use hickory_proto::op::{Message, MessageType};
use tdns_engine::{Control, Dispatcher, ForwardRoute, Lookup, Resolve};
use tdns_testkit::dns_fixtures::{fixture_soa, put_rr};
use tdns_transport::{Ingress, IngressLimits, Transport, bind_dns, serve_tcp, serve_udp};
use tdns_wire::datagram::{Datagram, ResponseCode};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpStream, UdpSocket},
    sync::oneshot,
    time::timeout,
};

type Event = (&'static str, Transport, u16);

#[derive(Clone, Default)]
struct Trace(Arc<Mutex<Vec<Event>>>);

impl Trace {
    fn record(&self, stage: &'static str, query: &Datagram, ingress: Ingress) {
        self.0
            .lock()
            .unwrap()
            .push((stage, ingress.transport, query.id()));
    }
}

impl Lookup for Trace {
    async fn lookup(&self, query: &Datagram, ingress: Ingress) -> Option<Datagram> {
        self.record("authority", query, ingress);
        None
    }
}

impl Resolve for Trace {
    async fn resolve(
        &self,
        query: &Datagram,
        ingress: Ingress,
        _: Option<ForwardRoute<'_>>,
    ) -> Option<Datagram> {
        self.record("resolver", query, ingress);
        Some(query.reply(ResponseCode::NoError, true, 1232))
    }
}

enum Client {
    Udp(UdpSocket),
    Tcp(TcpStream),
}

impl Client {
    async fn exchange(&mut self, packet: &[u8]) -> Message {
        let mut bytes = [0; 512];
        let len = match self {
            Self::Udp(socket) => {
                assert_eq!(socket.send(packet).await.unwrap(), packet.len());
                socket.recv(&mut bytes).await.unwrap()
            }
            Self::Tcp(stream) => {
                let prefix = u16::try_from(packet.len()).unwrap().to_be_bytes();
                stream
                    .write_all(&[&prefix[..], packet].concat())
                    .await
                    .unwrap();
                let len = usize::from(stream.read_u16().await.unwrap());
                stream.read_exact(&mut bytes[..len]).await.unwrap();
                len
            }
        };
        let reply = Message::from_vec(&bytes[..len]).unwrap();
        assert_eq!(reply.metadata.id.to_be_bytes(), packet[..2]);
        assert_eq!(reply.metadata.message_type, MessageType::Response);
        reply
    }
}

fn query(data: &[u8], compressed: bool) -> Vec<u8> {
    let mut packet = fixture_soa("zone", false).query;
    packet[2] = 1; // RD so a successful query reaches both lookup and resolution.
    packet[11] = 2;
    let name_len = packet.len() - 12 - 4;
    put_rr(&mut packet, "zone.example", 65_003, data);
    let next = packet.len();
    put_rr(&mut packet, "zone.example", 1, &[192, 0, 2, 19]);
    if compressed {
        packet.splice(next..next + name_len, [0xc0, 12]);
    }
    packet
}

async fn check_transport(transport: Transport) {
    let trace = Trace::default();
    let mut dispatcher = Dispatcher::new(trace.clone(), trace.clone(), |_| true, 1232).unwrap();
    let control = trace.clone();
    dispatcher.add_controller(move |q, i| {
        control.record("controller", q, i);
        Control::Continue
    });
    let post = trace.clone();
    dispatcher.add_postprocessor(move |q, i, reply| {
        post.record("postprocessor", q, i);
        Some(reply)
    });
    let dispatcher = Arc::new(dispatcher);
    let handler = move |request| {
        let dispatcher = dispatcher.clone();
        async move { dispatcher.dispatch(request).await }
    };

    let (tcp, udp) = bind_dns((Ipv4Addr::LOCALHOST, 0).into()).await.unwrap();
    let addr = tcp.local_addr().unwrap();
    let (stop, wait) = oneshot::channel();
    let shutdown = async {
        let _ = wait.await;
    };
    let limits = IngressLimits::default();
    let (server, mut client) = match transport {
        Transport::Udp => {
            let client = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
            client.connect(addr).await.unwrap();
            (
                tokio::spawn(serve_udp(udp, limits, handler, shutdown)),
                Client::Udp(client),
            )
        }
        Transport::Tcp => {
            let task = tokio::spawn(serve_tcp(tcp, limits, handler, shutdown));
            (task, Client::Tcp(TcpStream::connect(addr).await.unwrap()))
        }
        _ => unreachable!(),
    };

    // A readable header lets us wait for a positive FORMERR observation.
    // The TCP length prefix always covers the bytes actually sent.
    let expected = Message::from_vec(&fixture_soa("zone", false).query).unwrap();
    let mut id = 0u16;
    for data in [b"".as_slice(), b"x"] {
        for compressed in [false, true] {
            let mut good = query(data, compressed);
            let mut truncated_owner = good.clone();
            // Remove the final owner octet, RR fields and four address bytes.
            truncated_owner.truncate(good.len() - 1 - 10 - 4);
            let mut truncated_rdata = good.clone();
            truncated_rdata.pop();
            let mut wrong_count = good.clone();
            wrong_count[11] += 1;
            let mut trailing = good.clone();
            trailing.push(0);
            for mut bad in [truncated_owner, truncated_rdata, wrong_count, trailing] {
                id += 1;
                bad[..2].copy_from_slice(&id.to_be_bytes());
                let error = client.exchange(&bad).await;
                assert_eq!(error.metadata.response_code, ResponseCode::FormErr);
                assert!(error.queries.is_empty());
                assert!(trace.0.lock().unwrap().is_empty());

                // Keep using the exact same UDP socket or TCP stream.
                id += 1;
                good[..2].copy_from_slice(&id.to_be_bytes());
                let reply = client.exchange(&good).await;
                assert_eq!(reply.metadata.response_code, ResponseCode::NoError);
                assert_eq!(reply.queries, expected.queries);
                let mut events = trace.0.lock().unwrap();
                assert_eq!(
                    *events,
                    ["controller", "authority", "resolver", "postprocessor"]
                        .map(|stage| (stage, transport, id))
                );
                events.clear();
            }
        }
    }
    stop.send(()).unwrap();
    server.await.unwrap().unwrap();
    assert!(trace.0.lock().unwrap().is_empty());
}

#[tokio::test]
async fn q036_invalid_dns_skips_handlers_and_keeps_udp_and_tcp_usable() {
    for transport in [Transport::Udp, Transport::Tcp] {
        timeout(Duration::from_secs(5), check_transport(transport))
            .await
            .unwrap();
    }
}

// Run in isolation with --ignored --exact q036_decode_peak_rss --nocapture.
// Linux VmHWM measures process-wide peak RSS. The local growth threshold
// includes test overhead and cannot identify individual heap allocations.
#[cfg(target_os = "linux")]
#[test]
#[ignore = "development-only process memory observation with Linux procfs"]
fn q036_decode_peak_rss() {
    fn peak_kib() -> usize {
        let status = std::fs::read_to_string("/proc/self/status").unwrap();
        let value = status
            .lines()
            .find_map(|line| line.strip_prefix("VmHWM:"))
            .unwrap();
        let kib = value.trim().strip_suffix(" kB").unwrap().parse().unwrap();
        assert!(kib > 0);
        kib
    }

    const BATCHES: usize = 256;
    const GROWTH_LIMIT_KIB: usize = 8 * 1024;
    let limit = usize::from(IngressLimits::default().max_request_bytes);
    let mut packet = query(&[], true);
    // Fill one admitted request with ordinary additional records.
    for _ in 0..128 {
        put_rr(&mut packet, "zone.example", 1, &[192, 0, 2, 19]);
    }
    let rdlength = put_rr(&mut packet, "zone.example", 65_003, &[]);
    let padding = u16::try_from(limit - packet.len()).unwrap();
    packet[rdlength..].copy_from_slice(&padding.to_be_bytes());
    packet.resize(limit, 0);
    packet[11] += 129;
    let batch = || {
        assert!(Datagram::decode(&packet[..limit - 1]).is_err());
        assert_eq!(
            Datagram::decode(&packet).unwrap().opaque_records().count(),
            2
        );
    };
    batch();
    let before = peak_kib();
    for _ in 0..BATCHES {
        batch();
    }
    let after = peak_kib();
    println!(
        "S02-DECODE-002 pairs={BATCHES} bytes={limit} before_kib={before} after_kib={after} growth_limit_kib={GROWTH_LIMIT_KIB}"
    );
    assert!((before..=before + GROWTH_LIMIT_KIB).contains(&after));
}
