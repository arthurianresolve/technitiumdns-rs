//! S02-DECODE-001/002. Exercise the dispatcher through loopback sockets.

mod support;

use std::{
    fs,
    net::Ipv4Addr,
    sync::{Arc, Mutex, mpsc},
    time::Duration,
};

use hickory_proto::op::{Message, MessageType};
use hickory_proto::rr::{RData, RecordType};
use support::Scratch;
use tdns_authority::Store;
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

const MANIFEST: &[u8] = br#"{
    "generation": 7,
    "zones": [{
        "origin": "zone.example.", "primary": "ns.zone.example.", "serial": 100,
        "records": [{"name": "zone.example.", "type": "A", "value": "192.0.2.2", "ttl": 60}]
    }]
}"#;

type Event = (&'static str, Transport, u16);

#[derive(Clone)]
struct Trace {
    events: Arc<Mutex<Vec<Event>>>,
    store: Arc<Store>,
}

impl Trace {
    fn record(&self, stage: &'static str, query: &Datagram, ingress: Ingress) {
        self.events
            .lock()
            .unwrap()
            .push((stage, ingress.transport, query.id()));
    }

    fn expect<const N: usize>(&self, transport: Transport, id: u16, stages: [&'static str; N]) {
        let mut events = self.events.lock().unwrap();
        assert_eq!(*events, stages.map(|stage| (stage, transport, id)));
        events.clear();
    }
}

impl Lookup for Trace {
    async fn lookup(&self, query: &Datagram, ingress: Ingress) -> Option<Datagram> {
        self.record("authority", query, ingress);
        self.store.snapshot().answer(query)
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
    packet[2] = 1; // Request recursion even when the answer is local.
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

fn at_request_limit(mut packet: Vec<u8>) -> Vec<u8> {
    let limit = usize::from(IngressLimits::default().max_request_bytes);
    // Fill one admitted request with ordinary additional records.
    for _ in 0..128 {
        put_rr(&mut packet, "zone.example", 1, &[192, 0, 2, 19]);
    }
    let rdlength = put_rr(&mut packet, "zone.example", 65_003, &[]);
    let padding = u16::try_from(limit - packet.len()).unwrap();
    packet[rdlength..].copy_from_slice(&padding.to_be_bytes());
    packet.resize(limit, 0);
    packet[11] += 129;
    packet
}

fn cases(data: &[u8], compressed: bool) -> [(Vec<u8>, Vec<u8>); 5] {
    let good = query(data, compressed);
    let mut truncated_owner = good.clone();
    // Remove the final owner octet, RR fields and four address bytes.
    truncated_owner.truncate(good.len() - 1 - 10 - 4);
    let mut truncated_rdata = good.clone();
    truncated_rdata.pop();
    let mut wrong_count = good.clone();
    wrong_count[11] += 1;
    let mut trailing = good.clone();
    trailing.push(0);
    let full = at_request_limit(good.clone());
    [
        (truncated_owner, good.clone()),
        (truncated_rdata, good.clone()),
        (wrong_count, good.clone()),
        (trailing, good),
        (full[..full.len() - 1].to_vec(), full),
    ]
}

async fn check_transport(transport: Transport) {
    let state = Scratch::new();
    let trace = Trace {
        events: Arc::default(),
        store: Arc::new(Store::open(&state.0).unwrap()),
    };
    trace.store.publish(MANIFEST).unwrap();
    let pinned = trace.store.snapshot();
    assert_eq!(pinned.generation(), 7);
    let mut dispatcher = Dispatcher::new(trace.clone(), trace.clone(), |_| true, 1232).unwrap();
    let control = trace.clone();
    let (observed, opaque) = mpsc::channel();
    dispatcher.add_controller(move |q, i| {
        control.record("controller", q, i);
        if let Some((kind, data)) = q.opaque_records().next() {
            observed.send((q.id(), kind, data.to_vec())).unwrap();
        }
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
    let mut recursive = fixture_soa("outside", false).query;
    recursive[2] = 1;
    let mut id = 0u16;
    for data in [b"".as_slice(), b"x"] {
        for compressed in [false, true] {
            for (mut bad, mut good) in cases(data, compressed) {
                id += 1;
                bad[..2].copy_from_slice(&id.to_be_bytes());
                let error = client.exchange(&bad).await;
                assert_eq!(error.metadata.response_code, ResponseCode::FormErr);
                assert!(error.queries.is_empty());
                assert!(error.answers.is_empty());
                assert!(error.authorities.is_empty());
                assert!(error.additionals.is_empty());
                trace.expect(transport, id, []);
                assert!(Arc::ptr_eq(&pinned, &trace.store.snapshot()));
                assert_eq!(fs::read(state.0.join("authority.json")).unwrap(), MANIFEST);

                // Keep using the exact same UDP socket or TCP stream.
                id += 1;
                good[..2].copy_from_slice(&id.to_be_bytes());
                let reply = client.exchange(&good).await;
                assert_eq!(reply.metadata.response_code, ResponseCode::NoError);
                assert!(reply.metadata.authoritative);
                assert_eq!(reply.queries, expected.queries);
                assert_eq!(reply.answers.len(), 1);
                assert!(matches!(&reply.answers[0].data, RData::SOA(soa) if soa.serial == 100));
                trace.expect(transport, id, ["controller", "authority", "postprocessor"]);
                assert_eq!(opaque.try_recv().unwrap(), (id, 65_003, data.to_vec()));

                // Exercise the resolver observer too, using an out-of-zone name.
                id += 1;
                recursive[..2].copy_from_slice(&id.to_be_bytes());
                let reply = client.exchange(&recursive).await;
                assert_eq!(reply.metadata.response_code, ResponseCode::NoError);
                assert!(!reply.metadata.authoritative);
                trace.expect(
                    transport,
                    id,
                    ["controller", "authority", "resolver", "postprocessor"],
                );
            }
        }
    }
    stop.send(()).unwrap();
    server.await.unwrap().unwrap();
    trace.expect(transport, id, []);
    drop(trace);

    // Reopen the persisted generation and check a record independent of the SOA.
    let recovered = Store::open(&state.0).unwrap().snapshot();
    assert_eq!(recovered.generation(), 7);
    let mut address = expected;
    address.queries[0].query_type = RecordType::A;
    let request = Datagram::decode(&address.to_vec().unwrap()).unwrap();
    let answer = recovered.answer(&request).unwrap();
    let reply = Message::from_vec(&answer.encode_public().unwrap()).unwrap();
    assert_eq!(reply.answers.len(), 1);
    assert!(matches!(reply.answers[0].data, RData::A(a) if a.0 == Ipv4Addr::new(192, 0, 2, 2)));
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
    let packet = at_request_limit(query(&[], true));
    let limit = packet.len();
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
