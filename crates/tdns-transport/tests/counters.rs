//! S03-TRANSPORT-COUNTERS-001: one process owns these counters and socket peers.
use std::future::{Future, pending};
use std::io;
use std::num::NonZeroUsize;
use std::time::Duration;

use tdns_transport::{
    IngressLimits, OutboundSources, Transport, TransportEvent as Event, serve_udp,
    transport_counters,
};
use tokio::net::UdpSocket;
use tokio::sync::{oneshot, watch};
use tokio::time::{Instant, timeout};

async fn until(mut condition: impl FnMut() -> bool) {
    timeout(Duration::from_secs(3), async {
        while !condition() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("transport event was not observed");
}

async fn udp_server<F, R>(
    limits: IngressLimits,
    handler: F,
) -> (
    UdpSocket,
    oneshot::Sender<()>,
    tokio::task::JoinHandle<io::Result<()>>,
)
where
    F: Fn(tdns_transport::ClientRequest) -> R + Send + Sync + 'static,
    R: Future<Output = Option<Vec<u8>>> + Send + 'static,
{
    let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let client = UdpSocket::bind("127.0.0.2:0").await.unwrap();
    client.connect(server.local_addr().unwrap()).await.unwrap();
    let (stop, stopped) = oneshot::channel();
    let server = tokio::spawn(serve_udp(server, limits, handler, async {
        let _ = stopped.await;
    }));
    (client, stop, server)
}

#[tokio::test]
async fn s03_transport_counters_001_exact_reasons_and_successful_controls() {
    let baseline = transport_counters();
    let get = |transport, event| {
        transport_counters().get(transport, event) - baseline.get(transport, event)
    };
    let limits = IngressLimits {
        max_request_bytes: 32,
        request_timeout: Duration::from_millis(50),
        ..IngressLimits::default()
    };
    let (client, stop, server) = udp_server(limits, |request| async move {
        match request.payload[0] {
            1 => Some(request.payload),
            2 => None,
            3 => pending().await,
            4 => Some(vec![0; 11]),
            5 => Some(vec![0; 65536]), // kernel rejects an oversized UDP send
            _ => panic!("unexpected synthetic input"),
        }
    })
    .await;
    for (length, malformed) in [(0, 1), (11, 2), (33, 3)] {
        client.send(&vec![0; length]).await.unwrap();
        until(|| get(Transport::Udp, Event::Malformed) == malformed).await;
    }
    for (id, event) in [
        (1, Event::Replied),
        (2, Event::NoReply),
        (3, Event::RequestTimeout),
        (4, Event::InvalidReply),
        (5, Event::SendFailure),
    ] {
        let mut query = vec![0; 12];
        query[0] = id;
        client.send(&query).await.unwrap();
        until(|| get(Transport::Udp, event) == 1).await;
        if id == 1 {
            let mut answer = [0; 64];
            let length = timeout(Duration::from_secs(1), client.recv(&mut answer))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(&answer[..length], query);
        }
    }
    stop.send(()).unwrap();
    server.await.unwrap().unwrap();
    assert_eq!(get(Transport::Udp, Event::Received), 8);
    assert_eq!(get(Transport::Udp, Event::Dispatched), 5);
    assert_eq!(get(Transport::Udp, Event::ReceiveFailure), 0);

    let (release, gate) = watch::channel(false);
    let limits = IngressLimits {
        slots: NonZeroUsize::new(2).unwrap(),
        slots_per_peer: NonZeroUsize::new(1).unwrap(),
        ..IngressLimits::default()
    };
    let (client, stop, server) = udp_server(limits, move |request| {
        let mut gate = gate.clone();
        async move {
            gate.wait_for(|ready| *ready).await.unwrap();
            Some(request.payload)
        }
    })
    .await;
    let target = client.peer_addr().unwrap();
    let other = UdpSocket::bind("127.0.0.3:0").await.unwrap();
    other.connect(target).await.unwrap();
    client.send(&[0; 12]).await.unwrap();
    until(|| get(Transport::Udp, Event::Dispatched) == 6).await;
    client.send(&[0; 12]).await.unwrap();
    until(|| get(Transport::Udp, Event::PeerLimit) == 1).await;
    other.send(&[0; 12]).await.unwrap();
    until(|| get(Transport::Udp, Event::Dispatched) == 7).await;
    other.send(&[0; 12]).await.unwrap();
    until(|| get(Transport::Udp, Event::GlobalLimit) == 1).await;
    release.send(true).unwrap();
    until(|| get(Transport::Udp, Event::Replied) == 3).await;
    stop.send(()).unwrap();
    server.await.unwrap().unwrap();
    assert_eq!(get(Transport::Udp, Event::Received), 12);
    assert_eq!(get(Transport::Udp, Event::PeerLimit), 1);
    assert_eq!(get(Transport::Udp, Event::GlobalLimit), 1);

    // Both expired controls must reject before any external I/O.
    let sources = OutboundSources::default();
    let peer = "192.0.2.1:53".parse().unwrap();
    assert_eq!(
        sources
            .connect_udp(peer, Instant::now())
            .await
            .unwrap_err()
            .kind(),
        io::ErrorKind::TimedOut
    );
    assert_eq!(
        sources
            .connect_tcp(peer, Instant::now())
            .await
            .unwrap_err()
            .kind(),
        io::ErrorKind::TimedOut
    );
    assert_eq!(get(Transport::Udp, Event::UpstreamTimeout), 1);
    assert_eq!(get(Transport::Tcp, Event::UpstreamTimeout), 1);

    #[cfg(target_os = "linux")]
    destination_failure_counters().await;
    encrypted_counters().await;
}

#[cfg(target_os = "linux")]
async fn destination_failure_counters() {
    use nix::sys::socket::{setsockopt, sockopt};
    let socket = std::net::UdpSocket::bind("0.0.0.0:0").unwrap();
    socket.set_nonblocking(true).unwrap();
    let observer = socket.try_clone().unwrap();
    let address = (
        std::net::Ipv4Addr::LOCALHOST,
        socket.local_addr().unwrap().port(),
    );
    let (stop, stopped) = oneshot::channel();
    let server = tokio::spawn(serve_udp(
        UdpSocket::from_std(socket).unwrap(),
        IngressLimits::default(),
        |request| async { Some(request.payload) },
        async {
            let _ = stopped.await;
        },
    ));
    let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    client.connect(address).await.unwrap();
    let baseline = transport_counters();
    let get = |event| {
        transport_counters().get(Transport::Udp, event) - baseline.get(Transport::Udp, event)
    };
    let mut reply = [0; 12];
    client.send(&[0; 12]).await.unwrap();
    timeout(Duration::from_secs(2), client.recv(&mut reply))
        .await
        .unwrap()
        .unwrap();
    until(|| get(Event::Replied) == 1).await;

    // Remove ancillary information only after the positive control has proved
    // that listener initialization enabled it. The next receive must reject.
    setsockopt(&observer, sockopt::Ipv4PacketInfo, &false).unwrap();
    client.send(&[0; 12]).await.unwrap();
    until(|| get(Event::SourceSelectionFailure) == 1).await;
    assert_eq!(get(Event::ReceiveFailure), 1);
    assert_eq!(get(Event::Dispatched), 1);

    setsockopt(&observer, sockopt::Ipv4PacketInfo, &true).unwrap();
    client.send(&[0; 12]).await.unwrap();
    timeout(Duration::from_secs(2), client.recv(&mut reply))
        .await
        .unwrap()
        .unwrap();
    until(|| get(Event::Replied) == 2).await;
    stop.send(()).unwrap();
    server.await.unwrap().unwrap();
    assert_eq!(get(Event::Received), 3);
    assert_eq!(get(Event::SourceSelectionFailure), 1);
}

async fn encrypted_counters() {
    use base64::Engine as _;
    use tdns_transport::{TlsIdentity, TlsTrust, serve_dot};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};

    let certificate = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let pem = format!(
        "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
        base64::engine::general_purpose::STANDARD.encode(certificate.cert.der())
    );
    let trust = TlsTrust::from_pem(pem.as_bytes()).unwrap();
    let identity = TlsIdentity::from_der(
        vec![certificate.cert.der().clone()],
        certificate.signing_key.serialize_der().try_into().unwrap(),
    )
    .unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let (stop, stopped) = oneshot::channel();
    let server = tokio::spawn(async move {
        serve_dot(
            listener,
            &identity,
            IngressLimits::default(),
            |request| async { Some(request.payload) },
            async {
                let _ = stopped.await;
            },
        )
        .await
    });
    let baseline = transport_counters();
    let get = |event| {
        transport_counters().get(Transport::Dot, event) - baseline.get(Transport::Dot, event)
    };
    let mut invalid = TcpStream::connect(address).await.unwrap();
    invalid.write_all(b"invalid TLS record").await.unwrap();
    until(|| get(Event::HandshakeFailure) == 1).await;
    assert_eq!(get(Event::Dispatched), 0);

    let mut client = trust
        .connect(
            OutboundSources::default(),
            address,
            "localhost",
            Instant::now() + Duration::from_secs(2),
        )
        .await
        .unwrap();
    client.write_all(&[0, 12]).await.unwrap();
    client.write_all(&[0; 12]).await.unwrap();
    client.flush().await.unwrap();
    let mut reply = [0; 14];
    timeout(Duration::from_secs(2), client.read_exact(&mut reply))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&reply[..2], &[0, 12]);
    assert_eq!(&reply[2..], &[0; 12]);
    until(|| get(Event::Replied) == 1).await;
    stop.send(()).unwrap();
    server.await.unwrap().unwrap();
    assert_eq!(get(Event::ConnectionAccepted), 2);
    assert_eq!(get(Event::Received), 1);
    assert_eq!(get(Event::Dispatched), 1);
    assert_eq!(get(Event::SendFailure), 0);
}

#[tokio::test]
#[ignore = "requires an isolated network namespace with only loopback"]
async fn s03_transport_counters_001_source_bind_failures_are_counted() {
    let outer = std::env::var("S03_COUNTERS_OUTER_NETNS").expect("namespace witness required");
    assert_ne!(
        std::fs::read_link("/proc/self/ns/net")
            .unwrap()
            .to_string_lossy(),
        outer
    );
    let baseline = transport_counters();
    let sources = OutboundSources::new(Some([192, 0, 2, 2].into()), None).unwrap();
    let peer = "192.0.2.1:53".parse().unwrap();
    let deadline = Instant::now() + Duration::from_secs(1);
    assert_eq!(
        sources
            .connect_udp(peer, deadline)
            .await
            .unwrap_err()
            .kind(),
        io::ErrorKind::AddrNotAvailable
    );
    assert_eq!(
        sources
            .connect_tcp(peer, deadline)
            .await
            .unwrap_err()
            .kind(),
        io::ErrorKind::AddrNotAvailable
    );
    for transport in [Transport::Udp, Transport::Tcp] {
        for event in [Event::UpstreamSourceFailure, Event::UpstreamConnectFailure] {
            assert_eq!(
                transport_counters().get(transport, event) - baseline.get(transport, event),
                1
            );
        }
        assert_eq!(
            transport_counters().get(transport, Event::UpstreamTimeout)
                - baseline.get(transport, Event::UpstreamTimeout),
            0
        );
    }
}
