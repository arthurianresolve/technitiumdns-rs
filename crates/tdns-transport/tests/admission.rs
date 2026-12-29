//! Q042 / S15-IO-001. Count held UDP handlers independently of burst throughput.
use std::{
    collections::BTreeSet,
    io::ErrorKind,
    net::{Ipv4Addr, UdpSocket as StdUdpSocket},
};

use tdns_transport::{IngressLimits, serve_udp};
use tokio::{
    net::UdpSocket,
    sync::{mpsc, oneshot, watch},
    time::timeout,
};

fn query(id: u16) -> Vec<u8> {
    [
        id.to_be_bytes().as_slice(),
        b"\x01\0\0\x01\0\0\0\0\0\0\x01x\x07example\0\0\x01\0\x01",
    ]
    .concat()
}

async fn exercise(sources: u8, offered: u16, expected: u16) {
    let socket = StdUdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    socket.set_nonblocking(true).unwrap();
    let listener = socket.local_addr().unwrap();
    let observer = socket.try_clone().unwrap();
    let (stop, wait) = oneshot::channel();
    let (started, mut admissions) = mpsc::channel(130);
    let (release, gate) = watch::channel(false);
    let server = tokio::spawn(serve_udp(
        UdpSocket::from_std(socket).unwrap(),
        IngressLimits::default(),
        move |request| {
            let mut gate = gate.clone();
            let mut packet = request.payload;
            let id = u16::from_be_bytes([packet[0], packet[1]]);
            started.try_send((id, request.ingress.peer)).unwrap();
            async move {
                gate.wait_for(|open| *open).await.unwrap();
                packet[2] |= 0x80;
                Some(packet)
            }
        },
        async { wait.await.unwrap() },
    ));

    // At 129 offers across nine addresses, each peer has at most 15 requests.
    let mut clients = Vec::new();
    for i in 0..sources {
        let client = UdpSocket::bind((Ipv4Addr::new(127, 0, 0, 2 + i), 0))
            .await
            .unwrap();
        client.connect(listener).await.unwrap();
        clients.push(client);
    }
    let peer = |id: u16| &clients[usize::from(id) % clients.len()];
    let mut pending = BTreeSet::new();
    for id in 0..expected {
        let client = peer(id);
        client.send(&query(id)).await.unwrap();
        assert_eq!(
            admissions.recv().await,
            Some((id, client.local_addr().unwrap()))
        );
        pending.insert(id);
    }
    if offered > expected {
        // On this single-thread runtime the receiver cannot run between send
        // and peek. Wait for ingress to consume the extra datagram before
        // opening the gate. A quiet timer alone cannot prove consumption.
        let client = peer(expected);
        client.writable().await.unwrap();
        let excess = query(expected);
        client.try_send(&excess).unwrap();
        let mut buf = [0; 64];
        let (n, source) = observer.peek_from(&mut buf).unwrap();
        assert_eq!(source, client.local_addr().unwrap());
        assert_eq!(&buf[..n], excess);
        loop {
            match observer.peek_from(&mut buf) {
                Ok(_) => tokio::task::yield_now().await,
                Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                Err(e) => panic!("UDP queue observation failed: {e}"),
            }
        }
    }
    // The handler factory owns one receiver plus one for each held request.
    assert_eq!(release.receiver_count() - 1, usize::from(expected));
    release.send(true).unwrap();
    let mut buf = [0; 64];
    for id in 0..expected {
        let n = peer(id).recv(&mut buf).await.unwrap();
        let received = u16::from_be_bytes([buf[0], buf[1]]);
        assert!(pending.remove(&received));
        assert_eq!(
            peer(received).local_addr().unwrap(),
            peer(id).local_addr().unwrap()
        );
        let mut response = query(received);
        response[2] |= 0x80;
        assert_eq!(&buf[..n], response);
    }
    assert!(pending.is_empty());

    // Exercise the same source after all held replies. An excess admission
    // would leave an extra ID on the channel even if its reply were lost.
    let client = peer(expected);
    let mut probe = query(offered);
    client.send(&probe).await.unwrap();
    assert_eq!(
        admissions.recv().await,
        Some((offered, client.local_addr().unwrap()))
    );
    probe[2] |= 0x80;
    let n = client.recv(&mut buf).await.unwrap();
    assert_eq!(&buf[..n], probe);
    stop.send(()).unwrap();
    server.await.unwrap().unwrap();
    assert_eq!(admissions.recv().await, None);
}

#[tokio::test(flavor = "current_thread")]
async fn default_udp_admission_counts_and_recovers() {
    for (sources, limit) in [(1, 16), (9, 128)] {
        for offered in [limit - 1, limit, limit + 1] {
            // End the entire case before the first held handler can expire.
            timeout(
                IngressLimits::default().request_timeout,
                exercise(sources, offered, offered.min(limit)),
            )
            .await
            .unwrap_or_else(|_| panic!("timed out with {offered} requests from {sources} IPs"));
        }
    }
}

/// S15-IO-001. A burst can fill the peer budget before the executor has
/// polled even one handler. Immediate replies should release those slots.
#[tokio::test(flavor = "current_thread")]
async fn ready_udp_burst_reuses_completed_peer_and_global_slots() {
    let limits = IngressLimits::default();
    ready_burst(limits).await;
    // The global limit takes precedence when both limits are reached.
    ready_burst(IngressLimits {
        slots: limits.slots_per_peer,
        ..limits
    })
    .await;
}

async fn ready_burst(limits: IngressLimits) {
    let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let client = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    client.connect(socket.local_addr().unwrap()).await.unwrap();
    let offered = u16::try_from(limits.slots_per_peer.get()).unwrap() + 1;
    for id in 0..offered {
        client.send(&query(id)).await.unwrap();
    }

    let (stop, wait) = oneshot::channel();
    let server = tokio::spawn(serve_udp(
        socket,
        limits,
        |mut request| async move {
            request.payload[2] |= 0x80;
            Some(request.payload)
        },
        async { wait.await.unwrap() },
    ));
    let mut pending = (0..offered).collect::<BTreeSet<_>>();
    let mut buf = [0; 128];
    let result = timeout(limits.request_timeout, async {
        while !pending.is_empty() {
            let n = client.recv(&mut buf).await.unwrap();
            let id = u16::from_be_bytes([buf[0], buf[1]]);
            assert!(pending.remove(&id));
            let mut expected = query(id);
            expected[2] |= 0x80;
            assert_eq!(&buf[..n], expected);
        }
    })
    .await;
    stop.send(()).unwrap();
    server.await.unwrap().unwrap();
    assert!(result.is_ok(), "missing immediate replies {pending:?}");
}
