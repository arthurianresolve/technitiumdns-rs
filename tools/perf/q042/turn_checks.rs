//! S15-IO-001. Exercise the archived listener in an isolated loopback namespace.
mod turn;

use std::future::{poll_fn, ready};
use std::net::{Ipv4Addr, SocketAddr};
use std::num::NonZeroUsize;
use std::pin::pin;
use std::sync::Arc;
use std::task::Poll;
use std::time::Duration;
use tdns_transport::{
    IngressLimits, Transport, TransportEvent as Event, serve_udp, transport_counters,
};
use tokio::net::UdpSocket;
use tokio::sync::{Notify, oneshot, watch};
use tokio::time::timeout;

fn count(event: Event) -> u64 {
    transport_counters().get(Transport::Udp, event)
}

async fn wait_for(event: Event, n: u64) {
    timeout(Duration::from_secs(3), async {
        while count(event) < n {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    assert_eq!(count(event), n);
}

fn packet(id: u16, reply: bool) -> Vec<u8> {
    let mut bytes = vec![0; 12];
    bytes[..2].copy_from_slice(&id.to_be_bytes());
    bytes[2] = if reply { 0x80 } else { 0 };
    bytes
}

async fn client(addr: SocketAddr, host: u8) -> UdpSocket {
    let socket = UdpSocket::bind((Ipv4Addr::new(127, 0, 0, host), 0))
        .await
        .unwrap();
    socket.connect(addr).await.unwrap();
    socket
}

async fn expect(client: &UdpSocket, id: u16) {
    let mut buf = [0; 32];
    let len = timeout(Duration::from_secs(3), client.recv(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&buf[..len], packet(id, true));
}

#[tokio::test]
async fn ready_burst_yields() {
    let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let peer = client(socket.local_addr().unwrap(), 2).await;
    for id in 0..20 {
        peer.send(&packet(id, false)).await.unwrap();
    }
    socket.readable().await.unwrap();
    socket.writable().await.unwrap();
    let (stop, stopped) = oneshot::channel();
    let mut server = pin!(serve_udp(
        socket,
        IngressLimits::default(),
        |mut req| {
            req.payload[2] = 0x80;
            ready(Some(req.payload))
        },
        async { stopped.await.unwrap() },
    ));
    // Count actual replies between returns to the executor, even with a
    // permanently readable socket. Polling the server again resumes the turn.
    for expected in [8, 16, 20] {
        poll_fn(|cx| {
            assert!(server.as_mut().poll(cx).is_pending());
            Poll::Ready(())
        })
        .await;
        assert_eq!(count(Event::Replied), expected);
    }
    for id in 0..20 {
        expect(&peer, id).await;
    }
    stop.send(()).unwrap();
    server.await.unwrap();
}

struct Listener {
    slow: UdpSocket,
    other: UdpSocket,
    release: watch::Sender<bool>,
    started: Arc<Notify>,
    stop: oneshot::Sender<()>,
    task: tokio::task::JoinHandle<std::io::Result<()>>,
}

impl Listener {
    async fn start(deadline: Duration) -> Self {
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let addr = socket.local_addr().unwrap();
        let (stop, stopped) = oneshot::channel();
        let (release, gate) = watch::channel(false);
        let started = Arc::new(Notify::new());
        let signal = started.clone();
        let limits = IngressLimits {
            slots_per_peer: NonZeroUsize::new(1).unwrap(),
            request_timeout: deadline,
            ..IngressLimits::default()
        };
        let task = tokio::spawn(serve_udp(
            socket,
            limits,
            move |mut req| {
                let mut gate = gate.clone();
                let signal = signal.clone();
                async move {
                    if req.payload[..2] == [0, 1] {
                        signal.notify_one();
                        gate.wait_for(|open| *open).await.unwrap();
                    }
                    req.payload[2] = 0x80;
                    Some(req.payload)
                }
            },
            async { stopped.await.unwrap() },
        ));
        Self {
            slow: client(addr, 2).await,
            other: client(addr, 3).await,
            started,
            release,
            stop,
            task,
        }
    }

    async fn hold(&self) {
        self.slow.send(&packet(1, false)).await.unwrap();
        timeout(Duration::from_secs(3), self.started.notified())
            .await
            .unwrap();
        assert_eq!(self.release.receiver_count(), 2);
    }

    async fn shutdown(self) {
        self.stop.send(()).unwrap();
        timeout(Duration::from_secs(3), self.task)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(self.release.receiver_count(), 0);
        assert!(
            self.slow
                .try_recv(&mut [0; 32])
                .is_err_and(|e| e.kind() == std::io::ErrorKind::WouldBlock)
        );
    }
}

#[tokio::test]
async fn pending_request_and_peer_fairness() {
    let server = Listener::start(Duration::from_secs(8)).await;
    server.hold().await;
    server.slow.send(&packet(2, false)).await.unwrap();
    wait_for(Event::PeerLimit, 1).await;
    for id in 3..35 {
        server.other.send(&packet(id, false)).await.unwrap();
        expect(&server.other, id).await;
    }
    assert_eq!(count(Event::Replied), 32);
    server.release.send(true).unwrap();
    expect(&server.slow, 1).await;
    server.slow.send(&packet(35, false)).await.unwrap();
    expect(&server.slow, 35).await;
    assert_eq!(count(Event::Dispatched), 34);
    assert_eq!(count(Event::TaskFailure), 0);
    server.shutdown().await;
}

#[tokio::test]
async fn request_timeout_and_shutdown() {
    let server = Listener::start(Duration::from_millis(250)).await;
    server.hold().await;
    wait_for(Event::RequestTimeout, 1).await;
    assert_eq!(server.release.receiver_count(), 1);
    server.slow.send(&packet(3, false)).await.unwrap();
    expect(&server.slow, 3).await;
    server.hold().await;
    server.shutdown().await;
    assert_eq!(count(Event::Replied), 1);
    assert_eq!(count(Event::RequestTimeout), 1);
    assert_eq!(count(Event::TaskFailure), 0);
}

#[tokio::test]
async fn blocked_write_and_recovery() {
    // Only the separate write-stall fixture holds writes for ID 0xbeef.
    let server = Listener::start(Duration::from_millis(500)).await;
    server.slow.send(&packet(0xbeef, false)).await.unwrap();
    wait_for(Event::Dispatched, 1).await;
    server.slow.send(&packet(2, false)).await.unwrap();
    wait_for(Event::PeerLimit, 1).await;
    server.other.send(&packet(3, false)).await.unwrap();
    expect(&server.other, 3).await;
    assert_eq!(count(Event::WriteTimeout), 0);
    wait_for(Event::WriteTimeout, 1).await;
    server.slow.send(&packet(4, false)).await.unwrap();
    expect(&server.slow, 4).await;
    assert_eq!(count(Event::Replied), 2);
    assert_eq!(count(Event::SendFailure), 0);
    server.shutdown().await;
}
