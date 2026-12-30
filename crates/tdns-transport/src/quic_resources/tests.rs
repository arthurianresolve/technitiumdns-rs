use super::*;
use std::future::poll_fn;
use std::time::Duration;
use tokio::time::timeout;

const WINDOW: Duration = Duration::from_secs(3);

#[tokio::test]
async fn s01_resource_quic_001_poller_retains_one_socket_until_io_drops() {
    let monitor = QuicSocketMonitor::default();
    let other = QuicSocketMonitor::default();
    assert!(monitor.same_domain(&monitor.clone()));
    assert!(!monitor.same_domain(&other));
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    let address = socket.local_addr().unwrap();
    let runtime = quinn::default_runtime().unwrap();
    let io = runtime.wrap_udp_socket(socket).unwrap();
    let capabilities = (
        io.max_transmit_segments(),
        io.max_receive_segments(),
        io.may_fragment(),
    );
    let socket = monitor.track(io);
    let alias = socket.clone();
    assert_eq!(monitor.snapshot().udp_sockets, 1);
    assert_eq!(other.snapshot().udp_sockets, 0);
    assert_eq!(socket.local_addr().unwrap(), address);
    assert_eq!(
        (
            socket.max_transmit_segments(),
            socket.max_receive_segments(),
            socket.may_fragment(),
        ),
        capabilities
    );
    let mut poller = socket.clone().create_io_poller();
    timeout(WINDOW, poll_fn(|cx| poller.as_mut().poll_writable(cx)))
        .await
        .unwrap()
        .unwrap();
    let peer = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let transmit = Transmit {
        destination: peer.local_addr().unwrap(),
        ecn: None,
        contents: b"tracked send",
        segment_size: None,
        src_ip: None,
    };
    socket.try_send(&transmit).unwrap();
    let mut body = [0; 128];
    let (len, from) = timeout(WINDOW, peer.recv_from(&mut body))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&body[..len], transmit.contents);
    assert_eq!(from, address);
    peer.send_to(b"tracked receive", address).await.unwrap();
    let mut meta = [RecvMeta::default()];
    let count = timeout(
        WINDOW,
        poll_fn(|cx| socket.poll_recv(cx, &mut [IoSliceMut::new(&mut body)], &mut meta)),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(count, 1);
    assert_eq!(&body[..meta[0].len], b"tracked receive");
    assert_eq!(meta[0].addr, peer.local_addr().unwrap());

    drop((socket, alias));
    assert_eq!(monitor.snapshot().udp_sockets, 1);
    assert_eq!(
        UdpSocket::bind(address).unwrap_err().kind(),
        io::ErrorKind::AddrInUse
    );
    drop(poller);
    assert_eq!(monitor.snapshot().udp_sockets, 0);
    UdpSocket::bind(address).unwrap();
}

#[tokio::test]
async fn s01_resource_quic_001_endpoint_clones_and_failed_bind_do_not_leak() {
    let monitor = QuicSocketMonitor::default();
    let endpoint = client("127.0.0.1:0".parse().unwrap(), &monitor).unwrap();
    let address = endpoint.local_addr().unwrap();
    let alias = endpoint.clone();
    assert_eq!(monitor.snapshot().udp_sockets, 1);
    assert!(client(address, &monitor).is_err());
    assert_eq!(monitor.snapshot().udp_sockets, 1);
    drop(endpoint);
    tokio::task::yield_now().await;
    assert_eq!(monitor.snapshot().udp_sockets, 1);
    drop(alias);
    timeout(WINDOW, async {
        while monitor.snapshot().udp_sockets != 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    UdpSocket::bind(address).unwrap();
}

#[test]
fn s01_resource_quic_001_setup_without_runtime_does_not_register_an_owner() {
    let monitor = QuicSocketMonitor::default();
    assert!(client("127.0.0.1:0".parse().unwrap(), &monitor).is_err());
    assert_eq!(monitor.snapshot().udp_sockets, 0);
}
