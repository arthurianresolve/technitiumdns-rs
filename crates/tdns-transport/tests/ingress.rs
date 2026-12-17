use std::{
    io,
    net::{Ipv4Addr, SocketAddr},
    num::NonZeroUsize,
    time::Duration,
};

use hickory_proto::op::{Message, MessageType};
use tdns_transport::{
    ClientRequest, Ingress, IngressLimits, Transport, bind_dns, serve_tcp, serve_udp,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream, UdpSocket},
    sync::{mpsc, oneshot},
    time::{Instant, timeout},
};

const WINDOW: Duration = Duration::from_secs(2);

fn query(id: u16) -> Vec<u8> {
    [
        id.to_be_bytes().as_slice(),
        b"\x01\0\0\x01\0\0\0\0\0\0\x01x\x07example\0\0\x01\0\x01",
    ]
    .concat()
}

fn reply(request: ClientRequest) -> (Ingress, Vec<u8>) {
    let mut payload = request.payload;
    assert_eq!(
        Message::from_vec(&payload).unwrap().metadata.message_type,
        MessageType::Query
    );
    payload[2] |= 0x80;
    (request.ingress, payload)
}

async fn frame(client: &mut TcpStream) -> Message {
    let len = client.read_u16().await.unwrap();
    let mut bytes = vec![0; usize::from(len)];
    client.read_exact(&mut bytes).await.unwrap();
    Message::from_vec(&bytes).unwrap()
}

fn ipv4() -> SocketAddr {
    (Ipv4Addr::LOCALHOST, 0).into()
}

#[tokio::test]
async fn dns_pair_releases_tcp_on_a_fixed_port_udp_collision() {
    let (tcp, udp) = bind_dns(ipv4()).await.unwrap();
    let addr = udp.local_addr().unwrap();
    assert_eq!(tcp.local_addr().unwrap(), addr);
    drop(tcp);

    assert_eq!(
        bind_dns(addr).await.unwrap_err().kind(),
        io::ErrorKind::AddrInUse
    );
    drop(udp);

    let (tcp, udp) = bind_dns(addr).await.unwrap();
    assert_eq!(tcp.local_addr().unwrap(), addr);
    assert_eq!(udp.local_addr().unwrap(), addr);
}

#[tokio::test]
async fn udp_ingress_preserves_kernel_addresses_and_rejects_truncated_datagrams() {
    timeout(WINDOW, async {
        let socket = UdpSocket::bind(ipv4()).await.unwrap();
        let listener = socket.local_addr().unwrap();
        let client = UdpSocket::bind(ipv4()).await.unwrap();
        let peer = client.local_addr().unwrap();
        let (stop, wait) = oneshot::channel();
        let (seen, mut log) = mpsc::unbounded_channel();
        let limits = IngressLimits {
            max_request_bytes: 32,
            ..IngressLimits::default()
        };
        let server = tokio::spawn(serve_udp(
            socket,
            limits,
            move |request| {
                let seen = seen.clone();
                async move {
                    let (ingress, answer) = reply(request);
                    seen.send((ingress, answer[..2].to_vec())).unwrap();
                    Some(answer)
                }
            },
            async {
                let _ = wait.await;
            },
        ));

        let mut oversized = query(6);
        oversized.resize(33, 0);
        client.send_to(&oversized, listener).await.unwrap();
        client.send_to(&query(7), listener).await.unwrap();
        let mut packet = [0; 128];
        let (size, source) = client.recv_from(&mut packet).await.unwrap();
        assert_eq!(source, listener);
        assert_eq!(Message::from_vec(&packet[..size]).unwrap().metadata.id, 7);
        let (context, id) = log.recv().await.unwrap();
        assert_eq!(
            (context.peer, context.listener, context.transport),
            (peer, listener, Transport::Udp)
        );
        assert_eq!(id, 7u16.to_be_bytes());
        assert!(context.deadline > Instant::now());

        stop.send(()).unwrap();
        server.await.unwrap().unwrap();
        assert!(log.try_recv().is_err());
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn tcp_handles_fragmented_and_pipelined_requests_and_recovers_slots() {
    timeout(WINDOW, async {
        let socket = TcpListener::bind(ipv4()).await.unwrap();
        let listener = socket.local_addr().unwrap();
        let (stop, wait) = oneshot::channel();
        let (seen, mut log) = mpsc::unbounded_channel();
        let limits = IngressLimits {
            slots: NonZeroUsize::new(1).unwrap(),
            max_request_bytes: 64,
            ..IngressLimits::default()
        };
        let server = tokio::spawn(serve_tcp(
            socket,
            limits,
            move |request| {
                let seen = seen.clone();
                async move {
                    let (context, reply) = reply(request);
                    seen.send(context).unwrap();
                    Some(reply)
                }
            },
            async {
                let _ = wait.await;
            },
        ));

        let mut invalid = TcpStream::connect(listener).await.unwrap();
        invalid.write_u16(65).await.unwrap();
        assert!(
            matches!(invalid.read_u8().await, Err(e) if e.kind() == io::ErrorKind::UnexpectedEof)
        );
        assert!(log.try_recv().is_err());
        let mut client = TcpStream::connect(listener).await.unwrap();
        let (one, two) = (query(55), query(56));
        let prefix = u16::try_from(one.len()).unwrap().to_be_bytes();
        client.write_all(&prefix[..1]).await.unwrap();
        client.write_all(&prefix[1..]).await.unwrap();
        client.write_all(&one).await.unwrap();
        client
            .write_u16(u16::try_from(two.len()).unwrap())
            .await
            .unwrap();
        client.write_all(&two).await.unwrap();
        assert_eq!(frame(&mut client).await.metadata.id, 55);
        assert_eq!(frame(&mut client).await.metadata.id, 56);
        for _ in 0..2 {
            let context = log.recv().await.unwrap();
            assert_eq!(context.peer, client.local_addr().unwrap());
            assert_eq!(context.listener, listener);
            assert_eq!(context.transport, Transport::Tcp);
        }
        stop.send(()).unwrap();
        server.await.unwrap().unwrap();
        assert!(
            matches!(client.read_u8().await, Err(e) if e.kind() == io::ErrorKind::UnexpectedEof)
        );
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn tcp_closes_a_partial_frame_when_the_absolute_read_window_expires() {
    timeout(WINDOW, async {
        let socket = TcpListener::bind(ipv4()).await.unwrap();
        let listener = socket.local_addr().unwrap();
        let (stop, wait) = oneshot::channel();
        let limits = IngressLimits {
            frame_timeout: Duration::from_millis(75),
            ..IngressLimits::default()
        };
        let server = tokio::spawn(serve_tcp(
            socket,
            limits,
            |_| async { panic!("partial frame reached handler") },
            async {
                let _ = wait.await;
            },
        ));
        let mut client = TcpStream::connect(listener).await.unwrap();
        client.write_all(&[0]).await.unwrap();
        assert!(
            matches!(client.read_u8().await, Err(e) if e.kind() == io::ErrorKind::UnexpectedEof)
        );
        stop.send(()).unwrap();
        server.await.unwrap().unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn udp_admission_is_per_ip_and_slow_handlers_release_their_slot() {
    struct ActiveRequest(u16, mpsc::UnboundedSender<(u16, bool)>);
    impl Drop for ActiveRequest {
        fn drop(&mut self) {
            let _ = self.1.send((self.0, false));
        }
    }

    timeout(WINDOW, async {
        let socket = UdpSocket::bind(ipv4()).await.unwrap();
        let listener = socket.local_addr().unwrap();
        let primary = UdpSocket::bind(ipv4()).await.unwrap();
        let same_ip = UdpSocket::bind(ipv4()).await.unwrap();
        let second_ip = UdpSocket::bind("127.0.0.2:0").await.unwrap();
        let (stop, wait) = oneshot::channel();
        let (events, mut log) = mpsc::unbounded_channel();
        let limits = IngressLimits {
            slots: NonZeroUsize::new(2).unwrap(),
            slots_per_peer: NonZeroUsize::MIN,
            request_timeout: Duration::from_millis(200),
            ..IngressLimits::default()
        };
        let server = tokio::spawn(serve_udp(
            socket,
            limits,
            move |request| {
                let events = events.clone();
                async move {
                    let id = Message::from_vec(&request.payload).unwrap().metadata.id;
                    events.send((id, true)).unwrap();
                    let _guard = ActiveRequest(id, events);
                    if id == 1 {
                        std::future::pending::<()>().await;
                    }
                    Some(reply(request).1)
                }
            },
            async {
                let _ = wait.await;
            },
        ));

        primary.send_to(&query(1), listener).await.unwrap();
        assert_eq!(log.recv().await, Some((1, true)));
        same_ip.send_to(&query(2), listener).await.unwrap();
        second_ip.send_to(&query(3), listener).await.unwrap();
        assert_eq!(log.recv().await, Some((3, true)));
        assert_eq!(log.recv().await, Some((3, false)));
        assert_eq!(log.recv().await, Some((1, false)));

        same_ip.send_to(&query(4), listener).await.unwrap();
        let mut response = [0; 128];
        let (size, _) = same_ip.recv_from(&mut response).await.unwrap();
        assert_eq!(Message::from_vec(&response[..size]).unwrap().metadata.id, 4);
        stop.send(()).unwrap();
        server.await.unwrap().unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn tcp_recheck_respects_held_peer_slot() {
    timeout(WINDOW, async {
        let socket = TcpListener::bind(ipv4()).await.unwrap();
        let listener = socket.local_addr().unwrap();
        let (stop, wait) = oneshot::channel();
        let server = tokio::spawn(serve_tcp(
            socket,
            IngressLimits {
                slots_per_peer: NonZeroUsize::MIN,
                ..IngressLimits::default()
            },
            |r| async move { Some(r.payload) },
            async {
                let _ = wait.await;
            },
        ));
        let mut first = TcpStream::connect(listener).await.unwrap();
        let bytes = query(12);
        first.write_u16(bytes.len() as u16).await.unwrap();
        first.write_all(&bytes).await.unwrap();
        let mut echoed = vec![0; bytes.len()];
        assert_eq!(first.read_u16().await.unwrap() as usize, bytes.len());
        first.read_exact(&mut echoed).await.unwrap();
        assert_eq!(echoed, bytes);
        let mut extra = TcpStream::connect(listener).await.unwrap();
        assert_eq!(extra.read(&mut echoed).await.unwrap(), 0);
        first.shutdown().await.unwrap();
        assert_eq!(first.read(&mut echoed).await.unwrap(), 0);
        let mut next = TcpStream::connect(listener).await.unwrap();
        next.write_u16(bytes.len() as u16).await.unwrap();
        next.write_all(&bytes).await.unwrap();
        assert_eq!(next.read_u16().await.unwrap() as usize, bytes.len());
        next.read_exact(&mut echoed).await.unwrap();
        assert_eq!(echoed, bytes);
        stop.send(()).unwrap();
        server.await.unwrap().unwrap();
    })
    .await
    .unwrap();
}
