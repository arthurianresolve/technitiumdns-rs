use std::{net::Ipv4Addr, num::NonZeroUsize, time::Duration};

use tdns_transport::{IngressLimits, serve_tcp, serve_udp};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream, UdpSocket},
    sync::{mpsc, oneshot},
    time::timeout,
};

fn limits() -> IngressLimits {
    IngressLimits {
        slots: NonZeroUsize::new(1).unwrap(),
        slots_per_peer: NonZeroUsize::new(1).unwrap(),
        ..IngressLimits::default()
    }
}

fn query(id: u16) -> Vec<u8> {
    let mut packet = vec![0; 12];
    packet[..2].copy_from_slice(&id.to_be_bytes());
    packet
}

#[tokio::test]
async fn s05_admission_001_udp_handler_panic_keeps_listener_and_peer_slot() {
    let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let address = socket.local_addr().unwrap();
    let client = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    client.connect(address).await.unwrap();
    let (seen, mut admitted) = mpsc::unbounded_channel();
    let (stop, stopped) = oneshot::channel();
    let server = tokio::spawn(serve_udp(
        socket,
        limits(),
        move |request| {
            let seen = seen.clone();
            async move {
                let id = u16::from_be_bytes(request.payload[..2].try_into().unwrap());
                seen.send(id).unwrap();
                assert_ne!(id, 1, "synthetic handler panic");
                let mut reply = request.payload;
                reply[2] |= 0x80;
                Some(reply)
            }
        },
        async { stopped.await.unwrap() },
    ));

    client.send(&query(1)).await.unwrap();
    assert_eq!(
        timeout(Duration::from_secs(2), admitted.recv())
            .await
            .unwrap(),
        Some(1)
    );
    let mut reply = [0; 12];
    timeout(Duration::from_secs(2), async {
        loop {
            client.send(&query(2)).await.unwrap();
            if let Ok(Ok(size)) = timeout(Duration::from_millis(50), client.recv(&mut reply)).await
            {
                assert_eq!(size, 12);
                break;
            }
        }
    })
    .await
    .unwrap();
    assert_eq!(u16::from_be_bytes(reply[..2].try_into().unwrap()), 2);
    assert_eq!(reply[2], 0x80);
    assert!(!server.is_finished());
    stop.send(()).unwrap();
    server.await.unwrap().unwrap();
}

#[tokio::test]
async fn s05_admission_001_tcp_handler_panic_keeps_listener_and_peer_slot() {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let address = listener.local_addr().unwrap();
    let (seen, mut admitted) = mpsc::unbounded_channel();
    let (stop, stopped) = oneshot::channel();
    let server = tokio::spawn(serve_tcp(
        listener,
        limits(),
        move |request| {
            let seen = seen.clone();
            async move {
                let id = u16::from_be_bytes(request.payload[..2].try_into().unwrap());
                seen.send(id).unwrap();
                assert_ne!(id, 1, "synthetic handler panic");
                let mut reply = request.payload;
                reply[2] |= 0x80;
                Some(reply)
            }
        },
        async { stopped.await.unwrap() },
    ));

    let mut first = TcpStream::connect(address).await.unwrap();
    first.write_u16(12).await.unwrap();
    first.write_all(&query(1)).await.unwrap();
    assert_eq!(
        timeout(Duration::from_secs(2), admitted.recv())
            .await
            .unwrap(),
        Some(1)
    );

    let mut second = timeout(Duration::from_secs(2), TcpStream::connect(address))
        .await
        .unwrap()
        .unwrap();
    second.write_u16(12).await.unwrap();
    second.write_all(&query(2)).await.unwrap();
    let mut reply = [0; 12];
    timeout(Duration::from_secs(2), async {
        assert_eq!(second.read_u16().await.unwrap(), 12);
        second.read_exact(&mut reply).await.unwrap();
    })
    .await
    .unwrap();
    assert_eq!(u16::from_be_bytes(reply[..2].try_into().unwrap()), 2);
    assert_eq!(reply[2], 0x80);
    assert!(!server.is_finished());
    stop.send(()).unwrap();
    server.await.unwrap().unwrap();
}
