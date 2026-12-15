use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use tdns_transport::{
    ClientRequest, IngressLimits, ProxyTrust, Transport, serve_proxy_tcp, serve_proxy_udp,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpSocket, TcpStream, UdpSocket};
use tokio::sync::{mpsc, oneshot};
use tokio::time::timeout;

const WINDOW: Duration = Duration::from_secs(3);
const SIGNATURE: &[u8] = b"\r\n\r\n\0\r\nQUIT\n";
const LOOPBACK: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);
const UNTRUSTED: IpAddr = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2));
const CLIENT_V4: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 20)), 1234);
const CLIENT_V6: SocketAddr = SocketAddr::new(
    IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 20)),
    4321,
);

fn header(command: u8, family: u8, body: &[u8]) -> Vec<u8> {
    [
        SIGNATURE,
        &[0x20 | command, family],
        &u16::try_from(body.len()).unwrap().to_be_bytes(),
        body,
    ]
    .concat()
}

fn forwarding_header(client: SocketAddr, protocol: u8, tlvs: &[u8]) -> Vec<u8> {
    let (addresses, family) = match client {
        SocketAddr::V4(addr) => ([addr.ip().octets(), [192, 0, 2, 40]].concat(), 0x10),
        SocketAddr::V6(addr) => (
            [addr.ip().octets(), Ipv6Addr::LOCALHOST.octets()].concat(),
            0x20,
        ),
    };
    let body = [
        addresses.as_slice(),
        &client.port().to_be_bytes(),
        &[0, 53],
        tlvs,
    ]
    .concat();
    header(1, family | protocol, &body)
}

fn query(id: u8) -> [u8; 27] {
    [
        0, id, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 1, b'x', 7, b'e', b'x', b'a', b'm', b'p', b'l', b'e',
        0, 0, 1, 0, 1,
    ]
}

fn frame(data: &[u8]) -> Vec<u8> {
    [&u16::try_from(data.len()).unwrap().to_be_bytes()[..], data].concat()
}

fn echo(
    seen: mpsc::UnboundedSender<ClientRequest>,
) -> impl Fn(ClientRequest) -> std::future::Ready<Option<Vec<u8>>> {
    move |request| {
        let mut response = request.payload.clone();
        response[2] |= 0x80;
        seen.send(request).unwrap();
        std::future::ready(Some(response))
    }
}

async fn wait_for_close(mut client: TcpStream) {
    match client.read_u8().await {
        Err(err)
            if matches!(
                err.kind(),
                io::ErrorKind::UnexpectedEof | io::ErrorKind::ConnectionReset
            ) => {}
        other => panic!("expected closed proxy client, got {other:?}"),
    }
}

#[tokio::test]
async fn trusted_tcp_keeps_proxy_and_client_addresses_separate() {
    timeout(WINDOW, async {
        let tcp = TcpListener::bind((LOOPBACK, 0)).await.unwrap();
        let local = tcp.local_addr().unwrap();
        let (stop, wait) = oneshot::channel();
        let (seen, mut log) = mpsc::unbounded_channel();
        let trust = ProxyTrust::new([LOOPBACK]).unwrap();
        let limits = IngressLimits {
            frame_timeout: Duration::from_millis(150),
            ..IngressLimits::default()
        };
        let listener = tokio::spawn(serve_proxy_tcp(tcp, trust, limits, echo(seen), async {
            let _ = wait.await;
        }));

        let socket = TcpSocket::new_v4().unwrap();
        socket.bind((UNTRUSTED, 0).into()).unwrap();
        let mut impostor = socket.connect(local).await.unwrap();
        let forwarded = forwarding_header(CLIENT_V4, 1, &[4, 0, 1, 0]);
        // The proxy can be rejected as soon as the kernel peer is known.
        let _ = impostor
            .write_all(&[forwarded.as_slice(), &frame(&query(1))].concat())
            .await;
        wait_for_close(impostor).await;

        for broken in [
            frame(&query(2)),
            b"PROXY TCP4 2001:db8::14 192.0.2.40 1234 53\r\n".to_vec(),
            b"PROXY TCP4 192.0.2.20 192.0.2.40 +1234 53\r\n".to_vec(),
            b"PROXY TCP4 192.0.2.20 192.0.2.40 1234 53\n".to_vec(),
            [b"PROXY UNKNOWN ".as_slice(), &[b'x'; 92], b"\r\n"].concat(),
            [forwarding_header(CLIENT_V4, 2, &[]), frame(&query(3))].concat(),
            [
                forwarding_header(CLIENT_V4, 1, &[4, 0, 2, 0]),
                frame(&query(4)),
            ]
            .concat(),
            header(1, 0x11, &[0; 241]),
            forwarded[..17].to_vec(),
        ] {
            let mut client = TcpStream::connect(local).await.unwrap();
            client.write_all(&broken).await.unwrap();
            wait_for_close(client).await;
        }

        let cases = [
            (forwarding_header(CLIENT_V4, 1, &[]), Some(CLIENT_V4)),
            (forwarding_header(CLIENT_V6, 1, &[]), Some(CLIENT_V6)),
            (header(0, 0x11, &[0; 19]), None),
            (
                b"PROXY TCP4 192.0.2.20 192.0.2.40 1234 53\r\n".to_vec(),
                Some(CLIENT_V4),
            ),
            (
                b"PROXY TCP6 2001:db8::14 ::1 4321 53\r\n".to_vec(),
                Some(CLIENT_V6),
            ),
            (b"PROXY UNKNOWN ignored data\r\n".to_vec(), None),
        ];
        for (index, (header, client)) in cases.into_iter().enumerate() {
            let mut proxy = TcpStream::connect(local).await.unwrap();
            let peer = proxy.local_addr().unwrap();
            proxy.write_all(&header[..9]).await.unwrap();
            proxy.write_all(&header[9..]).await.unwrap();
            for id in (index as u8 * 2 + 11)..=(index as u8 * 2 + 12) {
                let sent = query(id);
                proxy.write_all(&frame(&sent)).await.unwrap();
                let mut reply = [0; 29];
                proxy.read_exact(&mut reply).await.unwrap();
                let observed = log.recv().await.unwrap();
                assert_eq!(observed.payload, sent);
                assert_eq!(observed.ingress.peer, client.unwrap_or(peer));
                assert_eq!(observed.ingress.proxy_peer, Some(peer));
                assert_eq!(
                    (observed.ingress.listener, observed.ingress.transport),
                    (local, Transport::Tcp)
                );
                assert_eq!(&reply[..5], &[0, 27, 0, id, 0x81]);
            }
        }

        stop.send(()).unwrap();
        listener.await.unwrap().unwrap();
        assert!(log.try_recv().is_err());
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn proxy_udp_replies_to_the_kernel_peer_and_rejects_bad_headers() {
    timeout(WINDOW, async {
        let udp = UdpSocket::bind((LOOPBACK, 0)).await.unwrap();
        let local = udp.local_addr().unwrap();
        let proxy = UdpSocket::bind((LOOPBACK, 0)).await.unwrap();
        let peer = proxy.local_addr().unwrap();
        let untrusted = UdpSocket::bind((UNTRUSTED, 0)).await.unwrap();
        let (stop, wait) = oneshot::channel();
        let (seen, mut log) = mpsc::unbounded_channel();
        let trust = ProxyTrust::new([LOOPBACK]).unwrap();
        let limits = IngressLimits {
            max_request_bytes: 32,
            ..IngressLimits::default()
        };
        let listener = tokio::spawn(serve_proxy_udp(udp, trust, limits, echo(seen), async {
            let _ = wait.await;
        }));
        let informative = forwarding_header(CLIENT_V4, 2, &[4, 0, 1, 0]);
        untrusted
            .send_to(&[informative.as_slice(), &query(1)].concat(), local)
            .await
            .unwrap();
        for malformed in [
            query(2).to_vec(),
            [
                b"PROXY TCP4 192.0.2.20 192.0.2.40 1234 53\r\n".as_slice(),
                &query(6),
            ]
            .concat(),
            [forwarding_header(CLIENT_V4, 1, &[]), query(3).to_vec()].concat(),
            [header(1, 0x22, &[0; 35]), query(4).to_vec()].concat(),
            [
                forwarding_header(CLIENT_V4, 2, &[4, 0, 2, 0]),
                query(5).to_vec(),
            ]
            .concat(),
            [forwarding_header(CLIENT_V4, 2, &[]), vec![0; 33]].concat(),
            informative[..20].to_vec(),
        ] {
            proxy.send_to(&malformed, local).await.unwrap();
        }
        let cases = [
            (informative, CLIENT_V4, 11),
            (forwarding_header(CLIENT_V6, 2, &[]), CLIENT_V6, 12),
            (header(0, 0, &[0; 240]), peer, 13),
        ];
        for (header, effective_ip, id) in cases {
            let sent = query(id);
            proxy
                .send_to(&[header.as_slice(), &sent].concat(), local)
                .await
                .unwrap();
            let mut reply = [0; 32];
            let (len, reply_from) = proxy.recv_from(&mut reply).await.unwrap();
            assert_eq!(reply_from, local);
            let mut expected = sent;
            expected[2] |= 0x80;
            assert_eq!(&reply[..len], expected);
            let observed = log.recv().await.unwrap();
            assert_eq!(observed.payload, sent);
            assert_eq!(observed.ingress.peer, effective_ip);
            assert_eq!(observed.ingress.proxy_peer, Some(peer));
            assert_eq!(
                (observed.ingress.listener, observed.ingress.transport),
                (local, Transport::Udp)
            );
        }
        stop.send(()).unwrap();
        listener.await.unwrap().unwrap();
        assert!(log.try_recv().is_err());
    })
    .await
    .unwrap();
}
