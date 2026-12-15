use std::future::Future;
use std::io;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV6};

use rustls::pki_types::ServerName;
use tokio::net::{TcpSocket, TcpStream, UdpSocket};
use tokio::time::{Instant, sleep_until};
use tokio_rustls::{TlsConnector, client::TlsStream};

/// Selected source addresses for newly opened upstream sockets.
///
/// Take a new snapshot when source preferences change. The caller retains
/// established sockets with the source originally bound by the kernel.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct OutboundSources {
    ipv4: Option<Ipv4Addr>,
    ipv6: Option<SocketAddrV6>,
}

impl OutboundSources {
    /// An IPv6 address may include a scope ID. Local port selection is left to the kernel.
    pub fn new(ipv4: Option<Ipv4Addr>, ipv6: Option<SocketAddrV6>) -> io::Result<Self> {
        if ipv4.is_some_and(|ip| ip.is_unspecified() || ip.is_multicast() || ip.is_broadcast())
            || ipv6.is_some_and(|addr| {
                let ip = addr.ip();
                ip.is_unspecified()
                    || ip.is_multicast()
                    || ip.to_ipv4_mapped().is_some()
                    || (ip.is_unicast_link_local() && addr.scope_id() == 0)
                    || addr.port() != 0
                    || addr.flowinfo() != 0
            })
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid configured DNS source address",
            ));
        }
        Ok(Self { ipv4, ipv6 })
    }

    fn source(self, upstream: SocketAddr) -> Option<SocketAddr> {
        if upstream.ip().is_loopback() {
            return None;
        }
        match upstream {
            SocketAddr::V4(_) => self.ipv4.map(|addr| SocketAddr::from((addr, 0))),
            SocketAddr::V6(_) => self.ipv6.map(SocketAddr::V6),
        }
    }

    /// Connect a datagram socket to the selected peer, retaining its local source.
    pub async fn connect_udp(
        self,
        upstream: SocketAddr,
        deadline: Instant,
    ) -> io::Result<UdpSocket> {
        let upstream = canonical_upstream(upstream);
        connect_before(deadline, async {
            let local = self.source(upstream).unwrap_or_else(|| {
                if upstream.is_ipv4() {
                    SocketAddr::from(([0; 4], 0))
                } else {
                    SocketAddr::from(([0; 16], 0))
                }
            });
            let socket = UdpSocket::bind(local).await?;
            socket.connect(upstream).await?;
            Ok(socket)
        })
        .await
    }

    /// Open a stream from the configured source. A failed explicit bind is returned to the caller.
    pub async fn connect_tcp(
        self,
        upstream: SocketAddr,
        deadline: Instant,
    ) -> io::Result<TcpStream> {
        let upstream = canonical_upstream(upstream);
        connect_before(deadline, async {
            let socket = if upstream.is_ipv4() {
                TcpSocket::new_v4()?
            } else {
                TcpSocket::new_v6()?
            };
            if let Some(local) = self.source(upstream) {
                socket.bind(local)?;
            }
            socket.set_nodelay(true)?;
            socket.connect(upstream).await
        })
        .await
    }

    /// Authenticate an upstream DNS-over-TLS peer within the same connection deadline.
    pub async fn connect_dot(
        self,
        upstream: SocketAddr,
        name: ServerName<'static>,
        tls: &TlsConnector,
        deadline: Instant,
    ) -> io::Result<TlsStream<TcpStream>> {
        let stream = self.connect_tcp(upstream, deadline).await?;
        let stream = connect_before(deadline, tls.connect(name, stream)).await?;
        if stream
            .get_ref()
            .1
            .alpn_protocol()
            .is_some_and(|alpn| alpn != b"dot")
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "unexpected upstream DNS-over-TLS ALPN",
            ));
        }
        Ok(stream)
    }
}

// An expired attempt must not initiate I/O, even if the operation could complete
// immediately. Prefer the timer when both branches become ready together.
async fn connect_before<T>(
    deadline: Instant,
    operation: impl Future<Output = io::Result<T>>,
) -> io::Result<T> {
    if deadline <= Instant::now() {
        return Err(io::ErrorKind::TimedOut.into());
    }
    tokio::select! {
        biased;
        _ = sleep_until(deadline) => Err(io::ErrorKind::TimedOut.into()),
        result = operation => result,
    }
}

fn canonical_upstream(upstream: SocketAddr) -> SocketAddr {
    if let SocketAddr::V6(v6) = upstream
        && let Some(v4) = v6.ip().to_ipv4_mapped()
    {
        return SocketAddr::from((v4, v6.port()));
    }
    upstream
}
