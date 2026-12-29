//! Ownership of native sockets outside the explicit encrypted-connection pools.
use futures_util::io::{AsyncRead, AsyncWrite};
use hickory_net::runtime::{
    DnsTcpStream, DnsUdpSocket, QuicSocketBinder, RuntimeProvider, TokioRuntimeProvider,
};
use std::{
    future::Future,
    io::{self, IoSlice, Write},
    net::SocketAddr,
    ops::{Deref, DerefMut},
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    task::{Context, Poll},
    time::Duration,
};
use tokio::io::{AsyncRead as TokioAsyncRead, AsyncWrite as TokioAsyncWrite, ReadBuf};

/// Independently sampled native UDP/TCP owners, excluding managed encrypted pools.
///
/// TCP connection attempts are not established streams or physical socket counts.
/// A stream remains owned after write-side shutdown until its owner is dropped.
/// Sampling retains counters only, never sockets or runtime task handles. These
/// fields do not cover DNSCrypt, QUIC or process-wide descriptors.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct NativeSocketSnapshot {
    /// UDP sockets being created or bound and still owned by the transport.
    pub udp_sockets: usize,
    /// Established TCP streams, including unpooled DoT and DoH connections.
    pub tcp_streams: usize,
    /// Polled TCP connection attempts whose futures have not completed or dropped.
    pub tcp_connecting: usize,
}

impl NativeSocketSnapshot {
    /// Whether all sampled owners and pending connection attempts have drained.
    /// This does not cover unmeasured transports or prove process-wide closure.
    pub fn quiescent(&self) -> bool {
        self.udp_sockets == 0 && self.tcp_streams == 0 && self.tcp_connecting == 0
    }

    /// Write a separate ownership record; these are not managed-pool reservations.
    pub fn write(&self, out: &mut impl Write) -> io::Result<()> {
        writeln!(
            out,
            "native_socket_ownership version=1 sampling=best_effort scope=native_non_pool_udp_tcp udp_sockets={} tcp_streams={} tcp_connecting={} quiescent={} other_transports=unavailable",
            self.udp_sockets,
            self.tcp_streams,
            self.tcp_connecting,
            self.quiescent()
        )
    }

    /// Write socket owners opened by an explicit-peer forwarder outside its
    /// managed encrypted connection pools.
    pub(crate) fn write_explicit_peer(&self, out: &mut impl Write) -> io::Result<()> {
        writeln!(
            out,
            "explicit_peer_socket_ownership version=1 sampling=best_effort udp_sockets={} tcp_streams={} tcp_connecting={} quiescent={}",
            self.udp_sockets,
            self.tcp_streams,
            self.tcp_connecting,
            self.quiescent()
        )
    }
}

#[derive(Clone, Default)]
pub(crate) struct Monitor(Arc<[AtomicUsize; 3]>);

#[derive(Clone, Copy)]
enum Kind {
    Udp,
    Tcp,
    Connecting,
}

struct Lease {
    monitor: Monitor,
    kind: Kind,
}

impl Drop for Lease {
    fn drop(&mut self) {
        self.monitor.0[self.kind as usize].fetch_sub(1, Ordering::Relaxed);
    }
}

impl Monitor {
    fn acquire(&self, kind: Kind) -> Lease {
        self.0[kind as usize].fetch_add(1, Ordering::Relaxed);
        Lease {
            monitor: self.clone(),
            kind,
        }
    }

    pub(crate) fn snapshot(&self) -> NativeSocketSnapshot {
        NativeSocketSnapshot {
            udp_sockets: self.0[Kind::Udp as usize].load(Ordering::Relaxed),
            tcp_streams: self.0[Kind::Tcp as usize].load(Ordering::Relaxed),
            tcp_connecting: self.0[Kind::Connecting as usize].load(Ordering::Relaxed),
        }
    }

    /// Track an already-created socket until its last owner is dropped.
    pub(crate) fn udp<T>(&self, io: T) -> Tracked<T> {
        Tracked {
            io,
            _lease: self.acquire(Kind::Udp),
        }
    }

    /// Count a pending bind before polling it, including while it is cancelled.
    pub(crate) async fn connect_udp<T>(
        &self,
        future: impl Future<Output = io::Result<T>>,
    ) -> io::Result<Tracked<T>> {
        let udp = self.acquire(Kind::Udp);
        let future = future;
        let io = future.await?;
        Ok(Tracked { io, _lease: udp })
    }

    /// Count a pending connection before polling it, including while it is cancelled.
    pub(crate) async fn connect<T>(
        &self,
        future: impl Future<Output = io::Result<T>>,
    ) -> io::Result<Tracked<T>> {
        let connecting = self.acquire(Kind::Connecting);
        let io = future.await?;
        let stream = Tracked {
            io,
            _lease: self.acquire(Kind::Tcp),
        };
        drop(connecting);
        Ok(stream)
    }
}

/// Drop the IO owner before releasing its accounting lease.
pub(crate) struct Tracked<T> {
    io: T,
    _lease: Lease,
}

impl<T> Deref for Tracked<T> {
    type Target = T;
    fn deref(&self) -> &T {
        &self.io
    }
}
impl<T> DerefMut for Tracked<T> {
    fn deref_mut(&mut self) -> &mut T {
        &mut self.io
    }
}

impl<T: AsyncRead + Unpin> AsyncRead for Tracked<T> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().io).poll_read(cx, buf)
    }
}
impl<T: AsyncWrite + Unpin> AsyncWrite for Tracked<T> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().io).poll_write(cx, buf)
    }
    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().io).poll_write_vectored(cx, bufs)
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().io).poll_flush(cx)
    }
    fn poll_close(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().io).poll_close(cx)
    }
}

impl<T: TokioAsyncRead + Unpin> TokioAsyncRead for Tracked<T> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().io).poll_read(cx, buffer)
    }
}

impl<T: TokioAsyncWrite + Unpin> TokioAsyncWrite for Tracked<T> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().io).poll_write(cx, buffer)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().io).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().io).poll_shutdown(cx)
    }
}
impl<T: DnsTcpStream> DnsTcpStream for Tracked<T> {
    type Time = T::Time;
}
impl<T: DnsUdpSocket> DnsUdpSocket for Tracked<T> {
    type Time = T::Time;
    fn poll_recv_from(
        &self,
        cx: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<io::Result<(usize, SocketAddr)>> {
        self.io.poll_recv_from(cx, buf)
    }
    fn poll_send_to(
        &self,
        cx: &mut Context<'_>,
        buf: &[u8],
        target: SocketAddr,
    ) -> Poll<io::Result<usize>> {
        self.io.poll_send_to(cx, buf, target)
    }
}

#[derive(Clone)]
pub(crate) struct Runtime {
    inner: TokioRuntimeProvider,
    pub(crate) sockets: Monitor,
}

impl Runtime {
    pub(crate) fn new(sockets: Monitor) -> Self {
        Self {
            inner: TokioRuntimeProvider::default(),
            sockets,
        }
    }
}

impl RuntimeProvider for Runtime {
    type Handle = <TokioRuntimeProvider as RuntimeProvider>::Handle;
    type Timer = <TokioRuntimeProvider as RuntimeProvider>::Timer;
    type Udp = Tracked<<TokioRuntimeProvider as RuntimeProvider>::Udp>;
    type Tcp = Tracked<<TokioRuntimeProvider as RuntimeProvider>::Tcp>;
    fn create_handle(&self) -> Self::Handle {
        self.inner.create_handle()
    }
    fn connect_tcp(
        &self,
        server: SocketAddr,
        bind: Option<SocketAddr>,
        timeout: Option<Duration>,
    ) -> Pin<Box<dyn Send + Future<Output = io::Result<Self::Tcp>>>> {
        let future = self.inner.connect_tcp(server, bind, timeout);
        let monitor = self.sockets.clone();
        Box::pin(async move { monitor.connect(future).await })
    }
    fn bind_udp(
        &self,
        local: SocketAddr,
        server: SocketAddr,
    ) -> Pin<Box<dyn Send + Future<Output = io::Result<Self::Udp>>>> {
        let future = self.inner.bind_udp(local, server);
        let monitor = self.sockets.clone();
        Box::pin(async move { monitor.connect_udp(future).await })
    }
    fn quic_binder(&self) -> Option<&dyn QuicSocketBinder> {
        self.inner.quic_binder()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::future::{pending, poll_fn};
    use tokio::{
        net::{TcpListener, UdpSocket},
        time::timeout,
    };

    #[tokio::test]
    async fn s01_resource_001_udp_clones_and_monitors_do_not_retain_the_socket() {
        let monitor = Monitor::default();
        let other = Monitor::default();
        let runtime = Runtime::new(monitor.clone());
        let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let socket = runtime
            .clone()
            .bind_udp("127.0.0.1:0".parse().unwrap(), peer.local_addr().unwrap())
            .await
            .unwrap();
        let socket = Arc::new(socket);
        let alias = socket.clone();
        drop(runtime);
        assert_eq!(monitor.snapshot().udp_sockets, 1);
        assert_eq!(other.snapshot(), NativeSocketSnapshot::default());
        DnsUdpSocket::send_to(&*socket, b"probe", peer.local_addr().unwrap())
            .await
            .unwrap();
        let mut bytes = [0; 8];
        let (size, from) = timeout(Duration::from_secs(2), peer.recv_from(&mut bytes))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&bytes[..size], b"probe");
        peer.send_to(b"reply", from).await.unwrap();
        let (size, _) = timeout(
            Duration::from_secs(2),
            DnsUdpSocket::recv_from(&*socket, &mut bytes),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(&bytes[..size], b"reply");
        drop(socket);
        assert_eq!(monitor.snapshot().udp_sockets, 1);
        drop(alias);
        assert!(monitor.snapshot().quiescent());
    }

    #[tokio::test]
    async fn s01_resource_001_tcp_owns_the_stream_through_write_shutdown() {
        let monitor = Monitor::default();
        let runtime = Runtime::new(monitor.clone());
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut stream = runtime
            .connect_tcp(
                listener.local_addr().unwrap(),
                None,
                Some(Duration::from_secs(2)),
            )
            .await
            .unwrap();
        let (mut peer, _) = listener.accept().await.unwrap();
        assert_eq!(
            monitor.snapshot(),
            NativeSocketSnapshot {
                tcp_streams: 1,
                ..Default::default()
            }
        );
        futures_util::io::AsyncWriteExt::write_all(&mut stream, b"ping")
            .await
            .unwrap();
        let mut bytes = [0; 4];
        tokio::io::AsyncReadExt::read_exact(&mut peer, &mut bytes)
            .await
            .unwrap();
        assert_eq!(&bytes, b"ping");
        tokio::io::AsyncWriteExt::write_all(&mut peer, b"pong")
            .await
            .unwrap();
        futures_util::io::AsyncReadExt::read_exact(&mut stream, &mut bytes)
            .await
            .unwrap();
        assert_eq!(&bytes, b"pong");
        futures_util::io::AsyncWriteExt::close(&mut stream)
            .await
            .unwrap();
        assert_eq!(
            tokio::io::AsyncReadExt::read(&mut peer, &mut bytes)
                .await
                .unwrap(),
            0
        );
        assert_eq!(monitor.snapshot().tcp_streams, 1);
        drop(stream);
        assert!(monitor.snapshot().quiescent());
    }

    #[tokio::test]
    async fn s01_resource_001_unpolled_and_cancelled_connects_release_attempt_ownership() {
        let monitor = Monitor::default();
        let mut bind_udp = Box::pin(monitor.connect_udp(pending::<io::Result<()>>()));
        assert!(monitor.snapshot().quiescent());
        assert!(poll_fn(|cx| Poll::Ready(bind_udp.as_mut().poll(cx).is_pending())).await);
        assert_eq!(
            monitor.snapshot(),
            NativeSocketSnapshot {
                udp_sockets: 1,
                ..Default::default()
            }
        );
        drop(bind_udp);
        assert!(monitor.snapshot().quiescent());

        let mut connect = Box::pin(monitor.connect(pending::<io::Result<()>>()));
        assert!(monitor.snapshot().quiescent());
        assert!(poll_fn(|cx| Poll::Ready(connect.as_mut().poll(cx).is_pending())).await);
        assert_eq!(
            monitor.snapshot(),
            NativeSocketSnapshot {
                tcp_connecting: 1,
                ..Default::default()
            }
        );
        drop(connect);
        assert!(monitor.snapshot().quiescent());
        let failed = Runtime::new(monitor.clone())
            .connect_tcp(
                "127.0.0.1:53".parse().unwrap(),
                Some("[::1]:0".parse().unwrap()),
                Some(Duration::from_secs(2)),
            )
            .await;
        assert!(failed.is_err());
        assert!(monitor.snapshot().quiescent());
    }

    #[test]
    fn s01_resource_001_each_non_pool_owner_keeps_its_report_non_quiescent() {
        for sample in [
            NativeSocketSnapshot {
                udp_sockets: 1,
                ..Default::default()
            },
            NativeSocketSnapshot {
                tcp_streams: 1,
                ..Default::default()
            },
            NativeSocketSnapshot {
                tcp_connecting: 1,
                ..Default::default()
            },
        ] {
            assert!(!sample.quiescent());
            let mut output = Vec::new();
            sample.write(&mut output).unwrap();
            let output = String::from_utf8(output).unwrap();
            assert!(output.contains("scope=native_non_pool_udp_tcp"));
            assert!(output.contains("quiescent=false other_transports=unavailable"));
        }
    }
}
