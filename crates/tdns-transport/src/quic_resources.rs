//! Registered QUIC UDP ownership, including endpoint-driver and poller lifetimes.

use std::io::{self, IoSliceMut};
use std::net::{SocketAddr, UdpSocket};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll};

use quinn::udp::{RecvMeta, Transmit};
use quinn::{AsyncUdpSocket, Endpoint, EndpointConfig, UdpPoller};

/// Observe a socket domain without retaining endpoints, drivers or socket IO.
#[derive(Clone, Debug, Default)]
pub struct QuicSocketMonitor(Arc<AtomicUsize>);

/// An atomic sample of registered project-owned QUIC sockets, not connections,
/// streams, buffer residency or opaque native-resolver QUIC sockets.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct QuicSocketSnapshot {
    pub udp_sockets: usize,
}

impl QuicSocketMonitor {
    pub fn snapshot(&self) -> QuicSocketSnapshot {
        QuicSocketSnapshot {
            udp_sockets: self.0.load(Ordering::Relaxed),
        }
    }

    /// Shared manager/view clones must be counted only once when reporting.
    pub fn same_domain(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }

    fn track(&self, io: Arc<dyn AsyncUdpSocket>) -> Arc<TrackedSocket> {
        self.0.fetch_add(1, Ordering::Relaxed);
        Arc::new(TrackedSocket {
            io,
            _owner: SocketOwner(self.0.clone()),
        })
    }
}

#[derive(Debug)]
struct SocketOwner(Arc<AtomicUsize>);

impl Drop for SocketOwner {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

#[derive(Debug)]
struct TrackedSocket {
    // Drop IO before decrementing the registered owner count.
    io: Arc<dyn AsyncUdpSocket>,
    _owner: SocketOwner,
}

#[derive(Debug)]
struct TrackedPoller {
    // A runtime poller can retain its socket independently of the endpoint.
    // Drop it before releasing the tracked wrapper's final reference.
    io: Pin<Box<dyn UdpPoller>>,
    _socket: Arc<TrackedSocket>,
}

impl UdpPoller for TrackedPoller {
    fn poll_writable(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.get_mut().io.as_mut().poll_writable(cx)
    }
}

impl AsyncUdpSocket for TrackedSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Box::pin(TrackedPoller {
            io: self.io.clone().create_io_poller(),
            _socket: self,
        })
    }

    fn try_send(&self, transmit: &Transmit<'_>) -> io::Result<()> {
        self.io.try_send(transmit)
    }

    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        self.io.poll_recv(cx, bufs, meta)
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.io.local_addr()
    }

    fn max_transmit_segments(&self) -> usize {
        self.io.max_transmit_segments()
    }

    fn max_receive_segments(&self) -> usize {
        self.io.max_receive_segments()
    }

    fn may_fragment(&self) -> bool {
        self.io.may_fragment()
    }
}

fn endpoint(
    socket: UdpSocket,
    server: Option<quinn::ServerConfig>,
    monitor: &QuicSocketMonitor,
) -> io::Result<Endpoint> {
    let runtime =
        quinn::default_runtime().ok_or_else(|| io::Error::other("no async runtime found"))?;
    let socket = monitor.track(runtime.wrap_udp_socket(socket)?);
    Endpoint::new_with_abstract_socket(EndpointConfig::default(), server, socket, runtime)
}

pub(crate) fn server(
    config: quinn::ServerConfig,
    addr: SocketAddr,
    monitor: &QuicSocketMonitor,
) -> io::Result<Endpoint> {
    endpoint(UdpSocket::bind(addr)?, Some(config), monitor)
}

pub(crate) fn client(addr: SocketAddr, monitor: &QuicSocketMonitor) -> io::Result<Endpoint> {
    // Match Quinn's client binding, including its best-effort IPv6 dual stack.
    let socket = socket2::Socket::new(
        socket2::Domain::for_address(addr),
        socket2::Type::DGRAM,
        Some(socket2::Protocol::UDP),
    )?;
    if addr.is_ipv6() {
        let _ = socket.set_only_v6(false);
    }
    socket.bind(&addr.into())?;
    endpoint(socket.into(), None, monitor)
}

#[cfg(test)]
mod tests;
