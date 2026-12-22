use std::collections::HashMap;
use std::future::Future;
use std::io::{self, IoSlice};
use std::net::{IpAddr, SocketAddr};
use std::num::NonZeroUsize;
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::task::{Id, JoinError, JoinSet};
use tokio::time::{Instant, timeout, timeout_at};

use crate::proxy::{MAX_HEADER_BYTES, ProxyTrust};
use crate::udp_destination::Destination;

pub(crate) const DNS_HEADER: usize = 12;
const ACCEPT_BACKOFF: Duration = Duration::from_millis(100);

/// Bind classic DNS over TCP and UDP at the same address.
///
/// With port zero, an available TCP port may already be in use for UDP.
/// Ask the kernel for another ephemeral port only for that collision.
pub async fn bind_dns(addr: SocketAddr) -> io::Result<(TcpListener, UdpSocket)> {
    let mut retries = 15;
    loop {
        let tcp = TcpListener::bind(addr).await?;
        match UdpSocket::bind(tcp.local_addr()?).await {
            Ok(udp) => {
                Destination::new(&udp)?;
                return Ok((tcp, udp));
            }
            Err(error)
                if addr.port() == 0 && error.kind() == io::ErrorKind::AddrInUse && retries > 0 =>
            {
                retries -= 1;
            }
            Err(error) => return Err(error),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Transport {
    DnsCryptUdp,
    DnsCryptTcp,
    Udp,
    Tcp,
    Dot,
    Doh2,
    Doh3,
    Doq,
}

#[derive(Clone, Copy, Debug)]
pub struct Ingress {
    /// Client address supplied by an allowed proxy, or the kernel peer.
    pub peer: SocketAddr,
    /// Kernel peer for traffic admitted to an explicit PROXY listener.
    pub proxy_peer: Option<SocketAddr>,
    pub listener: SocketAddr,
    pub transport: Transport,
    pub deadline: Instant,
}

pub struct ClientRequest {
    pub ingress: Ingress,
    pub payload: Vec<u8>,
    pub listener_name: Option<ListenerName>,
}

impl ClientRequest {
    pub fn new(ingress: Ingress, payload: Vec<u8>) -> Self {
        Self {
            ingress,
            payload,
            listener_name: None,
        }
    }
}

/// Client-supplied listener metadata. Admission uses the socket peer.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ListenerName {
    Https { host: Arc<str>, port: u16 },
    Tls(Arc<str>),
}

#[derive(Clone, Copy, Debug)]
pub struct IngressLimits {
    pub slots: NonZeroUsize,
    pub slots_per_peer: NonZeroUsize,
    pub max_request_bytes: u16,
    pub frame_timeout: Duration,
    pub request_timeout: Duration,
}

impl Default for IngressLimits {
    fn default() -> Self {
        Self {
            slots: NonZeroUsize::new(128).unwrap(),
            slots_per_peer: NonZeroUsize::new(16).unwrap(),
            max_request_bytes: 4096,
            frame_timeout: Duration::from_secs(5),
            request_timeout: Duration::from_secs(3),
        }
    }
}

impl IngressLimits {
    pub(crate) fn validate(self) -> io::Result<()> {
        if usize::from(self.max_request_bytes) < DNS_HEADER
            || self.frame_timeout.is_zero()
            || self.request_timeout.is_zero()
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid DNS ingress limits",
            ));
        }
        Ok(())
    }

    pub(crate) fn deadline(self) -> io::Result<Instant> {
        Instant::now()
            .checked_add(self.request_timeout)
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "DNS request deadline overflows",
                )
            })
    }
}

/// Serve UDP, preserving the destination address of each query on wildcard listeners.
/// Oversized and overloaded requests are dropped before allocating a task.
pub async fn serve_udp<F, Reply>(
    socket: UdpSocket,
    limits: IngressLimits,
    handler: F,
    shutdown: impl Future<Output = ()>,
) -> io::Result<()>
where
    F: Fn(ClientRequest) -> Reply + Send + Sync + 'static,
    Reply: Future<Output = Option<Vec<u8>>> + Send + 'static,
{
    serve_datagrams(socket, None, limits, handler, shutdown).await
}

pub(crate) async fn serve_datagrams<F, Reply>(
    socket: UdpSocket,
    proxy: Option<ProxyTrust>,
    limits: IngressLimits,
    handler: F,
    shutdown: impl Future<Output = ()>,
) -> io::Result<()>
where
    F: Fn(ClientRequest) -> Reply + Send + Sync + 'static,
    Reply: Future<Output = Option<Vec<u8>>> + Send + 'static,
{
    limits.validate()?;
    let destination = Destination::new(&socket)?;
    let socket = Arc::new(socket);
    let handler = Arc::new(handler);
    let maximum = usize::from(limits.max_request_bytes);
    let allowance = if proxy.is_some() { MAX_HEADER_BYTES } else { 0 };
    let mut buffer = vec![0; maximum + allowance + 1];
    let mut active = Tasks::new(limits);
    tokio::pin!(shutdown);
    loop {
        tokio::select! {
            biased;
            _ = &mut shutdown => break,
            Some(done) = active.pending.join_next_with_id(), if !active.pending.is_empty() => active.finish(done)?,
            incoming = destination.receive(&socket, &mut buffer) => {
                let (length, kernel_peer, listener) = match incoming {
                    Ok(packet) => packet,
                    Err(error) if error.kind() == io::ErrorKind::InvalidData => continue,
                    Err(error) => return Err(error),
                };
                let client_peer = canonical_peer(kernel_peer);
                if !active.has_slot(client_peer.ip()) {
                    continue;
                }
                let datagram = &buffer[..length];
                let (peer, payload) = if let Some(trust) = &proxy {
                    let Some(datagram) = trust.datagram(client_peer, datagram) else { continue };
                    datagram
                } else {
                    (client_peer, datagram)
                };
                if !(DNS_HEADER..=maximum).contains(&payload.len()) {
                    continue;
                }
                let socket = Arc::clone(&socket);
                let handler = Arc::clone(&handler);
                let ingress = Ingress {
                    peer,
                    proxy_peer: proxy.as_ref().map(|_| client_peer),
                    listener: canonical_peer(listener),
                    transport: Transport::Udp,
                    deadline: limits.deadline()?,
                };
                let payload = payload.to_vec();
                active.start(client_peer.ip(), async move {
                    let _ = timeout_at(ingress.deadline, async {
                        if let Some(reply) = handler(ClientRequest::new(ingress, payload)).await
                            && reply.len() >= DNS_HEADER
                        {
                            let _ = destination.send(&socket, &reply, kernel_peer, listener).await;
                        }
                    }).await;
                });
            }
        }
    }
    active.pending.shutdown().await;
    Ok(())
}

fn canonical_peer(address: SocketAddr) -> SocketAddr {
    if let SocketAddr::V6(v6) = address
        && let Some(ip) = v6.ip().to_ipv4_mapped()
    {
        return SocketAddr::new(ip.into(), v6.port());
    }
    address
}

/// Accept DNS-over-TCP on an existing listener. Connections have their own
/// admission slots and handle pipelined frames in order.
pub async fn serve_tcp<F, Reply>(
    listener: TcpListener,
    limits: IngressLimits,
    handler: F,
    shutdown: impl Future<Output = ()>,
) -> io::Result<()>
where
    F: Fn(ClientRequest) -> Reply + Send + Sync + 'static,
    Reply: Future<Output = Option<Vec<u8>>> + Send + 'static,
{
    let handler = Arc::new(handler);
    serve_connections(
        listener,
        limits,
        move |stream, peer, listener| {
            let handler = Arc::clone(&handler);
            Some(async move {
                let _ = serve_stream(
                    stream,
                    peer,
                    listener,
                    None,
                    Transport::Tcp,
                    limits,
                    &*handler,
                )
                .await;
            })
        },
        shutdown,
    )
    .await
}

pub(crate) async fn serve_connections<C, Session>(
    listener: TcpListener,
    limits: IngressLimits,
    serve: C,
    shutdown: impl Future<Output = ()>,
) -> io::Result<()>
where
    C: Fn(TcpStream, SocketAddr, SocketAddr) -> Option<Session>,
    Session: Future<Output = ()> + Send + 'static,
{
    limits.validate()?;
    let mut active = Tasks::new(limits);
    let mut retry_at = Instant::now();
    let mut accept_backoffs = 0u64;
    tokio::pin!(shutdown);
    loop {
        tokio::select! {
            biased;
            _ = &mut shutdown => break,
            Some(done) = active.pending.join_next_with_id(), if !active.pending.is_empty() => active.finish(done)?,
            incoming = async {
                tokio::time::sleep_until(retry_at).await;
                listener.accept().await
            }, if active.pending.len() < limits.slots.get() => match incoming {
                Ok((stream, peer)) => {
                    accept_backoffs = 0;
                    let Ok(listener) = stream.local_addr() else { continue };
                    let peer = canonical_peer(peer);
                    let listener = canonical_peer(listener);
                    if !active.has_slot(peer.ip()) {
                        // Give completed connections one turn to return their slots.
                        tokio::task::yield_now().await;
                        while let Some(done) = active.pending.try_join_next_with_id() {
                            active.finish(done)?;
                        }
                        if !active.has_slot(peer.ip()) {
                            continue;
                        }
                    }
                    if stream.set_nodelay(true).is_err() {
                        continue;
                    }
                    if let Some(session) = serve(stream, peer, listener) {
                        active.start(peer.ip(), session);
                    }
                }
                Err(error) if temporary_accept_error(&error) => {
                    accept_backoffs = accept_backoffs.saturating_add(1);
                    if accept_backoffs.is_power_of_two() {
                        eprintln!("DNS TCP accept backoff {accept_backoffs}: {error}");
                    }
                    retry_at = Instant::now() + ACCEPT_BACKOFF;
                }
                Err(error) => return Err(error),
            },
        }
    }
    drop(listener);
    active.pending.shutdown().await;
    Ok(())
}

fn temporary_accept_error(error: &io::Error) -> bool {
    if matches!(
        error.kind(),
        io::ErrorKind::Interrupted | io::ErrorKind::ConnectionAborted | io::ErrorKind::WouldBlock
    ) {
        return true;
    }
    #[cfg(unix)]
    {
        matches!(
            error.raw_os_error(),
            Some(libc::EMFILE | libc::ENFILE | libc::ENOBUFS)
        )
    }
    #[cfg(not(unix))]
    {
        false
    }
}

pub(crate) async fn serve_stream<F, Reply>(
    mut stream: impl AsyncRead + AsyncWrite + Unpin,
    peer: SocketAddr,
    listener: SocketAddr,
    proxy_peer: Option<SocketAddr>,
    transport: Transport,
    limits: IngressLimits,
    handler: &F,
) -> io::Result<()>
where
    F: Fn(ClientRequest) -> Reply,
    Reply: Future<Output = Option<Vec<u8>>>,
{
    while let Some(payload) = timeout(
        limits.frame_timeout,
        read_frame(&mut stream, limits.max_request_bytes),
    )
    .await??
    {
        let ingress = Ingress {
            peer,
            proxy_peer,
            listener,
            transport,
            deadline: limits.deadline()?,
        };
        timeout_at(ingress.deadline, async {
            if let Some(reply) = handler(ClientRequest::new(ingress, payload)).await {
                write_frame(&mut stream, &reply).await?;
            }
            Ok::<_, io::Error>(())
        })
        .await??;
    }
    Ok(())
}

pub(crate) async fn read_frame(
    stream: &mut (impl AsyncRead + Unpin),
    maximum: u16,
) -> io::Result<Option<Vec<u8>>> {
    let mut prefix = [0; 2];
    let first = stream.read(&mut prefix).await?;
    if first == 0 {
        return Ok(None);
    }
    stream.read_exact(&mut prefix[first..]).await?;
    let length = usize::from(u16::from_be_bytes(prefix));
    if !(DNS_HEADER..=usize::from(maximum)).contains(&length) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid DNS TCP frame length",
        ));
    }
    let mut payload = vec![0; length];
    stream.read_exact(&mut payload).await?;
    Ok(Some(payload))
}

pub(crate) async fn write_frame(
    stream: &mut (impl AsyncWrite + Unpin),
    payload: &[u8],
) -> io::Result<()> {
    let length = u16::try_from(payload.len()).map_err(|_| io::ErrorKind::InvalidData)?;
    if payload.len() < DNS_HEADER {
        return Err(io::ErrorKind::InvalidData.into());
    }
    // Pass the length field and payload together, including when a partial
    // write leaves bytes from either slice pending.
    let prefix = length.to_be_bytes();
    let mut buffer = [IoSlice::new(&prefix), IoSlice::new(payload)];
    let mut remaining = buffer.as_mut_slice();
    while !remaining.is_empty() {
        let written = stream.write_vectored(remaining).await?;
        if written == 0 {
            return Err(io::ErrorKind::WriteZero.into());
        }
        IoSlice::advance_slices(&mut remaining, written);
    }
    Ok(())
}

pub(crate) struct Tasks {
    pub(crate) pending: JoinSet<()>,
    owners: HashMap<Id, IpAddr>,
    peers: HashMap<IpAddr, usize>,
    limits: IngressLimits,
}

impl Tasks {
    pub(crate) fn new(limits: IngressLimits) -> Self {
        Self {
            pending: JoinSet::new(),
            owners: HashMap::new(),
            peers: HashMap::new(),
            limits,
        }
    }

    pub(crate) fn has_slot(&self, ip: IpAddr) -> bool {
        self.pending.len() < self.limits.slots.get()
            && self.peers.get(&ip).copied().unwrap_or_default() < self.limits.slots_per_peer.get()
    }

    pub(crate) fn start(&mut self, ip: IpAddr, task: impl Future<Output = ()> + Send + 'static) {
        *self.peers.entry(ip).or_default() += 1;
        let id = self.pending.spawn(task).id();
        self.owners.insert(id, ip);
    }

    pub(crate) fn finish(&mut self, finished: Result<(Id, ()), JoinError>) -> io::Result<()> {
        let id = match &finished {
            Ok((id, ())) => *id,
            Err(error) => error.id(),
        };
        let ip = self
            .owners
            .remove(&id)
            .ok_or_else(|| io::Error::other("ingress task did not have an admission owner"))?;
        let std::collections::hash_map::Entry::Occupied(mut active) = self.peers.entry(ip) else {
            return Err(io::Error::other(
                "ingress task did not have an admission slot",
            ));
        };
        if *active.get() == 1 {
            active.remove();
        } else {
            *active.get_mut() -= 1;
        }
        if let Err(error) = finished {
            let kind = if error.is_panic() {
                "panicked"
            } else {
                "was cancelled"
            };
            eprintln!("DNS ingress task {id:?} {kind}");
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn s05_admission_001_resource_exhaustion_on_accept_uses_backoff() {
        for code in [libc::EMFILE, libc::ENFILE, libc::ENOBUFS] {
            assert!(temporary_accept_error(&io::Error::from_raw_os_error(code)));
        }
        assert!(!temporary_accept_error(
            &io::ErrorKind::PermissionDenied.into()
        ));
    }

    #[tokio::test]
    async fn s05_admission_001_cancellation_returns_the_peer_slot() {
        let limits = IngressLimits {
            slots: NonZeroUsize::new(1).unwrap(),
            slots_per_peer: NonZeroUsize::new(1).unwrap(),
            ..IngressLimits::default()
        };
        let peer = IpAddr::from([127, 0, 0, 1]);
        let mut tasks = Tasks::new(limits);
        tasks.start(peer, std::future::pending());
        assert!(!tasks.has_slot(peer));
        tasks.pending.abort_all();
        let done = tasks.pending.join_next_with_id().await.unwrap();
        assert!(done.as_ref().is_err_and(JoinError::is_cancelled));
        tasks.finish(done).unwrap();
        assert!(tasks.has_slot(peer));
    }
}
