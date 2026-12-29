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

use crate::counters::{TransportEvent as Event, record};
use crate::proxy::{MAX_HEADER_BYTES, ProxyTrust};
use crate::udp_destination::{Destination, ReceiveRejection};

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

/// Transport that admitted a DNS request.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum Transport {
    /// DNSCrypt carried by UDP.
    DnsCryptUdp,
    /// DNSCrypt carried by TCP.
    DnsCryptTcp,
    /// Plain DNS carried by UDP.
    Udp,
    /// Plain DNS carried by TCP.
    Tcp,
    /// DNS over TLS.
    Dot,
    /// DNS over HTTP/2.
    Doh2,
    /// DNS over HTTP/3.
    Doh3,
    /// DNS over QUIC.
    Doq,
}

/// Immutable connection and request metadata captured at DNS ingress.
///
/// `peer` identifies the client used for policy and authority-view selection.
/// `listener` identifies the local destination that received the request; an
/// unspecified address means the destination could not be observed. Wildcard
/// listeners preserve the packet destination where the platform exposes it.
#[derive(Clone, Copy, Debug)]
pub struct Ingress {
    /// Client address supplied by an allowed proxy, or the kernel peer.
    pub peer: SocketAddr,
    /// Kernel peer for traffic admitted to an explicit PROXY listener.
    pub proxy_peer: Option<SocketAddr>,
    /// Local destination address of this request. Wildcard UDP listeners preserve
    /// each datagram's destination; QUIC uses the connection's local IP when the
    /// platform exposes it. An unspecified IP means the destination is unknown.
    pub listener: SocketAddr,
    /// DNS transport used by this ingress.
    pub transport: Transport,
    /// Absolute deadline used to bound handling of this request.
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
    serve_datagrams(socket, None, limits, None, handler, shutdown).await
}

/// Apply shared encrypted-client request admission to a datagram endpoint.
pub async fn serve_udp_with_admission<F, Reply>(
    socket: UdpSocket,
    limits: IngressLimits,
    clients: crate::ClientAdmission,
    handler: F,
    shutdown: impl Future<Output = ()>,
) -> io::Result<()>
where
    F: Fn(ClientRequest) -> Reply + Send + Sync + 'static,
    Reply: Future<Output = Option<Vec<u8>>> + Send + 'static,
{
    serve_datagrams(socket, None, limits, Some(clients), handler, shutdown).await
}

pub(crate) async fn serve_datagrams<F, Reply>(
    socket: UdpSocket,
    proxy: Option<ProxyTrust>,
    limits: IngressLimits,
    clients: Option<crate::ClientAdmission>,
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
    let local_limits = if clients.is_some() {
        IngressLimits {
            slots_per_peer: limits.slots,
            ..limits
        }
    } else {
        limits
    };
    let mut active = Tasks::new(local_limits, Transport::Udp);
    let mut dispatched_since_retry = false;
    tokio::pin!(shutdown);
    loop {
        tokio::select! {
            biased;
            _ = &mut shutdown => break,
            Some(done) = active.pending.join_next_with_id(), if !active.pending.is_empty() => active.finish(done)?,
            incoming = destination.receive(&socket, &mut buffer) => {
                let (length, kernel_peer, listener) = match incoming {
                    Ok(packet) => packet,
                    Err(error) if error.kind() == io::ErrorKind::InvalidData => {
                        record(Transport::Udp, Event::Received);
                        record(Transport::Udp, Event::ReceiveFailure);
                        if let Some(reason) = error.get_ref().and_then(|cause| cause.downcast_ref::<ReceiveRejection>()) {
                            let event = match reason {
                                ReceiveRejection::TruncatedPacket => Event::Malformed,
                                _ => Event::SourceSelectionFailure,
                            };
                            record(Transport::Udp, event);
                        }
                        continue;
                    }
                    Err(error) => {
                        record(Transport::Udp, Event::ReceiveFailure);
                        return Err(error);
                    }
                };
                record(Transport::Udp, Event::Received);
                let client_peer = canonical_peer(kernel_peer);
                let ip = client_peer.ip();
                // A ready socket can fill the budget before spawned handlers run.
                // Give them one turn, then keep shedding load until we admit work again.
                let rejection = match active.rejection(ip) {
                    Some(_) if dispatched_since_retry => {
                        dispatched_since_retry = false;
                        tokio::select! {
                            biased;
                            _ = &mut shutdown => break,
                            _ = tokio::task::yield_now() => {}
                        }
                        active.recheck(ip)?
                    }
                    reason => reason,
                };
                if let Some(reason) = rejection {
                    record(Transport::Udp, reason);
                    continue;
                }
                let datagram = &buffer[..length];
                let (peer, payload) = if let Some(trust) = &proxy {
                    let Some(datagram) = trust.datagram(client_peer, datagram) else {
                        record(Transport::Udp, Event::ProxyRejected);
                        continue;
                    };
                    datagram
                } else {
                    (client_peer, datagram)
                };
                if !(DNS_HEADER..=maximum).contains(&payload.len()) {
                    record(Transport::Udp, Event::Malformed);
                    continue;
                }
                let permit = match clients.as_ref().map(|clients| clients.datagram(client_peer)).transpose() {
                    Ok(permit) => permit,
                    Err(rejection) => { record(Transport::Udp,rejection.event()); continue; }
                };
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
                dispatched_since_retry = true;
                active.start(ip, crate::admission::run_request(permit,async move {
                    record(Transport::Udp, Event::Dispatched);
                    let reply = match timeout_at(ingress.deadline, handler(ClientRequest::new(ingress, payload))).await {
                        Ok(Some(reply)) => reply,
                        Ok(None) => { record(Transport::Udp, Event::NoReply); return; }
                        Err(_) => { record(Transport::Udp, Event::RequestTimeout); return; }
                    };
                    if reply.len() < DNS_HEADER {
                        record(Transport::Udp, Event::InvalidReply);
                        return;
                    }
                    match timeout_at(ingress.deadline, destination.send(&socket, &reply, kernel_peer, listener)).await {
                        Ok(Ok(())) => record(Transport::Udp, Event::Replied),
                        Ok(Err(_)) => record(Transport::Udp, Event::SendFailure),
                        Err(_) => record(Transport::Udp, Event::WriteTimeout),
                    }
                }));
            }
        }
    }
    active.pending.shutdown().await;
    Ok(())
}

fn canonical_peer(address: SocketAddr) -> SocketAddr {
    let SocketAddr::V6(v6) = address else {
        return address;
    };
    if let Some(ip) = v6.ip().to_ipv4_mapped() {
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
    serve_tcp_inner(listener, limits, None, handler, shutdown).await
}

/// Apply shared encrypted-client connection and request admission to a stream endpoint.
pub async fn serve_tcp_with_admission<F, Reply>(
    listener: TcpListener,
    limits: IngressLimits,
    clients: crate::ClientAdmission,
    handler: F,
    shutdown: impl Future<Output = ()>,
) -> io::Result<()>
where
    F: Fn(ClientRequest) -> Reply + Send + Sync + 'static,
    Reply: Future<Output = Option<Vec<u8>>> + Send + 'static,
{
    serve_tcp_inner(listener, limits, Some(clients), handler, shutdown).await
}

async fn serve_tcp_inner<F, Reply>(
    listener: TcpListener,
    limits: IngressLimits,
    clients: Option<crate::ClientAdmission>,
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
        if clients.is_some() {
            IngressLimits {
                slots_per_peer: limits.slots,
                ..limits
            }
        } else {
            limits
        },
        Transport::Tcp,
        move |stream, peer, listener| {
            let admitted = match clients
                .as_ref()
                .map(|clients| clients.connection(peer))
                .transpose()
            {
                Ok(admitted) => admitted,
                Err(rejection) => {
                    record(Transport::Tcp, rejection.event());
                    return None;
                }
            };
            let handler = Arc::clone(&handler);
            Some(async move {
                let context = StreamContext {
                    peer,
                    listener,
                    proxy_peer: None,
                    transport: Transport::Tcp,
                    client: admitted.as_ref().map(crate::ClientPermit::scope),
                };
                let _connection = admitted;
                let _ = serve_stream(stream, context, limits, &*handler).await;
            })
        },
        shutdown,
    )
    .await
}

pub(crate) async fn serve_connections<C, Session>(
    listener: TcpListener,
    limits: IngressLimits,
    transport: Transport,
    serve: C,
    shutdown: impl Future<Output = ()>,
) -> io::Result<()>
where
    C: Fn(TcpStream, SocketAddr, SocketAddr) -> Option<Session>,
    Session: Future<Output = ()> + Send + 'static,
{
    limits.validate()?;
    let mut active = Tasks::new(limits, transport);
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
                    record(transport, Event::ConnectionAccepted);
                    accept_backoffs = 0;
                    let Ok(listener) = stream.local_addr() else {
                        record(transport, Event::SourceSelectionFailure);
                        continue;
                    };
                    let peer = canonical_peer(peer);
                    let listener = canonical_peer(listener);
                    if !active.has_slot(peer.ip()) {
                        // Give completed connections one turn to return their slots.
                        tokio::task::yield_now().await;
                        while let Some(done) = active.pending.try_join_next_with_id() {
                            active.finish(done)?;
                        }
                        if let Some(reason) = active.rejection(peer.ip()) {
                            record(transport, reason);
                            continue;
                        }
                    }
                    if stream.set_nodelay(true).is_err() {
                        record(transport, Event::ReceiveFailure);
                        continue;
                    }
                    if let Some(session) = serve(stream, peer, listener) {
                        active.start(peer.ip(), session);
                    }
                }
                Err(error) if temporary_accept_error(&error) => {
                    record(transport, Event::AcceptBackoff);
                    accept_backoffs = accept_backoffs.saturating_add(1);
                    if accept_backoffs.is_power_of_two() {
                        eprintln!("DNS TCP accept backoff {accept_backoffs}: {error}");
                    }
                    retry_at = Instant::now() + ACCEPT_BACKOFF;
                }
                Err(error) => {
                    record(transport, Event::ReceiveFailure);
                    return Err(error);
                }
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

pub(crate) struct StreamContext {
    pub(crate) peer: SocketAddr,
    pub(crate) listener: SocketAddr,
    pub(crate) proxy_peer: Option<SocketAddr>,
    pub(crate) transport: Transport,
    pub(crate) client: Option<crate::ClientScope>,
}

impl StreamContext {
    pub(crate) fn new(
        peer: SocketAddr,
        listener: SocketAddr,
        proxy_peer: Option<SocketAddr>,
        transport: Transport,
    ) -> Self {
        Self {
            peer,
            listener,
            proxy_peer,
            transport,
            client: None,
        }
    }
}

pub(crate) async fn serve_stream<F, Reply>(
    mut stream: impl AsyncRead + AsyncWrite + Unpin,
    context: StreamContext,
    limits: IngressLimits,
    handler: &F,
) -> io::Result<()>
where
    F: Fn(ClientRequest) -> Reply,
    Reply: Future<Output = Option<Vec<u8>>>,
{
    let StreamContext {
        peer,
        listener,
        proxy_peer,
        transport,
        client,
    } = context;
    loop {
        let payload = match timeout(
            limits.frame_timeout,
            read_frame(&mut stream, limits.max_request_bytes),
        )
        .await
        {
            Ok(Ok(Some(payload))) => payload,
            Ok(Ok(None)) => return Ok(()),
            Ok(Err(error)) => {
                let event = if matches!(
                    error.kind(),
                    io::ErrorKind::InvalidData | io::ErrorKind::UnexpectedEof
                ) {
                    Event::Malformed
                } else {
                    Event::ReceiveFailure
                };
                record(transport, event);
                return Err(error);
            }
            Err(error) => {
                record(transport, Event::FrameTimeout);
                return Err(error.into());
            }
        };
        record(transport, Event::Received);
        let ingress = Ingress {
            peer,
            proxy_peer,
            listener,
            transport,
            deadline: limits.deadline()?,
        };
        let permit = match client.as_ref().map(crate::ClientScope::request).transpose() {
            Ok(permit) => permit,
            Err(rejection) => {
                record(transport, rejection.event());
                return Err(io::ErrorKind::WouldBlock.into());
            }
        };
        let operation = async {
            record(transport, Event::Dispatched);
            handler(ClientRequest::new(ingress, payload)).await
        };
        let result = match &permit {
            Some(permit) => timeout_at(ingress.deadline, permit.with_scope(operation)).await,
            None => timeout_at(ingress.deadline, operation).await,
        };
        let reply = match result {
            Ok(Some(reply)) => reply,
            Ok(None) => {
                record(transport, Event::NoReply);
                continue;
            }
            Err(error) => {
                record(transport, Event::RequestTimeout);
                return Err(error.into());
            }
        };
        if !(DNS_HEADER..=usize::from(u16::MAX)).contains(&reply.len()) {
            record(transport, Event::InvalidReply);
            return Err(io::ErrorKind::InvalidData.into());
        }
        match timeout_at(ingress.deadline, write_frame(&mut stream, &reply)).await {
            Ok(Ok(())) => record(transport, Event::Replied),
            Ok(Err(error)) => {
                record(transport, Event::SendFailure);
                return Err(error);
            }
            Err(error) => {
                record(transport, Event::WriteTimeout);
                return Err(error.into());
            }
        }
    }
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
    transport: Transport,
}

impl Tasks {
    pub(crate) fn new(limits: IngressLimits, transport: Transport) -> Self {
        Self {
            pending: JoinSet::new(),
            owners: HashMap::new(),
            peers: HashMap::new(),
            limits,
            transport,
        }
    }

    pub(crate) fn has_slot(&self, ip: IpAddr) -> bool {
        self.rejection(ip).is_none()
    }

    pub(crate) fn rejection(&self, ip: IpAddr) -> Option<Event> {
        if self.pending.len() >= self.limits.slots.get() {
            Some(Event::GlobalLimit)
        } else if self.peers.get(&ip).copied().unwrap_or_default()
            >= self.limits.slots_per_peer.get()
        {
            Some(Event::PeerLimit)
        } else {
            None
        }
    }

    /// Return completed slots only until this peer can enter. Never wait for live work.
    pub(crate) fn recheck(&mut self, ip: IpAddr) -> io::Result<Option<Event>> {
        while let Some(done) = self.pending.try_join_next_with_id() {
            self.finish(done)?;
            if self.has_slot(ip) {
                return Ok(None);
            }
        }
        Ok(self.rejection(ip))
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
            let (kind, event) = if error.is_panic() {
                ("panicked", Event::TaskFailure)
            } else {
                ("was cancelled", Event::Cancelled)
            };
            record(self.transport, event);
            eprintln!("DNS ingress task {id:?} {kind}");
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, SocketAddrV6};

    #[test]
    fn s03_udp_dest_002_canonical_peer_preserves_ipv4() {
        let address = SocketAddr::from(([192, 0, 2, 1], 53000));
        assert_eq!(canonical_peer(address), address);
    }

    #[test]
    fn s03_udp_dest_002_canonical_peer_preserves_native_ipv6() {
        let address = SocketAddr::V6(SocketAddrV6::new(
            "2001:db8::1".parse().unwrap(),
            53000,
            0,
            7,
        ));
        assert_eq!(canonical_peer(address), address);
    }

    #[test]
    fn s03_udp_dest_002_canonical_peer_unmaps_ipv4_mapped_ipv6() {
        let address = SocketAddr::V6(SocketAddrV6::new(
            Ipv4Addr::new(192, 0, 2, 1).to_ipv6_mapped(),
            53000,
            0,
            7,
        ));
        assert_eq!(
            canonical_peer(address),
            SocketAddr::from(([192, 0, 2, 1], 53000))
        );
    }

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
        let mut tasks = Tasks::new(limits, Transport::Udp);
        tasks.start(peer, std::future::pending());
        assert!(!tasks.has_slot(peer));
        tasks.pending.abort_all();
        let done = tasks.pending.join_next_with_id().await.unwrap();
        assert!(done.as_ref().is_err_and(JoinError::is_cancelled));
        tasks.finish(done).unwrap();
        assert!(tasks.has_slot(peer));
    }

    #[tokio::test]
    async fn s03_transport_counters_001_stream_failures_keep_distinct_reasons() {
        use crate::{TransportEvent as Event, transport_counters};
        // This synthetic transport tag isolates the process-wide counter checks
        // from the real-socket unit tests running concurrently in this binary.
        let transport = Transport::DnsCryptTcp;
        let baseline = transport_counters();
        let addr = "127.0.0.1:53".parse().unwrap();
        let limits = IngressLimits {
            frame_timeout: Duration::from_millis(20),
            request_timeout: Duration::from_millis(20),
            ..IngressLimits::default()
        };
        let get =
            |event| transport_counters().get(transport, event) - baseline.get(transport, event);

        let (_client, server) = tokio::io::duplex(64);
        let reply = |request: ClientRequest| std::future::ready(Some(request.payload));
        let error = serve_stream(
            server,
            StreamContext::new(addr, addr, None, transport),
            limits,
            &reply,
        )
        .await
        .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert_eq!(get(Event::FrameTimeout), 1);
        assert_eq!(get(Event::Dispatched), 0);

        let (mut client, server) = tokio::io::duplex(64);
        client.write_all(&[0, 11]).await.unwrap();
        let error = serve_stream(
            server,
            StreamContext::new(addr, addr, None, transport),
            limits,
            &reply,
        )
        .await
        .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert_eq!(get(Event::Malformed), 1);
        assert_eq!(get(Event::Dispatched), 0);

        let (mut client, server) = tokio::io::duplex(64);
        client.write_all(&[0, 12]).await.unwrap();
        client.write_all(&[0; 12]).await.unwrap();
        let hold = |_: ClientRequest| std::future::pending();
        let error = serve_stream(
            server,
            StreamContext::new(addr, addr, None, transport),
            limits,
            &hold,
        )
        .await
        .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert_eq!(get(Event::RequestTimeout), 1);
        assert_eq!(get(Event::WriteTimeout), 0);

        let (mut client, server) = tokio::io::duplex(16);
        client.write_all(&[0, 12]).await.unwrap();
        client.write_all(&[0; 12]).await.unwrap();
        let large = |_: ClientRequest| std::future::ready(Some(vec![0; 64]));
        let error = serve_stream(
            server,
            StreamContext::new(addr, addr, None, transport),
            limits,
            &large,
        )
        .await
        .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert_eq!(get(Event::WriteTimeout), 1);
        assert_eq!(get(Event::RequestTimeout), 1);

        let (mut client, server) = tokio::io::duplex(64);
        client.write_all(&[0, 12]).await.unwrap();
        client.write_all(&[0; 12]).await.unwrap();
        drop(client);
        let error = serve_stream(
            server,
            StreamContext::new(addr, addr, None, transport),
            limits,
            &reply,
        )
        .await
        .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::BrokenPipe);
        assert_eq!(get(Event::SendFailure), 1);
        assert_eq!(get(Event::Replied), 0);
    }
}
