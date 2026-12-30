use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;

use quinn::crypto::rustls::QuicServerConfig;
use quinn::{Endpoint, VarInt};
use tokio::time::timeout;

use crate::doh::MAX_STREAMS;
use crate::ingress::{ClientRequest, IngressLimits, Tasks};
use crate::tls::TlsIdentity;
use crate::{Transport, TransportEvent as Event, counters::record};
use crate::{doh3, doq};

/// The application protocol advertised by a QUIC DNS listener.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum QuicProtocol {
    Doq,
    Doh3,
}

/// A bound QUIC endpoint using TLS 1.3 without early data.
pub struct QuicListener {
    endpoint: Endpoint,
    protocol: QuicProtocol,
    limits: IngressLimits,
    sockets: crate::QuicSocketMonitor,
}

impl QuicListener {
    pub fn bind(
        addr: SocketAddr,
        protocol: QuicProtocol,
        identity: &TlsIdentity,
        limits: IngressLimits,
    ) -> io::Result<Self> {
        let alpn: &[u8] = match protocol {
            QuicProtocol::Doq => b"doq",
            QuicProtocol::Doh3 => b"h3",
        };
        Self::bind_tls(addr, protocol, identity.server_config(alpn, true)?, limits)
    }

    pub(crate) fn bind_tls(
        addr: SocketAddr,
        protocol: QuicProtocol,
        tls: rustls::ServerConfig,
        limits: IngressLimits,
    ) -> io::Result<Self> {
        limits.validate()?;
        let (unidirectional_streams, receive_window) = match protocol {
            QuicProtocol::Doq => (0, u32::from(limits.max_request_bytes) + 2),
            QuicProtocol::Doh3 => (8, 128 * 1024),
        };
        let crypto = QuicServerConfig::try_from(tls).map_err(io::Error::other)?;
        let mut server = quinn::ServerConfig::with_crypto(Arc::new(crypto));
        server.migration(false);
        let mut transport = quinn::TransportConfig::default();
        transport
            .max_concurrent_bidi_streams(VarInt::from_u32(MAX_STREAMS))
            .max_concurrent_uni_streams(VarInt::from_u32(unidirectional_streams))
            .datagram_receive_buffer_size(None)
            .stream_receive_window(VarInt::from_u32(receive_window))
            .max_idle_timeout(Some(
                limits.frame_timeout.try_into().map_err(io::Error::other)?,
            ));
        server.transport_config(Arc::new(transport));
        let sockets = crate::QuicSocketMonitor::default();
        Ok(Self {
            endpoint: crate::quic_resources::server(server, addr, &sockets)?,
            protocol,
            limits,
            sockets,
        })
    }

    pub fn socket_monitor(&self) -> crate::QuicSocketMonitor {
        self.sockets.clone()
    }

    pub fn protocol(&self) -> QuicProtocol {
        self.protocol
    }

    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.endpoint.local_addr()
    }

    pub async fn serve<F, Reply>(
        self,
        handler: F,
        shutdown: impl Future<Output = ()>,
    ) -> io::Result<()>
    where
        F: Fn(ClientRequest) -> Reply + Send + Sync + 'static,
        Reply: Future<Output = Option<Vec<u8>>> + Send + 'static,
    {
        let admission = crate::ClientAdmission::for_ingress(self.limits)?;
        self.serve_with_admission(admission, handler, shutdown)
            .await
    }

    pub async fn serve_with_admission<F, Reply>(
        self,
        admission: crate::ClientAdmission,
        handler: F,
        shutdown: impl Future<Output = ()>,
    ) -> io::Result<()>
    where
        F: Fn(ClientRequest) -> Reply + Send + Sync + 'static,
        Reply: Future<Output = Option<Vec<u8>>> + Send + 'static,
    {
        let listener = self.local_addr()?;
        let limits = self.limits;
        let protocol = self.protocol;
        let transport = match protocol {
            QuicProtocol::Doq => Transport::Doq,
            QuicProtocol::Doh3 => Transport::Doh3,
        };
        let mut active = Tasks::new(
            IngressLimits {
                slots_per_peer: limits.slots,
                ..limits
            },
            transport,
        );
        let handler = Arc::new(handler);
        tokio::pin!(shutdown);
        loop {
            tokio::select! {
                biased;
                _ = &mut shutdown => break,
                Some(done) = active.pending.join_next_with_id(), if !active.pending.is_empty() => active.finish(done)?,
                incoming = self.endpoint.accept() => {
                    let Some(incoming) = incoming else { break };
                    record(transport, Event::ConnectionAccepted);
                    let peer = incoming.remote_address();
                    if let Some(reason) = active.rejection(peer.ip()) {
                        record(transport, reason);
                        incoming.refuse();
                        continue;
                    }
                    let admitted = match admission.connection(peer) {
                        Ok(admitted) => admitted,
                        Err(rejection) => { record(transport,rejection.event()); incoming.refuse(); continue; }
                    };
                    let handler = Arc::clone(&handler);
                    active.start(peer.ip(), async move {
                        let connection = match timeout(limits.frame_timeout, incoming.into_future()).await {
                            Ok(Ok(connection)) => connection,
                            Ok(Err(_)) => { record(transport, Event::HandshakeFailure); return; }
                            Err(_) => { record(transport, Event::FrameTimeout); return; }
                        };
                    // A wildcard endpoint's bound address is unspecified. Quinn
                    // retains the packet destination for each accepted connection.
                    let listener = connection
                        .local_ip()
                        .map(|ip| SocketAddr::new(ip, listener.port()))
                        .unwrap_or(listener);
                        match protocol {
                            QuicProtocol::Doq => doq::serve_connection(connection, peer, listener, limits, handler, admitted.scope()).await,
                            QuicProtocol::Doh3 => doh3::serve_connection(connection, peer, listener, limits, handler, admitted.scope()).await,
                        }
                    });
                }
            }
        }
        let code = match protocol {
            QuicProtocol::Doq => VarInt::from_u32(0),
            QuicProtocol::Doh3 => VarInt::from_u32(0x100),
        };
        self.endpoint.close(code, b"listener stopped");
        active.pending.shutdown().await;
        Ok(())
    }
}
