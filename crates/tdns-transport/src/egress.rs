use std::future::Future;
use std::io;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV6};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use rustls::pki_types::CertificateDer;
use rustls::pki_types::ServerName;
use rustls::pki_types::pem::PemObject;
use rustls::{ClientConfig, RootCertStore, version};
use tokio::net::{TcpSocket, TcpStream, UdpSocket};
use tokio::time::{Instant, sleep_until};
use tokio_rustls::{TlsConnector, client::TlsStream};

use crate::TlsKeyExchangePolicy;
use crate::crypto::{aws_lc_provider, trust_digest};
use crate::{Transport, TransportEvent as Event, counters::record};

/// Returns whether an I/O error wraps a rustls invalid-certificate error.
///
/// This distinguishes certificate rejection from other TLS handshake and
/// socket failures without depending on provider-specific error text.
pub fn is_tls_certificate_error(error: &io::Error) -> bool {
    error
        .get_ref()
        .and_then(|cause| cause.downcast_ref::<rustls::Error>())
        .is_some_and(|cause| matches!(cause, rustls::Error::InvalidCertificate(_)))
}

/// An immutable outbound TLS authentication policy. Its certificate digest or
/// opaque process-local configuration generation is part of cache identity.
#[derive(Clone)]
pub struct TlsTrust {
    connector: TlsConnector,
    digest: [u8; 32],
    alpn: &'static [u8],
}

impl TlsTrust {
    /// Validate a DNS upstream TLS server name using rustls name rules.
    pub fn validate_name(name: &str) -> io::Result<()> {
        ServerName::try_from(name.to_owned())
            .map(|_| ())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid upstream TLS name"))
    }

    /// Build a DoT trust policy from one or more PEM-encoded CA certificates.
    ///
    /// The resulting connector negotiates the `dot` ALPN identifier and uses
    /// the provider's default key-exchange policy.
    pub fn from_pem(pem: &[u8]) -> io::Result<Self> {
        Self::from_pem_with_alpn(pem, b"dot", TlsKeyExchangePolicy::ProviderDefault)
    }

    /// Build a DoH trust policy from one or more PEM-encoded CA certificates.
    ///
    /// The connector offers HTTP/2 and HTTP/1.1 ALPN identifiers and uses the
    /// provider's default key-exchange policy.
    pub fn from_doh_pem(pem: &[u8]) -> io::Result<Self> {
        Self::from_pem_with_alpn(pem, b"h2", TlsKeyExchangePolicy::ProviderDefault)
    }

    /// Build a DoT trust policy that requires the provider's hybrid
    /// post-quantum key-exchange policy.
    pub fn from_pem_requiring_hybrid(pem: &[u8]) -> io::Result<Self> {
        Self::from_pem_with_alpn(pem, b"dot", TlsKeyExchangePolicy::RequireHybrid)
    }

    /// Build a DoH trust policy that requires the provider's hybrid
    /// post-quantum key-exchange policy.
    pub fn from_doh_pem_requiring_hybrid(pem: &[u8]) -> io::Result<Self> {
        Self::from_pem_with_alpn(pem, b"h2", TlsKeyExchangePolicy::RequireHybrid)
    }

    fn from_pem_with_alpn(
        pem: &[u8],
        alpn: &'static [u8],
        policy: TlsKeyExchangePolicy,
    ) -> io::Result<Self> {
        let certificates = CertificateDer::pem_slice_iter(pem)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid upstream CA PEM"))?;
        if certificates.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "empty upstream CA PEM",
            ));
        }
        let mut roots = RootCertStore::empty();
        for certificate in certificates {
            roots.add(certificate).map_err(|_| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "invalid upstream CA certificate",
                )
            })?;
        }
        let provider = Arc::new(aws_lc_provider(policy)?);
        let mut config = if policy == TlsKeyExchangePolicy::RequireHybrid {
            ClientConfig::builder_with_provider(provider)
                .with_protocol_versions(&[&version::TLS13])
                .map_err(io::Error::other)?
                .with_root_certificates(roots)
                .with_no_client_auth()
        } else {
            ClientConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .map_err(io::Error::other)?
                .with_root_certificates(roots)
                .with_no_client_auth()
        };
        config.alpn_protocols = if alpn == b"h2" {
            vec![b"h2".to_vec(), b"http/1.1".to_vec()]
        } else {
            vec![alpn.to_vec()]
        };
        Ok(Self {
            connector: TlsConnector::from(Arc::new(config)),
            digest: trust_digest(pem, policy),
            alpn,
        })
    }

    /// Build a trust policy from a caller-configured rustls client configuration.
    ///
    /// Preserves the caller's verifier, protocol versions, and key-exchange
    /// policy, while setting SNI and the ALPN list for `transport`. An opaque
    /// configuration receives a fresh process-local identity; clones share it,
    /// while independently supplied configurations cannot reuse each other's
    /// sockets. This identity is not a persistent certificate-set digest.
    ///
    /// Returns [`io::ErrorKind::InvalidInput`] for transports other than DoT
    /// and DoH, and an error if an identity cannot be allocated.
    pub fn from_client_config(mut config: ClientConfig, transport: Transport) -> io::Result<Self> {
        static GENERATION: AtomicU64 = AtomicU64::new(1);
        let alpn: &'static [u8] = match transport {
            Transport::Dot => b"dot",
            Transport::Doh2 => b"h2",
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "client configuration requires DoT or DoH",
                ));
            }
        };
        let generation = GENERATION
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |value| {
                value.checked_add(1)
            })
            .map_err(|_| io::Error::other("TLS configuration identity exhausted"))?;
        config.enable_sni = true;
        config.enable_early_data = false;
        config.alpn_protocols = if alpn == b"h2" {
            vec![b"h2".to_vec(), b"http/1.1".to_vec()]
        } else {
            vec![alpn.to_vec()]
        };
        Ok(Self {
            connector: TlsConnector::from(Arc::new(config)),
            digest: trust_digest(
                &generation.to_be_bytes(),
                TlsKeyExchangePolicy::ProviderDefault,
            ),
            alpn,
        })
    }

    /// Return the cache identity associated with this trust configuration.
    ///
    /// PEM-based policies use a digest of their trust input and key-exchange
    /// policy. Policies built from opaque client configurations use a
    /// process-local generation identity.
    pub fn digest(&self) -> [u8; 32] {
        self.digest
    }

    /// Connect and authenticate a DoT upstream before `deadline`.
    ///
    /// A source selected by `sources` is used for the upstream address family.
    /// The trust policy must have been created for DoT.
    pub async fn connect(
        &self,
        sources: OutboundSources,
        upstream: SocketAddr,
        name: &str,
        deadline: Instant,
    ) -> io::Result<TlsStream<TcpStream>> {
        if self.alpn != b"dot" {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "trust is not for DoT",
            ));
        }
        let name = ServerName::try_from(name.to_owned()).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidInput, "invalid upstream TLS name")
        })?;
        sources
            .connect_dot(upstream, name, &self.connector, deadline)
            .await
    }

    /// Connect and authenticate TLS for a DoH upstream before `deadline`.
    ///
    /// A source selected by `sources` is used for the upstream address family.
    /// The trust policy must have been created for DoH.
    pub async fn connect_doh(
        &self,
        sources: OutboundSources,
        upstream: SocketAddr,
        name: &str,
        deadline: Instant,
    ) -> io::Result<TlsStream<TcpStream>> {
        if self.alpn != b"h2" {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "trust is not for DoH",
            ));
        }
        let name = ServerName::try_from(name.to_owned()).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidInput, "invalid upstream TLS name")
        })?;
        sources
            .connect_tls(upstream, name, &self.connector, b"h2", deadline)
            .await
    }
}

/// Selected source addresses for newly opened upstream sockets.
///
/// Take a new snapshot when source preferences change. The caller retains
/// established sockets with the source originally bound by the kernel.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct OutboundSources {
    ipv4: Option<Ipv4Addr>,
    ipv6: Option<SocketAddrV6>,
    bind_loopback: bool,
}

impl OutboundSources {
    pub(crate) fn check_tcp_source(self, peer: SocketAddr, transport: Transport) -> io::Result<()> {
        let (_, local) = self.datagram_binding(peer);
        if local.ip().is_unspecified() {
            return Ok(());
        }
        let socket = if local.is_ipv4() {
            TcpSocket::new_v4()?
        } else {
            TcpSocket::new_v6()?
        };
        socket
            .bind(local)
            .inspect_err(|_| record(transport, Event::UpstreamSourceFailure))
    }

    /// Create source-address preferences for outbound DNS connections.
    ///
    /// A source is selected only when it matches the upstream address family.
    /// An IPv6 source may include a scope ID. The local port is always selected
    /// by the kernel. Unspecified, multicast, broadcast, mapped IPv4, and
    /// otherwise invalid source addresses are rejected.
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
        Ok(Self {
            ipv4,
            ipv6,
            bind_loopback: false,
        })
    }

    /// Native resolver routes bind their explicit source even for loopback
    /// peers. Legacy forwarding keeps its original loopback exception.
    ///
    /// This consumes and returns the source policy so it can be chained with
    /// construction or connection calls.
    pub fn including_loopback(mut self) -> Self {
        self.bind_loopback = true;
        self
    }

    fn source(self, upstream: SocketAddr) -> Option<SocketAddr> {
        if upstream.ip().is_loopback() && !self.bind_loopback {
            return None;
        }
        match upstream {
            SocketAddr::V4(_) => self.ipv4.map(|addr| SocketAddr::from((addr, 0))),
            SocketAddr::V6(_) => self.ipv6.map(SocketAddr::V6),
        }
    }

    pub(crate) fn datagram_binding(self, upstream: SocketAddr) -> (SocketAddr, SocketAddr) {
        let upstream = canonical_upstream(upstream);
        let local = self.source(upstream).unwrap_or_else(|| {
            if upstream.is_ipv4() {
                SocketAddr::from(([0; 4], 0))
            } else {
                SocketAddr::from(([0; 16], 0))
            }
        });
        (upstream, local)
    }

    /// Connect a UDP socket to the selected peer before `deadline`.
    ///
    /// If the policy selects a source for the peer, the socket is bound to that
    /// source with an ephemeral local port. An unspecified or unselected source
    /// lets the operating system choose the local address. The socket remains
    /// connected to `upstream` after this method returns.
    pub async fn connect_udp(
        self,
        upstream: SocketAddr,
        deadline: Instant,
    ) -> io::Result<UdpSocket> {
        let (upstream, local) = self.datagram_binding(upstream);
        connect_before(deadline, async {
            let socket = UdpSocket::bind(local)
                .await
                .inspect_err(|_| record(Transport::Udp, Event::UpstreamSourceFailure))?;
            socket.connect(upstream).await?;
            Ok(socket)
        })
        .await
        .inspect_err(|error| upstream_failure(Transport::Udp, error))
    }

    /// Open a TCP connection to `upstream` before `deadline`.
    ///
    /// A source selected by the policy is bound before connecting. Bind and
    /// connect errors are returned to the caller.
    pub async fn connect_tcp(
        self,
        upstream: SocketAddr,
        deadline: Instant,
    ) -> io::Result<TcpStream> {
        self.connect_tcp_for(upstream, deadline, Transport::Tcp)
            .await
    }

    async fn connect_tcp_for(
        self,
        upstream: SocketAddr,
        deadline: Instant,
        transport: Transport,
    ) -> io::Result<TcpStream> {
        let upstream = canonical_upstream(upstream);
        connect_before(deadline, async {
            let socket = if upstream.is_ipv4() {
                TcpSocket::new_v4()?
            } else {
                TcpSocket::new_v6()?
            };
            if let Some(local) = self.source(upstream) {
                socket
                    .bind(local)
                    .inspect_err(|_| record(transport, Event::UpstreamSourceFailure))?;
            }
            socket.set_nodelay(true)?;
            socket.connect(upstream).await
        })
        .await
        .inspect_err(|error| upstream_failure(transport, error))
    }

    /// Authenticate an upstream DNS-over-TLS peer within the same connection deadline.
    ///
    /// The TLS handshake must complete before `deadline`, and negotiated ALPN
    /// must be `dot` when the peer selects an identifier. A peer that omits ALPN
    /// is accepted for compatibility.
    pub async fn connect_dot(
        self,
        upstream: SocketAddr,
        name: ServerName<'static>,
        tls: &TlsConnector,
        deadline: Instant,
    ) -> io::Result<TlsStream<TcpStream>> {
        self.connect_tls(upstream, name, tls, b"dot", deadline)
            .await
    }

    async fn connect_tls(
        self,
        upstream: SocketAddr,
        name: ServerName<'static>,
        tls: &TlsConnector,
        alpn: &[u8],
        deadline: Instant,
    ) -> io::Result<TlsStream<TcpStream>> {
        let transport = if alpn == b"h2" {
            Transport::Doh2
        } else {
            Transport::Dot
        };
        let stream = self.connect_tcp_for(upstream, deadline, transport).await?;
        let stream = connect_before(deadline, tls.connect(name, stream))
            .await
            .inspect_err(|error| upstream_failure(transport, error))?;
        let negotiated = stream.get_ref().1.alpn_protocol();
        let accepted = if alpn == b"h2" {
            matches!(negotiated, Some(b"h2") | Some(b"http/1.1") | None)
        } else {
            negotiated == Some(alpn) || negotiated.is_none()
        };
        if !accepted {
            record(transport, Event::UpstreamConnectFailure);
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "unexpected upstream DNS TLS ALPN",
            ));
        }
        Ok(stream)
    }
}

fn upstream_failure(transport: Transport, error: &io::Error) {
    let event = if error.kind() == io::ErrorKind::TimedOut {
        Event::UpstreamTimeout
    } else {
        Event::UpstreamConnectFailure
    };
    record(transport, event);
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
