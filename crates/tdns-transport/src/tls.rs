use std::future::Future;
use std::io;
use std::sync::Arc;

use rustls::ServerConfig;
use rustls::crypto::CryptoProvider;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::sign::{CertifiedKey, SingleCertAndKey};
use tokio::net::TcpListener;
use tokio::time::timeout;
use tokio_rustls::TlsAcceptor;

use crate::TlsKeyExchangePolicy;
use crate::counters::{TransportEvent as Event, record};
use crate::crypto::aws_lc_provider;
use crate::ingress::{
    ClientRequest, IngressLimits, ListenerName, StreamContext, Transport, serve_connections,
    serve_stream,
};

/// An explicitly configured certificate and private key for encrypted listeners.
pub struct TlsIdentity {
    provider: Arc<CryptoProvider>,
    certificate: Arc<SingleCertAndKey>,
    policy: TlsKeyExchangePolicy,
}

impl TlsIdentity {
    pub fn from_pem(certificates: &[u8], key: &[u8]) -> io::Result<Self> {
        Self::from_pem_with_policy(certificates, key, TlsKeyExchangePolicy::ProviderDefault)
    }

    pub fn from_pem_with_policy(
        certificates: &[u8],
        key: &[u8],
        policy: TlsKeyExchangePolicy,
    ) -> io::Result<Self> {
        let certificates = CertificateDer::pem_slice_iter(certificates)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidInput, "invalid TLS certificate PEM")
            })?;
        if certificates.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "TLS certificate PEM is empty",
            ));
        }
        let key = PrivateKeyDer::from_pem_slice(key).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidInput, "invalid TLS private key PEM")
        })?;
        Self::from_der_with_policy(certificates, key, policy)
    }

    pub fn from_der(
        certificates: Vec<CertificateDer<'static>>,
        key: PrivateKeyDer<'static>,
    ) -> io::Result<Self> {
        Self::from_der_with_policy(certificates, key, TlsKeyExchangePolicy::ProviderDefault)
    }

    pub fn from_der_with_policy(
        certificates: Vec<CertificateDer<'static>>,
        key: PrivateKeyDer<'static>,
        policy: TlsKeyExchangePolicy,
    ) -> io::Result<Self> {
        let provider = Arc::new(aws_lc_provider(policy)?);
        let certificate = CertifiedKey::from_der(certificates, key, &provider)
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?;
        Ok(Self {
            provider,
            certificate: Arc::new(SingleCertAndKey::from(certificate)),
            policy,
        })
    }

    pub(crate) fn server_config(&self, alpn: &[u8], quic: bool) -> io::Result<ServerConfig> {
        let versions: &[_] = if quic || self.policy == TlsKeyExchangePolicy::RequireHybrid {
            &[&rustls::version::TLS13]
        } else {
            rustls::DEFAULT_VERSIONS
        };
        let mut config = ServerConfig::builder_with_provider(Arc::clone(&self.provider))
            .with_protocol_versions(versions)
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?
            .with_no_client_auth()
            .with_cert_resolver(self.certificate.clone());
        // S03-EARLY-001. Session resumption is fine, but all four listeners
        // require a completed handshake before application traffic.
        config.max_early_data_size = 0;
        config.send_half_rtt_data = false;
        config.alpn_protocols = vec![alpn.to_vec()];
        Ok(config)
    }
}

/// Serve RFC 7858 DNS over TLS with the same bounded framing as cleartext TCP.
pub async fn serve_dot<F, Reply>(
    listener: TcpListener,
    identity: &TlsIdentity,
    limits: IngressLimits,
    handler: F,
    shutdown: impl Future<Output = ()>,
) -> io::Result<()>
where
    F: Fn(ClientRequest) -> Reply + Send + Sync + 'static,
    Reply: Future<Output = Option<Vec<u8>>> + Send + 'static,
{
    let admission = crate::ClientAdmission::for_ingress(limits)?;
    serve_dot_with_admission(listener, identity, limits, admission, handler, shutdown).await
}

pub async fn serve_dot_with_admission<F, Reply>(
    listener: TcpListener,
    identity: &TlsIdentity,
    limits: IngressLimits,
    admission: crate::ClientAdmission,
    handler: F,
    shutdown: impl Future<Output = ()>,
) -> io::Result<()>
where
    F: Fn(ClientRequest) -> Reply + Send + Sync + 'static,
    Reply: Future<Output = Option<Vec<u8>>> + Send + 'static,
{
    let acceptor = TlsAcceptor::from(Arc::new(identity.server_config(b"dot", false)?));
    let handler = Arc::new(handler);
    serve_connections(
        listener,
        IngressLimits {
            slots_per_peer: limits.slots,
            ..limits
        },
        Transport::Dot,
        move |stream, peer, listener| {
            let connection = match admission.connection(peer) {
                Ok(connection) => connection,
                Err(rejection) => {
                    record(Transport::Dot, rejection.event());
                    return None;
                }
            };
            let acceptor = acceptor.clone();
            let handler = Arc::clone(&handler);
            Some(async move {
                let stream = match timeout(limits.frame_timeout, acceptor.accept(stream)).await {
                    Ok(Ok(stream)) => stream,
                    Ok(Err(_)) => {
                        record(Transport::Dot, Event::HandshakeFailure);
                        return;
                    }
                    Err(_) => {
                        record(Transport::Dot, Event::FrameTimeout);
                        return;
                    }
                };
                let name = stream
                    .get_ref()
                    .1
                    .server_name()
                    .map(|name| ListenerName::Tls(name.into()));
                let handle = |mut request: ClientRequest| {
                    request.listener_name = name.clone();
                    handler(request)
                };
                let _ = serve_stream(
                    stream,
                    StreamContext {
                        peer,
                        listener,
                        proxy_peer: None,
                        transport: Transport::Dot,
                        client: Some(connection.scope()),
                    },
                    limits,
                    &handle,
                )
                .await;
            })
        },
        shutdown,
    )
    .await
}

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};

    use rustls::pki_types::ServerName;
    use rustls::{
        ClientConfig, ClientConnection, ConnectionCommon, HandshakeKind, RootCertStore,
        ServerConnection,
    };

    use super::*;

    fn transfer<A, B>(src: &mut ConnectionCommon<A>, dst: &mut ConnectionCommon<B>) {
        let mut records = Vec::new();
        while src.wants_write() {
            assert_ne!(src.write_tls(&mut records).unwrap(), 0);
        }
        let mut input = records.as_slice();
        while !input.is_empty() {
            assert_ne!(dst.read_tls(&mut input).unwrap(), 0);
            dst.process_new_packets().unwrap();
        }
    }

    fn dot_configs() -> (TlsIdentity, Arc<ClientConfig>) {
        let pair = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
        let cert = pair.cert.der().clone();
        let key = PrivateKeyDer::try_from(pair.signing_key.serialize_der()).unwrap();
        let mut roots = RootCertStore::empty();
        roots.add(cert.clone()).unwrap();
        let identity = TlsIdentity::from_der(vec![cert], key).unwrap();
        let mut config = ClientConfig::builder_with_provider(identity.provider.clone())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        config.enable_early_data = true;
        config.alpn_protocols = vec![b"dot".to_vec()];
        (identity, Arc::new(config))
    }

    #[test]
    fn s03_pq_tls_002_default_tls13_handshake_negotiates_hybrid_with_classical_fallback() {
        let (identity, client_config) = dot_configs();
        let default_server = identity.server_config(b"dot", false).unwrap();
        let mut classical_provider = rustls::crypto::aws_lc_rs::default_provider();
        classical_provider.kx_groups = vec![rustls::crypto::aws_lc_rs::kx_group::X25519];
        let classical_server = ServerConfig::builder_with_provider(Arc::new(classical_provider))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_cert_resolver(identity.certificate.clone());

        for (server_config, expected_group) in [
            (default_server, rustls::NamedGroup::X25519MLKEM768),
            (classical_server, rustls::NamedGroup::X25519),
        ] {
            let host = ServerName::try_from("localhost").unwrap();
            let mut client = ClientConnection::new(Arc::clone(&client_config), host).unwrap();
            let mut server = ServerConnection::new(Arc::new(server_config)).unwrap();
            for _ in 0..5 {
                transfer(&mut client, &mut server);
                transfer(&mut server, &mut client);
                if !client.is_handshaking() && !server.is_handshaking() {
                    break;
                }
            }
            assert!(!client.is_handshaking() && !server.is_handshaking());
            assert_eq!(
                client.protocol_version(),
                Some(rustls::ProtocolVersion::TLSv1_3)
            );
            assert_eq!(
                client.negotiated_key_exchange_group().unwrap().name(),
                expected_group
            );
            assert_eq!(
                server.negotiated_key_exchange_group().unwrap().name(),
                expected_group
            );
        }
    }

    #[test]
    fn s03_pq_tls_006_default_classical_handshake_flights() {
        use rustls::crypto::aws_lc_rs::{default_provider, kx_group};
        use rustls::version::{TLS12, TLS13};
        use rustls::{NamedGroup, ProtocolVersion};

        let pair = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
        let cert = pair.cert.der().clone();
        let key = PrivateKeyDer::try_from(pair.signing_key.serialize_der()).unwrap();
        let mut roots = RootCertStore::empty();
        roots.add(cert.clone()).unwrap();
        let identity = TlsIdentity::from_der(vec![cert], key).unwrap();

        // A fresh TLS 1.3 classical client sends a share for its first group.
        let cases = [
            (
                &TLS13,
                &[kx_group::X25519, kx_group::SECP256R1, kx_group::SECP384R1][..],
                NamedGroup::secp384r1,
                HandshakeKind::FullWithHelloRetryRequest,
            ),
            (
                &TLS13,
                &[kx_group::X25519][..],
                NamedGroup::X25519,
                HandshakeKind::Full,
            ),
            (
                &TLS13,
                &[kx_group::SECP384R1][..],
                NamedGroup::secp384r1,
                HandshakeKind::Full,
            ),
            (
                &TLS12,
                &[kx_group::SECP384R1][..],
                NamedGroup::secp384r1,
                HandshakeKind::Full,
            ),
        ];
        for alpn in [b"dot".as_slice(), b"h2".as_slice()] {
            let server_config = Arc::new(identity.server_config(alpn, false).unwrap());
            for (version, groups, expected_group, expected_kind) in cases {
                let mut provider = default_provider();
                provider.kx_groups = groups.to_vec();
                let mut config = ClientConfig::builder_with_provider(Arc::new(provider))
                    .with_protocol_versions(&[version])
                    .unwrap()
                    .with_root_certificates(roots.clone())
                    .with_no_client_auth();
                config.alpn_protocols = vec![alpn.to_vec()];
                let host = ServerName::try_from("localhost").unwrap();
                let mut client = ClientConnection::new(Arc::new(config), host).unwrap();
                let mut server = ServerConnection::new(Arc::clone(&server_config)).unwrap();

                transfer(&mut client, &mut server);
                transfer(&mut server, &mut client);
                if version.version == ProtocolVersion::TLSv1_3 {
                    assert_eq!(client.handshake_kind(), Some(expected_kind));
                }

                for _ in 0..4 {
                    transfer(&mut client, &mut server);
                    transfer(&mut server, &mut client);
                    if !client.is_handshaking() && !server.is_handshaking() {
                        break;
                    }
                }
                assert!(!client.is_handshaking() && !server.is_handshaking());
                assert_eq!(client.protocol_version(), Some(version.version));
                assert_eq!(client.handshake_kind(), Some(expected_kind));
                assert_eq!(client.alpn_protocol(), Some(alpn));
                assert_eq!(
                    client.negotiated_key_exchange_group().unwrap().name(),
                    expected_group
                );
            }
        }
    }

    #[test]
    fn s03_pq_tls_003_required_hybrid_rejects_classical_only_peer() {
        let pair = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
        let cert = pair.cert.der().clone();
        let key = PrivateKeyDer::try_from(pair.signing_key.serialize_der()).unwrap();
        let identity = TlsIdentity::from_der(vec![cert.clone()], key).unwrap();
        let provider = Arc::new(aws_lc_provider(TlsKeyExchangePolicy::RequireHybrid).unwrap());
        let server_config = ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_cert_resolver(identity.certificate.clone());

        let mut classical_provider = rustls::crypto::aws_lc_rs::default_provider();
        classical_provider.kx_groups = vec![rustls::crypto::aws_lc_rs::kx_group::X25519];
        let mut roots = RootCertStore::empty();
        roots.add(cert).unwrap();
        let client_config = ClientConfig::builder_with_provider(Arc::new(classical_provider))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let host = ServerName::try_from("localhost").unwrap();
        let mut client = ClientConnection::new(Arc::new(client_config), host).unwrap();
        let mut server = ServerConnection::new(Arc::new(server_config)).unwrap();
        let mut wire = Vec::new();
        while client.wants_write() {
            client.write_tls(&mut wire).unwrap();
        }
        let mut input = wire.as_slice();
        while !input.is_empty() {
            server.read_tls(&mut input).unwrap();
            if matches!(
                server.process_new_packets(),
                Err(rustls::Error::PeerIncompatible(
                    rustls::PeerIncompatible::NoKxGroupsInCommon
                ))
            ) {
                return;
            }
        }
        panic!("required hybrid policy accepted a classical-only client");
    }

    #[test]
    fn s03_pq_tls_001_ml_dsa_44_identity_completes_hybrid_handshake() {
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ML_DSA_44).unwrap();
        let certificate = rcgen::CertificateParams::new(vec!["localhost".to_owned()])
            .unwrap()
            .self_signed(&key)
            .unwrap();
        let cert_der = certificate.der().clone();
        let identity = TlsIdentity::from_der(
            vec![cert_der.clone()],
            PrivateKeyDer::try_from(key.serialize_der()).unwrap(),
        )
        .unwrap();
        let server_config = identity.server_config(b"dot", false).unwrap();
        let mut roots = RootCertStore::empty();
        roots.add(cert_der).unwrap();
        let client_config = ClientConfig::builder_with_provider(identity.provider.clone())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let host = ServerName::try_from("localhost").unwrap();
        let mut client = ClientConnection::new(Arc::new(client_config), host).unwrap();
        let mut server = ServerConnection::new(Arc::new(server_config)).unwrap();
        for _ in 0..5 {
            transfer(&mut client, &mut server);
            transfer(&mut server, &mut client);
            if !client.is_handshaking() && !server.is_handshaking() {
                break;
            }
        }
        assert!(!client.is_handshaking() && !server.is_handshaking());
        assert_eq!(
            client.negotiated_key_exchange_group().unwrap().name(),
            rustls::NamedGroup::X25519MLKEM768
        );
    }

    #[test]
    fn s03_early_001_resumption_does_not_authorise_early_data() {
        let (identity, config) = dot_configs();
        let protocols = [
            (b"dot".as_slice(), false),
            (b"h2".as_slice(), false),
            (b"doq".as_slice(), true),
            (b"h3".as_slice(), true),
        ];
        for (alpn, quic) in protocols {
            let config = identity.server_config(alpn, quic).unwrap();
            assert_eq!(config.max_early_data_size, 0);
            assert!(!config.send_half_rtt_data);
        }

        // Two in-memory configurations share a disposable session store.
        // Only the control issues a ticket permitting an actual early write.
        let mut normal = identity.server_config(b"dot", false).unwrap();
        normal.send_tls13_tickets = 1;
        let mut control = normal.clone();
        control.max_early_data_size = 128;

        let trials = [
            (&control, false, false),
            (&control, true, true),
            (&normal, true, false),
            (&normal, false, false),
        ];
        for (index, (policy, offer, accepted)) in trials.into_iter().enumerate() {
            let host = ServerName::try_from("localhost").unwrap();
            let mut client = ClientConnection::new(Arc::clone(&config), host).unwrap();
            let mut server = ServerConnection::new(Arc::new(policy.clone())).unwrap();
            if offer {
                client.early_data().unwrap().write_all(b"early").unwrap();
            } else {
                assert!(client.early_data().is_none());
            }
            for _ in 0..5 {
                transfer(&mut client, &mut server);
                transfer(&mut server, &mut client);
                if !client.wants_write() && !server.wants_write() {
                    break;
                }
            }
            assert!(!client.is_handshaking() && !server.is_handshaking());
            let resumed = client.handshake_kind() == Some(HandshakeKind::Resumed);
            assert_eq!(resumed, index != 0);
            assert!(client.tls13_tickets_received() > 0);
            assert_eq!(client.is_early_data_accepted(), accepted);
            if accepted {
                let mut bytes = [0; 5];
                server.early_data().unwrap().read_exact(&mut bytes).unwrap();
                assert_eq!(&bytes, b"early");
            } else {
                assert!(server.early_data().is_none());
            }
            client.writer().write_all(b"after").unwrap();
            transfer(&mut client, &mut server);
            let mut bytes = [0; 5];
            server.reader().read_exact(&mut bytes).unwrap();
            assert_eq!(&bytes, b"after");
        }
    }

    // S03-EARLY-002. Bound both buffers so one reply cannot fit until
    // the client reads. Only the request deadline can expire in this window.
    #[tokio::test]
    async fn dot_deadline_covers_a_stalled_tls_write() {
        use std::time::Duration;

        use tokio::io::AsyncWriteExt;
        use tokio_rustls::TlsConnector;

        let (identity, config) = dot_configs();
        let server = identity.server_config(b"dot", false).unwrap();
        let acceptor = TlsAcceptor::from(Arc::new(server));
        let connector = TlsConnector::from(config);
        let host = ServerName::try_from("localhost").unwrap();
        let (tx, rx) = tokio::io::duplex(4096);
        let (client, server) = tokio::join!(connector.connect(host, tx), acceptor.accept(rx));
        let mut client = client.unwrap();
        let mut server = server.unwrap();
        server.get_mut().1.set_buffer_limit(Some(1024));
        client.write_all(&[0, 12]).await.unwrap();
        client.write_all(&[0; 12]).await.unwrap();
        client.flush().await.unwrap();

        let limits = IngressLimits {
            frame_timeout: Duration::from_secs(5),
            request_timeout: Duration::from_millis(100),
            ..IngressLimits::default()
        };
        let addr = ([127, 0, 0, 1], 853).into();
        let reply = |_: ClientRequest| std::future::ready(Some(vec![0; 16384]));
        let result = timeout(
            Duration::from_secs(2),
            serve_stream(
                server,
                StreamContext::new(addr, addr, None, Transport::Dot),
                limits,
                &reply,
            ),
        )
        .await
        .unwrap();
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::TimedOut);
    }
}
