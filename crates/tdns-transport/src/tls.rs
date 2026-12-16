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

use crate::ingress::{
    ClientRequest, IngressLimits, ListenerName, Transport, serve_connections, serve_stream,
};

/// An explicitly configured certificate and private key for encrypted listeners.
pub struct TlsIdentity {
    provider: Arc<CryptoProvider>,
    certificate: Arc<SingleCertAndKey>,
}

impl TlsIdentity {
    pub fn from_pem(certificates: &[u8], key: &[u8]) -> io::Result<Self> {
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
        Self::from_der(certificates, key)
    }

    pub fn from_der(
        certificates: Vec<CertificateDer<'static>>,
        key: PrivateKeyDer<'static>,
    ) -> io::Result<Self> {
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let certificate = CertifiedKey::from_der(certificates, key, &provider)
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?;
        Ok(Self {
            provider,
            certificate: Arc::new(SingleCertAndKey::from(certificate)),
        })
    }

    pub(crate) fn server_config(&self, alpn: &[u8], quic: bool) -> io::Result<ServerConfig> {
        let versions: &[_] = if quic {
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
    let acceptor = TlsAcceptor::from(Arc::new(identity.server_config(b"dot", false)?));
    let handler = Arc::new(handler);
    serve_connections(
        listener,
        limits,
        move |stream, peer, listener| {
            let acceptor = acceptor.clone();
            let handler = Arc::clone(&handler);
            Some(async move {
                if let Ok(Ok(stream)) = timeout(limits.frame_timeout, acceptor.accept(stream)).await
                {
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
                        peer,
                        listener,
                        None,
                        Transport::Dot,
                        limits,
                        &handle,
                    )
                    .await;
                }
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
            serve_stream(server, addr, addr, None, Transport::Dot, limits, &reply),
        )
        .await
        .unwrap();
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::TimedOut);
    }
}
