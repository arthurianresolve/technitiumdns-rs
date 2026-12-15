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
