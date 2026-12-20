//! One authenticated DNS-over-QUIC exchange with the outbound source snapshot.

use std::io;
use std::net::SocketAddr;
use std::sync::Arc;

use quinn::crypto::rustls::QuicClientConfig;
use quinn::{ClientConfig, Endpoint, ReadToEndError, VarInt};
use rustls::pki_types::CertificateDer;
use rustls::pki_types::pem::PemObject;
use rustls::{RootCertStore, version};
use tokio::time::{Instant, sleep_until};

use crate::OutboundSources;
use crate::TlsKeyExchangePolicy;
use crate::crypto::{aws_lc_provider, trust_digest};

const MAX_DNS_MESSAGE: usize = u16::MAX as usize;

/// A fixed certificate set for DoQ. The digest partitions resolver cache work.
#[derive(Clone)]
pub struct DoqTrust {
    client: ClientConfig,
    digest: [u8; 32],
}

impl DoqTrust {
    pub fn from_pem(pem: &[u8]) -> io::Result<Self> {
        Self::from_pem_with_policy(pem, TlsKeyExchangePolicy::ProviderDefault)
    }

    pub fn from_pem_requiring_hybrid(pem: &[u8]) -> io::Result<Self> {
        Self::from_pem_with_policy(pem, TlsKeyExchangePolicy::RequireHybrid)
    }

    fn from_pem_with_policy(pem: &[u8], policy: TlsKeyExchangePolicy) -> io::Result<Self> {
        let certificates = CertificateDer::pem_slice_iter(pem)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| invalid("invalid upstream DoQ CA PEM"))?;
        if certificates.is_empty() {
            return Err(invalid("empty upstream DoQ CA PEM"));
        }
        let mut roots = RootCertStore::empty();
        for certificate in certificates {
            roots
                .add(certificate)
                .map_err(|_| invalid("invalid upstream DoQ CA certificate"))?;
        }
        let mut tls =
            rustls::ClientConfig::builder_with_provider(Arc::new(aws_lc_provider(policy)?))
                .with_protocol_versions(&[&version::TLS13])
                .map_err(io::Error::other)?
                .with_root_certificates(roots)
                .with_no_client_auth();
        tls.alpn_protocols = vec![b"doq".to_vec()];
        let crypto = QuicClientConfig::try_from(tls).map_err(io::Error::other)?;
        let mut client = ClientConfig::new(Arc::new(crypto));
        let mut transport = quinn::TransportConfig::default();
        transport.datagram_receive_buffer_size(None);
        client.transport_config(Arc::new(transport));
        Ok(Self {
            client,
            digest: trust_digest(pem, policy),
        })
    }

    pub fn digest(&self) -> [u8; 32] {
        self.digest
    }
}

/// Exchange one DNS message on one bidirectional DoQ stream. The caller must
/// supply a zero DNS ID; the response must also have a zero ID. The peer,
/// authenticated name and every stream operation share one deadline.
pub async fn exchange_doq(
    trust: &DoqTrust,
    sources: OutboundSources,
    peer: SocketAddr,
    name: &str,
    query: &[u8],
    deadline: Instant,
) -> io::Result<Vec<u8>> {
    if query.len() < 12 || query.len() > MAX_DNS_MESSAGE || query[..2] != [0, 0] {
        return Err(invalid("invalid DoQ DNS query"));
    }
    if deadline <= Instant::now() {
        return Err(io::ErrorKind::TimedOut.into());
    }
    let (peer, local) = sources.datagram_binding(peer);
    let mut endpoint = Endpoint::client(local)?;
    endpoint.set_default_client_config(trust.client.clone());
    let result = tokio::select! {
        biased;
        _ = sleep_until(deadline) => Err(io::ErrorKind::TimedOut.into()),
        response = exchange(&endpoint, peer, name, query) => response,
    };
    endpoint.close(VarInt::from_u32(0), b"request finished");
    result
}

async fn exchange(
    endpoint: &Endpoint,
    peer: SocketAddr,
    name: &str,
    query: &[u8],
) -> io::Result<Vec<u8>> {
    let connection = endpoint
        .connect(peer, name)
        .map_err(io::Error::other)?
        .await
        .map_err(io::Error::other)?;
    let (mut send, mut receive) = connection.open_bi().await.map_err(io::Error::other)?;
    let size = u16::try_from(query.len()).map_err(|_| invalid("DoQ query exceeds frame limit"))?;
    let mut frame = Vec::with_capacity(query.len() + 2);
    frame.extend_from_slice(&size.to_be_bytes());
    frame.extend_from_slice(query);
    send.write_all(&frame).await.map_err(io::Error::other)?;
    send.finish().map_err(io::Error::other)?;
    let frame = receive
        .read_to_end(MAX_DNS_MESSAGE + 2)
        .await
        .map_err(|error| match error {
            ReadToEndError::TooLong => invalid("DoQ response exceeds frame limit"),
            ReadToEndError::Read(error) => io::Error::other(error),
        })?;
    let Some((length, payload)) = frame.split_first_chunk::<2>() else {
        return Err(invalid("DoQ response has no length"));
    };
    if payload.len() != usize::from(u16::from_be_bytes(*length))
        || payload.len() < 12
        || payload[..2] != [0, 0]
    {
        return Err(invalid("invalid DoQ DNS response frame"));
    }
    Ok(payload.to_vec())
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}
