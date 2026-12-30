//! Authenticated one-shot and multiplexed DNS-over-QUIC exchanges.

use std::io;
use std::net::SocketAddr;
use std::sync::Arc;

use quinn::crypto::rustls::QuicClientConfig;
use quinn::{ClientConfig, ReadToEndError};
use rustls::pki_types::CertificateDer;
use rustls::pki_types::pem::PemObject;
use rustls::{RootCertStore, version};
use tokio::time::{Instant, timeout_at};

use crate::{ConnectionPermit, ConnectionPoolSettings, OutboundSources};

mod pool;
use crate::TlsKeyExchangePolicy;
use crate::crypto::{aws_lc_provider, trust_digest};
pub use pool::DoqPool;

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

/// Authenticated destination and local binding for one explicit forwarding hop.
#[derive(Clone, Copy)]
pub struct DoqEndpoint<'a> {
    pub trust: &'a DoqTrust,
    pub sources: OutboundSources,
    pub peer: SocketAddr,
    pub name: &'a str,
}

impl DoqEndpoint<'_> {
    async fn connect(self, permit: ConnectionPermit) -> io::Result<pool::Session> {
        let (peer, local) = self.sources.datagram_binding(self.peer);
        let endpoint = crate::quic_resources::client(local, &permit.quic_socket_monitor())
            .inspect_err(|_| {
                crate::counters::record(
                    crate::Transport::Doq,
                    crate::TransportEvent::UpstreamSourceFailure,
                );
            })?;
        let lifetime = pool::EndpointLifetime::new(endpoint, permit);
        let connection = lifetime
            .endpoint()
            .connect_with(self.trust.client.clone(), peer, self.name)
            .map_err(io::Error::other)
            .inspect_err(|_| connection_failed())?
            .await
            .map_err(io::Error::other)
            .inspect_err(|_| connection_failed())?;
        Ok(pool::Session::new(connection, lifetime))
    }
}

/// The connection handle keeps Quinn's endpoint driver alive until its last stream closes.
pub async fn exchange_doq(
    trust: &DoqTrust,
    sources: OutboundSources,
    peer: SocketAddr,
    name: &str,
    query: &[u8],
    deadline: Instant,
) -> io::Result<Vec<u8>> {
    DoqPool::default()
        .exchange_with_settings(
            (),
            DoqEndpoint {
                trust,
                sources,
                peer,
                name,
            },
            ConnectionPoolSettings::default(),
            query,
            deadline,
            false,
        )
        .await
}

fn check_query(query: &[u8], deadline: Instant) -> io::Result<()> {
    if query.len() < 12 || query.len() > MAX_DNS_MESSAGE || query[..2] != [0, 0] {
        return Err(invalid("invalid DoQ DNS query"));
    }
    if deadline <= Instant::now() {
        return Err(io::ErrorKind::TimedOut.into());
    }
    Ok(())
}

/// Quinn's finish only queues the FIN. Sample acknowledgement at the deadline
/// without delaying a successful reply or adding a second timeout. Pending,
/// STOP_SENDING and connection failures do not confirm a complete request.
fn acknowledged(stream: &quinn::SendStream) -> bool {
    use std::task::{Context, Poll, Waker};
    let mut cx = Context::from_waker(Waker::noop());
    matches!(
        std::pin::pin!(stream.stopped()).poll(&mut cx),
        Poll::Ready(Ok(None))
    )
}

fn timed_out(acknowledged: bool) -> io::Error {
    crate::counters::record(
        crate::Transport::Doq,
        crate::TransportEvent::UpstreamTimeout,
    );
    if acknowledged {
        crate::confirmed_send_timeout()
    } else {
        io::ErrorKind::TimedOut.into()
    }
}

async fn exchange(
    (mut send, mut receive): (quinn::SendStream, quinn::RecvStream),
    query: &[u8],
    deadline: Instant,
) -> io::Result<Vec<u8>> {
    let size = u16::try_from(query.len()).map_err(|_| invalid("DoQ query exceeds frame limit"))?;
    let mut frame = Vec::with_capacity(query.len() + 2);
    frame.extend_from_slice(&size.to_be_bytes());
    frame.extend_from_slice(query);
    timeout_at(deadline, send.write_all(&frame))
        .await
        .map_err(|_| timed_out(false))?
        .map_err(io::Error::other)?;
    send.finish().map_err(io::Error::other)?;
    let frame = timeout_at(deadline, receive.read_to_end(MAX_DNS_MESSAGE + 2))
        .await
        .map_err(|_| timed_out(acknowledged(&send)))?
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

fn connection_failed() {
    crate::counters::record(
        crate::Transport::Doq,
        crate::TransportEvent::UpstreamConnectFailure,
    );
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::TlsIdentity;
    use base64::Engine as _;
    use quinn::Endpoint;
    use quinn::crypto::rustls::QuicServerConfig;
    use std::time::Duration;
    use tokio::sync::oneshot;

    fn test_endpoint(window: Option<u32>) -> (DoqTrust, Endpoint) {
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let pem = format!(
            "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
            base64::engine::general_purpose::STANDARD.encode(cert.cert.der())
        );
        let trust = DoqTrust::from_pem(pem.as_bytes()).unwrap();
        let identity = TlsIdentity::from_der(
            vec![cert.cert.der().clone()],
            cert.signing_key.serialize_der().try_into().unwrap(),
        )
        .unwrap();
        let tls = identity.server_config(b"doq", true).unwrap();
        let mut server =
            quinn::ServerConfig::with_crypto(Arc::new(QuicServerConfig::try_from(tls).unwrap()));
        if let Some(window) = window {
            let mut transport = quinn::TransportConfig::default();
            transport.stream_receive_window(window.into());
            server.transport_config(Arc::new(transport));
        }
        let peer = Endpoint::server(server, "127.0.0.1:0".parse().unwrap()).unwrap();
        (trust, peer)
    }

    #[tokio::test]
    async fn s05_failure_001_doq_partial_stream_cannot_confirm_a_send() {
        let (trust, peer) = test_endpoint(Some(1));
        let target = DoqEndpoint {
            trust: &trust,
            sources: OutboundSources::default(),
            peer: peer.local_addr().unwrap(),
            name: "localhost",
        };
        let pool = DoqPool::default();
        let server = async {
            let connection = peer.accept().await.unwrap().await.unwrap();
            // The one-byte receive window allows only part of the length
            // prefix. Keep the stream open without issuing any more credit.
            let streams = connection.accept_bi().await.unwrap();
            (connection, streams)
        };
        let deadline = Instant::now() + Duration::from_millis(500);
        let client = pool.exchange((), target, &[0; 12], deadline);
        let (result, _held) = timeout_at(deadline + Duration::from_secs(2), async {
            tokio::join!(client, server)
        })
        .await
        .unwrap();
        let error = result.unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert!(!crate::is_confirmed_send_timeout(&error));
    }

    #[tokio::test]
    async fn concurrent_doq_streams_survive_sibling_cancellation_and_peer_restart() {
        let (trust, peer) = test_endpoint(None);
        let target = DoqEndpoint {
            trust: &trust,
            sources: OutboundSources::default(),
            peer: peer.local_addr().unwrap(),
            name: "localhost",
        };
        let budget = Arc::new(crate::ConnectionBudget::default());
        let settings =
            ConnectionPoolSettings::new(1, 1, Duration::from_secs(10), Duration::from_millis(500))
                .unwrap();
        let upstream = budget
            .upstream(crate::Transport::Doq, target.peer, settings)
            .unwrap();
        let pool = DoqPool::with_budget(budget);
        let deadline = Instant::now() + Duration::from_secs(5);
        let (seen, both_seen) = oneshot::channel();
        let (close, may_close) = oneshot::channel();
        let (finish, finished) = oneshot::channel();
        let make_query = |marker| {
            let mut bytes = [0; 12];
            bytes[2] = marker;
            bytes
        };
        let first = make_query(1);
        let second = make_query(2);
        let third = make_query(3);
        let server = async {
            let conn = peer.accept().await.unwrap().await.unwrap();
            let mut streams = Vec::new();
            for _ in 0..2 {
                let (send, mut recv) = conn.accept_bi().await.unwrap();
                let frame = recv.read_to_end(14).await.unwrap();
                streams.push((frame, send));
            }
            streams.sort_by_key(|(frame, _)| frame[4]);
            let (response, mut surviving) = streams.pop().unwrap();
            let (cancelled, abandoned) = streams.pop().unwrap();
            assert_eq!(cancelled[2..], first);
            assert_eq!(response[2..], second);
            seen.send(()).unwrap();
            assert!(abandoned.stopped().await.unwrap().is_some());
            surviving.write_all(&response).await.unwrap();
            surviving.finish().unwrap();
            may_close.await.unwrap();
            conn.close(0u32.into(), b"test close");
            let replacement = peer.accept().await.unwrap().await.unwrap();
            let (mut send, mut receive) = replacement.accept_bi().await.unwrap();
            let frame = receive.read_to_end(14).await.unwrap();
            assert_eq!(frame[2..], third);
            send.write_all(&frame).await.unwrap();
            send.finish().unwrap();
            finished.await.unwrap();
        };
        let client = async move {
            let mut one =
                Box::pin(pool.exchange_with_settings(0, target, settings, &first, deadline, true));
            let mut two =
                Box::pin(pool.exchange_with_settings(0, target, settings, &second, deadline, true));
            tokio::select! {
                value = &mut one => panic!("premature first result {value:?}"),
                value = &mut two => panic!("premature second result {value:?}"),
                _ = both_seen => {}
            }
            let old = pool.connection_for_test().await;
            // A second view cannot borrow this session or replace it while
            // sibling streams are active, even after its maximum age expires.
            let blocked = make_query(4);
            let blocked_deadline = Instant::now() + Duration::from_millis(600);
            let error = pool
                .exchange_with_settings(1, target, settings, &blocked, blocked_deadline, true)
                .await
                .unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::TimedOut);
            assert!(!crate::is_confirmed_send_timeout(&error));
            assert_eq!(upstream.reserved(), 1);
            drop(one);
            assert_eq!(two.await.unwrap(), second);
            close.send(()).unwrap();
            old.closed().await;
            assert_eq!(
                pool.exchange_with_settings(0, target, settings, &third, deadline, true)
                    .await
                    .unwrap(),
                third
            );
            let last = pool.connection_for_test().await;
            drop(pool);
            last.closed().await;
            assert_eq!(
                upstream.reserved(),
                1,
                "closed() is earlier than QUIC draining"
            );
            while upstream.reserved() != 0 {
                tokio::task::yield_now().await;
            }
            finish.send(()).unwrap();
        };
        timeout_at(deadline, async {
            tokio::join!(client, server);
        })
        .await
        .unwrap();
    }
}
