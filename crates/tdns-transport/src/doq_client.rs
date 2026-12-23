//! Authenticated one-shot and multiplexed DNS-over-QUIC exchanges.

use std::collections::VecDeque;
use std::io;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use quinn::crypto::rustls::QuicClientConfig;
use quinn::{ClientConfig, Connection, Endpoint, ReadToEndError};
use rustls::pki_types::CertificateDer;
use rustls::pki_types::pem::PemObject;
use rustls::{RootCertStore, version};
use tokio::time::{Instant, timeout_at};

use crate::OutboundSources;
use crate::TlsKeyExchangePolicy;
use crate::crypto::{aws_lc_provider, trust_digest};

const SESSION_LIMIT: usize = 16;
const MAX_SESSION_AGE: Duration = Duration::from_secs(60);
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
    async fn connect(self) -> io::Result<Connection> {
        let (peer, local) = self.sources.datagram_binding(self.peer);
        let endpoint = Endpoint::client(local).inspect_err(|_| {
            crate::counters::record(
                crate::Transport::Doq,
                crate::TransportEvent::UpstreamSourceFailure,
            );
        })?;
        endpoint
            .connect_with(self.trust.client.clone(), peer, self.name)
            .map_err(io::Error::other)
            .inspect_err(|_| {
                crate::counters::record(
                    crate::Transport::Doq,
                    crate::TransportEvent::UpstreamConnectFailure,
                );
            })?
            .await
            .map_err(io::Error::other)
            .inspect_err(|_| {
                crate::counters::record(
                    crate::Transport::Doq,
                    crate::TransportEvent::UpstreamConnectFailure,
                );
            })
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
    check_query(query, deadline)?;
    timeout_at(deadline, async {
        let connection = DoqEndpoint {
            trust,
            sources,
            peer,
            name,
        }
        .connect()
        .await?;
        let streams = connection.open_bi().await.map_err(io::Error::other)?;
        exchange(streams, query).await
    })
    .await?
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

#[derive(PartialEq, Eq)]
struct Key<K> {
    scope: K,
    sources: OutboundSources,
    peer: SocketAddr,
    name: Box<str>,
    trust: [u8; 32],
}

type Slot = Arc<tokio::sync::Mutex<Option<Connection>>>;

struct Entry<K> {
    key: Key<K>,
    slot: Slot,
    created: Instant,
}

/// A bounded set of authenticated multiplexed connections. Eviction releases only
/// the pool's handle. Queries already on that connection keep their own handle.
pub struct DoqPool<K>(Mutex<VecDeque<Entry<K>>>);

impl<K> Default for DoqPool<K> {
    fn default() -> Self {
        Self(Mutex::new(VecDeque::new()))
    }
}

impl<K: Eq> DoqPool<K> {
    fn slot(&self, key: Key<K>) -> Slot {
        let mut entries = self.0.lock().unwrap();
        let now = Instant::now();
        entries.retain(|entry| now - entry.created < MAX_SESSION_AGE);
        let entry = if let Some(i) = entries.iter().position(|entry| entry.key == key) {
            entries.remove(i).unwrap()
        } else {
            if entries.len() == SESSION_LIMIT {
                entries.pop_front();
            }
            Entry {
                key,
                slot: Slot::default(),
                created: now,
            }
        };
        let slot = entry.slot.clone();
        entries.push_back(entry);
        slot
    }

    pub async fn exchange(
        &self,
        scope: K,
        endpoint: DoqEndpoint<'_>,
        query: &[u8],
        deadline: Instant,
    ) -> io::Result<Vec<u8>> {
        check_query(query, deadline)?;
        let slot = self.slot(Key {
            scope,
            sources: endpoint.sources,
            peer: endpoint.peer,
            name: endpoint.name.into(),
            trust: endpoint.trust.digest(),
        });
        timeout_at(deadline, async {
            let (connection, reused) = acquire(&slot, endpoint).await?;
            let streams = match connection.open_bi().await {
                Ok(streams) => streams,
                Err(_) if reused => {
                    // Nothing was written. Replace only this closed generation;
                    // a concurrent caller may have already reconnected.
                    let (replacement, _) = acquire(&slot, endpoint).await?;
                    replacement.open_bi().await.map_err(io::Error::other)?
                }
                Err(error) => return Err(io::Error::other(error)),
            };
            exchange(streams, query).await
        })
        .await?
    }
}

async fn acquire(slot: &Slot, endpoint: DoqEndpoint<'_>) -> io::Result<(Connection, bool)> {
    let mut slot = slot.lock().await;
    if let Some(connection) = slot.as_ref()
        && connection.close_reason().is_none()
    {
        return Ok((connection.clone(), true));
    }
    let connection = endpoint.connect().await?;
    *slot = Some(connection.clone());
    Ok((connection, false))
}

async fn exchange(
    (mut send, mut receive): (quinn::SendStream, quinn::RecvStream),
    query: &[u8],
) -> io::Result<Vec<u8>> {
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::TlsIdentity;
    use base64::Engine as _;
    use quinn::crypto::rustls::QuicServerConfig;
    use tokio::sync::oneshot;

    #[test]
    fn checkout_partitions_tls_and_source_identity_and_expires_hot_slots() {
        let pool = DoqPool::default();
        let key = |scope| Key {
            scope,
            sources: OutboundSources::default(),
            peer: "127.0.0.1:853".parse().unwrap(),
            name: "primary.example".into(),
            trust: [1; 32],
        };
        let original = pool.slot(key(0));
        for other in [
            Key {
                name: "other.example".into(),
                ..key(0)
            },
            Key {
                peer: "127.0.0.2:853".parse().unwrap(),
                ..key(0)
            },
            Key {
                trust: [2; 32],
                ..key(0)
            },
            Key {
                sources: OutboundSources::new(Some([127, 0, 0, 2].into()), None).unwrap(),
                ..key(0)
            },
            key(1),
        ] {
            assert!(!Arc::ptr_eq(&original, &pool.slot(other)));
        }
        assert!(Arc::ptr_eq(&original, &pool.slot(key(0))));
        // A checkout moves this slot to the LRU tail without extending its lifetime.
        pool.0.lock().unwrap().back_mut().unwrap().created -= MAX_SESSION_AGE;
        let replacement = pool.slot(key(0));
        assert!(!Arc::ptr_eq(&original, &replacement));
        assert!(Arc::ptr_eq(&replacement, &pool.slot(key(0))));
    }

    #[test]
    fn checkout_evicts_the_least_recently_used_slot_at_capacity() {
        let pool = DoqPool::default();
        let key = |scope| Key {
            scope,
            sources: OutboundSources::default(),
            peer: "127.0.0.1:853".parse().unwrap(),
            name: "peer.example".into(),
            trust: [1; 32],
        };
        let slots: Vec<_> = (0..SESSION_LIMIT)
            .map(|scope| pool.slot(key(scope)))
            .collect();
        assert!(Arc::ptr_eq(&slots[0], &pool.slot(key(0))));
        pool.slot(key(SESSION_LIMIT));
        assert!(Arc::ptr_eq(&slots[0], &pool.slot(key(0))));
        assert!(!Arc::ptr_eq(&slots[1], &pool.slot(key(1))));
        assert_eq!(pool.0.lock().unwrap().len(), SESSION_LIMIT);
    }

    #[tokio::test]
    async fn concurrent_doq_streams_survive_sibling_cancellation_and_peer_restart() {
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
        let peer = Endpoint::server(
            quinn::ServerConfig::with_crypto(Arc::new(QuicServerConfig::try_from(tls).unwrap())),
            "127.0.0.1:0".parse().unwrap(),
        )
        .unwrap();
        let target = DoqEndpoint {
            trust: &trust,
            sources: OutboundSources::default(),
            peer: peer.local_addr().unwrap(),
            name: "localhost",
        };
        let pool = DoqPool::default();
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
        let client = async {
            let mut one = Box::pin(pool.exchange((), target, &first, deadline));
            let mut two = Box::pin(pool.exchange((), target, &second, deadline));
            tokio::select! {
                value = &mut one => panic!("premature first result {value:?}"),
                value = &mut two => panic!("premature second result {value:?}"),
                _ = both_seen => {}
            }
            drop(one);
            assert_eq!(two.await.unwrap(), second);
            let slot = pool.0.lock().unwrap()[0].slot.clone();
            let old = slot.lock().await.as_ref().unwrap().clone();
            close.send(()).unwrap();
            old.closed().await;
            assert_eq!(
                pool.exchange((), target, &third, deadline).await.unwrap(),
                third
            );
            finish.send(()).unwrap();
        };
        timeout_at(deadline, async {
            tokio::join!(client, server);
        })
        .await
        .unwrap();
    }
}
