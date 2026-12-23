//! Exclusive HTTP/2 leases for opt-in explicit-peer DoH.
use std::collections::VecDeque;
use std::io;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use http::Uri;
use tokio::time::Instant;

use crate::doh_client::{H2Connection, check_endpoint, check_query, exchange_h1};
use crate::{DotStream, OutboundSources, TlsTrust};

const MAX_IDLE: usize = 16;
const IDLE: Duration = Duration::from_secs(10);
const AGE: Duration = Duration::from_secs(60);

pub struct DohEndpoint<'a> {
    pub sources: OutboundSources,
    pub peer: SocketAddr,
    pub name: &'a str,
    pub uri: &'a Uri,
    pub trust: &'a TlsTrust,
}

#[derive(PartialEq, Eq)]
struct Key<K> {
    scope: K,
    sources: OutboundSources,
    peer: SocketAddr,
    name: String,
    uri: Uri,
    trust: [u8; 32],
}

struct Idle<K> {
    key: Key<K>,
    connection: H2Connection,
    opened: Instant,
    expires: Instant,
}

struct State<K> {
    idle: VecDeque<Idle<K>>,
    reaping: bool,
}

/// Clones of one forwarder share this pool. The resolver bounds active leases.
pub struct DohPool<K>(Mutex<State<K>>);

impl<K> Default for DohPool<K> {
    fn default() -> Self {
        Self(Mutex::new(State {
            idle: VecDeque::new(),
            reaping: false,
        }))
    }
}

impl<K: Eq + Send + 'static> DohPool<K> {
    /// Retry connection setup only when an idle connection closed before sending.
    /// The caller processes the complete wire reply and indicates whether the
    /// HTTP/2 session can be recycled.
    pub async fn exchange<T>(
        self: &Arc<Self>,
        scope: K,
        endpoint: DohEndpoint<'_>,
        query: &[u8],
        deadline: Instant,
        finish: impl FnOnce(Vec<u8>, u64) -> (T, bool),
    ) -> io::Result<T> {
        check_query(query)?;
        check_endpoint(endpoint.peer, endpoint.name, endpoint.uri)?;
        let now = Instant::now();
        if now >= deadline {
            return Err(io::ErrorKind::TimedOut.into());
        }
        let key = Key {
            scope,
            sources: endpoint.sources,
            peer: endpoint.peer,
            name: endpoint.name.into(),
            uri: endpoint.uri.clone(),
            trust: endpoint.trust.digest(),
        };
        let cached = {
            let mut state = self.0.lock().unwrap();
            state.idle.retain(|entry| now < entry.expires);
            let index = state.idle.iter().position(|entry| entry.key == key);
            index.and_then(|i| state.idle.remove(i))
        };
        let cached = match cached {
            Some(mut entry) => entry.connection.available(deadline).await?.then_some(entry),
            None => None,
        };
        let (mut connection, opened) = match cached {
            Some(entry) => {
                endpoint
                    .sources
                    .check_tcp_source(endpoint.peer, crate::Transport::Doh2)?;
                (entry.connection, entry.opened)
            }
            _ => {
                let stream: DotStream = endpoint
                    .trust
                    .connect_doh(endpoint.sources, endpoint.peer, endpoint.name, deadline)
                    .await?;
                if stream.get_ref().1.alpn_protocol() != Some(b"h2") {
                    let (wire, age) = exchange_h1(stream, endpoint.uri, query, deadline).await?;
                    return Ok(finish(wire, age).0);
                }
                (H2Connection::new(stream, deadline).await?, now)
            }
        };
        // Every cancellation or error drops the checked-out connection and its driver.
        let (wire, age) = connection.exchange(endpoint.uri, query, deadline).await?;
        let (result, accepted) = finish(wire, age);
        let now = Instant::now();
        if now < opened + AGE && accepted {
            self.recycle(Idle {
                key,
                connection,
                opened,
                expires: (now + IDLE).min(opened + AGE),
            });
        }
        Ok(result)
    }

    fn recycle(self: &Arc<Self>, entry: Idle<K>) {
        let mut state = self.0.lock().unwrap();
        state.idle.retain(|idle| idle.key != entry.key);
        if state.idle.len() == MAX_IDLE {
            state.idle.pop_front();
        }
        state.idle.push_back(entry);
        if state.reaping {
            return;
        }
        state.reaping = true;
        let pool = Arc::downgrade(self);
        tokio::spawn(async move {
            while let Some(pool) = pool.upgrade() {
                {
                    let mut state = pool.0.lock().unwrap();
                    let now = Instant::now();
                    state.idle.retain(|entry| now < entry.expires);
                    if state.idle.is_empty() {
                        state.reaping = false;
                        break;
                    }
                }
                drop(pool);
                tokio::time::sleep(IDLE).await;
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use base64::Engine as _;
    use tokio::io::duplex;
    use tokio::sync::oneshot;
    use tokio::time::timeout_at;

    use super::*;

    #[tokio::test]
    async fn s05_forward_003_cancelled_exchange_discards_the_reused_session() {
        let pair = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let pem = format!(
            "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
            base64::engine::general_purpose::STANDARD.encode(pair.cert.der().as_ref()),
        );
        let trust = TlsTrust::from_doh_pem(pem.as_bytes()).unwrap();
        let endpoint = DohEndpoint {
            sources: OutboundSources::default(),
            peer: "127.0.0.1:443".parse().unwrap(),
            name: "localhost",
            uri: &"https://localhost/dns-query".parse().unwrap(),
            trust: &trust,
        };
        let (client, server) = duplex(4096);
        let (seen, mut request_received) = oneshot::channel();
        let peer = tokio::spawn(async move {
            let mut connection = h2::server::handshake(server).await.unwrap();
            let (request, _respond) = connection.accept().await.unwrap().unwrap();
            assert_eq!(request.method(), http::Method::POST);
            assert_eq!(request.uri().path(), "/dns-query");
            seen.send(()).unwrap();
            assert!(!matches!(connection.accept().await, Some(Ok(_))));
        });
        let opened = Instant::now();
        let deadline = opened + Duration::from_secs(2);
        let connection = H2Connection::new(client, deadline).await.unwrap();
        let pool = Arc::new(DohPool::default());
        pool.recycle(Idle {
            key: Key {
                scope: (),
                sources: endpoint.sources,
                peer: endpoint.peer,
                name: endpoint.name.into(),
                uri: endpoint.uri.clone(),
                trust: trust.digest(),
            },
            connection,
            opened,
            expires: opened + IDLE,
        });

        let mut exchange =
            Box::pin(
                pool.exchange((), endpoint, b"query", deadline, |_, _| -> ((), bool) {
                    panic!("the peer held the response")
                }),
            );
        tokio::select! {
            result = &mut exchange => panic!("exchange completed before cancellation: {result:?}"),
            seen = timeout_at(deadline, &mut request_received) => seen.unwrap().unwrap(),
        }
        drop(exchange);

        timeout_at(deadline, peer).await.unwrap().unwrap();
        assert!(pool.0.lock().unwrap().idle.is_empty());
    }
}
