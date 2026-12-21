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
                endpoint.sources.check_tcp_source(endpoint.peer)?;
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
