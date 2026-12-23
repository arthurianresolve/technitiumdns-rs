//! Exclusive DoT leases. Interrupted or rejected exchanges drop their stream.
use crate::connection_pool::{Checkout, ExclusivePool, PoolKey, Pooled};
use crate::{
    ConnectionBudget, ConnectionPoolSettings, DotStream, OutboundSources, TlsTrust, Transport,
};
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Waker};
use tokio::io::{AsyncRead, ReadBuf};
use tokio::time::Instant;

// A readable stream at checkout carries EOF, an error, or unsolicited bytes.
// Discard it before sending the next question. Never replay a partial exchange.
fn quiet(stream: &mut DotStream) -> bool {
    let mut cx = Context::from_waker(Waker::noop());
    let mut buf = [0];
    let mut read = ReadBuf::new(&mut buf);
    Pin::new(stream).poll_read(&mut cx, &mut read).is_pending()
}

/// Authenticated destination and local binding for one DoT forwarding hop.
pub struct DotEndpoint<'a> {
    pub sources: OutboundSources,
    pub peer: SocketAddr,
    pub name: &'a str,
    pub trust: &'a TlsTrust,
}

pub struct DotPool<K> {
    inner: Arc<ExclusivePool<K, DotStream>>,
}

impl<K: Eq + Send + 'static> Default for DotPool<K> {
    fn default() -> Self {
        Self::with_budget(Arc::default())
    }
}

pub struct Lease<K: Eq + Send + 'static> {
    entry: Pooled<K, DotStream>,
    pool: Arc<ExclusivePool<K, DotStream>>,
}

impl<K: Eq + Send + 'static> DotPool<K> {
    pub fn with_budget(budget: Arc<ConnectionBudget>) -> Self {
        Self {
            inner: ExclusivePool::new(Transport::Dot, budget),
        }
    }

    pub async fn checkout(
        &self,
        view: K,
        sources: OutboundSources,
        peer: SocketAddr,
        name: &str,
        trust: &TlsTrust,
        deadline: Instant,
    ) -> io::Result<Lease<K>> {
        self.checkout_with_settings(
            view,
            DotEndpoint {
                sources,
                peer,
                name,
                trust,
            },
            ConnectionPoolSettings::default(),
            deadline,
        )
        .await
    }

    pub async fn checkout_with_settings(
        &self,
        view: K,
        endpoint: DotEndpoint<'_>,
        settings: ConnectionPoolSettings,
        deadline: Instant,
    ) -> io::Result<Lease<K>> {
        let mut key = PoolKey {
            scope: view,
            sources: endpoint.sources,
            peer: endpoint.peer,
            name: endpoint.name.into(),
            trust: endpoint.trust.digest(),
            uri: None,
        };
        loop {
            match self.inner.checkout(key, settings, deadline).await? {
                Checkout::Cached(mut entry) => {
                    if quiet(&mut entry.connection) {
                        endpoint
                            .sources
                            .check_tcp_source(endpoint.peer, Transport::Dot)?;
                        return Ok(Lease {
                            entry,
                            pool: self.inner.clone(),
                        });
                    }
                    key = entry.key;
                }
                Checkout::Connect(reservation) => {
                    let stream = endpoint
                        .trust
                        .connect(endpoint.sources, endpoint.peer, endpoint.name, deadline)
                        .await?;
                    return Ok(Lease {
                        entry: reservation.connected(stream),
                        pool: self.inner.clone(),
                    });
                }
            }
        }
    }
}

impl<K: Eq + Send + 'static> Lease<K> {
    pub fn stream(&mut self) -> &mut DotStream {
        &mut self.entry.connection
    }

    /// Only call after a complete correlated DNS answer has been consumed.
    pub fn recycle(self) {
        self.pool.recycle(self.entry);
    }
}
