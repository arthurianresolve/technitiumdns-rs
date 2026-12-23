//! Exclusive HTTP/2 leases for opt-in explicit-peer DoH.
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;

use http::Uri;
use tokio::time::Instant;

use crate::connection_pool::{Checkout, ExclusivePool, PoolKey};
use crate::doh_client::{H2Connection, check_endpoint, check_query, exchange_h1_with_permit};
use crate::{ConnectionBudget, ConnectionPoolSettings, OutboundSources, TlsTrust, Transport};

pub struct DohEndpoint<'a> {
    pub sources: OutboundSources,
    pub peer: SocketAddr,
    pub name: &'a str,
    pub uri: &'a Uri,
    pub trust: &'a TlsTrust,
}

/// Shared by clones of a forwarder; leases retain endpoint and view isolation.
pub struct DohPool<K> {
    inner: Arc<ExclusivePool<K, H2Connection>>,
}

impl<K: Eq + Send + 'static> Default for DohPool<K> {
    fn default() -> Self {
        Self::with_budget(Arc::default())
    }
}

impl<K: Eq + Send + 'static> DohPool<K> {
    pub fn with_budget(budget: Arc<ConnectionBudget>) -> Self {
        Self {
            inner: ExclusivePool::new(Transport::Doh2, budget),
        }
    }

    pub async fn exchange<T>(
        &self,
        scope: K,
        endpoint: DohEndpoint<'_>,
        query: &[u8],
        deadline: Instant,
        finish: impl FnOnce(Vec<u8>, u64) -> (T, bool),
    ) -> io::Result<T> {
        self.exchange_with_settings(
            scope,
            endpoint,
            ConnectionPoolSettings::default(),
            query,
            deadline,
            finish,
        )
        .await
    }

    /// Only connection setup before a query is sent may replace a closed session.
    /// Cancellation or an exchange error drops the checked-out connection.
    pub async fn exchange_with_settings<T>(
        &self,
        scope: K,
        endpoint: DohEndpoint<'_>,
        settings: ConnectionPoolSettings,
        query: &[u8],
        deadline: Instant,
        finish: impl FnOnce(Vec<u8>, u64) -> (T, bool),
    ) -> io::Result<T> {
        check_query(query)?;
        check_endpoint(endpoint.peer, endpoint.name, endpoint.uri)?;
        let mut key = PoolKey {
            scope,
            sources: endpoint.sources,
            peer: endpoint.peer,
            name: endpoint.name.into(),
            uri: Some(endpoint.uri.clone()),
            trust: endpoint.trust.digest(),
        };
        let mut entry = loop {
            match self.inner.checkout(key, settings, deadline).await? {
                Checkout::Cached(mut entry) => {
                    if entry.connection.available(deadline).await? {
                        endpoint
                            .sources
                            .check_tcp_source(endpoint.peer, Transport::Doh2)?;
                        break entry;
                    }
                    key = entry.key;
                }
                Checkout::Connect(reservation) => {
                    let stream = endpoint
                        .trust
                        .connect_doh(endpoint.sources, endpoint.peer, endpoint.name, deadline)
                        .await?;
                    if stream.get_ref().1.alpn_protocol() != Some(b"h2") {
                        let (wire, age) = exchange_h1_with_permit(
                            stream,
                            endpoint.uri,
                            query,
                            deadline,
                            Some(reservation.permit()),
                        )
                        .await?;
                        let result = finish(wire, age).0;
                        drop(reservation);
                        return Ok(result);
                    }
                    let connection =
                        H2Connection::with_permit(stream, deadline, Some(reservation.permit()))
                            .await?;
                    break reservation.connected(connection);
                }
            }
        };
        let (wire, age) = entry
            .connection
            .exchange(endpoint.uri, query, deadline)
            .await?;
        let (result, accepted) = finish(wire, age);
        if accepted {
            self.inner.recycle(entry);
        }
        Ok(result)
    }
}

#[cfg(test)]
mod tests {
    use base64::Engine as _;
    use std::time::Duration;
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
        let key = PoolKey {
            scope: (),
            sources: endpoint.sources,
            peer: endpoint.peer,
            name: endpoint.name.into(),
            uri: Some(endpoint.uri.clone()),
            trust: trust.digest(),
        };
        let Checkout::Connect(reservation) = pool
            .inner
            .checkout(key, ConnectionPoolSettings::default(), deadline)
            .await
            .unwrap()
        else {
            panic!("a new pool cannot contain an idle session");
        };
        pool.inner.recycle(reservation.connected(connection));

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
        assert_eq!(pool.inner.idle_count(), 0);
    }
}
