//! Exclusive HTTP/2 leases for opt-in explicit-peer DoH.
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;

use http::Uri;
use tokio::time::Instant;

use crate::connection_pool::{Checkout, ExclusivePool, PoolKey};
use crate::doh_client::{H2Connection, check_endpoint, check_query, exchange_h1_with_permit};
use crate::{ConnectionBudget, ConnectionPoolSettings, OutboundSources, TlsTrust, Transport};

/// Authenticated HTTP endpoint and source binding for one forwarding hop.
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
    track_sends: bool,
}

impl<K: Eq + Send + 'static> Default for DohPool<K> {
    fn default() -> Self {
        Self::with_budget(Arc::default())
    }
}

impl<K: Eq + Send + 'static> DohPool<K> {
    pub fn with_budget(budget: Arc<ConnectionBudget>) -> Self {
        Self::with_budget_and_send_tracking(budget, false)
    }

    /// Track full POST flushes on this pool for per-question timeout attribution.
    /// The receipt belongs to one connection and cannot follow a replacement.
    pub fn with_budget_and_send_tracking(budget: Arc<ConnectionBudget>, track_sends: bool) -> Self {
        Self {
            inner: ExclusivePool::new(Transport::Doh2, budget),
            track_sends,
        }
    }

    /// Send one POST with default pool limits. `finish` returns the caller's
    /// result and whether the fully consumed HTTP/2 session may be reused.
    /// HTTP/1.1 fallback always retires its connection after the exchange.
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
    /// Cancellation or an exchange error drops the checked-out connection;
    /// neither resends a POST whose outcome may be ambiguous. A false reuse
    /// decision from `finish` also retires the session. A background driver
    /// retains its capacity reservation until its socket work has stopped.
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
                            self.track_sends,
                        )
                        .await?;
                        let result = finish(wire, age).0;
                        drop(reservation);
                        return Ok(result);
                    }
                    let connection = H2Connection::with_permit(
                        stream,
                        deadline,
                        Some(reservation.permit()),
                        self.track_sends,
                    )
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
    async fn s05_failure_001_h2_flow_control_does_not_confirm_a_queued_query() {
        let (client, server) = duplex(4096);
        let (partial, observed) = oneshot::channel();
        let driver = tokio::spawn(async move {
            let mut connection = h2::server::Builder::new()
                .initial_window_size(1)
                .handshake::<_, bytes::Bytes>(server)
                .await
                .unwrap();
            // The first complete exchange also establishes the one-byte
            // stream window before the next request can be submitted.
            let (_, mut reply) = connection.accept().await.unwrap().unwrap();
            let headers = http::Response::builder()
                .header("content-type", "application/dns-message")
                .body(())
                .unwrap();
            reply
                .send_response(headers, false)
                .unwrap()
                .send_data(bytes::Bytes::from_static(b"x"), true)
                .unwrap();
            let (request, _reply) = connection.accept().await.unwrap().unwrap();
            let mut body = request.into_body();
            tokio::select! {
                chunk = body.data() => assert_eq!(&chunk.unwrap().unwrap()[..], b"q"),
                _ = connection.accept() => panic!("unexpected third exchange"),
            }
            assert!(!body.is_end_stream());
            partial.send(()).unwrap();
            let _ = connection.accept().await;
        });
        let uri = "https://localhost/dns-query".parse().unwrap();
        let deadline = Instant::now() + Duration::from_secs(2);
        let mut h2 = H2Connection::with_permit(client, deadline, None, true)
            .await
            .unwrap();
        assert_eq!(h2.exchange(&uri, b"a", deadline).await.unwrap().0, b"x");
        let deadline = Instant::now() + Duration::from_millis(250);
        let error = h2.exchange(&uri, b"query", deadline).await.unwrap_err();
        observed.await.unwrap();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert!(!crate::is_confirmed_send_timeout(&error));
        drop(h2);
        timeout_at(Instant::now() + Duration::from_secs(2), driver)
            .await
            .unwrap()
            .unwrap();
    }

    #[tokio::test]
    async fn s05_failure_001_h1_distinguishes_tls_setup_from_a_held_response_body() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;
        use tokio_rustls::TlsAcceptor;

        let pair = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let pem = format!(
            "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
            base64::engine::general_purpose::STANDARD.encode(pair.cert.der())
        );
        let trust = TlsTrust::from_doh_pem(pem.as_bytes()).unwrap();
        let identity = crate::TlsIdentity::from_der(
            vec![pair.cert.der().clone()],
            pair.signing_key.serialize_der().try_into().unwrap(),
        )
        .unwrap();
        let accept = TlsAcceptor::from(Arc::new(
            identity.server_config(b"http/1.1", false).unwrap(),
        ));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let peer = listener.local_addr().unwrap();
        let uri = format!("https://localhost:{}/dns-query", peer.port())
            .parse()
            .unwrap();
        let pool = DohPool::with_budget_and_send_tracking(Arc::default(), true);
        for finish_setup in [false, true] {
            let endpoint = DohEndpoint {
                sources: OutboundSources::default(),
                peer,
                name: "localhost",
                uri: &uri,
                trust: &trust,
            };
            let deadline = Instant::now() + Duration::from_millis(500);
            let held = async {
                let (stream, _) = listener.accept().await.unwrap();
                if !finish_setup {
                    return (Some(stream), None);
                }
                let mut stream = accept.accept(stream).await.unwrap();
                let mut headers = Vec::new();
                while !headers.ends_with(b"\r\n\r\n") {
                    headers.push(stream.read_u8().await.unwrap());
                    assert!(headers.len() <= 4096);
                }
                let mut body = [0; 5];
                stream.read_exact(&mut body).await.unwrap();
                assert_eq!(&body, b"query");
                stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: 2\r\n\r\nx").await.unwrap();
                stream.flush().await.unwrap();
                (None, Some(stream))
            };
            let exchange = pool.exchange((), endpoint, b"query", deadline, |_, _| ((), false));
            let (result, _held) = timeout_at(deadline + Duration::from_secs(2), async {
                tokio::join!(exchange, held)
            })
            .await
            .unwrap();
            let error = result.unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::TimedOut);
            assert_eq!(crate::is_confirmed_send_timeout(&error), finish_setup);
        }
    }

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
