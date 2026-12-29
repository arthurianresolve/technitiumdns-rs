use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use base64::Engine as _;
use bytes::Bytes;
use hickory_proto::op::{Message, MessageType, OpCode, Query};
use hickory_proto::rr::rdata::A;
use hickory_proto::rr::{Name, RData, Record, RecordType};
use rustls::pki_types::PrivateKeyDer;
use tdns_transport::{
    ConnectionBudget, ConnectionPoolSettings, DohEndpoint, DohPool, OutboundSources, TlsTrust,
};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;
use tokio::time::{Instant, timeout};
use tokio_rustls::{TlsAcceptor, server::TlsStream};

type Connection = h2::server::Connection<TlsStream<TcpStream>, Bytes>;

async fn peer() -> (TcpListener, TlsAcceptor, TlsTrust) {
    let pair = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let pem = format!(
        "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
        base64::engine::general_purpose::STANDARD.encode(pair.cert.der()),
    );
    let trust = TlsTrust::from_doh_pem(pem.as_bytes()).unwrap();
    let mut config = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(
        vec![pair.cert.der().clone()],
        PrivateKeyDer::try_from(pair.signing_key.serialize_der()).unwrap(),
    )
    .unwrap();
    config.alpn_protocols = vec![b"h2".to_vec()];
    let acceptor = TlsAcceptor::from(Arc::new(config));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    (listener, acceptor, trust)
}

async fn accept(listener: &TcpListener, acceptor: &TlsAcceptor) -> Connection {
    let (stream, source) = listener.accept().await.unwrap();
    assert_eq!(source.ip(), Ipv4Addr::LOCALHOST);
    let stream = acceptor.accept(stream).await.unwrap();
    assert_eq!(stream.get_ref().1.alpn_protocol(), Some(b"h2".as_slice()));
    h2::server::handshake(stream).await.unwrap()
}

async fn receive(
    connection: &mut Connection,
    name: &str,
) -> (Message, h2::server::SendResponse<Bytes>) {
    let (request, response) = connection.accept().await.unwrap().unwrap();
    assert_eq!(request.method(), http::Method::POST);
    assert_eq!(request.uri().path(), "/dns-query");
    let mut body = request.into_body();
    let mut wire = Vec::new();
    loop {
        let chunk = tokio::select! {
            chunk = body.data() => chunk,
            extra = connection.accept() => panic!("unexpected concurrent request: {extra:?}"),
        };
        let Some(chunk) = chunk else { break };
        let chunk = chunk.unwrap();
        wire.extend_from_slice(&chunk);
        body.flow_control().release_capacity(chunk.len()).unwrap();
    }
    let message = Message::from_vec(&wire).unwrap();
    assert_eq!(message.queries.len(), 1);
    assert_eq!(message.queries[0].name, Name::from_ascii(name).unwrap());
    (message, response)
}

fn answer(query: &Message, mut response: h2::server::SendResponse<Bytes>) {
    let mut message = Message::new(query.metadata.id, MessageType::Response, OpCode::Query);
    message.queries.clone_from(&query.queries);
    message.add_answer(Record::from_rdata(
        query.queries[0].name.clone(),
        60,
        RData::A(A(Ipv4Addr::new(192, 0, 2, 45))),
    ));
    let headers = http::Response::builder()
        .header(http::header::CONTENT_TYPE, "application/dns-message")
        .body(())
        .unwrap();
    response
        .send_response(headers, false)
        .unwrap()
        .send_data(Bytes::from(message.to_vec().unwrap()), true)
        .unwrap();
}

async fn lookup(
    pool: &DohPool<()>,
    address: SocketAddr,
    trust: &TlsTrust,
    name: &str,
) -> io::Result<Message> {
    let mut query = Message::new(0, MessageType::Query, OpCode::Query);
    query.add_query(Query::query(Name::from_ascii(name).unwrap(), RecordType::A));
    let uri = format!("https://localhost:{}/dns-query", address.port())
        .parse()
        .unwrap();
    pool.exchange_with_settings(
        (),
        DohEndpoint {
            sources: OutboundSources::default(),
            peer: address,
            name: "localhost",
            uri: &uri,
            trust,
        },
        ConnectionPoolSettings::new(1, 1, Duration::from_secs(10), Duration::from_secs(60))
            .unwrap(),
        &query.to_vec().unwrap(),
        Instant::now() + Duration::from_secs(5),
        |wire, age| {
            assert_eq!(age, 0);
            let reply = Message::from_vec(&wire).unwrap();
            assert_eq!(reply.queries, query.queries);
            assert_eq!(reply.answers.len(), 1);
            assert_eq!(reply.answers[0].data, RData::A(A([192, 0, 2, 45].into())));
            (reply, true)
        },
    )
    .await
}

async fn quiescent(budget: &ConnectionBudget) {
    while !budget.snapshot().quiescent() {
        tokio::task::yield_now().await;
    }
}

#[tokio::test]
async fn s05_forward_003_cancel_after_send_closes_tls_and_recovers_with_one_slot() {
    timeout(Duration::from_secs(10), async {
        let (listener, acceptor, trust) = peer().await;
        let address = listener.local_addr().unwrap();
        let (held, request_received) = oneshot::channel();
        let (closed, connection_closed) = oneshot::channel();
        let server = tokio::spawn(async move {
            let mut connection = accept(&listener, &acceptor).await;
            let (query, response) = receive(&mut connection, "prime.example.").await;
            answer(&query, response);
            let (_query, response) = receive(&mut connection, "cancelled.example.").await;
            held.send(()).unwrap();
            // Hold the response after receiving the complete POST body. A
            // cancellation must close this connection without another POST.
            assert!(!matches!(connection.accept().await, Some(Ok(_))));
            drop((response, connection));
            closed.send(()).unwrap();

            let mut connection = accept(&listener, &acceptor).await;
            let (query, response) = receive(&mut connection, "recovery.example.").await;
            answer(&query, response);
            assert!(!matches!(connection.accept().await, Some(Ok(_))));
            assert!(
                timeout(Duration::from_millis(30), listener.accept())
                    .await
                    .is_err()
            );
        });
        let budget = Arc::new(ConnectionBudget::default());
        let pool = DohPool::with_budget(budget.clone());
        lookup(&pool, address, &trust, "prime.example.")
            .await
            .unwrap();
        assert_eq!(budget.snapshot().claimed, 1);

        let mut exchange = Box::pin(lookup(&pool, address, &trust, "cancelled.example."));
        tokio::select! {
            result = &mut exchange => panic!("held response completed: {result:?}"),
            received = request_received => received.unwrap(),
        }
        drop(exchange);
        connection_closed.await.unwrap();
        quiescent(&budget).await;
        lookup(&pool, address, &trust, "recovery.example.")
            .await
            .unwrap();
        assert_eq!(budget.snapshot().claimed, 1);
        drop(pool);
        server.await.unwrap();
        quiescent(&budget).await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn s05_forward_003_peer_idle_close_reconnects_without_replaying_a_post() {
    timeout(Duration::from_secs(10), async {
        let (listener, acceptor, trust) = peer().await;
        let address = listener.local_addr().unwrap();
        let (close, start_close) = oneshot::channel();
        let (closed, connection_closed) = oneshot::channel();
        let server = tokio::spawn(async move {
            let mut connection = accept(&listener, &acceptor).await;
            let (query, response) = receive(&mut connection, "prime.example.").await;
            answer(&query, response);
            tokio::select! {
                ready = start_close => ready.unwrap(),
                extra = connection.accept() => panic!("unexpected idle request: {extra:?}"),
            }
            connection.graceful_shutdown();
            assert!(!matches!(connection.accept().await, Some(Ok(_))));
            drop(connection);
            closed.send(()).unwrap();

            let mut connection = accept(&listener, &acceptor).await;
            let (query, response) = receive(&mut connection, "reconnected.example.").await;
            answer(&query, response);
            assert!(!matches!(connection.accept().await, Some(Ok(_))));
            assert!(
                timeout(Duration::from_millis(30), listener.accept())
                    .await
                    .is_err()
            );
        });
        let budget = Arc::new(ConnectionBudget::default());
        let pool = DohPool::with_budget(budget.clone());
        lookup(&pool, address, &trust, "prime.example.")
            .await
            .unwrap();
        close.send(()).unwrap();
        connection_closed.await.unwrap();
        lookup(&pool, address, &trust, "reconnected.example.")
            .await
            .unwrap();
        assert_eq!(budget.snapshot().claimed, 1);
        drop(pool);
        server.await.unwrap();
        quiescent(&budget).await;
    })
    .await
    .unwrap();
}
