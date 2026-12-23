//! Controlled encrypted peers for transport and daemon pool lifecycle cases.
use base64::Engine as _;
use bytes::Bytes;
use hickory_proto::op::{Message, MessageType};
use hickory_proto::rr::{RData, Record, rdata::A};
use http::Response;
use rustls::ServerConfig;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, oneshot};
use tokio::task::{JoinHandle, JoinSet};
use tokio::time::timeout;
use tokio_rustls::TlsAcceptor;

const WINDOW: Duration = Duration::from_secs(3);

fn reply(body: Vec<u8>, dns: bool) -> Vec<u8> {
    if !dns {
        return body;
    }
    let query = Message::from_vec(&body).unwrap();
    let mut reply = Message::new(
        query.metadata.id,
        MessageType::Response,
        query.metadata.op_code,
    );
    reply.metadata.recursion_desired = query.metadata.recursion_desired;
    reply.metadata.recursion_available = true;
    reply.queries.clone_from(&query.queries);
    reply.add_answer(Record::from_rdata(
        query.queries[0].name().clone(),
        30,
        RData::A(A(Ipv4Addr::new(192, 0, 2, 45))),
    ));
    reply.to_vec().unwrap()
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Event {
    Accepted(usize),
    Closed(usize),
}
#[derive(Clone, Copy)]
pub(crate) enum Protocol {
    Dot,
    H2,
    Http1,
    Doq,
}

async fn serve_peer(
    mut stream: tokio_rustls::server::TlsStream<TcpStream>,
    protocol: Protocol,
    dns: bool,
    requests_seen: mpsc::UnboundedSender<Vec<u8>>,
    http_age: Option<u64>,
) {
    match protocol {
        Protocol::Doq => unreachable!("QUIC uses its own authenticated listener"),
        Protocol::H2 => {
            let mut connection = h2::server::handshake(stream).await.unwrap();
            let mut requests = JoinSet::new();
            loop {
                tokio::select! {
                    Some(done) = requests.join_next(), if !requests.is_empty() => { done.unwrap(); }
                    next = connection.accept() => {
                        let Some(Ok((mut request, mut respond))) = next else { break };
                        let requests_seen = requests_seen.clone();
                        requests.spawn(async move {
                            let mut body = Vec::new();
                            while let Some(chunk) = request.body_mut().data().await {
                                let chunk = chunk.unwrap();
                                body.extend_from_slice(&chunk);
                                assert!(body.len() <= 4096);
                                request.body_mut().flow_control().release_capacity(chunk.len()).unwrap();
                            }
                            requests_seen.send(body.clone()).unwrap();
                            let body = reply(body, dns);
                            let mut response = Response::builder().header("content-type", "application/dns-message")
                                .header("content-length", body.len());
                            if let Some(age) = http_age { response = response.header("age",age.to_string()); }
                            let response = response.body(()).unwrap();
                            respond.send_response(response, false).unwrap().send_data(Bytes::from(body), true).unwrap();
                        });
                    }
                }
            }
        }
        Protocol::Dot => {
            let mut prefix = [0; 2];
            while stream.read_exact(&mut prefix).await.is_ok() {
                let mut body = vec![0; usize::from(u16::from_be_bytes(prefix))];
                assert!((12..=4096).contains(&body.len()));
                stream.read_exact(&mut body).await.unwrap();
                requests_seen.send(body.clone()).unwrap();
                let body = reply(body, dns);
                stream
                    .write_all(&(body.len() as u16).to_be_bytes())
                    .await
                    .unwrap();
                stream.write_all(&body).await.unwrap();
                stream.flush().await.unwrap();
            }
        }
        Protocol::Http1 => {
            let mut reader = BufReader::new(stream);
            let mut length = None;
            let mut bytes = 0;
            loop {
                let mut line = String::new();
                assert_ne!(reader.read_line(&mut line).await.unwrap(), 0);
                bytes += line.len();
                assert!(bytes < 16384);
                if line == "\r\n" {
                    break;
                }
                if let Some(value) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                    length = Some(value.trim().parse::<usize>().unwrap());
                }
            }
            let length = length.unwrap();
            assert!(length <= 4096);
            let mut body = vec![0; length];
            reader.read_exact(&mut body).await.unwrap();
            requests_seen.send(body.clone()).unwrap();
            let body = reply(body, dns);
            let stream = reader.get_mut();
            let age = http_age
                .map(|age| format!("Age: {age}\r\n"))
                .unwrap_or_default();
            stream.write_all(format!("HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: {}\r\n{age}Connection: close\r\n\r\n",body.len()).as_bytes()).await.unwrap();
            stream.write_all(&body).await.unwrap();
            stream.flush().await.unwrap();
        }
    }
}

struct Closed(mpsc::UnboundedSender<Event>, usize);
impl Drop for Closed {
    fn drop(&mut self) {
        let _ = self.0.send(Event::Closed(self.1));
    }
}

pub(crate) struct Peer {
    pub(crate) address: SocketAddr,
    pub(crate) events: mpsc::UnboundedReceiver<Event>,
    pub(crate) requests: mpsc::UnboundedReceiver<Vec<u8>>,
    stop: Option<oneshot::Sender<()>>,
    task: Option<JoinHandle<()>>,
    pub(crate) pem: Vec<u8>,
}

impl Drop for Peer {
    fn drop(&mut self) {
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
        if let Some(task) = self.task.take() {
            task.abort();
        }
    }
}

impl Peer {
    pub(crate) async fn start(protocol: Protocol, capacity: usize, dns: bool) -> Self {
        Self::start_with_age(protocol, capacity, dns, None).await
    }

    pub(crate) async fn start_with_age(
        protocol: Protocol,
        capacity: usize,
        dns: bool,
        http_age: Option<u64>,
    ) -> Self {
        assert!(http_age.is_none() || matches!(protocol, Protocol::H2 | Protocol::Http1));
        let identity = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let pem = format!(
            "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
            base64::engine::general_purpose::STANDARD.encode(identity.cert.der())
        )
        .into_bytes();
        let mut config = ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![identity.cert.der().clone()],
            identity.signing_key.serialize_der().try_into().unwrap(),
        )
        .unwrap();
        config.alpn_protocols = vec![match protocol {
            Protocol::H2 => b"h2".to_vec(),
            Protocol::Dot => b"dot".to_vec(),
            Protocol::Http1 => b"http/1.1".to_vec(),
            Protocol::Doq => b"doq".to_vec(),
        }];
        if matches!(protocol, Protocol::Doq) {
            return Self::quic(config, capacity, dns, pem).await;
        }
        let acceptor = TlsAcceptor::from(Arc::new(config));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let (stop, mut stopped) = oneshot::channel();
        let (events, rx) = mpsc::unbounded_channel();
        let (requests_seen, requests) = mpsc::unbounded_channel();
        let task = tokio::spawn(async move {
            let mut sessions = JoinSet::new();
            let mut accepted = 0;
            loop {
                tokio::select! {
                    biased;
                    _=&mut stopped=>break,
                    Some(result)=sessions.join_next(),if !sessions.is_empty()=>result.unwrap(),
                    incoming=listener.accept(),if sessions.len()<capacity=>{
                        let (stream,_)=incoming.unwrap();
                        accepted+=1;
                        events.send(Event::Accepted(accepted)).unwrap();
                        let finished=Closed(events.clone(),accepted);
                        let acceptor=acceptor.clone();
                        let requests_seen = requests_seen.clone();
                        sessions.spawn(async move {
                            let _finished=finished;
                            let stream = timeout(WINDOW, acceptor.accept(stream)).await.unwrap().unwrap();
                            serve_peer(stream, protocol, dns, requests_seen, http_age).await;
                        });
                    }
                }
            }
            sessions.shutdown().await;
        });
        Self {
            address,
            events: rx,
            requests,
            stop: Some(stop),
            task: Some(task),
            pem,
        }
    }
    async fn quic(config: ServerConfig, capacity: usize, dns: bool, pem: Vec<u8>) -> Self {
        let crypto = quinn::crypto::rustls::QuicServerConfig::try_from(config).unwrap();
        let endpoint = quinn::Endpoint::server(
            quinn::ServerConfig::with_crypto(Arc::new(crypto)),
            "127.0.0.1:0".parse().unwrap(),
        )
        .unwrap();
        let address = endpoint.local_addr().unwrap();
        let (stop, mut stopped) = oneshot::channel();
        let (events, rx) = mpsc::unbounded_channel();
        let (requests_seen, requests) = mpsc::unbounded_channel();
        let task = tokio::spawn(async move {
            let mut sessions = JoinSet::new();
            let mut accepted = 0;
            loop {
                tokio::select! {
                    biased;
                    _ = &mut stopped => break,
                    Some(result) = sessions.join_next(), if !sessions.is_empty() => { result.unwrap(); },
                    incoming = endpoint.accept() => {
                        let incoming = incoming.unwrap();
                        // Deliberately refuse excess connections rather than queue
                        // their handshakes: retirement must precede replacement.
                        if sessions.len() == capacity { incoming.refuse(); continue; }
                        accepted += 1;
                        events.send(Event::Accepted(accepted)).unwrap();
                        let finished = Closed(events.clone(), accepted);
                        let requests_seen = requests_seen.clone();
                        sessions.spawn(async move {
                            let _finished = finished;
                            let connection = incoming.await.unwrap();
                            let mut streams = JoinSet::new();
                            loop {
                                tokio::select! {
                                    Some(done) = streams.join_next(), if !streams.is_empty() => { done.unwrap(); },
                                    next = connection.accept_bi() => {
                                        let Ok((mut send, mut receive)) = next else { break };
                                        let requests_seen = requests_seen.clone();
                                        streams.spawn(async move {
                                            let frame = receive.read_to_end(4098).await.unwrap();
                                            assert_eq!(frame.len() - 2, usize::from(u16::from_be_bytes(frame[..2].try_into().unwrap())));
                                            let body = frame[2..].to_vec();
                                            requests_seen.send(body.clone()).unwrap();
                                            let body = reply(body, dns);
                                            send.write_all(&(body.len() as u16).to_be_bytes()).await.unwrap();
                                            send.write_all(&body).await.unwrap();
                                            send.finish().unwrap();
                                        });
                                    }
                                }
                            }
                            streams.shutdown().await;
                        });
                    }
                }
            }
            sessions.shutdown().await;
            endpoint.close(0u32.into(), b"fixture stopped");
        });
        Self {
            address,
            events: rx,
            requests,
            stop: Some(stop),
            task: Some(task),
            pem,
        }
    }

    pub(crate) async fn event(&mut self, expected: Event) {
        assert_eq!(
            timeout(WINDOW, self.events.recv()).await.unwrap(),
            Some(expected)
        );
    }
    pub(crate) async fn finish(mut self) {
        self.stop.take().unwrap().send(()).unwrap();
        timeout(WINDOW, self.task.take().unwrap())
            .await
            .unwrap()
            .unwrap();
    }
}
