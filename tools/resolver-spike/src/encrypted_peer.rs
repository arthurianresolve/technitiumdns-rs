use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::Poll;

use bytes::Bytes;
use hickory_resolver::proto::{
    op::{Message, MessageType, Query},
    rr::{
        RData, Record, RecordType,
        rdata::{A, opt::EdnsCode},
    },
};
use http::{Method, Response, header};
use rustls::{AlertDescription, Error as TlsError, ServerConfig};
use serde::Serialize;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio::task::JoinSet;
use tokio_rustls::{TlsAcceptor, server::TlsStream};

use crate::{FIRST_ANSWER, QUESTION, SECOND_ANSWER, require};

pub const HOST: &str = "peer.lab.example.com";
pub const PATH: &str = "/dns-query";
pub const SECOND_QUESTION: &str = "other.lab.example.com.";
pub const DNS_MIME: &str = "application/dns-message";
const MAX_WIRE_BYTES: usize = 4096;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Transport {
    Dot,
    Doh2,
}

impl Transport {
    pub fn alpn(self) -> Vec<u8> {
        match self {
            Self::Dot => b"dot".to_vec(),
            Self::Doh2 => b"h2".to_vec(),
        }
    }
}

// The reference peer reports the socket address. The ordinal is local to this trace.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(transparent)]
pub struct AcceptedConnection {
    pub source: SocketAddr,
    #[serde(skip)]
    ordinal: usize,
}

#[derive(Default)]
pub struct Trace {
    pub accepted: Vec<AcceptedConnection>,
    pub handshake_failures: Vec<&'static str>,
    pub queries: Vec<Observation>,
    pub cancelled_replies: usize,
}

impl Trace {
    fn record_accept(&mut self, source: SocketAddr) -> AcceptedConnection {
        // A reconnect can reuse the previous TCP source port.
        let connection = AcceptedConnection {
            source,
            ordinal: self.accepted.len(),
        };
        self.accepted.push(connection);
        connection
    }
}

pub struct ReplyGate {
    held: watch::Sender<usize>,
    release: watch::Receiver<bool>,
    count: AtomicUsize,
}

impl ReplyGate {
    pub fn new() -> (Arc<Self>, watch::Receiver<usize>, watch::Sender<bool>) {
        let (held, observed) = watch::channel(0);
        let (release, waiting) = watch::channel(false);
        (
            Arc::new(Self {
                held,
                release: waiting,
                count: AtomicUsize::new(0),
            }),
            observed,
            release,
        )
    }

    async fn wait(&self) -> io::Result<bool> {
        let count = self.count.fetch_add(1, Ordering::SeqCst) + 1;
        self.held.send_replace(count);
        let mut release = self.release.clone();
        let held = !*release.borrow();
        while !*release.borrow_and_update() {
            release.changed().await.map_err(io::Error::other)?;
        }
        Ok(held)
    }
}

#[derive(Debug, Serialize)]
pub struct Observation {
    pub source: IpAddr,
    pub listener: SocketAddr,
    pub transport: Transport,
    pub alpn: Option<String>,
    pub sni: Option<String>,
    pub question: String,
    #[serde(skip)]
    pub connection: AcceptedConnection,
    #[cfg(feature = "validation")]
    #[serde(skip)]
    pub query_type: RecordType,
    #[cfg(feature = "validation")]
    #[serde(skip)]
    pub dnssec_ok: bool,
    #[cfg(feature = "validation")]
    #[serde(skip)]
    pub edns: bool,
}

pub type Responder = Arc<dyn Fn(&Message, &Query) -> io::Result<Message> + Send + Sync>;

struct Session {
    transport: Transport,
    allow_ecs: bool,
    connection: AcceptedConnection,
    listener: SocketAddr,
    alpn: Option<String>,
    sni: Option<String>,
    trace: Arc<Mutex<Trace>>,
    respond: Responder,
    gate: Option<Arc<ReplyGate>>,
}

#[derive(Clone)]
struct SessionOptions {
    allow_ecs: bool,
    gate: Option<Arc<ReplyGate>>,
}

pub async fn serve_with_gate(
    listener: &TcpListener,
    config: ServerConfig,
    transport: Transport,
    trace: &Arc<Mutex<Trace>>,
    respond: Responder,
    allow_ecs: bool,
    gate: Option<Arc<ReplyGate>>,
) -> io::Result<()> {
    let acceptor = TlsAcceptor::from(Arc::new(config));
    let options = SessionOptions { allow_ecs, gate };
    let mut connections = JoinSet::new();
    loop {
        tokio::select! {
            connection = listener.accept() => {
                let (stream, source) = connection?;
                let trace = Arc::clone(trace);
                let accepted = trace.lock().unwrap().record_accept(source);
                connections.spawn(serve_tls(
                    stream,
                    accepted,
                    acceptor.clone(),
                    transport,
                    trace,
                    Arc::clone(&respond),
                    options.clone(),
                ));
            }
            finished = connections.join_next(), if !connections.is_empty() => {
                finished.expect("nonempty TLS tasks").map_err(io::Error::other)??;
            }
        }
    }
}

async fn serve_tls(
    stream: TcpStream,
    connection: AcceptedConnection,
    acceptor: TlsAcceptor,
    transport: Transport,
    trace: Arc<Mutex<Trace>>,
    respond: Responder,
    options: SessionOptions,
) -> io::Result<()> {
    let listener = stream.local_addr()?;
    let mut tls = match acceptor.accept(stream).await {
        Ok(tls) => tls,
        Err(error) => {
            let alert = match error
                .get_ref()
                .and_then(|inner| inner.downcast_ref::<TlsError>())
            {
                Some(TlsError::AlertReceived(AlertDescription::UnknownCA)) => "unknown_ca",
                Some(TlsError::AlertReceived(AlertDescription::BadCertificate)) => {
                    "bad_certificate"
                }
                Some(TlsError::AlertReceived(AlertDescription::CertificateUnknown)) => {
                    "certificate_unknown"
                }
                _ if error.kind() == io::ErrorKind::UnexpectedEof => "handshake_eof",
                _ => return Err(error),
            };
            trace.lock().unwrap().handshake_failures.push(alert);
            return Ok(());
        }
    };
    let state = tls.get_ref().1;
    let alpn = state
        .alpn_protocol()
        .map(String::from_utf8_lossy)
        .map(|name| name.into_owned());
    require(
        transport == Transport::Dot || alpn.as_deref() == Some("h2"),
        "HTTPS peer did not negotiate HTTP/2",
    )?;
    let session = Arc::new(Session {
        transport,
        allow_ecs: options.allow_ecs,
        connection,
        listener,
        alpn,
        sni: state.server_name().map(str::to_owned),
        trace,
        respond,
        gate: options.gate,
    });
    match transport {
        Transport::Dot => loop {
            let packet = match read_frame(&mut tls).await {
                Ok(Some(packet)) => packet,
                Ok(None) => return Ok(()),
                Err(error)
                    if session.gate.is_some() && error.kind() == io::ErrorKind::UnexpectedEof =>
                {
                    return Ok(());
                }
                Err(error) => return Err(error),
            };
            let reply = session.reply(&packet)?;
            let held = match &session.gate {
                Some(gate) => gate.wait().await?,
                None => false,
            };
            if let Err(error) = write_frame(&mut tls, &reply).await {
                if session.gate.is_some()
                    && matches!(
                        error.kind(),
                        io::ErrorKind::BrokenPipe | io::ErrorKind::ConnectionReset
                    )
                {
                    if held {
                        session.trace.lock().unwrap().cancelled_replies += 1;
                    }
                    return Ok(());
                }
                return Err(error);
            }
        },
        Transport::Doh2 => serve_https(tls, session).await,
    }
}

async fn serve_https(tls: TlsStream<TcpStream>, session: Arc<Session>) -> io::Result<()> {
    let mut connection = h2::server::handshake(tls).await.map_err(io::Error::other)?;
    let mut replies = JoinSet::new();
    loop {
        tokio::select! {
            request = connection.accept() => {
                let Some(request) = request else { break; };
                let (request, mut send) = request
                    .map_err(|error| io::Error::other(format!("HTTP/2 accept: {error}")))?;
                require(request.method() == Method::POST && request.uri().path() == PATH
                    && request.uri().host() == Some(HOST)
                    && request.headers().get(header::CONTENT_TYPE).is_some_and(|value| value == DNS_MIME),
                    "unexpected HTTP/2 DNS request")?;
                let session = Arc::clone(&session);
                replies.spawn(async move {
                    let packet = match read_body(request.into_body()).await {
                        Ok(packet) => packet,
                        Err(error)
                            if session.gate.is_some()
                                && error
                                    .get_ref()
                                    .and_then(|inner| inner.downcast_ref::<h2::Error>())
                                    .is_some_and(h2::Error::is_reset) =>
                        {
                            session.trace.lock().unwrap().cancelled_replies += 1;
                            return Ok(());
                        }
                        Err(error) => {
                            return Err(io::Error::other(format!("HTTP/2 request body: {error}")));
                        }
                    };
                    let reply = session.reply(&packet)?;
                    let held = match &session.gate {
                        Some(gate) => gate.wait().await?,
                        None => false,
                    };
                    if held
                        && matches!(
                            std::future::poll_fn(|cx| Poll::Ready(send.poll_reset(cx))).await,
                            Poll::Ready(Ok(_))
                        )
                    {
                        session.trace.lock().unwrap().cancelled_replies += 1;
                        return Ok(());
                    }
                    let response = Response::builder().header(header::CONTENT_TYPE, DNS_MIME)
                        .body(()).map_err(io::Error::other)?;
                    let mut stream = match send.send_response(response, false) {
                        Ok(stream) => stream,
                        Err(error)
                            if session.gate.is_some()
                                && (error.is_reset()
                                    || error.to_string() == "user error: unexpected frame type") =>
                        {
                            if held {
                                session.trace.lock().unwrap().cancelled_replies += 1;
                            }
                            return Ok(());
                        }
                        Err(error) => {
                            return Err(io::Error::other(format!("HTTP/2 response headers: {error}")));
                        }
                    };
                    stream.send_data(Bytes::from(reply), true)
                        .map_err(|error| io::Error::other(format!("HTTP/2 response data: {error}")))
                });
            }
            reply = replies.join_next(), if !replies.is_empty() => {
                reply.expect("nonempty HTTP/2 tasks").map_err(io::Error::other)?
                    .map_err(|error| io::Error::other(format!("HTTP/2 reply task: {error}")))?;
            }
        }
    }
    while let Some(reply) = replies.join_next().await {
        reply.map_err(io::Error::other)??;
    }
    Ok(())
}

impl Session {
    fn reply(&self, packet: &[u8]) -> io::Result<Vec<u8>> {
        let query = Message::from_vec(packet).map_err(io::Error::other)?;
        let [question] = query.queries.as_slice() else {
            return Err(io::Error::other("encrypted peer needs one question"));
        };
        require(
            query.metadata.message_type == MessageType::Query
                && query.metadata.recursion_desired
                && !query.edns.as_ref().is_some_and(|edns| {
                    !self.allow_ecs && edns.options().get(EdnsCode::Subnet).is_some()
                }),
            "encrypted peer received wrong flags or public ECS",
        )?;
        self.trace.lock().unwrap().queries.push(Observation {
            source: self.connection.source.ip(),
            listener: self.listener,
            transport: self.transport,
            alpn: self.alpn.clone(),
            sni: self.sni.clone(),
            question: question.name().to_ascii(),
            connection: self.connection,
            #[cfg(feature = "validation")]
            query_type: question.query_type(),
            #[cfg(feature = "validation")]
            dnssec_ok: query
                .edns
                .as_ref()
                .is_some_and(|edns| edns.flags().dnssec_ok),
            #[cfg(feature = "validation")]
            edns: query.edns.is_some(),
        });
        (self.respond)(&query, question)?
            .to_vec()
            .map_err(io::Error::other)
    }
}

pub fn response(query: &Message, question: &Query) -> Message {
    let mut reply = Message::response(query.metadata.id, query.metadata.op_code);
    reply.metadata.recursion_desired = true;
    reply.metadata.recursion_available = true;
    reply.add_query(question.clone());
    reply
}

pub fn address_reply(query: &Message, question: &Query) -> io::Result<Message> {
    let address = match (question.name().to_ascii().as_str(), question.query_type()) {
        (QUESTION, RecordType::A) => FIRST_ANSWER,
        (SECOND_QUESTION, RecordType::A) => SECOND_ANSWER,
        _ => {
            return Err(io::Error::other(
                "encrypted peer received an unexpected question",
            ));
        }
    };
    let mut reply = response(query, question);
    reply.add_answer(Record::from_rdata(
        question.name().clone(),
        60,
        RData::A(A(address)),
    ));
    Ok(reply)
}

pub async fn read_frame(stream: &mut (impl AsyncRead + Unpin)) -> io::Result<Option<Vec<u8>>> {
    let mut prefix = [0; 2];
    match stream.read(&mut prefix[..1]).await {
        Ok(0) => return Ok(None),
        // A TLS peer can close its TCP socket after a complete exchange
        // without sending close_notify. Treat this as end-of-stream only at
        // a frame boundary; read_exact below still rejects truncated frames.
        Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(error) => return Err(error),
        Ok(_) => {}
    }
    stream.read_exact(&mut prefix[1..]).await?;
    let size = usize::from(u16::from_be_bytes(prefix));
    require(
        (12..=MAX_WIRE_BYTES).contains(&size),
        "invalid encrypted DNS frame length",
    )?;
    let mut packet = vec![0; size];
    stream.read_exact(&mut packet).await?;
    Ok(Some(packet))
}

pub async fn write_frame(stream: &mut (impl AsyncWrite + Unpin), packet: &[u8]) -> io::Result<()> {
    let length = u16::try_from(packet.len()).map_err(io::Error::other)?;
    stream.write_all(&length.to_be_bytes()).await?;
    stream.write_all(packet).await?;
    stream.flush().await
}

pub async fn read_body(mut body: h2::RecvStream) -> io::Result<Vec<u8>> {
    let mut packet = Vec::new();
    while let Some(bytes) = body.data().await {
        let bytes = bytes.map_err(io::Error::other)?;
        require(
            packet.len() + bytes.len() <= MAX_WIRE_BYTES,
            "HTTP/2 DNS body exceeded fixture limit",
        )?;
        body.flow_control()
            .release_capacity(bytes.len())
            .map_err(io::Error::other)?;
        packet.extend_from_slice(&bytes);
    }
    Ok(packet)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{pin::Pin, task::Context};
    use tokio::io::ReadBuf;

    #[test]
    fn reconnect_from_the_same_address_is_a_distinct_connection() {
        let mut trace = Trace::default();
        let source = SocketAddr::from(([127, 0, 0, 22], 48481));
        let first = trace.record_accept(source);
        let second = trace.record_accept(source);

        assert_ne!(first, second);
        assert_eq!(trace.accepted, [first, second]);
        assert_eq!(serde_json::json!(first), serde_json::json!(source));
        assert_eq!(serde_json::json!(second), serde_json::json!(source));
    }

    struct MissingCloseNotify;

    impl AsyncRead for MissingCloseNotify {
        fn poll_read(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            _: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()))
        }
    }

    #[tokio::test]
    async fn tls_close_at_frame_boundary_does_not_hide_truncation() {
        assert!(read_frame(&mut MissingCloseNotify).await.unwrap().is_none());

        let (mut writer, mut reader) = tokio::io::duplex(16);
        writer.write_all(&[0, 12, 1, 2]).await.unwrap();
        writer.shutdown().await.unwrap();
        assert_eq!(
            read_frame(&mut reader).await.unwrap_err().kind(),
            io::ErrorKind::UnexpectedEof
        );
    }
}
