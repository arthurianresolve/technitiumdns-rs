use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};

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

#[derive(Default)]
pub struct Trace {
    pub accepted: Vec<SocketAddr>,
    pub handshake_failures: Vec<&'static str>,
    pub queries: Vec<Observation>,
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
    pub connection: SocketAddr,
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
    source: SocketAddr,
    listener: SocketAddr,
    alpn: Option<String>,
    sni: Option<String>,
    trace: Arc<Mutex<Trace>>,
    respond: Responder,
}

pub async fn serve(
    listener: &TcpListener,
    config: ServerConfig,
    transport: Transport,
    trace: &Arc<Mutex<Trace>>,
    respond: Responder,
) -> io::Result<()> {
    let acceptor = TlsAcceptor::from(Arc::new(config));
    let mut connections = JoinSet::new();
    loop {
        tokio::select! {
            connection = listener.accept() => {
                let (stream, source) = connection?;
                let trace = Arc::clone(trace);
                trace.lock().unwrap().accepted.push(source);
                connections.spawn(serve_tls(stream, source, acceptor.clone(), transport, trace, Arc::clone(&respond)));
            }
            finished = connections.join_next(), if !connections.is_empty() => {
                finished.expect("nonempty TLS tasks").map_err(io::Error::other)??;
            }
        }
    }
}

async fn serve_tls(
    stream: TcpStream,
    source: SocketAddr,
    acceptor: TlsAcceptor,
    transport: Transport,
    trace: Arc<Mutex<Trace>>,
    respond: Responder,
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
        source,
        listener,
        alpn,
        sni: state.server_name().map(str::to_owned),
        trace,
        respond,
    });
    match transport {
        Transport::Dot => {
            while let Some(packet) = read_frame(&mut tls).await? {
                write_frame(&mut tls, &session.reply(&packet)?).await?;
            }
            Ok(())
        }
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
                let (request, mut send) = request.map_err(io::Error::other)?;
                require(request.method() == Method::POST && request.uri().path() == PATH
                    && request.uri().host() == Some(HOST)
                    && request.headers().get(header::CONTENT_TYPE).is_some_and(|value| value == DNS_MIME),
                    "unexpected HTTP/2 DNS request")?;
                let session = Arc::clone(&session);
                replies.spawn(async move {
                    let reply = session.reply(&read_body(request.into_body()).await?)?;
                    let response = Response::builder().header(header::CONTENT_TYPE, DNS_MIME)
                        .body(()).map_err(io::Error::other)?;
                    let mut stream = send.send_response(response, false).map_err(io::Error::other)?;
                    stream.send_data(Bytes::from(reply), true).map_err(io::Error::other)
                });
            }
            reply = replies.join_next(), if !replies.is_empty() => {
                reply.expect("nonempty HTTP/2 tasks").map_err(io::Error::other)??;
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
                && !query
                    .edns
                    .as_ref()
                    .is_some_and(|edns| edns.options().get(EdnsCode::Subnet).is_some()),
            "encrypted peer received wrong flags or public ECS",
        )?;
        self.trace.lock().unwrap().queries.push(Observation {
            source: self.source.ip(),
            listener: self.listener,
            transport: self.transport,
            alpn: self.alpn.clone(),
            sni: self.sni.clone(),
            question: question.name().to_ascii(),
            connection: self.source,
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
    if stream.read(&mut prefix[..1]).await? == 0 {
        return Ok(None);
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
