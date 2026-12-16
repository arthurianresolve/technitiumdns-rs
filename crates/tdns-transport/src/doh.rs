use std::future::{Future, poll_fn};
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use bytes::Bytes;
use h2::RecvStream;
use h2::server::{Builder, SendResponse};
use http::{Method, Request, Response, StatusCode, Uri, header};
use tokio::net::TcpListener;
use tokio::task::JoinSet;
use tokio::time::{timeout, timeout_at};
use tokio_rustls::{TlsAcceptor, server::TlsStream};

use crate::ingress::{
    ClientRequest, DNS_HEADER, Ingress, IngressLimits, ListenerName, Transport, serve_connections,
};
use crate::tls::TlsIdentity;

pub(crate) const MAX_STREAMS: u32 = 16;
const DNS_MEDIA_TYPE: &str = "application/dns-message";

/// Serve RFC 8484 wire-format DoH over TLS with the h2 ALPN.
pub async fn serve_doh2<F, Reply>(
    listener: TcpListener,
    identity: &TlsIdentity,
    limits: IngressLimits,
    handler: F,
    shutdown: impl Future<Output = ()>,
) -> io::Result<()>
where
    F: Fn(ClientRequest) -> Reply + Send + Sync + 'static,
    Reply: Future<Output = Option<Vec<u8>>> + Send + 'static,
{
    let acceptor = TlsAcceptor::from(Arc::new(identity.server_config(b"h2", false)?));
    let handler = Arc::new(handler);
    serve_connections(
        listener,
        limits,
        move |stream, peer, listener| {
            let acceptor = acceptor.clone();
            let handler = Arc::clone(&handler);
            Some(async move {
                if let Ok(Ok(stream)) = timeout(limits.frame_timeout, acceptor.accept(stream)).await
                    && stream.get_ref().1.alpn_protocol() == Some(b"h2")
                {
                    let _ = serve_h2(stream, peer, listener, limits, handler).await;
                }
            })
        },
        shutdown,
    )
    .await
}

pub(crate) async fn serve_h2<F, Reply>(
    stream: TlsStream<tokio::net::TcpStream>,
    peer: SocketAddr,
    listener: SocketAddr,
    limits: IngressLimits,
    handler: Arc<F>,
) -> io::Result<()>
where
    F: Fn(ClientRequest) -> Reply + Send + Sync + 'static,
    Reply: Future<Output = Option<Vec<u8>>> + Send + 'static,
{
    let mut builder = Builder::new();
    builder
        .max_concurrent_streams(MAX_STREAMS)
        .max_header_list_size(max_headers(limits))
        .max_send_buffer_size(usize::from(u16::MAX));
    let mut connection = timeout(limits.frame_timeout, builder.handshake::<_, Bytes>(stream))
        .await?
        .map_err(io::Error::other)?;
    let mut streams = JoinSet::new();
    loop {
        tokio::select! {
            biased;
            Some(done) = streams.join_next(), if !streams.is_empty() => done.map_err(io::Error::other)?,
            _ = tokio::time::sleep(limits.frame_timeout), if streams.is_empty() => break,
            incoming = connection.accept() => {
                let Some(stream) = incoming else { break };
                let (request, mut respond) = stream.map_err(io::Error::other)?;
                if streams.len() >= MAX_STREAMS as usize {
                    respond.send_reset(h2::Reason::REFUSED_STREAM);
                    continue;
                }
                let handler = Arc::clone(&handler);
                streams.spawn(handle_h2(request, respond, peer, listener, limits, handler));
            }
        }
    }
    streams.shutdown().await;
    Ok(())
}

pub(crate) fn max_headers(limits: IngressLimits) -> u32 {
    u32::from(limits.max_request_bytes).div_ceil(3) * 4 + 1024
}

pub(crate) fn listener_name(uri: &Uri) -> Option<ListenerName> {
    let authority = uri.authority()?;
    let host = authority.host();
    let suffix = authority.as_str().strip_prefix(host)?;
    let port = if suffix.is_empty() {
        443
    } else {
        suffix.strip_prefix(':')?.parse().ok()?
    };
    Some(ListenerName::Https {
        host: host.into(),
        port,
    })
}

pub(crate) enum WireBody {
    Uri(Vec<u8>),
    Stream(Option<usize>),
}

pub(crate) fn dns_request<B>(request: &Request<B>, maximum: usize) -> Result<WireBody, StatusCode> {
    if request.uri().path() != "/dns-query" {
        return Err(StatusCode::NOT_FOUND);
    }
    match *request.method() {
        Method::GET => {
            let query = request.uri().query().ok_or(StatusCode::BAD_REQUEST)?;
            let mut messages = query
                .split('&')
                .filter_map(|field| field.strip_prefix("dns="));
            let encoded = messages.next().ok_or(StatusCode::BAD_REQUEST)?;
            if messages.next().is_some() {
                return Err(StatusCode::BAD_REQUEST);
            }
            if encoded.len() > maximum.div_ceil(3) * 4 {
                return Err(StatusCode::PAYLOAD_TOO_LARGE);
            }
            let bytes = URL_SAFE_NO_PAD
                .decode(encoded)
                .map_err(|_| StatusCode::BAD_REQUEST)?;
            validate_dns_size(bytes.len(), maximum)?;
            Ok(WireBody::Uri(bytes))
        }
        Method::POST => {
            let content_type = request
                .headers()
                .get(header::CONTENT_TYPE)
                .and_then(|value| value.to_str().ok());
            if !content_type.is_some_and(|value| value.eq_ignore_ascii_case(DNS_MEDIA_TYPE)) {
                return Err(StatusCode::UNSUPPORTED_MEDIA_TYPE);
            }
            let length = request
                .headers()
                .get(header::CONTENT_LENGTH)
                .map(|value| {
                    value
                        .to_str()
                        .ok()
                        .and_then(|s| s.parse::<usize>().ok())
                        .ok_or(StatusCode::BAD_REQUEST)
                })
                .transpose()?;
            if let Some(length) = length {
                validate_dns_size(length, maximum)?;
            }
            Ok(WireBody::Stream(length))
        }
        _ => Err(StatusCode::METHOD_NOT_ALLOWED),
    }
}

pub(crate) fn validate_dns_size(size: usize, maximum: usize) -> Result<(), StatusCode> {
    if size < DNS_HEADER {
        return Err(StatusCode::BAD_REQUEST);
    }
    if size > maximum {
        return Err(StatusCode::PAYLOAD_TOO_LARGE);
    }
    Ok(())
}

async fn read_h2(mut request: Request<RecvStream>, maximum: usize) -> Result<Vec<u8>, StatusCode> {
    match dns_request(&request, maximum)? {
        WireBody::Uri(bytes) => {
            while let Some(chunk) = request.body_mut().data().await {
                if !chunk.map_err(|_| StatusCode::BAD_REQUEST)?.is_empty() {
                    return Err(StatusCode::BAD_REQUEST);
                }
            }
            Ok(bytes)
        }
        WireBody::Stream(declared) => {
            let body = request.body_mut();
            let mut bytes = Vec::with_capacity(declared.unwrap_or(0));
            while let Some(chunk) = body.data().await {
                let chunk = chunk.map_err(|_| StatusCode::BAD_REQUEST)?;
                if chunk.len() > maximum - bytes.len() {
                    return Err(StatusCode::PAYLOAD_TOO_LARGE);
                }
                bytes.extend_from_slice(&chunk);
                body.flow_control()
                    .release_capacity(chunk.len())
                    .map_err(|_| StatusCode::BAD_REQUEST)?;
            }
            if declared.is_some_and(|declared| declared != bytes.len()) {
                return Err(StatusCode::BAD_REQUEST);
            }
            validate_dns_size(bytes.len(), maximum)?;
            Ok(bytes)
        }
    }
}

pub(crate) fn dns_response(status: StatusCode, length: usize) -> Response<()> {
    let mut reply = Response::builder()
        .status(status)
        .header(header::CACHE_CONTROL, "no-store")
        .header(header::CONTENT_LENGTH, length);
    if status == StatusCode::OK {
        reply = reply.header(header::CONTENT_TYPE, DNS_MEDIA_TYPE);
    }
    if status == StatusCode::METHOD_NOT_ALLOWED {
        reply = reply.header(header::ALLOW, "GET, POST");
    }
    reply
        .body(())
        .expect("constant HTTP response headers and a numeric content length")
}

pub(crate) async fn dns_reply<F, Reply>(
    payload: Vec<u8>,
    peer: SocketAddr,
    listener: SocketAddr,
    listener_name: Option<ListenerName>,
    transport: Transport,
    limits: IngressLimits,
    handler: &F,
) -> Result<Vec<u8>, StatusCode>
where
    F: Fn(ClientRequest) -> Reply,
    Reply: Future<Output = Option<Vec<u8>>>,
{
    let deadline = limits
        .deadline()
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    let ingress = Ingress {
        peer,
        proxy_peer: None,
        listener,
        transport,
        deadline,
    };
    let mut request = ClientRequest::new(ingress, payload);
    request.listener_name = listener_name;
    match timeout_at(deadline, handler(request)).await {
        Ok(Some(bytes)) if (DNS_HEADER..=usize::from(u16::MAX)).contains(&bytes.len()) => Ok(bytes),
        Ok(_) => Err(StatusCode::SERVICE_UNAVAILABLE),
        Err(_) => Err(StatusCode::GATEWAY_TIMEOUT),
    }
}

async fn handle_h2<F, Reply>(
    request: Request<RecvStream>,
    mut respond: SendResponse<Bytes>,
    peer: SocketAddr,
    listener: SocketAddr,
    limits: IngressLimits,
    handler: Arc<F>,
) where
    F: Fn(ClientRequest) -> Reply,
    Reply: Future<Output = Option<Vec<u8>>>,
{
    let maximum = usize::from(limits.max_request_bytes);
    let name = listener_name(request.uri());
    let response = match timeout(limits.frame_timeout, read_h2(request, maximum)).await {
        Ok(Ok(payload)) => tokio::select! {
            biased;
            _ = poll_fn(|cx| respond.poll_reset(cx)) => return,
            reply = dns_reply(payload, peer, listener, name, Transport::Doh2, limits, &*handler) => reply,
        },
        Ok(Err(status)) => Err(status),
        Err(_) => Err(StatusCode::REQUEST_TIMEOUT),
    };
    match response {
        Ok(bytes) => {
            if let Ok(mut stream) =
                respond.send_response(dns_response(StatusCode::OK, bytes.len()), false)
            {
                let _ = stream.send_data(Bytes::from(bytes), true);
            }
        }
        Err(status) => {
            let _ = respond.send_response(dns_response(status, 0), true);
        }
    }
}
