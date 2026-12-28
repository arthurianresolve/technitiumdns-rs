use std::future::{Future, poll_fn};
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use bytes::Bytes;
use h2::RecvStream;
use h2::server::{Builder, SendResponse};
use http::{Method, Request, Response, StatusCode, Uri, header};
use tokio::net::TcpListener;
use tokio::task::JoinSet;
use tokio::time::{Instant, timeout, timeout_at};
use tokio_rustls::{TlsAcceptor, server::TlsStream};

use crate::counters::{TransportEvent as Event, record};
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
    let admission = crate::ClientAdmission::for_ingress(limits)?;
    serve_doh2_with_admission(listener, identity, limits, admission, handler, shutdown).await
}

pub async fn serve_doh2_with_admission<F, Reply>(
    listener: TcpListener,
    identity: &TlsIdentity,
    limits: IngressLimits,
    admission: crate::ClientAdmission,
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
        IngressLimits {
            slots_per_peer: limits.slots,
            ..limits
        },
        Transport::Doh2,
        move |stream, peer, listener| {
            let connection = match admission.connection(peer) {
                Ok(connection) => connection,
                Err(rejection) => {
                    record(Transport::Doh2, rejection.event());
                    return None;
                }
            };
            let acceptor = acceptor.clone();
            let handler = Arc::clone(&handler);
            Some(async move {
                let stream = match timeout(limits.frame_timeout, acceptor.accept(stream)).await {
                    Ok(Ok(stream)) if stream.get_ref().1.alpn_protocol() == Some(b"h2") => stream,
                    Ok(_) => {
                        record(Transport::Doh2, Event::HandshakeFailure);
                        return;
                    }
                    Err(_) => {
                        record(Transport::Doh2, Event::FrameTimeout);
                        return;
                    }
                };
                if serve_h2(stream, peer, listener, limits, connection.scope(), handler)
                    .await
                    .is_err()
                {
                    record(Transport::Doh2, Event::ReceiveFailure);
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
    client: crate::ClientScope,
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
        .await
        .inspect_err(|_| record(Transport::Doh2, Event::FrameTimeout))?
        .map_err(io::Error::other)?;
    let mut streams = JoinSet::new();
    loop {
        tokio::select! {
            biased;
            Some(done) = streams.join_next(), if !streams.is_empty() => done.inspect_err(|_| record(Transport::Doh2, Event::TaskFailure)).map_err(io::Error::other)?,
            _ = tokio::time::sleep(limits.frame_timeout), if streams.is_empty() => break,
            incoming = connection.accept() => {
                let Some(stream) = incoming else { break };
                let (request, mut respond) = stream.map_err(io::Error::other)?;
                record(Transport::Doh2, Event::Received);
                if streams.len() >= MAX_STREAMS as usize {
                    record(Transport::Doh2, Event::StreamLimit);
                    respond.send_reset(h2::Reason::REFUSED_STREAM);
                    continue;
                }
                let permit = match client.request() {
                    Ok(permit) => permit,
                    Err(rejection) => {
                        record(Transport::Doh2,rejection.event());
                        respond.send_reset(h2::Reason::REFUSED_STREAM);
                        continue;
                    }
                };
                let handler = Arc::clone(&handler);
                streams.spawn(permit.run(handle_h2(request, respond, peer, listener, limits, handler)));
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
    ListenerName::from_authority(uri.authority()?)
}

impl ListenerName {
    /// Use the request authority's port for policy selection. HTTPS defaults to 443
    /// even when the local listener is bound to another port.
    pub fn from_authority(authority: &http::uri::Authority) -> Option<Self> {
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

/// Checks that a DNS wire message fits the transport's configured size bounds.
///
/// A message is accepted when `DNS_HEADER <= size <= maximum`. Short messages
/// return `BAD_REQUEST`; oversized messages return `PAYLOAD_TOO_LARGE`.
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

// A response frame can use only the remaining request budget.
fn write_deadline(now: Instant, deadline: Instant, frame: Duration) -> Result<Instant, StatusCode> {
    if now >= deadline {
        return Err(StatusCode::GATEWAY_TIMEOUT);
    }
    Ok(now
        .checked_add(frame)
        .map_or(deadline, |end| deadline.min(end)))
}

pub(crate) async fn dns_reply<F, Reply>(
    payload: Vec<u8>,
    peer: SocketAddr,
    listener: SocketAddr,
    listener_name: Option<ListenerName>,
    transport: Transport,
    limits: IngressLimits,
    handler: &F,
) -> Result<(Vec<u8>, Instant), StatusCode>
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
    record(transport, Event::Dispatched);
    match timeout_at(deadline, handler(request)).await {
        Ok(Some(bytes)) if (DNS_HEADER..=usize::from(u16::MAX)).contains(&bytes.len()) => {
            let until = write_deadline(Instant::now(), deadline, limits.frame_timeout)
                .inspect_err(|_| {
                    record(transport, Event::RequestTimeout);
                })?;
            Ok((bytes, until))
        }
        Ok(Some(_)) => {
            record(transport, Event::InvalidReply);
            Err(StatusCode::SERVICE_UNAVAILABLE)
        }
        Ok(None) => {
            record(transport, Event::NoReply);
            Err(StatusCode::SERVICE_UNAVAILABLE)
        }
        Err(_) => {
            record(transport, Event::RequestTimeout);
            Err(StatusCode::GATEWAY_TIMEOUT)
        }
    }
}

async fn write_h2(stream: &mut h2::SendStream<Bytes>, mut bytes: Bytes) -> io::Result<()> {
    // send_data can queue a whole response without any flow control credit.
    // Reserve once and submit only the capacity granted on each wakeup.
    stream.reserve_capacity(bytes.len());
    while !bytes.is_empty() {
        let credit = poll_fn(|cx| stream.poll_capacity(cx))
            .await
            .ok_or(io::ErrorKind::BrokenPipe)?
            .map_err(io::Error::other)?;
        let chunk = bytes.split_to(credit.min(bytes.len()));
        stream
            .send_data(chunk, bytes.is_empty())
            .map_err(io::Error::other)?;
    }
    Ok(())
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
            _ = poll_fn(|cx| respond.poll_reset(cx)) => { record(Transport::Doh2, Event::Cancelled); return; }
            reply = dns_reply(payload, peer, listener, name, Transport::Doh2, limits, &*handler) => reply,
        },
        Ok(Err(status)) => {
            record(Transport::Doh2, Event::HttpRejected);
            Err(status)
        }
        Err(_) => {
            record(Transport::Doh2, Event::FrameTimeout);
            Err(StatusCode::REQUEST_TIMEOUT)
        }
    };
    match response {
        Ok((bytes, deadline)) => {
            let mut stream =
                match respond.send_response(dns_response(StatusCode::OK, bytes.len()), false) {
                    Ok(stream) => stream,
                    Err(_) => {
                        record(Transport::Doh2, Event::SendFailure);
                        return;
                    }
                };
            match timeout_at(deadline, write_h2(&mut stream, Bytes::from(bytes))).await {
                Ok(Ok(())) => record(Transport::Doh2, Event::Replied),
                Ok(Err(_)) => record(Transport::Doh2, Event::SendFailure),
                Err(_) => {
                    record(Transport::Doh2, Event::WriteTimeout);
                    stream.send_reset(h2::Reason::CANCEL);
                }
            }
        }
        Err(status) => {
            if respond
                .send_response(dns_response(status, 0), true)
                .is_err()
            {
                record(Transport::Doh2, Event::SendFailure);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn doh_frame_budget_cannot_extend_a_request_deadline() {
        let start = Instant::now();
        let frame = Duration::from_secs(2);
        let deadline = start + Duration::from_secs(3);
        assert_eq!(write_deadline(start, deadline, frame), Ok(start + frame));
        assert_eq!(write_deadline(start + frame, deadline, frame), Ok(deadline));
        assert_eq!(
            write_deadline(deadline, deadline, frame),
            Err(StatusCode::GATEWAY_TIMEOUT)
        );
    }

    // S03-EARLY-002. Limit the client stream to one quarter of a reply.
    // The second request only progresses when the client returns credit.
    #[tokio::test]
    async fn h2_stalled_response_expires_and_another_stream_can_finish() {
        let limits = IngressLimits {
            frame_timeout: Duration::from_secs(5),
            request_timeout: Duration::from_millis(200),
            ..IngressLimits::default()
        };
        let addr = ([127, 0, 0, 1], 443).into();
        let reply = Arc::new(|_: ClientRequest| std::future::ready(Some(vec![0x42; 4096])));
        let (client, server) = tokio::io::duplex(16 * 1024);
        let mut tasks = JoinSet::new();
        tasks.spawn(async move {
            let mut connection = h2::server::handshake(server).await.unwrap();
            let mut streams = JoinSet::new();
            while let Some(incoming) = connection.accept().await {
                let (request, respond) = incoming.unwrap();
                streams.spawn(handle_h2(
                    request,
                    respond,
                    addr,
                    addr,
                    limits,
                    Arc::clone(&reply),
                ));
            }
        });
        let (mut client, connection) = h2::client::Builder::new()
            .initial_window_size(1024)
            .handshake::<_, Bytes>(client)
            .await
            .unwrap();
        tasks.spawn(async move { connection.await.unwrap() });
        timeout(Duration::from_secs(2), async {
            for stalled in [true, false] {
                client = client.ready().await.unwrap();
                let request = Request::get("https://localhost/dns-query?dns=AAAAAAAAAAAAAAAA")
                    .body(())
                    .unwrap();
                let sent = Instant::now();
                let (response, _) = client.send_request(request, true).unwrap();
                let response = response.await.unwrap();
                assert_eq!(response.status(), StatusCode::OK);
                let mut body = response.into_body();
                let first = body.data().await.unwrap().unwrap();
                assert_eq!(first.len(), 1024);
                if stalled {
                    let reset = body.data().await.unwrap().unwrap_err();
                    assert_eq!(reset.reason(), Some(h2::Reason::CANCEL));
                    assert!(sent.elapsed() >= limits.request_timeout);
                    continue;
                }
                let mut bytes = first.to_vec();
                body.flow_control().release_capacity(first.len()).unwrap();
                while let Some(chunk) = body.data().await {
                    let chunk = chunk.unwrap();
                    bytes.extend_from_slice(&chunk);
                    body.flow_control().release_capacity(chunk.len()).unwrap();
                }
                assert_eq!(bytes, vec![0x42; 4096]);
            }
        })
        .await
        .expect("stalled stream outlived its request budget");
    }
}
