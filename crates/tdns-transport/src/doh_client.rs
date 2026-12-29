use std::io;
use std::net::SocketAddr;

use bytes::Bytes;
use http::{HeaderMap, Method, Request, StatusCode, Uri, header};
use http_body_util::{BodyExt as _, Full};
use hyper::client::conn::http1;
use hyper_util::rt::TokioIo;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;
use tokio::task::JoinSet;
use tokio::time::{Instant, timeout_at};
use tokio_rustls::client::TlsStream;

use crate::{OutboundSources, TlsTrust};

mod writes;
use writes::{PostStream, Receipt};
mod body_error;
use body_error::BodyError;
pub use body_error::is_doh_body_error;

const DNS_MEDIA_TYPE: &str = "application/dns-message";
const MAX_DNS_MESSAGE: usize = u16::MAX as usize;

/// Send one DNS wire message over an authenticated HTTPS POST exchange.
/// HTTP/2 is preferred; HTTP/1.1 is used only when TLS negotiates it.
/// Connection setup, headers and the full response share one deadline.
pub async fn exchange_doh(
    trust: &TlsTrust,
    sources: OutboundSources,
    peer: SocketAddr,
    name: &str,
    uri: &Uri,
    query: &[u8],
    deadline: Instant,
) -> io::Result<(Vec<u8>, u64)> {
    check_query(query)?;
    check_endpoint(peer, name, uri)?;
    let stream = trust.connect_doh(sources, peer, name, deadline).await?;
    if stream.get_ref().1.alpn_protocol() == Some(b"h2") {
        H2Connection::new(stream, deadline)
            .await?
            .exchange(uri, query, deadline)
            .await
    } else {
        exchange_h1(stream, uri, query, deadline).await
    }
}

pub(super) fn check_query(query: &[u8]) -> io::Result<()> {
    if query.is_empty() || query.len() > MAX_DNS_MESSAGE {
        return Err(invalid("invalid DoH DNS message length"));
    }
    Ok(())
}

pub(super) fn check_endpoint(peer: SocketAddr, name: &str, uri: &Uri) -> io::Result<()> {
    if uri.scheme_str() != Some("https")
        || !uri.authority().is_some_and(|authority| {
            !authority.as_str().contains('@')
                && authority
                    .host()
                    .trim_matches(['[', ']'])
                    .eq_ignore_ascii_case(name)
        })
        || uri.port_u16().unwrap_or(443) != peer.port()
        || uri.path().is_empty()
    {
        return Err(invalid("DoH URI differs from authenticated peer"));
    }
    Ok(())
}

pub(super) struct H2Connection {
    sender: h2::client::SendRequest<Bytes>,
    driver: JoinSet<Result<(), h2::Error>>,
    receipt: Receipt,
}

impl H2Connection {
    pub(super) async fn new(
        stream: impl AsyncRead + AsyncWrite + Unpin + Send + 'static,
        deadline: Instant,
    ) -> io::Result<Self> {
        Self::with_permit(stream, deadline, None, false).await
    }

    pub(super) async fn with_permit(
        stream: impl AsyncRead + AsyncWrite + Unpin + Send + 'static,
        deadline: Instant,
        permit: Option<crate::ConnectionPermit>,
        track: bool,
    ) -> io::Result<Self> {
        let (stream, receipt) = PostStream::http2(stream, track);
        let (sender, connection) = timeout_at(deadline, h2::client::handshake(stream))
            .await?
            .map_err(io::Error::other)?;
        let mut driver = JoinSet::new();
        match permit {
            Some(permit) => {
                driver.spawn(permit.hold_while(connection));
            }
            None => {
                driver.spawn(connection);
            }
        }
        Ok(Self {
            sender,
            driver,
            receipt,
        })
    }

    pub(super) async fn available(&mut self, deadline: Instant) -> io::Result<bool> {
        Ok(self.driver.try_join_next().is_none()
            && timeout_at(deadline, self.sender.clone().ready())
                .await?
                .is_ok())
    }

    pub(super) async fn exchange(
        &mut self,
        uri: &Uri,
        query: &[u8],
        deadline: Instant,
    ) -> io::Result<(Vec<u8>, u64)> {
        let mut sender = timeout_at(deadline, self.sender.clone().ready())
            .await?
            .map_err(io::Error::other)?;
        let request = Request::builder()
            .method(Method::POST)
            .uri(uri)
            .header(header::ACCEPT, DNS_MEDIA_TYPE)
            .header(header::CONTENT_TYPE, DNS_MEDIA_TYPE)
            .header(header::CONTENT_LENGTH, query.len())
            .body(())
            .map_err(io::Error::other)?;
        let (response, mut body) = sender
            .send_request(request, false)
            .map_err(io::Error::other)?;
        body.send_data(Bytes::copy_from_slice(query), true)
            .map_err(io::Error::other)?;
        let id = body.stream_id().as_u32();
        let response = timeout_at(deadline, response)
            .await
            .map_err(|elapsed| self.receipt.timeout(id, elapsed))?
            .map_err(io::Error::other)?;
        let age_seconds = validate_response(response.status(), response.headers())?;
        let mut response_body = response.into_body();
        let mut wire = Vec::new();
        while let Some(chunk) = timeout_at(deadline, response_body.data())
            .await
            .map_err(|elapsed| self.receipt.timeout(id, elapsed))?
        {
            let chunk = chunk.map_err(|error| io::Error::other(BodyError::H2(error)))?;
            append_wire(&mut wire, &chunk)?;
            response_body
                .flow_control()
                .release_capacity(chunk.len())
                .map_err(io::Error::other)?;
        }
        finish_wire(wire).map(|wire| (wire, age_seconds))
    }
}

pub(super) async fn exchange_h1(
    stream: TlsStream<TcpStream>,
    uri: &Uri,
    query: &[u8],
    deadline: Instant,
) -> io::Result<(Vec<u8>, u64)> {
    exchange_h1_with_permit(stream, uri, query, deadline, None, false).await
}

pub(super) async fn exchange_h1_with_permit(
    stream: TlsStream<TcpStream>,
    uri: &Uri,
    query: &[u8],
    deadline: Instant,
    permit: Option<crate::ConnectionPermit>,
    track: bool,
) -> io::Result<(Vec<u8>, u64)> {
    let (stream, receipt) = PostStream::http1(stream, track, query.len());
    let (mut sender, connection) = timeout_at(
        deadline,
        http1::handshake::<_, Full<Bytes>>(TokioIo::new(stream)),
    )
    .await?
    .map_err(io::Error::other)?;
    let mut driver = JoinSet::new();
    match permit {
        Some(permit) => {
            driver.spawn(permit.hold_while(connection));
        }
        None => {
            driver.spawn(connection);
        }
    }
    let result = async {
        let host = uri
            .authority()
            .ok_or_else(|| invalid("DoH URI has no authority"))?;
        let request = Request::builder()
            .method(Method::POST)
            .uri(uri.path_and_query().map_or("/", |path| path.as_str()))
            .header(header::HOST, host.as_str())
            .header(header::ACCEPT, DNS_MEDIA_TYPE)
            .header(header::CONTENT_TYPE, DNS_MEDIA_TYPE)
            .header(header::CONTENT_LENGTH, query.len())
            .body(Full::new(Bytes::copy_from_slice(query)))
            .map_err(io::Error::other)?;
        let response = timeout_at(deadline, sender.send_request(request))
            .await
            .map_err(|elapsed| receipt.timeout(1, elapsed))?
            .map_err(io::Error::other)?;
        let age_seconds = validate_response(response.status(), response.headers())?;
        let mut body = response.into_body();
        let mut wire = Vec::new();
        while let Some(frame) = timeout_at(deadline, body.frame())
            .await
            .map_err(|elapsed| receipt.timeout(1, elapsed))?
        {
            let frame = frame.map_err(|error| io::Error::other(BodyError::H1(error)))?;
            if let Ok(data) = frame.into_data() {
                append_wire(&mut wire, &data)?;
            }
        }
        finish_wire(wire).map(|wire| (wire, age_seconds))
    }
    .await;
    driver.abort_all();
    result
}

fn validate_response(status: StatusCode, headers: &HeaderMap) -> io::Result<u64> {
    if !status.is_success()
        || !headers.get(header::CONTENT_TYPE).is_some_and(|value| {
            value
                .to_str()
                .is_ok_and(|value| value.eq_ignore_ascii_case(DNS_MEDIA_TYPE))
        })
        || headers.get(header::CONTENT_ENCODING).is_some_and(|value| {
            value
                .to_str()
                .map_or(true, |value| !value.eq_ignore_ascii_case("identity"))
        })
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "DoH response status or media type differs",
        ));
    }
    if headers.get(header::CONTENT_LENGTH).is_some_and(|value| {
        value
            .to_str()
            .ok()
            .and_then(|value| value.parse::<usize>().ok())
            .is_none_or(|length| length == 0 || length > MAX_DNS_MESSAGE)
    }) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid DoH DNS response length",
        ));
    }
    let mut ages = headers.get_all(header::AGE).iter();
    let age_seconds = match ages.next() {
        None => 0,
        Some(value) => {
            let value = value.to_str().map_err(|_| invalid_response_age())?;
            if value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_digit()) {
                return Err(invalid_response_age());
            }
            value.parse::<u64>().map_err(|_| invalid_response_age())?
        }
    };
    if ages.next().is_some() {
        return Err(invalid_response_age());
    }
    Ok(age_seconds)
}

fn invalid_response_age() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "invalid DoH response Age header",
    )
}

fn append_wire(wire: &mut Vec<u8>, chunk: &[u8]) -> io::Result<()> {
    if chunk.len() > MAX_DNS_MESSAGE - wire.len() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "DoH DNS response exceeds 65535 bytes",
        ));
    }
    wire.extend_from_slice(chunk);
    Ok(())
}

fn finish_wire(wire: Vec<u8>) -> io::Result<Vec<u8>> {
    if wire.is_empty() {
        Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "empty DoH DNS response",
        ))
    } else {
        Ok(wire)
    }
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn response_age_requires_one_decimal_value() {
        let mut headers = HeaderMap::new();
        headers.insert(header::CONTENT_TYPE, DNS_MEDIA_TYPE.parse().unwrap());
        assert_eq!(validate_response(StatusCode::OK, &headers).unwrap(), 0);
        headers.insert(header::AGE, "00030".parse().unwrap());
        assert_eq!(validate_response(StatusCode::OK, &headers).unwrap(), 30);

        for value in ["-1", "+1", "1, 2", "bad", "18446744073709551616"] {
            headers.insert(header::AGE, value.parse().unwrap());
            assert_eq!(
                validate_response(StatusCode::OK, &headers)
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::InvalidData,
                "{value}"
            );
        }
        headers.insert(header::AGE, "30".parse().unwrap());
        headers.append(header::AGE, "40".parse().unwrap());
        assert_eq!(
            validate_response(StatusCode::OK, &headers)
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidData
        );
    }
}
