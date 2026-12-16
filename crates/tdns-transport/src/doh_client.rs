use std::io;
use std::net::SocketAddr;

use bytes::Bytes;
use http::{Method, Request, Uri, header};
use tokio::task::JoinSet;
use tokio::time::{Instant, timeout_at};

use crate::{OutboundSources, TlsTrust};

const DNS_MEDIA_TYPE: &str = "application/dns-message";
const MAX_DNS_MESSAGE: usize = u16::MAX as usize;

/// Send one DNS wire message over an authenticated HTTP/2 POST exchange.
/// Connection setup, headers and the full response share one deadline.
pub async fn exchange_doh2(
    trust: &TlsTrust,
    sources: OutboundSources,
    peer: SocketAddr,
    name: &str,
    uri: &Uri,
    query: &[u8],
    deadline: Instant,
) -> io::Result<Vec<u8>> {
    if query.is_empty() || query.len() > MAX_DNS_MESSAGE {
        return Err(invalid("invalid DoH DNS message length"));
    }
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
    let stream = trust.connect_doh2(sources, peer, name, deadline).await?;
    let (mut sender, connection) = timeout_at(deadline, h2::client::handshake(stream))
        .await?
        .map_err(io::Error::other)?;
    let mut driver = JoinSet::new();
    driver.spawn(connection);
    let result = async {
        sender = timeout_at(deadline, sender.ready())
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
        let response = timeout_at(deadline, response)
            .await?
            .map_err(io::Error::other)?;
        if !response.status().is_success()
            || !response
                .headers()
                .get(header::CONTENT_TYPE)
                .is_some_and(|value| {
                    value
                        .to_str()
                        .is_ok_and(|value| value.eq_ignore_ascii_case(DNS_MEDIA_TYPE))
                })
            || response
                .headers()
                .get(header::CONTENT_ENCODING)
                .is_some_and(|value| {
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
        let mut response_body = response.into_body();
        let mut wire = Vec::new();
        while let Some(chunk) = timeout_at(deadline, response_body.data()).await? {
            let chunk = chunk.map_err(io::Error::other)?;
            if chunk.len() > MAX_DNS_MESSAGE - wire.len() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "DoH DNS response exceeds 65535 bytes",
                ));
            }
            wire.extend_from_slice(&chunk);
        }
        if wire.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "empty DoH DNS response",
            ));
        }
        Ok(wire)
    }
    .await;
    driver.abort_all();
    result
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}
