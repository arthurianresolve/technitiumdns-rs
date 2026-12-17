mod quinn_adapter;

use std::future::{Future, poll_fn};
use std::net::SocketAddr;
use std::sync::Arc;

use bytes::{Buf, Bytes};
use h3::{error::Code, frame::FrameStream, server::RequestResolver, stream::BufRecvStream};
use http::StatusCode;
use quinn::{Connection, VarInt};
use tokio::task::JoinSet;
use tokio::time::{timeout, timeout_at};

use crate::doh::{
    MAX_STREAMS, WireBody, dns_reply, dns_request, dns_response, listener_name, max_headers,
    validate_dns_size,
};
use crate::ingress::{ClientRequest, IngressLimits, Transport};

pub(crate) async fn serve_connection<F, Reply>(
    quic: Connection,
    peer: SocketAddr,
    listener: SocketAddr,
    limits: IngressLimits,
    handler: Arc<F>,
) where
    F: Fn(ClientRequest) -> Reply + Send + Sync + 'static,
    Reply: Future<Output = Option<Vec<u8>>> + Send + 'static,
{
    let mut builder = h3::server::builder();
    builder.max_field_section_size(u64::from(max_headers(limits)));
    let Ok(Ok(mut connection)) = timeout(
        limits.frame_timeout,
        builder.build::<_, Bytes>(quinn_adapter::Connection::new(quic.clone())),
    )
    .await
    else {
        return;
    };
    let mut streams = JoinSet::new();
    loop {
        tokio::select! {
            biased;
            _ = quic.closed() => break,
            Some(done) = streams.join_next(), if !streams.is_empty() => {
                if done.is_err() {
                    quic.close(VarInt::from_u32(Code::H3_INTERNAL_ERROR.value() as u32), b"stream handler failed");
                    break;
                }
            }
            // Quinn bounds open request streams. Completion can reopen short streams before
            // their dispatch tasks finish, so also bound the number of tasks on this connection.
            incoming = poll_fn(|cx| connection.poll_accept_request_stream(cx)), if streams.len() < MAX_STREAMS as usize => {
                let request = match incoming {
                    Ok(Some(request)) => request,
                    Ok(None) => {
                        let _ = timeout(limits.frame_timeout, connection.shutdown(0)).await;
                        break;
                    }
                    Err(_) => break,
                };
                let remote = quic.remote_address();
                if remote.ip() != peer.ip() {
                    quic.close(VarInt::from_u32(Code::H3_GENERAL_PROTOCOL_ERROR.value() as u32), b"peer address changed");
                    break;
                }
                let stopped = request.stopped();
                let resolver = connection.create_resolver(FrameStream::new(BufRecvStream::new(request)));
                let handler = Arc::clone(&handler);
                streams.spawn(async move {
                    tokio::select! {
                        biased;
                        _ = stopped => {}
                        _ = handle_request(resolver, remote, listener, limits, handler) => {}
                    }
                });
            }
        }
    }
    streams.shutdown().await;
}

async fn handle_request<F, Reply>(
    resolver: RequestResolver<quinn_adapter::Connection, Bytes>,
    peer: SocketAddr,
    listener: SocketAddr,
    limits: IngressLimits,
    handler: Arc<F>,
) where
    F: Fn(ClientRequest) -> Reply,
    Reply: Future<Output = Option<Vec<u8>>>,
{
    let Ok(Ok((request, mut stream))) =
        timeout(limits.frame_timeout, resolver.resolve_request()).await
    else {
        return;
    };
    let maximum = usize::from(limits.max_request_bytes);
    let name = listener_name(request.uri());
    let reading = async {
        let wire = dns_request(&request, maximum)?;
        let mut bytes = match &wire {
            WireBody::Uri(_) => Vec::new(),
            WireBody::Stream(declared) => Vec::with_capacity(declared.unwrap_or(0)),
        };
        while let Some(mut chunk) = stream
            .recv_data()
            .await
            .map_err(|_| StatusCode::BAD_REQUEST)?
        {
            if matches!(wire, WireBody::Uri(_)) && chunk.has_remaining() {
                return Err(StatusCode::BAD_REQUEST);
            }
            if chunk.remaining() > maximum - bytes.len() {
                return Err(StatusCode::PAYLOAD_TOO_LARGE);
            }
            bytes.extend_from_slice(&chunk.copy_to_bytes(chunk.remaining()));
        }
        stream
            .recv_trailers()
            .await
            .map_err(|_| StatusCode::BAD_REQUEST)?;
        match wire {
            WireBody::Uri(payload) => Ok(payload),
            WireBody::Stream(declared) => {
                if declared.is_some_and(|declared| declared != bytes.len()) {
                    return Err(StatusCode::BAD_REQUEST);
                }
                validate_dns_size(bytes.len(), maximum)?;
                Ok(bytes)
            }
        }
    };
    let response = match timeout(limits.frame_timeout, reading).await {
        Ok(Ok(payload)) => {
            dns_reply(
                payload,
                peer,
                listener,
                name,
                Transport::Doh3,
                limits,
                &*handler,
            )
            .await
        }
        Ok(Err(status)) => Err(status),
        Err(_) => Err(StatusCode::REQUEST_TIMEOUT),
    };
    let deadline = response.as_ref().ok().map(|(_, deadline)| *deadline);
    let writing = async {
        match response {
            Ok((bytes, _)) => {
                stream
                    .send_response(dns_response(StatusCode::OK, bytes.len()))
                    .await?;
                stream.send_data(Bytes::from(bytes)).await?;
            }
            Err(status) => {
                stream.send_response(dns_response(status, 0)).await?;
            }
        }
        stream.finish().await
    };
    let expired = match deadline {
        Some(deadline) => timeout_at(deadline, writing).await.is_err(),
        // HTTP errors carry no DNS reply and can precede dispatch.
        None => timeout(limits.frame_timeout, writing).await.is_err(),
    };
    if expired {
        stream.stop_stream(Code::H3_REQUEST_CANCELLED);
    }
}
