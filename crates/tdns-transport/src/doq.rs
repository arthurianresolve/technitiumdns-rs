use std::future::Future;
use std::net::SocketAddr;
use std::sync::Arc;

use quinn::{Connection, ReadToEndError, RecvStream, SendStream, VarInt};
use tokio::task::JoinSet;
use tokio::time::{timeout, timeout_at};

use crate::counters::{TransportEvent as Event, record};
use crate::doh::MAX_STREAMS;
use crate::ingress::{
    ClientRequest, DNS_HEADER, Ingress, IngressLimits, ListenerName, Transport, write_frame,
};

const INTERNAL_ERROR: VarInt = VarInt::from_u32(1);
const PROTOCOL_ERROR: VarInt = VarInt::from_u32(2);
const REQUEST_CANCELLED: VarInt = VarInt::from_u32(3);
const EXCESSIVE_LOAD: VarInt = VarInt::from_u32(4);

pub(crate) async fn serve_connection<F, Reply>(
    connection: Connection,
    peer: SocketAddr,
    listener: SocketAddr,
    limits: IngressLimits,
    handler: Arc<F>,
    client: crate::ClientScope,
) where
    F: Fn(ClientRequest) -> Reply + Send + Sync + 'static,
    Reply: Future<Output = Option<Vec<u8>>> + Send + 'static,
{
    let name = connection
        .handshake_data()
        .and_then(|data| data.downcast::<quinn::crypto::rustls::HandshakeData>().ok())
        .and_then(|data| data.server_name)
        .map(|name| ListenerName::Tls(name.into()));
    let handler = Arc::new(move |mut request: ClientRequest| {
        request.listener_name = name.clone();
        handler(request)
    });
    let mut streams = JoinSet::new();
    loop {
        tokio::select! {
            biased;
            Some(done) = streams.join_next(), if !streams.is_empty() => {
                if done.is_err() {
                    record(Transport::Doq, Event::TaskFailure);
                    connection.close(INTERNAL_ERROR, b"stream handler failed");
                    break;
                }
            }
            incoming = connection.accept_bi() => {
                let Ok((mut send, mut receive)) = incoming else { break };
                record(Transport::Doq, Event::Received);
                let remote = connection.remote_address();
                if remote.ip() != peer.ip() {
                    record(Transport::Doq, Event::Malformed);
                    connection.close(PROTOCOL_ERROR, b"peer address changed");
                    break;
                }
                if streams.len() >= MAX_STREAMS as usize {
                    record(Transport::Doq, Event::StreamLimit);
                    let _ = send.reset(EXCESSIVE_LOAD);
                    let _ = receive.stop(EXCESSIVE_LOAD);
                    continue;
                }
                let permit = match client.request() {
                    Ok(permit) => permit,
                    Err(rejection) => {
                        record(Transport::Doq,rejection.event());
                        let _ = send.reset(EXCESSIVE_LOAD);
                        let _ = receive.stop(EXCESSIVE_LOAD);
                        continue;
                    }
                };
                let handler = Arc::clone(&handler);
                let connection = connection.clone();
                streams.spawn(permit.run(serve_query(send, receive, connection, remote, listener, limits, handler)));
            }
        }
    }
    streams.shutdown().await;
}

async fn serve_query<F, Reply>(
    mut send: SendStream,
    mut receive: RecvStream,
    connection: Connection,
    peer: SocketAddr,
    listener: SocketAddr,
    limits: IngressLimits,
    handler: Arc<F>,
) where
    F: Fn(ClientRequest) -> Reply,
    Reply: Future<Output = Option<Vec<u8>>>,
{
    // One query per stream. Wait for FIN before invoking the resolver.
    let bytes = match timeout(
        limits.frame_timeout,
        receive.read_to_end(usize::from(limits.max_request_bytes) + 2),
    )
    .await
    {
        Ok(Ok(bytes)) => bytes,
        Ok(Err(ReadToEndError::TooLong)) => {
            record(Transport::Doq, Event::Malformed);
            connection.close(EXCESSIVE_LOAD, b"query exceeds the stream limit");
            return;
        }
        result => {
            let event = if result.is_err() {
                Event::FrameTimeout
            } else {
                Event::Cancelled
            };
            record(Transport::Doq, event);
            let _ = send.reset(REQUEST_CANCELLED);
            let _ = receive.stop(REQUEST_CANCELLED);
            return;
        }
    };
    let Some((length, payload)) = bytes.split_first_chunk::<2>() else {
        record(Transport::Doq, Event::Malformed);
        connection.close(PROTOCOL_ERROR, b"missing DNS length");
        return;
    };
    if payload.len() != usize::from(u16::from_be_bytes(*length))
        || payload.len() < DNS_HEADER
        || payload[..2] != [0, 0]
    {
        record(Transport::Doq, Event::Malformed);
        connection.close(PROTOCOL_ERROR, b"invalid DNS frame");
        return;
    }

    let Ok(deadline) = limits.deadline() else {
        let _ = send.reset(INTERNAL_ERROR);
        return;
    };
    let ingress = Ingress {
        peer,
        proxy_peer: None,
        listener,
        transport: Transport::Doq,
        deadline,
    };
    let request = ClientRequest::new(ingress, payload.to_vec());
    record(Transport::Doq, Event::Dispatched);
    let reply = tokio::select! {
        biased;
        _ = send.stopped() => { record(Transport::Doq, Event::Cancelled); return; }
        reply = timeout_at(deadline, handler(request)) => reply,
    };
    let reply = match reply {
        Ok(Some(reply)) => reply,
        Ok(None) => {
            record(Transport::Doq, Event::NoReply);
            let _ = send.reset(INTERNAL_ERROR);
            return;
        }
        Err(_) => {
            record(Transport::Doq, Event::RequestTimeout);
            let _ = send.reset(INTERNAL_ERROR);
            return;
        }
    };
    if !reply.starts_with(&[0, 0]) || !(DNS_HEADER..=usize::from(u16::MAX)).contains(&reply.len()) {
        record(Transport::Doq, Event::InvalidReply);
        let _ = send.reset(INTERNAL_ERROR);
        return;
    }
    match timeout_at(deadline, write_frame(&mut send, &reply)).await {
        Ok(Ok(())) => {
            if send.finish().is_ok() {
                record(Transport::Doq, Event::Replied);
            } else {
                record(Transport::Doq, Event::SendFailure);
            }
        }
        Ok(Err(_)) => {
            record(Transport::Doq, Event::SendFailure);
            let _ = send.reset(INTERNAL_ERROR);
        }
        Err(_) => {
            record(Transport::Doq, Event::WriteTimeout);
            let _ = send.reset(INTERNAL_ERROR);
        }
    }
}
