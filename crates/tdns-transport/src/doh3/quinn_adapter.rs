use std::future::Future;
use std::pin::{Pin, pin};
use std::sync::Arc;
use std::task::{Context, Poll, ready};

use bytes::{Buf, Bytes};
use h3::error::Code;
use h3::quic::{
    self, ConnectionErrorIncoming, OpenStreams, StreamErrorIncoming, StreamId, WriteBuf,
};
use quinn::{ConnectionError, ReadError, VarInt, WriteError};

type AcceptRequest = Pin<
    Box<
        dyn Future<Output = Result<(quinn::SendStream, quinn::RecvStream), ConnectionError>> + Send,
    >,
>;

/// Keep h3-quinn's control stream handling and expose Quinn's STOP_SENDING
/// notification on each incoming request stream.
pub(super) struct Connection {
    quinn: quinn::Connection,
    control: h3_quinn::Connection,
    accepting: Option<AcceptRequest>,
}

impl Connection {
    pub(super) fn new(quinn: quinn::Connection) -> Self {
        Self {
            control: h3_quinn::Connection::new(quinn.clone()),
            quinn,
            accepting: None,
        }
    }
}

impl OpenStreams<Bytes> for Connection {
    type BidiStream = RequestStream;
    type SendStream = h3_quinn::SendStream<Bytes>;

    fn poll_open_bidi(
        &mut self,
        _: &mut Context<'_>,
    ) -> Poll<Result<RequestStream, StreamErrorIncoming>> {
        // This server enables no HTTP/3 extension that opens server-initiated bidirectional streams.
        Poll::Ready(Err(internal_error(
            "unexpected server-initiated HTTP/3 request stream",
        )))
    }

    fn poll_open_send(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Self::SendStream, StreamErrorIncoming>> {
        self.control.poll_open_send(cx)
    }

    fn close(&mut self, code: Code, reason: &[u8]) {
        OpenStreams::<Bytes>::close(&mut self.control, code, reason);
    }
}

impl quic::Connection<Bytes> for Connection {
    type RecvStream = h3_quinn::RecvStream;
    type OpenStreams = Self;

    fn poll_accept_recv(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Self::RecvStream, ConnectionErrorIncoming>> {
        quic::Connection::<Bytes>::poll_accept_recv(&mut self.control, cx)
    }

    fn poll_accept_bidi(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<RequestStream, ConnectionErrorIncoming>> {
        let accepting = self.accepting.get_or_insert_with(|| {
            let quinn = self.quinn.clone();
            Box::pin(async move { quinn.accept_bi().await })
        });
        let result = ready!(accepting.as_mut().poll(cx));
        self.accepting = None;
        let (send, receive) = result.map_err(connection_error)?;
        let id = StreamId::try_from(u64::from(send.id())).map_err(|_| {
            ConnectionErrorIncoming::InternalError("invalid HTTP/3 stream ID".into())
        })?;
        Poll::Ready(Ok(RequestStream {
            send,
            receive,
            id,
            pending: None,
        }))
    }

    fn opener(&self) -> Self {
        Self::new(self.quinn.clone())
    }
}

pub(super) struct RequestStream {
    send: quinn::SendStream,
    receive: quinn::RecvStream,
    id: StreamId,
    pending: Option<WriteBuf<Bytes>>,
}

impl RequestStream {
    pub(super) fn reject(&mut self, code: Code) {
        let code = VarInt::from_u64(code.value()).unwrap_or(VarInt::MAX);
        let _ = self.send.reset(code);
        let _ = self.receive.stop(code);
    }

    pub(super) fn stopped(&self) -> impl Future<Output = ()> + Send + use<> {
        let stopped = self.send.stopped();
        async move {
            let _ = stopped.await;
        }
    }
}

impl quic::RecvStream for RequestStream {
    type Buf = Bytes;

    fn poll_data(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Option<Bytes>, StreamErrorIncoming>> {
        // Quinn registers the read waker on the stream. A pending read_chunk can
        // be dropped and recreated when woken without consuming any bytes.
        let chunk =
            ready!(pin!(self.receive.read_chunk(usize::MAX, true)).poll(cx)).map_err(|error| {
                match error {
                    ReadError::Reset(code) => stream_terminated(code),
                    ReadError::ConnectionLost(error) => stream_connection_error(error),
                    error => StreamErrorIncoming::Unknown(Box::new(error)),
                }
            })?;
        Poll::Ready(Ok(chunk.map(|chunk| chunk.bytes)))
    }

    fn stop_sending(&mut self, error_code: u64) {
        let _ = self
            .receive
            .stop(VarInt::from_u64(error_code).unwrap_or(VarInt::MAX));
    }

    fn recv_id(&self) -> StreamId {
        self.id
    }
}

impl quic::SendStream<Bytes> for RequestStream {
    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), StreamErrorIncoming>> {
        if let Some(frame) = &mut self.pending {
            while frame.has_remaining() {
                let sent = ready!(Pin::new(&mut self.send).poll_write(cx, frame.chunk())).map_err(
                    |error| match error {
                        WriteError::Stopped(code) => stream_terminated(code),
                        WriteError::ConnectionLost(error) => stream_connection_error(error),
                        error => StreamErrorIncoming::Unknown(Box::new(error)),
                    },
                )?;
                if sent == 0 {
                    return Poll::Ready(Err(internal_error(
                        "HTTP/3 request stream made no write progress",
                    )));
                }
                frame.advance(sent);
            }
        }
        self.pending = None;
        Poll::Ready(Ok(()))
    }

    fn send_data<T: Into<WriteBuf<Bytes>>>(&mut self, data: T) -> Result<(), StreamErrorIncoming> {
        if self.pending.is_some() {
            return Err(internal_error("an HTTP/3 frame is already pending"));
        }
        self.pending = Some(data.into());
        Ok(())
    }

    fn poll_finish(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), StreamErrorIncoming>> {
        ready!(self.poll_ready(cx))?;
        Poll::Ready(
            self.send
                .finish()
                .map_err(|error| StreamErrorIncoming::Unknown(Box::new(error))),
        )
    }

    fn reset(&mut self, code: u64) {
        self.pending = None;
        let _ = self
            .send
            .reset(VarInt::from_u64(code).unwrap_or(VarInt::MAX));
    }

    fn send_id(&self) -> StreamId {
        self.id
    }
}

fn connection_error(error: ConnectionError) -> ConnectionErrorIncoming {
    match error {
        ConnectionError::ApplicationClosed(close) => ConnectionErrorIncoming::ApplicationClose {
            error_code: close.error_code.into_inner(),
        },
        ConnectionError::ConnectionClosed(close) => ConnectionErrorIncoming::ConnectionClosed {
            error_code: close.error_code.into(),
        },
        ConnectionError::TimedOut => ConnectionErrorIncoming::Timeout,
        error => ConnectionErrorIncoming::Undefined(Arc::new(error)),
    }
}

fn stream_connection_error(error: ConnectionError) -> StreamErrorIncoming {
    StreamErrorIncoming::ConnectionErrorIncoming {
        connection_error: connection_error(error),
    }
}

fn stream_terminated(code: VarInt) -> StreamErrorIncoming {
    StreamErrorIncoming::StreamTerminated {
        error_code: code.into_inner(),
    }
}

fn internal_error(message: &str) -> StreamErrorIncoming {
    StreamErrorIncoming::ConnectionErrorIncoming {
        connection_error: ConnectionErrorIncoming::InternalError(message.into()),
    }
}
