//! Optional send confirmation for the exclusive DoH connection driver.
//!
//! HTTP libraries can queue a whole POST before the peer opens its flow-control
//! window. Observe only bytes accepted by the TLS writer and publish a completed
//! request on a successful flush. No body bytes or header values are retained.

use std::io::{self, IoSlice};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::task::{Context, Poll, ready};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::time::error::Elapsed;

#[derive(Clone, Default)]
pub(super) struct Receipt(Option<Arc<AtomicU32>>);

impl Receipt {
    pub(super) fn timeout(&self, stream: u32, elapsed: Elapsed) -> io::Error {
        if self
            .0
            .as_ref()
            .is_some_and(|id| id.load(Ordering::Relaxed) == stream)
        {
            crate::confirmed_send_timeout()
        } else {
            elapsed.into()
        }
    }
}

enum Boundary {
    // Hyper writes one fixed Content-Length POST on this connection.
    Http1 {
        matched: usize,
        remaining: usize,
    },
    // The h2 client writes the 24-byte connection preface followed by frames.
    // Only the final DATA frame for this POST has END_STREAM set.
    Http2 {
        header: [u8; 9],
        filled: usize,
        remaining: usize,
    },
}

struct Tracker {
    boundary: Boundary,
    pending: u32,
    flushed: Arc<AtomicU32>,
}

impl Tracker {
    fn written(&mut self, mut bytes: &[u8]) {
        match &mut self.boundary {
            Boundary::Http1 { matched, remaining } => {
                const END: &[u8] = b"\r\n\r\n";
                while *matched < END.len() {
                    let Some((&byte, rest)) = bytes.split_first() else {
                        return;
                    };
                    bytes = rest;
                    if byte == END[*matched] {
                        *matched += 1;
                    } else {
                        *matched = usize::from(byte == END[0]);
                    }
                }
                *remaining = remaining.saturating_sub(bytes.len());
                if *remaining == 0 {
                    self.pending = 1;
                }
            }
            Boundary::Http2 {
                header,
                filled,
                remaining,
            } => {
                while !bytes.is_empty() {
                    if *remaining != 0 {
                        let n = bytes.len().min(*remaining);
                        *remaining -= n;
                        bytes = &bytes[n..];
                        if *remaining != 0 {
                            return;
                        }
                    } else {
                        let n = bytes.len().min(header.len() - *filled);
                        header[*filled..*filled + n].copy_from_slice(&bytes[..n]);
                        *filled += n;
                        bytes = &bytes[n..];
                        if *filled != header.len() {
                            return;
                        }
                        *filled = 0;
                        *remaining =
                            u32::from_be_bytes([0, header[0], header[1], header[2]]) as usize;
                        if *remaining != 0 {
                            continue;
                        }
                    }
                    if header[3] == 0 && header[4] & 1 != 0 {
                        self.pending =
                            u32::from_be_bytes([header[5], header[6], header[7], header[8]])
                                & 0x7fff_ffff;
                    }
                }
            }
        }
    }

    fn flush(&mut self) {
        if self.pending != 0 {
            self.flushed.store(self.pending, Ordering::Relaxed);
            self.pending = 0;
        }
    }
}

pub(super) struct PostStream<S> {
    inner: S,
    tracker: Option<Tracker>,
}

impl<S> PostStream<S> {
    pub(super) fn http1(inner: S, track: bool, length: usize) -> (Self, Receipt) {
        Self::new(
            inner,
            track,
            Boundary::Http1 {
                matched: 0,
                remaining: length,
            },
        )
    }

    pub(super) fn http2(inner: S, track: bool) -> (Self, Receipt) {
        Self::new(
            inner,
            track,
            Boundary::Http2 {
                header: [0; 9],
                filled: 0,
                remaining: 24,
            },
        )
    }

    fn new(inner: S, track: bool, boundary: Boundary) -> (Self, Receipt) {
        let flushed = track.then(Arc::default);
        let tracker = flushed.clone().map(|flushed| Tracker {
            boundary,
            pending: 0,
            flushed,
        });
        (Self { inner, tracker }, Receipt(flushed))
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for PostStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for PostStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        let n = ready!(Pin::new(&mut self.inner).poll_write(cx, bytes))?;
        if let Some(tracker) = &mut self.tracker {
            tracker.written(&bytes[..n]);
        }
        Poll::Ready(Ok(n))
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let n = ready!(Pin::new(&mut self.inner).poll_write_vectored(cx, bufs))?;
        if let Some(tracker) = &mut self.tracker {
            let mut left = n;
            for buf in bufs {
                if left == 0 {
                    break;
                }
                let used = left.min(buf.len());
                tracker.written(&buf[..used]);
                left -= used;
            }
        }
        Poll::Ready(Ok(n))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(Pin::new(&mut self.inner).poll_flush(cx))?;
        if let Some(tracker) = &mut self.tracker {
            tracker.flush();
        }
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncWriteExt;

    #[tokio::test]
    async fn fragmented_h2_frames_publish_only_the_flushed_end_stream() {
        let (mut writer, receipt) = PostStream::http2(tokio::io::sink(), true);
        let last = || receipt.0.as_ref().unwrap().load(Ordering::Relaxed);
        let frames: &[u8] = &[
            0, 0, 0, 4, 1, 0, 0, 0, 0, // SETTINGS ack
            0, 0, 2, 0, 1, 0, 0, 0, 1, 4, 5, // complete stream 1
        ];
        for &byte in [0; 24].iter().chain(frames) {
            writer.write_all(&[byte]).await.unwrap();
            assert_eq!(last(), 0);
        }
        writer.flush().await.unwrap();
        assert_eq!(last(), 1);
        // A non-final DATA payload resembling a frame header is opaque.
        let next = [
            0, 0, 9, 0, 0, 0, 0, 0, 3, 0, 0, 0, 0, 1, 0, 0, 0, 3, 0, 0, 2, 0, 1, 0, 0, 0, 3, 6,
        ];
        for byte in next {
            writer.write_all(&[byte]).await.unwrap();
            writer.flush().await.unwrap();
            assert_eq!(last(), 1);
        }
        writer.write_all(&[7]).await.unwrap();
        assert_eq!(last(), 1);
        writer.flush().await.unwrap();
        assert_eq!(last(), 3);
    }

    #[tokio::test]
    async fn partial_vectored_post_and_failed_flush_cannot_confirm_a_send() {
        use tokio::io::{AsyncReadExt, duplex};
        let (local, mut peer) = duplex(5);
        let (mut writer, receipt) = PostStream::http1(local, true, 3);
        let last = || receipt.0.as_ref().unwrap().load(Ordering::Relaxed);
        assert!(writer.is_write_vectored());
        let n = writer
            .write_vectored(&[IoSlice::new(b"\r\n\r"), IoSlice::new(b"\nabc")])
            .await
            .unwrap();
        assert_eq!(n, 5);
        writer.flush().await.unwrap();
        assert_eq!(last(), 0);
        let mut bytes = [0; 5];
        peer.read_exact(&mut bytes).await.unwrap();
        assert_eq!(&bytes, b"\r\n\r\na");
        writer.write_all(b"bc").await.unwrap();
        assert_eq!(last(), 0);
        writer.flush().await.unwrap();
        assert_eq!(last(), 1);

        let (mut writer, receipt) = PostStream::http1(FailedFlush, true, 1);
        writer.write_all(b"\r\n\r\nx").await.unwrap();
        assert!(writer.flush().await.is_err());
        assert_eq!(receipt.0.unwrap().load(Ordering::Relaxed), 0);
        let (mut writer, disabled) = PostStream::http1(tokio::io::sink(), false, 1);
        writer.write_all(b"\r\n\r\nx").await.unwrap();
        writer.flush().await.unwrap();
        assert!(disabled.0.is_none() && writer.tracker.is_none());
    }

    struct FailedFlush;
    impl AsyncWrite for FailedFlush {
        fn poll_write(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            Poll::Ready(Ok(buf.len()))
        }
        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()))
        }
        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }
}
