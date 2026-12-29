//! A controlled HTTP/2 peer for reset, body-completion and trust-reload schedules.
use super::doh_peer::{WAIT, answer_wire};
use super::*;

use std::pin::Pin;
use std::sync::RwLock;
use std::sync::atomic::AtomicUsize;
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::{Notify, oneshot};
use tokio::task::JoinSet;
use tokio::time::timeout;
use tokio_rustls::TlsAcceptor;

pub(super) struct Identity {
    pub(super) ca: String,
    config: Arc<ServerConfig>,
}

impl Identity {
    pub(super) fn new() -> Self {
        let pair = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
        let ca = format!(
            "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
            base64::engine::general_purpose::STANDARD.encode(pair.cert.der()),
        );
        let mut config = ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![pair.cert.der().clone()],
            PrivateKeyDer::try_from(pair.signing_key.serialize_der()).unwrap(),
        )
        .unwrap();
        config.alpn_protocols = vec![b"h2".to_vec()];
        Self {
            ca,
            config: Arc::new(config),
        }
    }
}

#[derive(Default)]
struct Counts {
    accepted: AtomicUsize,
    authenticated: AtomicUsize,
    rejected: AtomicUsize,
    live: AtomicUsize,
}

struct Owner(Arc<Counts>);

impl Drop for Owner {
    fn drop(&mut self) {
        self.0.live.fetch_sub(1, Ordering::SeqCst);
    }
}

#[derive(Default)]
struct Progress {
    data: AtomicUsize,
    changed: Notify,
}

impl Progress {
    async fn until(&self, wanted: usize) {
        loop {
            let changed = self.changed.notified();
            tokio::pin!(changed);
            changed.as_mut().enable();
            if self.data.load(Ordering::SeqCst) >= wanted {
                return;
            }
            changed.await;
        }
    }
}

/// Count DATA payload bytes accepted by TLS, excluding all HTTP/2 framing and
/// control traffic. A subsequent PING cannot overtake bytes already written.
struct Frames {
    header: [u8; 9],
    used: usize,
    remaining: usize,
    data: bool,
    progress: Arc<Progress>,
}

impl Frames {
    fn observe(&mut self, mut bytes: &[u8]) {
        while !bytes.is_empty() {
            if self.used < self.header.len() {
                let count = bytes.len().min(self.header.len() - self.used);
                self.header[self.used..self.used + count].copy_from_slice(&bytes[..count]);
                self.used += count;
                bytes = &bytes[count..];
                if self.used < self.header.len() {
                    continue;
                }
                self.remaining = (usize::from(self.header[0]) << 16)
                    | (usize::from(self.header[1]) << 8)
                    | usize::from(self.header[2]);
                self.data = self.header[3] == 0;
                if self.remaining == 0 {
                    self.used = 0;
                    continue;
                }
            }
            let count = bytes.len().min(self.remaining);
            if self.data && count != 0 {
                self.progress.data.fetch_add(count, Ordering::SeqCst);
                self.progress.changed.notify_waiters();
            }
            bytes = &bytes[count..];
            self.remaining -= count;
            if self.remaining == 0 {
                self.used = 0;
            }
        }
    }
}

struct Observed<T> {
    stream: T,
    frames: Frames,
}

impl<T: AsyncRead + Unpin> AsyncRead for Observed<T> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.stream).poll_read(cx, buf)
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for Observed<T> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        match Pin::new(&mut self.stream).poll_write(cx, bytes) {
            Poll::Ready(Ok(count)) => {
                self.frames.observe(&bytes[..count]);
                Poll::Ready(Ok(count))
            }
            other => other,
        }
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

#[derive(Debug)]
enum Action {
    Answer(Vec<u8>),
    Reset,
    HoldEnd {
        wire: Vec<u8>,
        witnessed: oneshot::Sender<()>,
        release: oneshot::Receiver<()>,
    },
}

pub(super) struct Request {
    pub(super) connection: usize,
    query: Message,
    response: oneshot::Sender<Action>,
}

impl Request {
    pub(super) fn answer(self, address: A) {
        self.response
            .send(Action::Answer(answer_wire(&self.query, address)))
            .unwrap();
    }

    pub(super) fn reset(self) {
        self.response.send(Action::Reset).unwrap();
    }

    /// Send a complete DNS payload without END_STREAM, then await a reset command.
    /// The witness follows a PING/PONG barrier after those DATA bytes.
    pub(super) fn hold_end(self, address: A) -> (oneshot::Receiver<()>, oneshot::Sender<()>) {
        let (witnessed, observed) = oneshot::channel();
        let (release, proceed) = oneshot::channel();
        self.response
            .send(Action::HoldEnd {
                wire: answer_wire(&self.query, address),
                witnessed,
                release: proceed,
            })
            .unwrap();
        (observed, release)
    }
}

pub(super) struct RawPeer {
    pub(super) address: SocketAddr,
    identity: Arc<RwLock<Arc<ServerConfig>>>,
    counts: Arc<Counts>,
    observed: mpsc::Receiver<Request>,
    shutdown: Option<oneshot::Sender<()>>,
    worker: Option<thread::JoinHandle<()>>,
}

impl RawPeer {
    pub(super) fn start(identity: &Identity) -> Self {
        let configuration = Arc::new(RwLock::new(identity.config.clone()));
        let current = configuration.clone();
        let counts = Arc::new(Counts::default());
        let tally = counts.clone();
        let (ready, readiness) = mpsc::channel();
        let (seen, observed) = mpsc::channel();
        let (shutdown, mut stop) = oneshot::channel();
        let worker = thread::spawn(move || {
            tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap()
                .block_on(async {
                    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
                    ready.send(listener.local_addr().unwrap()).unwrap();
                    let mut tasks = JoinSet::new();
                    loop {
                        tokio::select! {
                            _ = &mut stop => break,
                            Some(done) = tasks.join_next() => done.unwrap(),
                            incoming = listener.accept() => {
                                let (stream, source) = incoming.unwrap();
                                assert_eq!(source.ip(), IpAddr::V4([127, 0, 0, 1].into()));
                                let id = tally.accepted.fetch_add(1, Ordering::SeqCst) + 1;
                                // Snapshot after accept, so an idle listener cannot retain
                                // the pre-rotation identity for the next connection.
                                let acceptor = TlsAcceptor::from(current.read().unwrap().clone());
                                let tally = tally.clone();
                                let seen = seen.clone();
                                tasks.spawn(async move {
                                    tally.live.fetch_add(1, Ordering::SeqCst);
                                    let _owner = Owner(tally.clone());
                                    let stream = match timeout(WAIT, acceptor.accept(stream)).await {
                                        Ok(Ok(stream)) => stream,
                                        _ => { tally.rejected.fetch_add(1, Ordering::SeqCst); return; }
                                    };
                                    assert_eq!(stream.get_ref().1.alpn_protocol(), Some(b"h2".as_slice()));
                                    tally.authenticated.fetch_add(1, Ordering::SeqCst);
                                    let progress = Arc::new(Progress::default());
                                    let stream = Observed { stream, frames: Frames { header: [0; 9], used: 0, remaining: 0, data: false, progress: progress.clone() }};
                                    let mut connection = h2::server::handshake(stream).await.unwrap();
                                    let mut ping = connection.ping_pong().unwrap();
                                    while let Some(Ok((request, mut response))) = connection.accept().await {
                                        assert_eq!(request.method(), http::Method::POST);
                                        assert_eq!(request.uri().path(), "/dns-query");
                                        let mut body = request.into_body();
                                        let mut wire = Vec::new();
                                        loop {
                                            let chunk = tokio::select! {
                                                chunk = body.data() => chunk,
                                                extra = connection.accept() => panic!("concurrent request before full body: {extra:?}"),
                                            };
                                            let Some(chunk) = chunk else { break };
                                            let chunk = chunk.unwrap();
                                            wire.extend_from_slice(&chunk);
                                            body.flow_control().release_capacity(chunk.len()).unwrap();
                                        }
                                        let query = Message::from_vec(&wire).unwrap();
                                        assert_eq!(query.metadata.id, 0);
                                        assert_eq!(query.queries.len(), 1);
                                        let (reply, result) = oneshot::channel();
                                        seen.send(Request { connection: id, query, response: reply }).unwrap();
                                        let action = tokio::select! {
                                            action = result => action.unwrap(),
                                            extra = connection.accept() => { assert!(!matches!(extra, Some(Ok(_)))); break; }
                                        };
                                        match action {
                                            Action::Reset => response.send_reset(h2::Reason::INTERNAL_ERROR),
                                            Action::Answer(wire) => {
                                                let headers = http::Response::builder().header("content-type", "application/dns-message").body(()).unwrap();
                                                response.send_response(headers, false).unwrap().send_data(bytes::Bytes::from(wire), true).unwrap();
                                            }
                                            Action::HoldEnd { wire, witnessed, release } => {
                                                let wanted = progress.data.load(Ordering::SeqCst) + wire.len();
                                                let headers = http::Response::builder().header("content-type", "application/dns-message").body(()).unwrap();
                                                let mut body = response.send_response(headers, false).unwrap();
                                                body.send_data(bytes::Bytes::from(wire), false).unwrap();
                                                tokio::select! {
                                                    _ = progress.until(wanted) => {},
                                                    extra = connection.accept() => panic!("connection ended before DATA write: {extra:?}"),
                                                }
                                                tokio::select! {
                                                    pong = ping.ping(h2::Ping::opaque()) => { pong.unwrap(); }
                                                    extra = connection.accept() => panic!("connection ended before DATA/PING witness: {extra:?}"),
                                                }
                                                witnessed.send(()).unwrap();
                                                tokio::select! {
                                                    reset = release => reset.unwrap(),
                                                    extra = connection.accept() => panic!("connection changed before controlled reset: {extra:?}"),
                                                }
                                                body.send_reset(h2::Reason::INTERNAL_ERROR);
                                            }
                                        }
                                    }
                                });
                            }
                        }
                    }
                    tasks.shutdown().await;
                });
        });
        Self {
            address: readiness.recv_timeout(WAIT).unwrap(),
            identity: configuration,
            counts,
            observed,
            shutdown: Some(shutdown),
            worker: Some(worker),
        }
    }

    pub(super) fn rotate(&self, identity: &Identity) {
        *self.identity.write().unwrap() = identity.config.clone();
    }

    pub(super) fn receive(&self, name: &str) -> Request {
        let request = self.observed.recv_timeout(WAIT).unwrap();
        assert_eq!(
            request.query.queries[0].name,
            Name::from_ascii(name).unwrap()
        );
        request
    }

    pub(super) fn quiet(&self) {
        assert!(matches!(
            self.observed.recv_timeout(Duration::from_millis(50)),
            Err(mpsc::RecvTimeoutError::Timeout)
        ));
    }

    pub(super) fn counts(&self, accepted: usize, authenticated: usize, rejected: usize) {
        assert_eq!(self.counts.accepted.load(Ordering::SeqCst), accepted);
        assert_eq!(
            self.counts.authenticated.load(Ordering::SeqCst),
            authenticated
        );
        assert_eq!(self.counts.rejected.load(Ordering::SeqCst), rejected);
    }

    pub(super) fn idle(&self, accepted: usize, authenticated: usize, rejected: usize) {
        let until = Instant::now() + WAIT;
        loop {
            if self.counts.live.load(Ordering::SeqCst) == 0 {
                self.counts(accepted, authenticated, rejected);
                return;
            }
            assert!(Instant::now() < until, "raw peer retained a TCP connection");
            thread::sleep(Duration::from_millis(5));
        }
    }
}

impl Drop for RawPeer {
    fn drop(&mut self) {
        if let Some(shutdown) = self.shutdown.take() {
            let _ = shutdown.send(());
        }
        if let Some(worker) = self.worker.take() {
            let result = worker.join();
            if !thread::panicking() {
                result.unwrap();
            }
        }
    }
}

#[test]
fn s05_forward_003_data_witness_excludes_headers_and_control_frames() {
    let progress = Arc::new(Progress::default());
    let mut frames = Frames {
        header: [0; 9],
        used: 0,
        remaining: 0,
        data: false,
        progress: progress.clone(),
    };
    // SETTINGS, DATA(abc), PING, and DATA(de), with every header fragmented.
    let bytes = [
        0, 0, 0, 4, 0, 0, 0, 0, 0, 0, 0, 3, 0, 0, 0, 0, 0, 1, b'a', b'b', b'c', 0, 0, 8, 6, 0, 0,
        0, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8, 0, 0, 2, 0, 0, 0, 0, 0, 1, b'd', b'e',
    ];
    for byte in bytes {
        frames.observe(&[byte]);
    }
    assert_eq!(progress.data.load(Ordering::SeqCst), 5);
}
