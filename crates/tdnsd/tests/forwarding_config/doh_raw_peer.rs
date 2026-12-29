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

#[path = "doh_raw_peer/stream.rs"]
mod stream;

pub(super) struct Identity {
    pub(super) ca: String,
    config: Arc<ServerConfig>,
}

impl Identity {
    pub(super) fn new() -> Self {
        Self::configured(rustls::DEFAULT_VERSIONS, 2)
    }

    #[cfg(target_os = "linux")]
    pub(super) fn tls13(tickets: usize) -> Self {
        Self::configured(&[&rustls::version::TLS13], tickets)
    }

    /// Control TLS 1.2 resumption with stateful cache capacity; never issue tickets.
    #[cfg(target_os = "linux")]
    pub(super) fn tls12(cache_entries: usize) -> Self {
        let mut identity = Self::configured(&[&rustls::version::TLS12], 0);
        let config = Arc::get_mut(&mut identity.config).unwrap();
        assert!(!config.ticketer.enabled());
        config.session_storage = if cache_entries == 0 {
            Arc::new(rustls::server::NoServerSessionStorage {})
        } else {
            rustls::server::ServerSessionMemoryCache::new(cache_entries)
        };
        identity
    }

    /// Exercise TLS 1.2 stateless tickets with server-side session caching disabled.
    #[cfg(target_os = "linux")]
    pub(super) fn tls12_tickets() -> Self {
        let mut identity = Self::tls12(0);
        let config = Arc::get_mut(&mut identity.config).unwrap();
        assert!(!config.session_storage.can_cache());
        config.ticketer = rustls::crypto::aws_lc_rs::Ticketer::new().unwrap();
        assert!(config.ticketer.enabled());
        identity
    }

    fn configured(versions: &[&'static rustls::SupportedProtocolVersion], tickets: usize) -> Self {
        let pair = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
        let ca = format!(
            "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
            base64::engine::general_purpose::STANDARD.encode(pair.cert.der()),
        );
        let mut config = ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_protocol_versions(versions)
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![pair.cert.der().clone()],
            PrivateKeyDer::try_from(pair.signing_key.serialize_der()).unwrap(),
        )
        .unwrap();
        config.alpn_protocols = vec![b"h2".to_vec()];
        config.send_tls13_tickets = tickets;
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
    headers: AtomicUsize,
    complete: AtomicUsize,
    handshakes: std::sync::Mutex<Vec<(usize, rustls::ProtocolVersion, rustls::HandshakeKind)>>,
    disconnects: std::sync::Mutex<std::collections::HashMap<usize, oneshot::Sender<Close>>>,
}

#[derive(Debug)]
enum Close {
    #[cfg(target_os = "linux")]
    Drop,
    #[cfg(target_os = "linux")]
    Fin(oneshot::Sender<()>),
}

struct Owner(Arc<Counts>, usize);

impl Drop for Owner {
    fn drop(&mut self) {
        self.0.disconnects.lock().unwrap().remove(&self.1);
        self.0.live.fetch_sub(1, Ordering::SeqCst);
    }
}

#[derive(Default)]
struct Progress {
    data: AtomicUsize,
    settings: AtomicUsize,
    changed: Notify,
}

impl Progress {
    async fn until(&self, counter: &AtomicUsize, wanted: usize) {
        loop {
            let changed = self.changed.notified();
            tokio::pin!(changed);
            changed.as_mut().enable();
            if counter.load(Ordering::SeqCst) >= wanted {
                return;
            }
            changed.await;
        }
    }
}

/// Observe DATA payload bytes and complete non-ACK SETTINGS accepted by TLS.
/// A subsequent PING cannot overtake bytes already written.
struct Frames {
    header: [u8; 9],
    used: usize,
    remaining: usize,
    data: bool,
    settings: bool,
    progress: Arc<Progress>,
}

impl Frames {
    fn complete(&mut self) {
        if self.settings {
            self.progress.settings.fetch_add(1, Ordering::SeqCst);
            self.progress.changed.notify_waiters();
        }
        self.used = 0;
    }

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
                self.settings = self.header[3] == 4 && self.header[4] & 1 == 0;
                if self.remaining == 0 {
                    self.complete();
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
                self.complete();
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

/// A peer receipt for a POST blocked by zero or one byte of stream credit.
pub(super) struct PartialPost {
    pub(super) connection: usize,
    pub(super) wire: Vec<u8>,
    pub(super) declared_length: usize,
    reset: oneshot::Sender<()>,
}

impl PartialPost {
    pub(super) fn reset(self) {
        self.reset.send(()).unwrap();
    }
}

pub(super) struct RawPeer {
    pub(super) address: SocketAddr,
    identity: Arc<RwLock<Arc<ServerConfig>>>,
    counts: Arc<Counts>,
    observed: mpsc::Receiver<Request>,
    partial: mpsc::Receiver<PartialPost>,
    shutdown: Option<oneshot::Sender<()>>,
    worker: Option<thread::JoinHandle<()>>,
}

impl RawPeer {
    pub(super) fn start(identity: &Identity) -> Self {
        Self::start_inner(identity, None, false)
    }

    #[cfg(target_os = "linux")]
    pub(super) fn with_tcp_fin(identity: &Identity) -> Self {
        Self::start_inner(identity, None, true)
    }

    /// Hold the second POST on connection one at the declared stream window.
    /// A priming exchange establishes the window before that POST is issued.
    pub(super) fn with_incomplete_post(identity: &Identity, window: u32) -> Self {
        assert!(window <= 1);
        Self::start_inner(identity, Some(window), false)
    }

    fn start_inner(identity: &Identity, window: Option<u32>, allow_fin: bool) -> Self {
        let configuration = Arc::new(RwLock::new(identity.config.clone()));
        let current = configuration.clone();
        let counts = Arc::new(Counts::default());
        let tally = counts.clone();
        let (ready, readiness) = mpsc::channel();
        let (seen, observed) = mpsc::channel();
        let (partial, fragments) = mpsc::channel();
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
                                let partial = partial.clone();
                                let (disconnect, disconnected) = oneshot::channel();
                                tally.disconnects.lock().unwrap().insert(id, disconnect);
                                tasks.spawn(async move {
                                    tally.live.fetch_add(1, Ordering::SeqCst);
                                    let _owner = Owner(tally.clone(), id);
                                    // Retain a separate read owner only for the FIN schedules.
                                    // Dropping the TLS task must not reset unread TCP bytes.
                                    let (stream, fin_socket) = if allow_fin {
                                        let stream = stream.into_std().unwrap();
                                        let owner = stream.try_clone().unwrap();
                                        (tokio::net::TcpStream::from_std(stream).unwrap(), Some(owner))
                                    } else {
                                        (stream, None)
                                    };
                                    let stream = match timeout(WAIT, acceptor.accept(stream)).await {
                                        Ok(Ok(stream)) => stream,
                                        _ => { tally.rejected.fetch_add(1, Ordering::SeqCst); return; }
                                    };
                                    assert_eq!(stream.get_ref().1.alpn_protocol(), Some(b"h2".as_slice()));
                                    tally.handshakes.lock().unwrap().push((
                                        id,
                                        stream.get_ref().1.protocol_version().unwrap(),
                                        stream.get_ref().1.handshake_kind().unwrap(),
                                    ));
                                    tally.authenticated.fetch_add(1, Ordering::SeqCst);
                                    let progress = Arc::new(Progress::default());
                                    let stream = Observed { stream, frames: Frames { header: [0; 9], used: 0, remaining: 0, data: false, settings: false, progress: progress.clone() }};
                                    let close = tokio::select! {
                                        command = disconnected => command.ok(),
                                        _ = stream::serve(stream, id, window, tally.clone(), seen, partial, progress) => None,
                                    };
                                    match close {
                                        #[cfg(target_os = "linux")]
                                        Some(Close::Fin(acknowledged)) => {
                                            // The HTTP/2 task is gone, so neither RST_STREAM nor
                                            // TLS close_notify can accompany this TCP half-close.
                                            let socket = fin_socket.unwrap();
                                            socket.shutdown(std::net::Shutdown::Write).unwrap();
                                            acknowledged.send(()).unwrap();
                                            let mut socket = tokio::net::TcpStream::from_std(socket).unwrap();
                                            let drained = timeout(WAIT, tokio::io::copy(&mut socket, &mut tokio::io::sink())).await.unwrap();
                                            assert!(drained.is_ok() || matches!(drained, Err(error) if error.kind() == std::io::ErrorKind::ConnectionReset));
                                        }
                                        _ => drop(fin_socket),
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
            partial: fragments,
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

    pub(super) fn partial(&self) -> PartialPost {
        self.partial.recv_timeout(WAIT).unwrap()
    }

    #[cfg(target_os = "linux")]
    pub(super) fn handshakes(&self, kinds: &[(usize, rustls::HandshakeKind)]) {
        self.handshakes_at(rustls::ProtocolVersion::TLSv1_3, kinds);
    }

    #[cfg(target_os = "linux")]
    pub(super) fn handshakes_at(
        &self,
        version: rustls::ProtocolVersion,
        kinds: &[(usize, rustls::HandshakeKind)],
    ) {
        let expected = kinds
            .iter()
            .map(|(connection, kind)| (*connection, version, *kind))
            .collect::<Vec<_>>();
        assert_eq!(*self.counts.handshakes.lock().unwrap(), expected);
    }

    pub(super) fn posts(&self, headers: usize, complete: usize) {
        assert_eq!(self.counts.headers.load(Ordering::SeqCst), headers);
        assert_eq!(self.counts.complete.load(Ordering::SeqCst), complete);
    }

    pub(super) fn quiet(&self) {
        assert!(matches!(
            self.observed.recv_timeout(Duration::from_millis(50)),
            Err(mpsc::RecvTimeoutError::Timeout)
        ));
        assert!(matches!(
            self.partial.try_recv(),
            Err(mpsc::TryRecvError::Empty)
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

    /// Drop the peer's TCP owner after the caller has witnessed its chosen boundary.
    #[cfg(target_os = "linux")]
    pub(super) fn disconnect(&self, connection: usize) {
        self.counts
            .disconnects
            .lock()
            .unwrap()
            .remove(&connection)
            .unwrap()
            .send(Close::Drop)
            .unwrap();
    }

    /// Half-close TCP without TLS close_notify or an HTTP/2 stream reset.
    /// The peer keeps reading until the daemon closes its side of the connection.
    #[cfg(target_os = "linux")]
    pub(super) fn fin(&self, connection: usize) {
        let (acknowledged, finished) = oneshot::channel();
        self.counts
            .disconnects
            .lock()
            .unwrap()
            .remove(&connection)
            .unwrap()
            .send(Close::Fin(acknowledged))
            .unwrap();
        finished.blocking_recv().unwrap();
    }

    pub(super) fn idle(&self, accepted: usize, authenticated: usize, rejected: usize) {
        self.owners(accepted, authenticated, rejected, 0);
    }

    pub(super) fn owners(
        &self,
        accepted: usize,
        authenticated: usize,
        rejected: usize,
        live: usize,
    ) {
        let until = Instant::now() + WAIT;
        loop {
            if self.counts.live.load(Ordering::SeqCst) == live {
                self.counts(accepted, authenticated, rejected);
                return;
            }
            assert!(
                Instant::now() < until,
                "raw peer did not reach {live} TCP owners"
            );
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
        settings: false,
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
    assert_eq!(progress.settings.load(Ordering::SeqCst), 1);
}

#[test]
fn s05_forward_003_settings_witness_requires_complete_non_ack_frame() {
    let progress = Arc::new(Progress::default());
    let mut frames = Frames {
        header: [0; 9],
        used: 0,
        remaining: 0,
        data: false,
        settings: false,
        progress: progress.clone(),
    };
    // INITIAL_WINDOW_SIZE=0 is not witnessed until its entire frame is written.
    let settings = [0, 0, 6, 4, 0, 0, 0, 0, 0, 0, 4, 0, 0, 0, 0];
    for byte in &settings[..settings.len() - 1] {
        frames.observe(&[*byte]);
        assert_eq!(progress.settings.load(Ordering::SeqCst), 0);
    }
    frames.observe(&settings[settings.len() - 1..]);
    assert_eq!(progress.settings.load(Ordering::SeqCst), 1);
    frames.observe(&[0, 0, 0, 4, 1, 0, 0, 0, 0]);
    assert_eq!(progress.settings.load(Ordering::SeqCst), 1);
    assert_eq!(progress.data.load(Ordering::SeqCst), 0);
}
