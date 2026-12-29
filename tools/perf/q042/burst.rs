//! S15-IO-001. Disposable single-thread, concrete IPv4 loopback listener.
use crate::udp_destination::Destination;
use nix::sys::socket::{self, MsgFlags, MultiHeaders, SockaddrIn, getsockopt, setsockopt, sockopt};
use std::cell::{Cell, RefCell};
use std::collections::VecDeque;
use std::io::{self, IoSlice, IoSliceMut};
use std::net::{SocketAddr, SocketAddrV4};
use std::os::fd::AsRawFd;
use std::sync::Arc;
use tokio::io::Interest;
use tokio::net::UdpSocket;
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinSet;
use tokio::time::{Instant, timeout_at};

mod poll;

const WIDTH: usize = 8;
const SLOTS: usize = 128;
const SIZE: usize = 4097;
type Headers = MultiHeaders<SockaddrIn>;

// Keep nix header pointers on the runtime thread, outside Send futures.
thread_local! {
    static RX: RefCell<Headers> = RefCell::new(Headers::preallocate(WIDTH, None));
    static TX: RefCell<Option<Headers>> = const { RefCell::new(None) };
    static FREE: RefCell<Vec<Vec<u8>>> = const { RefCell::new(Vec::new()) };
    static SENDS: Cell<usize> = const { Cell::new(0) };
    static REUSED: Cell<usize> = const { Cell::new(0) };
}

pub fn recycle(bytes: Vec<u8>) {
    FREE.with_borrow_mut(|free| {
        if bytes.capacity() == SIZE && free.len() < SLOTS {
            free.push(bytes);
        }
    });
}

fn refill(buffer: &mut Vec<u8>) {
    if buffer.is_empty() {
        if let Some(reused) = FREE.with_borrow_mut(Vec::pop) {
            *buffer = reused;
            REUSED.update(|count| count + 1);
        }
        buffer.resize(SIZE, 0);
    }
}

pub(crate) struct Input {
    local: SocketAddr,
    batch: bool,
    scalar_idle: bool,
    pub(crate) owned: bool,
    buffers: [Vec<u8>; WIDTH],
    pending: VecDeque<(usize, usize, SocketAddr)>,
    reads: usize,
    probes: usize,
    hits: usize,
    poll: Option<poll::Budget>,
    pub(crate) output: Option<mpsc::Sender<Reply>>,
    _writer: JoinSet<()>,
}

impl Input {
    pub(crate) fn new(socket: &Arc<UdpSocket>, classic: bool) -> io::Result<Self> {
        let local = socket.local_addr()?;
        if !classic || !local.is_ipv4() || !local.ip().is_loopback() {
            return Err(io::Error::other(
                "burst trial requires classic IPv4 loopback",
            ));
        }
        let mode = std::env::var("Q042_BURST").unwrap_or_default();
        let (batch, owned, grouped, spin) = match mode.as_str() {
            "scalar" => (false, false, false, false),
            "single-owned" => (false, true, false, false),
            "copy" => (true, false, false, false),
            "owned" | "hybrid" => (true, true, false, false),
            "grouped" => (true, true, true, false),
            "poll" => (true, true, false, true),
            "grouped-poll" => (true, true, true, true),
            _ => return Err(io::Error::other("unknown burst mode")),
        };
        if std::env::var_os("Q042_DOUBLE").is_some() {
            setsockopt(socket.as_ref(), sockopt::RcvBuf, &212_992)?;
        }
        let mut writer = JoinSet::new();
        let output = if grouped {
            init_headers()?;
            let (tx, rx) = mpsc::channel(SLOTS);
            writer.spawn(write_ready(socket.clone(), rx));
            Some(tx)
        } else {
            None
        };
        let size = getsockopt(socket.as_ref(), sockopt::RcvBuf)?;
        if let Some(path) = std::env::var_os("Q042_RECORD") {
            use std::io::Write;
            writeln!(std::fs::File::create_new(path)?, "{mode} {size}")?;
        }
        Ok(Self {
            local,
            batch,
            scalar_idle: mode == "hybrid",
            owned,
            output,
            _writer: writer,
            reads: 0,
            probes: 0,
            hits: 0,
            buffers: std::array::from_fn(|_| Vec::new()),
            pending: VecDeque::with_capacity(WIDTH),
            poll: spin.then(|| poll::Budget::new(std::time::Instant::now())),
        })
    }

    fn read(&mut self, socket: &UdpSocket) -> io::Result<()> {
        RX.with_borrow_mut(|headers| {
            let mut slices = self.buffers.each_mut().map(|b| [IoSliceMut::new(b)]);
            let messages = socket::recvmmsg(
                socket.as_raw_fd(),
                headers,
                &mut slices,
                MsgFlags::MSG_DONTWAIT,
                None,
            )?;
            self.reads += 1;
            for (slot, packet) in messages.enumerate() {
                let peer = packet
                    .address
                    .ok_or_else(|| io::Error::other("missing peer"))?;
                self.pending
                    .push_back((slot, packet.bytes, SocketAddr::V4(peer.into())));
            }
            Ok(())
        })
    }

    pub(crate) async fn receive(
        &mut self,
        destination: Destination,
        socket: &UdpSocket,
        buffer: &mut Vec<u8>,
        idle: bool,
    ) -> io::Result<(usize, SocketAddr, SocketAddr)> {
        if !self.batch || (self.scalar_idle && idle && self.pending.is_empty()) {
            refill(buffer);
            return destination.receive(socket, buffer).await;
        }
        if self.pending.is_empty() {
            for b in &mut self.buffers {
                refill(b);
            }
            // Only speculate when there are no outstanding handlers or replies.
            while idle
                && self
                    .poll
                    .as_mut()
                    .is_some_and(|p| p.active(std::time::Instant::now()))
            {
                self.probes += 1;
                match self.read(socket) {
                    Ok(()) => {
                        self.hits += 1;
                        break;
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => std::hint::spin_loop(),
                    Err(e) => return Err(e),
                }
            }
            if self.pending.is_empty() {
                socket
                    .async_io(Interest::READABLE, || self.read(socket))
                    .await?;
            }
            if let Some(poll) = &mut self.poll {
                poll.after_reply(std::time::Instant::now(), self.pending.len());
            }
        }
        let (slot, n, peer) = self
            .pending
            .pop_front()
            .ok_or_else(|| io::Error::other("empty batch"))?;
        std::mem::swap(buffer, &mut self.buffers[slot]);
        Ok((n, peer, self.local))
    }
}

impl Drop for Input {
    fn drop(&mut self) {
        if let Some(path) = std::env::var_os("Q042_RECORD") {
            use std::io::Write;
            if let Ok(mut file) = std::fs::OpenOptions::new().append(true).open(path) {
                let _ = writeln!(
                    file,
                    "{} {} {} {} {}",
                    self.reads,
                    REUSED.get(),
                    SENDS.get(),
                    self.probes,
                    self.hits
                );
            }
        }
    }
}

pub(crate) struct Reply {
    peer: SockaddrIn,
    bytes: Vec<u8>,
    deadline: Instant,
    done: oneshot::Sender<io::Result<()>>,
}

pub(crate) async fn send(
    tx: mpsc::Sender<Reply>,
    peer: SocketAddr,
    bytes: Vec<u8>,
    deadline: Instant,
) -> io::Result<()> {
    let SocketAddr::V4(peer) = peer else {
        return Err(io::Error::other("expected IPv4"));
    };
    let (done, ack) = oneshot::channel();
    tx.try_send(Reply {
        peer: peer.into(),
        bytes,
        deadline,
        done,
    })
    .map_err(|_| io::Error::other("reply queue unavailable"))?;
    match ack.await {
        Ok(result) => result,
        // Let the ingress timeout classify expiry even when the writer saw it first.
        Err(_) if Instant::now() >= deadline => std::future::pending().await,
        Err(_) => Err(io::Error::other("UDP writer exited")),
    }
}

// nix 0.30.1 reads the receive address slots in its send result iterator.
// Initialize every slot once on a private probe socket before serving.
fn init_headers() -> io::Result<()> {
    let probe = std::net::UdpSocket::bind(SocketAddrV4::new(std::net::Ipv4Addr::LOCALHOST, 0))?;
    let mut headers = Headers::preallocate(WIDTH, None);
    let mut bytes = [[0; 1]; WIDTH];
    for _ in 0..WIDTH {
        probe.send_to(b"x", probe.local_addr()?)?;
    }
    let mut slices = bytes.each_mut().map(|b| [IoSliceMut::new(b)]);
    let read = socket::recvmmsg(
        probe.as_raw_fd(),
        &mut headers,
        &mut slices,
        MsgFlags::MSG_DONTWAIT,
        None,
    )?;
    if read.count() != WIDTH {
        return Err(io::Error::other("incomplete send header initialization"));
    }
    TX.set(Some(headers));
    Ok(())
}

fn flush(socket: &UdpSocket, ready: &[Reply]) -> io::Result<usize> {
    let mut slices = [[IoSlice::new(&[])]; WIDTH];
    let mut peers = [None; WIDTH];
    for (i, reply) in ready.iter().enumerate() {
        slices[i] = [IoSlice::new(&reply.bytes)];
        peers[i] = Some(reply.peer);
    }
    TX.with_borrow_mut(|headers| {
        let headers = headers
            .as_mut()
            .ok_or_else(|| io::Error::other("wrong writer thread"))?;
        let sent = socket::sendmmsg(
            socket.as_raw_fd(),
            headers,
            &slices[..ready.len()],
            peers,
            [],
            MsgFlags::MSG_DONTWAIT,
        )?;
        SENDS.update(|count| count + 1);
        let mut count = 0;
        let mut short = false;
        for message in sent {
            if message.bytes != ready[count].bytes.len() {
                short = true;
            }
            count += 1;
        }
        if short {
            // A committed prefix cannot be retried, even on a reported length mismatch.
            return Err(io::ErrorKind::InvalidData.into());
        }
        if count == 0 {
            return Err(io::ErrorKind::WriteZero.into());
        }
        Ok(count)
    })
}

async fn write_ready(socket: Arc<UdpSocket>, mut rx: mpsc::Receiver<Reply>) {
    let mut ready = Vec::with_capacity(WIDTH);
    while rx.recv_many(&mut ready, WIDTH).await != 0 {
        while let Some(deadline) = ready.iter().map(|r| r.deadline).min() {
            let writable = timeout_at(deadline, socket.writable()).await;
            ready.retain(|r| !r.done.is_closed() && Instant::now() < r.deadline);
            let Ok(writable) = writable else {
                continue;
            };
            if ready.is_empty() {
                continue;
            }
            let result =
                writable.and_then(|_| socket.try_io(Interest::WRITABLE, || flush(&socket, &ready)));
            match result {
                Ok(n) => {
                    for reply in ready.drain(..n) {
                        let _ = reply.done.send(Ok(()));
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => continue,
                Err(e) if e.kind() == io::ErrorKind::InvalidData => return,
                Err(e) => {
                    let _ = ready.remove(0).done.send(Err(e));
                }
            }
        }
    }
}
