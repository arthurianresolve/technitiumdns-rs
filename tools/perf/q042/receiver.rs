//! Linux-only Q042 experiment. Compiled solely in a disposable copy of tdnsd.
//! Keep one admission owner across receiver tasks, sockets and receive batches.

use crate::counters::TransportEvent as Event;
use crate::ingress::{IngressLimits, Tasks, Transport};
use crate::udp_destination::Destination;
use nix::sys::socket::{self, MsgFlags, MultiHeaders, SockaddrIn, getsockopt, setsockopt, sockopt};
use std::collections::HashMap;
use std::io::{self, IoSliceMut};
use std::net::{IpAddr, SocketAddr};
use std::os::fd::AsRawFd;
use std::pin::Pin;
use std::sync::{Arc, Mutex, OnceLock};
use tokio::io::Interest;
use tokio::net::UdpSocket;
use tokio::sync::mpsc;
use tokio::task::JoinSet;

const WIDTH: usize = 8;
const QUEUE: usize = 128;
static FREE: OnceLock<Mutex<Vec<Vec<u8>>>> = OnceLock::new();

/// Return decoded request storage only when pooling was explicitly selected.
pub fn recycle(mut bytes: Vec<u8>) {
    if let Some(pool) = FREE.get()
        && bytes.capacity() <= 4096
        && let Ok(mut free) = pool.lock()
        && free.len() < QUEUE
    {
        bytes.clear();
        free.push(bytes);
    }
}

fn variant() -> io::Result<String> {
    match std::env::var("Q042_VARIANT") {
        Ok(v)
            if matches!(
                v.as_str(),
                "control"
                    | "queue"
                    | "pool"
                    | "workers"
                    | "single"
                    | "single-queue"
                    | "shared"
                    | "reuseport"
                    | "batch"
                    | "batch-queue"
            ) =>
        {
            Ok(v)
        }
        Err(std::env::VarError::NotPresent) => Ok("control".into()),
        _ => Err(io::Error::other("unknown Q042 variant")),
    }
}

/// Set SO_REUSEPORT before binding every member, including the first one.
pub(crate) async fn bind(addr: SocketAddr) -> io::Result<UdpSocket> {
    if variant()? != "reuseport" {
        return UdpSocket::bind(addr).await;
    }
    let SocketAddr::V4(local) = addr else {
        return Err(io::Error::other("Q042 reuseport requires IPv4"));
    };
    reuse_socket(local)
}

fn reuse_socket(local: std::net::SocketAddrV4) -> io::Result<UdpSocket> {
    let fd = socket::socket(
        socket::AddressFamily::Inet,
        socket::SockType::Datagram,
        socket::SockFlag::SOCK_NONBLOCK | socket::SockFlag::SOCK_CLOEXEC,
        None,
    )?;
    setsockopt(&fd, sockopt::ReusePort, &true)?;
    socket::bind(fd.as_raw_fd(), &SockaddrIn::from(local))?;
    UdpSocket::from_std(fd.into())
}

type Packet = (Vec<u8>, SocketAddr);

pub(crate) struct Input {
    readers: JoinSet<io::Result<()>>,
    packets: Option<mpsc::Receiver<Packet>>,
    pool: bool,
    pub(crate) workers: bool,
}

impl Input {
    pub(crate) fn new(socket: &Arc<UdpSocket>, maximum: usize, classic: bool) -> io::Result<Self> {
        let v = variant()?;
        let local = socket.local_addr()?;
        if v != "control" && (!classic || !local.is_ipv4() || local.ip().is_unspecified()) {
            return Err(io::Error::other(
                "Q042 requires a concrete classic IPv4 listener",
            ));
        }
        if matches!(v.as_str(), "queue" | "single-queue" | "batch-queue") {
            let bytes = 2 * 1024 * 1024usize;
            setsockopt(socket.as_ref(), sockopt::RcvBuf, &bytes)?;
            setsockopt(socket.as_ref(), sockopt::SndBuf, &bytes)?;
        }
        let count = if matches!(v.as_str(), "shared" | "reuseport") {
            4
        } else {
            1
        };
        let mut readers = JoinSet::new();
        let mut packets = None;
        let batch = matches!(v.as_str(), "batch" | "batch-queue");
        if batch || count > 1 || matches!(v.as_str(), "single" | "single-queue") {
            let (tx, rx) = mpsc::channel(QUEUE);
            packets = Some(rx);
            for i in 0..count {
                let reader = if v == "reuseport" && i > 0 {
                    let SocketAddr::V4(addr) = local else {
                        return Err(io::Error::other("expected IPv4"));
                    };
                    Arc::new(reuse_socket(addr)?)
                } else {
                    socket.clone()
                };
                readers.spawn(read_packets(reader, tx.clone(), maximum + 1, batch));
            }
        }
        let pool = v == "pool";
        if pool {
            FREE.get_or_init(Mutex::default);
        }
        if let Some(path) = std::env::var_os("Q042_RECORD") {
            use std::io::Write;
            let file = std::fs::File::create_new(path)?;
            writeln!(
                &file,
                "{v} {} {} {count}",
                getsockopt(socket.as_ref(), sockopt::RcvBuf)?,
                getsockopt(socket.as_ref(), sockopt::SndBuf)?
            )?;
        }
        Ok(Self {
            readers,
            packets,
            pool,
            workers: v == "workers",
        })
    }

    pub(crate) fn copy(&self, bytes: &[u8]) -> Vec<u8> {
        if !self.pool {
            return bytes.to_vec();
        }
        let mut out = FREE
            .get()
            .and_then(|pool| pool.lock().ok()?.pop())
            .unwrap_or_default();
        out.extend_from_slice(bytes);
        out
    }

    pub(crate) async fn receive(
        &mut self,
        destination: Destination,
        socket: &UdpSocket,
        buffer: &mut [u8],
    ) -> io::Result<(usize, SocketAddr, SocketAddr)> {
        let Some(rx) = &mut self.packets else {
            return destination.receive(socket, buffer).await;
        };
        tokio::select! {
            result = self.readers.join_next() => {
                match result {
                    Some(Ok(Err(error))) => Err(error),
                    Some(Err(error)) => Err(error.into()),
                    _ => Err(io::Error::other("UDP reader exited")),
                }
            }
            packet = rx.recv() => {
                let (payload, peer) = packet.ok_or_else(|| io::Error::other("UDP readers stopped"))?;
                buffer[..payload.len()].copy_from_slice(&payload);
                Ok((payload.len(), peer, socket.local_addr()?))
            }
        }
    }

    pub(crate) async fn stop(&mut self) {
        self.readers.shutdown().await;
    }
}

/// Read only ready packets. A short batch never waits for the remaining slots.
async fn read_packets(
    socket: Arc<UdpSocket>,
    tx: mpsc::Sender<Packet>,
    size: usize,
    batch: bool,
) -> io::Result<()> {
    let mut buffers: [Vec<u8>; WIDTH] = std::array::from_fn(|i| {
        if batch || i == 0 {
            vec![0; size]
        } else {
            Vec::new()
        }
    });
    loop {
        if batch {
            let packets = socket
                .async_io(Interest::READABLE, || receive_batch(&socket, &mut buffers))
                .await?;
            for packet in packets {
                if tx.send(packet).await.is_err() {
                    return Ok(());
                }
            }
        } else {
            let (n, peer) = socket.recv_from(&mut buffers[0]).await?;
            if tx.send((buffers[0][..n].to_vec(), peer)).await.is_err() {
                return Ok(());
            }
        }
    }
}

fn receive_batch(socket: &UdpSocket, buffers: &mut [Vec<u8>; WIDTH]) -> io::Result<Vec<Packet>> {
    // nix owns raw header pointers. Keep them on the receiving thread, never
    // across an await or stored in a Send future.
    thread_local! {
        static HEADERS: std::cell::RefCell<MultiHeaders<SockaddrIn>> =
            std::cell::RefCell::new(MultiHeaders::preallocate(WIDTH, None));
    }
    HEADERS.with_borrow_mut(|headers| {
        let mut slices = buffers.each_mut().map(|b| [IoSliceMut::new(b)]);
        let messages = socket::recvmmsg(
            socket.as_raw_fd(),
            headers,
            &mut slices,
            MsgFlags::MSG_DONTWAIT,
            None,
        )?;
        let mut ready = Vec::with_capacity(WIDTH);
        for message in messages {
            let peer = message
                .address
                .ok_or_else(|| io::Error::other("missing peer"))?;
            ready.push((message.bytes, SocketAddr::V4(peer.into())));
        }
        Ok(ready
            .into_iter()
            .zip(buffers)
            .map(|((n, peer), b)| (b[..n].to_vec(), peer))
            .collect())
    })
}

type Job = Pin<Box<dyn Future<Output = ()> + Send>>;

/// Experiment with one long-lived task per admission slot. Each mailbox
/// holds at most one job. There is no queue of admitted work behind a slot.
pub(crate) enum Dispatch {
    Normal(Tasks),
    Fixed {
        limits: IngressLimits,
        workers: JoinSet<()>,
        idle: Vec<mpsc::Sender<(IpAddr, Job)>>,
        peers: HashMap<IpAddr, usize>,
        done: mpsc::Receiver<(usize, IpAddr)>,
        slots: Vec<mpsc::Sender<(IpAddr, Job)>>,
    },
}

impl Dispatch {
    pub(crate) fn new(limits: IngressLimits, fixed: bool) -> Self {
        if !fixed {
            return Self::Normal(Tasks::new(limits, Transport::Udp));
        }
        let count = limits.slots.get();
        let mut workers = JoinSet::new();
        let (finished, done) = mpsc::channel(count);
        let mut slots = Vec::with_capacity(count);
        for index in 0..count {
            let (send, mut recv) = mpsc::channel::<(IpAddr, Job)>(1);
            let finished = finished.clone();
            workers.spawn(async move {
                while let Some((ip, job)) = recv.recv().await {
                    job.await;
                    if finished.send((index, ip)).await.is_err() {
                        break;
                    }
                }
            });
            slots.push(send);
        }
        Self::Fixed {
            limits,
            workers,
            idle: slots.clone(),
            peers: HashMap::new(),
            done,
            slots,
        }
    }

    pub(crate) fn rejection(&self, ip: IpAddr) -> Option<Event> {
        match self {
            Self::Normal(active) => active.rejection(ip),
            Self::Fixed { idle, .. } if idle.is_empty() => Some(Event::GlobalLimit),
            Self::Fixed { limits, peers, .. }
                if peers.get(&ip).copied().unwrap_or_default() >= limits.slots_per_peer.get() =>
            {
                Some(Event::PeerLimit)
            }
            _ => None,
        }
    }

    pub(crate) fn recheck(&mut self, ip: IpAddr) -> io::Result<Option<Event>> {
        if let Self::Normal(active) = self {
            return active.recheck(ip);
        }
        while let Self::Fixed { done, .. } = self {
            let Ok((index, owner)) = done.try_recv() else {
                break;
            };
            self.finish_worker(index, owner)?;
            if self.rejection(ip).is_none() {
                return Ok(None);
            }
        }
        Ok(self.rejection(ip))
    }

    fn finish_worker(&mut self, index: usize, ip: IpAddr) -> io::Result<()> {
        let Self::Fixed {
            peers, idle, slots, ..
        } = self
        else {
            return Err(io::Error::other("unexpected worker completion"));
        };
        let count = peers
            .get_mut(&ip)
            .ok_or_else(|| io::Error::other("missing admission owner"))?;
        *count -= 1;
        if *count == 0 {
            peers.remove(&ip);
        }
        idle.push(slots[index].clone());
        Ok(())
    }

    pub(crate) fn busy(&self) -> bool {
        match self {
            Self::Normal(active) => !active.pending.is_empty(),
            Self::Fixed { peers, .. } => !peers.is_empty(),
        }
    }

    pub(crate) fn start(
        &mut self,
        ip: IpAddr,
        task: impl Future<Output = ()> + Send + 'static,
    ) -> io::Result<()> {
        match self {
            Self::Normal(active) => active.start(ip, task),
            Self::Fixed { idle, peers, .. } => {
                let worker = idle
                    .pop()
                    .ok_or_else(|| io::Error::other("missing admission slot"))?;
                worker
                    .try_send((ip, Box::pin(task)))
                    .map_err(|_| io::Error::other("worker unavailable"))?;
                *peers.entry(ip).or_default() += 1;
            }
        }
        Ok(())
    }

    pub(crate) async fn complete(&mut self) -> io::Result<()> {
        match self {
            Self::Normal(active) => {
                let result = active
                    .pending
                    .join_next_with_id()
                    .await
                    .ok_or_else(|| io::Error::other("missing task"))?;
                active.finish(result)
            }
            Self::Fixed { workers, done, .. } => tokio::select! {
                _ = workers.join_next() => Err(io::Error::other("UDP worker stopped")),
                result = done.recv() => {
                    let (index,ip) = result.ok_or_else(||io::Error::other("workers stopped"))?;
                    self.finish_worker(index, ip)
                }
            },
        }
    }

    pub(crate) async fn stop(&mut self) {
        match self {
            Self::Normal(active) => active.pending.shutdown().await,
            Self::Fixed { workers, .. } => workers.shutdown().await,
        }
    }
}
