//! Exclusive DoT leases. Interrupted or rejected exchanges drop their stream.
use crate::{DotStream, OutboundSources, TlsTrust};
use std::collections::VecDeque;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Waker};
use std::time::Duration;
use tokio::io::{AsyncRead, ReadBuf};
use tokio::net::TcpSocket;
use tokio::time::Instant;

const MAX_IDLE: usize = 16;
const IDLE: Duration = Duration::from_secs(10);
const AGE: Duration = Duration::from_secs(60);

#[derive(PartialEq, Eq)]
struct Key<K> {
    view: K,
    sources: OutboundSources,
    peer: SocketAddr,
    name: String,
    trust: [u8; 32],
}

struct Entry<K> {
    key: Key<K>,
    stream: DotStream,
    opened: Instant,
    last: Instant,
}

fn live(now: Instant, opened: Instant, last: Instant) -> bool {
    now.duration_since(last) < IDLE && now.duration_since(opened) < AGE
}

// A readable stream at checkout carries EOF, an error, or unsolicited bytes.
// Discard it before sending the next question. Never replay a partial exchange.
fn quiet(stream: &mut DotStream) -> bool {
    let mut cx = Context::from_waker(Waker::noop());
    let mut buf = [0];
    let mut read = ReadBuf::new(&mut buf);
    Pin::new(stream).poll_read(&mut cx, &mut read).is_pending()
}

fn source_available(sources: OutboundSources, peer: SocketAddr) -> io::Result<()> {
    let (_, local) = sources.datagram_binding(peer);
    if local.ip().is_unspecified() {
        return Ok(());
    }
    let socket = if local.is_ipv4() {
        TcpSocket::new_v4()?
    } else {
        TcpSocket::new_v6()?
    };
    socket.bind(local)
}

/// Shared by clones of one configured forwarder. Active work is bounded by the resolver.
pub struct DotPool<K> {
    idle: Mutex<VecDeque<Entry<K>>>,
    reaping: AtomicBool,
}

impl<K> Default for DotPool<K> {
    fn default() -> Self {
        Self {
            idle: Mutex::new(VecDeque::new()),
            reaping: AtomicBool::new(false),
        }
    }
}

pub struct Lease<K> {
    entry: Entry<K>,
    pool: Arc<DotPool<K>>,
}

impl<K: Eq + Send + 'static> DotPool<K> {
    pub async fn checkout(
        self: &Arc<Self>,
        view: K,
        sources: OutboundSources,
        peer: SocketAddr,
        name: &str,
        trust: &TlsTrust,
        deadline: Instant,
    ) -> io::Result<Lease<K>> {
        let now = Instant::now();
        if now >= deadline {
            return Err(io::ErrorKind::TimedOut.into());
        }
        let key = Key {
            view,
            sources,
            peer,
            name: name.into(),
            trust: trust.digest(),
        };
        let cached = {
            let mut idle = self.idle.lock().unwrap_or_else(|e| e.into_inner());
            let index = idle.iter().position(|entry| entry.key == key);
            index.and_then(|i| idle.remove(i))
        };
        if let Some(mut entry) = cached
            && live(now, entry.opened, entry.last)
            && quiet(&mut entry.stream)
        {
            source_available(sources, peer)?;
            return Ok(Lease {
                entry,
                pool: Arc::clone(self),
            });
        }
        let stream = trust.connect(sources, peer, name, deadline).await?;
        Ok(Lease {
            entry: Entry {
                key,
                stream,
                opened: now,
                last: now,
            },
            pool: Arc::clone(self),
        })
    }
}

impl<K: Eq + Send + 'static> Lease<K> {
    pub fn stream(&mut self) -> &mut DotStream {
        &mut self.entry.stream
    }

    /// Only call after a complete correlated DNS answer has been consumed.
    pub fn recycle(mut self) {
        let now = Instant::now();
        if now.duration_since(self.entry.opened) >= AGE {
            return;
        }
        self.entry.last = now;
        let mut idle = self.pool.idle.lock().unwrap_or_else(|e| e.into_inner());
        idle.retain(|entry| entry.key != self.entry.key);
        if idle.len() == MAX_IDLE {
            idle.pop_front();
        }
        idle.push_back(self.entry);
        if !self.pool.reaping.swap(true, Ordering::Relaxed) {
            let weak = Arc::downgrade(&self.pool);
            tokio::spawn(async move {
                loop {
                    tokio::time::sleep(IDLE).await;
                    let Some(pool) = weak.upgrade() else {
                        break;
                    };
                    let mut idle = pool.idle.lock().unwrap_or_else(|e| e.into_inner());
                    let now = Instant::now();
                    idle.retain(|entry| live(now, entry.opened, entry.last));
                    if idle.is_empty() {
                        pool.reaping.store(false, Ordering::Relaxed);
                        break;
                    }
                }
            });
        }
    }
}

#[test]
fn s03_egress_001_idle_and_age_are_independent() {
    let t = Instant::now();
    assert!(live(t, t, t));
    assert!(!live(t + IDLE, t, t));
    assert!(live(t + AGE - Duration::from_secs(1), t, t + AGE - IDLE));
    assert!(!live(t + AGE, t, t + AGE));
}
