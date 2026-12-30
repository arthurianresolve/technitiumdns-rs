//! Connection capacity and idle ownership shared by encrypted transports.
use std::collections::VecDeque;
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};

use tokio::sync::{Notify, OwnedSemaphorePermit, Semaphore};
use tokio::time::{Instant, sleep_until};

use crate::{ConnectionPoolSettings, OutboundSources, Transport};
use crate::{TransportEvent, counters::record};

const MAX_UPSTREAMS: usize = 256;
const MAX_CONNECTIONS: usize = 256;

/// Aggregate connection capacity, including connection attempts and idle sockets.
///
/// Each manager caps its aggregate reservations at 256 and keeps at most 256
/// endpoint policies registered. Separate managers have independent aggregate
/// limits. Transport pools that share an [`UpstreamBudget`] also share that
/// endpoint's capacity. Snapshot values describe this manager only; unrelated
/// sockets are outside its scope.
pub struct ConnectionBudget {
    upstreams: Mutex<VecDeque<Arc<UpstreamBudget>>>,
    total: Arc<Semaphore>,
    waiting: Arc<AtomicUsize>,
    retiring: Arc<AtomicUsize>,
    claimed: Arc<AtomicUsize>,
    quic_sockets: crate::QuicSocketMonitor,
    pub(crate) pressure: Arc<Notify>,
}

impl Default for ConnectionBudget {
    fn default() -> Self {
        Self {
            upstreams: Mutex::default(),
            total: Arc::new(Semaphore::new(MAX_CONNECTIONS)),
            waiting: Arc::default(),
            retiring: Arc::default(),
            claimed: Arc::default(),
            quic_sockets: crate::QuicSocketMonitor::default(),
            pressure: Arc::default(),
        }
    }
}

impl ConnectionBudget {
    /// Observe actual registered DoQ sockets across all pool generations.
    pub fn quic_socket_monitor(&self) -> crate::QuicSocketMonitor {
        self.quic_sockets.clone()
    }

    pub(crate) fn pressured(&self) -> bool {
        self.waiting.load(Ordering::Relaxed) > 0
            && self.claimed.load(Ordering::Relaxed) == MAX_CONNECTIONS
            && self.retiring.load(Ordering::Relaxed) == 0
    }

    /// Check a reload candidate against the registered transport and peer.
    ///
    /// Returns `InvalidInput` on a settings conflict. Success leaves the
    /// registry unchanged and reserves no capacity. [`Self::upstream`] checks
    /// again when a connection needs a budget.
    pub fn check_upstream_settings(
        &self,
        transport: Transport,
        peer: SocketAddr,
        settings: ConnectionPoolSettings,
    ) -> io::Result<()> {
        let peer = OutboundSources::default().datagram_binding(peer).0;
        let entries = self.upstreams.lock().unwrap_or_else(|e| e.into_inner());
        Self::registered_index(&entries, transport, peer, settings)?;
        Ok(())
    }

    fn registered_index(
        entries: &VecDeque<Arc<UpstreamBudget>>,
        transport: Transport,
        peer: SocketAddr,
        settings: ConnectionPoolSettings,
    ) -> io::Result<Option<usize>> {
        let index = entries
            .iter()
            .position(|entry| entry.transport == transport && entry.peer == peer);
        if let Some(index) = index
            && entries[index].settings != settings
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "conflicting pool settings for one upstream endpoint",
            ));
        }
        Ok(index)
    }

    /// Register or reuse capacity for a protocol and canonical peer endpoint.
    ///
    /// Source, view, SNI and trust differences share the same capacity domain;
    /// this does not make their connections interchangeable. Re-registering an
    /// endpoint with different pool settings returns `InvalidInput`. When the
    /// bounded registry is full, an unreferenced entry can be evicted; if every
    /// entry is live, this returns `WouldBlock`.
    pub fn upstream(
        &self,
        transport: Transport,
        peer: SocketAddr,
        settings: ConnectionPoolSettings,
    ) -> io::Result<Arc<UpstreamBudget>> {
        let peer = OutboundSources::default().datagram_binding(peer).0;
        let mut entries = self.upstreams.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(index) = Self::registered_index(&entries, transport, peer, settings)? {
            let entry = entries.remove(index).unwrap();
            let selected = entry.clone();
            entries.push_back(entry);
            return Ok(selected);
        }
        if entries.len() == MAX_UPSTREAMS {
            let index = entries
                .iter()
                .position(|entry| Arc::strong_count(entry) == 1)
                .ok_or_else(|| {
                    io::Error::new(io::ErrorKind::WouldBlock, "upstream pool registry is full")
                })?;
            entries.remove(index);
        }
        let entry = Arc::new(UpstreamBudget {
            transport,
            peer,
            settings,
            slots: Arc::new(Semaphore::new(settings.max_connections())),
            claimed: Arc::default(),
            global_claimed: self.claimed.clone(),
            total: self.total.clone(),
            waiting: AtomicUsize::new(0),
            global_waiting: self.waiting.clone(),
            retiring: AtomicUsize::new(0),
            global_retiring: self.retiring.clone(),
            quic_sockets: self.quic_sockets.clone(),
            pressure: self.pressure.clone(),
        });
        entries.push_back(entry.clone());
        Ok(entry)
    }
}

/// Capacity for a canonical protocol/address endpoint across all private views.
///
/// This object is shared by the endpoint's transport pools. A reserved seat can
/// belong to a connection attempt, an active or idle socket, or a waiter that
/// has acquired endpoint capacity and is waiting for the aggregate budget.
pub struct UpstreamBudget {
    transport: Transport,
    peer: SocketAddr,
    settings: ConnectionPoolSettings,
    slots: Arc<Semaphore>,
    claimed: Arc<AtomicUsize>,
    global_claimed: Arc<AtomicUsize>,
    total: Arc<Semaphore>,
    waiting: AtomicUsize,
    global_waiting: Arc<AtomicUsize>,
    retiring: AtomicUsize,
    global_retiring: Arc<AtomicUsize>,
    quic_sockets: crate::QuicSocketMonitor,
    pressure: Arc<Notify>,
}

impl UpstreamBudget {
    pub(crate) fn pressured(&self) -> bool {
        self.waiting.load(Ordering::Relaxed) > 0
            && self.claimed.load(Ordering::Relaxed) == self.settings.max_connections()
            && self.retiring.load(Ordering::Relaxed) == 0
    }

    /// Return the immutable pool settings registered for this endpoint.
    pub fn settings(&self) -> ConnectionPoolSettings {
        self.settings
    }

    /// Return endpoint seats currently unavailable.
    ///
    /// The count includes sockets being established, active and idle pooled
    /// sockets, and callers holding endpoint capacity while waiting for the
    /// aggregate budget. It is not a socket or completed-handshake count.
    pub fn reserved(&self) -> usize {
        self.settings.max_connections() - self.slots.available_permits()
    }

    /// Acquire both endpoint and aggregate capacity before `deadline`.
    ///
    /// The returned permit owns one seat in each capacity domain. Dropping the
    /// pending future releases any endpoint seat already acquired. If the
    /// deadline expires, the method returns a timed-out I/O error and records
    /// an upstream timeout for this transport.
    pub async fn acquire(self: &Arc<Self>, deadline: Instant) -> io::Result<ConnectionPermit> {
        if deadline <= Instant::now() {
            return Err(self.timeout());
        }
        tokio::select! {
            biased;
            _ = sleep_until(deadline) => Err(self.timeout()),
            permits = async {
                let waiting = Waiting::new(&self.waiting, &self.pressure);
                let peer = self.slots.clone().acquire_owned().await.map_err(|_| io::ErrorKind::BrokenPipe)?;
                drop(waiting);
                let peer = ClaimedPermit::new(peer, self.claimed.clone());
                let waiting = Waiting::new(&self.global_waiting, &self.pressure);
                let total = self.total.clone().acquire_owned().await.map_err(|_| io::ErrorKind::BrokenPipe)?;
                drop(waiting);
                let total = ClaimedPermit::new(total, self.global_claimed.clone());
                self.pressure.notify_waiters();
                Ok::<_, io::Error>((peer, total))
            } => {
                let (peer, total) = permits?;
                Ok(ConnectionPermit { _seats: Arc::new(Seats { _peer: peer, _total: total }), upstream: self.clone() })
            }
        }
    }

    fn exhausted(&self) -> bool {
        self.slots.available_permits() == 0 || self.total.available_permits() == 0
    }

    fn timeout(&self) -> io::Error {
        record(self.transport, TransportEvent::UpstreamTimeout);
        io::ErrorKind::TimedOut.into()
    }
}

struct Waiting<'a>(&'a AtomicUsize);

impl<'a> Waiting<'a> {
    fn new(count: &'a AtomicUsize, pressure: &Notify) -> Self {
        count.fetch_add(1, Ordering::Relaxed);
        pressure.notify_waiters();
        Self(count)
    }
}

impl Drop for Waiting<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

/// A reservation held for one managed upstream connection.
///
/// Clones share one pair of endpoint and aggregate seats. The final clone's
/// drop returns both capacities, including after a failed, cancelled or retired
/// connection.
#[derive(Clone)]
pub struct ConnectionPermit {
    _seats: Arc<Seats>,
    upstream: Arc<UpstreamBudget>,
}

struct Seats {
    _peer: ClaimedPermit,
    _total: ClaimedPermit,
}

// Semaphore capacity can already belong to an awakened waiter which has not
// resumed. Count promoted owners separately so that pressure does not evict an
// extra connection while the waiter is about to claim newly returned capacity.
struct ClaimedPermit {
    _permit: OwnedSemaphorePermit,
    claimed: Arc<AtomicUsize>,
}
impl ClaimedPermit {
    fn new(permit: OwnedSemaphorePermit, claimed: Arc<AtomicUsize>) -> Self {
        claimed.fetch_add(1, Ordering::Relaxed);
        Self {
            _permit: permit,
            claimed,
        }
    }
}
impl Drop for ClaimedPermit {
    fn drop(&mut self) {
        self.claimed.fetch_sub(1, Ordering::Relaxed);
    }
}

impl ConnectionPermit {
    pub(crate) fn quic_socket_monitor(&self) -> crate::QuicSocketMonitor {
        self.upstream.quic_sockets.clone()
    }

    pub(crate) fn retiring(self) -> RetiringPermit {
        self.upstream.retiring.fetch_add(1, Ordering::Relaxed);
        self.upstream
            .global_retiring
            .fetch_add(1, Ordering::Relaxed);
        RetiringPermit {
            upstream: self.upstream.clone(),
            permit: Some(self),
        }
    }

    /// Keep a background socket driver within this connection reservation.
    ///
    /// The operation is destroyed before capacity is returned, including when
    /// a task is aborted before its first poll.
    pub fn hold_while<F: Future + Unpin>(
        self,
        operation: F,
    ) -> impl Future<Output = F::Output> + Unpin {
        Held {
            operation,
            _permit: self,
        }
    }
}

pub(crate) struct RetiringPermit {
    upstream: Arc<UpstreamBudget>,
    permit: Option<ConnectionPermit>,
}

impl RetiringPermit {
    pub(crate) fn hold_while<F: Future + Unpin>(
        self,
        operation: F,
    ) -> impl Future<Output = F::Output> + Unpin {
        Held {
            operation,
            _permit: self,
        }
    }
}

impl Drop for RetiringPermit {
    fn drop(&mut self) {
        drop(self.permit.take());
        self.upstream.retiring.fetch_sub(1, Ordering::Relaxed);
        self.upstream
            .global_retiring
            .fetch_sub(1, Ordering::Relaxed);
        self.upstream.pressure.notify_waiters();
    }
}

struct Held<F, P> {
    operation: F,
    _permit: P,
}

impl<F: Future + Unpin, P: Unpin> Future for Held<F, P> {
    type Output = F::Output;
    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        Pin::new(&mut self.get_mut().operation).poll(cx)
    }
}

mod exclusive;
pub(crate) use exclusive::{Checkout, ExclusivePool, PoolKey, Pooled};
mod resources;
pub use resources::{ConnectionBudgetSnapshot, UpstreamBudgetSnapshot};

#[cfg(test)]
mod tests;
