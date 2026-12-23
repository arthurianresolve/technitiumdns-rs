//! Exclusive idle leases and deadline-driven retirement for DoT and HTTP/2.
use std::collections::VecDeque;
use std::io;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use http::Uri;
use tokio::sync::Notify;
use tokio::time::{Instant, sleep_until};

use super::{ConnectionBudget, ConnectionPermit};
use crate::{ConnectionPoolSettings, OutboundSources, Transport, TransportEvent, counters::record};
use std::sync::atomic::Ordering;

const DEFAULT_IDLE: usize = 16;

#[derive(PartialEq, Eq)]
pub(crate) struct PoolKey<K> {
    pub(crate) scope: K,
    pub(crate) sources: OutboundSources,
    pub(crate) peer: SocketAddr,
    pub(crate) name: Box<str>,
    pub(crate) trust: [u8; 32],
    pub(crate) uri: Option<Uri>,
}

pub(crate) struct Pooled<K, C> {
    pub(crate) key: PoolKey<K>,
    pub(crate) connection: C,
    pub(crate) opened: Instant,
    last: Instant,
    permit: ConnectionPermit,
}

impl<K, C> Pooled<K, C> {
    fn expiry(&self) -> Option<Instant> {
        let settings = self.permit.upstream.settings;
        Some(
            self.last
                .checked_add(settings.idle_timeout())?
                .min(self.opened.checked_add(settings.max_age())?),
        )
    }
}

pub(crate) struct Reservation<K> {
    key: PoolKey<K>,
    permit: ConnectionPermit,
    opened: Instant,
}

impl<K> Reservation<K> {
    pub(crate) fn permit(&self) -> ConnectionPermit {
        self.permit.clone()
    }
    pub(crate) fn connected<C>(self, connection: C) -> Pooled<K, C> {
        Pooled {
            key: self.key,
            connection,
            opened: self.opened,
            last: Instant::now(),
            permit: self.permit,
        }
    }
}

pub(crate) enum Checkout<K, C> {
    Cached(Pooled<K, C>),
    Connect(Reservation<K>),
}

struct State<K, C> {
    idle: VecDeque<Pooled<K, C>>,
    idle_limit: usize,
    reaping: bool,
}

pub(crate) struct ExclusivePool<K, C> {
    budget: Arc<ConnectionBudget>,
    transport: Transport,
    state: Mutex<State<K, C>>,
    changed: Arc<Notify>,
}

impl<K, C> Drop for ExclusivePool<K, C> {
    fn drop(&mut self) {
        self.changed.notify_waiters();
    }
}

impl<K: Eq + Send + 'static, C: Send + 'static> ExclusivePool<K, C> {
    pub(crate) fn new(transport: Transport, budget: Arc<ConnectionBudget>) -> Arc<Self> {
        Arc::new(Self {
            transport,
            budget,
            state: Mutex::new(State {
                idle: VecDeque::new(),
                idle_limit: DEFAULT_IDLE,
                reaping: false,
            }),
            changed: Arc::new(Notify::new()),
        })
    }

    pub(crate) async fn checkout(
        self: &Arc<Self>,
        key: PoolKey<K>,
        settings: ConnectionPoolSettings,
        deadline: Instant,
    ) -> io::Result<Checkout<K, C>> {
        if deadline <= Instant::now() {
            record(self.transport, TransportEvent::UpstreamTimeout);
            return Err(io::ErrorKind::TimedOut.into());
        }
        let upstream = self.budget.upstream(self.transport, key.peer, settings)?;
        loop {
            if deadline <= Instant::now() {
                return Err(upstream.timeout());
            }
            let notified = self.changed.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            {
                let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
                state.idle_limit = state.idle_limit.max(settings.max_idle());
                self.prune(&mut state);
                if let Some(index) = state.idle.iter().position(|entry| entry.key == key) {
                    return Ok(Checkout::Cached(state.idle.remove(index).unwrap()));
                }
                // An idle connection in another view cannot be borrowed. Retire
                // it when capacity is needed for a fresh isolated connection.
                while upstream.exhausted() {
                    let index = if upstream.slots.available_permits() == 0 {
                        state
                            .idle
                            .iter()
                            .position(|entry| Arc::ptr_eq(&entry.permit.upstream, &upstream))
                    } else {
                        (!state.idle.is_empty()).then_some(0)
                    };
                    let Some(index) = index else { break };
                    state.idle.remove(index);
                }
            }
            tokio::select! {
                biased;
                _ = &mut notified => continue,
                permit = upstream.acquire(deadline) => return Ok(Checkout::Connect(Reservation {
                    key, permit: permit?, opened: Instant::now(),
                })),
            }
        }
    }

    pub(crate) fn recycle(self: &Arc<Self>, mut entry: Pooled<K, C>) {
        let now = Instant::now();
        let settings = entry.permit.upstream.settings;
        if settings.max_idle() == 0
            || now.saturating_duration_since(entry.opened) >= settings.max_age()
        {
            return;
        }
        entry.last = now;
        let start_reaper = {
            let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
            self.prune(&mut state);
            let same =
                |idle: &&Pooled<K, C>| Arc::ptr_eq(&idle.permit.upstream, &entry.permit.upstream);
            if state.idle.iter().filter(same).count() >= settings.max_idle()
                && let Some(index) = state
                    .idle
                    .iter()
                    .position(|idle| Arc::ptr_eq(&idle.permit.upstream, &entry.permit.upstream))
            {
                state.idle.remove(index);
            }
            if state.idle.len() >= state.idle_limit {
                state.idle.pop_front();
            }
            state.idle.push_back(entry);
            let start = !state.reaping;
            state.reaping = true;
            start
        };
        self.changed.notify_waiters();
        if start_reaper {
            let weak = Arc::downgrade(self);
            tokio::spawn(async move {
                loop {
                    let Some(pool) = weak.upgrade() else { break };
                    let changed = pool.changed.clone();
                    let notified = changed.notified();
                    tokio::pin!(notified);
                    notified.as_mut().enable();
                    let pressure = pool.budget.pressure.clone();
                    let pressure_changed = pressure.notified();
                    tokio::pin!(pressure_changed);
                    pressure_changed.as_mut().enable();
                    let next = {
                        let mut state = pool.state.lock().unwrap_or_else(|e| e.into_inner());
                        pool.prune(&mut state);
                        let next = state.idle.iter().filter_map(Pooled::expiry).min();
                        if next.is_none() {
                            state.reaping = false;
                        }
                        next
                    };
                    drop(pool);
                    let Some(next) = next else { break };
                    tokio::select! { _ = sleep_until(next) => {}, _ = &mut notified => {}, _ = &mut pressure_changed => {} }
                }
            });
        }
    }

    fn prune(&self, state: &mut State<K, C>) {
        let now = Instant::now();
        state.idle.retain(|entry| {
            let upstream = &entry.permit.upstream;
            let peer_pressure = upstream.waiting.load(Ordering::Relaxed) > 0
                && upstream.slots.available_permits() == 0;
            let global_pressure = self.budget.waiting.load(Ordering::Relaxed) > 0
                && self.budget.total.available_permits() == 0;
            entry.expiry().is_some_and(|expiry| now < expiry) && !peer_pressure && !global_pressure
        });
    }

    #[cfg(test)]
    pub(crate) fn idle_count(&self) -> usize {
        self.state.lock().unwrap().idle.len()
    }
}
