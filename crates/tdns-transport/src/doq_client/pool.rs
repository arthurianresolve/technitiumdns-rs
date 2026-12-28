//! Multiplexed DoQ leases, isolated reuse and capacity through endpoint draining.
use std::collections::{HashMap, HashSet, VecDeque};
use std::io;
use std::sync::{Arc, Mutex};

use quinn::{Connection, Endpoint};
use tokio::sync::{Mutex as AsyncMutex, Notify};
use tokio::time::{Instant, sleep_until, timeout_at};

use super::{DoqEndpoint, check_query, exchange, timed_out};
use crate::connection_pool::UpstreamBudget;
use crate::{
    ConnectionBudget, ConnectionPermit, ConnectionPoolSettings, OutboundSources, Transport,
};

const MAX_SLOTS: usize = 256;

pub(super) struct EndpointLifetime {
    endpoint: Option<Endpoint>,
    permit: Option<ConnectionPermit>,
    opened: Instant,
    runtime: tokio::runtime::Handle,
}

impl EndpointLifetime {
    pub(super) fn new(endpoint: Endpoint, permit: ConnectionPermit) -> Self {
        Self {
            endpoint: Some(endpoint),
            permit: Some(permit),
            opened: Instant::now(),
            runtime: tokio::runtime::Handle::current(),
        }
    }
    pub(super) fn endpoint(&self) -> &Endpoint {
        self.endpoint.as_ref().unwrap()
    }
}

impl Drop for EndpointLifetime {
    fn drop(&mut self) {
        let endpoint = self.endpoint.take().unwrap();
        let permit = self.permit.take().unwrap();
        endpoint.close(0u32.into(), b"upstream session retired");
        // Quinn's closed() reports a close reason before the draining period
        // ends. Keep the reservation until this single-session endpoint is idle.
        self.runtime.spawn(
            permit
                .retiring()
                .hold_while(Box::pin(async move { endpoint.wait_idle().await })),
        );
    }
}

pub(super) struct Session {
    connection: Connection,
    opened: Instant,
    activity: Mutex<Activity>,
    _lifetime: EndpointLifetime,
}

struct Activity {
    active: usize,
    last: Instant,
}

impl Session {
    pub(super) fn new(connection: Connection, lifetime: EndpointLifetime) -> Self {
        Self {
            connection,
            opened: lifetime.opened,
            activity: Mutex::new(Activity {
                active: 0,
                last: Instant::now(),
            }),
            _lifetime: lifetime,
        }
    }
}

#[derive(PartialEq, Eq)]
struct Key<K> {
    scope: K,
    sources: OutboundSources,
    peer: std::net::SocketAddr,
    name: Box<str>,
    trust: [u8; 32],
}

struct Slot<K> {
    key: Key<K>,
    upstream: Arc<UpstreamBudget>,
    session: AsyncMutex<Option<Arc<Session>>>,
}

// A lookup or a cancelled setup must wake the reaper even before it owns a
// session. Otherwise an abandoned empty slot could remain until another query.
struct SlotUse<K> {
    slot: Option<Arc<Slot<K>>>,
    changed: Arc<Notify>,
}
impl<K> Drop for SlotUse<K> {
    fn drop(&mut self) {
        drop(self.slot.take());
        self.changed.notify_waiters();
    }
}

struct Lease {
    session: Arc<Session>,
    changed: Arc<Notify>,
}
impl Drop for Lease {
    fn drop(&mut self) {
        let mut activity = self
            .session
            .activity
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        activity.active -= 1;
        activity.last = Instant::now();
        self.changed.notify_waiters();
    }
}

struct State<K> {
    slots: VecDeque<Arc<Slot<K>>>,
    idle_limit: usize,
    reaping: bool,
}
struct Pool<K> {
    state: Mutex<State<K>>,
    budget: Arc<ConnectionBudget>,
    changed: Arc<Notify>,
}
impl<K> Drop for Pool<K> {
    fn drop(&mut self) {
        self.changed.notify_waiters();
    }
}

/// Shared streams retain an authenticated session only within an equal private
/// scope, source, destination, TLS name and trust set. Retired sessions survive
/// while admitted exchanges own leases; their capacity survives QUIC draining.
pub struct DoqPool<K> {
    inner: Arc<Pool<K>>,
}
impl<K: Eq + Send + Sync + 'static> Default for DoqPool<K> {
    fn default() -> Self {
        Self::with_budget(Arc::default())
    }
}

impl<K: Eq + Send + Sync + 'static> DoqPool<K> {
    pub fn with_budget(budget: Arc<ConnectionBudget>) -> Self {
        Self {
            inner: Arc::new(Pool {
                state: Mutex::new(State {
                    slots: VecDeque::new(),
                    idle_limit: 16,
                    reaping: false,
                }),
                budget,
                changed: Arc::default(),
            }),
        }
    }

    pub async fn exchange(
        &self,
        scope: K,
        endpoint: DoqEndpoint<'_>,
        query: &[u8],
        deadline: Instant,
    ) -> io::Result<Vec<u8>> {
        self.exchange_with_settings(
            scope,
            endpoint,
            ConnectionPoolSettings::default(),
            query,
            deadline,
            true,
        )
        .await
    }

    pub async fn exchange_with_settings(
        &self,
        scope: K,
        endpoint: DoqEndpoint<'_>,
        settings: ConnectionPoolSettings,
        query: &[u8],
        deadline: Instant,
        reuse: bool,
    ) -> io::Result<Vec<u8>> {
        check_query(query, deadline)?;
        let key = Key {
            scope,
            sources: endpoint.sources,
            peer: endpoint.peer,
            name: endpoint.name.into(),
            trust: endpoint.trust.digest(),
        };
        let slot = self.inner.slot(key, settings, reuse)?;
        // Keep the session leased until the response deadline has sampled
        // the stream. Retiring a one-shot endpoint first would close it.
        let (_lease, streams) = timeout_at(deadline, async {
            let (lease, reused) = self
                .inner
                .acquire(slot.slot.as_ref().unwrap(), endpoint, deadline)
                .await?;
            let streams = match lease.session.connection.open_bi().await {
                Ok(streams) => streams,
                Err(_) if reused => {
                    // No query bytes were written. A sibling may have replaced
                    // this closed generation; acquire never retires its session.
                    drop(lease);
                    let (replacement, _) = self
                        .inner
                        .acquire(slot.slot.as_ref().unwrap(), endpoint, deadline)
                        .await?;
                    let streams = replacement
                        .session
                        .connection
                        .open_bi()
                        .await
                        .map_err(io::Error::other)?;
                    return Ok((replacement, streams));
                }
                Err(error) => return Err(io::Error::other(error)),
            };
            Ok((lease, streams))
        })
        .await
        .map_err(|_| timed_out(false))??;
        exchange(streams, query, deadline).await
    }

    #[cfg(test)]
    pub(super) async fn connection_for_test(&self) -> Connection {
        let slot = self.inner.state.lock().unwrap().slots[0].clone();
        slot.session
            .lock()
            .await
            .as_ref()
            .unwrap()
            .connection
            .clone()
    }
}

impl<K: Eq + Send + Sync + 'static> Pool<K> {
    fn slot(
        self: &Arc<Self>,
        key: Key<K>,
        settings: ConnectionPoolSettings,
        reuse: bool,
    ) -> io::Result<SlotUse<K>> {
        let upstream = self.budget.upstream(Transport::Doq, key.peer, settings)?;
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        Self::prune(&mut state, &self.budget);
        let slot = if let Some(i) = state.slots.iter().position(|slot| reuse && slot.key == key) {
            state.slots.remove(i).unwrap()
        } else {
            Arc::new(Slot {
                key,
                upstream,
                session: AsyncMutex::new(None),
            })
        };
        if reuse {
            if state.slots.len() == MAX_SLOTS {
                state.slots.pop_front();
            }
            state.idle_limit = state.idle_limit.max(settings.max_idle());
            state.slots.push_back(slot.clone());
        }
        let start = reuse && !state.reaping;
        state.reaping |= start;
        drop(state);
        self.changed.notify_waiters();
        if start {
            Self::reaper(self);
        }
        Ok(SlotUse {
            slot: Some(slot),
            changed: self.changed.clone(),
        })
    }

    async fn acquire(
        &self,
        slot: &Slot<K>,
        endpoint: DoqEndpoint<'_>,
        deadline: Instant,
    ) -> io::Result<(Lease, bool)> {
        let mut entry = slot.session.lock().await;
        let settings = slot.upstream.settings();
        let reused = entry.as_ref().is_some_and(|session| {
            let now = Instant::now();
            let activity = session.activity.lock().unwrap_or_else(|e| e.into_inner());
            session.connection.close_reason().is_none()
                && now.saturating_duration_since(session.opened) < settings.max_age()
                && (activity.active > 0
                    || (settings.max_idle() > 0
                        && now.saturating_duration_since(activity.last) < settings.idle_timeout()))
        });
        if !reused {
            entry.take();
            let permit = slot.upstream.acquire(deadline).await?;
            *entry = Some(Arc::new(endpoint.connect(permit).await?));
        }
        let session = entry.as_ref().unwrap().clone();
        session
            .activity
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .active += 1;
        Ok((
            Lease {
                session,
                changed: self.changed.clone(),
            },
            reused,
        ))
    }

    fn prune(state: &mut State<K>, budget: &ConnectionBudget) -> Option<Instant> {
        let now = Instant::now();
        let mut idle = 0;
        let mut counts = HashMap::new();
        let mut next = None;
        let mut retiring = HashSet::new();
        let mut global_retiring = false;
        // Newest idle sessions win each retention limit. Active leases can
        // outlive eviction but do not count as idle connections.
        let mut keep = VecDeque::with_capacity(state.slots.len());
        for slot in state.slots.iter().rev() {
            let retain = if let Ok(entry) = slot.session.try_lock() {
                if let Some(session) = entry.as_ref() {
                    let settings = slot.upstream.settings();
                    let activity = session.activity.lock().unwrap_or_else(|e| e.into_inner());
                    let aged = now.saturating_duration_since(session.opened) >= settings.max_age();
                    let expiry = if activity.active == 0 {
                        (activity.last + settings.idle_timeout())
                            .min(session.opened + settings.max_age())
                    } else {
                        session.opened + settings.max_age()
                    };
                    let idle_count = counts
                        .entry(Arc::as_ptr(&slot.upstream) as usize)
                        .or_insert(0);
                    let identity = Arc::as_ptr(&slot.upstream) as usize;
                    let pressured = (slot.upstream.pressured() && !retiring.contains(&identity))
                        || (budget.pressured() && !global_retiring);
                    let keep = !aged
                        && session.connection.close_reason().is_none()
                        && (activity.active > 0
                            || (now < expiry
                                && idle < state.idle_limit
                                && *idle_count < settings.max_idle()
                                && !pressured));
                    if !keep && activity.active == 0 {
                        retiring.insert(identity);
                        global_retiring = true;
                    }
                    if keep {
                        if activity.active == 0 {
                            idle += 1;
                            *idle_count += 1;
                        }
                        next = Some(next.map_or(expiry, |previous: Instant| previous.min(expiry)));
                    }
                    keep
                } else {
                    Arc::strong_count(slot) > 1
                }
            } else {
                true
            };
            keep.push_front(retain);
        }
        state.slots.retain(|_| keep.pop_front().unwrap());
        next
    }

    fn reaper(self: &Arc<Self>) {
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
                let (next, empty) = {
                    let mut state = pool.state.lock().unwrap_or_else(|e| e.into_inner());
                    let next = Self::prune(&mut state, &pool.budget);
                    let empty = state.slots.is_empty();
                    if empty {
                        state.reaping = false;
                    }
                    (next, empty)
                };
                drop(pool);
                if empty {
                    break;
                }
                tokio::select! {
                    _ = async { match next { Some(expiry) => sleep_until(expiry).await, None => std::future::pending().await } } => {},
                    _ = &mut notified => {}, _ = &mut pressure_changed => {},
                }
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn s03_pool_lifecycle_001_doq_pending_slots_are_bounded_isolated_and_reclaimed() {
        let pool = DoqPool::default();
        let key = |scope| Key {
            scope,
            sources: OutboundSources::default(),
            peer: "127.0.0.1:853".parse().unwrap(),
            name: "peer.example".into(),
            trust: [1; 32],
        };
        let settings = ConnectionPoolSettings::default();
        let original = pool.inner.slot(key(0), settings, true).unwrap();
        let same = pool.inner.slot(key(0), settings, true).unwrap();
        assert!(Arc::ptr_eq(
            original.slot.as_ref().unwrap(),
            same.slot.as_ref().unwrap()
        ));
        let mut others = vec![];
        for other in [
            Key {
                name: "other.example".into(),
                ..key(0)
            },
            Key {
                trust: [2; 32],
                ..key(0)
            },
            Key {
                peer: "127.0.0.2:853".parse().unwrap(),
                ..key(0)
            },
            Key {
                sources: OutboundSources::new(Some([127, 0, 0, 2].into()), None).unwrap(),
                ..key(0)
            },
            key(1),
        ] {
            let selected = pool.inner.slot(other, settings, true).unwrap();
            assert!(!Arc::ptr_eq(
                original.slot.as_ref().unwrap(),
                selected.slot.as_ref().unwrap()
            ));
            others.push(selected);
        }
        let uncached = pool.inner.slot(key(0), settings, false).unwrap();
        assert!(!Arc::ptr_eq(
            original.slot.as_ref().unwrap(),
            uncached.slot.as_ref().unwrap()
        ));
        for scope in 2..=MAX_SLOTS {
            others.push(pool.inner.slot(key(scope), settings, true).unwrap());
        }
        assert_eq!(pool.inner.state.lock().unwrap().slots.len(), MAX_SLOTS);
        let replacement = pool.inner.slot(key(0), settings, true).unwrap();
        assert!(!Arc::ptr_eq(
            original.slot.as_ref().unwrap(),
            replacement.slot.as_ref().unwrap()
        ));
        assert_eq!(pool.inner.state.lock().unwrap().slots.len(), MAX_SLOTS);
        drop((original, same, uncached, replacement, others));
        for _ in 0..16 {
            tokio::task::yield_now().await;
        }
        let state = pool.inner.state.lock().unwrap();
        assert!(state.slots.is_empty());
        assert!(!state.reaping);
    }
}
