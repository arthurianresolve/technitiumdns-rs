//! Bound pending work before publishing it. A caller owns its waiter permit,
//! while a lookup owns the right to publish through its own absolute deadline.
use super::{
    Key,
    backend::Backend,
    config::Limits,
    reply::{Answer, Failure, Hit},
};
use std::{
    collections::{HashMap, VecDeque},
    mem::size_of,
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{
    sync::{Semaphore, watch},
    task::AbortHandle,
    time::{Instant, timeout_at},
};

type ResultRow = Result<Arc<Answer>, Failure>;
type Receiver = watch::Receiver<Option<ResultRow>>;

struct Flight {
    result: Receiver,
    task: AbortHandle,
}

struct Cached {
    answer: Arc<Answer>,
    retry: Option<Instant>,
    charge: usize,
}

struct Failed {
    reason: Failure,
    expires_at: Instant,
}

impl Cached {
    fn fresh(&self) -> bool {
        self.answer.received.elapsed().as_secs() < u64::from(self.answer.ttl)
    }
    fn eligible(&self, limits: Limits) -> bool {
        self.answer.live()
            && (self.fresh()
                || (self.answer.stale_allowed
                    && self.answer.received.elapsed().as_secs()
                        < u64::from(self.answer.ttl) + u64::from(limits.stale_secs)))
    }
    fn backoff(&self) -> Option<u32> {
        let left = self.retry?.checked_duration_since(Instant::now())?;
        Some(left.as_millis().div_ceil(1000).max(1) as u32)
    }
    fn hit(&self) -> Hit {
        Hit {
            answer: self.answer.clone(),
            cached: true,
            stale_ttl: (!self.fresh()).then(|| self.backoff().unwrap_or(30)),
        }
    }
}

#[derive(Default)]
struct State {
    flights: HashMap<Key, Flight>,
    cache: HashMap<Key, Cached>,
    order: VecDeque<Key>,
    failures: HashMap<Key, Failed>,
    failure_order: VecDeque<Key>,
    bytes: usize,
}

impl State {
    fn charge(key: &Key, answer: &Answer) -> usize {
        // Reserve space for both key copies (map and eviction order), the
        // parsed message, its record/query vectors and variable wire data.
        // This is an estimated cache reservation, not process RSS.
        size_of::<Cached>()
            .saturating_add(2 * size_of::<Key>())
            .saturating_add(2 * key.query.name().len())
            .saturating_add(answer.storage_reservation())
            .saturating_add(2 * size_of::<usize>()) // Arc allocation header
    }

    fn remove_failure(&mut self, key: &Key) {
        if self.failures.remove(key).is_some() {
            self.failure_order.retain(|candidate| candidate != key);
        }
    }

    fn failure(&mut self, key: &Key, now: Instant) -> Option<Failure> {
        let failed = self.failures.get(key)?;
        if now < failed.expires_at {
            return Some(failed.reason);
        }
        self.remove_failure(key);
        None
    }

    fn remember_failure(&mut self, key: &Key, reason: Failure, limits: Limits) {
        self.remove_failure(key);
        // Failure traffic must not evict live answers or grow without bound.
        let capacity = limits.entries.clamp(1, 1024);
        while self.failures.len() >= capacity {
            if let Some(oldest) = self.failure_order.pop_front() {
                self.failures.remove(&oldest);
            }
        }
        self.failure_order.push_back(key.clone());
        self.failures.insert(
            key.clone(),
            Failed {
                reason,
                expires_at: Instant::now() + Duration::from_secs(u64::from(limits.failure_secs)),
            },
        );
    }

    fn remove(&mut self, key: &Key) {
        if let Some(old) = self.cache.remove(key) {
            self.bytes -= old.charge;
            self.order.retain(|k| k != key);
        }
    }

    fn publish(&mut self, key: &Key, result: &ResultRow, limits: Limits) {
        match result {
            Ok(answer) => {
                self.remove_failure(key);
                self.remove(key);
                let charge = Self::charge(key, answer);
                if answer.ttl == 0 || charge > limits.cache_bytes {
                    return;
                }
                while self.cache.len() >= limits.entries || self.bytes > limits.cache_bytes - charge
                {
                    let Some(old) = self.order.pop_front() else {
                        break;
                    };
                    if let Some(entry) = self.cache.remove(&old) {
                        self.bytes -= entry.charge;
                    }
                }
                self.bytes += charge;
                self.order.push_back(key.clone());
                self.cache.insert(
                    key.clone(),
                    Cached {
                        answer: answer.clone(),
                        retry: None,
                        charge,
                    },
                );
            }
            Err(Failure::Bogus) => {
                self.remove(key);
                self.remember_failure(key, Failure::Bogus, limits);
            }
            Err(reason @ (Failure::Upstream | Failure::PeerServFail(_) | Failure::PeerTimeout)) => {
                if let Some(entry) = self.cache.get_mut(key) {
                    entry.retry = Some(
                        Instant::now() + Duration::from_secs(u64::from(limits.stale_retry_secs)),
                    );
                } else {
                    self.remember_failure(key, *reason, limits);
                }
            }
            Err(Failure::Busy | Failure::Deadline) => {}
        }
    }
}

struct Owner {
    key: Key,
    state: Arc<Mutex<State>>,
    sender: Option<watch::Sender<Option<ResultRow>>>,
    limits: Limits,
}

impl Owner {
    fn finish(&mut self, mut result: ResultRow) {
        if let Some(sender) = self.sender.take() {
            let mut state = self.state.lock().unwrap();
            // A rejected refresh cannot displace a still-authenticated stale
            // generation or return the rejected RRset to waiting clients.
            if (matches!(result, Err(Failure::Bogus))
                || result.as_ref().is_ok_and(|a| a.diagnostic.is_some()))
                && let Some(entry) = state.cache.get(&self.key)
                && entry.answer.validating
                && entry.answer.stale_allowed
                && entry.eligible(self.limits)
            {
                result = Err(Failure::Upstream);
            }
            state.publish(&self.key, &result, self.limits);
            state.flights.remove(&self.key);
            sender.send_replace(Some(result));
        }
    }
}
impl Drop for Owner {
    fn drop(&mut self) {
        self.finish(Err(Failure::Upstream))
    }
}

pub(super) struct Pool {
    backends: Vec<Arc<Backend>>,
    state: Arc<Mutex<State>>,
    waiters: Semaphore,
    workers: Arc<Semaphore>,
    limits: Limits,
}

impl Drop for Pool {
    fn drop(&mut self) {
        for flight in self.state.lock().unwrap().flights.values() {
            flight.task.abort();
        }
    }
}

impl Pool {
    pub fn new(backends: Vec<Backend>, limits: Limits) -> Self {
        Self {
            backends: backends.into_iter().map(Arc::new).collect(),
            state: Arc::default(),
            waiters: Semaphore::new(limits.waiters),
            workers: Arc::new(Semaphore::new(limits.workers)),
            limits,
        }
    }
    pub fn validates(&self, route: usize) -> Option<bool> {
        self.backends.get(route).map(|b| b.validate)
    }

    fn start(&self, state: &mut State, key: &Key, background: bool) -> Option<Receiver> {
        if let Some(existing) = state.flights.get(key) {
            return Some(existing.result.clone());
        }
        let limits = self.limits;
        let capacity = if background {
            limits.workers
        } else {
            limits.workers + limits.queue
        };
        if state.flights.len() >= capacity {
            return None;
        }
        let backend = self.backends.get(key.route)?.clone();
        let workers = self.workers.clone();
        let deadline = Instant::now() + Duration::from_millis(limits.worker_ms);
        let (sender, result) = watch::channel(None);
        let mut owner = Owner {
            key: key.clone(),
            state: self.state.clone(),
            sender: Some(sender),
            limits,
        };
        let task = tokio::spawn(async move {
            let outcome = timeout_at(deadline, async {
                let _permit = workers.acquire().await.map_err(|_| Failure::Upstream)?;
                backend.lookup(&owner.key).await.map(Arc::new)
            })
            .await
            .unwrap_or(Err(Failure::Upstream));
            owner.finish(outcome);
        });
        state.flights.insert(
            key.clone(),
            Flight {
                result: result.clone(),
                task: task.abort_handle(),
            },
        );
        Some(result)
    }

    pub async fn lookup(&self, key: Key, ingress_deadline: Instant) -> Result<Hit, Failure> {
        let limits = self.limits;
        let now = Instant::now();
        if ingress_deadline <= now {
            return Err(Failure::Deadline);
        }
        let deadline = ingress_deadline.min(now + Duration::from_millis(limits.client_ms));
        let (mut receiver, _permit, stale) = {
            let mut state = self.state.lock().unwrap();
            // CD may reuse a still-live checked entry, never the reverse.
            // A cold bypass continues to have its own worker and cache.
            if key.unchecked {
                let mut checked = key.clone();
                checked.unchecked = false;
                if let Some(entry) = state.cache.get(&checked)
                    && entry.eligible(limits)
                    && (entry.fresh() || entry.backoff().is_some())
                {
                    return Ok(entry.hit());
                }
            }
            if state
                .cache
                .get(&key)
                .is_some_and(|entry| !entry.eligible(limits))
            {
                state.remove(&key);
            }
            if let Some(reason) = state.failure(&key, Instant::now()) {
                return Err(reason);
            }
            let stale = state.cache.get(&key);
            if let Some(entry) = stale {
                if entry.fresh() {
                    let hit = entry.hit();
                    let answer = &entry.answer;
                    let remaining = answer
                        .ttl
                        .saturating_sub(answer.received.elapsed().as_secs() as u32);
                    if limits.prefetch_trigger > 0
                        && remaining <= limits.prefetch_trigger
                        && answer.ttl >= limits.prefetch_eligibility
                        && answer.diagnostic.is_none()
                        && answer.positive()
                        && entry.backoff().is_none()
                    {
                        self.start(&mut state, &key, true);
                    }
                    return Ok(hit);
                }
                if entry.backoff().is_some() {
                    return Ok(entry.hit());
                }
            }
            let stale = stale.map(Cached::hit);
            let Ok(permit) = self.waiters.try_acquire() else {
                return stale.ok_or(Failure::Busy);
            };
            let Some(rx) = self.start(&mut state, &key, false) else {
                return stale.ok_or(Failure::Busy);
            };
            (rx, permit, stale.is_some())
        };
        let until = if stale {
            deadline.min(now + Duration::from_millis(limits.stale_wait_ms))
        } else {
            deadline
        };
        let received = timeout_at(until, receiver.changed()).await;
        let result = match received {
            Ok(Ok(())) => receiver.borrow().clone().unwrap_or(Err(Failure::Upstream)),
            Ok(Err(_)) => Err(Failure::Upstream),
            Err(_) => Err(Failure::Deadline),
        };
        match result {
            Ok(answer) => Ok(Hit {
                answer,
                stale_ttl: None,
                cached: false,
            }),
            Err(err) => {
                if stale
                    && let Some(entry) = self.state.lock().unwrap().cache.get(&key)
                    && entry.eligible(limits)
                {
                    return Ok(entry.hit());
                }
                Err(err)
            }
        }
    }
}

#[cfg(test)]
#[path = "pool/tests.rs"]
mod tests;
