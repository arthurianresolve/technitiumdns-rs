use std::collections::HashMap;
use std::io;
use std::net::Ipv4Addr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use hickory_resolver::proto::op::Query;
use hickory_resolver::proto::rr::Name;
use serde::Serialize;
use tokio::sync::{Semaphore, oneshot, watch};
use tokio::time::{Instant, timeout_at};

use crate::adapter::{Adapter, LookupAnswer};
use crate::cache::{Cache, Entry, Hit, Refresh, Reply};

#[derive(Clone, Debug)]
pub enum Failure {
    UnknownView,
    CallerDeadline,
    WorkerDeadline,
    WorkerLimit,
    WaiterLimit,
    Cancelling,
    Cancelled,
    WorkerStopped,
    Upstream(Arc<io::Error>),
}

impl std::fmt::Display for Failure {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnknownView => out.write_str("unknown resolver view"),
            Self::CallerDeadline => out.write_str("caller deadline expired"),
            Self::WorkerDeadline => out.write_str("worker deadline expired"),
            Self::WorkerLimit => out.write_str("resolver worker limit reached"),
            Self::WaiterLimit => out.write_str("resolver waiter limit reached"),
            Self::Cancelling => out.write_str("matching resolver worker is cancelling"),
            Self::Cancelled => out.write_str("resolver worker cancelled"),
            Self::WorkerStopped => out.write_str("resolver worker stopped without a reply"),
            Self::Upstream(error) => write!(out, "resolver lookup failed: {error}"),
        }
    }
}

impl std::error::Error for Failure {}

type Answer = Result<Reply, Failure>;
type BackendAnswer = Result<LookupAnswer, Failure>;

pub struct Limits {
    pub workers: usize,
    pub queue: usize,
    pub waiters: usize,
    pub worker_budget: Duration,
    pub stale_wait: Duration,
    pub retain_after_last_waiter: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct Counts {
    pub workers: usize,
    pub waiters: usize,
    pub peak_workers: usize,
    pub peak_waiters: usize,
    pub started: usize,
    pub completed: usize,
    pub cancelled: usize,
    pub expired: usize,
    pub stopped: usize,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub(crate) struct Key {
    view: usize,
    query: Query,
}

struct Flight {
    cancel: Option<oneshot::Sender<()>>,
    reply: watch::Receiver<Option<Answer>>,
    waiters: usize,
    retain_refresh: bool,
}

struct Prefetch {
    zone: Name,
    eligibility: u32,
    trigger: u32,
}

#[derive(Default)]
struct State {
    work: HashMap<Key, Flight>,
    counts: Counts,
    cache: Option<Cache>,
    prefetch: HashMap<usize, Prefetch>,
}

pub struct Workers {
    adapters: Vec<Arc<Adapter>>,
    limits: Limits,
    permits: Arc<Semaphore>,
    retain_fills: bool,
    state: Arc<Mutex<State>>,
}

impl Workers {
    pub fn new(adapters: Vec<Arc<Adapter>>, limits: Limits, cache: Option<Cache>) -> Self {
        Self {
            adapters,
            permits: Arc::new(Semaphore::new(limits.workers)),
            limits,
            retain_fills: false,
            state: Arc::new(Mutex::new(State {
                cache,
                ..State::default()
            })),
        }
    }

    /// The caller can leave a cacheable miss while its bounded owner completes.
    /// Queued callers and direct non-cacheable lookups still release normally.
    #[cfg(feature = "validation")]
    pub fn retain_cache_fills(mut self) -> Self {
        self.retain_fills = true;
        self
    }

    #[cfg(feature = "validation")]
    pub fn set_prefetch(
        &self,
        view: usize,
        zone: Name,
        eligibility: u32,
        trigger: u32,
    ) -> io::Result<()> {
        if view >= self.adapters.len() || eligibility < 2 {
            return Err(io::Error::other("invalid prefetch view or eligibility"));
        }
        let mut state = self.state.lock().unwrap();
        if trigger == 0 {
            state.prefetch.remove(&view);
        } else {
            state.prefetch.insert(
                view,
                Prefetch {
                    zone,
                    eligibility,
                    trigger,
                },
            );
        }
        Ok(())
    }

    pub fn admit(&self, view: usize, query: Query, deadline: Instant) -> Result<Ticket, Failure> {
        let key = Key { view, query };
        let mut state = self.state.lock().unwrap();
        self.check_caller(view, deadline)?;
        self.attach(&mut state, key, deadline)
    }

    pub async fn resolve(&self, view: usize, query: Query, deadline: Instant) -> Answer {
        let (ticket, stale_wait) = {
            let key = Key { view, query };
            let mut state = self.state.lock().unwrap();
            self.check_caller(view, deadline)?;
            match state.cache.as_mut().and_then(|cache| cache.read(&key)) {
                Some(Hit::Fresh(mut reply)) => {
                    // The view, cache and flight are checked under one registry lock.
                    // A fresh hit never waits or consumes a caller slot, even at capacity.
                    if let Some(policy) = state.prefetch.get(&view)
                        && reply.ttl <= policy.trigger
                        && policy.zone.zone_of(key.query.name())
                        && state
                            .cache
                            .as_ref()
                            .is_some_and(|cache| cache.may_prefetch(&key, policy.eligibility))
                    {
                        reply.refresh = Some(self.retain_refresh(&mut state, key));
                    }
                    return Ok(reply);
                }
                Some(Hit::Stale {
                    mut reply,
                    in_backoff,
                }) => {
                    let waiting = if !in_backoff && !self.limits.stale_wait.is_zero() {
                        let refresh = if state.work.contains_key(&key) {
                            Refresh::Joined
                        } else {
                            Refresh::Started
                        };
                        self.attach(&mut state, key.clone(), deadline)
                            .ok()
                            .map(|ticket| (ticket, refresh))
                    } else {
                        None
                    };
                    if let Some((ticket, refresh)) = waiting {
                        (ticket, Some(refresh))
                    } else {
                        reply.refresh = Some(if in_backoff {
                            Refresh::FailureBackoff
                        } else {
                            self.retain_refresh(&mut state, key)
                        });
                        return Ok(reply);
                    }
                }
                None => {
                    let ticket = self.attach(&mut state, key, deadline)?;
                    if self.retain_fills
                        && state.cache.is_some()
                        && let Some(flight) = state.work.get_mut(&ticket.key)
                    {
                        flight.retain_refresh = true;
                    }
                    (ticket, None)
                }
            }
        };
        match stale_wait {
            Some(refresh) => self.wait_for_refresh(ticket, refresh).await,
            None => ticket.wait_reply().await,
        }
    }

    async fn wait_for_refresh(&self, mut ticket: Ticket, refresh: Refresh) -> Answer {
        let wait_until = (Instant::now() + self.limits.stale_wait).min(ticket.deadline);
        let answer = ticket.answer_by(wait_until).await;
        if Instant::now() >= ticket.deadline {
            return Err(Failure::CallerDeadline);
        }
        if let Some(Ok(reply)) = answer {
            return Ok(reply);
        }
        if let Some(reply) = self.stale_after_wait(&ticket, refresh) {
            return Ok(reply);
        }
        match answer {
            Some(answer) => answer,
            None => ticket.wait_reply().await,
        }
    }

    fn stale_after_wait(&self, ticket: &Ticket, refresh: Refresh) -> Option<Reply> {
        let mut state = self.state.lock().unwrap();
        match state.cache.as_mut()?.read(&ticket.key)? {
            Hit::Fresh(reply) => Some(reply),
            Hit::Stale {
                mut reply,
                in_backoff,
            } => {
                reply.refresh = Some(if in_backoff {
                    Refresh::FailureBackoff
                } else if let Some(flight) = state.work.get_mut(&ticket.key)
                    && flight.cancel.is_some()
                    && flight.reply.same_channel(&ticket.reply)
                {
                    flight.retain_refresh = true;
                    refresh
                } else {
                    Refresh::Deferred
                });
                Some(reply)
            }
        }
    }

    pub fn cache_entry(&self, view: usize, query: Query) -> Option<Entry> {
        self.state
            .lock()
            .unwrap()
            .cache
            .as_ref()?
            .get(&Key { view, query })
    }

    fn check_caller(&self, view: usize, deadline: Instant) -> Result<(), Failure> {
        self.adapters.get(view).ok_or(Failure::UnknownView)?;
        if Instant::now() >= deadline {
            Err(Failure::CallerDeadline)
        } else {
            Ok(())
        }
    }

    fn attach(&self, state: &mut State, key: Key, deadline: Instant) -> Result<Ticket, Failure> {
        if state.counts.waiters >= self.limits.waiters {
            return Err(Failure::WaiterLimit);
        }
        let reply = if let Some(flight) = state.work.get_mut(&key) {
            if flight.cancel.is_none() {
                return Err(Failure::Cancelling);
            }
            flight.waiters += 1;
            flight.reply.clone()
        } else {
            self.start(state, key.clone(), 1, false)?
        };
        state.counts.waiters += 1;
        state.counts.peak_waiters = state.counts.peak_waiters.max(state.counts.waiters);
        Ok(Ticket {
            key,
            deadline,
            state: Arc::clone(&self.state),
            reply,
            retain_after_last_waiter: self.limits.retain_after_last_waiter,
        })
    }

    fn retain_refresh(&self, state: &mut State, key: Key) -> Refresh {
        if let Some(flight) = state.work.get_mut(&key) {
            if flight.cancel.is_none() {
                return Refresh::Deferred;
            }
            flight.retain_refresh = true;
            return Refresh::Joined;
        }
        match self.start(state, key, 0, true) {
            Ok(_) => Refresh::Started,
            Err(_) => Refresh::Deferred,
        }
    }

    fn start(
        &self,
        state: &mut State,
        key: Key,
        waiters: usize,
        retain_refresh: bool,
    ) -> Result<watch::Receiver<Option<Answer>>, Failure> {
        if state.work.len() >= self.limits.workers.saturating_add(self.limits.queue) {
            return Err(Failure::WorkerLimit);
        }
        let adapter = Arc::clone(&self.adapters[key.view]);
        let (send_cancel, cancel) = oneshot::channel();
        let (send_reply, reply) = watch::channel(None);
        state.work.insert(
            key.clone(),
            Flight {
                cancel: Some(send_cancel),
                reply: reply.clone(),
                waiters,
                retain_refresh,
            },
        );
        state.counts.started += 1;
        state.counts.workers = state.work.len();
        state.counts.peak_workers = state.counts.peak_workers.max(state.counts.workers);
        let owner = Owner {
            key,
            state: Arc::clone(&self.state),
            reply: Some(send_reply),
        };
        tokio::spawn(run_lookup(
            owner,
            adapter,
            cancel,
            Arc::clone(&self.permits),
            self.limits.worker_budget,
        ));
        Ok(reply)
    }

    pub fn occupancy(&self) -> (usize, usize) {
        let total = self.state.lock().unwrap().work.len();
        let active = self.limits.workers - self.permits.available_permits();
        (active.min(total), total.saturating_sub(active))
    }

    pub fn counts(&self) -> Counts {
        self.state.lock().unwrap().counts.clone()
    }
}

pub struct Ticket {
    key: Key,
    deadline: Instant,
    state: Arc<Mutex<State>>,
    reply: watch::Receiver<Option<Answer>>,
    retain_after_last_waiter: bool,
}

impl Ticket {
    pub async fn wait(self) -> Result<Ipv4Addr, Failure> {
        self.wait_reply().await?.data.address().ok_or_else(|| {
            Failure::Upstream(Arc::new(io::Error::other(
                "resolver response needs an IPv4 answer",
            )))
        })
    }

    async fn wait_reply(mut self) -> Answer {
        let reply = self.answer_by(self.deadline).await;
        if Instant::now() >= self.deadline {
            return Err(Failure::CallerDeadline);
        }
        reply.unwrap_or(Err(Failure::CallerDeadline))
    }

    async fn answer_by(&mut self, deadline: Instant) -> Option<Answer> {
        timeout_at(deadline, self.reply.wait_for(Option::is_some))
            .await
            .ok()
            .map(|result| match result {
                Ok(reply) => reply
                    .as_ref()
                    .cloned()
                    .unwrap_or(Err(Failure::WorkerStopped)),
                Err(_) => Err(Failure::WorkerStopped),
            })
    }
}

impl Drop for Ticket {
    fn drop(&mut self) {
        let mut state = self.state.lock().unwrap();
        state.counts.waiters -= 1;
        if let Some(flight) = state.work.get_mut(&self.key)
            && flight.reply.same_channel(&self.reply)
        {
            flight.waiters -= 1;
            if flight.waiters == 0
                && !flight.retain_refresh
                && !self.retain_after_last_waiter
                && let Some(cancel) = flight.cancel.take()
            {
                let _ = cancel.send(());
            }
        }
    }
}

struct Owner {
    key: Key,
    state: Arc<Mutex<State>>,
    reply: Option<watch::Sender<Option<Answer>>>,
}

impl Owner {
    fn finish(&mut self, answer: BackendAnswer) {
        let Some(reply) = self.reply.take() else {
            return;
        };
        let mut state = self.state.lock().unwrap();
        let cancelled = state
            .work
            .remove(&self.key)
            .is_some_and(|flight| flight.cancel.is_none());
        let answer = if cancelled {
            Err(Failure::Cancelled)
        } else {
            answer.and_then(|mut answer| {
                let generation = state
                    .cache
                    .as_mut()
                    .map(|cache| cache.publish(&self.key, &mut answer))
                    .transpose()
                    .map_err(|error| Failure::Upstream(Arc::new(error)))?
                    .flatten();
                Ok(Reply::upstream(answer, generation))
            })
        };
        if matches!(answer, Err(Failure::WorkerDeadline | Failure::Upstream(_)))
            && let Some(cache) = &mut state.cache
        {
            cache.refresh_failed(&self.key);
        }
        match answer {
            Err(Failure::Cancelled) => state.counts.cancelled += 1,
            Err(Failure::WorkerDeadline) => state.counts.expired += 1,
            Err(Failure::WorkerStopped) => state.counts.stopped += 1,
            _ => state.counts.completed += 1,
        }
        // Publish cache state and release the worker slot as one registry update.
        state.counts.workers = state.work.len();
        drop(state);
        reply.send_replace(Some(answer));
    }
}

impl Drop for Owner {
    fn drop(&mut self) {
        self.finish(Err(Failure::WorkerStopped));
    }
}

async fn run_lookup(
    mut owner: Owner,
    adapter: Arc<Adapter>,
    mut cancel: oneshot::Receiver<()>,
    permits: Arc<Semaphore>,
    budget: Duration,
) {
    let permit = tokio::select! {
        biased;
        _ = &mut cancel => {
            owner.finish(Err(Failure::Cancelled));
            return;
        }
        acquired = permits.acquire_owned() => match acquired {
            Ok(permit) => permit,
            Err(_) => {
                owner.finish(Err(Failure::WorkerStopped));
                return;
            }
        }
    };
    let deadline = Instant::now() + budget;
    let query = owner.key.query.clone();
    let lookup = async {
        if Instant::now() >= deadline {
            return Err(Failure::WorkerDeadline);
        }
        match timeout_at(deadline, adapter.lookup_answer(query)).await {
            Ok(result) if Instant::now() < deadline => {
                result.map_err(|error| Failure::Upstream(Arc::new(error)))
            }
            _ => Err(Failure::WorkerDeadline),
        }
    };
    let answer = tokio::select! {
        biased;
        _ = &mut cancel => Err(Failure::Cancelled),
        result = lookup => result,
    };
    owner.finish(answer);
    drop(permit);
}

#[cfg(test)]
mod tests {
    use std::num::NonZeroUsize;

    use hickory_resolver::proto::{
        op::ResponseCode,
        rr::{Record, RecordType, rdata::SOA},
    };

    use super::*;
    use crate::adapter::{AnswerData, NegativeAnswer};
    use crate::cache::Clock;

    #[test]
    fn negative_replacement_and_zero_ttl_are_scoped_to_the_view() {
        let query = Query::query(Name::from_ascii("child.example.").unwrap(), RecordType::A);
        let first = Key {
            view: 0,
            query: query.clone(),
        };
        let second = Key { view: 1, query };
        let clock = Arc::new(Clock::default());
        let mut cache = Cache::new(Arc::clone(&clock), NonZeroUsize::new(2).unwrap(), 20, 10);
        let address = Ipv4Addr::new(192, 0, 2, 1);
        let mut positive = LookupAnswer {
            data: AnswerData::Address { address },
            ttl: 60,
        };
        cache.publish(&first, &mut positive).unwrap();
        cache.publish(&second, &mut positive).unwrap();
        assert!(cache.may_prefetch(&first, 60));
        assert!(!cache.may_prefetch(&first, 61));
        cache.refresh_failed(&first);
        assert!(!cache.may_prefetch(&first, 60));
        assert!(cache.may_prefetch(&second, 60));
        clock.advance(10);
        assert!(cache.may_prefetch(&first, 60));

        let authority = Record::from_rdata(
            Name::from_ascii("example.").unwrap(),
            2,
            SOA::new(Name::root(), Name::root(), 1, 60, 60, 600, 2),
        );
        let mut negative = LookupAnswer {
            data: AnswerData::Negative {
                negative: Arc::new(NegativeAnswer {
                    rcode: ResponseCode::NXDomain,
                    soa: Some(authority),
                }),
            },
            ttl: 2,
        };
        cache.publish(&first, &mut negative).unwrap();
        assert!(!cache.may_prefetch(&first, 2));
        assert!(
            matches!(cache.read(&first), Some(Hit::Fresh(reply)) if reply.data == negative.data)
        );
        clock.advance(2);
        assert!(
            matches!(cache.read(&first), Some(Hit::Stale { reply, .. }) if reply.data == negative.data)
        );

        let mut uncached = LookupAnswer {
            data: AnswerData::Negative {
                negative: Arc::new(NegativeAnswer {
                    rcode: ResponseCode::NXDomain,
                    soa: None,
                }),
            },
            ttl: 0,
        };
        assert_eq!(cache.publish(&first, &mut uncached).unwrap(), None);
        assert!(cache.read(&first).is_none());
        assert!(
            matches!(cache.read(&second), Some(Hit::Fresh(reply)) if reply.data == positive.data)
        );
    }
}
