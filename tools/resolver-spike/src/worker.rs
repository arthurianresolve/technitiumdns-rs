use std::collections::HashMap;
use std::io;
use std::net::Ipv4Addr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use hickory_resolver::proto::op::Query;
use serde::Serialize;
use tokio::sync::{oneshot, watch};
use tokio::time::{Instant, timeout_at};

use crate::adapter::Adapter;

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

type Answer = Result<Ipv4Addr, Failure>;

pub struct Limits {
    pub workers: usize,
    pub waiters: usize,
    pub worker_budget: Duration,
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
struct Key {
    view: usize,
    query: Query,
}

struct Flight {
    cancel: Option<oneshot::Sender<()>>,
    reply: watch::Receiver<Option<Answer>>,
    waiters: usize,
}

#[derive(Default)]
struct State {
    work: HashMap<Key, Flight>,
    counts: Counts,
}

pub struct Workers {
    adapters: Vec<Arc<Adapter>>,
    limits: Limits,
    state: Arc<Mutex<State>>,
}

impl Workers {
    pub fn new(adapters: Vec<Arc<Adapter>>, limits: Limits) -> Self {
        Self {
            adapters,
            limits,
            state: Arc::new(Mutex::new(State::default())),
        }
    }

    pub fn admit(&self, view: usize, query: Query, deadline: Instant) -> Result<Ticket, Failure> {
        let adapter = self.adapters.get(view).ok_or(Failure::UnknownView)?;
        let key = Key { view, query };
        let mut state = self.state.lock().unwrap();
        if Instant::now() >= deadline {
            return Err(Failure::CallerDeadline);
        }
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
            if state.work.len() >= self.limits.workers {
                return Err(Failure::WorkerLimit);
            }
            let (send_cancel, cancel) = oneshot::channel();
            let (send_reply, reply) = watch::channel(None);
            state.work.insert(
                key.clone(),
                Flight {
                    cancel: Some(send_cancel),
                    reply: reply.clone(),
                    waiters: 1,
                },
            );
            state.counts.started += 1;
            state.counts.workers = state.work.len();
            state.counts.peak_workers = state.counts.peak_workers.max(state.counts.workers);
            let owner = Owner {
                key: key.clone(),
                state: Arc::clone(&self.state),
                reply: Some(send_reply),
            };
            tokio::spawn(run_lookup(
                owner,
                Arc::clone(adapter),
                cancel,
                Instant::now() + self.limits.worker_budget,
            ));
            reply
        };
        state.counts.waiters += 1;
        state.counts.peak_waiters = state.counts.peak_waiters.max(state.counts.waiters);
        Ok(Ticket {
            key,
            deadline,
            state: Arc::clone(&self.state),
            reply,
        })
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
}

impl Ticket {
    pub async fn wait(mut self) -> Answer {
        let reply = timeout_at(self.deadline, self.reply.wait_for(Option::is_some)).await;
        if Instant::now() >= self.deadline {
            return Err(Failure::CallerDeadline);
        }
        reply
            .map_err(|_| Failure::CallerDeadline)?
            .map_err(|_| Failure::WorkerStopped)?
            .as_ref()
            .cloned()
            .ok_or(Failure::WorkerStopped)?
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
    fn finish(&mut self, answer: Answer) {
        let Some(reply) = self.reply.take() else {
            return;
        };
        let mut state = self.state.lock().unwrap();
        match answer {
            Err(Failure::Cancelled) => state.counts.cancelled += 1,
            Err(Failure::WorkerDeadline) => state.counts.expired += 1,
            Err(Failure::WorkerStopped) => state.counts.stopped += 1,
            _ => state.counts.completed += 1,
        }
        // Remove the entry before making the terminal result visible to waiters.
        state.work.remove(&self.key);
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
    deadline: Instant,
) {
    let query = owner.key.query.clone();
    let lookup = async {
        if Instant::now() >= deadline {
            return Err(Failure::WorkerDeadline);
        }
        match timeout_at(deadline, adapter.lookup(query)).await {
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
}
