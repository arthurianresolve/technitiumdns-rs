use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::time::Duration;

use hickory_resolver::proto::{
    op::Query,
    rr::{Name, RecordType},
};
use serde::Serialize;
use tokio::time::{Instant, sleep, timeout};

use crate::adapter::{Adapter, LookupMode};
use crate::peer::{Observation, Peer};
use crate::worker::{Counts, Failure, Limits, Ticket, Workers};
use crate::{Backend, FIRST_ANSWER, QUIET_WINDOW, ROUTES, SECOND_ANSWER, require};

const QUEUE_SIZE: usize = 50;
const WAIT_BOUND: Duration = Duration::from_secs(8);
const CALLER_BUDGET: Duration = Duration::from_secs(15);
const WORKER_BUDGET: Duration = Duration::from_secs(4);
const JOIN_DEADLINE: Duration = Duration::from_millis(100);

#[derive(Serialize)]
pub struct Report {
    mode: &'static str,
    trials: Vec<Trial>,
}

#[derive(Serialize)]
struct Trial {
    case: &'static str,
    backend: Backend,
    active_view: usize,
    held_peer: Observation,
    capacity: Counts,
    active_at_capacity: usize,
    queued_at_capacity: usize,
    excluded_view_rejected: bool,
    distinct_name_rejected: bool,
    excess_waiter_rejected: bool,
    same_key_waiter_timed_out: bool,
    retained_after_last_held_waiter: Counts,
    active_after_last_held_waiter: usize,
    queued_after_last_held_waiter: usize,
    peer_requests_at_capacity: usize,
    drained_names: Vec<String>,
    after_drain: Counts,
    retry_peer: Observation,
    retry_answer: Ipv4Addr,
    after_retry: Counts,
}

pub async fn run() -> io::Result<Report> {
    let mut trials = Vec::new();
    for backend in [Backend::Hickory, Backend::Mock] {
        for active_view in [0, 1] {
            trials.push(trial(backend, active_view).await?);
        }
    }
    Ok(Report {
        mode: "bounded-forwarding-admission",
        trials,
    })
}

fn name(index: usize) -> Name {
    Name::from_ascii(format!("held{index}.lab.example.com.")).unwrap()
}

fn question(index: usize) -> Query {
    Query::query(name(index), RecordType::A)
}

fn answer(result: Result<Ipv4Addr, Failure>) -> io::Result<Ipv4Addr> {
    result.map_err(io::Error::other)
}

fn verify_route(observed: &Observation, view: usize) -> io::Result<()> {
    let route = ROUTES[view];
    require(
        observed.source == IpAddr::V4(route.source)
            && observed.peer == route.peer
            && observed.record_type == "A",
        "bounded admission lookup reached the wrong peer or source",
    )
}

async fn quiet(peer: &Peer) -> io::Result<()> {
    let mut buffer = [0; 4096];
    if let Ok(result) = timeout(QUIET_WINDOW, peer.socket.recv_from(&mut buffer)).await {
        result?;
        return Err(io::Error::other(
            "bounded admission sent a peer request during the quiet window",
        ));
    }
    Ok(())
}

async fn wait_idle(workers: &Workers) -> io::Result<()> {
    timeout(WAIT_BOUND, async {
        while workers.counts().workers != 0 {
            sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .map_err(io::Error::other)
}

async fn trial(backend: Backend, active_view: usize) -> io::Result<Trial> {
    let excluded_view = 1 - active_view;
    let peers = [
        Peer::bind(ROUTES[0].peer).await?,
        Peer::bind(ROUTES[1].peer).await?,
    ];
    let adapters = ROUTES
        .into_iter()
        .map(|route| Adapter::for_mode(backend, route, LookupMode::Forwarding).map(Arc::new))
        .collect::<io::Result<_>>()?;
    let workers = Workers::new(
        adapters,
        Limits {
            workers: 1,
            queue: QUEUE_SIZE,
            waiters: QUEUE_SIZE + 2,
            worker_budget: WORKER_BUDGET,
            stale_wait: Duration::ZERO,
            retain_after_last_waiter: true,
        },
        None,
    );
    let deadline = Instant::now() + CALLER_BUDGET;
    let held_ticket = workers
        .admit(active_view, question(0), deadline)
        .map_err(io::Error::other)?;
    let mut held_observations = Vec::new();
    let held = timeout(
        WAIT_BOUND,
        peers[active_view].hold_forwarded_name(&mut held_observations, &name(0)),
    )
    .await??;
    let [held_peer] = held_observations.as_slice() else {
        return Err(io::Error::other(
            "bounded admission did not observe one held peer query",
        ));
    };
    verify_route(held_peer, active_view)?;
    let mut queued = HashMap::<String, Ticket>::new();
    for index in 1..=QUEUE_SIZE {
        let query = question(index);
        let ticket = workers
            .admit(active_view, query, deadline)
            .map_err(io::Error::other)?;
        queued.insert(name(index).to_ascii(), ticket);
    }
    let capacity = workers.counts();
    let (active_at_capacity, queued_at_capacity) = workers.occupancy();
    require(
        capacity.workers == QUEUE_SIZE + 1
            && capacity.waiters == QUEUE_SIZE + 1
            && capacity.peak_workers == QUEUE_SIZE + 1
            && (active_at_capacity, queued_at_capacity) == (1, QUEUE_SIZE),
        "bounded admission did not reach one active worker and fifty queued keys",
    )?;

    let excluded_view_rejected = matches!(
        workers.admit(excluded_view, question(0), deadline),
        Err(Failure::WorkerLimit)
    );
    let distinct_name_rejected = matches!(
        workers.admit(active_view, question(QUEUE_SIZE + 1), deadline),
        Err(Failure::WorkerLimit)
    );
    require(
        excluded_view_rejected && distinct_name_rejected && workers.counts() == capacity,
        "bounded admission accepted overflow or changed accounting after rejection",
    )?;

    let same_key = workers
        .admit(active_view, question(0), Instant::now() + JOIN_DEADLINE)
        .map_err(io::Error::other)?;
    let excess_waiter_rejected = matches!(
        workers.admit(active_view, question(0), deadline),
        Err(Failure::WaiterLimit)
    );
    let same_key_waiter_timed_out = matches!(same_key.wait().await, Err(Failure::CallerDeadline));
    drop(held_ticket);
    let retained_after_last_held_waiter = workers.counts();
    let (active_after_last_held_waiter, queued_after_last_held_waiter) = workers.occupancy();
    require(
        excess_waiter_rejected
            && same_key_waiter_timed_out
            && retained_after_last_held_waiter.workers == QUEUE_SIZE + 1
            && retained_after_last_held_waiter.waiters == QUEUE_SIZE
            && (active_after_last_held_waiter, queued_after_last_held_waiter) == (1, QUEUE_SIZE),
        "bounded admission did not retain the worker after its last caller left",
    )?;
    quiet(&peers[active_view]).await?;
    quiet(&peers[excluded_view]).await?;

    let addresses = [FIRST_ANSWER, SECOND_ANSWER];
    peers[active_view]
        .release(&held, addresses[active_view])
        .await?;
    let mut drained_names = Vec::new();
    for _ in 1..=QUEUE_SIZE {
        let mut observed = Vec::new();
        let request = timeout(
            WAIT_BOUND,
            peers[active_view].hold_forwarded_any(&mut observed),
        )
        .await??;
        let [peer] = observed.as_slice() else {
            return Err(io::Error::other(
                "bounded admission did not observe one queued peer query",
            ));
        };
        verify_route(peer, active_view)?;
        let observed_name = request.wire.queries[0].name().to_ascii();
        let ticket = queued.remove(&observed_name).ok_or_else(|| {
            io::Error::other("bounded admission repeated or invented a queued name")
        })?;
        peers[active_view]
            .release(&request, addresses[active_view])
            .await?;
        let received = answer(
            timeout(WAIT_BOUND, ticket.wait())
                .await
                .map_err(io::Error::other)?,
        )?;
        require(
            received == addresses[active_view],
            "bounded admission queued caller got the wrong answer",
        )?;
        drained_names.push(observed_name);
    }
    require(
        queued.is_empty(),
        "bounded admission left an unserved queue entry",
    )?;
    wait_idle(&workers).await?;
    let after_drain = workers.counts();
    require(
        workers.occupancy() == (0, 0) && after_drain.waiters == 0,
        "bounded admission retained a task or waiter after draining",
    )?;
    let retry = workers
        .admit(excluded_view, question(0), deadline)
        .map_err(io::Error::other)?;
    let mut retry_observations = Vec::new();
    let retried = timeout(
        WAIT_BOUND,
        peers[excluded_view].hold_forwarded_name(&mut retry_observations, &name(0)),
    )
    .await??;
    let [retry_peer] = retry_observations.as_slice() else {
        return Err(io::Error::other(
            "bounded admission did not observe one retry peer query",
        ));
    };
    verify_route(retry_peer, excluded_view)?;
    peers[excluded_view]
        .release(&retried, addresses[excluded_view])
        .await?;
    let retry_answer = answer(
        timeout(WAIT_BOUND, retry.wait())
            .await
            .map_err(io::Error::other)?,
    )?;
    quiet(&peers[active_view]).await?;
    quiet(&peers[excluded_view]).await?;
    let after_retry = workers.counts();
    require(
        retry_answer == addresses[excluded_view]
            && workers.occupancy() == (0, 0)
            && after_retry.workers == 0
            && after_retry.waiters == 0
            && after_retry.peak_workers == QUEUE_SIZE + 1
            && after_retry.peak_waiters == QUEUE_SIZE + 2,
        "bounded admission retry or peak accounting differs",
    )?;
    drained_names.sort_unstable();
    Ok(Trial {
        case: "S05-ADMISSION-001",
        backend,
        active_view,
        held_peer: held_peer.clone(),
        capacity,
        active_at_capacity,
        queued_at_capacity,
        excluded_view_rejected,
        distinct_name_rejected,
        excess_waiter_rejected,
        same_key_waiter_timed_out,
        retained_after_last_held_waiter,
        active_after_last_held_waiter,
        queued_after_last_held_waiter,
        peer_requests_at_capacity: 0,
        drained_names,
        after_drain,
        retry_peer: retry_peer.clone(),
        retry_answer,
        after_retry,
    })
}
