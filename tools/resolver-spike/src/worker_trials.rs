use std::io;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::time::Duration;

use hickory_resolver::proto::{
    op::{Message, Query},
    rr::{Name, RecordType},
};
use serde::Serialize;
use tokio::time::{Instant, sleep, timeout, timeout_at};

use crate::adapter::{Adapter, LookupMode};
use crate::peer::{Observation, Peer};
use crate::worker::{Counts, Failure, Limits, Workers};
use crate::{
    Backend, CALLER_DEADLINE, FIRST_ANSWER, LOOKUP_BOUND, QUESTION, QUIET_WINDOW, ROUTES,
    SECOND_ANSWER, THIRD_ANSWER, require, same_transaction, try_rebind,
};

const WORKER_BUDGET: Duration = Duration::from_secs(3);
const SHORT_WORKER_BUDGET: Duration = Duration::from_millis(350);

#[derive(Serialize)]
pub struct Report {
    backend: Backend,
    worker_limit: usize,
    waiter_limit: usize,
    owned_join: JoinTrial,
    all_waiters_left: CancellationTrial,
    worker_deadline: DeadlineTrial,
    warm_at_capacity: WarmTrial,
}

#[derive(Serialize)]
pub struct ForwardingReport {
    backend: Backend,
    #[serde(rename = "S05-SHARING-001")]
    owned_join: JoinTrial,
    #[serde(rename = "S05-SHARING-002")]
    all_waiters_left: CancellationTrial,
}

#[derive(Serialize)]
struct JoinTrial {
    admitted_before_expiry: Counts,
    rejected_distinct_name: &'static str,
    rejected_distinct_view: &'static str,
    rejected_excess_waiter: &'static str,
    creator_expired: bool,
    after_creator_expired: Counts,
    after_late_join: Counts,
    one_peer_transaction: bool,
    held_lookup: Vec<Observation>,
    original_and_late_waiter_answers: [Ipv4Addr; 2],
    after_completion: Counts,
    orphaned_slot_control_rejected: bool,
    recovered_view_lookup: Vec<Observation>,
    recovered_view_answer: Ipv4Addr,
}

#[derive(Serialize)]
struct CancellationTrial {
    after_first_left: Counts,
    rejected_join_before_worker_cleanup: bool,
    rejected_new_work_before_worker_cleanup: bool,
    after_cleanup: Counts,
    source_reusable_before_late_reply: bool,
    late_reply_observed_on_rebound_socket: bool,
    old_lookup: Vec<Observation>,
    retry_lookup: Vec<Observation>,
    retry_answer: Ipv4Addr,
    after_retry: Counts,
}

#[derive(Serialize)]
struct DeadlineTrial {
    worker_budget_ms: u128,
    worker_expired: bool,
    old_lookup: Vec<Observation>,
    old_source_reusable: bool,
    old_result_observed_during_new_worker: Counts,
    recovery_lookup: Vec<Observation>,
    recovery_answer: Ipv4Addr,
    after_recovery: Counts,
    zero_budget_peer_requests: usize,
}

#[derive(Serialize)]
struct WarmTrial {
    prime_lookup: Vec<Observation>,
    cold_lookup_at_limit: Vec<Observation>,
    warm_hit_before_capacity: Ipv4Addr,
    warm_view_outcome_at_capacity: &'static str,
    warm_peer_requests_at_capacity: usize,
    warm_hit_after_capacity: Ipv4Addr,
    warm_peer_requests_when_allowed: usize,
}

pub async fn run(backend: Backend) -> io::Result<Report> {
    Ok(Report {
        backend,
        worker_limit: 1,
        waiter_limit: 2,
        owned_join: owned_join(backend, LookupMode::Iterative).await?,
        all_waiters_left: all_waiters_left(backend, LookupMode::Iterative).await?,
        worker_deadline: worker_deadline(backend).await?,
        warm_at_capacity: warm_at_capacity(backend).await?,
    })
}

pub async fn run_forwarding(backend: Backend) -> io::Result<ForwardingReport> {
    Ok(ForwardingReport {
        backend,
        owned_join: owned_join(backend, LookupMode::Forwarding).await?,
        all_waiters_left: all_waiters_left(backend, LookupMode::Forwarding).await?,
    })
}

fn workers(backend: Backend, budget: Duration, mode: LookupMode) -> io::Result<Workers> {
    let adapters = ROUTES
        .into_iter()
        .map(|route| Adapter::for_mode(backend, route, mode).map(Arc::new))
        .collect::<io::Result<_>>()?;
    Ok(Workers::new(
        adapters,
        Limits {
            workers: 1,
            queue: 0,
            waiters: 2,
            worker_budget: budget,
            stale_wait: Duration::ZERO,
            retain_after_last_waiter: false,
        },
        None,
    ))
}

fn question(name: &str) -> Query {
    Query::query(Name::from_ascii(name).unwrap(), RecordType::A)
}

fn answer(result: Result<Ipv4Addr, Failure>) -> io::Result<Ipv4Addr> {
    result.map_err(io::Error::other)
}

fn expect_counts(counts: &Counts, workers: usize, waiters: usize) -> io::Result<()> {
    if counts.workers == workers && counts.waiters == waiters {
        Ok(())
    } else {
        Err(io::Error::other(format!(
            "expected {workers} workers and {waiters} waiters, observed {counts:?}"
        )))
    }
}

fn verify_route(view: usize, observed: &[Observation]) -> io::Result<()> {
    let route = ROUTES[view];
    require(
        observed
            .iter()
            .all(|event| event.source == IpAddr::V4(route.source) && event.peer == route.peer),
        "worker lookup reached the wrong peer or came from the wrong view",
    )
}

async fn quiet(peer: &Peer, duration: Duration) -> io::Result<()> {
    let mut buffer = [0; 4096];
    if let Ok(result) = timeout(duration, peer.socket.recv_from(&mut buffer)).await {
        result?;
        return Err(io::Error::other(
            "unexpected peer request in the quiet window",
        ));
    }
    Ok(())
}

async fn owned_join(backend: Backend, mode: LookupMode) -> io::Result<JoinTrial> {
    let peer = Peer::bind(ROUTES[0].peer).await?;
    let other_peer = Peer::bind(ROUTES[1].peer).await?;
    let workers = workers(backend, WORKER_BUDGET, mode)?;
    let query = question(QUESTION);
    require(
        matches!(
            workers.admit(0, query.clone(), Instant::now()),
            Err(Failure::CallerDeadline)
        ),
        "accepted a caller whose deadline had already expired",
    )?;
    require(
        workers.counts() == Counts::default(),
        "an expired admission changed worker accounting",
    )?;
    let first = workers
        .admit(0, query.clone(), Instant::now() + CALLER_DEADLINE)
        .map_err(io::Error::other)?;
    let mut held_lookup = Vec::new();
    let mut held = timeout(LOOKUP_BOUND, peer.hold_query(&mut held_lookup, mode)).await??;
    let deadline = Instant::now() + LOOKUP_BOUND;
    require(
        matches!(
            workers.admit(0, question("distinct.lab.example.com."), deadline),
            Err(Failure::WorkerLimit)
        ),
        "a distinct query bypassed the worker bound",
    )?;
    require(
        matches!(
            workers.admit(1, query.clone(), deadline),
            Err(Failure::WorkerLimit)
        ),
        "a different view bypassed the worker bound",
    )?;
    let second = workers
        .admit(0, query.clone(), deadline)
        .map_err(io::Error::other)?;
    require(
        matches!(
            workers.admit(0, query.clone(), deadline),
            Err(Failure::WaiterLimit)
        ),
        "an excess waiter bypassed the waiter bound",
    )?;
    let admitted_before_expiry = workers.counts();
    expect_counts(&admitted_before_expiry, 1, 2)?;

    let first = first.wait();
    tokio::pin!(first);
    loop {
        tokio::select! {
            biased;
            request = peer.hold_query(&mut held_lookup, mode) => {
                let retry = request?;
                require(same_transaction(&held, &retry), "joining started independent upstream work")?;
                held = retry;
            }
            other = quiet(&other_peer, LOOKUP_BOUND) => {
                other?;
                return Err(io::Error::other("caller did not expire while work was held"));
            }
            result = &mut first => {
                require(matches!(result, Err(Failure::CallerDeadline)), "initiating caller did not expire")?;
                break;
            }
        }
    }

    let after_creator_expired = workers.counts();
    expect_counts(&after_creator_expired, 1, 1)?;
    let third = workers
        .admit(0, query.clone(), Instant::now() + LOOKUP_BOUND)
        .map_err(io::Error::other)?;
    let after_late_join = workers.counts();
    expect_counts(&after_late_join, 1, 2)?;
    require(
        after_late_join.started == 1,
        "late caller started another worker",
    )?;
    let quiet_until = Instant::now() + QUIET_WINDOW;
    while let Ok(request) = timeout_at(quiet_until, peer.hold_query(&mut held_lookup, mode)).await {
        let retry = request?;
        require(
            same_transaction(&held, &retry),
            "late caller opened a second upstream transaction",
        )?;
        held = retry;
    }
    verify_route(0, &held_lookup)?;
    peer.release(&held, SECOND_ANSWER).await?;
    let (a, b) = tokio::join!(second.wait(), third.wait());
    let waiter_answers = [answer(a)?, answer(b)?];
    require(
        waiter_answers == [SECOND_ANSWER; 2],
        "same-view waiters received different answers",
    )?;
    let after_completion = workers.counts();
    expect_counts(&after_completion, 0, 0)?;
    require(
        after_completion.peak_workers == 1 && after_completion.peak_waiters == 2,
        "worker and waiter peaks differ from the observed bounds",
    )?;
    // Keep application answers untouched and inject the exact Q025 slot leak.
    let mut orphaned = after_completion.clone();
    orphaned.workers = 1;
    require(
        expect_counts(&orphaned, 0, 0).is_err(),
        "orphaned worker slot control passed",
    )?;
    quiet(&other_peer, QUIET_WINDOW).await?;

    let mut recovered_view_lookup = Vec::new();
    let recovery = workers
        .admit(1, query, Instant::now() + LOOKUP_BOUND)
        .map_err(io::Error::other)?;
    let request = timeout(
        LOOKUP_BOUND,
        other_peer.hold_query(&mut recovered_view_lookup, mode),
    )
    .await??;
    verify_route(1, &recovered_view_lookup)?;
    other_peer.release(&request, THIRD_ANSWER).await?;
    let recovered_view_answer = answer(recovery.wait().await)?;
    require(
        recovered_view_answer == THIRD_ANSWER,
        "released admission slot did not recover the other view",
    )?;
    expect_counts(&workers.counts(), 0, 0)?;

    Ok(JoinTrial {
        admitted_before_expiry,
        rejected_distinct_name: "worker_limit",
        rejected_distinct_view: "worker_limit",
        rejected_excess_waiter: "waiter_limit",
        creator_expired: true,
        after_creator_expired,
        after_late_join,
        one_peer_transaction: true,
        held_lookup,
        original_and_late_waiter_answers: waiter_answers,
        after_completion,
        orphaned_slot_control_rejected: true,
        recovered_view_lookup,
        recovered_view_answer,
    })
}

async fn warm_at_capacity(backend: Backend) -> io::Result<WarmTrial> {
    let cold_peer = Peer::bind(ROUTES[0].peer).await?;
    let warm_peer = Peer::bind(ROUTES[1].peer).await?;
    let workers = workers(backend, WORKER_BUDGET, LookupMode::Iterative)?;
    let query = question(QUESTION);
    let prime = workers
        .admit(1, query.clone(), Instant::now() + LOOKUP_BOUND)
        .map_err(io::Error::other)?;
    let mut prime_lookup = Vec::new();
    let prime_query = timeout(
        LOOKUP_BOUND,
        warm_peer.hold_address_query(&mut prime_lookup),
    )
    .await??;
    verify_route(1, &prime_lookup)?;
    warm_peer.release(&prime_query, THIRD_ANSWER).await?;
    require(
        answer(prime.wait().await)? == THIRD_ANSWER,
        "warm view priming failed",
    )?;

    let warm_hit_before_capacity = warm_hit(&workers, &warm_peer, query.clone()).await?;
    let cold = workers
        .admit(0, query.clone(), Instant::now() + LOOKUP_BOUND)
        .map_err(io::Error::other)?;
    let mut cold_lookup_at_limit = Vec::new();
    let held = timeout(
        LOOKUP_BOUND,
        cold_peer.hold_address_query(&mut cold_lookup_at_limit),
    )
    .await??;
    verify_route(0, &cold_lookup_at_limit)?;
    require(
        matches!(
            workers.admit(1, query.clone(), Instant::now() + LOOKUP_BOUND),
            Err(Failure::WorkerLimit)
        ),
        "the adapter admission behavior for a warm view changed",
    )?;
    quiet(&warm_peer, QUIET_WINDOW).await?;
    cold_peer.release(&held, FIRST_ANSWER).await?;
    require(
        answer(cold.wait().await)? == FIRST_ANSWER,
        "held cold lookup did not recover",
    )?;
    let warm_hit_after_capacity = warm_hit(&workers, &warm_peer, query).await?;
    expect_counts(&workers.counts(), 0, 0)?;
    Ok(WarmTrial {
        prime_lookup,
        cold_lookup_at_limit,
        warm_hit_before_capacity,
        warm_view_outcome_at_capacity: "worker_limit",
        warm_peer_requests_at_capacity: 0,
        warm_hit_after_capacity,
        warm_peer_requests_when_allowed: 0,
    })
}

async fn warm_hit(workers: &Workers, peer: &Peer, query: Query) -> io::Result<Ipv4Addr> {
    let hit = workers
        .admit(1, query, Instant::now() + LOOKUP_BOUND)
        .map_err(io::Error::other)?;
    let cached = async {
        let address = answer(hit.wait().await)?;
        sleep(QUIET_WINDOW).await;
        Ok::<_, io::Error>(address)
    };
    let mut buf = [0; 4096];
    let address = tokio::select! {
        biased;
        packet = peer.socket.recv_from(&mut buf) => { packet?; return Err(io::Error::other("warm view reached its peer")); }
        result = cached => result?,
    };
    require(
        address == THIRD_ANSWER,
        "warm answer did not stay in its view",
    )?;
    Ok(address)
}

async fn wait_for_cleanup(workers: &Workers) -> io::Result<()> {
    timeout(LOOKUP_BOUND, async {
        while workers.counts().workers != 0 {
            sleep(Duration::from_millis(1)).await;
        }
    })
    .await?;
    Ok(())
}

async fn all_waiters_left(backend: Backend, mode: LookupMode) -> io::Result<CancellationTrial> {
    let peer = Peer::bind(ROUTES[0].peer).await?;
    let workers = workers(backend, WORKER_BUDGET, mode)?;
    let query = question(QUESTION);
    let deadline = Instant::now() + LOOKUP_BOUND;
    let first = workers
        .admit(0, query.clone(), deadline)
        .map_err(io::Error::other)?;
    let mut old_lookup = Vec::new();
    let held = timeout(LOOKUP_BOUND, peer.hold_query(&mut old_lookup, mode)).await??;
    let second = workers
        .admit(0, query.clone(), deadline)
        .map_err(io::Error::other)?;
    drop(first);
    let after_first_left = workers.counts();
    expect_counts(&after_first_left, 1, 1)?;
    require(
        try_rebind(held.remote)?.is_none(),
        "work ended while a waiter remained",
    )?;
    drop(second);
    expect_counts(&workers.counts(), 1, 0)?;
    require(
        matches!(
            workers.admit(0, query.clone(), deadline),
            Err(Failure::Cancelling)
        ),
        "a waiter joined while the old worker was cancelling",
    )?;
    require(
        matches!(
            workers.admit(1, query.clone(), deadline),
            Err(Failure::WorkerLimit)
        ),
        "a cancelling worker released its slot before cleanup",
    )?;
    wait_for_cleanup(&workers).await?;
    let after_cleanup = workers.counts();
    expect_counts(&after_cleanup, 0, 0)?;
    require(
        after_cleanup.cancelled == 1,
        "worker cancellation was not recorded",
    )?;
    verify_route(0, &old_lookup)?;
    let rebound = try_rebind(held.remote)?
        .ok_or_else(|| io::Error::other("cancelled worker still owns its UDP port"))?;
    peer.release(&held, FIRST_ANSWER).await?;
    let mut buf = [0; 4096];
    let (length, remote) = timeout(LOOKUP_BOUND, rebound.recv_from(&mut buf)).await??;
    let late = Message::from_vec(&buf[..length]).map_err(io::Error::other)?;
    require(
        remote.ip() == IpAddr::V4(peer.ip)
            && remote.port() == 53
            && late.metadata.id == held.wire.metadata.id
            && late.queries == held.wire.queries,
        "late reply was not observed on the rebound port",
    )?;
    drop(rebound);
    quiet(&peer, QUIET_WINDOW).await?;

    let retry = workers
        .admit(0, query, Instant::now() + LOOKUP_BOUND)
        .map_err(io::Error::other)?;
    let mut retry_lookup = Vec::new();
    let request = timeout(LOOKUP_BOUND, peer.hold_query(&mut retry_lookup, mode)).await??;
    verify_route(0, &retry_lookup)?;
    peer.release(&request, SECOND_ANSWER).await?;
    let retry_answer = answer(retry.wait().await)?;
    require(
        retry_answer == SECOND_ANSWER,
        "retry returned a cancelled generation's answer",
    )?;
    let after_retry = workers.counts();
    expect_counts(&after_retry, 0, 0)?;
    Ok(CancellationTrial {
        after_first_left,
        rejected_join_before_worker_cleanup: true,
        rejected_new_work_before_worker_cleanup: true,
        after_cleanup,
        source_reusable_before_late_reply: true,
        late_reply_observed_on_rebound_socket: true,
        old_lookup,
        retry_lookup,
        retry_answer,
        after_retry,
    })
}

async fn worker_deadline(backend: Backend) -> io::Result<DeadlineTrial> {
    let peer = Peer::bind(ROUTES[0].peer).await?;
    let workers = workers(backend, SHORT_WORKER_BUDGET, LookupMode::Iterative)?;
    let query = question(QUESTION);
    let first = workers
        .admit(0, query.clone(), Instant::now() + LOOKUP_BOUND)
        .map_err(io::Error::other)?;
    let mut old_lookup = Vec::new();
    let held = timeout(
        SHORT_WORKER_BUDGET,
        peer.hold_address_query(&mut old_lookup),
    )
    .await??;
    wait_for_cleanup(&workers).await?;
    verify_route(0, &old_lookup)?;
    expect_counts(&workers.counts(), 0, 1)?;
    require(
        try_rebind(held.remote)?.is_some(),
        "expired worker still owns its UDP port",
    )?;

    // Read the old, timed-out result only after a new worker owns the same key.
    let recovery = workers
        .admit(0, query, Instant::now() + LOOKUP_BOUND)
        .map_err(io::Error::other)?;
    let mut recovery_lookup = Vec::new();
    let request = timeout(
        SHORT_WORKER_BUDGET,
        peer.hold_address_query(&mut recovery_lookup),
    )
    .await??;
    verify_route(0, &recovery_lookup)?;
    require(
        matches!(first.wait().await, Err(Failure::WorkerDeadline)),
        "caller did not see the worker deadline",
    )?;
    let old_result_observed_during_new_worker = workers.counts();
    expect_counts(&old_result_observed_during_new_worker, 1, 1)?;
    peer.release(&request, THIRD_ANSWER).await?;
    let recovery_answer = answer(recovery.wait().await)?;
    require(
        recovery_answer == THIRD_ANSWER,
        "the expired generation affected its replacement",
    )?;
    let after_recovery = workers.counts();
    expect_counts(&after_recovery, 0, 0)?;
    require(
        after_recovery.expired == 1 && after_recovery.cancelled == 0,
        "worker deadline and cancellation were conflated",
    )?;
    let zero_budget = self::workers(backend, Duration::ZERO, LookupMode::Iterative)?;
    let excluded = zero_budget
        .admit(0, question(QUESTION), Instant::now() + LOOKUP_BOUND)
        .map_err(io::Error::other)?;
    require(
        matches!(excluded.wait().await, Err(Failure::WorkerDeadline)),
        "zero-budget worker accessed the backend",
    )?;
    expect_counts(&zero_budget.counts(), 0, 0)?;
    quiet(&peer, QUIET_WINDOW).await?;

    Ok(DeadlineTrial {
        worker_budget_ms: SHORT_WORKER_BUDGET.as_millis(),
        worker_expired: true,
        old_lookup,
        old_source_reusable: true,
        old_result_observed_during_new_worker,
        recovery_lookup,
        recovery_answer,
        after_recovery,
        zero_budget_peer_requests: 0,
    })
}
