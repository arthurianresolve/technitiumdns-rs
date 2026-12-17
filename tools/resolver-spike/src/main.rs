mod adapter;
mod admission_trials;
mod cache;
mod cache_trials;
mod egress_trials;
#[cfg(feature = "encrypted")]
mod encrypted_peer;
#[cfg(feature = "encrypted")]
mod encrypted_trials;
mod outcome_trials;
mod peer;
mod route_trials;
#[cfg(feature = "validation")]
mod validation_trials;
mod worker;
mod worker_trials;

use std::future::{Future, poll_fn};
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use hickory_resolver::proto::{
    op::{Message, Query},
    rr::{Name, RData, RecordType, rdata::A},
};
use serde::Serialize;
use tokio::net::UdpSocket;
use tokio::sync::oneshot;
use tokio::task::JoinHandle;
use tokio::time::{Instant, sleep, timeout, timeout_at};

use adapter::{Adapter, LookupMode};
use peer::{HeldQuery, Observation, Peer};

const QUESTION: &str = "lab.example.com.";
const LOOKUP_BOUND: Duration = Duration::from_secs(3);
const CALLER_DEADLINE: Duration = Duration::from_millis(750);
const QUIET_WINDOW: Duration = Duration::from_millis(50);
const RELEASE_WINDOW: Duration = Duration::from_millis(120);
const ROUTES: [Route; 2] = [
    Route {
        source: Ipv4Addr::new(127, 0, 0, 21),
        peer: Ipv4Addr::new(127, 0, 0, 11),
    },
    Route {
        source: Ipv4Addr::new(127, 0, 0, 22),
        peer: Ipv4Addr::new(127, 0, 0, 12),
    },
];
const FIRST_ANSWER: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);
const SECOND_ANSWER: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 2);
const THIRD_ANSWER: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 3);

#[derive(Clone, Copy, Debug, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Backend {
    Hickory,
    Mock,
}

#[derive(Clone, Copy)]
pub struct Route {
    source: Ipv4Addr,
    peer: Ipv4Addr,
}

#[derive(Serialize)]
struct ViewTrial {
    case: &'static str,
    backend: Backend,
    first_held_view: usize,
    cold: [Vec<Observation>; 2],
    both_waiting_before_release: bool,
    cold_answers: [Ipv4Addr; 2],
    warm_answers: [Ipv4Addr; 2],
    warm_peer_requests: usize,
    swapped_peer_labels_rejected: bool,
}

#[derive(Serialize)]
struct CancellationTrial {
    backend: Backend,
    caller_deadline_ms: u128,
    caller_expired: bool,
    held_lookup: Vec<Observation>,
    address_attempts_before_expiry: usize,
    source_in_use_before_deadline: bool,
    peer_arrivals_after_expiry: Vec<Observation>,
    source_reusable_before_late_reply: bool,
    late_reply_observed_on_rebound_socket: Option<bool>,
    retry_pending_after_late_reply_sent: bool,
    retry_lookup: Vec<Observation>,
    retry_answer: Ipv4Addr,
}

#[derive(Serialize)]
struct SharingTrial {
    backend: Backend,
    first_caller_deadline_ms: u128,
    second_caller_deadline_ms: u128,
    first_caller_expired: bool,
    second_caller_polled_before_expiry: bool,
    peer_observations_before_expiry: Vec<Observation>,
    address_attempts_on_first_transaction: usize,
    address_attempts_on_second_transaction: usize,
    outstanding_socket_at_release: bool,
    late_caller_started_while_waiter_was_pending: bool,
    peer_observations_after_creator_expiry: Vec<Observation>,
    late_caller_created_distinct_transaction: bool,
    second_caller_answer: Ipv4Addr,
    late_caller_answer: Ipv4Addr,
    peer_requests_after_release: usize,
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let outer = std::env::args_os()
        .nth(1)
        .ok_or_else(|| io::Error::other("use tools/resolver-spike/run.sh"))?;
    if std::fs::read_link("/proc/self/ns/net")?.as_os_str() == outer {
        return Err(io::Error::other("probe requires a fresh network namespace").into());
    }
    match std::env::args().nth(2).as_deref() {
        Some("--admission") => {
            println!(
                "{}",
                serde_json::to_string_pretty(&admission_trials::run().await?)?
            );
            return Ok(());
        }
        Some("--egress") => {
            let record = std::env::args_os()
                .nth(3)
                .ok_or_else(|| io::Error::other("egress probe needs its coordination directory"))?;
            println!(
                "{}",
                serde_json::to_string_pretty(
                    &egress_trials::run(std::path::Path::new(&record)).await?
                )?
            );
            return Ok(());
        }
        Some("--stale") => {
            println!(
                "{}",
                serde_json::to_string_pretty(&cache_trials::wait::run().await?)?
            );
            return Ok(());
        }
        Some("--forwarding-views") => {
            let mut views = Vec::new();
            for backend in [Backend::Hickory, Backend::Mock] {
                views.push(
                    view_trial(
                        backend,
                        LookupMode::Forwarding,
                        "S05-VIEW-001",
                        [FIRST_ANSWER; 2],
                        [0, 1],
                    )
                    .await?,
                );
                for order in [[0, 1], [1, 0]] {
                    views.push(
                        view_trial(
                            backend,
                            LookupMode::Forwarding,
                            "S05-VIEW-002",
                            [FIRST_ANSWER, SECOND_ANSWER],
                            order,
                        )
                        .await?,
                    );
                }
            }
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "question": QUESTION, "mode": "forwarding", "views": views,
                }))?
            );
            return Ok(());
        }
        #[cfg(feature = "validation")]
        Some("--signed-stale") => {
            let directory = std::env::args_os().nth(3).ok_or_else(|| {
                io::Error::other("signed stale probe requires a coordination directory")
            })?;
            println!(
                "{}",
                serde_json::to_string_pretty(
                    &cache_trials::signed::run(std::path::Path::new(&directory)).await?
                )?
            );
            return Ok(());
        }
        #[cfg(feature = "validation")]
        Some("--daemon-peer") => {
            let args: Vec<_> = std::env::args().skip(3).collect();
            let [mode, scenario, folder] = args.as_slice() else {
                return Err(io::Error::other("expected mode, scenario and folder").into());
            };
            validation_trials::reference_peer::daemon_peer(mode, scenario, folder).await?;
            return Ok(());
        }
        #[cfg(feature = "validation")]
        Some("--reference-iterative-peer") => {
            let mut args = std::env::args().skip(3);
            let (Some(scenario), Some(anchor)) = (args.next(), args.next()) else {
                return Err(
                    io::Error::other("iterative peer requires a scenario and anchor").into(),
                );
            };
            if args.next().is_some() {
                return Err(io::Error::other("unexpected iterative peer argument").into());
            }
            validation_trials::reference_peer::serve_iterative(
                &scenario,
                std::path::Path::new(&anchor),
            )
            .await?;
            return Ok(());
        }
        #[cfg(feature = "validation")]
        Some("--reference-peer") => {
            let mut args = std::env::args().skip(3);
            let (Some(scenario), Some(anchor)) = (args.next(), args.next()) else {
                return Err(
                    io::Error::other("reference peer requires a scenario and anchor path").into(),
                );
            };
            let coordination = args.next();
            if args.next().is_some() {
                return Err(io::Error::other("unexpected reference peer argument").into());
            }
            validation_trials::reference_peer::serve(
                &scenario,
                std::path::Path::new(&anchor),
                coordination.as_deref().map(std::path::Path::new),
            )
            .await?;
            return Ok(());
        }
        #[cfg(feature = "validation")]
        Some("--prefetch") => {
            println!(
                "{}",
                serde_json::to_string(&validation_trials::sharing::prefetch_replay().await?)?
            );
            return Ok(());
        }
        #[cfg(feature = "validation")]
        Some("--sharing-clients") => {
            println!(
                "{}",
                serde_json::to_string(&validation_trials::sharing::run().await?)?
            );
            return Ok(());
        }
        #[cfg(feature = "validation")]
        Some("--client-validation") => {
            println!(
                "{}",
                serde_json::to_string(&validation_trials::client::run().await?)?
            );
            return Ok(());
        }
        #[cfg(feature = "validation")]
        Some("--forwarded-validation") => {
            println!(
                "{}",
                serde_json::to_string_pretty(&validation_trials::forwarded::run().await?)?
            );
            return Ok(());
        }
        #[cfg(feature = "validation")]
        Some("--production-validation") => {
            println!(
                "{}",
                serde_json::to_string_pretty(
                    &validation_trials::forwarded::production_trial().await?
                )?
            );
            return Ok(());
        }
        #[cfg(feature = "validation")]
        Some("--production-cache") => {
            println!(
                "{}",
                serde_json::to_string_pretty(
                    &validation_trials::forwarded::production_cache_trial().await?
                )?
            );
            return Ok(());
        }
        #[cfg(feature = "validation")]
        Some("--production-cache-expiry") => {
            println!(
                "{}",
                serde_json::to_string_pretty(
                    &validation_trials::forwarded::production_cache_expiry_trial().await?
                )?
            );
            return Ok(());
        }
        #[cfg(feature = "validation")]
        Some("--iterative-validation") => {
            println!(
                "{}",
                serde_json::to_string_pretty(&validation_trials::iterative::run().await?)?
            );
            return Ok(());
        }
        #[cfg(feature = "validation")]
        Some("--validation") => {
            println!(
                "{}",
                serde_json::to_string_pretty(&validation_trials::run().await?)?
            );
            return Ok(());
        }
        #[cfg(feature = "encrypted")]
        Some("--encrypted-reuse") => {
            println!(
                "{}",
                serde_json::to_string_pretty(&encrypted_trials::run_reuse().await?)?
            );
            return Ok(());
        }
        #[cfg(feature = "encrypted")]
        Some("--encrypted-cancel") => {
            println!(
                "{}",
                serde_json::to_string_pretty(&encrypted_trials::run_cancellation().await?)?
            );
            return Ok(());
        }
        #[cfg(feature = "encrypted")]
        Some("--encrypted") => {
            println!(
                "{}",
                serde_json::to_string_pretty(&encrypted_trials::run().await?)?
            );
            return Ok(());
        }
        Some(_) => return Err(io::Error::other("unsupported resolver probe mode").into()),
        None => {}
    }
    let mut views = Vec::new();
    let mut cancellations = Vec::new();
    let mut forwarding_cancellations = Vec::new();
    let mut sharing = Vec::new();
    let mut owned_workers = Vec::new();
    let mut forwarding_workers = Vec::new();
    let mut caches = Vec::new();
    let mut outcomes = Vec::new();
    let mut routes = Vec::new();
    for backend in [Backend::Hickory, Backend::Mock] {
        views.push(
            view_trial(
                backend,
                LookupMode::Iterative,
                "S05-VIEW-001",
                [FIRST_ANSWER; 2],
                [0, 1],
            )
            .await
            .map_err(|error| io::Error::other(format!("{backend:?} S05-VIEW-001: {error}")))?,
        );
        for order in [[0, 1], [1, 0]] {
            views.push(
                view_trial(
                    backend,
                    LookupMode::Iterative,
                    "S05-VIEW-002",
                    [FIRST_ANSWER, SECOND_ANSWER],
                    order,
                )
                .await
                .map_err(|error| {
                    io::Error::other(format!("{backend:?} S05-VIEW-002 {order:?}: {error}"))
                })?,
            );
        }
        cancellations.push(
            cancellation_trial(backend, LookupMode::Iterative)
                .await
                .map_err(|error| {
                    io::Error::other(format!("{backend:?} solitary cancellation: {error}"))
                })?,
        );
        forwarding_cancellations.push(
            cancellation_trial(backend, LookupMode::Forwarding)
                .await
                .map_err(|error| {
                    io::Error::other(format!("{backend:?} forwarding cancellation: {error}"))
                })?,
        );
        sharing.push(sharing_trial(backend).await.map_err(|error| {
            io::Error::other(format!("{backend:?} same-view deadlines: {error}"))
        })?);
        owned_workers.push(worker_trials::run(backend).await.map_err(|error| {
            io::Error::other(format!("{backend:?} worker-owned lookups: {error}"))
        })?);
        forwarding_workers.push(
            worker_trials::run_forwarding(backend)
                .await
                .map_err(|error| {
                    io::Error::other(format!("{backend:?} worker-owned forwarding: {error}"))
                })?,
        );
        caches.push(cache_trials::run(backend).await.map_err(|error| {
            io::Error::other(format!(
                "{backend:?} cache-first and stale lookups: {error}"
            ))
        })?);
        routes.push(route_trials::run(backend).await.map_err(|error| {
            io::Error::other(format!(
                "{backend:?} local and conditional forwarding: {error}"
            ))
        })?);
        outcomes.push(outcome_trials::run(backend).await.map_err(|error| {
            io::Error::other(format!("{backend:?} forwarding outcomes: {error}"))
        })?);
    }
    let report = serde_json::json!({"question": QUESTION, "warm_quiet_window_ms": QUIET_WINDOW.as_millis(),
                                    "source_release_window_ms": RELEASE_WINDOW.as_millis(),
                                    "views": views, "solitary_cancellation": cancellations,
                                    "forwarding_cancellation": {"case": "S05-SHARING-002", "trials": forwarding_cancellations},
                                    "forwarding_worker_owned_lookups": forwarding_workers,
                                    "same_view_deadlines": sharing, "worker_owned_lookups": owned_workers,
                                    "cache_first": caches, "local_and_forwarding": routes,
                                    "forwarding_outcomes": outcomes});
    println!("{}", serde_json::to_string_pretty(&report)?);
    Ok(())
}

fn start(adapter: &Arc<Adapter>, budget: Duration) -> JoinHandle<io::Result<Option<Ipv4Addr>>> {
    start_observed(adapter, budget, None)
}

fn start_observed(
    adapter: &Arc<Adapter>,
    budget: Duration,
    mut started: Option<oneshot::Sender<()>>,
) -> JoinHandle<io::Result<Option<Ipv4Addr>>> {
    let adapter = Arc::clone(adapter);
    let deadline = Instant::now() + budget;
    let query = Query::query(Name::from_ascii(QUESTION).unwrap(), RecordType::A);
    tokio::spawn(async move {
        let lookup = adapter.lookup(query);
        tokio::pin!(lookup);
        let lookup = poll_fn(|context| {
            let result = lookup.as_mut().poll(context);
            if let Some(started) = started.take() {
                let _ = started.send(());
            }
            result
        });
        match timeout_at(deadline, lookup).await {
            Ok(result) => result.map(Some),
            Err(_) => Ok(None),
        }
    })
}

async fn completed(call: JoinHandle<io::Result<Option<Ipv4Addr>>>) -> io::Result<Ipv4Addr> {
    let result = call.await.map_err(io::Error::other)??;
    result.ok_or_else(|| io::Error::other("lookup expired before a fixture answer"))
}

async fn view_trial(
    backend: Backend,
    mode: LookupMode,
    case: &'static str,
    answers: [Ipv4Addr; 2],
    order: [usize; 2],
) -> io::Result<ViewTrial> {
    let peers = [
        Peer::bind(ROUTES[0].peer).await?,
        Peer::bind(ROUTES[1].peer).await?,
    ];
    let adapters = [
        Arc::new(Adapter::for_mode(backend, ROUTES[0], mode)?),
        Arc::new(Adapter::for_mode(backend, ROUTES[1], mode)?),
    ];
    let [first, second] = order;
    let mut cold = [Vec::new(), Vec::new()];
    let first_call = start(&adapters[first], LOOKUP_BOUND);
    let first_query = timeout(
        LOOKUP_BOUND,
        peers[first].hold_query(&mut cold[first], mode),
    )
    .await??;
    let second_call = start(&adapters[second], LOOKUP_BOUND);
    let second_query = timeout(
        LOOKUP_BOUND,
        peers[second].hold_query(&mut cold[second], mode),
    )
    .await??;
    require(
        !first_call.is_finished() && !second_call.is_finished(),
        "both callers must wait before releasing either peer",
    )?;
    verify_cold(backend, mode, ROUTES, &cold)?;

    peers[first].release(&first_query, answers[first]).await?;
    peers[second]
        .release(&second_query, answers[second])
        .await?;
    let (a, b) = tokio::try_join!(completed(first_call), completed(second_call))
        .map_err(|error| io::Error::other(format!("cold views: {error}")))?;
    let cold_answers = if first == 0 { [a, b] } else { [b, a] };
    require(cold_answers == answers, "cold answers crossed policy views")?;

    let mut swapped = cold.clone();
    for (view, events) in swapped.iter_mut().enumerate() {
        for event in events {
            event.peer = ROUTES[1 - view].peer;
        }
    }
    require(
        verify_cold(backend, mode, ROUTES, &swapped).is_err(),
        "peer-swap control accepted",
    )?;

    let warm = async {
        let (a, b) = tokio::try_join!(
            completed(start(&adapters[0], LOOKUP_BOUND)),
            completed(start(&adapters[1], LOOKUP_BOUND))
        )?;
        sleep(QUIET_WINDOW).await;
        Ok::<_, io::Error>([a, b])
    };
    let (mut first_buf, mut second_buf) = ([0; 4096], [0; 4096]);
    let warm_answers = tokio::select! {
        biased;
        packet = peers[0].socket.recv_from(&mut first_buf) => { packet?; return Err(io::Error::other("warm view reached first peer")); }
        packet = peers[1].socket.recv_from(&mut second_buf) => { packet?; return Err(io::Error::other("warm view reached second peer")); }
        result = warm => result.map_err(|error| io::Error::other(format!("warm views: {error}")))?,
    };
    require(warm_answers == answers, "warm answers crossed policy views")?;

    Ok(ViewTrial {
        case,
        backend,
        first_held_view: first,
        cold,
        both_waiting_before_release: true,
        cold_answers,
        warm_answers,
        warm_peer_requests: 0,
        swapped_peer_labels_rejected: true,
    })
}

fn verify_cold(
    backend: Backend,
    mode: LookupMode,
    routes: [Route; 2],
    events: &[Vec<Observation>; 2],
) -> io::Result<()> {
    for (route, observations) in routes.into_iter().zip(events) {
        require(
            observations
                .iter()
                .all(|event| event.source == IpAddr::V4(route.source) && event.peer == route.peer),
            "observed source and peer do not identify the expected view",
        )?;
        let queries: Vec<_> = observations
            .iter()
            .map(|event| (event.question.as_str(), event.record_type.as_str()))
            .collect();
        let expected: &[(&str, &str)] = match (backend, mode) {
            (Backend::Hickory, LookupMode::Iterative) => &[
                ("com.", "NS"),
                ("example.com.", "NS"),
                (QUESTION, "NS"),
                (QUESTION, "A"),
            ],
            _ => &[(QUESTION, "A")],
        };
        require(
            queries == expected,
            "cold queries differ from the fixture workload",
        )?;
    }
    Ok(())
}

async fn cancellation_trial(backend: Backend, mode: LookupMode) -> io::Result<CancellationTrial> {
    let route = match mode {
        LookupMode::Iterative => ROUTES[0],
        LookupMode::Forwarding => ROUTES[1],
    };
    let peer = Peer::bind(route.peer).await?;
    let adapter = Arc::new(Adapter::for_mode(backend, route, mode)?);
    let mut held_lookup = Vec::new();
    let mut initial = start(&adapter, CALLER_DEADLINE);
    let first = timeout(CALLER_DEADLINE, peer.hold_query(&mut held_lookup, mode)).await??;
    require(
        held_lookup
            .iter()
            .all(|event| event.source == IpAddr::V4(route.source) && event.peer == route.peer),
        "held request reached the wrong peer or came from the wrong view",
    )?;
    require(
        try_rebind(first.remote)?.is_none() && !initial.is_finished(),
        "expected a held socket before the deadline",
    )?;
    let mut query = first;
    let mut address_attempts_before_expiry = 1;
    loop {
        tokio::select! {
            biased;
            request = peer.hold_query(&mut held_lookup, mode) => {
                let retry = request?;
                require(same_transaction(&query, &retry), "different transaction during a solitary lookup")?;
                require(try_rebind(retry.remote)?.is_none(), "expected a held retry socket before the deadline")?;
                query = retry;
                address_attempts_before_expiry += 1;
            }
            result = &mut initial => {
                require(result.map_err(io::Error::other)??.is_none(), "held request completed before its reply was released")?;
                break;
            }
        }
    }
    let mut peer_arrivals_after_expiry = Vec::new();
    let quiet_until = Instant::now() + QUIET_WINDOW;
    while let Ok(request) = timeout_at(
        quiet_until,
        peer.hold_query(&mut peer_arrivals_after_expiry, mode),
    )
    .await
    {
        let retry = request?;
        require(
            same_transaction(&query, &retry),
            "different transaction before the recovery lookup",
        )?;
        query = retry;
    }

    let witness = timeout(RELEASE_WINDOW, async {
        loop {
            if let Some(socket) = try_rebind(query.remote)? {
                break Ok::<_, io::Error>(socket);
            }
            sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .ok()
    .transpose()?;

    let mut retry_lookup = Vec::new();
    let mut retry = start(&adapter, LOOKUP_BOUND);
    let retry_query = tokio::select! {
        request = timeout(LOOKUP_BOUND, peer.hold_query(&mut retry_lookup, mode)) => request??,
        response = &mut retry => return Err(io::Error::other(format!("recovery returned without peer work: {response:?}"))),
    };
    require(
        retry_lookup
            .iter()
            .all(|event| event.source == IpAddr::V4(route.source) && event.peer == route.peer),
        "retry reached the wrong peer or came from the wrong view",
    )?;
    require(
        retry_query.remote != query.remote || !same_transaction(&query, &retry_query),
        "the retry reused the cancelled transaction",
    )?;

    // Send an answer distinct from the subsequent recovery answer.
    peer.release(&query, FIRST_ANSWER).await?;
    let late_reply_observed_on_rebound_socket = if let Some(socket) = witness.as_ref() {
        let mut bytes = [0; 4096];
        let (len, from) = timeout(LOOKUP_BOUND, socket.recv_from(&mut bytes)).await??;
        let received = Message::from_vec(&bytes[..len]).map_err(io::Error::other)?;
        require(
            from == SocketAddr::new(route.peer.into(), 53)
                && received.metadata.id == query.wire.metadata.id
                && received.queries == query.wire.queries
                && received.answers.len() == 1
                && received.answers[0].data == RData::A(A(FIRST_ANSWER)),
            "late reply did not reach the rebound port",
        )?;
        Some(true)
    } else {
        None
    };
    require(
        !retry.is_finished(),
        "the retry finished before its own reply",
    )?;
    let source_reusable_before_late_reply = witness.is_some();
    eprintln!(
        "{backend:?} expired; UDP port reusable before late reply: {source_reusable_before_late_reply}"
    );
    drop(witness);

    peer.release(&retry_query, SECOND_ANSWER).await?;
    let retry_answer = completed(retry)
        .await
        .map_err(|error| io::Error::other(format!("fresh lookup after cancellation: {error}")))?;
    require(
        retry_answer == SECOND_ANSWER,
        "retry exposed the first request's late answer",
    )?;

    Ok(CancellationTrial {
        backend,
        caller_deadline_ms: CALLER_DEADLINE.as_millis(),
        caller_expired: true,
        held_lookup,
        address_attempts_before_expiry,
        source_in_use_before_deadline: true,
        peer_arrivals_after_expiry,
        source_reusable_before_late_reply,
        late_reply_observed_on_rebound_socket,
        retry_pending_after_late_reply_sent: true,
        retry_lookup,
        retry_answer,
    })
}

async fn sharing_trial(backend: Backend) -> io::Result<SharingTrial> {
    let route = ROUTES[0];
    let peer = Peer::bind(route.peer).await?;
    let adapter = Arc::new(Adapter::new(backend, route)?);
    let mut observed = Vec::new();
    let mut short = start(&adapter, CALLER_DEADLINE);
    let mut first = timeout(CALLER_DEADLINE, peer.hold_address_query(&mut observed)).await??;
    let mut first_attempts = 1;
    let (mark, polled) = oneshot::channel();
    let long = start_observed(&adapter, LOOKUP_BOUND, Some(mark));
    timeout(CALLER_DEADLINE, polled)
        .await?
        .map_err(io::Error::other)?;
    require(
        !short.is_finished() && !long.is_finished(),
        "the callers did not overlap while the peer held a query",
    )?;
    let mut second = None;
    let mut second_attempts = 0;
    loop {
        tokio::select! {
            biased;
            request = peer.hold_address_query(&mut observed) => {
                let request = request?;
                if same_transaction(&first, &request) {
                    first = request;
                    first_attempts += 1;
                } else {
                    require(second.as_ref().is_none_or(|prior| same_transaction(prior, &request)), "a third transaction reached the shared peer")?;
                    second = Some(request);
                    second_attempts += 1;
                }
            }
            result = &mut short => {
                require(result.map_err(io::Error::other)??.is_none(), "short caller unexpectedly finished before release")?;
                break;
            }
        }
    }
    require(!long.is_finished(), "long caller ended before release")?;
    require(
        second.is_none() == matches!(backend, Backend::Hickory),
        "same-view transaction sharing changed",
    )?;
    require(
        observed
            .iter()
            .all(|event| event.source == IpAddr::V4(route.source) && event.peer == route.peer),
        "same-view requests reached the wrong peer or came from the wrong view",
    )?;
    let mut surviving_query = second.unwrap_or(first);
    require(
        try_rebind(surviving_query.remote)?.is_none(),
        "the surviving UDP transaction lost its socket",
    )?;
    let third = start(&adapter, LOOKUP_BOUND);
    let mut after_expiry = Vec::new();
    let wait = Instant::now() + CALLER_DEADLINE;
    let third_query = loop {
        let query = timeout_at(wait, peer.hold_address_query(&mut after_expiry)).await??;
        if same_transaction(&surviving_query, &query) {
            surviving_query = query;
        } else {
            break query;
        }
    };
    require(
        !long.is_finished() && !third.is_finished(),
        "the late caller and surviving waiter did not overlap",
    )?;
    require(
        after_expiry
            .iter()
            .all(|event| event.source == IpAddr::V4(route.source) && event.peer == route.peer),
        "the late caller reached the wrong peer or came from the wrong view",
    )?;
    peer.release(&surviving_query, SECOND_ANSWER).await?;
    peer.release(&third_query, THIRD_ANSWER).await?;
    let (answer, late_answer) = tokio::try_join!(completed(long), completed(third))?;
    require(
        answer == SECOND_ANSWER,
        "the long caller missed the held reply",
    )?;
    require(
        late_answer == THIRD_ANSWER,
        "the late caller missed its independent reply",
    )?;
    let mut bytes = [0; 4096];
    if let Ok(packet) = timeout(QUIET_WINDOW, peer.socket.recv_from(&mut bytes)).await {
        packet?;
        return Err(io::Error::other(
            "the same-view trial saw peer work after completion",
        ));
    }
    Ok(SharingTrial {
        backend,
        first_caller_deadline_ms: CALLER_DEADLINE.as_millis(),
        second_caller_deadline_ms: LOOKUP_BOUND.as_millis(),
        first_caller_expired: true,
        second_caller_polled_before_expiry: true,
        peer_observations_before_expiry: observed,
        address_attempts_on_first_transaction: first_attempts,
        address_attempts_on_second_transaction: second_attempts,
        outstanding_socket_at_release: true,
        late_caller_started_while_waiter_was_pending: true,
        peer_observations_after_creator_expiry: after_expiry,
        late_caller_created_distinct_transaction: true,
        second_caller_answer: answer,
        late_caller_answer: late_answer,
        peer_requests_after_release: 0,
    })
}

fn same_transaction(left: &HeldQuery, right: &HeldQuery) -> bool {
    left.remote.ip() == right.remote.ip()
        && left.wire.metadata.id == right.wire.metadata.id
        && left.wire.queries == right.wire.queries
}

fn try_rebind(address: SocketAddr) -> io::Result<Option<UdpSocket>> {
    match std::net::UdpSocket::bind(address) {
        Ok(socket) => {
            socket.set_nonblocking(true)?;
            UdpSocket::from_std(socket).map(Some)
        }
        Err(error) if error.kind() == io::ErrorKind::AddrInUse => Ok(None),
        Err(error) => Err(error),
    }
}

fn require(condition: bool, message: &'static str) -> io::Result<()> {
    if condition {
        Ok(())
    } else {
        Err(io::Error::other(message))
    }
}
