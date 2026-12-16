use std::io;
use std::net::Ipv4Addr;
use std::num::NonZeroUsize;
use std::sync::Arc;
use std::time::Duration;

use hickory_resolver::proto::{
    op::{Edns, Message, OpCode, Query, ResponseCode},
    rr::{
        Name, RData, Record, RecordType,
        rdata::{
            A, SOA,
            opt::{EdnsCode, EdnsOption},
        },
    },
};
use serde::Serialize;
use tokio::task::JoinHandle;
use tokio::time::{Instant, sleep, timeout};

use crate::adapter::{Adapter, AnswerData, NegativeAnswer};
use crate::cache::{Cache, Clock, Entry, Refresh, Reply, Source};
use crate::peer::{Observation, Peer};
use crate::worker::{Failure, Limits, Workers};
use crate::{
    Backend, FIRST_ANSWER, LOOKUP_BOUND, QUESTION, QUIET_WINDOW, ROUTES, SECOND_ANSWER,
    THIRD_ANSWER, require,
};

#[cfg(feature = "validation")]
pub mod signed;
pub mod wait;

const STALE_WINDOW: u64 = 10;
const FAILURE_RECHECK: u64 = 5;
const EDE_OPTION: u16 = 15;
const STALE_ANSWER: u16 = 3;
const STALE_NXDOMAIN: u16 = 19;

#[derive(Serialize)]
pub struct Report {
    backend: Backend,
    warm_at_capacity: WarmTrial,
    late_refresh: LateTrial,
    failed_refresh: FailureTrial,
}

#[derive(Serialize)]
struct WarmTrial {
    prime_peer_queries: Vec<Observation>,
    held_peer_queries: Vec<Observation>,
    reply: Reply,
    warm_peer_requests: usize,
    stale_with_refresh_deferred: Reply,
    deferred_peer_requests: usize,
    workers: usize,
    waiters: usize,
    other_view_miss_rejected: bool,
}

#[derive(Serialize)]
struct LateTrial {
    original: Entry,
    prime_peer_queries: Vec<Observation>,
    stale: Reply,
    stale_wire_with_edns: WireAnswer,
    stale_wire_without_edns: WireAnswer,
    repeated_stale: Reply,
    refresh_workers: usize,
    refresh_waiters: usize,
    refresh_peer_queries: Vec<Observation>,
    published: Entry,
    next_read: Reply,
    next_read_peer_requests: usize,
    lost_refresh_control_rejected: bool,
}

#[derive(Serialize)]
struct FailureTrial {
    early_stale: Reply,
    failed_refresh_peer_queries: Vec<Observation>,
    after_failure: Entry,
    stale_during_backoff: Reply,
    backoff_peer_requests: usize,
    at_stale_limit_waited_for_peer: bool,
    recovery_peer_queries: Vec<Observation>,
    recovered: Reply,
}

#[derive(Debug, PartialEq, Eq, Serialize)]
struct WireAnswer {
    #[serde(flatten)]
    data: AnswerData,
    ttl: u32,
    ede: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    ede_text: Option<String>,
    authenticated_data: bool,
}

pub async fn run(backend: Backend) -> io::Result<Report> {
    Ok(Report {
        backend,
        warm_at_capacity: warm_at_capacity(backend).await?,
        late_refresh: late_refresh(backend).await?,
        failed_refresh: failed_refresh(backend).await?,
    })
}

fn cached_workers(backend: Backend) -> io::Result<(Arc<Workers>, Arc<Clock>)> {
    let adapters = ROUTES
        .into_iter()
        .map(|route| Adapter::with_response_cache(backend, route, 0).map(Arc::new))
        .collect::<io::Result<_>>()?;
    let clock = Arc::new(Clock::default());
    let cache = Cache::new(
        Arc::clone(&clock),
        NonZeroUsize::new(4).unwrap(),
        STALE_WINDOW,
        FAILURE_RECHECK,
    );
    let limits = Limits {
        workers: 1,
        queue: 0,
        waiters: 2,
        worker_budget: LOOKUP_BOUND,
        stale_wait: Duration::ZERO,
        retain_after_last_waiter: false,
    };
    Ok((Arc::new(Workers::new(adapters, limits, Some(cache))), clock))
}

fn question() -> Query {
    Query::query(Name::from_ascii(QUESTION).unwrap(), RecordType::A)
}

fn start(workers: &Arc<Workers>, view: usize) -> JoinHandle<Result<Reply, Failure>> {
    start_query(workers, view, question(), LOOKUP_BOUND)
}

fn start_query(
    workers: &Arc<Workers>,
    view: usize,
    query: Query,
    budget: Duration,
) -> JoinHandle<Result<Reply, Failure>> {
    let workers = Arc::clone(workers);
    let deadline = Instant::now() + budget;
    tokio::spawn(async move { workers.resolve(view, query, deadline).await })
}

async fn completed(lookup: JoinHandle<Result<Reply, Failure>>) -> io::Result<Reply> {
    lookup
        .await
        .map_err(io::Error::other)?
        .map_err(io::Error::other)
}

fn entry(workers: &Workers, view: usize) -> io::Result<Entry> {
    workers
        .cache_entry(view, question())
        .ok_or_else(|| io::Error::other("probe cache entry is missing"))
}

async fn idle(workers: &Workers) -> io::Result<()> {
    timeout(LOOKUP_BOUND, async {
        while workers.counts().workers != 0 {
            sleep(Duration::from_millis(1)).await;
        }
    })
    .await?;
    Ok(())
}

async fn load(
    workers: &Arc<Workers>,
    view: usize,
    peer: &Peer,
    address: Ipv4Addr,
    ttl: u32,
) -> io::Result<Vec<Observation>> {
    let lookup = start(workers, view);
    let mut observed = Vec::new();
    let held = timeout(LOOKUP_BOUND, peer.hold_address_query(&mut observed)).await??;
    peer.release_with_ttl(&held, address, ttl).await?;
    let response = completed(lookup).await?;
    require(
        response.data.address() == Some(address)
            && response.source == Source::Upstream
            && response.ttl == ttl,
        "cache prime did not return the controlled upstream data",
    )?;
    verify_peer(view, &observed)?;
    Ok(observed)
}

fn verify_peer(view: usize, observed: &[Observation]) -> io::Result<()> {
    let route = ROUTES[view];
    require(
        observed
            .iter()
            .all(|event| event.peer == route.peer && event.source == route.source),
        "cache trial reached the wrong peer or came from the wrong view",
    )
}

async fn read_quietly(
    workers: &Workers,
    view: usize,
    peer: &Peer,
    query: Query,
) -> io::Result<Reply> {
    let lookup = async {
        let reply = workers
            .resolve(view, query, Instant::now() + LOOKUP_BOUND)
            .await
            .map_err(io::Error::other)?;
        sleep(QUIET_WINDOW).await;
        Ok::<_, io::Error>(reply)
    };
    let mut buffer = [0; 4096];
    tokio::select! {
        biased;
        packet = peer.socket.recv_from(&mut buffer) => { packet?; Err(io::Error::other("cache read unexpectedly sent a peer request")) }
        reply = lookup => reply,
    }
}

async fn warm_at_capacity(backend: Backend) -> io::Result<WarmTrial> {
    let (workers, clock) = cached_workers(backend)?;
    let cold_peer = Peer::bind(ROUTES[0].peer).await?;
    let warm_peer = Peer::bind(ROUTES[1].peer).await?;
    let prime_peer_queries = load(&workers, 1, &warm_peer, THIRD_ANSWER, 60).await?;
    clock.advance(3);

    let cold = start(&workers, 0);
    let mut held_peer_queries = Vec::new();
    let held = timeout(
        LOOKUP_BOUND,
        cold_peer.hold_address_query(&mut held_peer_queries),
    )
    .await??;
    verify_peer(0, &held_peer_queries)?;
    let before = workers.counts();
    require(
        before.workers == 1 && before.waiters == 1 && !cold.is_finished(),
        "worker capacity is not held",
    )?;
    let other_view_miss_rejected = matches!(
        workers
            .resolve(
                1,
                Query::query(
                    Name::from_ascii("cold.lab.example.com.").unwrap(),
                    RecordType::A
                ),
                Instant::now() + LOOKUP_BOUND
            )
            .await,
        Err(Failure::WorkerLimit)
    );
    require(
        other_view_miss_rejected,
        "a different cold key bypassed worker admission",
    )?;
    let reply = read_quietly(&workers, 1, &warm_peer, question()).await?;
    require(
        reply.data.address() == Some(THIRD_ANSWER)
            && reply.source == Source::FreshCache
            && reply.ttl == 57
            && reply.generation == Some(1),
        "warm answer lost its view, generation or remaining TTL",
    )?;
    clock.advance(57);
    let stale_with_refresh_deferred = read_quietly(&workers, 1, &warm_peer, question()).await?;
    require(
        stale_with_refresh_deferred
            == Reply {
                ttl: 30,
                source: Source::StaleCache,
                refresh: Some(Refresh::Deferred),
                ..reply.clone()
            },
        "stale answer bypassed worker admission instead of deferring its refresh",
    )?;
    require(
        before == workers.counts() && !cold.is_finished(),
        "cache hit consumed or released an admission slot",
    )?;
    cold_peer.release(&held, FIRST_ANSWER).await?;
    require(
        completed(cold).await?.data.address() == Some(FIRST_ANSWER),
        "held cold lookup received the warm view answer",
    )?;
    Ok(WarmTrial {
        prime_peer_queries,
        held_peer_queries,
        reply,
        warm_peer_requests: 0,
        stale_with_refresh_deferred,
        deferred_peer_requests: 0,
        workers: before.workers,
        waiters: before.waiters,
        other_view_miss_rejected,
    })
}

async fn late_refresh(backend: Backend) -> io::Result<LateTrial> {
    let (workers, clock) = cached_workers(backend)?;
    let peer = Peer::bind(ROUTES[0].peer).await?;
    let prime_peer_queries = load(&workers, 0, &peer, FIRST_ANSWER, 2).await?;
    let original = entry(&workers, 0)?;
    require(
        original.expires_at == 2 && original.stale_until == 12 && original.generation == 1,
        "prime cache lifetime differs",
    )?;
    clock.advance(2);

    let stale = workers
        .resolve(0, question(), Instant::now() + LOOKUP_BOUND)
        .await
        .map_err(io::Error::other)?;
    require(
        stale.source == Source::StaleCache
            && stale.refresh == Some(Refresh::Started)
            && stale.data.address() == Some(FIRST_ANSWER)
            && stale.generation == Some(original.generation),
        "first stale read did not start a retained refresh",
    )?;
    let stale_wire_with_edns = encode_and_observe(&stale, &question(), true)?;
    let stale_wire_without_edns = encode_and_observe(&stale, &question(), false)?;
    require(
        stale_wire_with_edns
            == (WireAnswer {
                data: AnswerData::Address {
                    address: FIRST_ANSWER,
                },
                ttl: 30,
                ede: Some(STALE_ANSWER),
                ede_text: Some("lab.example.com A IN".to_owned()),
                authenticated_data: false,
            })
            && stale_wire_without_edns.ede.is_none(),
        "stale reply did not preserve the checked TTL, EDE or AD behavior",
    )?;

    let mut refresh_peer_queries = Vec::new();
    let held = timeout(
        LOOKUP_BOUND,
        peer.hold_address_query(&mut refresh_peer_queries),
    )
    .await??;
    verify_peer(0, &refresh_peer_queries)?;
    let repeated_stale = read_quietly(&workers, 0, &peer, question()).await?;
    require(
        repeated_stale
            == Reply {
                refresh: Some(Refresh::Joined),
                ..stale.clone()
            },
        "the repeated stale read did not reuse the original refresh",
    )?;
    let during = workers.counts();
    require(
        during.workers == 1 && during.waiters == 0 && during.started == 2,
        "stale client or duplicate read changed refresh ownership",
    )?;
    require(
        entry(&workers, 0)? == original,
        "held refresh updated the cache before answering",
    )?;
    clock.advance(2);
    peer.release_with_ttl(&held, SECOND_ANSWER, 20).await?;
    idle(&workers).await?;
    let published = entry(&workers, 0)?;
    require(
        published.data.address() == Some(SECOND_ANSWER)
            && published.generation == 2
            && published.expires_at == 24
            && published.stale_until == 34,
        "refresh did not reset the cache lifetime at completion",
    )?;
    clock.advance(1);
    let next_read = read_quietly(&workers, 0, &peer, question()).await?;
    verify_refresh(&published, &next_read)?;
    require(
        verify_refresh(&published, &stale).is_err(),
        "lost refresh control accepted the old stale response",
    )?;
    Ok(LateTrial {
        original,
        prime_peer_queries,
        stale,
        stale_wire_with_edns,
        stale_wire_without_edns,
        repeated_stale,
        refresh_workers: during.workers,
        refresh_waiters: during.waiters,
        refresh_peer_queries,
        published,
        next_read,
        next_read_peer_requests: 0,
        lost_refresh_control_rejected: true,
    })
}

fn verify_refresh(published: &Entry, reply: &Reply) -> io::Result<()> {
    require(
        reply.source == Source::FreshCache
            && reply.generation == Some(published.generation)
            && reply.data == published.data
            && reply.ttl == 19
            && reply.refresh.is_none(),
        "next lookup did not expose the successful refresh",
    )
}

async fn failed_refresh(backend: Backend) -> io::Result<FailureTrial> {
    let (workers, clock) = cached_workers(backend)?;
    let peer = Peer::bind(ROUTES[0].peer).await?;
    load(&workers, 0, &peer, FIRST_ANSWER, 2).await?;
    let original = entry(&workers, 0)?;
    clock.advance(2);
    let early_stale = workers
        .resolve(0, question(), Instant::now() + LOOKUP_BOUND)
        .await
        .map_err(io::Error::other)?;
    require(
        early_stale.source == Source::StaleCache
            && early_stale.refresh == Some(Refresh::Started)
            && early_stale.data.address() == Some(FIRST_ANSWER),
        "failure trial did not begin with a stale answer",
    )?;
    let mut failed_refresh_peer_queries = Vec::new();
    let held = timeout(
        LOOKUP_BOUND,
        peer.hold_address_query(&mut failed_refresh_peer_queries),
    )
    .await??;
    peer.fail(&held).await?;
    loop {
        tokio::select! {
            biased;
            request = peer.hold_address_query(&mut failed_refresh_peer_queries) => peer.fail(&request?).await?,
            result = idle(&workers) => { result?; break; }
        }
    }
    verify_peer(0, &failed_refresh_peer_queries)?;
    let counts = workers.counts();
    require(
        counts.expired == 0 && counts.completed == 2,
        "upstream SERVFAIL did not terminate the refresh early",
    )?;
    let after_failure = entry(&workers, 0)?;
    require(
        after_failure
            == Entry {
                retry_at: 7,
                ..original
            },
        "failed refresh changed the cache generation or expiry",
    )?;
    clock.advance(1);
    let stale_during_backoff = read_quietly(&workers, 0, &peer, question()).await?;
    require(
        stale_during_backoff
            == Reply {
                ttl: 4,
                refresh: Some(Refresh::FailureBackoff),
                ..early_stale.clone()
            },
        "failure backoff did not retain the old stale response",
    )?;

    clock.advance(9);
    let pending = start(&workers, 0);
    let mut recovery_peer_queries = Vec::new();
    let recovery = timeout(
        LOOKUP_BOUND,
        peer.hold_address_query(&mut recovery_peer_queries),
    )
    .await??;
    verify_peer(0, &recovery_peer_queries)?;
    require(
        !pending.is_finished() && workers.cache_entry(0, question()).is_none(),
        "caller was served stale data at the stale limit",
    )?;
    peer.release_with_ttl(&recovery, THIRD_ANSWER, 20).await?;
    let recovered = completed(pending).await?;
    require(
        recovered
            == (Reply {
                data: AnswerData::Address {
                    address: THIRD_ANSWER,
                },
                ttl: 20,
                generation: Some(2),
                source: Source::Upstream,
                refresh: None,
            }),
        "recovery after the stale limit did not publish the new answer",
    )?;
    Ok(FailureTrial {
        early_stale,
        failed_refresh_peer_queries,
        after_failure,
        stale_during_backoff,
        backoff_peer_requests: 0,
        at_stale_limit_waited_for_peer: true,
        recovery_peer_queries,
        recovered,
    })
}

fn encode_and_observe(
    reply: &Reply,
    query: &Query,
    request_has_edns: bool,
) -> io::Result<WireAnswer> {
    let mut message = Message::response(19, OpCode::Query);
    let code = match &reply.data {
        #[cfg(feature = "validation")]
        AnswerData::AuthenticatedAddress { .. } => {
            return Err(io::Error::other(
                "use the signed wire probe for authenticated data",
            ));
        }
        AnswerData::Address { address } => {
            message.add_answer(Record::from_rdata(
                query.name().clone(),
                reply.ttl,
                RData::A(A(*address)),
            ));
            STALE_ANSWER
        }
        AnswerData::Negative { negative } => {
            message.metadata.response_code = negative.rcode;
            if let Some(soa) = &negative.soa {
                let mut soa = soa.clone().into_record_of_rdata();
                soa.ttl = reply.ttl;
                message.add_authority(soa);
            }
            if negative.rcode == ResponseCode::NXDomain {
                STALE_NXDOMAIN
            } else {
                STALE_ANSWER
            }
        }
    };
    message.add_query(query.clone());
    if request_has_edns {
        let mut edns = Edns::new();
        if reply.source == Source::StaleCache {
            let name = query.name().to_ascii().to_ascii_lowercase();
            let text = format!(
                "{} {} {}",
                name.trim_end_matches('.'),
                query.query_type(),
                query.query_class()
            );
            let mut payload = code.to_be_bytes().to_vec();
            payload.extend(text.as_bytes());
            edns.options_mut()
                .insert(EdnsOption::Unknown(EDE_OPTION, payload));
        }
        message.edns = Some(edns);
    }
    let decoded = Message::from_vec(&message.to_vec().map_err(io::Error::other)?)
        .map_err(io::Error::other)?;
    let (data, ttl) = match (
        decoded.metadata.response_code,
        decoded.answers.as_slice(),
        decoded.authorities.as_slice(),
    ) {
        (ResponseCode::NoError, [record], []) if let RData::A(address) = record.data => {
            (AnswerData::Address { address: address.0 }, record.ttl)
        }
        (rcode @ (ResponseCode::NoError | ResponseCode::NXDomain), [], [record])
            if let Some(soa) = record.try_borrow::<SOA>() =>
        {
            (
                AnswerData::Negative {
                    negative: Arc::new(NegativeAnswer {
                        rcode,
                        soa: Some(soa.to_owned()),
                    }),
                },
                record.ttl,
            )
        }
        (rcode @ (ResponseCode::NoError | ResponseCode::NXDomain), [], []) => (
            AnswerData::Negative {
                negative: Arc::new(NegativeAnswer { rcode, soa: None }),
            },
            0,
        ),
        _ => return Err(io::Error::other("unexpected stale reply sections")),
    };
    let (ede, ede_text) = match decoded
        .edns
        .as_ref()
        .and_then(|edns| edns.options().get(EdnsCode::Unknown(EDE_OPTION)))
    {
        Some(EdnsOption::Unknown(EDE_OPTION, bytes)) if bytes.len() >= 2 => (
            Some(u16::from_be_bytes([bytes[0], bytes[1]])),
            Some(
                std::str::from_utf8(&bytes[2..])
                    .map_err(io::Error::other)?
                    .to_owned(),
            ),
        ),
        None => (None, None),
        _ => {
            return Err(io::Error::other(
                "unexpected extended DNS error wire option",
            ));
        }
    };
    Ok(WireAnswer {
        data,
        ttl,
        ede,
        ede_text,
        authenticated_data: decoded.metadata.authentic_data,
    })
}
