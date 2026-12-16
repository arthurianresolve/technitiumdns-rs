use std::io;
use std::net::Ipv4Addr;
use std::num::NonZeroUsize;
use std::sync::Arc;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tokio::time::{Instant, sleep, timeout};

use crate::adapter::Adapter;
use crate::cache::{Cache, Clock, Entry, Reply, Source};
use crate::peer::{Observation, Peer};
use crate::worker::{Limits, Workers};
use crate::{Backend, FIRST_ANSWER, LOOKUP_BOUND, ROUTES, SECOND_ANSWER, require};

use super::{
    WireAnswer, completed, encode_and_observe, entry, idle, read_quietly, start_with_deadline,
    verify_peer,
};

#[derive(Deserialize)]
struct Inputs {
    refresh_wait_ms: u64,
    client_timeout_ms: u64,
    forwarder_timeout_ms: u64,
    prime_ttl: u32,
    refresh_ttl: u32,
    expiry_reset_ttl: u64,
    stale_window: u64,
    short_stale_window: u64,
    scenarios: Vec<Scenario>,
}

#[derive(Deserialize)]
struct Scenario {
    name: String,
    prime: Kind,
    refresh: Kind,
    release: Release,
    #[serde(default)]
    short_window: bool,
}

#[derive(Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Kind {
    None,
    Positive,
    Servfail,
    Nxdomain,
    Nodata,
}

#[derive(Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Release {
    AfterStale,
    OnRequest,
    AfterWait,
}

#[derive(Deserialize)]
struct Reference {
    trials: Vec<ReferenceTrial>,
}

#[derive(Deserialize)]
struct ReferenceTrial {
    scenario: String,
    first: ReferenceReply,
    next: ReferenceReply,
    next_peer_queries: usize,
}

#[derive(Deserialize)]
struct ReferenceReply {
    rcode: u8,
    records: Vec<ReferenceRecord>,
    ede: Vec<ReferenceError>,
}

#[derive(Deserialize)]
struct ReferenceRecord {
    address: Option<Ipv4Addr>,
    ttl: u32,
}

#[derive(Deserialize)]
struct ReferenceError {
    code: u16,
}

#[derive(Serialize)]
pub struct Trial {
    backend: Backend,
    scenario: String,
    first: Reply,
    next: Reply,
    observed_first: WireAnswer,
    observed_next: WireAnswer,
    peer_queries: Vec<Observation>,
    next_peer_queries: usize,
    published: Entry,
    worker_retained_after_stale: bool,
}

pub async fn run() -> io::Result<Vec<Trial>> {
    let inputs: Inputs = serde_json::from_str(include_str!(
        "../../../../evidence/s05/resolver-stale-inputs.json"
    ))?;
    let reference: Reference = serde_json::from_str(include_str!(
        "../../../../evidence/s05/resolver-stale-reference.json"
    ))?;
    let mut trials = Vec::new();
    for backend in [Backend::Hickory, Backend::Mock] {
        for scenario in &inputs.scenarios {
            if !matches!(scenario.prime, Kind::Positive | Kind::None)
                || !matches!(scenario.refresh, Kind::Positive | Kind::Servfail)
            {
                continue;
            }
            let expected = reference
                .trials
                .iter()
                .find(|row| row.scenario == scenario.name)
                .ok_or_else(|| io::Error::other("missing original stale refresh trial"))?;
            let trial = execute(backend, &inputs, scenario, expected)
                .await
                .map_err(|error| {
                    io::Error::other(format!("{backend:?} {}: {error}", scenario.name))
                })?;
            trials.push(trial);
        }
    }
    require(
        trials.len() == 10,
        "positive stale trial membership changed",
    )?;
    Ok(trials)
}

async fn execute(
    backend: Backend,
    inputs: &Inputs,
    scenario: &Scenario,
    expected: &ReferenceTrial,
) -> io::Result<Trial> {
    let clock = Arc::new(Clock::default());
    let stale_window = if scenario.short_window {
        inputs.short_stale_window
    } else {
        inputs.stale_window
    };
    let cache = Cache::new(
        Arc::clone(&clock),
        NonZeroUsize::new(4).unwrap(),
        stale_window,
        inputs.expiry_reset_ttl,
    );
    let wait = Duration::from_millis(inputs.refresh_wait_ms);
    let client_timeout = Duration::from_millis(inputs.client_timeout_ms);
    let workers = Arc::new(Workers::new(
        vec![Arc::new(Adapter::with_forwarding_cache(
            backend, ROUTES[0], 0,
        )?)],
        Limits {
            workers: 1,
            waiters: 2,
            worker_budget: Duration::from_millis(inputs.forwarder_timeout_ms),
            stale_wait: wait,
        },
        Some(cache),
    ));
    let peer = Peer::bind(ROUTES[0].peer).await?;
    let mut peer_queries = Vec::new();
    let mut now = 0;
    if scenario.prime == Kind::Positive {
        let prime = start_with_deadline(&workers, 0, client_timeout);
        let request = timeout(LOOKUP_BOUND, peer.hold_forwarded_query(&mut peer_queries)).await??;
        peer.release_with_ttl(&request, FIRST_ANSWER, inputs.prime_ttl)
            .await?;
        require(
            completed(prime).await?.address == FIRST_ANSWER,
            "unexpected cache prime",
        )?;
        now = u64::from(inputs.prime_ttl)
            + if scenario.short_window {
                stale_window
            } else {
                0
            };
        clock.advance(now);
    }
    let started = Instant::now();
    let mut lookup = start_with_deadline(&workers, 0, client_timeout);
    let mut request = timeout(LOOKUP_BOUND, peer.hold_forwarded_query(&mut peer_queries)).await??;
    require(
        !lookup.is_finished() && workers.counts().waiters == 1,
        "request did not wait for the observed peer",
    )?;
    let (first, retained) = match scenario.release {
        Release::AfterStale => {
            let reply = loop {
                tokio::select! {
                    biased;
                    retry = peer.hold_forwarded_query(&mut peer_queries) => request = retry?,
                    result = &mut lookup => break result.map_err(io::Error::other)?.map_err(io::Error::other)?,
                }
            };
            let counts = workers.counts();
            require(
                started.elapsed() >= wait && counts.workers == 1 && counts.waiters == 0,
                "stale reply did not retain the worker after the wait expired",
            )?;
            require(
                entry(&workers, 0)?.address == FIRST_ANSWER,
                "refresh published before release",
            )?;
            peer.release_with_ttl(&request, SECOND_ANSWER, inputs.refresh_ttl)
                .await?;
            loop {
                tokio::select! {
                    biased;
                    retry = peer.hold_forwarded_query(&mut peer_queries) => {
                        peer.release_with_ttl(&retry?, SECOND_ANSWER, inputs.refresh_ttl).await?;
                    }
                    ready = idle(&workers) => { ready?; break; }
                }
            }
            (reply, true)
        }
        Release::AfterWait => {
            let held_until = sleep(wait + Duration::from_millis(100));
            tokio::pin!(held_until);
            loop {
                tokio::select! {
                    biased;
                    retry = peer.hold_forwarded_query(&mut peer_queries) => request = retry?,
                    _ = &mut held_until => break,
                }
            }
            require(
                !lookup.is_finished(),
                "lookup without an eligible stale answer did not keep waiting",
            )?;
            peer.release_with_ttl(&request, SECOND_ANSWER, inputs.refresh_ttl)
                .await?;
            (completed(lookup).await?, false)
        }
        Release::OnRequest => {
            let reply = if scenario.refresh == Kind::Servfail {
                peer.fail(&request).await?;
                loop {
                    tokio::select! {
                        biased;
                        result = &mut lookup => break result.map_err(io::Error::other)?.map_err(io::Error::other)?,
                        request = peer.hold_forwarded_query(&mut peer_queries) => peer.fail(&request?).await?,
                    }
                }
            } else {
                peer.release_with_ttl(&request, SECOND_ANSWER, inputs.refresh_ttl)
                    .await?;
                completed(lookup).await?
            };
            require(
                started.elapsed() < wait,
                "early peer completion did not resolve within the wait",
            )?;
            (reply, false)
        }
    };
    verify_peer(0, &peer_queries)?;
    idle(&workers).await?;
    let published = entry(&workers, 0)?;
    if scenario.refresh == Kind::Servfail {
        require(
            published.generation == 1
                && published.expires_at == u64::from(inputs.prime_ttl)
                && published.retry_at == now + inputs.expiry_reset_ttl,
            "failed refresh changed the RRset or did not impose the failure backoff",
        )?;
    } else {
        require(
            published.generation == if scenario.prime == Kind::None { 1 } else { 2 }
                && published.expires_at == now + u64::from(inputs.refresh_ttl)
                && published.stale_until == published.expires_at + stale_window,
            "successful refresh did not establish the next cache generation",
        )?;
    }
    let next = read_quietly(&workers, 0, &peer).await?;
    require(
        expected.next_peer_queries == 0,
        "original next read performed unexpected peer work",
    )?;
    let observed_first = check_wire(first, &expected.first)?;
    let observed_next = check_wire(next, &expected.next)?;
    if retained {
        require(
            next.source == Source::FreshCache && check_wire(first, &expected.next).is_err(),
            "lost refresh control accepted the stale answer on the next read",
        )?;
    }
    Ok(Trial {
        backend,
        scenario: scenario.name.clone(),
        first,
        next,
        observed_first,
        observed_next,
        peer_queries,
        next_peer_queries: 0,
        published,
        worker_retained_after_stale: retained,
    })
}

fn check_wire(reply: Reply, expected: &ReferenceReply) -> io::Result<WireAnswer> {
    let wire = encode_and_observe(reply, true)?;
    let [record] = expected.records.as_slice() else {
        return Err(io::Error::other("expected one original A record"));
    };
    require(
        expected.rcode == 0
            && Some(wire.address) == record.address
            && wire.ttl == record.ttl
            && !wire.authenticated_data
            && wire
                .ede
                .into_iter()
                .eq(expected.ede.iter().map(|error| error.code)),
        "candidate A answer, TTL or EDE differs from the original capture",
    )?;
    Ok(wire)
}
