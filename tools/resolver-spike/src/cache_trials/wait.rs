use std::io;
use std::net::Ipv4Addr;
use std::num::NonZeroUsize;
use std::sync::Arc;
use std::time::Duration;

use hickory_resolver::proto::{
    op::{Query, ResponseCode},
    rr::{Name, Record, RecordType, rdata::SOA},
};
use serde::{Deserialize, Serialize};
use tokio::time::{Instant, sleep, timeout};

use crate::adapter::{Adapter, AnswerData};
use crate::cache::{Cache, Clock, Entry, Reply, Source};
use crate::peer::{HeldQuery, Observation, Peer};
use crate::worker::{Limits, Workers};
use crate::{Backend, LOOKUP_BOUND, ROUTES, require};

use super::{
    WireAnswer, completed, encode_and_observe, idle, read_quietly, start_query, verify_peer,
};

#[derive(Deserialize)]
struct Inputs {
    name: String,
    negative_zone: String,
    old_address: Ipv4Addr,
    new_address: Ipv4Addr,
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
    prime: Option<ReferenceReply>,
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
    serial: Option<u32>,
    ttl: u32,
}

#[derive(Deserialize)]
struct ReferenceError {
    code: u16,
    text: String,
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
    require(trials.len() == 16, "stale trial membership changed")?;
    Ok(trials)
}

async fn execute(
    backend: Backend,
    inputs: &Inputs,
    scenario: &Scenario,
    expected: &ReferenceTrial,
) -> io::Result<Trial> {
    let name = Name::from_ascii(format!("{}.", inputs.name)).map_err(io::Error::other)?;
    let zone = Name::from_ascii(format!("{}.", inputs.negative_zone)).map_err(io::Error::other)?;
    let query = Query::query(name.clone(), RecordType::A);
    let prime_fixture = FixtureReply {
        kind: scenario.prime,
        address: inputs.old_address,
        ttl: inputs.prime_ttl,
        serial: 1,
    };
    let refresh_fixture = FixtureReply {
        kind: scenario.refresh,
        address: inputs.new_address,
        ttl: inputs.refresh_ttl,
        serial: 2,
    };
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
            queue: 0,
            waiters: 2,
            worker_budget: Duration::from_millis(inputs.forwarder_timeout_ms),
            stale_wait: wait,
            retain_after_last_waiter: false,
        },
        Some(cache),
    ));
    let peer = Peer::bind(ROUTES[0].peer).await?;
    let mut peer_queries = Vec::new();
    let mut now = 0;
    if let Some(expected_prime) = &expected.prime {
        let prime = start_query(&workers, 0, query.clone(), client_timeout);
        let request = timeout(
            LOOKUP_BOUND,
            peer.hold_forwarded_name(&mut peer_queries, &name),
        )
        .await??;
        prime_fixture.send(&peer, &request, &zone).await?;
        check_wire(
            &completed(prime).await?,
            &query,
            &zone,
            inputs,
            expected_prime,
        )?;
        now = u64::from(inputs.prime_ttl)
            + if scenario.short_window {
                stale_window
            } else {
                0
            };
        clock.advance(now);
    }
    let original = workers.cache_entry(0, query.clone());
    let started = Instant::now();
    let mut lookup = start_query(&workers, 0, query.clone(), client_timeout);
    let mut request = timeout(
        LOOKUP_BOUND,
        peer.hold_forwarded_name(&mut peer_queries, &name),
    )
    .await??;
    require(
        !lookup.is_finished() && workers.counts().waiters == 1,
        "request did not wait for the observed peer",
    )?;
    let (first, retained) = match scenario.release {
        Release::AfterStale => {
            let reply = loop {
                tokio::select! {
                    biased;
                    retry = peer.hold_forwarded_name(&mut peer_queries, &name) => request = retry?,
                    result = &mut lookup => break result.map_err(io::Error::other)?.map_err(io::Error::other)?,
                }
            };
            let counts = workers.counts();
            require(
                started.elapsed() >= wait && counts.workers == 1 && counts.waiters == 0,
                "stale reply did not retain the worker after the wait expired",
            )?;
            require(
                original.is_some() && workers.cache_entry(0, query.clone()) == original,
                "refresh published before release",
            )?;
            refresh_fixture.send(&peer, &request, &zone).await?;
            loop {
                tokio::select! {
                    biased;
                    retry = peer.hold_forwarded_name(&mut peer_queries, &name) => {
                        refresh_fixture.send(&peer, &retry?, &zone).await?;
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
                    retry = peer.hold_forwarded_name(&mut peer_queries, &name) => request = retry?,
                    _ = &mut held_until => break,
                }
            }
            require(
                !lookup.is_finished(),
                "lookup without an eligible stale answer did not keep waiting",
            )?;
            refresh_fixture.send(&peer, &request, &zone).await?;
            (completed(lookup).await?, false)
        }
        Release::OnRequest => {
            refresh_fixture.send(&peer, &request, &zone).await?;
            let reply = loop {
                tokio::select! {
                    biased;
                    result = &mut lookup => break result.map_err(io::Error::other)?.map_err(io::Error::other)?,
                    request = peer.hold_forwarded_name(&mut peer_queries, &name) => refresh_fixture.send(&peer, &request?, &zone).await?,
                }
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
    let published = workers
        .cache_entry(0, query.clone())
        .ok_or_else(|| io::Error::other("probe cache entry is missing"))?;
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
    let next = read_quietly(&workers, 0, &peer, query.clone()).await?;
    require(
        expected.next_peer_queries == 0,
        "original next read performed unexpected peer work",
    )?;
    let observed_first = check_wire(&first, &query, &zone, inputs, &expected.first)?;
    let observed_next = check_wire(&next, &query, &zone, inputs, &expected.next)?;
    if retained {
        require(
            next.source == Source::FreshCache
                && check_wire(&first, &query, &zone, inputs, &expected.next).is_err(),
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

struct FixtureReply {
    kind: Kind,
    address: Ipv4Addr,
    ttl: u32,
    serial: u32,
}

impl FixtureReply {
    async fn send(&self, peer: &Peer, request: &HeldQuery, zone: &Name) -> io::Result<()> {
        match self.kind {
            Kind::Positive => peer.release_with_ttl(request, self.address, self.ttl).await,
            Kind::Servfail => peer.fail(request).await,
            Kind::Nxdomain | Kind::Nodata => {
                let code = if self.kind == Kind::Nxdomain {
                    ResponseCode::NXDomain
                } else {
                    ResponseCode::NoError
                };
                let soa = Record::from_rdata(
                    zone.clone(),
                    self.ttl,
                    SOA::new(
                        Name::from_ascii(format!("ns.{zone}")).map_err(io::Error::other)?,
                        Name::from_ascii(format!("hostmaster.{zone}")).map_err(io::Error::other)?,
                        self.serial,
                        60,
                        60,
                        600,
                        self.ttl,
                    ),
                );
                peer.release_negative(request, code, soa).await
            }
            Kind::None => Err(io::Error::other("no peer answer specified")),
        }
    }
}

fn check_wire(
    reply: &Reply,
    query: &Query,
    zone: &Name,
    inputs: &Inputs,
    expected: &ReferenceReply,
) -> io::Result<WireAnswer> {
    let wire = encode_and_observe(reply, query, true)?;
    let [record] = expected.records.as_slice() else {
        return Err(io::Error::other(
            "expected one original address or SOA record",
        ));
    };
    let shape_matches = match &wire.data {
        #[cfg(feature = "validation")]
        AnswerData::AuthenticatedAddress { .. } => false,
        AnswerData::Address { address } => expected.rcode == 0 && Some(*address) == record.address,
        AnswerData::Negative { negative } => {
            u16::from(negative.rcode) == u16::from(expected.rcode)
                && record.address.is_none()
                && negative.soa.as_ref().is_some_and(|soa| {
                    soa.name == *zone
                        && Some(soa.data.serial) == record.serial
                        && soa.data.minimum
                            == if soa.data.serial == 1 {
                                inputs.prime_ttl
                            } else {
                                inputs.refresh_ttl
                            }
                        && soa.data.mname.to_ascii() == format!("ns.{zone}")
                        && soa.data.rname.to_ascii() == format!("hostmaster.{zone}")
                        && (soa.data.refresh, soa.data.retry, soa.data.expire) == (60, 60, 600)
                })
        }
    };
    require(
        shape_matches
            && wire.ttl == record.ttl
            && !wire.authenticated_data
            && wire
                .ede
                .into_iter()
                .zip(wire.ede_text.as_deref())
                .eq(expected
                    .ede
                    .iter()
                    .map(|error| (error.code, error.text.as_str()))),
        "candidate answer data, TTL or EDE differs from the original capture",
    )?;
    if wire.ede.is_some() {
        let without_edns = encode_and_observe(reply, query, false)?;
        require(
            without_edns.data == wire.data
                && without_edns.ttl == wire.ttl
                && without_edns.ede.is_none()
                && without_edns.ede_text.is_none(),
            "omitting EDNS changed the stale answer or retained EDE",
        )?;
    }
    Ok(wire)
}
