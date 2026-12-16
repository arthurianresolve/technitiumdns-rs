use std::cell::RefCell;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::num::NonZeroUsize;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use hickory_resolver::config::ConnectionConfig;
use hickory_resolver::proto::{
    dnssec::{TrustAnchors, rdata::RRSIG},
    op::{Edns, Message, OpCode, Query},
    rr::{
        Name, RData, Record, RecordType,
        rdata::opt::{EdnsCode, EdnsOption},
    },
};
use serde::{Deserialize, Serialize};
use tokio::sync::oneshot;
use tokio::time::{Instant, sleep, timeout};

use crate::adapter::{Adapter, AnswerData, forwarder};
use crate::cache::{Cache, Clock, Entry, Reply, Source};
use crate::validation_trials::reference_peer::{PeerQuery, SHORT_SIGNATURE_LIFETIME, serve_with};
use crate::worker::{Limits, Workers};
use crate::{Route, require};

use super::{EDE_OPTION, STALE_ANSWER, completed, idle, start_query};

#[derive(Deserialize)]
struct Inputs {
    name: String,
    peer: SocketAddr,
    prime_ttl: u64,
    replacement_ttl: u64,
    stale_window: u64,
    expiry_reset_ttl: u64,
    refresh_wait_ms: u64,
    client_timeout_ms: u64,
    forwarder_timeout_ms: u64,
    udp_limit: u16,
    observation_ms: u64,
    first_id: u16,
    queries: [ClientQuery; 4],
}

#[derive(Deserialize)]
struct ClientQuery {
    phase: String,
    cd: bool,
}

impl Inputs {
    fn client(&self, index: u16) -> (u16, &ClientQuery) {
        (self.first_id + index, &self.queries[usize::from(index)])
    }
}

#[derive(Deserialize)]
struct Reference {
    trials: Vec<ReferenceTrial>,
}

#[derive(Deserialize)]
struct ReferenceTrial {
    case: String,
    scenario: String,
    reply_before_release: bool,
    replies: Vec<WireReply>,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
struct WireReply {
    id: u16,
    phase: String,
    rcode: u16,
    ad: bool,
    cd: bool,
    answers: Vec<u16>,
    addresses: Vec<Ipv4Addr>,
    ttl: u32,
    ede: Vec<ExtendedError>,
    signature: WireSignature,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
struct ExtendedError {
    code: u16,
    text: String,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
struct WireSignature {
    type_covered: u16,
    algorithm: u8,
    original_ttl: u32,
    generation: String,
}

#[derive(Serialize)]
pub struct Report {
    trials: Vec<Trial>,
    expiry_control: Trial,
}

#[derive(Serialize)]
struct Trial {
    case: String,
    scenario: String,
    replies: Vec<WireReply>,
    published: Entry,
    cache_age_at_refresh: u64,
    peer: Vec<PeerQuery>,
    prime_peer_queries: usize,
    refresh_peer_queries: usize,
    warm_peer_queries: usize,
    retained_after_first: bool,
    expired_signature_evicted: bool,
}

pub async fn run(directory: &Path) -> io::Result<Report> {
    let inputs: Inputs = serde_json::from_str(include_str!(
        "../../../../evidence/s05/resolver-signed-stale-inputs.json"
    ))?;
    let reference: Reference = serde_json::from_str(include_str!(
        "../../../../evidence/s05/resolver-signed-stale-reference.json"
    ))?;
    let mut trials = Vec::new();
    for spec in &reference.trials {
        trials.push(replay(&inputs, spec, &spec.scenario, directory, false).await?);
    }
    let recovered = reference
        .trials
        .iter()
        .find(|trial| trial.scenario == "stale_valid")
        .ok_or_else(|| io::Error::other("missing valid signed replacement reference"))?;
    let expiry_control = replay(
        &inputs,
        recovered,
        "stale_signature_expiry",
        directory,
        true,
    )
    .await?;
    Ok(Report {
        trials,
        expiry_control,
    })
}

async fn replay(
    inputs: &Inputs,
    reference: &ReferenceTrial,
    workload: &str,
    directory: &Path,
    expired: bool,
) -> io::Result<Trial> {
    let coordination = directory.join(workload);
    std::fs::create_dir(&coordination)?;
    let queries = RefCell::new(Vec::new());
    let (ready, anchor) = oneshot::channel();
    let peer = serve_with(
        workload,
        Some(&coordination),
        |root| {
            let public = root.key().to_public_key().map_err(io::Error::other)?;
            let mut anchors = TrustAnchors::empty();
            anchors.insert(&public);
            ready
                .send(Arc::new(anchors))
                .map_err(|_| io::Error::other("signed replay client stopped"))
        },
        |query| {
            queries.borrow_mut().push(query);
            Ok(())
        },
    );
    let client = async {
        let anchor = anchor.await.map_err(io::Error::other)?;
        exercise(
            inputs,
            reference,
            workload,
            &coordination,
            &queries,
            anchor,
            expired,
        )
        .await
    };
    tokio::select! {
        biased;
        result = peer => result.and(Err(io::Error::other("signed peer stopped during replay"))),
        result = client => result,
    }
    .map_err(|error| io::Error::other(format!("{workload}: {error}")))
}

async fn exercise(
    inputs: &Inputs,
    reference: &ReferenceTrial,
    workload: &str,
    coordination: &Path,
    queries: &RefCell<Vec<PeerQuery>>,
    anchor: Arc<TrustAnchors>,
    expired: bool,
) -> io::Result<Trial> {
    let SocketAddr::V4(peer) = inputs.peer else {
        return Err(io::Error::other("signed probe expects an IPv4 peer"));
    };
    let route = Route {
        peer: *peer.ip(),
        source: Ipv4Addr::LOCALHOST,
    };
    let mut connection = ConnectionConfig::udp();
    connection.port = peer.port();
    let mut builder = forwarder(route, connection)?.with_trust_anchor(anchor);
    builder.options_mut().cache_size = 0;
    builder.options_mut().attempts = 1;
    builder.options_mut().timeout = Duration::from_millis(inputs.forwarder_timeout_ms);
    let adapter = Arc::new(Adapter::HickoryForward(Box::new(
        builder.build().map_err(io::Error::other)?,
    )));
    let clock = Arc::new(Clock::default());
    let cache = Cache::new(
        Arc::clone(&clock),
        NonZeroUsize::new(4).unwrap(),
        inputs.stale_window,
        inputs.expiry_reset_ttl,
    );
    let wait = Duration::from_millis(inputs.refresh_wait_ms);
    let client_timeout = Duration::from_millis(inputs.client_timeout_ms);
    let workers = Arc::new(Workers::new(
        vec![adapter],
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
    let query = Query::query(
        Name::from_ascii(format!("{}.", inputs.name)).map_err(io::Error::other)?,
        RecordType::A,
    );
    let [prime_ref, first_ref, next_ref, cd_ref] = reference.replies.as_slice() else {
        return Err(io::Error::other("expected four signed reference replies"));
    };
    let prime = completed(start_query(&workers, 0, query.clone(), client_timeout)).await?;
    let AnswerData::AuthenticatedAddress { authentication, .. } = &prime.data else {
        return Err(io::Error::other(
            "validated A record did not enter the worker as authenticated data",
        ));
    };
    let prime_signature = authentication.signature().data.sig().to_vec();
    let mut replies = vec![wire_match(
        &prime,
        &query,
        inputs.client(0),
        prime_ref,
        &prime_signature,
        &clock,
        inputs.udp_limit,
    )?];
    let prime_count = queries.borrow().len();
    let original = workers
        .cache_entry(0, query.clone())
        .ok_or_else(|| io::Error::other("signed prime was not cached"))?;
    let advance = if expired {
        SHORT_SIGNATURE_LIFETIME.as_secs()
    } else {
        inputs.prime_ttl
    };
    require(
        original.expires_at <= advance && advance < original.stale_until,
        "signed control is outside the configured stale window",
    )?;
    clock.advance(advance);
    if expired {
        require(
            authentication.remaining_at(clock.signature_now()).is_none(),
            "expiry control did not reach the signature deadline",
        )?;
    }

    let start = Instant::now();
    let mut refresh = start_query(&workers, 0, query.clone(), client_timeout);
    let held = coordination.join("refresh-held");
    timeout(client_timeout, async {
        while !held.try_exists()? {
            sleep(Duration::from_millis(5)).await;
        }
        Ok::<_, io::Error>(())
    })
    .await??;
    require(
        !refresh.is_finished() && workers.counts().waiters == 1,
        "signed caller did not wait for the observed peer",
    )?;
    let release = coordination.join("release-refresh");
    let first = if expired {
        require(
            workers.cache_entry(0, query.clone()).is_none(),
            "expired signature remained eligible for stale use",
        )?;
        require(
            timeout(wait + Duration::from_millis(100), &mut refresh)
                .await
                .is_err(),
            "signed request returned before release with an expired signature",
        )?;
        std::fs::write(&release, [])?;
        completed(refresh).await?
    } else if reference.reply_before_release {
        let first = completed(refresh).await?;
        require(
            start.elapsed() >= wait
                && workers.counts().workers == 1
                && workers.counts().waiters == 0
                && workers.cache_entry(0, query.clone()).as_ref() == Some(&original),
            "signed stale reply did not leave the original generation and retained worker active",
        )?;
        std::fs::write(&release, [])?;
        first
    } else {
        std::fs::write(&release, [])?;
        let first = completed(refresh).await?;
        require(
            start.elapsed() < wait,
            "early signed failure did not resolve within the stale wait",
        )?;
        first
    };
    let mut expected_first = if expired {
        next_ref.clone()
    } else {
        first_ref.clone()
    };
    expected_first.id = first_ref.id;
    expected_first.phase = first_ref.phase.clone();
    replies.push(wire_match(
        &first,
        &query,
        inputs.client(1),
        &expected_first,
        &prime_signature,
        &clock,
        inputs.udp_limit,
    )?);

    idle(&workers).await?;
    let published = workers
        .cache_entry(0, query.clone())
        .ok_or_else(|| io::Error::other("signed refresh left no cache generation"))?;
    if reference.scenario == "stale_valid" {
        require(
            published.generation == original.generation + 1
                && published.expires_at == advance + inputs.replacement_ttl,
            "valid signed refresh did not publish the new generation and expiry",
        )?;
    } else {
        require(
            published.generation == original.generation
                && published.expires_at == original.expires_at
                && published.stale_until == original.stale_until
                && published.retry_at == advance + inputs.expiry_reset_ttl,
            "bogus refresh replaced authenticated data or failed to establish retry backoff",
        )?;
    }
    let after_refresh = queries.borrow().len();
    let next = workers
        .resolve(0, query.clone(), Instant::now() + client_timeout)
        .await
        .map_err(io::Error::other)?;
    replies.push(wire_match(
        &next,
        &query,
        inputs.client(2),
        next_ref,
        &prime_signature,
        &clock,
        inputs.udp_limit,
    )?);
    let next_cd = workers
        .resolve(0, query.clone(), Instant::now() + client_timeout)
        .await
        .map_err(io::Error::other)?;
    require(
        published.data == next.data && next.data == next_cd.data,
        "signed warm replies did not use the published RRset",
    )?;
    replies.push(wire_match(
        &next_cd,
        &query,
        inputs.client(3),
        cd_ref,
        &prime_signature,
        &clock,
        inputs.udp_limit,
    )?);
    sleep(Duration::from_millis(inputs.observation_ms)).await;
    let peer = queries.take();
    let warm_peer_queries = peer.len() - after_refresh;
    require(
        warm_peer_queries == 0,
        "signed warm reads caused upstream work",
    )?;
    require(
        peer.iter()
            .all(|row| row.source == IpAddr::V4(route.source) && row.rd && row.dnssec_ok),
        "unexpected signed peer source or flags",
    )?;
    require(
        peer[..prime_count]
            .iter()
            .any(|row| row.leaf == Some("prime"))
            && peer[prime_count..]
                .iter()
                .any(|row| row.leaf == Some("refresh")),
        "signed peer did not observe the prime and refresh",
    )?;

    Ok(Trial {
        case: reference.case.clone(),
        scenario: workload.to_owned(),
        replies,
        published,
        cache_age_at_refresh: advance,
        peer,
        prime_peer_queries: prime_count,
        refresh_peer_queries: after_refresh - prime_count,
        warm_peer_queries,
        retained_after_first: !expired && reference.reply_before_release,
        expired_signature_evicted: expired,
    })
}

fn wire_match(
    reply: &Reply,
    query: &Query,
    (id, client): (u16, &ClientQuery),
    expected: &WireReply,
    prime_signature: &[u8],
    clock: &Clock,
    udp_limit: u16,
) -> io::Result<WireReply> {
    let AnswerData::AuthenticatedAddress {
        address,
        authentication,
    } = &reply.data
    else {
        return Err(io::Error::other(
            "signed replay returned unauthenticated data",
        ));
    };
    let remaining = authentication
        .remaining_at(clock.signature_now())
        .ok_or_else(|| io::Error::other("refusing to advertise an expired signature"))?;
    let ttl = reply.ttl.min(remaining);
    let mut response = Message::response(id, OpCode::Query);
    response.metadata.authentic_data = true;
    // Both probes use the existing validated cache. CD changes the reply bit
    // here, while upstream validation-disabled routing has its own probe.
    response.metadata.checking_disabled = client.cd;
    response.add_query(query.clone());
    response.add_answer(Record::from_rdata(
        query.name().clone(),
        ttl,
        RData::A(hickory_resolver::proto::rr::rdata::A(*address)),
    ));
    let mut signature = authentication.signature().clone();
    signature.ttl = ttl;
    response.add_answer(signature.into_record_of_rdata());
    let mut edns = Edns::new();
    edns.set_dnssec_ok(true).set_max_payload(udp_limit);
    if reply.source == Source::StaleCache {
        let name = query.name().to_ascii().to_ascii_lowercase();
        let text = format!(
            "{} RRSIG {}",
            name.trim_end_matches('.'),
            query.query_class()
        );
        let mut payload = STALE_ANSWER.to_be_bytes().to_vec();
        payload.extend(text.as_bytes());
        edns.options_mut()
            .insert(EdnsOption::Unknown(EDE_OPTION, payload));
    }
    response.set_edns(edns);
    let decoded = Message::from_vec(&response.to_vec().map_err(io::Error::other)?)
        .map_err(io::Error::other)?;
    let [answer, covering] = decoded.answers.as_slice() else {
        return Err(io::Error::other(
            "expected A and RRSIG on the signed replay wire",
        ));
    };
    let RData::A(address) = answer.data else {
        return Err(io::Error::other("missing wire A data"));
    };
    let sig = covering
        .try_borrow::<RRSIG>()
        .ok_or_else(|| io::Error::other("missing wire RRSIG"))?;
    let options = decoded
        .edns
        .as_ref()
        .ok_or_else(|| io::Error::other("missing signed replay OPT"))?;
    require(
        decoded.queries == [query.clone()]
            && answer.ttl == covering.ttl
            && options.flags().dnssec_ok
            && options.max_payload() == udp_limit
            && decoded.authorities.is_empty(),
        "signed replay question or sections differ",
    )?;
    let ede = match options.options().get(EdnsCode::Unknown(EDE_OPTION)) {
        Some(EdnsOption::Unknown(EDE_OPTION, bytes)) if bytes.len() >= 2 => vec![ExtendedError {
            code: u16::from_be_bytes([bytes[0], bytes[1]]),
            text: std::str::from_utf8(&bytes[2..])
                .map_err(io::Error::other)?
                .to_owned(),
        }],
        None => Vec::new(),
        _ => return Err(io::Error::other("invalid signed replay EDE")),
    };
    let wire = WireReply {
        id: decoded.metadata.id,
        phase: client.phase.clone(),
        rcode: decoded.metadata.response_code.into(),
        ad: decoded.metadata.authentic_data,
        cd: decoded.metadata.checking_disabled,
        answers: decoded
            .answers
            .iter()
            .map(|record| record.record_type().into())
            .collect(),
        addresses: vec![address.0],
        ttl: answer.ttl,
        ede,
        signature: WireSignature {
            type_covered: sig.data().input().type_covered.into(),
            algorithm: sig.data().input().algorithm.into(),
            original_ttl: sig.data().input().original_ttl,
            generation: if sig.data().sig() == prime_signature {
                "prime"
            } else {
                "replacement"
            }
            .to_owned(),
        },
    };
    if wire != *expected {
        return Err(io::Error::other(format!(
            "{} signed reply differs: observed {wire:?}, expected {expected:?}",
            expected.phase
        )));
    }
    Ok(wire)
}
