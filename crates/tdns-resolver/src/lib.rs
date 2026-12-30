//! Project-owned explicit-peer forwarding and scoped answer storage. The
//! `native` module supplies separate iterative and routed resolution, DNSSEC
//! validation, and bounded failure caching for the resolver-config path.

use std::collections::{HashMap, VecDeque};
use std::fmt;
use std::future::Future;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::num::NonZeroUsize;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use http::Uri;
use ipnet::IpNet;
use tdns_cache::ecs_cache::UpstreamEcsScope;
use tdns_cache::{CacheKey, CacheLimits, Namespace, ScopedCache};
use tdns_transport::{
    ConnectionBudget, ConnectionPoolSettings, DohEndpoint, DohPool, DoqEndpoint, DoqPool, DoqTrust,
    DotEndpoint, OutboundSources, TlsTrust,
};
use tdns_wire::datagram::{Datagram, EcsOption, ResponseCode, WireError};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::{Mutex, OwnedSemaphorePermit, Semaphore, watch};
use tokio::task::JoinSet;
use tokio::time::{Instant, sleep_until, timeout_at};

mod counters;
pub use counters::{ResolverCounters, ResolverEvent, ResolverSnapshot};
mod native_sockets;
pub use native_sockets::NativeSocketSnapshot;
mod persistent_cache;
pub use persistent_cache::PersistentCacheRestore;
mod forwarder_resources;
pub use forwarder_resources::{ForwarderResourceMonitor, ForwarderResourceSnapshot};
pub mod dnssec;
mod health;
pub use health::HealthSettings;
mod doh_diagnostics;
pub use doh_diagnostics::doh_body_failure_ede;
pub mod native;
pub use native::{
    ForwarderNames, NativePersistentCacheSnapshot, ResourceMonitor, ResourceSnapshot, Service,
    Setup,
};

// Q046-SCOPE-EXCLUDE-BEGIN multi-target-mask-cap
/// Maximum same-priority targets per lookup while adaptive health uses a
/// fixed-width delayed-target mask.
pub const MAX_MULTI_TARGETS: usize = u64::BITS as usize;

fn target_delay_bit(index: usize) -> Option<u64> {
    u32::try_from(index)
        .ok()
        .and_then(|shift| 1_u64.checked_shl(shift))
}
// Q046-SCOPE-EXCLUDE-END multi-target-mask-cap

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
struct QuestionKey {
    name: String,
    class: u16,
    kind: u16,
    peer: SocketAddr,
    protocol: PeerProtocol,
    tls: Option<TlsKey>,
    route: Option<Arc<MultiFlightKey>>,
}

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
struct TlsKey {
    name: String,
    trust_digest: [u8; 32],
    uri: Option<String>,
}

#[derive(Clone)]
struct TlsRoute {
    key: TlsKey,
    trust: EncryptedTrust,
    uri: Option<Uri>,
}

#[derive(Clone)]
enum EncryptedTrust {
    Stream(TlsTrust),
    Quic(DoqTrust),
}

type AnswerCache = ScopedCache<QuestionKey, Arc<CachedReply>>;

struct CachedReply {
    upstream_query: Datagram,
    response: Datagram,
    stored_at_ms: u64,
    age_at_store_ms: u64,
}

impl CachedReply {
    // The scope stores a handle. Charge the allocation, including both Arc
    // counters, once per resident answer regardless of concurrent readers.
    const ENTRY_BYTES: usize = tdns_cache::entry_overhead::<Arc<Self>>()
        + std::mem::size_of::<Arc<Self>>()
        + std::mem::size_of::<Self>()
        + 2 * std::mem::size_of::<usize>();

    fn rebind(&self, request: &Datagram, now_ms: u64, limit: u16) -> Option<Datagram> {
        let age = Duration::from_millis(
            self.age_at_store_ms
                .saturating_add(now_ms.saturating_sub(self.stored_at_ms)),
        );
        self.response
            .rebind_cached_unsigned_address_after(&self.upstream_query, request, age, limit)
            .or_else(|| {
                self.response.rebind_cached_unsigned_negative_address_after(
                    &self.upstream_query,
                    request,
                    age,
                    limit,
                )
            })
    }
}

#[derive(Clone, Copy, Debug)]
pub struct ForwarderLimits {
    pub cache: CacheLimits,
    pub active: NonZeroUsize,
    pub waiters: NonZeroUsize,
    pub udp_payload: u16,
    pub max_ecs_v4: u8,
    pub max_ecs_v6: u8,
}

// The pinned resolver pool reserves 50 queued keys for each active worker.
const QUEUED_PER_ACTIVE: usize = 50;

enum WorkAdmission {
    Active(OwnedSemaphorePermit),
    Queued(OwnedSemaphorePermit),
}

struct WorkContext<'a> {
    admission: WorkAdmission,
    shared_worker: bool,
    selection: Option<&'a Mutex<bool>>,
    observation: Option<&'a health::Observation>,
    route_cache_only: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct WorkCounts {
    pub active: usize,
    pub queued: usize,
}

/// Opt-in unsigned serve-stale timers. Signed data requires a separate
/// validator and signature-expiry check before this policy can apply.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct StalePolicy {
    pub window: Duration,
    pub wait: Duration,
    pub reply_ttl: u32,
    pub retry_delay: Duration,
}

#[derive(Clone, Debug)]
pub enum ResolveError {
    InvalidQuery,
    InvalidPeer,
    InvalidLimits,
    InvalidResponse,
    Unsupported,
    Busy,
    TimedOut,
    ClientWaitTimedOut,
    Superseded,
    Wire(WireError),
    Io(Arc<io::Error>),
}

impl fmt::Display for ResolveError {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidQuery => out.write_str("invalid resolver query"),
            Self::InvalidPeer => out.write_str("invalid upstream peer"),
            Self::InvalidLimits => out.write_str("invalid resolver limits"),
            Self::InvalidResponse => out.write_str("upstream response does not match query"),
            Self::Unsupported => out.write_str("resolver mode is not implemented"),
            Self::Busy => out.write_str("resolver work limit reached"),
            Self::TimedOut => out.write_str("resolver deadline elapsed"),
            Self::ClientWaitTimedOut => out.write_str("client wait for resolver elapsed"),
            Self::Superseded => out.write_str("upstream peer lost concurrent selection"),
            Self::Wire(error) => error.fmt(out),
            Self::Io(error) => error.fmt(out),
        }
    }
}

impl std::error::Error for ResolveError {}

impl From<WireError> for ResolveError {
    fn from(error: WireError) -> Self {
        Self::Wire(error)
    }
}

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
struct FlightKey {
    namespace: Namespace,
    peer: SocketAddr,
    protocol: PeerProtocol,
    tls: Option<TlsKey>,
    query: Vec<u8>,
}

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
enum InvalidResponseKey {
    Single(FlightKey),
    Multi(Arc<MultiFlightKey>),
}

// Keep invalid peer replies out of the answer cache while suppressing repeat
// work for the same route, TLS trust and client query for one bounded interval.
#[derive(Default)]
struct InvalidResponseCache {
    entries: HashMap<InvalidResponseKey, (Instant, usize)>,
    order: VecDeque<(InvalidResponseKey, Instant)>,
    bytes: usize,
}

const INVALID_RESPONSE_TTL: Duration = Duration::from_secs(10);
const MAX_INVALID_RESPONSE_ENTRIES: usize = 1024;
const MAX_INVALID_RESPONSE_BYTES: usize = 1024 * 1024;

impl InvalidResponseCache {
    fn contains(&mut self, key: &InvalidResponseKey, now: Instant) -> bool {
        match self.entries.get(key).copied() {
            Some((expires, _)) if expires > now => true,
            Some(_) => {
                if let Some((_, charge)) = self.entries.remove(key) {
                    self.bytes -= charge;
                }
                false
            }
            None => false,
        }
    }

    fn remember(
        &mut self,
        key: InvalidResponseKey,
        now: Instant,
        capacity: usize,
        byte_limit: usize,
    ) {
        let payload = match &key {
            // The map and eviction queue each own a single-peer query. For a
            // multi-peer query they retain two handles to one route allocation.
            InvalidResponseKey::Single(single) => {
                2 * (single.query.len() + single.tls.as_ref().map_or(0, TlsKey::dynamic_bytes))
            }
            InvalidResponseKey::Multi(multi) => multi.retained_bytes(),
        };
        let charge = 2 * std::mem::size_of::<InvalidResponseKey>()
            + payload
            + std::mem::size_of::<(Instant, usize)>();
        if charge > byte_limit {
            return;
        }
        if let Some((_, prior)) = self.entries.remove(&key) {
            self.bytes -= prior;
        }
        let expires = now + INVALID_RESPONSE_TTL;
        self.bytes += charge;
        self.entries.insert(key.clone(), (expires, charge));
        self.order.push_back((key, expires));
        while let Some((old, due)) = self.order.front() {
            if self.entries.len() <= capacity && self.bytes <= byte_limit && *due > now {
                break;
            }
            let old = old.clone();
            let due = *due;
            self.order.pop_front();
            if self
                .entries
                .get(&old)
                .is_some_and(|(expires, _)| *expires == due)
                && let Some((_, charge)) = self.entries.remove(&old)
            {
                self.bytes -= charge;
            }
        }
    }
}

impl TlsKey {
    fn dynamic_bytes(&self) -> usize {
        self.name.len() + self.uri.as_ref().map_or(0, String::len)
    }
}

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
struct MultiTargetKey {
    namespace: Namespace,
    peer: SocketAddr,
    protocol: PeerProtocol,
    tls: Option<TlsKey>,
}

#[derive(Debug, Eq, Hash, PartialEq)]
struct MultiFlightKey {
    targets: Vec<MultiTargetKey>,
    query: Vec<u8>,
}

impl MultiFlightKey {
    fn retained_bytes(&self) -> usize {
        let allocation = std::mem::size_of::<Self>() + 2 * std::mem::size_of::<usize>();
        self.targets
            .iter()
            .fold(allocation + self.query.len(), |bytes, target| {
                bytes
                    + std::mem::size_of::<MultiTargetKey>()
                    + target.tls.as_ref().map_or(0, TlsKey::dynamic_bytes)
            })
    }
}

type MultiFlights = Arc<Mutex<HashMap<Arc<MultiFlightKey>, Arc<Flight>>>>;

struct Flight {
    original_request: Datagram,
    result: watch::Sender<Option<Result<Arc<Datagram>, ResolveError>>>,
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum PeerProtocol {
    Udp,
    Tcp,
    Tls,
    Https,
    Quic,
}

#[derive(Clone)]
pub struct PeerForwarder {
    peer: SocketAddr,
    protocol: PeerProtocol,
    tls: Option<TlsRoute>,
    dot: Arc<tdns_transport::DotPool<Namespace>>,
    doh: Arc<DohPool<Namespace>>,
    doh_reuse: bool,
    connections: Arc<ConnectionBudget>,
    pool_settings: ConnectionPoolSettings,
    doq: Arc<DoqPool<Namespace>>,
    doq_reuse: bool,
    edns_padding: bool,
    health: Option<Arc<health::Health>>,
    question_backoff: Option<Arc<health::QuestionBackoff>>,
    omitted_diagnostics: Arc<AtomicU64>,
    /// UDP/TCP owners opened directly by this forwarder, outside managed pools.
    sockets: native_sockets::Monitor,
    sources: OutboundSources,
    limits: ForwarderLimits,
    stale: Option<StalePolicy>,
    started: Instant,
    active: Arc<Semaphore>,
    queued: Arc<Semaphore>,
    queued_capacity: usize,
    waiters: Arc<Semaphore>,
    cache: Arc<Mutex<AnswerCache>>,
    cache_sieve: bool,
    persistent_cache: Option<Arc<persistent_cache::PersistentCache>>,
    invalid_responses: Arc<Mutex<InvalidResponseCache>>,
    flights: Arc<Mutex<HashMap<FlightKey, Arc<Flight>>>>,
    multi_flights: MultiFlights,
}

/// Retained name for the original explicit UDP constructor.
pub type UdpForwarder = PeerForwarder;

/// Race one same-priority route's peers. A loser owns no detached worker: its
/// socket and any unfinished cache publication are cancelled with its task.
/// Cache hits are checked before fanout so a warm winner does not contact the
/// previously losing peers.
pub async fn resolve_first_success(
    candidates: Vec<(PeerForwarder, Namespace)>,
    request: &Datagram,
    client_ip: IpAddr,
    deadline: Instant,
) -> Result<Datagram, ResolveError> {
    let requested_at = Instant::now();
    if candidates.is_empty() {
        return Err(ResolveError::InvalidPeer);
    }
    // Q046-SCOPE-EXCLUDE-BEGIN multi-target-mask-cap
    if candidates.len() > MAX_MULTI_TARGETS {
        return Err(ResolveError::InvalidLimits);
    }
    // Q046-SCOPE-EXCLUDE-END multi-target-mask-cap
    if !request.is_request()
        || !request.is_standard_query()
        || !request.recursion_desired()
        || request.is_signed()
        || request.single_question().is_none()
    {
        return Err(ResolveError::InvalidQuery);
    }
    let stale = candidates[0].0.stale;
    if candidates.iter().any(|(peer, _)| peer.stale != stale) {
        return Err(ResolveError::Unsupported);
    }
    if request.eligible_unsigned_a_cache_query() {
        if stale.is_some() {
            let key = multi_flight_key(&candidates, request)?;
            let first = &candidates[0].0;
            let cache_key = multi_cache_key(first, candidates[0].1, request, &key)?;
            if let Some(hit) = first
                .multi_cached_answer(&cache_key, request, client_ip, deadline)
                .await?
            {
                return Ok(hit);
            }
            if let Some((hit, true)) = first
                .multi_stale_answer(&cache_key, request, client_ip, deadline)
                .await?
            {
                return Ok(hit);
            }
            return resolve_multi_shared(
                candidates,
                request,
                client_ip,
                deadline,
                key,
                Some(cache_key),
                requested_at,
            )
            .await;
        }
        for (peer, namespace) in &candidates {
            if let Some(hit) = peer
                .cached_answer(request, client_ip, *namespace, deadline)
                .await?
                && matches!(
                    hit.response_code(),
                    ResponseCode::NoError | ResponseCode::NXDomain | ResponseCode::YXDomain
                )
            {
                return Ok(hit);
            }
        }
        let key = multi_flight_key(&candidates, request)?;
        return resolve_multi_shared(
            candidates,
            request,
            client_ip,
            deadline,
            key,
            None,
            requested_at,
        )
        .await;
    }
    let _client_waiter = tdns_transport::acquire_client_waiter().map_err(|_| ResolveError::Busy)?;
    let _waiter = Arc::clone(&candidates[0].0.waiters)
        .try_acquire_owned()
        .map_err(|_| ResolveError::Busy)?;
    resolve_multi_direct(candidates, request, client_ip, deadline, stale.is_some()).await
}

fn multi_flight_key(
    candidates: &[(PeerForwarder, Namespace)],
    request: &Datagram,
) -> Result<Arc<MultiFlightKey>, ResolveError> {
    let query = request.unsigned_a_sharing_key_at_limit(candidates[0].0.limits.udp_payload)?;
    Ok(Arc::new(MultiFlightKey {
        targets: candidates
            .iter()
            .map(|(peer, namespace)| peer.target_key(*namespace))
            .collect(),
        query,
    }))
}

fn multi_cache_key(
    first: &PeerForwarder,
    namespace: Namespace,
    request: &Datagram,
    route: &Arc<MultiFlightKey>,
) -> Result<CacheKey<QuestionKey>, ResolveError> {
    let mut key = first.cache_key(request, namespace)?;
    key.question.route = Some(Arc::clone(route));
    Ok(key)
}

async fn resolve_multi_shared(
    candidates: Vec<(PeerForwarder, Namespace)>,
    request: &Datagram,
    client_ip: IpAddr,
    deadline: Instant,
    key: Arc<MultiFlightKey>,
    cache_key: Option<CacheKey<QuestionKey>>,
    requested_at: Instant,
) -> Result<Datagram, ResolveError> {
    let first = candidates[0].0.clone();
    let _client_waiter = tdns_transport::acquire_client_waiter().map_err(|_| ResolveError::Busy)?;
    let _waiter = Arc::clone(&first.waiters)
        .try_acquire_owned()
        .map_err(|_| ResolveError::Busy)?;
    let flights = Arc::clone(&first.multi_flights);
    let invalid_key = InvalidResponseKey::Multi(Arc::clone(&key));
    if timeout_at(deadline, first.invalid_responses.lock())
        .await
        .map_err(|_| ResolveError::TimedOut)?
        .contains(&invalid_key, Instant::now())
    {
        return Err(ResolveError::InvalidResponse);
    }
    let flight = {
        let mut active = timeout_at(deadline, flights.lock())
            .await
            .map_err(|_| ResolveError::TimedOut)?;
        if let Some(existing) = active.get(&key) {
            Arc::clone(existing)
        } else {
            if deadline <= Instant::now() {
                return Err(ResolveError::TimedOut);
            }
            let (result, _) = watch::channel(None);
            let flight = Arc::new(Flight {
                original_request: request.clone(),
                result,
            });
            active.insert(Arc::clone(&key), Arc::clone(&flight));
            let this_flight = Arc::clone(&flight);
            let worker = first.clone();
            let worker_cache_key = cache_key.clone();
            tokio::spawn(async move {
                let original = &this_flight.original_request;
                let answer = resolve_multi_direct(
                    candidates,
                    original,
                    client_ip,
                    Instant::now() + Duration::from_secs(4),
                    worker_cache_key.is_some(),
                )
                .await;
                if matches!(&answer, Err(ResolveError::InvalidResponse)) {
                    worker.invalid_responses.lock().await.remember(
                        invalid_key,
                        Instant::now(),
                        worker
                            .limits
                            .cache
                            .entries
                            .get()
                            .min(MAX_INVALID_RESPONSE_ENTRIES),
                        worker
                            .limits
                            .cache
                            .bytes
                            .get()
                            .min(MAX_INVALID_RESPONSE_BYTES),
                    );
                }
                if let Some(cache_key) = worker_cache_key {
                    worker
                        .record_multi_refresh(&cache_key, original, client_ip, &answer)
                        .await;
                }
                this_flight.result.send_replace(Some(answer.map(Arc::new)));
                let mut active = worker.multi_flights.lock().await;
                if active
                    .get(&key)
                    .is_some_and(|current| Arc::ptr_eq(current, &this_flight))
                {
                    active.remove(&key);
                }
            });
            flight
        }
    };
    let mut receiver = flight.result.subscribe();
    let stale_due = first.stale.zip(cache_key.as_ref()).map(|(policy, key)| {
        let remaining = deadline.saturating_duration_since(requested_at);
        (requested_at + policy.wait.min(remaining / 2), key)
    });
    let mut stale_checked = false;
    loop {
        if deadline <= Instant::now() {
            return Err(ResolveError::ClientWaitTimedOut);
        }
        let answer = { receiver.borrow().clone() };
        if let Some(answer) = answer {
            if let Some(cache_key) = &cache_key
                && refresh_failed(answer.as_deref(), request)
                && let Some((stale, _)) = first
                    .multi_stale_answer(cache_key, request, client_ip, deadline)
                    .await?
            {
                return Ok(stale);
            }
            return answer.and_then(|response| {
                response
                    .rebind_shared_unsigned_a_at_limit(
                        &flight.original_request,
                        request,
                        first.limits.udp_payload,
                    )
                    .ok_or(ResolveError::InvalidResponse)
            });
        }
        if let Some((due, cache_key)) = stale_due
            && !stale_checked
        {
            tokio::select! {
                biased;
                _ = sleep_until(deadline) => return Err(ResolveError::ClientWaitTimedOut),
                changed = receiver.changed() => {
                    changed.map_err(|_| ResolveError::InvalidResponse)?;
                }
                _ = sleep_until(due) => {
                    stale_checked = true;
                    if let Some((stale, _)) = first
                        .multi_stale_answer(cache_key, request, client_ip, deadline)
                        .await?
                    {
                        return Ok(stale);
                    }
                }
            }
        } else {
            timeout_at(deadline, receiver.changed())
                .await
                .map_err(|_| ResolveError::ClientWaitTimedOut)?
                .map_err(|_| ResolveError::InvalidResponse)?;
        }
    }
}

async fn resolve_multi_direct(
    candidates: Vec<(PeerForwarder, Namespace)>,
    request: &Datagram,
    client_ip: IpAddr,
    deadline: Instant,
    route_cache_only: bool,
) -> Result<Datagram, ResolveError> {
    // Q046-SCOPE-EXCLUDE-BEGIN multi-target-mask-cap
    if candidates.is_empty() || candidates.len() > MAX_MULTI_TARGETS {
        return Err(ResolveError::InvalidLimits);
    }
    // Q046-SCOPE-EXCLUDE-END multi-target-mask-cap
    let udp_payload = candidates[0].0.limits.udp_payload;
    // Attribute one route response to its coordinator. Candidate forwarders
    // may have separate monitors when this public API is used directly.
    let omitted_counter = Arc::clone(&candidates[0].0.omitted_diagnostics);
    let mut tasks = JoinSet::new();
    let winner = Arc::new(Mutex::new(false));
    let observations = health::observations(&candidates, request);
    let (delayed, retry_at) =
        health::schedule(&candidates, &observations, Instant::now(), deadline);
    let mut observations = observations.into_iter();
    for (index, (peer, namespace)) in candidates.into_iter().enumerate() {
        // Q046-SCOPE-EXCLUDE-BEGIN multi-target-mask-cap
        let Some(target_bit) = target_delay_bit(index) else {
            tasks.abort_all();
            return Err(ResolveError::InvalidLimits);
        };
        // Q046-SCOPE-EXCLUDE-END multi-target-mask-cap
        let query = request.clone();
        let observation = observations.next().flatten();
        let selection = Arc::clone(&winner);
        tasks.spawn(async move {
            // Q046-SCOPE-EXCLUDE-BEGIN multi-target-mask-cap
            if delayed & target_bit != 0 {
                sleep_until(retry_at).await;
            }
            // Q046-SCOPE-EXCLUDE-END multi-target-mask-cap
            let admission = peer.admit_work()?;
            peer.resolve_inner(
                &query,
                client_ip,
                namespace,
                deadline,
                WorkContext {
                    admission,
                    shared_worker: false,
                    selection: Some(&selection),
                    observation: observation.as_ref(),
                    route_cache_only,
                },
            )
            .await
        });
    }
    let mut failed_responses = Vec::new();
    let mut last_error = None;
    while let Some(done) = tasks.join_next().await {
        match done {
            Ok(Ok(response))
                if matches!(
                    response.response_code(),
                    ResponseCode::NoError | ResponseCode::NXDomain | ResponseCode::YXDomain
                ) =>
            {
                tasks.shutdown().await;
                return Ok(response);
            }
            Ok(Ok(response)) => failed_responses.push(response),
            Ok(Err(error)) => record_multi_error(&mut last_error, error),
            Err(error) => record_multi_error(
                &mut last_error,
                ResolveError::Io(Arc::new(io::Error::other(error))),
            ),
        }
    }
    if !failed_responses.is_empty() {
        return all_failed_response(request, &failed_responses, udp_payload, &omitted_counter);
    }
    if deadline <= Instant::now() {
        return Err(ResolveError::TimedOut);
    }
    Err(last_error.unwrap_or(ResolveError::InvalidResponse))
}

fn record_multi_error(last_error: &mut Option<ResolveError>, error: ResolveError) {
    // A malformed reply must not mask another peer's operational failure:
    // only an all-invalid route is eligible for invalid-response suppression.
    if !matches!(error, ResolveError::InvalidResponse) || last_error.is_none() {
        *last_error = Some(error);
    }
}

fn all_failed_response(
    request: &Datagram,
    failures: &[Datagram],
    udp_payload: u16,
    omitted_counter: &AtomicU64,
) -> Result<Datagram, ResolveError> {
    let (name, class, kind) = request
        .single_question()
        .ok_or(ResolveError::InvalidQuery)?;
    let question = format!("{} {kind} {class}", name.to_ascii());
    let mut result = request.reply(ResponseCode::ServFail, true, udp_payload);
    for (index, response) in failures.iter().rev().enumerate() {
        for data in response.response_ede() {
            result.append_response_ede(data)?;
        }
        let status = match response.response_code() {
            ResponseCode::ServFail => "ServerFailure".to_owned(),
            ResponseCode::Refused => "Refused".to_owned(),
            other => format!("{other:?}"),
        };
        let text = format!("upstream returned RCODE={status} for {question}");
        let mut data = 22u16.to_be_bytes().to_vec();
        data.extend_from_slice(text.as_bytes());
        result.append_response_ede(&data)?;
        if index == 0 && failures.len() > 1 {
            let mut data = 13u16.to_be_bytes().to_vec();
            data.extend_from_slice(question.as_bytes());
            result.append_response_ede(&data)?;
        }
    }
    let omitted = u64::try_from(result.fit_response_ede_count()?).unwrap_or(u64::MAX);
    if omitted != 0 {
        let _ = omitted_counter.try_update(Ordering::Relaxed, Ordering::Relaxed, |count| {
            Some(count.saturating_add(omitted))
        });
    }
    Ok(result)
}

impl PeerForwarder {
    fn now_ms(&self) -> u64 {
        u64::try_from(self.started.elapsed().as_millis()).unwrap_or(u64::MAX)
    }

    pub fn new(
        peer: SocketAddr,
        sources: OutboundSources,
        limits: ForwarderLimits,
    ) -> Result<Self, ResolveError> {
        Self::with_protocol(peer, PeerProtocol::Udp, sources, limits)
    }

    pub fn with_protocol(
        peer: SocketAddr,
        protocol: PeerProtocol,
        sources: OutboundSources,
        limits: ForwarderLimits,
    ) -> Result<Self, ResolveError> {
        Self::with_protocol_and_eviction(peer, protocol, sources, limits, false)
    }

    /// Select SIEVE or the default FIFO policy before publishing the shared cache.
    pub fn with_protocol_and_eviction(
        peer: SocketAddr,
        protocol: PeerProtocol,
        sources: OutboundSources,
        limits: ForwarderLimits,
        sieve: bool,
    ) -> Result<Self, ResolveError> {
        if matches!(
            protocol,
            PeerProtocol::Tls | PeerProtocol::Https | PeerProtocol::Quic
        ) {
            return Err(ResolveError::Unsupported);
        }
        validate_peer(peer)?;
        let queued_capacity = limits
            .active
            .get()
            .checked_mul(QUEUED_PER_ACTIVE)
            .ok_or(ResolveError::InvalidLimits)?;
        if limits.udp_payload < 512
            || limits.max_ecs_v4 > 32
            || limits.max_ecs_v6 > 128
            || limits.active.get() > Semaphore::MAX_PERMITS
            || limits.waiters.get() > Semaphore::MAX_PERMITS
            || queued_capacity > Semaphore::MAX_PERMITS
        {
            return Err(ResolveError::InvalidLimits);
        }
        let connections = Arc::new(ConnectionBudget::default());
        Ok(Self {
            peer,
            protocol,
            tls: None,
            dot: Arc::new(tdns_transport::DotPool::with_budget(connections.clone())),
            doh: Arc::new(DohPool::with_budget(connections.clone())),
            doh_reuse: false,
            doq: Arc::new(DoqPool::with_budget(connections.clone())),
            doq_reuse: false,
            connections,
            pool_settings: ConnectionPoolSettings::default(),
            edns_padding: false,
            health: None,
            question_backoff: None,
            omitted_diagnostics: Arc::default(),
            sockets: native_sockets::Monitor::default(),
            sources,
            active: Arc::new(Semaphore::new(limits.active.get())),
            queued: Arc::new(Semaphore::new(queued_capacity)),
            queued_capacity,
            waiters: Arc::new(Semaphore::new(limits.waiters.get())),
            cache: Arc::new(Mutex::new(if sieve {
                ScopedCache::with_sieve(limits.cache)
            } else {
                ScopedCache::new(limits.cache)
            })),
            cache_sieve: sieve,
            persistent_cache: None,
            invalid_responses: Arc::new(Mutex::new(InvalidResponseCache::default())),
            flights: Arc::new(Mutex::new(HashMap::new())),
            multi_flights: Arc::new(Mutex::new(HashMap::new())),
            limits,
            stale: None,
            started: Instant::now(),
        })
    }

    /// Enable experimental, opt-in persistence for the fresh unsigned answer
    /// cache. The caller must pass a stable digest of all effective forwarding
    /// policy inputs; a mismatch discards the old snapshot. The file checksum
    /// detects accidental corruption but is not keyed authentication, so the
    /// configured path must remain under operator-controlled filesystem access.
    pub fn with_persistent_cache(
        mut self,
        path: impl AsRef<Path>,
        policy: [u8; 32],
    ) -> Result<(Self, PersistentCacheRestore), io::Error> {
        let (persistence, cache, status) = persistent_cache::PersistentCache::open(
            path.as_ref(),
            policy,
            self.limits.cache,
            self.cache_sieve,
            self.now_ms(),
        )?;
        self.cache = Arc::new(Mutex::new(cache));
        self.persistent_cache = Some(Arc::new(persistence));
        Ok((self, status))
    }

    /// Atomically save the currently fresh, cacheable unsigned answers.
    /// Multi-peer route entries retain their ordered peer and namespace key so
    /// they are restored only for the same route after restart.
    pub async fn persist_cache(&self) -> Result<(), io::Error> {
        if let Some(persistence) = &self.persistent_cache {
            persistence
                .save_peer(self, persistent_cache::SaveMode::Always)
                .await?;
        }
        Ok(())
    }

    /// Publish a periodic snapshot when cache contents, expiry or policy change.
    ///
    /// Returns `Ok(false)` when persistence is disabled or the last successful
    /// snapshot still applies. A failed write is retried on the next call.
    /// Use [`Self::persist_cache`] for an unconditional save at shutdown.
    pub async fn persist_cache_if_changed(&self) -> io::Result<bool> {
        match &self.persistent_cache {
            Some(persistence) => {
                persistence
                    .save_peer(self, persistent_cache::SaveMode::IfChanged)
                    .await
            }
            None => Ok(false),
        }
    }

    /// Rebind future snapshots to a newly published forwarding configuration.
    pub fn update_persistent_cache_policy(&self, policy: [u8; 32]) -> Result<(), io::Error> {
        if let Some(persistence) = &self.persistent_cache {
            persistence.set_policy(policy)?;
        }
        Ok(())
    }

    fn reset_doh_pool(&mut self) {
        self.doh = Arc::new(DohPool::with_budget_and_send_tracking(
            self.connections.clone(),
            self.question_backoff.is_some(),
        ));
    }

    /// Opt in to bounded HTTP/2 reuse for explicit HTTPS peers on this forwarder.
    pub fn with_doh_reuse(mut self, enabled: bool) -> Self {
        if self.doh_reuse != enabled {
            self.reset_doh_pool();
            self.doh_reuse = enabled;
        }
        self
    }

    fn pool_transport(&self) -> Result<tdns_transport::Transport, ResolveError> {
        match self.protocol {
            PeerProtocol::Tls => Ok(tdns_transport::Transport::Dot),
            PeerProtocol::Https => Ok(tdns_transport::Transport::Doh2),
            PeerProtocol::Quic => Ok(tdns_transport::Transport::Doq),
            _ => Err(ResolveError::Unsupported),
        }
    }

    /// Check pool settings for a reload without reserving upstream capacity.
    ///
    /// The first connection registers the endpoint and checks for conflicts
    /// again. Use [`Self::with_connection_pool_settings`] to register it now.
    ///
    /// # Errors
    ///
    /// Returns [`ResolveError::Unsupported`] for UDP or TCP and
    /// [`ResolveError::InvalidLimits`] if a registered endpoint has other settings.
    pub fn prepare_connection_pool_settings(
        mut self,
        settings: ConnectionPoolSettings,
    ) -> Result<Self, ResolveError> {
        self.connections
            .check_upstream_settings(self.pool_transport()?, self.peer, settings)
            .map_err(|_| ResolveError::InvalidLimits)?;
        self.pool_settings = settings;
        Ok(self)
    }

    /// Configure an explicit encrypted endpoint before publishing its forwarder.
    /// Conflicting policies for aliases of the same physical endpoint are rejected.
    pub fn with_connection_pool_settings(
        mut self,
        settings: ConnectionPoolSettings,
    ) -> Result<Self, ResolveError> {
        let transport = self.pool_transport()?;
        self.connections
            .upstream(transport, self.peer, settings)
            .map_err(|_| ResolveError::InvalidLimits)?;
        self.pool_settings = settings;
        Ok(self)
    }

    /// Reuse QUIC connections for requests with the same view and transport policy.
    pub fn with_doq_reuse(mut self, enabled: bool) -> Self {
        if self.doq_reuse != enabled {
            self.doq = Arc::new(DoqPool::with_budget(self.connections.clone()));
            self.doq_reuse = enabled;
        }
        self
    }

    /// Pad eligible outgoing DoT and DoH queries to 128-byte boundaries.
    ///
    /// A peer can pad a reply independently of this setting. On these transports
    /// we always discard unsigned reply padding before cache admission and delivery.
    pub fn with_edns_padding(mut self, enabled: bool) -> Self {
        self.edns_padding = enabled;
        self
    }

    pub fn with_stale_policy(mut self, stale: StalePolicy) -> Result<Self, ResolveError> {
        if stale.window.as_secs() == 0
            || stale.window > Duration::from_secs(7 * 24 * 60 * 60)
            || stale.wait.is_zero()
            || stale.wait > Duration::from_secs(4)
            || stale.reply_ttl == 0
            || stale.retry_delay.as_secs() == 0
            || stale.retry_delay > stale.window
        {
            return Err(ResolveError::InvalidLimits);
        }
        self.stale = Some(stale);
        Ok(self)
    }

    fn admit_work(&self) -> Result<WorkAdmission, ResolveError> {
        if let Ok(permit) = Arc::clone(&self.active).try_acquire_owned() {
            return Ok(WorkAdmission::Active(permit));
        }
        Arc::clone(&self.queued)
            .try_acquire_owned()
            .map(WorkAdmission::Queued)
            .map_err(|_| ResolveError::Busy)
    }

    /// Snapshot of work slots held across all peers sharing this resolver.
    pub fn work_counts(&self) -> WorkCounts {
        WorkCounts {
            active: self.limits.active.get() - self.active.available_permits(),
            queued: self.queued_capacity - self.queued.available_permits(),
        }
    }

    fn cache_key(
        &self,
        request: &Datagram,
        namespace: Namespace,
    ) -> Result<CacheKey<QuestionKey>, ResolveError> {
        let (name, class, kind) = request
            .single_question()
            .ok_or(ResolveError::InvalidQuery)?;
        Ok(CacheKey {
            question: QuestionKey {
                name: name.to_lowercase().to_ascii(),
                class: u16::from(class),
                kind: u16::from(kind),
                peer: self.peer,
                protocol: self.protocol,
                tls: self.tls.as_ref().map(|route| route.key.clone()),
                route: None,
            },
            namespace,
        })
    }

    /// Share bounded work and cache storage with another peer. The peer and
    /// protocol, TLS name and trust digest are part of both cache and flight keys, so a response cannot
    /// cross this boundary even if the caller reuses a namespace.
    pub fn for_peer(&self, peer: SocketAddr, protocol: PeerProtocol) -> Result<Self, ResolveError> {
        if matches!(
            protocol,
            PeerProtocol::Tls | PeerProtocol::Https | PeerProtocol::Quic
        ) {
            return Err(ResolveError::Unsupported);
        }
        validate_peer(peer)?;
        let mut selected = self.clone();
        selected.peer = peer;
        selected.protocol = protocol;
        selected.tls = None;
        Ok(selected)
    }

    /// Select a certificate-authenticated DoT peer while preserving the shared
    /// work and cache limits. The name and trust set partition cached work.
    pub fn for_tls_peer(
        &self,
        peer: SocketAddr,
        name: &str,
        trust: TlsTrust,
    ) -> Result<Self, ResolveError> {
        validate_peer(peer)?;
        let name = name.trim_end_matches('.').to_ascii_lowercase();
        if name.is_empty() || TlsTrust::validate_name(&name).is_err() {
            return Err(ResolveError::InvalidPeer);
        }
        let mut selected = self.clone();
        selected.peer = peer;
        selected.protocol = PeerProtocol::Tls;
        selected.tls = Some(TlsRoute {
            key: TlsKey {
                name,
                trust_digest: trust.digest(),
                uri: None,
            },
            trust: EncryptedTrust::Stream(trust),
            uri: None,
        });
        Ok(selected)
    }

    /// Select a certificate-authenticated DNS-over-QUIC peer.
    pub fn for_quic_peer(
        &self,
        peer: SocketAddr,
        name: &str,
        trust: DoqTrust,
    ) -> Result<Self, ResolveError> {
        validate_peer(peer)?;
        let name = name.trim_end_matches('.').to_ascii_lowercase();
        if name.is_empty() || TlsTrust::validate_name(&name).is_err() {
            return Err(ResolveError::InvalidPeer);
        }
        let mut selected = self.clone();
        selected.peer = peer;
        selected.protocol = PeerProtocol::Quic;
        selected.tls = Some(TlsRoute {
            key: TlsKey {
                name,
                trust_digest: trust.digest(),
                uri: None,
            },
            trust: EncryptedTrust::Quic(trust),
            uri: None,
        });
        Ok(selected)
    }

    /// Select one authenticated DNS-over-HTTPS peer and its exact URI.
    /// URI, certificate name and trust set all partition cached work.
    pub fn for_https_peer(
        &self,
        peer: SocketAddr,
        name: &str,
        uri: &str,
        trust: TlsTrust,
    ) -> Result<Self, ResolveError> {
        validate_peer(peer)?;
        let name = name.trim_end_matches('.').to_ascii_lowercase();
        if name.is_empty() || TlsTrust::validate_name(&name).is_err() {
            return Err(ResolveError::InvalidPeer);
        }
        let parsed: Uri = uri.parse().map_err(|_| ResolveError::InvalidPeer)?;
        if parsed.scheme_str() != Some("https")
            || !parsed.authority().is_some_and(|authority| {
                !authority.as_str().contains('@')
                    && authority
                        .host()
                        .trim_matches(['[', ']'])
                        .eq_ignore_ascii_case(&name)
            })
            || parsed.port_u16().unwrap_or(443) != peer.port()
            || parsed.path().is_empty()
        {
            return Err(ResolveError::InvalidPeer);
        }
        let mut selected = self.clone();
        selected.peer = peer;
        selected.protocol = PeerProtocol::Https;
        selected.tls = Some(TlsRoute {
            key: TlsKey {
                name,
                trust_digest: trust.digest(),
                uri: Some(uri.to_owned()),
            },
            trust: EncryptedTrust::Stream(trust),
            uri: Some(parsed),
        });
        Ok(selected)
    }

    /// Resolve against this explicit peer. `client_ip` is the kernel or
    /// trusted-proxy client address. A public ECS prefix covering that address
    /// uses the address for cache lookup; otherwise the supplied ECS address
    /// follows the configured forwarding policy. The namespace identifies
    /// the selected route, policy view and validation generation.
    pub async fn resolve(
        &self,
        request: &Datagram,
        client_ip: IpAddr,
        namespace: Namespace,
        deadline: Instant,
    ) -> Result<Datagram, ResolveError> {
        let requested_at = Instant::now();
        if deadline <= requested_at {
            return Err(ResolveError::TimedOut);
        }
        if !request.is_request()
            || !request.is_standard_query()
            || !request.recursion_desired()
            || request.is_signed()
            || request.single_question().is_none()
        {
            return Err(ResolveError::InvalidQuery);
        }
        // Warm answers never consume a waiter. A cold eligible A query may
        // join an existing worker even after that worker's first caller left.
        if request.eligible_unsigned_a_cache_query() {
            if let Some(hit) = self
                .cached_answer(request, client_ip, namespace, deadline)
                .await?
            {
                return Ok(hit);
            }
            if let Some((stale, true)) = self
                .stale_answer(request, client_ip, namespace, deadline)
                .await?
            {
                return Ok(stale);
            }
            return self
                .resolve_shared(request, client_ip, namespace, deadline, requested_at)
                .await;
        }
        let _client_waiter =
            tdns_transport::acquire_client_waiter().map_err(|_| ResolveError::Busy)?;
        let _waiter = self.waiters.try_acquire().map_err(|_| ResolveError::Busy)?;
        let admission = self.admit_work()?;
        self.resolve_inner(
            request,
            client_ip,
            namespace,
            deadline,
            WorkContext {
                admission,
                shared_worker: false,
                selection: None,
                observation: None,
                route_cache_only: false,
            },
        )
        .await
    }

    async fn cached_answer(
        &self,
        request: &Datagram,
        client_ip: IpAddr,
        namespace: Namespace,
        deadline: Instant,
    ) -> Result<Option<Datagram>, ResolveError> {
        if deadline <= Instant::now() {
            return Err(ResolveError::TimedOut);
        }
        let client_ecs = request.request_ecs()?;
        let address = cache_lookup_address(client_ecs, client_ip);
        let source = client_ecs.map(|ecs| ecs.source_prefix);
        let key = self.cache_key(request, namespace)?;
        let now = self.now_ms();
        let hit = {
            let cache = timeout_at(deadline, self.cache.lock())
                .await
                .map_err(|_| ResolveError::TimedOut)?;
            cache
                .lookup(&key, address, source, now)
                .map(|hit| (Arc::clone(hit.answer), hit.public_scope))
        };
        if let Some((cached, public_scope)) = hit
            && let Some(mut response) = cached.rebind(request, now, self.limits.udp_payload)
        {
            if deadline <= Instant::now() {
                return Err(ResolveError::TimedOut);
            }
            if let Some(scope) = public_scope {
                response.set_response_ecs(request, scope, self.limits.udp_payload)?;
            }
            return Ok(Some(response));
        }
        Ok(None)
    }

    async fn stale_answer(
        &self,
        request: &Datagram,
        client_ip: IpAddr,
        namespace: Namespace,
        deadline: Instant,
    ) -> Result<Option<(Datagram, bool)>, ResolveError> {
        let Some(policy) = self.stale else {
            return Ok(None);
        };
        if deadline <= Instant::now() {
            return Err(ResolveError::TimedOut);
        }
        let client_ecs = request.request_ecs()?;
        let address = cache_lookup_address(client_ecs, client_ip);
        let source = client_ecs.map(|ecs| ecs.source_prefix);
        let key = self.cache_key(request, namespace)?;
        let now = self.now_ms();
        let hit = {
            let cache = timeout_at(deadline, self.cache.lock())
                .await
                .map_err(|_| ResolveError::TimedOut)?;
            cache.lookup_stale(&key, address, source, now).map(|hit| {
                (
                    Arc::clone(hit.answer),
                    hit.public_scope,
                    hit.retry_remaining,
                )
            })
        };
        let Some((cached, public_scope, retry_remaining)) = hit else {
            return Ok(None);
        };
        let ttl = if retry_remaining > 0 {
            policy
                .reply_ttl
                .min(u32::try_from(retry_remaining.saturating_add(999) / 1000).unwrap_or(u32::MAX))
        } else {
            policy.reply_ttl
        };
        let Some(mut response) = cached.response.rebind_stale_unsigned(
            &cached.upstream_query,
            request,
            ttl,
            self.limits.udp_payload,
        ) else {
            return Ok(None);
        };
        if let Some(scope) = public_scope {
            response.set_response_ecs(request, scope, self.limits.udp_payload)?;
        }
        if deadline <= Instant::now() {
            return Err(ResolveError::TimedOut);
        }
        Ok(Some((response, retry_remaining > 0)))
    }

    async fn multi_cached_answer(
        &self,
        key: &CacheKey<QuestionKey>,
        request: &Datagram,
        client_ip: IpAddr,
        deadline: Instant,
    ) -> Result<Option<Datagram>, ResolveError> {
        let now = self.now_ms();
        let hit = {
            let cache = timeout_at(deadline, self.cache.lock())
                .await
                .map_err(|_| ResolveError::TimedOut)?;
            cache
                .lookup(key, client_ip, None, now)
                .map(|hit| Arc::clone(hit.answer))
        };
        let Some(cached) = hit else {
            return Ok(None);
        };
        let mut response = cached.rebind(request, now, self.limits.udp_payload);
        if let Some(reply) = response.as_mut()
            && let Some(scope) = cached.response.ecs_option()?.map(|ecs| ecs.scope_prefix)
        {
            reply.set_response_ecs(request, scope, self.limits.udp_payload)?;
        }
        if deadline <= Instant::now() {
            return Err(ResolveError::TimedOut);
        }
        Ok(response)
    }

    async fn multi_stale_answer(
        &self,
        key: &CacheKey<QuestionKey>,
        request: &Datagram,
        client_ip: IpAddr,
        deadline: Instant,
    ) -> Result<Option<(Datagram, bool)>, ResolveError> {
        let Some(policy) = self.stale else {
            return Ok(None);
        };
        let now = self.now_ms();
        let hit = {
            let cache = timeout_at(deadline, self.cache.lock())
                .await
                .map_err(|_| ResolveError::TimedOut)?;
            cache
                .lookup_stale(key, client_ip, None, now)
                .map(|hit| (Arc::clone(hit.answer), hit.retry_remaining))
        };
        let Some((cached, retry_remaining)) = hit else {
            return Ok(None);
        };
        let ttl = if retry_remaining > 0 {
            policy
                .reply_ttl
                .min(u32::try_from(retry_remaining.saturating_add(999) / 1000).unwrap_or(u32::MAX))
        } else {
            policy.reply_ttl
        };
        let Some(mut response) = cached.response.rebind_stale_unsigned(
            &cached.upstream_query,
            request,
            ttl,
            self.limits.udp_payload,
        ) else {
            return Ok(None);
        };
        if let Some(scope) = cached.response.ecs_option()?.map(|ecs| ecs.scope_prefix) {
            response.set_response_ecs(request, scope, self.limits.udp_payload)?;
        }
        if deadline <= Instant::now() {
            return Err(ResolveError::TimedOut);
        }
        Ok(Some((response, retry_remaining > 0)))
    }

    async fn record_multi_refresh(
        &self,
        key: &CacheKey<QuestionKey>,
        request: &Datagram,
        client_ip: IpAddr,
        answer: &Result<Datagram, ResolveError>,
    ) {
        let Some(policy) = self.stale else {
            return;
        };
        let now = self.now_ms();
        let mut cache = self.cache.lock().await;
        match answer {
            Ok(response) => {
                let ttl = response
                    .cacheable_unsigned_a_ttl(request)
                    .or_else(|| response.cacheable_unsigned_negative_ttl(request));
                if let Some(ttl) = ttl {
                    let (Ok(query_bytes), Ok(response_bytes)) =
                        (request.encode_internal(), response.encode_internal())
                    else {
                        cache.remove_key(key);
                        return;
                    };
                    let Some(route) = key.question.route.as_ref() else {
                        return;
                    };
                    let bytes = query_bytes
                        .len()
                        .saturating_add(response_bytes.len())
                        .saturating_add(route.retained_bytes())
                        .saturating_add(key.question.name.len())
                        .saturating_add(key.question.tls.as_ref().map_or(0, TlsKey::dynamic_bytes))
                        .saturating_add(CachedReply::ENTRY_BYTES)
                        .saturating_add(std::mem::size_of::<CacheKey<QuestionKey>>());
                    let address = request
                        .request_ecs()
                        .ok()
                        .flatten()
                        .map_or(client_ip, |ecs| ecs.address);
                    let max_source = if address.is_ipv4() { 32 } else { 128 };
                    cache.purge_expired(now);
                    cache.reclaim_stale_for_admission(now, bytes);
                    let expires_at = now.saturating_add(u64::from(ttl).saturating_mul(1000));
                    let stale_until = expires_at.saturating_add(duration_ms(policy.window));
                    if !cache.insert_with_stale(
                        key.clone(),
                        address,
                        0,
                        max_source,
                        UpstreamEcsScope::Absent,
                        expires_at,
                        stale_until,
                        bytes,
                        Arc::new(CachedReply {
                            upstream_query: request.clone(),
                            response: response.clone(),
                            stored_at_ms: now,
                            age_at_store_ms: 0,
                        }),
                    ) {
                        cache.remove_key(key);
                    }
                } else if response.definitive_unsigned_refresh(request) {
                    cache.remove_key(key);
                } else {
                    cache.mark_refresh_failed(
                        key,
                        client_ip,
                        None,
                        now,
                        now.saturating_add(duration_ms(policy.retry_delay)),
                    );
                }
            }
            Err(_) => {
                cache.mark_refresh_failed(
                    key,
                    client_ip,
                    None,
                    now,
                    now.saturating_add(duration_ms(policy.retry_delay)),
                );
            }
        }
    }

    async fn resolve_shared(
        &self,
        request: &Datagram,
        client_ip: IpAddr,
        namespace: Namespace,
        deadline: Instant,
        requested_at: Instant,
    ) -> Result<Datagram, ResolveError> {
        if deadline <= Instant::now() {
            return Err(ResolveError::TimedOut);
        }
        let _client_waiter =
            tdns_transport::acquire_client_waiter().map_err(|_| ResolveError::Busy)?;
        let _waiter = self.waiters.try_acquire().map_err(|_| ResolveError::Busy)?;
        // Key the original client wire. Two distinct ECS inputs can collapse
        // after the upstream cap, but their client replies must stay separate.
        let mut query = request.encode_internal()?;
        query[..2].fill(0);
        let key = FlightKey {
            namespace,
            peer: self.peer,
            protocol: self.protocol,
            tls: self.tls.as_ref().map(|route| route.key.clone()),
            query,
        };
        let invalid_key = InvalidResponseKey::Single(key.clone());
        if timeout_at(deadline, self.invalid_responses.lock())
            .await
            .map_err(|_| ResolveError::TimedOut)?
            .contains(&invalid_key, Instant::now())
        {
            return Err(ResolveError::InvalidResponse);
        }
        let flight = {
            let mut flights = timeout_at(deadline, self.flights.lock())
                .await
                .map_err(|_| ResolveError::TimedOut)?;
            if let Some(existing) = flights.get(&key) {
                Arc::clone(existing)
            } else {
                if deadline <= Instant::now() {
                    return Err(ResolveError::TimedOut);
                }
                let admission = self.admit_work()?;
                let (result, _) = watch::channel(None);
                let flight = Arc::new(Flight {
                    original_request: request.clone(),
                    result,
                });
                flights.insert(key.clone(), Arc::clone(&flight));
                let worker = self.clone();
                let this_flight = Arc::clone(&flight);
                tokio::spawn(async move {
                    let original = &this_flight.original_request;
                    let worker_deadline = Instant::now() + Duration::from_secs(4);
                    let answer = worker
                        .resolve_inner(
                            original,
                            client_ip,
                            namespace,
                            worker_deadline,
                            WorkContext {
                                admission,
                                shared_worker: true,
                                selection: None,
                                observation: None,
                                route_cache_only: false,
                            },
                        )
                        .await;
                    if matches!(&answer, Err(ResolveError::InvalidResponse)) {
                        worker.invalid_responses.lock().await.remember(
                            invalid_key,
                            Instant::now(),
                            worker
                                .limits
                                .cache
                                .entries
                                .get()
                                .min(MAX_INVALID_RESPONSE_ENTRIES),
                            worker
                                .limits
                                .cache
                                .bytes
                                .get()
                                .min(MAX_INVALID_RESPONSE_BYTES),
                        );
                    }
                    if refresh_failed(answer.as_ref(), original) {
                        worker
                            .record_refresh_failure(original, client_ip, namespace)
                            .await;
                    }
                    this_flight.result.send_replace(Some(answer.map(Arc::new)));
                    let mut flights = worker.flights.lock().await;
                    if flights
                        .get(&key)
                        .is_some_and(|current| Arc::ptr_eq(current, &this_flight))
                    {
                        flights.remove(&key);
                    }
                });
                flight
            }
        };
        let mut receiver = flight.result.subscribe();
        let stale_due = self.stale.map(|policy| {
            let remaining = deadline.saturating_duration_since(requested_at);
            let wait = policy.wait.min(remaining / 2);
            requested_at + wait
        });
        let mut stale_checked = false;
        loop {
            if deadline <= Instant::now() {
                return Err(ResolveError::ClientWaitTimedOut);
            }
            let answer = { receiver.borrow().clone() };
            if let Some(answer) = answer {
                if refresh_failed(answer.as_deref(), request)
                    && let Some((stale, _)) = self
                        .stale_answer(request, client_ip, namespace, deadline)
                        .await?
                {
                    return Ok(stale);
                }
                return answer.and_then(|response| {
                    response
                        .rebind_shared_unsigned_a(&flight.original_request, request)
                        .ok_or(ResolveError::InvalidResponse)
                });
            }
            if let Some(due) = stale_due
                && !stale_checked
            {
                tokio::select! {
                    biased;
                    _ = sleep_until(deadline) => return Err(ResolveError::ClientWaitTimedOut),
                    changed = receiver.changed() => {
                        changed.map_err(|_| ResolveError::InvalidResponse)?;
                    }
                    _ = sleep_until(due) => {
                        stale_checked = true;
                        if let Some((stale, _)) = self
                            .stale_answer(request, client_ip, namespace, deadline)
                            .await?
                        {
                            return Ok(stale);
                        }
                    }
                }
            } else {
                timeout_at(deadline, receiver.changed())
                    .await
                    .map_err(|_| ResolveError::ClientWaitTimedOut)?
                    .map_err(|_| ResolveError::InvalidResponse)?;
            }
        }
    }

    async fn record_refresh_failure(
        &self,
        request: &Datagram,
        client_ip: IpAddr,
        namespace: Namespace,
    ) {
        let Some(policy) = self.stale else {
            return;
        };
        let Ok(client_ecs) = request.request_ecs() else {
            return;
        };
        let Ok(key) = self.cache_key(request, namespace) else {
            return;
        };
        let address = cache_lookup_address(client_ecs, client_ip);
        let source = client_ecs.map(|ecs| ecs.source_prefix);
        let now = self.now_ms();
        let mut cache = self.cache.lock().await;
        cache.mark_refresh_failed(
            &key,
            address,
            source,
            now,
            now.saturating_add(duration_ms(policy.retry_delay)),
        );
    }

    async fn resolve_inner(
        &self,
        request: &Datagram,
        client_ip: IpAddr,
        namespace: Namespace,
        mut deadline: Instant,
        work: WorkContext<'_>,
    ) -> Result<Datagram, ResolveError> {
        let WorkContext {
            admission,
            shared_worker,
            selection,
            observation,
            route_cache_only,
        } = work;
        if deadline <= Instant::now() {
            return Err(ResolveError::TimedOut);
        }
        if !request.is_request()
            || !request.is_standard_query()
            || !request.recursion_desired()
            || request.is_signed()
        {
            return Err(ResolveError::InvalidQuery);
        }
        let client_ecs = request.request_ecs()?;
        let address = client_ecs.map_or(client_ip, |ecs| ecs.address);
        let max_source = if address.is_ipv4() {
            self.limits.max_ecs_v4
        } else {
            self.limits.max_ecs_v6
        };
        let key = self.cache_key(request, namespace)?;
        if !route_cache_only
            && request.eligible_unsigned_a_cache_query()
            && let Some(response) = self
                .cached_answer(request, client_ip, namespace, deadline)
                .await?
        {
            return Ok(response);
        }
        if deadline <= Instant::now() {
            return Err(ResolveError::TimedOut);
        }
        let _permit = match admission {
            WorkAdmission::Active(permit) => permit,
            WorkAdmission::Queued(queued) => {
                let permit = if shared_worker {
                    Arc::clone(&self.active)
                        .acquire_owned()
                        .await
                        .map_err(|_| ResolveError::Busy)?
                } else {
                    tokio::select! {
                        biased;
                        _ = sleep_until(deadline) => return Err(ResolveError::TimedOut),
                        permit = Arc::clone(&self.active).acquire_owned() => {
                            permit.map_err(|_| ResolveError::Busy)?
                        },
                    }
                };
                drop(queued);
                permit
            }
        };
        if shared_worker {
            deadline = Instant::now() + Duration::from_secs(4);
        }
        let mut upstream_query = request.with_ecs_source_cap(max_source)?;
        let dot_or_doh = matches!(self.protocol, PeerProtocol::Tls | PeerProtocol::Https);
        let (mut response, size, query_bytes, upstream_ecs, upstream_address, upstream_source) = loop {
            let upstream_ecs_request = upstream_query.request_ecs()?;
            let upstream_address = upstream_ecs_request.map_or(address, |ecs| ecs.address);
            let upstream_source = upstream_ecs_request.map_or(0, |ecs| ecs.source_prefix);
            let query_bytes = upstream_query.encode_internal()?;
            let padded = if dot_or_doh && self.edns_padding {
                upstream_query.encode_encrypted_query_with_padding()?
            } else {
                None
            };
            let recovery = self.recovery_lease(namespace)?;
            let exchange_started = Instant::now();
            let observation_guard = self.exchange_observation(namespace);
            let mut sent = false;
            let result = self
                .exchange(
                    &upstream_query,
                    padded.as_deref().unwrap_or(&query_bytes),
                    namespace,
                    deadline,
                    &mut sent,
                )
                .await;
            if let Some(observation) = observation
                && sent
                && matches!(result, Err(ResolveError::TimedOut))
            {
                observation.record(true);
            }
            self.observe_exchange(namespace, result.as_ref().err(), exchange_started.elapsed());
            if let Some(guard) = observation_guard {
                guard.complete();
            }
            drop(recovery);
            let (mut response, mut size) = result?;
            if !response.is_answer_to(&upstream_query) || response.is_truncated() {
                return Err(ResolveError::InvalidResponse);
            }
            if dot_or_doh {
                size -= response.strip_edns_padding();
            }
            let upstream_ecs = match (upstream_ecs_request, response.ecs_option()?) {
                (None, None) | (Some(_), None) => UpstreamEcsScope::Absent,
                (Some(client), Some(upstream))
                    if upstream.address == client.address
                        && upstream.source_prefix == client.source_prefix =>
                {
                    UpstreamEcsScope::Reported(upstream.scope_prefix)
                }
                _ => return Err(ResolveError::InvalidResponse),
            };
            if response.response_code() == ResponseCode::Refused && upstream_ecs_request.is_some() {
                // RFC 7871 §7.3 requires one retry without ECS so a
                // REFUSED for this name is distinguishable from a peer
                // that refuses the option. The shared deadline bounds it.
                upstream_query = upstream_query.without_request_ecs()?;
                continue;
            }
            break (
                response,
                size,
                query_bytes,
                upstream_ecs,
                upstream_address,
                upstream_source,
            );
        };
        // Inspect the peer's original options before shaping can remove an
        // unsolicited OPT from a client that did not negotiate EDNS.
        let ttl = if !route_cache_only && request.eligible_unsigned_a_cache_query() {
            response
                .cacheable_unsigned_a_ttl(&upstream_query)
                .or_else(|| response.cacheable_unsigned_negative_ttl(&upstream_query))
        } else {
            None
        };
        // Keep the raw options for admission, then discard malformed
        // diagnostics from both the cold reply and the retained cache entry.
        response.discard_malformed_response_ede();
        response.shape_recursive_response(&upstream_query, self.limits.udp_payload)?;
        let mut client_response = response.clone();
        client_response.shape_recursive_response(request, self.limits.udp_payload)?;
        client_response.discard_malformed_response_ede();
        if client_ecs.is_some() {
            let scope = match upstream_ecs {
                UpstreamEcsScope::Absent => 0,
                UpstreamEcsScope::Reported(scope) => scope,
            };
            client_response.set_response_ecs(request, scope, self.limits.udp_payload)?;
        }
        if deadline <= Instant::now() {
            return Err(ResolveError::TimedOut);
        }
        if let Some(observation) = observation {
            match client_response.response_code() {
                ResponseCode::ServFail => observation.record(true),
                ResponseCode::NoError | ResponseCode::NXDomain | ResponseCode::YXDomain => {
                    observation.record(false)
                }
                _ => {}
            }
        }
        let mut winner_guard = if let Some(selection) = selection.filter(|_| {
            matches!(
                client_response.response_code(),
                ResponseCode::NoError | ResponseCode::NXDomain | ResponseCode::YXDomain
            )
        }) {
            let guard = timeout_at(deadline, selection.lock())
                .await
                .map_err(|_| ResolveError::TimedOut)?;
            if *guard {
                return Err(ResolveError::Superseded);
            }
            Some(guard)
        } else {
            None
        };
        if let Some(ttl) = ttl {
            let now = self.now_ms();
            let retained = Arc::new(CachedReply {
                upstream_query,
                response,
                stored_at_ms: now,
                age_at_store_ms: 0,
            });
            let bytes = query_bytes
                .len()
                .saturating_add(size)
                .saturating_add(CachedReply::ENTRY_BYTES)
                .saturating_add(std::mem::size_of::<CacheKey<QuestionKey>>())
                .saturating_add(key.question.name.len())
                .saturating_add(key.question.tls.as_ref().map_or(0, |tls| tls.name.len()));
            let bytes = bytes.saturating_add(
                key.question
                    .tls
                    .as_ref()
                    .and_then(|tls| tls.uri.as_ref())
                    .map_or(0, String::len),
            );
            let mut cache = timeout_at(deadline, self.cache.lock())
                .await
                .map_err(|_| ResolveError::TimedOut)?;
            cache.purge_expired(now);
            cache.reclaim_stale_for_admission(now, bytes);
            let expires_at = now.saturating_add(u64::from(ttl).saturating_mul(1000));
            let stale_until = expires_at
                .saturating_add(self.stale.map_or(0, |policy| duration_ms(policy.window)));
            let old_key = key.clone();
            if !cache.insert_with_stale(
                key,
                upstream_address,
                upstream_source,
                max_source,
                upstream_ecs,
                expires_at,
                stale_until,
                bytes,
                retained,
            ) {
                invalidate_cached_scope(
                    &mut cache,
                    &old_key,
                    upstream_ecs,
                    upstream_address,
                    upstream_source,
                )?;
            }
        } else if !route_cache_only
            && request.eligible_unsigned_a_cache_query()
            && response.definitive_unsigned_refresh(&upstream_query)
        {
            // A definitive changed answer invalidates contradictory ECS
            // scopes. A response without ECS provenance applies globally.
            let mut cache = timeout_at(deadline, self.cache.lock())
                .await
                .map_err(|_| ResolveError::TimedOut)?;
            cache.purge_expired(self.now_ms());
            invalidate_cached_scope(
                &mut cache,
                &key,
                upstream_ecs,
                upstream_address,
                upstream_source,
            )?;
        }
        if deadline <= Instant::now() {
            return Err(ResolveError::TimedOut);
        }
        if let Some(guard) = winner_guard.as_mut() {
            **guard = true;
        }
        Ok(client_response)
    }

    pub async fn cache_entries(&self) -> usize {
        self.cache.lock().await.len()
    }

    async fn exchange(
        &self,
        query: &Datagram,
        query_bytes: &[u8],
        namespace: Namespace,
        deadline: Instant,
        sent: &mut bool,
    ) -> Result<(Datagram, usize), ResolveError> {
        match self.protocol {
            PeerProtocol::Udp => {
                if query_bytes.len() > usize::from(self.limits.udp_payload) {
                    return Err(ResolveError::Unsupported);
                }
                let socket = self
                    .sockets
                    .connect_udp(self.sources.connect_udp(self.peer, deadline))
                    .await
                    .map_err(map_io)?;
                before_deadline(deadline, socket.send(query_bytes)).await?;
                *sent = true;
                let mut buffer = vec![0; u16::MAX as usize];
                let udp_answer = loop {
                    let size = before_deadline(deadline, socket.recv(&mut buffer)).await?;
                    // A late datagram can be malformed as well as stale.
                    // Correlate its ID before decoding so an unrelated packet
                    // cannot end the current lookup. A malformed packet with
                    // the current ID is still a peer response error.
                    if size < 2 || u16::from_be_bytes([buffer[0], buffer[1]]) != query.id() {
                        continue;
                    }
                    // TC can leave the answer section incomplete. A
                    // correlated response header is enough to retry the
                    // original query over TCP; the TCP reply is then fully
                    // decoded and checked before it can reach a client.
                    let truncated_header =
                        size >= 12 && buffer[2] & 0x82 == 0x82 && buffer[2] & 0x78 == 0;
                    let response = match Datagram::decode(&buffer[..size]) {
                        Ok(response) => response,
                        Err(_) if truncated_header => break None,
                        Err(error) => return Err(error.into()),
                    };
                    if response.is_answer_to(query) {
                        break Some((size, response));
                    }
                    // A late packet for a previous transaction can arrive if
                    // the kernel reuses a UDP source port.
                };
                drop(socket);
                match udp_answer {
                    Some((size, response)) if !response.is_truncated() => Ok((response, size)),
                    _ => {
                        *sent = false;
                        self.tcp_exchange(query_bytes, deadline, sent).await
                    }
                }
            }
            PeerProtocol::Tcp => self.tcp_exchange(query_bytes, deadline, sent).await,
            PeerProtocol::Tls => {
                self.tls_exchange(query, query_bytes, namespace, deadline, sent)
                    .await
            }
            PeerProtocol::Https => {
                self.doh_exchange(query, query_bytes, namespace, deadline, sent)
                    .await
            }
            PeerProtocol::Quic => {
                self.doq_exchange(query_bytes, namespace, deadline, sent)
                    .await
            }
        }
    }

    async fn tcp_exchange(
        &self,
        query_bytes: &[u8],
        deadline: Instant,
        sent: &mut bool,
    ) -> Result<(Datagram, usize), ResolveError> {
        let stream = self
            .sockets
            .connect(self.sources.connect_tcp(self.peer, deadline))
            .await
            .map_err(map_io)?;
        framed_exchange(stream, query_bytes, deadline, sent).await
    }

    async fn tls_exchange(
        &self,
        query: &Datagram,
        query_bytes: &[u8],
        namespace: Namespace,
        deadline: Instant,
        sent: &mut bool,
    ) -> Result<(Datagram, usize), ResolveError> {
        let route = self.tls.as_ref().ok_or(ResolveError::Unsupported)?;
        let EncryptedTrust::Stream(trust) = &route.trust else {
            return Err(ResolveError::Unsupported);
        };
        let mut lease = self
            .dot
            .checkout_with_settings(
                namespace,
                DotEndpoint {
                    sources: self.sources,
                    peer: self.peer,
                    name: &route.key.name,
                    trust,
                },
                self.pool_settings,
                deadline,
            )
            .await
            .map_err(map_io)?;
        let result = framed_exchange(lease.stream(), query_bytes, deadline, sent).await?;
        if result.0.is_answer_to(query) && !result.0.is_truncated() {
            lease.recycle();
        }
        Ok(result)
    }

    async fn doh_exchange(
        &self,
        query: &Datagram,
        query_bytes: &[u8],
        namespace: Namespace,
        deadline: Instant,
        sent: &mut bool,
    ) -> Result<(Datagram, usize), ResolveError> {
        let route = self.tls.as_ref().ok_or(ResolveError::Unsupported)?;
        let EncryptedTrust::Stream(trust) = &route.trust else {
            return Err(ResolveError::Unsupported);
        };
        let uri = route.uri.as_ref().ok_or(ResolveError::Unsupported)?;
        let mut doh_query = query_bytes.to_vec();
        doh_query[..2].copy_from_slice(&0u16.to_be_bytes());
        // A pool also owns one-shot connection capacity. Only the opt-in flag
        // permits retaining a correlated session after the exchange.
        let pool_scope = Namespace {
            route: 0,
            ..namespace
        };
        self.doh
            .exchange_with_settings(
                pool_scope,
                DohEndpoint {
                    sources: self.sources,
                    peer: self.peer,
                    name: &route.key.name,
                    uri,
                    trust,
                },
                self.pool_settings,
                &doh_query,
                deadline,
                |wire, age| {
                    let answer = doh_response(wire, query.id(), age);
                    let correlated = answer.as_ref().is_ok_and(|(response, _)| {
                        response.is_answer_to(query) && !response.is_truncated()
                    });
                    (answer, self.doh_reuse && correlated)
                },
            )
            .await
            .map_err(|error| {
                *sent = tdns_transport::is_confirmed_send_timeout(&error);
                map_io(error)
            })?
    }

    async fn doq_exchange(
        &self,
        query_bytes: &[u8],
        namespace: Namespace,
        deadline: Instant,
        sent: &mut bool,
    ) -> Result<(Datagram, usize), ResolveError> {
        let route = self.tls.as_ref().ok_or(ResolveError::Unsupported)?;
        let EncryptedTrust::Quic(trust) = &route.trust else {
            return Err(ResolveError::Unsupported);
        };
        let mut doq_query = query_bytes.to_vec();
        let client_id = [doq_query[0], doq_query[1]];
        doq_query[..2].copy_from_slice(&0u16.to_be_bytes());
        let mut wire = self
            .doq
            .exchange_with_settings(
                Namespace {
                    route: 0,
                    ..namespace
                },
                DoqEndpoint {
                    sources: self.sources,
                    peer: self.peer,
                    name: &route.key.name,
                    trust,
                },
                self.pool_settings,
                &doq_query,
                deadline,
                self.doq_reuse,
            )
            .await
            .map_err(|error| {
                *sent = tdns_transport::is_confirmed_send_timeout(&error);
                if error.kind() == io::ErrorKind::InvalidData {
                    ResolveError::InvalidResponse
                } else {
                    map_io(error)
                }
            })?;
        wire[..2].copy_from_slice(&client_id);
        let length = wire.len();
        let response = Datagram::decode(&wire)?;
        Ok((response, length))
    }
}

fn doh_response(
    wire: Vec<u8>,
    client_id: u16,
    age: u64,
) -> Result<(Datagram, usize), ResolveError> {
    let response = Datagram::decode(&wire)?;
    if response.id() != 0 {
        return Err(ResolveError::InvalidResponse);
    }
    let mut client_wire = wire;
    client_wire[..2].copy_from_slice(&client_id.to_be_bytes());
    let length = client_wire.len();
    let mut response = Datagram::decode(&client_wire)?;
    response.age_resource_records(age);
    Ok((response, length))
}

async fn framed_exchange(
    mut stream: impl AsyncRead + AsyncWrite + Unpin,
    query_bytes: &[u8],
    deadline: Instant,
    sent: &mut bool,
) -> Result<(Datagram, usize), ResolveError> {
    let length = u16::try_from(query_bytes.len()).map_err(|_| ResolveError::Unsupported)?;
    before_deadline(deadline, stream.write_all(&length.to_be_bytes())).await?;
    before_deadline(deadline, stream.write_all(query_bytes)).await?;
    *sent = true;
    let mut prefix = [0; 2];
    before_deadline(deadline, stream.read_exact(&mut prefix)).await?;
    let size = usize::from(u16::from_be_bytes(prefix));
    if size < 12 {
        return Err(ResolveError::InvalidResponse);
    }
    let mut frame = vec![0; size];
    before_deadline(deadline, stream.read_exact(&mut frame)).await?;
    Ok((Datagram::decode(&frame)?, size))
}

fn invalidate_cached_scope(
    cache: &mut AnswerCache,
    key: &CacheKey<QuestionKey>,
    upstream_ecs: UpstreamEcsScope,
    upstream_address: IpAddr,
    upstream_source: u8,
) -> Result<(), ResolveError> {
    match upstream_ecs {
        UpstreamEcsScope::Absent | UpstreamEcsScope::Reported(0) => cache.remove_key(key),
        UpstreamEcsScope::Reported(scope) => {
            // A scope longer than the sent source applies only to the sent network.
            let network = IpNet::new(upstream_address, scope.min(upstream_source))
                .map_err(|_| ResolveError::InvalidResponse)?
                .trunc();
            cache.remove_overlapping(key, network);
        }
    }
    Ok(())
}

// RFC 7871 §7.3.2 selects by the client address when the supplied ECS
// network covers it. An unrelated explicit ECS address keeps the existing
// forwarding policy's address choice.
fn cache_lookup_address(client_ecs: Option<EcsOption>, client_ip: IpAddr) -> IpAddr {
    let Some(ecs) = client_ecs else {
        return client_ip;
    };
    if IpNet::new(ecs.address, ecs.source_prefix).is_ok_and(|network| network.contains(&client_ip))
    {
        client_ip
    } else {
        ecs.address
    }
}

fn validate_peer(peer: SocketAddr) -> Result<(), ResolveError> {
    if peer.port() == 0
        || peer.ip().is_unspecified()
        || peer.ip().is_multicast()
        || matches!(peer.ip(), IpAddr::V4(ip) if ip.is_broadcast())
    {
        Err(ResolveError::InvalidPeer)
    } else {
        Ok(())
    }
}

fn refresh_failed(answer: Result<&Datagram, &ResolveError>, request: &Datagram) -> bool {
    match answer {
        Err(_) => true,
        Ok(response) => !response.definitive_unsigned_refresh(request),
    }
}

fn duration_ms(duration: Duration) -> u64 {
    u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
}

fn map_io(error: io::Error) -> ResolveError {
    if error.kind() == io::ErrorKind::TimedOut {
        ResolveError::TimedOut
    } else {
        ResolveError::Io(Arc::new(error))
    }
}

async fn before_deadline<T>(
    deadline: Instant,
    operation: impl Future<Output = io::Result<T>>,
) -> Result<T, ResolveError> {
    if deadline <= Instant::now() {
        return Err(ResolveError::TimedOut);
    }
    tokio::select! {
        biased;
        _ = sleep_until(deadline) => Err(ResolveError::TimedOut),
        result = operation => result.map_err(map_io),
    }
}

#[cfg(test)]
mod invalid_response_cache_tests {
    use super::*;

    #[test]
    fn s05_multi_ede_bound_counts_omissions_in_both_peer_completion_orders() {
        use hickory_resolver::proto::{
            op::{Edns, Message, MessageType, OpCode, Query},
            rr::{Name, RecordType},
        };

        let mut query = Message::new(47001, MessageType::Query, OpCode::Query);
        query.metadata.recursion_desired = true;
        query.add_query(Query::query(
            Name::from_ascii("failures.example.").unwrap(),
            RecordType::A,
        ));
        query.set_edns(Edns::new());
        let request = Datagram::decode(&query.to_vec().unwrap()).unwrap();
        let mut failures = Vec::new();
        for byte in *b"no" {
            let mut failure = request.reply(ResponseCode::ServFail, true, 1232);
            let mut diagnostic = 22u16.to_be_bytes().to_vec();
            diagnostic.extend(std::iter::repeat_n(byte, 40_000));
            failure.append_response_ede(&diagnostic).unwrap();
            failures.push(failure);
        }

        for (completed, retained_byte) in [
            (failures.clone(), b'o'),
            (failures.iter().rev().cloned().collect(), b'n'),
        ] {
            let omitted = Arc::new(AtomicU64::default());
            let reply = all_failed_response(&request, &completed, 1232, &omitted).unwrap();
            let retained = reply.response_ede().collect::<Vec<_>>();
            assert_eq!(retained.len(), 3);
            assert!(retained.iter().any(|data| {
                data.len() == 40_002 && data[2..].iter().all(|byte| *byte == retained_byte)
            }));
            assert_eq!(
                omitted.load(Ordering::Relaxed),
                2,
                "diagnostics are omitted from the tail until the response is encodable"
            );
            assert!(reply.encode_internal().is_ok());
        }
    }

    #[test]
    fn invalid_response_suppression_is_bounded_and_expires() {
        let namespace = Namespace {
            policy_view: 1,
            route: 1,
            route_generation: 1,
            validation_policy: 0,
            validation_generation: 1,
            policy_generation: 1,
        };
        let key = |query| {
            InvalidResponseKey::Single(FlightKey {
                namespace,
                peer: "127.0.0.1:53".parse().unwrap(),
                protocol: PeerProtocol::Tls,
                tls: None,
                query: vec![query],
            })
        };
        let now = Instant::now();
        let mut cache = InvalidResponseCache::default();
        cache.remember(key(1), now, 2, 4096);
        cache.remember(key(2), now, 2, 4096);
        assert!(cache.contains(&key(1), now + Duration::from_secs(9)));
        cache.remember(key(3), now, 2, 4096);
        assert!(!cache.contains(&key(1), now));
        assert!(cache.contains(&key(2), now));
        assert!(cache.contains(&key(3), now));
        assert!(!cache.contains(&key(2), now + Duration::from_secs(10)));
        assert!(!cache.contains(&key(3), now + Duration::from_secs(10)));
        cache.remember(key(4), now, 2, 1);
        assert!(!cache.contains(&key(4), now));
    }

    #[test]
    fn multi_peer_failure_remains_retryable_when_only_one_reply_is_invalid() {
        for first_invalid in [true, false] {
            let mut last = None;
            if first_invalid {
                record_multi_error(&mut last, ResolveError::InvalidResponse);
                record_multi_error(&mut last, ResolveError::Busy);
            } else {
                record_multi_error(&mut last, ResolveError::Busy);
                record_multi_error(&mut last, ResolveError::InvalidResponse);
            }
            assert!(matches!(last, Some(ResolveError::Busy)));
        }
        let mut last = None;
        record_multi_error(&mut last, ResolveError::InvalidResponse);
        record_multi_error(&mut last, ResolveError::InvalidResponse);
        assert!(matches!(last, Some(ResolveError::InvalidResponse)));
    }

    #[test]
    fn s05_ecs_001_multi_error_invalid_after_operational_failure() {
        let mut last = Some(ResolveError::Busy);
        record_multi_error(&mut last, ResolveError::InvalidResponse);
        assert!(matches!(last, Some(ResolveError::Busy)));
    }

    #[test]
    fn s05_ecs_001_multi_error_operational_after_operational_failure() {
        let mut last = Some(ResolveError::Busy);
        record_multi_error(&mut last, ResolveError::TimedOut);
        assert!(matches!(last, Some(ResolveError::TimedOut)));
    }

    #[test]
    fn s05_ecs_001_multi_error_first_invalid_response() {
        let mut last = None;
        record_multi_error(&mut last, ResolveError::InvalidResponse);
        assert!(matches!(last, Some(ResolveError::InvalidResponse)));
    }
}
