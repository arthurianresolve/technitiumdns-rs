use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicU16, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use hickory_resolver::config::{ConnectionConfig, NameServerConfig, ResolveHosts, ResolverConfig};
use hickory_resolver::net::{DnsError, DnsHandle, NetError, runtime::TokioRuntimeProvider};
#[cfg(feature = "validation")]
use hickory_resolver::proto::dnssec::Proof;
use hickory_resolver::proto::{
    op::{Edns, Message, Query, ResponseCode},
    rr::{RData, Record, rdata::SOA},
};
use hickory_resolver::recursor::{Recursor, RecursorOptions};
use hickory_resolver::{ConnectionProvider, PoolContext, Resolver, ResolverBuilder};
use serde::{Serialize, Serializer, ser::SerializeStruct};
use tokio::net::UdpSocket;

use crate::{Backend, Route};

static EGRESS_HICKORY_ATTEMPTS: [AtomicUsize; 2] = [AtomicUsize::new(0), AtomicUsize::new(0)];
static EGRESS_MOCK_ATTEMPTS: [AtomicUsize; 2] = [AtomicUsize::new(0), AtomicUsize::new(0)];

fn egress_source_slot(source: Ipv4Addr, peer: Ipv4Addr) -> Option<usize> {
    if peer != Ipv4Addr::new(192, 0, 2, 200) {
        return None;
    }
    match source.octets() {
        [192, 0, 2, 10] => Some(0),
        [192, 0, 2, 11] => Some(1),
        _ => None,
    }
}

pub(crate) fn egress_connection_attempts(backend: Backend, source: Ipv4Addr) -> usize {
    let index = egress_source_slot(source, Ipv4Addr::new(192, 0, 2, 200))
        .expect("egress trial source is A or B");
    match backend {
        Backend::Hickory => EGRESS_HICKORY_ATTEMPTS[index].load(Ordering::Relaxed),
        Backend::Mock => EGRESS_MOCK_ATTEMPTS[index].load(Ordering::Relaxed),
    }
}

#[cfg(feature = "validation")]
pub mod dnssec_answer;
#[cfg(feature = "validation")]
pub mod validation_context;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum LookupMode {
    Iterative,
    Forwarding,
}

pub enum Adapter {
    Hickory(Box<Recursor<BoundProvider>>),
    HickoryForward(Box<Resolver<BoundProvider>>),
    Mock {
        route: Route,
        forwarding: bool,
        cache: Option<Mutex<Option<Message>>>,
        transaction: AtomicU16,
    },
}

#[cfg(feature = "validation")]
#[derive(Debug)]
pub struct InvalidValidationProof(pub Proof);

#[cfg(feature = "validation")]
impl std::fmt::Display for InvalidValidationProof {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            formatter,
            "validating recursor returned {:?} DNSSEC proof",
            self.0
        )
    }
}

#[cfg(feature = "validation")]
impl std::error::Error for InvalidValidationProof {}

pub struct LookupAnswer {
    pub data: AnswerData,
    pub ttl: u32,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(untagged)]
pub enum AnswerData {
    Address {
        address: Ipv4Addr,
    },
    #[cfg(feature = "validation")]
    AuthenticatedAddress {
        address: Ipv4Addr,
        #[serde(serialize_with = "dnssec_answer::serialize_authentication")]
        authentication: Arc<dnssec_answer::Authentication>,
    },
    Negative {
        #[serde(serialize_with = "serialize_negative")]
        negative: Arc<NegativeAnswer>,
    },
}

impl AnswerData {
    pub fn address(&self) -> Option<Ipv4Addr> {
        match self {
            Self::Address { address } => Some(*address),
            #[cfg(feature = "validation")]
            Self::AuthenticatedAddress { address, .. } => Some(*address),
            Self::Negative { .. } => None,
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub struct NegativeAnswer {
    pub rcode: ResponseCode,
    pub soa: Option<Record<SOA>>,
}

fn serialize_negative<S: Serializer>(
    negative: &NegativeAnswer,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    let mut fields = serializer.serialize_struct("NegativeAnswer", 4)?;
    fields.serialize_field("rcode", &u16::from(negative.rcode))?;
    fields.serialize_field(
        "owner",
        &negative.soa.as_ref().map(|soa| soa.name.to_ascii()),
    )?;
    fields.serialize_field("serial", &negative.soa.as_ref().map(|soa| soa.data.serial))?;
    fields.serialize_field(
        "minimum",
        &negative.soa.as_ref().map(|soa| soa.data.minimum),
    )?;
    fields.end()
}

impl Adapter {
    pub fn for_mode(backend: Backend, route: Route, mode: LookupMode) -> io::Result<Self> {
        match mode {
            LookupMode::Iterative => Self::new(backend, route),
            LookupMode::Forwarding => Self::forwarding(backend, route),
        }
    }

    pub fn new(backend: Backend, route: Route) -> io::Result<Self> {
        Self::with_response_cache(backend, route, 32)
    }

    pub fn with_response_cache(backend: Backend, route: Route, capacity: u64) -> io::Result<Self> {
        let provider = BoundProvider::new(route)?;
        match backend {
            Backend::Hickory => {
                let config = RecursorOptions {
                    ns_cache_size: 8,
                    response_cache_size: capacity,
                    allow_server: vec![IpAddr::V4(route.peer).into()],
                    ..RecursorOptions::default()
                };
                Recursor::with_options(&[route.peer.into()], config, provider)
                    .map(Box::new)
                    .map(Self::Hickory)
                    .map_err(io::Error::other)
            }
            Backend::Mock => Ok(Self::Mock {
                route,
                forwarding: false,
                cache: (capacity > 0).then(|| Mutex::new(None)),
                transaction: AtomicU16::new(0),
            }),
        }
    }

    pub fn forwarding(backend: Backend, route: Route) -> io::Result<Self> {
        Self::with_forwarding_cache(backend, route, 32)
    }

    pub fn with_forwarding_cache(
        backend: Backend,
        route: Route,
        capacity: u64,
    ) -> io::Result<Self> {
        match backend {
            Backend::Hickory => {
                let mut builder = forwarder(route, ConnectionConfig::udp())?;
                builder.options_mut().cache_size = capacity;
                builder
                    .build()
                    .map(Box::new)
                    .map(Self::HickoryForward)
                    .map_err(io::Error::other)
            }
            Backend::Mock => {
                BoundProvider::new(route)?;
                Ok(Self::Mock {
                    route,
                    forwarding: true,
                    cache: (capacity > 0).then(|| Mutex::new(None)),
                    transaction: AtomicU16::new(0),
                })
            }
        }
    }

    pub async fn lookup(&self, query: Query) -> io::Result<Ipv4Addr> {
        self.lookup_answer(query)
            .await?
            .data
            .address()
            .ok_or_else(|| io::Error::other("resolver response needs an IPv4 answer"))
    }

    pub async fn lookup_answer(&self, query: Query) -> io::Result<LookupAnswer> {
        let response = match self.lookup_message(query.clone()).await {
            Ok(response) => response,
            Err(error) => {
                if let Some(NetError::Dns(DnsError::NoRecordsFound(negative))) = error
                    .get_ref()
                    .and_then(|inner| inner.downcast_ref::<NetError>())
                    && negative.query.as_ref() == &query
                {
                    return negative_answer(
                        &query,
                        negative.response_code,
                        negative.soa.as_deref().cloned(),
                        negative.negative_ttl,
                        negative
                            .ns
                            .as_ref()
                            .is_some_and(|records| !records.is_empty()),
                    );
                }
                return Err(error);
            }
        };
        if response.metadata.truncation {
            return Err(io::Error::other("resolver response is truncated"));
        }
        if response.answers.is_empty()
            && matches!(
                response.metadata.response_code,
                ResponseCode::NXDomain | ResponseCode::NoError
            )
        {
            let soa = response
                .authorities
                .iter()
                .find_map(|record| record.try_borrow::<SOA>().map(|soa| soa.to_owned()));
            let referral = soa.is_none()
                && response
                    .authorities
                    .iter()
                    .any(|record| matches!(record.data, RData::NS(_)));
            return negative_answer(&query, response.metadata.response_code, soa, None, referral);
        }
        if response.metadata.response_code != ResponseCode::NoError {
            return Err(io::Error::other(
                "resolver response needs a successful result",
            ));
        }
        #[cfg(feature = "validation")]
        if let Some(answer) = dnssec_answer::authenticated_address(&response, &query)? {
            return Ok(answer);
        }
        let [answer] = response.answers.as_slice() else {
            return Err(io::Error::other("resolver response needs one answer"));
        };
        if &answer.name != query.name() || answer.dns_class != query.query_class() {
            return Err(io::Error::other(
                "resolver response answer owner or class differs",
            ));
        }
        match answer.data {
            RData::A(address) => Ok(LookupAnswer {
                data: AnswerData::Address { address: address.0 },
                ttl: answer.ttl,
            }),
            _ => Err(io::Error::other("resolver response needs an IPv4 answer")),
        }
    }

    pub async fn lookup_message(&self, query: Query) -> io::Result<Message> {
        let mut response = match self {
            Self::Hickory(recursor) => recursor
                .resolve(query.clone(), Instant::now(), false)
                .await
                .map_err(io::Error::other)?,
            Self::HickoryForward(resolver) => resolver
                .lookup(query.name().clone(), query.query_type())
                .await
                .map_err(io::Error::other)?
                .message()
                .clone(),
            Self::Mock {
                route,
                forwarding,
                cache,
                transaction,
            } => {
                let cached = cache
                    .as_ref()
                    .and_then(|cache| cache.lock().unwrap().clone());
                if let Some(message) = cached.filter(|message| message.queries == [query.clone()]) {
                    message
                } else {
                    let id = transaction.fetch_add(1, Ordering::Relaxed);
                    let message = mock_lookup(*route, query.clone(), id, *forwarding).await?;
                    if let Some(cache) = cache
                        && message.metadata.response_code == ResponseCode::NoError
                        && !message.answers.is_empty()
                    {
                        *cache.lock().unwrap() = Some(message.clone());
                    }
                    message
                }
            }
        };
        if matches!(self, Self::Hickory(recursor) if recursor.is_validating())
            && response.queries.is_empty()
        {
            response.add_query(query.clone());
        }
        #[cfg(feature = "validation")]
        if matches!(self, Self::Hickory(recursor) if recursor.is_validating())
            && let Some(proof) = unacceptable_validation_proof(&response)
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                InvalidValidationProof(proof),
            ));
        }
        if response.queries != [query]
            || response.edns.as_ref().is_some_and(|edns| {
                edns.options()
                    .get(hickory_resolver::proto::rr::rdata::opt::EdnsCode::Subnet)
                    .is_some()
            })
        {
            return Err(io::Error::other(
                "resolver response question or public ECS differs",
            ));
        }
        Ok(response)
    }
}

#[cfg(feature = "validation")]
fn unacceptable_validation_proof(response: &Message) -> Option<Proof> {
    response
        .answers
        .iter()
        .map(|record| record.proof)
        .find(|proof| matches!(proof, Proof::Bogus | Proof::Indeterminate))
}

fn negative_answer(
    query: &Query,
    rcode: ResponseCode,
    soa: Option<Record<SOA>>,
    reported_ttl: Option<u32>,
    referral: bool,
) -> io::Result<LookupAnswer> {
    if !matches!(rcode, ResponseCode::NXDomain | ResponseCode::NoError)
        || (soa.is_none() && referral)
        || soa.as_ref().is_some_and(|soa| {
            soa.dns_class != query.query_class() || !soa.name.zone_of(query.name())
        })
    {
        return Err(io::Error::other(
            "resolver response has no usable negative answer",
        ));
    }
    let ttl = soa.as_ref().map_or(0, |soa| {
        soa.ttl
            .min(soa.data.minimum)
            .min(reported_ttl.unwrap_or(u32::MAX))
    });
    Ok(LookupAnswer {
        data: AnswerData::Negative {
            negative: Arc::new(NegativeAnswer { rcode, soa }),
        },
        ttl,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use hickory_resolver::proto::rr::{Name, RecordType};

    fn query() -> Query {
        Query::query(Name::from_ascii("child.example.").unwrap(), RecordType::A)
    }

    fn soa(zone: &str) -> Record<SOA> {
        Record::from_rdata(
            Name::from_ascii(zone).unwrap(),
            15,
            SOA::new(Name::root(), Name::root(), 1, 60, 60, 600, 20),
        )
    }

    #[test]
    fn negative_ttl_uses_the_soa_and_backend_limit() {
        let query = query();
        let authority = soa("example.");
        let raw = negative_answer(
            &query,
            ResponseCode::NXDomain,
            Some(authority.clone()),
            None,
            false,
        )
        .unwrap();
        let limited = negative_answer(
            &query,
            ResponseCode::NXDomain,
            Some(authority.clone()),
            Some(10),
            false,
        )
        .unwrap();
        assert_eq!(raw.ttl, 15);
        assert_eq!(limited.ttl, 10);
        let AnswerData::Negative { negative } = limited.data else {
            panic!("negative reply became an address");
        };
        assert_eq!(negative.soa.as_ref(), Some(&authority));
    }

    #[test]
    fn negative_without_soa_cannot_be_cached_and_referrals_are_rejected() {
        let query = query();
        let missing =
            negative_answer(&query, ResponseCode::NXDomain, None, Some(10), false).unwrap();
        assert_eq!(missing.ttl, 0);
        assert!(negative_answer(&query, ResponseCode::NoError, None, None, true).is_err());
        assert!(
            negative_answer(
                &query,
                ResponseCode::NXDomain,
                Some(soa("unrelated.example.")),
                None,
                false
            )
            .is_err()
        );
        assert!(
            negative_answer(
                &query,
                ResponseCode::ServFail,
                Some(soa("example.")),
                None,
                false
            )
            .is_err()
        );
    }

    #[cfg(feature = "validation")]
    #[test]
    fn validating_answer_proofs_fail_closed() {
        use hickory_resolver::proto::rr::rdata::A;

        for (proof, rejected) in [
            (Proof::Secure, false),
            (Proof::Insecure, false),
            (Proof::Bogus, true),
            (Proof::Indeterminate, true),
        ] {
            let mut answer = Record::from_rdata(
                Name::from_ascii("lab.example.com.").unwrap(),
                60,
                RData::A(A(Ipv4Addr::new(192, 0, 2, 1))),
            );
            answer.proof = proof;
            let mut reply = Message::response(0, hickory_resolver::proto::op::OpCode::Query);
            reply.add_answer(answer);
            assert_eq!(unacceptable_validation_proof(&reply).is_some(), rejected);
        }
    }
}

pub(crate) fn forwarder(
    route: Route,
    connection: ConnectionConfig,
) -> io::Result<ResolverBuilder<BoundProvider>> {
    forwarding_builder(route, connection, None)
}

pub(crate) fn forwarding_builder(
    route: Route,
    connection: ConnectionConfig,
    retry_interval: Option<std::time::Duration>,
) -> io::Result<ResolverBuilder<BoundProvider>> {
    let mut provider = BoundProvider::with_connection(route, connection.clone())?;
    provider.retry_interval = retry_interval;
    let mut server = NameServerConfig::udp(route.peer.into());
    server.connections = vec![connection];
    let config = ResolverConfig::from_name_servers(vec![server]);
    let mut builder = Resolver::builder_with_config(config, provider);
    let options = builder.options_mut();
    options.use_hosts_file = ResolveHosts::Never;
    options.cache_size = 32;
    options.recursion_desired = true;
    Ok(builder)
}

async fn mock_lookup(
    route: Route,
    question: Query,
    id: u16,
    forwarding: bool,
) -> io::Result<Message> {
    if let Some(index) = egress_source_slot(route.source, route.peer) {
        EGRESS_MOCK_ATTEMPTS[index].fetch_add(1, Ordering::Relaxed);
    }
    let socket = UdpSocket::bind((route.source, 0)).await?;
    socket.connect((route.peer, 53)).await?;
    let mut query = Message::query();
    query.metadata.id = id;
    query.metadata.recursion_desired = forwarding;
    query.add_query(question);
    if forwarding {
        query.set_edns(Edns::new());
    }
    socket
        .send(&query.to_vec().map_err(io::Error::other)?)
        .await?;
    let mut buf = [0; 4096];
    let len = socket.recv(&mut buf).await?;
    let message = Message::from_vec(&buf[..len]).map_err(io::Error::other)?;
    if message.metadata.id != query.metadata.id {
        return Err(io::Error::other(
            "mock received a different DNS transaction",
        ));
    }
    Ok(message)
}

#[derive(Clone)]
pub struct BoundProvider {
    runtime: TokioRuntimeProvider,
    source: Ipv4Addr,
    peers: Vec<Ipv4Addr>,
    expected: ConnectionConfig,
    retry_interval: Option<std::time::Duration>,
}

impl BoundProvider {
    pub(crate) fn new(route: Route) -> io::Result<Self> {
        Self::with_connection(route, ConnectionConfig::udp())
    }

    #[cfg(feature = "validation")]
    pub(crate) fn for_delegations(route: Route, children: &[Ipv4Addr]) -> io::Result<Self> {
        let mut provider = Self::new(route)?;
        if !children.iter().all(Ipv4Addr::is_loopback) {
            return Err(io::Error::other("delegations must use loopback peers"));
        }
        provider.peers.extend_from_slice(children);
        Ok(provider)
    }

    pub(crate) fn with_connection(route: Route, expected: ConnectionConfig) -> io::Result<Self> {
        let isolated_egress = route.peer == Ipv4Addr::new(192, 0, 2, 200)
            && (route.source == Ipv4Addr::new(192, 0, 2, 10)
                || route.source == Ipv4Addr::new(192, 0, 2, 11));
        if !(route.peer.is_loopback() && route.source.is_loopback()) && !isolated_egress {
            return Err(io::Error::other(
                "probe route is outside its isolated peers",
            ));
        }
        Ok(Self {
            runtime: TokioRuntimeProvider::default(),
            source: route.source,
            peers: vec![route.peer],
            expected,
            retry_interval: None,
        })
    }
}

type RuntimeConnection = <TokioRuntimeProvider as ConnectionProvider>::Conn;

#[derive(Clone)]
pub struct BoundConnection {
    inner: RuntimeConnection,
    retry_interval: Option<std::time::Duration>,
}

impl DnsHandle for BoundConnection {
    type Response = <RuntimeConnection as DnsHandle>::Response;
    type Runtime = TokioRuntimeProvider;

    fn send(&self, mut request: hickory_resolver::proto::op::DnsRequest) -> Self::Response {
        // Resolver attempts and retransmissions inside one UDP exchange are
        // independent. Only a route with an explicit interval overrides this.
        if let Some(interval) = self.retry_interval {
            request.options_mut().retry_interval = interval;
        }
        self.inner.send(request)
    }
}

impl ConnectionProvider for BoundProvider {
    type Conn = BoundConnection;
    type FutureConn = std::pin::Pin<Box<dyn Future<Output = Result<Self::Conn, NetError>> + Send>>;
    type RuntimeProvider = TokioRuntimeProvider;

    fn new_connection(
        &self,
        ip: IpAddr,
        config: &ConnectionConfig,
        context: &PoolContext,
    ) -> Result<Self::FutureConn, NetError> {
        if !matches!(ip, IpAddr::V4(addr) if self.peers.contains(&addr))
            || config.port != self.expected.port
            || config.protocol != self.expected.protocol
        {
            return Err(NetError::from(
                "unexpected destination or transport in resolver probe",
            ));
        }
        if let IpAddr::V4(peer) = ip
            && let Some(index) = egress_source_slot(self.source, peer)
        {
            EGRESS_HICKORY_ATTEMPTS[index].fetch_add(1, Ordering::Relaxed);
        }
        let mut config = config.clone();
        config.bind_addr = Some(SocketAddr::new(self.source.into(), 0));
        let connection = self.runtime.new_connection(ip, &config, context)?;
        let retry_interval = self.retry_interval;
        Ok(Box::pin(async move {
            Ok(BoundConnection {
                inner: connection.await?,
                retry_interval,
            })
        }))
    }

    fn runtime_provider(&self) -> &Self::RuntimeProvider {
        &self.runtime
    }
}
