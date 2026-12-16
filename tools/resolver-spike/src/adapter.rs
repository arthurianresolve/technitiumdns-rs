use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU16, Ordering};
use std::time::Instant;

use hickory_resolver::config::{ConnectionConfig, NameServerConfig, ResolveHosts, ResolverConfig};
use hickory_resolver::net::{NetError, runtime::TokioRuntimeProvider};
use hickory_resolver::proto::{
    op::{Edns, Message, Query, ResponseCode},
    rr::RData,
};
use hickory_resolver::recursor::{Recursor, RecursorOptions};
use hickory_resolver::{ConnectionProvider, PoolContext, Resolver, ResolverBuilder};
use tokio::net::UdpSocket;

use crate::{Backend, Route};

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

#[derive(Clone, Copy)]
pub struct PositiveAnswer {
    pub address: Ipv4Addr,
    pub ttl: u32,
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
        self.lookup_positive(query)
            .await
            .map(|answer| answer.address)
    }

    pub async fn lookup_positive(&self, query: Query) -> io::Result<PositiveAnswer> {
        let response = self.lookup_message(query.clone()).await?;
        if response.metadata.response_code != ResponseCode::NoError {
            return Err(io::Error::other(
                "resolver response needs a successful result",
            ));
        }
        let [answer] = response.answers.as_slice() else {
            return Err(io::Error::other("resolver response needs one answer"));
        };
        if &answer.name != query.name() {
            return Err(io::Error::other("resolver response answer owner differs"));
        }
        match answer.data {
            RData::A(address) => Ok(PositiveAnswer {
                address: address.0,
                ttl: answer.ttl,
            }),
            _ => Err(io::Error::other("resolver response needs an IPv4 answer")),
        }
    }

    pub async fn lookup_message(&self, query: Query) -> io::Result<Message> {
        let response = match self {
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

pub(crate) fn forwarder(
    route: Route,
    connection: ConnectionConfig,
) -> io::Result<ResolverBuilder<BoundProvider>> {
    let provider = BoundProvider::with_connection(route, connection.clone())?;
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
    route: Route,
    expected: ConnectionConfig,
}

impl BoundProvider {
    fn new(route: Route) -> io::Result<Self> {
        Self::with_connection(route, ConnectionConfig::udp())
    }

    fn with_connection(route: Route, expected: ConnectionConfig) -> io::Result<Self> {
        if !route.peer.is_loopback() || !route.source.is_loopback() {
            return Err(io::Error::other("probe routes require loopback endpoints"));
        }
        Ok(Self {
            runtime: TokioRuntimeProvider::default(),
            route,
            expected,
        })
    }
}

impl ConnectionProvider for BoundProvider {
    type Conn = <TokioRuntimeProvider as ConnectionProvider>::Conn;
    type FutureConn = <TokioRuntimeProvider as ConnectionProvider>::FutureConn;
    type RuntimeProvider = TokioRuntimeProvider;

    fn new_connection(
        &self,
        ip: IpAddr,
        config: &ConnectionConfig,
        context: &PoolContext,
    ) -> Result<Self::FutureConn, NetError> {
        if ip != IpAddr::V4(self.route.peer)
            || config.port != self.expected.port
            || config.protocol != self.expected.protocol
        {
            return Err(NetError::from(
                "unexpected destination or transport in resolver probe",
            ));
        }
        let mut config = config.clone();
        config.bind_addr = Some(SocketAddr::new(self.route.source.into(), 0));
        self.runtime.new_connection(ip, &config, context)
    }

    fn runtime_provider(&self) -> &Self::RuntimeProvider {
        &self.runtime
    }
}
