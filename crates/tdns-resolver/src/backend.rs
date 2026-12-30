//! One immutable set of transports and proof policy per configured route.
use super::{
    Key,
    config::{Limits, Mode, Target, invalid},
    reply::{Answer, Failure},
};
use crate::native_sockets::Runtime;
use futures_util::{Stream, TryStreamExt};
use hickory_net::{
    DnsMultiplexer,
    runtime::{RuntimeProvider, Spawn},
    tls::tls_client_connect_with_bind_addr,
    xfer::DnsExchange,
};
use hickory_resolver::{
    ConnectionProvider, PoolContext, Resolver, ResolverCacheSnapshot,
    config::{ConnectionConfig, NameServerConfig, ProtocolConfig, ResolveHosts, ResolverConfig},
    net::{DnsError, DnsHandle, NetError, NoRecords},
    proto::{
        dnssec::rdata::RRSIG,
        op::{DnsRequest, DnsResponse, Edns, Message, OpCode, Query, ResponseCode},
        rr::{
            Name, Record, RecordType,
            rdata::{
                CNAME, SOA,
                opt::{ClientSubnet, EdnsCode, EdnsOption},
            },
        },
    },
    recursor::{
        DnssecConfig, DnssecPolicy, Recursor, RecursorCacheSnapshot, RecursorError, RecursorOptions,
    },
};
use ipnet::IpNet;
use rustls::pki_types::ServerName;
use std::{
    collections::{HashMap, VecDeque},
    io,
    net::{IpAddr, SocketAddr},
    pin::Pin,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use tdns_cache::ecs_cache::UpstreamEcsScope;
use tdns_transport::TlsKeyExchangePolicy;
use tdns_wire::datagram::Datagram;

#[path = "backend/child.rs"]
mod child;
#[path = "backend/encrypted.rs"]
pub(super) mod encrypted;
#[path = "backend/tls.rs"]
mod tls;
#[path = "backend/udp.rs"]
mod udp;

#[derive(Clone)]
struct Provider {
    child: Option<std::sync::Arc<Name>>,
    #[cfg(feature = "dnscrypt")]
    crypt: Option<std::sync::Arc<tdns_dnscrypt::Client>>,
    runtime: Runtime,
    encrypted: Option<Arc<encrypted::Channel>>,
    source: Option<IpAddr>,
    owned_udp: bool,
    budget: Duration,
    cd: bool,
    request_signatures: bool,
    counters: crate::ResolverCounters,
    ecs: Option<IpNet>,
}
type Inner = <Runtime as ConnectionProvider>::Conn;
#[derive(Clone)]
enum Channel {
    Standard(Inner),
    Udp(udp::Connection),
    Encrypted(Arc<encrypted::Channel>),
    #[cfg(feature = "dnscrypt")]
    Crypt(std::sync::Arc<tdns_dnscrypt::Client>),
}
#[derive(Clone)]
struct Connection {
    inner: Channel,
    settings: Provider,
}

impl DnsHandle for Connection {
    type Response = Pin<Box<dyn Stream<Item = Result<DnsResponse, NetError>> + Send>>;
    type Runtime = Runtime;
    fn send(&self, mut query: DnsRequest) -> Self::Response {
        // A provider belongs to one source prefix and one Hickory resolver.
        // Hickory coalesces before this adapter, so its client must never be
        // shared with another source prefix.
        if has_ecs(&query) {
            return Box::pin(futures_util::stream::once(std::future::ready(Err(
                NetError::from("unexpected ECS on native resolver request"),
            ))));
        }
        let outbound_ecs = self.settings.ecs.filter(|_| {
            !matches!(query.queries.as_slice(), [q] if matches!(q.query_type(), RecordType::DNSKEY | RecordType::DS))
        });
        if let Some(network) = outbound_ecs {
            query
                .edns
                .get_or_insert_with(Edns::new)
                .options_mut()
                .insert(EdnsOption::Subnet(ClientSubnet::new(
                    network.addr(),
                    network.prefix_len(),
                    0,
                )));
        }
        // A single resolver attempt also needs to bound UDP retransmissions.
        query.options_mut().retry_interval = self.settings.budget;
        if self.settings.cd {
            query.metadata.checking_disabled = true;
        }
        if self.settings.request_signatures {
            query.edns.get_or_insert_with(Edns::new).set_dnssec_ok(true);
        }
        let trace = diagnostics::current();
        let accept = move |reply: DnsResponse| {
            let scope = match accepted_ecs(&reply, outbound_ecs) {
                Ok(scope) => scope,
                Err(error) => return std::future::ready(Err(error)),
            };
            if let Some(trace) = &trace
                && let Ok(mut trace) = trace.lock()
            {
                if outbound_ecs.is_some()
                    && matches!(
                        reply.metadata.response_code,
                        ResponseCode::NoError | ResponseCode::NXDomain
                    )
                {
                    trace.observe_ecs(scope);
                }
                trace.observe(&reply);
            }
            std::future::ready(Ok(reply))
        };
        self.settings
            .counters
            .record(crate::ResolverEvent::UpstreamExchangeAttempts);
        match &self.inner {
            Channel::Standard(inner) => match &self.settings.child {
                Some(zone) => child::send(inner, zone, query),
                None => Box::pin(inner.send(query).and_then(accept)),
            },
            Channel::Encrypted(connection) => {
                let connection = connection.clone();
                Box::pin(
                    futures_util::stream::once(async move { connection.send(query).await })
                        .and_then(accept),
                )
            }
            Channel::Udp(connection) => {
                let connection = *connection;
                let sockets = self.settings.runtime.sockets.clone();
                Box::pin(
                    futures_util::stream::once(
                        async move { connection.send(query, sockets).await },
                    )
                    .and_then(accept),
                )
            }
            #[cfg(feature = "dnscrypt")]
            Channel::Crypt(client) => {
                let client = client.clone();
                let exchange = async move {
                    let bytes = client
                        .query(&query)
                        .await
                        .map_err(|_| NetError::from("DNSCrypt exchange failed"))?;
                    DnsResponse::from_buffer(bytes)
                        .map_err(|_| NetError::from("invalid DNSCrypt response"))
                };
                Box::pin(futures_util::stream::once(exchange).and_then(accept))
            }
        }
    }
}

fn has_ecs(message: &Message) -> bool {
    message
        .edns
        .as_ref()
        .is_some_and(|edns| edns.options().get(EdnsCode::Subnet).is_some())
}

fn accepted_ecs(
    reply: &DnsResponse,
    outbound: Option<IpNet>,
) -> Result<UpstreamEcsScope, NetError> {
    let options = reply
        .edns
        .as_ref()
        .map(|edns| edns.options().get_all(EdnsCode::Subnet))
        .unwrap_or_default();
    if !options.is_empty() {
        // Hickory retains raw response bytes, while its ClientSubnet parser
        // accepts surplus option bytes. Validate the original ECS RDLEN before
        // trusting the parsed echo or admitting its answer to a scoped cache.
        Datagram::decode(reply.as_buffer())
            .and_then(|packet| packet.ecs_option().map(|_| ()))
            .map_err(|_| NetError::from("invalid ECS response wire"))?;
    }
    match (outbound, options.as_slice()) {
        (None, []) | (Some(_), []) => Ok(UpstreamEcsScope::Absent),
        (Some(source), [EdnsOption::Subnet(subnet)])
            if subnet.addr() == source.addr()
                && subnet.source_prefix() == source.prefix_len()
                && subnet.scope_prefix() <= if source.addr().is_ipv4() { 32 } else { 128 } =>
        {
            Ok(UpstreamEcsScope::Reported(subnet.scope_prefix()))
        }
        _ => Err(NetError::from("invalid or unsolicited ECS response")),
    }
}

#[cfg(test)]
mod ecs_tests {
    use super::*;

    #[test]
    fn s05_stale_002_plain_ecs_routes_prepare_hickory_config_before_refresh() {
        for mode in ["udp", "tcp"] {
            let target = serde_json::from_value(serde_json::json!({
                "mode": mode, "address": "127.0.0.1:53", "ecs": true, "validate": false
            }))
            .unwrap();
            let backend = Backend::build(
                target,
                Limits::default(),
                TlsKeyExchangePolicy::ProviderDefault,
                Arc::default(),
                crate::ResolverCounters::default(),
            )
            .unwrap();
            let route = backend.ecs_target.unwrap();
            assert!(route.tls.is_some(), "{mode} would reload roots per prefix");
            assert!(backend.ecs_variants.lock().unwrap().clients.is_empty());
        }
    }

    #[test]
    fn s01_resource_001_ordinary_resolver_cache_capacity_and_ecs_owners() {
        let config = ResolverConfig::from_name_servers(vec![NameServerConfig::udp_and_tcp(
            "127.0.0.1".parse().unwrap(),
        )]);
        let mut builder = hickory_resolver::TokioResolver::builder_with_config(
            config,
            hickory_net::runtime::TokioRuntimeProvider::new(),
        );
        builder.options_mut().cache_size = 7;
        builder.options_mut().validate = true;
        let resolver = builder.build().unwrap();
        let snapshot = resolver.cache_snapshot();
        assert_eq!(snapshot.response_cache_entries, 0);
        assert_eq!(snapshot.response_cache_capacity, 7);
        assert_eq!(snapshot.validation_cache_entries, Some(0));
        assert_eq!(snapshot.validation_cache_capacity, 1_048_576);
        assert_eq!(snapshot.mtl_ladder_cache_entries, Some(0));
        assert_eq!(snapshot.mtl_ladder_cache_bytes, Some(0));
        assert_eq!(snapshot.mtl_ladder_cache_entry_capacity, 64);
        assert_eq!(snapshot.mtl_ladder_cache_byte_capacity, 1_048_576);

        let backend = Backend::build(
            serde_json::from_value(serde_json::json!({
                "mode": "udp", "address": "127.0.0.1:53", "ecs": true, "validate": true
            }))
            .unwrap(),
            Limits::default(),
            TlsKeyExchangePolicy::ProviderDefault,
            Arc::default(),
            crate::ResolverCounters::default(),
        )
        .unwrap();
        let route = backend.ecs_target.as_ref().unwrap();
        let prefix = "192.0.2.0/24".parse().unwrap();
        let variant = Backend::build_with_ecs(
            route.target.clone(),
            route.limits,
            route.tls.clone(),
            Some(prefix),
            route.pools.clone(),
            backend.counters.clone(),
            route.validation.clone(),
        )
        .unwrap();
        let mut snapshots = Vec::new();
        let mut registry = backend.ecs_variants.lock().unwrap();
        registry.clients.insert(prefix, Arc::new(variant));
        assert!(!backend.resolver_cache_snapshots(&mut snapshots));
        drop(registry);
        snapshots.clear();
        assert!(backend.resolver_cache_snapshots(&mut snapshots));
        // Two base clients and four per-prefix clients, including REFUSED fallbacks.
        assert_eq!(snapshots.len(), 6);
        assert_eq!(
            snapshots
                .iter()
                .filter(|s| s.validation_cache_capacity > 0)
                .count(),
            3
        );
    }

    fn response(ecs: Option<ClientSubnet>) -> DnsResponse {
        let mut reply = Message::response(1, OpCode::Query);
        if let Some(ecs) = ecs {
            let mut edns = Edns::new();
            edns.options_mut().insert(EdnsOption::Subnet(ecs));
            reply.set_edns(edns);
        }
        DnsResponse::from_buffer(reply.to_vec().unwrap()).unwrap()
    }

    #[test]
    fn s05_ecs_001_native_rejects_unsolicited_and_mismatched_echo() {
        let source: IpNet = "198.51.100.0/24".parse().unwrap();
        assert_eq!(
            accepted_ecs(&response(None), Some(source)).unwrap(),
            UpstreamEcsScope::Absent
        );
        assert_eq!(
            accepted_ecs(
                &response(Some(ClientSubnet::new(source.addr(), 24, 16))),
                Some(source)
            )
            .unwrap(),
            UpstreamEcsScope::Reported(16)
        );
        for (outbound, echo) in [
            (None, ClientSubnet::new(source.addr(), 24, 16)),
            (
                Some(source),
                ClientSubnet::new("198.51.101.0".parse().unwrap(), 24, 24),
            ),
            (Some(source), ClientSubnet::new(source.addr(), 16, 16)),
        ] {
            assert!(accepted_ecs(&response(Some(echo)), outbound).is_err());
        }
    }

    #[test]
    fn s05_ecs_001_native_rejects_surplus_raw_ecs_bytes() {
        let source: IpNet = "198.51.100.0/24".parse().unwrap();
        let reply = response(Some(ClientSubnet::new(source.addr(), 24, 16)));
        let mut wire = reply.as_buffer().to_vec();
        let payload = [0, 8, 0, 7, 0, 1, 24, 16, 198, 51, 100];
        let code = wire
            .windows(payload.len())
            .position(|w| w == payload)
            .unwrap();
        wire[code - 2..code].copy_from_slice(&12_u16.to_be_bytes());
        wire[code + 2..code + 4].copy_from_slice(&8_u16.to_be_bytes());
        wire.push(0xaa);
        // The pinned Hickory parser accepts the malformed option and exposes
        // the same typed echo. Our raw boundary must reject it.
        let parsed = DnsResponse::from_buffer(wire).unwrap();
        assert_eq!(
            parsed
                .edns
                .as_ref()
                .unwrap()
                .options()
                .get_all(EdnsCode::Subnet)
                .len(),
            1
        );
        assert!(accepted_ecs(&parsed, Some(source)).is_err());

        let padded: IpNet = "198.51.100.128/25".parse().unwrap();
        let reply = response(Some(ClientSubnet::new(padded.addr(), 25, 25)));
        let mut wire = reply.as_buffer().to_vec();
        let payload = [0, 8, 0, 8, 0, 1, 25, 25, 198, 51, 100, 128];
        let code = wire
            .windows(payload.len())
            .position(|w| w == payload)
            .unwrap();
        wire[code + payload.len() - 1] = 129;
        let parsed = DnsResponse::from_buffer(wire).unwrap();
        assert!(accepted_ecs(&parsed, Some(padded)).is_err());
    }
}

#[cfg(test)]
mod do_tests {
    use super::*;
    use hickory_resolver::proto::{
        op::DnsRequestOptions,
        rr::{RData, rdata::A},
    };
    use std::net::Ipv4Addr;
    use tokio::{net::UdpSocket, time::timeout};

    #[tokio::test]
    async fn s05_validation_003_iterative_shaped_provider_request_sets_do() {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let budget = Duration::from_secs(2);
        let counters = crate::ResolverCounters::default();
        let connection = Connection {
            inner: Channel::Udp(udp::Connection::new(
                socket.local_addr().unwrap(),
                None,
                budget,
            )),
            settings: Provider {
                child: None,
                counters: counters.clone(),
                #[cfg(feature = "dnscrypt")]
                crypt: None,
                runtime: Runtime::new(counters.native_sockets()),
                encrypted: None,
                source: None,
                owned_udp: true,
                budget,
                cd: false,
                request_signatures: true,
                ecs: None,
            },
        };
        let question = Query::query(Name::from_ascii("do.lab.example.").unwrap(), RecordType::A);
        let mut options = DnsRequestOptions::default();
        options.recursion_desired = false;
        let request = DnsRequest::from_query(question, options);
        let lookup = async { connection.send(request).try_next().await.unwrap().unwrap() };
        let peer = async {
            let mut bytes = [0; 2048];
            let (size, from) = socket.recv_from(&mut bytes).await.unwrap();
            let outbound = Message::from_vec(&bytes[..size]).unwrap();
            assert!(!outbound.metadata.recursion_desired);
            assert!(outbound.edns.as_ref().unwrap().flags().dnssec_ok);
            let mut reply = Message::response(outbound.metadata.id, OpCode::Query);
            reply.add_query(outbound.queries[0].clone());
            reply.add_answer(Record::from_rdata(
                outbound.queries[0].name().clone(),
                60,
                RData::A(A(Ipv4Addr::new(192, 0, 2, 77))),
            ));
            socket
                .send_to(&reply.to_vec().unwrap(), from)
                .await
                .unwrap();
        };
        let (response, ()) = timeout(budget, async { tokio::join!(lookup, peer) })
            .await
            .unwrap();
        assert_eq!(response.answers.len(), 1);
    }
}
impl ConnectionProvider for Provider {
    type Conn = Connection;
    type FutureConn = Pin<Box<dyn Future<Output = Result<Self::Conn, NetError>> + Send>>;
    type RuntimeProvider = Runtime;
    fn new_connection(
        &self,
        ip: IpAddr,
        config: &ConnectionConfig,
        context: &PoolContext,
    ) -> Result<Self::FutureConn, NetError> {
        let mut config = config.clone();
        if let Some(source) = self.source {
            if source.is_ipv4() != ip.is_ipv4() {
                return Err(NetError::from("resolver source family mismatch"));
            }
            config.bind_addr = Some(SocketAddr::new(source, 0));
        }
        if self.owned_udp && matches!(config.protocol, ProtocolConfig::Udp) {
            let conn = Connection {
                inner: Channel::Udp(udp::Connection::new(
                    SocketAddr::new(ip, config.port),
                    config.bind_addr,
                    self.budget,
                )),
                settings: self.clone(),
            };
            return Ok(Box::pin(async move { Ok(conn) }));
        }
        #[cfg(feature = "dnscrypt")]
        if let Some(client) = &self.crypt {
            let conn = Connection {
                inner: Channel::Crypt(client.clone()),
                settings: self.clone(),
            };
            return Ok(Box::pin(async move { Ok(conn) }));
        }
        if let Some(encrypted) = &self.encrypted {
            let conn = Connection {
                inner: Channel::Encrypted(encrypted.clone()),
                settings: self.clone(),
            };
            return Ok(Box::pin(async move { Ok(conn) }));
        }
        if let ProtocolConfig::Tls { server_name } = &config.protocol {
            // Hickory's stock DoT exchange clears SNI even for a named peer.
            let server_name = ServerName::try_from(server_name.to_string())
                .map_err(|_| NetError::from("invalid DNS-over-TLS server name"))?;
            let remote = SocketAddr::new(ip, config.port);
            let mut tls = context.tls.clone();
            tls.enable_sni = true;
            let (stream, sender) = tls_client_connect_with_bind_addr(
                remote,
                config.bind_addr,
                server_name,
                Arc::new(tls),
                self.runtime.clone(),
            );
            let timeout = context.options.timeout;
            let max_active_requests = context.options.max_active_requests;
            let runtime = self.runtime.clone();
            let settings = self.clone();
            return Ok(Box::pin(async move {
                let connected = tokio::time::timeout(timeout, stream)
                    .await
                    .map_err(|_| NetError::Timeout)??;
                let stream = DnsMultiplexer::new(connected, sender)
                    .with_timeout(timeout)
                    .with_max_active_requests(max_active_requests);
                let (inner, background) = DnsExchange::<Runtime>::from_stream(stream);
                runtime.create_handle().spawn_bg(background);
                Ok(Connection {
                    inner: Channel::Standard(inner),
                    settings,
                })
            }));
        }
        let inner = self.runtime.new_connection(ip, &config, context)?;
        let settings = self.clone();
        Ok(Box::pin(async move {
            Ok(Connection {
                inner: Channel::Standard(inner.await?),
                settings,
            })
        }))
    }
    fn runtime_provider(&self) -> &Runtime {
        &self.runtime
    }
}

enum Client {
    Child(Box<child::Authority>),
    Iterate(Box<Recursor<Provider>>),
    Forward(Box<Resolver<Provider>>),
}

pub(super) struct Backend {
    pub counters: crate::ResolverCounters,
    normal: Client,
    // Keep unchecked data out of both the validated cache and in-flight work.
    unchecked: Option<Client>,
    plain_fallback: Option<Client>,
    refused_fallback: Option<Client>,
    refused_fallback_unchecked: Option<Client>,
    pub validate: bool,
    /// Weak nonblocking ownership observation for the opt-in authenticated
    /// DS/DNSKEY cache. Hickory recursor cache occupancy is sampled separately
    /// by `ResourceMonitor`.
    pub validation_reuse: Option<hickory_net::dnssec::AuthenticatedCacheMonitor>,
    peer: Option<SocketAddr>,
    /// Persistent-cache identity is limited to direct nonvalidating UDP/TCP
    /// routes without ECS. The resolver policy digest binds remaining fields.
    pub(super) persistent_identity: Option<(SocketAddr, crate::PeerProtocol)>,
    pub ecs: bool,
    ecs_target: Option<EcsTarget>,
    ecs_variants: Mutex<EcsVariants>,
}

pub(super) struct BackendResult {
    pub message: Message,
    pub terminal_negative: Option<Query>,
    pub signatures_requested: bool,
}

#[derive(Default)]
struct EcsVariants {
    clients: HashMap<IpNet, Arc<Backend>>,
    order: VecDeque<IpNet>,
}

struct EcsTarget {
    target: Target,
    limits: Limits,
    tls: Option<rustls::ClientConfig>,
    pools: Arc<encrypted::Pools>,
    validation: ValidationContext,
}

#[derive(Clone)]
struct ValidationContext {
    anchors: Arc<hickory_resolver::proto::dnssec::TrustAnchors>,
    cache: Option<hickory_net::dnssec::AuthenticatedCache>,
}

const MAX_ECS_PREFIX_CLIENTS_PER_ROUTE: usize = 16;

fn usable(ip: IpAddr) -> bool {
    !ip.is_unspecified() && !ip.is_multicast()
}

impl Backend {
    /// Append snapshots for every Hickory recursor owned by this backend.
    /// Checked, unchecked and fallback clients are separate resolver owners.
    /// Dynamic ECS variants cannot own recursors: `Backend::build` rejects
    /// iterative ECS routes, so their native forwarder caches remain covered by
    /// the existing native resource counters.
    pub(super) fn recursor_cache_snapshots(&self, out: &mut Vec<RecursorCacheSnapshot>) {
        fn append(client: Option<&Client>, out: &mut Vec<RecursorCacheSnapshot>) {
            if let Some(Client::Iterate(recursor)) = client {
                out.push(recursor.cache_snapshot());
            }
        }

        append(Some(&self.normal), out);
        append(self.unchecked.as_ref(), out);
        append(self.plain_fallback.as_ref(), out);
        append(self.refused_fallback.as_ref(), out);
        append(self.refused_fallback_unchecked.as_ref(), out);
    }

    /// Append ordinary Hickory resolver snapshots, including any bounded ECS
    /// variants retained by this backend. A busy variant registry makes the
    /// complete collection unavailable so callers cannot mistake a partial
    /// owner set for a complete measurement.
    pub(super) fn resolver_cache_snapshots(&self, out: &mut Vec<ResolverCacheSnapshot>) -> bool {
        fn append(client: Option<&Client>, out: &mut Vec<ResolverCacheSnapshot>) {
            if let Some(Client::Forward(resolver)) = client {
                out.push(resolver.cache_snapshot());
            }
        }

        append(Some(&self.normal), out);
        append(self.unchecked.as_ref(), out);
        append(self.plain_fallback.as_ref(), out);
        append(self.refused_fallback.as_ref(), out);
        append(self.refused_fallback_unchecked.as_ref(), out);

        if self.ecs_target.is_none() {
            return true;
        }
        let Ok(variants) = self.ecs_variants.try_lock() else {
            return false;
        };
        variants
            .clients
            .values()
            .all(|backend| backend.resolver_cache_snapshots(out))
    }

    pub(super) fn has_plain_fallback(&self) -> bool {
        self.plain_fallback.is_some()
    }
    pub fn build(
        target: Target,
        limits: Limits,
        tls_policy: TlsKeyExchangePolicy,
        pools: Arc<encrypted::Pools>,
        counters: crate::ResolverCounters,
    ) -> io::Result<Self> {
        if target.ecs && matches!(target.mode, Mode::Iterative) {
            return Err(invalid("native iterative ECS is not supported"));
        }
        #[cfg(feature = "dnscrypt")]
        if target.ecs && matches!(target.mode, Mode::DnsCrypt) {
            return Err(invalid("native DNSCrypt ECS is not supported"));
        }
        pools.register(&target)?;
        // Hickory constructs a platform verifier even for UDP/TCP resolvers
        // without an explicit TLS config. Build it once per ECS route so a
        // new prefix and its REFUSED fallback cannot reload the trust store
        // under the variants lock while the stale-response timer is running.
        let tls = match target.mode {
            Mode::Tls | Mode::Https => Some(tls::client_config(tls_policy)?),
            Mode::Udp | Mode::Tcp if target.ecs => {
                Some(tls::client_config(TlsKeyExchangePolicy::ProviderDefault)?)
            }
            _ => None,
        };
        #[cfg(feature = "fixture-roots")]
        let anchors = fixture_anchor(&target)?
            .unwrap_or_else(|| Arc::new(hickory_resolver::proto::dnssec::TrustAnchors::default()));
        #[cfg(not(feature = "fixture-roots"))]
        let anchors = Arc::new(hickory_resolver::proto::dnssec::TrustAnchors::default());
        let validation = ValidationContext {
            cache: (target.validate && limits.validation_reuse_entries > 0).then(|| {
                hickory_net::dnssec::AuthenticatedCache::new(
                    anchors.clone(),
                    super::config::validation_policy(target.require_pq_dnssec),
                    limits.validation_reuse_entries,
                    limits.validation_reuse_bytes,
                )
            }),
            anchors,
        };
        Self::build_with_ecs(target, limits, tls, None, pools, counters, validation)
    }

    fn build_with_ecs(
        target: Target,
        limits: Limits,
        tls_config: Option<rustls::ClientConfig>,
        ecs: Option<IpNet>,
        pools: Arc<encrypted::Pools>,
        counters: crate::ResolverCounters,
        validation: ValidationContext,
    ) -> io::Result<Self> {
        if target.connection_pool.is_some() && !matches!(target.mode, Mode::Tls | Mode::Https) {
            return Err(invalid(
                "connection_pool requires a native TLS or HTTPS forwarder",
            ));
        }
        if target.require_pq_dnssec && !target.validate {
            return Err(invalid(
                "require_pq_dnssec requires DNSSEC validation on every view route",
            ));
        }
        let validation_policy = super::config::validation_policy(target.require_pq_dnssec);
        if target.source.is_some_and(|ip| !usable(ip)) {
            return Err(invalid("invalid resolver source"));
        }
        let ecs_target = (target.ecs && ecs.is_none()).then(|| EcsTarget {
            target: target.clone(),
            limits,
            tls: tls_config.clone(),
            pools: pools.clone(),
            validation: validation.clone(),
        });
        #[cfg(feature = "dnscrypt")]
        let stamp = match (target.mode, target.stamp.as_deref()) {
            (Mode::DnsCrypt, Some(s))
                if target.address.is_none()
                    && target.tls_name.is_none()
                    && target.roots.is_empty() =>
            {
                Some(s.parse::<tdns_dnscrypt::Stamp>()?)
            }
            (Mode::DnsCrypt, _) | (_, Some(_)) => {
                return Err(invalid("DNSCrypt requires a stamp as its only endpoint"));
            }
            _ => None,
        };
        let peer = target.address;
        #[cfg(feature = "dnscrypt")]
        let peer = peer.or_else(|| stamp.as_ref().map(|value| value.address()));
        let persistent_identity = if target.validate || target.ecs {
            None
        } else {
            match (target.mode, peer) {
                (Mode::Udp, Some(peer)) => Some((peer, crate::PeerProtocol::Udp)),
                (Mode::Tcp, Some(peer)) => Some((peer, crate::PeerProtocol::Tcp)),
                _ => None,
            }
        };
        // The pinned forwarder retries a silent EDNS peer once without EDNS.
        // Reserve at least a second for each attempt; smaller worker budgets
        // keep their single attempt instead of doubling traffic under overload.
        let total_budget = limits.peer_budget();
        let plain_fallback = target.mode == Mode::Udp
            && !target.validate
            && !target.ecs
            && total_budget >= Duration::from_secs(2);
        let edns_budget = if plain_fallback {
            total_budget / 2
        } else {
            total_budget
        };
        let make = |checking_disabled: bool, plain: bool, with_ecs: bool| -> io::Result<Client> {
            let validate = target.validate && !checking_disabled;
            let budget = if plain {
                total_budget - edns_budget
            } else {
                edns_budget
            };
            let provider = Provider {
                child: None,
                counters: counters.clone(),
                #[cfg(feature = "dnscrypt")]
                crypt: stamp
                    .clone()
                    .map(|s| {
                        tdns_dnscrypt::Client::new(s, target.source, budget)
                            .map(std::sync::Arc::new)
                    })
                    .transpose()?,
                runtime: Runtime::new(counters.native_sockets()),
                encrypted: if let Some(tls) = tls_config
                    .clone()
                    .filter(|_| target.connection_pool.is_some())
                {
                    Some(Arc::new(encrypted::Channel::new(
                        &target,
                        tls,
                        pools.clone(),
                        budget,
                    )?))
                } else {
                    None
                },
                source: target.source,
                owned_udp: target.mode == Mode::Udp,
                budget,
                cd: target.mode != Mode::Iterative && target.validate,
                // Cache one signature-complete answer for DO=0 and DO=1
                // clients. The plain fallback intentionally sends no OPT.
                request_signatures: !plain,
                ecs: if with_ecs { ecs } else { None },
            };
            if target.mode == Mode::Iterative {
                if target.address.is_some()
                    || target.tls_name.is_some()
                    || target.roots.is_empty()
                    || target.roots.len() > 32
                    || target.roots.iter().any(|ip| {
                        !usable(*ip) || target.source.is_some_and(|s| s.is_ipv4() != ip.is_ipv4())
                    })
                {
                    return Err(invalid(
                        "iterative mode requires compatible root addresses only",
                    ));
                }
                let options = RecursorOptions {
                    ns_cache_size: 64,
                    response_cache_size: 0,
                    allow_server: target.roots.iter().copied().map(Into::into).collect(),
                    ..Default::default()
                };
                #[cfg(feature = "fixture-roots")]
                let options = {
                    let mut options = options;
                    if target.fixture_key.is_some() {
                        for i in 13..=15 {
                            let child = IpAddr::from([127, 0, 0, i]);
                            options.allow_server.push(child.into());
                        }
                    }
                    options
                };
                let policy = if validate {
                    let mut cfg = DnssecConfig::default();
                    cfg.trust_anchor = Some(validation.anchors.clone());
                    cfg.authenticated_cache = validation.cache.clone();
                    cfg.validation_cache_size = Some(64);
                    cfg.validation_policy = validation_policy;
                    DnssecPolicy::ValidateWithStaticKey(cfg)
                } else {
                    DnssecPolicy::ValidationDisabled
                };
                let recursor = Recursor::new(&target.roots, policy, None, options, provider)
                    .map_err(io::Error::other)?;
                return Ok(Client::Iterate(Box::new(recursor)));
            }
            let address = target.address;
            #[cfg(feature = "dnscrypt")]
            let address = address.or_else(|| stamp.as_ref().map(|s| s.address()));
            let address = address.ok_or_else(|| invalid("missing forwarder address"))?;
            if !target.roots.is_empty()
                || !usable(address.ip())
                || address.port() == 0
                || target
                    .source
                    .is_some_and(|s| s.is_ipv4() != address.is_ipv4())
            {
                return Err(invalid("invalid forwarder address or source"));
            }
            let mut server = match (target.mode, target.tls_name.as_deref()) {
                #[cfg(feature = "dnscrypt")]
                // One logical connection. Provider intercepts it before any standard socket opens.
                (Mode::DnsCrypt, None) => NameServerConfig::tcp(address.ip()),
                (Mode::Udp, None) => NameServerConfig::udp_and_tcp(address.ip()),
                (Mode::Tcp, None) => NameServerConfig::tcp(address.ip()),
                (mode @ (Mode::Tls | Mode::Https), Some(name))
                    if !name.is_empty()
                        && !name.contains('*')
                        && name.parse::<IpAddr>().is_err()
                        && Name::from_ascii(name).is_ok() =>
                {
                    if mode == Mode::Tls {
                        NameServerConfig::tls(address.ip(), name.into())
                    } else {
                        NameServerConfig::https(
                            address.ip(),
                            name.into(),
                            Some("/dns-query".into()),
                        )
                    }
                }
                _ => return Err(invalid("TLS name required only for encrypted forwarders")),
            };
            for connection in &mut server.connections {
                connection.port = address.port();
            }
            let config = ResolverConfig::from_name_servers(vec![server]);
            let mut builder = Resolver::builder_with_config(config, provider);
            builder = builder.with_validation_policy(validation_policy);
            if let Some(tls) = &tls_config {
                builder = builder.with_tls_config(tls.clone());
            }
            if validate {
                builder = builder.with_trust_anchor(validation.anchors.clone());
                if let Some(cache) = &validation.cache {
                    builder = builder.with_authenticated_cache(cache.clone());
                }
            }
            let opts = builder.options_mut();
            opts.validate = validate;
            opts.recursion_desired = true;
            opts.use_hosts_file = ResolveHosts::Never;
            // RetryDnsHandle counts retries after the initial send.
            opts.attempts = 0;
            opts.timeout = budget;
            opts.edns0 = !plain;
            opts.cache_size = 0;
            opts.preserve_intermediates = true;
            Ok(Client::Forward(Box::new(
                builder.build().map_err(io::Error::other)?,
            )))
        };
        Ok(Self {
            counters: counters.clone(),
            normal: make(false, false, true)?,
            unchecked: target
                .validate
                .then(|| make(true, false, true))
                .transpose()?,
            plain_fallback: plain_fallback
                .then(|| make(false, true, false))
                .transpose()?,
            refused_fallback: ecs
                .is_some()
                .then(|| make(false, false, false))
                .transpose()?,
            refused_fallback_unchecked: (ecs.is_some() && target.validate)
                .then(|| make(true, false, false))
                .transpose()?,
            validate: target.validate,
            validation_reuse: validation.cache.as_ref().map(|cache| cache.monitor()),
            peer,
            persistent_identity,
            ecs: target.ecs,
            ecs_target,
            ecs_variants: Mutex::new(EcsVariants::default()),
        })
    }

    pub async fn lookup(&self, key: &Key) -> Result<Answer, Failure> {
        if let Some(source) = key.ecs {
            let Some(route) = &self.ecs_target else {
                return Err(Failure::Upstream);
            };
            let client = {
                let mut variants = self.ecs_variants.lock().map_err(|_| Failure::Upstream)?;
                if let Some(client) = variants.clients.get(&source).cloned() {
                    variants.order.retain(|entry| *entry != source);
                    variants.order.push_back(source);
                    client
                } else {
                    let client = Arc::new(
                        Self::build_with_ecs(
                            route.target.clone(),
                            route.limits,
                            route.tls.clone(),
                            Some(source),
                            route.pools.clone(),
                            self.counters.clone(),
                            route.validation.clone(),
                        )
                        .map_err(|_| Failure::Upstream)?,
                    );
                    if variants.clients.len() >= MAX_ECS_PREFIX_CLIENTS_PER_ROUTE
                        && let Some(oldest) = variants.order.pop_front()
                    {
                        variants.clients.remove(&oldest);
                    }
                    variants.order.push_back(source);
                    variants.clients.insert(source, client.clone());
                    client
                }
            };
            diagnostics::lookup(&client, key).await
        } else {
            diagnostics::lookup(self, key).await
        }
    }

    async fn request(&self, key: &Key) -> Result<BackendResult, Failure> {
        let client = if key.unchecked {
            self.unchecked.as_ref().ok_or(Failure::Upstream)?
        } else {
            &self.normal
        };
        let mut terminal_negative = None;
        let mut signatures_requested = true;
        let reply = match client {
            Client::Child(authority) => authority.query(key).await?,
            Client::Iterate(rec) => {
                match rec
                    // Hickory strips DNSSEC records from a nonvalidating
                    // recursor result when this argument is false. Keep the
                    // shared cache complete; render filters for each client.
                    .resolve(key.query.clone(), Instant::now(), true)
                    .await
                {
                    Ok(reply) => {
                        if verified_bogus(&reply) {
                            return Err(Failure::Bogus);
                        }
                        reply
                    }
                    Err(RecursorError::Net(error)) => translate_iterative(key, error)?,
                    Err(RecursorError::Negative(info))
                        if info.is_no_records_found()
                            && matches_iterative_negative(
                                &key.query,
                                &info.query,
                                info.is_nx_domain(),
                            ) =>
                    {
                        negative(
                            key,
                            if info.is_nx_domain() {
                                ResponseCode::NXDomain
                            } else {
                                ResponseCode::NoError
                            },
                            info.soa.map(|v| *v),
                            info.authorities,
                            None,
                        )?
                    }
                    Err(_) => return Err(Failure::Upstream),
                }
            }
            Client::Forward(resolver) => match resolver
                .lookup(key.query.name().clone(), key.query.query_type())
                .await
            {
                Ok(lookup) => lookup.message().clone(),
                Err(NetError::Dns(DnsError::ResponseCode(ResponseCode::Refused)))
                    if key.ecs.is_some() =>
                {
                    let fallback = if key.unchecked {
                        &self.refused_fallback_unchecked
                    } else {
                        &self.refused_fallback
                    };
                    let Some(Client::Forward(plain)) = fallback else {
                        return Err(Failure::Upstream);
                    };
                    if let Some(trace) = diagnostics::current() {
                        trace
                            .lock()
                            .map_err(|_| Failure::Upstream)?
                            .observe_ecs(UpstreamEcsScope::Absent);
                    }
                    match plain
                        .lookup(key.query.name().clone(), key.query.query_type())
                        .await
                    {
                        Ok(lookup) => lookup.message().clone(),
                        Err(error) => {
                            let result = forward_error(plain, key, error, self.peer, true).await?;
                            terminal_negative = result.terminal_negative;
                            result.message
                        }
                    }
                }
                Err(NetError::Timeout)
                    if !key.unchecked
                        && let Some(Client::Forward(plain)) = &self.plain_fallback =>
                {
                    // This retry has no OPT. Its answer can be reused by
                    // DO=0 clients only, while DO=1 still needs a peer fetch.
                    signatures_requested = false;
                    match plain
                        .lookup(key.query.name().clone(), key.query.query_type())
                        .await
                    {
                        Ok(lookup) => lookup.message().clone(),
                        Err(error) => {
                            let result = forward_error(plain, key, error, self.peer, true).await?;
                            terminal_negative = result.terminal_negative;
                            result.message
                        }
                    }
                }
                Err(error) => {
                    let result = forward_error(resolver, key, error, self.peer, true).await?;
                    terminal_negative = result.terminal_negative;
                    result.message
                }
            },
        };
        let message = if matches!(client, Client::Forward(_)) {
            rebind_forwarded_chain(key, reply)?
        } else {
            reply
        };
        Ok(BackendResult {
            message,
            terminal_negative,
            signatures_requested,
        })
    }
}

// QNAME minimization can establish NXDOMAIN while asking for NS at the
// requested owner. Name nonexistence applies to the client's requested type;
// NS NODATA does not. Keep different owners and classes outside this rebind.
fn matches_iterative_negative(request: &Query, negative: &Query, nxdomain: bool) -> bool {
    request == negative
        || (nxdomain
            && negative.query_type() == RecordType::NS
            && negative.name() == request.name()
            && negative.query_class() == request.query_class())
}

fn translate_iterative(key: &Key, mut error: NetError) -> Result<Message, Failure> {
    // The validating recursor reports the same minimized result through
    // NoRecordsFound rather than AuthorityData. Normalize its question before
    // the existing referral, SOA-owner and proof-preservation checks.
    if let NetError::Dns(DnsError::NoRecordsFound(info)) = &mut error
        && matches_iterative_negative(
            &key.query,
            &info.query,
            info.response_code == ResponseCode::NXDomain,
        )
    {
        *info.query = key.query.clone();
    }
    translate(key, error, None, true)
}

#[cfg(test)]
mod iterative_negative_tests {
    use super::*;
    use hickory_resolver::proto::rr::DNSClass;

    #[test]
    fn s05_negative_minimized_001_only_same_owner_ns_nxdomain_rebinds() {
        let query = |name, kind| Query::query(Name::from_ascii(name).unwrap(), kind);
        let request = query("absent.lab.example.com.", RecordType::A);
        let missing_ns = query("absent.lab.example.com.", RecordType::NS);
        assert!(matches_iterative_negative(&request, &request, false));
        assert!(matches_iterative_negative(&request, &missing_ns, true));
        assert!(!matches_iterative_negative(&request, &missing_ns, false));
        assert!(!matches_iterative_negative(
            &request,
            &query("absent.lab.example.com.", RecordType::AAAA),
            true,
        ));
        for owner in [
            "lab.example.com.",
            "other.lab.example.com.",
            "child.absent.lab.example.com.",
        ] {
            assert!(!matches_iterative_negative(
                &request,
                &query(owner, RecordType::NS),
                true
            ));
        }
        let mut other_class = missing_ns;
        other_class.set_query_class(DNSClass::CH);
        assert!(!matches_iterative_negative(&request, &other_class, true));
    }

    #[test]
    fn s05_negative_minimized_001_net_error_rebinds_without_inferring_ns_nodata() {
        let name = Name::from_ascii("absent.lab.example.com.").unwrap();
        let key = Key {
            route: 0,
            generation: 0,
            query: Query::query(name.clone(), RecordType::A),
            unchecked: false,
            need_signatures: true,
            ecs: None,
            client_source: None,
        };
        let ns = Query::query(name, RecordType::NS);
        let error = NoRecords::new(ns.clone(), ResponseCode::NXDomain);
        let response = translate_iterative(&key, NetError::from(error)).unwrap();
        assert_eq!(response.metadata.response_code, ResponseCode::NXDomain);
        assert_eq!(response.queries, vec![key.query.clone()]);
        assert!(response.answers.is_empty());
        assert!(response.authorities.is_empty());
        let error = NoRecords::new(ns, ResponseCode::NoError);
        assert!(matches!(
            translate_iterative(&key, NetError::from(error)),
            Err(Failure::Upstream)
        ));
    }
}

fn rebind_forwarded_chain(key: &Key, mut reply: Message) -> Result<Message, Failure> {
    let [terminal] = reply.queries.as_slice() else {
        return Err(Failure::Upstream);
    };
    if terminal == &key.query {
        return Ok(reply);
    }
    if terminal.query_type() != key.query.query_type()
        || terminal.query_class() != key.query.query_class()
        || reply.answers.len() > 32
    {
        return Err(Failure::Upstream);
    }
    let mut name = key.query.name().clone();
    for _ in 0..=reply.answers.len() {
        if &name == terminal.name() {
            reply.queries.clear();
            reply.add_query(key.query.clone());
            return Ok(reply);
        }
        let mut aliases = reply.answers.iter().filter_map(|record| {
            (record.name == name && record.dns_class == key.query.query_class())
                .then(|| {
                    record
                        .try_borrow::<CNAME>()
                        .map(|alias| alias.data().0.clone())
                })
                .flatten()
        });
        let Some(next) = aliases.next() else {
            return Err(Failure::Upstream);
        };
        if aliases.next().is_some() {
            return Err(Failure::Upstream);
        }
        name = next;
    }
    Err(Failure::Upstream)
}

fn verified_bogus(reply: &Message) -> bool {
    reply
        .answers
        .iter()
        .any(|r| r.proof == hickory_resolver::proto::dnssec::Proof::Bogus)
}

async fn forward_error(
    resolver: &Resolver<Provider>,
    key: &Key,
    error: NetError,
    peer: Option<SocketAddr>,
    preserve_proof: bool,
) -> Result<BackendResult, Failure> {
    match &error {
        NetError::Dns(DnsError::NoRecordsFound(info))
            if *info.query != key.query
                && info.query.query_type() == key.query.query_type()
                && info.query.query_class() == key.query.query_class()
                && key.query.query_type() != RecordType::CNAME =>
        {
            recover_negative_chain(resolver, key, info, preserve_proof).await
        }
        _ => translate(key, error, peer, preserve_proof).map(|message| BackendResult {
            message,
            terminal_negative: None,
            signatures_requested: true,
        }),
    }
}

// Hickory drops preserved CNAMEs when a followed target returns a negative
// error. Re-query each alias as its own RRset so checked routes retain the
// resolver's validation boundary instead of trusting a pre-validation trace.
async fn recover_negative_chain(
    resolver: &Resolver<Provider>,
    key: &Key,
    info: &NoRecords,
    preserve_proof: bool,
) -> Result<BackendResult, Failure> {
    const MAX_ALIAS_HOPS: usize = 8;
    const MAX_ALIAS_RECORDS: usize = 32;

    if info.ns.as_ref().is_some_and(|ns| !ns.is_empty()) {
        return Err(Failure::Upstream);
    }
    let mut terminal_key = key.clone();
    terminal_key.query = (*info.query).clone();
    let mut denial = negative(
        &terminal_key,
        info.response_code,
        info.soa.as_deref().cloned(),
        preserve_proof.then_some(info.authorities.clone()).flatten(),
        info.negative_ttl,
    )?;
    let mut name = key.query.name().clone();
    let mut seen = Vec::new();
    let mut aliases = Vec::new();
    while name != *info.query.name() {
        if seen.len() == MAX_ALIAS_HOPS || seen.contains(&name) {
            return Err(Failure::Upstream);
        }
        seen.push(name.clone());
        let lookup = resolver
            .lookup(name.clone(), RecordType::CNAME)
            .await
            .map_err(|_| Failure::Upstream)?;
        let reply = lookup.message();
        let [question] = reply.queries.as_slice() else {
            return Err(Failure::Upstream);
        };
        if question.name() != &name
            || question.query_type() != RecordType::CNAME
            || question.query_class() != key.query.query_class()
            || reply.metadata.response_code != ResponseCode::NoError
        {
            return Err(Failure::Upstream);
        }
        let mut next = None;
        for record in &reply.answers {
            if record.name != name || record.dns_class != key.query.query_class() {
                return Err(Failure::Upstream);
            }
            match record.record_type() {
                RecordType::CNAME => {
                    let target = record.try_borrow::<CNAME>().ok_or(Failure::Upstream)?;
                    if next.replace(target.data().0.clone()).is_some() {
                        return Err(Failure::Upstream);
                    }
                }
                RecordType::RRSIG => {
                    if !record.try_borrow::<RRSIG>().is_some_and(|signature| {
                        signature.data().input().type_covered == RecordType::CNAME
                    }) {
                        return Err(Failure::Upstream);
                    }
                }
                _ => return Err(Failure::Upstream),
            }
            aliases.push(record.clone());
            if aliases.len() > MAX_ALIAS_RECORDS {
                return Err(Failure::Upstream);
            }
        }
        name = next.ok_or(Failure::Upstream)?;
    }
    denial.answers = aliases;
    denial.queries.clear();
    denial.add_query(key.query.clone());
    Ok(BackendResult {
        message: denial,
        terminal_negative: Some((*info.query).clone()),
        signatures_requested: true,
    })
}

fn translate(
    key: &Key,
    error: NetError,
    peer: Option<SocketAddr>,
    preserve_proof: bool,
) -> Result<Message, Failure> {
    match error {
        NetError::Dns(DnsError::NoRecordsFound(info))
            if info.query.as_ref() == &key.query
                && !info.ns.as_ref().is_some_and(|ns| !ns.is_empty()) =>
        {
            negative(
                key,
                info.response_code,
                info.soa.as_deref().cloned(),
                preserve_proof.then_some(info.authorities).flatten(),
                info.negative_ttl,
            )
        }
        NetError::Dns(DnsError::DnssecBogus) => Err(Failure::Bogus),
        NetError::Dns(DnsError::ResponseCode(ResponseCode::ServFail)) => {
            Err(peer.map_or(Failure::Upstream, Failure::PeerServFail))
        }
        NetError::Timeout if peer.is_some() => Err(Failure::PeerTimeout),
        NetError::H2Body(_) => Err(Failure::DohBody),
        NetError::Io(error) if tdns_transport::is_doh_body_error(&error) => Err(Failure::DohBody),
        _ => Err(Failure::Upstream),
    }
}

fn negative(
    key: &Key,
    rcode: ResponseCode,
    soa: Option<Record<SOA>>,
    authorities: Option<Arc<[Record]>>,
    ttl: Option<u32>,
) -> Result<Message, Failure> {
    if !matches!(rcode, ResponseCode::NXDomain | ResponseCode::NoError) {
        return Err(Failure::Upstream);
    }
    let mut msg = Message::response(0, OpCode::Query);
    msg.metadata.response_code = rcode;
    msg.add_query(key.query.clone());
    let mut records: Vec<Record> = authorities.as_deref().unwrap_or_default().to_vec();
    let zone = soa.as_ref().map(|record| &record.name).or_else(|| {
        records
            .iter()
            .find(|record| record.record_type() == RecordType::SOA)
            .map(|record| &record.name)
    });
    if records.len() > 32 || (!records.is_empty() && zone.is_none()) {
        return Err(Failure::Upstream);
    }
    if let Some(zone) = zone
        && (!zone.zone_of(key.query.name())
            || records.iter().any(|record| {
                record.dns_class != key.query.query_class()
                    || record.record_type() == RecordType::NS
                    || !matches!(
                        record.record_type(),
                        RecordType::SOA | RecordType::RRSIG | RecordType::NSEC | RecordType::NSEC3
                    )
                    || (record.record_type() == RecordType::SOA && &record.name != zone)
                    || !zone.zone_of(&record.name)
            }))
    {
        return Err(Failure::Upstream);
    }
    if let Some(mut record) = soa {
        if record.dns_class != key.query.query_class() || !record.name.zone_of(key.query.name()) {
            return Err(Failure::Upstream);
        }
        record.ttl = record
            .ttl
            .min(record.data.minimum)
            .min(ttl.unwrap_or(u32::MAX));
        if !records
            .iter()
            .any(|item| item.record_type() == RecordType::SOA)
        {
            records.insert(0, record.into_record_of_rdata());
        }
    }
    if records.len() > 32 {
        return Err(Failure::Upstream);
    }
    msg.add_authorities(records);
    Ok(msg)
}

#[path = "backend/diagnostics.rs"]
mod diagnostics;

// Only the isolated integration build understands this field. Normal binaries
// reject it through deny_unknown_fields and use the upstream trust store.
#[cfg(feature = "fixture-roots")]
fn fixture_anchor(
    target: &Target,
) -> io::Result<Option<std::sync::Arc<hickory_resolver::proto::dnssec::TrustAnchors>>> {
    use hickory_resolver::proto::dnssec::{Algorithm, PublicKeyBuf, TrustAnchors};
    let Some(bytes) = target.fixture_key else {
        return Ok(None);
    };
    #[cfg(feature = "dnscrypt")]
    if let Some(stamp) = &target.stamp
        && !stamp
            .parse::<tdns_dnscrypt::Stamp>()?
            .address()
            .ip()
            .is_loopback()
    {
        return Err(invalid("fixture routes must be loopback"));
    }
    if target.roots.iter().any(|ip| !ip.is_loopback())
        || target.address.is_some_and(|addr| !addr.ip().is_loopback())
    {
        return Err(invalid("fixture routes must be loopback"));
    }
    let mut keys = TrustAnchors::empty();
    keys.insert_with_name(
        &PublicKeyBuf::new(bytes.to_vec(), Algorithm::ED25519),
        hickory_resolver::proto::rr::LowerName::from(&Name::root()),
    );
    Ok(Some(std::sync::Arc::new(keys)))
}
