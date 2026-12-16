//! One immutable set of transports and proof policy per configured route.
use super::{
    Key,
    config::{Limits, Mode, Target, invalid},
    reply::{Answer, Failure},
};
use hickory_resolver::{
    ConnectionProvider, PoolContext, Resolver,
    config::{ConnectionConfig, NameServerConfig, ResolveHosts, ResolverConfig},
    net::{DnsError, DnsHandle, NetError, runtime::TokioRuntimeProvider},
    proto::{
        op::{DnsRequest, Message, OpCode, ResponseCode},
        rr::{Name, Record, rdata::SOA},
    },
    recursor::{DnssecConfig, DnssecPolicy, Recursor, RecursorError, RecursorOptions},
};
use std::{
    io,
    net::{IpAddr, SocketAddr},
    pin::Pin,
    time::{Duration, Instant},
};

#[derive(Clone)]
struct Provider {
    runtime: TokioRuntimeProvider,
    source: Option<IpAddr>,
    budget: Duration,
    cd: bool,
    request_signatures: bool,
}
type Inner = <TokioRuntimeProvider as ConnectionProvider>::Conn;
#[derive(Clone)]
struct Connection {
    inner: Inner,
    settings: Provider,
}

impl DnsHandle for Connection {
    type Response = <Inner as DnsHandle>::Response;
    type Runtime = TokioRuntimeProvider;
    fn send(&self, mut query: DnsRequest) -> Self::Response {
        // A single resolver attempt also needs to bound UDP retransmissions.
        query.options_mut().retry_interval = self.settings.budget;
        if self.settings.cd {
            query.metadata.checking_disabled = true;
        }
        if self.settings.request_signatures
            && let Some(edns) = query.edns.as_mut()
        {
            edns.set_dnssec_ok(true);
        }
        self.inner.send(query)
    }
}
impl ConnectionProvider for Provider {
    type Conn = Connection;
    type FutureConn = Pin<Box<dyn Future<Output = Result<Self::Conn, NetError>> + Send>>;
    type RuntimeProvider = TokioRuntimeProvider;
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
        let inner = self.runtime.new_connection(ip, &config, context)?;
        let settings = self.clone();
        Ok(Box::pin(async move {
            Ok(Connection {
                inner: inner.await?,
                settings,
            })
        }))
    }
    fn runtime_provider(&self) -> &TokioRuntimeProvider {
        &self.runtime
    }
}

enum Client {
    Iterate(Box<Recursor<Provider>>),
    Forward(Box<Resolver<Provider>>),
}

pub(super) struct Backend {
    normal: Client,
    // Keep unchecked data out of both the validated cache and in-flight work.
    unchecked: Option<Client>,
    pub validate: bool,
}

fn usable(ip: IpAddr) -> bool {
    !ip.is_unspecified() && !ip.is_multicast()
}

impl Backend {
    pub fn build(target: Target, limits: Limits) -> io::Result<Self> {
        if target.source.is_some_and(|ip| !usable(ip)) {
            return Err(invalid("invalid resolver source"));
        }
        let make = |checking_disabled: bool| -> io::Result<Client> {
            let validate = target.validate && !checking_disabled;
            let budget = Duration::from_millis(limits.worker_ms);
            let provider = Provider {
                runtime: TokioRuntimeProvider::default(),
                source: target.source,
                budget,
                cd: target.mode != Mode::Iterative && target.validate,
                request_signatures: target.mode != Mode::Iterative
                    && (validate || checking_disabled),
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
                let policy = if validate {
                    let mut cfg = DnssecConfig::default();
                    cfg.validation_cache_size = Some(64);
                    DnssecPolicy::ValidateWithStaticKey(cfg)
                } else {
                    DnssecPolicy::ValidationDisabled
                };
                let recursor = Recursor::new(&target.roots, policy, None, options, provider)
                    .map_err(io::Error::other)?;
                return Ok(Client::Iterate(Box::new(recursor)));
            }
            let address = target
                .address
                .ok_or_else(|| invalid("missing forwarder address"))?;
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
            let opts = builder.options_mut();
            opts.validate = validate;
            opts.recursion_desired = true;
            opts.use_hosts_file = ResolveHosts::Never;
            // RetryDnsHandle counts retries after the initial send.
            opts.attempts = 0;
            opts.timeout = budget;
            opts.cache_size = 0;
            opts.preserve_intermediates = true;
            Ok(Client::Forward(Box::new(
                builder.build().map_err(io::Error::other)?,
            )))
        };
        Ok(Self {
            normal: make(false)?,
            unchecked: target.validate.then(|| make(true)).transpose()?,
            validate: target.validate,
        })
    }

    pub async fn lookup(&self, key: &Key) -> Result<Answer, Failure> {
        let client = if key.unchecked {
            self.unchecked.as_ref().ok_or(Failure::Upstream)?
        } else {
            &self.normal
        };
        let verified = self.validate && !key.unchecked;
        let reply = match client {
            Client::Iterate(rec) => {
                match rec.resolve(key.query.clone(), Instant::now(), true).await {
                    Ok(reply) => reply,
                    Err(RecursorError::Net(error)) => translate(key, error)?,
                    Err(RecursorError::Negative(info))
                        if *info.query == key.query && info.is_no_records_found() =>
                    {
                        negative(
                            key,
                            if info.is_nx_domain() {
                                ResponseCode::NXDomain
                            } else {
                                ResponseCode::NoError
                            },
                            info.soa.map(|v| *v),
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
                Err(error) => translate(key, error)?,
            },
        };
        Answer::new(key, reply, verified)
    }
}

fn translate(key: &Key, error: NetError) -> Result<Message, Failure> {
    match error {
        NetError::Dns(DnsError::NoRecordsFound(info))
            if info.query.as_ref() == &key.query
                && !info.ns.as_ref().is_some_and(|ns| !ns.is_empty()) =>
        {
            negative(
                key,
                info.response_code,
                info.soa.as_deref().cloned(),
                info.negative_ttl,
            )
        }
        NetError::Dns(DnsError::DnssecBogus) => Err(Failure::Bogus),
        _ => Err(Failure::Upstream),
    }
}

fn negative(
    key: &Key,
    rcode: ResponseCode,
    soa: Option<Record<SOA>>,
    ttl: Option<u32>,
) -> Result<Message, Failure> {
    if !matches!(rcode, ResponseCode::NXDomain | ResponseCode::NoError) {
        return Err(Failure::Upstream);
    }
    let mut msg = Message::response(0, OpCode::Query);
    msg.metadata.response_code = rcode;
    msg.add_query(key.query.clone());
    if let Some(mut record) = soa {
        if record.dns_class != key.query.query_class() || !record.name.zone_of(key.query.name()) {
            return Err(Failure::Upstream);
        }
        record.ttl = record
            .ttl
            .min(record.data.minimum)
            .min(ttl.unwrap_or(u32::MAX));
        msg.add_authority(record.into_record_of_rdata());
    }
    Ok(msg)
}
