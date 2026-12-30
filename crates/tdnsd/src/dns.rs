use std::collections::HashMap;
use std::future::Future;
use std::io::{self, Read, Write};
use std::net::{IpAddr, SocketAddr};
use std::num::NonZeroUsize;
use std::path::PathBuf;
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;

use ipnet::IpNet;
use sha2::{Digest, Sha256};
use tdns_cache::{CacheLimits, Namespace};
use tdns_engine::blocking::{AdvancedPolicy, CoreFeedPolicy};
use tdns_engine::{Dispatcher, ForwardRoute, Lookup, Resolve, ResolveOutcome};
use tdns_resolver::{
    ForwarderLimits, PeerForwarder, PeerProtocol, ResolveError, StalePolicy, doh_body_failure_ede,
    resolve_first_success,
};
use tdns_transport::{
    ClientRequest, Ingress, IngressLimits, OutboundSources, ProxyRule, ProxyTrust, QuicListener,
    QuicProtocol, TlsIdentity, TlsTrust, bind_dns, is_doh_body_error, is_tls_certificate_error,
    serve_doh2_with_admission, serve_dot_with_admission, serve_proxy_tcp, serve_proxy_udp,
    serve_tcp, serve_udp,
};
use tdns_wire::datagram::{Datagram, ResponseCode};
use tokio::net::{TcpListener, UdpSocket};
use tokio::signal::unix::{Signal, SignalKind, signal};
use tokio::sync::{Mutex, watch};
use tokio::task::JoinSet;
use tokio::time::{Instant, sleep};
use zeroize::Zeroizing;

use crate::blocking::ActivePolicy;
use crate::forwarding::{Peer, Prepared, TargetKey};
use crate::wait_for_shutdown;

pub(crate) const CLIENT_UDP_PAYLOAD: u16 = 1232;
const SHARED_WAITER_RESPONSE_MARGIN: Duration = Duration::from_millis(250);

fn shared_wait_deadline(deadline: Instant, now: Instant) -> Instant {
    let remaining = deadline.saturating_duration_since(now);
    let reserve = (remaining / 4).min(SHARED_WAITER_RESPONSE_MARGIN);
    deadline.checked_sub(reserve).unwrap_or(deadline)
}

#[derive(Default)]
pub(crate) struct Config {
    #[cfg(feature = "dnscrypt")]
    pub(crate) crypt: Option<SocketAddr>,
    #[cfg(feature = "dnscrypt")]
    pub(crate) stamp: Option<tdns_dnscrypt::Stamp>,
    #[cfg(feature = "dnscrypt")]
    pub(crate) bundle: Option<PathBuf>,
    pub(crate) dns: Option<SocketAddr>,
    pub(crate) dot: Option<SocketAddr>,
    pub(crate) doh2: Option<SocketAddr>,
    pub(crate) doh3: Option<SocketAddr>,
    pub(crate) doq: Option<SocketAddr>,
    pub(crate) proxy_udp: Option<SocketAddr>,
    pub(crate) proxy_tcp: Option<SocketAddr>,
    pub(crate) proxy_rules: Vec<ProxyRule>,
    pub(crate) certificate: Option<PathBuf>,
    pub(crate) private_key: Option<PathBuf>,
    pub(crate) require_hybrid: bool,
    pub(crate) upstream_udp: Option<SocketAddr>,
}

impl Config {
    pub(crate) fn validate(&self) -> Result<(), &'static str> {
        if let Some(peer) = self.upstream_udp {
            if peer.port() == 0
                || peer.ip().is_unspecified()
                || peer.ip().is_multicast()
                || matches!(peer.ip(), IpAddr::V4(ip) if ip.is_broadcast())
            {
                return Err("UDP upstream requires a concrete unicast address and nonzero port");
            }
            let has_listener = [
                self.dns,
                self.dot,
                self.doh2,
                self.doh3,
                self.doq,
                self.proxy_udp,
                self.proxy_tcp,
            ]
            .iter()
            .any(Option::is_some);
            #[cfg(feature = "dnscrypt")]
            let has_listener = has_listener || self.crypt.is_some();
            if !has_listener {
                return Err("UDP upstream requires a DNS listener");
            }
        }
        #[cfg(feature = "dnscrypt")]
        if self.crypt.is_some() != self.stamp.is_some()
            || self.crypt.is_some() != self.bundle.is_some()
        {
            return Err("DNSCrypt requires listener, stamp and key bundle");
        }
        let encrypted = [self.dot, self.doh2, self.doh3, self.doq]
            .iter()
            .any(Option::is_some);
        let proxy_enabled = self.proxy_udp.is_some() || self.proxy_tcp.is_some();
        if proxy_enabled == self.proxy_rules.is_empty() {
            return Err("PROXY listeners and --proxy-trust must be configured together");
        }
        match (encrypted, &self.certificate, &self.private_key) {
            (true, Some(_), Some(_)) | (false, None, None) => Ok(()),
            (true, _, _) => Err("encrypted DNS listeners require both --tls-cert and --tls-key"),
            (false, _, _) => Err("TLS identity requires an encrypted DNS listener"),
        }
    }

    pub(crate) async fn bind(self, limits: IngressLimits) -> io::Result<Vec<Listener>> {
        let mut listeners = Vec::new();
        #[cfg(feature = "dnscrypt")]
        if let (Some(addr), Some(stamp), Some(path)) = (self.crypt, self.stamp, self.bundle) {
            let server = Arc::new(tdns_dnscrypt::Server::new(stamp, &read_bundle(&path)?)?);
            let reload =
                tokio::signal::unix::signal(tokio::signal::unix::SignalKind::user_defined2())?;
            let (tcp, udp) = bind_dns(addr).await?;
            let (commands, requests) = tokio::sync::mpsc::channel(1);
            listeners.push(Listener::Crypt(
                tcp, udp, server, path, reload, commands, requests,
            ));
        }
        if let Some(addr) = self.dns {
            let (tcp, udp) = bind_dns(addr).await?;
            listeners.push(Listener::Dns(tcp, udp));
        }
        if !self.proxy_rules.is_empty() {
            let trust = ProxyTrust::from_rules(self.proxy_rules)?;
            if let Some(addr) = self.proxy_udp {
                listeners.push(Listener::ProxyUdp(
                    UdpSocket::bind(addr).await?,
                    trust.clone(),
                ));
            }
            if let Some(addr) = self.proxy_tcp {
                listeners.push(Listener::ProxyTcp(TcpListener::bind(addr).await?, trust));
            }
        }
        if let (Some(cert), Some(key)) = (self.certificate, self.private_key) {
            let cert = read_pem(cert, "certificate")?;
            let key = read_pem(key, "private key")?;
            let identity = Arc::new(if self.require_hybrid {
                TlsIdentity::from_pem_with_policy(
                    &cert,
                    &key,
                    tdns_transport::TlsKeyExchangePolicy::RequireHybrid,
                )?
            } else {
                TlsIdentity::from_pem(&cert, &key)?
            });
            if let Some(addr) = self.dot {
                listeners.push(Listener::Dot(
                    TcpListener::bind(addr).await?,
                    Arc::clone(&identity),
                ));
            }
            if let Some(addr) = self.doh2 {
                listeners.push(Listener::Doh2(
                    TcpListener::bind(addr).await?,
                    Arc::clone(&identity),
                ));
            }
            for (addr, protocol, name) in [
                (self.doh3, QuicProtocol::Doh3, "DoH3"),
                (self.doq, QuicProtocol::Doq, "DoQ"),
            ] {
                if let Some(addr) = addr {
                    let listener = QuicListener::bind(addr, protocol, &identity, limits)?;
                    listeners.push(Listener::Quic(listener, name));
                }
            }
        }
        Ok(listeners)
    }
}

#[cfg(feature = "dnscrypt")]
fn read_bundle(path: &std::path::Path) -> io::Result<Zeroizing<Vec<u8>>> {
    const LIMIT: usize = 8 * 156;
    let mut bytes = Zeroizing::new(Vec::with_capacity(LIMIT + 1));
    std::fs::File::open(path)?
        .take((LIMIT + 1) as u64)
        .read_to_end(&mut bytes)?;
    Ok(bytes)
}

fn read_pem(path: PathBuf, kind: &str) -> io::Result<Zeroizing<Vec<u8>>> {
    const LIMIT: u64 = 1024 * 1024;
    let file = std::fs::File::open(&path)
        .map_err(|error| io::Error::new(error.kind(), format!("TLS {kind}: {error}")))?;
    let mut bytes = Zeroizing::new(Vec::new());
    file.take(LIMIT + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > LIMIT {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("TLS {kind} exceeds 1 MiB"),
        ));
    }
    Ok(bytes)
}

pub(crate) enum Listener {
    #[cfg(feature = "dnscrypt")]
    Crypt(
        TcpListener,
        UdpSocket,
        Arc<tdns_dnscrypt::Server>,
        PathBuf,
        tokio::signal::unix::Signal,
        tokio::sync::mpsc::Sender<crate::crypt_admin::Command>,
        tokio::sync::mpsc::Receiver<crate::crypt_admin::Command>,
    ),
    Dns(TcpListener, UdpSocket),
    Dot(TcpListener, Arc<TlsIdentity>),
    Doh2(TcpListener, Arc<TlsIdentity>),
    ProxyTcp(TcpListener, ProxyTrust),
    ProxyUdp(UdpSocket, ProxyTrust),
    Quic(QuicListener, &'static str),
}

impl Listener {
    pub(crate) fn quic_socket_monitor(
        &self,
    ) -> Option<(
        tdns_transport::QuicProtocol,
        tdns_transport::QuicSocketMonitor,
    )> {
        match self {
            Self::Quic(listener, _) => Some((listener.protocol(), listener.socket_monitor())),
            _ => None,
        }
    }

    #[cfg(feature = "dnscrypt")]
    pub(crate) fn dnscrypt_resource_monitor(&self) -> Option<tdns_dnscrypt::ResourceMonitor> {
        match self {
            Self::Crypt(_, _, server, ..) => Some(server.resource_monitor()),
            _ => None,
        }
    }

    pub(crate) fn announce(&self, mut out: impl Write) -> io::Result<()> {
        let (name, addr) = match self {
            #[cfg(feature = "dnscrypt")]
            Self::Crypt(tcp, ..) => ("DNSCrypt", tcp.local_addr()?),
            Self::Dns(tcp, _) => ("DNS", tcp.local_addr()?),
            Self::Dot(tcp, _) => ("DoT", tcp.local_addr()?),
            Self::Doh2(tcp, _) => ("DoH2", tcp.local_addr()?),
            Self::ProxyTcp(tcp, _) => ("PROXY TCP", tcp.local_addr()?),
            Self::ProxyUdp(udp, _) => ("PROXY UDP", udp.local_addr()?),
            Self::Quic(quic, name) => (*name, quic.local_addr()?),
        };
        writeln!(out, "{name} listening on {addr}")
    }

    fn spawn<F, Reply>(
        self,
        services: &mut JoinSet<io::Result<()>>,
        handler: F,
        stop: watch::Receiver<bool>,
        limits: IngressLimits,
        clients: tdns_transport::ClientAdmission,
    ) where
        F: Fn(ClientRequest) -> Reply + Clone + Send + Sync + 'static,
        Reply: Future<Output = Option<Vec<u8>>> + Send + 'static,
    {
        match self {
            #[cfg(feature = "dnscrypt")]
            Self::Crypt(tcp, udp, server, path, mut reload, _, mut requests) => {
                let (active, keys) = watch::channel(server);
                let mut shutdown = stop.clone();
                services.spawn(async move {
                    let mut expiry=tokio::time::interval(std::time::Duration::from_secs(1));
                    expiry.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                    loop {
                        let response=tokio::select! {
                            _ = expiry.tick() => {
                                let retired = active.borrow().retire_expired()?;
                                if let Some(next) = retired {
                                    eprintln!("DNSCrypt certificate expired, latest remaining expiry {}",next.latest_expiry());
                                    active.send_replace(Arc::new(next));
                                }
                                continue;
                            }
                            _ = shutdown.changed() => return Ok(()),
                            Some(()) = reload.recv() => None,
                            Some(cmd) = requests.recv() => match cmd {
                                crate::crypt_admin::Command::Status(reply)=>{
                                    let _=reply.send(active.borrow().clone());
                                    continue;
                                }
                                crate::crypt_admin::Command::Reload(reply)=>Some(reply),
                            }
                        };
                        let current = active.borrow().clone();
                        let path = path.clone();
                        let result = tokio::task::spawn_blocking(move || {
                            current.replacement(&read_bundle(&path)?)
                        })
                        .await
                        .map_err(io::Error::other)?;
                        let applied = result.is_ok();
                        let source = if response.is_some() { "operator" } else { "signal" };
                        match result {
                            Ok(next) => {
                                eprintln!(
                                    "DNSCrypt bundle reloaded, latest expiry {} source={source} schedule={:?}",
                                    next.latest_expiry(), next.schedule()
                                );
                                active.send_replace(Arc::new(next));
                            }
                            Err(error) => eprintln!(
                                "DNSCrypt reload rejected, keeping previous bundle source={source}: {error}"
                            ),
                        }
                        if let Some(reply) = response {
                            let _ = reply.send(applied);
                        }
                    }
                });
                let handle = move |mut req: ClientRequest| {
                    let server = keys.borrow().clone();
                    let handler = handler.clone();
                    async move {
                        use tdns_dnscrypt::Request;
                        use tdns_transport::Transport;
                        let tcp = req.ingress.transport == Transport::Tcp;
                        match server.receive(&req.payload, tcp).ok()? {
                            Request::Certificate(bytes) => Some(bytes),
                            Request::Query(plain, reply) => {
                                req.payload = plain;
                                req.ingress.transport = if tcp {
                                    Transport::DnsCryptTcp
                                } else {
                                    Transport::DnsCryptUdp
                                };
                                reply.encrypt(&handler(req).await?).ok()
                            }
                        }
                    }
                };
                services.spawn(tdns_transport::serve_tcp_with_admission(
                    tcp,
                    limits,
                    clients.clone(),
                    handle.clone(),
                    wait_for_shutdown(stop.clone()),
                ));
                services.spawn(tdns_transport::serve_udp_with_admission(
                    udp,
                    limits,
                    clients,
                    handle,
                    wait_for_shutdown(stop),
                ));
            }
            Self::Dns(tcp, udp) => {
                services.spawn(serve_tcp(
                    tcp,
                    limits,
                    handler.clone(),
                    wait_for_shutdown(stop.clone()),
                ));
                services.spawn(serve_udp(udp, limits, handler, wait_for_shutdown(stop)));
            }
            Self::Dot(tcp, identity) => {
                services.spawn(async move {
                    serve_dot_with_admission(
                        tcp,
                        &identity,
                        limits,
                        clients,
                        handler,
                        wait_for_shutdown(stop),
                    )
                    .await
                });
            }
            Self::Doh2(tcp, identity) => {
                services.spawn(async move {
                    serve_doh2_with_admission(
                        tcp,
                        &identity,
                        limits,
                        clients,
                        handler,
                        wait_for_shutdown(stop),
                    )
                    .await
                });
            }
            Self::ProxyTcp(tcp, trust) => {
                services.spawn(serve_proxy_tcp(
                    tcp,
                    trust,
                    limits,
                    handler,
                    wait_for_shutdown(stop),
                ));
            }
            Self::ProxyUdp(udp, trust) => {
                services.spawn(serve_proxy_udp(
                    udp,
                    trust,
                    limits,
                    handler,
                    wait_for_shutdown(stop),
                ));
            }
            Self::Quic(quic, _) => {
                services.spawn(quic.serve_with_admission(
                    clients,
                    handler,
                    wait_for_shutdown(stop),
                ));
            }
        }
    }
}

/// No configured zones are available yet.
struct Unconfigured;

impl Lookup for Unconfigured {
    async fn lookup(&self, _: &Datagram, _: Ingress) -> Option<Datagram> {
        None
    }
}

struct ConfiguredResolver {
    base: Option<PeerForwarder>,
    default_enabled: bool,
    routes: Option<RoutePeers>,
}

struct SelectedPeers {
    first: (PeerForwarder, Namespace),
    rest: Vec<(PeerForwarder, Namespace)>,
}

struct RoutePeers {
    peers: HashMap<TargetKey, Peer>,
    trust: Option<TlsTrust>,
    doh_trust: Option<TlsTrust>,
    quic_trust: Option<tdns_transport::DoqTrust>,
    policy_generation: u64,
    ids: Mutex<RouteIds>,
}

#[derive(Default)]
struct RouteIds {
    views: HashMap<(IpNet, String), u64>,
    routes: HashMap<(u64, String, TargetKey), u64>,
}

impl RouteIds {
    fn namespace(
        &mut self,
        route: &ForwardRoute<'_>,
        target: TargetKey,
        generation: u64,
    ) -> Option<Namespace> {
        let view_key = (route.network, route.group.to_owned());
        let view = match self.views.get(&view_key) {
            Some(&view) => view,
            None => {
                let network = route.network.to_string();
                let view = stable_route_id(b"view", &[network.as_bytes(), route.group.as_bytes()]);
                if self
                    .views
                    .iter()
                    .any(|(existing, &id)| existing != &view_key && id == view)
                {
                    return None;
                }
                self.views.insert(view_key, view);
                view
            }
        };
        let route_key = (view, route.rule.to_string(), target);
        let selected = match self.routes.get(&route_key) {
            Some(&selected) => selected,
            None => {
                let target = &route_key.2;
                let transport = format!("{:?}", target.transport);
                let selected = stable_route_id(
                    b"route",
                    &[
                        &view.to_be_bytes(),
                        route_key.1.as_bytes(),
                        transport.as_bytes(),
                        target.endpoint.as_bytes(),
                    ],
                );
                if self
                    .routes
                    .iter()
                    .any(|(existing, &id)| existing != &route_key && id == selected)
                {
                    return None;
                }
                self.routes.insert(route_key, selected);
                selected
            }
        };
        Some(Namespace {
            policy_view: view,
            route: selected,
            route_generation: 1,
            validation_policy: 0,
            validation_generation: 1,
            policy_generation: generation,
        })
    }
}

/// Route namespace IDs must be independent of which client query first
/// touches a route; snapshots need the same policy identity after restart.
fn stable_route_id(domain: &[u8], parts: &[&[u8]]) -> u64 {
    let mut digest = Sha256::new();
    digest.update(b"tdnsd route namespace v1\0");
    digest.update(domain);
    for part in parts {
        digest.update((part.len() as u64).to_be_bytes());
        digest.update(part);
    }
    u64::from_be_bytes(digest.finalize()[..8].try_into().expect("digest prefix"))
}

fn stable_config_generation(identity: [u8; 32]) -> u64 {
    u64::from_be_bytes(identity[..8].try_into().expect("digest prefix")).max(1)
}

impl ConfiguredResolver {
    async fn selected_peers(&self, route: Option<ForwardRoute<'_>>) -> Option<SelectedPeers> {
        let base = self.base.as_ref()?;
        Some(match route {
            Some(route) => {
                let routes = self.routes.as_ref()?;
                let mut ids = routes.ids.lock().await;
                let mut pick = |target: &tdns_policy::forwarding::ForwardTarget| {
                    if target.validate_dnssec {
                        return None;
                    }
                    let key = TargetKey::selected(target);
                    let peer = routes.peers.get(&key)?;
                    let namespace = ids.namespace(&route, key, routes.policy_generation)?;
                    let forwarder = match peer.protocol {
                        PeerProtocol::Tls => base.for_tls_peer(
                            peer.address,
                            peer.tls_name.as_deref()?,
                            routes.trust.clone()?,
                        ),
                        PeerProtocol::Https => base.for_https_peer(
                            peer.address,
                            peer.tls_name.as_deref()?,
                            peer.doh_uri.as_deref()?,
                            routes.doh_trust.clone()?,
                        ),
                        PeerProtocol::Quic => base.for_quic_peer(
                            peer.address,
                            peer.tls_name.as_deref()?,
                            routes.quic_trust.clone()?,
                        ),
                        _ => base.for_peer(peer.address, peer.protocol),
                    };
                    let forwarder = forwarder.ok()?;
                    let forwarder = match peer.connection_pool {
                        Some(settings) => forwarder.with_connection_pool_settings(settings).ok()?,
                        None => forwarder,
                    };
                    Some((forwarder, namespace))
                };
                let mut targets = route.targets.iter();
                let first = pick(targets.next()?)?;
                let mut rest = Vec::new();
                if !targets.as_slice().is_empty() {
                    rest.reserve(route.targets.len());
                }
                for target in targets {
                    rest.push(pick(target)?);
                }
                SelectedPeers { first, rest }
            }
            None if self.default_enabled => SelectedPeers {
                first: (
                    base.clone(),
                    Namespace {
                        policy_view: 0,
                        route: 0,
                        route_generation: 1,
                        validation_policy: 0,
                        validation_generation: 1,
                        policy_generation: 1,
                    },
                ),
                rest: Vec::new(),
            },
            None => return None,
        })
    }

    async fn resolve_selected(
        &self,
        request: &Datagram,
        ingress: Ingress,
        route: Option<ForwardRoute<'_>>,
    ) -> Result<Datagram, ResolveError> {
        let selected = self
            .selected_peers(route)
            .await
            .ok_or(ResolveError::InvalidPeer)?;
        let SelectedPeers {
            first: (forwarder, namespace),
            mut rest,
        } = selected;
        let deadline = if request.eligible_unsigned_a_cache_query() {
            shared_wait_deadline(ingress.deadline, Instant::now())
        } else {
            ingress.deadline
        };
        if rest.is_empty() {
            forwarder
                .resolve(request, ingress.peer.ip(), namespace, deadline)
                .await
        } else {
            rest.insert(0, (forwarder, namespace));
            resolve_first_success(rest, request, ingress.peer.ip(), deadline).await
        }
    }
}

impl Resolve for ConfiguredResolver {
    async fn resolve(
        &self,
        request: &Datagram,
        ingress: Ingress,
        route: Option<ForwardRoute<'_>>,
    ) -> Option<Datagram> {
        self.resolve_selected(request, ingress, route).await.ok()
    }

    async fn resolve_outcome(
        &self,
        request: &Datagram,
        ingress: Ingress,
        route: Option<ForwardRoute<'_>>,
    ) -> ResolveOutcome {
        match self.resolve_selected(request, ingress, route).await {
            Ok(answer) => ResolveOutcome::Answer(answer),
            Err(ResolveError::Busy) => ResolveOutcome::Drop,
            Err(ResolveError::ClientWaitTimedOut) => ResolveOutcome::ClientWaitTimedOut,
            Err(ResolveError::Io(error)) if is_tls_certificate_error(&error) => {
                ResolveOutcome::Answer(request.reply_with_ede(
                    ResponseCode::ServFail,
                    true,
                    CLIENT_UDP_PAYLOAD,
                    23,
                    "Upstream TLS certificate rejected",
                ))
            }
            Err(ResolveError::Io(error)) if is_doh_body_error(&error) => {
                let Some((name, class, kind)) = request.single_question() else {
                    return ResolveOutcome::Failure;
                };
                let question = format!("{} {kind} {class}", name.to_ascii());
                let mut reply = request.reply(ResponseCode::ServFail, true, CLIENT_UDP_PAYLOAD);
                for data in doh_body_failure_ede(&question) {
                    if reply.append_response_ede(&data).is_err() {
                        return ResolveOutcome::Failure;
                    }
                }
                ResolveOutcome::Answer(reply)
            }
            Err(_) => ResolveOutcome::Failure,
        }
    }
}

pub(crate) struct DispatchLimits {
    pub(crate) ingress: IngressLimits,
    pub(crate) clients: tdns_transport::ClientAdmission,
    pub(crate) proxy_waiters: Option<NonZeroUsize>,
}

pub(crate) struct ResolverConfig {
    pub(crate) report_resources: bool,
    pub(crate) health: bool,
    pub(crate) adaptive_health: Option<tdns_resolver::HealthSettings>,
    pub(crate) sieve: bool,
    pub(crate) question_backoff: bool,
    pub(crate) doh_reuse: bool,
    pub(crate) doq_reuse: bool,
    pub(crate) edns_padding: bool,
    pub(crate) forwarding: Option<Prepared>,
    pub(crate) forwarding_path: Option<PathBuf>,
    pub(crate) forwarding_ca: Option<PathBuf>,
    pub(crate) require_hybrid: bool,
    pub(crate) upstream_udp: Option<SocketAddr>,
    pub(crate) stale_window: Option<u64>,
    pub(crate) outbound_sources: OutboundSources,
    pub(crate) ecs_max_v4: u8,
    pub(crate) ecs_max_v6: u8,
    pub(crate) active: NonZeroUsize,
    pub(crate) waiters: NonZeroUsize,
    pub(crate) cache_entries: NonZeroUsize,
    pub(crate) persistent_cache: Option<PathBuf>,
}

type Admission = Box<dyn Fn(Ingress) -> bool + Send + Sync>;
type RequestDispatcher = Dispatcher<Unconfigured, ConfiguredResolver, Admission>;

#[derive(Clone)]
struct ResolverTuning {
    health: bool,
    adaptive_health: Option<tdns_resolver::HealthSettings>,
    sieve: bool,
    question_backoff: bool,
    doh_reuse: bool,
    doq_reuse: bool,
    edns_padding: bool,
    stale_window: Option<u64>,
    outbound_sources: OutboundSources,
    ecs_max_v4: u8,
    ecs_max_v6: u8,
    active: NonZeroUsize,
    waiters: NonZeroUsize,
    cache_entries: NonZeroUsize,
    persistent_cache: Option<(PathBuf, [u8; 32])>,
}

#[derive(Clone, Copy)]
struct CachePolicyInputs {
    default_peer: Option<SocketAddr>,
    forwarding_identity: Option<[u8; 32]>,
    stale_window: Option<u64>,
    outbound_sources: OutboundSources,
    ecs_max_v4: u8,
    ecs_max_v6: u8,
    cache_entries: NonZeroUsize,
    edns_padding: bool,
    require_hybrid: bool,
}

#[derive(Clone)]
struct DispatchBuild {
    clients: Arc<Vec<IpNet>>,
    allow_loopback_default: bool,
    default_enabled: bool,
    proxy_waiters: Option<NonZeroUsize>,
    core: Option<Arc<CoreFeedPolicy>>,
    advanced: Option<Arc<AdvancedPolicy>>,
    tuning: ResolverTuning,
}

fn base_forwarder(peer: Peer, tuning: &ResolverTuning) -> io::Result<PeerForwarder> {
    let protocol = if matches!(
        peer.protocol,
        PeerProtocol::Tls | PeerProtocol::Https | PeerProtocol::Quic
    ) {
        PeerProtocol::Udp
    } else {
        peer.protocol
    };
    let forwarder = PeerForwarder::with_protocol_and_eviction(
        peer.address,
        protocol,
        tuning.outbound_sources,
        ForwarderLimits {
            cache: CacheLimits {
                entries: tuning.cache_entries,
                bytes: NonZeroUsize::new(16 * 1024 * 1024)
                    .ok_or_else(|| io::Error::other("invalid resolver cache byte limit"))?,
            },
            active: tuning.active,
            waiters: tuning.waiters,
            udp_payload: CLIENT_UDP_PAYLOAD,
            max_ecs_v4: tuning.ecs_max_v4,
            max_ecs_v6: tuning.ecs_max_v6,
        },
        tuning.sieve,
    )
    .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?
    .with_endpoint_health(tuning.health)
    .with_question_backoff(tuning.question_backoff)
    .with_doh_reuse(tuning.doh_reuse)
    .with_doq_reuse(tuning.doq_reuse)
    .with_edns_padding(tuning.edns_padding);
    let forwarder = match &tuning.persistent_cache {
        Some((path, identity)) => {
            let (forwarder, status) = forwarder.with_persistent_cache(path, *identity)?;
            match status {
                tdns_resolver::PersistentCacheRestore::Missing => {}
                tdns_resolver::PersistentCacheRestore::Restored(entries) if entries > 0 => {
                    eprintln!("tdnsd: restored {entries} forwarder cache scopes");
                }
                tdns_resolver::PersistentCacheRestore::Restored(_) => {}
                tdns_resolver::PersistentCacheRestore::PolicyMismatch => {
                    eprintln!("tdnsd: forwarder cache snapshot policy changed; starting empty");
                }
                tdns_resolver::PersistentCacheRestore::Rejected(reason) => {
                    eprintln!(
                        "tdnsd: forwarder cache snapshot rejected ({reason}); starting empty"
                    );
                }
            }
            forwarder
        }
        None => forwarder,
    };
    let forwarder = match tuning.adaptive_health {
        Some(settings) => forwarder
            .with_adaptive_endpoint_health(settings)
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?,
        None => forwarder,
    };
    match tuning.stale_window {
        Some(window) => forwarder
            .with_stale_policy(StalePolicy {
                window: Duration::from_secs(window),
                wait: Duration::from_millis(600),
                reply_ttl: 30,
                retry_delay: Duration::from_secs(10),
            })
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error)),
        None => Ok(forwarder),
    }
}

fn cache_policy_identity(inputs: CachePolicyInputs) -> [u8; 32] {
    let mut digest = Sha256::new();
    digest.update(b"tdnsd explicit-peer cache policy v1\0");
    match inputs.default_peer {
        Some(peer) => {
            digest.update([1]);
            digest.update(peer.to_string().as_bytes());
        }
        None => digest.update([0]),
    }
    match inputs.forwarding_identity {
        Some(identity) => {
            digest.update([1]);
            digest.update(identity);
        }
        None => digest.update([0]),
    }
    match inputs.stale_window {
        Some(window) => {
            digest.update([1]);
            digest.update(window.to_be_bytes());
        }
        None => digest.update([0]),
    }
    digest.update(format!("{:?}", inputs.outbound_sources).as_bytes());
    digest.update([
        inputs.ecs_max_v4,
        inputs.ecs_max_v6,
        u8::from(inputs.edns_padding),
        u8::from(inputs.require_hybrid),
    ]);
    digest.update((inputs.cache_entries.get() as u64).to_be_bytes());
    digest.update((16_u64 * 1024 * 1024).to_be_bytes());
    digest.finalize().into()
}

async fn persist_cache_periodically(
    forwarder: PeerForwarder,
    stop: watch::Receiver<bool>,
) -> io::Result<()> {
    loop {
        tokio::select! {
            biased;
            _ = wait_for_shutdown(stop.clone()) => {
                if let Err(error) = forwarder.persist_cache().await {
                    eprintln!("tdnsd: final forwarder cache snapshot failed: {error}");
                }
                return Ok(());
            }
            _ = sleep(Duration::from_secs(1)) => {
                if let Err(error) = forwarder.persist_cache().await {
                    eprintln!("tdnsd: forwarder cache snapshot failed: {error}");
                }
            }
        }
    }
}

async fn persist_native_cache_periodically(
    service: tdns_resolver::Service,
    stop: watch::Receiver<bool>,
) -> io::Result<()> {
    loop {
        tokio::select! {
            biased;
            _ = wait_for_shutdown(stop.clone()) => {
                if let Err(error) = service.persist_cache().await {
                    eprintln!("tdnsd: final native resolver cache snapshot failed: {error}");
                }
                return Ok(());
            }
            _ = sleep(Duration::from_secs(1)) => {
                if let Err(error) = service.persist_cache().await {
                    eprintln!("tdnsd: native resolver cache snapshot failed: {error}");
                }
            }
        }
    }
}

fn build_dispatcher(
    build: &DispatchBuild,
    base: Option<PeerForwarder>,
    prepared: Option<Prepared>,
) -> io::Result<(RequestDispatcher, Option<PeerForwarder>)> {
    let base = match base {
        Some(base) => Some(base),
        None => prepared
            .as_ref()
            .and_then(|prepared| prepared.first.clone())
            .map(|peer| base_forwarder(peer, &build.tuning))
            .transpose()?,
    };
    let (forwarding, routes) = match prepared {
        Some(prepared) => {
            let policy_generation = stable_config_generation(prepared.identity);
            (
                Some(prepared.policy),
                Some(RoutePeers {
                    peers: prepared.peers,
                    trust: prepared.trust,
                    doh_trust: prepared.doh_trust,
                    quic_trust: prepared.quic_trust,
                    policy_generation,
                    ids: Mutex::new(RouteIds::default()),
                }),
            )
        }
        None => (None, None),
    };
    let has_resolver = base.is_some();
    let default_loopback = has_resolver && build.allow_loopback_default;
    let admission: Admission = Box::new({
        let clients = Arc::clone(&build.clients);
        move |ingress: Ingress| {
            client_admitted(&clients, ingress.peer.ip())
                || (default_loopback && ingress.peer.ip().is_loopback())
        }
    });
    let dispatcher = Dispatcher::new(
        Unconfigured,
        ConfiguredResolver {
            base: base.clone(),
            default_enabled: build.default_enabled,
            routes,
        },
        admission,
        CLIENT_UDP_PAYLOAD,
    )?
    .with_proxy_waiters(build.proxy_waiters);
    let dispatcher = if has_resolver {
        dispatcher
    } else {
        dispatcher.without_resolver()
    };
    let dispatcher = match &build.core {
        Some(blocking) => dispatcher.with_core_feed_policy(Arc::clone(blocking)),
        None => dispatcher,
    };
    let dispatcher = match forwarding {
        Some(forwarding) => dispatcher.with_forwarding_policy(forwarding),
        None => dispatcher,
    };
    let dispatcher = match &build.advanced {
        Some(blocking) => dispatcher.with_advanced_policy(Arc::clone(blocking)),
        None => dispatcher,
    };
    Ok((dispatcher, base))
}

/// State owned by the single reload task. Readers keep their original
/// dispatcher until the request finishes, even when a new one is published.
struct ForwardingReload {
    path: PathBuf,
    ca: Option<PathBuf>,
    require_hybrid: bool,
    default_peer: Option<SocketAddr>,
    build: DispatchBuild,
    published: watch::Sender<Arc<RequestDispatcher>>,
    base: Option<PeerForwarder>,
    generation: u64,
    identity: Option<[u8; 32]>,
    resources: Option<Arc<StdMutex<Option<tdns_resolver::ForwarderResourceMonitor>>>>,
}

impl ForwardingReload {
    async fn run(mut self, mut reload: Signal, stop: watch::Receiver<bool>) -> io::Result<()> {
        loop {
            tokio::select! {
                biased;
                _ = wait_for_shutdown(stop.clone()) => return Ok(()),
                event = reload.recv() => {
                    if event.is_none() {
                        return Err(io::Error::other("lost forwarding reload signal"));
                    }
                }
            }

            let candidate_path = self.path.clone();
            let candidate_ca = self.ca.clone();
            let require_hybrid = self.require_hybrid;
            let generation = self.generation;
            let prepared = tokio::task::spawn_blocking(move || {
                Prepared::load(&candidate_path, candidate_ca.as_deref(), require_hybrid)
            })
            .await
            .map_err(io::Error::other)?;
            if *stop.borrow() {
                return Ok(());
            }
            let prepared = match prepared {
                Ok(prepared) => prepared,
                Err(error) => {
                    eprintln!(
                        "tdnsd: forwarding reload failed: {error} (serving generation {generation})"
                    );
                    continue;
                }
            };
            if self.identity == Some(prepared.identity) {
                eprintln!("tdnsd: forwarding unchanged generation={generation}");
                continue;
            }
            let Some(next_generation) = generation.checked_add(1) else {
                eprintln!(
                    "tdnsd: forwarding reload failed: generation counter exhausted (serving generation {generation})"
                );
                continue;
            };
            let next_identity = prepared.identity;
            let had_base = self.base.is_some();
            let mut candidate_build = self.build.clone();
            let next_cache_policy =
                candidate_build
                    .tuning
                    .persistent_cache
                    .as_ref()
                    .map(|(path, _)| {
                        (
                            path.clone(),
                            cache_policy_identity(CachePolicyInputs {
                                default_peer: self.default_peer,
                                forwarding_identity: Some(next_identity),
                                stale_window: candidate_build.tuning.stale_window,
                                outbound_sources: candidate_build.tuning.outbound_sources,
                                ecs_max_v4: candidate_build.tuning.ecs_max_v4,
                                ecs_max_v6: candidate_build.tuning.ecs_max_v6,
                                cache_entries: candidate_build.tuning.cache_entries,
                                edns_padding: candidate_build.tuning.edns_padding,
                                require_hybrid: self.require_hybrid,
                            }),
                        )
                    });
            candidate_build.tuning.persistent_cache = next_cache_policy;
            match build_dispatcher(&candidate_build, self.base.clone(), Some(prepared)) {
                Ok((candidate, candidate_base)) => {
                    if *stop.borrow() {
                        return Ok(());
                    }
                    if let (Some((_, policy)), Some(base)) =
                        (&candidate_build.tuning.persistent_cache, &candidate_base)
                        && let Err(error) = base.update_persistent_cache_policy(*policy)
                    {
                        eprintln!(
                            "tdnsd: forwarding reload failed to bind cache policy: {error} (serving generation {generation})"
                        );
                        continue;
                    }
                    self.published.send_replace(Arc::new(candidate));
                    if !had_base
                        && let (Some(slot), Some(base)) = (&self.resources, &candidate_base)
                        && let Ok(mut monitor) = slot.lock()
                    {
                        *monitor = Some(base.resource_monitor());
                    }
                    self.base = candidate_base;
                    self.build = candidate_build;
                    self.generation = next_generation;
                    self.identity = Some(next_identity);
                    eprintln!("tdnsd: forwarding published generation={next_generation}");
                }
                Err(error) => eprintln!(
                    "tdnsd: forwarding reload failed: {error} (serving generation {generation})"
                ),
            }
        }
    }
}

fn client_admitted(clients: &[IpNet], peer: IpAddr) -> bool {
    let ip = peer.to_canonical();
    clients.iter().any(|network| network.contains(&ip))
}

/// Build the same filtering path as a policy-only listener, with no authority,
/// resolver, forwarding route, socket or background service.
pub(crate) fn check_policy(
    policy: ActivePolicy,
    query: &Datagram,
    ingress: Ingress,
    listener_name: Option<&tdns_transport::ListenerName>,
    targets: &[String],
) -> io::Result<tdns_engine::blocking::Explanation> {
    let mut dispatcher = Dispatcher::new(
        Unconfigured,
        None::<ConfiguredResolver>,
        move |request: Ingress| client_admitted(&policy.clients, request.peer.ip()),
        CLIENT_UDP_PAYLOAD,
    )?
    .without_resolver();
    if let Some(core) = policy.core {
        dispatcher = dispatcher.with_core_feed_policy(core);
    }
    if let Some(advanced) = policy.advanced {
        dispatcher = dispatcher.with_advanced_policy(advanced);
    }
    dispatcher.explain_policy(query, ingress, listener_name, targets)
}

pub(crate) fn start(
    listeners: Vec<Listener>,
    services: &mut JoinSet<io::Result<()>>,
    stop: watch::Receiver<bool>,
    policy: Option<ActivePolicy>,
    limits: DispatchLimits,
    resolver_config: ResolverConfig,
) -> io::Result<Option<Arc<StdMutex<Option<tdns_resolver::ForwarderResourceMonitor>>>>> {
    let ResolverConfig {
        report_resources,
        health,
        adaptive_health,
        sieve,
        question_backoff,
        doh_reuse,
        doq_reuse,
        edns_padding,
        forwarding,
        forwarding_path,
        forwarding_ca,
        require_hybrid,
        upstream_udp,
        stale_window,
        outbound_sources,
        ecs_max_v4,
        ecs_max_v6,
        active,
        waiters,
        cache_entries,
        persistent_cache,
    } = resolver_config;
    let active_peer = upstream_udp.is_some()
        || forwarding
            .as_ref()
            .is_some_and(|prepared| prepared.first.is_some());
    if stale_window.is_some() && !active_peer {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "serve-stale requires an active resolver peer",
        ));
    }
    if outbound_sources != OutboundSources::default() && !active_peer {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "outbound source selection requires an active resolver peer",
        ));
    }

    let persistence_enabled = persistent_cache.is_some();
    let cache_persistence = persistent_cache.map(|path| {
        let identity = cache_policy_identity(CachePolicyInputs {
            default_peer: upstream_udp,
            forwarding_identity: forwarding.as_ref().map(|prepared| prepared.identity),
            stale_window,
            outbound_sources,
            ecs_max_v4,
            ecs_max_v6,
            cache_entries,
            edns_padding,
            require_hybrid,
        });
        (path, identity)
    });
    let tuning = ResolverTuning {
        health,
        adaptive_health,
        sieve,
        question_backoff,
        doh_reuse,
        doq_reuse,
        edns_padding,
        stale_window,
        outbound_sources,
        ecs_max_v4,
        ecs_max_v6,
        active,
        waiters,
        cache_entries,
        persistent_cache: cache_persistence,
    };
    let allow_loopback_default = policy.is_none();
    let (clients, core, advanced) = match policy {
        Some(policy) => (
            Arc::new(policy.clients),
            policy.core.map(Arc::new),
            policy.advanced.map(Arc::new),
        ),
        None => (Arc::new(Vec::new()), None, None),
    };
    let build = DispatchBuild {
        clients,
        allow_loopback_default,
        default_enabled: upstream_udp.is_some(),
        proxy_waiters: limits.proxy_waiters,
        core,
        advanced,
        tuning,
    };
    let initial_base = upstream_udp
        .map(|address| Peer {
            address,
            protocol: PeerProtocol::Udp,
            tls_name: None,
            doh_uri: None,
            connection_pool: None,
        })
        .map(|peer| base_forwarder(peer, &build.tuning))
        .transpose()?;
    let initial_identity = forwarding.as_ref().map(|prepared| prepared.identity);
    let generation = 1;
    if persistence_enabled && !active_peer {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "cache persistence requires an active resolver peer",
        ));
    }
    let (dispatcher, base) = build_dispatcher(&build, initial_base, forwarding)?;
    if build.tuning.persistent_cache.is_some()
        && let Some(base) = base.as_ref()
    {
        services.spawn(persist_cache_periodically(base.clone(), stop.clone()));
    }
    let resources = report_resources.then(|| {
        Arc::new(StdMutex::new(
            base.as_ref().map(PeerForwarder::resource_monitor),
        ))
    });
    let (published, active) = watch::channel(Arc::new(dispatcher));
    let handler = move |request| {
        let dispatcher = active.borrow().clone();
        async move { dispatcher.dispatch(request).await }
    };
    if let Some(path) = forwarding_path {
        let reload = signal(SignalKind::hangup())?;
        let state = ForwardingReload {
            path,
            ca: forwarding_ca,
            require_hybrid,
            default_peer: upstream_udp,
            build,
            published,
            base,
            generation,
            identity: initial_identity,
            resources: resources.clone(),
        };
        services.spawn(state.run(reload, stop.clone()));
    }
    for listener in listeners {
        listener.spawn(
            services,
            handler.clone(),
            stop.clone(),
            limits.ingress,
            limits.clients.clone(),
        );
    }
    Ok(resources)
}

pub(crate) fn start_native(
    listeners: Vec<Listener>,
    services: &mut JoinSet<io::Result<()>>,
    stop: watch::Receiver<bool>,
    policy: Option<ActivePolicy>,
    limits: DispatchLimits,
    resolver: Option<tdns_resolver::Setup>,
    authority: crate::authority::Authority,
) -> io::Result<()> {
    let (blocking_clients, core, advanced) = match policy {
        Some(policy) => (Some(policy.clients), policy.core, policy.advanced),
        None => (None, None, None),
    };
    let (clients, forwarding, service) = match resolver {
        Some(setup) => (Some(setup.clients), Some(setup.policy), Some(setup.service)),
        None => (None, None, None),
    };
    if let Some(persisting) = service
        .as_ref()
        .filter(|service| service.has_persistent_cache())
        .cloned()
    {
        services.spawn(persist_native_cache_periodically(persisting, stop.clone()));
    }
    let dispatcher = Dispatcher::new(
        authority,
        service,
        move |ingress: Ingress| {
            let admitted = |networks: &Vec<IpNet>| client_admitted(networks, ingress.peer.ip());
            match &clients {
                Some(allowed) => {
                    admitted(allowed) && blocking_clients.as_ref().is_none_or(admitted)
                }
                None => blocking_clients.as_ref().is_some_and(admitted),
            }
        },
        CLIENT_UDP_PAYLOAD,
    )?
    .with_proxy_waiters(limits.proxy_waiters);
    let dispatcher = match forwarding {
        Some(policy) => dispatcher.with_forwarding_policy(policy),
        None => dispatcher.without_resolver(),
    };
    let dispatcher = match core {
        Some(blocking) => dispatcher.with_core_feed_policy(blocking),
        None => dispatcher,
    };
    let dispatcher = Arc::new(match advanced {
        Some(blocking) => dispatcher.with_advanced_policy(blocking),
        None => dispatcher,
    });
    let handler = move |request| {
        let dispatcher = Arc::clone(&dispatcher);
        async move { dispatcher.dispatch(request).await }
    };
    for listener in listeners {
        listener.spawn(
            services,
            handler.clone(),
            stop.clone(),
            limits.ingress,
            limits.clients.clone(),
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    use hickory_proto::op::{Edns, Message, MessageType, OpCode, Query};
    use hickory_proto::rr::rdata::A;
    use hickory_proto::rr::rdata::opt::{ClientSubnet, EdnsOption};
    use hickory_proto::rr::{Name, RData, Record, RecordType};
    use tdns_policy::forwarding::{ForwardTarget, ForwardTransport};
    use tdns_transport::Transport;
    use tokio::time::timeout;

    #[test]
    fn persistent_route_namespace_is_independent_of_first_query_order() {
        let target = || ForwardTarget {
            transport: ForwardTransport::Udp,
            endpoint: "peer-a".to_owned(),
            validate_dnssec: false,
        };
        let one = ForwardRoute {
            network: "192.0.2.0/24".parse().unwrap(),
            group: "one",
            rule: Arc::from("one.example."),
            targets: Arc::from([target()]),
        };
        let two = ForwardRoute {
            network: "198.51.100.0/24".parse().unwrap(),
            group: "two",
            rule: Arc::from("two.example."),
            targets: Arc::from([target()]),
        };
        let key = TargetKey::selected(&target());

        let mut forward = RouteIds::default();
        let one_first = forward.namespace(&one, key.clone(), 41).unwrap();
        let two_second = forward.namespace(&two, key.clone(), 41).unwrap();

        let mut reverse = RouteIds::default();
        let two_first = reverse.namespace(&two, key.clone(), 41).unwrap();
        let one_second = reverse.namespace(&one, key, 41).unwrap();
        assert_eq!(one_first, one_second);
        assert_eq!(two_first, two_second);
    }

    #[cfg(feature = "dnscrypt")]
    #[test]
    fn s05_dc_002_dnscrypt_only_listener_is_valid_with_udp_upstream() {
        let mut config = Config {
            upstream_udp: Some("127.0.0.1:5353".parse().unwrap()),
            ..Config::default()
        };
        assert_eq!(
            config.validate(),
            Err("UDP upstream requires a DNS listener")
        );
        let mut key = [0x66; 32];
        key[0] = 0x58; // Ed25519 base point, valid public fixture key.
        config.crypt = Some("127.0.0.1:5443".parse().unwrap());
        config.stamp = Some(
            tdns_dnscrypt::Stamp::new(
                "127.0.0.1:5443".parse().unwrap(),
                key,
                "2.dnscrypt-cert.example",
            )
            .unwrap(),
        );
        config.bundle = Some(PathBuf::from("unused-fixture-bundle"));
        assert!(config.validate().is_ok());
    }

    fn query(id: u16, name: &str) -> Datagram {
        let mut message = Message::new(id, MessageType::Query, OpCode::Query);
        message.metadata.recursion_desired = true;
        message.add_query(Query::query(Name::from_ascii(name).unwrap(), RecordType::A));
        Datagram::decode(&message.to_vec().unwrap()).unwrap()
    }

    fn ingress(deadline: Duration) -> Ingress {
        Ingress {
            proxy_peer: None,
            listener: "127.0.0.1:53".parse().unwrap(),
            peer: "127.0.0.1:53001".parse().unwrap(),
            transport: Transport::Udp,
            deadline: Instant::now() + deadline,
        }
    }

    #[test]
    fn s05_sharing_001_shared_wait_reserves_reply_time_before_ingress_deadline() {
        let now = Instant::now();
        let full = now + Duration::from_secs(10);
        assert_eq!(
            full - shared_wait_deadline(full, now),
            Duration::from_millis(250)
        );

        let short = now + Duration::from_millis(100);
        assert_eq!(
            short - shared_wait_deadline(short, now),
            Duration::from_millis(25)
        );

        let elapsed = now - Duration::from_millis(1);
        assert_eq!(shared_wait_deadline(elapsed, now), elapsed);
    }

    fn selected_udp_resolver(peer: SocketAddr) -> (Arc<ConfiguredResolver>, PeerForwarder) {
        selected_udp_resolver_with_max(peer, 24)
    }

    fn selected_udp_resolver_with_max(
        peer: SocketAddr,
        max_ecs_v4: u8,
    ) -> (Arc<ConfiguredResolver>, PeerForwarder) {
        let base = PeerForwarder::new(
            peer,
            OutboundSources::default(),
            ForwarderLimits {
                cache: CacheLimits {
                    entries: NonZeroUsize::new(8).unwrap(),
                    bytes: NonZeroUsize::new(4096).unwrap(),
                },
                active: NonZeroUsize::new(2).unwrap(),
                waiters: NonZeroUsize::new(2).unwrap(),
                udp_payload: 1232,
                max_ecs_v4,
                max_ecs_v6: 56,
            },
        )
        .unwrap();
        let target = ForwardTarget {
            transport: ForwardTransport::Udp,
            endpoint: "shared-peer".to_owned(),
            validate_dnssec: false,
        };
        let resolver = Arc::new(ConfiguredResolver {
            base: Some(base.clone()),
            default_enabled: false,
            routes: Some(RoutePeers {
                peers: HashMap::from([(
                    TargetKey::selected(&target),
                    Peer {
                        address: peer,
                        protocol: PeerProtocol::Udp,
                        tls_name: None,
                        doh_uri: None,
                        connection_pool: None,
                    },
                )]),
                trust: None,
                doh_trust: None,
                quic_trust: None,
                policy_generation: 1,
                ids: Mutex::new(RouteIds::default()),
            }),
        });
        (resolver, base)
    }

    #[tokio::test]
    async fn s05_ecs_001_daemon_route_keeps_source_zero_and_global_entries() {
        let inputs: serde_json::Value = serde_json::from_str(include_str!(
            "../../../evidence/s05/resolver-ecs-chronological-inputs.json"
        ))
        .unwrap();
        let original: serde_json::Value = serde_json::from_str(include_str!(
            "../../../evidence/s05/resolver-ecs-chronological-reference.json"
        ))
        .unwrap();
        let trial = &original["trials"][0];
        assert_eq!(trial["peer_requests"], serde_json::json!([1, 1, 0, 0]));
        assert_eq!(
            trial["client_addresses"],
            serde_json::json!(["192.0.2.10", "192.0.2.20", "192.0.2.10", "192.0.2.20"])
        );
        for (index, state) in trial["retained_cache"]
            .as_array()
            .unwrap()
            .iter()
            .enumerate()
        {
            assert_eq!(
                state.as_array().unwrap().len(),
                if index == 0 { 1 } else { 2 }
            );
        }

        let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let (resolver, base) = selected_udp_resolver_with_max(peer.local_addr().unwrap(), 32);
        let route = || ForwardRoute {
            network: "127.0.0.31/32".parse().unwrap(),
            group: "one",
            rule: Arc::from(inputs["name"].as_str().unwrap()),
            targets: Arc::from([ForwardTarget {
                transport: ForwardTransport::Udp,
                endpoint: "shared-peer".to_owned(),
                validate_dnssec: false,
            }]),
        };
        let queries = trial["client_queries"].as_array().unwrap();
        let steps = inputs["steps"].as_array().unwrap();
        let mut buffer = [0; 4096];
        for (index, query_hex) in queries.iter().enumerate() {
            let query_hex = query_hex.as_str().unwrap();
            let bytes = (0..query_hex.len())
                .step_by(2)
                .map(|offset| u8::from_str_radix(&query_hex[offset..offset + 2], 16).unwrap())
                .collect::<Vec<_>>();
            let query = Datagram::decode(&bytes).unwrap();
            let step = &steps[index];
            let reply = if index < 2 {
                let resolver_for_query = Arc::clone(&resolver);
                let selected_route = route();
                let task = tokio::spawn(async move {
                    resolver_for_query
                        .resolve_selected(
                            &query,
                            ingress(Duration::from_secs(2)),
                            Some(selected_route),
                        )
                        .await
                });
                let (size, source) = timeout(Duration::from_secs(1), peer.recv_from(&mut buffer))
                    .await
                    .unwrap()
                    .unwrap();
                let upstream = Message::from_vec(&buffer[..size]).unwrap();
                let upstream_ecs = Datagram::decode(&buffer[..size])
                    .unwrap()
                    .request_ecs()
                    .unwrap()
                    .unwrap();
                assert_eq!(
                    (
                        upstream_ecs.address,
                        upstream_ecs.source_prefix,
                        upstream_ecs.scope_prefix
                    ),
                    (
                        step["client_ecs"]["address"]
                            .as_str()
                            .unwrap()
                            .parse()
                            .unwrap(),
                        step["client_ecs"]["source"].as_u64().unwrap() as u8,
                        0
                    )
                );
                let response = &step["peer_reply"];
                let mut answer = Message::new(
                    upstream.metadata.id,
                    MessageType::Response,
                    upstream.metadata.op_code,
                );
                answer.queries.clone_from(&upstream.queries);
                answer.metadata.recursion_available = true;
                answer.add_answer(Record::from_rdata(
                    upstream.queries[0].name.clone(),
                    inputs["ttl"].as_u64().unwrap() as u32,
                    RData::A(A(response["answer"].as_str().unwrap().parse().unwrap())),
                ));
                let ecs = &response["ecs"];
                let mut edns = Edns::new();
                edns.options_mut()
                    .insert(EdnsOption::Subnet(ClientSubnet::new(
                        ecs["address"].as_str().unwrap().parse().unwrap(),
                        ecs["source"].as_u64().unwrap() as u8,
                        ecs["scope"].as_u64().unwrap() as u8,
                    )));
                answer.set_edns(edns);
                peer.send_to(&answer.to_vec().unwrap(), source)
                    .await
                    .unwrap();
                task.await.unwrap().unwrap()
            } else {
                resolver
                    .resolve_selected(&query, ingress(Duration::from_secs(2)), Some(route()))
                    .await
                    .unwrap()
            };
            let response = Message::from_vec(&reply.encode_public().unwrap()).unwrap();
            let expected = if index == 0 { &steps[0] } else { &steps[1] };
            assert_eq!(
                reply.id(),
                inputs["first_id"].as_u64().unwrap() as u16 + index as u16
            );
            assert_eq!(
                response.answers[0].data,
                RData::A(A(expected["peer_reply"]["answer"]
                    .as_str()
                    .unwrap()
                    .parse()
                    .unwrap()))
            );
            assert!((1..=120).contains(&response.answers[0].ttl));
            let public_ecs = reply.ecs_option().unwrap().unwrap();
            assert_eq!(
                (public_ecs.source_prefix, public_ecs.scope_prefix),
                (
                    step["client_ecs"]["source"].as_u64().unwrap() as u8,
                    expected["peer_reply"]["ecs"]["scope"].as_u64().unwrap() as u8
                )
            );
            assert_eq!(base.cache_entries().await, if index == 0 { 1 } else { 2 });
            if index >= 2 {
                assert!(
                    timeout(Duration::from_millis(50), peer.recv_from(&mut buffer))
                        .await
                        .is_err()
                );
            }
        }
    }

    #[tokio::test]
    async fn s05_ecs_001_daemon_route_keeps_both_live_overlapping_scopes() {
        let inputs: serde_json::Value = serde_json::from_str(include_str!(
            "../../../evidence/s05/resolver-ecs-overlap-live-inputs.json"
        ))
        .unwrap();
        let original: serde_json::Value = serde_json::from_str(include_str!(
            "../../../evidence/s05/resolver-ecs-overlap-live-reference.json"
        ))
        .unwrap();
        let rows = original["trial"]["rows"].as_array().unwrap();
        assert_eq!(rows.len(), 3);
        assert_eq!(
            original["comparison"]["peer_requests"],
            serde_json::json!([1, 1, 0])
        );
        assert_eq!(
            original["comparison"]["retained"].as_array().unwrap().len(),
            2
        );
        assert_eq!(
            original["comparison"]["responses"][2]["answer"],
            "192.0.2.16"
        );
        assert_eq!(original["comparison"]["responses"][2]["scope"], 16);

        let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let (resolver, base) = selected_udp_resolver(peer.local_addr().unwrap());
        let target = || ForwardTarget {
            transport: ForwardTransport::Udp,
            endpoint: "shared-peer".to_owned(),
            validate_dnssec: false,
        };
        let route = || ForwardRoute {
            network: "127.0.0.31/32".parse().unwrap(),
            group: "one",
            rule: Arc::from(inputs["name"].as_str().unwrap()),
            targets: Arc::from([target()]),
        };
        let decode_query = |row: &serde_json::Value| {
            let hex = row["query_hex"].as_str().unwrap();
            let bytes = (0..hex.len())
                .step_by(2)
                .map(|index| u8::from_str_radix(&hex[index..index + 2], 16).unwrap())
                .collect::<Vec<_>>();
            Datagram::decode(&bytes).unwrap()
        };
        let mut buffer = [0; 4096];
        for index in 0..2 {
            let request = decode_query(&rows[index]);
            let resolver_for_query = Arc::clone(&resolver);
            let selected_route = route();
            let task = tokio::spawn(async move {
                resolver_for_query
                    .resolve_selected(
                        &request,
                        ingress(Duration::from_secs(2)),
                        Some(selected_route),
                    )
                    .await
            });
            let (size, source) = timeout(Duration::from_secs(1), peer.recv_from(&mut buffer))
                .await
                .unwrap()
                .unwrap();
            let upstream = Message::from_vec(&buffer[..size]).unwrap();
            let step = &inputs["steps"][index];
            let upstream_ecs = Datagram::decode(&buffer[..size])
                .unwrap()
                .request_ecs()
                .unwrap()
                .unwrap();
            assert_eq!(
                (
                    upstream_ecs.address,
                    upstream_ecs.source_prefix,
                    upstream_ecs.scope_prefix
                ),
                (step["address"].as_str().unwrap().parse().unwrap(), 24, 0)
            );
            let mut answer = Message::new(
                upstream.metadata.id,
                MessageType::Response,
                upstream.metadata.op_code,
            );
            answer.queries.clone_from(&upstream.queries);
            answer.metadata.recursion_available = true;
            answer.add_answer(Record::from_rdata(
                upstream.queries[0].name.clone(),
                120,
                RData::A(A(step["peer_answer"].as_str().unwrap().parse().unwrap())),
            ));
            let mut edns = Edns::new();
            edns.options_mut()
                .insert(EdnsOption::Subnet(ClientSubnet::new(
                    step["address"].as_str().unwrap().parse().unwrap(),
                    24,
                    step["peer_scope"].as_u64().unwrap() as u8,
                )));
            answer.set_edns(edns);
            peer.send_to(&answer.to_vec().unwrap(), source)
                .await
                .unwrap();
            let reply = task.await.unwrap().unwrap();
            let message = Message::from_vec(&reply.encode_public().unwrap()).unwrap();
            assert_eq!(reply.id(), decode_query(&rows[index]).id());
            assert!((1..=120).contains(&message.answers[0].ttl));
            assert_eq!(message.answers[0].data, answer.answers[0].data);
            let public_ecs = reply.ecs_option().unwrap().unwrap();
            assert_eq!(public_ecs.source_prefix, 24);
            assert_eq!(
                public_ecs.scope_prefix,
                step["peer_scope"].as_u64().unwrap() as u8
            );
            assert_eq!(base.cache_entries().await, index + 1);
        }

        let reply = resolver
            .resolve_selected(
                &decode_query(&rows[2]),
                ingress(Duration::from_secs(2)),
                Some(route()),
            )
            .await
            .unwrap();
        let message = Message::from_vec(&reply.encode_public().unwrap()).unwrap();
        assert_eq!(reply.id(), decode_query(&rows[2]).id());
        assert!((1..=120).contains(&message.answers[0].ttl));
        assert_eq!(
            message.answers[0].data,
            RData::A(A("192.0.2.24".parse().unwrap()))
        );
        let public_ecs = reply.ecs_option().unwrap().unwrap();
        assert_eq!(
            (public_ecs.source_prefix, public_ecs.scope_prefix),
            (24, 24)
        );
        assert_eq!(base.cache_entries().await, 2);
        assert!(
            timeout(Duration::from_millis(50), peer.recv_from(&mut buffer))
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn s05_ecs_001_daemon_route_keeps_two_private_view_cache_entries() {
        let inputs: serde_json::Value = serde_json::from_str(include_str!(
            "../../../evidence/s05/resolver-ecs-joint-inputs.json"
        ))
        .unwrap();
        let original: serde_json::Value = serde_json::from_str(include_str!(
            "../../../evidence/s05/resolver-ecs-joint-reference.json"
        ))
        .unwrap();
        let client_ips = ["127.0.0.31", "127.0.0.32"];
        let answers = ["192.0.2.41", "192.0.2.42"];
        assert_eq!(inputs["clients"], serde_json::json!(client_ips));
        assert_eq!(inputs["answers"], serde_json::json!(answers));
        let target = || ForwardTarget {
            transport: ForwardTransport::Udp,
            endpoint: "shared-peer".to_owned(),
            validate_dnssec: false,
        };
        let route = |view: usize| ForwardRoute {
            network: format!("{}/32", client_ips[view]).parse().unwrap(),
            group: ["first", "second"][view],
            rule: Arc::from(inputs["name"].as_str().unwrap()),
            targets: Arc::from([target()]),
        };
        let ingress = |view: usize| Ingress {
            peer: SocketAddr::new(client_ips[view].parse::<IpAddr>().unwrap(), 53001),
            ..ingress(Duration::from_secs(2))
        };
        for (trial_index, trial) in original["trials"].as_array().unwrap().iter().enumerate() {
            assert_eq!(trial["order"], inputs["trials"][trial_index]["order"]);
            let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let (resolver, base) = selected_udp_resolver(peer.local_addr().unwrap());
            let order = trial["order"]
                .as_array()
                .unwrap()
                .iter()
                .map(|view| view.as_u64().unwrap() as usize)
                .collect::<Vec<_>>();
            let query = |view: usize| {
                let hex = trial["cold"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .find(|row| row["view"].as_u64() == Some(view as u64))
                    .unwrap()["query_hex"]
                    .as_str()
                    .unwrap();
                (0..hex.len())
                    .step_by(2)
                    .map(|index| u8::from_str_radix(&hex[index..index + 2], 16).unwrap())
                    .collect::<Vec<_>>()
            };
            let mut buffer = [0; 4096];
            for (position, &view) in order.iter().enumerate() {
                assert_eq!(trial["cold"][position]["view"].as_u64(), Some(view as u64));
                assert_eq!(trial["cold"][position]["address"], answers[view]);
                assert_eq!(trial["cold"][position]["ecs_scope"], 0);
                let resolver_for_query = Arc::clone(&resolver);
                let bytes = query(view);
                let request = Datagram::decode(&bytes).unwrap();
                let selected_route = route(view);
                let selected_ingress = ingress(view);
                let task = tokio::spawn(async move {
                    resolver_for_query
                        .resolve_selected(&request, selected_ingress, Some(selected_route))
                        .await
                });
                let (size, source) = timeout(Duration::from_secs(1), peer.recv_from(&mut buffer))
                    .await
                    .unwrap()
                    .unwrap();
                let upstream = Message::from_vec(&buffer[..size]).unwrap();
                let upstream_ecs = Datagram::decode(&buffer[..size])
                    .unwrap()
                    .request_ecs()
                    .unwrap()
                    .unwrap();
                assert_eq!(
                    (
                        upstream_ecs.address,
                        upstream_ecs.source_prefix,
                        upstream_ecs.scope_prefix
                    ),
                    ("198.51.100.0".parse().unwrap(), 24, 0)
                );
                let mut reply = Message::new(
                    upstream.metadata.id,
                    MessageType::Response,
                    upstream.metadata.op_code,
                );
                reply.queries.clone_from(&upstream.queries);
                reply.metadata.recursion_available = true;
                reply.add_answer(Record::from_rdata(
                    upstream.queries[0].name.clone(),
                    60,
                    RData::A(A(answers[view].parse().unwrap())),
                ));
                peer.send_to(&reply.to_vec().unwrap(), source)
                    .await
                    .unwrap();
                let answer = task.await.unwrap().unwrap();
                let message = Message::from_vec(&answer.encode_public().unwrap()).unwrap();
                assert_eq!(message.answers[0].ttl, 60);
                assert_eq!(
                    message.answers[0].data,
                    RData::A(A(answers[view].parse().unwrap()))
                );
                assert_eq!(answer.ecs_option().unwrap().unwrap().scope_prefix, 0);
                assert_eq!(base.cache_entries().await, position + 1);
            }
            for (position, &view) in order.iter().enumerate() {
                assert_eq!(trial["warm"][position]["view"].as_u64(), Some(view as u64));
                assert_eq!(trial["warm"][position]["address"], answers[view]);
                assert_eq!(trial["warm"][position]["ecs_scope"], 32);
                assert_eq!(
                    trial["warm"][position]["query_hex"],
                    trial["cold"][position]["query_hex"]
                );
                let request = Datagram::decode(&query(view)).unwrap();
                let answer = timeout(
                    Duration::from_millis(200),
                    resolver.resolve_selected(&request, ingress(view), Some(route(view))),
                )
                .await
                .unwrap()
                .unwrap();
                let message = Message::from_vec(&answer.encode_public().unwrap()).unwrap();
                assert!((1..=60).contains(&message.answers[0].ttl));
                assert_eq!(
                    message.answers[0].data,
                    RData::A(A(answers[view].parse().unwrap()))
                );
                assert_eq!(answer.ecs_option().unwrap().unwrap().scope_prefix, 0);
                assert_eq!(base.cache_entries().await, 2);
            }
            assert!(
                timeout(Duration::from_millis(50), peer.recv_from(&mut buffer))
                    .await
                    .is_err()
            );
        }
    }

    #[tokio::test]
    async fn busy_forwarder_maps_to_drop_and_releases_capacity_after_completion() {
        let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let forwarder = PeerForwarder::new(
            peer.local_addr().unwrap(),
            OutboundSources::default(),
            ForwarderLimits {
                cache: CacheLimits {
                    entries: NonZeroUsize::new(8).unwrap(),
                    bytes: NonZeroUsize::new(4096).unwrap(),
                },
                active: NonZeroUsize::new(1).unwrap(),
                waiters: NonZeroUsize::new(1).unwrap(),
                udp_payload: 1232,
                max_ecs_v4: 24,
                max_ecs_v6: 56,
            },
        )
        .unwrap();
        let resolver = Arc::new(ConfiguredResolver {
            base: Some(forwarder),
            default_enabled: true,
            routes: None,
        });
        let first = Arc::clone(&resolver);
        let held = tokio::spawn(async move {
            first
                .resolve_outcome(
                    &query(8401, "held.example."),
                    ingress(Duration::from_secs(2)),
                    None,
                )
                .await
        });
        let mut buffer = [0; 4096];
        let (size, source) = timeout(Duration::from_secs(1), peer.recv_from(&mut buffer))
            .await
            .unwrap()
            .unwrap();
        let request = Message::from_vec(&buffer[..size]).unwrap();
        assert_eq!(request.metadata.id, 8401);
        assert!(matches!(
            resolver
                .resolve_outcome(
                    &query(8402, "overflow.example."),
                    ingress(Duration::from_millis(100)),
                    None,
                )
                .await,
            ResolveOutcome::Drop
        ));
        let dispatcher = Dispatcher::new(
            Unconfigured,
            ConfiguredResolver {
                base: resolver.base.clone(),
                default_enabled: true,
                routes: None,
            },
            |_| true,
            1232,
        )
        .unwrap();
        let overflow = ClientRequest::new(
            ingress(Duration::from_millis(100)),
            query(8404, "overflow-wire.example.")
                .encode_public()
                .unwrap(),
        );
        assert!(dispatcher.dispatch(overflow).await.is_none());
        assert!(
            timeout(Duration::from_millis(50), peer.recv_from(&mut buffer))
                .await
                .is_err()
        );

        let mut response = Message::new(
            request.metadata.id,
            MessageType::Response,
            request.metadata.op_code,
        );
        response.queries.clone_from(&request.queries);
        response.add_answer(Record::from_rdata(
            request.queries[0].name.clone(),
            60,
            RData::A(A("192.0.2.1".parse().unwrap())),
        ));
        peer.send_to(&response.to_vec().unwrap(), source)
            .await
            .unwrap();
        assert!(matches!(held.await.unwrap(), ResolveOutcome::Answer(_)));
        let retry = Arc::clone(&resolver);
        let retry_task = tokio::spawn(async move {
            retry
                .resolve_outcome(
                    &query(8403, "overflow.example."),
                    ingress(Duration::from_secs(2)),
                    None,
                )
                .await
        });
        let (size, source) = timeout(Duration::from_secs(1), peer.recv_from(&mut buffer))
            .await
            .unwrap()
            .unwrap();
        let request = Message::from_vec(&buffer[..size]).unwrap();
        response.metadata.id = request.metadata.id;
        response.queries.clone_from(&request.queries);
        response.answers[0]
            .name
            .clone_from(&request.queries[0].name);
        peer.send_to(&response.to_vec().unwrap(), source)
            .await
            .unwrap();
        assert!(matches!(
            retry_task.await.unwrap(),
            ResolveOutcome::Answer(_)
        ));
    }
}
