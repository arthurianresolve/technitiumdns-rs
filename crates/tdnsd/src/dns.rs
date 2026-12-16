use std::collections::HashMap;
use std::future::Future;
use std::io::{self, Read, Write};
use std::net::{IpAddr, SocketAddr};
use std::num::NonZeroUsize;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use ipnet::IpNet;
use tdns_cache::{CacheLimits, Namespace};
use tdns_engine::{Dispatcher, ForwardRoute, Lookup, Resolve};
use tdns_resolver::{ForwarderLimits, PeerForwarder, PeerProtocol, StalePolicy};
use tdns_transport::{
    ClientRequest, Ingress, IngressLimits, OutboundSources, ProxyRule, ProxyTrust, QuicListener,
    QuicProtocol, TlsIdentity, TlsTrust, bind_dns, serve_doh2, serve_dot, serve_proxy_tcp,
    serve_proxy_udp, serve_tcp, serve_udp,
};
use tdns_wire::datagram::Datagram;
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::{Mutex, watch};
use tokio::task::JoinSet;
use zeroize::Zeroizing;

use crate::blocking::ActivePolicy;
use crate::forwarding::{Peer, Prepared, TargetKey};
use crate::wait_for_shutdown;

#[derive(Default)]
pub(crate) struct Config {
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
            if [
                self.dns,
                self.dot,
                self.doh2,
                self.doh3,
                self.doq,
                self.proxy_udp,
                self.proxy_tcp,
            ]
            .iter()
            .all(Option::is_none)
            {
                return Err("UDP upstream requires a DNS listener");
            }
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

    pub(crate) async fn bind(self) -> io::Result<Vec<Listener>> {
        let mut listeners = Vec::new();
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
            let identity = Arc::new(TlsIdentity::from_pem(&cert, &key)?);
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
                    let listener =
                        QuicListener::bind(addr, protocol, &identity, IngressLimits::default())?;
                    listeners.push(Listener::Quic(listener, name));
                }
            }
        }
        Ok(listeners)
    }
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
    Dns(TcpListener, UdpSocket),
    Dot(TcpListener, Arc<TlsIdentity>),
    Doh2(TcpListener, Arc<TlsIdentity>),
    ProxyTcp(TcpListener, ProxyTrust),
    ProxyUdp(UdpSocket, ProxyTrust),
    Quic(QuicListener, &'static str),
}

impl Listener {
    pub(crate) fn announce(&self, mut out: impl Write) -> io::Result<()> {
        let (name, addr) = match self {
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
    ) where
        F: Fn(ClientRequest) -> Reply + Clone + Send + Sync + 'static,
        Reply: Future<Output = Option<Vec<u8>>> + Send + 'static,
    {
        let limits = IngressLimits::default();
        match self {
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
                    serve_dot(tcp, &identity, limits, handler, wait_for_shutdown(stop)).await
                });
            }
            Self::Doh2(tcp, identity) => {
                services.spawn(async move {
                    serve_doh2(tcp, &identity, limits, handler, wait_for_shutdown(stop)).await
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
                services.spawn(quic.serve(handler, wait_for_shutdown(stop)));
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

struct RoutePeers {
    peers: HashMap<TargetKey, Peer>,
    trust: Option<TlsTrust>,
    ids: Mutex<RouteIds>,
}

#[derive(Default)]
struct RouteIds {
    views: HashMap<(IpNet, String), u64>,
    routes: HashMap<(u64, String, TargetKey), u64>,
}

impl RouteIds {
    fn namespace(&mut self, route: &ForwardRoute<'_>, target: TargetKey) -> Option<Namespace> {
        let view_key = (route.network, route.group.to_owned());
        let view = match self.views.get(&view_key) {
            Some(&view) => view,
            None => {
                let view = u64::try_from(self.views.len().checked_add(1)?).ok()?;
                self.views.insert(view_key, view);
                view
            }
        };
        let route_key = (view, route.rule.to_string(), target);
        let selected = match self.routes.get(&route_key) {
            Some(&selected) => selected,
            None => {
                let selected = u64::try_from(self.routes.len().checked_add(1)?).ok()?;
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
            policy_generation: 1,
        })
    }
}

impl Resolve for ConfiguredResolver {
    async fn resolve(
        &self,
        request: &Datagram,
        ingress: Ingress,
        route: Option<ForwardRoute<'_>>,
    ) -> Option<Datagram> {
        let base = self.base.as_ref()?;
        let (forwarder, namespace) = match route {
            Some(route) => {
                let routes = self.routes.as_ref()?;
                let [target] = route.targets.as_ref() else {
                    return None;
                };
                if target.validate_dnssec {
                    return None;
                }
                let key = TargetKey::selected(target);
                let peer = routes.peers.get(&key)?;
                let namespace = routes.ids.lock().await.namespace(&route, key)?;
                let selected = match peer.protocol {
                    PeerProtocol::Tls => base.for_tls_peer(
                        peer.address,
                        peer.tls_name.as_deref()?,
                        routes.trust.clone()?,
                    ),
                    _ => base.for_peer(peer.address, peer.protocol),
                };
                (selected.ok()?, namespace)
            }
            None if self.default_enabled => (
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
            None => return None,
        };
        forwarder
            .resolve(request, ingress.peer.ip(), namespace, ingress.deadline)
            .await
            .ok()
    }
}

pub(crate) fn start(
    listeners: Vec<Listener>,
    services: &mut JoinSet<io::Result<()>>,
    stop: watch::Receiver<bool>,
    policy: Option<ActivePolicy>,
    forwarding: Option<Prepared>,
    upstream_udp: Option<SocketAddr>,
    stale_window: Option<u64>,
) -> io::Result<()> {
    let first_route = forwarding
        .as_ref()
        .and_then(|prepared| prepared.first.clone());
    let base_peer = upstream_udp
        .map(|address| Peer {
            address,
            protocol: PeerProtocol::Udp,
            tls_name: None,
        })
        .or(first_route);
    let resolver = base_peer
        .map(|peer| {
            let forwarder = PeerForwarder::with_protocol(
                peer.address,
                if peer.protocol == PeerProtocol::Tls {
                    PeerProtocol::Udp
                } else {
                    peer.protocol
                },
                OutboundSources::default(),
                ForwarderLimits {
                    cache: CacheLimits {
                        entries: NonZeroUsize::new(4096).expect("nonzero cache entry limit"),
                        bytes: NonZeroUsize::new(16 * 1024 * 1024)
                            .expect("nonzero cache byte limit"),
                    },
                    active: NonZeroUsize::new(64).expect("nonzero active limit"),
                    waiters: NonZeroUsize::new(256).expect("nonzero waiter limit"),
                    udp_payload: 1232,
                    max_ecs_v4: 24,
                    max_ecs_v6: 56,
                },
            )
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?;
            match stale_window {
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
        })
        .transpose()?;
    if stale_window.is_some() && resolver.is_none() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "serve-stale requires an active resolver peer",
        ));
    }
    let has_resolver = resolver.is_some();
    let (forwarding_policy, route_peers) = match forwarding {
        Some(prepared) => (
            Some(prepared.policy),
            Some(RoutePeers {
                peers: prepared.peers,
                trust: prepared.trust,
                ids: Mutex::new(RouteIds::default()),
            }),
        ),
        None => (None, None),
    };
    let default_loopback = has_resolver && policy.is_none();
    let (clients, core, advanced) = match policy {
        Some(policy) => (policy.clients, policy.core, policy.advanced),
        None => (Vec::new(), None, None),
    };
    let dispatcher = Dispatcher::new(
        Unconfigured,
        ConfiguredResolver {
            base: resolver,
            default_enabled: upstream_udp.is_some(),
            routes: route_peers,
        },
        move |ingress: Ingress| {
            clients
                .iter()
                .any(|network| network.contains(&ingress.peer.ip().to_canonical()))
                || (default_loopback && ingress.peer.ip().is_loopback())
        },
        1232,
    )?;
    let dispatcher = if has_resolver {
        dispatcher
    } else {
        dispatcher.without_resolver()
    };
    let dispatcher = match core {
        Some(blocking) => dispatcher.with_core_feed_policy(blocking),
        None => dispatcher,
    };
    let dispatcher = match forwarding_policy {
        Some(forwarding) => dispatcher.with_forwarding_policy(forwarding),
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
        listener.spawn(services, handler.clone(), stop.clone());
    }
    Ok(())
}
