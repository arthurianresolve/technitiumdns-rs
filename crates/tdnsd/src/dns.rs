use std::future::Future;
use std::io::{self, Read, Write};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

use tdns_engine::Dispatcher;
use tdns_transport::{
    ClientRequest, Ingress, IngressLimits, ProxyRule, ProxyTrust, QuicListener, QuicProtocol,
    TlsIdentity, bind_dns, serve_doh2, serve_dot, serve_proxy_tcp, serve_proxy_udp, serve_tcp,
    serve_udp,
};
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::watch;
use tokio::task::JoinSet;
use zeroize::Zeroizing;

use crate::blocking::ActivePolicy;
use crate::wait_for_shutdown;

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
}

impl Config {
    pub(crate) fn validate(&self) -> Result<(), &'static str> {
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

    pub(crate) async fn bind(self) -> io::Result<Vec<Listener>> {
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
    ) where
        F: Fn(ClientRequest) -> Reply + Clone + Send + Sync + 'static,
        Reply: Future<Output = Option<Vec<u8>>> + Send + 'static,
    {
        let limits = IngressLimits::default();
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
                services.spawn(serve_tcp(
                    tcp,
                    limits,
                    handle.clone(),
                    wait_for_shutdown(stop.clone()),
                ));
                services.spawn(serve_udp(udp, limits, handle, wait_for_shutdown(stop)));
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

pub(crate) fn start(
    listeners: Vec<Listener>,
    services: &mut JoinSet<io::Result<()>>,
    stop: watch::Receiver<bool>,
    policy: Option<ActivePolicy>,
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
    let dispatcher = Dispatcher::new(
        authority,
        service,
        move |ingress: Ingress| {
            let ip = ingress.peer.ip().to_canonical();
            let admitted =
                |networks: &Vec<ipnet::IpNet>| networks.iter().any(|net| net.contains(&ip));
            match &clients {
                Some(allowed) => {
                    admitted(allowed) && blocking_clients.as_ref().is_none_or(admitted)
                }
                None => blocking_clients.as_ref().is_some_and(admitted),
            }
        },
        1232,
    )?;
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
        listener.spawn(services, handler.clone(), stop.clone());
    }
    Ok(())
}
