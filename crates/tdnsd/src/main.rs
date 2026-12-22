mod authority;
mod blocking;
#[cfg(feature = "dnscrypt")]
mod crypt_admin;
mod dns;
mod forwarding;
mod lifecycle;

use std::io::{self, Write};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6};
use std::num::NonZeroUsize;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use tdns_transport::{IngressLimits, OutboundSources};
use tokio::net::TcpListener;
use tokio::signal::unix::{SignalKind, signal};
use tokio::sync::watch;
use tokio::task::JoinSet;

use lifecycle::{Config, serve};

const USAGE: &str = "Usage: tdnsd [--admin-listen LOOPBACK_IP:PORT] [--dns-listen IP:PORT]\n\
    [--dot-listen IP:PORT] [--doh2-listen IP:PORT] [--doh3-listen IP:PORT] [--doq-listen IP:PORT]\n\
    [--tls-cert PEM_PATH --tls-key PEM_PATH] [--tls-require-hybrid]\n\
    [--proxy-udp-listen IP:PORT] [--proxy-tcp-listen IP:PORT] [--proxy-trust RULE]...\n\
    [--blocking-config JSON_PATH] [--forwarding-config JSON_PATH] [--forwarding-ca PEM_PATH] [--upstream-udp IP:PORT]\n\
    [--serve-stale-seconds 10..604800] [--outbound-v4 IPV4] [--outbound-v6 IPV6]\n\
    [--ecs-max-v4 0..32] [--ecs-max-v6 0..128]\n\
    [--resolver-active 1..64] [--resolver-waiters 1..256] [--forwarder-cache-entries 1..1048576]\n\
    [--dns-request-timeout-ms 100..60000]\n\
    [--dns-slots-per-peer 1..128] [--proxy-client-waiters 1..127] [--forwarder-health] [--forwarder-doh-reuse]
    [--forwarder-edns-padding]\n\
    [--resolver-config JSON_PATH] [--authority-config JSON_PATH] [--authority-state DIR]";

struct Args {
    admin: Config,
    dns: dns::Config,
    blocking: Option<PathBuf>,
    resolver: Option<PathBuf>,
    authority: Option<PathBuf>,
    state: Option<PathBuf>,
    forwarding: Option<PathBuf>,
    forwarding_ca: Option<PathBuf>,
    health: bool,
    doh_reuse: bool,
    edns_padding: bool,
    proxy_waiters: Option<NonZeroUsize>,
    require_hybrid: bool,
    stale_window: Option<u64>,
    outbound_sources: OutboundSources,
    ecs_max_v4: u8,
    ecs_max_v6: u8,
    resolver_active: NonZeroUsize,
    resolver_waiters: NonZeroUsize,
    forwarder_cache_entries: NonZeroUsize,
    dns_request_timeout: Duration,
    dns_slots_per_peer: NonZeroUsize,
    #[cfg(feature = "dnscrypt")]
    access: Option<PathBuf>,
}

fn arguments(mut args: impl Iterator<Item = String>) -> Result<Option<Args>, String> {
    #[cfg(feature = "dnscrypt")]
    let mut access = None;
    let mut admin = None;
    let mut blocking = None;
    let mut resolver = None;
    let mut authority = None;
    let mut state = None;
    let mut forwarding = None;
    let mut forwarding_ca = None;
    let mut health = false;
    let mut doh_reuse = false;
    let mut edns_padding = false;
    let mut proxy_waiters = None;
    let mut require_hybrid = false;
    let mut stale_window = None;
    let mut outbound_v4 = None;
    let mut outbound_v6 = None;
    let mut ecs_max_v4 = None;
    let mut ecs_max_v6 = None;
    let mut resolver_active = None;
    let mut resolver_waiters = None;
    let mut forwarder_cache_entries = None;
    let mut dns_request_timeout = None;
    let mut dns_slots_per_peer = None;
    let mut dns = dns::Config::default();
    while let Some(flag) = args.next() {
        match flag.as_str() {
            "--help" | "-h" => {
                println!("{USAGE}");
                #[cfg(feature = "dnscrypt")]
                println!(
                    "    [--dnscrypt-listen IP:PORT --dnscrypt-stamp SDNS --dnscrypt-bundle PATH [--dnscrypt-admin ACCESS_FILE]]"
                );
                return Ok(None);
            }
            "--version" => {
                println!("tdnsd {}", env!("CARGO_PKG_VERSION"));
                return Ok(None);
            }
            "--admin-listen" if admin.is_none() => {
                admin = Some(
                    Config::with_admin(address_arg(&mut args)?)
                        .map_err(|error| error.to_string())?,
                );
            }
            #[cfg(feature = "dnscrypt")]
            "--dnscrypt-admin" if access.is_none() => {
                access = Some(args.next().ok_or(USAGE)?.into())
            }
            #[cfg(feature = "dnscrypt")]
            "--dnscrypt-listen" if dns.crypt.is_none() => {
                dns.crypt = Some(dns_address_arg(&mut args)?)
            }
            #[cfg(feature = "dnscrypt")]
            "--dnscrypt-stamp" if dns.stamp.is_none() => {
                dns.stamp = Some(
                    args.next()
                        .ok_or(USAGE)?
                        .parse()
                        .map_err(|_| "invalid DNSCrypt stamp")?,
                )
            }
            #[cfg(feature = "dnscrypt")]
            "--dnscrypt-bundle" if dns.bundle.is_none() => {
                dns.bundle = Some(args.next().ok_or(USAGE)?.into())
            }
            "--dns-listen" if dns.dns.is_none() => dns.dns = Some(dns_address_arg(&mut args)?),
            "--dot-listen" if dns.dot.is_none() => dns.dot = Some(dns_address_arg(&mut args)?),
            "--doh2-listen" if dns.doh2.is_none() => dns.doh2 = Some(dns_address_arg(&mut args)?),
            "--doh3-listen" if dns.doh3.is_none() => dns.doh3 = Some(dns_address_arg(&mut args)?),
            "--doq-listen" if dns.doq.is_none() => dns.doq = Some(dns_address_arg(&mut args)?),
            "--proxy-udp-listen" if dns.proxy_udp.is_none() => {
                dns.proxy_udp = Some(dns_address_arg(&mut args)?);
            }
            "--proxy-tcp-listen" if dns.proxy_tcp.is_none() => {
                dns.proxy_tcp = Some(dns_address_arg(&mut args)?);
            }
            "--proxy-trust" => {
                let rule = args.next().ok_or(USAGE)?;
                dns.proxy_rules
                    .push(rule.parse().map_err(|error: io::Error| error.to_string())?);
            }
            "--tls-cert" if dns.certificate.is_none() => {
                dns.certificate = Some(args.next().ok_or(USAGE)?.into());
            }
            "--tls-key" if dns.private_key.is_none() => {
                dns.private_key = Some(args.next().ok_or(USAGE)?.into());
            }
            "--tls-require-hybrid" if !require_hybrid => {
                require_hybrid = true;
                dns.require_hybrid = true;
            }
            "--authority-config" if authority.is_none() => {
                authority = Some(args.next().ok_or(USAGE)?.into());
            }
            "--authority-state" if state.is_none() => {
                state = Some(args.next().ok_or(USAGE)?.into());
            }
            "--resolver-config" if resolver.is_none() => {
                resolver = Some(args.next().ok_or(USAGE)?.into());
            }
            "--blocking-config" if blocking.is_none() => {
                blocking = Some(args.next().ok_or(USAGE)?.into());
            }
            "--forwarding-config" if forwarding.is_none() => {
                forwarding = Some(args.next().ok_or(USAGE)?.into());
            }
            "--forwarder-health" if !health => health = true,
            "--forwarder-doh-reuse" if !doh_reuse => doh_reuse = true,
            "--forwarder-edns-padding" if !edns_padding => edns_padding = true,
            "--proxy-client-waiters" if proxy_waiters.is_none() => {
                proxy_waiters = Some(resolver_limit(&mut args, 127, "proxy client waiter limit")?);
            }
            "--forwarding-ca" if forwarding_ca.is_none() => {
                forwarding_ca = Some(args.next().ok_or(USAGE)?.into());
            }
            "--upstream-udp" if dns.upstream_udp.is_none() => {
                dns.upstream_udp = Some(address_arg(&mut args)?);
            }
            "--serve-stale-seconds" if stale_window.is_none() => {
                let value = args.next().ok_or(USAGE)?;
                let seconds = value.parse::<u64>().map_err(|_| "invalid stale window")?;
                if !(10..=604800).contains(&seconds) {
                    return Err("serve-stale window must be 10..604800 seconds".into());
                }
                stale_window = Some(seconds);
            }
            "--outbound-v4" if outbound_v4.is_none() => {
                outbound_v4 = Some(
                    args.next()
                        .ok_or(USAGE)?
                        .parse::<Ipv4Addr>()
                        .map_err(|_| "invalid outbound IPv4 address")?,
                );
            }
            "--outbound-v6" if outbound_v6.is_none() => {
                let value = args.next().ok_or(USAGE)?;
                outbound_v6 = Some(
                    value
                        .parse::<Ipv6Addr>()
                        .map(|ip| SocketAddrV6::new(ip, 0, 0, 0))
                        .or_else(|_| value.parse::<SocketAddrV6>())
                        .map_err(|_| "invalid outbound IPv6 address")?,
                );
            }
            "--ecs-max-v4" if ecs_max_v4.is_none() => {
                let value = args.next().ok_or(USAGE)?;
                let maximum = value
                    .parse::<u8>()
                    .map_err(|_| "invalid IPv4 ECS maximum")?;
                if maximum > 32 {
                    return Err("IPv4 ECS maximum must be 0..32".into());
                }
                ecs_max_v4 = Some(maximum);
            }
            "--ecs-max-v6" if ecs_max_v6.is_none() => {
                let value = args.next().ok_or(USAGE)?;
                let maximum = value
                    .parse::<u8>()
                    .map_err(|_| "invalid IPv6 ECS maximum")?;
                if maximum > 128 {
                    return Err("IPv6 ECS maximum must be 0..128".into());
                }
                ecs_max_v6 = Some(maximum);
            }
            "--resolver-active" if resolver_active.is_none() => {
                resolver_active = Some(resolver_limit(&mut args, 64, "active resolver limit")?);
            }
            "--resolver-waiters" if resolver_waiters.is_none() => {
                resolver_waiters = Some(resolver_limit(&mut args, 256, "resolver waiter limit")?);
            }
            "--forwarder-cache-entries" if forwarder_cache_entries.is_none() => {
                forwarder_cache_entries = Some(resolver_limit(
                    &mut args,
                    1_048_576,
                    "forwarder cache entry limit",
                )?);
            }
            "--dns-request-timeout-ms" if dns_request_timeout.is_none() => {
                let value = args.next().ok_or(USAGE)?;
                let milliseconds = value
                    .parse::<u64>()
                    .map_err(|_| "invalid DNS request timeout")?;
                if !(100..=60_000).contains(&milliseconds) {
                    return Err("DNS request timeout must be 100..60000 ms".into());
                }
                dns_request_timeout = Some(Duration::from_millis(milliseconds));
            }
            "--dns-slots-per-peer" if dns_slots_per_peer.is_none() => {
                dns_slots_per_peer =
                    Some(resolver_limit(&mut args, 128, "DNS per-peer slot limit")?);
            }
            _ => return Err(USAGE.to_owned()),
        }
    }
    dns.validate()?;
    let outbound_sources =
        OutboundSources::new(outbound_v4, outbound_v6).map_err(|error| error.to_string())?;
    if health && forwarding.is_none() {
        return Err("--forwarder-health requires --forwarding-config".into());
    }
    if doh_reuse && forwarding.is_none() {
        return Err("--forwarder-doh-reuse requires --forwarding-config".into());
    }
    if edns_padding && forwarding.is_none() {
        return Err("--forwarder-edns-padding requires --forwarding-config".into());
    }
    if let Some(limit) = proxy_waiters {
        if dns.proxy_udp.is_none() && dns.proxy_tcp.is_none() {
            return Err("--proxy-client-waiters requires a proxy listener".into());
        }
        if limit.get() >= dns_slots_per_peer.map_or(16, NonZeroUsize::get) {
            return Err("--proxy-client-waiters must be smaller than --dns-slots-per-peer".into());
        }
    }
    if forwarding_ca.is_some() && forwarding.is_none() {
        return Err("--forwarding-ca requires --forwarding-config".into());
    }
    let native_mode = resolver.is_some() || authority.is_some() || state.is_some();
    if native_mode
        && (forwarding.is_some()
            || dns.upstream_udp.is_some()
            || forwarding_ca.is_some()
            || stale_window.is_some()
            || outbound_v4.is_some()
            || outbound_v6.is_some()
            || ecs_max_v4.is_some()
            || ecs_max_v6.is_some()
            || resolver_active.is_some()
            || resolver_waiters.is_some()
            || forwarder_cache_entries.is_some())
    {
        return Err(
            "native resolver/authority configuration cannot use legacy resolver flags".into(),
        );
    }
    if stale_window.is_some() && dns.upstream_udp.is_none() && forwarding.is_none() {
        return Err("--serve-stale-seconds requires a resolver peer".into());
    }
    if (outbound_v4.is_some() || outbound_v6.is_some())
        && dns.upstream_udp.is_none()
        && forwarding.is_none()
    {
        return Err("outbound source selection requires a resolver peer".into());
    }
    if !native_mode
        && (resolver_active.is_some()
            || resolver_waiters.is_some()
            || forwarder_cache_entries.is_some())
        && dns.upstream_udp.is_none()
        && forwarding.is_none()
    {
        return Err("resolver limits require a resolver peer".into());
    }
    let has_dns_listener = [
        dns.dns,
        dns.dot,
        dns.doh2,
        dns.doh3,
        dns.doq,
        dns.proxy_udp,
        dns.proxy_tcp,
    ]
    .iter()
    .any(Option::is_some);
    #[cfg(feature = "dnscrypt")]
    let has_dns_listener = has_dns_listener || dns.crypt.is_some();
    if (dns_request_timeout.is_some() || dns_slots_per_peer.is_some()) && !has_dns_listener {
        return Err("DNS ingress limits require a DNS listener".into());
    }
    Ok(Some(Args {
        admin: admin.unwrap_or_default(),
        dns,
        blocking,
        resolver,
        authority,
        state,
        forwarding,
        forwarding_ca,
        health,
        doh_reuse,
        edns_padding,
        proxy_waiters,
        require_hybrid,
        stale_window,
        outbound_sources,
        ecs_max_v4: ecs_max_v4.unwrap_or(24),
        ecs_max_v6: ecs_max_v6.unwrap_or(56),
        resolver_active: resolver_active.unwrap_or(NonZeroUsize::new(64).unwrap()),
        resolver_waiters: resolver_waiters.unwrap_or(NonZeroUsize::new(256).unwrap()),
        forwarder_cache_entries: forwarder_cache_entries
            .unwrap_or(NonZeroUsize::new(4096).unwrap()),
        dns_request_timeout: dns_request_timeout.unwrap_or(Duration::from_secs(3)),
        dns_slots_per_peer: dns_slots_per_peer.unwrap_or(NonZeroUsize::new(16).unwrap()),
        #[cfg(feature = "dnscrypt")]
        access,
    }))
}

fn resolver_limit(
    args: &mut impl Iterator<Item = String>,
    maximum: usize,
    name: &str,
) -> Result<NonZeroUsize, String> {
    let value = args.next().ok_or(USAGE)?;
    value
        .parse::<usize>()
        .ok()
        .filter(|value| *value <= maximum)
        .and_then(NonZeroUsize::new)
        .ok_or_else(|| format!("{name} must be 1..{maximum}"))
}

fn address_arg(args: &mut impl Iterator<Item = String>) -> Result<SocketAddr, String> {
    args.next()
        .ok_or_else(|| USAGE.to_owned())?
        .parse::<SocketAddr>()
        .map_err(|error| error.to_string())
}

fn dns_address_arg(args: &mut impl Iterator<Item = String>) -> Result<SocketAddr, String> {
    let addr = address_arg(args)?;
    if addr.ip().is_unspecified() {
        return Err("DNS ingress requires a concrete listen address".into());
    }
    Ok(addr)
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> ExitCode {
    let config = match arguments(std::env::args().skip(1)) {
        Ok(Some(config)) => config,
        Ok(None) => return ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("tdnsd: {error}");
            return ExitCode::from(2);
        }
    };
    match run(config).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("tdnsd: {error}");
            ExitCode::FAILURE
        }
    }
}

async fn wait_for_shutdown(mut stop: watch::Receiver<bool>) {
    let _ = stop.wait_for(|requested| *requested).await;
}

async fn run(config: Args) -> io::Result<()> {
    // Register the handlers before binding so readiness implies a working shutdown path.
    let mut interrupt = signal(SignalKind::interrupt())?;
    let mut terminate = signal(SignalKind::terminate())?;
    let admin = TcpListener::bind(config.admin.admin_addr()).await?;
    let native_mode =
        config.resolver.is_some() || config.authority.is_some() || config.state.is_some();
    let upstream_udp = config.dns.upstream_udp;
    let ingress_limits = IngressLimits {
        request_timeout: config.dns_request_timeout,
        slots_per_peer: config.dns_slots_per_peer,
        ..IngressLimits::default()
    };
    let listeners = config.dns.bind(ingress_limits).await?;
    let limits = dns::DispatchLimits {
        ingress: ingress_limits,
        proxy_waiters: config.proxy_waiters,
    };
    #[cfg(feature = "dnscrypt")]
    let management = config
        .access
        .map(|file| crypt_admin::Access::load(file, &listeners))
        .transpose()?;
    let native_setup = if let Some(path) = config.resolver {
        if listeners.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "resolver configuration requires a DNS listener",
            ));
        }
        let tls_policy = if config.require_hybrid {
            tdns_transport::TlsKeyExchangePolicy::RequireHybrid
        } else {
            tdns_transport::TlsKeyExchangePolicy::ProviderDefault
        };
        Some(tdns_resolver::Setup::read_with_tls_policy(
            std::fs::File::open(path)?,
            tls_policy,
        )?)
    } else {
        None
    };
    let blocking = config
        .blocking
        .map(|path| {
            if listeners.is_empty() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "blocking configuration requires a DNS listener",
                ));
            }
            blocking::Service::load(&path)
        })
        .transpose()?;
    let forwarding = config
        .forwarding
        .map(|path| {
            if listeners.is_empty() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "forwarding configuration requires a DNS listener",
                ));
            }
            forwarding::Prepared::load(
                &path,
                config.forwarding_ca.as_deref(),
                config.require_hybrid,
            )
        })
        .transpose()?;
    let mut readiness = Vec::new();
    writeln!(readiness, "admin listening on {}", admin.local_addr()?)?;
    for listener in &listeners {
        listener.announce(&mut readiness)?;
    }
    let (stop, watch) = watch::channel(false);
    let mut services = JoinSet::new();
    let native_authority = if native_mode {
        Some(authority::load(
            config.authority,
            config.state,
            !listeners.is_empty(),
            &mut services,
            watch.clone(),
            native_setup
                .as_ref()
                .map(|setup| setup.forwarder_names.clone())
                .unwrap_or_default(),
        )?)
    } else {
        None
    };
    #[cfg(feature = "dnscrypt")]
    if let Some(access) = management {
        services.spawn(lifecycle::managed(
            admin,
            wait_for_shutdown(watch.clone()),
            Some(access),
        ));
    } else {
        services.spawn(serve(admin, wait_for_shutdown(watch.clone())));
    }
    #[cfg(not(feature = "dnscrypt"))]
    services.spawn(serve(admin, wait_for_shutdown(watch.clone())));
    let policy = blocking.map(|service| service.start(&mut services, watch.clone()));
    if let Some(authority) = native_authority {
        dns::start_native(
            listeners,
            &mut services,
            watch,
            policy,
            limits,
            native_setup,
            authority,
        )?;
    } else {
        dns::start(
            listeners,
            &mut services,
            watch,
            policy,
            limits,
            dns::ResolverConfig {
                health: config.health,
                doh_reuse: config.doh_reuse,
                edns_padding: config.edns_padding,
                forwarding,
                upstream_udp,
                stale_window: config.stale_window,
                outbound_sources: config.outbound_sources,
                ecs_max_v4: config.ecs_max_v4,
                ecs_max_v6: config.ecs_max_v6,
                active: config.resolver_active,
                waiters: config.resolver_waiters,
                cache_entries: config.forwarder_cache_entries,
            },
        )?;
    }
    io::stdout().lock().write_all(&readiness)?;
    let first = tokio::select! {
        _ = interrupt.recv() => Ok(()),
        _ = terminate.recv() => Ok(()),
        Some(result) = services.join_next() => result.map_err(io::Error::other).and_then(|result| {
            result.and(Err(io::Error::other("listener exited before shutdown")))
        }),
    };
    stop.send_replace(true);
    let mut result = first;
    while let Some(exit) = services.join_next().await {
        result = result.and(exit.map_err(io::Error::other).and_then(|exit| exit));
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn s03_pq_tls_004_require_hybrid_cli_policy_is_explicit() {
        let args = [
            "--tls-require-hybrid".to_owned(),
            "--dot-listen".to_owned(),
            "127.0.0.1:853".to_owned(),
            "--tls-cert".to_owned(),
            "fixture-cert.pem".to_owned(),
            "--tls-key".to_owned(),
            "fixture-key.pem".to_owned(),
        ];
        let config = arguments(args.into_iter()).unwrap().unwrap();
        assert!(config.require_hybrid);
        assert!(config.dns.require_hybrid);

        let args = [
            "--tls-require-hybrid".to_owned(),
            "--resolver-config".to_owned(),
            "resolver.json".to_owned(),
        ];
        let config = arguments(args.into_iter()).unwrap().unwrap();
        assert!(config.require_hybrid);
        assert!(config.dns.require_hybrid);
        assert_eq!(config.resolver, Some(PathBuf::from("resolver.json")));
    }

    #[cfg(feature = "dnscrypt")]
    #[test]
    fn s05_dc_002_dnscrypt_only_listener_accepts_ingress_limits() {
        let mut key = [0x66; 32];
        key[0] = 0x58;
        let stamp = tdns_dnscrypt::Stamp::new(
            "127.0.0.1:5443".parse().unwrap(),
            key,
            "2.dnscrypt-cert.example",
        )
        .unwrap()
        .encode();
        let args = [
            "--dnscrypt-listen".to_owned(),
            "127.0.0.1:5443".to_owned(),
            "--dnscrypt-stamp".to_owned(),
            stamp,
            "--dnscrypt-bundle".to_owned(),
            "unused-fixture-bundle".to_owned(),
            "--dns-request-timeout-ms".to_owned(),
            "1000".to_owned(),
            "--dns-slots-per-peer".to_owned(),
            "2".to_owned(),
        ];
        let config = arguments(args.into_iter()).unwrap().unwrap();
        assert_eq!(config.dns_request_timeout, Duration::from_secs(1));
        assert_eq!(config.dns_slots_per_peer.get(), 2);
    }
}
