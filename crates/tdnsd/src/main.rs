mod authority;
mod authority_control;
mod blocking;
#[cfg(feature = "dnscrypt")]
mod crypt_admin;
mod dns;
mod forwarding;
mod lifecycle;

use std::collections::BTreeSet;
use std::fs::File;
use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6};
use std::num::NonZeroUsize;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use sha2::{Digest, Sha256};
use tdns_transport::{IngressLimits, OutboundSources};
use tokio::net::TcpListener;
use tokio::signal::unix::{SignalKind, signal};
use tokio::sync::watch;
use tokio::task::JoinSet;

use lifecycle::{Config, serve};

const USAGE: &str = "Usage: tdnsd [--admin-listen LOOPBACK_IP:PORT] [--dns-listen IP:PORT] [--resource-report]\n\
    [--dot-listen IP:PORT] [--doh2-listen IP:PORT] [--doh3-listen IP:PORT] [--doq-listen IP:PORT]\n\
    [--tls-cert PEM_PATH --tls-key PEM_PATH] [--tls-require-hybrid]\n\
    [--proxy-udp-listen IP:PORT] [--proxy-tcp-listen IP:PORT] [--proxy-trust RULE]...\n\
    [--blocking-config JSON_PATH] [--forwarding-config JSON_PATH] [--forwarding-ca PEM_PATH] [--upstream-udp IP:PORT]\n\
    [--serve-stale-seconds 10..604800] [--outbound-v4 IPV4] [--outbound-v6 IPV6]\n\
    [--ecs-max-v4 0..32] [--ecs-max-v6 0..128]\n\
    [--resolver-active 1..64] [--resolver-waiters 1..256] [--forwarder-cache-entries 1..1048576]\n\
    [--forwarder-cache-persistence FILE]\n\
    [--encrypted-connections-per-client 1..128] [--encrypted-streams-per-client 1..128] [--encrypted-resolver-waiters-per-client 1..128]\n\
    [--dns-request-timeout-ms 100..60000]\n\
    [--dns-slots-per-peer 1..128] [--proxy-client-waiters 1..127] [--forwarder-health] [--forwarder-question-backoff] [--forwarder-cache-sieve] [--forwarder-doh-reuse] [--forwarder-doq-reuse]
    [--forwarder-edns-padding] [--forwarder-adaptive-health JSON_PATH]\n\
    [--resolver-config JSON_PATH] [--authority-config JSON_PATH] [--authority-state DIR] [--authority-control]\n\
    tdnsd policy check --help\n\
    tdnsd authority preview --state DIR --manifest JSON_PATH [--online] [--resolver-config JSON_PATH]\n\
    tdnsd authority approve --state DIR --manifest JSON_PATH --sha256 HEX --base-generation N\n\
        [--confirm-remove ZONE]... [--confirm-remove-view VIEW ZONE]... [--online] [--resolver-config JSON_PATH]";

struct Args {
    resource_report: bool,
    admin: Config,
    dns: dns::Config,
    blocking: Option<PathBuf>,
    resolver: Option<PathBuf>,
    authority: Option<PathBuf>,
    authority_control: bool,
    state: Option<PathBuf>,
    forwarding: Option<PathBuf>,
    forwarding_ca: Option<PathBuf>,
    health: bool,
    adaptive_health: Option<PathBuf>,
    question_backoff: bool,
    sieve: bool,
    doh_reuse: bool,
    doq_reuse: bool,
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
    persistent_cache: Option<PathBuf>,
    dns_request_timeout: Duration,
    dns_slots_per_peer: NonZeroUsize,
    encrypted_connections_per_client: Option<NonZeroUsize>,
    encrypted_streams_per_client: Option<NonZeroUsize>,
    encrypted_waiters_per_client: Option<NonZeroUsize>,
    #[cfg(feature = "dnscrypt")]
    access: Option<PathBuf>,
}

fn arguments(mut args: impl Iterator<Item = String>) -> Result<Option<Args>, String> {
    let mut resource_report = false;
    #[cfg(feature = "dnscrypt")]
    let mut access = None;
    let mut admin = None;
    let mut blocking = None;
    let mut resolver = None;
    let mut authority = None;
    let mut authority_control = false;
    let mut state = None;
    let mut forwarding = None;
    let mut forwarding_ca = None;
    let mut health = false;
    let mut adaptive_health = None;
    let mut question_backoff = false;
    let mut sieve = false;
    let mut doh_reuse = false;
    let mut doq_reuse = false;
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
    let mut persistent_cache = None;
    let mut dns_request_timeout = None;
    let mut dns_slots_per_peer = None;
    let mut encrypted_connections_per_client = None;
    let mut encrypted_streams_per_client = None;
    let mut encrypted_waiters_per_client = None;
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
            "--dns-listen" if dns.dns.is_none() => {
                dns.dns = Some(classic_dns_address_arg(&mut args)?)
            }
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
            "--authority-control" if !authority_control => authority_control = true,
            "--resource-report" if !resource_report => resource_report = true,
            "--resolver-config" if resolver.is_none() => {
                resolver = Some(args.next().ok_or(USAGE)?.into());
            }
            "--blocking-config" if blocking.is_none() => {
                blocking = Some(args.next().ok_or(USAGE)?.into());
            }
            "--forwarding-config" if forwarding.is_none() => {
                forwarding = Some(args.next().ok_or(USAGE)?.into());
            }
            "--forwarder-question-backoff" if !question_backoff => question_backoff = true,
            "--forwarder-cache-sieve" if !sieve => sieve = true,
            "--forwarder-health" if !health => health = true,
            "--forwarder-adaptive-health" if adaptive_health.is_none() => {
                adaptive_health = Some(PathBuf::from(args.next().ok_or(USAGE)?));
            }
            "--forwarder-doh-reuse" if !doh_reuse => doh_reuse = true,
            "--forwarder-doq-reuse" if !doq_reuse => doq_reuse = true,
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
            "--forwarder-cache-persistence" if persistent_cache.is_none() => {
                persistent_cache = Some(PathBuf::from(args.next().ok_or(USAGE)?));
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
            "--encrypted-connections-per-client" if encrypted_connections_per_client.is_none() => {
                encrypted_connections_per_client = Some(resolver_limit(
                    &mut args,
                    128,
                    "encrypted connections per client",
                )?);
            }
            "--encrypted-streams-per-client" if encrypted_streams_per_client.is_none() => {
                encrypted_streams_per_client = Some(resolver_limit(
                    &mut args,
                    128,
                    "encrypted streams per client",
                )?);
            }
            "--encrypted-resolver-waiters-per-client" if encrypted_waiters_per_client.is_none() => {
                encrypted_waiters_per_client = Some(resolver_limit(
                    &mut args,
                    128,
                    "encrypted resolver waiters per client",
                )?);
            }
            _ => return Err(USAGE.to_owned()),
        }
    }
    dns.validate()?;
    let outbound_sources =
        OutboundSources::new(outbound_v4, outbound_v6).map_err(|error| error.to_string())?;
    if question_backoff && forwarding.is_none() {
        return Err("--forwarder-question-backoff requires --forwarding-config".into());
    }
    if sieve && forwarding.is_none() && dns.upstream_udp.is_none() {
        return Err("--forwarder-cache-sieve requires an explicit resolver peer".into());
    }
    if adaptive_health.is_some() && (forwarding.is_none() || health) {
        return Err("--forwarder-adaptive-health requires --forwarding-config and replaces --forwarder-health".into());
    }
    if health && forwarding.is_none() {
        return Err("--forwarder-health requires --forwarding-config".into());
    }
    if doh_reuse && forwarding.is_none() {
        return Err("--forwarder-doh-reuse requires --forwarding-config".into());
    }
    if doq_reuse && forwarding.is_none() {
        return Err("--forwarder-doq-reuse requires --forwarding-config".into());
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
    if authority_control && state.is_none() {
        return Err("--authority-control requires --authority-state".into());
    }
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
    if persistent_cache.is_some()
        && resolver.is_none()
        && dns.upstream_udp.is_none()
        && forwarding.is_none()
    {
        return Err(
            "--forwarder-cache-persistence requires a resolver peer or --resolver-config".into(),
        );
    }
    if persistent_cache.is_some() && native_mode && resolver.is_none() {
        return Err(
            "--forwarder-cache-persistence requires --resolver-config in native mode".into(),
        );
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
    let encrypted_listener = [dns.dot, dns.doh2, dns.doh3, dns.doq]
        .iter()
        .any(Option::is_some);
    #[cfg(feature = "dnscrypt")]
    let encrypted_listener = encrypted_listener || dns.crypt.is_some();
    if (encrypted_connections_per_client.is_some()
        || encrypted_streams_per_client.is_some()
        || encrypted_waiters_per_client.is_some())
        && !encrypted_listener
    {
        return Err("encrypted client limits require an encrypted DNS listener".into());
    }
    Ok(Some(Args {
        resource_report,
        admin: admin.unwrap_or_default(),
        dns,
        blocking,
        resolver,
        authority,
        authority_control,
        state,
        forwarding,
        forwarding_ca,
        health,
        adaptive_health,
        question_backoff,
        sieve,
        doh_reuse,
        doq_reuse,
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
        persistent_cache,
        dns_request_timeout: dns_request_timeout.unwrap_or(Duration::from_secs(10)),
        dns_slots_per_peer: dns_slots_per_peer.unwrap_or(NonZeroUsize::new(16).unwrap()),
        encrypted_connections_per_client,
        encrypted_streams_per_client,
        encrypted_waiters_per_client,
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

fn classic_dns_address_arg(args: &mut impl Iterator<Item = String>) -> Result<SocketAddr, String> {
    #[cfg(target_os = "linux")]
    {
        address_arg(args)
    }
    #[cfg(not(target_os = "linux"))]
    {
        dns_address_arg(args)
    }
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> ExitCode {
    let mut raw_args = std::env::args().skip(1).peekable();
    if raw_args.peek().is_some_and(|arg| arg == "policy") {
        let Ok(args) = std::env::args_os()
            .skip(2)
            .map(|arg| arg.into_string())
            .collect::<Result<Vec<_>, _>>()
        else {
            eprintln!("tdnsd: expected UTF-8 policy arguments");
            return ExitCode::from(2);
        };
        return blocking::check::run(args.into_iter()).await;
    }
    if raw_args.peek().is_some_and(|arg| arg == "authority") {
        raw_args.next();
        return match authority_command(raw_args) {
            Ok(()) => ExitCode::SUCCESS,
            Err(error) => {
                eprintln!("tdnsd: {error}");
                ExitCode::FAILURE
            }
        };
    }
    let config = match arguments(raw_args) {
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

fn authority_command(mut args: impl Iterator<Item = String>) -> io::Result<()> {
    let operation = args
        .next()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, USAGE))?;
    if operation != "preview" && operation != "approve" {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, USAGE));
    }

    let mut state = None;
    let mut manifest = None;
    let mut resolver = None;
    let mut expected_digest = None;
    let mut expected_base_generation = None;
    let mut confirmed_removals = BTreeSet::new();
    let mut confirmed_view_removals = BTreeSet::new();
    let mut online = false;
    while let Some(flag) = args.next() {
        match flag.as_str() {
            "--online" if !online => online = true,
            "--state" if state.is_none() => {
                state = Some(PathBuf::from(
                    args.next().ok_or_else(missing_operator_argument)?,
                ));
            }
            "--manifest" if manifest.is_none() => {
                manifest = Some(PathBuf::from(
                    args.next().ok_or_else(missing_operator_argument)?,
                ));
            }
            "--resolver-config" if resolver.is_none() => {
                resolver = Some(PathBuf::from(
                    args.next().ok_or_else(missing_operator_argument)?,
                ));
            }
            "--sha256" if expected_digest.is_none() => {
                expected_digest = Some(args.next().ok_or_else(missing_operator_argument)?);
            }
            "--base-generation" if expected_base_generation.is_none() => {
                expected_base_generation = Some(
                    args.next()
                        .ok_or_else(missing_operator_argument)?
                        .parse::<u64>()
                        .map_err(|_| invalid_operator_argument("invalid base generation"))?,
                );
            }
            "--confirm-remove" => {
                let zone = args.next().ok_or_else(missing_operator_argument)?;
                if !confirmed_removals.insert(zone) {
                    return Err(invalid_operator_argument(
                        "duplicate zone removal confirmation",
                    ));
                }
            }
            "--confirm-remove-view" => {
                let view = args.next().ok_or_else(missing_operator_argument)?;
                let zone = args.next().ok_or_else(missing_operator_argument)?;
                if !confirmed_view_removals.insert((view, zone)) {
                    return Err(invalid_operator_argument(
                        "duplicate scoped zone removal confirmation",
                    ));
                }
            }
            _ => {
                return Err(invalid_operator_argument(
                    "invalid authority command arguments",
                ));
            }
        }
    }
    let state = state.ok_or_else(|| invalid_operator_argument("missing --state"))?;
    let manifest = manifest.ok_or_else(|| invalid_operator_argument("missing --manifest"))?;
    if operation == "approve" && (expected_digest.is_none() || expected_base_generation.is_none()) {
        return Err(invalid_operator_argument(
            "approval requires --sha256 and --base-generation",
        ));
    }
    if operation == "preview"
        && (expected_digest.is_some()
            || expected_base_generation.is_some()
            || !confirmed_removals.is_empty()
            || !confirmed_view_removals.is_empty())
    {
        return Err(invalid_operator_argument(
            "preview does not accept approval arguments",
        ));
    }

    let mut bytes = Vec::new();
    File::open(&manifest)?
        .take((tdns_authority::MAX_BYTES + 1) as u64)
        .read_to_end(&mut bytes)?;
    if bytes.len() > tdns_authority::MAX_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "authority manifest exceeds the supported size",
        ));
    }
    let digest = Sha256::digest(&bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    if online {
        if resolver.is_some() {
            return Err(invalid_operator_argument(
                "online commands use the daemon's resolver configuration",
            ));
        }
        let output = authority_control::client(
            &state,
            &authority_control::Request {
                operation,
                expected_digest,
                expected_base_generation,
                confirmed_removals,
                confirmed_view_removals,
            },
            &bytes,
        )?;
        println!("{output}");
        return Ok(());
    }
    let store = tdns_authority::Store::open(&state)?;
    let preview = store.preview(&bytes)?;
    let (base_generation, candidate_generation) = preview.generations();
    let routes = match resolver {
        Some(path) => tdns_resolver::Setup::read(File::open(path)?)?.forwarder_names,
        None => tdns_resolver::ForwarderNames::default(),
    };
    let candidate = tdns_authority::Snapshot::parse(&bytes)?;
    if !preview.is_exact_replay() {
        store.snapshot().validate_successor(&candidate)?;
    }
    candidate.check_forwarders(|name| routes.contains(name))?;

    if operation == "preview" {
        println!("Authority publication preview");
        println!("manifest sha256: {digest}");
        println!("generation: {base_generation} -> {candidate_generation}");
        for change in preview.view_changes() {
            println!(
                "View {}: {:?} -> {:?}",
                change.name, change.before, change.after
            );
        }
        let (old_local, new_local) = preview.locally_served_zones();
        if old_local != new_local {
            println!("locally served zones: {old_local} -> {new_local}");
        }
        if preview.changes().is_empty() {
            println!("No zone contents changed.");
        }
        for change in preview.changes() {
            if let Some(view) = &change.view {
                println!("View {view}");
            }
            match (&change.before, &change.after) {
                (Some(before), None) => {
                    println!("Remove zone {} (serial {}).", change.origin, before.serial)
                }
                (None, Some(after)) => {
                    println!("Add zone {} (serial {}).", change.origin, after.serial)
                }
                (Some(before), Some(after)) => println!(
                    "Change zone {} (serial {} -> {}).",
                    change.origin, before.serial, after.serial
                ),
                (None, None) => unreachable!("zone changes always add, remove, or update a zone"),
            }
            println!(
                "  catalogue ownership: {:?} -> {:?}",
                change
                    .before
                    .as_ref()
                    .and_then(|version| version.catalogue.as_ref()),
                change
                    .after
                    .as_ref()
                    .and_then(|version| version.catalogue.as_ref())
            );
            println!(
                "  source: {} -> {}",
                change
                    .before
                    .as_ref()
                    .map_or("absent", |version| version.source.as_str()),
                change
                    .after
                    .as_ref()
                    .map_or("absent", |version| version.source.as_str())
            );
            for rrset in &change.rrsets {
                println!("  {} {}", rrset.name, rrset.record_type);
                for record in &rrset.before {
                    println!("    - {record}");
                }
                for record in &rrset.after {
                    println!("    + {record}");
                }
            }
        }
        println!("Approve with --sha256 {digest} --base-generation {base_generation}.");
        for change in preview
            .changes()
            .iter()
            .filter(|change| change.after.is_none())
        {
            if let Some(view) = &change.view {
                println!(
                    "Add --confirm-remove-view {view} {} to approve this zone removal.",
                    change.origin
                );
            } else {
                println!(
                    "Add --confirm-remove {} to approve this zone removal.",
                    change.origin
                );
            }
        }
        return Ok(());
    }

    if expected_digest.as_deref() != Some(digest.as_str()) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "manifest bytes differ from the reviewed SHA-256 digest",
        ));
    }
    if expected_base_generation != Some(base_generation) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "authority state differs from the reviewed base generation",
        ));
    }
    let removals = preview
        .changes()
        .iter()
        .filter(|change| change.after.is_none())
        .filter(|change| change.view.is_none())
        .map(|change| change.origin.clone())
        .collect::<BTreeSet<_>>();
    let view_removals = preview
        .changes()
        .iter()
        .filter(|change| change.after.is_none())
        .filter_map(|change| {
            change
                .view
                .as_ref()
                .map(|view| (view.clone(), change.origin.clone()))
        })
        .collect::<BTreeSet<_>>();
    if removals != confirmed_removals || view_removals != confirmed_view_removals {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "confirm exactly the removed default zones {removals:?} and view zones {view_removals:?}"
            ),
        ));
    }
    store.publish_preview(
        preview,
        || Ok(()),
        |snapshot| snapshot.check_forwarders(|name| routes.contains(name)),
    )?;
    println!("Published authority generation {candidate_generation} ({digest}).");
    Ok(())
}

fn invalid_operator_argument(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}

fn missing_operator_argument() -> io::Error {
    invalid_operator_argument("missing authority command argument")
}

async fn wait_for_shutdown(mut stop: watch::Receiver<bool>) {
    let _ = stop.wait_for(|requested| *requested).await;
}

async fn run(config: Args) -> io::Result<()> {
    // Register the handlers before binding so readiness implies a working shutdown path.
    let mut interrupt = signal(SignalKind::interrupt())?;
    let mut terminate = signal(SignalKind::terminate())?;
    let mut transport_stats = signal(SignalKind::user_defined1())?;
    let mut client_stats = signal(SignalKind::user_defined2())?;
    let admin = TcpListener::bind(config.admin.admin_addr()).await?;
    let native_mode =
        config.resolver.is_some() || config.authority.is_some() || config.state.is_some();
    let upstream_udp = config.dns.upstream_udp;
    let ingress_limits = IngressLimits {
        request_timeout: config.dns_request_timeout,
        slots_per_peer: config.dns_slots_per_peer,
        ..IngressLimits::default()
    };
    let mut client_limits = tdns_transport::ClientAdmission::for_ingress(ingress_limits)?.limits();
    for (limits, selected) in [
        (
            &mut client_limits.connections,
            config.encrypted_connections_per_client,
        ),
        (
            &mut client_limits.streams,
            config.encrypted_streams_per_client,
        ),
        (
            &mut client_limits.resolver_waiters,
            config.encrypted_waiters_per_client,
        ),
    ] {
        if let Some(selected) = selected {
            *limits = tdns_transport::ResourceLimits::new(limits.total(), selected.get())?;
        }
    }
    let clients = tdns_transport::ClientAdmission::new(client_limits);
    let listeners = config.dns.bind(ingress_limits).await?;
    let quic_resources: Vec<_> = listeners
        .iter()
        .filter_map(dns::Listener::quic_socket_monitor)
        .collect();
    #[cfg(feature = "dnscrypt")]
    let dnscrypt_resources = listeners
        .iter()
        .find_map(dns::Listener::dnscrypt_resource_monitor);
    let limits = dns::DispatchLimits {
        ingress: ingress_limits,
        clients: clients.clone(),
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
        let resolver_bytes = std::fs::read(path)?;
        let mut policy = Sha256::new();
        policy.update(b"tdnsd native resolver cache policy v1\0");
        policy.update([u8::from(config.require_hybrid)]);
        policy.update(&resolver_bytes);
        let cache_policy: [u8; 32] = policy.finalize().into();
        let mut setup =
            tdns_resolver::Setup::read_with_tls_policy(resolver_bytes.as_slice(), tls_policy)?;
        if let Some(path) = &config.persistent_cache {
            use tdns_resolver::PersistentCacheRestore;
            let status = setup
                .service
                .enable_persistent_cache(path.clone(), cache_policy)?;
            match status {
                PersistentCacheRestore::Missing => {}
                PersistentCacheRestore::Restored(entries) if entries > 0 => {
                    eprintln!("tdnsd: restored {entries} native resolver cache scopes");
                }
                PersistentCacheRestore::Restored(_) => {}
                PersistentCacheRestore::PolicyMismatch => {
                    eprintln!("tdnsd: native resolver cache policy changed; starting empty");
                }
                PersistentCacheRestore::Rejected(reason) => {
                    eprintln!(
                        "tdnsd: native resolver cache snapshot rejected ({reason}); starting empty"
                    );
                }
            }
        }
        Some(setup)
    } else {
        None
    };
    let resolver_counters = native_setup.as_ref().map(|setup| setup.service.counters());
    let resources = native_setup
        .as_ref()
        .filter(|_| config.resource_report)
        .map(|setup| setup.service.resource_monitor());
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
    let forwarding_path = config.forwarding.clone();
    let forwarding_ca = config.forwarding_ca.clone();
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
    let authority_state = config.state.clone();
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
    if config.authority_control {
        let Some(authority::Authority::Durable(store)) = &native_authority else {
            return Err(invalid_operator_argument(
                "authority control requires durable authority",
            ));
        };
        authority_control::start(
            Arc::clone(store),
            authority_state
                .as_deref()
                .ok_or_else(missing_operator_argument)?,
            native_setup
                .as_ref()
                .map(|setup| setup.forwarder_names.clone())
                .unwrap_or_default(),
            &mut services,
            watch.clone(),
        )?;
    }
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
    let forwarder_resources = if let Some(authority) = native_authority {
        dns::start_native(
            listeners,
            &mut services,
            watch,
            policy,
            limits,
            native_setup,
            authority,
        )?;
        None
    } else {
        dns::start(
            listeners,
            &mut services,
            watch,
            policy,
            limits,
            dns::ResolverConfig {
                report_resources: config.resource_report,
                health: config.health,
                adaptive_health: config
                    .adaptive_health
                    .map(|path| tdns_resolver::HealthSettings::read(std::fs::File::open(path)?))
                    .transpose()?,
                sieve: config.sieve,
                question_backoff: config.question_backoff,
                doh_reuse: config.doh_reuse,
                doq_reuse: config.doq_reuse,
                edns_padding: config.edns_padding,
                forwarding,
                forwarding_path,
                forwarding_ca,
                require_hybrid: config.require_hybrid,
                upstream_udp,
                stale_window: config.stale_window,
                outbound_sources: config.outbound_sources,
                ecs_max_v4: config.ecs_max_v4,
                ecs_max_v6: config.ecs_max_v6,
                active: config.resolver_active,
                waiters: config.resolver_waiters,
                cache_entries: config.forwarder_cache_entries,
                persistent_cache: config.persistent_cache,
            },
        )?
    };
    io::stdout().lock().write_all(&readiness)?;
    let first = loop {
        tokio::select! {
            _ = transport_stats.recv() => {
                let mut stderr = io::stderr().lock();
                let _ = tdns_transport::transport_counters().write(&mut stderr);
                if let Some(counters) = &resolver_counters { let _ = counters.snapshot().write(&mut stderr); }
                if config.resource_report {
                    let forwarder = current_forwarder_monitor(&forwarder_resources);
                    #[cfg(feature = "dnscrypt")]
                    let _ = write_dnscrypt_resource_report(&mut stderr, dnscrypt_resources.as_ref());
                    #[cfg(not(feature = "dnscrypt"))]
                    let _ = write_dnscrypt_resource_report(&mut stderr, None);
                    let _ = write_quic_resource_report(&mut stderr, &quic_resources, resources.as_ref(), forwarder.as_ref(), "running");
                    let _ = write_resource_report(&mut stderr, ingress_limits, &clients, resources.as_ref(), forwarder.as_ref(), "running");
                }
            }
            _ = client_stats.recv() => {
                let _ = clients.snapshot().write(&mut io::stderr().lock());
            }
            _ = interrupt.recv() => break Ok(()),
            _ = terminate.recv() => break Ok(()),
            Some(result) = services.join_next() => break result.map_err(io::Error::other).and_then(|result| {
                result.and(Err(io::Error::other("listener exited before shutdown")))
            }),
        }
    };
    stop.send_replace(true);
    let mut result = first;
    // Sample owners while listener tasks can still release work.
    settle_monitored_resources(&resources, &forwarder_resources).await;
    while let Some(exit) = services.join_next().await {
        result = result.and(exit.map_err(io::Error::other).and_then(|exit| exit));
    }
    // A final service can release owners during its join, so sample once more
    // before recording the shutdown state.
    settle_monitored_resources(&resources, &forwarder_resources).await;
    if config.resource_report {
        let forwarder = current_forwarder_monitor(&forwarder_resources);
        let mut stderr = io::stderr().lock();
        #[cfg(feature = "dnscrypt")]
        let _ = write_dnscrypt_resource_report(&mut stderr, dnscrypt_resources.as_ref());
        #[cfg(not(feature = "dnscrypt"))]
        let _ = write_dnscrypt_resource_report(&mut stderr, None);
        let _ = write_quic_resource_report(
            &mut stderr,
            &quic_resources,
            resources.as_ref(),
            forwarder.as_ref(),
            "shutdown",
        );
        let _ = write_resource_report(
            &mut stderr,
            ingress_limits,
            &clients,
            resources.as_ref(),
            forwarder.as_ref(),
            "shutdown",
        );
    }
    result
}

fn write_quic_resource_report(
    out: &mut impl io::Write,
    listeners: &[(
        tdns_transport::QuicProtocol,
        tdns_transport::QuicSocketMonitor,
    )],
    native: Option<&tdns_resolver::ResourceMonitor>,
    forwarder: Option<&tdns_resolver::ForwarderResourceMonitor>,
    phase: &str,
) -> io::Result<()> {
    use tdns_transport::QuicProtocol;

    let mut doq = 0;
    let mut doh3 = 0;
    for (protocol, monitor) in listeners {
        let sockets = monitor.snapshot().udp_sockets;
        match protocol {
            QuicProtocol::Doq => doq += sockets,
            QuicProtocol::Doh3 => doh3 += sockets,
        }
    }
    let mut domains = Vec::new();
    for monitor in native
        .map(tdns_resolver::ResourceMonitor::quic_socket_monitor)
        .into_iter()
        .chain(forwarder.map(tdns_resolver::ForwarderResourceMonitor::quic_socket_monitor))
    {
        if !domains
            .iter()
            .any(|prior: &tdns_transport::QuicSocketMonitor| prior.same_domain(&monitor))
        {
            domains.push(monitor);
        }
    }
    let managed = if domains.is_empty() {
        "unavailable".to_owned()
    } else {
        domains
            .iter()
            .map(|monitor| monitor.snapshot().udp_sockets)
            .sum::<usize>()
            .to_string()
    };
    writeln!(
        out,
        "project_quic_socket_ownership version=1 phase={phase} sampling=atomic_best_effort listener_doq_udp_sockets={doq} listener_doh3_udp_sockets={doh3} managed_doq_udp_sockets={managed} native_quic_udp_sockets=unavailable outbound_doh3_udp_sockets=unavailable"
    )
}

fn current_forwarder_monitor(
    resources: &Option<Arc<OnceLock<tdns_resolver::ForwarderResourceMonitor>>>,
) -> Option<tdns_resolver::ForwarderResourceMonitor> {
    let slot = resources.as_ref()?;
    slot.get().cloned()
}

async fn settle_monitored_resources(
    resources: &Option<tdns_resolver::ResourceMonitor>,
    forwarder_resources: &Option<Arc<OnceLock<tdns_resolver::ForwarderResourceMonitor>>>,
) {
    if resources.is_some() || forwarder_resources.is_some() {
        let until = tokio::time::Instant::now() + Duration::from_millis(100);
        while {
            let native_resources_pending = resources.as_ref().is_some_and(|monitor| {
                let sample = monitor.snapshot();
                let mut pending = false;
                if !sample.quiescent() {
                    pending = true;
                }
                if !sample.upstream_sockets.quiescent() {
                    pending = true;
                }
                pending
            });
            let forwarder_pending = current_forwarder_monitor(forwarder_resources)
                .is_some_and(|monitor| !monitor.snapshot().quiescent());
            native_resources_pending || forwarder_pending
        } && tokio::time::Instant::now() < until
        {
            tokio::task::yield_now().await;
        }
    }
}

#[cfg(feature = "dnscrypt")]
fn write_dnscrypt_resource_report(
    out: &mut impl io::Write,
    monitor: Option<&tdns_dnscrypt::ResourceMonitor>,
) -> io::Result<()> {
    if let Some(monitor) = monitor {
        monitor.write(out)
    } else {
        writeln!(
            out,
            "dnscrypt_state_ownership unavailable=true reason=not_configured"
        )
    }
}

#[cfg(not(feature = "dnscrypt"))]
fn write_dnscrypt_resource_report(
    out: &mut impl io::Write,
    _monitor: Option<&()>,
) -> io::Result<()> {
    writeln!(
        out,
        "dnscrypt_state_ownership unavailable=true reason=feature_disabled"
    )
}

/// Write separate process, client, native-resolver and explicit-forwarder records.
///
/// Resolver snapshots cover different ownership paths and are sampled independently.
/// Process-wide descriptor totals are diagnostic samples, not resolver ownership.
/// Preserve unavailable values as unavailable; they cannot be added or treated as zero.
fn write_resource_report(
    out: &mut impl io::Write,
    ingress: IngressLimits,
    clients: &tdns_transport::ClientAdmission,
    native: Option<&tdns_resolver::ResourceMonitor>,
    forwarder: Option<&tdns_resolver::ForwarderResourceMonitor>,
    phase: &str,
) -> io::Result<()> {
    let limits = clients.limits();
    let resident = resident_bytes().map_or_else(|| "unavailable".into(), |bytes| bytes.to_string());
    writeln!(
        out,
        "resource_budget version=3 phase={phase} ingress_slots_per_listener={} ingress_slots_per_peer={} request_bytes={} encrypted_connections={} encrypted_connections_per_client={} encrypted_streams={} encrypted_streams_per_client={} encrypted_waiters={} encrypted_waiters_per_client={} listener_ingress_ownership=unavailable rss_bytes={resident} rss_budget=unconfigured",
        ingress.slots,
        ingress.slots_per_peer,
        ingress.max_request_bytes,
        limits.connections.total(),
        limits.connections.per_client(),
        limits.streams.total(),
        limits.streams.per_client(),
        limits.resolver_waiters.total(),
        limits.resolver_waiters.per_client()
    )?;
    write_client_admission_report(out, clients.try_snapshot())?;
    if let Some(monitor) = native {
        let sample = monitor.snapshot();
        sample.write(out)?;
        sample.upstream_sockets.write(out)?;
        write_native_persistent_cache_report(out, monitor)?;
    } else {
        writeln!(out, "native_resource_budget unavailable=true")?;
        writeln!(out, "native_socket_ownership unavailable=true")?;
        writeln!(
            out,
            "hickory_cache_ownership version=2 sampling=best_effort recursor_instances=0 response_cache_entries=0 response_cache_capacity=0 validated_response_cache_entries=0 validated_response_cache_capacity=0 validation_cache_entries=0 validation_cache_capacity=0 mtl_ladder_cache_entries=0 mtl_ladder_cache_bytes=0 mtl_ladder_cache_entry_capacity=0 mtl_ladder_cache_byte_capacity=0 name_server_cache_entries=0 name_server_cache_capacity=0 connection_cache_entries=0 connection_cache_capacity=0 ordinary_resolver_instances=0 ordinary_response_cache_entries=0 ordinary_response_cache_capacity=0 ordinary_validation_cache_entries=0 ordinary_validation_cache_capacity=0 ordinary_mtl_ladder_cache_entries=0 ordinary_mtl_ladder_cache_bytes=0 ordinary_mtl_ladder_cache_entry_capacity=0 ordinary_mtl_ladder_cache_byte_capacity=0"
        )?;
    }
    if let Some(monitor) = forwarder {
        monitor.snapshot().write(out)?;
    } else {
        writeln!(out, "forwarder_resource_budget unavailable=true")?;
    }
    writeln!(
        out,
        "resource_unmeasured version=4 process_rss_budget=unconfigured socket_buffer_budget=unconfigured file_descriptor_budget=unconfigured encrypted_pool_residency=unavailable dnscrypt_session_residency=unavailable non_quic_connection_retirement=unavailable"
    )?;
    write_process_descriptor_report(out, process_descriptor_counts())?;
    Ok(())
}

fn write_native_persistent_cache_report(
    out: &mut impl io::Write,
    monitor: &tdns_resolver::ResourceMonitor,
) -> io::Result<()> {
    let Some(cache) = monitor.persistent_cache_snapshot() else {
        return Ok(());
    };
    let sampled =
        |value: Option<usize>| value.map_or_else(|| "unavailable".into(), |n| n.to_string());
    writeln!(
        out,
        "native_persistent_cache_ownership version=1 sampling=best_effort enabled=true entries={} entry_limit={} reserved_bytes={} byte_limit={}",
        sampled(cache.entries),
        cache.entry_limit,
        sampled(cache.reserved_bytes),
        cache.byte_limit,
    )
}

fn write_client_admission_report(
    out: &mut impl io::Write,
    snapshot: Option<tdns_transport::ClientAdmissionSnapshot>,
) -> io::Result<()> {
    if let Some(snapshot) = snapshot {
        snapshot.write(out)
    } else {
        writeln!(
            out,
            "client_admission unavailable=true reason=busy_or_poisoned"
        )
    }
}

/// Read process resident-set size from Linux procfs, in bytes.
///
/// Return `None` when procfs is unavailable, the value is malformed, or the
/// target is not Linux; a missing sample is not a zero-byte measurement.
fn resident_bytes() -> Option<u64> {
    #[cfg(target_os = "linux")]
    {
        let mut status = String::new();
        File::open("/proc/self/status")
            .ok()?
            .take(65536)
            .read_to_string(&mut status)
            .ok()?;
        let mut fields = status
            .lines()
            .find_map(|line| line.strip_prefix("VmRSS:"))?
            .split_whitespace();
        let bytes = fields.next()?.parse::<u64>().ok()?.checked_mul(1024)?;
        (fields.next() == Some("kB") && fields.next().is_none()).then_some(bytes)
    }
    #[cfg(not(target_os = "linux"))]
    None
}

/// Write a version-1 process-wide descriptor sample.
///
/// The tuple contains total readable file descriptors and the subset pointing
/// to sockets. `None` renders the counts and sampler-inclusion field as
/// unavailable, not zero. Successful Linux samples include the sampler's
/// `/proc/self/fd` directory descriptor.
fn write_process_descriptor_report(
    out: &mut impl io::Write,
    sample: Option<(usize, usize)>,
) -> io::Result<()> {
    let sampler_fd_included = if sample.is_some() { "1" } else { "unavailable" };
    let (open_fds, socket_fds) = sample.map_or_else(
        || ("unavailable".to_owned(), "unavailable".to_owned()),
        |(open, sockets)| (open.to_string(), sockets.to_string()),
    );
    writeln!(
        out,
        "process_descriptors version=1 sampling=best_effort ownership=process_total open_fds={open_fds} socket_fds={socket_fds} sampler_fd_included={sampler_fd_included}"
    )
}

/// Sample readable process descriptor links on Linux without attributing them
/// to a resolver pool. The open `/proc/self/fd` directory is included in
/// `open_fds`; descriptors that disappear during the walk are skipped. Any
/// other enumeration or link-reading failure makes the whole sample unavailable.
fn process_descriptor_counts() -> Option<(usize, usize)> {
    #[cfg(target_os = "linux")]
    {
        let mut open_fds = 0usize;
        let mut socket_fds = 0usize;
        for entry in std::fs::read_dir("/proc/self/fd").ok()? {
            let entry = entry.ok()?;
            let target = match std::fs::read_link(entry.path()) {
                Ok(target) => target,
                Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
                Err(_) => return None,
            };
            open_fds = open_fds.checked_add(1)?;
            if target.to_string_lossy().starts_with("socket:[") {
                socket_fds = socket_fds.checked_add(1)?;
            }
        }
        Some((open_fds, socket_fds))
    }
    #[cfg(not(target_os = "linux"))]
    None
}

#[cfg(feature = "mimalloc")]
#[global_allocator]
static ALLOCATOR: mimalloc::MiMalloc = mimalloc::MiMalloc;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn s01_admin_cli_default_is_private_ipv4_loopback() {
        let config = arguments(std::iter::empty::<String>())
            .expect("default daemon arguments should be valid")
            .expect("no CLI control flag was supplied");

        assert_eq!(config.admin.admin_addr(), "127.0.0.1:8053".parse().unwrap());
        assert!(config.admin.admin_addr().ip().is_loopback());
    }

    #[test]
    fn native_persistent_cache_report_separates_its_budget_and_live_charge() {
        let config = br#"{
            "limits": {"entries": 17, "cache_bytes": 65536},
            "views": [{"clients": "127.0.0.0/8", "default": {
                "mode": "udp", "address": "192.0.2.1:53", "validate": false
            }}]
        }"#;
        let mut setup = tdns_resolver::Setup::read(config.as_slice()).unwrap();
        let mut report = Vec::new();
        write_native_persistent_cache_report(&mut report, &setup.service.resource_monitor())
            .unwrap();
        assert!(report.is_empty());

        let path = std::env::temp_dir().join(format!(
            "tdns-native-resource-report-{}-{}.cache",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        setup
            .service
            .enable_persistent_cache(&path, [0x53; 32])
            .unwrap();
        write_native_persistent_cache_report(&mut report, &setup.service.resource_monitor())
            .unwrap();
        assert_eq!(
            String::from_utf8(report).unwrap(),
            "native_persistent_cache_ownership version=1 sampling=best_effort enabled=true entries=0 entry_limit=17 reserved_bytes=0 byte_limit=65536\n"
        );
        drop(setup);
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn s03_client_fairness_001_cli_requires_tls_or_quic_and_independent_positive_limits() {
        let read = |extra: &[&str]| {
            arguments(
                [
                    "--dot-listen",
                    "127.0.0.1:0",
                    "--tls-cert",
                    "synthetic-cert.pem",
                    "--tls-key",
                    "synthetic-key.pem",
                ]
                .into_iter()
                .chain(extra.iter().copied())
                .map(str::to_owned),
            )
        };
        let selected = read(&[
            "--encrypted-connections-per-client",
            "2",
            "--encrypted-streams-per-client",
            "3",
            "--encrypted-resolver-waiters-per-client",
            "1",
        ])
        .unwrap()
        .unwrap();
        assert_eq!(selected.encrypted_connections_per_client.unwrap().get(), 2);
        assert_eq!(selected.encrypted_streams_per_client.unwrap().get(), 3);
        assert_eq!(selected.encrypted_waiters_per_client.unwrap().get(), 1);
        for name in [
            "--encrypted-connections-per-client",
            "--encrypted-streams-per-client",
            "--encrypted-resolver-waiters-per-client",
        ] {
            for value in ["0", "129", "-1", "true"] {
                assert!(read(&[name, value]).is_err());
            }
            assert!(read(&[name, "1", name, "1"]).is_err());
            assert!(
                arguments(
                    ["--dns-listen", "127.0.0.1:0", name, "1"]
                        .into_iter()
                        .map(str::to_owned)
                )
                .is_err()
            );
        }
    }

    #[test]
    fn doq_reuse_requires_an_explicit_forwarding_config() {
        let options = ["--dns-listen", "127.0.0.1:0", "--forwarder-doq-reuse"];
        assert_eq!(
            arguments(options.into_iter().map(str::to_owned))
                .err()
                .as_deref(),
            Some("--forwarder-doq-reuse requires --forwarding-config")
        );
    }

    #[test]
    fn persistent_cache_requires_a_resolver_and_accepts_legacy_or_native_config() {
        let missing_peer = [
            "--dns-listen",
            "127.0.0.1:0",
            "--forwarder-cache-persistence",
            "/tmp/answers.cache",
        ];
        assert_eq!(
            arguments(missing_peer.into_iter().map(str::to_owned))
                .err()
                .as_deref(),
            Some("--forwarder-cache-persistence requires a resolver peer or --resolver-config")
        );

        let options = [
            "--dns-listen",
            "127.0.0.1:0",
            "--upstream-udp",
            "127.0.0.1:5353",
            "--forwarder-cache-persistence",
            "/tmp/answers.cache",
        ];
        assert_eq!(
            arguments(options.into_iter().map(str::to_owned))
                .unwrap()
                .unwrap()
                .persistent_cache,
            Some(PathBuf::from("/tmp/answers.cache"))
        );
        let native = [
            "--dns-listen",
            "127.0.0.1:0",
            "--resolver-config",
            "native.json",
            "--forwarder-cache-persistence",
            "/tmp/native.cache",
        ];
        let native = arguments(native.into_iter().map(str::to_owned))
            .unwrap()
            .unwrap();
        assert_eq!(native.resolver, Some(PathBuf::from("native.json")));
        assert_eq!(
            native.persistent_cache,
            Some(PathBuf::from("/tmp/native.cache"))
        );
        let duplicate = [
            "--dns-listen",
            "127.0.0.1:0",
            "--upstream-udp",
            "127.0.0.1:5353",
            "--forwarder-cache-persistence",
            "/tmp/one.cache",
            "--forwarder-cache-persistence",
            "/tmp/two.cache",
        ];
        assert!(arguments(duplicate.into_iter().map(str::to_owned)).is_err());
    }

    #[test]
    fn native_resolver_and_authority_modes_reject_legacy_forwarding_config() {
        let cases: &[&[&str]] = &[
            &[
                "--dns-listen",
                "127.0.0.1:0",
                "--forwarding-config",
                "legacy.json",
                "--resolver-config",
                "native.json",
            ],
            &[
                "--dns-listen",
                "127.0.0.1:0",
                "--forwarding-config",
                "legacy.json",
                "--authority-config",
                "native.json",
                "--authority-state",
                "state",
            ],
        ];

        for options in cases {
            assert_eq!(
                arguments(options.iter().copied().map(str::to_owned))
                    .err()
                    .as_deref(),
                Some("native resolver/authority configuration cannot use legacy resolver flags")
            );
        }
    }

    struct OperatorFixture {
        root: PathBuf,
        state: PathBuf,
        manifest: PathBuf,
    }

    impl OperatorFixture {
        fn new() -> Self {
            static NEXT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
            let id = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let root = std::env::temp_dir().join(format!(
                "tdnsd-operator-preview-{}-{id}",
                std::process::id()
            ));
            std::fs::create_dir(&root).unwrap();
            let state = root.join("state");
            let manifest = root.join("zones.json");
            Self {
                root,
                state,
                manifest,
            }
        }

        fn write_manifest(&self, bytes: &[u8]) {
            std::fs::write(&self.manifest, bytes).unwrap();
        }

        fn command(&self, operation: &str, extra: &[&str]) -> io::Result<()> {
            let mut args = vec![
                operation.to_owned(),
                "--state".to_owned(),
                self.state.display().to_string(),
                "--manifest".to_owned(),
                self.manifest.display().to_string(),
            ];
            args.extend(extra.iter().map(|value| (*value).to_owned()));
            authority_command(args.into_iter())
        }
    }

    impl Drop for OperatorFixture {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.root);
        }
    }

    fn operator_manifest(generation: u64, include_removed: bool, address: &str) -> Vec<u8> {
        let mut zones = vec![serde_json::json!({
            "origin": "lab.example.com.",
            "primary": "ns.lab.example.com.",
            "serial": generation as u32,
            "records": [{
                "name": "www.lab.example.com.",
                "type": "A",
                "value": address,
                "ttl": 60
            }]
        })];
        if include_removed {
            zones.push(serde_json::json!({
                "origin": "remove.example.com.",
                "primary": "ns.remove.example.com.",
                "serial": 10,
                "records": []
            }));
        }
        serde_json::to_vec(&serde_json::json!({
            "generation": generation,
            "zones": zones
        }))
        .unwrap()
    }

    fn digest(bytes: &[u8]) -> String {
        Sha256::digest(bytes)
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect()
    }

    #[test]
    fn s06_publish_operator_preview_binds_bytes_generation_and_zone_removals() {
        let fixture = OperatorFixture::new();
        let original = operator_manifest(1, true, "192.0.2.1");
        let candidate = operator_manifest(2, false, "192.0.2.2");
        fixture.write_manifest(&original);
        tdns_authority::Store::open(&fixture.state)
            .unwrap()
            .publish(&original)
            .unwrap();

        fixture.write_manifest(&candidate);
        fixture.command("preview", &[]).unwrap();
        let sha = digest(&candidate);
        let approval = ["--sha256", &sha, "--base-generation", "1"];
        assert!(fixture.command("approve", &approval).is_err());
        assert_eq!(
            tdns_authority::Store::open(&fixture.state)
                .unwrap()
                .snapshot()
                .generation(),
            1
        );

        let confirmed = [
            "--sha256",
            &sha,
            "--base-generation",
            "1",
            "--confirm-remove",
            "remove.example.com.",
        ];
        fixture.command("approve", &confirmed).unwrap();
        let store = tdns_authority::Store::open(&fixture.state).unwrap();
        assert_eq!(store.snapshot().generation(), 2);
        assert!(store.preview(&candidate).unwrap().changes().is_empty());
    }

    #[test]
    fn s06_publish_operator_approval_accepts_exact_replay_and_rejects_stale_base() {
        let fixture = OperatorFixture::new();
        let original = operator_manifest(1, false, "192.0.2.1");
        fixture.write_manifest(&original);
        tdns_authority::Store::open(&fixture.state)
            .unwrap()
            .publish(&original)
            .unwrap();

        let sha = digest(&original);
        fixture
            .command("approve", &["--sha256", &sha, "--base-generation", "1"])
            .unwrap();
        assert!(
            fixture
                .command("approve", &["--sha256", &sha, "--base-generation", "0"])
                .is_err()
        );
        assert_eq!(
            tdns_authority::Store::open(&fixture.state)
                .unwrap()
                .snapshot()
                .generation(),
            1
        );
    }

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

    #[test]
    fn s01_resource_001_unavailable_client_report_does_not_claim_zero_ownership() {
        let mut report = Vec::new();
        write_client_admission_report(&mut report, None).unwrap();
        assert_eq!(
            String::from_utf8(report).unwrap(),
            "client_admission unavailable=true reason=busy_or_poisoned\n"
        );
    }

    #[cfg(feature = "dnscrypt")]
    #[test]
    fn s01_resource_001_dnscrypt_state_is_unavailable_without_listener() {
        let mut report = Vec::new();
        write_dnscrypt_resource_report(&mut report, None).unwrap();
        assert_eq!(
            String::from_utf8(report).unwrap(),
            "dnscrypt_state_ownership unavailable=true reason=not_configured\n"
        );
    }

    #[cfg(not(feature = "dnscrypt"))]
    #[test]
    fn s01_resource_001_dnscrypt_state_is_unavailable_without_feature() {
        let mut report = Vec::new();
        write_dnscrypt_resource_report(&mut report, None).unwrap();
        assert_eq!(
            String::from_utf8(report).unwrap(),
            "dnscrypt_state_ownership unavailable=true reason=feature_disabled\n"
        );
    }

    #[test]
    fn s01_resource_001_dns_listener_default_matches_original_client_deadline() {
        let config = arguments(["--dns-listen".to_owned(), "127.0.0.1:0".to_owned()].into_iter())
            .unwrap()
            .unwrap();
        assert_eq!(config.dns_request_timeout, Duration::from_secs(10));
    }

    #[test]
    fn s01_resource_001_process_descriptor_report_separates_sample_from_budget() {
        let mut sampled = Vec::new();
        write_process_descriptor_report(&mut sampled, Some((17, 4))).unwrap();
        assert_eq!(
            String::from_utf8(sampled).unwrap(),
            "process_descriptors version=1 sampling=best_effort ownership=process_total open_fds=17 socket_fds=4 sampler_fd_included=1\n"
        );

        let mut unavailable = Vec::new();
        write_process_descriptor_report(&mut unavailable, None).unwrap();
        assert_eq!(
            String::from_utf8(unavailable).unwrap(),
            "process_descriptors version=1 sampling=best_effort ownership=process_total open_fds=unavailable socket_fds=unavailable sampler_fd_included=unavailable\n"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn s01_resource_001_process_descriptor_sample_counts_open_sockets() {
        let (_first, _second) = std::os::unix::net::UnixStream::pair().unwrap();

        let (open_fds, socket_fds) = process_descriptor_counts().unwrap();
        assert!(
            open_fds >= 3,
            "sample should include the sampler and test sockets"
        );
        assert!(socket_fds >= 2, "sample should include both test sockets");
    }

    #[test]
    fn s01_resource_001_running_and_shutdown_reports_reconcile_live_client_ownership() {
        let ingress = IngressLimits::default();
        let clients = tdns_transport::ClientAdmission::for_ingress(ingress).unwrap();
        let connection = clients
            .connection("127.0.0.2:40000".parse().unwrap())
            .unwrap();
        let stream = connection.scope().request().unwrap();
        let mut running = Vec::new();
        write_resource_report(&mut running, ingress, &clients, None, None, "running").unwrap();
        let running = String::from_utf8(running).unwrap();
        assert!(running.lines().any(|line| {
            line == "resource=connection active=1 admitted=1 rejected_global=0 rejected_client=0"
        }));
        assert!(running.lines().any(|line| {
            line == "resource=stream active=1 admitted=1 rejected_global=0 rejected_client=0"
        }));

        drop((stream, connection));
        let mut shutdown = Vec::new();
        write_resource_report(&mut shutdown, ingress, &clients, None, None, "shutdown").unwrap();
        let shutdown = String::from_utf8(shutdown).unwrap();
        assert!(shutdown.lines().any(|line| {
            line == "resource=connection active=0 admitted=1 rejected_global=0 rejected_client=0"
        }));
        assert!(shutdown.lines().any(|line| {
            line == "resource=stream active=0 admitted=1 rejected_global=0 rejected_client=0"
        }));
        assert!(shutdown.contains("phase=shutdown"));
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
