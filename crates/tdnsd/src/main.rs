mod authority;
mod blocking;
#[cfg(feature = "dnscrypt")]
mod crypt_admin;
mod dns;
mod lifecycle;

use std::io::{self, Write};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::ExitCode;

use tokio::net::TcpListener;
use tokio::signal::unix::{SignalKind, signal};
use tokio::sync::watch;
use tokio::task::JoinSet;

use lifecycle::{Config, serve};

const USAGE: &str = "Usage: tdnsd [--admin-listen LOOPBACK_IP:PORT] [--dns-listen IP:PORT]\n\
    [--dot-listen IP:PORT] [--doh2-listen IP:PORT] [--doh3-listen IP:PORT] [--doq-listen IP:PORT]\n\
    [--tls-cert PEM_PATH --tls-key PEM_PATH]\n\
    [--proxy-udp-listen IP:PORT] [--proxy-tcp-listen IP:PORT] [--proxy-trust RULE]...\n\
    [--blocking-config JSON_PATH] [--resolver-config JSON_PATH]\n\
    [--authority-config JSON_PATH] [--authority-state DIR]";

struct Args {
    admin: Config,
    dns: dns::Config,
    blocking: Option<PathBuf>,
    resolver: Option<PathBuf>,
    authority: Option<PathBuf>,
    state: Option<PathBuf>,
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
            _ => return Err(USAGE.to_owned()),
        }
    }
    dns.validate()?;
    Ok(Some(Args {
        admin: admin.unwrap_or_default(),
        dns,
        blocking,
        resolver,
        authority,
        state,
        #[cfg(feature = "dnscrypt")]
        access,
    }))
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
    let listeners = config.dns.bind().await?;
    #[cfg(feature = "dnscrypt")]
    let management = config
        .access
        .map(|file| crypt_admin::Access::load(file, &listeners))
        .transpose()?;
    let resolver = if let Some(path) = config.resolver {
        if listeners.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "resolver configuration requires a DNS listener",
            ));
        }
        Some(tdns_resolver::Setup::read(std::fs::File::open(path)?)?)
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
    let (stop, watch) = watch::channel(false);
    let mut services = JoinSet::new();
    let authority = authority::load(
        config.authority,
        config.state,
        !listeners.is_empty(),
        &mut services,
        watch.clone(),
        resolver
            .as_ref()
            .map(|setup| setup.forwarder_names.clone())
            .unwrap_or_default(),
    )?;
    {
        let mut out = io::stdout().lock();
        writeln!(out, "admin listening on {}", admin.local_addr()?)?;
        for listener in &listeners {
            listener.announce(&mut out)?;
        }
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
    dns::start(listeners, &mut services, watch, policy, resolver, authority)?;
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
