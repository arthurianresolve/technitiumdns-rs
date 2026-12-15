mod dns;
mod lifecycle;

use std::io::{self, Write};
use std::net::SocketAddr;
use std::process::ExitCode;

use tokio::net::TcpListener;
use tokio::signal::unix::{SignalKind, signal};
use tokio::sync::watch;
use tokio::task::JoinSet;

use lifecycle::{Config, serve};

const USAGE: &str = "Usage: tdnsd [--admin-listen LOOPBACK_IP:PORT] [--dns-listen IP:PORT]\n\
    [--dot-listen IP:PORT] [--doh2-listen IP:PORT] [--doh3-listen IP:PORT] [--doq-listen IP:PORT]\n\
    [--tls-cert PEM_PATH --tls-key PEM_PATH]\n\
    [--proxy-udp-listen IP:PORT] [--proxy-tcp-listen IP:PORT] [--proxy-trust IP]...";

struct Args {
    admin: Config,
    dns: dns::Config,
}

fn arguments(mut args: impl Iterator<Item = String>) -> Result<Option<Args>, String> {
    let mut admin = None;
    let mut dns = dns::Config::default();
    while let Some(flag) = args.next() {
        match flag.as_str() {
            "--help" | "-h" => {
                println!("{USAGE}");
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
                dns.proxy_peers.push(
                    args.next()
                        .ok_or(USAGE)?
                        .parse()
                        .map_err(|error: std::net::AddrParseError| error.to_string())?,
                );
            }
            "--tls-cert" if dns.certificate.is_none() => {
                dns.certificate = Some(args.next().ok_or(USAGE)?.into());
            }
            "--tls-key" if dns.private_key.is_none() => {
                dns.private_key = Some(args.next().ok_or(USAGE)?.into());
            }
            _ => return Err(USAGE.to_owned()),
        }
    }
    dns.validate()?;
    Ok(Some(Args {
        admin: admin.unwrap_or_default(),
        dns,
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
    {
        let mut out = io::stdout().lock();
        writeln!(out, "admin listening on {}", admin.local_addr()?)?;
        for listener in &listeners {
            listener.announce(&mut out)?;
        }
    }
    let (stop, watch) = watch::channel(false);
    let mut services = JoinSet::new();
    services.spawn(serve(admin, wait_for_shutdown(watch.clone())));
    dns::start(listeners, &mut services, watch)?;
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
