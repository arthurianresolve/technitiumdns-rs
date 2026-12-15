mod lifecycle;

use std::io::{self, Write};
use std::net::SocketAddr;
use std::process::ExitCode;
use std::sync::Arc;

use tdns_engine::{Dispatcher, Lookup};
use tdns_transport::{Ingress, IngressLimits, serve_tcp, serve_udp};
use tdns_wire::datagram::Datagram;
use tokio::net::{TcpListener, UdpSocket};
use tokio::signal::unix::{SignalKind, signal};
use tokio::sync::watch;
use tokio::task::JoinSet;

use lifecycle::{Config, serve};

const USAGE: &str = "Usage: tdnsd [--admin-listen LOOPBACK_IP:PORT] [--dns-listen IP:PORT]";

struct Args {
    admin: Config,
    dns: Option<SocketAddr>,
}

fn arguments(mut args: impl Iterator<Item = String>) -> Result<Option<Args>, String> {
    let mut admin = None;
    let mut dns = None;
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
            "--dns-listen" if dns.is_none() => {
                let addr = address_arg(&mut args)?;
                if addr.ip().is_unspecified() {
                    return Err("DNS ingress requires a concrete listen address".into());
                }
                dns = Some(addr);
            }
            _ => return Err(USAGE.to_owned()),
        }
    }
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

/// No configured zones or upstream resolver are available yet.
struct Unconfigured;

impl Lookup for Unconfigured {
    async fn lookup(&self, _: &Datagram, _: Ingress) -> Option<Datagram> {
        None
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
    let dns = match config.dns {
        Some(addr) => {
            let tcp = TcpListener::bind(addr).await?;
            let udp = UdpSocket::bind(tcp.local_addr()?).await?;
            Some((tcp, udp))
        }
        None => None,
    };
    writeln!(
        io::stdout().lock(),
        "admin listening on {}",
        admin.local_addr()?
    )?;
    let (stop, watch) = watch::channel(false);
    let mut services = JoinSet::new();
    services.spawn(serve(admin, wait_for_shutdown(watch.clone())));
    if let Some((tcp, udp)) = dns {
        writeln!(
            io::stdout().lock(),
            "DNS listening on {}",
            tcp.local_addr()?
        )?;
        let dispatcher = Arc::new(Dispatcher::new(
            Unconfigured,
            Unconfigured,
            |_| false,
            1232,
        )?);
        let udp_dispatcher = Arc::clone(&dispatcher);
        services.spawn(serve_tcp(
            tcp,
            IngressLimits::default(),
            move |request| {
                let engine = Arc::clone(&dispatcher);
                async move { engine.dispatch(request).await }
            },
            wait_for_shutdown(watch.clone()),
        ));
        services.spawn(serve_udp(
            udp,
            IngressLimits::default(),
            move |request| {
                let engine = Arc::clone(&udp_dispatcher);
                async move { engine.dispatch(request).await }
            },
            wait_for_shutdown(watch),
        ));
    }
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
