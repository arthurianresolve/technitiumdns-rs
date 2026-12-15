mod lifecycle;

use std::io::{self, Write};
use std::net::SocketAddr;
use std::process::ExitCode;

use tokio::net::TcpListener;
use tokio::signal::unix::{SignalKind, signal};

use lifecycle::{Config, serve};

const USAGE: &str = "Usage: tdnsd [--admin-listen LOOPBACK_IP:PORT]";

fn arguments(mut args: impl Iterator<Item = String>) -> Result<Option<Config>, String> {
    match (args.next().as_deref(), args.next(), args.next()) {
        (None, None, None) => Ok(Some(Config::default())),
        (Some("--help" | "-h"), None, None) => {
            println!("{USAGE}");
            Ok(None)
        }
        (Some("--version"), None, None) => {
            println!("tdnsd {}", env!("CARGO_PKG_VERSION"));
            Ok(None)
        }
        (Some("--admin-listen"), Some(value), None) => {
            let addr = value
                .parse::<SocketAddr>()
                .map_err(|error| error.to_string())?;
            Config::with_admin(addr)
                .map(Some)
                .map_err(|error| error.to_string())
        }
        _ => Err(USAGE.to_owned()),
    }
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

async fn run(config: Config) -> io::Result<()> {
    // Register the handlers before binding so readiness implies a working shutdown path.
    let mut interrupt = signal(SignalKind::interrupt())?;
    let mut terminate = signal(SignalKind::terminate())?;
    let listener = TcpListener::bind(config.admin_addr()).await?;
    writeln!(
        io::stdout().lock(),
        "admin listening on {}",
        listener.local_addr()?
    )?;
    serve(listener, async {
        tokio::select! {
            _ = interrupt.recv() => {}
            _ = terminate.recv() => {}
        }
    })
    .await
}
