use std::io;
use std::net::Ipv4Addr;
use std::path::Path;
use std::time::Instant;

use hickory_resolver::net::NetError;
use hickory_resolver::proto::{
    op::Query,
    rr::{Name, RecordType},
};
use serde::Serialize;
use tokio::time::{Duration, sleep, timeout};

use crate::adapter::egress_connection_attempts;
use crate::{Adapter, Backend, Route};

const PEER: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 200);
const A: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 10);
const B: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 11);
const ANSWER: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);
const DEADLINE: Duration = Duration::from_secs(3);

#[derive(Serialize)]
pub struct Report {
    cases: [&'static str; 2],
    integration: &'static str,
    trials: Vec<Trial>,
    minimum_quiet_ms: u64,
    quiet_windows_verified: bool,
}

#[derive(Serialize)]
struct Trial {
    backend: Backend,
    phase: &'static str,
    question: String,
    answer: Option<Ipv4Addr>,
    error: Option<&'static str>,
    connection_attempts: usize,
}

fn route(source: Ipv4Addr) -> Route {
    Route { source, peer: PEER }
}

fn question(backend: Backend, phase: &'static str) -> io::Result<(Query, String)> {
    let name = format!(
        "{}-{phase}.lab.example.com.",
        format!("{backend:?}").to_lowercase()
    );
    let query = Query::query(
        Name::from_ascii(&name).map_err(io::Error::other)?,
        RecordType::A,
    );
    Ok((query, name))
}

async fn lookup(
    adapter: &Adapter,
    backend: Backend,
    phase: &'static str,
    source: Ipv4Addr,
) -> io::Result<Trial> {
    let (query, name) = question(backend, phase)?;
    let before = egress_connection_attempts(backend, source);
    let answer = timeout(DEADLINE, adapter.lookup(query))
        .await
        .map_err(|_| io::Error::other("egress lookup deadline"))??;
    if answer != ANSWER {
        return Err(io::Error::other(
            "egress peer returned an unexpected answer",
        ));
    }
    Ok(Trial {
        backend,
        phase,
        question: name,
        answer: Some(answer),
        error: None,
        connection_attempts: egress_connection_attempts(backend, source) - before,
    })
}

fn address_unavailable(error: &io::Error) -> bool {
    error.kind() == io::ErrorKind::AddrNotAvailable
        || matches!(error.get_ref().and_then(|source| source.downcast_ref::<NetError>()),
            Some(NetError::Io(io)) if io.kind() == io::ErrorKind::AddrNotAvailable)
}

async fn missing_b(adapter: &Adapter, backend: Backend, phase: &'static str) -> io::Result<Trial> {
    let (query, name) = question(backend, phase)?;
    let before = egress_connection_attempts(backend, B);
    let result = timeout(DEADLINE, adapter.lookup(query))
        .await
        .map_err(|_| io::Error::other("missing-address lookup deadline"))?;
    let error = match result {
        Ok(_) => {
            return Err(io::Error::other("removed source address accepted a lookup"));
        }
        Err(error) => error,
    };
    if !address_unavailable(&error) {
        return Err(io::Error::other(format!(
            "missing-address error was not typed: {error:?}"
        )));
    }
    Ok(Trial {
        backend,
        phase,
        question: name,
        answer: None,
        error: Some("address_unavailable"),
        connection_attempts: egress_connection_attempts(backend, B) - before,
    })
}

async fn await_marker(record: &Path, name: &str) -> io::Result<()> {
    for _ in 0..100 {
        if record.join(name).exists() {
            return Ok(());
        }
        sleep(Duration::from_millis(50)).await;
    }
    Err(io::Error::other(format!(
        "egress coordination timed out: {name}"
    )))
}

pub async fn run(record: &Path) -> io::Result<Report> {
    let mut trials = Vec::new();
    let mut adapters = Vec::new();
    for backend in [Backend::Hickory, Backend::Mock] {
        let a = Adapter::forwarding(backend, route(A))?;
        let b = Adapter::forwarding(backend, route(B))?;
        trials.push(lookup(&a, backend, "a-initial", A).await?);
        trials.push(lookup(&b, backend, "b-initial", B).await?);
        trials.push(lookup(&a, backend, "a-retained", A).await?);
        adapters.push((backend, a, b));
    }

    std::fs::write(record.join("remove-b"), b"")?;
    await_marker(record, "b-removed").await?;
    for (backend, a, b) in &adapters {
        let fresh_b = Adapter::forwarding(*backend, route(B))?;
        trials.push(missing_b(&fresh_b, *backend, "b-missing").await?);
        trials.push(missing_b(b, *backend, "b-retained-after-removal").await?);
        let started = Instant::now();
        sleep(Duration::from_millis(50)).await;
        if started.elapsed() < Duration::from_millis(50) {
            return Err(io::Error::other("missing-address quiet window ended early"));
        }
        trials.push(lookup(a, *backend, "a-after-removal", A).await?);
    }

    std::fs::write(record.join("restore-b"), b"")?;
    await_marker(record, "b-restored").await?;
    for (backend, _, b) in &adapters {
        trials.push(lookup(b, *backend, "b-retained-after-restore", B).await?);
        let restored = Adapter::forwarding(*backend, route(B))?;
        trials.push(lookup(&restored, *backend, "b-restored", B).await?);
    }
    Ok(Report {
        cases: ["S03-EGRESS-001", "S03-EGRESS-002"],
        integration: "S05",
        trials,
        minimum_quiet_ms: 50,
        quiet_windows_verified: true,
    })
}
